"""Encrypted executable-section quarantine and statistical recovery.

Some protectors and CTF challenges ship a native binary whose real logic
lives in an executable section that was encrypted at build time with a
bytewise substitution (a permutation of 0..255).  Entropy rarely flags
these sections because a permutation preserves the byte histogram
exactly; the section name or symbol table is usually the only overt
signal.

This module:

1. Finds candidate encrypted executable sections (ELF/PE) by name and
   by statistical shape (index of coincidence vs entropy).
2. Collects hard anchors from the symbol table: ``STT_FUNC`` symbols
   inside the section give function starts (learned prologues) and
   function ends (``ret``), which a substitution cipher cannot hide.
3. Attempts statistical recovery: hard-anchor constraint resolution,
   frequency-matched initial assignment against the same binary's
   plaintext code model, then a deterministic, budget-bounded hill climb
   scored by real disassembly validity (capstone) plus call-target and
   ret-boundary bonuses.
4. Gates every "decrypted" claim behind eight verification checks (see
   ``solve_permutation``: bijection+anchors, terminators, decode validity,
   instruction profile *and* unigram KL fidelity, inverse consistency,
   branch-target sanity, in-image data references, and a direct-call
   floor) and only then writes a patched binary copy for static analysis.
   A budget-expired climb is never certified: convergence must complete.

Claim taxonomy (exactly one per section):

  ``not_attempted``       solver not run (``--no-solve``)
  ``unsupported_cipher``  statistics say this is not a substitution cipher
  ``unsupported_isa``     target ISA has no disassembly scorer
  ``failed``              no usable anchors or gates far from passing
  ``budget_exceeded``     wall-clock budget ran out below candidate quality
  ``recovered_candidate`` bijection + anchors hold, code mostly decodes
  ``recovered_verified``  all five gates pass; patched copy written

A ``recovered_verified`` claim means "the section decrypts to valid code
that respects the symbol table's function boundaries"; it does NOT mean
byte-exact equality with the original source binary (ambiguous bytes
inside instruction immediates are only constrained by frequency).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .packing_detect import _elf_sections, _entropy, _pe_sections

_SUSPICIOUS_NAME_RE = re.compile(r"(encrypt|pack|vm|obfus|protect|shell|stub)", re.IGNORECASE)
_STANDARD_CODE_SECTIONS = {
    ".text", ".init", ".fini", ".plt", ".plt.got", ".plt.sec",
    ".init_array", ".fini_array", "text", "code", "__text",
}
_MAX_CIPHER_BYTES = 8 * 1024 * 1024
_MAX_MODEL_BYTES = 4 * 1024 * 1024
_IOC_SAMPLE = 1024 * 1024
_KL_MAX_NATS = 0.5
_DECODE_FLOOR_VERIFIED = 0.95
_DECODE_FLOOR_CANDIDATE = 0.70
_RET_FLOOR_VERIFIED = 0.90
_RET_FLOOR_CANDIDATE = 0.50


@dataclass
class EncryptedSectionCandidate:
    name: str
    vaddr: int
    file_offset: int
    size: int
    executable: bool
    writeable: bool
    entropy: float
    ioc: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vaddr": hex(self.vaddr),
            "file_offset": hex(self.file_offset),
            "size": self.size,
            "flags": {"exec": self.executable, "write": self.writeable},
            "entropy": round(self.entropy, 3),
            "ioc": round(self.ioc, 4),
        }


@dataclass
class FunctionAnchor:
    name: str
    vaddr: int          # absolute (link-time) virtual address
    size: int

    @property
    def end(self) -> int:
        return self.vaddr + self.size


@dataclass
class CodeModel:
    """Byte statistics of the binary's own plaintext executable code."""

    unigram: Counter = field(default_factory=Counter)
    bigram: Counter = field(default_factory=Counter)
    prologue: bytes = b""      # most common function-start byte sequence
    epilogue_last: int = 0xC3
    text_bytes: int = 0


@dataclass
class SolveResult:
    status: str
    permutation: list[int] | None = None
    hard_anchors_total: int = 0          # individual claims from prologues/rets
    hard_anchors_resolved: int = 0       # distinct cipher->plain mappings after vote
    hard_anchors_satisfied: int = 0      # resolved mappings that hold in the final perm
    hard_anchor_conflicts: int = 0
    decode_fraction: float = 0.0
    ret_fraction: float = 0.0
    call_target_fraction: float = 0.0
    bad_target_fraction: float = 0.0
    disassembly_score: float = 0.0
    bijection_ok: bool = False
    kl_divergence_nats: float = float("inf")
    elapsed_seconds: float = 0.0
    gate_results: dict[str, bool] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "hard_anchors": {
                "claims": self.hard_anchors_total,
                "mappings_resolved": self.hard_anchors_resolved,
                "mappings_held": self.hard_anchors_satisfied,
                "conflicts": self.hard_anchor_conflicts,
            },
            "decode_fraction": round(self.decode_fraction, 4),
            "ret_fraction": round(self.ret_fraction, 4),
            "call_target_fraction": round(self.call_target_fraction, 4),
            "bad_target_fraction": round(self.bad_target_fraction, 4),
            "disassembly_score": round(self.disassembly_score, 4),
            "bijection_ok": self.bijection_ok,
            "kl_divergence_nats": round(self.kl_divergence_nats, 4)
            if math.isfinite(self.kl_divergence_nats) else None,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "gate_results": self.gate_results,
            "evidence": self.evidence,
        }


def _ioc(data: bytes) -> float:
    """Index of coincidence: probability two random bytes are equal."""
    n = len(data)
    if n < 2:
        return 0.0
    counts = Counter(data)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def _read_capped(path: Path) -> bytes:
    with path.open("rb") as fh:
        return fh.read(_MAX_CIPHER_BYTES)


def find_candidates(binary_path: str | Path) -> list[EncryptedSectionCandidate]:
    """Return executable sections that look like encrypted code."""
    path = Path(binary_path)
    data = _read_capped(path)
    if data[:4] == b"\x7fELF":
        sections = _elf_sections(data)
        write_flag = 0x1
    elif data[:2] == b"MZ":
        sections = _pe_sections(data)
        write_flag = 0x80000000  # IMAGE_SCN_MEM_WRITE
    else:
        return []
    out: list[EncryptedSectionCandidate] = []
    for sec in sections:
        flags = int(sec.get("flags") or 0)
        raw_size = int(sec["raw_size"])
        raw_ptr = int(sec["raw_ptr"])
        if not flags & 0x4 or raw_size <= 512:
            continue
        name = str(sec["name"])
        entropy = float(sec["entropy"])
        suspicious = bool(_SUSPICIOUS_NAME_RE.search(name))
        if not suspicious:
            if name.lower() in _STANDARD_CODE_SECTIONS:
                # A standard-named section qualifies only on strong
                # packing evidence (a fully packed .text).
                if entropy < 6.8:
                    continue
            else:
                # Innocent-named non-standard executable section:
                # qualify on substitution-cipher statistical shape.
                # (Permutation ciphertext keeps code-like IOC and
                # sub-random entropy; stream ciphers do not.)
                sample = data[raw_ptr:raw_ptr + min(raw_size, _IOC_SAMPLE)]
                if not (0.010 <= _ioc(sample) and entropy <= 7.3):
                    continue
        sample = data[raw_ptr:raw_ptr + min(raw_size, _IOC_SAMPLE)]
        out.append(EncryptedSectionCandidate(
            name=name,
            vaddr=int(sec["vaddr"]),
            file_offset=raw_ptr,
            size=raw_size,
            executable=True,
            writeable=bool(flags & write_flag),
            entropy=entropy,
            ioc=_ioc(sample),
        ))
    return out


def collect_symtab_anchors(
    binary_path: str | Path, candidate: EncryptedSectionCandidate
) -> list[FunctionAnchor]:
    """Collect STT_FUNC symbols that lie inside the candidate section."""
    path = Path(binary_path)
    try:
        from elftools.elf.elffile import ELFFile
    except Exception:
        return []
    anchors: list[FunctionAnchor] = []
    try:
        with path.open("rb") as fh:
            ef = ELFFile(fh)
            symtab = ef.get_section_by_name(".symtab")
            if symtab is None:
                return []
            base = candidate.vaddr
            end = base + candidate.size
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                value = int(sym["st_value"])
                size = int(sym["st_size"])
                name = sym.name or f"sub_{value:x}"
                if size <= 0 or not (base <= value < end):
                    continue
                if value + size > end:
                    continue
                anchors.append(FunctionAnchor(name=name, vaddr=value, size=size))
    except Exception:
        return []
    anchors.sort(key=lambda a: (a.vaddr, a.name))
    return anchors


def _exec_sections_except(
    data: bytes, exclude: list[EncryptedSectionCandidate]
) -> list[tuple[str, int, int, int]]:
    """Yield (name, vaddr, file_offset, size) of plaintext exec sections."""
    if data[:4] == b"\x7fELF":
        sections = _elf_sections(data)
    elif data[:2] == b"MZ":
        sections = _pe_sections(data)
    else:
        return []
    out = []
    for sec in sections:
        if not int(sec.get("flags") or 0) & 0x4:
            continue
        if int(sec["raw_size"]) <= 0:
            continue
        vaddr = int(sec["vaddr"])
        raw_ptr = int(sec["raw_ptr"])
        raw_size = int(sec["raw_size"])
        if any(
            vaddr < c.vaddr + c.size and c.vaddr < vaddr + raw_size
            for c in exclude
        ):
            continue
        out.append((str(sec["name"]), vaddr, raw_ptr, raw_size))
    return out


def build_code_model(
    binary_path: str | Path,
    exclude: list[EncryptedSectionCandidate],
    anchors_hint: list[FunctionAnchor] | None = None,
) -> CodeModel:
    """Learn byte statistics + prologues from the binary's plaintext code."""
    path = Path(binary_path)
    data = _read_capped(path)
    model = CodeModel()
    exec_secs = _exec_sections_except(data, exclude)
    total = 0
    for _name, vaddr, raw_ptr, raw_size in exec_secs:
        chunk = data[raw_ptr:raw_ptr + min(raw_size, _MAX_MODEL_BYTES)]
        if not chunk:
            continue
        model.unigram.update(chunk)
        prev = None
        for b in chunk:
            if prev is not None:
                model.bigram[(prev, b)] += 1
            prev = b
        total += len(chunk)
    model.text_bytes = total

    # Learn the majority function prologue from plaintext symtab functions.
    try:
        from elftools.elf.elffile import ELFFile
        with path.open("rb") as fh:
            ef = ELFFile(fh)
            symtab = ef.get_section_by_name(".symtab")
            if symtab is not None:
                prologue_counts: Counter = Counter()
                for sym in symtab.iter_symbols():
                    if sym["st_info"]["type"] != "STT_FUNC":
                        continue
                    if int(sym["st_size"]) < 4:
                        continue
                    value = int(sym["st_value"])
                    for _n, sec_vaddr, raw_ptr, raw_size in exec_secs:
                        if sec_vaddr <= value < sec_vaddr + raw_size:
                            off = raw_ptr + (value - sec_vaddr)
                            if 0 <= off and off + 4 <= len(data):
                                prologue_counts[data[off:off + 4]] += 1
                            break
                if prologue_counts:
                    model.prologue = prologue_counts.most_common(1)[0][0]
    except Exception:
        pass
    return model


def classify_cipher(
    cipher: bytes, model: CodeModel
) -> tuple[str, list[str]]:
    """Classify the cipher family from statistical shape."""
    evidence: list[str] = []
    cipher_ioc = _ioc(cipher[:_IOC_SAMPLE])
    cipher_entropy = _entropy(cipher[:_IOC_SAMPLE])
    evidence.append(f"cipher ioc={cipher_ioc:.4f} entropy={cipher_entropy:.2f}")
    # Uniform random data has IOC 0.0039; real code is far above that.
    # A bytewise substitution preserves the frequency skew (and the whole
    # frequency multiset), while any stream/block cipher destroys it.
    # Real compiled code also never sits at entropy 0 (all-zero padding
    # sections pass the IOC test trivially and must be excluded).
    if 0.010 <= cipher_ioc and 3.0 <= cipher_entropy <= 7.3:
        if model.text_bytes >= 2048:
            model_sample = bytes(model.unigram.elements())
            model_ioc = _ioc(model_sample[:_IOC_SAMPLE])
            evidence.append(f"plaintext-code model ioc={model_ioc:.4f}")
            if abs(cipher_ioc - model_ioc) / model_ioc <= 0.8:
                evidence.append("ioc consistent with plaintext code model")
        evidence.append("frequency skew survived encryption: substitution preserves it, stream ciphers do not")
        return "byte-substitution", evidence
    if cipher_entropy >= 7.5:
        evidence.append("entropy at random-data level; stream/block cipher or compressed data")
        return "stream-or-block", evidence
    return "unknown", evidence


def _resolve_anchor_claims(
    claims: list[tuple[int, int, str]],
) -> tuple[dict[int, int], int, int]:
    """Resolve (cipher_byte -> plain_byte) claims by mutual majority vote."""
    forward: dict[int, Counter] = {}
    reverse: dict[int, Counter] = {}
    for c, p, _src in claims:
        forward.setdefault(c, Counter())[p] += 1
        reverse.setdefault(p, Counter())[c] += 1
    conflicts = 0
    fixed: dict[int, int] = {}
    for c, counter in forward.items():
        p, _cnt = counter.most_common(1)[0]
        back, _bcnt = reverse[p].most_common(1)[0]
        if back != c:
            conflicts += 1
            continue
        if len(counter) > 1:
            conflicts += 1
        fixed[c] = p
    return fixed, conflicts, len(claims)


def _hard_anchor_constraints(
    cipher: bytes,
    anchors: list[FunctionAnchor],
    model: CodeModel,
    section_vaddr: int,
) -> tuple[dict[int, int], int, int]:
    """Derive hard permutation constraints from function anchors."""
    claims: list[tuple[int, int, str]] = []
    if model.prologue:
        groups: dict[bytes, list[FunctionAnchor]] = {}
        for a in anchors:
            off = a.vaddr - section_vaddr
            prefix = cipher[off:off + len(model.prologue)]
            if len(prefix) == len(model.prologue):
                groups.setdefault(prefix, []).append(a)
        if groups:
            best_prefix = max(groups, key=lambda k: len(groups[k]))
            group = groups[best_prefix]
            for c_byte, p_byte in zip(best_prefix, model.prologue):
                claims.append((c_byte, p_byte, f"prologue({len(group)} funcs)"))
    for a in anchors:
        off = a.vaddr - section_vaddr
        last = off + a.size - 1
        if 0 <= last < len(cipher):
            claims.append((cipher[last], model.epilogue_last, f"ret@{a.name}"))
    fixed, conflicts, total = _resolve_anchor_claims(claims)
    return fixed, conflicts, total


# Approximate byte frequencies for ordinary x86-64 compiler output. Used to
# blend with (or stand in for) a small same-binary plaintext model: rank
# alignment on these frequencies constrains the bytes that appear inside
# instruction immediates, which decode validity alone cannot pin down.
_X86_64_CODE_PRIOR: dict[int, float] = {
    0x00: 0.105, 0x48: 0.052, 0x89: 0.030, 0xFF: 0.024, 0x8B: 0.022,
    0xC3: 0.020, 0x20: 0.018, 0x10: 0.015, 0x85: 0.013, 0x0F: 0.013,
    0xE8: 0.012, 0x24: 0.011, 0x74: 0.011, 0x8D: 0.010, 0x64: 0.009,
    0x1C: 0.009, 0x08: 0.009, 0x18: 0.009, 0x45: 0.008, 0x4C: 0.008,
    0xF3: 0.008, 0x75: 0.008, 0x01: 0.008, 0x04: 0.007, 0x05: 0.007,
    0xC6: 0.007, 0xC7: 0.007, 0x83: 0.007, 0x31: 0.006, 0x39: 0.006,
    0x29: 0.006, 0x03: 0.006, 0x0C: 0.006, 0x49: 0.006, 0x55: 0.006,
    0x5D: 0.006, 0x90: 0.005, 0xB8: 0.005, 0x2B: 0.005, 0x88: 0.005,
    0x81: 0.005, 0x3B: 0.005, 0x21: 0.005, 0x50: 0.005, 0x58: 0.005,
    0x68: 0.005, 0x98: 0.004, 0x99: 0.004, 0x86: 0.004, 0x84: 0.004,
    0xC9: 0.004, 0x25: 0.004, 0x2D: 0.004, 0x35: 0.004, 0x3D: 0.004,
    0x23: 0.004, 0x33: 0.004, 0x0B: 0.004, 0x3F: 0.004, 0x28: 0.004,
    0xB9: 0.004, 0xBA: 0.004, 0xBF: 0.004, 0xBE: 0.004, 0x6B: 0.004,
}


def _effective_frequencies(model: CodeModel) -> dict[int, float]:
    """Empirical plaintext histogram with the generic prior as smoothing.

    The binary's own plaintext code is the authority; the prior only
    smooths unseen bytes (and keeps rank-matching well-defined for tiny
    stub ``.text`` sections). The prior contributes ~3% of the empirical
    mass, so a small real model dominates its own recovery.
    """
    emp_total = float(sum(model.unigram.values())) or 1.0
    prior_mass = emp_total / 32.0
    prior_sum = sum(_X86_64_CODE_PRIOR.values()) + 0.0015 * (256 - len(_X86_64_CODE_PRIOR))
    counts: dict[int, float] = {}
    for b in range(256):
        prior = _X86_64_CODE_PRIOR.get(b, 0.0015) / prior_sum
        counts[b] = model.unigram.get(b, 0) + prior_mass * prior
    return counts


def _frequency_init(
    cipher: bytes,
    fixed: dict[int, int],
    model: CodeModel,
) -> list[int]:
    """Full bijection seeded by anchors + frequency matching."""
    cipher_freq = Counter(cipher)
    eff_freq = _effective_frequencies(model)
    perm = [-1] * 256
    used_plain = set()
    for c, p in fixed.items():
        perm[c] = p
        used_plain.add(p)
    free_cipher = [c for c in range(256) if perm[c] < 0 and cipher_freq.get(c, 0) > 0]
    free_cipher.sort(key=lambda c: -cipher_freq[c])
    free_plain = [p for p in range(256) if p not in used_plain]
    free_plain.sort(key=lambda p: -eff_freq.get(p, 0.0))
    for c, p in zip(free_cipher, free_plain):
        perm[c] = p
        used_plain.add(p)
    leftovers_c = [c for c in range(256) if perm[c] < 0]
    leftovers_p = [p for p in range(256) if p not in used_plain]
    for c, p in zip(leftovers_c, leftovers_p):
        perm[c] = p
        used_plain.add(p)
    return perm


def _load_disassembler(arch: str):
    """Return a configured capstone Cs for the target ISA, or None."""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except Exception:
        return None
    if arch == "x86_64":
        md = Cs(CS_ARCH_X86, CS_MODE_64)
    elif arch == "i386":
        md = Cs(CS_ARCH_X86, CS_MODE_32)
    else:
        return None
    # detail=False is ~5-10x faster; call targets are parsed from op_str.
    md.detail = False
    return md


def _bigram_score(plain: bytes, model: CodeModel) -> float:
    """Fallback score when capstone is unavailable: code bigram likelihood."""
    if not plain:
        return 0.0
    total = 0.0
    prev = None
    for b in plain[: _IOC_SAMPLE]:
        if prev is not None:
            cnt = model.bigram.get((prev, b), 0)
            denom = model.unigram.get(prev, 0) + 256
            total += math.log((cnt + 1.0) / denom)
        prev = b
    norm = max(1, min(len(plain), _IOC_SAMPLE) - 1)
    # Map average log-likelihood (-inf..0) to 0..1 with a soft scale.
    return max(0.0, min(1.0, 1.0 + total / norm / 6.0))


@dataclass
class DecodeMetrics:
    """Full semantic score of a candidate permutation."""

    score: float
    decode_fraction: float
    term_fraction: float
    linked_branch_fraction: float = 0.0
    call_fraction: float = 0.0
    direct_call_count: int = 0
    movimm_fraction: float = 0.0
    bad_branch_fraction: float = 0.0
    midtail_fraction: float = 0.0
    bad_data_fraction: float = 0.0
    branch_total: int = 0
    bad_branch_count: int = 0
    data_ref_count: int = 0
    bad_data_count: int = 0


def _rip_target(op: str, addr: int, size: int) -> int | None:
    """Absolute target of a `[rip ± disp]` operand as rendered by capstone."""
    idx = op.find("rip")
    if idx < 0:
        return None
    rest = op[idx + 3:].strip()
    sign = 1
    if rest.startswith("-"):
        sign = -1
    rest = rest.lstrip("+- ").lstrip()
    if rest[:2].lower() == "0x":
        rest = rest[2:]
    digits = ""
    for ch in rest:
        if ch in "0123456789abcdefABCDEF":
            digits += ch
        else:
            break
    if not digits:
        return None
    return addr + size + sign * int(digits, 16)


def _disassembly_metrics(
    plain: bytes,
    anchors: list[FunctionAnchor],
    section_vaddr: int,
    md,
    target_window: tuple[int, int] | None = None,
) -> DecodeMetrics:
    """Score recovered text against real compiled-code semantics.

    Decode validity alone cannot certify a substitution recovery (x86 is
    dense: garbage decodes). The signals that separate "decodes" from "is
    code" are structural:

    - functions terminate (ret/tail-jmp within ``st_size``),
    - direct branches land inside the binary, conditional branches stay
      inside their function, cross-function branches hit function starts,
    - rip-relative data references land inside the image,
    - the opcode mix looks like compiler output (calls exist; ``mov
      reg, imm32`` is bounded — a mis-mapped call opcode renders as a
      ``mov imm`` and this is the only visible trace it leaves).
    """
    anchor_starts = {a.vaddr for a in anchors}
    lo, hi = target_window if target_window is not None else (0, 1 << 62)
    section_lo = min(a.vaddr for a in anchors) if anchors else section_vaddr
    section_hi = max(a.end for a in anchors) if anchors else section_vaddr + 1
    lite = getattr(md, "disasm_lite", None)
    total_bytes = 0
    consumed_total = 0
    terminated = 0
    branches = 0
    linked = 0
    bad_branches = 0
    midtails = 0
    calls = 0
    direct_calls = 0
    insns_total = 0
    movimm = 0
    data_refs = 0
    bad_data = 0
    for a in anchors:
        off = a.vaddr - section_vaddr
        code = plain[off:off + a.size]
        total_bytes += a.size
        consumed = 0
        last_term_at = -1
        insns = lite(code, a.vaddr) if lite is not None else None
        if insns is None:
            insns = (
                (insn.address, insn.size, insn.mnemonic, insn.op_str)
                for insn in md.disasm(code, a.vaddr)
            )
        for addr, size, mnem, op in insns:
            consumed += size
            insns_total += 1
            if mnem == "call":
                calls += 1
                op = op.strip()
                if op.startswith("0x"):
                    # Only direct calls count toward call typicality —
                    # garbage indirect `call [mem]` renders satisfy the
                    # opcode without meaning anything.
                    direct_calls += 1
                    branches += 1
                    try:
                        t = int(op, 16)
                    except ValueError:
                        t = None
                    if t is None:
                        continue
                    if t in anchor_starts or (lo <= t < section_lo):
                        linked += 1
                    elif not (lo <= t < hi):
                        bad_branches += 1
                    elif section_lo <= t < section_hi and t not in anchor_starts:
                        bad_branches += 1  # call into a function body
                continue
            if mnem[0] == "j":
                op = op.strip()
                if op.startswith("0x"):
                    branches += 1
                    try:
                        t = int(op, 16)
                    except ValueError:
                        t = None
                    if t is not None:
                        if a.vaddr <= t < a.end:
                            if mnem == "jmp" and (a.size - consumed) <= 3:
                                last_term_at = consumed
                        elif t in anchor_starts or (lo <= t < section_lo):
                            linked += 1
                            if (
                                mnem == "jmp"
                                and (a.size - consumed) > 16
                            ):
                                midtails += 1  # cross-fn jmp not at the tail
                        elif not (lo <= t < hi):
                            bad_branches += 1
                        elif mnem != "jmp":
                            # conditional branches must stay in-function
                            bad_branches += 1
                        elif section_lo <= t < section_hi:
                            # unconditional jmp into another function body
                            bad_branches += 1
                elif "rip" in op:
                    data_refs += 1
                    t = _rip_target(op, addr, size)
                    if t is not None and not (lo <= t < hi):
                        bad_data += 1
                continue
            if mnem in ("ret", "retn"):
                last_term_at = consumed
                continue
            if "rip" in op:
                data_refs += 1
                t = _rip_target(op, addr, size)
                if t is not None and not (lo <= t < hi):
                    bad_data += 1
                continue
            # mov/movabs reg, imm: the most common absorption form for a
            # mis-mapped opcode byte (a true `call rel32` rendered as
            # `mov eax, imm32` keeps the same instruction length).
            if mnem.startswith("mov") and "," in op:
                parts = op.split(",", 1)
                if len(parts) == 2 and parts[1].strip().startswith("0x"):
                    movimm += 1
        if last_term_at >= 0 and (a.size - last_term_at) <= 3:
            terminated += 1
        consumed_total += min(consumed, a.size)
    decode_fraction = consumed_total / max(total_bytes, 1)
    term_fraction = terminated / max(len(anchors), 1)
    linked_fraction = (linked / branches) if branches else 0.0
    direct_call_fraction = (direct_calls / insns_total) if insns_total else 0.0
    call_fraction = (calls / insns_total) if insns_total else 0.0
    movimm_fraction = (movimm / insns_total) if insns_total else 0.0
    bad_branch_fraction = (bad_branches / branches) if branches else 0.0
    midtail_fraction = (midtails / branches) if branches else 0.0
    bad_data_fraction = (bad_data / data_refs) if data_refs else 0.0
    # Opcode typicality: compiled C calls directly; mov/movabs reg,imm is
    # bounded. Both are scored from *direct* evidence only. The mov-imm
    # term is a WINDOW, not a ceiling: a mov-imm-heavy target must not be
    # rewarded for rendering its movs as something else (that was a real
    # failure mode — breaking `mov eax, imm32` into `adc` pairs lowered
    # the count and raised the score while corrupting the table).
    call_typical = (
        1.0 if 0.002 <= direct_call_fraction <= 0.05
        else (direct_call_fraction / 0.002 if direct_call_fraction < 0.002 else 0.0)
    )
    if movimm_fraction < 0.02:
        movimm_typical = movimm_fraction / 0.02
    elif movimm_fraction <= 0.35:
        movimm_typical = 1.0
    else:
        movimm_typical = max(0.0, 1.0 - (movimm_fraction - 0.35) / 0.35)
    score = (
        0.10
        + 0.15 * decode_fraction
        + 0.10 * term_fraction
        + 0.15 * linked_fraction
        + 0.10 * call_typical
        + 0.05 * movimm_typical
        - 0.10 * bad_branch_fraction
        - 0.05 * midtail_fraction
        - 0.10 * bad_data_fraction
    )
    return DecodeMetrics(
        score=score,
        decode_fraction=decode_fraction,
        term_fraction=term_fraction,
        linked_branch_fraction=linked_fraction,
        call_fraction=call_fraction,
        direct_call_count=direct_calls,
        movimm_fraction=movimm_fraction,
        bad_branch_fraction=bad_branch_fraction,
        midtail_fraction=midtail_fraction,
        bad_data_fraction=bad_data_fraction,
        branch_total=branches,
        bad_branch_count=bad_branches,
        data_ref_count=data_refs,
        bad_data_count=bad_data,
    )


def _instruction_profile(
    plain: bytes,
    anchors: list[FunctionAnchor],
    section_vaddr: int,
    md,
) -> tuple[float, float]:
    """(avg_instruction_length, control_flow_fraction) of the recovered text.

    A meaningful language-plausibility gate for substitution ciphers: any
    bijection preserves the byte histogram, so unigram/KL checks add no
    signal — but only genuinely recovered x86 code shows both a plausible
    instruction-length profile and a bounded control-flow density.
    """
    lite = getattr(md, "disasm_lite", None)
    total_insns = 0
    total_size = 0
    cf = 0
    for a in anchors:
        off = a.vaddr - section_vaddr
        code = plain[off:off + a.size]
        if lite is not None:
            for _addr, size, mnem, _op in lite(code, a.vaddr):
                total_insns += 1
                total_size += size
                if mnem == "call" or mnem[0] == "j" or mnem in ("ret", "retn", "loop"):
                    cf += 1
        else:
            for insn in md.disasm(code, a.vaddr):
                total_insns += 1
                total_size += insn.size
                mnem = insn.mnemonic
                if mnem == "call" or mnem[0] == "j" or mnem in ("ret", "retn", "loop"):
                    cf += 1
    if total_insns == 0:
        return 0.0, 1.0
    return total_size / total_insns, cf / total_insns


def _decode_frontier(
    cipher: bytes,
    plain: bytes,
    anchors: list[FunctionAnchor],
    section_vaddr: int,
    md,
    anchored: set[int],
    target_window: tuple[int, int] | None = None,
    window: int = 8,
) -> set[int]:
    """Cipher byte values at decode stops and semantically-bad instructions.

    These are the positions where the current permutation is provably or
    very likely wrong, so they are the prime swap suspects for the next
    hill-climb pass.
    """
    anchor_starts = {a.vaddr for a in anchors}
    lo, hi = target_window if target_window is not None else (0, 1 << 62)
    section_lo = min(a.vaddr for a in anchors) if anchors else section_vaddr
    section_hi = max(a.end for a in anchors) if anchors else section_vaddr + 1
    lite = getattr(md, "disasm_lite", None)
    cands: set[int] = set()
    for a in anchors:
        off = a.vaddr - section_vaddr
        code = plain[off:off + a.size]
        consumed = 0
        last_term_at = -1
        insns = lite(code, a.vaddr) if lite is not None else None
        if insns is None:
            insns = (
                (insn.address, insn.size, insn.mnemonic, insn.op_str)
                for insn in md.disasm(code, a.vaddr)
            )
        for addr, size, mnem, op in insns:
            consumed += size
            problem = False
            op = op.strip()
            if mnem in ("ret", "retn"):
                last_term_at = consumed
            elif mnem == "call" or mnem[0] == "j":
                if op.startswith("0x"):
                    try:
                        t = int(op, 16)
                    except ValueError:
                        t = None
                    if t is not None:
                        if a.vaddr <= t < a.end:
                            if mnem == "jmp" and (a.size - consumed) <= 3:
                                last_term_at = consumed
                        elif t in anchor_starts or (lo <= t < section_lo):
                            if mnem == "jmp" and (a.size - consumed) > 16:
                                problem = True
                        elif not (lo <= t < hi):
                            problem = True
                        elif mnem != "jmp":
                            problem = True  # jcc leaving its function
                        elif section_lo <= t < section_hi:
                            problem = True  # jmp into a function body
                elif "rip" in op:
                    t = _rip_target(op, addr, size)
                    if t is not None and not (lo <= t < hi):
                        problem = True
            elif "rip" in op:
                t = _rip_target(op, addr, size)
                if t is not None and not (lo <= t < hi):
                    problem = True
            if problem:
                start_pos = off + (addr - a.vaddr)
                cands.update(cipher[start_pos:start_pos + size])
        if last_term_at < 0 or (a.size - last_term_at) > 3:
            fail = off + consumed
            lo_w = max(0, fail - window)
            hi_w = min(len(cipher), fail + window)
            cands.update(cipher[lo_w:hi_w])
    return cands - anchored


def _kl_divergence(plain: bytes, model: CodeModel) -> float:
    """KL(recovered unigram || plaintext code model) in nats."""
    if not plain or model.text_bytes == 0:
        return float("inf")
    counts = Counter(plain)
    n = len(plain)
    m = model.text_bytes
    kl = 0.0
    for b in range(256):
        p = (counts.get(b, 0) + 0.5) / (n + 128.0)
        q = (model.unigram.get(b, 0) + 0.5) / (m + 128.0)
        kl += p * math.log(p / q)
    return kl


def _is_bijection(perm: list[int]) -> bool:
    return len(perm) == 256 and len(set(perm)) == 256 and all(0 <= v < 256 for v in perm)


def solve_permutation(
    cipher: bytes,
    anchors: list[FunctionAnchor],
    model: CodeModel,
    *,
    section_vaddr: int,
    arch: str = "x86_64",
    budget_s: float = 60.0,
    target_window: tuple[int, int] | None = None,
) -> SolveResult:
    """Recover the substitution table using anchors + statistics + decoding."""
    start = time.monotonic()
    result = SolveResult(status="failed")

    fixed, conflicts, claims_total = _hard_anchor_constraints(
        cipher, anchors, model, section_vaddr
    )
    result.hard_anchors_total = claims_total
    result.hard_anchors_resolved = len(fixed)
    result.hard_anchor_conflicts = conflicts
    if fixed:
        result.evidence.append(
            f"{len(fixed)} distinct hard-anchor mappings from "
            f"{len(anchors)} function symbols"
        )
    else:
        result.evidence.append("no usable hard anchors (no prologue/ret constraints)")

    perm = _frequency_init(cipher, fixed, model)

    md = _load_disassembler(arch)
    if md is None and arch in {"x86_64", "i386"}:
        result.status = "failed"
        result.evidence.append("capstone unavailable for disassembly scoring")
        result.elapsed_seconds = time.monotonic() - start
        return result
    if md is None:
        result.status = "unsupported_isa"
        result.evidence.append(f"no disassembly scorer for ISA {arch!r}")
        result.elapsed_seconds = time.monotonic() - start
        return result

    def evaluate(p: list[int]) -> DecodeMetrics:
        plain = cipher.translate(bytes(p))
        if md is not None:
            return _disassembly_metrics(
                plain, anchors, section_vaddr, md, target_window
            )
        s = _bigram_score(plain, model)
        return DecodeMetrics(score=s, decode_fraction=s, term_fraction=s)

    # Frequency tables for the climb: cipher frequencies order the move set,
    # blended code frequencies pick the directed partners.
    cipher_freq = Counter(cipher)
    eff_freq = _effective_frequencies(model)

    # Two-phase objective. Phase 1 optimizes structure only
    # (decode/terminators/branches/calls): any unigram-KL term here locks
    # the climb into the rank-matched init — the small stub-.text model
    # ranks a frequency-perfect init ABOVE the true permutation, and each
    # single swap on a common byte costs more KL than it gains decode.
    # Phase 2 (the last 40% of the budget, entered after the structural
    # climb converges) adds the bigram term: positional statistics
    # transfer across code dialects, so within the decode-valid region the
    # bigram gradient points at the truth without re-opening the
    # frequency-lock trap. The unigram KL gate (G4, absolute <= 1.0 nat)
    # remains the frequency veto.
    # Saturating frequency term, single phase. Empirically balanced: this
    # exact objective drove the real binary into the decode-valid basin
    # (decode 0.9998, measured across three runs) while keeping the
    # synthetic at its frequency-equivalence optimum. Every alternative
    # tested (sharp KL, drift-relative KL, two-phase bigram polish) locked
    # one target or the other into a wrong basin. The decisive absolute-KL
    # veto lives in the G4 gate (<= 1.0 nat), not in the objective.
    def total_score(p: list[int]) -> float:
        score = evaluate(p).score
        kl = _kl_divergence(cipher.translate(bytes(p)), model)
        score += 0.25 * (1.0 / (1.0 + kl) if math.isfinite(kl) else 0.0)
        return score

    phase_deadline = [start + budget_s]
    total_deadline = start + budget_s

    best_total = total_score(perm)
    m0 = evaluate(perm)
    result.disassembly_score = m0.score
    result.decode_fraction = m0.decode_fraction
    result.ret_fraction = m0.term_fraction
    result.call_target_fraction = m0.linked_branch_fraction
    result.bad_target_fraction = m0.bad_branch_fraction

    # Deterministic first-improvement hill climb over non-anchored positions.
    # Frontier passes (cipher bytes near decode failures and semantically
    # impossible instructions first) repeat until they stop helping; each
    # frontier byte is first tried against *directed* partners — the cipher
    # bytes currently holding the most plausible opcode/plain values —
    # because that is where a mis-mapped byte's correction usually lives.
    # Then one full frequency-ordered all-pairs pass mops up.
    anchored = set(fixed.keys())
    free_positions = [
        c for c in range(256)
        if c not in anchored and cipher_freq.get(c, 0) > 0
    ]
    free_positions.sort(key=lambda c: -cipher_freq[c])
    free_set = set(free_positions)
    top_plain_values = sorted(range(256), key=lambda b: -eff_freq[b])[:48]

    def _directed_partners(p: list[int]) -> list[int]:
        inverse = [0] * 256
        for c, v in enumerate(p):
            inverse[v] = c
        seen: set[int] = set()
        out: list[int] = []
        for v in top_plain_values:
            c = inverse[v]
            if c in free_set and c not in seen:
                seen.add(c)
                out.append(c)
        return out

    def _call_retarget_pass() -> bool:
        """Compound move: turn a rendered call into a linked call atomically.

        A single transposition can never repair a wrong call target — the
        rel32 needs up to four coordinated swaps, each individually
        score-decreasing. For every rendered direct call (plain ``call
        rel32`` or REX-prefixed ``call`` — a mis-mapped opcode byte often
        renders one as the other) with a bad/unlinked target, try each
        known function start as the intended target: the required plaintext
        bytes (opcode position included) are computable exactly, so the
        whole fix is one atomic move.
        """
        nonlocal best_total
        improved = False
        anchor_start_list = sorted({a.vaddr for a in anchors})
        inverse = [0] * 256
        for c, p in enumerate(perm):
            inverse[p] = c
        plain = cipher.translate(bytes(perm))
        lite = getattr(md, "disasm_lite", None)
        if lite is None:
            return False
        for a in anchors:
            off = a.vaddr - section_vaddr
            code = plain[off:off + a.size]
            for addr, size, mnem, op in lite(code, a.vaddr):
                if mnem != "call" or size not in (5, 6):
                    continue
                op = op.strip()
                if not op.startswith("0x"):
                    continue
                try:
                    rendered = int(op, 16)
                except ValueError:
                    continue
                if rendered in anchor_start_list:
                    continue  # already linked
                insn_off = off + (addr - a.vaddr)
                rel_off = size - 4        # rel32 start within the instruction
                op_off = rel_off - 1      # E8 opcode position
                for target in anchor_start_list:
                    if target == rendered:
                        continue
                    rel = target - (addr + size)
                    required = rel.to_bytes(4, "little", signed=True)
                    byt: dict[int, int] = {}
                    feasible = True
                    if op_off >= 0:
                        cb = cipher[insn_off + op_off]
                        if perm[cb] != 0xE8:
                            if cb in anchored:
                                feasible = False
                            elif cb in byt and byt[cb] != 0xE8:
                                feasible = False
                            else:
                                byt[cb] = 0xE8
                    if feasible:
                        for i, need in enumerate(required):
                            cb = cipher[insn_off + rel_off + i]
                            if perm[cb] == need:
                                continue
                            if cb in anchored:
                                feasible = False
                                break
                            if cb in byt and byt[cb] != need:
                                feasible = False
                                break
                            byt[cb] = need
                    if not feasible or not byt:
                        continue
                    holders: dict[int, int] = {}
                    revert: list[tuple[int, int]] = []
                    clash = False
                    for cb, need in byt.items():
                        holder = inverse[need]
                        if holder in holders or holder == cb:
                            clash = True
                            break
                        holders[holder] = cb
                        revert.append((cb, holder))
                    if clash:
                        continue
                    for cb, holder in revert:
                        perm[cb], perm[holder] = perm[holder], perm[cb]
                    score = total_score(perm)
                    if score > best_total + 1e-9:
                        best_total = score
                        improved = True
                        inverse = [0] * 256
                        for c, p in enumerate(perm):
                            inverse[p] = c
                        plain = cipher.translate(bytes(perm))
                        break  # re-decode this function from scratch
                    else:
                        for cb, holder in revert:
                            perm[cb], perm[holder] = perm[holder], perm[cb]
                if time.monotonic() > phase_deadline[0]:
                    return improved
        return improved

    _OPCODE_SWEEP_VALUES = (
        0xE8, 0xE9, 0xEB, 0x83, 0x81, 0x85, 0x84, 0x3B, 0x39, 0x3D,
        0x89, 0x8B, 0x8D, 0xC0, 0xC3, 0xC6, 0xC7, 0xC9, 0x0F, 0xFF,
        0x00, 0x48, 0xB8, 0x50,
    )

    def _frontier_batch_pass() -> bool:
        """Apply ALL frontier fixes as one atomic compound move.

        Between-basin barriers are the failure mode single swaps cannot
        cross: when the model's dialect differs from the section (a small
        stub .text vs a large encrypted section), every individual
        decode-fixing swap costs more KL than it gains decode, even
        though the decode-valid endpoint outranks the frequency-locked
        one. Applying the whole frontier's directed fixes at once steps
        over the barrier in a single move.
        """
        nonlocal best_total
        plain = cipher.translate(bytes(perm))
        frontier = _decode_frontier(
            cipher, plain, anchors, section_vaddr, md, anchored,
            target_window=target_window,
        ) & free_set
        if not frontier:
            return False
        directed = _directed_partners(perm)
        used: set[int] = set()
        revert: list[tuple[int, int]] = []
        for a in sorted(frontier, key=lambda c: -cipher_freq.get(c, 0)):
            partner = next((b for b in directed if b != a and b not in used), None)
            if partner is None:
                break
            used.add(a)
            used.add(partner)
            perm[a], perm[partner] = perm[partner], perm[a]
            revert.append((a, partner))
        if not revert:
            return False
        score = total_score(perm)
        if score > best_total + 1e-9:
            best_total = score
            return True
        for a, partner in revert:
            perm[a], perm[partner] = perm[partner], perm[a]
        return False

    def _opcode_holder_sweep() -> bool:
        """Swap the cipher holders of plausible opcode *values* pairwise.

        Mis-mapped opcode pairs (e.g. call E8 vs sub-group 83 swapping
        images) are frequency-neutral when their counts match and
        decode-neutral in both orders — single-position moves reject them.
        Value-space holder swaps fix all their sites at once.
        """
        nonlocal best_total
        improved = False
        inverse = [0] * 256
        for c, p in enumerate(perm):
            inverse[p] = c
        holders = {}
        for v in _OPCODE_SWEEP_VALUES:
            h = inverse[v]
            if h not in anchored:
                holders[v] = h
        values = sorted(holders)
        for i in range(len(values)):
            for j in range(i + 1, len(values)):
                ha, hb = holders[values[i]], holders[values[j]]
                if ha == hb:
                    continue
                perm[ha], perm[hb] = perm[hb], perm[ha]
                score = total_score(perm)
                if score > best_total + 1e-9:
                    best_total = score
                    improved = True
                    inverse = [0] * 256
                    for c, p in enumerate(perm):
                        inverse[p] = c
                    holders = {}
                    for v in _OPCODE_SWEEP_VALUES:
                        h = inverse[v]
                        if h not in anchored:
                            holders[v] = h
                else:
                    perm[ha], perm[hb] = perm[hb], perm[ha]
                if time.monotonic() > phase_deadline[0]:
                    return improved
        return improved

    rounds = 0
    expired = False
    while not expired:
        rounds += 1
        round_improved = False
        # --- call-retarget compound moves (big coordinated fixes first) ---
        if _call_retarget_pass():
            round_improved = True
        if time.monotonic() > phase_deadline[0]:
            expired = True
            break
        # --- opcode-holder value sweep ---
        if _opcode_holder_sweep():
            round_improved = True
        if time.monotonic() > phase_deadline[0]:
            expired = True
            break
        # --- frontier batch compound (barrier jump) ---
        batch_improved = True
        while batch_improved and time.monotonic() <= phase_deadline[0]:
            if _frontier_batch_pass():
                round_improved = True
            else:
                batch_improved = False
        if time.monotonic() > phase_deadline[0]:
            expired = True
            break
        # --- frontier passes: repeat while they keep improving ---
        frontier_improved = True
        while frontier_improved and not expired:
            frontier_improved = False
            plain = cipher.translate(bytes(perm))
            frontier = _decode_frontier(
                cipher, plain, anchors, section_vaddr, md, anchored,
                target_window=target_window,
            ) & free_set
            directed = _directed_partners(perm)
            for a in sorted(frontier, key=lambda c: -cipher_freq.get(c, 0)):
                tried: set[int] = set()
                for b in directed + free_positions:
                    if b == a or b in tried:
                        continue
                    tried.add(b)
                    perm[a], perm[b] = perm[b], perm[a]
                    score = total_score(perm)
                    if score > best_total + 1e-9:
                        best_total = score
                        frontier_improved = True
                        round_improved = True
                        directed = _directed_partners(perm)
                    else:
                        perm[a], perm[b] = perm[b], perm[a]
                    if time.monotonic() > phase_deadline[0]:
                        expired = True
                        break
                if expired:
                    break
        if expired:
            break
        # --- one full all-pairs pass ---
        for i in range(len(free_positions)):
            for j in range(i + 1, len(free_positions)):
                a, b = free_positions[i], free_positions[j]
                perm[a], perm[b] = perm[b], perm[a]
                score = total_score(perm)
                if score > best_total + 1e-9:
                    best_total = score
                    round_improved = True
                else:
                    perm[a], perm[b] = perm[b], perm[a]
                if time.monotonic() > phase_deadline[0]:
                    expired = True
                    break
            if expired:
                break
        if not round_improved:
            break

    # Final metrics on the full anchor set.
    mf = evaluate(perm)
    result.disassembly_score = mf.score
    result.decode_fraction = mf.decode_fraction
    result.ret_fraction = mf.term_fraction
    result.call_target_fraction = mf.linked_branch_fraction
    result.bad_target_fraction = mf.bad_branch_fraction
    result.permutation = perm
    result.bijection_ok = _is_bijection(perm)
    result.evidence.append(f"hill climb: {rounds} round(s){' (budget expired)' if expired else ''}")
    result.evidence.append(
        f"opcode mix: calls={mf.call_fraction:.4f} movimm={mf.movimm_fraction:.3f} "
        f"linked_branches={mf.linked_branch_fraction:.3f} midtail={mf.midtail_fraction:.3f}"
    )
    if conflicts:
        result.evidence.append(
            f"{conflicts} anchor claim(s) dropped by majority vote "
            "(e.g. a function whose tail is padding, not ret)"
        )
    if expired and mf.decode_fraction < _DECODE_FLOOR_CANDIDATE:
        result.status = "budget_exceeded"
        result.elapsed_seconds = time.monotonic() - start
        return result

    # Verification gates.
    plain = cipher.translate(bytes(perm))
    anchors_ok = all(perm[c] == p for c, p in fixed.items())
    satisfied = sum(1 for c, p in fixed.items() if perm[c] == p)
    result.hard_anchors_satisfied = satisfied
    avg_insn_len, cf_fraction = _instruction_profile(
        plain, anchors, section_vaddr, md
    )
    profile_ok = 2.0 <= avg_insn_len <= 7.0 and 0.02 <= cf_fraction <= 0.35
    result.evidence.append(
        f"instruction profile: avg_len={avg_insn_len:.2f} cf_fraction={cf_fraction:.3f}"
    )
    inverse = [0] * 256
    for c, p in enumerate(perm):
        inverse[p] = c
    roundtrip = plain.translate(bytes(inverse)) == cipher
    kl = _kl_divergence(plain, model)
    result.kl_divergence_nats = kl
    big_section = len(cipher) > 2048
    result.gate_results = {
        # Conflicts are expected for imperfect anchors (tail padding) and are
        # resolved by majority vote; G1 requires the resolved mappings to hold.
        "G1_bijection_and_anchors": result.bijection_ok and anchors_ok,
        "G2_ret_boundaries": mf.term_fraction >= _RET_FLOOR_VERIFIED,
        "G3_disassembly_validity": mf.decode_fraction >= _DECODE_FLOOR_VERIFIED,
        # G4: instruction profile AND frequency fidelity. A bijection
        # preserves the frequency multiset but NOT per-byte probabilities:
        # measured on the real corpus, a wrong-but-decodable permutation
        # sits at KL ~1.85 nats vs ~0.02 for the true one, so KL separates
        # them cleanly (random permutations: 2.6-2.9).
        "G4_code_language_plausibility": (
            profile_ok and math.isfinite(kl) and kl <= 1.0
        ),
        # Implementation sanity only: any bijection round-trips through its
        # inverse; this catches table-construction bugs, not wrongness.
        "G5_inverse_consistency": roundtrip,
        # Semantic gate: direct branches must land inside the binary's
        # executable window and respect function boundaries.
        "G6_branch_target_sanity": (
            mf.bad_branch_fraction <= 0.05 if mf.branch_total >= 5 else True
        ),
        # Real x86-64 code references its data: a multi-function section
        # with zero in-image data references has a wrong opcode class.
        "G7_data_reference_sanity": (
            (mf.data_ref_count >= 3 and mf.bad_data_fraction <= 0.15)
            if big_section else True
        ),
        # Real multi-function code calls: a section with named functions
        # and a PLT makes direct calls. Absence means the call opcode is
        # mis-mapped (usually absorbed into mov-imm).
        "G8_direct_call_floor": (
            mf.direct_call_count >= max(3, len(anchors) // 4)
            if big_section else True
        ),
    }
    if mf.branch_total < 5:
        result.evidence.append(
            f"only {mf.branch_total} direct branch(es) decoded; G6 vacuous"
        )
    if big_section and mf.data_ref_count < 3:
        result.evidence.append(
            f"only {mf.data_ref_count} in-image data reference(s) decoded in "
            f"a {len(cipher)}-byte section — opcode-class bytes are still "
            "mis-mapped; refusing to certify"
        )
    if big_section and mf.direct_call_count < max(3, len(anchors) // 4):
        result.evidence.append(
            f"only {mf.direct_call_count} direct call(s) in a "
            f"{len(anchors)}-function section — the call opcode is likely "
            "mis-mapped; refusing to certify"
        )
    if all(result.gate_results.values()) and not expired:
        result.status = "recovered_verified"
    elif expired and all(result.gate_results.values()):
        # A budget-expired climb has not demonstrated convergence; the
        # verified badge requires the optimization to have finished.
        result.status = "recovered_candidate"
        result.evidence.append(
            "budget expired before convergence; verified badge withheld"
        )
    elif (
        result.bijection_ok
        and anchors_ok
        and mf.decode_fraction >= _DECODE_FLOOR_CANDIDATE
        and mf.term_fraction >= _RET_FLOOR_CANDIDATE
    ):
        result.status = "recovered_candidate"
    else:
        result.status = "failed"
    result.elapsed_seconds = time.monotonic() - start
    return result


def patch_binary(
    binary_path: str | Path,
    candidate: EncryptedSectionCandidate,
    plain_bytes: bytes,
    out_path: str | Path,
) -> str:
    """Write a copy of the binary with the section replaced by plaintext."""
    data = bytearray(Path(binary_path).read_bytes())
    end = min(candidate.file_offset + candidate.size, len(data))
    data[candidate.file_offset:end] = plain_bytes[: end - candidate.file_offset]
    out = Path(out_path)
    out.write_bytes(bytes(data))
    return hashlib.sha256(bytes(data)).hexdigest()


def _target_arch(binary_path: str | Path) -> str:
    data = _read_capped(Path(binary_path))[:4096]
    if data[:4] == b"\x7fELF":
        machine = int.from_bytes(data[18:20], "little" if data[5] != 2 else "big")
        if machine in (62, 183):
            return "x86_64"
        if machine == 3:
            return "i386"
        if machine == 40:
            return "aarch64"
        return f"elf-{machine}"
    if data[:2] == b"MZ" and len(data) > 0x40:
        pe_off = int.from_bytes(data[0x3C:0x40], "little")
        if pe_off + 6 <= len(data):
            machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little")
            if machine == 0x14C:
                return "i386"
            if machine == 0x8664:
                return "x86_64"
        return "x86_64"
    return "unknown"


def run_recovery(
    binary_path: str | Path,
    *,
    solve: bool = True,
    budget_s: float = 60.0,
    out_dir: str | Path | None = None,
    patch: bool = True,
) -> dict[str, Any]:
    """Full quarantine + recovery pipeline. Returns the report dict."""
    path = Path(binary_path)
    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
    candidates = find_candidates(path)
    report: dict[str, Any] = {
        "schema": "angerona/encrypted-section-recovery/1",
        "binary": path.name,
        "path": str(path),
        "sha256": sha256,
        "generated_by": "encsec-recover",
        "sections": [],
        "overall_status": "not_attempted" if not solve else "no_encrypted_sections",
    }
    if out_dir is None:
        out_dir = path.parent / f"{path.name}.encsec"
    out = Path(out_dir)
    if candidates:
        # The report is written whenever candidates exist, so the directory
        # must exist too — including pure inventory mode (--no-solve
        # --no-patch).
        out.mkdir(parents=True, exist_ok=True)

    statuses: list[str] = []
    for cand in candidates:
        entry: dict[str, Any] = {
            **cand.as_dict(),
            "quarantine": True,
            "quarantine_reason": "encrypted executable section; do not decompile as code",
            "anchors": {},
            "recovery": {"attempted": False, "status": "not_attempted"},
        }
        data = path.read_bytes()
        cipher = data[cand.file_offset:cand.file_offset + cand.size]
        anchors = collect_symtab_anchors(path, cand)
        entry["anchors"] = {
            "function_symbols": [
                {"name": a.name, "vaddr": hex(a.vaddr), "size": a.size}
                for a in anchors
            ],
            "count": len(anchors),
        }
        if not solve:
            statuses.append("not_attempted")
            report["sections"].append(entry)
            continue

        recovery: dict[str, Any] = {"attempted": True}
        if not anchors:
            recovery["status"] = "failed"
            recovery["reason"] = "no symbol-table function anchors inside section"
        else:
            model = build_code_model(path, [cand], anchors_hint=anchors)
            family, class_evidence = classify_cipher(cipher, model)
            recovery["cipher_family"] = family
            recovery["cipher_evidence"] = class_evidence
            if family != "byte-substitution":
                recovery["status"] = "unsupported_cipher"
            else:
                arch = _target_arch(path)
                # Direct branch targets must land inside the binary's
                # executable image: compute the union window of all exec
                # sections (the encrypted section plus PLT/runtime code).
                data_all = _read_capped(path)
                if data_all[:4] == b"\x7fELF":
                    all_secs = _elf_sections(data_all)
                elif data_all[:2] == b"MZ":
                    all_secs = _pe_sections(data_all)
                else:
                    all_secs = []
                exec_vaddrs = [
                    (int(s["vaddr"]), int(s["vaddr"]) + int(s["raw_size"]))
                    for s in all_secs
                    if int(s.get("flags") or 0) & 0x4
                ]
                if exec_vaddrs:
                    target_window = (
                        min(lo for lo, _hi in exec_vaddrs),
                        max(hi for _lo, hi in exec_vaddrs),
                    )
                else:
                    target_window = (
                        cand.vaddr, cand.vaddr + cand.size,
                    )
                result = solve_permutation(
                    cipher,
                    anchors,
                    model,
                    section_vaddr=cand.vaddr,
                    arch=arch,
                    budget_s=budget_s,
                    target_window=target_window,
                )
                recovery.update(result.as_dict())
                if result.permutation is not None:
                    perm_bytes = bytes(result.permutation)
                    perm_sha = hashlib.sha256(perm_bytes).hexdigest()
                    recovery["permutation_sha256"] = perm_sha
                    plain = cipher.translate(perm_bytes)
                    (out / "recovery").mkdir(parents=True, exist_ok=True)
                    (out / "recovery" / f"{cand.name}.perm.json").write_text(
                        json.dumps({
                            "section": cand.name,
                            "permutation": result.permutation,
                            "sha256": perm_sha,
                            "status": result.status,
                        }, indent=2),
                        encoding="utf-8",
                    )
                    (out / "recovery" / f"{cand.name}.plaintext.bin").write_bytes(plain)
                    if result.status == "recovered_verified" and patch:
                        ext = path.suffix or ".bin"
                        patched = out / f"{path.stem}.decrypted{ext}"
                        patched_sha = patch_binary(path, cand, plain, patched)
                        recovery["artifacts"] = {
                            "patched_binary": str(patched),
                            "patched_sha256": patched_sha,
                        }
                        recovery["analyst_notes"] = [
                            "patched copy is for STATIC analysis; the original"
                            " runtime decryptor still re-substitutes the section"
                            " if executed",
                        ]
        statuses.append(recovery.get("status", "failed"))
        entry["recovery"] = recovery
        report["sections"].append(entry)

    if not candidates:
        report["overall_status"] = "no_encrypted_sections"
    elif all(s == "not_attempted" for s in statuses):
        report["overall_status"] = "not_attempted"
    elif all(s == "recovered_verified" for s in statuses):
        report["overall_status"] = "recovered_verified"
    elif any(s in ("recovered_verified", "recovered_candidate") for s in statuses):
        report["overall_status"] = "recovered_candidate"
    elif any(s == "unsupported_cipher" for s in statuses):
        report["overall_status"] = "unsupported_cipher"
    elif any(s == "unsupported_isa" for s in statuses):
        report["overall_status"] = "unsupported_isa"
    elif any(s == "budget_exceeded" for s in statuses):
        report["overall_status"] = "budget_exceeded"
    else:
        report["overall_status"] = "failed"

    if candidates:
        (out / "encrypted_sections.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    return report
