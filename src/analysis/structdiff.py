"""Native multi-signal compiled-binary structural diff engine (Angerona StructDiff).

Compares real compiled machine code of an original binary (stripped or unstripped)
against a recompiled binary produced from AI-reconstructed source code.

Unlike brittle text diffs, StructDiff disassembles the actual compiled machine
instructions of both binaries (via Capstone + pyelftools, with objdump fallback)
and scores five independent binary-level structural families:

  1. ``cfg``        — basic blocks, edges, cyclomatic complexity, loop back-edges,
                      and 1-hop Weisfeiler-Lehman basic-block multiset similarity.
  2. ``mnemonics``  — architecture-normalized semantic opcode class bigrams +
                      instruction-count balance.
  3. ``calls``      — external API / PLT call targets and internal call counts.
  4. ``constants``  — non-trivial immediate integer constants referenced in code.
  5. ``strings``    — resolved ``.rodata`` / data-section string literal references.

When Google BinDiff + BinExport is installed and ready, ``unified_structural_diff``
runs BOTH Google BinDiff and Native StructDiff for dual-oracle verification. When
Google BinDiff is unavailable (or version-incompatible with a newer Ghidra), Native
StructDiff runs directly on the compiled binaries and explicitly labels its backend
as ``native_structdiff`` so provenance is always transparent.
"""

from __future__ import annotations

import io
import math
import re
import shutil
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..subprocess_observability import observed_run


_HEX_ADDR_RE = re.compile(r"(?:0x)?([0-9a-fA-F]+)")
_IMM_RE = re.compile(r"(?<![A-Za-z0-9_])(-?0x[0-9a-fA-F]+|-?\d+)(?![A-Za-z0-9_])")
_CALL_NAME_RE = re.compile(r"<([A-Za-z0-9_@.\-]+)>")
_RIP_DISP_RE = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.I)

# Boilerplate CRT/runtime functions ignored during whole-binary matching
_CRT_BOILERPLATE = frozenset({
    "_start", "_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
    "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
    "frame_dummy", "_dl_relocate_static_pie", "__libc_start_main",
    "__cxa_finalize", "__stack_chk_fail",
})

# Small offsets/indices that mostly reflect stack layout noise rather than logic
_TRIVIAL_CONSTANTS = frozenset({-1, 0, 1, 2, 3, 4, 8, 16, 24, 32, 48, 64})

# Architecture-neutral semantic opcode classification (x86/x64 + ARM64 + ARM)
_BRANCH_COND = frozenset({
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe",
    "js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
    "b.eq", "b.ne", "b.lt", "b.le", "b.gt", "b.ge", "b.lo", "b.ls", "b.hi", "b.hs",
    "cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "blt", "bge", "ble", "bgt",
})
_BRANCH_UNCOND = frozenset({"jmp", "jmpq", "b", "br"})
_CALL_OPS = frozenset({"call", "callq", "bl", "blr", "blx"})
_RET_OPS = frozenset({"ret", "retq", "retn", "bx", "eret"})
_CMP_OPS = frozenset({"cmp", "test", "ucomisd", "ucomiss", "comisd", "comiss", "cmn", "tst", "fcmp"})
_ARITH_OPS = frozenset({
    "add", "sub", "imul", "mul", "idiv", "div", "inc", "dec", "neg", "adc", "sbb",
    "adds", "subs", "madd", "msub", "sdiv", "udiv", "addss", "addsd", "subss", "subsd",
    "mulss", "mulsd", "divss", "divsd", "fadd", "fsub", "fmul", "fdiv",
})
_LOGIC_OPS = frozenset({"and", "or", "xor", "not", "ands", "orr", "eor", "mvn", "bic", "pxor", "xorps", "xorpd"})
_SHIFT_OPS = frozenset({
    "shl", "shr", "sal", "sar", "rol", "ror", "lsl", "lsr", "asr",
    "shld", "shrd", "ubfm", "sbfm", "extr",
})
_STACK_OPS = frozenset({"push", "pop", "pushq", "popq", "leave", "enter", "stp", "ldp"})
_NOP_OPS = frozenset({"nop", "endbr64", "endbr32", "hint", "bti", "pacibsp", "autibsp", "ud2", "int3"})
_MOV_OPS = frozenset({
    "mov", "movabs", "movzx", "movsx", "movsxd", "movq", "movd", "movaps", "movups",
    "movdqa", "movdqu", "movss", "movsd", "lea", "cmove", "cmovne", "cmovg", "cmovl",
    "cmovge", "cmovle", "cmova", "cmovb", "cmovae", "cmovbe", "adrp", "adr", "movz",
    "movk", "movn", "csel", "cset", "sxtw", "uxtw", "cdqe", "cqo", "cdq", "cltq",
})
_LOAD_OPS = frozenset({"ldr", "ldrb", "ldrh", "ldrsw", "ldrsh", "ldrsb", "ldur"})
_STORE_OPS = frozenset({"str", "strb", "strh", "stur"})


def _semantic_class(mnemonic: str, op_str: str) -> str:
    mn = mnemonic.strip().lower()
    if mn in _NOP_OPS:
        return "NOP"
    if mn in _CALL_OPS:
        return "CALL"
    if mn in _RET_OPS:
        return "RET"
    if mn in _BRANCH_COND:
        return "JCC"
    if mn in _BRANCH_UNCOND:
        return "JMP"
    if mn in _CMP_OPS:
        return "CMP"
    if mn in _ARITH_OPS:
        return "ARITH"
    if mn in _LOGIC_OPS:
        return "LOGIC"
    if mn in _SHIFT_OPS:
        return "SHIFT"
    if mn in _STACK_OPS:
        return "STACK"
    if mn in _LOAD_OPS:
        return "LOAD"
    if mn in _STORE_OPS:
        return "STORE"
    if mn in _MOV_OPS:
        if mn == "lea":
            return "LEA"
        if "[" in op_str:
            parts = op_str.split(",", 1)
            if parts and "[" in parts[0]:
                return "STORE"
            return "LOAD"
        return "MOV"
    if mn.startswith("set"):
        return "SETCC"
    if mn.startswith("cmov"):
        return "CMOV"
    return "OTHER"


@dataclass(frozen=True)
class DisasmInstr:
    address: int
    size: int
    mnemonic: str
    op_str: str
    target_addr: int | None = None
    target_name: str = ""


@dataclass
class FunctionFingerprint:
    """Binary-level structural fingerprint of one compiled function."""

    name: str
    address: int
    size: int
    instruction_count: int = 0
    basic_blocks: int = 0
    edges: int = 0
    loops: int = 0
    cyclomatic_complexity: int = 1
    wl_block_sigs: Counter = field(default_factory=Counter)
    semantic_stream: list[str] = field(default_factory=list)
    semantic_bigrams: Counter = field(default_factory=Counter)
    external_calls: Counter = field(default_factory=Counter)
    internal_call_count: int = 0
    constants: set[int] = field(default_factory=set)
    strings: set[str] = field(default_factory=set)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": hex(self.address),
            "size": self.size,
            "instruction_count": self.instruction_count,
            "basic_blocks": self.basic_blocks,
            "edges": self.edges,
            "loops": self.loops,
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "external_calls": dict(self.external_calls),
            "internal_call_count": self.internal_call_count,
            "constants": sorted(hex(c) for c in self.constants)[:32],
            "strings": sorted(self.strings)[:32],
        }


@dataclass
class FunctionDiffResult:
    """Detailed multi-family structural diff between an original & recompiled function."""

    original_name: str
    original_address: int
    recompiled_name: str
    recompiled_address: int
    similarity: float
    verified: bool
    threshold: float
    backend: str = "native_structdiff"
    family_scores: dict[str, float] = field(default_factory=dict)
    consensus_families: list[str] = field(default_factory=list)
    consensus_ratio: float = 0.0
    diagnostics: list[str] = field(default_factory=list)
    original_stats: dict[str, Any] = field(default_factory=dict)
    recompiled_stats: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "original_name": self.original_name,
            "original_address": hex(self.original_address),
            "recompiled_name": self.recompiled_name,
            "recompiled_address": hex(self.recompiled_address),
            "similarity": round(self.similarity, 4),
            "verified": self.verified,
            "threshold": self.threshold,
            "backend": self.backend,
            "family_scores": {k: round(v, 4) for k, v in self.family_scores.items()},
            "consensus_families": list(self.consensus_families),
            "consensus_ratio": round(self.consensus_ratio, 4),
            "diagnostics": list(self.diagnostics),
            "original_stats": self.original_stats,
            "recompiled_stats": self.recompiled_stats,
        }


def _parse_int(token: str) -> int | None:
    s = str(token or "").strip()
    if not s:
        return None
    try:
        if s.startswith(("0x", "0X", "-0x", "-0X")):
            return int(s, 16)
        # Ghidra REDump emits bare hex addresses like "00401176" or "00101189"
        if re.fullmatch(r"[0-9a-fA-F]+", s) and (
            (len(s) >= 6 and s.startswith("0")) or any(c in "abcdefABCDEF" for c in s)
        ):
            return int(s, 16)
        return int(s, 0)
    except (ValueError, TypeError):
        return None


def _read_cstring(blob: bytes, offset: int, max_len: int = 128) -> str | None:
    if offset < 0 or offset >= len(blob):
        return None
    end = blob.find(b"\x00", offset, min(len(blob), offset + max_len))
    if end == -1:
        end = min(len(blob), offset + max_len)
    raw = blob[offset:end]
    if len(raw) < 2:
        return None
    if not all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return None
    return raw.decode("ascii", errors="ignore").strip()


def _normalize_call_symbol(raw_name: str) -> str:
    name = raw_name.strip()
    for suffix in ("@plt", "@PLT", "@@GLIBC_2.2.5", "@@GLIBC_2.34", "@@GLIBC_2.17"):
        if suffix in name:
            name = name.split(suffix, 1)[0]
    if "@" in name:
        name = name.split("@", 1)[0]
    # Normalize compiler fortified aliases so __strcpy_chk matches strcpy cleanly
    fortified = re.fullmatch(r"__([a-z0-9_]+)_chk", name)
    if fortified:
        return fortified.group(1)
    # Normalize puts/printf family only lightly — keep exact libc symbol otherwise
    return name


def _load_elf_context(binary_path: Path) -> dict[str, Any]:
    """Load ELF sections, PLT/symbol address maps, and .rodata blobs via pyelftools."""
    ctx: dict[str, Any] = {
        "format": "unknown",
        "arch": "x86_64",
        "sections": [],       # list of (vaddr, size, bytes, name)
        "ro_sections": [],    # list of (vaddr, size, bytes, name)
        "sym_by_addr": {},    # vaddr -> name
        "func_ranges": {},    # name -> (vaddr, size)
        "plt_by_addr": {},    # vaddr -> external_name
    }
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
    except Exception:
        return ctx

    data = binary_path.read_bytes()
    if data[:4] != b"\x7fELF":
        return ctx
    try:
        ef = ELFFile(io.BytesIO(data))
    except Exception:
        return ctx

    ctx["format"] = "elf"
    e_machine = ef.header["e_machine"]
    ctx["arch"] = {
        "EM_X86_64": "x86_64",
        "EM_386": "i386",
        "EM_AARCH64": "aarch64",
        "EM_ARM": "arm",
    }.get(str(e_machine), "x86_64")

    for sec in ef.iter_sections():
        vaddr = int(sec["sh_addr"] or 0)
        size = int(sec["sh_size"] or 0)
        if vaddr > 0 and size > 0:
            sdata = sec.data()
            ctx["sections"].append((vaddr, size, sdata, sec.name))
            if sec.name in {".rodata", ".rodata.str1.1", ".rodata.str1.8", ".data.rel.ro", ".data"}:
                ctx["ro_sections"].append((vaddr, size, sdata, sec.name))

    # Extract function symbols from .symtab and .dynsym
    for sec_name in (".symtab", ".dynsym"):
        sec = ef.get_section_by_name(sec_name)
        if sec is None:
            continue
        for sym in sec.iter_symbols():
            val = int(sym["st_value"] or 0)
            sz = int(sym["st_size"] or 0)
            stype = str(sym["st_info"]["type"])
            if sym.name and val > 0:
                ctx["sym_by_addr"].setdefault(val, sym.name)
                if stype == "STT_FUNC" and sz > 0:
                    ctx["func_ranges"].setdefault(sym.name, (val, sz))

    # Resolve PLT entries via objdump PLT disassembly or relocation order (reliable on Ubuntu GCC/Clang)
    if shutil.which("objdump") is not None:
        try:
            proc = observed_run(
                ["objdump", "-d", "-j", ".plt", "-j", ".plt.sec", "-j", ".plt.got", str(binary_path)],
                capture_output=True, text=True, timeout=20, check=False,
            )
            if proc.returncode == 0:
                for m in re.finditer(r"^([0-9a-fA-F]+)\s+<([^>]+)>:", proc.stdout or "", re.M):
                    addr = int(m.group(1), 16)
                    sym = _normalize_call_symbol(m.group(2))
                    ctx["plt_by_addr"][addr] = sym
        except Exception:
            pass

    return ctx


def _read_vaddr_bytes(ctx: dict[str, Any], vaddr: int, size: int) -> bytes | None:
    for svaddr, ssize, sdata, _ in ctx["sections"]:
        if svaddr <= vaddr and vaddr + size <= svaddr + ssize:
            off = vaddr - svaddr
            return sdata[off : off + size]
    return None


def _resolve_string_at(ctx: dict[str, Any], vaddr: int) -> str | None:
    for svaddr, ssize, sdata, _ in ctx["ro_sections"]:
        if svaddr <= vaddr < svaddr + ssize:
            return _read_cstring(sdata, vaddr - svaddr)
    return None


def _disassemble_range_capstone(
    ctx: dict[str, Any], vaddr: int, size: int
) -> list[DisasmInstr] | None:
    try:
        import capstone as cs
    except Exception:
        return None
    code = _read_vaddr_bytes(ctx, vaddr, size)
    if not code:
        return None
    arch = ctx["arch"]
    if arch == "x86_64":
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    elif arch == "i386":
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    elif arch == "aarch64":
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
    elif arch == "arm":
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    else:
        return None
    md.syntax = cs.CS_OPT_SYNTAX_INTEL if arch in {"x86_64", "i386"} else 0

    instrs: list[DisasmInstr] = []
    for ins in md.disasm(code, vaddr):
        mn = ins.mnemonic.lower()
        op = ins.op_str
        t_addr: int | None = None
        t_name = ""
        if mn in _CALL_OPS or mn in _BRANCH_COND or mn in _BRANCH_UNCOND:
            tok = op.strip().split(",")[0].strip().lstrip("#")
            parsed = _parse_int(tok)
            if parsed is not None:
                t_addr = parsed
                if parsed in ctx["plt_by_addr"]:
                    t_name = ctx["plt_by_addr"][parsed]
                elif parsed in ctx["sym_by_addr"]:
                    t_name = _normalize_call_symbol(ctx["sym_by_addr"][parsed])
        instrs.append(DisasmInstr(ins.address, ins.size, mn, op, t_addr, t_name))
    return instrs


def _disassemble_range_objdump(
    binary_path: Path, vaddr: int, size: int
) -> list[DisasmInstr]:
    if shutil.which("objdump") is None:
        return []
    cmd = [
        "objdump", "-d", "-M", "intel",
        f"--start-address={hex(vaddr)}",
        f"--stop-address={hex(vaddr + size)}",
        str(binary_path),
    ]
    try:
        proc = observed_run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except Exception:
        return []
    if proc.returncode != 0:
        return []

    instrs: list[DisasmInstr] = []
    line_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
    for line in (proc.stdout or "").splitlines():
        m = line_re.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        mn = m.group(2).lower()
        op = (m.group(3) or "").strip()
        t_name = ""
        t_addr: int | None = None
        cm = _CALL_NAME_RE.search(op)
        if cm:
            t_name = _normalize_call_symbol(cm.group(1))
        op_clean = op.split("#")[0].split("<")[0].strip()
        if mn in _CALL_OPS or mn in _BRANCH_COND or mn in _BRANCH_UNCOND:
            tok = op_clean.split(",")[0].strip()
            if tok and re.fullmatch(r"[0-9a-fA-F]+", tok):
                t_addr = int(tok, 16)
            else:
                t_addr = _parse_int(tok)
        instrs.append(DisasmInstr(addr, 1, mn, op_clean, t_addr, t_name))
    return instrs


def fingerprint_from_instructions(
    name: str,
    address: int,
    size: int,
    instrs: list[DisasmInstr],
    *,
    ctx: dict[str, Any] | None = None,
    known_strings: list[str] | None = None,
    known_callees: list[str] | None = None,
) -> FunctionFingerprint:
    """Build a multi-signal :class:`FunctionFingerprint` from disassembled instructions."""
    fp = FunctionFingerprint(name=name, address=address, size=size)
    if not instrs:
        return fp

    # Filter out pure alignment NOPs at tail
    active = [ins for ins in instrs if _semantic_class(ins.mnemonic, ins.op_str) != "NOP"]
    if not active:
        active = list(instrs)
    fp.instruction_count = len(active)

    addr_set = {ins.address for ins in active}
    addr_to_idx = {ins.address: i for i, ins in enumerate(active)}
    func_end = address + max(size, 1)

    # Identify basic-block leaders
    leaders: set[int] = {active[0].address}
    for i, ins in enumerate(active):
        cls = _semantic_class(ins.mnemonic, ins.op_str)
        if cls in {"JCC", "JMP", "RET"}:
            if ins.target_addr is not None and ins.target_addr in addr_set:
                leaders.add(ins.target_addr)
            if i + 1 < len(active):
                leaders.add(active[i + 1].address)

    sorted_leaders = sorted(leaders)
    leader_to_bid = {la: idx for idx, la in enumerate(sorted_leaders)}

    # Group instructions into basic blocks
    blocks: list[list[DisasmInstr]] = [[] for _ in sorted_leaders]
    cur_bid = 0
    for ins in active:
        if ins.address in leader_to_bid:
            cur_bid = leader_to_bid[ins.address]
        blocks[cur_bid].append(ins)

    # Build CFG edges and count back-edges (loops)
    in_deg = [0] * len(blocks)
    out_deg = [0] * len(blocks)
    edges = 0
    loops = 0
    for bid, blk in enumerate(blocks):
        if not blk:
            continue
        last = blk[-1]
        cls = _semantic_class(last.mnemonic, last.op_str)
        targets: list[int] = []
        if cls == "RET":
            pass
        elif cls == "JMP":
            if last.target_addr in leader_to_bid:
                targets.append(leader_to_bid[last.target_addr])
        elif cls == "JCC":
            if last.target_addr in leader_to_bid:
                targets.append(leader_to_bid[last.target_addr])
            if bid + 1 < len(blocks):
                targets.append(bid + 1)
        else:
            if bid + 1 < len(blocks):
                targets.append(bid + 1)
        for tbid in targets:
            edges += 1
            out_deg[bid] += 1
            in_deg[tbid] += 1
            if tbid <= bid:
                loops += 1

    fp.basic_blocks = len(blocks)
    fp.edges = edges
    fp.loops = loops
    fp.cyclomatic_complexity = max(1, edges - len(blocks) + 2)

    # Weisfeiler-Lehman 1-hop structural block signatures
    for bid, blk in enumerate(blocks):
        classes = [_semantic_class(x.mnemonic, x.op_str) for x in blk]
        size_bucket = 0 if len(blk) <= 3 else (1 if len(blk) <= 8 else (2 if len(blk) <= 20 else 3))
        sig = (
            min(in_deg[bid], 4),
            min(out_deg[bid], 4),
            size_bucket,
            int("CALL" in classes),
            int("CMP" in classes),
            int("ARITH" in classes or "LOGIC" in classes or "SHIFT" in classes),
        )
        fp.wl_block_sigs[sig] += 1

    # Semantic mnemonic stream, calls, constants, and strings
    stream: list[str] = []
    for ins in active:
        cls = _semantic_class(ins.mnemonic, ins.op_str)
        stream.append(cls)

        if cls == "CALL":
            tname = ins.target_name
            if tname:
                if tname not in _CRT_BOILERPLATE:
                    # External PLT or libc symbol vs internal function
                    if ctx and ins.target_addr in ctx.get("plt_by_addr", {}):
                        fp.external_calls[tname] += 1
                    elif not (address <= (ins.target_addr or 0) < func_end):
                        if tname.startswith(("FUN_", "sub_")):
                            fp.internal_call_count += 1
                        else:
                            fp.external_calls[tname] += 1
                    else:
                        fp.internal_call_count += 1
            else:
                fp.internal_call_count += 1

        # Extract RIP-relative .rodata strings (x86_64)
        if ctx and ctx.get("ro_sections"):
            rm = _RIP_DISP_RE.search(ins.op_str)
            if rm:
                sign = 1 if rm.group(1) == "+" else -1
                disp = _parse_int(rm.group(2))
                if disp is not None:
                    target_va = ins.address + ins.size + sign * disp
                    s_val = _resolve_string_at(ctx, target_va)
                    if s_val:
                        fp.strings.add(s_val)

        # Extract non-trivial immediate constants (skip branch/call targets & stack offsets)
        if cls not in {"CALL", "JMP", "JCC", "RET", "STACK"} and "rbp" not in ins.op_str and "rsp" not in ins.op_str and "rip" not in ins.op_str:
            for cm in _IMM_RE.finditer(ins.op_str):
                val = _parse_int(cm.group(1))
                if val is None:
                    continue
                if val in _TRIVIAL_CONSTANTS:
                    continue
                # Skip addresses pointing into loaded binary sections
                if ctx and any(sv <= val < sv + ss for sv, ss, _, _ in ctx.get("sections", [])):
                    continue
                fp.constants.add(val)

    fp.semantic_stream = stream
    for i in range(len(stream) - 1):
        fp.semantic_bigrams[(stream[i], stream[i + 1])] += 1

    # Merge explicit engine-known strings/callees if supplied (e.g. from Ghidra/IDA)
    for s in known_strings or []:
        if s and len(s.strip()) >= 2:
            fp.strings.add(s.strip())
    for c in known_callees or []:
        cn = _normalize_call_symbol(c)
        if cn and cn not in _CRT_BOILERPLATE and not cn.startswith(("FUN_", "sub_")):
            fp.external_calls[cn] = max(fp.external_calls[cn], 1)

    return fp


def extract_function_fingerprint(
    binary_path: str | Path,
    *,
    function_name: str | None = None,
    function_address: int | None = None,
    function_size: int | None = None,
    known_strings: list[str] | None = None,
    known_callees: list[str] | None = None,
    elf_ctx: dict[str, Any] | None = None,
) -> FunctionFingerprint | None:
    """Extract a real machine-code fingerprint for one function from a compiled binary."""
    bp = Path(binary_path)
    if not bp.is_file():
        return None
    ctx = elf_ctx if elf_ctx is not None else _load_elf_context(bp)

    addr = function_address
    size = function_size
    name = function_name or ""

    if (addr is None or not size) and name:
        rng = ctx["func_ranges"].get(name)
        if rng is None:
            # Case-insensitive or suffix lookup
            low = name.lower()
            for k, v in ctx["func_ranges"].items():
                if k.lower() == low:
                    rng = v
                    name = k
                    break
        if rng is not None:
            addr, size = rng

    if addr is None or not size or size <= 0:
        return None

    # Normalize Ghidra's default PIE image base (0x100000) to ELF file virtual addresses
    if ctx["sections"]:
        min_va = min(s[0] for s in ctx["sections"])
        max_va = max(s[0] + s[1] for s in ctx["sections"])
        if not (min_va <= addr < max_va) and addr >= 0x100000:
            adjusted = addr - 0x100000
            if min_va <= adjusted < max_va:
                addr = adjusted

    instrs = _disassemble_range_capstone(ctx, addr, size)
    if not instrs:
        instrs = _disassemble_range_objdump(bp, addr, size)
    if not instrs:
        return None

    return fingerprint_from_instructions(
        name or f"sub_{addr:x}",
        addr,
        size,
        instrs,
        ctx=ctx,
        known_strings=known_strings,
        known_callees=known_callees,
    )


def extract_all_fingerprints(
    binary_path: str | Path,
    *,
    engine_functions: list[dict[str, Any]] | None = None,
) -> dict[str, FunctionFingerprint]:
    """Extract fingerprints for all non-boilerplate functions in ``binary_path``."""
    bp = Path(binary_path)
    ctx = _load_elf_context(bp)
    fps: dict[str, FunctionFingerprint] = {}

    if engine_functions:
        for f in engine_functions:
            name = str(f.get("name") or "")
            if not name or name in _CRT_BOILERPLATE or f.get("is_thunk") or f.get("is_external"):
                continue
            entry_raw = f.get("entry") or f.get("address")
            addr = _parse_int(str(entry_raw)) if entry_raw is not None else None
            size = int(f.get("size") or 0)
            if addr is None or size <= 0:
                continue
            # Handle PIE Ghidra default image base 0x100000 -> ELF vaddr offset
            if ctx["sections"]:
                min_va = min(s[0] for s in ctx["sections"])
                max_va = max(s[0] + s[1] for s in ctx["sections"])
                if not (min_va <= addr < max_va) and addr >= 0x100000:
                    adjusted = addr - 0x100000
                    if min_va <= adjusted < max_va:
                        addr = adjusted
            fp = extract_function_fingerprint(
                bp,
                function_name=name,
                function_address=addr,
                function_size=size,
                known_strings=f.get("strings") or [],
                known_callees=f.get("callees") or [],
                elf_ctx=ctx,
            )
            if fp is not None:
                fps[name] = fp
        if fps:
            return fps

    for name, (addr, size) in ctx["func_ranges"].items():
        if name in _CRT_BOILERPLATE or name.startswith("__"):
            continue
        fp = extract_function_fingerprint(
            bp, function_name=name, function_address=addr, function_size=size, elf_ctx=ctx
        )
        if fp is not None:
            fps[name] = fp
    return fps


def _counter_cosine(a: Counter, b: Counter) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    dot = sum(a[k] * b[k] for k in a.keys() & b.keys())
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (na * nb)))


def _ratio_sim(a: int, b: int) -> float:
    if a == 0 and b == 0:
        return 1.0
    mx = max(a, b)
    return max(0.0, min(1.0, min(a, b) / mx)) if mx > 0 else 1.0


def _jaccard(a: set[Any], b: set[Any]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 1.0


def diff_fingerprints(
    orig: FunctionFingerprint,
    recon: FunctionFingerprint,
    *,
    threshold: float = 0.75,
) -> FunctionDiffResult:
    """Compute a multi-family structural similarity score + exact repair diagnostics."""
    # 1. CFG topology family
    bb_sim = _ratio_sim(orig.basic_blocks, recon.basic_blocks)
    edge_sim = _ratio_sim(orig.edges, recon.edges)
    loop_sim = _ratio_sim(orig.loops + 1, recon.loops + 1)
    wl_sim = _counter_cosine(orig.wl_block_sigs, recon.wl_block_sigs)
    cfg_score = 0.40 * wl_sim + 0.25 * bb_sim + 0.20 * edge_sim + 0.15 * loop_sim

    # 2. Semantic mnemonic stream family
    bigram_sim = _counter_cosine(orig.semantic_bigrams, recon.semantic_bigrams)
    unigram_sim = _counter_cosine(Counter(orig.semantic_stream), Counter(recon.semantic_stream))
    len_sim = _ratio_sim(orig.instruction_count, recon.instruction_count)
    # Optimization levels (-O0 vs -O2) change instruction count more than core ops
    mnemonic_score = 0.50 * bigram_sim + 0.35 * unigram_sim + 0.15 * len_sim

    family_scores: dict[str, float] = {
        "cfg": cfg_score,
        "mnemonics": mnemonic_score,
    }
    weights: dict[str, float] = {
        "cfg": 0.40,
        "mnemonics": 0.30,
    }

    # 3. External & internal calls family (active when either side makes calls)
    if orig.external_calls or recon.external_calls or orig.internal_call_count or recon.internal_call_count:
        ext_sim = _counter_cosine(orig.external_calls, recon.external_calls) if (orig.external_calls or recon.external_calls) else 1.0
        int_sim = _ratio_sim(orig.internal_call_count, recon.internal_call_count)
        call_score = 0.75 * ext_sim + 0.25 * int_sim if (orig.external_calls or recon.external_calls) else int_sim
        family_scores["calls"] = call_score
        weights["calls"] = 0.18

    # 4. Constants family (active when either side has non-trivial immediates)
    if orig.constants or recon.constants:
        family_scores["constants"] = _jaccard(orig.constants, recon.constants)
        weights["constants"] = 0.12

    # 5. Strings family (active when either side references strings)
    if orig.strings or recon.strings:
        family_scores["strings"] = _jaccard(orig.strings, recon.strings)
        weights["strings"] = 0.15

    total_w = sum(weights.values())
    composite = sum(family_scores[k] * weights[k] for k in family_scores) / total_w

    # Multi-family consensus: require >= 2 active families above floor (prevents single-metric gaming)
    family_floor = max(0.55, threshold - 0.15)
    consensus_fams = sorted(k for k, v in family_scores.items() if v >= family_floor)
    consensus_ratio = len(consensus_fams) / max(1, len(family_scores))

    # Build concrete, actionable diagnostics for the AI repair loop
    diagnostics: list[str] = []
    if abs(orig.basic_blocks - recon.basic_blocks) >= 2 or orig.loops != recon.loops:
        diagnostics.append(
            f"CFG shape delta: original has {orig.basic_blocks} basic blocks "
            f"({orig.edges} edges, {orig.loops} loops) vs recompiled "
            f"{recon.basic_blocks} basic blocks ({recon.edges} edges, {recon.loops} loops)."
        )
    missing_calls = sorted(set(orig.external_calls.keys()) - set(recon.external_calls.keys()))
    extra_calls = sorted(set(recon.external_calls.keys()) - set(orig.external_calls.keys()))
    if missing_calls:
        diagnostics.append(f"Missing external API calls in reconstruction: {missing_calls[:10]}.")
    if extra_calls:
        diagnostics.append(f"Unexpected extra external calls in reconstruction: {extra_calls[:10]}.")
    missing_consts = sorted(orig.constants - recon.constants)
    if missing_consts:
        diagnostics.append(
            f"Missing numeric constants from original binary: {[hex(c) for c in missing_consts[:10]]}."
        )
    missing_strings = sorted(orig.strings - recon.strings)
    if missing_strings:
        diagnostics.append(f"Missing string literals from original binary: {missing_strings[:8]}.")
    if mnemonic_score < 0.65:
        diagnostics.append(
            f"Instruction-stream divergence (score={mnemonic_score:.2f}): "
            f"original has {orig.instruction_count} instructions vs recompiled {recon.instruction_count}."
        )

    # Guard against empty/stub reconstructions (<= 2 instructions cannot verify non-trivial functions)
    is_stub = recon.instruction_count <= 2 and orig.instruction_count >= 6
    if is_stub:
        composite = min(composite, 0.25)
        diagnostics.append("Recompiled function looks like an empty stub compared to the original.")

    verified = (
        not is_stub
        and composite >= threshold
        and len(consensus_fams) >= min(2, len(family_scores))
    )

    return FunctionDiffResult(
        original_name=orig.name,
        original_address=orig.address,
        recompiled_name=recon.name,
        recompiled_address=recon.address,
        similarity=composite,
        verified=verified,
        threshold=threshold,
        backend="native_structdiff",
        family_scores=family_scores,
        consensus_families=consensus_fams,
        consensus_ratio=consensus_ratio,
        diagnostics=diagnostics,
        original_stats=orig.as_dict(),
        recompiled_stats=recon.as_dict(),
    )


def diff_function_binaries(
    original_binary: str | Path,
    recompiled_binary: str | Path,
    *,
    original_name: str | None = None,
    original_address: int | None = None,
    original_size: int | None = None,
    recompiled_name: str,
    known_strings: list[str] | None = None,
    known_callees: list[str] | None = None,
    threshold: float = 0.75,
) -> FunctionDiffResult:
    """Compare one original function (by name or address+size) against one recompiled function."""
    orig_fp = extract_function_fingerprint(
        original_binary,
        function_name=original_name,
        function_address=original_address,
        function_size=original_size,
        known_strings=known_strings,
        known_callees=known_callees,
    )
    recon_fp = extract_function_fingerprint(
        recompiled_binary,
        function_name=recompiled_name,
    )
    if orig_fp is None:
        return FunctionDiffResult(
            original_name=original_name or "",
            original_address=original_address or 0,
            recompiled_name=recompiled_name,
            recompiled_address=0,
            similarity=0.0,
            verified=False,
            threshold=threshold,
            diagnostics=["Could not disassemble original function bytes from original binary."],
        )
    if recon_fp is None:
        return FunctionDiffResult(
            original_name=orig_fp.name,
            original_address=orig_fp.address,
            recompiled_name=recompiled_name,
            recompiled_address=0,
            similarity=0.0,
            verified=False,
            threshold=threshold,
            diagnostics=[f"Function {recompiled_name!r} was not found in recompiled binary (possibly inlined or wrong name)."],
            original_stats=orig_fp.as_dict(),
        )
    return diff_fingerprints(orig_fp, recon_fp, threshold=threshold)


def diff_binaries(
    original_binary: str | Path,
    recompiled_binary: str | Path,
    *,
    engine_functions: list[dict[str, Any]] | None = None,
    name_map: dict[str, str] | None = None,
    threshold: float = 0.75,
) -> dict[str, Any]:
    """Compare all non-boilerplate functions between an original and recompiled binary."""
    orig_fps = extract_all_fingerprints(original_binary, engine_functions=engine_functions)
    recon_fps = extract_all_fingerprints(recompiled_binary)
    mapping = name_map or {}

    matches: list[dict[str, Any]] = []
    used_recon: set[str] = set()

    for orig_name, orig_fp in sorted(orig_fps.items()):
        target_recon_name = mapping.get(orig_name)
        best_res: FunctionDiffResult | None = None
        if target_recon_name and target_recon_name in recon_fps:
            best_res = diff_fingerprints(orig_fp, recon_fps[target_recon_name], threshold=threshold)
            used_recon.add(target_recon_name)
        elif orig_name in recon_fps:
            best_res = diff_fingerprints(orig_fp, recon_fps[orig_name], threshold=threshold)
            used_recon.add(orig_name)
        else:
            # Best structural match among remaining recompiled functions
            for rname, rfp in recon_fps.items():
                if rname in used_recon:
                    continue
                cand = diff_fingerprints(orig_fp, rfp, threshold=threshold)
                if best_res is None or cand.similarity > best_res.similarity:
                    best_res = cand
            if best_res is not None:
                used_recon.add(best_res.recompiled_name)

        if best_res is not None:
            matches.append(best_res.as_dict())

    avg_sim = (sum(m["similarity"] for m in matches) / len(matches)) if matches else 0.0
    verified_count = sum(1 for m in matches if m["verified"])
    return {
        "backend": "native_structdiff",
        "original_binary": str(original_binary),
        "recompiled_binary": str(recompiled_binary),
        "original_function_count": len(orig_fps),
        "recompiled_function_count": len(recon_fps),
        "matched_count": len(matches),
        "verified_count": verified_count,
        "average_similarity": round(avg_sim, 4),
        "matches": matches,
    }
