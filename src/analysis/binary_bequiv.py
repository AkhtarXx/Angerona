"""Binary-vs-reconstructed behavioral equivalence oracle (no reference C required).

Closed-source reverse engineering never has original reference C source — it
only has the original compiled binary. This module verifies AI-reconstructed C
directly against the ACTUAL original binary using three fail-closed, isolated
oracles:

  1. ``unicorn_function_diff`` — loader-backed Unicorn CPU emulation of BOTH the
     original binary function (by exact virtual address, even on stripped binaries!)
     and the recompiled reconstructed binary function across type-aware integer,
     string, and buffer test vectors, comparing ABI-width-masked return values
     AND mutated output buffers.
  2. ``gdb_function_diff`` — bubblewrap-sandboxed GDB invocation (by symbol or
     PIE-adjusted virtual address) for functions calling real libc/external APIs,
     writing results to a debugger-controlled file separate from inferior stdout
     so untrusted output cannot spoof return values.
  3. ``program_cli_diff`` — bubblewrap-sandboxed whole-program differential
     execution comparing original binary vs. rebuilt reconstructed executable on
     exact exit status, stdout bytes, and stderr bytes across CLI/stdin inputs.

Safety & Correctness Invariants:
  * Fail-closed: missing Unicorn/GDB/bwrap -> ``status="unavailable"`` (never pass).
  * Matching crashes / signal terminations are NEVER treated as equivalence.
  * Every mismatch records the exact failing input and observed original vs.
    reconstructed values so the AI repair loop can fix the exact bug.
"""

from __future__ import annotations

import io
import math
import os
import platform
import re
import shlex
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..execution.loaders import PAGE_SIZE, LoadedBinary, load_binary
from ..subprocess_observability import observed_run


_PARAM_RE = re.compile(r"^\s*(.+?)\s*([A-Za-z_][A-Za-z0-9_]*)?\s*$")
_HEAP_BASE = 0x50000000
_HEAP_STRIDE = 0x10000
_HEAP_ALLOC_SIZE = 0x4000
_STACK_BASE = 0x7FFF0000
_STACK_SIZE = 0x100000
_SENTINEL_RET = 0x6F000000


@dataclass(frozen=True)
class ParamSpec:
    raw: str
    kind: str         # int | uint | int64 | uint64 | cstr | buf_in | buf_out | size_len
    name: str
    bit_width: int = 64
    signed: bool = True


@dataclass(frozen=True)
class SignatureSpec:
    name: str
    return_bits: int = 32
    return_signed: bool = True
    is_void: bool = False
    params: tuple[ParamSpec, ...] = ()
    supported: bool = True


@dataclass
class MismatchRecord:
    case_index: int
    inputs: Any
    original_output: Any
    reconstructed_output: Any
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_index": self.case_index,
            "inputs": self.inputs,
            "original_output": self.original_output,
            "reconstructed_output": self.reconstructed_output,
            "reason": self.reason,
        }


@dataclass
class BinaryEquivalenceResult:
    """Result of executing original binary vs. recompiled reconstruction."""

    backend: str                     # unicorn | gdb | cli_bwrap | none
    status: str                      # equivalent | diverged | unverifiable | unavailable | error
    equivalent: bool = False
    cases_total: int = 0
    cases_passed: int = 0
    mismatches: list[MismatchRecord] = field(default_factory=list)
    detail: str = ""
    repair_hint: str = ""
    cases_unevaluable: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "status": self.status,
            "equivalent": self.equivalent,
            "cases_total": self.cases_total,
            "cases_passed": self.cases_passed,
            "cases_unevaluable": self.cases_unevaluable,
            "cases_diverged": len(self.mismatches),
            "mismatches": [m.as_dict() for m in self.mismatches[:10]],
            "detail": self.detail,
            "repair_hint": self.repair_hint,
        }


_INTEGER_TYPE_RE = re.compile(
    r"(?:signed|unsigned|char|short|int|long)(?: (?:char|short|int|long))*"
    r"|u?int(?:8|16|32|64)_t|u?intptr_t|s?size_t|bool|_Bool"
)


def _known_abi_type(text: str, *, allow_pointer: bool) -> bool:
    text = re.sub(r"\b(static|inline|__inline|extern|const|volatile|register|restrict)\b", "", text)
    text = " ".join(text.split())
    if allow_pointer and text.endswith("*"):
        base = text[:-1].rstrip()
        return base == "void" or bool(_INTEGER_TYPE_RE.fullmatch(base))
    return bool(_INTEGER_TYPE_RE.fullmatch(text))


def _bit_width_and_signed(type_str: str) -> tuple[int, bool, bool]:
    t = re.sub(r"\b(static|inline|__inline|extern|const|volatile|register|restrict)\b", "", type_str).strip()
    t = re.sub(r"\s+", " ", t)
    if t == "void":
        return 0, False, True
    if "*" in t:
        return 64, False, False
    unsigned = "unsigned" in t or t.startswith("u") or t == "size_t"
    if any(k in t for k in ("int8", "uint8", "char", "bool", "_Bool")):
        return 8, not unsigned, False
    if any(k in t for k in ("int16", "uint16", "short")):
        return 16, not unsigned, False
    if any(k in t for k in ("int64", "uint64", "long long", "size_t", "ssize_t", "intptr", "uintptr", "long")):
        # On LP64 (Linux x86_64/ARM64), long is 64-bit
        if "int32" in t or "uint32" in t:
            return 32, not unsigned, False
        return 64, not unsigned, False
    return 32, not unsigned, False


def parse_c_signature(c_source: str, func_name: str) -> SignatureSpec:
    """Extract a function's return type and parameter specs from reconstructed C."""
    pat = re.compile(
        rf"(?:^|\n)\s*(?:static\s+|inline\s+|__inline\s+|extern\s+)*"
        rf"([A-Za-z_][A-Za-z0-9_\s\*]+?)\s+{re.escape(func_name)}\s*\(([^)]*)\)\s*\{{",
        re.DOTALL,
    )
    m = pat.search(c_source or "")
    if not m:
        return SignatureSpec(name=func_name, supported=False)

    ret_type = m.group(1).strip()
    params_raw = m.group(2).strip()
    ret_bits, ret_signed, is_void = _bit_width_and_signed(ret_type)
    supported = is_void or _known_abi_type(ret_type, allow_pointer=False)

    if not params_raw or params_raw == "void":
        return SignatureSpec(
            name=func_name, return_bits=ret_bits, return_signed=ret_signed, is_void=is_void,
            params=(), supported=supported,
        )

    params: list[ParamSpec] = []
    parts = [p.strip() for p in params_raw.split(",") if p.strip()]
    for idx, part in enumerate(parts):
        if part == "...":
            supported = False
            continue
        is_ptr = "*" in part
        is_const = "const" in part.split()
        # Separate type and parameter name
        tokens = part.replace("*", " * ").split()
        pname = f"arg{idx}"
        if tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[-1]) and tokens[-1] not in {
            "int", "char", "short", "long", "void", "unsigned", "signed",
            "uint8_t", "uint16_t", "uint32_t", "uint64_t",
            "int8_t", "int16_t", "int32_t", "int64_t", "size_t", "ssize_t", "bool",
        }:
            pname = tokens[-1]
            tpart = " ".join(tokens[:-1])
        else:
            tpart = part

        supported = supported and _known_abi_type(tpart, allow_pointer=True)
        if is_ptr:
            low_name = pname.lower()
            if "char" in tpart and not any(k in low_name for k in ("out", "dst", "buf", "data")):
                kind = "cstr"
            elif is_const or any(k in low_name for k in ("src", "in", "key", "data", "msg")):
                kind = "buf_in"
            else:
                kind = "buf_out"
            params.append(ParamSpec(raw=part, kind=kind, name=pname, bit_width=64, signed=False))
        else:
            bw, sgn, _ = _bit_width_and_signed(tpart)
            low_name = pname.lower()
            is_len = (
                params
                and params[-1].kind in {"buf_in", "buf_out", "cstr"}
                and (any(k in low_name for k in ("len", "size", "cnt", "count", "n")) or "size_t" in tpart)
            )
            if is_len:
                kind = "size_len"
            elif bw == 64:
                kind = "int64" if sgn else "uint64"
            else:
                kind = "int" if sgn else "uint"
            params.append(ParamSpec(raw=part, kind=kind, name=pname, bit_width=bw, signed=sgn))

    return SignatureSpec(
        name=func_name,
        return_bits=ret_bits,
        return_signed=ret_signed,
        is_void=is_void,
        params=tuple(params),
        supported=supported,
    )


def _mask_return(raw_val: int, bits: int, signed: bool) -> int:
    if bits <= 0:
        return 0
    mask = (1 << bits) - 1
    v = raw_val & mask
    if signed and (v & (1 << (bits - 1))):
        v -= (1 << bits)
    return v


def generate_test_vectors(
    sig: SignatureSpec,
    *,
    extra_vectors: list[list[Any]] | None = None,
    count: int = 16,
) -> list[list[Any]]:
    """Generate deterministic boundary, typical, and seeded pseudo-random argument tuples."""
    vectors: list[list[Any]] = []
    if extra_vectors:
        for ev in extra_vectors:
            if isinstance(ev, (list, tuple)) and len(ev) == len(sig.params):
                vectors.append(list(ev))

    if not sig.params:
        return [[]]

    int_pool = [0, 1, -1, 2, 7, 13, 42, 127, 128, 255, 256, 1024, -42, 65535, 0x12345678, 0x7FFFFFFF, -2147483648]
    uint_pool = [0, 1, 2, 7, 13, 32, 64, 127, 255, 256, 4096, 65535, 0xDEADBEEF, 0x12345678, 0x7FFFFFFF, 0xFFFFFFFF]
    str_pool = ["", "a", "test", "admin", "hello_world", "0123456789abcdef", "password123", "A" * 24]
    buf_pool = [
        b"\x00\x01\x02\x03\x04\x05\x06\x07",
        b"HelloWorld123456",
        b"\xff\xfe\xfd\xfc\x00\xaa\x55\x11",
        b"admin:secret",
        b"\x00" * 16,
        b"ABCDEFGHIJKLMNOP",
        b"\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0",
        b"test-input",
    ]

    seed = 0x9E3779B9
    for idx in range(count):
        row: list[Any] = []
        last_buf_len = 8
        for p in sig.params:
            seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
            if p.kind == "cstr":
                val = str_pool[idx % len(str_pool)]
                last_buf_len = len(val)
                row.append(val)
            elif p.kind == "buf_in":
                val = buf_pool[idx % len(buf_pool)]
                last_buf_len = len(val)
                row.append(val)
            elif p.kind == "buf_out":
                # Mutable buffer pre-filled with known pattern
                val = bytearray(buf_pool[idx % len(buf_pool)])
                last_buf_len = len(val)
                row.append(bytes(val))
            elif p.kind == "size_len":
                # Keep length safely within the previous buffer's size!
                row.append(last_buf_len if idx % 4 != 3 else max(0, last_buf_len // 2))
            elif p.kind in {"int", "int64"}:
                if idx < len(int_pool):
                    row.append(int_pool[(idx + seed % 5) % len(int_pool)] if idx > 5 else int_pool[idx])
                else:
                    row.append(int((seed % 200000) - 100000))
            else:
                if idx < len(uint_pool):
                    row.append(uint_pool[(idx + seed % 5) % len(uint_pool)] if idx > 5 else uint_pool[idx])
                else:
                    row.append(int(seed & 0xFFFF))
        vectors.append(row)

    return vectors[: max(count, len(vectors))]


def _align_down(v: int) -> int:
    return v & ~(PAGE_SIZE - 1)


def _align_up(v: int) -> int:
    return (v + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


def _lookup_elf_symbol_address(binary_path: Path, symbol_name: str) -> int | None:
    try:
        from elftools.elf.elffile import ELFFile
    except Exception:
        return None
    try:
        ef = ELFFile(io.BytesIO(binary_path.read_bytes()))
        for sec_name in (".symtab", ".dynsym"):
            sec = ef.get_section_by_name(sec_name)
            if sec is None:
                continue
            for sym in sec.iter_symbols():
                if sym.name == symbol_name and int(sym["st_value"] or 0) > 0:
                    return int(sym["st_value"])
    except Exception:
        return None
    return None


def _normalize_entry_address(loaded: LoadedBinary, addr: int) -> int:
    """Resolve Ghidra PIE base (0x100000) or raw file offset onto loaded.runtime_base."""
    # Direct match in any loaded segment
    for seg in loaded.segments:
        if seg.runtime_address <= addr < seg.runtime_address + max(seg.memory_size, 1):
            return addr
    # Ghidra maps PIE ELF at 0x100000 while loaders.py maps PIE at 0x400000
    if addr >= 0x100000:
        rel = addr - 0x100000
        cand = loaded.runtime_base + rel
        for seg in loaded.segments:
            if seg.runtime_address <= cand < seg.runtime_address + max(seg.memory_size, 1):
                return cand
    # Raw offset relative to ELF base 0
    cand = loaded.runtime_base + addr
    for seg in loaded.segments:
        if seg.runtime_address <= cand < seg.runtime_address + max(seg.memory_size, 1):
            return cand
    return addr


def _run_one_unicorn_call(
    loaded: LoadedBinary,
    func_addr: int,
    sig: SignatureSpec,
    args: list[Any],
    *,
    max_instructions: int = 50_000,
    timeout_us: int = 500_000,
) -> tuple[bool, int, dict[int, bytes], str]:
    """Execute one function call in Unicorn; return (ok, masked_ret, out_buffers, error)."""
    import unicorn
    from unicorn import arm64_const, x86_const

    isa = loaded.architecture.lower()
    if isa in {"x86_64", "amd64", "x64"}:
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        arg_regs = (
            (x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX, x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9)
            if loaded.format == "pe"
            else (
                x86_const.UC_X86_REG_RDI, x86_const.UC_X86_REG_RSI, x86_const.UC_X86_REG_RDX,
                x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9,
            )
        )
        sp_reg = x86_const.UC_X86_REG_RSP
        ret_reg = x86_const.UC_X86_REG_RAX
        lr_reg = None
    elif isa in {"aarch64", "arm64"}:
        mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        arg_regs = tuple(getattr(arm64_const, f"UC_ARM64_REG_X{i}") for i in range(8))
        sp_reg = arm64_const.UC_ARM64_REG_SP
        ret_reg = arm64_const.UC_ARM64_REG_X0
        lr_reg = arm64_const.UC_ARM64_REG_X30
    else:
        return False, 0, {}, f"unsupported unicorn architecture: {isa}"

    # Map binary segments cleanly
    mapped_pages: set[int] = set()

    def _map_range(start: int, size: int, perms: int) -> None:
        base = _align_down(start)
        end = _align_up(start + max(1, size))
        for page in range(base, end, PAGE_SIZE):
            if page not in mapped_pages:
                mu.mem_map(page, PAGE_SIZE, unicorn.UC_PROT_ALL)
                mapped_pages.add(page)

    for seg in loaded.segments:
        _map_range(seg.runtime_address, max(seg.memory_size, len(seg.data)), unicorn.UC_PROT_ALL)
        if seg.data:
            mu.mem_write(seg.runtime_address, seg.data)

    # Map stack + return sentinel page
    _map_range(_STACK_BASE - _STACK_SIZE, _STACK_SIZE + PAGE_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    _map_range(_SENTINEL_RET, PAGE_SIZE, unicorn.UC_PROT_ALL)

    # Setup stack & return address
    sp = _STACK_BASE - 0x100
    if lr_reg is not None:
        mu.reg_write(sp_reg, sp)
        mu.reg_write(lr_reg, _SENTINEL_RET)
    else:
        sp -= 8
        mu.mem_write(sp, struct.pack("<Q", _SENTINEL_RET))
        mu.reg_write(sp_reg, sp)

    # Allocate heap buffers and bind argument registers
    if len(args) > len(arg_regs):
        return False, 0, {}, f"too many arguments ({len(args)}) for register ABI"

    out_buf_ptrs: dict[int, tuple[int, int]] = {}
    for idx, (param, val) in enumerate(zip(sig.params, args)):
        if param.kind in {"cstr", "buf_in", "buf_out"}:
            ptr = _HEAP_BASE + idx * _HEAP_STRIDE
            _map_range(ptr, _HEAP_ALLOC_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            if isinstance(val, str):
                raw_bytes = val.encode("utf-8", errors="ignore") + b"\x00"
            elif isinstance(val, (bytes, bytearray)):
                raw_bytes = bytes(val) + b"\x00"
            else:
                raw_bytes = str(val).encode("utf-8") + b"\x00"
            raw_bytes = raw_bytes[: _HEAP_ALLOC_SIZE - 16]
            mu.mem_write(ptr, b"\x00" * _HEAP_ALLOC_SIZE)
            mu.mem_write(ptr, raw_bytes)
            mu.reg_write(arg_regs[idx], ptr)
            if param.kind == "buf_out":
                out_buf_ptrs[idx] = (ptr, max(len(raw_bytes), 32))
        else:
            iv = int(val) & 0xFFFFFFFFFFFFFFFF
            mu.reg_write(arg_regs[idx], iv)

    try:
        mu.emu_start(func_addr, _SENTINEL_RET, timeout=timeout_us, count=max_instructions)
    except Exception as exc:
        return False, 0, {}, f"unicorn stop: {exc}"

    raw_ret = int(mu.reg_read(ret_reg))
    masked_ret = 0 if sig.is_void else _mask_return(raw_ret, sig.return_bits, sig.return_signed)
    captured_bufs = {
        idx: bytes(mu.mem_read(ptr, blen))
        for idx, (ptr, blen) in out_buf_ptrs.items()
    }
    return True, masked_ret, captured_bufs, ""


def unicorn_function_diff(
    original_binary: str | Path,
    recompiled_binary: str | Path,
    *,
    original_address: int,
    recompiled_name: str,
    reconstructed_c: str,
    extra_vectors: list[list[Any]] | None = None,
    case_count: int = 16,
) -> BinaryEquivalenceResult:
    """Compare original machine code vs. recompiled machine code in Unicorn."""
    try:
        import unicorn  # noqa: F401
    except Exception:
        return BinaryEquivalenceResult(
            backend="unicorn",
            status="unavailable",
            detail="unicorn package not installed",
        )

    orig_path = Path(original_binary)
    recon_path = Path(recompiled_binary)
    if not orig_path.is_file() or not recon_path.is_file():
        return BinaryEquivalenceResult(backend="unicorn", status="error", detail="binary missing")

    try:
        orig_loaded = load_binary(str(orig_path))
        recon_loaded = load_binary(str(recon_path))
    except Exception as exc:
        return BinaryEquivalenceResult(backend="unicorn", status="error", detail=f"load failed: {exc}")

    recon_sym_addr = _lookup_elf_symbol_address(recon_path, recompiled_name)
    if recon_sym_addr is None:
        return BinaryEquivalenceResult(
            backend="unicorn",
            status="unverifiable",
            detail=f"symbol {recompiled_name!r} not found in recompiled binary",
        )

    orig_entry = _normalize_entry_address(orig_loaded, original_address)
    recon_entry = _normalize_entry_address(recon_loaded, recon_sym_addr)

    sig = parse_c_signature(reconstructed_c, recompiled_name)
    if not sig.supported:
        return BinaryEquivalenceResult(
            backend="unicorn", status="unverifiable", detail="signature uses an unsupported ABI type",
        )
    vectors = generate_test_vectors(sig, extra_vectors=extra_vectors, count=case_count)

    passed = 0
    unemulatable_orig = 0
    mismatches: list[MismatchRecord] = []

    for idx, vec in enumerate(vectors):
        ok_o, ret_o, bufs_o, err_o = _run_one_unicorn_call(orig_loaded, orig_entry, sig, vec)
        if not ok_o:
            unemulatable_orig += 1
            continue
        ok_r, ret_r, bufs_r, err_r = _run_one_unicorn_call(recon_loaded, recon_entry, sig, vec)
        if not ok_r:
            mismatches.append(
                MismatchRecord(
                    case_index=idx,
                    inputs=[repr(v) for v in vec],
                    original_output={"ret": ret_o},
                    reconstructed_output={"error": err_r},
                    reason=f"reconstructed function failed in emulator while original succeeded ({err_r})",
                )
            )
            continue

        if ret_o != ret_r or bufs_o != bufs_r:
            mismatches.append(
                MismatchRecord(
                    case_index=idx,
                    inputs=[repr(v) for v in vec],
                    original_output={"ret": ret_o, "bufs": {k: v.hex()[:64] for k, v in bufs_o.items()}},
                    reconstructed_output={"ret": ret_r, "bufs": {k: v.hex()[:64] for k, v in bufs_r.items()}},
                    reason=f"output mismatch on args={[repr(v) for v in vec]}: original={ret_o} vs reconstructed={ret_r}",
                )
            )
        else:
            passed += 1

    evaluated = passed + len(mismatches)
    if evaluated == 0:
        return BinaryEquivalenceResult(
            backend="unicorn",
            status="unverifiable",
            equivalent=False,
            cases_total=len(vectors),
            cases_passed=0,
            cases_unevaluable=unemulatable_orig,
            detail=(
                f"original function at {hex(orig_entry)} could not be isolated in bare Unicorn "
                f"({unemulatable_orig}/{len(vectors)} stopped — likely calls external libc/PLT or syscalls)"
            ),
        )

    if mismatches:
        first = mismatches[0]
        return BinaryEquivalenceResult(
            backend="unicorn",
            status="diverged",
            equivalent=False,
            cases_total=len(vectors),
            cases_passed=passed,
            cases_unevaluable=unemulatable_orig,
            mismatches=mismatches,
            detail=f"Unicorn differential diverged: {passed}/{len(vectors)} matched, {unemulatable_orig} unevaluable; first mismatch: {first.reason}",
            repair_hint=(
                f"Behavioral divergence against original binary on inputs {first.inputs}: "
                f"original produced {first.original_output}, your C produced {first.reconstructed_output}. "
                f"Check arithmetic, signedness, loop bounds, bit-shifts, and edge conditions."
            ),
        )

    if unemulatable_orig:
        return BinaryEquivalenceResult(
            backend="unicorn",
            status="unverifiable",
            cases_total=len(vectors),
            cases_passed=passed,
            cases_unevaluable=unemulatable_orig,
            detail=f"Unicorn matched {passed}/{len(vectors)} vectors; {unemulatable_orig} unevaluable on the original",
        )

    return BinaryEquivalenceResult(
        backend="unicorn",
        status="equivalent",
        equivalent=True,
        cases_total=evaluated,
        cases_passed=passed,
        detail=f"Unicorn machine-code differential PASSED: {passed}/{evaluated} test vectors matched original binary exactly.",
    )


def _gdb_call_one_binary(
    binary_path: Path,
    *,
    symbol_name: str | None,
    file_vaddr: int | None,
    is_pie: bool,
    args_list: list[list[int]],
    timeout: int = 30,
) -> tuple[bool, list[int], str]:
    """Run multiple integer-ABI function calls in one sandboxed GDB session using an isolated result file."""
    from . import sandbox

    gdb = shutil.which("gdb")
    if gdb is None or not sandbox.available():
        return False, [], "GDB or bubblewrap unavailable"

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        res_file = tdp / "gdb_results.txt"
        script_file = tdp / "driver.py"

        # Python-inside-GDB writes return values directly to a debugger-owned file,
        # completely separated from inferior stdout (prevents untrusted stdout spoofing).
        py_lines = [
            "import gdb, json, re",
            f"out_path = {str(res_file)!r}",
            f"sym_name = {symbol_name!r}",
            f"file_vaddr = {file_vaddr!r}",
            f"is_pie = {bool(is_pie)!r}",
            f"vectors = {args_list!r}",
            "def _find_base():",
            "    info = gdb.execute('info proc mappings', to_string=True)",
            "    for line in info.splitlines():",
            "        parts = line.split()",
            "        if len(parts) >= 5 and parts[0].startswith('0x'):",
            "            return int(parts[0], 16)",
            "    return 0",
            "results = []",
            "try:",
            "    gdb.execute('starti')",
            "    # Step until libc/main is mapped if main exists, else run from entry",
            "    try:",
            "        gdb.execute('tbreak main')",
            "        gdb.execute('continue')",
            "    except Exception:",
            "        pass",
            "    base = _find_base() if is_pie else 0",
            "    for vec in vectors:",
            "        arg_str = ', '.join(str(int(v)) for v in vec)",
            "        if sym_name:",
            "            expr = f'(long){sym_name}({arg_str})'",
            "        else:",
            "            addr = (base + int(file_vaddr)) if is_pie else int(file_vaddr)",
            "            proto = ', '.join(['long'] * len(vec)) if vec else 'void'",
            "            expr = f'((long (*)({proto})){hex(addr)})({arg_str})'",
            "        val = int(gdb.parse_and_eval(expr))",
            "        results.append(val)",
            "    with open(out_path, 'w') as fh:",
            "        json.dump({'ok': True, 'results': results}, fh)",
            "except Exception as exc:",
            "    with open(out_path, 'w') as fh:",
            "        json.dump({'ok': False, 'error': str(exc)}, fh)",
            "gdb.execute('quit')",
        ]
        script_file.write_text("\n".join(py_lines) + "\n", encoding="utf-8")

        cmd = [
            gdb, "--nx", "--nh", "--batch", "--quiet",
            "-ex", "set pagination off",
            "-ex", "set confirm off",
            "-ex", "set debuginfod enabled off",
            "-ex", "set auto-load off",
            "-ex", "set startup-with-shell off",
            "-ex", "set inferior-tty /dev/null",
            "-x", str(script_file),
            str(binary_path.resolve()),
        ]
        wrapped = sandbox.wrap(cmd, writable_dirs=[tdp], readonly_binds=[binary_path.resolve()])
        try:
            observed_run(
                wrapped, env={"PATH": os.defpath, "LC_ALL": "C"},
                capture_output=True, text=True, timeout=timeout, check=False,
            )
        except Exception as exc:
            return False, [], str(exc)

        if not res_file.is_file():
            return False, [], "GDB did not write debugger-controlled result file"
        import json as _json
        payload = _json.loads(res_file.read_text(encoding="utf-8"))
        if not payload.get("ok"):
            return False, [], str(payload.get("error") or "GDB call failed")
        return True, [int(x) for x in payload.get("results") or []], ""


def gdb_function_diff(
    original_binary: str | Path,
    recompiled_binary: str | Path,
    *,
    original_address: int,
    original_name: str | None = None,
    recompiled_name: str,
    reconstructed_c: str,
    extra_vectors: list[list[Any]] | None = None,
    case_count: int = 12,
    timeout: int = 30,
) -> BinaryEquivalenceResult:
    """Sandboxed GDB differential check for integer-ABI functions (works on stripped ELFs)."""
    from . import sandbox

    if shutil.which("gdb") is None or not sandbox.available():
        return BinaryEquivalenceResult(
            backend="gdb",
            status="unavailable",
            detail="sandboxed GDB differential requires gdb and bubblewrap",
        )

    orig_path = Path(original_binary)
    recon_path = Path(recompiled_binary)
    sig = parse_c_signature(reconstructed_c, recompiled_name)
    # Only non-void integer/scalar return-value functions are meaningfully verified via GDB return-value ABI
    if not sig.supported or sig.is_void or any(p.kind in {"cstr", "buf_in", "buf_out"} for p in sig.params) or len(sig.params) > 6:
        return BinaryEquivalenceResult(
            backend="gdb",
            status="unverifiable",
            detail="GDB differential requires a supported integer-only signature with at most six parameters",
        )

    vectors = [[int(x) for x in row] for row in generate_test_vectors(sig, extra_vectors=extra_vectors, count=case_count)]
    # Check PIE and normalize Ghidra 0x100000 base
    from .compiler_matcher import detect_build_profile
    orig_prof = detect_build_profile(orig_path)
    recon_prof = detect_build_profile(recon_path)

    file_vaddr = original_address - 0x100000 if (orig_prof.is_pie and original_address >= 0x100000) else original_address
    orig_sym = original_name if (original_name and _lookup_elf_symbol_address(orig_path, original_name)) else None

    ok_o, res_o, err_o = _gdb_call_one_binary(
        orig_path, symbol_name=orig_sym, file_vaddr=file_vaddr, is_pie=orig_prof.is_pie, args_list=vectors, timeout=timeout
    )
    if not ok_o or not vectors or len(res_o) != len(vectors):
        return BinaryEquivalenceResult(
            backend="gdb", status="unverifiable", cases_total=len(vectors),
            cases_unevaluable=len(vectors),
            detail=f"original GDB call did not yield a complete result set: {err_o}",
        )

    ok_r, res_r, err_r = _gdb_call_one_binary(
        recon_path, symbol_name=recompiled_name, file_vaddr=None, is_pie=recon_prof.is_pie, args_list=vectors, timeout=timeout
    )
    if not ok_r or len(res_r) != len(vectors):
        return BinaryEquivalenceResult(
            backend="gdb", status="unverifiable", cases_total=len(vectors),
            cases_unevaluable=len(vectors),
            detail=f"recompiled GDB call did not yield a complete result set: {err_r}",
        )

    passed = 0
    mismatches: list[MismatchRecord] = []
    for idx, (vec, vo, vr) in enumerate(zip(vectors, res_o, res_r)):
        mo = 0 if sig.is_void else _mask_return(vo, sig.return_bits, sig.return_signed)
        mr = 0 if sig.is_void else _mask_return(vr, sig.return_bits, sig.return_signed)
        if mo != mr:
            mismatches.append(
                MismatchRecord(
                    case_index=idx,
                    inputs=vec,
                    original_output=mo,
                    reconstructed_output=mr,
                    reason=f"GDB return mismatch on args={vec}: original={mo} vs reconstructed={mr}",
                )
            )
        else:
            passed += 1

    if mismatches:
        first = mismatches[0]
        return BinaryEquivalenceResult(
            backend="gdb",
            status="diverged",
            equivalent=False,
            cases_total=len(vectors),
            cases_passed=passed,
            mismatches=mismatches,
            detail=f"GDB differential DIVERGED: {passed}/{len(vectors)} passed; first: {first.reason}",
            repair_hint=f"Fix function logic: on inputs {first.inputs}, original returned {first.original_output} but reconstructed returned {first.reconstructed_output}.",
        )
    return BinaryEquivalenceResult(
        backend="gdb",
        status="equivalent",
        equivalent=True,
        cases_total=len(vectors),
        cases_passed=passed,
        detail=f"Sandboxed GDB differential PASSED: {passed}/{len(vectors)} inputs matched original binary.",
    )


def verify_function_behavior(
    original_binary: str | Path,
    recompiled_binary: str | Path,
    *,
    original_address: int,
    original_name: str | None = None,
    recompiled_name: str,
    reconstructed_c: str,
    extra_vectors: list[list[Any]] | None = None,
    case_count: int = 16,
) -> BinaryEquivalenceResult:
    """Run Unicorn machine-code differential first, falling back to sandboxed GDB when needed."""
    u_res = unicorn_function_diff(
        original_binary,
        recompiled_binary,
        original_address=original_address,
        recompiled_name=recompiled_name,
        reconstructed_c=reconstructed_c,
        extra_vectors=extra_vectors,
        case_count=case_count,
    )
    if u_res.status in {"equivalent", "diverged"} or u_res.cases_passed:
        return u_res

    g_res = gdb_function_diff(
        original_binary,
        recompiled_binary,
        original_address=original_address,
        original_name=original_name,
        recompiled_name=recompiled_name,
        reconstructed_c=reconstructed_c,
        extra_vectors=extra_vectors,
        case_count=case_count,
    )
    if g_res.status in {"equivalent", "diverged"}:
        return g_res

    result = u_res if u_res.cases_total >= g_res.cases_total else g_res
    original_detail = u_res.detail
    debugger_detail = g_res.detail
    result.detail = f"Unicorn: {original_detail}; GDB: {debugger_detail}"
    return result


def _run_bounded_cli(
    cmd: list[str], *, limiter: str, cwd: str, stdin_bytes: bytes,
    timeout: float, output_limit_bytes: int,
) -> subprocess.CompletedProcess[bytes]:
    bounded = [limiter, f"--fsize={output_limit_bytes}", "--core=0", "--", *cmd]
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = observed_run(
            bounded, cwd=cwd, env={"PATH": os.defpath, "LC_ALL": "C"},
            input=stdin_bytes, stdout=stdout, stderr=stderr, timeout=timeout, check=False,
        )
        streams = []
        for stream in (stdout, stderr):
            stream.seek(0)
            data = stream.read(output_limit_bytes)
            if len(data) >= output_limit_bytes:
                raise OSError("process reached the stdout or stderr capture limit")
            streams.append(data)
        file_limit_signal = getattr(signal, "SIGXFSZ", None)
        if file_limit_signal is not None and process.returncode in {-file_limit_signal, 128 + file_limit_signal}:
            raise OSError("process reached the file size limit")
        return subprocess.CompletedProcess(cmd, process.returncode, *streams)


def program_cli_diff(
    original_binary: str | Path,
    rebuilt_binary: str | Path,
    test_cases: list[dict[str, Any]],
    *,
    timeout: float = 20,
    suite_timeout: float = 120,
    output_limit_bytes: int = 1024 * 1024,
) -> BinaryEquivalenceResult:
    """Compare whole-program execution of original vs. rebuilt binary inside isolated bwrap sandboxes.

    Each test case is ``{"args": ["--flag", "val"], "stdin": "..."}``.
    Compares exit code and exact stdout and stderr bytes within shared wall
    time and per-stream file bounds. Resource exhaustion is unevaluable.
    """
    from . import sandbox

    if not all(math.isfinite(seconds) and seconds > 0 for seconds in (timeout, suite_timeout)):
        raise ValueError("CLI differential time budgets must be finite and positive")
    if type(output_limit_bytes) is not int or output_limit_bytes < 1:
        raise ValueError("CLI differential output limit must be a positive integer")

    limiter = shutil.which("prlimit")
    if not sandbox.available() or limiter is None:
        return BinaryEquivalenceResult(
            backend="cli_bwrap",
            status="unavailable",
            cases_total=len(test_cases),
            cases_unevaluable=len(test_cases),
            detail="sandboxed CLI differential requires both bubblewrap and util-linux prlimit",
        )
    if not test_cases:
        return BinaryEquivalenceResult(
            backend="cli_bwrap",
            status="unverifiable",
            detail="no CLI test cases supplied",
        )

    orig_p = Path(original_binary).resolve()
    rebuilt_p = Path(rebuilt_binary).resolve()
    if not orig_p.is_file() or not rebuilt_p.is_file():
        return BinaryEquivalenceResult(backend="cli_bwrap", status="error", detail="binary missing")

    deadline = time.monotonic() + suite_timeout
    passed = 0
    unevaluable: list[str] = []
    mismatches: list[MismatchRecord] = []

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        for idx, case in enumerate(test_cases):
            raw_args = case.get("args", [])
            argv = shlex.split(raw_args) if isinstance(raw_args, str) else [str(a) for a in raw_args]
            stdin_val = case.get("stdin", "")
            stdin_bytes = stdin_val.encode("utf-8") if isinstance(stdin_val, str) else bytes(stdin_val)

            if time.monotonic() >= deadline:
                unevaluable.extend(
                    f"case {number + 1}: suite deadline reached" for number in range(idx, len(test_cases))
                )
                break
            with tempfile.TemporaryDirectory(dir=tdp) as w_orig, tempfile.TemporaryDirectory(dir=tdp) as w_rec:
                results = []
                for binary, cwd in ((orig_p, w_orig), (rebuilt_p, w_rec)):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        unevaluable.append(f"case {idx + 1}: suite deadline reached")
                        break
                    try:
                        proc = _run_bounded_cli(
                            sandbox.wrap([str(binary), *argv], writable_dirs=[Path(cwd)], readonly_binds=[binary.parent]),
                            limiter=limiter, cwd=cwd, stdin_bytes=stdin_bytes,
                            timeout=min(timeout, remaining), output_limit_bytes=output_limit_bytes,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        unevaluable.append(f"case {idx + 1}: {exc}")
                        break
                    if proc.stderr.startswith((b"bwrap:", b"prlimit:")):
                        unevaluable.append(f"case {idx + 1}: sandbox launcher reported an execution error")
                        break
                    results.append(proc)
                if len(results) != 2:
                    continue

            p_orig, p_rec = results
            nsig = getattr(signal, "NSIG", 65)
            if p_orig.returncode < 0 or 128 < p_orig.returncode < 128 + nsig:
                unevaluable.append(f"case {idx + 1}: original terminated with signal-like status {p_orig.returncode}")
                continue

            if (
                p_rec.returncode != p_orig.returncode
                or p_rec.stdout != p_orig.stdout
                or p_rec.stderr != p_orig.stderr
            ):
                mismatches.append(
                    MismatchRecord(
                        idx,
                        {"args": argv, "stdin": stdin_val[:100] if isinstance(stdin_val, str) else ""},
                        {
                            "rc": p_orig.returncode,
                            "stdout": p_orig.stdout.decode("utf-8", errors="replace")[:300],
                            "stderr": p_orig.stderr.decode("utf-8", errors="replace")[:300],
                        },
                        {
                            "rc": p_rec.returncode,
                            "stdout": p_rec.stdout.decode("utf-8", errors="replace")[:300],
                            "stderr": p_rec.stderr.decode("utf-8", errors="replace")[:300],
                        },
                        f"CLI output/exit mismatch on args={argv}",
                    )
                )
            else:
                passed += 1

    if mismatches:
        first = mismatches[0]
        return BinaryEquivalenceResult(
            backend="cli_bwrap",
            status="diverged",
            equivalent=False,
            cases_total=len(test_cases),
            cases_passed=passed,
            cases_unevaluable=len(unevaluable),
            mismatches=mismatches,
            detail=f"Whole-program CLI differential DIVERGED: {passed}/{len(test_cases)} passed; first: {first.reason}",
            repair_hint=f"Whole-program mismatch on {first.inputs}: original={first.original_output} vs rebuilt={first.reconstructed_output}",
        )

    if unevaluable:
        return BinaryEquivalenceResult(
            backend="cli_bwrap",
            status="unverifiable",
            cases_total=len(test_cases),
            cases_passed=passed,
            cases_unevaluable=len(unevaluable),
            detail=f"CLI differential matched {passed}/{len(test_cases)}; first unevaluable case: {unevaluable[0]}",
        )

    return BinaryEquivalenceResult(
        backend="cli_bwrap",
        status="equivalent",
        equivalent=True,
        cases_total=len(test_cases),
        cases_passed=passed,
        detail=f"Whole-program sandboxed CLI differential PASSED: {passed}/{len(test_cases)} cases matched byte-for-byte.",
    )
