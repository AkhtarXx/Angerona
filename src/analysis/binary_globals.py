"""Deterministic binary global-data recovery, POSIX header inference, and linker deduplication.

Real production C binaries store critical runtime state in `.data`/`.bss` globals
(shared across multiple functions) and read-only tables/blobs in `.rodata` (such as
embedded text, structs, and lookup tables). Without deterministic recovery directly
from the binary's sections:
  1. Per-function LLM reconstruction guesses wrong initializers for `.data` globals.
  2. Separate functions invent incompatible variable names or redefine the same global,
     causing `multiple definition` or `undefined reference` errors at link time.
  3. POSIX/Linux binaries fail to compile when system headers (`<unistd.h>`, `<signal.h>`,
     `<sys/wait.h>`, `<sys/prctl.h>`, `<errno.h>`) are omitted from `reconstructed_types.h`.

This module solves all three problems deterministically with zero LLM calls.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# Standard C/POSIX runtime globals supplied by libc/CRT (never redefine in globals.c)
_LIBC_RUNTIME_GLOBALS = frozenset({
    "stdin", "stdout", "stderr",
    "optarg", "optind", "opterr", "optopt",
    "environ", "__environ", "_environ",
    "errno",
    "__bss_start", "_end", "_edata", "__data_start", "data_start",
    "_IO_stdin_used", "__dso_handle", "__TMC_END__",
    "__init_array_start", "__init_array_end",
    "__fini_array_start", "__fini_array_end",
    "__progname", "__progname_full",
    "program_invocation_name", "program_invocation_short_name",
    "__libc_single_threaded", "tzname", "timezone", "daylight",
})

_DAT_REF_RE = re.compile(r"\bDAT_([0-9a-fA-F]{6,16})\b")
_PTR_REF_RE = re.compile(r"\bPTR_DAT_([0-9a-fA-F]{6,16})\b")
_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")

# Map imported/referenced POSIX & libc symbols to required standard/system headers
_SYMBOL_HEADER_RULES: tuple[tuple[frozenset[str], tuple[str, ...], bool], ...] = (
    (
        frozenset({"__errno_location", "errno", "strerror", "perror"}),
        ("<errno.h>",),
        False,
    ),
    (
        frozenset({
            "fork", "vfork", "execve", "execvp", "execv", "execl", "execlp",
            "getpid", "getppid", "getpgrp", "setpgid", "setsid", "getsid",
            "tcsetpgrp", "tcgetpgrp", "getopt", "optarg", "optind", "opterr", "optopt",
            "read", "write", "close", "pipe", "dup", "dup2", "isatty",
            "sleep", "usleep", "access", "chdir", "getcwd", "unlink", "rmdir",
            "getuid", "geteuid", "getgid", "getegid", "setuid", "setgid", "_exit",
        }),
        ("<sys/types.h>", "<unistd.h>"),
        False,
    ),
    (
        frozenset({"getopt_long", "getopt_long_only"}),
        ("<getopt.h>",),
        False,
    ),
    (
        frozenset({"mprotect", "mmap", "munmap", "madvise", "msync", "mlock"}),
        ("<sys/mman.h>",),
        False,
    ),
    (
        frozenset({
            "sigaction", "sigprocmask", "sigemptyset", "sigfillset",
            "sigdelset", "sigaddset", "sigismember", "sigtimedwait",
            "sigwaitinfo", "sigwait", "sigsuspend", "kill", "killpg",
            "raise", "strsignal", "signal", "sigset_t", "siginfo_t",
        }),
        ("<signal.h>",),
        True,
    ),
    (
        frozenset({"waitpid", "wait", "waitid", "wait3", "wait4"}),
        ("<sys/types.h>", "<sys/wait.h>"),
        False,
    ),
    (
        frozenset({"timespec", "clock_gettime", "nanosleep", "time", "localtime", "gmtime", "strftime", "gettimeofday"}),
        ("<time.h>",),
        False,
    ),
    (
        frozenset({"open", "openat", "fcntl", "creat"}),
        ("<fcntl.h>",),
        False,
    ),
    (
        frozenset({"stat", "lstat", "fstat", "chmod", "fchmod", "mkdir", "umask"}),
        ("<sys/stat.h>",),
        False,
    ),
    (
        frozenset({"socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom", "setsockopt", "getsockopt"}),
        ("<sys/socket.h>", "<netinet/in.h>", "<arpa/inet.h>"),
        False,
    ),
    (
        frozenset({"pthread_create", "pthread_join", "pthread_mutex_lock", "pthread_mutex_init"}),
        ("<pthread.h>",),
        False,
    ),
    (
        frozenset({"dlopen", "dlsym", "dlclose"}),
        ("<dlfcn.h>",),
        False,
    ),
    (
        frozenset({"basename", "asprintf", "vasprintf", "memmem", "strcasestr", "strndup", "strdup"}),
        (),
        True,  # needs _GNU_SOURCE; GNU basename lives in <string.h> (avoid <libgen.h> collision)
    ),
)

_LINUX_PRCTL_SYMS = frozenset({"prctl"})


def infer_required_headers(
    imports: list[str] | set[str],
    decompiled_texts: list[str],
    *,
    binary_format: str = "elf",
) -> tuple[list[str], list[str]]:
    """Infer feature-test macros and system `#include` lines from binary imports & decompilation.

    Returns ``(prelude_lines, include_lines)``. ``prelude_lines`` (such as
    ``#define _GNU_SOURCE``) MUST be emitted before the very first ``#include``.
    """
    if binary_format == "pe":
        # MinGW's windows.h supplies DWORD/LPSTR/HLOCAL/HANDLE and the Win32
        # prototypes used by decompiled MSVC code.  Without it, every PE
        # reconstruction fails on unknown Windows types.
        return [], ["#include <windows.h>"]
    if binary_format not in {"elf", "macho", "unknown", ""}:
        return [], []

    tokens: set[str] = {str(s).strip() for s in imports if str(s).strip()}
    for txt in decompiled_texts:
        if txt:
            tokens.update(_IDENT_RE.findall(txt))

    need_gnu_source = False
    headers: list[str] = []
    seen: set[str] = set()

    def _add(hdr: str) -> None:
        if hdr not in seen:
            seen.add(hdr)
            headers.append(hdr)

    for sym_set, hdrs, wants_gnu in _SYMBOL_HEADER_RULES:
        if tokens & sym_set:
            if wants_gnu:
                need_gnu_source = True
            for h in hdrs:
                _add(h)

    prelude: list[str] = []
    if need_gnu_source and binary_format in {"elf", "unknown", ""}:
        prelude.extend([
            "#ifndef _GNU_SOURCE",
            "#define _GNU_SOURCE",
            "#endif",
        ])

    include_lines = [f"#include {h}" for h in headers]
    if (tokens & _LINUX_PRCTL_SYMS) and binary_format in {"elf", "unknown", ""}:
        include_lines.extend([
            "#ifdef __linux__",
            "#include <sys/prctl.h>",
            "#endif",
        ])

    return prelude, include_lines


@dataclass
class RecoveredGlobal:
    """Single global variable or read-only data object recovered from the binary."""

    c_name: str
    ghidra_alias: str  # e.g. "DAT_00605130" or ""
    address: int
    section: str       # ".data", ".bss", ".data.rel.ro", ".rodata"
    size: int
    c_type: str        # e.g. "int32_t", "uint32_t", "unsigned char", "struct timespec"
    array_len: int | None
    extern_decl: str
    definition_c: str
    value_preview: str
    relocated: bool = False  # pointer slots filled from dynamic relocations

    def as_dict(self) -> dict[str, Any]:
        return {
            "c_name": self.c_name,
            "ghidra_alias": self.ghidra_alias,
            "address": hex(self.address),
            "section": self.section,
            "size": self.size,
            "c_type": self.c_type,
            "array_len": self.array_len,
            "value_preview": self.value_preview,
        }


@dataclass
class RecoveredGlobalsResult:
    """Complete deterministic binary global-data recovery output."""

    globals_list: list[RecoveredGlobal] = field(default_factory=list)
    rodata_hints: list[str] = field(default_factory=list)
    header_externs: str = ""
    globals_c: str = ""
    prompt_summary: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "count": len(self.globals_list),
            "rodata_hints_count": len(self.rodata_hints),
            "globals": [g.as_dict() for g in self.globals_list],
        }


def _c_byte_array_init(raw: bytes, *, per_line: int = 16) -> str:
    rows: list[str] = []
    for i in range(0, len(raw), per_line):
        chunk = raw[i : i + per_line]
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in chunk))
    return "{\n" + ",\n".join(rows) + "\n}"


def _printable_preview(raw: bytes, limit: int = 64) -> str:
    if not raw:
        return ""
    # Trim trailing NULs for display
    trimmed = raw.split(b"\x00", 1)[0]
    printable = sum(1 for b in trimmed[:limit] if 32 <= b < 127 or b in (9, 10, 13))
    if trimmed and printable >= max(1, int(0.8 * len(trimmed[:limit]))):
        text = trimmed[:limit].decode("utf-8", errors="replace").replace("\n", "\\n").replace("\r", "\\r")
        suffix = "..." if len(trimmed) > limit else ""
        return f'"{text}{suffix}"'
    return "hex:" + raw[: min(16, len(raw))].hex()


def _extract_c_string_from_bytes(sec_data: bytes, offset: int, max_len: int = 256) -> str | None:
    if offset < 0 or offset >= len(sec_data):
        return None
    end = sec_data.find(b"\x00", offset, min(len(sec_data), offset + max_len))
    if end == -1 or end == offset:
        return None
    raw = sec_data[offset:end]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("utf-8", errors="replace")
    return None


def _sanitize_ident(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", (name or "").strip())
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"g_{cleaned}" if cleaned else fallback
    return cleaned


def recover_binary_globals(
    binary_path: str | Path,
    ordered_funcs: list[dict[str, Any]],
) -> RecoveredGlobalsResult:
    """Deterministically recover referenced `.data`/`.bss`/`.rodata` globals from an ELF binary."""
    bp = Path(binary_path)
    if not bp.is_file():
        return RecoveredGlobalsResult()

    try:
        from elftools.elf.elffile import ELFFile
    except Exception:
        return RecoveredGlobalsResult()

    all_decomp = "\n".join(
        str(f.get("decompiled") or f.get("decompilation") or "")
        for f in ordered_funcs
    )
    if not all_decomp.strip():
        return RecoveredGlobalsResult()

    decomp_idents = set(_IDENT_RE.findall(all_decomp))
    dat_refs_by_addr: dict[int, str] = {}
    for m in _DAT_REF_RE.finditer(all_decomp):
        hex_part = m.group(1)
        try:
            addr = int(hex_part, 16)
        except ValueError:
            continue
        dat_refs_by_addr.setdefault(addr, f"DAT_{hex_part}")

    sections_info: list[dict[str, Any]] = []
    named_objects: dict[int, tuple[str, int]] = {}  # addr -> (name, size)
    all_sym_addrs: list[int] = []
    relative_relocs: dict[int, int] = {}

    try:
        with bp.open("rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return RecoveredGlobalsResult()
            fh.seek(0)
            elf = ELFFile(fh)
            little_endian = elf.little_endian
            ptr_size = 8 if elf.elfclass == 64 else 4

            for sec in elf.iter_sections():
                sname = sec.name or ""
                sa = int(sec["sh_addr"])
                ss = int(sec["sh_size"])
                if sa <= 0 or ss <= 0:
                    continue
                if sname in {".data", ".bss", ".data.rel.ro", ".rodata"}:
                    raw = b"" if sec["sh_type"] == "SHT_NOBITS" else sec.data()
                    sections_info.append({
                        "name": sname,
                        "va": sa,
                        "size": ss,
                        "nobits": sec["sh_type"] == "SHT_NOBITS",
                        "data": raw,
                    })

            # RELATIVE relocations: where a PIE stores a pointer, the target is the addend.
            for sec in elf.iter_sections():
                if sec["sh_type"] == "SHT_RELA":
                    for rel in sec.iter_relocations():
                        if rel["r_info_type"] in (8, 1027, 23):  # x86_64/i386, AArch64, ARM RELATIVE
                            relative_relocs[int(rel["r_offset"])] = int(rel["r_addend"])

            for tbl_name in (".dynsym", ".symtab"):
                tbl = elf.get_section_by_name(tbl_name)
                if tbl is None:
                    continue
                for sym in tbl.iter_symbols():
                    sv = int(sym["st_value"])
                    ssz = int(sym["st_size"])
                    sname = sym.name or ""
                    if sv <= 0 or not sname:
                        continue
                    all_sym_addrs.append(sv)
                    if sym["st_info"]["type"] != "STT_OBJECT":
                        continue
                    if sname in _LIBC_RUNTIME_GLOBALS or sname.startswith(("completed.", "__")):
                        continue
                    if sname in decomp_idents:
                        prev = named_objects.get(sv)
                        if prev is None or ssz > prev[1]:
                            named_objects[sv] = (sname, ssz)
    except Exception:
        return RecoveredGlobalsResult()

    if not sections_info:
        return RecoveredGlobalsResult()

    def _find_sec_raw(va: int) -> dict[str, Any] | None:
        for s in sections_info:
            if s["va"] <= va < s["va"] + s["size"]:
                return s
        return None

    # Decompiler names carry the decompiler's image base: Ghidra loads PIE/ET_DYN at 0x100000,
    # so DAT_001060bd lives at file vaddr 0x60bd. For ET_EXEC the decompiler
    # honors the ELF's own absolute addresses, so the bias is structurally 0;
    # for ET_DYN the base is the decompiler's runtime choice (not in the ELF),
    # so keep the reference vote there — with the header check as a guard, a
    # large .bss can no longer outvote the ELF type on non-PIE targets.
    is_non_pie = False
    try:
        from elftools.elf.elffile import ELFFile

        with open(str(binary_path), "rb") as fh:
            is_non_pie = ELFFile(fh).header["e_type"] == "ET_EXEC"
    except Exception:
        is_non_pie = False
    if is_non_pie and any(_find_sec_raw(a) for a in dat_refs_by_addr):
        load_bias = 0
    else:
        load_bias = max(
            (0, 0x100000, 0x10000, 0x400000, 0x8048000),
            key=lambda bias: sum(1 for a in dat_refs_by_addr if a >= bias and _find_sec_raw(a - bias)),
        )
    # Work in file virtual addresses from here on; the DAT_* names stay as the decompiler wrote them.
    dat_refs_by_addr = {a - load_bias: tok for a, tok in dat_refs_by_addr.items() if a >= load_bias}
    _find_sec = _find_sec_raw

    # Gather all candidate addresses (both named STT_OBJECTs and referenced DAT_* globals)
    candidate_addrs: set[int] = set(named_objects.keys())
    rodata_hints: list[str] = []

    for va, dat_tok in sorted(dat_refs_by_addr.items()):
        sec = _find_sec(va)
        if sec is None:
            continue
        if sec["name"] == ".rodata":
            off = va - sec["va"]
            cstr = _extract_c_string_from_bytes(sec["data"], off, max_len=160)
            if cstr is not None:
                escaped = cstr.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
                rodata_hints.append(f'`{dat_tok}` @ {hex(va)} (.rodata C string) = `"{escaped}"`')
            else:
                # Could be a read-only numeric table; show first 32 bytes as hint
                sample = sec["data"][off : off + 32]
                if sample:
                    rodata_hints.append(f"`{dat_tok}` @ {hex(va)} (.rodata bytes) = `{sample.hex()}`")
            continue
        candidate_addrs.add(va)

    if not candidate_addrs and not rodata_hints:
        return RecoveredGlobalsResult()

    # Known address boundaries per section (used to bound unnamed DAT_* sizes accurately)
    all_boundaries = sorted(set(all_sym_addrs) | candidate_addrs)
    endian_prefix = "<" if little_endian else ">"
    recovered: list[RecoveredGlobal] = []
    used_names: set[str] = set()

    for va in sorted(candidate_addrs):
        sec = _find_sec(va)
        if sec is None:
            continue
        if sec["name"] == ".rodata" and va not in named_objects:
            continue
        sec_end = sec["va"] + sec["size"]
        next_addrs = [a for a in all_boundaries if va < a <= sec_end]
        max_span = (next_addrs[0] - va) if next_addrs else (sec_end - va)
        if max_span <= 0:
            continue

        off = va - sec["va"]
        nobits = bool(sec["nobits"])
        dat_alias = dat_refs_by_addr.get(va, "")
        named_info = named_objects.get(va)

        if named_info is not None:
            raw_sym_name, sym_size = named_info
            c_name = _sanitize_ident(raw_sym_name, f"g_obj_{va:08x}")
            size = sym_size if sym_size > 0 else min(max_span, 4)
        else:
            prefix = "g_bss" if sec["name"] == ".bss" else "g_data"
            c_name = f"{prefix}_{va:08x}"
            size = 0  # inferred from usage + max_span below

        if c_name in used_names:
            c_name = f"{c_name}_{va:x}"
        used_names.add(c_name)

        # Inspect decompiled C usage patterns for this global
        usage_toks = [t for t in (named_info[0] if named_info else "", dat_alias) if t]
        usage_lines = [
            ln for ln in all_decomp.splitlines()
            if any(re.search(rf"\b{re.escape(t)}\b", ln) for t in usage_toks)
        ]
        usage_blob = "\n".join(usage_lines)

        raw_bytes = b"" if nobits else sec["data"][off : off + min(max_span, 65536)]

        # Case A: Named large array / buffer object (e.g., embedded LICENSE text or table)
        if named_info is not None and size > 8 and size <= 65536:
            obj_bytes = bytes(size) if nobits else sec["data"][off : off + size]
            preview = _printable_preview(obj_bytes)
            extern_decl = f"extern unsigned char {c_name}[{size}];"
            if nobits or all(b == 0 for b in obj_bytes):
                defn_c = f"unsigned char {c_name}[{size}];"
            else:
                defn_c = (
                    f"/* {c_name} @ {hex(va)} ({sec['name']}, {size} bytes, preview={preview}) */\n"
                    f"unsigned char {c_name}[{size}] = {_c_byte_array_init(obj_bytes)};"
                )
            recovered.append(
                RecoveredGlobal(
                    c_name=c_name,
                    ghidra_alias=dat_alias,
                    address=va,
                    section=sec["name"],
                    size=size,
                    c_type="unsigned char",
                    array_len=size,
                    extern_decl=extern_decl,
                    definition_c=defn_c,
                    value_preview=preview,
                )
            )
            continue

        # Case B: `struct timespec` reference in decompiled C
        if re.search(r"\btimespec\s*\*\s*\)\s*&\s*" + re.escape(dat_alias or c_name), usage_blob) and max_span >= 2 * ptr_size:
            fmt = f"{endian_prefix}{'qq' if ptr_size == 8 else 'ii'}"
            tv_sec, tv_nsec = (0, 0) if nobits else struct.unpack_from(fmt, raw_bytes, 0)
            extern_decl = f"extern struct timespec {c_name};"
            defn_c = f"struct timespec {c_name} = {{ {tv_sec}, {tv_nsec} }};"
            recovered.append(
                RecoveredGlobal(
                    c_name=c_name,
                    ghidra_alias=dat_alias,
                    address=va,
                    section=sec["name"],
                    size=2 * ptr_size,
                    c_type="struct timespec",
                    array_len=None,
                    extern_decl=extern_decl,
                    definition_c=defn_c,
                    value_preview=f"{{ .tv_sec = {tv_sec}, .tv_nsec = {tv_nsec} }}",
                )
            )
            continue

        # Case C: Indexed 32-bit word array / bitset (e.g. `*(uint *)(&DAT_... + (... >> 5) * 4)`)
        if (
            size == 0
            and max_span >= 16
            and (
                re.search(rf"&\s*{re.escape(dat_alias)}\s*\+", usage_blob)
                or re.search(rf"\b{re.escape(dat_alias)}\s*\[", usage_blob)
            )
        ):
            elem_count = min(max_span // 4, 256)
            if elem_count >= 2:
                extern_decl = f"extern uint32_t {c_name}[{elem_count}];"
                if nobits or all(b == 0 for b in raw_bytes[: elem_count * 4]):
                    defn_c = f"uint32_t {c_name}[{elem_count}];"
                    preview = f"uint32_t[{elem_count}] = {{0}}"
                else:
                    vals = [
                        struct.unpack_from(f"{endian_prefix}I", raw_bytes, i * 4)[0]
                        for i in range(elem_count)
                    ]
                    defn_c = f"uint32_t {c_name}[{elem_count}] = {{ " + ", ".join(f"{v}u" for v in vals) + " };"
                    preview = f"uint32_t[{elem_count}] = {{{vals[0]}, ...}}"
                recovered.append(
                    RecoveredGlobal(
                        c_name=c_name,
                        ghidra_alias=dat_alias,
                        address=va,
                        section=sec["name"],
                        size=elem_count * 4,
                        c_type="uint32_t",
                        array_len=elem_count,
                        extern_decl=extern_decl,
                        definition_c=defn_c,
                        value_preview=preview,
                    )
                )
                continue

        # Case D: 1-byte flag/char scalar
        is_byte_usage = bool(
            re.search(rf"\b{re.escape(dat_alias or c_name)}\s*(?:==|!=|=)\s*'\\", usage_blob)
            or size == 1
            or max_span == 1
        )
        if is_byte_usage:
            val = 0 if (nobits or not raw_bytes) else raw_bytes[0]
            extern_decl = f"extern uint8_t {c_name};"
            defn_c = f"uint8_t {c_name} = {val}u;"
            recovered.append(
                RecoveredGlobal(
                    c_name=c_name,
                    ghidra_alias=dat_alias,
                    address=va,
                    section=sec["name"],
                    size=1,
                    c_type="uint8_t",
                    array_len=None,
                    extern_decl=extern_decl,
                    definition_c=defn_c,
                    value_preview=str(val),
                )
            )
            continue

        # Case E: 8-byte scalar
        if size == 8:
            val = 0 if (nobits or len(raw_bytes) < 8) else struct.unpack_from(f"{endian_prefix}Q", raw_bytes, 0)[0]
            extern_decl = f"extern uint64_t {c_name};"
            defn_c = f"uint64_t {c_name} = {val}ULL;"
            recovered.append(
                RecoveredGlobal(
                    c_name=c_name,
                    ghidra_alias=dat_alias,
                    address=va,
                    section=sec["name"],
                    size=8,
                    c_type="uint64_t",
                    array_len=None,
                    extern_decl=extern_decl,
                    definition_c=defn_c,
                    value_preview=str(val),
                )
            )
            continue

        # Default Case F: 4-byte scalar (`uint32_t` for named unsigned-looking lengths or `int32_t` general)
        is_unsigned = bool(
            (named_info and ("len" in c_name.lower() or "size" in c_name.lower() or "count" in c_name.lower()))
            or re.search(rf"\(ulong\)\s*{re.escape(c_name)}\b", usage_blob)
        )
        if is_unsigned:
            val_u = 0 if (nobits or len(raw_bytes) < 4) else struct.unpack_from(f"{endian_prefix}I", raw_bytes, 0)[0]
            c_type = "uint32_t"
            extern_decl = f"extern uint32_t {c_name};"
            defn_c = f"uint32_t {c_name} = {val_u}u;"
            preview = str(val_u)
        else:
            val_i = 0 if (nobits or len(raw_bytes) < 4) else struct.unpack_from(f"{endian_prefix}i", raw_bytes, 0)[0]
            c_type = "int32_t"
            extern_decl = f"extern int32_t {c_name};"
            defn_c = f"int32_t {c_name} = {val_i};"
            preview = str(val_i)
        recovered.append(
            RecoveredGlobal(
                c_name=c_name,
                ghidra_alias=dat_alias,
                address=va,
                section=sec["name"],
                size=4,
                c_type=c_type,
                array_len=None,
                extern_decl=extern_decl,
                definition_c=defn_c,
                value_preview=preview,
            )
        )

    # .rodata DAT_* the code names as symbols need real bytes, not only prompt hints.
    by_addr = {g.address: g for g in recovered}
    rodata_bounds = sorted(set(all_sym_addrs) | set(dat_refs_by_addr))

    def _rodata_global(va: int, name: str) -> RecoveredGlobal | None:
        sec = _find_sec(va)
        if sec is None or sec["name"] != ".rodata" or name in used_names:
            return None
        off = va - sec["va"]
        cstr = _extract_c_string_from_bytes(sec["data"], off, max_len=4096)
        if cstr is not None:
            size = len(cstr.encode("latin-1", "replace")) + 1
        else:
            nxt = [a for a in rodata_bounds if a > va]
            size = max(1, min((nxt[0] - va) if nxt else 64, 256, sec["va"] + sec["size"] - va))
        data = sec["data"][off:off + size]
        used_names.add(name)
        return RecoveredGlobal(
            c_name=name, ghidra_alias="", address=va, section=".rodata", size=len(data),
            c_type="const unsigned char", array_len=len(data),
            extern_decl=f"extern const unsigned char {name}[];",
            definition_c=(f"/* {name} @ {hex(va)} (.rodata, {len(data)} bytes, preview={_printable_preview(data)}) */\n"
                          f"const unsigned char {name}[{len(data)}] = {_c_byte_array_init(data)};"),
            value_preview=_printable_preview(data),
        )

    for va, dat_tok in sorted(dat_refs_by_addr.items()):
        if va not in by_addr:
            g = _rodata_global(va, dat_tok)
            if g is not None:
                recovered.append(g)
                by_addr[va] = g

    # PTR_DAT_*: a pointer slot filled by a RELATIVE relocation -> point at the recovered target.
    for m in sorted(set(_PTR_REF_RE.findall(all_decomp))):
        slot = int(m, 16) - load_bias
        target = relative_relocs.get(slot)
        name = f"PTR_DAT_{m}"
        if target is None or name in used_names:
            continue
        tgt = by_addr.get(target) or _rodata_global(target, f"DAT_{target + load_bias:08x}")
        if tgt is None:
            continue
        if tgt.address not in by_addr:
            recovered.append(tgt)
            by_addr[tgt.address] = tgt
        used_names.add(name)
        recovered.append(RecoveredGlobal(
            c_name=name, ghidra_alias="", address=slot, section=".data", size=ptr_size,
            c_type="void *", array_len=None, extern_decl=f"extern void *{name};",
            definition_c=f"void *{name} = (void *)&{tgt.c_name};  /* RELATIVE reloc -> {hex(target)} */",
            value_preview=f"&{tgt.c_name}",
            relocated=True,
        ))

    # Render extern header declarations + globals.c + LLM prompt summary
    hdr_lines: list[str] = []
    c_lines: list[str] = [
        "/* Angerona Recovered Binary Globals (.data / .bss / .data.rel.ro)",
        f" * Extracted deterministically from: {bp.name}",
        " * Single authoritative definition for cross-module linking.",
        " */",
        "",
        '#include "reconstructed_types.h"',
        "",
    ]
    prompt_lines: list[str] = []

    if recovered:
        hdr_lines.append("/* Recovered shared binary globals (authoritatively defined in src/globals.c) */")
        prompt_lines.append(
            "SHARED BINARY GLOBALS (ALREADY DEFINED in `src/globals.c` & DECLARED `extern` in `reconstructed_types.h` — "
            "USE THESE EXACT NAMES AND NEVER RE-DEFINE THEM!):"
        )
        for g in recovered:
            hdr_lines.append(g.extern_decl)
            if g.ghidra_alias and g.ghidra_alias != g.c_name:
                hdr_lines.append(f"#define {g.ghidra_alias} {g.c_name}")
            c_lines.append(g.definition_c)
            c_lines.append("")
            alias_note = f" (Ghidra `{g.ghidra_alias}`)" if g.ghidra_alias else ""
            prompt_lines.append(
                f"  - `{g.c_name}`{alias_note} @ {hex(g.address)} [{g.section}, {g.size}B]: "
                f"`{g.extern_decl}`  // exact binary initial value: {g.value_preview}"
            )

    if rodata_hints:
        prompt_lines.append("\nRECOVERED `.rodata` CONSTANTS / STRINGS FROM BINARY:")
        for rh in rodata_hints[:24]:
            prompt_lines.append(f"  - {rh}")

    return RecoveredGlobalsResult(
        globals_list=recovered,
        rodata_hints=rodata_hints,
        header_externs="\n".join(hdr_lines),
        globals_c="\n".join(c_lines) if recovered else "",
        prompt_summary="\n".join(prompt_lines),
    )


# Top-level non-static variable definition matcher (used at brace-depth 0)
_TOP_LEVEL_VAR_RE = re.compile(
    r"^(?P<indent>[ \t]*)"
    r"(?P<type>(?:(?:const|volatile|unsigned|signed|long|short|struct|enum|union)\s+)*"
    r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\*+\s*|\s+))"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P<dims>(?:\s*\[[^\]]*\])*)"
    r"\s*(?:=|;)"
)


def deduplicate_project_globals(source_files: list[Path], *, preserve_order: bool = False) -> list[str]:
    """Eliminate duplicate top-level non-static global definitions across assembled `.c` files.

    Processes `globals.c` first (if present) so deterministically recovered binary globals
    always retain the single authoritative definition; any duplicate file-scope definition
    of the same symbol emitted by an LLM in another `.c` module is rewritten to `extern`.
    Returns a list of deduplicated symbol names for observability.
    """
    if preserve_order:
        ordered = [p for p in source_files if p.name == "globals.c"] + [p for p in source_files if p.name != "globals.c"]
    else:
        ordered = sorted(source_files, key=lambda p: (0 if p.name == "globals.c" else 1, p.name))
    defined_globals: set[str] = set()
    deduped: list[str] = []

    for src_path in ordered:
        if not src_path.is_file():
            continue
        text = src_path.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        out_lines: list[str] = []
        brace_depth = 0
        in_block_comment = False
        i = 0
        modified = False

        while i < len(lines):
            line = lines[i]
            stripped = line.strip()

            # Track multi-line block comments coarsely so comment text doesn't confuse depth
            if in_block_comment:
                out_lines.append(line)
                if "*/" in stripped:
                    in_block_comment = False
                i += 1
                continue
            if stripped.startswith("/*") and "*/" not in stripped:
                in_block_comment = True
                out_lines.append(line)
                i += 1
                continue

            if (
                brace_depth == 0
                and stripped
                and not stripped.startswith(("#", "//", "/*", "static ", "extern ", "typedef ", "return "))
                and not re.match(r"^(?:struct|enum|union)\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:\{|;)", stripped)
                and "(" not in stripped.split("=", 1)[0]
            ):
                m = _TOP_LEVEL_VAR_RE.match(line)
                if m:
                    var_name = m.group("name")
                    var_type = m.group("type").strip()
                    var_dims = m.group("dims") or ""
                    # Consume through terminating semicolon (handles multi-line array/struct initializers)
                    stmt_lines = [line]
                    stmt_depth = line.count("{") - line.count("}")
                    j = i
                    while not (stmt_depth <= 0 and ";" in lines[j]) and j + 1 < len(lines):
                        j += 1
                        stmt_lines.append(lines[j])
                        stmt_depth += lines[j].count("{") - lines[j].count("}")

                    if var_name in defined_globals:
                        out_lines.append(
                            f"{m.group('indent')}extern {var_type} {var_name}{var_dims}; "
                            f"/* deduplicated shared global */"
                        )
                        deduped.append(f"{src_path.name}:{var_name}")
                        modified = True
                        i = j + 1
                        continue
                    defined_globals.add(var_name)
                    out_lines.extend(stmt_lines)
                    i = j + 1
                    continue

            # Update brace depth ignoring char/string literals naively via quote strip
            cleaned = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//.*$', "", line)
            brace_depth = max(0, brace_depth + cleaned.count("{") - cleaned.count("}"))
            out_lines.append(line)
            i += 1

        if modified:
            src_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    return deduped
