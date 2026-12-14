"""Resolve JNI function registration in Android native libraries.

Big apps move sensitive logic into C/C++ and — critically — often do NOT use
the static ``Java_com_app_Native_xxx`` naming convention.  They register
methods dynamically inside ``JNI_OnLoad`` via ``RegisterNatives``, whose
``JNINativeMethod[]`` table lives in ``.data.rel.ro``:

    struct JNINativeMethod { const char* name; const char* sig; void* fn; }

Without resolving this table, analysts (and AI) stare at thousands of
anonymous ``FUN_00102340`` entries.  This module recovers the
``name / signature / fn_addr`` triples statically from bytes + ELF metadata,
so the audit graph can bind real names to real code.

Trust: parsed-from-untrusted-binary — TRUST_TAG "untrusted_child".
"""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field

from src.analysis.native_elf import (
    PT_LOAD,
    SHT_DYNSYM,
    NativeElf,
    parse_elf,
)

TRUST_TAG = "untrusted_child"

_JVM_ARG = r"\[*(?:[ZBCSIJFD]|L[A-Za-z0-9_/$]+;)"
_DESCRIPTOR_RE = re.compile(rf"^!?\((?:{_JVM_ARG})*\)(?:V|{_JVM_ARG})$")
_RODATA_SIG_RE = re.compile(
    rb"\((?:\[*[ZBCSIJFD]|\[*L[A-Za-z0-9_/$]+;)*\)(?:V|\[*[ZBCSIJFD]|\[*L[A-Za-z0-9_/$]+;)"
)
_RODATA_CLASS_RE = re.compile(rb"(?:com|org|net|io|app|edu|dev)/[A-Za-z0-9_/$]{3,120}")

# ELF section / dynamic relocation constants
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_HASH = 5
_SHT_DYNAMIC = 6
_SHT_NOTE = 7
_SHT_NOBITS = 8
_SHT_REL = 9
_SHT_GNU_HASH = 0x6FFFFFF6

_DT_RELA = 7
_DT_RELASZ = 8
_DT_RELAENT = 9
_DT_REL = 17
_DT_RELSZ = 18
_DT_RELENT = 19

# Machine types
_EM_386 = 3
_EM_ARM = 40
_EM_X86_64 = 62
_EM_AARCH64 = 183
_EM_RISCV = 243

# Relative relocation types by machine
_RELATIVE_RELOC_TYPES: dict[int, set[int]] = {
    _EM_AARCH64: {1027},  # R_AARCH64_RELATIVE
    _EM_X86_64: {8},      # R_X86_64_RELATIVE
    _EM_RISCV: {3},       # R_RISCV_RELATIVE
    _EM_ARM: {23},        # R_ARM_RELATIVE
    _EM_386: {8},         # R_386_RELATIVE
}

# Symbol-backed absolute/data relocation types by machine
_SYM_RELOC_TYPES: dict[int, set[int]] = {
    _EM_AARCH64: {257, 1025},  # R_AARCH64_ABS64, R_AARCH64_GLOB_DAT
    _EM_X86_64: {1, 6},        # R_X86_64_64, R_X86_64_GLOB_DAT
    _EM_RISCV: {2},            # R_RISCV_64
    _EM_ARM: {2, 21},          # R_ARM_ABS32, R_ARM_GLOB_DAT
    _EM_386: {1, 6},           # R_386_32, R_386_GLOB_DAT
}

_SKIP_SECTION_TYPES = frozenset({
    _SHT_SYMTAB, _SHT_STRTAB, _SHT_RELA, _SHT_HASH,
    _SHT_DYNAMIC, _SHT_NOTE, _SHT_NOBITS, _SHT_REL,
    SHT_DYNSYM, _SHT_GNU_HASH,
})

_SKIP_SECTION_PREFIXES = (
    ".eh_frame", ".debug", ".zdebug", ".comment", ".arm.", ".note",
    ".dynstr", ".strtab", ".shstrtab", ".rela", ".rel.", ".plt",
    ".hash", ".gnu.",
)

_DART_AOT_MARKERS = frozenset({
    "_kDartVmSnapshotData",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
})

_MAX_RELOC_ENTRIES = 200_000
_MAX_SECTION_SCAN_BYTES = 256 * 1024  # 256 KiB per section (word-aligned)


@dataclass(frozen=True)
class RegisteredNative:
    java_name: str
    signature: str
    fn_addr: int

    def label(self) -> str:
        return f"{self.java_name}{self.signature}"


@dataclass(frozen=True)
class JniRegistrationResult:
    status: str  # resolved | partial | none | not_elf
    statically_named: list[str]  # Java_* exports already self-describing
    dynamically_registered: list[RegisteredNative]
    jni_onload_present: bool
    registernatives_imported: bool
    note: str
    trust: str = TRUST_TAG
    stack_registration_hints: list[dict[str, str]] = field(default_factory=list)

    @property
    def resolved_count(self) -> int:
        return len(self.dynamically_registered)


def _looks_like_descriptor(sig: str) -> bool:
    return bool(_DESCRIPTOR_RE.match(sig))


def _dynsym_addr_table(data: bytes, elf: NativeElf) -> list[int]:
    """Read raw st_value array indexed by dynsym index for symbol relocations."""
    ent = 24 if elf.is64 else 16
    val_off = 8 if elf.is64 else 4
    val_fmt = elf.endian + ("Q" if elf.is64 else "I")
    for sec in elf.sections:
        if sec.sh_type != SHT_DYNSYM or sec.size < ent:
            continue
        end = min(sec.offset + sec.size, len(data))
        count = min((end - sec.offset) // ent, 65536)
        addrs: list[int] = []
        base = sec.offset
        for idx in range(count):
            pos = base + idx * ent + val_off
            addrs.append(struct.unpack_from(val_fmt, data, pos)[0])
        return addrs
    return []


def _fast_vaddr_to_offset(
    vaddr: int, load_segs: list[tuple[int, int, int]]
) -> int | None:
    for seg_start, seg_end, seg_off in load_segs:
        if seg_start <= vaddr < seg_end:
            return seg_off + (vaddr - seg_start)
    return None


def _fast_c_string_at(
    data: bytes,
    vaddr: int,
    load_segs: list[tuple[int, int, int]],
    max_len: int = 256,
) -> str | None:
    if vaddr == 0:
        return None
    data_len = len(data)
    for seg_start, seg_end, seg_off in load_segs:
        if seg_start <= vaddr < seg_end:
            off = seg_off + (vaddr - seg_start)
            if off >= data_len:
                return None
            end = min(off + max_len, seg_off + (seg_end - seg_start), data_len)
            nul = data.find(b"\x00", off, end)
            if nul <= off:
                return None
            chunk = data[off:nul]
            try:
                return chunk.decode("ascii")
            except UnicodeDecodeError:
                return None
    return None


def _build_reloc_map(
    data: bytes, elf: NativeElf, load_segs: list[tuple[int, int, int]]
) -> dict[int, int]:
    """Parse ELF64 SHT_RELA / ELF32 SHT_REL (and DT_RELA/DT_REL) into vaddr -> target."""
    reloc_map: dict[int, int] = {}
    en = elf.endian
    rel_types = _RELATIVE_RELOC_TYPES.get(elf.machine, {1027, 8, 23, 3})
    sym_types = _SYM_RELOC_TYPES.get(elf.machine, {257, 1025, 1, 6, 2, 21})
    sym_addrs: list[int] | None = None
    data_len = len(data)
    word_fmt = en + ("Q" if elf.is64 else "I")
    word_size = 8 if elf.is64 else 4

    def _get_sym(sym_idx: int) -> int:
        nonlocal sym_addrs
        if sym_addrs is None:
            sym_addrs = _dynsym_addr_table(data, elf)
        if 0 < sym_idx < len(sym_addrs):
            return sym_addrs[sym_idx]
        return 0

    rela_spans: list[tuple[int, int]] = []
    rel_spans: list[tuple[int, int]] = []
    for sec in elf.sections:
        if sec.sh_type == _SHT_RELA and sec.size > 0:
            rela_spans.append((sec.offset, min(sec.offset + sec.size, data_len)))
        elif sec.sh_type == _SHT_REL and sec.size > 0:
            rel_spans.append((sec.offset, min(sec.offset + sec.size, data_len)))

    # Fallback to PT_DYNAMIC entries when section headers are stripped.
    if not rela_spans and _DT_RELA in elf.dynamic and _DT_RELASZ in elf.dynamic:
        off = _fast_vaddr_to_offset(elf.dynamic[_DT_RELA][0], load_segs)
        sz = elf.dynamic[_DT_RELASZ][0]
        if off is not None and sz > 0:
            rela_spans.append((off, min(off + sz, data_len)))
    if not rel_spans and _DT_REL in elf.dynamic and _DT_RELSZ in elf.dynamic:
        off = _fast_vaddr_to_offset(elf.dynamic[_DT_REL][0], load_segs)
        sz = elf.dynamic[_DT_RELSZ][0]
        if off is not None and sz > 0:
            rel_spans.append((off, min(off + sz, data_len)))

    processed = 0
    if elf.is64:
        rela_struct = struct.Struct(en + "QQq")
        for start, end in rela_spans:
            limit = min(end, start + (_MAX_RELOC_ENTRIES - processed) * 24)
            for off in range(start, limit - 23, 24):
                r_offset, r_info, r_addend = rela_struct.unpack_from(data, off)
                r_type = r_info & 0xFFFFFFFF
                if r_type in rel_types:
                    if r_addend > 0:
                        reloc_map[r_offset] = r_addend
                elif r_type in sym_types:
                    sym_val = _get_sym(r_info >> 32)
                    if sym_val:
                        reloc_map[r_offset] = (sym_val + r_addend) & 0xFFFFFFFFFFFFFFFF
                processed += 1
            if processed >= _MAX_RELOC_ENTRIES:
                break
    else:
        rela_struct = struct.Struct(en + "IIi")
        for start, end in rela_spans:
            limit = min(end, start + (_MAX_RELOC_ENTRIES - processed) * 12)
            for off in range(start, limit - 11, 12):
                r_offset, r_info, r_addend = rela_struct.unpack_from(data, off)
                r_type = r_info & 0xFF
                if r_type in rel_types:
                    if r_addend > 0:
                        reloc_map[r_offset] = r_addend & 0xFFFFFFFF
                elif r_type in sym_types:
                    sym_val = _get_sym(r_info >> 8)
                    if sym_val:
                        reloc_map[r_offset] = (sym_val + r_addend) & 0xFFFFFFFF
                processed += 1
            if processed >= _MAX_RELOC_ENTRIES:
                break

    rel_entry_size = 16 if elf.is64 else 8
    rel_struct = struct.Struct(en + ("QQ" if elf.is64 else "II"))
    for start, end in rel_spans:
        if processed >= _MAX_RELOC_ENTRIES:
            break
        limit = min(end, start + (_MAX_RELOC_ENTRIES - processed) * rel_entry_size)
        for off in range(start, limit - (rel_entry_size - 1), rel_entry_size):
            r_offset, r_info = rel_struct.unpack_from(data, off)
            r_type = (r_info & 0xFFFFFFFF) if elf.is64 else (r_info & 0xFF)
            if r_type in rel_types or r_type in sym_types:
                foff = _fast_vaddr_to_offset(r_offset, load_segs)
                inline = (
                    struct.unpack_from(word_fmt, data, foff)[0]
                    if foff is not None and foff + word_size <= data_len
                    else 0
                )
                if r_type in rel_types:
                    if inline:
                        reloc_map[r_offset] = inline
                else:
                    sym_idx = (r_info >> 32) if elf.is64 else (r_info >> 8)
                    sym_val = _get_sym(sym_idx)
                    if sym_val:
                        reloc_map[r_offset] = sym_val + inline
            processed += 1

    return reloc_map


def _resolve_tables(
    data: bytes,
    elf: NativeElf,
    *,
    has_jni_hint: bool = False,
) -> list[RegisteredNative]:
    """Resolve JNINativeMethod tables via ELF relocations + fast word-aligned scan."""
    sym_names = {s.name for s in elf.symbols}
    if not has_jni_hint and (sym_names & _DART_AOT_MARKERS):
        # Dart AOT snapshots (libapp.so) do not expose RegisterNatives tables.
        return []

    exec_bounds = [(a, a + n) for a, n in elf.exec_ranges() if n > 0]
    if not exec_bounds:
        return []
    min_exec = min(a for a, _ in exec_bounds)
    max_exec = max(b for _, b in exec_bounds)

    def in_exec(vaddr: int) -> bool:
        if not (min_exec <= vaddr < max_exec):
            return False
        for a, b in exec_bounds:
            if a <= vaddr < b:
                return True
        return False

    load_segs = [
        (seg.vaddr, seg.vaddr + seg.filesz, seg.offset)
        for seg in elf.segments
        if seg.p_type == PT_LOAD and seg.filesz > 0
    ]
    if not load_segs:
        return []

    word = 8 if elf.is64 else 4
    word_code = "Q" if elf.is64 else "I"
    word_fmt = elf.endian + word_code
    data_len = len(data)

    found: list[RegisteredNative] = []
    seen_keys: set[tuple[str, str]] = set()

    def _record(name: str, sig: str, fn_ptr: int) -> None:
        # Normalize Android @FastNative/@CriticalNative leading '!' for dedup
        # while keeping the canonical descriptor text.
        key = (name, sig.lstrip("!"))
        if key in seen_keys:
            return
        seen_keys.add(key)
        found.append(RegisteredNative(name, sig, fn_ptr))

    # Pass 1: ELF64 .rela.dyn / ELF32 .rel.dyn relocation-driven lookup.
    # On 64-bit PIE Android .so files, JNINativeMethod pointer fields in
    # .data.rel.ro are zero-filled inline and populated by R_*_RELATIVE
    # relocations. Inspecting consecutive relocated triples is O(|relocs|).
    reloc_map = _build_reloc_map(data, elf, load_segs)
    if reloc_map:
        def _ptr_at(vaddr: int) -> int:
            val = reloc_map.get(vaddr)
            if val is not None:
                return val
            foff = _fast_vaddr_to_offset(vaddr, load_segs)
            if foff is None or foff + word > data_len:
                return 0
            return struct.unpack_from(word_fmt, data, foff)[0]

        for addr in sorted(reloc_map):
            fn_ptr = _ptr_at(addr + 2 * word)
            if not fn_ptr or not in_exec(fn_ptr):
                continue
            name_ptr = reloc_map[addr]
            sig_ptr = _ptr_at(addr + word)
            if not name_ptr or not sig_ptr:
                continue
            name = _fast_c_string_at(data, name_ptr, load_segs, 256)
            if not name or not name.isidentifier():
                continue
            sig = _fast_c_string_at(data, sig_ptr, load_segs, 256)
            if not sig or not _looks_like_descriptor(sig):
                continue
            _record(name, sig, fn_ptr)

    # Pass 2: Fast pointer-aligned inline scan over data sections (.data.rel.ro,
    # .data, .rodata) for 32-bit REL / non-PIE / inline-pointer tables.
    # Skip multi-megabyte third-party engines when no JNI symbol is present.
    if len(data) > 4 * 1024 * 1024 and not has_jni_hint:
        return found

    for sec in elf.sections:
        if not sec.size or sec.executable or sec.sh_type in _SKIP_SECTION_TYPES:
            continue
        sec_lower = sec.name.lower()
        if sec_lower.startswith(_SKIP_SECTION_PREFIXES):
            continue
        sec_start = sec.offset
        if sec_start < 0 or sec_start >= data_len:
            continue
        sec_end = min(sec_start + min(sec.size, _MAX_SECTION_SCAN_BYTES), data_len)
        usable = (sec_end - sec_start) // word
        if usable < 3:
            continue
        words = struct.unpack_from(f"{elf.endian}{usable}{word_code}", data, sec_start)
        idx = 0
        limit_idx = usable - 2
        while idx < limit_idx:
            fn_ptr = words[idx + 2]
            if min_exec <= fn_ptr < max_exec and in_exec(fn_ptr):
                name_ptr = words[idx]
                sig_ptr = words[idx + 1]
                if name_ptr and sig_ptr:
                    name = _fast_c_string_at(data, name_ptr, load_segs, 256)
                    if name and name.isidentifier():
                        sig = _fast_c_string_at(data, sig_ptr, load_segs, 256)
                        if sig and _looks_like_descriptor(sig):
                            _record(name, sig, fn_ptr)
                            idx += 3
                            continue
            idx += 1

    return found


def _extract_stack_jni_hints(data: bytes, elf: NativeElf) -> list[dict[str, str]]:
    """Detect likely stack-constructed RegisterNatives descriptors (e.g. Rust jni crate).

    Rust native libraries frequently pack non-null-terminated ``&str`` method
    names and JNI signatures contiguously in ``.rodata`` and build the
    ``JNINativeMethod`` struct on the stack inside ``JNI_OnLoad``.
    """
    hints: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    data_len = len(data)
    for sec in elf.sections:
        if sec.executable or sec.sh_type == _SHT_NOBITS or not sec.size:
            continue
        if not sec.name.lower().startswith(".rodata"):
            continue
        start = sec.offset
        end = min(start + min(sec.size, 512 * 1024), data_len)
        if start < 0 or end <= start:
            continue
        chunk = data[start:end]
        for m in _RODATA_SIG_RE.finditer(chunk):
            sig_bytes = m.group(0)
            # Require at least one object reference descriptor (L...;) to keep
            # false positives at zero on arbitrary binary/text fragments.
            if b"L" not in sig_bytes or b";" not in sig_bytes:
                continue
            sig = sig_bytes.decode("ascii", errors="ignore")
            if not _looks_like_descriptor(sig):
                continue
            # Look immediately before the signature for a Java method identifier.
            prefix = chunk[max(0, m.start() - 64) : m.start()].rstrip(b"\x00 ")
            id_match = re.search(rb"([A-Za-z_][A-Za-z0-9_]{1,63})$", prefix)
            java_name = id_match.group(1).decode("ascii", errors="ignore") if id_match else ""
            # Look in nearby window for a JVM internal class descriptor.
            window = chunk[max(0, m.start() - 256) : min(len(chunk), m.end() + 256)]
            cls_match = _RODATA_CLASS_RE.search(window)
            class_hint = cls_match.group(0).decode("ascii", errors="ignore") if cls_match else ""
            key = (java_name, sig)
            if key in seen:
                continue
            seen.add(key)
            hints.append({
                "java_name": java_name or "<unknown>",
                "signature": sig,
                "class_hint": class_hint,
                "mechanism": "stack-constructed-jni-hint",
            })
            if len(hints) >= 32:
                return hints
    return hints


def resolve_jni_registration(data: bytes) -> JniRegistrationResult:
    elf = parse_elf(data)
    if elf is None:
        return JniRegistrationResult(
            status="not_elf",
            statically_named=[],
            dynamically_registered=[],
            jni_onload_present=False,
            registernatives_imported=False,
            note="input is not a parsed ELF file",
        )

    static_named = sorted({
        s.name for s in elf.symbols if s.name.startswith("Java_") and not s.imported
    })
    jni_onload = any(s.name == "JNI_OnLoad" for s in elf.symbols)
    rn_import = any(s.name == "RegisterNatives" for s in elf.symbols)
    dynamic = _resolve_tables(data, elf, has_jni_hint=bool(jni_onload or rn_import))

    # Guard: a resolved entry with fn_addr==0 is a zero-fill table slot; refuse to call it resolved.
    valid_dynamic = [d for d in dynamic if d.fn_addr != 0]
    stack_hints: list[dict[str, str]] = []
    if jni_onload and not valid_dynamic:
        stack_hints = _extract_stack_jni_hints(data, elf)

    if valid_dynamic and rn_import:
        status, note = (
            "resolved",
            f"{len(valid_dynamic)} RegisterNatives-registered method(s) resolved "
            f"(filtered {len(dynamic) - len(valid_dynamic)} zero-fill).",
        )
    elif valid_dynamic:
        status, note = (
            "resolved",
            f"{len(valid_dynamic)} JNINativeMethod-shaped table entry/ies resolved "
            "(RegisterNatives import not listed).",
        )
    elif dynamic:
        status, note = (
            "partial",
            f"{len(dynamic)} table entries found but all fn_addr == 0 (rejected as zero-fill).",
        )
    elif stack_hints:
        names = ", ".join(h["java_name"] for h in stack_hints[:5])
        status, note = (
            "partial",
            f"JNI_OnLoad present with {len(stack_hints)} stack-constructed RegisterNatives "
            f"descriptor hint(s) ({names}); inspect JNI_OnLoad in Ghidra for target address(es).",
        )
    elif static_named:
        status, note = (
            "partial",
            f"no dynamic tables found; {len(static_named)} statically-named Java_* export(s).",
        )
    else:
        status, note = (
            "none",
            "no JNI surface recovered (no Java_* symbols, no JNINativeMethod tables).",
        )

    return JniRegistrationResult(
        status=status,
        statically_named=static_named,
        dynamically_registered=dynamic,
        jni_onload_present=jni_onload,
        registernatives_imported=rn_import,
        note=note,
        stack_registration_hints=stack_hints,
    )


def scan_so_bytes(data: bytes) -> JniRegistrationResult:
    return resolve_jni_registration(data)


def scan_apk_native_libs(apk_path: str) -> dict[str, JniRegistrationResult]:
    out: dict[str, JniRegistrationResult] = {}
    with zipfile.ZipFile(apk_path) as zf:
        for name in zf.namelist():
            if name.startswith("lib/") and name.endswith(".so"):
                out[name] = resolve_jni_registration(zf.read(name))
    return out
