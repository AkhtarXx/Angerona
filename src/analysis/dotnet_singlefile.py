"""Pure-Python .NET 5–9 single-file BundleHeader unpacker and ECMA-335 CLI metadata inspector.

Clean-room, stdlib-only implementation designed for static analysis of both:
1. Modern .NET 5/6/7/8/9 single-file executables (``BundleHeader`` with the
   official 32-byte SHA-256 placeholder signature ``8b1202b9...24b36aae``),
   such as FLARE-On 13 ``ThreatInvaders.exe``.
2. Classic and extracted .NET PE/DLL assemblies (ECMA-335 ``IMAGE_COR20_HEADER``
   + ``BSJB`` metadata root, ``#~``/``#-`` tables, ``#Strings``, ``#US`` UTF-16LE
   user strings, ``ManifestResource``, ``AssemblyRef``, and P/Invoke ``ImplMap``),
   such as FLARE-On 1 ``Challenge1.exe`` and extracted ``.NET 8`` user DLLs.

Safety guarantees:
- Never executes target binaries or loads target assemblies into any runtime.
- Bomb-proof zlib decompression with strict per-member and total size budgets.
- Path-traversal-safe extraction: bundle relative paths are normalized and
  strictly confined inside the requested output directory.
- Optional ``ilspycmd`` / ``monodis`` decompilation bridge is invoked strictly
  as a read-only external disassembler when installed on ``PATH``.
"""

from __future__ import annotations

import hashlib
import json
import mmap
import re
import shutil
import struct
import subprocess
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Official .NET Core 3 / .NET 5–9 single-file bundle signature (32 bytes):
# SHA-256 of ".net core bundle" placeholder used by Microsoft.NET.HostModel.
BUNDLE_SIGNATURE = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)

_MAX_BUNDLE_ENTRIES = 10_000
_MAX_MEMBER_BYTES = 256 * 1024 * 1024       # 256 MiB per extracted entry
_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024   # 2 GiB cumulative extraction cap
_MAX_STRING_LEN = 4096

BUNDLE_FILE_TYPES: dict[int, str] = {
    0: "Unknown",
    1: "Assembly",
    2: "NativeBinary",
    3: "DepsJson",
    4: "RuntimeConfigJson",
    5: "Symbols",
}

_RUNTIME_PREFIXES = (
    "system.",
    "microsoft.",
    "mscorlib",
    "netstandard",
    "windowsbase",
    "presentationcore",
    "presentationframework",
    "presentationnative",
    "uiautomation",
    "reachframework",
    "accessibility",
    "directwriteforwarder",
    "wpfgfx",
    "penimc",
    "d3dcompiler",
    "vcruntime",
    "msvcp",
    "ucrtbase",
    "api-ms-win-",
    "clrcompression",
    "clrgc",
    "clrjit",
    "coreclr",
    "hostfxr",
    "hostpolicy",
    "mscordaccore",
    "mscordbi",
    "createdump",
    "sos.",
    "libcoreclr",
    "libhostfxr",
    "libhostpolicy",
    "libclrjit",
    "libsystem.",
)


# --------------------------------------------------------------------------- #
# Helper utilities (7-bit ints, safe decompression, safe paths)
# --------------------------------------------------------------------------- #

def _read_7bit_int(buf: bytes | memoryview | mmap.mmap, pos: int, limit: int) -> tuple[int, int]:
    """Read a .NET BinaryReader 7-bit-encoded unsigned integer."""
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= limit:
            raise ValueError("truncated 7-bit integer")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("7-bit integer overflow")


def _read_lp_utf8(buf: bytes | memoryview | mmap.mmap, pos: int, limit: int) -> tuple[str, int]:
    """Read a 7-bit-length-prefixed UTF-8 string."""
    length, pos = _read_7bit_int(buf, pos, limit)
    if length < 0 or length > _MAX_STRING_LEN or pos + length > limit:
        raise ValueError(f"invalid bundle string length: {length}")
    raw = bytes(buf[pos:pos + length])
    return raw.decode("utf-8", errors="replace"), pos + length


def _read_compressed_uint(buf: bytes, pos: int) -> tuple[int, int]:
    """ECMA-335 II.23.2 compressed unsigned integer (used in #US and #Blob heaps)."""
    if pos >= len(buf):
        raise ValueError("truncated compressed uint")
    b0 = buf[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80:
        if pos + 2 > len(buf):
            raise ValueError("truncated 2-byte compressed uint")
        return ((b0 & 0x3F) << 8) | buf[pos + 1], pos + 2
    if (b0 & 0xE0) == 0xC0:
        if pos + 4 > len(buf):
            raise ValueError("truncated 4-byte compressed uint")
        val = (
            ((b0 & 0x1F) << 24)
            | (buf[pos + 1] << 16)
            | (buf[pos + 2] << 8)
            | buf[pos + 3]
        )
        return val, pos + 4
    raise ValueError(f"invalid compressed uint lead byte: 0x{b0:02x}")


def _decompress_bundle_entry(blob: bytes, declared_size: int, max_bytes: int) -> bytes:
    """Bomb-proof decompression for .NET 6+ single-file compressed entries.

    .NET 6+ Bundler uses ``System.IO.Compression.DeflateStream`` (raw deflate,
    ``wbits=-15``) or ``ZLibStream`` (zlib wrapper, ``wbits=15``). We support
    both while strictly capping output length and rejecting trailing inflation.
    """
    if not blob:
        raise ValueError("empty compressed entry")
    if declared_size < 0 or declared_size > max_bytes:
        raise ValueError(f"declared size {declared_size} exceeds budget {max_bytes}")
    cap = min(max(declared_size, 1) + 64, max_bytes)
    last_exc: Exception | None = None
    for wbits in (-15, 15):
        try:
            decomp = zlib.decompressobj(wbits)
            out = decomp.decompress(blob, cap)
            if decomp.unconsumed_tail:
                raise ValueError("decompressed bundle entry exceeds declared size")
            tail = decomp.flush(max(1, cap - len(out)))
            out += tail
            if len(out) > max_bytes:
                raise ValueError("decompressed bundle entry exceeds budget")
            if declared_size > 0 and len(out) > declared_size + 64:
                raise ValueError("decompressed bundle entry inflated beyond declared size")
            return out
        except zlib.error as exc:
            last_exc = exc
            continue
    raise ValueError(f"bundle entry decompression failed: {last_exc}")


def _is_runtime_assembly(relative_path: str) -> bool:
    """Heuristic distinguishing .NET runtime/BCL assemblies from user app code."""
    name = Path(relative_path.replace("\\", "/")).name.lower()
    if any(name.startswith(prefix) for prefix in _RUNTIME_PREFIXES):
        return True
    if name in {"system.dll", "microsoft.csharp.dll", "microsoft.visualbasic.dll"}:
        return True
    return False


def _safe_rel_components(relative_path: str, fallback_index: int) -> list[str]:
    """Convert an untrusted bundle relativePath into safe path segments."""
    norm = relative_path.replace("\\", "/")
    parts: list[str] = []
    for raw_part in norm.split("/"):
        part = raw_part.strip()
        if not part or part in (".", ".."):
            continue
        # Strip Windows drive prefixes and unsafe filename characters.
        part = re.sub(r"^[A-Za-z]:", "", part)
        cleaned = re.sub(r"[^A-Za-z0-9_.+-]+", "_", part).strip(".")
        if cleaned and cleaned not in (".", ".."):
            parts.append(cleaned[:120])
    if not parts:
        return [f"entry_{fallback_index:04d}.bin"]
    return parts


def _safe_destination(base_dir: Path, relative_path: str, fallback_index: int) -> Path:
    """Resolve a path strictly inside ``base_dir`` without allowing traversal."""
    root = base_dir.resolve()
    parts = _safe_rel_components(relative_path, fallback_index)
    candidate = root.joinpath(*parts)
    resolved_parent = candidate.parent.resolve()
    if resolved_parent != root and root not in resolved_parent.parents:
        candidate = root / f"entry_{fallback_index:04d}_{parts[-1]}"
    return candidate


# --------------------------------------------------------------------------- #
# 1. .NET 5–9 Single-File BundleHeader Detection & Extraction
# --------------------------------------------------------------------------- #

@dataclass
class BundleFileEntry:
    relative_path: str
    offset: int
    size: int
    compressed_size: int
    file_type: int
    file_type_name: str
    is_runtime: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "offset": self.offset,
            "size": self.size,
            "compressed_size": self.compressed_size,
            "compressed": self.compressed_size > 0,
            "type": self.file_type,
            "type_name": self.file_type_name,
            "is_runtime": self.is_runtime,
        }


def _parse_bundle_from_buffer(
    buf: bytes | memoryview | mmap.mmap,
    file_size: int,
) -> dict[str, Any] | None:
    """Locate and parse a .NET 5–9 single-file BundleHeader from ``buf``."""
    search_pos = 0
    while search_pos < file_size:
        idx = buf.find(BUNDLE_SIGNATURE, search_pos)
        if idx < 0:
            return None
        search_pos = idx + 1
        if idx < 8:
            continue
        header_offset = struct.unpack_from("<q", buf, idx - 8)[0]
        if header_offset <= 0 or header_offset + 12 >= file_size:
            continue

        pos = header_offset
        major, minor, file_count = struct.unpack_from("<IIi", buf, pos)
        pos += 12
        if major not in (1, 2, 6) or file_count < 0 or file_count > _MAX_BUNDLE_ENTRIES:
            continue
        try:
            bundle_id, pos = _read_lp_utf8(buf, pos, file_size)
        except ValueError:
            continue

        deps_offset = deps_size = 0
        rcfg_offset = rcfg_size = 0
        flags = 0
        if major >= 2:
            if pos + 40 > file_size:
                continue
            deps_offset, deps_size, rcfg_offset, rcfg_size, flags = struct.unpack_from(
                "<qqqqQ", buf, pos
            )
            pos += 40

        entries: list[BundleFileEntry] = []
        valid_manifest = True
        for _ in range(file_count):
            need = 25 if major >= 6 else 17
            if pos + need > file_size:
                valid_manifest = False
                break
            if major >= 6:
                offset, size, comp_size, ftype = struct.unpack_from("<qqqB", buf, pos)
                pos += 25
            else:
                offset, size, ftype = struct.unpack_from("<qqB", buf, pos)
                comp_size = 0
                pos += 17
            try:
                rel_path, pos = _read_lp_utf8(buf, pos, file_size)
            except ValueError:
                valid_manifest = False
                break
            on_disk = comp_size if comp_size > 0 else size
            if offset < 0 or size < 0 or comp_size < 0 or offset + on_disk > file_size:
                valid_manifest = False
                break
            entries.append(
                BundleFileEntry(
                    relative_path=rel_path,
                    offset=offset,
                    size=size,
                    compressed_size=comp_size,
                    file_type=ftype,
                    file_type_name=BUNDLE_FILE_TYPES.get(ftype, f"Type({ftype})"),
                    is_runtime=_is_runtime_assembly(rel_path),
                )
            )

        if not valid_manifest:
            continue

        user_assemblies = [
            e.relative_path
            for e in entries
            if e.file_type == 1 and not e.is_runtime
        ]
        runtime_assemblies = [
            e.relative_path
            for e in entries
            if e.file_type == 1 and e.is_runtime
        ]
        native_binaries = [e.relative_path for e in entries if e.file_type == 2]
        config_files = [e.relative_path for e in entries if e.file_type in (3, 4)]

        return {
            "is_dotnet_singlefile": True,
            "signature_offset": idx,
            "header_offset": header_offset,
            "major_version": major,
            "minor_version": minor,
            "file_count": len(entries),
            "bundle_id": bundle_id,
            "flags": flags,
            "deps_json": {"offset": deps_offset, "size": deps_size},
            "runtime_config_json": {"offset": rcfg_offset, "size": rcfg_size},
            "user_assemblies": user_assemblies,
            "runtime_assemblies": runtime_assemblies,
            "native_binaries": native_binaries,
            "config_files": config_files,
            "entries": [e.as_dict() for e in entries],
        }
    return None


def detect_dotnet_singlefile(path_or_bytes: str | Path | bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Detect and parse a .NET 5–9 single-file BundleHeader without extracting files.

    Returns a manifest dict when a valid bundle header is found, or ``None`` otherwise.
    Uses ``mmap`` when given a file path so 100+ MB single-file bundles parse in milliseconds.
    """
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        raw = bytes(path_or_bytes) if not isinstance(path_or_bytes, bytes) else path_or_bytes
        return _parse_bundle_from_buffer(raw, len(raw))

    path = Path(path_or_bytes)
    if not path.is_file():
        return None
    size = path.stat().st_size
    if size < len(BUNDLE_SIGNATURE) + 20:
        return None
    with path.open("rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return _parse_bundle_from_buffer(mm, size)


# --------------------------------------------------------------------------- #
# 2. Pure-Python ECMA-335 CLI Metadata Inspector
# --------------------------------------------------------------------------- #

# Coded index specifications from ECMA-335 II.24.2.6: name -> (tag_bits, tuple_of_table_ids)
_CODED_INDICES: dict[str, tuple[int, tuple[int, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (
        5,
        (
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00,
            0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
            0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ),
    ),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (0x06, 0x0A)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "TypeOrMethodDef": (1, (0x02, 0x06)),
}

# Table schemas: table_id -> list of (field_name, field_spec)
# Spec kinds: "u1", "u2", "u4", "str", "guid", "blob", ("tbl", tid), ("coded", name)
_TABLE_SCHEMAS: dict[int, list[tuple[str, Any]]] = {
    0x00: [("generation", "u2"), ("name", "str"), ("mvid", "guid"), ("enc_id", "guid"), ("enc_base_id", "guid")],
    0x01: [("resolution_scope", ("coded", "ResolutionScope")), ("type_name", "str"), ("type_namespace", "str")],
    0x02: [
        ("flags", "u4"), ("type_name", "str"), ("type_namespace", "str"),
        ("extends", ("coded", "TypeDefOrRef")),
        ("field_list", ("tbl", 0x04)), ("method_list", ("tbl", 0x06)),
    ],
    0x03: [("field", ("tbl", 0x04))],
    0x04: [("flags", "u2"), ("name", "str"), ("signature", "blob")],
    0x05: [("method", ("tbl", 0x06))],
    0x06: [
        ("rva", "u4"), ("impl_flags", "u2"), ("flags", "u2"),
        ("name", "str"), ("signature", "blob"), ("param_list", ("tbl", 0x08)),
    ],
    0x07: [("param", ("tbl", 0x08))],
    0x08: [("flags", "u2"), ("sequence", "u2"), ("name", "str")],
    0x09: [("class", ("tbl", 0x02)), ("interface", ("coded", "TypeDefOrRef"))],
    0x0A: [("class", ("coded", "MemberRefParent")), ("name", "str"), ("signature", "blob")],
    0x0B: [("type", "u1"), ("pad", "u1"), ("parent", ("coded", "HasConstant")), ("value", "blob")],
    0x0C: [
        ("parent", ("coded", "HasCustomAttribute")),
        ("type", ("coded", "CustomAttributeType")),
        ("value", "blob"),
    ],
    0x0D: [("parent", ("coded", "HasFieldMarshal")), ("native_type", "blob")],
    0x0E: [("action", "u2"), ("parent", ("coded", "HasDeclSecurity")), ("permission_set", "blob")],
    0x0F: [("packing_size", "u2"), ("class_size", "u4"), ("parent", ("tbl", 0x02))],
    0x10: [("offset", "u4"), ("field", ("tbl", 0x04))],
    0x11: [("signature", "blob")],
    0x12: [("parent", ("tbl", 0x02)), ("event_list", ("tbl", 0x14))],
    0x13: [("event", ("tbl", 0x14))],
    0x14: [("event_flags", "u2"), ("name", "str"), ("event_type", ("coded", "TypeDefOrRef"))],
    0x15: [("parent", ("tbl", 0x02)), ("property_list", ("tbl", 0x17))],
    0x16: [("property", ("tbl", 0x17))],
    0x17: [("flags", "u2"), ("name", "str"), ("type", "blob")],
    0x18: [("semantics", "u2"), ("method", ("tbl", 0x06)), ("association", ("coded", "HasSemantics"))],
    0x19: [
        ("class", ("tbl", 0x02)),
        ("method_body", ("coded", "MethodDefOrRef")),
        ("method_decl", ("coded", "MethodDefOrRef")),
    ],
    0x1A: [("name", "str")],
    0x1B: [("signature", "blob")],
    0x1C: [
        ("mapping_flags", "u2"),
        ("member_forwarded", ("coded", "MemberForwarded")),
        ("import_name", "str"),
        ("import_scope", ("tbl", 0x1A)),
    ],
    0x1D: [("rva", "u4"), ("field", ("tbl", 0x04))],
    0x1E: [("token", "u4"), ("func_code", "u4")],
    0x1F: [("token", "u4")],
    0x20: [
        ("hash_alg_id", "u4"), ("major", "u2"), ("minor", "u2"), ("build", "u2"), ("rev", "u2"),
        ("flags", "u4"), ("public_key", "blob"), ("name", "str"), ("culture", "str"),
    ],
    0x21: [("processor", "u4")],
    0x22: [("os_platform_id", "u4"), ("os_major", "u4"), ("os_minor", "u4")],
    0x23: [
        ("major", "u2"), ("minor", "u2"), ("build", "u2"), ("rev", "u2"),
        ("flags", "u4"), ("public_key_or_token", "blob"), ("name", "str"),
        ("culture", "str"), ("hash_value", "blob"),
    ],
    0x24: [("processor", "u4"), ("assembly_ref", ("tbl", 0x23))],
    0x25: [("os_platform_id", "u4"), ("os_major", "u4"), ("os_minor", "u4"), ("assembly_ref", ("tbl", 0x23))],
    0x26: [("flags", "u4"), ("name", "str"), ("hash_value", "blob")],
    0x27: [
        ("flags", "u4"), ("type_def_id", "u4"), ("type_name", "str"),
        ("type_namespace", "str"), ("implementation", ("coded", "Implementation")),
    ],
    0x28: [
        ("offset", "u4"), ("flags", "u4"), ("name", "str"),
        ("implementation", ("coded", "Implementation")),
    ],
    0x29: [("nested_class", ("tbl", 0x02)), ("enclosing_class", ("tbl", 0x02))],
    0x2A: [("number", "u2"), ("flags", "u2"), ("owner", ("coded", "TypeOrMethodDef")), ("name", "str")],
    0x2B: [("method", ("coded", "MethodDefOrRef")), ("instantiation", "blob")],
    0x2C: [("owner", ("tbl", 0x2A)), ("constraint", ("coded", "TypeDefOrRef"))],
}


def _pe_rva_to_offset(sections: list[tuple[int, int, int, int]], rva: int) -> int | None:
    for vaddr, vsize, raw_ptr, raw_sz in sections:
        span = max(vsize, raw_sz)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    return None


def _parse_pe_clr_header(data: bytes) -> dict[str, Any] | None:
    """Locate IMAGE_COR20_HEADER via PE DataDirectory[14] (COM Descriptor)."""
    if len(data) < 0x80 or data[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None
    machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + 2 > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:
        dd_off = opt_off + 96
        num_rvas_off = opt_off + 92
        pe_kind = "PE32"
    elif magic == 0x20B:
        dd_off = opt_off + 112
        num_rvas_off = opt_off + 108
        pe_kind = "PE32+"
    else:
        return None

    num_rvas = struct.unpack_from("<I", data, num_rvas_off)[0] if num_rvas_off + 4 <= len(data) else 0
    if num_rvas <= 14 or dd_off + 15 * 8 > len(data):
        return None
    clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
    if clr_rva == 0 or clr_size < 72:
        return None

    sec_off = opt_off + opt_sz
    sections: list[tuple[int, int, int, int]] = []
    for i in range(min(num_sec, 128)):
        so = sec_off + i * 40
        if so + 40 > len(data):
            break
        vsize, vaddr, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, so + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_sz))

    clr_fo = _pe_rva_to_offset(sections, clr_rva)
    if clr_fo is None or clr_fo + 72 > len(data):
        return None

    cb, maj_rt, min_rt, md_rva, md_size, flags, entry_tok, res_rva, res_size = struct.unpack_from(
        "<IHHIIIIII", data, clr_fo
    )
    md_fo = _pe_rva_to_offset(sections, md_rva) if md_rva else None
    res_fo = _pe_rva_to_offset(sections, res_rva) if res_rva else None
    return {
        "pe_kind": pe_kind,
        "machine": hex(machine),
        "clr_header_size": cb,
        "runtime_version": f"{maj_rt}.{min_rt}",
        "flags": flags,
        "entry_point_token": hex(entry_tok),
        "metadata_offset": md_fo,
        "metadata_size": md_size,
        "resources_offset": res_fo,
        "resources_size": res_size,
        "sections": sections,
    }


def _read_strings_heap_at(heap: bytes, idx: int) -> str:
    if idx <= 0 or idx >= len(heap):
        return ""
    nul = heap.find(b"\x00", idx, min(len(heap), idx + 1024))
    if nul < 0:
        nul = min(len(heap), idx + 1024)
    return heap[idx:nul].decode("utf-8", errors="replace")


def _parse_us_heap(heap: bytes, *, max_strings: int = 2000) -> list[str]:
    """Parse ECMA-335 #US (User Strings) heap into decoded UTF-16LE strings."""
    if not heap:
        return []
    pos = 1  # byte 0 is always 0x00 empty string
    out: list[str] = []
    seen: set[str] = set()
    while pos < len(heap) and len(out) < max_strings:
        try:
            length, pos = _read_compressed_uint(heap, pos)
        except ValueError:
            break
        if length == 0:
            continue
        if pos + length > len(heap):
            break
        # ECMA-335 II.24.2.4: payload is UTF-16LE chars + 1 trailing terminal byte
        char_bytes = heap[pos:pos + max(0, length - 1)]
        pos += length
        if len(char_bytes) >= 2:
            # Ensure even length for UTF-16LE decoding
            if len(char_bytes) % 2:
                char_bytes = char_bytes[:-1]
            try:
                text = char_bytes.decode("utf-16le", errors="replace")
            except Exception:
                continue
            cleaned = text.strip("\x00")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
    return out


def _parse_metadata_streams(data: bytes, md_off: int, md_size: int) -> tuple[str, dict[str, bytes]] | None:
    """Parse BSJB metadata root and return (version_string, {stream_name: bytes})."""
    if md_off < 0 or md_off + 20 > len(data):
        return None
    if data[md_off:md_off + 4] != b"BSJB":
        return None
    ver_len = struct.unpack_from("<I", data, md_off + 12)[0]
    if ver_len > 256 or md_off + 16 + ver_len + 4 > len(data):
        return None
    version = data[md_off + 16:md_off + 16 + ver_len].split(b"\x00", 1)[0].decode(
        "utf-8", errors="replace"
    )
    pos = md_off + 16 + ver_len
    if pos % 4 != (md_off % 4):
        pos += (4 - ((pos - md_off) % 4)) % 4
    if pos + 4 > len(data):
        return None
    _flags, num_streams = struct.unpack_from("<HH", data, pos)
    pos += 4

    md_end = min(len(data), md_off + md_size) if md_size > 0 else len(data)
    streams: dict[str, bytes] = {}
    for _ in range(min(num_streams, 64)):
        if pos + 8 > md_end:
            break
        s_off, s_size = struct.unpack_from("<II", data, pos)
        pos += 8
        nul = data.find(b"\x00", pos, min(md_end, pos + 64))
        if nul < 0:
            break
        s_name = data[pos:nul].decode("ascii", errors="ignore")
        # Stream name is NUL-terminated and padded to next 4-byte boundary.
        name_span = (nul - pos) + 1
        pos += (name_span + 3) & ~3
        abs_start = md_off + s_off
        abs_end = min(len(data), abs_start + s_size)
        if abs_start < len(data) and abs_end >= abs_start:
            streams[s_name] = data[abs_start:abs_end]
    return version, streams


def _parse_tilde_tables(table_blob: bytes) -> dict[int, list[dict[str, int]]]:
    """Parse ECMA-335 #~ / #- metadata tables into integer row dicts."""
    if len(table_blob) < 24:
        return {}
    heap_sizes = table_blob[6]
    valid_mask, _sorted_mask = struct.unpack_from("<QQ", table_blob, 8)
    str_sz = 4 if (heap_sizes & 0x01) else 2
    guid_sz = 4 if (heap_sizes & 0x02) else 2
    blob_sz = 4 if (heap_sizes & 0x04) else 2

    pos = 24
    row_counts: dict[int, int] = {}
    present_tables: list[int] = []
    for tid in range(64):
        if valid_mask & (1 << tid):
            if pos + 4 > len(table_blob):
                return {}
            cnt = struct.unpack_from("<I", table_blob, pos)[0]
            pos += 4
            row_counts[tid] = cnt
            present_tables.append(tid)
    # Uncompressed #- streams may carry an extra uint32 when HeapSizes bit 0x40 is set.
    if heap_sizes & 0x40:
        pos += 4

    def _tbl_idx_size(tid: int) -> int:
        return 4 if row_counts.get(tid, 0) >= 65536 else 2

    def _coded_idx_size(name: str) -> int:
        tag_bits, targets = _CODED_INDICES[name]
        max_rows = max((row_counts.get(t, 0) for t in targets), default=0)
        return 2 if max_rows < (1 << (16 - tag_bits)) else 4

    def _field_width(spec: Any) -> int:
        if spec == "u1":
            return 1
        if spec == "u2":
            return 2
        if spec == "u4":
            return 4
        if spec == "str":
            return str_sz
        if spec == "guid":
            return guid_sz
        if spec == "blob":
            return blob_sz
        kind, arg = spec
        if kind == "tbl":
            return _tbl_idx_size(arg)
        if kind == "coded":
            return _coded_idx_size(arg)
        raise ValueError(f"unknown field spec: {spec!r}")

    def _unpack_width(width: int, offset: int) -> int:
        if width == 1:
            return table_blob[offset]
        if width == 2:
            return struct.unpack_from("<H", table_blob, offset)[0]
        return struct.unpack_from("<I", table_blob, offset)[0]

    # Tables we actively decode rows for (skip parsing rows of huge unused tables cleanly)
    keep_tables = {0x00, 0x01, 0x02, 0x04, 0x06, 0x0A, 0x1A, 0x1C, 0x20, 0x23, 0x28}
    parsed: dict[int, list[dict[str, int]]] = {}

    for tid in present_tables:
        schema = _TABLE_SCHEMAS.get(tid)
        cnt = row_counts[tid]
        if schema is None:
            # Unknown future table — stop cleanly; tables we care about are <= 0x28
            break
        widths = [(fname, _field_width(fspec)) for fname, fspec in schema]
        row_size = sum(w for _, w in widths)
        table_bytes = row_size * cnt
        if pos + table_bytes > len(table_blob):
            # Truncated table — decode as many complete rows as fit
            cnt = max(0, (len(table_blob) - pos) // max(row_size, 1))
        if tid in keep_tables:
            rows: list[dict[str, int]] = []
            cur = pos
            # Cap extremely large tables so malformed inputs cannot hang
            for _ in range(min(cnt, 100_000)):
                row: dict[str, int] = {}
                for fname, w in widths:
                    row[fname] = _unpack_width(w, cur)
                    cur += w
                rows.append(row)
            parsed[tid] = rows
        pos += row_size * row_counts[tid]
    return parsed


def _detect_target_framework(strings_heap: bytes, blob_heap: bytes) -> str:
    for hay in (blob_heap, strings_heap):
        m = re.search(rb"\.NET(?:CoreApp|Framework|Standard),Version=v[0-9.]+", hay)
        if m:
            return m.group(0).decode("ascii", errors="ignore")
    return ""


def inspect_clr_assembly(path_or_bytes: str | Path | bytes | bytearray) -> dict[str, Any]:
    """Parse ECMA-335 CLR metadata from a .NET PE/DLL without executing anything."""
    source_name = ""
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(path_or_bytes)
    else:
        p = Path(path_or_bytes)
        source_name = p.name
        if not p.is_file():
            return {"is_clr": False, "error": f"file not found: {p}"}
        data = p.read_bytes()

    clr = _parse_pe_clr_header(data)
    md_off: int | None = None
    md_size = 0
    if clr is not None and clr["metadata_offset"] is not None:
        md_off = clr["metadata_offset"]
        md_size = clr["metadata_size"]
    else:
        # Fallback: direct BSJB metadata root scan (for raw metadata blobs / non-standard headers)
        idx = data.find(b"BSJB")
        if idx >= 0 and idx + 20 < len(data):
            md_off = idx
            md_size = len(data) - idx

    if md_off is None:
        return {"is_clr": False, "source": source_name}

    parsed_streams = _parse_metadata_streams(data, md_off, md_size)
    if parsed_streams is None:
        return {"is_clr": False, "source": source_name, "error": "invalid BSJB metadata root"}

    md_version, streams = parsed_streams
    strings_heap = streams.get("#Strings", b"")
    us_heap = streams.get("#US", b"")
    blob_heap = streams.get("#Blob", b"")
    table_blob = streams.get("#~") or streams.get("#-") or b""

    tables = _parse_tilde_tables(table_blob) if table_blob else {}
    user_strings = _parse_us_heap(us_heap)

    # Assembly name & version (Table 0x20)
    assembly_name = ""
    assembly_version = ""
    if tables.get(0x20):
        arow = tables[0x20][0]
        assembly_name = _read_strings_heap_at(strings_heap, arow["name"])
        assembly_version = f"{arow['major']}.{arow['minor']}.{arow['build']}.{arow['rev']}"

    module_name = ""
    if tables.get(0x00):
        module_name = _read_strings_heap_at(strings_heap, tables[0x00][0]["name"])

    # Referenced assemblies (Table 0x23)
    assembly_refs: list[dict[str, str]] = []
    for row in tables.get(0x23, []):
        name = _read_strings_heap_at(strings_heap, row["name"])
        if name:
            assembly_refs.append({
                "name": name,
                "version": f"{row['major']}.{row['minor']}.{row['build']}.{row['rev']}",
            })

    # MethodDefs (Table 0x06) & Fields (Table 0x04) mapped into TypeDefs (Table 0x02)
    method_rows = tables.get(0x06, [])
    field_rows = tables.get(0x04, [])
    typedef_rows = tables.get(0x02, [])

    types_out: list[dict[str, Any]] = []
    methods_flat: list[dict[str, Any]] = []
    for idx_t, trow in enumerate(typedef_rows):
        t_name = _read_strings_heap_at(strings_heap, trow["type_name"])
        t_ns = _read_strings_heap_at(strings_heap, trow["type_namespace"])
        full_name = f"{t_ns}.{t_name}" if t_ns else t_name

        # ECMA-335 1-based MethodList / FieldList contiguous ranges
        m_start = max(1, trow["method_list"])
        m_end = (
            typedef_rows[idx_t + 1]["method_list"]
            if idx_t + 1 < len(typedef_rows)
            else len(method_rows) + 1
        )
        m_end = min(max(m_start, m_end), len(method_rows) + 1)

        f_start = max(1, trow["field_list"])
        f_end = (
            typedef_rows[idx_t + 1]["field_list"]
            if idx_t + 1 < len(typedef_rows)
            else len(field_rows) + 1
        )
        f_end = min(max(f_start, f_end), len(field_rows) + 1)

        t_methods: list[dict[str, Any]] = []
        for m_idx in range(m_start, m_end):
            mrow = method_rows[m_idx - 1]
            mname = _read_strings_heap_at(strings_heap, mrow["name"])
            if not mname:
                continue
            mentry = {
                "name": mname,
                "rva": hex(mrow["rva"]),
                "flags": hex(mrow["flags"]),
                "token": hex(0x06000000 | m_idx),
            }
            t_methods.append(mentry)
            methods_flat.append({
                "type": full_name,
                "name": mname,
                "full_name": f"{full_name}.{mname}" if full_name else mname,
                "rva": hex(mrow["rva"]),
                "token": mentry["token"],
            })

        t_fields = [
            _read_strings_heap_at(strings_heap, field_rows[f_idx - 1]["name"])
            for f_idx in range(f_start, f_end)
        ]
        t_fields = [f for f in t_fields if f]

        if full_name:
            types_out.append({
                "name": t_name,
                "namespace": t_ns,
                "full_name": full_name,
                "methods": t_methods,
                "fields": t_fields[:100],
            })

    # P/Invoke targets via ImplMap (0x1C) + ModuleRef (0x1A)
    module_refs = {
        i + 1: _read_strings_heap_at(strings_heap, r["name"])
        for i, r in enumerate(tables.get(0x1A, []))
    }
    pinvokes: list[dict[str, str]] = []
    for row in tables.get(0x1C, []):
        imp_name = _read_strings_heap_at(strings_heap, row["import_name"])
        dll_name = module_refs.get(row["import_scope"], "")
        mf = row["member_forwarded"]
        is_method = (mf & 1) == 1
        rid = mf >> 1
        managed_name = ""
        if is_method and 1 <= rid <= len(method_rows):
            managed_name = _read_strings_heap_at(strings_heap, method_rows[rid - 1]["name"])
        if imp_name or dll_name:
            pinvokes.append({
                "dll": dll_name,
                "import_name": imp_name,
                "managed_method": managed_name,
            })

    # Embedded ManifestResources (Table 0x28)
    resources: list[dict[str, Any]] = []
    res_base_fo = clr["resources_offset"] if clr else None
    for row in tables.get(0x28, []):
        rname = _read_strings_heap_at(strings_heap, row["name"])
        if not rname:
            continue
        r_size: int | None = None
        if res_base_fo is not None and row["implementation"] == 0:
            r_fo = res_base_fo + row["offset"]
            if 0 <= r_fo and r_fo + 4 <= len(data):
                r_size = struct.unpack_from("<I", data, r_fo)[0]
        resources.append({
            "name": rname,
            "offset": row["offset"],
            "flags": hex(row["flags"]),
            "size": r_size,
        })

    # Interesting #Strings entries (excluding raw type/method names already covered)
    target_framework = _detect_target_framework(strings_heap, blob_heap)

    return {
        "is_clr": True,
        "source": source_name,
        "pe_kind": clr["pe_kind"] if clr else "metadata-only",
        "runtime_version": clr["runtime_version"] if clr else "",
        "metadata_version": md_version,
        "target_framework": target_framework,
        "assembly_name": assembly_name,
        "assembly_version": assembly_version,
        "module_name": module_name,
        "entry_point_token": clr["entry_point_token"] if clr else "",
        "streams": sorted(streams.keys()),
        "typedef_count": len(types_out),
        "method_count": len(methods_flat),
        "typedefs": types_out[:300],
        "methods": methods_flat[:500],
        "user_strings": user_strings[:500],
        "assembly_refs": assembly_refs[:200],
        "pinvokes": pinvokes[:200],
        "resources": resources[:200],
    }


# --------------------------------------------------------------------------- #
# 3. Optional External Decompiler Bridge (ilspycmd / monodis)
# --------------------------------------------------------------------------- #

def _decompile_with_external_tool(assembly_path: Path, cs_out_dir: Path) -> dict[str, Any]:
    """Invoke ilspycmd or monodis if available on PATH (strictly read-only)."""
    ilspy = shutil.which("ilspycmd")
    if ilspy:
        cs_out_dir.mkdir(parents=True, exist_ok=True)
        target_dir = cs_out_dir / _safe_rel_components(assembly_path.stem, 0)[0]
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [ilspy, "-p", "-o", str(target_dir), str(assembly_path)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            cs_files = sorted(str(p) for p in target_dir.rglob("*.cs"))
            return {
                "tool": "ilspycmd",
                "status": "ok" if proc.returncode == 0 and cs_files else "partial",
                "returncode": proc.returncode,
                "output_dir": str(target_dir),
                "files": cs_files[:200],
                "stderr": (proc.stderr or "")[-500:],
            }
        except Exception as exc:  # noqa: BLE001
            return {"tool": "ilspycmd", "status": "error", "error": str(exc)}

    monodis = shutil.which("monodis")
    if monodis:
        cs_out_dir.mkdir(parents=True, exist_ok=True)
        il_out = cs_out_dir / f"{_safe_rel_components(assembly_path.stem, 0)[0]}.il"
        try:
            proc = subprocess.run(
                [monodis, str(assembly_path)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                il_out.write_text(proc.stdout, encoding="utf-8", errors="replace")
                return {
                    "tool": "monodis",
                    "status": "ok",
                    "returncode": 0,
                    "output_file": str(il_out),
                }
            return {
                "tool": "monodis",
                "status": "error",
                "returncode": proc.returncode,
                "stderr": (proc.stderr or "")[-500:],
            }
        except Exception as exc:  # noqa: BLE001
            return {"tool": "monodis", "status": "error", "error": str(exc)}

    return {
        "tool": None,
        "status": "unavailable",
        "note": "Neither ilspycmd nor monodis found on PATH; pure-Python ECMA-335 metadata summary emitted.",
    }


# --------------------------------------------------------------------------- #
# 4. Unified Unpacker & Clean Summary Generator
# --------------------------------------------------------------------------- #

def format_dotnet_summary(report: dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary of a .NET unpack/inspection."""
    lines: list[str] = ["# .NET Analysis Summary", ""]
    lines.append(f"- **Target**: `{report.get('binary', '')}`")
    if report.get("is_dotnet_singlefile"):
        b = report.get("bundle") or {}
        lines.append(
            f"- **Format**: .NET Single-File Bundle v{b.get('major_version')}.{b.get('minor_version')} "
            f"(`{b.get('bundle_id', '')}`, {b.get('file_count', 0)} bundled entries)"
        )
        lines.append(
            f"- **User Assemblies ({len(report.get('user_assemblies', []))})**: "
            + (", ".join(f"`{a}`" for a in report.get("user_assemblies", [])[:20]) or "(none)")
        )
        lines.append(
            f"- **Runtime Assemblies**: {len(report.get('runtime_assemblies', []))} filtered"
        )
    elif report.get("is_clr"):
        lines.append("- **Format**: Classic .NET CLR PE Assembly")
    else:
        lines.append("- **Format**: Not a .NET single-file bundle or CLR assembly")
        return "\n".join(lines) + "\n"

    inspections: list[dict[str, Any]] = []
    if report.get("clr_inspection"):
        inspections.append(report["clr_inspection"])
    inspections.extend(report.get("user_inspections") or [])

    for insp in inspections[:10]:
        if not insp.get("is_clr"):
            continue
        aname = insp.get("assembly_name") or insp.get("source") or "assembly"
        lines.append("")
        lines.append(f"## Assembly `{aname}` ({insp.get('assembly_version', '')})")
        if insp.get("target_framework"):
            lines.append(f"- Target framework: `{insp['target_framework']}`")
        lines.append(
            f"- Metadata: `{insp.get('metadata_version', '')}` | "
            f"Types: {insp.get('typedef_count', 0)} | Methods: {insp.get('method_count', 0)} | "
            f"#US Strings: {len(insp.get('user_strings', []))} | "
            f"Resources: {len(insp.get('resources', []))} | P/Invokes: {len(insp.get('pinvokes', []))}"
        )
        typedefs = insp.get("typedefs") or []
        if typedefs:
            lines.append("### Types & Methods")
            for td in typedefs[:25]:
                mnames = [m["name"] for m in td.get("methods", [])[:12]]
                lines.append(f"- `{td['full_name']}`: {', '.join(mnames) or '(no methods)'}")
        us = insp.get("user_strings") or []
        if us:
            lines.append("### User Strings (`#US`)")
            for s in us[:25]:
                preview = s.replace("\r", "\\r").replace("\n", "\\n")[:120]
                lines.append(f"- `{preview}`")
        res = insp.get("resources") or []
        if res:
            lines.append("### Embedded Resources")
            for r in res[:20]:
                sz = f" ({r['size']} B)" if r.get("size") is not None else ""
                lines.append(f"- `{r['name']}`{sz}")
        pinv = insp.get("pinvokes") or []
        if pinv:
            lines.append("### P/Invoke Targets")
            for pi in pinv[:20]:
                lines.append(f"- `{pi.get('dll', '?')}!{pi.get('import_name', '?')}` -> `{pi.get('managed_method', '')}`")
    return "\n".join(lines) + "\n"


def unpack_dotnet_singlefile(
    binary_path: str | Path,
    out_dir: str | Path | None = None,
    *,
    extract_runtime: bool = False,
    inspect_user: bool = True,
    run_ilspy: bool = True,
) -> dict[str, Any]:
    """Unpack a .NET 5–9 single-file bundle OR inspect a classic .NET CLR PE.

    - For single-file bundles: extracts all user assemblies (and optionally all
      runtime assemblies when ``extract_runtime=True``) safely into ``out_dir``,
      inspects each user assembly via ECMA-335 metadata parsing, and optionally
      invokes ``ilspycmd``/``monodis`` if available.
    - For classic .NET PEs (not single-file): runs pure-Python ECMA-335 inspection
      and optional ``ilspycmd``/``monodis`` directly, writing manifest + summary
      when ``out_dir`` is provided.
    """
    bp = Path(binary_path).expanduser().resolve()
    if not bp.is_file():
        return {
            "binary": str(bp),
            "is_dotnet_singlefile": False,
            "is_clr": False,
            "error": f"file not found: {bp}",
        }

    bundle = detect_dotnet_singlefile(bp)
    target_out = (
        Path(out_dir).expanduser().resolve()
        if out_dir is not None
        else bp.parent / f"{bp.name}.dotnet"
    )

    if bundle is None:
        clr = inspect_clr_assembly(bp)
        result: dict[str, Any] = {
            "binary": str(bp),
            "is_dotnet_singlefile": False,
            "is_clr": bool(clr.get("is_clr")),
            "bundle": None,
            "user_assemblies": [bp.name] if clr.get("is_clr") else [],
            "runtime_assemblies": [],
            "extracted": [],
            "clr_inspection": clr if clr.get("is_clr") else None,
            "user_inspections": [],
            "decompilation": [],
            "unresolved": [] if clr.get("is_clr") else ["not a .NET single-file bundle or CLR assembly"],
            "out_dir": str(target_out) if clr.get("is_clr") else None,
        }
        if clr.get("is_clr"):
            target_out.mkdir(parents=True, exist_ok=True)
            if run_ilspy:
                result["decompilation"].append(
                    _decompile_with_external_tool(bp, target_out / "cs")
                )
            summary_md = format_dotnet_summary(result)
            result["summary_markdown"] = summary_md
            (target_out / "DOTNET_MANIFEST.json").write_text(
                json.dumps(result, indent=2, default=str), encoding="utf-8"
            )
            (target_out / "DOTNET_SUMMARY.md").write_text(summary_md, encoding="utf-8")
        return result

    # Single-file bundle extraction
    target_out.mkdir(parents=True, exist_ok=True)
    user_dir = target_out / "user"
    runtime_dir = target_out / "runtime"
    config_dir = target_out / "config"
    user_dir.mkdir(parents=True, exist_ok=True)

    extracted: list[dict[str, Any]] = []
    user_inspections: list[dict[str, Any]] = []
    decompilation: list[dict[str, Any]] = []
    unresolved: list[str] = []
    total_written = 0

    with bp.open("rb") as fh:
        for idx, entry in enumerate(bundle["entries"]):
            rel_path = entry["relative_path"]
            ftype = entry["type"]
            is_rt = entry["is_runtime"]
            # Always extract user assemblies and config JSON; extract runtime DLLs/native only if requested
            should_extract = (
                (ftype == 1 and not is_rt)
                or ftype in (3, 4)
                or extract_runtime
            )
            if not should_extract:
                extracted.append({
                    "relative_path": rel_path,
                    "type_name": entry["type_name"],
                    "is_runtime": is_rt,
                    "status": "skipped-runtime",
                    "size": entry["size"],
                    "path": "",
                })
                continue

            on_disk = entry["compressed_size"] if entry["compressed"] else entry["size"]
            if entry["size"] > _MAX_MEMBER_BYTES or on_disk > _MAX_MEMBER_BYTES:
                unresolved.append(f"{rel_path}: exceeds per-member size cap")
                extracted.append({
                    "relative_path": rel_path,
                    "type_name": entry["type_name"],
                    "is_runtime": is_rt,
                    "status": "skipped-oversize",
                    "size": entry["size"],
                    "path": "",
                })
                continue

            fh.seek(entry["offset"])
            raw_disk = fh.read(on_disk)
            if len(raw_disk) < on_disk:
                unresolved.append(f"{rel_path}: truncated entry in bundle")
                continue

            try:
                payload = (
                    _decompress_bundle_entry(raw_disk, entry["size"], _MAX_MEMBER_BYTES)
                    if entry["compressed"]
                    else raw_disk
                )
            except Exception as exc:  # noqa: BLE001
                unresolved.append(f"{rel_path}: decompression error ({exc})")
                extracted.append({
                    "relative_path": rel_path,
                    "type_name": entry["type_name"],
                    "is_runtime": is_rt,
                    "status": f"failed: {type(exc).__name__}",
                    "size": 0,
                    "path": "",
                })
                continue

            total_written += len(payload)
            if total_written > _MAX_TOTAL_BYTES:
                unresolved.append("cumulative extraction byte budget exceeded; stopping")
                break

            if ftype in (3, 4):
                bucket = config_dir
            elif is_rt or ftype == 2:
                bucket = runtime_dir
            else:
                bucket = user_dir
            dest = _safe_destination(bucket, rel_path, idx)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(payload)
            sha256 = hashlib.sha256(payload).hexdigest()
            extracted.append({
                "relative_path": rel_path,
                "type_name": entry["type_name"],
                "is_runtime": is_rt,
                "status": "ok",
                "size": len(payload),
                "sha256": sha256,
                "path": str(dest),
            })

            if ftype == 1 and not is_rt and inspect_user:
                insp = inspect_clr_assembly(payload)
                insp["source"] = rel_path
                insp["extracted_path"] = str(dest)
                user_inspections.append(insp)
                if run_ilspy and insp.get("is_clr"):
                    decompilation.append(
                        _decompile_with_external_tool(dest, target_out / "cs")
                    )

    result = {
        "binary": str(bp),
        "is_dotnet_singlefile": True,
        "is_clr": any(i.get("is_clr") for i in user_inspections),
        "bundle": {
            "major_version": bundle["major_version"],
            "minor_version": bundle["minor_version"],
            "file_count": bundle["file_count"],
            "bundle_id": bundle["bundle_id"],
            "header_offset": bundle["header_offset"],
            "signature_offset": bundle["signature_offset"],
            "flags": bundle["flags"],
        },
        "user_assemblies": bundle["user_assemblies"],
        "runtime_assemblies": bundle["runtime_assemblies"],
        "native_binaries": bundle["native_binaries"],
        "config_files": bundle["config_files"],
        "extracted": extracted,
        "clr_inspection": None,
        "user_inspections": user_inspections,
        "decompilation": decompilation,
        "unresolved": unresolved,
        "out_dir": str(target_out),
    }
    summary_md = format_dotnet_summary(result)
    result["summary_markdown"] = summary_md
    (target_out / "DOTNET_MANIFEST.json").write_text(
        json.dumps(result, indent=2, default=str), encoding="utf-8"
    )
    (target_out / "DOTNET_SUMMARY.md").write_text(summary_md, encoding="utf-8")
    return result
