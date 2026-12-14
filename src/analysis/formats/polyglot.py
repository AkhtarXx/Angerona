"""Polyglot multi-offset scan: forward magic + backward EOCD + interior stride.

A ZIP file may begin with a self-extracting ELF/PE stub (prefix stub) — file(1)
returns the first magic; we want the complete set of formats the bytes claim.
Per the format-detection_vetted doc: cap candidates at 3 by primary-preference
rank (pe > zip > pdf), cap parsed bytes at 256 MiB, EOCD scan window ≤64 KiB.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .detect import Identification, identify
from .loader import Signature


_EOCD_MAGIC = b"PK\x05\x06"
_EOCD_SCAN_WINDOW = 64 * 1024  # ZIP EOCD can reside up to ~57 KiB before EOF
_MAX_CANDIDATES = 3
_MAX_INTERIOR_SCAN_BYTES = 64 * 1024 * 1024
_INTERIOR_SKIP_FAMILIES = frozenset({"ihex", "srec", "pgp_armor", "com", "cil", "gzip", "bz2"})

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    50: "IA_64",
    62: "x86_64",
    83: "AVR",
    183: "AArch64",
    243: "RISC-V",
    247: "eBPF",
    263: "Solana-SBF",
}

_MACHO_CPUTYPES: dict[int, str] = {
    7: "x86",
    12: "ARM",
    0x01000007: "x86_64",
    0x0100000C: "AArch64",
}


@dataclass(frozen=True)
class PolyglotResult:
    interpretations: tuple[Identification, ...]
    primary: Identification | None
    notes: tuple[str, ...]
    embedded_artifacts: tuple[dict, ...] = ()


def is_valid_pe_clr(data: bytes, offset: int = 0) -> bool:
    """Return True iff bytes at ``offset`` are a PE with a valid .NET CLR header."""
    n = len(data)
    if offset + 0x40 > n or data[offset:offset + 2] != b"MZ":
        return False
    pe_rel = int.from_bytes(data[offset + 0x3C:offset + 0x40], "little")
    pe_off = offset + pe_rel
    if pe_rel < 0x40 or pe_off + 24 > n or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return False
    coff = pe_off + 4
    opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    opt_off = coff + 20
    if opt_size >= 216 and opt_off + opt_size <= n:
        magic = int.from_bytes(data[opt_off:opt_off + 2], "little")
        if magic == 0x10B:
            num_dirs_off = opt_off + 92
            clr_off = opt_off + 96 + 14 * 8
        elif magic == 0x20B:
            num_dirs_off = opt_off + 108
            clr_off = opt_off + 112 + 14 * 8
        else:
            num_dirs_off = -1
            clr_off = -1
        if num_dirs_off >= 0 and clr_off + 8 <= opt_off + opt_size and clr_off + 8 <= n:
            num_dirs = int.from_bytes(data[num_dirs_off:num_dirs_off + 4], "little")
            if num_dirs > 14:
                clr_rva = int.from_bytes(data[clr_off:clr_off + 4], "little")
                clr_sz = int.from_bytes(data[clr_off + 4:clr_off + 8], "little")
                if clr_rva != 0 and clr_sz >= 0x48:
                    return True
    # Fallback structural metadata check: BSJB signature with valid version length + mscoree
    bsjb = data.find(b"BSJB", offset, min(n, offset + 4 * 1024 * 1024))
    if bsjb >= 0 and bsjb + 16 <= n:
        ver_len = int.from_bytes(data[bsjb + 12:bsjb + 16], "little")
        if 4 <= ver_len <= 64 and bsjb + 16 + ver_len <= n:
            window = data[offset:min(n, offset + 2 * 1024 * 1024)].lower()
            if b"mscoree.dll" in window or b"_corexemain" in window or b"_cordllmain" in window:
                return True
    return False


def validate_elf_at(data: bytes, pos: int) -> dict | None:
    """Strictly validate an ELF32/ELF64 header at ``pos`` and return arch metadata."""
    n = len(data)
    if pos < 0 or pos + 52 > n or data[pos:pos + 4] != b"\x7fELF":
        return None
    ei_class = data[pos + 4]
    ei_data = data[pos + 5]
    ei_version = data[pos + 6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return None
    expected_ehsize = 64 if ei_class == 2 else 52
    if pos + expected_ehsize > n:
        return None
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine, e_version = struct.unpack_from(f"{endian}HHI", data, pos + 16)
    if e_type not in (1, 2, 3, 4) or e_version != 1:
        return None
    if e_machine not in _ELF_MACHINES:
        return None
    ehsize_off = pos + (52 if ei_class == 2 else 40)
    e_ehsize = struct.unpack_from(f"{endian}H", data, ehsize_off)[0]
    if e_ehsize != expected_ehsize:
        return None
    return {
        "format": "elf",
        "offset": pos,
        "offset_hex": hex(pos),
        "bits": 64 if ei_class == 2 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "e_type": e_type,
        "e_machine": e_machine,
        "arch": _ELF_MACHINES[e_machine],
    }


def _find_eocd(data: bytes) -> int | None:
    """Scan backward for a structurally valid ZIP End-of-Central-Directory record.

    ZIP comment + EOCD may extend up to ~64 KiB before EOF. We require at least
    the 22-byte EOCD record plus a local/central header marker preceding it so
    random 4-byte collisions never trigger false ZIP polyglots.
    """
    n = len(data)
    if n < 22:
        return None
    lookback = min(n, _EOCD_SCAN_WINDOW + 22)
    start = n - lookback
    search_area = data[start:]
    search_end = len(search_area)
    while True:
        off = search_area.rfind(_EOCD_MAGIC, 0, search_end)
        if off < 0:
            return None
        abs_off = start + off
        if abs_off + 22 <= n:
            comment_len = int.from_bytes(data[abs_off + 20:abs_off + 22], "little")
            # Accept exact EOCD end or tiny trailing padding (<=64B) when a PK header precedes it.
            if abs_off + 22 + comment_len <= n and (n - (abs_off + 22 + comment_len)) <= 64:
                prefix = data[:abs_off]
                if b"PK\x03\x04" in prefix or b"PK\x01\x02" in prefix:
                    return abs_off
        if off == 0:
            return None
        search_end = off


def _validate_embedded_hit(data: bytes, sig: Signature, pos: int) -> dict | None:
    """Strictly validate an interior magic hit at ``pos`` (> 0).

    Returns verified artifact metadata dict on success, or None to reject noise.
    """
    if pos <= 0 or len(sig.magic) < 4 or sig.family in _INTERIOR_SKIP_FAMILIES:
        return None
    n = len(data)
    fam = sig.family

    if fam == "elf":
        return validate_elf_at(data, pos)

    if fam == "zip":
        if pos + 30 > n:
            return None
        ver, _flags, method = struct.unpack_from("<HHH", data, pos + 4)
        fname_len = struct.unpack_from("<H", data, pos + 26)[0]
        if ver > 63 or method not in (0, 8, 9, 12, 14) or not (1 <= fname_len <= 512):
            return None
        if pos + 30 + fname_len > n:
            return None
        eocd = _find_eocd(data)
        if eocd is None or eocd <= pos:
            return None
        return {"format": "zip", "offset": pos, "offset_hex": hex(pos), "arch": ""}

    if fam == "dex":
        if pos + 0x70 > n:
            return None
        ver = data[pos + 4:pos + 7]
        if not (ver.isdigit() and data[pos + 7] == 0):
            return None
        return {"format": "dex", "offset": pos, "offset_hex": hex(pos), "arch": "dalvik"}

    if fam == "wasm":
        if pos + 8 > n or data[pos + 4:pos + 8] != b"\x01\x00\x00\x00":
            return None
        return {"format": "wasm", "offset": pos, "offset_hex": hex(pos), "arch": "wasm32"}

    if fam == "macho":
        if pos + 32 > n:
            return None
        endian = "<" if sig.magic == b"\xcf\xfa\xed\xfe" else ">"
        cputype, _cpusub, filetype, ncmds = struct.unpack_from(f"{endian}IIII", data, pos + 4)
        if cputype not in _MACHO_CPUTYPES or not (1 <= filetype <= 12) or not (1 <= ncmds < 256):
            return None
        return {
            "format": "macho",
            "offset": pos,
            "offset_hex": hex(pos),
            "arch": _MACHO_CPUTYPES[cputype],
        }

    if fam == "macho_fat":
        if pos + 28 > n:
            return None
        nfat = struct.unpack_from(">I", data, pos + 4)[0]
        if not (1 <= nfat <= 16) or pos + 8 + nfat * 20 > n:
            return None
        cputype = struct.unpack_from(">I", data, pos + 8)[0]
        if cputype not in _MACHO_CPUTYPES:
            return None
        return {"format": "macho_fat", "offset": pos, "offset_hex": hex(pos), "arch": _MACHO_CPUTYPES[cputype]}

    if fam == "jvm":
        if pos + 10 > n:
            return None
        minor, major = struct.unpack_from(">HH", data, pos + 4)
        if not (45 <= major <= 72 and minor in (0, 65535)):
            return None
        return {"format": "jvm", "offset": pos, "offset_hex": hex(pos), "arch": "jvm"}

    if fam == "beam":
        if pos + 12 > n or data[pos + 8:pos + 12] != b"BEAM":
            return None
        return {"format": "beam", "offset": pos, "offset_hex": hex(pos), "arch": "beam"}

    if fam == "fit":
        if pos + 40 > n:
            return None
        totalsize = struct.unpack_from(">I", data, pos + 4)[0]
        if not (40 <= totalsize <= n - pos):
            return None
        return {"format": "fit", "offset": pos, "offset_hex": hex(pos), "arch": "fdt"}

    if fam == "uimage":
        if pos + 64 > n:
            return None
        ih_size = struct.unpack_from(">I", data, pos + 12)[0]
        if not (1 <= ih_size <= n - pos):
            return None
        return {"format": "uimage", "offset": pos, "offset_hex": hex(pos), "arch": ""}

    if fam == "squashfs":
        if pos + 96 > n:
            return None
        endian = "<" if sig.magic == b"hsqs" else ">"
        s_major = struct.unpack_from(f"{endian}H", data, pos + 28)[0]
        if s_major not in (3, 4):
            return None
        return {"format": "squashfs", "offset": pos, "offset_hex": hex(pos), "arch": ""}

    if fam == "lz4":
        if pos + 7 > n or (data[pos + 4] >> 6) != 1:
            return None
        return {"format": "lz4", "offset": pos, "offset_hex": hex(pos), "arch": ""}

    if fam == "ole2":
        if pos + 32 > n:
            return None
        major_ver, byte_order = struct.unpack_from("<HH", data, pos + 26)
        if major_ver not in (3, 4) or byte_order != 0xFFFE:
            return None
        return {"format": "ole2", "offset": pos, "offset_hex": hex(pos), "arch": ""}

    if fam in {"wim", "android_sparse", "lzo"}:
        return {"format": fam, "offset": pos, "offset_hex": hex(pos), "arch": ""}

    return None


def _interior_scan_validated(
    data: bytes,
    signatures: list[Signature],
) -> list[tuple[Identification, dict]]:
    """Scan interior of ``data`` for structurally validated embedded artifacts."""
    results: list[tuple[Identification, dict]] = []
    n = len(data)
    if n < 64:
        return results
    scan_buf = data[:_MAX_INTERIOR_SCAN_BYTES]
    seen_pos_fam: set[tuple[int, str]] = set()
    for sig in signatures:
        if not sig.magic or len(sig.magic) < 4 or sig.family in _INTERIOR_SKIP_FAMILIES:
            continue
        m = sig.magic
        pos = 1
        while True:
            pos = scan_buf.find(m, pos)
            if pos < 0:
                break
            if pos != sig.offset and (pos, sig.family) not in seen_pos_fam:
                meta = _validate_embedded_hit(scan_buf, sig, pos)
                if meta is not None:
                    seen_pos_fam.add((pos, sig.family))
                    results.append((Identification(sig, pos), meta))
                    if len(results) >= _MAX_CANDIDATES * 4:
                        return results
            pos += 1
    return results


def _interior_scan(data: bytes, signatures: list[Signature],
                   stride: int = 4096) -> list[Identification]:
    """Scan body for structurally validated secondary magic offsets."""
    if len(data) < min(stride, 64):
        return []
    return [ident for ident, _meta in _interior_scan_validated(data, signatures)]


def _filter_forward_collisions(data: bytes, forward: list[Identification]) -> list[Identification]:
    """Resolve offset-0 magic collisions (PE vs CIL, Mach-O Fat vs JVM)."""
    if not forward:
        return []
    fams = {h.signature.family for h in forward}
    filtered = list(forward)
    if "pe" in fams and "cil" in fams:
        if is_valid_pe_clr(data, 0):
            # Classic .NET PE: keep CIL as primary (drop duplicate native PE entry)
            filtered = [h for h in filtered if h.signature.family != "pe"]
        else:
            # Native PE without CLR header: drop bogus CIL match!
            filtered = [h for h in filtered if h.signature.family != "cil"]
    if "macho_fat" in fams and "jvm" in fams and len(data) >= 8:
        nfat = int.from_bytes(data[4:8], "big")
        major = int.from_bytes(data[6:8], "big")
        if 1 <= nfat <= 20:
            filtered = [h for h in filtered if h.signature.family != "jvm"]
        elif 45 <= major <= 72:
            filtered = [h for h in filtered if h.signature.family != "macho_fat"]
    return filtered


def scan_polyglot(data: bytes,
                  signatures: list[Signature] | None = None) -> PolyglotResult:
    """Return the structurally validated set of interpretations for ``data``.

    Order: forward-scanned candidates (after collision disambiguation), then
    validated ZIP EOCD if any, then structurally validated interior embedded
    artifacts (emitting verified offset/format/arch metadata).
    """
    signatures = signatures or []
    forward = _filter_forward_collisions(data, identify(data, signatures))
    alts: list[Identification] = list(forward[1:])
    primary = forward[0] if forward else None

    notes: list[str] = []
    embedded: list[dict] = []
    eocd_off = _find_eocd(data)
    if eocd_off is not None and not any(h.signature.family == "zip" for h in forward):
        zip_sigs = [s for s in signatures if s.family == "zip"]
        if zip_sigs:
            zip_start = data.find(b"PK\x03\x04")
            z_off = zip_start if zip_start > 0 else eocd_off
            alts.append(Identification(zip_sigs[0], z_off))
            embedded.append({
                "format": "zip",
                "offset": z_off,
                "offset_hex": hex(z_off),
                "eocd_offset": eocd_off,
                "arch": "",
            })
            notes.append(f"zip: EOCD found at 0x{eocd_off:x} but header didn't match at 0")

    if (
        len(forward) < _MAX_CANDIDATES
        and len(data) > 256
        and (primary is None or primary.signature.family != "zip")
    ):
        interior_pairs = _interior_scan_validated(data, signatures)
        seen_families = {i.signature.family for i in forward} | {a.signature.family for a in alts}
        for ident, meta in interior_pairs:
            embedded.append(meta)
            family = ident.signature.family
            if family not in seen_families and len(seen_families) < _MAX_CANDIDATES * 2:
                alts.append(ident)
                seen_families.add(family)
                arch_note = f" ({meta['arch']})" if meta.get("arch") else ""
                notes.append(f"embedded {family}{arch_note} at {meta['offset_hex']}")

    # Cap final output; preserve ordering.
    out = forward[:_MAX_CANDIDATES]
    if primary is None and alts:
        primary = alts[0]
        out = [primary]
    else:
        extra = [a for a in alts if a not in out][: _MAX_CANDIDATES - len(out)]
        out.extend(extra)
    return PolyglotResult(tuple(out), primary, tuple(notes), tuple(embedded))
