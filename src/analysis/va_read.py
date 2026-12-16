"""Read bytes at a virtual address straight from a PE or ELF file (static, never executes it)."""

from __future__ import annotations

import struct

MAX_READ = 64 * 1024


def _pe_ranges(data: bytes) -> list[tuple[int, int, int]]:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
    ranges = []
    for i in range(nsec):
        sec = opt + opt_size + 40 * i
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sec + 8)
        ranges.append((image_base + vaddr, raw_ptr, min(raw_size, vsize or raw_size)))
    return ranges


def _elf_ranges(data: bytes) -> list[tuple[int, int, int]]:
    import io

    from elftools.elf.elffile import ELFFile

    elf = ELFFile(io.BytesIO(data))
    return [(seg["p_vaddr"], seg["p_offset"], seg["p_filesz"])
            for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]]


def ranges_for(data: bytes) -> list[tuple[int, int, int]]:
    """(virtual address, file offset, size) for every file-backed region."""
    if data[:2] == b"MZ":
        return _pe_ranges(data)
    if data[:4] == b"\x7fELF":
        return _elf_ranges(data)
    raise ValueError("only PE and ELF files are supported")


def read_va(data: bytes, va: int, length: int) -> bytes:
    length = max(1, min(int(length), MAX_READ))
    for start, offset, size in ranges_for(data):
        if start <= va < start + size:
            take = min(length, start + size - va)
            pos = offset + (va - start)
            return data[pos:pos + take]
    raise ValueError(f"address {va:#x} is not backed by file bytes (bss/heap or outside the image)")


def go_string_at(data: bytes, va: int, ptr_size: int = 8) -> str:
    """Decode a Go string header {ptr, len} stored at ``va``."""
    fmt = "<QQ" if ptr_size == 8 else "<II"
    ptr, n = struct.unpack(fmt, read_va(data, va, 2 * ptr_size))
    if n > MAX_READ:
        raise ValueError(f"Go string length {n} is implausible")
    return read_va(data, ptr, n).decode("utf-8", errors="replace") if n else ""


# Runtime API resolution: the real imports are looked up by name at run time.
_RESOLVERS = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress",
              "LdrLoadDll", "LdrGetProcedureAddress", "dlopen", "dlsym", "dlvsym"}


def _pe_imports(data: bytes) -> list[tuple[str, str]]:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    imp_rva = struct.unpack_from("<I", data, dd + 8)[0]  # data directory #1
    if not imp_rva:
        return []
    ptr = 8 if magic == 0x20B else 4
    at = lambda rva, n: read_va(data, image_base + rva, n)  # noqa: E731
    out: list[tuple[str, str]] = []
    for i in range(512):  # descriptors; bounded against hostile input
        desc = at(imp_rva + 20 * i, 20)
        oft, _, _, name_rva, ft = struct.unpack("<IIIII", desc)
        if not (oft or name_rva or ft):
            break
        dll = at(name_rva, 256).split(b"\0", 1)[0].decode("ascii", "replace")
        thunk = oft or ft
        for j in range(4096):
            raw = int.from_bytes(at(thunk + ptr * j, ptr), "little")
            if not raw:
                break
            if raw >> (ptr * 8 - 1):  # import by ordinal
                out.append((dll, f"#{raw & 0xFFFF}"))
            else:
                out.append((dll, at((raw & 0x7FFFFFFF) + 2, 256).split(b"\0", 1)[0].decode("ascii", "replace")))
    return out


def _elf_imports(data: bytes) -> list[tuple[str, str]]:
    import io

    from elftools.elf.elffile import ELFFile

    elf = ELFFile(io.BytesIO(data))
    dyn = elf.get_section_by_name(".dynsym")
    libs = []
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_DYNAMIC":
            libs = [t.needed for t in seg.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
    lib = ",".join(libs)
    return [(lib, s.name) for s in (dyn.iter_symbols() if dyn else [])
            if s.name and s["st_shndx"] == "SHN_UNDEF"]


def import_gate(data: bytes, *, packed: bool = False) -> dict:
    """First question a reverse engineer asks: what does it import, and can we trust that list?"""
    try:
        imports = _pe_imports(data) if data[:2] == b"MZ" else _elf_imports(data) if data[:4] == b"\x7fELF" else []
    except Exception as exc:  # noqa: BLE001  malformed tables are themselves a finding
        return {"status": "unparsed", "error": str(exc)[:200], "quality": "unreadable" if packed else "unknown"}
    names = {n for _, n in imports}
    resolvers = sorted(names & _RESOLVERS)
    gate = {
        "status": "parsed",
        "imported_functions": len(imports),
        "libraries": sorted({lib for lib, _ in imports if lib})[:40],
        "runtime_resolvers": resolvers,
        "quality": "unreadable" if packed else "readable",
    }
    if resolvers and len(imports) <= 40:
        gate["warning"] = ("few imports plus a runtime resolver: real APIs are likely resolved at run time "
                           "(find the resolver and its name/hash table before trusting the import list)")
    elif not imports:
        gate["warning"] = "no imports: static, packed, or syscall-only; check entropy and the entry stub"
    return gate
