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
