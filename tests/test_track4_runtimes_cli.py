"""Comprehensive unit tests for Track 4: multi-runtime unpackers/lifters and CLI integration.

All tests use self-contained synthetic fixtures (zero dependency on gitignored
competition corpus files) and validate Section 3.1 cross-track contracts in
isolation prior to merge.
"""

from __future__ import annotations

import io
import json
import marshal
import shutil
import struct
import sys
import types
import zipfile
import zlib
from pathlib import Path

import pytest

from src import cli
from src.analysis.archive_router import inspect_embedded_cab, route
from src.analysis.dotnet_singlefile import (
    BUNDLE_SIGNATURE,
    detect_dotnet_singlefile,
    inspect_clr_assembly,
    unpack_dotnet_singlefile,
)
from src.analysis.go_summary import summarize_go_binary
from src.analysis.pyinstaller_extract import (
    MAGIC as PYI_MAGIC,
    PYZ_MAGIC,
    extract_pyinstaller,
    extract_pyz_archive,
)
from src.processors.pyc import (
    MarshalCodeObject,
    Pyc38Processor,
    Pyc311Processor,
    PycProcessor,
    disassemble_pyc_to_clean_python,
    read_marshal,
    read_pyc_code_object,
)


# --------------------------------------------------------------------------- #
# Synthetic Binary Fixture Builders
# --------------------------------------------------------------------------- #

def _write_7bit_int(value: int) -> bytes:
    out = bytearray()
    v = int(value)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _lp_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _write_7bit_int(len(raw)) + raw


def _build_synthetic_clr_pe(
    *,
    assembly_name: str = "MyChallenge",
    type_ns: str = "ChallengeApp",
    type_name: str = "Checker",
    methods: tuple[str, ...] = (".ctor", "VerifyFlag"),
    user_strings: tuple[str, ...] = ("FLAG{dotnet_ecma335_ok}", "Enter key:"),
    ref_assembly: str = "System.Runtime",
    pinvoke_dll: str = "kernel32.dll",
    pinvoke_func: str = "IsDebuggerPresent",
    resource_name: str = "ChallengeApp.secret.bin",
    resource_payload: bytes = b"\xde\xad\xbe\xef" * 4,
) -> bytes:
    """Build a minimal, structurally valid PE32 with ECMA-335 CLR metadata."""
    # 1. Build #Strings heap
    strings_buf = bytearray(b"\x00")
    str_offsets: dict[str, int] = {}

    def add_str(s: str) -> int:
        if not s:
            return 0
        if s not in str_offsets:
            str_offsets[s] = len(strings_buf)
            strings_buf.extend(s.encode("utf-8") + b"\x00")
        return str_offsets[s]

    mod_name_off = add_str(f"{assembly_name}.dll")
    asm_name_off = add_str(assembly_name)
    ref_name_off = add_str(ref_assembly)
    module_t_off = add_str("<Module>")
    t_name_off = add_str(type_name)
    t_ns_off = add_str(type_ns)
    m_offs = [add_str(m) for m in methods]
    dll_off = add_str(pinvoke_dll)
    imp_off = add_str(pinvoke_func)
    res_off = add_str(resource_name)
    while len(strings_buf) % 4:
        strings_buf.append(0)

    # 2. Build #US heap (UTF-16LE length-prefixed user strings)
    us_buf = bytearray(b"\x00")
    for s in user_strings:
        encoded = s.encode("utf-16le") + b"\x00"
        ln = len(encoded)
        if ln < 0x80:
            us_buf.append(ln)
        else:
            us_buf.extend(struct.pack(">H", 0x8000 | ln))
        us_buf.extend(encoded)
    while len(us_buf) % 4:
        us_buf.append(0)

    # 3. Build #Blob and #GUID heaps
    blob_buf = bytearray(b"\x00\x1c.NETCoreApp,Version=v8.0\x00\x00\x00\x00")
    while len(blob_buf) % 4:
        blob_buf.append(0)
    guid_buf = b"\x11" * 16

    # 4. Build #~ compressed table stream
    # Tables included: 0x00 Module (1), 0x02 TypeDef (2), 0x06 MethodDef (N),
    # 0x1A ModuleRef (1), 0x1C ImplMap (1), 0x20 Assembly (1),
    # 0x23 AssemblyRef (1), 0x28 ManifestResource (1)
    present = [
        (0x00, 1),
        (0x02, 2),
        (0x06, len(methods)),
        (0x1A, 1),
        (0x1C, 1),
        (0x20, 1),
        (0x23, 1),
        (0x28, 1),
    ]
    valid_mask = 0
    for tid, _cnt in present:
        valid_mask |= 1 << tid

    tilde = bytearray()
    tilde.extend(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 0, valid_mask, 0))
    for _tid, cnt in present:
        tilde.extend(struct.pack("<I", cnt))

    # 0x00 Module: u2 gen, u2 name, u2 mvid, u2 enc, u2 encbase
    tilde.extend(struct.pack("<HHHHH", 0, mod_name_off, 1, 0, 0))
    # 0x02 TypeDef row 1 (<Module>): flags, name, ns, extends, field_list, method_list
    tilde.extend(struct.pack("<IHHHHH", 0, module_t_off, 0, 0, 1, 1))
    # 0x02 TypeDef row 2 (ChallengeApp.Checker)
    tilde.extend(struct.pack("<IHHHHH", 0x100001, t_name_off, t_ns_off, 0, 1, 1))
    # 0x06 MethodDef rows: rva(4), impl(2), flags(2), name(2), sig(2), param_list(2)
    for idx, moff in enumerate(m_offs):
        tilde.extend(struct.pack("<IHHHHH", 0x2050 + idx * 0x20, 0, 0x86, moff, 0, 1))
    # 0x1A ModuleRef: name(2)
    tilde.extend(struct.pack("<H", dll_off))
    # 0x1C ImplMap: flags(2), member_forwarded(2: method 2 -> (2<<1)|1 = 5), import_name(2), scope(2: 1)
    mf_coded = (min(2, len(methods)) << 1) | 1
    tilde.extend(struct.pack("<HHHH", 0, mf_coded, imp_off, 1))
    # 0x20 Assembly: hash(4), maj/min/bld/rev(2*4), flags(4), pk(2), name(2), culture(2)
    tilde.extend(struct.pack("<IHHHHIHHH", 0x8004, 1, 2, 3, 4, 0, 0, asm_name_off, 0))
    # 0x23 AssemblyRef: maj/min/bld/rev(2*4), flags(4), pkt(2), name(2), culture(2), hash(2)
    tilde.extend(struct.pack("<HHHHIHHHH", 8, 0, 0, 0, 0, 0, ref_name_off, 0, 0))
    # 0x28 ManifestResource: offset(4), flags(4), name(2), implementation(2)
    tilde.extend(struct.pack("<IIHH", 0, 1, res_off, 0))
    while len(tilde) % 4:
        tilde.append(0)

    # 5. Build BSJB metadata root + 5 streams
    ver_str = b"v4.0.30319\x00\x00"
    streams = [
        (b"#~", bytes(tilde)),
        (b"#Strings", bytes(strings_buf)),
        (b"#US", bytes(us_buf)),
        (b"#GUID", guid_buf),
        (b"#Blob", bytes(blob_buf)),
    ]
    # Calculate BSJB header length
    bsjb_hdr_len = 16 + len(ver_str) + 4
    for sname, _sdata in streams:
        nlen = len(sname) + 1
        bsjb_hdr_len += 8 + ((nlen + 3) & ~3)

    bsjb = bytearray()
    bsjb.extend(struct.pack("<4sHHII", b"BSJB", 1, 1, 0, len(ver_str)))
    bsjb.extend(ver_str)
    bsjb.extend(struct.pack("<HH", 0, len(streams)))
    cur_off = bsjb_hdr_len
    for sname, sdata in streams:
        bsjb.extend(struct.pack("<II", cur_off, len(sdata)))
        padded = sname + b"\x00"
        while len(padded) % 4:
            padded += b"\x00"
        bsjb.extend(padded)
        cur_off += len(sdata)
    for _sname, sdata in streams:
        bsjb.extend(sdata)

    # 6. Assemble minimal PE32 with .text section at RVA 0x2000, raw offset 0x200
    text_rva = 0x2000
    text_raw_off = 0x200
    clr_rva = text_rva
    md_rel = 0x50
    md_rva = text_rva + md_rel
    res_rel = ((md_rel + len(bsjb) + 15) & ~15)
    res_rva = text_rva + res_rel
    res_blob = struct.pack("<I", len(resource_payload)) + resource_payload

    text_sec = bytearray(res_rel + len(res_blob))
    # IMAGE_COR20_HEADER (72 bytes) at offset 0 of .text
    struct.pack_into(
        "<IHHIIIIII",
        text_sec,
        0,
        72, 2, 5, md_rva, len(bsjb), 1, 0x06000001, res_rva, len(res_blob),
    )
    text_sec[md_rel:md_rel + len(bsjb)] = bsjb
    text_sec[res_rel:res_rel + len(res_blob)] = res_blob
    while len(text_sec) % 0x200:
        text_sec.append(0)

    pe = bytearray(text_raw_off)
    pe[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", pe, 0x3C, pe_off)
    pe[pe_off:pe_off + 4] = b"PE\x00\x00"
    # COFF header: Machine=0x14c, NumSections=1, SizeOfOptionalHeader=0xE0
    struct.pack_into("<HHIIIHH", pe, pe_off + 4, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt_off = pe_off + 24
    struct.pack_into("<H", pe, opt_off, 0x010B)  # PE32
    struct.pack_into("<I", pe, opt_off + 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", pe, opt_off + 92, 16)  # NumberOfRvaAndSizes
    # DataDirectory[14] = CLR header
    struct.pack_into("<II", pe, opt_off + 96 + 14 * 8, clr_rva, 72)
    # Section header (.text) at opt_off + 0xE0
    sec_off = opt_off + 0xE0
    pe[sec_off:sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", pe, sec_off + 8, len(text_sec), text_rva, len(text_sec), text_raw_off)
    struct.pack_into("<I", pe, sec_off + 36, 0x60000020)
    pe.extend(text_sec)
    return bytes(pe)


def _build_synthetic_dotnet_singlefile(
    entries: list[tuple[str, int, bytes, str]],
    *,
    bundle_id: str = "TestBundleV6",
) -> bytes:
    """Build a synthetic .NET 8 (BundleHeader v6.0) single-file PE.

    ``entries``: list of ``(relative_path, file_type, raw_bytes, mode)`` where
    ``mode`` is ``"raw"``, ``"deflate"``, or ``"zlib"``.
    """
    buf = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    buf.extend(b"\x00" * (0x80 - len(buf)))
    buf.extend(b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0, 0))
    buf.extend(b"\x00" * 64)

    # Placeholder slot: [8-byte header_offset][32-byte BUNDLE_SIGNATURE]
    hdr_ptr_pos = len(buf)
    buf.extend(b"\x00" * 8)
    buf.extend(BUNDLE_SIGNATURE)
    buf.extend(b"\x00" * 32)

    file_records: list[tuple[int, int, int, int, str]] = []
    for rel_path, ftype, raw, mode in entries:
        off = len(buf)
        if mode == "deflate":
            co = zlib.compressobj(level=6, wbits=-15)
            comp = co.compress(raw) + co.flush()
            buf.extend(comp)
            file_records.append((off, len(raw), len(comp), ftype, rel_path))
        elif mode == "zlib":
            comp = zlib.compress(raw)
            buf.extend(comp)
            file_records.append((off, len(raw), len(comp), ftype, rel_path))
        else:
            buf.extend(raw)
            file_records.append((off, len(raw), 0, ftype, rel_path))

    header_offset = len(buf)
    struct.pack_into("<q", buf, hdr_ptr_pos, header_offset)

    # BundleHeader v6.0
    buf.extend(struct.pack("<IIi", 6, 0, len(file_records)))
    buf.extend(_lp_utf8(bundle_id))
    # depsJson (offset, size), runtimeConfigJson (offset, size), flags
    buf.extend(struct.pack("<qqqqQ", 0, 0, 0, 0, 0))
    for off, sz, csz, ftype, rel_path in file_records:
        buf.extend(struct.pack("<qqqB", off, sz, csz, ftype))
        buf.extend(_lp_utf8(rel_path))
    return bytes(buf)


def _build_synthetic_pyz(
    modules: list[tuple[str, int, bytes]],
    *,
    toc_style: str = "list",
    magic: bytes = b"\xa7\x0d\x0d\x0a",
) -> bytes:
    """Build a synthetic PyInstaller PYZ archive (dict or list TOC)."""
    buf = bytearray()
    buf.extend(PYZ_MAGIC)
    buf.extend(magic)
    buf.extend(b"\x00\x00\x00\x00")  # toc_offset placeholder
    buf.extend(b"\x00\x00\x00\x00")

    toc_entries: list[tuple[str, tuple[int, int, int]]] = []
    for name, ispkg, marshaled_body in modules:
        pos = len(buf)
        comp = zlib.compress(marshaled_body)
        buf.extend(comp)
        toc_entries.append((name, (ispkg, pos, len(comp))))

    toc_off = len(buf)
    struct.pack_into("!i", buf, 8, toc_off)
    toc_obj = dict(toc_entries) if toc_style == "dict" else toc_entries
    buf.extend(marshal.dumps(toc_obj, 4))
    return bytes(buf)


def _build_synthetic_pyinstaller_pe(members: list[tuple[str, str, bytes]], pyver: int = 311) -> bytes:
    """Build a synthetic PE + PyInstaller CArchive."""
    body = io.BytesIO()
    toc_parts: list[bytes] = []
    for etype, name, raw in members:
        comp = zlib.compress(raw)
        epos = body.tell()
        body.write(comp)
        nb = name.encode("utf-8") + b"\x00"
        esize = 18 + len(nb)
        toc_parts.append(
            struct.pack(">iIIIBB", esize, epos, len(comp), len(raw), 1, ord(etype)) + nb
        )
    toc = b"".join(toc_parts)
    toc_pos = body.tell()
    body.write(toc)
    pkg_len = body.tell() + 88
    body.write(PYI_MAGIC)
    body.write(struct.pack("!IIII", pkg_len, toc_pos, len(toc), pyver))
    body.write(b"python311.dll".ljust(64, b"\x00"))
    pe_stub = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 60
    return pe_stub + body.getvalue()


def _build_synthetic_go_binary(
    *,
    magic: int = 0xFFFFFFF1,
    go_version: str = "go1.21.5",
    main_module: str = "ctf/challenge",
    funcs: list[tuple[int, str]] | None = None,
) -> bytes:
    """Build a synthetic PE containing a valid Go 1.16 or Go 1.20+ .gopclntab + .rdata."""
    if funcs is None:
        funcs = [
            (0x401000, "runtime.mallocgc"),
            (0x401200, "internal/poll.Read"),
            (0x401400, "crypto/sha256.Sum256"),
            (0x401600, "encoding/base64.StdEncoding"),
            (0x401800, "github.com/ext/pkg.Helper"),
            (0x402000, "main.main"),
            (0x402400, "main.checkFlag"),
            (0x402700, "main.xorDecode"),
        ]
    funcs = sorted(funcs, key=lambda x: x[0])
    text_start = funcs[0][0]

    # Build funcnametab
    name_tab = bytearray(b"\x00")
    name_offs: list[int] = []
    for _va, fname in funcs:
        name_offs.append(len(name_tab))
        name_tab.extend(fname.encode("utf-8") + b"\x00")

    filetab = b"/app/main.go\x00/usr/local/go/src/runtime/proc.go\x00"

    pcln = bytearray()
    if magic in (0xFFFFFFF0, 0xFFFFFFF1):
        # 8-byte header + 8 * 8 = 72 bytes
        hdr_size = 72
        fn_name_off = hdr_size
        filetab_off = fn_name_off + len(name_tab)
        pcln_off = (filetab_off + len(filetab) + 7) & ~7

        # Build functab + _func records inside pcln section
        ft_size = len(funcs) * 8 + 4  # sentinel uint32
        ft_bytes = bytearray()
        fi_bytes = bytearray()
        for (va, _fname), noff in zip(funcs, name_offs):
            eoff = va - text_start
            foff = ft_size + len(fi_bytes)
            ft_bytes.extend(struct.pack("<II", eoff, foff))
            fi_bytes.extend(struct.pack("<Ii", eoff, noff))
        ft_bytes.extend(struct.pack("<I", (funcs[-1][0] - text_start) + 0x100))

        pcln.extend(struct.pack("<IBBBB", magic, 0, 0, 1, 8))
        pcln.extend(struct.pack(
            "<QQQQQQQQ",
            len(funcs), 2, text_start, fn_name_off, 0, filetab_off, 0, pcln_off,
        ))
        pcln.extend(name_tab)
        pcln.extend(filetab)
        while len(pcln) < pcln_off:
            pcln.append(0)
        pcln.extend(ft_bytes)
        pcln.extend(fi_bytes)
    else:
        # Go 1.16-1.17 (0xfffffffa): 8-byte header + 7 * 8 = 64 bytes
        hdr_size = 64
        fn_name_off = hdr_size
        filetab_off = fn_name_off + len(name_tab)
        pcln_off = (filetab_off + len(filetab) + 7) & ~7

        ft_size = len(funcs) * 16 + 8
        ft_bytes = bytearray()
        fi_bytes = bytearray()
        for (va, _fname), noff in zip(funcs, name_offs):
            foff = ft_size + len(fi_bytes)
            ft_bytes.extend(struct.pack("<QQ", va, foff))
            fi_bytes.extend(struct.pack("<Qi", va, noff))
        ft_bytes.extend(struct.pack("<Q", funcs[-1][0] + 0x100))

        pcln.extend(struct.pack("<IBBBB", magic, 0, 0, 1, 8))
        pcln.extend(struct.pack(
            "<QQQQQQQ",
            len(funcs), 2, fn_name_off, 0, filetab_off, 0, pcln_off,
        ))
        pcln.extend(name_tab)
        pcln.extend(filetab)
        while len(pcln) < pcln_off:
            pcln.append(0)
        pcln.extend(ft_bytes)
        pcln.extend(fi_bytes)

    # Embed into a minimal PE64 with .rdata section carrying buildinfo + crypto constants + pclntab
    rdata = bytearray()
    rdata.extend(f"\xff Go buildinf:{go_version}\npath\t{main_module}\ndep\tgithub.com/ext/pkg\tv1.2.3\n".encode())
    rdata.extend(b"\x00" * 8)
    rdata.extend(bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"))  # AES S-box
    rdata.extend(b"\x00Enter secret flag:\x00")
    rdata.extend(b"deadbeef0123456789abcdef01234567\x00")
    while len(rdata) % 16:
        rdata.append(0)
    rdata.extend(pcln)
    while len(rdata) % 0x200:
        rdata.append(0)

    raw_off = 0x200
    pe = bytearray(raw_off)
    pe[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", pe, 0x3C, pe_off)
    pe[pe_off:pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, pe_off + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt_off = pe_off + 24
    struct.pack_into("<H", pe, opt_off, 0x020B)
    struct.pack_into("<Q", pe, opt_off + 24, 0x140000000)
    sec_off = opt_off + 0xF0
    pe[sec_off:sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", pe, sec_off + 8, len(rdata), 0x3000, len(rdata), raw_off)
    pe.extend(rdata)
    return bytes(pe)


def _build_synthetic_cab(
    files: list[tuple[str, bytes]],
    *,
    compression: str = "NONE",
) -> bytes:
    """Build a structurally valid Microsoft CAB archive (NONE, MSZIP, or LZX-stub)."""
    comp_map = {"NONE": 0x0000, "MSZIP": 0x0001, "LZX": 0x1503}
    comp_val = comp_map[compression]
    folder_data = b"".join(payload for _, payload in files)
    if compression == "MSZIP":
        co = zlib.compressobj(level=6, wbits=-15)
        cf_payload = b"CK" + co.compress(folder_data) + co.flush()
    else:
        cf_payload = folder_data

    # Layout: CFHEADER (36) + CFFOLDER (8) + CFFILEs + CFDATA (8 + len(cf_payload))
    cffiles = bytearray()
    uoff = 0
    for name, payload in files:
        cffiles.extend(struct.pack("<IIHHHH", len(payload), uoff, 0, 0, 0, 0x20))
        cffiles.extend(name.encode("ascii") + b"\x00")
        uoff += len(payload)

    coff_files = 36 + 8
    coff_data = coff_files + len(cffiles)
    cfdata = struct.pack("<IHH", 0, len(cf_payload), len(folder_data)) + cf_payload
    cb_cab = coff_data + len(cfdata)

    hdr = struct.pack(
        "<4sIIIII2B5H",
        b"MSCF", 0, cb_cab, 0, coff_files, 0, 3, 1, 1, len(files), 0, 0, 0,
    )
    folder = struct.pack("<IHH", coff_data, 1, comp_val)
    return hdr + folder + bytes(cffiles) + cfdata


# --------------------------------------------------------------------------- #
# 1. .NET Single-File & ECMA-335 Tests
# --------------------------------------------------------------------------- #

class TestDotnetSingleFileAndClr:
    def test_dotnet_singlefile_v6_unpack_and_ecma335(self, tmp_path):
        user_dll = _build_synthetic_clr_pe(
            assembly_name="ThreatInvaders",
            type_ns="SpaceInvaders",
            type_name="HighscoreService",
            methods=(".ctor", "CheckScore"),
            user_strings=("http://example.invalid", "FLAG{dotnet_ecma335_ok}"),
        )
        runtime_dll = b"MZ" + b"RUNTIME_STUB" * 10
        config_json = b'{"runtimeOptions":{"tfm":"net8.0"}}'
        bundle_bytes = _build_synthetic_dotnet_singlefile([
            ("ThreatInvaders.dll", 1, user_dll, "deflate"),
            ("System.Runtime.dll", 1, runtime_dll, "raw"),
            ("ThreatInvaders.runtimeconfig.json", 4, config_json, "zlib"),
            ("../../../escape/evil.dll", 1, b"EVIL_DATA", "raw"),
        ])
        exe = tmp_path / "ThreatInvaders.exe"
        exe.write_bytes(bundle_bytes)

        detected = detect_dotnet_singlefile(exe)
        assert detected is not None
        assert detected["is_dotnet_singlefile"] is True
        assert detected["major_version"] == 6
        assert detected["file_count"] == 4
        assert "ThreatInvaders.dll" in detected["user_assemblies"]
        assert "System.Runtime.dll" in detected["runtime_assemblies"]

        out_dir = tmp_path / "unpacked"
        res = unpack_dotnet_singlefile(exe, out_dir, extract_runtime=False, run_ilspy=False)
        assert res["is_dotnet_singlefile"] is True
        assert res["is_clr"] is True
        assert not (tmp_path / "escape").exists()  # path traversal blocked!
        assert (out_dir / "DOTNET_MANIFEST.json").is_file()
        assert (out_dir / "DOTNET_SUMMARY.md").is_file()

        # Verify System.Runtime.dll was skipped as runtime when extract_runtime=False
        rt_rec = next(e for e in res["extracted"] if e["relative_path"] == "System.Runtime.dll")
        assert rt_rec["status"] == "skipped-runtime"

        # Verify ECMA-335 inspection of ThreatInvaders.dll
        insp = next(i for i in res["user_inspections"] if i.get("assembly_name") == "ThreatInvaders")
        assert insp["target_framework"] == ".NETCoreApp,Version=v8.0"
        assert "FLAG{dotnet_ecma335_ok}" in insp["user_strings"]
        assert any(t["full_name"] == "SpaceInvaders.HighscoreService" for t in insp["typedefs"])
        assert any(m["name"] == "CheckScore" for m in insp["methods"])
        assert any(r["name"] == "System.Runtime" for r in insp["assembly_refs"])
        assert any(pi["dll"] == "kernel32.dll" and pi["import_name"] == "IsDebuggerPresent" for pi in insp["pinvokes"])
        assert any(r["name"] == "ChallengeApp.secret.bin" and r["size"] == 16 for r in insp["resources"])

    def test_dotnet_singlefile_bomb_rejected(self, tmp_path):
        # Compress 256 KiB of zeros, but lie in the bundle entry saying size=16 bytes
        raw = b"\x00" * (256 * 1024)
        co = zlib.compressobj(level=9, wbits=-15)
        comp = co.compress(raw) + co.flush()
        buf = bytearray(b"MZ" + b"\x00" * 64)
        hdr_ptr = len(buf)
        buf.extend(b"\x00" * 8 + BUNDLE_SIGNATURE)
        entry_off = len(buf)
        buf.extend(comp)
        hdr_off = len(buf)
        struct.pack_into("<q", buf, hdr_ptr, hdr_off)
        buf.extend(struct.pack("<IIi", 6, 0, 1))
        buf.extend(_lp_utf8("BombTest"))
        buf.extend(struct.pack("<qqqqQ", 0, 0, 0, 0, 0))
        buf.extend(struct.pack("<qqqB", entry_off, 16, len(comp), 1))
        buf.extend(_lp_utf8("Bomb.dll"))

        exe = tmp_path / "bomb.exe"
        exe.write_bytes(bytes(buf))
        res = unpack_dotnet_singlefile(exe, tmp_path / "out", run_ilspy=False)
        assert res["is_dotnet_singlefile"] is True
        assert any("failed:" in e["status"] for e in res["extracted"])
        assert any("decompression error" in u for u in res["unresolved"])

    def test_classic_clr_pe_inspection(self, tmp_path):
        classic_pe = _build_synthetic_clr_pe(
            assembly_name="Challenge1",
            type_ns="Rev1",
            type_name="Form1",
            methods=(".ctor", "btnDecode_Click"),
            user_strings=("DECODE!", "bob_ross"),
        )
        exe = tmp_path / "Challenge1.exe"
        exe.write_bytes(classic_pe)
        insp = inspect_clr_assembly(exe)
        assert insp["is_clr"] is True
        assert insp["assembly_name"] == "Challenge1"
        assert any(m["full_name"] == "Rev1.Form1.btnDecode_Click" for m in insp["methods"])
        assert "DECODE!" in insp["user_strings"]

        res = unpack_dotnet_singlefile(exe, tmp_path / "c1_out", run_ilspy=False)
        assert res["is_dotnet_singlefile"] is False
        assert res["is_clr"] is True
        assert "btnDecode_Click" in res["summary_markdown"]


# --------------------------------------------------------------------------- #
# 2. PyInstaller PYZ Unpacking & Clean-Room .pyc Lifter Tests
# --------------------------------------------------------------------------- #

class TestPyzAndPycLifter:
    @pytest.mark.parametrize("toc_style", ["dict", "list"])
    def test_extract_pyz_safe_without_marshal_loads(self, tmp_path, monkeypatch, toc_style):
        code_user = compile("def check(x):\n    return x ^ 42\n", "secret_mod.py", "exec")
        code_std = compile("VALUE = 1\n", "os.py", "exec")
        m_user = marshal.dumps(code_user, 4)
        m_std = marshal.dumps(code_std, 4)
        pyz_bytes = _build_synthetic_pyz(
            [
                ("secret_mod", 0, m_user),
                ("os", 0, m_std),
                ("../../../evil_mod", 0, m_std),
            ],
            toc_style=toc_style,
            magic=b"\xa7\x0d\x0d\x0a",
        )
        # Prove zero marshal.loads execution during PYZ extraction!
        monkeypatch.setattr(
            marshal, "loads", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("marshal.loads called!"))
        )
        out = tmp_path / f"pyz_{toc_style}"
        members = extract_pyz_archive(pyz_bytes, out)
        assert len(members) == 3
        by_name = {m["name"]: m for m in members}
        assert by_name["secret_mod"]["is_stdlib"] is False
        assert by_name["secret_mod"]["status"] == "ok"
        assert by_name["os"]["is_stdlib"] is True
        assert by_name["os"]["status"] == "ok"
        # Safe path confinement
        assert not (tmp_path / "evil_mod.pyc").exists()
        # Extracted .pyc has valid 16-byte header and lifts cleanly without marshal.loads
        pyc_data = Path(by_name["secret_mod"]["path"]).read_bytes()
        assert pyc_data[:4] == b"\xa7\x0d\x0d\x0a"
        lifted = disassemble_pyc_to_clean_python(pyc_data)
        assert lifted["ok"] is True
        assert "def check(x):" in lifted["pseudocode"]
        assert "42" in lifted["pseudocode"]

    def test_pyz_bomb_rejected(self, tmp_path, monkeypatch):
        from src.analysis import pyinstaller_extract as pe_mod

        monkeypatch.setattr(pe_mod, "_MAX_PYZ_MEMBER_BYTES", 2048)
        pyz_bytes = _build_synthetic_pyz([("bomb", 0, b"A" * 16384)])
        members = extract_pyz_archive(pyz_bytes, tmp_path / "bomb_out")
        assert len(members) == 1
        assert members[0]["status"].startswith("failed:")

    def test_pyc_disassemble_and_lift_311_without_marshal_loads(self, monkeypatch):
        src_code = (
            "import hashlib\n"
            "def verify(flag):\n"
            "    acc = 0\n"
            "    for ch in flag:\n"
            "        acc = acc + (ord(ch) ^ 42)\n"
            "    if acc == 1337:\n"
            "        return True\n"
            "    return False\n"
        )
        marshaled = marshal.dumps(compile(src_code, "challenge.py", "exec"), 4)
        pyc_bytes = b"\xa7\x0d\x0d\x0a" + b"\x00" * 12 + marshaled

        monkeypatch.setattr(
            marshal, "loads", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("marshal.loads called!"))
        )
        res = disassemble_pyc_to_clean_python(pyc_bytes)
        assert res["ok"] is True
        assert res["python_version"] == "3.11"
        assert "hashlib" in res["imports"]
        assert any(f["name"] == "verify" and f["args"] == ["flag"] for f in res["functions"])
        assert "def verify(flag):" in res["pseudocode"]
        assert "import hashlib" in res["pseudocode"]
        assert "1337" in res["pseudocode"]
        assert "42" in res["pseudocode"]

    def test_pyc_cross_version_37_and_38_marshal_and_disasm(self):
        """Construct genuine CPython 3.7 (5-int) and 3.8 (6-int) TYPE_CODE streams."""
        def _marshal_short_ascii(s: str) -> bytes:
            b = s.encode("ascii")
            return b"z" + bytes([len(b)]) + b

        def _marshal_bytes(b: bytes) -> bytes:
            return b"s" + struct.pack("<I", len(b)) + b

        # Bytecode (3.7/3.8): LOAD_FAST 0 (x), LOAD_CONST 1 (42), BINARY_XOR (65), RETURN_VALUE (83)
        bc = bytes([124, 0, 100, 1, 65, 0, 83, 0])
        consts = b")" + bytes([2]) + b"N" + b"i" + struct.pack("<i", 42)
        empty_tuple = b")\x00"
        varnames = b")\x01" + _marshal_short_ascii("x")

        # CPython 3.7: 5 ints (argcount=1, kwonly=0, nlocals=1, stacksize=2, flags=0x43)
        co37 = (
            b"c"
            + struct.pack("<iiiii", 1, 0, 1, 2, 0x43)
            + _marshal_bytes(bc)
            + consts + empty_tuple + varnames + empty_tuple + empty_tuple
            + _marshal_short_ascii("matrix.py") + _marshal_short_ascii("xor_key")
            + struct.pack("<i", 10) + _marshal_bytes(b"")
        )
        pyc37 = b"\x42\x0d\x0d\x0a" + b"\x00" * 12 + co37
        res37 = disassemble_pyc_to_clean_python(pyc37)
        assert res37["ok"] is True
        assert res37["python_version"] == "3.7"
        assert "def xor_key(x):" in res37["pseudocode"]
        assert "return (x ^ 42)" in res37["pseudocode"]

        # CPython 3.8: 6 ints (argcount=1, posonly=0, kwonly=0, nlocals=1, stacksize=2, flags=0x43)
        co38 = (
            b"c"
            + struct.pack("<iiiiii", 1, 0, 0, 1, 2, 0x43)
            + _marshal_bytes(bc)
            + consts + empty_tuple + varnames + empty_tuple + empty_tuple
            + _marshal_short_ascii("game.py") + _marshal_short_ascii("decode_frog")
            + struct.pack("<i", 20) + _marshal_bytes(b"")
        )
        pyc38 = b"\x55\x0d\x0d\x0a" + b"\x00" * 12 + co38
        res38 = disassemble_pyc_to_clean_python(pyc38)
        assert res38["ok"] is True
        assert res38["python_version"] == "3.8"
        assert "def decode_frog(x):" in res38["pseudocode"]
        assert "return (x ^ 42)" in res38["pseudocode"]

    def test_pyc_processor_real_opcodes(self):
        p311 = Pyc311Processor()
        ins_const = p311.decode(bytes([100, 3]), 0)
        assert ins_const is not None and ins_const.mnemonic == "LOAD_CONST"
        ins_call = p311.decode(bytes([171, 2]) + b"\x00" * 8, 4)
        assert ins_call is not None and ins_call.mnemonic == "CALL"
        assert any(e["kind"] == "call" for e in p311.emulate(ins_call))

        p38 = Pyc38Processor()
        ins_call38 = p38.decode(bytes([131, 1]), 0)
        assert ins_call38 is not None and ins_call38.mnemonic == "CALL_FUNCTION"
        assert any(e["kind"] == "call" for e in p38.emulate(ins_call38))


# --------------------------------------------------------------------------- #
# 3. Go Summary Tests
# --------------------------------------------------------------------------- #

class TestGoSummary:
    @pytest.mark.parametrize("magic,expected_label", [
        (0xFFFFFFF1, "go1.20+"),
        (0xFFFFFFFA, "go1.16-1.17"),
    ])
    def test_go_summary_splits_user_vs_runtime_and_mines_rodata(self, tmp_path, magic, expected_label):
        go_bin = tmp_path / f"sample_{magic:x}.exe"
        go_bin.write_bytes(_build_synthetic_go_binary(magic=magic))

        res = summarize_go_binary(go_bin)
        assert res["is_go_binary"] is True
        assert res["pclntab_version"] == expected_label
        assert res["go_version"] == "go1.21.5"
        assert res["main_module"] == "ctf/challenge"
        assert "github.com/ext/pkg@v1.2.3" in res["dependencies"]
        assert res["total_functions"] == 8
        assert res["user_function_count"] == 3
        assert res["runtime_stdlib_count"] == 4
        assert "crypto/sha256" in res["crypto_encoding_packages"]
        assert "encoding/base64" in res["crypto_encoding_packages"]

        # main.main must rank #1 in selective Ghidra targets
        assert res["recommended_ghidra_targets"][0]["name"] == "main.main"
        assert res["recommended_ghidra_targets"][0]["size"] == 0x400
        assert res["target_functions"][0] == "0x402000"

        # .rdata mining found AES S-box and high-signal strings with real VAs
        assert any(c["kind"] == "AES_SBOX" and c["va"].startswith("0x140003") for c in res["crypto_constants"])
        assert any("Enter secret flag:" in s["value"] for s in res["interesting_strings"])
        assert "# Go Binary Analysis Summary" in res["summary_markdown"]


# --------------------------------------------------------------------------- #
# 4. Archive Router Tests (CAB SFX, PyInstaller, .NET Single-File)
# --------------------------------------------------------------------------- #

class TestArchiveRouterTrack4:
    @pytest.mark.parametrize("comp", ["NONE", "MSZIP"])
    def test_cab_in_pe_pure_python_extraction(self, tmp_path, comp):
        inner_pe = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"INNER_CHALLENGE_PAYLOAD" * 8
        cab = _build_synthetic_cab([("Challenge1.exe", inner_pe)], compression=comp)
        sfx_pe = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 128 + cab
        p = tmp_path / f"C1_{comp}.exe"
        p.write_bytes(sfx_pe)

        cab_info = inspect_embedded_cab(sfx_pe)
        assert cab_info is not None
        assert cab_info["files"][0]["name"] == "Challenge1.exe"
        assert cab_info["files"][0]["compression"] == comp

        verdict = route(p)
        assert len(verdict.children) == 1
        assert verdict.children[0].name == "Challenge1.exe"
        assert verdict.children[0].profile.family == "pe"
        assert Path(verdict.children[0].extracted_path).read_bytes() == inner_pe

    def test_cab_lzx_honest_directory_listing_when_no_external_tool(self, tmp_path, monkeypatch):
        cab = _build_synthetic_cab([("Payload.exe", b"MZ" + b"\x00" * 64)], compression="LZX")
        sfx_pe = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 64 + cab
        p = tmp_path / "lzx_sfx.exe"
        p.write_bytes(sfx_pe)
        monkeypatch.setattr(shutil, "which", lambda *_a, **_kw: None)

        verdict = route(p)
        assert any("Payload.exe" in u and "LZX" in u for u in verdict.unresolved)

    def test_route_pyinstaller_and_dotnet_singlefile(self, tmp_path):
        # PyInstaller PE
        code = compile("x = 123\n", "main.py", "exec")
        pyi_pe = _build_synthetic_pyinstaller_pe([("s", "main", marshal.dumps(code, 4))], pyver=311)
        p_pyi = tmp_path / "bundle_pyi.exe"
        p_pyi.write_bytes(pyi_pe)
        v_pyi = route(p_pyi)
        assert any(c.name == "main.pyc" and c.profile.family == "pyc" for c in v_pyi.children)

        # .NET 8 single-file PE
        clr_dll = _build_synthetic_clr_pe(assembly_name="GameApp")
        dn_pe = _build_synthetic_dotnet_singlefile([("GameApp.dll", 1, clr_dll, "deflate")])
        p_dn = tmp_path / "bundle_dn.exe"
        p_dn.write_bytes(dn_pe)
        v_dn = route(p_dn)
        assert any(c.name == "GameApp.dll" for c in v_dn.children)


# --------------------------------------------------------------------------- #
# 5. CLI Integration & Section 3.1 Cross-Track Contract Tests
# --------------------------------------------------------------------------- #

class TestCliTrack4Contracts:
    def test_android_audit_section31_flags_and_forwarding(self, monkeypatch, tmp_path):
        from src.pipeline.android_audit import AuditReport

        captured: dict = {}

        def fake_run_android_audit(
            apk_path,
            *,
            export_source_dir=None,
            allow_ghidra_native_triage=False,
            strict_dex_roundtrip=False,
            **_other,
        ):
            captured["apk"] = apk_path
            captured["export_source_dir"] = export_source_dir
            captured["allow_ghidra_native_triage"] = allow_ghidra_native_triage
            captured["strict_dex_roundtrip"] = strict_dex_roundtrip
            return AuditReport(apk_path=str(apk_path), status="completed")

        monkeypatch.setattr("src.pipeline.android_audit.run_android_audit", fake_run_android_audit)
        export_dir = tmp_path / "java_out"
        rc = cli.main([
            "android-audit", "target.apk",
            "--export-source", str(export_dir),
            "--allow-native-triage",
            "--dex-semantic-roundtrip",
            "--json",
        ])
        assert rc == 0
        assert captured["export_source_dir"] == str(export_dir.resolve())
        assert captured["allow_ghidra_native_triage"] is True
        assert captured["strict_dex_roundtrip"] is True

        # Also accept --strict-dex-roundtrip alias
        ns = cli.build_parser().parse_args([
            "android-audit", "target.apk", "--strict-dex-roundtrip",
        ])
        assert ns.strict_dex_roundtrip is True

    def test_ghidra_scope_flags_forward_on_analyze_decompile_and_full_re(self, monkeypatch, capsys):
        captured: dict = {}

        class FakeGhidra:
            def analyze(
                self,
                binary,
                *,
                decompile=False,
                max_functions=0,
                force=False,
                timeout=None,
                processor=None,
                loader=None,
                loader_args=None,
                target_functions=None,
            ):
                captured.update({
                    "binary": binary,
                    "processor": processor,
                    "loader": loader,
                    "loader_args": loader_args,
                    "target_functions": target_functions,
                })
                return {"metadata": {"executable_format": "Raw"}, "functions": []}

            def decompile_function(self, binary, function, **_kw):
                return {"name": function, "entry": "0x0", "decompiled": "void f() {}"}

        monkeypatch.setattr("src.engines.make_engine", lambda _cfg: FakeGhidra())

        rc = cli.main([
            "analyze", "jumpy.bin",
            "--processor", "avr8:LE:16:default",
            "--loader", "BinaryLoader",
            "--base-addr", "0x0",
            "--functions", "0x100,main",
            "--json",
        ])
        assert rc == 0
        assert captured["processor"] == "avr8:LE:16:default"
        assert captured["loader"] == "BinaryLoader"
        assert captured["loader_args"] == ["-loader-baseAddr", "0x0"]
        assert captured["target_functions"] == ["0x100", "main"]

        # Verify parser accepts these flags on decompile, sota-analyze, sota-batch, and full-re
        for cmd in (
            ["decompile", "fw.bin", "reset", "--processor", "ARM:LE:32:Cortex", "--loader", "BinaryLoader", "--base-addr", "0x8000000"],
            ["sota-analyze", "fw.bin", "--processor", "avr8:LE:16:default", "--functions", "main,check"],
            ["sota-batch", "fw.bin", "--processor", "avr8:LE:16:default", "--functions", "0x401000"],
            ["full-re", "fw.bin", "--processor", "avr8:LE:16:default", "--loader", "BinaryLoader", "--base-addr", "0x0", "--functions", "main"],
        ):
            ns = cli.build_parser().parse_args(cmd)
            assert ns.processor in ("ARM:LE:32:Cortex", "avr8:LE:16:default")

    def test_sota_analyze_isa_flag_routes_to_custom_isa(self, tmp_path, capsys, monkeypatch):
        evm_bin = tmp_path / "contract.evm"
        # Simple EVM bytecode: PUSH1 0x01, PUSH1 0x02, ADD, STOP
        evm_bin.write_bytes(bytes([0x60, 0x01, 0x60, 0x02, 0x01, 0x00]))
        # Fail if make_engine (IDA/Ghidra) were ever called!
        monkeypatch.setattr(
            "src.engines.make_engine",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should not invoke native engine when --isa is set")),
        )
        rc = cli.main(["sota-analyze", str(evm_bin), "--isa", "evm", "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        payload = json.loads(out)
        assert payload["isa"] == "evm"
        assert payload["nodes"] >= 1

    def test_new_subcommands_dotnet_pyc_go_flutter(self, tmp_path, capsys, monkeypatch):
        # 1. dotnet-unpack
        clr_dll = _build_synthetic_clr_pe(assembly_name="CliTestApp")
        dn_exe = tmp_path / "app_dn.exe"
        dn_exe.write_bytes(_build_synthetic_dotnet_singlefile([("CliTestApp.dll", 1, clr_dll, "deflate")]))
        rc = cli.main(["dotnet-unpack", str(dn_exe), "--out", str(tmp_path / "dn_out"), "--no-ilspy", "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        dn_doc = json.loads(out)
        assert dn_doc["is_dotnet_singlefile"] is True
        assert dn_doc["user_assemblies"] == ["CliTestApp.dll"]

        # 2. pyc-decompile
        pyc_file = tmp_path / "sample.pyc"
        pyc_file.write_bytes(b"\xa7\x0d\x0d\x0a" + b"\x00" * 12 + marshal.dumps(compile("def hi():\n    return 'ok'\n", "s.py", "exec"), 4))
        rc = cli.main(["pyc-decompile", str(pyc_file), "--out", str(tmp_path / "pyc_out"), "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        pyc_doc = json.loads(out)
        assert pyc_doc["ok"] is True
        assert "def hi():" in pyc_doc["pseudocode"]
        assert (tmp_path / "pyc_out" / "sample.lifted.py").is_file()

        # 3. go-summary
        go_exe = tmp_path / "sample_go.exe"
        go_exe.write_bytes(_build_synthetic_go_binary())
        rc = cli.main(["go-summary", str(go_exe), "--out", str(tmp_path / "go_out"), "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        go_doc = json.loads(out)
        assert go_doc["is_go_binary"] is True
        assert "0x402000" in go_doc["target_functions"]
        assert (tmp_path / "go_out" / "ghidra_targets.txt").is_file()

        # 4. flutter-inspect with Section 3.1 stubbed module (both APK and .so)
        fake_mod = types.ModuleType("src.analysis.flutter_dart_aot")
        fake_mod.inspect_flutter_apk = lambda p: {"is_flutter": True, "kind": "apk", "snapshot_hash": "a" * 32, "target": str(p)}
        fake_mod.inspect_dart_aot_so = lambda p: {"is_dart_aot": True, "kind": "so", "snapshot_hash": "b" * 32, "target": str(p)}
        monkeypatch.setitem(sys.modules, "src.analysis.flutter_dart_aot", fake_mod)

        fake_apk = tmp_path / "fluffy.apk"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"xml")
        fake_apk.write_bytes(buf.getvalue())

        rc = cli.main(["flutter-inspect", str(fake_apk), "--out", str(tmp_path / "fl_out"), "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        fl_apk_doc = json.loads(out)
        assert fl_apk_doc["kind"] == "apk"
        assert (tmp_path / "fl_out" / "FLUTTER_INSPECT.json").is_file()

        fake_so = tmp_path / "libapp.so"
        fake_so.write_bytes(b"\x7fELF" + b"\x00" * 64)
        rc = cli.main(["flutter-inspect", str(fake_so), "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        assert json.loads(out)["kind"] == "so"

    def test_analyze_any_routes_runtimes_without_refusal(self, tmp_path, capsys):
        # PyInstaller PE -> runtime_lane="pyinstaller", rc=0 (NOT rc=3 refusal!)
        code = compile("flag = 'ok'\n", "main.py", "exec")
        pyi = tmp_path / "ml2.exe"
        pyi.write_bytes(_build_synthetic_pyinstaller_pe([("s", "main", marshal.dumps(code, 4))], pyver=311))
        rc = cli.main(["analyze-any", str(pyi), "--json"])
        out, _ = capsys.readouterr()
        doc = json.loads(out)
        assert rc == 0
        assert doc["runtime_lane"] == "pyinstaller"
        assert doc["refusal"] is None
        assert doc["runtime_analysis"]["main_pyc_ok"] is True

        # .NET 8 single-file -> runtime_lane="dotnet-singlefile", rc=0
        dn = tmp_path / "ti.exe"
        dn.write_bytes(_build_synthetic_dotnet_singlefile([("App.dll", 1, _build_synthetic_clr_pe(assembly_name="App"), "deflate")]))
        rc = cli.main(["analyze-any", str(dn), "--json"])
        out, _ = capsys.readouterr()
        doc = json.loads(out)
        assert rc == 0
        assert doc["runtime_lane"] == "dotnet-singlefile"
        assert doc["runtime_analysis"]["user_assemblies"] == ["App.dll"]

        # IExpress CAB SFX -> runtime_lane="iexpress-cab-sfx", rc=0
        cab = _build_synthetic_cab([("Challenge1.exe", b"MZ" + b"\x00" * 64)], compression="NONE")
        sfx = tmp_path / "c1.exe"
        sfx.write_bytes(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 64 + cab)
        rc = cli.main(["analyze-any", str(sfx), "--json"])
        out, _ = capsys.readouterr()
        doc = json.loads(out)
        assert rc == 0
        assert doc["runtime_lane"] == "iexpress-cab-sfx"
        assert doc["runtime_analysis"]["files"][0]["name"] == "Challenge1.exe"

        # Go binary -> runtime_lane="go", rc=0
        go_f = tmp_path / "genshin.exe"
        go_f.write_bytes(_build_synthetic_go_binary())
        rc = cli.main(["analyze-any", str(go_f), "--json"])
        out, _ = capsys.readouterr()
        doc = json.loads(out)
        assert rc == 0
        assert doc["runtime_lane"] == "go"
        assert "0x402000" in doc["runtime_analysis"]["target_functions"]

    def test_hardened_triage_json_survives_bytes_values(self, tmp_path, capsys, monkeypatch):
        sample = tmp_path / "rust.bin"
        sample.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

        class FakeProfile:
            def as_dict(self):
                return {
                    "binary_format": "elf",
                    "architecture": "aarch64",
                    "language": "rust",
                    "compiler_family": "rustc",
                    "is_stripped": True,
                    "version_hints": [b"1.86.0", b"\xff\xfe"],
                }

        monkeypatch.setattr("src.analysis.compiler_matcher.detect_build_profile", lambda _p: FakeProfile())
        rc = cli.main(["hardened-triage", str(sample), "--json"])
        out, _ = capsys.readouterr()
        assert rc == 0
        doc = json.loads(out)
        assert doc["build_profile"]["version_hints"] == ["1.86.0", "fffe"]
