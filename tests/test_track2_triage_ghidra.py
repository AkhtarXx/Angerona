"""Track 2 comprehensive unit & regression tests:
- packing_detect.py (non-exec .rsrc/BSS & .NET CLR clamp vs true encrypted/UPX positives)
- compiler_personality.py (zero Delphi/packer substring FPs, accurate ELF/PE/Mach-O stripped, speed)
- format_detector.py & formats/polyglot.py (no blob-blob-structured, APK/PE-bundle/CIL, verified embedded eBPF)
- packed_crypto_analyzer.py & hardened_deobf.py (FLOSS hex addrs, VM/MBA/disasm list triage, CFF post-loop)
- ghidra.py, REDump.java & subprocess_observability.py (stale .gpr recovery, OSGi isolation, firmware/selective args, tree kill)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from src.analysis.compiler_personality import CompilerPersonalityDetector
from src.analysis.format_detector import detect
from src.analysis.formats.polyglot import scan_polyglot
from src.analysis.hardened_deobf import almond_obfuscation_triage, unflatten_cff_c
from src.analysis.packed_crypto_analyzer import (
    rank_string_decoders_floss,
    scan_anti_analysis_patterns,
)
from src.analysis.packing_detect import detect_packing
from src.config import Config
from src.engines.ghidra import EngineError, GhidraEngine, RunResult, _sha256_file
from src.subprocess_observability import (
    ProgressTimeoutExpired,
    observed_progress_run,
    observed_run,
)


# --------------------------------------------------------------------------- #
# Synthetic binary builders (minimal spec-exact PE / ELF / Mach-O / APK)
# --------------------------------------------------------------------------- #

_DOTNET_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)


def _high_entropy_bytes(length: int, seed: int = 17) -> bytes:
    """Deterministic ~7.95-bit/byte pseudo-random buffer."""
    out = bytearray(length)
    x = seed & 0xFFFFFFFF
    for i in range(length):
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        out[i] = (x >> 24) & 0xFF
    return bytes(out)


def _build_pe(
    sections: list[tuple[str, bytes, int, int]],
    *,
    is_64: bool = True,
    with_clr: bool = False,
    with_imports: bool = True,
    with_rich: bool = True,
    ptr_symtab: int = 0,
    num_syms: int = 0,
    overlay: bytes = b"",
) -> bytes:
    """Build a spec-faithful PE32/PE32+ image.

    Each section tuple is ``(name, raw_bytes, characteristics, virtual_size)``.
    """
    pe_off = 0x80
    buf = bytearray(pe_off)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    if with_rich:
        buf[0x50:0x54] = b"DanS"
        buf[0x60:0x64] = b"Rich"

    opt_size = 0xF0 if is_64 else 0xE0
    machine = 0x8664 if is_64 else 0x014C
    buf.extend(b"PE\x00\x00")
    buf.extend(struct.pack("<HHIIIHH", machine, len(sections), 0, ptr_symtab, num_syms, opt_size, 0x0002))

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is_64 else 0x10B)
    num_dirs_off = 108 if is_64 else 92
    dir_base = 112 if is_64 else 96
    struct.pack_into("<I", opt, num_dirs_off, 16)
    if with_imports:
        struct.pack_into("<II", opt, dir_base + 1 * 8, 0x2000, 0x40)
    if with_clr:
        struct.pack_into("<II", opt, dir_base + 14 * 8, 0x2008, 0x48)
    buf.extend(opt)

    headers_end = len(buf) + 40 * len(sections)
    raw_cursor = ((headers_end + 0x1FF) // 0x200) * 0x200
    vaddr_cursor = 0x1000

    body_chunks: list[tuple[int, bytes]] = []
    for name, raw, chars, vsize in sections:
        hdr = bytearray(40)
        name_b = name.encode("ascii")[:8]
        hdr[0:len(name_b)] = name_b
        struct.pack_into("<IIII", hdr, 8, max(vsize, len(raw)), vaddr_cursor, len(raw), raw_cursor)
        struct.pack_into("<I", hdr, 36, chars)
        buf.extend(hdr)
        body_chunks.append((raw_cursor, raw))
        raw_cursor += ((max(len(raw), 1) + 0x1FF) // 0x200) * 0x200
        vaddr_cursor += ((max(vsize, len(raw), 0x1000) + 0xFFF) // 0x1000) * 0x1000

    for off, raw in body_chunks:
        if len(buf) < off:
            buf.extend(b"\x00" * (off - len(buf)))
        buf.extend(raw)

    if overlay:
        buf.extend(overlay)
    return bytes(buf)


def _build_elf64(
    sections: list[tuple[str, int, int, bytes]],
    *,
    e_type: int = 2,
    e_machine: int = 62,
    include_symtab: bool = False,
) -> bytes:
    """Build a spec-faithful ELF64 LE binary with real section headers.

    Each section tuple is ``(name, sh_type, sh_flags, content_bytes)``.
    """
    sec_list = list(sections)
    if include_symtab:
        sec_list.append((".symtab", 2, 0, b"\x00" * 48))

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")
    name_offsets: list[int] = [0]
    for name, _, _, _ in sec_list:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    # Assemble body after 64-byte ELF header
    buf = bytearray(64)
    sec_records: list[tuple[int, int, int, int, int]] = [(0, 0, 0, 0, 0)]  # SHT_NULL
    for idx, (_name, sh_type, sh_flags, content) in enumerate(sec_list):
        off = len(buf)
        buf.extend(content)
        sec_records.append((name_offsets[idx + 1], sh_type, sh_flags, off, len(content)))

    shstr_off = len(buf)
    buf.extend(shstrtab)
    shstrndx = len(sec_records)
    sec_records.append((shstrtab_name_off, 3, 0, shstr_off, len(shstrtab)))

    shoff = len(buf)
    for n_off, sh_type, sh_flags, raw_off, raw_sz in sec_records:
        buf.extend(struct.pack("<IIQQQQIIQQ", n_off, sh_type, sh_flags, 0, raw_off, raw_sz, 0, 0, 1, 0))

    # Fill ELF64 header
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, e_type, e_machine, 1, 0x401000, 0, shoff, 0, 64, 0, 0, 64, len(sec_records), shstrndx)
    return bytes(buf)


def _build_macho64(*, stripped: bool = True) -> bytes:
    """Build a minimal Mach-O 64-bit ARM64 binary with __TEXT and LC_SYMTAB/LC_DYSYMTAB."""
    seg_cmd = bytearray(72 + 80)
    struct.pack_into("<II", seg_cmd, 0, 0x19, len(seg_cmd))  # LC_SEGMENT_64
    seg_cmd[8:14] = b"__TEXT"
    struct.pack_into("<II", seg_cmd, 60, 0x5, 1)  # initprot=RX, nsects=1
    seg_cmd[72:78] = b"__text"
    seg_cmd[88:94] = b"__TEXT"
    struct.pack_into("<Q", seg_cmd, 72 + 40, 2048)
    struct.pack_into("<I", seg_cmd, 72 + 48, 0x200)

    sym_cmd = struct.pack("<IIIIII", 0x02, 24, 0x1000, 0 if stripped else 40, 0x1100, 128)
    dysym_cmd = bytearray(80)
    struct.pack_into("<II", dysym_cmd, 0, 0x0B, 80)
    struct.pack_into("<I", dysym_cmd, 12, 0 if stripped else 25)  # nlocalsym

    cmds = bytes(seg_cmd) + sym_cmd + bytes(dysym_cmd)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(cmds), 0, 0)
    pad = b"\x90" * max(0, 0x200 - len(hdr) - len(cmds))
    code = b"\x1f\x20\x03\xd5" * 512  # ARM64 NOPs
    return hdr + cmds + pad + code


def _build_cab_bytes(file_count: int = 1) -> bytes:
    """Build a valid minimal Microsoft CAB v1.3 header."""
    hdr = bytearray(64)
    hdr[0:8] = b"MSCF\x00\x00\x00\x00"
    struct.pack_into("<IIII", hdr, 8, 64, 0, 44, 0)
    struct.pack_into("<BBHH", hdr, 24, 3, 1, 1, file_count)  # ver 1.3, 1 folder, N files
    return bytes(hdr)


# --------------------------------------------------------------------------- #
# 1. packing_detect.py tests
# --------------------------------------------------------------------------- #

def test_packing_detect_clamps_non_exec_rsrc_and_data_bss_expansion():
    # Simulates FLARE-On C1.exe: normal low-entropy .text + high-entropy .rsrc + huge .data BSS
    pe = _build_pe([
        (".text", b"\x55\x48\x89\xe5\x90\xc3" * 400, 0x60000020, 0x1000),
        (".data", b"global_cfg\x00" * 100, 0xC0000040, 0x40000),  # 40x BSS expansion
        (".rsrc", _high_entropy_bytes(8192, seed=42), 0x40000040, 0x2000),
    ])
    rep = detect_packing(pe)
    assert rep.strength <= 0.45
    assert rep.is_packed is False
    assert rep.family == ""


def test_packing_detect_clamps_classic_dotnet_clr_with_high_entropy_text():
    # Simulates FLARE-On Challenge1.exe: classic .NET PE32 with embedded resources in .text
    pe = _build_pe(
        [
            (".text", b"BSJB\x01\x00\x01\x00" + b"mscoree.dll\x00" + _high_entropy_bytes(8192, seed=99), 0x60000020, 0x3000),
            (".rsrc", _high_entropy_bytes(4096, seed=7), 0x40000040, 0x1000),
        ],
        is_64=False,
        with_clr=True,
    )
    rep = detect_packing(pe)
    assert rep.family == "dotnet-managed"
    assert rep.strength <= 0.15
    assert rep.is_packed is False


def test_packing_detect_keeps_true_positives_on_encrypted_text_and_upx():
    # 1. Encrypted .text (an_onion-style 7.9+ entropy executable .text)
    elf_enc = _build_elf64([
        (".text", 1, 0x6, _high_entropy_bytes(8192, seed=123)),
        (".rodata", 1, 0x2, b"hello world\x00" * 100),
    ])
    rep_enc = detect_packing(elf_enc)
    assert rep_enc.strength >= 0.85
    assert rep_enc.is_packed is True

    # 2. Non-standard executable encrypted section (x86perm-style)
    elf_x86perm = _build_elf64([
        (".text", 1, 0x6, b"\x90\xc3" * 1000),
        (".enc_code", 1, 0x6, _high_entropy_bytes(4096, seed=55)),
    ])
    rep_x86 = detect_packing(elf_x86perm)
    assert rep_x86.strength >= 0.70
    assert rep_x86.is_packed is True

    # 3. Authentic UPX-packed PE
    pe_upx = _build_pe([
        ("UPX0", b"\x00" * 512, 0xE0000080, 0x8000),
        ("UPX1", _high_entropy_bytes(4096, seed=31), 0xE0000040, 0x2000),
    ])
    rep_upx = detect_packing(pe_upx)
    assert rep_upx.family == "upx"
    assert rep_upx.strength >= 0.80
    assert rep_upx.is_packed is True

    # 4. Authentic UPX-packed sectionless ELF with UPX! header magic
    elf_upx = b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"UPX!" + _high_entropy_bytes(4096, seed=8)
    rep_elf_upx = detect_packing(elf_upx)
    assert rep_elf_upx.family == "upx"
    assert rep_elf_upx.is_packed is True


# --------------------------------------------------------------------------- #
# 2. compiler_personality.py tests
# --------------------------------------------------------------------------- #

def test_compiler_personality_no_false_delphi_or_packer_substrings():
    pe = _build_pe([
        (".text", b"\x55\x48\x89\xe5\xc3" * 300, 0x60000020, 0x1000),
        (".rdata", b"Visual C++ runtime\x00", 0x40000040, 0x1000),
        (".pdata", b"\x00" * 64, 0x40000040, 0x1000),
    ], with_rich=True)
    # Poison strings with exact tokens that previously caused Delphi + 4 packer hallucinations!
    noisy_strings = [
        "KERNEL32.dll", "ntdll.dll", "vcruntime140.dll", "ucrtbase.dll",
        "RtlUnwind", "RtlVirtualUnwind", "RtlCaptureContext",
        "code path", "data buffer", "bss region",
        "upx_not_a_packer", "aspack_substring", "petite_font", "telock_str", "vmp_flag",
        "std-out", "high entropy warning text",
    ]
    res = CompilerPersonalityDetector(sample_bytes=pe, strings=noisy_strings).detect()
    assert res["compiler"]["name"] == "msvc"
    assert res["packer"]["name"] is None
    assert res["protector"]["name"] is None
    assert res["obfuscation"]["section_anomalies"] == []
    assert res["obfuscation"]["stripped"] is True


def test_compiler_personality_accurate_stripped_across_elf_pe_macho():
    elf_stripped = _build_elf64(
        [(".text", 1, 0x6, b"\x90" * 1024), (".rodata", 1, 0x2, b"rustc/1.94.0\x00core::panicking\x00code\x00data\x00bss\x00")],
        include_symtab=False,
    )
    r_strip = CompilerPersonalityDetector(sample_bytes=elf_stripped).detect()
    assert r_strip["compiler"]["name"] == "rust"
    assert r_strip["obfuscation"]["stripped"] is True
    assert r_strip["packer"]["name"] is None

    elf_unstripped = _build_elf64(
        [(".text", 1, 0x6, b"\x90" * 1024), (".comment", 1, 0, b"GCC: (Ubuntu 12.2.0)\x00")],
        include_symtab=True,
    )
    r_unstrip = CompilerPersonalityDetector(sample_bytes=elf_unstripped).detect()
    assert r_unstrip["compiler"]["name"] == "gcc"
    assert r_unstrip["obfuscation"]["stripped"] is False

    pe_unstripped = _build_pe(
        [(".text", b"\x90" * 1024, 0x60000020, 0x1000), (".debug_info", b"\x00" * 256, 0x42000040, 0x1000)],
        ptr_symtab=0,
        num_syms=0,
    )
    assert CompilerPersonalityDetector(sample_bytes=pe_unstripped).detect()["obfuscation"]["stripped"] is False

    macho_stripped = _build_macho64(stripped=True)
    r_macho = CompilerPersonalityDetector(sample_bytes=macho_stripped, strings=["code", "data", "bss"]).detect()
    assert r_macho["compiler"]["name"] == "clang"
    assert r_macho["obfuscation"]["stripped"] is True

    macho_unstripped = _build_macho64(stripped=False)
    assert CompilerPersonalityDetector(sample_bytes=macho_unstripped).detect()["obfuscation"]["stripped"] is False


def test_compiler_personality_fast_on_large_dotnet_bundle():
    # Simulate a large .NET 8 single-file binary with 80,000 strings (must run << 2s, not 79s!)
    big_pe = _build_pe(
        [(".text", b"\x90" * 1024, 0x60000020, 0x1000)],
        overlay=_DOTNET_BUNDLE_SIG + b"\x00" * (4 * 1024 * 1024),
    )
    many_strings = [f"System.String.Item_{i}_upx_petite_aspack_vmp_telock_std-x" for i in range(80_000)]
    t0 = time.monotonic()
    res = CompilerPersonalityDetector(sample_bytes=big_pe, strings=many_strings).detect()
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert res["compiler"]["name"] == "dotnet"
    assert res["language_runtime"] == "dotnet"
    assert res["packer"]["name"] is None
    assert res["protector"]["name"] is None


# --------------------------------------------------------------------------- #
# 3. format_detector.py & formats/polyglot.py tests
# --------------------------------------------------------------------------- #

def test_format_detector_no_blob_blob_structured_and_ihex_validation():
    # Mid-entropy raw blob (~5.5 bits/byte) with no magic must be "blob-structured", never "blob-blob-structured"!
    structured_blob = bytes((i % 48) for i in range(4096))
    prof = detect(structured_blob)
    assert prof.family == "blob-structured"
    assert "blob-blob" not in prof.family

    # Raw blob starting with ':' (0x3a) that is NOT valid Intel HEX must not match ihex!
    fake_ihex = b":" + bytes((i % 48) for i in range(2048))
    assert detect(fake_ihex).family != "ihex"

    # Real Intel HEX record matches ihex cleanly
    real_ihex = b":100000000C9434000C9446000C9446000C9446006A\r\n:00000001FF\r\n"
    assert detect(real_ihex).family == "ihex"


def test_format_detector_apk_vs_zip_and_pe_containers_and_cil():
    # 1. Android APK (ZIP containing AndroidManifest.xml + classes.dex)
    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 128)
    apk_prof = detect(apk_buf.getvalue())
    assert apk_prof.family == "apk"
    assert apk_prof.variant == "android-apk"
    assert apk_prof.recommended_engine == "android-audit"
    assert apk_prof.container is True

    # 2. .NET 8 single-file PE
    sf_pe = _build_pe([(".text", b"\x90" * 512, 0x60000020, 0x1000)], overlay=b"\x00" * 64 + _DOTNET_BUNDLE_SIG + b"\x00" * 64)
    sf_prof = detect(sf_pe)
    assert sf_prof.family == "pe"
    assert sf_prof.variant == "dotnet-singlefile-pe"
    assert sf_prof.container is True

    # 3. PyInstaller PE
    pyi_pe = _build_pe([(".text", b"\x90" * 512, 0x60000020, 0x1000)], overlay=b"PYZ\x00data" + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\x00" * 64)
    pyi_prof = detect(pyi_pe)
    assert pyi_prof.family == "pe"
    assert pyi_prof.variant == "pyinstaller-pe"
    assert pyi_prof.container is True
    assert pyi_prof.recommended_engine == "pyinstaller-extract"

    # 4. IExpress CAB SFX PE
    cab_pe = _build_pe([(".text", b"\x90" * 512, 0x60000020, 0x1000), (".rsrc", b"WEXTRACT\x00" + _build_cab_bytes(2), 0x40000040, 0x1000)])
    cab_prof = detect(cab_pe)
    assert cab_prof.family == "pe"
    assert cab_prof.variant == "iexpress-cab-pe"
    assert cab_prof.container is True
    assert any(a.get("format") == "cab" for a in cab_prof.embedded_artifacts)

    # 5. Classic .NET CLR PE
    clr_pe = _build_pe([(".text", b"BSJB\x01\x00\x01\x00" + b"\x00" * 128, 0x60000020, 0x1000)], is_64=False, with_clr=True)
    clr_prof = detect(clr_pe)
    assert clr_prof.family == "cil"
    assert clr_prof.variant == "dotnet-pe"
    assert clr_prof.recommended_engine == "processor:cil"
    assert clr_prof.recommended_processor == "cil"


def test_polyglot_eliminates_false_spam_and_surfaces_verified_ebpf_elf():
    # Native PE with random ':', 'S0', 'MZ', '\x1f\x8b', 'cafebabe' noise -> ZERO false polyglots!
    noise = b"hello :1234 S01234 MZ\x90\x00 \x1f\x8b\x08\x00 \xca\xfe\xba\xbe\xff\xff\xff\xff " * 400
    clean_pe = _build_pe([(".text", b"\x90" * 1024, 0x60000020, 0x1000), (".rdata", noise, 0x40000040, len(noise))])
    clean_prof = detect(clean_pe)
    assert clean_prof.family == "pe"
    assert clean_prof.polyglot == ()
    assert clean_prof.embedded_artifacts == ()

    # Genuine embedded 64-bit relocatable eBPF ELF at offset 0xcf00 (simulating untitled-encore.exe!)
    ebpf_elf = _build_elf64([(".text", 1, 0x6, b"\xb7\x00\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00")], e_type=1, e_machine=247)
    base_pe = _build_pe([(".text", b"\x90" * 512, 0x60000020, 0x1000)])
    assert len(base_pe) < 0xCF00
    padded = base_pe + b"\x00" * (0xCF00 - len(base_pe)) + ebpf_elf + b"\x00" * 256
    prof = detect(padded)
    assert prof.family == "pe"
    assert "elf" in prof.polyglot
    assert "cil" not in prof.polyglot
    ebpf_arts = [a for a in prof.embedded_artifacts if a.get("format") == "elf"]
    assert len(ebpf_arts) == 1
    assert ebpf_arts[0]["offset"] == 0xCF00
    assert ebpf_arts[0]["offset_hex"] == "0xcf00"
    assert ebpf_arts[0]["arch"] == "eBPF"


# --------------------------------------------------------------------------- #
# 4. packed_crypto_analyzer.py & hardened_deobf.py tests
# --------------------------------------------------------------------------- #

def test_floss_rank_parses_hex_string_and_ghidra_bare_hex_addresses():
    decoder_c = """
    void dec(uint8_t *buf, int n) {
        for (int i = 0; i < n; i++) {
            buf[i] = ((buf[i] ^ 0x5a) << 1) | (buf[i] >> 7);
        }
    }
    """
    ranked = rank_string_decoders_floss([
        {"name": "FUN_pe", "entry": "0x140001000", "caller_count": 5, "decompiled": decoder_c},
        {"name": "FUN_elf", "entry": "00101a56", "caller_count": 4, "decompiled": decoder_c},
        {"name": "FUN_int", "address": 0x401200, "caller_count": 3, "decompiled": decoder_c},
    ])
    by_name = {c.name: c for c in ranked}
    assert by_name["FUN_pe"].address == 0x140001000
    assert by_name["FUN_pe"].as_dict()["address"] == "0x140001000"
    assert by_name["FUN_elf"].address == 0x101A56
    assert by_name["FUN_int"].address == 0x401200


def test_almond_detects_switch_vm_jumptable_vm_mba_and_redump_disasm_lists():
    # 1. Switch-loop VM dispatcher (multiarch StackVM style)
    stack_vm_c = """
    void FUN_00101a56(long param_1) {
        while (true) {
            byte op = *(byte *)(*(long *)(param_1 + 0x10) + *(uint *)(param_1 + 0x30));
            *(uint *)(param_1 + 0x30) = *(uint *)(param_1 + 0x30) + 1;
            switch (op) {
                case 0: push(1); break;
                case 1: push(2); break;
                case 2: pop(); break;
                case 3: add(); break;
                case 4: sub(); break;
                case 5: xor_op(); break;
                case 6: cmp_op(); break;
                case 7: jmp_op(); break;
                case 8: return;
            }
        }
    }
    """
    r_vm = almond_obfuscation_triage(decompiled=stack_vm_c)
    assert r_vm.vm_dispatcher_suspected is True
    assert "virtualization_obfuscation" in r_vm.techniques_suspected

    # 2. Tigress-style Ghidra indirect jump-table VM dispatcher
    tigress_c = """
    void FUN_004006d1(long param_1) {
        /* WARNING: Could not recover jumptable at 0x00400712. Treating indirect jump as call */
        (*(code *)(&PTR_LAB_00402000)[*(byte *)(param_1 + 4)])();
        return;
    }
    """
    r_tig = almond_obfuscation_triage(decompiled=tigress_c)
    assert r_tig.vm_dispatcher_suspected is True
    assert "virtualization_obfuscation" in r_tig.techniques_suspected
    assert r_tig.indirect_jump_count >= 1

    # 3. an_onion-style MBA density (~0.71 bitwise/line + arithmetic mix)
    mba_c = """
    uint32_t mix(uint32_t a, uint32_t b, uint32_t c) {
        uint32_t t1 = (a ^ b) + (b & c);
        uint32_t t2 = (t1 | a) - (a ^ c);
        uint32_t t3 = t2 + 1;
        uint32_t t4 = (t3 & b) ^ (t1 + c);
        uint32_t t5 = t4 * 3;
        return t5 ^ t2;
    }
    """
    r_mba = almond_obfuscation_triage(decompiled=mba_c)
    assert 0.55 <= r_mba.mba_density < 1.2
    assert "mba_obfuscation" in r_mba.techniques_suspected

    # 4. REDump instruction list AND stringified list (as passed by reconstructor.py:1732)
    redump_disasm = [
        {"address": "00400700", "mnemonic": "MOV", "operands": "RAX, qword ptr [RDI]", "text": "MOV RAX, qword ptr [RDI]", "size": 3},
        {"address": "00400703", "mnemonic": "JMP", "operands": "qword ptr [RAX*0x8 + 0x402000]", "text": "JMP qword ptr [RAX*0x8 + 0x402000]", "size": 7},
        {"address": "0040070a", "mnemonic": "JMP", "operands": "RDX", "text": "JMP RDX", "size": 2},
    ]
    r_list = almond_obfuscation_triage(disasm=redump_disasm)
    r_str = almond_obfuscation_triage(disasm=str(redump_disasm))
    assert r_list.indirect_jump_count == 2
    assert r_str.indirect_jump_count == 2
    assert r_str.almond_error_perplexity > 1.0


def test_unflatten_cff_c_preserves_post_loop_statements():
    flattened = """
    int compute(int x) {
        int acc = 0;
        int state = 1;
        while (state != 0) {
            switch (state) {
                case 1:
                    acc = x + 10;
                    state = 2;
                    break;
                case 2:
                    acc = acc * 2;
                    state = 0;
                    break;
            }
        }
        acc += 42;
        return acc;
    }
    """
    res = unflatten_cff_c(flattened)
    assert res.unflattened is True
    assert "switch (" not in res.clean_c
    assert "acc += 42;" in res.clean_c
    assert "return acc;" in res.clean_c
    assert res.clean_c.count("{") == res.clean_c.count("}")


# --------------------------------------------------------------------------- #
# 5. ghidra.py, REDump.java & subprocess_observability.py tests
# --------------------------------------------------------------------------- #

def _make_fake_ghidra_config(tmp_path: Path) -> Config:
    ghidra_dir = tmp_path / "ghidra_fake"
    (ghidra_dir / "support").mkdir(parents=True)
    headless = ghidra_dir / "support" / "analyzeHeadless"
    headless.write_text("#!/bin/sh\n", encoding="utf-8")
    java_dir = tmp_path / "jdk"
    (java_dir / "bin").mkdir(parents=True)
    (java_dir / "bin" / "java").write_text("", encoding="utf-8")
    (java_dir / "bin" / "java.exe").write_text("", encoding="utf-8")
    state = tmp_path / "state"
    projects = state / "projects"
    cache = state / "cache"
    scripts = tmp_path / "scripts"
    for d in (projects, cache, scripts):
        d.mkdir(parents=True)
    (scripts / "REDump.java").write_text("// stub\n", encoding="utf-8")
    return Config(
        engine="ghidra",
        ghidra_install=ghidra_dir,
        java_home=str(java_dir),
        ida_install=None,
        ida_mcp_python=None,
        bindiff=None,
        binexport_ghidra=None,
        scripts_dir=scripts,
        state_dir=state,
        projects_dir=projects,
        cache_dir=cache,
        analysis_timeout=900,
        sandbox=False,
    )


def test_ghidra_stale_gpr_auto_recovery_and_firmware_and_selective_args(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = _make_fake_ghidra_config(tmp_path)
    eng = GhidraEngine(cfg)
    monkeypatch.setattr(cfg, "ghidra_ready", lambda: (True, "ok"))

    sample = tmp_path / "fw_jumpy.bin"
    sample.write_bytes(b"\x0c\x94\x34\x00" * 64)
    sample_sha = _sha256_file(sample)

    recorded_calls: list[list[str]] = []

    def fake_headless(args: list[str], timeout, ro_binds=None) -> RunResult:
        recorded_calls.append(list(args))
        proj_dir = Path(args[0])
        proj_name = args[1]
        # Simulate Ghidra creating project + writing REDump JSON
        (proj_dir / f"{proj_name}.gpr").write_text("<PROJECT/>", encoding="utf-8")
        (proj_dir / f"{proj_name}.rep" / "idata" / "00").mkdir(parents=True, exist_ok=True)
        (proj_dir / f"{proj_name}.rep" / "idata" / "00" / "00000000.prp").write_text("ok", encoding="utf-8")
        ps_idx = args.index("-postScript")
        out_json = Path(args[ps_idx + 2])
        mode = args[ps_idx + 3]
        out_json.write_text(
            json.dumps({
                "schema": "angerona/1",
                "mode": "full" if mode == "full" else "meta",
                "metadata": {"sha256": sample_sha},
                "functions": [],
            }),
            encoding="utf-8",
        )
        return RunResult(True, "ok", "", 0, 0.2)

    monkeypatch.setattr(eng, "_run_headless", fake_headless)

    # 1. Explicit firmware processor + loader + loader_args + timeout scaling
    res_fw = eng.analyze(
        sample,
        decompile=True,
        max_functions=20,
        timeout=120,
        processor="avr8:LE:16:atmega256",
        loader="BinaryLoader",
        loader_args=["-loader-baseAddr", "0x0"],
    )
    assert res_fw["_cached"] is False
    cmd1 = recorded_calls[-1]
    assert "-import" in cmd1
    assert "-processor" in cmd1 and cmd1[cmd1.index("-processor") + 1] == "avr8:LE:16:atmega256"
    assert "-loader" in cmd1 and cmd1[cmd1.index("-loader") + 1] == "BinaryLoader"
    assert "-loader-baseAddr" in cmd1 and cmd1[cmd1.index("-loader-baseAddr") + 1] == "0x0"
    # Timeout scaling: analysisTimeoutPerFile must be < process timeout (120s -> ~72s)
    at_val = int(cmd1[cmd1.index("-analysisTimeoutPerFile") + 1])
    assert 15 <= at_val < 120

    # 2. Stale/empty .gpr poisoning test: wipe .rep and leave empty .gpr + .lock!
    proj_name = cmd1[1]
    (cfg.projects_dir / f"{proj_name}.gpr").write_text("", encoding="utf-8")
    (cfg.projects_dir / f"{proj_name}.lock").write_text("stale", encoding="utf-8")
    import shutil
    shutil.rmtree(cfg.projects_dir / f"{proj_name}.rep")

    res_recovered = eng.analyze(
        sample,
        decompile=True,
        max_functions=20,
        force=True,
        processor="avr8:LE:16:atmega256",
        loader="BinaryLoader",
        loader_args=["-loader-baseAddr", "0x0"],
    )
    assert res_recovered["_cached"] is False
    cmd2 = recorded_calls[-1]
    # Must have auto-cleaned stale .gpr/.lock and chosen -import instead of crashing on -process!
    assert "-import" in cmd2
    assert "-process" not in cmd2
    assert not (cfg.projects_dir / f"{proj_name}.lock").exists()
    assert (cfg.projects_dir / f"{proj_name}.rep" / ".imported_ok").is_file()

    # 3. Subsequent run with valid .imported_ok + selective target_functions reuses -process!
    eng.analyze(
        sample,
        decompile=True,
        max_functions=37,
        processor="avr8:LE:16:atmega256",
        loader="BinaryLoader",
        base_addr=0x0,
        target_functions=["main.check", "0x00111a4c"],
    )
    cmd3 = recorded_calls[-1]
    assert "-process" in cmd3
    assert "-loader" not in cmd3  # -loader is import-only in analyzeHeadless
    ps_idx = cmd3.index("-postScript")
    assert cmd3[ps_idx + 3 : ps_idx + 6] == ["full", "37", "main.check,0x00111a4c"]


def test_ghidra_osgi_per_run_isolation_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = _make_fake_ghidra_config(tmp_path)
    eng = GhidraEngine(cfg)
    seen_xdg: list[str] = []

    def fake_observed_run(cmd, **kwargs):
        env = kwargs.get("env") or {}
        xdg = env.get("XDG_CONFIG_HOME", "")
        seen_xdg.append(xdg)
        assert Path(xdg).is_dir()
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr("src.engines.ghidra.observed_run", fake_observed_run)

    r1 = eng._run_headless(["proj", "p1"], timeout=10)
    r2 = eng._run_headless(["proj", "p2"], timeout=10)
    assert r1.ok and r2.ok
    assert len(seen_xdg) == 2
    assert seen_xdg[0] != seen_xdg[1]
    # Per-run OSGi dirs must be cleaned up automatically after exit!
    assert not Path(seen_xdg[0]).exists()
    assert not Path(seen_xdg[1]).exists()


def test_subprocess_timeout_terminates_grandchild_process_tree(tmp_path: Path):
    pid_file = tmp_path / "grandchild.pid"
    # Spawn a child python that spawns a long-sleeping grandchild python and waits
    parent_script = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        observed_run(
            [sys.executable, "-c", parent_script],
            capture_output=True,
            text=True,
            timeout=0.8,
        )
    assert pid_file.is_file()
    gc_pid = int(pid_file.read_text().strip())
    # Give OS a tiny moment to finalize exit status, then verify grandchild is dead!
    time.sleep(0.25)
    if os.name == "posix":
        with pytest.raises(ProcessLookupError):
            os.kill(gc_pid, 0)
    else:
        probe = subprocess.run(
            ["tasklist", "/FI", f"PID eq {gc_pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert str(gc_pid) not in probe.stdout


def test_observed_progress_run_directory_progress_and_idle_timeout(tmp_path: Path):
    out_dir = tmp_path / "java_out"
    out_dir.mkdir()
    script = (
        "import pathlib, time\n"
        f"d = pathlib.Path({str(out_dir)!r})\n"
        "for i in range(4):\n"
        "    (d / f'C{i}.java').write_text('class C {}')\n"
        "    time.sleep(0.06)\n"
        "time.sleep(10)\n"
    )
    with pytest.raises(ProgressTimeoutExpired) as raised:
        observed_progress_run(
            [sys.executable, "-c", script],
            progress_path=out_dir,
            idle_timeout=0.25,
            wall_timeout=3.0,
            poll_interval=0.03,
            cpu_is_progress=False,
            ignore_cpu_after_idle_output=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
    assert raised.value.reason == "idle-timeout"
    assert len(list(out_dir.glob("*.java"))) == 4


def test_redump_java_contains_jni_typing_bounded_disasm_and_target_scoping():
    redump = Path(__file__).resolve().parent.parent / "src" / "scripts" / "REDump.java"
    src = redump.read_text(encoding="utf-8")
    assert "applyJniSignaturesIfApplicable" in src
    assert "JNINativeInterface" in src
    assert "GetByteArrayElements" in src
    assert "GetArrayLength" in src
    assert "RegisterNatives" in src
    assert "JNIInvokeInterface" in src
    assert "disassemblyArrBounded" in src
    assert "functionPriorityTier" in src
    assert "resolveOrCreateTargetFunction" in src
    assert "internalCount <= 500" in src
