"""Track 3 unit & integration tests: Android clean-code, JADX, ELF64 JNI, Flutter Dart AOT."""
from __future__ import annotations

import hashlib
import inspect
import json
import struct
import sys
import time
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.analysis.android_binary_inventory import scan_apk_binary_members
from src.analysis.apksigner_bridge import CertInfo, verify_apk_signature
from src.analysis.dex_semantic import (
    disassemble_dex,
    inventory_existing_smali_tree,
    inventory_smali_tree,
    reconcile_dex_with_smali_dir,
)
from src.analysis.flutter_dart_aot import (
    DART_SNAPSHOT_MAGIC,
    inspect_dart_aot_so,
    inspect_flutter_apk,
    inspect_flutter_dart_aot,
)
from src.analysis.jadx_bridge import (
    JadxResult,
    analyze_apk,
    rank_decompiled_java_sources,
)
from src.analysis.jni_registration_resolver import resolve_jni_registration
from src.analysis.native_secrets_hunter import scan_so_bytes
from src.pipeline.android_audit import run_android_audit


# ---------------------------------------------------------------------------
# Helpers: synthetic ELF64 / PNG / WebP / JPEG / OGG / DEX / Dart AOT builders
# ---------------------------------------------------------------------------


def _align(x: int, a: int = 16) -> int:
    return (x + a - 1) & ~(a - 1)


def _valid_minimal_dex() -> bytes:
    """Minimal valid 1-class 1-code-method DEX accepted by inventory_dex_bytes."""
    blob = bytearray(182)
    blob[:8] = b"dex\n035\x00"
    struct.pack_into("<I", blob, 32, len(blob))
    struct.pack_into("<I", blob, 36, 0x70)
    struct.pack_into("<I", blob, 40, 0x12345678)
    struct.pack_into("<II", blob, 64, 1, 112)   # type_ids
    struct.pack_into("<II", blob, 88, 1, 116)   # method_ids
    struct.pack_into("<II", blob, 96, 1, 124)   # class_defs
    struct.pack_into("<I", blob, 112, 0)
    struct.pack_into("<HHI", blob, 116, 0, 0, 0)
    struct.pack_into("<8I", blob, 124, 0, 0, 0, 0, 0, 0, 156, 0)
    blob[156:164] = bytes([0, 0, 1, 0, 0, 1, 0xA4, 0x01])
    struct.pack_into("<HHHHIIH", blob, 164, 1, 0, 0, 0, 0, 1, 0x000E)
    blob[12:32] = hashlib.sha1(blob[32:]).digest()
    struct.pack_into("<I", blob, 8, zlib.adler32(blob[12:]) & 0xFFFFFFFF)
    return bytes(blob)


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + kind
        + payload
        + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
    )


def _valid_png_with_ancillary() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + b"".join([
        _png_chunk(b"IHDR", ihdr),
        _png_chunk(b"sRGB", b"\x00"),
        _png_chunk(b"gAMA", struct.pack(">I", 45455)),
        _png_chunk(b"pHYs", struct.pack(">IIB", 2835, 2835, 1)),
        _png_chunk(b"sBIT", b"\x08\x08\x08"),
        _png_chunk(b"tRNS", b"\x00\x00\x00\x00\x00\x00"),
        _png_chunk(b"tEXt", b"Software\x00Android Studio"),
        _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")),
        _png_chunk(b"IEND", b""),
    ])


def _valid_webp() -> bytes:
    vp8l_payload = b"\x2f\x00\x00\x00\x00\x00\x00\x00"
    body = b"WEBP" + b"VP8L" + struct.pack("<I", len(vp8l_payload)) + vp8l_payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _valid_jpeg() -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sos = b"\xff\xda" + struct.pack(">H", 4) + b"\x00\x00"
    return b"\xff\xd8" + app0 + sos + b"\x11\x22\x33\x44" + b"\xff\xd9"


def _valid_ogg() -> bytes:
    # Minimal 1-page OggS container: 27-byte header + 1 segment of 4 bytes + 4-byte body
    header = bytearray(27)
    header[0:4] = b"OggS"
    header[26] = 1  # 1 segment
    return bytes(header) + bytes([4]) + b"test"


def _build_elf64_with_rela(
    *,
    machine: int = 183,  # EM_AARCH64
    rel_type: int = 1027,  # R_AARCH64_RELATIVE
    text: bytes = b"\xc0\x03\x5f\xd6" * 8,
    rodata: bytes = b"",
    data_rel_ro: bytes = b"",
    rela_entries: list[tuple[int, int, int]] = (),  # (r_offset, r_type, r_addend)
    dynsym: list[tuple[str, int, int, bool]] = (),
    symtab: list[tuple[str, int, int, bool]] = (),
    exec_vaddr: int = 0x1000,
    rodata_vaddr: int = 0x3000,
    datarel_vaddr: int = 0x5000,
) -> bytes:
    """Build a minimal valid ELF64 PIE shared library with .rela.dyn and .data.rel.ro."""
    dynstr_buf = b"\x00"
    dyn_name_off: dict[str, int] = {}
    for name, _, _, _ in dynsym:
        if name not in dyn_name_off:
            dyn_name_off[name] = len(dynstr_buf)
            dynstr_buf += name.encode("ascii") + b"\x00"

    strtab_buf = b"\x00"
    sym_name_off: dict[str, int] = {}
    for name, _, _, _ in symtab:
        if name not in sym_name_off:
            sym_name_off[name] = len(strtab_buf)
            strtab_buf += name.encode("ascii") + b"\x00"

    rela_buf = bytearray()
    for r_off, r_tp, r_add in rela_entries:
        rela_buf.extend(struct.pack("<QQq", r_off, r_tp, r_add))

    phoff = 64
    phnum = 3
    text_off = 0x200
    rodata_off = _align(text_off + max(len(text), 16), 0x100)
    datarel_off = _align(rodata_off + max(len(rodata), 16), 0x100)
    rela_off = _align(datarel_off + max(len(data_rel_ro), 16), 16)
    dynstr_off = _align(rela_off + max(len(rela_buf), 24), 16)
    dynsym_off = _align(dynstr_off + len(dynstr_buf), 16)
    ndynsym = len(dynsym) + 1
    strtab_off = _align(dynsym_off + ndynsym * 24, 16)
    symtab_off = _align(strtab_off + len(strtab_buf), 16)
    nsymtab = len(symtab) + 1
    shstr_off = _align(symtab_off + nsymtab * 24, 16)

    sec_names = [
        ".text", ".rodata", ".data.rel.ro", ".rela.dyn",
        ".dynstr", ".dynsym", ".strtab", ".symtab", ".shstrtab",
    ]
    shstr = b"\x00"
    sh_name_off: dict[str, int] = {}
    for n in sec_names:
        sh_name_off[n] = len(shstr)
        shstr += n.encode("ascii") + b"\x00"

    shdr_off = _align(shstr_off + len(shstr), 8)
    nsec = len(sec_names) + 1
    file_end = shdr_off + nsec * 64

    blob = bytearray(file_end)
    # ELF64 header
    blob[0:4] = b"\x7fELF"
    blob[4] = 2  # 64-bit
    blob[5] = 1  # LE
    blob[6] = 1
    struct.pack_into("<HHI", blob, 16, 3, machine, 1)  # ET_DYN
    struct.pack_into("<QQQ", blob, 24, exec_vaddr, phoff, shdr_off)
    struct.pack_into("<HHHHHH", blob, 52, 64, 56, phnum, 64, nsec, nsec - 1)

    # 3 PT_LOAD segments: .text (R-X), .rodata (R--), .data.rel.ro (RW-)
    ph1 = struct.pack("<IIQQQQQQ", 1, 5, text_off, exec_vaddr, exec_vaddr, len(text), len(text), 0x1000)
    ph2 = struct.pack("<IIQQQQQQ", 1, 4, rodata_off, rodata_vaddr, rodata_vaddr, len(rodata), len(rodata), 0x1000)
    ph3 = struct.pack(
        "<IIQQQQQQ", 1, 6, datarel_off, datarel_vaddr, datarel_vaddr,
        max(len(data_rel_ro), 16), max(len(data_rel_ro), 16), 0x1000,
    )
    blob[phoff : phoff + 56] = ph1
    blob[phoff + 56 : phoff + 112] = ph2
    blob[phoff + 112 : phoff + 168] = ph3

    blob[text_off : text_off + len(text)] = text
    blob[rodata_off : rodata_off + len(rodata)] = rodata
    blob[datarel_off : datarel_off + len(data_rel_ro)] = data_rel_ro
    blob[rela_off : rela_off + len(rela_buf)] = rela_buf
    blob[dynstr_off : dynstr_off + len(dynstr_buf)] = dynstr_buf
    blob[strtab_off : strtab_off + len(strtab_buf)] = strtab_buf
    blob[shstr_off : shstr_off + len(shstr)] = shstr

    # .dynsym
    off = dynsym_off + 24
    for name, val, sz, imported in dynsym:
        struct.pack_into("<I", blob, off, dyn_name_off[name])
        blob[off + 4] = 0x12 if not imported else 0x10
        struct.pack_into("<H", blob, off + 6, 0 if imported else 1)
        struct.pack_into("<QQ", blob, off + 8, val, sz)
        off += 24

    # .symtab
    off = symtab_off + 24
    for name, val, sz, imported in symtab:
        struct.pack_into("<I", blob, off, sym_name_off[name])
        blob[off + 4] = 0x12 if not imported else 0x10
        struct.pack_into("<H", blob, off + 6, 0 if imported else 1)
        struct.pack_into("<QQ", blob, off + 8, val, sz)
        off += 24

    def _sh(name: str, stype: int, flags: int, addr: int, soff: int, size: int, link: int, entsz: int) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            sh_name_off[name], stype, flags, addr, soff, size, link, 0, 8, entsz,
        )

    secs = [
        bytes(64),
        _sh(".text", 1, 0x6, exec_vaddr, text_off, len(text), 0, 0),
        _sh(".rodata", 1, 0x2, rodata_vaddr, rodata_off, len(rodata), 0, 0),
        _sh(".data.rel.ro", 1, 0x3, datarel_vaddr, datarel_off, len(data_rel_ro), 0, 0),
        _sh(".rela.dyn", 4, 0x2, 0, rela_off, len(rela_buf), 6, 24),
        _sh(".dynstr", 3, 0x2, 0, dynstr_off, len(dynstr_buf), 0, 0),
        _sh(".dynsym", 11, 0x2, 0, dynsym_off, ndynsym * 24, 5, 24),
        _sh(".strtab", 3, 0x0, 0, strtab_off, len(strtab_buf), 0, 0),
        _sh(".symtab", 2, 0x0, 0, symtab_off, nsymtab * 24, 7, 24),
        _sh(".shstrtab", 3, 0x0, 0, shstr_off, len(shstr), 0, 0),
    ]
    cur = shdr_off
    for s in secs:
        blob[cur : cur + 64] = s
        cur += 64
    return bytes(blob)


def _build_synthetic_dart_aot_so(version_hash: str = "830f4f59e7969c70b595182826435c19") -> bytes:
    """Build a realistic synthetic Dart AOT libapp.so with snapshot headers & URIs."""
    vm_snap = (
        DART_SNAPSHOT_MAGIC
        + struct.pack("<QQ", 256, 3)  # kFullAOT
        + version_hash.encode("ascii")
        + b"product no-code_comments dedup_instructions arm64\x00"
        + b"\x00" * 64
    )
    iso_payload = (
        b"package:myctf/main.dart\x00"
        b"package:myctf/crypto.dart\x00"
        b"package:myctf/token_gen.dart\x00"
        b"package:flutter/src/widgets/framework.dart\x00"
        b"package:collection/src/equality.dart\x00"
        b"CustomEncrypt\x00"
        b"Base62Encoder\x00"
        b"generateToken\x00"
        b"gctf25_\x00"
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\x00"
        b"https://api.myctf.example/v1/verify\x00"
    )
    iso_snap = (
        DART_SNAPSHOT_MAGIC
        + struct.pack("<QQ", len(iso_payload) + 128, 3)
        + version_hash.encode("ascii")
        + b"product no-code_comments dedup_instructions arm64\x00"
        + iso_payload
    )
    build_id = b"deadbeef0123456789abcdef01234567"
    rodata = build_id + b"\x00" * 16
    vm_off_in_ro = len(rodata)
    rodata += vm_snap + b"\x00" * 16
    iso_off_in_ro = len(rodata)
    rodata += iso_snap

    ro_vaddr = 0x3000
    return _build_elf64_with_rela(
        machine=183,
        text=b"\xc0\x03\x5f\xd6" * 32,
        rodata=rodata,
        rodata_vaddr=ro_vaddr,
        dynsym=[
            ("_kDartSnapshotBuildId", ro_vaddr, len(build_id), False),
            ("_kDartVmSnapshotData", ro_vaddr + vm_off_in_ro, len(vm_snap), False),
            ("_kDartIsolateSnapshotData", ro_vaddr + iso_off_in_ro, len(iso_snap), False),
            ("_kDartVmSnapshotInstructions", 0x1000, 64, False),
            ("_kDartIsolateSnapshotInstructions", 0x1040, 64, False),
        ],
    )


# ---------------------------------------------------------------------------
# T3.1: apksigner_bridge.py
# ---------------------------------------------------------------------------


def test_apksigner_extracts_sha256_case_insensitively(tmp_path, monkeypatch):
    apk = tmp_path / "signed.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='org.thoughtcrime.securesms'/>")
        zf.writestr("classes.dex", _valid_minimal_dex())

    signal_fp = "29f34e5f27f211b424bc5bf9d67162c0eafa45da35af35c16416fc446276ba26"
    pubkey_fp = "f5a82a79355ff00fff95d43f9f7997f4949d9483c5a45d6073fb3858e0e494ab"
    stdout = (
        "Verifies\n"
        "Verified using v1 scheme (JAR signing): true\n"
        "Verified using v2 scheme (APK Signature Scheme v2): true\n"
        "Verified using v3 scheme (APK Signature Scheme v3): true\n"
        "Signer #1 certificate DN: CN=Signal, O=Signal Foundation\n"
        f"Signer #1 certificate SHA-256 digest: {signal_fp.upper()}\n"
        f"Signer #1 public key SHA-256 digest: {pubkey_fp}\n"
        f"Source Stamp certificate SHA-256 digest: {'bb' * 32}\n"
    )
    monkeypatch.setattr(
        "src.analysis.apksigner_bridge.find_apk_verifier",
        lambda: ("apksigner", ["verify", "--print-certs", "--verbose"]),
    )
    monkeypatch.setattr(
        "src.analysis.apksigner_bridge.observed_run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )

    res = verify_apk_signature(apk, expected_package="org.thoughtcrime.securesms")
    assert res.status == "verified"
    assert len(res.certs) == 1
    assert res.certs[0].sha256 == signal_fp
    assert res.certs[0].subject == "CN=Signal, O=Signal Foundation"


def test_apksigner_handles_colon_separated_and_v3_rotation_digests(tmp_path, monkeypatch):
    apk = tmp_path / "v3.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='com.example.v3'/>")
        zf.writestr("classes.dex", _valid_minimal_dex())

    raw_fp = "a252696d782f028aad1f78cc5127efefd4340fe3585b5985b49f0e8e455046c5"
    coloned = ":".join(raw_fp[i : i + 2].upper() for i in range(0, 64, 2))
    stdout = (
        "Signer (minSdkVersion=28, maxSdkVersion=2147483647) certificate DN: CN=Test\n"
        f"Signer (minSdkVersion=28, maxSdkVersion=2147483647) certificate SHA-256 digest: {coloned}\n"
    )
    monkeypatch.setattr(
        "src.analysis.apksigner_bridge.find_apk_verifier",
        lambda: ("apksigner", ["verify", "--print-certs", "--verbose"]),
    )
    monkeypatch.setattr(
        "src.analysis.apksigner_bridge.observed_run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )

    res = verify_apk_signature(apk, expected_package="com.example.v3")
    assert res.status == "unknown_app"
    assert [c.sha256 for c in res.certs] == [raw_fp]


# ---------------------------------------------------------------------------
# T3.2: jadx_bridge.py
# ---------------------------------------------------------------------------


def test_jadx_heartbeat_hang_exits_at_idle_timeout_and_preserves_partial_java(
    tmp_path, monkeypatch
):
    """Simulated JADX spinning at 88% heartbeat after writing 5 .java files must
    terminate promptly at idle_timeout and preserve all 5 .java files + index."""
    apk = tmp_path / "ufo_sim.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest package="com.krauq.universalfileopener"><application/></manifest>',
        )
        zf.writestr("classes.dex", _valid_minimal_dex())

    # Cross-platform fake JADX script that writes 5 .java files and then hangs
    # printing repeated 88% progress lines to stdout.
    fake_script = tmp_path / "fake_jadx.py"
    fake_script.write_text(
        "import sys, time\n"
        "from pathlib import Path\n"
        "out = Path(sys.argv[sys.argv.index('--output-dir') + 1]) / 'sources'\n"
        "files = [\n"
        "    'com/krauq/universalfileopener/MainActivity.java',\n"
        "    'com/krauq/universalfileopener/Prefs.java',\n"
        "    'b7/w.java',\n"
        "    'r7/m0.java',\n"
        "    'androidx/core/CoreHelper.java',\n"
        "]\n"
        "for rel in files:\n"
        "    p = out / rel\n"
        "    p.parent.mkdir(parents=True, exist_ok=True)\n"
        "    p.write_text('package x; public class C {}\\n', encoding='utf-8')\n"
        "while True:\n"
        "    print('INFO  - progress: 5032 of 5702 (88%)', flush=True)\n"
        "    time.sleep(0.1)\n",
        encoding="utf-8",
    )

    # Run fake_script directly via sys.executable (no cmd.exe shell intermediate
    # on Windows) while still exercising the REAL observed_progress_run watchdog.
    from src.subprocess_observability import observed_progress_run as real_progress_run

    def _run_python_fake(cmd, **kwargs):
        return real_progress_run([sys.executable, str(fake_script), *cmd[1:]], **kwargs)

    monkeypatch.setattr("src.analysis.jadx_bridge.find_jadx_cli", lambda *_: fake_script)
    monkeypatch.setattr("src.analysis.jadx_bridge.observed_progress_run", _run_python_fake)
    monkeypatch.delenv("ANGERONA_ANDROID_JADX_IDLE_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("ANGERONA_JADX_IDLE_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("ANGERONA_ANDROID_JADX_WALL_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("ANGERONA_JADX_WALL_TIMEOUT_SECONDS", raising=False)

    published = tmp_path / "exported_java"
    t0 = time.monotonic()
    res = analyze_apk(
        apk,
        timeout=2,
        keep_output=published,
        package_name="com.krauq.universalfileopener",
    )
    elapsed = time.monotonic() - t0

    assert elapsed < 12.0, f"JADX heartbeat hang was not bounded (elapsed={elapsed:.2f}s)"
    assert res.status == "partial"
    assert res.classes_count == 5
    assert res.user_classes_count == 4
    assert res.output_dir == str(published.resolve())
    assert (published / "sources" / "com" / "krauq" / "universalfileopener" / "MainActivity.java").is_file()
    assert (published / "sources" / "b7" / "w.java").is_file()
    index_file = published / "USER_CLASSES_INDEX.json"
    assert index_file.is_file()
    index = json.loads(index_file.read_text(encoding="utf-8"))
    assert index["primary_package_count"] == 2
    assert index["r8_or_other_candidate_count"] == 2
    assert index["library_framework_count"] == 1
    assert index["user_app_files"][:2] == [
        "com/krauq/universalfileopener/MainActivity.java",
        "com/krauq/universalfileopener/Prefs.java",
    ]


def test_jadx_partial_rc1_preserves_sources_without_wiping_or_retrying(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.example.oxi"/>')
        zf.writestr("classes.dex", _valid_minimal_dex())

    cli = tmp_path / "jadx"
    cli.write_text("#!/bin/sh\n")
    calls = []

    def fake_run(cmd, **kwargs):
        out_dir = Path(cmd[cmd.index("--output-dir") + 1])
        calls.append({
            **kwargs,
            "cmd_out_dir": out_dir,
            "progress_was_dir": Path(kwargs["progress_path"]).is_dir(),
        })
        target = out_dir / "sources" / "com" / "example" / "oxi" / "Native.java"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("package com.example.oxi;\nclass Native {}\n", encoding="utf-8")
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr("src.analysis.jadx_bridge.find_jadx_cli", lambda *_: cli)
    monkeypatch.setattr("src.analysis.jadx_bridge.observed_progress_run", fake_run)
    monkeypatch.setenv("ANGERONA_JADX_ATTEMPTS", "3")

    published = tmp_path / "kept_java"
    res = analyze_apk(apk, timeout=120, keep_output=published, package_name="com.example.oxi")

    assert len(calls) == 1, "must NOT wipe and retry when .java files were already produced"
    assert calls[0]["cpu_is_progress"] is False
    assert calls[0]["idle_timeout"] <= 90
    assert calls[0]["wall_timeout"] <= 420
    assert calls[0]["progress_was_dir"] is True
    assert Path(calls[0]["progress_path"]) == calls[0]["cmd_out_dir"]
    assert Path(calls[0]["env"]["JADX_CACHE_DIR"]).resolve() != calls[0]["cmd_out_dir"].resolve()
    assert res.status == "partial"
    assert res.classes_count == 1
    assert (published / "sources" / "com" / "example" / "oxi" / "Native.java").is_file()


def test_rank_decompiled_java_sources_keeps_com_google_ctf_as_user_code(tmp_path):
    sources = tmp_path / "sources"
    for rel in (
        "com/google/ctf/game/Checker.java",
        "com/google/ctf/game/R.java",
        "com/google/android/material/Button.java",
        "androidx/compose/ui/Node.java",
        "kotlin/jvm/Intrinsics.java",
        "b7/w.java",
    ):
        p = sources / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("class X {}\n", encoding="utf-8")

    ranked = rank_decompiled_java_sources(tmp_path, package_name="com.google.ctf.game")
    assert ranked["primary_package_files"] == [
        "com/google/ctf/game/Checker.java",
        "com/google/ctf/game/R.java",
    ]
    assert ranked["r8_or_other_candidates"] == ["b7/w.java"]
    assert ranked["library_framework_count"] == 3
    assert ranked["top_user_files"][0] == "com/google/ctf/game/Checker.java"


# ---------------------------------------------------------------------------
# T3.3: jni_registration_resolver.py (ELF64 .rela.dyn + speed + Rust hints)
# ---------------------------------------------------------------------------


def test_elf64_rela_dyn_resolves_arm64_zero_inline_jni_table():
    """Verify 64-bit PIE .data.rel.ro zero-filled tables resolve via R_AARCH64_RELATIVE."""
    rodata_vaddr = 0x3000
    datarel_vaddr = 0x5000
    exec_vaddr = 0x1000

    strings = (
        ("createIter", "(Landroid/graphics/Path;IF)J", exec_vaddr + 0),
        ("hasNext", "(J)Z", exec_vaddr + 4),
        ("hasNext", "!(J)Z", exec_vaddr + 4),  # @CriticalNative duplicate should dedup
        ("nextItem", "(J[FI)I", exec_vaddr + 8),
    )
    ro = bytearray()
    rela_entries: list[tuple[int, int, int]] = []
    for idx, (name, sig, fn_addr) in enumerate(strings):
        name_va = rodata_vaddr + len(ro)
        ro.extend(name.encode("ascii") + b"\x00")
        sig_va = rodata_vaddr + len(ro)
        ro.extend(sig.encode("ascii") + b"\x00")
        slot = datarel_vaddr + idx * 24
        rela_entries.append((slot, 1027, name_va))
        rela_entries.append((slot + 8, 1027, sig_va))
        rela_entries.append((slot + 16, 1027, fn_addr))

    so = _build_elf64_with_rela(
        machine=183,
        rel_type=1027,
        text=b"\xc0\x03\x5f\xd6" * 8,
        rodata=bytes(ro),
        data_rel_ro=bytes(len(strings) * 24),  # ALL ZEROS inline, just like real Android ELF64!
        rela_entries=rela_entries,
        dynsym=[("JNI_OnLoad", exec_vaddr, 16, False)],
    )
    res = resolve_jni_registration(so)
    assert res.status == "resolved"
    assert res.jni_onload_present is True
    assert [(d.java_name, d.signature, d.fn_addr) for d in res.dynamically_registered] == [
        ("createIter", "(Landroid/graphics/Path;IF)J", exec_vaddr + 0),
        ("hasNext", "(J)Z", exec_vaddr + 4),
        ("nextItem", "(J[FI)I", exec_vaddr + 8),
    ]


def test_elf64_x86_64_rela_and_static_java_export_deduplication():
    rodata_vaddr = 0x3000
    datarel_vaddr = 0x5000
    exec_vaddr = 0x1000
    ro = b"unlock\x00([B)Z\x00"
    rela = [
        (datarel_vaddr, 8, rodata_vaddr),          # R_X86_64_RELATIVE
        (datarel_vaddr + 8, 8, rodata_vaddr + 7),
        (datarel_vaddr + 16, 8, exec_vaddr + 4),
    ]
    so = _build_elf64_with_rela(
        machine=62,
        rel_type=8,
        text=b"\x90" * 32,
        rodata=ro,
        data_rel_ro=bytes(24),
        rela_entries=rela,
        dynsym=[("Java_com_app_Native_check", exec_vaddr, 8, False)],
        symtab=[("Java_com_app_Native_check", exec_vaddr, 8, False)],
    )
    res = resolve_jni_registration(so)
    assert res.status == "resolved"
    assert res.statically_named == ["Java_com_app_Native_check"]
    assert len(res.dynamically_registered) == 1
    assert res.dynamically_registered[0].java_name == "unlock"


def test_rust_stack_constructed_jni_hints_detected():
    ro = (
        b"com/example/oxidized_intentions/Native"
        b" verify package name.getFlag(Landroid/content/Context;Ljava/lang/String;I)Ljava/lang/String;"
        b"register_native_methods"
    )
    so = _build_elf64_with_rela(
        machine=183,
        text=b"\xc0\x03\x5f\xd6" * 8,
        rodata=ro,
        data_rel_ro=bytes(64),
        dynsym=[("JNI_OnLoad", 0x1000, 16, False)],
    )
    res = resolve_jni_registration(so)
    assert res.jni_onload_present is True
    assert res.status == "partial"
    assert len(res.stack_registration_hints) == 1
    hint = res.stack_registration_hints[0]
    assert hint["java_name"] == "getFlag"
    assert hint["signature"] == "(Landroid/content/Context;Ljava/lang/String;I)Ljava/lang/String;"
    assert "com/example/oxidized_intentions/Native" in hint["class_hint"]


def test_large_10mb_so_resolves_in_under_300ms():
    """Regression guard against the pure-Python off+=2 332-second stall."""
    big_rodata = (b"\x11\x22\x33\x44\x55\x66\x77\x88" * (1024 * 1024))  # 8 MiB
    big_data = bytes(2 * 1024 * 1024)  # 2 MiB -> >10 MiB total ELF
    so = _build_elf64_with_rela(
        machine=183,
        text=b"\xc0\x03\x5f\xd6" * 16,
        rodata=big_rodata,
        data_rel_ro=big_data,
        dynsym=[("JNI_OnLoad", 0x1000, 16, False)],
    )
    assert len(so) >= 10 * 1024 * 1024
    t0 = time.perf_counter()
    res = resolve_jni_registration(so)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.3, f"10 MiB .so took {elapsed:.3f}s (budget < 0.3s)"
    assert res.status == "none"


# ---------------------------------------------------------------------------
# T3.4: native_secrets_hunter.py
# ---------------------------------------------------------------------------


def test_native_secrets_hunter_suppresses_flutter_skia_noise_and_keeps_alarms():
    # 1) libflutter.so with sequential hex tables & noisy high-entropy strings -> 0 FPs
    seq_hex = "".join(f"{i:02x}" for i in range(32)).encode("ascii")
    noisy_flutter = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64
        + b"FlutterEngine\x00Skia\x00BoringSSL\x00icudt\x00"
        + (seq_hex + b"\x00") * 20
        + b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()\x00" * 30
    )
    assert scan_so_bytes(noisy_flutter, source="lib/arm64-v8a/libflutter.so") == []

    # 2) Real Google API key inside libflutter.so is STILL detected as an alarm
    synthetic_gkey = b"AIza" + b"SyB12345678901234567890123456789012345"
    with_real_key = noisy_flutter + b"\x00" + synthetic_gkey + b"\x00"
    hits = scan_so_bytes(with_real_key, source="lib/arm64-v8a/libflutter.so")
    assert any(h.kind == "google-api-key" and h.severity == "alarm" for h in hits)

    # 3) Dart AOT libapp.so suppresses snapshot flags/closures/URIs while keeping real alarms
    synthetic_aws = b"AKIA" + b"IOSFODNN7EXAMPLE"
    dart_noise = (
        b"_kDartVmSnapshotData\x00_kDartIsolateSnapshotData\x00"
        + b"830f4f59e7969c70b595182826435c19product no-code_comments dedup_instructions\x00"
        + b"package:flutter/src/widgets/animated_cross_fade_long_path_123456.dart\x00"
        + b"_handleGesturePointerDownEventCallback@1234567890123456789\x00"
        + synthetic_aws + b"\x00"
    )
    dart_hits = scan_so_bytes(dart_noise, source="lib/arm64-v8a/libapp.so")
    assert any(h.kind == "aws-access-key" and h.severity == "alarm" for h in dart_hits)
    assert len(dart_hits) <= 4


# ---------------------------------------------------------------------------
# T3.5: android_binary_inventory.py & dex_semantic.py
# ---------------------------------------------------------------------------


def test_binary_inventory_zero_fps_on_standard_media_dex_kotlin_flutter_and_rodata(tmp_path):
    apk = tmp_path / "modern_clean.apk"
    # DEX containing literal "dex\n" and "PK\x03\x04" strings in its body
    dex_with_literals = _valid_minimal_dex() + b"\x00dex\n035\x00PK\x03\x04\x14\x00\x00\x00\x08\x00"
    # Medium-entropy (~6.2) ELF64 .rodata (16 KiB)
    med_rodata = bytes(((i * 37 + (i >> 3)) & 0x7F) for i in range(16384))
    clean_so = _build_elf64_with_rela(rodata=med_rodata, data_rel_ro=bytes(64))
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.example.clean"/>')
        zf.writestr("classes.dex", _valid_minimal_dex())
        zf.writestr("classes2.dex", dex_with_literals)
        zf.writestr("res/icon.png", _valid_png_with_ancillary())
        zf.writestr("res/bg.webp", _valid_webp())
        zf.writestr("res/photo.jpg", _valid_jpeg())
        zf.writestr("assets/sfx.ogg", _valid_ogg())
        zf.writestr("kotlin/kotlin.kotlin_builtins", b"\x00\x01\x02kotlin\x00\x00asm\x01\x02")
        zf.writestr("META-INF/app.kotlin_module", b"\x00\x00\x00\x01module")
        zf.writestr("assets/dexopt/baseline.profm", b"\x00\x01profm\x00")
        zf.writestr("DebugProbesKt.bin", b"\x00\x01probe\x00")
        zf.writestr("META-INF/services/com.example.Spi", b"com.example.Impl\n")
        zf.writestr("res/mC.binarypb", b"\n\x10com.android.test")
        zf.writestr("assets/flutter_assets/NOTICES.Z", b"\x1f\x8b\x08\x00" + bytes(range(64)))
        zf.writestr("assets/flutter_assets/fonts/MaterialIcons-Regular.otf", b"OTTO" + b"\x00" * 64)
        zf.writestr("assets/flutter_assets/shaders/ink_sparkle.frag", b"\x00\x01shader\x00")
        zf.writestr("lib/arm64-v8a/libclean.so", clean_so)

    inv = scan_apk_binary_members(apk)
    assert inv["unresolved_opaque_members"] == []
    assert inv["native_structural_gate_complete"] is True


def test_binary_inventory_still_flags_appended_payload_past_png_iend(tmp_path):
    apk = tmp_path / "stego.apk"
    trailing_png = _valid_png_with_ancillary() + b"HIDDEN_PAYLOAD_AFTER_IEND"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("res/stego.png", trailing_png)

    inv = scan_apk_binary_members(apk)
    assert inv["unresolved_opaque_members"] == ["res/stego.png"]
    assert "png-trailing-payload" in inv["members"][0]["payload_profile"]["reasons"]


def test_dex_semantic_ignores_annotations_inside_abstract_and_native_methods(tmp_path):
    smali = tmp_path / "Checker.smali"
    smali.write_text(
        ".class public Lcom/google/ctf/game/Checker;\n"
        ".super Ljava/lang/Object;\n\n"
        ".method public abstract doWork()V\n"
        "    .annotation system Ldalvik/annotation/Throws;\n"
        "        value = {\n"
        "            Ljava/io/IOException;\n"
        "        }\n"
        "    .end annotation\n"
        ".end method\n\n"
        ".method public native nativeCheck([B)Z\n"
        "    .param p1, \"input\"    # [B\n"
        "        .annotation build Landroidx/annotation/NonNull;\n"
        "            tag = \"secret\"\n"
        "        .end annotation\n"
        "    .end param\n"
        ".end method\n\n"
        ".method public realMethod()V\n"
        "    .locals 0\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    obs = inventory_smali_tree(tmp_path)
    assert obs["classes"] == 1
    assert obs["methods"] == 3
    assert obs["code_methods"] == 1
    assert obs["instructions"] == 1


def test_dex_semantic_reconcile_existing_smali_and_no_roundtrip_mode(tmp_path, monkeypatch):
    dex_file = tmp_path / "classes.dex"
    dex_file.write_bytes(_valid_minimal_dex())
    smali_dir = tmp_path / "smali"
    smali_dir.mkdir()
    (smali_dir / "Main.smali").write_text(
        ".class public LMain;\n.method public run()V\n    return-void\n.end method\n",
        encoding="utf-8",
    )

    agg = inventory_existing_smali_tree([smali_dir])
    assert agg["status"] == "success"
    assert agg["classes"] == 1
    assert agg["code_methods"] == 1

    reconciled = reconcile_dex_with_smali_dir(dex_file, smali_dir)
    assert reconciled["complete"] is True
    assert reconciled["reused_existing_smali"] is True

    # verify_roundtrip=False must NEVER invoke _reassemble_smali_tree
    def forbidden_reassemble(*_args, **_kwargs):
        raise AssertionError("_reassemble_smali_tree must not run when verify_roundtrip=False")

    def fake_decode(_wrapper, *, keep_output, **_kwargs):
        out = Path(keep_output) / "smali"
        out.mkdir(parents=True, exist_ok=True)
        (out / "Main.smali").write_text(
            ".class public LMain;\n.method public run()V\n    return-void\n.end method\n",
            encoding="utf-8",
        )
        return SimpleNamespace(status="success", errors=[])

    monkeypatch.setattr("src.analysis.dex_semantic._reassemble_smali_tree", forbidden_reassemble)
    monkeypatch.setattr("src.analysis.apktool_bridge.decode_apk", fake_decode)

    res = disassemble_dex(dex_file, tmp_path / "out_dex", timeout=30, verify_roundtrip=False)
    assert res["complete"] is True
    assert res["roundtrip_verified"] is False
    assert res["reassembly"]["status"] == "skipped"


# ---------------------------------------------------------------------------
# T3.6: flutter_dart_aot.py & android_audit.py integration
# ---------------------------------------------------------------------------


def test_flutter_dart_aot_inspect_so_and_apk(tmp_path):
    libapp_bytes = _build_synthetic_dart_aot_so("830f4f59e7969c70b595182826435c19")
    so_path = tmp_path / "libapp.so"
    so_path.write_bytes(libapp_bytes)

    so_info = inspect_dart_aot_so(so_path)
    assert so_info["is_dart_aot"] is True
    assert so_info["arch"] == "arm64"
    assert so_info["snapshot_version_hash"] == "830f4f59e7969c70b595182826435c19"
    assert so_info["snapshot_kind"] == "kFullAOT"
    assert so_info["user_packages"] == ["myctf"]
    assert "package:myctf/crypto.dart" in so_info["user_package_uris"]
    assert "flutter" in so_info["framework_packages"]
    assert "CustomEncrypt" in so_info["user_symbol_hints"]
    assert "gctf25_" in so_info["interesting_strings"]
    assert "https://api.myctf.example/v1/verify" in so_info["urls"]
    assert "blutter" in so_info["recommended_blutter_command"]
    assert "# Flutter / Dart AOT Inspection Summary" in so_info["summary_markdown"]

    apk_path = tmp_path / "fluffy_sim.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.google.ctf.fluffy"/>')
        zf.writestr("classes.dex", _valid_minimal_dex())
        zf.writestr("lib/arm64-v8a/libapp.so", libapp_bytes)
        zf.writestr("lib/armeabi-v7a/libapp.so", libapp_bytes)
        zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("assets/flutter_assets/AssetManifest.json", "{}")

    apk_info = inspect_flutter_apk(apk_path)
    assert apk_info["is_flutter"] is True
    assert apk_info["mode"] == "aot"
    assert apk_info["primary_abi"] == "arm64-v8a"
    assert apk_info["snapshot_version_hash"] == "830f4f59e7969c70b595182826435c19"
    assert apk_info["user_packages"] == ["myctf"]

    # Unified dispatcher works on both .apk and .so
    assert inspect_flutter_dart_aot(apk_path)["is_flutter"] is True
    assert inspect_flutter_dart_aot(so_path)["is_dart_aot"] is True


def test_run_android_audit_section31_contract_single_jadx_export_and_native_triage(
    tmp_path, monkeypatch
):
    """Verify Section 3.1 signature, single JADX/apktool pass, source persistence,
    and lightweight native JNI + selective Ghidra triage."""
    params = inspect.signature(run_android_audit).parameters
    assert "export_source_dir" in params
    assert "allow_ghidra_native_triage" in params
    assert "strict_dex_roundtrip" in params
    assert "allow_native_triage" in params
    assert "dex_semantic_roundtrip" in params

    apk = tmp_path / "multi.apk"
    custom_so = _build_elf64_with_rela(
        text=b"\xc0\x03\x5f\xd6" * 8,
        rodata=b"hello\x00",
        data_rel_ro=bytes(32),
        dynsym=[("Java_com_demo_Checker_nativeCheck", 0x1000, 16, False)],
    )
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest package="com.demo"><application/></manifest>',
        )
        zf.writestr("classes.dex", _valid_minimal_dex())
        zf.writestr("classes2.dex", _valid_minimal_dex())
        zf.writestr("res/logo.png", _valid_png_with_ancillary())
        zf.writestr("lib/arm64-v8a/libchecker.so", custom_so)

    from src.analysis.apksigner_bridge import ApkSignerResult
    from src.analysis.apktool_bridge import ApktoolResult

    monkeypatch.setattr(
        "src.analysis.apksigner_bridge.verify_apk_signature",
        lambda *a, **kw: ApkSignerResult(
            status="verified",
            apk_path=str(apk),
            package_name="com.demo",
            certs=[CertInfo(sha256="aa" * 32)],
            scheme_v2=True,
        ),
    )

    apktool_calls: list[str] = []

    def fake_apktool(target, *, keep_output=None, **kwargs):
        apktool_calls.append(str(target))
        root = Path(keep_output)
        for sd in ("smali", "smali_classes2"):
            s = root / sd / "Main.smali"
            s.parent.mkdir(parents=True, exist_ok=True)
            s.write_text(
                ".class public LMain;\n.method public run()V\n    return-void\n.end method\n",
                encoding="utf-8",
            )
        return ApktoolResult(
            status="success",
            apk_path=str(target),
            manifest_xml='<manifest package="com.demo"><application/></manifest>',
            smali_dirs=["smali", "smali_classes2"],
            smali_files_count=2,
        )

    jadx_calls: list[tuple[str, str | None]] = []

    def fake_jadx(target, *, keep_output=None, package_name="", **kwargs):
        jadx_calls.append((str(target), str(keep_output) if keep_output else None))
        out = Path(keep_output) if keep_output else tmp_path / "jadx_unused"
        user_java = out / "sources" / "com" / "demo" / "Checker.java"
        user_java.parent.mkdir(parents=True, exist_ok=True)
        user_java.write_text("package com.demo;\nclass Checker {}\n", encoding="utf-8")
        index = rank_decompiled_java_sources(out, package_name=package_name)
        (out / "USER_CLASSES_INDEX.json").write_text(json.dumps(index), encoding="utf-8")
        return JadxResult(
            status="success",
            apk_path=str(target),
            classes_count=1,
            user_classes_count=1,
            output_dir=str(out),
            source_index=index,
            note="1 classes decompiled (1 user-app)",
        )

    class _FakeGhidraEngine:
        def status(self):
            return {"ready": True}

        def analyze(self, binary, **kwargs):
            return {
                "functions": [
                    {
                        "name": "Java_com_demo_Checker_nativeCheck",
                        "entry": "0x1000",
                        "decompiled": "int Java_com_demo_Checker_nativeCheck(void) { return 1; }",
                    }
                ]
            }

    monkeypatch.setattr("src.analysis.apktool_bridge.decode_apk", fake_apktool)
    monkeypatch.setattr("src.analysis.jadx_bridge.analyze_apk", fake_jadx)
    monkeypatch.setattr("src.engines.ghidra.GhidraEngine", _FakeGhidraEngine)
    # Native triage tries IDA first, then Ghidra: keep both off the real host tools.
    monkeypatch.setattr("src.engines.make_engine", lambda cfg=None: _FakeGhidraEngine())

    export_dir = tmp_path / "clean_export"
    report = run_android_audit(
        apk,
        expected_package="com.demo",
        export_source_dir=export_dir,
        allow_ghidra_native_triage=True,
        strict_dex_roundtrip=False,
    )

    # Single whole-APK apktool + single whole-APK JADX pass!
    assert len(apktool_calls) == 1, f"expected 1 apktool call, got {len(apktool_calls)}"
    assert len(jadx_calls) == 1, f"expected 1 JADX call, got {len(jadx_calls)}"
    assert report.metadata["binary_inventory"]["unresolved_opaque_members"] == []
    assert report.metadata["coverage_gate"]["dex_semantic_complete"] is True
    assert report.metadata["signing_certs"][0]["sha256"] == "aa" * 32
    assert (export_dir / "java" / "sources" / "com" / "demo" / "Checker.java").is_file()
    assert (export_dir / "java" / "USER_CLASSES_INDEX.json").is_file()
    assert (export_dir / "SUMMARY.md").is_file()
    assert (export_dir / "native" / "libchecker" / "all_decompiled.c").is_file()
    assert "Java_com_demo_Checker_nativeCheck" in (
        export_dir / "native" / "libchecker" / "all_decompiled.c"
    ).read_text(encoding="utf-8")


def test_android_audit_flutter_apk_persists_dart_aot_and_skips_stub_rules(tmp_path, monkeypatch):
    libapp_bytes = _build_synthetic_dart_aot_so()
    apk = tmp_path / "flutter_app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.google.ctf.fluffy"/>')
        zf.writestr("classes.dex", _valid_minimal_dex())
        zf.writestr("lib/arm64-v8a/libapp.so", libapp_bytes)
        zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("assets/flutter_assets/AssetManifest.json", "{}")

    from src.analysis.apktool_bridge import ApktoolResult

    monkeypatch.setattr(
        "src.analysis.apktool_bridge.decode_apk",
        lambda target, **kw: ApktoolResult(status="unavailable", apk_path=str(target), note="stub"),
    )
    monkeypatch.setattr(
        "src.analysis.jadx_bridge.analyze_apk",
        lambda target, **kw: JadxResult(status="unavailable", apk_path=str(target), note="stub"),
    )

    export_dir = tmp_path / "flutter_export"
    report = run_android_audit(apk, export_source_dir=export_dir)
    assert "flutter_dart_aot" in report.steps_executed
    assert report.metadata["flutter_dart_aot"]["is_flutter"] is True
    assert report.metadata["flutter_dart_aot"]["user_packages"] == ["myctf"]
    assert any(f.kind == "flutter-dart-aot-detected" for f in report.findings)
    assert any("skipped-flutter-aot-stub" in s for s in report.steps_skipped)
    assert (export_dir / "FLUTTER_DART_AOT.json").is_file()
    assert (export_dir / "FLUTTER_SUMMARY.md").is_file()
    assert (export_dir / "SUMMARY.md").is_file()
