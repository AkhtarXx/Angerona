"""Tests for the PyInstaller CArchive extraction lane."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest

from src.analysis.pyinstaller_extract import (
    MAGIC,
    extract_pyinstaller,
    find_cookie,
    fix_pyc_header,
    parse_carchive,
    _pyc_magic_for,
)

REAL_FROG = (
    Path(__file__).resolve().parents[1]
    / "benchmarks" / "ctf_corpus" / "flare_frog" / "frog.exe"
)


def _build_carchive(members: list[tuple[str, str, bytes]]) -> bytes:
    """Build a minimal PyInstaller >= 2.1 CArchive in memory.

    members: list of (entry_type, name, raw_bytes). Entries are stored
    zlib-compressed; the TOC is appended after the data; the cookie after
    the TOC.
    """
    import io

    blob = io.BytesIO()
    toc_parts = []
    toc_offset = 0
    for entry_type, name, raw in members:
        data = zlib.compress(raw)
        entry_pos = blob.tell()
        blob.write(data)
        name_bytes = name.encode() + b"\x00"
        entry_size = 18 + len(name_bytes)
        toc_parts.append(struct.pack(
            ">iIIIBB", entry_size, entry_pos, len(data), len(raw),
            1, ord(entry_type),
        ) + name_bytes)
    toc = b"".join(toc_parts)
    toc_pos = blob.tell()
    blob.write(toc)
    package_len = blob.tell() + 88
    blob.write(MAGIC)
    blob.write(struct.pack("!IIII", package_len, toc_pos, len(toc), 308))
    blob.write(b"python38.dll".ljust(64, b"\x00"))
    return blob.getvalue()


class TestSynthetic:
    def test_cookie_found_and_parsed(self, tmp_path):
        payload = b"print('hello')\n" * 10
        arch = _build_carchive([
            ("s", "main", b"\xe3" + payload),   # fake marshalled code object
            ("m", "bootstrap", b"\xe3" + b"x" * 20),
            ("x", "data", b"plain data"),
        ])
        exe = tmp_path / "app.exe"
        exe.write_bytes(b"MZ" + b"\x90" * 64 + arch)
        report = parse_carchive(exe.read_bytes())
        assert report.is_pyinstaller
        assert report.pyver == 308
        assert report.python_version == "3.8"
        assert report.pylibname == "python38.dll"
        assert report.toc_entries == 3
        assert report.main_script == "main"

    def test_extraction_writes_pyc_with_header(self, tmp_path):
        raw_code = b"\xe3\x00" + b"CODEBODY" * 8
        arch = _build_carchive([("s", "game", raw_code)])
        exe = tmp_path / "app.exe"
        exe.write_bytes(b"MZ" + b"\x90" * 32 + arch)
        report = extract_pyinstaller(exe, tmp_path / "out")
        assert report.is_pyinstaller
        pycs = list((tmp_path / "out" / "main_script").glob("*.pyc"))
        assert len(pycs) == 1
        data = pycs[0].read_bytes()
        assert data[:4] == b"\x55\x0d\x0d\x0a"       # CPython 3.8 magic
        assert data[16:] == raw_code                  # marshalled body intact

    def test_decompression_bomb_rejected(self, tmp_path):
        bomb = b"\x00" * (1024 * 1024)
        arch = _build_carchive([("x", "lie", bomb)])
        exe = tmp_path / "app.exe"
        exe.write_bytes(b"MZ" + b"\x90" * 32 + arch)
        # Rebuild with a lying declared usize so the bounded decompressor
        # must refuse: emulate by calling _decompress_bounded directly.
        from src.analysis.pyinstaller_extract import _decompress_bounded
        compressed = zlib.compress(bomb)
        with pytest.raises(ValueError):
            _decompress_bounded(compressed, 16, 1024 * 1024)

    def test_member_names_never_become_paths(self, tmp_path):
        evil = "../..\\..\\evil.dll"
        arch = _build_carchive([("s", evil[:60], b"\xe3ok")])
        exe = tmp_path / "app.exe"
        exe.write_bytes(b"MZ" + b"\x90" * 32 + arch)
        out = tmp_path / "out"
        extract_pyinstaller(exe, out)
        written = [p.name for p in out.rglob("*") if p.is_file()]
        assert all("..\\..\\..\\evil.dll" not in name for name in written)

    def test_not_pyinstaller(self, tmp_path):
        plain = tmp_path / "plain.exe"
        plain.write_bytes(b"MZ" + b"\x00" * 512)
        report = extract_pyinstaller(plain, tmp_path / "out2")
        assert not report.is_pyinstaller
        assert report.unresolved


@pytest.mark.skipif(not REAL_FROG.is_file(), reason="corpus binary not present")
class TestRealFrog:
    def test_full_extraction(self, tmp_path):
        report = extract_pyinstaller(REAL_FROG, tmp_path / "frog_out")
        assert report.is_pyinstaller
        assert report.toc_entries == 220
        assert report.pyver == 308
        assert report.python_version == "3.8"
        assert report.pylibname == "python38.dll"
        assert report.main_script == "game"
        assert report.pyz  # PYZ-00.pyz present
        main = [
            m for m in report.members
            if m.kind == "s" and m.name == "game"
        ]
        assert main and main[0].status == "ok"
        data = Path(main[0].path).read_bytes()
        assert data[:4] == b"\x55\x0d\x0d\x0a"   # CPython 3.8 pyc magic
        # The decisive symbol from the public writeup must be inside the
        # extracted main-script bytecode.
        assert b"GenerateFlagText" in data[16:]
        manifest = json.loads(
            (tmp_path / "frog_out" / "PYINSTALLER_MANIFEST.json").read_text(
                encoding="utf-8"
            )
        )
        assert manifest["main_script"] == "game"

    def test_quarantined_binaries_not_executed_format(self, tmp_path):
        report = extract_pyinstaller(REAL_FROG, tmp_path / "frog_q")
        quarantined = [m for m in report.members if m.status == "quarantined"]
        assert len(quarantined) > 100
        # Every quarantined member lives under the binaries/ directory only.
        assert all("binaries" in m.path for m in quarantined)


def test_pyc_magic_table():
    assert _pyc_magic_for(308) == b"\x55\x0d\x0d\x0a"
    assert _pyc_magic_for(311) == b"\xa7\x0d\x0d\x0a"
    assert _pyc_magic_for(299) is None


def test_fix_pyc_header_shape():
    body = b"\xe3\x01\x02"
    out = fix_pyc_header(body, b"\x55\x0d\x0d\x0a")
    assert out == b"\x55\x0d\x0d\x0a" + b"\x00" * 12 + body
