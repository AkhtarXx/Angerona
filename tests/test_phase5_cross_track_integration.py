"""Phase 5A cross-track integration tests verifying Tracks 1-4 live together."""
from __future__ import annotations

import inspect
import io
import json
import struct
import zipfile
from pathlib import Path

from src import cli
from src.analysis.compiler_matcher import detect_build_profile
from src.analysis.flutter_dart_aot import inspect_dart_aot_so, inspect_flutter_apk
from src.analysis.format_detector import detect
from src.analysis.packing_detect import PackingReport, detect_packing_file
from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary
from src.engines.ghidra import GhidraEngine
from src.orchestration.batch_spine import BatchJobSpec, BatchSpine
from src.pipeline.android_audit import run_android_audit


def _minimal_elf64_with_dart_snapshot() -> bytes:
    """Build a minimal valid ELF64 with Dart AOT snapshot header & package URI."""
    snap_hash = b"0123456789abcdef0123456789abcdef"
    snap_features = b"product-no-dwarf_stack_traces_mode-arm64-android\x00"
    snap_payload = (
        b"\xf5\xf5\xdc\xdc"
        + struct.pack("<Q", 4096)
        + struct.pack("<Q", 2)  # FullAOT
        + snap_hash
        + snap_features
        + b"\x00" * 32
        + b"_kDartVmSnapshotData\x00_kDartIsolateSnapshotData\x00"
        + b"package:fluffy_demo/main.dart\x00"
        + b"gctf25_integration_token\x00"
    )
    # Build minimal ELF64 header + 1 PT_LOAD segment
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,     # ET_DYN
        183,   # EM_AARCH64
        1,     # EV_CURRENT
        0,     # e_entry
        64,    # e_phoff
        0,     # e_shoff
        0,     # e_flags
        64,    # e_ehsize
        56,    # e_phentsize
        1,     # e_phnum
        64,    # e_shentsize
        0,     # e_shnum
        0,     # e_shstrndx
    )
    total_size = 64 + 56 + len(snap_payload)
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,     # PT_LOAD
        5,     # PF_R | PF_X
        0,     # p_offset
        0,     # p_vaddr
        0,     # p_paddr
        total_size,
        total_size,
        0x1000,
    )
    return ehdr + phdr + snap_payload


def test_cli_flutter_inspect_live_with_real_track3_module(tmp_path: Path, capsys) -> None:
    """Track 4 CLI `flutter-inspect` calls real Track 3 `flutter_dart_aot` without mocks."""
    so_bytes = _minimal_elf64_with_dart_snapshot()
    so_path = tmp_path / "libapp.so"
    so_path.write_bytes(so_bytes)

    apk_path = tmp_path / "sample_flutter.apk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"flutterEmbedding")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 104)
        zf.writestr("lib/arm64-v8a/libapp.so", so_bytes)
    apk_path.write_bytes(buf.getvalue())

    out_dir = tmp_path / "fl_out"
    rc = cli.main(["flutter-inspect", str(apk_path), "--out", str(out_dir), "--json"])
    out, _ = capsys.readouterr()
    assert rc == 0
    doc = json.loads(out)
    assert doc["is_flutter"] is True
    assert doc["snapshot_version_hash"] == "0123456789abcdef0123456789abcdef"
    assert "fluffy_demo" in doc["user_packages"]
    assert (out_dir / "FLUTTER_INSPECT.json").is_file()
    assert (out_dir / "FLUTTER_SUMMARY.md").is_file()

    rc_so = cli.main(["flutter-inspect", str(so_path), "--json"])
    out_so, _ = capsys.readouterr()
    assert rc_so == 0
    doc_so = json.loads(out_so)
    assert doc_so["is_dart_aot"] is True
    assert doc_so["snapshot_version_hash"] == "0123456789abcdef0123456789abcdef"

    # Also verify Track 1 compiler_matcher recognizes Dart AOT as non-C cleanly
    prof = detect_build_profile(so_path)
    assert prof.language == "dart"
    assert prof.c_applicable is False


def test_batch_spine_forwards_ghidra_firmware_and_target_functions(tmp_path: Path, monkeypatch) -> None:
    """Track 4 CLI flags -> BatchJobSpec -> BatchSpine._stage_analyze -> Track 2 GhidraEngine.analyze."""
    captured: dict = {}

    class _FakeGhidraEngine:
        def status(self) -> dict:
            return {"ready": True, "message": "ok"}

        def analyze(
            self,
            binary,
            *,
            decompile: bool = False,
            max_functions: int = 0,
            force: bool = False,
            timeout=None,
            native_authority_token=None,
            processor=None,
            loader=None,
            loader_args=None,
            base_addr=None,
            target_functions=None,
        ) -> dict:
            captured.update({
                "binary": str(binary),
                "decompile": decompile,
                "max_functions": max_functions,
                "processor": processor,
                "loader": loader,
                "loader_args": loader_args,
                "base_addr": base_addr,
                "target_functions": target_functions,
            })
            return {
                "metadata": {"executable_format": "Raw Binary", "language_id": processor or "", "sha256": "0" * 64},
                "functions": [
                    {
                        "name": "main",
                        "entry": "00000100",
                        "size": 16,
                        "signature": "void main(void)",
                        "decompiled": "void main(void) {\n  return;\n}\n",
                        "disassembly": [{"address": "00000100", "mnemonic": "RET", "operands": "", "text": "RET", "size": 2}],
                    }
                ],
                "strings": [],
                "imports": [],
                "exports": [],
                "symbols": [],
            }

    import src.orchestration.batch_spine as bs_mod
    monkeypatch.setattr(bs_mod, "make_engine", lambda cfg: _FakeGhidraEngine())

    fw = tmp_path / "jumpy.bin"
    fw.write_bytes(b"\x0c\x94\x34\x00" * 64)

    # Verify CLI builds both base_addr and loader_args and BatchJobSpec accepts all 5
    parser = cli.build_parser()
    ns = parser.parse_args([
        "sota-batch", str(fw),
        "--processor", "avr8:LE:16:atmega256",
        "--base-addr", "0x0",
        "--functions", "0x100,main",
        "--stages", "analyze",
        "--output-dir", str(tmp_path / "runs"),
    ])
    gh_extra = cli._build_ghidra_analyze_kwargs(ns)
    assert gh_extra["processor"] == "avr8:LE:16:atmega256"
    assert gh_extra["base_addr"] == "0x0"
    assert gh_extra["loader_args"] == ["-loader-baseAddr", "0x0"]
    assert gh_extra["target_functions"] == ["0x100", "main"]

    spec_extra = cli._filter_supported_kwargs(BatchJobSpec, gh_extra)
    assert set(spec_extra) == {"processor", "base_addr", "loader_args", "target_functions"}

    spec = BatchJobSpec(
        binary=str(fw),
        engine="ghidra",
        stages=["analyze"],
        output_dir=str(tmp_path / "runs"),
        **spec_extra,
    )
    spine = BatchSpine(state_dir=tmp_path / "runs")
    res = spine.run(spec)
    assert res.return_code == 0
    assert captured["processor"] == "avr8:LE:16:atmega256"
    assert captured["base_addr"] == "0x0"
    assert captured["loader_args"] == ["-loader-baseAddr", "0x0"]
    assert captured["target_functions"] == ["0x100", "main"]

    # Also verify real GhidraEngine.analyze signature matches 100%
    gh_params = set(inspect.signature(GhidraEngine.analyze).parameters)
    assert {"processor", "loader", "loader_args", "base_addr", "target_functions"} <= gh_params


def test_cross_track_android_and_reconstruct_contracts(tmp_path: Path) -> None:
    """Verify Track 1<->2 packing/language gates and Track 3<->4 android-audit kwargs."""
    # Track 3 <-> Track 4 android-audit signature contract
    aa_params = set(inspect.signature(run_android_audit).parameters)
    assert {"export_source_dir", "allow_ghidra_native_triage", "strict_dex_roundtrip"} <= aa_params

    # Track 1 <-> Track 2 PackingReport & reconstruct fast-fail on Dart AOT
    so_path = tmp_path / "libapp.so"
    so_path.write_bytes(_minimal_elf64_with_dart_snapshot())
    pack = detect_packing_file(so_path)
    assert isinstance(pack, PackingReport)
    assert hasattr(pack, "is_packed")

    # Reconstruct must refuse Dart AOT BEFORE invoking Ghidra
    try:
        reconstruct_binary(so_path, ReconstructConfig(engine="ghidra"))
        assert False, "expected ValueError for Dart AOT binary"
    except ValueError as exc:
        assert "dart" in str(exc).lower()

    # Track 2 format_detector APK <-> Track 4 analyze-any live alignment
    apk_path = tmp_path / "mini.apk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"xml")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 104)
    apk_path.write_bytes(buf.getvalue())
    prof = detect(apk_path)
    assert prof.family == "apk"
    assert prof.recommended_engine == "android-audit"
