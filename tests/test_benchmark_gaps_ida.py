"""Benchmark gap fixes: selective Ghidra, IDA targets, Java 21 discovery, interprocedural VM."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.analysis.hardened_deobf import interprocedural_vm_dispatchers
from src.engines.ghidra import GhidraEngine, RunResult, _sha256_file
from tests.test_track2_triage_ghidra import _make_fake_ghidra_config


def _fake_headless(calls, sha):
    def run(args, timeout, ro_binds=None):
        calls.append(list(args))
        proj = Path(args[0])
        (proj / f"{args[1]}.gpr").write_text("<PROJECT/>", encoding="utf-8")
        (proj / f"{args[1]}.rep" / "idata" / "00").mkdir(parents=True, exist_ok=True)
        ps = args.index("-postScript")
        Path(args[ps + 2]).write_text(json.dumps({
            "schema": "angerona/1", "mode": "full",
            "metadata": {"sha256": sha}, "functions": [],
        }), encoding="utf-8")
        return RunResult(True, "ok", "", 0, 0.1)
    return run


def test_address_targets_skip_whole_binary_auto_analysis(tmp_path, monkeypatch):
    cfg = _make_fake_ghidra_config(tmp_path)
    eng = GhidraEngine(cfg)
    monkeypatch.setattr(cfg, "ghidra_ready", lambda: (True, "ok"))
    sample = tmp_path / "go.bin"
    sample.write_bytes(b"\x7fELF" + b"\0" * 256)
    calls: list[list[str]] = []
    monkeypatch.setattr(eng, "_run_headless", _fake_headless(calls, _sha256_file(sample)))

    eng.analyze(sample, decompile=True, target_functions=["0x4a78a0", "4a77a0"], timeout=120)
    sel = calls[-1]
    assert "-noanalysis" in sel and "-import" in sel
    assert "-analysisTimeoutPerFile" not in sel

    # Name targets still need Ghidra's analyzers (Go names come from one).
    eng.analyze(sample, decompile=True, target_functions=["main.main"], timeout=120)
    named = calls[-1]
    assert "-import" in named and "-noanalysis" not in named
    assert named[1] != sel[1]  # unanalyzed project never reused for full analysis


def test_redump_gathers_comma_split_targets_and_fixes_bodies():
    src = (Path(__file__).resolve().parents[1] / "src/scripts/REDump.java").read_text(encoding="utf-8")
    assert "for (int ai = 3; decompile && ai < args.length; ai++)" in src
    assert "CreateFunctionCmd.fixupFunctionBody(currentProgram, fn, monitor)" in src


def test_ida_dump_parses_target_list():
    src = (Path(__file__).resolve().parents[1] / "src/scripts/ida_dump.py").read_text(encoding="utf-8")
    assert "run(binary, out_path, mode, max_functions, func, targets)" in src
    assert "do_dc = decompile and ea in target_eas" in src


def test_ida_engine_passes_targets(tmp_path, monkeypatch):
    from src.engines import ida as ida_mod

    eng = ida_mod.IdaEngine.__new__(ida_mod.IdaEngine)
    import inspect
    assert "target_functions" in inspect.signature(eng.analyze).parameters


def test_java_home_prefers_jdk21_over_old_env(tmp_path, monkeypatch):
    from src import config as c

    def jdk(name, ver):
        home = tmp_path / "jvm" / name
        (home / "bin").mkdir(parents=True)
        (home / "bin" / ("java.exe" if c.platform.system() == "Windows" else "java")).write_text("")
        (home / "release").write_text(f'JAVA_VERSION="{ver}"\n')
        return home

    old = jdk("jdk-17", "17.0.20")
    new = jdk("jdk-21", "21.0.12")
    monkeypatch.setenv("JAVA_HOME", str(old))
    monkeypatch.setattr(c, "_has_java_exe", lambda p: (Path(p) / "bin").is_dir())
    real_path = c.Path
    monkeypatch.setattr(c, "Path", lambda p, *a: real_path(tmp_path / "jvm") if p == "/usr/lib/jvm" else real_path(p, *a))
    assert c.find_java_home() == str(new)

    monkeypatch.setenv("JAVA_HOME", str(new))
    assert c.find_java_home() == str(new)


def _fn(name, code, callers=()):
    return {"name": name, "decompiled": code, "callers": list(callers)}


_HANDLER = "char step(long vm){ byte op = *(byte *)(vm + 8);\n switch(op) {\n" + "".join(
    f" case {i}: return {i};\n" for i in range(10)
) + "}}"


def test_interprocedural_vm_found_through_selector():
    fns = [
        _fn("step_a", _HANDLER, ["select"]),
        _fn("select", "char select(long v){ if (x) return step_a(v); return 0; }", ["main"]),
        _fn("main", "int main(){ do { c = select(vm); } while (c != '\\0'); return 0; }"),
    ]
    assert interprocedural_vm_dispatchers(fns) == {"step_a": "main"}


@pytest.mark.parametrize("loop", [
    # call inside a loop but loop is not driven by its result (MFC message pump style)
    "void pump(){ while (running) { step_a(vm); other(); } }",
    # result-driven loop over a different callee
    "void pump(){ do { r = other(); step_a(vm); } while (r); }",
])
def test_interprocedural_vm_ignores_plain_loops(loop):
    fns = [_fn("step_a", _HANDLER, ["pump"]), _fn("pump", loop)]
    assert interprocedural_vm_dispatchers(fns) == {}


def test_interprocedural_vm_needs_bytecode_fetch():
    plain = _HANDLER.replace("*(byte *)(vm + 8)", "state")
    fns = [_fn("step_a", plain, ["main"]), _fn("main", "int main(){ while (step_a(vm)) {} }")]
    assert interprocedural_vm_dispatchers(fns) == {}


# ---------------------------------------------------------------- zlib overlay carver

import os
import struct
import zlib

from src.analysis import archive_router as ar


def _tiny_pe(overlay: bytes) -> bytes:
    pe = 0x40
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    hdr[0x3C:0x40] = struct.pack("<I", pe)
    hdr[pe:pe + 4] = b"PE\0\0"
    hdr[pe + 6:pe + 8] = struct.pack("<H", 1)          # one section
    hdr[pe + 20:pe + 22] = struct.pack("<H", 0)        # no optional header
    sec = pe + 24
    hdr[sec:sec + 8] = b".text\0\0\0"
    hdr[sec + 16:sec + 24] = struct.pack("<II", 0x100, 0x200)  # raw_size, raw_ptr
    return bytes(hdr) + b"\x90" * 0x100 + overlay


def test_zlib_overlay_carves_members_and_rejects_noise():
    a = b"MZ" + os.urandom(16) + b"first payload " * 50
    b = b"<DEST>\r\nconfig line\r\n" * 20
    overlay = (b"\x01\x02HDR1" + zlib.compress(a, 9) + b"\x03HDR2" + zlib.compress(b, 9)
               + os.urandom(4096))
    data = _tiny_pe(overlay)
    assert ar.pe_overlay_offset(data) == 0x300
    found = ar.carve_zlib_streams(data[0x300:])
    assert [p for _, _, p in found] == [a, b]
    # Random bytes contain many 0x78 headers but never a checksummed stream.
    assert ar.carve_zlib_streams(os.urandom(1 << 18)) == []


def test_zlib_overlay_bomb_guard(monkeypatch):
    monkeypatch.setattr(ar, "_MAX_MEMBER_BYTES", 1024)
    assert ar.carve_zlib_streams(zlib.compress(b"\0" * 100_000)) == []


def test_route_carves_pe_overlay_into_out_dir(tmp_path):
    payload = b"MZ" + b"inner program " * 400
    src_dir = tmp_path / "downloads"
    src_dir.mkdir()
    exe = src_dir / "setup.exe"
    exe.write_bytes(_tiny_pe(b"HDR" + zlib.compress(payload)))
    out = tmp_path / "out"
    verdict = ar.route(exe, out_dir=out)
    assert len(verdict.children) == 1
    child = Path(verdict.children[0].extracted_path)
    assert child.read_bytes() == payload and out in child.parents
    assert list(src_dir.iterdir()) == [exe]  # nothing written beside the input
    assert any("zlib-overlay: 1 stream" in u for u in verdict.unresolved)


def test_jadx_jar_route_is_found_and_launched_with_java(tmp_path, monkeypatch):
    from src.analysis import jadx_bridge as jb

    jar = tmp_path / "vendor" / "jadx-1.5.7" / "lib" / "jadx-1.5.7-all.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"PK")
    monkeypatch.delenv("JADX_CLI", raising=False)
    monkeypatch.setattr(jb, "__file__", str(tmp_path / "src" / "analysis" / "jadx_bridge.py"))
    monkeypatch.setattr(jb.Path, "is_file", lambda self: self == jar or self.suffix == ".apk")
    monkeypatch.setattr(jb.shutil, "which", lambda n: "/usr/bin/java" if n == "java" else None)
    assert jb.find_jadx_cli() == jar


def test_atomic_publish_replaces_existing_tree(tmp_path):
    from src.subprocess_observability import atomic_publish_directory

    dest = tmp_path / "apktool"
    (dest / "old").mkdir(parents=True)
    (dest / "old" / "a.smali").write_text("old")
    staging = tmp_path / ".apktool.staging-1"
    (staging / "smali").mkdir(parents=True)
    (staging / "smali" / "b.smali").write_text("new")
    atomic_publish_directory(staging, dest)
    assert (dest / "smali" / "b.smali").read_text() == "new"
    assert not (dest / "old").exists() and not staging.exists()
    assert [p.name for p in tmp_path.iterdir()] == ["apktool"]  # no superseded leftovers


def test_ida_dump_jni_typing_uses_hexrays_prototype_and_never_empties_args():
    src = (Path(__file__).resolve().parents[1] / "src/scripts/ida_dump.py").read_text(encoding="utf-8")
    assert 'ida_typeinf.add_til(til, ida_typeinf.ADDTIL_DEFAULT)' in src
    assert "cfunc.get_func_type(tif)" in src
    assert "fi.size() < len(first)" in src  # a "()" guess must never be applied
    assert "mark_cfunc_dirty(ea)" in src


def test_ida_staging_path_stays_short_for_sha_named_targets(tmp_path):
    import types
    from src.engines.ida import IdaEngine

    eng = IdaEngine.__new__(IdaEngine)
    eng.config = types.SimpleNamespace(state_dir=tmp_path / "workspaces")
    sample = tmp_path / ("a" * 64 + ".bin")
    sample.write_bytes(b"MZ" + b"\0" * 64)
    deep_cache = tmp_path / "cache" / (("b" * 64 + "_") * 2 + "2490368")
    staged = eng._staged_input(sample, deep_cache)
    assert staged.read_bytes() == sample.read_bytes()
    assert deep_cache not in staged.parents          # not under the sha-named cache dir
    assert len(str(staged)) - len(str(tmp_path)) < 110  # room for IDA's .id0/.i64 sidecars
