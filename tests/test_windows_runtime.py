"""Windows agent runtime: native CLI resolution and whole-tree termination."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from src.agents import runtime as rt

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows job objects / taskkill")


def test_npm_shim_resolves_to_native_exe(tmp_path, monkeypatch):
    npm = tmp_path / "npm"
    claude_exe = npm / "node_modules/@anthropic-ai/claude-code/bin/claude.exe"
    codex_exe = npm / "node_modules/@openai/codex/node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/bin/codex.exe"
    for exe in (claude_exe, codex_exe):
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"MZ")
    (npm / "claude.cmd").write_text("@echo off")
    (npm / "codex.cmd").write_text("@echo off")
    monkeypatch.setattr(rt.os, "name", "nt")
    monkeypatch.setattr(rt.shutil, "which", lambda n: str(npm / f"{n}.cmd"))
    assert rt._windows_native_argv(["claude", "-p"]) == [str(claude_exe), "-p"]
    assert rt._windows_native_argv(["codex", "exec", "-"]) == [str(codex_exe), "exec", "-"]
    monkeypatch.setattr(rt.shutil, "which", lambda n: None)
    assert rt._windows_native_argv(["other"]) == ["other"]


def test_non_windows_argv_untouched(monkeypatch):
    monkeypatch.setattr(rt.os, "name", "posix")
    assert rt._windows_native_argv(["claude", "-p"]) == ["claude", "-p"]


@windows_only
def test_kill_tree_reaches_grandchildren():
    def pings() -> int:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq PING.EXE", "/FO", "CSV", "/NH"],
                             capture_output=True, text=True).stdout
        return out.count("PING.EXE")

    before = pings()
    proc = subprocess.Popen(["cmd", "/c", "ping -n 60 127.0.0.1 >NUL"],
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    proc._angerona_job = rt._windows_kill_on_close_job(proc)
    try:
        for _ in range(50):
            if pings() > before:
                break
            time.sleep(0.1)
        assert proc._angerona_job and pings() > before
        rt._windows_kill_tree(proc)
        time.sleep(1)
        assert pings() == before and proc.poll() is not None
    finally:
        rt._windows_kill_tree(proc)


@windows_only
def test_isolated_dispatch_is_refused_on_windows(tmp_path):
    with pytest.raises(RuntimeError, match="requires Linux"):
        rt._stream_process_unobserved(
            ["cmd", "/c", "echo"], input_text=None, cwd=str(tmp_path),
            env={**os.environ, "ANGERONA_REQUIRE_AGENT_FS_SANDBOX": "1"},
            idle_timeout=5, wall_timeout=5,
        )


def test_plan_accepts_index_style_function_refs_and_stays_strict():
    from src.agents.supervisor import parse_plan

    plan = ('```plan\n{"coverage_complete": false, "workers": [{"id": "w1", "title": "t", "focus": "f",'
            ' "objective": "o", "functions": ["main.main @ 0x4a78a0", "FUN_00401e9e"]}]}\n```')
    parsed = parse_plan(plan)
    assert "_parse_error" not in parsed
    assert parsed["workers"][0]["functions"] == ["main.main", "FUN_00401e9e"]
    bad = plan.replace("FUN_00401e9e", "rm -rf /")
    assert "invalid functions" in parse_plan(bad).get("_parse_error", "")
