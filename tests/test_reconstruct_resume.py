"""Crash-safe resume of AI reconstruction from the per-function journal."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.agents.cloudflare_ai import AIResponse, UsageLedger
from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary

pytestmark = pytest.mark.skipif(
    not (shutil.which("gcc") and shutil.which("nm") and sys.platform.startswith("linux")),
    reason="Requires Linux + gcc",
)

_BODIES = {
    "FUN_a": "uint32_t func_a(uint32_t x) { return x + 1u; }",
    "FUN_b": "uint32_t func_b(uint32_t x) { return x * 3u; }",
}


class _Crash(BaseException):
    """Escapes the per-call guard like a killed process would."""


class _StubAI:
    def __init__(self, crash_at: int | None = None, bodies: dict[str, str] | None = None) -> None:
        self.usage = UsageLedger()
        self.asked: list[str] = []
        self.crash_at = crash_at  # crash on the Nth distinct function asked for
        self.bodies = {**_BODIES, **(bodies or {})}

    def chat(self, messages, **kwargs):
        text = messages[-1]["content"]
        name = next((n for n in _BODIES if n in text), None)
        if name is None:
            return AIResponse(model="stub", reasoning_effort="max", content="{}")
        self.asked.append(name)
        if self.crash_at is not None and len(set(self.asked)) == self.crash_at:
            raise _Crash()
        clean = "func_" + name[-1]
        body = json.dumps({
            "clean_name": clean, "prototype": f"uint32_t {clean}(uint32_t x)",
            "types_and_structs": "", "code": self.bodies[name], "summary": "",
            "security_notes": [], "test_vectors": [], "cli_test_cases": [],
        })
        return AIResponse(model="stub", reasoning_effort="max", content=body)


@pytest.fixture()
def target(tmp_path: Path) -> tuple[Path, Path]:
    src = tmp_path / "t.c"
    src.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) uint32_t func_a(uint32_t x) { return x + 1u; }\n"
        "__attribute__((noinline)) uint32_t func_b(uint32_t x) { return x * 3u; }\n"
        "int main(int c, char **v) { (void)v; return (int)(func_a((uint32_t)c) + func_b((uint32_t)c)); }\n",
        encoding="utf-8",
    )
    binary = tmp_path / "t"
    subprocess.run(["gcc", "-O1", "-no-pie", str(src), "-o", str(binary)], check=True)
    addrs = {
        p[2]: int(p[0], 16)
        for p in (line.split() for line in subprocess.check_output(["nm", str(binary)], text=True).splitlines())
        if len(p) == 3
    }
    analysis = tmp_path / "analysis.json"
    analysis.write_text(json.dumps({"metadata": {"compiler": "gcc"}, "functions": [
        {"name": "FUN_a", "entry": hex(addrs["func_a"]), "size": 16, "callees": [], "strings": [],
         "decompiled": "uint FUN_a(uint param_1) { return param_1 + 1; }"},
        {"name": "FUN_b", "entry": hex(addrs["func_b"]), "size": 16, "callees": [], "strings": [],
         "decompiled": "uint FUN_b(uint param_1) { return param_1 * 3; }"},
    ]}), encoding="utf-8")
    return binary, analysis


def _cfg(tmp_path: Path, analysis: Path, **over) -> ReconstructConfig:
    base = dict(
        engine="ghidra", max_rounds=1, output_dir=str(tmp_path / "runs"), preexported_analysis=str(analysis),
        run_security_review=False, use_google_bindiff=False, verify_behavior=False, ddpf_fallback=False,
    )
    base.update(over)
    return ReconstructConfig(**base)


def _crashed_workspace(tmp_path: Path, binary: Path, analysis: Path) -> tuple[Path, list[str]]:
    ai = _StubAI(crash_at=2)
    with pytest.raises(_Crash):
        reconstruct_binary(binary, _cfg(tmp_path, analysis), ai_client=ai)
    (ws,) = (tmp_path / "runs").iterdir()
    return ws, ai.asked


def _journal(ws: Path) -> Path:
    return ws / "raw" / "_reconstruct_stage" / "journal.jsonl"


def test_resume_skips_journaled_functions_after_crash(tmp_path, target):
    binary, analysis = target
    ws, first_asked = _crashed_workspace(tmp_path, binary, analysis)
    done = first_asked[0]
    assert len(_journal(ws).read_text().splitlines()) == 1

    ai = _StubAI()
    res = reconstruct_binary(binary, _cfg(tmp_path, analysis, resume_from=str(ws)), ai_client=ai)

    assert done not in ai.asked  # no AI spend for the journaled function
    assert sorted(f.original_name for f in res.functions) == ["FUN_a", "FUN_b"]
    assert res.summary_metrics["resumed_functions"] == 1
    # The new journal carries both entries, so a second crash can resume again.
    assert len(_journal(Path(res.workspace_dir)).read_text().splitlines()) == 2


def test_config_change_invalidates_journal(tmp_path, target):
    binary, analysis = target
    ws, _ = _crashed_workspace(tmp_path, binary, analysis)
    ai = _StubAI()
    res = reconstruct_binary(binary, _cfg(tmp_path, analysis, resume_from=str(ws), thinking="low"), ai_client=ai)
    assert res.summary_metrics["resumed_functions"] == 0
    assert sorted(ai.asked) == ["FUN_a", "FUN_b"]


def test_truncated_last_line_is_ignored(tmp_path, target):
    binary, analysis = target
    ws, _ = _crashed_workspace(tmp_path, binary, analysis)
    with _journal(ws).open("a", encoding="utf-8") as fh:
        fh.write('{"key": "trunc')  # killed mid-write
    res = reconstruct_binary(binary, _cfg(tmp_path, analysis, resume_from=str(ws)), ai_client=_StubAI())
    assert res.summary_metrics["resumed_functions"] == 1


@pytest.mark.parametrize("same_output", [True, False])
def test_redone_earlier_function_decides_whether_later_results_are_reused(tmp_path, target, same_output):
    binary, analysis = target
    first = _StubAI()
    full = reconstruct_binary(binary, _cfg(tmp_path, analysis), ai_client=first)
    journal = _journal(Path(full.workspace_dir))
    lines = journal.read_text().splitlines()
    assert len(lines) == 2
    journal.write_text(lines[1] + "\n")  # lose the first function's entry only
    redone = first.asked[0]

    changed = {} if same_output else {redone: _BODIES[redone].replace("return", "return 0u +")}
    ai = _StubAI(bodies=changed)
    res = reconstruct_binary(binary, _cfg(tmp_path, analysis, resume_from=full.workspace_dir), ai_client=ai)
    # The later entry was built on the earlier function's result: reuse it only if that result is unchanged.
    assert ai.asked[0] == redone
    assert res.summary_metrics["resumed_functions"] == (1 if same_output else 0)
    assert len(ai.asked) == (1 if same_output else 2)


def test_missing_journal_is_an_error(tmp_path, target):
    binary, analysis = target
    with pytest.raises(FileNotFoundError):
        reconstruct_binary(binary, _cfg(tmp_path, analysis, resume_from=str(tmp_path / "nope")), ai_client=_StubAI())
