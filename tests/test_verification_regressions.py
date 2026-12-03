"""Regressions for evidence integrity and resource-lifecycle boundaries."""
from __future__ import annotations

import http.client
import subprocess
import threading
import zipfile
from pathlib import Path

import pytest
from unittest.mock import patch

from src.analysis import archive_router, bequiv, detonate
from src.updater import _safe_extract


def _completed(rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


def test_unparsed_compiler_failure_is_not_success(tmp_path):
    source = tmp_path / "unit.c"
    source.write_text("int main(void) { return 0; }")
    with patch.object(bequiv, "_have", return_value=True), patch.object(
        bequiv, "_sandbox_compile", side_effect=lambda cmd, *args: cmd
    ), patch.object(bequiv, "observed_run", return_value=_completed(1, stderr="ld: final link failed")):
        ok, detail = bequiv.compile_check(source)
    assert not ok
    assert "compiler exited 1" in detail


def test_matching_crashes_cannot_confirm_equivalence(tmp_path):
    source = tmp_path / "unit.c"
    source.write_text("int main(void) { return 0; }")
    with patch.object(bequiv, "_have", return_value=True), patch.object(
        bequiv, "_sandbox_compile", side_effect=lambda cmd, *args: cmd
    ), patch("src.analysis.sandbox.available", return_value=True), patch(
        "src.analysis.sandbox.wrap", side_effect=lambda cmd, **kw: cmd
    ), patch.object(bequiv, "observed_run", side_effect=[_completed(), _completed(), _completed(-11), _completed(-11)]):
        result = bequiv.behavioral_check(source, source)
    assert not result.equivalent
    assert not result.ran
    assert "signal termination" in result.mismatches[0]


def test_archive_member_names_cannot_overwrite_evidence(tmp_path):
    archive = tmp_path / "collision.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("a/b.txt", "first")
        z.writestr("a_b.txt", "second")
    result = archive_router.route(archive)
    assert len({child.extracted_path for child in result.children}) == 2
    assert [Path(child.extracted_path).read_text() for child in result.children] == ["first", "second"]


def test_archive_limit_records_incomplete_coverage(tmp_path):
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for n in range(201):
            z.writestr(f"{n}.txt", str(n))
    result = archive_router.route(archive)
    assert len(result.children) == 200
    assert result.truncated
    assert any("fan-out" in reason for reason in result.unresolved)


def test_normal_zip_extracts_with_native_path_semantics(tmp_path):
    archive = tmp_path / "safe.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("directory/file.txt", "safe")
    _safe_extract(archive, tmp_path / "out")
    assert (tmp_path / "out/directory/file.txt").read_text() == "safe"


def test_detonation_timeout_removes_exact_owned_container(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(b"known fixture")
    calls = []

    def run(args, timeout):
        calls.append(args)
        if args[0] == "create":
            return _completed(stdout="container-id")
        if args[0] == "start":
            raise subprocess.TimeoutExpired(args, timeout)
        return _completed()

    with patch.object(detonate, "docker_available", return_value=True), patch.object(
        detonate, "build_image", return_value=(True, "ready")
    ), patch.object(detonate, "_run", side_effect=run):
        result = detonate.detonate(sample)
    assert not result["ok"]
    assert result["cleanup_complete"]
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[-1] == ["rm", "--force", name]


def test_docker_failure_cannot_confirm_execution(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(b"fixture")
    with patch.object(detonate, "docker_available", return_value=True), patch.object(
        detonate, "build_image", return_value=(True, "ready")
    ), patch.object(detonate, "_run", side_effect=[_completed(125, stderr="daemon failure"), _completed()]):
        result = detonate.detonate(sample)
    assert not result["ok"]
    assert "creation failed" in result["error"]


def test_cross_origin_write_is_rejected_before_dispatch():
    from src.web.server import Handler, ThreadingHTTPServer
    handler = type("QuietHandler", (Handler,), {"log_message": lambda *args: None})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with patch("src.web.server.pause_run") as action:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            connection.request("POST", "/api/runs/example/pause", body='{}', headers={"Origin": "https://attacker.example", "Content-Type": "text/plain"})
            response = connection.getresponse()
            assert response.status == 403
            response.read()
            connection.close()
            action.assert_not_called()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_sandboxed_candidate_build_does_not_start_host_compiler(tmp_path, monkeypatch):
    from src.analysis import compiler_matcher, sandbox

    source = tmp_path / "main.c"
    source.write_text("int main(void) { return 0; }", encoding="utf-8")
    candidate = compiler_matcher.BuildCandidate("cc", (), "-O0", "fixture", "gcc")

    def unexpected_launch(*args, **kwargs):
        raise AssertionError("sandboxed compiler request launched a host subprocess")

    monkeypatch.setattr(sandbox, "available", lambda: False)
    monkeypatch.setattr(compiler_matcher, "observed_run", unexpected_launch)
    result = compiler_matcher.compile_with_candidate([source], tmp_path / "rebuilt", candidate)
    assert not result.ok
    assert "sandboxed compilation was requested" in result.stderr
    assert not (tmp_path / "rebuilt").exists()


def test_unicorn_partial_coverage_is_not_equivalence(tmp_path, monkeypatch):
    from src.analysis import binary_bequiv as verifier

    fixture = tmp_path / "fixture"
    fixture.touch()
    loaded = iter(("original", "recovered"))
    monkeypatch.setattr(verifier, "load_binary", lambda _: next(loaded))
    monkeypatch.setattr(verifier, "_lookup_elf_symbol_address", lambda *_: 16)
    monkeypatch.setattr(verifier, "_normalize_entry_address", lambda *_: 16)
    monkeypatch.setattr(verifier, "generate_test_vectors", lambda *_, **__: [(1,), (2,)])

    def emulate(image, address, signature, vector):
        if image == "original" and vector == (2,):
            return False, 0, {}, "unsupported fixture path"
        return True, 7, {}, ""

    monkeypatch.setattr(verifier, "_run_one_unicorn_call", emulate)
    result = verifier.verify_function_behavior(
        fixture, fixture, original_address=16, recompiled_name="f",
        reconstructed_c="int f(int x) { return x; }",
    ).as_dict()
    assert result["status"] == "unverifiable"
    assert not result["equivalent"]
    assert (result["cases_total"], result["cases_passed"], result["cases_unevaluable"]) == (2, 1, 1)


def test_claim_with_missing_original_address_is_ungrounded():
    from types import SimpleNamespace

    from src.analysis.evidence_chain_gate import validate_evidence_chain

    fn = SimpleNamespace(
        code="int f(void) { return 7; }", clean_name="f", original_address=0,
        trust_badge="STRUCTURALLY_VERIFIED",
        security_notes=[{"detail": "uncorroborated claim", "line_hint": "return 7;"}],
    )
    report = validate_evidence_chain([fn])
    assert report.verified_count == 0
    assert report.claims[0].verdict == "UNGROUNDED_CLAIM"


def test_cosmetic_check_rejects_operator_changes():
    from src.analysis.decompile_prep import mssc_semantic_check

    original = "int f(int x) { return x + 1; }"
    assert mssc_semantic_check(original, "int f(int renamed) { return renamed + 1; }").preserved
    assert not mssc_semantic_check(original, "int f(int renamed) { return renamed - 1; }").preserved


def test_cli_differential_never_matches_identical_launcher_errors(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    from src.analysis import binary_bequiv as verifier, sandbox

    fixture = tmp_path / "fixture"
    fixture.touch()
    monkeypatch.setattr(sandbox, "available", lambda: True)
    monkeypatch.setattr(sandbox, "wrap", lambda cmd, **kwargs: cmd)
    monkeypatch.setattr(verifier.shutil, "which", lambda _: "prlimit")

    def failed_launcher(cmd, **kwargs):
        kwargs["stderr"].write(b"bwrap: setup failed")
        return CompletedProcess(cmd, 1)

    monkeypatch.setattr(verifier, "observed_run", failed_launcher)
    result = verifier.program_cli_diff(fixture, fixture, [{"args": []}]).as_dict()
    assert result["status"] == "unverifiable"
    assert result["cases_unevaluable"] == 1
    assert not result["equivalent"]


def test_reconstruct_cli_distinguishes_partial_build_and_test_match(monkeypatch, capsys):
    from types import SimpleNamespace

    from src import cli
    from src.analysis import reconstructor

    result = SimpleNamespace(
        summary_metrics={"compiled_count": 1},
        whole_project_compiled=False,
        whole_program_behavior={"equivalent": False},
        as_dict=lambda: {},
    )
    monkeypatch.setattr(reconstructor, "reconstruct_binary", lambda *_, **__: result)
    ns = cli.build_parser().parse_args(["reconstruct", "fixture", "--json"])
    assert cli._cmd_reconstruct(ns) == 2
    result.whole_project_compiled = True
    assert cli._cmd_reconstruct(ns) == 2
    result.whole_program_behavior["equivalent"] = True
    assert cli._cmd_reconstruct(ns) == 0
    capsys.readouterr()


def test_reconstruction_benchmark_keeps_evaluation_cases_out_of_repair(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from benchmarks.reconstruction_bench import run_reconstruction_bench as bench
    from src.analysis.binary_bequiv import BinaryEquivalenceResult

    binary = tmp_path / "fixture"
    binary.touch()
    cases = [
        {"args": [], "stdin": ""},
        {"args": ["2", "3"], "stdin": ""},
        {"args": ["-1", "1"], "stdin": ""},
        {"args": ["7", "8"], "stdin": ""},
    ]
    monkeypatch.setitem(bench.BENCH_TARGETS, "arith", {
        "cli_cases": cases, "compiler": "gcc", "flags": ["-O2"],
    })
    monkeypatch.setattr(bench, "compile_and_strip", lambda *_, **__: binary)

    def reconstruct(target, config, **kwargs):
        assert config.cli_test_cases == cases[::2]
        return SimpleNamespace(
            whole_project_compiled=True, rebuilt_binary=str(binary),
            summary_metrics={}, whole_program_behavior={"status": "equivalent"},
            whole_binary_structdiff={}, ai_usage={}, project_dir=str(tmp_path),
            duration_seconds=0,
        )

    def evaluate(original, recovered, evaluation_cases):
        assert evaluation_cases == cases[1::2]
        return BinaryEquivalenceResult(
            backend="cli_bwrap", status="diverged", cases_total=2, cases_passed=1,
        )

    monkeypatch.setattr(bench, "reconstruct_binary", reconstruct)
    monkeypatch.setattr(bench, "program_cli_diff", evaluate)
    result = bench.run_benchmark(["arith"], output_dir=str(tmp_path))["arith"]
    assert result["repair_suite_behavior"]["status"] == "equivalent"
    assert result["held_out_behavior"]["status"] == "diverged"


def test_float_signature_is_outside_integer_verifier_abi():
    from src.analysis.binary_bequiv import parse_c_signature

    assert not parse_c_signature("double f(double x) { return x; }", "f").supported
    assert not parse_c_signature("int f(int x, ...) { return x; }", "f").supported
    assert parse_c_signature("int f(int x) { return x; }", "f").supported


def test_cli_differential_enforces_suite_deadline(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from src.analysis import binary_bequiv as verifier, sandbox

    fixture = tmp_path / "fixture"
    fixture.touch()
    monkeypatch.setattr(sandbox, "available", lambda: True)
    monkeypatch.setattr(verifier.shutil, "which", lambda _: "prlimit")
    monkeypatch.setattr(sandbox, "wrap", lambda cmd, **kwargs: cmd)
    clock = iter([0.0, 0.0, 0.0, 12.0, 12.0])
    monkeypatch.setattr(verifier, "time", SimpleNamespace(monotonic=lambda: next(clock)))

    launches = []

    def run(command, **kwargs):
        launches.append(kwargs["timeout"])
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(verifier, "_run_bounded_cli", run)
    result = verifier.program_cli_diff(
        fixture, fixture, [{"args": []}, {"args": ["x"]}], suite_timeout=10
    )
    assert launches == [10]
    assert result.status == "unverifiable"
    assert result.cases_total == result.cases_unevaluable == 2


def test_cli_differential_limits_real_output(tmp_path):
    import shutil

    from src.analysis import binary_bequiv as verifier, sandbox

    if not sandbox.available() or not all(shutil.which(tool) for tool in ("gcc", "prlimit")):
        pytest.skip("requires GCC, bubblewrap, and prlimit")
    source = tmp_path / "output.c"
    source.write_text(
        '#include <stdio.h>\n'
        'int main(int argc, char **argv) {\n'
        '    if (argc > 1) for (int i = 0; i < 16384; ++i) fputc(65, stdout);\n'
        '    return 0;\n'
        '}\n',
        encoding="utf-8",
    )
    fixture = tmp_path / "output"
    subprocess.run(["gcc", str(source), "-o", str(fixture)], check=True)
    result = verifier.program_cli_diff(
        fixture, fixture, [{"args": []}, {"args": ["output"]}], output_limit_bytes=4096
    )
    assert result.status == "unverifiable"
    assert result.cases_passed == result.cases_unevaluable == 1
    assert result.cases_total == 2
    assert "limit" in result.detail


@pytest.mark.skipif(not Path("/usr/bin/rev").is_file(), reason="needs a real PIE ELF")
def test_normalize_entry_address_maps_ghidra_pie_base_onto_load_base():
    from src.analysis.binary_bequiv import _normalize_entry_address
    from src.execution.loaders import load_binary

    loaded = load_binary("/usr/bin/rev")
    text = next(s for s in loaded.segments if "x" in s.permissions)
    offset = text.runtime_address - loaded.load_base
    # Ghidra places PIE images at 0x100000; the loader uses load_base.
    assert _normalize_entry_address(loaded, 0x100000 + offset) == text.runtime_address
    assert _normalize_entry_address(loaded, offset) == text.runtime_address
