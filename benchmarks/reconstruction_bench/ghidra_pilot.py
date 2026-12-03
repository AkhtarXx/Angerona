"""Run the raw-Ghidra baseline on three public Ubuntu CLI programs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from src.analysis import sandbox
from src.analysis.binary_bequiv import program_cli_diff
from src.analysis.compiler_matcher import BuildCandidate, compile_with_candidate
from src.subprocess_observability import observed_run

from .compare_quality import REPORT_SCHEMA, digest

_PILOT = (
    ("basename", "coreutils", "coreutils", (
        (["/tmp/source/example.c", ".c"], ""), (["/"], ""), (["-a", "x/y", "z/w"], ""),
    )),
    ("rev", "util-linux", "bsdextrautils", (
        ([], "abc\nxy\n"), ([], "\n"), ([], "1234\nlevel\n"),
    )),
    ("gzip", "gzip", "gzip", (
        (["-n", "-c"], ""), (["-n", "-c"], "some text\n"), (["-n", "-c"], "abc\n" * 32),
    )),
)


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _capture(args: list[str]) -> str:
    return subprocess.run(args, text=True, check=True, capture_output=True, timeout=15).stdout.strip()


def run_pilot(output: Path, install: Path) -> dict:
    headless = install.resolve(strict=True) / "support" / "analyzeHeadless"
    app_properties = install / "Ghidra" / "application.properties"
    ghidra_version = next(
        line.partition("=")[2].strip()
        for line in app_properties.read_text(encoding="utf-8").splitlines()
        if line.startswith("application.version=")
    )
    if not os.access(headless, os.X_OK) or not sandbox.available() or not shutil.which("prlimit"):
        raise RuntimeError("pilot requires Ghidra headless, bubblewrap and util-linux prlimit")
    scripts = Path(__file__).resolve().parent
    java_script = scripts / "ExportRawC.java"
    compiler = BuildCandidate("gcc", ("-std=gnu11", "-O2"), "-O2", "strict pilot", "gcc")
    limits = {"timeout": 20, "suite_timeout": 120, "output_limit_bytes": 1024 * 1024}
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)

    prepared = []
    for command, project, package, inputs in _PILOT:
        source = Path("/usr/bin") / command
        root = output / command
        original = root / "original" / command
        original.parent.mkdir(parents=True)
        shutil.copy2(source, original)
        with original.open("rb") as stream:
            header = stream.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise RuntimeError(f"{command} is not a Linux x86-64 ELF")
        if any(".symtab " in line for line in _capture(["readelf", "-SW", str(original)]).splitlines()):
            raise RuntimeError(f"{command} has a full symbol table")
        manifest_inputs = [{"args": args, "stdin": stdin} for args, stdin in inputs]
        prepared.append((original, manifest_inputs, {
            "id": command, "project": project, "stratum": "ubuntu-packaged-x86-64",
            "target_sha256": _sha256(original), "suite_sha256": digest(manifest_inputs),
            "case_count": len(inputs), "package": package,
            "package_version": _capture(["dpkg-query", "-W", "-f=${Version}", package]),
        }))

    revision = f"Ghidra {ghidra_version} CppExporter"
    plan = {
        "schema": "angerona.real-cli-pilot/v1", "kind": "pilot",
        "scope": "public Ubuntu x86-64 CLI development targets",
        "baseline": revision, "exporter_script_sha256": _sha256(java_script),
        "compiler_version": _capture(["gcc", "--version"]).splitlines()[0],
        "compiler_flags": list(compiler.flags), "limits": limits,
        "headless_timeout_seconds": 180,
        "cases": [record for _, _, record in prepared],
    }
    _save(output / "plan.json", plan)
    _save(output / "inputs.json", {record["id"]: cases for _, cases, record in prepared})
    control_rows, rows = [], []
    for original, cases, meta in prepared:
        name = meta["id"]
        root = output / name
        control = program_cli_diff(original, original, cases, **limits)
        if not control.equivalent:
            raise RuntimeError(f"{name} failed the original-vs-original control: {control.detail}")
        control_rows.append({"case_id": name, **control.as_dict()})
        raw = root / "raw.c"
        project_dir = root / "ghidra"
        project_dir.mkdir()
        started = time.monotonic()
        status = "unavailable"
        rebuilt = root / "rebuilt" / name
        try:
            with (root / "ghidra.log").open("w", encoding="utf-8") as log:
                exported = observed_run([
                    str(headless), str(project_dir), "raw", "-import", str(original),
                    "-scriptPath", str(scripts), "-postScript", java_script.name, str(raw),
                    "-analysisTimeoutPerFile", "150", "-deleteProject",
                ], stdout=log, stderr=subprocess.STDOUT, timeout=180, check=False)
            if exported.returncode == 0 and raw.is_file() and raw.stat().st_size:
                compiled = compile_with_candidate(
                    [raw], rebuilt, compiler, tolerant_link=False, auto_main=False, timeout=45,
                )
                (root / "compiler.log").write_text(compiled.stderr, encoding="utf-8")
                if compiled.ok:
                    status = "strict_link_passed"
                elif compiled.returncode >= 0 and not compiled.stderr.startswith(("bwrap:", "prlimit:")):
                    status = "strict_link_failed"
        except subprocess.TimeoutExpired:
            (root / "timeout.txt").write_text("Ghidra timed out\n", encoding="utf-8")

        behavior = program_cli_diff(original, rebuilt, cases, **limits) if status == "strict_link_passed" else None
        rows.append({
            "case_id": name, "target_sha256": meta["target_sha256"], "suite_sha256": meta["suite_sha256"],
            "build_status": status, "matched": behavior.cases_passed if behavior else 0,
            "diverged": len(behavior.mismatches) if behavior else 0,
            "unevaluable": behavior.cases_unevaluable if behavior else len(cases),
            "artifact_sha256": _sha256(rebuilt) if behavior else None,
            "raw_export_sha256": _sha256(raw) if raw.is_file() else None,
            "seconds": round(time.monotonic() - started, 3),
        })
        print(f"{name}: {status}", flush=True)
        _save(output / "controls.json", {"observations": control_rows})
        _save(output / "ghidra.json", {
            "schema": REPORT_SCHEMA, "plan_sha256": digest(plan), "system": "raw-ghidra",
            "system_revision": revision, "observations": rows,
        })
    return {"targets": len(rows), "strict_builds": sum(row["build_status"] == "strict_link_passed" for row in rows)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ghidra", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run_pilot(args.output, args.ghidra)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
