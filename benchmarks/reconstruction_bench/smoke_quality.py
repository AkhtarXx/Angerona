"""Run a public benign control experiment for the reconstruction quality scorer."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import time
from pathlib import Path

from src.analysis import binary_bequiv, sandbox
from src.analysis.benchmark_matrix import BenchmarkCase, CorpusBuilder
from src.analysis.binary_bequiv import program_cli_diff

from .compare_quality import PLAN_SCHEMA, REPORT_SCHEMA, compare, digest

_INPUT_SUITE = [
    {"args": [str(a), str(b)], "stdin": ""}
    for a, b in [(3, 8), (-12, -22), (4, 4), (20, -10), (-1000, 1000)]
] + [{"args": ["bad", "4"], "stdin": ""}]


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_smoke(output: Path) -> dict:
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        raise RuntimeError("quality controls require Linux x86-64")
    if not sandbox.available() or shutil.which("prlimit") is None:
        raise RuntimeError("quality controls require bubblewrap and util-linux prlimit")
    output.mkdir(parents=True, exist_ok=False)
    source = Path(__file__).with_name("quality_fixture.c")
    source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
    candidate, baseline = "matching_control", "divergent_control"
    definitions = {candidate: "MATCHING_CONTROL", baseline: "DIVERGENT_CONTROL"}
    limits = {"timeout": 20, "suite_timeout": 120, "output_limit_bytes": 1024 * 1024}
    plan = {
        "schema": PLAN_SCHEMA, "kind": "smoke",
        "scope": "public arithmetic control on Linux x86-64 ELF",
        "candidate": candidate, "source_sha256": source_sha256,
        "systems": [{"id": name, "revision": f"{source_sha256}:{macro}"} for name, macro in definitions.items()],
        "cases": [], "environment": platform.platform(),
        "verification": {
            "observables": ["exit_status", "stdout", "stderr"],
            "verifier_sha256": hashlib.sha256(Path(binary_bequiv.__file__).read_bytes()).hexdigest(),
            "sandbox_sha256": hashlib.sha256(Path(sandbox.__file__).read_bytes()).hexdigest(),
            "limits": limits,
        },
    }
    build = CorpusBuilder()
    artifacts = {}
    for compiler in ("gcc", "clang"):
        for optimization in ("-O0", "-O2"):
            case_id = f"{compiler}-{optimization[1:]}"
            spec = BenchmarkCase(
                case_id, str(source), "c", compiler, (optimization, "-g0", "-s"),
                "elf", "x86_64", "",
            )
            built = build.build(spec, output / "target")
            artifacts[case_id] = built
            plan["cases"].append({
                "id": case_id, "project": "arithmetic-control", "stratum": case_id,
                "target_sha256": built.sha256, "suite_sha256": digest(_INPUT_SUITE),
                "case_count": len(_INPUT_SUITE), "compiler": built.compiler_version,
                "flags": list(spec.flags),
            })

    _save(output / "plan.json", plan)
    reports = []
    for system in plan["systems"]:
        name = system["id"]
        report = {
            "schema": REPORT_SCHEMA, "plan_sha256": digest(plan), "system": name,
            "system_revision": system["revision"], "observations": [],
        }
        for case in plan["cases"]:
            key = case["id"]
            original = artifacts[key]
            spec = original.case
            control = BenchmarkCase(
                key, spec.source, spec.language, spec.compiler,
                (*spec.flags, f"-D{definitions[name]}"), spec.expected_format, spec.expected_architecture, "",
            )
            started = time.monotonic()
            rebuilt = build.build(control, output / name)
            behavior = program_cli_diff(original.binary, rebuilt.binary, _INPUT_SUITE, **limits).as_dict()
            report["observations"].append({
                "case_id": key, "target_sha256": original.sha256, "suite_sha256": case["suite_sha256"],
                "build_status": "strict_link_passed", "artifact_sha256": rebuilt.sha256,
                "matched": behavior["cases_passed"], "diverged": behavior["cases_diverged"],
                "unevaluable": behavior["cases_unevaluable"], "seconds": time.monotonic() - started,
            })
        reports.append(report)
        _save(output / f"{name}.json", report)

    result = compare(plan, reports)
    _save(output / "comparison.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = run_smoke(args.output)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(2, f"quality smoke could not run: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    matching = result["systems"]["matching_control"]
    divergent = result["systems"]["divergent_control"]
    return int(
        matching["matched"] != result["planned_inputs_per_system"]
        or divergent["diverged"] != result["variants"]
    )


if __name__ == "__main__":
    raise SystemExit(main())
