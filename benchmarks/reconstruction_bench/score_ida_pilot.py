"""Score stock IDA C exports against the frozen public CLI pilot (run on Linux)."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
import time
from pathlib import Path

from src.analysis import sandbox
from src.analysis.binary_bequiv import program_cli_diff
from src.analysis.compiler_matcher import BuildCandidate, compile_with_candidate

from .compare_quality import REPORT_SCHEMA, digest
from .ghidra_pilot import _capture, _save, _sha256


def score(root: Path, includes: Path) -> dict:
    root = root.resolve(strict=True)
    includes = includes.resolve(strict=True)
    if not (includes / "defs.h").is_file():
        raise ValueError("supply the include directory containing the stock IDA defs.h")
    if not sandbox.available() or not shutil.which("prlimit"):
        raise ValueError("pilot requires bubblewrap and util-linux prlimit")
    plan = json.loads((root / "plan.json").read_text(encoding="utf-8"))
    inputs = json.loads((root / "inputs.json").read_text(encoding="utf-8"))
    exports = json.loads((root / "ida-work" / "exports.json").read_text(encoding="utf-8-sig"))
    latest_compiler = _capture(["gcc", "--version"]).splitlines()[0]
    if latest_compiler != plan["compiler_version"]:
        raise ValueError("compiler version differs from the frozen pilot")
    compiler = BuildCandidate("gcc", tuple(plan["compiler_flags"]), "-O2", "strict pilot", "gcc")
    exported = {row["case_id"]: row for row in exports["observations"]}
    if len(exported) != len(exports["observations"]) or set(exported) != {case["id"] for case in plan["cases"]}:
        raise ValueError("missing, extra or duplicate IDA observations")

    rows = []
    with tempfile.TemporaryDirectory(prefix="angerona-ida-pilot-") as stage:
        for case in plan["cases"]:
            name = case["id"]
            entry = exported[name]
            if name not in {"basename", "rev", "gzip"}:
                raise ValueError(f"unrecognized pilot program: {name}")
            suite = inputs[name]
            if digest(suite) != case["suite_sha256"] or len(suite) != case["case_count"]:
                raise ValueError(f"{name} evaluation inputs differ from the frozen pilot")
            case_dir = root / "ida-work" / name
            original = Path(stage) / "original" / name
            original.parent.mkdir(exist_ok=True)
            shutil.copyfile(case_dir / name, original)
            original.chmod(0o700)
            if _sha256(original) != case["target_sha256"] or entry["target_sha256"] != case["target_sha256"]:
                raise ValueError(f"{name} IDA input differs from the frozen pilot")
            raw = case_dir / "raw.i64.c"
            rebuilt = Path(stage) / "rebuilt" / name
            started = time.monotonic()
            status = "unavailable"
            raw_digest = None
            behavior = None
            if entry["export_status"] == "exported" and raw.is_file() and raw.stat().st_size:
                raw_digest = _sha256(raw)
                outcome = compile_with_candidate(
                    [raw], rebuilt, compiler, include_dirs=[includes],
                    tolerant_link=False, auto_main=False, timeout=45,
                )
                (case_dir / "compiler.log").write_text(outcome.stderr, encoding="utf-8")
                if outcome.ok:
                    status = "strict_link_passed"
                    behavior = program_cli_diff(original, rebuilt, suite, **plan["limits"])
                elif outcome.returncode >= 0 and not outcome.stderr.startswith(("bwrap:", "prlimit:")):
                    status = "strict_link_failed"
            rows.append({
                "case_id": name, "target_sha256": case["target_sha256"], "suite_sha256": case["suite_sha256"],
                "build_status": status, "matched": behavior.cases_passed if behavior else 0,
                "diverged": len(behavior.mismatches) if behavior else 0,
                "unevaluable": behavior.cases_unevaluable if behavior else len(suite),
                "artifact_sha256": _sha256(rebuilt) if behavior else None,
                "raw_export_sha256": raw_digest,
                "seconds": round(entry["export_seconds"] + time.monotonic() - started, 3),
            })
    return {
        "schema": REPORT_SCHEMA, "plan_sha256": digest(plan), "system": "raw-ida",
        "system_revision": exports["revision"], "observations": rows,
        "vendor_header_sha256": _sha256(includes / "defs.h"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pilot", type=Path)
    parser.add_argument("--ida-includes", type=Path, required=True)
    args = parser.parse_args()
    result = score(args.pilot, args.ida_includes)
    _save(args.pilot / "ida.json", result)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
