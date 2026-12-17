"""Run the Angerona candidate on a frozen real-CLI pilot (see ghidra_pilot.py).

Reads ``plan.json`` / ``inputs.json`` written by the baseline pilot and reconstructs
each frozen target with an AI profile. The repair loop only sees the DEV inputs
below, which are not in the evaluation suite; every evaluation input stays
held out until the rebuilt binary is final. Writes ``angerona.json`` in the same
report schema as ``ghidra.json`` so ``compare_quality`` can pair them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

from src.analysis.binary_bequiv import program_cli_diff
from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary

from .compare_quality import REPORT_SCHEMA, digest

# Repair-loop inputs, disjoint from ghidra_pilot._PILOT evaluation inputs.
_DEV_INPUTS = {
    "basename": [{"args": ["a/b/report.txt"], "stdin": ""}, {"args": ["-s", ".txt", "dir/x.txt"], "stdin": ""}],
    "rev": [{"args": [], "stdin": "hello world\n"}, {"args": [], "stdin": "ab\n\ncd\n"}],
    "gzip": [{"args": ["-n", "-c"], "stdin": "dev input line\n"}, {"args": ["-n", "-c", "-9"], "stdin": "zz" * 40}],
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(pilot: Path, profile_name: str, *, max_cost_usd: float | None, max_wall_seconds: float | None,
        parallel: int = 4, resume: bool = False,
        max_rounds: int, only: list[str] | None) -> dict:
    from src.agents.ai_profiles import build_chat_provider, get_profile

    plan = json.loads((pilot / "plan.json").read_text(encoding="utf-8"))
    inputs = json.loads((pilot / "inputs.json").read_text(encoding="utf-8"))
    limits = plan["limits"]
    profile = get_profile(profile_name)
    report_path = pilot / "angerona.json"
    rows: list[dict] = []
    for case in plan["cases"]:
        name = case["id"]
        if only and name not in only:
            continue
        original = pilot / name / "original" / name
        if _sha256(original) != case["target_sha256"]:
            raise RuntimeError(f"{name}: target bytes differ from the frozen plan")
        cases = inputs[name]
        dev = _DEV_INPUTS[name]
        # Freeze integrity: the evaluation suite itself must match the digest
        # and count frozen in the plan (mirrors score_ida_pilot), not just
        # the target bytes.
        executed_suite_digest = digest(cases)
        if executed_suite_digest != case["suite_sha256"]:
            raise RuntimeError(
                f"{name}: evaluation suite digest {executed_suite_digest} differs from the "
                f"frozen plan {case['suite_sha256']}"
            )
        expected_count = case.get("case_count")
        if expected_count is not None and len(cases) != int(expected_count):
            raise RuntimeError(
                f"{name}: evaluation suite has {len(cases)} cases, plan froze {expected_count}"
            )
        if any(json.dumps(d, sort_keys=True) == json.dumps(c, sort_keys=True) for d in dev for c in cases):
            raise RuntimeError(f"{name}: a dev input leaks into the evaluation suite")
        # Resume from the union of every journal of this case. Journal
        # entries are content-addressed (key = content hash), so the merge is
        # a lossless union: work committed in ANY earlier session — including
        # a session that itself resumed from an older journal — is kept, and
        # no run ever redoes functions a crashed session already finished.
        # (Picking a single "newest" or "fullest" journal each lose real work
        # in one crash scenario or the other.)
        if resume:
            journals = sorted(
                (pilot / name / "angerona").glob("*/raw/_reconstruct_stage/journal.jsonl"),
                key=lambda p: p.stat().st_mtime,
            )
            resume_from = None
            if journals:
                target_stage = journals[-1].parent
                seen: set[str] = set()
                merged = bytearray()
                pruned = 0
                for jp in journals:
                    for raw in jp.read_bytes().splitlines(keepends=True):
                        if not raw.strip():
                            continue
                        try:
                            record = json.loads(raw)
                        except ValueError:
                            continue  # torn last line from a killed run
                        key = str(record.get("key"))
                        if not key or key in seen:
                            continue
                        # Drop compile-failure DRAFTs (e.g. produced while the
                        # shared header was broken): they carry no verified
                        # content — d_score ~0, behavioral never run — and
                        # replaying them would freeze those functions as
                        # failed forever. Genuinely attempted drafts (real
                        # model output, behavior evaluated or d_score
                        # substantial) are kept.
                        r = record.get("record") or {}
                        if (
                            r.get("trust_badge") == "DRAFT"
                            and not r.get("compiled")
                            and (r.get("behavioral_status") == "not_run")
                            and float(r.get("d_score") or 0.0) < 0.1
                        ):
                            pruned += 1
                            continue
                        seen.add(key)
                        merged.extend(raw if raw.endswith(b"\n") else raw + b"\n")
                target_stage.joinpath("journal.jsonl").write_bytes(bytes(merged))
                resume_from = str(journals[-1].parents[2])
                print(f"{name}: resume journal merged ({len(seen)} entries, "
                      f"{pruned} compile-failure drafts dropped)", flush=True)
        client = build_chat_provider(profile)
        rcfg = ReconstructConfig(
            engine="ghidra", primary_model=profile.model or profile.kind,
            reviewer_model=profile.reviewer_model or profile.model or profile.kind,
            repair_model=profile.repair_model or profile.model or profile.kind,
            thinking=profile.effort or "max", max_rounds=max_rounds, max_functions=0,
            max_cost_usd=max_cost_usd if (max_cost_usd and profile.kind == "cloudflare") else None,
            max_wall_seconds=max_wall_seconds or None, output_dir=str(pilot / name / "angerona"),
            cli_test_cases=dev, run_security_review=False, parallel_functions=parallel,
            resume_from=resume_from,
        )
        started = time.monotonic()
        status, error, res = "unavailable", "", None
        try:
            res = reconstruct_binary(original, rcfg, ai_client=client,
                                     progress_cb=lambda m, n=name: print(f"[{n}] {m}", flush=True))
            if res.whole_project_compiled and res.rebuilt_binary:
                status = "strict_link_passed"
            elif res.whole_build_status in ("not_run", "", "not_run_no_compiler", "no_entrypoint"):
                # Infrastructure never produced a candidate build: not a
                # strict-link failure of the candidate.
                status = "unavailable"
                if not error:
                    error = f"whole_build_status={res.whole_build_status}"
            else:
                status = "strict_link_failed"
        except Exception as exc:  # noqa: BLE001  record the failure, keep the case in the denominator
            error = f"{type(exc).__name__}: {exc}"[:2000]
        behavior = None
        if status == "strict_link_passed" and res and res.rebuilt_binary:
            try:
                behavior = program_cli_diff(original, Path(res.rebuilt_binary), cases, **limits)
            except Exception as exc:  # noqa: BLE001  eval crash must not drop the case
                error = (error + " | eval: " if error else "eval: ") + f"{type(exc).__name__}: {exc}"[:500]
        rows.append({
            "case_id": name, "target_sha256": case["target_sha256"], "suite_sha256": case["suite_sha256"],
            "executed_suite_sha256": executed_suite_digest,
            "build_status": status, "matched": behavior.cases_passed if behavior else 0,
            "diverged": len(behavior.mismatches) if behavior else 0,
            "unevaluable": behavior.cases_unevaluable if behavior else len(cases),
            "artifact_sha256": _sha256(Path(res.rebuilt_binary)) if behavior else None,
            "seconds": round(time.monotonic() - started, 3),
            "ai_usage": (res.ai_usage if res else client.usage.as_dict()),
            "whole_build_status": res.whole_build_status if res else "exception",
            "functions": len(res.functions) if res else 0,
            "project_dir": res.project_dir if res else "",
            "error": error,
        })
        print(f"{name}: {status} matched={rows[-1]['matched']}/{len(cases)} {error[:200]}", flush=True)
        report_path.write_text(json.dumps({
            "schema": REPORT_SCHEMA, "plan_sha256": digest(plan), "system": "angerona",
            "system_revision": f"angerona reconstruct + {profile.kind}:{profile.model} effort={profile.effort}",
            "observations": rows,
        }, indent=2), encoding="utf-8")
    return {"targets": len(rows), "strict_builds": sum(r["build_status"] == "strict_link_passed" for r in rows)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot", type=Path, required=True, help="Output directory of ghidra_pilot.")
    parser.add_argument("--ai-profile", required=True)
    parser.add_argument("--max-cost-usd", type=float, default=None, help="Optional per-target cap (Cloudflare only).")
    parser.add_argument("--max-wall-seconds", type=float, default=None, help="Optional per-target cap (default: none).")
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--parallel-functions", type=int, default=4)
    parser.add_argument("--resume", action="store_true", help="Continue from the newest journal of each case.")
    parser.add_argument("--only", default="", help="Comma-separated case ids.")
    ns = parser.parse_args()
    only = [x.strip() for x in ns.only.split(",") if x.strip()] or None
    print(json.dumps(run(ns.pilot.resolve(), ns.ai_profile, max_cost_usd=ns.max_cost_usd,
                         max_wall_seconds=ns.max_wall_seconds, max_rounds=ns.max_rounds, only=only,
                         parallel=ns.parallel_functions, resume=ns.resume)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
