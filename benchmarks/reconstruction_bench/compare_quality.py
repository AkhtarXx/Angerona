"""Compare frozen, paired reconstruction experiments without running a model."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

PLAN_SCHEMA = "angerona.reconstruction-quality-plan/v1"
REPORT_SCHEMA = "angerona.reconstruction-quality-observations/v1"
BUILD_STATUSES = {"strict_link_passed", "strict_link_failed", "no_entrypoint", "unavailable"}
_DIGEST = re.compile(r"[0-9a-f]{64}")


def digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def _index(records: list[dict], field: str) -> dict[str, dict]:
    items = {}
    for row in records:
        key = row[field]
        if not isinstance(key, str) or not key.strip() or key in items:
            raise ValueError(f"invalid or duplicate {field}: {key!r}")
        items[key] = row
    if not items:
        raise ValueError(f"missing {field} records")
    return items


def _rate(value: Any, name: str) -> float:
    if type(value) not in {int, float} or not 0 <= value <= 1:
        raise ValueError(f"{name} must be a number between 0 and 1")
    return value


def _count(value: Any, name: str, *, positive: bool = False) -> int:
    if type(value) is not int or value < int(positive):
        raise ValueError(f"invalid {name}: {value!r}")
    return value


def _validate_cases(cases: dict[str, dict]) -> None:
    for key, row in cases.items():
        for field in ("target_sha256", "suite_sha256"):
            value = row[field]
            if not isinstance(value, str) or not _DIGEST.fullmatch(value):
                raise ValueError(f"{key} has an invalid {field}")
        for field in ("project", "stratum"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise ValueError(f"{key} must declare a {field}")
        _count(row["case_count"], f"{key} case count", positive=True)


def _validate_report(report: dict, plan: dict, cases: dict[str, dict], system: dict) -> dict[str, dict]:
    if report["schema"] != REPORT_SCHEMA or report["plan_sha256"] != digest(plan):
        raise ValueError("report is not bound to this benchmark plan")
    if report["system_revision"] != system["revision"]:
        raise ValueError(f"revision mismatch for {system['id']}")
    rows = _index(report["observations"], "case_id")
    if rows.keys() != cases.keys():
        missing = sorted(cases.keys() - rows.keys())
        extra = sorted(rows.keys() - cases.keys())
        raise ValueError(f"{system['id']} has unpaired cases (missing={missing}, extra={extra})")
    for key, row in rows.items():
        case = cases[key]
        for field in ("target_sha256", "suite_sha256"):
            if row[field] != case[field]:
                raise ValueError(f"{system['id']}/{key} has a different {field}")
        build = row["build_status"]
        if build not in BUILD_STATUSES:
            raise ValueError(f"{system['id']}/{key} has an unknown build status")
        counts = [_count(row[field], f"{key} {field}") for field in ("matched", "diverged", "unevaluable")]
        if sum(counts) != case["case_count"]:
            raise ValueError(f"{system['id']}/{key} observation counts do not match the plan")
        artifact = row.get("artifact_sha256")
        if build == "strict_link_passed":
            if not isinstance(artifact, str) or not _DIGEST.fullmatch(artifact):
                raise ValueError(f"{system['id']}/{key} lacks a digest for the strictly linked artifact")
        elif counts[0] or counts[1] or artifact is not None:
            raise ValueError(f"{system['id']}/{key} reports behavior without a strictly linked artifact")
        seconds = row["seconds"]
        if type(seconds) not in {int, float} or not math.isfinite(seconds) or seconds < 0:
            raise ValueError(f"{system['id']}/{key} has invalid elapsed time")
    return rows


def _passed(row: dict, case: dict) -> bool:
    return row["build_status"] == "strict_link_passed" and row["matched"] == case["case_count"]


def _project_outcomes(rows: dict[str, dict], cases: dict[str, dict]) -> dict[str, bool]:
    variants = defaultdict(list)
    for key, case in cases.items():
        variants[case["project"]].append(_passed(rows[key], case))
    return {project: all(outcomes) for project, outcomes in variants.items()}


def _sign_test(wins: int, losses: int) -> float:
    """One-sided exact sign test on independent discordant project pairs."""
    total = wins + losses
    numerator = sum(math.comb(total, count) for count in range(wins, total + 1))
    return numerator / (1 << total)


def compare(plan: dict, reports: list[dict]) -> dict:
    if plan["schema"] != PLAN_SCHEMA or plan["kind"] not in {"smoke", "comparative"}:
        raise ValueError("invalid benchmark plan schema or kind")
    if not isinstance(plan["scope"], str) or not plan["scope"].strip():
        raise ValueError("benchmark plan requires a named scope")
    systems = _index(plan["systems"], "id")
    if any(not isinstance(row["revision"], str) or not row["revision"].strip() for row in systems.values()):
        raise ValueError("freeze a revision for every benchmark system")
    candidate = plan["candidate"]
    if candidate not in systems or len(systems) < 2:
        raise ValueError("declare a candidate and at least one baseline")
    cases = _index(plan["cases"], "id")
    _validate_cases(cases)
    reports_by_id = _index(reports, "system")
    if reports_by_id.keys() != systems.keys():
        raise ValueError("supply exactly one report per declared system")
    observations = {
        name: _validate_report(reports_by_id[name], plan, cases, system)
        for name, system in systems.items()
    }
    outcomes = {name: _project_outcomes(rows, cases) for name, rows in observations.items()}
    num_projects = len(outcomes[candidate])
    strata = sorted({case["stratum"] for case in cases.values()})
    summary = {
        name: {
            "strict_builds": sum(row["build_status"] == "strict_link_passed" for row in rows.values()),
            "passing_projects": sum(outcomes[name].values()),
            "passed_variants": sum(_passed(rows[key], case) for key, case in cases.items()),
            "matched": sum(row["matched"] for row in rows.values()),
            "diverged": sum(row["diverged"] for row in rows.values()),
            "unevaluable": sum(row["unevaluable"] for row in rows.values()),
            "seconds": round(sum(row["seconds"] for row in rows.values()), 3),
            "by_stratum": {
                stratum: sum(
                    _passed(rows[key], case) for key, case in cases.items() if case["stratum"] == stratum
                )
                for stratum in strata
            },
        }
        for name, rows in observations.items()
    }

    comparisons = {}
    for name, baseline in outcomes.items():
        if name == candidate:
            continue
        wins = sum(outcomes[candidate][project] and not baseline[project] for project in baseline)
        losses = sum(baseline[project] and not outcomes[candidate][project] for project in baseline)
        comparisons[name] = {
            "wins": wins, "losses": losses, "ties": num_projects - wins - losses,
            "absolute_project_pass_rate_gain": (wins - losses) / num_projects,
            "p_one_sided": _sign_test(wins, losses),
        }

    blockers = ["public_smoke_fixture"] if plan["kind"] == "smoke" else []
    if plan["kind"] == "comparative":
        criteria = plan["criteria"]
        minimum_projects = _count(criteria["min_projects"], "minimum project count", positive=True)
        alpha = _rate(criteria["alpha"], "alpha")
        minimum_gain = _rate(criteria["min_gain"], "minimum pass-rate gain")
        max_unevaluable = _rate(criteria["max_unevaluable_rate"], "maximum unevaluable rate")
        if not 0 < alpha < 0.5 or minimum_gain == 0:
            raise ValueError("alpha must be in (0, 0.5) and minimum gain must be positive")
        if num_projects < minimum_projects:
            blockers.append("insufficient_independent_projects")
        input_count = sum(case["case_count"] for case in cases.values())
        if summary[candidate]["unevaluable"] / input_count > max_unevaluable:
            blockers.append("candidate_unevaluable_rate")
        for name, evidence in comparisons.items():
            if evidence["absolute_project_pass_rate_gain"] < minimum_gain or evidence["p_one_sided"] > alpha:
                blockers.append(f"superiority_not_established:{name}")
            for stratum in strata:
                if summary[candidate]["by_stratum"][stratum] < summary[name]["by_stratum"][stratum]:
                    blockers.append(f"stratum_regression:{name}:{stratum}")

    return {
        "scope": plan["scope"], "kind": plan["kind"], "plan_sha256": digest(plan),
        "candidate": candidate, "independent_projects": num_projects, "variants": len(cases),
        "planned_inputs_per_system": sum(case["case_count"] for case in cases.values()),
        "systems": summary, "paired_comparisons": comparisons,
        "meets_scoped_numerical_criteria": not blockers, "blockers": blockers,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--require-criteria", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = compare(
            json.loads(args.plan.read_text(encoding="utf-8")),
            [json.loads(path.read_text(encoding="utf-8")) for path in args.reports],
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f"invalid benchmark evidence: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(args.require_criteria and not result["meets_scoped_numerical_criteria"])


if __name__ == "__main__":
    raise SystemExit(main())
