from copy import deepcopy

import pytest

from benchmarks.reconstruction_bench.compare_quality import (
    PLAN_SCHEMA,
    REPORT_SCHEMA,
    compare,
    digest,
)


def _experiment(projects=8, variants=2, *, degraded=False, kind="comparative"):
    plan = {
        "schema": PLAN_SCHEMA, "kind": kind, "scope": "test corpus",
        "candidate": "candidate",
        "systems": [
            {"id": "candidate", "revision": "c"},
            {"id": "baseline", "revision": "b"},
        ],
        "criteria": {"min_projects": 8, "alpha": 0.05, "min_gain": 0.1, "max_unevaluable_rate": 0.05},
        "cases": [
            {
                "id": f"file-{project}-{variant}", "project": f"project-{project}",
                "stratum": f"variant-{variant}", "target_sha256": digest([project, variant]),
                "suite_sha256": digest([project, "inputs"]), "case_count": 2,
            }
            for project in range(projects)
            for variant in range(variants)
        ],
    }

    def report(system, revision, matched, *, unevaluable=0):
        return {
            "schema": REPORT_SCHEMA, "plan_sha256": digest(plan),
            "system": system, "system_revision": revision,
            "observations": [
                {
                    "case_id": case["id"], "target_sha256": case["target_sha256"],
                    "suite_sha256": case["suite_sha256"], "artifact_sha256": digest([case["id"], system]),
                    "build_status": "strict_link_passed",
                    "matched": matched, "diverged": 2 - matched - unevaluable,
                    "unevaluable": unevaluable, "seconds": 1.0,
                }
                for case in plan["cases"]
            ],
        }

    return plan, [report("candidate", "c", 0, unevaluable=2) if degraded else report("candidate", "c", 2),
                  report("baseline", "b", 1)]


def test_quality_uses_projects_as_independent_units():
    plan, reports = _experiment()
    result = compare(plan, reports)
    assert result["variants"] == 16
    assert result["independent_projects"] == 8
    assert result["paired_comparisons"]["baseline"]["p_one_sided"] == 1 / 256
    assert result["meets_scoped_numerical_criteria"]


def test_quality_cannot_claim_superiority_on_repeated_variants_or_a_smoke_plan():
    plan, reports = _experiment(projects=1, variants=20)
    result = compare(plan, reports)
    assert result["paired_comparisons"]["baseline"]["p_one_sided"] == 0.5
    assert "insufficient_independent_projects" in result["blockers"]
    plan, reports = _experiment(kind="smoke")
    assert compare(plan, reports)["blockers"] == ["public_smoke_fixture"]


def test_quality_retains_unevaluable_cases_and_counts_build_failures():
    plan, reports = _experiment(degraded=True)
    first = reports[0]["observations"][0]
    first.update(build_status="strict_link_failed", artifact_sha256=None)
    result = compare(plan, reports)
    assert result["systems"]["candidate"]["unevaluable"] == 32
    assert result["systems"]["candidate"]["strict_builds"] == 15
    assert "candidate_unevaluable_rate" in result["blockers"]


@pytest.mark.parametrize("defect", ["missing", "duplicate", "suite", "target", "revision", "counts", "plan"])
def test_quality_rejects_unpaired_or_inconsistent_reports(defect):
    plan, reports = _experiment()
    rows = reports[0]["observations"]
    if defect == "missing":
        rows.pop()
    elif defect == "duplicate":
        rows.append(deepcopy(rows[0]))
    elif defect == "suite":
        rows[0]["suite_sha256"] = digest("other suite")
    elif defect == "target":
        rows[0]["target_sha256"] = digest("other binary")
    elif defect == "revision":
        reports[0]["system_revision"] = "other revision"
    elif defect == "counts":
        rows[0]["unevaluable"] = 1
    elif defect == "plan":
        plan["criteria"]["min_gain"] = 0.2
    with pytest.raises(ValueError):
        compare(plan, reports)


def test_quality_reports_stratum_regressions_even_with_overall_improvement():
    plan, reports = _experiment(projects=12)
    for index in range(1, 14, 2):
        reports[0]["observations"][index].update(matched=1, diverged=1)
        reports[1]["observations"][index].update(matched=2, diverged=0)
    result = compare(plan, reports)
    assert result["paired_comparisons"]["baseline"]["absolute_project_pass_rate_gain"] > 0
    assert "stratum_regression:baseline:variant-1" in result["blockers"]
