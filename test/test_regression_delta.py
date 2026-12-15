import json
import sys
from pathlib import Path

import pytest

from scripts.regression_delta import _safe_workspace_json, compare, main


def _corpus_summary(failures=None):
    failures = failures or {}
    return {
        "failure_count": sum(len(items) for items in failures.values()),
        "cases": [
            {
                "id": case_id,
                "failures": [
                    {
                        "category": category,
                        "mode": mode,
                        "expected": expected,
                        "found": ["actual"],
                    }
                    for category, mode, expected in items
                ],
            }
            for case_id, items in failures.items()
        ],
    }


def _quality_summary(
    *,
    failure_count=0,
    overall_score=100.0,
    taxonomy=None,
    failures=None,
):
    failures = failures or {}
    taxonomy = taxonomy or {"precision_guard": 100.0, "maintainability": 100.0}
    return {
        "failure_count": failure_count
        or sum(len(items) for items in failures.values()),
        "scores": {"overall_score": overall_score},
        "taxonomy": {
            label: {"weighted_score": score} for label, score in taxonomy.items()
        },
        "cases": [
            {
                "id": case_id,
                "failures": [
                    {
                        "failure_type": failure_type,
                        "category": category,
                        "mode": mode,
                        "expected": expected,
                        "found": ["actual"],
                    }
                    for failure_type, category, mode, expected in items
                ],
            }
            for case_id, items in failures.items()
        ],
    }


def _agent_review_summary(
    *,
    failure_count=0,
    overall_score=100.0,
    recall=1.0,
    absence_guard=1.0,
    avg_tokens_per_case=1000.0,
    total_elapsed_seconds=10.0,
    security_scorecard=None,
    failures=None,
):
    failures = failures or {}
    security_scorecard = security_scorecard or {"sql_injection": 100.0}
    return {
        "failure_count": failure_count
        or sum(len(items) for items in failures.values()),
        "avg_tokens_per_case": avg_tokens_per_case,
        "total_elapsed_seconds": total_elapsed_seconds,
        "scores": {
            "overall_score": overall_score,
            "recall": recall,
            "absence_guard": absence_guard,
        },
        "security_scorecard": {
            label: {"weighted_score": score}
            for label, score in security_scorecard.items()
        },
        "cases": [
            {
                "id": case_id,
                "failures": [
                    {
                        "failure_type": failure_type,
                        "category": category,
                        "mode": mode,
                        "expected": expected,
                        "found": ["actual"],
                    }
                    for failure_type, category, mode, expected in items
                ],
            }
            for case_id, items in failures.items()
        ],
    }


def test_corpus_no_change_passes():
    summary = _corpus_summary({"known-case": [("quality", "present", "SKY-Q301")]})

    passed, lines = compare("corpus", summary, summary)

    assert passed is True
    assert "No corpus regression detected." in lines


def test_corpus_new_failure_fails():
    base = _corpus_summary()
    head = _corpus_summary({"new-case": [("unused_functions", "absent", "handler")]})

    passed, lines = compare("corpus", base, head)

    assert passed is False
    assert any("failure count increased" in line for line in lines)
    assert any("new-case" in line for line in lines)


def test_corpus_removed_failure_passes():
    base = _corpus_summary({"known-case": [("unused_functions", "absent", "handler")]})
    head = _corpus_summary()

    passed, lines = compare("corpus", base, head)

    assert passed is True
    assert "No corpus regression detected." in lines


def test_quality_failure_count_increase_fails():
    base = _quality_summary(failure_count=0)
    head = _quality_summary(
        failures={"quality-case": [("expectation", "quality", "present", "SKY-L006")]}
    )

    passed, lines = compare("quality", base, head)

    assert passed is False
    assert any("failure count increased" in line for line in lines)
    assert any("quality-case" in line for line in lines)


def test_quality_overall_score_drop_fails():
    base = _quality_summary(overall_score=100.0)
    head = _quality_summary(overall_score=99.0)

    passed, lines = compare("quality", base, head)

    assert passed is False
    assert any("overall score dropped" in line for line in lines)


def test_quality_taxonomy_score_drop_fails():
    base = _quality_summary(taxonomy={"precision_guard": 100.0})
    head = _quality_summary(taxonomy={"precision_guard": 95.0})

    passed, lines = compare("quality", base, head)

    assert passed is False
    assert any("taxonomy 'precision_guard' score dropped" in line for line in lines)


def test_quality_score_improvement_passes():
    base = _quality_summary(overall_score=95.0, taxonomy={"precision_guard": 95.0})
    head = _quality_summary(overall_score=100.0, taxonomy={"precision_guard": 100.0})

    passed, lines = compare("quality", base, head)

    assert passed is True
    assert "No quality benchmark regression detected." in lines


def test_agent_review_no_regression_passes_with_token_warning():
    base = _agent_review_summary(avg_tokens_per_case=1000.0)
    head = _agent_review_summary(avg_tokens_per_case=1200.0)

    passed, lines = compare("agent_review", base, head)

    assert passed is True
    assert "No agent-review benchmark regression detected." in lines
    assert any("avg tokens/case increased more than 15%" in line for line in lines)


def test_agent_review_score_drop_fails():
    base = _agent_review_summary(overall_score=100.0)
    head = _agent_review_summary(overall_score=95.0)

    passed, lines = compare("agent_review", base, head)

    assert passed is False
    assert any("overall score dropped" in line for line in lines)


def test_agent_review_new_failure_fails():
    base = _agent_review_summary()
    head = _agent_review_summary(
        failures={"repo-clean-service": [("expectation", "security", "absent", "x")]}
    )

    passed, lines = compare("agent_review", base, head)

    assert passed is False
    assert any("new failing agent-review expectations" in line for line in lines)
    assert any("repo-clean-service" in line for line in lines)


def test_agent_review_security_score_drop_fails():
    base = _agent_review_summary(security_scorecard={"sql_injection": 100.0})
    head = _agent_review_summary(security_scorecard={"sql_injection": 80.0})

    passed, lines = compare("agent_review", base, head)

    assert passed is False
    assert any("security class 'sql_injection' score dropped" in line for line in lines)


def test_json_inputs_must_be_workspace_local_filenames():
    workspace = Path.cwd().resolve()

    assert _safe_workspace_json("head.json", workspace).name == "head.json"

    with pytest.raises(ValueError, match="workspace-local"):
        _safe_workspace_json("../head.json", workspace)

    with pytest.raises(ValueError, match=".json"):
        _safe_workspace_json("head.txt", workspace)


def _case(kind, name, *, missed=(), unexpected=(), extra=()):
    positive, negative = (
        ("unused", "used") if kind == "dead_code" else ("present", "absent")
    )
    failures = [
        {
            "case_id": name,
            "category": "checks",
            "failure_type": "expectation",
            "mode": mode,
            "expected": label,
            "found": matches,
        }
        for mode, items in (
            (positive, [(x, []) for x in missed]),
            (negative, unexpected),
        )
        for label, matches in items
    ]
    failures.extend(
        {
            "case_id": name,
            "failure_type": "unlabeled",
            "mode": "strict_labels",
            "expected": "explicit unused/used label",
            "found": [x],
        }
        for x in extra
    )
    return {
        "id": name,
        "analysis_status": "complete",
        "analysis_issues": [],
        "scored": True,
        "expectation_digest": "labels-for-" + name,
        "failures": failures,
        "true_positives": 3 - len(missed),
        "false_negatives": len(missed),
        "true_negatives": 3 - len(unexpected),
        "false_positives": len(unexpected) + len(extra),
        "unlabeled_finding_count": len(extra),
    }


def _summary(kind, *cases):
    return dict(
        scanner="skylos",
        analysis_status="complete",
        cases=list(cases),
        case_count=len(cases),
        scored_case_count=len(cases),
        unscored_case_count=0,
        skipped_case_count=0,
        skipped_cases=[],
        failure_count=sum(len(case["failures"]) for case in cases),
        pass_count=sum(not case["failures"] for case in cases),
        counts={
            key: sum(case[key] for case in cases)
            for key in (
                "true_positives",
                "false_positives",
                "false_negatives",
                "true_negatives",
            )
        },
        **({"strict_labels": True} if kind == "dead_code" else {}),
    )


@pytest.mark.parametrize("kind", ["dead_code", "security"])
@pytest.mark.parametrize("mode", ["missed", "unexpected"])
def test_new_case_failure_despite_better_totals(
    kind, mode, tmp_path, monkeypatch, capsys
):
    def broken(name, count):
        labels = ["one", "two"][:count]
        values = labels if mode == "missed" else [(x, [x]) for x in labels]
        return _case(kind, name, **{mode: values})

    monkeypatch.chdir(tmp_path)
    before = _summary(kind, broken("old", 2), _case(kind, "new"))
    after = _summary(kind, broken("new", 1), _case(kind, "old"))
    for name, report in [("base", before), ("head", after)]:
        Path(f"{name}.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        ["delta", "--kind", kind, "--base", "base.json", "--head", "head.json"],
    )
    assert main() == 1
    assert "Regression in new" in capsys.readouterr().out
    improved = _summary(kind, _case(kind, "new"), broken("old", 1))
    assert compare(kind, before, improved)[0]


def test_failure_identity_and_multiplicity_within_one_case():
    def report(*labels):
        return _summary("security", _case("security", "a", missed=labels))

    expected = {"rule_id": "SKY-D001", "file": "a", "start_line": 1, "end_line": 3}
    base = report(expected, "other")
    reordered = report("other", dict(reversed(expected.items())))
    assert compare("security", base, reordered)[0]
    assert not compare("security", base, report(expected, expected))[0]
    assert not compare("security", base, report({**expected, "file": "b"}))[0]


@pytest.mark.parametrize("unlabeled", [True, False])
def test_changed_matches_fail_and_removed_matches_pass(unlabeled):
    def report(*items):
        opts = (
            {"extra": items} if unlabeled else {"unexpected": [("label", list(items))]}
        )
        return _summary("dead_code", _case("dead_code", "a", **opts))

    base = report("one", "two")
    assert compare("dead_code", base, report("one"))[0]
    assert not compare("dead_code", base, report("three"))[0]


def test_incomplete_or_incomparable_summaries_rejected():
    a = _case("security", "a")
    b = _case("security", "b")
    base = _summary("security", a, b)
    for bad in (
        {},
        _summary("security"),
        _summary("security", a),
        _summary("security", a, a),
        _summary("security", {**a, "scored": False}, b),
        _summary("security", {**a, "expectation_digest": "different"}, b),
        _summary("security", {**a, "true_positives": 2}, {**b, "true_positives": 4}),
        _summary("security", {**a, "true_negatives": 2}, b),
        {**base, "analysis_status": "incomplete"},
        {**base, "skipped_case_count": 1},
        {**base, "scored_case_count": 1},
        {**base, "failure_count": 1},
        {**base, "counts": {}},
    ):
        assert not compare("security", base, bad)[0]
        assert not compare("security", bad, base)[0]


@pytest.mark.parametrize("kind", ["dead_code", "security"])
def test_comparison_rejects_swapped_passing_labels(kind, tmp_path, monkeypatch):
    from skylos.benchmarks import dead_code, security

    runner = dead_code if kind == "dead_code" else security
    (tmp_path / "case").mkdir()
    (tmp_path / "case" / "example.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "_scan_case_with_scanner",
        lambda *args, **kwargs: {
            "analysis_summary": {"total_files": 1, "analysis_error_count": 0},
            "analysis_errors": [],
        },
    )

    def report(name):
        expect = (
            {"used": [{"kind": "function", "file": "example.py", "symbol": name}]}
            if kind == "dead_code"
            else {"absent": {"danger": [name]}}
        )
        case = runner.run_case(
            {"id": "example", "path": "case", "expect": expect},
            tmp_path / "manifest.json",
        )
        assert case["true_negatives"] == 1
        return _summary(kind, case)

    before = report("first")
    assert compare(kind, before, before)[0]
    assert not compare(kind, before, report("second"))[0]


@pytest.mark.parametrize("kind", ["dead_code", "security"])
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("case_count", True),
        ("scored_case_count", 1.0),
        ("unscored_case_count", False),
        ("skipped_case_count", False),
        ("pass_count", 1.0),
        ("failure_count", False),
        ("scanner", None),
        ("scanner", " "),
        ("metrics_scoped_to_scored_cases", False),
    ],
)
def test_invalid_summary_rejected_even_when_both_sides_match(kind, key, value):
    report = _summary(kind, _case(kind, "one"))
    report[key] = value
    assert not compare(kind, report, report)[0]


@pytest.mark.parametrize("kind", ["dead_code", "security"])
def test_exact_aggregate_counts_and_nonblank_case_identity(kind):
    case = _case(kind, "one")
    base = _summary(kind, case)
    current = _summary(kind, case)
    current["metrics_scoped_to_scored_cases"] = True
    assert compare(kind, base, current)[0]
    current["counts"]["false_negatives"] = False
    assert not compare(kind, base, current)[0]
    assert not compare(kind, current, base)[0]
    invalid = _summary(kind, {**case, "expectation_digest": " "})
    assert not compare(kind, invalid, invalid)[0]


@pytest.mark.parametrize(
    "changes", [{"unlabeled_finding_count": False}, {"unlabeled_findings": ["extra"]}]
)
def test_strict_label_coverage_matches_reported_count(changes):
    case = _case("dead_code", "one")
    base = _summary("dead_code", case)
    other = _summary("dead_code", {**case, **changes})
    assert not compare("dead_code", base, other)[0]
    assert not compare("dead_code", other, base)[0]


@pytest.mark.parametrize(
    ("kind", "wrong_field"),
    [("security", "findings_by_kind"), ("dead_code", "findings_by_category")],
)
def test_case_from_other_benchmark_does_not_pass_with_equal_totals(kind, wrong_field):
    case = {**_case(kind, "one"), wrong_field: {}}
    report = _summary(kind, case)
    assert not compare(kind, report, report)[0]


def test_strict_label_sample_can_be_shorter_than_the_total():
    extra = [f"example{i}" for i in range(51)]
    case = _case("dead_code", "one", extra=extra)
    case["unlabeled_findings"] = extra[:50]
    report = _summary("dead_code", case)
    assert compare("dead_code", report, report)[0]
