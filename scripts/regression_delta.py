#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _load_json(path: str | Path) -> dict[str, Any]:
    workspace = Path.cwd().resolve()
    safe_path = _safe_workspace_json(path, workspace)
    if not safe_path.is_relative_to(workspace):
        raise ValueError(f"JSON path escapes workspace: {path}")
    return json.loads(safe_path.read_text(encoding="utf-8"))


def _safe_workspace_json(path: str | Path, workspace: Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute() or str(candidate) != candidate.name:
        raise ValueError(f"expected a workspace-local JSON filename, got: {path}")
    if candidate.suffix.lower() != ".json":
        raise ValueError(f"expected a .json file, got: {path}")

    safe_path = (workspace / candidate.name).resolve()
    if not safe_path.is_relative_to(workspace):
        raise ValueError(f"JSON path escapes workspace: {path}")
    return safe_path


def _case_failures(summary: dict[str, Any]) -> dict[str, set[tuple[str, ...]]]:
    failures_by_case: dict[str, set[tuple[str, ...]]] = {}
    for case in summary.get("cases", []) or []:
        case_id = str(case.get("id") or "")
        failures = case.get("failures", []) or []
        if not case_id or not failures:
            continue

        keys = failures_by_case.setdefault(case_id, set())
        for failure in failures:
            keys.add(
                (
                    str(failure.get("failure_type") or "expectation"),
                    str(failure.get("category") or ""),
                    str(failure.get("mode") or ""),
                    str(failure.get("expected") or ""),
                )
            )
    return failures_by_case


def _new_failures(
    base: dict[str, Any], head: dict[str, Any]
) -> dict[str, set[tuple[str, ...]]]:
    base_failures = _case_failures(base)
    head_failures = _case_failures(head)

    new: dict[str, set[tuple[str, ...]]] = {}
    for case_id, failures in head_failures.items():
        added = failures - base_failures.get(case_id, set())
        if added:
            new[case_id] = added
    return new


def _failure_count(summary: dict[str, Any]) -> int:
    return int(summary.get("failure_count") or 0)


def _score(summary: dict[str, Any], key: str) -> float:
    scores = summary.get("scores", {}) or {}
    return float(scores.get(key) or 0.0)


def _taxonomy_scores(summary: dict[str, Any]) -> dict[str, float]:
    taxonomy = summary.get("taxonomy", {}) or {}
    return {
        str(name): float((bucket or {}).get("weighted_score") or 0.0)
        for name, bucket in taxonomy.items()
    }


def _security_scorecard_scores(summary: dict[str, Any]) -> dict[str, float]:
    scorecard = summary.get("security_scorecard", {}) or {}
    return {
        str(name): float((bucket or {}).get("weighted_score") or 0.0)
        for name, bucket in scorecard.items()
    }


def _metric(summary: dict[str, Any], key: str) -> float:
    value = summary.get(key)
    if value is None:
        return 0.0
    return float(value or 0.0)


def _append_failure_count_regression(
    lines: list[str], base: dict[str, Any], head: dict[str, Any]
) -> bool:
    if _failure_count(head) <= _failure_count(base):
        return False
    lines.append(
        f"Regression: failure count increased "
        f"{_failure_count(base)} -> {_failure_count(head)}."
    )
    return True


def _append_score_regressions(
    lines: list[str], scores: list[tuple[str, float, float]]
) -> bool:
    failed = False
    for label, base_value, head_value in scores:
        if head_value < base_value:
            failed = True
            lines.append(f"Regression: {label} dropped {base_value} -> {head_value}.")
    return failed


def _append_agent_review_security_regressions(
    lines: list[str], base: dict[str, Any], head: dict[str, Any]
) -> bool:
    failed = False
    head_security = _security_scorecard_scores(head)
    for label, base_value in sorted(_security_scorecard_scores(base).items()):
        if label not in head_security:
            continue
        head_value = head_security[label]
        if head_value < base_value:
            failed = True
            lines.append(
                f"Regression: security class '{label}' score dropped "
                f"{base_value} -> {head_value}."
            )
    return failed


def _append_agent_review_new_failures(
    lines: list[str], base: dict[str, Any], head: dict[str, Any]
) -> bool:
    added = _new_failures(base, head)
    if not added:
        return False

    lines.append("Regression: new failing agent-review expectations:")
    for case_id, failures in sorted(added.items()):
        for failure in sorted(failures):
            failure_type, category, mode, expected = failure
            lines.append(f"- {case_id}: {failure_type} {mode} {category} -> {expected}")
    return True


def _append_agent_review_warnings(
    lines: list[str],
    *,
    base_tokens: float,
    head_tokens: float,
    base_elapsed: float,
    head_elapsed: float,
) -> None:
    if base_tokens and head_tokens > base_tokens * 1.15:
        lines.append(
            f"Warning: avg tokens/case increased more than 15% "
            f"{base_tokens} -> {head_tokens}."
        )

    if base_elapsed and head_elapsed > base_elapsed * 1.25:
        lines.append(
            f"Warning: total elapsed time increased more than 25% "
            f"{base_elapsed} -> {head_elapsed}."
        )


def compare_corpus(
    base: dict[str, Any], head: dict[str, Any]
) -> tuple[bool, list[str]]:
    lines = [
        "# Corpus Guard Regression Delta",
        "",
        f"Base failures: {_failure_count(base)}",
        f"Head failures: {_failure_count(head)}",
    ]
    failed = False

    if _failure_count(head) > _failure_count(base):
        failed = True
        lines.append(
            f"Regression: failure count increased "
            f"{_failure_count(base)} -> {_failure_count(head)}."
        )

    added = _new_failures(base, head)
    if added:
        failed = True
        lines.append("Regression: new failing corpus expectations:")
        for case_id, failures in sorted(added.items()):
            for failure in sorted(failures):
                _, category, mode, expected = failure
                lines.append(f"- {case_id}: {mode} {category} -> {expected}")

    if not failed:
        lines.append("No corpus regression detected.")

    return not failed, lines


def compare_agent_review(
    base: dict[str, Any], head: dict[str, Any]
) -> tuple[bool, list[str]]:
    base_score = _score(base, "overall_score")
    head_score = _score(head, "overall_score")
    base_recall = _score(base, "recall")
    head_recall = _score(head, "recall")
    base_absence = _score(base, "absence_guard")
    head_absence = _score(head, "absence_guard")
    base_tokens = _metric(base, "avg_tokens_per_case")
    head_tokens = _metric(head, "avg_tokens_per_case")
    base_elapsed = _metric(base, "total_elapsed_seconds")
    head_elapsed = _metric(head, "total_elapsed_seconds")
    lines = [
        "# Agent Review Benchmark Regression Delta",
        "",
        f"Base failures: {_failure_count(base)}",
        f"Head failures: {_failure_count(head)}",
        f"Base overall score: {base_score}",
        f"Head overall score: {head_score}",
        f"Base recall: {base_recall}",
        f"Head recall: {head_recall}",
        f"Base absence guard: {base_absence}",
        f"Head absence guard: {head_absence}",
        f"Base avg tokens/case: {base_tokens}",
        f"Head avg tokens/case: {head_tokens}",
    ]
    failed = any(
        (
            _append_failure_count_regression(lines, base, head),
            _append_score_regressions(
                lines,
                [
                    ("overall score", base_score, head_score),
                    ("recall", base_recall, head_recall),
                    ("absence guard", base_absence, head_absence),
                ],
            ),
            _append_agent_review_security_regressions(lines, base, head),
            _append_agent_review_new_failures(lines, base, head),
        )
    )

    _append_agent_review_warnings(
        lines,
        base_tokens=base_tokens,
        head_tokens=head_tokens,
        base_elapsed=base_elapsed,
        head_elapsed=head_elapsed,
    )

    if not failed:
        lines.append("No agent-review benchmark regression detected.")

    return not failed, lines


def compare_quality(
    base: dict[str, Any], head: dict[str, Any]
) -> tuple[bool, list[str]]:
    base_score = _score(base, "overall_score")
    head_score = _score(head, "overall_score")
    lines = [
        "# Quality Benchmark Regression Delta",
        "",
        f"Base failures: {_failure_count(base)}",
        f"Head failures: {_failure_count(head)}",
        f"Base overall score: {base_score}",
        f"Head overall score: {head_score}",
    ]
    failed = False

    if _failure_count(head) > _failure_count(base):
        failed = True
        lines.append(
            f"Regression: failure count increased "
            f"{_failure_count(base)} -> {_failure_count(head)}."
        )

    if head_score < base_score:
        failed = True
        lines.append(f"Regression: overall score dropped {base_score} -> {head_score}.")

    base_taxonomy = _taxonomy_scores(base)
    head_taxonomy = _taxonomy_scores(head)
    for label, base_value in sorted(base_taxonomy.items()):
        if label not in head_taxonomy:
            continue
        head_value = head_taxonomy[label]
        if head_value < base_value:
            failed = True
            lines.append(
                f"Regression: taxonomy '{label}' score dropped "
                f"{base_value} -> {head_value}."
            )

    added = _new_failures(base, head)
    if added:
        failed = True
        lines.append("Regression: new failing quality benchmark expectations:")
        for case_id, failures in sorted(added.items()):
            for failure in sorted(failures):
                failure_type, category, mode, expected = failure
                lines.append(
                    f"- {case_id}: {failure_type} {mode} {category} -> {expected}"
                )

    if not failed:
        lines.append("No quality benchmark regression detected.")

    return not failed, lines


_COUNTS = ("true_positives", "false_positives", "false_negatives", "true_negatives")
_MODES = {"dead_code": ("unused", "used"), "security": ("present", "absent")}


def _failure_identity(failure, case_id, kind, strict):
    missed, unexpected = _MODES[kind]
    mode = failure["mode"]
    category = failure["category"] if kind == "security" else ""
    expected = failure["expected"]
    found = failure["found"]
    if (
        failure["case_id"] != case_id
        or not isinstance(expected, (str, dict))
        or not expected
        or not isinstance(found, list)
        or not all(isinstance(item, str) and item for item in found)
    ):
        raise ValueError(f"invalid failure for {case_id}")
    failure_type = failure["failure_type"]
    if (failure_type, mode) == ("budget", "max_seconds"):
        found = []  # The elapsed time varies between runs.
    elif (failure_type, mode) == ("unlabeled", "strict_labels") and strict:
        if len(found) != 1:
            raise ValueError(f"invalid unlabeled finding for {case_id}")
    elif (
        failure_type != "expectation"
        or mode not in (missed, unexpected)
        or bool(found) != (mode == unexpected)
    ):
        raise ValueError(f"invalid failure mode for {case_id}")
    key = json.dumps([failure_type, category, mode, expected], sort_keys=True)
    return mode, key, found


def _failure_keys(case, kind, strict):
    """Count failed expectations and individual matches, including duplicates."""
    missed, unexpected = _MODES[kind]
    keys = Counter()
    modes = Counter()
    for failure in case["failures"]:
        mode, key, found = _failure_identity(failure, case["id"], kind, strict)
        modes[mode] += 1
        keys[key] += 1
        keys.update(f"{key} matched {item}" for item in found)
    if (
        modes[missed] != case["false_negatives"]
        or modes[unexpected] + modes["strict_labels"] != case["false_positives"]
    ):
        raise ValueError(f"failure counts disagree for {case['id']}")
    if strict:
        count = case["unlabeled_finding_count"]
        if type(count) is not int or count != modes["strict_labels"]:
            raise ValueError(f"incomplete strict labels for {case['id']}")
        if "unlabeled_findings" in case:
            # The runner keeps a bounded sample even when more items were scored.
            extras = case["unlabeled_findings"]
            if not isinstance(extras, list) or len(extras) > count:
                raise ValueError(f"inconsistent unlabeled count for {case['id']}")
    return keys, modes["strict_labels"]


def _check_summary(summary, kind, cases):
    if not isinstance(cases, list) or not cases:
        raise ValueError("no cases")
    if not isinstance(summary["scanner"], str) or not summary["scanner"].strip():
        raise ValueError("missing scanner identity")
    if summary.get("metrics_scoped_to_scored_cases", True) is not True:
        raise ValueError("metrics are not scoped to scored cases")
    if kind == "dead_code" and type(summary["strict_labels"]) is not bool:
        raise ValueError("missing strict label setting")
    if kind == "security" and "strict_labels" in summary:
        raise ValueError("expected security summary")
    required = {
        "analysis_status": "complete",
        "case_count": len(cases),
        "scored_case_count": len(cases),
        "unscored_case_count": 0,
        "skipped_case_count": 0,
        "skipped_cases": [],
        "failure_count": sum(len(c["failures"]) for c in cases),
        "pass_count": sum(not c["failures"] for c in cases),
        "counts": {k: sum(c[k] for c in cases) for k in _COUNTS},
    }
    # JSON booleans and floats can compare equal to integer totals in Python.
    for key, expected in required.items():
        if type(summary[key]) is not type(expected) or summary[key] != expected:
            raise ValueError(f"incomplete or inconsistent {kind} summary ({key})")
    if any(type(summary["counts"][key]) is not int for key in _COUNTS):
        raise ValueError(f"invalid aggregate counts in {kind} summary")


def _scored_cases(summary, kind):
    cases = summary["cases"]
    _check_summary(summary, kind, cases)
    indexed = {}
    wrong_field = "findings_by_kind" if kind == "security" else "findings_by_category"
    for case in cases:
        name = case["id"]
        if not isinstance(name, str) or not name.strip() or name in indexed:
            raise ValueError(f"invalid or duplicate case {name}")
        if (
            wrong_field in case
            or case["analysis_status"] != "complete"
            or case["scored"] is not True
            or case["analysis_issues"] != []
            or not isinstance(case["failures"], list)
            or any(type(case[k]) is not int or case[k] < 0 for k in _COUNTS)
        ):
            raise ValueError(f"invalid or incomplete case {name}")
        keys, unlabeled = _failure_keys(case, kind, summary.get("strict_labels"))
        # Strict extras are false positives but are not negative labels.
        labels = (
            case["true_positives"] + case["false_negatives"],
            case["true_negatives"] + case["false_positives"] - unlabeled,
        )
        if not any(labels):
            raise ValueError(f"no scored labels for {name}")
        digest = case["expectation_digest"]
        if not isinstance(digest, str) or not digest.strip():
            raise ValueError(f"missing expectation digest for {name}")
        indexed[name] = (labels, keys, case.get("symbol_identity"), digest)
    return indexed


def compare_scored(kind, base, head):
    try:
        before = _scored_cases(base, kind)
        after = _scored_cases(head, kind)
        if base["scanner"] != head["scanner"] or (
            kind == "dead_code" and base["strict_labels"] != head["strict_labels"]
        ):
            raise ValueError("scanner or strict label setting changed")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return False, [f"Cannot compare {kind} summaries. {exc}"]
    lines = [
        f"Case set changed for {name}" for name in sorted(before.keys() ^ after.keys())
    ]
    for name in sorted(before.keys() & after.keys()):
        labels, failures, identity, digest = before[name]
        current, remaining, new_identity, new_digest = after[name]
        if digest != new_digest or labels != current or identity != new_identity:
            lines.append(f"Changed labels or symbol identity for {name}")
        for key, count in sorted((remaining - failures).items()):
            lines.append(f"Regression in {name} (+{count}) {key}")
    return not lines, lines or [
        f"No {kind} regression detected in {len(before)} cases."
    ]


def compare(
    kind: str, base: dict[str, Any], head: dict[str, Any]
) -> tuple[bool, list[str]]:
    if kind in _MODES:
        return compare_scored(kind, base, head)
    if kind == "agent_review":
        return compare_agent_review(base, head)
    if kind == "corpus":
        return compare_corpus(base, head)
    if kind == "quality":
        return compare_quality(base, head)
    raise ValueError(f"unsupported regression delta kind: {kind}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare base and head benchmark JSON outputs for regressions."
    )
    parser.add_argument(
        "--kind", choices=("agent_review", "corpus", "quality", *_MODES), required=True
    )
    parser.add_argument("--base", required=True, help="Base branch JSON summary.")
    parser.add_argument("--head", required=True, help="Head branch JSON summary.")
    args = parser.parse_args()

    passed, lines = compare(args.kind, _load_json(args.base), _load_json(args.head))
    print("\n".join(lines))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
