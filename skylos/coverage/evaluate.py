"""Evaluate overall and refactor-aware new-code test coverage against thresholds."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from skylos.coverage.models import FileCoverage, ParsedCoverage, RefactorExemptions
from skylos.coverage.parsers import parse_coverage_reports
from skylos.coverage.refactor import detect_refactor_exemptions
from skylos.coverage.source import (
    CoverageScope,
    changed_lines_map,
    contains_changed_code,
    coverage_scope,
    load_changed_ranges,
)

DEFAULT_MIN_NEW_LINES = 20
_UNCOVERED_FILE_LIMIT = 20
_UNCOVERED_LINE_LIMIT = 25


def _pct(covered: int, total: int) -> float | None:
    if total <= 0:
        return None
    return round((covered / total) * 100.0, 2)


def _meets_threshold(covered: int, total: int, threshold: float) -> bool:
    numerator, denominator = Decimal(str(threshold)).as_integer_ratio()
    return covered * 100 * denominator >= total * numerator


def _top_uncovered_files(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(files, key=lambda row: (-row["uncovered_count"], row["file"]))[
        :_UNCOVERED_FILE_LIMIT
    ]


def _compute_overall(
    parsed: ParsedCoverage, scope: CoverageScope
) -> tuple[dict[str, Any], int]:
    covered = 0
    uncovered = 0
    excluded_files = 0
    uncovered_files = []
    for rel_path, file_cov in parsed.files.items():
        if not scope.includes(rel_path):
            continue
        if scope.excludes(rel_path):
            excluded_files += 1
            continue
        missed = sorted(line for line, hits in file_cov.lines.items() if hits <= 0)
        file_total = len(file_cov.lines)
        covered += file_total - len(missed)
        uncovered += len(missed)
        if missed:
            uncovered_files.append(
                {
                    "file": rel_path,
                    "covered": file_total - len(missed),
                    "total": file_total,
                    "uncovered_lines": missed[:_UNCOVERED_LINE_LIMIT],
                    "uncovered_count": len(missed),
                }
            )
    total = covered + uncovered
    return (
        {
            "covered": covered,
            "uncovered": uncovered,
            "total": total,
            "percent": _pct(covered, total),
            "uncovered_files": _top_uncovered_files(uncovered_files),
        },
        excluded_files,
    )


@dataclass
class _NewCodeTotals:
    raw_covered: int = 0
    raw_uncovered: int = 0
    eval_covered: int = 0
    eval_uncovered: int = 0
    exempted_exec: int = 0
    breakdown: dict[str, int] = field(default_factory=dict)
    uncovered_files: list[dict[str, Any]] = field(default_factory=list)
    untracked_changed: list[str] = field(default_factory=list)


def _score_changed_file(
    rel_path: str,
    file_cov: FileCoverage,
    lines: set[int],
    totals: _NewCodeTotals,
    *,
    exemptions: RefactorExemptions,
    refactor_aware: bool,
) -> None:
    file_cov_count = 0
    file_uncov_lines: list[int] = []
    file_exempt_count = 0

    for line_no in sorted(lines):
        hits = file_cov.lines.get(line_no)
        if hits is None:
            continue
        if hits > 0:
            totals.raw_covered += 1
        else:
            totals.raw_uncovered += 1
        reason = exemptions.reason_for(rel_path, line_no) if refactor_aware else None
        if reason is not None:
            totals.exempted_exec += 1
            file_exempt_count += 1
            totals.breakdown[reason] = totals.breakdown.get(reason, 0) + 1
            continue
        if hits > 0:
            totals.eval_covered += 1
            file_cov_count += 1
        else:
            totals.eval_uncovered += 1
            file_uncov_lines.append(line_no)

    if file_uncov_lines:
        totals.uncovered_files.append(
            {
                "file": rel_path,
                "covered": file_cov_count,
                "total": file_cov_count + len(file_uncov_lines),
                "uncovered_lines": file_uncov_lines[:_UNCOVERED_LINE_LIMIT],
                "uncovered_count": len(file_uncov_lines),
                "exempted_lines": file_exempt_count,
            }
        )


def _compute_new_code(
    parsed: ParsedCoverage,
    changed_lines: dict[str, set[int]],
    exemptions: RefactorExemptions,
    *,
    root: Path,
    base_ref: str,
    refactor_aware: bool,
    min_new_lines: int,
) -> dict[str, Any]:
    totals = _NewCodeTotals()
    for rel_path, lines in sorted(changed_lines.items()):
        file_cov = parsed.files.get(rel_path)
        if file_cov is None:
            remaining = lines.difference(exemptions.exempt_lines.get(rel_path, {}))
            if contains_changed_code(root, rel_path, remaining):
                totals.untracked_changed.append(rel_path)
            continue
        _score_changed_file(
            rel_path,
            file_cov,
            lines,
            totals,
            exemptions=exemptions,
            refactor_aware=refactor_aware,
        )

    eval_total = totals.eval_covered + totals.eval_uncovered
    raw_total = totals.raw_covered + totals.raw_uncovered
    return {
        "base_ref": base_ref,
        "refactor_aware": refactor_aware,
        "covered": totals.eval_covered,
        "uncovered": totals.eval_uncovered,
        "total": eval_total,
        "percent": _pct(totals.eval_covered, eval_total),
        "raw_covered": totals.raw_covered,
        "raw_uncovered": totals.raw_uncovered,
        "raw_total": raw_total,
        "raw_percent": _pct(totals.raw_covered, raw_total),
        "exempted_refactor_lines": totals.exempted_exec,
        "refactor_breakdown": dict(sorted(totals.breakdown.items())),
        "min_new_lines": min_new_lines,
        "below_min_new_lines": 0 < eval_total < min_new_lines,
        "uncovered_files": _top_uncovered_files(totals.uncovered_files),
        "untracked_changed_files": totals.untracked_changed[:_UNCOVERED_FILE_LIMIT],
        "untracked_changed_count": len(totals.untracked_changed),
    }


def _check_overall_threshold(
    overall: dict[str, Any], min_coverage: float | None
) -> str | None:
    if min_coverage is None or overall["total"] <= 0:
        return None
    pct = overall["covered"] / overall["total"] * 100
    if _meets_threshold(overall["covered"], overall["total"], min_coverage):
        return None
    return (
        f"Overall test coverage is {pct:.10g}% "
        f"({overall['covered']}/{overall['total']} lines), "
        f"below required {min_coverage:.10g}%"
    )


def _check_new_code_threshold(
    new_code: dict[str, Any] | None, min_new_coverage: float | None
) -> str | None:
    if min_new_coverage is None or new_code is None:
        return None
    if new_code["total"] <= 0 or new_code["below_min_new_lines"]:
        return None
    pct = new_code["covered"] / new_code["total"] * 100
    if _meets_threshold(new_code["covered"], new_code["total"], min_new_coverage):
        return None
    exempt = new_code["exempted_refactor_lines"]
    exempt_note = f"; {exempt} moved/refactor lines exempted" if exempt > 0 else ""
    return (
        f"New-code test coverage is {pct:.10g}% "
        f"({new_code['covered']}/{new_code['total']} lines{exempt_note}), "
        f"below required {min_new_coverage:.10g}%"
    )


def _evaluate_thresholds(
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    *,
    min_coverage: float | None,
    min_new_coverage: float | None,
) -> dict[str, str]:
    reasons = {
        "overall": _check_overall_threshold(overall, min_coverage),
        "new_code": _check_new_code_threshold(new_code, min_new_coverage),
    }
    return {key: reason for key, reason in reasons.items() if reason is not None}


def _format_new_code_summary(new_code: dict[str, Any]) -> str:
    exempt = new_code["exempted_refactor_lines"]
    if new_code["total"] <= 0 or new_code["percent"] is None:
        if exempt > 0:
            return f"new code: 0 new logic lines ({exempt} refactor lines exempted)"
        return "new code: 0 executable lines in diff"
    part = f"new code {new_code['percent']:.1f}% ({new_code['covered']}/{new_code['total']})"
    if exempt > 0:
        part += f", {exempt} refactor lines exempted"
    if new_code["below_min_new_lines"]:
        part += f" [below {new_code['min_new_lines']}-line gate floor]"
    return part


def _build_summary(
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    reasons: list[str],
    errors: list[str],
) -> str:
    if errors:
        return "; ".join(errors[:2])
    if reasons:
        return "; ".join(reasons)
    parts: list[str] = []
    if overall["percent"] is not None:
        parts.append(
            f"overall {overall['percent']:.1f}% ({overall['covered']}/{overall['total']})"
        )
    if new_code is not None:
        parts.append(_format_new_code_summary(new_code))
    return ", ".join(parts) or "no executable lines found in coverage report"


def _missing_report_payload(thresholds: dict[str, Any]) -> dict[str, Any]:
    err = (
        "Test coverage gate requires a coverage report; pass --coverage-report PATH "
        "or set [tool.skylos.test_coverage] reports"
    )
    return {
        "status": "incomplete",
        "complete": False,
        "formats": [],
        "report_files": [],
        "errors": [err],
        "unresolved_paths": [],
        "excluded_files_count": 0,
        "overall": {
            "covered": 0,
            "uncovered": 0,
            "total": 0,
            "percent": None,
            "uncovered_files": [],
        },
        "new_code": None,
        "thresholds": thresholds,
        "gate_reasons": [],
        "gate_failures": {},
        "summary": err,
    }


def _evaluate_new_code(
    parsed: ParsedCoverage,
    scope: CoverageScope,
    *,
    diff_base: str | None,
    changed_ranges: list[dict[str, Any]] | None,
    refactor_aware: bool,
    min_new_lines: int,
) -> dict[str, Any] | None:
    if not diff_base:
        return None
    try:
        ranges = load_changed_ranges(changed_ranges, scope.root, diff_base)
    except (ValueError, OSError) as exc:
        parsed.errors.append(str(exc))
        return None
    changed_lines = changed_lines_map(ranges, scope, parsed=parsed)
    exemptions = (
        detect_refactor_exemptions(scope.root, diff_base, changed_lines)
        if refactor_aware
        else RefactorExemptions()
    )
    return _compute_new_code(
        parsed,
        changed_lines,
        exemptions,
        root=scope.root,
        base_ref=diff_base,
        refactor_aware=refactor_aware,
        min_new_lines=max(0, int(min_new_lines)),
    )


def _build_coverage_payload(
    parsed: ParsedCoverage,
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    thresholds: dict[str, Any],
    *,
    excluded_files: int,
    failures: dict[str, str],
) -> dict[str, Any]:
    complete = not parsed.errors
    reasons = list(failures.values())
    return {
        "status": "incomplete" if not complete else ("fail" if reasons else "pass"),
        "complete": complete,
        "formats": parsed.formats,
        "report_files": parsed.report_files,
        "errors": parsed.errors,
        "unresolved_paths": parsed.unresolved_paths,
        "excluded_files_count": excluded_files,
        "overall": overall,
        "new_code": new_code,
        "thresholds": thresholds,
        "gate_reasons": reasons,
        "gate_failures": failures,
        "summary": _build_summary(overall, new_code, reasons, parsed.errors),
    }


def _check_evidence(
    parsed: ParsedCoverage,
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    *,
    excluded_files: int,
    thresholds: dict[str, Any],
    diff_base: str | None,
) -> None:
    if parsed.errors:
        return
    if (
        thresholds["min_coverage"] is not None
        and not overall["total"]
        and not excluded_files
    ):
        parsed.errors.append(
            "Coverage reports have no executable lines in the scan scope"
        )
    if thresholds["min_new_coverage"] is None:
        return
    if not diff_base:
        parsed.errors.append("New-code test coverage requires a Git comparison base")
    elif new_code and new_code["untracked_changed_count"]:
        total = new_code["untracked_changed_count"]
        sample = ", ".join(new_code["untracked_changed_files"][:5])
        if total > 5:
            sample += f" (+{total - 5} more)"
        parsed.errors.append(f"Coverage reports omit changed source files: {sample}")


def _evaluate_parsed_coverage(
    parsed: ParsedCoverage,
    scope: CoverageScope,
    thresholds: dict[str, Any],
    *,
    diff_base: str | None,
    changed_ranges: list[dict[str, Any]] | None,
    refactor_aware: bool,
) -> dict[str, Any]:
    overall, excluded_files = _compute_overall(parsed, scope)
    new_code = _evaluate_new_code(
        parsed,
        scope,
        diff_base=diff_base,
        changed_ranges=changed_ranges,
        refactor_aware=refactor_aware,
        min_new_lines=thresholds["min_new_lines"],
    )
    _check_evidence(
        parsed,
        overall,
        new_code,
        excluded_files=excluded_files,
        thresholds=thresholds,
        diff_base=diff_base,
    )
    failures = (
        _evaluate_thresholds(
            overall,
            new_code,
            min_coverage=thresholds["min_coverage"],
            min_new_coverage=thresholds["min_new_coverage"],
        )
        if not parsed.errors
        else {}
    )
    return _build_coverage_payload(
        parsed,
        overall,
        new_code,
        thresholds,
        excluded_files=excluded_files,
        failures=failures,
    )


def evaluate_test_coverage(
    report_paths: list[str | Path],
    project_root: str | Path,
    *,
    diff_base: str | None = None,
    changed_ranges: list[dict[str, Any]] | None = None,
    scan_paths: tuple[Path, ...] = (),
    exclude: tuple[str, ...] | list[str] = (),
    min_coverage: float | None = None,
    min_new_coverage: float | None = None,
    min_new_lines: int = DEFAULT_MIN_NEW_LINES,
    refactor_aware: bool = True,
) -> dict[str, Any]:
    """Evaluate reports resolved from project_root over the requested scan paths."""
    thresholds = {
        "min_coverage": min_coverage,
        "min_new_coverage": min_new_coverage,
        "min_new_lines": min_new_lines,
    }
    if not report_paths:
        return _missing_report_payload(thresholds)

    scope = coverage_scope(
        project_root,
        scan_paths=scan_paths,
        exclude=exclude,
        load_git_ranges=bool(diff_base and changed_ranges is None),
    )
    parsed = parse_coverage_reports(
        report_paths, scope.root, report_root=scope.report_root
    )
    return _evaluate_parsed_coverage(
        parsed,
        scope,
        thresholds,
        diff_base=diff_base,
        changed_ranges=changed_ranges,
        refactor_aware=refactor_aware,
    )
