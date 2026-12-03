"""Evaluate overall and refactor-aware new-code duplication against thresholds."""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass, field
from decimal import Decimal
from itertools import islice
from pathlib import Path
from typing import Any

from skylos.coverage.models import RefactorExemptions
from skylos.coverage.source import (
    CoverageScope,
    coverage_scope,
    load_changed_ranges,
)
from skylos.duplication.baseline import refactor_exemptions_for_duplication
from skylos.duplication.discovery import DiscoveryOptions, collect_tokenized_files
from skylos.duplication.matcher import find_duplicates
from skylos.duplication.models import (
    DuplicateBlock,
    DuplicationLimitExceeded,
    DuplicationMatchResult,
    TokenizedFile,
)

DEFAULT_MIN_LINES = 10
DEFAULT_MIN_TOKENS = 50
DEFAULT_MIN_NEW_LINES = 20
_REPORT_FILE_LIMIT = 20
_REPORT_BLOCK_LIMIT = 25
_REPORT_LINE_LIMIT = 25


@dataclass(frozen=True)
class DuplicationOptions:
    """Tuning knobs for copy-paste detection and new-code duplication gating."""

    include_tests: bool = False
    min_lines: int = DEFAULT_MIN_LINES
    min_tokens: int = DEFAULT_MIN_TOKENS
    min_new_lines: int = DEFAULT_MIN_NEW_LINES
    ignore_identifiers: bool = False
    ignore_literals: bool = False
    refactor_aware: bool = True
    discovery: DiscoveryOptions = field(default_factory=DiscoveryOptions)


def _pct(duplicated: int, total: int) -> float | None:
    if total <= 0:
        return None
    return round((duplicated / total) * 100.0, 2)


def _exceeds_max_percent(duplicated: int, total: int, max_percent: float) -> bool:
    """Compare duplication ratio against max_percent before display rounding."""
    numerator, denominator = Decimal(str(max_percent)).as_integer_ratio()
    return total > 0 and duplicated * 100 * denominator > total * numerator


def _changed_lines_for_tokenized(
    ranges: list[dict[str, Any]],
    scope: CoverageScope,
    by_path: dict[str, TokenizedFile],
) -> dict[str, set[int]]:
    from skylos.coverage.source import _parse_range_entry

    by_file: dict[str, set[int]] = {}
    for entry in ranges:
        parsed = _parse_range_entry(entry)
        if parsed is None:
            continue
        rel, start, end = parsed
        tok_file = by_path.get(rel)
        if tok_file is None or start < 1 or end < start or not scope.includes(rel):
            continue
        matched = {line for line in tok_file.meaningful_lines if start <= line <= end}
        if matched:
            by_file.setdefault(rel, set()).update(matched)
    return by_file


def _duplicated_file_entries(
    by_path: dict[str, TokenizedFile], dup_lines: dict[str, set[int]]
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for rel, lines in dup_lines.items():
        tok_file = by_path.get(rel)
        if tok_file is None or not lines:
            continue
        sorted_lines = sorted(lines)
        total = len(tok_file.meaningful_lines)
        entries.append(
            {
                "file": rel,
                "duplicated_lines": len(sorted_lines),
                "total_lines": total,
                "percent": _pct(len(sorted_lines), total),
                "lines": sorted_lines[:_REPORT_LINE_LIMIT],
            }
        )
    entries.sort(key=lambda item: (-item["duplicated_lines"], item["file"]))
    return entries[:_REPORT_FILE_LIMIT]


def _compute_overall(
    files: list[TokenizedFile],
    by_path: dict[str, TokenizedFile],
    dup_lines: dict[str, set[int]],
) -> dict[str, Any]:
    total_lines = sum(len(item.meaningful_lines) for item in files)
    duplicated_count = sum(len(lines) for lines in dup_lines.values())
    return {
        "files_analyzed": len(files),
        "total_lines": total_lines,
        "duplicated_lines": duplicated_count,
        "percent": _pct(duplicated_count, total_lines),
        "duplicated_files": _duplicated_file_entries(by_path, dup_lines),
    }


@dataclass
class _NewDupTotals:
    raw_total: int = 0
    raw_dup: int = 0
    eval_total: int = 0
    eval_dup: int = 0
    exempt_lines: int = 0
    breakdown: dict[str, int] = field(default_factory=dict)
    dup_files: list[dict[str, Any]] = field(default_factory=list)


def _score_new_file(
    rel: str,
    lines: set[int],
    file_dups: set[int],
    totals: _NewDupTotals,
    *,
    exemptions: RefactorExemptions,
) -> None:
    file_eval_total = 0
    file_eval_dups: list[int] = []
    file_exempt = 0

    for line_no in sorted(lines):
        is_dup = line_no in file_dups
        totals.raw_total += 1
        if is_dup:
            totals.raw_dup += 1
        reason = exemptions.reason_for(rel, line_no)
        if reason is not None:
            totals.exempt_lines += 1
            file_exempt += 1
            totals.breakdown[reason] = totals.breakdown.get(reason, 0) + 1
            continue
        totals.eval_total += 1
        file_eval_total += 1
        if is_dup:
            totals.eval_dup += 1
            file_eval_dups.append(line_no)

    if file_eval_dups:
        totals.dup_files.append(
            {
                "file": rel,
                "duplicated_lines": len(file_eval_dups),
                "total_lines": file_eval_total,
                "percent": _pct(len(file_eval_dups), file_eval_total),
                "lines": file_eval_dups[:_REPORT_LINE_LIMIT],
                "exempted_lines": file_exempt,
            }
        )


def _blocks_touching_new_lines(
    blocks: list[DuplicateBlock],
    changed_lines: dict[str, set[int]],
    exemptions: RefactorExemptions,
) -> list[dict[str, Any]]:
    evaluated = {
        path: sorted(lines.difference(exemptions.exempt_lines.get(path, {})))
        for path, lines in changed_lines.items()
    }

    def _has_eval_changed(rel: str, start: int, end: int) -> bool:
        lines = evaluated.get(rel, ())
        first = bisect_left(lines, start)
        return first < len(lines) and lines[first] <= end

    touched = (
        block.to_dict()
        for block in blocks
        if _has_eval_changed(block.file_a, block.start_a, block.end_a)
        or _has_eval_changed(block.file_b, block.start_b, block.end_b)
    )
    return list(islice(touched, _REPORT_BLOCK_LIMIT))


def _compute_new_code(
    scope: CoverageScope,
    by_path: dict[str, TokenizedFile],
    match: DuplicationMatchResult,
    *,
    diff_base: str,
    changed_ranges: list[dict[str, Any]] | None,
    options: DuplicationOptions,
) -> dict[str, Any]:
    ranges = load_changed_ranges(changed_ranges, scope.root, diff_base)
    changed_lines = _changed_lines_for_tokenized(ranges, scope, by_path)
    exemptions = refactor_exemptions_for_duplication(
        scope,
        diff_base,
        changed_lines,
        by_path=by_path,
        match=match,
        options=options,
    )
    totals = _NewDupTotals()
    for rel in sorted(changed_lines):
        _score_new_file(
            rel,
            changed_lines[rel],
            match.duplicated_lines.get(rel, set()),
            totals,
            exemptions=exemptions,
        )
    totals.dup_files.sort(key=lambda item: (-item["duplicated_lines"], item["file"]))
    min_new_lines = max(0, int(options.min_new_lines))
    return {
        "base_ref": diff_base,
        "refactor_aware": options.refactor_aware,
        "total_lines": totals.eval_total,
        "duplicated_lines": totals.eval_dup,
        "percent": _pct(totals.eval_dup, totals.eval_total),
        "raw_total_lines": totals.raw_total,
        "raw_duplicated_lines": totals.raw_dup,
        "raw_percent": _pct(totals.raw_dup, totals.raw_total),
        "exempted_refactor_lines": totals.exempt_lines,
        "refactor_breakdown": dict(sorted(totals.breakdown.items())),
        "min_new_lines": min_new_lines,
        "below_min_new_lines": 0 < totals.eval_total < min_new_lines,
        "duplicated_files": totals.dup_files[:_REPORT_FILE_LIMIT],
        "blocks": _blocks_touching_new_lines(match.blocks, changed_lines, exemptions),
    }


def _evaluate_thresholds(
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    *,
    max_duplication: float | None,
    max_new_duplication: float | None,
) -> dict[str, str]:
    failures: dict[str, str] = {}
    if max_duplication is not None and _exceeds_max_percent(
        overall["duplicated_lines"], overall["total_lines"], max_duplication
    ):
        pct = overall["duplicated_lines"] * 100 / overall["total_lines"]
        failures["overall"] = (
            f"Overall code duplication is {pct:.10g}% "
            f"({overall['duplicated_lines']}/{overall['total_lines']} lines), "
            f"above allowed {max_duplication:.10g}%"
        )
    if (
        max_new_duplication is not None
        and new_code is not None
        and not new_code["below_min_new_lines"]
        and _exceeds_max_percent(
            new_code["duplicated_lines"], new_code["total_lines"], max_new_duplication
        )
    ):
        pct = new_code["duplicated_lines"] * 100 / new_code["total_lines"]
        exempt = new_code["exempted_refactor_lines"]
        exempt_note = f"; {exempt} moved/refactor lines exempted" if exempt > 0 else ""
        failures["new_code"] = (
            f"New-code duplication is {pct:.10g}% "
            f"({new_code['duplicated_lines']}/{new_code['total_lines']} lines{exempt_note}), "
            f"above allowed {max_new_duplication:.10g}%"
        )
    return failures


def _build_summary(
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    failures: dict[str, str],
    errors: list[str],
) -> str:
    if errors:
        return "; ".join(errors[:2])
    if failures:
        return "; ".join(failures.values())
    parts: list[str] = []
    if overall["percent"] is not None:
        parts.append(
            f"overall {overall['percent']:.1f}% "
            f"({overall['duplicated_lines']}/{overall['total_lines']} lines)"
        )
    if new_code is not None:
        if new_code["percent"] is not None:
            new_part = (
                f"new code {new_code['percent']:.1f}% "
                f"({new_code['duplicated_lines']}/{new_code['total_lines']} lines)"
            )
            if new_code["exempted_refactor_lines"] > 0:
                new_part += (
                    f", {new_code['exempted_refactor_lines']} refactor lines exempted"
                )
            if new_code["below_min_new_lines"]:
                new_part += f" [below {new_code['min_new_lines']}-line gate floor]"
            parts.append(new_part)
        else:
            parts.append("new code: 0 new logic lines")
    return ", ".join(parts) or "no supported source files analyzed"


def _build_result_payload(
    *,
    overall: dict[str, Any],
    new_code: dict[str, Any] | None,
    blocks: list[DuplicateBlock],
    thresholds: dict[str, Any],
    failures: dict[str, str],
    errors: list[str],
    excluded_files: int,
    unreadable: list[str],
    used_rust: bool,
) -> dict[str, Any]:
    complete = len(errors) == 0
    reasons = list(failures.values())
    return {
        "status": "incomplete" if not complete else ("fail" if reasons else "pass"),
        "complete": complete,
        "errors": errors,
        "excluded_files_count": excluded_files,
        "unreadable_files": unreadable[:_REPORT_FILE_LIMIT],
        "engine": "rust" if used_rust else "python",
        "overall": overall,
        "new_code": new_code,
        "blocks": [block.to_dict() for block in blocks[:_REPORT_BLOCK_LIMIT]],
        "total_blocks": len(blocks),
        "thresholds": thresholds,
        "gate_failures": failures,
        "gate_reasons": reasons,
        "summary": _build_summary(overall, new_code, failures, errors),
    }


def _evaluate_new_code_safe(
    scope: CoverageScope,
    by_path: dict[str, TokenizedFile],
    match: DuplicationMatchResult,
    *,
    diff_base: str | None,
    changed_ranges: list[dict[str, Any]] | None,
    options: DuplicationOptions,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not diff_base:
        return None, []
    try:
        return (
            _compute_new_code(
                scope,
                by_path,
                match,
                diff_base=diff_base,
                changed_ranges=changed_ranges,
                options=options,
            ),
            [],
        )
    except ValueError as exc:
        return None, [str(exc)]


def _unreadable_errors(unreadable: list[str]) -> list[str]:
    if not unreadable:
        return []
    return [
        f"Could not read source file(s) for duplication analysis: {', '.join(unreadable[:3])}"
    ]


def _match_files(
    files: list[TokenizedFile], options: DuplicationOptions
) -> tuple[DuplicationMatchResult, list[str]]:
    try:
        return (
            find_duplicates(
                files,
                min_tokens=max(1, int(options.min_tokens)),
                min_lines=max(1, int(options.min_lines)),
            ),
            [],
        )
    except DuplicationLimitExceeded as exc:
        return DuplicationMatchResult(), [str(exc)]


def _evaluate_scope(
    scope: CoverageScope,
    options: DuplicationOptions,
    thresholds: dict[str, Any],
    *,
    diff_base: str | None,
    changed_ranges: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    files, excluded_files, unreadable, discovery_errors = collect_tokenized_files(
        scope, options
    )
    by_path = {item.path: item for item in files}
    match, matcher_errors = _match_files(files, options)
    overall = _compute_overall(files, by_path, match.duplicated_lines)
    new_code, diff_errors = _evaluate_new_code_safe(
        scope,
        by_path,
        match,
        diff_base=diff_base if not matcher_errors else None,
        changed_ranges=changed_ranges,
        options=options,
    )
    if matcher_errors:
        overall.update(duplicated_lines=None, percent=None)
    errors = (
        discovery_errors + _unreadable_errors(unreadable) + matcher_errors + diff_errors
    )
    if thresholds["max_new_duplication"] is not None and not diff_base:
        errors.append("New-code duplication requires a Git comparison base")
    failures = (
        {}
        if errors
        else _evaluate_thresholds(
            overall,
            new_code,
            max_duplication=thresholds["max_duplication"],
            max_new_duplication=thresholds["max_new_duplication"],
        )
    )
    return _build_result_payload(
        overall=overall,
        new_code=new_code,
        blocks=match.blocks,
        thresholds=thresholds,
        failures=failures,
        errors=errors,
        excluded_files=excluded_files,
        unreadable=unreadable,
        used_rust=match.used_rust,
    )


def evaluate_duplication(
    project_root: str | Path,
    *,
    scan_paths: tuple[Path, ...] = (),
    diff_base: str | None = None,
    changed_ranges: list[dict[str, Any]] | None = None,
    exclude: tuple[str, ...] | list[str] = (),
    max_duplication: float | None = None,
    max_new_duplication: float | None = None,
    options: DuplicationOptions | None = None,
) -> dict[str, Any]:
    """Scan source files for multi-language code duplication and evaluate gates."""
    opts = options or DuplicationOptions()
    scope = coverage_scope(
        project_root,
        scan_paths=scan_paths,
        exclude=exclude,
        load_git_ranges=bool(diff_base and changed_ranges is None),
    )
    thresholds = {
        "max_duplication": max_duplication,
        "max_new_duplication": max_new_duplication,
        "min_lines": opts.min_lines,
        "min_tokens": opts.min_tokens,
        "min_new_lines": opts.min_new_lines,
    }
    return _evaluate_scope(
        scope, opts, thresholds, diff_base=diff_base, changed_ranges=changed_ranges
    )
