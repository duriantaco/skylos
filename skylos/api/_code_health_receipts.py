"""Bounded, source-code-free upload receipts for test coverage and duplication."""

from __future__ import annotations

import re
from typing import Any

_MAX_FILES = 10
_MAX_LINES = 15
_MAX_BLOCKS = 10
_MAX_ERRORS = 3
_K_OVERALL = "overall"
_K_COVERED = "covered"
_K_TOTAL = "total"
_K_PERCENT = "percent"
_BASE_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}", re.IGNORECASE)


def _int_val(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(0, value)


def _pct_val(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(float(value), 2)


def _str_list(items: Any, limit: int, max_len: int = 120) -> list[str]:
    if not isinstance(items, (list, tuple)):
        return []
    out: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            out.append(item.strip()[:max_len])
        if len(out) >= limit:
            break
    return out


def _breakdown(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {
        str(key)[:40]: _int_val(val)
        for key, val in raw.items()
        if isinstance(key, str) and _int_val(val) > 0
    }


def _compact_uncovered_files(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[:_MAX_FILES]:
        if not isinstance(item, dict) or not isinstance(item.get("file"), str):
            continue
        lines = [
            n
            for n in (item.get("uncovered_lines") or ())
            if isinstance(n, int) and not isinstance(n, bool) and n > 0
        ][:_MAX_LINES]
        out.append(
            {
                "file": item["file"][:300],
                _K_COVERED: _int_val(item.get(_K_COVERED)),
                _K_TOTAL: _int_val(item.get(_K_TOTAL)),
                "uncovered_lines": lines,
                "uncovered_count": _int_val(item.get("uncovered_count"), len(lines)),
            }
        )
    return out


def _compact_new_coverage(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        **_comparison_base(raw),
        "refactor_aware": bool(raw.get("refactor_aware", True)),
        _K_COVERED: _int_val(raw.get(_K_COVERED)),
        "uncovered": _int_val(raw.get("uncovered")),
        _K_TOTAL: _int_val(raw.get(_K_TOTAL)),
        _K_PERCENT: _pct_val(raw.get(_K_PERCENT)),
        "raw_covered": _int_val(raw.get("raw_covered")),
        "raw_total": _int_val(raw.get("raw_total")),
        "raw_percent": _pct_val(raw.get("raw_percent")),
        "exempted_refactor_lines": _int_val(raw.get("exempted_refactor_lines")),
        "refactor_breakdown": _breakdown(raw.get("refactor_breakdown")),
        "min_new_lines": _int_val(raw.get("min_new_lines")),
        "below_min_new_lines": bool(raw.get("below_min_new_lines")),
        "uncovered_files": _compact_uncovered_files(raw.get("uncovered_files")),
    }


def test_coverage_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded test_coverage receipt for Skylos Cloud upload."""
    if not isinstance(result_json, dict):
        return None
    cov = result_json.get("test_coverage")
    if not isinstance(cov, dict):
        return None
    overall = cov.get(_K_OVERALL) if isinstance(cov.get(_K_OVERALL), dict) else {}
    return {
        "version": 1,
        "status": str(cov.get("status") or "incomplete")[:20],
        "complete": cov.get("complete") is True,
        "formats": _str_list(cov.get("formats"), 10, 40),
        "excluded_files_count": _int_val(cov.get("excluded_files_count")),
        _K_OVERALL: {
            _K_COVERED: _int_val(overall.get(_K_COVERED)),
            "uncovered": _int_val(overall.get("uncovered")),
            _K_TOTAL: _int_val(overall.get(_K_TOTAL)),
            _K_PERCENT: _pct_val(overall.get(_K_PERCENT)),
        },
        "new_code": _compact_new_coverage(cov.get("new_code")),
        "errors": _str_list(cov.get("errors"), _MAX_ERRORS, 300),
    }


def _compact_dup_blocks(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[:_MAX_BLOCKS]:
        if not isinstance(item, dict):
            continue
        file_a = item.get("file_a")
        file_b = item.get("file_b")
        if not isinstance(file_a, str) or not isinstance(file_b, str):
            continue
        out.append(
            {
                "file_a": file_a[:300],
                "start_a": _int_val(item.get("start_a")),
                "end_a": _int_val(item.get("end_a")),
                "file_b": file_b[:300],
                "start_b": _int_val(item.get("start_b")),
                "end_b": _int_val(item.get("end_b")),
                "lines": _int_val(item.get("lines")),
                "tokens": _int_val(item.get("tokens")),
                "family": str(item.get("family") or "")[:32],
            }
        )
    return out


def _compact_new_duplication(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        **_comparison_base(raw),
        "refactor_aware": bool(raw.get("refactor_aware", True)),
        "total_lines": _int_val(raw.get("total_lines")),
        "duplicated_lines": _int_val(raw.get("duplicated_lines")),
        _K_PERCENT: _pct_val(raw.get(_K_PERCENT)),
        "raw_total_lines": _int_val(raw.get("raw_total_lines")),
        "raw_duplicated_lines": _int_val(raw.get("raw_duplicated_lines")),
        "raw_percent": _pct_val(raw.get("raw_percent")),
        "exempted_refactor_lines": _int_val(raw.get("exempted_refactor_lines")),
        "refactor_breakdown": _breakdown(raw.get("refactor_breakdown")),
        "min_new_lines": _int_val(raw.get("min_new_lines")),
        "below_min_new_lines": bool(raw.get("below_min_new_lines")),
        "blocks": _compact_dup_blocks(raw.get("blocks")),
    }


def duplication_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded duplication receipt for Skylos Cloud upload."""
    if not isinstance(result_json, dict):
        return None
    dup = result_json.get("duplication")
    if not isinstance(dup, dict):
        return None
    overall = dup.get(_K_OVERALL) if isinstance(dup.get(_K_OVERALL), dict) else {}
    return {
        "version": 1,
        "status": str(dup.get("status") or "incomplete")[:20],
        "complete": dup.get("complete") is True,
        "engine": str(dup.get("engine") or "python")[:16],
        "total_blocks": _int_val(dup.get("total_blocks")),
        "excluded_files_count": _int_val(dup.get("excluded_files_count")),
        _K_OVERALL: {
            "files_analyzed": _int_val(overall.get("files_analyzed")),
            "total_lines": _int_val(overall.get("total_lines")),
            "duplicated_lines": _int_val(overall.get("duplicated_lines")),
            _K_PERCENT: _pct_val(overall.get(_K_PERCENT)),
        },
        "new_code": _compact_new_duplication(dup.get("new_code")),
        "blocks": _compact_dup_blocks(dup.get("blocks")),
        "errors": _str_list(dup.get("errors"), _MAX_ERRORS, 300),
    }


def _comparison_base(raw: dict[str, Any]) -> dict[str, str]:
    evidence = {"base_ref": str(raw.get("base_ref") or "")[:120]}
    commit = raw.get("base_commit")
    if isinstance(commit, str) and _BASE_COMMIT.fullmatch(commit):
        evidence["base_commit"] = commit.lower()
    return evidence


def code_health_upload_receipts(result_json: Any) -> dict[str, dict[str, Any]]:
    return {
        name: receipt
        for name, receipt in (
            ("test_coverage", test_coverage_upload_receipt(result_json)),
            ("duplication", duplication_upload_receipt(result_json)),
        )
        if receipt is not None
    }
