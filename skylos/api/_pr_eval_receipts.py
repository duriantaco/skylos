"""Bounded, source-code-free upload receipts for PR evaluation signals."""

from __future__ import annotations

import re
from typing import Any

from skylos.api._pr_eval_collect import (
    attach_branch_pr_eval_receipts as attach_branch_pr_eval_receipts,
    attach_static_pr_eval_receipts as attach_static_pr_eval_receipts,
)
from skylos.api._regression_replay_receipt import (
    load_regression_replay_for_upload as load_regression_replay_for_upload,
    regression_replay_upload_receipt as regression_replay_upload_receipt,
    validate_regression_replay_payload as validate_regression_replay_payload,
)
from skylos.cicd.evidence import redact_sensitive_text

_MAX_SYMBOLS = 60
_MAX_FLAGGED = 50
_MAX_READ_FIRST = 20
_MAX_TEST_EDITS = 40
_MAX_RISKS = 50
_MAX_ADVISORIES = 20
_MAX_FILES = 30
_MAX_REASONS = 10
_MAX_DRIFT_DIFFS = 40

_SHA_RE = re.compile(r"[0-9a-f]{7,64}", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_BUCKETS = ("read_first", "read", "skim", "skip")
_SAME_VERDICTS = frozenset({"same_moved", "same_docs", "same_renamed", "same_callee_moved"})
_RISK_VERDICTS = frozenset(
    {
        "eligible",
        "human_approved",
        "needs_human_approval",
        "incomplete",
        "review_check_failed",
        "error",
    }
)
_DRIFT_STATUSES = frozenset({"no_modeled_difference", "difference", "inconclusive"})
_K_REASON = "reason"
_K_STATUS = "status"
_K_LINES = "lines"


def _int_val(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(0, value)


def _list_len_or_int(raw: dict[str, Any], list_key: str, count_key: str) -> int:
    val = raw.get(list_key)
    if isinstance(val, (list, dict)):
        return len(val)
    return _int_val(raw.get(count_key))


def _clean_text(value: Any, max_len: int = 200, *, redact: bool = False) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(_CONTROL_RE.sub(" ", value).split())
    return (redact_sensitive_text(text) if redact else text)[:max_len]


def _str_list(items: Any, limit: int, max_len: int = 160, *, redact: bool = False) -> list[str]:
    if not isinstance(items, (list, tuple)):
        return []
    cleaned = [_clean_text(item, max_len, redact=redact) for item in items]
    return [item for item in cleaned if item][:limit]


def _sha_or_none(value: Any) -> str | None:
    if isinstance(value, str) and _SHA_RE.fullmatch(value.strip()):
        return value.strip().lower()
    return None


def _compact_change_map_symbol(entry: dict[str, Any]) -> dict[str, Any] | None:
    file_path = _clean_text(entry.get("file"), 300)
    name = _clean_text(entry.get("name"), 160)
    if not file_path or not name:
        return None
    verdict = _clean_text(entry.get("verdict"), 40) or "changed"
    sig = entry.get("signature_change")
    return {
        "id": _clean_text(entry.get("id") or f"{file_path}::{name}", 360),
        "file": file_path,
        "name": name,
        "kind": _clean_text(entry.get("kind"), 32) or "function",
        _K_STATUS: _clean_text(entry.get(_K_STATUS), 24) or "modified",
        "risk": _int_val(entry.get("risk")),
        "reasons": _str_list(entry.get("reasons"), 8, 120),
        "verdict": verdict,
        "same_logic": bool(entry.get("same_logic")) or verdict in _SAME_VERDICTS,
        "review": _clean_text(entry.get("review"), 20) or None,
        "reach": _int_val(entry.get("reach")),
        "lines_changed": _int_val(entry.get("lines_changed")),
        "signature_change": _clean_text(sig, 32) if isinstance(sig, str) else None,
        "callers_not_updated_count": _list_len_or_int(
            entry, "callers_not_updated", "callers_not_updated_count"
        ),
        "breaking_callers_count": _list_len_or_int(
            entry, "breaking_callers", "breaking_callers_count"
        ),
        "still_referenced_count": _list_len_or_int(
            entry, "still_referenced_by", "still_referenced_count"
        ),
        "security_removed": _str_list(entry.get("security_removed"), 10, 80),
        "risky_calls_added": _str_list(entry.get("risky_calls_added"), 10, 80),
        "rejections_removed": _str_list(entry.get("rejections_removed"), 10, 80),
        "test_evidence_count": _list_len_or_int(
            entry, "test_evidence", "test_evidence_count"
        ),
    }


def _unique_edit_files(edits: list[Any]) -> list[str]:
    seen: list[str] = []
    for item in edits[:10]:
        path = _clean_text(item.get("file"), 300) if isinstance(item, dict) else ""
        if path and path not in seen:
            seen.append(path)
    return seen[:5]


def _compact_test_edits(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, dict):
        return []
    out: list[dict[str, Any]] = []
    for symbol, edits in raw.items():
        clean_sym = _clean_text(symbol, 160) if isinstance(edits, list) else ""
        if clean_sym:
            out.append({"symbol": clean_sym, "count": len(edits), "files": _unique_edit_files(edits)})
        if len(out) >= _MAX_TEST_EDITS:
            break
    return out


def _compact_change_map_symbols(raw_symbols: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_symbols, list):
        return []
    items = [
        _compact_change_map_symbol(entry)
        for entry in raw_symbols
        if isinstance(entry, dict) and entry.get("is_test") is not True
    ]
    symbols = [entry for entry in items if entry is not None]
    symbols.sort(key=lambda s: (-s["risk"], s["file"], s["name"]))
    return symbols[:_MAX_SYMBOLS]


def change_map_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded, source-code-free change_map receipt for Skylos Cloud."""
    raw = result_json.get("change_map") if isinstance(result_json, dict) else None
    if not isinstance(raw, dict):
        return None
    review = raw.get("review") if isinstance(raw.get("review"), dict) else {}
    counts = review.get("counts") if isinstance(review.get("counts"), dict) else {}
    lines = review.get(_K_LINES) if isinstance(review.get(_K_LINES), dict) else {}
    cov = raw.get("coverage") if isinstance(raw.get("coverage"), dict) else {}
    symbols = _compact_change_map_symbols(raw.get("symbols"))
    return {
        "version": 1,
        "schema_version": _int_val(raw.get("schema_version"), 1),
        "base_commit": _sha_or_none(raw.get("base_commit")),
        "review": {
            "counts": {b: _int_val(counts.get(b)) for b in _BUCKETS},
            _K_LINES: {b: _int_val(lines.get(b)) for b in _BUCKETS},
            "total": _int_val(review.get("total"), len(symbols)),
            "total_lines": _int_val(review.get("total_lines")),
        },
        "read_first": _str_list(raw.get("read_first"), _MAX_READ_FIRST, 360),
        "flagged": _str_list(raw.get("flagged"), _MAX_FLAGGED, 360),
        "symbols": symbols,
        "test_edits": _compact_test_edits(review.get("test_edits")),
        "coverage": {
            "languages": _str_list(cov.get("languages"), 12, 32),
            "mapped_count": _list_len_or_int(cov, "mapped", "mapped_count"),
            "unparsed_count": _list_len_or_int(cov, "unparsed", "unparsed_count"),
            "not_mapped_count": _list_len_or_int(cov, "not_mapped", "not_mapped_count"),
            "reach_is_lower_bound": bool(cov.get("reach_is_lower_bound")),
        },
    }


def _compact_one_risk(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    cls_name = _clean_text(item.get("class"), 48)
    reason = _clean_text(item.get(_K_REASON), 240, redact=True)
    if not cls_name or not reason:
        return None
    line = item.get("line")
    valid_line = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else None
    return {
        "class": cls_name,
        "rule_id": _clean_text(item.get("rule_id"), 48) or None,
        "file": _clean_text(item.get("file"), 300) or None,
        "line": valid_line,
        _K_REASON: reason,
    }


def _compact_risk_entries(raw: Any, limit: int) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    entries = [_compact_one_risk(item) for item in raw]
    return [entry for entry in entries if entry is not None][:limit]


def _compact_incomplete_classes(raw: Any) -> list[dict[str, str]]:
    if isinstance(raw, dict):
        items = [{"class": k, _K_REASON: v} for k, v in raw.items()]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[dict[str, str]] = []
    for item in items:
        cls_name = _clean_text(item.get("class"), 48) if isinstance(item, dict) else ""
        if cls_name:
            out.append({"class": cls_name, _K_REASON: _clean_text(item.get(_K_REASON), 200, redact=True)})
        if len(out) >= 20:
            break
    return out


def _compact_human_approval(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("approved"), bool):
        return None
    return {
        "approved": raw["approved"],
        "login": _clean_text(raw.get("login"), 64) or None,
        "commit_sha": _sha_or_none(raw.get("commit_sha")),
    }


def risk_review_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded skylos.approval/v1 risk_review receipt for Skylos Cloud."""
    raw = result_json.get("risk_review") if isinstance(result_json, dict) else None
    if not isinstance(raw, dict):
        return None
    data = raw.get("approval") if isinstance(raw.get("approval"), dict) else raw
    verdict = _clean_text(data.get("verdict"), 40)
    if verdict not in _RISK_VERDICTS:
        return None
    diff = data.get("diff") if isinstance(data.get("diff"), dict) else {}
    return {
        "version": 1,
        "schema": _clean_text(data.get("schema"), 40) or "skylos.approval/v1",
        "verdict": verdict,
        "passed": data.get("passed") is True,
        "eligible": data.get("eligible") is True,
        "complete": data.get("complete") is True,
        "needs_human_approval": _str_list(data.get("needs_human_approval"), 20, 48),
        "classes_checked": _str_list(data.get("classes_checked"), 20, 48),
        "classes_incomplete": _compact_incomplete_classes(data.get("classes_incomplete")),
        "classes_disabled": _str_list(data.get("classes_disabled"), 20, 48),
        "vetoes": _compact_risk_entries(data.get("vetoes"), _MAX_RISKS),
        "advisories": _compact_risk_entries(data.get("advisories"), _MAX_ADVISORIES),
        "diff": {"files": _int_val(diff.get("files")), _K_LINES: _int_val(diff.get(_K_LINES))},
        "base": _sha_or_none(data.get("base")),
        "head": _sha_or_none(data.get("head")),
        "head_dirty": bool(data.get("head_dirty")),
        "human_approval": _compact_human_approval(data.get("human_approval")),
    }


def risk_passport_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded, redacted risk_passport receipt for Skylos Cloud."""
    raw = result_json.get("risk_passport") if isinstance(result_json, dict) else None
    if not isinstance(raw, dict):
        return None
    rec = _clean_text(raw.get("recommendation"), 16).upper()
    if rec not in {"PASS", "WARN", "BLOCK"}:
        return None
    ev = raw.get("changed_line_evidence") if isinstance(raw.get("changed_line_evidence"), dict) else {}
    return {
        "version": 1,
        "recommendation": rec,
        "ai_authored_files": _int_val(raw.get("ai_authored_files")),
        "declared_agent_files": _int_val(raw.get("declared_agent_files")),
        "agent_associated_files": _int_val(raw.get("agent_associated_files")),
        "ai_agents": _str_list(raw.get("ai_agents"), 20, 48),
        "provenance_confidence": _clean_text(raw.get("provenance_confidence"), 32) or "unavailable",
        "changed_line_evidence": {
            "proven": _int_val(ev.get("proven")),
            "likely": _int_val(ev.get("likely")),
            "speculative": _int_val(ev.get("speculative")),
        },
        "high_risk_ai_files": _str_list(raw.get("high_risk_ai_files"), _MAX_FILES, 300),
        "high_risk_agent_associated_files": _str_list(
            raw.get("high_risk_agent_associated_files"), _MAX_FILES, 300
        ),
        "security_controls_weakened": _str_list(raw.get("security_controls_weakened"), 20, 64),
        "missing_llm_guardrails": _str_list(raw.get("missing_llm_guardrails"), 20, 64),
        "reasons": _str_list(raw.get("reasons"), _MAX_REASONS, 200, redact=True),
        "warnings": _str_list(raw.get("warnings"), _MAX_REASONS, 200, redact=True),
    }


def _decl_diffs(raw: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in raw.get("declarations") or []:
        if not isinstance(item, dict) or item.get("binding") != "rejected":
            continue
        symbol = _clean_text(item.get("name") or item.get("symbol"), 160)
        if symbol:
            out.append(
                {
                    "file": _clean_text(item.get("path") or item.get("file"), 300),
                    "symbol": symbol,
                    "kind": "declaration_rejected",
                    "detail": _clean_text(item.get(_K_REASON) or "binding rejected", 200),
                }
            )
    return out


def _one_body_diff(comp: Any) -> dict[str, str] | None:
    if not isinstance(comp, dict) or comp.get(_K_STATUS) != "different":
        return None
    symbol = _clean_text(comp.get("symbol") or comp.get("name"), 160)
    if not symbol:
        return None
    raw_diffs = comp.get("differences") or []
    kinds = _str_list([d.get("kind") for d in raw_diffs if isinstance(d, dict)], 5, 40)
    return {
        "file": _clean_text(comp.get("file") or comp.get("path"), 300),
        "symbol": symbol,
        "kind": "behavior_different",
        "detail": ", ".join(kinds) if kinds else "modeled behavior changed",
    }


def _body_diffs(raw: dict[str, Any]) -> list[dict[str, str]]:
    behavior = raw.get("behavior") if isinstance(raw.get("behavior"), dict) else {}
    entries = [_one_body_diff(comp) for comp in (behavior.get("comparisons") or [])]
    return [entry for entry in entries if entry is not None]


def _body_result_counts(summary: dict[str, Any]) -> dict[str, int]:
    body_raw = summary.get("body_results")
    if not isinstance(body_raw, dict):
        return {}
    pairs = [(_clean_text(k, 32), _int_val(v)) for k, v in body_raw.items() if isinstance(k, str)]
    return {k: v for k, v in pairs if k}


def behavior_drift_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Extract a bounded, source-free behavior_drift receipt for Skylos Cloud."""
    raw = result_json.get("behavior_drift") if isinstance(result_json, dict) else None
    if not isinstance(raw, dict):
        return None
    status = _clean_text(raw.get(_K_STATUS), 32)
    if status not in _DRIFT_STATUSES:
        return None
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    partial_reason = _clean_text(raw.get("partial"), 200) or None
    return {
        "version": 1,
        "schema": _clean_text(raw.get("schema"), 40) or "skylos.python-history.v1",
        _K_STATUS: status,
        "base": _sha_or_none(raw.get("base")),
        "head": _sha_or_none(raw.get("head")),
        "partial": partial_reason is not None,
        "partial_reason": partial_reason,
        "summary": {
            "accepted": _int_val(summary.get("accepted")),
            "rejected": _int_val(summary.get("rejected")),
            "unpaired_or_unsupported": _int_val(summary.get("unpaired_or_unsupported")),
            "body_results": _body_result_counts(summary),
        },
        "differences": (_decl_diffs(raw) + _body_diffs(raw))[:_MAX_DRIFT_DIFFS],
    }


def pr_eval_upload_receipts(result_json: Any) -> dict[str, dict[str, Any]]:
    """Collect all optional PR eval receipts present in a scan result dict."""
    candidates = (
        ("change_map", change_map_upload_receipt(result_json)),
        ("risk_review", risk_review_upload_receipt(result_json)),
        ("risk_passport", risk_passport_upload_receipt(result_json)),
        ("behavior_drift", behavior_drift_upload_receipt(result_json)),
        ("regression_replay", regression_replay_upload_receipt(result_json)),
    )
    return {key: val for key, val in candidates if val is not None}
