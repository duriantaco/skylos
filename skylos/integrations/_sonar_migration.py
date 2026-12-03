"""SonarQube quality gate and triage decision mappers for Skylos migration."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import read_text_no_symlink

MAX_SONAR_GATE_BYTES = 4 * 1024 * 1024
MAX_SONAR_ISSUES_BYTES = 50 * 1024 * 1024
MAX_TRIAGE_DECISIONS = 1_000
_ZERO_NEW_MODE = "zero-new"

SONAR_COVERAGE_REPORT_KEYS = (
    "sonar.python.coverage.reportPaths",
    "sonar.javascript.lcov.reportPaths",
    "sonar.typescript.lcov.reportPaths",
    "sonar.coverage.jacoco.xmlReportPaths",
    "sonar.go.coverage.reportPaths",
    "sonar.cs.opencover.reportsPaths",
    "sonar.cs.vscoveragexml.reportsPaths",
    "sonar.php.coverage.reportPaths",
    "sonar.ruby.coverage.reportPaths",
    "sonar.coverageReportPaths",
)

_PERCENT_METRIC_MAP: dict[str, tuple[str, str]] = {
    "coverage": ("LT", "min_coverage"),
    "new_coverage": ("LT", "min_new_coverage"),
    "duplicated_lines_density": ("GT", "max_duplication"),
    "new_duplicated_lines_density": ("GT", "max_new_duplication"),
}

_CATEGORY_METRIC_MAP: dict[str, tuple[str, str]] = {
    "new_vulnerabilities": ("SECURITY", "max_security"),
    "new_bugs": ("QUALITY", "max_quality"),
    "new_code_smells": ("QUALITY", "max_quality"),
}

_SEVERITY_METRIC_MAP: dict[str, tuple[str, str]] = {
    "new_blocker_violations": ("CRITICAL", "max_critical"),
    "new_critical_violations": ("HIGH", "max_high"),
    "new_major_violations": ("MEDIUM", "max_medium"),
    "new_minor_violations": ("LOW", "max_low"),
}

_FALSE_POSITIVE_STATES = {"FALSE-POSITIVE", "FALSE_POSITIVE"}
_ACCEPTED_STATES = {"WONTFIX", "WONT_FIX", "ACCEPTED"}


def load_sonar_json_file(path: str | Path, *, max_bytes: int) -> dict[str, Any]:
    """Read a regular, non-symlink Sonar JSON export file safely."""
    target = Path(path)
    text = read_text_no_symlink(target, max_bytes=max_bytes, encoding="utf-8")
    if text is None:
        raise ValueError(
            f"Sonar JSON file must be a regular, non-symlink UTF-8 file under "
            f"{max_bytes // (1024 * 1024)} MiB: {target}"
        )
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid Sonar JSON in {target}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TypeError(f"Expected a JSON object in {target}")
    return parsed


def _parse_percent(raw: Any) -> float | None:
    if isinstance(raw, bool) or raw is None:
        return None
    try:
        value = float(str(raw).strip())
    except ValueError:
        return None
    if not math.isfinite(value) or not 0.0 <= value <= 100.0:
        return None
    return round(value, 2)


def _parse_non_neg_int(raw: Any) -> int | None:
    if isinstance(raw, bool) or raw is None:
        return None
    try:
        value = float(str(raw).strip())
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0 or not value.is_integer():
        return None
    return int(value)


def _extract_conditions(payload: dict[str, Any]) -> list[dict[str, Any]]:
    raw = payload.get("conditions")
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    nested = payload.get("qualityGate")
    if isinstance(nested, dict) and isinstance(nested.get("conditions"), list):
        return [item for item in nested["conditions"] if isinstance(item, dict)]
    raise ValueError("Sonar quality gate JSON must contain a 'conditions' array")


def _record_limit(target: dict[str, int], key: str, limit: int) -> None:
    existing = target.get(key)
    target[key] = limit if existing is None else min(existing, limit)


def _condition_parts(condition: dict[str, Any]) -> tuple[str, str, Any]:
    metric = str(condition.get("metric") or condition.get("metricKey") or "").strip()
    op = str(condition.get("op") or "").strip().upper()
    threshold = condition.get("error")
    if threshold is None:
        threshold = condition.get("errorThreshold")
    return metric, op, threshold


def _mapped_entry(
    metric: str, op: str, threshold: Any, field: str, value: Any
) -> dict[str, Any]:
    return {
        "sonar_metric": metric,
        "sonar_op": op,
        "sonar_error": str(threshold),
        "skylos_field": field,
        "value": value,
    }


def _try_map_percent(
    metric: str, op: str, threshold: Any, cli_gate: dict[str, Any]
) -> dict[str, Any] | None:
    spec = _PERCENT_METRIC_MAP.get(metric)
    if spec is None:
        return None
    expected_op, skylos_key = spec
    pct = _parse_percent(threshold)
    if pct is None or (op and op != expected_op):
        return None
    cli_gate[skylos_key] = pct
    return _mapped_entry(metric, op or expected_op, threshold, f"gate.{skylos_key}", pct)


def _try_map_count(
    metric: str,
    op: str,
    threshold: Any,
    mapping: dict[str, tuple[str, str]],
    *,
    prefix: str,
    cli_gate: dict[str, Any],
    cloud_bucket: dict[str, int],
) -> dict[str, Any] | None:
    spec = mapping.get(metric)
    if spec is None or (op and op != "GT"):
        return None
    limit = _parse_non_neg_int(threshold)
    if limit is None:
        return None
    cloud_key, cli_key = spec
    _record_limit(cloud_bucket, cloud_key, limit)
    _record_limit(cli_gate, cli_key, limit)
    return _mapped_entry(metric, op or "GT", threshold, f"{prefix}.{cloud_key}", limit)


def _is_zero_new_condition(metric: str, op: str, threshold: Any) -> bool:
    return (
        metric == "new_violations"
        and (not op or op == "GT")
        and _parse_non_neg_int(threshold) == 0
    )


def _map_single_condition(
    condition: dict[str, Any],
    *,
    cli_gate: dict[str, Any],
    cloud_by_category: dict[str, int],
    cloud_by_severity: dict[str, int],
    mapped: list[dict[str, Any]],
    unmapped: list[dict[str, Any]],
) -> bool:
    metric, op, threshold = _condition_parts(condition)
    if not metric:
        return False

    if _is_zero_new_condition(metric, op, threshold):
        mapped.append(
            _mapped_entry(metric, op or "GT", "0", "gate.mode", _ZERO_NEW_MODE)
        )
        return True

    entry = (
        _try_map_percent(metric, op, threshold, cli_gate)
        or _try_map_count(
            metric,
            op,
            threshold,
            _CATEGORY_METRIC_MAP,
            prefix="gate.by_category",
            cli_gate=cli_gate,
            cloud_bucket=cloud_by_category,
        )
        or _try_map_count(
            metric,
            op,
            threshold,
            _SEVERITY_METRIC_MAP,
            prefix="gate.by_severity",
            cli_gate=cli_gate,
            cloud_bucket=cloud_by_severity,
        )
    )
    if entry is not None:
        mapped.append(entry)
    else:
        unmapped.append(
            {
                "metric": metric,
                "op": op or None,
                "error": str(threshold) if threshold is not None else None,
            }
        )
    return False


def _resolve_cloud_gate_mode(
    zero_new: bool,
    by_category: dict[str, int],
    by_severity: dict[str, int],
) -> str:
    if zero_new:
        return _ZERO_NEW_MODE
    if by_category and by_severity:
        return "both"
    if by_category:
        return "category"
    if by_severity:
        return "severity"
    return _ZERO_NEW_MODE


def _extract_gate_name(payload: dict[str, Any]) -> str | None:
    gate_name = payload.get("name")
    if not isinstance(gate_name, str) and isinstance(payload.get("qualityGate"), dict):
        gate_name = payload["qualityGate"].get("name")
    if isinstance(gate_name, str) and gate_name.strip():
        return gate_name.strip()
    return None


def _build_cloud_gate(
    mode: str,
    cli_gate: dict[str, Any],
    by_category: dict[str, int],
    by_severity: dict[str, int],
) -> dict[str, Any]:
    cloud_gate: dict[str, Any] = {"enabled": True, "mode": mode}
    for pct_key in (
        "min_coverage",
        "min_new_coverage",
        "max_duplication",
        "max_new_duplication",
    ):
        if pct_key in cli_gate:
            cloud_gate[pct_key] = cli_gate[pct_key]
    if by_category and mode in {"category", "both"}:
        cloud_gate["by_category"] = by_category
    if by_severity and mode in {"severity", "both"}:
        cloud_gate["by_severity"] = by_severity
    return cloud_gate


def map_sonar_quality_gate(payload: dict[str, Any]) -> dict[str, Any]:
    """Map a SonarQube/SonarCloud /api/qualitygates/show export into Skylos gate config."""
    conditions = _extract_conditions(payload)
    cli_gate: dict[str, Any] = {}
    cloud_by_category: dict[str, int] = {}
    cloud_by_severity: dict[str, int] = {}
    mapped: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []
    zero_new = False

    for condition in conditions:
        if _map_single_condition(
            condition,
            cli_gate=cli_gate,
            cloud_by_category=cloud_by_category,
            cloud_by_severity=cloud_by_severity,
            mapped=mapped,
            unmapped=unmapped,
        ):
            zero_new = True

    mode = _resolve_cloud_gate_mode(zero_new, cloud_by_category, cloud_by_severity)
    return {
        "name": _extract_gate_name(payload),
        "cli_gate": cli_gate,
        "cloud_gate": _build_cloud_gate(
            mode, cli_gate, cloud_by_category, cloud_by_severity
        ),
        "mapped_conditions": mapped,
        "unmapped_conditions": unmapped,
    }


def _strip_component_prefix(component: Any) -> str | None:
    if not isinstance(component, str) or not component.strip():
        return None
    raw = component.strip()
    if ":" in raw:
        raw = raw.rsplit(":", 1)[-1]
    normalized = raw.replace("\\", "/").lstrip("/")
    return normalized[:300] or None


def _triage_disposition(issue: dict[str, Any]) -> tuple[str, str] | None:
    resolution = str(issue.get("resolution") or "").strip().upper()
    issue_status = str(
        issue.get("issueStatus") or issue.get("status") or ""
    ).strip().upper()
    if resolution in _FALSE_POSITIVE_STATES or issue_status in _FALSE_POSITIVE_STATES:
        return "false_positive", resolution or issue_status
    if resolution in _ACCEPTED_STATES or issue_status in _ACCEPTED_STATES:
        return "risk_accepted", resolution or issue_status
    return None


def _last_comment_summary(issue: dict[str, Any]) -> str | None:
    comments = issue.get("comments")
    if not isinstance(comments, list) or not comments:
        return None
    for entry in reversed(comments):
        if isinstance(entry, dict) and isinstance(entry.get("markdown"), str):
            text = " ".join(entry["markdown"].split()).strip()
            if text:
                return text[:240]
    return None


def _issue_line(item: dict[str, Any]) -> int | None:
    line_val = item.get("line")
    if isinstance(line_val, int) and not isinstance(line_val, bool) and line_val > 0:
        return line_val
    text_range = item.get("textRange")
    if isinstance(text_range, dict):
        start_line = text_range.get("startLine")
        if isinstance(start_line, int) and not isinstance(start_line, bool) and start_line > 0:
            return start_line
    return None


def _triage_record(
    item: dict[str, Any], disposition: str, sonar_resolution: str
) -> dict[str, Any]:
    return {
        "sonar_key": str(item.get("key") or "")[:120] or None,
        "sonar_rule": str(item.get("rule") or "")[:120] or None,
        "file": _strip_component_prefix(item.get("component")),
        "line": _issue_line(item),
        "disposition": disposition,
        "sonar_resolution": sonar_resolution,
        "message": " ".join(str(item.get("message") or "").split())[:240] or None,
        "comment": _last_comment_summary(item),
        "updated_at": str(item.get("updateDate") or "")[:40] or None,
    }


def extract_sonar_triage_decisions(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract reviewed Sonar FALSE-POSITIVE / WONTFIX / ACCEPTED issues for migration review."""
    raw_issues = payload.get("issues")
    if not isinstance(raw_issues, list):
        raise TypeError("Sonar issues JSON must contain an 'issues' array")

    decisions: list[dict[str, Any]] = []
    counts = {"false_positive": 0, "risk_accepted": 0}
    total_reviewed = 0

    for item in raw_issues:
        if not isinstance(item, dict):
            continue
        mapped = _triage_disposition(item)
        if mapped is None:
            continue
        disposition, sonar_resolution = mapped
        total_reviewed += 1
        counts[disposition] += 1
        if len(decisions) < MAX_TRIAGE_DECISIONS:
            decisions.append(_triage_record(item, disposition, sonar_resolution))

    return {
        "total_issues_scanned": len(raw_issues),
        "total_reviewed_decisions": total_reviewed,
        "by_disposition": counts,
        "truncated": total_reviewed > len(decisions),
        "decisions": decisions,
    }
