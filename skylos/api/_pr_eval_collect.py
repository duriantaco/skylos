"""Fail-soft static PR evaluation collectors for CLI and CI uploads.

None of these collectors execute scanned repository code. Every collector runs
purely on Git diffs and ASTs so both local `skylos cloud` uploads and
untrusted-checkout CI `pr-scan` jobs populate the same PR signals safely.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

_LOGGER = logging.getLogger(__name__)
_SHA_RE = re.compile(r"[0-9a-f]{40,64}\Z", re.IGNORECASE)
_FINDING_SECTIONS = ("danger", "secrets", "quality", "ai_defects", "reliability")


def _collect_static_risk_review(target: str, base_sha: str) -> dict[str, Any] | None:
    from skylos.cicd.approval import analyze_change
    from skylos.commands.risk_review_cmd import build_payload, decide

    approval = analyze_change(target, base_sha, config_ref=base_sha)
    exit_code, verdict = decide(approval, None)
    payload = build_payload(approval, None, exit_code=exit_code, verdict=verdict)
    raw = payload.get("approval")
    return raw if isinstance(raw, dict) else None


def _collect_static_change_map(target: str, base_sha: str) -> dict[str, Any] | None:
    from skylos.changemap.engine import build_change_map

    raw = build_change_map(target, base_sha)
    return raw if isinstance(raw, dict) else None


_TARGET_CHANGE_STATUS_MAP = {
    "different": "difference",
    "equivalent": "no_modeled_difference",
    "unchanged": "no_modeled_difference",
}


def _count_comparison_statuses(comparisons: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for comp in comparisons:
        key = str(comp.get("status") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _first_nonempty_reason(raw_reasons: Any) -> str | None:
    if not isinstance(raw_reasons, list):
        return None
    for reason in raw_reasons:
        if isinstance(reason, str) and reason:
            return reason
    return None


def _behavior_drift_from_target_changes(
    root: Path, base_sha: str, commit: str
) -> dict[str, Any] | None:
    from skylos.verification.changes import compare_target_changes

    reports = compare_target_changes([root], base_ref=base_sha)
    if not reports or not isinstance(reports[0], dict):
        return None
    report = reports[0]
    status = _TARGET_CHANGE_STATUS_MAP.get(str(report.get("status") or ""), "inconclusive")
    raw_comps = report.get("comparisons")
    comparisons = [c for c in raw_comps if isinstance(c, dict)] if isinstance(raw_comps, list) else []
    body_counts = _count_comparison_statuses(comparisons)
    partial = _first_nonempty_reason(report.get("reasons")) if status == "inconclusive" else None
    return {
        "schema": "skylos.python-history.v1",
        "status": status,
        "base": base_sha,
        "head": commit,
        "partial": partial,
        "summary": {
            "accepted": body_counts.get("equivalent", 0),
            "rejected": body_counts.get("different", 0),
            "unpaired_or_unsupported": body_counts.get("unknown", 0),
            "body_results": body_counts,
        },
        "behavior": {"comparisons": comparisons},
    }


def _collect_static_behavior_drift(
    root: Path, base_sha: str, commit: str
) -> dict[str, Any] | None:
    try:
        from skylos.verification.history import compare_revisions
    except ImportError:
        return _behavior_drift_from_target_changes(root, base_sha, commit)
    report, _examples = compare_revisions(root, base_sha, commit)
    return report if isinstance(report, dict) else None


def _changed_ranges_by_file(
    root: Path, base_sha: str
) -> dict[str, list[tuple[int, int]]]:
    from skylos.cicd.review import get_changed_line_ranges

    ranges_by_file: dict[str, list[tuple[int, int]]] = {}
    for entry in get_changed_line_ranges(base_sha, cwd=root):
        rel = str(entry.get("file") or "").replace("\\", "/").lstrip("./")
        start, end = entry.get("start"), entry.get("end")
        if rel and isinstance(start, int) and isinstance(end, int):
            ranges_by_file.setdefault(rel, []).append((start, end))
    return ranges_by_file


def _finding_on_changed_lines(
    finding: dict[str, Any],
    root: Path,
    ranges_by_file: dict[str, list[tuple[int, int]]],
) -> bool:
    raw_file = finding.get("file") or finding.get("file_path")
    if not isinstance(raw_file, str) or not raw_file:
        return False
    rel = raw_file.replace("\\", "/").lstrip("./")
    try:
        resolved = Path(raw_file).resolve()
        if resolved.is_relative_to(root):
            rel = resolved.relative_to(root).as_posix()
    except OSError as exc:
        _LOGGER.debug("Could not resolve finding path %s: %s", raw_file, exc)
    ranges = ranges_by_file.get(rel)
    line = finding.get("line") or finding.get("line_number")
    return bool(ranges) and isinstance(line, int) and any(s <= line <= e for s, e in ranges)


def _collect_static_risk_passport(
    result: dict[str, Any], root: Path, base_sha: str
) -> dict[str, Any] | None:
    from skylos.cicd.risk_passport import build_risk_passport

    ranges_by_file = _changed_ranges_by_file(root, base_sha)
    all_findings = [
        item
        for section in _FINDING_SECTIONS
        if isinstance(result.get(section), list)
        for item in result[section]
        if isinstance(item, dict)
    ]
    diff_findings = [
        item for item in all_findings if _finding_on_changed_lines(item, root, ranges_by_file)
    ]
    provenance = result.get("provenance") if isinstance(result.get("provenance"), dict) else None
    raw = build_risk_passport(
        all_findings=all_findings, diff_findings=diff_findings, provenance=provenance
    )
    return raw if isinstance(raw, dict) else None


def attach_static_pr_eval_receipts(
    result: dict[str, Any],
    target: str,
    *,
    root: Path,
    base_sha: str,
    commit: str,
) -> None:
    """Attach bounded, 100%-static PR eval signals without executing repo code."""
    if not isinstance(result, dict):
        return
    if not (_SHA_RE.fullmatch(base_sha) and _SHA_RE.fullmatch(commit)):
        return
    if base_sha.lower() == commit.lower():
        return
    resolved_root = Path(root).resolve()
    collectors = (
        ("risk_review", lambda: _collect_static_risk_review(target, base_sha)),
        ("change_map", lambda: _collect_static_change_map(target, base_sha)),
        ("risk_passport", lambda: _collect_static_risk_passport(result, resolved_root, base_sha)),
        ("behavior_drift", lambda: _collect_static_behavior_drift(resolved_root, base_sha, commit)),
    )
    for key, collector in collectors:
        if key in result:
            continue
        try:
            value = collector()
        except Exception as exc:
            _LOGGER.debug("Static PR eval %s skipped: %s", key, exc)
            continue
        if isinstance(value, dict):
            result[key] = value


def _resolve_git_root(project_root: Path) -> Path:
    from skylos.core.git_context import GitContext

    try:
        return Path(GitContext.from_path(project_root).root).resolve()
    except Exception:
        return project_root.resolve()


def _receipt_base_and_head(
    project_root: Path, done_receipt: dict[str, Any] | None
) -> tuple[Path, str, str] | None:
    if not isinstance(done_receipt, dict):
        return None
    base = (done_receipt.get("base") or {}).get("sha")
    head = (done_receipt.get("head") or {}).get("sha")
    valid = (
        isinstance(base, str)
        and isinstance(head, str)
        and bool(_SHA_RE.fullmatch(base))
        and bool(_SHA_RE.fullmatch(head))
        and base.lower() != head.lower()
    )
    if not valid:
        return None
    return _resolve_git_root(project_root), base, head


def _branch_base_and_head(
    project_root: Path, done_receipt: dict[str, Any] | None
) -> tuple[Path, str, str] | None:
    from skylos.done.base import DoneError, NothingToCompare, open_default_comparison

    from_receipt = _receipt_base_and_head(project_root, done_receipt)
    if from_receipt is not None:
        return from_receipt
    try:
        comparison = open_default_comparison(project_root)
    except (DoneError, NothingToCompare, OSError):
        return None
    if comparison.base_sha.lower() == comparison.head_sha.lower():
        return None
    return comparison.root.resolve(), comparison.base_sha, comparison.head_sha


def attach_branch_pr_eval_receipts(
    result: dict[str, Any],
    project_root: Path,
    *,
    done_receipt: dict[str, Any] | None = None,
) -> None:
    """Attach static PR eval signals when uploading a branch with commits vs base."""
    resolved = _branch_base_and_head(project_root, done_receipt)
    if resolved is None:
        return
    repo_root, base_sha, head_sha = resolved
    attach_static_pr_eval_receipts(
        result,
        str(project_root),
        root=repo_root,
        base_sha=base_sha,
        commit=head_sha,
    )
