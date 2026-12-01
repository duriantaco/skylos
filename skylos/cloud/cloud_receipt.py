from __future__ import annotations

from urllib.parse import quote

from skylos.cloud.upload_destination import (
    UploadDestination,
    _printable,
    with_cloud_destination,
)

DONE_NEXT_STEP = (
    "skylos done",
    "verify tests pass and catch weakened checks or reward hacking",
)

LOCAL_NEXT_STEPS = (
    (
        "skylos cloud",
        "track these per branch on Skylos Cloud (sends findings, not your repository)",
    ),
    ("skylos cicd init", "check every pull request in CI"),
)

FAILED_NEXT_STEP = (
    "  Next: fix the issues behind the failed gate, then run skylos cloud again."
)
UNVERIFIED_STANDING = "report only"
VERIFIED_STANDING = "verified CI upload"
RECEIPT_VERDICTS = {"pass": "pass", "fail": "fail", "incomplete": "unfinished"}


def local_next_steps(
    *, ci_configured: bool, has_changes: bool = False
) -> list[tuple[str, str]]:
    steps = [LOCAL_NEXT_STEPS[0]] if ci_configured else list(LOCAL_NEXT_STEPS)
    if has_changes:
        return [DONE_NEXT_STEP, *steps]
    return steps


_LOCAL_CACHE_PREFIXES = (
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    "__pycache__/",
    "htmlcov/",
)


def _is_local_cache_change(changed) -> bool:
    if changed.status != "added":
        return False
    path = changed.path or ""
    if path == ".coverage" or path.endswith(".egg-info") or ".egg-info/" in path:
        return True
    return path.startswith(_LOCAL_CACHE_PREFIXES) or "/__pycache__/" in path


def _detect_target_branch(context) -> str | None:
    from skylos.done.base import _git_text

    current = (_git_text(context, "branch", "--show-current") or "").strip()
    head = (
        _git_text(
            context, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"
        )
        or ""
    ).strip()
    base = None
    if head.startswith("origin/"):
        base = head
    else:
        for ref in ("origin/main", "origin/master"):
            if _git_text(
                context, "rev-parse", "--verify", "--quiet", f"refs/remotes/{ref}"
            ):
                base = ref
                break
        if base is None:
            for branch in ("main", "master"):
                if _git_text(
                    context, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"
                ):
                    base = branch
                    break
    if not base or base == current:
        return None
    return base


def has_verifiable_git_changes(project_root) -> bool:
    """True when ``skylos done`` has uncommitted or branch changes to verify.

    Uses ``open_comparison`` and ``GitContext`` so repository clean filters are
    neutralized, subdirectories work, runtime/cache folders are ignored, and
    ``skylos done`` is only suggested when there are actual changes to check.
    """
    from skylos.done.base import DoneError, open_comparison

    try:
        comparison = open_comparison(project_root)
    except (DoneError, OSError):
        return False
    if any(not _is_local_cache_change(item) for item in comparison.changed):
        return True
    target = _detect_target_branch(comparison._context)
    if not target:
        return False
    try:
        committed = open_comparison(project_root, target)
    except (DoneError, OSError):
        return False
    return any(not _is_local_cache_change(item) for item in committed.changed)


def _gate_reasons(upload_resp: dict) -> list[str]:
    from skylos.api import _quality_gate_reasons

    gate = upload_resp.get("quality_gate")
    if not isinstance(gate, dict):
        return []
    return _quality_gate_reasons(gate.get("message"))


def _failed_detail(upload_resp: dict) -> str:
    from skylos.cloud.gate_status import new_issues_text

    reasons = _gate_reasons(upload_resp)
    if reasons:
        return "; ".join(reasons)
    gate = upload_resp.get("quality_gate")
    count = 0
    if isinstance(gate, dict) and isinstance(gate.get("new_violations"), int):
        count = gate["new_violations"]
    return new_issues_text(count, upload_resp.get("new_issue_baseline"))


def _gate_line(upload_resp: dict, base_url: str) -> str:
    from skylos.cloud.gate_status import gate_context
    from skylos.cloud.upload_status import (
        TRUSTED_UPLOADS,
        upload_trust,
        verification_heading,
    )

    passed = upload_resp.get("quality_gate_passed")
    reported = upload_resp.get("quality_gate_reported") is not False and isinstance(
        passed, bool
    )
    if upload_trust(upload_resp) not in TRUSTED_UPLOADS:
        line = f"✓ {verification_heading(upload_resp)}"
        if reported:
            line += f" · gate (not blocking): {'pass' if passed else 'fail'}"
        return line
    if upload_resp.get("quality_gate_reported") is False or not isinstance(
        passed, bool
    ):
        return "✓ Uploaded to Skylos Cloud (no quality gate result was reported)"
    context = gate_context(upload_resp, base_url)
    word = "FAILED"
    if passed:
        word = "PASSED"
    status = f"Quality gate: {word}"
    if context is not None:
        status = context.status(passed)
    if passed:
        return f"✓ {status}"
    return f"✗ {status} · {_failed_detail(upload_resp)}"


def _open_url(dest: UploadDestination, upload_resp: dict, base_url: str) -> str | None:
    from skylos.cloud.gate_status import details_url

    base = base_url.rstrip("/")
    scan_url = details_url(base, dest.project_id, upload_resp.get("scan_id"))
    if scan_url:
        return scan_url
    if dest.project_id:
        project_path = f"{base}/dashboard/projects/{quote(dest.project_id, safe='')}"
        return project_path
    return None


def _standing(upload_trust) -> str | None:
    if upload_trust == "unverified":
        return UNVERIFIED_STANDING
    if upload_trust == "verified_ci":
        return VERIFIED_STANDING
    if upload_trust == "trusted_api_key":
        return "trusted CI project token"
    return None


def sent_line(done_receipt, upload_resp: dict, done_note: str | None) -> str:
    """What reached Skylos Cloud and its standing, e.g.
    ``Sent: findings and the Done receipt (fail) · laptop upload, unverified
    until CI runs the workflow``."""
    what = "findings"
    if isinstance(done_receipt, dict):
        verdict = RECEIPT_VERDICTS.get(done_receipt.get("verdict"), "unfinished")
        what = f"findings and the Done receipt ({verdict})"
    parts = [what]
    standing = _standing(upload_resp.get("upload_trust"))
    if standing:
        parts.append(standing)
    # Optional Done configuration should not obscure the upload's standing.
    if done_note and not done_note.startswith(("no Done table", "the Done table")):
        parts.append(done_note)
    return "Sent: " + " · ".join(parts)


def cloud_receipt_lines(
    dest: UploadDestination | None,
    upload_resp: dict,
    base_url: str,
    *,
    ci_configured: bool,
    sent: str | None = None,
) -> list[str]:
    if dest is None:
        dest = UploadDestination(key_source="none")
    dest = with_cloud_destination(dest, upload_resp)
    lines = [_gate_line(upload_resp, base_url)]
    url = _open_url(dest, upload_resp, base_url)
    if url:
        lines.append(f"  Open: {url}")
    from skylos.cloud.upload_status import (
        TRUSTED_UPLOADS,
        local_scan_next_step,
        upload_trust,
        verification_receipt,
    )

    trust = upload_trust(upload_resp)
    if trust not in TRUSTED_UPLOADS:
        lines.append(f"  {verification_receipt(upload_resp, base_url)['message']}")
    if sent:
        lines.append(f"  {sent}")
    passed = upload_resp.get("quality_gate_passed")
    if trust == "unverified":
        lines.append(f"  {local_scan_next_step(ci_configured=ci_configured)}")
    if upload_resp.get("quality_gate_reported") is False:
        return [_printable(line) for line in lines]
    if passed is False:
        lines.append(FAILED_NEXT_STEP)
    return [_printable(line) for line in lines]
