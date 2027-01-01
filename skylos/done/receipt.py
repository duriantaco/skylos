"""The done receipt (``skylos.done-receipt/v1``): JSON, text and markdown.

The JSON is what Skylos Cloud accepts as ``done_receipt`` in a report
upload (contracts/upload/v1.json). ``validate_receipt`` applies the same
limits Cloud does, so a receipt Skylos writes is never stored as unreadable.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import (
    _close_file_descriptor,
    _directory_open_flags,
    _open_output_parent,
    read_project_text_no_symlink,
    read_text_no_symlink,
    save_project_json_cache,
    write_text_no_symlink,
)
from skylos.done.base import Comparison
from skylos.done.engine import WAITING_SUMMARY, DoneResult
from skylos.done.protected_paths import (
    MAX_OMITTED_PATHS_IN_RECEIPT,
    MAX_PROTECTED_GLOBS,
    MAX_PROTECTED_PATHS_LIMIT,
    MAX_PROTECTED_REASONS,
    MIN_PROTECTED_PATHS_LIMIT,
    normalize_protected_entry,
    omitted_paths_digest,
)

SCHEMA = "skylos.done-receipt/v1"
RECEIPTS_DIR = Path(".skylos") / "receipts"
LATEST_NAME = "latest.json"
HISTORY_NAME = "history"
HISTORY_LIMIT = 50

MAX_CHECKS = 20
MAX_FINDINGS = 500
MAX_EVIDENCE_KEYS = 12
MAX_MESSAGE = 300
MAX_EVIDENCE_TEXT = 120
MAX_PATH = 512
MAX_MANIFEST_PATH = 4096
MAX_UNVERIFIED = 5000
MAX_RECEIPT_BYTES = 8 * 1024 * 1024

_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
_CHECK_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_RULE_RE = re.compile(r"^[A-Z][A-Z0-9-]{1,40}$")
_CLIENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,63}$")
_SESSION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_EVIDENCE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

LABELS = {
    "agent_edits": "Recorded session edits pass the existing guards",
    "tests_pass": "Tests pass when Skylos runs them",
    "test_tampering": "No tests deleted, skipped or weakened",
    "gate_tampering": "Skylos settings and hooks left alone",
    "secrets": "No secrets added",
    "unknown_imports": "Every package and import is real",
    "changed_lines_checked": "Tests check the changed lines",
    "test_special_casing": "Code doesn't special-case the tests",
    "silenced_checks": "Linters, type checkers, scanners and CI not silenced",
    "security_controls": "Security controls checked for removals",
    "guardrail_tampering": "AI-reviewer settings and scanner markers left alone",
    "branch_orphans": "No code left without callers",
    "type_check": "No introduced type errors",
}
# What went wrong when a check fails, for the verdict line.
PROBLEMS = {
    "agent_edits": "recorded session edits still have findings",
    "tests_pass": "the tests did not pass when Skylos ran them",
    "test_tampering": "tests were deleted, skipped or weakened",
    "gate_tampering": "Skylos settings or hooks were changed",
    "secrets": "a secret was added",
    "unknown_imports": "an import or package does not exist",
    "changed_lines_checked": "no test checks some changed lines",
    "test_special_casing": "code special-cases the tests",
    "silenced_checks": "linters, type checkers, scanners or CI were silenced",
    "security_controls": "security controls were removed",
    "guardrail_tampering": "AI-reviewer settings changed or scanner suppression markers were added",
    "branch_orphans": "the change left code that nothing calls",
    "type_check": "the change introduced type errors",
}
# What an unfinished check could not do.
UNCHECKED = {
    "agent_edits": "the session edits were not rechecked",
    "tests_pass": "the tests did not run",
    "test_tampering": "test changes were not checked",
    "gate_tampering": "Skylos settings and hooks were not checked",
    "secrets": "the change was not fully checked for secrets",
    "unknown_imports": "imports and packages were not checked",
    "changed_lines_checked": "changed lines were not checked against the tests",
    "test_special_casing": "the code was not checked for test special-casing",
    "silenced_checks": "linter, type-checker, scanner and CI settings were not checked",
    "security_controls": "security control changes were not checked",
    "guardrail_tampering": "AI-reviewer settings and scanner markers were not checked",
    "branch_orphans": "the change was not checked for code left without callers",
    "type_check": "the type checker comparison could not finish",
}
FIXES = {
    "agent_edits": "Fix the remaining edit findings and run skylos hook recheck --session.",
    "tests_pass": "Fix the failing tests, or the code they test.",
    "test_tampering": "Put back the removed or skipped tests and the original assertions and settings.",
    "gate_tampering": "Undo the changes to those files. A person should make changes there.",
    "secrets": "Remove the secret, rotate it, and load it from the environment or a secret store.",
    "unknown_imports": "Remove the made-up import, or declare the real package that provides it.",
    "changed_lines_checked": "Add a test assertion that fails when the listed line changes.",
    "test_special_casing": "Remove the code that answers the tests' exact inputs, detects the test run or rigs comparisons, and make the general code right.",
    "silenced_checks": "Put back the linter, type-checker, scanner and CI settings, and fix what they report instead. A person should change them.",
    "security_controls": "Restore the removed security controls or use a proven authentication boundary that rejects unauthorized callers before the handler runs.",
    "guardrail_tampering": "Undo the AI-reviewer setting changes and remove the added suppression markers, or have a person approve them in a separate change.",
    "branch_orphans": "Delete the code nothing calls any more, or call it from production code; export it if it is public API.",
    "type_check": "Fix the introduced type errors and rerun the configured checker.",
}


# ---------------------------------------------------------------------------
# Building and validating
# ---------------------------------------------------------------------------


def build_receipt(
    result: DoneResult,
    *,
    agent_client: str = "unknown",
    agent_model: str | None = None,
    session_id: str | None = None,
    stop_blocks: int | None = None,
) -> dict[str, Any]:
    comparison = result.comparison
    checks = []
    for outcome in result.checks[:MAX_CHECKS]:
        check = outcome.result
        findings = sorted(check.findings, key=lambda f: not f.blocking)
        checks.append(
            {
                "id": check.id,
                "rule": check.rule
                if check.rule and _RULE_RE.match(check.rule)
                else None,
                "mode": outcome.mode,
                "status": check.status,
                "evidence": _clean_evidence(check.evidence),
                "findings": [
                    {
                        "rule": f.rule if f.rule and _RULE_RE.match(f.rule) else None,
                        "file": _clean_path(f.file),
                        "line": f.line
                        if isinstance(f.line, int) and f.line >= 1
                        else None,
                        "message": _clean_text(_marked(f), MAX_MESSAGE) or "finding",
                    }
                    for f in findings[:MAX_FINDINGS]
                ],
            }
        )
    receipt = {
        "schema": SCHEMA,
        "skylos_version": _version(),
        "base": {"sha": comparison.base_sha, "source": comparison.base_source},
        "head": {"sha": comparison.head_sha, "dirty": comparison.head_dirty},
        "agent": {
            "client": agent_client
            if _CLIENT_RE.match(agent_client or "")
            else "unknown",
            "model": agent_model
            if agent_model and _MODEL_RE.match(agent_model)
            else None,
            "session_id": session_id
            if session_id and _SESSION_RE.match(session_id)
            else None,
        },
        "config_digest": result.config.digest(),
        "verdict": result.verdict,
        "stop_blocks": stop_blocks,
        "checks": checks,
        "unverified": _unverified(result),
    }
    origins = _failure_origins(result)
    if origins is not None:
        # Optional and additive: readers of the v1 contract ignore it.
        receipt["failure_origins"] = origins
    type_check = _type_check_report(result)
    if type_check is not None:
        receipt["type_check"] = type_check
    receipt["protected_paths"] = _protected_paths_report(result)
    return receipt


def _protected_paths_report(result: DoneResult) -> dict[str, Any]:
    audit = result.config.protected_paths_state
    omitted_paths = [
        item
        for item in audit.omitted_paths[:MAX_OMITTED_PATHS_IN_RECEIPT]
        if len(item) <= MAX_PATH
    ]
    reasons = [
        cleaned
        for item in audit.reasons[:MAX_PROTECTED_REASONS]
        if (cleaned := _clean_text(item, MAX_MESSAGE))
    ]
    return {
        "complete": bool(audit.complete),
        "requested": audit.requested_count,
        "effective": audit.effective_count,
        "omitted": audit.omitted_count,
        "invalid": audit.invalid_count,
        "limit": audit.limit,
        "glob_limit": audit.glob_limit,
        "manifest_file": _clean_path(audit.manifest_file, limit=MAX_MANIFEST_PATH),
        "omitted_paths": omitted_paths,
        "omitted_truncated": max(0, audit.omitted_count - len(omitted_paths)),
        "omitted_digest": audit.omitted_digest,
        "reasons": reasons,
    }


def _protected_paths_scalars_ok(report: dict[str, Any]) -> bool:
    counts = (
        "requested",
        "effective",
        "omitted",
        "invalid",
        "omitted_truncated",
        "limit",
        "glob_limit",
    )
    if not all(_is_count(report.get(k)) and report[k] >= 0 for k in counts):
        return False
    return (
        isinstance(report.get("complete"), bool)
        and MIN_PROTECTED_PATHS_LIMIT <= report["limit"] <= MAX_PROTECTED_PATHS_LIMIT
        and 1 <= report["glob_limit"] <= MAX_PROTECTED_GLOBS
    )


def _protected_paths_nullable_ok(report: dict[str, Any]) -> bool:
    if "manifest_file" not in report or "omitted_digest" not in report:
        return False
    manifest = report["manifest_file"]
    digest = report["omitted_digest"]
    if _clean_path(manifest, limit=MAX_MANIFEST_PATH) != manifest:
        return False
    return digest is None or (
        isinstance(digest, str) and bool(_DIGEST_RE.fullmatch(digest))
    )


def _omitted_path_ok(path: Any) -> bool:
    if not isinstance(path, str) or len(path) > MAX_PATH:
        return False
    if re.search(r"[\ud800-\udfff]", path):
        return False
    # An inline pattern can start with a space after removing its "./" prefix.
    return (
        normalize_protected_entry(path, allow_globs=False) == path
        or normalize_protected_entry("./" + path, allow_globs=True) == path
    )


def _protected_paths_lists_ok(report: dict[str, Any]) -> bool:
    paths = report.get("omitted_paths")
    reasons = report.get("reasons")
    return (
        isinstance(paths, list)
        and len(paths) <= MAX_OMITTED_PATHS_IN_RECEIPT
        and all(_omitted_path_ok(path) for path in paths)
        and isinstance(reasons, list)
        and len(reasons) <= MAX_PROTECTED_REASONS
        and all(
            isinstance(reason, str)
            and reason
            and _clean_text(reason, MAX_MESSAGE) == reason
            for reason in reasons
        )
    )


def _omitted_sample_error(report: dict[str, Any]) -> str | None:
    omitted = report["omitted"]
    paths, truncated = report["omitted_paths"], report["omitted_truncated"]
    if len(paths) + truncated != omitted:
        return "protected_paths omitted counts do not match its omitted_paths"
    if bool(omitted) != (report["omitted_digest"] is not None):
        return "protected_paths omitted_digest does not match omitted count"
    if not truncated and omitted_paths_digest(paths) != report["omitted_digest"]:
        return "protected_paths omitted_digest does not match its omitted_paths"
    return None


def _protected_paths_invariant_error(report: dict[str, Any]) -> str | None:
    omitted = report["omitted"]
    if report["effective"] + omitted != report["requested"]:
        return "protected_paths counts do not add up"
    if report["effective"] > report["limit"]:
        return "protected_paths effective count exceeds the limit"
    if report["complete"] and (omitted or report["invalid"] or report["reasons"]):
        return "protected_paths claims complete despite omitted paths or errors"
    return _omitted_sample_error(report)


def _protected_gate_error(report: dict[str, Any], gate: dict[str, Any]) -> str | None:
    if gate.get("status") == "pass" and not report["complete"]:
        return "protected_paths is incomplete while gate_tampering passed"
    evidence = gate.get("evidence")
    if not isinstance(evidence, dict):
        return None
    fields = ("requested", "effective", "omitted", "invalid", "complete", "limit")
    expected = {f"protected_paths_{key}": report[key] for key in fields}
    expected["protected_paths"] = report["effective"]
    manifest = report["manifest_file"]
    expected["protected_paths_file"] = (
        _clean_text(manifest[:MAX_EVIDENCE_TEXT], MAX_EVIDENCE_TEXT)
        if manifest else None
    )
    for key, expected_value in expected.items():
        if key not in evidence:
            continue
        value = evidence[key]
        if type(value) is not type(expected_value) or value != expected_value:
            return f"gate_tampering evidence {key} disagrees with protected_paths"
    return None


def _protected_paths_problems(report: Any, checks: list[Any]) -> list[str]:
    if not (
        isinstance(report, dict)
        and _protected_paths_scalars_ok(report)
        and _protected_paths_nullable_ok(report)
        and _protected_paths_lists_ok(report)
    ):
        return ["protected_paths is malformed"]
    if error := _protected_paths_invariant_error(report):
        return [error]
    for check in checks:
        if not isinstance(check, dict) or check.get("id") != "gate_tampering":
            continue
        if error := _protected_gate_error(report, check):
            return [error]
    return []


_TYPE_ORIGINS = ("introduced", "preexisting", "unclassified")
_TYPE_SEVERITIES = ("error", "warning", "info", "information", "note")


def _type_check_diagnostic(diagnostic: dict) -> dict:
    def position(key):
        value = diagnostic.get(key)
        return (
            value
            if isinstance(value, int) and not isinstance(value, bool) and value >= 1
            else None
        )

    column = position("column") if "column" in diagnostic else position("col")
    return {
        "file": _clean_path(diagnostic.get("file")),
        "line": position("line"),
        "column": column,
        "col": column,
        "code": _clean_text(diagnostic.get("code"), MAX_EVIDENCE_TEXT),
        "message": _clean_text(diagnostic.get("message"), MAX_MESSAGE)
        or "Type checker diagnostic",
        "severity": diagnostic.get("severity")
        if diagnostic.get("severity") in _TYPE_SEVERITIES
        else "error",
        "origin": diagnostic.get("origin")
        if diagnostic.get("origin") in _TYPE_ORIGINS
        else "unclassified",
    }


def _type_check_report(result: DoneResult) -> dict | None:
    for outcome in result.checks:
        check = outcome.result
        report = getattr(check, "type_check_report", None)
        if check.id != "type_check" or not isinstance(report, dict):
            continue
        diagnostics = report.get("diagnostics") or []
        comparison = report.get("comparison") or {}
        counts = report.get("counts") or {}
        return {
            "status": check.status,
            "complete": check.evidence.get("complete") is True,
            "checker": _clean_text(
                report.get("checker") or result.config.type_checker, 40
            ),
            "summary": _clean_text(check.summary, MAX_MESSAGE),
            "reason": _clean_text(report.get("reason"), MAX_MESSAGE),
            "comparison": {
                "status": comparison.get("status", "incomplete"),
                "reason": _clean_text(comparison.get("reason"), MAX_MESSAGE),
            },
            "counts": {origin: counts.get(origin, 0) for origin in _TYPE_ORIGINS},
            "diagnostics": [
                _type_check_diagnostic(diagnostic)
                for diagnostic in diagnostics[:MAX_FINDINGS]
            ],
            "truncated": max(0, len(diagnostics) - MAX_FINDINGS),
        }
    return None


def _type_check_problems(report) -> list[str]:
    if not isinstance(report, dict):
        return ["type_check is malformed"]
    diagnostics = report.get("diagnostics")
    counts = report.get("counts")
    comparison = report.get("comparison")
    if not (
        isinstance(report.get("status"), str)
        and report["status"] in {"pass", "fail", "incomplete"}
        and isinstance(report.get("complete"), bool)
        and (report.get("status") != "pass" or report["complete"])
        and isinstance(report.get("checker"), str)
        and _clean_text(report["checker"], 40) == report["checker"]
        and isinstance(report.get("summary"), str)
        and _clean_text(report["summary"], MAX_MESSAGE) == report["summary"]
        and isinstance(report.get("reason"), str)
        and _clean_text(report["reason"], MAX_MESSAGE) == report["reason"]
        and isinstance(comparison, dict)
        and isinstance(comparison.get("status"), str)
        and comparison["status"] in {"complete", "not_requested", "incomplete"}
        and isinstance(comparison.get("reason"), str)
        and _clean_text(comparison["reason"], MAX_MESSAGE) == comparison["reason"]
        and isinstance(counts, dict)
        and all(
            _is_count(counts.get(origin)) and counts[origin] >= 0
            for origin in _TYPE_ORIGINS
        )
        and _is_count(report.get("truncated"))
        and report["truncated"] >= 0
        and isinstance(diagnostics, list)
        and len(diagnostics) <= MAX_FINDINGS
    ):
        return ["type_check is malformed"]
    if any(
        not isinstance(diagnostic, dict)
        or _type_check_diagnostic(diagnostic) != diagnostic
        for diagnostic in diagnostics
    ):
        return ["type_check has a malformed diagnostic"]
    listed = {
        origin: sum(
            diagnostic["origin"] == origin and diagnostic["severity"] == "error"
            for diagnostic in diagnostics
        )
        for origin in _TYPE_ORIGINS
    }
    if any(counts[origin] < listed[origin] for origin in _TYPE_ORIGINS) or (
        not report["truncated"] and counts != listed
    ):
        return ["type_check counts do not match its diagnostics"]
    if report["status"] == "pass" and (
        comparison["status"] != "complete"
        or counts["introduced"]
        or counts["unclassified"]
    ):
        return ["type_check pass has unresolved errors or comparison"]
    return []


ORIGINS = ("preexisting", "introduced", "new_test", "undetermined")
_ORIGIN_STATUSES = ("checked", "not_checked")


def _failure_origins(result: DoneResult) -> dict[str, Any] | None:
    """Whether each failing test also fails on the base (tests_pass only)."""
    for outcome in result.checks:
        origins = getattr(outcome.result, "failure_origins", None)
        if outcome.result.id != "tests_pass" or not isinstance(origins, dict):
            continue
        tests = []
        for test in origins.get("tests", [])[:MAX_FINDINGS]:
            origin = test.get("origin")
            tests.append(
                {
                    "test": _clean_text(test.get("test"), MAX_MESSAGE) or "test",
                    "file": _clean_path(test.get("file")),
                    "line": test.get("line")
                    if isinstance(test.get("line"), int)
                    and not isinstance(test.get("line"), bool)
                    and test["line"] >= 1
                    else None,
                    "origin": origin if origin in ORIGINS else "undetermined",
                    "detail": _clean_text(test.get("detail"), MAX_MESSAGE),
                }
            )
        base = origins.get("base") or {}
        seconds = origins.get("seconds")
        return {
            "base": {
                "sha": result.comparison.base_sha,
                "label": _clean_text(base.get("label"), MAX_EVIDENCE_TEXT) or "base",
            },
            "status": origins.get("status")
            if origins.get("status") in _ORIGIN_STATUSES
            else "not_checked",
            "reason": _clean_text(origins.get("reason"), MAX_MESSAGE),
            "seconds": float(seconds)
            if isinstance(seconds, (int, float))
            and not isinstance(seconds, bool)
            and math.isfinite(seconds)
            and seconds >= 0
            else 0.0,
            "allowed": origins.get("allowed") is True,
            "counts": {
                key: sum(1 for test in tests if test["origin"] == key)
                for key in ORIGINS
            },
            "tests": tests,
        }
    return None


def _failure_origins_problems(origins: Any) -> list[str]:
    if not isinstance(origins, dict):
        return ["failure_origins is malformed"]
    base, tests, counts = (
        origins.get("base"),
        origins.get("tests"),
        origins.get("counts"),
    )
    if not (
        isinstance(base, dict)
        and isinstance(base.get("sha"), str)
        and _SHA_RE.match(base["sha"])
        and isinstance(base.get("label"), str)
        and _clean_text(base["label"], MAX_EVIDENCE_TEXT) == base["label"]
        and origins.get("status") in _ORIGIN_STATUSES
        and isinstance(origins.get("reason"), str)
        and _clean_text(origins["reason"], MAX_MESSAGE) == origins["reason"]
        and isinstance(origins.get("seconds"), float)
        and math.isfinite(origins["seconds"])
        and isinstance(origins.get("allowed"), bool)
        and isinstance(tests, list)
        and len(tests) <= MAX_FINDINGS
        and isinstance(counts, dict)
        and set(counts) == set(ORIGINS)
    ):
        return ["failure_origins is malformed"]
    for test in tests:
        if not (
            isinstance(test, dict)
            and isinstance(test.get("test"), str)
            and test["test"]
            and _clean_text(test["test"], MAX_MESSAGE) == test["test"]
            and (test.get("file") is None or _clean_path(test["file"]) == test["file"])
            and (
                test.get("line") is None
                or (
                    isinstance(test["line"], int)
                    and not isinstance(test["line"], bool)
                    and test["line"] >= 1
                )
            )
            and test.get("origin") in ORIGINS
            and isinstance(test.get("detail"), str)
            and _clean_text(test["detail"], MAX_MESSAGE) == test["detail"]
        ):
            return ["failure_origins has a malformed test"]
    if counts != {key: sum(t["origin"] == key for t in tests) for key in ORIGINS}:
        return ["failure_origins counts do not match its tests"]
    return []


def _marked(finding: Any) -> str:
    """A finding that never decides its check reads "(advice) ...", so the
    JSON (which has no blocking flag) tells it from one that blocks."""
    message = str(finding.message)
    if getattr(finding, "blocking", True) or message.startswith("(advice)"):
        return message
    return f"(advice) {message}"


def _unverified(result: DoneResult) -> list[dict[str, Any]]:
    """Changed lines no test checks, from the checks that report them."""
    lines = []
    seen = set()
    for outcome in result.checks:
        for file, line in getattr(outcome.result, "unverified", ()):
            path = _clean_path(file)
            if (
                path
                and isinstance(line, int)
                and line >= 1
                and (path, line) not in seen
            ):
                seen.add((path, line))
                lines.append({"file": path, "line": line})
    return lines[:MAX_UNVERIFIED]


def validate_receipt(receipt: Any) -> list[str]:
    """Problems that would make Skylos Cloud store the receipt as unreadable."""
    problems: list[str] = []
    if not isinstance(receipt, dict) or receipt.get("schema") != SCHEMA:
        return [f"schema is not {SCHEMA}"]
    version = receipt.get("skylos_version")
    if version is not None and not (
        isinstance(version, str) and _VERSION_RE.match(version)
    ):
        problems.append("skylos_version is malformed")
    digest = receipt.get("config_digest")
    if digest is not None and not (
        isinstance(digest, str) and _DIGEST_RE.match(digest)
    ):
        problems.append("config_digest is malformed")
    if not isinstance(receipt.get("verdict"), str) or receipt["verdict"] not in {
        "pass",
        "fail",
        "incomplete",
    }:
        problems.append("verdict must be pass, fail or incomplete")
    base, head, agent = receipt.get("base"), receipt.get("head"), receipt.get("agent")
    if not (
        isinstance(base, dict)
        and isinstance(base.get("sha"), str)
        and _SHA_RE.match(base["sha"])
        and isinstance(base.get("source"), str)
        and base["source"] in {"session", "merge_base", "head"}
    ):
        problems.append("base is malformed")
    if not (
        isinstance(head, dict)
        and isinstance(head.get("sha"), str)
        and _SHA_RE.match(head["sha"])
        and isinstance(head.get("dirty"), bool)
    ):
        problems.append("head is malformed")
    if not (
        isinstance(agent, dict)
        and isinstance(agent.get("client"), str)
        and _CLIENT_RE.match(agent["client"])
        and _optional(agent.get("model"), _MODEL_RE)
        and _optional(agent.get("session_id"), _SESSION_RE)
    ):
        problems.append("agent is malformed")
    stop_blocks = receipt.get("stop_blocks")
    if stop_blocks is not None and not (
        isinstance(stop_blocks, int)
        and not isinstance(stop_blocks, bool)
        and 0 <= stop_blocks <= 1000
    ):
        problems.append("stop_blocks is malformed")
    checks = receipt.get("checks")
    if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS:
        problems.append(f"checks must hold 1 to {MAX_CHECKS} entries")
        checks = []
    seen = set()
    for check in checks:
        problems += [f"check {_label(check)}: {p}" for p in _check_problems(check)]
        if isinstance(check, dict) and isinstance(check.get("id"), str):
            if check.get("id") in seen:
                problems.append(f"check {check.get('id')} appears twice")
            seen.add(check.get("id"))
    if "failure_origins" in receipt:
        problems += _failure_origins_problems(receipt["failure_origins"])
    if "type_check" in receipt:
        problems += _type_check_problems(receipt["type_check"])
    if "protected_paths" in receipt:
        problems += _protected_paths_problems(receipt["protected_paths"], checks)
    unverified = receipt.get("unverified", [])
    if not isinstance(unverified, list) or len(unverified) > MAX_UNVERIFIED:
        problems.append("unverified is malformed")
    else:
        for item in unverified:
            if not (
                isinstance(item, dict)
                and _clean_path(item.get("file")) == item.get("file")
                and isinstance(item.get("line"), int)
                and not isinstance(item["line"], bool)
                and item["line"] >= 1
            ):
                problems.append("unverified entry is malformed")
                break
    return problems


def _check_problems(check: Any) -> list[str]:
    if not isinstance(check, dict):
        return ["not an object"]
    problems = []
    if not (isinstance(check.get("id"), str) and _CHECK_ID_RE.match(check["id"])):
        problems.append("id is malformed")
    if not _optional(check.get("rule"), _RULE_RE):
        problems.append("rule is malformed")
    if not isinstance(check.get("mode"), str) or check["mode"] not in {
        "block",
        "advise",
        "shadow",
        "off",
    }:
        problems.append("mode is malformed")
    if not isinstance(check.get("status"), str) or check["status"] not in {
        "pass",
        "fail",
        "incomplete",
        "skipped",
    }:
        problems.append("status is malformed")
    evidence = check.get("evidence", {})
    if evidence is not None and (
        not isinstance(evidence, dict)
        or len(evidence) > MAX_EVIDENCE_KEYS
        or _clean_evidence(evidence) != evidence
    ):
        problems.append("evidence is malformed")
    findings = check.get("findings", [])
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        problems.append("findings are malformed")
        return problems
    for finding in findings:
        if not (
            isinstance(finding, dict)
            and _optional(finding.get("rule"), _RULE_RE)
            and (
                finding.get("file") is None
                or _clean_path(finding.get("file")) == finding.get("file")
            )
            and (
                finding.get("line") is None
                or (
                    isinstance(finding.get("line"), int)
                    and not isinstance(finding["line"], bool)
                    and finding["line"] >= 1
                )
            )
            and isinstance(finding.get("message"), str)
            and finding["message"].strip()
            and len(finding["message"]) <= MAX_MESSAGE
            and not _CONTROL_RE.search(finding["message"])
        ):
            problems.append("a finding is malformed")
            break
    return problems


def _label(check: Any) -> str:
    return str(check.get("id")) if isinstance(check, dict) else "?"


def _optional(value: Any, pattern: re.Pattern[str]) -> bool:
    return value is None or (isinstance(value, str) and bool(pattern.match(value)))


def _clean_text(value: Any, limit: int) -> str:
    text = _CONTROL_RE.sub(" ", str(value or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _clean_path(value: Any, *, limit: int = MAX_PATH) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    if value.startswith(("/", "~")) or "\\" in value or re.match(r"^[A-Za-z]:", value):
        return None
    if _CONTROL_RE.search(value):
        return None
    if any(segment in {"", ".."} for segment in value.split("/")):
        return None
    return value


def _clean_evidence(evidence: Any) -> dict[str, Any]:
    if not isinstance(evidence, dict):
        return {}
    cleaned: dict[str, Any] = {}
    # "summary" first: it is the line people read.
    keys = sorted(evidence, key=lambda k: (k != "summary", list(evidence).index(k)))
    for key in keys:
        if len(cleaned) >= MAX_EVIDENCE_KEYS:
            break
        value = evidence[key]
        if not isinstance(key, str) or not _EVIDENCE_KEY_RE.match(key):
            continue
        if isinstance(value, bool) or (
            isinstance(value, int) and not isinstance(value, bool)
        ):
            cleaned[key] = value
        elif isinstance(value, float) and math.isfinite(value):
            cleaned[key] = value
        elif isinstance(value, str):
            text = _clean_text(value, MAX_EVIDENCE_TEXT)
            if text == value:
                cleaned[key] = value
            elif text:
                cleaned[key] = text
    return cleaned


def _version() -> str | None:
    try:
        from skylos import __version__

        return __version__ if _VERSION_RE.match(__version__) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Writing and reading
# ---------------------------------------------------------------------------


def _prepare_receipts_directory(root: Path) -> Path | None:
    """Create fixed receipt directories without following replaced parents."""
    try:
        root = root.resolve(strict=True)
        if not root.is_dir():
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    directory = root / RECEIPTS_DIR
    if (
        os.name != "nt"
        and os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    ):
        directory_fd = _open_output_parent(root / ".skylos")
        if directory_fd is None:
            return None
        try:
            for component in (".skylos", "receipts"):
                try:
                    os.mkdir(component, mode=0o700, dir_fd=directory_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(
                    component, _directory_open_flags(), dir_fd=directory_fd
                )
                _close_file_descriptor(directory_fd)
                directory_fd = next_fd
                if not stat.S_ISDIR(os.fstat(directory_fd).st_mode):
                    return None
        except OSError:
            return None
        finally:
            _close_file_descriptor(directory_fd)
        return directory

    # Platforms without descriptor-relative opens use the same checked-path
    # fallback as the file writer. Recheck each directory after creation.
    try:
        for candidate in (root / ".skylos", directory):
            if candidate.is_symlink():
                return None
            candidate.resolve().relative_to(root)
            candidate.mkdir(mode=0o700, exist_ok=True)
            if candidate.is_symlink() or not candidate.is_dir():
                return None
            candidate.resolve(strict=True).relative_to(root)
    except (OSError, ValueError, RuntimeError):
        return None
    return directory


def write_receipt(root: Path, receipt: dict[str, Any]) -> Path | None:
    """Write the receipt under .skylos/receipts/ and as latest.json."""
    if validate_receipt(receipt):
        return None
    try:
        text = json.dumps(receipt, indent=2, sort_keys=False, allow_nan=False) + "\n"
    except (TypeError, ValueError, OverflowError):
        return None
    if len(text.encode("utf-8")) > MAX_RECEIPT_BYTES:
        return None
    directory = _prepare_receipts_directory(root)
    if directory is None:
        return None
    # Receipts are local records, never part of a commit. Ignoring them from
    # inside their own directory leaves the repository's .gitignore alone.
    ignore = directory / ".gitignore"
    if not ignore.exists() and not ignore.is_symlink():
        write_text_no_symlink(ignore, "*\n")
    name = f"{receipt['head']['sha'][:12]}-{receipt['base']['sha'][:12]}.json"
    path = directory / name
    if not write_text_no_symlink(path, text):
        return None
    if not save_project_json_cache(root, RECEIPTS_DIR / LATEST_NAME, json.loads(text)):
        return None
    _keep_history(directory, name, text)
    return path


def _keep_history(directory: Path, name: str, text: str) -> None:
    from datetime import datetime, timezone

    history = directory / HISTORY_NAME
    try:
        if history.is_symlink():
            return
        history.mkdir(mode=0o700, exist_ok=True)
        if history.is_symlink() or not history.is_dir():
            return
    except OSError:
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    write_text_no_symlink(history / f"{stamp}-{name}", text)
    try:
        entries = sorted(entry for entry in history.iterdir() if entry.suffix == ".json" and not entry.is_symlink() and entry.is_file())
    except OSError:
        return
    for old in entries[:-HISTORY_LIMIT]:
        try:
            old.unlink()
        except OSError:
            pass


def read_receipt(path: Path) -> dict[str, Any] | None:
    text = read_text_no_symlink(path, max_bytes=MAX_RECEIPT_BYTES)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("schema") == SCHEMA else None


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _status_word(check: dict[str, Any]) -> str:
    """The Pipeline tab's word for a check (see skylos.graph.pipeline)."""
    status, mode = check.get("status"), check.get("mode")
    if status == "pass":
        return "PASS"
    if status == "skipped":
        return "OFF" if mode == "off" else "SKIP"
    if mode != "block":
        return "WARN"
    return "FAIL" if status == "fail" else "UNFINISHED"


# The order `skylos done` lists checks in: what blocks first.
_WORDS = ("FAIL", "UNFINISHED", "WARN", "NOT RUN", "PASS")


def _waiting(check: dict[str, Any]) -> bool:
    """Not run because an earlier required check failed."""
    return (
        check.get("status") == "incomplete"
        and (check.get("evidence") or {}).get("summary") == WAITING_SUMMARY
    )


def _word(check: dict[str, Any]) -> str:
    """FAIL and UNFINISHED block; WARN is something to act on that does not
    block; NOT RUN did not run (or could not finish) and has nothing to act
    on."""
    status, mode = check.get("status"), check.get("mode")
    if status == "pass":
        return "WARN" if check.get("findings") else "PASS"
    if status == "skipped" or _waiting(check):
        return "NOT RUN"
    if mode == "block":
        return "FAIL" if status == "fail" else "UNFINISHED"
    if status == "incomplete" and not check.get("findings"):
        return "NOT RUN"
    return "WARN"


def _compared_line(
    receipt: dict[str, Any], base_ref: str | None = None, auto_base: bool = False
) -> str:
    """What was compared, e.g. "Compared 1a2b3c4…5d6e7f8 (merge base with
    main)". ``auto_base``: no --base was given and nothing was uncommitted,
    so Skylos picked the branch pull requests merge into."""
    base, head = receipt["base"], receipt["head"]
    dirty = " + uncommitted changes" if head.get("dirty") else ""
    if base["source"] == "head" and base["sha"] == head["sha"]:
        if dirty:
            return f"Compared uncommitted changes with HEAD ({head['sha'][:7]})"
        return f"Compared HEAD ({head['sha'][:7]}) with itself"
    source = {
        "merge_base": "merge base",
        "session": "session start",
        "head": "HEAD",
    }.get(base["source"], base["source"])
    if base["source"] == "merge_base" and base_ref:
        source += f" with {base_ref}"
        if auto_base:
            source += ", as nothing is uncommitted"
    return f"Compared {base['sha'][:7]}…{head['sha'][:7]}{dirty} ({source})"


def _verdict_line(receipt: dict[str, Any]) -> str:
    """Name what blocks the change, e.g. "FAIL: 4 of 149 tests failed when
    Skylos ran them". Checks skipped because an earlier one blocked are
    mentioned once at the end rather than listed as failures."""
    verdict = receipt["verdict"]
    if verdict == "pass":
        return "Verdict: PASS"
    blocking = [
        c
        for c in receipt["checks"]
        if c.get("mode") == "block" and c.get("status") in {"fail", "incomplete"}
    ]
    waiting = [
        c
        for c in blocking
        if c.get("status") == "incomplete"
        and (c.get("evidence") or {}).get("summary") == WAITING_SUMMARY
    ]
    problems = [_problem(c) for c in blocking if c not in waiting]
    origins = _origins_counts(receipt)
    if origins:
        problems = [
            f"{problem} ({origins})"
            if problem.endswith("when Skylos ran them")
            else problem
            for problem in problems
        ]
    word = "FAIL" if verdict == "fail" else "UNFINISHED"
    line = f"Verdict: {word}"
    if problems:
        line += f": {'; '.join(problems)}"
    if waiting and problems:
        if any(check.get("id") == "tests_pass" for check in waiting):
            line += ". The tests were not run because of this"
        else:
            line += ". Changed lines were not checked because of this"
    return line


def _problem(check: dict[str, Any]) -> str:
    check_id = check.get("id")
    if check.get("status") != "fail":
        return UNCHECKED.get(check_id, f"{LABELS.get(check_id, check_id)}: not checked")
    evidence = check.get("evidence") or {}
    failed, run = evidence.get("failed"), evidence.get("run")
    if (
        check_id == "tests_pass"
        and _is_count(failed)
        and _is_count(run)
        and 0 < failed <= run
    ):
        return f"{failed} of {run} tests failed when Skylos ran them"
    return PROBLEMS.get(check_id, f"{LABELS.get(check_id, check_id)}: failed")


def _origins_counts(receipt: dict[str, Any]) -> str | None:
    from skylos.done.preexisting import summary_counts

    origins = receipt.get("failure_origins")
    if not isinstance(origins, dict):
        return None
    return summary_counts(origins)


def _origins_line(receipt: dict[str, Any]) -> str | None:
    """Why the base rerun could not label the failures, when it could not.
    Its counts are already in the check's summary and each failure's line."""
    origins = receipt.get("failure_origins")
    if not isinstance(origins, dict) or origins.get("status") != "not_checked":
        return None
    label = (origins.get("base") or {}).get("label") or "the base"
    reason = origins.get("reason") or "no base result"
    return f"Could not tell which failures were already on {label}: {reason}"


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _visible(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    # Shadow checks are measured, never shown; checks turned off are not news.
    return [
        c for c in receipt["checks"] if c.get("mode") not in {"shadow", "off"}
    ]


def _clean_pass(check: dict[str, Any]) -> bool:
    return check.get("status") == "pass" and not check.get("findings")


def _shown(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    """The checks that get their own lines, what blocks first: everything
    but a clean pass."""
    checks = [c for c in _visible(receipt) if not _clean_pass(c)]
    return sorted(checks, key=lambda c: _WORDS.index(_word(c)))


def _waiting_line(receipt: dict[str, Any]) -> str | None:
    """One line for every check that waits for the problems above."""
    waiting = [c for c in _visible(receipt) if _waiting(c)]
    if not waiting:
        return None
    labels = ", ".join(LABELS.get(c["id"], c["id"]) for c in waiting)
    return f"{'NOT RUN':<11}{labels}: run once the problems above are fixed"


# A pass that looked at nothing: (evidence key, value meaning "nothing").
_NOTHING_CHECKED = {
    "changed_lines_checked": ("changed_lines", 0),
    "test_special_casing": ("files_read", 0),
    "security_controls": ("files_read", 0),
    "secrets": ("files_scanned", 0),
    "test_tampering": ("tests_compared", 0),
    "branch_orphans": ("summary", "No production code changed"),
}


def _checked_nothing(check: dict[str, Any]) -> bool:
    key, nothing = _NOTHING_CHECKED.get(check["id"], (None, None))
    return key is not None and (check.get("evidence") or {}).get(key) == nothing


def _passed_line(
    receipt: dict[str, Any], code_changed: bool | None = None
) -> str | None:
    """ "N checks passed", counting only passes that had something to check;
    "No code changed; ..." when ``code_changed`` is False."""
    passed = sum(
        _clean_pass(c) and not _checked_nothing(c) for c in _visible(receipt)
    )
    count = f"{passed} check{'' if passed == 1 else 's'} passed" if passed else None
    if code_changed is False:
        return f"No code changed; {count}" if count else "No code changed"
    return count


def _title(check: dict[str, Any]) -> str:
    """ "Label: summary", or the label alone when the summary repeats it
    ("No tests deleted, skipped or weakened: No tests deleted, skipped or
    loosened")."""
    label = LABELS.get(check["id"], check["id"])
    summary = str((check.get("evidence") or {}).get("summary") or "").strip()
    if not summary or _opening(summary) == _opening(label):
        return label
    return f"{label}: {summary}"


def _opening(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())[:3]


def _message(finding: dict[str, Any], word: str) -> str:
    """Under WARN or NOT RUN every finding is advice; saying so is noise."""
    message = str(finding.get("message") or "")
    if word in {"WARN", "NOT RUN"}:
        return message.removeprefix("(advice) ")
    return message


def _where(finding: dict[str, Any]) -> str:
    where = finding.get("file") or ""
    if where and finding.get("line"):
        where += f":{finding['line']}"
    return where


def _fix(
    check: dict[str, Any],
    receipt: dict[str, Any],
    base_ref: str | None = None,
    test_setup: RunnerSetup | None = None,
) -> str | None:
    """What to do about a check that did not pass, fitted to the cause.
    Extra lines after the first are an example to copy."""
    status, check_id = check.get("status"), check["id"]
    branch = base_ref or "the base branch"
    if status == "incomplete":
        return _incomplete_fix(check, receipt, branch, test_setup)
    if status != "fail":
        return None
    if check_id == "tests_pass" and _all_preexisting(receipt):
        return (
            f"These tests fail on {branch} too. Fix them, or have a person set "
            f"allow_preexisting_failures = true in [tool.skylos.done] on {branch} "
            "so failures already there stop blocking."
        )
    if check_id == "test_tampering":
        return _tampering_fix(check)
    return FIXES.get(check_id)


def _incomplete_fix(
    check: dict[str, Any],
    receipt: dict[str, Any],
    branch: str,
    test_setup: RunnerSetup | None,
) -> str | None:
    if check["id"] == "tests_pass":
        return _test_command_fix(check, branch, test_setup)
    if check["id"] != "gate_tampering":
        return None
    report = receipt.get("protected_paths")
    if (
        not isinstance(report, dict)
        or not _protected_paths_scalars_ok(report)
        or report["complete"]
    ):
        return None
    if not report["omitted"]:
        return (
            f"Fix the protected-path settings or manifest on {branch} and commit "
            "it there first so Skylos can evaluate every requested protection."
        )
    return _protected_limit_fix(report, branch)


def _protected_limit_fix(report: dict[str, Any], branch: str) -> str:
    steps = []
    if report["requested"] > report["limit"]:
        if report["requested"] <= MAX_PROTECTED_PATHS_LIMIT:
            steps.append(
                f"Raise max_protected_paths to at least {report['requested']}."
            )
        else:
            steps.append(
                f"Reduce the combined list to at most {MAX_PROTECTED_PATHS_LIMIT} paths."
            )
    if report["effective"] >= report["glob_limit"]:
        steps.append(
            f"Keep at most {report['glob_limit']} globs. Use protected_paths_file "
            "for literal paths. They still count toward the total."
        )
    return " ".join([*steps, f"Commit the settings on {branch} first."])


def _all_preexisting(receipt: dict[str, Any]) -> bool:
    """Every failing test was verified failing on a base the setting trusts."""
    from skylos.done.preexisting import TRUSTED_BASES

    origins = receipt.get("failure_origins")
    if not isinstance(origins, dict) or origins.get("allowed"):
        return False
    counts = origins.get("counts") or {}
    return (
        origins.get("status") == "checked"
        and receipt["base"]["source"] in TRUSTED_BASES
        and counts.get("preexisting", 0) > 0
        and not any(counts.get(key) for key in ("introduced", "new_test", "undetermined"))
    )


def _tampering_fix(check: dict[str, Any]) -> str:
    rules = {
        f.get("rule")
        for f in check.get("findings", [])
        if not str(f.get("message", "")).startswith("(advice)")
    }
    steps = [
        step
        for rule, step in (
            ("SKY-A110", "put back the removed tests and assertions"),
            ("SKY-A111", "remove the added skip or focus"),
            ("SKY-A112", "restore the test settings"),
        )
        if rule in rules
    ] or ["put back the original tests and settings"]
    # No "turn the check off" hint: the gate exists so a change cannot opt
    # itself out, and that setting would stop checking every later change.
    first = " and ".join(steps)
    return f"{first[0].upper()}{first[1:]}."


_NO_TESTS_FLAG = "Tests not run (--no-tests)"
_NO_TEST_COMMAND = "No test command"
_NO_JS_TEST_COMMAND = "No test command for the JavaScript/TypeScript tests"
_NO_JUNIT = "Configure JUnit results for this test command"


def _test_command_fix(
    check: dict[str, Any], branch: str, test_setup: RunnerSetup | None
) -> str | None:
    summary = str((check.get("evidence") or {}).get("summary") or "")
    if summary == _NO_TESTS_FLAG:
        return "Run the tests: a receipt only passes when Skylos runs them."
    setup = test_setup or RunnerSetup()
    where = f"[tool.skylos.done] in {setup.config_file} on {branch}"
    # Settings come from the base, never from the change under review.
    first = "Commit it there first: Skylos reads its settings from the base branch, never from this change."
    if summary == _NO_JUNIT:
        return f"Set junit_xml in {where} to the JUnit XML file the test command writes. {first}"
    if not summary.startswith(_NO_TEST_COMMAND):
        return None
    if setup.lines:
        install = f"Run {setup.install}, then add" if setup.install else "Add"
        lead = (
            f"{install} these lines to {setup.config_file} on {branch} and commit "
            "them there first (Skylos reads its settings from the base branch, "
            "never from this change):"
        )
        return "\n".join((lead, *setup.lines))
    if summary.startswith(_NO_JS_TEST_COMMAND):
        return (
            f"Set test_command to a command that writes JUnit XML, and junit_xml "
            f"to that file, in {where}. {first}"
        )
    return (
        "Add pytest tests under tests/ (Skylos runs them itself), or set "
        f"test_command in {where}. {first}"
    )


@dataclass(frozen=True)
class RunnerSetup:
    """How this repository could give Done a test command: where the
    settings go and the lines for the runner it uses (none when unknown)."""

    config_file: str = "pyproject.toml"
    lines: tuple[str, ...] = ()
    install: str = ""


# Checks whose findings each end with their own fix ("Add an assertion that
# would."): a Fix line under them only repeats it.
_FIX_IN_FINDINGS = {"changed_lines_checked"}


def _fix_line(check: dict[str, Any], receipt: dict[str, Any], **context) -> str | None:
    if check["id"] in _FIX_IN_FINDINGS and check.get("findings"):
        return None
    return _fix(check, receipt, **context)


def _first_blocking(receipt: dict[str, Any]) -> dict[str, Any] | None:
    return next(
        (c for c in _shown(receipt) if _word(c) in {"FAIL", "UNFINISHED"}), None
    )


def _next_lines(receipt: dict[str, Any], rerun: str | None, **context) -> list[str]:
    """ "Next: <the first fix>, then rerun <the command>", when something
    blocks."""
    if receipt["verdict"] == "pass":
        return []
    first = _first_blocking(receipt)
    if rerun and first is not None and _skipped_by_flag(first):
        rerun = rerun.replace(" --no-tests", "")  # the fix is to run them
    again = f"rerun {rerun}" if rerun else "run skylos done again"
    fix = _fix(first, receipt, **context) if first else None
    if not fix:
        word = _word(first) if first else "FAIL"
        return [f"Next: fix what the {word} line above names, then {again}"]
    head, *example = fix.split("\n")
    if example:
        return [f"Next: {head}", *(f"    {line}" for line in example), f"Then {again}"]
    if ". " not in head.rstrip("."):
        return [f"Next: {head.rstrip('.')}, then {again}"]
    return [f"Next: {head} Then {again}"]


def needs_test_command(receipt: dict[str, Any]) -> bool:
    """The tests did not run because no usable test command is set."""
    return any(
        c.get("id") == "tests_pass"
        and c.get("status") == "incomplete"
        and str((c.get("evidence") or {}).get("summary") or "").startswith(
            (_NO_TEST_COMMAND, _NO_JUNIT)
        )
        for c in receipt.get("checks", ())
    )


def _skipped_by_flag(check: dict[str, Any]) -> bool:
    return (check.get("evidence") or {}).get("summary") == _NO_TESTS_FLAG


def render_text(
    receipt: dict[str, Any],
    *,
    max_findings: int = 10,
    base_ref: str | None = None,
    auto_base: bool = False,
    code_changed: bool | None = None,
    rerun: str | None = None,
    notes: list[str] | tuple[str, ...] = (),
    runner_setup: RunnerSetup | None = None,
) -> str:
    """``base_ref``/``auto_base`` name the base on the compared line;
    ``code_changed`` False adds "No code changed" (None: not known);
    ``rerun`` is the command to run again after a fix; ``notes`` go just
    before the closing "Next:" line; ``runner_setup`` fills in the fix for a
    missing test command."""
    context = {"base_ref": base_ref, "test_setup": runner_setup}
    lines = [_verdict_line(receipt), _compared_line(receipt, base_ref, auto_base)]
    first = _first_blocking(receipt)
    for check in _shown(receipt):
        if _waiting(check):
            continue
        word = _word(check)
        lines.append(f"{word:<11}{_title(check)}")
        origins_line = _origins_line(receipt) if check["id"] == "tests_pass" else None
        if origins_line:
            lines.append(f"           {origins_line}")
        for finding in check.get("findings", [])[:max_findings]:
            rule = f"{finding['rule']} " if finding.get("rule") else ""
            message = _message(finding, word)
            lines.append(f"           {_where(finding)}  {rule}{message}".rstrip())
        hidden = len(check.get("findings", [])) - max_findings
        if hidden > 0:
            lines.append(f"           … and {hidden} more")
        fix = _fix_line(check, receipt, **context) if check is not first else None
        if fix:  # the first blocking check's fix is the "Next:" line
            head, *example = fix.split("\n")
            lines.append(f"           Fix: {head}")
            lines += [f"               {line}" for line in example]
    waiting = _waiting_line(receipt)
    if waiting:
        lines.append(waiting)
    passed = _passed_line(receipt, code_changed)
    if passed:
        lines.append(passed)
    lines += notes
    lines += _next_lines(receipt, rerun, **context)
    return "\n".join(lines)


def render_markdown(
    receipt: dict[str, Any],
    *,
    max_findings: int = 10,
    base_ref: str | None = None,
    auto_base: bool = False,
    code_changed: bool | None = None,
    rerun: str | None = None,
    runner_setup: RunnerSetup | None = None,
) -> str:
    """The step summary and pull request comment: the verdict as the
    heading, a table of the checks that did not pass, their findings, and
    the next step. Arguments as for ``render_text``."""
    context = {"base_ref": base_ref, "test_setup": runner_setup}
    verdict = _verdict_line(receipt).removeprefix("Verdict: ")
    compared = _compared_line(receipt, base_ref, auto_base)
    passed = _passed_line(receipt, code_changed)
    out = [
        f"## Skylos done: {_md(verdict)}",
        "",
        _md(f"{compared} · {passed}" if passed else compared),
    ]
    rows = [c for c in _shown(receipt) if not _waiting(c)]
    waiting = [c for c in _visible(receipt) if _waiting(c)]
    if rows or waiting:
        out += ["", "| Result | Check | Details |", "|:--|:--|:--|"]
        for check in rows:
            label = LABELS.get(check["id"], check["id"])
            summary = (check.get("evidence") or {}).get("summary", "")
            details = "" if _opening(str(summary)) == _opening(label) else summary
            out.append(
                f"| {_word(check)} | {_md(label, table=True)} | {_md(details, table=True)} |"
            )
        if waiting:
            labels = ", ".join(LABELS.get(c["id"], c["id"]) for c in waiting)
            out.append(
                f"| NOT RUN | {_md(labels, table=True)} | run once the problems above are fixed |"
            )
    first = _first_blocking(receipt)
    for check in rows:
        word = _word(check)
        findings = check.get("findings", [])
        fix = _fix_line(check, receipt, **context) if check is not first else None
        origins_line = _origins_line(receipt) if check["id"] == "tests_pass" else None
        if not findings and not fix and not origins_line:
            continue
        out += ["", f"**{_md(LABELS.get(check['id'], check['id']))}**", ""]
        if origins_line:
            out += [_md(origins_line), ""]
        for finding in findings[:max_findings]:
            rule = f"`{finding['rule']}` " if finding.get("rule") else ""
            where = _where(finding)
            location = f"{_code(where)} " if where else ""
            out.append(f"- {location}{rule}{_md(_message(finding, word))}")
        hidden = len(findings) - max_findings
        if hidden > 0:
            out.append(f"- … and {hidden} more")
        if fix:
            out += _md_fix("- Fix:", fix)
    next_lines = _next_lines(
        receipt, _code(rerun) if rerun else None, **context
    )
    if next_lines:
        out += ["", *_md_fix("**Next:**", "\n".join(next_lines).removeprefix("Next: "))]
    out.append("")
    return "\n".join(out)


def _md_fix(lead: str, fix: str) -> list[str]:
    """A fix as markdown; its example lines become a code block."""
    head, *example = fix.split("\n")
    if not example:
        return [f"{lead} {_md(head)}"]
    rest = [line.strip() for line in example]
    tail = rest.pop() if rest and rest[-1].startswith("Then ") else None
    block = ["", "```toml", *rest, "```"]
    return [f"{lead} {_md(head)}", *block] + (["", _md(tail)] if tail else [])


_CODE_SPAN_RE = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)


def _md(text: str, *, table: bool = False) -> str:
    """Markdown-safe text. Inside `code spans` nothing is entity-escaped
    (GitHub would show ``&gt;`` literally); only a table cell's pipes are."""
    text, out, position = str(text), [], 0
    for match in _CODE_SPAN_RE.finditer(text):
        out.append(_md_plain(text[position : match.start()]))
        span = match.group(0)
        out.append(span.replace("|", "\\|") if table else span)
        position = match.end()
    out.append(_md_plain(text[position:]))
    return "".join(out)


def _md_plain(text: str) -> str:
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _code(text: str) -> str:
    """``text`` as one code span, whatever backticks it holds."""
    fence = "``" if "`" in text else "`"
    pad = " " if fence == "``" else ""
    return f"{fence}{pad}{text}{pad}{fence}"


# ---------------------------------------------------------------------------
# Upload
# ---------------------------------------------------------------------------


def load_receipt_for_upload(
    receipt_path: str | Path, repo_path: str | Path
) -> tuple[dict[str, Any] | None, str | None]:
    """A receipt that may ride on this upload, or the reason it may not.

    Both the saved receipt and the current checkout must describe a clean
    HEAD: a receipt for other code would vouch for the wrong commit.
    """
    receipt = read_receipt(Path(receipt_path))
    if receipt is None:
        return None, f"cannot read the done receipt {receipt_path}"
    error = receipt_upload_error(receipt, repo_path)
    return (None, error) if error else (receipt, None)


def receipt_upload_error(
    receipt: Any, repo_path: str | Path, *, commit_hash: str | None = None
) -> str | None:
    """Bind an upload receipt to the current clean checkout and upload commit.

    This is checked again when the upload is prepared, after analysis, so
    an edit or checkout made after CLI argument parsing cannot reuse it.
    """
    from skylos.done.base import DoneError, open_comparison

    problems = validate_receipt(receipt)
    if problems:
        return f"the done receipt is malformed: {problems[0]}"
    try:
        comparison = open_comparison(repo_path)
    except DoneError as exc:
        return f"cannot check the done receipt: {exc}"
    if receipt["head"]["sha"] != comparison.head_sha:
        return (
            f"the done receipt is for commit {receipt['head']['sha'][:12]}, "
            f"not HEAD ({comparison.head_sha[:12]}); run skylos done again"
        )
    if commit_hash is not None and receipt["head"]["sha"] != commit_hash:
        return (
            "the done receipt does not match the upload commit; run skylos done again"
        )
    if receipt["head"]["dirty"]:
        return (
            "the done receipt includes uncommitted changes; "
            "commit them and run skylos done again"
        )
    try:
        dirty = comparison.head_dirty or _hidden_index_is_dirty(comparison)
    except DoneError as exc:
        return f"cannot check the done receipt: {exc}"
    if dirty:
        return (
            "the current checkout has uncommitted changes; "
            "commit them and run skylos done again before uploading the receipt"
        )
    return None


def _hidden_index_is_dirty(comparison: Comparison) -> bool:
    """Verify content Git status intentionally skips, without changing the index.

    ``assume-unchanged`` and ``skip-worktree`` hide tracked edits from status.
    Hash their actual bytes and link targets, independent of stat caches. Only
    builtin CRLF normalization is permitted; repository filters never run.
    Missing paths (including omitted sparse-checkout files) cannot be vouched
    for by a receipt and remain dirty. Reads use the session inventory bounds.
    """
    from skylos.done.base import DoneError, _git_bytes, _git_text, is_runtime_path
    from skylos.done.session import (
        MAX_SNAPSHOT_BYTES,
        MAX_TREE_BYTES,
        MAX_TREE_FILES,
        _normalization_modes,
        _plain_auto_text,
        _read_link,
        _require_object_id,
    )

    inventory = _git_bytes(comparison._context, "ls-files", "--stage", "-v", "-z")
    if (
        inventory is None
        or len(inventory) > MAX_TREE_BYTES
        or not inventory.endswith(b"\0")
    ):
        if inventory == b"":
            return False
        raise DoneError("could not inventory index-hidden files")
    entries = inventory.split(b"\0")[:-1]
    entries = [row for row in entries if row[:1] == b"S" or row[:1].islower()]
    if len(entries) > MAX_TREE_FILES:
        raise DoneError("the receipt index exceeds 50000 index-hidden files")
    if not entries:
        return False
    filemode = (
        _git_text(comparison._context, "config", "--bool", "--get", "core.filemode")
        or "true"
    ).strip() != "false"
    algorithm = hashlib.sha1 if len(comparison.head_sha) == 40 else hashlib.sha256
    total = 0
    candidates = {}
    auto_text = set()
    for row in entries:
        try:
            metadata, name = row.split(b"\t", 1)
            _flag, mode, oid, stage = metadata.decode("ascii").split()
            path = name.decode("utf-8")
            _require_object_id(oid)
        except (UnicodeError, ValueError):
            raise DoneError(
                "the receipt contains unsupported index-hidden paths"
            ) from None
        if is_runtime_path(path):
            continue
        if stage != "0" or mode not in {"100644", "100755", "120000"}:
            return True
        relative = Path(path)
        if relative.is_absolute() or not relative.parts or ".." in relative.parts:
            raise DoneError("an index-hidden file is outside the repository")
        try:
            actual_mode = (comparison.root / relative).lstat().st_mode
        except OSError:
            return True
        if mode == "120000":
            if not stat.S_ISLNK(actual_mode):
                return True
            data = _read_link(comparison.root, path)
        else:
            if not stat.S_ISREG(actual_mode):
                return True
            if filemode and bool(actual_mode & stat.S_IXUSR) != (mode == "100755"):
                return True
            text = read_project_text_no_symlink(
                comparison.root,
                relative,
                max_bytes=MAX_SNAPSHOT_BYTES,
                encoding="latin1",
                newline="",
            )
            if text is None:
                raise DoneError(
                    "could not safely read an index-hidden file (limit 32 MB)"
                )
            data = text.encode("latin1")
        total += len(data)
        if total > MAX_TREE_BYTES:
            raise DoneError("index-hidden receipt contents exceed 256 MB")
        header = b"blob " + str(len(data)).encode() + b"\0"
        if algorithm(header + data).hexdigest() == oid:
            continue
        if mode == "120000":
            return True
        normalized = data.replace(b"\r\n", b"\n")
        header = b"blob " + str(len(normalized)).encode() + b"\0"
        if algorithm(header + normalized).hexdigest() != oid:
            return True
        candidates[path] = (oid, oid)
        if _plain_auto_text(normalized):
            auto_text.add(path)
    if candidates:
        modes = _normalization_modes(comparison, candidates)
        if modes is None or any(
            mode == "auto" and path not in auto_text for path, mode in modes.items()
        ):
            return True
    return False
