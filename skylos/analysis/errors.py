from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from skylos.scale.memory import OUT_OF_MEMORY_HINT

ANALYSIS_INCOMPLETE = "SKY-ANALYSIS-INCOMPLETE"


def collect_check_diagnostics(
    findings: list[dict],
    errors: list[dict],
    *,
    category: str,
    source_file: str | Path | None = None,
) -> list[dict]:
    """Route explicit check failures to coverage before filtering findings."""
    active = []
    for finding in findings:
        if finding.get("rule_id") != ANALYSIS_INCOMPLETE:
            active.append(finding)
            continue
        error = dict(finding)
        error["check_category"] = category
        if source_file is not None:
            # Diff scope uses absolute paths. Worker paths may be root-relative.
            error["file"] = str(source_file)
        errors.append(error)
    return active


def dedupe_source_analysis_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep one diagnostic when both source passes report the same failure.

    Credential analysis runs before file workers and must report its own
    failures. Its source diagnostic is redundant only after a worker reports
    the identical read or syntax failure. Resolver failures and failures not
    independently reported by a worker remain visible.
    """
    fields = ("file", "error_type", "message", "line", "column")
    worker_failures = {
        tuple(error.get(field) for field in fields)
        for error in errors
        if error.get("kind") in {"syntax_error", "source_read_error"}
    }
    return [
        error
        for error in errors
        if not (
            error.get("kind") == "credential_source_analysis"
            and tuple(error.get(field) for field in fields) in worker_failures
        )
    ]


def analysis_result_incomplete(result: object) -> bool:
    """Return whether a serialized analyzer result is unsafe to trust as complete."""
    if not isinstance(result, Mapping):
        return True
    if result.get("analysis_errors"):
        return True
    summary = result.get("analysis_summary")
    if not isinstance(summary, Mapping):
        return False
    grep_verify = summary.get("grep_verify")
    return bool(
        summary.get("incomplete_languages")
        or summary.get("grade_unavailable_reason") == "analysis_incomplete"
        or (
            isinstance(grep_verify, Mapping)
            and grep_verify.get("complete") is False
        )
    )


def _is_out_of_memory(error: BaseException) -> bool:
    # The parser raises MemoryError with a message for source nested too deeply.
    return isinstance(error, MemoryError) and not error.args


def _suggestion(file: object, kind: str | None, is_syntax_error: bool) -> str | None:
    if kind == "out_of_memory":
        return OUT_OF_MEMORY_HINT
    if not is_syntax_error:
        return None
    name = str(file).lower()
    if name.endswith((".py", ".pyi", ".pyw")):
        return (
            "Fix the reported syntax, or use a Python runtime that supports "
            "the project's syntax; official container images provide matching "
            "-pythonX.Y tags."
        )
    if name.endswith(".rs"):
        return (
            "Check this location with cargo check for the affected target. "
            "If the crate compiles, report the syntax Skylos could not parse."
        )
    return (
        "Check this location with the project's compiler or parser. "
        "If it accepts the file, report the syntax Skylos could not parse."
    )


def analysis_error_payload(
    file: object,
    error: BaseException,
    *,
    kind: str | None = None,
) -> dict[str, Any]:
    """Build the stable payload used when static analysis cannot complete."""
    if _is_out_of_memory(error):
        kind = "out_of_memory"
        error = MemoryError("memory ran out while analysing this file")
    is_syntax_error = isinstance(error, SyntaxError)
    message = getattr(error, "msg", None) if is_syntax_error else None
    message = str(message or error or type(error).__name__)
    message = " ".join(message.splitlines())[:500]

    line = getattr(error, "lineno", None) or 1
    column = getattr(error, "offset", None) or 1
    try:
        line = max(1, int(line))
    except (TypeError, ValueError):
        line = 1
    try:
        column = max(1, int(column))
    except (TypeError, ValueError):
        column = 1

    payload = {
        "rule_id": ANALYSIS_INCOMPLETE,
        "severity": "HIGH",
        "kind": kind or ("syntax_error" if is_syntax_error else "processing_error"),
        "error_type": type(error).__name__,
        "message": message,
        "file": str(file),
        "line": line,
        "column": column,
        "python_version": (
            f"{sys.version_info.major}.{sys.version_info.minor}."
            f"{sys.version_info.micro}"
        ),
    }
    suggestion = _suggestion(file, kind, is_syntax_error)
    if suggestion:
        payload["suggestion"] = suggestion
    return payload
