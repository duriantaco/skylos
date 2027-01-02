from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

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
    dep_imports = summary.get("dependency_imports")
    return bool(
        summary.get("incomplete_languages")
        or summary.get("grade_unavailable_reason") == "analysis_incomplete"
        or (
            isinstance(grep_verify, Mapping)
            and grep_verify.get("complete") is False
        )
        or (
            isinstance(dep_imports, Mapping)
            and dep_imports.get("registry_unreachable") is True
        )
    )


def analysis_error_payload(
    file: object,
    error: BaseException,
    *,
    kind: str | None = None,
) -> dict[str, Any]:
    """Build the stable payload used when static analysis cannot complete."""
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
    if is_syntax_error:
        if str(file).lower().endswith((".py", ".pyi", ".pyw")):
            payload["suggestion"] = (
                "Fix the reported syntax, or use a Python runtime that supports "
                "the project's syntax; official container images provide matching "
                "-pythonX.Y tags."
            )
        elif str(file).lower().endswith(".rs"):
            payload["suggestion"] = (
                "Check this location with cargo check for the affected target. "
                "If the crate compiles, report the syntax Skylos could not parse."
            )
        else:
            payload["suggestion"] = (
                "Check this location with the project's compiler or parser. "
                "If it accepts the file, report the syntax Skylos could not parse."
            )
    return payload


_NON_PYTHON_ENGINE_LANGUAGES = frozenset(
    {
        "c",
        "cpp",
        "csharp",
        "dart",
        "go",
        "java",
        "javascript",
        "kotlin",
        "php",
        "ruby",
        "rust",
        "shell",
        "sql",
        "swift",
        "typescript",
    }
)
_NON_PYTHON_PER_FILE_PARSE_KINDS = frozenset(
    {
        "cpp_parse_error",
        "parser_unavailable",
        "processing_error",
        "quality_scan_error",
        "security_scan_error",
        "source_complexity",
        "syntax_error",
        "worker_crash",
        "worker_error",
        "worker_timeout",
    }
)
_PYTHON_DATA_FILE_SUFFIXES = frozenset(
    {
        ".cfg",
        ".cjs",
        ".conf",
        ".csv",
        ".htm",
        ".html",
        ".ini",
        ".j2",
        ".jinja",
        ".jinja2",
        ".js",
        ".json",
        ".json5",
        ".jsonc",
        ".jsx",
        ".mjs",
        ".svelte",
        ".toml",
        ".ts",
        ".tsx",
        ".vue",
        ".xml",
        ".yaml",
        ".yml",
    }
)


def _non_python_error_suffix(
    error: Mapping[str, Any],
    non_python_source_suffixes: frozenset[str],
) -> str | None:
    file_value = error.get("file")
    if not isinstance(file_value, (str, Path)):
        return None
    text = str(file_value).strip()
    if not text:
        return None
    suffix = Path(text).suffix.lower()
    return suffix if suffix in non_python_source_suffixes else None


def _error_blocks_python_closed_world(
    error: object,
    non_python_source_suffixes: frozenset[str],
) -> bool:
    if not isinstance(error, Mapping):
        return True
    kind = str(error.get("kind") or "").strip().lower()
    if kind == "language_engine_unavailable":
        language = str(error.get("language") or "").strip().lower()
        return language not in _NON_PYTHON_ENGINE_LANGUAGES
    suffix = _non_python_error_suffix(error, non_python_source_suffixes)
    if suffix is None:
        return True
    if kind in _NON_PYTHON_PER_FILE_PARSE_KINDS:
        return False
    return not (kind == "source_read_error" and suffix not in _PYTHON_DATA_FILE_SUFFIXES)


def python_blocking_analysis_errors(
    errors: object,
    *,
    non_python_source_suffixes: frozenset[str],
) -> list[Any]:
    """Return errors that can compromise closed-world Python dead-code proofs."""
    if not errors:
        return []
    if not isinstance(errors, (list, tuple)):
        return [errors]
    return [
        error
        for error in errors
        if _error_blocks_python_closed_world(error, non_python_source_suffixes)
    ]
