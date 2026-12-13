"""Turn the sinks that request data reaches into findings."""

from __future__ import annotations

from collections.abc import Callable

from .coverage import Coverage
from .flows import RubyFlows
from .project import RubyProject
from .sinks import Hit
from .syntax import RubyFile
from .values import (
    CLASS_LOOKUP,
    COMMAND,
    HTML,
    OBJECTS,
    REDIRECT,
    REQUEST_FORGERY,
    SQL,
    YAML_OBJECTS,
)
from .variables import COMMAND_LINE

SUPPORTED_RULES = (
    YAML_OBJECTS,
    SQL,
    COMMAND,
    REQUEST_FORGERY,
    HTML,
    REDIRECT,
    OBJECTS,
    CLASS_LOOKUP,
)
_RULES = {
    COMMAND: (
        "CRITICAL",
        "CWE-78",
        "Request data reaches a Ruby shell command or executable. Use a fixed "
        "executable with separate data arguments.",
    ),
    SQL: (
        "CRITICAL",
        "CWE-89",
        "Request data forms SQL text. Use parameter binding.",
    ),
    REQUEST_FORGERY: (
        "CRITICAL",
        "CWE-918",
        "Request data selects an outbound destination. Restrict allowed "
        "destinations.",
    ),
    HTML: (
        "HIGH",
        "CWE-79",
        "Rails renders request-controlled data marked as HTML safe. Escape plain "
        "text or sanitize allowed markup.",
    ),
    REDIRECT: (
        "MEDIUM",
        "CWE-601",
        "Request data selects the address of a redirect. Redirect to a path of "
        "this application or to a listed host.",
    ),
    OBJECTS: (
        "CRITICAL",
        "CWE-502",
        "Marshal loads request data, which can create any Ruby object. Use JSON.",
    ),
    YAML_OBJECTS: (
        "HIGH",
        "CWE-502",
        "Ruby YAML unsafe_load deserializes request data. Use safe_load.",
    ),
    CLASS_LOOKUP: (
        "HIGH",
        "CWE-470",
        "Request data names the Ruby class to use. Choose the class from a fixed "
        "list.",
    ),
}
_COMMAND_LINE_MESSAGES = {
    COMMAND: "User-controlled ARGV or STDIN reaches a Ruby shell command or "
    "executable. Use a fixed executable with separate data arguments.",
    YAML_OBJECTS: "Ruby YAML unsafe_load deserializes data from ARGV/STDIN. Use "
    "safe_load.",
}
_REVIEW = (
    "Ruby YAML unsafe_load enables object deserialization. Review input provenance "
    "or use safe_load."
)


def file_findings(path: str, source: bytes, root) -> tuple[list[dict], dict]:
    """Findings that one file proves by itself, and what it left open."""
    coverage = Coverage()
    text = source.decode("utf-8", "replace")
    project = RubyProject(
        [path],
        lambda _path: text,
        whole=False,
        parsed={path: RubyFile(path, source, root)},
    )
    rows = _findings(RubyFlows(project, coverage), [path])
    proven = {(row["rule_id"], row["line"]) for row in rows}
    for node in coverage.reviews.values():
        row = _review(path, node)
        if (row["rule_id"], row["line"]) not in proven:
            rows.append(row)
    return rows, {
        **coverage.report(),
        "supported_rules": sorted(SUPPORTED_RULES),
        "unsupported_families": ["runtime_route_evaluation"],
    }


def project_findings(
    paths: list[str], read: Callable[[str], str | None]
) -> list[dict]:
    """Findings that need classes or methods of other files."""
    project = RubyProject(paths, read, whole=True)
    return _findings(
        RubyFlows(project), [path for path in project.paths if project.has_input(path)]
    )


def _findings(flows: RubyFlows, paths: list[str]) -> list[dict]:
    rows: dict[tuple, dict] = {}
    for path in paths:
        for hit in flows.file_hits(path):
            key = (hit.rule, hit.path, hit.line)
            known = rows.get(key)
            row = _row(hit)
            if known is not None:
                _add_sources(known, row)
            else:
                rows[key] = row
    return sorted(
        rows.values(), key=lambda row: (row["file"], row["line"], row["rule_id"])
    )


def _add_sources(row: dict, other: dict) -> None:
    evidence = row["metadata"]["security_evidence"]
    more = other["metadata"]["security_evidence"]["sources"]
    evidence["sources"] = sorted({*evidence["sources"], *more})
    row["source"] = ", ".join(evidence["sources"])


def _row(hit: Hit) -> dict:
    severity, cwe, message = _RULES[hit.rule]
    sources = sorted({str(taint.source) for taint in hit.taints})
    if sources == [COMMAND_LINE]:
        message = _COMMAND_LINE_MESSAGES[hit.rule]
    evidence = {
        "evidence_kind": "bounded_ruby_source_flow",
        "assessment": "use",
        "sources": sources,
        "analysis_complete": False,
    }
    return {
        "rule_id": hit.rule,
        "severity": severity,
        "message": message,
        "file": hit.path,
        "line": hit.line,
        "col": hit.column,
        "cwe": cwe,
        "source": ", ".join(sources),
        "category": "danger",
        "metadata": {"security_evidence": evidence},
    }


def _review(path: str, node) -> dict:
    return {
        "rule_id": YAML_OBJECTS,
        "severity": "MEDIUM",
        "message": _REVIEW,
        "file": path,
        "line": node.start_point[0] + 1,
        "col": node.start_point[1] + 1,
        "cwe": "CWE-502",
        "category": "danger",
        "metadata": {
            "security_evidence": {
                "evidence_kind": "unsafe_api_review",
                "assessment": "review",
                "sources": [],
                "analysis_complete": False,
            }
        },
    }
