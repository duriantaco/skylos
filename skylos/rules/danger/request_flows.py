"""Project-wide request flows for languages whose scanners read one file at a time.

Each language follows request data through calls and reports at the dangerous line
in the called function, so a finding there is the one a reader has to fix.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import lru_cache
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.core.test_paths import is_test_code_path

_MAX_SOURCE_BYTES = 2_000_000
_KEPT_TEXTS = 256
_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _ruby(paths: list[str], texts: Callable[[str], str | None]) -> list[dict]:
    from skylos.visitors.languages.ruby.flow.findings import project_findings

    return project_findings(paths, texts)


def _kotlin(paths: list[str], texts: Callable[[str], str | None]) -> list[dict]:
    from skylos.visitors.languages.kotlin.request_flows import kotlin_request_flows

    return kotlin_request_flows(paths, texts)


def _php(paths: list[str], texts: Callable[[str], str | None]) -> list[dict]:
    from skylos.visitors.languages.php.request_flows import php_request_flows

    return php_request_flows(paths, texts)


_PHP_SUFFIXES = (".php", ".module", ".install", ".inc", ".theme", ".profile", ".engine")
_LANGUAGES = {(".kt",): _kotlin, (".rb",): _ruby, _PHP_SUFFIXES: _php}


def request_flow_findings(
    ignored_rules: dict[str, frozenset[str]], project_root: Path
) -> list[dict]:
    """Findings in called functions; ``ignored_rules`` has a key for every file."""

    @lru_cache(maxsize=_KEPT_TEXTS)
    def text_of(path: str) -> str | None:
        return read_text_no_symlink(
            Path(path), max_bytes=_MAX_SOURCE_BYTES, encoding="utf-8", errors="ignore"
        )

    found = []
    for suffixes, follow in _LANGUAGES.items():
        paths = [
            path
            for path in ignored_rules
            if path.lower().endswith(suffixes)
            and not is_test_code_path(path, project_root)
        ]
        if paths:
            found.extend(follow(paths, text_of))
    return [row for row in found if row["rule_id"] not in ignored_rules[row["file"]]]


def without_weaker(findings: Iterable[dict], stronger: list[dict]) -> list[dict]:
    """Drop findings that ``stronger`` reports again with a higher severity."""
    ranks = {_place(row): _SEVERITY_RANK[row["severity"]] for row in stronger}
    return [
        row
        for row in findings
        if _SEVERITY_RANK.get(str(row.get("severity")), 0) >= ranks.get(_place(row), 0)
    ]


def only_new(findings: list[dict], known: Iterable[dict]) -> list[dict]:
    places = {_place(row) for row in known}
    return [row for row in findings if _place(row) not in places]


def _place(row: dict) -> tuple:
    return row.get("rule_id"), str(row.get("file")), row.get("line")
