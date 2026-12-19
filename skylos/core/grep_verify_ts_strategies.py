"""Grep verification strategies for TypeScript and JavaScript findings."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from skylos.core.grep_verify_common import (
    _LANG_GLOBS,
    _advance_ts_quoted,
    _contains_ts_ident,
    _grep_line_content,
    _grep_line_path,
    _grep_paths_equal,
    _run_grep,
    _strip_ts_line_comments,
    filter_grep_results,
    is_substring_match,
)

_TS_IMPORT_CLAUSE_RE = re.compile(
    r"^\s*import(?:\s+type)?(?=\s|\{)(?P<clause>[^'\"`]+?)(?:(?<=[\s}])|\b)from\s*['\"`]"
)
_TS_BARREL_REEXPORT_RE = re.compile(
    r"\bexport(?:\s+type)?\s*\{(?P<clause>[^}]*)\}\s*from\s*['\"]"
)
_TS_SCRIPT_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx"})


def _ts_ident_grep_pattern(simple_name: str) -> str:
    escaped = re.escape(simple_name)
    prefix = r"\b" if (simple_name[0].isalnum() or simple_name[0] == "_") else ""
    suffix = r"\b" if (simple_name[-1].isalnum() or simple_name[-1] == "_") else ""
    return f"{prefix}{escaped}{suffix}"


def _paths_refer_to_same_file(first: str, second: str) -> bool:
    if not first or not second:
        return False
    if _grep_paths_equal(first, second):
        return True
    try:
        return Path(first).resolve(strict=False) == Path(second).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False


def _is_same_finding_file(grep_line: str, finding: dict) -> bool:
    finding_file = str(finding.get("file", "") or "")
    evidence_path = _grep_line_path(grep_line)
    return _paths_refer_to_same_file(finding_file, evidence_path)


def _scan_ts_braced_expr(content: str, start: int) -> tuple[str, int]:
    depth = 1
    idx = start
    length = len(content)
    while idx < length and depth > 0:
        ch = content[idx]
        if ch in ("'", '"', "`"):
            idx = _advance_ts_quoted(content, idx, ch)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[start:idx], idx + 1
        idx += 1
    return content[start:idx], idx


def _extract_ts_template_exprs(content: str, start: int) -> tuple[str, int]:
    out: list[str] = []
    idx = start + 1
    length = len(content)
    while idx < length:
        ch = content[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == "`":
            return "".join(out), idx + 1
        if ch == "$" and idx + 1 < length and content[idx + 1] == "{":
            expr, idx = _scan_ts_braced_expr(content, idx + 2)
            out.append(" ")
            out.append(expr)
            out.append(" ")
            continue
        idx += 1
    return "".join(out), length


def _strip_ts_comments_and_strings(content: str) -> str:
    stripped = _strip_ts_line_comments(content)
    out: list[str] = []
    idx = 0
    length = len(stripped)
    while idx < length:
        ch = stripped[idx]
        if ch in ("'", '"'):
            out.append(" ")
            idx = _advance_ts_quoted(stripped, idx, ch)
            continue
        if ch == "`":
            exprs, idx = _extract_ts_template_exprs(stripped, idx)
            out.append(" ")
            out.append(exprs)
            out.append(" ")
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _is_ts_import_usage(grep_line: str, simple_name: str, finding: dict) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _strip_ts_line_comments(_grep_line_content(grep_line))
    match = _TS_IMPORT_CLAUSE_RE.match(code)
    if match is None:
        return False
    return _contains_ts_ident(match.group("clause"), simple_name)


def _is_ts_require_usage(grep_line: str, simple_name: str, finding: dict) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _strip_ts_line_comments(_grep_line_content(grep_line))
    if code.lstrip().startswith("*"):
        return False
    pattern = (
        rf'require\s*\(\s*["\'][^"\']*'
        rf"(?<![\w$]){re.escape(simple_name)}(?![\w$])"
        rf'[^"\']*["\']\s*\)'
    )
    return re.search(pattern, code) is not None


def _is_ts_barrel_reexport_usage(
    grep_line: str, simple_name: str, finding: dict
) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _strip_ts_line_comments(_grep_line_content(grep_line))
    if code.lstrip().startswith("*"):
        return False
    return any(
        _contains_ts_ident(match.group("clause"), simple_name)
        for match in _TS_BARREL_REEXPORT_RE.finditer(code)
    )


def _is_ts_classic_script_finding(finding: dict) -> bool:
    finding_file = str(finding.get("file", "") or "")
    if not finding_file:
        return False
    path = Path(finding_file)
    if path.suffix.lower() not in _TS_SCRIPT_EXTS:
        return False
    try:
        if not path.is_file():
            return False
    except OSError:
        return False
    from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

    return not is_ts_js_module_file(finding_file)


def _is_ts_classic_script_reference(grep_line: str, simple_name: str) -> bool:
    if is_substring_match(grep_line, simple_name):
        return False
    code = _strip_ts_comments_and_strings(_grep_line_content(grep_line))
    if code.lstrip().startswith("*"):
        return False
    return _contains_ts_ident(code, simple_name)


def _filter_ts_usages(
    refs: list[str],
    finding: dict,
    max_per_strategy: int,
    predicate: Callable[[str], bool] | None = None,
) -> list[str]:
    if not refs:
        return []
    _defs, usages = filter_grep_results(refs, finding)
    if predicate is not None:
        usages = [line for line in usages if predicate(line)]
    return usages[:max_per_strategy]


def _run_ts_cross_file_strategies(
    finding: dict,
    project_root: str,
    simple_name: str,
    max_per_strategy: int,
) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {}
    ts_globs = _LANG_GLOBS["typescript"]
    ident_pat = _ts_ident_grep_pattern(simple_name)
    specs: tuple[tuple[str, str, Callable[[str], bool]], ...] = (
        (
            "ts_imports",
            rf"^[[:space:]]*import\b[^'\"`]*{ident_pat}[^'\"`]*\bfrom\b",
            lambda line: _is_ts_import_usage(line, simple_name, finding),
        ),
        (
            "ts_require",
            rf'require[[:space:]]*\(["\x27][^"\x27]*{ident_pat}[^"\x27]*["\x27]\)',
            lambda line: _is_ts_require_usage(line, simple_name, finding),
        ),
        (
            "ts_barrel_export",
            (
                rf"export([[:space:]]+type)?[[:space:]]*\{{[^}}]*{ident_pat}"
                rf"[^}}]*\}}[[:space:]]*from[[:space:]]*[\"']"
            ),
            lambda line: _is_ts_barrel_reexport_usage(line, simple_name, finding),
        ),
    )
    for key, pattern, predicate in specs:
        refs = _run_grep(
            pattern,
            project_root,
            use_regex=True,
            include_globs=ts_globs,
            max_results=max_per_strategy,
        )
        usages = _filter_ts_usages(refs, finding, max_per_strategy, predicate)
        if usages:
            results[key] = usages
    return results


def _run_ts_same_file_strategies(
    finding: dict,
    project_root: str,
    simple_name: str,
    max_per_strategy: int,
) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {}
    kind = finding.get("type", "")
    ts_globs = _LANG_GLOBS["typescript"]

    if kind in ("class", "function", "variable") and simple_name[0].isupper():
        jsx_pattern = rf"<{re.escape(simple_name)}[ \t/>]"
        jsx_refs = _run_grep(
            jsx_pattern,
            project_root,
            use_regex=True,
            include_globs=["*.tsx", "*.jsx"],
            max_results=max_per_strategy,
        )
        jsx_usages = _filter_ts_usages(jsx_refs, finding, max_per_strategy)
        if jsx_usages:
            results["ts_jsx_usage"] = jsx_usages

    if kind in ("class", "function"):
        dec_pattern = rf"@{re.escape(simple_name)}\b"
        dec_refs = _run_grep(
            dec_pattern,
            project_root,
            use_regex=True,
            include_globs=ts_globs,
            max_results=max_per_strategy,
        )
        dec_usages = _filter_ts_usages(dec_refs, finding, max_per_strategy)
        if dec_usages:
            results["ts_decorator"] = dec_usages

    if kind in ("class", "interface"):
        impl_pattern = rf"implements\s+.*\b{re.escape(simple_name)}\b"
        impl_refs = _run_grep(
            impl_pattern,
            project_root,
            use_regex=True,
            include_globs=ts_globs,
            max_results=max_per_strategy,
        )
        impl_usages = _filter_ts_usages(impl_refs, finding, max_per_strategy)
        if impl_usages:
            results["ts_implements"] = impl_usages

    return results


def _run_ts_classic_script_refs(
    finding: dict,
    project_root: str,
    simple_name: str,
    max_per_strategy: int,
) -> list[str]:
    ident_pat = _ts_ident_grep_pattern(simple_name)
    refs = _run_grep(
        ident_pat,
        project_root,
        use_regex=True,
        include_globs=_LANG_GLOBS["typescript"],
        max_results=max_per_strategy * 2,
    )
    return _filter_ts_usages(
        refs,
        finding,
        max_per_strategy,
        lambda line: _is_ts_classic_script_reference(line, simple_name),
    )


def _is_single_finding_root(project_root: str, finding: dict) -> bool:
    finding_file = str(finding.get("file", "") or "")
    if not finding_file or not _paths_refer_to_same_file(project_root, finding_file):
        return False
    try:
        return Path(project_root).is_file()
    except OSError:
        return False


def run_ts_strategies(
    finding: dict,
    project_root: str,
    max_per_strategy: int,
) -> dict[str, list[str]]:
    simple_name = finding.get("simple_name", finding.get("name", ""))
    kind = finding.get("type", "")
    results: dict[str, list[str]] = {}

    if (
        not simple_name
        or len(simple_name) <= 1
        or simple_name.startswith("#")
        or kind in ("import", "parameter", "method")
    ):
        return results

    if not _is_single_finding_root(project_root, finding):
        results.update(
            _run_ts_cross_file_strategies(
                finding, project_root, simple_name, max_per_strategy
            )
        )

    results.update(
        _run_ts_same_file_strategies(
            finding, project_root, simple_name, max_per_strategy
        )
    )

    if _is_ts_classic_script_finding(finding):
        script_refs = _run_ts_classic_script_refs(
            finding, project_root, simple_name, max_per_strategy
        )
        if script_refs:
            results["references"] = script_refs

    return results
