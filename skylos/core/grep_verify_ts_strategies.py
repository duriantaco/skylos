"""Grep verification strategies for TypeScript and JavaScript findings."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from skylos.core.grep_verify_common import (
    _LANG_GLOBS,
    _advance_ts_quoted,
    _contains_ts_ident,
    _grep_line_path,
    _run_grep,
    _split_grep_evidence,
    _strip_ts_line_comments,
    filter_grep_results,
    is_substring_match,
)
from skylos.core.grep_verify_ts_ast import (
    _TsFileAstIndex,
    _TsFileAstInfo,
    _paths_refer_to_same_file,
    ts_evidence_outside_dead_branch,
)

__all__ = [
    "_TsFileAstIndex",
    "_TsFileAstInfo",
    "run_ts_strategies",
    "ts_evidence_outside_dead_branch",
]

_TS_IMPORT_CLAUSE_RE = re.compile(
    r"^\s*import(?:\s+type)?(?=\s|\{)(?P<clause>[^'\"`]+?)(?:(?<=[\s}])|\b)from\s*['\"`]"
)
_TS_BARREL_REEXPORT_RE = re.compile(
    r"\bexport(?:\s+type)?\s*\{(?P<clause>[^}]*)\}\s*from\s*['\"]"
)
_TS_IMPORT_OR_REEXPORT_LINE_RE = re.compile(
    r"^\s*(?:import\b|export(?:\s+type)?\s*(?:\{|\*))"
)
_TS_SCRIPT_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx"})


def _ts_ident_grep_pattern(simple_name: str) -> str:
    escaped = re.escape(simple_name)
    prefix = r"\b" if (simple_name[0].isalnum() or simple_name[0] == "_") else ""
    suffix = r"\b" if (simple_name[-1].isalnum() or simple_name[-1] == "_") else ""
    return f"{prefix}{escaped}{suffix}"


def _is_same_finding_file(grep_line: str, finding: dict) -> bool:
    return _paths_refer_to_same_file(str(finding.get("file", "") or ""), _grep_line_path(grep_line))


def _scan_ts_braced_expr(content: str, start: int) -> tuple[str, int]:
    depth, idx, length = 1, start, len(content)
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
    idx, length = start + 1, len(content)
    while idx < length:
        ch = content[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == "`":
            return "".join(out), idx + 1
        if ch == "$" and idx + 1 < length and content[idx + 1] == "{":
            expr, idx = _scan_ts_braced_expr(content, idx + 2)
            out.extend((" ", _strip_ts_comments_and_strings(expr), " "))
            continue
        idx += 1
    return "".join(out), length


def _strip_ts_comments_and_strings(content: str) -> str:
    stripped = _strip_ts_line_comments(content)
    out: list[str] = []
    idx, length = 0, len(stripped)
    while idx < length:
        ch = stripped[idx]
        if ch in ("'", '"'):
            out.append(" ")
            idx = _advance_ts_quoted(stripped, idx, ch)
        elif ch == "`":
            exprs, idx = _extract_ts_template_exprs(stripped, idx)
            out.extend((" ", exprs, " "))
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _ts_live_code_line(
    grep_line: str,
    *,
    strip_strings: bool,
    mask_imports: bool = False,
    shadowed_name: str = "",
) -> str:
    path, line_num, content = _split_grep_evidence(grep_line)
    masked = _TsFileAstIndex.mask_line(
        path, line_num, content,
        include_comments=True,
        include_noncode=strip_strings,
        include_imports=mask_imports,
        shadowed_name=shadowed_name,
    )
    return _strip_ts_comments_and_strings(masked) if strip_strings else _strip_ts_line_comments(masked)


def _is_ts_import_usage(grep_line: str, simple_name: str, finding: dict) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _ts_live_code_line(grep_line, strip_strings=False)
    match = _TS_IMPORT_CLAUSE_RE.match(code)
    return match is not None and _contains_ts_ident(match.group("clause"), simple_name)


def _is_ts_require_usage(grep_line: str, simple_name: str, finding: dict) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _ts_live_code_line(grep_line, strip_strings=False)
    if code.lstrip().startswith("*"):
        return False
    pattern = rf'require\s*\(\s*["\'][^"\']*(?<![\w$]){re.escape(simple_name)}(?![\w$])[^"\']*["\']\s*\)'
    return re.search(pattern, code) is not None


def _is_ts_barrel_reexport_usage(grep_line: str, simple_name: str, finding: dict) -> bool:
    if _is_same_finding_file(grep_line, finding):
        return False
    code = _ts_live_code_line(grep_line, strip_strings=False)
    if code.lstrip().startswith("*"):
        return False
    return any(_contains_ts_ident(m.group("clause"), simple_name) for m in _TS_BARREL_REEXPORT_RE.finditer(code))


def _matches_ts_code_pattern(grep_line: str, simple_name: str, finding: dict, pattern: str) -> bool:
    if _TsFileAstIndex.is_bound_in_other_module(_grep_line_path(grep_line), simple_name, finding):
        return False
    code = _ts_live_code_line(grep_line, strip_strings=True, shadowed_name=simple_name)
    return not code.lstrip().startswith("*") and re.search(pattern, code) is not None


def _is_ts_classic_script_finding(finding: dict) -> bool:
    finding_file = str(finding.get("file", "") or "")
    path = Path(finding_file)
    if not finding_file or path.suffix.lower() not in _TS_SCRIPT_EXTS:
        return False
    try:
        if not path.is_file():
            return False
    except OSError:
        return False
    from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

    return not is_ts_js_module_file(finding_file)


def _is_ts_classic_script_reference(grep_line: str, simple_name: str, finding: dict) -> bool:
    if is_substring_match(grep_line, simple_name):
        return False
    if _TsFileAstIndex.is_bound_in_other_module(_grep_line_path(grep_line), simple_name, finding):
        return False
    code = _ts_live_code_line(
        grep_line, strip_strings=True, mask_imports=True, shadowed_name=simple_name
    )
    if code.lstrip().startswith("*") or _TS_IMPORT_OR_REEXPORT_LINE_RE.match(code):
        return False
    return _contains_ts_ident(code, simple_name)


def _filter_ts_usages(
    refs: list[str], finding: dict, max_per_strategy: int, predicate: Callable[[str], bool] | None = None
) -> list[str]:
    if not refs:
        return []
    _defs, usages = filter_grep_results(refs, finding)
    if predicate is not None:
        usages = [line for line in usages if predicate(line)]
    return usages[:max_per_strategy]


def _run_ts_cross_file_strategies(
    finding: dict, project_root: str, simple_name: str, max_per_strategy: int
) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {}
    ts_globs = _LANG_GLOBS["typescript"]
    ident_pat = _ts_ident_grep_pattern(simple_name)
    specs: tuple[tuple[str, str, Callable[[str], bool]], ...] = (
        ("ts_imports", rf"^[[:space:]]*import\b[^'\"`]*{ident_pat}[^'\"`]*\bfrom\b",
         lambda line: _is_ts_import_usage(line, simple_name, finding)),
        ("ts_require", rf'require[[:space:]]*\(["\x27][^"\x27]*{ident_pat}[^"\x27]*["\x27]\)',
         lambda line: _is_ts_require_usage(line, simple_name, finding)),
        ("ts_barrel_export",
         rf"export([[:space:]]+type)?[[:space:]]*\{{[^}}]*{ident_pat}[^}}]*\}}[[:space:]]*from[[:space:]]*[\"']",
         lambda line: _is_ts_barrel_reexport_usage(line, simple_name, finding)),
    )
    for key, pattern, predicate in specs:
        refs = _run_grep(pattern, project_root, use_regex=True, include_globs=ts_globs, max_results=max_per_strategy)
        if usages := _filter_ts_usages(refs, finding, max_per_strategy, predicate):
            results[key] = usages
    return results


def _run_ts_same_file_strategies(
    finding: dict, project_root: str, simple_name: str, max_per_strategy: int
) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {}
    kind = finding.get("type", "")
    ts_globs = _LANG_GLOBS["typescript"]
    escaped = re.escape(simple_name)
    specs: list[tuple[str, str, list[str], str]] = []
    if kind in ("class", "function", "variable") and simple_name[0].isupper():
        specs.append(("ts_jsx_usage", rf"<{escaped}[ \t/>]", ["*.tsx", "*.jsx"], rf"<{escaped}(?=[\s/>])"))
    if kind in ("class", "function"):
        specs.append(("ts_decorator", rf"@{escaped}\b", ts_globs, rf"(?<![\w$])@{escaped}(?![\w$])"))
    if kind in ("class", "interface"):
        specs.append(("ts_implements", rf"implements\s+.*\b{escaped}\b", ts_globs, rf"\bimplements\b.*\b{escaped}(?![\w$])"))
    for key, grep_pat, globs, code_pat in specs:
        refs = _run_grep(grep_pat, project_root, use_regex=True, include_globs=globs, max_results=max_per_strategy)
        usages = _filter_ts_usages(
            refs, finding, max_per_strategy,
            lambda line, pat=code_pat: _matches_ts_code_pattern(line, simple_name, finding, pat),
        )
        if usages:
            results[key] = usages
    return results


def _run_ts_classic_script_refs(
    finding: dict, project_root: str, simple_name: str, max_per_strategy: int
) -> list[str]:
    refs = _run_grep(
        _ts_ident_grep_pattern(simple_name), project_root,
        use_regex=True, include_globs=_LANG_GLOBS["typescript"], max_results=max_per_strategy * 2,
    )
    return _filter_ts_usages(
        refs, finding, max_per_strategy,
        lambda line: _is_ts_classic_script_reference(line, simple_name, finding),
    )


def _is_single_finding_root(project_root: str, finding: dict) -> bool:
    finding_file = str(finding.get("file", "") or "")
    if not finding_file or not _paths_refer_to_same_file(project_root, finding_file):
        return False
    try:
        return Path(project_root).is_file()
    except OSError:
        return False


def run_ts_strategies(finding: dict, project_root: str, max_per_strategy: int) -> dict[str, list[str]]:
    simple_name = finding.get("simple_name", finding.get("name", ""))
    kind = finding.get("type", "")
    results: dict[str, list[str]] = {}
    if not simple_name or len(simple_name) <= 1 or simple_name.startswith("#") or kind in ("import", "parameter", "method"):
        return results

    is_classic_script = _is_ts_classic_script_finding(finding)
    if not is_classic_script and not _is_single_finding_root(project_root, finding):
        results.update(_run_ts_cross_file_strategies(finding, project_root, simple_name, max_per_strategy))

    results.update(_run_ts_same_file_strategies(finding, project_root, simple_name, max_per_strategy))

    if is_classic_script:
        if script_refs := _run_ts_classic_script_refs(finding, project_root, simple_name, max_per_strategy):
            results["references"] = script_refs

    return results
