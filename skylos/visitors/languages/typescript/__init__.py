from __future__ import annotations

import re

from skylos.analysis.errors import analysis_error_payload
from skylos.analysis.finding_filter import partition_inline_ignored_findings
from skylos.analysis.source_limits import SourceFileTooLarge, read_bounded_bytes
from skylos.core.inline_directives import directive_ignores

from .core import TypeScriptCore, ecmascript_parser_bytes
from .danger import scan_danger
from .framework import TSFrameworkVisitor
from .quality import scan_quality
from .source_lines import split_ecmascript_lines
from .text_fixtures import is_text_fixture


class DummyVisitor:
    """Placeholder visitor for non-Python files to satisfy the pipeline tuple format."""

    def __init__(self) -> None:
        self.is_test_file: bool = False
        self.test_decorated_lines: set[int] = set()
        self.dataclass_fields: set[str] = set()
        self.pydantic_models: set[str] = set()
        self.class_defs: dict = {}
        self.first_read_lineno: dict = {}
        self.framework_decorated_lines: set[int] = set()
        self.ignore_lines: set[int] = set()
        self.noqa_codes_by_line: dict[int, set[str]] = {}
        self.ignore_rules_by_line: dict[int, set[str]] = {}


_MINIFIED_LINE_THRESHOLD = 3000
_UNSUPPORTED_LINE_ENDING_RE = re.compile(
    rb"\r(?!\n)|[\x0b\x0c\x1c-\x1e]|\xc2\x85|\xe2\x80[\xa8\xa9]"
)
_SKYLOS_BYTES_RE = re.compile(rb"skylos", re.IGNORECASE)


def _iter_nodes(root_node):
    stack = [root_node] if root_node is not None else []
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


class TypeScriptParseError(ValueError):
    """Tree-sitter could not parse a TS/JS file without error recovery."""

    def __init__(self, message: str, *, line: int = 1, column: int = 1) -> None:
        super().__init__(message)
        self.lineno = line
        self.offset = column


def _first_parse_error_node(root_node):
    """Return the first ERROR/MISSING node, descending only into error subtrees."""
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            return node
        stack.extend(reversed([child for child in node.children if child.has_error]))
    return None


def _typescript_parse_error(file_path: str, root_node) -> dict | None:
    if root_node is None or not root_node.has_error:
        return None
    error_node = _first_parse_error_node(root_node) or root_node
    # Index the Point tuple; py-tree-sitter 0.26.0's .row/.column getters
    # have a refcount bug (see skylos/visitors/languages/cpp/core.py).
    point = error_node.start_point
    kind = "missing" if error_node.is_missing else "unexpected syntax"
    return analysis_error_payload(
        file_path,
        TypeScriptParseError(
            f"TypeScript/JavaScript parse error ({kind}); "
            "findings for this file may be incomplete",
            line=point[0] + 1,
            column=point[1] + 1,
        ),
        kind="syntax_error",
    )


def _typescript_inline_ignores(
    root_node, source: bytes
) -> tuple[set[int], dict[int, set[str]]]:
    """Parse Skylos directives from real JS/TS comments, never string text."""
    if root_node is None or root_node.has_error:
        return set(), {}
    if not _SKYLOS_BYTES_RE.search(source):
        return set(), {}
    if _UNSUPPORTED_LINE_ENDING_RE.search(source):
        return set(), {}

    line_count = source.count(b"\n") + 1
    comments = (
        (
            node.start_point[0] + 1,
            source[node.start_byte : node.end_byte].decode("utf-8", errors="replace"),
        )
        for node in _iter_nodes(root_node)
        if node.type == "comment"
    )
    return directive_ignores(comments, line_count)


def _parsed_inline_ignores(file_path, source: bytes):
    # The same checks follow the parse in _typescript_inline_ignores; running
    # them first skips a parse that cannot yield a directive.
    if not _SKYLOS_BYTES_RE.search(source) or _UNSUPPORTED_LINE_ENDING_RE.search(source):
        return set(), {}
    return _typescript_inline_ignores(TypeScriptCore(file_path, source).root_node, source)


def typescript_source_inline_ignores(
    file_path, source: bytes
) -> tuple[set[int], dict[int, set[str]]]:
    """Directives from a parse of ``source`` alone, without file analysis."""
    return _parsed_inline_ignores(file_path, ecmascript_parser_bytes(source))


def recovered_typescript_source(file_path: str, raw: bytes):
    """Source lines and directives as ``scan_typescript_file`` reports them.

    Lines are ``None`` where that scan reports none.
    """
    if is_minified_js_source(file_path, b""):
        return None, (set(), {})
    try:
        source = ecmascript_parser_bytes(raw)
    except UnicodeError:
        return None, (set(), {})
    if is_minified_js_source(file_path, source):
        return None, (set(), {})
    return _typescript_source_lines(source), _parsed_inline_ignores(file_path, source)


def _typescript_source_lines(source: bytes) -> list[str]:
    """Split source at ECMAScript line terminators, preserving each ending."""
    text = source.decode("utf-8", errors="replace")
    return split_ecmascript_lines(text, keepends=True)


def _analysis_scan_result(
    base_result: tuple,
    source: bytes,
    ignore_lines: set[int],
    ignore_rules_by_line: dict[int, set[str]],
    suppressed: list[dict],
    analysis_error: dict | None = None,
    measurement: dict | None = None,
) -> tuple:
    return (
        *base_result,
        ignore_lines,
        suppressed,
        {},
        {},
        set(),
        set(),
        _typescript_source_lines(source),
        {},
        {},
        [],
        {"maintainability_inventory": measurement} if measurement else None,
        set(),
        analysis_error,
        ignore_rules_by_line,
        False,
    )


def _empty_typescript_scan_result(config: dict) -> tuple:
    return (
        [],
        [],
        set(),
        set(),
        DummyVisitor(),
        DummyVisitor(),
        [],
        [],
        [],
        None,
        None,
        config,
        [],
    )


def is_minified_js_source(file_path: str, source: bytes) -> bool:
    base = file_path.rsplit("/", 1)[-1]
    if ".min." in base:
        return True
    if len(source) < 5000:
        return False
    for line in source.split(b"\n", 200)[:200]:
        if len(line) > _MINIFIED_LINE_THRESHOLD:
            return True
    return False


def scan_typescript_file(
    file_path: str,
    config: dict | None = None,
    *,
    enable_quality_rules: bool = True,
    enable_danger_rules: bool = True,
    enable_dead_code: bool = True,
    project_root=None,
    max_file_bytes: int = 0,
    _include_analysis_metadata: bool = False,
) -> tuple:
    if config is None:
        config = {}

    # Artifacts named as minified source are excluded regardless of encoding.
    if is_minified_js_source(str(file_path), b""):
        return _empty_typescript_scan_result(config)

    try:
        with open(file_path, "rb") as f:
            source = ecmascript_parser_bytes(read_bounded_bytes(f, max_file_bytes))
    except SourceFileTooLarge:
        raise
    except (OSError, UnicodeError) as error:
        if not _include_analysis_metadata:
            if isinstance(error, OSError):
                return _empty_typescript_scan_result(config)
            raise
        return _analysis_scan_result(
            _empty_typescript_scan_result(config),
            b"",
            set(),
            {},
            [],
            analysis_error_payload(file_path, error, kind="source_read_error"),
        )

    if is_minified_js_source(str(file_path), source):
        return _empty_typescript_scan_result(config)

    complexity_limit: int = config.get("complexity", 10)

    lang_overrides: dict = config.get("languages", {}).get("typescript", {})
    complexity_limit = lang_overrides.get("complexity", complexity_limit)

    core = TypeScriptCore(file_path, source, project_root=project_root)
    core.scan(enable_dead_code=enable_dead_code)

    fw = TSFrameworkVisitor()
    if enable_dead_code:
        fw.scan(file_path, core.root_node, source, core.lang)

    d_findings: list[dict] = (
        scan_danger(core.root_node, file_path, lang=core.lang, source=source)
        if enable_danger_rules
        else []
    )
    measurement: dict = {}
    q_findings: list[dict] = (
        scan_quality(
            core.root_node,
            source,
            file_path,
            threshold=complexity_limit,
            lang=core.lang,
            measurement=measurement if _include_analysis_metadata else None,
        )
        if enable_quality_rules
        else []
    )
    raw_ignored_rule_ids = config.get("ignore") or []
    ignored_rule_ids = (
        {
            str(rule_id).upper()
            for rule_id in raw_ignored_rule_ids
            if isinstance(rule_id, str)
        }
        if isinstance(raw_ignored_rule_ids, (list, tuple, set, frozenset))
        else set()
    )
    if ignored_rule_ids:
        measurement["rule_units"] = {
            rule: count
            for rule, count in measurement.get("rule_units", {}).items()
            if rule not in ignored_rule_ids
        }
        q_findings = [
            finding
            for finding in q_findings
            if str(finding.get("rule_id", "")).upper() not in ignored_rule_ids
        ]

    if _include_analysis_metadata:
        ignore_lines, ignore_rules_by_line = _typescript_inline_ignores(
            core.root_node,
            source,
        )
        q_findings, suppressed_quality = partition_inline_ignored_findings(
            q_findings,
            "quality",
            ignore_lines,
            ignore_rules_by_line,
        )
        d_findings, suppressed_danger = partition_inline_ignored_findings(
            d_findings,
            "security",
            ignore_lines,
            ignore_rules_by_line,
        )

    test_visitor = DummyVisitor()
    # Fixture code is data a test reads as text: no dead-code definitions.
    defs = [] if is_text_fixture(file_path) else core.defs
    if _include_analysis_metadata:
        test_visitor.ignore_lines = ignore_lines
        test_visitor.ignore_rules_by_line = ignore_rules_by_line

    base_result = (
        defs,
        core.refs,
        set(),
        set(),
        test_visitor,
        fw,
        q_findings,
        d_findings,
        [],
        None,
        None,
        config,
        core.raw_imports,
    )
    if not _include_analysis_metadata:
        return base_result
    return _analysis_scan_result(
        base_result,
        source,
        ignore_lines,
        ignore_rules_by_line,
        suppressed_quality + suppressed_danger,
        _typescript_parse_error(str(file_path), core.root_node),
        measurement,
    )
