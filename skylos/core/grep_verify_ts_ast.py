"""AST span indexing and dead-branch masking for TypeScript/JavaScript grep verification."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from skylos.core.grep_verify_common import (
    _contains_ts_ident,
    _grep_paths_equal,
    _split_grep_evidence,
)

_TS_ALL_EXTS = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
_TS_JSX_EXTS = frozenset({".tsx", ".jsx"})
_TS_NAMED_DECL_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "interface_declaration",
        "type_alias_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_TS_FUNC_BOUNDARIES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_TS_NONCODE_LEAF_NODES = frozenset({"string", "regex", "jsx_text", "string_fragment"})
_AST_CACHE_MAX_SIZE = 2048

_Span = tuple[int, int, int, int]
_StatKey = tuple[str, int, int, int, int]


def _paths_refer_to_same_file(first: str, second: str) -> bool:
    if not first or not second:
        return False
    if _grep_paths_equal(first, second):
        return True
    try:
        return Path(first).resolve(strict=False) == Path(second).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False


@dataclass(frozen=True, slots=True)
class _TsFileAstInfo:
    dead_spans: tuple[_Span, ...]
    comment_spans: tuple[_Span, ...]
    noncode_spans: tuple[_Span, ...]
    import_reexport_spans: tuple[_Span, ...]
    module_bindings: frozenset[str]


class _TsFileAstIndex:
    """Stat-keyed cache of TS/JS dead-branch spans, non-code spans, and bindings."""

    _cache: dict[_StatKey, _TsFileAstInfo] = {}

    @staticmethod
    def _stat_key(file_path: str) -> _StatKey | None:
        if not file_path or Path(file_path).suffix.lower() not in _TS_ALL_EXTS:
            return None
        try:
            st = os.stat(file_path)
        except OSError:
            return None
        return (os.path.realpath(file_path), st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)

    @staticmethod
    def _node_span(node) -> _Span:
        return (node.start_point[0] + 1, node.start_point[1], node.end_point[0] + 1, node.end_point[1])

    @staticmethod
    def _pattern_names(pattern, source: bytes) -> set[str]:
        if pattern is None:
            return set()
        from skylos.core.js_ast import node_text
        from skylos.visitors.languages.typescript.core import _pattern_bound_identifiers

        return {name for ident in _pattern_bound_identifiers(pattern) if (name := node_text(source, ident))}

    @staticmethod
    def _first_ident_name(node, source: bytes) -> str:
        from skylos.core.js_ast import node_text

        for child in node.named_children:
            if child.type == "identifier":
                return node_text(source, child)
        return ""

    @staticmethod
    def _named_import_names(named_imports, source: bytes) -> set[str]:
        from skylos.core.js_ast import node_text

        names: set[str] = set()
        for spec in named_imports.named_children:
            if spec.type == "import_specifier":
                local = spec.child_by_field_name("alias") or spec.child_by_field_name("name")
                if local is not None:
                    names.add(node_text(source, local))
        return names

    @classmethod
    def _import_clause_names(cls, clause, source: bytes) -> set[str]:
        from skylos.core.js_ast import node_text

        names: set[str] = set()
        for part in clause.named_children:
            if part.type == "identifier":
                names.add(node_text(source, part))
            elif part.type == "namespace_import":
                names.add(cls._first_ident_name(part, source))
            elif part.type == "named_imports":
                names.update(cls._named_import_names(part, source))
        return names

    @classmethod
    def _import_bindings(cls, stmt, source: bytes) -> set[str]:
        names: set[str] = set()
        for child in stmt.named_children:
            if child.type == "import_require_clause":
                names.add(cls._first_ident_name(child, source))
            elif child.type == "import_clause":
                names.update(cls._import_clause_names(child, source))
        names.discard("")
        return names

    @classmethod
    def _declarator_names(cls, decl_stmt, source: bytes) -> set[str]:
        names: set[str] = set()
        for child in decl_stmt.named_children:
            if child.type == "variable_declarator":
                names.update(cls._pattern_names(child.child_by_field_name("name"), source))
        return names

    @staticmethod
    def _unwrap_decl_stmt(stmt):
        curr = stmt
        while curr is not None:
            if curr.type == "export_statement":
                curr = curr.child_by_field_name("declaration")
            elif curr.type == "expression_statement":
                curr = next((c for c in curr.named_children if c.type == "internal_module"), None)
            else:
                return curr
        return None

    @classmethod
    def _decl_bindings(cls, stmt, source: bytes) -> set[str]:
        from skylos.core.js_ast import node_text

        target = cls._unwrap_decl_stmt(stmt)
        if target is None:
            return set()
        if target.type in {"lexical_declaration", "variable_declaration"}:
            return cls._declarator_names(target, source)
        if target.type in _TS_NAMED_DECL_NODES:
            name_node = target.child_by_field_name("name")
            name = node_text(source, name_node) if name_node is not None else ""
            return {name} if name else set()
        if target.type == "import_alias":
            name = cls._first_ident_name(target, source)
            return {name} if name else set()
        return set()

    @classmethod
    def _collect_module_bindings(cls, root_node, source: bytes) -> frozenset[str]:
        names: set[str] = set()
        for child in root_node.named_children:
            if child.type == "import_statement":
                names.update(cls._import_bindings(child, source))
            else:
                names.update(cls._decl_bindings(child, source))
        stack = list(root_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type in _TS_FUNC_BOUNDARIES:
                continue
            if curr.type == "variable_declaration":
                names.update(cls._declarator_names(curr, source))
            elif curr.type == "for_in_statement":
                kind = curr.child_by_field_name("kind")
                if kind is not None and kind.type == "var":
                    names.update(cls._pattern_names(curr.child_by_field_name("left"), source))
            stack.extend(curr.named_children)
        names.discard("")
        return frozenset(names)

    @classmethod
    def _collect_import_reexport_spans(cls, root_node) -> tuple[_Span, ...]:
        spans: list[_Span] = []
        for child in root_node.named_children:
            if child.type == "import_statement":
                spans.append(cls._node_span(child))
            elif child.type == "export_statement" and (
                child.child_by_field_name("source") is not None
                or any(p.type in {"export_clause", "namespace_export"} for p in child.named_children)
            ):
                spans.append(cls._node_span(child))
        return tuple(spans)

    @classmethod
    def _collect_spans(cls, root_node, source: bytes) -> _TsFileAstInfo:
        from skylos.visitors.languages.typescript.core import dead_branch_node

        dead_spans: list[_Span] = []
        comment_spans: list[_Span] = []
        noncode_spans: list[_Span] = []
        stack = [root_node]
        while stack:
            curr = stack.pop()
            if curr.type == "comment":
                comment_spans.append(cls._node_span(curr))
                continue
            if curr.type in _TS_NONCODE_LEAF_NODES:
                noncode_spans.append(cls._node_span(curr))
                continue
            dead = dead_branch_node(curr, source)
            dead_id = dead.id if dead is not None else None
            if dead is not None:
                dead_spans.append(cls._node_span(dead))
            stack.extend(child for child in curr.named_children if child.id != dead_id)

        return _TsFileAstInfo(
            dead_spans=tuple(dead_spans),
            comment_spans=tuple(comment_spans),
            noncode_spans=tuple(noncode_spans),
            import_reexport_spans=cls._collect_import_reexport_spans(root_node),
            module_bindings=cls._collect_module_bindings(root_node, source),
        )

    @classmethod
    def get(cls, file_path: str) -> _TsFileAstInfo | None:
        stat_key = cls._stat_key(file_path)
        if stat_key is None:
            return None
        cached = cls._cache.get(stat_key)
        if cached is not None:
            return cached
        path = Path(stat_key[0])
        try:
            if path.is_symlink() or not path.is_file():
                return None
            raw = path.read_bytes()
        except OSError:
            return None
        from skylos.visitors.languages.typescript.core import (
            TS_LANG,
            TSX_LANG,
            _get_parser,
            ecmascript_parser_bytes,
            parse_typescript_source,
        )

        use_jsx = path.suffix.lower() in _TS_JSX_EXTS
        lang = TSX_LANG if use_jsx and TSX_LANG is not None else TS_LANG
        if lang is None:
            return None
        source = ecmascript_parser_bytes(raw)
        tree = parse_typescript_source(_get_parser(lang), source, file_path=stat_key[0], jsx=use_jsx)
        info = cls._collect_spans(tree.root_node, source)
        if len(cls._cache) >= _AST_CACHE_MAX_SIZE:
            cls._cache.clear()
        cls._cache[stat_key] = info
        return info

    @staticmethod
    def _ranges_on_line(spans: tuple[_Span, ...], line_num: int) -> list[tuple[int, int | None]]:
        return [
            (sc if line_num == sl else 0, ec if line_num == el else None)
            for sl, sc, el, ec in spans
            if sl <= line_num <= el
        ]

    @staticmethod
    def _apply_byte_masks(content: str, line_num: int, ranges: list[tuple[int, int | None]]) -> str:
        cleaned = content[1:] if line_num == 1 and content.startswith("\ufeff") else content
        raw = bytearray(cleaned.encode("utf-8"))
        length = len(raw)
        for start_col, end_col in ranges:
            lo = max(0, min(start_col, length))
            hi = length if end_col is None else max(lo, min(end_col, length))
            if lo < hi:
                raw[lo:hi] = b" " * (hi - lo)
        return raw.decode("utf-8", errors="ignore")

    @classmethod
    def mask_line(
        cls,
        file_path: str,
        line_num: int | None,
        content: str,
        *,
        include_comments: bool = True,
        include_noncode: bool = False,
        include_imports: bool = False,
    ) -> str:
        if line_num is None or not file_path:
            return content
        info = cls.get(file_path)
        if info is None:
            return content
        groups = (
            (True, info.dead_spans),
            (include_comments, info.comment_spans),
            (include_noncode, info.noncode_spans),
            (include_imports, info.import_reexport_spans),
        )
        ranges = [
            r
            for enabled, group in groups
            if enabled
            for r in cls._ranges_on_line(group, line_num)
        ]
        return cls._apply_byte_masks(content, line_num, ranges) if ranges else content

    @classmethod
    def is_bound_in_other_module(cls, evidence_path: str, simple_name: str, finding: dict) -> bool:
        finding_file = str(finding.get("file", "") or "")
        if not evidence_path or _paths_refer_to_same_file(finding_file, evidence_path):
            return False
        from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

        if not is_ts_js_module_file(evidence_path):
            return False
        info = cls.get(evidence_path)
        return info is not None and simple_name in info.module_bindings


def ts_evidence_outside_dead_branch(grep_line: str, simple_name: str) -> bool:
    """Return True when TS/JS evidence retains a match outside statically dead branches."""
    path, line_num, content = _split_grep_evidence(grep_line)
    if line_num is None or not path or Path(path).suffix.lower() not in _TS_ALL_EXTS:
        return True
    masked = _TsFileAstIndex.mask_line(path, line_num, content, include_comments=False)
    if masked == content:
        return True
    return _contains_ts_ident(masked, simple_name) if simple_name else bool(masked.strip())
