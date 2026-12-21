"""Transitive TypeScript program file discovery for declaration emit proof."""

from __future__ import annotations

import os
import re
from collections import deque
from pathlib import Path

from skylos.core.js_ast import call_arguments, first_call_argument

from .build_configs import _js_unescape

_MAX_SOURCE_BYTES = 2_000_000
_MAX_PROGRAM_FILES = 16_384
_SKIP_PARTS = frozenset({"node_modules", "bower_components", "jspm_packages"})
_CJS_REQUIRE_EXTS = frozenset({".js", ".jsx", ".cjs"})
_FUNC_SCOPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "class_static_block",
    }
)
_BLOCK_SCOPES = frozenset({"statement_block", "switch_body"})
_VALUE_DECL_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_signature",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_TRIPLE_SLASH_PATH_RE = re.compile(
    r"""^///\s*<reference\s+path\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')[^>]*/>"""
)


def _node_text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _quoted_string_value(source: bytes, node) -> str | None:
    raw = _node_text(source, node)
    if len(raw) < 2 or raw[0] not in {"'", '"'} or raw[-1] != raw[0]:
        return None
    return _js_unescape(raw[1:-1])


def _template_string_value(source: bytes, node) -> str | None:
    if any(child.type == "template_substitution" for child in node.named_children):
        return None
    raw = _node_text(source, node)
    if len(raw) < 2 or raw[0] != "`" or raw[-1] != "`":
        return None
    return _js_unescape(raw[1:-1])


def _string_literal_value(source: bytes, node) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        return _quoted_string_value(source, node)
    if node.type == "template_string":
        return _template_string_value(source, node)
    return None


def _specifier_from_call(
    source: bytes, node, *, allow_require: bool = False
) -> str | None:
    func = node.child_by_field_name("function")
    if func is None:
        return None
    is_import = func.type == "import"
    is_require = (
        allow_require
        and func.type == "identifier"
        and _node_text(source, func) == "require"
    )
    if not (is_import or is_require):
        return None
    args = node.child_by_field_name("arguments")
    if is_require:
        arg_nodes = call_arguments(args)
        first = arg_nodes[0] if len(arg_nodes) == 1 else None
    else:
        first = first_call_argument(args)
    return _string_literal_value(source, first)


def _specifier_from_import_type(source: bytes, node) -> str | None:
    source_node = node.child_by_field_name("source")
    if source_node is not None:
        return _string_literal_value(source, source_node)
    for child in node.named_children:
        if child.type == "string":
            return _string_literal_value(source, child)
    return None


def _specifiers_from_import_export(source: bytes, node) -> list[str]:
    spec = _string_literal_value(source, node.child_by_field_name("source"))
    if spec:
        return [spec]
    for child in node.named_children:
        if child.type == "import_require_clause":
            req_spec = _string_literal_value(source, child.child_by_field_name("source"))
            if req_spec:
                return [req_spec]
    return []


def _collect_leading_reference_specifiers(source: bytes, root) -> list[str]:
    found: list[str] = []
    children = root.children
    start = 1 if children and children[0].type == "hash_bang_line" else 0
    for child in children[start:]:
        if child.type != "comment":
            break
        match = _TRIPLE_SLASH_PATH_RE.match(_node_text(source, child))
        if match is None:
            continue
        raw = match.group(1) or match.group(2) or ""
        if raw:
            found.append(raw if raw.startswith((".", "/")) else f"./{raw}")
    return found


def _specifiers_from_node(
    source: bytes, node, *, allow_require: bool = False
) -> list[str]:
    ntype = node.type
    if ntype in {"import_statement", "export_statement"}:
        return _specifiers_from_import_export(source, node)
    if ntype == "import_type":
        spec = _specifier_from_import_type(source, node)
        return [spec] if spec else []
    if ntype == "call_expression":
        spec = _specifier_from_call(source, node, allow_require=allow_require)
        return [spec] if spec else []
    return []


class _RequireShadowTracker:
    """Track whether ``require`` is lexically bound in enclosing TS/JS scopes."""

    @staticmethod
    def _pattern_binds(source: bytes, pattern) -> bool:
        if pattern is None:
            return False
        from .core import _pattern_bound_identifiers

        return any(
            _node_text(source, ident) == "require"
            for ident in _pattern_bound_identifiers(pattern)
        )

    @classmethod
    def _declarators_bind(cls, source: bytes, decl_node) -> bool:
        return any(
            child.type == "variable_declarator"
            and cls._pattern_binds(source, child.child_by_field_name("name"))
            for child in decl_node.named_children
        )

    @staticmethod
    def _named_field_is_require(source: bytes, node) -> bool:
        name_node = node.child_by_field_name("name")
        return name_node is not None and _node_text(source, name_node) == "require"

    @staticmethod
    def _import_binds(source: bytes, stmt) -> bool:
        from skylos.core.js_ast import iter_import_clause_bindings

        for part in stmt.named_children:
            if part.type == "import_clause":
                if any(
                    binding.local == "require"
                    for binding in iter_import_clause_bindings(source, part)
                ):
                    return True
            elif part.type == "import_require_clause":
                if any(
                    c.type == "identifier" and _node_text(source, c) == "require"
                    for c in part.named_children
                ):
                    return True
        return False

    @staticmethod
    def _unwrap_decl(stmt):
        curr = stmt
        while curr is not None:
            if curr.type == "export_statement":
                curr = curr.child_by_field_name("declaration")
            elif curr.type == "ambient_declaration":
                curr = next(iter(curr.named_children), None)
            else:
                return curr
        return None

    @classmethod
    def _decl_stmt_binds(cls, source: bytes, stmt) -> bool:
        if stmt.type == "import_statement":
            return cls._import_binds(source, stmt)
        target = cls._unwrap_decl(stmt)
        if target is None:
            return False
        if target.type in {"lexical_declaration", "variable_declaration"}:
            return cls._declarators_bind(source, target)
        if target.type in _VALUE_DECL_NODES:
            return cls._named_field_is_require(source, target)
        if target.type == "import_alias":
            first = next((c for c in target.named_children if c.type == "identifier"), None)
            return first is not None and _node_text(source, first) == "require"
        return False

    @classmethod
    def _var_node_binds(cls, source: bytes, node) -> bool:
        if node.type == "variable_declaration":
            return cls._declarators_bind(source, node)
        if node.type != "for_in_statement":
            return False
        kind = node.child_by_field_name("kind")
        return kind is not None and kind.type == "var" and cls._pattern_binds(
            source, node.child_by_field_name("left")
        )

    @classmethod
    def _hoisted_var_binds(cls, source: bytes, body_node) -> bool:
        stack = list(body_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type in _FUNC_SCOPES:
                continue
            if cls._var_node_binds(source, curr):
                return True
            stack.extend(curr.named_children)
        return False

    @classmethod
    def root_binds(cls, source: bytes, root) -> bool:
        if any(cls._decl_stmt_binds(source, child) for child in root.named_children):
            return True
        return cls._hoisted_var_binds(source, root)

    @classmethod
    def _block_binds(cls, source: bytes, block_node) -> bool:
        stmts = list(block_node.named_children)
        if block_node.type == "switch_body":
            stmts = [stmt for case in stmts for stmt in case.named_children]
        for stmt in stmts:
            if stmt.type == "lexical_declaration" and cls._declarators_bind(source, stmt):
                return True
            if stmt.type in _VALUE_DECL_NODES and cls._named_field_is_require(source, stmt):
                return True
        return False

    @classmethod
    def _fn_header_binds(cls, source: bytes, node) -> bool:
        if node.type in {"function_expression", "generator_function"}:
            if cls._named_field_is_require(source, node):
                return True
        return cls._pattern_binds(
            source, node.child_by_field_name("parameters")
        ) or cls._pattern_binds(source, node.child_by_field_name("parameter"))

    @classmethod
    def _extra_shadow(cls, source: bytes, node) -> bool:
        if node.type in _BLOCK_SCOPES:
            return cls._block_binds(source, node)
        if node.type == "catch_clause":
            return cls._pattern_binds(source, node.child_by_field_name("parameter"))
        if node.type == "for_statement":
            init = node.child_by_field_name("initializer")
            return (
                init is not None
                and init.type == "lexical_declaration"
                and cls._declarators_bind(source, init)
            )
        if node.type == "class":
            return cls._named_field_is_require(source, node)
        return False

    @classmethod
    def _push_func_children(cls, stack: list, node, shadowed: bool, source: bytes) -> None:
        fn_shadowed = shadowed or cls._fn_header_binds(source, node)
        body = node.child_by_field_name("body")
        body_id = body.id if body is not None else None
        body_shadowed = fn_shadowed or (
            body is not None and cls._hoisted_var_binds(source, body)
        )
        for child in reversed(node.named_children):
            stack.append((child, body_shadowed if child.id == body_id else fn_shadowed))

    @classmethod
    def _push_for_in_children(
        cls, stack: list, node, shadowed: bool, source: bytes
    ) -> None:
        kind = node.child_by_field_name("kind")
        right = node.child_by_field_name("right")
        right_id = right.id if right is not None else None
        added = (
            kind is not None
            and kind.type != "var"
            and cls._pattern_binds(source, node.child_by_field_name("left"))
        )
        nxt = shadowed or added
        for child in reversed(node.named_children):
            stack.append((child, shadowed if child.id == right_id else nxt))

    @classmethod
    def push_children(cls, stack: list, node, shadowed: bool, source: bytes) -> None:
        if shadowed:
            stack.extend((child, True) for child in reversed(node.named_children))
            return
        if node.type in _FUNC_SCOPES:
            cls._push_func_children(stack, node, False, source)
            return
        if node.type == "for_in_statement":
            cls._push_for_in_children(stack, node, False, source)
            return
        nxt = cls._extra_shadow(source, node)
        stack.extend((child, nxt) for child in reversed(node.named_children))


def _is_readable_source_file(file_path: str) -> bool:
    try:
        path = Path(file_path)
        return (
            not path.is_symlink()
            and path.is_file()
            and path.stat().st_size <= _MAX_SOURCE_BYTES
        )
    except OSError:
        return False


def _append_unique(specs: list[str], seen: set[str], items: list[str]) -> None:
    for spec in items:
        if spec not in seen:
            seen.add(spec)
            specs.append(spec)


def _collect_ast_specifiers(
    source: bytes, root, *, allow_cjs_require: bool = False
) -> tuple[str, ...]:
    specs: list[str] = []
    seen: set[str] = set()
    _append_unique(specs, seen, _collect_leading_reference_specifiers(source, root))
    track_require = allow_cjs_require and b"require" in source
    root_shadowed = (not track_require) or _RequireShadowTracker.root_binds(source, root)
    stack: list[tuple[object, bool]] = [(root, root_shadowed)]
    while stack:
        node, require_shadowed = stack.pop()
        found = _specifiers_from_node(source, node, allow_require=not require_shadowed)
        _append_unique(specs, seen, found)
        if node.named_children:
            _RequireShadowTracker.push_children(stack, node, require_shadowed, source)
    return tuple(specs)


def extract_static_module_specifiers(file_path: str) -> tuple[str, ...]:
    """Extract static TS/JS import, export, require, and reference specifiers."""
    if not _is_readable_source_file(file_path):
        return ()
    from .analysis import _load_entry_config_ast

    source, root = _load_entry_config_ast(file_path)
    if source is None or root is None:
        return ()
    allow_cjs_require = Path(file_path).suffix.lower() in _CJS_REQUIRE_EXTS
    return _collect_ast_specifiers(source, root, allow_cjs_require=allow_cjs_require)


def _is_project_source(real_target: str, project_str: str) -> bool:
    if any(part in _SKIP_PARTS for part in Path(real_target).parts):
        return False
    try:
        return os.path.commonpath((real_target, project_str)) == project_str
    except ValueError:
        return False


def _enqueue_spec_targets(
    curr: str,
    specs: tuple[str, ...],
    resolver,
    project_str: str,
    state: tuple[set[str], deque[str]],
) -> None:
    from .analysis import resolve_ts_module

    visited, queue = state
    for spec in specs:
        if len(visited) >= _MAX_PROGRAM_FILES:
            return
        resolved = resolve_ts_module(spec, curr, resolver)
        if resolved is None:
            continue
        real_target = os.path.realpath(resolved)
        if real_target in visited or not _is_project_source(real_target, project_str):
            continue
        visited.add(real_target)
        queue.append(real_target)


def expand_tsconfig_program_files(
    root_files: list[str],
    project_root: Path,
    *,
    memo: dict | None = None,
) -> frozenset[str]:
    """Follow static module imports from tsconfig root files (bounded O(V+E))."""
    if not root_files:
        return frozenset()
    from .resolve import MonorepoResolver

    cache = memo if memo is not None else {}
    resolver = cache.get("resolver")
    if resolver is None:
        resolver = MonorepoResolver(str(project_root), snapshot=True)
        cache["resolver"] = resolver
    spec_cache: dict[str, tuple[str, ...]] = cache.setdefault("specs", {})

    project_str = os.path.realpath(str(project_root))
    visited: set[str] = set(root_files)
    queue: deque[str] = deque(root_files)
    state = (visited, queue)
    while queue and len(visited) < _MAX_PROGRAM_FILES:
        curr = queue.popleft()
        specs = spec_cache.get(curr)
        if specs is None:
            specs = extract_static_module_specifiers(curr)
            spec_cache[curr] = specs
        _enqueue_spec_targets(curr, specs, resolver, project_str, state)
    return frozenset(visited)
