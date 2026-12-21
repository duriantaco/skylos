"""Module-versus-classic-script scope classification for TS/JS files.

ECMAScript, Node.js, TypeScript, and browsers distinguish modules (file-local
top-level scope) from classic scripts (shared global scope):

- ``.mjs``, ``.cjs``, ``.mts``, and ``.cts`` files are always modules.
- ``.d.ts`` files are modules only when they have top-level ``import``/``export``.
- Files loaded via a classic HTML ``<script src="...">`` tag (without
  ``type="module"`` or non-JS types) and without top-level ESM syntax run as
  classic scripts even inside a package with ``"type": "module"``.
- Effective ``tsconfig.json`` options (following ``extends``) govern
  ``moduleDetection`` (``"force"`` / ``"legacy"``), ``module: "none"``, and
  automatic JSX (``"react-jsx"`` / ``"react-jsxdev"``) when JSX syntax is
  present in the file.
- Otherwise, ``package.json`` ``"type": "module"``, explicit
  ``"type": "commonjs"`` for JS/JSX files, top-level ``import`` /
  ``export`` syntax (excluding internal TS namespace aliases
  ``import Other = N``), ``import.meta``, or unshadowed CommonJS bindings
  (``require(...)``, ``module.exports``, ``exports.x = ...``) make the file a
  module.
"""

from __future__ import annotations

import os
from pathlib import Path

from skylos.core.js_ast import node_text

from .module_scope_config import (
    _TSCONFIG_NAMES,
    _HtmlClassicScriptIndex,
    _StatKey,
    _TsConfigResolver,
    _bounded_put,
    _nearest_file,
    _package_type,
    _stat_key,
)

__all__ = [
    "_HtmlClassicScriptIndex",
    "_ScopeSyntaxChecker",
    "_StatKey",
    "_TsConfigResolver",
    "is_ts_js_module_file",
]

_ALWAYS_MODULE_EXTS = frozenset({".mjs", ".cjs", ".mts", ".cts"})
_SCRIPT_CAPABLE_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx"})
_TS_EXTS = frozenset({".ts", ".tsx"})
_JS_EXTS = frozenset({".js", ".jsx"})
_JSX_EXTS = frozenset({".tsx", ".jsx"})
_JSX_SYNTAX_NODES = frozenset({"jsx_element", "jsx_self_closing_element", "jsx_fragment"})
_TOP_LEVEL_MODULE_NODES = frozenset({"import_statement", "export_statement", "export_assignment"})
_CJS_NAMES = frozenset({"require", "module", "exports"})
_FUNCTION_LIKE_NODES = frozenset({
    "function_declaration", "generator_function_declaration",
    "function_expression", "generator_function", "arrow_function", "method_definition",
})
_BLOCK_SCOPE_NODES = frozenset({"program", "statement_block", "switch_body"})
_NAMED_DECL_NODES = frozenset({
    "function_declaration", "generator_function_declaration",
    "class_declaration", "abstract_class_declaration", "enum_declaration",
})
_AUTO_JSX_MODES = frozenset({"react-jsx", "react-jsxdev"})

_module_scope_cache: dict[tuple, bool] = {}


class _ScopeSyntaxChecker:
    """Detect module syntax while respecting lexical shadowing of CJS globals."""

    @staticmethod
    def _cjs_pattern_names(pattern, source: bytes) -> set[str]:
        if pattern is None:
            return set()
        from .core import _pattern_bound_identifiers

        return {
            name for ident in _pattern_bound_identifiers(pattern)
            if (name := node_text(source, ident)) in _CJS_NAMES
        }

    @classmethod
    def _decl_bindings(cls, decl_node, source: bytes) -> set[str]:
        names: set[str] = set()
        for child in decl_node.named_children:
            if child.type == "variable_declarator":
                names.update(cls._cjs_pattern_names(child.child_by_field_name("name"), source))
        return names

    @classmethod
    def _block_direct_bindings(cls, block_node, source: bytes) -> set[str]:
        stmts = list(block_node.named_children)
        if block_node.type == "switch_body":
            stmts = [stmt for case in stmts for stmt in case.named_children]
        names: set[str] = set()
        for stmt in stmts:
            if stmt.type in {"lexical_declaration", "variable_declaration"}:
                names.update(cls._decl_bindings(stmt, source))
            elif stmt.type in _NAMED_DECL_NODES:
                name_node = stmt.child_by_field_name("name")
                if name_node is not None and (text := node_text(source, name_node)) in _CJS_NAMES:
                    names.add(text)
        return names

    @classmethod
    def _var_node_bindings(cls, node, source: bytes) -> set[str]:
        if node.type == "variable_declaration":
            return cls._decl_bindings(node, source)
        if node.type == "for_in_statement":
            kind = node.child_by_field_name("kind")
            if kind is not None and kind.type == "var":
                return cls._cjs_pattern_names(node.child_by_field_name("left"), source)
        return set()

    @classmethod
    def _hoisted_var_bindings(cls, body_node, source: bytes) -> set[str]:
        names: set[str] = set()
        stack = list(body_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type in _FUNCTION_LIKE_NODES:
                continue
            names.update(cls._var_node_bindings(curr, source))
            if curr.named_children:
                stack.extend(curr.named_children)
        return names

    @staticmethod
    def _is_unshadowed_require_call(node, source: bytes, shadowed: frozenset[str]) -> bool:
        if "require" in shadowed:
            return False
        callee = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        return (
            callee is not None
            and args is not None
            and callee.type == "identifier"
            and node_text(source, callee) == "require"
            and any(child.type != "comment" for child in args.named_children)
        )

    @staticmethod
    def _is_unshadowed_cjs_member(node, source: bytes, shadowed: frozenset[str]) -> bool:
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if obj is None or prop is None or obj.type != "identifier":
            return False
        obj_name = node_text(source, obj)
        if obj_name in shadowed:
            return False
        if obj_name == "module":
            return node_text(source, prop) == "exports"
        parent = node.parent
        return (
            obj_name == "exports"
            and parent is not None
            and parent.type == "assignment_expression"
            and parent.child_by_field_name("left") == node
        )

    @classmethod
    def _is_unshadowed_cjs_or_meta(cls, node, source: bytes, shadowed: frozenset[str]) -> bool:
        if node.type == "meta_property":
            return node_text(source, node).replace(" ", "") == "import.meta"
        if node.type == "call_expression":
            return cls._is_unshadowed_require_call(node, source, shadowed)
        if node.type == "member_expression":
            return cls._is_unshadowed_cjs_member(node, source, shadowed)
        return False

    @classmethod
    def _push_function_scope(cls, stack: list, node, shadowed: frozenset[str], source: bytes) -> None:
        fn_shadowed = shadowed
        if node.type in {"function_expression", "generator_function"}:
            name_node = node.child_by_field_name("name")
            if name_node is not None and (text := node_text(source, name_node)) in _CJS_NAMES:
                fn_shadowed = fn_shadowed | {text}
        params = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        param_nodes = list(params.named_children) if params is not None else ([single] if single else [])
        for param in param_nodes:
            stack.append((param, fn_shadowed))
            if added := cls._cjs_pattern_names(param, source):
                fn_shadowed = fn_shadowed | added
        if (body := node.child_by_field_name("body")) is not None:
            hoisted = cls._hoisted_var_bindings(body, source)
            stack.append((body, fn_shadowed | hoisted if hoisted else fn_shadowed))

    @classmethod
    def _push_for_in(cls, stack: list, node, shadowed: frozenset[str], source: bytes) -> None:
        kind = node.child_by_field_name("kind")
        left, right, body = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
            node.child_by_field_name("body"),
        )
        if right is not None:
            stack.append((right, shadowed))
        if kind is None and left is not None:
            stack.append((left, shadowed))
        added = cls._cjs_pattern_names(left, source) if kind is not None else set()
        if body is not None:
            stack.append((body, shadowed | added if added else shadowed))

    @classmethod
    def _push_block_scope(cls, stack: list, node, shadowed: frozenset[str], source: bytes) -> None:
        added = cls._block_direct_bindings(node, source)
        if node.type == "program":
            added |= cls._hoisted_var_bindings(node, source)
        nxt = shadowed | added if added else shadowed
        stack.extend((child, nxt) for child in node.named_children)

    @classmethod
    def _push_catch_scope(cls, stack: list, node, shadowed: frozenset[str], source: bytes) -> None:
        added = cls._cjs_pattern_names(node.child_by_field_name("parameter"), source)
        if (body := node.child_by_field_name("body")) is not None:
            stack.append((body, shadowed | added if added else shadowed))

    @classmethod
    def _push_scoped_children(cls, stack: list, node, shadowed: frozenset[str], source: bytes) -> None:
        ntype = node.type
        if ntype in _BLOCK_SCOPE_NODES:
            cls._push_block_scope(stack, node, shadowed, source)
        elif ntype in _FUNCTION_LIKE_NODES:
            cls._push_function_scope(stack, node, shadowed, source)
        elif ntype == "for_in_statement":
            cls._push_for_in(stack, node, shadowed, source)
        elif ntype == "catch_clause":
            cls._push_catch_scope(stack, node, shadowed, source)
        else:
            nxt = cls._extra_node_bindings(node, shadowed, source)
            stack.extend((child, nxt) for child in node.named_children)

    @classmethod
    def _extra_node_bindings(cls, node, shadowed: frozenset[str], source: bytes) -> frozenset[str]:
        if node.type == "for_statement":
            init = node.child_by_field_name("initializer")
            if init is not None and init.type in {"lexical_declaration", "variable_declaration"}:
                if added := cls._decl_bindings(init, source):
                    return shadowed | added
        elif node.type == "class":
            name_node = node.child_by_field_name("name")
            if name_node is not None and (text := node_text(source, name_node)) in _CJS_NAMES:
                return shadowed | {text}
        return shadowed

    @staticmethod
    def has_top_level_module_syntax(root_node) -> bool:
        return any(child.type in _TOP_LEVEL_MODULE_NODES for child in root_node.named_children)

    @classmethod
    def has_esm_syntax(cls, root_node, source: bytes) -> bool:
        if cls.has_top_level_module_syntax(root_node):
            return True
        stack = list(root_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type == "meta_property" and node_text(source, curr).replace(" ", "") == "import.meta":
                return True
            if curr.named_children:
                stack.extend(curr.named_children)
        return False

    @staticmethod
    def has_jsx_syntax(root_node) -> bool:
        stack = list(root_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type == "ambient_declaration":
                continue
            if curr.type in _JSX_SYNTAX_NODES:
                return True
            if curr.named_children:
                stack.extend(curr.named_children)
        return False

    @classmethod
    def has_module_syntax(cls, root_node, source: bytes) -> bool:
        if cls.has_top_level_module_syntax(root_node):
            return True
        stack: list[tuple[object, frozenset[str]]] = [(root_node, frozenset())]
        while stack:
            curr, shadowed = stack.pop()
            if cls._is_unshadowed_cjs_or_meta(curr, source, shadowed):
                return True
            cls._push_scoped_children(stack, curr, shadowed, source)
        return False


def _parse_for_module_scope(file_path: str):
    path = Path(file_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, b""
        raw = path.read_bytes()
    except OSError:
        return None, b""
    from .core import TS_LANG, TSX_LANG, _get_parser, ecmascript_parser_bytes, parse_typescript_source

    use_jsx = path.suffix.lower() in _JSX_EXTS
    lang = TSX_LANG if use_jsx and TSX_LANG is not None else TS_LANG
    if lang is None:
        return None, b""
    source = ecmascript_parser_bytes(raw)
    tree = parse_typescript_source(_get_parser(lang), source, file_path=file_path, jsx=use_jsx)
    return tree.root_node, source


def _config_forces_module(
    suffix: str, pkg_path: str | None, module_detection: str, module_opt: str
) -> bool:
    if module_detection == "force":
        return True
    pkg_type = _package_type(pkg_path)
    if pkg_type == "module":
        return not (suffix in _TS_EXTS and module_opt == "none")
    return pkg_type == "commonjs" and suffix in _JS_EXTS


def _has_auto_jsx_module(
    root_node, suffix: str, jsx_opt: str, module_detection: str
) -> bool:
    return (
        suffix in _JSX_EXTS
        and jsx_opt in _AUTO_JSX_MODES
        and module_detection != "legacy"
        and _ScopeSyntaxChecker.has_jsx_syntax(root_node)
    )


def _classify_module_scope(
    real_path: str,
    suffix: str,
    pkg_path: str | None,
    tsconfig_opts: tuple[str, str, str],
    loaded_as_classic_html: bool,
) -> bool:
    module_detection, module_opt, jsx_opt = tsconfig_opts
    if real_path.lower().endswith(".d.ts"):
        root_node, _ = _parse_for_module_scope(real_path)
        return root_node is not None and _ScopeSyntaxChecker.has_top_level_module_syntax(root_node)
    if loaded_as_classic_html or (suffix in _TS_EXTS and module_detection == "legacy"):
        root_node, source = _parse_for_module_scope(real_path)
        return root_node is not None and _ScopeSyntaxChecker.has_esm_syntax(root_node, source)
    if _config_forces_module(suffix, pkg_path, module_detection, module_opt):
        return True
    root_node, source = _parse_for_module_scope(real_path)
    if root_node is None:
        return False
    if _has_auto_jsx_module(root_node, suffix, jsx_opt, module_detection):
        return True
    return _ScopeSyntaxChecker.has_module_syntax(root_node, source)


def is_ts_js_module_file(file_path: str | Path) -> bool:
    """Return True when ``file_path`` has module-local scope rather than script scope."""
    raw_path = str(file_path or "")
    suffix = Path(raw_path).suffix.lower()
    if suffix in _ALWAYS_MODULE_EXTS:
        return True
    file_stat = _stat_key(raw_path) if suffix in _SCRIPT_CAPABLE_EXTS else None
    if file_stat is None:
        return False

    real_path = file_stat[0]
    parent_dir = os.path.dirname(real_path)
    pkg_path = _nearest_file(parent_dir, ("package.json",))
    tsconfig_path = _nearest_file(parent_dir, ("tsconfig.json",) if suffix in _TS_EXTS else _TSCONFIG_NAMES)
    tsconfig_opts, tsconfig_fingerprints = _TsConfigResolver.resolve(tsconfig_path)
    anchor_path = pkg_path or tsconfig_path
    html_root = os.path.dirname(os.path.realpath(anchor_path)) if anchor_path else None
    loaded_as_classic_html = _HtmlClassicScriptIndex.is_classic_html_script(
        real_path, parent_dir, html_root
    )

    cache_key = (
        file_stat,
        _stat_key(pkg_path) if pkg_path else None,
        tsconfig_fingerprints,
        loaded_as_classic_html,
    )
    cached = _module_scope_cache.get(cache_key)
    if cached is not None:
        return cached
    result = _classify_module_scope(
        real_path, suffix, pkg_path, tsconfig_opts, loaded_as_classic_html
    )
    _bounded_put(_module_scope_cache, cache_key, result)
    return result
