"""Module-versus-classic-script scope classification for TS/JS files.

ECMAScript, Node.js, and TypeScript distinguish modules (file-local top-level
scope) from classic scripts (shared global scope):

- ``.mjs``, ``.cjs``, ``.mts``, and ``.cts`` files are always modules.
- Files with top-level ``import`` / ``export`` statements, ``import.meta``, or
  CommonJS module bindings (``require(...)``, ``module.exports``, ``exports.x``)
  are modules.
- Files governed by a nearest ``package.json`` with ``"type": "module"`` or a
  nearest ``tsconfig.json`` with ``compilerOptions.moduleDetection == "force"``
  are modules.
- Plain ``.js``/``.jsx``/``.ts``/``.tsx`` files without any of the above are
  classic scripts whose top-level declarations share global scope.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from skylos.core.js_ast import node_text

_ALWAYS_MODULE_EXTS = frozenset({".mjs", ".cjs", ".mts", ".cts"})
_SCRIPT_CAPABLE_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx"})
_TOP_LEVEL_MODULE_NODES = frozenset(
    {
        "import_statement",
        "export_statement",
        "import_alias",
        "export_assignment",
    }
)
_CACHE_MAX_SIZE = 4096
_module_scope_cache: dict[tuple, bool] = {}


def _stat_key(path: str) -> tuple[str, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (os.path.realpath(path), st.st_mtime_ns, st.st_size)


def _nearest_file(directory: str, filename: str) -> str | None:
    current = os.path.abspath(directory)
    while True:
        candidate = os.path.join(current, filename)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _package_is_esm(pkg_path: str | None) -> bool:
    if not pkg_path:
        return False
    try:
        data = json.loads(Path(pkg_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("type") == "module"


def _tsconfig_forces_module(tsconfig_path: str | None) -> bool:
    if not tsconfig_path:
        return False
    from .workspace import _load_jsonc

    data = _load_jsonc(Path(tsconfig_path))
    if not isinstance(data, dict):
        return False
    opts = data.get("compilerOptions")
    return isinstance(opts, dict) and opts.get("moduleDetection") == "force"


def _is_import_meta(node, source: bytes) -> bool:
    return node.type == "meta_property" and node_text(source, node).replace(" ", "") == "import.meta"


def _is_require_call(node, source: bytes) -> bool:
    if node.type != "call_expression":
        return False
    callee = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if callee is None or args is None or callee.type != "identifier":
        return False
    if node_text(source, callee) != "require":
        return False
    return any(child.type != "comment" for child in args.named_children)


def _is_assignment_target(node) -> bool:
    parent = node.parent
    return (
        parent is not None
        and parent.type == "assignment_expression"
        and parent.child_by_field_name("left") == node
    )


def _is_commonjs_export_member(node, source: bytes) -> bool:
    if node.type != "member_expression":
        return False
    obj = node.child_by_field_name("object")
    prop = node.child_by_field_name("property")
    if obj is None or prop is None or obj.type != "identifier":
        return False
    obj_name = node_text(source, obj)
    if obj_name == "module":
        return node_text(source, prop) == "exports"
    return obj_name == "exports" and _is_assignment_target(node)


def _is_commonjs_or_import_meta(node, source: bytes) -> bool:
    return (
        _is_import_meta(node, source)
        or _is_require_call(node, source)
        or _is_commonjs_export_member(node, source)
    )


def _ast_has_module_syntax(root_node, source: bytes) -> bool:
    for child in root_node.named_children:
        if child.type in _TOP_LEVEL_MODULE_NODES:
            return True
    stack = list(root_node.named_children)
    while stack:
        curr = stack.pop()
        if _is_commonjs_or_import_meta(curr, source):
            return True
        if curr.named_children:
            stack.extend(curr.named_children)
    return False


def _parse_for_module_scope(file_path: str):
    path = Path(file_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, b""
        raw = path.read_bytes()
    except OSError:
        return None, b""
    from .core import (
        TS_LANG,
        TSX_LANG,
        _get_parser,
        ecmascript_parser_bytes,
        parse_typescript_source,
    )

    use_jsx = path.suffix.lower() in {".tsx", ".jsx"}
    lang = TSX_LANG if use_jsx and TSX_LANG is not None else TS_LANG
    if lang is None:
        return None, b""
    source = ecmascript_parser_bytes(raw)
    tree = parse_typescript_source(
        _get_parser(lang), source, file_path=file_path, jsx=use_jsx
    )
    return tree.root_node, source


def _classify_module_scope(real_path: str, pkg_path, tsconfig_path) -> bool:
    if _package_is_esm(pkg_path) or _tsconfig_forces_module(tsconfig_path):
        return True
    root_node, source = _parse_for_module_scope(real_path)
    return root_node is not None and _ast_has_module_syntax(root_node, source)


def _remember(cache_key: tuple, result: bool) -> bool:
    if len(_module_scope_cache) >= _CACHE_MAX_SIZE:
        _module_scope_cache.clear()
    _module_scope_cache[cache_key] = result
    return result


def is_ts_js_module_file(file_path: str | Path) -> bool:
    """Return True when ``file_path`` has module-local scope rather than script scope."""
    raw_path = str(file_path or "")
    suffix = Path(raw_path).suffix.lower()
    if suffix in _ALWAYS_MODULE_EXTS:
        return True
    file_stat = _stat_key(raw_path) if suffix in _SCRIPT_CAPABLE_EXTS else None
    if file_stat is None:
        return False
    parent_dir = os.path.dirname(file_stat[0])
    pkg_path = _nearest_file(parent_dir, "package.json")
    tsconfig_path = _nearest_file(parent_dir, "tsconfig.json")
    cache_key = (
        file_stat,
        _stat_key(pkg_path) if pkg_path else None,
        _stat_key(tsconfig_path) if tsconfig_path else None,
    )
    cached = _module_scope_cache.get(cache_key)
    if cached is not None:
        return cached
    return _remember(cache_key, _classify_module_scope(file_stat[0], pkg_path, tsconfig_path))
