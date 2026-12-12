"""Whether a project file can replace a library function for the others.

``html.escape`` stays the library's own unless some file assigns it, hands its
module to other code, or puts another module in its place. Adding a folder to
``sys.path``, loading a plugin by name or running ``eval`` does none of that:
the caller has already checked that the project ships no module of that name.
"""

from __future__ import annotations

import ast
import re

from skylos.constants import is_test_path

from .import_proof import _effects, _provider_effects

_CODE_RUNNERS = frozenset({"exec", "eval", "compile"})
_MODULE_LOADERS = frozenset({"__import__", "import_module"})
_PATCHERS = frozenset({"patch", "setattr", "delattr"})


def project_leaves_provider_alone(context, names) -> bool:
    """No file that runs together with the scanned one replaces ``names``.
    Tests patch what they like without changing the program they test."""
    scanned_test = _is_test(context, context.source)
    return all(
        _leaves_provider_alone(tree, names, context.local_symbols(path, names))
        for path, tree in context.trees.items()
        if scanned_test or not _is_test(context, path)
    )


def _is_test(context, path) -> bool:
    if path.name == "conftest.py" or path.name.startswith("test_"):
        return True
    try:
        return is_test_path(path.relative_to(context.root).as_posix())
    except ValueError:
        return False


def _leaves_provider_alone(tree, names, local_symbols) -> bool:
    if _replaces_by_name(tree, names):
        return False
    effects = _effects(tree)
    if effects is None or not effects.complete:
        return not _mentions(tree, names)
    return _provider_effects(
        names, tree, local_symbols, opaque_ok=True, check_import_state=False
    )


def _mentions(tree, names) -> bool:
    """For a file too large to follow: it names the module or the function."""
    words = {part for name in names for part in name.split(".")}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in words:
            return True
        if isinstance(node, ast.Attribute) and node.attr in words:
            return True
        if isinstance(node, ast.alias) and words & set(node.name.split(".")):
            return True
        if isinstance(node, ast.Constant) and node.value in words:
            return True
    return False


def _replaces_by_name(tree, names) -> bool:
    """The module or function is reached through its name in a string:
    ``sys.modules["html"]``, ``import_module("html")``, ``patch("html.escape")``
    or code passed to ``exec``."""
    targets = {
        name.rsplit(".", index)[0]
        for name in names
        for index in range(name.count(".") + 1)
    }
    leaves = "|".join(re.escape(name.rsplit(".", 1)[-1]) for name in names)
    written = re.compile(rf"\b(?:{leaves})\b")
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and _is_module_table(node.value):
            if _strings(node.slice) & targets:
                return True
        elif isinstance(node, ast.Call):
            called = _last_name(node.func)
            strings = _strings(node)
            if called in _CODE_RUNNERS and any(map(written.search, strings)):
                return True
            if called in _PATCHERS | _MODULE_LOADERS and strings & targets:
                return True
            if strings & targets and any(map(_is_module_table, ast.walk(node))):
                return True
    return False


def _is_module_table(node) -> bool:
    return isinstance(node, (ast.Attribute, ast.Name)) and _last_name(node) == "modules"


def _last_name(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _strings(node) -> set[str]:
    return {
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    }
