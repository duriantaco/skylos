"""Whether a project file can replace a library function for the others.

``html.escape`` stays the library's own unless some file assigns it, hands its
module to other code, or puts another module in its place. Loading a plugin by
name or running ``eval`` does none of that, and neither does adding a folder to
``sys.path`` unless the project ships a module of that name.
"""

from __future__ import annotations

import ast
import re

from skylos.constants import is_test_path

from .import_proof import _effects, _provider_effects

_CODE_RUNNERS = frozenset({"exec", "eval", "compile"})
_MODULE_LOADERS = frozenset({"__import__", "import_module"})
_PATCHERS = frozenset({"patch", "setattr", "delattr"})
_PATH_ADDERS = frozenset({"append", "extend", "insert"})
_TABLE_WRITERS = frozenset({"__setitem__", "setdefault", "update"})
_OWN_MODULE_NAMES = frozenset({"__name__", "__package__"})


def project_leaves_provider_alone(context, names) -> bool:
    """No file that runs together with the scanned one replaces ``names``.
    Tests patch what they like without changing the program they test."""
    scanned_test = _is_test(context, context.source)
    trees = {
        path: tree
        for path, tree in context.trees.items()
        if scanned_test or not _is_test(context, path)
    }
    libraries = {name.partition(".")[0] for name in names} - set(context.modules)
    return not _finds_shipped_module(trees, libraries) and all(
        _leaves_provider_alone(tree, names, context.local_symbols(path, names))
        for path, tree in trees.items()
    )


def _finds_shipped_module(trees, libraries) -> bool:
    """``vendor/html.py`` stands in for ``html`` once ``vendor`` is on
    ``sys.path``. A module inside a package is ``app.html`` to everyone else,
    unless the file that changes ``sys.path`` names its folder."""
    open_folder, packages = False, set()
    for path in trees:
        module = path.parent if path.stem == "__init__" else path
        if module.name.partition(".")[0] not in libraries:
            continue
        if module.parent / "__init__.py" in trees:
            packages.add(module.parent.name)
        else:
            open_folder = True
    if not (open_folder or packages):
        return False
    return any(
        open_folder or packages & _path_parts(tree)
        for tree in trees.values()
        if any(map(_adds_import_folder, ast.walk(tree)))
    )


def _path_parts(tree) -> set[str]:
    return {part for text in _strings(tree) for part in re.split(r"[\\/]", text)}


def _adds_import_folder(node) -> bool:
    """``sys.path.insert(0, folder)``, ``sys.path += [folder]`` and the like."""
    if isinstance(node, ast.Call):
        called = _last_name(node.func)
        receiver = getattr(node.func, "value", None)
        return called == "addsitedir" or (
            called in _PATH_ADDERS and _is_sys(receiver, "path")
        )
    if not isinstance(getattr(node, "ctx", None), ast.Store):
        return False
    return _is_sys(node.value if isinstance(node, ast.Subscript) else node, "path")


def _is_test(context, path) -> bool:
    if path.name == "conftest.py" or path.name.startswith("test_"):
        return True
    try:
        return is_test_path(path.relative_to(context.root).as_posix())
    except ValueError:
        return False


def _leaves_provider_alone(tree, names, local_symbols) -> bool:
    if _NamedReplacement(tree, names).found():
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


class _NamedReplacement:
    """The module or function is replaced through its name in a string:
    ``sys.modules["html"] = fake``, ``patch("html.escape")``, code passed to
    ``exec``, or ``import_module(name).escape = fake``. A name held in a
    variable counts when the file spells it out somewhere."""

    def __init__(self, tree, names) -> None:
        self.nodes = list(ast.walk(tree))
        self.targets = {
            name.rsplit(".", index)[0]
            for name in names
            for index in range(name.count(".") + 1)
        }
        self.members = {part for name in names for part in name.split(".")[1:]}
        leaves = "|".join(re.escape(name.rsplit(".", 1)[-1]) for name in names)
        self.written = re.compile(rf"\b(?:{leaves})\b")
        self.tables = self._imported_tables() | self._assigned(
            lambda value: _is_sys(value, "modules")
        )
        self.loaded = self._assigned(self._loads_computed_module)

    def found(self) -> bool:
        checks = {
            ast.Subscript: self._subscript,
            ast.Attribute: self._attribute,
            ast.Call: self._call,
        }
        return any(
            checks[type(node)](node) for node in self.nodes if type(node) in checks
        )

    def _imported_tables(self) -> set[str]:
        return {
            alias.asname or alias.name
            for node in self.nodes
            if isinstance(node, ast.ImportFrom) and node.module == "sys"
            for alias in node.names
            if alias.name == "modules"
        }

    def _assigned(self, matches) -> set[str]:
        return {
            target.id
            for node in self.nodes
            if isinstance(node, ast.Assign) and matches(node.value)
            for target in node.targets
            if isinstance(target, ast.Name)
        }

    def _spells(self, words) -> bool:
        return any(
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in words
            for node in self.nodes
        )

    def _subscript(self, node) -> bool:
        if not self._is_module_table(node.value):
            return False
        if _strings(node.slice) & self.targets:
            return True
        stored = isinstance(node.ctx, ast.Store) and _is_computed(node.slice)
        return stored and self._spells(self.targets)

    def _attribute(self, node) -> bool:
        return (
            isinstance(node.ctx, ast.Store)
            and node.attr in self.members
            and self._is_loaded(node.value)
        )

    def _call(self, node) -> bool:
        called = _last_name(node.func)
        strings = _strings(node)
        if called in _CODE_RUNNERS and any(map(self.written.search, strings)):
            return True
        if called == "setattr" and self._sets_loaded_member(node):
            return True
        if self._is_module_table(getattr(node.func, "value", None)):
            return self._changes_module_table(node, called, strings)
        return bool(strings & self.targets) and (
            called in _PATCHERS | _MODULE_LOADERS
            or any(map(self._is_module_table, ast.walk(node)))
        )

    def _changes_module_table(self, node, called, strings) -> bool:
        keywords = {keyword.arg for keyword in node.keywords}
        if (strings | keywords) & self.targets:
            return True
        computed = any(map(_is_computed, _written_keys(node)))
        return called in _TABLE_WRITERS and computed and self._spells(self.targets)

    def _sets_loaded_member(self, node) -> bool:
        if len(node.args) != 3 or not self._is_loaded(node.args[0]):
            return False
        member = node.args[1]
        if isinstance(member, ast.Constant):
            return member.value in self.members
        return self._spells(self.targets) and self._spells(self.members)

    def _is_loaded(self, node) -> bool:
        return getattr(node, "id", None) in self.loaded or (
            self._loads_computed_module(node)
        )

    def _loads_computed_module(self, node) -> bool:
        if isinstance(node, ast.Subscript):
            return self._is_module_table(node.value) and _is_computed(node.slice)
        return (
            isinstance(node, ast.Call)
            and _last_name(node.func) in _MODULE_LOADERS
            and bool(node.args)
            and _is_computed(node.args[0])
        )

    def _is_module_table(self, node) -> bool:
        return _is_sys(node, "modules") or getattr(node, "id", None) in self.tables


def _written_keys(call) -> list:
    if _last_name(call.func) != "update" or not call.args:
        return call.args[:1]
    given = call.args[0]
    return given.keys if isinstance(given, ast.Dict) else [given]


def _is_computed(key) -> bool:
    """A name held in a variable. One put together from parts, as in
    ``f"{package}.html"``, is that of a submodule."""
    if isinstance(key, ast.Name):
        return key.id not in _OWN_MODULE_NAMES
    return isinstance(key, (ast.Attribute, ast.Call, ast.Subscript))


def _is_sys(node, member) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == member
        and _last_name(node.value).strip("_") == "sys"
    )


def _last_name(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _strings(node) -> set[str]:
    return {
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    }
