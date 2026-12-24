"""Whether code can reach a module's functions by names the source never fixes.

A lookup with a fixed name says nothing about the rest of the module when the
module object also travels through a variable, a call or a namespace read. One
such use anywhere in the project leaves every module open.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from skylos.deadcode._reachability_graph import SourceIndex

_OPEN_NAMES = frozenset(
    {
        "CodeType",
        "Fire",
        "FunctionType",
        "SourceFileLoader",
        "__builtins__",
        "__dict__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__loader__",
        "_getframe",
        "attrgetter",
        "currentframe",
        "eval",
        "exec",
        "f_globals",
        "get_objects",
        "getmembers",
        "getmodule",
        "globals",
        "import_module",
        "load_source",
        "locals",
        "locate",
        "methodcaller",
        "reload",
        "resolve_name",
        "run_module",
        "run_path",
        "spec_from_file_location",
        "spec_from_loader",
        "vars",
    }
)
_OPEN_MODULES = frozenset(
    {
        "builtins",
        "cloudpickle",
        "code",
        "dill",
        "doctest",
        "gc",
        "imp",
        "pickle",
        "pkgutil",
        "pydoc",
        "runpy",
    }
)
_GETATTR = "getattr"
_PATH_CALLS = frozenset(
    {
        "Path",
        "PurePath",
        "abspath",
        "basename",
        "dirname",
        "expanduser",
        "join",
        "normpath",
        "realpath",
        "relpath",
    }
)


class RunTimeDoors:
    def __init__(self, index: SourceIndex) -> None:
        self.open = False
        self._index = index
        self._key_names_a_door = False
        self._computes_attribute_names = False
        self._aliases: dict[str, set[str]] = defaultdict(set)
        self._handed_out: set[str] = set()
        self._files_handed_out: set[Path] = set()
        for path, module in index.modules.items():
            pending: list[tuple[ast.AST, ast.AST | None]] = [(module.tree, None)]
            while pending:
                node, parent = pending.pop()
                self._read(node, parent, path)
                pending.extend((child, node) for child in ast.iter_child_nodes(node))
        if self._key_names_a_door and self._computes_attribute_names:
            self.open = True

    def closed(self, module_name: str) -> bool:
        """Only fixed names reach the functions of this module."""
        if self.open:
            return False
        names = set(module_name.split("."))
        for name in tuple(names):
            names |= self._aliases.get(name, set())
        return names.isdisjoint(self._handed_out)

    def closed_file(self, path: Path, module_names: set[str]) -> bool:
        return path not in self._files_handed_out and all(
            self.closed(name) for name in module_names
        )

    def fixed_lookups_only(self, path: Path, module_names: set[str]) -> bool:
        return not self._computes_attribute_names and self.closed_file(
            path, module_names
        )

    def _read(self, node: ast.AST, parent: ast.AST | None, path: Path) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self._read_import(node)
        elif isinstance(node, (ast.Name, ast.Attribute)):
            self._read_name(node, parent, path)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            self._read_text(node, parent)
        elif isinstance(node, ast.Call) and _callee(node) == _GETATTR:
            self._read_getattr(node)

    def _read_getattr(self, node: ast.Call) -> None:
        if any(isinstance(argument, ast.Starred) for argument in node.args):
            self.open = True
        elif (
            len(node.args) > 1
            and not isinstance(node.args[1], ast.Constant)
            and self._index.caller_names().passed_to(node, node.args[1]) is None
        ):
            self._computes_attribute_names = True

    def _read_import(self, node: ast.Import | ast.ImportFrom) -> None:
        source = node.module or "" if isinstance(node, ast.ImportFrom) else ""
        for alias in node.names:
            last = alias.name.rpartition(".")[2]
            if _imports_a_door(node, source, alias):
                self.open = True
            if last == "*":
                self._handed_out.update(source.split("."))
            elif alias.asname:
                self._aliases[last].add(alias.asname)

    def _read_name(
        self, node: ast.Name | ast.Attribute, parent: ast.AST | None, path: Path
    ) -> None:
        name = node.id if isinstance(node, ast.Name) else node.attr
        if name in _OPEN_NAMES or _is_module_table(node):
            self.open = True
        if not isinstance(node.ctx, ast.Load):
            return
        if name == _GETATTR:
            self.open = self.open or getattr(parent, "func", None) is not node
        elif name == "__file__":
            if _callee(parent) not in _PATH_CALLS:
                self._files_handed_out.add(path)
        elif not _stays_put(node, parent):
            self._handed_out.add(name)

    def _read_text(self, node: ast.Constant, parent: ast.AST | None) -> None:
        if node.value in _OPEN_NAMES:
            if _is_lookup_key(node, parent):
                self._key_names_a_door = True
            elif not _is_compile_mode(node, parent):
                self.open = True
        elif node.value == "__main__":
            if not _is_main_guard(parent):
                self.open = True
        elif _callee(parent) == _GETATTR:
            self._handed_out.add(node.value)


def _callee(node: ast.AST | None) -> str:
    function = node.func if isinstance(node, ast.Call) else None
    if isinstance(function, ast.Name):
        return function.id
    return function.attr if isinstance(function, ast.Attribute) else ""


def _imports_a_door(
    node: ast.Import | ast.ImportFrom, source: str, alias: ast.alias
) -> bool:
    if isinstance(node, ast.Import):
        root = alias.name.partition(".")[0]
        return root in _OPEN_MODULES or (root == "sys" and alias.asname is not None)
    return (
        source.partition(".")[0] in _OPEN_MODULES
        or alias.name in _OPEN_NAMES
        or (source, alias.name) == ("sys", "modules")
    )


def global_membership_key(node: ast.AST) -> str | None:
    """Only a single comparison consumes the dictionary without exposing it."""
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return None
    namespace = node.comparators[0]
    if (
        isinstance(node.ops[0], (ast.In, ast.NotIn))
        and isinstance(node.left, ast.Constant)
        and isinstance(node.left.value, str)
        and isinstance(namespace, ast.Call)
        and isinstance(namespace.func, ast.Name)
        and namespace.func.id == "globals"
        and not namespace.args
        and not namespace.keywords
    ):
        return node.left.value
    return None


def only_literal_global_checks(tree: ast.Module) -> bool:
    """A second use can shadow the builtin or hand the dictionary to a reader."""
    checks: set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and global_membership_key(node) is not None:
            checks.add(node.comparators[0].func)
        elif isinstance(node, ast.Name):
            if node.id == "globals" and node not in checks:
                return False
        elif isinstance(node, ast.alias):
            if node.name == "globals" or node.asname == "globals":
                return False
        elif (
            (isinstance(node, ast.Attribute) and node.attr == "globals")
            or (isinstance(node, ast.arg) and node.arg == "globals")
            or getattr(node, "name", None) == "globals"
        ):
            return False
    return True


def _is_main_guard(node: ast.AST | None) -> bool:
    sides = [node.left, *node.comparators] if isinstance(node, ast.Compare) else []
    return any(isinstance(side, ast.Name) and side.id == "__name__" for side in sides)


def _is_lookup_key(node: ast.Constant, parent: ast.AST | None) -> bool:
    """``data["name"]`` or ``data.get("name")``: a key, not an attribute."""
    if isinstance(parent, ast.Subscript):
        return parent.slice is node
    return (
        isinstance(parent, ast.Call)
        and isinstance(parent.func, ast.Attribute)
        and parent.func.attr == "get"
        and parent.args[:1] == [node]
    )


def _is_compile_mode(node: ast.Constant, parent: ast.AST | None) -> bool:
    """``compile(text, path, "exec")`` builds code and runs none of it."""
    return (
        isinstance(parent, ast.Call)
        and isinstance(parent.func, ast.Name)
        and parent.func.id == "compile"
        and parent.args[2:3] == [node]
    )


def _is_module_table(node: ast.Name | ast.Attribute) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "modules"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    )


def _stays_put(node: ast.AST, parent: ast.AST | None) -> bool:
    """The value is only read from or tested, never stored or passed on."""
    if isinstance(parent, ast.Call):
        return parent.func is node or (
            isinstance(parent.func, ast.Name)
            and parent.func.id in {_GETATTR, "hasattr"}
            and parent.args[0] is node
        )
    if isinstance(parent, (ast.If, ast.IfExp, ast.While)):
        return parent.test is node
    if isinstance(parent, ast.Compare):
        return all(isinstance(test, (ast.Is, ast.IsNot)) for test in parent.ops)
    return isinstance(parent, ast.Attribute) or (
        isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not)
    )
