"""Names that running code can look up without spelling them as code.

``eval("load(1)")``, ``mock.patch("app.load")`` and a pickle all name a function
inside a string, and a settings file can hold the same text. ``vars(module)``
and ``importlib.import_module(name)`` reach a whole module at once. An import
that such code may reach has readers that no reference records.
"""

from __future__ import annotations

import ast
import os
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from skylos.analysis.ast_cache import load_python_module
from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.deadcode._reachability_bindings import _LEAF_AST_TYPES, _push_non_leaf_children
from skylos.deadcode._registration_common import _iter_all_statements
from skylos.deadcode._reachability_doors import (
    _is_main_guard,
    _is_module_table,
    _stays_put,
    global_membership_key,
    only_literal_global_checks,
)

_WORD = re.compile(r"[^\W\d]\w*")
# Constants can carry runtime names, including doctest calls and "__main__".
_IGNORED_LEAVES = tuple(kind for kind in _LEAF_AST_TYPES if kind is not ast.Constant)
_PYTHON_SUFFIXES = (".py", ".pyw", ".pyi")
_SETTINGS_SUFFIXES = frozenset(
    {
        ".bash",
        ".cfg",
        ".conf",
        ".ini",
        ".ipynb",
        ".json",
        ".md",
        ".mk",
        ".rst",
        ".txt",
        ".service",
        ".sh",
        ".toml",
        ".xml",
        ".yaml",
        ".yml",
    }
)
_SETTINGS_FILES = frozenset({"Dockerfile", "Jenkinsfile", "Makefile", "Procfile"})
_MAX_SETTINGS_BYTES = 2_000_000
_MAX_SETTINGS_FILES = 5_000
_OWN_NAMESPACE_CALLS = frozenset({"eval", "exec", "globals"})
_OWN_NAMESPACE_WITHOUT_ARGUMENTS = frozenset({"locals", "vars"})
_NAMESPACE_ATTRIBUTES = frozenset({"__globals__", "f_globals", "f_locals"})
_MODULE_LOADERS = frozenset(
    {
        "__import__",
        "exec_module",
        "import_module",
        "load_module",
        "run_module",
        "locate",
        "resolve_name",
        "run_path",
    }
)
_BUILTIN_MODULES = frozenset({"builtins", "__builtins__"})


class RunTimeNames:
    def __init__(self, files: Iterable[Any], root: Path) -> None:
        self._collected_classes: set[str] = set()
        self._lists_subclasses = False
        self._busy_files: set[Path] = set()
        self._importers: dict[str, set[Path]] = defaultdict(set)
        self._eager_reads: dict[Path, set[str]] = defaultdict(set)
        self._said: set[str] = set()
        self._mentions: set[str] = set()
        self._plain_functions: set[tuple[Path, int]] = set()
        self._modules_passed_on: set[str] = set()
        self._open_files: set[Path] = set()
        self._any_module = False
        for file in files:
            path = Path(file)
            if path.suffix in _PYTHON_SUFFIXES:
                self._read_file(path)
        if not self._any_module:
            self._read_settings(root)
        self._propagate_import_effects()

    def _propagate_import_effects(self) -> None:
        """An imported project module can register handlers indirectly."""
        pending = list(self._busy_files)
        while pending:
            path = pending.pop()
            name = path.parent.name if path.stem == "__init__" else path.stem
            for importer in self._importers.pop(name, ()):
                if importer not in self._busy_files:
                    self._busy_files.add(importer)
                    pending.append(importer)

    def may_reach(self, path: Path, names: set[str]) -> bool:
        """Whether a name of the module at ``path`` can be read unseen."""
        module = path.parent.name if path.stem == "__init__" else path.stem
        return (
            self._any_module
            or path in self._open_files
            or not self._eager_reads[path].isdisjoint(names)
            or module in self._modules_passed_on
            or not self._said.isdisjoint(names)
        )

    def isolated_function(self, path: Path, line: int, name: str) -> bool:
        """No registration, dynamic lookup, call, import or other use is visible."""
        return (
            (path, line) in self._plain_functions
            and name not in self._mentions
            and not self.may_reach(path, {name})
        )

    def may_collect(self, class_names: list[str]) -> bool:
        """Whether a class, given with its ancestors, is found without its name."""
        return (self._lists_subclasses and len(class_names) > 1) or (
            not self._collected_classes.isdisjoint(class_names)
        )

    def works_on_import(self, path: Path) -> bool:
        """Importing the file registers or calls something."""
        return path in self._busy_files or any(
            folder / "__init__.py" in self._busy_files for folder in path.parents
        )

    def _read_settings(self, root: Path) -> None:
        try:
            self._read_settings_files(root)
        except (OSError, UnicodeError):
            self._any_module = True

    def _read_settings_files(self, root: Path) -> None:
        for count, path in enumerate(_settings_files(root)):
            if (
                count == _MAX_SETTINGS_FILES
                or path.stat().st_size > _MAX_SETTINGS_BYTES
            ):
                self._any_module = True
                return
            self._said.update(_WORD.findall(path.read_text(encoding="utf-8")))

    def _read_file(self, path: Path) -> None:
        source, tree = load_python_module(path, "ignore")
        if source is None or tree is None:
            self._any_module = True
            return
        self._plain_functions.update(
            (path, node.lineno)
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and not node.decorator_list
        )
        self._read_eager_nodes(path, tree)
        imported = _imported_modules(tree)
        literal_globals = None
        pending: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
        while pending:
            node, parent = pending.pop()
            if (
                isinstance(node, ast.Compare)
                and global_membership_key(node) is not None
            ):
                if literal_globals is None:
                    literal_globals = only_literal_global_checks(tree)
                if literal_globals:
                    self._read_constant(node.left, node)
                    continue
            self._read(node, parent, path, imported)
            _push_parented_children(node, pending)
        if path in self._open_files:
            self._modules_passed_on.update(*imported.values())

    def _read_eager_nodes(self, path: Path, tree: ast.Module) -> None:
        for node in _import_time_nodes(tree):
            if isinstance(node, (ast.ImportFrom, ast.Import)):
                for alias in node.names:
                    for name in alias.name.split("."):
                        self._importers[name].add(path)
                if isinstance(node, ast.ImportFrom) and node.module:
                    for name in node.module.split("."):
                        self._importers[name].add(path)
            if _works_on_import(node):
                self._busy_files.add(path)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self._eager_reads[path].add(node.id)

    def _read(
        self,
        node: ast.AST,
        parent: ast.AST | None,
        path: Path,
        imported: dict[str, set[str]],
    ) -> None:
        if _opens_own_namespace(node, parent):
            self._open_files.add(path)
        if isinstance(node, ast.Constant):
            self._read_constant(node, parent)
        elif isinstance(node, (ast.Name, ast.Attribute)):
            self._read_module_use(node, parent, imported)
        elif isinstance(node, ast.alias):
            if node.asname and node.name in _MODULE_LOADERS:
                self._any_module = True
            if node.name in _OWN_NAMESPACE_CALLS | _OWN_NAMESPACE_WITHOUT_ARGUMENTS:
                self._open_files.add(path)
        elif isinstance(node, ast.ClassDef) and (node.decorator_list or node.keywords):
            self._collected_classes.add(node.name)

    def _read_constant(self, node: ast.Constant, parent: ast.AST | None) -> None:
        if self._any_module:
            return
        text = node.value
        if isinstance(text, bytes):
            text = text.decode("latin-1")
        if not isinstance(text, str):
            return
        target = (
            self._mentions
            if isinstance(parent, ast.Expr) and ">>>" not in text
            else self._said
        )
        if text.isascii() and text.isidentifier():
            target.add(text)
            return
        target.update(_WORD.findall(text))

    def _read_module_use(
        self,
        node: ast.Name | ast.Attribute,
        parent: ast.AST | None,
        imported: dict[str, set[str]],
    ) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        self._read_special_name(node, parent, imported)
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            self._pass_on(node.value, imported)
        elif not _stays_put(node, parent):
            self._pass_on(node, imported)

    def _read_special_name(
        self,
        node: ast.Name | ast.Attribute,
        parent: ast.AST | None,
        imported: dict[str, set[str]],
    ) -> None:
        name = _last_name(node)
        if name in _MODULE_LOADERS or (name == "exec" and isinstance(node, ast.Name)):
            self._read_module_loader(parent)
        elif _is_module_table(node) or imported.get(name) == {"modules"}:
            self._read_module_table(parent)
        elif name in _NAMESPACE_ATTRIBUTES:
            self._any_module = True
        elif name == "__subclasses__":
            self._lists_subclasses = True

    def _pass_on(self, node: ast.AST, imported: dict[str, set[str]]) -> None:
        """The value of ``node`` leaves this place; note it when it is a module."""
        if isinstance(node, ast.Name):
            self._modules_passed_on |= imported.get(node.id, set())
        elif isinstance(node, ast.Attribute) and _root_name(node) in imported:
            self._modules_passed_on.add(node.attr)

    def _read_module_table(self, lookup: ast.AST | None) -> None:
        """``sys.modules[__name__]`` is the module itself, other keys are not."""
        key = lookup.slice if isinstance(lookup, ast.Subscript) else None
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            self._modules_passed_on.add(key.value.rpartition(".")[2])
        elif not (isinstance(key, ast.Name) and key.id == "__name__"):
            self._any_module = True

    def _read_module_loader(self, call: ast.AST | None) -> None:
        name = call.args[0] if isinstance(call, ast.Call) and call.args else None
        if isinstance(name, ast.Constant) and isinstance(name.value, str):
            self._modules_passed_on.add(name.value.rpartition(".")[2])
        else:
            self._any_module = True


def _settings_files(root: Path) -> Iterable[Path]:
    def unreadable(error: OSError) -> None:
        raise error

    for folder, folders, names in os.walk(root, onerror=unreadable):
        folders[:] = [name for name in folders if name not in DEFAULT_EXCLUDE_FOLDERS]
        yield from filter(_is_settings_file, (Path(folder, name) for name in names))


def _is_settings_file(path: Path) -> bool:
    named = path.name in _SETTINGS_FILES or path.suffix in _SETTINGS_SUFFIXES
    if named and (path.is_symlink() or not path.is_file()):
        raise OSError("Cannot check settings outside the scanned files")
    return named


def _push_parented_children(
    node: ast.AST, pending: list[tuple[ast.AST, ast.AST | None]]
) -> None:
    if isinstance(node, (ast.Name, ast.Constant)):
        return
    for field_name in node._fields:
        value = getattr(node, field_name, None)
        if isinstance(value, list):
            pending.extend(
                (item, node)
                for item in value
                if isinstance(item, ast.AST) and not isinstance(item, _IGNORED_LEAVES)
            )
            continue
        if isinstance(value, ast.AST) and not isinstance(value, _IGNORED_LEAVES):
            pending.append((value, node))


def _import_time_nodes(tree: ast.Module) -> Iterable[ast.AST]:
    """Class bodies, decorators and defaults run before a function is called."""
    pending: list[ast.AST] = list(tree.body)
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.append(node.args)
            if not isinstance(node, ast.Lambda):
                pending.extend(node.decorator_list)
                pending.extend(getattr(node, "type_params", ()))
                if node.returns is not None:
                    pending.append(node.returns)
        else:
            _push_non_leaf_children(node, pending)


def _works_on_import(node: ast.AST) -> bool:
    """Only follow declarations whose evaluation is known to be passive."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return bool(node.decorator_list)
    if isinstance(node, ast.ClassDef):
        return bool(node.decorator_list or node.bases or node.keywords)
    if isinstance(node, ast.Assign):
        return any(not isinstance(target, ast.Name) for target in node.targets)
    if isinstance(node, ast.AnnAssign):
        return not isinstance(node.target, ast.Name)
    if isinstance(node, ast.stmt):
        return not isinstance(node, (ast.Expr, ast.Pass, ast.Import, ast.ImportFrom))
    if isinstance(node, ast.expr):
        return not isinstance(node, (ast.Name, ast.Constant, ast.List, ast.Tuple))
    return False


def _imported_modules(tree: ast.Module) -> dict[str, set[str]]:
    imported: dict[str, set[str]] = defaultdict(set)
    for node in _iter_all_statements(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.partition(".")[0]
                last = alias.name if alias.asname else bound
                imported[bound].add(last.rpartition(".")[2])
    return imported


def _root_name(node: ast.AST) -> str:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _opens_own_namespace(node: ast.AST, parent: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return node.value == "__main__" and not _is_main_guard(parent)
    if isinstance(node, ast.Name):
        if node.id in _OWN_NAMESPACE_WITHOUT_ARGUMENTS:
            return not (isinstance(parent, ast.Call) and parent.args)
        return node.id in _OWN_NAMESPACE_CALLS
    if isinstance(node, ast.Attribute):
        return _is_module_table(node) or _root_name(node) in _BUILTIN_MODULES
    return False


def _last_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""
