"""Functions that run because a command names them.

``handlers = {"import_asset": self.import_asset}; handlers[cmd](**params)``:
the arguments come from whoever sends the command (an MCP client, an RPC or
socket peer), so they are untrusted like route parameters. A table that only
hands on the arguments of the program's own command line is the exception: the
person who runs the program chose those."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.rules.danger.danger_fs.prefix_separator import scope_bindings
from skylos.rules.danger.project_source import project_source_snapshot
from skylos.rules.quality._test_code import is_python_test_file

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMMAND_LINE = "CLI arguments `"
_MAX_FORWARDS = 4


def dispatched_functions(checker) -> set[str]:
    """Names of the functions in a command table of the checked file, and of
    those they forward their own parameters to."""
    if checker.tree is None:
        return set()
    functions = {}
    for node in ast.walk(checker.tree):
        if isinstance(node, _FUNCTIONS):
            functions.setdefault(node.name, node)
    calls = _TableCalls(checker)
    dispatched = set()
    for node in ast.walk(checker.tree):
        names = _command_table(node, functions) if isinstance(node, ast.Dict) else []
        if names and not calls.only_pass_the_command_line(node):
            dispatched.update(names)
    for _ in range(_MAX_FORWARDS):
        added = {
            target
            for name in dispatched
            for target in _forwards_to(functions[name])
            if target in functions
        } - dispatched
        if not added:
            break
        dispatched |= added
    return dispatched


def _command_table(node: ast.Dict, functions: dict) -> list[str]:
    if len(node.keys) < 2 or not all(
        isinstance(key, ast.Constant) and isinstance(key.value, str) for key in node.keys
    ):
        return []
    names = [_function_ref_name(value) for value in node.values]
    return names if all(name in functions for name in names) else []


def _function_ref_name(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in {"self", "cls"}
    ):
        return node.attr
    return None


def _forwards_to(function) -> set[str | None]:
    """What ``function`` calls with one of its own parameters."""
    arguments = function.args
    parameters = [*arguments.args, *arguments.kwonlyargs, arguments.vararg, arguments.kwarg]
    names = {parameter.arg for parameter in parameters if parameter} - {"self", "cls"}
    return {
        _function_ref_name(call.func)
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and any(
            isinstance(part, ast.Name) and part.id in names
            for value in (*call.args, *(keyword.value for keyword in call.keywords))
            for part in ast.walk(value)
        )
    }


def other_program_files(file_path, project_root) -> list[ast.AST] | None:
    """The project's other Python files without its tests; None when the
    project could not be read completely."""
    files, complete = project_source_snapshot(project_root)
    own = Path(str(file_path)).resolve()
    if not complete or own not in files:
        return None
    return [
        tree
        for path, tree in files.items()
        if path != own and not is_python_test_file(path, project_root)
    ]


class _TableCalls:
    def __init__(self, checker):
        self.tree = checker.tree
        self.parents = checker.parents
        self.sources = checker.untrusted_sources
        self.file_path = checker.file_path
        self.project_root = getattr(checker, "project_root", None)

    def only_pass_the_command_line(self, table: ast.Dict) -> bool:
        """Every call of a function from ``table`` is in view, and gets
        nothing but the parsed command line."""
        calls = self._calls_of_entries(table)
        return bool(calls) and all(
            not call.keywords
            and all(self._is_command_line(argument, call) for argument in call.args)
            for call in calls
        )

    def _calls_of_entries(self, table: ast.Dict) -> list[ast.Call] | None:
        """None when the table or one of its functions has any other use."""
        calls = []
        for use in self._uses(table) or [None]:
            if self._is_test(use):
                continue
            entry = self._entry(use)
            for function in self._uses(entry) or [None]:
                call = self.parents.get(id(function))
                if self._is_test(function):
                    continue
                if not isinstance(call, ast.Call) or call.func is not function:
                    return None
                calls.append(call)
        return calls

    def _uses(self, value: ast.AST | None) -> list[ast.AST]:
        """Where a value is read: in place, or through the one name it is
        assigned to. Empty when that is not sure."""
        parent = self.parents.get(id(value))
        if not isinstance(parent, ast.Assign):
            return [value]
        scope = self._scope(parent)
        name = getattr(parent.targets[0], "id", None)
        if len(parent.targets) != 1 or not self._is_bound_once(name, scope):
            return []
        if scope is self.tree and self._is_named_elsewhere(name):
            return []
        return [
            node
            for node in ast.walk(scope)
            if isinstance(node, ast.Name)
            and node.id == name
            and isinstance(node.ctx, ast.Load)
        ]

    def _is_test(self, value: ast.AST | None) -> bool:
        """``name in handlers`` and ``if handler is None`` call nothing."""
        parent = self.parents.get(id(value))
        return isinstance(parent, (ast.Compare, ast.UnaryOp)) or (
            isinstance(parent, ast.If) and parent.test is value
        )

    def _entry(self, table: ast.AST | None) -> ast.AST | None:
        """``table[key]`` or ``table.get(key)``"""
        parent = self.parents.get(id(table))
        if isinstance(parent, ast.Subscript) and parent.value is table:
            return parent if isinstance(parent.ctx, ast.Load) else None
        if isinstance(parent, ast.Attribute) and parent.attr == "get":
            call = self.parents.get(id(parent))
            return call if isinstance(call, ast.Call) and call.func is parent else None
        return None

    def _is_named_elsewhere(self, name: str) -> bool:
        """Another file of the project may call the functions too."""
        trees = other_program_files(self.file_path, self.project_root)
        return trees is None or any(
            name in {getattr(node, field, None) for field in ("id", "attr", "name")}
            for tree in trees
            for node in ast.walk(tree)
        )

    def _is_command_line(self, argument: ast.AST, call: ast.Call) -> bool:
        if isinstance(argument, ast.Constant):
            return True
        while isinstance(argument, ast.Attribute):
            argument = argument.value
        if not isinstance(argument, ast.Name):
            return False
        scope = self._scope(call)
        if not self._is_bound_once(argument.id, scope) or self._is_changed(argument.id, scope):
            return False
        function = scope if isinstance(scope, _FUNCTIONS) else None
        found = self.sources.for_function(function).sources_in(argument)
        return bool(found) and all(label.startswith(_COMMAND_LINE) for label in found)

    def _is_bound_once(self, name: str | None, scope) -> bool:
        """By a plain assignment, and no nested function rebinds it."""
        values = scope_bindings(scope).get(name, [])
        return len(values) == 1 and values[0] is not None and not any(
            isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names
            for node in ast.walk(self.tree)
        )

    def _is_changed(self, name: str, scope) -> bool:
        """``args.url = text`` or ``setattr(args, key, text)``."""
        for node in ast.walk(scope):
            if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
                changed = [node.value]
            elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in {"setattr", "vars"}:
                changed = node.args[:1]
            else:
                continue
            if any(isinstance(item, ast.Name) and item.id == name for item in changed):
                return True
        return False

    def _scope(self, node: ast.AST) -> ast.AST:
        while node is not self.tree and not isinstance(node, _FUNCTIONS):
            node = self.parents[id(node)]
        return node
