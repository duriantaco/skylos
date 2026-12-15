"""Module-level lookup tables that hold only text written in the file.

``COMMANDS[name]`` of such a table is one of its texts, whatever ``name`` is:
the table works as an allowlist. A table counts only while the file does
nothing but read it."""

from __future__ import annotations

import ast
from collections import Counter

from skylos.rules.danger.danger_fs.prefix_separator import scope_bindings

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, ast.Lambda)
_READ_METHODS = frozenset({"get", "keys", "values", "items"})
_READING_BUILTINS = frozenset(
    {"dict", "enumerate", "len", "list", "max", "min", "set", "sorted", "tuple"}
)
_MAX_DEPTH = 12


class FixedTables:
    """``reassigned`` are module names that other code can set."""

    def __init__(self, tree: ast.Module, reassigned=frozenset()):
        self.tree = tree
        self.tables = _read_only_tables(tree, reassigned)
        self._rebound = {
            name
            for node in ast.walk(tree)
            if isinstance(node, (ast.Global, ast.Nonlocal))
            for name in node.names
        } | set(reassigned)

    def chooses_text(self, expression, function, depth: int = 0) -> bool:
        """``expression``, read in ``function`` (or the module for ``None``),
        is put together from literals and entries of fixed tables only."""
        if depth > _MAX_DEPTH:
            return False
        if isinstance(expression, ast.Constant):
            return isinstance(expression.value, (str, int))
        if isinstance(expression, ast.JoinedStr):
            return all(self.chooses_text(part, function, depth + 1) for part in expression.values)
        if isinstance(expression, ast.FormattedValue):
            return expression.format_spec is None and self.chooses_text(
                expression.value, function, depth + 1
            )
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
            return self.chooses_text(
                expression.left, function, depth + 1
            ) and self.chooses_text(expression.right, function, depth + 1)
        if isinstance(expression, ast.Name):
            return self._name_holds_text(expression.id, function, depth)
        return self._is_text_entry(expression, function, depth)

    def _is_text_entry(self, expression, function, depth: int) -> bool:
        """``TABLE[key]``, ``TABLE.get(key, "text")`` or ``TABLE[key][0]``."""
        table = self._looked_up(expression)
        if table is not None:
            return all(map(_is_text, table.values))
        if not isinstance(expression, ast.Subscript):
            return False
        position = expression.slice
        if not isinstance(position, ast.Constant) or type(position.value) is not int:
            return False
        table = self._row_table(expression.value, function, depth)
        return table is not None and _has_text_column(table, position.value)

    def _looked_up(self, expression):
        """The table that a lookup reads its whole result from."""
        if isinstance(expression, ast.Subscript):
            owner = expression.value
        elif _is_get_call(expression):
            owner = expression.func.value
        else:
            return None
        return self.tables.get(owner.id) if isinstance(owner, ast.Name) else None

    def _row_table(self, expression, function, depth: int):
        if isinstance(expression, ast.Name) and depth <= _MAX_DEPTH:
            found = self._only_value(expression.id, function)
            if found is None or found[0] is None:
                return None
            return self._row_table(*found, depth + 1)
        return self._looked_up(expression)

    def _only_value(self, name: str, function):
        """``(value, scope)`` of a name bound once; value None when it is not
        bound by a plain assignment."""
        if name in self._rebound:
            return None
        for scope in (function, None) if function is not None else (None,):
            values = scope_bindings(scope or self.tree).get(name)
            if values:
                return (values[0], scope) if len(values) == 1 else None
            if not isinstance(scope, (*_FUNCTIONS, type(None))):
                return None
        return None

    def _name_holds_text(self, name: str, function, depth: int) -> bool:
        found = self._only_value(name, function)
        if found is None:
            return False
        value, scope = found
        if value is not None:
            return self.chooses_text(value, scope, depth + 1)
        return any(
            self._unpacks_text(node, name, scope, depth)
            for node in _own_nodes(scope or self.tree)
            if isinstance(node, ast.Assign)
        )

    def _unpacks_text(self, assignment, name: str, scope, depth: int) -> bool:
        """``name, _ = TABLE[key]``"""
        targets = getattr(assignment.targets[0], "elts", ())
        names = [getattr(target, "id", None) for target in targets]
        if len(assignment.targets) != 1 or name not in names or None in names:
            return False
        table = self._row_table(assignment.value, scope, depth)
        return (
            table is not None
            and _has_text_column(table, names.index(name))
            and all(len(row.elts) == len(names) for row in table.values)
        )


def _is_text(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_row(node) -> bool:
    return isinstance(node, ast.Tuple) and all(
        isinstance(item, ast.Constant) for item in node.elts
    )


def _has_text_column(table: ast.Dict, position: int) -> bool:
    return position >= 0 and all(
        _is_row(row) and position < len(row.elts) and _is_text(row.elts[position])
        for row in table.values
    )


def _is_get_call(node) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and not node.keywords
        and 1 <= len(node.args) <= 2
        and not isinstance(node.args[0], ast.Starred)
        and all(map(_is_text, node.args[1:]))
    )


def _own_nodes(scope):
    """The nodes of one function or module without nested definitions."""
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _SCOPES):
            pending.extend(ast.iter_child_nodes(node))


def _read_only_tables(tree: ast.Module, reassigned) -> dict[str, ast.Dict]:
    nodes = list(ast.walk(tree))
    parents = {
        id(child): parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    names = [node for node in nodes if isinstance(node, ast.Name)]
    written = Counter(name.id for name in names if not isinstance(name.ctx, ast.Load))
    otherwise = {name for node in nodes for name in _bound_without_a_name_node(node)}
    own = written.keys() | otherwise
    changed = {
        name.id
        for name in names
        if isinstance(name.ctx, ast.Load) and not _only_reads(name, parents, own)
    }
    return {
        name: table
        for name, table in filter(None, map(_declared_table, tree.body))
        if written[name] == 1 and name not in changed | otherwise | set(reassigned)
    }


def _bound_without_a_name_node(node) -> list[str]:
    if isinstance(node, ast.arg):
        return [node.arg]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [alias.asname or alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return node.names
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    if isinstance(
        node, (*_FUNCTIONS, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)
    ):
        return [node.name] if node.name else []
    return []


def _only_reads(name: ast.Name, parents: dict, own) -> bool:
    """This use of a table cannot change it. ``own`` are the names the file
    binds itself."""
    parent = parents[id(name)]
    if isinstance(parent, ast.Subscript):
        return parent.value is name and isinstance(parent.ctx, ast.Load)
    if isinstance(parent, ast.Compare):
        return name in parent.comparators and all(
            isinstance(operator, (ast.In, ast.NotIn)) for operator in parent.ops
        )
    if isinstance(parent, ast.Attribute):
        return parent.attr in _READ_METHODS
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return parent.iter is name
    if isinstance(parent, ast.keyword):
        return _is_argparse_choices(parent, parents[id(parent)], own)
    return (
        isinstance(parent, ast.Call)
        and isinstance(parent.func, ast.Name)
        and parent.func.id in _READING_BUILTINS - own
    )


def _is_argparse_choices(keyword: ast.keyword, call, own) -> bool:
    return (
        keyword.arg == "choices"
        and isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "add_argument"
        and not own.isdisjoint({"argparse", "ArgumentParser"})
    )


def _declared_table(statement):
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
        target = statement.targets[0]
    else:
        target = getattr(statement, "target", None)
    table = getattr(statement, "value", None)
    if (
        not isinstance(statement, (ast.Assign, ast.AnnAssign))
        or not isinstance(target, ast.Name)
        or not isinstance(table, ast.Dict)
        or not table.values
        or None in table.keys
    ):
        return None
    fixed = all(_is_text(value) or _is_row(value) for value in table.values)
    return (target.id, table) if fixed else None
