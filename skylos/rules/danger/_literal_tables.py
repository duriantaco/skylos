"""Flow and ownership checks for finite local lookup tables."""

from __future__ import annotations

import ast
from functools import cached_property

from skylos.rules.danger.danger_fs.prefix_separator import scope_bindings

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_DYNAMIC_NAMESPACE = {"eval", "exec", "locals", "globals", "vars"}


def _direct_assignment(stmt):
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        return stmt.targets[0], stmt.value
    if isinstance(stmt, ast.AnnAssign):
        return stmt.target, stmt.value
    return None, None


def _literal_strings(items):
    return all(
        isinstance(item, ast.Constant) and isinstance(item.value, str) for item in items
    )


def _context_receiver(context, name):
    for item in context.items:
        target = item.optional_vars
        if isinstance(target, ast.Name) and target.id == name:
            return item.context_expr
    return None


def _can_access_dynamic_namespace(node):
    if isinstance(node, ast.Call):
        return isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC_NAMESPACE
    if isinstance(node, ast.ImportFrom):
        return any(alias.name == "*" for alias in node.names)
    return False


def _get_lookup_receiver(expr):
    if not isinstance(expr.func, ast.Attribute) or expr.func.attr != "get":
        return None
    if expr.keywords or not 1 <= len(expr.args) <= 2:
        return None
    selector, *default = expr.args
    if isinstance(selector, ast.Starred) or not _literal_strings(default):
        return None
    return expr.func.value


class LiteralTables:
    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.bindings = {}
        self.direct_assignments = {}
        self.mutable_references = {}

    @cached_property
    def parents(self):
        return {
            child: parent
            for parent in ast.walk(self.tree)
            for child in ast.iter_child_nodes(parent)
        }

    def _index_scope(self, scope):
        binding_map = scope_bindings(scope)
        self.bindings[scope] = binding_map
        assignments = {}
        for stmt in scope.body:
            target, value = _direct_assignment(stmt)
            if (
                isinstance(target, ast.Name)
                and value is not None
                and binding_map.get(target.id) == [value]
            ):
                assignments[target.id] = (stmt, value)
        self.direct_assignments[scope] = assignments

    def bound_value(self, name: ast.Name, scope: ast.AST, *, module=True):
        """Resolve a singly bound RHS evaluated before the given local read."""
        current = scope
        while current is not None:
            if current not in self.bindings:
                self._index_scope(current)
            if name.id in self.bindings[current]:
                return self._value_before_read(name, current, scope)
            if not module:
                return None
            current = self._enclosing_function(current)
        return None

    def context_value(self, name, use, scope):
        """Resolve a context receiver while its own context is active."""
        if scope not in self.bindings:
            self._index_scope(scope)
        if self.bindings[scope].get(name) != [None]:
            return None
        child = use
        while (parent := self.parents.get(child)) is not None and parent is not scope:
            if isinstance(parent, (ast.With, ast.AsyncWith)) and child in parent.body:
                receiver = _context_receiver(parent, name)
                if receiver is not None:
                    return receiver
            child = parent
        return None

    def _enclosing_function(self, scope):
        current = self.parents.get(scope)
        while current is not None:
            if current is self.tree or isinstance(current, _FUNCTIONS):
                return current
            current = self.parents.get(current)
        return None

    def _value_before_read(self, name, owner, scope):
        assigned = self.direct_assignments[owner].get(name.id)
        if assigned is None:
            return None
        stmt, value = assigned
        anchor = name if owner is scope else scope
        if (stmt.end_lineno, stmt.end_col_offset) < (anchor.lineno, anchor.col_offset):
            return owner, value
        return None

    def _is_read_only_reference(self, node):
        parent = self.parents.get(node)
        if isinstance(parent, ast.Subscript):
            return parent.value is node and isinstance(parent.ctx, ast.Load)
        if isinstance(parent, ast.Compare):
            return (
                len(parent.ops) == 1
                and isinstance(parent.ops[0], (ast.In, ast.NotIn))
                and parent.comparators[0] is node
            )
        if isinstance(parent, ast.Attribute) and parent.attr == "get":
            call = self.parents.get(parent)
            return isinstance(call, ast.Call) and call.func is parent
        return False

    def _mutable_references(self, owner):
        names = set()
        for node in ast.walk(owner):
            if _can_access_dynamic_namespace(node):
                return None
            if (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and not self._is_read_only_reference(node)
            ):
                names.add(node.id)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                names.update(node.names)
        return names

    def _table_value(self, node, scope):
        if not isinstance(node, ast.Name):
            return node
        binding = self.bound_value(node, scope)
        if binding is None:
            return None
        owner, value = binding
        if owner not in self.mutable_references:
            self.mutable_references[owner] = self._mutable_references(owner)
        mutable = self.mutable_references[owner]
        return value if mutable is not None and node.id not in mutable else None

    def finite_string_membership(self, node, scope):
        value = self._table_value(node, scope)
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
            return _literal_strings(value.elts)
        if isinstance(value, ast.Dict):
            return _literal_strings(value.keys)
        return False

    def finite_string_lookup(self, expr, scope):
        """A lookup's selector can choose only one of the fixed string values."""
        if isinstance(expr, ast.Subscript):
            base = expr.value
        elif isinstance(expr, ast.Call):
            base = _get_lookup_receiver(expr)
        else:
            return False
        value = self._table_value(base, scope)
        return (
            isinstance(value, ast.Dict)
            and _literal_strings(value.keys)
            and _literal_strings(value.values)
        )
