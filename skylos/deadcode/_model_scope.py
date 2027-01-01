"""Resolve the lexical bindings visible inside Python model factories."""

from __future__ import annotations

import ast

from skylos.deadcode._reachability_bindings import bound_names


def _direct_calls(statement):
    if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
        return
    if statement.value is None:
        return
    if any(isinstance(expr, ast.NamedExpr) for expr in ast.walk(statement.value)):
        return
    pending = [statement.value]
    while pending:
        expr = pending.pop()
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            yield expr.func.id
        # Skip conditional branches, comprehensions and deferred expressions.
        if isinstance(
            expr, (ast.Call, ast.Attribute, ast.keyword, ast.List, ast.Tuple)
        ):
            pending.extend(ast.iter_child_nodes(expr))


def _factory_names(node):
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
        # Forward references can use aliases that only occur inside strings.
        if isinstance(child, ast.AnnAssign) and isinstance(
            child.annotation, ast.Constant
        ):
            return None
    return names


class ModelScope:
    """Functions read their enclosing namespace when called, unlike class bodies."""

    def __init__(self, bindings):
        self.bindings = bindings
        self.factories = {}
        self.direct = {}
        self.reads = {}

    def defer(self, node, *, method):
        if not any(isinstance(child, ast.ClassDef) for child in ast.walk(node)):
            return
        self.reads[node] = _factory_names(node)
        self.factories[node] = self._capture(node)
        if method or node.decorator_list or not isinstance(node, ast.FunctionDef):
            return
        if not any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(node)):
            self.direct[node.name] = node

    def _capture(self, node):
        # Dotted keys record mutations to imported providers.
        names = self.reads[node]
        if names is None:
            return self.bindings.copy()
        return {
            name: value
            for name, value in self.bindings.items()
            if name in names or "." in name
        }

    def calls(self, statement):
        if not self.direct:
            return
        for name in _direct_calls(statement):
            node = self.direct.get(name)
            if node is not None:
                self.factories.pop(node, None)
                yield node, self._capture(node)
        writes = bound_names([statement]).counts
        if "*" in writes:
            self.direct.clear()
        for name in writes:
            self.direct.pop(name, None)

    def remaining(self):
        # With no visible invocation, rely only on stable outer bindings.
        for node, initial in self.factories.items():
            final = self._capture(node)
            for name in initial.keys() | final.keys():
                if name not in initial or initial[name] != final.get(name):
                    initial[name] = None
            yield node, initial
