"""What the names of one module refer to, scope by scope."""

from __future__ import annotations

import ast

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def dotted_name(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join(reversed([*parts, node.id]))


def _scope_nodes(scope: ast.AST):
    """The nodes of a scope, without the bodies of the scopes nested in it."""
    stack = list(scope.body)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*FUNCTIONS, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


def _imported_names(node: ast.Import | ast.ImportFrom) -> list[str]:
    return [alias.asname or alias.name.split(".")[0] for alias in node.names]


def bound_names(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return _imported_names(node)
    if isinstance(node, ast.Name):
        return [] if isinstance(node.ctx, ast.Load) else [node.id]
    name = None
    if isinstance(
        node, (*FUNCTIONS, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)
    ):
        name = node.name
    elif isinstance(node, ast.MatchMapping):
        name = node.rest
    return [name] if name else []


class ModuleNames:
    def __init__(self, module: ast.AST) -> None:
        self._parents: dict[int, ast.AST] = {}
        self._rebound_globals: set[str] = set()
        self._scopes: dict[int, dict[str, list[ast.AST]]] = {}
        for parent in ast.walk(module):
            if isinstance(parent, ast.Global):
                self._rebound_globals.update(parent.names)
            for child in ast.iter_child_nodes(parent):
                self._parents[id(child)] = parent

    def parent(self, node: ast.AST) -> ast.AST | None:
        return self._parents.get(id(node))

    def bindings(self, name: str, node: ast.AST) -> list[ast.AST]:
        """The statements that bind ``name`` where the header of ``node`` is."""
        current = self.parent(node)
        while current is not None:
            if isinstance(current, (*FUNCTIONS, ast.Module)):
                found = self._names_of(current).get(name)
                if found:
                    return found
            current = self.parent(current)
        return []

    def _names_of(self, scope: ast.AST) -> dict[str, list[ast.AST]]:
        if id(scope) not in self._scopes:
            self._scopes[id(scope)] = self._collect_names(scope)
        return self._scopes[id(scope)]

    def _collect_names(self, scope: ast.AST) -> dict[str, list[ast.AST]]:
        names: dict[str, list[ast.AST]] = {}
        for node in _scope_nodes(scope):
            for name in bound_names(node):
                names.setdefault(name, []).append(node)
        if isinstance(scope, FUNCTIONS):
            for argument in ast.walk(scope.args):
                if isinstance(argument, ast.arg):
                    names.setdefault(argument.arg, []).append(argument)
        return names

    def single_binding(self, name: str, node: ast.AST) -> ast.AST | None:
        """The statement that binds ``name`` when there is exactly one."""
        found = self.bindings(name, node)
        if len(found) != 1 or name in self._rebound_globals:
            return None
        (binding,) = found
        if not isinstance(binding, ast.Name):
            return binding
        parent = self._parents[id(binding)]
        if isinstance(parent, ast.Assign) and parent.targets == [binding]:
            return parent
        return parent if isinstance(parent, ast.AnnAssign) else None

    def qualified(self, node: ast.AST, scope: ast.AST) -> str | None:
        """The import a dotted name refers to; None for a name of this module."""
        root, _, rest = (dotted_name(node) or "").partition(".")
        base = self._imported_as(root, self.single_binding(root, scope))
        return f"{base}.{rest}" if base and rest else base

    def _imported_as(self, name: str, binding: ast.AST | None) -> str | None:
        if not isinstance(binding, (ast.Import, ast.ImportFrom)):
            return None
        alias = binding.names[_imported_names(binding).index(name)]
        if isinstance(binding, ast.Import):
            return alias.name if alias.asname else name
        return None if binding.level else f"{binding.module}.{alias.name}"
