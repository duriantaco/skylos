"""Lexical bindings and mutation facts for source-only receiver evidence."""

from __future__ import annotations

import ast
from dataclasses import dataclass

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_BRANCHES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.ExceptHandler,
    ast.Match,
)


@dataclass
class _Reference:
    kind: str
    name: str
    module: "_Module | None" = None
    node: ast.AST | None = None
    receiver: "_Reference | None" = None
    model: str | None = None


def _expand_aliases(names, neighbors):
    pending = list(names & neighbors.keys())
    while pending:
        for alias in neighbors[pending.pop()] - names:
            names.add(alias)
            pending.append(alias)


def _record_assign_aliases(node, object_names, aliases):
    targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
    if not targets:
        return
    value = node.value
    if isinstance(value, ast.Call):
        object_names.update(targets)
    while isinstance(value, ast.Attribute):
        value = value.value
    if isinstance(value, ast.Name):
        for target in targets:
            aliases.setdefault(target, set()).add(value.id)
            aliases.setdefault(value.id, set()).add(target)


def _record_call_mutations(node, mutated, call_arg_names):
    dynamic = False
    if isinstance(node.func, ast.Name):
        fname = node.func.id
        if fname in {"exec", "eval", "globals", "locals", "vars", "__import__"}:
            dynamic = True
        elif fname in {"setattr", "delattr"} and node.args:
            root = node.args[0]
            if isinstance(root, ast.Name):
                mutated.add(root.id)
    for arg in node.args:
        if isinstance(arg, ast.Name):
            call_arg_names.append(arg.id)
    for keyword in node.keywords:
        if isinstance(keyword.value, ast.Name):
            call_arg_names.append(keyword.value.id)
    return dynamic


def _mutated_root_name(node):
    root = node.value
    while isinstance(root, (ast.Attribute, ast.Subscript)):
        root = root.value
    if isinstance(root, ast.Name) and root.id not in {"self", "cls"}:
        return root.id
    return None


def _record_import_names(node, object_names) -> bool:
    dynamic = False
    is_from = isinstance(node, ast.ImportFrom)
    for alias in node.names:
        object_names.add(alias.asname or alias.name.split(".")[0])
        if is_from and alias.name == "*":
            dynamic = True
    return dynamic


class _Module:
    def __init__(self, tree, path, name):
        self.tree = tree
        self.path = path
        self.name = name
        self.parents = {}
        self.binding_cache = {}
        self.mutated = set()
        self.dynamic_namespace = False
        aliases = {}
        object_names = set()
        call_arg_names = []
        stack = [tree]
        while stack:
            node = stack.pop()
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
                stack.append(child)
            self._index_node(node, object_names, aliases, call_arg_names)
        _expand_aliases(object_names, aliases)
        # Passing an owned object/class to an unresolved callable can replace
        # its dispatch, including qualified/aliased setattr and patch helpers.
        for arg_name in call_arg_names:
            if arg_name in object_names:
                self.mutated.add(arg_name)
        _expand_aliases(self.mutated, aliases)

    def _index_node(self, node, object_names, aliases, call_arg_names):
        node_type = type(node)
        if node_type is ast.ClassDef:
            object_names.add(node.name)
        elif node_type in (ast.Import, ast.ImportFrom):
            if _record_import_names(node, object_names):
                self.dynamic_namespace = True
        elif node_type is ast.Assign:
            _record_assign_aliases(node, object_names, aliases)
        elif node_type is ast.Call:
            if _record_call_mutations(node, self.mutated, call_arg_names):
                self.dynamic_namespace = True
        elif node_type in (ast.Attribute, ast.Subscript) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            root_name = _mutated_root_name(node)
            if root_name is not None:
                self.mutated.add(root_name)

    def scope(self, node):
        parent = self.parents.get(node)
        while parent is not None:
            if isinstance(parent, _SCOPES):
                return parent
            parent = self.parents.get(parent)
        return self.tree

    def bindings(self, scope):
        if scope in self.binding_cache:
            return self.binding_cache[scope]
        result = {}

        def add(name, node, value=None, conditional=False):
            result.setdefault(name, []).append((node, value, conditional))

        if isinstance(scope, (*_FUNCTIONS, ast.Lambda)):
            args = scope.args
            for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
                add(arg.arg, arg)
            for arg in [args.vararg, args.kwarg]:
                if arg is not None:
                    add(arg.arg, arg)

        def visit(node, conditional=False):
            if isinstance(node, _SCOPES):
                if hasattr(node, "name"):
                    add(node.name, node, conditional=conditional)
                # Defaults, annotations, decorators and class bases execute
                # in the enclosing scope, and may contain binding expressions.
                body_ids = set()
                body = getattr(node, "body", [])
                if isinstance(body, list):
                    for statement in body:
                        body_ids.add(id(statement))
                for child in ast.iter_child_nodes(node):
                    if id(child) not in body_ids:
                        visit(child, conditional)
                return
            branch = conditional or isinstance(node, _BRANCHES)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    add(alias.asname or alias.name.split(".")[0], node, alias, branch)
                return
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    add(alias.asname or alias.name, node, alias, branch)
                return
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                if isinstance(node, ast.Assign):
                    targets = node.targets
                else:
                    targets = [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        add(target.id, node, node.value, branch)
                    else:
                        for child in ast.walk(target):
                            if isinstance(child, ast.Name) and isinstance(
                                child.ctx, ast.Store
                            ):
                                add(child.id, node, conditional=True)
                if node.value is not None:
                    visit(node.value, branch)
                return
            if isinstance(node, ast.ExceptHandler) and node.name:
                add(node.name, node, conditional=True)
            if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                add(node.name, node, conditional=True)
            if isinstance(node, ast.MatchMapping) and node.rest:
                add(node.rest, node, conditional=True)
            if isinstance(node, ast.Name) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                add(node.id, node, conditional=True)
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    add(name, node, conditional=True)
            for child in ast.iter_child_nodes(node):
                visit(child, branch)

        body = getattr(scope, "body", [])
        if isinstance(body, list):
            for node in body:
                visit(node)
        self.binding_cache[scope] = result
        return result
