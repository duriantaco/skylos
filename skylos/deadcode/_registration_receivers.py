"""Resolve receiver classes, member replacement and reachable patch owners."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.deadcode._reachability_bindings import bound_names, namespace_name
from skylos.deadcode._registration_common import (
    _FUNCTION_NODES,
    _attribute_root,
    _decorator_reference,
    _executed_nodes,
    _import_aliases,
    _is_signature_stub,
    _is_static,
)
from skylos.deadcode._registration_flow import _MethodScope
from skylos.deadcode._registration_sources import _RegistrationSourceIndex


def _setattr_attribute_name(node: ast.Call, receiver: str) -> str | None:
    if not (
        isinstance(node.func, ast.Name)
        and node.func.id == "setattr"
        and len(node.args) >= 2
    ):
        return None
    target, attr = node.args[0], node.args[1]
    if (
        isinstance(target, ast.Name)
        and target.id == receiver
        and isinstance(attr, ast.Constant)
        and isinstance(attr.value, str)
    ):
        return attr.value
    return None


def _declared_methods(owner):
    """Resolve declarations and shadowing assignments in the same namespace."""
    counts = bound_names(owner.body).counts
    implementations = {}
    for stmt in owner.body:
        if not isinstance(stmt, _FUNCTION_NODES):
            continue
        if _is_signature_stub(stmt):
            counts[stmt.name] -= 1
        else:
            implementations[namespace_name(owner.name, stmt.name)] = stmt
    bindings: dict[str, int] = {}
    for name, count in counts.items():
        key = namespace_name(owner.name, name)
        bindings[key] = bindings.get(key, 0) + count
    for key, count in bindings.items():
        yield key, implementations.get(key) if count == 1 else None


def _constructor_write_name(
    node: ast.AST, receiver: str, owner_name: str
) -> str | None:
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.ctx, (ast.Store, ast.Del))
        and isinstance(node.value, ast.Name)
        and node.value.id == receiver
    ):
        return namespace_name(owner_name, node.attr)
    if isinstance(node, ast.Call):
        return _setattr_attribute_name(node, receiver)
    return None


class _RegistrationReceivers(_RegistrationSourceIndex):
    def __init__(self, definitions, parsed_files):
        super().__init__(definitions, parsed_files)
        self.constructor_writes = {}
        self.scopes = {}

    def _enclosing_class_name(self, node) -> str:
        current = node
        while current is not None:
            if isinstance(current, ast.ClassDef):
                return current.name
            current = self.context(current)
        return ""

    def mangle_attr(self, name: str, context) -> str:
        """Apply Python private name mangling for ``__name`` in ``context``."""
        if not name.startswith("__"):
            return name
        return namespace_name(self._enclosing_class_name(context), name)

    def _constructor_attribute_writes(self, owner) -> set[str]:
        if owner in self.constructor_writes:
            return self.constructor_writes[owner]
        writes = set()
        scope = self.method_scope(owner)
        for initializer in scope.class_methods.get("__init__", ()):
            params = [*initializer.args.posonlyargs, *initializer.args.args]
            if not params:
                continue
            receiver = params[0].arg
            init_owner = scope.owner_names.get(initializer, owner.name)
            for node in _executed_nodes(initializer.body):
                written = _constructor_write_name(node, receiver, init_owner)
                if written is not None:
                    writes.add(written)
        self.constructor_writes[owner] = writes
        return writes

    def member_rebound(self, expression, owner, name, context, *, instance=False):
        mangled = self.mangle_attr(name, context)
        if instance and mangled in self._constructor_attribute_writes(owner):
            return True
        current = context
        while current is not None:
            if isinstance(current, (ast.Module, ast.ClassDef, *_FUNCTION_NODES)):
                self._scope_bindings(current)
                write_owner = self._enclosing_class_name(current)
                for write in self.member_writes[current]:
                    if namespace_name(write_owner, write.attr) != mangled:
                        continue
                    if (
                        isinstance(expression, ast.Name)
                        and isinstance(write.value, ast.Name)
                        and expression.id == write.value.id
                    ):
                        return True
                    if isinstance(write.value, ast.Name):
                        target = self.resolve(write.value, current)
                        if target == (owner, "class"):
                            return True
            current = self.context(current)
        return False

    def _qualified(self, dotted, seen):
        if not dotted or dotted in seen:
            return None
        seen = seen | {dotted}
        parts = dotted.split(".")
        for end in range(len(parts) - 1, 0, -1):
            matches = self.module_paths.get(tuple(parts[:end]), ())
            if len(matches) == 1 and end == len(parts) - 1:
                self.prepare(matches[0])
                expression = ast.Name(id=parts[-1])
                return self.resolve(expression, matches[0].tree, seen)
        return None

    def resolve(self, expression, context, seen=frozenset()):
        if expression is None or context is None or expression in seen:
            return None
        seen = seen | {expression}
        if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
            try:
                expression = ast.parse(expression.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(expression, ast.Call):
            target = self.resolve(expression.func, context, seen)
            if target and target[1] == "class":
                return target[0], "instance"
            return None
        if isinstance(expression, ast.Name):
            binding, scope = self._lookup(expression.id, context)
            if isinstance(binding, ast.ClassDef):
                return binding, "class"
            if isinstance(binding, _FUNCTION_NODES):
                for decorator in binding.decorator_list:
                    if not isinstance(decorator, ast.Name):
                        return None
                    if decorator.id not in {"staticmethod", "classmethod"}:
                        return None
                return binding, "function"
            if isinstance(binding, ast.arg):
                positional = [*scope.args.posonlyargs, *scope.args.args]
                owner = self.context(scope)
                if (
                    positional
                    and binding is positional[0]
                    and isinstance(owner, ast.ClassDef)
                    and not _is_static(scope)
                ):
                    return owner, "instance"
                target = self.resolve(binding.annotation, self.context(scope), seen)
                if target and target[1] == "class":
                    return target[0], "instance"
                return None
            if isinstance(binding, (ast.Import, ast.ImportFrom)):
                parsed = self.files[self.file_for_node[scope]]
                names, modules = _import_aliases(
                    ast.Module(body=[binding], type_ignores=[]),
                    self.modules[self.file_for_node[scope]],
                    parsed.path,
                )
                return self._qualified(names.get(expression.id, ""), seen)
            if binding is not None:
                return self.resolve(binding, scope, seen)
            return None
        if isinstance(expression, ast.Attribute):
            root = _attribute_root(expression)
            if root:
                binding, scope = self._lookup(root, context)
            else:
                binding, scope = None, None
            if isinstance(binding, (ast.Import, ast.ImportFrom)):
                parsed = self.files[self.file_for_node[scope]]
                names, modules = _import_aliases(
                    ast.Module(body=[binding], type_ignores=[]),
                    self.modules[self.file_for_node[scope]],
                    parsed.path,
                )
                _, qualified = _decorator_reference(
                    expression,
                    names,
                    modules,
                    "",
                    owner_name=self._enclosing_class_name(context),
                )
                target = self._qualified(qualified or "", seen)
                if target is not None:
                    return target
            receiver = self.resolve(expression.value, context, seen)
            if receiver and receiver[1] in {"class", "instance"}:
                if self.member_rebound(
                    expression.value,
                    receiver[0],
                    expression.attr,
                    context,
                    instance=receiver[1] == "instance",
                ):
                    return None
                scope = self.method_scope(receiver[0])
                if scope:
                    attr = self.mangle_attr(expression.attr, context)
                    methods = scope.class_methods.get(attr, ())
                else:
                    methods = ()
                if len(methods) == 1:
                    return methods[0], "function"
        return None

    def reachable_functions(self, definitions):
        pending = []
        for parsed in self.files.values():
            pending.append(parsed.tree)
        by_location = {}
        for file_key, parsed in self.files.items():
            for node in ast.walk(parsed.tree):
                if isinstance(node, _FUNCTION_NODES):
                    by_location[(file_key, node.lineno)] = node
        root_markers = {
            "framework_root",
            "package_entrypoint",
            "test_entrypoint",
            "top_level_execution",
            "coverage_hit",
            "trace_hit",
        }
        for definition in definitions.values():
            evidence = getattr(definition, "heuristic_refs", {})
            if not (
                getattr(definition, "is_exported", False)
                or (isinstance(evidence, dict) and root_markers.intersection(evidence))
            ):
                continue
            file_key = str(Path(definition.filename).resolve())
            node = by_location.get((file_key, definition.line))
            if node is not None:
                self.prepare(self.files[file_key])
                pending.append(node)
        reached = set()
        while pending:
            owner = pending.pop()
            if owner in reached:
                continue
            reached.add(owner)
            if isinstance(owner, ast.Module):
                self.prepare(self.files[self.file_for_node[owner]])
            for node in _executed_nodes(owner.body):
                if not isinstance(node, ast.Call):
                    continue
                target = self.resolve(node.func, self.context(node))
                if target and target[1] == "function":
                    pending.append(target[0])
                elif target and target[1] == "class":
                    scope = self.method_scope(target[0])
                    pending.extend(scope.class_methods.get("__init__", ()))
        return reached

    def method_scope(self, owner, seen=frozenset()):
        if owner in self.scopes:
            return self.scopes[owner]
        if owner in seen:
            return None
        seen = seen | {owner}
        methods = {}
        owner_names = {}
        if len(owner.bases) == 1:
            base = self.resolve(owner.bases[0], self.context(owner))
            if base and base[1] == "class":
                parent = self.method_scope(base[0], seen)
            else:
                parent = None
            if parent is not None:
                methods.update(parent.class_methods)
                owner_names.update(parent.owner_names)
        for name, method in _declared_methods(owner):
            if method is None:
                methods.pop(name, None)
            else:
                methods[name] = [method]
                owner_names[method] = owner.name
        parsed = self.files[self.file_for_node[owner]]
        functions = {}
        for node in parsed.tree.body:
            if isinstance(node, _FUNCTION_NODES):
                functions[node.name] = node
        scope = _MethodScope(methods, functions, self.function_modules, owner_names)
        self.scopes[owner] = scope
        return scope
