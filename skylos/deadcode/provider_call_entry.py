"""Confirm synchronous call entry independently of the lifetime of its result."""

from __future__ import annotations

import ast
import builtins

from skylos.deadcode._registration_common import _import_aliases
from skylos.deadcode.provider_source_dispatch import (
    _AbruptDispatch,
    _DispatchValue,
    _SourceDispatch,
)

_SOURCE_CALLS = frozenset({"class", "function"})
_CALLABLES = _SOURCE_CALLS | {"builtin"}
_KNOWN_VALUES = _CALLABLES | {"instance", "module", "sequence"}


def _private(name):
    return name.startswith("__") and not name.endswith("__")


class _CallEntry(_SourceDispatch):
    """Follow only the deterministic prefix of module execution.

    Ordinary dispatch explores alternative paths and can invalidate a whole
    chain of guards when a value escapes. A call entered before the first
    uncertain operation remains a use even if its result escapes later.
    """

    def __init__(self, source):
        # Share the prepared syntax index. Values, mutations, call events and
        # the work budget belong to this traversal alone.
        super().__init__({}, ())
        self.files = source.files
        self.file_for_node = source.file_for_node
        self.parents = source.parents
        self.modules = source.modules
        self.module_paths = source.module_paths

    def block(self, statements, context, env, caller):
        for statement in statements:
            if not self._supported(statement):
                raise _AbruptDispatch
            result, falls = super().block((statement,), context, env, caller)
            if not falls:
                return result, False
            if isinstance(statement, (ast.ClassDef, ast.FunctionDef)):
                kind = "class" if isinstance(statement, ast.ClassDef) else "function"
                env[statement.name] = [_DispatchValue(kind, statement)]
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                self._bind_imports(statement, context, env)
        return [], True

    def _supported(self, statement):
        if isinstance(statement, ast.ClassDef):
            return self._ordinary_class(statement)
        if isinstance(statement, ast.FunctionDef):
            return not statement.decorator_list
        if isinstance(statement, ast.Assign):
            return all(
                isinstance(target, ast.Name) and not _private(target.id)
                for target in statement.targets
            )
        return isinstance(
            statement,
            (ast.Expr, ast.Return, ast.If, ast.Pass, ast.Import, ast.ImportFrom),
        )

    def _ordinary_class(self, node):
        if len(node.bases) > 1 or not self.plain_class(node):
            return False
        if any(not isinstance(base, ast.Name) for base in node.bases):
            return False
        methods = self.method_scope(node).class_methods
        return all(
            self._known_member(name, binding, methods)
            for name, binding in self._scope_bindings(node).items()
        )

    @staticmethod
    def _known_member(name, binding, methods):
        # The index can omit redeclarations and signature stubs. A missing
        # initializer could replace the method being looked up.
        if binding is None or _private(name):
            return False
        if isinstance(binding, ast.FunctionDef) or name == "__init__":
            return methods.get(name) == [binding]
        return True

    def _bind_imports(self, statement, context, env):
        key = self.file_for_node[context]
        names, modules = _import_aliases(
            ast.Module(body=[statement], type_ignores=[]),
            self.modules[key],
            self.files[key].path,
        )
        if len(names) + len(modules) != len(statement.names):
            raise _AbruptDispatch
        for name, dotted in names.items():
            # An existing attribute on the package takes precedence over
            # loading a submodule of the same name.
            parent, _, member = dotted.rpartition(".")
            tree = self._loaded_module(parent)
            values = self.environments[tree].get(member)
            if not values:
                raise _AbruptDispatch
            env[name] = values
        for name, dotted in modules.items():
            env[name] = [_DispatchValue("module", self._loaded_module(dotted))]

    def _loaded_module(self, dotted):
        matches = self.module_paths.get(tuple(dotted.split(".")), ())
        if len(matches) != 1 or self.module_states.get(matches[0].tree) != "complete":
            raise _AbruptDispatch
        return matches[0].tree

    def _name(self, node, context, env):
        if node.id in env:
            return env[node.id]
        # Module attributes use a synthetic Name to read the module's
        # namespace. Only lexical loads can fall back to the builtins.
        if node not in self.parents:
            return []
        _, scope = self._lookup(node.id, context)
        if isinstance(scope, ast.Module):
            return self.environments.get(scope, {}).get(node.id, [])
        if scope is None and node.id in vars(builtins):
            return [_DispatchValue("builtin", node.id)]
        return []

    def value(self, node, context, env, caller, seen=frozenset()):
        if node is None:
            return []
        if node in seen or len(seen) >= 40:
            raise _AbruptDispatch
        if _private(getattr(node, "id", getattr(node, "attr", ""))):
            raise _AbruptDispatch
        if isinstance(node, ast.Call):
            return self._call(node, context, env, caller, seen)
        if isinstance(node, ast.BoolOp):
            return self._short_circuit(node, context, env, caller, seen)
        if isinstance(node, ast.Name):
            self.step()
            values = self._name(node, context, env)
        elif isinstance(
            node, (ast.Attribute, ast.Constant, ast.List, ast.Tuple, ast.IfExp)
        ):
            values = super().value(node, context, env, caller, seen)
        else:
            raise _AbruptDispatch
        return self._single_value(values)

    def _single_value(self, values):
        if len(values) != 1 or not self.usable(values[0]):
            raise _AbruptDispatch
        value = values[0]
        if isinstance(value, _DispatchValue) and value.kind not in _KNOWN_VALUES:
            raise _AbruptDispatch
        return values

    def _call(self, node, context, env, caller, seen):
        self.step()

        def evaluate(expr):
            return self.value(expr, context, env, caller, seen | {node})

        # Python looks up the callable before evaluating any arguments.
        function = evaluate(node.func)[0]
        if not isinstance(function, _DispatchValue) or function.kind not in _CALLABLES:
            raise _AbruptDispatch
        if any(keyword.arg is None for keyword in node.keywords):
            raise _AbruptDispatch
        args = [evaluate(arg) for arg in node.args]
        kwargs = {kw.arg: evaluate(kw.value) for kw in node.keywords}
        if function.kind not in _SOURCE_CALLS or len(kwargs) != len(node.keywords):
            raise _AbruptDispatch
        return self._single_value(self.invoke(function, args, kwargs, caller))

    def _short_circuit(self, node, context, env, caller, seen):
        for operand in node.values[:-1]:
            values = self.value(operand, context, env, caller, seen | {node})
            truth = self.value_truth(values)
            if truth is None:
                raise _AbruptDispatch
            if truth == isinstance(node.op, ast.Or):
                return values
        return self.value(node.values[-1], context, env, caller, seen | {node})

    def value_truth(self, values):
        if len(values) == 1 and isinstance(values[0], _DispatchValue):
            value = values[0]
            if value.kind == "sequence" and self.usable(value):
                return bool(value.fields)
        return super().value_truth(values)

    def truth(self, node, context, env, caller):
        result = super().truth(node, context, env, caller)
        if result is None:
            raise _AbruptDispatch
        return result


def _bound_calls(events):
    return (
        (node, caller) for node, caller, method in events if method.receiver is not None
    )


def confirmed_entries(source, retained):
    """Only reconsider bound methods that the normal traversal discarded."""
    live = {node for node, _ in retained}
    discarded = {pair for pair in _bound_calls(source.events) if pair[0] not in live}
    if not discarded:
        return []
    roots = dict.fromkeys(
        caller for _, caller, _ in source.events if isinstance(caller, ast.Module)
    )
    replay = _CallEntry(source)
    for tree in roots:
        replay.initialize(tree)
    return list(
        dict.fromkeys(pair for pair in _bound_calls(replay.events) if pair in discarded)
    )
