"""Static field collection for Django REST Framework serializers."""

from __future__ import annotations

import ast

from skylos.analysis.ast_cache import run_memo
from skylos.analysis.external_bases import project_class_graph
from skylos.analysis.known_patterns import (
    DRF_DECLARATIVE_SERIALIZERS,
    DRF_FIELD_CLASSES,
)
from skylos.analysis.python_imports import absolute_from_module
from skylos.core.python_reference_index import dotted_name
from skylos.deadcode._reachability_bindings import bound_names

_LIST_SERIALIZER = "rest_framework.serializers.ListSerializer"
_MANUAL_SERIALIZERS = {_LIST_SERIALIZER, "rest_framework.serializers.BaseSerializer"}


def enclosing_module(graph, class_def):
    module = class_def.name.rpartition(".")[0]
    while getattr(graph.defs.get(module), "type", None) == "class":
        module = module.rpartition(".")[0]
    return module


def _field_type(graph, qname: str | None) -> bool | None:
    """Only rule out field use for constructors with a known external contract."""
    resolved = graph._project_class(qname) if qname else None
    if resolved is None:
        return None
    kind, target = resolved
    if kind == "project":
        _, bases = graph.ancestry(target)
        # Bases may be unresolved, and mixins can collect their own field markers.
        # A missing DRF ancestor cannot invalidate independent field evidence.
        return True if DRF_FIELD_CLASSES.intersection(bases) else None
    if target in DRF_FIELD_CLASSES:
        return True
    if target.startswith(("rest_framework.", "builtins.")):
        return False
    return None


class _SerializerBody:
    """Resolve each class assignment before applying its new bindings."""

    def __init__(self, graph, owner):
        self.graph = graph
        self.owner = owner
        self.module = enclosing_module(graph, owner)
        self.local: dict[str, str | None] = {}
        self.reads: set[str] = set()
        self.fields: dict[str, bool | None] = {}
        for statement in owner.node.body:
            self._bind(statement)

    def _module_reference(self, root, reference):
        binding = self.graph.defs.get(f"{self.module}.{root}")
        if (
            binding is not None
            and binding.type != "import"
            and binding.line < self.owner.line
        ):
            return f"{self.module}.{reference}" if binding.type == "class" else None
        imported = self.graph.import_target(self.owner.filename, root)
        if imported is None:
            return None
        # An unaliased dotted import already includes the module path at the call.
        if reference.startswith(f"{imported}."):
            return reference
        return self.graph.resolve_reference(self.owner.filename, reference)

    def _resolve(self, expr):
        reference = expr.id if isinstance(expr, ast.Name) else dotted_name(expr)
        if not reference:
            return None
        root, dot, tail = reference.partition(".")
        if root not in self.local:
            return self._module_reference(root, reference)
        self.reads.add(root)
        binding = self.local[root]
        return binding + dot + tail if binding else None

    def _replace_bindings(self, statement):
        names = bound_names([statement]).counts
        self.reads.difference_update(names)
        for name in names:
            self.fields.pop(name, None)
            if isinstance(statement, ast.Delete):
                self.local.pop(name, None)
            else:
                self.local[name] = None

    def _assign(self, statement):
        value = statement.value
        if value is None:
            return  # A bare annotation does not bind a value in the class namespace.
        field = alias = None
        if isinstance(value, ast.Call):
            field = _field_type(self.graph, self._resolve(value.func))
        else:
            alias = self._resolve(value)
        self._replace_bindings(statement)
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
        )
        for target in targets:
            if isinstance(target, ast.Name):
                self.local[target.id] = alias
                self.fields[target.id] = field

    def _bind_import(self, statement):
        if isinstance(statement, ast.ImportFrom):
            module = absolute_from_module(statement, self.module, self.owner.filename)
            for item in statement.names:
                if module and item.name != "*":
                    self.local[item.asname or item.name] = f"{module}.{item.name}"
        else:
            for item in statement.names:
                root = item.name.split(".")[0]
                self.local[item.asname or root] = item.name if item.asname else root

    def _bind(self, statement):
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            self._assign(statement)
            return
        self._replace_bindings(statement)
        if isinstance(statement, ast.ClassDef):
            # The Python visitor indexes inline classes under the module name.
            self.local[statement.name] = f"{self.module}.{statement.name}"
        elif isinstance(statement, (ast.Import, ast.ImportFrom)):
            self._bind_import(statement)

    def reason(self, name, fallback):
        if name in self.reads:
            return "class body reference"
        field = self.fields.get(name)
        if field is None:
            return fallback
        # A resolved non-field overrides the generic *Field constructor heuristic.
        return "DRF serializer field" if field else None


def serializer_attribute_reason(def_obj, analyzer, fallback: str | None) -> str | None:
    graph = project_class_graph(analyzer)
    owner = graph.owner_class(def_obj)
    if not isinstance(getattr(owner, "node", None), ast.ClassDef):
        return fallback
    ancestors, external = graph.ancestry(owner)
    name = def_obj.simple_name
    if name == "child" and _LIST_SERIALIZER in external:
        # ListSerializer.__init__ copies the class's child when none is passed.
        return "DRF list serializer child"
    if DRF_DECLARATIVE_SERIALIZERS.intersection(external):
        body = run_memo(
            ("drf_class_fields", graph, owner.node),
            lambda: _SerializerBody(graph, owner),
        )
        return body.reason(name, fallback)
    if ancestors and external and set(external) <= _MANUAL_SERIALIZERS:
        return None
    return fallback
