"""Additional callback edges for methods composed by Python inheritance."""

from __future__ import annotations

import ast
import fnmatch
from collections import defaultdict

from skylos.analysis.external_bases import ProjectClassGraph, external_class_index
from skylos.deadcode._reachability_bindings import argument_nodes, bound_names
from skylos.deadcode._reachability_visitor import SourceVisitor, attribute_pattern
from skylos.deadcode.finite_dispatch import _own_nodes


def _receiver_lookups(method, shadowed):
    fn = method.node
    args = [*fn.args.posonlyargs, *fn.args.args]
    if not args or fn.decorator_list:
        return
    receiver = args[0].arg
    counts = bound_names(fn.body).counts
    if counts[receiver]:
        return
    local = {arg.arg for arg in argument_nodes(fn.args)} | counts.keys()
    values = None
    for call in _own_nodes(fn):
        if not isinstance(call, ast.Call):
            continue
        op = call.func
        if (
            isinstance(op, ast.Attribute)
            and isinstance(op.value, ast.Name)
            and op.value.id == receiver
        ):
            yield op.attr, False
        elif (
            isinstance(op, ast.Name)
            and op.id == "getattr"
            and not shadowed
            and "getattr" not in local
            and len(call.args) in (2, 3)
            and not call.keywords
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id == receiver
        ):
            name = call.args[1]
            if isinstance(name, ast.Name):
                if values is None:
                    values = SourceVisitor._attribute_assignments(fn.body, {})
                name = values.get(name.id)
                if name is None or name.lineno >= call.lineno:
                    continue
            pattern = attribute_pattern(name)
            if pattern.strip("*"):
                yield pattern, True


def _mixin_overrides(cls, family, graph, index):
    # An earlier project base can provide an implementation of a later
    # external base's method even though the mixin itself has no such base.
    bases = cls.base_classes
    if len(bases) < 2 or len(bases) != len(cls.node.bases):
        return
    for i, base in enumerate(bases[1:], 1):
        if base.partition(".")[0] in graph.project_roots:
            continue
        if not all(
            name in graph.defs and graph.defs[name].type == "class"
            for name in bases[:i]
        ):
            break
        for name in index.mro_members(base) or ():
            methods = family.get(name, ())
            if len(methods) == 1 and methods[0].name.rpartition(".")[0] in bases[:i]:
                yield methods[0]


def mixin_callbacks(definitions, root):
    graph = ProjectClassGraph(definitions)
    index = external_class_index([root])
    methods = defaultdict(list)
    lookups = {}
    for d in definitions.values():
        if d.type != "method" or not isinstance(
            getattr(d, "node", None), (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue
        methods[d.name.rpartition(".")[0]].append(d)

    for cls in definitions.values():
        if cls.type != "class" or not getattr(cls, "base_classes", None):
            continue
        if not (cls.references or cls.is_exported) or not isinstance(
            getattr(cls, "node", None), ast.ClassDef
        ):
            continue
        parents, _ = graph.ancestry(cls)
        if not parents:
            continue
        family = defaultdict(list)
        for owner in [cls, *parents]:
            for method in methods[owner.name]:
                family[method.simple_name].append(method)
        overrides = list(_mixin_overrides(cls, family, graph, index))
        for method in overrides:
            yield method, cls, False
        for group in family.values():
            for caller in group:
                if caller.name not in lookups:
                    owner = graph.owner_class(caller)
                    shadowed = getattr(owner, "module_shadows_getattr", True)
                    lookups[caller.name] = list(_receiver_lookups(caller, shadowed))
                for pattern, dynamic in lookups[caller.name]:
                    if not dynamic and caller not in overrides:
                        continue
                    names = fnmatch.filter(family, pattern) if dynamic else (pattern,)
                    for name in names:
                        targets = family.get(name, ())
                        if len(targets) == 1 and targets[0] is not caller:
                            yield targets[0], caller, dynamic
