"""Prove the model returned by a standard Django manager's get() call."""

from __future__ import annotations

import ast
from functools import cached_property
from types import SimpleNamespace

from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.django_hook_proofs import _BASES, DjangoHookProof
from skylos.deadcode.web_framework_ast import _assigned, _literal

_CONSTRUCTION = {"from_db", "__new__", "__init__", "__getattribute__", "__setattr__"}


def _concrete(proof, name):
    # An abstract parent's Meta doesn't make the subclass abstract.
    meta = proof.classes[name][2].get("Meta")
    if meta is None:
        return True
    options, known = proof._meta(name)
    if not known:
        return False
    assignments = bound_names(meta.body).counts["abstract"]
    return not assignments or (
        assignments == 1 and _literal(options.get("abstract")) is False
    )


def _manager_for_get(callee):
    if not isinstance(callee, ast.Attribute) or callee.attr != "get":
        return None
    manager = callee.value
    if (
        isinstance(manager, ast.Attribute)
        and not manager.attr.startswith("__")
        and isinstance(manager.value, (ast.Name, ast.Attribute))
    ):
        return manager
    return None


def _manager_rebound(source, manager, model, context):
    if source.member_rebound(manager.value, model, manager.attr, context):
        return True
    # A manager can be modified in place even when its binding is stable.
    while context is not None:
        for write in source.member_writes.get(context, ()):
            receiver = write.value
            if (
                isinstance(receiver, ast.Attribute)
                and receiver.attr == manager.attr
                and source.resolve(receiver.value, context) == (model, "class")
            ):
                return True
        context = source.context(context)
    return False


def _class_binding(statement):
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return statement.name, None
    targets, value = _assigned(statement)
    if len(targets) == 1 and isinstance(targets[0], ast.Name):
        return targets[0].id, value
    return None, None


def _standard_constructor(value, scanner, bindings):
    return (
        isinstance(value, ast.Call)
        and not value.args
        and not value.keywords
        and scanner.resolve_expr(value.func, bindings) in _BASES["manager"]
    )


class DjangoModelLookups:
    def __init__(self, definitions, parsed_files, root):
        self.definitions = definitions
        self.parsed_files = parsed_files
        self.root = root
        self.managers = {}

    @cached_property
    def proof(self):
        return DjangoHookProof(
            SimpleNamespace(defs=self.definitions, _project_root=self.root),
            parsed_files=self.parsed_files,
        )

    @cached_property
    def writes(self):
        changed = set(self.proof.provider_overrides)
        for scanner in self.proof.scanners.values():
            changed.update(scanner.evidence.class_member_overrides)
        return changed

    @cached_property
    def modified_receivers(self):
        return {name.rpartition(".")[0] for name in self.writes}

    def result_class(self, source, callee, context):
        manager = _manager_for_get(callee)
        if manager is None or self.root is None:
            return None
        target = source.resolve(manager.value, context)
        if not target or target[1] != "class":
            return None
        model = target[0]
        if _manager_rebound(source, manager, model, context):
            return None
        key = model, manager.attr
        if key not in self.managers:
            self.managers[key] = self._standard_manager(
                source.definition_at(model), manager.attr
            )
        return model if self.managers[key] else None

    def _model_lineage(self, definition):
        if definition is None:
            return ()
        name = definition.name
        info = self.proof.classes.get(name)
        if not info or info[0] is not definition:
            return ()
        if self.proof.status(name, "model_instance") is not True or not _concrete(
            self.proof, name
        ):
            return ()
        lineage = self.proof._mro(name)
        if not lineage or lineage[-1] not in _BASES["model_instance"]:
            return ()
        return lineage[:-1]

    def _stable_owner(self, owner, manager):
        info = self.proof.classes.get(owner)
        return (
            info is not None
            and len(info[1]) == 1
            and _CONSTRUCTION.isdisjoint(info[2])
            and owner + "." + manager not in self.modified_receivers
            and not self._changed(owner, _CONSTRUCTION | {manager})
        )

    def _standard_manager(self, definition, manager):
        lineage = self._model_lineage(definition)
        if not lineage or not all(
            self._stable_owner(owner, manager) for owner in lineage
        ):
            return False
        # Django adds objects only if no manager is declared or inherited.
        implicit = manager == "objects"
        for owner in lineage:
            declared, fields_only = self._declarations(owner, manager)
            if declared is not None:
                return declared
            implicit &= fields_only
        return implicit

    def _declarations(self, owner, manager):
        definition, _, _, _, scanner = self.proof.classes[owner]
        bindings = scanner.class_bindings[owner].copy()
        declared = None
        fields_only = True
        for statement in definition.node.body:
            if isinstance(statement, (ast.Pass, ast.Expr)):
                continue
            name, value = _class_binding(statement)
            if name is None:
                return False, False
            if name == manager:
                if declared is not None:
                    return False, False
                declared = _standard_constructor(value, scanner, bindings)
            elif isinstance(value, ast.Call):
                provider = scanner.resolve_expr(value.func, bindings)
                fields_only &= self.proof._field_provider(provider, "model") is True
            elif value is not None and not isinstance(value, ast.Constant):
                fields_only = False
            bindings[name] = scanner.resolve_expr(value, bindings)
        return declared, fields_only

    def _changed(self, owner, names):
        return owner in self.writes or any(
            owner + "." + name in self.writes for name in names
        )

    def stable_method(self, definition, name):
        if name.startswith("__"):
            return False
        for owner in self.proof._mro(definition.name):
            if self._changed(owner, {name}) or owner not in self.proof.classes:
                return False
            member = self.proof.classes[owner][2].get(name)
            if member is not None:
                return (
                    isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not member.decorator_list
                )
        return False
