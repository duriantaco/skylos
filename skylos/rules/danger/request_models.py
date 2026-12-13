"""Fields of Pydantic models of one module that hold what the type check made."""

from __future__ import annotations

import ast

from skylos.rules.danger.checked_annotations import MAX_TYPE_DEPTH, CheckedAnnotations
from skylos.rules.danger.module_names import FUNCTIONS, bound_names, dotted_name

_MODEL_BASES = frozenset({"pydantic.BaseModel", "sqlmodel.SQLModel", "ninja.Schema"})
_MODEL_HOOKS = frozenset(
    {"__init__", "__new__", "model_post_init", "__getattr__", "__getattribute__",
     "model_validate", "validate", "__get_validators__", "__get_pydantic_core_schema__"}
)  # fmt: skip
_FIELD_VALIDATORS = frozenset({"field_validator", "validator"})
_MODEL_VALIDATORS = frozenset({"model_validator", "root_validator"})


def _methods(model: ast.ClassDef) -> list:
    return [item for item in model.body if isinstance(item, FUNCTIONS)]


def _runs_before(call: ast.Call, validator: str) -> bool:
    options = {
        keyword.arg: getattr(keyword.value, "value", None) for keyword in call.keywords
    }
    if validator in {"validator", "root_validator"}:
        return options.get("pre") is True
    return options.get("mode") == "before"


def _can_replace(decorator: ast.AST, field: str) -> bool:
    """A validator that runs after the type check can return anything."""
    call = decorator if isinstance(decorator, ast.Call) else None
    name = dotted_name(call.func if call else decorator) or ""
    validator = name.rpartition(".")[2]
    if validator not in _FIELD_VALIDATORS | _MODEL_VALIDATORS:
        return False
    if call is None or validator in _MODEL_VALIDATORS:
        return call is None or not _runs_before(call, validator)
    fields = {getattr(argument, "value", "*") for argument in call.args}
    return not fields.isdisjoint({field, "*"}) and not _runs_before(call, validator)


class RequestModels:
    def __init__(self, annotations: CheckedAnnotations) -> None:
        self.annotations = annotations
        self.names = annotations.names

    def model(self, node: ast.AST, scope: ast.AST) -> ast.ClassDef | None:
        """The model class of this module an annotation names."""
        for _ in range(MAX_TYPE_DEPTH):
            wrapped = self.annotations.wrapped_type(node, scope)
            if wrapped is None:
                break
            node = wrapped
        if not isinstance(node, ast.Name):
            return None
        binding = self.names.single_binding(node.id, scope)
        is_model = isinstance(binding, ast.ClassDef) and self._classes(binding)
        return binding if is_model else None

    def field_kind(self, model: ast.ClassDef | None, path: list[str]) -> str | None:
        """What ``model.a.b`` holds for the path ``["a", "b"]``."""
        for position, name in enumerate(path, 1):
            annotation = self._annotation(model, name) if model is not None else None
            if annotation is None:
                return None
            if position == len(path):
                return self.annotations.kind(annotation, model)
            model = self.model(annotation, model)
        return None

    def _classes(self, model: ast.ClassDef) -> list[ast.ClassDef]:
        """The class and its bases of this module when they form a request model
        that keeps what validation produced; empty otherwise."""
        classes = [model]
        while len(classes) <= MAX_TYPE_DEPTH:
            current = classes[-1]
            if not self._is_plain(current):
                return []
            (base,) = current.bases
            if self.names.qualified(base, current) in _MODEL_BASES:
                return classes
            parent = self.names.single_binding(dotted_name(base) or "", current)
            if not isinstance(parent, ast.ClassDef):
                return []
            classes.append(parent)
        return []

    def _is_plain(self, model: ast.ClassDef) -> bool:
        return (
            len(model.bases) == 1
            and not model.keywords
            and not model.decorator_list
            and _MODEL_HOOKS.isdisjoint(method.name for method in _methods(model))
        )

    def _annotation(self, model: ast.ClassDef, name: str) -> ast.AST | None:
        classes = self._classes(model)
        if any(
            _can_replace(decorator, name)
            for owner in classes
            for method in _methods(owner)
            for decorator in method.decorator_list
        ):
            return None
        for owner in classes:
            for item in owner.body:
                if name in bound_names(item):
                    return None
                if isinstance(item, ast.AnnAssign) and dotted_name(item.target) == name:
                    return item.annotation
        return None
