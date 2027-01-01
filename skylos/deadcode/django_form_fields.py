"""Field instances collected by Django's DeclarativeFieldsMetaclass."""

from __future__ import annotations

import ast

from skylos.deadcode._reachability_bindings import bound_names

# BaseForm and BaseModelForm do not install the declarative metaclass.
_FORMS = {
    "django.forms.Form",
    "django.forms.forms.Form",
    "django.forms.ModelForm",
    "django.forms.models.ModelForm",
}
_FIELDS = {
    f"{module}.{field}"
    for module in ("django.forms", "django.forms.fields")
    for field in (
        "Field",
        "CharField",
        "IntegerField",
        "DateField",
        "TimeField",
        "DateTimeField",
        "DurationField",
        "RegexField",
        "EmailField",
        "FileField",
        "ImageField",
        "URLField",
        "BooleanField",
        "NullBooleanField",
        "ChoiceField",
        "MultipleChoiceField",
        "ComboField",
        "MultiValueField",
        "FloatField",
        "DecimalField",
        "SplitDateTimeField",
        "GenericIPAddressField",
        "FilePathField",
        "JSONField",
        "SlugField",
        "TypedChoiceField",
        "TypedMultipleChoiceField",
        "UUIDField",
    )
} | {
    f"{module}.{field}"
    for module in ("django.forms", "django.forms.models")
    for field in ("ModelChoiceField", "ModelMultipleChoiceField")
}


def _plain_subclass(model, expand, *, field):
    node = model.node
    if node.keywords:
        return False
    # typing.final returns the original class. Other decorators can replace it.
    if any(
        not isinstance(expr, (ast.Name, ast.Attribute))
        or expand(name, model.path) != "typing.final"
        for expr, (name, _) in zip(node.decorator_list, model.decorators)
    ):
        return False
    if any(not isinstance(base, (ast.Name, ast.Attribute)) for base in node.bases):
        return False
    # A custom allocator can return an object unrelated to the field type.
    return not field or "__new__" not in bound_names(node.body).counts


def _has_provider(key, providers, models, ancestors, expand):
    if key in providers:
        return True
    lineage = ancestors(key)
    if providers.isdisjoint(lineage):
        return False
    return all(
        _plain_subclass(models[base], expand, field=providers is _FIELDS)
        for base in lineage | {key}
        if base in models
    )


def _final_assignments(node):
    """Django reads the final class namespace before inheriting parent fields."""
    active = {}
    for statement in node.body:
        if isinstance(statement, ast.AnnAssign) and statement.value is None:
            continue
        names = bound_names([statement])
        if names.scope_writes:
            return {}
        active.update(dict.fromkeys(names.counts, statement))
    return active


def declared_form_fields(models, ancestors, expand):
    for key, model in models.items():
        if not _has_provider(key, _FORMS, models, ancestors, expand):
            continue
        active = _final_assignments(model.node)
        for member in model.members:
            if active.get(member.name) is not member.node:
                continue
            if not isinstance(getattr(member.node, "value", None), ast.Call):
                continue
            provider = expand(member.value_provider, model.path)
            if _has_provider(provider, _FIELDS, models, ancestors, expand):
                yield model.path, member.node.lineno, member.name
