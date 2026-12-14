"""Find the declared type of a value that ``form.getAge()`` or ``form.age()`` reads."""

from __future__ import annotations

import re

from .members import annotation_name, annotations, methods_of, reader

_GETTERS = ("get", "is")
_GENERATES_GETTERS = frozenset({"Data", "Getter", "Value"})


def accessor_type(declaration, source: bytes, name: str) -> str:
    """The type as it is written, or ``""`` if nothing in ``declaration`` proves it."""
    text = reader(source)
    declared = [
        method
        for method in methods_of(declaration)
        if text(method.child_by_field_name("name")) == name
        and not method.child_by_field_name("parameters").named_children
    ]
    if declared:
        return text(declared[0].child_by_field_name("type"))
    if declaration.type == "record_declaration":
        return _component_type(declaration, text, name)
    return _generated_getter_type(declaration, source, name)


def declares_name(declaration, source: bytes, name: str) -> bool:
    """Whether ``name`` may mean something else than ``java.lang`` in this file."""
    parameters = declaration.child_by_field_name("type_parameters")
    is_parameter = parameters is not None and name in reader(source)(parameters)
    other = rf"\b(class|enum|interface|record)\s+{name}\b|\.\s*{name}\s*;"
    return is_parameter or re.search(other.encode("utf-8"), source) is not None


def _component_type(declaration, text, name: str) -> str:
    for component in declaration.child_by_field_name("parameters").named_children:
        if component.type == "formal_parameter":
            if text(component.child_by_field_name("name")) == name:
                return text(component.child_by_field_name("type"))
    return ""


def _generated_getter_type(declaration, source: bytes, name: str) -> str:
    """Lombok writes ``getAge()`` for the field ``age``. Without Lombok a getter
    that the class does not declare is an inherited one, of any type."""
    prefix = next((start for start in _GETTERS if name.startswith(start)), "")
    if not prefix or b"lombok" not in source:
        return ""
    text = reader(source)
    rest = name.removeprefix(prefix)
    field = _field(declaration, text, rest[:1].lower() + rest[1:])
    if field is None or not _has_getter(declaration, field, text):
        return ""
    return text(field.child_by_field_name("type"))


def _field(declaration, text, name: str):
    body = declaration.child_by_field_name("body")
    for member in body.named_children if body is not None else []:
        names = [
            text(declarator.child_by_field_name("name"))
            for declarator in member.children_by_field_name("declarator")
        ]
        if member.type == "field_declaration" and name in names:
            return member
    return None


def _has_getter(declaration, member, text) -> bool:
    """``@Getter(AccessLevel.NONE)`` on a field turns its getter off."""
    own = [
        node for node in annotations(member) if annotation_name(node, text) == "Getter"
    ]
    if own:
        return own[0].type == "marker_annotation"
    names = {annotation_name(node, text) for node in annotations(declaration)}
    return bool(names & _GENERATES_GETTERS)
