"""Read the parts of a Java class: modifiers, annotations and methods."""

from __future__ import annotations

CLASSES = frozenset({"class_declaration", "enum_declaration", "record_declaration"})
_BODIES = frozenset(
    {
        "annotation_type_body",
        "class_body",
        "enum_body",
        "enum_body_declarations",
        "interface_body",
    }
)


def enclosing_type(member):
    """The type that ``member`` belongs to, or the node around a local class."""
    owner = member.parent
    while owner is not None and owner.type in _BODIES:
        owner = owner.parent
    return owner


def modifiers(declaration) -> set[str]:
    return {
        child.type
        for node in declaration.children
        if node.type == "modifiers"
        for child in node.children
    }


def annotations(declaration) -> list:
    return [
        child
        for node in declaration.children
        if node.type == "modifiers"
        for child in node.children
        if child.type in {"annotation", "marker_annotation"}
    ]


def annotation_name(annotation, text) -> str:
    """``Bean`` for ``@Bean`` and ``@org.springframework.context.annotation.Bean``."""
    return text(annotation.child_by_field_name("name")).rpartition(".")[2]


def methods_of(owner) -> list:
    body = owner.child_by_field_name("body")
    members = list(body.named_children) if body is not None else []
    for member in members:
        # The members of an enum follow its constants.
        if member.type == "enum_body_declarations":
            members.extend(member.named_children)
    return [member for member in members if member.type == "method_declaration"]


def has_native_method(owner) -> bool:
    """Native code can name any field and call any method of such a class."""
    return any("native" in modifiers(method) for method in methods_of(owner))


def reader(source: bytes):
    """Read the text of nodes that belong to ``source``."""
    return lambda node: source[node.start_byte : node.end_byte].decode(
        "utf-8", "replace"
    )
