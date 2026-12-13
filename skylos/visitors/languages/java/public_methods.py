"""Public methods of one file that only a call could run.

A framework, a serializer or an expression language also runs public methods,
by a convention this module knows: an annotation, a base type, or the name of a
bean property. What is left is a candidate. Whether code outside the project
can call it is for ``reachability`` to decide.
"""

from __future__ import annotations

import re

from .annotations import FIELDLESS_ANNOTATIONS, INERT_CLASS_ANNOTATIONS
from .members import (
    CLASSES,
    annotation_name,
    annotations,
    enclosing_type,
    has_native_method,
    modifiers,
)

# The class can be named by code outside its package.
VISIBLE = "visible"
HIDDEN = "hidden"
_BASE_TYPES = frozenset({"super_interfaces", "superclass"})
_PROPERTY = re.compile(r"(?:get|is|set|with)[A-Z_]")
# Converters, agents and ``@Bean`` objects get these called by name.
_CONVENTIONS = frozenset(
    """
    afterMarshal afterUnmarshal agentmain beforeMarshal beforeUnmarshal close from
    fromString of premain provider shutdown valueOf
    """.split()
)
_CALLER_FREE_ANNOTATIONS = INERT_CLASS_ANNOTATIONS | FIELDLESS_ANNOTATIONS


def public_method_reach(method, text) -> str | None:
    """How far the class of a public method can be seen.

    ``None`` if the method is not public or something else than a call runs it.
    """
    owner = enclosing_type(method)
    if not _is_ordinary(method, text) or not _stands_alone(owner):
        return None
    owners = []
    while owner.parent is not None:
        owners.append(owner)
        owner = enclosing_type(owner)
    if not all(node.type in CLASSES and _is_plain(node, text) for node in owners):
        return None
    is_visible = all(modifiers(node) & {"protected", "public"} for node in owners)
    return VISIBLE if is_visible else HIDDEN


def _is_ordinary(method, text) -> bool:
    """Whether this is a public method with code and no name that a framework
    or the platform looks for."""
    name = text(method.child_by_field_name("name"))
    return (
        "public" in modifiers(method)
        and method.child_by_field_name("body") is not None
        and name not in _CONVENTIONS
        and _PROPERTY.match(name) is None
    )


def _stands_alone(owner) -> bool:
    """Whether neither a base type nor native code can call into ``owner``."""
    has_base = any(child.type in _BASE_TYPES for child in owner.children)
    return not has_base and not has_native_method(owner)


def _is_plain(owner, text) -> bool:
    return all(
        annotation_name(node, text) in _CALLER_FREE_ANNOTATIONS
        for node in annotations(owner)
    )
