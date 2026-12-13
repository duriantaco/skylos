"""The names a function binds through its parameters."""

from __future__ import annotations

from dataclasses import dataclass

from .member_lookup import node_text

_IDENT = "identifier"
_DEFAULTED = frozenset({"assignment_pattern", "object_assignment_pattern"})


@dataclass(frozen=True, slots=True)
class ParameterSeed:
    index: int
    field: str | None
    name: str
    is_request: bool = False


def _bound_name(pattern):
    """The name a parameter or field pattern binds, without its default."""
    if pattern is not None and pattern.type in _DEFAULTED:
        pattern = pattern.child_by_field_name("left")
    return pattern


def _object_pattern_seeds(pattern, index: int, source: bytes):
    for prop in pattern.named_children:
        bound = _bound_name(prop)
        if bound is not None and bound.type == "shorthand_property_identifier_pattern":
            yield ParameterSeed(index, node_text(source, bound), node_text(source, bound))
        elif prop.type == "pair_pattern":
            key = prop.child_by_field_name("key")
            value = _bound_name(prop.child_by_field_name("value"))
            if key is not None and value is not None and value.type == _IDENT:
                yield ParameterSeed(index, node_text(source, key), node_text(source, value))


def parameter_seeds(fn_node, source: bytes):
    """Names the parameters bind, including one level of destructuring."""
    single = fn_node.child_by_field_name("parameter")
    params = fn_node.child_by_field_name("parameters")
    nodes = [single] if single is not None else getattr(params, "named_children", ())
    nodes = [child for child in nodes if child.type != "comment"]
    for index, child in enumerate(nodes):
        typed = child.type in {"required_parameter", "optional_parameter"}
        pattern = _bound_name(child.child_by_field_name("pattern") if typed else child)
        if pattern is None:
            continue
        if pattern.type == _IDENT:
            yield ParameterSeed(index, None, node_text(source, pattern))
        elif pattern.type == "object_pattern":
            yield from _object_pattern_seeds(pattern, index, source)
