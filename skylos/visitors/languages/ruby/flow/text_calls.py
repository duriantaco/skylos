"""How Ruby's own methods carry request data from a value to their result."""

from __future__ import annotations

import re
from dataclasses import replace

from .values import (
    HTML,
    KNOWN,
    Value,
    all_taints,
    as_text,
    concat,
    element,
    literal,
)

# The result holds the same characters, so a check of it covers the original.
_SAME_TEXT = frozenset(
    """b capitalize chomp clone downcase dup encode force_encoding freeze itself lstrip
    presence rstrip scrub squish strip swapcase symbolize_keys to_h to_param to_s
    to_str to_sym to_unsafe_h unicode_normalize upcase with_indifferent_access
    deep_symbolize_keys stringify_keys""".split()
)
_KEEPS_DATA = frozenset(
    """camelcase camelize chop classify dasherize humanize pluralize reverse singularize
    tableize titleize truncate underscore original_filename read tempfile host
    hostname query""".split()
)
_ELEMENTS = frozenset(
    """chars compact entries filter first flatten keys last lines min max pop rotate
    sample shift shuffle sort split take to_a to_set uniq values""".split()
)
_PARAMETER_COPIES = frozenset({"deep_dup", "except", "slice"})
# Only a set of parameters has these; a text given instead raises.
_PARAMETER_SETS = frozenset(
    {"permit", "permit!", "to_h", "to_unsafe_h", "to_unsafe_hash"}
)
_LOOKUPS = frozenset({"[]", "delete", "expect", "fetch", "require", "dig"})
_DIRECTIVE = re.compile(
    r"%(?:(?P<escape>%)|(?:\d+\$)?[-+ 0#]*(?:<(?P<named>\w+)>)?[-+ 0#]*[\d.*]*"
    r"(?:<(?P<late>\w+)>)?(?P<type>[a-zA-Z])|\{(?P<plain>\w+)\})"
)
_NUMBER_TYPES = frozenset("diufeEgGxXobBaA")


def keeps_text(name: str) -> bool:
    return name in _SAME_TEXT


def text_result(name: str, receiver: Value, arguments: list[Value]) -> Value | None:
    """The result of a string or array method, or None when it is not known."""
    if name in _SAME_TEXT:
        return receiver
    if name in _KEEPS_DATA:
        return replace(as_text(receiver), literal=None, hosted=False)
    if name == "html_safe":
        return _marked_safe(receiver)
    if name == "join":
        return joined(receiver, arguments[0] if arguments else literal(""))
    if name in {"+", "concat"}:
        return added(receiver, arguments)
    if name in _ELEMENTS:
        return _elements(name, receiver)
    return None


def _marked_safe(receiver: Value) -> Value:
    marked = frozenset(
        replace(taint, markup=HTML not in taint.cleared)
        for taint in all_taints(receiver)
    )
    return replace(receiver, taints=marked)


def joined(receiver: Value, separator: Value) -> Value:
    if receiver.items is None:
        return concat([element(receiver, None)])
    parts = []
    for item in receiver.items:
        parts += [separator, item] if parts else [item]
    return concat(parts)


def added(receiver: Value, arguments: list[Value]) -> Value:
    if receiver.kind != "list":
        return concat([receiver, *arguments])
    if receiver.items is not None and all(arg.items is not None for arg in arguments):
        items = [*receiver.items, *(item for arg in arguments for item in arg.items)]
        return list_of(items)
    return Value(
        taints=frozenset().union(*(all_taints(v) for v in (receiver, *arguments))),
        truthy=True,
        kind="list",
        head=receiver.first(),
    )


def list_of(items: list[Value]) -> Value:
    return Value(
        taints=frozenset().union(*(all_taints(item) for item in items)),
        known=all(item.known for item in items),
        truthy=True,
        kind="list",
        items=tuple(items),
    )


def _elements(name: str, receiver: Value) -> Value:
    if name in {"first", "shift"} and receiver.items:
        return receiver.items[0]
    if name in {"last", "pop"} and receiver.items:
        return receiver.items[-1]
    return replace(element(receiver, None), literal=None)


def lookup(name: str, receiver: Value, keys: list[str | None]) -> Value | None:
    """``params.fetch(:a)`` and similar ways to read one element."""
    if name not in _LOOKUPS or not keys:
        return None
    found = receiver
    for key in keys if name == "dig" else keys[:1]:
        found = element(found, key)
    return found


def copied_parameters(name: str, receiver: Value) -> Value | None:
    """``params.permit(:a)`` and similar parts of the same parameters."""
    if not all_taints(receiver):
        return None
    if name in _PARAMETER_SETS:
        return receiver if receiver.kind == "hash" else replace(receiver, kind="params")
    return receiver if name in _PARAMETER_COPIES else None


def formatted(template: Value, arguments: Value) -> Value:
    """``format(template, arguments)``; ``%d`` writes nothing but a number."""
    if template.literal is None:
        return concat([template, arguments])
    if arguments.items is None and arguments.fields is None:
        arguments = list_of([arguments])
    parts, end, position = [], 0, 0
    for directive in _DIRECTIVE.finditer(template.literal):
        parts.append(literal(template.literal[end : directive.start()]))
        end = directive.end()
        name = directive["named"] or directive["late"] or directive["plain"]
        parts.append(_written(directive, arguments, name or str(position)))
        position += not (name or directive["escape"])
    return concat([*parts, literal(template.literal[end:])])


def _written(directive: re.Match, arguments: Value, key: str) -> Value:
    if directive["escape"]:
        return literal("%")
    if directive["type"] in _NUMBER_TYPES:
        return KNOWN
    return element(arguments, key)
