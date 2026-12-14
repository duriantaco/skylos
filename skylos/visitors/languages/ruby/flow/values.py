"""What is known about one Ruby value: whose data it holds and what was proven."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace

EVERY_RULE = "*"
# Added to the rules of a check whose code was not read.
UNREAD_CHECK = "?"
SQL = "SKY-D211"
COMMAND = "SKY-D212"
REQUEST_FORGERY = "SKY-D216"
HTML = "SKY-D226"
REDIRECT = "SKY-D230"
CLASS_LOOKUP = "SKY-D357"
OBJECTS = "SKY-D204"
YAML_OBJECTS = "SKY-D206"
URL_RULES = frozenset({REQUEST_FORGERY, REDIRECT})
# The place of the host of an address that itself has a place.
HOST_OF = "@host"

UNKNOWN_TEXT = "\0"
ANY_ELEMENT = "*"
_MAX_PATH = 4
_AUTHORITY_END = re.compile(r"[/?#]")


@dataclass(frozen=True)
class Received:
    """Data that a method was given: an argument or an instance variable."""

    name: str
    path: tuple[str, ...] = ()


@dataclass(frozen=True)
class Taint:
    source: str | Received
    cleared: frozenset[str] = frozenset()
    markup: bool = False
    text: bool = False


Proof = tuple[tuple[str, frozenset[str]], ...]


@dataclass(frozen=True)
class Value:
    """``known`` means that each part was traced to the program text or the
    request; ``head`` is the first element of a list of unknown length."""

    taints: frozenset[Taint] = frozenset()
    known: bool = False
    literal: str | None = None
    truthy: bool | None = None
    kind: str = ""
    fields: tuple[tuple[str, Value], ...] | None = None
    items: tuple[Value, ...] | None = None
    head: Value | None = None
    hosted: bool = False
    place: str = ""
    when_true: Proof = ()
    when_false: Proof = ()

    def field(self, key: str) -> Value | None:
        return next((value for name, value in self.fields or () if name == key), None)

    @property
    def fixed(self) -> bool:
        return self.literal is not None

    def first(self) -> Value | None:
        return self.items[0] if self.items else self.head

    def plain(self) -> Value:
        """The same data without its place or proofs."""
        return replace(self, place="", when_true=(), when_false=())


UNKNOWN = Value()
KNOWN = Value(known=True)
NIL = Value(known=True, truthy=False, kind="nil")


def literal(text: str, kind: str = "") -> Value:
    return Value(
        known=True, literal=text, truthy=True, kind=kind, hosted=fixes_host(text)
    )


def request_data(source: str, kind: str = "", place: str = "") -> Value:
    return Value(frozenset({Taint(source)}), known=True, kind=kind, place=place)


def received(name: str) -> Value:
    return Value(frozenset({Taint(Received(name))}), place=name)


def fixes_host(text: str) -> bool:
    """Whether data after ``text`` can no longer choose the host of a URL."""
    scheme, separator, authority = text.partition("://")
    if separator:
        return UNKNOWN_TEXT in authority or bool(_AUTHORITY_END.search(authority))
    if scheme.startswith("//"):
        return bool(_AUTHORITY_END.search(scheme[2:]))
    return scheme.startswith("/") or UNKNOWN_TEXT in scheme


def clear(value: Value, rules: Iterable[str]) -> Value:
    """``value`` after a check or conversion that makes it safe for ``rules``."""
    rules = frozenset(rules)
    if EVERY_RULE in rules:
        taints = frozenset()
    else:
        taints = frozenset(
            replace(taint, cleared=taint.cleared | rules) for taint in value.taints
        )
    fields = value.fields
    if fields is not None:
        fields = tuple((name, clear(field, rules)) for name, field in fields)
    items = value.items
    if items is not None:
        items = tuple(clear(item, rules) for item in items)
    head = None if value.head is None else clear(value.head, rules)
    known = value.known
    if EVERY_RULE in rules:
        known = UNREAD_CHECK not in rules
    return replace(
        value, taints=taints, known=known, fields=fields, items=items, head=head
    )


def as_text(value: Value) -> Value:
    return replace(
        value,
        taints=frozenset(
            replace(taint, text=True, markup=False) for taint in value.taints
        ),
    )


def concat(parts: Iterable[Value]) -> Value:
    """The string made of ``parts`` in order."""
    parts = list(parts)
    before, hosted = "", False
    taints: set[Taint] = set()
    for part in parts:
        if hosted or fixes_host(before):
            part = clear(part, URL_RULES)
        taints |= as_text(part).taints
        hosted = hosted or (not before and part.hosted)
        before += UNKNOWN_TEXT if part.literal is None else part.literal
    whole = Value(
        taints=frozenset(taints),
        known=_every(parts, "known"),
        literal=before if _every(parts, "fixed") else None,
        truthy=True,
        hosted=hosted or fixes_host(before),
    )
    # A name with a part of the program's own can only be a class meant for it.
    return clear(whole, {CLASS_LOOKUP}) if re.search("[A-Za-z]", before) else whole


def _every(values: Iterable[Value], attribute: str) -> bool:
    return all(getattr(value, attribute) for value in values)


def all_taints(value: Value) -> frozenset[Taint]:
    """Data anywhere in ``value``, also in its elements."""
    found = set(value.taints)
    for part in (*(value.items or ()), *(field for _, field in value.fields or ())):
        found |= all_taints(part)
    return frozenset(found)


def _part_of(taint: Taint, key: str) -> Taint:
    source = taint.source
    if isinstance(source, str) or taint.text or len(source.path) >= _MAX_PATH:
        return taint
    return replace(taint, source=Received(source.name, (*source.path, key)))


def _field_of(value: Value, key: str) -> Value:
    found = value.field(key) or NIL
    if found.place or not value.place:
        return found
    return replace(found, place=f"{value.place}[{key}]")


def element(value: Value, key: str | None) -> Value:
    """``value[key]``; without a key, any element."""
    if key is not None:
        if value.items is not None and key.lstrip("-").isdigit():
            inside = -len(value.items) <= int(key) < len(value.items)
            return value.items[int(key)] if inside else NIL
        if value.fields is not None:
            return _field_of(value, key)
    return Value(
        frozenset(_part_of(taint, key or ANY_ELEMENT) for taint in all_taints(value)),
        known=value.known,
        place="" if key is None else _place_in(value, key),
    )


def _place_in(value: Value, key: str) -> str:
    return f"{value.place}[{key}]" if value.place else ""


def _common(values: list[Value], attribute: str, default=None):
    """What every value has for ``attribute``, or ``default``."""
    found = {getattr(value, attribute) for value in values}
    return found.pop() if len(found) == 1 else default


def _join_fields(values: list[Value]):
    if any(value.fields is None for value in values):
        return None
    names = dict.fromkeys(name for value in values for name, _ in value.fields)
    return tuple(
        (name, join([value.field(name) or NIL for value in values])) for name in names
    )


def _join_items(values: list[Value]):
    if any(value.items is None for value in values):
        return None
    if len({len(value.items) for value in values}) != 1:
        return None
    return tuple(join(column) for column in zip(*(value.items for value in values)))


def _join_heads(values: list[Value]) -> Value | None:
    heads = [value.first() for value in values]
    return None if None in heads else join(heads).plain()


def join(values: Iterable[Value]) -> Value:
    """A value that is one of ``values``."""
    values = list(dict.fromkeys(values))
    if not values:
        return UNKNOWN
    if len(values) == 1:
        return values[0]
    objects = [value for value in values if value.kind != "nil"] or values
    return Value(
        taints=frozenset().union(*map(all_taints, values)),
        known=_every(values, "known"),
        literal=_common(values, "literal"),
        truthy=_common(values, "truthy"),
        kind=_common(objects, "kind", ""),
        fields=_join_fields(objects),
        items=_join_items(objects),
        head=_join_heads(objects),
        hosted=_every(values, "hosted"),
        place=_common(values, "place", ""),
    )


def both(left: Proof, right: Proof) -> Proof:
    """What holds when both proofs hold."""
    merged = dict(left)
    for place, rules in right:
        merged[place] = merged.get(place, frozenset()) | rules
    return tuple(sorted(merged.items(), key=lambda entry: entry[0]))


def either(left: Proof, right: Proof) -> Proof:
    """What holds when only one of the proofs is sure to hold."""
    other = dict(right)
    common = []
    for place, rules in left:
        if place not in other:
            continue
        if EVERY_RULE in rules:
            shared = other[place]
        elif EVERY_RULE in other[place]:
            shared = rules
        else:
            shared = rules & other[place]
        if shared:
            common.append((place, shared))
    return tuple(common)
