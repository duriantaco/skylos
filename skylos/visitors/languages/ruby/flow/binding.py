"""Replace the arguments of a summarised method by the values of one call."""

from __future__ import annotations

from dataclasses import replace

from .sinks import reaching
from .state import State
from .syntax import REST
from .text_calls import list_of
from .values import (
    HOST_OF,
    UNKNOWN,
    Proof,
    Received,
    Taint,
    Value,
    all_taints,
    element,
    join,
    received,
)

_REQUEST = frozenset({"cookies", "params", "request"})


class Binding:
    """``request`` is what a web framework hands to the code it calls."""

    def __init__(self, arguments: dict[str, Value], request=None):
        self.arguments = arguments
        self._request: dict[str, Value] = dict(request or {})
        self._state: State | None = None
        self._fields: Value | None = None

    def shares(self, state: State) -> None:
        """The method runs on the same object as its caller."""
        self._state = state.copy()

    def object_fields(self, receiver: Value) -> None:
        self._fields = receiver

    def source(self, source: Received) -> Value | None:
        """The value behind ``source`` at the call; None when it is not known."""
        found = self._root(source.name)
        place = source.name
        for key in source.path:
            if found is None:
                return None
            place = f"{place}[{key}]"
            proven = None if source.name in self.arguments else self._proven(place)
            found = proven or element(found, key)
        return found

    def _proven(self, place: str) -> Value | None:
        if self._state is None or not place.startswith("params["):
            return None
        return self._state.values.get(place)

    def _root(self, name: str) -> Value | None:
        if name in self.arguments:
            return self.arguments[name]
        if self._state is not None:
            known = self._state.values.get(name)
            if known is not None and (name.startswith("@") or name == "params"):
                return known
            if name in self._request:
                return self._request[name]
            return replace(received(name), kind=name if name in _REQUEST else "")
        if name.startswith("@") and self._fields is not None:
            return self._fields.field(name)
        return None

    def value(self, value: Value) -> Value:
        """``value`` of the method as the caller sees it."""
        whole = self._passed_through(value)
        if whole is not None:
            return replace(whole, kind=value.kind) if value.kind else whole
        return Value(
            taints=frozenset().union(*(self._taint(taint) for taint in value.taints)),
            known=value.known,
            literal=value.literal,
            truthy=value.truthy,
            kind=value.kind,
            fields=None
            if value.fields is None
            else tuple((name, self.value(part)) for name, part in value.fields),
            items=None
            if value.items is None
            else tuple(self.value(part) for part in value.items),
            head=None if value.head is None else self.value(value.head),
            hosted=value.hosted,
            place=self._place(value.place),
            when_true=self._proof(value.when_true),
            when_false=self._proof(value.when_false),
        )

    def _passed_through(self, value: Value) -> Value | None:
        """An argument that the method returns as it is."""
        if len(value.taints) != 1 or value.fields or value.items:
            return None
        (taint,) = value.taints
        if not isinstance(taint.source, Received) or taint != Taint(taint.source):
            return None
        return self.source(taint.source)

    def _taint(self, taint: Taint) -> frozenset[Taint]:
        if isinstance(taint.source, str):
            return frozenset({taint})
        given = self.source(taint.source)
        if given is None:
            return frozenset()
        return frozenset(
            Taint(
                part.source,
                part.cleared | taint.cleared,
                markup=taint.markup or (part.markup and not taint.text),
                text=part.text or taint.text,
            )
            for part in all_taints(given)
        )

    def taints(self, rule: str, taints: frozenset[Taint]) -> frozenset[Taint]:
        """Data that reaches a sink of the method in this call."""
        found = set()
        for taint in taints:
            bound_taints = self._taint(taint)
            if isinstance(taint.source, Received) and not taint.text:
                given = self.source(taint.source) or UNKNOWN
                if given.items is not None or given.kind in {"hash", "params"}:
                    continue
            found |= reaching(rule, Value(bound_taints))
        return frozenset(found)

    def _place(self, place: str) -> str:
        if not place or "~" in place:
            return ""
        base = place.removesuffix(HOST_OF)
        root, bracket, rest = base.partition("[")
        if root in self.arguments:
            outer = self.arguments[root].place
            return f"{outer}{bracket}{rest}{place[len(base) :]}" if outer else ""
        return place if self._state is not None else ""

    def _proof(self, proof: Proof) -> Proof:
        places = ((self._place(place), rules) for place, rules in proof)
        return tuple((place, rules) for place, rules in places if place)


def bound(method, defaults: dict[str, Value], arguments) -> Binding:
    """Match the arguments of a call with the parameters of ``method``."""
    matcher = _Matcher(method, defaults, arguments)
    return Binding(
        {parameter.name: matcher.value(parameter) for parameter in method.parameters}
    )


class _Matcher:
    def __init__(self, method, defaults: dict[str, Value], arguments):
        self.defaults = defaults
        self.positional = list(arguments.positional)
        self.named = dict(arguments.named)
        self.spread = join(arguments.rest) if arguments.rest else None
        self.used = 0
        kinds = {parameter.kind for parameter in method.parameters}
        if self.named and not {"keyword", "options", REST} & kinds:
            self.positional.append(options(self.named))
            self.named = {}

    def value(self, parameter) -> Value:
        if parameter.kind in {"rest", "options", REST}:
            return self._remaining(parameter.kind)
        if parameter.kind == "keyword":
            if parameter.name in self.named:
                return self.named.pop(parameter.name)
            return self._missing(parameter.name, parameter.name)
        if parameter.kind != "positional":
            return UNKNOWN
        if self.positional:
            return self.positional.pop(0)
        self.used += 1
        return self._missing(parameter.name, str(self.used - 1))

    def _missing(self, name: str, key: str) -> Value:
        if self.spread is not None:
            return element(self.spread, key)
        return self.defaults.get(name, UNKNOWN)

    def _remaining(self, kind: str) -> Value:
        if self.spread is not None:
            return self.spread
        values, self.positional = self.positional, []
        if kind == "rest":
            return list_of(values)
        if kind == "options":
            return options(self.named)
        return replace(
            options(self.named),
            taints=frozenset().union(
                *(all_taints(value) for value in (*values, *self.named.values()))
            ),
            items=tuple(values),
            kind="",
        )


def options(named: dict[str, Value]) -> Value:
    """Keyword arguments as the hash that a method receives."""
    return Value(
        frozenset().union(*(all_taints(value) for value in named.values())),
        known=all(value.known for value in named.values()),
        truthy=True,
        kind="hash",
        fields=tuple(named.items()),
    )
