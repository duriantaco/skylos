"""Values of the variables at one point of a Ruby method."""

from __future__ import annotations

from collections.abc import Iterable

from .values import HOST_OF, NIL, URL_RULES, Proof, Value, clear, join, received


def is_place(name: str) -> bool:
    """Whether ``name`` is an element such as ``params[sort]``."""
    return "[" in name


def _before(name: str) -> Value | None:
    """A variable that one path never set; None for an unread element."""
    if is_place(name):
        return None
    return received(name) if name.startswith("@") else NIL


def _by_address(proof: Proof) -> dict[str, frozenset[str]]:
    """The proofs by place; a checked host makes its address safe to open."""
    found: dict[str, frozenset[str]] = {}
    for place, rules in proof:
        if place.endswith(HOST_OF):
            place, rules = place.removesuffix(HOST_OF), URL_RULES
        found[place] = found.get(place, frozenset()) | rules
    return found


class State:
    """``live`` is false after a return, raise or similar exit."""

    __slots__ = ("live", "values")

    def __init__(self, values: dict[str, Value] | None = None, live: bool = True):
        self.values = dict(values or {})
        self.live = live

    def copy(self) -> State:
        return State(self.values, self.live)

    def become(self, states: Iterable[State]) -> None:
        """Continue from whichever of ``states`` was reached."""
        reached = [state for state in states if state.live]
        self.live = bool(reached)
        if not reached:
            return
        names = dict.fromkeys(name for state in reached for name in state.values)
        merged = {}
        for name in names:
            values = [state.values.get(name, _before(name)) for state in reached]
            if None not in values:
                merged[name] = join(values)
        self.values = merged

    def prove(self, proof: Proof) -> None:
        rules_by_place = _by_address(proof)
        if not rules_by_place:
            return
        for name, value in self.values.items():
            rules = rules_by_place.get(value.place)
            if rules:
                self.values[name] = clear(value, rules)

    def forget_places(self, start: int, end: int) -> None:
        """A new round of a loop assigns its variables again."""
        for name, value in self.values.items():
            position = value.place.partition("~")[2].partition("[")[0]
            if position.isdigit() and start <= int(position) < end:
                self.values[name] = value.plain()
