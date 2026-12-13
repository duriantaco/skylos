"""What the Java flow analysis knows about a value."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable

from .text_kinds import KINDS


@dataclass(frozen=True)
class JavaTaint:
    """``fixed`` values are immutable and can only read as text the program
    chose itself: a constant, a number, a boolean, a UUID, a date or an enum
    name. A value that is neither tainted nor fixed has an unknown origin.

    ``request_number`` marks a fixed value that a request picked, such as a
    parsed number. It is harmless text, but it can still name a host
    (``http://2130706433/``), or become other text through a ``char`` cast.
    """

    tainted: bool = False
    xss_safe: bool = False
    fixed: bool = False
    request_number: bool = False

    @staticmethod
    def combine(values: Iterable["JavaTaint"]) -> "JavaTaint":
        tainted = [value for value in values if value.tainted]
        if not tainted:
            return JavaTaint()
        return JavaTaint(
            tainted=True, xss_safe=all(value.xss_safe for value in tainted)
        )

    @staticmethod
    def combine_text(values: Iterable["JavaTaint"]) -> "JavaTaint":
        """Facts of a value that consists of, or is one of, ``values``."""
        values = list(values)
        if values and all(value.fixed for value in values):
            return JavaTaint(
                fixed=True,
                request_number=any(value.request_number for value in values),
            )
        return JavaTaint.combine(values)

    @staticmethod
    def number_from(values: Iterable["JavaTaint"]) -> "JavaTaint":
        """Facts of a number or similar that was computed from ``values``."""
        return JavaTaint(fixed=True, request_number=any(map(_from_request, values)))

    def unfixed(self) -> "JavaTaint":
        return JavaTaint(self.tainted, self.xss_safe)

    def as_free_text(self) -> "JavaTaint":
        """Facts after a step that can turn a number into other characters."""
        return JavaTaint(tainted=_from_request(self))


def _from_request(value: JavaTaint) -> bool:
    return value.tainted or value.request_number


def _same_constants(left: dict, right: dict) -> dict:
    return {
        name: value
        for name, value in left.items()
        if name in right and right[name] == value and type(right[name]) is type(value)
    }


FIXED = JavaTaint(fixed=True)


def only_if_fixed(facts: JavaTaint) -> JavaTaint | None:
    """``None`` leaves a value that is not fixed to the taint analysis."""
    return facts if facts.fixed else None


# A mark says a tainted value was checked or encoded for one kind of sink.
MARKS = (
    "xss_safe_vars",
    "ldap_safe_vars",
    "normalized_path_vars",
    "guarded_path_vars",
    "guarded_url_vars",
    "guarded_redirect_vars",
    "fixed_host_vars",
    "host_prefix_vars",
    *KINDS,
)


@dataclass
class ValueSnapshot:
    """The facts about local values at one point of a method.

    A ``doubtful`` point lies on a branch that a constant rules out. The constant
    may be out of date, so the point can end a proof but adds no taint.
    """

    tainted: set[str]
    fixed: set[int]
    request_numbers: set[int]
    marks: dict[str, set[str]]
    constants: dict[str, int | bool | str] = field(default_factory=dict)
    doubtful: bool = False

    @classmethod
    def of(cls, state) -> "ValueSnapshot":
        return cls(
            set(state.tainted_vars),
            set(state.fixed_locals),
            set(state.request_numbers),
            {mark: set(getattr(state, mark)) for mark in MARKS},
            dict(state.constants),
            state.doubtful,
        )

    def restore(self, state) -> None:
        state.tainted_vars = set(self.tainted)
        state.fixed_locals = set(self.fixed)
        state.request_numbers = set(self.request_numbers)
        state.constants = dict(self.constants)
        for mark, names in self.marks.items():
            setattr(state, mark, set(names))
        state.doubtful = self.doubtful

    @staticmethod
    def join(snapshots: Iterable["ValueSnapshot"]) -> "ValueSnapshot":
        """Facts that hold whichever of the points execution came from."""
        snapshots = list(snapshots)
        joined, *others = [
            point for point in snapshots if not point.doubtful
        ] or snapshots
        for other in others:
            joined = ValueSnapshot(
                joined.tainted | other.tainted,
                joined.fixed,
                joined.request_numbers | other.request_numbers,
                {mark: joined._marked_with(other, mark) for mark in MARKS},
                _same_constants(joined.constants, other.constants),
                joined.doubtful,
            )
        fixed = set.intersection(*(point.fixed for point in snapshots))
        return replace(joined, fixed=fixed)

    def _marked_with(self, other: "ValueSnapshot", mark: str) -> set[str]:
        mine, theirs = self.marks[mark], other.marks[mark]
        if not mine and not theirs:
            return set()
        if mark == "host_prefix_vars":
            # An untainted value may be empty, and then what follows it in a
            # concatenation picks the host.
            return mine & theirs
        return {
            name
            for name in mine | theirs
            if (name in mine or name not in self.tainted)
            and (name in theirs or name not in other.tainted)
        }
