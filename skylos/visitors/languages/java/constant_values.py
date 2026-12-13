"""Evaluate Java operators on constants. Anything that could come out different
at run time, such as a wrapped ``int`` or ``==`` on strings, is ``None``."""

from __future__ import annotations

import operator

Constant = int | bool | str

_MAX_INT = (1 << 31) - 1


class JavaChar(str):
    """A ``char``, which adds up as a number unless a string is involved."""


def apply_operator(
    left: Constant | None, symbol: str, right: Constant | None
) -> Constant | None:
    if left is None or right is None:
        return None
    if symbol == "+" and str in {type(left), type(right)}:
        return _as_text(left) + _as_text(right)
    operate = _OPERATORS.get((type(left), symbol))
    if operate is None or type(left) is not type(right):
        return None
    result = operate(left, right)
    return None if result is None or abs(result) > _MAX_INT else result


def _as_text(value: Constant) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def _divide(left: int, right: int) -> int | None:
    """Java rounds toward zero, Python rounds down."""
    if not right:
        return None
    quotient = abs(left) // abs(right)
    return quotient if (left < 0) == (right < 0) else -quotient


def _remainder(left: int, right: int) -> int | None:
    quotient = _divide(left, right)
    return None if quotient is None else left - quotient * right


_COMPARISONS = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "==": operator.eq,
    "!=": operator.ne,
}
_OPERATORS = {
    **{
        (kind, symbol): compare
        for kind in (int, bool, JavaChar)
        for symbol, compare in _COMPARISONS.items()
    },
    (bool, "&&"): operator.and_,
    (bool, "||"): operator.or_,
    (int, "+"): operator.add,
    (int, "-"): operator.sub,
    (int, "*"): operator.mul,
    (int, "/"): _divide,
    (int, "%"): _remainder,
}
