"""Every place C# code names a type.

``catch (QueueError)``, ``item is Circle``, ``case Circle:``, ``where T : Shape``
and ``new Circle[3]`` all use the type. Listing such positions one by one always
leaves some out, so any identifier that can be a type counts as a mention, and
the positions that only *declare* or *select* a name are excluded instead.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

_IDENTIFIER_RE = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
_MEMBER_ACCESS_RE = re.compile(r"(?:\.|->)\s*$")
_LAST_WORD_RE = re.compile(r"(\w+)\s*$")
_DECLARED_NAME_END_RE = re.compile(r"\s*(?:[;,{)(]|=)")
_RECEIVER_RE = re.compile(r"\s*[?!]?\.")
_INITIALIZED_MEMBER_RE = re.compile(r"\s*=(?![=>])")
_CALL_RE = re.compile(r"\s*\(")
_NAMED_ARGUMENT_RE = re.compile(r"\s*:(?!:)")

# Words after which a name is a type or a value and never a new declaration.
_BEFORE_A_USE = frozenset(
    """
    abstract and as async await by case catch checked const delegate do else equals
    event explicit extern fixed foreach from goto if implicit in internal is let lock
    new not on operator or orderby out override params partial private protected public
    readonly ref required return scoped sealed select sizeof stackalloc static struct
    switch this throw typeof unchecked unsafe using var virtual volatile when where
    while with yield
    """.split()
)
# ``new Circle(1)`` and the patterns ``is Circle(var r)``, ``case Circle(1):``.
_BEFORE_A_PATTERN = frozenset({"new", "is", "case", "or", "and", "not"})
KEYWORDS = _BEFORE_A_USE | frozenset(
    """
    add base bool break byte char class continue decimal default double dynamic enum
    false finally float for get global group init int interface into join long namespace
    nameof null object record remove sbyte set short string true try uint ulong ushort
    value void
    """.split()
)


def type_mentions(
    masked: str,
    *,
    is_declaration: Callable[[int], bool],
    is_enumerator: Callable[[int], bool],
    is_value: Callable[..., bool],
) -> Iterator[tuple[str, int]]:
    """``(name, offset)`` of each identifier that can name a type."""
    for token in _IDENTIFIER_RE.finditer(masked):
        name, start = token.group(), token.start()
        if name in KEYWORDS or is_declaration(start):
            continue
        before = masked[max(0, start - 80) : start]
        if (
            _MEMBER_ACCESS_RE.search(before)
            or _declares_a_member(before, masked, token.end())
            or _selects_a_member(before, masked, token.end())
            or is_enumerator(start)
            or is_value(
                name,
                start,
                receiver=bool(_RECEIVER_RE.match(masked, token.end())),
            )
        ):
            continue
        yield name, start


def _declares_a_member(before: str, masked: str, end: int) -> bool:
    """``Circle`` in ``Shape Circle;``: the word before it is the type."""
    if not _DECLARED_NAME_END_RE.match(masked, end):
        return False
    word = _LAST_WORD_RE.search(before)
    if word is not None:
        return word.group(1) not in _BEFORE_A_USE
    return before.rstrip().endswith((">", "]", "?", "*"))


def _selects_a_member(before: str, masked: str, end: int) -> bool:
    """``Circle = 1`` in an initializer, ``Circle: 1`` and the call ``Circle()``."""
    if _INITIALIZED_MEMBER_RE.match(masked, end):
        return True
    if _CALL_RE.match(masked, end):
        word = _LAST_WORD_RE.search(before)
        if word is not None:
            return word.group(1) not in _BEFORE_A_PATTERN
        return not before.rstrip().endswith(("{", ",", "["))
    return before.rstrip().endswith(("(", ",")) and bool(
        _NAMED_ARGUMENT_RE.match(masked, end)
    )
