"""Splits a simple C# statement into its variables and expressions."""

from __future__ import annotations

from dataclasses import dataclass

from .nodes import Node
from .parser import Expressions
from .tokens import KEYWORDS

_DECLARED_NEXT = frozenset({"=", ";", ","})
_LEADING_WORDS = frozenset({"const", "return", "throw", "using", "yield"})


@dataclass(frozen=True)
class Item:
    """One variable or expression of a statement, as a range of tokens."""

    first: int
    last: int
    node: Node | None
    name: str = ""
    type: str = ""


def statement_items(source: Expressions, first: int, last: int) -> list[Item]:
    tokens = source.tokens
    start = first
    if [token.text for token in tokens[first : first + 2]] == ["await", "using"]:
        start += 2
    while start < last and tokens[start].text in _LEADING_WORDS:
        start += 1
    if start >= last:
        return [Item(first, last, None)]
    name = source.type_end(start, last)
    if tokens[start].text != "await" and _is_declared(source, name, start, last):
        return _variables(source, start, name, last) or [Item(first, last, None)]
    return [Item(first, last, source.parse_tokens(start, last))]


def _is_declared(source: Expressions, name: int, start: int, last: int) -> bool:
    tokens = source.tokens
    return (
        start < name < last
        and tokens[name].kind == "id"
        and tokens[name].text not in KEYWORDS
        and (name + 1 == last or tokens[name + 1].text in _DECLARED_NEXT)
    )


def _variables(source: Expressions, start: int, index: int, last: int) -> list[Item]:
    tokens = source.tokens
    kind = "".join(token.text for token in tokens[start:index])
    items = []
    while index < last:
        name, node, end = index, None, index + 1
        if end < last and tokens[end].text == "=":
            node, end = source.initial_value(end + 1, last)
            if node is None:
                return []
        items.append(
            Item(name, end, node, tokens[name].text, "" if kind == "var" else kind)
        )
        if end < last and tokens[end].text != ",":
            return []
        index = end + 1
    return items
