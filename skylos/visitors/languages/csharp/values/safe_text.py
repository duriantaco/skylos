"""The text of an argument without the parts that cannot carry request data."""

from __future__ import annotations

from collections.abc import Iterator

from . import vocabulary
from .facts import NONE, PATH, Env, is_fixed
from .nodes import Node, access_path, binds_names, called_member, is_literal, receiver

_CHARACTER_TYPES = frozenset({"char", "Char", "System.Char"})
_LOGIC = frozenset({"&&", "||"})
Span = tuple[int, int]


class SafeText:
    def __init__(self, evaluator) -> None:
        self._evaluator = evaluator

    def path_text(self, node: Node, env: Env) -> str:
        """``node`` as written, without what is safe as a path."""
        start, end = node.start, node.end
        spans = self.spans(node, env, (start, end), PATH)
        return value_text(self._evaluator.source[start:end], start, spans)

    def spans(
        self, node: Node, env: Env, around: Span, accepted: str = ""
    ) -> list[Span]:
        """Largest parts of ``around`` that cannot carry request data. A rule
        that takes the whole range as a path also has an accepted fact."""
        if _is_outside(node, around) or is_literal(node):
            return []
        inside = around[0] <= node.start and node.end <= around[1]
        if inside and not binds_names(node):
            if self._is_safe(node, env, around, accepted):
                return [(node.start, node.end)]
            if _hides_origin(node):
                return []
        return [
            span
            for part, known in self._parts(node, env)
            for span in self.spans(part, known, around, accepted)
        ]

    def _is_safe(self, node: Node, env: Env, around: Span, accepted: str) -> bool:
        facts = self._evaluator.known(node, env)
        # A template stays readable: its text decides where a URL leads.
        if is_fixed(facts) and node.kind != "interpolated":
            return True
        return accepted in facts and self._is_whole(node, around)

    def _is_whole(self, node: Node, around: Span) -> bool:
        source = self._evaluator.source
        outside = source[around[0] : node.start] + source[node.end : around[1]]
        return not outside.strip(" \t\r\n;")

    def _parts(self, node: Node, env: Env) -> Iterator[tuple[Node, Env]]:
        if node.kind in {"switch", "ternary"}:
            yield node.parts[0], env
            yield from self._evaluator.checks.branches(node, env)
        elif node.kind == "binary" and node.text in _LOGIC:
            for part in node.parts:
                yield part, env
                env = self._evaluator.checks.refine(part, env, truth=node.text == "&&")
        elif node.kind == "lambda":
            hidden = {name: NONE for name in node.text.split(",") if name}
            yield node.parts[0], {**env, **hidden}
        else:
            # ``string.Format`` in a call says what is called; it is no value.
            called = node.kind == "call"
            parts = (*node.parts[0].parts, *node.parts[1:]) if called else node.parts
            for part in parts:
                yield part, env


def _is_outside(node: Node, around: Span) -> bool:
    return node.end <= around[0] or node.start >= around[1]


def _hides_origin(node: Node) -> bool:
    """A test in a lambda chooses among values this model knows nothing about,
    and a number turned into a character can be any character."""
    if node.kind == "cast":
        return node.text.removesuffix("?") in _CHARACTER_TYPES
    if called_member(node):
        return (
            called_member(node) in vocabulary.CHARACTER_METHODS
            or access_path(receiver(node)) in _CHARACTER_TYPES
        )
    return node.kind == "lambda"


def value_text(text: str, offset: int, spans: list[Span]) -> str:
    """The text with safe parts replaced by a number of the same length, so
    offsets, lines and the number of arguments stay as they are."""
    chars = list(text)
    for start, end in spans:
        for index in range(start - offset, end - offset):
            if chars[index] != "\n":
                chars[index] = " "
        chars[start - offset] = "0"
    return "".join(chars)
