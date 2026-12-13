"""Lists that PHP builds by giving each item to a function."""

from __future__ import annotations

from collections.abc import Callable

from ._facts import State, Syntax

_DIGIT_CHECKS = frozenset(
    {
        "ctype_digit",
        "ctype_alnum",
        "ctype_alpha",
        "ctype_xdigit",
        "is_numeric",
        "is_int",
    }
)
_CALLBACKS = frozenset({"arrow_function", "anonymous_function"})


class Callbacks:
    """Answers True or False for a list it knows, None for any other."""

    def __init__(
        self, syntax: Syntax, is_tainted: Callable, name_clears: Callable
    ) -> None:
        self.syntax = syntax
        self.is_tainted = is_tainted
        self.name_clears = name_clears

    def mapped(self, node, state: State, context: str) -> bool | None:
        arguments = self.syntax.arguments(node)
        if len(arguments) != 2:
            return None
        callback, items = self.syntax.unwrap(arguments[0]), arguments[1]
        if not self.is_tainted(items, state, context):
            return None if callback.type in _CALLBACKS else False
        name = self._named_callback(callback)
        if name is not None:
            return not self.name_clears(name, [], context)
        result = _only_result(callback) if callback.type in _CALLBACKS else None
        if result is None:
            return True
        inner = {**state, **{item: {context} for item in self._parameters(callback)}}
        return self.is_tainted(result, inner, context)

    def filtered(self, node, state: State, context: str) -> bool | None:
        arguments = self.syntax.arguments(node)
        if len(arguments) != 2:
            return None
        name = self._named_callback(self.syntax.unwrap(arguments[1]))
        return False if name in _DIGIT_CHECKS else None

    def _named_callback(self, node) -> str | None:
        """``intval`` for ``'intval'`` and for ``intval(...)``."""
        name = self.syntax.literal_text(node)
        if name is not None:
            return name.lstrip("\\").casefold()
        arguments = node.child_by_field_name("arguments")
        if arguments is not None and self.syntax.plain(arguments) == "(...)":
            return self.syntax.function(node) or None
        return None

    def _parameters(self, callback) -> list[str]:
        parameters = callback.child_by_field_name("parameters")
        names = [
            item.child_by_field_name("name")
            for item in (parameters.named_children if parameters else [])
        ]
        return [self.syntax.key(name)[1:] for name in names if name is not None]


def _only_result(callback):
    """The value of a callback that does nothing but return it."""
    body = callback.child_by_field_name("body")
    if callback.type == "arrow_function" or body is None:
        return body
    statements = [child for child in body.named_children if child.type != "comment"]
    if len(statements) != 1 or statements[0].type != "return_statement":
        return None
    return next(iter(statements[0].named_children), None)
