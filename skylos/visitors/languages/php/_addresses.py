"""Who chooses the site that a URL leads to.

Only the part of an address before its first single slash names a site. Request
data behind it, or behind a base such as ``API_URL . '/users/'``, stays there.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from . import models
from ._facts import SITE, TEXT, State, Syntax

_SITE_USES = ("ssrf", "redirect")

# ``https://a.com/`` with or without a user, and ``a.com:80/`` without a scheme.
_FIXED_SITE = re.compile(
    r"\s*(?:[a-z][a-z0-9+.-]*:)?//(?:[^/?#\s@]*@)?[^/?#\s@]+[/?#]"
    r"|\s*[\w.-]+(?::\d+)?/",
    re.I,
)
_OPEN_SITE = re.compile(r"\s*(?:[a-z][a-z0-9+.-]*:)?(?://[^/?#]*)?", re.I)
_LATER_SITE = re.compile(r"://[^/?#\s@]+[/?#]")


class Addresses:
    def __init__(
        self,
        syntax: Syntax,
        parts_of: Callable,
        choices: Callable,
        is_tainted: Callable,
        *,
        trusts_unknown: bool,
    ) -> None:
        self.syntax = syntax
        self.parts_of = parts_of
        self.choices = choices
        self.is_tainted = is_tainted
        self.trusts_unknown = trusts_unknown

    def is_open(self, node, state: State, context: str) -> bool:
        """Whether request data can name the site of the address ``node``."""
        node = self.syntax.unwrap(node)
        if node is None:
            return False
        alternatives = self._alternatives(node, state)
        if alternatives:
            return any(
                self.is_open(value, branch, context) for value, branch in alternatives
            )
        return self.parts_open(self.parts_of(node), state, context)

    def appended_open(self, name: str, node, state: State, context: str) -> bool:
        """The same for ``$name .= node``."""
        known = self._known(f"${name}", state)
        start = known if known is not None else [None]
        return self.parts_open([*start, *self.parts_of(node)], state, context)

    def facts(self, name: str, node, state: State) -> State:
        """What ``$name`` surely starts with, once it is set to ``node``."""
        node = self.syntax.unwrap(node)
        alternatives = self._alternatives(node, state) if node is not None else []
        if not alternatives:
            return self._parts_facts(name, self.parts_of(node), state) if node else {}
        site = {f"${name}[{SITE}]": set()}
        if all(self.facts(name, *branch) == site for branch in alternatives):
            return site
        return {}

    def appended_facts(self, name: str, node, state: State) -> State:
        known = self._known(f"${name}", state)
        if known is None:
            return {}
        return self._parts_facts(name, [*known, *self.parts_of(node)], state)

    def _parts_facts(self, name: str, parts: list, state: State) -> State:
        is_text = True
        start = ""
        for start, value in self._walk(parts, state):
            if _names_site(start):
                return {f"${name}[{SITE}]": set()}
            if value is not None:
                is_text = False
                if any(self.is_tainted(value, state, use) for use in _SITE_USES):
                    return {}
        return {f"${name}[{TEXT}]": {start}} if is_text else {}

    def _alternatives(self, node, state: State) -> list[tuple]:
        """The values that an expression picks from or only trims."""
        if node.type == "conditional_expression":
            return self.choices(node, state)
        if node.type == "binary_expression" and self.syntax.operator(node) == "??":
            return [(side, state) for side in self.syntax.sides(node)]
        if self.syntax.function(node) in models.CASE_FUNCTIONS:
            return [(value, state) for value in self.syntax.arguments(node)[:1]]
        return []

    def parts_open(self, parts: list, state: State, context: str) -> bool:
        is_redirect = context == "redirect"
        for start, value in self._walk(parts, state):
            if _names_site(start) or (is_redirect and not _OPEN_SITE.fullmatch(start)):
                return False
            if value is None:
                continue
            if value is not _UNKNOWN and self._is_open_value(value, state, context):
                return True
            if is_redirect or self.trusts_unknown:
                return False
        return False

    def _is_open_value(self, value, state: State, context: str) -> bool:
        if self._alternatives(value, state):
            return self.is_open(value, state, context)
        return self.is_tainted(value, state, context)

    def _walk(self, parts: list, state: State) -> Iterator[tuple[str, object]]:
        """Each value with the text before it, then the text at the end.

        A zero character stands for a value whose text is unknown.
        """
        start = ""
        waiting = list(parts)
        while waiting:
            part = waiting.pop(0) or ("value", (_UNKNOWN,), False)
            if part[0] == "site":
                yield "//site/", None
                return
            if part[0] == "text":
                start += part[1]
                continue
            if part[2]:
                start += "0"
                continue
            value = next(iter(part[1]), _UNKNOWN)
            known = self._known_value(value, state)
            if known is not None:
                waiting[:0] = known
                continue
            yield start, value
            start += "\0"
        yield start, None

    def _known_value(self, value, state: State) -> list | None:
        if value is _UNKNOWN:
            return None
        return self._known(self.syntax.key(value), state)

    def _known(self, key: str, state: State) -> list | None:
        if f"{key}[{SITE}]" in state:
            return [("site",)]
        text = state.get(f"{key}[{TEXT}]")
        return [("text", next(iter(text)))] if text else None


_UNKNOWN = object()


def _names_site(start: str) -> bool:
    if "?" in start or "#" in start or _FIXED_SITE.match(start):
        return True
    # A base with unknown text, such as ``API_URL . '/users/'``.
    _, unknown, later = start.rpartition("\0")
    if not unknown:
        return False
    return bool(_LATER_SITE.match(later)) if "://" in later else "/" in later
