"""What a regular expression proves about the text it matched or stripped."""

from __future__ import annotations

import re

from skylos.rules.danger._tito_guards import (
    TAINT_ALL,
    is_safe_allowlist_regex,
    negated_strip_regex_cleared_bits,
)

from ._vocabulary import TAINT_CONTEXTS

# Letters, digits, "_", "-" and "." cannot leave a quoted text or a command
# word, but they can spell ".." and the name of a host.
_WITH_DOTS = TAINT_CONTEXTS - {"path", "ssrf", "upload"}
_WORDS = TAINT_CONTEXTS - {"ssrf"}
_NOTHING: frozenset[str] = frozenset()
_CLOSING = {"(": ")", "[": "]", "{": "}", "<": ">"}
_FULL_MATCH = re.compile(r"(?:\^|\\A)(?P<body>.+?)(?:\$|\\z|\\Z)", re.S)
_ONE_GROUP = re.compile(r"\((?:\?:)?(?P<body>[^()]+)\)")
_WORD_STRIPS = frozenset({r"\W", r"\W+", r"\D", r"\D+"})


def split_pattern(pattern: str) -> tuple[str, str] | None:
    """The expression and the modifiers of ``/expression/modifiers``."""
    value = pattern.strip()
    if len(value) < 2 or value[0].isalnum() or value[0] == "\\":
        return None
    end = value.rfind(_CLOSING.get(value[0], value[0]))
    return (value[1:end], value[end + 1 :]) if end > 0 else None


def match_clears(pattern: str) -> frozenset[str]:
    """Uses for which a text that matches ``pattern`` is harmless."""
    expression, modifiers = split_pattern(pattern) or ("", "")
    whole = _FULL_MATCH.fullmatch(expression)
    if whole is None or "m" in modifiers or "x" in modifiers:
        return _NOTHING
    body = whole.group("body")
    group = _ONE_GROUP.fullmatch(body)
    if group is not None:
        body = group.group("body")
    elif "|" in body:
        return _NOTHING
    if is_safe_allowlist_regex(body):
        return TAINT_CONTEXTS
    if is_safe_allowlist_regex(body, allow_dot_in_class=True):
        return _WITH_DOTS
    return _NOTHING


def strip_clears(pattern: str, replacement: str) -> frozenset[str]:
    """Uses for which a text is harmless once ``pattern`` was replaced in it."""
    expression, modifiers = split_pattern(pattern) or ("", "")
    if "x" in modifiers or not re.fullmatch(r"[\w-]*", replacement, re.ASCII):
        return _NOTHING
    if expression in _WORD_STRIPS:
        return _WORDS
    cleared = negated_strip_regex_cleared_bits(expression)
    if cleared == TAINT_ALL:
        return _WORDS
    return _WITH_DOTS if cleared else _NOTHING
