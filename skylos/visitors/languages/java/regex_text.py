"""Tell which text a regular expression can match as a whole.

Only simple expressions are understood. For any other there is no answer: a dot,
a negated class or an assertion can let everything through.
"""

from __future__ import annotations

import re
import string

# Every text it matches is written in the expression: ``asc|desc``.
FIXED = "fixed"
DIGITS = "digits"
# Letters, digits and "_".
PLAIN = "plain"
# The same and "-", so it can look like the option of a command.
WORDS = "words"

_DIGIT = frozenset(string.digits)
_WORD = frozenset(string.ascii_letters + string.digits + "_-")
_PLAIN = _WORD - {"-"}
_KINDS = ((DIGITS, _DIGIT), (PLAIN, _PLAIN), (WORDS, _WORD))
_CLASSES = {"d": _DIGIT, "w": _PLAIN}
# One character that is not in the class, or a run of them.
_NOT_IN_CLASS = re.compile(r"\[\^(?P<kept>[^\[\]]+)\](?:\+[+?]?|\*\+?)?", re.DOTALL)
_NO_WORD = re.compile(r"\\W(?:\+[+?]?|\*\+?)?")
_QUANTIFIER = re.compile(r"(?:[*+?]|\{\d+(?:,\d*)?\})[?+]?")
_RANGE = re.compile(r"(.)-([^\]\\])")
_MAX_LENGTH = 500


def matched_text(source: str) -> str | None:
    """``source`` is the expression as it is written in a Java string literal."""
    pattern = _unescaped(source)
    if pattern is None or len(pattern) > _MAX_LENGTH:
        return None
    pattern = pattern.removeprefix("^")
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1]
    reader = _Reader(pattern)
    if not pattern or not reader.understands():
        return None
    if not reader.repeats:
        return FIXED
    return _kind_of(reader.characters)


def left_text(source: str, replacement: str) -> str | None:
    """What ``x.replaceAll(source, replacement)`` can consist of, if ``source``
    matches every character that is not in a class."""
    pattern = _unescaped(source)
    if pattern is None or len(pattern) > _MAX_LENGTH or {"$", "\\"} & {*replacement}:
        return None
    if _NO_WORD.fullmatch(pattern):
        return _kind_of(_PLAIN | {*replacement})
    found = _NOT_IN_CLASS.fullmatch(pattern)
    if found is None:
        return None
    reader = _Reader(f"[{found['kept']}]")
    return (
        _kind_of(reader.characters | {*replacement}) if reader.understands() else None
    )


def _kind_of(characters: frozenset | set) -> str | None:
    return next((kind for kind, known in _KINDS if characters <= known), None)


def _unescaped(source: str) -> str | None:
    """Text with ``\\\\`` read as one backslash; no other escape is expected."""
    parts = source.split("\\\\")
    return None if any("\\" in part for part in parts) else "\\".join(parts)


class _Reader:
    """Collects the characters an expression can match."""

    def __init__(self, pattern: str) -> None:
        self._pattern = pattern
        self._at = 0
        self._groups = 0
        self.characters: set[str] = set()
        # Whether a class or a quantifier lets a request choose the text.
        self.repeats = False

    def understands(self) -> bool:
        """Go through the whole expression; ``False`` if a part is not known."""
        while self._at < len(self._pattern):
            if not self._read_one():
                return False
        return self._groups == 0

    def _read_one(self) -> bool:
        character = self._pattern[self._at]
        self._at += 1
        if character == "|":
            return True
        if character == "(":
            return self._open_group()
        if character == ")":
            self._groups -= 1
            is_known = self._groups >= 0
        elif character == "[":
            is_known = self._read_class()
        elif character == "\\":
            is_known = self._read_escape()
        else:
            is_known = character not in ".^$*+?{}]"
            self.characters.add(character)
        if is_known:
            self._skip_quantifier()
        return is_known

    def _open_group(self) -> bool:
        self._groups += 1
        if self._pattern.startswith("?:", self._at):
            self._at += 2
        return not self._pattern.startswith("?", self._at)

    def _skip_quantifier(self) -> None:
        found = _QUANTIFIER.match(self._pattern, self._at)
        if found:
            self._at = found.end()
            self.repeats |= not found.group().startswith("?")

    def _read_escape(self) -> bool:
        escaped = self._pattern[self._at : self._at + 1]
        self._at += 1
        if escaped in _CLASSES:
            self.characters |= _CLASSES[escaped]
            self.repeats = True
            return True
        self.characters.add(escaped)
        return bool(escaped) and not escaped.isalnum()

    def _read_class(self) -> bool:
        end = self._pattern.find("]", self._at)
        body = self._pattern[self._at : end]
        self._at = end + 1
        self.repeats = True
        if end < 0 or not body or body[0] == "^" or "[" in body or "&&" in body:
            return False
        for name, characters in _CLASSES.items():
            if f"\\{name}" in body:
                self.characters |= characters
                body = body.replace(f"\\{name}", "")
        for first, last in _RANGE.findall(body):
            self.characters |= set(map(chr, range(ord(first), ord(last) + 1)))
        rest = _RANGE.sub("", body)
        self.characters |= set(re.sub(r"\\(\W)", r"\1", rest))
        return not re.search(r"\\\w", body)
