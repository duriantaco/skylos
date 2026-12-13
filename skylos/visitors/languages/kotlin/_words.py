"""Text made only of letters, digits, ``_`` and ``-``.

Such text cannot end a quoted string, add a shell word or leave a folder, so a
test for it, or a call that removes everything else, makes request data safe.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from skylos.rules.danger._tito_guards import (
    TAINT_ALL,
    is_safe_allowlist_regex,
    negated_strip_regex_cleared_bits,
)
from skylos.visitors.languages.kotlin._chains import receiver_start
from skylos.visitors.languages.kotlin._fixed import FixedValues
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import IDENT, Span, split_spans, trim

_REGEX_RE = re.compile(r"Regex\s*\(")
_TO_REGEX_RE = re.compile(r"\s*\.\s*toRegex\s*\(\s*\)$")
_STRIP_RE = re.compile(r"(?:\?\s*)?\.\s*(?P<method>replace|filter)\s*(?P<open>[({])")
_WORD_TEXT_RE = re.compile(r"[\w-]*", re.ASCII)
_LETTER_METHOD = r"(?:isLetterOrDigit|isLetter|isDigit)"
_LETTER_REFERENCE_RE = re.compile(rf"\s*Char\s*::\s*{_LETTER_METHOD}\s*")
_LETTER_LAMBDA_RE = re.compile(rf"\s*(?:(?P<name>{IDENT})\s*->)?(?P<test>[^{{}}]*)")
_LETTER_TEST = (
    rf"\s*(?:{{name}}\s*\.\s*{_LETTER_METHOD}\s*\(\s*\)"
    r"|{name}\s*==\s*'[\w-]'"
    r'|{name}\s+in\s+"[\w-]+"'
    r"|{name}\s+in\s+(?:'a'\s*\.\.\s*'z'|'A'\s*\.\.\s*'Z'|'0'\s*\.\.\s*'9'))\s*"
)


class WordReader:
    def __init__(self, lexed: KotlinSource, values: FixedValues) -> None:
        self.lexed = lexed
        self.values = values
        self.origins = values.origins

    def matches_words(self, span: Span) -> bool:
        """Whether a pattern such as ``Regex("[a-z]+")`` only fits such text."""
        text = self._pattern(*span)
        return text is not None and is_safe_allowlist_regex(text)

    def tests_letters(self, opening: int) -> bool:
        """Whether the argument ``{ it.isLetter() }`` accepts only such characters."""
        closing = self.lexed.close_of(opening)
        if closing == -1:
            return False
        text = self.lexed.text
        if text[opening] == "(":
            reference = _LETTER_REFERENCE_RE.fullmatch(text, opening + 1, closing)
            return reference is not None
        body = _LETTER_LAMBDA_RE.fullmatch(text, opening + 1, closing)
        if body is None:
            return False
        test = _LETTER_TEST.replace("{name}", re.escape(body.group("name") or "it"))
        return all(re.fullmatch(test, part) for part in body.group("test").split("||"))

    def stripped(self, start: int, end: int) -> Iterator[Span]:
        """Yield ``x.replace(Regex("[^a-z]"), "")`` and ``x.filter { it.isDigit() }``."""
        for match in _STRIP_RE.finditer(self.lexed.code, start, end):
            opening = match.end() - 1
            first = receiver_start(self.lexed, match.start())
            if first >= match.start() or not self.origins.is_library_member(
                match.group("method")
            ):
                continue
            if match.group("method") == "filter":
                strips = self.tests_letters(opening)
            else:
                strips = match.group("open") == "(" and self._removes_others(opening)
            if strips:
                yield first, self.lexed.close_of(opening) + 1

    def _removes_others(self, opening: int) -> bool:
        closing = self.lexed.close_of(opening)
        arguments = split_spans(self.lexed.code, opening + 1, closing)
        if len(arguments) != 2:
            return False
        pattern = self._pattern(*arguments[0])
        added = self._literal(arguments[1])
        return (
            pattern is not None
            and added is not None
            and _WORD_TEXT_RE.fullmatch(added) is not None
            and negated_strip_regex_cleared_bits(pattern) == TAINT_ALL
        )

    def _pattern(self, start: int, end: int) -> str | None:
        """The text of a regular expression that is built from one literal."""
        start, end = self.values.unwrap(start, end)
        start, end = self.values.initializer_span(start, end) or (start, end)
        code = self.lexed.code
        built = _REGEX_RE.match(code, start, end)
        converted = _TO_REGEX_RE.search(code, start, end)
        if built and self.origins.is_library_type("Regex"):
            if self.lexed.close_of(built.end() - 1) != end - 1:
                return None
            start, end = built.end(), end - 1
        elif converted and self.origins.is_library_member("toRegex"):
            end = converted.start()
        else:
            return None
        text = self._literal((start, end))
        return text.replace("\\\\", "\\") if text is not None else None

    def _literal(self, span: Span) -> str | None:
        start, end = trim(self.lexed.code, *span)
        literal = self.lexed.string_at(start)
        if literal is None or literal.exprs or literal.end != end:
            return None
        return literal.literal_text
