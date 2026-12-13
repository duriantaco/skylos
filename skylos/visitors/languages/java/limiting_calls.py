"""Recognize the calls that limit what a text can hold."""

from __future__ import annotations

import re

from . import regex_text
from .form_fields import is_checked_field
from .text_kinds import EXTENSION, FILE_NAME, NO_QUOTES, PLAIN_WORD, WORDS

_FILES = "com.google.common.io.Files"
_IO_NAMES = "org.apache.commons.io.FilenameUtils"
_SPRING_NAMES = "org.springframework.util.StringUtils"
# Calls whose result has no folder in it. It can still be "..".
_LAST_PART = {
    "getBaseName": (_IO_NAMES,),
    "getFilename": (_SPRING_NAMES,),
    "getName": (_IO_NAMES,),
    "getNameWithoutExtension": (_FILES,),
}
# Calls whose result has neither a folder nor a dot in it.
_EXTENSION = {
    "getExtension": (_IO_NAMES,),
    "getFileExtension": (_FILES,),
    "getFilenameExtension": (_SPRING_NAMES,),
}
_PATH_FACTORIES = frozenset({("Path", "of"), ("Paths", "get")})
_QUOTE = re.compile(r"\\?'")
# In a replacement, ``$0`` is the quote again.
_PUTS_QUOTE_BACK = re.compile(r"['$\\]")
_PLAIN_KINDS = frozenset({regex_text.DIGITS, regex_text.PLAIN})
_WORD_KINDS = _PLAIN_KINDS | {regex_text.FIXED, regex_text.WORDS}
# Methods without arguments that turn a word into a word.
_CASE_METHODS = frozenset({"strip", "toLowerCase", "toString", "toUpperCase", "trim"})


class LimitingCalls:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def returns(self, kind: str, call, state) -> bool:
        """Whether the result of a known library call or getter is of ``kind``."""
        if kind == EXTENSION:
            return self._calls(call, _EXTENSION)
        if kind == FILE_NAME:
            return self._is_last_part(call, state)
        if kind == NO_QUOTES:
            return self._removes_quotes(call)
        if kind not in {WORDS, PLAIN_WORD}:
            return False
        kept = _PLAIN_KINDS if kind == PLAIN_WORD else _WORD_KINDS
        patterns = self._analyzer.values.narrowing.patterns
        is_kept = patterns.left_by(call, state) in kept
        return is_kept or is_checked_field(self._analyzer, call, kept)

    def _calls(self, call, methods: dict[str, tuple[str, ...]]) -> bool:
        analyzer = self._analyzer
        owner = call.child_by_field_name("object")
        if owner is None or len(analyzer._call_args(call)) != 1:
            return False
        known = methods.get(analyzer._call_name(call), ())
        return any(analyzer._resolves_to(analyzer._text(owner), k) for k in known)

    def _is_last_part(self, call, state) -> bool:
        analyzer = self._analyzer
        owner = analyzer._strip_parentheses(call.child_by_field_name("object"))
        if owner is None or analyzer._call_args(call):
            return self._calls(call, _LAST_PART)
        method = analyzer._call_name(call)
        if method == "toString":
            is_name = owner.type == "method_invocation"
            return is_name and self._is_last_part(owner, state)
        if method == "getFileName" and self.is_path_factory(owner):
            return True
        types = {"getName": "File", "getFileName": "Path"}
        return method in types and analyzer._expr_type(owner, state) == types[method]

    def is_path_factory(self, node) -> bool:
        """``Paths.get(x)`` and ``Path.of(x)``"""
        analyzer = self._analyzer
        if node.type != "method_invocation":
            return False
        owner = analyzer._text(node.child_by_field_name("object"))
        return (owner, analyzer._call_name(node)) in _PATH_FACTORIES

    def _removes_quotes(self, call) -> bool:
        """``x.replace("'", "")``. Doubling them is no proof: MySQL reads the
        first one of ``\\''`` as a character and the second one as the end."""
        analyzer = self._analyzer
        args = analyzer._call_args(call)
        if analyzer._call_name(call) not in {"replace", "replaceAll"} or len(args) != 2:
            return False
        if any(not arg.type.endswith("_literal") for arg in args):
            return False
        old, new = (analyzer._text(arg)[1:-1] for arg in args)
        return bool(_QUOTE.fullmatch(old)) and not _PUTS_QUOTE_BACK.search(new)

    def keeps_word(self, call) -> bool:
        """Whether ``call`` turns one word into one word."""
        name = self._analyzer._call_name(call)
        has_receiver = call.child_by_field_name("object") is not None
        return (
            has_receiver
            and name in _CASE_METHODS
            and not self._analyzer._call_args(call)
        )
