"""Which Kotlin path expressions name the same file, and which have no ``..`` left."""

from __future__ import annotations

import re

from skylos.visitors.languages.kotlin._fixed import FixedValues
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import (
    IDENT,
    Span,
    matching_open,
    split_spans,
    top_tokens,
    trim,
)

_STEP = (
    r"(?:!!|(?:\?\s*)?\.\s*(?:"
    r"(?:absoluteFile|absolutePath|canonicalFile|canonicalPath|"
    r"invariantSeparatorsPath|path|pathString)\b(?!\s*\()"
    r"|(?:absolute|absolutePathString|getAbsoluteFile|getAbsolutePath|"
    r"getCanonicalFile|getCanonicalPath|getPath|normalize|toAbsolutePath|toFile|"
    r"toPath|toString)\s*\(\s*\)"
    r"|toRealPath\s*\([^()]*\)))"
)
_STEP_RE = re.compile(rf"{_STEP}\s*")
_STEP_REACH = 40
_RESOLVING_RE = re.compile(
    r"\b(?:normalize|toRealPath|(?:getC|c)anonical(?:Path|File))\b"
)
_TEXT_RE = re.compile(
    r"\.\s*(?:(?:absolutePath|canonicalPath|invariantSeparatorsPath|path|pathString)"
    r"|(?:getAbsolutePath|getCanonicalPath|getPath|toString)\s*\(\s*\))\s*$"
)
_NAME_RE = re.compile(IDENT)
_BUILDER = r"(?:File|Path|Paths\s*\.\s*get|Path\s*\.\s*of)"
_JOINED_RE = re.compile(rf"(?:{_BUILDER}|{IDENT}\s*\.\s*resolve)\s*\([^()\[\]{{}}]*\)")
_WRAPPER_RE = re.compile(rf"{_BUILDER}\s*\(")
_NORMALIZING_CALL_RE = re.compile(r"FilenameUtils\s*\.\s*normalize\w*\s*\(")
_CHAIN_SIGNS = frozenset({".", "?.", "!!", "(", "[", "{", "<", ">", ",", "\n"})


class PathReader:
    def __init__(self, lexed: KotlinSource, values: FixedValues) -> None:
        self.lexed = lexed
        self.values = values

    def file_of(self, start: int, end: int) -> str | None:
        """A key for the file an expression names: a name or ``File(base, name)``.

        Two expressions with one key name one file until a name in it changes.
        """
        start, end = self._without_steps(start, end)
        text = self.lexed.code[start:end]
        if _NAME_RE.fullmatch(text):
            return None if self.values.is_scalar(start, end) else text.strip("`")
        return self.lexed.text[start:end] if _JOINED_RE.fullmatch(text) else None

    def is_canonical(self, start: int, end: int, normalized: set[str]) -> bool:
        """Whether the whole value was resolved, not only a part of it."""
        code = self.lexed.code
        start, end = self.values.unwrap(start, end)
        if _RESOLVING_RE.search(code, self._steps_start(start, end), end):
            return self._is_chain(start, end)
        start, end = self._without_steps(start, end)
        if code[start:end].strip("`") in normalized:
            return True
        call = _NORMALIZING_CALL_RE.match(code, start, end)
        if call and self.values.origins.is_library_type(
            "FilenameUtils", ("org.apache.commons.io.",)
        ):
            return self.lexed.close_of(call.end() - 1) == end - 1
        call = _WRAPPER_RE.match(code, start, end)
        if not call or self.lexed.close_of(call.end() - 1) != end - 1:
            return False
        arguments = split_spans(code, call.end(), end - 1)
        return len(arguments) == 1 and self.is_canonical(*arguments[0], normalized)

    def is_inside(self, path: Span, folder: Span, normalized: set[str]) -> bool:
        """Whether ``path.startsWith(folder)`` proves a place below ``folder``."""
        literal = self.lexed.string_at(trim(self.lexed.code, *folder)[0])
        if literal is not None and literal.literal_text.strip() in {"", "/", "\\"}:
            if not literal.exprs:
                return False
        if not self.is_canonical(*path, normalized):
            return False
        is_text = bool(_TEXT_RE.search(self._written_out(*path)))
        return not (is_text and self._lacks_separator(*folder))

    def _without_steps(self, start: int, end: int) -> Span:
        start, end = self.values.unwrap(start, end)
        return self.values.unwrap(start, self._steps_start(start, end))

    def _steps_start(self, start: int, end: int) -> int:
        """Where the trailing steps, such as ``.toPath().normalize()``, begin."""
        code = self.lexed.code
        while True:
            end = trim(code, start, end)[1]
            step = self._last_step(start, end)
            if step == -1 or not _STEP_RE.fullmatch(code, step, end):
                return end
            end = step

    def _last_step(self, start: int, end: int) -> int:
        code = self.lexed.code
        if code.startswith("!!", max(start, end - 2)):
            return max(start, end - 2)
        name_end = matching_open(code, end - 1) if code[end - 1 : end] == ")" else end
        dot = code.rfind(".", max(start, name_end - _STEP_REACH), max(start, name_end))
        return dot - 1 if dot > start and code[dot - 1] == "?" else dot

    def _is_chain(self, start: int, end: int) -> bool:
        after_word = False
        for _, token in top_tokens(self.lexed, start, end):
            is_word = token[0].isalnum() or token[0] in '_`"'
            if (is_word and after_word) or not (is_word or token in _CHAIN_SIGNS):
                return False
            after_word = is_word
        return True

    def _lacks_separator(self, start: int, end: int) -> bool:
        """Whether a text prefix is known to end inside a folder name."""
        start, end = self.values.unwrap(start, end)
        literal = self.lexed.string_at(start)
        if literal is not None and literal.end == end:
            return bool(literal.texts[-1]) and literal.texts[-1][-1] not in "/\\"
        return bool(_TEXT_RE.search(self._written_out(start, end)))

    def _written_out(self, start: int, end: int) -> str:
        value = self.values.initializer_span(start, end)
        return self.lexed.code[slice(*(value or (start, end)))]
