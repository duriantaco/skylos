"""Calls that escape a value for HTML, when they are the library's own."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ._chains import chain_start
from ._lex import KotlinSource
from ._names import Origins
from ._syntax import IDENT_RE, Span

_HTML_ENCODER_OWNERS = {
    "escapeHtml4": frozenset(
        {
            "org.apache.commons.text.StringEscapeUtils",
            "org.apache.commons.lang3.StringEscapeUtils",
        }
    ),
    "escapeHtml": frozenset({"org.apache.commons.lang.StringEscapeUtils"}),
    "escapeXml": frozenset(
        {
            "org.apache.commons.lang3.StringEscapeUtils",
            "org.apache.commons.lang.StringEscapeUtils",
        }
    ),
    "htmlEscape": frozenset({"org.springframework.web.util.HtmlUtils"}),
    "forHtml": frozenset({"org.owasp.encoder.Encode"}),
    "forHtmlAttribute": frozenset({"org.owasp.encoder.Encode"}),
    "forHtmlContent": frozenset({"org.owasp.encoder.Encode"}),
}
_ESAPI_CLASSES = frozenset({"org.owasp.esapi.ESAPI"})
_ESAPI_ENCODERS = frozenset({"org.owasp.esapi.Encoder"})
_ESAPI_ENCODER_METHODS = frozenset({"encodeForHTML"})
_ESAPI_RECEIVER_RE = re.compile(r"(?P<root>[\w.]+)\.encoder\(\)")
_TEXT_ONLY_ENCODERS = frozenset({"forHtmlContent"})


class HtmlEncoders:
    def __init__(self, lexed: KotlinSource, origins: Origins) -> None:
        self.lexed = lexed
        self.code = lexed.code
        self.origins = origins
        self.import_bindings = origins.imports.bindings
        self.call_re = self._encoder_call_pattern()
        self.methods: dict[int, str | None] = {}

    def encoded(self, start: int, end: int, kind: str) -> Iterator[Span]:
        for match in self.call_re.finditer(self.code, start, end):
            method = self._html_encoder_method(match)
            if method is None or (kind == "xss_attr" and method in _TEXT_ONLY_ENCODERS):
                continue
            close = self.lexed.close_of(match.end() - 1)
            if close != -1:
                yield match.start(), close + 1

    def _encoder_call_pattern(self) -> re.Pattern:
        names = set(_HTML_ENCODER_OWNERS) | _ESAPI_ENCODER_METHODS
        for bound, path in self.import_bindings.items():
            if _imported_encoder(path) is not None:
                names.add(bound)
        alternatives = "|".join(sorted(re.escape(name) for name in names))
        return re.compile(rf"\b(?P<name>{alternatives})\s*\(")

    def _html_encoder_method(self, match: re.Match) -> str | None:
        if match.start() not in self.methods:
            self.methods[match.start()] = self._resolve_html_encoder(match)
        return self.methods[match.start()]

    def _resolve_html_encoder(self, match: re.Match) -> str | None:
        name = match.group("name")
        position = match.start()
        receiver = self._receiver(position)
        if receiver is None:
            return self._unqualified_encoder(name, position)
        if name in _ESAPI_ENCODER_METHODS:
            return name if self._is_esapi_encoder(receiver, position) else None
        if self.origins.is_shadowed(receiver.split(".", 1)[0], position):
            return None
        owners = _HTML_ENCODER_OWNERS.get(name, frozenset())
        return name if self._is_class(receiver, owners) else None

    def _receiver(self, position: int) -> str | None:
        """The text before the dot of a call, or None for a call without one."""
        before = self.code[:position].rstrip(" \t\r\n")
        if not before.endswith(".") or before.endswith(".."):
            return None
        end = len(before) - (2 if before.endswith("?.") else 1)
        start = chain_start(self.code, end - 1, self.lexed)
        return re.sub(r"\s+", "", self.code[start:end])

    def _is_class(self, spelling: str, names: frozenset[str]) -> bool:
        if spelling in names:
            return True
        return (
            spelling not in self.origins.types
            and self.import_bindings.get(spelling) in names
        )

    def _unqualified_encoder(self, name: str, position: int) -> str | None:
        if name in self.origins.functions or self.origins.is_shadowed(name, position):
            return None
        path = self.import_bindings.get(name)
        if path is None:
            return None
        return _imported_encoder(path)

    def _is_esapi_encoder(self, receiver: str, position: int) -> bool:
        """``ESAPI.encoder()`` or a variable that holds it."""
        match = _ESAPI_RECEIVER_RE.fullmatch(receiver)
        if match:
            return self._is_esapi(match.group("root"), position)
        if not IDENT_RE.fullmatch(receiver):
            return False
        binding = self.origins.bindings.visible(receiver, position)
        if binding is None:
            return False
        type_name = (binding.type or "").rstrip("?")
        if self._is_class(type_name, _ESAPI_ENCODERS):
            return True
        root, _, method = type_name.rpartition(".")
        return method == "encoder" and self._is_esapi(root, binding.start)

    def _is_esapi(self, spelling: str, position: int) -> bool:
        return not self.origins.is_shadowed(
            spelling.split(".", 1)[0], position
        ) and self._is_class(spelling, _ESAPI_CLASSES)


def _imported_encoder(path: str) -> str | None:
    owner, _, method = path.rpartition(".")
    if owner in _HTML_ENCODER_OWNERS.get(method, ()):
        return method
    return None
