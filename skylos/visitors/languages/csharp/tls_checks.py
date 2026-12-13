"""Certificate callbacks that accept every certificate."""

from __future__ import annotations

import re
from collections.abc import Iterator

from .secret_flow import argument_codes

_CALLBACK_RE = re.compile(
    r"\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|"
    r"RemoteCertificateValidationCallback|CertificateValidationCallback)"
    r"\s*\+?=(?![=>])\s*"
)
_STREAM_RE = re.compile(r"\bnew\s+(?:System\.Net\.Security\.)?SslStream\s*\(")
_WRAPPED_RE = re.compile(
    r"new\s+(?:System\.Net\.Security\.)?RemoteCertificateValidationCallback\s*\(\s*"
)
_RETURNS_TRUE = r"\{\s*return\s+true\s*;\s*\}"
_ACCEPTS_ALL_RE = re.compile(
    r"(?:static\s+)?(?:\([^()]*\)|@?[A-Za-z_]\w*)\s*=>\s*"
    rf"(?:true\s*(?=[;,)}}]|\Z)|{_RETURNS_TRUE})"
    rf"|delegate\s*(?:\([^()]*\)\s*)?{_RETURNS_TRUE}"
    r"|(?:[A-Za-z_]\w*\s*\.\s*)*DangerousAcceptAnyServerCertificateValidator\b"
)
_METHOD_GROUP_RE = re.compile(
    r"(?:this\s*\.\s*)?(?P<name>[A-Za-z_]\w*)\s*(?=[;,)}]|\Z)"
)
# A setting someone has to turn on, or code for development alone.
_CHOSEN_RE = re.compile(
    r"accept|allow|certificate|debug|develop|ignore|insecure|local|self.?signed|skip|"
    r"ssl|test|tls|trust|valid|verif",
    re.IGNORECASE,
)
_DIRECTIVE_RE = re.compile(
    r"(?m)^[ \t]*#[ \t]*(?P<word>if|else|elif|endif)\b(?P<rest>.*)$"
)
_CALLBACK_ARGUMENT = 2


def accepted_certificates(masked: str, scopes) -> Iterator[int]:
    """Offsets in ``masked``, the file with comments and text blanked."""
    always = {scope.name for scope in scopes if _always_true(scope, masked)}
    for match in _CALLBACK_RE.finditer(masked):
        if _accepts_all(masked[match.end() :], always):
            yield from _unless_chosen(masked, match.start())
    for match in _STREAM_RE.finditer(masked):
        arguments = argument_codes(masked, match.end() - 1)
        if len(arguments) > _CALLBACK_ARGUMENT and _accepts_all(
            arguments[_CALLBACK_ARGUMENT], always
        ):
            yield from _unless_chosen(masked, match.start())


def _always_true(scope, masked: str) -> bool:
    if scope.kind not in {"method", "local"}:
        return False
    body = masked[scope.body_offset : scope.body_offset + len(scope.body)]
    return re.fullmatch(r"\s*(?:return\s+)?true\s*;?\s*", body) is not None


def _accepts_all(value: str, always_true: set[str]) -> bool:
    value = value.lstrip()
    wrapped = _WRAPPED_RE.match(value)
    if wrapped:
        value = value[wrapped.end() :]
    if _ACCEPTS_ALL_RE.match(value):
        return True
    method = _METHOD_GROUP_RE.match(value)
    return method is not None and method.group("name") in always_true


def _unless_chosen(masked: str, position: int) -> Iterator[int]:
    conditions = [
        *_conditions_around(masked, position),
        *_symbols_around(masked, position),
    ]
    if not any(map(_CHOSEN_RE.search, conditions)):
        yield position


def _conditions_around(masked: str, position: int) -> Iterator[str]:
    """Conditions of the ``if`` statements that ``position`` is inside of."""
    while position > 0:
        yield from _conditions_before(masked, position)
        position = _opening_of(masked, position)


def _conditions_before(masked: str, position: int) -> Iterator[str]:
    """Conditions in the statement head that ends at ``position``."""
    start = max(masked.rfind(char, 0, position) for char in ";{}")
    head = masked[start + 1 : position]
    for match in re.finditer(r"\bif\s*\(", head):
        yield head[match.end() :]
    if start >= 0 and masked[start] == "}" and re.match(r"\s*else\b", head):
        yield from _conditions_before(masked, _opening_of(masked, start))


def _opening_of(masked: str, position: int) -> int:
    """The ``{`` of the block that ``position`` is in, or -1."""
    depth = 0
    for index in range(position - 1, -1, -1):
        if masked[index] == "}":
            depth += 1
        elif masked[index] == "{":
            if not depth:
                return index
            depth -= 1
    return -1


def _symbols_around(masked: str, position: int) -> list[str]:
    symbols: list[str] = []
    for match in _DIRECTIVE_RE.finditer(masked, 0, position):
        if match.group("word") == "if":
            symbols.append(match.group("rest"))
        elif match.group("word") == "endif" and symbols:
            symbols.pop()
    return symbols
