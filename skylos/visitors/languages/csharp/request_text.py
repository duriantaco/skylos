"""Which parts of an expression still hold the text that a request sent."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache

from . import models
from ._statements import _masked_code, _matching_open, _matching_paren
from .private_calls import argument_name

_CALL_RE = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^;{}()]*>)?\s*\(")
_NEW_RE = re.compile(r"(?<![\w.])new$")
TEXT_CALLS = frozenset(
    {
        "Format", "Concat", "Join", "ToString", "Trim", "TrimStart", "TrimEnd",
        "ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant", "Replace",
        "Substring", "PadLeft", "PadRight", "Append", "AppendLine",
        "AppendFormat", "Insert",
    }
)  # fmt: skip
_TEXT_OR_PATH_CALLS = TEXT_CALLS | {
    "ChangeExtension",
    "Combine",
    "GetFullPath",
    "Normalize",
    "UnescapeDataString",
    "Uri",
    "UriBuilder",
    "UrlDecode",
    "await",
    "return",
    "string",
}
# Called on request text, these give back some of it.
_PART_CALLS = _TEXT_OR_PATH_CALLS | {
    "AsSpan",
    "ConfigureAwait",
    "Distinct",
    "ElementAt",
    "ElementAtOrDefault",
    "First",
    "FirstOrDefault",
    "GetAwaiter",
    "GetResult",
    "GetValueOrDefault",
    "Last",
    "LastOrDefault",
    "OrderBy",
    "Reverse",
    "Single",
    "SingleOrDefault",
    "Skip",
    "Split",
    "Take",
    "ToArray",
    "ToCharArray",
    "ToList",
    "Where",
}
# A method called on one of these reads the request: ``Request.Form.Get("a")``.
_REQUEST_PART_RE = re.compile(
    r"(?i)\b(?:\w*request|req|\w*context|body|cookies|files|form|headers|inputstream"
    r"|params|query|querystring|routevalues)\s*[?!]?\s*\Z"
)
_NO_REQUEST_TEXT_RE = re.compile(
    r"\bEnvironment\s*\.\s*GetEnvironmentVariable\b|\bConsole\s*\.\s*ReadLine\b"
    r"|\bargs\s*\[|\b[A-Za-z_][\w.]*\.(?:Length|Count)\b(?!\s*\()"
)
# The key of parameters that some call gives a path which may leave its folder.
LOOSE_PATH = "loose path"
_HANDED_KEYS = frozenset(
    {
        LOOSE_PATH,
        models.COMMAND.rule_id,
        models.PATH.rule_id,
        models.SQL.rule_id,
        models.SSRF.rule_id,
    }
)


def carried_code(code: str, known_calls: frozenset[str]) -> str:
    """``code`` without the arguments of calls outside ``known_calls``: what
    ``Find(name)`` returns is not ``name``."""
    return _blanked(code, _unknown_arguments(code, known_calls))


@lru_cache(maxsize=8192)
def request_text(text: str) -> str:
    """``text`` without what cannot hold text of the request itself."""
    code = _masked_code(text)
    spans = [*_unknown_arguments(code, _TEXT_OR_PATH_CALLS), *_unknown_results(code)]
    spans.extend(match.span() for match in _NO_REQUEST_TEXT_RE.finditer(code))
    return _blanked(text, spans)


def _blanked(text: str, spans: Iterable[tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in spans:
        chars[start:end] = " " * (end - start)
    return "".join(chars)


def _unknown_arguments(
    code: str, known_calls: frozenset[str]
) -> Iterator[tuple[int, int]]:
    for match in _CALL_RE.finditer(code):
        close = _matching_paren(code, match.end() - 1)
        if match.group("name") not in known_calls and close >= 0:
            yield match.end(), close


def _unknown_results(code: str) -> Iterator[tuple[int, int]]:
    """``dto.Url`` in ``dto.Url.ToSafeName()``, with the calls before the last."""
    for match in _CALL_RE.finditer(code):
        end = match.start("name")
        while end and code[end - 1].isspace():
            end -= 1
        if match.group("name") in _PART_CALLS or code[end - 1 : end] != ".":
            continue
        end -= 1
        start = _receiver_start(code, end)
        if start < end and not _REQUEST_PART_RE.search(code, start, end):
            yield start, end


def _receiver_start(code: str, end: int) -> int:
    """Where the expression ending at ``end`` begins: ``a.B(c)[0]``."""
    start = end
    while start > 0:
        char = code[start - 1]
        if char in ")]":
            opening = _matching_open(code, start - 1)
            if opening < 0:
                return end
            start = opening
        elif char.isalnum() or char in "_@.?!":
            start -= 1
        else:
            break
    return start


@dataclass(frozen=True)
class OutsideCall:
    """A call that this file has no method for. ``method`` is empty for a
    constructor; ``arguments`` holds the names of named arguments."""

    types: tuple[str, ...]
    method: str
    arguments: tuple[str, ...]
    carried: frozenset[tuple[str, int]]


def is_created(code: str, name_start: int) -> bool:
    return _NEW_RE.search(code[:name_start].rstrip()) is not None


def outside_call(
    call: re.Match[str],
    types: Iterable[str],
    args: list[str],
    carried: dict[str, list[int]],
) -> OutsideCall:
    created = is_created(call.string, call.start())
    return OutsideCall(
        tuple(types),
        "" if created else call.group("name"),
        tuple(argument_name(arg, _masked_code) for arg in args),
        frozenset(
            (key, index)
            for key in _HANDED_KEYS & carried.keys()
            for index in carried[key]
        ),
    )
