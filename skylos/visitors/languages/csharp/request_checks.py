"""Request text that was checked by code which this scan cannot judge.

``if (!IsInside(folder, name)) return BadRequest();`` may well make ``name``
safe. A finding in another file has to be certain, so after such a check the
text is no longer followed there. Framework calls that prove little, such as
``File.Exists`` and ``IsNullOrEmpty``, are no checks.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache

from ._lex import matching_brace
from ._statements import (
    _always_exits,
    _masked_code,
    _matching_paren,
    _parse_statement,
)
from .request_text import request_text

Checked = tuple[str, int, int]
Span = tuple[int, int]


@dataclass(frozen=True)
class Layout:
    """How the code around a position is found: what runs when a call returned
    a given answer, the block around it, and the character before it."""

    decided: Callable[[str, Span, bool], list[Span]]
    block: Callable[[str, int], Span]
    before: Callable[[str, int], str]


_PATH = r"@?[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)*"
_CALL_RE = re.compile(
    r"(?<![\w.@])(?:await\s+)?"
    r"(?P<receiver>(?:@?[A-Za-z_]\w*(?:\s*\([^()]*\))?\s*\??\.\s*)*)"
    r"(?P<name>(?!(?:ConfigureAwait|GetAwaiter|GetResult)\b)[A-Za-z_]\w*)"
    r"\s*(?:<[^;{}()]*>)?\s*\("
)
# What can follow a call without changing which answer it gave.
_ANSWER_RE = re.compile(
    r"(?:\s*\.\s*(?:(?:ConfigureAwait|GetAwaiter|GetResult)\s*\([^()]*\)|(?:Result|IsValid|Success|Succeeded)\b))*"
    r"(?:\s*(?:[<>]=?|[!=]=)\s*-?\d+)?"
)
_KEYWORDS = frozenset(
    {"catch", "for", "foreach", "if", "lock", "nameof", "return", "switch", "using",
     "when", "while"}
)  # fmt: skip
_PROVES_LITTLE_RE = re.compile(
    r"(?:Add|Create|Delete|Fetch|Find|Get|Load|Log|Open|Read|Remove|Save|Set|Start|Try)"
    r"(?:[A-Z]\w*)?|\w*(?:Empty|Exist|Null|WhiteSpace)\w*|Compare\w*|Contains(?:Key)?"
    r"|Equals|StartsWith|EndsWith|HasExtension|IsPathRooted|IsPathFullyQualified"
    r"|IsWellFormed\w*|ReferenceEquals|SequenceEqual|CheckHostName"
)
_NO_NAMES = frozenset({"base", "false", "null", "this", "true"})
_ELEMENT_CHECKS = frozenset({"All", "Any", "IndexOfAny"})
# A call made only for its effect can check a value by throwing.
_THROWS_RE = re.compile(
    r"(?:Assert|Check|Demand|Deny|Ensure|Guard|Reject|Require|ThrowIf|Validate|Verify)"
    r"(?!\w*(?:Created|Director|Folder|Loaded))\w*"
)
_VERDICT_RE = re.compile(
    r"(?:Are|Can|Check|Has|Is|Matches|Should|Validate|Verify)(?:[A-Z]\w*)?"
)
_STORED_RE = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*=\s*\Z")
_CATCH_RE = re.compile(r"\s*catch\b\s*(?:\([^()]*\)\s*)?(?:when\s*\([^{}]*\)\s*)?\{")
_QUOTED = r'@?"(?:[^"\\]|\\.|"")*"'
_CLASS_RE = re.compile(r"\[(?P<negated>\^?)(?P<items>(?:\\.|[^\]\\])*)\]")
_WHOLE_RE = re.compile(r"(?:\^|\\A).*(?:(?<!\\)\$|\\[zZ])", re.DOTALL)
_ANYTHING_RE = re.compile(r"(?<!\\)\.|\\[DSW]")
_GROUP_RE = re.compile(r"\((?:\\.|[^()\\])*\)")
_REPLACED_RE = re.compile(
    r"(?:\A|(?<=[;{}]))\s*(?P<name>@?[A-Za-z_]\w*)\s*=(?![=>])(?P<value>[^;{}]*);"
)
_CALLED_RE = re.compile(r"\bawait\b|\.?\s*[A-Za-z_]\w*\s*(?:<[^;{}()]*>)?\s*\([^()]*\)")


@lru_cache(maxsize=512)
def checked_names(
    body: str, masked: str, source: str, layout: Layout
) -> tuple[Checked, ...]:
    """``(expression, start, end)``: where in ``body`` a check has passed."""
    found = [*_replaced_names(masked, layout)]
    for match in _CALL_RE.finditer(masked):
        close = _matching_paren(masked, match.end() - 1)
        if close < 0 or match.group("name") in _KEYWORDS:
            continue
        call = (match.start(), _ANSWER_RE.match(masked, close + 1).end())
        names = _checked_by(match, body[match.end() : close], source)
        spans = (
            _passed_spans(masked, match.group("name"), call, layout) if names else []
        )
        found += [
            (name, start, _first_write(masked, name, start, end))
            for name in names
            for start, end in spans
        ]
    return tuple(found)


def _replaced_names(masked: str, layout: Layout) -> Iterator[Checked]:
    """``name = name.ToSafeName();``: from there on it is what the call gave."""
    for match in _REPLACED_RE.finditer(masked):
        left = _CALLED_RE.sub("", request_text(match.group("value")))
        if "(" in match.group("value") and not re.search(r"[A-Za-z_]", left):
            name = match.group("name")
            end = _end_of_use(masked, match.start("name"), layout)
            yield name, match.end(), _first_write(masked, name, match.end(), end)


def without_checked(text: str, offset: int, checked: tuple[Checked, ...]) -> str:
    """``text``, which starts at ``offset``, without values that were checked."""
    for name, start, end in checked:
        if start <= offset < end:
            pattern = re.escape(name).replace(r"\.", r"\s*\??\.\s*")
            text = re.sub(
                rf"(?<![\w.]){pattern}(?!\w)", lambda found: " " * len(found[0]), text
            )
    return text


def _checked_by(call: re.Match[str], written: str, source: str) -> set[str]:
    """The expressions whose value the call looks at."""
    method = call.group("name")
    if _PROVES_LITTLE_RE.fullmatch(method):
        return set()
    if method == "IsMatch" and _is_loose_pattern(call, written, source):
        return set()
    receiver = _plain(call.group("receiver").rstrip(" \t\r\n.?"))
    if method in _ELEMENT_CHECKS:
        return receiver if written.strip() else set()
    if not written.strip():
        return receiver
    names = (_plain(part.partition(":")[2] or part) for part in _split(written))
    return set().union(*names)


def _split(written: str) -> list[str]:
    code = _masked_code(written)
    parts, start, depth = [], 0, 0
    for index, char in enumerate(code):
        depth += (char in "([{") - (char in ")]}")
        if char == "," and not depth:
            parts.append(written[start:index])
            start = index + 1
    return [*parts, written[start:]]


def _plain(text: str) -> set[str]:
    name = re.sub(r"\s+", "", text)
    if re.fullmatch(_PATH, name) is None or name in _NO_NAMES:
        return set()
    return {name.replace("?", "").removeprefix("this.").removeprefix("@")}


def _passed_spans(masked: str, method: str, call: Span, layout: Layout) -> list[Span]:
    decided = [
        span
        for returned in (True, False)
        for span in layout.decided(masked, call, returned)
    ]
    if decided:
        return decided
    after = re.compile(r"\s*;").match(masked, call[1])
    if after is None:
        return []
    if _THROWS_RE.fullmatch(method) and (
        layout.before(masked, call[0]) in {"", "{", "}", ";"}
    ):
        return [(after.end(), _end_of_use(masked, call[0], layout))]
    if _VERDICT_RE.fullmatch(method):
        return list(_spans_after_verdict(masked, call, after.end(), layout))
    return []


def _spans_after_verdict(
    masked: str, call: Span, after: int, layout: Layout
) -> Iterator[Span]:
    """``var error = Validate(name); if (error != null) return error;``"""
    stored = _STORED_RE.search(masked[max(0, call[0] - 200) : call[0]])
    test = _parse_statement(masked, after, len(masked)) if stored else None
    if test is None or test.kind != "if" or not _always_exits(test.parts[0]):
        return
    condition = masked[after : test.parts[0].start]
    if re.search(rf"(?<![\w.]){stored.group('name')}\b", condition):
        yield test.parts[0].end, _end_of_use(masked, call[0], layout)


def _end_of_use(masked: str, position: int, layout: Layout) -> int:
    """The end of the block around ``position``; a ``try`` whose ``catch``
    blocks all leave the method passes its result on to the code below."""
    start, end = layout.block(masked, position)
    if re.search(r"\btry\s*\Z", masked[:start]) is None:
        return end
    after = end + 1
    while handler := _CATCH_RE.match(masked, after):
        block = _parse_statement(masked, handler.end() - 1, len(masked))
        close = matching_brace(masked, handler.end() - 1)
        if block is None or close < 0 or not _always_exits(block):
            return end
        after = close + 1
    return _end_of_use(masked, start, layout) if after > end + 1 and start else end


def _first_write(masked: str, name: str, start: int, end: int) -> int:
    """Where ``name`` gets another value after its check, or ``end``."""
    root = name.partition(".")[0]
    written = re.compile(
        rf"(?<![\w.]){root}(?:\s*\.\s*\w+)*\s*(?:[-+*/%&|^]|\?\?)?=(?![=>])"
        rf"|\b(?:out|ref)\s+{root}\b"
    ).search(masked, start, end)
    return end if written is None else written.end()


def _is_loose_pattern(call: re.Match[str], written: str, source: str) -> bool:
    """The pattern is written in this file and accepts more than a plain name."""
    pattern = re.search(_QUOTED, written) or _declared_pattern(call, source)
    if pattern is None:
        return False
    text = re.search(_QUOTED, pattern[0])[0].lstrip("@").strip('"')
    if _WHOLE_RE.fullmatch(text) is None:
        return True
    classes = [(item["negated"], item["items"]) for item in _CLASS_RE.finditer(text)]
    if any(negated or {".", "/"} <= set(items) for negated, items in classes):
        return True
    text = _CLASS_RE.sub("C", text)
    if _ANYTHING_RE.search(text):
        return True
    while _GROUP_RE.search(text):
        text = _GROUP_RE.sub("G", text)
    return "|" in text


def _declared_pattern(call: re.Match[str], source: str) -> re.Match[str] | None:
    """``_name = new Regex("...")`` or ``[GeneratedRegex("...")] ... Name()``."""
    name = re.search(r"(\w+)\s*(?:\(\s*\))?\s*\??\.\s*\Z", call.group("receiver"))
    if name is None:
        return None
    return re.search(
        rf"\b{name[1]}\s*=\s*new\b[^;\"]*?{_QUOTED}"
        rf"|\bGeneratedRegex\w*\s*\(\s*{_QUOTED}[^;{{}}]*\b{name[1]}\s*[({{]",
        source,
    )
