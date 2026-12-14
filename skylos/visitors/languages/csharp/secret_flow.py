"""The assignments of one method, read for what a secret is made from."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._lex import _argument_spans
from ._statements import _matching_paren

_NAME = r"@?[A-Za-z_]\w*"
_ASSIGNED_RE = re.compile(
    rf"(?:(?P<type>[A-Za-z_][\w.<>\[\],?]*)\s+)?(?:this\s*\.\s*)?(?P<name>{_NAME})"
    r"\s*(?P<operator>\+|\?\?)?=(?![=>])"
)
_CHAIN_RE = re.compile(rf"(?<![\w.]){_NAME}(?:\s*\??\.\s*{_NAME})*")


@dataclass(frozen=True)
class Assignment:
    name: str
    type: str
    value: str
    start: int
    value_start: int
    adds: bool


def assignments(code: str) -> list[Assignment]:
    """``code`` is one statement with its text literals blanked."""
    found = []
    for match in _ASSIGNED_RE.finditer(code):
        if code[: match.start()].rstrip().endswith("."):
            continue
        found.append(
            Assignment(
                match.group("name").lstrip("@"),
                match.group("type") or "",
                code[match.end() :],
                match.start(),
                match.end(),
                match.group("operator") is not None,
            )
        )
    return found


def argument_codes(code: str, open_paren: int) -> list[str]:
    close = _matching_paren(code, open_paren)
    if close < 0:
        return []
    return [code[a:b] for a, b in _argument_spans(code, open_paren + 1, close)]


def value_names(code: str) -> list[tuple[str, str]]:
    """(first name, last name) of every value read in ``code``; a called
    method is left out, so ``password.Trim()`` is ``password``."""
    names = []
    for match in _CHAIN_RE.finditer(code):
        steps = [part.strip(" \t\r\n?@") for part in match.group().split(".")]
        if re.match(r"\s*(?:<[^;{}()]*>)?\s*\(", code[match.end() :]):
            steps.pop()
        if steps and steps[-1] not in {"Length", "Count"}:
            names.append((steps[0], steps[-1]))
    return names
