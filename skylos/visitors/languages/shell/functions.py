"""Shell functions the script defines on one line and functions whose
output is only the text they are given.

* ``split_function_header`` turns ``name() { body`` into the header and the
  body, so the body belongs to the function like a multi-line definition.
* ``printing_functions`` finds functions that only test, print, return or
  call one another. ``$(name "$x")`` then prints text made from ``$x`` and the
  variables the function reads, never a file or another program's output.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence

from skylos.rules.config.cicd.shell_text import statements as shell_statements

_HEADER_WITH_BODY_RE = re.compile(
    r"^(?P<header>(?:function\s+[A-Za-z_][\w:-]*\s*(?:\(\s*\))?"
    r"|[A-Za-z_][\w:-]*\s*\(\s*\))\s*\{)\s+(?P<body>\S.*)$"
)
_FUNCTION_HEADER_ONLY_RE = re.compile(
    r"^(?:function\s+[A-Za-z_][\w:-]*\s*(?:\(\s*\))?|[A-Za-z_][\w:-]*\s*\(\s*\))\s*\{$"
)
_VARIABLE_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_TESTS = frozenset({"[", "[[", "test"})
_PRINTERS = frozenset({"echo", "printf"})
_CONTROL = frozenset({"exit", "return", "true", "false", ":", "shift"})
_DECLARATIONS = frozenset({"local", "declare", "typeset", "readonly"})
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DECLARED_RE = re.compile(r"^(?:-[A-Za-z]+|[A-Za-z_][A-Za-z0-9_]*(?:=.*)?)$", re.DOTALL)


def split_function_header(statement: str) -> list[str]:
    match = _HEADER_WITH_BODY_RE.match(statement.strip())
    if match is None:
        return [statement]
    return [match.group("header"), match.group("body")]


def printing_functions(
    statements: Sequence[tuple[int, str]], scopes: Sequence[str | None]
) -> dict[str, frozenset[str]]:
    """Name of each function whose output is only the text it is given,
    with the variables its body reads."""
    bodies: dict[str, list[str]] = {}
    for (_line, statement), scope in zip(statements, scopes):
        text = statement.strip()
        if scope is None or text in {"{", "}"} or _FUNCTION_HEADER_ONLY_RE.match(text):
            continue
        bodies.setdefault(scope, []).append(text)
    printing: dict[str, frozenset[str]] = {}
    defined = frozenset(scope for scope in scopes if scope is not None)
    changed = True
    while changed:
        changed = False
        for name, body in bodies.items():
            if name in printing:
                continue
            if all(_only_prints(text, printing, defined) for text in body):
                printing[name] = _read_variables(body, printing)
                changed = True
    return printing


def _read_variables(
    body: list[str], printing: dict[str, frozenset[str]]
) -> frozenset[str]:
    """Variables the function and the printing functions it calls read."""
    names = {variable for text in body for variable in _VARIABLE_RE.findall(text)}
    for text in body:
        words = shlex.split(text, comments=False, posix=True)
        if words:
            names |= printing.get(words[0], frozenset())
    return frozenset(names)


def _only_prints(
    text: str, printing: dict[str, frozenset[str]], defined: frozenset[str]
) -> bool:
    if "$(" in text or "`" in text:
        return False
    parts = list(shell_statements(text))
    if not parts:
        return True
    for connector, part in parts:
        if connector in {"|", "&"}:
            return False
        if not _only_prints_command(part.strip(), printing, defined):
            return False
    return True


def _only_prints_command(
    text: str, printing: dict[str, frozenset[str]], defined: frozenset[str]
) -> bool:
    try:
        words = shlex.split(text, comments=False, posix=True)
    except ValueError:
        return False
    if not words:
        return True
    command = words[0]
    if command in defined:
        return command in printing
    if command in _TESTS or command in _PRINTERS or command in _CONTROL:
        return True
    if command in _DECLARATIONS:
        return all(
            _DECLARED_RE.match(word) and (not word.startswith("-") or "n" not in word)
            for word in words[1:]
        )
    if _ASSIGNMENT_RE.match(command):
        return all(_ASSIGNMENT_RE.match(word) for word in words)
    return False
