"""Directories a shell script works out from its own location.

``HERE="$(cd "$(dirname "$0")" && pwd)"`` names the folder the script file is
in. Nobody who feeds the script data chooses it, so a fixed file name under it
is a fixed file.

* ``fold_directory_lookups`` replaces ``$(cd DIR && pwd)`` with ``DIR``: the
  substitution prints that same directory as an absolute path.
* ``names_bound_by_commands`` lists the variables that ``read``, ``for``,
  ``printf -v`` and similar commands set. The scanner follows assignments
  only, so such a name may hold something else by the time it is used.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

_CD_PREFIXES = frozenset({"CDPATH=", "CDPATH=''", 'CDPATH=""', "builtin", "command"})
_CD_OPTIONS = frozenset({"-P", "-L", "-e", "-Pe", "-eP", "--"})
_PWD_OPTIONS = frozenset({"-P", "-L"})
_DISCARD_RE = re.compile(r"(?:[12]?>{1,2}|&>)(?:/dev/null)?|/dev/null|[12]?>&[12]")
_LOOP_NAME_RE = re.compile(r"\b(?:for|select)\s+([A-Za-z_]\w*)")
_BINDING_COMMAND_RE = re.compile(
    r"\b(?:read|readarray|mapfile|getopts|printf\s+-v)\b([^\n;|&]*)"
)
_NAME_ARGUMENT_RE = re.compile(r"(?<![\w$.{/-])[A-Za-z_]\w*")
_IN_PLACE_RE = re.compile(r"\b([A-Za-z_]\w*)(?:\+=|\[[^\]]*\]\+?=)")
_NAME_REFERENCE_RE = re.compile(
    r"\b(?:declare|local|typeset)\s+-\w*n\w*\s+\w+=[\"']?([A-Za-z_]\w*)"
)


_BARE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_]\w*$")
_ASSIGNMENT_PREFIX_RE = re.compile(r"^[A-Za-z_]\w*=")
_LEAD_KEYWORDS = frozenset({"while", "until", "if", "elif", "then", "do", "else", "!", "time", "builtin", "command"})


def names_bound_by_commands(statements: Iterable[str]) -> frozenset[str]:
    names: set[str] = set()
    for statement in statements:
        text = _without_quoted_text(statement)
        names.update(_LOOP_NAME_RE.findall(text))
        names.update(_IN_PLACE_RE.findall(text))
        names.update(_NAME_REFERENCE_RE.findall(statement))
        for arguments in _BINDING_COMMAND_RE.findall(text):
            names.update(_NAME_ARGUMENT_RE.findall(arguments))
        names.update(_quoted_binding_names(statement))
    return frozenset(names)


def _binding_targets(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens) and (
        tokens[index] in _LEAD_KEYWORDS or _ASSIGNMENT_PREFIX_RE.match(tokens[index])
    ):
        index += 1
    if index >= len(tokens):
        return []
    command = _unquote_simple(tokens[index])
    args = tokens[index + 1 :]
    if command == "printf" and len(args) >= 2 and _unquote_simple(args[0]) == "-v":
        return [args[1]]
    if command in {"read", "readarray", "mapfile", "getopts"}:
        return args
    return []


def _quoted_binding_names(statement: str) -> set[str]:
    """Capture variable names passed as quoted arguments to read/printf -v/etc."""
    from skylos.rules.config.cicd.shell_text import statements as split_stmts, words

    bound: set[str] = set()
    for _connector, part in split_stmts(statement):
        for token in _binding_targets(words(part)):
            target = _unquote_simple(token)
            if target and _BARE_IDENTIFIER_RE.match(target):
                bound.add(target)
    return bound


def _unquote_simple(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "'\"":
        return token[1:-1]
    return token


def _ansi_c_quote_end(text: str, index: int) -> int:
    """Closing quote index for ``$'...'``, honoring backslash escapes."""
    position = index + 2
    while position < len(text):
        if text[position] == "\\":
            position += 2
        elif text[position] == "'":
            return position
        else:
            position += 1
    return len(text)


def _without_quoted_text(text: str) -> str:
    """``text`` with every quoted word part emptied: ``say "read the log"``
    passes the word ``read`` as data, and a command inside ``"$(...)"`` runs
    in a subshell whose variables never reach this script."""
    from skylos.rules.config.cicd.shell_text import quote_end

    parts: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            parts.append(text[index : index + 2])
            index += 2
        elif char == "$" and text[index + 1 : index + 2] == "'":
            parts.append("''")
            index = _ansi_c_quote_end(text, index) + 1
        elif char in "'\"":
            parts.append(char * 2)
            index = quote_end(text, index) + 1
        else:
            parts.append(char)
            index += 1
    return "".join(parts)


def fold_directory_lookups(text: str) -> str:
    if "pwd" not in text:
        return text
    from skylos.rules.config.cicd.shell_text import quote_end

    parts: list[str] = []
    index = 0
    in_double = False
    while index < len(text):
        end = _substitution_end(text, index)
        if end is not None:
            parts.append(_folded_substitution(text[index:end], in_double))
        elif text[index] == "\\":
            end = index + 2
            parts.append(text[index:end])
        elif text[index] == "'" and not in_double:
            end = quote_end(text, index) + 1
            parts.append(text[index:end])
        else:
            end = index + 1
            in_double ^= text[index] == '"'
            parts.append(text[index])
        index = end
    return "".join(parts)


def substitution_bodies(text: str) -> Iterator[str]:
    """Yield expanding substitution bodies, or their first command when the
    statement splitter cut an unquoted substitution at a separator."""
    from skylos.rules.config.cicd.shell_text import quote_end

    pending = [text]
    while pending:
        text = pending.pop()
        if "$(" not in text and "`" not in text:
            continue
        index = 0
        in_double = False
        while index < len(text):
            char = text[index]
            if char == "\\":
                index += 2
            elif char == "'" and not in_double:
                index = quote_end(text, index) + 1
            elif char == '"':
                in_double = not in_double
                index += 1
            else:
                end = _substitution_end(text, index)
                if end is not None:
                    start = index + (1 if char == "`" else 2)
                    body = text[start : end - 1]
                    yield body
                    pending.append(body)
                    index = end
                elif (
                    not in_double
                    and text.startswith("$(", index)
                    and not text.startswith("$((", index)
                ):
                    yield text[index + 2 :]
                    index += 2
                else:
                    index += 1


def _substitution_end(text: str, index: int) -> int | None:
    """Index after the ``$(...)`` or backquoted command at ``text[index]``."""
    from skylos.rules.config.cicd.shell_text import closing

    end = None
    if text.startswith("$(", index) and not text.startswith("$((", index):
        end = closing(text, index + 1, "(", ")")
    elif text[index] == "`":
        end = text.find("`", index + 1)
    return None if end is None or end < 0 else end + 1


def _folded_substitution(substitution: str, in_double: bool) -> str:
    start = 1 if substitution[0] == "`" else 2
    body = substitution[start:-1]
    directory = _looked_up_directory(body)
    if directory is None:
        return substitution[:start] + fold_directory_lookups(body) + substitution[-1]
    return _embedded(fold_directory_lookups(directory), in_double)


def _embedded(word: str, in_double: bool) -> str:
    """``word`` as it reads inside the surrounding text: a quoted word placed
    in double quotes keeps one pair."""
    from skylos.rules.config.cicd.shell_text import quote_end

    if in_double and word[:1] == '"' and quote_end(word, 0) == len(word) - 1:
        return word[1:-1]
    return word


def _looked_up_directory(body: str) -> str | None:
    """``DIR`` when ``body`` is only ``cd DIR`` followed by ``pwd``."""
    from skylos.rules.config.cicd.shell_text import statements, words

    steps = [
        (connector, _kept_words(words(step))) for connector, step in statements(body)
    ]
    if len(steps) != 2 or steps[1][0] not in {"&&", ";"}:
        return None
    change, show = steps[0][1], steps[1][1]
    while change and change[0] in _CD_PREFIXES:
        change = change[1:]
    if change[:1] != ["cd"] or show[:1] != ["pwd"] or set(show[1:]) - _PWD_OPTIONS:
        return None
    directories = [word for word in change[1:] if word not in _CD_OPTIONS]
    if len(directories) != 1 or directories[0].startswith("-"):
        return None
    return directories[0]


def _kept_words(words: list[str]) -> list[str]:
    return [word for word in words if not _DISCARD_RE.fullmatch(word)]
