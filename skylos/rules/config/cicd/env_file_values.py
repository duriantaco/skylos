"""Which values a bash ``run:`` block writes to GITHUB_ENV or GITHUB_PATH that
no one outside the workflow can choose (SKY-D300).

A line such as ``NAME=value`` written to ``$GITHUB_ENV`` sets a variable for
every later step; a line break in an attacker's value adds a variable of
their choice. A value is fixed when every expansion in it is:

* a variable the runner sets to its own path, run id or repository fact
  (``$RUNNER_TEMP``, ``$GITHUB_ACTION_PATH``). GitHub does not let a
  workflow override ``GITHUB_*`` or ``RUNNER_*`` names. Branch, ref and actor
  variables (``GITHUB_HEAD_REF``, ``GITHUB_REF_NAME``) are not fixed: whoever
  opens a pull request chooses them;
* a variable the block itself sets, unconditionally and before any use, and
  whose every assignment in the block is fixed. A variable the block does
  not set first may be inherited from an earlier step or a caller, so it is
  not fixed; nor is one that ``read``, ``for`` or ``printf -v`` binds;
* the exit status ``$?``, the shell's process ids, a length ``${#NAME}`` or
  arithmetic ``$((...))``, which are numbers;
* the output of ``dirname``, ``basename`` or ``mktemp`` over fixed
  arguments.

A ``${{ ... }}`` expression is replaced before the shell runs, so quoting
does not hold it: text that contains one is not fixed.

A block that runs ``eval``, ``source``, ``.`` or declares a name reference
can set any variable, so nothing in it is proven fixed.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from skylos.rules.config.cicd import shell_text
from skylos.rules.config.cicd.shell_text import closing, quote_end, statements

RUNNER_FACT_VARIABLES = frozenset(
    {
        "GITHUB_ACTION",
        "GITHUB_ACTION_PATH",
        "GITHUB_API_URL",
        "GITHUB_ENV",
        "GITHUB_EVENT_NAME",
        "GITHUB_EVENT_PATH",
        "GITHUB_GRAPHQL_URL",
        "GITHUB_JOB",
        "GITHUB_OUTPUT",
        "GITHUB_PATH",
        "GITHUB_REPOSITORY",
        "GITHUB_REPOSITORY_ID",
        "GITHUB_REPOSITORY_OWNER",
        "GITHUB_REPOSITORY_OWNER_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_NUMBER",
        "GITHUB_SERVER_URL",
        "GITHUB_SHA",
        "GITHUB_STATE",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_WORKSPACE",
        "RUNNER_ARCH",
        "RUNNER_OS",
        "RUNNER_TEMP",
        "RUNNER_TOOL_CACHE",
    }
)
_FIXED_OUTPUT_COMMANDS = frozenset({"basename", "dirname", "mktemp"})
_NUMERIC_SPECIALS = frozenset("?$!#")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGNMENT_WORD_RE = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\+?=")
_REFERENCE_RE = re.compile(r"\$\{?[#!]?(?P<name>[A-Za-z_][A-Za-z0-9_]*)")
_KEYWORD_DEPTH = {
    "if": 1,
    "case": 1,
    "while": 1,
    "until": 1,
    "for": 1,
    "select": 1,
    "{": 1,
    "fi": -1,
    "esac": -1,
    "done": -1,
    "}": -1,
    "then": 0,
    "do": 0,
    "else": 0,
    "elif": 0,
    "!": 0,
}
_FUNCTION_RE = re.compile(
    r"^(?:function\s+[A-Za-z_][\w-]*(?:\s*\(\s*\))?|[A-Za-z_][\w-]*\s*\(\s*\))\s*"
)
_DECLARATION_WORDS = frozenset({"export", "local", "readonly", "declare", "typeset"})
_OPAQUE_WORDS = frozenset({"eval", "source", "."})
_BINDING_WORDS = frozenset({"read", "mapfile", "readarray", "getopts"})
_LOOP_WORDS = frozenset({"for", "select"})
_UNCONDITIONAL_CONNECTORS = frozenset({"", ";"})
_ECHO_RE = re.compile(r"^echo(?:\s+-[neE]+)*(?:\s+(?P<args>.*))?$", re.DOTALL)


class _Opaque(Exception):
    """The block can set variables its text does not show."""


def _command_is_fixed(command: str, fixed: frozenset[str]) -> bool:
    if any(separator in command for separator in ("|", ";", "&", ">", "<", "\n")):
        return False
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        return False
    if not words or words[0] not in _FIXED_OUTPUT_COMMANDS:
        return False
    return is_fixed_text(command[command.find(words[0]) + len(words[0]) :], fixed)


def _parameter_is_fixed(body: str, fixed: frozenset[str]) -> bool:
    """``${NAME}``, ``${NAME:-word}``, ``${NAME//a/b}``, and ``${#NAME}``,
    a length. ``${!NAME}`` reads a variable chosen at run time."""
    if body in _NUMERIC_SPECIALS:
        return True
    if body.startswith("#") and (
        body[1:] in _NUMERIC_SPECIALS or _NAME_RE.fullmatch(body[1:])
    ):
        return True
    name = _NAME_RE.match(body)
    if name is None:
        return False
    return name.group(0) in fixed and is_fixed_text(body[name.end() :], fixed)


def _group_expansion_end(text: str, index: int, opener: str, fixed: frozenset[str]):
    """``$((...))``, ``$(...)`` or ``${...}`` at ``text[index]``: where it
    ends and whether it is fixed."""
    closer = ")" if opener == "(" else "}"
    end = closing(text, index + 1, opener, closer)
    if end is None:
        return None, False
    if text.startswith("$((", index):
        return end + 1, True
    judge = _command_is_fixed if opener == "(" else _parameter_is_fixed
    return end + 1, judge(text[index + 2 : end], fixed)


def _expansion_end(text: str, index: int, fixed: frozenset[str]):
    """Where the expansion at ``text[index]`` ends and whether it is fixed."""
    following = text[index + 1 : index + 2]
    if following in {"(", "{"}:
        return _group_expansion_end(text, index, following, fixed)
    if following and following in _NUMERIC_SPECIALS:
        return index + 2, True
    name = _NAME_RE.match(text, index + 1)
    if name is None:
        return index + 1, not (following.isdigit() or following in {"@", "*"})
    return name.end(), name.group(0) in fixed


def _fixed_backquote_end(text: str, index: int, fixed: frozenset[str]):
    end = text.find("`", index + 1)
    if end < 0 or not _command_is_fixed(text[index + 1 : end], fixed):
        return None
    return end + 1


def _fixed_step(
    text: str, index: int, fixed: frozenset[str], in_double: bool
) -> int | None:
    """Index after the unit at ``text[index]``, or None when that unit is an
    expansion whose value is not fixed."""
    char = text[index]
    if char == "\\":
        return index + 2
    if char == "'" and not in_double:
        return quote_end(text, index) + 1
    if char == "`":
        return _fixed_backquote_end(text, index, fixed)
    if char == "$":
        end, ok = _expansion_end(text, index, fixed)
        return end if ok else None
    return index + 1


def is_fixed_text(text: str, fixed: frozenset[str]) -> bool:
    """Every expansion in ``text`` yields a fixed value."""
    if "${{" in text:
        return False
    index = 0
    in_double = False
    while index < len(text):
        if text[index] == '"':
            in_double = not in_double
        step = _fixed_step(text, index, fixed, in_double)
        if step is None:
            return False
        index = step
    return True


@dataclass
class _Block:
    values: dict[str, list[str]] = field(default_factory=dict)
    bound: set[str] = field(default_factory=set)
    seeds: dict[str, tuple[int, int]] = field(default_factory=dict)
    references: dict[str, tuple[int, int]] = field(default_factory=dict)
    depth: int = 0


def _leading_keywords(words: list[str], block: _Block) -> list[str]:
    """Drop and apply the reserved words that open or close compound
    commands; return the remaining words."""
    rest = list(words)
    while rest:
        word = rest[0]
        if word in _KEYWORD_DEPTH:
            block.depth += _KEYWORD_DEPTH[word]
            if block.depth < 0:
                raise _Opaque
            rest.pop(0)
            if word in _LOOP_WORDS and rest:
                block.bound.add(rest.pop(0))
            continue
        return rest
    return rest


def _record_values(words: list[str], block: _Block) -> int:
    """Record every ``NAME=word`` among the words; return how many words
    lead the statement as assignments."""
    leading = 0
    for position, word in enumerate(words):
        match = _ASSIGNMENT_WORD_RE.match(word)
        if match is None:
            continue
        block.values.setdefault(match.group("name"), []).append(word[match.end() :])
        if position == leading:
            leading += 1
    return leading


def _command_words(words: list[str]) -> list[str]:
    """The command and its arguments after a declaration keyword and its
    options."""
    if words and words[0] in _DECLARATION_WORDS:
        options = [word for word in words[1:] if word.startswith("-")]
        if any("n" in option for option in options):
            raise _Opaque
        return [word for word in words[1:] if not word.startswith("-")]
    return words


def _bind_command(words: list[str], block: _Block) -> None:
    if not words:
        return
    command = words[0]
    if command in _OPAQUE_WORDS:
        raise _Opaque
    if command in _BINDING_WORDS:
        block.bound.update(
            word for word in words[1:] if _NAME_RE.fullmatch(word) is not None
        )
    elif command == "printf" and len(words) > 2 and words[1] == "-v":
        block.bound.add(words[2])


def _without_function_header(text: str) -> str:
    """``name() { body`` or ``function name { body``: the body part."""
    stripped = text.strip()
    function = _FUNCTION_RE.match(stripped)
    return stripped[function.end() :] if function is not None else text


def _seeds_variables(connector: str, words: list[str], leading: int, block) -> bool:
    """A statement of plain assignments that runs on every pass through the
    block: at its top level, first on its line or after ``;``."""
    return (
        0 < leading == len(words)
        and block.depth == 0
        and connector in _UNCONDITIONAL_CONNECTORS
    )


def _read_statement(
    connector: str, text: str, place: tuple[int, int], block: _Block
) -> None:
    words = _leading_keywords(shell_text.words(_without_function_header(text)), block)
    words = _command_words(words)
    leading = _record_values(words, block)
    _bind_command(words[leading:], block)
    if _seeds_variables(connector, words, leading, block):
        for word in words:
            block.seeds.setdefault(_ASSIGNMENT_WORD_RE.match(word).group("name"), place)


def _read_block(run: str) -> _Block | None:
    block = _Block()
    try:
        for number, line in enumerate(shell_text.logical_lines(run)):
            for match in _REFERENCE_RE.finditer(line):
                block.references.setdefault(
                    match.group("name"), (number, match.start())
                )
            offset = 0
            for connector, text in statements(line):
                offset = line.find(text, offset) + len(text)
                _read_statement(connector, text, (number, offset), block)
    except _Opaque:
        return None
    return block


def fixed_variables(run: str) -> frozenset[str] | None:
    """Names whose value in this bash block is fixed, or None when the
    block's variables cannot be read from its text."""
    block = _read_block(run)
    if block is None:
        return None
    unset = (len(run) + 1, 0)
    seeded = {
        name
        for name, place in block.seeds.items()
        if block.references.get(name, unset) >= place
    }
    fixed = (seeded | RUNNER_FACT_VARIABLES) - block.bound
    while True:
        frozen = frozenset(fixed)
        unfixed = {
            name
            for name in fixed
            if not all(
                is_fixed_text(value, frozen) for value in block.values.get(name, ())
            )
        }
        if not unfixed:
            return frozen
        fixed -= unfixed


def echo_writes_fixed_text(command: str, fixed: frozenset[str] | None) -> bool:
    """``echo "NAME=$FIXED"``: the command whose output is redirected (the
    last one on the line, after any ``test && ...`` guard) is an echo whose
    arguments are all fixed."""
    if fixed is None:
        return False
    *_, (connector, last) = statements(command)
    match = _ECHO_RE.match(last.strip())
    if match is None or connector == "|":
        return False
    return is_fixed_text(match.group("args") or "", fixed)
