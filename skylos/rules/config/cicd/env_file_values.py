"""Which values a bash ``run:`` block writes to GITHUB_ENV or GITHUB_PATH that
no one outside the workflow can choose (SKY-D300).

A line such as ``NAME=value`` written to ``$GITHUB_ENV`` sets a variable for
every later step; a line break in an attacker's value adds a variable of
their choice. A value is fixed when every expansion in it is:

* a variable the runner sets to its own path, run id or repository fact
  (``$RUNNER_TEMP``, ``$GITHUB_ACTION_PATH``). GitHub does not let a
  workflow override ``GITHUB_*`` or ``RUNNER_*`` names. The run's own ref
  (``GITHUB_REF``, ``GITHUB_REF_NAME``, ``GITHUB_REF_TYPE``) and a pull
  request's base branch (``GITHUB_BASE_REF``) count as well: for a pull
  request the ref is ``refs/pull/<n>/merge`` or the base branch, any other
  ref takes write access to create, and a git ref name cannot hold a line
  break. The pull request's own branch (``GITHUB_HEAD_REF``) and the actor
  are not fixed: whoever opens the pull request chooses them;
* a variable the block itself sets before any use, and whose every assignment
  in the block is fixed. Setting it in every branch of an ``if ... else``
  counts. A variable the block does not set first may be inherited from an
  earlier step or a caller, so it is not fixed; nor is one that ``read``,
  ``for`` or ``printf -v`` binds;
* a variable of the step's own ``env:`` whose value is text, a repository
  secret or variable, or a runner fact. A job or workflow ``env:`` value can
  be replaced by an earlier step;
* the exit status ``$?``, the shell's process ids, a length ``${#NAME}`` or
  arithmetic ``$((...))``, which are numbers;
* the output of ``dirname``, ``basename`` or ``mktemp`` over fixed
  arguments, and of the random generators ``openssl rand`` and ``uuidgen``.

A ``${{ ... }}`` expression is replaced before the shell runs, so quoting
does not hold it: text that contains one is not fixed, unless the expression
yields only secrets, repository variables, runner facts and literals.

A block that runs ``eval``, ``source``, ``.`` or declares a name reference
can set any variable, so nothing in it is proven fixed.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from skylos.rules.config.cicd import shell_text
from skylos.rules.config.cicd.actions_expressions import (
    ExpressionError,
    flowing_references,
    parse_expression,
    template_spans,
)
from skylos.rules.config.cicd.shell_text import closing, quote_end, statements

RUNNER_FACT_VARIABLES = frozenset(
    {
        "GITHUB_ACTION",
        "GITHUB_ACTION_PATH",
        "GITHUB_API_URL",
        "GITHUB_BASE_REF",
        "GITHUB_ENV",
        "GITHUB_EVENT_NAME",
        "GITHUB_EVENT_PATH",
        "GITHUB_GRAPHQL_URL",
        "GITHUB_JOB",
        "GITHUB_OUTPUT",
        "GITHUB_PATH",
        "GITHUB_REF",
        "GITHUB_REF_NAME",
        "GITHUB_REF_TYPE",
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
# What only the repository's maintainers or the runner can set.
_FIXED_CONTEXTS = (
    "secrets.*",
    "vars.*",
    "github.action_path",
    "github.api_url",
    "github.base_ref",
    "github.event_name",
    "github.job",
    "github.ref",
    "github.ref_name",
    "github.ref_type",
    "github.repository",
    "github.run_attempt",
    "github.run_id",
    "github.run_number",
    "github.server_url",
    "github.sha",
    "github.token",
    "github.workspace",
    "runner.arch",
    "runner.os",
    "runner.temp",
    "runner.tool_cache",
)
_FIXED_OUTPUT_COMMANDS = frozenset(
    {"basename", "dirname", "mktemp", "openssl", "uuidgen"}
)
_NUMERIC_SPECIALS = frozenset("?$!#")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGNMENT_WORD_RE = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\+?=")
_REFERENCE_RE = re.compile(r"\$\{?[#!]?(?P<name>[A-Za-z_][A-Za-z0-9_]*)")
_CLOSING_KEYWORDS = {
    "if": "fi",
    "case": "esac",
    "while": "done",
    "until": "done",
    "for": "done",
    "select": "done",
    "{": "}",
}
_BRANCH_KEYWORDS = frozenset({"then", "elif", "else"})
_KEYWORDS = (
    _BRANCH_KEYWORDS
    | {"do", "!"}
    | set(_CLOSING_KEYWORDS)
    | set(_CLOSING_KEYWORDS.values())
)
_FUNCTION_RE = re.compile(
    r"^(?:function\s+(?P<word>[A-Za-z_][\w-]*)(?:\s*\(\s*\))?"
    r"|(?P<name>[A-Za-z_][\w-]*)\s*\(\s*\))\s*"
)
_DECLARATION_WORDS = frozenset({"export", "local", "readonly", "declare", "typeset"})
_OPAQUE_WORDS = frozenset({"eval", "source", "."})
_BINDING_WORDS = frozenset({"read", "mapfile", "readarray", "getopts"})
_LOOP_WORDS = frozenset({"for", "select"})
_UNCONDITIONAL_CONNECTORS = frozenset({"", ";"})
_SUBSHELL_CONNECTORS = frozenset({"|", "&"})
_ECHO_RE = re.compile(r"^echo(?:\s+-[neE]+)*(?:\s+(?P<args>.*))?$", re.DOTALL)
_GROUP_WRITE_RE = re.compile(
    r"^\s*(?P<opening>\{\s+(?P<body>.*;)\s*)?\}\s*(?:>>?|\|\s*tee(?:\s+-a)?)\s*"
    r"[\"']?\$\{?GITHUB_(?:ENV|PATH)\}?[\"']?\s*$"
)


class _Opaque(Exception):
    """The block can set variables its text does not show."""


def _command_is_fixed(command: str, fixed: frozenset[str]) -> bool:
    if any(separator in command for separator in ("|", ";", "&", ">", "<", "\n")):
        return False
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        return False
    if not words or not _prints_fixed_output(words):
        return False
    return is_fixed_text(command[command.find(words[0]) + len(words[0]) :], fixed)


def _prints_fixed_output(words: list[str]) -> bool:
    """Whether a command's output depends on its arguments and the machine
    alone, never on a file's contents."""
    if words[0] == "openssl":
        return words[1:2] == ["rand"]
    return words[0] in _FIXED_OUTPUT_COMMANDS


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
class _Compound:
    """An open ``if``, loop, ``case`` or ``{`` group. ``before`` and ``ends``
    hold the variables certainly set ahead of it and at the end of each of
    its finished branches."""

    keyword: str
    certain: bool
    before: frozenset[str]
    ends: list[frozenset[str]] = field(default_factory=list)
    has_else: bool = False


@dataclass
class _Block:
    values: dict[str, list[str]] = field(default_factory=dict)
    bound: set[str] = field(default_factory=set)
    # Variables certainly set at this point, and those read while they were not.
    assigned: frozenset[str] = frozenset()
    inherited: set[str] = field(default_factory=set)
    compounds: list[_Compound] = field(default_factory=list)
    before_last: frozenset[str] = frozenset()


def _open_compound(keyword: str, connector: str, block: _Block) -> None:
    certain = keyword == "if" and connector in _UNCONDITIONAL_CONNECTORS
    block.compounds.append(_Compound(keyword, certain, block.assigned))


def _enter_branch(keyword: str, block: _Block) -> None:
    if not block.compounds:
        raise _Opaque
    compound = block.compounds[-1]
    if keyword != "then":
        compound.ends.append(block.assigned)
        compound.has_else |= keyword == "else"
    block.assigned = compound.before


def _close_compound(keyword: str, block: _Block) -> None:
    if not block.compounds:
        raise _Opaque
    compound = block.compounds.pop()
    if _CLOSING_KEYWORDS[compound.keyword] != keyword:
        raise _Opaque
    after = compound.before
    if compound.certain and compound.has_else:
        after = block.assigned.intersection(*compound.ends)
    block.assigned = after
    block.before_last = compound.before


def _leading_keywords(words: list[str], connector: str, block: _Block) -> list[str]:
    """Drop and apply the reserved words that open, divide or close compound
    commands; return the remaining words."""
    rest = list(words)
    while rest and rest[0] in _KEYWORDS:
        word = rest.pop(0)
        if word in _CLOSING_KEYWORDS:
            _open_compound(word, connector, block)
        elif word in _BRANCH_KEYWORDS:
            _enter_branch(word, block)
            connector = ""
        elif word not in {"do", "!"}:
            _close_compound(word, block)
        if word in _LOOP_WORDS and rest:
            block.bound.add(rest.pop(0))
    return rest


def _record_values(words: list[str], block: _Block) -> int:
    """Record every ``NAME=word`` among the words; return how many words
    lead the statement as assignments."""
    leading = 0
    for position, word in enumerate(words):
        match = _ASSIGNMENT_WORD_RE.match(word)
        if match is None:
            continue
        name = match.group("name")
        block.values.setdefault(name, []).append(word[match.end() :])
        if word[: match.end()].endswith("+=") and name not in block.assigned:
            block.inherited.add(name)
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
    """``name() { body`` or ``function name { body``: the body part. A block
    that gives a trusted command a new meaning proves nothing."""
    stripped = text.strip()
    function = _FUNCTION_RE.match(stripped)
    if function is None:
        return text
    if (function.group("word") or function.group("name")) in _FIXED_OUTPUT_COMMANDS:
        raise _Opaque
    return stripped[function.end() :]


def _certainly_runs(connector: str, block: _Block) -> bool:
    """A statement that runs on every pass through its branch: first on its
    line or after ``;``, and outside loops, ``case`` and functions."""
    return connector in _UNCONDITIONAL_CONNECTORS and all(
        compound.certain for compound in block.compounds
    )


def _read_statement(connector: str, text: str, block: _Block) -> None:
    if connector in _SUBSHELL_CONNECTORS:
        # The command before ``|`` or ``&`` ran in a subshell.
        block.assigned &= block.before_last
    block.before_last = block.assigned
    body = _without_function_header(text)
    words = _leading_keywords(shell_text.words(body), connector, block)
    references = {match.group("name") for match in _REFERENCE_RE.finditer(text)}
    block.inherited |= references - block.assigned
    words = _command_words(words)
    leading = _record_values(words, block)
    _bind_command(words[leading:], block)
    if 0 < leading == len(words) and _certainly_runs(connector, block):
        block.assigned |= {_ASSIGNMENT_WORD_RE.match(word).group("name") for word in words}


def _read_block(run: str) -> _Block | None:
    block = _Block()
    try:
        for line in shell_text.logical_lines(run):
            for connector, text in statements(line):
                _read_statement(connector, text, block)
    except _Opaque:
        return None
    return block


def with_fixed_expressions(text: str) -> str:
    """``text`` with every ``${{ ... }}`` that yields only fixed values
    replaced by plain text."""
    parts = []
    position = 0
    for expression, start, end in template_spans(text):
        if not _expression_is_fixed(expression):
            continue
        parts.extend((text[position:start], "fixed"))
        position = end
    return "".join(parts) + text[position:]


def _expression_is_fixed(expression: str) -> bool:
    try:
        references = flowing_references(parse_expression(expression))
    except (ExpressionError, RecursionError):
        return False
    return all(
        any(reference.is_exactly(context) for context in _FIXED_CONTEXTS)
        for reference in references
    )


def fixed_environment(env: Any) -> frozenset[str]:
    """Names in a step's own ``env:`` whose value no outsider can choose."""
    if not isinstance(env, dict):
        return frozenset()
    return frozenset(
        str(name)
        for name, value in env.items()
        if "${{" not in with_fixed_expressions(str(value))
    )


def fixed_variables(
    run: str, environment: frozenset[str] = frozenset()
) -> frozenset[str] | None:
    """Names whose value in this bash block is fixed, or None when the
    block's variables cannot be read from its text. ``environment`` holds the
    fixed names the step starts with."""
    block = _read_block(run)
    if block is None:
        return None
    set_first = set(block.values) - block.inherited
    fixed = (set_first | environment | RUNNER_FACT_VARIABLES) - block.bound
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


def group_writes_fixed_text(lines: list[str], fixed: frozenset[str] | None) -> bool:
    """``{ echo ...; echo ...; } >> "$GITHUB_ENV"``: the group closed on the
    last of ``lines`` only echoes fixed text."""
    close = _GROUP_WRITE_RE.match(lines[-1])
    if fixed is None or close is None:
        return False
    if close.group("opening") is not None:
        body = [close.group("body")]
    else:
        body = _group_lines(lines[:-1])
    if not body:
        return False
    commands = [
        (connector, text.strip())
        for line in shell_text.logical_lines("\n".join(body))
        for connector, text in statements(line)
        if text.strip()
    ]
    return bool(commands) and all(
        connector != "|"
        and (match := _ECHO_RE.match(text)) is not None
        and is_fixed_text(match.group("args") or "", fixed)
        for connector, text in commands
    )


def _group_lines(lines: list[str]) -> list[str]:
    """The lines after the ``{`` that opens the group ending after ``lines``."""
    depth = 0
    for index in range(len(lines) - 1, -1, -1):
        line = lines[index].strip()
        if line.startswith("}"):
            depth += 1
        elif line.endswith("{"):
            if depth == 0:
                return lines[index + 1 :] if line == "{" else []
            depth -= 1
    return []
