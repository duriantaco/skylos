from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from skylos.rules.config.cicd.shell_text import statements as shell_statements
from skylos.security.command_guard import findings_for_command
from skylos.visitors.languages.shell.functions import (
    printing_functions,
    split_function_header,
)
from skylos.visitors.languages.shell.script_location import (
    fold_directory_lookups,
    names_bound_by_commands,
    substitution_bodies,
)
from skylos.visitors.languages.shell.structure import ShellStructure, shell_structure

_ARGUMENT_RE = re.compile(
    r"\$(?:[1-9]\d*|[@*])|\$\{(?:0*[1-9]\d*|[@*])(?:[:?+\-][^}]*)?\}"
)
_SCRIPT_NAME_RE = re.compile(r"\$0|\$\{0(?:[:?+\-][^}]*)?\}")
_VAR_REF_RE = re.compile(
    r"\$(?P<simple>[A-Za-z_][A-Za-z0-9_]*)|\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?:[:?+\-][^}]*)?\}"
)
_ASSIGN_RE = re.compile(
    r"^(?:(?:local|declare|typeset|readonly|export)\b(?:\s+-[A-Za-z]+\b)*)?\s*"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=(?P<rhs>.+)$"
)
_READ_RE = re.compile(
    r"^(?:(?:while|until|if|elif|then|do|else|!|\{)\s+)*"
    r"(?:IFS=\\?[^\s]*\s+)?read(?:\s+|$)(?P<args>.*)$"
)
_SHELL_NAMES = {"bash", "dash", "ksh", "sh", "zsh"}
_SCRIPT_RUNNERS = _SHELL_NAMES | {"runuser", "su"}
_ROOT_IDENTITY_TEXT_RE = re.compile(r"\bE?UID\b|\bid\s+-u\b")
_URL_FETCHERS = {"curl", "wget"}
_PATH_SINKS = {
    "cat",
    "chmod",
    "chown",
    "cp",
    "head",
    "less",
    "ln",
    "mkdir",
    "more",
    "mv",
    "rm",
    "rmdir",
    "tail",
    "tar",
    "touch",
    "unzip",
}
_COMMAND_PREFIXES = {"command", "env", "nohup", "time"}
_CONTROL_KEYWORDS = frozenset({"!", "{", "do", "elif", "else", "if", "then", "until", "while"})
_PRIVILEGE_WRAPPERS = {"doas", "runuser", "setpriv", "su", "sudo"}
_SU_VALUE_OPTIONS = {
    "-c",
    "--command",
    "-g",
    "--group",
    "-G",
    "--supp-group",
    "-s",
    "--shell",
    "-w",
    "--whitelist-environment",
    "--session-command",
}
_WRAPPER_VALUE_OPTIONS = {
    "doas": {"-C", "-u"},
    "runuser": _SU_VALUE_OPTIONS | {"-u", "--user"},
    "su": _SU_VALUE_OPTIONS,
    "setpriv": {
        "--ambient-caps",
        "--apparmor-profile",
        "--bounding-set",
        "--egid",
        "--euid",
        "--groups",
        "--inh-caps",
        "--landlock-access",
        "--landlock-rule",
        "--pdeathsig",
        "--regid",
        "--reuid",
        "--rgid",
        "--ruid",
        "--seccomp-filter",
        "--securebits",
        "--selinux-label",
    },
    "sudo": {
        "-C",
        "-D",
        "-R",
        "-T",
        "-U",
        "-g",
        "-h",
        "-p",
        "-r",
        "-t",
        "-u",
        "--chdir",
        "--chroot",
        "--close-from",
        "--command-timeout",
        "--group",
        "--host",
        "--other-user",
        "--prompt",
        "--role",
        "--type",
        "--user",
    },
}
_USER_OPTIONS = {"-u", "--user", "--reuid"}
_SCRIPT_OPTIONS = {"-c", "--command"}
_ROOT_USERS = {"root", "0", "#0"}
_SHELL_COMMAND_FLAG_RE = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")
_SHELL_ARGUMENT_END_RE = re.compile(r"^(?:\|&?|&&?|\|\||;|\d*[<>]|&>)")
_ENV_ASSIGNMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*)$", re.S
)
_SUBSTITUTION_RE = re.compile(
    r"\$\(\s*(?!\()(?P<command>[^\s)`]*)(?P<rest>[^()`]*)|`\s*(?P<backtick>[^\s`]*)(?P<tail>[^`]*)"
)
_PATH_TRANSFORMS = {"basename", "dirname", "realpath"}
_TEXT_EMITTERS = {"echo", "printf"}
_SILENT_BUILTINS = {"true", "false", ":"}
_STDIN_FILTER_VALUE_OPTIONS = {
    "cut": {"-b", "-c", "-d", "-f", "--bytes", "--characters", "--delimiter",
            "--fields", "--output-delimiter"},
    "grep": {"-A", "-B", "-C", "-e", "-f", "-m", "--after-context",
             "--before-context", "--context", "--file", "--max-count",
             "--regexp", "--label"},
}  # fmt: skip
_RECURSIVE_GREP_OPTIONS = {"--recursive", "--dereference-recursive", "--directories"}
_FUNCTION_ORIGIN = frozenset({"function"})
_ARGV_ORIGIN = frozenset({"argv"})
# The path the script was started by (``$0``) and folders worked out from it.
_SCRIPT_ORIGIN = frozenset({"script"})
_CANONICAL_READLINK_RE = re.compile(
    r"(?:^|\s)(?:-[A-Za-z]*[efm][A-Za-z]*|--canonicalize\S*)(?:\s|$)"
)
_SEVERITY_BELOW = {
    "CRITICAL": "HIGH",
    "HIGH": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}
_MAX_INNER_SHELLS = 3
_CAPABILITY_OPTIONS = {"--ambient-caps", "--bounding-set", "--inh-caps"}
_GROUP_FLAGS = {"--clear-groups", "--init-groups"}
_ACCOUNT_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9._-]*\$?")
_MAX_ACCOUNT_ID = 4294967295
_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_PRIVILEGE_DROP_RULES = {"SKY-D212", "SKY-D215"}
_ROOT_ONLY_SUFFIX = (
    " The script exits unless it runs as root; the risk is a less-trusted "
    "user running it through sudo or another privileged wrapper."
)
_ROOT_ONLY_MESSAGES = {
    "SKY-D212": "Shell command execution receives the script's own command-line arguments."
    + _ROOT_ONLY_SUFFIX,
    "SKY-D215": "A path from the script's own command-line arguments reaches a filesystem sink without basename or canonical path validation."
    + _ROOT_ONLY_SUFFIX,
    "SKY-D216": "A URL from the script's own command-line arguments reaches curl or wget."
    + _ROOT_ONLY_SUFFIX,
}
_SCRIPT_ARGUMENT_MESSAGES = {
    "SKY-D212": "Shell command execution receives the script's own command-line "
    "arguments, which whoever runs the script chooses. If a less-trusted caller "
    "can run it, use fixed commands and quote every argument.",
    "SKY-D215": "A path from the script's own command-line arguments reaches a "
    "filesystem sink without basename or canonical path validation; whoever runs "
    "the script chooses it.",
    "SKY-D216": "A URL from the script's own command-line arguments reaches curl or "
    "wget; whoever runs the script chooses it.",
}
_OPTIONS_WITH_VALUES = {
    "-C",
    "-H",
    "-I",
    "-O",
    "-X",
    "-b",
    "-c",
    "-d",
    "-e",
    "-f",
    "-g",
    "-h",
    "-i",
    "-k",
    "-o",
    "-p",
    "-u",
    "--config",
    "--connect-timeout",
    "--data",
    "--data-binary",
    "--directory-prefix",
    "--execute",
    "--header",
    "--method",
    "--output",
    "--post-data",
    "--post-file",
    "--user",
}
_PREFIX_OPTIONS_WITH_VALUES = {
    "env": {"-C", "-S", "-u"},
}
_REDIRECT_RE = re.compile(
    # Bash <<< supplies a string, while << introduces a heredoc. Neither
    # operand is a filesystem path. The lookbehind also prevents matching
    # the final < inside either operator as a separate input redirection.
    r"(?<![\d<])(?:>>?|<(?!<))\s*(?P<target>(?:\"[^\"]+\"|'[^']+'|\S+))"
)

_COMMAND_FINDING = (
    "SKY-D212",
    "Shell command execution receives untrusted input; use fixed commands and strict allowlists.",
    "CRITICAL",
)
_PATH_FINDING = (
    "SKY-D215",
    "User-controlled shell path reaches a filesystem sink without basename or canonical path validation.",
    "HIGH",
)
_SSRF_FINDING = (
    "SKY-D216",
    "User-controlled URL reaches curl or wget; validate outbound destinations against an allowlist.",
    "CRITICAL",
)


_FUNCTION_HEADER_RE = re.compile(
    r"^(?:function\s+(?P<kw>[A-Za-z_][\w:-]*)\s*(?:\(\s*\))?|(?P<name>[A-Za-z_][\w:-]*)\s*\(\s*\))\s*\{?$"
)


@dataclass
class _ShellState:
    tainted_vars: set[str] = field(default_factory=set)
    path_sanitized_vars: set[str] = field(default_factory=set)
    # Whether ``$1``/``$@`` are untrusted at the current statement: always at
    # script level (command-line arguments); inside a function only when some
    # call site passes untrusted data (``download "$CONST_URL"`` is not).
    positional_tainted: bool = True
    origins: dict[str, set[str]] = field(default_factory=dict)
    positional_origins: frozenset[str] = frozenset({"argv"})
    script_name_origins: frozenset[str] = _SCRIPT_ORIGIN
    command_bound_names: frozenset[str] = frozenset()
    printing_functions: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass
class _Invocation:
    index: int | None = None
    privileged: bool = False
    wrapper: str | None = None
    user: str | None = None
    script: str | None = None
    script_index: int | None = None
    options: dict[str, str] = field(default_factory=dict)
    flags: set[str] = field(default_factory=set)
    environment: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class _SinkTaint:
    origins: frozenset[str]
    user: str | None = None
    wrapped: bool = False


def _function_scopes(statements: list[tuple[int, str]]) -> list[str | None]:
    """Enclosing shell function name for every statement (None at top level)."""
    scopes: list[str | None] = []
    stack: list[tuple[str | None, int]] = []  # (function name, brace depth)
    depth = 0
    pending_function: str | None = None
    for _line_no, statement in statements:
        text = statement.strip()
        header = _FUNCTION_HEADER_RE.match(text)
        current = next((name for name, _ in reversed(stack) if name), None)
        if header:
            name = header.group("kw") or header.group("name")
            scopes.append(current)
            if text.endswith("{"):
                depth += 1
                stack.append((name, depth))
            else:
                pending_function = name
            continue
        if pending_function is not None and text == "{":
            depth += 1
            stack.append((pending_function, depth))
            pending_function = None
            scopes.append(current)
            continue
        pending_function = None
        scopes.append(current)
        opens_brace = (
            text == "{"
            or text.startswith(("{ ", "{\t"))
            or (text.endswith("{") and not text.endswith("${"))
        )
        closes_brace = text.startswith("}") or text.endswith((" }", "\t}"))
        if opens_brace and not closes_brace:
            depth += 1
            stack.append((None, depth))
        elif closes_brace and not opens_brace:
            if stack and stack[-1][1] == depth:
                stack.pop()
            depth = max(depth - 1, 0)
    return scopes


def _tainted_functions(
    statements: list[tuple[int, str]], scopes: list[str | None]
) -> dict[str, frozenset[str]]:
    """Functions whose positional parameters can carry untrusted data, with
    where that data comes from: the origins of the tainted arguments at the
    script's own call sites."""
    functions = {scope for scope in scopes if scope}
    edges: set[tuple[str | None, str]] = set()
    origins: dict[str, set[str]] = {}
    for _ in range(4):
        before = {name: set(found) for name, found in origins.items()}
        _collect_call_origins(statements, scopes, functions, edges, origins)
        if origins == before:
            break
    # A function that is never called from code that runs (top level or a
    # reached function) is a library entry point: its arguments come from
    # whoever sources the script.
    reached: set[str] = set()
    while True:
        more = {
            callee
            for caller, callee in edges
            if callee not in reached and (caller is None or caller in reached)
        }
        if not more:
            break
        reached |= more
    tainted = {name: frozenset(found) for name, found in origins.items()}
    for name in functions - reached:
        tainted[name] = _FUNCTION_ORIGIN
    return tainted


def _collect_call_origins(
    statements: list[tuple[int, str]],
    scopes: list[str | None],
    functions: set[str],
    edges: set[tuple[str | None, str]],
    origins: dict[str, set[str]],
) -> None:
    """One pass over the script, adding the origins of the tainted arguments
    each call of a script function passes and recording caller -> callee edges."""
    state = _script_state(statements, scopes)
    for (_line_no, statement), scope in zip(statements, scopes):
        text = statement.strip()
        state.positional_tainted = scope is None or scope in origins
        state.positional_origins = (
            _ARGV_ORIGIN if scope is None else frozenset(origins.get(scope, ()))
        )
        _handle_read(text, state)
        _handle_assignment(text, state)
        for name, arguments, _in_substitution in _function_calls(text, functions):
            edges.add((scope, name))
            found = set().union(*(_taint_origins(arg, state) for arg in arguments))
            if found:
                origins.setdefault(name, set()).update(found)


def _function_calls(
    text: str, functions: set[str]
) -> list[tuple[str, list[str], bool]]:
    """Calls of this script's functions in a statement: as its command and
    inside its command substitutions, such as ``"$(size_of "$f")"``."""
    calls = []
    tokens = _shell_tokens(text)
    idx = _command_index(tokens)
    if idx is not None and tokens[idx] in functions:
        calls.append((tokens[idx], tokens[idx + 1 :], False))
    for body in substitution_bodies(text):
        for _, statement in shell_statements(body):
            tokens = _shell_tokens(statement)
            idx = _command_index(tokens)
            if idx is not None and tokens[idx] in functions:
                calls.append((tokens[idx], tokens[idx + 1 :], True))
    return calls


def _script_state(
    statements: list[tuple[int, str]], scopes: list[str | None]
) -> _ShellState:
    return _ShellState(
        command_bound_names=names_bound_by_commands(text for _line, text in statements),
        printing_functions=printing_functions(statements, scopes),
    )


def scan_danger(file_path: str, source: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    statements = _iter_statements(source)
    scopes = _function_scopes(statements)
    state = _script_state(statements, scopes)
    tainted_functions = _tainted_functions(statements, scopes)
    structure = None
    if _ROOT_IDENTITY_TEXT_RE.search(source):
        structure = shell_structure(source)

    for (line_no, statement), scope in zip(statements, scopes):
        text = statement.strip()
        if not text:
            continue

        state.positional_tainted = scope is None or scope in tainted_functions
        state.positional_origins = _positional_origins(
            scope, structure, line_no, tainted_functions
        )
        _handle_read(text, state)
        _handle_assignment(text, state)

        for finding in findings_for_command(text, file_path, line_no):
            _add_existing_finding(findings, seen, finding)
        for spec, taint in _statement_sinks(text, state, 0):
            _add_finding(
                findings,
                seen,
                _assessed(spec, taint, structure, line_no),
                file_path,
                line_no,
            )

    return findings


def _positional_origins(
    scope: str | None,
    structure: ShellStructure | None,
    line_no: int,
    function_origins: dict[str, frozenset[str]] | None = None,
) -> frozenset[str]:
    if scope is not None:
        return (function_origins or {}).get(scope) or _FUNCTION_ORIGIN
    if structure is None:
        return _ARGV_ORIGIN
    if structure.in_function(line_no):
        return _FUNCTION_ORIGIN
    if structure.positionals_rebound:
        return frozenset({"rebound"})
    return _ARGV_ORIGIN


def _assessed(
    spec: tuple[str, str, str],
    taint: _SinkTaint,
    structure: ShellStructure | None,
    line_no: int,
) -> tuple[str, str, str, dict]:
    rule_id, message, severity = spec
    reasons = []
    lowered = severity
    # The script's own command-line arguments are chosen by whoever runs it,
    # like a Python CLI argument: a review signal, not a listed injection
    # (reporting.listing.is_unproven_source_review).
    script_arguments = bool(taint.origins) and set(taint.origins) <= {"argv"}
    if script_arguments:
        message = _SCRIPT_ARGUMENT_MESSAGES[rule_id]
    if (
        structure is not None
        and structure.root_gate_covers(line_no)
        and taint.origins == {"argv"}
    ):
        reasons.append("root_only_script_arguments")
        message = _ROOT_ONLY_MESSAGES[rule_id]
        lowered = _SEVERITY_BELOW[lowered]
    if taint.user is not None and rule_id in _PRIVILEGE_DROP_RULES:
        reasons.append("privilege_drop")
        message = (
            f"{message} It runs as the non-root user '{taint.user}', "
            "which limits the impact."
        )
        lowered = _SEVERITY_BELOW[lowered]
    review = {}
    if script_arguments:
        review = {
            "review_item": {"kind": "unproven_source", "blocking": False},
            "metadata": {"shell_source": "script_arguments"},
        }
        message = f"Review (not listed, not blocking): {message}"
    if not reasons:
        return rule_id, message, severity, review
    return (
        rule_id,
        message,
        lowered,
        {
            "severity_reason": "_and_".join(reasons),
            "original_severity": severity,
            **review,
        },
    )


def _iter_statements(source: str) -> list[tuple[int, str]]:
    statements: list[tuple[int, str]] = []
    pending = ""
    pending_line = 1
    heredoc_end: str | None = None

    for line_no, raw in enumerate(source.splitlines(), 1):
        if heredoc_end is not None:
            if raw.strip() == heredoc_end:
                heredoc_end = None
            continue

        line = _strip_inline_comment(raw).rstrip()
        if not line:
            # The newline ending a blank/comment-only physical line is not
            # escaped. It terminates any command continued onto that line.
            if pending:
                statements.extend((pending_line, part) for part in _statement_parts(pending))
                pending = ""
            continue

        marker = _heredoc_marker(line)
        if marker is not None:
            heredoc_end = marker

        if pending:
            pending += line.lstrip()
        else:
            pending = line
            pending_line = line_no

        if pending.endswith("\\"):
            pending = pending[:-1]
            continue

        statements.extend((pending_line, part) for part in _statement_parts(pending))
        pending = ""

    if pending:
        statements.extend((pending_line, part) for part in _statement_parts(pending))

    return statements


def _statement_parts(line: str) -> list[str]:
    return [
        part
        for statement in _split_shell_statements(fold_directory_lookups(line))
        for part in split_function_header(statement)
    ]


def _strip_inline_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _heredoc_marker(line: str) -> str | None:
    match = re.search(r"<<-?\s*['\"]?(?P<marker>[A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
    if match:
        return match.group("marker")
    return None


def _split_shell_statements(line: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    idx = 0

    while idx < len(line):
        char = line[idx]
        if escaped:
            escaped = False
            idx += 1
            continue
        if char == "\\":
            escaped = True
            idx += 1
            continue
        if quote:
            if char == quote:
                quote = None
            idx += 1
            continue
        if char in {"'", '"'}:
            quote = char
            idx += 1
            continue
        if char == ";" or line.startswith("&&", idx) or line.startswith("||", idx):
            part = line[start:idx].strip()
            if part:
                parts.append(part)
            idx += 2 if line.startswith(("&&", "||"), idx) else 1
            start = idx
            continue
        idx += 1

    tail = line[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _handle_read(statement: str, state: _ShellState) -> None:
    match = _READ_RE.match(statement)
    if not match:
        return

    tokens = _shell_tokens(match.group("args"))
    names: list[str] = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token in {"-a", "-d", "-n", "-N", "-p", "-t", "-u"}:
            skip_next = True
            continue
        if token.startswith("-") or "=" in token:
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            names.append(token)

    for name in names:
        state.tainted_vars.add(name)
        state.origins[name] = {"read"}
        state.path_sanitized_vars.discard(name)


def _handle_assignment(statement: str, state: _ShellState) -> None:
    match = _ASSIGN_RE.match(statement)
    if not match:
        return

    name = match.group("name")
    rhs = match.group("rhs").strip()
    origins = _taint_origins(rhs, state)
    if name == "BASH_ARGV0":
        state.script_name_origins = frozenset(origins)
    if "script" in origins:
        origins |= _other_origins(name, state)
    if origins:
        state.tainted_vars.add(name)
        state.origins[name] = origins
        if _path_expr_is_sanitized(rhs, state):
            state.path_sanitized_vars.add(name)
        else:
            state.path_sanitized_vars.discard(name)
    else:
        state.tainted_vars.discard(name)
        state.origins.pop(name, None)
        state.path_sanitized_vars.discard(name)


def _other_origins(name: str, state: _ShellState) -> set[str]:
    """What else a variable given the script's own location may hold: a value
    set by a command this scan does not follow, or the one it had before,
    since this assignment can sit on one branch only."""
    if name in state.command_bound_names:
        return {"unknown"}
    return state.origins.get(name, set()) - _SCRIPT_ORIGIN


def _outside_origins(expr: str, state: _ShellState) -> set[str]:
    """Origins of a path or URL, without the script's own location."""
    return _taint_origins(expr, state) - _SCRIPT_ORIGIN


def _code_origins(origins: set[str]) -> set[str]:
    """In text a shell runs as code, the script's own path is one more value
    whoever starts the script chooses."""
    if "script" not in origins:
        return origins
    return (origins - _SCRIPT_ORIGIN) | _ARGV_ORIGIN


def _statement_sinks(
    statement: str, state: _ShellState, depth: int
) -> list[tuple[tuple[str, str, str], _SinkTaint]]:
    found = _command_sinks(statement, state, depth)
    url = _url_sink_taint(statement, state)
    if url is not None:
        found.append((_SSRF_FINDING, url))
    path = _path_sink_taint(statement, state)
    if path is not None:
        found.append((_PATH_FINDING, path))
    return found


def _command_sinks(
    statement: str, state: _ShellState, depth: int
) -> list[tuple[tuple[str, str, str], _SinkTaint]]:
    tokens = _shell_tokens(statement)
    if not tokens:
        return []
    expansions: list[str | None] = [None] * len(tokens)
    if any(_command_name(token) in _SCRIPT_RUNNERS for token in tokens):
        expansions = _outer_expansions(statement, tokens)
    found = []
    for segment in _pipeline_segments(list(zip(tokens, expansions))):
        found.extend(_segment_command_sinks(segment, state, depth))
    return found


def _pipeline_segments(words: list[tuple[str, str | None]]) -> list[list]:
    segments: list[list] = [[]]
    for word in words:
        if word[0] in {"|", "|&"}:
            segments.append([])
        else:
            segments[-1].append(word)
    return [segment for segment in segments if segment]


def _segment_command_sinks(
    words: list[tuple[str, str | None]], state: _ShellState, depth: int
) -> list[tuple[tuple[str, str, str], _SinkTaint]]:
    tokens = [token for token, _expansion in words]
    expansions = [expansion for _token, expansion in words]
    invocation = _invocation(tokens)
    if invocation.script is not None:
        expansion = None
        if invocation.script_index is not None:
            expansion = expansions[invocation.script_index]
        return _script_sinks(invocation.script, expansion, [], invocation, state, depth)
    command_idx = invocation.index
    if command_idx is None:
        return []
    command = _command_name(tokens[command_idx])
    if command in {"eval", "source"} or tokens[command_idx] == ".":
        text = " ".join(tokens[command_idx + 1 :])
        if command == "eval":
            origins = _code_origins(_taint_origins(text, state))
        else:
            origins = _outside_origins(text, state)
        if not origins:
            return []
        return [(_COMMAND_FINDING, _wrapped_taint(origins, invocation))]
    if command not in _SHELL_NAMES:
        return []
    flag_idx = _shell_command_flag(tokens, command_idx)
    if flag_idx is None:
        return []
    arguments = _shell_arguments(tokens[flag_idx + 1 :])
    if not arguments:
        return []
    return _script_sinks(
        arguments[0],
        expansions[flag_idx + 1],
        arguments[1:],
        invocation,
        state,
        depth,
    )


def _wrapped_taint(origins: set[str], invocation: _Invocation) -> _SinkTaint:
    return _SinkTaint(
        frozenset(origins), _dropped_user(invocation), invocation.privileged
    )


def _script_sinks(
    script: str,
    expansion: str | None,
    arguments: list[str],
    invocation: _Invocation,
    state: _ShellState,
    depth: int,
) -> list[tuple[tuple[str, str, str], _SinkTaint]]:
    environment = _environment_origins(invocation.environment, state)
    if expansion is None:
        expansion = script
    expanded = _taint_origins(expansion, state)
    if expanded or depth >= _MAX_INNER_SHELLS:
        origins = expanded | _taint_origins(
            " ".join([script, *arguments]), state, environment
        )
        if not origins:
            return []
        return [(_COMMAND_FINDING, _wrapped_taint(_code_origins(origins), invocation))]
    inner = _inner_state(invocation, environment, arguments, state)
    inner.command_bound_names |= names_bound_by_commands([script])
    user = _dropped_user(invocation)
    found = []
    for _line_no, statement in _iter_statements(script):
        text = statement.strip()
        if not text:
            continue
        _handle_read(text, inner)
        _handle_assignment(text, inner)
        for spec, taint in _statement_sinks(text, inner, depth + 1):
            effective_user = user
            if taint.wrapped:
                effective_user = taint.user
            found.append(
                (
                    spec,
                    _SinkTaint(
                        taint.origins,
                        effective_user,
                        invocation.privileged or taint.wrapped,
                    ),
                )
            )
    return found


def _inner_state(
    invocation: _Invocation,
    environment: dict[str, set[str]],
    arguments: list[str],
    state: _ShellState,
) -> _ShellState:
    inner = _ShellState(
        tainted_vars=set(state.tainted_vars),
        path_sanitized_vars=set(state.path_sanitized_vars),
        origins={name: set(origins) for name, origins in state.origins.items()},
        script_name_origins=frozenset(
            _taint_origins(arguments[0], state) if arguments else ()
        ),
        command_bound_names=state.command_bound_names,
    )
    for name in invocation.environment:
        inner.tainted_vars.discard(name)
        inner.path_sanitized_vars.discard(name)
        inner.origins.pop(name, None)
    for name, origins in environment.items():
        inner.tainted_vars.add(name)
        inner.origins[name] = set(origins)
    positional: set[str] = set()
    for argument in arguments[1:]:
        positional |= _taint_origins(argument, state)
    inner.positional_tainted = bool(positional)
    inner.positional_origins = frozenset(positional)
    return inner


def _outer_expansions(statement: str, tokens: list[str]) -> list[str | None]:
    """For every token, the text the calling shell expands before running it.

    Single-quoted text reaches the command unexpanded. When the raw words do
    not line up with ``tokens``, every token counts as fully expanded.
    """
    raw = _raw_words(statement)
    unknown: list[str | None] = [None] * len(tokens)
    if raw is None or len(raw) != len(tokens):
        return unknown
    expansions: list[str | None] = []
    for word, token in zip(raw, tokens):
        try:
            decoded = shlex.split(word, comments=False, posix=True)
        except ValueError:
            return unknown
        if decoded != [token]:
            return unknown
        expansions.append(_expanded_text(word))
    return expansions


def _raw_words(statement: str) -> list[str] | None:
    words: list[str] = []
    start: int | None = None
    idx = 0
    while idx < len(statement):
        char = statement[idx]
        if char in " \t\n":
            if start is not None:
                words.append(statement[start:idx])
                start = None
            idx += 1
            continue
        if start is None:
            start = idx
        if char == "\\":
            idx += 2
        elif char == "'":
            end = statement.find("'", idx + 1)
            if end < 0:
                return None
            idx = end + 1
        elif char == '"':
            idx = _double_quote_end(statement, idx)
            if idx < 0:
                return None
        else:
            idx += 1
    if start is not None:
        words.append(statement[start:])
    return words


def _double_quote_end(text: str, idx: int) -> int:
    idx += 1
    while idx < len(text):
        if text[idx] == "\\":
            idx += 2
        elif text[idx] == '"':
            return idx + 1
        else:
            idx += 1
    return -1


def _expanded_text(word: str) -> str:
    parts: list[str] = []
    idx = 0
    quoted = False
    while idx < len(word):
        char = word[idx]
        if char == "\\":
            idx += 2
            continue
        if char == "'" and not quoted:
            end = word.find("'", idx + 1)
            if end < 0:
                return word
            idx = end + 1
            continue
        if char == '"':
            quoted = not quoted
            idx += 1
            continue
        parts.append(char)
        idx += 1
    return "".join(parts)


def _shell_command_flag(tokens: list[str], command_idx: int) -> int | None:
    skip = False
    for idx in range(command_idx + 1, len(tokens)):
        token = tokens[idx]
        if skip:
            skip = False
            continue
        if _SHELL_COMMAND_FLAG_RE.match(token):
            return idx
        if token in {"-o", "+o", "-O", "+O"}:
            skip = True
            continue
        if not token.startswith(("-", "+")) or token == "--":
            break
    if "-c" in tokens[command_idx + 1 :]:
        return tokens.index("-c", command_idx + 1)
    return None


def _url_sink_taint(statement: str, state: _ShellState) -> _SinkTaint | None:
    tokens = _shell_tokens(statement)
    command_idx = _command_index(tokens)
    if command_idx is None or _command_name(tokens[command_idx]) not in _URL_FETCHERS:
        return None

    origins: set[str] = set()
    for arg in _url_arguments(tokens[command_idx:]):
        if _url_arg_controls_destination(arg, state):
            origins |= _outside_origins(arg, state)
    if not origins:
        return None
    return _SinkTaint(frozenset(origins))


def _path_sink_taint(statement: str, state: _ShellState) -> _SinkTaint | None:
    redirected: set[str] = set()
    for target in _redirection_targets(statement):
        if not _path_expr_is_sanitized(target, state):
            redirected |= _outside_origins(target, state)

    tokens = _shell_tokens(statement)
    invocation = _invocation(tokens)
    command_idx = invocation.index
    arguments: set[str] = set()
    if command_idx is not None and _command_name(tokens[command_idx]) in _PATH_SINKS:
        for arg in _path_arguments(tokens[command_idx:]):
            if not _path_expr_is_sanitized(arg, state):
                arguments |= _outside_origins(arg, state)

    if redirected:
        return _SinkTaint(frozenset(redirected | arguments))
    if arguments:
        return _wrapped_taint(arguments, invocation)
    return None


def _shell_tokens(statement: str) -> list[str]:
    try:
        return shlex.split(statement, comments=False, posix=True)
    except ValueError:
        return statement.split()


def _command_index(tokens: list[str]) -> int | None:
    return _invocation(tokens).index


def _invocation(tokens: list[str]) -> _Invocation:
    invocation = _Invocation()
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token in _CONTROL_KEYWORDS:
            idx += 1
            continue
        name = _command_name(token)
        if "=" in token and not token.startswith(("$", "./", "/")):
            _record_assignment(invocation, token)
            idx += 1
            continue
        if name in _PRIVILEGE_WRAPPERS:
            idx = _skip_privilege_wrapper(tokens, idx, name, invocation)
            continue
        if name in _COMMAND_PREFIXES:
            idx = _skip_command_prefix(tokens, idx, name, invocation)
            continue
        invocation.index = idx
        return invocation
    return invocation


def _record_assignment(invocation: _Invocation, token: str) -> None:
    match = _ENV_ASSIGNMENT_RE.match(token)
    if match:
        invocation.environment[match.group("name")] = match.group("value")


def _skip_privilege_wrapper(
    tokens: list[str], idx: int, name: str, invocation: _Invocation
) -> int:
    invocation.privileged = True
    invocation.wrapper = name
    invocation.user = None
    invocation.script = None
    invocation.script_index = None
    invocation.options = {}
    invocation.flags = set()
    idx = _wrapper_options(tokens, idx + 1, name, invocation)
    if name in {"runuser", "su"} and invocation.user is None:
        if idx < len(tokens) and not tokens[idx].startswith("-"):
            invocation.user = tokens[idx]
            idx = _wrapper_options(tokens, idx + 1, name, invocation)
        if invocation.script is None:
            return len(tokens)
    if invocation.script is not None:
        return len(tokens)
    return idx


def _wrapper_options(
    tokens: list[str], idx: int, name: str, invocation: _Invocation
) -> int:
    options_with_values = _WRAPPER_VALUE_OPTIONS[name]
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--":
            return idx + 1
        if token == "-" and name in {"runuser", "su"}:
            idx += 1
            continue
        if not token.startswith("-") or token == "-":
            return idx
        if not token.startswith("--") and len(token) > 2:
            idx = _short_option_cluster(tokens, idx, name, invocation)
            continue
        option, separator, inline = token.partition("=")
        if option in options_with_values:
            if separator:
                _wrapper_option(name, option, inline, None, invocation)
                idx += 1
            elif idx + 1 < len(tokens):
                _wrapper_option(name, option, tokens[idx + 1], idx + 1, invocation)
                idx += 2
            else:
                return len(tokens)
            continue
        invocation.flags.add(option)
        idx += 1
    return idx


def _short_option_cluster(
    tokens: list[str], idx: int, name: str, invocation: _Invocation
) -> int:
    token = tokens[idx]
    options_with_values = _WRAPPER_VALUE_OPTIONS[name]
    for position in range(1, len(token)):
        option = f"-{token[position]}"
        if option not in options_with_values:
            invocation.flags.add(option)
            continue
        rest = token[position + 1 :]
        if rest:
            _wrapper_option(name, option, rest, None, invocation)
            return idx + 1
        if idx + 1 < len(tokens):
            _wrapper_option(name, option, tokens[idx + 1], idx + 1, invocation)
            return idx + 2
        return len(tokens)
    return idx + 1


def _wrapper_option(
    name: str,
    option: str,
    value: str,
    value_index: int | None,
    invocation: _Invocation,
) -> None:
    invocation.options[option] = value
    if option in _USER_OPTIONS:
        invocation.user = value
    elif option in _SCRIPT_OPTIONS and name in {"runuser", "su"}:
        invocation.script = value
        invocation.script_index = value_index


def _dropped_user(invocation: _Invocation) -> str | None:
    if not invocation.privileged:
        return None
    if invocation.wrapper == "setpriv":
        return _setpriv_user(invocation)
    user = invocation.user
    if user is not None and user.startswith("#"):
        if _unprivileged_id(user[1:]):
            return user
        return None
    if _unprivileged_id(user):
        return user
    return None


def _setpriv_user(invocation: _Invocation) -> str | None:
    options = invocation.options
    uid = options.get("--reuid")
    if not _unprivileged_id(uid) or not _unprivileged_id(options.get("--regid")):
        return None
    if "--keep-groups" in invocation.flags:
        return None
    groups = options.get("--groups")
    if groups is not None:
        if not all(_unprivileged_id(group) for group in groups.split(",")):
            return None
    elif not invocation.flags & _GROUP_FLAGS:
        return None
    if any("+" in options.get(option, "") for option in _CAPABILITY_OPTIONS):
        return None
    return uid


def _unprivileged_id(value: str | None) -> bool:
    if not value or value in _ROOT_USERS:
        return False
    if value.isdigit():
        return 0 < int(value) < _MAX_ACCOUNT_ID
    return _ACCOUNT_NAME_RE.fullmatch(value) is not None


def _shell_arguments(tokens: list[str]) -> list[str]:
    arguments: list[str] = []
    for token in tokens:
        if _SHELL_ARGUMENT_END_RE.match(token):
            break
        arguments.append(token)
    return arguments


def _environment_origins(
    environment: dict[str, str], state: _ShellState
) -> dict[str, set[str]]:
    origins = {}
    for name, value in environment.items():
        value_origins = _taint_origins(value, state)
        if value_origins:
            origins[name] = value_origins
    return origins


def _skip_command_prefix(
    tokens: list[str], idx: int, name: str, invocation: _Invocation
) -> int:
    idx += 1
    options_with_values = _PREFIX_OPTIONS_WITH_VALUES.get(name, set())
    while idx < len(tokens):
        token = tokens[idx]
        if name == "env" and "=" in token and not token.startswith(("$", "./", "/")):
            _record_assignment(invocation, token)
            idx += 1
            continue
        if token in options_with_values:
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        break
    return idx


def _command_name(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def _url_arguments(command_tokens: list[str]) -> list[str]:
    args: list[str] = []
    idx = 1
    while idx < len(command_tokens):
        token = command_tokens[idx]
        if token == "--url" and idx + 1 < len(command_tokens):
            args.append(command_tokens[idx + 1])
            idx += 2
            continue
        if token in _OPTIONS_WITH_VALUES:
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        args.append(token)
        idx += 1
    return args


def _path_arguments(command_tokens: list[str]) -> list[str]:
    args: list[str] = []
    idx = 1
    while idx < len(command_tokens):
        token = command_tokens[idx]
        if token in _OPTIONS_WITH_VALUES:
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        args.append(token)
        idx += 1
    return args


def _redirection_targets(statement: str) -> list[str]:
    return [match.group("target") for match in _REDIRECT_RE.finditer(statement)]


def _url_arg_controls_destination(arg: str, state: _ShellState) -> bool:
    if not _is_tainted(arg, state):
        return False

    match = re.match(r"^https?://(?P<host>[^/?#]+)(?P<rest>.*)$", arg)
    if match:
        return _is_tainted(match.group("host"), state)
    return True


def _path_expr_is_sanitized(expr: str, state: _ShellState) -> bool:
    if _basename_call_is_tainted(expr, state):
        return True
    if _ARGUMENT_RE.search(expr):
        return False

    refs = _tainted_refs(expr, state)
    return bool(refs) and refs.issubset(state.path_sanitized_vars)


def _basename_call_is_tainted(expr: str, state: _ShellState) -> bool:
    if not re.search(r"(?:^|\$\()\s*basename\b", expr):
        return False
    return _is_tainted(expr, state)


def _is_tainted(expr: str, state: _ShellState) -> bool:
    return bool(_taint_origins(expr, state))


def _taint_origins(
    expr: str,
    state: _ShellState,
    environment: dict[str, set[str]] | None = None,
) -> set[str]:
    origins = _direct_origins(expr, state, environment)
    if origins and _runs_untracked_command(expr, state, environment):
        origins.add("derived")
    return origins


def _direct_origins(
    expr: str,
    state: _ShellState,
    environment: dict[str, set[str]] | None = None,
) -> set[str]:
    if not expr:
        return set()
    origins: set[str] = set()
    if state.positional_tainted and _ARGUMENT_RE.search(expr):
        origins |= state.positional_origins
    if _SCRIPT_NAME_RE.search(expr):
        origins |= state.script_name_origins
    for match in _VAR_REF_RE.finditer(expr):
        name = match.group("simple") or match.group("braced")
        if environment and name in environment:
            origins |= environment[name]
        if name in state.tainted_vars:
            origins |= state.origins.get(name, {"unknown"})
    return origins


def _runs_untracked_command(
    expr: str,
    state: _ShellState,
    environment: dict[str, set[str]] | None = None,
) -> bool:
    """A command substitution that takes tainted text and may print other
    data (file contents, a download). One that no tainted text reaches, such
    as ``$(date +%s)``, adds nothing to the value's sources."""
    return any(
        _untracked_substitution(expr, match, state, environment)
        for match in _substitutions(expr)
    )


def _substitutions(expr: str) -> Iterator[re.Match[str]]:
    """Every command substitution, including one nested in another's
    arguments."""
    match = _SUBSTITUTION_RE.search(expr)
    while match is not None:
        yield match
        inside = match.end()
        if match.group("backtick") is None:
            inside = match.start() + 2
        match = _SUBSTITUTION_RE.search(expr, inside)


def _untracked_substitution(
    expr: str,
    match: re.Match[str],
    state: _ShellState,
    environment: dict[str, set[str]] | None,
) -> bool:
    command, rest = _substitution_parts(match)
    body = f"{command}{rest}"
    nested = expr[match.end() : match.end() + 1] == "("
    origins = _direct_origins(body, state, environment)
    if not nested and not origins:
        return False
    if not command or command[0] in "<>":
        return True
    if _keeps_the_path(command, rest) or _follows_own_link(command, origins):
        return False
    printers = _untainted_printers(state, environment)
    return nested or not _prints_only_its_arguments(body, printers)


def _untainted_printers(
    state: _ShellState, environment: dict[str, set[str]] | None
) -> frozenset[str]:
    """Functions of this script that only print text and read no tainted
    variable: their output is the arguments they are given."""
    return frozenset(
        name
        for name, reads in state.printing_functions.items()
        if not any(
            _direct_origins(f"${{{variable}}}", state, environment) - _SCRIPT_ORIGIN
            for variable in reads
        )
    )


def _substitution_parts(match: re.Match[str]) -> tuple[str, str]:
    if match.group("command") is None:
        return match.group("backtick") or "", match.group("tail") or ""
    return match.group("command"), match.group("rest") or ""


def _keeps_the_path(command: str, rest: str) -> bool:
    name = _command_name(command)
    if name == "readlink":
        return bool(_CANONICAL_READLINK_RE.search(rest))
    return name in _PATH_TRANSFORMS


def _follows_own_link(command: str, origins: set[str]) -> bool:
    """``readlink`` on the script's own path prints where it is installed."""
    return _command_name(command) == "readlink" and origins == _SCRIPT_ORIGIN


def _prints_only_its_arguments(body: str, printers: frozenset[str] = frozenset()) -> bool:
    """``printf``/``echo`` or a function in ``printers``, piped only through
    filters that read standard input (``tr``, and ``grep``/``cut`` without a
    file operand): the output is the given text, selected or mapped, never a
    file or another program's data."""
    try:
        lexer = shlex.shlex(body, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return False
    pipelines: list[list[list[str]]] = [[[]]]
    for token in tokens:
        if token == "|":
            pipelines[-1].append([])
        elif token in {"||", "&&", ";"}:
            pipelines.append([[]])
        elif token and set(token) <= set("();<>|&"):
            return False
        else:
            pipelines[-1][-1].append(token)
    return all(_prints_given_text(stages, printers) for stages in pipelines)


def _prints_given_text(stages: list[list[str]], printers: frozenset[str]) -> bool:
    if any(not stage for stage in stages):
        return False
    first = _command_name(stages[0][0])
    if first in _SILENT_BUILTINS and len(stages) == 1:
        return True
    if first not in _TEXT_EMITTERS and stages[0][0] not in printers:
        return False
    return all(_filters_standard_input(stage) for stage in stages[1:])


def _filters_standard_input(stage: list[str]) -> bool:
    name = _command_name(stage[0])
    if name == "tr":
        return True
    options = _STDIN_FILTER_VALUE_OPTIONS.get(name)
    if options is None:
        return False
    parsed = _filter_operands(name, stage[1:], options)
    if parsed is None:
        return False
    operands, pattern_given = parsed
    if name == "grep" and not pattern_given:
        operands = operands[1:]
    return not operands


def _filter_operands(
    name: str, args: list[str], options: set[str]
) -> tuple[list[str], bool] | None:
    """The operands of a ``grep``/``cut`` call and whether ``-e``/``-f`` gave
    the pattern; ``None`` when ``grep`` may search directories."""
    operands: list[str] = []
    pattern_given = False
    takes_value = False
    for position, token in enumerate(args):
        if takes_value:
            takes_value = False
            continue
        if token == "--":
            return operands + args[position + 1 :], pattern_given
        if token == "-" or not token.startswith("-"):
            operands.append(token)
            continue
        option = _option_effect(name, token, options)
        if option is None:
            return None
        pattern_given = pattern_given or option[0]
        takes_value = option[1]
    return operands, pattern_given


def _option_effect(name: str, token: str, options: set[str]) -> tuple[bool, bool] | None:
    """Whether one option token gives the pattern and whether the next token
    is its value; ``None`` for a recursive ``grep``."""
    if token.startswith("--"):
        option, _, attached = token.partition("=")
        if option in _RECURSIVE_GREP_OPTIONS:
            return None
        return option in {"--regexp", "--file"}, not attached and option in options
    letters = token[1:]
    if name == "grep" and set(letters) & {"r", "R", "d"}:
        return None
    for position, letter in enumerate(letters):
        if f"-{letter}" in options:
            return letter in {"e", "f"}, position == len(letters) - 1
    return False, False


def _tainted_refs(expr: str, state: _ShellState) -> set[str]:
    refs: set[str] = set()
    for match in _VAR_REF_RE.finditer(expr):
        name = match.group("simple") or match.group("braced")
        if name in state.tainted_vars and state.origins.get(name) != _SCRIPT_ORIGIN:
            refs.add(name)
    return refs


def _add_finding(
    findings: list[dict],
    seen: set[tuple[str, int, str]],
    assessed: tuple[str, str, str, dict],
    file_path: str,
    line: int,
) -> None:
    rule_id, message, severity, evidence = assessed
    key = (rule_id, line, str(Path(file_path)))
    finding = {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "file": str(Path(file_path)),
        "line": line,
        "col": 0,
        "category": "danger",
        **evidence,
    }
    if key in seen:
        for idx, existing in enumerate(findings):
            if (
                existing["rule_id"],
                existing["line"],
                str(Path(existing["file"])),
            ) == key and _SEVERITY_RANK.get(
                existing.get("severity"), 3
            ) < _SEVERITY_RANK[severity]:
                findings[idx] = finding
        return
    seen.add(key)
    findings.append(finding)


def _add_existing_finding(
    findings: list[dict],
    seen: set[tuple[str, int, str]],
    finding: dict,
) -> None:
    key = (finding["rule_id"], finding["line"], str(Path(finding["file"])))
    if key in seen:
        return
    seen.add(key)
    findings.append(finding)
