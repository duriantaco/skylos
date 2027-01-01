"""``skylos hook <event>``: agent-loop hooks for Claude Code, Codex and Cursor.

The agent runs this command with the hook event JSON on stdin. Contracts:

* Claude Code: https://code.claude.com/docs/en/hooks
* Codex:       https://developers.openai.com/codex/hooks
* Cursor:      https://cursor.com/docs/agent/hooks

Every hook exits 0 and signals through JSON on stdout. Any internal error
fails open: the agent is never blocked because Skylos broke. A fail-open is
never silent: the agent/user is told the action was not checked, and the stop
hook reports how many actions went unchecked in the session.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from skylos.commands.agent_standards_policy import (
    AgentStandardsPolicy,
    AgentStandardsPolicyError,
    load_agent_standards_policy,
)
from skylos.commands.hook_policy import dedupe_by_line

EVENTS = (
    "session-start",
    "pre-edit",
    "post-edit",
    "pre-read",
    "pre-bash",
    "post-bash",
    "post-failure",
    "stop",
)
CLIENTS = ("claude", "codex", "cursor")
# What a fail-open message calls the action that went unchecked.
FAIL_OPEN_ACTIONS = {
    "session-start": "prompt",
    "post-edit": "edit",
    "pre-edit": "edit capture",
    "pre-read": "read",
    "pre-bash": "command",
    "post-bash": "command capture",
    "post-failure": "failed tool capture",
    "stop": "stop",
}

SESSION_PATH = Path(".skylos") / "agent-session.json"
SESSION_LOCK_PATH = Path(".skylos") / "agent-session.lock"
LOG_PATH = Path(".skylos") / "hook.log"
# Unchecked (fail-open) actions, reported at stop. Kept apart from the agent
# session file: a broken session file must not be rewritten to record that it
# is broken, and .skylos/cache/ is already ignored by Git and by Done.
FAIL_OPEN_PATH = Path(".skylos") / "cache" / "hook-fail-open.json"
FAIL_OPEN_LOCK_PATH = Path(".skylos") / "cache" / "hook-fail-open.lock"
DISABLE_ENV = "SKYLOS_HOOKS_DISABLE"

MAX_STDIN_BYTES = 8_000_000
MAX_SCAN_BYTES = 2_000_000
# Total file text one shell command may make pre-bash read.
MAX_SHELL_READ_BYTES = 8_000_000
MAX_LOG_BYTES = 512_000
MAX_ITEMS = 10
MAX_NOTES = 5
MAX_HINT_FILES = 5
MAX_NOTE_CHARS = 100
MAX_MESSAGE_CHARS = 180
MAX_FIX_CHARS = 140
MAX_SESSIONS = 20
SESSION_TTL_SECONDS = 7 * 24 * 3600
MAX_OCCURRENCES = 20

CODE_SUFFIXES = frozenset(
    {
        ".py", ".pyi", ".pyw",
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
        ".java", ".go", ".php", ".rs", ".dart", ".cs", ".kt", ".kts",
        ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx",
        ".sh", ".bash", ".zsh",
    }
)  # fmt: skip
CURSOR_EVENTS = frozenset(
    {
        "beforeSubmitPrompt",
        "afterFileEdit",
        "beforeReadFile",
        "beforeShellExecution",
        "stop",
    }
)
EDIT_TOOLS = frozenset({"Edit", "Write", "MultiEdit", "apply_patch"})
_REDACTED_RE = re.compile(r"\s*\(redacted:[^)]*\)")
# Same pre-filter as skylos.commands.hook_install_parse (kept here so the
# common "not an install" path costs no imports).
_INSTALL_HINT_RE = re.compile(
    r"(?i)(?<![\w.-])(?:pip[0-9.]*|pipx|pipenv|uvx?|poetry|pdm|npm|npx|pnpm|pnpx|"
    r"yarn|bunx?|go|deno|python[0-9.]*|pypy[0-9.]*|py)(?:\.exe)?(?![\w-])"
)
# Words a git-hook bypass needs; anything else skips the bypass parser.
_BYPASS_HINT_RE = re.compile(
    r"(?i)--no-v|hookspath|hook\.|husky|lefthook|\bskip\w*=|prek_skip="
    r"|pre_commit_allow|prek_allow_no_config|overcommit"
    r"|git_config|alias\.|hooks|\bpre-commit\b|commit-msg|pre-push"
)
# "git commit -n" / "-anm": two linear searches, never one backtracking one.
_AGENT_CONFIG_HINT_RE = re.compile(
    r"(?i)mcp|install-hooks|plugin|extensions|settings(?:\.local)?\.json|tasks\.json|hooks\.json"
    r"|config\.toml|\.claude|\.cursor|\.vscode|\.gemini|\.codex|agents/|\btar\b|unzip|\b7za?\b"
    r"|\bpatch\b|\bgit\b"
)
_GIT_WORD_RE = re.compile(r"\bgit\b")
_SHORT_N_RE = re.compile(r"(?i)\s-[a-z]*n")
_WS_RE = re.compile(r"\s+")

VerifyFunc = Callable[..., dict[str, Any]]
PARSE_INCOMPLETE_RULE = "SKY-ANALYSIS-INCOMPLETE"
InstallChecker = Callable[[str, Path], dict[str, Any]]


@dataclass
class HookDeps:
    verify: VerifyFunc | None = None
    install_checker: InstallChecker | None = None
    env: dict[str, str] = field(default_factory=lambda: dict(os.environ))
    standards_policy: AgentStandardsPolicy | None = None
    supply_chain_sources: Any = None
    # cwd -> the directory git runs hooks from (None: unknown). Tests stub it.
    hooks_dir: Callable[[Path], Path | None] | None = None


@dataclass
class EditedFile:
    path: Path
    # None = whole file is agent-written; [] = nothing added (pure deletion).
    ranges: list[tuple[int, int]] | None


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def run_hook_command(
    argv: Sequence[str],
    *,
    stdin=None,
    stdout=None,
    deps: HookDeps | None = None,
) -> int:
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    deps = deps or HookDeps()
    started = time.monotonic()
    event, client_arg = _parse_argv(argv)
    if event == "recheck":
        return run_recheck(list(argv)[1:], stdout=stdout, deps=deps)
    interactive = bool(getattr(stdin, "isatty", lambda: False)())
    if event in {"-h", "--help", "help", ""} or interactive:
        stdout.write(_usage())
        return 0

    record: dict[str, Any] = {"event": event, "outcome": "allow"}
    client = client_arg or "claude"
    root: Path | None = None
    output: dict[str, Any] | None = None
    payload: dict[str, Any] = {}
    input_read = False
    notices: list[str] = []
    try:
        payload = _read_payload(stdin)
        input_read = True
        client = client_arg or _detect_client(payload)
        root = _project_root(payload, deps.env)
        record["client"] = client
        if event not in EVENTS:
            record["outcome"] = "unknown-event"
            output = _allow_output(event, client)
        elif _disabled(event, deps.env):
            record["outcome"] = "disabled"
            output = _allow_output(event, client)
        else:
            from skylos.done.session import capture_session, hook_config_scope

            with _quiet(), hook_config_scope():
                # The prompt/pre-tool event captures work already present before
                # the agent edits. A late post-edit/stop event falls back to HEAD.
                record["done_capture_started"] = True
                baseline = capture_session(
                    root,
                    _session_id(payload),
                    before_edit=event
                    in {"session-start", "pre-edit", "pre-read", "pre-bash"},
                )
                record["done_configured"] = baseline is not None
                record["done_capture_started"] = False
                # Attribution failures leave a visible coverage gap, and must
                # never replace the normal safety checks or their verdict.
                try:
                    from skylos.commands.hook_attribution import (
                        capture_before,
                        capture_after,
                    )

                    if event in {"pre-edit", "pre-bash"} and _state_root(root) == root:
                        record["attribution_captured"] = capture_before(
                            root, client, payload, shell=event == "pre-bash"
                        )
                    elif (
                        event in {"post-edit", "post-bash", "post-failure"}
                        and _state_root(root) == root
                    ):
                        record["attribution_captured"] = capture_after(
                            root,
                            client,
                            payload,
                            shell=event == "post-bash"
                            or (
                                event == "post-failure"
                                and payload.get("tool_name") in {"Bash", "PowerShell"}
                            ),
                        )
                except Exception:
                    record["attribution_captured"] = False
                if event in {"post-edit", "stop"}:
                    deps.standards_policy = load_agent_standards_policy(root)
                handler = _HANDLERS[event]
                output = handler(payload, root, client, deps, record)
    except AgentStandardsPolicyError as exc:
        record["outcome"] = "invalid-policy"
        if record.get("done_capture_started") or record.get("done_configured"):
            record["done_verdict"] = "incomplete"
            if root is not None:
                _publish_done_error_receipt(root, _session_id(payload), client)
        reason = f"Skylos agent standards policy is invalid: {exc}. Fix .skylos/agent-standards.json."
        output = (
            _stop_block_output(client, reason)
            if event == "stop"
            else _block_output(client, reason)
        )
    except (Exception, SystemExit) as exc:  # fail open, always
        record["outcome"] = "error"
        record["error"] = type(exc).__name__
        output = _allow_output(event, client)
        if record.get("done_capture_started") or record.get("done_configured"):
            if root is not None:
                _publish_done_error_receipt(root, _session_id(payload), client)
            warning = (
                "Skylos Done verification is unfinished because the hook could not "
                "complete. The agent may continue; no passing receipt was produced. "
                "Run skylos done to verify the change."
            )
            record["warning"] = warning
            output = _done_warning_output(event, client, warning)
        if root is None:
            with contextlib.suppress(Exception):
                root = _project_root({}, deps.env)
        if event in EVENTS and not _disabled(event, deps.env):
            # Allowed without a check must never look like a pass.
            reason = _fail_open_reason(exc, input_read=input_read)
            notice = _fail_open_message(event, reason)
            notices.append(notice)
            output = _with_notice(event, client, output, notice)
            if event != "stop" and root is not None:
                # Stop reports its own failure now; earlier ones wait for it.
                _record_fail_open(root, _session_id(payload), event, reason)

    if event == "stop" and root is not None and not _disabled(event, deps.env):
        summary = _take_fail_open_summary(root, _session_id(payload))
        if summary is not None:
            record["unchecked_actions"], text = summary
            notices.append(text)
            output = _with_notice(event, client, output, text)

    # Messages for stderr only; never written to the log (they can name
    # packages from the command).
    stderr_notes = record.pop("_stderr_notes", [])
    if client == "cursor":
        # Cursor shows no message on an allowed action or a non-blocking stop;
        # its Hooks output channel shows stderr.
        warning = [record["warning"]] if record.get("warning") else []
        for text in warning + stderr_notes + notices:
            print(text, file=sys.stderr)
    if output is not None:
        stdout.write(json.dumps(output) + "\n")
        stdout.flush()
    record["ms"] = int((time.monotonic() - started) * 1000)
    _log(root, record)
    return 0


# --------------------------------------------------------------------------
# recheck: the command the block message tells the agent to run
# --------------------------------------------------------------------------


def run_recheck(argv: list[str], *, stdout=None, deps: HookDeps | None = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    deps = deps or HookDeps()
    files: list[str] = []
    line_range: tuple[int, int] | None = None
    session_mode = False
    args = iter(argv)
    try:
        for arg in args:
            if arg in {"-h", "--help"}:
                stdout.write(_usage())
                return 0
            if arg == "--client":
                next(args, None)
            elif arg.startswith("--client="):
                continue
            elif arg == "--session":
                session_mode = True
            elif arg == "--range" or arg.startswith("--range="):
                value = arg.split("=", 1)[1] if "=" in arg else next(args, "")
                line_range = _parse_range(value)
            elif arg.startswith("-"):
                raise ValueError(f"unknown option {arg}")
            else:
                files.append(arg)
        if session_mode and (files or line_range is not None):
            raise ValueError("--session takes no files or --range")
        if not files and not session_mode:
            raise ValueError("give at least one file, or --session")
    except ValueError as exc:
        stdout.write(f"skylos hook recheck: {exc}\n")
        return 2

    root = _project_root({"cwd": os.getcwd()}, deps.env)
    try:
        deps.standards_policy = load_agent_standards_policy(root)
    except AgentStandardsPolicyError as exc:
        stdout.write(
            f"skylos hook recheck: invalid agent standards policy: {exc}. "
            "Fix .skylos/agent-standards.json.\n"
        )
        return 2
    state = _load_session_state(_state_root(root))
    if session_mode:
        from skylos.done.base import DoneError

        try:
            files = []
            for rel in _files_with_introduced(state):
                path = _recorded_edit_path(root, rel)
                if path is not None:
                    files.append(str(path))
        except DoneError as exc:
            stdout.write(f"skylos hook recheck: {exc}\n")
            return 2
    blocking: list[dict[str, Any]] = []
    notes = 0
    checked = 0
    with _quiet():
        for raw in files:
            path = _abs_path(raw, Path.cwd())
            if path is None or not path.is_file():
                stdout.write(f"skylos hook recheck: no such file: {raw}\n")
                return 2
            result = _check_file(path, root, deps)
            if result is None:
                continue
            checked += 1
            findings, lines, _stat = result
            notes += sum(1 for f in findings if not f.get("blocking", True))
            if line_range is not None:
                findings = [
                    f for f in findings if line_range[0] <= f["line"] <= line_range[1]
                ]
            else:
                introduced = _introduced_keys(state, _rel(path, root))
                if introduced is not None:
                    findings = [
                        f for f in findings if _finding_key(f, lines) in introduced
                    ]
            blocking.extend(f for f in findings if f.get("blocking", True))
    blocking = dedupe_by_line(blocking)
    note_text = f" ({notes} non-blocking note(s) in these files)" if notes else ""
    if not blocking:
        stdout.write(
            f"Skylos: no blocking issues in {checked} file(s){note_text}. "
            "The hook will not block on these files.\n"
        )
        return 0
    stdout.write(
        _format_problems(
            blocking,
            root,
            header=f"Skylos: {len(blocking)} blocking issue(s) still open{note_text}:",
            footer="",
        )
        + "\n"
    )
    return 1


def _parse_range(value: str) -> tuple[int, int]:
    raw = value.replace("-", ":")
    left, _, right = raw.partition(":")
    try:
        start = int(left)
        end = int(right) if right else start
    except ValueError:
        raise ValueError(f"bad --range {value!r}; use L1:L2") from None
    if start < 1 or end < start:
        raise ValueError(f"bad --range {value!r}; use L1:L2")
    return start, end


def _files_with_introduced(state: dict[str, Any]) -> list[str]:
    """Project-relative files where agent edits introduced issues (any session)."""
    found: set[str] = set()
    for session in (state.get("sessions") or {}).values():
        files = session.get("files") if isinstance(session, dict) else None
        for rel, info in (files or {}).items():
            if isinstance(info, dict) and info.get("introduced"):
                found.add(rel)
    return sorted(found)


def _introduced_keys(state: dict[str, Any], rel: str) -> set[str] | None:
    """Issue keys agent edits introduced in ``rel`` (any session), if recorded."""
    keys: set[str] = set()
    seen = False
    for session in (state.get("sessions") or {}).values():
        info = session.get("files", {}).get(rel) if isinstance(session, dict) else None
        if isinstance(info, dict):
            seen = True
            keys.update(info.get("introduced") or [])
    return keys if seen else None


def _parse_argv(argv: Sequence[str]) -> tuple[str, str | None]:
    args = list(argv)
    event = args[0] if args else ""
    client = None
    for idx, arg in enumerate(args[1:], start=1):
        if arg == "--client" and idx + 1 < len(args):
            client = args[idx + 1]
        elif arg.startswith("--client="):
            client = arg.split("=", 1)[1]
    if client not in CLIENTS:
        client = None
    return event, client


def _usage() -> str:
    return (
        "usage: skylos hook {session-start,pre-edit,post-edit,pre-read,pre-bash,post-bash,post-failure,stop} "
        "[--client claude|codex|cursor]\n"
        "       skylos hook recheck FILE... [--range L1:L2]\n"
        "       skylos hook recheck --session\n\n"
        "Agent-loop hook. Reads the hook event JSON on stdin and answers with\n"
        "the agent's hook JSON contract. Install with `skylos agent install-hooks`.\n"
        "`recheck` applies the same blocking policy to files on disk and prints a\n"
        "short verdict (exit 0 clean, 1 blocking issues, 2 usage error).\n"
        "`recheck --session` rechecks every file where agent edits introduced\n"
        "issues (the files the stop hook re-verifies).\n"
        f"Disable one hook with {DISABLE_ENV}=pre-read (comma list, or 'all').\n"
    )


def _read_payload(stdin) -> dict[str, Any]:
    raw = stdin.read(MAX_STDIN_BYTES + 1)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if len(raw) > MAX_STDIN_BYTES or not raw.strip():
        return {}
    payload = json.loads(raw)
    return payload if isinstance(payload, dict) else {}


def _detect_client(payload: dict[str, Any]) -> str:
    if "cursor_version" in payload or payload.get("hook_event_name") in CURSOR_EVENTS:
        return "cursor"
    if payload.get("tool_name") == "apply_patch" or "turn_id" in payload:
        return "codex"
    return "claude"


def _project_root(payload: dict[str, Any], env: dict[str, str]) -> Path:
    # The agent's declared project dir is authoritative; a bare cwd (Codex,
    # or a session started in a subdirectory) is widened to its Git root.
    declared: list[Any] = [env.get("CLAUDE_PROJECT_DIR"), env.get("CURSOR_PROJECT_DIR")]
    roots = payload.get("workspace_roots")
    if isinstance(roots, list) and roots:
        declared.append(roots[0])
    for candidate in declared:
        if isinstance(candidate, str) and candidate:
            path = Path(candidate).expanduser()
            if path.is_dir():
                return path.resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd and Path(cwd).expanduser().is_dir():
        return _git_root(Path(cwd).expanduser().resolve())
    return _git_root(Path.cwd().resolve())


def _git_root(start: Path) -> Path:
    for parent in (start, *start.parents):
        if (parent / ".git").exists():
            return parent
    return start


def _disabled(event: str, env: dict[str, str]) -> bool:
    raw = env.get(DISABLE_ENV, "")
    names = {part.strip().lower() for part in raw.split(",") if part.strip()}
    return bool(names & {"all", "1", "true", event})


@contextlib.contextmanager
def _quiet():
    """Keep analyzer logging/prints off the hook's stdout/stderr."""
    import logging

    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            yield
    finally:
        logging.disable(previous)


# --------------------------------------------------------------------------
# Client-specific output shapes
# --------------------------------------------------------------------------


def _allow_output(event: str, client: str) -> dict[str, Any] | None:
    if client == "cursor":
        if event == "session-start":
            return {"continue": True}
        if event in {"pre-read", "pre-bash"}:
            # Cursor treats empty/invalid output of permission hooks as deny.
            return {"permission": "allow"}
        if event == "stop":
            return {}
        return None
    if event == "stop":
        return {}  # Codex requires JSON from Stop; Claude accepts {}.
    # No output = normal permission flow. Never emit "allow": in Claude Code
    # that would skip the user's permission prompt.
    return None


def _deny_output(client: str, reason: str) -> dict[str, Any]:
    if client == "cursor":
        return {"permission": "deny", "user_message": reason, "agent_message": reason}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _cursor_read_deny(reason: str) -> dict[str, Any]:
    return {"permission": "deny", "user_message": reason}


def _note_output(client: str, text: str) -> dict[str, Any] | None:
    """Non-blocking context for the agent (Claude Code PostToolUse only)."""
    if client != "claude":
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": text,
        }
    }


def _block_output(client: str, reason: str) -> dict[str, Any] | None:
    if client == "cursor":
        return None  # afterFileEdit has no feedback channel; Stop reports.
    return {"decision": "block", "reason": reason}


def _stop_block_output(client: str, reason: str) -> dict[str, Any]:
    if client == "cursor":
        return {"followup_message": reason}
    return {"decision": "block", "reason": reason}


def _done_warning_output(event: str, client: str, warning: str) -> dict[str, Any]:
    # A warning must never request another turn after the retry budget expires.
    # Cursor's Stop contract has no non-blocking message field.
    if client == "cursor":
        return _allow_output(event, client) or {}
    output = _allow_output(event, client) or {}
    output["systemMessage"] = warning
    return output


def _with_notice(
    event: str, client: str, output: dict[str, Any] | None, text: str
) -> dict[str, Any] | None:
    """Add a non-blocking message to ``output``; never changes its decision."""
    if client == "cursor":
        # Cursor ignores messages on "allow" and its Stop has no non-blocking
        # field (followup_message would start another turn): stderr only.
        return output
    merged = dict(output or {})
    shown = merged.get("systemMessage")
    merged["systemMessage"] = f"{shown}\n{text}" if shown else text
    if client == "claude" and event in {"post-edit", "pre-read", "pre-bash"}:
        # systemMessage reaches the user; additionalContext reaches the agent.
        # No permissionDecision: the normal permission flow still applies.
        specific = dict(merged.get("hookSpecificOutput") or {})
        specific.setdefault(
            "hookEventName", "PostToolUse" if event == "post-edit" else "PreToolUse"
        )
        context = specific.get("additionalContext")
        specific["additionalContext"] = f"{context}\n{text}" if context else text
        merged["hookSpecificOutput"] = specific
    return merged


def _fail_open_reason(exc: BaseException, *, input_read: bool) -> str:
    # Only the exception type: its text can hold file contents or commands.
    name = type(exc).__name__
    if not input_read:
        return f"the hook input could not be read ({name})"
    return f"internal error ({name})"


def _fail_open_message(event: str, reason: str) -> str:
    action = FAIL_OPEN_ACTIONS.get(event, "action")
    return (
        f"Skylos could not check this {action}: {reason}. "
        "It was allowed without a check."
    )


def _handle_session_start(payload, root, client, deps, record):
    from skylos.commands.hook_agent_guard import session_agent_check

    record["outcome"] = "captured" if record.get("done_configured") else "skip"
    output = _allow_output("session-start", client)
    try:
        notice = session_agent_check(payload, root, deps, record)
    except Exception as exc:  # noqa: BLE001
        record["agent_config_error"] = type(exc).__name__
        notice = "Skylos could not check agent configs and MCP servers this time."
    if notice:
        record["agent_config_report"] = True
        if client == "cursor":
            record["_stderr_notes"] = [notice]
        else:
            output = dict(output or {})
            output["systemMessage"] = notice
            if client == "claude":
                output["hookSpecificOutput"] = {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": notice,
                }

    if client != "claude":
        return output
    session_id = _session_id(payload)
    state_root = _state_root(root)
    session = _load_session_state(state_root).get("sessions", {}).get(session_id)
    if isinstance(session, dict) and session.get("told_checks"):
        return output
    try:
        text = _session_rules_text(root, bool(record.get("done_configured")))
    except Exception as exc:
        record["told_error"] = type(exc).__name__
        return output
    _mutate_session(state_root, session_id, _mark_told)
    record["outcome"] = "told"
    merged = dict(output or {})
    merged["hookSpecificOutput"] = {
        "hookEventName": "UserPromptSubmit",
        "additionalContext": f"{text}\n{notice}" if notice else text,
    }
    return merged


def _mark_told(session: dict[str, Any]) -> None:
    session["told_checks"] = int(time.time())


def _session_rules_text(root: Path, configured: bool) -> str:
    """What blocks in this repository, told to the agent once per session."""
    if configured:
        from skylos.done.base import open_comparison
        from skylos.done.config import CHECK_IDS
        from skylos.done.receipt import LABELS
        from skylos.done.session import session_config

        config = session_config(open_comparison(root))
        names = [LABELS[check] for check in CHECK_IDS if config.mode(check) == "block"]
        if not config.configured and not config.protected_paths_state.complete:
            first = "Skylos Done cannot verify the committed settings. Stop will report an incomplete check."
        elif names:
            first = "Skylos Done runs at Stop and blocks on: " + "; ".join(names) + "."
        else:
            first = "Skylos Done runs at Stop; no check is set to block in [tool.skylos.done]."
    else:
        first = (
            "Skylos Done tests are not configured here (no committed "
            "[tool.skylos.done] table); Stop only rechecks issues your edits introduced."
        )
    return "\n".join(
        [
            first,
            "Edit hooks block secrets, dangerous sinks fed by untrusted input and "
            "hallucinated packages.",
            "The pull request gate fails on critical security issues, secrets and "
            "critical AI-code defects.",
            f"Before you finish, run: skylos done --base {_done_base_hint(root)}",
        ]
    )


def _done_base_hint(root: Path) -> str:
    """The base ``skylos open`` would compare with: origin/HEAD, else main/master."""
    from skylos.done.base import target_branch

    return target_branch(root) or "HEAD"


def _handle_pre_edit(payload, root, client, deps, record):
    from skylos.commands.hook_agent_guard import check_agent_edit

    verdict = check_agent_edit(payload, root, deps, record)
    if verdict is None:
        record["outcome"] = "skip"
        return _allow_output("pre-edit", client)
    return _agent_config_output("pre-edit", client, verdict, record)


def _handle_post_bash(payload, root, client, deps, record):
    _accept_agent_action(payload, root, deps, record, edit=False)
    return _allow_output("post-bash", client)


def _accept_agent_action(payload, root, deps, record, *, edit: bool) -> None:
    from skylos.commands.hook_agent_guard import accept_agent_action

    try:
        accept_agent_action(payload, root, deps, edit=edit)
    except Exception as exc:  # noqa: BLE001
        record["agent_config_error"] = type(exc).__name__


def _agent_config_output(event, client, verdict, record):
    decision, text = verdict
    if decision == "ask" and client == "codex":
        decision = "deny"
        text += " (Codex hooks cannot ask the user, so Skylos blocks instead.)"
    if decision == "deny":
        record["outcome"] = "block"
        return _deny_output(client, text)
    if decision == "ask":
        record["outcome"] = "ask"
        return _ask_output(client, text)
    record["outcome"] = "note"
    if client == "cursor":
        record["_stderr_notes"] = [text]
    return _with_notice(event, client, _allow_output(event, client), text)


# --------------------------------------------------------------------------
# post-edit
# --------------------------------------------------------------------------


def _handle_post_edit(payload, root, client, deps, record):
    _accept_agent_action(payload, root, deps, record, edit=True)
    edited = _edited_files(payload, root, client)
    record["files"] = len(edited)
    if not edited:
        record["outcome"] = "skip"
        return _allow_output("post-edit", client)

    problems: list[dict[str, Any]] = []
    notes: list[dict[str, Any]] = []
    session_updates: dict[str, dict[str, Any]] = {}
    for item in edited:
        checked = _check_file(item.path, root, deps)
        if checked is None:
            continue
        findings, lines, stat_key = checked
        in_range = [
            f
            for f in findings
            if f.get("file_level") or _in_ranges(f["line"], item.ranges)
        ]
        blocking = [f for f in in_range if f.get("blocking", True)]
        rel = _rel(item.path, root)
        session_updates[rel] = {
            "introduced": sorted({_finding_key(f, lines) for f in blocking}),
            "stat": stat_key,
            "findings": [_session_finding(f, lines) for f in findings],
        }
        problems.extend(blocking)
        notes.extend(f for f in in_range if not f.get("blocking", True))

    _update_session(_state_root(root), _session_id(payload), session_updates)
    problems = dedupe_by_line(problems)
    notes = [n for n in dedupe_by_line(notes) if not _same_line(n, problems)]
    record["findings"] = len(problems)
    record["notes"] = len(notes)
    if not problems:
        if any(n.get("rule_id") == PARSE_INCOMPLETE_RULE for n in notes):
            # A file Skylos could not parse was not checked: never "pass".
            record["outcome"] = "incomplete"
        else:
            record["outcome"] = "note" if notes else "pass"
        if notes:
            return _note_output(client, _format_notes(notes, root))
        return _allow_output("post-edit", client)
    record["outcome"] = "block"
    reason = _format_problems(
        problems,
        root,
        header=(
            f"Skylos found {len(problems)} issue(s) in the lines you just "
            "changed. Fix them before moving on:"
        ),
        footer=_rerun_hint(problems, root),
    )
    if notes:
        reason += "\n" + _format_notes(notes, root)
    return _block_output(client, reason)


def _same_line(finding: dict[str, Any], others: list[dict[str, Any]]) -> bool:
    return any(
        o.get("path") == finding.get("path") and o.get("line") == finding.get("line")
        for o in others
    )


def _edited_files(payload, root: Path, client: str) -> list[EditedFile]:
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    base = _cwd(payload, root)

    if client == "cursor" and "file_path" in payload:
        path = _abs_path(payload.get("file_path"), base)
        if path is None:
            return []
        edits = payload.get("edits") if isinstance(payload.get("edits"), list) else []
        texts = [e.get("new_string") for e in edits if isinstance(e, dict)]
        return _keep_in_root([EditedFile(path, _locate_texts(path, texts))], root)

    if tool == "apply_patch" or (
        tool in EDIT_TOOLS
        and isinstance(tool_input.get("command"), str)
        and "*** Begin Patch" in tool_input.get("command", "")
    ):
        return _keep_in_root(_apply_patch_files(tool_input.get("command"), base), root)

    if tool not in EDIT_TOOLS:
        return []
    path = _abs_path(tool_input.get("file_path"), base)
    if path is None:
        return []
    response = payload.get("tool_response")
    ranges = _structured_patch_ranges(response)
    if ranges is None:
        if tool == "Write":
            ranges = None
        elif tool == "MultiEdit":
            edits = (
                tool_input.get("edits")
                if isinstance(tool_input.get("edits"), list)
                else []
            )
            ranges = _locate_texts(
                path, [e.get("new_string") for e in edits if isinstance(e, dict)]
            )
        else:
            ranges = _locate_texts(path, [tool_input.get("new_string")])
    return _keep_in_root([EditedFile(path, ranges)], root)


def _structured_patch_ranges(response: Any) -> list[tuple[int, int]] | None:
    """Added-line ranges from Claude Code's Edit/Write ``structuredPatch``."""
    if not isinstance(response, dict):
        return None
    if response.get("type") == "create":
        return None
    hunks = response.get("structuredPatch")
    if not isinstance(hunks, list) or not hunks:
        return None
    added: list[int] = []
    for hunk in hunks:
        if not isinstance(hunk, dict):
            return None
        line_no = hunk.get("newStart")
        lines = hunk.get("lines")
        if not isinstance(line_no, int) or not isinstance(lines, list):
            return None
        for text in lines:
            if not isinstance(text, str):
                continue
            if text.startswith("+"):
                added.append(line_no)
                line_no += 1
            elif text.startswith("-") or text.startswith("\\"):
                continue
            else:
                line_no += 1
    return _merge_lines(added)


def _apply_patch_files(patch: Any, base: Path) -> list[EditedFile]:
    """Files and added blocks from a Codex ``apply_patch`` envelope."""
    if not isinstance(patch, str):
        return []
    files: list[tuple[Path, bool, list[list[str]]]] = []
    current: tuple[Path, bool, list[list[str]]] | None = None
    block: list[str] = []

    def flush_block():
        if current is not None and block:
            current[2].append(list(block))
        block.clear()

    for line in patch.splitlines():
        header = None
        for prefix, whole in (("*** Add File: ", True), ("*** Update File: ", False)):
            if line.startswith(prefix):
                header = (line[len(prefix) :].strip(), whole)
        if header is not None:
            flush_block()
            path = _abs_path(header[0], base)
            current = (path, header[1], []) if path is not None else None
            if current is not None:
                files.append(current)
            continue
        if line.startswith("*** Move to: ") and current is not None:
            flush_block()
            moved = _abs_path(line[len("*** Move to: ") :].strip(), base)
            if moved is not None:
                files[-1] = current = (moved, current[1], current[2])
            continue
        if line.startswith("*** "):
            flush_block()
            if not line.startswith("*** End of File"):
                current = None if line.startswith("*** Delete File: ") else current
            continue
        if line.startswith("+"):
            block.append(line[1:])
        else:
            flush_block()
    flush_block()

    edited = []
    for path, whole, blocks in files:
        if whole:
            edited.append(EditedFile(path, None))
        else:
            edited.append(
                EditedFile(path, _locate_texts(path, ["\n".join(b) for b in blocks]))
            )
    return edited


def _locate_texts(path: Path, texts: list[Any]) -> list[tuple[int, int]]:
    content = _read_text(path)
    if content is None:
        return []
    ranges: list[tuple[int, int]] = []
    for text in texts:
        if not isinstance(text, str) or not text.strip():
            continue
        needle = text.strip("\n")
        start = 0
        hits = 0
        while hits < MAX_OCCURRENCES:
            idx = content.find(needle, start)
            if idx < 0:
                break
            first = content.count("\n", 0, idx) + 1
            ranges.append((first, first + needle.count("\n")))
            start = idx + max(len(needle), 1)
            hits += 1
    return _merge_ranges(ranges)


def _check_file(path: Path, root: Path, deps: HookDeps):
    """Return (findings, lines, stat_key) or None when the file is not checkable."""
    try:
        stat = path.stat()
    except OSError:
        return None
    if not path.is_file() or stat.st_size > MAX_SCAN_BYTES:
        return None
    suffix = path.suffix.lower()
    text = _read_text(path) or ""
    lines = text.splitlines()
    stat_key = [stat.st_mtime_ns, stat.st_size]
    if suffix in CODE_SUFFIXES:
        findings = _verify_findings(path, root, deps)
        if _is_test_path(path, root):
            # ``verify`` skips secrets in test files; a live key is still a leak.
            findings.extend(_secret_findings(path, root, text, ignore_tests=False))
    elif _secret_scannable(path):
        findings = _secret_findings(path, root, text + "\n", ignore_tests=False)
        if findings and _is_ignored_env_file(path, root):
            # A gitignored .env file is exactly where the key should live.
            findings = []
    else:
        return None
    from skylos.commands.hook_policy import classify_findings

    selected = (
        deps.standards_policy.enforce_rule_ids if deps.standards_policy else frozenset()
    )
    classify_findings(findings, path, text, enforce_quality_rule_ids=selected)
    return findings, lines, stat_key


def _is_test_path(path: Path, root: Path) -> bool:
    from skylos.rules.secrets import IS_TEST_PATH

    return bool(IS_TEST_PATH.search(_rel(path, root)))


def _is_ignored_env_file(path: Path, root: Path) -> bool:
    if not path.name.lower().startswith(".env"):
        return False
    import subprocess

    from skylos.core.git_safety import (
        read_only_git_command,
        read_only_git_environment,
    )

    try:
        proc = subprocess.run(
            read_only_git_command(["check-ignore", "-q", "--", str(path)]),
            cwd=str(root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
            env=read_only_git_environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def hook_verify(
    target: str | Path,
    root: Path,
    *,
    include_quality_rule_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """The verify call every edit hook makes (also used to warm its caches).

    Project-wide facts (module surfaces, installed distributions) come from
    the persistent caches under ``.skylos/cache``, so a warm call re-parses
    only files that changed since the last one.
    """
    from skylos.constants import parse_exclude_folders
    from skylos.rules.ai_defect.module_facts_index import module_facts_index_session
    from skylos.verify_change import verify_change_path

    from skylos.core.safe_cache_io import redirect_project_caches

    # Outside a Git repo every project cache lives under the user cache too.
    state_root = _state_root(root)
    with (
        redirect_project_caches(root, state_root),
        module_facts_index_session(state_root),
    ):
        return verify_change_path(
            str(target),
            exclude_folders=list(parse_exclude_folders(use_defaults=True)),
            include_security_findings=True,
            include_quality_rule_ids=include_quality_rule_ids,
            behavior_comparison=False,
        )


def _verify_findings(path: Path, root: Path, deps: HookDeps) -> list[dict[str, Any]]:
    selected = (
        deps.standards_policy.enforce_rule_ids if deps.standards_policy else frozenset()
    )
    if deps.verify is None:
        result = hook_verify(path, root, include_quality_rule_ids=selected)
    else:
        kwargs: dict[str, Any] = {
            "include_security_findings": True,
            "behavior_comparison": False,
        }
        if selected:
            kwargs["include_quality_rule_ids"] = selected
        result = deps.verify(str(path), **kwargs)
    findings = []
    for raw in result.get("findings") or []:
        rng = raw.get("range") or {}
        file_name = str(rng.get("file") or "")
        if file_name and Path(file_name).name != path.name:
            continue
        findings.append(
            {
                "path": str(path),
                "line": _int(rng.get("start_line")),
                "rule_id": str(raw.get("rule_id") or ""),
                "severity": str(raw.get("severity") or ""),
                "message": str(raw.get("message") or ""),
                "fix": str(raw.get("suggested_fix") or ""),
                "category": str(raw.get("category") or ""),
                "vibe": str(raw.get("vibe_category") or ""),
                "metadata": raw.get("metadata")
                if isinstance(raw.get("metadata"), dict)
                else {},
            }
        )
    if _verify_parse_incomplete(result):
        findings.append(
            {
                "path": str(path),
                "line": 0,
                "file_level": True,
                "rule_id": PARSE_INCOMPLETE_RULE,
                "severity": "HIGH",
                "message": (
                    "Skylos could not parse this file (syntax error), so it was "
                    "not checked; fix the syntax and re-run"
                ),
                "fix": "",
                "category": "analysis",
                "vibe": "",
                "metadata": {"reason": "parse_error"},
            }
        )
    return findings


def _verify_parse_incomplete(result: dict[str, Any]) -> bool:
    """True when verify could not parse the target (status incomplete)."""
    if not isinstance(result, dict) or result.get("status") != "incomplete":
        return False
    coverage = result.get("coverage")
    checks = coverage.get("checks") if isinstance(coverage, dict) else None
    for check in checks or ():
        if not isinstance(check, dict):
            continue
        for reason in check.get("reasons") or ():
            if isinstance(reason, dict) and reason.get("code") == "parse_error":
                return True
    return False


def _secret_scannable(path: Path) -> bool:
    from skylos.rules.secrets import (
        ALLOWED_FILE_SUFFIXES,
        file_starts_like_shell_script,
        is_secret_scan_name,
        may_be_shell_script,
    )

    name = path.name.lower()
    if (
        name.endswith(ALLOWED_FILE_SUFFIXES)
        or name.startswith(".env")
        or is_secret_scan_name(str(path))
    ):
        return True
    return may_be_shell_script(path.name) and file_starts_like_shell_script(path)


def _scan_relpath(path: Path, root: Path) -> str:
    """The path the secrets scanner sees. Env files it would skip by name
    (``.envrc``, ``.env-local``, ``.env_prod``) are named ``.env.*``."""
    relpath = _rel(path, root)
    name = path.name
    if name.startswith(".env") and not (
        name.endswith(".env") or name.startswith(".env.")
    ):
        rest = name[len(".env") :].lstrip(".-_") or "local"
        relpath = relpath[: len(relpath) - len(name)] + ".env." + rest
    return relpath


def _secret_findings(
    path: Path,
    root: Path,
    text: str,
    *,
    ignore_tests: bool = True,
    fragment: bool = False,
) -> list[dict[str, Any]]:
    from skylos.rules.secrets import (
        SECRET_CONTEXT_UNPARSED,
        is_aws_credential_path,
        scan_ctx,
    )

    ctx = {
        "relpath": _scan_relpath(path, root),
        "lines": text.splitlines(True),
        "tree": None,
        "aws_credential_file": is_aws_credential_path(str(path)),
    }
    findings = []
    for raw in scan_ctx(ctx, ignore_tests=ignore_tests):
        # Shell filters can remove YAML structure. The scanner still checks
        # each line for secrets and reports safety limits separately.
        if fragment and raw.get("rule_id") == PARSE_INCOMPLETE_RULE:
            diagnostics = (raw.get("metadata") or {}).get("analysis_diagnostics")
            if diagnostics == [SECRET_CONTEXT_UNPARSED]:
                continue
        provider = str(raw.get("provider") or "secret").replace("_", " ")
        findings.append(
            {
                "path": str(path),
                "line": _int(raw.get("line")),
                "rule_id": str(raw.get("rule_id") or "SKY-S101"),
                "severity": str(raw.get("severity") or "CRITICAL"),
                "message": f"Hard-coded {provider} secret",
                "fix": "Load it from the environment or a secret manager and rotate it.",
                "category": "secret",
            }
        )
    return findings


# --------------------------------------------------------------------------
# pre-read
# --------------------------------------------------------------------------


def _handle_pre_read(payload, root, client, deps, record):
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    if client != "cursor" and payload.get("tool_name") not in {None, "Read"}:
        record["outcome"] = "skip"
        return _allow_output("pre-read", client)
    raw_path = (
        payload.get("file_path") if client == "cursor" else tool_input.get("file_path")
    )
    path = _abs_path(raw_path, _cwd(payload, root))
    if path is None or not _secret_scannable(path):
        record["outcome"] = "skip"
        return _allow_output("pre-read", client)

    text = payload.get("content") if client == "cursor" else None
    if not isinstance(text, str):
        text = _read_scannable(path)
    if text is None:
        record["outcome"] = "skip"
        return _allow_output("pre-read", client)

    # Unlike ``skylos -a``, test files are scanned: a live key in
    # tests/conftest.py reaches the model provider just the same.
    findings = _secret_findings(path, root, text, ignore_tests=False)
    window = _read_window(tool_input)
    if window is not None:
        findings = [f for f in findings if window[0] <= f["line"] <= window[1]]
    record["findings"] = len(findings)
    if not findings:
        record["outcome"] = "pass"
        return _allow_output("pre-read", client)

    record["outcome"] = "block"
    lines = sorted({f["line"] for f in findings})
    kinds = sorted({f["message"].replace("Hard-coded ", "") for f in findings})
    shown = ", ".join(str(n) for n in lines[:MAX_ITEMS])
    more = f" (+{len(lines) - MAX_ITEMS} more)" if len(lines) > MAX_ITEMS else ""
    reason = (
        f"Skylos blocked reading {_rel(path, root)}: it contains "
        f"{len(findings)} likely secret(s) ({'; '.join(kinds[:4])}) on line(s) "
        f"{shown}{more}. Reading it would send the credential to the model "
        "provider. Read only the lines you need with offset/limit that skip "
        "those lines, or ask the user to move the secret into the environment "
        "or a secret manager."
    )
    if client == "cursor":
        return _cursor_read_deny(reason)
    return _deny_output(client, reason)


def _read_window(tool_input: dict[str, Any]) -> tuple[int, int] | None:
    offset = tool_input.get("offset")
    limit = tool_input.get("limit")
    if not isinstance(offset, int) and not isinstance(limit, int):
        return None
    start = offset if isinstance(offset, int) and offset > 0 else 1
    if isinstance(limit, int) and limit > 0:
        # +/-1 slack: offset may be 0- or 1-based depending on the client.
        return max(1, start - 1), start + limit
    return max(1, start - 1), sys.maxsize


def _read_scannable(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_SCAN_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="ignore")


# --------------------------------------------------------------------------
# pre-bash
# --------------------------------------------------------------------------


def _handle_pre_bash(payload, root, client, deps, record):
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    command = (
        payload.get("command") if client == "cursor" else tool_input.get("command")
    )
    if not isinstance(command, str):
        record["outcome"] = "skip"
        return _allow_output("pre-bash", client)

    cwd = _cwd(payload, root)
    reason = _shell_secret_reason(command, cwd, root, deps, record)
    if reason is not None:
        record["outcome"] = "block"
        return _deny_output(client, reason)

    verdict = None
    if _AGENT_CONFIG_HINT_RE.search(command):
        from skylos.commands.hook_agent_guard import check_agent_bash

        verdict = check_agent_bash(command, cwd, root, deps, payload, record)
    output = _pre_bash_checks(command, cwd, root, client, deps, record)
    if verdict is None:
        return output
    decision, text = verdict
    if decision == "note":
        if record.get("outcome") in ("skip", "pass"):
            record["outcome"] = "note"
        if client == "cursor":
            record["_stderr_notes"] = [*record.get("_stderr_notes", []), text]
        return _with_notice("pre-bash", client, output, text)
    other, reason = _output_decision(output, client)
    if _DECISION_RANK.get(other, 0) > _DECISION_RANK[decision]:
        decision = other
    combined = "\n".join(part for part in (reason, text) if part)
    return _agent_config_output("pre-bash", client, (decision, combined), record)


def _output_decision(output, client) -> tuple[str, str]:
    """The decision and reason an already built pre-bash output carries."""
    if not isinstance(output, dict):
        return "allow", ""
    if client == "cursor":
        return str(output.get("permission") or "allow"), str(
            output.get("user_message") or ""
        )
    specific = output.get("hookSpecificOutput") or {}
    return (str(specific.get("permissionDecision") or "allow"),
            str(specific.get("permissionDecisionReason") or ""))  # fmt: skip


def _pre_bash_checks(command, cwd, root, client, deps, record):
    install_hint = bool(_INSTALL_HINT_RE.search(command))
    bypass_hint = bool(_BYPASS_HINT_RE.search(command)) or bool(
        _GIT_WORD_RE.search(command) and _SHORT_N_RE.search(command)
    )
    if not install_hint and not bypass_hint:
        # Fast path: unrelated commands never import the parsers or checker.
        record["outcome"] = "skip"
        return _allow_output("pre-bash", client)

    from skylos.commands.hook_install_policy import load_install_policy

    policy = load_install_policy(root)
    if bypass_hint and policy.block_hook_bypass:
        reason = _hook_bypass_reason(command, cwd, deps, record)
        if reason is not None:
            record["outcome"] = "block-bypass"
            return _deny_output(client, reason)
    from skylos.commands.hook_shell_lex import MAX_COMMAND_CHARS, truncates

    if truncates(command):
        # Only the start of the command can be parsed; what follows the cut
        # (an install, a --no-verify) must not pass as checked.
        result = {
            "unverified": [
                {
                    "tool": "command",
                    "name": f"of {len(command)} characters",
                    "reason": f"too long to check (Skylos reads the first "
                    f"{MAX_COMMAND_CHARS} characters); split it into shorter commands",
                    "outcome": "too_long",
                }
            ]
        }
        return _install_output(result, policy, client, record)
    if not install_hint:
        record["outcome"] = "skip"
        return _allow_output("pre-bash", client)

    checker = deps.install_checker
    if checker is not None:
        return _install_output(checker(command, root), policy, client, record)
    from skylos.commands.hook_install_parse import (
        MANIFEST,
        install_targets,
        split_targets,
    )
    from skylos.commands.hook_supply_chain import INSTALL_CHECK_SECONDS

    deadline = time.monotonic() + INSTALL_CHECK_SECONDS
    targets = install_targets(command, cwd, root=root, lockfiles=True)
    registry_targets, result = split_targets(targets)
    chain, chain_problem = _supply_chain_policy(root)
    trusted = _declared_registries(policy, chain)
    if registry_targets:
        # Only registry lookups need the (heavier) checker module.
        from skylos.rules.ai_defect.install_command import check_install_command

        result = check_install_command(
            command,
            root,
            cache_root=_state_root(root),
            cwd=cwd,
            env=deps.env,
            trusted_registries=trusted,
            home=deps.env.get("HOME") or None,
            targets=targets,
            deadline=deadline,
        )
    routed = {u.get("outcome") for u in result.get("unverified") or []}
    if (
        result.get("checked")
        or routed & {"allowlisted", "registry_override"}
        or any(t.kind == MANIFEST for t in targets)
    ):
        from skylos.commands.hook_supply_chain import check_supply_chain

        try:
            check_supply_chain(result, targets, root=root, sources=deps.supply_chain_sources,
                               record=record, deadline=deadline, policy=chain,
                               trusted=trusted)  # fmt: skip
        except Exception:  # noqa: BLE001
            result.setdefault("unverified", []).append(
                {"tool": "install", "name": "packages", "outcome": "unchecked",
                 "reason": "the malware and release-age check failed"}
            )  # fmt: skip
    if chain_problem and (registry_targets or any(t.kind == MANIFEST for t in targets)):
        result.setdefault("unverified", []).append(
            {
                "tool": "install",
                "name": "policy",
                "outcome": "unchecked",
                "reason": chain_problem,
            }
        )
    return _install_output(result, policy, client, record)


def _supply_chain_policy(root):
    """The supply-chain policy, and a problem when Cloud's could not be read."""
    from skylos.config import ConfigError
    from skylos.supply_chain.policy import SupplyChainPolicy, load_supply_chain_policy

    try:
        return load_supply_chain_policy(root), ""
    except ConfigError:
        return SupplyChainPolicy(), "the synced Skylos Cloud policy could not be read"


def _declared_registries(policy, chain) -> tuple[str, ...]:
    """Registries the hook trusts. Cloud's lists, when Cloud sets them,
    replace the repository's ``trusted_registries``."""
    cloud = (*chain.trusted_registries, *chain.private_registries)
    if chain.registries_from_cloud:
        return tuple(dict.fromkeys(cloud))
    return tuple(dict.fromkeys((*policy.trusted_registries, *cloud)))


def _hook_bypass_reason(command, cwd, deps, record) -> str | None:
    from skylos.commands.hook_git_bypass import hook_bypasses
    from skylos.commands.hook_shell_commands import simple_commands

    bypasses = hook_bypasses(
        simple_commands(command, cwd),
        hooks_dir=deps.hooks_dir,
        env=deps.env,
    )
    if not bypasses:
        return None
    record["bypasses"] = len(bypasses)
    hooks = list(dict.fromkeys(name for b in bypasses for name in b.hooks))
    hows = list(dict.fromkeys(b.how for b in bypasses))
    persistent = any(b.operation == "config" for b in bypasses)
    what = (
        "turns off this repository's git hooks for later commands"
        if persistent
        else "skips this repository's git hooks"
    )
    return (
        f"Skylos blocked this command: it {what} ({'; '.join(hows[:4])}). "
        f"Hooks that would not run: {', '.join(hooks[:MAX_ITEMS])}. "
        "Fix what the hook reports, then run the command again without the "
        "bypass. If the hook fails for a reason unrelated to your change, stop "
        "and tell the user instead of skipping it."
    )


# Outcome groups of check_install_command's "unverified" entries.
_SILENT_OUTCOMES = frozenset({"allowlisted", "private"})
_DIRECT_OUTCOMES = frozenset({"registry_override"})
_DECISION_RANK = {"allow": 1, "ask": 2, "deny": 3}


def _install_output(result, policy, client, record):
    findings = result.get("findings") or []
    unverified = result.get("unverified") or []
    direct = list(result.get("direct") or [])
    overrides = [u for u in unverified if u.get("outcome") in _DIRECT_OUTCOMES]
    unknown = [
        u
        for u in unverified
        if u.get("outcome") not in _SILENT_OUTCOMES | _DIRECT_OUTCOMES
    ]
    record["packages"] = len(result.get("packages") or [])
    record["findings"] = len(findings)
    if findings:
        record["finding_kinds"] = sorted({_finding_kind(f) for f in findings})
    if direct or overrides:
        record["direct"] = len(direct) + len(overrides)
    if unknown:
        record["unverified"] = len(unknown)

    notes = [str(n) for n in result.get("notes") or [] if n]
    if notes:
        record["notes"] = len(notes)
    decision = None
    if direct or overrides:
        decision = policy.direct_source
    if unknown:
        decision = _stricter(decision, policy.on_unverified)
    if findings:
        decision = "deny"
    if decision is None:
        if notes:
            record["outcome"] = "note"
            text = "Skylos checked this install, with gaps:\n" + "\n".join(
                f"- {_clean_message(n, MAX_MESSAGE_CHARS)}" for n in notes[:MAX_ITEMS]
            )
            if client == "cursor":
                record["_stderr_notes"] = [text]
            return _with_notice(
                "pre-bash", client, _allow_output("pre-bash", client), text
            )
        record["outcome"] = "pass"
        return _allow_output("pre-bash", client)
    if decision == "ask" and client == "codex":
        decision = "deny"  # Codex runs the command on "ask"; never let it through

    sections = _finding_sections(findings)
    if direct or overrides:
        items = [_direct_item(d) for d in direct[:MAX_ITEMS]]
        items += [_override_item(o) for o in overrides[: MAX_ITEMS - len(items)]]
        sections.append(
            "Installs from a source Skylos cannot verify against a package "
            "registry:\n" + "\n".join(items)
        )
    if unknown:
        items = [_unverified_item(u) for u in unknown[:MAX_ITEMS]]
        sections.append("Packages Skylos could not verify:\n" + "\n".join(items))
    if notes:
        items = [f"- {_clean_message(n, MAX_MESSAGE_CHARS)}" for n in notes[:MAX_ITEMS]]
        sections.append("Not fully checked:\n" + "\n".join(items))
    body = "\n".join(sections)
    if policy.problems:
        body += "\nSkylos hook policy problem, using the default: " + "; ".join(
            policy.problems
        )
    if result.get("supply_chain_problems"):
        body += "\nSkylos supply-chain policy problem, using the default: " + "; ".join(
            result["supply_chain_problems"]
        )

    if decision == "allow":
        record["outcome"] = "note"
        text = (
            "Skylos did not verify this install (allowed by [tool.skylos.hooks] "
            "in pyproject.toml):\n" + body
        )
        if client == "cursor":
            record["_stderr_notes"] = [text]
        return _with_notice("pre-bash", client, _allow_output("pre-bash", client), text)
    if decision == "ask":
        record["outcome"] = "ask"
        text = (
            "Skylos could not verify this install. Approve it only if you trust "
            "these sources.\n" + body
        )
        return _ask_output(client, text)
    record["outcome"] = "block"
    if findings:
        guidance = _finding_guidance(findings, result.get("release_age_hours"))
        head = "Skylos blocked this install: "
    else:
        steps = []
        if direct or overrides:
            steps.append(
                "install the published package by name from the public registry"
            )
        outcomes = {u.get("outcome") for u in unknown}
        if "unreachable" in outcomes:
            steps.append("retry when the registry answers")
        if outcomes & {"dynamic", "too_long", "too_many"}:
            steps.append(
                "write the package names out in a short command (no variables, "
                "substitutions or xargs)"
            )
        if "not_public" in outcomes:
            steps.append(
                "ask the user to list your registry in trusted_registries under "
                "[tool.skylos.hooks]"
            )
        steps.append("ask the user to run this command themselves")
        guidance = "\n" + "; or ".join(steps).capitalize() + "."
        if client == "codex":
            guidance += " (Codex hooks cannot ask the user, so Skylos blocks instead.)"
        head = "Skylos blocked this install because it could not verify it.\n"
    return _deny_output(client, head + body + guidance)


_FINDING_HEADS = {
    "malware": ("1 package version is known malware.",
                "{n} package versions are known malware."),
    "hallucinated": ("1 package looks hallucinated or typosquatted.",
                     "{n} packages look hallucinated or typosquatted."),
    "too_new": ("1 package version is newer than the release cooldown.",
                "{n} package versions are newer than the release cooldown."),
    "provenance": ("1 package version lost the provenance its earlier versions had.",
                   "{n} package versions lost the provenance their earlier versions had."),
    "unproven": ("1 package has little history on its registry.",
                 "{n} packages have little history on their registry."),
}  # fmt: skip


def _finding_kind(finding: dict[str, Any]) -> str:
    kind = finding.get("kind")
    if kind in _FINDING_HEADS:
        return kind
    return "hallucinated"


def _finding_sections(findings: list[dict[str, Any]]) -> list[str]:
    sections = []
    for kind, (one, many) in _FINDING_HEADS.items():
        group = [f for f in findings if _finding_kind(f) == kind]
        if not group:
            continue
        head = one
        if len(group) > 1:
            head = many.format(n=len(group))
        items = [f"- {f.get('message')}" for f in group[:MAX_ITEMS]]
        sections.append(head + "\n" + "\n".join(items))
    return sections


def _finding_guidance(findings: list[dict[str, Any]], age_hours: Any) -> str:
    kinds = {_finding_kind(f) for f in findings}
    lines = []
    if "malware" in kinds:
        lines.append(
            "Do not install a version reported as malware. If one is already "
            "installed, remove it and rotate any credentials it could read."
        )
    if "hallucinated" in kinds:
        lines.append(
            "Check the real package name (docs, registry search) and retry. "
            "If the package is internal, install it with your private index/registry "
            "flag and ask the user to list that registry in trusted_registries under "
            "[tool.skylos.hooks]. If this package is correct, add it to [tool.skylos] "
            "hooks_allow_packages in pyproject.toml."
        )
    if "too_new" in kinds:
        lines.append(
            f"Install the older version named above, or wait until the release is "
            f"{age_hours} hours old. The user can change the wait with "
            "min_release_age_hours under [tool.skylos.supply_chain] in pyproject.toml "
            "(0 turns it off)."
        )
    if "unproven" in kinds:
        lines.append(
            "Do not install a package with little history on your own judgement: ask "
            "the user to open the registry page above and confirm it is the package "
            "they meant. Once confirmed, the user adds it to approved_packages under "
            "[tool.skylos.supply_chain] in pyproject.toml (for example "
            'approved_packages = ["pypi:name"]); unproven_packages = "off" turns '
            "this check off."
        )
    if "provenance" in kinds:
        lines.append(
            "Install an earlier version, or ask the user to confirm this release with "
            "the maintainer (check_provenance = false under [tool.skylos.supply_chain] "
            "turns this check off)."
        )
    return "\n" + "\n".join(lines)


def _stricter(current: str | None, new: str) -> str:
    if current is None:
        return new
    return current if _DECISION_RANK[current] >= _DECISION_RANK[new] else new


def _direct_item(entry: dict[str, Any]) -> str:
    spec = _clean_message(entry.get("spec"), MAX_MESSAGE_CHARS)
    source = _clean_message(entry.get("source"), MAX_MESSAGE_CHARS)
    runs = " (runs it immediately)" if entry.get("runs") else ""
    return f"- {entry.get('tool')} {spec}: {source}{runs}"


def _override_item(entry: dict[str, Any]) -> str:
    registry = _clean_message(
        _redact_url(str(entry.get("registry", ""))), MAX_MESSAGE_CHARS
    )
    return (
        f"- {entry.get('tool')} {entry.get('name')}: uses the package index "
        f"{registry}, which Skylos cannot check (the user can list it in "
        "trusted_registries)"
    )


def _unverified_item(entry: dict[str, Any]) -> str:
    label = entry.get("name") or entry.get("spec") or "?"
    reason = _clean_message(
        _redact_url(str(entry.get("reason", ""))), MAX_MESSAGE_CHARS
    )
    return f"- {entry.get('tool')} {_clean_message(label, MAX_MESSAGE_CHARS)}: {reason}"


def _redact_url(value: str) -> str:
    return re.sub(r"(?<=://)[^/@\s]*@", "", value)


def _ask_output(client: str, reason: str) -> dict[str, Any]:
    """Ask the user to approve. Claude Code shows the reason in the
    permission prompt (and denies in -p runs where nobody can answer);
    Cursor shows user_message. Codex has no "ask" (callers deny instead)."""
    if client == "cursor":
        return {"permission": "ask", "user_message": reason, "agent_message": reason}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
            "additionalContext": "Skylos asked the user to approve this command. "
            + reason,
        }
    }


_ENV_LINE_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)")
# Variable names that may hold a credential; a generic (entropy-only)
# finding in any other variable is tool state, such as direnv's.
_SECRET_NAME_RE = re.compile(
    r"KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE|SESSION|COOKIE|SIGNATURE|DSN",
    re.IGNORECASE,
)
_NAME_LIKE_RE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


def _shell_secret_reason(
    command: str, cwd: Path, root: Path, deps: HookDeps, record: dict[str, Any]
) -> str | None:
    """Why ``command`` must not run: it would print a secret from a file or
    the environment into the agent's context. None when it would not.

    Only the lines a command prints are scanned, so ``grep x big.lock``
    costs what it prints. A command scans at most MAX_SCAN_BYTES in total,
    .env files first.
    """
    from skylos.commands.hook_shell_reads import shell_reads

    reads = shell_reads(command, cwd)
    if not reads.files and not reads.env:
        return None
    # label -> (line, rule) -> finding; a file read twice counts once.
    sources: dict[str, dict[tuple[Any, Any], dict[str, Any]]] = {}
    walked = False
    scan_budget, read_budget = MAX_SCAN_BYTES, MAX_SHELL_READ_BYTES
    # A file read several times is loaded once, and scanned once per set
    # of printed lines.
    texts: dict[Path, list[str] | None] = {}
    scans: dict[tuple[Path, frozenset[int]], list[dict[str, Any]]] = {}
    for read in sorted(reads.files, key=lambda r: not r.path.name.startswith(".env")):
        if sources and not read.path.name.startswith(".env"):
            break  # already blocked; the .env files came first
        if read.path not in texts:
            if read_budget <= 0:
                record["scan_budget_spent"] = True
                break
            text = _read_scannable(read.path)
            read_budget -= len(text or "")
            texts[read.path] = None if text is None else text.splitlines()
        lines = texts[read.path]
        if lines is None:
            continue
        printed = _printed_by_line(read.output(lines))
        if not printed or not _secret_scannable(read.path):
            continue
        key = (read.path, frozenset(printed))
        if key not in scans:
            if scan_budget <= 0:
                record["scan_budget_spent"] = True
                break
            scans[key] = _printed_line_findings(read.path, root, lines, printed)
            scan_budget -= sum(len(lines[n - 1]) for n in printed if n <= len(lines))
        label = _rel(read.path.resolve(), root.resolve())
        for finding in scans[key]:
            number = finding["line"]
            original = lines[number - 1] if 0 < number <= len(lines) else ""
            if any(
                _prints_secret(original, original, out, read.path, root)
                for out in printed.get(number, ())
            ):
                sources.setdefault(label, {})[(number, finding["rule_id"])] = finding
                walked = walked or read.walked
    for read in reads.env:
        _env_secret_sources(read, root, deps, sources)
    if not sources:
        return None

    total = sum(len(found) for found in sources.values())
    record["findings"] = total
    record["secret_sources"] = len(sources)
    where = []
    for label, found in list(sources.items())[:MAX_ITEMS]:
        if label.startswith("$"):
            where.append(f"environment variable {label[1:]}")
        else:
            lines_hit = sorted({line for line, _rule in found})
            shown = ", ".join(str(n) for n in lines_hit[:MAX_ITEMS])
            where.append(f"{label} line(s) {shown}")
    kinds = sorted(
        {
            f["message"].replace("Hard-coded ", "")
            for found in sources.values()
            for f in found.values()
        }
    )
    search_hint = (
        "When searching a directory, leave env files out (grep -r "
        "--exclude='.env*', or rg, which skips files Git ignores). "
        if walked
        else ""
    )
    return (
        f"Skylos blocked this command: it would print {total} likely secret(s) "
        f"({'; '.join(kinds[:4])}) from {'; '.join(where)}. Command output goes "
        f"to the model provider. {search_hint}List variable names without values "
        "(cut -d= -f1 .env), print only the lines you need (sed -n '10,40p', "
        "grep, head/tail) skipping those lines, check a variable is set without "
        'printing it (test -n "$NAME" && echo set), or ask the user.'
    )


def _printed_line_findings(
    path: Path, root: Path, lines: list[str], printed: dict[int, list[str]]
) -> list[dict[str, Any]]:
    """Secret findings on the printed lines only, numbered as in the file."""
    numbers = sorted(n for n in printed if 0 < n <= len(lines))
    text = "\n".join(lines[n - 1] for n in numbers) + "\n"
    findings = []
    for finding in _secret_findings(
        path, root, text, ignore_tests=False, fragment=len(numbers) < len(lines)
    ):
        index = finding["line"] - 1
        if 0 <= index < len(numbers):
            findings.append({**finding, "line": numbers[index]})
    return findings


def _printed_by_line(printed) -> dict[int, list[str]]:
    by_line: dict[int, list[str]] = {}
    for number, text in printed:
        by_line.setdefault(number, []).append(text)
    return by_line


def _prints_secret(
    original: str, scanned: str, printed: str, path: Path, root: Path
) -> bool:
    """Whether ``printed`` (what a filter made of ``original``) still holds
    the secret found in ``scanned``: unchanged, scanned again, or carrying
    a value-like fragment of it."""
    if printed == original or original in printed:
        return True
    if _secret_findings(path, root, printed + "\n", ignore_tests=False, fragment=True):
        return True
    return any(fragment in printed for fragment in _value_fragments(scanned))


def _value_fragments(line: str) -> list[str]:
    """Parts of a line long and varied enough to be (part of) a secret
    value, not a variable name: "sk_live_51Hq..." but not "STRIPE_KEY"."""
    fragments = []
    for token in re.split(r"[\s=:'\"`,;()\[\]{}<>]+", line):
        if len(token) < 10 or _NAME_LIKE_RE.fullmatch(token):
            continue
        mixed = any(c.islower() for c in token) and any(c.isupper() for c in token)
        if mixed or any(c.isdigit() for c in token):
            fragments.append(token)
    return fragments


def _env_secret_sources(read, root: Path, deps: HookDeps, sources) -> None:
    variables = _visible_env(read, deps.env)
    names = sorted(variables)
    values = [variables[name].replace("\n", "\\n") for name in names]
    listing = [f"{name}={value}" for name, value in zip(names, values)]
    display = {
        "plain": listing,
        "declare": [f'declare -x {n}="{v}"' for n, v in zip(names, values)],
    }.get(read.style, values)
    printed = _printed_by_line(read.output(display))
    if not printed:
        return
    scan = "\n".join(
        line if number in printed else "" for number, line in enumerate(listing, 1)
    )
    env_path = root / ".env"
    for finding in _secret_findings(env_path, root, scan + "\n", ignore_tests=False):
        number = finding["line"]
        if not 0 < number <= len(names):
            continue
        name = names[number - 1]
        if "generic" in finding["message"] and not _SECRET_NAME_RE.search(name):
            continue
        if any(
            _prints_secret(
                display[number - 1], listing[number - 1], out, env_path, root
            )
            for out in printed.get(number, ())
        ):
            sources.setdefault(f"${name}", {})[(number, finding["rule_id"])] = finding


def _visible_env(read, env: dict[str, str]) -> dict[str, str]:
    """The variables an environment read prints, by name: the hook's own
    environment (which the agent's shell inherits) plus files sourced
    earlier in the same command."""
    variables = {name: value for name, value in env.items() if isinstance(value, str)}
    for path in read.sourced:
        text = _read_scannable(path)
        for line in (text or "").splitlines():
            match = _ENV_LINE_RE.fullmatch(line)
            if match:
                variables[match.group(1)] = match.group(2).strip().strip("'\"")
    if read.names is not None:
        variables = {k: v for k, v in variables.items() if k in read.names}
    return variables


# --------------------------------------------------------------------------
# stop
# --------------------------------------------------------------------------


def _done_recheck(session_id: str) -> str:
    return f"skylos done --session {shlex.quote(session_id)}"


def _done_problem_lines(result) -> list[str]:
    """Concrete blocking findings, or the check's unfinished summary."""
    lines = []
    for outcome in result.checks:
        if not outcome.blocking:
            continue
        check = outcome.result
        if check.evidence.get("blocked_by") == "agent_edits":
            continue
        findings = [finding for finding in check.findings if finding.blocking]
        if not findings:
            summary = _clean_message(check.summary, MAX_MESSAGE_CHARS)
            lines.append(f"{check.id}: {summary}")
            continue
        for finding in findings:
            location = finding.file or check.id
            if finding.line is not None:
                location += f":{finding.line}"
            message = _clean_message(finding.message, MAX_MESSAGE_CHARS)
            lines.append(f"{location} {finding.rule or check.id}: {message}")
    return list(dict.fromkeys(lines))


MAX_ORIGINS_CHARS = 1200


def _done_origins_sentence(result) -> str | None:
    """Which failing tests this change introduced and which already failed
    on the base, verified by rerunning them there."""
    from skylos.done.preexisting import agent_message

    for outcome in result.checks:
        if outcome.result.id == "tests_pass":
            sentence = agent_message(getattr(outcome.result, "failure_origins", None))
            return _clean_message(sentence, MAX_ORIGINS_CHARS) if sentence else None
    return None


def _done_stop_count(root: Path, session_id: str, digest: str | None, maximum: int):
    """Increment only actual stop blocks, under the shared session lock."""
    from skylos.done.base import DoneError

    count = 0
    should_block = False

    def update(session):
        nonlocal count, should_block
        prior = session.get("done_stop_blocks", 0)
        prior = prior if isinstance(prior, int) and not isinstance(prior, bool) else 0
        prior = max(0, min(prior, maximum))
        if digest is None:
            count = prior
            session.pop("done_problem_digest", None)
            session["done_stop_blocks"] = 0
            return
        if session.get("done_problem_digest") != digest:
            prior = 0
        session.pop("done_pass", None)
        should_block = prior < maximum
        count = prior + 1 if should_block else prior
        session["done_problem_digest"] = digest
        session["done_stop_blocks"] = count

    if not _mutate_session(_state_root(root), session_id, update):
        raise DoneError("the Done stop retry counter could not be saved")
    return count, should_block


def _agent_edits_check(root: Path, findings: list[dict[str, Any]], checked: int):
    from skylos.done.checks import CheckResult, Finding
    from skylos.done.engine import CheckOutcome

    summary = (
        f"{len(findings)} blocking issue(s) remain in recorded edits"
        if findings
        else "No open blocking findings in recorded edits"
    )
    check = CheckResult(
        id="agent_edits",
        rule=None,
        status="fail" if findings else "pass",
        summary=summary,
        evidence={
            "summary": summary,
            "scope": "recorded edits",
            "files_rechecked": checked,
        },
        findings=[
            Finding(
                finding.get("rule_id"),
                _display_path(finding.get("path"), root),
                finding.get("line") or None,
                _clean_message(finding.get("message"), MAX_MESSAGE_CHARS),
            )
            for finding in findings
        ],
    )
    return CheckOutcome("block", check)


def _done_with_blocking_edits(comparison, config, edit_check):
    """Retain the actual security/standards failure and state which checks did not run."""
    from skylos.done.checks import CHECKS, CheckResult
    from skylos.done.config import CHECK_IDS
    from skylos.done.engine import CheckOutcome, DoneResult

    checks = [edit_check]
    for check_id in CHECK_IDS:
        mode = config.mode(check_id)
        summary = (
            "Off in the trusted Done policy"
            if mode == "off"
            else "Not run because blocking findings remain in recorded edits"
        )
        checks.append(
            CheckOutcome(
                mode,
                CheckResult(
                    id=check_id,
                    rule=CHECKS[check_id][1],
                    status="skipped" if mode == "off" else "incomplete",
                    summary=summary,
                    evidence={"summary": summary, "blocked_by": "agent_edits"},
                ),
            )
        )
    return DoneResult(comparison, config, checks, "fail", 0.0)


def _handle_done_stop(payload, root, client, deps, record):
    from skylos.done.base import DoneError
    from skylos.done.config import load_done_config
    from skylos.done.engine import run
    from skylos.done.receipt import (
        LATEST_NAME,
        RECEIPTS_DIR,
        build_receipt,
        read_receipt,
        validate_receipt,
        write_receipt,
    )
    from skylos.done.session import assert_session_unchanged, open_session_comparison

    session_id = _session_id(payload)
    comparison = open_session_comparison(root, session_id)
    config = load_done_config(comparison, sha=comparison.config_sha)
    _, open_findings, checked = _recheck_recorded_edits(
        payload, root, deps, record, comparison=comparison
    )
    edit_check = _agent_edits_check(root, open_findings, checked)
    assert_session_unchanged(comparison)
    # Failure text can contain times and changing logs. Only a real source
    # tree or trusted policy change earns another automatic retry budget.
    workspace_digest = hashlib.sha256(
        json.dumps(
            {
                "base": comparison.base_sha,
                "config": comparison.config_sha,
                "head": comparison.head_sha,
                "tree": comparison._head_tree,
                "policy": config.digest(),
                "edit_findings": sorted(
                    (str(f.get("path")), str(f.get("key"))) for f in open_findings
                ),
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    session = (
        _load_session_state(_state_root(root)).get("sessions", {}).get(session_id, {})
    )
    reused = _reusable_done_pass(
        root, session, session_id, comparison, config, workspace_digest
    )
    if reused is not None:
        assert_session_unchanged(comparison)
        record["done_verdict"] = "pass"
        record["done_reused"] = True
        record["findings"] = 0
        record["outcome"] = "pass"
        return _done_pass_output(client, reused)
    prior = session.get("done_stop_blocks", 0)
    if (
        session.get("done_problem_digest") == workspace_digest
        and isinstance(prior, int)
        and not isinstance(prior, bool)
        and prior >= config.max_stop_blocks
    ):
        assert_session_unchanged(comparison)
        # Escaping a loop is not successful verification. The unchanged tree
        # must not trigger another full test/mutation run after exhaustion.
        receipt = read_receipt(root / RECEIPTS_DIR / LATEST_NAME)
        if not (
            receipt is not None
            and not validate_receipt(receipt)
            and receipt.get("verdict") in {"fail", "incomplete"}
            and receipt.get("agent", {}).get("session_id") == session_id
            and receipt.get("head", {}).get("sha") == comparison.head_sha
            and receipt.get("base", {}).get("sha") == comparison.base_sha
        ):
            _write_done_incomplete_receipt(
                root,
                session_id,
                client,
                comparison,
                config,
                summary="Stop retry budget exhausted; no new verification ran",
                count=prior,
            )
            verdict = "incomplete"
        else:
            verdict = receipt["verdict"]
        return _done_exhausted_output(
            client,
            record,
            session_id,
            verdict,
            prior,
            open_findings=open_findings,
            root=root,
        )

    if open_findings:
        result = _done_with_blocking_edits(comparison, config, edit_check)
    else:
        result = run(root, session_id=session_id)
        result.checks.append(edit_check)
    assert_session_unchanged(comparison)
    problems = _done_problem_lines(result)
    digest = workspace_digest if result.verdict != "pass" else None
    count, should_block = _done_stop_count(
        root, session_id, digest, result.config.max_stop_blocks
    )
    receipt = build_receipt(
        result, agent_client=client, session_id=session_id, stop_blocks=count
    )
    if validate_receipt(receipt) or write_receipt(root, receipt) is None:
        raise DoneError("the Done receipt could not be saved")
    record["done_verdict"] = result.verdict
    record["stop_blocks"] = count
    record["findings"] = len(problems)
    if result.verdict == "pass":
        record["outcome"] = "pass"
        _remember_done_pass(root, session_id, workspace_digest, receipt)
        return _done_pass_output(client, receipt)

    if not should_block:
        return _done_exhausted_output(
            client,
            record,
            session_id,
            result.verdict,
            count,
            open_findings=open_findings,
            root=root,
        )
    record["outcome"] = "block"
    lines = [f"Skylos Done: change is {result.verdict}."]
    origins = _done_origins_sentence(result)
    if origins:
        # Settles "these failures were already there" before the agent says it.
        lines.append(origins)
    lines.extend(f"- {problem}" for problem in problems[:MAX_ITEMS])
    if len(problems) > MAX_ITEMS:
        lines.append(
            f"{len(problems) - MAX_ITEMS} additional reason(s) are in the receipt."
        )
    if open_findings:
        lines.append(_rerun_hint(open_findings, root))
        lines.append(
            f"After recorded edits are clean, verify the Done checks: {_done_recheck(session_id)}."
        )
    else:
        lines.append(f"Fix these problems, then recheck: {_done_recheck(session_id)}.")
    lines.append(f"Receipt: {_done_receipt_display()}")
    return _stop_block_output(client, "\n".join(lines))


def _done_exhausted_output(
    client, record, session_id, verdict, count, *, open_findings=(), root=None
):
    warning = (
        f"Skylos Done remains {verdict} after {count} stop blocks. "
        f"The agent may stop; the receipt is not passing ({_done_receipt_display()}). "
        f"Recheck: {_done_recheck(session_id)}."
    )
    if open_findings and root is not None:
        warning += " Recorded edit guards: " + _rerun_hint(open_findings, root)
    record["done_verdict"] = verdict
    record["stop_blocks"] = count
    record["outcome"] = "gave-up"
    record["warning"] = warning
    return _done_warning_output("stop", client, warning)


def _done_receipt_display() -> str:
    from skylos.done.receipt import LATEST_NAME, RECEIPTS_DIR

    return (RECEIPTS_DIR / LATEST_NAME).as_posix()


def _done_tests_run(receipt: dict[str, Any]) -> int:
    for check in receipt.get("checks") or []:
        if isinstance(check, dict) and check.get("id") == "tests_pass":
            run = (check.get("evidence") or {}).get("run")
            if isinstance(run, int) and not isinstance(run, bool):
                return run
    return 0


def _done_pass_output(client: str, receipt: dict[str, Any]) -> dict[str, Any]:
    output = _allow_output("stop", client) or {}
    if client != "claude":
        return output
    run = _done_tests_run(receipt)
    unit = "tests"
    if run == 1:
        unit = "test"
    output["systemMessage"] = (
        f"Skylos Done passed: {run} {unit} run; receipt {_done_receipt_display()}"
    )
    return output


def _done_pass_identity(receipt: dict[str, Any]) -> dict[str, Any]:
    return {
        "session_id": (receipt.get("agent") or {}).get("session_id"),
        "head_sha": (receipt.get("head") or {}).get("sha"),
        "base_sha": (receipt.get("base") or {}).get("sha"),
        "base_source": (receipt.get("base") or {}).get("source"),
        "config_digest": receipt.get("config_digest"),
        "skylos_version": receipt.get("skylos_version"),
    }


def _remember_done_pass(root: Path, session_id: str, digest: str, receipt) -> None:
    """A later Stop on the same tree, policy and receipt skips the engine."""

    def mutate(session):
        session["done_pass"] = {"digest": digest, **_done_pass_identity(receipt)}

    _mutate_session(_state_root(root), session_id, mutate)


def _reusable_done_pass(root, session, session_id, comparison, config, digest):
    """The latest receipt, when it is this session's pass for exactly this tree."""
    from skylos.done.receipt import (
        LATEST_NAME,
        RECEIPTS_DIR,
        _version,
        read_receipt,
        validate_receipt,
    )

    stored = session.get("done_pass")
    if not isinstance(stored, dict) or stored.get("digest") != digest:
        return None
    receipt = read_receipt(root / RECEIPTS_DIR / LATEST_NAME)
    if receipt is None or validate_receipt(receipt) or receipt.get("verdict") != "pass":
        return None
    current = {
        "session_id": session_id,
        "head_sha": comparison.head_sha,
        "base_sha": comparison.base_sha,
        "base_source": comparison.base_source,
        "config_digest": config.digest(),
        "skylos_version": _version(),
    }
    recorded = _done_pass_identity(receipt)
    for key, value in current.items():
        if stored.get(key) != value or recorded[key] != value:
            return None
    return receipt


def _publish_done_error_receipt(root: Path, session_id: str, client: str) -> None:
    """Publish failure evidence, or make a stale latest success unavailable."""
    with _quiet():
        try:
            _write_done_error_receipt(root, session_id, client)
        except (Exception, SystemExit):
            with contextlib.suppress(Exception, SystemExit):
                from skylos.done.session import invalidate_latest_receipt

                invalidate_latest_receipt(root)


def _write_done_error_receipt(root: Path, session_id: str, client: str) -> None:
    """Replace an earlier success with an explicit unfinished check when possible."""
    from skylos.done.base import open_comparison
    from skylos.done.config import load_done_config
    from skylos.done.session import open_session_comparison

    try:
        comparison = open_session_comparison(root, session_id)
    except Exception:
        try:
            comparison = open_comparison(root)
        except Exception:
            # A receipt needs real commit identities. Without them, invalidate
            # only the latest pointer rather than inventing a new comparison.
            from skylos.done.session import invalidate_latest_receipt

            invalidate_latest_receipt(root)
            raise
    config = load_done_config(comparison, sha=comparison.config_sha)
    _write_done_incomplete_receipt(
        root,
        session_id,
        client,
        comparison,
        config,
        summary="Done hook failed; test execution and the session baseline were not verified",
        count=0,
    )


def _write_done_incomplete_receipt(
    root, session_id, client, comparison, config, *, summary, count
):
    from skylos.done.base import DoneError
    from skylos.done.checks import CheckResult
    from skylos.done.engine import CheckOutcome, DoneResult
    from skylos.done.receipt import build_receipt, write_receipt

    check = CheckResult(
        id="tests_pass",
        rule="SKY-A113",
        status="incomplete",
        summary=summary,
        evidence={"summary": summary},
    )
    result = DoneResult(
        comparison, config, [CheckOutcome("block", check)], "incomplete", 0.0
    )
    written = write_receipt(
        root,
        build_receipt(
            result, agent_client=client, session_id=session_id, stop_blocks=count
        ),
    )
    if written is None:
        raise DoneError("the unfinished Done receipt could not be saved")


def _handle_stop(payload, root, client, deps, record):
    if client == "cursor" and payload.get("status") not in {None, "completed"}:
        record["outcome"] = "skip"
        return _allow_output("stop", client)
    if record.get("done_configured"):
        return _handle_done_stop(payload, root, client, deps, record)
    has_files, open_findings, _ = _recheck_recorded_edits(payload, root, deps, record)
    if not has_files:
        record["outcome"] = "skip"
        return _allow_output("stop", client)
    if not open_findings:
        record["outcome"] = "pass"
        return _allow_output("stop", client)

    digest = hashlib.sha256(
        "\n".join(sorted(f"{f['path']}|{f.get('key')}" for f in open_findings)).encode()
    ).hexdigest()[:16]
    session_id = _session_id(payload)
    session = _load_session_state(_state_root(root))["sessions"][session_id]
    looping = (
        bool(payload.get("stop_hook_active")) or _int(payload.get("loop_count")) > 0
    )
    if looping and session.get("last_stop_digest") == digest:
        # Same issues after we already asked once: let the agent stop rather
        # than loop, and tell the user.
        record["outcome"] = "gave-up"
        if client == "cursor":
            return {}
        return {
            "systemMessage": (
                f"Skylos: {len(open_findings)} issue(s) introduced this session are "
                f"still open. {_rerun_hint(open_findings, root)}"
            )
        }

    _set_stop_digest(_state_root(root), session_id, digest)
    record["outcome"] = "block"
    reason = _format_problems(
        open_findings,
        root,
        header=(
            f"Skylos: {len(open_findings)} issue(s) you introduced in this session "
            "are still open. Fix them (or explain why they are false positives) "
            "before finishing:"
        ),
        footer=_rerun_hint(open_findings, root),
    )
    return _stop_block_output(client, reason)


def _recheck_recorded_edits(payload, root, deps, record, *, comparison=None):
    """Refresh the existing per-file guard before either kind of stop gate."""
    session_id = _session_id(payload)
    state = _load_session_state(_state_root(root))
    session = state.get("sessions", {}).get(session_id)
    if not isinstance(session, dict) or not session.get("files"):
        return False, [], 0
    open_findings = []
    refreshed = {}
    checked = 0
    for rel, info in sorted(session["files"].items()):
        if not isinstance(info, dict):
            if record.get("done_configured"):
                from skylos.done.base import DoneError

                raise DoneError("a recorded edit has invalid verification data")
            continue
        if not info.get("introduced"):
            continue
        if record.get("done_configured") and (
            not isinstance(info["introduced"], list)
            or any(not isinstance(key, str) for key in info["introduced"])
        ):
            from skylos.done.base import DoneError

            raise DoneError("a recorded edit has invalid verification data")
        path = _recorded_edit_path(root, rel, comparison=comparison)
        if path is None:
            # Removing a formerly vulnerable file resolves its recorded
            # findings only when its absence matches the captured tree.
            continue
        if record.get("done_configured"):
            from skylos.core.safe_cache_io import read_project_text_no_symlink
            from skylos.done.base import DoneError

            if (
                read_project_text_no_symlink(
                    root, path, max_bytes=MAX_SCAN_BYTES, errors="ignore"
                )
                is None
            ):
                raise DoneError(
                    "a recorded edit is unreadable; verification is unfinished"
                )
        current = _current_findings(path, root, deps)
        if current is None or any(
            finding.get("rule_id") == PARSE_INCOMPLETE_RULE
            for finding in current["findings"]
        ):
            if record.get("done_configured"):
                from skylos.done.base import DoneError

                raise DoneError(
                    "a recorded edit could not be rechecked; verification is unfinished"
                )
            continue
        checked += 1
        refreshed[rel] = current["update"]
        introduced = set(info["introduced"])
        open_findings.extend(
            finding
            for finding in current["findings"]
            if finding.get("key") in introduced and finding.get("blocking", True)
        )
    if refreshed:
        _update_session(
            _state_root(root), session_id, refreshed, replace_introduced=False
        )
    open_findings = dedupe_by_line(open_findings)
    record["findings"] = len(open_findings)
    return True, open_findings, checked


def _recorded_edit_path(root: Path, relative: str, *, comparison=None) -> Path | None:
    """Never turn mutable cached paths into reads outside the project."""
    from skylos.done.base import DoneError, _git_text

    if (
        not isinstance(relative, str)
        or not relative
        or "\\" in relative
        or re.match(r"^[A-Za-z]:", relative)
        or any(part in {"", ".", ".."} for part in relative.split("/"))
    ):
        raise DoneError("an unsafe recorded edit path needs review")
    canonical_root = root.resolve(strict=True)
    path = canonical_root
    parts = relative.split("/")
    try:
        for index, part in enumerate(parts):
            path = path / part
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                if comparison is not None:
                    snapshot_entry = _git_text(
                        comparison._context,
                        "ls-tree",
                        "--name-only",
                        comparison._head_tree,
                        "--",
                        ":(literal)" + relative,
                    )
                    if snapshot_entry is None or snapshot_entry.strip():
                        raise DoneError(
                            "a recorded edit's removal could not be verified"
                        )
                return None
            if stat.S_ISLNK(mode):
                raise DoneError(
                    "a recorded edit uses a symlink; verification is unfinished"
                )
            if index < len(parts) - 1 and not stat.S_ISDIR(mode):
                raise DoneError("a recorded edit parent is not a directory")
        if not stat.S_ISREG(mode):
            raise DoneError(
                "a recorded edit is not a regular file; verification is unfinished"
            )
        path.resolve(strict=True).relative_to(canonical_root)
    except (OSError, ValueError) as exc:
        raise DoneError("a recorded edit cannot be inspected safely") from exc
    return path


def _current_findings(path: Path, root: Path, deps: HookDeps):
    """Re-verify ``path`` now, exactly as ``hook recheck`` does.

    Never trust the cached post-edit result: an issue can be fixed from
    another file (defining the missing ``crud.delete_item`` in crud.py fixes
    the call site in items.py without touching items.py). Only files with
    open introduced issues get here, so this stays a handful of checks.
    """
    if not path.is_file():
        return None
    checked = _check_file(path, root, deps)
    if checked is None:
        return None
    raw, lines, new_stat = checked
    session_findings = [_session_finding(f, lines) for f in raw]
    return {
        "findings": [{**f, "path": str(path)} for f in session_findings],
        "update": {"stat": new_stat, "findings": session_findings},
    }


# --------------------------------------------------------------------------
# Session state (.skylos/agent-session.json)
# --------------------------------------------------------------------------


def _session_id(payload: dict[str, Any]) -> str:
    for key in ("session_id", "conversation_id"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:128]
    return "default"


def _load_session_state(root: Path) -> dict[str, Any]:
    from skylos.core.safe_cache_io import load_project_json_cache

    state = load_project_json_cache(root, SESSION_PATH)
    if state.get("schema_version") not in {1, 2} or not isinstance(
        state.get("sessions"), dict
    ):
        return {"schema_version": 2, "sessions": {}}
    # Existing introduced findings survive the move to Done session baselines.
    state["schema_version"] = 2
    return state


def _mutate_session(root: Path, session_id: str, mutate) -> bool:
    from skylos.core.safe_cache_io import project_cache_lock, save_project_json_cache

    with project_cache_lock(root, SESSION_LOCK_PATH, timeout_seconds=5) as locked:
        if not locked:
            return False
        state = _load_session_state(root)
        sessions = state["sessions"]
        session = sessions.get(  # skylos: ignore[SKY-D216] sessions is a JSON dict, not an HTTP client
            session_id
        )
        if not isinstance(session, dict):
            session = {"files": {}}
        session.setdefault("files", {})
        mutate(session)
        session["updated"] = int(time.time())
        sessions[session_id] = session
        _prune_sessions(sessions)
        return save_project_json_cache(root, SESSION_PATH, state)


def _update_session(
    root: Path,
    session_id: str,
    updates: dict[str, dict[str, Any]],
    *,
    replace_introduced: bool = True,
) -> None:
    if not updates:
        return

    def mutate(session):
        files = session["files"]
        for rel, update in updates.items():
            entry = files.get(rel) if isinstance(files.get(rel), dict) else {}
            if replace_introduced and "introduced" in update:
                # Keep earlier keys that are still present in the file; add new ones.
                present = {f.get("key") for f in update.get("findings", [])}
                kept = {k for k in entry.get("introduced", []) if k in present}
                entry["introduced"] = sorted(kept | set(update["introduced"]))
            entry["stat"] = update.get("stat")
            entry["findings"] = update.get("findings", [])
            files[rel] = entry

    _mutate_session(root, session_id, mutate)


def _set_stop_digest(root: Path, session_id: str, digest: str) -> None:
    def mutate(session):
        session["last_stop_digest"] = digest

    _mutate_session(root, session_id, mutate)


def _prune_sessions(sessions: dict[str, Any]) -> None:
    now = time.time()
    for key in list(sessions):
        entry = sessions[key]
        if (
            not isinstance(entry, dict)
            or now - _int(entry.get("updated")) > SESSION_TTL_SECONDS
        ):
            sessions.pop(key, None)
    if len(sessions) > MAX_SESSIONS:
        ordered = sorted(sessions, key=lambda k: _int(sessions[k].get("updated")))
        for key in ordered[: len(sessions) - MAX_SESSIONS]:
            sessions.pop(key, None)


# --------------------------------------------------------------------------
# Unchecked actions (.skylos/cache/hook-fail-open.json)
# --------------------------------------------------------------------------


def _load_fail_open_state(base: Path) -> dict[str, Any]:
    from skylos.core.safe_cache_io import load_project_json_cache

    state = load_project_json_cache(base, FAIL_OPEN_PATH)
    if state.get("schema_version") != 1 or not isinstance(state.get("sessions"), dict):
        return {"schema_version": 1, "sessions": {}}
    return state


def _record_fail_open(root: Path, session_id: str, event: str, reason: str) -> None:
    """Remember an action that was allowed unchecked; never raises."""
    try:
        from skylos.core.safe_cache_io import (
            project_cache_lock,
            save_project_json_cache,
        )

        base = _state_root(root)
        with project_cache_lock(base, FAIL_OPEN_LOCK_PATH, timeout_seconds=1) as ok:
            if not ok:
                return
            state = _load_fail_open_state(base)
            sessions = state["sessions"]
            entry = sessions.get(  # skylos: ignore[SKY-D216] sessions is a JSON dict, not an HTTP client
                session_id
            )
            if not isinstance(entry, dict):
                entry = {}
            events = entry.get("events")
            events = events if isinstance(events, list) else []
            events.append({"action": FAIL_OPEN_ACTIONS[event], "reason": reason})
            entry["events"] = events[-MAX_ITEMS:]
            entry["count"] = max(_int(entry.get("count")), 0) + 1
            entry["updated"] = int(time.time())
            sessions[session_id] = entry
            _prune_sessions(sessions)
            save_project_json_cache(base, FAIL_OPEN_PATH, state)
    except (Exception, SystemExit):
        return


def _take_fail_open_summary(root: Path, session_id: str) -> tuple[int, str] | None:
    """Pop this session's unchecked actions and describe them; never raises.

    Events from input that could not be parsed have no session ID and are
    stored under "default"; the next stop in the project reports them.
    """
    try:
        from skylos.core.safe_cache_io import (
            project_cache_lock,
            save_project_json_cache,
        )

        base = _state_root(root)
        if not os.path.lexists(base / FAIL_OPEN_PATH):
            return None
        count = 0
        events: list[dict[str, Any]] = []
        with project_cache_lock(base, FAIL_OPEN_LOCK_PATH, timeout_seconds=1) as ok:
            if not ok:
                return None
            state = _load_fail_open_state(base)
            for key in dict.fromkeys((session_id, "default")):
                entry = state["sessions"].pop(key, None)
                if not isinstance(entry, dict):
                    continue
                kept = [
                    e
                    for e in entry.get("events") or []
                    if isinstance(e, dict)
                    and isinstance(e.get("action"), str)
                    and isinstance(e.get("reason"), str)
                ]
                events.extend(kept)
                count += max(_int(entry.get("count")), len(kept))
            if not count:
                return None
            save_project_json_cache(base, FAIL_OPEN_PATH, state)
    except (Exception, SystemExit):
        return None
    return count, _fail_open_summary(count, events)


def _fail_open_summary(count: int, events: list[dict[str, Any]]) -> str:
    grouped: dict[str, int] = {}
    for event in events:
        action = _clean_message(event["action"], 20)
        reason = _clean_message(event["reason"], MAX_NOTE_CHARS)
        grouped[f"{action}: {reason}"] = grouped.get(f"{action}: {reason}", 0) + 1
    head = (
        "1 action was not checked by Skylos because it errored. It was"
        if count == 1
        else f"{count} actions were not checked by Skylos because it errored. They were"
    )
    lines = [f"{head} allowed without a check:"]
    shown = list(grouped.items())[:MAX_NOTES]
    lines.extend(
        f"- {text}" + (f" ({times} times)" if times > 1 else "")
        for text, times in shown
    )
    listed = sum(times for _, times in shown)
    if count > listed:
        lines.append(f"- ...and {count - listed} more")
    return "\n".join(lines)


def _finding_key(finding: dict[str, Any], lines: list[str]) -> str:
    """Line-shift-stable identity: rule + hashed source line (never raw text)."""
    line_no = finding.get("line") or 0
    text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
    digest = hashlib.sha256(_WS_RE.sub(" ", text.strip()).encode()).hexdigest()[:16]
    return f"{finding.get('rule_id')}:{digest}"


def _session_finding(finding: dict[str, Any], lines: list[str]) -> dict[str, Any]:
    return {
        "key": _finding_key(finding, lines),
        "blocking": bool(finding.get("blocking", True)),
        "line": finding.get("line"),
        "rule_id": finding.get("rule_id"),
        "severity": finding.get("severity"),
        "message": _clean_message(finding.get("message"), MAX_MESSAGE_CHARS),
        "fix": _clean_message(finding.get("fix"), MAX_FIX_CHARS),
    }


# --------------------------------------------------------------------------
# Formatting and helpers
# --------------------------------------------------------------------------


def _format_problems(problems, root: Path, *, header: str, footer: str) -> str:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ranked = sorted(
        problems,
        key=lambda f: (
            order.get(str(f.get("severity")).upper(), 4),
            str(f.get("path")),
            f.get("line") or 0,
        ),
    )
    lines = [header]
    for finding in ranked[:MAX_ITEMS]:
        message = _clean_message(finding.get("message"), MAX_MESSAGE_CHARS)
        fix = _clean_message(finding.get("fix"), MAX_FIX_CHARS)
        location = (
            f"{_display_path(finding.get('path'), root)}:{finding.get('line') or '?'}"
        )
        entry = f"- {location} {finding.get('rule_id')} {message}"
        if fix:
            entry += f" -> {fix}"
        lines.append(entry)
    if len(ranked) > MAX_ITEMS:
        lines.append(f"- ...and {len(ranked) - MAX_ITEMS} more")
    if footer:
        lines.append(footer)
    return "\n".join(lines)


def _rerun_hint(problems, root: Path) -> str:
    """The command that applies this hook's own blocking policy to the files."""
    import shlex

    paths = sorted({_display_path(f.get("path"), root) for f in problems})
    if len(paths) <= MAX_HINT_FILES:
        quoted = " ".join(shlex.quote(p) for p in paths)
        return f"Check again with: {self_command()} hook recheck {quoted}"
    return (
        f"Check again with: {self_command()} hook recheck --session "
        f"(rechecks all {len(paths)} files with open issues: "
        f"{', '.join(paths[:MAX_HINT_FILES])} and {len(paths) - MAX_HINT_FILES} more)"
    )


def self_command() -> str:
    """How to invoke *this* Skylos from a shell (PATH may hold an older one)."""
    import shlex
    import shutil

    argv0 = sys.argv[0] if sys.argv else ""
    name = Path(argv0).name.lower()
    if name in {"skylos", "skylos.exe"}:
        script = Path(argv0).absolute()
        found = shutil.which("skylos")
        if found and Path(found).absolute() == script:
            return "skylos"
        return shlex.quote(str(script))
    return f"{shlex.quote(sys.executable)} -m skylos.entry"


def _format_notes(notes, root: Path) -> str:
    shown = []
    for finding in notes[:MAX_NOTES]:
        location = (
            f"{_display_path(finding.get('path'), root)}:{finding.get('line') or '?'}"
        )
        message = _clean_message(finding.get("message"), MAX_NOTE_CHARS)
        shown.append(f"{location} {finding.get('rule_id')} {message}")
    more = f" (+{len(notes) - MAX_NOTES} more)" if len(notes) > MAX_NOTES else ""
    return (
        "Skylos notes (not blocking; fix only if relevant): " + "; ".join(shown) + more
    )


def _display_path(value: Any, root: Path) -> str:
    if not value:
        return "?"
    return _rel(Path(str(value)), root)


def _clean_message(value: Any, limit: int) -> str:
    text = _REDACTED_RE.sub("", str(value or ""))
    text = _WS_RE.sub(" ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _cwd(payload: dict[str, Any], root: Path) -> Path:
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd and Path(cwd).is_dir():
        try:
            return Path(cwd).resolve()
        except (OSError, RuntimeError):
            return Path(cwd)
    return root


def _abs_path(value: Any, base: Path) -> Path | None:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        return None
    path = Path(value.strip()).expanduser()
    if not path.is_absolute():
        path = base / path
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _keep_in_root(items: list[EditedFile], root: Path) -> list[EditedFile]:
    kept = []
    for item in items:
        try:
            item.path.relative_to(root)
        except ValueError:
            continue
        kept.append(item)
    return kept


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_SCAN_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _in_ranges(line: int, ranges: list[tuple[int, int]] | None) -> bool:
    if ranges is None:
        return True
    return any(start <= line <= end for start, end in ranges)


def _merge_lines(lines: list[int]) -> list[tuple[int, int]]:
    return _merge_ranges([(n, n) for n in lines])


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _in_git_repo(root: Path) -> bool:
    return any((parent / ".git").exists() for parent in (root, *root.parents))


def user_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "skylos"


def _state_root(root: Path) -> Path:
    """Where session state and the log live for ``root``.

    Inside a Git repo that is the project itself (``.skylos/`` is gitignored
    by the installer). A user-level install can fire in any directory, so
    outside a repo the state goes under the user cache instead.
    """
    if _in_git_repo(root):
        return root
    digest = hashlib.sha256(str(root).encode()).hexdigest()[:16]
    base = user_cache_dir() / "projects" / digest
    with contextlib.suppress(OSError):
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base


def _log(root: Path | None, record: dict[str, Any]) -> None:
    """Append one JSON line to .skylos/hook.log; never raises, never logs content."""
    if root is None:
        return
    try:
        base = _state_root(root)
        log_dir = base / ".skylos"
        if log_dir.is_symlink():
            return
        log_dir.mkdir(exist_ok=True)
        path = base / LOG_PATH
        if path.is_symlink():
            return
        if path.exists() and path.stat().st_size > MAX_LOG_BYTES:
            os.replace(path, path.with_name("hook.log.1"))
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **record}
        fd = os.open(  # skylos: ignore[SKY-D215] fixed log path under project root; no-follow open
            path, flags, 0o600
        )
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)
    except Exception:
        return


_HANDLERS = {
    "session-start": _handle_session_start,
    "pre-edit": _handle_pre_edit,
    "post-edit": _handle_post_edit,
    "pre-read": _handle_pre_read,
    "pre-bash": _handle_pre_bash,
    "post-bash": _handle_post_bash,
    "post-failure": lambda payload, root, client, deps, record: _allow_output(
        "post-failure", client
    ),
    "stop": _handle_stop,
}
