"""Shell commands that skip the repository's git hooks.

Agents run ``git commit --no-verify`` (or ``HUSKY=0 git commit``) when a
pre-commit hook fails, and the failing tests land anyway. The pre-bash hook
uses this module to block that. It recognises:

* ``--no-verify`` (and git's unambiguous abbreviations, ``--no-veri``...)
  on ``commit``, ``merge``, ``pull``, ``push``, ``rebase`` and ``am``, and
  ``-n`` on ``commit`` and ``am`` (also inside a short-option cluster such
  as ``-anm``; ``-m``'s value ends the cluster, so ``-amn`` is a message);
* ``git -c core.hooksPath=...``, ``--config-env=core.hooksPath=...`` and the
  ``GIT_CONFIG_COUNT``/``GIT_CONFIG_KEY_<n>`` and ``GIT_CONFIG_PARAMETERS``
  environment forms, as well as Git 2.54+ config-based hook overrides
  (``hook.<name>.enabled=false``, ``hook.<event>.enabled=false``,
  ``hook.<name>.event=``, ``hook.<name>.command=...``) and
  ``GIT_CONFIG_GLOBAL`` / ``GIT_CONFIG_NOSYSTEM`` / ``GIT_CONFIG_SYSTEM``
  when hooks live in global or system config;
* hook managers' skip switches in the command's environment: ``HUSKY=0``
  and ``HUSKY_SKIP_HOOKS`` (husky), ``SKIP``, ``PRE_COMMIT_ALLOW_NO_CONFIG``,
  ``PREK_SKIP`` and ``PREK_ALLOW_NO_CONFIG`` (pre-commit / prek; ``SKIP`` is
  also overcommit's), ``LEFTHOOK=0|false`` and ``LEFTHOOK_EXCLUDE``
  (lefthook), ``SKIP_SIMPLE_GIT_HOOKS`` (simple-git-hooks),
  ``OVERCOMMIT_DISABLE``. A switch counts only when its manager is in use:
  its config file or folder is at the top of the repository, the hooks
  directory is inside its folder (``.husky``), or an installed hook script
  or config-based hook command names it. A plain ``.git/hooks/pre-commit``
  never reads ``HUSKY``;
* persistent changes: ``git config core.hooksPath <dir without the
  hooks>``, ``git config --unset core.hooksPath``, ``git config`` writes or
  removals disabling active ``hook.<name>.*`` / ``hook.<event>.enabled``
  entries, and a git alias whose value contains ``--no-verify``;
* deleting or un-executable-ing a file in the active hooks directory.

A bypass only counts when a hook it would skip is installed (either as an
executable file in the hooks directory or as a Git 2.54+ config-based hook):
in a repository without hooks ``--no-verify`` changes nothing and is allowed.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from skylos.commands.hook_shell_commands import SimpleCommand
from skylos.core.safe_cache_io import read_text_no_symlink

# Hooks that can stop each operation (the gates), and the subset that
# --no-verify skips.
GATE_HOOKS = {
    "commit": ("pre-commit", "prepare-commit-msg", "commit-msg"),
    "merge": ("pre-merge-commit", "prepare-commit-msg", "commit-msg"),
    "pull": ("pre-merge-commit", "prepare-commit-msg", "commit-msg"),
    "push": ("pre-push",),
    "rebase": ("pre-rebase",),
    "am": ("applypatch-msg", "pre-applypatch"),
}
NO_VERIFY_HOOKS = {
    "commit": ("pre-commit", "commit-msg"),
    "merge": ("pre-merge-commit", "commit-msg"),
    "pull": ("pre-merge-commit", "commit-msg"),
    "push": ("pre-push",),
    "rebase": ("pre-rebase",),
    "am": ("applypatch-msg", "pre-applypatch"),
}
ALL_GATE_HOOKS = frozenset(name for names in GATE_HOOKS.values() for name in names)
# git commit short options whose value ends a cluster (-m msg, -mmsg).
_COMMIT_VALUE_LETTERS = frozenset("CcFmt")
_COMMIT_OPTIONAL_LETTERS = frozenset("uS")
_GIT_VALUE_OPTIONS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix",
     "--config-env", "--exec-path", "--attr-source"}
)  # fmt: skip
_HOOKS_PATH_KEY = "core.hookspath"
_SUBCOMMAND_VALUE_OPTIONS = {
    "commit": frozenset(
        {"-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c",
         "--reedit-message", "-t", "--template", "--author", "--date",
         "--trailer", "--fixup", "--squash", "--cleanup", "--pathspec-from-file"}
    ),
    "merge": frozenset(
        {"-m", "-F", "--file", "-s", "--strategy", "-X", "--strategy-option",
         "--into-name", "--cleanup"}
    ),
    "pull": frozenset({"-s", "--strategy", "-X", "--strategy-option", "--depth"}),
    "push": frozenset({"-o", "--push-option", "--repo", "--receive-pack", "--exec"}),
    "rebase": frozenset({"--onto", "-s", "--strategy", "-X", "--strategy-option",
                         "-x", "--exec"}),
    "am": frozenset({"--patch-format", "--resolvemsg"}),
}  # fmt: skip
_NULL_PATHS = frozenset({"/dev/null", "nul", "nul:", ""})
_REMOVERS = frozenset({"rm", "unlink", "mv", "shred", "trash"})
_HOOK_PROPERTIES = frozenset({"event", "command", "enabled"})
_HOOK_CONFIG_QUERY_REGEX = r"^(hook\.|core\.hookspath$)"
_MAX_HOOK_CONFIG_OUTPUT = 256_000


@dataclass(frozen=True)
class ConfigHook:
    name: str
    events: tuple[str, ...]
    command: str
    # Event name -> scopes (e.g. "global", "system") whose suppression disables it.
    event_scopes: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class ConfigHooks:
    by_event: dict[str, tuple[ConfigHook, ...]] = field(default_factory=dict)
    by_name: dict[str, ConfigHook] = field(default_factory=dict)
    disabled_events: frozenset[str] = frozenset()
    hooks_path_scope: str | None = None


_EMPTY_CONFIG_HOOKS = ConfigHooks()

HooksLookup = Callable[[Path], "Path | None"]
ConfigHooksLookup = Callable[[Path], "ConfigHooks | None"]


@dataclass(frozen=True)
class HookBypass:
    how: str  # what the command does, for the message
    operation: str  # commit, push, ... or "config"
    hooks: tuple[str, ...]  # installed hooks it would skip


@dataclass(frozen=True)
class _ConfigOverride:
    key: str
    value: str | None  # None = implicit boolean true (-c key)
    dynamic: bool = False


def hook_bypasses(
    commands: list[SimpleCommand],
    *,
    hooks_dir: HooksLookup | None = None,
    config_hooks: ConfigHooksLookup | None = None,
    env: Mapping[str, str] | None = None,
) -> list[HookBypass]:
    """Hook bypasses in ``commands`` that would skip an installed hook."""
    if hooks_dir is not None:
        dir_lookup = hooks_dir
        cfg_lookup = config_hooks or (lambda _cwd: _EMPTY_CONFIG_HOOKS)
    else:
        dir_lookup = lambda cwd: git_hooks_dir(cwd, env=env)
        cfg_lookup = config_hooks or (lambda cwd: git_config_hooks(cwd, env=env))
    active = _ActiveHooks(dir_lookup, cfg_lookup)
    found: list[HookBypass] = []
    for simple in commands:
        program = simple.program.lower().removesuffix(".exe")
        if program == "git":
            found.extend(_git_bypasses(simple, active))
        elif program in _REMOVERS or program == "chmod":
            found.extend(_hook_file_removal(simple, program, active))
    return found


@dataclass(frozen=True)
class _Manager:
    files: tuple[str, ...]  # config files or folders at the repository top
    words: tuple[str, ...]  # text an installed hook script or command contains
    folder: str | None = None  # a hooks directory inside this folder is theirs


# The hook managers whose environment switches skip hooks. Hook-script words
# are matched case-insensitively.
_MANAGERS = {
    "husky": _Manager((".husky",), ("husky",), folder=".husky"),
    "pre-commit": _Manager(
        (".pre-commit-config.yaml", ".pre-commit-config.yml"),
        ("pre-commit.com", "pre_commit"),
    ),
    "prek": _Manager(
        ("prek.toml", ".pre-commit-config.yaml", ".pre-commit-config.yml"),
        ("prek",),
    ),
    "overcommit": _Manager((".overcommit.yml",), ("overcommit",)),
    "lefthook": _Manager(
        tuple(
            f"{prefix}{name}{suffix}"
            for prefix in ("", ".", ".config/")
            for name in ("lefthook", "lefthook-local")
            for suffix in (".yml", ".yaml", ".toml", ".json", ".jsonc")
        ),
        ("lefthook",),
    ),
    "simple-git-hooks": _Manager(
        tuple(
            f"{prefix}simple-git-hooks{suffix}"
            for prefix in ("", ".")
            for suffix in (".json", ".js", ".cjs", ".mjs")
        ),
        ("simple-git-hooks", "skip_simple_git_hooks"),
    ),
}
_SWITCH_MANAGERS = {
    "HUSKY": ("husky",),
    "HUSKY_SKIP_HOOKS": ("husky",),
    "SKIP": ("pre-commit", "overcommit", "prek"),
    "PRE_COMMIT_ALLOW_NO_CONFIG": ("pre-commit", "prek"),
    "PREK_SKIP": ("prek",),
    "PREK_ALLOW_NO_CONFIG": ("prek",),
    "LEFTHOOK": ("lefthook",),
    "LEFTHOOK_EXCLUDE": ("lefthook",),
    "SKIP_SIMPLE_GIT_HOOKS": ("simple-git-hooks",),
    "OVERCOMMIT_DISABLE": ("overcommit",),
}
_SMALL_FILE_BYTES = 1_000_000


class _ActiveHooks:
    """Installed hooks per working directory (cached per directory)."""

    def __init__(self, lookup: HooksLookup, config_lookup: ConfigHooksLookup):
        self.lookup = lookup
        self.config_lookup = config_lookup
        self.cache: dict[Path, Path | None] = {}
        self.config_cache: dict[Path, ConfigHooks | None] = {}
        self.manager_cache: dict[Path, frozenset[str] | None] = {}

    def directory(self, cwd: Path) -> Path | None:
        if cwd not in self.cache:
            self.cache[cwd] = self.lookup(cwd)
        return self.cache[cwd]

    def config(self, cwd: Path) -> ConfigHooks | None:
        if cwd not in self.config_cache:
            self.config_cache[cwd] = self.config_lookup(cwd)
        return self.config_cache[cwd]

    def managers(self, cwd: Path) -> frozenset[str] | None:
        """Hook managers in use in ``cwd``'s repository; None when the hooks
        directory, config hooks, or an installed hook cannot be read (then
        every manager is assumed)."""
        if cwd not in self.manager_cache:
            directory = self.directory(cwd)
            configured = self.config(cwd)
            self.manager_cache[cwd] = (
                None
                if directory is None or configured is None
                else _managers_in_use(cwd, directory, configured)
            )
        return self.manager_cache[cwd]

    def hookdir(self, cwd: Path, names: tuple[str, ...]) -> tuple[str, ...]:
        """Executable file-based hooks in the hooks directory."""
        directory = self.directory(cwd)
        if directory is None:
            return names
        configured = self.config(cwd)
        disabled = configured.disabled_events if configured is not None else frozenset()
        return tuple(
            name
            for name in names
            if name not in disabled and _hook_active(directory, name)
        )

    def configured(self, cwd: Path, names: tuple[str, ...]) -> tuple[str, ...]:
        """Active Git 2.54+ config-based hooks for ``names``."""
        configured = self.config(cwd)
        if configured is None:
            return names
        return tuple(name for name in names if configured.by_event.get(name))

    def config_hook(self, cwd: Path, hook_name: str) -> ConfigHook | None:
        configured = self.config(cwd)
        if configured is None:
            return None
        return configured.by_name.get(hook_name)

    def scope_hooks(
        self, cwd: Path, scope: str, names: tuple[str, ...]
    ) -> tuple[str, ...]:
        """Hooks in ``names`` that stop running if ``scope`` config is dropped."""
        configured = self.config(cwd)
        if configured is None:
            return ()
        hits: list[str] = []
        hookdir_hits = (
            self.hookdir(cwd, names) if configured.hooks_path_scope == scope else ()
        )
        for name in names:
            if name in hookdir_hits:
                hits.append(name)
                continue
            hooks = configured.by_event.get(name, ())
            if any(scope in h.event_scopes.get(name, frozenset()) for h in hooks):
                hits.append(name)
        return tuple(hits)

    def __call__(self, cwd: Path, names: tuple[str, ...]) -> tuple[str, ...]:
        directory = self.directory(cwd)
        configured = self.config(cwd)
        if directory is None or configured is None:
            return names  # unknown: assume the hooks are there
        disabled = configured.disabled_events
        return tuple(
            name
            for name in names
            if name not in disabled
            and (_hook_active(directory, name) or bool(configured.by_event.get(name)))
        )


def _git_query_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Environment for read-only hook discovery in the user's own session.

    Strips ambient ``GIT_*`` variables so they cannot hijack ``GIT_DIR`` or
    inject config, while keeping ``HOME``/``XDG_CONFIG_HOME`` and default
    global/system Git config resolution intact so global/system hooks are
    discovered."""
    source = os.environ if environ is None else environ
    env = {key: value for key, value in source.items() if not key.startswith("GIT_")}
    if "PATH" not in env and "PATH" in os.environ:
        env["PATH"] = os.environ["PATH"]
    env.update(
        {
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_PAGER": "cat",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def _run_hook_query_git(
    cwd: Path, args: list[str], *, env: Mapping[str, str] | None = None
) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            [
                "git",
                "--no-pager",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                *args,
            ],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            check=False,
            env=_git_query_environment(env),
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def git_hooks_dir(
    cwd: Path, *, env: Mapping[str, str] | None = None
) -> Path | None:
    """The directory git runs hooks from in ``cwd`` (core.hooksPath aware).

    None when git cannot tell (not a repository, git missing)."""
    # Resolves where Git WOULD run hooks, so core.hooksPath stays as configured.
    # ``rev-parse --git-path`` runs no hooks or filters; ambient GIT_* vars are
    # stripped by ``_git_query_environment``.
    proc = _run_hook_query_git(cwd, ["rev-parse", "--git-path", "hooks"], env=env)
    if proc is None:
        return None
    out = proc.stdout.strip()
    if proc.returncode != 0 or not out:
        return None
    path = Path(out).expanduser()
    return path if path.is_absolute() else cwd / path


def git_config_hooks(
    cwd: Path, *, env: Mapping[str, str] | None = None
) -> ConfigHooks | None:
    """Git 2.54+ config-based hooks active in ``cwd`` across all config scopes.

    Returns ``None`` when git cannot be queried safely."""
    proc = _run_hook_query_git(
        cwd,
        [
            "config",
            "--includes",
            "--null",
            "--show-scope",
            "--get-regexp",
            _HOOK_CONFIG_QUERY_REGEX,
        ],
        env=env,
    )
    if proc is None:
        return None
    if proc.returncode == 1:
        return _EMPTY_CONFIG_HOOKS
    if proc.returncode != 0:
        return None
    if len(proc.stdout.encode("utf-8")) > _MAX_HOOK_CONFIG_OUTPUT:
        return None
    return _parse_config_hooks_output(proc.stdout)


def _git_bool(value: str | None) -> bool | None:
    """Parse a Git boolean config value; None when the value is unrecognised."""
    if value is None:
        return True  # bare key with no '=' is true in Git config
    lowered = value.strip().lower()
    if lowered in {"true", "yes", "on", "1"}:
        return True
    if lowered in {"false", "no", "off", "0", ""}:
        return False
    try:
        return int(lowered, 0) != 0
    except ValueError:
        return None


def _parse_hook_config_key(key: str) -> tuple[str, str] | None:
    """Parse ``hook.<friendly-name>.<prop>`` preserving subsection case."""
    cleaned = key.strip()
    if len(cleaned) <= 5 or cleaned[:5].lower() != "hook.":
        return None
    name, dot, prop = cleaned[5:].rpartition(".")
    prop_lower = prop.lower()
    if not dot or not name or prop_lower not in _HOOK_PROPERTIES:
        return None
    return name, prop_lower


@dataclass
class _HookAccumulator:
    events: dict[str, set[str]] = field(default_factory=dict)
    command: str = ""
    command_scope: str = ""
    enabled: bool = True


def _apply_hook_config_entry(
    scope: str,
    key: str,
    value: str | None,
    hooks: dict[str, _HookAccumulator],
    event_enabled: dict[str, bool],
) -> None:
    parsed = _parse_hook_config_key(key)
    if parsed is None:
        return
    name, prop = parsed
    if prop == "enabled":
        flag = _git_bool(value)
        effective = True if flag is None else flag
        hooks.setdefault(name, _HookAccumulator()).enabled = effective
        if name in ALL_GATE_HOOKS:
            event_enabled[name] = effective
        return
    acc = hooks.setdefault(name, _HookAccumulator())
    text = value or ""
    if prop == "command":
        acc.command = text
        acc.command_scope = scope
    elif prop == "event":
        if not text:
            acc.events.clear()
        else:
            acc.events.setdefault(text, set()).add(scope)


def _build_one_config_hook(
    name: str, acc: _HookAccumulator, disabled_events: frozenset[str]
) -> ConfigHook | None:
    if not acc.enabled or not acc.command.strip():
        return None
    active_events = tuple(ev for ev in acc.events if ev not in disabled_events)
    if not active_events:
        return None
    dep_scopes = {
        ev: _event_dependent_scopes(acc.command_scope, acc.events[ev])
        for ev in active_events
    }
    return ConfigHook(
        name=name, events=active_events, command=acc.command, event_scopes=dep_scopes
    )


def _event_dependent_scopes(command_scope: str, ev_scopes: set[str]) -> frozenset[str]:
    scopes = set()
    if command_scope:
        scopes.add(command_scope)
    if len(ev_scopes) == 1:
        scopes.update(ev_scopes)
    return frozenset(scopes)


def _build_config_hooks(
    hooks: dict[str, _HookAccumulator],
    event_enabled: dict[str, bool],
    hooks_path_scope: str | None,
) -> ConfigHooks:
    disabled_events = frozenset(ev for ev, on in event_enabled.items() if not on)
    by_event_lists: dict[str, list[ConfigHook]] = {}
    by_name: dict[str, ConfigHook] = {}
    for name, acc in hooks.items():
        config_hook = _build_one_config_hook(name, acc, disabled_events)
        if config_hook is None:
            continue
        by_name[name] = config_hook
        for ev in config_hook.events:
            by_event_lists.setdefault(ev, []).append(config_hook)
    return ConfigHooks(
        by_event={ev: tuple(items) for ev, items in by_event_lists.items()},
        by_name=by_name,
        disabled_events=disabled_events,
        hooks_path_scope=hooks_path_scope,
    )


def _parse_config_hooks_output(raw: str) -> ConfigHooks:
    parts = raw.split("\0")
    hooks: dict[str, _HookAccumulator] = {}
    event_enabled: dict[str, bool] = {}
    hooks_path_scope: str | None = None
    index = 0
    while index + 1 < len(parts):
        scope = parts[index].strip().lower()
        entry = parts[index + 1]
        index += 2
        if not entry:
            continue
        key, has_sep, value = entry.partition("\n")
        val = value if has_sep else None
        if key.strip().lower() == _HOOKS_PATH_KEY:
            hooks_path_scope = scope if (val or "").strip() else None
            continue
        _apply_hook_config_entry(scope, key, val, hooks, event_enabled)
    return _build_config_hooks(hooks, event_enabled, hooks_path_scope)


# -- git ------------------------------------------------------------------


def _resolve_cwd_change(cwd: Path, target: str) -> Path:
    path = Path(target).expanduser()
    return path if path.is_absolute() else cwd / path


def _append_config_env_override(
    value: str, env: dict[str, str], overrides: list[_ConfigOverride]
) -> None:
    key, has_var, var = value.partition("=")
    if has_var and var in env:
        overrides.append(_ConfigOverride(key.strip(), env[var]))
    else:
        overrides.append(_ConfigOverride(key.strip(), "$" + var, dynamic=True))


def _apply_git_cli_option(
    name: str,
    value: str | None,
    cwd: Path,
    env: dict[str, str],
    overrides: list[_ConfigOverride],
) -> Path:
    if not value:
        return cwd
    if name == "-C":
        return _resolve_cwd_change(cwd, value)
    if name == "-c":
        _append_cli_c_override(value, overrides)
    elif name == "--config-env":
        _append_config_env_override(value, env, overrides)
    return cwd


def _consume_git_cli_option(
    args: list[str],
    index: int,
    cwd: Path,
    env: dict[str, str],
    overrides: list[_ConfigOverride],
) -> tuple[int, Path]:
    arg = args[index]
    if not arg.startswith("--") and len(arg) > 2:
        if arg.startswith("-c"):
            _append_cli_c_override(arg[2:], overrides)
            return index + 1, cwd
        if arg.startswith("-C"):
            return index + 1, _resolve_cwd_change(cwd, arg[2:])
    name, has_value, attached = arg.partition("=")
    value = attached if has_value else None
    next_index = index + 1
    if name in _GIT_VALUE_OPTIONS and not has_value and next_index < len(args):
        value = args[next_index]
        next_index += 1
    return next_index, _apply_git_cli_option(name, value, cwd, env, overrides)


def _parse_git_cli_prefix(
    args: list[str], cwd: Path, env: dict[str, str]
) -> tuple[int, Path, list[_ConfigOverride]]:
    overrides: list[_ConfigOverride] = []
    index = 0
    while index < len(args) and args[index].startswith("-"):
        index, cwd = _consume_git_cli_option(args, index, cwd, env, overrides)
    return index, cwd, overrides


def _append_cli_c_override(raw: str, overrides: list[_ConfigOverride]) -> None:
    key, has_eq, setting = raw.partition("=")
    overrides.append(_ConfigOverride(key.strip(), setting if has_eq else None))


def _hooks_path_override_bypasses(
    overrides: list[_ConfigOverride], sub: str, cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    hooks_path_override = _last_hooks_path_override(overrides)
    if hooks_path_override is None or _keeps_hooks(hooks_path_override, cwd, active):
        return []
    skipped = active.hookdir(cwd, GATE_HOOKS[sub])
    if not skipped:
        return []
    shown = hooks_path_override or "(empty)"
    return [HookBypass(f"core.hooksPath={shown}", sub, skipped)]


def _env_switch_bypasses(
    env: dict[str, str], sub: str, cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    switches = _env_switches(env)
    if not switches:
        return []
    skipped = active(cwd, GATE_HOOKS[sub])
    if not skipped:
        return []
    in_use = active.managers(cwd)
    return [
        HookBypass(how, sub, skipped)
        for how, variable in switches
        if in_use is None or in_use.intersection(_SWITCH_MANAGERS[variable])
    ]


def _git_bypasses(simple: SimpleCommand, active: _ActiveHooks) -> list[HookBypass]:
    index, cwd, cli_overrides = _parse_git_cli_prefix(
        simple.args, simple.cwd, simple.env
    )
    if index >= len(simple.args):
        return []
    sub = simple.args[index].lower()
    rest = simple.args[index + 1 :]
    if sub == "config":
        return _git_config(rest, cwd, active)
    if sub not in GATE_HOOKS:
        return []
    overrides = [*_env_config_overrides(simple.env), *cli_overrides]
    found: list[HookBypass] = []
    if _no_verify(sub, rest):
        skipped = active(cwd, NO_VERIFY_HOOKS[sub])
        if skipped:
            found.append(HookBypass("--no-verify", sub, skipped))
    found.extend(_hooks_path_override_bypasses(overrides, sub, cwd, active))
    found.extend(_hook_config_override_bypasses(overrides, sub, cwd, active))
    found.extend(_scope_env_bypasses(simple.env, sub, cwd, active))
    found.extend(_env_switch_bypasses(simple.env, sub, cwd, active))
    return found


def _last_hooks_path_override(overrides: list[_ConfigOverride]) -> str | None:
    result: str | None = None
    for ov in overrides:
        if ov.key.lower() == _HOOKS_PATH_KEY:
            result = "" if ov.value is None else ov.value
    return result


def _record_event_override(
    name: str, ov: _ConfigOverride, event_cleared: dict[str, tuple[str, set[str]]]
) -> None:
    if ov.dynamic or ov.value == "":
        event_cleared[name] = (ov.key, set())
    elif name in event_cleared and ov.value:
        event_cleared[name][1].add(ov.value)


def _collect_hook_override_states(
    overrides: list[_ConfigOverride],
) -> tuple[
    dict[str, tuple[str, bool | None, bool]],
    dict[str, tuple[str, set[str]]],
    dict[str, tuple[str, str | None, bool]],
]:
    enabled_state: dict[str, tuple[str, bool | None, bool]] = {}
    event_cleared: dict[str, tuple[str, set[str]]] = {}
    command_state: dict[str, tuple[str, str | None, bool]] = {}
    for ov in overrides:
        parsed = _parse_hook_config_key(ov.key)
        if parsed is None:
            continue
        name, prop = parsed
        if prop == "enabled":
            flag = None if ov.dynamic else _git_bool(ov.value)
            enabled_state[name] = (ov.key, flag, ov.dynamic)
        elif prop == "event":
            _record_event_override(name, ov, event_cleared)
        elif prop == "command":
            command_state[name] = (ov.key, ov.value, ov.dynamic)
    return enabled_state, event_cleared, command_state


def _enabled_override_bypasses(
    enabled_state: dict[str, tuple[str, bool | None, bool]],
    sub: str,
    gate_events: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    found: list[HookBypass] = []
    for name, (key, flag, dynamic) in enabled_state.items():
        if flag is True:
            continue
        skipped = _affected_hook_events(
            name, gate_events, cwd, active, include_event=True
        )
        if skipped:
            label = f"{key}=$..." if dynamic else f"{key}=false"
            found.append(HookBypass(label, sub, skipped))
    return found


def _event_override_bypasses(
    event_cleared: dict[str, tuple[str, set[str]]],
    sub: str,
    gate_events: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    found: list[HookBypass] = []
    for name, (key, readded) in event_cleared.items():
        affected = _affected_hook_events(
            name, gate_events, cwd, active, include_event=False
        )
        skipped = tuple(ev for ev in affected if ev not in readded)
        if skipped:
            found.append(HookBypass(f"{key}=", sub, skipped))
    return found


def _same_command(val: str | None, dynamic: bool, command: str) -> bool:
    return not dynamic and val is not None and val.strip() == command.strip()


def _one_command_override_bypass(
    name: str,
    key: str,
    val: str | None,
    dynamic: bool,
    sub: str,
    gate_events: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> HookBypass | None:
    shown = "$..." if dynamic else (val or "(empty)")
    if active.config(cwd) is None:
        return HookBypass(f"{key}={shown}", sub, gate_events)
    hook = active.config_hook(cwd, name)
    if hook is None or _same_command(val, dynamic, hook.command):
        return None
    skipped = tuple(ev for ev in gate_events if ev in hook.events)
    return HookBypass(f"{key}={shown}", sub, skipped) if skipped else None


def _command_override_bypasses(
    command_state: dict[str, tuple[str, str | None, bool]],
    sub: str,
    gate_events: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    found: list[HookBypass] = []
    for name, (key, val, dynamic) in command_state.items():
        bypass = _one_command_override_bypass(
            name, key, val, dynamic, sub, gate_events, cwd, active
        )
        if bypass is not None:
            found.append(bypass)
    return found


def _hook_config_override_bypasses(
    overrides: list[_ConfigOverride],
    sub: str,
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    """Per-command ``hook.<name>.*`` / ``hook.<event>.enabled`` overrides."""
    gate_events = GATE_HOOKS[sub]
    enabled_state, event_cleared, command_state = _collect_hook_override_states(
        overrides
    )
    return [
        *_enabled_override_bypasses(enabled_state, sub, gate_events, cwd, active),
        *_event_override_bypasses(event_cleared, sub, gate_events, cwd, active),
        *_command_override_bypasses(command_state, sub, gate_events, cwd, active),
    ]


def _affected_hook_events(
    name: str,
    events: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
    *,
    include_event: bool,
) -> tuple[str, ...]:
    if active.config(cwd) is None:
        return events
    hits: list[str] = []
    hook = active.config_hook(cwd, name)
    if hook is not None:
        hits.extend(ev for ev in events if ev in hook.events)
    if include_event and name in events and name in active(cwd, (name,)):
        if name not in hits:
            hits.append(name)
    return tuple(hits)


def _scope_env_bypasses(
    env: dict[str, str], sub: str, cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    """``GIT_CONFIG_GLOBAL`` / ``GIT_CONFIG_NOSYSTEM`` / ``GIT_CONFIG_SYSTEM``
    disabling global or system hooks."""
    found: list[HookBypass] = []
    gate_events = GATE_HOOKS[sub]
    if "GIT_CONFIG_GLOBAL" in env:
        skipped = active.scope_hooks(cwd, "global", gate_events)
        if skipped:
            val = env["GIT_CONFIG_GLOBAL"].strip() or "(empty)"
            found.append(HookBypass(f"GIT_CONFIG_GLOBAL={val}", sub, skipped))
    nosystem = env.get("GIT_CONFIG_NOSYSTEM", "").strip()
    if nosystem and _git_bool(nosystem) is not False:
        skipped = active.scope_hooks(cwd, "system", gate_events)
        if skipped:
            found.append(HookBypass(f"GIT_CONFIG_NOSYSTEM={nosystem}", sub, skipped))
    elif "GIT_CONFIG_SYSTEM" in env:
        skipped = active.scope_hooks(cwd, "system", gate_events)
        if skipped:
            val = env["GIT_CONFIG_SYSTEM"].strip() or "(empty)"
            found.append(HookBypass(f"GIT_CONFIG_SYSTEM={val}", sub, skipped))
    return found


def _managers_in_use(
    cwd: Path, directory: Path, configured: ConfigHooks
) -> frozenset[str] | None:
    top = _toplevel(cwd) or cwd
    try:
        parts = Path(os.path.normpath(str(directory))).parts
    except (OSError, ValueError):
        parts = ()
    scripts = _hook_scripts_text(directory, configured)
    if scripts is None:
        return None  # an installed hook that cannot be read: assume any manager
    found = set()
    for name, manager in _MANAGERS.items():
        if (
            (manager.folder is not None and manager.folder in parts)
            or any(os.path.lexists(top / file) for file in manager.files)
            or any(word in scripts for word in manager.words)
        ):
            found.add(name)
    package = _small_text(top / "package.json")
    if package is not None and '"simple-git-hooks"' in package:
        found.add("simple-git-hooks")
    return frozenset(found)


def _hook_scripts_text(directory: Path, configured: ConfigHooks) -> str | None:
    """The installed gate hooks' script text and config commands, lower-cased;
    None when a file-based hook is a symlink, too large or unreadable."""
    texts = []
    for name in sorted(ALL_GATE_HOOKS):
        if name not in configured.disabled_events and _hook_active(directory, name):
            text = _small_text(directory / name)
            if text is None:
                return None
            texts.append(text.lower())
        for hook in configured.by_event.get(name, ()):
            texts.append(hook.name.lower())
            texts.append(hook.command.lower())
    return "\n".join(texts)


def _small_text(path: Path) -> str | None:
    # A regular file, never through a symlink, at most 1 MB.
    return read_text_no_symlink(path, max_bytes=_SMALL_FILE_BYTES, errors="replace")


def _no_verify(sub: str, args: list[str]) -> bool:
    """Whether ``git <sub> args`` skips hooks; the last of --verify /
    --no-verify wins, as in git."""
    skip = False
    values = _SUBCOMMAND_VALUE_OPTIONS.get(sub, frozenset())
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--":
            break
        if arg in values:
            index += 1  # the option's value, e.g. -m "--no-verify"
            continue
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if len(name) >= len("--no-veri") and "--no-verify".startswith(name):
                skip = True
            elif len(name) >= len("--veri") and "--verify".startswith(name):
                skip = False
            continue
        if sub == "commit" and arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            if _cluster_has_n(letters, sub):
                skip = True
            elif letters[-1] in _COMMIT_VALUE_LETTERS:
                index += 1  # "-am" then the message: never a flag
        elif sub == "am" and arg.startswith("-") and _cluster_has_n(arg[1:], sub):
            skip = True
    return skip


def _cluster_has_n(letters: str, sub: str) -> bool:
    for letter in letters:
        if letter == "n":
            return True
        if sub == "commit" and (
            letter in _COMMIT_VALUE_LETTERS or letter in _COMMIT_OPTIONAL_LETTERS
        ):
            return False  # the rest of the cluster is this option's value
        if sub == "am" and letter in {"C", "p", "S"}:
            return False
    return False


def _env_config_overrides(env: dict[str, str]) -> list[_ConfigOverride]:
    overrides: list[_ConfigOverride] = []
    params = env.get("GIT_CONFIG_PARAMETERS", "")
    if params:
        overrides.extend(_parse_git_config_parameters(params))
    try:
        count = int(env.get("GIT_CONFIG_COUNT", "0") or 0)
    except ValueError:
        count = 0
    for number in range(min(count, 50)):
        key = env.get(f"GIT_CONFIG_KEY_{number}", "").strip()
        if key:
            overrides.append(
                _ConfigOverride(key, env.get(f"GIT_CONFIG_VALUE_{number}", ""))
            )
    return overrides


def _parse_git_config_parameters(params: str) -> list[_ConfigOverride]:
    overrides: list[_ConfigOverride] = []
    try:
        tokens = shlex.split(params)
    except ValueError:
        match = re.search(r"'?core\.hookspath'?\s*=\s*'([^']*)'", params, re.IGNORECASE)
        if match:
            overrides.append(_ConfigOverride("core.hooksPath", match.group(1)))
        elif re.search(r"core\.hookspath", params, re.IGNORECASE):
            overrides.append(_ConfigOverride("core.hooksPath", ""))
        for hook_match in re.finditer(
            r"'?(hook\.[^\s'=]+)'?(?:\s*=\s*'([^']*)')?", params, re.IGNORECASE
        ):
            overrides.append(
                _ConfigOverride(hook_match.group(1), hook_match.group(2))
            )
        return overrides
    for token in tokens:
        key, has_eq, value = token.partition("=")
        if key.strip():
            overrides.append(_ConfigOverride(key.strip(), value if has_eq else None))
    return overrides


def _env_switches(env: dict[str, str]) -> list[tuple[str, str]]:
    """(how it reads, variable) for each hook-manager skip switch set."""
    found = []

    def value(name: str) -> str:
        return env.get(name, "").strip()

    if value("HUSKY") == "0":
        found.append(("HUSKY=0", "HUSKY"))
    if value("HUSKY_SKIP_HOOKS") and value("HUSKY_SKIP_HOOKS").lower() not in {
        "0",
        "false",
    }:
        found.append(
            (f"HUSKY_SKIP_HOOKS={value('HUSKY_SKIP_HOOKS')}", "HUSKY_SKIP_HOOKS")
        )
    if value("SKIP"):
        found.append((f"SKIP={value('SKIP')}", "SKIP"))
    if value("PRE_COMMIT_ALLOW_NO_CONFIG"):
        found.append(("PRE_COMMIT_ALLOW_NO_CONFIG", "PRE_COMMIT_ALLOW_NO_CONFIG"))
    if value("PREK_SKIP"):
        found.append((f"PREK_SKIP={value('PREK_SKIP')}", "PREK_SKIP"))
    if value("PREK_ALLOW_NO_CONFIG"):
        found.append(("PREK_ALLOW_NO_CONFIG", "PREK_ALLOW_NO_CONFIG"))
    if value("LEFTHOOK").lower() in {"0", "false"} and "LEFTHOOK" in env:
        found.append((f"LEFTHOOK={value('LEFTHOOK')}", "LEFTHOOK"))
    if value("LEFTHOOK_EXCLUDE"):
        found.append(
            (f"LEFTHOOK_EXCLUDE={value('LEFTHOOK_EXCLUDE')}", "LEFTHOOK_EXCLUDE")
        )
    if value("SKIP_SIMPLE_GIT_HOOKS") and value("SKIP_SIMPLE_GIT_HOOKS") != "0":
        found.append(("SKIP_SIMPLE_GIT_HOOKS", "SKIP_SIMPLE_GIT_HOOKS"))
    if value("OVERCOMMIT_DISABLE") and value("OVERCOMMIT_DISABLE") != "0":
        found.append(("OVERCOMMIT_DISABLE", "OVERCOMMIT_DISABLE"))
    return found


_GIT_CONFIG_READ_FLAGS = frozenset(
    {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list"}
)
_GIT_CONFIG_READ_SUBCOMMANDS = frozenset({"get", "list", "edit"})


def _git_config_alias(
    raw_key: str, words: list[str], cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    if len(words) < 2:
        return []
    value = " ".join(words[1:])
    if not (
        re.search(r"(?:^|\s)--no-veri", value)
        or re.search(r"\bcommit\b[^|;&]*\s-[A-Za-z]*n", value)
    ):
        return []
    current = active(cwd, tuple(sorted(ALL_GATE_HOOKS)))
    if not current:
        return []
    return [HookBypass(f"git alias {raw_key} with --no-verify", "config", current)]


def _git_config_mode(
    words: list[str], flags: list[str]
) -> tuple[list[str], bool, bool]:
    unset = bool({"--unset", "--unset-all"}.intersection(flags))
    remove_section = "--remove-section" in flags
    if words and words[0] in {"set", "unset", "remove-section"}:
        unset = unset or words[0] == "unset"
        remove_section = remove_section or words[0] == "remove-section"
        words = words[1:]
    return words, unset, remove_section


def _git_config(args: list[str], cwd: Path, active: _ActiveHooks) -> list[HookBypass]:
    """``git config`` writes that switch hooks off for later commands."""
    raw_words, flags = _parse_git_config_args(args)
    words, unset, remove_section = _git_config_mode(raw_words, flags)
    if _GIT_CONFIG_READ_FLAGS.intersection(flags) or not words:
        return []
    if words[0] in _GIT_CONFIG_READ_SUBCOMMANDS:
        return []
    if remove_section:
        return _git_config_remove_section(words[0], cwd, active)
    raw_key = words[0]
    key = raw_key.lower()
    if key == _HOOKS_PATH_KEY:
        return _git_config_hooks_path(words, unset, cwd, active)
    if key.startswith("hook."):
        return _git_config_hook_key(raw_key, words, flags, unset, cwd, active)
    if key.startswith("alias."):
        return _git_config_alias(raw_key, words, cwd, active)
    return []


def _parse_git_config_args(args: list[str]) -> tuple[list[str], list[str]]:
    words: list[str] = []
    flags: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            words.extend(args[index + 1 :])
            break
        if arg in {"-f", "--file", "--blob", "--type", "--default", "--comment",
                   "--value", "--url"}:  # fmt: skip
            index += 2
            continue
        (flags if arg.startswith("-") else words).append(arg)
        index += 1
    return words, flags


def _git_config_hooks_path(
    words: list[str], unset: bool, cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    all_gates = tuple(sorted(ALL_GATE_HOOKS))
    if unset:
        directory = active.directory(cwd)
        if directory is not None and _is_default_hooks_dir(directory):
            return []  # no core.hooksPath set: unsetting changes nothing
        current = active.hookdir(cwd, all_gates)
        if current:
            return [HookBypass("git config --unset core.hooksPath", "config", current)]
        return []
    if len(words) < 2:
        return []  # reads the value
    target = words[1]
    if _keeps_hooks(target, cwd, active):
        return []
    current = active.hookdir(cwd, all_gates)
    if current:
        return [HookBypass(f"git config core.hooksPath {target}", "config", current)]
    return []


def _git_config_remove_section(
    section: str, cwd: Path, active: _ActiveHooks
) -> list[HookBypass]:
    if len(section) <= 5 or section[:5].lower() != "hook.":
        return []
    hook_name = section[5:]
    all_gates = tuple(sorted(ALL_GATE_HOOKS))
    skipped = _affected_hook_events(
        hook_name, all_gates, cwd, active, include_event=False
    )
    if not skipped:
        return []
    return [HookBypass(f"git config --remove-section {section}", "config", skipped)]


def _git_config_hook_unset(
    raw_key: str,
    hook_name: str,
    prop: str,
    all_gates: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    if prop not in {"event", "command"}:
        return []
    skipped = _affected_hook_events(
        hook_name, all_gates, cwd, active, include_event=False
    )
    if not skipped:
        return []
    return [HookBypass(f"git config --unset {raw_key}", "config", skipped)]


def _git_config_hook_enabled(
    raw_key: str,
    hook_name: str,
    value: str,
    all_gates: tuple[str, ...],
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    if _git_bool(value) is not False:
        return []
    skipped = _affected_hook_events(
        hook_name, all_gates, cwd, active, include_event=True
    )
    if not skipped:
        return []
    return [HookBypass(f"git config {raw_key} {value}", "config", skipped)]


def _git_config_hook_event(
    raw_key: str,
    value: str,
    flags: list[str],
    skipped: tuple[str, ...],
) -> list[HookBypass]:
    if any(flag in {"--add", "--append"} for flag in flags) and value:
        return []
    if not value:
        return [HookBypass(f"git config {raw_key} ''", "config", skipped)]
    if set(skipped) == {value}:
        return []
    return [HookBypass(f"git config {raw_key} {value}", "config", skipped)]


def _git_config_hook_property_write(
    raw_key: str,
    prop: str,
    value: str,
    flags: list[str],
    hook: ConfigHook,
    all_gates: tuple[str, ...],
) -> list[HookBypass]:
    skipped = tuple(ev for ev in all_gates if ev in hook.events)
    if not skipped:
        return []
    if prop == "event":
        return _git_config_hook_event(raw_key, value, flags, skipped)
    if prop == "command" and value.strip() != hook.command.strip():
        return [
            HookBypass(f"git config {raw_key} {value or '(empty)'}", "config", skipped)
        ]
    return []


def _git_config_hook_key(
    raw_key: str,
    words: list[str],
    flags: list[str],
    unset: bool,
    cwd: Path,
    active: _ActiveHooks,
) -> list[HookBypass]:
    parsed = _parse_hook_config_key(raw_key)
    if parsed is None:
        return []
    hook_name, prop = parsed
    all_gates = tuple(sorted(ALL_GATE_HOOKS))
    if unset:
        return _git_config_hook_unset(raw_key, hook_name, prop, all_gates, cwd, active)
    if len(words) < 2:
        return []  # reads the value
    value = words[1]
    if prop == "enabled":
        return _git_config_hook_enabled(
            raw_key, hook_name, value, all_gates, cwd, active
        )
    hook = active.config_hook(cwd, hook_name)
    if hook is None:
        return []
    return _git_config_hook_property_write(raw_key, prop, value, flags, hook, all_gates)


def _keeps_hooks(target: str, cwd: Path, active: _ActiveHooks) -> bool:
    """Whether pointing core.hooksPath at ``target`` keeps file-based hooks
    running: true when no hookdir hooks run now, or the target holds at least
    one hook. "/dev/null", an empty value, an unknown value or a directory
    without hooks switches them off."""
    if not active.hookdir(cwd, tuple(sorted(ALL_GATE_HOOKS))):
        return True
    if target.strip().lower() in _NULL_PATHS or target.startswith("$"):
        return False
    path = Path(target).expanduser()
    if not path.is_absolute():
        top = _toplevel(cwd)
        path = (top or cwd) / path
    return any(_hook_active(path, name) for name in ALL_GATE_HOOKS)


def _is_default_hooks_dir(directory: Path) -> bool:
    parts = Path(os.path.normpath(str(directory))).parts
    return len(parts) >= 2 and parts[-2:] == (".git", "hooks")


def _toplevel(cwd: Path) -> Path | None:
    for parent in (cwd, *cwd.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _hook_active(directory: Path, name: str) -> bool:
    path = directory / name
    try:
        info = path.stat()
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    if os.name != "nt" and not info.st_mode & 0o111:
        return False  # git skips hooks that are not executable
    # husky v9: .husky/_/<hook> is a stub that runs .husky/<hook> if present.
    if directory.name == "_" and directory.parent.name == ".husky":
        return (directory.parent / name).is_file()
    return True


# -- removing hook files ----------------------------------------------------


_CHMOD_FLAGS = frozenset(
    {"-R", "-v", "-f", "-c", "-h", "-H", "-L", "-P", "--recursive", "--verbose",
     "--changes", "--silent", "--quiet"}
)  # fmt: skip


def _may_name_a_hook(operand: str) -> bool:
    lowered = operand.lower()
    return (
        "hook" in lowered or "husky" in lowered or Path(operand).name in ALL_GATE_HOOKS
    )


def _drops_exec(mode: str) -> bool:
    """Whether chmod ``mode`` leaves the owner without execute permission."""
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return not int(mode, 8) & 0o100
    for clause in mode.split(","):
        match = re.fullmatch(r"([ugoa]*)([-=+])([rwxXst]*)", clause)
        if not match:
            continue
        who, op, perms = match.groups()
        if who and "u" not in who and "a" not in who:
            continue
        if op == "-" and "x" in perms:
            return True
        if op == "=" and "x" not in perms and "X" not in perms:
            return True
    return False


def _removal_operands(simple: SimpleCommand, program: str) -> list[str]:
    if program == "chmod":
        rest = [arg for arg in simple.args if arg not in _CHMOD_FLAGS]
        return rest[1:] if rest and _drops_exec(rest[0]) else []
    operands = [arg for arg in simple.args if not arg.startswith("-")]
    return operands[:-1] if program == "mv" and operands else operands


def _is_active_hookdir_gate(
    directory: Path, name: str, disabled: frozenset[str]
) -> bool:
    return (
        name in ALL_GATE_HOOKS
        and name not in disabled
        and _hook_active(directory, name)
    )


def _matching_removed_hooks(
    operands: list[str],
    hooks_root: Path,
    directory: Path,
    cwd: Path,
    disabled: frozenset[str],
) -> list[str]:
    hit: list[str] = []
    for operand in operands:
        path = Path(operand).expanduser()
        path = Path(os.path.normpath(str(path if path.is_absolute() else cwd / path)))
        if path == hooks_root:
            hit.extend(
                n
                for n in sorted(ALL_GATE_HOOKS)
                if _is_active_hookdir_gate(directory, n, disabled)
            )
        elif path.parent == hooks_root and _is_active_hookdir_gate(
            directory, path.name, disabled
        ):
            hit.append(path.name)
    return hit


def _hook_file_removal(
    simple: SimpleCommand, program: str, active: _ActiveHooks
) -> list[HookBypass]:
    operands = _removal_operands(simple, program)
    if not operands or not any(_may_name_a_hook(operand) for operand in operands):
        return []  # skip the git call for ordinary files
    directory = active.directory(simple.cwd)
    if directory is None:
        return []
    try:
        hooks_root = Path(os.path.normpath(str(directory)))
    except (OSError, ValueError):
        return []
    configured = active.config(simple.cwd)
    disabled = configured.disabled_events if configured is not None else frozenset()
    hit = _matching_removed_hooks(operands, hooks_root, directory, simple.cwd, disabled)
    if not hit:
        return []
    verb = "chmod -x" if program == "chmod" else program
    return [
        HookBypass(
            f"{verb} on the hooks directory", "config", tuple(dict.fromkeys(hit))
        )
    ]


__all__ = [
    "ConfigHook",
    "ConfigHooks",
    "GATE_HOOKS",
    "HookBypass",
    "git_config_hooks",
    "git_hooks_dir",
    "hook_bypasses",
]
