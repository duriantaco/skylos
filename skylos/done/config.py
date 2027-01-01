"""``[tool.skylos.done]`` settings, read from the base, never the working tree."""

from __future__ import annotations

import hashlib
import json
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from skylos.done import protected_paths
from skylos.done.protected_paths import (
    DEFAULT_MAX_PROTECTED_PATHS,
    DEFAULT_PROTECTED_PATHS,
    MAX_PROTECTED_PATHS_FILE_BYTES,
    ProtectedPathsAudit,
    ProtectedPathsBundle,
    parse_protected_paths,
    unreadable_policy,
)

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib

# Check ids are shared with Skylos Cloud's agent-check policy: renaming one
# makes the workspace settings stop applying to it.
CHECK_IDS = (
    "tests_pass",
    "test_tampering",
    "gate_tampering",
    "secrets",
    "unknown_imports",
    "changed_lines_checked",
    "test_special_casing",
    "silenced_checks",
    "security_controls",
    "guardrail_tampering",
    "branch_orphans",
    "type_check",
)
MODES = ("block", "advise", "shadow", "off")

# Checks that report facts (tests failed, a test was deleted, gate settings
# changed, a credential was added) block by default. Import resolution still
# has known false alarms, so it advises until it has a measured track record.
DEFAULT_MODES = {
    "tests_pass": "block",
    "test_tampering": "block",
    "gate_tampering": "block",
    "secrets": "block",
    "unknown_imports": "advise",
    # Some lines are not worth a test; the plan keeps this advisory until
    # partner reviews measure how often a missed line matters.
    "changed_lines_checked": "advise",
    # Code that answers the tests' exact inputs, detects the test run or
    # rigs its comparisons. Weaker signals inside it are advice.
    "test_special_casing": "block",
    # Silenced linters, type checkers, scanners and CI. A study of 450 merged
    # agent pull requests found no deliberate silencing, so it advises; with
    # "block", weakened settings and CI block and inline suppressions stay
    # advice.
    "silenced_checks": "advise",
    "security_controls": "block",
    # AI-reviewer instructions or settings changed (SKY-A122) and scanner
    # suppression markers added (SKY-A125). Reported, never blocking by
    # default: most such edits are deliberate. "block" makes them decide.
    "guardrail_tampering": "advise",
    # Code the change left with no callers (SKY-A135/A136/A137). Dead-code
    # analysis has known false alarms, so it advises until it has a measured
    # track record; with "block", the rules in branch_orphans_block_rules block.
    "branch_orphans": "advise",
    # Repository checker execution is opt-in, independently of test execution.
    "type_check": "off",
}
ORPHAN_RULES = ("SKY-A135", "SKY-A136", "SKY-A137")
# With branch_orphans = "block": code made dead and new code nothing calls
# block; new code only tests call stays advice unless listed.
DEFAULT_ORPHANS_BLOCK_RULES = ("SKY-A135", "SKY-A136")
DEFAULT_TEST_BUDGET_SECONDS = 300
MIN_TEST_BUDGET_SECONDS = 10
MAX_TEST_BUDGET_SECONDS = 3600
DEFAULT_MAX_STOP_BLOCKS = 3
MIN_STOP_BLOCKS = 1
MAX_STOP_BLOCKS = 10
MAX_PROTECTED_GLOBS = protected_paths.MAX_PROTECTED_GLOBS
MAX_PROTECTED_PATHS = DEFAULT_MAX_PROTECTED_PATHS
MAX_PROTECTED_PATHS_LIMIT = protected_paths.MAX_PROTECTED_PATHS_LIMIT
DEFAULT_CHANGED_LINES_BUDGET_SECONDS = 120
MIN_CHANGED_LINES_BUDGET_SECONDS = 10
MAX_CHANGED_LINES_BUDGET_SECONDS = 1800
# Rerunning failing tests on the base commit to tell failures the change
# introduced from ones that were already there (see preexisting.py).
DEFAULT_PREEXISTING_TIMEOUT_SECONDS = 120
MIN_PREEXISTING_TIMEOUT_SECONDS = 10
MAX_PREEXISTING_TIMEOUT_SECONDS = 1800
TYPE_CHECKERS = ("auto", "mypy", "pyright", "pyrefly", "tsc")
DEFAULT_TYPE_CHECK_TIMEOUT_SECONDS = 120
MIN_TYPE_CHECK_TIMEOUT_SECONDS = 10
MAX_TYPE_CHECK_TIMEOUT_SECONDS = 1800


_INTEGER_SETTINGS = {
    "test_budget_seconds": (
        DEFAULT_TEST_BUDGET_SECONDS,
        MIN_TEST_BUDGET_SECONDS,
        MAX_TEST_BUDGET_SECONDS,
    ),
    "changed_lines_budget_seconds": (
        DEFAULT_CHANGED_LINES_BUDGET_SECONDS,
        MIN_CHANGED_LINES_BUDGET_SECONDS,
        MAX_CHANGED_LINES_BUDGET_SECONDS,
    ),
    "max_stop_blocks": (DEFAULT_MAX_STOP_BLOCKS, MIN_STOP_BLOCKS, MAX_STOP_BLOCKS),
    "preexisting_timeout_seconds": (
        DEFAULT_PREEXISTING_TIMEOUT_SECONDS,
        MIN_PREEXISTING_TIMEOUT_SECONDS,
        MAX_PREEXISTING_TIMEOUT_SECONDS,
    ),
    "type_check_timeout_seconds": (
        DEFAULT_TYPE_CHECK_TIMEOUT_SECONDS,
        MIN_TYPE_CHECK_TIMEOUT_SECONDS,
        MAX_TYPE_CHECK_TIMEOUT_SECONDS,
    ),
}


@dataclass(frozen=True)
class DoneConfig:
    test_command: tuple[str, ...] | None = None
    junit_xml: str | None = None
    test_budget_seconds: int = DEFAULT_TEST_BUDGET_SECONDS
    changed_lines_budget_seconds: int = DEFAULT_CHANGED_LINES_BUDGET_SECONDS
    max_stop_blocks: int = DEFAULT_MAX_STOP_BLOCKS
    protected_paths: tuple[str, ...] = DEFAULT_PROTECTED_PATHS
    orphans_block_rules: tuple[str, ...] = DEFAULT_ORPHANS_BLOCK_RULES
    modes: Mapping[str, str] = field(default_factory=lambda: dict(DEFAULT_MODES))
    # When tests fail, rerun just the failing ones on the base commit and say
    # which the change introduced. Labels only: every failure still blocks...
    verify_preexisting: bool = True
    # ...unless a person opts in here: failures verified to fail on the base
    # too stop blocking (introduced and undetermined ones still block).
    allow_preexisting_failures: bool = False
    preexisting_timeout_seconds: int = DEFAULT_PREEXISTING_TIMEOUT_SECONDS
    # True when the base's pyproject.toml has a [tool.skylos.done] table.
    configured: bool = False
    # Settings that were ignored, said on the receipt instead of failing.
    problems: tuple[str, ...] = ()
    type_checker: str = "auto"
    type_check_timeout_seconds: int = DEFAULT_TYPE_CHECK_TIMEOUT_SECONDS
    max_protected_paths: int = DEFAULT_MAX_PROTECTED_PATHS
    protected_paths_file: str | None = None
    _parsed_paths: ProtectedPathsBundle | None = field(
        default=None, repr=False, compare=False
    )

    @cached_property
    def _path_policy(self) -> ProtectedPathsBundle:
        # dataclasses.replace carries over init fields. Only reuse the index
        # when the protected-path settings still describe that same policy.
        parsed = self._parsed_paths
        if (
            parsed is not None
            and parsed.inline_patterns == self.protected_paths
            and parsed.audit.limit == self.max_protected_paths
            and parsed.audit.manifest_file == self.protected_paths_file
        ):
            return parsed
        return parse_protected_paths(
            {
                "protected_paths": list(self.protected_paths),
                "max_protected_paths": self.max_protected_paths,
                "protected_paths_file": self.protected_paths_file,
            },
            [],
        )

    @property
    def protected_paths_state(self) -> ProtectedPathsAudit:
        return self._path_policy.audit

    def match_protected_path(
        self, path: str, *, skip_default_skylos_dir: bool = False
    ) -> tuple[str, str] | None:
        return self._path_policy.matcher.match(
            path, skip_default_skylos_dir=skip_default_skylos_dir
        )

    def mode(self, check_id: str) -> str:
        return self.modes.get(check_id, DEFAULT_MODES.get(check_id, "off"))

    def _digest_optional_fields(self, settings: dict[str, object]) -> None:
        if tuple(self.orphans_block_rules) != DEFAULT_ORPHANS_BLOCK_RULES:
            settings["orphans_block_rules"] = list(self.orphans_block_rules)
        if not self.verify_preexisting:
            settings["verify_preexisting"] = False
        if self.allow_preexisting_failures:
            settings["allow_preexisting_failures"] = True
        if self.preexisting_timeout_seconds != DEFAULT_PREEXISTING_TIMEOUT_SECONDS:
            settings["preexisting_timeout_seconds"] = self.preexisting_timeout_seconds
        if self.type_checker != "auto":
            settings["type_checker"] = self.type_checker
        if self.type_check_timeout_seconds != DEFAULT_TYPE_CHECK_TIMEOUT_SECONDS:
            settings["type_check_timeout_seconds"] = self.type_check_timeout_seconds

    def _digest_protected_paths(self, settings: dict[str, object]) -> None:
        settings["protected_paths"] = list(self._path_policy.inline_patterns)
        if self.max_protected_paths != DEFAULT_MAX_PROTECTED_PATHS:
            settings["max_protected_paths"] = self.max_protected_paths
        state = self.protected_paths_state
        if self.protected_paths_file is not None:
            settings["protected_paths_file"] = self.protected_paths_file
            settings["protected_paths_file_digest"] = state.manifest_digest
        if not state.complete:
            settings["protected_paths_audit"] = {
                "complete": False,
                "requested": state.requested_count,
                "effective": state.effective_count,
                "omitted": state.omitted_count,
                "invalid": state.invalid_count,
                "omitted_digest": state.omitted_digest,
                "reasons": list(state.reasons),
            }

    def digest(self) -> str:
        """sha256 of the effective settings, so a receipt names what it applied."""
        settings: dict[str, object] = {
            "test_command": list(self.test_command or ()),
            "junit_xml": self.junit_xml,
            "test_budget_seconds": self.test_budget_seconds,
            "changed_lines_budget_seconds": self.changed_lines_budget_seconds,
            "max_stop_blocks": self.max_stop_blocks,
            "modes": {key: self.mode(key) for key in CHECK_IDS},
        }
        # Later settings join the digest only when they differ from their
        # defaults, so a configuration that does not use them keeps its digest.
        self._digest_optional_fields(settings)
        self._digest_protected_paths(settings)
        canonical = json.dumps(settings, sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


CONFIG_FILE_NAMES = (".skylos.toml", "skylos.toml", "pyproject.toml")


def base_config_text(comparison, *, sha: str | None = None) -> str | None:
    """The repository-root Skylos config at the base commit (or ``sha``).

    The same file ``load_config`` reads at the root: ``.skylos.toml``, else
    ``skylos.toml``, else ``pyproject.toml``. Never the working tree.
    """
    for name in CONFIG_FILE_NAMES[:-1]:
        text = comparison.base_text(name, sha=sha)
        if text is not None:
            return text
    return comparison.base_text(CONFIG_FILE_NAMES[-1], sha=sha)


def working_tree_config_file(root) -> Path:
    """The file ``base_config_text`` reads once it is committed: the first of
    ``.skylos.toml``, ``skylos.toml`` and ``pyproject.toml`` that exists in the
    working tree, else ``pyproject.toml``."""
    root = Path(root)
    for name in CONFIG_FILE_NAMES[:-1]:
        if (root / name).is_file():
            return root / name
    return root / CONFIG_FILE_NAMES[-1]


def skylos_settings_table(data) -> dict | None:
    """``[tool.skylos]`` of a pyproject.toml, or a skylos.toml's settings
    (its ``[tool.skylos]`` or ``[skylos]`` table, else its top level; a
    pyproject.toml has no top-level ``done`` or ``approval`` table)."""
    if not isinstance(data, dict):
        return None
    tool = data.get("tool")
    if isinstance(tool, dict) and "skylos" in tool:
        return tool.get("skylos")
    if isinstance(data.get("skylos"), dict):
        return data["skylos"]
    return {key: value for key, value in data.items() if key != "tool"}


def load_done_config_and_text(context, sha: str) -> tuple[DoneConfig, str | None]:
    """Use one trusted config file for Done and risk review, even on read errors."""
    from skylos.cicd.policy import read_base_blob
    from skylos.config import ConfigError
    from skylos.done.base import MAX_FILE_BYTES

    def _read_manifest(relpath: str) -> tuple[bytes | None, str | None]:
        try:
            data = read_base_blob(
                context,
                sha,
                relpath,
                max_bytes=MAX_PROTECTED_PATHS_FILE_BYTES,
                label=f"protected_paths_file ({relpath})",
            )
        except ConfigError as exc:
            return None, str(exc)
        return data, None

    for name in CONFIG_FILE_NAMES:
        try:
            raw = read_base_blob(
                context, sha, name, max_bytes=MAX_FILE_BYTES, label=name
            )
        except ConfigError as exc:
            message = str(exc)
            if "too large" in message:
                message += (
                    "; use protected_paths_file for large protected path manifests"
                )
            return _invalid_config(message, name), None
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n")
        except UnicodeDecodeError:
            return _invalid_config(f"Base {name} is not valid UTF-8", name), None
        config = parse_done_config(text, read_manifest=_read_manifest, config_file=name)
        return config, text
    return DoneConfig(), None


def load_done_config_from_git(context, sha: str) -> DoneConfig:
    return load_done_config_and_text(context, sha)[0]


def load_done_config(comparison, *, sha: str | None = None) -> DoneConfig:
    """Load trusted Done settings from ``comparison.config_sha`` (or ``sha``)."""
    revision = sha or comparison.config_sha
    cached = comparison._session_config
    if cached is not None and cached[0] == revision:
        return cached[1]
    return load_done_config_from_git(comparison._context, revision)


def _invalid_config(reason: str, config_file: str | None) -> DoneConfig:
    return DoneConfig(
        problems=(reason,),
        _parsed_paths=unreadable_policy(reason, config_file),
    )


def parse_done_config(
    pyproject_text: str | None,
    *,
    read_manifest: Callable[[str], tuple[bytes | None, str | None]] | None = None,
    config_file: str | None = None,
) -> DoneConfig:
    """Effective settings from a pyproject.toml's or skylos.toml's text
    (None: no file)."""
    try:
        data = tomllib.loads(pyproject_text or "")
    except (ValueError, RecursionError):
        name = config_file or "pyproject.toml"
        return _invalid_config(f"{name} at the base is not valid TOML", config_file)

    skylos = skylos_settings_table(data)
    if skylos is not None and not isinstance(skylos, dict):
        return _invalid_config("[tool.skylos] is not a table", config_file)
    table = skylos.get("done") if isinstance(skylos, dict) else None
    if table is None:
        return DoneConfig()
    if not isinstance(table, dict):
        return _invalid_config("[tool.skylos.done] is not a table", config_file)

    return _parse_done_table(
        table, read_manifest=read_manifest, config_file=config_file
    )


def _parse_done_table(
    table: Mapping, *, read_manifest, config_file: str | None
) -> DoneConfig:
    problems: list[str] = []
    test_command = _test_command(table.get("test_command"), problems)
    junit_xml = _junit_xml(table.get("junit_xml"), problems)
    budget = _bounded_int(table, "test_budget_seconds", problems)
    changed_lines_budget = _bounded_int(table, "changed_lines_budget_seconds", problems)
    stop_blocks = _bounded_int(table, "max_stop_blocks", problems)
    protected = parse_protected_paths(
        table,
        problems,
        read_manifest=read_manifest,
        config_file=config_file,
    )
    orphan_rules = _orphans_block_rules(
        table.get("branch_orphans_block_rules"), problems
    )
    modes = _modes(table.get("checks"), problems)
    verify_preexisting, allow_preexisting = _preexisting_settings(table, problems)
    preexisting_timeout = _bounded_int(table, "preexisting_timeout_seconds", problems)
    type_checker = table.get("type_checker", "auto")
    if not isinstance(type_checker, str) or type_checker not in TYPE_CHECKERS:
        problems.append("type_checker must be auto, mypy, pyright, pyrefly or tsc")
        type_checker = "auto"
    type_check_timeout = _bounded_int(table, "type_check_timeout_seconds", problems)
    return DoneConfig(
        test_command=test_command,
        junit_xml=junit_xml,
        test_budget_seconds=budget,
        changed_lines_budget_seconds=changed_lines_budget,
        max_stop_blocks=stop_blocks,
        protected_paths=protected.inline_patterns,
        max_protected_paths=protected.audit.limit,
        protected_paths_file=protected.audit.manifest_file,
        orphans_block_rules=orphan_rules,
        modes=modes,
        verify_preexisting=verify_preexisting,
        allow_preexisting_failures=allow_preexisting,
        preexisting_timeout_seconds=preexisting_timeout,
        configured=True,
        problems=tuple(problems),
        type_checker=type_checker,
        type_check_timeout_seconds=type_check_timeout,
        _parsed_paths=protected,
    )


def _test_command(value, problems: list[str]) -> tuple[str, ...] | None:
    if value is None:
        return None
    # A list is passed through as-is; a string is split like a shell would,
    # but it never runs through a shell (no pipes, globs or variables).
    if isinstance(value, str):
        try:
            parts = shlex.split(value)
        except ValueError:
            problems.append("test_command could not be parsed")
            return None
    elif isinstance(value, list) and all(isinstance(part, str) for part in value):
        parts = list(value)
    else:
        problems.append("test_command must be a string or a list of strings")
        return None
    if not parts or not parts[0].strip():
        problems.append("test_command is empty")
        return None
    return tuple(parts)


def _junit_xml(value, problems: list[str]) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value.strip()
        or value.startswith(("/", "~"))
        or ".." in value.replace("\\", "/").split("/")
    ):
        problems.append("junit_xml must be a path inside the repository")
        return None
    return value.strip()


def _bounded_int(table: Mapping, name: str, problems: list[str]) -> int:
    value = table.get(name)
    default, minimum, maximum = _INTEGER_SETTINGS[name]
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        problems.append(f"{name} must be a whole number")
        return default
    if value < minimum or value > maximum:
        problems.append(f"{name} must be between {minimum} and {maximum}")
        return min(max(value, minimum), maximum)
    return value


def _preexisting_settings(table: Mapping, problems: list[str]) -> tuple[bool, bool]:
    verify = _bool(table, "verify_preexisting", problems, default=True)
    allow = _bool(table, "allow_preexisting_failures", problems, default=False)
    if allow and not verify:
        problems.append(
            "allow_preexisting_failures needs verify_preexisting; failures still block"
        )
        allow = False
    return verify, allow


def _bool(table: Mapping, name: str, problems: list[str], *, default: bool) -> bool:
    value = table.get(name)
    if value is None:
        return default
    if not isinstance(value, bool):
        problems.append(f"{name} must be true or false")
        return default
    return value


def _orphans_block_rules(value, problems: list[str]) -> tuple[str, ...]:
    if value is None:
        return DEFAULT_ORPHANS_BLOCK_RULES
    if not isinstance(value, list) or not all(isinstance(r, str) for r in value):
        problems.append("branch_orphans_block_rules must be a list of rule ids")
        return DEFAULT_ORPHANS_BLOCK_RULES
    rules = []
    for rule in value:
        if rule in ORPHAN_RULES:
            rules.append(rule)
        else:
            problems.append(
                f"branch_orphans_block_rules: {rule!r} is not one of "
                + ", ".join(ORPHAN_RULES)
            )
    return tuple(dict.fromkeys(rules))


def _modes(value, problems: list[str]) -> dict[str, str]:
    modes = dict(DEFAULT_MODES)
    if value is None:
        return modes
    if not isinstance(value, dict):
        problems.append("[tool.skylos.done.checks] is not a table")
        return modes
    for key, mode in value.items():
        if key not in CHECK_IDS:
            # Later releases add checks; an older CLI ignores them.
            continue
        if mode in MODES:
            modes[key] = mode
        else:
            problems.append(f"{key} = {mode!r} is not one of {', '.join(MODES)}")
    return modes
