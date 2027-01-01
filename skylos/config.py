import copy
import datetime
import fnmatch
import os
import re
import stat
from pathlib import Path

CONFIG_FILE_ENV_VAR = "SKYLOS_CONFIG_FILE"
POLICY_BASE_ENV_VAR = "SKYLOS_POLICY_BASE"
SYNCED_POLICY_ENV_VAR = "SKYLOS_SYNCED_POLICY_FILE"
# Read in this order within one directory; only the first one with Skylos
# settings counts there (like Ruff's .ruff.toml > ruff.toml > pyproject.toml).
CONFIG_FILE_NAMES = (".skylos.toml", "skylos.toml", "pyproject.toml")
# `root = true` in a config file stops inheritance from folders above it.
INHERITANCE_ROOT_SETTING = "root"


class ConfigError(ValueError):
    """thrown when your selected config file cannot be loaded."""


_PLAIN_SCALARS = (str, int, float, bool, type(None), bytes)
_MAX_WATCHED_CONFIG_BYTES = 2 * 1024 * 1024


def _clone_config_data(value):
    if isinstance(value, _PLAIN_SCALARS):
        return value
    if isinstance(value, dict):
        return {k: _clone_config_data(v) for k, v in value.items()}
    if isinstance(value, (list, set, tuple)):
        return type(value)(_clone_config_data(item) for item in value)
    return copy.deepcopy(value)


def _clone_loaded_config(cfg: dict) -> dict:
    cloned = _clone_config_data(dict(cfg))
    if isinstance(cfg, _LoadedConfig):
        return _LoadedConfig(
            cloned,
            dependency_baseline_locked=cfg._dependency_baseline_locked,
            synced_gate=cfg._synced_gate,
            unused_synced_gate=cfg._unused_synced_gate,
        )
    return cloned


def _watch_regular_file_token(path: Path, st: os.stat_result) -> tuple[str, object]:
    if st.st_size > _MAX_WATCHED_CONFIG_BYTES:
        return ("big", (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino))
    try:
        return ("file", path.read_bytes())
    except OSError:
        return ("unreadable", None)


def _watch_token(path: Path) -> tuple[str, object]:
    try:
        st = os.lstat(path)
    except OSError:
        return ("missing", None)
    if stat.S_ISREG(st.st_mode):
        return _watch_regular_file_token(path, st)
    if stat.S_ISLNK(st.st_mode):
        return ("symlink", None)
    kind = "dir" if stat.S_ISDIR(st.st_mode) else "other"
    return (kind, None)


def _config_watch_is_current(watched: tuple[tuple[Path, tuple[str, object]], ...]) -> bool:
    return all(_watch_token(path) == token for path, token in watched)


class _LoadedConfig(dict):
    """Config data with loader-owned policy provenance, outside editable keys."""

    __slots__ = (
        "_dependency_baseline_locked",
        "_synced_gate",
        "_unused_synced_gate",
    )

    def __init__(
        self,
        config: dict,
        *,
        dependency_baseline_locked: bool,
        synced_gate: dict | None = None,
        unused_synced_gate: bool = False,
    ):
        super().__init__(config)
        self._dependency_baseline_locked = dependency_baseline_locked
        self._synced_gate = _clone_config_data(synced_gate)
        self._unused_synced_gate = unused_synced_gate

    @property
    def dependency_baseline_locked(self) -> bool:
        return self._dependency_baseline_locked

    @property
    def synced_gate(self) -> dict | None:
        return _clone_config_data(self._synced_gate)

    @property
    def unused_synced_gate(self) -> bool:
        return self._unused_synced_gate


def dependency_baseline_policy_locked(config: dict) -> bool:
    """Whether the loader found synced policy that local baselines cannot waive."""
    return (
        isinstance(config, _LoadedConfig) and config.dependency_baseline_locked is True
    )


def synced_gate_policy(config: dict) -> dict | None:
    """The gate section of the synced Skylos Cloud policy the loader applied.

    It comes from ``.skylos/config.yaml`` (or ``SKYLOS_SYNCED_POLICY_FILE``),
    never from a repository TOML file, so a ``[tool.skylos.gate]`` table
    cannot pose as Cloud policy.
    """
    if not isinstance(config, _LoadedConfig):
        return None
    return config.synced_gate


def synced_gate_left_out_by_policy_base(config: dict) -> bool:
    """A working-tree synced gate that a base-branch policy check did not read."""
    return isinstance(config, _LoadedConfig) and config.unused_synced_gate is True


DEFAULTS = {
    "complexity": 10,
    "nesting": 3,
    "max_args": 5,
    "max_lines": 50,
    "god_file_max_lines": 500,
    "god_file_max_definitions": 40,
    "god_file_max_top_level_definitions": 25,
    "duplicate_strings": 3,
    "security_contracts": [],
    "ignore": [],
    "exclude": [],
    "whitelist": [],
    "whitelist_documented": {},
    "whitelist_temporary": {},
    "lower_confidence": [],
    "overrides": {},
    "non_library_dirs": {},
    "nudges": True,
    "check_circular": True,
    "max_circular_deps": -1,
    "architecture": {
        "strict": False,
        "enforce_iad": False,
        "check_package_cycles": False,
        "layers": [],
        "rules": [],
    },
    "masking": {
        "names": [],
        "decorators": [],
        "bases": [],
        "keep_docstring": True,
    },
    "dead_code": {
        "entrypoints": [],
        "entrypoint_paths": [],
        "entrypoint_modules": [],
    },
    "test_coverage": {
        "reports": [],
        "exclude": [],
        "refactor_aware": True,
        "min_new_lines": 20,
    },
    "duplication": {
        "enabled": False,
        "min_lines": 10,
        "min_tokens": 50,
        "min_new_lines": 20,
        "exclude": [],
        "include_tests": False,
        "ignore_identifiers": False,
        "ignore_literals": False,
        "refactor_aware": True,
    },
    "templates": {
        "security": None,
        "quality": None,
        "security_audit": None,
        "review": None,
    },
    "contribution": {
        "collect_local_signals": False,
        "contribute_public_corpus": False,
        "structural_signatures_only": True,
        "include_source": False,
    },
    "security_enabled": False,
    "secrets_enabled": False,
    "quality_enabled": False,
    # Missing annotations are coverage information unless required by policy.
    "typing_coverage_advice": False,
    "ai_defects_enabled": False,
    # Scan Django migrations and vendored/minified front-end files as app code.
    "include_generated": False,
    # JS/TS: honour the repository's own Knip config (only keys that remove
    # findings); ``knip_ignore_workspaces`` also honours ``ignoreWorkspaces``.
    "knip_config": True,
    "knip_ignore_workspaces": False,
    # npm: also report published source whose dependency only an ancestor
    # package.json declares (SKY-Q408).
    "strict_dependencies": False,
    "api_signature_modules": [],
    "license_deny": [],
    "license_allow": [],
    "license_exceptions": [],
    "license_severity": "HIGH",
    "vibe": {
        "extra_phantom_names": [],
        "extra_phantom_decorators": [],
        "extra_credential_names": [],
        "extra_credential_suffixes": [],
        "extra_secret_names": [],
        "extra_security_var_keywords": [],
        "extra_insecure_random_funcs": [],
        "extra_well_known_env_vars": [],
        "extra_sensitive_file_keywords": [],
        "extra_placeholder_values": [],
        "extra_network_timeout_calls": [],
    },
}


_INT_CONFIG_KEYS = {
    "complexity": 1,
    "nesting": 1,
    "max_args": 1,
    "max_lines": 1,
    "god_file_max_lines": 1,
    "god_file_max_definitions": 1,
    "god_file_max_top_level_definitions": 1,
    "duplicate_strings": 1,
    "max_circular_deps": -1,
}
_STRING_LIST_CONFIG_KEYS = {
    "ignore",
    "exclude",
    "whitelist",
    "lower_confidence",
    "api_signature_modules",
    "license_deny",
    "license_allow",
    "license_exceptions",
}
_LICENSE_POLICY_KEYS = {
    "license_deny",
    "license_allow",
    "license_exceptions",
    "license_severity",
}
_LICENSE_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_DICT_CONFIG_KEYS = {
    "non_library_dirs",
}
_BOOL_CONFIG_KEYS = {
    "nudges",
    "check_circular",
    "security_enabled",
    "secrets_enabled",
    "quality_enabled",
    "typing_coverage_advice",
    "ai_defects_enabled",
    "include_generated",
    "knip_config",
    "knip_ignore_workspaces",
    "strict_dependencies",
}
_SYNCED_SECURITY_POLICY_KEYS = {
    "security_contracts",
    "security_enabled",
    "secrets_enabled",
    "quality_enabled",
    "ai_defects_enabled",
}
_SYNCED_POLICY_OVERRIDE_KEYS = _SYNCED_SECURITY_POLICY_KEYS | {
    "gate",
}
_REPO_POLICY_WEAKENING_KEYS = {
    "ignore",
    "exclude",
    "include_generated",
}
_REPO_SECURITY_POLICY_WEAKENING_KEYS = _REPO_POLICY_WEAKENING_KEYS | {
    "lower_confidence",
    "masking",
    "overrides",
    "templates",
    "vibe",
    "whitelist",
    "whitelist_documented",
    "whitelist_temporary",
}


def _load_base_policy_config(
    current: Path,
    policy_base: str,
    explicit_config: Path | None,
    operator_synced_cfg: dict | None,
) -> dict:
    from skylos.cicd.policy import load_base_policy

    user_layers, synced_cfg = load_base_policy(current, policy_base)
    unused_synced_gate = False
    if operator_synced_cfg is not None:
        synced_cfg = operator_synced_cfg
    elif not isinstance(synced_cfg.get("gate"), dict):
        synced_cfg, unused_synced_gate = _pulled_synced_policy(current, synced_cfg)
    # An explicitly supplied operator file remains supported. Repository
    # discovery comes exclusively from the selected base; synced policy
    # from the base, or from an untracked file that sync pull wrote.
    if explicit_config is not None:
        user_layers = [_load_toml_user_config(explicit_config, explicit=True)]
    final_cfg = _merge_user_config(_clone_config_data(DEFAULTS), synced_cfg)
    # Root first, nearest last: the nearest file wins per key.
    for user_cfg in user_layers:
        user_cfg = dict(user_cfg)
        user_cfg.pop(INHERITANCE_ROOT_SETTING, None)
        final_cfg = _merge_user_config(final_cfg, user_cfg)
    return _finalize_loaded_config(
        _restore_synced_policy_precedence(final_cfg, synced_cfg),
        synced_cfg,
        unused_synced_gate=unused_synced_gate,
    )


def _merge_config_file_layers(
    final_cfg: dict,
    layers_with_data: list[tuple[Path, dict | None]],
    *,
    explicit: bool,
) -> dict:
    # Root first, nearest last: the nearest file wins per key.
    for config_path, parsed_data in reversed(layers_with_data):
        try:
            if explicit or parsed_data is None:
                user_cfg = _load_toml_user_config(config_path, explicit=explicit)
            else:
                user_cfg = _toml_user_config_from_data(
                    parsed_data, explicit=False, file_name=config_path.name
                )
        except ConfigError:
            raise
        except Exception:
            if explicit:
                raise ConfigError(f"Could not load config file: {config_path}")
            continue
        user_cfg.pop(INHERITANCE_ROOT_SETTING, None)
        final_cfg = _merge_user_config(final_cfg, user_cfg)
    return final_cfg


def _collect_watched_config_paths(
    start_dir: Path,
    explicit_config: Path | None,
    synced_policy_env: str,
) -> tuple[tuple[Path, tuple[str, object]], ...]:
    watched: list[Path] = []
    if synced_policy_env:
        watched.append(Path(synced_policy_env))
    if explicit_config is not None:
        watched.append(explicit_config)
    current = start_dir
    while True:
        watched.append(current / ".skylos" / "config.yaml")
        for name in CONFIG_FILE_NAMES:
            watched.append(current / name)
        git_marker = current / ".git"
        watched.append(git_marker)
        if git_marker.exists() or current.parent == current:
            break
        current = current.parent
    unique_paths = list(dict.fromkeys(watched))
    return tuple((path, _watch_token(path)) for path in unique_paths)


def _load_config_uncached(
    current: Path,
    explicit_config: Path | None,
    policy_base: str | None,
) -> dict:
    operator_synced_cfg = load_operator_synced_policy()
    if policy_base:
        return _load_base_policy_config(
            current, policy_base, explicit_config, operator_synced_cfg
        )
    layers_with_data, sync_config = _find_config_layers_with_data(current)
    if explicit_config is not None:
        layers_with_data = [(explicit_config, None)]

    final_cfg = _clone_config_data(DEFAULTS)
    synced_cfg = _load_synced_config(sync_config) if sync_config else {}
    if operator_synced_cfg is not None:
        synced_cfg = operator_synced_cfg

    if synced_cfg:
        final_cfg = _merge_user_config(final_cfg, synced_cfg)

    if not layers_with_data:
        return _finalize_loaded_config(final_cfg, synced_cfg)

    final_cfg = _merge_config_file_layers(
        final_cfg, layers_with_data, explicit=explicit_config is not None
    )
    return _finalize_loaded_config(
        _restore_synced_policy_precedence(final_cfg, synced_cfg), synced_cfg
    )


def load_config(start_path, config_file=None) -> dict:
    current = Path(start_path).resolve()
    if current.is_file():
        current = current.parent

    explicit_config = resolve_config_file_path(config_file)
    policy_base = os.environ.get(POLICY_BASE_ENV_VAR)
    if policy_base:
        return _load_config_uncached(current, explicit_config, policy_base)

    from skylos.analysis.ast_cache import in_python_ast_cache_session, run_memo

    if in_python_ast_cache_session():
        synced_policy_env = str(os.environ.get(SYNCED_POLICY_ENV_VAR) or "").strip()
        memo_key = (
            "load_config",
            str(current),
            str(explicit_config) if explicit_config is not None else "",
            synced_policy_env,
        )

        def compute():
            watched = _collect_watched_config_paths(
                current, explicit_config, synced_policy_env
            )
            loaded = _load_config_uncached(current, explicit_config, None)
            return watched, loaded

        _watched, loaded = run_memo(
            memo_key,
            compute,
            is_current=lambda cached: _config_watch_is_current(cached[0]),
        )
        return _clone_loaded_config(loaded)

    return _load_config_uncached(current, explicit_config, None)


def _finalize_loaded_config(
    final_cfg: dict, synced_cfg: dict, *, unused_synced_gate: bool = False
) -> dict:
    # Derive provenance only from the separately loaded synced configuration,
    # after every repository merge. A TOML key cannot impersonate this attribute.
    synced_gate = synced_cfg.get("gate")
    policy_locked = (
        isinstance(synced_gate, dict) and bool(synced_gate)
    ) or _has_synced_security_policy(synced_cfg)
    if not isinstance(synced_gate, dict):
        synced_gate = None
    return _LoadedConfig(
        final_cfg,
        dependency_baseline_locked=policy_locked,
        synced_gate=synced_gate,
        unused_synced_gate=unused_synced_gate,
    )


def _pulled_synced_policy(start_dir: Path, base_synced_cfg: dict) -> tuple[dict, bool]:
    """Synced policy for a base-branch check: ``(policy, gate left out)``.

    The base commit has no synced gate. A ``.skylos/config.yaml`` that
    ``skylos sync pull`` left untracked is Skylos Cloud policy, not branch
    content, so it applies. One that a commit or the index carries is branch
    content and stays out. In CI an untracked file may come from a pull
    request's own build steps, so CI reads Cloud policy only from the base or
    from ``SKYLOS_SYNCED_POLICY_FILE``.
    """
    from skylos.cicd.policy import is_untracked_worktree_file
    from skylos.core.report_context import is_ci

    _layers, sync_config = _find_config_layers(start_dir)
    if not sync_config:
        return base_synced_cfg, False
    pulled = _load_synced_config(sync_config)
    if not isinstance(pulled.get("gate"), dict):
        return base_synced_cfg, False
    if not is_ci() and is_untracked_worktree_file(start_dir, sync_config):
        return pulled, False
    return base_synced_cfg, True


def resolve_config_file_path(config_file=None) -> Path | None:
    raw_config_file = config_file
    if raw_config_file is None:
        raw_config_file = os.environ.get(CONFIG_FILE_ENV_VAR)
    if raw_config_file is None:
        return None

    raw_path = str(raw_config_file).strip()
    if not raw_path:
        return None

    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ConfigError(f"Config file not found: {raw_path}") from exc

    if not resolved.is_file():
        raise ConfigError(f"Config path is not a file: {raw_path}")
    return resolved


def _restore_synced_policy_precedence(final_cfg: dict, synced_cfg: dict) -> dict:
    if not isinstance(synced_cfg, dict) or not synced_cfg:
        return final_cfg

    protected = {
        key
        for key in (_SYNCED_POLICY_OVERRIDE_KEYS | _REPO_POLICY_WEAKENING_KEYS)
        if key in synced_cfg
    }
    synced_license_policy = any(key in synced_cfg for key in _LICENSE_POLICY_KEYS)
    if synced_license_policy:
        # A synced license policy is operator-owned: the repository may not
        # widen exceptions, change severity, or ignore the license rule.
        protected.update(_LICENSE_POLICY_KEYS)
    synced_security_policy = _has_synced_security_policy(synced_cfg)
    if synced_security_policy:
        protected.update(_REPO_SECURITY_POLICY_WEAKENING_KEYS)

    if not protected:
        return final_cfg

    cloud_cfg = _merge_user_config(_clone_config_data(DEFAULTS), synced_cfg)
    restored = _clone_config_data(final_cfg)
    for key in protected:
        restored[key] = _clone_config_data(cloud_cfg.get(key, DEFAULTS.get(key)))
    if synced_security_policy:
        restored["ignore"] = [
            rule_id for rule_id in restored.get("ignore", []) if rule_id != "SKY-SC001"
        ]
        restored["overrides"] = _strip_override_ignored_rules(
            restored.get("overrides"), {"SKY-SC001"}
        )
    if synced_license_policy:
        restored["ignore"] = [
            rule_id
            for rule_id in restored.get("ignore", [])
            if str(rule_id).upper() != "SKY-SCA-LIC001"
        ]
        restored["overrides"] = _strip_override_ignored_rules(
            restored.get("overrides"), {"SKY-SCA-LIC001"}
        )
    if "ignore" in synced_cfg and not synced_security_policy:
        restored["overrides"] = copy.deepcopy(
            cloud_cfg.get("overrides", DEFAULTS["overrides"])
        )
    return _sanitize_config(restored)


def _clean_override_rules(rules: dict, blocked_rules: set[str]) -> dict | None:
    updated = copy.deepcopy(rules)
    raw_ignore = updated.get("ignore")
    if isinstance(raw_ignore, list):
        remaining = [
            rule_id
            for rule_id in raw_ignore
            if str(rule_id).strip().upper() not in blocked_rules
        ]
        if remaining:
            updated["ignore"] = remaining
        else:
            updated.pop("ignore", None)
    return updated if (updated.get("whitelist") or updated.get("ignore")) else None


def _strip_override_ignored_rules(overrides, blocked_rules: set[str]) -> dict:
    if not isinstance(overrides, dict):
        return {}
    cleaned = {}
    for path_pattern, rules in overrides.items():
        if not isinstance(rules, dict):
            continue
        updated = _clean_override_rules(rules, blocked_rules)
        if updated is not None:
            cleaned[path_pattern] = updated
    return cleaned


def _has_synced_security_policy(synced_cfg: dict) -> bool:
    return any(bool(synced_cfg.get(key)) for key in _SYNCED_SECURITY_POLICY_KEYS)


def _is_safe_config_file(config_path: Path, expected_name: str) -> bool:
    if not isinstance(config_path, Path):
        return False
    if config_path.name != expected_name:
        return False
    if config_path.is_symlink() or not config_path.is_file():
        return False
    try:
        config_path.resolve(strict=True)
    except OSError:
        return False
    return True


def _find_config_paths(start_dir: Path) -> tuple[Path | None, Path | None]:
    """The nearest config file and the synced policy file (compatibility)."""
    layers, sync_config = _find_config_layers(start_dir)
    return (layers[0] if layers else None), sync_config


def _find_config_layers_with_data(
    start_dir: Path,
) -> tuple[list[tuple[Path, dict | None]], Path | None]:
    layers = []
    sync_config = None
    for source, parsed_data in _discover_config_entries(start_dir):
        if source["kind"] == "synced":
            sync_config = source["path"]
        elif source["used"]:
            layers.append((source["path"], parsed_data))
    return layers, sync_config


def _find_config_layers(start_dir: Path) -> tuple[list[Path], Path | None]:
    """Config files from the nearest folder up to the repository root.

    Nearest first. A folder counts when it has ``.skylos.toml``,
    ``skylos.toml``, or a ``pyproject.toml`` with a ``[tool.skylos]`` table;
    a ``pyproject.toml`` without one no longer hides the files above it. The
    walk stops after the folder that holds ``.git`` (outside a Git repository,
    at the filesystem root) or after a file that sets ``root = true``.
    """
    layers = []
    sync_config = None
    for source in describe_config_sources(start_dir):
        if source["kind"] == "synced":
            sync_config = source["path"]
        elif source["used"]:
            layers.append(source["path"])
    return layers, sync_config


def _classify_dir_candidate(
    candidate: Path, name: str, stopped: bool, chosen: dict | None
) -> tuple[dict, dict | None] | None:
    entry = {"path": candidate, "kind": name, "used": False}
    if stopped:
        entry["reason"] = "above a config file that sets root = true"
        return entry, None
    if chosen is not None:
        entry["reason"] = f"{chosen['kind']} in the same folder takes precedence"
        return entry, None
    state, parsed_data = _inspect_discovered_config(candidate)
    if state == "none":
        return None
    if state == "config":
        entry["used"] = True
        return entry, parsed_data
    entry["reason"] = state
    return entry, None


def _discover_dir_config_entries(
    current: Path, stopped: bool
) -> tuple[list[tuple[dict, dict | None]], bool]:
    dir_entries: list[tuple[dict, dict | None]] = []
    chosen = None
    chosen_data = None
    for name in CONFIG_FILE_NAMES:
        candidate = current / name
        if not candidate.exists() and not candidate.is_symlink():
            continue
        classified = _classify_dir_candidate(candidate, name, stopped, chosen)
        if classified is None:
            continue
        entry, parsed_data = classified
        if entry["used"]:
            chosen = entry
            chosen_data = parsed_data
        dir_entries.append((entry, parsed_data))
    hit_root = chosen is not None and _sets_inheritance_root_from_data(
        chosen["path"], chosen_data
    )
    return dir_entries, stopped or hit_root


def _discover_config_entries(start_dir) -> list[tuple[dict, dict | None]]:
    current = Path(start_dir).resolve()
    if current.is_file():
        current = current.parent
    entries: list[tuple[dict, dict | None]] = []
    synced_seen = False
    stopped = False
    while True:
        sync_path = current / ".skylos" / "config.yaml"
        if not synced_seen and sync_path.exists():
            synced_seen = True
            entries.append(
                ({"path": sync_path, "kind": "synced", "used": True}, None)
            )
        dir_entries, stopped = _discover_dir_config_entries(current, stopped)
        entries.extend(dir_entries)
        if (current / ".git").exists() or current.parent == current:
            break
        current = current.parent
    return entries


def describe_config_sources(start_dir) -> list[dict]:
    """Every config file discovery looks at, nearest first, and whether it is used.

    Each entry: ``path``, ``kind`` (a file name or ``"synced"``), ``used``,
    and ``reason`` when a file is present but not used. ``skylos doctor``
    prints this as the effective-config receipt.
    """
    return [entry for entry, _parsed_data in _discover_config_entries(start_dir)]


def _inspect_discovered_config(path: Path) -> tuple[str, dict | None]:
    """Return ``(state, parsed_toml_data)`` reading ``path`` at most once."""
    if not _is_safe_config_file(path, path.name):
        return "not a regular file (symlinks are not followed)", None
    try:
        data = _load_toml_data(path)
    except Exception:
        return "could not be parsed as TOML", None
    if path.name == "pyproject.toml":
        tool_cfg = data.get("tool")
        if not isinstance(tool_cfg, dict) or "skylos" not in tool_cfg:
            return "none", None
    return "config", data


def _discovered_config_state(path: Path) -> str:
    """ "config", "none" (a pyproject.toml without Skylos settings), or why
    the file is not read."""
    return _inspect_discovered_config(path)[0]


def _sets_inheritance_root_from_data(path: Path, data: dict | None) -> bool:
    if data is None:
        return _sets_inheritance_root(path)
    try:
        user_cfg = _select_skylos_toml_config(
            data, explicit=False, file_name=path.name
        )
    except Exception:
        return False
    return user_cfg.get(INHERITANCE_ROOT_SETTING) is True


def _sets_inheritance_root(path: Path) -> bool:
    try:
        user_cfg = _select_skylos_toml_config(
            _load_toml_data(path), explicit=False, file_name=path.name
        )
    except Exception:
        return False
    return user_cfg.get(INHERITANCE_ROOT_SETTING) is True


def _load_toml_data(root_config: Path) -> dict:
    """Reuse a read-only parse only while the file holds the same bytes."""
    from skylos.analysis.ast_cache import run_memo

    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError:
            return {}

    source = root_config.read_bytes()
    _, data = run_memo(
        ("config_toml", root_config),
        lambda: (source, tomllib.loads(source.decode("utf-8-sig"))),
        is_current=lambda cached: cached[0] == source,
    )
    return data


def is_standalone_config_name(file_name: str) -> bool:
    """``skylos.toml`` and ``.skylos.toml`` hold Skylos settings at the top level."""
    return file_name in (".skylos.toml", "skylos.toml")


def _select_skylos_toml_config(
    data: dict, *, explicit: bool, file_name: str = "pyproject.toml"
) -> dict:
    tool_cfg = data.get("tool")
    if isinstance(tool_cfg, dict) and "skylos" in tool_cfg:
        tool_skylos = tool_cfg.get("skylos")
        if isinstance(tool_skylos, dict):
            return tool_skylos

    top_skylos = data.get("skylos")
    if (explicit or is_standalone_config_name(file_name)) and isinstance(
        top_skylos, dict
    ):
        return top_skylos
    if is_standalone_config_name(file_name):
        # skylos.toml: the same keys as [tool.skylos], at the top level.
        # Other tools' [tool.*] tables are not Skylos settings.
        settings = {key: value for key, value in data.items() if key != "tool"}
        if settings or not explicit:
            return settings
    if explicit:
        raise ConfigError(
            "Config file must contain [tool.skylos] or [skylos], or be named "
            "skylos.toml with settings at the top level"
        )

    return {}


def _toml_user_config_from_data(
    data: dict, *, explicit: bool, file_name: str
) -> dict:
    skylos_cfg = _select_skylos_toml_config(
        data, explicit=explicit, file_name=file_name
    )
    user_cfg = dict(skylos_cfg or {})
    gate_cfg = skylos_cfg.get("gate", {})
    if gate_cfg:
        user_cfg["gate"] = gate_cfg
    return user_cfg


def _load_toml_user_config(root_config: Path, *, explicit: bool = False) -> dict:
    if not explicit and not (
        root_config.name in CONFIG_FILE_NAMES
        and _is_safe_config_file(root_config, root_config.name)
    ):
        return {}

    data = _load_toml_data(root_config)
    return _toml_user_config_from_data(
        data, explicit=explicit, file_name=root_config.name
    )


def _load_synced_config(sync_config: Path) -> dict:
    if not _is_safe_config_file(sync_config, "config.yaml"):
        return {}

    try:
        import yaml
    except ImportError:
        return {}

    try:
        raw = yaml.safe_load(sync_config.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}

    if not isinstance(raw, dict):
        return {}

    return _normalize_synced_config(raw)


def load_operator_synced_policy() -> dict | None:
    """The synced policy file named by ``SKYLOS_SYNCED_POLICY_FILE``, or None.

    CI sets it to Skylos Cloud policy fetched outside the checkout. It then
    replaces any ``.skylos/config.yaml`` in the checkout or the policy base,
    and a file that cannot be read stops the scan instead of dropping policy.
    """
    raw_path = str(os.environ.get(SYNCED_POLICY_ENV_VAR) or "").strip()
    if not raw_path:
        return None
    path = Path(raw_path)
    if not path.is_absolute() or not _is_safe_config_file(path, "config.yaml"):
        raise ConfigError(
            f"{SYNCED_POLICY_ENV_VAR} must be the absolute path of a config.yaml file"
        )
    try:
        import yaml

        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("synced policy is too large")
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"Could not read {SYNCED_POLICY_ENV_VAR}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{SYNCED_POLICY_ENV_VAR} must hold a mapping")
    return _normalize_synced_config(raw)


def _normalize_synced_config(raw: dict) -> dict:
    normalized = dict(raw)
    alias_map = {
        "complexity_threshold": "complexity",
        "nesting_threshold": "nesting",
        "arg_count_threshold": "max_args",
        "function_length_threshold": "max_lines",
        "exclude_paths": "exclude",
        "prompt_templates": "templates",
        "vibe_dictionary": "vibe",
    }
    for source_key, target_key in alias_map.items():
        if source_key in raw and target_key not in normalized:
            normalized[target_key] = raw[source_key]

    if "gate" not in normalized:
        gate_cfg = {}
        if "gate_enabled" in raw:
            gate_cfg["enabled"] = raw.get("gate_enabled")
        if "gate_mode" in raw:
            gate_cfg["mode"] = raw.get("gate_mode")
        if gate_cfg:
            normalized["gate"] = gate_cfg

    return normalized


def _merge_user_config(base_cfg: dict, user_cfg: dict | None) -> dict:
    if not isinstance(user_cfg, dict):
        return _sanitize_config(base_cfg)

    final_cfg = _clone_config_data(base_cfg)

    for key, value in user_cfg.items():
        if key == "whitelist":
            continue
        if key == "masking":
            if isinstance(value, dict):
                merged_masking = _clone_config_data(DEFAULTS["masking"])
                current_masking = final_cfg.get("masking")
                if isinstance(current_masking, dict):
                    merged_masking.update(current_masking)
                merged_masking.update(value)
                final_cfg["masking"] = merged_masking
            continue
        if key in (
            "gate",
            "templates",
            "vibe",
            "architecture",
            "contribution",
            "dead_code",
            "test_coverage",
            "duplication",
        ) and isinstance(value, dict):
            merged_section = {}
            current_section = final_cfg.get(key)
            if isinstance(current_section, dict):
                merged_section.update(current_section)
            merged_section.update(value)
            final_cfg[key] = merged_section
            continue
        final_cfg[key] = value

    whitelist_section = user_cfg.get("whitelist")
    if isinstance(whitelist_section, list):
        final_cfg["whitelist"] = whitelist_section
        final_cfg["whitelist_documented"] = {}
        final_cfg["whitelist_temporary"] = {}
        final_cfg["lower_confidence"] = []
    elif isinstance(whitelist_section, dict):
        final_cfg["whitelist"] = whitelist_section.get("names", [])
        final_cfg["whitelist_documented"] = whitelist_section.get("documented", {})
        final_cfg["whitelist_temporary"] = whitelist_section.get("temporary", {})
        final_cfg["lower_confidence"] = whitelist_section.get("lower_confidence", [])

    if "overrides" in user_cfg:
        final_cfg["overrides"] = user_cfg.get("overrides", {})
    if "non_library_dirs" in user_cfg:
        final_cfg["non_library_dirs"] = user_cfg.get("non_library_dirs", {})

    return _sanitize_config(final_cfg)


def _sanitize_config(cfg: dict) -> dict:
    if isinstance(cfg, dict):
        safe = _clone_config_data(cfg)
    else:
        safe = _clone_config_data(DEFAULTS)

    for key, minimum in _INT_CONFIG_KEYS.items():
        safe[key] = _safe_int(safe.get(key), DEFAULTS[key], minimum=minimum)

    for key in _STRING_LIST_CONFIG_KEYS:
        safe[key] = _safe_string_list(safe.get(key), DEFAULTS[key])

    for key in _DICT_CONFIG_KEYS:
        safe[key] = _safe_dict(safe.get(key), DEFAULTS[key])

    safe["whitelist_documented"] = _safe_string_map(
        safe.get("whitelist_documented"),
        DEFAULTS["whitelist_documented"],
    )
    safe["whitelist_temporary"] = _safe_temporary_whitelist(
        safe.get("whitelist_temporary")
    )
    safe["overrides"] = _safe_overrides(safe.get("overrides"))

    for key in _BOOL_CONFIG_KEYS:
        safe[key] = _safe_bool(safe.get(key), DEFAULTS[key])

    severity = safe.get("license_severity")
    safe["license_severity"] = (
        severity.strip().upper()
        if isinstance(severity, str) and severity.strip().upper() in _LICENSE_SEVERITIES
        else DEFAULTS["license_severity"]
    )

    safe["security_contracts"] = _safe_dict_list(
        safe.get("security_contracts"), DEFAULTS["security_contracts"]
    )
    safe["masking"] = _sanitize_masking_section(safe.get("masking"))
    safe["templates"] = _sanitize_templates_section(safe.get("templates"))
    safe["dead_code"] = _sanitize_dead_code_section(safe.get("dead_code"))
    safe["test_coverage"] = _sanitize_test_coverage_section(safe.get("test_coverage"))
    safe["duplication"] = _sanitize_duplication_section(safe.get("duplication"))
    safe["contribution"] = _sanitize_contribution_section(safe.get("contribution"))
    safe["vibe"] = _sanitize_vibe_section(safe.get("vibe"))
    safe["architecture"] = _sanitize_architecture_section(safe.get("architecture"))

    if "gate" in safe and not isinstance(safe.get("gate"), dict):
        safe["gate"] = {}

    return safe


def _safe_int(value, default, *, minimum: int | None = None):
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    if minimum is not None and value < minimum:
        return default
    return value


def _safe_bool(value, default):
    return value if isinstance(value, bool) else default


def _safe_string_list(value, default):
    if not isinstance(value, list):
        return _clone_config_data(default)
    return [item for item in value if isinstance(item, str)]


def _safe_dict(value, default):
    return _clone_config_data(value) if isinstance(value, dict) else _clone_config_data(default)


def _safe_string_map(value, default):
    if not isinstance(value, dict):
        return _clone_config_data(default)

    safe = {}
    for key, item in value.items():
        if isinstance(key, str) and isinstance(item, str):
            safe[key] = item
    return safe


def _safe_temporary_whitelist(value):
    if not isinstance(value, dict):
        return {}

    safe = {}
    for pattern, config in value.items():
        if not isinstance(pattern, str) or not isinstance(config, dict):
            continue

        entry = {}
        reason = config.get("reason")
        expires = config.get("expires")
        if isinstance(reason, str):
            entry["reason"] = reason
        if isinstance(expires, datetime.datetime):
            entry["expires"] = expires.date().isoformat()
        elif isinstance(expires, datetime.date):
            entry["expires"] = expires.isoformat()
        elif isinstance(expires, str):
            entry["expires"] = expires
        elif expires is not None:
            entry["expires"] = str(expires)
        safe[pattern] = entry
    return safe


def _sanitize_override_entry(rules: dict) -> dict:
    safe_rules = {}
    whitelist = _safe_string_list(rules.get("whitelist"), [])
    if whitelist:
        safe_rules["whitelist"] = whitelist
    ignore = [
        item.strip().upper()
        for item in _safe_string_list(rules.get("ignore"), [])
        if item.strip()
    ]
    if ignore:
        safe_rules["ignore"] = ignore
    reason = rules.get("reason")
    if isinstance(reason, str) and reason.strip() and safe_rules:
        safe_rules["reason"] = reason.strip()
    return safe_rules


def _safe_overrides(value):
    if not isinstance(value, dict):
        return {}

    safe = {}
    for path_pattern, rules in value.items():
        if not isinstance(path_pattern, str) or not isinstance(rules, dict):
            continue
        safe_rules = _sanitize_override_entry(rules)
        if safe_rules:
            safe[path_pattern] = safe_rules
    return safe


def _safe_dict_list(value, default):
    if not isinstance(value, list):
        return _clone_config_data(default)
    return [_clone_config_data(item) for item in value if isinstance(item, dict)]


def _sanitize_masking_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}
    safe = _clone_config_data(DEFAULTS["masking"])
    safe["names"] = _safe_string_list(raw.get("names"), safe["names"])
    safe["decorators"] = _safe_string_list(raw.get("decorators"), safe["decorators"])
    safe["bases"] = _safe_string_list(raw.get("bases"), safe["bases"])
    safe["keep_docstring"] = _safe_bool(
        raw.get("keep_docstring"), safe["keep_docstring"]
    )
    return safe


def _sanitize_templates_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}
    safe = _clone_config_data(DEFAULTS["templates"])
    for key in list(safe):
        candidate = raw.get(key)
        if candidate is None or isinstance(candidate, str):
            safe[key] = candidate
    return safe


def _sanitize_dead_code_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}
    return {
        "entrypoints": _safe_dead_code_entrypoints(raw.get("entrypoints")),
        "entrypoint_paths": _safe_string_list(raw.get("entrypoint_paths"), []),
        "entrypoint_modules": _safe_string_list(raw.get("entrypoint_modules"), []),
    }


def _sanitize_test_coverage_section(value):
    raw = value if isinstance(value, dict) else {}
    safe = _clone_config_data(DEFAULTS["test_coverage"])
    safe["reports"] = _safe_string_list(raw.get("reports"), safe["reports"])
    safe["exclude"] = _safe_string_list(raw.get("exclude"), safe["exclude"])
    safe["refactor_aware"] = _safe_bool(
        raw.get("refactor_aware"), safe["refactor_aware"]
    )
    safe["min_new_lines"] = _safe_int(
        raw.get("min_new_lines"), safe["min_new_lines"], minimum=0
    )
    return safe


def _sanitize_duplication_section(value):
    raw = value if isinstance(value, dict) else {}
    safe = _clone_config_data(DEFAULTS["duplication"])
    safe["enabled"] = _safe_bool(raw.get("enabled"), safe["enabled"])
    safe["min_lines"] = _safe_int(raw.get("min_lines"), safe["min_lines"], minimum=1)
    safe["min_tokens"] = _safe_int(raw.get("min_tokens"), safe["min_tokens"], minimum=1)
    safe["min_new_lines"] = _safe_int(
        raw.get("min_new_lines"), safe["min_new_lines"], minimum=0
    )
    safe["exclude"] = _safe_string_list(raw.get("exclude"), safe["exclude"])
    safe["include_tests"] = _safe_bool(raw.get("include_tests"), safe["include_tests"])
    safe["ignore_identifiers"] = _safe_bool(
        raw.get("ignore_identifiers"), safe["ignore_identifiers"]
    )
    safe["ignore_literals"] = _safe_bool(
        raw.get("ignore_literals"), safe["ignore_literals"]
    )
    safe["refactor_aware"] = _safe_bool(
        raw.get("refactor_aware"), safe["refactor_aware"]
    )
    return safe


def _safe_string_or_list(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return None


def _safe_dead_code_rule_dict(value):
    if not isinstance(value, dict):
        return None

    safe = {}
    for key in (
        "type",
        "name",
        "full_name",
        "module",
        "path",
        "decorator",
        "decorators",
        "base_class",
        "base_classes",
        "reason",
    ):
        item = _safe_string_or_list(value.get(key))
        if item is not None:
            safe[key] = item

    parent = value.get("parent")
    if not isinstance(parent, dict):
        parent = value.get("parent_class")
    if isinstance(parent, dict):
        safe_parent = {}
        for key in (
            "name",
            "full_name",
            "module",
            "path",
            "base_class",
            "base_classes",
        ):
            item = _safe_string_or_list(parent.get(key))
            if item is not None:
                safe_parent[key] = item
        if safe_parent:
            safe["parent"] = safe_parent

    if not any(
        key in safe
        for key in (
            "name",
            "full_name",
            "decorator",
            "decorators",
            "base_class",
            "base_classes",
            "parent",
        )
    ):
        return None

    return safe


def _safe_dead_code_entrypoints(value):
    if not isinstance(value, list):
        return []
    safe = []
    for item in value:
        rule = _safe_dead_code_rule_dict(item)
        if rule:
            safe.append(rule)
    return safe


def _sanitize_contribution_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}

    safe = _clone_config_data(DEFAULTS["contribution"])
    safe["collect_local_signals"] = _safe_bool(
        raw.get("collect_local_signals"),
        safe["collect_local_signals"],
    )
    safe["contribute_public_corpus"] = _safe_bool(
        raw.get("contribute_public_corpus"),
        safe["contribute_public_corpus"],
    )
    safe["structural_signatures_only"] = _safe_bool(
        raw.get("structural_signatures_only"),
        safe["structural_signatures_only"],
    )
    safe["include_source"] = False
    return safe


def _sanitize_vibe_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}
    safe = _clone_config_data(DEFAULTS["vibe"])
    for key in list(safe):
        safe[key] = _safe_string_list(raw.get(key), safe[key])
    return safe


def _sanitize_architecture_section(value):
    if isinstance(value, dict):
        raw = value
    else:
        raw = {}
    safe = _clone_config_data(DEFAULTS["architecture"])
    for key in ("strict", "enforce_iad", "strict_iad", "check_package_cycles"):
        if key in raw:
            safe[key] = _safe_bool(raw.get(key), safe.get(key, False))
    safe["layers"] = _safe_dict_list(raw.get("layers"), safe["layers"])
    safe["rules"] = _safe_dict_list(raw.get("rules"), safe["rules"])
    return safe


def is_path_excluded(filepath, cfg) -> bool:
    exclude = cfg.get("exclude", [])
    filepath_str = str(filepath).replace("\\", "/")

    for pattern in exclude:
        pattern = pattern.replace("\\", "/")

        if fnmatch.fnmatch(filepath_str, pattern):
            return True

        if "/" not in pattern:
            parts = filepath_str.split("/")
            for part in parts:
                if fnmatch.fnmatch(part, pattern):
                    return True

        if filepath_str.endswith("/" + pattern) or filepath_str.endswith(pattern):
            return True

    return False


def temporary_whitelist_state(config, today=None) -> str:
    """``active``, ``expired``, or ``invalid`` (an expiry that is not a date).

    An entry without ``expires`` stays active. An unreadable expiry hides
    nothing, so a mistyped date cannot make a temporary entry permanent.
    """
    if "expires" not in config:
        return "active"
    try:
        exp_date = datetime.date.fromisoformat(config.get("expires"))
    except (TypeError, ValueError):
        return "invalid"
    if today is None:
        today = datetime.date.today()
    if today > exp_date:
        return "expired"
    return "active"


def _path_candidates_for_match(filepath, project_root=None) -> list[str]:
    if not filepath:
        return []
    raw = str(filepath).replace("\\", "/")
    candidates = [raw]
    if project_root:
        try:
            rel = (
                Path(filepath)
                .resolve()
                .relative_to(Path(project_root).resolve())
                .as_posix()
            )
            if rel and rel not in candidates:
                candidates.append(rel)
        except (OSError, ValueError):
            pass
    return candidates


def _expanded_path_patterns(path_pattern: str) -> list[str]:
    normalized = path_pattern.replace("\\", "/").lstrip("./")
    if not normalized:
        return []
    variants = [normalized]
    if "/**/" in normalized:
        variants.append(normalized.replace("/**/", "/"))
    if normalized.startswith("**/"):
        variants.append(normalized[3:])
    if normalized.endswith("/**"):
        prefix = normalized[:-3]
        if prefix:
            variants.append(f"{prefix}/*")
    expanded = []
    for variant in variants:
        for candidate in (variant, f"*{variant}", f"*/{variant}"):
            if candidate not in expanded:
                expanded.append(candidate)
    return expanded


def matches_path_pattern(filepath, path_pattern: str, project_root=None) -> bool:
    if not filepath or not isinstance(path_pattern, str) or not path_pattern.strip():
        return False
    candidates = _path_candidates_for_match(filepath, project_root=project_root)
    patterns = _expanded_path_patterns(path_pattern)
    for candidate in candidates:
        for pattern in patterns:
            if fnmatch.fnmatch(candidate, pattern):
                return True
    return False


def _format_override_reason(
    prefix: str, path_pattern: str, rules: dict
) -> str:
    reason = rules.get("reason")
    if isinstance(reason, str) and reason.strip():
        return f"{prefix} ({path_pattern}): {reason.strip()}"
    return f"{prefix}: {path_pattern}"


def path_override_ignore_reason(
    filepath, rule_id: str | None, cfg: dict | None, project_root=None
) -> str | None:
    target_rule = str(rule_id).strip().upper() if rule_id else ""
    overrides = cfg.get("overrides") if isinstance(cfg, dict) else None
    if not filepath or not target_rule or not isinstance(overrides, dict):
        return None
    for path_pattern, rules in overrides.items():
        if (
            isinstance(rules, dict)
            and target_rule in (rules.get("ignore") or ())
            and matches_path_pattern(filepath, path_pattern, project_root=project_root)
        ):
            return _format_override_reason("per-path override", path_pattern, rules)
    return None


def _whitelist_name_candidates(name: str, full_name: str | None = None) -> list[str]:
    candidates = []
    for value in (name, full_name):
        if isinstance(value, str) and value and value not in candidates:
            candidates.append(value)
    if isinstance(full_name, str) and "." in full_name:
        parts = full_name.split(".")
        if len(parts) >= 2:
            short_qualified = ".".join(parts[-2:])
            if short_qualified not in candidates:
                candidates.append(short_qualified)
    return candidates


def _matches_any_candidate(candidates: list[str], pattern: str) -> bool:
    return any(fnmatch.fnmatch(cand, pattern) for cand in candidates)


def _match_override_whitelist(
    candidates: list[str], filepath, cfg: dict, project_root=None
) -> str | None:
    if not filepath:
        return None
    for path_pattern, rules in cfg.get("overrides", {}).items():
        if not matches_path_pattern(filepath, path_pattern, project_root=project_root):
            continue
        if any(
            _matches_any_candidate(candidates, pattern)
            for pattern in rules.get("whitelist", [])
        ):
            return _format_override_reason("per-file", path_pattern, rules)
    return None


def _match_global_whitelist(candidates: list[str], cfg: dict) -> str | None:
    for pattern, config in cfg.get("whitelist_temporary", {}).items():
        if _matches_any_candidate(candidates, pattern) and (
            temporary_whitelist_state(config) == "active"
        ):
            reason = config.get("reason", "temporary whitelist")
            return f"{reason} (expires: {config.get('expires')})"
    for pattern, reason in cfg.get("whitelist_documented", {}).items():
        if _matches_any_candidate(candidates, pattern):
            return reason
    for pattern in cfg.get("whitelist", []):
        if _matches_any_candidate(candidates, pattern):
            return f"matches '{pattern}'"
    return None


def is_whitelisted(
    name, filepath, cfg, *, full_name=None, project_root=None
) -> tuple[bool, str | None, int]:
    candidates = _whitelist_name_candidates(name, full_name)
    reason = _match_global_whitelist(candidates, cfg) or _match_override_whitelist(
        candidates, filepath, cfg, project_root=project_root
    )
    if reason is not None:
        return True, reason, 0
    for pattern in cfg.get("lower_confidence", []):
        if _matches_any_candidate(candidates, pattern):
            return False, f"lower_confidence '{pattern}'", 30
    return False, None, 0


def get_expired_whitelists(cfg) -> list[tuple[str, str, str]]:
    return _temporary_whitelists_in_state(cfg, "expired")


def get_invalid_whitelist_expiries(cfg) -> list[tuple[str, str, str]]:
    return _temporary_whitelists_in_state(cfg, "invalid")


def _temporary_whitelists_in_state(cfg, state) -> list[tuple[str, str, str]]:
    today = datetime.date.today()
    return [
        (pattern, config.get("reason", ""), config.get("expires"))
        for pattern, config in cfg.get("whitelist_temporary", {}).items()
        if temporary_whitelist_state(config, today) == state
    ]


def whitelist_warnings(cfg) -> list[str]:
    """Plain-text warnings for temporary whitelist entries that hide nothing."""
    warnings = []
    for pattern, _reason, expires in get_expired_whitelists(cfg):
        warnings.append(
            f"Temporary whitelist entry '{printable_text(pattern)}' expired on "
            f"{printable_text(expires)}; its findings are reported again. Renew or "
            "remove it under [tool.skylos.whitelist.temporary]."
        )
    for pattern, _reason, expires in get_invalid_whitelist_expiries(cfg):
        warnings.append(
            f"Temporary whitelist entry '{printable_text(pattern)}' has an unreadable "
            f"expires value '{printable_text(expires)}', so it hides nothing. Use a "
            'date such as expires = "2026-12-31".'
        )
    return warnings


def printable_text(value) -> str:
    parts = []
    for char in str(value):
        if char.isprintable():
            parts.append(char)
        else:
            parts.append(f"\\x{ord(char):02x}")
    return "".join(parts)


_NOQA_RE = re.compile(r"#\s*noqa\b(?::\s*([^#]+))?", re.IGNORECASE)
_NOQA_SKYLOS_CODES_RE = re.compile(
    r"(?:[A-Z]+\d+\s*,\s*)*skylos(?=[\s,]|$)", re.IGNORECASE
)
_SKYLOS_IGNORE_RE = re.compile(
    r"#\s*skylos\s*:\s*ignore\b(?:\s*\[([^\]]*)\]|(?!\s*\[))",
    re.IGNORECASE,
)
_SKYLOS_RULE_ID_RE = re.compile(r"\bSKY-[A-Z][A-Z0-9-]*\b", re.IGNORECASE)


_NOQA_CODE_RE = re.compile(r"\b[A-Z]+\d+\b", re.IGNORECASE)


def get_noqa_codes_by_line(source) -> dict[int, set[str]]:
    if "#" not in source or "noqa" not in source.lower():
        return {}
    codes_by_line: dict[int, set[str]] = {}
    for i, line in enumerate(source.splitlines(), start=1):
        if "#" not in line or "noqa" not in line.lower():
            continue
        match = _NOQA_RE.search(line)
        if not match:
            continue
        raw_codes = match.group(1)
        if raw_codes is None:
            codes_by_line[i] = set()
            continue
        codes = {code.upper() for code in _NOQA_CODE_RE.findall(raw_codes)}
        if codes:
            codes_by_line[i] = codes
    return codes_by_line


def get_skylos_ignore_rules_by_line(source) -> dict[int, set[str]]:
    if "#" not in source or "skylos" not in source.lower():
        return {}
    rules_by_line: dict[int, set[str]] = {}
    for i, line in enumerate(source.splitlines(), start=1):
        if "#" not in line or "skylos" not in line.lower():
            continue
        match = _SKYLOS_IGNORE_RE.search(line)
        if not match or match.group(1) is None:
            continue
        rules = {
            rule_id.upper() for rule_id in _SKYLOS_RULE_ID_RE.findall(match.group(1))
        }
        if not rules:
            continue
        rules_by_line.setdefault(i, set()).update(rules)
        if line.strip().startswith("@"):
            rules_by_line.setdefault(i + 1, set()).update(rules)
    return rules_by_line


class InlineIgnoreLines(set):
    """Line numbers an inline comment suppresses.

    ``bare_noqa_lines`` are the lines suppressed only by a bare ``# noqa``: a
    generic linter marker that names no tool and no rule. It keeps hiding
    dead-code, quality and low/medium findings, but not a HIGH/CRITICAL
    security finding (``skylos.analysis.finding_filter``); accepting one takes
    ``# skylos: ignore[SKY-...]`` or another Skylos-specific marker.
    """

    def __init__(self, lines=(), bare_noqa_lines=()):
        super().__init__(lines)
        self.bare_noqa_lines = frozenset(bare_noqa_lines)

    def __reduce__(self):
        return (type(self), (set(self), self.bare_noqa_lines))


def _noqa_names_skylos(line: str) -> bool:
    """A space can start a reason, so only a comma continues a noqa code list."""
    return any(
        _NOQA_SKYLOS_CODES_RE.match(match.group(1) or "")
        for match in _NOQA_RE.finditer(line)
    )


def _collect_ignore_lines(
    source, *, include_code_specific_noqa: bool
) -> InlineIgnoreLines:
    source_lower = source.lower()
    has_skylos = "skylos" in source_lower
    has_noqa = "noqa" in source_lower
    if not has_skylos and not has_noqa:
        return InlineIgnoreLines()
    has_pragma = has_skylos and "pragma: no skylos" in source_lower

    ignore_lines = set()
    bare_noqa_lines = set()
    in_ignore_block = False

    for i, line in enumerate(source.splitlines(), start=1):
        if in_ignore_block:
            if has_skylos and "#" in line:
                line_lower = line.lower()
                if (
                    "# skylos: ignore-end" in line_lower
                    or "# skylos:ignore-end" in line_lower
                ):
                    in_ignore_block = False
            ignore_lines.add(i)
            continue

        if "#" not in line and not has_pragma:
            continue

        line_lower = line.lower()
        if "skylos" not in line_lower and "noqa" not in line_lower:
            continue

        if (
            "# skylos: ignore-start" in line_lower
            or "# skylos:ignore-start" in line_lower
        ):
            in_ignore_block = True
            ignore_lines.add(i)
            continue
        if (
            "# skylos: ignore-end" in line_lower
            or "# skylos:ignore-end" in line_lower
        ):
            in_ignore_block = False
            ignore_lines.add(i)
            continue

        skylos_match = _SKYLOS_IGNORE_RE.search(line)
        if skylos_match:
            if skylos_match.group(1) is not None:
                continue
            ignore_lines.add(i)
            stripped = line.strip()
            if stripped.startswith("@"):
                ignore_lines.add(i + 1)
            continue

        if "skylos" in line_lower and (
            "pragma: no skylos" in line_lower or _noqa_names_skylos(line)
        ):
            ignore_lines.add(i)
            stripped = line.strip()
            if stripped.startswith("@"):
                ignore_lines.add(i + 1)
            continue

        match = _NOQA_RE.search(line)
        if not match:
            continue
        if include_code_specific_noqa or match.group(1) is None:
            stripped = line.strip()
            for target in (i, i + 1) if stripped.startswith("@") else (i,):
                if match.group(1) is None:
                    bare_noqa_lines.add(target)
                else:
                    ignore_lines.add(target)

    return InlineIgnoreLines(
        ignore_lines | bare_noqa_lines, bare_noqa_lines - ignore_lines
    )


def get_all_ignore_lines(source) -> set[int]:
    return _collect_ignore_lines(source, include_code_specific_noqa=True)


def get_skylos_ignore_lines(source) -> set[int]:
    return _collect_ignore_lines(source, include_code_specific_noqa=False)


def suggest_pattern(name) -> str | None:
    if name.startswith("handle_"):
        return "handle_*"
    if name.startswith("on_"):
        return "on_*"
    if name.startswith("test_"):
        return "test_*"
    if name.endswith("_handler"):
        return "*_handler"
    if name.endswith("_callback"):
        return "*_callback"
    if name.endswith("Plugin"):
        return "*Plugin"
    if name.endswith("Handler"):
        return "*Handler"
    if name.endswith("Factory"):
        return "*Factory"
    return name
