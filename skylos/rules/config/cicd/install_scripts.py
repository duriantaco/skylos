"""Whether a JavaScript install command in a workflow runs the lifecycle
scripts of the dependencies it installs (SKY-D312).

Package managers differ in what they run by default:

* Bun runs no dependency lifecycle scripts except for packages the project
  lists in ``trustedDependencies`` (and Bun's own short list of known
  packages);
* pnpm 10 and later runs no dependency build scripts unless the project
  approves the package or sets ``dangerouslyAllowAllBuilds``. The version is
  the ``version`` input of an earlier ``pnpm/action-setup`` step, or else the
  ``packageManager`` field of the project's ``package.json``, which Corepack
  and ``pnpm/action-setup`` install;
* npm and older pnpm versions honour ``ignore-scripts=true`` in the
  project's ``.npmrc`` and ``npm_config_ignore_scripts`` in the environment.
  pnpm 11 uses ``ignoreScripts`` in ``pnpm-workspace.yaml`` and
  ``pnpm_config_ignore_scripts`` in the environment;
* yarn 1 honours ``ignore-scripts true`` in ``.yarnrc``, and yarn 2 and later
  ``enableScripts: false`` in ``.yarnrc.yml``.

A global install (``-g``) does not use the project's settings, and a step
whose working directory is not a plain path in the repository is judged by
its command line and environment alone.

A workflow under ``.github/workflows`` runs in its repository's checkout. A
composite action runs in its caller's checkout: that is the action's own
repository only when the action sits under the repository's ``.github``
folder and one of the repository's workflows calls it as ``uses: ./<folder>``,
which resolves inside the caller's checkout.
"""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import yaml

from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.config.cicd.shell_text import statements

INSTALL_COMMAND_RE = re.compile(
    r"(?im)^[ \t]*(?P<manager>npm|pnpm|yarn|bun)[ \t]+(?:ci|install)\b(?P<args>[^\n]*)"
)
_MAX_CONFIG_BYTES = 1_000_000
_NPMRC_IGNORE_RE = re.compile(
    r"^\s*ignore-scripts\s*=\s*(true|false)\s*$", re.IGNORECASE | re.MULTILINE
)
_NPMRC_ALLOW_ALL_RE = re.compile(
    r"^\s*dangerously-allow-all-builds\s*=\s*true\s*$", re.IGNORECASE | re.MULTILINE
)
_YARNRC_IGNORE_RE = re.compile(
    r"^\s*ignore-scripts\s+[\"']?true[\"']?\s*$", re.IGNORECASE | re.MULTILINE
)
_YARNRC_YML_DISABLED_RE = re.compile(
    r"^enableScripts\s*:\s*[\"']?false[\"']?\s*(?:#.*)?$", re.MULTILINE
)
_GLOBAL_RE = re.compile(r"(?:^|\s)(?:-g|--global|--location[= ]global)(?:\s|$)")
_PNPM_BLOCKS_FROM = 10
_PNPM_SETUP_ACTION = "pnpm/action-setup@"
_VERSION_MAJOR_RE = re.compile(r"\s*[v^~=>]*\s*(\d+)")
_WORKFLOW_SUFFIXES = (".yml", ".yaml")


def _read(path: Path, root: Path) -> str | None:
    try:
        return read_project_text_no_symlink(
            root, path, max_bytes=_MAX_CONFIG_BYTES, encoding="utf-8", errors="ignore"
        )
    except (OSError, ValueError):
        return None


def _package_config(directory: Path, root: Path) -> dict:
    text = _read(directory / "package.json", root)
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _package_manager(directory: Path, root: Path) -> tuple[str, int] | None:
    value = _package_config(directory, root).get("packageManager")
    match = re.match(r"^(npm|pnpm|yarn|bun)@(\d+)", value) if isinstance(value, str) else None
    return (match.group(1), int(match.group(2))) if match else None


def _ancestors(project: Path, root: Path) -> list[Path]:
    """``project`` and its parents up to ``root``."""
    found = [project]
    while project != root and root in project.parents:
        project = project.parent
        found.append(project)
    return found


def _declared_manager(directories: list[Path], root: Path) -> tuple[str, int] | None:
    for directory in directories:
        declared = _package_manager(directory, root)
        if declared is not None:
            return declared
    return None


def _project_directory(root: Path, working_directory: str | None) -> Path | None:
    """The nearest folder with a ``package.json`` at or above the step's
    working directory, or None when that directory is not a plain path."""
    start = root
    if working_directory:
        text = working_directory.strip().replace("\\", "/").removeprefix("./")
        if not text or text.startswith(("/", "~", "$")) or ".." in text.split("/"):
            return None
        if any(char in text for char in "${}:"):
            return None
        start = root / text
    for directory in _ancestors(start, root):
        if (directory / "package.json").is_file():
            return directory
    return root


def _env_ignores_scripts(env_layers: list[Any], setting: str) -> bool | None:
    for env in reversed(env_layers):
        if not isinstance(env, dict):
            continue
        for name, value in env.items():
            if str(name).lower() == setting:
                return str(value).strip().lower() == "true"
    return None


def _any_config(
    directories: list[Path], root: Path, name: str, pattern: re.Pattern
) -> bool:
    return any(
        pattern.search(_read(directory / name, root) or "") for directory in directories
    )


def _pnpm_major(directories: list[Path], root: Path, installed: int | None) -> int | None:
    if installed is not None:
        return installed
    declared = _declared_manager(directories, root)
    return declared[1] if declared is not None and declared[0] == "pnpm" else None


def _pnpm_approvals(config: dict, major: int) -> bool:
    if config.get("dangerouslyAllowAllBuilds") is True:
        return True
    allow_builds = config.get("allowBuilds")
    if isinstance(allow_builds, dict) and any(value is True for value in allow_builds.values()):
        return True
    if major == 10:
        return bool(config.get("onlyBuiltDependencies") or config.get("onlyBuiltDependenciesFile"))
    permissions = config.get("permissions")
    return isinstance(permissions, dict) and any(
        isinstance(capabilities, dict) and capabilities.get("build") is True
        for capabilities in permissions.values()
    )


def _pnpm_workspace_config(directories: list[Path], root: Path) -> dict | None:
    for directory in directories:
        text = _read(directory / "pnpm-workspace.yaml", root)
        if text is None:
            continue
        try:
            config = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError):
            return None
        return config if isinstance(config, dict) else {}
    return {}


def _legacy_pnpm_approvals(directories: list[Path], root: Path) -> bool:
    configs = (_package_config(directory, root).get("pnpm") for directory in directories)
    return any(
        _pnpm_approvals(config, 10) for config in configs if isinstance(config, dict)
    ) or _any_config(directories, root, ".npmrc", _NPMRC_ALLOW_ALL_RE)


def _pnpm_blocks(
    directories: list[Path], root: Path, major: int | None, *, honor_ignore: bool
) -> bool:
    config = _pnpm_workspace_config(directories, root)
    if config is None:
        return False
    if honor_ignore and config.get("ignoreScripts") is True:
        return True
    if major is None or major < _PNPM_BLOCKS_FROM or _pnpm_approvals(config, major):
        return False
    return major > 10 or not _legacy_pnpm_approvals(directories, root)


def _ignores_scripts_from_config(manager: str, directories: list[Path], root: Path) -> bool:
    project = directories[0]
    ignore_settings = _NPMRC_IGNORE_RE.findall(_read(project / ".npmrc", root) or "")
    if ignore_settings and ignore_settings[-1].lower() == "true":
        return True
    if manager == "bun":
        return _bun_config_blocks(directories, root)
    if manager == "yarn":
        return _any_config(directories, root, ".yarnrc.yml", _YARNRC_YML_DISABLED_RE) or (
            _any_config([project], root, ".yarnrc", _YARNRC_IGNORE_RE)
        )
    return False


def _project_blocks(
    manager: str, project: Path, root: Path, pnpm_major: int | None, *, ignore_overridden: bool
) -> bool:
    directories = _ancestors(project, root)
    honor_ignore = manager == "bun" or not ignore_overridden
    if manager == "pnpm":
        if _pnpm_blocks(directories, root, pnpm_major, honor_ignore=honor_ignore):
            return True
        if pnpm_major is not None and pnpm_major > 10:
            return False
    return honor_ignore and _ignores_scripts_from_config(manager, directories, root)


def _script_flag(args: str) -> tuple[str, bool | None]:
    _, command = next(statements(args))
    try:
        tokens = shlex.split(command)
    except ValueError:
        return command, None
    disabled = None
    for token in tokens:
        if token == "--":
            break
        if token in {"--ignore-scripts", "--ignore-scripts=true"}:
            disabled = True
        elif token in {"--no-ignore-scripts", "--ignore-scripts=false"}:
            disabled = False
    return command, disabled


def _bun_config_blocks(directories: list[Path], root: Path) -> bool:
    for directory in directories:
        text = _read(directory / "bunfig.toml", root)
        if text is None:
            continue
        try:
            settings = tomllib.loads(text).get("install")
        except (ValueError, RecursionError):
            return False
        if isinstance(settings, dict) and "ignoreScripts" in settings:
            return settings["ignoreScripts"] is True
    return False


def _bun_approved_scripts(project: Path, root: Path) -> bool | None:
    has_dependencies = False
    for directory in _ancestors(project, root):
        package = _package_config(directory, root)
        approved = package.get("trustedDependencies")
        if isinstance(approved, list):
            return any(isinstance(name, str) and name for name in approved)
        has_dependencies |= any(
            isinstance(package.get(key), dict) and bool(package[key])
            for key in ("dependencies", "devDependencies", "optionalDependencies")
        ) or any((directory / lockfile).is_file() for lockfile in ("bun.lock", "bun.lockb"))
    # Without a project list, Bun takes its approvals from the installed
    # version and lockfile. A manifest alone cannot establish which apply.
    return None if has_dependencies else False


def _install_project(root: Path | None, directory: Any, command: str) -> Path | None:
    if root is None or _GLOBAL_RE.search(command):
        return None
    if directory is not None and not isinstance(directory, str):
        return None
    return _project_directory(root, directory)


def _env_script_policy(manager: str, pnpm_major: int | None, env_layers: list[Any]) -> bool | None:
    if manager == "yarn":
        return None
    setting = (
        "pnpm_config_ignore_scripts"
        if manager == "pnpm" and pnpm_major is not None and pnpm_major > 10
        else "npm_config_ignore_scripts"
    )
    return _env_ignores_scripts(env_layers, setting)


def runs_dependency_scripts(
    manager: str,
    args: str,
    *,
    root: Path | None,
    working_directory: Any,
    env_layers: list[Any],
    pnpm_major: int | None = None,
) -> bool | None:
    """Whether an install allows dependency scripts, or None if unresolved.

    ``pnpm_major`` is the pnpm major version the job installs, when known."""
    command, disabled = _script_flag(args)
    if disabled is True:
        return False
    project = _install_project(root, working_directory, command)
    if manager == "pnpm" and project is not None:
        pnpm_major = _pnpm_major(_ancestors(project, root), root, pnpm_major)
    if disabled is None:
        disabled = _env_script_policy(manager, pnpm_major, env_layers)
    if disabled is True:
        return False
    if project is None:
        return None if manager == "bun" else True
    if _project_blocks(
        manager, project, root, pnpm_major, ignore_overridden=disabled is False
    ):
        return False
    return _bun_approved_scripts(project, root) if manager == "bun" else True


def pnpm_setup_major(earlier_steps: list[Any]) -> int | None:
    """The pnpm major version the last earlier ``pnpm/action-setup`` step
    installs from its ``version`` input."""
    for step in reversed(earlier_steps):
        uses = step.get("uses") if isinstance(step, dict) else None
        if not isinstance(uses, str):
            continue
        if not uses.strip().lower().startswith(_PNPM_SETUP_ACTION):
            continue
        options = step.get("with")
        version = options.get("version") if isinstance(options, dict) else None
        match = _VERSION_MAJOR_RE.match(str(version)) if version is not None else None
        return int(match.group(1)) if match else None
    return None


def _local_call_re(action_folder: str) -> re.Pattern:
    return re.compile(
        r"^[ \t-]*uses[ \t]*:[ \t]*[\"']?\./"
        + re.escape(action_folder)
        + r"/?[\"']?[ \t]*(?:#.*)?$",
        re.MULTILINE,
    )


def local_action_root(path: Path) -> Path | None:
    """The repository whose checkout a composite action at ``path`` runs in,
    or None when its caller is not one of the repository's own workflows."""
    github = next((parent for parent in path.parents if parent.name == ".github"), None)
    workflows = github / "workflows" if github is not None else None
    if workflows is None or not workflows.is_dir():
        return None
    root = github.parent
    called = _local_call_re(path.parent.relative_to(root).as_posix())
    for workflow in sorted(workflows.iterdir()):
        if workflow.suffix in _WORKFLOW_SUFFIXES and called.search(
            _read(workflow, root) or ""
        ):
            return root
    return None
