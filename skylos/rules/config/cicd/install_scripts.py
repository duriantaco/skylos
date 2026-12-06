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
* npm, pnpm and yarn 1 honour ``ignore-scripts=true`` in the project's
  ``.npmrc`` and the ``npm_config_ignore_scripts`` environment variable;
  yarn 1 also ``ignore-scripts true`` in ``.yarnrc``, and yarn 2 and later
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
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import read_text_no_symlink

INSTALL_COMMAND_RE = re.compile(
    r"(?im)^[ \t]*(?P<manager>npm|pnpm|yarn|bun)[ \t]+(?:ci|install)\b(?P<args>[^\n]*)"
)
_MAX_CONFIG_BYTES = 1_000_000
_NPMRC_IGNORE_RE = re.compile(
    r"^\s*ignore-scripts\s*=\s*true\s*$", re.IGNORECASE | re.MULTILINE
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
_PNPM_ALLOW_ALL_RE = re.compile(
    r"^dangerouslyAllowAllBuilds\s*:\s*[\"']?true[\"']?\s*(?:#.*)?$", re.MULTILINE
)
_GLOBAL_RE = re.compile(r"(?:^|\s)(?:-g|--global|--location[= ]global)(?:\s|$)")
_PNPM_BLOCKS_FROM = 10
_PNPM_SETUP_ACTION = "pnpm/action-setup@"
_VERSION_MAJOR_RE = re.compile(r"\s*[v^~=>]*\s*(\d+)")
_WORKFLOW_SUFFIXES = (".yml", ".yaml")


def _read(path: Path) -> str | None:
    try:
        if not path.is_file() or path.is_symlink():
            return None
        return read_text_no_symlink(
            path, max_bytes=_MAX_CONFIG_BYTES, encoding="utf-8", errors="ignore"
        )
    except (OSError, ValueError):
        return None


def _package_manager(directory: Path) -> tuple[str, int] | None:
    text = _read(directory / "package.json")
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    value = data.get("packageManager") if isinstance(data, dict) else None
    match = re.match(r"^(npm|pnpm|yarn|bun)@(\d+)", value or "")
    return (match.group(1), int(match.group(2))) if match else None


def _ancestors(project: Path, root: Path) -> list[Path]:
    """``project`` and its parents up to ``root``."""
    found = [project]
    while project != root and root in project.parents:
        project = project.parent
        found.append(project)
    return found


def _declared_manager(directories: list[Path]) -> tuple[str, int] | None:
    for directory in directories:
        declared = _package_manager(directory)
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


def _env_ignores_scripts(env_layers: list[Any]) -> bool:
    for env in env_layers:
        if not isinstance(env, dict):
            continue
        for name, value in env.items():
            if str(name).lower() == "npm_config_ignore_scripts":
                return str(value).strip().lower() == "true"
    return False


def _any_config(directories: list[Path], name: str, pattern: re.Pattern) -> bool:
    return any(
        pattern.search(_read(directory / name) or "") for directory in directories
    )


def _pnpm_major(directories: list[Path], installed: int | None) -> int | None:
    if installed is not None:
        return installed
    declared = _declared_manager(directories)
    return declared[1] if declared is not None and declared[0] == "pnpm" else None


def _pnpm_blocks(directories: list[Path], installed: int | None) -> bool:
    major = _pnpm_major(directories, installed)
    if major is None or major < _PNPM_BLOCKS_FROM:
        return False
    if _any_config(directories, "pnpm-workspace.yaml", _PNPM_ALLOW_ALL_RE):
        return False
    return not _any_config(directories, ".npmrc", _NPMRC_ALLOW_ALL_RE)


def _project_blocks(
    manager: str, project: Path, root: Path, pnpm_major: int | None
) -> bool:
    directories = _ancestors(project, root)
    if manager == "pnpm" and _pnpm_blocks(directories, pnpm_major):
        return True
    if manager in {"npm", "pnpm", "yarn"} and _any_config(
        [project], ".npmrc", _NPMRC_IGNORE_RE
    ):
        return True
    if manager != "yarn":
        return False
    return _any_config(directories, ".yarnrc.yml", _YARNRC_YML_DISABLED_RE) or (
        _any_config([project], ".yarnrc", _YARNRC_IGNORE_RE)
    )


def runs_dependency_scripts(
    manager: str,
    args: str,
    *,
    root: Path | None,
    working_directory: Any,
    env_layers: list[Any],
    pnpm_major: int | None = None,
) -> bool:
    """Whether ``<manager> install <args>`` runs dependency lifecycle scripts.

    ``pnpm_major`` is the pnpm major version the job installs, when known."""
    if "--ignore-scripts" in re.split(r"\s#", args, maxsplit=1)[0] or manager == "bun":
        return False
    if manager != "yarn" and _env_ignores_scripts(env_layers):
        return False
    if root is None or _GLOBAL_RE.search(args):
        return True
    if working_directory is not None and not isinstance(working_directory, str):
        return True
    project = _project_directory(root, working_directory)
    return project is None or not _project_blocks(manager, project, root, pnpm_major)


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
            _read(workflow) or ""
        ):
            return root
    return None
