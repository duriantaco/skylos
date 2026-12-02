from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from skylos.core.file_discovery import find_git_root
from skylos.core.git_safety import (
    content_filter_config_overrides,
    needs_content_guard,
    read_only_git_command,
    read_only_git_environment,
    with_diff_guards,
)


_REPOSITORY_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_PREFIX",
    "GIT_INTERNAL_SUPER_PREFIX",
)


def _absolute_env_path(value: str, cwd: Path) -> Path:
    path = Path(value)
    return (path if path.is_absolute() else cwd / path).resolve()


def _git_paths(root: Path, env: dict[str, str]) -> tuple[Path, Path] | None:
    """Ask Git how this invocation resolves its repository and index."""
    try:
        result = subprocess.run(
            read_only_git_command(
                [
                    "rev-parse",
                    "--path-format=absolute",
                    "--absolute-git-dir",
                    "--git-path",
                    "index",
                ]
            ),
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(root),
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) != 2:
        return None
    return tuple(_absolute_env_path(line, root) for line in lines)


def _filter_config_overrides(
    root: Path,
    env: dict[str, str],
) -> tuple[str, ...] | None:
    """Neutralize clean/process filters selected by repository attributes.

    Delegates to :func:`skylos.core.git_safety.content_filter_config_overrides`
    so every call site shares one enumeration of configured drivers.
    """

    return content_filter_config_overrides(root, environ=env)


@dataclass(frozen=True)
class GitContext:
    """Git reads anchored to the requested worktree, including inside hooks."""

    root: Path
    env: dict[str, str]
    filter_config_overrides: tuple[str, ...] | None

    @classmethod
    def from_path(cls, path: str | Path) -> GitContext:
        original_cwd = Path.cwd()
        inherited = dict(os.environ)
        target = Path(path).resolve()
        start = target.parent if target.is_file() else target
        root = find_git_root(start)
        explicit_git_dir = None

        # Separate Git directories normally have a .git file. Also support an
        # explicitly declared worktree with no marker, but never guess its root
        # from GIT_DIR alone: in a hook Git can mistake a subdirectory for it.
        if root is None and inherited.get("GIT_WORK_TREE") and inherited.get("GIT_DIR"):
            worktree = _absolute_env_path(inherited["GIT_WORK_TREE"], original_cwd)
            if worktree.is_dir() and start.is_relative_to(worktree):
                root = worktree
                explicit_git_dir = _absolute_env_path(
                    inherited["GIT_DIR"], original_cwd
                )

        env = read_only_git_environment(inherited)
        if root is not None:
            env["GIT_WORK_TREE"] = str(root)
        if explicit_git_dir is not None:
            env["GIT_DIR"] = str(explicit_git_dir)
            if inherited.get("GIT_COMMON_DIR"):
                env["GIT_COMMON_DIR"] = str(
                    _absolute_env_path(inherited["GIT_COMMON_DIR"], original_cwd)
                )

        root = root or start
        if inherited.get("GIT_INDEX_FILE"):
            original_env = read_only_git_environment(inherited)
            for key in (*_REPOSITORY_ENV, "GIT_INDEX_FILE"):
                if inherited.get(key):
                    original_env[key] = inherited[key]
            original_paths = _git_paths(original_cwd, original_env)
            target_paths = _git_paths(root, env)
            if original_paths and target_paths and original_paths[0] == target_paths[0]:
                # Relative index paths follow Git's setup semantics, which
                # differ between repository discovery and an explicit GIT_DIR.
                env["GIT_INDEX_FILE"] = str(original_paths[1])
        return cls(
            root=root,
            env=env,
            filter_config_overrides=_filter_config_overrides(root, env),
        )

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self._run(args, text=True)

    def run_bytes(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        """Run the same guarded Git command and capture its original bytes."""
        return self._run(args, text=False)

    def _run(self, args: tuple[str, ...], *, text: bool):
        # Every subcommand carries the filter/diff-driver neutralization; only
        # content-free plumbing may still run when the repository's filters
        # cannot be inspected (status, diff, add, stash, checkout-index, log,
        # show, blame and anything unlisted are refused instead).
        safe_args = with_diff_guards(args)
        config_overrides = self.filter_config_overrides
        if config_overrides is None:
            if needs_content_guard(safe_args):
                error = "Could not safely inspect repository Git filters"
                return subprocess.CompletedProcess(
                    args=list(args),
                    returncode=2,
                    stdout="" if text else b"",
                    stderr=error if text else error.encode("ascii"),
                )
            config_overrides = ()
        return subprocess.run(
            read_only_git_command(
                safe_args,
                config_overrides=config_overrides,
            ),
            capture_output=True,
            text=text,
            # Git writes paths and file contents as UTF-8; do not decode them
            # with the locale's code page (cp950, cp1252, ...) on Windows.
            encoding="utf-8" if text else None,
            check=False,
            timeout=10,
            cwd=str(self.root),
            env=self.env,
        )

    def relative_path(self, path: str | Path) -> str | None:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        try:
            return candidate.resolve().relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return None
