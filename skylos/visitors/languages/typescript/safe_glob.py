from __future__ import annotations

import fnmatch
import glob
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAX_TYPESCRIPT_GLOB_MATCHES = 512
_MAX_GLOB_WALK_ENTRIES = 100_000
_PRUNED_RECURSIVE_DIRS = frozenset(
    {".git", "node_modules", ".pnpm", ".venv", "venv", "__pycache__", ".tox"}
)


@dataclass(frozen=True, slots=True)
class _GlobStep:
    path: str
    segment: int
    ancestors: frozenset[str]


def _matching_children(directory: str, pattern: str) -> Iterator[str]:
    if not glob.has_magic(pattern):
        candidate = os.path.join(directory, pattern)
        if os.path.lexists(candidate):
            yield candidate
        return

    try:
        with os.scandir(directory) as entries:
            names = [entry.name for entry in entries]
    except OSError:
        return
    for name in fnmatch.filter(names, pattern):
        if not name.startswith(".") or pattern.startswith("."):
            yield os.path.join(directory, name)


def _directory_step(
    child: str,
    step: _GlobStep,
    segment: int,
    root: str,
    pruned: frozenset[str],
) -> _GlobStep | None:
    if os.path.basename(child) in pruned:
        return None
    resolved = os.path.realpath(child)
    if not _contains_path(resolved, root):
        return None
    if pruned.intersection(os.path.relpath(resolved, root).split(os.sep)):
        return None
    if segment == step.segment and resolved in step.ancestors:
        return None
    return _GlobStep(child, segment, step.ancestors | {resolved})


def _glob_steps(
    step: _GlobStep,
    parts: tuple[str, ...],
    root: str,
    pruned: frozenset[str],
) -> Iterator[_GlobStep]:
    pattern = parts[step.segment]
    recursive = pattern == "**"
    next_segment = step.segment + 1
    terminal = next_segment == len(parts)
    if recursive:
        yield _GlobStep(step.path, next_segment, step.ancestors)
    for child in _matching_children(step.path, pattern):
        if terminal and not recursive:
            yield _GlobStep(child, next_segment, step.ancestors)
        elif os.path.isdir(child):
            directory = _directory_step(
                child, step, step.segment if recursive else next_segment, root, pruned
            )
            if directory is not None:
                yield directory
        elif terminal:
            yield _GlobStep(child, next_segment, step.ancestors)


def _glob_from_prefix(
    root: str,
    start: str,
    parts: tuple[str, ...],
    pruned: frozenset[str],
) -> Iterator[str]:
    if not os.path.isdir(start):
        return
    initial = _GlobStep(start, 0, frozenset({os.path.realpath(start)}))
    pending = [iter((initial,))]
    visited = set()
    while pending:
        step = next(pending[-1], None)
        if step is None:
            pending.pop()
            continue
        key = (step.path, step.segment)
        if key in visited:
            continue
        if len(visited) >= _MAX_GLOB_WALK_ENTRIES:
            return
        visited.add(key)
        if step.segment == len(parts):
            yield step.path
        else:
            pending.append(_glob_steps(step, parts, root, pruned))


def _is_inside_root(path: str, root: str) -> bool:
    return _contains_path(os.path.realpath(path), root)


def _contains_path(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _absolute_pattern(base_dir: str, pattern: str) -> str:
    if os.path.isabs(pattern):
        return os.path.normpath(pattern)
    return os.path.normpath(os.path.join(os.path.abspath(base_dir), pattern))


def _static_glob_prefix(pattern: str) -> str:
    normalized = os.path.abspath(os.path.normpath(pattern))
    drive, tail = os.path.splitdrive(normalized)
    prefix_parts: list[str] = []

    for part in tail.split(os.sep):
        if not part:
            continue
        if glob.has_magic(part):
            break
        prefix_parts.append(part)

    if drive:
        root = drive + os.sep
    elif normalized.startswith(os.sep):
        root = os.sep
    else:
        root = os.curdir

    if not prefix_parts:
        return root
    return os.path.join(root, *prefix_parts)


def resolve_bounded_base(base_dir: str, candidate: str) -> str | None:
    root = os.path.realpath(base_dir)
    resolved = _absolute_pattern(root, candidate)
    if not _is_inside_root(resolved, root):
        return None
    return os.path.normpath(resolved)


def iter_bounded_glob(
    base_dir: str,
    pattern: str,
    *,
    pruned_dirs: frozenset[str] = _PRUNED_RECURSIVE_DIRS,
) -> Iterator[str]:
    """Yield contained lexical matches, descending only along pattern prefixes."""
    root = os.path.realpath(base_dir)
    full_pattern = _absolute_pattern(root, pattern)
    start = _static_glob_prefix(full_pattern)
    if not _is_inside_root(start, root):
        return
    if start == full_pattern:
        if os.path.lexists(start):
            yield start
        return

    parts = tuple(os.path.relpath(full_pattern, start).split(os.sep))
    pruned = frozenset()
    if "**" in parts:
        named = os.path.relpath(full_pattern, root).split(os.sep)
        pruned = pruned_dirs.difference(named)
    for candidate in _glob_from_prefix(root, start, parts, pruned):
        if _is_inside_root(candidate, root):
            yield candidate


def safe_glob_paths(
    base_dir: str,
    pattern: str,
    *,
    allowed_suffixes: frozenset[str] | set[str] | None = None,
    max_matches: int = MAX_TYPESCRIPT_GLOB_MATCHES,
    preserve_lexical_paths: bool = False,
) -> list[str]:
    root = os.path.realpath(base_dir)
    matches: list[str] = []
    for candidate in iter_bounded_glob(root, pattern):
        real_path = os.path.realpath(candidate)
        if not _is_inside_root(real_path, root):
            continue
        if not os.path.isfile(real_path):
            continue
        if allowed_suffixes and Path(real_path).suffix.lower() not in allowed_suffixes:
            continue

        matches.append(candidate if preserve_lexical_paths else real_path)
        if len(matches) >= max_matches:
            break

    return matches
