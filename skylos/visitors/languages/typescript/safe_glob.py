from __future__ import annotations

import fnmatch
import glob
import os
from pathlib import Path

MAX_TYPESCRIPT_GLOB_MATCHES = 512
_PRUNED_RECURSIVE_DIRS = frozenset(
    {".git", "node_modules", ".pnpm", ".venv", "venv", "__pycache__", ".tox"}
)


def _match_segments(path_parts: tuple[str, ...], pattern_parts: tuple[str, ...]) -> bool:
    memo: dict[tuple[int, int], bool] = {}

    def match(pi: int, gi: int) -> bool:
        key = (pi, gi)
        if key in memo:
            return memo[key]
        if gi == len(pattern_parts):
            res = pi == len(path_parts)
        elif pattern_parts[gi] == "**":
            res = match(pi, gi + 1) or (pi < len(path_parts) and match(pi + 1, gi))
        elif pi < len(path_parts) and fnmatch.fnmatchcase(
            path_parts[pi], pattern_parts[gi]
        ):
            res = match(pi + 1, gi + 1)
        else:
            res = False
        memo[key] = res
        return res

    return match(0, 0)


def _iter_pruned_glob(search_base: str, full_pattern: str):
    if "**" not in full_pattern:
        yield from glob.iglob(full_pattern, recursive=False)
        return
    if not os.path.isdir(search_base):
        return
    rel_pattern = os.path.relpath(full_pattern, search_base).replace("\\", "/")
    pattern_parts = tuple(p for p in rel_pattern.split("/") if p and p != ".")
    pruned = _PRUNED_RECURSIVE_DIRS - set(pattern_parts)
    for dirpath, dirnames, filenames in os.walk(search_base, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in pruned]
        rel_dir = os.path.relpath(dirpath, search_base)
        dir_parts = () if rel_dir == "." else tuple(rel_dir.replace("\\", "/").split("/"))
        for filename in filenames:
            if _match_segments((*dir_parts, filename), pattern_parts):
                yield os.path.join(dirpath, filename)


def _is_inside_root(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(path), root]) == root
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


def safe_glob_paths(
    base_dir: str,
    pattern: str,
    *,
    allowed_suffixes: frozenset[str] | set[str] | None = None,
    max_matches: int = MAX_TYPESCRIPT_GLOB_MATCHES,
    preserve_lexical_paths: bool = False,
) -> list[str]:
    root = os.path.realpath(base_dir)
    full_pattern = _absolute_pattern(root, pattern)
    search_base = _static_glob_prefix(full_pattern)

    if not _is_inside_root(search_base, root):
        return []

    matches: list[str] = []
    for candidate in _iter_pruned_glob(search_base, full_pattern):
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
