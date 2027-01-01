from __future__ import annotations

import fnmatch
import glob
import os
from pathlib import Path

MAX_TYPESCRIPT_GLOB_MATCHES = 512
_MAX_GLOB_WALK_ENTRIES = 100_000
_PRUNED_GLOB_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".venv",
        "venv",
        "target",
    }
)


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


def _match_path_parts(rel_parts: tuple[str, ...], pat_parts: tuple[str, ...]) -> bool:
    if not pat_parts:
        return not rel_parts
    head = pat_parts[0]
    if head == "**":
        if _match_path_parts(rel_parts, pat_parts[1:]):
            return True
        if rel_parts:
            return _match_path_parts(rel_parts[1:], pat_parts)
        return False
    if not rel_parts:
        return False
    if not fnmatch.fnmatchcase(rel_parts[0], head):
        return False
    return _match_path_parts(rel_parts[1:], pat_parts[1:])


def _iter_pruned_glob(full_pattern: str, search_base: str):
    if not glob.has_magic(full_pattern):
        if os.path.exists(full_pattern):
            yield full_pattern
        return

    rel_pattern = os.path.relpath(full_pattern, search_base)
    pat_parts = tuple(
        part for part in rel_pattern.replace("\\", "/").split("/") if part and part != "."
    )
    if not pat_parts:
        return

    explicit_segments = {part for part in pat_parts if not glob.has_magic(part)}
    skip_dirs = _PRUNED_GLOB_DIRS - explicit_segments

    if "**" not in pat_parts:
        # Bounded depth walk; avoids os.walk traversal outside matched depth.
        current_dirs = [search_base]
        for part in pat_parts[:-1]:
            next_dirs = []
            for directory in current_dirs:
                if not glob.has_magic(part):
                    child = os.path.join(directory, part)
                    if os.path.isdir(child) and not os.path.islink(child):
                        next_dirs.append(child)
                    continue
                try:
                    entries = os.scandir(directory)
                except OSError:
                    continue
                with entries:
                    for entry in entries:
                        if entry.name in skip_dirs:
                            continue
                        if not fnmatch.fnmatchcase(entry.name, part):
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                next_dirs.append(entry.path)
                        except OSError:
                            continue
            current_dirs = next_dirs
            if not current_dirs:
                return
        leaf_pattern = pat_parts[-1]
        for directory in current_dirs:
            if not glob.has_magic(leaf_pattern):
                candidate = os.path.join(directory, leaf_pattern)
                if os.path.exists(candidate):
                    yield candidate
                continue
            try:
                entries = os.scandir(directory)
            except OSError:
                continue
            with entries:
                for entry in entries:
                    if fnmatch.fnmatchcase(entry.name, leaf_pattern):
                        yield entry.path
        return

    if not os.path.isdir(search_base):
        return

    walked = 0
    for dirpath, dirnames, filenames in os.walk(search_base):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in skip_dirs and not os.path.islink(os.path.join(dirpath, d))
        ]
        rel_dir = os.path.relpath(dirpath, search_base)
        dir_parts = () if rel_dir == "." else tuple(rel_dir.replace("\\", "/").split("/"))
        for filename in filenames:
            walked += 1
            if walked > _MAX_GLOB_WALK_ENTRIES:
                return
            if _match_path_parts((*dir_parts, filename), pat_parts):
                yield os.path.join(dirpath, filename)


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
    for candidate in _iter_pruned_glob(full_pattern, search_base):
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
