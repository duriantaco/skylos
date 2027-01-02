"""Bounded source snapshots used by proofs that require project context.

An incomplete snapshot never supplies a safety proof. A scan can reuse its
validated inventory. Across scans, reuse parsed trees only for identical
source bytes and paths. Returned trees are read-only.
"""

from __future__ import annotations

import ast
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from skylos.analysis.ast_cache import in_python_ast_cache_session, run_memo

from .danger_fs.closed_world import _SKIP_DIRS

_WINDOWS_CHANGE_TIME = os.name == "nt" and sys.version_info >= (3, 12)
if _WINDOWS_CHANGE_TIME:
    from ._windows_source_stamp import matches_file_stamp

if os.name == "nt":
    from ._windows_source_stamp import watch_names as _watch_names
    from ._windows_source_stamp import watch_writes as _watch_writes
else:
    _watch_names = None
    _watch_writes = None

_MAX_FILES = 2048
_MAX_FILE_BYTES = 2_000_000
_MAX_TOTAL_BYTES = 32_000_000
_MAX_NODES = 1_000_000


def _stat_stamp(st):
    return (st.st_mode, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _path_stat(path, base):
    """Stat ``path`` under ``base`` without following links.

    On Windows, CPython 3.12 and later report the creation time as the ctime
    of a path and the change time as the ctime of an open file. A rewrite
    leaves the creation time alone, so regular files are read through a handle.
    """
    st = os.stat(path, follow_symlinks=False)
    if not _WINDOWS_CHANGE_TIME or not stat.S_ISREG(st.st_mode):
        return st
    contained = Path(path).resolve()
    contained.relative_to(base)
    fd = os.open(contained, os.O_RDONLY)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class _Snapshot:
    root: Path
    trees: dict[Path, ast.AST]
    complete: bool
    stamps: tuple[tuple[str, tuple[int, ...]], ...]
    files: tuple[tuple[str, tuple[int, ...]], ...]
    names_unchanged: Callable[[], bool] | None
    writes_unchanged: Callable[[], bool] | None

    def is_current(self) -> bool:
        for path, stamp in self.stamps:
            try:
                if (
                    _WINDOWS_CHANGE_TIME
                    and stat.S_ISREG(stamp[0])
                    and matches_file_stamp(path, stamp)
                ):
                    continue
                current = _path_stat(path, self.root)
            except (OSError, RuntimeError, ValueError):
                return False
            if _stat_stamp(current) != stamp:
                return False
        return True


def _parse_snapshot(root, inventory, limits):
    max_file_bytes, max_nodes = limits
    try:
        base = Path(root).resolve()
    except (OSError, RuntimeError, ValueError):
        return {}, False
    sources = []
    for relative, metadata in inventory:
        try:
            member = Path(relative)
            if member.is_absolute() or ".." in member.parts:
                return {}, False
            candidate = base / member
            path = candidate.resolve()
            if path != candidate:
                return {}, False
            path.relative_to(base)
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0)
            )
            fd = os.open(path, flags)
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or opened.st_size > max_file_bytes:
                    return {}, False
                if _stat_stamp(opened) != metadata:
                    return {}, False
                with os.fdopen(fd, "rb", buffering=0, closefd=False) as stream:
                    source = stream.read(max_file_bytes + 1)
                if len(source) != opened.st_size or len(source) > max_file_bytes:
                    return {}, False
                for current in (os.fstat(fd), _path_stat(path, base)):
                    if _stat_stamp(current) != metadata:
                        return {}, False
            finally:
                os.close(fd)
            sources.append((path, source))
        except (OSError, ValueError, RecursionError, RuntimeError):
            return {}, False
    return _parse_sources(tuple(sources), max_nodes)


@lru_cache(maxsize=16)
def _parse_sources(sources, max_nodes):
    # Distinct writes can share even the filesystem change timestamp. A
    # cache hit must still return the same dict for unchanged import proofs.
    trees = {}
    count = 0
    for path, source in sources:
        try:
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError, ValueError, RecursionError, RuntimeError):
            return {}, False
        count += sum(1 for _node in ast.walk(tree))
        if count > max_nodes:
            return {}, False
        trees[path] = tree
    return trees, True


def _record_child_directories(root, folder, dirs, directories):
    kept = []
    for name in sorted(dirs):
        if name in _SKIP_DIRS:
            continue
        path = folder / name
        st = path.stat(follow_symlinks=False)
        directories.append((str(path.relative_to(root)), _stat_stamp(st)))
        if not stat.S_ISDIR(st.st_mode):
            return False
        kept.append(name)
    dirs[:] = kept
    return True


def _source_budget_exceeded(file_count, file_bytes, total_bytes):
    return (
        file_count > _MAX_FILES
        or file_bytes > _MAX_FILE_BYTES
        or total_bytes > _MAX_TOTAL_BYTES
    )


def _snapshot_inventory(root: Path):
    inventory = []
    directories = []
    total = 0
    failed = []
    try:
        directories.append((".", _stat_stamp(root.stat(follow_symlinks=False))))
        for directory, dirs, files in os.walk(root, onerror=failed.append):
            folder = Path(directory)
            if not _record_child_directories(root, folder, dirs, directories):
                return tuple(directories), tuple(inventory), False
            for name in sorted(files):
                if not name.lower().endswith((".py", ".pyw", ".pyi")):
                    continue
                path = folder / name
                st = _path_stat(path, root)
                inventory.append((str(path.relative_to(root)), _stat_stamp(st)))
                total += st.st_size
                if not stat.S_ISREG(st.st_mode) or _source_budget_exceeded(
                    len(inventory), st.st_size, total
                ):
                    return tuple(directories), tuple(inventory), False
    except (OSError, RuntimeError, ValueError):
        return None
    if failed:
        return None
    return tuple(directories), tuple(inventory), True


def _build_project_source_snapshot(root: Path):
    names = writes = None
    if in_python_ast_cache_session():
        if _watch_names is not None:
            names = _watch_names(root)
        if _watch_writes is not None:
            writes = _watch_writes(root)
    inventory = _snapshot_inventory(root)
    if inventory is None:
        return None
    directories, files, complete = inventory
    trees = {}
    if complete:
        try:
            trees, complete = _parse_snapshot(
                str(root), files, (_MAX_FILE_BYTES, _MAX_NODES)
            )
        except (OSError, RecursionError):
            return None
    stamps = tuple(
        (str(root / relative), stamp) for relative, stamp in (*directories, *files)
    )
    result = _Snapshot(root, trees, complete, stamps, files, names, writes)
    if result.is_current():
        return result
    return None


def _can_reuse(snapshot):
    if not isinstance(snapshot, _Snapshot):
        return False
    if _watch_names is not None and (
        snapshot.names_unchanged is None or not snapshot.names_unchanged()
    ):
        return False
    if not snapshot.is_current():
        return False
    if _watch_writes is None or (
        snapshot.writes_unchanged is not None and snapshot.writes_unchanged()
    ):
        return True
    # A last-write notification can arrive after we read the new bytes.
    # Recheck the known files without rediscovering an unchanged directory tree.
    if not snapshot.complete:
        return False
    trees, complete = _parse_snapshot(
        str(snapshot.root), snapshot.files, (_MAX_FILE_BYTES, _MAX_NODES)
    )
    return complete and trees is snapshot.trees


def project_source_snapshot(project_root):
    """Return ``(file -> AST, complete)`` without importing project code."""
    if not project_root:
        return {}, False
    try:
        root = Path(project_root).resolve()
        exists = root.is_dir()
    except (OSError, RuntimeError, ValueError):
        return {}, False
    if not exists:
        return {}, False
    snapshot = run_memo(
        (
            "project_source_snapshot", str(root), _MAX_FILES,
            _MAX_FILE_BYTES, _MAX_TOTAL_BYTES, _MAX_NODES,
        ),
        lambda: _build_project_source_snapshot(root),
        is_current=_can_reuse,
    )
    if isinstance(snapshot, _Snapshot):
        return snapshot.trees, snapshot.complete
    return {}, False
