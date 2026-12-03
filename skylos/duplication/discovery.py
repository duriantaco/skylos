"""Discover and read source files in the duplication scan scope."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.core.file_discovery import (
    exclusion_matcher,
    find_git_root,
    list_git_visible_files,
)
from skylos.core.git_safety import read_only_git_command, read_only_git_environment
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.core.source_encoding import (
    ECMASCRIPT_SOURCE_SUFFIXES,
    read_ecmascript_source_no_symlink,
)
from skylos.core.test_paths import is_test_code_path
from skylos.coverage.source import CoverageScope
from skylos.duplication.models import TokenizedFile
from skylos.duplication.tokenizer import language_family_for_path, tokenize_source

if TYPE_CHECKING:
    from skylos.duplication.evaluate import DuplicationOptions

_MAX_SOURCE_BYTES = 2_000_000
_MAX_SCAN_FILES = 25_000


@dataclass(frozen=True)
class DiscoveryOptions:
    exclude_folders: tuple[str, ...] = tuple(sorted(DEFAULT_EXCLUDE_FOLDERS))
    include_folders: tuple[str, ...] = ()


class SourceScope:
    def __init__(self, scope: CoverageScope, options: DiscoveryOptions) -> None:
        self.scope = scope
        self.roots = tuple(dict.fromkeys((scope.report_root, scope.root)))
        self.test_roots = tuple(
            dict.fromkeys((*self.roots, *(p for p in scope.scan_paths if p.is_dir())))
        )
        self._includes = tuple(
            exclusion_matcher(root, options.include_folders) for root in self.roots
        )
        self._excludes = tuple(
            exclusion_matcher(root, options.exclude_folders) for root in self.roots
        )
        self._has_includes = bool(options.include_folders)

    def forced(self, path: Path) -> bool:
        return any(match(path) for match in self._includes)

    def excludes(self, path: Path) -> bool:
        rel = path.relative_to(self.scope.root).as_posix()
        return self.scope.excludes(rel) or self._globally_excluded(path)

    def _globally_excluded(self, path: Path) -> bool:
        return not self.forced(path) and any(match(path) for match in self._excludes)

    def is_test(self, path: Path) -> bool:
        return any(is_test_code_path(path, root) for root in self.test_roots)

    def descends(self, path: Path) -> bool:
        return path.name != ".git" and (
            self._has_includes or not self._globally_excluded(path)
        )


def _git_ignored(path: Path, git_root: Path) -> bool:
    relative = path.relative_to(git_root).as_posix()
    try:
        result = subprocess.run(
            read_only_git_command(
                ["-C", str(git_root), "check-ignore", "--quiet", "--", f"./{relative}"]
            ),
            capture_output=True,
            check=False,
            env=read_only_git_environment(),
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _has_visible_sources(path: Path, visible: set[Path], scope: SourceScope) -> bool:
    return any(
        candidate.is_relative_to(path)
        and language_family_for_path(candidate.name) is not None
        and not scope.excludes(candidate)
        for candidate in visible
    )


def _enumeration_error(
    err: OSError,
    target: Path,
    source_scope: SourceScope,
    git_root: Path | None,
    visible: set[Path] | None,
) -> str | None:
    path = Path(err.filename) if err.filename else target
    if source_scope.excludes(path):
        return None
    if (
        git_root is not None
        and visible is not None
        and not source_scope.forced(path)
        and not _has_visible_sources(path, visible, source_scope)
        and _git_ignored(path, git_root)
    ):
        return None
    name = path.relative_to(source_scope.scope.root).as_posix()
    return f"Could not enumerate source directory for duplication analysis: {name}"


def _walk_directory(
    target: Path, source_scope: SourceScope, errors: list[str]
) -> Iterator[Path]:
    git_root = find_git_root(target)
    visible = None
    if git_root is not None:
        git_paths = list_git_visible_files(target)
        if git_paths is None:
            name = target.relative_to(source_scope.scope.root).as_posix()
            errors.append(
                f"Could not list Git-visible sources for duplication analysis: {name}"
            )
            return
        visible = set(git_paths)

    def onerror(err: OSError) -> None:
        message = _enumeration_error(err, target, source_scope, git_root, visible)
        if message is not None:
            errors.append(message)

    for dirpath, dirnames, filenames in os.walk(target, onerror=onerror):
        base = Path(dirpath)
        dirnames[:] = sorted(
            name for name in dirnames if source_scope.descends(base / name)
        )
        for filename in sorted(filenames):
            path = base / filename
            if visible is None or path in visible or source_scope.forced(path):
                yield path


def _iter_paths(source_scope: SourceScope, errors: list[str]) -> Iterator[Path]:
    for target in source_scope.scope.scan_paths:
        if target.is_file():
            yield target
        else:
            yield from _walk_directory(target, source_scope, errors)


def _read_source(root: Path, rel: str) -> str | None:
    try:
        if Path(rel).suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
            return read_ecmascript_source_no_symlink(
                rel, project_root=root, max_bytes=_MAX_SOURCE_BYTES
            )
        return read_project_text_no_symlink(root, rel, max_bytes=_MAX_SOURCE_BYTES)
    except (OSError, UnicodeError):
        return None


def _eligible_paths(
    source_scope: SourceScope, errors: list[str]
) -> Iterator[tuple[Path, str]]:
    seen: set[Path] = set()
    for path in _iter_paths(source_scope, errors):
        if (
            path in seen
            or path.is_symlink()
            or language_family_for_path(path.name) is None
        ):
            continue
        seen.add(path)
        yield path, path.relative_to(source_scope.scope.root).as_posix()


def collect_tokenized_files(
    scope: CoverageScope, options: DuplicationOptions
) -> tuple[list[TokenizedFile], int, list[str], list[str]]:
    files: list[TokenizedFile] = []
    excluded = 0
    eligible = 0
    unreadable: list[str] = []
    errors: list[str] = []
    source_scope = SourceScope(scope, options.discovery)

    for path, rel in _eligible_paths(source_scope, errors):
        if source_scope.excludes(path) or (
            not options.include_tests and source_scope.is_test(path)
        ):
            excluded += 1
            continue
        if eligible >= _MAX_SCAN_FILES:
            errors.append(
                f"Duplication analysis exceeds the {_MAX_SCAN_FILES:,}-source-file limit"
            )
            break
        eligible += 1
        source = _read_source(scope.root, rel)
        if source is None:
            unreadable.append(rel)
            continue
        tokenized = tokenize_source(
            rel,
            source,
            ignore_identifiers=options.ignore_identifiers,
            ignore_literals=options.ignore_literals,
        )
        if tokenized is not None:
            files.append(tokenized)
    return files, excluded, unreadable, errors
