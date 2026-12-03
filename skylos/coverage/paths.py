"""Normalize coverage report paths to repository-relative POSIX paths."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path, PurePosixPath, PureWindowsPath

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS

_MAX_INDEX_FILES = 50_000


def _posix(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def read_go_module(project_root: Path) -> str | None:
    """Read the declared Go module path from go.mod if present."""
    go_mod = project_root / "go.mod"
    if not go_mod.is_file() or go_mod.is_symlink():
        return None
    try:
        lines = go_mod.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("module "):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            return parts[1].strip("\"'")
    return None


def _register_file_suffixes(index: dict[str, str | None], rel: str) -> None:
    parts = PurePosixPath(rel).parts
    for start in range(len(parts)):
        suffix = "/".join(parts[start:])
        if suffix not in index:
            index[suffix] = rel
        elif index[suffix] != rel:
            index[suffix] = None


def build_suffix_index(project_root: Path) -> dict[str, str | None]:
    """Map unique path suffixes to repo-relative POSIX paths (None if ambiguous)."""
    index: dict[str, str | None] = {}
    root = project_root.resolve()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in DEFAULT_EXCLUDE_FOLDERS and not d.endswith(".egg-info")
        ]
        for filename in filenames:
            count += 1
            if count > _MAX_INDEX_FILES:
                # A partial index cannot establish that a suffix is unique.
                return {}
            candidate = Path(dirpath) / filename
            if candidate.is_symlink():
                continue
            rel = candidate.relative_to(root).as_posix()
            _register_file_suffixes(index, rel)
    return index


def _try_under_root(candidate: Path, root: Path) -> str | None:
    try:
        resolved = candidate.resolve(strict=True)
        if resolved.is_relative_to(root) and resolved.is_file():
            return resolved.relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def _match_suffix(
    path: PurePosixPath, suffix_index: dict[str, str | None], *, min_parts: int = 1
) -> str | None:
    parts = path.parts[1:] if path.is_absolute() else path.parts
    for start in range(len(parts) - min_parts + 1):
        suffix = "/".join(parts[start:])
        if suffix in suffix_index:
            return suffix_index[suffix]
    return None


class RepoPathResolver:
    """Resolve raw paths from coverage reports to repo-relative POSIX paths."""

    def __init__(self, project_root: Path, *, report_root: Path | None = None) -> None:
        self.root = project_root.resolve()
        self.report_root = (report_root or self.root).resolve()
        self.go_module = read_go_module(self.report_root)
        self.repo_go_module = (
            self.go_module
            if self.report_root == self.root
            else read_go_module(self.root)
        )
        self._suffix_index: dict[str, str | None] | None = None
        self._resolved: dict[tuple[str, tuple[str, ...]], str | None] = {}

    @property
    def suffix_index(self) -> dict[str, str | None]:
        if self._suffix_index is None:
            self._suffix_index = build_suffix_index(self.root)
        return self._suffix_index

    def resolve(
        self, raw_path: str, *, source_roots: tuple[str, ...] = ()
    ) -> str | None:
        key = (raw_path, source_roots)
        if key not in self._resolved:
            self._resolved[key] = self._resolve(raw_path, source_roots)
        return self._resolved[key]

    def _module_path(self, cleaned: str) -> str | None:
        for folder, module in (
            (self.report_root, self.go_module),
            (self.root, self.repo_go_module),
        ):
            if module and cleaned.startswith(module + "/"):
                relative = cleaned[len(module) + 1 :]
                if resolved := _try_under_root(folder / relative, self.root):
                    return resolved
        return None

    def _source_root_matches(
        self, path: PurePosixPath, source_roots: tuple[str, ...]
    ) -> set[str]:
        rooted_paths = [PurePosixPath(_posix(source)) / path for source in source_roots]
        for folder in dict.fromkeys((self.report_root, self.root)):
            matches = {
                match
                for candidate in rooted_paths
                if (match := _try_under_root(folder / candidate, self.root))
            }
            if matches:
                return matches

        # Runner source roots can disambiguate a file whose basename is shared.
        return {
            match
            for candidate in rooted_paths
            if len(candidate.parts) > len(path.parts)
            and (
                match := _match_suffix(
                    candidate, self.suffix_index, min_parts=len(path.parts) + 1
                )
            )
        }

    def _resolve(self, raw_path: str, source_roots: tuple[str, ...]) -> str | None:
        path = PurePosixPath(_posix(raw_path))
        if not path.parts:
            return None
        if resolved := self._module_path(path.as_posix()):
            return resolved
        absolute = Path(path)
        if absolute.is_absolute() and (
            resolved := _try_under_root(absolute, self.root)
        ):
            return resolved
        if path.is_absolute() or PureWindowsPath(raw_path).is_absolute():
            return self._resolve_suffix(path)
        return self._resolve_relative(path, source_roots)

    def _resolve_relative(
        self, path: PurePosixPath, source_roots: tuple[str, ...]
    ) -> str | None:
        if source_roots and (matches := self._source_root_matches(path, source_roots)):
            return next(iter(matches)) if len(matches) == 1 else None
        for folder in dict.fromkeys((self.report_root, self.root)):
            if resolved := _try_under_root(folder / path, self.root):
                return resolved
        return self._resolve_suffix(path)

    def _resolve_suffix(self, path: PurePosixPath) -> str | None:
        return (
            _match_suffix(path, self.suffix_index) if ".." not in path.parts else None
        )


def is_coverage_excluded(rel_path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    """Match a repo-relative POSIX path against coverage exclusion globs."""
    if not patterns:
        return False
    normalized = _posix(rel_path)
    parts = PurePosixPath(normalized).parts
    return any(
        _glob_matches(normalized, parts, cleaned)
        for raw_pattern in patterns
        if (cleaned := _posix(raw_pattern))
    )


def _glob_matches(normalized: str, parts: tuple[str, ...], pattern: str) -> bool:
    if fnmatch.fnmatch(normalized, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatch(normalized, pattern[3:]):
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-3].lstrip("*/")
        if prefix and (normalized == prefix or normalized.startswith(prefix + "/")):
            return True
    return "/" not in pattern and any(fnmatch.fnmatch(part, pattern) for part in parts)
