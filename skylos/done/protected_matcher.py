"""Indexed matcher for Done protected paths and literal manifest entries."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

_SOURCE_INLINE = "protected_paths"
_SOURCE_MANIFEST = "protected_paths_file"
_DEFAULT_SKYLOS_DIR = ".skylos/"
_GLOB_CHARS = frozenset("*?[")


def is_glob_pattern(pattern: str) -> bool:
    return not pattern.endswith("/") and any(ch in _GLOB_CHARS for ch in pattern)


def _prefer_earlier(
    best: tuple[int, str] | None, index: int | None, pattern: str
) -> tuple[int, str] | None:
    if index is None:
        return best
    if best is None or index < best[0]:
        return index, pattern
    return best


@dataclass(frozen=True)
class ProtectedPathMatcher:
    inline_exact: Mapping[str, int] = field(default_factory=dict)
    inline_dir: Mapping[str, int] = field(default_factory=dict)
    inline_globs: tuple[tuple[int, str, Callable[[str], object]], ...] = ()
    manifest_exact: frozenset[str] = frozenset()
    manifest_dir: frozenset[str] = frozenset()

    def match(
        self, path: str, *, skip_default_skylos_dir: bool = False
    ) -> tuple[str, str] | None:
        """Return ``(pattern, source)`` for the first protected rule matching ``path``."""
        if not path:
            return None
        inline = self._match_inline(path, skip_default_skylos_dir)
        if inline is not None:
            return inline, _SOURCE_INLINE
        manifest = self._match_manifest(path, skip_default_skylos_dir)
        if manifest is not None:
            return manifest, _SOURCE_MANIFEST
        return None

    def match_pattern(
        self, path: str, *, skip_default_skylos_dir: bool = False
    ) -> str | None:
        hit = self.match(path, skip_default_skylos_dir=skip_default_skylos_dir)
        return None if hit is None else hit[0]

    def _dir_index(self, prefix: str, skip_default_skylos_dir: bool) -> int | None:
        if skip_default_skylos_dir and prefix == _DEFAULT_SKYLOS_DIR:
            return None
        return self.inline_dir.get(prefix)

    def _match_inline_prefixes(
        self, path: str, skip_default_skylos_dir: bool
    ) -> tuple[int, str] | None:
        best = _prefer_earlier(None, self.inline_exact.get(path), path)
        if path.endswith("/"):
            best = _prefer_earlier(
                best, self._dir_index(path, skip_default_skylos_dir), path
            )
        pos = path.find("/")
        while pos != -1:
            prefix_dir = path[: pos + 1]
            best = _prefer_earlier(
                best, self._dir_index(prefix_dir, skip_default_skylos_dir), prefix_dir
            )
            prefix_name = path[:pos]
            best = _prefer_earlier(
                best, self.inline_exact.get(prefix_name), prefix_name
            )
            pos = path.find("/", pos + 1)
        return best

    def _match_inline(self, path: str, skip_default_skylos_dir: bool) -> str | None:
        best = self._match_inline_prefixes(path, skip_default_skylos_dir)
        best_index = None if best is None else best[0]
        for index, pattern, regex_match in self.inline_globs:
            if best_index is not None and index >= best_index:
                break
            if regex_match(path) is not None:
                return pattern
        return None if best is None else best[1]

    def _manifest_dir_hit(self, prefix: str, skip_default_skylos_dir: bool) -> bool:
        if skip_default_skylos_dir and prefix == _DEFAULT_SKYLOS_DIR:
            return False
        return prefix in self.manifest_dir

    def _match_manifest_ancestors(
        self, path: str, skip_default_skylos_dir: bool
    ) -> str | None:
        pos = path.find("/")
        while pos != -1:
            prefix_dir = path[: pos + 1]
            if self._manifest_dir_hit(prefix_dir, skip_default_skylos_dir):
                return prefix_dir
            prefix_name = path[:pos]
            if prefix_name in self.manifest_exact:
                return prefix_name
            pos = path.find("/", pos + 1)
        return None

    def _match_manifest(self, path: str, skip_default_skylos_dir: bool) -> str | None:
        if not self.manifest_exact and not self.manifest_dir:
            return None
        if path in self.manifest_exact:
            return path
        if path.endswith("/") and self._manifest_dir_hit(path, skip_default_skylos_dir):
            return path
        return self._match_manifest_ancestors(path, skip_default_skylos_dir)


def build_matcher(
    inline_patterns: tuple[str, ...],
    manifest_exact: frozenset[str] = frozenset(),
    manifest_dir: frozenset[str] = frozenset(),
) -> ProtectedPathMatcher:
    inline_exact: dict[str, int] = {}
    inline_dir: dict[str, int] = {}
    inline_globs: list[tuple[int, str, Callable[[str], object]]] = []
    for index, pattern in enumerate(inline_patterns):
        if pattern.endswith("/"):
            inline_dir.setdefault(pattern, index)
        elif any(ch in _GLOB_CHARS for ch in pattern):
            inline_globs.append(
                (index, pattern, re.compile(fnmatch.translate(pattern)).match)
            )
        else:
            inline_exact.setdefault(pattern, index)
    return ProtectedPathMatcher(
        inline_exact=inline_exact,
        inline_dir=inline_dir,
        inline_globs=tuple(inline_globs),
        manifest_exact=manifest_exact,
        manifest_dir=manifest_dir,
    )
