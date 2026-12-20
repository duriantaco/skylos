"""Config, tsconfig inheritance, and HTML script lookup for TS/JS module scope."""

from __future__ import annotations

import json
import os
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .tsconfig_scope import (
    _CACHE_MAX_SIZE,
    _MAX_EXTENDS_DEPTH,
    _MAX_EXTENDS_FILES,
    _MAX_TSCONFIG_BYTES,
    _StatKey,
    _TsConfigResolver,
    _TsConfigWalkState,
    _bounded_put,
    _stat_key,
)

_TSCONFIG_NAMES = ("tsconfig.json", "jsconfig.json")
_HTML_SUFFIXES = frozenset({".html", ".htm"})
_SKIP_HTML_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".next",
        ".nuxt",
        ".skylos",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
    }
)
_CLASSIC_JS_MIME_TYPES = frozenset(
    {
        "",
        "application/ecmascript",
        "application/javascript",
        "application/x-ecmascript",
        "application/x-javascript",
        "text/ecmascript",
        "text/javascript",
        "text/javascript1.0",
        "text/javascript1.1",
        "text/javascript1.2",
        "text/javascript1.3",
        "text/javascript1.4",
        "text/javascript1.5",
        "text/jscript",
        "text/livescript",
        "text/x-ecmascript",
        "text/x-javascript",
    }
)

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_SCRIPT_OPEN_RE = re.compile(r"<script\b(?P<attrs>[^>]*)>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(
    r"""(?:^|[\s/]+)(?P<name>[^\s=/>"']+)(?:\s*=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s>]+)))?""",
    re.IGNORECASE,
)
_EXTERNAL_URL_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//)")

_MAX_HTML_ANCESTORS = 8
_MAX_HTML_FILES = 64
_MAX_HTML_BYTES = 2_000_000
_SMALL_DIR_WATCH_LIMIT = 16
_MAX_SEEN_QUERIES = 16_384

_HtmlTargetEntry = tuple[
    tuple[str, ...],
    tuple[_StatKey | None, ...],
    frozenset[str],
    tuple[tuple[str, _StatKey | None], ...],
]


@dataclass
class _RootHtmlEntry:
    html_files: tuple[str, ...]
    html_stats: tuple[_StatKey | None, ...]
    targets: frozenset[str]
    dir_stats: tuple[tuple[str, _StatKey | None], ...]
    dir_stat_map: dict[str, _StatKey | None] = field(default_factory=dict)
    seen_queries: set[str] = field(default_factory=set)
    verified_generation: int = -1


_HTML_SNAPSHOT_LOCK = threading.Lock()
_HTML_SNAPSHOT_PIN_DEPTH = 0
_HTML_SNAPSHOT_GENERATION = 0

_package_type_cache: dict[_StatKey, str] = {}


@contextmanager
def pin_html_index_snapshot():
    from .workspace_extends import pin_workspace_extends_snapshot

    global _HTML_SNAPSHOT_PIN_DEPTH, _HTML_SNAPSHOT_GENERATION
    with _HTML_SNAPSHOT_LOCK:
        if _HTML_SNAPSHOT_PIN_DEPTH == 0:
            _HTML_SNAPSHOT_GENERATION += 1
        _HTML_SNAPSHOT_PIN_DEPTH += 1
    with pin_workspace_extends_snapshot():
        try:
            yield
        finally:
            with _HTML_SNAPSHOT_LOCK:
                _HTML_SNAPSHOT_PIN_DEPTH = max(0, _HTML_SNAPSHOT_PIN_DEPTH - 1)


def invalidate_html_index_root(root: str | Path) -> None:
    from .workspace_extends import invalidate_workspace_extends_root

    global _HTML_SNAPSHOT_GENERATION
    real_root = os.path.realpath(str(root))
    with _HTML_SNAPSHOT_LOCK:
        _HTML_SNAPSHOT_GENERATION += 1
        stale_keys = [
            key
            for key in _HtmlClassicScriptIndex._root_html_cache
            if key[0] == real_root
            or _HtmlClassicScriptIndex._is_within(key[0], real_root)
        ]
        for key in stale_keys:
            _HtmlClassicScriptIndex._root_html_cache.pop(key, None)
    invalidate_workspace_extends_root(real_root)


def _nearest_file(directory: str, filenames: tuple[str, ...]) -> str | None:
    current = os.path.abspath(directory)
    while True:
        for filename in filenames:
            candidate = os.path.join(current, filename)
            if os.path.isfile(candidate):
                return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _package_type(pkg_path: str | None) -> str:
    if not pkg_path:
        return ""
    stat_key = _stat_key(pkg_path)
    if stat_key is None:
        return ""
    cached = _package_type_cache.get(stat_key)
    if cached is not None:
        return cached
    try:
        data = json.loads(Path(stat_key[0]).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return ""
    raw = data.get("type") if isinstance(data, dict) else None
    pkg_type = raw.strip().lower() if isinstance(raw, str) else ""
    _bounded_put(_package_type_cache, stat_key, pkg_type)
    return pkg_type


class _HtmlClassicScriptIndex:
    """Detect whether a file is loaded via a classic HTML ``<script src>``."""

    _dir_cache: dict[_StatKey, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    _targets_cache: dict[tuple[_StatKey, str | None], frozenset[str]] = {}
    _dir_targets_cache: dict[tuple[_StatKey, str | None], _HtmlTargetEntry] = {}
    _root_html_cache: dict[_StatKey, _RootHtmlEntry] = {}

    @staticmethod
    def _classify_entry(
        entry: os.DirEntry[str], html_files: list[str], child_dirs: list[str]
    ) -> None:
        if entry.is_symlink():
            return
        if (
            entry.is_file(follow_symlinks=False)
            and Path(entry.name).suffix.lower() in _HTML_SUFFIXES
        ):
            html_files.append(entry.path)
        elif (
            entry.is_dir(follow_symlinks=False)
            and not entry.name.startswith(".")
            and entry.name not in _SKIP_HTML_DIRS
        ):
            child_dirs.append(entry.path)

    @classmethod
    def _scan_dir(
        cls, directory: str, *, stat_key: _StatKey | None = None
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        resolved_stat = stat_key if stat_key is not None else _stat_key(directory)
        if resolved_stat is None:
            return (), ()
        cached = cls._dir_cache.get(resolved_stat)
        if cached is not None:
            return cached
        html_files: list[str] = []
        child_dirs: list[str] = []
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    cls._classify_entry(entry, html_files, child_dirs)
        except OSError:
            return (), ()
        result = (tuple(sorted(html_files)), tuple(sorted(child_dirs)))
        _bounded_put(cls._dir_cache, resolved_stat, result)
        return result

    @staticmethod
    def _is_within(path: str, ancestor: str) -> bool:
        try:
            return os.path.commonpath([path, ancestor]) == ancestor
        except ValueError:
            return False

    @staticmethod
    def _html_files_fresh(
        html_files: tuple[str, ...], html_stats: tuple[_StatKey | None, ...]
    ) -> bool:
        return all(_stat_key(h) == st for h, st in zip(html_files, html_stats))

    @staticmethod
    def _dirs_fresh(dir_stats: tuple[tuple[str, _StatKey | None], ...]) -> bool:
        return all(_stat_key(d) == st for d, st in dir_stats)

    @classmethod
    def _html_entry_fresh(cls, entry: _HtmlTargetEntry) -> bool:
        html_files, html_stats, _targets, dir_stats = entry
        return cls._dirs_fresh(dir_stats) and cls._html_files_fresh(html_files, html_stats)

    @classmethod
    def _build_html_entry(
        cls,
        html_files: tuple[str, ...],
        root_dir: str | None,
        watched_dirs: tuple[str, ...] = (),
    ) -> _HtmlTargetEntry:
        html_stats = tuple(_stat_key(h) for h in html_files)
        dir_stats = tuple((d, _stat_key(d)) for d in watched_dirs)
        targets: set[str] = set()
        for html_path in html_files:
            targets.update(cls._extract_classic_targets(html_path, root_dir))
        return html_files, html_stats, frozenset(targets), dir_stats

    @classmethod
    def _dir_html_entry(
        cls,
        directory: str,
        real_root: str | None,
        *,
        dir_stat: _StatKey | None = None,
    ) -> _HtmlTargetEntry:
        resolved_stat = dir_stat if dir_stat is not None else _stat_key(directory)
        if resolved_stat is None:
            return (), (), frozenset(), ()
        cache_key = (resolved_stat, real_root)
        cached = cls._dir_targets_cache.get(cache_key)
        if cached is not None and cls._html_entry_fresh(cached):
            return cached
        html_files, _ = cls._scan_dir(directory, stat_key=resolved_stat)
        entry = cls._build_html_entry(html_files[:_MAX_HTML_FILES], real_root)
        _bounded_put(cls._dir_targets_cache, cache_key, entry)
        return entry

    @staticmethod
    def _record_query(entry: _RootHtmlEntry, query_path: str | None) -> None:
        if query_path is not None and len(entry.seen_queries) < _MAX_SEEN_QUERIES:
            entry.seen_queries.add(query_path)

    @classmethod
    def _is_pinned_entry_fresh(
        cls, entry: _RootHtmlEntry, query_path: str | None, gen: int
    ) -> bool:
        with _HTML_SNAPSHOT_LOCK:
            if entry.verified_generation == gen:
                cls._record_query(entry, query_path)
                return True
        if not cls._html_files_fresh(entry.html_files, entry.html_stats):
            return False
        if not cls._dirs_fresh(entry.dir_stats):
            return False
        with _HTML_SNAPSHOT_LOCK:
            entry.verified_generation = gen
            entry.seen_queries.clear()
            cls._record_query(entry, query_path)
        return True

    @classmethod
    def _query_ancestors_fresh(
        cls,
        entry: _RootHtmlEntry,
        query_path: str | None,
        checked_dir_stats: tuple[tuple[str, _StatKey | None], ...],
    ) -> bool:
        if checked_dir_stats:
            for ancestor, cur_stat in checked_dir_stats:
                if ancestor in entry.dir_stat_map and entry.dir_stat_map[ancestor] != cur_stat:
                    return False
            return True
        if not query_path or not entry.dir_stat_map:
            return True
        curr = os.path.dirname(os.path.realpath(query_path))
        for _ in range(_MAX_HTML_ANCESTORS):
            if curr in entry.dir_stat_map:
                return _stat_key(curr) == entry.dir_stat_map[curr]
            parent = os.path.dirname(curr)
            if parent == curr:
                break
            curr = parent
        return True

    @classmethod
    def _is_unpinned_entry_fresh(
        cls,
        entry: _RootHtmlEntry,
        query_path: str | None,
        checked_dir_stats: tuple[tuple[str, _StatKey | None], ...] = (),
    ) -> bool:
        if not cls._html_files_fresh(entry.html_files, entry.html_stats):
            return False
        if not cls._query_ancestors_fresh(entry, query_path, checked_dir_stats):
            return False
        with _HTML_SNAPSHOT_LOCK:
            must_check_dirs = (
                len(entry.dir_stats) <= _SMALL_DIR_WATCH_LIMIT
                or query_path is None
                or query_path in entry.seen_queries
            )
            if not must_check_dirs:
                cls._record_query(entry, query_path)
                return True
        if not cls._dirs_fresh(entry.dir_stats):
            return False
        with _HTML_SNAPSHOT_LOCK:
            entry.seen_queries.clear()
            cls._record_query(entry, query_path)
        return True

    @classmethod
    def _is_root_entry_fresh(
        cls,
        entry: _RootHtmlEntry,
        query_path: str | None,
        checked_dir_stats: tuple[tuple[str, _StatKey | None], ...] = (),
    ) -> bool:
        with _HTML_SNAPSHOT_LOCK:
            pinned = _HTML_SNAPSHOT_PIN_DEPTH > 0
            gen = _HTML_SNAPSHOT_GENERATION
        if pinned:
            return cls._is_pinned_entry_fresh(entry, query_path, gen)
        return cls._is_unpinned_entry_fresh(entry, query_path, checked_dir_stats)

    @classmethod
    def _collect_root_html_and_dirs(
        cls, real_root: str, root_stat: _StatKey
    ) -> tuple[tuple[str, ...], tuple[tuple[str, _StatKey | None], ...]]:
        root_html, subdirs = cls._scan_dir(real_root, stat_key=root_stat)
        found: list[str] = list(root_html[:_MAX_HTML_FILES])
        dir_stats: list[tuple[str, _StatKey | None]] = []
        seen_dirs = {real_root}
        for subdir in subdirs:
            real_sub = os.path.realpath(subdir)
            if real_sub in seen_dirs:
                continue
            seen_dirs.add(real_sub)
            sub_stat = _stat_key(real_sub)
            dir_stats.append((real_sub, sub_stat))
            if sub_stat is not None and len(found) < _MAX_HTML_FILES:
                sub_html, _ = cls._scan_dir(real_sub, stat_key=sub_stat)
                found.extend(sub_html[: _MAX_HTML_FILES - len(found)])
        return tuple(found), tuple(dir_stats)

    @classmethod
    def _root_html_entry(
        cls,
        real_root: str,
        *,
        query_path: str | None = None,
        checked_dir_stats: tuple[tuple[str, _StatKey | None], ...] = (),
    ) -> _RootHtmlEntry:
        root_stat = _stat_key(real_root)
        if root_stat is None:
            return _RootHtmlEntry((), (), frozenset(), ())
        with _HTML_SNAPSHOT_LOCK:
            cached = cls._root_html_cache.get(root_stat)
        if cached is not None and cls._is_root_entry_fresh(
            cached, query_path, checked_dir_stats
        ):
            return cached
        with _HTML_SNAPSHOT_LOCK:
            gen = _HTML_SNAPSHOT_GENERATION if _HTML_SNAPSHOT_PIN_DEPTH > 0 else -1
        found, dir_stats = cls._collect_root_html_and_dirs(real_root, root_stat)
        html_stats = tuple(_stat_key(h) for h in found)
        targets: set[str] = set()
        for html_path in found:
            targets.update(cls._extract_classic_targets(html_path, real_root))
        seen = {query_path} if query_path is not None else set()
        entry = _RootHtmlEntry(
            html_files=found,
            html_stats=html_stats,
            targets=frozenset(targets),
            dir_stats=dir_stats,
            dir_stat_map=dict(dir_stats),
            seen_queries=seen,
            verified_generation=gen,
        )
        with _HTML_SNAPSHOT_LOCK:
            _bounded_put(cls._root_html_cache, root_stat, entry)
        return entry

    @classmethod
    def _iter_ancestors(
        cls, curr: str, real_root: str | None, bounded: bool
    ) -> list[str]:
        ancestors: list[str] = []
        seen: set[str] = set()
        for _ in range(_MAX_HTML_ANCESTORS):
            if curr in seen:
                break
            if bounded and curr == real_root:
                break
            seen.add(curr)
            ancestors.append(curr)
            parent = os.path.dirname(curr)
            if not bounded or parent == curr:
                break
            curr = parent
        return ancestors

    @staticmethod
    def _extend_unique_html(
        found: list[str], seen_files: set[str], html_files: tuple[str, ...]
    ) -> None:
        for html_file in html_files:
            if len(found) >= _MAX_HTML_FILES:
                break
            if html_file not in seen_files:
                seen_files.add(html_file)
                found.append(html_file)

    @classmethod
    def _nearby_html_files(cls, parent_dir: str, root_dir: str | None) -> list[str]:
        curr = os.path.realpath(parent_dir)
        real_root = os.path.realpath(root_dir) if root_dir else None
        bounded = real_root is not None and cls._is_within(curr, real_root)
        found: list[str] = []
        seen_files: set[str] = set()
        for ancestor in cls._iter_ancestors(curr, real_root, bounded):
            html_files, _, _, _ = cls._dir_html_entry(ancestor, real_root)
            cls._extend_unique_html(found, seen_files, html_files)
        if bounded and real_root is not None and len(found) < _MAX_HTML_FILES:
            root_html = cls._root_html_entry(real_root).html_files
            cls._extend_unique_html(found, seen_files, root_html)
        return found

    @staticmethod
    def _parse_script_attrs(attrs: str) -> dict[str, str]:
        parsed: dict[str, str] = {}
        for match in _HTML_ATTR_RE.finditer(attrs):
            name = match.group("name").lower()
            if name in parsed:
                continue
            value = next(
                (v for g in ("double", "single", "bare") if (v := match.group(g)) is not None),
                "",
            )
            parsed[name] = value
        return parsed

    @classmethod
    def _classic_script_src(cls, attrs: str) -> str:
        parsed = cls._parse_script_attrs(attrs)
        src = parsed.get("src", "")
        if not src:
            return ""
        raw_type = parsed.get("type", "")
        if raw_type.split(";", 1)[0].strip().lower() not in _CLASSIC_JS_MIME_TYPES:
            return ""
        cleaned = re.split(r"[?#]", src.strip(), maxsplit=1)[0]
        if not cleaned or _EXTERNAL_URL_RE.match(cleaned):
            return ""
        return cleaned

    @classmethod
    def _script_candidates(cls, attrs: str, html_dir: str, root_dir: str | None) -> list[str]:
        cleaned = cls._classic_script_src(attrs)
        if not cleaned:
            return []
        if not cleaned.startswith("/"):
            return [os.path.realpath(os.path.normpath(os.path.join(html_dir, cleaned)))]
        rel = cleaned.lstrip("/")
        bases = [html_dir]
        if root_dir:
            bases.extend((root_dir, os.path.join(root_dir, "public")))
        return [os.path.realpath(os.path.normpath(os.path.join(base, rel))) for base in bases]

    @classmethod
    def _extract_classic_targets(cls, html_path: str, root_dir: str | None) -> frozenset[str]:
        stat_key = _stat_key(html_path)
        if stat_key is None or stat_key[4] > _MAX_HTML_BYTES:
            return frozenset()
        cache_key = (stat_key, root_dir)
        cached = cls._targets_cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            path = Path(html_path)
            text = "" if path.is_symlink() else path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return frozenset()
        targets: set[str] = set()
        if "<script" in text.lower():
            stripped = _HTML_COMMENT_RE.sub("", text)
            html_dir = os.path.dirname(stat_key[0])
            for match in _SCRIPT_OPEN_RE.finditer(stripped):
                targets.update(cls._script_candidates(match.group("attrs"), html_dir, root_dir))
        result = frozenset(targets)
        _bounded_put(cls._targets_cache, cache_key, result)
        return result

    @classmethod
    def is_classic_html_script(cls, real_path: str, parent_dir: str, root_dir: str | None) -> bool:
        curr = os.path.realpath(parent_dir)
        real_root = os.path.realpath(root_dir) if root_dir else None
        bounded = real_root is not None and cls._is_within(curr, real_root)
        checked_stats: list[tuple[str, _StatKey | None]] = []
        for ancestor in cls._iter_ancestors(curr, real_root, bounded):
            dir_stat = _stat_key(ancestor)
            checked_stats.append((ancestor, dir_stat))
            _, _, targets, _ = cls._dir_html_entry(ancestor, real_root, dir_stat=dir_stat)
            if real_path in targets:
                return True
        if bounded and real_root is not None:
            root_targets = cls._root_html_entry(
                real_root, query_path=real_path, checked_dir_stats=tuple(checked_stats)
            ).targets
            if real_path in root_targets:
                return True
        return False
