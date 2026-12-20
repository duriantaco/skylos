"""Config, tsconfig inheritance, and HTML script lookup for TS/JS module scope."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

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

_MAX_EXTENDS_DEPTH = 8
_MAX_EXTENDS_FILES = 16
_MAX_HTML_ANCESTORS = 8
_MAX_HTML_FILES = 64
_MAX_HTML_BYTES = 2_000_000
_CACHE_MAX_SIZE = 4096

_StatKey = tuple[str, int, int, int, int]
_HtmlTargetEntry = tuple[
    tuple[str, ...],
    tuple[_StatKey | None, ...],
    frozenset[str],
    tuple[tuple[str, _StatKey | None], ...],
]

_package_type_cache: dict[_StatKey, str] = {}


def _bounded_put(cache: dict, key, value) -> None:
    if len(cache) >= _CACHE_MAX_SIZE:
        cache.clear()
    cache[key] = value


def _stat_key(path: str) -> _StatKey | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (os.path.realpath(path), st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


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
        data = json.loads(Path(stat_key[0]).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    raw = data.get("type") if isinstance(data, dict) else None
    pkg_type = raw.strip().lower() if isinstance(raw, str) else ""
    _bounded_put(_package_type_cache, stat_key, pkg_type)
    return pkg_type


@dataclass
class _TsConfigWalkState:
    active: set[str] = field(default_factory=set)
    memo: dict[str, dict] = field(default_factory=dict)
    recorded: set[str] = field(default_factory=set)
    fingerprints: list = field(default_factory=list)


class _TsConfigResolver:
    """Resolve inherited TypeScript compiler options with full ancestor stats."""

    _jsonc_cache: dict[_StatKey, dict] = {}

    @classmethod
    def _load(cls, tsconfig_path: str) -> tuple[dict, _StatKey | None]:
        fingerprint = _stat_key(tsconfig_path)
        if fingerprint is None:
            return {}, None
        cached = cls._jsonc_cache.get(fingerprint)
        if cached is not None:
            return cached, fingerprint
        from .workspace import _load_jsonc

        raw = _load_jsonc(Path(tsconfig_path))
        data = raw if isinstance(raw, dict) else {}
        _bounded_put(cls._jsonc_cache, fingerprint, data)
        return data, fingerprint

    @staticmethod
    def _extends_parents(data: dict) -> list[str]:
        extends = data.get("extends")
        if isinstance(extends, str):
            return [extends]
        if isinstance(extends, list):
            return [p for p in extends if isinstance(p, str)]
        return []

    @classmethod
    def _merge_extends(
        cls,
        parents: list[str],
        base_dir: str,
        depth: int,
        state: _TsConfigWalkState,
    ) -> tuple[dict, bool]:
        from .resolve import _resolve_extends_path

        merged: dict = {}
        truncated = False
        for parent_spec in parents:
            parent_path = _resolve_extends_path(base_dir, parent_spec)
            if parent_path is None:
                state.fingerprints.append((base_dir, parent_spec, None))
                continue
            parent_opts, parent_trunc = cls._merge_chain(parent_path, depth + 1, state)
            merged.update(parent_opts)
            truncated = truncated or parent_trunc
        return merged, truncated

    @classmethod
    def _merge_chain(
        cls, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict, bool]:
        real = os.path.realpath(tsconfig_path)
        if real in state.active:
            return {}, True
        if real in state.memo:
            return state.memo[real], False
        if len(state.fingerprints) >= _MAX_EXTENDS_FILES:
            return {}, True
        state.active.add(real)
        try:
            data, fingerprint = cls._load(tsconfig_path)
            if real not in state.recorded:
                state.recorded.add(real)
                state.fingerprints.append(fingerprint)
            if not data:
                state.memo[real] = {}
                return {}, False
            merged: dict = {}
            truncated = False
            parents = cls._extends_parents(data)
            if parents:
                if depth >= _MAX_EXTENDS_DEPTH:
                    truncated = True
                else:
                    parent_opts, truncated = cls._merge_extends(
                        parents, os.path.dirname(tsconfig_path), depth, state
                    )
                    merged.update(parent_opts)
            opts = data.get("compilerOptions")
            if isinstance(opts, dict):
                merged.update(opts)
            if not truncated:
                state.memo[real] = merged
            return merged, truncated
        finally:
            state.active.discard(real)

    @classmethod
    def resolve(cls, tsconfig_path: str | None) -> tuple[tuple[str, str, str], tuple]:
        if not tsconfig_path:
            return ("", "", ""), ()
        state = _TsConfigWalkState()
        opts, _ = cls._merge_chain(tsconfig_path, 0, state)
        norm = lambda k: opts[k].strip().lower() if isinstance(opts.get(k), str) else ""
        return (norm("moduleDetection"), norm("module"), norm("jsx")), tuple(state.fingerprints)


class _HtmlClassicScriptIndex:
    """Detect whether a file is loaded via a classic HTML ``<script src>``."""

    _dir_cache: dict[_StatKey, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    _targets_cache: dict[tuple[_StatKey, str | None], frozenset[str]] = {}
    _dir_targets_cache: dict[tuple[_StatKey, str | None], _HtmlTargetEntry] = {}
    _root_html_cache: dict[_StatKey, _HtmlTargetEntry] = {}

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
    def _scan_dir(cls, directory: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
        stat_key = _stat_key(directory)
        if stat_key is None:
            return (), ()
        cached = cls._dir_cache.get(stat_key)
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
        _bounded_put(cls._dir_cache, stat_key, result)
        return result

    @staticmethod
    def _is_within(path: str, ancestor: str) -> bool:
        try:
            return os.path.commonpath([path, ancestor]) == ancestor
        except ValueError:
            return False

    @staticmethod
    def _html_entry_fresh(entry: _HtmlTargetEntry) -> bool:
        html_files, html_stats, _targets, dir_stats = entry
        return all(_stat_key(d) == st for d, st in dir_stats) and all(
            _stat_key(h) == st for h, st in zip(html_files, html_stats)
        )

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
    def _dir_html_entry(cls, directory: str, real_root: str | None) -> _HtmlTargetEntry:
        dir_stat = _stat_key(directory)
        if dir_stat is None:
            return (), (), frozenset(), ()
        cache_key = (dir_stat, real_root)
        cached = cls._dir_targets_cache.get(cache_key)
        if cached is not None and cls._html_entry_fresh(cached):
            return cached
        html_files, _ = cls._scan_dir(directory)
        entry = cls._build_html_entry(html_files[:_MAX_HTML_FILES], real_root)
        _bounded_put(cls._dir_targets_cache, cache_key, entry)
        return entry

    @classmethod
    def _root_html_entry(cls, real_root: str) -> _HtmlTargetEntry:
        root_stat = _stat_key(real_root)
        if root_stat is None:
            return (), (), frozenset(), ()
        cached = cls._root_html_cache.get(root_stat)
        if cached is not None and cls._html_entry_fresh(cached):
            return cached
        root_html, subdirs = cls._scan_dir(real_root)
        found: list[str] = list(root_html[:_MAX_HTML_FILES])
        watched: list[str] = []
        seen_dirs = {real_root}
        for subdir in subdirs:
            real_sub = os.path.realpath(subdir)
            if real_sub in seen_dirs:
                continue
            seen_dirs.add(real_sub)
            watched.append(real_sub)
            if len(found) < _MAX_HTML_FILES:
                sub_html, _ = cls._scan_dir(real_sub)
                found.extend(sub_html[: _MAX_HTML_FILES - len(found)])
        entry = cls._build_html_entry(tuple(found), real_root, tuple(watched))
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
            root_html, _, _, _ = cls._root_html_entry(real_root)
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
        for ancestor in cls._iter_ancestors(curr, real_root, bounded):
            _, _, targets, _ = cls._dir_html_entry(ancestor, real_root)
            if real_path in targets:
                return True
        if bounded and real_root is not None:
            _, _, root_targets, _ = cls._root_html_entry(real_root)
            if real_path in root_targets:
                return True
        return False
