"""Config, tsconfig inheritance, and HTML script lookup for TS/JS module scope."""

from __future__ import annotations

import json
import os
import re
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
_SCRIPT_SRC_RE = re.compile(
    r"""\bsrc\s*=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s>]+))""",
    re.IGNORECASE,
)
_SCRIPT_TYPE_RE = re.compile(
    r"""\btype\s*=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s>]+))""",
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


def _package_is_esm(pkg_path: str | None) -> bool:
    if not pkg_path:
        return False
    try:
        data = json.loads(Path(pkg_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("type") == "module"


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
        seen: set[str],
        fingerprints: list,
    ) -> dict:
        from .resolve import _resolve_extends_path

        merged: dict = {}
        for parent_spec in parents:
            parent_path = _resolve_extends_path(base_dir, parent_spec)
            if parent_path is None:
                fingerprints.append((base_dir, parent_spec, None))
            else:
                merged.update(cls._merge_chain(parent_path, depth + 1, seen, fingerprints))
        return merged

    @classmethod
    def _merge_chain(cls, tsconfig_path: str, depth: int, seen: set[str], fingerprints: list) -> dict:
        real = os.path.realpath(tsconfig_path)
        if real in seen or len(fingerprints) >= _MAX_EXTENDS_FILES:
            return {}
        seen.add(real)
        data, fingerprint = cls._load(tsconfig_path)
        fingerprints.append(fingerprint)
        if not data:
            return {}
        merged: dict = {}
        parents = cls._extends_parents(data)
        if depth < _MAX_EXTENDS_DEPTH and parents:
            merged.update(
                cls._merge_extends(
                    parents, os.path.dirname(tsconfig_path), depth, seen, fingerprints
                )
            )
        opts = data.get("compilerOptions")
        if isinstance(opts, dict):
            merged.update(opts)
        return merged

    @classmethod
    def resolve(cls, tsconfig_path: str | None) -> tuple[tuple[str, str, str], tuple]:
        if not tsconfig_path:
            return ("", "", ""), ()
        fingerprints: list = []
        opts = cls._merge_chain(tsconfig_path, 0, set(), fingerprints)
        norm = lambda k: opts[k].strip().lower() if isinstance(opts.get(k), str) else ""
        return (norm("moduleDetection"), norm("module"), norm("jsx")), tuple(fingerprints)


class _HtmlClassicScriptIndex:
    """Detect whether a file is loaded via a classic HTML ``<script src>``."""

    _dir_cache: dict[_StatKey, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    _targets_cache: dict[tuple[_StatKey, str | None], frozenset[str]] = {}

    @staticmethod
    def _classify_entry(entry: os.DirEntry[str], html_files: list[str], child_dirs: list[str]) -> None:
        if entry.is_symlink():
            return
        if entry.is_file(follow_symlinks=False) and Path(entry.name).suffix.lower() in _HTML_SUFFIXES:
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

    @classmethod
    def _collect_ancestor_html(
        cls, curr: str, real_root: str | None, bounded: bool, seen: set[str]
    ) -> list[str]:
        found: list[str] = []
        for _ in range(_MAX_HTML_ANCESTORS):
            if curr in seen or len(found) >= _MAX_HTML_FILES:
                break
            seen.add(curr)
            html_files, _ = cls._scan_dir(curr)
            found.extend(html_files[: _MAX_HTML_FILES - len(found)])
            parent = os.path.dirname(curr)
            if not bounded or curr == real_root or parent == curr:
                break
            curr = parent
        return found

    @classmethod
    def _nearby_html_files(cls, parent_dir: str, root_dir: str | None) -> list[str]:
        seen: set[str] = set()
        curr = os.path.realpath(parent_dir)
        real_root = os.path.realpath(root_dir) if root_dir else None
        bounded = real_root is not None and cls._is_within(curr, real_root)
        found = cls._collect_ancestor_html(curr, real_root, bounded, seen)
        if not bounded or real_root is None or len(found) >= _MAX_HTML_FILES:
            return found
        _, subdirs = cls._scan_dir(real_root)
        for subdir in subdirs:
            real_sub = os.path.realpath(subdir)
            if real_sub in seen:
                continue
            seen.add(real_sub)
            html_files, _ = cls._scan_dir(real_sub)
            found.extend(html_files[: _MAX_HTML_FILES - len(found)])
            if len(found) >= _MAX_HTML_FILES:
                break
        return found

    @staticmethod
    def _attr_value(pattern: re.Pattern[str], attrs: str) -> str | None:
        match = pattern.search(attrs)
        if match is None:
            return None
        return next((v for g in ("double", "single", "bare") if (v := match.group(g)) is not None), None)

    @classmethod
    def _classic_script_src(cls, attrs: str) -> str:
        src = cls._attr_value(_SCRIPT_SRC_RE, attrs)
        if not src:
            return ""
        raw_type = cls._attr_value(_SCRIPT_TYPE_RE, attrs) or ""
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
        return any(
            real_path in cls._extract_classic_targets(html_path, root_dir)
            for html_path in cls._nearby_html_files(parent_dir, root_dir)
        )
