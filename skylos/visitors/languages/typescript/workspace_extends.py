"""Resolve workspace-package ``tsconfig`` ``extends`` specifiers without ``node_modules``."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .workspace_extends_exports import (
    _WorkspaceExportsResolver,
    _package_json_dict,
    _resolve_in_workspace_pkg,
    resolve_tsconfig_in_package_dir_with_status,
)

__all__ = [
    "_WorkspaceExportsResolver",
    "invalidate_workspace_extends_root",
    "pin_workspace_extends_snapshot",
    "resolve_tsconfig_in_package_dir_with_status",
    "resolve_workspace_tsconfig_extends",
]

_WORKSPACE_MANIFESTS = (
    "package.json",
    "pnpm-workspace.yaml",
    "lerna.json",
    "rush.json",
    "tsconfig.json",
)
_MAX_ANCESTORS = 16
_MAX_CACHE = 256
_MAX_MANIFEST_BYTES = 2_000_000
_SMALL_WATCH_DIR_LIMIT = 16
_UNCACHEABLE = object()

_DirStat = tuple[str, int, int, int, int]


@dataclass
class _WorkspaceMapEntry:
    mapping: dict[str, str]
    manifest_packages: frozenset[str]
    root_digests: tuple[tuple[str, bytes | None], ...]
    dir_stats: tuple[tuple[str, _DirStat | None], ...]
    small_dir_listings: tuple[tuple[str, tuple[tuple[str, bool], ...] | None], ...] | None
    built_generation: int = -1
    verified_generation: int = -1
    verified_packages: set[str] = field(default_factory=set)
    verified_packages_generation: int = -1

    def is_package_verified(self, pkg_name: str, gen: int) -> bool:
        with _WORKSPACE_CACHE_LOCK:
            return (
                self.verified_packages_generation == gen
                and pkg_name in self.verified_packages
            )

    def mark_package_verified(self, pkg_name: str, gen: int) -> None:
        with _WORKSPACE_CACHE_LOCK:
            if self.verified_packages_generation != gen:
                self.verified_packages.clear()
                self.verified_packages_generation = gen
            self.verified_packages.add(pkg_name)

    def mark_generation_verified(self, gen: int) -> None:
        with _WORKSPACE_CACHE_LOCK:
            if _WORKSPACE_PIN_DEPTH > 0 and _WORKSPACE_GENERATION == gen:
                self.verified_generation = gen


_WORKSPACE_CACHE_LOCK = threading.Lock()
_WORKSPACE_PIN_DEPTH = 0
_WORKSPACE_GENERATION = 0
_WORKSPACE_MAP_CACHE: dict[str, _WorkspaceMapEntry] = {}


@contextmanager
def pin_workspace_extends_snapshot():
    global _WORKSPACE_PIN_DEPTH, _WORKSPACE_GENERATION
    with _WORKSPACE_CACHE_LOCK:
        if _WORKSPACE_PIN_DEPTH == 0:
            _WORKSPACE_GENERATION += 1
        _WORKSPACE_PIN_DEPTH += 1
    try:
        yield
    finally:
        with _WORKSPACE_CACHE_LOCK:
            _WORKSPACE_PIN_DEPTH = max(0, _WORKSPACE_PIN_DEPTH - 1)


def invalidate_workspace_extends_root(root: str | Path) -> None:
    global _WORKSPACE_GENERATION
    real_root = os.path.realpath(str(root))
    with _WORKSPACE_CACHE_LOCK:
        _WORKSPACE_GENERATION += 1
        stale = [
            key
            for key in _WORKSPACE_MAP_CACHE
            if key == real_root
            or _path_within(key, real_root)
            or _path_within(real_root, key)
        ]
        for key in stale:
            _WORKSPACE_MAP_CACHE.pop(key, None)


def _path_within(path: str, ancestor: str) -> bool:
    try:
        return os.path.commonpath((path, ancestor)) == ancestor
    except ValueError:
        return False


def _split_bare_parts(spec: str) -> tuple[str, str] | None:
    if spec.startswith("@"):
        parts = spec.split("/", 2)
        if len(parts) < 2 or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}", parts[2] if len(parts) == 3 else ""
    parts = spec.split("/", 1)
    return parts[0], parts[1] if len(parts) == 2 else ""


def _split_package_specifier(spec: str) -> tuple[str, str] | None:
    if not spec or os.path.isabs(spec) or spec.startswith("."):
        return None
    parsed = _split_bare_parts(spec)
    if parsed is None:
        return None
    pkg_name, subpath = parsed
    if subpath.startswith("/") or ".." in subpath.split("/"):
        return None
    return pkg_name, subpath


def _file_content_digest(path: str) -> bytes | None | object:
    try:
        st = os.stat(path)
    except OSError:
        return None
    if st.st_size > _MAX_MANIFEST_BYTES:
        return _UNCACHEABLE
    try:
        return hashlib.sha256(Path(path).read_bytes()).digest()
    except OSError:
        return _UNCACHEABLE


def _dir_stat_key(dir_path: str) -> _DirStat | None:
    try:
        st = os.stat(dir_path)
    except OSError:
        return None
    return (
        os.path.realpath(dir_path),
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_size,
    )


def _dir_listing_fingerprint(dir_path: str) -> tuple[tuple[str, bool], ...] | None:
    try:
        items: list[tuple[str, bool]] = []
        with os.scandir(dir_path) as iterator:
            for entry in iterator:
                if entry.is_dir(follow_symlinks=False):
                    has_pkg = os.path.isfile(os.path.join(entry.path, "package.json"))
                    items.append((entry.name, has_pkg))
    except OSError:
        return None
    items.sort()
    return tuple(items)


def _static_pattern_segments(pattern: str) -> list[str]:
    parts: list[str] = []
    for segment in pattern.replace("\\", "/").split("/"):
        if "*" in segment or "?" in segment or "[" in segment:
            break
        if segment and segment != ".":
            parts.append(segment)
    return parts


def _pattern_watch_dir(real_root: str, pattern: str) -> str | None:
    if not pattern or pattern.startswith("!"):
        return None
    parts = _static_pattern_segments(pattern)
    candidate = os.path.normpath(os.path.join(real_root, *parts)) if parts else real_root
    if os.path.isdir(candidate):
        return candidate
    parent = os.path.dirname(candidate)
    return parent if os.path.isdir(parent) else None


def _watched_workspace_dirs(real_root: str, inventory) -> tuple[str, ...]:
    watched: set[str] = {real_root}
    for ws in inventory.packages:
        parent = os.path.dirname(os.path.realpath(str(ws.root)))
        if parent:
            watched.add(parent)
    for pattern in inventory.declared_patterns:
        watch_dir = _pattern_watch_dir(real_root, pattern)
        if watch_dir:
            watched.add(watch_dir)
    return tuple(sorted(watched))


def _small_listings_fresh(
    listings: tuple[tuple[str, tuple[tuple[str, bool], ...] | None], ...] | None,
) -> bool:
    if listings is None:
        return True
    return all(_dir_listing_fingerprint(d) == expected for d, expected in listings)


def _is_workspace_entry_fresh(entry: _WorkspaceMapEntry) -> bool:
    with _WORKSPACE_CACHE_LOCK:
        pinned = _WORKSPACE_PIN_DEPTH > 0
        gen = _WORKSPACE_GENERATION
        if pinned and entry.verified_generation == gen:
            return True
    if any(_file_content_digest(p) != expected for p, expected in entry.root_digests):
        return False
    if any(_dir_stat_key(d) != expected for d, expected in entry.dir_stats):
        return False
    if not _small_listings_fresh(entry.small_dir_listings):
        return False
    if pinned:
        entry.mark_generation_verified(gen)
    return True


def _collect_inventory_mapping(inventory) -> tuple[dict[str, str], frozenset[str]]:
    mapping: dict[str, str] = {}
    manifest_packages: set[str] = set()
    items = (
        [inventory.root_package, *inventory.packages]
        if inventory.root_package is not None
        else list(inventory.packages)
    )
    for ws in items:
        if not ws.name:
            continue
        mapping[ws.name] = os.path.realpath(str(ws.root))
        if ws.has_package_json:
            manifest_packages.add(ws.name)
    return mapping, frozenset(manifest_packages)


def _build_workspace_entry(
    real_root: str,
    inventory,
    *,
    built_generation: int = -1,
    verified_generation: int = -1,
) -> _WorkspaceMapEntry | None:
    mapping, manifest_packages = _collect_inventory_mapping(inventory)
    root_digests: list[tuple[str, bytes | None]] = []
    for name in _WORKSPACE_MANIFESTS:
        path = os.path.join(real_root, name)
        digest = _file_content_digest(path)
        if digest is _UNCACHEABLE:
            return None
        root_digests.append((path, digest))
    watched = _watched_workspace_dirs(real_root, inventory)
    watched_for_stats = watched if len(watched) <= _SMALL_WATCH_DIR_LIMIT else (real_root,)
    dir_stats = tuple((d, _dir_stat_key(d)) for d in watched_for_stats)
    small_dir_listings = (
        tuple((d, _dir_listing_fingerprint(d)) for d in watched)
        if len(inventory.packages) <= _SMALL_WATCH_DIR_LIMIT
        and len(watched) <= _SMALL_WATCH_DIR_LIMIT
        else None
    )
    return _WorkspaceMapEntry(
        mapping=mapping,
        manifest_packages=manifest_packages,
        root_digests=tuple(root_digests),
        dir_stats=dir_stats,
        small_dir_listings=small_dir_listings,
        built_generation=built_generation,
        verified_generation=verified_generation,
    )


def _has_workspace_declaration(directory: str) -> bool:
    for name in ("pnpm-workspace.yaml", "lerna.json", "rush.json"):
        if os.path.isfile(os.path.join(directory, name)):
            return True
    pkg_json = os.path.join(directory, "package.json")
    if not os.path.isfile(pkg_json):
        return False
    try:
        data = json.loads(Path(pkg_json).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    workspaces = data.get("workspaces")
    return isinstance(workspaces, (list, dict)) and bool(workspaces)


def _effective_workspace_pkg_name(real_root: str, pkg_dir: str, pkg_data: dict) -> str:
    raw_name = pkg_data.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        return raw_name
    try:
        rel = Path(pkg_dir).relative_to(Path(real_root)).as_posix()
        return "." if rel == "." else rel
    except ValueError:
        return pkg_dir.replace(os.sep, "/")


def _verify_cached_pkg_dir(
    real_root: str, pkg_dir: str, pkg_name: str, had_manifest: bool
) -> tuple[bool, dict]:
    pkg_json = os.path.join(pkg_dir, "package.json")
    has_manifest = os.path.isfile(pkg_json)
    if had_manifest:
        if not has_manifest:
            return False, {}
        pkg_data = _package_json_dict(pkg_dir)
        return _effective_workspace_pkg_name(real_root, pkg_dir, pkg_data) == pkg_name, pkg_data
    if not os.path.isdir(pkg_dir):
        return False, {}
    pkg_data = _package_json_dict(pkg_dir) if has_manifest else {}
    return _effective_workspace_pkg_name(real_root, pkg_dir, pkg_data) == pkg_name, pkg_data


def _rebuild_workspace_entry(
    real_root: str,
) -> tuple[dict[str, str], _WorkspaceMapEntry | None]:
    from .workspace import discover_workspace_inventory

    with _WORKSPACE_CACHE_LOCK:
        gen = _WORKSPACE_GENERATION if _WORKSPACE_PIN_DEPTH > 0 else -1
    inventory = discover_workspace_inventory(Path(real_root))
    entry = _build_workspace_entry(
        real_root, inventory, built_generation=gen, verified_generation=gen
    )
    if entry is None:
        mapping, _ = _collect_inventory_mapping(inventory)
        return mapping, None
    with _WORKSPACE_CACHE_LOCK:
        if _WORKSPACE_PIN_DEPTH <= 0 or _WORKSPACE_GENERATION != gen:
            entry.built_generation = -1
            entry.verified_generation = -1
        if len(_WORKSPACE_MAP_CACHE) >= _MAX_CACHE:
            _WORKSPACE_MAP_CACHE.clear()
        _WORKSPACE_MAP_CACHE[real_root] = entry
    return entry.mapping, entry


def _workspace_package_map(root_dir: str) -> dict[str, str]:
    real_root = os.path.realpath(root_dir)
    with _WORKSPACE_CACHE_LOCK:
        cached = _WORKSPACE_MAP_CACHE.get(real_root)
    if cached is not None and _is_workspace_entry_fresh(cached):
        return cached.mapping
    mapping, _ = _rebuild_workspace_entry(real_root)
    return mapping


def _resolve_from_cached_entry(
    real_root: str, cached: _WorkspaceMapEntry, pkg_name: str, pinned: bool, gen: int
) -> tuple[bool, str | None, dict | None]:
    pkg_dir = cached.mapping.get(pkg_name)
    if pkg_dir is None:
        return (pinned and cached.built_generation == gen), None, None
    if pinned and (
        cached.built_generation == gen or cached.is_package_verified(pkg_name, gen)
    ):
        return True, pkg_dir, None
    valid, pkg_data = _verify_cached_pkg_dir(
        real_root, pkg_dir, pkg_name, pkg_name in cached.manifest_packages
    )
    if not valid:
        return False, None, None
    if pinned:
        cached.mark_package_verified(pkg_name, gen)
    return True, pkg_dir, pkg_data


def _lookup_workspace_package(
    root_dir: str, pkg_name: str
) -> tuple[str | None, dict | None]:
    real_root = os.path.realpath(root_dir)
    with _WORKSPACE_CACHE_LOCK:
        cached = _WORKSPACE_MAP_CACHE.get(real_root)
        pinned = _WORKSPACE_PIN_DEPTH > 0
        gen = _WORKSPACE_GENERATION
    if cached is not None and _is_workspace_entry_fresh(cached):
        hit, pkg_dir, pkg_data = _resolve_from_cached_entry(
            real_root, cached, pkg_name, pinned, gen
        )
        if hit:
            return pkg_dir, pkg_data
    mapping, _ = _rebuild_workspace_entry(real_root)
    return mapping.get(pkg_name), None


def resolve_workspace_tsconfig_extends(tsconfig_dir: str, extends: str) -> str | None:
    """Resolve a workspace-package ``tsconfig`` ``extends`` target without ``node_modules``."""
    parsed = _split_package_specifier(extends)
    if parsed is None:
        return None
    pkg_name, subpath = parsed
    current = os.path.realpath(tsconfig_dir)
    for _ in range(_MAX_ANCESTORS):
        if _has_workspace_declaration(current):
            pkg_dir, pkg_data = _lookup_workspace_package(current, pkg_name)
            if pkg_dir is not None:
                return _resolve_in_workspace_pkg(pkg_dir, subpath, pkg_data=pkg_data)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return None
