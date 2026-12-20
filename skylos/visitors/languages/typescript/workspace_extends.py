"""Resolve workspace-package ``tsconfig`` ``extends`` specifiers without ``node_modules``."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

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
_MAX_EXPORT_STEPS = 128
_MAX_EXPORT_DEPTH = 16
_UNCACHEABLE = object()

_EXPORT_UNMATCHED = "unmatched"
_EXPORT_MATCHED = "matched"
_EXPORT_NULL = "null"
_EXPORT_INVALID = "invalid"


@dataclass(frozen=True)
class _WorkspaceMapEntry:
    mapping: dict[str, str]
    root_digests: tuple[tuple[str, bytes | None], ...]
    member_digests: tuple[tuple[str, bytes | None], ...]
    dir_listings: tuple[tuple[str, tuple[tuple[str, bool], ...] | None], ...]


_WORKSPACE_MAP_CACHE: dict[str, _WorkspaceMapEntry] = {}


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


def _is_workspace_entry_fresh(entry: _WorkspaceMapEntry) -> bool:
    for path, expected in entry.root_digests:
        if _file_content_digest(path) != expected:
            return False
    for path, expected in entry.member_digests:
        if _file_content_digest(path) != expected:
            return False
    for dir_path, expected_listing in entry.dir_listings:
        if _dir_listing_fingerprint(dir_path) != expected_listing:
            return False
    return True


def _build_workspace_entry(real_root: str, inventory) -> _WorkspaceMapEntry | None:
    mapping: dict[str, str] = {}
    member_paths: list[str] = []
    if inventory.root_package is not None and inventory.root_package.name:
        root_pkg_dir = os.path.realpath(str(inventory.root_package.root))
        mapping[inventory.root_package.name] = root_pkg_dir
        member_paths.append(os.path.join(root_pkg_dir, "package.json"))
    for ws in inventory.packages:
        pkg_dir = os.path.realpath(str(ws.root))
        if ws.name:
            mapping[ws.name] = pkg_dir
        member_paths.append(os.path.join(pkg_dir, "package.json"))

    root_digests: list[tuple[str, bytes | None]] = []
    for name in _WORKSPACE_MANIFESTS:
        path = os.path.join(real_root, name)
        digest = _file_content_digest(path)
        if digest is _UNCACHEABLE:
            return None
        root_digests.append((path, digest))

    member_digests: list[tuple[str, bytes | None]] = []
    for path in sorted(set(member_paths)):
        digest = _file_content_digest(path)
        if digest is _UNCACHEABLE:
            return None
        member_digests.append((path, digest))

    dir_listings = tuple(
        (dir_path, _dir_listing_fingerprint(dir_path))
        for dir_path in _watched_workspace_dirs(real_root, inventory)
    )
    return _WorkspaceMapEntry(
        mapping=mapping,
        root_digests=tuple(root_digests),
        member_digests=tuple(member_digests),
        dir_listings=dir_listings,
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
    except (OSError, UnicodeError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    workspaces = data.get("workspaces")
    return isinstance(workspaces, (list, dict)) and bool(workspaces)


def _workspace_package_map(root_dir: str) -> dict[str, str]:
    real_root = os.path.realpath(root_dir)
    cached = _WORKSPACE_MAP_CACHE.get(real_root)
    if cached is not None and _is_workspace_entry_fresh(cached):
        return cached.mapping
    from .workspace import discover_workspace_inventory

    inventory = discover_workspace_inventory(Path(real_root))
    entry = _build_workspace_entry(real_root, inventory)
    if entry is None:
        mapping: dict[str, str] = {}
        if inventory.root_package is not None and inventory.root_package.name:
            mapping[inventory.root_package.name] = os.path.realpath(
                str(inventory.root_package.root)
            )
        for ws in inventory.packages:
            if ws.name:
                mapping[ws.name] = os.path.realpath(str(ws.root))
        return mapping
    if len(_WORKSPACE_MAP_CACHE) >= _MAX_CACHE:
        _WORKSPACE_MAP_CACHE.clear()
    _WORKSPACE_MAP_CACHE[real_root] = entry
    return entry.mapping


def _safe_file_inside(candidate: str, real_pkg_dir: str) -> str | None:
    if not os.path.isfile(candidate):
        return None
    real_cand = os.path.realpath(candidate)
    try:
        if os.path.commonpath((real_cand, real_pkg_dir)) != real_pkg_dir:
            return None
    except ValueError:
        return None
    return real_cand


def _package_json_dict(pkg_dir: str) -> dict:
    pkg_json = os.path.join(pkg_dir, "package.json")
    try:
        data = json.loads(Path(pkg_json).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


class _WorkspaceExportsResolver:
    """Resolve ``tsconfig`` ``extends`` targets through ``package.json`` ``exports``."""

    @staticmethod
    def _is_invalid_segment(segment: str) -> bool:
        if segment in {"", ".", ".."} or segment.lower() == "node_modules":
            return True
        if "%" not in segment:
            return False
        decoded = unquote(segment)
        return (
            decoded.lower() in {".", "..", "node_modules"}
            or "/" in decoded
            or "\\" in decoded
        )

    @classmethod
    def _is_valid_target(cls, target: str) -> bool:
        if not isinstance(target, str) or not target.startswith("./") or "\\" in target:
            return False
        return not any(
            cls._is_invalid_segment(segment) for segment in target[2:].split("/")
        )

    @staticmethod
    def _match_wildcard(export_key: str, exports: dict) -> tuple[str, object] | None:
        matches: list[tuple[int, int, str, object]] = []
        for pattern, target_entry in exports.items():
            if not isinstance(pattern, str) or pattern.count("*") != 1:
                continue
            prefix, suffix = pattern.split("*", 1)
            if len(export_key) < len(prefix) + len(suffix) or not export_key.startswith(
                prefix
            ):
                continue
            if suffix and not export_key.endswith(suffix):
                continue
            end = len(export_key) - len(suffix) if suffix else len(export_key)
            matches.append(
                (len(prefix), len(pattern), export_key[len(prefix) : end], target_entry)
            )
        if not matches:
            return None
        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        _, _, matched, target_entry = matches[0]
        return matched, target_entry

    @classmethod
    def _eval_str(
        cls, entry: str, pkg_dir: str, matched_star: str | None
    ) -> tuple[str | None, str]:
        if not cls._is_valid_target(entry):
            return None, _EXPORT_INVALID
        target = entry.replace("*", matched_star) if matched_star is not None else entry
        if matched_star is not None and not cls._is_valid_target(target):
            return None, _EXPORT_INVALID
        return _safe_file_inside(os.path.join(pkg_dir, target), pkg_dir), _EXPORT_MATCHED

    @classmethod
    def _eval_list(
        cls,
        items: list,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        if not items:
            return None, _EXPORT_NULL
        last_failure = _EXPORT_UNMATCHED
        for item in items:
            resolved, outcome = cls._eval_target(
                item, pkg_dir, matched_star, budget, depth + 1
            )
            if outcome == _EXPORT_MATCHED:
                return resolved, _EXPORT_MATCHED
            if outcome != _EXPORT_UNMATCHED:
                last_failure = outcome
        return None, last_failure

    @classmethod
    def _eval_dict(
        cls,
        mapping: dict,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        for cond, sub_entry in mapping.items():
            if cond != "default":
                continue
            resolved, outcome = cls._eval_target(
                sub_entry, pkg_dir, matched_star, budget, depth + 1
            )
            if outcome != _EXPORT_UNMATCHED:
                return resolved, outcome
        return None, _EXPORT_UNMATCHED

    @classmethod
    def _eval_target(
        cls,
        entry: object,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        if depth > _MAX_EXPORT_DEPTH or budget[0] >= _MAX_EXPORT_STEPS:
            return None, _EXPORT_NULL
        budget[0] += 1
        if entry is None:
            return None, _EXPORT_NULL
        if isinstance(entry, str):
            return cls._eval_str(entry, pkg_dir, matched_star)
        if isinstance(entry, list):
            return cls._eval_list(entry, pkg_dir, matched_star, budget, depth)
        if isinstance(entry, dict):
            return cls._eval_dict(entry, pkg_dir, matched_star, budget, depth)
        return None, _EXPORT_INVALID

    @classmethod
    def _lookup_key(
        cls, pkg_dir: str, exports: dict, export_key: str
    ) -> tuple[str | None, str]:
        if export_key in exports:
            return cls._eval_target(exports[export_key], pkg_dir, None, [0], 0)
        matched_entry = cls._match_wildcard(export_key, exports)
        if matched_entry is None:
            return None, _EXPORT_UNMATCHED
        matched_star, target_entry = matched_entry
        return cls._eval_target(target_entry, pkg_dir, matched_star, [0], 0)

    @staticmethod
    def _candidate_keys(subpath: str) -> tuple[str, ...]:
        if not subpath:
            return (".", "./tsconfig.json")
        if subpath.endswith(".json"):
            return (f"./{subpath}",)
        return (f"./{subpath}", f"./{subpath}.json")

    @classmethod
    def _resolve_root_only(
        cls, pkg_dir: str, exports: object, subpath: str
    ) -> tuple[str | None, bool]:
        if subpath:
            return None, True
        resolved, _ = cls._eval_target(exports, pkg_dir, None, [0], 0)
        return resolved, True

    @staticmethod
    def _map_kind(exports: dict) -> str:
        has_dot = False
        has_non_dot = False
        for key in exports:
            if isinstance(key, str) and key.startswith("."):
                has_dot = True
            else:
                has_non_dot = True
        if has_dot and has_non_dot:
            return "mixed"
        return "subpaths" if has_dot else "conditions"

    @classmethod
    def resolve(
        cls, pkg_dir: str, exports: object, subpath: str
    ) -> tuple[str | None, bool]:
        if exports is None:
            return None, False
        if not isinstance(exports, dict):
            return cls._resolve_root_only(pkg_dir, exports, subpath)
        kind = cls._map_kind(exports)
        if kind == "mixed":
            return None, True
        if kind == "conditions":
            return cls._resolve_root_only(pkg_dir, exports, subpath)
        for export_key in cls._candidate_keys(subpath):
            resolved, outcome = cls._lookup_key(pkg_dir, exports, export_key)
            if resolved is not None:
                return resolved, True
            if outcome == _EXPORT_NULL:
                return None, True
        return None, True


def _resolve_exports_subpath(
    pkg_dir: str, exports: object, subpath: str
) -> tuple[str | None, bool]:
    return _WorkspaceExportsResolver.resolve(pkg_dir, exports, subpath)


def _resolve_in_workspace_pkg(pkg_dir: str, subpath: str) -> str | None:
    pkg_data = _package_json_dict(pkg_dir)
    if pkg_data.get("exports") is not None:
        resolved, handled = _resolve_exports_subpath(
            pkg_dir, pkg_data["exports"], subpath
        )
        if handled:
            return resolved
    candidates: list[str] = []
    if subpath:
        base = os.path.join(pkg_dir, subpath)
        candidates.append(base)
        if not subpath.endswith(".json"):
            candidates.append(base + ".json")
        if os.path.isdir(base):
            candidates.append(os.path.join(base, "tsconfig.json"))
    else:
        pkg_ts = pkg_data.get("tsconfig")
        if isinstance(pkg_ts, str):
            candidates.append(os.path.normpath(os.path.join(pkg_dir, pkg_ts)))
        candidates.append(os.path.join(pkg_dir, "tsconfig.json"))
    for cand in candidates:
        if (found := _safe_file_inside(cand, pkg_dir)) is not None:
            return found
    return None


def resolve_workspace_tsconfig_extends(tsconfig_dir: str, extends: str) -> str | None:
    """Resolve a workspace-package ``tsconfig`` ``extends`` target without ``node_modules``."""
    parsed = _split_package_specifier(extends)
    if parsed is None:
        return None
    pkg_name, subpath = parsed
    current = os.path.realpath(tsconfig_dir)
    for _ in range(_MAX_ANCESTORS):
        if _has_workspace_declaration(current):
            pkg_dir = _workspace_package_map(current).get(pkg_name)
            if pkg_dir is not None:
                return _resolve_in_workspace_pkg(pkg_dir, subpath)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return None
