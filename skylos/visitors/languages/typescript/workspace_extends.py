"""Resolve workspace-package ``tsconfig`` ``extends`` specifiers without ``node_modules``."""

from __future__ import annotations

import json
import os
from pathlib import Path

_WORKSPACE_MANIFESTS = ("package.json", "pnpm-workspace.yaml", "lerna.json", "rush.json")
_MAX_ANCESTORS = 16
_MAX_CACHE = 256
_WORKSPACE_MAP_CACHE: dict[tuple[str, tuple], dict[str, str]] = {}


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


def _manifest_stamp(path: str) -> tuple[int, int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _has_workspace_declaration(directory: str) -> bool:
    for name in ("pnpm-workspace.yaml", "lerna.json", "rush.json"):
        if os.path.isfile(os.path.join(directory, name)):
            return True
    pkg_json = os.path.join(directory, "package.json")
    if not os.path.isfile(pkg_json):
        return False
    try:
        data = json.loads(Path(pkg_json).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    workspaces = data.get("workspaces")
    return isinstance(workspaces, (list, dict)) and bool(workspaces)


def _workspace_package_map(root_dir: str) -> dict[str, str]:
    real_root = os.path.realpath(root_dir)
    stamps = tuple(
        _manifest_stamp(os.path.join(real_root, name)) for name in _WORKSPACE_MANIFESTS
    )
    key = (real_root, stamps)
    if (cached := _WORKSPACE_MAP_CACHE.get(key)) is not None:
        return cached
    from .workspace import discover_workspace_inventory

    inventory = discover_workspace_inventory(Path(real_root))
    mapping: dict[str, str] = {}
    if inventory.root_package is not None and inventory.root_package.name:
        mapping[inventory.root_package.name] = os.path.realpath(str(inventory.root_package.root))
    for ws in inventory.packages:
        if ws.name:
            mapping[ws.name] = os.path.realpath(str(ws.root))
    if len(_WORKSPACE_MAP_CACHE) >= _MAX_CACHE:
        _WORKSPACE_MAP_CACHE.clear()
    _WORKSPACE_MAP_CACHE[key] = mapping
    return mapping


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
        data = json.loads(Path(pkg_json).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _resolve_exports_subpath(
    pkg_dir: str, exports: object, subpath: str
) -> tuple[str | None, bool]:
    if not isinstance(exports, dict):
        return None, False
    key = f"./{subpath}" if subpath else "."
    target = exports.get(key)
    if target is None and key not in exports:
        return None, True
    if isinstance(target, str) and target.startswith("./"):
        return _safe_file_inside(os.path.join(pkg_dir, target), pkg_dir), True
    return None, True


def _resolve_in_workspace_pkg(pkg_dir: str, subpath: str) -> str | None:
    pkg_data = _package_json_dict(pkg_dir)
    if "exports" in pkg_data:
        resolved, handled = _resolve_exports_subpath(pkg_dir, pkg_data["exports"], subpath)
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
