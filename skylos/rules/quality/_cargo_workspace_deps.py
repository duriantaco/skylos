"""Detect unused `[workspace.dependencies]` entries in Cargo workspaces (SKY-U005)."""

from __future__ import annotations

import glob as globmod
import os
from pathlib import Path
import re

RULE_ID = "SKY-U005"
_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_WORKSPACE_KEY = "workspace"
_WS_SECTION = "workspace.dependencies"


def _absolute_dir(base: Path, relative: str) -> Path:
    return Path(os.path.abspath(base / relative))


def _iter_dep_tables(data: dict):
    for sec in _DEP_SECTIONS:
        tbl = data.get(sec)
        if isinstance(tbl, dict):
            yield tbl
    targets = data.get("target")
    if not isinstance(targets, dict):
        return
    for target_cfg in targets.values():
        if not isinstance(target_cfg, dict):
            continue
        for sec in _DEP_SECTIONS:
            tbl = target_cfg.get(sec)
            if isinstance(tbl, dict):
                yield tbl


def _valid_path(raw) -> bool:
    return isinstance(raw, str) and bool(raw.strip()) and "\x00" not in raw


def _path_list(raw) -> bool:
    return isinstance(raw, list) and all(_valid_path(path) for path in raw)


def _excluded_directory(path: Path, excludes: tuple[Path, ...]) -> bool:
    return any(path.is_relative_to(exclude) for exclude in excludes)


def _member_pattern(ws_dir: Path, raw: str, root: Path):
    path = _absolute_dir(ws_dir, raw)
    if not path.is_relative_to(root):
        return None
    if not globmod.has_magic(raw):
        return {path}
    if "**" in raw or ".." in Path(raw).parts:
        return None
    matched = {
        _absolute_dir(ws_dir, match) for match in globmod.iglob(raw, root_dir=ws_dir)
    }
    return matched or None


def _workspace_members(ws_dir: Path, ws_table: dict, root: Path):
    raw_members, raw_excludes = ws_table.get("members", []), ws_table.get("exclude", [])
    if not _path_list(raw_members) or not _path_list(raw_excludes):
        return None
    excludes = tuple(_absolute_dir(ws_dir, path) for path in raw_excludes)
    members = {ws_dir}
    for raw in raw_members:
        matched = _member_pattern(ws_dir, raw, root)
        if matched is None:
            return None
        if globmod.has_magic(raw):
            matched = {
                path for path in matched if not _excluded_directory(path, excludes)
            }
        members.update(matched)
    return members, excludes


def _member_dependencies(data: dict, member: Path, ws_dir: Path, ws_deps: dict):
    inherited = set()
    local_paths = set()
    specs = (
        (key, spec)
        for table in _iter_dep_tables(data)
        for key, spec in table.items()
        if isinstance(spec, dict)
    )
    for key, spec in specs:
        base = member
        if spec.get(_WORKSPACE_KEY) is True:
            if key not in ws_deps:
                return None
            inherited.add(key)
            spec = ws_deps[key]
            base = ws_dir
        if not isinstance(spec, dict) or "path" not in spec:
            continue
        path = spec["path"]
        if not _valid_path(path):
            return None
        local_paths.add(_absolute_dir(base, path))
    return inherited, local_paths


def _belongs_to_workspace(data: dict, member: Path, ws_dir: Path) -> bool:
    if member == ws_dir:
        return True
    package = data.get("package")
    if not isinstance(package, dict) or _WORKSPACE_KEY in data:
        return False
    workspace = package.get(_WORKSPACE_KEY)
    return workspace is None or (
        isinstance(workspace, str) and _absolute_dir(member, workspace) == ws_dir
    )


def _ws_dep_line(text: str, dep_key: str) -> int:
    in_section = False
    key_re = re.compile(rf"^\s*(?:{re.escape(dep_key)}|\"{re.escape(dep_key)}\")\s*=")
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if stripped.startswith("["):
            header = stripped.split("#", 1)[0].strip()
            if header == f"[{_WS_SECTION}.{dep_key}]":
                return lineno
            in_section = header == f"[{_WS_SECTION}]" or header.startswith(
                f"[{_WS_SECTION}."
            )
            continue
        if in_section and key_re.match(raw_line):
            return lineno
    return 1


def _ws_dep_finding(dep_key: str, manifest: Path, root: Path, line: int) -> dict:
    rel_manifest = manifest.relative_to(root).as_posix()
    return {
        "rule_id": RULE_ID,
        "kind": "quality",
        "severity": "LOW",
        "type": "dependency",
        "name": dep_key,
        "simple_name": dep_key,
        "message": (
            f"Unused Cargo workspace dependency '{dep_key}' in {rel_manifest} "
            "(never inherited by any workspace member)."
        ),
        "file": str(manifest),
        "basename": manifest.name,
        "line": line,
        "col": 0,
        "metadata": {
            "ecosystem": "cargo",
            "dependency": dep_key,
            "dependency_section": _WS_SECTION,
        },
    }


def _collect_workspace_inherited(
    ws_dir, ws_deps, member_scope, manifests
) -> set[str] | None:
    members, excludes = member_scope
    pending = list(members)
    inherited: set[str] = set()
    while pending:
        member = pending.pop()
        data, _ = manifests.get(member / "Cargo.toml", (None, ""))
        if data is None or not _belongs_to_workspace(data, member, ws_dir):
            return None
        dependencies = _member_dependencies(data, member, ws_dir, ws_deps)
        if dependencies is None:
            return None
        keys, path_deps = dependencies
        inherited.update(keys)
        # Cargo adds in-tree path dependencies recursively, even when their
        # directories were never named in `workspace.members`.
        implicit = {
            path
            for path in path_deps - members
            if path.is_relative_to(ws_dir) and not _excluded_directory(path, excludes)
        }
        members.update(implicit)
        pending.extend(implicit)
    return inherited


def _unused_ws_keys(ws_deps: dict, inherited: set[str]) -> list[str]:
    return [
        dep_key
        for dep_key in sorted(ws_deps)
        if isinstance(dep_key, str) and dep_key and dep_key not in inherited
    ]


def _scan_one_workspace(manifest: Path, root: Path, manifests) -> list[dict]:
    data, text = manifests[manifest]
    ws = data.get(_WORKSPACE_KEY) if isinstance(data, dict) else None
    ws_deps = ws.get("dependencies") if isinstance(ws, dict) else None
    if not isinstance(ws_deps, dict) or not ws_deps:
        return []
    member_scope = _workspace_members(manifest.parent, ws, root)
    if member_scope is None:
        return []
    inherited = _collect_workspace_inherited(
        manifest.parent, ws_deps, member_scope, manifests
    )
    if inherited is None:
        return []
    return [
        _ws_dep_finding(dep_key, manifest, root, _ws_dep_line(text, dep_key))
        for dep_key in _unused_ws_keys(ws_deps, inherited)
    ]


def scan_workspace_dependencies(
    manifests: dict[Path, tuple[dict | None, str]], root: Path
) -> list[dict]:
    """Flag `[workspace.dependencies]` entries never inherited by any workspace member."""
    findings: list[dict] = []
    for manifest in manifests:
        findings.extend(_scan_one_workspace(manifest, root, manifests))
    return findings
