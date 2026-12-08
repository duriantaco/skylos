"""Bounded Cargo dependency usage from Cargo.toml, Cargo.lock and Rust sources.

Never executes cargo or build scripts. Uses tree-sitter-rust when available
so nested block comments, raw strings, byte strings and lifetimes are parsed
accurately. Resolves workspace-inherited dependencies and renamed `[lib] name`
path dependencies, and abstains on build.rs codegen, `include!`, or feature
unification entries.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import os
from pathlib import Path
import re

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib

from skylos.core.file_discovery import _PathMatcher, discover_source_files
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.quality._cargo_source_scan import (
    collect_doc_idents,
    collect_identifiers,
    package_target_sources,
)
from skylos.rules.quality._cargo_workspace_deps import scan_workspace_dependencies
from skylos.visitors.languages.rust.project_model import RustProject, build_project

RULE_ID = "SKY-U005"
MAX_MANIFEST_BYTES = 1_000_000
MAX_LOCKFILE_BYTES = 16_000_000
MAX_SOURCE_FILES = 10_000

_MANIFEST_NAME = "Cargo.toml"
_KEY_PACKAGE = "package"
_KEY_DEPS = "dependencies"
_KEY_DEV_DEPS = "dev-dependencies"
_KEY_BUILD_DEPS = "build-dependencies"
_ALL_DEP_SECTIONS = (_KEY_DEPS, _KEY_DEV_DEPS, _KEY_BUILD_DEPS)

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "target",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".worktrees",
    }
)
_SIDE_EFFECT_SUFFIXES = (
    "-sys",
    "_sys",
    "-derive",
    "_derive",
    "-macros",
    "_macros",
    "-macro",
    "_macro",
    "-abi",
    "-ffi",
    "-filters",
    "_filters",
    "-templates",
    "_templates",
    "-codegen",
    "_codegen",
)
_TEMPLATE_ENGINES = frozenset({"askama", "rinja", "sailfish", "maud"})
_SIDE_EFFECT_CRATES = frozenset(
    {
        "async-trait",
        "cfg-if",
        "ctor",
        "derive_more",
        "inventory",
        "jemallocator",
        "linkme",
        "mimalloc",
        "num-derive",
        "openssl-probe",
        "paste",
        "pin-project",
        "pin-project-lite",
        "rpmalloc",
        "rustls-native-certs",
        "serde_derive",
        "snmalloc-rs",
        "strum_macros",
        "thiserror",
        "tikv-jemallocator",
        "tokio-macros",
        "tracing-attributes",
        "wasm-bindgen",
        "webpki-roots",
    }
)
_FEATURE_UNIFICATION_HINTS = frozenset(
    {"vendored", "static", "js", "wasm", "wasm-bindgen", "bundled"}
)


@dataclass(frozen=True)
class _WorkspaceCtx:
    root: Path
    lock_dependents: dict[str, set[str]]
    ws_deps: dict[str, dict]
    lib_idents: dict[str, str]
    strict: bool
    files: set[Path]
    package_sources: dict[Path, set[Path]]
    build_sources: dict[Path, set[Path]]
    incomplete_packages: set[Path]
    rust_project: RustProject | None
    excluded: _PathMatcher


def _find_manifests(root: Path, exclude_folders) -> list[Path]:
    manifests: list[Path] = []
    excluded = _PathMatcher(root, exclude_folders)
    for current, dirs, files in os.walk(root):
        folder = Path(current)
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP_DIRS and not d.startswith(".")
            and not excluded(folder / d)
        )
        manifest = folder / _MANIFEST_NAME
        if _MANIFEST_NAME in files and not excluded(manifest):
            manifests.append(manifest)
    return manifests


def _load_toml(path: Path, root: Path, max_bytes: int) -> tuple[dict | None, str]:
    try:
        rel = path.relative_to(root).as_posix()
        text = read_project_text_no_symlink(root, rel, max_bytes=max_bytes)
    except ValueError:
        text = None
    if not text:
        return None, ""
    try:
        data = tomllib.loads(text)
    except Exception:
        return None, text
    return (data if isinstance(data, dict) else None), text


def _cargo_lock_dependents(root: Path) -> dict[str, set[str]]:
    data, _ = _load_toml(root / "Cargo.lock", root, MAX_LOCKFILE_BYTES)
    if not data:
        return {}
    dependents: dict[str, set[str]] = {}
    for pkg in data.get(_KEY_PACKAGE, ()):
        if not isinstance(pkg, dict):
            continue
        owner = str(pkg.get("name", ""))
        for dep_entry in pkg.get(_KEY_DEPS, ()):
            dep_name = str(dep_entry).split()[0]
            if dep_name:
                dependents.setdefault(dep_name, set()).add(owner)
    return dependents


def _record_manifest_workspace_meta(data: dict, ws_deps: dict[str, dict], lib_idents: dict[str, str]) -> None:
    ws = data.get("workspace")
    ws_table = ws.get(_KEY_DEPS) if isinstance(ws, dict) else None
    if isinstance(ws_table, dict):
        for key, spec in ws_table.items():
            if isinstance(key, str) and isinstance(spec, dict):
                ws_deps.setdefault(key, spec)
    pkg = data.get(_KEY_PACKAGE)
    lib = data.get("lib")
    if isinstance(pkg, dict) and isinstance(lib, dict):
        pkg_name, lib_name = pkg.get("name"), lib.get("name")
        if isinstance(pkg_name, str) and isinstance(lib_name, str):
            lib_idents[pkg_name] = lib_name.replace("-", "_")


def _workspace_index(manifests) -> tuple[dict[str, dict], dict[str, str]]:
    ws_deps: dict[str, dict] = {}
    lib_idents: dict[str, str] = {}
    for data, _ in manifests.values():
        if data:
            _record_manifest_workspace_meta(data, ws_deps, lib_idents)
    return ws_deps, lib_idents


def _feature_referenced_deps(data: dict) -> set[str]:
    features = data.get("features")
    if not isinstance(features, dict):
        return set()
    entries = (item for vals in features.values() if isinstance(vals, list) for item in vals if isinstance(item, str))
    return {dep for item in entries if (dep := item.removeprefix("dep:").split("/", 1)[0].removesuffix("?"))}


def _dep_line_number(manifest_text: str, dep_key: str, section: str = _KEY_DEPS) -> int:
    in_deps = False
    key_pattern = re.compile(rf"^\s*(?:{re.escape(dep_key)}|\"{re.escape(dep_key)}\")\s*=")
    for lineno, raw_line in enumerate(manifest_text.splitlines(), 1):
        stripped = raw_line.strip()
        if stripped.startswith("["):
            header = stripped.split("#", 1)[0].strip()
            if header == f"[{section}.{dep_key}]":
                return lineno
            in_deps = header == f"[{section}]" or header.startswith(f"[{section}.")
            continue
        if in_deps and key_pattern.match(raw_line):
            return lineno
    return 1


def _extra_target_files(pkg_dir: Path, data: dict, files: set[Path]) -> set[Path]:
    lib = data.get("lib")
    entries = [lib] if isinstance(lib, dict) else []
    for section in ("bin", "example", "test", "bench"):
        val = data.get(section)
        if isinstance(val, list):
            entries.extend(item for item in val if isinstance(item, dict))
    extra: set[Path] = set()
    for item in entries:
        raw_path = item.get("path")
        if isinstance(raw_path, str):
            candidate = (pkg_dir / raw_path).resolve()
            if candidate in files:
                extra.add(candidate)
    return extra


def _package_file_index(manifests: list[Path], files: set[Path]) -> dict[Path, set[Path]]:
    by_directory = {manifest.parent: manifest for manifest in manifests}
    sources = defaultdict(set)
    for path in files:
        manifest = next((by_directory[p] for p in path.parents if p in by_directory), None)
        if manifest is None:
            continue
        directories = path.parent.relative_to(manifest.parent).parts
        if not any(part in SKIP_DIRS or part.startswith(".") for part in directories):
            sources[manifest].add(path)
    return sources


def _index_module_sources(project, package_sources, files):
    incomplete = set()
    build_sources = {}
    if project is None:
        return incomplete, build_sources
    for package in project.packages:
        regular, build, complete = package_target_sources(package)
        build_sources[package.manifest] = build & files
        package_sources[package.manifest].difference_update(build - regular)
        package_sources[package.manifest].update(regular & files)
        if not complete or not (regular | build) <= files:
            incomplete.add(package.manifest)
    return incomplete, build_sources


def _effective_spec(dep_key: str, spec, ws_deps: dict[str, dict]) -> dict:
    merged: dict = {}
    if isinstance(spec, dict) and spec.get("workspace") is True and dep_key in ws_deps:
        merged.update(ws_deps[dep_key])
    if isinstance(spec, dict):
        merged.update(spec)
    return merged


def _is_feature_unified(actual_pkg: str, spec: dict, pkg_name: str, lock_dependents: dict[str, set[str]]) -> bool:
    feats = spec.get("features")
    feat_set = {str(f) for f in feats} if isinstance(feats, list) else set()
    if feat_set & _FEATURE_UNIFICATION_HINTS:
        return True
    has_override = bool(feat_set) or spec.get("default-features") is False
    return has_override and bool(lock_dependents.get(actual_pkg, set()) - {pkg_name})


def _is_template_companion(lower_pkg: str, sibling_deps: set[str]) -> bool:
    return any(
        engine in sibling_deps and lower_pkg.startswith((f"{engine}-", f"{engine}_"))
        for engine in _TEMPLATE_ENGINES
    )


def _should_skip_dep(
    dep_key: str,
    spec: dict,
    pkg_name: str,
    meta: tuple[set[str], set[str], dict[str, set[str]]],
) -> bool:
    feature_refs, sibling_deps, lock_dependents = meta
    if dep_key in feature_refs or spec.get("optional") is True:
        return True
    actual_pkg = spec[_KEY_PACKAGE] if isinstance(spec.get(_KEY_PACKAGE), str) else dep_key
    if _is_feature_unified(actual_pkg, spec, pkg_name, lock_dependents):
        return True
    lower = actual_pkg.lower()
    return lower in _SIDE_EFFECT_CRATES or lower.endswith(_SIDE_EFFECT_SUFFIXES) or _is_template_companion(lower, sibling_deps)


def _candidate_crate_idents(dep_key: str, spec: dict, lib_idents: dict[str, str]) -> set[str]:
    names = {dep_key.replace("-", "_")}
    actual_pkg = spec[_KEY_PACKAGE] if isinstance(spec.get(_KEY_PACKAGE), str) else dep_key
    if actual_pkg in lib_idents:
        names.add(lib_idents[actual_pkg])
    return names


def _unused_dep_finding(
    dep_key: str,
    manifest: Path,
    rel_manifest: str,
    line: int,
    pkg_name: str,
    section: str = _KEY_DEPS,
) -> dict:
    label = {
        _KEY_DEV_DEPS: "Cargo dev-dependency",
        _KEY_BUILD_DEPS: "Cargo build-dependency",
    }.get(section, "Cargo dependency")
    return {
        "rule_id": RULE_ID,
        "kind": "quality",
        "severity": "LOW",
        "type": "dependency",
        "name": dep_key,
        "simple_name": dep_key,
        "message": f"Unused {label} '{dep_key}' in {rel_manifest} (never referenced in package Rust sources).",
        "file": str(manifest),
        "basename": manifest.name,
        "line": line,
        "col": 0,
        "metadata": {
            "ecosystem": "cargo",
            "dependency": dep_key,
            "dependency_section": section,
            _KEY_PACKAGE: pkg_name,
        },
    }


def _all_declared_dep_keys(data: dict) -> set[str]:
    return {
        k.lower()
        for sec in _ALL_DEP_SECTIONS
        if isinstance(data.get(sec), dict)
        for k in data[sec]
        if isinstance(k, str)
    }


def _collect_section_unused(
    manifest: Path,
    text: str,
    data: dict,
    *,
    section: str,
    idents: set[str],
    ctx: _WorkspaceCtx,
) -> list[dict]:
    deps = data.get(section)
    if not isinstance(deps, dict) or not deps:
        return []
    pkg_name = str(data[_KEY_PACKAGE]["name"])
    rel_manifest = manifest.relative_to(ctx.root).as_posix()
    meta = (_feature_referenced_deps(data), _all_declared_dep_keys(data), ctx.lock_dependents)
    findings: list[dict] = []
    for dep_key, raw_spec in sorted(deps.items()):
        if not isinstance(dep_key, str) or not dep_key:
            continue
        spec = _effective_spec(dep_key, raw_spec, ctx.ws_deps)
        if _should_skip_dep(dep_key, spec, pkg_name, meta):
            continue
        if not (_candidate_crate_idents(dep_key, spec, ctx.lib_idents) & idents):
            line = _dep_line_number(text, dep_key, section)
            findings.append(_unused_dep_finding(dep_key, manifest, rel_manifest, line, pkg_name, section))
    return findings


def _has_scannable_deps(data: dict | None) -> bool:
    if not data:
        return False
    pkg_meta = data.get(_KEY_PACKAGE)
    if not isinstance(pkg_meta, dict) or not pkg_meta.get("name"):
        return False
    return any(isinstance(data.get(sec), dict) and bool(data[sec]) for sec in _ALL_DEP_SECTIONS)


def _scan_regular_and_dev_deps(
    manifest: Path, text: str, data: dict, rs_files: set[Path], ctx: _WorkspaceCtx
) -> list[dict]:
    idents, src_opaque, _ = collect_identifiers(ctx.root, rs_files)
    if src_opaque and not ctx.strict:
        return []
    findings = _collect_section_unused(
        manifest, text, data, section=_KEY_DEPS, idents=idents, ctx=ctx
    )
    if isinstance(data.get(_KEY_DEV_DEPS), dict) and data[_KEY_DEV_DEPS]:
        doc_idents, docs_opaque = collect_doc_idents(
            ctx.root, rs_files, ctx.rust_project, ctx.excluded
        )
        if not docs_opaque or ctx.strict:
            findings.extend(
                _collect_section_unused(
                    manifest, text, data, section=_KEY_DEV_DEPS, idents=idents | doc_idents, ctx=ctx
                )
            )
    return findings


def _scan_manifest(manifest: Path, data, text: str, ctx: _WorkspaceCtx) -> list[dict]:
    if manifest in ctx.incomplete_packages and not ctx.strict:
        return []
    if not _has_scannable_deps(data):
        return []
    rs_files = ctx.package_sources.get(manifest, set()) | _extra_target_files(
        manifest.parent, data, ctx.files
    )
    build_files = ctx.build_sources.get(manifest, set())
    if not rs_files or len(rs_files | build_files) > MAX_SOURCE_FILES:
        return []
    build_findings, build_open = _scan_build_deps(manifest, text, data, ctx, build_files)
    if build_open and not ctx.strict:
        return build_findings
    return _scan_regular_and_dev_deps(manifest, text, data, rs_files, ctx) + build_findings


def _scan_build_deps(manifest, text, data, ctx, build_files):
    build_idents, build_opaque, generates_code = collect_identifiers(ctx.root, build_files)
    build_open = build_opaque or generates_code
    if manifest not in ctx.build_sources or (build_opaque and not ctx.strict):
        return [], build_open
    findings = _collect_section_unused(
        manifest, text, data, section=_KEY_BUILD_DEPS, idents=build_idents, ctx=ctx
    )
    return findings, build_open


def _source_inventory(root, files, exclude_folders) -> set[Path]:
    if files is None:
        files = discover_source_files(
            root, (".rs",), exclude_folders=sorted(SKIP_DIRS | set(exclude_folders or ())),
        )
    return {
        path for path in map(Path, files)
        if path.suffix == ".rs" and path.is_relative_to(root)
    }


def scan_cargo_dependencies(
    project_root: str | Path,
    *,
    complete_scope: bool = True,
    strict: bool = False,
    files=None,
    exclude_folders=None,
    rust_project=None,
) -> list[dict]:
    if not complete_scope:
        return []
    root = Path(project_root).resolve()
    sources = _source_inventory(root, files, exclude_folders)
    if not sources:
        return []
    manifests = _find_manifests(root, exclude_folders)
    if not manifests:
        return []
    manifest_data = {manifest: _load_toml(manifest, root, MAX_MANIFEST_BYTES) for manifest in manifests}
    ws_deps, lib_idents = _workspace_index(manifest_data)
    if rust_project is None:
        rust_project = build_project(root, sources)
    if not strict and (rust_project is None or not rust_project.complete):
        return []
    package_sources = _package_file_index(manifests, sources)
    incomplete, build_sources = _index_module_sources(rust_project, package_sources, sources)
    ctx = _WorkspaceCtx(
        root, _cargo_lock_dependents(root), ws_deps, lib_idents, strict,
        sources, package_sources, build_sources, incomplete, rust_project,
        _PathMatcher(root, exclude_folders),
    )
    findings: list[dict] = []
    for manifest, (data, text) in manifest_data.items():
        findings.extend(_scan_manifest(manifest, data, text, ctx))
    findings.extend(scan_workspace_dependencies(manifest_data, root))
    return findings
