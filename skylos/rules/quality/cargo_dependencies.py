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
from skylos.visitors.languages.rust.core import RUST_LANG, _get_parser
from skylos.visitors.languages.rust.module_paths import has_unmodeled_module_path
from skylos.visitors.languages.rust.project_model import build_project, walk_crate_modules
from skylos.visitors.languages.rust.syntax import parse_rust_source

RULE_ID = "SKY-U005"
MAX_MANIFEST_BYTES = 1_000_000
MAX_LOCKFILE_BYTES = 16_000_000
MAX_SOURCE_BYTES = 2_000_000
MAX_SOURCE_FILES = 10_000

_MANIFEST_NAME = "Cargo.toml"
_KEY_PACKAGE = "package"
_KEY_DEPS = "dependencies"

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
_AST_SKIP_NODES = frozenset(
    {
        "line_comment",
        "block_comment",
        "string_literal",
        "raw_string_literal",
        "char_literal",
    }
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_INCLUDE_MACRO_RE = re.compile(r"\binclude!\s*[(\[{]")
_FALLBACK_STRIP_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|r(#*)\"[\s\S]*?\"\1|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])'"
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
    incomplete_packages: set[Path]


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


def _workspace_index(manifests: list[Path], root: Path) -> tuple[dict[str, dict], dict[str, str]]:
    ws_deps: dict[str, dict] = {}
    lib_idents: dict[str, str] = {}
    for manifest in manifests:
        data, _ = _load_toml(manifest, root, MAX_MANIFEST_BYTES)
        if data:
            _record_manifest_workspace_meta(data, ws_deps, lib_idents)
    return ws_deps, lib_idents


def _feature_referenced_deps(data: dict) -> set[str]:
    features = data.get("features")
    if not isinstance(features, dict):
        return set()
    entries = (item for vals in features.values() if isinstance(vals, list) for item in vals if isinstance(item, str))
    return {dep for item in entries if (dep := item.removeprefix("dep:").split("/", 1)[0].removesuffix("?"))}


def _dep_line_number(manifest_text: str, dep_key: str) -> int:
    in_deps = False
    key_pattern = re.compile(rf"^\s*(?:{re.escape(dep_key)}|\"{re.escape(dep_key)}\")\s*=")
    for lineno, raw_line in enumerate(manifest_text.splitlines(), 1):
        stripped = raw_line.strip()
        if stripped.startswith("["):
            header = stripped.split("#", 1)[0].strip()
            if header == f"[{_KEY_DEPS}.{dep_key}]":
                return lineno
            in_deps = header == f"[{_KEY_DEPS}]" or header.startswith(f"[{_KEY_DEPS}.")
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


def _index_module_sources(project, package_sources, files) -> set[Path]:
    incomplete = set()
    if project is None:
        return incomplete
    for package in project.packages:
        modules = {module for crate in package.crates for module in walk_crate_modules(crate)}
        reachable = {module.file for module in modules if module is not None}
        package_sources[package.manifest].update(reachable & files)
        if not package.targets_scanned or None in modules or not reachable <= files:
            incomplete.add(package.manifest)
    return incomplete


def _is_include_macro(node, source: bytes) -> bool:
    if node.type != "macro_invocation":
        return False
    macro = node.child_by_field_name("macro")
    return macro is not None and source[macro.start_byte : macro.end_byte].decode("utf-8", "replace").rsplit("::", 1)[-1] == "include"


def _ast_identifiers(source: bytes, fpath: Path) -> tuple[set[str], bool]:
    parser = _get_parser(RUST_LANG)
    root = parse_rust_source(parser, source, fpath).root_node
    if root.has_error:
        return set(), True
    idents: set[str] = set()
    opaque = False
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _AST_SKIP_NODES:
            continue
        opaque = (
            opaque
            or _is_include_macro(node, source)
            or has_unmodeled_module_path(node)
        )
        if node.type in {"identifier", "type_identifier", "field_identifier"}:
            name = source[node.start_byte : node.end_byte].decode("utf-8", "replace").removeprefix("r#")
            if name:
                idents.add(name)
            continue
        stack.extend(reversed(node.named_children))
    return idents, opaque


def _collect_identifiers(root: Path, rs_files: set[Path]) -> tuple[set[str], bool]:
    idents: set[str] = set()
    opaque = False
    for fpath in sorted(rs_files):
        try:
            rel = fpath.relative_to(root).as_posix()
        except ValueError:
            continue
        text = read_project_text_no_symlink(root, rel, max_bytes=MAX_SOURCE_BYTES)
        if text is None:
            opaque = True
            continue
        if fpath.name == "build.rs" and "OUT_DIR" in text:
            opaque = True
        if RUST_LANG is not None:
            file_idents, file_opaque = _ast_identifiers(text.encode("utf-8", "replace"), fpath)
            idents.update(file_idents)
            opaque = opaque or file_opaque
        else:
            cleaned = _FALLBACK_STRIP_RE.sub(" ", text)
            opaque = opaque or bool(_INCLUDE_MACRO_RE.search(cleaned))
            idents.update(_IDENT_RE.findall(cleaned))
    return idents, opaque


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


def _unused_dep_finding(dep_key: str, manifest: Path, rel_manifest: str, line: int, pkg_name: str) -> dict:
    return {
        "rule_id": RULE_ID,
        "kind": "quality",
        "severity": "LOW",
        "type": "dependency",
        "name": dep_key,
        "simple_name": dep_key,
        "message": f"Unused Cargo dependency '{dep_key}' in {rel_manifest} (never referenced in package Rust sources).",
        "file": str(manifest),
        "basename": manifest.name,
        "line": line,
        "col": 0,
        "metadata": {"ecosystem": "cargo", "dependency": dep_key, _KEY_PACKAGE: pkg_name},
    }


def _collect_unused_findings(
    manifest: Path,
    text: str,
    data: dict,
    idents: set[str],
    ctx: _WorkspaceCtx,
) -> list[dict]:
    pkg_name = str(data[_KEY_PACKAGE]["name"])
    deps = data[_KEY_DEPS]
    rel_manifest = manifest.relative_to(ctx.root).as_posix()
    sibling_deps = {k.lower() for k in deps if isinstance(k, str)}
    meta = (_feature_referenced_deps(data), sibling_deps, ctx.lock_dependents)
    findings: list[dict] = []
    for dep_key, raw_spec in sorted(deps.items()):
        if not isinstance(dep_key, str) or not dep_key:
            continue
        spec = _effective_spec(dep_key, raw_spec, ctx.ws_deps)
        if _should_skip_dep(dep_key, spec, pkg_name, meta):
            continue
        if not (_candidate_crate_idents(dep_key, spec, ctx.lib_idents) & idents):
            findings.append(_unused_dep_finding(dep_key, manifest, rel_manifest, _dep_line_number(text, dep_key), pkg_name))
    return findings


def _has_scannable_deps(data: dict | None) -> bool:
    if not data:
        return False
    pkg_meta = data.get(_KEY_PACKAGE)
    deps = data.get(_KEY_DEPS)
    return isinstance(pkg_meta, dict) and bool(pkg_meta.get("name")) and isinstance(deps, dict) and bool(deps)


def _scan_manifest(manifest: Path, ctx: _WorkspaceCtx) -> list[dict]:
    if manifest in ctx.incomplete_packages and not ctx.strict:
        return []
    data, text = _load_toml(manifest, ctx.root, MAX_MANIFEST_BYTES)
    if not _has_scannable_deps(data):
        return []
    rs_files = ctx.package_sources.get(manifest, set()) | _extra_target_files(
        manifest.parent, data, ctx.files
    )
    if not rs_files or len(rs_files) > MAX_SOURCE_FILES:
        return []
    idents, src_opaque = _collect_identifiers(ctx.root, rs_files)
    if src_opaque and not ctx.strict:
        return []
    return _collect_unused_findings(manifest, text, data, idents, ctx)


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
    ws_deps, lib_idents = _workspace_index(manifests, root)
    if rust_project is None:
        rust_project = build_project(root, sources)
    if not strict and (rust_project is None or not rust_project.complete):
        return []
    package_sources = _package_file_index(manifests, sources)
    incomplete = _index_module_sources(rust_project, package_sources, sources)
    ctx = _WorkspaceCtx(
        root, _cargo_lock_dependents(root), ws_deps, lib_idents, strict,
        sources, package_sources, incomplete,
    )
    findings: list[dict] = []
    for manifest in manifests:
        findings.extend(_scan_manifest(manifest, ctx))
    return findings
