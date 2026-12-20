from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import read_text_no_symlink, strip_utf8_bom

MAX_JS_API_PACKAGE_JSON_BYTES = 1_000_000
MAX_JS_API_SURFACE_SOURCE_BYTES = 1_000_000
MAX_JS_API_PACKAGES = 128
MAX_JS_API_ENTRYPOINTS_PER_PACKAGE = 512
MAX_JS_API_REEXPORT_DEPTH = 8

JS_SOURCE_SUFFIXES = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
    ".d.ts",
    ".d.mts",
    ".d.cts",
)
EXCLUDED_JS_API_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "node_modules",
    "bower_components",
    "coverage",
    "dist",
    "build",
    "out",
    "generated",
    "vendor",
    "__pycache__",
}
_LITERAL_OUTPUT_DIRS = frozenset({"dist", "out", "build"})


def read_package_json(path: Path) -> dict[str, Any]:
    text = read_text_no_symlink(
        path,
        max_bytes=MAX_JS_API_PACKAGE_JSON_BYTES,
        encoding="utf-8",
    )
    if text is None:
        return {}
    try:
        # npm and Node skip a leading byte-order mark.
        data = json.loads(strip_utf8_bom(text))
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def nearest_package_type(root: Path, entrypoint: Path) -> str | None:
    current = entrypoint.parent
    while True:
        package_json = current / "package.json"
        if package_json.is_file() and not package_json.is_symlink():
            package_type = read_package_json(package_json).get("type")
            return package_type if isinstance(package_type, str) else None
        if current == root or current.parent == current:
            return None
        try:
            current.relative_to(root)
        except ValueError:
            return None
        current = current.parent


def _first_safe_candidate(
    root: Path, base: Path, *, allow_output_dirs: bool = False
) -> Path | None:
    for candidate in _candidate_files_for_base(base):
        safe_candidate = _safe_source_file(
            root, candidate, allow_output_dirs=allow_output_dirs
        )
        if safe_candidate is not None:
            return safe_candidate
    return None


def _first_safe_from_candidates(
    root: Path,
    package_dir: Path,
    candidates: list[str],
    *,
    allow_output_dirs: bool = False,
) -> Path | None:
    for candidate in candidates:
        resolved = _first_safe_candidate(
            root, package_dir / candidate, allow_output_dirs=allow_output_dirs
        )
        if resolved is not None:
            return resolved
    return None


def _resolve_tsconfig_entrypoint(
    root: Path, package_dir: Path, stripped: str
) -> Path | None:
    from skylos.visitors.languages.typescript.resolve import _reverse_map_via_tsconfig

    for mapped in _reverse_map_via_tsconfig(str(package_dir), stripped):
        resolved = _first_safe_candidate(root, Path(mapped))
        if resolved is not None:
            return resolved
    return None


def _resolve_bundler_entrypoint(
    root: Path, package_dir: Path, stripped: str
) -> Path | None:
    from skylos.visitors.languages.typescript.bundler_entries import built_output_source

    bundler_source = built_output_source(str(package_dir), stripped)
    if bundler_source is None:
        return None
    return _first_safe_candidate(root, Path(bundler_source))


def _is_existing_literal_file(package_dir: Path, stripped: str) -> bool:
    literal_path = package_dir / stripped
    try:
        return literal_path.is_file() and not literal_path.is_symlink()
    except OSError:
        return False


def _normalize_entrypoint_target(target: str) -> str | None:
    if not isinstance(target, str):
        return None
    stripped = target.strip()
    if not stripped or "://" in target or target.startswith("node:"):
        return None
    return stripped


def _resolve_non_tsconfig_entrypoint(
    root: Path, package_dir: Path, stripped: str
) -> Path | None:
    from skylos.visitors.languages.typescript.resolve import (
        _literal_package_targets,
        _speculative_package_targets,
        _tsconfig_suppresses_js_emit,
    )

    suppressed = _tsconfig_suppresses_js_emit(str(package_dir), stripped)
    if not suppressed and (
        bundler := _resolve_bundler_entrypoint(root, package_dir, stripped)
    ):
        return bundler
    if literal := _first_safe_from_candidates(
        root,
        package_dir,
        _literal_package_targets(stripped),
        allow_output_dirs=True,
    ):
        return literal
    if _is_existing_literal_file(package_dir, stripped):
        return None
    if suppressed and (
        bundler := _resolve_bundler_entrypoint(root, package_dir, stripped)
    ):
        return bundler
    return _first_safe_from_candidates(
        root, package_dir, _speculative_package_targets(stripped)
    )


def resolve_entrypoint_target(root: Path, package_dir: Path, target: str) -> Path | None:
    stripped = _normalize_entrypoint_target(target)
    if stripped is None:
        return None
    if tsconfig := _resolve_tsconfig_entrypoint(root, package_dir, stripped):
        return tsconfig
    return _resolve_non_tsconfig_entrypoint(root, package_dir, stripped)


def _candidate_package_targets(target: str) -> list[str]:
    from skylos.visitors.languages.typescript.resolve import (
        _candidate_package_targets as _resolve_candidate_targets,
    )

    return _resolve_candidate_targets(target)
def _candidate_files_for_base(base: Path) -> list[Path]:
    candidates = [base]
    if not has_js_source_suffix(base):
        candidates.extend(Path(str(base) + suffix) for suffix in JS_SOURCE_SUFFIXES)
    candidates.extend(base / f"index{suffix}" for suffix in JS_SOURCE_SUFFIXES)
    return candidates
def _safe_source_file(
    root: Path, candidate: Path, *, allow_output_dirs: bool = False
) -> Path | None:
    try:
        if candidate.is_symlink():
            return None
        if _path_or_parent_is_symlink(root, candidate):
            return None
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    if _path_has_disallowed_part(resolved, root, allow_output_dirs=allow_output_dirs):
        return None
    if not resolved.is_file():
        return None
    if not has_js_source_suffix(resolved):
        return None
    return resolved
def _path_or_parent_is_symlink(root: Path, candidate: Path) -> bool:
    try:
        relative = candidate.relative_to(root)
    except ValueError:
        return True

    current = root
    for part in relative.parts:
        current = current / part
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False
def safe_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if len(raw) > 300:
        return None
    if any(ch in raw for ch in "\x00\r\n"):
        return None
    return raw
def has_js_source_suffix(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in JS_SOURCE_SUFFIXES)
def _path_has_disallowed_part(
    path: Path, root: Path, *, allow_output_dirs: bool = False
) -> bool:
    try:
        relative = path.resolve(strict=False).relative_to(root)
    except ValueError:
        return True
    disallowed = (
        EXCLUDED_JS_API_DIRS - _LITERAL_OUTPUT_DIRS
        if allow_output_dirs
        else EXCLUDED_JS_API_DIRS
    )
    return any(part in disallowed for part in relative.parts)


def path_has_excluded_part(path: Path, root: Path) -> bool:
    return _path_has_disallowed_part(path, root, allow_output_dirs=False)
def relative_posix(root: Path, path: Path) -> str:
    try:
        return path.resolve(strict=False).relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()
def utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
