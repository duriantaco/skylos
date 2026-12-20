"""Bounded source proof for package.json export patterns; never runs a build."""

from __future__ import annotations

import os
from pathlib import Path
import re

from .package_export_config import _config
from .package_types_exports import (
    MAX_EXPORT_PATTERNS as _MAX_PATTERNS,
    MAX_EXPORT_TRAVERSAL_DEPTH as _MAX_EXPORT_TRAVERSAL_DEPTH,
    MAX_EXPORT_TRAVERSAL_STEPS as _MAX_EXPORT_TRAVERSAL_STEPS,
    is_types_only_export as _is_types_only,
    safe_relative_target as _safe_relative,
    types_only_pattern_files,
    types_only_pattern_files_with_status,
)
from .resolve import _package_target_variants
from .safe_glob import MAX_TYPESCRIPT_GLOB_MATCHES, safe_glob_paths

__all__ = (
    "package_export_pattern_files",
    "package_export_pattern_files_with_status",
    "types_only_pattern_files",
    "types_only_pattern_files_with_status",
)

_SOURCE_SUFFIXES = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_MAX_EXPORT_KEYS = 512


def _is_condition_mapping(value) -> bool:
    return isinstance(value, dict) and not any(
        isinstance(key, str) and key.startswith(".") for key in value
    )


def _iter_condition_targets(
    mapping: dict, budget: dict, visited: set[int], emitted: set[str], depth: int
):
    obj_id = id(mapping)
    if obj_id in visited:
        return
    visited.add(obj_id)
    for condition, target in mapping.items():
        if budget["steps"] >= _MAX_EXPORT_TRAVERSAL_STEPS:
            budget["truncated"] = True
            return
        yield from _target_strings(
            target,
            state=budget,
            seen_ids=visited,
            seen_values=emitted,
            depth=depth + 1,
        )
        # Later conditions cannot follow an unconditional default arm.
        if condition == "default":
            break


def _target_strings(
    value,
    *,
    state: dict | None = None,
    seen_ids: set[int] | None = None,
    seen_values: set[str] | None = None,
    depth: int = 0,
):
    budget = state if state is not None else {"steps": 0, "truncated": False}
    visited = seen_ids if seen_ids is not None else set()
    emitted = seen_values if seen_values is not None else set()
    if depth > _MAX_EXPORT_TRAVERSAL_DEPTH or budget["steps"] >= _MAX_EXPORT_TRAVERSAL_STEPS:
        budget["truncated"] = True
        return
    budget["steps"] += 1
    if isinstance(value, str):
        if value not in emitted:
            emitted.add(value)
            yield value
        return
    if _is_condition_mapping(value):
        yield from _iter_condition_targets(value, budget, visited, emitted, depth)
    # Array fallback and malformed mixed maps are not publication proofs.


def _inside(path, root):
    return Path(path).resolve().is_relative_to(root)


def _glob_matches(path, pattern):
    # TypeScript **/ includes zero directory segments, unlike Path.match.
    escaped = re.escape(pattern.replace(os.sep, "/"))
    regex = (
        escaped.replace(r"\*\*/", "(?:.*/)?")
        .replace(r"\*\*", ".*")
        .replace(r"\*", "[^/]*")
        .replace(r"\?", "[^/]")
    )
    return re.fullmatch(regex, str(path).replace(os.sep, "/")) is not None


def _selected_source(path, selection):
    if any(
        part in {"node_modules", "bower_components", "jspm_packages"}
        for part in path.parts
    ):
        return False
    if any(
        _glob_matches(path, pattern) or str(path).startswith(pattern.rstrip("/") + "/")
        for pattern in selection.get("exclude", [])
    ):
        return False
    includes = selection.get("include")
    files = selection.get("files", [])
    if str(path) in files:
        return True
    if includes is not None:
        return any(_glob_matches(path, pattern) for pattern in includes)
    return "files" not in selection


def _owned_source(path, root):
    current = path.parent
    while current != root:
        if not current.is_relative_to(root) or (current / "package.json").is_file():
            return False
        current = current.parent
    return True


def _emitted_suffix(path, declaration, options):
    if declaration:
        return {
            ".ts": ".d.ts",
            ".tsx": ".d.ts",
            ".mts": ".d.mts",
            ".cts": ".d.cts",
        }.get(path.suffix)
    if options.get("emitDeclarationOnly") is True:
        return None
    jsx = options.get("jsx")
    if path.suffix == ".tsx" and isinstance(jsx, str) and jsx == "preserve":
        return ".jsx"
    return {".ts": ".js", ".tsx": ".js", ".mts": ".mjs", ".cts": ".cjs"}.get(
        path.suffix
    )


def _pattern_capture(pattern, value):
    if pattern.count("*") != 1:
        return None
    before, after = pattern.split("*")
    if not value.startswith(before) or not value.endswith(after):
        return None
    end = len(value) - len(after) if after else len(value)
    capture = value[len(before) : end]
    return (
        capture
        if capture
        and "%" not in capture
        and not any(part in {".", "..", "node_modules"} for part in capture.split("/"))
        else None
    )


def _selected_key(exports, key, subpath):
    if subpath in exports:
        return key == subpath
    patterns = [
        candidate
        for candidate in exports
        if _pattern_capture(candidate, subpath) is not None
    ]
    if not patterns:
        return False
    winner = max(
        patterns, key=lambda candidate: (len(candidate.split("*")[0]), len(candidate))
    )
    return key == winner


def _direct_pattern_candidates(root: Path, target: str, sources_fn) -> list:
    direct = root / target
    directory = Path(str(direct).split("*")[0]).parent
    if not _inside(directory, root):
        return []
    return [
        (Path(path), "./" + Path(path).relative_to(root).as_posix())
        for path in sources_fn(directory)
        if _pattern_capture(target, "./" + Path(path).relative_to(root).as_posix())
        is not None
    ]


def _layout_output_dir(options: dict, declaration: bool) -> Path | None:
    output = (
        options.get("declarationDir", options.get("outDir"))
        if declaration
        else options.get("outDir")
    )
    if not isinstance(output, Path):
        return None
    if (
        declaration
        and options.get("declaration") is not True
        and options.get("emitDeclarationOnly") is not True
    ):
        return None
    return output


def _layout_pattern_candidates(
    root: Path, target: str, options: dict, selection: dict, sources_fn
) -> list:
    declaration = target.endswith((".d.ts", ".d.mts", ".d.cts"))
    output = _layout_output_dir(options, declaration)
    if output is None:
        return []
    found = []
    for name in sources_fn(options["rootDir"]):
        source = Path(name)
        suffix = (
            _emitted_suffix(source, declaration, options)
            if _selected_source(source, selection)
            else None
        )
        if suffix is None:
            continue
        relative = source.relative_to(options["rootDir"]).with_suffix(suffix)
        emitted = "./" + (output / relative).relative_to(root).as_posix()
        variants = _package_target_variants(str(source.with_suffix(suffix)))
        if str(source) in variants and _pattern_capture(target, emitted) is not None:
            found.append((source, emitted))
    return found


def _pattern_target_candidates(root, target, layouts, sources_fn):
    candidates = _direct_pattern_candidates(root, target, sources_fn)
    for options, selection in layouts:
        candidates.extend(
            _layout_pattern_candidates(root, target, options, selection, sources_fn)
        )
    return candidates


def _load_emit_layouts(root: Path, config_state: dict) -> list:
    config_memo: dict[tuple[Path, Path], tuple[dict, dict] | None] = {}
    layouts = []
    for name in ("tsconfig.json", "tsconfig.build.json"):
        config = _config(root / name, root, memo=config_memo, state=config_state)
        if (
            config is not None
            and isinstance(config[0].get("rootDir"), Path)
            and config[0].get("noEmit") is not True
            and "outFile" not in config[0]
        ):
            layouts.append(config)
    return layouts


def _accepted_pattern_sources(
    exports: dict, key: str, target: str, root: Path, layouts: list, sources_fn
) -> set[str]:
    found: set[str] = set()
    for source, emitted in _pattern_target_candidates(root, target, layouts, sources_fn):
        if (
            not _inside(source, root)
            or source.is_symlink()
            or not _owned_source(source, root)
        ):
            continue
        captured = _pattern_capture(target, emitted)
        if captured is not None and _selected_key(
            exports, key, key.replace("*", captured)
        ):
            found.add(str(source.resolve()))
    return found


def _wildcard_key_sources(
    exports: dict, key: str, value, context: tuple
) -> tuple[set[str], bool]:
    root, layouts, sources_fn, traversal_state = context
    targets = list(_target_strings(value, state=traversal_state))
    truncated = len(targets) > _MAX_PATTERNS
    found: set[str] = set()
    for target in targets[:_MAX_PATTERNS]:
        if _safe_relative(target) and target.count("*") == 1:
            found.update(
                _accepted_pattern_sources(exports, key, target, root, layouts, sources_fn)
            )
    return found, truncated


def _collect_wildcard_export_files(
    exports: dict, root: Path, layouts: list, sources_fn, traversal_state: dict
) -> tuple[set[str], bool]:
    context = (root, layouts, sources_fn, traversal_state)
    wildcard_keys = [
        key for key in exports if _safe_relative(key) and key.count("*") == 1
    ]
    truncated = len(wildcard_keys) > _MAX_PATTERNS
    result: set[str] = set()
    for key in wildcard_keys[:_MAX_PATTERNS]:
        if _is_types_only(exports[key]):
            continue
        found, key_truncated = _wildcard_key_sources(exports, key, exports[key], context)
        result.update(found)
        truncated |= key_truncated
    return result, truncated


def package_export_pattern_files_with_status(
    package_root, exports
) -> tuple[set[str], bool]:
    """Return ``(matched_files, truncated)`` for declared wildcard exports."""
    if not isinstance(exports, dict) or any(
        not isinstance(key, str) or not key.startswith(".") for key in exports
    ):
        return set(), False
    if len(exports) > _MAX_EXPORT_KEYS:
        return set(), True

    root = Path(package_root).resolve()
    config_state = {"steps": 0, "truncated": False}
    layouts = _load_emit_layouts(root, config_state)
    glob_state = {"truncated": bool(config_state["truncated"])}
    cache: dict[Path, list[str]] = {}

    def sources(directory):
        directory = Path(directory)
        if directory not in cache:
            matches = safe_glob_paths(
                str(root),
                str(directory / "**/*"),
                allowed_suffixes=_SOURCE_SUFFIXES,
                max_matches=MAX_TYPESCRIPT_GLOB_MATCHES + 1,
            )
            if len(matches) > MAX_TYPESCRIPT_GLOB_MATCHES:
                glob_state["truncated"] = True
                cache[directory] = []
            else:
                cache[directory] = sorted(set(matches))
        return cache[directory]

    traversal_state = {"steps": 0, "truncated": False}
    result, pattern_truncated = _collect_wildcard_export_files(
        exports, root, layouts, sources, traversal_state
    )
    truncated = (
        glob_state["truncated"]
        or pattern_truncated
        or bool(traversal_state["truncated"])
    )
    return result, truncated


def package_export_pattern_files(package_root, exports):
    """Return only declared, owned wildcard-interface sources with emit proof."""
    return package_export_pattern_files_with_status(package_root, exports)[0]
