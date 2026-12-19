"""Wildcard package exports that publish declarations but not values."""

from __future__ import annotations

import os
from pathlib import Path

from .package_export_config import _config

MAX_EXPORT_PATTERNS = 128
MAX_EXPORT_TRAVERSAL_STEPS = 512
MAX_EXPORT_TRAVERSAL_DEPTH = 16
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_TYPE_CONDITIONS = frozenset({"types", "typings"})


def safe_relative_target(value) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("./")
        and "\\" not in value
        and not any(char in value for char in "?[]{}%")
        and not any(
            part in {".", "..", "node_modules"} for part in value.split("/")[1:]
        )
    )


def _capturing_dict_targets(mapping: dict, condition, budget: dict, visited: set[int], depth: int):
    obj_id = id(mapping)
    if obj_id in visited:
        return
    visited.add(obj_id)
    for key, target in mapping.items():
        if budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
            return
        if isinstance(key, str) and not key.startswith("."):
            yield from _capturing_targets(
                target,
                key if condition is None else condition,
                state=budget,
                seen_ids=visited,
                depth=depth + 1,
            )


def _capturing_list_targets(items: list, condition, budget: dict, visited: set[int], depth: int):
    obj_id = id(items)
    if obj_id in visited:
        return
    visited.add(obj_id)
    for item in items:
        if budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
            return
        yield from _capturing_targets(
            item, condition, state=budget, seen_ids=visited, depth=depth + 1
        )


def _capturing_targets(
    value,
    condition=None,
    *,
    state: dict | None = None,
    seen_ids: set[int] | None = None,
    depth: int = 0,
):
    """``(condition, target)`` for every target with one ``*`` capture."""
    budget = state if state is not None else {"steps": 0}
    visited = seen_ids if seen_ids is not None else set()
    if depth > MAX_EXPORT_TRAVERSAL_DEPTH or budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
        return
    budget["steps"] += 1
    if isinstance(value, str):
        if value.count("*") == 1:
            yield condition, value
    elif isinstance(value, dict):
        yield from _capturing_dict_targets(value, condition, budget, visited, depth)
    elif isinstance(value, list):
        yield from _capturing_list_targets(value, condition, budget, visited, depth)


def is_types_only_export(value) -> bool:
    targets = list(_capturing_targets(value))
    return bool(targets) and all(
        condition in _TYPE_CONDITIONS or target.endswith(_DECLARATION_SUFFIXES)
        for condition, target in targets
    )


def _types_only_targets(exports):
    """Declaration targets of wildcard keys that expose types, not values.

    ``"./*": {"types": "./dist/types/*.d.ts"}`` publishes one declaration file
    per module; a runtime target that does not capture the module
    (``"default": "./dist/index.js"``) does not expose its values either.
    """
    if not isinstance(exports, dict):
        return []
    found = []
    for key in list(exports)[:MAX_EXPORT_PATTERNS]:
        if not isinstance(key, str) or not key.startswith("./") or key.count("*") != 1:
            continue
        if not is_types_only_export(exports[key]):
            continue
        targets = list(_capturing_targets(exports[key]))
        found.extend(
            target
            for _condition, target in targets
            if safe_relative_target(target) and target.split("*")[1].endswith(_DECLARATION_SUFFIXES)
        )
    return found


def _within(path, directory):
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


def _declaration_source_bases(package_root, prefix, analysed, project_root):
    """Source folders whose modules a declaration prefix (``dist/types/x/``)
    publishes: the tsconfig ``outDir``→``rootDir`` layout when the package
    states one, else the nearest existing folder named by the prefix's tail
    (``x``) beside the package or one of its parents in the project."""
    root = Path(package_root).resolve()
    project = Path(project_root).resolve()
    parts = [part for part in prefix.strip("/").split("/") if part]
    for name in ("tsconfig.build.json", "tsconfig.json"):
        config = _config(root / name, project) if (root / name).is_file() else None
        if config is None:
            continue
        options = config[0]
        out_dir, root_dir = options.get("declarationDir", options.get("outDir")), options.get("rootDir")
        if not isinstance(out_dir, Path) or not isinstance(root_dir, Path):
            continue
        emitted = root.joinpath(*parts)
        if emitted == out_dir or emitted.is_relative_to(out_dir):
            base = root_dir / emitted.relative_to(out_dir)
            if any(_within(path, str(base)) for path in analysed):
                return [str(base)]
    ancestors = [root, *(parent for parent in root.parents if parent.is_relative_to(project))]
    for start in range(len(parts) + 1):
        tail = parts[start:]
        if not tail:
            break
        for ancestor in ancestors:
            base = str(ancestor.joinpath(*tail))
            if any(_within(path, base) for path in analysed):
                return [base]
    return []


def types_only_pattern_files(package_root, exports, analysed, project_root):
    """Analysed sources published only as declarations by a wildcard export.

    Their type exports are public API; their values are not importable
    through that subpath, so value checks still apply.
    """
    targets = _types_only_targets(exports)
    if not targets:
        return set()
    result = set()
    for target in targets:
        prefix = target[2:].split("*")[0]
        directory = prefix if prefix.endswith("/") else prefix.rsplit("/", 1)[0] + "/"
        for base in _declaration_source_bases(package_root, directory, analysed, project_root):
            result.update(
                path
                for path in analysed
                if _within(path, base) and not path.endswith(_DECLARATION_SUFFIXES)
            )
    return result
