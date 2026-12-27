"""tsconfig emit layout for package export proof: bounded ``extends`` merging."""

from __future__ import annotations

import os
from pathlib import Path

from .resolve import _resolve_extends_path
from .workspace import _load_jsonc

_MAX_EXTENDS_PARENTS = 16
_MAX_EXTENDS_STEPS = 128
_PATH_COMPILER_OPTIONS = frozenset({"rootDir", "outDir", "declarationDir", "baseUrl"})


def _expand_config_dir(value: str, config_dir: Path) -> str:
    if "${configDir}" in value:
        return value.replace("${configDir}", str(config_dir))
    return value


def _extends_list(data: dict) -> list[str] | None:
    if "extends" not in data:
        return []
    parent = data["extends"]
    if isinstance(parent, str):
        return [parent]
    if (
        isinstance(parent, list)
        and len(parent) <= _MAX_EXTENDS_PARENTS
        and all(isinstance(item, str) for item in parent)
    ):
        return parent
    return None


def _apply_compiler_options(
    options: dict,
    own_options: object,
    config_parent: Path,
    effective_config_dir: Path,
    root: Path,
) -> bool:
    if not isinstance(own_options, dict):
        return False
    for key, value in own_options.items():
        if key not in _PATH_COMPILER_OPTIONS:
            options[key] = value
            continue
        if not isinstance(value, str):
            return False
        expanded = _expand_config_dir(value, effective_config_dir)
        if "${" in expanded:
            options[key] = expanded
            continue
        resolved_value = (config_parent / expanded).resolve()
        if not resolved_value.is_relative_to(root):
            return False
        options[key] = resolved_value
    return True


def _apply_selection_fields(
    selection: dict,
    data: dict,
    config_parent: Path,
    effective_config_dir: Path,
) -> bool:
    for key in ("include", "exclude", "files"):
        if key not in data:
            continue
        raw = data[key]
        if not isinstance(raw, list) or any(not isinstance(value, str) for value in raw):
            return False
        resolved = [
            os.path.normpath(
                str(config_parent / _expand_config_dir(value, effective_config_dir))
            )
            for value in raw
        ]
        selection[key] = (
            resolved
            if key == "files"
            else [pattern.replace(os.sep, "/") for pattern in resolved]
        )
    return True


def _merge_config_parents(
    parents: list[str],
    config_parent: Path,
    root: Path,
    next_seen: set[Path],
    *,
    effective_config_dir: Path,
    shared_memo: dict[tuple[Path, Path], tuple[dict, dict] | None],
    budget: dict,
) -> tuple[dict, dict] | None:
    options: dict = {}
    selection: dict = {}
    for parent in parents:
        parent_path = _resolve_extends_path(str(config_parent), parent)
        if parent_path is None:
            return None
        inherited = _config(
            parent_path,
            root,
            next_seen,
            effective_config_dir,
            memo=shared_memo,
            state=budget,
        )
        if inherited is None:
            return None
        options.update(inherited[0])
        selection.update(inherited[1])
    return options, selection


def _load_config_data(
    path: Path, root: Path, seen: set, budget: dict
) -> tuple[dict, list[str]] | None:
    if budget["steps"] >= _MAX_EXTENDS_STEPS:
        budget["truncated"] = True
        return None
    if path in seen or len(seen) >= 8 or not path.is_relative_to(root):
        return None
    budget["steps"] += 1
    data = _load_jsonc(path)
    parents = _extends_list(data) if data else None
    return (data, parents) if parents is not None else None


def _apply_config_data(
    merged: tuple[dict, dict] | None,
    data: dict,
    config_parent: Path,
    *,
    effective_config_dir: Path,
    root: Path,
) -> tuple[dict, dict] | None:
    if merged is None:
        return None
    options, selection = merged
    if not _apply_compiler_options(
        options, data.get("compilerOptions", {}), config_parent, effective_config_dir, root
    ):
        return None
    if not _apply_selection_fields(selection, data, config_parent, effective_config_dir):
        return None
    return options, selection


def _init_config_state(path, seen, config_dir, memo, state):
    resolved = Path(path).resolve()
    return (
        resolved,
        set() if seen is None else seen,
        resolved.parent if config_dir is None else config_dir,
        {} if memo is None else memo,
        state if state is not None else {"steps": 0, "truncated": False},
    )


def _config(
    path,
    root,
    seen=None,
    config_dir: Path | None = None,
    *,
    memo: dict[tuple[Path, Path], tuple[dict, dict] | None] | None = None,
    state: dict | None = None,
):
    path, seen, effective_config_dir, shared_memo, budget = _init_config_state(
        path, seen, config_dir, memo, state
    )
    cache_key = (path, effective_config_dir)
    if path not in seen and cache_key in shared_memo:
        return shared_memo[cache_key]
    loaded = _load_config_data(path, root, seen, budget)
    if loaded is None:
        return None
    data, parents = loaded
    merged = _merge_config_parents(
        parents,
        path.parent,
        root,
        seen | {path},
        effective_config_dir=effective_config_dir,
        shared_memo=shared_memo,
        budget=budget,
    )
    result = _apply_config_data(
        merged,
        data,
        path.parent,
        effective_config_dir=effective_config_dir,
        root=root,
    )
    if result is not None and not budget["truncated"]:
        shared_memo[cache_key] = result
    return result
