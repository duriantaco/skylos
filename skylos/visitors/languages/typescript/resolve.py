from __future__ import annotations

import json
import os
import posixpath
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from skylos.visitors.languages.typescript.workspace import (
    _load_jsonc,
    discover_workspace_inventory,
)

_SOURCE_EXTENSIONS = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
)

# The ``index.*`` entries are appended to a candidate directory, so they need
# the platform separator: a hard-coded "/" produces ``dir/index.ts`` on
# Windows, which ``os.path.isfile`` accepts but callers never see spelled the
# same way as the path they compare against.
_SOURCE_FILE_SUFFIXES = _SOURCE_EXTENSIONS + tuple(
    os.sep + "index" + extension for extension in _SOURCE_EXTENSIONS
)

_DECLARED_WORKSPACE_SOURCES = {
    "package.json:workspaces",
    "pnpm-workspace.yaml",
    "lerna.json:packages",
    "rush.json:projects",
    "tsconfig.json:references",
}

_TSCONFIG_OUTPUT_NAMES = (
    "tsconfig.json",
    "tsconfig.build.json",
    "tsconfig.esm.json",
    "tsconfig.cjs.json",
    "tsconfig.lib.json",
)
_COMPILED_OUTPUT_DIRS = ("dist", "out")
_SPECULATIVE_OUTPUT_DIRS = ("dist", "out", "build", "lib", "cjs", "esm")
_NESTED_FORMAT_DIRS = ("esm", "cjs", "es", "umd", "browser", "node", "types")
_MAX_TSCONFIG_EXTENDS_STEPS = 256
_MAX_EXPORT_CONDITION_STEPS = 256
_MAX_OUTPUT_SPECS_CACHE = 2048


def _sanitize_module_specifier(source: str) -> str:
    if "!" in source:
        source = source.rpartition("!")[2]
    if "?" in source:
        source = source.partition("?")[0]
    return source


def _expand_config_dir(value: str, config_dir: str) -> str:
    if "${configDir}" not in value:
        return value
    return value.replace("${configDir}", config_dir or ".")


def _resolve_tsconfig_option_path(base_dir: str, value: str, config_dir: str) -> str:
    expanded = _expand_config_dir(value, config_dir)
    if os.path.isabs(expanded):
        return os.path.normpath(expanded)
    return os.path.normpath(os.path.join(base_dir, expanded))


def _extends_entries(data: dict) -> list[str]:
    extends = data.get("extends")
    if isinstance(extends, str):
        return [extends] if extends else []
    if isinstance(extends, list):
        return [item for item in extends if isinstance(item, str) and item]
    return []


def _find_nearest_tsconfig(start_path: str, stop_dir: str | None = None) -> str | None:
    current = os.path.dirname(os.path.realpath(start_path))
    stop_real = os.path.realpath(stop_dir) if stop_dir else None

    while True:
        candidate = _tsconfig_in_dir(current)
        if candidate is not None:
            return candidate

        if stop_real and current == stop_real:
            break

        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return None


def _tsconfig_in_dir(directory: str) -> str | None:
    for name in ("tsconfig.json", "tsconfig.base.json"):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def _resolve_in_node_modules_dir(
    nm_dir: str, pkg_parts: list[str], subpath: str, extends: str
) -> tuple[str | None, bool]:
    from .workspace_extends import resolve_tsconfig_in_package_dir_with_status

    pkg_dir = os.path.join(nm_dir, *pkg_parts)
    if os.path.isdir(pkg_dir):
        return resolve_tsconfig_in_package_dir_with_status(
            os.path.realpath(pkg_dir), subpath
        )
    if subpath:
        return None, False
    direct = os.path.join(nm_dir, extends)
    for candidate in (direct, direct + ".json"):
        if os.path.isfile(candidate):
            return candidate, True
    return None, False


def _resolve_node_modules_extends(tsconfig_dir: str, extends: str) -> str | None:
    from .workspace_extends import (
        _split_package_specifier,
        resolve_workspace_tsconfig_extends,
    )

    parsed = _split_package_specifier(extends)
    if parsed is None:
        return None
    pkg_name, subpath = parsed
    pkg_parts = pkg_name.split("/")
    current = os.path.realpath(tsconfig_dir)
    while True:
        resolved, handled = _resolve_in_node_modules_dir(
            os.path.join(current, "node_modules"), pkg_parts, subpath, extends
        )
        if resolved is not None or handled:
            return resolved
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return resolve_workspace_tsconfig_extends(tsconfig_dir, extends)


def _resolve_extends_path(tsconfig_dir: str, extends: str) -> str | None:
    if not extends:
        return None

    candidates: list[str] = []
    if os.path.isabs(extends):
        candidates.append(extends)
    else:
        candidates.append(os.path.normpath(os.path.join(tsconfig_dir, extends)))

    if not extends.endswith(".json"):
        if os.path.isabs(extends):
            candidates.append(extends + ".json")
        else:
            candidates.append(
                os.path.normpath(os.path.join(tsconfig_dir, extends + ".json"))
            )

    seen: set[str] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if os.path.isfile(candidate):
            return candidate

    if not os.path.isabs(extends) and not extends.startswith("."):
        return _resolve_node_modules_extends(tsconfig_dir, extends)
    return None


def _parse_tsconfig_paths(
    tsconfig_path: str,
) -> tuple[str | None, dict[str, list[str]]]:
    effective_config_dir = os.path.dirname(tsconfig_path) or "."
    base, raw_paths_entry = _inherited_paths(tsconfig_path, set())
    if raw_paths_entry is None:
        return base, {}
    raw_paths, defining_dir = raw_paths_entry
    path_base = base or defining_dir
    resolved_paths = {
        key: [
            _resolve_tsconfig_option_path(path_base, item, effective_config_dir)
            for item in items
        ]
        for key, items in raw_paths.items()
    }
    return base, resolved_paths


def _load_tsconfig_step(
    tsconfig_path: str,
    seen: set[str],
    config_dir: str | None,
    budget: list[int],
) -> tuple[dict, str, str, str, set[str]] | None:
    if budget[0] >= _MAX_TSCONFIG_EXTENDS_STEPS:
        return None
    real_path = os.path.realpath(tsconfig_path)
    if real_path in seen or len(seen) >= 16:
        return None
    budget[0] += 1
    data = _load_jsonc(Path(tsconfig_path))
    if not data:
        return None
    tsconfig_dir = os.path.dirname(tsconfig_path)
    effective_config_dir = config_dir if config_dir is not None else (tsconfig_dir or ".")
    return data, real_path, tsconfig_dir, effective_config_dir, seen | {real_path}


def _collect_raw_tsconfig_paths(compiler_opts: dict) -> dict[str, list[str]]:
    raw_paths = compiler_opts.get("paths")
    if not isinstance(raw_paths, dict):
        return {}
    return {
        key: [item for item in value if isinstance(item, str)]
        for key, value in raw_paths.items()
        if isinstance(value, list)
    }


def _tsconfig_cache_key(
    tsconfig_path: str, config_dir: str | None
) -> tuple[str, str, tuple[str, str]]:
    real_path = os.path.realpath(tsconfig_path)
    tsconfig_dir = os.path.dirname(tsconfig_path)
    effective_config_dir = config_dir if config_dir is not None else (tsconfig_dir or ".")
    return real_path, effective_config_dir, (real_path, effective_config_dir)


_RawPathsEntry = tuple[dict[str, list[str]], str]


def _inherit_parent_paths(
    data: dict,
    tsconfig_dir: str,
    effective_config_dir: str,
    next_seen: set[str],
    shared_memo: dict[tuple[str, str], tuple[str | None, _RawPathsEntry | None]],
    shared_budget: list[int],
) -> tuple[str | None, _RawPathsEntry | None]:
    parent_base: str | None = None
    parent_paths: _RawPathsEntry | None = None
    for ext in _extends_entries(data):
        if shared_budget[0] >= _MAX_TSCONFIG_EXTENDS_STEPS:
            break
        ext_path = _resolve_extends_path(tsconfig_dir, ext)
        if not ext_path:
            continue
        ext_base, ext_paths = _inherited_paths(
            ext_path,
            next_seen,
            config_dir=effective_config_dir,
            memo=shared_memo,
            budget=shared_budget,
        )
        if ext_base is not None:
            parent_base = ext_base
        if ext_paths is not None:
            parent_paths = ext_paths
    return parent_base, parent_paths


def _apply_own_paths(
    data: dict,
    tsconfig_dir: str,
    effective_config_dir: str,
    parent_base: str | None,
    parent_paths: _RawPathsEntry | None,
) -> tuple[str | None, _RawPathsEntry | None]:
    compiler_opts = data.get("compilerOptions")
    if not isinstance(compiler_opts, dict):
        return parent_base, parent_paths
    base_url = compiler_opts.get("baseUrl")
    base_url_abs = (
        _resolve_tsconfig_option_path(tsconfig_dir, base_url, effective_config_dir)
        if isinstance(base_url, str)
        else parent_base
    )
    if isinstance(compiler_opts.get("paths"), dict):
        return base_url_abs, (_collect_raw_tsconfig_paths(compiler_opts), tsconfig_dir)
    return base_url_abs, parent_paths


def _inherited_paths(
    tsconfig_path: str,
    seen: set[str],
    *,
    config_dir: str | None = None,
    memo: dict[tuple[str, str], tuple[str | None, _RawPathsEntry | None]] | None = None,
    budget: list[int] | None = None,
) -> tuple[str | None, _RawPathsEntry | None]:
    """TypeScript 5.9 extends semantics: later `paths` replace earlier maps."""
    shared_memo = {} if memo is None else memo
    shared_budget = [0] if budget is None else budget
    real_path, effective_config_dir, cache_key = _tsconfig_cache_key(
        tsconfig_path, config_dir
    )
    if real_path not in seen and cache_key in shared_memo:
        return shared_memo[cache_key]

    step = _load_tsconfig_step(tsconfig_path, seen, effective_config_dir, shared_budget)
    if step is None:
        return None, None
    data, _real, tsconfig_dir, effective_config_dir, next_seen = step
    parent_base, parent_paths = _inherit_parent_paths(
        data, tsconfig_dir, effective_config_dir, next_seen, shared_memo, shared_budget
    )
    result = _apply_own_paths(
        data, tsconfig_dir, effective_config_dir, parent_base, parent_paths
    )
    if shared_budget[0] < _MAX_TSCONFIG_EXTENDS_STEPS:
        shared_memo[cache_key] = result
    return result


def _resolve_tsconfig_dir_list(
    raw_dirs: object, tsconfig_dir: str, effective_config_dir: str
) -> list[str] | None:
    if not isinstance(raw_dirs, list):
        return None
    return [
        _resolve_tsconfig_option_path(tsconfig_dir, item, effective_config_dir)
        for item in raw_dirs
        if isinstance(item, str) and item
    ]


def _parse_tsconfig_root_dirs(
    tsconfig_path: str,
    seen: set[str] | None = None,
    *,
    config_dir: str | None = None,
    memo: dict[tuple[str, str], list[str] | None] | None = None,
    budget: list[int] | None = None,
) -> list[str]:
    result = _parse_tsconfig_root_dirs_opt(
        tsconfig_path,
        set() if seen is None else seen,
        config_dir=config_dir,
        memo={} if memo is None else memo,
        budget=[0] if budget is None else budget,
    )
    return result or []


def _inherit_parent_root_dirs(
    data: dict,
    tsconfig_dir: str,
    effective_config_dir: str,
    next_seen: set[str],
    memo: dict[tuple[str, str], list[str] | None],
    budget: list[int],
) -> list[str] | None:
    inherited: list[str] | None = None
    for ext in _extends_entries(data):
        if budget[0] >= _MAX_TSCONFIG_EXTENDS_STEPS:
            break
        ext_path = _resolve_extends_path(tsconfig_dir, ext)
        if not ext_path:
            continue
        parent_dirs = _parse_tsconfig_root_dirs_opt(
            ext_path,
            next_seen,
            config_dir=effective_config_dir,
            memo=memo,
            budget=budget,
        )
        if parent_dirs is not None:
            inherited = parent_dirs
    return inherited


def _parse_tsconfig_root_dirs_opt(
    tsconfig_path: str,
    seen: set[str],
    *,
    config_dir: str | None,
    memo: dict[tuple[str, str], list[str] | None],
    budget: list[int],
) -> list[str] | None:
    real_path, effective_config_dir, cache_key = _tsconfig_cache_key(
        tsconfig_path, config_dir
    )
    if real_path not in seen and cache_key in memo:
        return memo[cache_key]

    step = _load_tsconfig_step(tsconfig_path, seen, effective_config_dir, budget)
    if step is None:
        return None
    data, _real, tsconfig_dir, effective_config_dir, next_seen = step

    compiler_opts = data.get("compilerOptions")
    raw_dirs = compiler_opts.get("rootDirs") if isinstance(compiler_opts, dict) else None
    result = _resolve_tsconfig_dir_list(raw_dirs, tsconfig_dir, effective_config_dir)
    if result is None:
        result = _inherit_parent_root_dirs(
            data, tsconfig_dir, effective_config_dir, next_seen, memo, budget
        )
    if budget[0] < _MAX_TSCONFIG_EXTENDS_STEPS:
        memo[cache_key] = result
    return result


def _resolve_optional_dir_option(
    compiler_opts: dict,
    key: str,
    tsconfig_dir: str,
    effective_config_dir: str,
    fallback: str | None,
) -> str | None:
    value = compiler_opts.get(key)
    if isinstance(value, str):
        return _resolve_tsconfig_option_path(tsconfig_dir, value, effective_config_dir)
    return fallback


@dataclass(frozen=True)
class _TsconfigOutputSpec:
    out_dir: str | None
    decl_dir: str | None
    root_dir: str | None
    tsconfig_dir: str
    no_emit: bool | None
    has_out_file: bool | None
    emits_declarations: bool | None
    emit_declaration_only: bool | None
    files: tuple[str, ...] | None
    include: tuple[str, ...] | None
    exclude: tuple[str, ...] | None


def _resolve_abs_glob_pattern(
    tsconfig_dir: str, pattern: str, effective_config_dir: str
) -> str:
    resolved = _resolve_tsconfig_option_path(tsconfig_dir, pattern, effective_config_dir)
    posix = resolved.replace(os.sep, "/")
    static_parts: list[str] = []
    rest_parts: list[str] = []
    found_glob = False
    for part in posix.split("/"):
        if not found_glob and not any(ch in part for ch in "*?"):
            static_parts.append(part)
        else:
            found_glob = True
            rest_parts.append(part)
    prefix = "/".join(static_parts)
    if prefix and os.path.exists(prefix):
        prefix = os.path.realpath(prefix).replace(os.sep, "/")
    if rest_parts:
        joined = f"{prefix}/{'/'.join(rest_parts)}" if prefix else "/".join(rest_parts)
        return joined
    return prefix


def _resolve_selection_option(
    data: dict,
    key: str,
    tsconfig_dir: str,
    effective_config_dir: str,
    fallback: tuple[str, ...] | None,
) -> tuple[str, ...] | None:
    if key not in data:
        return fallback
    raw = data.get(key)
    if not isinstance(raw, list):
        return fallback
    if key == "files":
        return tuple(
            os.path.realpath(
                _resolve_tsconfig_option_path(tsconfig_dir, item, effective_config_dir)
            )
            for item in raw
            if isinstance(item, str) and item
        )
    return tuple(
        _resolve_abs_glob_pattern(tsconfig_dir, item, effective_config_dir)
        for item in raw
        if isinstance(item, str) and item
    )


def _record_missing_extends_candidates(
    tsconfig_dir: str, ext: str, deps: set[str]
) -> None:
    if not ext or (not os.path.isabs(ext) and not ext.startswith(".")):
        return
    base = ext if os.path.isabs(ext) else os.path.normpath(os.path.join(tsconfig_dir, ext))
    deps.add(base)
    if not ext.endswith(".json"):
        deps.add(base + ".json")


def _pick_opt(new_val, old_val):
    return old_val if new_val is None else new_val


def _coalesce_output_spec(
    state: _TsconfigOutputSpec, parent: _TsconfigOutputSpec, tsconfig_dir: str
) -> _TsconfigOutputSpec:
    return _TsconfigOutputSpec(
        out_dir=_pick_opt(parent.out_dir, state.out_dir),
        decl_dir=_pick_opt(parent.decl_dir, state.decl_dir),
        root_dir=_pick_opt(parent.root_dir, state.root_dir),
        tsconfig_dir=tsconfig_dir,
        no_emit=_pick_opt(parent.no_emit, state.no_emit),
        has_out_file=_pick_opt(parent.has_out_file, state.has_out_file),
        emits_declarations=_pick_opt(
            parent.emits_declarations, state.emits_declarations
        ),
        emit_declaration_only=_pick_opt(
            parent.emit_declaration_only, state.emit_declaration_only
        ),
        files=_pick_opt(parent.files, state.files),
        include=_pick_opt(parent.include, state.include),
        exclude=_pick_opt(parent.exclude, state.exclude),
    )


def _merge_output_spec_parents(
    data: dict,
    tsconfig_dir: str,
    effective_config_dir: str,
    next_seen: set[str],
    shared_memo: dict[tuple[str, str], _TsconfigOutputSpec | None],
    shared_budget: list[int],
    deps: set[str] | None,
) -> _TsconfigOutputSpec:
    state = _TsconfigOutputSpec(
        None, None, None, tsconfig_dir, None, None, None, None, None, None, None
    )
    for ext in _extends_entries(data):
        if shared_budget[0] >= _MAX_TSCONFIG_EXTENDS_STEPS:
            break
        ext_path = _resolve_extends_path(tsconfig_dir, ext)
        if not ext_path:
            if deps is not None:
                _record_missing_extends_candidates(tsconfig_dir, ext, deps)
            continue
        parent = _parse_tsconfig_output_spec(
            ext_path,
            next_seen,
            config_dir=effective_config_dir,
            memo=shared_memo,
            budget=shared_budget,
            deps=deps,
        )
        if parent is not None:
            state = _coalesce_output_spec(state, parent, tsconfig_dir)
    return state


def _resolve_emits_declarations(
    current: bool | None,
    compiler_opts: dict,
    emit_declaration_only: bool | None,
) -> bool | None:
    if any(
        compiler_opts.get(key) is True
        for key in ("declaration", "composite", "emitDeclarationOnly")
    ):
        return True
    if (
        "declaration" in compiler_opts
        and compiler_opts.get("declaration") is False
        and emit_declaration_only is not True
    ):
        return False
    return current


def _resolve_emit_flags(
    state: _TsconfigOutputSpec, compiler_opts: dict
) -> tuple[bool | None, bool | None, bool | None, bool | None]:
    no_emit = (
        compiler_opts.get("noEmit") is True
        if "noEmit" in compiler_opts
        else state.no_emit
    )
    has_out_file = (
        bool(compiler_opts.get("outFile"))
        if "outFile" in compiler_opts
        else state.has_out_file
    )
    emit_declaration_only = (
        compiler_opts.get("emitDeclarationOnly") is True
        if "emitDeclarationOnly" in compiler_opts
        else state.emit_declaration_only
    )
    emits_declarations = _resolve_emits_declarations(
        state.emits_declarations, compiler_opts, emit_declaration_only
    )
    return no_emit, has_out_file, emits_declarations, emit_declaration_only


def _apply_output_spec_own(
    state: _TsconfigOutputSpec,
    data: dict,
    tsconfig_dir: str,
    effective_config_dir: str,
) -> _TsconfigOutputSpec:
    compiler_opts = data.get("compilerOptions")
    out_dir, decl_dir, root_dir = state.out_dir, state.decl_dir, state.root_dir
    no_emit = state.no_emit
    has_out_file = state.has_out_file
    emits_declarations = state.emits_declarations
    emit_declaration_only = state.emit_declaration_only
    if isinstance(compiler_opts, dict):
        out_dir = _resolve_optional_dir_option(
            compiler_opts, "outDir", tsconfig_dir, effective_config_dir, out_dir
        )
        decl_dir = _resolve_optional_dir_option(
            compiler_opts, "declarationDir", tsconfig_dir, effective_config_dir, decl_dir
        )
        root_dir = _resolve_optional_dir_option(
            compiler_opts, "rootDir", tsconfig_dir, effective_config_dir, root_dir
        )
        (
            no_emit,
            has_out_file,
            emits_declarations,
            emit_declaration_only,
        ) = _resolve_emit_flags(state, compiler_opts)
    return _TsconfigOutputSpec(
        out_dir=out_dir,
        decl_dir=decl_dir,
        root_dir=root_dir,
        tsconfig_dir=tsconfig_dir,
        no_emit=no_emit,
        has_out_file=has_out_file,
        emits_declarations=emits_declarations,
        emit_declaration_only=emit_declaration_only,
        files=_resolve_selection_option(
            data, "files", tsconfig_dir, effective_config_dir, state.files
        ),
        include=_resolve_selection_option(
            data, "include", tsconfig_dir, effective_config_dir, state.include
        ),
        exclude=_resolve_selection_option(
            data, "exclude", tsconfig_dir, effective_config_dir, state.exclude
        ),
    )


def _parse_tsconfig_output_spec(
    tsconfig_path: str,
    seen: set[str] | None = None,
    *,
    config_dir: str | None = None,
    memo: dict[tuple[str, str], _TsconfigOutputSpec | None] | None = None,
    budget: list[int] | None = None,
    deps: set[str] | None = None,
) -> _TsconfigOutputSpec | None:
    shared_memo = {} if memo is None else memo
    shared_budget = [0] if budget is None else budget
    shared_seen = set() if seen is None else seen
    real_path, effective_config_dir, cache_key = _tsconfig_cache_key(
        tsconfig_path, config_dir
    )
    if deps is not None:
        deps.add(real_path)
    if real_path not in shared_seen and cache_key in shared_memo:
        return shared_memo[cache_key]

    step = _load_tsconfig_step(
        tsconfig_path, shared_seen, effective_config_dir, shared_budget
    )
    if step is None:
        return None
    data, _real, tsconfig_dir, effective_config_dir, next_seen = step

    parent_state = _merge_output_spec_parents(
        data,
        tsconfig_dir,
        effective_config_dir,
        next_seen,
        shared_memo,
        shared_budget,
        deps,
    )
    spec = _apply_output_spec_own(parent_state, data, tsconfig_dir, effective_config_dir)
    if shared_budget[0] < _MAX_TSCONFIG_EXTENDS_STEPS:
        shared_memo[cache_key] = spec
    return spec


def _parse_tsconfig_output_dirs(
    tsconfig_path: str, seen: set[str] | None = None, *, config_dir: str | None = None
) -> tuple[str | None, str | None, str | None]:
    spec = _parse_tsconfig_output_spec(tsconfig_path, seen, config_dir=config_dir)
    if spec is None:
        return None, None, None
    return spec.out_dir, spec.decl_dir, spec.root_dir


def _parse_tsconfig_references(tsconfig_path: str) -> list[str]:
    data = _load_jsonc(Path(tsconfig_path))
    refs = data.get("references")
    if not isinstance(refs, list):
        return []

    tsconfig_dir = os.path.dirname(tsconfig_path)
    results: list[str] = []
    seen: set[str] = set()

    for ref in refs:
        if not isinstance(ref, dict):
            continue
        ref_path = ref.get("path")
        if not isinstance(ref_path, str) or not ref_path:
            continue

        candidates = [os.path.normpath(os.path.join(tsconfig_dir, ref_path))]
        if not ref_path.endswith(".json"):
            candidates.append(
                os.path.normpath(os.path.join(tsconfig_dir, ref_path + ".json"))
            )

        resolved_root: str | None = None
        for candidate in candidates:
            if os.path.isdir(candidate):
                resolved_root = os.path.realpath(candidate)
                break
            if os.path.isfile(candidate):
                resolved_root = os.path.realpath(os.path.dirname(candidate))
                break

        if resolved_root and resolved_root not in seen:
            seen.add(resolved_root)
            results.append(resolved_root)

    return results


def _parse_tsconfig_reference_configs(tsconfig_path: str) -> list[str]:
    """Config files named by ``references``, also through nested solutions.

    A solution-style ``tsconfig.json`` (Vite's and Vue's templates) only lists
    ``tsconfig.app.json`` and others, and the listed file holds ``paths``.
    """
    found: list[str] = []
    pending, seen = [tsconfig_path], {os.path.realpath(tsconfig_path)}
    while pending and len(seen) <= 64:
        for config in _referenced_configs(pending.pop(0)):
            if os.path.realpath(config) not in seen:
                seen.add(os.path.realpath(config))
                found.append(config)
                pending.append(config)
    return found


def _referenced_configs(tsconfig_path: str):
    references = _load_jsonc(Path(tsconfig_path)).get("references")
    directory = os.path.dirname(tsconfig_path)
    for reference in references if isinstance(references, list) else ():
        spelled = reference.get("path") if isinstance(reference, dict) else None
        if isinstance(spelled, str) and spelled:
            target = os.path.normpath(os.path.join(directory, spelled))
            spellings = (target, f"{target}.json", os.path.join(target, "tsconfig.json"))
            config = next(filter(os.path.isfile, spellings), None)
            if config is not None:
                yield config


def _normalize_config_pattern(pattern: str) -> str:
    if "${configDir}" in pattern:
        pattern = pattern.replace("${configDir}/", "").replace("${configDir}", ".")
    return pattern


def _tsconfig_includes(tsconfig_path: str, importer: str, data: dict) -> bool:
    """Explicit files take precedence over the exclusions on include patterns."""
    directory = os.path.dirname(tsconfig_path)
    files, include = data.get("files"), data.get("include")
    try:
        relative = os.path.relpath(importer, directory).replace(os.sep, "/")
    except ValueError:
        return False
    if relative in {
        posixpath.normpath(_normalize_config_pattern(item))
        for item in (files if isinstance(files, list) else ())
        if isinstance(item, str)
    }:
        return True
    if _matches_config_pattern(relative, data.get("exclude")):
        return False
    if files is None and include is None:
        return True
    return _matches_config_pattern(relative, include)


def _matches_config_pattern(relative: str, patterns) -> bool:
    if not isinstance(patterns, list):
        return False
    return any(
        _include_pattern(_normalize_config_pattern(item)).fullmatch(relative)
        is not None
        for item in patterns
        if isinstance(item, str)
    )


@lru_cache(maxsize=1024)
def _include_pattern(pattern: str) -> re.Pattern[str]:
    pattern = posixpath.normpath(pattern)
    if pattern == ".":
        pattern = "**/*"
    last = pattern.rsplit("/", 1)[-1]
    if "*" not in last and "?" not in last and "." not in last.strip("."):
        pattern += "/**/*"  # A folder stands for everything below it.
    expression = re.escape(pattern).replace(r"\*\*/", "(?:[^/]+/)*")
    expression = expression.replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.compile(expression.replace(r"\?", "[^/]"))


def _build_package_map(project_root: str) -> dict[str, str]:
    pkg_map: dict[str, str] = {}
    inventory = discover_workspace_inventory(Path(project_root))

    package_roots: list[Path] = []
    if inventory.root_package and inventory.root_package.has_package_json:
        package_roots.append(inventory.root_package.root)
    for workspace in inventory.packages:
        if workspace.has_package_json and (
            workspace.discovered_from & _DECLARED_WORKSPACE_SOURCES
        ):
            package_roots.append(workspace.root)

    for package_root in package_roots:
        pkg_json = os.path.join(str(package_root), "package.json")
        data = _read_json_file(pkg_json)
        name = data.get("name")
        if isinstance(name, str) and name.strip():
            pkg_map[name] = str(package_root)
    return pkg_map


def _read_json_file(path: str) -> dict:
    if not os.path.isabs(path):
        path = os.path.join(os.getcwd(), path)
    try:
        info = os.stat(path)
        stamp = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return _read_json_snapshot(path, stamp)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return {}


@lru_cache(maxsize=4096)
def _read_json_snapshot(path: str, stamp: tuple[int, ...]) -> dict:
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, UnicodeError, ValueError, RecursionError):
        pass
    return {}


def _find_nearest_package_dir(start_path: str, stop_dir: str) -> str | None:
    current = os.path.dirname(start_path)
    stop_dir = os.path.realpath(stop_dir)

    while True:
        pkg_json = os.path.join(current, "package.json")
        if os.path.isfile(pkg_json):
            return current
        current_real = os.path.realpath(current)
        if current_real == stop_dir:
            break
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent

    root_pkg = os.path.join(stop_dir, "package.json")
    if os.path.isfile(root_pkg):
        return stop_dir
    return None


def _append_unique_file(path: str, configs: list[str], seen: set[str]) -> None:
    if not os.path.isfile(path):
        return
    real = os.path.realpath(path)
    if real not in seen:
        seen.add(real)
        configs.append(path)


def _tsconfig_output_configs(base_dir: str) -> list[str]:
    configs: list[str] = []
    seen: set[str] = set()
    for name in _TSCONFIG_OUTPUT_NAMES:
        _append_unique_file(os.path.join(base_dir, name), configs, seen)
    primary = os.path.join(base_dir, "tsconfig.json")
    if os.path.isfile(primary):
        real_base = os.path.realpath(base_dir)
        for ref in _referenced_configs(primary):
            if os.path.realpath(os.path.dirname(ref)) == real_base:
                _append_unique_file(ref, configs, seen)
    return configs


_OUTPUT_SPECS_CACHE: dict[
    str,
    tuple[
        tuple[str, ...],
        tuple[tuple[str, tuple[int, ...] | None], ...],
        tuple[_TsconfigOutputSpec, ...],
    ],
] = {}


def _file_stamp(path: str) -> tuple[int, ...] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _tsconfig_output_specs(base_dir: str) -> tuple[_TsconfigOutputSpec, ...]:
    configs = tuple(_tsconfig_output_configs(base_dir))
    if not configs:
        return ()
    cached = _OUTPUT_SPECS_CACHE.get(base_dir)
    if (
        cached is not None
        and cached[0] == configs
        and all(_file_stamp(dep) == stamp for dep, stamp in cached[1])
    ):
        return cached[2]

    deps: set[str] = set()
    specs: list[_TsconfigOutputSpec] = []
    for config in configs:
        spec = _parse_tsconfig_output_spec(config, deps=deps)
        if spec is not None:
            specs.append(spec)
    dep_stamps = tuple((dep, _file_stamp(dep)) for dep in sorted(deps))
    result = tuple(specs)
    if len(_OUTPUT_SPECS_CACHE) >= _MAX_OUTPUT_SPECS_CACHE:
        _OUTPUT_SPECS_CACHE.clear()
    _OUTPUT_SPECS_CACHE[base_dir] = (configs, dep_stamps, result)
    return result


def _spec_source_dirs(spec: _TsconfigOutputSpec) -> tuple[str, ...]:
    if spec.root_dir is not None:
        return (spec.root_dir,)
    return (
        os.path.normpath(os.path.join(spec.tsconfig_dir, "src")),
        spec.tsconfig_dir,
    )


def _spec_output_mapping_pairs(spec: _TsconfigOutputSpec) -> list[tuple[str, str]]:
    if spec.no_emit is True or spec.has_out_file is True:
        return []
    source_dirs = tuple(os.path.normpath(d) for d in _spec_source_dirs(spec))
    pairs: list[tuple[str, str]] = []
    for emitted_dir in (spec.out_dir, spec.decl_dir):
        if not emitted_dir:
            continue
        emitted_norm = os.path.normpath(emitted_dir)
        pairs.extend(
            (emitted_norm, src_norm)
            for src_norm in source_dirs
            if emitted_norm != src_norm
        )
    return pairs


def _tsconfig_output_mappings(base_dir: str) -> tuple[tuple[str, str], ...]:
    mappings: list[tuple[str, str]] = []
    for spec in _tsconfig_output_specs(base_dir):
        mappings.extend(_spec_output_mapping_pairs(spec))
    return tuple(dict.fromkeys(mappings))


def _is_path_within(real_path: str, real_dir: str) -> bool:
    try:
        return os.path.commonpath((real_path, real_dir)) == real_dir
    except ValueError:
        return False


def _matches_abs_globs(real_path: str, patterns: tuple[str, ...]) -> bool:
    text = real_path.replace(os.sep, "/")
    # TypeScript treats both directory prefixes and glob patterns as
    # case-insensitive on Windows. Keep the original paths for file lookup.
    if os.name == "nt":
        text = text.lower()
    for pattern in patterns:
        if os.name == "nt":
            pattern = pattern.lower()
        norm = pattern.rstrip("/")
        if text == norm or text.startswith(norm + "/"):
            return True
        if _include_pattern(pattern).fullmatch(text) is not None:
            return True
    return False


def _spec_includes_source(spec: _TsconfigOutputSpec, candidate_file: str) -> bool:
    real_candidate = os.path.realpath(candidate_file)
    if "node_modules" in Path(real_candidate).parts:
        return False
    if spec.root_dir is not None and not _is_path_within(
        real_candidate, os.path.realpath(spec.root_dir)
    ):
        return False
    if spec.files is not None and real_candidate in spec.files:
        return True
    if spec.exclude and _matches_abs_globs(real_candidate, spec.exclude):
        return False
    if spec.include is not None:
        return _matches_abs_globs(real_candidate, spec.include)
    if spec.files is not None:
        return False
    return _is_path_within(real_candidate, os.path.realpath(spec.tsconfig_dir))


def _spec_emits_declarations(spec: _TsconfigOutputSpec) -> bool:
    return (
        spec.emits_declarations is True
        or spec.emit_declaration_only is True
        or spec.decl_dir is not None
    )


def _spec_emitted_dirs(spec: _TsconfigOutputSpec, is_decl: bool) -> tuple[str, ...]:
    if spec.no_emit is True or spec.has_out_file is True:
        return ()
    if is_decl:
        if not _spec_emits_declarations(spec):
            return ()
        return tuple(d for d in (spec.decl_dir, spec.out_dir) if d)
    if spec.emit_declaration_only is True:
        return ()
    return (spec.out_dir,) if spec.out_dir else ()


def _map_emitted_target(
    real_target: str, emitted_dir: str, src_dir: str
) -> str | None:
    real_emitted = os.path.realpath(emitted_dir)
    if real_emitted == os.path.realpath(src_dir):
        return None
    if real_target == real_emitted:
        return src_dir
    prefix = real_emitted.rstrip(os.sep) + os.sep
    if not real_target.startswith(prefix):
        return None
    rel = os.path.relpath(real_target, real_emitted)
    return os.path.normpath(os.path.join(src_dir, rel))


def _existing_included_variants(
    spec: _TsconfigOutputSpec, mapped: str
) -> list[str]:
    found_list: list[str] = []
    for variant in _package_target_variants(mapped, source_first=True):
        found = _first_existing_candidate([variant])
        if found is not None and _spec_includes_source(spec, found):
            found_list.append(found)
    return found_list


def _reverse_map_spec_candidates(
    spec: _TsconfigOutputSpec, real_target: str, is_decl: bool
) -> list[str]:
    emitted_dirs = _spec_emitted_dirs(spec, is_decl)
    if not emitted_dirs:
        return []
    source_dirs = _spec_source_dirs(spec)
    candidates: list[str] = []
    for emitted_dir in emitted_dirs:
        for src_dir in source_dirs:
            mapped = _map_emitted_target(real_target, emitted_dir, src_dir)
            if mapped is not None:
                candidates.extend(_existing_included_variants(spec, mapped))
    return candidates


_JS_TARGET_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs")
_DECL_TARGET_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


def _spec_emits_js_to_target(spec: _TsconfigOutputSpec, real_target: str) -> bool:
    if (
        spec.no_emit is True
        or spec.has_out_file is True
        or spec.emit_declaration_only is True
        or not spec.out_dir
    ):
        return False
    return _is_path_within(real_target, os.path.realpath(spec.out_dir))


def _spec_suppresses_js_to_target(spec: _TsconfigOutputSpec, real_target: str) -> bool:
    if spec.no_emit is True:
        return True
    if spec.emit_declaration_only is True:
        return spec.out_dir is None or _is_path_within(
            real_target, os.path.realpath(spec.out_dir)
        )
    return False


def _tsconfig_suppresses_js_emit(base_dir: str, target: str) -> bool:
    if not target or os.path.isabs(target):
        return False
    lowered = target.lower()
    if lowered.endswith(_DECL_TARGET_SUFFIXES) or not lowered.endswith(_JS_TARGET_SUFFIXES):
        return False
    specs = _tsconfig_output_specs(base_dir)
    if not specs:
        return False
    real_target = os.path.normpath(os.path.join(os.path.realpath(base_dir), target))
    if any(_spec_emits_js_to_target(spec, real_target) for spec in specs):
        return False
    return any(_spec_suppresses_js_to_target(spec, real_target) for spec in specs)


def _reverse_map_via_tsconfig(base_dir: str, target: str) -> list[str]:
    if not target or os.path.isabs(target):
        return []
    real_target = os.path.normpath(os.path.join(os.path.realpath(base_dir), target))
    is_decl = target.endswith((".d.ts", ".d.mts", ".d.cts"))
    candidates: list[str] = []
    for spec in _tsconfig_output_specs(base_dir):
        candidates.extend(_reverse_map_spec_candidates(spec, real_target, is_decl))
    return list(dict.fromkeys(candidates))


def _speculative_dir_rewrites(parts: list[str], prefix: str) -> list[str]:
    head = parts[0] if parts else ""
    if head not in _SPECULATIVE_OUTPUT_DIRS:
        return []
    if len(parts) == 1:
        return [prefix + "src"]
    rest = "/".join(parts[1:])
    nested_rest = (
        "/".join(parts[2:])
        if len(parts) >= 3 and parts[1] in _NESTED_FORMAT_DIRS
        else None
    )
    rewrites = [prefix + "src/" + rest, prefix + rest]
    if nested_rest is not None:
        rewrites.extend([prefix + "src/" + nested_rest, prefix + nested_rest])
    return rewrites


def _compiled_output_source_targets(target: str) -> list[str]:
    del target
    return []


def _literal_package_targets(target: str) -> list[str]:
    relative_target = posixpath.normpath(target)
    prefix = "./" if target.startswith("./") and not relative_target.startswith(".") else ""
    base_target = prefix + relative_target
    ordered: list[str] = []
    for base in (base_target, target):
        ordered.extend(_package_target_variants(base))
    return list(dict.fromkeys(ordered))


def _speculative_package_targets(target: str) -> list[str]:
    stripped = target.replace("/prod/", "/")
    relative_target = posixpath.normpath(stripped)
    prefix = "./" if target.startswith("./") and not relative_target.startswith(".") else ""
    parts = relative_target.split("/")
    ordered: list[str] = []
    for base in _speculative_dir_rewrites(parts, prefix):
        ordered.extend(_package_target_variants(base, source_first=True))
    if "/prod/" in target and parts and parts[0] in _SPECULATIVE_OUTPUT_DIRS:
        ordered.extend(_package_target_variants(prefix + relative_target, source_first=True))
    return list(dict.fromkeys(ordered))


def _candidate_package_targets(target: str) -> list[str]:
    return list(
        dict.fromkeys(
            [
                *_compiled_output_source_targets(target),
                *_literal_package_targets(target),
                *_speculative_package_targets(target),
            ]
        )
    )


# Matching TypeScript sources and, separately, cross-format fallbacks.
_JS_SOURCE_VARIANTS = {
    ".js": ((".ts", ".tsx"), (".mts", ".cts", ".jsx")),
    ".jsx": ((".tsx",), (".js",)),
    ".mjs": ((".mts",), (".cts", ".ts", ".tsx", ".js", ".jsx")),
    ".cjs": ((".cts",), (".mts", ".ts", ".tsx", ".js", ".jsx")),
}

_DECL_SOURCE_VARIANTS = {
    ".d.ts": (".ts", ".tsx", ".js", ".jsx"),
    ".d.mts": (".mts", ".ts", ".mjs", ".js"),
    ".d.cts": (".cts", ".ts", ".cjs", ".js"),
}


def _package_target_variants(base_target: str, *, source_first=False) -> list[str]:
    for decl_ext, sources in _DECL_SOURCE_VARIANTS.items():
        if base_target.endswith(decl_ext):
            stem = base_target[: -len(decl_ext)]
            if source_first:
                return [*(stem + ext for ext in sources), base_target]
            return [base_target, *(stem + ext for ext in sources)]

    stem, extension = os.path.splitext(base_target)
    if extension not in _JS_SOURCE_VARIANTS:
        return [base_target]
    sources, fallbacks = _JS_SOURCE_VARIANTS[extension]
    preferred = (*sources, extension) if source_first else (extension, *sources)
    return [stem + ext for ext in (*preferred, *fallbacks)]


def _first_existing_candidate(resolved_bases: list[str]) -> str | None:
    seen: set[str] = set()
    for resolved_base in resolved_bases:
        for candidate in [
            resolved_base,
            *[resolved_base + suffix for suffix in _SOURCE_FILE_SUFFIXES],
        ]:
            if candidate in seen:
                continue
            seen.add(candidate)
            if os.path.isfile(candidate):
                return candidate
    return None


def _resolve_target_candidates(base_dir: str, candidates: list[str]) -> str | None:
    if not candidates:
        return None
    resolved_bases = [
        os.path.normpath(os.path.join(base_dir, candidate_target))
        for candidate_target in candidates
    ]
    return _first_existing_candidate(resolved_bases)


def _resolve_speculative_path_target(base_dir: str, target: str) -> str | None:
    return _resolve_target_candidates(base_dir, _speculative_package_targets(target))


def _resolve_tsconfig_path_target(base_dir: str, target: str) -> str | None:
    tsconfig_bases = _reverse_map_via_tsconfig(base_dir, target)
    return _first_existing_candidate(tsconfig_bases) if tsconfig_bases else None


def _resolve_bundler_path_target(base_dir: str, target: str) -> str | None:
    from .bundler_entries import built_output_source

    return built_output_source(base_dir, target)


def _resolve_path_target(base_dir: str, target: str) -> str | None:
    if found := _resolve_tsconfig_path_target(base_dir, target):
        return found
    for candidates in (
        _literal_package_targets(target),
        _speculative_package_targets(target),
    ):
        if found := _resolve_target_candidates(base_dir, candidates):
            return found
    return None


def _resolve_proven_or_path_target(base_dir: str, target: str) -> str | None:
    if found := _resolve_tsconfig_path_target(base_dir, target):
        return found
    suppressed = _tsconfig_suppresses_js_emit(base_dir, target)
    if not suppressed and (bundler := _resolve_bundler_path_target(base_dir, target)):
        return bundler
    if literal := _resolve_target_candidates(base_dir, _literal_package_targets(target)):
        return literal
    if suppressed and (bundler := _resolve_bundler_path_target(base_dir, target)):
        return bundler
    return _resolve_target_candidates(base_dir, _speculative_package_targets(target))


def _resolve_directory_package_entry(
    directory: str, *, import_kind: str | None = None
) -> str | None:
    pkg_json = os.path.join(directory, "package.json")
    if not os.path.isfile(pkg_json):
        return None
    resolved, excluded = _resolve_package_exports_with_status(
        directory, None, import_kind=import_kind
    )
    if resolved is not None:
        return resolved
    if excluded:
        return None
    data = _read_json_file(pkg_json)
    for field in ("source", "module", "main", "types"):
        val = data.get(field)
        if isinstance(val, str) and val:
            candidate = _resolve_proven_or_path_target(directory, val)
            if candidate is not None:
                return candidate
    return None


def _resolve_directory_entry(
    target: str, *, import_kind: str | None = None
) -> str | None:
    pkg_entry = _resolve_directory_package_entry(target, import_kind=import_kind)
    if pkg_entry is not None:
        return pkg_entry
    for ext in _SOURCE_EXTENSIONS:
        candidate = os.path.join(target, "index" + ext)
        if os.path.isfile(candidate):
            return candidate
    return None


def _source_file(target: str, *, import_kind: str | None = None) -> str | None:
    """Resolve an alias to a file, including a TS source imported as emitted JS."""
    if target.endswith((".js", ".jsx", ".mjs", ".cjs")):
        for candidate in _package_target_variants(target):
            if os.path.isfile(candidate):
                return candidate
    elif os.path.isfile(target):
        return target
    for ext in _SOURCE_EXTENSIONS:
        if os.path.isfile(target + ext):
            return target + ext
    if os.path.isdir(target):
        return _resolve_directory_entry(target, import_kind=import_kind)
    return None


def _export_condition_sets(
    import_kind: str | None,
) -> tuple[frozenset[str], frozenset[str]]:
    if import_kind == "require":
        return (
            frozenset({"node", "node-addons", "require", "module-sync", "default"}),
            frozenset({"import", "browser"}),
        )
    if import_kind in {"import", "dynamic", "reexport"}:
        return (
            frozenset({"node", "node-addons", "import", "module-sync", "default"}),
            frozenset({"require", "browser"}),
        )
    return (
        frozenset({"node", "node-addons", "import", "module-sync", "default"}),
        frozenset({"browser"}),
    )


def _extract_package_target(entry, *, import_kind: str | None = None) -> str | None:
    targets = _package_targets(entry, import_kind=import_kind)
    return targets[0] if targets else None


def _match_single_wildcard(source: str, pattern: str) -> tuple[int, int, str] | None:
    if not isinstance(pattern, str) or pattern.count("*") != 1:
        return None
    prefix, suffix = pattern.split("*", 1)
    if len(source) < len(prefix) + len(suffix) or not source.startswith(prefix):
        return None
    if suffix and not source.endswith(suffix):
        return None
    end = len(source) - len(suffix) if suffix else len(source)
    return len(prefix), len(pattern), source[len(prefix) : end]


def _match_wildcard_entry(
    source: str, mapping: dict
) -> tuple[str, object] | None:
    matches: list[tuple[int, int, str, object]] = []
    for pattern, target_entry in mapping.items():
        match = _match_single_wildcard(source, pattern)
        if match is not None:
            matches.append((*match, target_entry))
    if not matches:
        return None
    matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
    _, _, matched, target_entry = matches[0]
    return matched, target_entry


def _match_wildcard_targets(
    source: str, mapping: dict, *, import_kind: str | None = None
) -> tuple[list[str], bool]:
    """Return ``(targets, excluded)`` for the longest-prefix matching wildcard."""
    matched_entry = _match_wildcard_entry(source, mapping)
    if matched_entry is None:
        return [], False
    matched, target_entry = matched_entry
    if target_entry is None:
        return [], True
    return [
        target.replace("*", matched)
        for target in _package_targets(target_entry, import_kind=import_kind)
    ], False


def _match_wildcard_map(source: str, mapping: dict) -> str | None:
    targets, excluded = _match_wildcard_targets(source, mapping)
    if excluded or not targets:
        return None
    return targets[0]


def _collect_targets_from_dict(
    mapping: dict,
    targets: list[str],
    *,
    active: frozenset[str],
    budget: list[int],
) -> bool:
    for cond, sub_value in mapping.items():
        if not isinstance(cond, str) or cond not in active:
            continue
        if _collect_targets_in_order(
            sub_value, targets, active=active, budget=budget
        ):
            return True
    return False


def _collect_targets_in_order(
    value,
    targets: list[str],
    *,
    active: frozenset[str],
    budget: list[int],
) -> bool:
    """Return True if a matched condition committed traversal."""
    if budget[0] >= _MAX_EXPORT_CONDITION_STEPS:
        return True
    budget[0] += 1
    if value is None:
        return True
    if isinstance(value, str):
        if value not in targets:
            targets.append(value)
        return True
    if isinstance(value, list):
        committed = False
        for item in value:
            if item is not None:
                committed |= _collect_targets_in_order(
                    item, targets, active=active, budget=budget
                )
        return committed or not value
    if isinstance(value, dict):
        return _collect_targets_from_dict(
            value, targets, active=active, budget=budget
        )
    return True


def _package_targets(entry, *, import_kind: str | None = None) -> list[str]:
    """Targets of an export entry in JSON declaration order for ``import_kind``."""
    active, _disallowed = _export_condition_sets(import_kind)
    targets: list[str] = []
    _collect_targets_in_order(entry, targets, active=active, budget=[0])
    return targets


_EXPORT_OUTCOME_UNMATCHED = "unmatched"
_EXPORT_OUTCOME_MATCHED = "matched"
_EXPORT_OUTCOME_NULL = "null"
_EXPORT_OUTCOME_INVALID = "invalid"


@dataclass(frozen=True)
class _ConditionalEvalCtx:
    pkg_dir: str
    active: frozenset[str]
    matched_star: str | None
    is_imports: bool


def _is_invalid_relative_segment(segment: str) -> bool:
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


def _is_valid_package_export_target(target: str) -> bool:
    if not isinstance(target, str) or not target.startswith("./") or "\\" in target:
        return False
    return not any(
        _is_invalid_relative_segment(segment) for segment in target[2:].split("/")
    )


def _is_valid_package_import_target(target: str) -> bool:
    if not isinstance(target, str) or not target or "\\" in target:
        return False
    if target.startswith("./"):
        return _is_valid_package_export_target(target)
    return not target.startswith((".", "/"))


def _eval_conditional_str(
    entry: str,
    ctx: _ConditionalEvalCtx,
) -> tuple[str | None, str]:
    validator = (
        _is_valid_package_import_target
        if ctx.is_imports
        else _is_valid_package_export_target
    )
    if not validator(entry):
        return None, _EXPORT_OUTCOME_INVALID
    target = (
        entry.replace("*", ctx.matched_star)
        if ctx.matched_star is not None
        else entry
    )
    if ctx.matched_star is not None and not validator(target):
        return None, _EXPORT_OUTCOME_INVALID
    if ctx.is_imports and not target.startswith("./"):
        return None, _EXPORT_OUTCOME_MATCHED
    return _resolve_proven_or_path_target(ctx.pkg_dir, target), _EXPORT_OUTCOME_MATCHED


def _eval_conditional_list(
    items: list,
    ctx: _ConditionalEvalCtx,
    budget: list[int],
) -> tuple[str | None, str]:
    if not items:
        return None, _EXPORT_OUTCOME_NULL
    last_failure = _EXPORT_OUTCOME_UNMATCHED
    for item in items:
        resolved, outcome = _eval_conditional_entry(item, ctx, budget)
        if outcome == _EXPORT_OUTCOME_MATCHED:
            return resolved, _EXPORT_OUTCOME_MATCHED
        if outcome != _EXPORT_OUTCOME_UNMATCHED:
            last_failure = outcome
    return None, last_failure


def _eval_conditional_dict(
    mapping: dict,
    ctx: _ConditionalEvalCtx,
    budget: list[int],
) -> tuple[str | None, str]:
    for cond, sub_entry in mapping.items():
        if not isinstance(cond, str) or cond not in ctx.active:
            continue
        resolved, outcome = _eval_conditional_entry(sub_entry, ctx, budget)
        if outcome != _EXPORT_OUTCOME_UNMATCHED:
            return resolved, outcome
    return None, _EXPORT_OUTCOME_UNMATCHED


def _eval_conditional_entry(
    entry,
    ctx: _ConditionalEvalCtx,
    budget: list[int],
) -> tuple[str | None, str]:
    if budget[0] >= _MAX_EXPORT_CONDITION_STEPS:
        return None, _EXPORT_OUTCOME_NULL
    budget[0] += 1
    if entry is None:
        return None, _EXPORT_OUTCOME_NULL
    if isinstance(entry, str):
        return _eval_conditional_str(entry, ctx)
    if isinstance(entry, list):
        return _eval_conditional_list(entry, ctx, budget)
    if isinstance(entry, dict):
        return _eval_conditional_dict(entry, ctx, budget)
    return None, _EXPORT_OUTCOME_INVALID


def _resolve_export_targets(pkg_dir: str, targets: list[str]) -> str | None:
    for target in targets:
        resolved = _resolve_proven_or_path_target(pkg_dir, target)
        if resolved is not None:
            return resolved
    return None


def _resolve_export_entry_with_status(
    pkg_dir: str,
    entry,
    *,
    import_kind: str | None = None,
    matched_star: str | None = None,
    is_imports: bool = False,
) -> tuple[str | None, bool]:
    active, _disallowed = _export_condition_sets(import_kind)
    ctx = _ConditionalEvalCtx(
        pkg_dir=pkg_dir,
        active=active,
        matched_star=matched_star,
        is_imports=is_imports,
    )
    resolved, outcome = _eval_conditional_entry(entry, ctx, [0])
    return resolved, outcome != _EXPORT_OUTCOME_UNMATCHED


def _resolve_export_entry(
    pkg_dir: str, entry, *, import_kind: str | None = None
) -> str | None:
    """Resolve ``entry`` in JSON condition declaration order for ``import_kind``."""
    return _resolve_export_entry_with_status(pkg_dir, entry, import_kind=import_kind)[0]


def _is_condition_only_exports(exports: dict) -> bool:
    return "." not in exports and not any(
        isinstance(key, str) and key.startswith(".") for key in exports
    )


def _resolve_package_exports_with_status(
    pkg_dir: str,
    subpath: str | None = None,
    *,
    import_kind: str | None = None,
) -> tuple[str | None, bool]:
    exports = _read_json_file(os.path.join(pkg_dir, "package.json")).get("exports")
    if exports is None:
        return None, False

    if not isinstance(exports, dict):
        if subpath is not None:
            return None, True
        resolved, _committed = _resolve_export_entry_with_status(
            pkg_dir, exports, import_kind=import_kind
        )
        return resolved, True

    if subpath is None and _is_condition_only_exports(exports):
        resolved, _committed = _resolve_export_entry_with_status(
            pkg_dir, exports, import_kind=import_kind
        )
        return resolved, True

    export_key = f"./{subpath}" if subpath else "."
    if export_key in exports:
        resolved, _committed = _resolve_export_entry_with_status(
            pkg_dir, exports[export_key], import_kind=import_kind
        )
        return resolved, True

    matched_entry = _match_wildcard_entry(export_key, exports)
    if matched_entry is None:
        return None, True
    matched, target_entry = matched_entry
    resolved, _committed = _resolve_export_entry_with_status(
        pkg_dir, target_entry, import_kind=import_kind, matched_star=matched
    )
    return resolved, True


def _resolve_package_exports(
    pkg_dir: str,
    subpath: str | None = None,
    *,
    import_kind: str | None = None,
) -> str | None:
    return _resolve_package_exports_with_status(
        pkg_dir, subpath, import_kind=import_kind
    )[0]


def _ancestor_dirs(start_path: str, stop_real: str) -> list[str]:
    dirs: list[str] = []
    current = os.path.dirname(start_path)
    while True:
        dirs.append(current)
        parent = os.path.dirname(current)
        if parent == current or (stop_real and os.path.realpath(current) == stop_real):
            break
        current = parent
    if stop_real and (not dirs or os.path.realpath(dirs[-1]) != stop_real):
        dirs.append(stop_real)
    return dirs


def _find_package_dir_with_imports(
    start_path: str, stop_dir: str
) -> tuple[str, dict] | None:
    """Per Node.js ``PACKAGE_IMPORTS_RESOLVE``, stop at the nearest ``package.json``."""
    stop_real = os.path.realpath(stop_dir) if stop_dir else ""
    for directory in _ancestor_dirs(start_path, stop_real):
        pkg_json = os.path.join(directory, "package.json")
        if not os.path.isfile(pkg_json):
            continue
        imports = _read_json_file(pkg_json).get("imports")
        return (directory, imports) if isinstance(imports, dict) else None
    return None


def _resolve_package_imports(
    project_root: str,
    importer: str,
    source: str,
    *,
    import_kind: str | None = None,
) -> str | None:
    found = _find_package_dir_with_imports(importer, project_root)
    if found is None:
        return None
    pkg_dir, imports = found

    if source in imports:
        resolved, _excluded = _resolve_export_entry_with_status(
            pkg_dir, imports.get(source), import_kind=import_kind, is_imports=True
        )
        return resolved

    matched_entry = _match_wildcard_entry(source, imports)
    if matched_entry is None:
        return None
    matched, target_entry = matched_entry
    resolved, _excluded = _resolve_export_entry_with_status(
        pkg_dir,
        target_entry,
        import_kind=import_kind,
        matched_star=matched,
        is_imports=True,
    )
    return resolved


_DEFAULT_PKG_INDEXES = (
    "src/index.ts",
    "src/index.tsx",
    "src/index.js",
    "src/index.jsx",
    "src/index.mts",
    "src/index.cts",
    "src/index.mjs",
    "src/index.cjs",
    "index.ts",
    "index.tsx",
    "index.js",
    "index.jsx",
    "index.mts",
    "index.cts",
    "index.mjs",
    "index.cjs",
)


def _resolve_pkg_default_index(pkg_dir: str) -> str | None:
    for entry in _DEFAULT_PKG_INDEXES:
        candidate = os.path.normpath(os.path.join(pkg_dir, entry))
        if os.path.isfile(candidate):
            return candidate
    return None


def _resolve_pkg_manifest_fields(pkg_dir: str) -> str | None:
    pkg_json = os.path.join(pkg_dir, "package.json")
    if not os.path.isfile(pkg_json):
        return None
    data = _read_json_file(pkg_json)
    for field in ("source", "module", "main", "types"):
        val = data.get(field)
        if isinstance(val, str) and val:
            candidate = _resolve_proven_or_path_target(pkg_dir, val)
            if candidate is not None:
                return candidate
    return None


def _resolve_from_pkg_dir(
    pkg_dir: str,
    subpath: str | None = None,
    *,
    import_kind: str | None = None,
) -> str | None:
    resolved_via_exports, excluded = _resolve_package_exports_with_status(
        pkg_dir, subpath, import_kind=import_kind
    )
    if resolved_via_exports or excluded:
        return resolved_via_exports

    if subpath:
        for target in (f"src/{subpath}", subpath):
            if resolved := _resolve_path_target(pkg_dir, target):
                return resolved
        return None

    return _resolve_pkg_default_index(pkg_dir) or _resolve_pkg_manifest_fields(pkg_dir)


def _relative_in_dir(real_target: str, base: str) -> str | None:
    real_base = os.path.realpath(base)
    try:
        if os.path.commonpath((real_target, real_base)) != real_base:
            return None
    except ValueError:
        return None
    return os.path.relpath(real_target, real_base)


def _resolve_in_sibling_root_dirs(
    rel: str, real_base: str, root_dirs: list[str]
) -> str | None:
    for other in root_dirs:
        if os.path.realpath(other) == real_base:
            continue
        candidate_base = (
            os.path.normpath(other)
            if rel == "."
            else os.path.normpath(os.path.join(other, rel))
        )
        if resolved := _source_file(candidate_base):
            return resolved
    return None


def _resolve_via_root_dirs(
    source: str, importer: str, root_dirs: list[str]
) -> str | None:
    target = os.path.normpath(os.path.join(os.path.dirname(importer), source))
    real_target = os.path.realpath(target)
    for base in root_dirs:
        rel = _relative_in_dir(real_target, base)
        if rel is None:
            continue
        if resolved := _resolve_in_sibling_root_dirs(
            rel, os.path.realpath(base), root_dirs
        ):
            return resolved
    return None


_TsconfigContext = tuple[str | None, dict[str, list[str]], list[str]]
_AliasScope = tuple[str, tuple[str, ...], tuple[str, ...]]


class MonorepoResolver:
    """Resolve project modules. Snapshot caches belong to a single static scan."""

    def __init__(self, project_root: str, *, snapshot: bool = False) -> None:
        self.project_root = project_root
        self._snapshot = snapshot
        self._project_root_real = (
            os.path.realpath(project_root) if snapshot and project_root else None
        )
        self._package_map: dict[str, str] | None = None
        self._tsconfig_cache: dict[str, _TsconfigContext] = {}
        self._root_dirs_cache: dict[str, list[str]] = {}
        self._real_importer_dir: dict[str, str] = {}
        self._nearest_tsconfig_cache: dict[str, str | None] = {}
        self._bare_resolve_cache: dict[tuple[str, str | None, str | None], str | None] = {}
        self._dir_resolve_cache: dict[tuple[str, str, str | None], str | None] = {}
        self._ref_pkg_name_cache: dict[str, str | None] = {}
        self._directory_aliases: dict[str, tuple] = {}
        self._bundler_aliases_truncated: bool = False
        self._truncated_alias_dirs: set[str] = set()
        self._extra_configs: dict[str, tuple[list[str], list[str]]] = {}
        self._config_filters: dict[str, dict] = {}
        self._scoped_configs: dict[str, _AliasScope] = {}
        self._extra_resolve_cache: dict[tuple[str, _AliasScope], str | None] = {}

    def _nearest_tsconfig(self, importer: str) -> str | None:
        if not self._snapshot:
            return _find_nearest_tsconfig(importer, self.project_root)
        if importer not in self._real_importer_dir:
            self._real_importer_dir[importer] = os.path.dirname(
                os.path.realpath(importer)
            )
        return self._cached_tsconfig_from(self._real_importer_dir[importer])

    def _cached_tsconfig_from(self, current: str) -> str | None:
        cache = self._nearest_tsconfig_cache
        visited = []
        while current not in cache:
            visited.append(current)
            found = _tsconfig_in_dir(current)
            parent = os.path.dirname(current)
            if found is not None or current in (self._project_root_real, parent):
                cache[current] = found
                break
            current = parent

        found = cache[current]
        for visited_dir in visited:
            cache[visited_dir] = found
        return found

    def _get_tsconfig_context(self, importer: str) -> _TsconfigContext | None:
        tsconfig = self._nearest_tsconfig(importer)
        return self._tsconfig_context(tsconfig) if tsconfig is not None else None

    def _tsconfig_context(self, tsconfig: str) -> _TsconfigContext:
        if tsconfig in self._tsconfig_cache:
            return self._tsconfig_cache[tsconfig]
        base_url, paths = _parse_tsconfig_paths(tsconfig)
        context = (base_url, paths, _parse_tsconfig_references(tsconfig))
        if self._snapshot:
            self._tsconfig_cache[tsconfig] = context
        return context

    def _reference_package_name(self, reference_root: str) -> str | None:
        if reference_root in self._ref_pkg_name_cache:
            return self._ref_pkg_name_cache[reference_root]
        package = _read_json_file(os.path.join(reference_root, "package.json"))
        name = package.get("name")
        result = name if isinstance(name, str) else None
        if self._snapshot:
            self._ref_pkg_name_cache[reference_root] = result
        return result

    def _ensure_package_map(self) -> dict[str, str]:
        if not self._snapshot:
            return _build_package_map(self.project_root)
        if self._package_map is None:
            self._package_map = _build_package_map(self.project_root)
        return self._package_map

    def claims_local_source(self, source: str, importer: str) -> bool:
        """Whether workspace configuration claims an unresolved bare import."""
        source = _sanitize_module_specifier(source)
        if not source:
            return False
        if source.startswith("#"):
            return True

        tsconfig_context = self._get_tsconfig_context(importer)
        if tsconfig_context is not None:
            base_url, paths, project_references = tsconfig_context
            # A catchall path is a fallback search location, not evidence that
            # every named dependency is workspace-owned.
            if any(
                pattern != "*" and fnmatchcase(source, pattern)
                for pattern in paths
            ):
                return True
            first_part = source.split("/", 1)[0]
            if (
                base_url
                and first_part
                and not source.startswith("/")
                and os.path.exists(os.path.join(base_url, first_part))
            ):
                return True
            for reference_root in project_references:
                name = self._reference_package_name(reference_root)
                if name is not None and (
                    source == name or source.startswith(f"{name}/")
                ):
                    return True

        return any(
            source == name or source.startswith(f"{name}/")
            for name in self._ensure_package_map()
        )

    def root_dirs_for(self, importer: str) -> list[str]:
        tsconfig = self._nearest_tsconfig(importer)
        if tsconfig is None:
            return []
        if tsconfig in self._root_dirs_cache:
            return self._root_dirs_cache[tsconfig]
        dirs = _parse_tsconfig_root_dirs(tsconfig)
        if self._snapshot:
            self._root_dirs_cache[tsconfig] = dirs
        return dirs

    def resolve_root_dirs(self, source: str, importer: str) -> str | None:
        source = _sanitize_module_specifier(source)
        if not source.startswith("."):
            return None
        root_dirs = self.root_dirs_for(importer)
        if len(root_dirs) < 2:
            return None
        return _resolve_via_root_dirs(source, importer, root_dirs)

    def _candidate_web_roots(self, importer: str) -> list[str]:
        from .bundler_aliases import enclosing_directories

        if not self.project_root:
            tsconfig = _find_nearest_tsconfig(importer)
            return [os.path.dirname(tsconfig)] if tsconfig else []
        roots = [
            folder
            for folder in enclosing_directories(importer, self.project_root)
            if os.path.isfile(os.path.join(folder, "package.json"))
            or os.path.isfile(os.path.join(folder, "tsconfig.json"))
        ]
        project_real = os.path.realpath(self.project_root)
        if project_real not in roots:
            roots.append(project_real)
        return roots

    def _within_web_root(self, candidate: str, base: str) -> bool:
        from .bundler_aliases import in_project

        if self.project_root:
            return in_project(candidate, self.project_root)
        try:
            return os.path.commonpath((candidate, base)) == os.path.normpath(base)
        except ValueError:
            return False

    def _resolve_root_relative(self, source: str, importer: str) -> str | None:
        relative = source.lstrip("/")
        if not relative:
            return None
        for base in self._candidate_web_roots(importer):
            candidate_base = os.path.normpath(os.path.join(base, relative))
            if not self._within_web_root(candidate_base, base):
                continue
            resolved = _source_file(candidate_base)
            if resolved is not None and self._within_web_root(resolved, base):
                return resolved
        return None

    def _resolve_leading_slash(
        self, source: str, importer: str, *, import_kind: str | None = None
    ) -> str | None:
        return (
            self._resolve_bare_for_tsconfig(
                source, self._nearest_tsconfig(importer), import_kind=import_kind
            )
            or self._resolve_root_relative(source, importer)
            or self._resolve_configured_alias(source, importer)
        )

    def resolve(
        self, source: str, importer: str, *, import_kind: str | None = None
    ) -> str | None:
        source = _sanitize_module_specifier(source)
        if not source:
            return None
        if source.startswith("."):
            return self.resolve_root_dirs(source, importer)
        if source.startswith("/"):
            return self._resolve_leading_slash(source, importer, import_kind=import_kind)

        if source.startswith(("@site/", "@theme/", "#")):
            if result := self._resolve_scoped_alias(
                source, importer, import_kind=import_kind
            ):
                return result

        if result := self._resolve_bare_for_tsconfig(
            source, self._nearest_tsconfig(importer), import_kind=import_kind
        ):
            return result
        if (
            source == "$lib" or source.startswith("$lib/")
        ) and not self.claims_local_source(source, importer):
            from .framework_aliases import resolve_sveltekit_alias

            return resolve_sveltekit_alias(source, importer)
        return self._resolve_configured_alias(source, importer)

    def _resolve_configured_alias(self, source: str, importer: str) -> str | None:
        """Aliases the nearest ``tsconfig.json`` does not spell itself.

        Asked last, so an import that resolves without them never changes.
        """
        if not self.project_root:
            return None
        scope = self._other_configs(importer)
        key = (source, scope)
        if key not in self._extra_resolve_cache:
            result = self._resolve_via_other_configs(source, scope)
            if result is None:
                result = self._resolve_via_bundler(source, importer)
            if not self._snapshot:
                return result
            self._extra_resolve_cache[key] = result
        return self._extra_resolve_cache[key]

    def _includes(self, path: str, importer: str) -> bool:
        if path not in self._config_filters:
            data = _load_jsonc(Path(path))
            if not self._snapshot:
                return _tsconfig_includes(path, importer, data)
            self._config_filters[path] = data
        return _tsconfig_includes(path, importer, self._config_filters[path])

    def _other_configs(self, importer: str) -> _AliasScope:
        """Share lookups only within a real folder and the same set of projects."""
        if importer in self._scoped_configs:
            return self._scoped_configs[importer]
        real = os.path.realpath(importer)
        references, jsconfigs = self._directory_configs(real)
        scoped = (
            os.path.dirname(real),
            tuple(path for path in references if self._includes(path, real)),
            tuple(path for path in jsconfigs if self._includes(path, real)),
        )
        if self._snapshot:
            self._scoped_configs[importer] = scoped
        return scoped

    def _directory_configs(self, importer: str) -> tuple[list[str], list[str]]:
        """``tsconfig`` references and the ``jsconfig.json`` files above."""
        from .bundler_aliases import enclosing_directories

        directory = os.path.dirname(importer)
        if directory in self._extra_configs:
            return self._extra_configs[directory]
        tsconfig = self._nearest_tsconfig(importer)
        references = _parse_tsconfig_reference_configs(tsconfig) if tsconfig else []
        jsconfigs = [
            path
            for folder in enclosing_directories(importer, self.project_root)
            if os.path.isfile(path := os.path.join(folder, "jsconfig.json"))
        ]
        if self._snapshot:
            self._extra_configs[directory] = (references, jsconfigs[:1])
        return references, jsconfigs[:1]

    def _resolve_via_other_configs(self, source: str, scope: _AliasScope) -> str | None:
        from .bundler_aliases import in_project

        _, references, jsconfigs = scope
        for configs in (references, jsconfigs):
            targets = set()
            for config in configs:
                base_url, paths, _references = self._tsconfig_context(config)
                target = self._resolve_via_tsconfig(source, base_url, paths)
                if target is not None and in_project(target, self.project_root):
                    targets.add(target)
            if len(targets) == 1:
                return next(iter(targets))
        return None

    @property
    def bundler_aliases_truncated(self) -> bool:
        return self._bundler_aliases_truncated

    def truncated_alias_dir_for(self, importer: str) -> str | None:
        """Nearest enclosing directory whose bundler aliases were truncated."""
        if not self._truncated_alias_dirs or not self.project_root:
            return None
        from .bundler_aliases import enclosing_directories

        for folder in enclosing_directories(importer, self.project_root):
            real_folder = os.path.realpath(folder)
            if real_folder in self._truncated_alias_dirs:
                return real_folder
        return None

    def _bundler_targets(self, source: str, importer: str):
        """Paths the bundler aliases above the importer give, nearest first."""
        from .bundler_aliases import (
            directory_aliases_with_status,
            enclosing_directories,
        )

        for folder in enclosing_directories(importer, self.project_root):
            aliases = self._directory_aliases.get(folder)
            if aliases is None:
                aliases, truncated = directory_aliases_with_status(folder)
                if truncated:
                    self._bundler_aliases_truncated = True
                    self._truncated_alias_dirs.add(os.path.realpath(folder))
                if self._snapshot:
                    self._directory_aliases[folder] = aliases
            for alias in aliases:
                target = alias.apply(source)
                if target is not None:
                    yield target

    def _resolve_via_bundler(self, source: str, importer: str) -> str | None:
        from .bundler_aliases import in_project

        for target in self._bundler_targets(source, importer):
            if not in_project(target, self.project_root):
                continue
            resolved = _source_file(target)
            if resolved is not None and in_project(resolved, self.project_root):
                return resolved
        return None

    def claims_alias(self, source: str, importer: str) -> bool:
        """Whether any project configuration maps this bare specifier."""
        source = _sanitize_module_specifier(source)
        if not source:
            return False
        if self.claims_local_source(source, importer):
            return True
        _, references, jsconfigs = self._other_configs(importer)
        return any(
            pattern != "*" and fnmatchcase(source, pattern)
            for config in (*references, *jsconfigs)
            for pattern in self._tsconfig_context(config)[1]
        ) or any(True for _ in self._bundler_targets(source, importer))

    def _resolve_scoped_alias(
        self, source: str, importer: str, *, import_kind: str | None = None
    ) -> str | None:
        key = (source, os.path.dirname(importer), import_kind)
        if key in self._dir_resolve_cache:
            return self._dir_resolve_cache[key]

        if source.startswith(("@site/", "@theme/")):
            from .site_generators import resolve_docusaurus_alias

            result = resolve_docusaurus_alias(source, importer)
        else:
            result = _resolve_package_imports(
                self.project_root, importer, source, import_kind=import_kind
            )

        if self._snapshot:
            self._dir_resolve_cache[key] = result
        return result

    def _resolve_bare_for_tsconfig(
        self,
        source: str,
        tsconfig: str | None,
        *,
        import_kind: str | None = None,
    ) -> str | None:
        cache_key = (source, tsconfig, import_kind)
        if cache_key in self._bare_resolve_cache:
            return self._bare_resolve_cache[cache_key]

        result: str | None = None
        if tsconfig is not None:
            base_url, tsconfig_paths, project_references = self._tsconfig_context(
                tsconfig
            )
            result = self._resolve_via_tsconfig(source, base_url, tsconfig_paths)
            if result is None:
                result = self._resolve_via_project_references(
                    source, project_references, import_kind=import_kind
                )
        if not result:
            result = self._resolve_via_packages(source, import_kind=import_kind)
        if self._snapshot:
            self._bare_resolve_cache[cache_key] = result
        return result

    @staticmethod
    def _resolve_wildcard_path_targets(
        matched: str, targets: list[str]
    ) -> str | None:
        for target_pattern in targets:
            resolved_base = os.path.normpath(
                target_pattern.replace("*", matched, 1)
                if "*" in target_pattern
                else target_pattern
            )
            if candidate := _source_file(resolved_base):
                return candidate
        return None

    @staticmethod
    def _best_tsconfig_wildcard(
        source: str, tsconfig_paths: dict[str, list[str]]
    ) -> tuple[str, list[str]] | None:
        best_prefix = -1
        best: tuple[str, list[str]] | None = None
        for pattern, targets in tsconfig_paths.items():
            match = _match_single_wildcard(source, pattern)
            if match is None:
                continue
            prefix_len, _pattern_len, matched = match
            if prefix_len > best_prefix:
                best_prefix = prefix_len
                best = (matched, targets)
        return best

    def _resolve_via_tsconfig(
        self,
        source: str,
        base_url: str | None,
        tsconfig_paths: dict[str, list[str]],
    ) -> str | None:
        if source in tsconfig_paths and source.count("*") != 1:
            for resolved in tsconfig_paths[source]:
                if candidate := _source_file(resolved):
                    return candidate
        else:
            best = self._best_tsconfig_wildcard(source, tsconfig_paths)
            if best is not None:
                matched, targets = best
                if candidate := self._resolve_wildcard_path_targets(matched, targets):
                    return candidate

        if base_url and not source.startswith("/"):
            return _source_file(os.path.normpath(os.path.join(base_url, source)))
        return None

    def _resolve_via_project_references(
        self,
        source: str,
        project_references: list[str],
        *,
        import_kind: str | None = None,
    ) -> str | None:
        if not project_references:
            return None

        parts = source.split("/")
        package_name: str | None = None
        subpath: str | None = None

        if parts[0].startswith("@") and len(parts) >= 2:
            package_name = parts[0] + "/" + parts[1]
            if len(parts) > 2:
                subpath = "/".join(parts[2:])
        elif parts:
            package_name = parts[0]
            if len(parts) > 1:
                subpath = "/".join(parts[1:])

        if not package_name:
            return None

        for reference_root in project_references:
            if self._reference_package_name(reference_root) != package_name:
                continue
            return _resolve_from_pkg_dir(
                reference_root, subpath, import_kind=import_kind
            )

        return None

    def _resolve_via_packages(
        self, source: str, *, import_kind: str | None = None
    ) -> str | None:
        pkg_map = self._ensure_package_map()
        if not pkg_map:
            return None

        if source in pkg_map:
            return _resolve_from_pkg_dir(pkg_map[source], import_kind=import_kind)

        parts = source.split("/")
        if parts[0].startswith("@") and len(parts) >= 2:
            pkg_name = parts[0] + "/" + parts[1]
            if len(parts) > 2:
                subpath = "/".join(parts[2:])
            else:
                subpath = None
            if pkg_name in pkg_map:
                return _resolve_from_pkg_dir(
                    pkg_map[pkg_name], subpath, import_kind=import_kind
                )
        elif len(parts) >= 2:
            pkg_name = parts[0]
            subpath = "/".join(parts[1:])
            if pkg_name in pkg_map:
                return _resolve_from_pkg_dir(
                    pkg_map[pkg_name], subpath, import_kind=import_kind
                )

        return None
