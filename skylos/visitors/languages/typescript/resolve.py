from __future__ import annotations

import json
import os
import posixpath
import re
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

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
_UNAMBIGUOUS_OUTPUT_DIRS = ("dist", "out", "build", "cjs", "esm")
_NESTED_FORMAT_DIRS = ("esm", "cjs", "es", "umd", "browser", "node", "types")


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
        current = os.path.realpath(tsconfig_dir)
        while True:
            package_root = os.path.join(current, "node_modules", extends)
            package_candidates = [package_root, package_root + ".json"]

            if os.path.isdir(package_root):
                package_candidates.append(os.path.join(package_root, "tsconfig.json"))
                package_json = _read_json_file(
                    os.path.join(package_root, "package.json")
                )
                package_tsconfig = package_json.get("tsconfig")
                if isinstance(package_tsconfig, str):
                    package_candidates.append(
                        os.path.normpath(os.path.join(package_root, package_tsconfig))
                    )

            for candidate in package_candidates:
                if candidate in seen:
                    continue
                seen.add(candidate)
                if os.path.isfile(candidate):
                    return candidate

            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return None


def _parse_tsconfig_paths(
    tsconfig_path: str,
) -> tuple[str | None, dict[str, list[str]]]:
    base, paths = _inherited_paths(tsconfig_path, set())
    return base, paths


def _load_tsconfig_step(
    tsconfig_path: str, seen: set[str], config_dir: str | None
) -> tuple[dict, str, str, set[str]] | None:
    real_path = os.path.realpath(tsconfig_path)
    if real_path in seen or len(seen) >= 16:
        return None
    data = _load_jsonc(Path(tsconfig_path))
    if not data:
        return None
    tsconfig_dir = os.path.dirname(tsconfig_path)
    effective_config_dir = config_dir if config_dir is not None else (tsconfig_dir or ".")
    return data, tsconfig_dir, effective_config_dir, seen | {real_path}


def _collect_tsconfig_paths(
    compiler_opts: dict, path_base: str, effective_config_dir: str
) -> dict[str, list[str]]:
    raw_paths = compiler_opts.get("paths")
    if not isinstance(raw_paths, dict):
        return {}
    return {
        key: [
            _resolve_tsconfig_option_path(path_base, item, effective_config_dir)
            for item in value
            if isinstance(item, str)
        ]
        for key, value in raw_paths.items()
        if isinstance(value, list)
    }


def _inherited_paths(
    tsconfig_path: str, seen: set[str], *, config_dir: str | None = None
) -> tuple[str | None, dict[str, list[str]]]:
    """An explicit baseUrl is inherited. A default directory stays local."""
    step = _load_tsconfig_step(tsconfig_path, seen, config_dir)
    if step is None:
        return None, {}
    data, tsconfig_dir, effective_config_dir, next_seen = step

    parent_base: str | None = None
    parent_paths: dict[str, list[str]] = {}
    for ext in _extends_entries(data):
        ext_path = _resolve_extends_path(tsconfig_dir, ext)
        if not ext_path:
            continue
        ext_base, ext_paths = _inherited_paths(
            ext_path, next_seen, config_dir=effective_config_dir
        )
        if ext_base is not None:
            parent_base = ext_base
        parent_paths.update(ext_paths)

    compiler_opts = data.get("compilerOptions")
    if not isinstance(compiler_opts, dict):
        return parent_base, parent_paths

    base_url = compiler_opts.get("baseUrl")
    base_url_abs = (
        _resolve_tsconfig_option_path(tsconfig_dir, base_url, effective_config_dir)
        if isinstance(base_url, str)
        else parent_base
    )
    paths = dict(parent_paths)
    paths.update(
        _collect_tsconfig_paths(
            compiler_opts, base_url_abs or tsconfig_dir, effective_config_dir
        )
    )
    return base_url_abs, paths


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
    tsconfig_path: str, seen: set[str] | None = None, *, config_dir: str | None = None
) -> list[str]:
    step = _load_tsconfig_step(tsconfig_path, set() if seen is None else seen, config_dir)
    if step is None:
        return []
    data, tsconfig_dir, effective_config_dir, next_seen = step

    compiler_opts = data.get("compilerOptions")
    own = _resolve_tsconfig_dir_list(
        compiler_opts.get("rootDirs") if isinstance(compiler_opts, dict) else None,
        tsconfig_dir,
        effective_config_dir,
    )
    if own is not None:
        return own

    inherited: list[str] = []
    for ext in _extends_entries(data):
        if ext_path := _resolve_extends_path(tsconfig_dir, ext):
            if parent_dirs := _parse_tsconfig_root_dirs(
                ext_path, next_seen, config_dir=effective_config_dir
            ):
                inherited = parent_dirs
    return inherited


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


def _parse_tsconfig_output_dirs(
    tsconfig_path: str, seen: set[str] | None = None, *, config_dir: str | None = None
) -> tuple[str | None, str | None, str | None]:
    step = _load_tsconfig_step(tsconfig_path, set() if seen is None else seen, config_dir)
    if step is None:
        return None, None, None
    data, tsconfig_dir, effective_config_dir, next_seen = step

    out_dir: str | None = None
    decl_dir: str | None = None
    root_dir: str | None = None
    for ext in _extends_entries(data):
        ext_path = _resolve_extends_path(tsconfig_dir, ext)
        if not ext_path:
            continue
        p_out, p_decl, p_root = _parse_tsconfig_output_dirs(
            ext_path, next_seen, config_dir=effective_config_dir
        )
        out_dir = p_out if p_out is not None else out_dir
        decl_dir = p_decl if p_decl is not None else decl_dir
        root_dir = p_root if p_root is not None else root_dir

    compiler_opts = data.get("compilerOptions")
    if not isinstance(compiler_opts, dict):
        return out_dir, decl_dir, root_dir
    return (
        _resolve_optional_dir_option(
            compiler_opts, "outDir", tsconfig_dir, effective_config_dir, out_dir
        ),
        _resolve_optional_dir_option(
            compiler_opts, "declarationDir", tsconfig_dir, effective_config_dir, decl_dir
        ),
        _resolve_optional_dir_option(
            compiler_opts, "rootDir", tsconfig_dir, effective_config_dir, root_dir
        ),
    )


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
    except OSError:
        return {}


@lru_cache(maxsize=4096)
def _read_json_snapshot(path: str, stamp: tuple[int, ...]) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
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


def _tsconfig_output_mappings(base_dir: str) -> tuple[tuple[str, str], ...]:
    configs = _tsconfig_output_configs(base_dir)
    if not configs:
        return ()
    stamps: list[tuple[str, int, int]] = []
    for config in configs:
        try:
            info = os.stat(config)
            stamps.append((config, info.st_mtime_ns, info.st_size))
        except OSError:
            continue
    if not stamps:
        return ()
    return _cached_tsconfig_output_mappings(base_dir, tuple(stamps))


@lru_cache(maxsize=2048)
def _cached_tsconfig_output_mappings(
    base_dir: str, stamps: tuple[tuple[str, int, int], ...]
) -> tuple[tuple[str, str], ...]:
    mappings: list[tuple[str, str]] = []
    for config, _mtime, _size in stamps:
        out_dir, decl_dir, root_dir = _parse_tsconfig_output_dirs(config)
        tsconfig_dir = os.path.dirname(config)
        source_dirs = (
            (root_dir,)
            if root_dir is not None
            else (os.path.normpath(os.path.join(tsconfig_dir, "src")), tsconfig_dir)
        )
        for emitted_dir in (out_dir, decl_dir):
            if not emitted_dir:
                continue
            emitted_norm = os.path.normpath(emitted_dir)
            for src_dir in source_dirs:
                src_norm = os.path.normpath(src_dir)
                if emitted_norm != src_norm:
                    mappings.append((emitted_norm, src_norm))
    return tuple(dict.fromkeys(mappings))


def _reverse_map_via_tsconfig(base_dir: str, target: str) -> list[str]:
    if not target or os.path.isabs(target):
        return []
    abs_target = os.path.normpath(os.path.join(base_dir, target))
    candidates: list[str] = []
    for out_dir, root_dir in _tsconfig_output_mappings(base_dir):
        prefix = out_dir.rstrip(os.sep) + os.sep
        if abs_target == out_dir:
            mapped = root_dir
        elif abs_target.startswith(prefix):
            rel = os.path.relpath(abs_target, out_dir)
            mapped = os.path.normpath(os.path.join(root_dir, rel))
        else:
            continue
        candidates.extend(_package_target_variants(mapped, source_first=True))
    return list(dict.fromkeys(candidates))


def _output_dir_rewrites(parts: list[str], prefix: str) -> tuple[list[str], list[str]]:
    head = parts[0] if parts else ""
    if head not in _UNAMBIGUOUS_OUTPUT_DIRS and head != "lib":
        return [], []
    if len(parts) == 1:
        return [prefix + "src"], []
    rest = "/".join(parts[1:])
    nested_rest = (
        "/".join(parts[2:])
        if len(parts) >= 3 and parts[1] in _NESTED_FORMAT_DIRS
        else None
    )
    if head in _UNAMBIGUOUS_OUTPUT_DIRS:
        before = [prefix + "src/" + rest, prefix + rest]
        if nested_rest is not None:
            before.extend([prefix + "src/" + nested_rest, prefix + nested_rest])
        return before, []
    before = [prefix + "src/" + rest]
    after = [prefix + rest]
    if nested_rest is not None:
        before.append(prefix + "src/" + nested_rest)
        after.insert(0, prefix + nested_rest)
    return before, after


def _candidate_package_targets(target: str) -> list[str]:
    relative_target = posixpath.normpath(target.replace("/prod/", "/"))
    prefix = "./" if target.startswith("./") else ""
    base_target = prefix + relative_target
    # Only a leading output directory is special: checkout and src/out
    # are literal source directories, not names to rewrite.
    before_literal, after_literal = _output_dir_rewrites(
        relative_target.split("/"), prefix
    )

    ordered: list[str] = []
    for base in before_literal:
        ordered.extend(_package_target_variants(base, source_first=True))
    for base in (base_target, target):
        ordered.extend(_package_target_variants(base))
    for base in after_literal:
        ordered.extend(_package_target_variants(base, source_first=True))
    return list(dict.fromkeys(ordered))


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


def _resolve_path_target(base_dir: str, target: str) -> str | None:
    tsconfig_bases = _reverse_map_via_tsconfig(base_dir, target)
    if tsconfig_bases:
        found = _first_existing_candidate(tsconfig_bases)
        if found is not None:
            return found

    resolved_bases = [
        os.path.normpath(os.path.join(base_dir, candidate_target))
        for candidate_target in _candidate_package_targets(target)
    ]
    return _first_existing_candidate(resolved_bases)


def _resolve_directory_package_entry(directory: str) -> str | None:
    pkg_json = os.path.join(directory, "package.json")
    if not os.path.isfile(pkg_json):
        return None
    resolved, excluded = _resolve_package_exports_with_status(directory, None)
    if resolved is not None:
        return resolved
    if excluded:
        return None
    data = _read_json_file(pkg_json)
    for field in ("source", "module", "main", "types"):
        val = data.get(field)
        if isinstance(val, str) and val:
            candidate = _resolve_path_target(directory, val)
            if candidate is not None:
                return candidate
            from .bundler_entries import built_output_source

            candidate = built_output_source(directory, val)
            if candidate is not None:
                return candidate
    return None


def _resolve_directory_entry(target: str) -> str | None:
    pkg_entry = _resolve_directory_package_entry(target)
    if pkg_entry is not None:
        return pkg_entry
    for ext in _SOURCE_EXTENSIONS:
        candidate = os.path.join(target, "index" + ext)
        if os.path.isfile(candidate):
            return candidate
    return None


def _source_file(target: str) -> str | None:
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
        return _resolve_directory_entry(target)
    return None


def _extract_package_target(entry) -> str | None:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, list):
        for item in entry:
            target = _extract_package_target(item)
            if target:
                return target
    if isinstance(entry, dict):
        for key in (
            "import",
            "default",
            "require",
            "node",
            "browser",
            "module",
            "source",
            "types",
        ):
            if key in entry:
                target = _extract_package_target(entry[key])
                if target:
                    return target
        for value in entry.values():
            target = _extract_package_target(value)
            if target:
                return target
    return None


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


def _match_wildcard_targets(source: str, mapping: dict) -> tuple[list[str], bool]:
    """Return ``(targets, excluded)`` for the longest-prefix matching wildcard."""
    matches: list[tuple[int, int, str, object]] = []
    for pattern, target_entry in mapping.items():
        match = _match_single_wildcard(source, pattern)
        if match is not None:
            matches.append((*match, target_entry))
    if not matches:
        return [], False
    matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
    _, _, matched, target_entry = matches[0]
    if target_entry is None:
        return [], True
    return [target.replace("*", matched) for target in _package_targets(target_entry)], False


def _match_wildcard_map(source: str, mapping: dict) -> str | None:
    targets, excluded = _match_wildcard_targets(source, mapping)
    if excluded or not targets:
        return None
    return targets[0]


def _package_targets(entry) -> list[str]:
    """Every target of an export entry, the preferred condition first."""
    targets: list[str] = []

    def visit(value) -> None:
        if isinstance(value, str):
            if value not in targets:
                targets.append(value)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            preferred = [
                key
                for key in (
                    "import",
                    "default",
                    "require",
                    "node",
                    "browser",
                    "module",
                    "source",
                    "types",
                )
                if key in value
            ]
            for key in [*preferred, *(key for key in value if key not in preferred)]:
                visit(value[key])

    visit(entry)
    return targets


def _resolve_export_targets(pkg_dir: str, targets: list[str]) -> str | None:
    for target in targets:
        resolved = _resolve_path_target(pkg_dir, target)
        if resolved is not None:
            return resolved
    from .bundler_entries import built_output_source

    for target in targets:
        resolved = built_output_source(pkg_dir, target)
        if resolved is not None:
            return resolved
    return None


def _resolve_export_entry(pkg_dir: str, entry) -> str | None:
    """The first target of ``entry`` that names a project source.

    A conditions-only object (no ``.`` key) is the ``.`` entry. Built
    outputs (``./build/index.js``) map back to the bundler entry that emits
    them; a custom source condition (``"@scope/source": "./src/index.ts"``)
    names the source directly.
    """
    return _resolve_export_targets(pkg_dir, _package_targets(entry))


def _is_condition_only_exports(exports: dict) -> bool:
    return "." not in exports and not any(
        isinstance(key, str) and key.startswith(".") for key in exports
    )


def _resolve_package_exports_with_status(
    pkg_dir: str, subpath: str | None = None
) -> tuple[str | None, bool]:
    exports = _read_json_file(os.path.join(pkg_dir, "package.json")).get("exports")
    if exports is None:
        return None, False

    if not isinstance(exports, dict):
        return (
            (_resolve_export_entry(pkg_dir, exports), False)
            if subpath is None
            else (None, False)
        )

    if subpath is None and _is_condition_only_exports(exports):
        return _resolve_export_entry(pkg_dir, exports), False

    export_key = f"./{subpath}" if subpath else "."
    if export_key in exports:
        entry = exports[export_key]
        return (
            (None, True)
            if entry is None
            else (_resolve_export_entry(pkg_dir, entry), False)
        )

    targets, excluded = _match_wildcard_targets(export_key, exports)
    return (_resolve_export_targets(pkg_dir, targets), False) if targets else (None, excluded)


def _resolve_package_exports(pkg_dir: str, subpath: str | None = None) -> str | None:
    return _resolve_package_exports_with_status(pkg_dir, subpath)[0]


def _read_package_imports_status(directory: str) -> tuple[str, dict | None]:
    from .workspace import is_marker_manifest

    pkg_json = os.path.join(directory, "package.json")
    if not os.path.isfile(pkg_json):
        return "missing", None
    data = _read_json_file(pkg_json)
    imports = data.get("imports")
    if isinstance(imports, dict):
        return "found", imports
    return ("marker", None) if is_marker_manifest(data) else ("stop", None)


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
    stop_real = os.path.realpath(stop_dir) if stop_dir else ""
    for directory in _ancestor_dirs(start_path, stop_real):
        status, imports = _read_package_imports_status(directory)
        if status == "found" and imports is not None:
            return directory, imports
        if status == "stop":
            return None
    return None


def _resolve_package_imports(
    project_root: str, importer: str, source: str
) -> str | None:
    found = _find_package_dir_with_imports(importer, project_root)
    if found is None:
        return None
    pkg_dir, imports = found

    if source in imports:
        entry = imports.get(source)
        if entry is None:
            return None
        return _resolve_export_entry(pkg_dir, entry)

    targets, excluded = _match_wildcard_targets(source, imports)
    if excluded or not targets:
        return None
    return _resolve_export_targets(pkg_dir, targets)


def _resolve_from_pkg_dir(pkg_dir: str, subpath: str | None = None) -> str | None:
    resolved_via_exports, excluded = _resolve_package_exports_with_status(
        pkg_dir, subpath
    )
    if resolved_via_exports:
        return resolved_via_exports
    if excluded:
        return None

    if subpath:
        for target in (f"src/{subpath}", subpath):
            resolved = _resolve_path_target(pkg_dir, target)
            if resolved:
                return resolved
        return None

    for entry in (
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
    ):
        candidate = os.path.normpath(os.path.join(pkg_dir, entry))
        if os.path.isfile(candidate):
            return candidate

    pkg_json = os.path.join(pkg_dir, "package.json")
    if os.path.isfile(pkg_json):
        data = _read_json_file(pkg_json)
        for field in ("source", "module", "main", "types"):
            val = data.get(field)
            if isinstance(val, str) and val:
                candidate = _resolve_path_target(pkg_dir, val)
                if candidate is not None:
                    return candidate
                from .bundler_entries import built_output_source

                candidate = built_output_source(pkg_dir, val)
                if candidate is not None:
                    return candidate
    return None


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
        self._bare_resolve_cache: dict[tuple[str, str | None], str | None] = {}
        self._dir_resolve_cache: dict[tuple[str, str], str | None] = {}
        self._ref_pkg_name_cache: dict[str, str | None] = {}
        self._directory_aliases: dict[str, tuple] = {}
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

    def _resolve_leading_slash(self, source: str, importer: str) -> str | None:
        return (
            self._resolve_bare_for_tsconfig(source, self._nearest_tsconfig(importer))
            or self._resolve_root_relative(source, importer)
            or self._resolve_configured_alias(source, importer)
        )

    def resolve(self, source: str, importer: str) -> str | None:
        source = _sanitize_module_specifier(source)
        if not source:
            return None
        if source.startswith("."):
            return self.resolve_root_dirs(source, importer)
        if source.startswith("/"):
            return self._resolve_leading_slash(source, importer)

        if source.startswith(("@site/", "@theme/", "#")):
            if result := self._resolve_scoped_alias(source, importer):
                return result

        if result := self._resolve_bare_for_tsconfig(
            source, self._nearest_tsconfig(importer)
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

    def _bundler_targets(self, source: str, importer: str):
        """Paths the bundler aliases above the importer give, nearest first."""
        from .bundler_aliases import directory_aliases, enclosing_directories

        for folder in enclosing_directories(importer, self.project_root):
            aliases = self._directory_aliases.get(folder)
            if aliases is None:
                aliases = directory_aliases(folder)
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

    def _resolve_scoped_alias(self, source: str, importer: str) -> str | None:
        key = (source, os.path.dirname(importer))
        if key in self._dir_resolve_cache:
            return self._dir_resolve_cache[key]

        if source.startswith(("@site/", "@theme/")):
            from .site_generators import resolve_docusaurus_alias

            result = resolve_docusaurus_alias(source, importer)
        else:
            result = _resolve_package_imports(self.project_root, importer, source)

        if self._snapshot:
            self._dir_resolve_cache[key] = result
        return result

    def _resolve_bare_for_tsconfig(
        self, source: str, tsconfig: str | None
    ) -> str | None:
        cache_key = (source, tsconfig)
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
                    source, project_references
                )
        if not result:
            result = self._resolve_via_packages(source)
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

    def _resolve_via_tsconfig(
        self,
        source: str,
        base_url: str | None,
        tsconfig_paths: dict[str, list[str]],
    ) -> str | None:
        for resolved in tsconfig_paths.get(source, ()):
            if candidate := _source_file(resolved):
                return candidate

        wildcard_matches = [
            (*match, targets)
            for pattern, targets in tsconfig_paths.items()
            if (match := _match_single_wildcard(source, pattern)) is not None
        ]
        wildcard_matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        for _, _, matched, targets in wildcard_matches:
            if candidate := self._resolve_wildcard_path_targets(matched, targets):
                return candidate

        if base_url and not source.startswith("/"):
            return _source_file(os.path.normpath(os.path.join(base_url, source)))
        return None

    def _resolve_via_project_references(
        self, source: str, project_references: list[str]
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
            return _resolve_from_pkg_dir(reference_root, subpath)

        return None

    def _resolve_via_packages(self, source: str) -> str | None:
        pkg_map = self._ensure_package_map()
        if not pkg_map:
            return None

        if source in pkg_map:
            return _resolve_from_pkg_dir(pkg_map[source])

        parts = source.split("/")
        if parts[0].startswith("@") and len(parts) >= 2:
            pkg_name = parts[0] + "/" + parts[1]
            if len(parts) > 2:
                subpath = "/".join(parts[2:])
            else:
                subpath = None
            if pkg_name in pkg_map:
                return _resolve_from_pkg_dir(pkg_map[pkg_name], subpath)
        elif len(parts) >= 2:
            pkg_name = parts[0]
            subpath = "/".join(parts[1:])
            if pkg_name in pkg_map:
                return _resolve_from_pkg_dir(pkg_map[pkg_name], subpath)

        return None
