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
}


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


def _parse_tsconfig_paths(tsconfig_path: str) -> tuple[str, dict[str, list[str]]]:
    base, paths = _inherited_paths(tsconfig_path, set())
    return base or os.path.dirname(tsconfig_path), paths


def _inherited_paths(
    tsconfig_path: str, seen: set[str]
) -> tuple[str | None, dict[str, list[str]]]:
    """An explicit baseUrl is inherited. A default directory stays local."""
    real_tsconfig_path = os.path.realpath(tsconfig_path)
    if real_tsconfig_path in seen:
        return None, {}
    seen.add(real_tsconfig_path)

    data = _load_jsonc(Path(tsconfig_path))
    if not data:
        return None, {}

    tsconfig_dir = os.path.dirname(tsconfig_path)
    compiler_opts = data.get("compilerOptions", {})
    if not isinstance(compiler_opts, dict):
        compiler_opts = {}

    parent_base = None
    parent_paths: dict[str, list[str]] = {}

    extends = data.get("extends")
    if isinstance(extends, str):
        ext_path = _resolve_extends_path(tsconfig_dir, extends)
        if ext_path:
            parent_base, parent_paths = _inherited_paths(ext_path, seen)

    base_url = compiler_opts.get("baseUrl")
    if isinstance(base_url, str):
        base_url_abs = os.path.normpath(os.path.join(tsconfig_dir, base_url))
    else:
        base_url_abs = parent_base

    raw_paths = compiler_opts.get("paths", {})
    paths: dict[str, list[str]] = dict(parent_paths)
    if isinstance(raw_paths, dict):
        for key, value in raw_paths.items():
            if isinstance(value, list):
                resolved_targets: list[str] = []
                for item in value:
                    if not isinstance(item, str):
                        continue
                    if os.path.isabs(item):
                        resolved_targets.append(item)
                    else:
                        resolved_targets.append(
                            os.path.normpath(os.path.join(base_url_abs or tsconfig_dir, item))
                        )
                paths[key] = resolved_targets

    return base_url_abs, paths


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


def _tsconfig_includes(tsconfig_path: str, importer: str, data: dict) -> bool:
    """Explicit files take precedence over the exclusions on include patterns."""
    directory = os.path.dirname(tsconfig_path)
    files, include = data.get("files"), data.get("include")
    try:
        relative = os.path.relpath(importer, directory).replace(os.sep, "/")
    except ValueError:
        return False
    if relative in {
        posixpath.normpath(item)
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
        _include_pattern(item).fullmatch(relative) is not None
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


def _candidate_package_targets(target: str) -> list[str]:
    relative_target = posixpath.normpath(target.replace("/prod/", "/"))
    prefix = "./" if target.startswith("./") else ""
    base_target = prefix + relative_target
    base_targets: list[str] = []

    # Preserve the existing src layout first, then try sources at the package
    # root. Only a leading output directory is special: checkout and src/out
    # are literal source directories, not names to rewrite.
    if relative_target in {"dist", "out"}:
        base_targets.append(prefix + "src")
    elif relative_target.startswith(("dist/", "out/")):
        source_target = relative_target.split("/", 1)[1]
        base_targets.extend([prefix + "src/" + source_target, prefix + source_target])
    base_targets.extend([base_target, target])

    return list(
        dict.fromkeys(
            candidate
            for base in base_targets
            for candidate in _package_target_variants(base)
        )
    )


def _package_target_variants(base_target: str) -> list[str]:
    candidates = [base_target]

    if base_target.endswith(".d.ts"):
        base_no_dts = base_target[: -len(".d.ts")]
        candidates.extend(
            [
                base_no_dts + ".ts",
                base_no_dts + ".tsx",
                base_no_dts + ".js",
                base_no_dts + ".jsx",
            ]
        )
    elif base_target.endswith(".js"):
        candidates.extend(
            [
                base_target[:-3] + ".ts",
                base_target[:-3] + ".tsx",
                base_target[:-3] + ".mts",
                base_target[:-3] + ".cts",
                base_target[:-3] + ".jsx",
            ]
        )
    elif base_target.endswith(".jsx"):
        candidates.extend([base_target[:-4] + ".tsx", base_target[:-4] + ".js"])
    elif base_target.endswith(".mjs") or base_target.endswith(".cjs"):
        base_no_ext = base_target.rsplit(".", 1)[0]
        candidates.extend(
            [
                base_no_ext + ".mts",
                base_no_ext + ".cts",
                base_no_ext + ".ts",
                base_no_ext + ".tsx",
                base_no_ext + ".js",
                base_no_ext + ".jsx",
            ]
        )

    return candidates


def _resolve_path_target(base_dir: str, target: str) -> str | None:
    seen: set[str] = set()
    for candidate_target in _candidate_package_targets(target):
        resolved_base = os.path.normpath(os.path.join(base_dir, candidate_target))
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


def _source_file(target: str) -> str | None:
    """Resolve an alias to a file, including a TS source imported as emitted JS."""
    if target.endswith((".js", ".jsx", ".mjs", ".cjs")):
        for candidate in _package_target_variants(target):
            if os.path.isfile(candidate):
                return candidate
    elif os.path.isfile(target):
        return target
    for suffix in _SOURCE_FILE_SUFFIXES:
        if os.path.isfile(target + suffix):
            return target + suffix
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


def _match_wildcard_map(source: str, mapping: dict) -> str | None:
    for pattern, target_entry in mapping.items():
        if "*" not in pattern:
            continue
        prefix, suffix = pattern.split("*", 1)
        if not source.startswith(prefix):
            continue
        if suffix and not source.endswith(suffix):
            continue
        matched = source[len(prefix) :]
        if suffix:
            matched = matched[: -len(suffix)]
        target = _extract_package_target(target_entry)
        if not target:
            continue
        return target.replace("*", matched)
    return None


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


def _resolve_export_entry(pkg_dir: str, entry) -> str | None:
    """The first target of ``entry`` that names a project source.

    A conditions-only object (no ``.`` key) is the ``.`` entry. Built
    outputs (``./build/index.js``) map back to the bundler entry that emits
    them; a custom source condition (``"@scope/source": "./src/index.ts"``)
    names the source directly.
    """
    targets = _package_targets(entry)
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


def _resolve_package_exports(pkg_dir: str, subpath: str | None = None) -> str | None:
    pkg_json = os.path.join(pkg_dir, "package.json")
    data = _read_json_file(pkg_json)
    exports = data.get("exports")
    if exports is None:
        return None

    if subpath is None and not isinstance(exports, dict):
        return _resolve_export_entry(pkg_dir, exports)

    if subpath is None and isinstance(exports, dict):
        if "." not in exports and not any(
            isinstance(key, str) and key.startswith(".") for key in exports
        ):
            return _resolve_export_entry(pkg_dir, exports)

    if not isinstance(exports, dict):
        return None

    export_key = "." if not subpath else f"./{subpath}"
    if export_key in exports:
        return _resolve_export_entry(pkg_dir, exports.get(export_key))
    target = _match_wildcard_map(export_key, exports)
    if not target:
        return None
    return _resolve_path_target(pkg_dir, target)


def _resolve_package_imports(
    project_root: str, importer: str, source: str
) -> str | None:
    pkg_dir = _find_nearest_package_dir(importer, project_root)
    if not pkg_dir:
        return None

    pkg_json = os.path.join(pkg_dir, "package.json")
    data = _read_json_file(pkg_json)
    imports = data.get("imports")
    if not isinstance(imports, dict):
        return None

    target = _extract_package_target(imports.get(source))
    if not target:
        target = _match_wildcard_map(source, imports)
    if not target:
        return None
    return _resolve_path_target(pkg_dir, target)


def _resolve_from_pkg_dir(pkg_dir: str, subpath: str | None = None) -> str | None:
    resolved_via_exports = _resolve_package_exports(pkg_dir, subpath)
    if resolved_via_exports:
        return resolved_via_exports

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
        try:
            with open(pkg_json, encoding="utf-8") as f:
                data = json.load(f)
            for field in ("source", "module", "main", "types"):
                val = data.get(field)
                if val:
                    for src_val in _candidate_package_targets(val):
                        candidate = os.path.normpath(os.path.join(pkg_dir, src_val))
                        if os.path.isfile(candidate):
                            return candidate
        except (json.JSONDecodeError, OSError):
            pass
    return None


_TsconfigContext = tuple[str, dict[str, list[str]], list[str]]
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
            if first_part and os.path.exists(os.path.join(base_url, first_part)):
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

    def resolve(self, source: str, importer: str) -> str | None:
        if source.startswith("."):
            return None

        if source.startswith(("@site/", "@theme/", "#")):
            result = self._resolve_scoped_alias(source, importer)
            if result is not None:
                return result

        result = self._resolve_bare_for_tsconfig(
            source, self._nearest_tsconfig(importer)
        )
        if result is not None:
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

    def _resolve_via_tsconfig(
        self, source: str, base_url: str, tsconfig_paths: dict[str, list[str]]
    ) -> str | None:
        if source in tsconfig_paths:
            for resolved in tsconfig_paths[source]:
                if candidate := _source_file(resolved):
                    return candidate

        for pattern, targets in tsconfig_paths.items():
            if not pattern.endswith("/*"):
                continue
            prefix = pattern[:-2]
            if not source.startswith(prefix + "/"):
                continue
            rest = source[len(prefix) + 1 :]
            for target_pattern in targets:
                if not target_pattern.endswith(("/*", "\\*")):
                    continue
                target_base = target_pattern[:-2]
                resolved_base = os.path.normpath(os.path.join(target_base, rest))
                if candidate := _source_file(resolved_base):
                    return candidate

        for target_pattern in tsconfig_paths.get("*", []):
            if target_pattern.count("*") != 1:
                continue
            resolved_base = os.path.normpath(target_pattern.replace("*", source, 1))
            if candidate := _source_file(resolved_base):
                return candidate

        resolved_base = os.path.normpath(os.path.join(base_url, source))
        return _source_file(resolved_base)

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
