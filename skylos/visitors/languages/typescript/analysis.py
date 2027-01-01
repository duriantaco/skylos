from __future__ import annotations

import json
import os
import re
import shlex
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import tree_sitter_typescript as tsts
from tree_sitter import Language, Parser

from skylos.constants import get_non_library_dir_kind
from skylos.core.file_discovery import should_exclude_path
from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)
from skylos.core.source_encoding import read_ecmascript_source_no_symlink

from .core import ecmascript_parser_bytes
from .esbuild_discovery import (
    discover_esbuild_ast_entries,
    script_references_esbuild_ast,
)
from .bundler_entries import built_output_source
from .text_fixtures import is_text_fixture
from .framework_aliases import resolve_sveltekit_alias
from .nextjs import (
    NEXTJS_CONVENTION_EXPORTS,
    NEXTJS_CONVENTION_FILES,
    is_nextjs_convention_export,
    is_nextjs_convention_file,
    is_nextjs_pages_api_file,
    is_nextjs_pages_router_file,
    is_nextjs_project_entry_file,
    is_nextjs_project_pages_file,
    is_nextjs_proxy_file,
)
from .resolve import (
    MonorepoResolver,
    _find_nearest_tsconfig,
    _package_target_variants,
    _parse_tsconfig_references,
    _parse_tsconfig_root_dirs,
    _resolve_directory_package_entry,
    _resolve_path_target,
    _resolve_proven_or_path_target,
    _resolve_via_root_dirs,
    _source_file as _resolve_source_file,
)
from .safe_glob import (
    MAX_TYPESCRIPT_GLOB_MATCHES,
    resolve_bounded_base,
    safe_glob_paths,
)
from skylos.deadcode.confidence import (
    export_finding_confidence,
    file_finding_confidence,
)

from .conventions import convention_reason, is_dev_convention_file
from .site_generators import (
    docusaurus_site_root,
    resolve_docusaurus_alias,
    resolve_with_extensions,
    site_generator_entry,
)
from .file_references import collect_ts_path_references
from .glob_patterns import GlobSet
from .script_inputs import bundler_script_entries, collect_script_inputs
from .tool_configs import RUNNER_CONFIG_FILES as _RUNNER_CONFIG_FILES
from .tool_configs import TOOL_CONFIG_FILES as _CONFIG_FILES

_NEXTJS_CONVENTION_EXPORTS = NEXTJS_CONVENTION_EXPORTS
_NEXTJS_CONVENTION_FILES = NEXTJS_CONVENTION_FILES
_is_nextjs_convention_file = is_nextjs_convention_file
_TS_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
_TYPESCRIPT_SOURCE_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts")
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_TS_JS_ENTRY_SUFFIXES = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
    "/index.ts",
    "/index.tsx",
    "/index.js",
    "/index.jsx",
    "/index.mts",
    "/index.cts",
    "/index.mjs",
    "/index.cjs",
)
_ENTRY_FILE_SUFFIXES = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
)


try:
    _ENTRY_TS_LANG: Language | None = Language(tsts.language_typescript())
except Exception:
    _ENTRY_TS_LANG = None

try:
    _ENTRY_TSX_LANG: Language | None = Language(tsts.language_tsx())
except Exception:
    _ENTRY_TSX_LANG = None

_ENTRY_PARSER_CACHE: dict[int, Parser] = {}
_CONFIG_OBJECT_CALLS = frozenset(
    {"defineConfig", "defineProject", "defineWorkspace", "mergeConfig"}
)
_CONFIG_WRAPPER_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }
)
_RUNNER_CONFIG_TOOLS = frozenset({"vite", "vitest", "playwright", "tsup", "tsdown"})
_CONFIG_READERS = _RUNNER_CONFIG_TOOLS | {"jest"}
_WORKSPACE_DISCOVERY_SOURCES = frozenset(
    {
        "package.json:workspaces",
        "pnpm-workspace.yaml",
        "lerna.json:packages",
        "rush.json:projects",
        "tsconfig.json:references",
    }
)
_PLAYWRIGHT_TEST_GLOB = "**/*.@(spec|test).?(c|m)[jt]s?(x)"
_SCRIPT_RUNTIME_TOOLS = frozenset(
    {"node", "bun", "deno", "tsx", "ts-node", "ts-node-esm"}
)
_SCRIPT_COMMAND_SEPARATORS = frozenset({"&", "&&", ";", "|", "||"})
_SCRIPT_ENV_WRAPPERS = frozenset({"cross-env", "cross-env-shell", "env"})
_MAX_ESBUILD_ENTRY_GLOBS = MAX_TYPESCRIPT_GLOB_MATCHES
_STRING_FRAGMENT_TYPES = frozenset({"string_fragment", "escape_sequence"})


@dataclass(frozen=True)
class _TsEntryDiscovery:
    file: str
    kind: str
    reason: str
    scope: str



def _has_default_export(defn) -> bool:
    factors = getattr(defn, "confidence_factors", None)
    if not isinstance(factors, (list, tuple, set, frozenset)):
        return False
    return "default_export" in factors


@lru_cache(maxsize=65536)
def _real_directory(directory: str) -> str:
    return os.path.realpath(directory)


def _real_file(path: str) -> str:
    # One lstat for the leaf; directory links are resolved once per folder.
    if os.path.islink(path):
        return os.path.realpath(path)
    directory, name = os.path.split(path)
    return os.path.join(_real_directory(directory), name) if directory else path


def canonical_module_path(path: str, importer: str) -> str:
    """The analysed spelling of a resolved module, with symlinks resolved.

    File discovery records real paths and skips symlinked files, so a module
    reached through a link (``root.tsdown.config.js -> ../../scripts/x.js``)
    is the file the link names. When the importer itself is spelled through
    a link (an unresolved scan root such as ``/tmp`` on macOS), the target is
    re-anchored on the importer's spelling so both sides still match.
    """
    real = _real_file(path)
    if real == path:
        return path
    base = os.path.dirname(importer)
    real_base = _real_directory(base) if base else base
    if not base or real_base == base:
        return real
    return os.path.normpath(os.path.join(base, os.path.relpath(real, real_base)))


def resolve_ts_module(
    source: str,
    importer: str,
    monorepo_resolver=None,
    *,
    import_kind: str | None = None,
) -> str | None:
    """Resolve an import to a project file, symlinks resolved once here."""
    if "?" in source or "!" in source:
        source = _without_loader(source)
    resolved = _resolve_ts_module_spelling(
        source, importer, monorepo_resolver, import_kind=import_kind
    )
    if resolved is None:
        return None
    return canonical_module_path(resolved, importer)


def _without_loader(source: str) -> str:
    """``./text.js`` of ``raw-loader!./text.js`` and of ``./text.js?raw``."""
    return source.rpartition("!")[2].partition("?")[0]


def _resolve_within_dir(directory: str, relative: str) -> str | None:
    candidate = os.path.normpath(os.path.join(directory, relative))
    try:
        if os.path.commonpath((candidate, directory)) != directory:
            return None
    except ValueError:
        return None
    return _resolve_source_file(candidate)


def _resolve_root_relative_fallback(source: str, importer: str) -> str | None:
    relative = source.lstrip("/")
    if not relative:
        return None
    directory = os.path.dirname(os.path.abspath(importer))
    while True:
        has_manifest = os.path.isfile(
            os.path.join(directory, "package.json")
        ) or os.path.isfile(os.path.join(directory, "tsconfig.json"))
        if has_manifest:
            if resolved := _resolve_within_dir(directory, relative):
                return resolved
        parent = os.path.dirname(directory)
        if parent == directory:
            return None
        directory = parent


def _first_existing_file(candidates: list[str]) -> str | None:
    for candidate in dict.fromkeys(candidates):
        if os.path.isfile(candidate):
            return candidate
    return None


def _resolve_dir_target(
    target: str, *, import_kind: str | None = None
) -> str | None:
    if pkg_entry := _resolve_directory_package_entry(target, import_kind=import_kind):
        return pkg_entry
    return _first_existing_file(
        [os.path.join(target, "index" + ext) for ext in _TS_JS_EXTENSIONS]
    )


def _resolve_relative_target_file(
    target: str, base: str, *, import_kind: str | None = None
) -> str | None:
    if not os.path.splitext(target)[1] and docusaurus_site_root(base) is not None:
        # Inside a Docusaurus site, webpack tries ``.js`` before ``.tsx``.
        if resolved := resolve_with_extensions(target):
            return resolved

    candidates = (
        _package_target_variants(target, source_first=True)
        if target.endswith((".js", ".jsx", ".mjs", ".cjs"))
        else [target]
    )
    candidates.extend(target + ext for ext in _TS_JS_EXTENSIONS)
    if existing := _first_existing_file(candidates):
        return existing
    return (
        _resolve_dir_target(target, import_kind=import_kind)
        if os.path.isdir(target)
        else None
    )


def _resolve_ts_module_spelling(
    source: str,
    importer: str,
    monorepo_resolver=None,
    *,
    import_kind: str | None = None,
) -> str | None:
    if not source:
        return None
    if not source.startswith("."):
        if isinstance(monorepo_resolver, MonorepoResolver):
            return monorepo_resolver.resolve(
                source, importer, import_kind=import_kind
            )
        if source.startswith(("@site/", "@theme/")):
            resolved = resolve_docusaurus_alias(source, importer)
            if resolved is not None:
                return resolved
        if source == "$lib" or source.startswith("$lib/"):
            if monorepo_resolver:
                return monorepo_resolver.resolve(source, importer)
            return resolve_sveltekit_alias(source, importer)
        if monorepo_resolver:
            return monorepo_resolver.resolve(source, importer)
        if source.startswith("/"):
            return _resolve_root_relative_fallback(source, importer)
        return None
    base = os.path.dirname(importer)
    target = os.path.normpath(os.path.join(base, source))
    resolved = _resolve_relative_target_file(target, base, import_kind=import_kind)
    if resolved is not None:
        return resolved
    if monorepo_resolver is not None and hasattr(monorepo_resolver, "resolve_root_dirs"):
        return monorepo_resolver.resolve_root_dirs(source, importer)
    tsconfig = _find_nearest_tsconfig(importer)
    if tsconfig is not None:
        root_dirs = _parse_tsconfig_root_dirs(tsconfig)
        if len(root_dirs) >= 2:
            return _resolve_via_root_dirs(source, importer, root_dirs)
    return None


def _resolve_ts_import(item, importer, resolver):
    return item.get("resolved_file") or resolve_ts_module(
        item.get("source", ""),
        importer,
        resolver,
        import_kind=item.get("import_kind"),
    )


def _pre_resolve_ts_imports(ts_raw_imports: dict, monorepo_resolver) -> dict:
    updated = {}
    for importer, imports in ts_raw_imports.items():
        importer_str = str(importer)
        new_items = []
        for item in imports:
            resolved = _resolve_ts_import(item, importer_str, monorepo_resolver)
            if resolved is not None and item.get("resolved_file") != resolved:
                new_items.append({**item, "resolved_file": resolved})
            else:
                new_items.append(item)
        updated[importer] = new_items
    return updated


def _record_enum_import(
    imp: dict,
    importer_str: str,
    resolved: str | None,
    enum_items: list,
    reexport_targets: dict[tuple[str, str], str | None],
) -> None:
    if imp.get("is_reexport"):
        reexport_targets[(importer_str, imp.get("source", ""))] = resolved
        enum_items.append(
            {**imp, "resolved_file": resolved}
            if resolved is not None and imp.get("resolved_file") != resolved
            else imp
        )
        return
    if resolved is not None:
        enum_items.append(
            {**imp, "resolved_file": resolved}
            if imp.get("resolved_file") != resolved
            else imp
        )
        return
    if imp.get("opaque_local_exports"):
        enum_items.append({"opaque_local_exports": True, "source": "", "names": []})


def _resolve_non_relative_cached(
    imp: dict, importer_str: str, importer_dir: str, monorepo_resolver, cache: dict
):
    if resolved := imp.get("resolved_file"):
        return resolved
    key = (importer_dir, imp.get("source", ""), imp.get("import_kind"))
    if key not in cache:
        cache[key] = _resolve_ts_import(imp, importer_str, monorepo_resolver)
    return cache[key]


def _truncated_alias_unresolved_by_dir(ts_raw_imports, monorepo_resolver):
    if monorepo_resolver is None or not getattr(
        monorepo_resolver, "bundler_aliases_truncated", False
    ):
        return {}
    truncated_dir_for = getattr(monorepo_resolver, "truncated_alias_dir_for", None)
    if truncated_dir_for is None:
        return {}
    by_dir: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    cache: dict[tuple[str, str, str | None], str | None] = {}
    for importer_file, raw_imports in ts_raw_imports.items():
        importer_str = str(importer_file)
        trunc_dir = truncated_dir_for(importer_str)
        if trunc_dir is None:
            continue
        importer_dir = os.path.dirname(importer_str)
        for imp in raw_imports:
            source = imp.get("source", "")
            if not source or source.startswith((".", "node:")):
                continue
            if _resolve_non_relative_cached(
                imp, importer_str, importer_dir, monorepo_resolver, cache
            ) is None:
                by_dir[trunc_dir].append((importer_str, imp))
    return by_dir


_MAX_TRUNCATED_DIR_FILES = 50_000


def _walk_truncated_dir_ts_files(trunc_dir: str) -> set[str]:
    found: set[str] = set()
    walked = 0
    for directory, subdirectories, names in os.walk(trunc_dir):
        subdirectories[:] = [
            name
            for name in subdirectories
            if name not in _NAME_SEARCH_SKIPPED_DIRS
            and not os.path.islink(os.path.join(directory, name))
        ]
        for name in names:
            walked += 1
            if walked > _MAX_TRUNCATED_DIR_FILES:
                return found
            if not name.endswith(_TS_JS_EXTENSIONS):
                continue
            path = os.path.join(directory, name)
            if not os.path.islink(path) or _path_is_inside(
                os.path.realpath(path), trunc_dir
            ):
                found.add(path)
    return found


def _truncated_dir_candidates(
    defs: dict, ts_raw_imports: dict, trunc_dir: str, files=None
) -> dict[str, str]:
    by_real: dict[str, str] = {}

    def record(path_str: str) -> None:
        if not path_str.endswith(_TS_JS_EXTENSIONS):
            return
        real = os.path.realpath(path_str)
        if real not in by_real and _path_is_inside(real, trunc_dir):
            by_real[real] = path_str

    for defn in defs.values():
        record(str(defn.filename))
    for path in ts_raw_imports:
        record(str(path))
    if files is not None:
        for path in files:
            record(str(path))
    else:
        for path in _walk_truncated_dir_ts_files(trunc_dir):
            record(path)
    return by_real


def _index_truncated_dir_exports(
    defs: dict, ts_raw_imports: dict, trunc_dir: str, files=None
):
    candidates_by_real = _truncated_dir_candidates(defs, ts_raw_imports, trunc_dir, files)
    all_exported: list = []
    by_name: dict[str, list] = defaultdict(list)
    defaults: list = []
    for defn in defs.values():
        if defn.type == "import" or not defn.is_exported:
            continue
        filename = str(defn.filename)
        if not filename.endswith(_TS_JS_EXTENSIONS):
            continue
        if os.path.realpath(filename) not in candidates_by_real:
            continue
        all_exported.append(defn)
        by_name[defn.simple_name].append(defn)
        if _has_default_export(defn):
            defaults.append(defn)
    return candidates_by_real, all_exported, by_name, defaults


def _credit_defs_for_truncated_alias(target_defs, consumed_exports, extra_name=None):
    for defn in target_defs:
        fname = str(defn.filename)
        consumed_exports[fname].add(defn.simple_name)
        if extra_name is not None:
            consumed_exports[fname].add(extra_name)
        defn.references += 1


def _is_consume_all_imp(imp: dict) -> bool:
    names = imp.get("names", ())
    if imp.get("consume_all_exports") or "*" in names:
        return True
    return bool(imp.get("is_reexport")) and any(n.startswith("* as ") for n in names)


def _collect_truncated_requested_names(items: list[tuple[str, dict]]) -> tuple[set[str], bool]:
    need_default = False
    needed_names: set[str] = set()
    for _, imp in items:
        default_import = imp.get("default_import")
        for name in imp.get("names", ()):
            actual = name.split(" as ")[0].strip() if " as " in name else name
            if actual == "default" or name == default_import:
                need_default = True
            needed_names.add(actual)
    return needed_names, need_default


def _credit_truncated_alias_demand(
    items: list[tuple[str, dict]], index, consumed_exports, wildcard_edges
) -> None:
    candidates_by_real, all_exported, by_name, defaults = index
    if any(_is_consume_all_imp(imp) for _, imp in items):
        _credit_defs_for_truncated_alias(all_exported, consumed_exports)
        return
    needed_names, need_default = _collect_truncated_requested_names(items)
    if need_default:
        _credit_defs_for_truncated_alias(defaults, consumed_exports, "default")
    wildcard_candidates = [c for c in candidates_by_real.values() if c in wildcard_edges]
    for actual in needed_names:
        _credit_defs_for_truncated_alias(by_name.get(actual, ()), consumed_exports, actual)
        for candidate in wildcard_candidates:
            consumed_exports[candidate].add(actual)


def _credit_targeted_resolved_imp(
    importer_str: str,
    imp: dict,
    resolved: str,
    defs_by_real: dict[str, list],
    consumed_exports,
    wildcard_edges,
    importers_of,
) -> None:
    real_resolved = os.path.realpath(resolved)
    target_defs = defs_by_real.get(real_resolved, ())
    canonical = str(target_defs[0].filename) if target_defs else resolved
    importers_of[canonical].add(importer_str)
    if _is_consume_all_imp(imp):
        for defn in target_defs:
            if defn.is_exported and defn.type != "import":
                consumed_exports[canonical].add(defn.simple_name)
                defn.references = max(defn.references, 1)
    default_import = imp.get("default_import")
    for name in imp.get("names", ()):
        if name == "*":
            wildcard_edges[importer_str].add(canonical)
            continue
        actual = name.split(" as ")[0].strip() if " as " in name else name
        consumed_exports[canonical].add(actual)
        _credit_targeted_name_defs(target_defs, canonical, actual, name == default_import, consumed_exports)


def _credit_targeted_name_defs(
    target_defs, canonical: str, actual: str, is_default_alias: bool, consumed_exports
) -> None:
    want_default = actual == "default" or is_default_alias
    for defn in target_defs:
        if defn.simple_name == actual:
            defn.references += 1
        elif want_default and _has_default_export(defn):
            consumed_exports[canonical].add(defn.simple_name)
            defn.references += 1


def _link_truncated_hub_edges(
    unique_importers: dict[str, str], candidates_by_real: dict[str, str], importers_of
) -> None:
    if not unique_importers:
        return
    rep_real, rep_str = next(iter(unique_importers.items()))
    for real_imp, importer_str in unique_importers.items():
        if real_imp != rep_real:
            importers_of[rep_str].add(importer_str)
    for real_cand, candidate in candidates_by_real.items():
        if real_cand != rep_real:
            importers_of[candidate].add(rep_str)


def _apply_truncated_dir_demand(
    trunc_dir: str,
    items: list[tuple[str, dict]],
    defs: dict,
    defs_by_real: dict[str, list],
    ts_raw_imports,
    monorepo_resolver,
    consumed_exports,
    wildcard_edges,
    importers_of,
    files,
) -> None:
    from .bundler_alias_targeted import resolve_targeted_bundler_aliases

    specs = {imp.get("source", "") for _, imp in items if imp.get("source")}
    resolved_by_spec, scan_complete = resolve_targeted_bundler_aliases(
        trunc_dir, specs, getattr(monorepo_resolver, "project_root", None)
    )
    still_unresolved: list[tuple[str, dict]] = []
    for importer_str, imp in items:
        resolved = resolved_by_spec.get(imp.get("source", ""))
        if resolved is not None:
            _credit_targeted_resolved_imp(
                importer_str, imp, resolved, defs_by_real, consumed_exports, wildcard_edges, importers_of
            )
        elif not scan_complete:
            still_unresolved.append((importer_str, imp))
    if not still_unresolved:
        return
    index = _index_truncated_dir_exports(defs, ts_raw_imports, trunc_dir, files)
    unique_importers = {
        os.path.realpath(importer_str): importer_str for importer_str, _ in still_unresolved
    }
    _link_truncated_hub_edges(unique_importers, index[0], importers_of)
    _credit_truncated_alias_demand(still_unresolved, index, consumed_exports, wildcard_edges)


def _apply_truncated_bundler_alias_demand(
    ts_raw_imports,
    defs,
    monorepo_resolver,
    consumed_exports,
    wildcard_edges,
    importers_of,
    *,
    files=None,
) -> None:
    by_dir = _truncated_alias_unresolved_by_dir(ts_raw_imports, monorepo_resolver)
    if not by_dir:
        return
    defs_by_real: dict[str, list] = defaultdict(list)
    for defn in defs.values():
        defs_by_real[os.path.realpath(str(defn.filename))].append(defn)
    for trunc_dir, items in by_dir.items():
        _apply_truncated_dir_demand(
            trunc_dir,
            items,
            defs,
            defs_by_real,
            ts_raw_imports,
            monorepo_resolver,
            consumed_exports,
            wildcard_edges,
            importers_of,
            files,
        )
    _resolve_wildcard_consumed(consumed_exports, wildcard_edges, defs)
    _resolve_reexport_aliases(consumed_exports, ts_raw_imports, defs, monorepo_resolver)


def _build_refined_reexport_graph(
    ts_raw_imports,
    defs,
    monorepo_resolver,
    reexport_context,
    discarded_reexport_refs,
    framework_reexport_reads,
):
    from .reexport_demand import build_reexport_demand

    refined = build_reexport_demand(
        _pre_resolve_ts_imports(ts_raw_imports, monorepo_resolver),
        defs,
        lambda _source, _importer: None,
        reexport_context,
        framework_reexport_reads=framework_reexport_reads,
    )
    if refined is None:
        return None
    consumed, wildcard, importers, discarded = refined
    if discarded_reexport_refs is not None:
        discarded_reexport_refs.update(discarded)
    return consumed, wildcard, importers


def build_ts_import_graph(
    ts_raw_imports: dict,
    defs: dict,
    monorepo_resolver=None,
    *,
    credit_references: bool = True,
    reexport_context=None,
    discarded_reexport_refs=None,
    framework_reexport_reads=None,
    files=None,
):
    """Build module demand, optionally without changing symbol references.

    The analyzer first needs the full file graph to establish known roots and
    inactive consumers. Its final pass credits references exactly once.
    """

    from .platform_extensions import expand_platform_imports

    ts_raw_imports = expand_platform_imports(
        ts_raw_imports,
        lambda source, importer: resolve_ts_module(source, importer, monorepo_resolver),
    )

    def build():
        result = None
        if reexport_context is not None:
            result = _build_refined_reexport_graph(
                ts_raw_imports,
                defs,
                monorepo_resolver,
                reexport_context,
                discarded_reexport_refs,
                framework_reexport_reads,
            )
        if result is None:
            result = _build_ts_import_graph(
                ts_raw_imports, defs, monorepo_resolver, framework_reexport_reads
            )
        _apply_truncated_bundler_alias_demand(
            ts_raw_imports, defs, monorepo_resolver, *result, files=files
        )
        return result

    if credit_references or not ts_raw_imports:
        return build()
    snapshot = {
        id(defn): (defn, defn.references)
        for defn in defs.values()
        if str(defn.filename).endswith(_TS_JS_EXTENSIONS)
    }
    try:
        return build()
    finally:
        for defn, references in snapshot.values():
            defn.references = references


def discover_ts_reexport_context(
    files,
    raw_imports,
    *,
    project_root,
    workspace_inventory=None,
    exclude_folders=None,
    browser_entry_points=(),
    analysis_errors=(),
):
    """Prove a bounded static source scope before narrowing re-export demand."""
    if (
        analysis_errors
        or not project_root
        or not any(
            item.get("is_reexport")
            for imports in raw_imports.values()
            for item in imports
        )
    ):
        return None
    source_files = {
        str(file) for file in files if str(file).endswith(_TS_JS_EXTENSIONS)
    }
    if len(source_files) > 1024:
        return None
    total_bytes = 0
    for file in source_files:
        try:
            path = Path(file)
            if path.is_symlink() or path.stat().st_size > 1_000_000:
                return None
            source = ecmascript_parser_bytes(path.read_bytes())
            total_bytes += len(source)
            if total_bytes > 8_000_000:
                return None
            parser = _entry_parser_for_path(file)
            if parser is None:
                return None
            root = _parse_entry_source(parser, source, file).root_node
            if root.has_error or _has_opaque_ts_loads(source, root):
                return None
        except (OSError, RuntimeError, ValueError):
            return None
    roots = _discover_ts_reachability_entry_files(
        files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
    )
    roots.update(os.path.realpath(str(file)) for file in browser_entry_points)
    package_roots = _discover_package_roots_from_files(
        files,
        project_root,
        exclude_folders=exclude_folders,
    )
    if len(package_roots) > 256:
        return None
    for package_root in package_roots:
        data = _read_json_file(str(package_root / "package.json"))
        if not data:
            return None
        for field in _TS_PACKAGE_API_FIELDS:
            for target in _iter_package_entry_targets(data.get(field)):
                if (
                    "*" not in target
                    and _resolve_path_target(str(package_root), target) is None
                ):
                    return None
        entry_files, truncated = _discover_package_entry_files_with_status(
            str(package_root), fields=_TS_PACKAGE_API_FIELDS
        )
        if truncated:
            return None
        roots.update(entry_files)
    return {"files": source_files, "roots": roots}


def _build_ts_import_graph(
    ts_raw_imports, defs, monorepo_resolver=None, framework_reexport_reads=None,
):
    consumed_exports = defaultdict(set)
    for file, names in (framework_reexport_reads or {}).items():
        consumed_exports[file].update(names)
    wildcard_edges = defaultdict(set)
    importers_of = defaultdict(set)
    consume_all_exports: set[str] = set()
    namespace_export_surfaces: set[str] = set()
    # Namespace narrowing needs matching identities on both sides of the edge.
    # Tree-sitter keeps JS Unicode escape spelling in declaration/export names.
    escaped_identity_files = {
        str(defn.filename) for defn in defs.values() if "\\" in defn.name
    }
    escaped_identity_files.update(
        str(file)
        for file, imports in ts_raw_imports.items()
        if any("\\" in name for imp in imports for name in imp.get("names", ()))
    )
    default_export_defs = defaultdict(list)
    for defn in defs.values():
        if _has_default_export(defn):
            default_export_defs[str(defn.filename)].append(defn)
    source_reexported_names = defaultdict(set)
    for exporter_file, raw_imports in ts_raw_imports.items():
        for imp in raw_imports:
            if not imp.get("is_reexport"):
                continue
            for name in imp.get("names", ()):
                source_reexported_names[str(exporter_file)].add(
                    name.rpartition(" as ")[2].strip()
                )

    enum_raw_imports: dict = {}
    reexport_targets: dict[tuple[str, str], str | None] = {}
    for importer_file, raw_imports in ts_raw_imports.items():
        importer_str = str(importer_file)
        enum_items: list = []
        for imp in raw_imports:
            resolved = _resolve_ts_import(imp, importer_str, monorepo_resolver)
            _record_enum_import(
                imp, importer_str, resolved, enum_items, reexport_targets
            )
            if resolved:
                importers_of[resolved].add(importer_str)
                if imp.get("consume_all_exports") or (
                    imp.get("namespace_members") and resolved in escaped_identity_files
                ):
                    consume_all_exports.add(resolved)
                if imp.get("is_reexport") and any(
                    name.startswith("* as ") for name in imp["names"]
                ):
                    namespace_export_surfaces.add(resolved)
                for name in imp["names"]:
                    if name == "*":
                        wildcard_edges[importer_str].add(resolved)
                        actual_name = "*"
                    else:
                        actual_name = (
                            name.split(" as ")[0].strip() if " as " in name else name
                        )
                        consumed_exports[resolved].add(actual_name)
                        if actual_name == "default" or name == imp.get(
                            "default_import"
                        ):
                            for defn in default_export_defs.get(resolved, ()):
                                consumed_exports[resolved].add(defn.simple_name)
                                if defs.get(f"{resolved}:{actual_name}") is not defn:
                                    defn.references += 1
                    target_key = f"{resolved}:{actual_name}"
                    if target_key in defs and not (
                        defs[target_key].type == "import"
                        and actual_name in source_reexported_names.get(resolved, ())
                    ):
                        defs[target_key].references += 1
        enum_raw_imports[importer_file] = enum_items

    if consume_all_exports or namespace_export_surfaces:
        for defn in defs.values():
            filename = str(defn.filename)
            if (
                filename in consume_all_exports
                and defn.type != "import"
                and defn.is_exported
            ):
                consumed_exports[filename].add(defn.simple_name)
                defn.references = max(defn.references, 1)
            if filename in namespace_export_surfaces and defn.is_exported:
                consumed_exports[filename].add(defn.simple_name)
                defn.references = max(defn.references, 1)

    _resolve_wildcard_consumed(consumed_exports, wildcard_edges, defs)
    _resolve_reexport_aliases(consumed_exports, ts_raw_imports, defs, monorepo_resolver)
    _resolve_namespace_reexports(
        consumed_exports, wildcard_edges, defs, ts_raw_imports, monorepo_resolver
    )
    from .reexport_demand import add_enumerated_reexport_reads

    add_enumerated_reexport_reads(
        enum_raw_imports,
        defs,
        lambda source, importer: reexport_targets.get((str(importer), source)),
        consume_all_exports | namespace_export_surfaces,
        consumed_exports,
    )

    return consumed_exports, wildcard_edges, importers_of


def _resolve_wildcard_consumed(consumed_exports, wildcard_edges, defs):
    if not wildcard_edges:
        return

    local_defs_by_file = defaultdict(set)
    for defn in defs.values():
        if defn.type != "import":
            local_defs_by_file[str(defn.filename)].add(defn.simple_name)

    changed = True
    iterations = 0
    while changed and iterations < 20:
        changed = False
        iterations += 1
        for reexporter, sources in wildcard_edges.items():
            consumed_from_reexporter = consumed_exports.get(reexporter, set())
            if not consumed_from_reexporter:
                continue
            local_names = local_defs_by_file.get(reexporter, set())
            pass_through = consumed_from_reexporter - local_names
            if not pass_through:
                continue
            for source_file in sources:
                source_defs = local_defs_by_file.get(source_file, set())
                for name in pass_through:
                    if name in source_defs:
                        before = len(consumed_exports[source_file])
                        consumed_exports[source_file].add(name)
                        if len(consumed_exports[source_file]) > before:
                            changed = True
                            target_key = f"{source_file}:{name}"
                            if target_key in defs:
                                defs[target_key].references += 1


def _resolve_reexport_aliases(
    consumed_exports, ts_raw_imports, defs, monorepo_resolver=None
):
    reexport_aliases: dict[str, dict[str, str]] = {}

    for importer_file, raw_imports in ts_raw_imports.items():
        for imp in raw_imports:
            resolved = _resolve_ts_import(imp, str(importer_file), monorepo_resolver)
            if not resolved:
                continue
            for name in imp["names"]:
                if " as " in name:
                    original, alias = name.split(" as ", 1)
                    original = original.strip()
                    alias = alias.strip()
                    reexport_aliases.setdefault(str(importer_file), {})[alias] = (
                        original,
                        resolved,
                    )

    if not reexport_aliases:
        return

    changed = True
    iterations = 0
    while changed and iterations < 20:
        changed = False
        iterations += 1
        for reexporter, alias_map in reexport_aliases.items():
            consumed_from_reexporter = consumed_exports.get(reexporter, set())
            for alias, (original, source_file) in alias_map.items():
                if alias in consumed_from_reexporter:
                    before = len(consumed_exports[source_file])
                    consumed_exports[source_file].add(original)
                    if len(consumed_exports[source_file]) > before:
                        changed = True
                        target_key = f"{source_file}:{original}"
                        if target_key in defs:
                            defs[target_key].references += 1


def _credit_namespace_reexport_source(
    consumed_exports, defs, source_file, source_defs, repeat_count: int
) -> None:
    if not source_defs or repeat_count <= 0:
        return
    consumed = consumed_exports[source_file]
    for name in source_defs:
        consumed.add(name)
        target_key = f"{source_file}:{name}"
        if target_key in defs:
            defs[target_key].references += repeat_count


def _index_file_symbol_names(defs):
    local_defs_by_file = defaultdict(set)
    import_names_by_file = defaultdict(set)
    for defn in defs.values():
        filename = str(defn.filename)
        if defn.type == "import":
            import_names_by_file[filename].add(defn.simple_name)
        else:
            local_defs_by_file[filename].add(defn.simple_name)
    return local_defs_by_file, import_names_by_file


def _self_reexport_credits(consumed, import_names, source_defs, repetitions):
    first_credits = 0
    for name in import_names:
        if name in consumed:
            if first_credits == 0:
                consumed.update(source_defs)
            first_credits += 1
    return first_credits + (repetitions - 1) * len(import_names & consumed)


def _credit_reexporter_namespaces(
    consumed_exports,
    defs,
    local_defs_by_file,
    monorepo_resolver,
    *,
    reexporter,
    sources,
    raw_imports,
    import_names,
    matched_ns_count: int,
) -> None:
    resolved_counts = Counter(
        _resolve_ts_import(imp, reexporter, monorepo_resolver)
        for imp in raw_imports
        if "*" in imp["names"]
    )
    consumed = consumed_exports[reexporter]
    for source in sources:
        repetitions = resolved_counts.get(source, 0)
        source_defs = local_defs_by_file.get(source, ())
        if not repetitions or not source_defs:
            continue
        credits = repetitions * matched_ns_count
        if source == reexporter:
            credits = _self_reexport_credits(
                consumed, import_names, source_defs, repetitions
            )
            matched_ns_count = len(import_names & consumed)
        _credit_namespace_reexport_source(
            consumed_exports, defs, source, source_defs, credits
        )


def _resolve_namespace_reexports(
    consumed_exports, wildcard_edges, defs, ts_raw_imports, monorepo_resolver=None
):
    if not wildcard_edges:
        return

    local_defs_by_file, import_names_by_file = _index_file_symbol_names(defs)
    raw_imports_by_file = defaultdict(list)
    for importer_file, raw_imports in ts_raw_imports.items():
        raw_imports_by_file[str(importer_file)].extend(raw_imports)

    for reexporter, sources in wildcard_edges.items():
        consumed_from_reexporter = consumed_exports.get(reexporter, set())
        if not consumed_from_reexporter or not sources:
            continue
        import_names = import_names_by_file.get(reexporter, set())
        matched_ns_count = len(import_names & consumed_from_reexporter)
        if matched_ns_count:
            _credit_reexporter_namespaces(
                consumed_exports,
                defs,
                local_defs_by_file,
                monorepo_resolver,
                reexporter=reexporter,
                sources=sources,
                raw_imports=raw_imports_by_file.get(reexporter, ()),
                import_names=import_names,
                matched_ns_count=matched_ns_count,
            )


_VSCODE_EXTENSION_LIFECYCLE_EXPORTS = frozenset({"activate", "deactivate"})


# The automatic/precompile JSX transforms emit calls to these in *user* code,
# so a jsx-runtime module's exports are protocol surface, never dead.
_JSX_RUNTIME_PROTOCOL_EXPORTS = frozenset(
    {"jsx", "jsxs", "jsxDEV", "jsxTemplate", "jsxAttr", "jsxEscape", "Fragment", "JSX"}
)


def _export_read_by_loading_tool(defn) -> bool:
    """A framework or tool loads the file by convention and reads this export.

    Jest substitutes a manual mock's exports for the real module's, a tool
    reads its config file's export, Next.js reads a page's default export.
    Those reads are imports the graph cannot see, so the export is consumed.
    The file itself must be one the tool loads: some framework marks are
    name-only rules.
    """
    refs = getattr(defn, "heuristic_refs", None)
    if not isinstance(refs, dict) or "framework_root" not in refs:
        return False
    from .framework import is_framework_loaded_file

    return is_framework_loaded_file(str(defn.filename))


def demote_unconsumed_ts_exports(
    defs, consumed_exports, lifecycle_entry_points=None, bundle_entry_points=None,
    *, framework_bindings=None,
):
    lifecycle_entry_points = {
        os.path.realpath(str(path)) for path in lifecycle_entry_points or ()
    }
    # A bundler entry's exports are the bundle's interface (``markdown.init()``
    # on a dynamically imported esbuild bundle), not module-internal API.
    bundle_entry_points = {
        os.path.realpath(str(path)) for path in bundle_entry_points or ()
    }
    demoted = []
    for _name, defn in defs.items():
        if not defn.is_exported:
            continue
        if not str(defn.filename).endswith(_TS_JS_EXTENSIONS):
            continue
        if defn.type == "import":
            continue
        if str(defn.filename).endswith(_DECLARATION_SUFFIXES):
            continue
        signals = getattr(defn, "framework_signals", ())
        if "ambient declaration" in signals:
            continue
        if "deprecated export" in signals or "public api tag" in signals:
            continue
        if "type-only declaration" in signals:
            continue
        if defn.simple_name in _JSX_RUNTIME_PROTOCOL_EXPORTS and os.path.basename(
            str(defn.filename)
        ).startswith(("jsx-runtime.", "jsx-dev-runtime.")):
            continue
        if (
            os.path.realpath(str(defn.filename)) in lifecycle_entry_points
            and defn.simple_name in _VSCODE_EXTENSION_LIFECYCLE_EXPORTS
        ):
            continue

        if os.path.realpath(str(defn.filename)) in bundle_entry_points:
            continue
        if _export_read_by_loading_tool(defn):
            continue
        if framework_bindings and (defn.name, defn.line) in framework_bindings.get(
            os.path.realpath(defn.filename), ()
        ):
            continue

        consumed = consumed_exports.get(str(defn.filename), set())
        if defn.simple_name not in consumed and defn.name not in consumed:
            defn.is_exported = False
            demoted.append(defn)
    return demoted


_TEST_SUFFIXES = (
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".test.mts",
    ".test.cts",
    ".test.mjs",
    ".test.cjs",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    ".spec.mts",
    ".spec.cts",
    ".spec.mjs",
    ".spec.cjs",
)

_STORYBOOK_FILE_RE = re.compile(r"\.(?:stories|story)\.(?:[cm]?[jt]sx?)$")


_VITEPRESS_CONFIG_SUFFIXES = tuple(
    f"/.vitepress/{name}.{extension}"
    for name in ("config", "config/index")
    for extension in ("js", "ts", "mjs", "mts")
)

_TS_ENTRY_FILES = frozenset(
    {
        "index.ts",
        "index.tsx",
        "index.js",
        "index.jsx",
        "index.mts",
        "index.cts",
        "index.mjs",
        "index.cjs",
        "main.ts",
        "main.tsx",
        "main.js",
        "main.jsx",
        "main.mts",
        "main.cts",
        "main.mjs",
        "main.cjs",
        "cli.ts",
        "cli.tsx",
        "cli.js",
        "cli.jsx",
        "cli.mts",
        "cli.cts",
        "cli.mjs",
        "cli.cjs",
    }
)


def _is_ts_entry_or_infra(
    sf: str,
    *,
    path_roots: bool = True,
    require_nextjs_project: bool = False,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    """Files that are entries or tooling by path.

    ``path_roots=False`` leaves out the blanket ``/scripts/`` and
    ``/example(s)/`` folders, whose files need evidence to be roots (see
    ``_unevidenced_path_roots``).
    """
    sf = sf.replace(os.sep, "/")
    if f"/{sf}".endswith(_VITEPRESS_CONFIG_SUFFIXES):
        return True
    if _STORYBOOK_FILE_RE.search(sf):
        # Storybook's loader imports story files (Component Story Format).
        return True
    if sf.endswith(_TEST_SUFFIXES) or "/__tests__/" in sf:
        return True
    if "/test/" in sf or "/tests/" in sf or "/testdata/" in sf:
        return True
    if "/integration/" in sf:
        return True
    if "/_static/" in sf or "/static/" in sf or "/public/" in sf:
        return True
    if "/bench/" in sf or "/benchmark/" in sf or "/benchmarks/" in sf:
        return True
    if "/perf/" in sf or "/perf-measures/" in sf or "/performance/" in sf:
        return True
    if path_roots and ("/example/" in sf or "/examples/" in sf):
        return True
    if sf.endswith(_DECLARATION_SUFFIXES):
        return True
    if path_roots and "/scripts/" in sf:
        return True
    basename = os.path.basename(sf)
    if basename in _CONFIG_FILES:
        return True
    if is_nextjs_project_entry_file(sf):
        return True
    if (is_nextjs_pages_router_file(sf) or is_nextjs_pages_api_file(sf)) and (
        not require_nextjs_project or is_nextjs_project_pages_file(sf)
    ):
        return True
    if not require_nextjs_project and basename in _NEXTJS_CONVENTION_FILES:
        return True
    if not require_nextjs_project and is_nextjs_proxy_file(sf, project_root=project_root):
        return True
    if site_generator_entry(sf) is not None:
        return True
    return convention_reason(sf) is not None


def _is_ts_dev_or_test_root(sf: str) -> bool:
    sf = sf.replace(os.sep, "/")
    if f"/{sf}".endswith(_VITEPRESS_CONFIG_SUFFIXES):
        return True
    if _STORYBOOK_FILE_RE.search(sf):
        # Storybook's loader imports story files (Component Story Format).
        return True
    if sf.endswith(_TEST_SUFFIXES) or "/__tests__/" in sf:
        return True
    if "/test/" in sf or "/tests/" in sf or "/testdata/" in sf:
        return True
    if "/integration/" in sf:
        return True
    if "/_static/" in sf or "/static/" in sf or "/public/" in sf:
        return True
    if "/bench/" in sf or "/benchmark/" in sf or "/benchmarks/" in sf:
        return True
    if "/perf/" in sf or "/perf-measures/" in sf or "/performance/" in sf:
        return True
    if "/example/" in sf or "/examples/" in sf:
        return True
    if sf.endswith(_DECLARATION_SUFFIXES):
        return True
    if "/scripts/" in sf:
        return True
    basename = os.path.basename(sf)
    if basename in _CONFIG_FILES or basename in _RUNNER_CONFIG_FILES:
        return True
    return is_dev_convention_file(sf)


def _classify_entry_scope(file_path: str, kind: str, reason: str) -> str:
    if reason in {"package-entry", "package-script", "default-root"}:
        if kind == "heuristic" and _is_ts_dev_or_test_root(file_path):
            return "dev"
        return "prod"
    if reason.endswith("-config") or reason == "tsconfig-typecheck-root":
        # A type-check-only project (``noEmit``) publishes nothing: its
        # exports are still judged.
        return "dev"
    if reason.startswith(("vitest-", "playwright-", "jest-", "angular-test-")):
        return "dev"
    return "prod"


def _resolve_exclude_root(files, project_root: str | None) -> Path | None:
    if project_root:
        return Path(project_root).resolve()

    resolved_files: list[Path] = []
    for file_path in files:
        p = Path(str(file_path))
        try:
            resolved_files.append(p.resolve())
        except OSError:
            continue

    if not resolved_files:
        return None

    try:
        common_root = Path(os.path.commonpath([str(path) for path in resolved_files]))
    except ValueError:
        return None

    if common_root.is_file():
        return common_root.parent.resolve()
    return common_root.resolve()


def _is_excluded_path(path_str: str, exclude_folders, root_path: Path | None) -> bool:
    if not exclude_folders or root_path is None:
        return False

    path = Path(path_str)
    if not path.is_absolute():
        path = root_path / path

    return should_exclude_path(path.resolve(), root_path, exclude_folders)


def _decode_json_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe\x00\x00"):
        return raw[4:].decode("utf-32-le")
    if raw.startswith(b"\x00\x00\xfe\xff"):
        return raw[4:].decode("utf-32-be")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8")
    return raw.decode("utf-8")


def _read_json_value(path: str):
    try:
        text = _decode_json_bytes(Path(path).read_bytes())
        return json.loads(text)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None


def _read_json_file(path: str) -> dict:
    data = _read_json_value(path)
    return data if isinstance(data, dict) else {}


def _entry_parser_for_path(path: str) -> Parser | None:
    suffix = Path(path).suffix.lower()
    lang = _ENTRY_TSX_LANG if suffix in {".js", ".jsx", ".tsx"} else _ENTRY_TS_LANG
    if lang is None:
        return None

    lang_id = id(lang)
    if lang_id not in _ENTRY_PARSER_CACHE:
        _ENTRY_PARSER_CACHE[lang_id] = Parser(lang)
    return _ENTRY_PARSER_CACHE[lang_id]


def _parse_entry_source(parser, source, path):
    from .core import parse_typescript_source

    return parse_typescript_source(
        parser,
        source,
        file_path=str(path),
        jsx=Path(path).suffix.lower() in {".js", ".jsx", ".tsx"},
    )


def _load_entry_config_ast(path: str) -> tuple[bytes, object] | tuple[None, None]:
    parser = _entry_parser_for_path(path)
    if parser is None:
        return None, None

    try:
        source = ecmascript_parser_bytes(Path(path).read_bytes())
    except (OSError, UnicodeError):
        return None, None

    tree = _parse_entry_source(parser, source, path)
    return source, tree.root_node


def _iter_ts_nodes(root_node):
    stack = [root_node]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _node_text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _string_node_value(source: bytes, node) -> str | None:
    if node is None or node.type != "string":
        return None
    parts = [
        _node_text(source, child)
        for child in node.children
        if child.type in _STRING_FRAGMENT_TYPES
    ]
    if parts:
        return "".join(parts)
    text = _node_text(source, node)
    return text.strip("'\"")


def _pair_key_text(source: bytes, pair_node) -> str | None:
    if pair_node.type != "pair" or len(pair_node.named_children) < 2:
        return None
    key_node = pair_node.named_children[0]
    if key_node.type in {"property_identifier", "identifier"}:
        return _node_text(source, key_node)
    if key_node.type == "string":
        return _string_node_value(source, key_node)
    return None


def _pair_value_node(pair_node):
    if pair_node.type != "pair" or len(pair_node.named_children) < 2:
        return None
    return pair_node.named_children[1]


def _iter_object_pairs(object_node):
    if object_node is None or object_node.type != "object":
        return
    for child in object_node.children:
        if child.type == "pair":
            yield child


def _unwrap_config_expr(node):
    while node is not None and node.type in _CONFIG_WRAPPER_TYPES:
        node = node.named_children[0] if node.named_children else None
    return node


def _callee_short_name(source: bytes, call_node) -> str | None:
    function_node = call_node.child_by_field_name("function")
    if function_node is None:
        return None
    if function_node.type == "identifier":
        return _node_text(source, function_node)
    if function_node.type == "member_expression":
        prop = function_node.child_by_field_name("property")
        if prop is not None:
            return _node_text(source, prop)
    return None


_CONFIG_FUNC_NODE_TYPES = frozenset(
    {"arrow_function", "function_expression", "function", "function_declaration"}
)


def _collect_var_bindings(
    source: bytes, decl_node, bindings: dict[str, object]
) -> None:
    for declarator in decl_node.named_children:
        if declarator.type != "variable_declarator":
            continue
        name_node = declarator.child_by_field_name("name")
        value_node = declarator.child_by_field_name("value")
        if (
            name_node is not None
            and name_node.type == "identifier"
            and value_node is not None
        ):
            bindings[_node_text(source, name_node)] = value_node


def _top_level_config_bindings(source: bytes, root_node) -> dict[str, object]:
    bindings: dict[str, object] = {}
    for statement in root_node.named_children:
        node = (
            statement.child_by_field_name("declaration") or statement
            if statement.type == "export_statement"
            else statement
        )
        if node.type in {"lexical_declaration", "variable_declaration"}:
            _collect_var_bindings(source, node, bindings)
        elif node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                bindings[_node_text(source, name_node)] = node
    return bindings


def _function_return_exprs(func_node) -> list:
    body = func_node.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    results: list = []
    stack = list(reversed(body.named_children))
    while stack:
        current = stack.pop()
        if current.type in {
            *_CONFIG_FUNC_NODE_TYPES,
            "class_declaration",
            "class",
            "method_definition",
        }:
            continue
        if current.type == "return_statement":
            expr = next(
                (child for child in current.named_children if child.type != "comment"),
                None,
            )
            if expr is not None:
                results.append(expr)
            continue
        stack.extend(reversed(current.named_children))
    return results


def _function_local_bindings(source: bytes, func_node) -> dict[str, object]:
    body = func_node.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return {}
    local_bindings: dict[str, object] = {}
    for statement in body.named_children:
        if statement.type in {"lexical_declaration", "variable_declaration"}:
            _collect_var_bindings(source, statement, local_bindings)
    return local_bindings


def _array_branch_items(node) -> list:
    return [
        next(iter(c.named_children), None) if c.type == "spread_element" else c
        for c in node.named_children
    ]


def _call_branch_items(source: bytes, node) -> list:
    if _callee_short_name(source, node) not in _CONFIG_OBJECT_CALLS:
        return []
    arguments = node.child_by_field_name("arguments")
    return list(arguments.named_children) if arguments is not None else []


_MAX_CONFIG_EXPANSION_STEPS = 512
_MAX_CONFIG_EXPANSION_ITEMS = 512


def _config_node_branches(
    source: bytes,
    node,
    bindings: dict[str, object],
    seen: frozenset[str],
    scope_key: tuple[int, int],
) -> tuple[list, dict[str, object], frozenset[str], tuple[int, int], bool]:
    if node.type == "array":
        return _array_branch_items(node), bindings, seen, scope_key, False
    if node.type == "identifier":
        name = _node_text(source, node)
        if name in bindings:
            if name in seen:
                return [], bindings, seen, scope_key, True
            return [bindings[name]], bindings, seen | {name}, scope_key, False
        return [], bindings, seen, scope_key, False
    if node.type == "call_expression":
        return _call_branch_items(source, node), bindings, seen, scope_key, False
    if node.type in _CONFIG_FUNC_NODE_TYPES:
        local = _function_local_bindings(source, node)
        next_bindings = {**bindings, **local} if local else bindings
        next_scope = (node.start_byte, node.end_byte) if local else scope_key
        return _function_return_exprs(node), next_bindings, seen, next_scope, False
    if node.type == "ternary_expression":
        return (
            [
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ],
            bindings,
            seen,
            scope_key,
            False,
        )
    return [], bindings, seen, scope_key, False


_MAX_CONFIG_EXPANSION_VISITS = 16_384


def _append_unique_objects(
    items: list, found: list, seen_objs: set[tuple[int, int]]
) -> bool:
    for obj in items:
        obj_key = (obj.start_byte, obj.end_byte)
        if obj_key in seen_objs:
            continue
        if len(found) >= _MAX_CONFIG_EXPANSION_ITEMS:
            return True
        seen_objs.add(obj_key)
        found.append(obj)
    return False


def _expand_config_object_children(
    source: bytes,
    children: list,
    bindings: dict[str, object],
    *,
    seen: frozenset[str],
    depth: int,
    scope_key: tuple[int, int],
    active: set[tuple[tuple[int, int], int, int]],
    memo: dict[tuple[tuple[int, int], int, int], list],
    budget: list[int],
    cyclic: bool,
) -> tuple[list, bool, bool]:
    found: list = []
    seen_objs: set[tuple[int, int]] = set()
    seen_raw: set[bytes] = set()
    truncated = False
    visits = 0
    for child in children:
        if child is None:
            continue
        raw = source[child.start_byte : child.end_byte].strip()
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        if visits >= _MAX_CONFIG_EXPANSION_VISITS or len(found) >= _MAX_CONFIG_EXPANSION_ITEMS:
            return found, True, cyclic
        visits += 1
        child_objs, child_truncated, child_cyclic = _extract_config_objects_bounded(
            source,
            child,
            bindings,
            seen=seen,
            depth=depth,
            scope_key=scope_key,
            active=active,
            memo=memo,
            budget=budget,
        )
        truncated |= child_truncated
        cyclic |= child_cyclic
        if _append_unique_objects(child_objs, found, seen_objs):
            return found, True, cyclic
    return found, truncated, cyclic


def _resolve_config_memo_node(
    source: bytes,
    node,
    bindings: dict[str, object],
    seen: frozenset[str],
    *,
    scope_key: tuple[int, int],
    memo: dict,
):
    node = _unwrap_config_expr(node)
    if node is None:
        return None, seen, None, False
    if node.type == "identifier":
        name = _node_text(source, node)
        if name not in bindings or name in seen:
            return None, seen, None, name in seen
        target = _unwrap_config_expr(bindings[name])
        if target is None:
            return None, seen, None, False
        seen = seen | {name}
        node = target
    cached = memo.get((scope_key, node.start_byte, node.end_byte))
    return (None if cached is not None else node), seen, cached, False


def _extract_config_objects_bounded(
    source: bytes,
    node,
    bindings: dict[str, object],
    *,
    seen: frozenset[str],
    depth: int,
    scope_key: tuple[int, int],
    active: set[tuple[tuple[int, int], int, int]],
    memo: dict[tuple[tuple[int, int], int, int], list],
    budget: list[int],
) -> tuple[list, bool, bool]:
    node, seen, cached, cycle_hit = _resolve_config_memo_node(
        source, node, bindings, seen, scope_key=scope_key, memo=memo
    )
    if cached is not None or node is None:
        return (cached or []), False, cycle_hit
    if node.type == "object":
        return [node], False, False

    cache_key = (scope_key, node.start_byte, node.end_byte)
    if cache_key in active:
        return [], False, True
    if depth > 12 or budget[0] >= _MAX_CONFIG_EXPANSION_STEPS:
        return [], True, False

    budget[0] += 1
    active.add(cache_key)
    children, next_bindings, next_seen, next_scope, branch_cycle = _config_node_branches(
        source, node, bindings, seen, scope_key
    )
    found, truncated, cyclic = _expand_config_object_children(
        source,
        children,
        next_bindings,
        seen=next_seen,
        depth=depth + 1,
        scope_key=next_scope,
        active=active,
        memo=memo,
        budget=budget,
        cyclic=branch_cycle,
    )
    active.discard(cache_key)
    if not truncated and not cyclic:
        memo[cache_key] = found
    return found, truncated, cyclic


def _extract_config_objects(
    source: bytes,
    node,
    bindings: dict[str, object],
    *,
    seen: frozenset[str] = frozenset(),
    depth: int = 0,
    _memo: dict[tuple[tuple[int, int], int, int], list] | None = None,
    _budget: list[int] | None = None,
) -> list:
    objects, _, _ = _extract_config_objects_bounded(
        source,
        node,
        bindings,
        seen=seen,
        depth=depth,
        scope_key=(0, 0),
        active=set(),
        memo={} if _memo is None else _memo,
        budget=[0] if _budget is None else _budget,
    )
    return objects


def _export_statement_expr(statement):
    child_types = {child.type for child in statement.children}
    if "default" in child_types:
        if (value := statement.child_by_field_name("value")) is not None:
            return value
    elif "=" not in child_types:
        return None
    named = [c for c in statement.named_children if c.type != "comment"]
    return named[-1] if named else None


def _module_exports_expr(source: bytes, statement):
    expr = statement.named_children[0] if statement.named_children else None
    if expr is None or expr.type != "assignment_expression":
        return None
    left = expr.child_by_field_name("left")
    if left is None or _node_text(source, left).replace(" ", "") != "module.exports":
        return None
    return expr.child_by_field_name("right")


def _find_exported_config_exprs(source: bytes, root_node) -> list:
    exprs: list = []
    for statement in root_node.named_children:
        if statement.type == "export_statement":
            value = _export_statement_expr(statement)
        elif statement.type == "expression_statement":
            value = _module_exports_expr(source, statement)
        else:
            continue
        if value is not None:
            exprs.append(value)
    return exprs


def _dedupe_nodes(nodes: list) -> list:
    seen: set[tuple[int, int]] = set()
    ordered: list = []
    for node in nodes:
        key = (node.start_byte, node.end_byte)
        if key not in seen:
            seen.add(key)
            ordered.append(node)
    return ordered


def _collect_config_objects_from_exprs(
    source: bytes,
    exprs: list,
    bindings: dict[str, object],
    memo: dict[tuple[tuple[int, int], int, int], list],
    budget: list[int],
    objects: list,
    seen_objs: set[tuple[int, int]],
) -> bool:
    truncated = False
    for expr in exprs:
        if len(objects) >= _MAX_CONFIG_EXPANSION_ITEMS:
            return True
        extracted, expr_truncated, _ = _extract_config_objects_bounded(
            source,
            expr,
            bindings,
            seen=frozenset(),
            depth=0,
            scope_key=(0, 0),
            active=set(),
            memo=memo,
            budget=budget,
        )
        truncated |= expr_truncated
        if _append_unique_objects(extracted, objects, seen_objs):
            return True
    return truncated


def _config_object_call_nodes(source: bytes, root_node) -> list:
    return [
        node
        for node in _iter_ts_nodes(root_node)
        if node.type == "call_expression"
        and _callee_short_name(source, node) in _CONFIG_OBJECT_CALLS
    ]


_TOP_LEVEL_OBJECT_PARENTS = frozenset(
    {
        "program",
        "export_statement",
        "assignment_expression",
        "variable_declarator",
        "parenthesized_expression",
    }
)


def _top_level_literal_objects(root_node) -> list:
    return [
        node
        for node in _iter_ts_nodes(root_node)
        if node.type == "object"
        and (node.parent is None or node.parent.type in _TOP_LEVEL_OBJECT_PARENTS)
    ]


def _find_config_root_objects_with_status(
    source: bytes, root_node
) -> tuple[list, bool]:
    bindings = _top_level_config_bindings(source, root_node)
    memo: dict[tuple[tuple[int, int], int, int], list] = {}
    budget = [0]
    objects: list = []
    seen_objs: set[tuple[int, int]] = set()
    incomplete = _collect_config_objects_from_exprs(
        source,
        _find_exported_config_exprs(source, root_node),
        bindings,
        memo,
        budget,
        objects,
        seen_objs,
    )
    incomplete |= _collect_config_objects_from_exprs(
        source,
        _config_object_call_nodes(source, root_node),
        bindings,
        memo,
        budget,
        objects,
        seen_objs,
    )
    return (objects if objects else _top_level_literal_objects(root_node)), incomplete


def _find_config_root_objects(source: bytes, root_node) -> list:
    return _find_config_root_objects_with_status(source, root_node)[0]


def _find_object_path_values(
    source: bytes, objects: list, path: tuple[str, ...]
) -> list:
    current = list(objects)
    for index, segment in enumerate(path):
        next_nodes = []
        for object_node in current:
            if object_node.type != "object":
                continue
            for pair_node in _iter_object_pairs(object_node):
                if _pair_key_text(source, pair_node) != segment:
                    continue
                value_node = _pair_value_node(pair_node)
                if value_node is not None:
                    next_nodes.append(value_node)
        if not next_nodes:
            return []
        if index == len(path) - 1:
            return next_nodes
        current = [node for node in next_nodes if node.type == "object"]
    return []


def _collect_string_literals(source: bytes, node) -> list[str]:
    values: list[str] = []
    if node is None:
        return values
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type == "string":
            value = _string_node_value(source, current)
            if value:
                values.append(value)
        else:
            stack.extend(reversed(current.named_children))
    return values


def _resolve_relative_entry_file(
    base_dir: str, candidate: str, ts_files: set[str]
) -> str | None:
    resolved = _resolve_path_target(base_dir, candidate)
    if not resolved:
        return None
    real_path = os.path.realpath(resolved)
    if real_path in ts_files:
        return real_path
    return None


def _expand_relative_entry_glob(
    base_dir: str, pattern: str, ts_files: set[str]
) -> set[str]:
    matches: set[str] = set()
    for real_path in safe_glob_paths(
        base_dir,
        pattern,
        allowed_suffixes=set(_ENTRY_FILE_SUFFIXES),
    ):
        if real_path in ts_files:
            matches.add(real_path)
    return matches


def _esbuild_file_inventory(
    base_dir: str, ts_files: set[str]
) -> tuple[tuple[str, str], ...]:
    """Resolve and contain candidate files once for all globs in a config."""
    root = os.path.realpath(base_dir)
    inventory: list[tuple[str, str]] = []
    for path in ts_files:
        real_path = os.path.realpath(path)
        try:
            if os.path.commonpath([real_path, root]) != root:
                continue
        except ValueError:
            continue
        relative_path = os.path.relpath(real_path, root).replace(os.sep, "/")
        inventory.append((real_path, relative_path))
    return tuple(inventory)


def _expand_esbuild_entry_glob(
    base_dir: str,
    pattern: str,
    inventory: tuple[tuple[str, str], ...],
) -> set[str]:
    root = os.path.realpath(base_dir)
    absolute_pattern = (
        os.path.normpath(pattern)
        if os.path.isabs(pattern)
        else os.path.normpath(os.path.join(root, pattern))
    )
    try:
        if os.path.commonpath([absolute_pattern, root]) != root:
            return set()
    except ValueError:
        return set()

    relative_pattern = os.path.relpath(absolute_pattern, root).replace(os.sep, "/")

    matches: set[str] = set()
    for real_path, relative_path in inventory:
        if _esbuild_glob_matches(relative_pattern, relative_path):
            matches.add(real_path)
    return matches


def _esbuild_segment_matches(pattern: str, value: str) -> bool:
    """Match esbuild's `*` wildcard within one path segment in linear time."""

    if "*" not in pattern:
        return pattern == value

    chunks = pattern.split("*")
    first = chunks[0]
    last = chunks[-1]
    if first and not value.startswith(first):
        return False
    if last and not value.endswith(last):
        return False

    cursor = len(first)
    suffix_start = len(value) - len(last) if last else len(value)
    if cursor > suffix_start:
        return False
    for chunk in chunks[1:-1]:
        if not chunk:
            continue
        match_at = value.find(chunk, cursor, suffix_start)
        if match_at < 0:
            return False
        cursor = match_at + len(chunk)
    return cursor <= suffix_start


def _esbuild_glob_matches(pattern: str, value: str) -> bool:
    """Match `*` and directory `**/` without regex backtracking."""

    pattern_segments = pattern.split("/")
    value_segments = value.split("/")
    pattern_index = value_index = 0
    globstar_index = -1
    globstar_value_index = -1

    while value_index < len(value_segments):
        is_globstar = (
            pattern_index < len(pattern_segments) - 1
            and pattern_segments[pattern_index] == "**"
        )
        if is_globstar:
            globstar_index = pattern_index
            globstar_value_index = value_index
            pattern_index += 1
            continue
        if pattern_index < len(pattern_segments) and _esbuild_segment_matches(
            pattern_segments[pattern_index], value_segments[value_index]
        ):
            pattern_index += 1
            value_index += 1
            continue
        if globstar_index < 0:
            return False
        globstar_value_index += 1
        value_index = globstar_value_index
        pattern_index = globstar_index + 1

    while (
        pattern_index < len(pattern_segments) - 1
        and pattern_segments[pattern_index] == "**"
    ):
        pattern_index += 1
    return pattern_index == len(pattern_segments)


def _resolve_config_root_base(
    source: bytes, objects: list, default_base_dir: str
) -> str:
    root_values = _find_object_path_values(source, objects, ("root",))
    for node in root_values:
        for value in _collect_string_literals(source, node):
            bounded = resolve_bounded_base(default_base_dir, value)
            if bounded:
                return bounded
            return os.path.realpath(default_base_dir)
    return os.path.realpath(default_base_dir)


def _literal_entries_from_nodes(
    source: bytes,
    nodes: list,
    base_dir: str,
    ts_files: set[str],
    allow_glob: bool = False,
) -> set[str]:
    matches: set[str] = set()
    for node in nodes:
        for literal in _collect_string_literals(source, node):
            if not literal:
                continue
            if allow_glob and any(char in literal for char in "*?[]"):
                matches.update(_expand_relative_entry_glob(base_dir, literal, ts_files))
                continue
            resolved = _resolve_relative_entry_file(base_dir, literal, ts_files)
            if resolved:
                matches.add(resolved)
    return matches


def _discover_vite_config_entries_with_status(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> tuple[set[str], bool]:
    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None:
        return set(), False

    objects, incomplete = _find_config_root_objects_with_status(source, root_node)
    if not objects:
        return set(), incomplete

    base_dir = _resolve_config_root_base(source, objects, default_base_dir)

    matches: set[str] = set()
    matches.update(
        _literal_entries_from_nodes(
            source,
            _find_object_path_values(source, objects, ("build", "lib", "entry")),
            base_dir,
            ts_files,
        )
    )
    matches.update(
        _literal_entries_from_nodes(
            source,
            _find_object_path_values(
                source, objects, ("build", "rollupOptions", "input")
            ),
            base_dir,
            ts_files,
        )
    )
    matches.update(
        _literal_entries_from_nodes(
            source,
            _find_object_path_values(source, objects, ("optimizeDeps", "entries")),
            base_dir,
            ts_files,
            allow_glob=True,
        )
    )
    matches.update(
        _literal_entries_from_nodes(
            source,
            _laravel_vite_plugin_inputs(source, root_node),
            base_dir,
            ts_files,
        )
    )
    return matches, incomplete


def _discover_vite_config_entries(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> set[str]:
    return _discover_vite_config_entries_with_status(
        config_path, ts_files, default_base_dir
    )[0]


def _laravel_vite_plugin_inputs(source: bytes, root_node) -> list:
    """Return the ``input`` nodes of ``laravel(...)`` from laravel-vite-plugin.

    The plugin accepts ``laravel('a.js')``, ``laravel(['a.js'])`` or
    ``laravel({ input: [...] })`` and builds each input as an entry point.
    """
    bindings: set[str] = set()
    for statement in root_node.named_children:
        if statement.type != "import_statement" or is_type_only(statement):
            continue
        if (
            _string_node_value(source, statement.child_by_field_name("source"))
            != "laravel-vite-plugin"
        ):
            continue
        for clause in statement.named_children:
            if clause.type != "import_clause":
                continue
            bindings.update(
                binding.local
                for binding in iter_import_clause_bindings(source, clause)
                if binding.kind == "default" and not binding.type_only
            )
    if not bindings:
        return []

    inputs: list = []
    for node in _iter_ts_nodes(root_node):
        if node.type != "call_expression":
            continue
        function_node = node.child_by_field_name("function")
        if (
            function_node is None
            or function_node.type != "identifier"
            or _node_text(source, function_node) not in bindings
        ):
            continue
        first = first_call_argument(node.child_by_field_name("arguments"))
        if first is None:
            continue
        if first.type == "object":
            inputs.extend(_find_object_path_values(source, [first], ("input",)))
        elif first.type in {"string", "array"}:
            inputs.append(first)
    return inputs


_VITEST_PROJECT_CONFIG_NAMES = tuple(
    f"{tool}.config.{ext}"
    for tool in ("vitest", "vite")
    for ext in ("ts", "mts", "cts", "js", "mjs", "cjs")
)


_MAX_VITEST_DISCOVERY_STEPS = 512
_MAX_VITEST_INLINE_DEPTH = 8


def _append_unique_strings(
    items: list[str], values: list[str], seen_vals: set[str]
) -> bool:
    for val in items:
        if val in seen_vals:
            continue
        if len(values) >= _MAX_CONFIG_EXPANSION_ITEMS:
            return True
        seen_vals.add(val)
        values.append(val)
    return False


def _expand_workspace_string_children(
    source: bytes,
    children: list,
    bindings: dict[str, object],
    *,
    seen: frozenset[str],
    depth: int,
    scope_key: tuple[int, int],
    active: set[tuple[tuple[int, int], int, int]],
    memo: dict[tuple[tuple[int, int], int, int], list[str]],
    budget: list[int],
    cyclic: bool,
) -> tuple[list[str], bool, bool]:
    values: list[str] = []
    seen_vals: set[str] = set()
    seen_raw: set[bytes] = set()
    truncated = False
    visits = 0
    for child in children:
        if child is None:
            continue
        raw = source[child.start_byte : child.end_byte].strip()
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        if visits >= _MAX_CONFIG_EXPANSION_VISITS or len(values) >= _MAX_CONFIG_EXPANSION_ITEMS:
            return values, True, cyclic
        visits += 1
        child_vals, child_truncated, child_cyclic = (
            _extract_workspace_array_strings_bounded(
                source,
                child,
                bindings,
                seen=seen,
                depth=depth,
                scope_key=scope_key,
                active=active,
                memo=memo,
                budget=budget,
            )
        )
        truncated |= child_truncated
        cyclic |= child_cyclic
        if _append_unique_strings(child_vals, values, seen_vals):
            return values, True, cyclic
    return values, truncated, cyclic


def _extract_workspace_array_strings_bounded(
    source: bytes,
    node,
    bindings: dict[str, object],
    *,
    seen: frozenset[str],
    depth: int,
    scope_key: tuple[int, int],
    active: set[tuple[tuple[int, int], int, int]],
    memo: dict[tuple[tuple[int, int], int, int], list[str]],
    budget: list[int],
) -> tuple[list[str], bool, bool]:
    node, seen, cached, cycle_hit = _resolve_config_memo_node(
        source, node, bindings, seen, scope_key=scope_key, memo=memo
    )
    if cached is not None or node is None:
        return (cached or []), False, cycle_hit
    if node.type == "string":
        return list(filter(None, (_string_node_value(source, node),))), False, False

    cache_key = (scope_key, node.start_byte, node.end_byte)
    if cache_key in active:
        return [], False, True
    if depth > 10 or budget[0] >= _MAX_CONFIG_EXPANSION_STEPS:
        return [], True, False

    budget[0] += 1
    active.add(cache_key)
    children, next_bindings, next_seen, next_scope, branch_cycle = _config_node_branches(
        source, node, bindings, seen, scope_key
    )
    values, truncated, cyclic = _expand_workspace_string_children(
        source,
        children,
        next_bindings,
        seen=next_seen,
        depth=depth + 1,
        scope_key=next_scope,
        active=active,
        memo=memo,
        budget=budget,
        cyclic=branch_cycle,
    )
    active.discard(cache_key)
    if not truncated and not cyclic:
        memo[cache_key] = values
    return values, truncated, cyclic


def _extract_workspace_array_strings(
    source: bytes,
    node,
    bindings: dict[str, object],
    *,
    seen: frozenset[str] = frozenset(),
    depth: int = 0,
    _memo: dict[tuple[tuple[int, int], int, int], list[str]] | None = None,
    _budget: list[int] | None = None,
) -> list[str]:
    values, _, _ = _extract_workspace_array_strings_bounded(
        source,
        node,
        bindings,
        seen=seen,
        depth=depth,
        scope_key=(0, 0),
        active=set(),
        memo={} if _memo is None else _memo,
        budget=[0] if _budget is None else _budget,
    )
    return values


def _vitest_configs_for_matched_path(
    matched: str, real_base: str
) -> list[tuple[str, str]]:
    real_matched = os.path.realpath(matched)
    try:
        if os.path.commonpath([real_matched, real_base]) != real_base:
            return []
    except ValueError:
        return []
    if os.path.isfile(real_matched):
        return [(real_matched, os.path.dirname(real_matched))]
    if not os.path.isdir(real_matched):
        return []
    return [
        (os.path.realpath(cfg_path), real_matched)
        for cfg_name in _VITEST_PROJECT_CONFIG_NAMES
        if os.path.isfile(cfg_path := os.path.join(real_matched, cfg_name))
    ]


def _expand_vitest_project_pattern(real_base: str, raw: str) -> list[str]:
    from .safe_glob import iter_bounded_glob

    if not isinstance(raw, str) or not raw or raw.startswith("!"):
        return []
    if any(char in raw for char in "*?[]{}"):
        return list(iter_bounded_glob(real_base, raw))
    bounded = resolve_bounded_base(real_base, raw)
    return [bounded] if bounded is not None else []


@dataclass
class _VitestWalkCtx:
    seen_configs: set[str]
    visited_nodes: set[tuple[str, int, int]]
    step_budget: list[int]
    truncated: bool = False

    @property
    def exhausted(self) -> bool:
        if self.step_budget[0] >= _MAX_VITEST_DISCOVERY_STEPS:
            self.truncated = True
            return True
        return False


@dataclass
class _VitestFileCtx:
    source: bytes
    bindings: dict[str, object]
    config_path: str
    extract_memo: dict[tuple[tuple[int, int], int, int], list]
    extract_budget: list[int]


def _discover_vitest_project_refs(
    base_dir: str,
    patterns: list[str],
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    if depth >= 2 or not patterns or ctx.exhausted:
        return set()
    real_base = os.path.realpath(base_dir)
    config_candidates: list[tuple[str, str]] = []
    for raw in patterns:
        for matched in _expand_vitest_project_pattern(real_base, raw):
            config_candidates.extend(_vitest_configs_for_matched_path(matched, real_base))

    matches: set[str] = set()
    for cfg_path, cfg_base in dict.fromkeys(config_candidates):
        if ctx.exhausted:
            break
        if cfg_path in ts_files:
            matches.add(cfg_path)
        matches.update(
            _discover_vitest_config_entries_ctx(
                cfg_path, ts_files, cfg_base, ctx, depth + 1
            )
        )
    return matches


_VITEST_TEST_KEYS = (
    ("include", True),
    ("setupFiles", False),
    ("globalSetup", False),
    ("globalTeardown", False),
)


def _resolve_vitest_dict_values(
    raw_value: object, base_dir: str, ts_files: set[str], *, allow_glob: bool
) -> set[str]:
    items = (
        [raw_value]
        if isinstance(raw_value, str)
        else raw_value
        if isinstance(raw_value, list)
        else []
    )
    found: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not item:
            continue
        if allow_glob and any(char in item for char in "*?[]"):
            found.update(_expand_relative_entry_glob(base_dir, item, ts_files))
        elif resolved := _resolve_relative_entry_file(base_dir, item, ts_files):
            found.add(resolved)
    return found


def _discover_vitest_dict_projects(
    projects: object,
    base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    if not isinstance(projects, list) or depth >= _MAX_VITEST_INLINE_DEPTH or ctx.exhausted:
        return set()
    str_refs = [p for p in projects if isinstance(p, str)]
    matches = _discover_vitest_project_refs(base_dir, str_refs, ts_files, ctx, depth)
    for project in projects:
        if ctx.exhausted:
            break
        if isinstance(project, dict):
            matches.update(
                _discover_vitest_dict_entries(project, base_dir, ts_files, ctx, depth + 1)
            )
    return matches


def _discover_vitest_dict_entries(
    options: dict,
    default_base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    if depth > _MAX_VITEST_INLINE_DEPTH or ctx.exhausted:
        return set()
    ctx.step_budget[0] += 1
    raw_root = options.get("root")
    bounded_root = (
        resolve_bounded_base(default_base_dir, raw_root)
        if isinstance(raw_root, str) and raw_root
        else None
    )
    base_dir = bounded_root or os.path.realpath(default_base_dir)
    test_opts = options.get("test")
    if not isinstance(test_opts, dict):
        return set()
    matches: set[str] = set()
    for key, allow_glob in _VITEST_TEST_KEYS:
        matches.update(
            _resolve_vitest_dict_values(
                test_opts.get(key), base_dir, ts_files, allow_glob=allow_glob
            )
        )
    matches.update(
        _discover_vitest_dict_projects(
            test_opts.get("projects"), base_dir, ts_files, ctx, depth
        )
    )
    return matches


def _discover_vitest_project_element(
    file_ctx: _VitestFileCtx,
    element,
    base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
    str_refs: list[str],
) -> set[str]:
    item = _unwrap_config_expr(element)
    if item is None:
        return set()
    if item.type == "string":
        if val := _string_node_value(file_ctx.source, item):
            str_refs.append(val)
        return set()
    matches: set[str] = set()
    nested, nested_truncated, _ = _extract_config_objects_bounded(
        file_ctx.source,
        item,
        file_ctx.bindings,
        seen=frozenset(),
        depth=0,
        scope_key=(0, 0),
        active=set(),
        memo=file_ctx.extract_memo,
        budget=file_ctx.extract_budget,
    )
    if nested_truncated:
        ctx.truncated = True
    for nested_obj in nested:
        if ctx.exhausted:
            break
        matches.update(
            _discover_vitest_object_entries(
                file_ctx, nested_obj, base_dir, ts_files, ctx, depth + 1
            )
        )
    return matches


def _discover_vitest_projects_node(
    file_ctx: _VitestFileCtx,
    projects_node,
    base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    if depth >= _MAX_VITEST_INLINE_DEPTH or ctx.exhausted:
        return set()
    unwrapped = _unwrap_config_expr(projects_node)
    if unwrapped is None:
        return set()
    ctx.step_budget[0] += 1
    elements = list(unwrapped.named_children) if unwrapped.type == "array" else [unwrapped]
    str_refs: list[str] = []
    matches: set[str] = set()
    for element in elements:
        if ctx.exhausted:
            break
        matches.update(
            _discover_vitest_project_element(
                file_ctx, element, base_dir, ts_files, ctx, depth, str_refs
            )
        )
    if str_refs:
        matches.update(
            _discover_vitest_project_refs(base_dir, str_refs, ts_files, ctx, depth)
        )
    return matches


def _discover_vitest_object_entries(
    file_ctx: _VitestFileCtx,
    object_node,
    default_base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    if depth > _MAX_VITEST_INLINE_DEPTH or ctx.exhausted:
        return set()
    node_key = (file_ctx.config_path, object_node.start_byte, object_node.end_byte)
    if node_key in ctx.visited_nodes:
        return set()
    ctx.visited_nodes.add(node_key)
    ctx.step_budget[0] += 1

    base_dir = _resolve_config_root_base(file_ctx.source, [object_node], default_base_dir)
    matches: set[str] = set()
    for key, allow_glob in _VITEST_TEST_KEYS:
        values = _find_object_path_values(file_ctx.source, [object_node], ("test", key))
        matches.update(
            _literal_entries_from_nodes(
                file_ctx.source, values, base_dir, ts_files, allow_glob=allow_glob
            )
        )
    for projects_node in _find_object_path_values(
        file_ctx.source, [object_node], ("test", "projects")
    ):
        if ctx.exhausted:
            break
        matches.update(
            _discover_vitest_projects_node(
                file_ctx, projects_node, base_dir, ts_files, ctx, depth
            )
        )
    return matches


def _discover_vitest_json_entries(
    config_path: str,
    ts_files: set[str],
    default_base_dir: str,
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    raw = _read_json_value(config_path)
    if isinstance(raw, dict):
        return _discover_vitest_dict_entries(raw, default_base_dir, ts_files, ctx, depth)
    if not isinstance(raw, list):
        return set()
    return _discover_vitest_dict_projects(raw, default_base_dir, ts_files, ctx, depth)


def _discover_vitest_workspace_refs(
    source: bytes,
    root_node,
    bindings: dict[str, object],
    default_base_dir: str,
    ts_files: set[str],
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    ws_memo: dict[tuple[tuple[int, int], int, int], list[str]] = {}
    ws_budget = [0]
    workspace_refs: list[str] = []
    for expr in _find_exported_config_exprs(source, root_node):
        refs, expr_truncated, _ = _extract_workspace_array_strings_bounded(
            source,
            expr,
            bindings,
            seen=frozenset(),
            depth=0,
            scope_key=(0, 0),
            active=set(),
            memo=ws_memo,
            budget=ws_budget,
        )
        if expr_truncated:
            ctx.truncated = True
        workspace_refs.extend(refs)
    if not workspace_refs:
        return set()
    return _discover_vitest_project_refs(
        default_base_dir, workspace_refs, ts_files, ctx, depth
    )


def _discover_vitest_config_entries_ctx(
    config_path: str,
    ts_files: set[str],
    default_base_dir: str,
    ctx: _VitestWalkCtx,
    depth: int,
) -> set[str]:
    real_config = os.path.realpath(config_path)
    if real_config in ctx.seen_configs or ctx.exhausted:
        return set()
    ctx.seen_configs.add(real_config)

    if config_path.lower().endswith(".json"):
        return _discover_vitest_json_entries(
            config_path, ts_files, default_base_dir, ctx, depth
        )

    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None:
        return set()

    bindings = _top_level_config_bindings(source, root_node)
    file_ctx = _VitestFileCtx(source, bindings, real_config, {}, [0])
    matches: set[str] = set()
    objects, incomplete = _find_config_root_objects_with_status(source, root_node)
    if incomplete:
        ctx.truncated = True
    for object_node in objects:
        if ctx.exhausted:
            break
        matches.update(
            _discover_vitest_object_entries(
                file_ctx, object_node, default_base_dir, ts_files, ctx, depth
            )
        )
    matches.update(
        _discover_vitest_workspace_refs(
            source, root_node, bindings, default_base_dir, ts_files, ctx, depth
        )
    )
    return matches


def _discover_vitest_config_entries_with_status(
    config_path: str,
    ts_files: set[str],
    default_base_dir: str,
    *,
    _seen: set[str] | None = None,
    _depth: int = 0,
) -> tuple[set[str], bool]:
    ctx = _VitestWalkCtx(set() if _seen is None else _seen, set(), [0])
    matches = _discover_vitest_config_entries_ctx(
        config_path, ts_files, default_base_dir, ctx, _depth
    )
    return matches, ctx.truncated


def _discover_vitest_config_entries(
    config_path: str,
    ts_files: set[str],
    default_base_dir: str,
    *,
    _seen: set[str] | None = None,
    _depth: int = 0,
) -> set[str]:
    return _discover_vitest_config_entries_with_status(
        config_path, ts_files, default_base_dir, _seen=_seen, _depth=_depth
    )[0]


def _resolve_tsup_entry_literals(
    literals: list[str], base_dir: str, ts_files: set[str]
) -> set[str]:
    positive: set[str] = set()
    excluded: set[str] = set()
    for literal in literals:
        is_negated = literal.startswith("!")
        pattern = literal[1:] if is_negated else literal
        if not pattern:
            continue
        target_set = excluded if is_negated else positive
        if any(char in pattern for char in "*?[]"):
            target_set.update(_expand_relative_entry_glob(base_dir, pattern, ts_files))
        elif resolved := _resolve_relative_entry_file(base_dir, pattern, ts_files):
            target_set.add(resolved)
    return positive - excluded


def _discover_tsup_config_entries_with_status(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> tuple[set[str], bool]:
    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None:
        return set(), False

    objects, incomplete = _find_config_root_objects_with_status(source, root_node)
    matches: set[str] = set()
    for object_node in objects:
        base_dir = _resolve_config_root_base(source, [object_node], default_base_dir)
        literals = list(
            dict.fromkeys(
                lit
                for entry_node in _find_object_path_values(source, [object_node], ("entry",))
                for lit in _collect_string_literals(source, entry_node)
                if lit
            )
        )
        matches.update(_resolve_tsup_entry_literals(literals, base_dir, ts_files))
    return matches, incomplete


def _discover_tsup_config_entries(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> set[str]:
    return _discover_tsup_config_entries_with_status(
        config_path, ts_files, default_base_dir
    )[0]


def _esbuild_module_modes(config_path: str, default_base_dir: str) -> tuple[bool, bool]:
    suffix = Path(config_path).suffix.lower()
    if suffix in {".mjs", ".mts"}:
        return True, False
    if suffix in {".cjs", ".cts"}:
        return False, True
    if suffix in {".js", ".jsx"}:
        is_esm = (
            _read_json_file(os.path.join(default_base_dir, "package.json")).get("type")
            == "module"
        )
        return is_esm, not is_esm
    return True, True


def _script_references_esbuild(config_path: str, default_base_dir: str) -> bool:
    allow_esm, allow_cjs = _esbuild_module_modes(config_path, default_base_dir)
    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None:
        return False
    return script_references_esbuild_ast(
        source, root_node, allow_esm=allow_esm, allow_cjs=allow_cjs
    )


def _discover_esbuild_config_entries(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> set[str]:
    """Discover statically proven reachable esbuild entry points."""
    return _esbuild_config_entries_with_status(config_path, ts_files, default_base_dir)[0]


def _esbuild_config_entries_with_status(
    config_path: str, ts_files: set[str], default_base_dir: str
) -> tuple[set[str], bool]:
    """Return esbuild entry points and whether the analysis was complete."""
    allow_esm, allow_cjs = _esbuild_module_modes(config_path, default_base_dir)
    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None or b"esbuild" not in source:
        return set(), True
    if root_node.has_error:
        return set(), False
    return discover_esbuild_ast_entries(
        source,
        root_node,
        config_path,
        default_base_dir,
        ts_files,
        allow_esm=allow_esm,
        allow_cjs=allow_cjs,
        resolve_entry=_resolve_relative_entry_file,
        expand_globs=_expand_esbuild_glob_requests,
    )


def _expand_esbuild_glob_requests(
    glob_requests: set[tuple[str, str]], ts_files: set[str]
) -> set[str]:
    inventories: dict[str, tuple[tuple[str, str], ...]] = {}
    for base_dir, _ in glob_requests:
        if base_dir not in inventories:
            inventories[base_dir] = _esbuild_file_inventory(base_dir, ts_files)
    if len(glob_requests) > _MAX_ESBUILD_ENTRY_GLOBS:
        return {
            real_path
            for inventory in inventories.values()
            for real_path, _ in inventory
        }
    matches: set[str] = set()
    for base_dir, pattern in glob_requests:
        matches.update(
            _expand_esbuild_entry_glob(base_dir, pattern, inventories[base_dir])
        )
    return matches


def _playwright_test_files(
    source: bytes, objects: list, config_dir: str, ts_files: set[str]
) -> set[str]:
    """The files below ``testDir`` that ``testMatch`` selects, for the
    configuration itself and for each of its projects."""
    projects = [
        [project]
        for value in _find_object_path_values(source, objects, ("projects",))
        if value.type == "array"
        for project in value.named_children
        if project.type == "object"
    ]
    matches: set[str] = set()
    for options in (objects, *projects):
        folder = _playwright_test_folder(source, (options, objects), config_dir)
        selects = _playwright_file_filter(
            source,
            _find_object_path_values(source, options, ("testMatch",))
            or _find_object_path_values(source, objects, ("testMatch",)),
        )
        matches.update(
            path
            for path in ts_files
            if path.startswith(folder + os.sep)
            and selects(os.path.relpath(path, folder).replace(os.sep, "/"))
        )
    return matches


def _playwright_test_folder(source: bytes, scopes: tuple[list, list], config_dir: str) -> str:
    """The first written ``testDir``, else the folder of the configuration."""
    for scope in scopes:
        for node in _find_object_path_values(source, scope, ("testDir",)):
            if literals := _collect_string_literals(source, node):
                return os.path.realpath(os.path.join(config_dir, literals[0]))
    return os.path.realpath(config_dir)


def _playwright_file_filter(source: bytes, patterns: list):
    """Whether a path below the test folder is a test file. A ``testMatch``
    that is not written out may select any file."""
    nodes = [
        item
        for node in patterns
        for item in (node.named_children if node.type == "array" else [node])
    ]
    globs: list[str] = [] if nodes else [_PLAYWRIGHT_TEST_GLOB]
    expressions = []
    for node in nodes:
        if node.type == "string":
            glob = _string_node_value(source, node) or ""
            globs += [glob, f"**/{glob}"]
        elif node.type == "regex" and (expression := _literal_regex(source, node)):
            expressions.append(expression)
        else:
            return lambda _relative: True
    tests = GlobSet(globs)
    return lambda relative: (
        tests.matches(relative) or any(item.search(f"/{relative}") for item in expressions)
    )


def _literal_regex(source: bytes, node):
    flags_node = node.child_by_field_name("flags")
    flags = "" if flags_node is None else _node_text(source, flags_node)
    try:
        return re.compile(
            _node_text(source, node.child_by_field_name("pattern")),
            re.IGNORECASE if "i" in flags else 0,
        )
    except re.error:
        return None


def _discover_playwright_config_entries_with_status(
    config_path: str, ts_files: set[str]
) -> tuple[set[str], bool]:
    source, root_node = _load_entry_config_ast(config_path)
    if source is None or root_node is None:
        return set(), False

    objects, incomplete = _find_config_root_objects_with_status(source, root_node)
    if not objects:
        return set(), incomplete

    config_dir = os.path.dirname(config_path)
    matches = _playwright_test_files(source, objects, config_dir, ts_files)
    matches.update(
        _literal_entries_from_nodes(
            source,
            _find_object_path_values(source, objects, ("globalSetup",)),
            config_dir,
            ts_files,
        )
    )
    matches.update(
        _literal_entries_from_nodes(
            source,
            _find_object_path_values(source, objects, ("globalTeardown",)),
            config_dir,
            ts_files,
        )
    )
    return matches, incomplete


def _discover_playwright_config_entries(
    config_path: str, ts_files: set[str]
) -> set[str]:
    return _discover_playwright_config_entries_with_status(config_path, ts_files)[0]


def _script_command_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in _SCRIPT_COMMAND_SEPARATORS:
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)
    return segments


def _is_environment_assignment(token: str) -> bool:
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token) is not None


def _unwrap_script_command(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens) and _is_environment_assignment(tokens[index]):
        index += 1
    if index >= len(tokens):
        return []

    command = tokens[index]
    if command in _SCRIPT_ENV_WRAPPERS:
        index += 1
        while index < len(tokens):
            token = tokens[index]
            if _is_environment_assignment(token):
                index += 1
                continue
            if command == "env" and token == "-u" and index + 1 < len(tokens):
                index += 2
                continue
            if token.startswith("-"):
                return []
            break
    if index >= len(tokens):
        return []

    runner = tokens[index]
    if runner in {"bunx", "npx", "pnpx"}:
        index += 1
        if index < len(tokens) and tokens[index].startswith("-"):
            return []
    elif runner == "npm":
        if index + 1 >= len(tokens) or tokens[index + 1] != "exec":
            return tokens[index:]
        index += 2
        if index < len(tokens) and tokens[index] == "--":
            index += 1
    elif runner in {"pnpm", "yarn"}:
        if index + 1 >= len(tokens):
            return []
        subcommand = tokens[index + 1]
        if subcommand == "run":
            return tokens[index:]
        index += 2 if subcommand in {"dlx", "exec"} else 1
        if index < len(tokens) and tokens[index] == "--":
            index += 1
    return tokens[index:]


def _runtime_script_entries(package_root: str, tokens: list[str]) -> set[str]:
    if not tokens:
        return set()
    runtime = tokens[0]
    if runtime not in _SCRIPT_RUNTIME_TOOLS:
        return set()

    args = tokens[1:]
    if runtime == "deno":
        if not args or args[0] != "run":
            return set()
        args = args[1:]
    elif runtime == "bun":
        if args[:1] in (["--hot"], ["--watch"]):
            args = args[1:]
        if args[:1] == ["run"]:
            args = args[1:]
            if args[:1] in (["--hot"], ["--watch"]):
                args = args[1:]
    elif runtime == "tsx" and args[:1] == ["watch"]:
        args = args[1:]

    if args[:1] == ["--"]:
        args = args[1:]
    if not args or args[0].startswith("-"):
        return set()

    candidate = _token_file_candidate(package_root, args[0])
    if candidate and Path(candidate).suffix.lower() in _ENTRY_FILE_SUFFIXES:
        return {os.path.realpath(candidate)}
    return set()


def _token_file_candidate(package_root: str, token: str) -> str | None:
    if not token or token.startswith("-"):
        return None
    cleaned = token.strip().strip("'\"")
    if not cleaned or cleaned.startswith("$") or "://" in cleaned:
        return None

    normalized = cleaned
    if os.path.isabs(normalized):
        candidate = os.path.normpath(normalized)
    else:
        candidate = os.path.normpath(os.path.join(package_root, normalized))
    if os.path.isfile(candidate):
        return candidate
    return None


def _script_token_file(package_root: str, token: str) -> str | None:
    candidate = _token_file_candidate(package_root, token)
    if candidate is not None:
        return candidate
    if not token or token.startswith("-") or "/" not in token:
        return None
    if any(ch in token for ch in ("?", "#", "$", "://")):
        return None
    cleaned = token.strip().strip("'\"")
    if not cleaned or Path(cleaned).suffix.lower() not in _ENTRY_FILE_SUFFIXES:
        return None
    return _resolve_path_target(package_root, cleaned)


def _discover_script_entry_candidates(
    package_root: str,
) -> tuple[set[str], set[str], dict[str, tuple[str, str]]]:
    data = _read_json_file(os.path.join(package_root, "package.json"))
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return set(), set(), {}

    direct_files: set[str] = set()
    executable_files: set[str] = set()
    config_files: dict[str, tuple[str, str]] = {}

    for command in scripts.values():
        if not isinstance(command, str):
            continue
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
        except ValueError:
            tokens = command.split()
        if not tokens:
            continue

        segments = _script_command_segments(tokens)
        allow_execution_proof = len(segments) == 1
        for segment in segments:
            for token in segment:
                file_candidate = _script_token_file(package_root, token)
                if (
                    file_candidate
                    and Path(file_candidate).suffix.lower() in _ENTRY_FILE_SUFFIXES
                ):
                    direct_files.add(os.path.realpath(file_candidate))

            command_tokens = _unwrap_script_command(segment)
            if not command_tokens:
                continue
            if allow_execution_proof:
                executable_files.update(
                    _runtime_script_entries(package_root, command_tokens)
                )

            tool = command_tokens[0]
            if tool not in _RUNNER_CONFIG_TOOLS:
                continue
            for index, token in enumerate(command_tokens[1:], 1):
                config_path: str | None = None
                if token in {"--config", "-c"} and index + 1 < len(command_tokens):
                    config_path = _token_file_candidate(
                        package_root, command_tokens[index + 1]
                    )
                elif token.startswith("--config="):
                    config_path = _token_file_candidate(
                        package_root, token.split("=", 1)[1]
                    )
                if config_path:
                    config_files[os.path.realpath(config_path)] = (
                        tool,
                        package_root,
                    )

    return direct_files, executable_files, config_files


def _path_is_inside(path: str, directory: str) -> bool:
    real_directory = os.path.realpath(directory)
    return os.path.realpath(path).startswith(real_directory.rstrip(os.sep) + os.sep)


def _shadowed_index(path: str, ts_files: set[str]) -> bool:
    """An ``index`` file that a directory import never loads.

    When one folder holds several ``index`` sources, the resolver's extension
    order picks one (``index.ts`` before ``index.js`` for TypeScript,
    ``index.js`` before ``index.tsx`` in a Docusaurus site); the others are
    not entry points by name.
    """
    name = os.path.basename(path)
    if not name.startswith("index."):
        return False
    directory = os.path.dirname(path)
    siblings = {
        os.path.join(directory, "index" + suffix)
        for suffix in _ENTRY_FILE_SUFFIXES
    } & ts_files
    siblings.discard(path)
    if not siblings:
        return False
    parent = os.path.dirname(directory)
    loaded = resolve_ts_module(
        "./" + os.path.basename(directory), os.path.join(parent, "index.ts")
    )
    return loaded is not None and os.path.realpath(loaded) in siblings


# jscodeshift's ``defineTest(__dirname, "transform.cjs", options, "fixture")``
# requires ``path.join(__dirname, "..", transform)``; its fixtures are read as
# text from ``__testfixtures__``.
_DEFINE_TEST_RE = re.compile(
    r"""\b(?:defineTest|runTest)\s*\(\s*__dirname\s*,\s*(?P<q>['"])(?P<name>[^'"\r\n]+)(?P=q)"""
)
_MAX_CODEMOD_TEST_BYTES = 512 * 1024


@lru_cache(maxsize=65536)
def _define_test_names(test_file: str, mtime_ns: int, size: int) -> tuple[str, ...]:
    if size > _MAX_CODEMOD_TEST_BYTES:
        return ()
    try:
        text = Path(test_file).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    if "__dirname" not in text:
        return ()
    return tuple(match.group("name") for match in _DEFINE_TEST_RE.finditer(text))


def _codemod_transform_entries(ts_files: set[str]) -> set[str]:
    """Transforms that jscodeshift tests load by path, relative to the test."""
    entries: set[str] = set()
    for test_file in ts_files:
        normalized = test_file.replace(os.sep, "/")
        if not (normalized.endswith(_TEST_SUFFIXES) or "/__tests__/" in normalized):
            continue
        try:
            stat = os.stat(test_file)
        except OSError:
            continue
        parent = os.path.dirname(os.path.dirname(test_file))
        for name in _define_test_names(test_file, stat.st_mtime_ns, stat.st_size):
            if name.startswith("/") or ".." in name.split("/"):
                continue
            resolved = _resolve_path_target(parent, "./" + name)
            if resolved and os.path.realpath(resolved) in ts_files:
                entries.add(os.path.realpath(resolved))
    return entries


def _ordered_package_roots(package_roots) -> list[Path]:
    return sorted(
        (Path(os.path.realpath(str(root))) for root in package_roots),
        key=lambda p: len(str(p)),
        reverse=True,
    )


def _truncated_package_discoveries(
    ts_files: set[str],
    package_roots,
    truncated_packages: set[Path],
) -> list[_TsEntryDiscovery]:
    if not truncated_packages:
        return []
    ordered_roots = _ordered_package_roots(package_roots)
    truncated_real = {Path(os.path.realpath(str(root))) for root in truncated_packages}
    return [
        _TsEntryDiscovery(tf, "package", "package-entry-truncated", "prod")
        for tf in sorted(ts_files)
        if _find_owning_package_root(Path(tf), ordered_roots) in truncated_real
    ]


def _truncated_config_discoveries(
    ts_files: set[str],
    ordered_roots: list[Path],
    config_path: str,
    base_dir: str,
    tool: str,
) -> list[_TsEntryDiscovery]:
    reason = f"{tool}-config-truncated"
    owner = _find_owning_package_root(Path(os.path.realpath(config_path)), ordered_roots)
    real_base = os.path.realpath(base_dir)
    discoveries: list[_TsEntryDiscovery] = []
    for tf in sorted(ts_files):
        in_scope = (
            _find_owning_package_root(Path(tf), ordered_roots) == owner
            if owner is not None
            else _path_is_inside(tf, real_base)
        )
        if in_scope:
            discoveries.append(
                _TsEntryDiscovery(
                    tf, "config", reason, _classify_entry_scope(tf, "config", reason)
                )
            )
    return discoveries


def _config_tool_entries_with_status(
    tool: str, config_path: str, ts_files: set[str], base_dir: str
) -> tuple[set[str], bool]:
    if tool == "vitest":
        return _discover_vitest_config_entries_with_status(
            config_path, ts_files, base_dir
        )
    if tool == "playwright":
        return _discover_playwright_config_entries_with_status(config_path, ts_files)
    if tool in {"tsup", "tsdown"}:
        return _discover_tsup_config_entries_with_status(
            config_path, ts_files, base_dir
        )
    if tool == "vite":
        return _discover_vite_config_entries_with_status(
            config_path, ts_files, base_dir
        )
    return set(), False


def _esbuild_script_discoveries(
    script: str,
    cwd: str,
    ts_files: set[str],
    ordered_roots: list[Path],
) -> list[_TsEntryDiscovery]:
    esbuild_entries, esbuild_complete = _esbuild_config_entries_with_status(
        script, ts_files, cwd
    )
    discoveries: list[_TsEntryDiscovery] = []
    if not esbuild_complete:
        scope_anchor = script if _path_is_inside(script, cwd) else cwd
        discoveries.extend(
            _truncated_config_discoveries(
                ts_files, ordered_roots, scope_anchor, cwd, "esbuild"
            )
        )
    for build_entry in sorted(esbuild_entries):
        build_reason = "esbuild-derived-root"
        discoveries.append(
            _TsEntryDiscovery(
                build_entry,
                "config",
                build_reason,
                _classify_entry_scope(build_entry, "config", build_reason),
            )
        )
    return discoveries


def _bundler_script_discoveries(
    executed_scripts: dict[str, str],
    esbuild_checked_scripts: set[tuple[str, str]],
    ts_files: set[str],
    ordered_roots: list[Path],
) -> list[_TsEntryDiscovery]:
    discoveries: list[_TsEntryDiscovery] = []
    for script, cwd in sorted(executed_scripts.items()):
        script_key = (os.path.realpath(script), os.path.realpath(cwd))
        if script_key not in esbuild_checked_scripts:
            discoveries.extend(
                _esbuild_script_discoveries(script, cwd, ts_files, ordered_roots)
            )
        entries = bundler_script_entries(script, cwd, ts_files, include_esbuild=False)
        for build_entry in sorted(entries):
            build_reason = "bundler-script-root"
            discoveries.append(
                _TsEntryDiscovery(
                    build_entry,
                    "config",
                    build_reason,
                    _classify_entry_scope(build_entry, "config", build_reason),
                )
            )
    return discoveries


def _iter_entry_discoveries(
    ts_files: set[str],
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
    *,
    require_nextjs_project: bool = False,
    nextjs_root: str | os.PathLike[str] | None = None,
) -> list[_TsEntryDiscovery]:
    discoveries: list[_TsEntryDiscovery] = []
    effective_nextjs_root = project_root if nextjs_root is None else nextjs_root

    for tf in sorted(ts_files):
        if (
            os.path.basename(tf) in _TS_ENTRY_FILES
            and not _shadowed_index(tf, ts_files)
        ) or _is_ts_entry_or_infra(
            tf,
            require_nextjs_project=require_nextjs_project,
            project_root=effective_nextjs_root,
        ):
            reason = "default-root"
            discoveries.append(
                _TsEntryDiscovery(
                    tf,
                    "heuristic",
                    reason,
                    _classify_entry_scope(tf, "heuristic", reason),
                )
            )

    for entry_file in sorted(_codemod_transform_entries(ts_files)):
        reason = "jscodeshift-transform"
        discoveries.append(
            _TsEntryDiscovery(
                entry_file,
                "config",
                reason,
                _classify_entry_scope(entry_file, "config", reason),
            )
        )

    if not project_root and workspace_inventory is None:
        return discoveries

    package_roots = _entry_package_roots(
        ts_files, project_root, workspace_inventory, exclude_folders
    )
    ordered_package_roots = _ordered_package_roots(package_roots)

    for entry_file, reason in _build_config_entry_files(package_roots, project_root):
        if entry_file in ts_files:
            discoveries.append(
                _TsEntryDiscovery(
                    entry_file,
                    "config",
                    reason,
                    _classify_entry_scope(entry_file, "config", reason),
                )
            )

    custom_config_tools: dict[str, tuple[str, str]] = {}
    esbuild_checked_scripts: set[tuple[str, str]] = set()
    truncated_packages: set[Path] = set()
    from skylos.core.js_api_surface_utils import MAX_JS_API_ENTRYPOINTS_PER_PACKAGE

    for package_root in package_roots:
        pkg_entries, pkg_truncated = _discover_package_entry_files_with_status(
            str(package_root)
        )
        if pkg_truncated:
            truncated_packages.add(package_root)
        for entry_file in pkg_entries:
            if entry_file in ts_files:
                reason = "package-entry"
                discoveries.append(
                    _TsEntryDiscovery(
                        entry_file,
                        "package",
                        reason,
                        _classify_entry_scope(entry_file, "package", reason),
                    )
                )
        shipped_files, host_files = discover_package_named_files(str(package_root))
        for entry_file in sorted(shipped_files | host_files):
            if entry_file in ts_files:
                reason = "package-named-file"
                discoveries.append(
                    _TsEntryDiscovery(
                        entry_file,
                        "package",
                        reason,
                        _classify_entry_scope(entry_file, "package", reason),
                    )
                )

        script_entries, executable_entries, script_configs = (
            _discover_script_entry_candidates(str(package_root))
        )
        for entry_file in script_entries:
            if entry_file in ts_files:
                reason = "package-script"
                discoveries.append(
                    _TsEntryDiscovery(
                        entry_file,
                        "script",
                        reason,
                        _classify_entry_scope(entry_file, "script", reason),
                    )
                )
            elif not _path_is_inside(entry_file, str(package_root)):
                continue
            # A build script under an excluded folder (``dev/build/esbuild.mjs``
            # with the default ``build`` exclude) is not analysed, but the
            # entry points it names are still roots of the analysed sources.
            if entry_file not in executable_entries:
                continue
            discoveries.extend(
                _esbuild_script_discoveries(
                    entry_file, str(package_root), ts_files, ordered_package_roots
                )
            )
            esbuild_checked_scripts.add(
                (os.path.realpath(entry_file), os.path.realpath(str(package_root)))
            )
        custom_config_tools.update(script_configs)

    discoveries.extend(
        _truncated_package_discoveries(ts_files, package_roots, truncated_packages)
    )

    script_inputs = collect_script_inputs(package_roots, project_root)
    for entry_file, reason in sorted(script_inputs.entries.items()):
        if entry_file in ts_files:
            discoveries.append(
                _TsEntryDiscovery(
                    entry_file,
                    "script",
                    reason,
                    _classify_entry_scope(entry_file, "script", reason),
                )
            )
    discoveries.extend(
        _bundler_script_discoveries(
            script_inputs.executed,
            esbuild_checked_scripts,
            ts_files,
            ordered_package_roots,
        )
    )
    for config_path, (tool, cwd) in sorted(script_inputs.configs.items()):
        if tool in _RUNNER_CONFIG_TOOLS:
            custom_config_tools.setdefault(config_path, (tool, cwd))
        elif config_path in ts_files:
            reason = f"{tool}-config"
            discoveries.append(
                _TsEntryDiscovery(
                    config_path,
                    "config",
                    reason,
                    _classify_entry_scope(config_path, "config", reason),
                )
            )

    default_configs: dict[str, tuple[str, str]] = {}
    for package_root in package_roots:
        for config_name in _RUNNER_CONFIG_FILES | _CONFIG_FILES | {"vitest.workspace.json"}:
            candidate = os.path.join(str(package_root), config_name)
            if os.path.isfile(candidate):
                tool = config_name.partition(".")[0]
                default_configs[os.path.realpath(candidate)] = (
                    tool,
                    str(package_root),
                )

    config_tools = {**default_configs, **custom_config_tools}
    for config_path, (tool, base_dir) in config_tools.items():
        if config_path in ts_files:
            reason = f"{tool}-config"
            discoveries.append(
                _TsEntryDiscovery(
                    config_path,
                    "config",
                    reason,
                    _classify_entry_scope(config_path, "config", reason),
                )
            )
        entry_files, cfg_truncated = _config_tool_entries_with_status(
            tool, config_path, ts_files, base_dir
        )
        if cfg_truncated:
            discoveries.extend(
                _truncated_config_discoveries(
                    ts_files, ordered_package_roots, config_path, base_dir, tool
                )
            )
        for entry_file in sorted(entry_files):
            reason = f"{tool}-derived-root"
            discoveries.append(
                _TsEntryDiscovery(
                    entry_file,
                    "config",
                    reason,
                    _classify_entry_scope(entry_file, "config", reason),
                )
            )

    discoveries.extend(
        _typecheck_project_discoveries(
            script_inputs.projects, ts_files, discoveries, package_roots
        )
    )
    return discoveries


def _typecheck_project_discoveries(projects, ts_files, discoveries, package_roots):
    """Files that a type-check command (``tsc -p X``, ``ngc -p X``) compiles.

    A ``tsconfig``'s ``files`` are always roots. Its ``include`` set becomes
    the entry set only for a package with no other entry: a fixture folder
    that exists to be compiled (``integrations/*/nodenext``). In an ordinary
    app, ``tsc --noEmit -p tsconfig.json`` type-checks code that has its own
    entries, so its ``include`` proves nothing. Include patterns that climb
    out of their config's folder name another package's sources and are not
    read. Exports count as public only when the project emits declarations.
    """
    if not projects:
        return []
    from .script_inputs import project_source_files, read_tsconfig_project

    owners = sorted(
        (os.path.realpath(str(root)) for root in package_roots),
        key=len,
        reverse=True,
    )
    entry_files = [discovery.file for discovery in discoveries]
    found: list[_TsEntryDiscovery] = []
    pending = [(config, tool, cwd, 0) for config, (tool, cwd) in sorted(projects.items())]
    seen = set()
    while pending:
        config, tool, cwd, depth = pending.pop(0)
        if config in seen or len(seen) >= 256:
            continue
        seen.add(config)
        project = read_tsconfig_project(config)
        if project is None:
            continue
        if tool in {"tsc", "tsgo", "vue-tsc"} and depth < 2:
            # ``tsc --build`` also compiles the referenced projects.
            pending.extend(
                (reference, tool, os.path.dirname(reference), depth + 1)
                for reference in project.references
            )
        owner = next(
            (
                root
                for root in owners
                if os.path.realpath(cwd) == root
                or os.path.realpath(cwd).startswith(root + os.sep)
            ),
            None,
        )
        has_other_entry = owner is None or any(
            path == owner or path.startswith(owner + os.sep) for path in entry_files
        )
        listed, included = project_source_files(
            project, ts_files, local_only=True, include=not has_other_entry
        )
        selected = listed | included
        reason = (
            "tsconfig-emit-root"
            if project.emits_declarations
            else "tsconfig-typecheck-root"
        )
        for entry_file in sorted(selected):
            found.append(
                _TsEntryDiscovery(
                    entry_file,
                    "config",
                    reason,
                    _classify_entry_scope(entry_file, "config", reason),
                )
            )
    return found


def _entry_package_roots(
    ts_files, project_root, workspace_inventory, exclude_folders
) -> set[Path]:
    package_roots = set(_workspace_package_roots(workspace_inventory))
    if workspace_inventory is None or not workspace_inventory.is_monorepo:
        package_roots.update(
            _discover_package_roots_from_files(
                list(ts_files),
                project_root,
                exclude_folders=exclude_folders,
            )
        )
    if project_root and workspace_inventory is not None:
        package_roots.update(
            _discover_referenced_package_roots(
                list(ts_files),
                project_root,
                workspace_inventory,
                exclude_folders=exclude_folders,
            )
        )
    return package_roots


def _build_config_directories(package_roots, project_root) -> list[str]:
    directories = {os.path.realpath(str(root)) for root in package_roots}
    if project_root:
        directories.add(os.path.realpath(str(project_root)))
    return sorted(directories)


def _build_config_entry_files(package_roots, project_root) -> list[tuple[str, str]]:
    """Files that Jest or an Angular workspace config loads, with a reason."""
    from .build_configs import load_angular_workspace, load_jest_configs

    entries: list[tuple[str, str]] = []
    for directory in _build_config_directories(package_roots, project_root):
        for config in load_jest_configs(directory):
            entries.extend(
                (entry_file, "jest-derived-root")
                for entry_file in sorted(config.entry_files)
            )
        workspace = load_angular_workspace(directory)
        if workspace is not None:
            entries.extend(
                (
                    entry_file,
                    "angular-build-root" if scope == "prod" else "angular-test-root",
                )
                for entry_file, scope in sorted(workspace.entry_files)
            )
    return entries


def discover_ts_build_aliases(
    files,
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
):
    """Jest ``moduleNameMapper`` entries and Angular ``fileReplacements``.

    Returns ``(module_mappings, file_replacements)``; see build_configs. The
    mappings include modules that a bundler config swaps for a project file.
    """
    if not project_root:
        return [], []
    from .build_configs import (
        bundler_module_mappings,
        load_angular_workspace,
        load_jest_configs,
    )

    exclude_root = _resolve_exclude_root(files, project_root)
    ts_files = _analysed_ts_files(files, exclude_folders, exclude_root)
    if not ts_files:
        return [], []
    package_roots = _entry_package_roots(
        ts_files, project_root, workspace_inventory, exclude_folders
    )
    ordered_package_roots = _ordered_package_roots(package_roots)
    mappings = []
    replacements = []
    for directory in _build_config_directories(package_roots, project_root):
        for config in load_jest_configs(directory):
            mappings.extend(config.mappings)
        workspace = load_angular_workspace(directory)
        if workspace is not None:
            replacements.extend(
                pair
                for pair in workspace.file_replacements
                if pair[0] in ts_files and pair[1] in ts_files
            )
    mappings.extend(bundler_module_mappings(ts_files, str(project_root)))
    return mappings, list(dict.fromkeys(replacements))


_MAX_PACKAGE_ENTRY_TARGET_STEPS = 4096


def _iter_package_entry_targets(entry):
    if isinstance(entry, str):
        yield entry
        return
    if isinstance(entry, list):
        for item in entry:
            yield from _iter_package_entry_targets(item)
        return
    if isinstance(entry, dict):
        for value in entry.values():
            yield from _iter_package_entry_targets(value)


def _collect_package_entry_targets_bounded(entry) -> tuple[list[str], bool]:
    targets: list[str] = []
    seen: set[str] = set()
    truncated = False
    steps = 0
    stack = [entry]
    while stack:
        if steps >= _MAX_PACKAGE_ENTRY_TARGET_STEPS:
            truncated = True
            break
        current = stack.pop()
        steps += 1
        if isinstance(current, str):
            if current not in seen:
                seen.add(current)
                targets.append(current)
        elif isinstance(current, list):
            stack.extend(reversed(current))
        elif isinstance(current, dict):
            stack.extend(reversed(list(current.values())))
    return targets, truncated


_TS_PACKAGE_API_FIELDS = (
    "main",
    "module",
    "types",
    "typings",
    "source",
    "exports",
)
_TS_PACKAGE_ENTRY_FIELDS = (*_TS_PACKAGE_API_FIELDS, "browser", "bin")


def _discover_package_entry_files_with_status(
    package_root: str, *, fields=_TS_PACKAGE_ENTRY_FIELDS
) -> tuple[set[str], bool]:
    data = _read_json_file(os.path.join(package_root, "package.json"))
    if not data:
        return set(), False

    targets: list[str] = []
    seen_targets: set[str] = set()
    truncated = False
    for field in fields:
        field_targets, field_truncated = _collect_package_entry_targets_bounded(
            data.get(field)
        )
        truncated |= field_truncated
        for target in field_targets:
            if target in seen_targets:
                continue
            seen_targets.add(target)
            targets.append(target)

    entry_files: set[str] = set()
    if "exports" in fields:
        from .package_exports import package_export_pattern_files_with_status

        pattern_files, pattern_truncated = package_export_pattern_files_with_status(
            package_root, data.get("exports")
        )
        entry_files.update(pattern_files)
        truncated |= pattern_truncated
    for target in targets:
        resolved = _resolve_proven_or_path_target(package_root, target)
        if resolved:
            entry_files.add(os.path.realpath(resolved))
    return entry_files, truncated


def _discover_package_entry_files(
    package_root: str, *, fields=_TS_PACKAGE_ENTRY_FIELDS
) -> set[str]:
    return _discover_package_entry_files_with_status(package_root, fields=fields)[0]


_PACKAGE_NON_LOADING_KEYS = frozenset(
    {
        "name",
        "version",
        "description",
        "keywords",
        "author",
        "contributors",
        "maintainers",
        "license",
        "licenses",
        "repository",
        "bugs",
        "homepage",
        "funding",
        "scripts",
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "peerDependenciesMeta",
        "optionalDependencies",
        "bundledDependencies",
        "bundleDependencies",
        "overrides",
        "resolutions",
        "engines",
        "os",
        "cpu",
        "workspaces",
        "packageManager",
        "publishConfig",
        "files",
        "directories",
        "typesVersions",
        "imports",
        "sideEffects",
        "jest",
        "eslintConfig",
        "eslintIgnore",
        "prettier",
        "stylelint",
        "lint-staged",
        "husky",
        "commitlint",
        "browserslist",
        "nyc",
        "c8",
        "release",
        "renovate",
        "volta",
        "pnpm",
        "standard",
        "xo",
        "size-limit",
        "bundlesize",
        *_TS_PACKAGE_ENTRY_FIELDS,
    }
)
_PACKAGE_NON_LOADING_KEY_RE = re.compile(r"ignore|exclude|sideeffects", re.IGNORECASE)
_PACKAGE_PATH_VALUE_RE = re.compile(
    r"(?:\.{1,2}/)*[A-Za-z0-9_@~+\-][A-Za-z0-9_@~+.\-/]*"
)
_MAX_PACKAGE_VALUES = 4096


def _package_source_file(package_root: str, value) -> str | None:
    if not isinstance(value, str) or len(value) > 512:
        return None
    if _PACKAGE_PATH_VALUE_RE.fullmatch(value) is None:
        return None
    if not value.lower().endswith(_ENTRY_FILE_SUFFIXES):
        return None
    candidate = os.path.realpath(os.path.join(package_root, value))
    if not os.path.isfile(candidate):
        return None
    if not _path_is_inside(candidate, package_root):
        return None
    return candidate


def discover_package_named_files(package_root: str) -> tuple[set[str], set[str]]:
    """Source files a ``package.json`` names by exact path outside the
    standard entry fields.

    Returns ``(shipped, host_entries)``: ``files`` entries that name one file
    (npm publishes it at that path), and path values of the package's custom
    keys (``"pi": {"extensions": ["./src/ext.ts"]}``), which a host tool loads
    by path. Descriptions, lint/format/coverage settings and ignore/exclude
    lists do not load a file.
    """
    data = _read_json_file(os.path.join(package_root, "package.json"))
    if not data:
        return set(), set()
    shipped: set[str] = set()
    files = data.get("files")
    if isinstance(files, list):
        for value in files:
            resolved = _package_source_file(package_root, value)
            if resolved:
                shipped.add(resolved)

    host_entries: set[str] = set()
    pending = [
        value
        for key, value in data.items()
        if key not in _PACKAGE_NON_LOADING_KEYS
        and not _PACKAGE_NON_LOADING_KEY_RE.search(key)
    ]
    inspected = 0
    while pending and inspected < _MAX_PACKAGE_VALUES:
        value = pending.pop()
        inspected += 1
        if isinstance(value, dict):
            pending.extend(
                child
                for key, child in value.items()
                if not _PACKAGE_NON_LOADING_KEY_RE.search(str(key))
            )
        elif isinstance(value, list):
            pending.extend(value)
        else:
            resolved = _package_source_file(package_root, value)
            if resolved:
                host_entries.add(resolved)
    return shipped, host_entries


def _workspace_package_roots(workspace_inventory) -> list[Path]:
    package_roots: set[Path] = set()
    if (
        workspace_inventory
        and workspace_inventory.root_package
        and workspace_inventory.root_package.has_package_json
    ):
        package_roots.add(workspace_inventory.root_package.root.resolve())
    if workspace_inventory:
        for workspace in workspace_inventory.packages:
            if workspace.has_package_json and (
                workspace.discovered_from & _WORKSPACE_DISCOVERY_SOURCES
            ):
                package_roots.add(workspace.root.resolve())
    return sorted(package_roots, key=lambda path: len(str(path)), reverse=True)


def _discover_package_roots_from_files(
    files, project_root: str | None = None, exclude_folders=None
) -> set[Path]:
    exclude_root = _resolve_exclude_root(files, project_root)
    package_roots: set[Path] = set()
    stop = Path(project_root).resolve() if project_root else None

    for file_path in files:
        path = Path(str(file_path)).resolve()
        if _is_excluded_path(str(path), exclude_folders, exclude_root):
            continue
        if path.suffix.lower() not in _TS_JS_EXTENSIONS:
            continue

        current = path.parent
        while True:
            if (current / "package.json").is_file():
                package_roots.add(current)
                # A nested format marker (``{"type": "commonjs"}``) does not
                # own its folder: the enclosing package's entries apply too.
                if current == stop or not _is_marker_package_root(current):
                    break
            parent = current.parent
            if parent == current:
                break
            current = parent

    return package_roots


@lru_cache(maxsize=4096)
def _marker_manifest_at(manifest: str, mtime_ns: int) -> bool:
    from .workspace import is_marker_manifest

    return is_marker_manifest(_read_json_file(manifest))


def _is_marker_package_root(directory: Path) -> bool:
    manifest = directory / "package.json"
    try:
        mtime_ns = manifest.stat().st_mtime_ns
    except OSError:
        return False
    return _marker_manifest_at(str(manifest), mtime_ns)


def _find_owning_package_root(
    file_path: Path, package_roots: list[Path]
) -> Path | None:
    # A string prefix test on resolved paths: ``Path.relative_to`` per root
    # dominated entry discovery in large monorepos.
    text = str(file_path)
    for package_root in package_roots:
        root = str(package_root)
        if text == root or text.startswith(root.rstrip(os.sep) + os.sep):
            return package_root
    return None


def _discover_referenced_package_roots(
    files, project_root: str, workspace_inventory, exclude_folders=None
) -> set[Path]:
    project_root_path = Path(project_root).resolve()
    exclude_root = _resolve_exclude_root(files, project_root)
    package_roots = _workspace_package_roots(workspace_inventory)
    if not package_roots:
        return set()

    referenced_roots: set[Path] = set()
    active_tsconfigs: set[str] = set()

    for file_path in {
        Path(str(f)).resolve()
        for f in files
        if str(f).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(f), exclude_folders, exclude_root)
    }:
        owning_package_root = _find_owning_package_root(file_path, package_roots)
        if owning_package_root is None:
            continue
        tsconfig = _find_nearest_tsconfig(str(file_path), project_root)
        if tsconfig:
            active_tsconfigs.add(os.path.realpath(tsconfig))

    for tsconfig in active_tsconfigs:
        for ref_root in _parse_tsconfig_references(tsconfig):
            resolved_root = Path(ref_root).resolve()
            try:
                resolved_root.relative_to(project_root_path)
            except ValueError:
                continue
            if (resolved_root / "package.json").is_file():
                referenced_roots.add(resolved_root)

    return referenced_roots


def _effective_nextjs_root(project_root: str | None, exclude_root):
    if project_root:
        return project_root
    return exclude_root if exclude_root is not None and exclude_root.is_dir() else None


def _discover_ts_reachability_entry_files(
    files,
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
    include_dev_roots: bool = True,
    *,
    require_nextjs_project: bool = False,
) -> set[str]:
    exclude_root = _resolve_exclude_root(files, project_root)
    ts_files = {
        os.path.realpath(str(f))
        for f in files
        if str(f).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(f), exclude_folders, exclude_root)
    }
    if not ts_files:
        return set()

    discoveries = _iter_entry_discoveries(
        ts_files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
        require_nextjs_project=require_nextjs_project,
        nextjs_root=_effective_nextjs_root(project_root, exclude_root),
    )
    return {
        discovery.file
        for discovery in discoveries
        if discovery.file in ts_files
        and (include_dev_roots or discovery.scope == "prod")
    }


def discover_ts_bundle_entry_files(
    files,
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
) -> set[str]:
    """Files a package script's esbuild build names as entry points."""
    exclude_root = _resolve_exclude_root(files, project_root)
    ts_files = {
        os.path.realpath(str(f))
        for f in files
        if str(f).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(f), exclude_folders, exclude_root)
    }
    if not ts_files or not project_root:
        return set()
    return {
        discovery.file
        for discovery in _iter_entry_discoveries(
            ts_files,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
        )
        if discovery.reason in {"esbuild-derived-root", "esbuild-config-truncated"}
        and discovery.file in ts_files
    }


def _tool_config_entry_files(entry_discoveries, ts_files: set[str]) -> set[str]:
    entries = {
        discovery.file
        for discovery in entry_discoveries
        if discovery.kind == "config"
        and discovery.reason.endswith("-config")
        and discovery.file in ts_files
    }
    for ts_file in ts_files:
        if convention_reason(ts_file) in {"tool-config", "rc-config", "conf-config"}:
            entries.add(ts_file)
    return entries


def _consume_tool_config_default_exports(
    defs: dict,
    consumed_exports: dict,
    config_entries: set[str],
) -> set[tuple[str, str]]:
    """Mark default exports of discovered tool/runner config files as consumed."""
    marked: set[tuple[str, str]] = set()
    if not config_entries:
        return marked
    for defn in defs.values():
        if defn.type == "import" or not defn.is_exported:
            continue
        if not (
            _has_default_export(defn)
            or "default" in getattr(defn, "exported_names", ())
        ):
            continue
        if os.path.realpath(str(defn.filename)) not in config_entries:
            continue
        defn.references = max(defn.references, 1)
        consumed = consumed_exports.setdefault(str(defn.filename), set())
        consumed.add("default")
        consumed.add(defn.simple_name)
        marked.add((str(defn.filename), defn.simple_name))
    return marked


def mark_package_api_ts_exports_consumed(
    defs,
    consumed_exports,
    files,
    *,
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
    importers_of=None,
    complete_scope: bool = False,
) -> set[tuple[str, str]]:
    """Keep JS/TS definitions exposed by package entry points from demotion.

    The import graph only propagates wildcard exports after another module
    imports a concrete name.  Package entry points are consumed externally,
    so their public API needs to be resolved before unused-export demotion.
    Reuse the JS API-surface resolver here to retain exact ``export *``
    semantics, including default-export exclusion and ambiguity handling.
    A file that the package manifest names under a custom key is loaded by
    a host tool through its default export, which is kept the same way.
    """
    if not defs or not project_root:
        return set()

    root = Path(project_root)
    try:
        root = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return set()
    if not root.is_dir():
        return set()

    exclude_root = _resolve_exclude_root(files, project_root)
    ts_files = {
        os.path.realpath(str(file_path))
        for file_path in files
        if str(file_path).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(file_path), exclude_folders, exclude_root)
    }
    if not ts_files:
        return set()

    package_roots = set(_workspace_package_roots(workspace_inventory))
    if workspace_inventory is None or not workspace_inventory.is_monorepo:
        package_roots.update(
            _discover_package_roots_from_files(
                list(ts_files),
                project_root,
                exclude_folders=exclude_folders,
            )
        )
    if project_root and workspace_inventory is not None:
        package_roots.update(
            _discover_referenced_package_roots(
                list(ts_files),
                project_root,
                workspace_inventory,
                exclude_folders=exclude_folders,
            )
        )

    from skylos.core.js_api_surface_utils import (
        MAX_JS_API_ENTRYPOINTS_PER_PACKAGE,
        MAX_JS_API_PACKAGES,
        MAX_JS_API_REEXPORT_DEPTH,
    )

    # Published packages first: in a monorepo with more packages than the
    # budget (examples, integrations), sorting by path alone would drop
    # ``packages/*`` after ``examples/*`` and lose their public API.
    all_ordered_roots = sorted(
        package_roots, key=lambda root: (_is_private_package(str(root)), str(root))
    )
    ordered_roots = all_ordered_roots[:MAX_JS_API_PACKAGE_ROOTS]
    truncated_packages: set[Path] = set(all_ordered_roots[MAX_JS_API_PACKAGE_ROOTS:])
    host_entries: set[str] = set()
    for package_root in ordered_roots:
        host_entries.update(discover_package_named_files(str(package_root))[1])
    if host_entries:
        for defn in defs.values():
            if (
                defn.is_exported
                and _has_default_export(defn)
                and os.path.realpath(str(defn.filename)) in host_entries
            ):
                consumed_exports.setdefault(str(defn.filename), set()).add(
                    defn.simple_name
                )

    workspace_importers = {}
    manifests = {
        package: _read_json_file(str(package / "package.json"))
        for package in ordered_roots
    }
    if _can_narrow_workspace_entries(workspace_inventory, complete_scope, manifests, ts_files):
        workspace_importers = _rooted_workspace_importers(
            files, importers_of or {},
            project_root=project_root, workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
        )
    consumed_paths = {
        os.path.realpath(str(path)) for path, names in consumed_exports.items() if names
    } if workspace_importers else set()
    members = set(_workspace_package_roots(workspace_inventory)) - {root}
    package_entries: set[str] = set()
    uninspected_entries: set[str] = set()
    for package_root, package_data in manifests.items():
        if _has_vscode_extension_metadata(package_data):
            continue
        entry_files, pkg_truncated = _discover_package_entry_files_with_status(
            str(package_root), fields=_TS_PACKAGE_API_FIELDS
        )
        browser_entry = package_data.get("browser")
        browser_targets, browser_truncated = _collect_package_entry_targets_bounded(
            browser_entry
        )
        pkg_truncated |= browser_truncated
        for target in browser_targets:
            resolved_browser_entry = _resolve_proven_or_path_target(
                str(package_root), target
            )
            if resolved_browser_entry:
                entry_files.add(os.path.realpath(resolved_browser_entry))
        if package_root in members and package_data.get("private") is True:
            if not package_data.get("bin") and not browser_entry:
                entry_files -= _locally_consumed_workspace_entries(
                    package_root, entry_files & consumed_paths, workspace_importers
                )
        sorted_entries = sorted(entry_files)
        if pkg_truncated:
            truncated_packages.add(package_root)
        for entry_file in sorted_entries[:MAX_JS_API_ENTRYPOINTS_PER_PACKAGE]:
            if entry_file in ts_files:
                package_entries.add(entry_file)
        for entry_file in sorted_entries[MAX_JS_API_ENTRYPOINTS_PER_PACKAGE:]:
            if entry_file in ts_files:
                uninspected_entries.add(entry_file)
    entry_discoveries = _iter_entry_discoveries(
        ts_files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
    )
    config_entries = _tool_config_entry_files(entry_discoveries, ts_files)
    marked = _consume_tool_config_default_exports(defs, consumed_exports, config_entries)
    # A project that a package script compiles with declaration emit
    # publishes the exports of the files it compiles as entries.
    package_entries.update(
        discovery.file
        for discovery in entry_discoveries
        if discovery.reason == "tsconfig-emit-root" and discovery.file in ts_files
    )
    if not package_entries and not truncated_packages and not uninspected_entries:
        return marked

    (
        definitions_by_name,
        definitions_by_line,
        default_defs_by_file,
        methods_by_class,
        namespace_members_by_file,
        public_methods_by_class,
    ) = _index_package_api_defs(defs)

    from skylos.core.js_api_surface import inspect_js_file_api_surface

    inspected_surfaces: set[str] = set()
    surface_budget = MAX_JS_API_PACKAGES * MAX_JS_API_ENTRYPOINTS_PER_PACKAGE
    surface_truncated = False

    def consume_definition(defn) -> None:
        consumed_name = defn.name if defn.type == "method" else defn.simple_name
        consumed_exports.setdefault(str(defn.filename), set()).add(consumed_name)
        marked.add((str(defn.filename), consumed_name))
        filename = os.path.realpath(str(defn.filename))

        if defn.type == "class":
            for method in methods_by_class.get((filename, defn.name), ()):
                consume_definition(method)
        if defn.type != "method":
            _consume_namespace_api_members(
                defn,
                filename,
                (namespace_members_by_file, public_methods_by_class),
                consumed_exports,
                marked,
            )

    def consume_surface(entry_file: str, depth: int = 0) -> None:
        nonlocal surface_truncated
        entry_file = os.path.realpath(entry_file)
        if depth > MAX_JS_API_REEXPORT_DEPTH or entry_file in inspected_surfaces:
            return
        if len(inspected_surfaces) >= surface_budget:
            surface_truncated = True
            return
        inspected_surfaces.add(entry_file)

        surface = inspect_js_file_api_surface(root, entry_file)
        if not isinstance(surface, dict):
            return
        metadata = surface.get("metadata")
        complete = isinstance(metadata, dict) and metadata.get("complete") is True
        members = surface.get("members")
        if not isinstance(members, dict):
            return

        for exported_name, member in members.items():
            if not isinstance(exported_name, str) or not isinstance(member, dict):
                continue
            source = member.get("source")
            if source == "star_reexport" and not complete:
                continue
            if source in {"commonjs_default_facade", "named_reexport"}:
                continue

            source_path = member.get("source_path")
            if not isinstance(source_path, str) or not source_path:
                continue
            try:
                resolved_source = (root / source_path).resolve(strict=False)
                resolved_source.relative_to(root)
            except (OSError, RuntimeError, ValueError):
                continue

            if source == "namespace_reexport":
                target = member.get("target")
                if not isinstance(target, str):
                    continue
                namespace_source = resolve_ts_module(target, str(resolved_source))
                if namespace_source is not None:
                    namespace_source = os.path.realpath(namespace_source)
                    if namespace_source in ts_files:
                        consume_surface(namespace_source, depth + 1)
                continue

            filename = os.path.realpath(str(resolved_source))

            if source == "default_export":
                line = member.get("line")
                line_candidates = (
                    tuple(definitions_by_line.get((filename, line), ()))
                    if isinstance(line, int) and not isinstance(line, bool)
                    else ()
                )
                if len(line_candidates) == 1:
                    candidates = line_candidates
                elif not line_candidates:
                    candidates = tuple(default_defs_by_file.get(filename, ()))
                else:
                    candidates = ()
            else:
                candidates = definitions_by_name.get((filename, exported_name), ())

            for defn in candidates:
                consume_definition(defn)

    for entry_file in sorted(package_entries):
        consume_surface(entry_file)

    if surface_truncated:
        uninspected_entries.update(package_entries - inspected_surfaces)
    _consume_uninspected_entry_defs(
        defs, uninspected_entries, importers_of, consume_definition
    )
    _consume_truncated_package_defs(
        defs, all_ordered_roots, truncated_packages, consume_definition
    )

    return marked


def _record_package_api_method(
    defn,
    filename: str,
    is_private: bool,
    methods_by_class: dict,
    public_methods_by_class: dict,
) -> None:
    class_name, separator, _method_name = defn.name.rpartition(".")
    if not separator:
        return
    if defn.is_exported:
        methods_by_class[(filename, class_name)].append(defn)
    if not is_private:
        public_methods_by_class[(filename, class_name)].append(defn)


def _index_package_api_defs(defs: dict):
    definitions_by_name = defaultdict(list)
    definitions_by_line = defaultdict(list)
    default_defs_by_file = defaultdict(list)
    methods_by_class = defaultdict(list)
    namespace_members_by_file = defaultdict(list)
    public_methods_by_class = defaultdict(list)
    for defn in defs.values():
        filename = os.path.realpath(str(defn.filename))
        if defn.type == "import" or not filename.endswith(_TS_JS_EXTENSIONS):
            continue
        is_private = getattr(defn, "is_private_member", False) or defn.simple_name.startswith("#")
        if defn.type == "method":
            _record_package_api_method(
                defn, filename, is_private, methods_by_class, public_methods_by_class
            )
            continue
        if defn.is_exported:
            definitions_by_name[(filename, defn.simple_name)].append(defn)
            definitions_by_line[(filename, defn.line)].append(defn)
            if _has_default_export(defn):
                default_defs_by_file[filename].append(defn)
        elif "." in defn.name and not is_private:
            namespace_members_by_file[filename].append(defn)
    return (
        definitions_by_name,
        definitions_by_line,
        default_defs_by_file,
        methods_by_class,
        namespace_members_by_file,
        public_methods_by_class,
    )


def _consume_namespace_api_members(
    defn,
    filename: str,
    member_indexes: tuple[dict, dict],
    consumed_exports: dict,
    marked: set[tuple[str, str]],
) -> None:
    namespace_members_by_file, public_methods_by_class = member_indexes
    members = namespace_members_by_file.get(filename)
    if not members:
        return
    prefixes = (f"{defn.simple_name}.", f"{defn.name}.")
    for member in members:
        if not any(member.name.startswith(prefix) for prefix in prefixes):
            continue
        member.references = max(member.references, 1)
        consumed_exports.setdefault(str(member.filename), set()).add(member.name)
        marked.add((str(member.filename), member.name))
        if member.type != "class":
            continue
        for class_key in dict.fromkeys((member.name, member.simple_name)):
            for method in public_methods_by_class.get((filename, class_key), ()):
                method.references = max(method.references, 1)
                consumed_exports.setdefault(str(method.filename), set()).add(method.name)
                marked.add((str(method.filename), method.name))


def _reachable_from_entries(
    entry_files: set[str], importers_of: dict | None
) -> set[str]:
    reached = {os.path.realpath(path) for path in entry_files}
    if not importers_of:
        return reached
    imports_of: dict[str, set[str]] = defaultdict(set)
    for target, importers in importers_of.items():
        real_target = os.path.realpath(str(target))
        for importer in importers:
            imports_of[os.path.realpath(str(importer))].add(real_target)
    stack = list(reached)
    while stack:
        curr = stack.pop()
        for nxt in imports_of.get(curr, ()):
            if nxt not in reached:
                reached.add(nxt)
                stack.append(nxt)
    return reached


def _consume_uninspected_entry_defs(
    defs: dict,
    uninspected_entries: set[str],
    importers_of: dict | None,
    consume_definition,
) -> None:
    if not uninspected_entries:
        return
    reachable = _reachable_from_entries(uninspected_entries, importers_of)
    for defn in defs.values():
        if not defn.is_exported or defn.type == "import":
            continue
        filename = os.path.realpath(str(defn.filename))
        if filename in reachable and filename.endswith(_TS_JS_EXTENSIONS):
            consume_definition(defn)


def _consume_truncated_package_defs(
    defs: dict,
    all_ordered_roots: list[Path],
    truncated_packages: set[Path],
    consume_definition,
) -> None:
    if not truncated_packages:
        return
    ownership_roots = _ordered_package_roots(all_ordered_roots)
    truncated_real = {Path(os.path.realpath(str(root))) for root in truncated_packages}
    for defn in defs.values():
        if not defn.is_exported or defn.type == "import":
            continue
        filename = os.path.realpath(str(defn.filename))
        if not filename.endswith(_TS_JS_EXTENSIONS):
            continue
        if _find_owning_package_root(Path(filename), ownership_roots) in truncated_real:
            consume_definition(defn)


def _can_narrow_workspace_entries(workspace_inventory, complete_scope, manifests, ts_files):
    if not complete_scope or not workspace_inventory or not workspace_inventory.is_monorepo:
        return False
    if workspace_inventory.diagnostics:
        return False
    return all(
        _package_scripts_are_covered(package, data, ts_files)
        for package, data in manifests.items()
    )


def _package_scripts_are_covered(package, data, ts_files):
    from skylos.rules.quality.npm_commands import _script_commands
    from skylos.rules.quality.npm_dependencies import _command_preloads

    if not data or not isinstance(scripts := data.get("scripts", {}), dict):
        return False
    for script in scripts.values():
        commands, unknown = _script_commands(script, scripts)
        if unknown:
            return False
        for command in commands:
            loaded = tuple(_command_preloads(command))
            if command.script is not None:
                loaded += (command.script,)
            if any(
                not _is_scanned_script_source(package, value, ts_files) for value in loaded
            ):
                return False
    return True


def _is_scanned_script_source(package, specifier, ts_files):
    resolved = _resolve_path_target(str(package), specifier)
    return resolved is not None and os.path.realpath(resolved) in ts_files


def _rooted_workspace_importers(
    files, importers_of, *, project_root, workspace_inventory, exclude_folders
):
    if not importers_of:
        return {}
    edges = defaultdict(set)
    importers_by_target = defaultdict(set)
    for target, importers in importers_of.items():
        real_target = os.path.realpath(str(target))
        for importer in importers:
            real_importer = os.path.realpath(str(importer))
            edges[real_importer].add(real_target)
            importers_by_target[real_target].add(real_importer)
    roots = _discover_ts_reachability_entry_files(
        files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
        include_dev_roots=False,
    )
    pending = list(roots)
    while pending:
        path = pending.pop()
        neighbours = edges.get(path, set()) - roots
        roots.update(neighbours)
        pending.extend(neighbours)
    return {
        target: importers & roots
        for target, importers in importers_by_target.items()
    }


def _locally_consumed_workspace_entries(package_root, entries, workspace_importers):
    return {
        entry for entry in entries
        if any(
            not Path(importer).is_relative_to(package_root)
            for importer in workspace_importers.get(entry, ())
        )
    }


# Package manifests read for public entries. The surface budget below bounds
# the expensive part (one API-surface inspection per entry file).
MAX_JS_API_PACKAGE_ROOTS = 4096


def _is_private_package(package_root: str) -> bool:
    data = _read_json_file(os.path.join(package_root, "package.json"))
    return bool(isinstance(data, dict) and data.get("private") is True)


def _has_vscode_extension_metadata(data: dict) -> bool:
    engines = data.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("vscode"), str):
        return True

    activation_events = data.get("activationEvents")
    if isinstance(activation_events, list) and activation_events:
        return True

    contributes = data.get("contributes")
    if isinstance(contributes, dict):
        return any(
            key in contributes
            for key in ("commands", "views", "viewsContainers", "menus")
        )
    return False


def _discover_ts_vscode_lifecycle_entry_files(
    files,
    project_root: str | None = None,
    workspace_inventory=None,
    exclude_folders=None,
) -> set[str]:
    exclude_root = _resolve_exclude_root(files, project_root)
    ts_files = {
        os.path.realpath(str(f))
        for f in files
        if str(f).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(f), exclude_folders, exclude_root)
    }
    if not ts_files:
        return set()

    package_roots = set(_workspace_package_roots(workspace_inventory))
    if workspace_inventory is None or not workspace_inventory.is_monorepo:
        package_roots.update(
            _discover_package_roots_from_files(
                list(ts_files),
                project_root,
                exclude_folders=exclude_folders,
            )
        )
    if project_root and workspace_inventory is not None:
        package_roots.update(
            _discover_referenced_package_roots(
                list(ts_files),
                project_root,
                workspace_inventory,
                exclude_folders=exclude_folders,
            )
        )

    entry_files: set[str] = set()
    for package_root in package_roots:
        data = _read_json_file(os.path.join(str(package_root), "package.json"))
        if not _has_vscode_extension_metadata(data):
            continue
        for entry_file in _discover_package_entry_files(str(package_root)):
            if entry_file in ts_files:
                entry_files.add(entry_file)
    return entry_files


def _is_ts_reachability_root(path: str, entry_files: set[str]) -> bool:
    real_path = os.path.realpath(path)
    return real_path in entry_files


def _analysed_ts_files(files, exclude_folders, exclude_root) -> set[str]:
    return {
        os.path.realpath(str(f))
        for f in files
        if str(f).endswith(_TS_JS_EXTENSIONS)
        and not _is_excluded_path(str(f), exclude_folders, exclude_root)
    }


def _dead_ts_file_set(ts_files, entry_points, norm_importers) -> set[str]:
    dead_set = set()
    for tf in ts_files - entry_points:
        if not norm_importers.get(tf):
            dead_set.add(tf)

    changed = True
    iterations = 0
    while changed and iterations < 50:
        changed = False
        iterations += 1
        for tf in ts_files - entry_points - dead_set:
            live_importers = norm_importers.get(tf, set()) - dead_set
            if not live_importers:
                dead_set.add(tf)
                changed = True
    return dead_set


# An unreachable import cycle larger than this usually means a whole program
# whose entry Skylos does not know; it is left unreported.
_MAX_UNREACHABLE_CYCLE_FILES = 8


def _unreachable_cycle_files(ts_files, entry_points, norm_importers, dead_set):
    """Candidates no entry reaches that the importer fixpoint keeps alive.

    ``_dead_ts_file_set`` marks a file dead when every importer is dead, so
    files that import each other in a cycle nobody reaches are never
    reported. A forward walk from the entries would find them. Here every
    importer that is not a candidate (a test, a config, an excluded folder)
    stays a root, so the only difference from such a walk is an unreachable
    cycle and the files only it imports. A region larger than
    ``_MAX_UNREACHABLE_CYCLE_FILES`` files is left unreported: it most
    likely is a whole program with an entry Skylos does not know.
    """
    imports = defaultdict(set)
    roots = set(entry_points)
    for target, importers in norm_importers.items():
        for importer in importers:
            imports[importer].add(target)
            if importer not in ts_files:
                roots.add(importer)
    reached = set()
    stack = list(roots)
    while stack:
        current = stack.pop()
        if current in reached:
            continue
        reached.add(current)
        stack.extend(imports.get(current, set()) - reached)
    unreachable = ts_files - entry_points - reached - dead_set
    if not unreachable:
        return set()
    # Group into weakly connected regions and keep only small ones.
    neighbours = defaultdict(set)
    for path in unreachable:
        for other in imports.get(path, set()) | norm_importers.get(path, set()):
            if other in unreachable:
                neighbours[path].add(other)
                neighbours[other].add(path)
    result = set()
    seen = set()
    for path in sorted(unreachable):
        if path in seen:
            continue
        region, stack = set(), [path]
        while stack:
            current = stack.pop()
            if current in region:
                continue
            region.add(current)
            stack.extend(neighbours[current] - region)
        seen |= region
        if len(region) <= _MAX_UNREACHABLE_CYCLE_FILES:
            result |= region
    return result


_TYPE_EXPORT_RE = re.compile(
    r"^[ \t]*export[ \t]+(?:declare[ \t]+)?(?:type|interface|namespace)\b", re.MULTILINE
)
_COMMENT_RE = re.compile(r"/\*.*?\*/|(?<![:\\])//[^\n]*", re.DOTALL)
_MAX_TYPE_SCAN_BYTES = 2_000_000


def _declares_type_export(path: str) -> bool:
    try:
        text = read_ecmascript_source_no_symlink(path, max_bytes=_MAX_TYPE_SCAN_BYTES)
    except UnicodeError:
        return True
    if text is None:
        return True
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _TYPE_EXPORT_RE.search(_COMMENT_RE.sub("", text)) is not None


def _truncated_type_export_candidates(
    candidates, package_roots: set[str], truncated_roots: set[Path]
) -> set[str]:
    if not truncated_roots:
        return set()
    ordered_roots = _ordered_package_roots(package_roots)
    return {
        candidate
        for candidate in candidates
        if _find_owning_package_root(Path(os.path.realpath(candidate)), ordered_roots)
        in truncated_roots
    }


def _published_type_declaration_files(files, candidates, project_root, exclude_folders):
    """Candidates a types-only wildcard export publishes, that export types.

    ``"./*": {"types": "./dist/types/*.d.ts"}`` ships each module's
    declarations: a module that declares exported types is part of the
    package's type API even when no file imports it. A value-only module has
    nothing importable there and stays reported.
    """
    from .package_exports import types_only_pattern_files_with_status

    package_roots = {
        os.path.realpath(str(root))
        for root in _discover_package_roots_from_files(
            files, project_root, exclude_folders=exclude_folders
        )
    }
    package_roots.add(os.path.realpath(str(project_root)))
    analysed = {
        os.path.realpath(str(file))
        for file in files
        if str(file).endswith(_TS_JS_EXTENSIONS)
    }
    published = set()
    truncated_roots: set[Path] = set()
    for package_root in sorted(package_roots):
        data = _read_json_file(os.path.join(package_root, "package.json"))
        if isinstance(data, dict) and isinstance(data.get("exports"), dict):
            matched, truncated = types_only_pattern_files_with_status(
                package_root, data["exports"], analysed, str(project_root)
            )
            published |= matched
            if truncated:
                truncated_roots.add(Path(package_root))
    published |= _truncated_type_export_candidates(
        candidates, package_roots, truncated_roots
    )
    return {
        path
        for path in published & set(candidates)
        if _declares_type_export(path)
    }


_PATH_ROOT_SEGMENTS = ("/scripts/", "/example/", "/examples/")
_MAX_NAME_SEARCH_FILES = 200_000
_MAX_NAME_SEARCH_BYTES = 400_000_000
_MAX_NAME_SEARCH_FILE_BYTES = 2_000_000
_NAME_SEARCH_SKIPPED_DIRS = frozenset({".git", ".hg", ".svn", "node_modules"})


def _path_root_only(path: str, project_root: str) -> bool:
    """Only the blanket ``/scripts/`` or ``/example(s)/`` rule makes it a root."""
    try:
        relative = "/" + os.path.relpath(path, project_root).replace(os.sep, "/")
    except ValueError:
        return False
    if relative.startswith("/.."):
        return False
    return (
        any(segment in relative for segment in _PATH_ROOT_SEGMENTS)
        and os.path.basename(path) not in _TS_ENTRY_FILES
        and not _is_ts_entry_or_infra(path, path_roots=False, project_root=project_root)
    )


def _nearest_owning_package(path: str, project_root: str, cache) -> str | None:
    """The nearest folder above ``path`` whose package.json owns files."""
    directory = os.path.dirname(path)
    root = os.path.realpath(project_root)
    trail = []
    found = None
    while True:
        if directory in cache:
            found = cache[directory]
            break
        trail.append(directory)
        manifest = os.path.join(directory, "package.json")
        if os.path.isfile(manifest) and (
            directory == root or not _is_marker_package_root(Path(directory))
        ):
            found = directory
            break
        parent = os.path.dirname(directory)
        if directory == root or parent == directory:
            break
        directory = parent
    for item in trail:
        cache[item] = found
    return found


_TOOL_CONFIG_NAME_RE = re.compile(r"(?:^|\.)config\.[cm]?[jt]sx?$|^\.[\w-]+rc\.[cm]?[jt]s$")


def _tool_or_test_file(path: str) -> bool:
    normalized = path.replace(os.sep, "/")
    basename = os.path.basename(normalized)
    return (
        basename in _CONFIG_FILES
        or basename in _RUNNER_CONFIG_FILES
        or _TOOL_CONFIG_NAME_RE.search(basename) is not None
        or normalized.endswith(_TEST_SUFFIXES)
        or "/__tests__/" in normalized
        or _STORYBOOK_FILE_RE.search(normalized) is not None
    )


def _has_shebang(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return True


_NAME_SEARCH_WORD_RE = re.compile(r"[\w$-]+")


def _names_written_elsewhere(project_root: str, candidates: set[str], exclude_folders):
    """Candidates whose file name (without extension) another repository file writes.

    A script run by hand, by a tool Skylos does not model or named in a
    README is usually named somewhere. Every text file counts, comments
    included; an inventory past the budget names everything.
    """
    stems = {}
    for path in candidates:
        stem = os.path.splitext(os.path.basename(path))[0]
        if stem:
            stems.setdefault(stem, set()).add(path)
    if not stems:
        return set()
    stem_keys = frozenset(stems)
    fallback = None
    if any(not _NAME_SEARCH_WORD_RE.fullmatch(name) for name in stems):
        fallback = re.compile(
            r"(?<![\w$-])("
            + "|".join(sorted(map(re.escape, stems), key=len, reverse=True))
            + r")(?![\w$-])"
        )
    skip_dirs = set(_NAME_SEARCH_SKIPPED_DIRS) | {
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "coverage",
        "vendor",
        ".venv",
        "__pycache__",
    }
    for folder in exclude_folders or ():
        name = str(folder).replace("\\", "/").rstrip("/")
        if name and "/" not in name and "*" not in name:
            skip_dirs.add(name)
    named: set[str] = set()
    root = os.path.realpath(project_root)
    walked = 0
    total = 0
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = [
            name
            for name in subdirectories
            if name not in skip_dirs
            and not os.path.islink(os.path.join(directory, name))
        ]
        for name in names:
            walked += 1
            if walked > _MAX_NAME_SEARCH_FILES:
                return set(candidates)
            path = os.path.join(directory, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size > _MAX_NAME_SEARCH_FILE_BYTES or os.path.islink(path):
                continue
            total += size
            if total > _MAX_NAME_SEARCH_BYTES:
                return set(candidates)
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                continue
            text = data.decode("utf-8", errors="replace")
            if fallback is None:
                matched_tokens = stem_keys.intersection(_NAME_SEARCH_WORD_RE.findall(text))
            else:
                matched_tokens = {match.group(1) for match in fallback.finditer(text)}
            for token in matched_tokens:
                for candidate in stems[token]:
                    if candidate != path:
                        named.add(candidate)
            if len(named) == len(candidates):
                return named
    return named


def _unevidenced_path_roots(
    files,
    exclude_folders,
    exclude_root,
    project_root,
    workspace_inventory,
    browser_entry_points,
    norm_importers,
    dead_set,
) -> set[str]:
    """``/scripts/`` and ``/example(s)/`` files that nothing proves live.

    These folders used to be roots by path, which hid genuinely dead build
    scripts. A file there now needs evidence: a package script, CI step, git
    hook or tool that runs it, a live importer, a path reference
    (``file_references``), a shebang, or its name written in any other
    repository file. A file with none is reported. What it imports keeps its
    current liveness, so a missed entry costs one finding.
    """
    analysed = _analysed_ts_files(files, exclude_folders, exclude_root)
    blanket = {path for path in analysed if _path_root_only(path, project_root)}
    if not blanket:
        return set()
    discoveries = _iter_entry_discoveries(
        analysed,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
    )
    evidenced = {
        discovery.file
        for discovery in discoveries
        if discovery.reason != "default-root"
    }
    evidenced.update(os.path.realpath(str(path)) for path in browser_entry_points or ())
    # A package with no program entry of its own (a lint or type-check
    # demo, a fixture package) shows Skylos does not know how it is used:
    # its files are not judged by the absence of evidence. Tool configs and
    # tests run the tools, not the package's code.
    package_cache: dict[str, str | None] = {}
    entry_packages = {
        _nearest_owning_package(discovery.file, project_root, package_cache)
        for discovery in discoveries
        if not (discovery.reason == "default-root" and discovery.file in blanket)
        and not discovery.reason.endswith("-config")
        and not _tool_or_test_file(discovery.file)
    }
    entry_packages.update(
        _nearest_owning_package(os.path.realpath(str(path)), project_root, package_cache)
        for path in browser_entry_points or ()
    )
    entry_packages.discard(None)
    candidates = {
        path
        for path in blanket - evidenced
        if _nearest_owning_package(path, project_root, package_cache)
        in entry_packages
    }
    changed = True
    while changed and candidates:
        changed = False
        for path in sorted(candidates):
            if norm_importers.get(path, set()) - dead_set - candidates:
                candidates.discard(path)
                changed = True
    candidates = {path for path in candidates if not _has_shebang(path)}
    if not candidates:
        return set()
    try:
        reference_roots, reference_edges = collect_ts_path_references(
            project_root, analysed, candidates, exclude_folders=exclude_folders
        )
    except (OSError, RecursionError, UnicodeError, ValueError):
        return set()
    candidates -= reference_roots
    candidates = {
        path
        for path in candidates
        if not set(reference_edges.get(path, ())) - dead_set - candidates
    }
    if not candidates:
        return set()
    return candidates - _names_written_elsewhere(
        project_root, candidates, exclude_folders
    )


def find_dead_ts_files(
    files,
    exclude_folders,
    importers_of,
    wildcard_edges,
    project_root: str | None = None,
    workspace_inventory=None,
    browser_entry_points=None,
    source_read_edges=None,
    *,
    evidence_roots: bool = False,
    framework_entry_points=(),
):
    exclude_root = _resolve_exclude_root(files, project_root)
    nextjs_root = project_root or (
        exclude_root if exclude_root is not None and exclude_root.is_dir() else None
    )
    ts_files = set()
    for f in files:
        sf = str(f)
        if not sf.endswith(_TS_JS_EXTENSIONS):
            continue
        if _is_excluded_path(sf, exclude_folders, exclude_root):
            continue
        if _is_ts_entry_or_infra(sf, project_root=nextjs_root):
            continue
        ts_files.add(os.path.realpath(sf))

    norm_importers = defaultdict(set)
    for target, importers in importers_of.items():
        real_target = os.path.realpath(target)
        for imp in importers:
            norm_importers[real_target].add(os.path.realpath(imp))
    for reexporter, sources in wildcard_edges.items():
        for src in sources:
            norm_importers[os.path.realpath(src)].add(os.path.realpath(reexporter))
    for target, consumers in (source_read_edges or {}).items():
        norm_importers[os.path.realpath(target)].update(
            os.path.realpath(consumer) for consumer in consumers
        )

    entry_points = _discover_ts_reachability_entry_files(
        files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
    )
    entry_points.update(
        os.path.realpath(str(path)) for path in browser_entry_points or ()
    )
    entry_points.update(framework_entry_points)

    def dead_files():
        dead = _dead_ts_file_set(ts_files, entry_points, norm_importers)
        cycles = _unreachable_cycle_files(ts_files, entry_points, norm_importers, dead)
        return dead | cycles, cycles

    dead_set, cycle_files = dead_files()
    if dead_set and project_root:
        # Files named by path in configs, templates, scripts or other
        # languages are loaded without an import; re-run with those loads.
        # Classic scripts (no import/export) get no other liveness evidence:
        # one that no repository file names is reported like any module.
        try:
            reference_roots, reference_edges = collect_ts_path_references(
                project_root,
                _analysed_ts_files(files, exclude_folders, exclude_root),
                dead_set,
                exclude_folders=exclude_folders,
            )
        except (OSError, RecursionError, UnicodeError, ValueError):
            reference_roots, reference_edges = set(), {}
        if reference_roots or reference_edges:
            entry_points |= reference_roots
            for target, referencers in reference_edges.items():
                norm_importers[target].update(referencers)
            dead_set, cycle_files = dead_files()

    unevidenced: set[str] = set()
    if evidence_roots and project_root:
        unevidenced = _unevidenced_path_roots(
            files,
            exclude_folders,
            exclude_root,
            project_root,
            workspace_inventory,
            browser_entry_points,
            norm_importers,
            dead_set,
        )
        unevidenced.difference_update(framework_entry_points)
        dead_set |= unevidenced

    if dead_set and project_root:
        dead_set -= _published_type_declaration_files(
            files, dead_set, project_root, exclude_folders
        )

    dead_files = []
    for tf in sorted(dead_set):
        if is_text_fixture(tf):
            # Read as text by its test, not loaded: never an unused module.
            continue
        has_importers = bool(norm_importers.get(tf))
        confidence, factors = file_finding_confidence(has_importers=has_importers)
        message = (
            "Unused TypeScript/JavaScript file (no import, package script, "
            "workflow, hook or other file names it)"
            if tf in unevidenced
            else "Unused TypeScript/JavaScript file (only imported by files in an "
            "import cycle that no entry reaches)"
            if tf in cycle_files
            else "Unused TypeScript/JavaScript file (only imported by files that "
            "are themselves unused)"
            if has_importers
            else "Unused TypeScript/JavaScript file (not imported by any other file)"
        )
        dead_files.append(
            {
                "rule_id": "SKY-E003",
                "message": message,
                "file": tf,
                "line": 1,
                "severity": "LOW",
                "category": "DEAD_CODE",
                "confidence": confidence,
                "confidence_factors": factors,
            }
        )
    return dead_files


def mark_source_data_ts_exports_consumed(
    defs,
    consumed_exports,
    files,
    exclude_folders,
    importers_of,
    wildcard_edges,
    *,
    project_root,
    workspace_inventory=None,
    browser_entry_points=None,
    raw_imports=None,
    monorepo_resolver=None,
    framework_entry_points=(),
):
    """Source text consumers preserve exact public exports, not whole folders.

    A read in an unreferenced function adds no edge; a referenced owner in a
    dead file cannot rescue another file. Reading source as data does not prove
    its functions execute, but removing an exported declaration changes that
    consumed data and is not supported by an unused-function claim.
    """
    from .source_reads import collect_ts_source_reads

    exclude_root = _resolve_exclude_root(files, project_root)
    js_files = _analysed_ts_files(files, exclude_folders, exclude_root)
    if not js_files:
        return {}
    # Import presence alone is not execution of the imported function. Follow
    # existing source call facts from explicit roots, through exact named
    # import bindings. Ambiguous same-name declarations are not proof.
    by_name = defaultdict(list)
    for defn in defs.values():
        if defn.type in {"function", "import"}:
            by_name[(os.path.realpath(str(defn.filename)), defn.simple_name)].append(
                defn
            )
    definitions = {
        key: values[0] for key, values in by_name.items() if len(values) == 1
    }
    live = {
        key
        for key, defn in definitions.items()
        if any(
            name in defn.heuristic_refs
            for name in ("top_level_execution", "framework_root")
        )
    }
    import_targets = defaultdict(set)
    for importer, imports in (raw_imports or {}).items():
        importer = os.path.realpath(str(importer))
        for record in imports:
            if (
                record.get("type_only")
                or record.get("type_import")
                or record.get("is_reexport")
            ):
                continue
            target = _resolve_ts_import(record, importer, monorepo_resolver)
            if target is None:
                continue
            for name in record.get("names", ()):
                if name in {"*", "default"} or name.startswith("* as "):
                    continue
                parts = name.split(" as ")
                remote, local = parts[0].strip(), parts[-1].strip()
                key = (importer, local)
                binding = definitions.get(key)
                if (
                    binding is not None
                    and binding.type == "import"
                    and binding.references > 0
                ):
                    import_targets[key].add((os.path.realpath(target), remote))
    pending, work = list(live), 0
    while pending and work < 200_000:
        key = pending.pop()
        work += 1
        defn = definitions.get(key)
        candidates = set(import_targets.get(key, ()))
        if defn is not None:
            candidates.update(
                (key[0], call) for call in defn.calls if isinstance(call, str)
            )
        for candidate in candidates:
            if candidate in definitions and candidate not in live:
                live.add(candidate)
                pending.append(candidate)
    live_functions = defaultdict(set)
    for filename, name in live:
        if definitions[(filename, name)].type == "function":
            live_functions[filename].add(name)
    edges = collect_ts_source_reads(project_root, js_files, live_functions)
    if not edges:
        return {}
    dead = {
        os.path.realpath(row["file"])
        for row in find_dead_ts_files(
            files,
            exclude_folders,
            importers_of,
            wildcard_edges,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            browser_entry_points=browser_entry_points,
            source_read_edges=edges,
            framework_entry_points=framework_entry_points,
        )
    }
    consumed_files = {target for target, consumers in edges.items() if consumers - dead}
    for defn in defs.values():
        if defn.type == "import" or not defn.is_exported:
            continue
        if os.path.realpath(str(defn.filename)) not in consumed_files:
            continue
        consumed_exports.setdefault(str(defn.filename), set()).add(defn.simple_name)
        defn.references = max(1, defn.references)
        defn.heuristic_refs["source_text_read"] = 1.0
    return edges


def _has_opaque_ts_loads(source, root):
    # This is a negative proof boundary, not alias-sensitive execution modeling.
    # Once a loading capability escapes, following only its current callee name
    # would miss assignments, destructuring, callbacks and reassignment chains.
    # Decline the proof at the capability's source instead. Shadowed lookalikes
    # may conservatively lose precision; they cannot create a dead-code claim.
    global_objects = {"globalThis", "window", "self", "global", "navigator"}
    capability_names = {
        "eval",
        "Function",
        "createRequire",
        "constructor",
        "Worker",
        "SharedWorker",
        "serviceWorker",
        "importScripts",
        "getBuiltinModule",
    }
    execution_providers = {
        prefix + name
        for prefix in ("", "node:")
        for name in ("module", "worker_threads", "child_process", "cluster", "vm")
    }
    stack = [root]
    inspected = 0
    while stack:
        node = stack.pop()
        inspected += 1
        if inspected > 100_000:
            return True
        if node.type in {
            "comment",
            "string",
            "type_annotation",
            "type_alias_declaration",
            "interface_declaration",
            "type_parameters",
            "type_arguments",
            "type_query",
            "import_type",
        }:
            continue
        if node.type in {"import_statement", "import_specifier"} and is_type_only(node):
            continue
        if node.type == "import_statement":
            specifier = _string_node_value(source, node.child_by_field_name("source"))
            if specifier in execution_providers and any(
                not binding.type_only
                for clause in node.named_children
                if clause.type == "import_clause"
                for binding in iter_import_clause_bindings(source, clause)
            ):
                return True
        if node.type in {
            "identifier",
            "property_identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
        }:
            name = _node_text(source, node)
            if "\\" in name or name in capability_names:
                return True
            parent = node.parent
            if name in global_objects and not (
                parent is not None
                and parent.type == "member_expression"
                and parent.child_by_field_name("object") == node
                and parent.child_by_field_name("property") is not None
                and parent.child_by_field_name("property").type == "property_identifier"
            ):
                return True
            if name == "require" and not (
                parent is not None
                and parent.type == "call_expression"
                and parent.child_by_field_name("function") == node
                and (
                    first := first_call_argument(parent.child_by_field_name("arguments"))
                )
                is not None
                and first.type == "string"
            ):
                return True
        stack.extend(reversed(node.named_children))
        if node.type not in {"call_expression", "new_expression"}:
            continue
        function = node.child_by_field_name("function") or node.child_by_field_name(
            "constructor"
        )
        if function is None:
            continue
        name = _node_text(source, function)
        if name in {"eval", "Function"}:
            return True
        if name in {"import", "require", "import.meta.glob", "import.meta.globEager"}:
            arguments = node.child_by_field_name("arguments")
            first = next(iter(arguments.named_children), None) if arguments else None
            if first is None or first.type != "string":
                return True
            if (
                name in {"import", "require"}
                and _string_node_value(source, first) in execution_providers
            ):
                return True
    return False


def prune_dead_ts_import_consumers(
    ts_raw_imports,
    defs,
    files,
    importers_of,
    wildcard_edges,
    *,
    project_root=None,
    workspace_inventory=None,
    exclude_folders=None,
    browser_entry_points=None,
    monorepo_resolver=None,
    analysis_errors=None,
    framework_entry_points=(),
):
    """Remove demand from closed ESM consumers outside the selected program.

    Reuse all file-entry, test, framework, config and static path evidence used
    by E003. Only error-free, explicitly modular consumers with resolved imports
    inside the analyzed scope qualify. Classic global scripts, opaque loaders
    and unresolved dependency/alias boundaries retain their earlier evidence.
    Explicit exclusions define the selected program (e.g. production without
    tests); this does not assert that excluded callers are globally absent.
    """
    if not ts_raw_imports or analysis_errors or not project_root:
        return ts_raw_imports, set()
    exclude_root = _resolve_exclude_root(files, project_root)
    analyzed = _analysed_ts_files(files, exclude_folders, exclude_root)
    if not analyzed:
        return ts_raw_imports, set()
    entry_files = _discover_ts_reachability_entry_files(
        files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
    )
    entry_files.update(
        os.path.realpath(str(path)) for path in browser_entry_points or ()
    )
    if not entry_files:
        return ts_raw_imports, set()

    candidates = {
        row["file"]
        for row in find_dead_ts_files(
            files,
            exclude_folders,
            importers_of,
            wildcard_edges,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            browser_entry_points=browser_entry_points,
            framework_entry_points=framework_entry_points,
        )
    }
    if not candidates or len(candidates) > 512:
        return ts_raw_imports, set()
    # A reachable computed loader can select any otherwise disconnected module.
    # An absent static edge is not proof of absence. Bound this additional proof
    # independently of the candidate count, and decline it on incomplete input.
    possible_loaders = analyzed - candidates
    if len(possible_loaders) > 1024:
        return ts_raw_imports, set()
    total_bytes = 0
    for path in sorted(possible_loaders):
        try:
            if os.path.getsize(path) > 1_000_000:
                return ts_raw_imports, set()
        except OSError:
            return ts_raw_imports, set()
        source, root = _load_entry_config_ast(path)
        if source is None or root is None or root.has_error:
            return ts_raw_imports, set()
        total_bytes += len(source)
        if total_bytes > 8_000_000 or _has_opaque_ts_loads(source, root):
            return ts_raw_imports, set()
    definitions_by_file = defaultdict(list)
    for definition in defs.values():
        definitions_by_file[os.path.realpath(str(definition.filename))].append(
            definition
        )
    imports_by_file = {
        os.path.realpath(str(path)): imports for path, imports in ts_raw_imports.items()
    }
    unresolved_names = set()
    for importer, imports in imports_by_file.items():
        for item in imports:
            specifier = item.get("source", "")
            if _resolve_ts_import(item, importer, monorepo_resolver) is None:
                tail = specifier.split("?", 1)[0].rsplit("/", 1)[-1].lstrip("#")
                unresolved_names.add(Path(tail).stem)

    dead_modules = set()
    for path in sorted(candidates):
        if path not in imports_by_file or Path(path).stem in unresolved_names:
            continue
        try:
            if os.path.getsize(path) > 1_000_000:
                continue
        except OSError:
            continue
        source, root = _load_entry_config_ast(path)
        if (
            source is None
            or root is None
            or root.has_error
            or len(source) > 1_000_000
            or not any(
                child.type in {"import_statement", "export_statement"}
                for child in root.named_children
            )
        ):
            continue
        total_bytes += len(source)
        if total_bytes > 8_000_000:
            return ts_raw_imports, set()
        if any(
            any(
                signal != "type-only declaration"
                for signal in getattr(definition, "framework_signals", ())
            )
            or _export_read_by_loading_tool(definition)
            for definition in definitions_by_file[path]
        ):
            continue
        if any(
            (
                resolved := _resolve_ts_import(item, path, monorepo_resolver)
            )
            is None
            or os.path.realpath(resolved) not in analyzed
            for item in imports_by_file[path]
        ):
            continue
        if not _has_opaque_ts_loads(source, root):
            dead_modules.add(path)
    if not dead_modules:
        return ts_raw_imports, set()
    return {
        path: imports
        for path, imports in ts_raw_imports.items()
        if os.path.realpath(str(path)) not in dead_modules
    }, dead_modules


def find_unused_ts_exports(
    demoted_exports,
    wildcard_edges,
    files=None,
    exclude_folders=None,
    project_root: str | None = None,
    workspace_inventory=None,
):
    if not demoted_exports:
        return []

    candidate_files: list[str] = [str(defn.filename) for defn in demoted_exports]
    for reexporter, sources in wildcard_edges.items():
        candidate_files.append(reexporter)
        candidate_files.extend(sources)
    analysis_files = files if files is not None else candidate_files
    analysis_root = _resolve_exclude_root(analysis_files, project_root)
    entry_points = _discover_ts_reachability_entry_files(
        analysis_files,
        project_root=project_root,
        workspace_inventory=workspace_inventory,
        exclude_folders=exclude_folders,
        include_dev_roots=False,
        # The export surface requires a real Next project and route path.
        # Filename-only roots remain available to file-liveness analysis.
        require_nextjs_project=True,
    )

    api_surface = set()
    if wildcard_edges:
        reexported_from = defaultdict(set)
        all_wildcard_nodes = set()
        for reexporter, sources in wildcard_edges.items():
            reexp_real = os.path.realpath(reexporter)
            all_wildcard_nodes.add(reexp_real)
            for src in sources:
                src_real = os.path.realpath(src)
                all_wildcard_nodes.add(src_real)
                reexported_from[reexp_real].add(src_real)

        queue = [
            node
            for node in all_wildcard_nodes
            if _is_ts_reachability_root(node, entry_points)
        ]
        visited = set(queue)
        while queue:
            current = queue.pop()
            for child in reexported_from.get(current, ()):
                api_surface.add(child)
                if child not in visited:
                    visited.add(child)
                    queue.append(child)

    findings = []
    for defn in demoted_exports:
        if defn.references <= 0:
            continue
        fname = str(defn.filename)
        if _is_ts_reachability_root(fname, entry_points):
            continue
        if _is_ts_non_library_source(fname, analysis_root):
            continue
        if defn.type == "method" or is_text_fixture(fname):
            continue
        if os.path.realpath(fname) in api_surface:
            continue
        if is_nextjs_convention_export(defn.simple_name, fname, project_root=project_root):
            continue
        confidence, factors = export_finding_confidence()
        findings.append(
            {
                "rule_id": "SKY-E004",
                "confidence": confidence,
                "confidence_factors": factors,
                "name": defn.simple_name,
                "message": (
                    f"Unnecessary `export` on `{defn.simple_name}` "
                    f"(used internally but not imported by any other file)"
                ),
                "file": fname,
                "line": defn.line,
                "type": defn.type,
                "severity": "LOW",
                "category": "DEAD_CODE",
            }
        )
    return findings


def _is_ts_non_library_source(filename: str, project_root: Path | None) -> bool:
    """Examples, demos, tests and benchmarks are not a package's API."""
    if project_root is None:
        return False
    try:
        relative = Path(filename).resolve().relative_to(project_root)
    except (OSError, RuntimeError, ValueError):
        return False
    if any(
        part.lower() in {"example", "examples", "playground", "demos"}
        for part in relative.parts[:-1]
    ):
        return True
    return get_non_library_dir_kind(filename, project_root) is not None
