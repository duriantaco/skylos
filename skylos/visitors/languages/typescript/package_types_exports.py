"""Wildcard package exports that publish declarations but not values."""

from __future__ import annotations

import os
from pathlib import Path

from .package_export_config import _config
from .resolve import _matches_abs_globs

MAX_EXPORT_PATTERNS = 128
MAX_EXPORT_TRAVERSAL_STEPS = 512
MAX_EXPORT_TRAVERSAL_DEPTH = 16
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_TYPE_CONDITIONS = frozenset({"types", "typings"})
_SOURCE_TO_DECL_SUFFIX = {
    ".ts": ".d.ts",
    ".tsx": ".d.ts",
    ".js": ".d.ts",
    ".jsx": ".d.ts",
    ".mts": ".d.mts",
    ".mjs": ".d.mts",
    ".cts": ".d.cts",
    ".cjs": ".d.cts",
}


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


def _is_valid_capture(capture: str) -> bool:
    if not capture or "%" in capture:
        return False
    return not any(
        part in {".", "..", "node_modules"} for part in capture.split("/")
    )


def pattern_capture(pattern: str, value: str) -> str | None:
    if not isinstance(pattern, str) or pattern.count("*") != 1:
        return None
    before, after = pattern.split("*")
    if len(value) < len(before) + len(after):
        return None
    if not (value.startswith(before) and value.endswith(after)):
        return None
    end = len(value) - len(after) if after else len(value)
    capture = value[len(before) : end]
    return capture if _is_valid_capture(capture) else None


def selected_export_key(
    exports: dict,
    key: str,
    subpath: str,
    *,
    wildcard_keys: tuple[str, ...] | None = None,
) -> bool:
    if subpath in exports:
        return key == subpath
    candidates = (
        wildcard_keys
        if wildcard_keys is not None
        else tuple(
            candidate
            for candidate in exports
            if isinstance(candidate, str) and candidate.count("*") == 1
        )
    )
    patterns = [
        candidate
        for candidate in candidates
        if pattern_capture(candidate, subpath) is not None
    ]
    if not patterns:
        return False
    winner = max(
        patterns, key=lambda candidate: (len(candidate.split("*")[0]), len(candidate))
    )
    return key == winner


def _capturing_dict_targets(mapping: dict, condition, budget: dict, visited: set[int], depth: int):
    obj_id = id(mapping)
    if obj_id in visited:
        return
    visited.add(obj_id)
    for key, target in mapping.items():
        if budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
            budget["truncated"] = True
            return
        if isinstance(key, str) and not key.startswith("."):
            yield from _capturing_targets(
                target,
                key if condition is None else condition,
                state=budget,
                seen_ids=visited,
                depth=depth + 1,
            )
            if key == "default" and (target is None or isinstance(target, str)):
                break


def _capturing_list_targets(items: list, condition, budget: dict, visited: set[int], depth: int):
    obj_id = id(items)
    if obj_id in visited:
        return
    visited.add(obj_id)
    for item in items:
        if budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
            budget["truncated"] = True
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
    budget = state if state is not None else {"steps": 0, "truncated": False}
    visited = seen_ids if seen_ids is not None else set()
    if depth > MAX_EXPORT_TRAVERSAL_DEPTH or budget["steps"] >= MAX_EXPORT_TRAVERSAL_STEPS:
        budget["truncated"] = True
        return
    budget["steps"] += 1
    if isinstance(value, str):
        if value.count("*") == 1:
            yield condition, value
    elif isinstance(value, dict):
        yield from _capturing_dict_targets(value, condition, budget, visited, depth)
    elif isinstance(value, list):
        yield from _capturing_list_targets(value, condition, budget, visited, depth)


def _all_targets_types_only(targets: list[tuple[object, str]]) -> bool:
    return bool(targets) and all(
        condition in _TYPE_CONDITIONS or target.endswith(_DECLARATION_SUFFIXES)
        for condition, target in targets
    )


def is_types_only_export(value) -> bool:
    state = {"steps": 0, "truncated": False}
    targets = list(_capturing_targets(value, state=state))
    return not state["truncated"] and _all_targets_types_only(targets)


def _wildcard_export_keys(exports: dict) -> list[str]:
    return [
        key
        for key in exports
        if safe_relative_target(key) and key.count("*") == 1
    ]


def _declaration_targets_for_value(value, traversal_state: dict) -> list[str]:
    targets = list(_capturing_targets(value, state=traversal_state))
    if traversal_state["truncated"] or not _all_targets_types_only(targets):
        return []
    return [
        target
        for _condition, target in targets
        if safe_relative_target(target)
        and target.split("*")[1].endswith(_DECLARATION_SUFFIXES)
    ]


def _types_only_key_targets_with_status(
    exports,
) -> tuple[list[tuple[str, str]], bool]:
    """``(export_key, declaration_target)`` pairs for types-only wildcard keys."""
    if not isinstance(exports, dict):
        return [], False
    wildcard_keys = _wildcard_export_keys(exports)
    truncated = len(wildcard_keys) > MAX_EXPORT_PATTERNS
    traversal_state = {"steps": 0, "truncated": False}
    found: list[tuple[str, str]] = []
    for key in wildcard_keys[:MAX_EXPORT_PATTERNS]:
        for target in _declaration_targets_for_value(exports[key], traversal_state):
            found.append((key, target))
        if traversal_state["truncated"]:
            truncated = True
            break
    return found, truncated or bool(traversal_state["truncated"])


def _types_only_targets_with_status(exports) -> tuple[list[str], bool]:
    """Declaration targets of wildcard keys that expose types, not values.

    ``"./*": {"types": "./dist/types/*.d.ts"}`` publishes one declaration file
    per module; a runtime target that does not capture the module
    (``"default": "./dist/index.js"``) does not expose its values either.
    """
    key_targets, truncated = _types_only_key_targets_with_status(exports)
    return [target for _key, target in key_targets], truncated


def _within(path, directory):
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


_DEFAULT_EXCLUDED_PARTS = frozenset({"node_modules", "bower_components", "jspm_packages"})


class _DeclSourceSelection:
    """Tsconfig ``files``/``include``/``exclude`` + transitive import membership."""

    __slots__ = ("files", "exclude", "include", "program_files")

    def __init__(self, selection: dict) -> None:
        self.files = (
            frozenset(os.path.realpath(path) for path in selection["files"])
            if "files" in selection
            else None
        )
        self.exclude = tuple(selection.get("exclude", ()))
        self.include = tuple(selection["include"]) if "include" in selection else None
        self.program_files: frozenset[str] | None = None

    def matches_root(self, real_path: str) -> bool:
        if any(part in _DEFAULT_EXCLUDED_PARTS for part in Path(real_path).parts):
            return False
        if self.files is not None and real_path in self.files:
            return True
        if self.exclude and _matches_abs_globs(real_path, self.exclude):
            return False
        if self.include is not None:
            return _matches_abs_globs(real_path, self.include)
        return self.files is None

    def expand_program(
        self, analysed, project_root: Path, *, program_memo: dict | None = None
    ) -> None:
        if self.files is None and self.include is None and not self.exclude:
            return
        from .package_types_program import expand_tsconfig_program_files

        roots = [
            real
            for path in analysed
            if self.matches_root(real := os.path.realpath(path))
        ]
        self.program_files = expand_tsconfig_program_files(
            roots, project_root, memo=program_memo
        )

    def matches(self, path: str) -> bool:
        real_path = os.path.realpath(path)
        if self.program_files is not None:
            return real_path in self.program_files
        return self.matches_root(real_path)

    def inferred_root_dir(self, root: Path, analysed) -> Path | None:
        root_str = str(root)
        parents = [
            os.path.dirname(os.path.realpath(path))
            for path in analysed
            if _within(path, root_str)
            and not path.endswith(_DECLARATION_SUFFIXES)
            and self.matches(path)
        ]
        if not parents:
            return None
        try:
            return Path(os.path.commonpath(parents))
        except ValueError:
            return None

    @staticmethod
    def emits_declarations(options: dict) -> bool:
        if options.get("noEmit") is True or "outFile" in options:
            return False
        return (
            options.get("declaration") is not False
            or options.get("emitDeclarationOnly") is True
        )

    def decl_base(
        self, options: dict, root: Path, emitted: Path, analysed
    ) -> tuple[str | None, bool]:
        if not self.emits_declarations(options):
            return None, True
        out_dir = options.get("declarationDir", options.get("outDir"))
        if not isinstance(out_dir, Path):
            return None, False
        if emitted != out_dir and not emitted.is_relative_to(out_dir):
            return None, False
        root_dir = options.get("rootDir")
        if not isinstance(root_dir, Path):
            root_dir = self.inferred_root_dir(root, analysed)
        if not isinstance(root_dir, Path):
            return None, True
        base = str(root_dir / emitted.relative_to(out_dir))
        has_match = any(_within(path, base) and self.matches(path) for path in analysed)
        return (base if has_match else None), True


def _tsconfig_decl_base(
    root: Path,
    project: Path,
    parts: list[str],
    analysed,
    *,
    config_memo: dict | None,
    config_state: dict | None,
) -> tuple[list[tuple[str, _DeclSourceSelection | None]], bool]:
    emitted = root.joinpath(*parts)
    saw_authoritative = False
    selection_cache = (
        config_state.setdefault("selections", {}) if config_state is not None else {}
    )
    program_memo = (
        config_state.setdefault("program_memo", {}) if config_state is not None else None
    )
    for name in ("tsconfig.build.json", "tsconfig.json"):
        cfg_path = root / name
        if not cfg_path.is_file():
            continue
        config = _config(cfg_path, project, memo=config_memo, state=config_state)
        if config is None:
            continue
        selection = selection_cache.get(cfg_path)
        if selection is None:
            selection = _DeclSourceSelection(config[1])
            selection.expand_program(analysed, project, program_memo=program_memo)
            selection_cache[cfg_path] = selection
        base, authoritative = selection.decl_base(config[0], root, emitted, analysed)
        saw_authoritative |= authoritative
        if base is not None:
            return [(base, selection)], True
    return [], saw_authoritative


def _ancestor_decl_base(
    root: Path, project: Path, parts: list[str], analysed
) -> list[tuple[str, _DeclSourceSelection | None]]:
    if not parts:
        base = str(root)
        return [(base, None)] if any(_within(path, base) for path in analysed) else []
    ancestors = [root, *(parent for parent in root.parents if parent.is_relative_to(project))]
    for start in range(len(parts)):
        tail = parts[start:]
        for ancestor in ancestors:
            base = str(ancestor.joinpath(*tail))
            if any(_within(path, base) for path in analysed):
                return [(base, None)]
    return []


def _declaration_source_bases(
    package_root,
    prefix,
    analysed,
    project_root,
    *,
    config_memo: dict | None = None,
    config_state: dict | None = None,
):
    """Source folders whose modules a declaration prefix (``dist/types/x/``)
    publishes: the tsconfig ``outDir``→``rootDir`` layout when the package
    states one, else the nearest existing folder named by the prefix's tail
    (``x``) beside the package or one of its parents in the project."""
    root = Path(package_root).resolve()
    project = Path(project_root).resolve()
    parts = [part for part in prefix.strip("/").split("/") if part]
    found, saw_authoritative = _tsconfig_decl_base(
        root, project, parts, analysed, config_memo=config_memo, config_state=config_state
    )
    if found or saw_authoritative:
        return found
    return _ancestor_decl_base(root, project, parts, analysed)


def _target_directory(target: str) -> str:
    before_star = target[2:].split("*", 1)[0]
    return before_star.rsplit("/", 1)[0] + "/" if "/" in before_star else ""


def _emitted_declaration_rel(rel_path: str) -> str | None:
    if rel_path.endswith(_DECLARATION_SUFFIXES):
        return None
    stem, ext = os.path.splitext(rel_path)
    decl_ext = _SOURCE_TO_DECL_SUFFIX.get(ext.lower())
    return None if decl_ext is None else stem + decl_ext


def _matched_decl_subpath(
    path: str, base: str, directory: str, target: str
) -> str | None:
    if not _within(path, base):
        return None
    rel = os.path.relpath(path, base).replace(os.sep, "/")
    if not rel or rel == "." or rel.startswith(".."):
        return None
    decl_rel = _emitted_declaration_rel(rel)
    if decl_rel is None:
        return None
    return pattern_capture(target, f"./{directory}{decl_rel}")


def _collect_types_only_for_base(
    exports: dict,
    key_target: tuple[str, str],
    base_dir: tuple[str, str, _DeclSourceSelection | None],
    analysed,
    wildcard_keys: tuple[str, ...],
) -> set[str]:
    key, target = key_target
    directory, base, selection = base_dir
    matched: set[str] = set()
    for path in analysed:
        if selection is not None and not selection.matches(path):
            continue
        capture = _matched_decl_subpath(path, base, directory, target)
        if capture is None:
            continue
        subpath = key.replace("*", capture)
        if selected_export_key(exports, key, subpath, wildcard_keys=wildcard_keys):
            matched.add(path)
    return matched


def types_only_pattern_files_with_status(
    package_root, exports, analysed, project_root
) -> tuple[set[str], bool]:
    """Return ``(matched_files, truncated)`` for types-only wildcard exports."""
    key_targets, truncated = _types_only_key_targets_with_status(exports)
    if not key_targets:
        return set(), truncated
    wildcard_keys = tuple(
        candidate
        for candidate in exports
        if isinstance(candidate, str) and candidate.count("*") == 1
    )
    result: set[str] = set()
    config_memo: dict = {}
    config_state = {"steps": 0, "truncated": False}
    for key, target in key_targets:
        directory = _target_directory(target)
        for base, selection in _declaration_source_bases(
            package_root,
            directory,
            analysed,
            project_root,
            config_memo=config_memo,
            config_state=config_state,
        ):
            result.update(
                _collect_types_only_for_base(
                    exports,
                    (key, target),
                    (directory, base, selection),
                    analysed,
                    wildcard_keys,
                )
            )
    return result, truncated or bool(config_state["truncated"])


def types_only_pattern_files(package_root, exports, analysed, project_root):
    """Analysed sources published only as declarations by a wildcard export.

    Their type exports are public API; their values are not importable
    through that subpath, so value checks still apply.
    """
    return types_only_pattern_files_with_status(
        package_root, exports, analysed, project_root
    )[0]
