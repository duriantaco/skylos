"""Project credential-use evidence from static Python import bindings."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
import re

from skylos.analysis.circular_deps import _absolute_from_module
from skylos.analysis.errors import analysis_error_payload
from skylos.analysis.file_worker import _parse_python_source, _read_python_source
from skylos.config import load_config
from skylos.rules.quality.logic_security import (
    HardcodedCredentialRule,
    _SECRET_KEY_NAME_SUFFIXES,
    _credential_literal_sources,
    _resolved_builtin_getattr_calls,
)
from skylos.rules.vibe_dictionary import build_vibe_dictionary


def _credential_call_prefilter(vibe_dict) -> re.Pattern[str]:
    names = sorted(
        {name.lower() for name in (vibe_dict.credential_var_names or ()) if name}
        | {"token"},
        key=len,
        reverse=True,
    )
    suffixes = sorted(
        {
            suffix.lower()
            for suffix in (vibe_dict.credential_var_suffixes or ())
            if suffix and suffix.lower() != "_key"
        }
        | {suffix.lower() for suffix in _SECRET_KEY_NAME_SUFFIXES},
        key=len,
        reverse=True,
    )
    parts: list[str] = []
    if names:
        parts.append(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")")
    if suffixes:
        parts.append(r"(?:" + "|".join(re.escape(s) for s in suffixes) + r")")
    kw_expr = "(?:" + "|".join(parts) + r")[ \t\r\n]*=" if parts else r"(?!)"
    return re.compile(rf"(?:{kw_expr})|\.\s*login\s*\(", re.IGNORECASE)


def _tree_has_credential_call(tree: ast.AST, rule: HardcodedCredentialRule) -> bool:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if rule._credential_keyword(keyword.arg):
                return True
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "login"
            and len(node.args) >= 2
            and not any(isinstance(arg, ast.Starred) for arg in node.args[:2])
        ):
            return True
    return False


def collect_project_credential_sources(
    files, modmap, *, project_root=None, config_file=None, analysis_errors=None
):
    """Return literal locations that can reach credential arguments.

    Lazily parse and index only Python modules that contain a candidate
    credential-keyword/login call or are imported by one. No project code is
    imported or executed. Unknown imports provide no credential evidence.
    """
    module_files: dict[str, list[Path]] = defaultdict(list)
    file_entries: list[tuple[Path, str]] = []
    for raw_file in files:
        file = Path(raw_file)
        if file.suffix not in {".py", ".pyi", ".pyw"}:
            continue
        module_name = modmap.get(file, modmap.get(str(file), ""))
        if not module_name:
            continue
        module_files[module_name].append(file)
        file_entries.append((file, module_name))

    if not file_entries:
        return {}

    dir_rules: dict[Path, tuple[HardcodedCredentialRule, re.Pattern[str]]] = {}

    def _rule_for_file(file: Path):
        parent = file.parent
        cached = dir_rules.get(parent)
        if cached is not None:
            return cached
        cfg = load_config(file, config_file=config_file)
        vibe_dict = build_vibe_dictionary(cfg.get("vibe"))
        entry = (HardcodedCredentialRule(vibe_dict), _credential_call_prefilter(vibe_dict))
        dir_rules[parent] = entry
        return entry

    modules: dict[str, list] = defaultdict(list)
    loaded_modules: set[str] = set()
    loaded_files: dict[Path, tuple] = {}
    literals: dict[int, tuple[str, int, int]] = {}
    scans = []
    errors = analysis_errors if analysis_errors is not None else []
    resolutions = {}
    active = set()
    depth_error_reported = False

    def _load_file(
        file: Path,
        module_name: str,
        *,
        source: str | None = None,
        tree: ast.AST | None = None,
    ):
        if file in loaded_files:
            return loaded_files[file]
        try:
            rule, _prefilter = _rule_for_file(file)
            if tree is None:
                if source is None:
                    source = _read_python_source(file, project_root)
                tree = _parse_python_source(source, file)
            absolute = str(file.absolute())
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    literals[id(node)] = (absolute, node.lineno, node.col_offset)

            registered: list[tuple] = []

            def register(scan, export, module=module_name, filename=absolute):
                registered.append((filename, scan, export))
                modules[module].append(export)

            _credential_literal_sources(
                tree,
                rule._credential_keyword,
                _resolved_builtin_getattr_calls(tree),
                imported_sources=import_resolver(module_name, absolute),
                resolver_callback=register,
            )
            entry = registered[0] if registered else None
        except Exception as error:
            errors.append(
                analysis_error_payload(file, error, kind="credential_source_analysis")
            )
            entry = None
        loaded_files[file] = entry
        return entry

    def _ensure_module_loaded(module_name: str) -> None:
        if module_name in loaded_modules:
            return
        loaded_modules.add(module_name)
        for mod_file in module_files.get(module_name, ()):
            _load_file(mod_file, module_name)

    def resolve_qualified(parts, constructor_sources=None):
        nonlocal depth_error_reported
        if len(active) >= 32:
            if not depth_error_reported:
                errors.append(
                    analysis_error_payload(
                        project_root or ".",
                        RuntimeError(
                            "Credential import resolution exceeded 32 modules"
                        ),
                        kind="credential_source_analysis",
                    )
                )
                depth_error_reported = True
            return set()
        for stop in range(len(parts), 0, -1):
            module = ".".join(parts[:stop])
            if module not in module_files:
                continue
            suffix = tuple(parts[stop:])
            if not suffix:
                return set()
            query = (module, suffix, constructor_sources)
            if query in resolutions:
                return resolutions[query]
            if query in active:
                return set()
            _ensure_module_loaded(module)
            active.add(query)
            try:
                result = set()
                for export in modules.get(module, ()):
                    result.update(
                        export(suffix, constructor_sources=constructor_sources)
                    )
            finally:
                active.remove(query)
            resolutions[query] = result
            return result
        return set()

    def import_resolver(module_name, file):
        def resolve_import(statement, local_name, suffix, constructor_sources=None):
            result = set()
            for alias in statement.names:
                bound = alias.asname or (
                    alias.name.split(".")[0]
                    if isinstance(statement, ast.Import)
                    else alias.name
                )
                if bound != local_name or alias.name == "*":
                    continue
                if isinstance(statement, ast.Import):
                    origin = alias.name if alias.asname else alias.name.split(".")[0]
                else:
                    origin = _absolute_from_module(statement, module_name, file)
                    if not origin:
                        continue
                    origin = f"{origin}.{alias.name}"
                result.update(
                    resolve_qualified(
                        (*origin.split("."), *suffix), constructor_sources
                    )
                )
            return result

        return resolve_import

    for file, module_name in file_entries:
        try:
            rule, prefilter = _rule_for_file(file)
            source = _read_python_source(file, project_root)
        except Exception as error:
            errors.append(
                analysis_error_payload(file, error, kind="credential_source_analysis")
            )
            continue
        if "(" not in source or not prefilter.search(source):
            continue
        try:
            tree = _parse_python_source(source, file)
        except Exception as error:
            errors.append(
                analysis_error_payload(file, error, kind="credential_source_analysis")
            )
            continue
        if not _tree_has_credential_call(tree, rule):
            continue
        entry = _load_file(file, module_name, source=source, tree=tree)
        if entry is not None:
            scans.append((entry[0], entry[1]))

    used = set()
    for file, scan in scans:
        try:
            used.update(scan())
        except Exception as error:
            errors.append(
                analysis_error_payload(file, error, kind="credential_source_analysis")
            )
    locations = defaultdict(set)
    for literal in used:
        if literal in literals:
            file, line, column = literals[literal]
            locations[file].add((line, column))
    return {file: sorted(values) for file, values in locations.items()}
