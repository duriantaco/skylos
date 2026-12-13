from __future__ import annotations

import ast
import re
from pathlib import Path

from skylos.core.grep_search_state import grep_evidence_strategy, limit_grep_evidence
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.core.notebook_sources import is_notebook, notebook_tree
from skylos.core.python_local_bindings import local_binding_reads, module_binding_reads

from skylos.core.grep_verify_common import (
    _deduplicate_grep_results,
    _filter_other_owner_same_method_calls,
    _grep_line_content,
    _grep_line_number,
    _grep_line_path,
    _is_python_source_reference,
    _run_grep,
    filter_grep_results,
    is_substring_match,
    module_candidates,
    parameter_owner_name,
    repo_relative_path,
)
from skylos.core.grep_verify_strategies import (
    _MAX_RESULTS_PER_STRATEGY,
    _STRONG_ALIVE_STRATEGIES,
)


_PYTHON_REFERENCE_GLOBS = ["*.py", "*.pyi", "*.ipynb"]


def _strategy_search(strategy, *args, **kwargs):
    with grep_evidence_strategy(strategy):
        return _run_grep(*args, **kwargs)


def _parameter_contract_search(
    finding: dict,
    project_root: str,
    *,
    simple_name: str,
    owner_simple_name: str,
    file_path: str,
    max_per_strategy: int,
) -> dict[str, list[str]]:
    """Collect owner-aware evidence for a lexical parameter binding."""
    results: dict[str, list[str]] = {}
    if not owner_simple_name:
        return results

    callback_pattern = rf"callback\s*=\s*(?:[\w\.]+\.)*{re.escape(owner_simple_name)}\b"
    callback_refs = _strategy_search(
        "callback_registrations",
        callback_pattern,
        project_root,
        use_regex=True,
        include_globs=["*.py"],
        max_results=max_per_strategy,
    )
    if callback_refs:
        results["callback_registrations"] = limit_grep_evidence(
            callback_refs, max_per_strategy, strategy="callback_registrations"
        )

    signature_pattern = (
        rf"def\s+{re.escape(owner_simple_name)}\s*\([^)]*\b{re.escape(simple_name)}\b"
    )
    signature_refs = _strategy_search(
        "signature_overrides",
        signature_pattern,
        project_root,
        use_regex=True,
        include_globs=["*.py"],
        max_results=max_per_strategy * 2,
    )
    if signature_refs:
        override_refs = []
        line_value = finding.get("line", 0)
        line_num = int(line_value) if isinstance(line_value, (int, float)) else 0
        for ref in signature_refs:
            match_file = _grep_line_path(ref)
            match_line = _grep_line_number(ref)
            if not match_file or match_line is None:
                continue
            if match_file == file_path and abs(match_line - line_num) <= 3:
                continue
            override_refs.append(ref)
        if override_refs:
            results["signature_overrides"] = limit_grep_evidence(
                override_refs, max_per_strategy, strategy="signature_overrides"
            )

    return _deduplicate_grep_results(results)


_MAX_IMPORTER_BYTES = 512 * 1024
_MAX_IMPORTER_FILES = 500


def _parsed_hit_files(hits: list[str], project_root: str):
    seen: set[str] = set()
    for hit in hits:
        path = _grep_line_path(hit)
        if not path or path in seen:
            continue
        seen.add(path)
        file_path = Path(path)
        if not file_path.is_absolute():
            file_path = Path(project_root) / file_path
        source = read_text_no_symlink(
            file_path, max_bytes=_MAX_IMPORTER_BYTES, encoding="utf-8", errors="ignore"
        )
        if not source:
            continue
        if is_notebook(file_path):
            tree = notebook_tree(source)
            if tree is not None:
                yield path, tree
            continue
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        yield path, tree


def _confirmed_from_imports(
    hits: list[str], project_root: str, module_name: str, name: str
) -> list[str]:
    confirmed: list[str] = []
    for path, tree in _parsed_hit_files(hits, project_root):
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module == module_name
                and any(alias.name == name for alias in node.names)
            ):
                confirmed.append(f"{path}:{node.lineno}: from {module_name} import {name}")
                break
    return confirmed


def _confirmed_qualified_references(
    hits: list[str], project_root: str, qualified: str
) -> list[str]:
    confirmed: list[str] = []
    for path, tree in _parsed_hit_files(hits, project_root):
        for node in ast.walk(tree):
            if _dotted_name(node) == qualified or (
                isinstance(node, ast.Constant) and node.value == qualified
            ):
                confirmed.append(f"{path}:{node.lineno}: {qualified}")
                break
    return confirmed


def _runs_file_as_main(grep_line: str, rel_file: str, simple_name: str) -> bool:
    """A command line that runs ``rel_file`` with the Python interpreter.

    Python executes the file as ``__main__``, so the command reads none of
    its variables unless it names one.
    """
    content = _grep_line_content(grep_line)
    if re.search(rf"\b{re.escape(simple_name)}\b", content):
        return False
    pattern = (
        r"(?:^|[\s\"'`(;&|=])(?:[\w.+-]*/)*python(?:\d+(?:\.\d+)*)?"
        r"(?:\s+-[A-Za-z]\S*)*\s+[\"']?(?:\./)?"
        rf"{re.escape(rel_file)}(?![\w./-])"
    )
    return re.search(pattern, content) is not None


def _only_attribute_reads(grep_line: str, simple_name: str) -> bool:
    """Every occurrence on this analysed source line is ``something.NAME``.

    Static analysis already classified those receivers and proved they read
    other objects; notebooks are not analysed, so their lines still count.
    """
    path = _grep_line_path(grep_line)
    if not path.endswith((".py", ".pyi")):
        return False
    content = _grep_line_content(grep_line)
    found = False
    for match in re.finditer(rf"\b{re.escape(simple_name)}\b", content):
        found = True
        if not content[: match.start()].rstrip().endswith("."):
            return False
    return found


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not parts or not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _local_variable_evidence(
    finding: dict,
    project_root: str,
    *,
    simple_name: str,
    file_path: str,
    max_per_strategy: int,
) -> dict[str, list[str]] | None:
    """Complete evidence for a function-local variable, or None if not local.

    Reads come from the owning function's syntax tree; other frames can read
    the local only through ``f_locals`` with its name as a string.
    """
    line = finding.get("line")
    reads = local_binding_reads(file_path, simple_name, line)
    if reads is None:
        return None
    results: dict[str, list[str]] = {}
    if reads:
        results["references"] = [
            f"{file_path}:{number}:{simple_name}" for number in reads[:max_per_strategy]
        ]
        return results
    quotes = "\"'"
    frame_reads = _strategy_search(
        "string_dispatch",
        rf"f_locals.*[{quotes}]{re.escape(simple_name)}[{quotes}]",
        project_root,
        use_regex=True,
        include_globs=["*.py"],
        max_results=max_per_strategy,
    )
    if frame_reads:
        results["string_dispatch"] = limit_grep_evidence(
            frame_reads, max_per_strategy, strategy="string_dispatch"
        )
    return results


def _module_scoped_references(
    finding: dict,
    project_root: str,
    *,
    simple_name: str,
    file_path: str,
    own_reads: list[int],
    max_per_strategy: int,
) -> list[str]:
    """Reads that can reach a module variable no other module star-imports.

    A bare name resolves in its own module, so equal spellings in other
    modules are other bindings. Attribute loads and notebooks keep counting.
    """
    usages = [f"{file_path}:{number}:{simple_name}" for number in own_reads]
    escaped = re.escape(simple_name)
    searches = [(rf"\b{escaped}\b", ["*.ipynb"])]
    if not finding.get("attribute_reads_resolved"):
        searches.append((rf"\.[[:space:]]*{escaped}\b", ["*.py", "*.pyi"]))
    for pattern, globs in searches:
        refs = _strategy_search(
            "references",
            pattern,
            project_root,
            use_regex=True,
            include_globs=globs,
            max_results=max_per_strategy * 2,
        )
        refs = [
            ref
            for ref in refs or []
            if not is_substring_match(ref, simple_name)
            and _is_python_source_reference(ref, simple_name)
        ]
        _defs, found = filter_grep_results(refs, finding)
        usages.extend(found)
    return usages


def _confirmed_name_imports(
    hits: list[str],
    project_root: str,
    module_names: list[str],
    name: str,
    *,
    is_package: bool,
) -> list[str]:
    """Import lines that can bind ``name`` from one of ``module_names``."""
    tails = {candidate.rsplit(".", 1)[-1] for candidate in module_names}
    confirmed: list[str] = []
    parsed: set[str] = set()
    for path, tree in _parsed_hit_files(hits, project_root):
        parsed.add(path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            if not any(alias.name == name for alias in node.names):
                continue
            if node.module is None:
                if not is_package:
                    continue
            elif node.module.rsplit(".", 1)[-1] not in tails:
                continue
            confirmed.append(f"{path}:{node.lineno}: import {name}")
            break
    confirmed.extend(hit for hit in hits if _grep_line_path(hit) not in parsed)
    return confirmed


def _module_scoped_imports(
    finding: dict,
    project_root: str,
    module_names: list[str],
    name: str,
    *,
    is_package: bool,
) -> list[str]:
    """Imports of ``name`` from the defining module, on one line or several."""
    tails = sorted({candidate.rsplit(".", 1)[-1] for candidate in module_names})
    patterns = [rf"import.*\b{re.escape(name)}\b"]
    for tail in tails:
        patterns.append(
            rf"from[[:space:]]+[.[:alnum:]_]*\b{re.escape(tail)}[[:space:]]+import"
        )
    if is_package:
        patterns.append(r"from[[:space:]]+[.]+[[:space:]]+import")
    hits: list[str] = []
    for pattern in patterns:
        importers = _strategy_search(
            "imports",
            pattern,
            project_root,
            use_regex=True,
            include_globs=["*.py"],
            max_results=_MAX_IMPORTER_FILES,
        )
        hits.extend(
            limit_grep_evidence(
                importers or [], _MAX_IMPORTER_FILES, strategy="imports"
            )
        )
    _defs, usages = filter_grep_results(hits, finding)
    return _confirmed_name_imports(
        usages, project_root, module_names, name, is_package=is_package
    )


def _own_import_dispatch(
    hits: list[str], file_path: str, project_root: str
) -> list[str]:
    own = Path(file_path).resolve()
    matches = []
    for hit in hits:
        path = Path(_grep_line_path(hit))
        if (Path(project_root) / path).resolve() != own and path.resolve() != own:
            continue
        # A singleton list in PEP 810 metadata can look like a dictionary lookup.
        if re.fullmatch(
            r"""\s*__lazy_modules__\s*(?::[^=]+)?=\s*\[["'][^"']+["']\]\s*(?:#.*)?""",
            _grep_line_content(hit),
        ):
            continue
        matches.append(hit)
    return matches


def multi_strategy_search(
    finding: dict,
    project_root: str,
    *,
    max_per_strategy: int = _MAX_RESULTS_PER_STRATEGY,
    early_exit_threshold: int = 5,
    stop_after_strong_evidence: bool = True,
) -> dict[str, list[str]]:
    simple_name = finding.get("simple_name", finding.get("name", ""))
    full_name = finding.get("full_name", "")
    kind = finding.get("type", "")
    file_path = finding.get("file", "")

    if file_path:
        rel_file = repo_relative_path(file_path, project_root)
    else:
        rel_file = ""

    if file_path:
        module_names = module_candidates(file_path, project_root)
    else:
        module_names = []

    if kind == "parameter":
        owner_full_name = parameter_owner_name(finding)
    else:
        owner_full_name = ""

    if owner_full_name:
        owner_simple_name = owner_full_name.rsplit(".", 1)[-1]
    else:
        owner_simple_name = ""

    results: dict[str, list[str]] = {}

    if not simple_name or len(simple_name) <= 1:
        return results

    if kind == "parameter":
        return _parameter_contract_search(
            finding,
            project_root,
            simple_name=simple_name,
            owner_simple_name=owner_simple_name,
            file_path=file_path,
            max_per_strategy=max_per_strategy,
        )

    if kind == "variable" and file_path:
        local = _local_variable_evidence(
            finding,
            project_root,
            simple_name=simple_name,
            file_path=file_path,
            max_per_strategy=max_per_strategy,
        )
        if local is not None:
            return local

    def _should_early_exit() -> bool:
        if not stop_after_strong_evidence:
            return False
        for strategy in _STRONG_ALIVE_STRATEGIES:
            hits = results.get(strategy, [])
            if len(hits) >= early_exit_threshold:
                return True
        return False

    module_reads = None
    if kind == "variable" and file_path and finding.get("module_scoped_name"):
        module_reads = module_binding_reads(file_path, simple_name)

    boundary_pattern = rf"\b{simple_name}\b"
    if module_reads is not None:
        usages = _module_scoped_references(
            finding,
            project_root,
            simple_name=simple_name,
            file_path=file_path,
            own_reads=module_reads,
            max_per_strategy=max_per_strategy,
        )
        if usages:
            results["references"] = limit_grep_evidence(
                usages, max_per_strategy, strategy="references"
            )
    elif kind != "import":
        refs = _strategy_search(
            "references",
            boundary_pattern,
            project_root,
            use_regex=True,
            include_globs=_PYTHON_REFERENCE_GLOBS,
            max_results=max_per_strategy * 2,
        )
        if refs:
            refs = [
                r
                for r in refs
                if not is_substring_match(r, simple_name)
                and _is_python_source_reference(r, simple_name)
            ]
            refs = _filter_other_owner_same_method_calls(refs, finding)
            if finding.get("attribute_reads_resolved"):
                refs = [
                    ref for ref in refs if not _only_attribute_reads(ref, simple_name)
                ]
            _defs, usages = filter_grep_results(refs, finding)
            if usages:
                results["references"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="references"
                )
            elif _defs:
                results["references_definition_only"] = [
                    "(only the definition itself found, no usages)"
                ]

    if _should_early_exit():
        return _deduplicate_grep_results(results)

    if full_name and full_name != simple_name and kind != "import":
        qualified_refs = _strategy_search(
            "qualified_references",
            rf"\b{re.escape(full_name)}\b",
            project_root,
            use_regex=True,
            include_globs=_PYTHON_REFERENCE_GLOBS,
            max_results=max_per_strategy,
        )
        if qualified_refs:
            qualified_refs = [
                ref
                for ref in qualified_refs
                if _is_python_source_reference(ref, simple_name)
            ]
            _defs, usages = filter_grep_results(qualified_refs, finding)
            if usages:
                results["qualified_references"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="qualified_references"
                )

    if kind == "import":
        for module_name in module_names:
            importers = _strategy_search(
                "module_importers",
                rf"from[[:space:]]+{re.escape(module_name)}[[:space:]]+import",
                project_root,
                use_regex=True,
                include_globs=_PYTHON_REFERENCE_GLOBS,
                max_results=_MAX_IMPORTER_FILES,
            )
            importers = limit_grep_evidence(
                importers or [], _MAX_IMPORTER_FILES, strategy="imports"
            )
            confirmed = _confirmed_from_imports(
                importers, project_root, module_name, simple_name
            )
            if confirmed:
                results["imports"] = confirmed[:max_per_strategy]
                break
        for module_name in module_names:
            binding_refs = _strategy_search(
                "qualified_references",
                rf"\b{re.escape(module_name + '.' + simple_name)}\b",
                project_root,
                use_regex=True,
                include_globs=_PYTHON_REFERENCE_GLOBS,
                max_results=max_per_strategy,
            )
            if not binding_refs:
                continue
            _defs, usages = filter_grep_results(binding_refs, finding)
            usages = _confirmed_qualified_references(
                usages, project_root, f"{module_name}.{simple_name}"
            )
            if usages:
                results["qualified_references"] = limit_grep_evidence(
                    results.get("qualified_references", []) + usages,
                    max_per_strategy,
                    strategy="qualified_references",
                )
                break

    if kind in ("method", "function") and not finding.get("attribute_reads_resolved"):
        call_pattern = rf"\.{re.escape(simple_name)}[[:space:]]*\("
        call_refs = _strategy_search(
            "method_calls",
            call_pattern,
            project_root,
            use_regex=True,
            include_globs=_PYTHON_REFERENCE_GLOBS,
            max_results=max_per_strategy,
        )
        if call_refs:
            call_refs = [
                ref
                for ref in call_refs
                if _is_python_source_reference(ref, simple_name)
            ]
            call_refs = _filter_other_owner_same_method_calls(call_refs, finding)
            _defs, usages = filter_grep_results(call_refs, finding)
            if usages:
                results["method_calls"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="method_calls"
                )

    if module_reads is not None:
        usages = _module_scoped_imports(
            finding,
            project_root,
            module_names,
            simple_name,
            is_package=Path(file_path).name == "__init__.py",
        )
        if usages:
            results["imports"] = usages[:max_per_strategy]
    elif kind != "import":
        import_pattern = rf"import.*\b{simple_name}\b"
        import_refs = _strategy_search(
            "imports",
            import_pattern,
            project_root,
            use_regex=True,
            include_globs=["*.py"],
            max_results=max_per_strategy,
        )
        if import_refs:
            _defs, usages = filter_grep_results(import_refs, finding)
            if usages:
                results["imports"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="imports"
                )

    if _should_early_exit():
        return _deduplicate_grep_results(results)

    quote_chars = "\"'"
    dispatch_patterns = [
        rf"(getattr|setattr|hasattr|delattr)[[:space:]]*\([^,]+,[[:space:]]*[{quote_chars}]{re.escape(simple_name)}[{quote_chars}]",
        rf"\[[{quote_chars}]{re.escape(simple_name)}[{quote_chars}]\]",
        rf"\.[[:alnum:]_]+[[:space:]]*\([[:space:]]*[{quote_chars}]{re.escape(simple_name)}[{quote_chars}]",
        rf"[{quote_chars}]{re.escape(simple_name)}[{quote_chars}][[:space:]]*:[[:space:]]*[[:alnum:]_]+[[:space:]]*\(",
    ]
    own_module_only = kind == "import" and bool(file_path)
    for index, dp in enumerate(dispatch_patterns):
        dispatch_globs = ["*.py"]
        if own_module_only and index:
            dispatch_globs = [Path(file_path).name]
        dp_refs = _strategy_search(
            "string_dispatch",
            dp,
            project_root,
            use_regex=True,
            include_globs=dispatch_globs,
            max_results=max_per_strategy,
        )
        if dp_refs and own_module_only and index:
            dp_refs = _own_import_dispatch(dp_refs, file_path, project_root)
        if dp_refs:
            dp_refs = [
                r
                for r in dp_refs
                if not any(pat in r for pat in ["TypeVar(", "TypeAlias", "Literal["])
            ]
            _defs, usages = filter_grep_results(dp_refs, finding)
            if usages:
                combined = _deduplicate_grep_results(
                    {"string_dispatch": results.get("string_dispatch", []) + usages}
                )["string_dispatch"]
                results["string_dispatch"] = limit_grep_evidence(
                    combined, max_per_strategy, strategy="string_dispatch"
                )
                if stop_after_strong_evidence:
                    break

    if _should_early_exit():
        return _deduplicate_grep_results(results)

    all_refs = _strategy_search(
        "exported_in_all",
        rf"__all__.*\b{simple_name}\b",
        project_root,
        use_regex=True,
        include_globs=["*.py"],
        max_results=max_per_strategy,
    )
    if all_refs:
        results["exported_in_all"] = limit_grep_evidence(
            all_refs, max_per_strategy, strategy="exported_in_all"
        )

    if kind in ("import", "variable", "class"):
        cast_pattern = rf'cast\(\s*["\x27]{simple_name}["\x27]'
        cast_refs = _strategy_search(
            "cast_usage",
            cast_pattern,
            project_root,
            use_regex=True,
            include_globs=["*.py"],
            max_results=max_per_strategy,
        )
        if cast_refs:
            _defs, usages = filter_grep_results(cast_refs, finding)
            if usages:
                results["cast_usage"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="cast_usage"
                )

        bound_pattern = rf'bound\s*=\s*["\x27]{simple_name}["\x27]'
        bound_refs = _strategy_search(
            "typevar_bound",
            bound_pattern,
            project_root,
            use_regex=True,
            include_globs=["*.py"],
            max_results=max_per_strategy,
        )
        if bound_refs:
            _defs, usages = filter_grep_results(bound_refs, finding)
            if usages:
                results["typevar_bound"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="typevar_bound"
                )

    elif kind == "method":
        method_parts = full_name.split(".")
        if len(method_parts) >= 2:
            parent_class = method_parts[-2]
            if len(parent_class) > 2:
                cast_pattern = rf"cast\([^,]+,\s*[^)]*\b{parent_class}\b"
                cast_refs = _strategy_search(
                    "cast_protocol",
                    cast_pattern,
                    project_root,
                    use_regex=True,
                    include_globs=["*.py"],
                    max_results=max_per_strategy,
                )
                if cast_refs:
                    _defs, usages = filter_grep_results(cast_refs, finding)
                    if usages:
                        results["cast_protocol"] = limit_grep_evidence(
                            usages, max_per_strategy, strategy="cast_protocol"
                        )

    test_refs = None
    test_pattern = rf"\b{simple_name}\b"
    if module_reads is not None:
        quotes = "\"'"
        test_pattern = (
            rf"(\.[[:space:]]*{re.escape(simple_name)}\b"
            rf"|[{quotes}][^{quotes}]*\b{re.escape(simple_name)}\b)"
        )
    if kind != "import":
        test_refs = _strategy_search(
            "test_references",
            test_pattern,
            project_root,
            use_regex=True,
            include_globs=["test_*.py", "*_test.py", "conftest.py"],
            max_results=max_per_strategy,
        )
    if test_refs:
        test_refs = [r for r in test_refs if not is_substring_match(r, simple_name)]
        _defs, test_usages = filter_grep_results(test_refs, finding)
        if test_usages:
            results["test_references"] = limit_grep_evidence(
                test_usages, max_per_strategy, strategy="test_references"
            )

    if _should_early_exit():
        return _deduplicate_grep_results(results)

    if rel_file and rel_file.endswith(".py"):
        file_refs = _strategy_search(
            "file_path_references",
            rel_file,
            project_root,
            fixed_string=True,
            max_results=max_per_strategy,
        )
        if file_refs:
            _defs, usages = filter_grep_results(file_refs, finding)
            if usages:
                results["file_path_references"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="file_path_references"
                )

        config_refs = None
        if kind != "import":
            config_refs = _strategy_search(
                "config_references",
                rel_file,
                project_root,
                fixed_string=True,
                include_globs=["*.toml", "*.cfg", "*.ini", "*.yaml", "*.yml"],
                max_results=max_per_strategy,
            )
        if config_refs:
            _defs, usages = filter_grep_results(config_refs, finding)
            if kind == "variable":
                usages = [
                    usage
                    for usage in usages
                    if not _runs_file_as_main(usage, rel_file, simple_name)
                ]
            if usages:
                results["config_references"] = limit_grep_evidence(
                    usages, max_per_strategy, strategy="config_references"
                )

    for module_name in module_names:
        module_refs = _strategy_search(
            "module_references",
            module_name,
            project_root,
            fixed_string=True,
            max_results=max_per_strategy,
        )
        if module_refs:
            _defs, usages = filter_grep_results(module_refs, finding)
            if usages:
                combined = _deduplicate_grep_results(
                    {"module_references": results.get("module_references", []) + usages}
                )["module_references"]
                results["module_references"] = limit_grep_evidence(
                    combined, max_per_strategy, strategy="module_references"
                )
                if stop_after_strong_evidence:
                    break

    doc_refs = _strategy_search(
        "documentation",
        rf"\b{simple_name}\b",
        project_root,
        use_regex=True,
        include_globs=["*.rst", "*.md"],
        max_results=max_per_strategy * 2,
    )
    if doc_refs:
        doc_refs = [r for r in doc_refs if not is_substring_match(r, simple_name)]
        if doc_refs:
            compatibility_refs = [
                r
                for r in doc_refs
                if any(
                    keyword in r.lower()
                    for keyword in (
                        "reintroduced",
                        "restored",
                        "backward compatibility",
                        "backwards compatibility",
                        "compatibility",
                        "synonym",
                        "alias",
                        "shim",
                        "shortcut",
                    )
                )
            ]
            if compatibility_refs:
                results["compatibility_references"] = limit_grep_evidence(
                    compatibility_refs,
                    max_per_strategy,
                    strategy="compatibility_references",
                )
            sphinx_refs = [
                r
                for r in doc_refs
                if any(
                    pat in r
                    for pat in [
                        ":func:",
                        ":meth:",
                        ":class:",
                        ":attr:",
                        "autofunction",
                        "autoclass",
                        "automethod",
                        "automodule",
                        ".. function::",
                        ".. method::",
                    ]
                )
            ]
            if sphinx_refs:
                results["sphinx_directive"] = limit_grep_evidence(
                    sphinx_refs, max_per_strategy, strategy="sphinx_directive"
                )
            else:
                results["doc_references"] = limit_grep_evidence(
                    doc_refs, max_per_strategy, strategy="doc_references"
                )

            if not simple_name.startswith("_"):
                changelog_patterns = [
                    "changelog",
                    "changes",
                    "history",
                    "news",
                    "release",
                ]
                api_refs = []
                for ref in doc_refs:
                    ref_path = _grep_line_path(ref).replace("\\", "/").lower()
                    in_docs_dir = (
                        ref_path.startswith("docs/")
                        or ref_path.startswith("doc/")
                        or "/docs/" in ref_path
                        or "/doc/" in ref_path
                    )
                    if not in_docs_dir:
                        continue
                    if any(pattern in ref_path for pattern in changelog_patterns):
                        continue
                    api_refs.append(ref)
                if api_refs:
                    results["public_api_docs"] = limit_grep_evidence(
                        api_refs, max_per_strategy, strategy="public_api_docs"
                    )

    if kind == "method":
        parts = full_name.split(".")
        if len(parts) >= 2:
            class_name = parts[-2]
            if len(class_name) > 2:
                class_refs = _strategy_search(
                    "class_usage",
                    rf"\b{class_name}\b",
                    project_root,
                    use_regex=True,
                    include_globs=["*.py"],
                    max_results=max_per_strategy,
                )
                if class_refs:
                    usage_lines = []
                    for cr in class_refs:
                        line_text = _grep_line_content(cr)
                        if re.search(
                            rf"^\s*class\s+{re.escape(class_name)}", line_text
                        ):
                            continue
                        usage_lines.append(cr)
                    if usage_lines:
                        results["class_usage"] = limit_grep_evidence(
                            usage_lines, max_per_strategy, strategy="class_usage"
                        )

    return _deduplicate_grep_results(results)
