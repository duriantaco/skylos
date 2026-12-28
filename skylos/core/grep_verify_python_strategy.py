from __future__ import annotations

import ast
import io
import re
import tokenize
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import Path

from skylos.analysis.pyproject_entrypoints import (
    MAX_ENTRYPOINT_MANIFEST_BYTES,
    _load_toml,
)
from skylos.core.grep_search_state import (
    MAX_EVIDENCE_LINES_PER_STRATEGY,
    grep_evidence_strategy,
    limit_grep_evidence,
)
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.core.python_name_mentions import name_mentions
from skylos.core.python_local_bindings import (
    local_binding_reads,
    module_binding_reads,
    parsed_python_source,
)
from skylos.core.python_reference_index import reference_index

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


def _method_call_search(
    finding: dict, project_root: str, simple_name: str, max_per_strategy: int
) -> dict[str, list[str]]:
    """Collect ``receiver.NAME(...)`` calls whose receiver is still unresolved."""
    if finding.get("type", "") not in ("method", "function") or finding.get(
        "attribute_reads_resolved"
    ):
        return {}
    call_refs = _strategy_search(
        "method_calls",
        rf"\.{re.escape(simple_name)}[[:space:]]*\(",
        project_root,
        use_regex=True,
        include_globs=_PYTHON_REFERENCE_GLOBS,
        max_results=max_per_strategy,
    )
    call_refs = [
        ref for ref in call_refs if _is_python_source_reference(ref, simple_name)
    ]
    call_refs = _filter_other_owner_same_method_calls(call_refs, finding)
    _defs, usages = filter_grep_results(call_refs, finding)
    if not usages:
        return {}
    return {
        "method_calls": limit_grep_evidence(
            usages, max_per_strategy, strategy="method_calls"
        )
    }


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


_MAX_NAME_HITS = 2000
_MAX_IMPORTER_FILES = 500


def _indexed_hit_files(hits: list[str], project_root: str):
    for path in dict.fromkeys(_grep_line_path(hit) for hit in hits):
        if not path:
            continue
        file_path = Path(path)
        if not file_path.is_absolute():
            file_path = Path(project_root) / file_path
        index = reference_index(file_path)
        if index is not None:
            yield path, index


def _confirmed_from_imports(
    hits: list[str], project_root: str, module_name: str, name: str
) -> list[str]:
    confirmed: list[str] = []
    for path, index in _indexed_hit_files(hits, project_root):
        for found in index.imports.get(name, ()):
            if found.level == 0 and found.module == module_name:
                confirmed.append(f"{path}:{found.line}: from {module_name} import {name}")
                break
    return confirmed


def _confirmed_qualified_references(
    hits: list[str], project_root: str, qualified: str
) -> list[str]:
    return [
        f"{path}:{index.dotted[qualified]}: {qualified}"
        for path, index in _indexed_hit_files(hits, project_root)
        if qualified in index.dotted
    ]


def _excluded_source_path(hit: str, root: str, filename: str) -> bool:
    """Only discard a path when its sole occurrence is a checked tool exclusion."""
    path = _hit_file(hit, root)
    if path.name != "pyproject.toml" or not filename:
        return False
    text = read_project_text_no_symlink(
        Path(root), path, max_bytes=MAX_ENTRYPOINT_MANIFEST_BYTES
    )
    if not text or text.count(filename) != 1:
        return False
    try:
        manifest = _load_toml(text)
    except (ValueError, RecursionError):
        return False
    if not isinstance(manifest, dict):
        return False
    for table in ("tool.ruff", "tool.ty.src", "tool.pyright"):
        settings = manifest
        for key in table.split("."):
            settings = settings.get(key) if isinstance(settings, dict) else None
        if isinstance(settings, dict):
            excluded = settings.get("exclude")
            if isinstance(excluded, list) and filename in excluded:
                return True
    return False


def _runs_file_as_main(grep_line: str, rel_file: str, simple_name: str) -> bool:
    """A command line that runs ``rel_file`` with the Python interpreter.

    Python executes the file as ``__main__``, so the command itself selects
    nothing defined there unless it names it. ``uv run file.py`` does the same.
    """
    content = _grep_line_content(grep_line)
    if re.search(rf"\b{re.escape(simple_name)}\b", content):
        return False
    command = (
        r"(?:^|[\s\"'`(;&|=])(?:(?:[\w.+-]*/)*python(?:\d+(?:\.\d+)*)?|uv\s+run)"
        r"(?:\s+-(?![mc])[A-Za-z]\S*)*\s+[\"']?(?:\./)?"
    )
    target = re.escape(rel_file)
    runs = re.findall(rf"{command}{target}(?![\w./-])", content)
    return bool(runs) and len(runs) == len(re.findall(target, content))


def _hit_file(grep_line: str, project_root: str) -> Path:
    path = Path(_grep_line_path(grep_line))
    return path if path.is_absolute() else Path(project_root) / path


_SIGNATURE_READS = (
    r"inspect[.]signature|import.*\bsignature\b|\bget(full)?argspec\b"
    r"|\bco_varnames\b|\bget_type_hints\b|\b__annotations__\b"
)
_INSPECT_ALIAS = r"\binspect\s+as\s+(\w+)"


def _reads_parameter_names(project_root: str) -> bool:
    """Whether code here could call the method that a parameter is named after."""
    hits = _strategy_search(
        "references",
        f"{_SIGNATURE_READS}|{_INSPECT_ALIAS}",
        project_root,
        use_regex=True,
        include_globs=["*.py"],
        max_results=_MAX_NAME_HITS,
    )
    for hit in hits:
        content = _grep_line_content(hit)
        if re.search(_SIGNATURE_READS, content):
            return True
        alias = re.search(_INSPECT_ALIAS, content)
        if alias:
            index = reference_index(_hit_file(hit, project_root))
            if index is None or f"{alias[1]}.signature" in index.dotted:
                return True
    return False


_TEST_DISPATCH_NAMES = frozenset(
    {"getattr", "setattr", "hasattr", "delattr", "patch", "mock", "spy", "stub"}
)
_IGNORED_TOKENS = frozenset(
    {
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.COMMENT,
        tokenize.ENDMARKER,
    }
)


def _has_fixture_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        leaf = getattr(target, "attr", getattr(target, "id", ""))
        if leaf == "fixture":
            return True
    return False


def _blocks_covering_line(parent: ast.AST, line: int) -> Iterator[ast.AST]:
    """Search ordered statement lists, including exception handlers and match arms."""
    for _, items in ast.iter_fields(parent):
        if not isinstance(items, list) or not items:
            continue
        if isinstance(items[0], ast.match_case):
            # Match arms have no line span of their own.
            yield from items
            continue
        if not isinstance(items[0], (ast.stmt, ast.ExceptHandler)):
            continue
        stop = bisect_right(items, line, key=lambda item: item.lineno)
        if not stop:
            continue
        node = items[stop - 1]
        if node.end_lineno is None or line <= node.end_lineno:
            yield node


def _definition_at_line(
    file_path: str, line: int
) -> ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None:
    tree = parsed_python_source(file_path)
    if tree is None:
        return None
    pending: list[ast.AST] = [tree]
    while pending:
        for node in _blocks_covering_line(pending.pop(), line):
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.lineno == line
            ):
                return node
            pending.append(node)
    return None


def _is_pytest_fixture_finding(finding: dict) -> bool:
    file_path = str(finding.get("file") or "")
    if not file_path:
        return False
    if Path(file_path).name == "conftest.py":
        return True
    line = finding.get("line")
    if finding.get("type") != "function" or not isinstance(line, int):
        return False
    node = _definition_at_line(file_path, line)
    return isinstance(
        node, (ast.FunctionDef, ast.AsyncFunctionDef)
    ) and _has_fixture_decorator(node)


def _code_tokens(content: str) -> list[tokenize.TokenInfo] | None:
    try:
        return [
            tok
            for tok in tokenize.generate_tokens(io.StringIO(content).readline)
            if tok.type not in _IGNORED_TOKENS
        ]
    except tokenize.TokenError:
        return None


def _import_clause_imports_name(
    tokens: list[tokenize.TokenInfo], simple_name: str
) -> bool:
    after_as = False
    for token in tokens:
        if token.type == tokenize.OP:
            if token.string in (";", ":"):
                return False
            if token.string == ",":
                after_as = False
            continue
        if token.type != tokenize.NAME:
            continue
        if token.string == "as":
            after_as = True
        elif token.string == simple_name and not after_as:
            return True
    return False


def _line_imports_name_tokens(content: str, simple_name: str) -> bool:
    tokens = _code_tokens(content)
    if not tokens:
        return False
    for idx, token in enumerate(tokens):
        if token.type == tokenize.NAME and token.string == "import":
            if _import_clause_imports_name(tokens[idx + 1 :], simple_name):
                return True
    return False


def _import_node_binds_name(
    node: ast.Import | ast.ImportFrom, simple_name: str
) -> bool:
    if isinstance(node, ast.ImportFrom):
        return any(alias.name == simple_name for alias in node.names)
    return any(simple_name in alias.name.split(".") for alias in node.names)


def _ast_confirms_import_line(
    path: Path, line_num: int, simple_name: str
) -> bool | None:
    index = reference_index(path)
    if index is not None and any(
        found.line == line_num for found in index.imports.get(simple_name, ())
    ):
        return True
    tree = parsed_python_source(str(path))
    if tree is None:
        return None
    return any(
        isinstance(node, (ast.Import, ast.ImportFrom))
        and node.lineno <= line_num <= (node.end_lineno or node.lineno)
        and _import_node_binds_name(node, simple_name)
        for node in ast.walk(tree)
    )


def _is_confirmed_import_hit(
    hit: str, simple_name: str, project_root: str
) -> bool:
    if not _is_python_source_reference(hit, simple_name):
        return False
    line_num = _grep_line_number(hit)
    if line_num is not None:
        confirmed = _ast_confirms_import_line(
            _hit_file(hit, project_root), line_num, simple_name
        )
        if confirmed is not None:
            return confirmed
    return _line_imports_name_tokens(_grep_line_content(hit), simple_name)


def _hit_is_docstring_line(hit: str, project_root: str) -> bool:
    number = _grep_line_number(hit)
    path = _hit_file(hit, project_root)
    if number is None or path.suffix.lower() not in (".py", ".pyi"):
        return False
    mentions = name_mentions(str(path))
    return mentions is not None and number in mentions.described


def _scan_dispatch_tokens(
    content: str, simple_name: str, qualified: tuple[str, ...]
) -> tuple[bool, bool, bool]:
    word_re = re.compile(rf"\b{re.escape(simple_name)}\b")
    has_string = False
    has_qualified = False
    has_dispatch = False
    try:
        for token in tokenize.generate_tokens(io.StringIO(content).readline):
            if token.type == tokenize.STRING and word_re.search(token.string):
                has_string = True
                has_qualified = has_qualified or any(
                    target in token.string for target in qualified
                )
            elif token.type == tokenize.NAME and token.string in _TEST_DISPATCH_NAMES:
                has_dispatch = True
    except tokenize.TokenError:
        return False, False, False
    return has_string, has_qualified, has_dispatch


def _is_test_string_dispatch(
    hit: str, simple_name: str, module_names: list[str], project_root: str
) -> bool:
    if _hit_is_docstring_line(hit, project_root):
        return False
    qualified = tuple(f"{mod}.{simple_name}" for mod in module_names)
    has_string, has_qualified, has_dispatch = _scan_dispatch_tokens(
        _grep_line_content(hit), simple_name, qualified
    )
    return has_string and (has_qualified or has_dispatch)


def _elsewhere_check(
    finding: dict,
    project_root: str,
    *,
    preserve_parameters: bool = False,
):
    """Build ``check(hit)``: the line spells the name but means something else."""
    name = str(finding.get("simple_name") or finding.get("name") or "")
    own_file = name_mentions(str(finding.get("file") or ""))
    line = finding.get("line")
    if (
        own_file is None
        or not isinstance(line, int)
        or own_file.inside_function(line)
    ):
        # A nested definition is itself one of the function's own names.
        return lambda _hit: False
    kind = finding.get("type")
    reads_signatures = preserve_parameters or (
        kind == "method" and _reads_parameter_names(project_root)
    )
    ignore_keywords = kind in {"function", "class"}

    def check(hit: str) -> bool:
        number = _grep_line_number(hit)
        path = _hit_file(hit, project_root)
        if number is None or path.suffix.lower() not in (".py", ".pyi"):
            return False
        mentions = name_mentions(str(path))
        return mentions is not None and mentions.elsewhere(
            name,
            number,
            parameters=kind != "function" and not preserve_parameters,
            reads_signatures=reads_signatures,
            keywords=ignore_keywords,
        )

    return check


def _usages_of_name(
    hits: list[str],
    finding: dict,
    project_root: str,
    limit: int,
    *,
    preserve_parameters: bool = False,
) -> tuple[bool, list[str]]:
    """Whether only definitions were found, and at most ``limit + 1`` usages."""
    definitions, candidates = filter_grep_results(hits, finding)
    means_something_else = _elsewhere_check(
        finding, project_root, preserve_parameters=preserve_parameters
    )
    usages = []
    for hit in candidates:
        if means_something_else(hit):
            continue
        usages.append(hit)
        if len(usages) > limit:
            break
    return bool(definitions) and not usages, usages


def _name_references(
    finding: dict, project_root: str, simple_name: str, limit: int
) -> tuple[bool, list[str]]:
    """Code that uses the name, however many comments and strings spell it."""
    hits = _strategy_search(
        "references",
        rf"\b{simple_name}\b",
        project_root,
        use_regex=True,
        include_globs=_PYTHON_REFERENCE_GLOBS,
        max_results=_MAX_NAME_HITS,
    )
    hits = [
        hit
        for hit in hits or []
        if not is_substring_match(hit, simple_name)
        and _is_python_source_reference(hit, simple_name)
    ]
    hits = _filter_other_owner_same_method_calls(hits, finding)
    if finding.get("attribute_reads_resolved"):
        hits = [hit for hit in hits if not _only_attribute_reads(hit, simple_name)]
    return _usages_of_name(hits, finding, project_root, limit)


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


def _own_definition_span(
    file_path: str, kind: str, line: object
) -> tuple[int, int] | None:
    if kind not in {"function", "class"} or not isinstance(line, int):
        return None
    node = _definition_at_line(file_path, line)
    node_types = (
        (ast.FunctionDef, ast.AsyncFunctionDef)
        if kind == "function"
        else (ast.ClassDef,)
    )
    if isinstance(node, node_types):
        return node.lineno, node.end_lineno or node.lineno
    return None


def _own_module_usages(
    finding: dict,
    project_root: str,
    file_path: str,
    simple_name: str,
    own_reads: list[int],
) -> list[str]:
    own_span = _own_definition_span(
        file_path, str(finding.get("type") or ""), finding.get("line")
    )
    means_something_else = _elsewhere_check(finding, project_root)
    usages: list[str] = []
    for number in own_reads:
        if own_span is not None and own_span[0] <= number <= own_span[1]:
            continue
        hit = f"{file_path}:{number}:{simple_name}"
        if not means_something_else(hit):
            usages.append(hit)
    return usages


def _module_scoped_references(
    finding: dict,
    project_root: str,
    *,
    simple_name: str,
    file_path: str,
    own_reads: list[int],
    max_per_strategy: int,
) -> list[str]:
    """Reads that can reach a module symbol no other module star-imports.

    A bare name resolves in its own module, so equal spellings in other
    modules are other bindings. Attribute loads and notebooks keep counting.
    """
    usages = _own_module_usages(
        finding, project_root, file_path, simple_name, own_reads
    )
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


def _partition_test_hits(
    test_refs: list[str],
    simple_name: str,
    module_names: list[str],
    project_root: str,
) -> tuple[list[str], list[str]]:
    source_hits: list[str] = []
    dispatch_hits: list[str] = []
    for hit in test_refs:
        if is_substring_match(hit, simple_name):
            continue
        if _is_python_source_reference(hit, simple_name):
            source_hits.append(hit)
        elif _is_test_string_dispatch(hit, simple_name, module_names, project_root):
            dispatch_hits.append(hit)
    return source_hits, dispatch_hits


def _test_reference_usages(
    finding: dict,
    project_root: str,
    *,
    simple_name: str,
    module_names: list[str],
    module_reads: list[int] | None,
    max_per_strategy: int,
) -> list[str]:
    is_fixture = _is_pytest_fixture_finding(finding)
    test_pattern = rf"\b{simple_name}\b"
    if module_reads is not None and not is_fixture:
        quotes = "\"'"
        test_pattern = (
            rf"(\.[[:space:]]*{re.escape(simple_name)}\b"
            rf"|[{quotes}][^{quotes}]*\b{re.escape(simple_name)}\b)"
        )
    test_refs = _strategy_search(
        "test_references",
        test_pattern,
        project_root,
        use_regex=True,
        include_globs=["test_*.py", "*_test.py", "conftest.py"],
        max_results=max(max_per_strategy * 4, 20),
    )
    if not test_refs:
        return []
    source_hits, dispatch_hits = _partition_test_hits(
        test_refs, simple_name, module_names, project_root
    )
    source_hits = _filter_other_owner_same_method_calls(source_hits, finding)
    if finding.get("attribute_reads_resolved"):
        source_hits = [
            hit for hit in source_hits if not _only_attribute_reads(hit, simple_name)
        ]
    _, source_usages = _usages_of_name(
        source_hits,
        finding,
        project_root,
        max_per_strategy,
        preserve_parameters=is_fixture,
    )
    _, dispatch_usages = filter_grep_results(dispatch_hits, finding)
    return source_usages + dispatch_usages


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
    for path, index in _indexed_hit_files(hits, project_root):
        parsed.add(path)
        for found in index.imports.get(name, ()):
            if found.module is None:
                if not is_package:
                    continue
            elif found.module.rsplit(".", 1)[-1] not in tails:
                continue
            confirmed.append(f"{path}:{found.line}: import {name}")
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

    if not simple_name:
        return results
    if len(simple_name) == 1:
        # A bare letter matches unrelated text; ``.x(`` only matches a call.
        return _method_call_search(finding, project_root, simple_name, max_per_strategy)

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
    if (
        kind in {"variable", "function", "class"}
        and file_path
        and finding.get("module_scoped_name")
    ):
        module_reads = module_binding_reads(file_path, simple_name)

    # Ownership checks can discard all the early hits. Keep the bounded source
    # evidence until those checks have run, even when few examples are shown.
    reference_limit = (
        max_per_strategy
        if stop_after_strong_evidence
        else MAX_EVIDENCE_LINES_PER_STRATEGY
    )
    if module_reads is not None:
        usages = _module_scoped_references(
            finding,
            project_root,
            simple_name=simple_name,
            file_path=file_path,
            own_reads=module_reads,
            max_per_strategy=reference_limit,
        )
        if usages:
            results["references"] = limit_grep_evidence(
                usages, reference_limit, strategy="references"
            )
    elif kind != "import":
        only_defined, usages = _name_references(
            finding, project_root, simple_name, reference_limit
        )
        if usages:
            results["references"] = limit_grep_evidence(
                usages, reference_limit, strategy="references"
            )
        elif only_defined:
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

    results.update(
        _method_call_search(finding, project_root, simple_name, max_per_strategy)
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
            import_refs = [
                hit
                for hit in import_refs
                if _is_confirmed_import_hit(hit, simple_name, project_root)
            ]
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
    ]
    if kind == "variable":
        dispatch_patterns.append(
            rf"[{quote_chars}]{re.escape(simple_name)}[{quote_chars}][[:space:]]*:[[:space:]]*[[:alnum:]_]+[[:space:]]*\("
        )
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
            max_results=reference_limit,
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
                    combined, reference_limit, strategy="string_dispatch"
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

    if kind != "import":
        test_usages = _test_reference_usages(
            finding,
            project_root,
            simple_name=simple_name,
            module_names=module_names,
            module_reads=module_reads,
            max_per_strategy=max_per_strategy,
        )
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
            # A setting that only names the file cannot select a private method.
            private = finding.get("private_method_stays_in_project")
            config_refs = _strategy_search(
                "config_references",
                simple_name if private else rel_file,
                project_root,
                fixed_string=True,
                include_globs=["*.toml", "*.cfg", "*.ini", "*.yaml", "*.yml"],
                max_results=max_per_strategy,
            )
        if config_refs:
            _defs, usages = filter_grep_results(config_refs, finding)
            if not finding.get("private_method_stays_in_project"):
                usages = [
                    hit
                    for hit in usages
                    if not _excluded_source_path(hit, project_root, rel_file)
                ]
            if kind == "variable" or finding.get("closed_module_function"):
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
