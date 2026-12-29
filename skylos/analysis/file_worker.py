from __future__ import annotations

import ast
import logging
import os
import sys
import traceback
import warnings
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.analysis.ast_mask import apply_body_mask, default_mask_spec_from_config
from skylos.analysis.errors import analysis_error_payload
from skylos.analysis.file_processing import (
    collect_python_raw_imports,
    scan_non_python_file,
    scan_python_quality,
    set_linter_node_types,
)
from skylos.analysis.finding_filter import partition_inline_ignored_findings
from skylos.analysis.source_nodes import detach_source_nodes
from skylos.config import (
    get_noqa_codes_by_line,
    get_skylos_ignore_lines,
    get_skylos_ignore_rules_by_line,
    load_config,
)
from skylos.core.linter import LinterVisitor
from skylos.core.safe_cache_io import (
    read_project_text_no_symlink,
    read_text_no_symlink,
    strip_utf8_bom,
)
from skylos.rules.danger.calls import DangerousCallsRule
from skylos.rules.quality.clones import extract_fragments
from skylos.visitors.base import Visitor
from skylos.visitors.framework_aware import FrameworkAwareVisitor
from skylos.visitors.test_aware import TestAwareVisitor


logger = logging.getLogger("Skylos")
MAX_PYTHON_SOURCE_BYTES = 2_000_000


@dataclass(frozen=True, slots=True)
class _WorkerOptions:
    extra_visitors: Iterable[type] | None
    full_scan: bool
    collect_clone_fragments: bool
    clone_cfg: object | None
    collect_architecture_metrics: bool
    enable_quality_rules: bool
    enable_danger_rules: bool
    enable_dead_code: bool
    include_source_lines: bool
    detach_nodes: bool
    project_root: str | Path | None
    credential_source_locations: tuple | list
    visitor_class: type
    test_aware_visitor_class: type
    framework_aware_visitor_class: type


@dataclass(frozen=True, slots=True)
class _PreparedPython:
    source: str
    tree: ast.AST
    masked: int
    raw_imports: list
    empty_file_finding: dict | None
    ignore_lines: set
    ignore_rules_by_line: dict
    noqa_codes_by_line: dict
    framework_imports: tuple[ast.AST, ...]


@dataclass(frozen=True, slots=True)
class _FindingResults:
    quality: list
    danger: list
    custom: list
    suppressed: list


@dataclass(frozen=True, slots=True)
class _VisitorResults:
    visitor: object
    test_visitor: object
    framework_visitor: object


@dataclass(frozen=True, slots=True)
class _Artifacts:
    clone_fragments: list
    architecture_metrics: dict | None


def _is_truly_empty_or_docstring_only(tree: ast.AST) -> bool:
    if not isinstance(tree, ast.Module):
        return False
    if not tree.body:
        return True
    if len(tree.body) != 1:
        return False

    only = tree.body[0]
    return (
        isinstance(only, ast.Expr)
        and isinstance(only.value, ast.Constant)
        and isinstance(only.value.value, str)
    )


def _file_and_module(file_or_args, mod):
    if mod is None and isinstance(file_or_args, tuple):
        return file_or_args
    return file_or_args, mod


def _read_python_source(file, project_root=None) -> str:
    read_kwargs = {
        "max_bytes": MAX_PYTHON_SOURCE_BYTES,
        "encoding": "utf-8",
    }
    if project_root is None:
        source = read_text_no_symlink(file, **read_kwargs)
    else:
        source = read_project_text_no_symlink(project_root, file, **read_kwargs)
    if source is None:
        raise SourceReadError(
            "source must be a regular, non-symlink UTF-8 file no larger than "
            f"{MAX_PYTHON_SOURCE_BYTES} bytes"
        )
    # Python skips a leading byte-order mark; ast.parse(str) does not.
    return strip_utf8_bom(source)


class SourceReadError(OSError):
    """Raised when an analyzer worker cannot safely read a source file."""


def _parse_python_source(source: str, file) -> ast.AST:
    tree = ast.parse(source, filename=str(file))
    # ast.parse() can accept ASTs that Python later rejects, such as functions
    # with duplicate argument names. Compile without executing so those errors
    # follow the incomplete-analysis path.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        compile(tree, str(file), "exec", dont_inherit=True)
    return tree


def _empty_file_finding(tree: ast.AST, file, cfg) -> dict | None:
    skip_names = {"__init__.py", "__main__.py", "main.py"}
    if (
        Path(file).name in skip_names
        or "SKY-E002" in cfg["ignore"]
        or not _is_truly_empty_or_docstring_only(tree)
    ):
        return None
    return {
        "rule_id": "SKY-E002",
        "message": "Empty Python file (no code, or docstring-only)",
        "file": str(file),
        "line": 1,
        "severity": "LOW",
        "category": "DEAD_CODE",
    }


def _masked_tree(tree: ast.AST, file, cfg) -> tuple[ast.AST, int]:
    tree, masked = apply_body_mask(tree, default_mask_spec_from_config(cfg))
    if masked and os.getenv("SKYLOS_DEBUG"):
        logger.info(f"{file}: masked {masked} bodies (skipped inner analysis)")
    return tree, masked


def _quality_findings(
    file,
    prepared: _PreparedPython,
    cfg,
    options: _WorkerOptions,
    *,
    annotation_coverage=None,
) -> tuple[list, dict | None]:
    if not options.full_scan or not options.enable_quality_rules:
        return [], None
    credential_kwargs = {}
    if options.credential_source_locations:
        credential_kwargs["credential_source_locations"] = (
            options.credential_source_locations
        )
    try:
        findings = scan_python_quality(
            prepared.tree,
            prepared.source,
            file,
            cfg,
            project_root=options.project_root,
            annotation_coverage=annotation_coverage,
            **credential_kwargs,
        )
    except Exception as error:
        # A quality rule failure must not discard the file's security,
        # secret and dead-code results; report the incomplete quality scan.
        logger.debug("Quality analysis failed for %s", file, exc_info=True)
        if annotation_coverage is not None:
            annotation_coverage.clear()
        return [], analysis_error_payload(file, error, kind="quality_scan_error")
    if Path(file).suffix.lower() == ".pyi":
        findings = [
            finding
            for finding in findings
            if finding.get("rule_id") not in {"SKY-L026", "SKY-L033"}
        ]
    return findings, None


def _danger_findings(
    file,
    prepared: _PreparedPython,
    options: _WorkerOptions,
) -> tuple[list, dict | None]:
    if not options.full_scan or not options.enable_danger_rules:
        return [], None

    danger_rules = [DangerousCallsRule()]
    set_linter_node_types(danger_rules)
    danger_linter = LinterVisitor(danger_rules, str(file))
    danger_linter.context["project_root"] = getattr(options, "project_root", None)
    danger_linter.visit(prepared.tree)
    findings = danger_linter.findings

    from skylos.rules.danger.danger import (
        dedupe_findings,
        drop_unreachable_sinks,
        scan_file_with_tree,
        scan_trojan_source_text,
    )

    taint_findings = []
    cli_paths = []
    analysis_error = None
    scan_trojan_source_text(prepared.source, Path(file), taint_findings)
    try:
        scan_file_with_tree(
            prepared.tree,
            Path(file),
            taint_findings,
            source=prepared.source,
            project_root=getattr(options, "project_root", None),
            cli_paths=cli_paths,
        )
    except Exception as error:
        logger.debug("Taint analysis failed for %s", file, exc_info=True)
        analysis_error = analysis_error_payload(
            file,
            error,
            kind="security_scan_error",
        )
    finally:
        cfg_taint = sys.modules.get("skylos.rules.danger.cfg_taint")
        if cfg_taint is not None:
            cfg_taint.evict_cfg_taint_engine(prepared.tree)
    findings.extend(taint_findings)
    # Existing reports must win if two passes reach the same location.
    findings.extend(cli_paths)
    findings = drop_unreachable_sinks(findings, prepared.tree)
    return dedupe_findings(findings), analysis_error


def _without_superseded_route_reviews(quality: list, danger: list) -> list:
    """A route reported as SKY-D283 drops its SKY-F102 review of the same
    handler; the security finding carries the same claim with its evidence."""
    lines = {
        finding.get("line")
        for finding in danger
        if finding.get("rule_id") == "SKY-D283"
    }
    if not lines:
        return quality
    return [
        finding
        for finding in quality
        if finding.get("rule_id") != "SKY-F102"
        or finding.get("value") == "defeated_owner_guard"
        or finding.get("line") not in lines
    ]


def _custom_findings(tree, file, extra_visitors: Iterable[type] | None) -> list:
    findings = []
    for visitor_class in extra_visitors or ():
        checker = visitor_class(file, findings)
        checker.visit(tree)
    return findings


def _apply_inline_ignores(
    quality_findings,
    danger_findings,
    ignore_lines,
    ignore_rules_by_line,
) -> tuple[list, list, list]:
    quality_findings, suppressed_quality = partition_inline_ignored_findings(
        quality_findings,
        "quality",
        ignore_lines,
        ignore_rules_by_line,
    )
    danger_findings, suppressed_danger = partition_inline_ignored_findings(
        danger_findings,
        "security",
        ignore_lines,
        ignore_rules_by_line,
    )
    return (
        quality_findings,
        danger_findings,
        suppressed_quality + suppressed_danger,
    )


def _copy_framework_metadata(framework_visitor, visitor) -> None:
    attributes = (
        ("dataclass_fields", set()),
        ("first_read_lineno", {}),
        ("protocol_classes", set()),
        ("protocol_class_decls", set()),
        ("namedtuple_classes", set()),
        ("enum_classes", set()),
        ("attrs_classes", set()),
        ("orm_model_classes", set()),
        ("orm_declarative_fields", set()),
        ("type_alias_names", set()),
        ("dynamic_local_functions", set()),
        ("abc_classes", set()),
        ("abstract_methods", {}),
        ("abc_implementers", {}),
        ("protocol_implementers", {}),
        ("protocol_method_names", {}),
        ("version_conditional_lines", set()),
    )
    for attribute, default in attributes:
        setattr(framework_visitor, attribute, getattr(visitor, attribute, default))


def _run_visitors(
    file,
    mod,
    prepared: _PreparedPython,
    options: _WorkerOptions,
) -> _VisitorResults:
    test_visitor = options.test_aware_visitor_class(filename=file)
    test_visitor.visit(prepared.tree)
    test_visitor.ignore_lines = prepared.ignore_lines
    test_visitor.noqa_codes_by_line = prepared.noqa_codes_by_line
    test_visitor.ignore_rules_by_line = prepared.ignore_rules_by_line

    # The already parsed tree supplies all framework import evidence. Avoid a
    # second path-based read after the worker's bounded no-follow read.
    framework_visitor = options.framework_aware_visitor_class()
    for import_node in prepared.framework_imports:
        framework_visitor.visit(import_node)
    framework_visitor.visit(prepared.tree)
    framework_visitor.finalize()
    visitor = options.visitor_class(mod, file)
    visitor.visit(prepared.tree)
    visitor.finalize()
    _copy_framework_metadata(framework_visitor, visitor)
    return _VisitorResults(visitor, test_visitor, framework_visitor)


def _architecture_metrics(
    file,
    prepared: _PreparedPython,
    enabled,
) -> dict | None:
    if not enabled:
        return None
    try:
        from skylos.analysis.architecture import (
            _compute_abstractness,
            _has_main_guard,
        )

        architecture_tree = (
            ast.parse(prepared.source) if prepared.masked else prepared.tree
        )
        return {
            "abstractness": _compute_abstractness(architecture_tree),
            "has_main_guard": _has_main_guard(architecture_tree),
            "loc": sum(
                1
                for line in prepared.source.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ),
            "maintainability_inventory": {
                "language": "Python",
                "function_lines": [
                    node.lineno
                    for node in ast.walk(prepared.tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                ],
            },
        }
    except Exception:
        logger.debug(
            "Architecture metric extraction failed for %s",
            file,
            exc_info=True,
        )
        return None


def _clone_fragments(
    file, prepared: _PreparedPython, cfg, options: _WorkerOptions
) -> list:
    if (
        not options.collect_clone_fragments
        or options.clone_cfg is None
        or "SKY-C401" in cfg.get("ignore", [])
    ):
        return []
    try:
        return extract_fragments(
            Path(file),
            prepared.source,
            options.clone_cfg,
            project_root=options.project_root,
        )
    except Exception:
        logger.debug("Clone fragment extraction failed for %s", file, exc_info=True)
        return []


def _empty_success_result(
    cfg,
    prepared: _PreparedPython,
    findings: _FindingResults,
    artifacts: _Artifacts,
    *,
    analysis_error: dict | list[dict] | None = None,
    annotation_coverage=None,
    include_source_lines: bool = True,
) -> tuple:
    return (
        [],
        [],
        set(),
        set(),
        None,
        None,
        findings.quality,
        findings.danger,
        findings.custom,
        None,
        None,
        cfg,
        prepared.raw_imports,
        prepared.ignore_lines,
        findings.suppressed,
        {},
        {},
        set(),
        set(),
        prepared.source.splitlines(True) if include_source_lines else [],
        {},
        {},
        artifacts.clone_fragments,
        artifacts.architecture_metrics,
        set(),
        analysis_error,
        prepared.ignore_rules_by_line,
        False,
        annotation_coverage or {},
        {
            "receivers": set(),
            "module_objects": set(),
            "star_sources": set(),
            "module_strings": set(),
            "dynamic": False,
            "nested_classes": set(),
        },
    )


def _receiver_facts(visitor) -> dict:
    return {
        "receivers": getattr(visitor, "_attr_receivers", set()),
        "attribute_writes": getattr(visitor, "_attribute_writes", set()),
        "module_objects": getattr(visitor, "_module_object_refs", set()),
        "direct_module_imports": getattr(visitor, "_direct_module_imports", set()),
        "star_sources": getattr(visitor, "_star_import_sources", set()),
        "module_strings": getattr(visitor, "_module_name_strings", set()),
        "dynamic": bool(getattr(visitor, "_dynamic_module_access", False)),
        "nested_classes": getattr(visitor, "_nested_class_names", set()),
    }


def _success_result(
    cfg,
    prepared: _PreparedPython,
    findings: _FindingResults,
    visitors: _VisitorResults,
    artifacts: _Artifacts,
    *,
    analysis_error: dict | list[dict] | None = None,
    annotation_coverage=None,
    include_source_lines: bool = True,
) -> tuple:
    visitor = visitors.visitor
    return (
        visitor.defs,
        visitor.refs,
        visitor.dyn,
        visitor.exports,
        visitors.test_visitor,
        visitors.framework_visitor,
        findings.quality,
        findings.danger,
        findings.custom,
        visitor.pattern_tracker,
        prepared.empty_file_finding,
        cfg,
        prepared.raw_imports,
        prepared.ignore_lines,
        findings.suppressed,
        visitor.inferred_types,
        visitor.instance_attr_types,
        getattr(visitor, "_used_attr_names", set()),
        getattr(visitor, "_used_attr_names_with_context", set()),
        prepared.source.splitlines(True) if include_source_lines else [],
        getattr(visitor, "param_method_refs", {}),
        getattr(visitor, "call_arg_types", {}),
        artifacts.clone_fragments,
        artifacts.architecture_metrics,
        getattr(visitor, "top_level_refs", set()),
        analysis_error,
        prepared.ignore_rules_by_line,
        bool(getattr(visitor, "has_explicit_all", False)),
        annotation_coverage or {},
        _receiver_facts(visitor),
    )


def _error_result(file, cfg, error, options: _WorkerOptions) -> tuple:
    # The structured analysis error below names the file and reason in every
    # output mode; a raw log line on stderr would only repeat it.
    logger.debug(f"{file}: {error}")
    if os.getenv("SKYLOS_DEBUG"):
        logger.error(traceback.format_exc())
    test_visitor = options.test_aware_visitor_class(filename=file)
    test_visitor.ignore_lines = set()
    framework_visitor = options.framework_aware_visitor_class()
    return (
        [],
        [],
        set(),
        set(),
        test_visitor,
        framework_visitor,
        [],
        [],
        [],
        None,
        None,
        cfg,
        [],
        set(),
        [],
        {},
        {},
        set(),
        set(),
        [],
        {},
        {},
        [],
        None,
        set(),
        analysis_error_payload(
            file,
            error,
            kind="source_read_error" if isinstance(error, SourceReadError) else None,
        ),
        {},
        False,
        {},
        {},
    )


def _prepare_python(
    file, mod, cfg, source: str, *, enable_dead_code: bool = True
) -> _PreparedPython:
    ignore_lines = get_skylos_ignore_lines(source)
    ignore_rules_by_line = get_skylos_ignore_rules_by_line(source)
    noqa_codes_by_line = get_noqa_codes_by_line(source)
    tree = _parse_python_source(source, file)
    raw_imports = collect_python_raw_imports(tree, file, mod)
    empty_file_finding = (
        _empty_file_finding(tree, file, cfg) if enable_dead_code else None
    )
    framework_imports = (
        tuple(
            node
            for node in ast.iter_child_nodes(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
        )
        if enable_dead_code
        else ()
    )
    tree, masked = _masked_tree(tree, file, cfg)
    return _PreparedPython(
        source,
        tree,
        masked,
        raw_imports,
        empty_file_finding,
        ignore_lines,
        ignore_rules_by_line,
        noqa_codes_by_line,
        framework_imports if masked else (),
    )


def _process_python_file(file, mod, cfg, source, options: _WorkerOptions) -> tuple:
    prepared = _prepare_python(
        file, mod, cfg, source, enable_dead_code=options.enable_dead_code
    )
    annotation_coverage = {}
    quality, quality_error = _quality_findings(
        file, prepared, cfg, options, annotation_coverage=annotation_coverage
    )
    danger, danger_error = _danger_findings(file, prepared, options)
    if options.full_scan and options.enable_danger_rules:
        quality = _without_superseded_route_reviews(quality, danger)
    errors = [error for error in (quality_error, danger_error) if error]
    analysis_error = errors[0] if len(errors) == 1 else errors or None
    custom = _custom_findings(prepared.tree, file, options.extra_visitors)
    quality, danger, suppressed = _apply_inline_ignores(
        quality,
        danger,
        prepared.ignore_lines,
        prepared.ignore_rules_by_line,
    )
    findings = _FindingResults(quality, danger, custom, suppressed)
    visitors = (
        _run_visitors(file, mod, prepared, options)
        if options.enable_dead_code
        else _VisitorResults(None, None, None)
    )
    artifacts = _Artifacts(
        _clone_fragments(file, prepared, cfg, options),
        _architecture_metrics(
            file,
            prepared,
            options.collect_architecture_metrics,
        ),
    )
    if (
        artifacts.architecture_metrics
        and options.full_scan
        and options.enable_quality_rules
    ):
        inventory = artifacts.architecture_metrics["maintainability_inventory"]
        inventory["rule_units"] = {
            rule: len(inventory["function_lines"])
            for rule in ("SKY-Q301", "SKY-Q306", "SKY-Q302", "SKY-C303", "SKY-C304")
            if rule not in cfg.get("ignore", [])
        }
    # Definition parent links carry this module into the worker result.
    # These rebuildable proof caches can contain the entire project snapshot.
    prepared.tree.__dict__.pop("_skylos_project_import_context", None)
    prepared.tree.__dict__.pop("_skylos_native_effects", None)
    if visitors.visitor is None:
        return _empty_success_result(
            cfg,
            prepared,
            findings,
            artifacts,
            analysis_error=analysis_error,
            annotation_coverage=annotation_coverage,
            include_source_lines=options.include_source_lines,
        )
    if options.detach_nodes:
        detach_source_nodes(
            prepared.tree,
            file,
            source,
            default_mask_spec_from_config(cfg) if prepared.masked else None,
            visitors,
        )
    return _success_result(
        cfg,
        prepared,
        findings,
        visitors,
        artifacts,
        analysis_error=analysis_error,
        annotation_coverage=annotation_coverage,
        include_source_lines=options.include_source_lines,
    )


def _process_python_entry(file, mod, config_file, options: _WorkerOptions) -> tuple:
    try:
        source = _read_python_source(file, options.project_root)
    except Exception as error:
        config_start = options.project_root or Path(file).parent
        cfg = load_config(config_start, config_file=config_file)
        return _error_result(file, cfg, error, options)

    cfg = load_config(file, config_file=config_file)
    try:
        return _process_python_file(file, mod, cfg, source, options)
    except Exception as error:
        return _error_result(file, cfg, error, options)


def process_file(
    file_or_args: Any,
    mod: Any = None,
    extra_visitors: Iterable[type] | None = None,
    full_scan: bool = True,
    collect_clone_fragments: bool = False,
    clone_cfg: object | None = None,
    collect_architecture_metrics: bool = False,
    enable_quality_rules: bool = True,
    enable_danger_rules: bool = True,
    config_file: str | Path | None = None,
    *,
    enable_dead_code: bool = True,
    include_source_lines: bool = True,
    detach_nodes: bool = False,
    project_root: str | Path | None = None,
    credential_source_locations: tuple | list = (),
    go_scan_scope: tuple | None = None,
    csharp_route_facts=None,
    visitor_class: type = Visitor,
    test_aware_visitor_class: type = TestAwareVisitor,
    framework_aware_visitor_class: type = FrameworkAwareVisitor,
) -> tuple | None:
    """Process one source file and return the analyzer worker result tuple.

    With ``detach_nodes`` the definitions name their syntax nodes by position,
    so the result does not hold the file's whole tree.
    """
    file, mod = _file_and_module(file_or_args, mod)
    options = _WorkerOptions(
        extra_visitors=extra_visitors,
        full_scan=full_scan,
        collect_clone_fragments=collect_clone_fragments,
        clone_cfg=clone_cfg,
        collect_architecture_metrics=collect_architecture_metrics,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        enable_dead_code=enable_dead_code,
        include_source_lines=include_source_lines,
        detach_nodes=detach_nodes,
        project_root=project_root,
        credential_source_locations=credential_source_locations,
        visitor_class=visitor_class,
        test_aware_visitor_class=test_aware_visitor_class,
        framework_aware_visitor_class=framework_aware_visitor_class,
    )
    if str(file).lower().endswith((".py", ".pyi", ".pyw")):
        return _process_python_entry(file, mod, config_file, options)

    cfg = load_config(file, config_file=config_file)
    return scan_non_python_file(
        file,
        cfg,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        enable_dead_code=enable_dead_code,
        project_root=project_root,
        go_scan_scope=go_scan_scope,
        csharp_route_facts=csharp_route_facts,
    )
