from __future__ import annotations

import ast
import json
import logging
import os
import traceback
from pathlib import Path

from skylos.analysis.finding_filter import partition_inline_ignored_findings
from skylos.analysis.source_limits import (
    SourceFileTooLarge,
    bounded_source_reads,
    check_source_file_size,
    file_size_error,
    read_source_text,
    resolve_max_file_bytes,
)
from skylos.core.inline_directives import inline_ignores
from skylos.core.linter import LinterVisitor
from skylos.rules.custom import load_community_rules, load_custom_rules
from skylos.rules.danger.calls import DangerousCallsRule
from skylos.rules.quality._readability import OpaqueIdentifierRule
from skylos.rules.quality.async_blocking import AsyncBlockingRule
from skylos.rules.quality.class_size import GodClassRule, GodFileRule
from skylos.rules.quality.cohesion import LCOMRule
from skylos.rules.quality.concurrency import LockOrderRule, ThreadSharedStateRule
from skylos.rules.quality.complexity import ComplexityRule, CognitiveComplexityRule
from skylos.rules.quality.coupling import CBORule
from skylos.rules.quality.logic_foundation import TRY_NODE_TYPES
from skylos.rules.quality.logic import (
    BareExceptRule,
    BooleanTrapRule,
    BroadExceptionRule,
    BroadFilePermissionsRule,
    DangerousComparisonRule,
    DebugLeftoverRule,
    DisabledSecurityRule,
    DuplicateBranchRule,
    DuplicateStringLiteralRule,
    EmptyErrorHandlerRule,
    ErrorDisclosureRule,
    HardcodedCredentialRule,
    InsecureRandomRule,
    MissingNetworkTimeoutRule,
    MissingResourceCleanupRule,
    MockPlaceholderDataRule,
    MutableDefaultRule,
    NoEffectStatementRule,
    RepeatedMutableAliasRule,
    ReturnConsistencyRule,
    SecurityTodoRule,
    StaleMockRule,
    TooManyReturnsRule,
    TryBlockPatternsRule,
    UndefinedConfigRule,
    UnfinishedGenerationRule,
    UnusedExceptVarRule,
)
from skylos.rules.quality.nesting import NestingRule
from skylos.rules.quality.performance import PerformanceRule
from skylos.rules.quality.practices import (
    FrameworkPracticeRule,
    TypeAnnotationPracticeRule,
)
from skylos.rules.quality.slop import (
    BooleanLiteralConditionalRule,
    FormattedConversionCallRule,
    RepeatedFunctionImportRule,
    ReraiseOnlyHandlerRule,
)
from skylos.rules.quality.structure import ArgCountRule, FunctionLengthRule
from skylos.rules.quality.test_assertions import (
    ConstantTestAssertionRule,
    EmptyTestRule,
)
from skylos.rules.quality.test_effectiveness import (
    AlwaysTrueAssertionRule,
    DuplicateTestRule,
    SelfContainedTestRule,
    UncheckedTestResultRule,
)
from skylos.rules.quality.test_reliability import (
    DuplicateTestAssertionRule,
    SleepSynchronizationRule,
)
from skylos.rules.quality.unreachable import UnreachableCodeRule
from skylos.rules.secrets import SECRET_CONFIG_SUFFIXES
from skylos.rules.vibe_dictionary import build_vibe_dictionary
from skylos.visitors.languages.csharp import scan_csharp_file
from skylos.visitors.languages.cpp import (
    CPP_HEADER_EXTS,
    CPP_SOURCE_EXTS,
    scan_cpp_file,
)
from skylos.visitors.languages.dart import scan_dart_file
from skylos.visitors.languages.go import scan_go_file
from skylos.visitors.languages.java import scan_java_file
from skylos.visitors.languages.kotlin import scan_kotlin_file
from skylos.visitors.languages.php import PHP_SOURCE_EXTS, scan_php_file
from skylos.visitors.languages.rust import scan_rust_file
from skylos.visitors.languages.ruby import scan_ruby_file
from skylos.visitors.languages.shell import SHELL_SOURCE_EXTS, scan_shell_file
from skylos.visitors.languages.typescript import scan_typescript_file


logger = logging.getLogger("Skylos")

TS_JS_SOURCE_EXTS = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
)
KOTLIN_SOURCE_EXTS = (".kt", ".kts")
CPP_ANALYSIS_EXTS = CPP_SOURCE_EXTS + CPP_HEADER_EXTS

LINTER_RULE_NODE_TYPES = {
    ComplexityRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    CognitiveComplexityRule: (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef),
    NestingRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    AsyncBlockingRule: (
        ast.Import,
        ast.ImportFrom,
        ast.AsyncFunctionDef,
        ast.FunctionDef,
        ast.Lambda,
        ast.Call,
    ),
    LockOrderRule: (ast.Module,),
    ThreadSharedStateRule: (ast.Module,),
    ArgCountRule: (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
    FunctionLengthRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    MutableDefaultRule: (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef),
    RepeatedMutableAliasRule: (ast.Module, ast.BinOp),
    BareExceptRule: (ast.ExceptHandler,),
    DangerousComparisonRule: (ast.Compare,),
    DuplicateBranchRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    TryBlockPatternsRule: TRY_NODE_TYPES,
    UnusedExceptVarRule: (ast.ExceptHandler,),
    ReturnConsistencyRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    EmptyErrorHandlerRule: (ast.Module, *TRY_NODE_TYPES, ast.ExceptHandler, ast.With),
    MissingResourceCleanupRule: (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef),
    DebugLeftoverRule: (ast.Call,),
    SecurityTodoRule: (ast.Module,),
    DisabledSecurityRule: (ast.Call, ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign),
    InsecureRandomRule: (ast.Assign,),
    HardcodedCredentialRule: (
        ast.Module,
        ast.Assign,
        ast.AnnAssign,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
    ),
    ErrorDisclosureRule: (ast.ExceptHandler,),
    BroadFilePermissionsRule: (ast.Call,),
    UndefinedConfigRule: (ast.Module, ast.Call),
    StaleMockRule: (ast.Module, ast.Call),
    UnfinishedGenerationRule: (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef),
    DuplicateStringLiteralRule: (ast.Module,),
    TooManyReturnsRule: (ast.FunctionDef, ast.AsyncFunctionDef),
    BooleanTrapRule: (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef),
    BroadExceptionRule: (ast.ExceptHandler,),
    MissingNetworkTimeoutRule: (ast.Module, ast.Call),
    NoEffectStatementRule: (ast.Module, ast.Expr),
    GodFileRule: (ast.Module,),
    GodClassRule: (ast.Module, ast.ClassDef),
    CBORule: (ast.ClassDef,),
    LCOMRule: (ast.Module, ast.ClassDef),
    UnreachableCodeRule: (
        ast.Module,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        *TRY_NODE_TYPES,
    ),
    PerformanceRule: (ast.Module, ast.Call, ast.For),
    TypeAnnotationPracticeRule: (ast.Module,),
    FrameworkPracticeRule: (ast.Module,),
    OpaqueIdentifierRule: (ast.Module,),
    RepeatedFunctionImportRule: (ast.Module,),
    BooleanLiteralConditionalRule: (ast.Module,),
    FormattedConversionCallRule: (ast.Module,),
    ReraiseOnlyHandlerRule: (ast.Module,),
    ConstantTestAssertionRule: (ast.Module,),
    EmptyTestRule: (ast.Module,),
    DuplicateTestAssertionRule: (ast.Module,),
    SleepSynchronizationRule: (ast.Module,),
    SelfContainedTestRule: (ast.Module,),
    AlwaysTrueAssertionRule: (ast.Module,),
    UncheckedTestResultRule: (ast.Module,),
    DuplicateTestRule: (ast.Module,),
    DangerousCallsRule: (ast.Module, ast.Import, ast.ImportFrom, ast.Assign, ast.Call),
}


def set_linter_node_types(rules):
    for rule in rules:
        node_types = LINTER_RULE_NODE_TYPES.get(type(rule))
        if node_types:
            rule.node_types = node_types


def _enabled(cfg: dict, rule_id: str) -> bool:
    return rule_id not in cfg["ignore"]


def _build_builtin_quality_rules(cfg: dict) -> list:
    vibe_dictionary = build_vibe_dictionary(cfg.get("vibe"))

    specs = [
        ("SKY-Q301", lambda: ComplexityRule(threshold=cfg["complexity"])),
        ("SKY-Q306", CognitiveComplexityRule),
        ("SKY-Q302", lambda: NestingRule(threshold=cfg["nesting"])),
        ("SKY-Q401", AsyncBlockingRule),
        ("SKY-Q403", LockOrderRule),
        ("SKY-Q404", ThreadSharedStateRule),
        ("SKY-C303", lambda: ArgCountRule(max_args=cfg["max_args"])),
        ("SKY-C304", lambda: FunctionLengthRule(max_lines=cfg["max_lines"])),
        ("SKY-L001", MutableDefaultRule),
        ("SKY-L034", RepeatedMutableAliasRule),
        ("SKY-L002", BareExceptRule),
        ("SKY-L003", DangerousComparisonRule),
        ("SKY-Q305", DuplicateBranchRule),
        ("SKY-L004", lambda: TryBlockPatternsRule(max_lines=15)),
        ("SKY-L005", UnusedExceptVarRule),
        ("SKY-L006", ReturnConsistencyRule),
        ("SKY-L007", EmptyErrorHandlerRule),
        ("SKY-L008", MissingResourceCleanupRule),
        ("SKY-L009", DebugLeftoverRule),
        ("SKY-L010", SecurityTodoRule),
        (
            "SKY-L011",
            lambda: DisabledSecurityRule(vibe_dictionary=vibe_dictionary),
        ),
        ("SKY-L013", lambda: InsecureRandomRule(vibe_dictionary=vibe_dictionary)),
        (
            "SKY-L014",
            lambda: HardcodedCredentialRule(vibe_dictionary=vibe_dictionary),
        ),
        (
            "SKY-L032",
            lambda: MockPlaceholderDataRule(vibe_dictionary=vibe_dictionary),
        ),
        ("SKY-L017", ErrorDisclosureRule),
        (
            "SKY-L020",
            lambda: BroadFilePermissionsRule(vibe_dictionary=vibe_dictionary),
        ),
        (
            "SKY-L016",
            lambda: UndefinedConfigRule(vibe_dictionary=vibe_dictionary),
        ),
        ("SKY-L024", StaleMockRule),
        ("SKY-L026", UnfinishedGenerationRule),
        (
            "SKY-L027",
            lambda: DuplicateStringLiteralRule(
                threshold=cfg.get("duplicate_strings", 3)
            ),
        ),
        ("SKY-L028", TooManyReturnsRule),
        ("SKY-L029", BooleanTrapRule),
        ("SKY-L030", BroadExceptionRule),
        (
            "SKY-L031",
            lambda: MissingNetworkTimeoutRule(vibe_dictionary=vibe_dictionary),
        ),
        ("SKY-L033", NoEffectStatementRule),
        ("SKY-L036", RepeatedFunctionImportRule),
        ("SKY-L037", BooleanLiteralConditionalRule),
        ("SKY-L038", FormattedConversionCallRule),
        ("SKY-L039", ReraiseOnlyHandlerRule),
        ("SKY-L040", ConstantTestAssertionRule),
        ("SKY-L041", EmptyTestRule),
        ("SKY-L042", DuplicateTestAssertionRule),
        ("SKY-L043", SleepSynchronizationRule),
        ("SKY-L044", SelfContainedTestRule),
        ("SKY-L045", AlwaysTrueAssertionRule),
        ("SKY-L046", UncheckedTestResultRule),
        ("SKY-L047", DuplicateTestRule),
    ]

    q_rules = [factory() for rule_id, factory in specs if _enabled(cfg, rule_id)]

    # SKY-D260 (prompt injection) is handled by injection_scanner.
    if _enabled(cfg, "SKY-Q502"):
        q_rules.append(
            GodFileRule(
                max_lines=cfg.get("god_file_max_lines", 500),
                max_definitions=cfg.get("god_file_max_definitions", 40),
                max_top_level_definitions=cfg.get(
                    "god_file_max_top_level_definitions",
                    25,
                ),
            )
        )

    q_rules.extend(_build_structural_quality_rules(cfg))

    q_rules.append(PerformanceRule(ignore_list=cfg["ignore"]))
    return q_rules


def _build_structural_quality_rules(cfg: dict) -> list:
    q_rules = []
    specs = [
        ("SKY-Q501", GodClassRule),
        ("SKY-Q701", CBORule),
        ("SKY-Q702", LCOMRule),
        ("SKY-Q806", OpaqueIdentifierRule),
        ("SKY-UC001", UnreachableCodeRule),
    ]
    q_rules.extend(factory() for rule_id, factory in specs if _enabled(cfg, rule_id))
    if _enabled(cfg, "SKY-T101") or _enabled(cfg, "SKY-T102"):
        q_rules.append(
            TypeAnnotationPracticeRule(
                coverage_advice=cfg.get("typing_coverage_advice", False)
            )
        )
    if _enabled(cfg, "SKY-F101") or _enabled(cfg, "SKY-F102"):
        q_rules.append(FrameworkPracticeRule())
    return q_rules


def _extend_env_custom_quality_rules(q_rules: list, file) -> None:
    custom_rules_json = os.getenv("SKYLOS_CUSTOM_RULES")
    if os.getenv("SKYLOS_DEBUG"):
        logger.info(
            f"[DBG] {file}: SKYLOS_CUSTOM_RULES present={bool(custom_rules_json)} "
            f"size={len(custom_rules_json) if custom_rules_json else 0}"
        )

    if custom_rules_json:
        try:
            custom_rules_data = json.loads(custom_rules_json)
            custom_rules = load_custom_rules(custom_rules_data)
            if os.getenv("SKYLOS_DEBUG"):
                logger.info(
                    f"[DBG] {file}: load_custom_rules -> {len(custom_rules)} rules"
                )
                if custom_rules:
                    logger.info(
                        f"[DBG] {file}: custom rule ids = {[r.rule_id for r in custom_rules]}"
                    )
            q_rules.extend(custom_rules)
        except Exception as e:
            logger.error(f"[DBG] {file}: FAILED to load custom rules: {e}")
            if os.getenv("SKYLOS_DEBUG"):
                logger.error(traceback.format_exc())


def _extend_community_quality_rules(q_rules: list, file) -> None:
    try:
        community_rules_data = load_community_rules()
        if community_rules_data:
            community_rules = load_custom_rules(community_rules_data)
            if os.getenv("SKYLOS_DEBUG"):
                logger.info(
                    f"[DBG] {file}: community rules -> {len(community_rules)} rules"
                )
            q_rules.extend(community_rules)
    except Exception:
        pass


def _extend_project_quality_rules(q_rules: list, file) -> None:
    from skylos.rules.project_rules import load_project_rules

    project_rules_data = load_project_rules(file)
    if project_rules_data:
        q_rules.extend(load_custom_rules(project_rules_data))


def scan_python_quality(
    tree: ast.AST,
    source: str,
    file,
    cfg: dict,
    *,
    credential_source_locations=(),
    project_root=None,
    receiver_source_reader=None,
    typing_source_reader=None,
    annotation_coverage=None,
) -> list[dict]:
    q_rules = _build_builtin_quality_rules(cfg)
    _extend_env_custom_quality_rules(q_rules, file)
    _extend_community_quality_rules(q_rules, file)
    _extend_project_quality_rules(q_rules, file)
    set_linter_node_types(q_rules)
    linter_q = LinterVisitor(q_rules, str(file))
    linter_q.context["source"] = source
    linter_q.context["project_root"] = project_root
    if annotation_coverage is not None:
        linter_q.context["annotation_coverage"] = annotation_coverage
    if receiver_source_reader is not None:
        linter_q.context["receiver_source_reader"] = receiver_source_reader
    if typing_source_reader is not None:
        linter_q.context["typing_source_reader"] = typing_source_reader
    linter_q.context["credential_source_locations"] = credential_source_locations
    linter_q.visit(tree)
    quality_findings = [
        f for f in linter_q.findings if f.get("rule_id") not in cfg["ignore"]
    ]

    if os.getenv("SKYLOS_DEBUG"):
        custom_hits = [
            f
            for f in quality_findings
            if str(f.get("rule_id", "")).startswith("CUSTOM-")
        ]
        logger.info(
            f"[DBG] {file}: quality_findings={len(quality_findings)} "
            f"custom_hits={len(custom_hits)}"
        )
        if custom_hits:
            logger.info(f"[DBG] {file}: first_custom_hit={custom_hits[0]}")

    return quality_findings


def _normalize_language_scan_output(out):
    if isinstance(out, tuple) and len(out) < 13:
        return (*out, *([None] * (13 - len(out))))
    return out


def _scan_typescript_like_file(
    file,
    cfg,
    *,
    enable_quality_rules: bool,
    enable_danger_rules: bool,
    enable_dead_code: bool,
    project_root=None,
    max_file_bytes=0,
):
    return scan_typescript_file(
        file,
        cfg,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        enable_dead_code=enable_dead_code,
        project_root=project_root,
        max_file_bytes=max_file_bytes,
        _include_analysis_metadata=True,
    )


def _scan_go_file(
    file, cfg, *, go_scan_scope=None, max_file_bytes=0, go_facts=None, **_options
):
    facts = {} if go_facts is None else {"go_facts": go_facts}
    return scan_go_file(
        file, cfg, go_scan_scope=go_scan_scope, max_file_bytes=max_file_bytes, **facts
    )


def _scan_java_like_file(
    file,
    cfg,
    *,
    enable_quality_rules: bool,
    enable_danger_rules: bool,
):
    return scan_java_file(
        file,
        cfg,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
    )


def _scan_php_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_php_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
        _reuse_framework_cache=True,
    )


def _scan_rust_file(
    file,
    cfg,
    *,
    enable_danger_rules: bool,
    enable_quality_rules: bool,
    enable_dead_code: bool,
    project_root=None,
):
    return scan_rust_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
        enable_quality_rules=enable_quality_rules,
        enable_dead_code=enable_dead_code,
        _include_analysis_metadata=True,
        project_root=project_root,
    )


def _scan_cpp_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_cpp_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
    )


def _scan_ruby_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_ruby_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
        _include_analysis_metadata=True,
    )


def _scan_swift_file(file, cfg, *, enable_danger_rules: bool, **_options):
    from skylos.visitors.languages.swift import scan_swift_file

    return scan_swift_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
        _include_analysis_metadata=True,
    )


def _scan_dart_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_dart_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
    )


def _scan_csharp_file(
    file, cfg, *, enable_quality_rules: bool, enable_danger_rules: bool,
    csharp_route_facts=None,
):
    return scan_csharp_file(
        file,
        cfg,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        route_facts=csharp_route_facts,
    )


def _scan_kotlin_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_kotlin_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
    )


def _scan_shell_file(file, cfg, *, enable_danger_rules: bool, **_options):
    return scan_shell_file(
        file,
        cfg,
        enable_danger_rules=enable_danger_rules,
    )


class _ConfigOnlyVisitor:
    def __init__(self) -> None:
        self.is_test_file = False
        self.test_decorated_lines: set[int] = set()
        self.dataclass_fields: set[str] = set()
        self.pydantic_models: set[str] = set()
        self.class_defs: dict = {}
        self.first_read_lineno: dict = {}
        self.framework_decorated_lines: set[int] = set()
        self.detected_frameworks: set[str] = set()


def _scan_config_only_file(_file, cfg, **_options):
    return (
        [],
        [],
        set(),
        set(),
        _ConfigOnlyVisitor(),
        _ConfigOnlyVisitor(),
        [],
        [],
        [],
        None,
        None,
        cfg,
        [],
    )


def _scan_sql_file(file, cfg, *, enable_quality_rules, enable_danger_rules, project_root=None):
    from skylos.analysis.sql_files import analyze_sql_file
    from skylos.reporting.listing import POSTGRESQL_SECURITY_REVIEWS

    result = _scan_config_only_file(file, cfg)
    if not (enable_quality_rules or enable_danger_rules):
        return result
    findings, coverage = analyze_sql_file(file, cfg, project_root)
    result[5].sql_coverage = coverage
    for finding in findings:
        rule_id = finding["rule_id"]
        if rule_id in cfg.get("ignore", ()):
            continue
        if rule_id in POSTGRESQL_SECURITY_REVIEWS:
            if enable_danger_rules:
                finding["review_item"] = {"kind": POSTGRESQL_SECURITY_REVIEWS[rule_id], "blocking": False}
                result[7].append(finding)
        elif enable_quality_rules:
            result[6].append(finding)
    return result


NON_PYTHON_SCANNERS = (
    (TS_JS_SOURCE_EXTS, _scan_typescript_like_file),
    ((".go",), _scan_go_file),
    ((".java",), _scan_java_like_file),
    (PHP_SOURCE_EXTS, _scan_php_file),
    ((".rs",), _scan_rust_file),
    ((".rb",), _scan_ruby_file),
    ((".swift",), _scan_swift_file),
    (CPP_ANALYSIS_EXTS, _scan_cpp_file),
    ((".dart",), _scan_dart_file),
    ((".cs",), _scan_csharp_file),
    (KOTLIN_SOURCE_EXTS, _scan_kotlin_file),
    (SHELL_SOURCE_EXTS, _scan_shell_file),
    ((".sql",), _scan_sql_file),
    (SECRET_CONFIG_SUFFIXES, _scan_config_only_file),
)

_COMMENT_DIRECTIVE_SCANNERS = frozenset(
    {
        _scan_go_file,
        _scan_java_like_file,
        _scan_php_file,
        _scan_rust_file,
        _scan_cpp_file,
        _scan_dart_file,
        _scan_csharp_file,
        _scan_kotlin_file,
        _scan_shell_file,
    }
)
_ANALYSIS_TUPLE_DEFAULTS = (
    set,
    list,
    dict,
    dict,
    set,
    set,
    list,
    dict,
    dict,
    list,
    lambda: None,
    set,
    lambda: None,
    dict,
    lambda: False,
)
_MAX_DIRECTIVE_SOURCE_BYTES = 4_000_000


def _oversized_source_result(file, cfg, error):
    out = list(_scan_config_only_file(file, cfg))
    out.extend(factory() for factory in _ANALYSIS_TUPLE_DEFAULTS)
    out[25] = file_size_error(file, error)
    return tuple(out)


def _directive_source_limit(max_file_bytes) -> int:
    return min(
        _MAX_DIRECTIVE_SOURCE_BYTES,
        max_file_bytes or _MAX_DIRECTIVE_SOURCE_BYTES,
    )


def _read_directive_source(file, *, project_root=None, max_file_bytes=0) -> str | None:
    limit = _directive_source_limit(max_file_bytes)
    try:
        return read_source_text(
            file,
            limit,
            project_root=project_root,
            errors="replace",
            newline="",
        )
    except SourceFileTooLarge:
        if limit == max_file_bytes:
            raise
        return None


def comment_directive_ignores(file, raw: bytes, max_file_bytes=0):
    """The comment directives ``scan_non_python_file`` reads from these bytes."""
    if len(raw) > _directive_source_limit(max_file_bytes):
        return set(), {}
    return inline_ignores(file, raw.decode("utf-8", errors="replace"))


def _with_comment_directives(file, out, *, project_root=None, max_file_bytes=0):
    """Apply ``skylos: ignore`` comments to every finding category of a file.

    Quality and security findings on an ignored line move to the suppressed
    list here. Dead-code definitions and secrets read the same lines from the
    returned tuple (slots 13 and 26) and the dead-code visitor.
    """
    if not isinstance(out, tuple) or len(out) < 13:
        return out
    source = _read_directive_source(
        file, project_root=project_root, max_file_bytes=max_file_bytes
    )
    if source is None:
        return out
    ignore_lines, ignore_rules_by_line = inline_ignores(file, source)
    if not ignore_lines and not ignore_rules_by_line:
        return out
    quality, suppressed_quality = partition_inline_ignored_findings(
        list(out[6] or []), "quality", ignore_lines, ignore_rules_by_line
    )
    danger, suppressed_danger = partition_inline_ignored_findings(
        list(out[7] or []), "security", ignore_lines, ignore_rules_by_line
    )
    test_visitor = out[4]
    if test_visitor is not None:
        test_visitor.ignore_lines = ignore_lines
        test_visitor.ignore_rules_by_line = ignore_rules_by_line
    extended = list(out)
    for factory in _ANALYSIS_TUPLE_DEFAULTS[len(extended) - 13 :]:
        extended.append(factory())
    extended[6] = quality
    extended[7] = danger
    extended[13] = set(extended[13] or ()) | ignore_lines
    extended[14] = [*(extended[14] or ()), *suppressed_quality, *suppressed_danger]
    extended[26] = ignore_rules_by_line
    return tuple(extended)


def scan_non_python_file(
    file,
    cfg,
    *,
    enable_quality_rules: bool = True,
    enable_danger_rules: bool = True,
    enable_dead_code: bool = True,
    max_file_bytes: int | None = None,
    project_root=None,
    go_scan_scope=None,
    csharp_route_facts=None,
    go_facts=None,
):
    file_name = str(file)
    if Path(file).suffix.lower() == ".sql":
        file_name = file_name.lower()
    for suffixes, scanner in NON_PYTHON_SCANNERS:
        if not file_name.endswith(suffixes):
            continue
        limit = resolve_max_file_bytes(max_file_bytes)
        scope_options = _language_scan_options(
            scanner,
            limit,
            project_root=project_root,
            enable_dead_code=enable_dead_code,
            go_scan_scope=go_scan_scope,
            csharp_route_facts=csharp_route_facts,
            go_facts=go_facts,
        )
        scope_options.update(
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
        )
        try:
            return _scan_within_limit(
                file,
                cfg,
                scanner,
                limit=limit,
                options=scope_options,
                project_root=project_root,
            )
        except SourceFileTooLarge as error:
            return _oversized_source_result(file, cfg, error)
    return None


def _scan_within_limit(file, cfg, scanner, *, limit, options, project_root):
    check_source_file_size(file, limit)
    with bounded_source_reads(limit) as reads:
        out = _normalize_language_scan_output(scanner(file, cfg, **options))
        if scanner in _COMMENT_DIRECTIVE_SCANNERS:
            out = _with_comment_directives(
                file, out, project_root=project_root, max_file_bytes=limit
            )
    if reads.overflow is not None:
        raise reads.overflow
    # Native engines read sources themselves: a file that grew past the
    # limit while it was scanned is a size gap.
    check_source_file_size(file, limit)
    return out


def _language_scan_options(
    scanner,
    limit,
    *,
    project_root,
    enable_dead_code,
    go_scan_scope,
    csharp_route_facts,
    go_facts,
):
    options = {}
    if scanner is _scan_go_file:
        options.update(go_scan_scope=go_scan_scope, max_file_bytes=limit, go_facts=go_facts)
    if scanner is _scan_csharp_file:
        options["csharp_route_facts"] = csharp_route_facts
    if scanner in (_scan_typescript_like_file, _scan_rust_file):
        options.update(project_root=project_root, enable_dead_code=enable_dead_code)
    elif scanner is _scan_sql_file:
        options["project_root"] = project_root
    if scanner is _scan_typescript_like_file:
        options["max_file_bytes"] = limit
    return options


def _current_package(file, mod: str | None) -> str:
    if Path(file).name == "__init__.py":
        return mod or ""
    return mod.rsplit(".", 1)[0] if mod and "." in mod else (mod or "")


def _absolute_imports(node: ast.Import):
    return [
        (
            alias.name,
            node.lineno,
            "import",
            [alias.asname or alias.name],
        )
        for alias in node.names
    ]


def _absolute_from_import(node: ast.ImportFrom):
    names = [a.name for a in node.names if a.name != "*"]
    return [(node.module, node.lineno, "from_import", names)]


def _relative_from_import(node: ast.ImportFrom, cur_pkg: str):
    parts = cur_pkg.split(".") if cur_pkg else []
    up = node.level - 1
    if up > len(parts):
        return []

    base = ".".join(parts[: len(parts) - up])
    resolved = f"{base}.{node.module}" if node.module and base else node.module or base
    if not resolved:
        return []

    names = [a.name for a in node.names if a.name != "*"]
    return [(resolved, node.lineno, "from_import", names)]


def _raw_imports_for_node(node: ast.AST, cur_pkg: str):
    if isinstance(node, ast.Import):
        return _absolute_imports(node)
    if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
        return _absolute_from_import(node)
    if isinstance(node, ast.ImportFrom) and node.level and node.level > 0:
        return _relative_from_import(node, cur_pkg)
    return []


def collect_python_raw_imports(tree: ast.AST, file, mod: str | None):
    raw_imports = []
    cur_pkg = _current_package(file, mod)

    for node in ast.iter_child_nodes(tree):
        raw_imports.extend(_raw_imports_for_node(node, cur_pkg))

    return raw_imports
