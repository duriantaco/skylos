#!/usr/bin/env python3
import ast
from bisect import bisect_left, bisect_right
from operator import attrgetter
import sys
import json
import logging
import os
import re
import stat
import subprocess
import traceback
from pathlib import Path
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from functools import partial
from typing import NamedTuple, TypeVar

try:
    from skylos_fast import discover_files as _fast_discover
except ImportError:
    _fast_discover = None

from skylos.visitors.base import (
    IMPLICIT_DUNDERS,
    Visitor,
)
from skylos.visitors.stdlib_callbacks import HTML_PARSER_CALLBACKS, HTTP_HANDLER_CALLBACKS

from skylos.analysis.architecture_support import (
    architecture_iad_strict,
    expand_reexported_entrypoint_modules,
    find_package_boundary_modules,
)

from skylos.constants import (
    AUTO_CALLED,
    DEFAULT_EXCLUDE_FOLDERS,
    MARKREFS_TICK_DEFAULT,
    RIPGREP_INSTALL_URL,
    TEST_FILE_RE,
)

from skylos.visitors.framework_aware import FrameworkAwareVisitor
from skylos.visitors.test_aware import TestAwareVisitor
from skylos.visitors.languages.cpp import CPP_HEADER_EXTS, CPP_SOURCE_EXTS
from skylos.visitors.languages.php import PHP_SOURCE_EXTS
from skylos.visitors.languages.php.callables import (
    CLASS_PATTERN_PREFIX as PHP_CLASS_PATTERN_PREFIX,
    SPELLED_PREFIX as PHP_SPELLED_PREFIX,
    class_pattern as php_class_pattern,
)
from skylos.visitors.languages.shell import SHELL_SOURCE_EXTS
from skylos.visitors.languages.typescript.analysis import (
    build_ts_import_graph,
    demote_unconsumed_ts_exports,
    _discover_ts_vscode_lifecycle_entry_files,
    discover_ts_build_aliases,
    discover_ts_bundle_entry_files,
    discover_ts_reexport_context,
    find_dead_ts_files,
    prune_dead_ts_import_consumers,
    find_unused_ts_exports,
    mark_package_api_ts_exports_consumed,
    resolve_ts_module,
)
from skylos.visitors.languages.typescript.build_configs import (
    JestMappedResolver,
    apply_ts_module_substitutions,
)
from skylos.visitors.languages.typescript.framework import is_framework_loaded_file
from skylos.visitors.languages.typescript.computed_imports import expand_computed_imports
from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file
from skylos.visitors.languages.typescript.module_scope_config import (
    pin_html_index_snapshot,
)
from skylos.analysis.ast_cache import (
    MODE_IGNORE,
    load_python_module,
    run_memo,
    releases_python_ast_cache,
)
from skylos.visitors.languages.go import clear_go_cache
from skylos.visitors.languages.php.drupal import clear_drupal_cache
from skylos.visitors.languages.php.laravel import laravel_decides

from skylos.rules.secrets import (
    SECRET_CONFIG_SUFFIXES as _SECRET_CONFIG_SUFFIXES,
    SECRET_FILE_NAMES as _SECRET_FILE_NAMES,
    SECRET_ONLY_FILE_SUFFIXES as _SECRET_ONLY_FILE_SUFFIXES,
    SECRET_TEXT_FILE_SUFFIXES as _SECRET_TEXT_FILE_SUFFIXES,
    file_starts_like_shell_script as _file_starts_like_shell_script,
    is_aws_credential_path as _is_aws_credential_path,
    is_client_exposure_context as _is_client_exposure_context,
    is_provider_only_secret_name as _is_provider_only_secret_name,
    is_secret_scan_name as _is_secret_scan_name,
    is_test_secret_path as _is_test_secret_path,
    may_be_shell_script as _may_be_shell_script,
)
from skylos.rules.secrets import scan_ctx as _secrets_scan_ctx

from skylos.config import load_config
from skylos.analysis.errors import analysis_error_payload as _analysis_error_payload
from skylos.analysis.errors import (
    collect_check_diagnostics,
    dedupe_source_analysis_errors,
    python_blocking_analysis_errors as _filter_python_blocking_analysis_errors,
)
from skylos.analysis.finding_filter import (
    finding_is_inline_ignored as _finding_is_inline_ignored,
)
from skylos.core.file_discovery import (
    discover_source_files,
    exclusion_matcher,
    find_git_root,
    should_exclude_path,
)
from skylos.core.git_context import GitContext
from skylos.core.inline_directives import comment_family
from skylos.core.git_safety import (
    read_only_git_command,
    read_only_git_environment,
)
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.core.linter import LinterVisitor
from skylos.core.review_context import build_analysis_review_context
from skylos.deadcode.import_chains import (
    ImportChains,
    drop_stale_reasons,
    restore_imports_of_live,
    with_import_callers,
)
from skylos.deadcode.java_methods import PREFIX as JAVA_CALL_PREFIX, JavaMethods
from skylos.deadcode.ruby_inheritance import (
    LINEAGE_PREFIX as RUBY_LINEAGE_PREFIX,
    SELF_CALL_PREFIX as RUBY_SELF_CALL_PREFIX,
    SUPER_PREFIX as RUBY_SUPER_PREFIX,
    RubyInheritance,
)
from skylos.deadcode.php_inheritance import (
    OVERRIDE_PREFIX as PHP_OVERRIDE_PREFIX,
    PhpInheritance,
)
from skylos.deadcode.signature_contracts import mark_signature_contract_parameters
from skylos.deadcode.attribute_receivers import (
    AttributeReceiverEvidence,
    ReceiverFacts,
)
from skylos.deadcode.same_name_definitions import (
    NAME_RESOLVED_FAMILIES,
    SameNameGroups,
    same_name_definition_key,
)
from skylos.deadcode.django_converter_liveness import find_django_converter_classes

from skylos.rules.quality.policy import analyze_repo_policy
from skylos.rules.quality.comment_density import (
    RULE_ID as COMMENT_DENSITY_RULE_ID,
    repository_comment_density,
)
from skylos.rules.vibe_dictionary import build_vibe_dictionary
from skylos.rules.quality.clones import (
    CloneConfig,
    GroupingMode,
    CloneType,
    detect_pairs,
    group_pairs,
    python_imports_outside_tests,
    without_test_only_groups,
)
from skylos.analysis.penalties import HOOK_REQUIRES_REGISTRATION, apply_penalties
from skylos.analysis.progress import counted_items, start_phase
from skylos.analysis.file_worker import process_file

from skylos.scale.parallel_static import (
    WORKER_CRASH_MESSAGE,
    WORKER_TIMEOUT_MESSAGE,
    WorkerCrash,
    WorkerTimeout,
    run_proc_file_parallel,
)

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("Skylos")
PYTHON_SIGNATURE_SUFFIXES = (".py", ".pyi", ".pyw")

# Compatibility aliases for integrations that imported these private helpers from
# skylos.analyzer before architecture reporting moved to its own dependency layer.
_architecture_iad_strict = architecture_iad_strict
_expand_reexported_entrypoint_modules = expand_reexported_entrypoint_modules
_find_package_boundary_modules = find_package_boundary_modules

_OPTIONAL_RUN_STATE_ATTRIBUTES = (
    "_sca_coverage",
    "_supply_chain_summary",
    "_dependency_import_notes",
    "_analysis_scope",
    "_review_context",
    "_review_file_configs",
    "_ai_verification_expectations",
    "_ai_verification_checks",
    "_language_engine_reports",
    "_module_root_path",
    "_project_root",
    "_pytest_import_lookup",
    "pattern_trackers",
    "_global_abc_classes",
    "_global_protocol_classes",
    "_global_abstract_methods",
    "_global_abc_implementers",
    "_global_protocol_implementers",
    "_global_protocol_method_names",
    "_global_django_path_converter_classes",
    "_django_hook_proof",
    "_abstract_override_indexes",
    "_duck_typed_implementers",
    "_dotted_variable_simple_name_counts",
    "_module_variable_names",
    "_imported_example_modules",
    "_entrypoint_target_qnames",
    "_global_type_map",
    "_all_used_attr_names",
    "_all_used_attr_context",
    "_attribute_receiver_facts",
    "_attribute_receiver_evidence",
    "_param_method_refs",
    "_call_arg_types",
    "_grep_verify_report",
    "_grep_verify_incomplete_candidates",
    "_python_reachability_report",
    "_import_to_original",
    "_refs_from_file",
    "_refs_through_import",
    "_import_chains",
    "_dead_read_imports",
    "_transitive_dead_kills",
    "_dead_code_scope_keys",
    "_dead_code_liveness_report",
    "ts_consumed_exports",
    "_ts_wildcard_edges",
    "_ts_importers_of",
    "_ts_file_wildcard_edges",
    "_ts_file_importers_of",
    "_ts_reexport_ref_counts",
    "_ts_demoted_exports",
    "_ts_synthetic_export_method_refs",
    "_ts_dynamic_computed_call_files",
    "_ts_module_requests",
    "_ts_module_resolver",
    "_unresolved_import_analysis",
    "_browser_script_entry_files",
    "_generated_file_scope",
    "_module_names_by_file",
)


def _merge_project_config_overrides(project_cfg, overrides):
    if not isinstance(overrides, dict):
        return project_cfg
    if not isinstance(project_cfg, dict):
        project_cfg = {}

    merged = dict(project_cfg)
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            nested = dict(merged[key])
            for nested_key, nested_value in value.items():
                existing_value = nested.get(nested_key)
                if isinstance(existing_value, list) and isinstance(nested_value, list):
                    nested[nested_key] = _merge_ordered_lists(
                        existing_value, nested_value
                    )
                else:
                    nested[nested_key] = nested_value
            merged[key] = nested
        else:
            merged[key] = value
    return merged


def _resolution_scope_limited(project_cfg, threshold: int) -> bool:
    """Whether configured suppression makes absence unsafe for issue resolution."""
    if threshold != 60 or not isinstance(project_cfg, dict):
        return True
    if any(
        project_cfg.get(key)
        for key in (
            "ignore",
            "exclude",
            "whitelist",
            "whitelist_documented",
            "whitelist_temporary",
            "lower_confidence",
            "overrides",
            "non_library_dirs",
        )
    ):
        return True
    if project_cfg.get("check_circular") is False:
        return True
    masking = project_cfg.get("masking")
    if not isinstance(masking, dict):
        return True
    if any(masking.get(key) for key in ("names", "decorators", "bases")):
        return True
    if masking.get("keep_docstring") is not True:
        return True
    dead_code = project_cfg.get("dead_code")
    return not isinstance(dead_code, dict) or bool(
        dead_code.get("entrypoints")
        or dead_code.get("entrypoint_paths")
        or dead_code.get("entrypoint_modules")
    )


def _merge_ordered_lists(left, right):
    merged = []
    for value in list(left) + list(right):
        if value not in merged:
            merged.append(value)
    return merged


def _python_signature_files(files):
    py_files = []
    for file_path in files:
        if str(file_path).endswith(PYTHON_SIGNATURE_SUFFIXES):
            py_files.append(file_path)
    return py_files


def _verification_surface_root(path, discovered_root, project_root):
    targets = path if isinstance(path, (list, tuple)) else [path]
    resolved_targets = [Path(target).resolve() for target in targets]
    if resolved_targets and all(target.is_file() for target in resolved_targets):
        return project_root
    return Path(discovered_root).resolve()


def _verification_should_discover_workspace(path):
    targets = path if isinstance(path, (list, tuple)) else [path]
    resolved_targets = [Path(target).resolve() for target in targets]
    return bool(resolved_targets) and all(
        target.is_file() for target in resolved_targets
    )


def _python_verification_surface_root(surface_root):
    root = Path(surface_root).resolve()
    if any(
        (root / f"__init__{suffix}").is_file() for suffix in PYTHON_SIGNATURE_SUFFIXES
    ):
        return root.parent
    return root


def _supply_chain_summary(root, sca_findings) -> dict:
    """``dependency_inventory``, ``supply_chain_posture``, ``ci_inventory`` and
    ``agent_hooks`` for a finished dependency scan; empty when they cannot be
    built."""
    try:
        from skylos.rules.sca.posture import build_supply_chain_summary

        return build_supply_chain_summary(root, sca_findings)
    except Exception:  # noqa: BLE001 - summary blocks never fail a scan
        if os.getenv("SKYLOS_DEBUG"):
            logger.error(traceback.format_exc())
        return {}


def _npm_import_usage_summary(root, findings, files, *, source_scope=None):
    """Optional evidence must not affect advisory lookup or gate coverage."""
    if not findings:
        return {}
    try:
        from skylos.rules.sca.npm_import_usage import enrich_npm_import_usage

        receipt = enrich_npm_import_usage(
            findings,
            root,
            source_files=files,
            inventory=getattr(findings, "inventory", None),
            source_scope=source_scope,
        )
        return (
            {"npm_import_usage": receipt}
            if receipt["status"] != "not_applicable"
            else {}
        )
    except Exception:
        logger.debug("Could not collect npm import evidence", exc_info=True)
        return {}


def _license_policy_findings(
    project_root, project_cfg, project_ignore, suppressed=None
):
    """SKY-SCA-LIC001 findings from the configured license policy (offline)."""
    try:
        from skylos.rules.sca.licenses import scan_license_policy

        return scan_license_policy(
            project_root,
            project_cfg,
            project_ignore=project_ignore,
            suppressed=suppressed,
        )
    except Exception:
        if os.getenv("SKYLOS_DEBUG"):
            logger.error(traceback.format_exc())
        return []


def _extend_unsuppressed_danger_findings(
    findings,
    *,
    project_ignore,
    per_file_ignore_lines,
    per_file_ignore_rules,
    all_dangers,
    all_suppressed,
):
    for finding in findings:
        if finding.get("rule_id") in project_ignore:
            continue

        file_key = str(finding.get("file", ""))
        f_ignore = per_file_ignore_lines.get(file_key, set())
        f_ignore_rules = per_file_ignore_rules.get(file_key, {})
        if _finding_is_inline_ignored(finding, f_ignore, f_ignore_rules):
            suppressed = dict(finding)
            suppressed["category"] = "danger"
            suppressed["reason"] = "inline ignore comment"
            all_suppressed.append(suppressed)
            continue

        all_dangers.append(finding)


def _extend_unsuppressed_ai_defect_findings(
    findings,
    *,
    project_ignore,
    per_file_ignore_lines,
    per_file_ignore_rules,
    all_ai_defects,
    all_suppressed,
):
    for finding in findings:
        if finding.get("rule_id") in project_ignore:
            continue

        file_key = str(finding.get("file", ""))
        f_ignore = per_file_ignore_lines.get(file_key, set())
        f_ignore_rules = per_file_ignore_rules.get(file_key, {})
        if _finding_is_inline_ignored(finding, f_ignore, f_ignore_rules):
            suppressed = dict(finding)
            suppressed["category"] = "ai_defect"
            suppressed["reason"] = "inline ignore comment"
            all_suppressed.append(suppressed)
            continue

        all_ai_defects.append(finding)


def _report_member_findings(
    findings,
    coverage,
    rule_id,
    *,
    project_root,
    requested_changed_files,
    project_cfg,
    thr,
    per_file_ignore_lines,
    per_file_ignore_rules,
    all_suppressed,
):
    """Scope, whitelist, threshold and inline-ignore member findings.

    Shared by enum (SKY-U007) and namespace (SKY-U008) member findings, which
    are reported in ``unused_variables``. ``coverage`` gets the counts.
    """
    from skylos.config import is_whitelisted

    changed_paths = (
        {
            _canonical_analysis_path(changed_file, project_root)
            for changed_file in requested_changed_files
        }
        if requested_changed_files is not None
        else None
    )
    coverage.update(
        report_scope="changed_files" if changed_paths is not None else "selected_sources",
        outside_changed_files_count=0,
        suppressed_count=0,
        below_threshold_count=0,
        reported_count=0,
    )
    kept = []
    for finding in findings:
        filename = str(finding["file"])
        if (
            changed_paths is not None
            and _canonical_analysis_path(filename, project_root) not in changed_paths
        ):
            coverage["outside_changed_files_count"] += 1
            continue
        whitelisted, whitelist_reason, lowered_confidence = is_whitelisted(
            finding.get("full_name") or finding["name"], filename, project_cfg
        )
        if whitelisted:
            all_suppressed.append(
                {
                    **finding,
                    "category": "unused_variables",
                    "reason": whitelist_reason,
                    "suppression_code": rule_id,
                }
            )
            coverage["suppressed_count"] += 1
            continue
        if lowered_confidence:
            finding["confidence"] = min(finding.get("confidence", 0), lowered_confidence)
        if finding.get("confidence", 0) < thr:
            coverage["below_threshold_count"] += 1
            continue
        if _finding_is_inline_ignored(
            finding,
            per_file_ignore_lines.get(filename),
            per_file_ignore_rules.get(filename),
        ):
            all_suppressed.append(
                {
                    **finding,
                    "category": "unused_variables",
                    "reason": "inline ignore comment",
                }
            )
            coverage["suppressed_count"] += 1
        else:
            kept.append(finding)
            coverage["reported_count"] += 1
    return kept


def _extend_unsuppressed_dead_file_findings(
    findings,
    *,
    project_ignore,
    per_file_ignore_lines,
    per_file_ignore_rules,
    unused_files,
    all_suppressed,
):
    for finding in findings:
        if finding.get("rule_id") in project_ignore:
            continue

        file_key = str(finding.get("file", ""))
        ignored_lines = per_file_ignore_lines.get(file_key, set())
        ignored_rules = per_file_ignore_rules.get(file_key, {})
        if _finding_is_inline_ignored(finding, ignored_lines, ignored_rules):
            all_suppressed.append(
                {
                    **finding,
                    "category": "dead_code",
                    "reason": "inline ignore comment",
                }
            )
            continue

        unused_files.append(finding)


def _append_ai_verification_result(
    findings,
    check,
    *,
    project_ignore,
    per_file_ignore_lines,
    per_file_ignore_rules,
    all_ai_defects,
    all_suppressed,
    verification_checks,
):
    from skylos.core.verification_coverage import reconcile_check_findings

    before_count = len(all_ai_defects)
    before_suppressed = len(all_suppressed)
    _extend_unsuppressed_ai_defect_findings(
        findings,
        project_ignore=project_ignore,
        per_file_ignore_lines=per_file_ignore_lines,
        per_file_ignore_rules=per_file_ignore_rules,
        all_ai_defects=all_ai_defects,
        all_suppressed=all_suppressed,
    )
    accepted_count = len(all_ai_defects) - before_count
    suppressed_count = len(all_suppressed) - before_suppressed
    verification_checks.append(
        reconcile_check_findings(
            check,
            accepted_count,
            suppressed_count=suppressed_count,
        )
    )


def _relative_changed_file(root, changed_file):
    changed_path = Path(changed_file)
    if not changed_path.is_absolute():
        return str(changed_file)

    try:
        return str(changed_path.resolve().relative_to(root))
    except ValueError:
        return str(changed_path)


def _scoped_changed_paths(root, scan_paths, changed_files, *, resolve_symlinks=True):
    """Keep changed paths inside the requested files/directories, even if deleted."""
    targets = scan_paths if isinstance(scan_paths, (list, tuple)) else [scan_paths]

    def normalize(value):
        value = Path(value).expanduser()
        if resolve_symlinks:
            return value.resolve()
        from skylos.security.regression_diff import _lexical_repository_path

        return _lexical_repository_path(root, Path(os.path.abspath(value)))

    targets = [normalize(target) for target in targets]
    selected = set()
    for changed_file in changed_files or ():
        candidate = Path(changed_file)
        candidate = normalize(
            candidate if candidate.is_absolute() else Path(root) / candidate
        )
        for target in targets:
            if candidate == target or (
                target.is_dir() and candidate.is_relative_to(target)
            ):
                selected.add(candidate)
                break
    return selected


def _decode_git_diff_line(line: bytes) -> str:
    try:
        return line.decode("utf-8")
    except UnicodeDecodeError:
        return line.decode("cp1252", errors="replace")


def _read_git_diff(context: GitContext, *args: str) -> str:
    result = context.run_bytes(*args)
    if result.returncode != 0 or not result.stdout.strip():
        return ""
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        # Old and new source can have different encodings in the same patch.
        return "\n".join(
            _decode_git_diff_line(line) for line in result.stdout.split(b"\n")
        )


def _git_diff_for_changed_file(root, rel_file, diff_base):
    # Assertion-weakening, test-impact and diff-signal passes each ask for
    # the same diff; compute it once per analyzer run.
    return run_memo(
        ("git-diff-for-changed-file", str(root), str(rel_file), diff_base),
        lambda: _compute_git_diff_for_changed_file(root, rel_file, diff_base),
    )


def _working_tree_diff_start(context, diff_base):
    """Merge base of ``diff_base`` and HEAD for base-to-working-tree diffs.

    ``--diff-base REF`` covers committed, staged and unstaged edits, so
    per-file diffs compare the merge base with the working tree instead of
    ``REF...HEAD`` (which misses uncommitted work).
    """
    if not diff_base:
        return None

    def compute():
        result = context.run("merge-base", diff_base, "HEAD")
        if result.returncode != 0:
            return None
        return (result.stdout or "").strip() or None

    return run_memo(("git-merge-base", str(context.root), diff_base), compute)


def _requires_security_control_history(context, diff_base, changed_files):
    from skylos.security.regression_diff import SOURCE_SUFFIXES

    # Git history can contain supported source behind an unsupported rename.
    # A damaged marker must remain visible rather than look like a non-Git scan.
    return bool(
        diff_base
        or find_git_root(context.root) is not None
        or context.env.get("GIT_DIR")
        or any(
            (directory / ".git").is_symlink()
            for directory in (context.root, *context.root.parents)
        )
        or any(Path(item).suffix.lower() in SOURCE_SUFFIXES for item in changed_files)
    )


def _compute_git_diff_for_changed_file(root, rel_file, diff_base):
    context = GitContext.from_path(root)
    pathspec = f":(literal){rel_file}"
    merge_base = _working_tree_diff_start(context, diff_base)
    if merge_base:
        diff_cmd = ["diff", merge_base, "--", pathspec]
    elif diff_base:
        diff_cmd = ["diff", f"{diff_base}...HEAD", "--", pathspec]
    else:
        diff_cmd = ["diff", "HEAD", "--", pathspec]

    diff_text = _read_git_diff(context, *diff_cmd)
    if diff_text or not diff_base:
        return diff_text
    return _read_git_diff(context, "diff", "HEAD", "--", pathspec)


def _scan_ai_defect_diff_signals(
    root,
    changed_files,
    *,
    project_ignore,
    per_file_ignore_lines,
    per_file_ignore_rules,
    all_ai_defects,
    all_suppressed,
):
    from skylos.rules.ai_defect.api_surface_drift import detect_cli_surface_drift
    from skylos.rules.ai_defect.ci_permission_expansion import (
        detect_ci_permission_expansion,
    )
    from skylos.security.contracts import resolve_diff_base_ref

    diff_base = resolve_diff_base_ref(root)
    for changed_file in changed_files:
        rel_file = _relative_changed_file(root, changed_file)
        diff_text = _git_diff_for_changed_file(root, rel_file, diff_base)
        if not diff_text:
            continue

        if "SKY-A103" not in project_ignore:
            _extend_unsuppressed_ai_defect_findings(
                detect_ci_permission_expansion(diff_text, rel_file),
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                all_ai_defects=all_ai_defects,
                all_suppressed=all_suppressed,
            )

        if "SKY-A104" not in project_ignore:
            _extend_unsuppressed_ai_defect_findings(
                detect_cli_surface_drift(diff_text, rel_file),
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                all_ai_defects=all_ai_defects,
                all_suppressed=all_suppressed,
            )

    if {"SKY-A122", "SKY-A125"} - set(project_ignore):
        # AI-reviewer settings changed (A122) and scanner suppression markers
        # added (A125): base against head, like `skylos done`.
        from skylos.rules.ai_defect.guardrails import scan_git_changes

        _extend_unsuppressed_ai_defect_findings(
            scan_git_changes(
                root, changed_files, diff_base, project_ignore=project_ignore
            ),
            project_ignore=project_ignore,
            per_file_ignore_lines=per_file_ignore_lines,
            per_file_ignore_rules=per_file_ignore_rules,
            all_ai_defects=all_ai_defects,
            all_suppressed=all_suppressed,
        )


def _dependency_bump_findings(
    root, scan_paths, changed_files, excludes, project_ignore, diff_base=None
):
    if "SKY-A106" in project_ignore:
        return []
    try:
        from skylos.rules.ai_defect.dependency_bump_scan import (
            scan_mirrored_dependency_bumps,
        )
        from skylos.security.contracts import resolve_diff_base_ref

        return scan_mirrored_dependency_bumps(
            root,
            scan_paths=scan_paths,
            changed_files=changed_files,
            exclude_folders=excludes,
            diff_base=diff_base
            if diff_base is not None
            else resolve_diff_base_ref(root),
        )
    except Exception:
        if os.getenv("SKYLOS_DEBUG"):
            logger.error("Dependency bump advisory scan failed", exc_info=True)
        return []


MAX_SECRET_CONFIG_BYTES = 8_000_000
MAX_DIFF_TEST_SOURCE_BYTES = 2 * 1024 * 1024
_GENERATED_GREP_CACHE_RELATIVE = Path(".skylos/cache/grep_results.json")
_GIT_TRACKING_TIMEOUT_SECONDS = 5

_TS_JS_SOURCE_EXTS = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
)
_PHP_SOURCE_EXTS = PHP_SOURCE_EXTS
_RUST_SOURCE_EXTS = (".rs",)
_RUBY_SOURCE_EXTS = (".rb",)
_SWIFT_SOURCE_EXTS = (".swift",)
_CPP_SOURCE_EXTS = CPP_SOURCE_EXTS + CPP_HEADER_EXTS
_DART_SOURCE_EXTS = (".dart",)
_CSHARP_SOURCE_EXTS = (".cs",)
_KOTLIN_SOURCE_EXTS = (".kt", ".kts")
_SHELL_SOURCE_EXTS = SHELL_SOURCE_EXTS
# Every suffix a directory scan parses as source.
ANALYZED_SOURCE_SUFFIXES = frozenset(
    {
        *PYTHON_SIGNATURE_SUFFIXES,
        ".go",
        *_TS_JS_SOURCE_EXTS,
        ".java",
        *_PHP_SOURCE_EXTS,
        *_RUST_SOURCE_EXTS,
        *_RUBY_SOURCE_EXTS,
        *_SWIFT_SOURCE_EXTS,
        *_CPP_SOURCE_EXTS,
        *_DART_SOURCE_EXTS,
        *_CSHARP_SOURCE_EXTS,
        *_KOTLIN_SOURCE_EXTS,
        *_SHELL_SOURCE_EXTS,
        ".sql",
    }
)
_NON_PYTHON_SOURCE_SUFFIXES = frozenset(
    ANALYZED_SOURCE_SUFFIXES - set(PYTHON_SIGNATURE_SUFFIXES)
)


def _python_blocking_analysis_errors(analysis_errors):
    return _filter_python_blocking_analysis_errors(
        analysis_errors,
        non_python_source_suffixes=_NON_PYTHON_SOURCE_SUFFIXES,
    )


_PYTHON_SOURCE_ROOT_NAMES = {"src", "lib", "python"}
_REFERENCE_LANGUAGE_FAMILIES = {
    **dict.fromkeys(PYTHON_SIGNATURE_SUFFIXES, "python"),
    **dict.fromkeys(_TS_JS_SOURCE_EXTS, "typescript"),
    **dict.fromkeys(_CPP_SOURCE_EXTS, "cpp"),
    **dict.fromkeys(_PHP_SOURCE_EXTS, "php"),
    **dict.fromkeys(_RUST_SOURCE_EXTS, "rust"),
    **dict.fromkeys(_RUBY_SOURCE_EXTS, "ruby"),
    **dict.fromkeys(_SWIFT_SOURCE_EXTS, "swift"),
    **dict.fromkeys(_DART_SOURCE_EXTS, "dart"),
    **dict.fromkeys(_CSHARP_SOURCE_EXTS, "csharp"),
    **dict.fromkeys(_KOTLIN_SOURCE_EXTS, "jvm"),
    ".java": "jvm",
    ".go": "go",
}


def _reference_language_family(filename):
    if isinstance(filename, Path):
        return _REFERENCE_LANGUAGE_FAMILIES.get(filename.suffix.lower())
    if not isinstance(filename, str):
        return None
    if filename.endswith(("/", "\\")):
        return _REFERENCE_LANGUAGE_FAMILIES.get(Path(filename).suffix.lower())
    slash = max(filename.rfind("/"), filename.rfind("\\"))
    dot = filename.rfind(".", slash + 1)
    if dot <= slash + 1:
        return None
    return _REFERENCE_LANGUAGE_FAMILIES.get(filename[dot:].lower())


_URLLIB_REQUEST_HANDLER_BASES = {
    "BaseHandler",
    "HTTPDefaultErrorHandler",
    "HTTPRedirectHandler",
    "HTTPCookieProcessor",
    "ProxyHandler",
    "HTTPPasswordMgr",
    "HTTPPasswordMgrWithDefaultRealm",
    "AbstractBasicAuthHandler",
    "HTTPBasicAuthHandler",
    "ProxyBasicAuthHandler",
    "AbstractDigestAuthHandler",
    "HTTPDigestAuthHandler",
    "ProxyDigestAuthHandler",
    "HTTPHandler",
    "HTTPSHandler",
    "FileHandler",
    "FTPHandler",
    "CacheFTPHandler",
    "UnknownHandler",
    "HTTPErrorProcessor",
    "DataHandler",
}

_URLLIB_REQUEST_PROTOCOL_HOOK_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*_(?:open|request|response)|"
    r"http_error(?:_[0-9]{3})?|default_open|unknown_open|redirect_request)$"
)


def _base_class_leaf_names(class_def) -> set[str]:
    leaves: set[str] = set()
    for base in getattr(class_def, "base_classes", []):
        leaves.add(str(base).split(".")[-1])
    return leaves


def _class_has_base_leaf(class_def, leaf_names: set[str]) -> bool:
    return bool(_base_class_leaf_names(class_def) & leaf_names)


def _is_secret_config_candidate(path: Path) -> bool:
    if _is_aws_credential_path(str(path)):
        return True
    name = path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    if name in _SECRET_FILE_NAMES or name.startswith("dockerfile."):
        return True
    suffix = path.suffix.lower()
    if suffix in _SECRET_CONFIG_SUFFIXES or suffix in _SECRET_ONLY_FILE_SUFFIXES:
        return True
    if suffix not in ANALYZED_SOURCE_SUFFIXES and _is_secret_scan_name(path.name):
        return True
    return _may_be_shell_script(path.name)


def _is_provider_only_secret_text(path: Path) -> bool:
    # These files enter the secret-only collector, never a language parser.
    return (
        _is_aws_credential_path(str(path))
        or _is_provider_only_secret_name(path.name)
        or path.suffix.lower()
        in {
            ".html",
            ".htm",
            ".css",
            ".map",
        }
    )


def _resolve_secret_config_candidate(path: Path, root: Path) -> Path | None:
    try:
        resolved_root = Path(root).resolve(strict=True)
        raw_candidate = Path(os.path.abspath(Path(path)))
        if _is_provider_only_secret_text(raw_candidate):
            from skylos.security.regression_diff import _lexical_repository_path

            raw_candidate = _lexical_repository_path(resolved_root, raw_candidate)
            relative = raw_candidate.relative_to(resolved_root)
            current = resolved_root
            for part in relative.parts:
                current /= part
                if current.is_symlink():
                    return None
        if raw_candidate.is_symlink():
            return None
        candidate = raw_candidate.parent.resolve(strict=True) / raw_candidate.name
        if candidate.is_symlink():
            return None
        relative_candidate = candidate.relative_to(resolved_root)
        if not relative_candidate.parts or any(
            part in {"", ".", ".."} for part in relative_candidate.parts
        ):
            return None
        current = resolved_root
        for part in relative_candidate.parts:
            current /= part
            if current.is_symlink():
                return None
        if not _is_secret_config_candidate(candidate):
            return None
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    if not resolved.is_file():
        return None
    return resolved


def _walk_secret_config_dir(target: Path, root: Path, excluded: set[str] | None):
    # Literal exclusions match descendants too. A wildcard that matches a
    # directory can still leave some files below it in scope.
    prune_directory = exclusion_matcher(
        root, [pattern for pattern in excluded or () if "*" not in pattern]
    )
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        base = Path(dirpath)
        kept = []
        for dirname in dirnames:
            child = base / dirname
            if prune_directory(child):
                continue
            if child.is_symlink():
                yield child
                continue
            kept.append(dirname)
        dirnames[:] = kept
        for filename in filenames:
            path = base / filename
            if not _links_to_sibling_text(path, root, excluded):
                yield path


def _links_to_sibling_text(path: Path, root: Path, excluded) -> bool:
    # The walk reads the sibling on its own under the same path rules, so the
    # link adds no unread text. The link itself is never opened.
    target = _sibling_text_link_target(path)
    return (
        target is not None
        and _resolve_secret_config_candidate(target, root) == target
        and not should_exclude_path(target, root, excluded)
        and _secret_path_rules(path, root) == _secret_path_rules(target, root)
    )


def _sibling_text_link_target(path: Path) -> Path | None:
    suffix = path.suffix.lower()
    if suffix not in _SECRET_TEXT_FILE_SUFFIXES or not path.is_symlink():
        return None
    try:
        target = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if target.parent != path.parent or target.suffix.lower() != suffix:
        return None
    return target


def _secret_path_rules(path: Path, root: Path) -> tuple[bool, bool]:
    relative = path.relative_to(root).as_posix()
    return _is_test_secret_path(relative), _is_client_exposure_context(relative, ())


def _iter_secret_config_candidates(
    root: Path,
    scan_target,
    changed_files: set[str] | None,
    excluded: set[str] | None = None,
):
    if changed_files is not None:
        for candidate in _normalize_secret_changed_files(
            root, scan_target, changed_files
        ):
            yield Path(candidate)
        return

    for target in _absolute_secret_scan_targets(scan_target):
        if target.is_file() or target.is_symlink() or not target.is_dir():
            yield target
        elif target.is_dir():
            yield from _walk_secret_config_dir(target, root, excluded)


def _absolute_secret_scan_targets(scan_target) -> tuple[Path, ...]:
    raw_targets = (
        scan_target if isinstance(scan_target, (list, tuple)) else (scan_target,)
    )
    targets = []
    for raw_target in raw_targets:
        target = Path(raw_target).expanduser()
        if not target.is_absolute():
            target = Path(os.path.abspath(target))
        if not target.is_symlink():
            try:
                target = target.resolve(strict=False)
            except OSError:
                pass
        targets.append(target)
    return tuple(targets)


def _is_generated_grep_cache(candidate: Path, root: Path) -> bool:
    try:
        return candidate.relative_to(root) == _GENERATED_GREP_CACHE_RELATIVE
    except ValueError:
        return False


def _explicitly_targets_generated_grep_cache(
    candidate: Path,
    scan_target,
) -> bool:
    if scan_target is None:
        return False
    cache_dir = candidate.parent
    cache_root = cache_dir.parent
    return any(
        target in {candidate, cache_dir, cache_root}
        for target in _absolute_secret_scan_targets(scan_target)
    )


def _git_tracking_status(candidate: Path) -> bool | None:
    try:
        candidate = candidate.resolve(strict=False)
    except OSError:
        return None
    git_root = find_git_root(candidate.parent)
    if git_root is None:
        return False
    try:
        relative = candidate.relative_to(git_root).as_posix()
        result = subprocess.run(
            read_only_git_command(
                ["ls-files", "--error-unmatch", "--", relative],
                literal_pathspecs=True,
            ),
            cwd=git_root,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=read_only_git_environment(),
            timeout=_GIT_TRACKING_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _should_scan_generated_grep_cache(
    candidate: Path,
    *,
    root: Path,
    scan_target,
    selected_by_changed_files: bool,
) -> bool:
    if not _is_generated_grep_cache(candidate, root):
        return True
    if selected_by_changed_files:
        return True
    if _explicitly_targets_generated_grep_cache(candidate, scan_target):
        return True
    return _git_tracking_status(candidate) is not False


def _is_within_secret_scan_targets(
    candidate: Path, scan_targets: tuple[Path, ...]
) -> bool:
    for target in scan_targets:
        if candidate == target:
            return True
        if target.is_symlink() or not target.is_dir():
            continue
        try:
            candidate.relative_to(target)
            return True
        except ValueError:
            continue
    return False


def _normalize_secret_changed_files(
    root: Path,
    scan_target,
    changed_files: set[str] | None,
) -> set[str] | None:
    if changed_files is None:
        return None

    scan_targets = _absolute_secret_scan_targets(scan_target)
    normalized = set()
    for raw_path in changed_files:
        candidate = Path(raw_path).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        candidate = Path(os.path.abspath(candidate))
        if _is_provider_only_secret_text(candidate):
            from skylos.security.regression_diff import _lexical_repository_path

            candidate = _lexical_repository_path(root, candidate)
            text_targets = tuple(
                _lexical_repository_path(root, target) for target in scan_targets
            )
            if candidate.is_relative_to(root) and _is_within_secret_scan_targets(
                candidate, text_targets
            ):
                normalized.add(str(candidate))
            continue
        try:
            candidate = candidate.parent.resolve(strict=False) / candidate.name
            scope_candidate = candidate.resolve(strict=False)
        except OSError:
            continue
        if _is_within_secret_scan_targets(scope_candidate, scan_targets):
            normalized.add(str(candidate))
    return normalized


def _read_secret_file_content(root: Path, path: Path):
    from skylos.rules.secret_text import decode_secret_file_text

    # Latin-1 plus unchanged newlines transports every original byte through
    # the existing contained, size-bounded no-follow reader before decoding.
    raw_text = read_project_text_no_symlink(
        root,
        path,
        max_bytes=MAX_SECRET_CONFIG_BYTES,
        encoding="latin-1",
        newline="",
    )
    return (
        decode_secret_file_text(
            raw_text.encode("latin-1"),
            strict_utf8=_is_provider_only_secret_text(path),
        )
        if raw_text is not None
        else None
    )


def _scan_secret_config_candidate(
    candidate: Path,
    *,
    root: Path,
    excluded: set[str],
    scanned: set[str],
    scan_target=None,
    selected_by_changed_files: bool = False,
    analysis_errors: list[dict] | None = None,
    checked_files: set[str] | None = None,
) -> list[dict]:
    if _is_provider_only_secret_text(candidate):
        from skylos.security.regression_diff import _lexical_repository_path

        candidate = _lexical_repository_path(root, candidate)
    resolved = _resolve_secret_config_candidate(candidate, root)
    if resolved is None:
        _record_unreadable_secret_text(
            candidate, root, excluded, scanned, analysis_errors
        )
        return []
    if str(resolved) in scanned:
        return []
    try:
        rel = str(resolved.relative_to(root))
        if should_exclude_path(resolved, root, excluded):
            return []
        if not _should_scan_generated_grep_cache(
            resolved,
            root=root,
            scan_target=scan_target,
            selected_by_changed_files=selected_by_changed_files,
        ):
            scanned.add(str(resolved))
            return []
        scanned.add(str(resolved))
        if (
            not _is_aws_credential_path(str(resolved))
            and _may_be_shell_script(resolved.name)
            and not _file_starts_like_shell_script(resolved)
        ):
            return []
        content = _read_secret_file_content(root, resolved)
        if content is None:
            if analysis_errors is not None:
                analysis_errors.append(_secret_config_read_error_payload(resolved))
            return []
        ctx = {
            "relpath": rel,
            "lines": content.text.splitlines(True),
            "tree": None,
            "abs_path": str(resolved),
        }
        if _is_provider_only_secret_text(resolved):
            ctx["provider_only"] = True
        if _is_aws_credential_path(str(resolved)):
            ctx["aws_credential_file"] = True
        findings = list(_secrets_scan_ctx(ctx))
        if content.encoding is not None:
            for finding in findings:
                finding["source_encoding"] = content.encoding
        if checked_files is not None:
            checked_files.add(str(resolved))
        if analysis_errors is not None:
            return collect_check_diagnostics(
                findings, analysis_errors, category="secrets", source_file=resolved
            )
        return findings
    except Exception as exc:
        logger.debug(
            "Secret scan failed for config file: %s",
            candidate,
            exc_info=_redacted_secret_error(exc),
        )
        if analysis_errors is not None:
            analysis_errors.append(_secret_analysis_failure(resolved, exc))
        return []


def _redacted_secret_error(exc):
    # Logging a traceback also prints source lines. Keep only scanner locations.
    stack = " -> ".join(
        f"{frame.f_code.co_name}:{line}"
        for frame, line in traceback.walk_tb(exc.__traceback__)
    )
    return RuntimeError(f"{type(exc).__name__} in {stack}")


def _secret_analysis_failure(path, exc):
    # Parser exceptions may include part of the source being scanned.
    error = _analysis_error_payload(
        path,
        RuntimeError("The secrets check could not finish for this file."),
        kind="secret_analysis_incomplete",
    )
    error["error_type"] = type(exc).__name__
    return error


def _record_unreadable_secret_text(candidate, root, excluded, scanned, analysis_errors):
    if analysis_errors is None or not _is_provider_only_secret_text(candidate):
        return
    candidate = Path(os.path.abspath(candidate))
    try:
        relative = candidate.relative_to(root)
    except ValueError:
        return
    if not relative.parts:
        return
    if str(candidate) in scanned or should_exclude_path(candidate, root, excluded):
        return
    mode = None
    current = root
    for part in relative.parts:
        current /= part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            # Deleted changed files are outside the existing-file scan contract.
            return
        except OSError:
            mode = None
            break
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            break
    if mode is not None and stat.S_ISDIR(mode):
        return
    scanned.add(str(candidate))
    analysis_errors.append(
        _analysis_error_payload(
            relative,
            RuntimeError(f"Secret scan could not safely read {relative.name}"),
            kind="secret_text_unsafe_input",
        )
    )


def _scan_secret_config_candidates(
    *,
    root: Path,
    scan_target: Path,
    changed_files: set[str] | None,
    exclude_folders: list[str] | None,
    already_scanned: set[str] | None = None,
    analysis_errors: list[dict] | None = None,
    included_files=(),
    included_file_exclude_folders=None,
    checked_files: set[str] | None = None,
) -> list[dict]:
    if _secrets_scan_ctx is None:
        return []
    try:
        root = Path(root).resolve(strict=True)
    except OSError:
        return []
    scanned = already_scanned if already_scanned is not None else set()
    excluded = set(exclude_folders or [])
    included = {Path(candidate) for candidate in included_files}
    included_excluded = set(included_file_exclude_folders or [])
    findings: list[dict] = []
    from itertools import chain

    for candidate in chain(
        _iter_secret_config_candidates(root, scan_target, changed_files, excluded),
        included,
    ):
        findings.extend(
            _scan_secret_config_candidate(
                candidate,
                root=root,
                excluded=(
                    included_excluded
                    if candidate in included
                    or (
                        changed_files is not None
                        and included_file_exclude_folders is not None
                        and _is_provider_only_secret_text(candidate)
                    )
                    else excluded
                ),
                scanned=scanned,
                scan_target=scan_target,
                selected_by_changed_files=(
                    changed_files is not None or candidate in included
                ),
                analysis_errors=analysis_errors,
                checked_files=checked_files,
            )
        )
    return findings


def _secret_config_read_error_payload(path: Path) -> dict:
    try:
        too_large = path.stat().st_size > MAX_SECRET_CONFIG_BYTES
    except OSError:
        too_large = False

    if too_large:
        kind = "secret_config_too_large"
        message = (
            f"Secret scan skipped {path.name}: file exceeds the "
            f"{MAX_SECRET_CONFIG_BYTES}-byte safety limit"
        )
    else:
        kind = "secret_config_read_error"
        message = f"Secret scan could not safely read {path.name}"

    return _analysis_error_payload(path, RuntimeError(message), kind=kind)


def _grep_verify_error_payload(
    path: Path,
    report: dict,
    candidates: tuple[dict, ...] | list[dict] = (),
) -> dict:
    reason = str(report.get("incomplete_reason") or "verification_incomplete")
    total = int(report.get("candidate_count") or 0)
    unverified = int(report.get("unverified_candidate_count", total) or 0)
    verified = max(0, total - unverified)
    if total and verified:
        outcome = (
            f"It verified {verified} of {total} dead-code candidates; those "
            f"results are reported. The other {unverified} were not verified and "
            "are not reported as dead code."
        )
    elif total:
        outcome = (
            f"It verified none of the {total} dead-code candidates, so none of "
            "them are reported as dead code."
        )
    else:
        outcome = "Unverified dead-code candidates are not reported."
    if reason == "budget_exhausted":
        budget = report.get("time_budget_seconds", 120)
        hint = "Increase SKYLOS_GREP_BUDGET (seconds) and rerun to check them."
        if report.get("backend") in {"in_process", "serial_grep"}:
            hint += (
                " Installing ripgrep makes verification much faster (macOS: brew "
                "install ripgrep; Debian/Ubuntu: apt install ripgrep; Windows: "
                "winget install BurntSushi.ripgrep.MSVC). Ensure rg is on PATH. "
                f"Install guide: {RIPGREP_INSTALL_URL}."
            )
        message = (
            f"Grep verification exceeded its {budget:g}-second budget. {outcome} {hint}"
        )
        kind = "grep_budget_exhausted"
    else:
        message = (
            "Grep verification could not complete safely for some candidates "
            f"(a search did not finish or its results were incomplete). {outcome}"
        )
        kind = "grep_verification_incomplete"
    located_candidates = sorted(
        (
            candidate
            for candidate in candidates
            if isinstance(candidate, dict) and candidate.get("file")
        ),
        key=lambda candidate: (
            str(candidate.get("file")),
            int(candidate.get("line") or 0),
        ),
    )
    error_path = (
        Path(str(located_candidates[0]["file"])) if located_candidates else path
    )
    payload = _analysis_error_payload(
        error_path,
        RuntimeError(message),
        kind=kind,
    )
    if located_candidates:
        payload["line"] = max(1, int(located_candidates[0].get("line") or 1))
    payload["affected_file_count"] = max(
        1,
        int(report.get("candidate_file_count") or 0),
    )
    payload["candidate_count"] = total
    payload["unverified_candidate_count"] = unverified
    return payload


_GREP_VERIFY_TYPE_PRIORITY = {
    "method": 0,
    "function": 1,
    "class": 2,
    "import": 3,
    "parameter": 4,
    "variable": 5,
    "lambda": 6,
}

_heuristic_weights = {"same_file_attr": 1.0, "same_pkg_attr": 0.3, "global_attr": 0.1}
try:
    from skylos.llm.feedback import get_tuned_weights

    _heuristic_weights = get_tuned_weights()
except (ImportError, OSError, ValueError):
    pass


def _definition_module_and_class(defn):
    if getattr(defn, "type", None) != "method" or "." not in defn.name:
        return "", ""

    parts = defn.name.split(".")
    if len(parts) < 3:
        return "", ""
    return ".".join(parts[:-2]), parts[-2]


def _resolve_analysis_root(path_like: Path) -> Path:
    current = path_like.resolve()
    if not current.is_dir():
        current = current.parent

    start = current
    home = Path.home().resolve()
    workspace_root = _declared_js_workspace_root(start, home=home)
    if workspace_root is not None:
        return workspace_root

    probe = current
    for _ in range(20):
        if (probe / "pyproject.toml").exists() or (probe / "package.json").exists():
            if probe == home and start != home:
                break
            return probe
        if (probe / "setup.py").exists():
            if probe == home and start != home:
                break
            return probe
        if (probe / ".git").exists():
            if probe == home and start != home:
                break
            return probe
        if probe.parent == probe:
            break
        probe = probe.parent

    try:
        git_root = find_git_root(current)
        if git_root:
            resolved_git_root = Path(git_root).resolve()
            if not (resolved_git_root == home and current != home):
                return resolved_git_root
    except Exception:
        pass

    return current


def _declared_js_workspace_root(start: Path, *, home: Path) -> Path | None:
    from skylos.visitors.languages.typescript.workspace import (
        discover_workspace_inventory,
    )

    probe = start
    for _ in range(20):
        if _may_declare_js_workspace(probe):
            inventory = discover_workspace_inventory(probe)
            for package in inventory.packages:
                if _path_is_within(start, package.root):
                    return probe
        if probe == home and start != home:
            break
        if probe.parent == probe:
            break
        probe = probe.parent
    return None


def _may_declare_js_workspace(path: Path) -> bool:
    return any(
        (path / marker).is_file()
        for marker in (
            "package.json",
            "pnpm-workspace.yaml",
            "lerna.json",
            "rush.json",
            "tsconfig.json",
        )
    )


def _path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _go_engine_analysis_report(files) -> dict | None:
    go_file_count = sum(1 for file_path in files if str(file_path).endswith(".go"))
    if not go_file_count:
        return None

    from skylos.engines.go_runner import get_go_engine_status

    engine_status = get_go_engine_status()
    available = engine_status.get("status") == "available"
    engine_report = dict(engine_status)
    if "reason" in engine_report:
        engine_report["reason"] = (
            _sanitize_go_engine_reason(engine_report.get("reason"))
            or "Go engine unavailable"
        )
    report = {
        "status": "available" if available else "partial",
        "file_count": go_file_count,
        "engine": engine_report,
        "completed_checks": ["quality"],
        "skipped_checks": [],
    }
    if available:
        report["completed_checks"].extend(["dead_code", "security"])
    else:
        report["skipped_checks"] = ["dead_code", "security"]
    return report


_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|"
    r"\x1b[PX^_][^\x1b]*(?:\x1b\\)|\x1b[@-_]|\x9b[0-?]*[ -/]*[@-~])"
)


def _sanitize_go_engine_reason(value) -> str:
    text = _ANSI_ESCAPE_RE.sub("", str(value or ""))
    text = "".join(
        " " if ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F else char for char in text
    )
    return " ".join(text.split())[:500]


def _go_engine_setup_hint() -> str:
    from skylos.engines.go_runner import go_engine_install_hint

    return (
        "Go dead-code and security checks need the native skylos-go engine, "
        "which was not found. " + go_engine_install_hint()
    )


GO_ENGINE_SETUP_HINT = _go_engine_setup_hint()


def _go_engine_analysis_error(files, report: dict | None) -> dict | None:
    if not isinstance(report, dict) or report.get("status") != "partial":
        return None

    go_files = sorted(
        (Path(file_path) for file_path in files if str(file_path).endswith(".go")),
        key=lambda path: str(path),
    )
    if not go_files:
        return None

    engine = report.get("engine")
    engine = engine if isinstance(engine, dict) else {}
    reason = (
        _sanitize_go_engine_reason(engine.get("reason") or "Go engine unavailable")
        or "Go engine unavailable"
    )
    skipped_checks = [
        str(check)
        for check in (report.get("skipped_checks") or [])
        if str(check).strip()
    ]
    skipped_label = ", ".join(check.replace("_", " ") for check in skipped_checks)
    message = f"Go analysis incomplete: {reason.rstrip('.')}."
    if skipped_label:
        message += f" Skipped checks: {skipped_label}."

    return {
        "rule_id": "SKY-ANALYSIS-INCOMPLETE",
        "severity": "HIGH",
        "kind": "language_engine_unavailable",
        "error_type": "GoEngineUnavailable",
        "message": message,
        "file": str(go_files[0]),
        "line": 1,
        "column": 1,
        "language": "go",
        "affected_file_count": len(go_files),
        "skipped_checks": skipped_checks,
        "suggestion": GO_ENGINE_SETUP_HINT,
    }


DART_SUPPORT_HINT = (
    'Install Dart support: pip install "skylos[dart]" (it compiles a C '
    "extension, so it needs a C compiler). `skylos doctor` shows whether Dart "
    "support is installed."
)
DART_SKIPPED_CHECKS = ("dead_code", "security")


def _dart_support_installed() -> bool:
    from skylos.visitors.languages.dart.core import DART_LANG

    return DART_LANG is not None


def _dart_engine_analysis_report(files) -> dict | None:
    """Dart files are scanned only with the optional `skylos[dart]` grammar."""
    dart_file_count = sum(
        1 for file_path in files if str(file_path).endswith(_DART_SOURCE_EXTS)
    )
    if not dart_file_count or _dart_support_installed():
        return None
    return {
        "status": "partial",
        "file_count": dart_file_count,
        "engine": {
            "status": "unavailable",
            "reason": "Dart support is not installed",
            "install": 'pip install "skylos[dart]"',
        },
        "completed_checks": [],
        "skipped_checks": list(DART_SKIPPED_CHECKS),
    }


def _dart_engine_analysis_error(files, report: dict | None) -> dict | None:
    if not isinstance(report, dict) or report.get("status") != "partial":
        return None

    dart_files = sorted(
        (
            Path(file_path)
            for file_path in files
            if str(file_path).endswith(_DART_SOURCE_EXTS)
        ),
        key=lambda path: str(path),
    )
    if not dart_files:
        return None

    skipped_checks = [
        str(check)
        for check in (report.get("skipped_checks") or [])
        if str(check).strip()
    ]
    skipped_label = ", ".join(check.replace("_", " ") for check in skipped_checks)
    message = "Dart analysis incomplete: Dart support is not installed."
    if skipped_label:
        message += f" Skipped checks: {skipped_label}."

    return {
        "rule_id": "SKY-ANALYSIS-INCOMPLETE",
        "severity": "HIGH",
        "kind": "language_engine_unavailable",
        "error_type": "DartGrammarUnavailable",
        "message": message,
        "file": str(dart_files[0]),
        "line": 1,
        "column": 1,
        "language": "dart",
        "affected_file_count": len(dart_files),
        "skipped_checks": skipped_checks,
        "suggestion": DART_SUPPORT_HINT,
    }


def _go_runtime_analysis_error(failure: dict, skipped_checks: list[str]):
    module_files = sorted(
        (
            Path(file_path)
            for file_path in (failure.get("files") or [])
            if str(file_path).endswith(".go")
        ),
        key=lambda path: str(path),
    )
    if not module_files:
        return None

    reason = (
        _sanitize_go_engine_reason(
            failure.get("reason") or "Go engine failed during analysis"
        )
        or "Go engine failed during analysis"
    )
    error_type = (
        _sanitize_go_engine_reason(failure.get("error_type") or "GoEngineError")
        or "GoEngineError"
    )
    skipped_label = ", ".join(check.replace("_", " ") for check in skipped_checks)
    return {
        "rule_id": "SKY-ANALYSIS-INCOMPLETE",
        "severity": "HIGH",
        "kind": "language_engine_unavailable",
        "error_type": error_type,
        "message": (
            f"Go analysis incomplete: {reason}. Skipped checks: {skipped_label}."
        ),
        "file": str(module_files[0]),
        "line": 1,
        "column": 1,
        "language": "go",
        "module_root": str(failure.get("module_root") or ""),
        "affected_file_count": len(module_files),
        "skipped_checks": list(skipped_checks),
        "suggestion": (
            "Run `skylos doctor`, then retry the Go scan after fixing "
            "the reported engine error."
        ),
    }


def _go_runtime_analysis_errors(
    report: dict | None,
    failures,
) -> list[dict]:
    if not isinstance(report, dict) or report.get("status") != "available":
        return []

    normalized_failures = [failure for failure in failures if isinstance(failure, dict)]
    if not normalized_failures:
        return []

    skipped_checks = ["dead_code", "security"]
    report.update(
        {
            "status": "partial",
            "completed_checks": ["quality"],
            "skipped_checks": list(skipped_checks),
            "failed_module_count": len(normalized_failures),
        }
    )
    errors = (
        _go_runtime_analysis_error(failure, skipped_checks)
        for failure in sorted(
            normalized_failures,
            key=lambda item: str(item.get("module_root") or ""),
        )
    )
    return [error for error in errors if error is not None]


def _no_source_danger_targets(
    first_path: Path,
    discovered_root: Path,
) -> tuple[Path, Path]:
    if first_path.is_file():
        scan_target = first_path
        manifest_root = first_path.parent
    else:
        scan_target = discovered_root
        manifest_root = discovered_root

    return scan_target, manifest_root


def _grep_verify_rescue_priority(candidate: dict) -> tuple:
    """Budget grep verification toward candidates most worth rescuing first."""
    return (
        int(candidate.get("confidence", 0)),
        _GREP_VERIFY_TYPE_PRIORITY.get(candidate.get("type", ""), 99),
        str(candidate.get("file", "")),
        int(candidate.get("line", 0)),
        str(candidate.get("full_name", candidate.get("name", ""))),
    )


def _canonical_analysis_path(value: str | Path, project_root: Path) -> str:
    path = Path(value)
    if not path.is_absolute():
        path = project_root / path
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError):
        resolved = Path(os.path.abspath(path))
    return os.path.normcase(str(resolved))


def _changed_definition_keys(
    definitions: dict,
    project_root: str | Path,
    changed_files,
) -> frozenset | None:
    """Select definitions eligible for changed-file dead-code reporting.

    Diff scans still analyze and search the complete repository so references
    remain sound. Only definitions that can be reported in the changed-file
    result need the comparatively expensive grep-verification pass.
    """
    if changed_files is None:
        return None

    root = Path(project_root)
    changed_paths = {
        _canonical_analysis_path(changed_file, root) for changed_file in changed_files
    }
    return frozenset(
        key
        for key, definition in definitions.items()
        if _canonical_analysis_path(definition.filename, root) in changed_paths
    )


def _without_generated_definitions(
    scope_keys: frozenset | None,
    definitions: dict,
    project_root: str | Path,
    generated_scope,
) -> frozenset | None:
    """Leave definitions in generated files (Django migrations) out of the
    dead-code scope.

    Like a diff scan, the whole repository is still parsed, so what a
    migration uses stays alive; the migration's own definitions are neither
    grep-verified nor reported.
    """
    report_only = getattr(generated_scope, "report_only", None)
    if not report_only:
        return scope_keys
    root = Path(project_root)
    generated = {_canonical_analysis_path(path, root) for path in report_only}
    canonical_by_file: dict[str, str] = {}
    kept = []
    for key in definitions if scope_keys is None else scope_keys:
        definition = definitions.get(key)
        if definition is None:
            continue
        filename = str(definition.filename)
        canonical = canonical_by_file.get(filename)
        if canonical is None:
            canonical = _canonical_analysis_path(filename, root)
            canonical_by_file[filename] = canonical
        if canonical not in generated:
            kept.append(key)
    return frozenset(kept)


def _suppress_django_admin_stubs(empty_files, file_contexts, project_root) -> None:
    """Keep conventional empty app admin modules in Django projects."""
    if _scan_has_top_level_python_module(project_root, file_contexts, "django"):
        return
    uses_django = any(
        definition.type == "import"
        and (definition.name == "django" or definition.name.startswith("django."))
        for definitions, _tests, _frameworks, _file, _mod, _cfg in file_contexts
        for definition in definitions
    )
    if not uses_django:
        return
    scanned_files = {
        Path(file).resolve()
        for _defs, _tests, _frameworks, file, _mod, _cfg in file_contexts
    }
    empty_files[:] = [
        finding
        for finding in empty_files
        if not (
            finding.get("rule_id") == "SKY-E002"
            and Path(str(finding.get("file", ""))).name == "admin.py"
            and Path(str(finding.get("file", ""))).resolve().parent / "__init__.py"
            in scanned_files
        )
    ]


def _scan_has_top_level_python_module(project_root, file_contexts, module_name) -> bool:
    root = Path(project_root).resolve()
    for _defs, _tests, _frameworks, file, _mod, _cfg in file_contexts:
        try:
            parts = Path(file).resolve().relative_to(root).parts
        except (OSError, ValueError):
            continue
        if not parts:
            continue
        if root.name == module_name and parts[0] == "__init__.py":
            return True
        if parts[0] in {module_name, f"{module_name}.py"}:
            return True
        if (
            parts[0] in _PYTHON_SOURCE_ROOT_NAMES
            and len(parts) > 1
            and parts[1] in {module_name, f"{module_name}.py"}
        ):
            return True
    return False


def _collect_grep_verify_candidates(
    definitions: dict,
    candidate_keys: frozenset | None = None,
    attribute_reads_resolved=None,
    module_scoped_name=None,
    private_method_stays_in_project=None,
    closed_module_function=None,
) -> tuple[list[dict], dict]:
    candidates: list[dict] = []
    entries: dict = {}
    for key, defn in definitions.items():
        if candidate_keys is not None and key not in candidate_keys:
            continue
        if defn.references != 0 or defn.is_exported or defn.confidence <= 0:
            continue
        if getattr(defn, "python_rebound_at", None) is not None:
            # Name searches can only establish reads of the surviving binding.
            continue
        if defn.go_proven_unused:
            # Resolved calls decided this; a name elsewhere adds nothing.
            continue
        payload = defn.to_dict()
        if attribute_reads_resolved is not None and attribute_reads_resolved(defn):
            payload["attribute_reads_resolved"] = True
        if module_scoped_name is not None and module_scoped_name(defn):
            payload["module_scoped_name"] = True
        if private_method_stays_in_project is not None and (
            private_method_stays_in_project(defn)
        ):
            payload["private_method_stays_in_project"] = True
        if closed_module_function is not None and closed_module_function(defn):
            payload["closed_module_function"] = True
        candidates.append(payload)
        entries[key] = (defn, payload)
    candidates.sort(key=_grep_verify_rescue_priority)
    return candidates, _index_grep_verify_candidates(entries)


def _index_grep_verify_candidates(entries: dict) -> dict:
    names = Counter(
        payload.get("full_name", payload.get("name", ""))
        for _definition, payload in entries.values()
    )
    indexed = {}
    for definition_key, (definition, payload) in entries.items():
        full_name = payload.get("full_name", payload.get("name", ""))
        verdict_key = full_name
        if names[full_name] > 1:
            # An import and its target can share a qualified name. Keep the
            # search name intact while routing each verdict to its own symbol.
            verdict_key = json.dumps([full_name, str(definition_key)])
            payload["_verification_key"] = verdict_key
        indexed[verdict_key] = definition
    return indexed


def _is_function_local_definition(defn, definitions: dict) -> bool:
    owner = definitions.get(defn.name.rsplit(".", 1)[0])
    return owner is not None and owner.type in ("function", "method")


def _apply_grep_verify_verdicts(candidate_defs: dict, verdicts: dict) -> int:
    rescued = 0
    for full_name, verdict in verdicts.items():
        defn = candidate_defs.get(full_name)
        if defn is None or not verdict.alive:
            continue
        defn.references += 1
        defn.heuristic_refs["grep_verify"] = 1.0
        if verdict.suppression_code:
            defn.suppression_code = verdict.suppression_code
        rescued += 1
    return rescued


def _confidence_as_unit_interval(value) -> float:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 1.0
    if numeric > 1:
        return max(0.0, min(numeric / 100.0, 1.0))
    return max(0.0, min(numeric, 1.0))


def _implicit_ref_evidence_marker(reason: str | None) -> str | None:
    if reason == "entrypoint (pyproject)":
        return "package_entrypoint"
    if reason == "dynamic reference":
        return "dynamic_pattern"
    if reason and reason.startswith("pattern "):
        return "dynamic_pattern"
    if reason == "executed (coverage)":
        return "coverage_hit"
    if reason == "executed (call trace)":
        return "trace_hit"
    return None


def _mark_evidence_ref(defn, marker: str, confidence: float = 1.0) -> None:
    refs = getattr(defn, "heuristic_refs", None)
    if not isinstance(refs, dict):
        return
    refs[marker] = max(refs.get(marker, 0.0), confidence)


def _source_file_key(value) -> str | None:
    try:
        path = os.fspath(value)
    except TypeError:
        return None
    return os.path.normcase(os.path.abspath(path))


def _python_module_import_bindings(definitions, module_names):
    module_by_file = {str(path): module for path, module in module_names.items()}
    for definition in definitions:
        if getattr(definition, "type", None) != "import":
            continue
        if getattr(definition, "import_scope", None):
            continue
        filename = str(getattr(definition, "filename", ""))
        if _reference_language_family(filename) != "python":
            continue
        module = module_by_file.get(filename)
        binding = _definition_binding_name(definition)
        if module and binding:
            yield filename, module, binding, definition


def _python_import_bindings_by_module_attr(
    definitions, module_names, module_root, module_prefixes
) -> tuple[dict, dict]:
    """Index Python imports by canonical and source-backed import names."""
    if not module_names:
        return {}, {}
    from skylos.deadcode.python_import_roots import PythonImportRoots

    roots = PythonImportRoots(module_root) if module_root is not None else None
    file_aliases = {}
    bindings = defaultdict(list)
    aliases = defaultdict(lambda: defaultdict(list))
    for filename, module, binding, definition in _python_module_import_bindings(
        definitions, module_names
    ):
        name = f"{module}.{binding}"
        bindings[name].append(definition)
        for prefix in module_prefixes:
            bindings[f"{prefix}.{name}"].append(definition)
        if roots is None:
            continue
        if filename not in file_aliases:
            file_aliases[filename] = roots.aliases(filename)
        for root, alias in file_aliases[filename]:
            aliases[f"{alias}.{binding}"][root].append(definition)
    return bindings, aliases


def _script_sibling_ref(ref: str, ref_file, module_names) -> str:
    """``trainer.Config`` as the script ``app/run.py`` means it: ``app.trainer.Config``.

    Python puts the folder of a script on ``sys.path``, so a sibling package is
    importable by its own name even when that folder is a package too.
    """
    module = (module_names or {}).get(ref_file)
    if not module or os.path.basename(str(ref_file)) == "__init__.py":
        return ""
    package = module.rpartition(".")[0]
    return f"{package}.{ref}" if package else ""


def _build_reexport_script_prefixes(
    module_names: dict | None, bindings: dict
) -> dict[object, str]:
    if not module_names or not bindings:
        return {}
    binding_prefixes: set[str] = set()
    for key in bindings:
        dot = key.find(".")
        while dot > 0:
            binding_prefixes.add(key[:dot])
            dot = key.find(".", dot + 1)
    prefixes: dict[object, str] = {}
    for file_key, module in module_names.items():
        if not module or os.path.basename(str(file_key)) == "__init__.py":
            continue
        package = module.rpartition(".")[0]
        if package and package in binding_prefixes:
            prefixes[file_key] = f"{package}."
    return prefixes


def _resolve_reexported_import_bindings(
    ref: str,
    ref_file,
    bindings: dict,
    aliases: dict,
    module_names=None,
    script_prefixes: dict | None = None,
) -> list:
    direct = bindings.get(ref)
    if direct is not None:
        return direct
    candidates = aliases.get(ref)
    if not candidates:
        if script_prefixes is not None:
            prefix = script_prefixes.get(ref_file)
            return bindings.get(f"{prefix}{ref}", []) if prefix else []
        return bindings.get(_script_sibling_ref(ref, ref_file, module_names), [])
    importer = Path(str(ref_file))
    roots = [root for root in candidates if importer.is_relative_to(root)]
    if roots:
        return candidates[max(roots, key=lambda root: len(root.parts))]
    if len(candidates) == 1:
        return next(iter(candidates.values()))
    return []


def _definition_binding_name(definition) -> str:
    simple_name = str(getattr(definition, "simple_name", ""))
    if getattr(definition, "type", None) != "import":
        return simple_name
    binding_name = getattr(definition, "binding_name", None)
    return binding_name if isinstance(binding_name, str) else simple_name


def _has_evidence_marker(defn, markers) -> bool:
    refs = getattr(defn, "heuristic_refs", {})
    if not isinstance(refs, dict):
        return False
    return any(marker in refs for marker in markers)


# Evidence that a framework, package, test runner or the module itself calls
# the definition, so it is a liveness root rather than an unreferenced symbol.
_ROOT_EVIDENCE_MARKERS = (
    "framework_root",
    "package_entrypoint",
    "configured_entrypoint",
    "test_entrypoint",
    "top_level_execution",
)


def _rust_visible_same_name(
    project, exact, ref, ref_file, by_file_and_simple, by_simple
):
    """Same-named Rust definitions the referencing crate can see.

    Only used when the exact (bare) key belongs to a different crate, which
    cannot be what a crate-private reference names.
    """
    if str(exact.filename) == str(ref_file):
        return ()
    ref_crates = project.crate_keys(ref_file)
    if not ref_crates or ref_crates & project.crate_keys(exact.filename):
        return ()
    simple = ref.rsplit(".", 1)[-1]

    def matches(definition):
        return definition is not exact and (
            definition.name == ref or definition.name.endswith(f".{ref}")
        )

    same_file = [
        definition
        for definition in by_file_and_simple.get((str(ref_file), simple), ())
        if matches(definition)
    ]
    if same_file:
        return same_file
    return [
        definition
        for definition in by_simple.get(simple, ())
        if matches(definition)
        and str(definition.filename).endswith(_RUST_SOURCE_EXTS)
        and project.crate_keys(definition.filename) & ref_crates
    ]


def _is_loaded_root(defn) -> bool:
    """Whether root evidence on ``defn`` proves its framework calls it.

    JS/TS framework marks include name-only rules, so there the file itself
    must be one a framework or tool loads.
    """
    if _has_evidence_marker(defn, ("configured_entrypoint",)):
        return True
    if not _has_evidence_marker(defn, _ROOT_EVIDENCE_MARKERS):
        return False
    filename = str(getattr(defn, "filename", ""))
    if not filename.endswith(_TS_JS_SOURCE_EXTS):
        return True
    return is_framework_loaded_file(filename)


# Penalty codes for methods kept because their base class dispatches to them.
_DISPATCHED_OVERRIDE_CODES = frozenset(
    {"parent_override", "protocol_override", "drf_hook", "external_override"}
)


def _is_dispatched_override(defn) -> bool:
    """An override the base class calls is not a dead caller of its helpers.

    The penalty pass already keeps it out of the report; treating it as dead
    here would report the methods only it calls (``self.helper`` callbacks).
    Reporting confidence alone is not dispatch evidence: ordinary dunders and
    ignored methods may also have confidence zero without ever being called.
    """
    if getattr(defn, "type", None) != "method":
        return False
    return getattr(defn, "suppression_code", None) in _DISPATCHED_OVERRIDE_CODES


def _annotate_dead_code_evidence_sources(defs, test_flags, framework_flags) -> None:
    framework_lines = getattr(framework_flags, "framework_decorated_lines", set())
    test_lines = getattr(test_flags, "test_decorated_lines", set())
    is_test_file = bool(getattr(test_flags, "is_test_file", False))

    for defn in defs:
        is_fastapi_parameter = getattr(defn, "type", None) == "parameter" and getattr(
            defn, "line", None
        ) in getattr(framework_flags, "fastapi_candidate_lines", ())
        if getattr(defn, "line", None) in framework_lines and not is_fastapi_parameter:
            _mark_evidence_ref(defn, "framework_root")
            signals = getattr(defn, "framework_signals", None)
            if isinstance(signals, list) and "framework_decorator" not in signals:
                signals.append("framework_decorator")

        is_test_entry = getattr(defn, "line", None) in test_lines
        if is_test_file and str(getattr(defn, "simple_name", "")).startswith("test_"):
            is_test_entry = True
        if is_test_entry:
            _mark_evidence_ref(defn, "test_entrypoint")


_definition_name = attrgetter("name")
_QualifiedCandidate = TypeVar("_QualifiedCandidate")


def _qualified_candidates(
    definitions: list[_QualifiedCandidate],
    qualifier: str,
    *,
    key: Callable[[_QualifiedCandidate], str] = _definition_name,
    limit: int | None = 2,
) -> list[_QualifiedCandidate]:
    """Return the values whose dotted ``key`` lives under ``qualifier``.

    ``definitions`` must already be sorted by ``key``; the lookup is a
    bisect, so an unsorted input silently returns the wrong slice.

    ``limit`` caps the number of matches returned. The default of two
    serves _mark_refs, which only distinguishes zero / one / more-than-one;
    pass ``None`` when every match matters.
    """
    lower = f"{qualifier}."
    # '/' is the code point right after '.', so it bounds every dotted
    # descendant without scanning the bucket.
    upper = f"{qualifier}/"
    start = bisect_left(definitions, lower, key=key)
    stop = bisect_left(definitions, upper, start, key=key)
    if limit is not None:
        stop = min(stop, start + limit)
    return definitions[start:stop]


_PYTHON_SOURCE_EXTS = (".py", ".pyi", ".pyw")
_EXPLICIT_LIVENESS_MARKERS = frozenset(
    {
        "coverage_hit",
        "trace_hit",
        "grep_verify",
        "dynamic_pattern",
        "unresolved_receiver",
        "unresolved_callback",
        "reachable_from_root",
        "configured_entrypoint",
    }
)
_VISITOR_BASE_LEAVES = frozenset(
    {
        "NodeVisitor",
        "NodeTransformer",
        "CSTVisitor",
        "CSTTransformer",
        "BatchableCSTVisitor",
        "CodemodVisitor",
        "VisitorBasedCodemodCommand",
        "ContextAwareVisitor",
        "ContextAwareTransformer",
        "GenericNodeVisitor",
        "SparseNodeVisitor",
        "Visitor",
        "Transformer",
        "Visitor_Recursive",
        "Interpreter",
        "ParseTreeVisitor",
        "ParseTreeListener",
        "ASTVisitor",
        "BaseVisitor",
        "TreeVisitor",
        "GenericVisitor",
    }
)


def _has_explicit_liveness_evidence(defn) -> bool:
    refs = getattr(defn, "heuristic_refs", None)
    if not isinstance(refs, dict) or not refs:
        return False
    if _EXPLICIT_LIVENESS_MARKERS.intersection(refs):
        return True
    return any(key.startswith("dead_code_liveness:") for key in refs)


def _is_python_source_file(filename) -> bool:
    return str(filename).endswith(_PYTHON_SOURCE_EXTS)


def _is_python_export_def(definition) -> bool:
    filename = getattr(definition, "filename", None)
    if isinstance(filename, (str, Path)):
        return _is_python_source_file(filename)
    return True


_TS_CLASS_NODE_TYPES = frozenset(
    {"class_declaration", "abstract_class_declaration", "class"}
)
_TS_WRAPPER_EXPR_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "non_null_expression",
        "type_assertion",
        "satisfies_expression",
    }
)
_TS_BINDING_PATTERN_FIELDS = {
    "arrow_function": "parameter",
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "catch_clause": "parameter",
    "class_declaration": "name",
    "for_in_statement": "left",
    "function_declaration": "name",
    "optional_parameter": "pattern",
    "required_parameter": "pattern",
    "update_expression": "argument",
    "variable_declarator": "name",
}


def _ts_unwrap_expr(node):
    while node is not None and node.type in _TS_WRAPPER_EXPR_TYPES:
        inner = node.child_by_field_name("expression")
        if inner is None:
            inner = next(
                (child for child in node.named_children if child.type != "comment"),
                None,
            )
        if inner is None:
            break
        node = inner
    return node


def _ts_parse_file_for_private_methods(file_path: str):
    path = Path(file_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, b""
        raw = path.read_bytes()
    except OSError:
        return None, b""
    from skylos.visitors.languages.typescript.core import (
        TS_LANG,
        TSX_LANG,
        _get_parser,
        ecmascript_parser_bytes,
        parse_typescript_source,
    )

    suffix = path.suffix.lower()
    use_jsx = suffix in {".tsx", ".jsx"}
    lang = TSX_LANG if use_jsx and TSX_LANG is not None else TS_LANG
    if lang is None:
        return None, b""
    source = ecmascript_parser_bytes(raw)
    tree = parse_typescript_source(
        _get_parser(lang), source, file_path=file_path, jsx=use_jsx
    )
    return tree.root_node, source


_TS_DYNAMIC_COMPUTED_CALL_MARKER = "~.<computed_call>"


class _TsClassReadContext(NamedTuple):
    source: bytes
    owner_class_name: str
    file_ctx: object = None


class _TsBodyForest(NamedTuple):
    bodies: list
    starts: list[int]
    parents: list[int]
    names: list[str]
    by_name: dict[str, list[int]]


class _TsFileDefIndex(NamedTuple):
    classes_by_span: dict[tuple[int, int], object]
    classes_by_name_line: dict[tuple[str, int], object]
    live_public_method_bodies: set[int]
    dead_member_spans: set[tuple[int, int]]
    dead_member_fallback_by_body: dict[int, set[tuple[int, str]]]


def _ts_class_body_name(class_body, source: bytes) -> str:
    from skylos.core.js_ast import node_text

    cls_node = class_body.parent
    name_node = cls_node.child_by_field_name("name") if cls_node is not None else None
    return node_text(source, name_node) if name_node is not None else ""


def _ts_collect_class_bodies(root_node, source: bytes) -> _TsBodyForest:
    bodies = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "ambient_declaration":
            continue
        if node.type == "class_body":
            bodies.append(node)
        stack.extend(reversed(node.named_children))
    bodies.sort(key=lambda body: (body.start_byte, -body.end_byte))
    starts: list[int] = []
    parents: list[int] = []
    names: list[str] = []
    by_name: dict[str, list[int]] = defaultdict(list)
    open_stack: list[int] = []
    for idx, body in enumerate(bodies):
        while open_stack and bodies[open_stack[-1]].end_byte < body.start_byte:
            open_stack.pop()
        parents.append(open_stack[-1] if open_stack else -1)
        open_stack.append(idx)
        starts.append(body.start_byte)
        cls_name = _ts_class_body_name(body, source)
        names.append(cls_name)
        if cls_name:
            by_name[cls_name].append(idx)
    return _TsBodyForest(bodies, starts, parents, names, by_name)


def _ts_enclosing_body_for_span(span: tuple[int, int], forest: _TsBodyForest):
    start_byte, end_byte = span
    idx = bisect_right(forest.starts, start_byte) - 1
    while idx >= 0:
        body = forest.bodies[idx]
        if body.start_byte <= start_byte and end_byte <= body.end_byte:
            return body
        idx = forest.parents[idx]
    return None


def _ts_enclosing_body_for_line(defn, forest: _TsBodyForest):
    line = defn.line
    owner_name = defn.name.rpartition(".")[0].rsplit(".", 1)[-1]
    candidates = (
        [forest.bodies[idx] for idx in forest.by_name[owner_name]]
        if owner_name and owner_name in forest.by_name
        else []
    )
    for pool in (candidates, forest.bodies):
        best = None
        for body in pool:
            if body.start_point[0] + 1 <= line <= body.end_point[0] + 1:
                if best is None or (
                    body.end_byte - body.start_byte
                    < best.end_byte - best.start_byte
                ):
                    best = body
        if best is not None:
            return best
    return None


def _ts_enclosing_class_body(defn, forest: _TsBodyForest):
    if not forest.bodies:
        return None
    span = getattr(defn, "decl_span", None)
    if span is not None:
        return _ts_enclosing_body_for_span(span, forest)
    return _ts_enclosing_body_for_line(defn, forest)


def _ts_iter_region_nodes(region_node, source: bytes) -> list:
    from skylos.visitors.languages.typescript.core import dead_branch_node

    nodes = []
    dead = dead_branch_node(region_node, source)
    dead_id = dead.id if dead is not None else None
    stack = [child for child in region_node.named_children if child.id != dead_id]
    while stack:
        curr = stack.pop()
        if curr.type in _TS_CLASS_NODE_TYPES:
            continue
        nodes.append(curr)
        dead = dead_branch_node(curr, source)
        dead_id = dead.id if dead is not None else None
        stack.extend(child for child in curr.named_children if child.id != dead_id)
    return nodes


def _ts_param_object_members(node, pattern, source: bytes) -> set[str]:
    if node.type not in {"required_parameter", "optional_parameter"}:
        return set()
    annotation = node.child_by_field_name("type")
    if pattern is None or pattern.type != "identifier" or annotation is None:
        return set()
    shape = next(
        (child for child in annotation.named_children if child.type == "object_type"),
        None,
    )
    if shape is None:
        return set()
    from skylos.core.js_ast import node_text

    return {
        node_text(source, member.child_by_field_name("name"))
        for member in shape.named_children
        if member.type in {"property_signature", "method_signature"}
    } - {""}


def _ts_disjoint_param_members(nodes: list, source: bytes) -> dict[str, set[str]]:
    from skylos.core.js_ast import node_text
    from skylos.visitors.languages.typescript.namespace_references import _pattern_names

    bindings: Counter[str] = Counter()
    object_params: dict[str, set[str]] = {}
    for node in nodes:
        field = _TS_BINDING_PATTERN_FIELDS.get(node.type)
        raw_pattern = node.child_by_field_name(field) if field is not None else None
        pattern = _ts_unwrap_expr(raw_pattern) if raw_pattern is not None else None
        if pattern is None:
            continue
        bindings.update(node_text(source, part) for part in _pattern_names(pattern))
        members = _ts_param_object_members(node, pattern, source)
        if members:
            object_params[node_text(source, pattern)] = members
    return {
        name: members
        for name, members in object_params.items()
        if bindings[name] == 1
    }


def _ts_destructure_prop_name(prop, source: bytes) -> str | None:
    from skylos.core.js_ast import node_text, string_literal_value
    from skylos.visitors.languages.typescript.build_configs import _js_unescape

    if prop.type == "shorthand_property_identifier_pattern":
        return node_text(source, prop)
    if prop.type != "pair_pattern":
        return None
    key = prop.child_by_field_name("key")
    if key is None:
        return None
    literal = string_literal_value(source, key) if key.type == "string" else None
    return _js_unescape(literal) if literal is not None else node_text(source, key)


def _ts_record_this_destructure(curr, source: bytes, reads: set[str]) -> None:
    val = _ts_unwrap_expr(curr.child_by_field_name("value"))
    pat = curr.child_by_field_name("name")
    if val is None or val.type != "this" or pat is None or pat.type != "object_pattern":
        return
    for prop in pat.named_children:
        name = _ts_destructure_prop_name(prop, source)
        if name:
            reads.add(name)


def _ts_region_member_reads(
    region_node,
    source: bytes,
    owner_class_name: str = "",
    file_ctx=None,
) -> set[str]:
    from skylos.core.js_ast import node_text
    from skylos.visitors.languages.typescript.build_configs import _js_unescape
    from skylos.visitors.languages.typescript.core import _member_write_target
    from skylos.visitors.languages.typescript.ts_private_members import (
        build_ts_region_receiver_resolver,
    )

    nodes = _ts_iter_region_nodes(region_node, source)
    disjoint = _ts_disjoint_param_members(nodes, source)
    resolver = build_ts_region_receiver_resolver(region_node, nodes, source, file_ctx)
    reads: set[str] = set()
    for curr in nodes:
        if curr.type == "member_expression" and not _member_write_target(curr):
            receiver = curr.child_by_field_name("object")
            prop = curr.child_by_field_name("property")
            if prop is None or resolver.is_unrelated_receiver(
                receiver, owner_class_name
            ):
                continue
            name = _js_unescape(node_text(source, prop))
            other_members = (
                disjoint.get(node_text(source, receiver), ())
                if receiver is not None
                else ()
            )
            if name not in other_members:
                reads.add(name)
        elif curr.type == "variable_declarator":
            _ts_record_this_destructure(curr, source, reads)
    return reads


def _ts_member_name_node(member_node):
    return member_node.child_by_field_name(
        "name"
    ) or member_node.child_by_field_name("property")


def _ts_child_identity(child, source: bytes):
    from skylos.core.js_ast import node_text
    from skylos.visitors.languages.typescript.build_configs import _js_unescape

    name_node = _ts_member_name_node(child)
    full_span = (child.start_byte, child.end_byte)
    if name_node is None:
        return None, full_span, None
    name_span = (name_node.start_byte, name_node.end_byte)
    fallback_key = (
        name_node.start_point[0] + 1,
        _js_unescape(node_text(source, name_node)),
    )
    return name_span, full_span, fallback_key


def _ts_index_member_def(
    defn,
    forest: _TsBodyForest,
    live_public_method_bodies: set[int],
    dead_member_spans: set[tuple[int, int]],
    dead_member_fallback_by_body: dict[int, set[tuple[int, str]]],
) -> None:
    is_live = defn.references > 0 or defn.is_exported
    if (
        defn.type == "method"
        and not getattr(defn, "is_private_member", False)
        and is_live
    ):
        body = _ts_enclosing_class_body(defn, forest)
        if body is not None:
            live_public_method_bodies.add(body.id)
        return
    if is_live:
        return
    span = getattr(defn, "decl_span", None)
    if span is not None:
        dead_member_spans.add(span)
        return
    body = _ts_enclosing_class_body(defn, forest)
    if body is not None:
        dead_member_fallback_by_body[body.id].add((defn.line, defn.simple_name))


def _ts_index_file_defs(
    file_defs: list, forest: _TsBodyForest
) -> _TsFileDefIndex:
    classes_by_span: dict[tuple[int, int], object] = {}
    classes_by_name_line: dict[tuple[str, int], object] = {}
    live_public_method_bodies: set[int] = set()
    dead_member_spans: set[tuple[int, int]] = set()
    dead_member_fallback_by_body: dict[int, set[tuple[int, str]]] = defaultdict(set)

    for defn in file_defs:
        if defn.type == "class":
            span = getattr(defn, "decl_span", None)
            if span is not None:
                classes_by_span[span] = defn
            classes_by_name_line[(defn.simple_name, defn.line)] = defn
            classes_by_name_line[(defn.name, defn.line)] = defn
        elif defn.type in ("method", "variable"):
            _ts_index_member_def(
                defn,
                forest,
                live_public_method_bodies,
                dead_member_spans,
                dead_member_fallback_by_body,
            )

    return _TsFileDefIndex(
        classes_by_span,
        classes_by_name_line,
        live_public_method_bodies,
        dead_member_spans,
        dead_member_fallback_by_body,
    )


def _ts_find_owner_class_def(
    class_body, source: bytes, file_index: _TsFileDefIndex
):
    from skylos.core.js_ast import node_text

    cls_node = class_body.parent
    name_node = cls_node.child_by_field_name("name") if cls_node is not None else None
    if name_node is None:
        return None
    owner = file_index.classes_by_span.get((name_node.start_byte, name_node.end_byte))
    if owner is not None:
        return owner
    owner = file_index.classes_by_span.get((cls_node.start_byte, cls_node.end_byte))
    if owner is not None:
        return owner
    class_name = node_text(source, name_node)
    class_line = name_node.start_point[0] + 1
    return file_index.classes_by_name_line.get((class_name, class_line))


def _ts_owner_class_is_live(
    class_body, source: bytes, file_index: _TsFileDefIndex
) -> bool:
    owner_def = _ts_find_owner_class_def(class_body, source, file_index)
    if owner_def is None or owner_def.references > 0 or owner_def.is_exported:
        return True
    return class_body.id in file_index.live_public_method_bodies


def _ts_match_candidates(
    name_span,
    full_span,
    fallback_key,
    candidate_by_span: dict[tuple[int, int], list],
    candidate_by_fallback: dict[tuple[int, str], list],
) -> list:
    matched = []
    if name_span is not None and name_span in candidate_by_span:
        matched.extend(candidate_by_span[name_span])
    if full_span in candidate_by_span and full_span != name_span:
        matched.extend(candidate_by_span[full_span])
    if not matched and fallback_key is not None and fallback_key in candidate_by_fallback:
        matched.extend(candidate_by_fallback[fallback_key])
    return matched


def _ts_build_candidate_maps(
    candidates: list,
) -> tuple[dict[tuple[int, int], list], dict[tuple[int, str], list]]:
    by_span: dict[tuple[int, int], list] = defaultdict(list)
    by_fallback: dict[tuple[int, str], list] = defaultdict(list)
    for defn in candidates:
        span = getattr(defn, "decl_span", None)
        if span is not None:
            by_span[span].append(defn)
        else:
            by_fallback[(defn.line, defn.simple_name)].append(defn)
    return by_span, by_fallback


def _ts_child_is_dead_member(
    name_span, full_span, fallback_key, dead_spans, dead_fallbacks
) -> bool:
    return (
        (name_span is not None and name_span in dead_spans)
        or full_span in dead_spans
        or (fallback_key is not None and fallback_key in dead_fallbacks)
    )


def _ts_partition_class_members(
    class_body,
    candidates: list,
    file_index: _TsFileDefIndex,
    read_ctx: _TsClassReadContext,
) -> tuple[set[str], list]:
    candidate_by_span, candidate_by_fallback = _ts_build_candidate_maps(candidates)
    dead_spans = file_index.dead_member_spans
    dead_fallbacks = file_index.dead_member_fallback_by_body.get(class_body.id, ())
    live_reads: set[str] = set()
    pending = []
    for child in class_body.named_children:
        name_span, full_span, fallback_key = _ts_child_identity(child, read_ctx.source)
        matched = _ts_match_candidates(
            name_span,
            full_span,
            fallback_key,
            candidate_by_span,
            candidate_by_fallback,
        )
        if matched:
            pending.extend((defn, child) for defn in matched)
        elif not _ts_child_is_dead_member(
            name_span, full_span, fallback_key, dead_spans, dead_fallbacks
        ):
            live_reads.update(
                _ts_region_member_reads(
                    child,
                    read_ctx.source,
                    read_ctx.owner_class_name,
                    read_ctx.file_ctx,
                )
            )
    return live_reads, pending


def _ts_enqueue_new_reads(
    reads: set[str],
    visited: set[str],
    pending_by_name: dict[str, list],
    queue: deque[str],
) -> None:
    fresh = reads - visited
    visited.update(fresh)
    queue.extend(name for name in fresh if name in pending_by_name)


def _ts_propagate_private_method_reads(
    pending: list,
    live_reads: set[str],
    read_ctx: _TsClassReadContext,
) -> None:
    pending_by_name: dict[str, list] = defaultdict(list)
    for defn, child in pending:
        pending_by_name[defn.simple_name].append((defn, child))
    queue: deque[str] = deque(name for name in live_reads if name in pending_by_name)
    visited = set(live_reads)
    while queue:
        name = queue.popleft()
        for defn, child in pending_by_name.pop(name, ()):
            defn.references = max(defn.references, 1)
            reads = _ts_region_member_reads(
                child,
                read_ctx.source,
                read_ctx.owner_class_name,
                read_ctx.file_ctx,
            )
            _ts_enqueue_new_reads(reads, visited, pending_by_name, queue)


def _credit_ts_class_private_methods(
    class_body,
    candidates: list,
    file_index: _TsFileDefIndex,
    read_ctx: _TsClassReadContext,
) -> None:
    if not _ts_owner_class_is_live(class_body, read_ctx.source, file_index):
        return
    live_reads, pending = _ts_partition_class_members(
        class_body, candidates, file_index, read_ctx
    )
    _ts_propagate_private_method_reads(pending, live_reads, read_ctx)


def _credit_file_ts_private_methods(
    file_path: str, candidates: list, file_defs: list
) -> None:
    from skylos.visitors.languages.typescript.ts_private_members import (
        build_ts_file_class_context,
    )

    root_node, source = _ts_parse_file_for_private_methods(file_path)
    if root_node is None:
        return
    forest = _ts_collect_class_bodies(root_node, source)
    if not forest.bodies:
        return
    file_index = _ts_index_file_defs(file_defs, forest)
    file_ctx = build_ts_file_class_context(root_node, source)
    name_by_body_id = {
        body.id: cls_name for body, cls_name in zip(forest.bodies, forest.names)
    }
    by_body = {}
    for defn in candidates:
        body = _ts_enclosing_class_body(defn, forest)
        if body is None:
            continue
        entry = by_body.setdefault(body.id, (body, []))
        entry[1].append(defn)
    for body_id, (body, body_candidates) in by_body.items():
        read_ctx = _TsClassReadContext(
            source, name_by_body_id.get(body_id, ""), file_ctx
        )
        _credit_ts_class_private_methods(body, body_candidates, file_index, read_ctx)


def _is_ts_test_source_file(filename: str) -> bool:
    lowered = filename.lower()
    normalized = lowered.replace("\\", "/")
    basename = Path(lowered).name
    return (
        bool(TEST_FILE_RE.search(filename))
        or "/__tests__/" in normalized
        or normalized.startswith("__tests__/")
        or ".test." in basename
        or ".spec." in basename
    )


def _is_killable_python_variable(defn, all_defs: dict) -> bool:
    if defn.simple_name.startswith("__") and defn.simple_name.endswith("__"):
        return False
    if getattr(defn, "python_local_owner", None) is not None:
        return False
    return not _is_function_local_definition(defn, all_defs)


def _is_protected_transitive_def(defn) -> bool:
    return bool(
        defn.is_exported
        or _is_loaded_root(defn)
        or _is_dispatched_override(defn)
    )


def _is_withheld_python_method(defn) -> bool:
    """Keep helpers of withheld methods unless dispatch needs separate proof."""
    return (
        defn is not None
        and defn.type == "method"
        and _is_python_source_file(defn.filename)
        and defn.confidence <= 0
        and getattr(defn, "suppression_code", None) != HOOK_REQUIRES_REGISTRATION
    )


def _is_killable_transitive_def(defn, all_defs: dict) -> bool:
    if _is_protected_transitive_def(defn):
        return False
    if defn.type in ("function", "method", "class", "type"):
        return not (
            _is_withheld_python_method(defn)
            or (defn.type == "method" and defn.simple_name in IMPLICIT_DUNDERS)
        )
    if (
        not _is_python_source_file(defn.filename)
        or getattr(defn, "confidence", 0) <= 0
        or defn.in_init
    ):
        return False
    if defn.type == "variable":
        return _is_killable_python_variable(defn, all_defs)
    return False


def _simple_static_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(
        node.value, (bool, int, float, str, bytes, type(None))
    ):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _simple_static_bool(node.operand)
        return None if inner is None else (not inner)
    return None


class _PythonAstNameCounter(ast.NodeVisitor):
    def __init__(self, func_key_by_line: dict[tuple[int, str], str]) -> None:
        self._func_key_by_line = func_key_by_line
        self._current_fn: str | None = None
        self.in_fn: dict[str, Counter[str]] = defaultdict(Counter)
        self.outside_fn: Counter[str] = Counter()

    def _record_name(self, name: str) -> None:
        if self._current_fn is not None:
            self.in_fn[name][self._current_fn] += 1
        else:
            self.outside_fn[name] += 1

    def _visit_annotation(self, node: ast.AST | None) -> None:
        if node is None:
            return
        self.visit(node)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sub.value):
                    self._record_name(word)

    def visit_Import(self, node: ast.Import) -> None:
        return

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        return

    def visit_Expr(self, node: ast.Expr) -> None:
        if (
            isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and ">>>" not in node.value.value
        ):
            return
        self.visit(node.value)

    def visit_If(self, node: ast.If) -> None:
        decision = _simple_static_bool(node.test)
        if decision is True:
            for stmt in node.body:
                self.visit(stmt)
            return
        if decision is False:
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.visit(node.test)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_While(self, node: ast.While) -> None:
        decision = _simple_static_bool(node.test)
        if decision is False:
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.visit(node.test)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.target)
        self._visit_annotation(node.annotation)
        if node.value is not None:
            self.visit(node.value)

    def visit_FunctionDef(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        all_args = [
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
        ]
        if node.args.vararg is not None:
            all_args.append(node.args.vararg)
        if node.args.kwarg is not None:
            all_args.append(node.args.kwarg)
        for arg in all_args:
            self._visit_annotation(arg.annotation)
        self._visit_annotation(node.returns)
        previous = self._current_fn
        self._current_fn = self._func_key_by_line.get((node.lineno, node.name))
        for stmt in node.body:
            self.visit(stmt)
        self._current_fn = previous

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._record_name(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.visit(node.value)
        if isinstance(node.ctx, ast.Load):
            self._record_name(node.attr)


def _python_ast_name_counts(
    path: Path, func_key_by_line: dict[tuple[int, str], str]
) -> tuple[dict[str, Counter[str]], Counter[str]] | None:
    try:
        _source, tree = load_python_module(path, MODE_IGNORE)
    except Exception:
        return None
    if tree is None:
        return None
    counter = _PythonAstNameCounter(func_key_by_line)
    counter.visit(tree)
    return counter.in_fn, counter.outside_fn


def _allocate_capped_counts(
    ordered: list[tuple[str, int]], budget: int
) -> dict[str, int]:
    result: dict[str, int] = {}
    remaining = budget
    for key, _cap in ordered[:budget]:
        result[key] = 1
        remaining -= 1
    for key, cap in ordered:
        if remaining <= 0:
            return result
        extra = min(cap - result.get(key, 0), remaining)
        if extra > 0:
            result[key] = result.get(key, 0) + extra
            remaining -= extra
    return result


def _distribute_file_ref_counts(
    known_ast: dict[str, int], file_ref_count: int, outside_count: int
) -> dict[str, int]:
    budget = max(0, file_ref_count - outside_count)
    positive = {k: v for k, v in known_ast.items() if v > 0}
    total_ast = sum(positive.values())
    if budget <= 0 or total_ast <= 0:
        return {}
    if total_ast <= budget:
        return positive
    ordered = sorted(positive.items(), key=lambda item: (-item[1], item[0]))
    return _allocate_capped_counts(ordered, budget)


def _function_has_header_exprs(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if node.decorator_list or node.returns is not None:
        return True
    if node.args.defaults or any(v is not None for v in node.args.kw_defaults):
        return True
    args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    if node.args.vararg is not None:
        args.append(node.args.vararg)
    if node.args.kwarg is not None:
        args.append(node.args.kwarg)
    return any(arg.annotation is not None for arg in args)


def _has_multiple_function_sites(defn) -> bool:
    # A merged record keeps the first declaration's line and the last body.
    # It cannot identify which definition a read in between them reaches.
    return (
        defn.type in ("function", "method")
        and len(getattr(defn, "suppression_lines", ())) > 1
    )


def _function_body_span(
    node: ast.AST | None,
) -> tuple[int, int] | None:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.body:
        return None
    start = node.body[0].lineno
    end = max(getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno for stmt in node.body)
    if start == node.lineno and _function_has_header_exprs(node):
        return None
    return (start, end)


class _TransitiveDeadGrepFilter:
    def __init__(
        self,
        project_root: Path,
        dead_callees: dict[tuple[Path, int, str], str],
        dead_caller_spans: dict[Path, list[tuple[int, int]]],
        dead_binding_lines: dict[str, dict[Path, list[tuple[int, int]]]],
    ) -> None:
        self._project_root = project_root
        self._dead_callees = dead_callees
        self._dead_caller_spans = dead_caller_spans
        self._dead_binding_lines = dead_binding_lines

    def _resolve_path(self, value: str) -> Path | None:
        try:
            path = Path(value)
            return (
                self._project_root / path if not path.is_absolute() else path
            ).resolve()
        except (OSError, ValueError, RuntimeError):
            return None

    def _target_key(self, finding: dict) -> str | None:
        file_str = finding.get("file", "")
        if not file_str or not _is_python_source_file(file_str):
            return None
        path = self._resolve_path(file_str)
        if path is None:
            return None
        line = finding.get("line")
        name = finding.get("simple_name") or finding.get("name") or ""
        return self._dead_callees.get((path, line, name))

    def _hit_is_live(self, value, target_key: str) -> bool:
        if not isinstance(value, str):
            return True
        from skylos.core.grep_verify_common import _grep_line_number, _grep_line_path

        source = _grep_line_path(value)
        line = _grep_line_number(value)
        if not source or not line or not _is_python_source_file(source):
            return True
        path = self._resolve_path(source)
        if path is None:
            return True
        for start, end in self._dead_caller_spans.get(path, ()):
            if start <= line <= end:
                return False
        for start, end in self._dead_binding_lines.get(target_key, {}).get(path, ()):
            if start <= line <= end:
                return False
        return True

    def filter_grep_results(self, finding: dict, raw_results: dict) -> dict:
        target_key = self._target_key(finding)
        if target_key is None:
            return raw_results
        return {
            strategy: [
                value for value in values if self._hit_is_live(value, target_key)
            ]
            if isinstance(values, list)
            else values
            for strategy, values in raw_results.items()
        }


def _class_body_has_getattr_self(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.ClassDef):
        return False
    for sub in ast.walk(node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Name)
            and sub.func.id == "getattr"
            and len(sub.args) >= 2
            and isinstance(sub.args[0], ast.Name)
            and sub.args[0].id in {"self", "cls"}
        ):
            return True
    return False


def _build_class_hierarchy_maps(
    definitions: dict,
) -> tuple[dict[str, list[str]], dict[str, str]]:
    parents_of: dict[str, list[str]] = {}
    for name, defn in definitions.items():
        if defn.type == "class":
            bases = getattr(defn, "base_classes", None)
            parents_of[name] = list(bases) if isinstance(bases, (list, tuple, set)) else []
    suffix_to_qname: dict[str, str] = {}
    for name in parents_of:
        parts = name.split(".")
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            suffix_to_qname.setdefault(suffix, name)
    return parents_of, suffix_to_qname


def _class_ancestors(
    cls_name: str,
    parents_of: dict[str, list[str]],
    suffix_to_qname: dict[str, str],
) -> set[str]:
    visited: set[str] = set()
    stack = [
        base if base in parents_of else suffix_to_qname.get(base, base)
        for base in parents_of.get(cls_name, ())
    ]
    while stack:
        ancestor = stack.pop()
        if ancestor in visited:
            continue
        visited.add(ancestor)
        for base in parents_of.get(ancestor, ()):
            resolved = base if base in parents_of else suffix_to_qname.get(base, base)
            stack.append(resolved)
    return visited


class Skylos:
    def __init__(self):
        self._has_analyzed = False
        self._reset_run_state()

    def _reset_run_state(self) -> None:
        self.defs = {}
        self.refs = []
        self.dynamic = set()
        self.exports = defaultdict(set)
        self._explicit_all_exports_by_file = {}
        self._observed_all_exports_by_file = {}
        self._module_alias_prefix_values = ()
        for attribute in _OPTIONAL_RUN_STATE_ATTRIBUTES:
            self.__dict__.pop(attribute, None)

    def _module(self, root, f):
        p = list(f.relative_to(root).parts)

        # Strip the rightmost source-root directory (src/lib/python) so the
        # resulting module name is deterministic regardless of PYTHONHASHSEED.
        # Scanning right-to-left guarantees a path like
        # mcp-servers/python/data_analysis_server/src/.../plots.py always
        # resolves to data_analysis_server... instead of randomly keeping the
        # first "python" or "src" segment depending on set iteration order.
        source_root_idx = None
        for idx in range(len(p) - 1, -1, -1):
            if p[idx] not in _PYTHON_SOURCE_ROOT_NAMES:
                continue
            source_root_path = root / "/".join(p[: idx + 1])
            if not (source_root_path / "__init__.py").exists():
                source_root_idx = idx
                break

        if source_root_idx is not None:
            p = p[source_root_idx + 1 :]

        for suffix in PYTHON_SIGNATURE_SUFFIXES:
            if p[-1].endswith(suffix):
                p[-1] = p[-1][: -len(suffix)]
                break
        if p[-1] == "__init__":
            p.pop()
        return ".".join(p)

    def _topmost_package_dir(self, path: Path) -> Path | None:
        current = Path(path).resolve()
        if not current.is_dir():
            current = current.parent
        if not (current / "__init__.py").exists():
            return None

        top = current
        while (top.parent / "__init__.py").exists():
            top = top.parent
        return top

    def _module_root(self, scan_root: Path, project_root: Path) -> Path:
        scan_root = Path(scan_root).resolve()
        project_root = Path(project_root).resolve()

        topmost_package = self._topmost_package_dir(scan_root)
        if topmost_package is not None:
            return topmost_package.parent

        try:
            scan_root.relative_to(project_root)
        except ValueError:
            return scan_root

        if scan_root == project_root:
            return scan_root

        if scan_root.name in _PYTHON_SOURCE_ROOT_NAMES:
            return scan_root

        return scan_root

    def _module_alias_prefixes(self, scan_root: Path) -> tuple[str, ...]:
        scan_root = Path(scan_root).resolve()
        if self._topmost_package_dir(scan_root) is not None:
            return ()
        if scan_root.name in _PYTHON_SOURCE_ROOT_NAMES:
            return ()
        if (scan_root / "pyproject.toml").exists() or (scan_root / ".git").exists():
            return ()
        if scan_root.is_dir():
            return (scan_root.name,)
        return ()

    def _should_exclude_file(self, file_path, root_path, exclude_folders):
        return should_exclude_path(file_path, root_path, exclude_folders)

    _LANG_MAP = {
        ".py": "Python",
        ".go": "Go",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".mts": "TypeScript",
        ".cts": "TypeScript",
        ".js": "JavaScript",
        ".jsx": "JavaScript",
        ".mjs": "JavaScript",
        ".cjs": "JavaScript",
        ".java": "Java",
        **dict.fromkeys(PHP_SOURCE_EXTS, "PHP"),
        ".rs": "Rust",
        ".rb": "Ruby",
        ".swift": "Swift",
        ".cpp": "C++",
        ".cc": "C++",
        ".cxx": "C++",
        ".hpp": "C++",
        ".hh": "C++",
        ".hxx": "C++",
        ".dart": "Dart",
        ".cs": "C#",
        ".kt": "Kotlin",
        ".kts": "Kotlin",
        ".sh": "Shell",
        ".bash": "Shell",
        ".zsh": "Shell",
        ".ksh": "Shell",
        ".bats": "Shell",
        ".sql": "SQL",
    }

    def _count_languages(self, files) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in files:
            ext = Path(f).suffix.lower()
            lang = self._LANG_MAP.get(ext)
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
        return counts

    def _get_python_files(self, path, exclude_folders=None, suffixes=None):
        raw_path = Path(path)
        if raw_path.is_symlink() is True:
            return [], Path(os.path.abspath(raw_path)).parent.resolve()
        p = raw_path.resolve()

        exts = set(ANALYZED_SOURCE_SUFFIXES if suffixes is None else suffixes)
        if p.is_file():
            # Explicit paths need the same source filter as directory scans.
            # Config files also have a worker adapter for the later repo checks.
            config_suffixes = _SECRET_CONFIG_SUFFIXES if suffixes is None else ()
            supported = p.name.lower().endswith((*exts, *config_suffixes))
            return ([p] if supported else []), p.parent

        root = p
        ext_list = sorted(ext.lstrip(".") for ext in exts)

        # use rust file discovery when avail
        if _fast_discover is not None and os.path.isdir(str(p)):
            simple_excludes = [
                "__pycache__",
                ".git",
                ".tox",
                "dist",
                "build",
                ".mypy_cache",
                ".pytest_cache",
                "node_modules",
                ".venv",
                "venv",
                ".eggs",
                "*.egg-info",
            ]
            if exclude_folders:
                for ef in exclude_folders:
                    name = ef.replace("\\", "/").rstrip("/")
                    # only simple dir names go to rust.. complex patterns stay in py
                    if "/" not in name and "*" not in name:
                        if name not in simple_excludes:
                            simple_excludes.append(name)

            try:
                rust_files = _fast_discover(str(p), ext_list, simple_excludes)
                exclude_match = (
                    exclusion_matcher(root, exclude_folders)
                    if exclude_folders
                    else None
                )
                all_files = [
                    fp
                    for f in rust_files
                    if (fp := Path(f)).suffix.lower() in exts
                    and (exclude_match is None or not exclude_match(fp))
                ]
            except Exception:
                all_files = discover_source_files(
                    p, exts, exclude_folders=exclude_folders
                )
        else:
            all_files = discover_source_files(p, exts, exclude_folders=exclude_folders)

        # SwiftPM checkouts and generated Swift under .build are dependencies
        # and build products, rather than this directory scan's application
        # source. Explicit file targets returned above remain inspectable.
        all_files = [
            file
            for file in all_files
            if not (
                str(file).endswith(_SWIFT_SOURCE_EXTS)
                and ".build" in Path(file).relative_to(root).parts[:-1]
            )
        ]
        return all_files, root

    def _walk_python_files_py(self, p, exts, exclude_folders=None, root=None):
        all_files = []
        try:
            for dirpath, dirnames, filenames in os.walk(p):
                if exclude_folders and root:
                    pruned = []
                    for d in list(dirnames):
                        d_path = Path(dirpath) / d
                        try:
                            if self._should_exclude_file(d_path, root, exclude_folders):
                                pruned.append(d)
                        except (OSError, ValueError):
                            pass
                    if pruned:
                        for d in pruned:
                            try:
                                dirnames.remove(d)
                            except ValueError:
                                pass

                for fname in filenames:
                    fpath = Path(dirpath) / fname
                    if fpath.suffix.lower() in exts:
                        all_files.append(fpath)
        except (OSError, PermissionError, TypeError):
            for ext in exts:
                all_files.extend(p.glob(f"**/*{ext}"))
        return all_files

    def _resolve_explicit_module_export_def(
        self, qualified_name: str, non_import_by_name: dict[str, list]
    ):
        matches = non_import_by_name.get(qualified_name)
        if matches:
            return matches[0] if len(matches) == 1 else None
        def_obj = self.defs.get(qualified_name)
        if (
            def_obj is None
            or def_obj.type == "import"
            or not _is_python_export_def(def_obj)
        ):
            return None
        return def_obj

    def _apply_explicit_module_exports(
        self, non_import_by_name: dict[str, list]
    ) -> None:
        for mod, export_names in self.exports.items():
            for name in export_names:
                qualified_name = f"{mod}.{name}" if mod else name
                def_obj = self._resolve_explicit_module_export_def(
                    qualified_name, non_import_by_name
                )
                if def_obj is None:
                    continue
                def_obj.is_exported = True
                def_obj.references = max(def_obj.references, 1)

    def _mark_exports(self):
        explicit_exports_by_file = getattr(self, "_explicit_all_exports_by_file", {})
        observed_exports_by_file = getattr(self, "_observed_all_exports_by_file", {})
        source_keys = {}
        non_import_by_name = defaultdict(list)
        non_import_by_simple = defaultdict(list)

        for definition in self.defs.values():
            source_key = _source_file_key(getattr(definition, "filename", None))
            source_keys[id(definition)] = source_key
            has_explicit_all = source_key in explicit_exports_by_file
            local_variable = (
                definition.type == "variable"
                and getattr(definition, "python_local_owner", None) is not None
                and not getattr(definition, "package_namespace_uncertain", False)
            )
            if (
                definition.in_init
                and not has_explicit_all
                and not definition.simple_name.startswith("_")
                and not local_variable
            ):
                definition.is_exported = True
            if _is_python_export_def(definition):
                export_names = explicit_exports_by_file.get(source_key)
                if export_names is None:
                    export_names = observed_exports_by_file.get(source_key)
                if (
                    export_names is not None
                    and _definition_binding_name(definition) in export_names
                ):
                    definition.is_exported = True
                    definition.references = max(definition.references, 1)
                if definition.type != "import":
                    non_import_by_name[definition.name].append(definition)
                    non_import_by_simple[definition.simple_name].append(definition)

        # Keep direct callers and older worker tuples compatible while matching
        # each export to its own module instead of every same-named definition.
        self._apply_explicit_module_exports(non_import_by_name)

        def resolve_reexport_target(target_name):
            exact = non_import_by_name.get(target_name, ())
            if len(exact) == 1:
                return exact[0]

            for prefix in self._module_alias_prefix_values:
                if not target_name.startswith(prefix + "."):
                    continue
                stripped = target_name[len(prefix) + 1 :]
                matches = non_import_by_name.get(stripped, ())
                if len(matches) == 1:
                    return matches[0]

            if "." not in target_name:
                return None
            simple_name = target_name.rsplit(".", 1)[-1]
            qualified_matches = [
                candidate
                for candidate in non_import_by_simple.get(simple_name, ())
                if "." in candidate.name
                and (
                    candidate.name.endswith(f".{target_name}")
                    or target_name.endswith(f".{candidate.name}")
                )
            ]
            if len(qualified_matches) == 1:
                return qualified_matches[0]
            return None

        for def_obj in self.defs.values():
            if def_obj.type != "import" or not _is_python_export_def(def_obj):
                continue
            source_key = source_keys[id(def_obj)]
            export_names = explicit_exports_by_file.get(source_key)
            if def_obj.in_init:
                if (
                    export_names is not None
                    and _definition_binding_name(def_obj) not in export_names
                ):
                    continue
            elif (
                export_names is None
                or _definition_binding_name(def_obj) not in export_names
            ):
                continue
            # e.g. "requests.api.get"
            target_name = def_obj.name
            if not target_name:
                continue
            candidate = resolve_reexport_target(target_name)
            if candidate is None:
                continue
            candidate.references += 1
            candidate.is_exported = True

        # propogate exports to methods of exported classes
        exported_classes = set()
        ts_exported_classes = {}
        self._ts_synthetic_export_method_refs = []
        for def_obj in self.defs.values():
            if (
                def_obj.type == "class"
                and def_obj.is_exported
                and not str(def_obj.filename).endswith(_SWIFT_SOURCE_EXTS)
            ):
                if str(def_obj.filename).lower().endswith(_TS_JS_SOURCE_EXTS):
                    ts_exported_classes[(str(def_obj.filename), def_obj.name)] = def_obj
                else:
                    exported_classes.add(def_obj.name)

        if not exported_classes and not ts_exported_classes:
            return

        for def_obj in self.defs.values():
            if def_obj.type not in ("function", "method"):
                continue
            if str(def_obj.filename).endswith(
                (".java",)
                + _CSHARP_SOURCE_EXTS
                + _KOTLIN_SOURCE_EXTS
                + _RUBY_SOURCE_EXTS
                + _SWIFT_SOURCE_EXTS
            ):
                continue
            if "." not in def_obj.name:
                continue
            if def_obj.simple_name.startswith(("_", "#")) or getattr(
                def_obj, "is_private_member", False
            ):
                continue
            parent = def_obj.name.rsplit(".", 1)[0]
            if str(def_obj.filename).lower().endswith(_TS_JS_SOURCE_EXTS):
                owner_class = ts_exported_classes.get((str(def_obj.filename), parent))
                if owner_class is not None:
                    def_obj.is_exported = True
                    if def_obj.references == 0:
                        def_obj.references = 1
                        self._ts_synthetic_export_method_refs.append(
                            (def_obj, owner_class)
                        )
            elif parent in exported_classes:
                def_obj.is_exported = True
                def_obj.references = max(def_obj.references, 1)

        if not hasattr(self, "_global_type_map"):
            return

        # reverse lookup: simple class name -> set of qualified def names
        class_by_simple: dict[str, set[str]] = defaultdict(set)
        for def_obj in self.defs.values():
            if def_obj.type == "class" and _is_python_export_def(def_obj):
                class_by_simple[def_obj.simple_name].add(def_obj.name)

        queue = list(exported_classes)
        visited = set(exported_classes)
        transitive_classes: set[str] = set()
        global_type_keys = sorted(self._global_type_map)

        while queue:
            cls_name = queue.pop()
            for attr_key in _qualified_candidates(
                global_type_keys,
                cls_name,
                key=str,
                limit=None,
            ):
                type_name = self._global_type_map[attr_key]
                for candidate in class_by_simple.get(type_name, set()):
                    if candidate not in visited:
                        visited.add(candidate)
                        transitive_classes.add(candidate)
                        queue.append(candidate)

        if not transitive_classes:
            return

        for def_obj in self.defs.values():
            if not _is_python_export_def(def_obj):
                continue
            target_name = def_obj.name
            if def_obj.type == "class" and target_name in transitive_classes:
                def_obj.is_exported = True
                def_obj.references = max(def_obj.references, 1)
            elif def_obj.type in ("function", "method") and "." in target_name:
                parent = target_name.rsplit(".", 1)[0]
                if (
                    parent in transitive_classes
                    and not def_obj.simple_name.startswith(("_", "#"))
                    and not getattr(def_obj, "is_private_member", False)
                ):
                    def_obj.is_exported = True
                    def_obj.references = max(def_obj.references, 1)

    def _build_ts_import_graph(
        self,
        ts_raw_imports: dict,
        monorepo_resolver=None,
        *,
        credit_references=True,
        reexport_context=None,
        framework_reexport_reads=None,
    ):
        self._ts_reexport_ref_counts = {}
        self._ts_source_raw_imports = ts_raw_imports
        self._ts_source_resolver = monorepo_resolver
        (
            self.ts_consumed_exports,
            self._ts_wildcard_edges,
            self._ts_importers_of,
        ) = build_ts_import_graph(
            ts_raw_imports,
            self.defs,
            monorepo_resolver,
            credit_references=credit_references,
            reexport_context=reexport_context,
            discarded_reexport_refs=self._ts_reexport_ref_counts,
            framework_reexport_reads=framework_reexport_reads,
        )

    def _credit_ts_framework_bindings(self, framework_bindings) -> None:
        if not framework_bindings:
            return
        realpath_cache: dict[str, str] = {}
        for defn in self.defs.values():
            raw_filename = str(defn.filename)
            real_filename = realpath_cache.get(raw_filename)
            if real_filename is None:
                real_filename = os.path.realpath(raw_filename)
                realpath_cache[raw_filename] = real_filename
            bindings = framework_bindings.get(real_filename, ())
            if (defn.name, defn.line) in bindings:
                defn.references = max(defn.references, 1)
                _mark_evidence_ref(defn, "framework_root")

    def _mark_ts_exports_consumed(
        self,
        file_list,
        exclude_folders,
        workspace_inventory,
        *,
        complete_scope=False,
    ) -> None:
        from skylos.visitors.languages.typescript.analysis import (
            mark_source_data_ts_exports_consumed,
        )

        project_root = str(self._project_root)
        self._ts_source_read_edges = mark_source_data_ts_exports_consumed(
            self.defs,
            self.ts_consumed_exports,
            file_list,
            exclude_folders,
            getattr(
                self, "_ts_file_importers_of", getattr(self, "_ts_importers_of", {})
            ),
            getattr(
                self, "_ts_file_wildcard_edges", getattr(self, "_ts_wildcard_edges", {})
            ),
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            browser_entry_points=getattr(self, "_browser_script_entry_files", ()),
            raw_imports=getattr(self, "_ts_source_raw_imports", {}),
            monorepo_resolver=getattr(self, "_ts_source_resolver", None),
            framework_entry_points=getattr(self, "_ts_framework_entry_points", ()),
        )
        mark_package_api_ts_exports_consumed(
            self.defs,
            self.ts_consumed_exports,
            file_list,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
            importers_of=getattr(self, "_ts_importers_of", {}),
            complete_scope=complete_scope,
        )
        self._consume_deployed_exports()

    def _ts_canon_imports_of(self) -> dict[str, set[str]]:
        importers_of = (
            getattr(self, "_ts_importers_of", None)
            or getattr(self, "_ts_file_importers_of", None)
            or {}
        )
        imports_of: dict[str, set[str]] = defaultdict(set)
        for target, importers in importers_of.items():
            target_real = os.path.realpath(str(target))
            for importer in importers:
                imports_of[os.path.realpath(str(importer))].add(target_real)
        return imports_of

    def _ts_files_reaching_dynamic_computed_call(
        self, dynamic_call_files: set[str]
    ) -> set[str]:
        if not dynamic_call_files:
            return set()
        imports_of = self._ts_canon_imports_of()
        reachable = set(dynamic_call_files)
        queue = deque(dynamic_call_files)
        while queue:
            curr = queue.popleft()
            for target in imports_of.get(curr, ()):
                if target not in reachable:
                    reachable.add(target)
                    queue.append(target)
        return reachable

    @staticmethod
    def _ts_class_may_escape_file(
        file_path: str,
        class_name: str,
        escape_cache: dict[tuple[str, str, bool], bool],
        parsed_cache: dict[str, tuple[object, bytes]],
        *,
        allow_dynamic_this_subscript: bool = True,
    ) -> bool:
        from skylos.visitors.languages.typescript.ts_private_members import (
            ts_class_may_escape_ast,
        )

        key = (file_path, class_name, allow_dynamic_this_subscript)
        cached = escape_cache.get(key)
        if cached is not None:
            return cached
        parsed = parsed_cache.get(file_path)
        if parsed is None:
            parsed = _ts_parse_file_for_private_methods(file_path)
            parsed_cache[file_path] = parsed
        root_node, source = parsed
        may_escape = ts_class_may_escape_ast(
            root_node,
            source,
            class_name,
            allow_dynamic_this_subscript=allow_dynamic_this_subscript,
        )
        escape_cache[key] = may_escape
        return may_escape

    @classmethod
    def _ts_owner_protected_by_dynamic_call(
        cls,
        owner_class_def,
        dynamic_call_files: set[str],
        files_reaching_dynamic: set[str],
        targeted_classes: set[tuple[str, str]],
        realpath_cache: dict[str, str],
        escape_cache: dict[tuple[str, str, bool], bool],
        parsed_cache: dict[str, tuple[object, bytes]],
    ) -> bool:
        if owner_class_def.references <= 0 or not (dynamic_call_files or targeted_classes):
            return False
        raw_file = str(owner_class_def.filename)
        owner_real = realpath_cache.get(raw_file)
        if owner_real is None:
            owner_real = os.path.realpath(raw_file)
            realpath_cache[raw_file] = owner_real
        if (owner_real, owner_class_def.simple_name) in targeted_classes:
            return True
        if owner_real in dynamic_call_files:
            return cls._ts_class_may_escape_file(
                owner_real,
                owner_class_def.simple_name,
                escape_cache,
                parsed_cache,
                allow_dynamic_this_subscript=False,
            )
        return owner_real in files_reaching_dynamic and cls._ts_class_may_escape_file(
            owner_real,
            owner_class_def.simple_name,
            escape_cache,
            parsed_cache,
        )

    def _revoke_demoted_ts_synthetic_method_refs(self) -> None:
        synthetic_refs = getattr(self, "_ts_synthetic_export_method_refs", ())
        dynamic_call_targets = (
            getattr(self, "_ts_dynamic_computed_call_targets", None) or []
        )
        if not synthetic_refs and not dynamic_call_targets:
            return
        from skylos.visitors.languages.typescript.ts_computed_call_targets import (
            credit_ts_targeted_dynamic_call_methods,
            resolve_ts_dynamic_call_protection,
        )

        dynamic_call_files = (
            getattr(self, "_ts_dynamic_computed_call_files", None) or set()
        )
        parsed_cache: dict[str, tuple[object, bytes]] = {}
        broad_call_files, targeted_classes = resolve_ts_dynamic_call_protection(
            dynamic_call_files,
            dynamic_call_targets,
            defs=self.defs.values(),
            ts_raw_imports=(
                getattr(self, "_ts_source_raw_imports", None)
                or getattr(self, "_ts_all_raw_imports", None)
            ),
            ts_resolver=getattr(self, "_ts_source_resolver", None),
            parsed_cache=parsed_cache,
            parse_fn=_ts_parse_file_for_private_methods,
        )
        files_reaching_dynamic = self._ts_files_reaching_dynamic_computed_call(
            broad_call_files
        )
        realpath_cache: dict[str, str] = {}
        escape_cache: dict[tuple[str, str, bool], bool] = {}
        credit_ts_targeted_dynamic_call_methods(
            self.defs.values(), targeted_classes, realpath_cache
        )
        for method_def, owner_class_def in synthetic_refs:
            if owner_class_def.is_exported:
                continue
            if self._ts_owner_protected_by_dynamic_call(
                owner_class_def,
                broad_call_files,
                files_reaching_dynamic,
                targeted_classes,
                realpath_cache,
                escape_cache,
                parsed_cache,
            ):
                continue
            method_def.references = max(0, method_def.references - 1)

    def _demote_unconsumed_ts_exports(
        self,
        files=None,
        exclude_folders=None,
        workspace_inventory=None,
        *,
        framework_bindings=None,
        complete_scope=False,
    ):
        if not hasattr(self, "ts_consumed_exports"):
            return
        file_list = files or []
        project_root = str(self._project_root)
        self._credit_ts_framework_bindings(framework_bindings)
        self._mark_ts_exports_consumed(
            file_list,
            exclude_folders,
            workspace_inventory,
            complete_scope=complete_scope,
        )
        lifecycle_entry_points = _discover_ts_vscode_lifecycle_entry_files(
            file_list,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
        )
        bundle_entry_points = discover_ts_bundle_entry_files(
            file_list,
            project_root=project_root,
            workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
        )
        self._ts_demoted_exports = demote_unconsumed_ts_exports(
            self.defs,
            self.ts_consumed_exports,
            lifecycle_entry_points=lifecycle_entry_points,
            bundle_entry_points=bundle_entry_points,
            framework_bindings=framework_bindings,
        )
        self._revoke_demoted_ts_synthetic_method_refs()

    def _collect_ts_private_method_candidates(
        self,
    ) -> tuple[dict[str, list], dict[str, list]]:
        candidates_by_file: dict[str, list] = defaultdict(list)
        defs_by_file: dict[str, list] = defaultdict(list)
        for defn in self.defs.values():
            file_path = str(defn.filename or "")
            if not file_path.lower().endswith(_TS_JS_SOURCE_EXTS):
                continue
            defs_by_file[file_path].append(defn)
            if (
                defn.type == "method"
                and getattr(defn, "is_private_member", False)
                and defn.references == 0
            ):
                candidates_by_file[file_path].append(defn)
        return candidates_by_file, defs_by_file

    def _credit_ts_intra_class_private_methods(self) -> None:
        candidates_by_file, defs_by_file = self._collect_ts_private_method_candidates()
        for file_path, candidates in candidates_by_file.items():
            _credit_file_ts_private_methods(
                file_path, candidates, defs_by_file[file_path]
            )

    def _consume_deployed_exports(self):
        """A deployment or a tool reads these exports, no import shows it."""
        from skylos.deadcode.deployed_scripts import ALL_EXPORTS

        deployed = defaultdict(set)
        for name, file in getattr(self, "_deployed_exports", ()):
            deployed[file].add(name)
        for defn in self.defs.values():
            names = deployed.get(str(defn.filename), ())
            if defn.simple_name in names or ALL_EXPORTS in names:
                self.ts_consumed_exports.setdefault(str(defn.filename), set()).add(
                    defn.simple_name
                )

    def _collect_ts_module_requests(
        self,
        project_root,
        files,
        ts_raw_imports,
        resolver,
        *,
        exclude_folders,
        enable_quality,
        project_ignore,
        per_file_ignore_lines,
        per_file_ignore_rules,
        all_quality,
        all_suppressed,
    ):
        """Literal JS/TS module requests for SKY-CIRC and SKY-Q414."""
        from skylos.visitors.languages.typescript.module_requests import (
            CachedModuleResolver,
            collect_module_requests,
        )

        try:
            requests = collect_module_requests(
                project_root, files, ts_raw_imports, exclude_folders=exclude_folders
            )
        except Exception:
            # An optional graph never fails a scan.
            if os.getenv("SKYLOS_DEBUG"):
                logger.exception("JS/TS module request scan failed")
            return
        self._ts_module_requests = requests
        # One resolution per specifier and directory, shared with SKY-CIRC.
        self._ts_module_resolver = CachedModuleResolver(
            resolver, ts_raw_imports=ts_raw_imports
        )
        if not enable_quality or "SKY-Q414" in project_ignore:
            return
        from skylos.visitors.languages.typescript.unresolved_imports import (
            find_unresolved_imports,
        )

        try:
            findings, receipt = find_unresolved_imports(
                project_root,
                requests,
                self._ts_module_resolver,
                exclude_folders=exclude_folders,
            )
        except Exception as error:
            self._unresolved_import_analysis = {
                "status": "incomplete",
                "reasons": [{"kind": "failed", "error_type": type(error).__name__}],
            }
            if os.getenv("SKYLOS_DEBUG"):
                logger.exception("Unresolved import scan failed")
            return
        self._unresolved_import_analysis = receipt
        for finding in findings:
            filename = str(finding["file"])
            if _finding_is_inline_ignored(
                finding,
                per_file_ignore_lines.get(filename),
                per_file_ignore_rules.get(filename),
            ):
                all_suppressed.append(
                    {**finding, "category": "quality", "reason": "inline ignore comment"}
                )
            else:
                all_quality.append(finding)

    def _find_dead_ts_files(self, files, exclude_folders, workspace_inventory=None):
        if not hasattr(self, "ts_consumed_exports"):
            return []
        return find_dead_ts_files(
            files,
            exclude_folders,
            getattr(
                self, "_ts_file_importers_of", getattr(self, "_ts_importers_of", {})
            ),
            getattr(
                self, "_ts_file_wildcard_edges", getattr(self, "_ts_wildcard_edges", {})
            ),
            project_root=str(self._project_root),
            workspace_inventory=workspace_inventory,
            browser_entry_points=getattr(self, "_browser_script_entry_files", ()),
            source_read_edges=getattr(self, "_ts_source_read_edges", {}),
            evidence_roots=True,
            framework_entry_points=getattr(self, "_ts_framework_entry_points", ()),
        )

    def _find_unused_ts_exports(self, files, exclude_folders, workspace_inventory=None):
        if not hasattr(self, "_ts_demoted_exports"):
            return []
        return find_unused_ts_exports(
            self._ts_demoted_exports,
            getattr(self, "_ts_wildcard_edges", {}),
            files=files,
            exclude_folders=exclude_folders,
            project_root=str(self._project_root),
            workspace_inventory=workspace_inventory,
        )

    def _find_ts_export_hygiene(
        self, files, exclude_folders, workspace_inventory=None, analysis_errors=()
    ):
        """Unused re-exports and types, duplicate exports, namespace members."""
        from skylos.visitors.languages.typescript.export_hygiene import (
            find_ts_export_hygiene,
        )

        report = find_ts_export_hygiene(
            files,
            getattr(self, "_ts_all_raw_imports", {}),
            project_root=str(self._project_root),
            resolver=getattr(self, "_ts_source_resolver", None),
            workspace_inventory=workspace_inventory,
            exclude_folders=exclude_folders,
            browser_entry_points=getattr(self, "_browser_script_entry_files", ()),
            analysis_errors=analysis_errors,
            framework_reexport_reads=getattr(self, "_ts_framework_reexport_reads", {}),
        )
        self._ts_export_surface = report["surface"]
        return report

    def _collect_explicit_called_by_counts(
        self, defn, key_for_caller
    ) -> Counter[str] | None:
        raw_counts = getattr(defn, "called_by_counts", None)
        if not isinstance(raw_counts, dict) or not raw_counts:
            return None
        counts: Counter[str] = Counter()
        for caller, count in raw_counts.items():
            ck = key_for_caller(caller, defn)
            if ck is not None and count > 0:
                counts[ck] += int(count)
        return counts

    def _resolved_callers_for_def(self, defn, key_for_caller) -> set[str]:
        return {
            ck
            for caller in (getattr(defn, "called_by", ()) or ())
            if (ck := key_for_caller(caller, defn)) is not None
        }

    def _file_ref_caller_counts(
        self,
        defn,
        file_callers: list[str],
        source_file: str,
        file_ref_count: int,
        get_ast_counts,
    ) -> dict[str, int]:
        ast_counts = (
            get_ast_counts(source_file) if _is_python_source_file(source_file) else None
        )
        if ast_counts is None:
            return {ck: 1 for ck in file_callers[:file_ref_count]}
        in_fn, outside_fn = ast_counts
        names = {defn.simple_name}
        outside_count = sum(outside_fn[n] for n in names)
        known_ast = {ck: sum(in_fn[n][ck] for n in names) for ck in file_callers}
        return _distribute_file_ref_counts(known_ast, file_ref_count, outside_count)

    def _definition_caller_counts(
        self,
        defn,
        resolved_callers: set[str],
        per_file: Counter[str] | None,
        resolved_filename,
        get_ast_counts,
    ) -> Counter[str]:
        counts: Counter[str] = Counter()
        if not per_file:
            for ck in resolved_callers:
                counts[ck] += 1
            return counts
        callers_by_rfile: dict[str, list[str]] = defaultdict(list)
        for ck in resolved_callers:
            cdefn = self.defs.get(ck)
            if cdefn is not None:
                callers_by_rfile[resolved_filename(cdefn.filename)].append(ck)
        for source_file, file_ref_count in per_file.items():
            rfile = resolved_filename(source_file)
            file_callers = callers_by_rfile.get(rfile)
            if not file_callers:
                continue
            distributed = self._file_ref_caller_counts(
                defn,
                file_callers,
                source_file,
                file_ref_count,
                get_ast_counts,
            )
            counts.update(distributed)
        return counts

    def _compute_caller_ref_counts(
        self,
        key_for_caller,
        resolved_filename,
    ) -> dict[str, Counter[str]]:
        refs_from_file = getattr(self, "_refs_from_file", None) or {}
        func_by_file: dict[str, dict[tuple[int, str], str]] = defaultdict(dict)
        for key, defn in self.defs.items():
            if defn.type in ("function", "method") and _is_python_source_file(
                defn.filename
            ):
                func_by_file[resolved_filename(defn.filename)][
                    (defn.line, defn.simple_name)
                ] = key
        ast_cache: dict[str, tuple[dict[str, Counter[str]], Counter[str]] | None] = {}

        def _get_ast_counts(file_str: str):
            rfile = resolved_filename(file_str)
            if rfile not in ast_cache:
                ast_cache[rfile] = _python_ast_name_counts(
                    Path(rfile), func_by_file.get(rfile, {})
                )
            return ast_cache[rfile]

        caller_ref_counts: dict[str, Counter[str]] = defaultdict(Counter)
        for key, defn in self.defs.items():
            explicit = self._collect_explicit_called_by_counts(defn, key_for_caller)
            if explicit is not None:
                caller_ref_counts[key].update(explicit)
                continue
            resolved_callers = self._resolved_callers_for_def(defn, key_for_caller)
            if not resolved_callers:
                continue
            caller_ref_counts[key] = self._definition_caller_counts(
                defn,
                resolved_callers,
                refs_from_file.get(id(defn)),
                resolved_filename,
                _get_ast_counts,
            )
        return caller_ref_counts

    def _make_key_for_caller(
        self, defs_by_name, defs_by_name_file, resolved_filename
    ):
        def key_for_caller(caller: str, callee_defn) -> str | None:
            if caller in self.defs and len(defs_by_name.get(caller, ())) <= 1:
                return caller
            same_file = defs_by_name_file.get(
                (caller, resolved_filename(callee_defn.filename)), []
            )
            if len(same_file) == 1:
                return same_file[0]
            if caller in self.defs:
                return caller
            candidates = defs_by_name.get(caller, [])
            return candidates[0] if len(candidates) == 1 else None

        return key_for_caller

    def _make_owner_class_lookup(
        self, defs_by_name, class_key_by_name_file, resolved_filename
    ):
        def owner_class_key_for(caller: str, caller_key: str | None) -> str | None:
            if "." not in caller:
                return None
            owner = caller.rsplit(".", 1)[0]
            if caller_key is not None and caller_key in self.defs:
                found = class_key_by_name_file.get(
                    (owner, resolved_filename(self.defs[caller_key].filename))
                )
                if found is not None:
                    return found
            candidates = [
                k
                for k in defs_by_name.get(owner, ())
                if self.defs[k].type in ("class", "type")
            ]
            return candidates[0] if len(candidates) == 1 else None

        return owner_class_key_for

    def _build_transitive_lookup(self):
        defs_by_name_file = defaultdict(list)
        class_key_by_name_file = {}
        defs_by_name = defaultdict(list)
        resolved_filenames: dict[Path, str] = {}

        def resolved_filename(filename) -> str:
            path = Path(filename)
            if path not in resolved_filenames:
                resolved_filenames[path] = str(path.resolve())
            return resolved_filenames[path]

        for key, defn in self.defs.items():
            filename = resolved_filename(defn.filename)
            defs_by_name_file[(defn.name, filename)].append(key)
            defs_by_name[defn.name].append(key)
            if defn.type in ("class", "type"):
                class_key_by_name_file[(defn.name, filename)] = key

        return (
            resolved_filename,
            class_key_by_name_file,
            self._make_key_for_caller(
                defs_by_name, defs_by_name_file, resolved_filename
            ),
            self._make_owner_class_lookup(
                defs_by_name, class_key_by_name_file, resolved_filename
            ),
        )

    def _is_suppressed_peeling_caller(
        self, caller_key: str, caller_defn, owner_class_key_for
    ) -> bool:
        is_dunder = (
            caller_defn.type == "method"
            and caller_defn.simple_name in IMPLICIT_DUNDERS
        )
        if not is_dunder:
            return getattr(caller_defn, "confidence", 0) <= 0
        owner_key = owner_class_key_for(caller_defn.name, caller_key)
        owner_defn = self.defs.get(owner_key) if owner_key else None
        return owner_defn is None or getattr(owner_defn, "confidence", 0) <= 0

    def _is_dead_peeling_caller(
        self,
        caller_key: str,
        dead_nodes: set[str],
        dead_cls: set[str],
        owner_class_key_for,
        *,
        require_unsuppressed: bool = False,
    ) -> bool:
        caller_defn = self.defs.get(caller_key)
        if caller_defn is not None and (
            _is_protected_transitive_def(caller_defn)
            or _has_explicit_liveness_evidence(caller_defn)
        ):
            return False
        if (
            require_unsuppressed
            and caller_defn is not None
            and self._is_suppressed_peeling_caller(
                caller_key, caller_defn, owner_class_key_for
            )
        ):
            return False
        if caller_key in dead_nodes:
            return True
        if caller_defn is not None and caller_defn.type == "import":
            return caller_key in self._dead_read_imports
        return (
            caller_defn is not None
            and caller_defn.type == "method"
            and owner_class_key_for(caller_defn.name, caller_key) in dead_cls
        )

    def _peel_acyclic_dead(
        self,
        dead_set: set[str],
        dead_classes: set[str],
        killed: dict[str, int],
        caller_keys_by_def: dict[str, set[str]],
        accounted_totals: dict[str, int],
        owner_class_key_for,
        protected_defs: set[str],
    ) -> int:
        def is_dead_reader(key: str) -> bool:
            return self._is_dead_peeling_caller(
                key,
                dead_set,
                dead_classes,
                owner_class_key_for,
                require_unsuppressed=True,
            )

        iterations = 0
        changed = True
        while changed and iterations < 100:
            changed = False
            iterations += 1
            if self._import_chains is not None:
                self._dead_read_imports = self._import_chains.dead_imports(
                    caller_keys_by_def, accounted_totals, is_dead_reader
                )
            for key, defn in self.defs.items():
                if not self._can_peel_definition(
                    key,
                    defn,
                    dead_set,
                    dead_classes,
                    caller_keys_by_def,
                    accounted_totals,
                    owner_class_key_for,
                    protected_defs,
                ):
                    continue
                dead_set.add(key)
                killed[key] = defn.references
                defn.references = 0
                if defn.type in ("class", "type"):
                    dead_classes.add(key)
                if self._import_chains is not None:
                    dead_set |= self._import_chains.follow(
                        key, caller_keys_by_def, killed
                    )
                changed = True
        return iterations

    def _defs_with_unresolved_callers(self, key_for_caller) -> set[str]:
        protected: set[str] = set()
        for key, defn in self.defs.items():
            callers = set(getattr(defn, "called_by", ()) or ())
            raw_counts = getattr(defn, "called_by_counts", None)
            if isinstance(raw_counts, dict):
                callers.update(c for c, cnt in raw_counts.items() if cnt > 0)
            if any(key_for_caller(c, defn) is None for c in callers):
                protected.add(key)
        return protected

    def _peeling_caller_keys(
        self,
        caller_ref_counts: dict[str, Counter[str]],
        key_for_caller,
    ) -> dict[str, set[str]]:
        caller_keys: dict[str, set[str]] = {}
        for key, defn in self.defs.items():
            counts = caller_ref_counts.get(key)
            if not counts:
                continue
            keys = {ck for ck, cnt in counts.items() if cnt > 0}
            keys.update(self._resolved_callers_for_def(defn, key_for_caller))
            if keys:
                caller_keys[key] = keys
        return caller_keys

    def _is_peelable_candidate(
        self, key: str, defn, dead_set: set[str], protected_defs: set[str]
    ) -> bool:
        return (
            key not in dead_set
            and key not in protected_defs
            and defn.references > 0
            and _is_killable_transitive_def(defn, self.defs)
            and not _has_explicit_liveness_evidence(defn)
        )

    def _can_peel_definition(
        self,
        key: str,
        defn,
        dead_set: set[str],
        dead_classes: set[str],
        caller_keys_by_def: dict[str, set[str]],
        accounted_totals: dict[str, int],
        owner_class_key_for,
        protected_defs: set[str],
    ) -> bool:
        if not self._is_peelable_candidate(key, defn, dead_set, protected_defs):
            return False
        caller_keys = caller_keys_by_def.get(key)
        if not caller_keys or defn.references > accounted_totals[key]:
            return False
        require_unsuppressed = defn.type == "variable"
        return all(
            self._is_dead_peeling_caller(
                ck,
                dead_set,
                dead_classes,
                owner_class_key_for,
                require_unsuppressed=require_unsuppressed,
            )
            for ck in caller_keys
        )

    def _python_import_chains(
        self, files, threshold: int, owner_class_key_for, analysis_errors
    ) -> ImportChains | None:
        """Only a complete scan shows every reader of an import."""
        if (
            not files
            or _python_blocking_analysis_errors(analysis_errors)
            or getattr(getattr(self, "_generated_file_scope", None), "excluded", False)
            or not self._has_complete_python_reachability_scope()
        ):
            return None
        from skylos.analysis.external_bases import project_class_graph

        graph = project_class_graph(self)

        def class_lineage(key: str) -> tuple[list, bool]:
            owner = self.defs.get(owner_class_key_for(self.defs[key].name, key))
            if owner is None:
                return [], False
            ancestors, outside_bases = graph.ancestry(owner)
            return [owner, *ancestors], bool(outside_bases)

        followed = {
            key: original
            for key, original in self._import_to_original.items()
            if not _is_loaded_root(self.defs[key])
        }
        return ImportChains(
            self.defs,
            followed,
            files=files,
            root=Path(self._project_root),
            threshold=threshold,
            class_lineage=class_lineage,
        )

    def _add_called_by_forward_edges(
        self, forward_edges: dict[str, set[str]], key_for_caller
    ) -> None:
        for callee_key, defn in self.defs.items():
            for caller in getattr(defn, "called_by", ()) or ():
                ck = key_for_caller(caller, defn)
                if ck is not None:
                    forward_edges[ck].add(callee_key)

    def _build_cycle_forward_edges(
        self,
        caller_ref_counts: dict[str, Counter[str]],
        key_for_caller,
        import_to_original: dict[str, str],
    ) -> dict[str, set[str]]:
        forward_edges: dict[str, set[str]] = defaultdict(set)
        for callee_key, counts in caller_ref_counts.items():
            for caller_key, count in counts.items():
                if count > 0:
                    forward_edges[caller_key].add(callee_key)
        self._add_called_by_forward_edges(forward_edges, key_for_caller)
        for imp_key, orig_key in import_to_original.items():
            if imp_key in self.defs and orig_key in self.defs:
                forward_edges[imp_key].add(orig_key)
        return forward_edges

    def _is_python_cycle_root(self, defn, accounted: int, dynamic_mods) -> bool:
        has_active_decorator = bool(
            getattr(defn, "decorators", None)
            and not getattr(defn, "_registration_decorator_inactive", False)
        )
        if (
            _is_protected_transitive_def(defn)
            or _has_explicit_liveness_evidence(defn)
            or has_active_decorator
            or defn.name.split(".", 1)[0] in dynamic_mods
        ):
            return True
        if defn.references > accounted:
            return True
        return defn.references > 0 and not _is_killable_transitive_def(defn, self.defs)

    def _gated_method_owner(self, key: str, defn, owner_class_key_for) -> str | None:
        if defn.type != "method":
            return None
        if _is_protected_transitive_def(defn) or _has_explicit_liveness_evidence(defn):
            return None
        return owner_class_key_for(defn.name, key)

    def _classify_cycle_root(
        self,
        key: str,
        defn,
        accounted: int,
        dynamic_mods,
        owner_class_key_for,
        protected_classes: set[str],
    ) -> tuple[bool, str | None]:
        if key in protected_classes:
            return True, None
        if not _is_python_source_file(defn.filename):
            return (defn.references > 0 or _is_protected_transitive_def(defn)), None
        owner_key = self._gated_method_owner(key, defn, owner_class_key_for)
        if owner_key is not None:
            return False, owner_key
        return self._is_python_cycle_root(defn, accounted, dynamic_mods), None

    def _collect_python_cycle_roots(
        self,
        dead_set: set[str],
        accounted_totals: dict[str, int],
        owner_class_key_for,
        protected_classes: set[str],
    ) -> tuple[set[str], dict[str, set[str]]]:
        dynamic_mods = getattr(self, "dynamic", ()) or ()
        live_roots: set[str] = set()
        gated_by_class: dict[str, set[str]] = defaultdict(set)
        for key, defn in self.defs.items():
            if key in dead_set:
                continue
            is_root, owner_key = self._classify_cycle_root(
                key,
                defn,
                accounted_totals[key],
                dynamic_mods,
                owner_class_key_for,
                protected_classes,
            )
            if owner_key is not None:
                gated_by_class[owner_key].add(key)
            elif is_root:
                live_roots.add(key)
        return live_roots, gated_by_class

    @staticmethod
    def _walk_cycle_reachability(
        live_roots: set[str],
        dead_set: set[str],
        forward_edges: dict[str, set[str]],
        gated_by_class: dict[str, set[str]],
    ) -> set[str]:
        reached: set[str] = set()
        stack = list(live_roots)
        while stack:
            current = stack.pop()
            if current in reached or current in dead_set:
                continue
            reached.add(current)
            stack.extend(forward_edges.get(current, frozenset()) - reached)
            stack.extend(gated_by_class.get(current, frozenset()) - reached)
        return reached

    def _is_killable_unreached_cycle_def(
        self, key: str, defn, reached: set[str], dead_set: set[str], accounted: int
    ) -> bool:
        return (
            key not in reached
            and key not in dead_set
            and defn.type not in ("variable", "import")
            and _is_python_source_file(defn.filename)
            and _is_killable_transitive_def(defn, self.defs)
            and 0 < defn.references <= accounted
        )

    def _kill_closed_world_python_cycles(
        self,
        dead_set: set[str],
        dead_classes: set[str],
        killed: dict[str, int],
        caller_ref_counts: dict[str, Counter[str]],
        accounted_totals: dict[str, int],
        owner_class_key_for,
        protected_classes: set[str],
        key_for_caller,
        import_to_original: dict[str, str],
    ) -> bool:
        forward_edges = self._build_cycle_forward_edges(
            caller_ref_counts, key_for_caller, import_to_original
        )
        live_roots, gated_by_class = self._collect_python_cycle_roots(
            dead_set, accounted_totals, owner_class_key_for, protected_classes
        )
        reached = self._walk_cycle_reachability(
            live_roots, dead_set, forward_edges, gated_by_class
        )
        killed_any = False
        for key, defn in self.defs.items():
            if key in protected_classes or not self._is_killable_unreached_cycle_def(
                key, defn, reached, dead_set, accounted_totals[key]
            ):
                continue
            dead_set.add(key)
            killed[key] = defn.references
            defn.references = 0
            if defn.type in ("class", "type"):
                dead_classes.add(key)
            killed_any = True
        return killed_any

    def _should_cap_attr_confidence(
        self,
        key: str,
        defn,
        dead_set: set[str],
        dead_classes: set[str],
        caller_ref_counts: dict[str, Counter[str]],
        owner_class_key_for,
    ) -> bool:
        attr_count = getattr(defn, "_attr_name_ref_count", 0)
        if (
            key in dead_set
            or defn.type not in ("function", "method")
            or defn.references == 0
            or defn.is_exported
            or not defn.called_by
            or attr_count <= 0
        ):
            return False
        dead_caller_refs = sum(
            cnt
            for ck, cnt in caller_ref_counts.get(key, {}).items()
            if self._is_dead_peeling_caller(
                ck, dead_set, dead_classes, owner_class_key_for
            )
        )
        return dead_caller_refs > 0 and defn.references - attr_count <= dead_caller_refs

    def _apply_attr_heuristic_confidence_cap(
        self,
        dead_set: set[str],
        dead_classes: set[str],
        caller_ref_counts: dict[str, Counter[str]],
        owner_class_key_for,
    ) -> None:
        for key, defn in self.defs.items():
            if not self._should_cap_attr_confidence(
                key, defn, dead_set, dead_classes, caller_ref_counts, owner_class_key_for
            ):
                continue
            why_reduced = getattr(defn, "why_confidence_reduced", None)
            if why_reduced is not None:
                why_reduced.append("survived_propagation_via_attr_heuristic")
            defn.confidence = min(defn.confidence, 40)

    def _collect_rust_and_go_forced_dead(
        self, analysis_errors
    ) -> tuple[dict[str, int], set[str]]:
        killed: dict[str, int] = {}
        forced_dead: set[str] = set()
        from skylos.visitors.languages.rust.reachability import (
            analyze_rust_reachability,
        )

        rust_report = analyze_rust_reachability(
            self.defs,
            getattr(self, "_project_root", None),
            getattr(self, "_analysis_scope", None),
            analysis_errors,
            project=getattr(self, "_rust_project", None),
        )
        self._rust_reachability_report = rust_report
        for key in rust_report.unreachable_keys:
            if key in rust_report.original_refs:
                killed[key] = rust_report.original_refs[key]
            self.defs[key].references = 0
            forced_dead.add(key)
        for key, defn in self.defs.items():
            if defn.go_proven_unused and not defn.is_exported:
                defn.references = 0
                forced_dead.add(key)
        return killed, forced_dead

    def _seed_forced_dead_sets(
        self, analysis_errors
    ) -> tuple[dict[str, int], set[str], set[str]]:
        killed, forced_dead = self._collect_rust_and_go_forced_dead(analysis_errors)
        dead_set = set(forced_dead)
        dead_classes = {
            k for k in forced_dead if self.defs[k].type in ("class", "type")
        }
        for key, defn in self.defs.items():
            if (
                key not in forced_dead
                and defn.references == 0
                and _is_killable_transitive_def(defn, self.defs)
            ):
                dead_set.add(key)
                if defn.type in ("class", "type"):
                    dead_classes.add(key)
        return killed, dead_set, dead_classes

    def _classes_with_live_members(self, owner_class_for) -> set[str]:
        protected: set[str] = set()
        for key, defn in self.defs.items():
            if defn.type != "method":
                continue
            if _is_protected_transitive_def(defn) or _has_explicit_liveness_evidence(
                defn
            ):
                owner_key = owner_class_for(defn.name, key)
                if owner_key is not None:
                    protected.add(owner_key)
        return protected

    def _propagate_transitive_dead(
        self, analysis_errors=(), *, files=(), threshold: int = 60
    ):
        resolved_filename, class_keys, key_for_caller, owner_class_for = (
            self._build_transitive_lookup()
        )
        import_to_original = getattr(self, "_import_to_original", None) or {}
        self._dead_read_imports: set[str] = set()
        self._import_chains = self._python_import_chains(
            files, threshold, owner_class_for, analysis_errors
        )
        caller_ref_counts = self._compute_caller_ref_counts(
            key_for_caller, resolved_filename
        )
        peel_ref_counts = with_import_callers(
            caller_ref_counts,
            self.defs,
            getattr(self, "_refs_through_import", None) or {},
            getattr(self, "_refs_from_file", None) or {},
        )
        killed, dead_set, dead_classes = self._seed_forced_dead_sets(analysis_errors)
        protected_defs = self._classes_with_live_members(
            owner_class_for
        ) | self._defs_with_unresolved_callers(key_for_caller)
        caller_keys = self._peeling_caller_keys(peel_ref_counts, key_for_caller)
        accounted = {k: sum(peel_ref_counts.get(k, {}).values()) for k in self.defs}
        peel_args = (
            dead_set,
            dead_classes,
            killed,
            caller_keys,
            accounted,
            owner_class_for,
            protected_defs,
        )
        iterations = self._peel_acyclic_dead(*peel_args)
        if (
            not _python_blocking_analysis_errors(analysis_errors)
            and self._has_complete_python_reachability_scope()
        ):
            cycle_args = (
                dead_set,
                dead_classes,
                killed,
                caller_ref_counts,
                {k: sum(caller_ref_counts.get(k, {}).values()) for k in self.defs},
                owner_class_for,
                protected_defs,
                key_for_caller,
                import_to_original,
            )
            if self._kill_closed_world_python_cycles(*cycle_args):
                iterations += self._peel_acyclic_dead(*peel_args)

        if self._import_chains is not None:
            self._import_chains.unused_bindings(
                caller_keys,
                accounted,
                getattr(self, "_refs_from_file", {}),
                killed,
                protected_defs,
            )
        self._transitive_dead_kills = killed
        self._transitive_dead_caller_key = key_for_caller
        self._transitive_dead_class_keys = class_keys
        self._transitive_dead_filename = resolved_filename
        self._transitive_dead_owner_class = owner_class_for
        logger.info(
            f"Transitive dead code propagation: {iterations} iterations, "
            f"{len(dead_set)} total dead definitions"
        )
        self._apply_attr_heuristic_confidence_cap(
            dead_set, dead_classes, caller_ref_counts, owner_class_for
        )

    def _restore_live_import_originals(
        self, import_to_original: dict[str, str], killed: dict[str, int], is_live
    ) -> int:
        restored = 0
        for imp_key, orig_key in import_to_original.items():
            if not is_live(imp_key):
                continue
            orig_defn = self.defs.get(orig_key)
            if (
                orig_defn is not None
                and orig_defn.references == 0
                and not orig_defn.is_exported
            ):
                original = killed.pop(orig_key, 1)
                orig_defn.references = max(original, 1)
                restored += 1
        return restored

    def _restore_live_caller_step(
        self, killed: dict[str, int], is_live_caller
    ) -> tuple[int, bool]:
        restored = 0
        changed = False
        for key, original in list(killed.items()):
            defn = self.defs.get(key)
            if defn is None or defn.references > 0:
                killed.pop(key, None)
                changed = True
                continue
            if any(is_live_caller(c, defn) for c in defn.called_by):
                killed.pop(key, None)
                defn.references = max(original, 1)
                restored += 1
                changed = True
        return restored, changed

    def _may_run(self, key: str, is_live) -> bool:
        return is_live(key) or _is_withheld_python_method(self.defs.get(key))

    def _restore_transitive_dead_callees(self) -> int:
        """Undo transitive deadness whose caller was later found to be used."""
        killed = getattr(self, "_transitive_dead_kills", None) or {}
        import_to_original = getattr(self, "_import_to_original", None) or {}
        key_for_caller = getattr(self, "_transitive_dead_caller_key", None)
        if key_for_caller is None or (not killed and not import_to_original):
            return 0
        owner_class_for = getattr(self, "_transitive_dead_owner_class", None)

        def is_live(key):
            defn = self.defs.get(key)
            return (
                defn is not None
                and key not in killed
                and (defn.references > 0 or bool(defn.is_exported))
            )

        def is_live_caller(caller, callee_defn):
            caller_key = key_for_caller(caller, callee_defn)
            if caller_key is None or not self._may_run(caller_key, is_live):
                return False
            owner_key = owner_class_for(caller, caller_key) if owner_class_for else None
            return owner_key is None or is_live(owner_key)

        chains = getattr(self, "_import_chains", None)
        restored = 0
        changed = True
        while changed:
            imp_restored = self._restore_live_import_originals(
                import_to_original, killed, is_live
            )
            step_restored, step_changed = self._restore_live_caller_step(
                killed, is_live_caller
            )
            kept_imports = restore_imports_of_live(
                import_to_original,
                self.defs,
                killed,
                is_live,
                chains.binding_only if chains else frozenset(),
            )
            restored += imp_restored + step_restored + kept_imports
            changed = bool(imp_restored or kept_imports) or step_changed
        drop_stale_reasons(import_to_original, self.defs)
        return restored

    def _collect_dead_grep_callees(self, keys) -> dict[tuple[Path, int, str], str]:
        dead_callees: dict[tuple[Path, int, str], str] = {}
        for key in keys:
            defn = self.defs.get(key)
            if (
                defn is None
                or defn.references != 0
                or defn.is_exported
                or not _is_python_source_file(defn.filename)
                or _has_multiple_function_sites(defn)
            ):
                continue
            dead_callees[(Path(defn.filename).resolve(), defn.line, defn.simple_name)] = key
        return dead_callees

    @staticmethod
    def _is_dead_python_import_def(imp_defn) -> bool:
        return (
            imp_defn is not None
            and imp_defn.references == 0
            and not imp_defn.is_exported
            and not imp_defn.in_init
            and imp_defn.confidence > 0
            and not getattr(imp_defn, "conditional_import", False)
            and not getattr(imp_defn, "unread_type_checking_import", False)
            and not _is_loaded_root(imp_defn)
            and _is_python_source_file(imp_defn.filename)
        )

    def _is_dead_killed_import_pair(self, imp_defn, orig_defn) -> bool:
        return (
            self._is_dead_python_import_def(imp_defn)
            and orig_defn is not None
            and orig_defn.references == 0
            and not orig_defn.is_exported
            and _is_python_source_file(orig_defn.filename)
        )

    def _collect_dead_import_lines(
        self,
        killed: dict[str, int],
        import_to_original: dict[str, str],
        dead_callees: dict[tuple[Path, int, str], str],
        get_tree,
    ) -> dict[str, dict[Path, list[tuple[int, int]]]]:
        dead_binding_lines: dict[str, dict[Path, list[tuple[int, int]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for imp_key, orig_key in import_to_original.items():
            if imp_key not in killed and orig_key not in killed:
                continue
            imp_defn = self.defs.get(imp_key)
            orig_defn = self.defs.get(orig_key)
            if not self._is_dead_killed_import_pair(imp_defn, orig_defn):
                continue
            orig_path = Path(orig_defn.filename).resolve()
            dead_callees[(orig_path, orig_defn.line, orig_defn.simple_name)] = orig_key
            imp_path = Path(imp_defn.filename).resolve()
            span = self._import_alias_span(
                get_tree(imp_path), imp_defn.line, _definition_binding_name(imp_defn)
            )
            dead_binding_lines[orig_key][imp_path].append(span)
        return dead_binding_lines

    @staticmethod
    def _is_live_nonlocal_python_def(defn) -> bool:
        if (
            not _is_python_source_file(defn.filename)
            or defn.type == "parameter"
            or getattr(defn, "python_local_owner", None) is not None
            or getattr(defn, "import_scope", None) is not None
        ):
            return False
        return (
            defn.references > 0
            or defn.confidence <= 0
            or _is_protected_transitive_def(defn)
        )

    def _collect_live_nonlocal_def_lines(self) -> dict[Path, set[int]]:
        from skylos.deadcode.folder_role_bindings import function_local_owner

        live_lines: dict[Path, set[int]] = defaultdict(set)
        for defn in self.defs.values():
            if defn.type == "variable":
                owner = function_local_owner(defn, self.defs)
                if (
                    owner is not None
                    and owner.type == "function"
                    and owner.filename == defn.filename
                    and not owner.decorators
                    and not owner.dynamic_signals
                    and not owner.framework_signals
                ):
                    continue
            if self._is_live_nonlocal_python_def(defn):
                live_lines[Path(defn.filename).resolve()].add(defn.line)
        return live_lines

    def _owner_class_is_dead_python(self, key: str, defn, owner_class_for) -> bool:
        if defn.type != "method" or owner_class_for is None:
            return False
        owner_key = owner_class_for(defn.name, key)
        owner = self.defs.get(owner_key) if owner_key else None
        return (
            owner is not None
            and owner.references == 0
            and not owner.is_exported
            and owner.confidence > 0
            and not _is_loaded_root(owner)
            and not _has_explicit_liveness_evidence(owner)
        )

    def _is_dead_unsuppressed_python_caller(
        self, key: str, defn, owner_class_for=None
    ) -> bool:
        if (
            defn.type not in ("function", "method")
            or _has_multiple_function_sites(defn)
            or not _is_python_source_file(defn.filename)
            or defn.is_exported
            or _is_loaded_root(defn)
            or _is_dispatched_override(defn)
            or _has_explicit_liveness_evidence(defn)
        ):
            return False
        if defn.references == 0 and defn.confidence > 0:
            return True
        return self._owner_class_is_dead_python(key, defn, owner_class_for)

    def _lookup_func_node(self, defn, path: Path, func_nodes_by_file, get_tree):
        node = getattr(defn, "node", None)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
        if path not in func_nodes_by_file:
            tree = get_tree(path)
            func_nodes_by_file[path] = (
                {
                    (n.lineno, n.name): n
                    for n in ast.walk(tree)
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                }
                if tree is not None
                else {}
            )
        return func_nodes_by_file[path].get((defn.line, defn.simple_name))

    def _collect_dead_caller_spans(
        self, live_def_lines: dict[Path, set[int]], get_tree, binding_lines
    ) -> dict[Path, list[tuple[int, int]]]:
        func_nodes_by_file: dict[Path, dict[tuple[int, str], ast.AST]] = {}
        dead_caller_spans: dict[Path, list[tuple[int, int]]] = defaultdict(list)
        owner_class_for = getattr(self, "_transitive_dead_owner_class", None)
        for key, defn in self.defs.items():
            if not self._is_dead_unsuppressed_python_caller(
                key, defn, owner_class_for
            ):
                continue
            path = Path(defn.filename).resolve()
            node = self._lookup_func_node(defn, path, func_nodes_by_file, get_tree)
            span = _function_body_span(node)
            if span is None:
                continue
            start, end = span
            if not any(start <= line <= end for line in live_def_lines.get(path, ())):
                dead_caller_spans[path].append(span)
            elif (chains := getattr(self, "_import_chains", None)) is not None:
                for target, line in chains.local_value_reads(defn, node):
                    binding_lines[target][path].append((line, line))
        return dead_caller_spans

    def _build_transitive_dead_grep_filter(self) -> _TransitiveDeadGrepFilter | None:
        project_root = getattr(self, "_project_root", None)
        if not project_root:
            return None
        root = Path(project_root).resolve()
        killed = getattr(self, "_transitive_dead_kills", None) or {}
        import_to_original = getattr(self, "_import_to_original", None) or {}
        reach_report = getattr(self, "_python_reachability_report", None)
        unreachable = getattr(reach_report, "unreachable_keys", ()) if reach_report else ()

        ast_trees: dict[Path, ast.Module | None] = {}

        def _get_tree(path: Path) -> ast.Module | None:
            if path not in ast_trees:
                try:
                    _src, tree = load_python_module(path, MODE_IGNORE)
                except Exception:
                    tree = None
                ast_trees[path] = tree
            return ast_trees[path]

        dead_callees = self._collect_dead_grep_callees((*killed, *unreachable))
        dead_binding_lines = self._collect_dead_import_lines(
            killed, import_to_original, dead_callees, _get_tree
        )
        if not dead_callees:
            return None
        live_def_lines = self._collect_live_nonlocal_def_lines()
        dead_caller_spans = self._collect_dead_caller_spans(
            live_def_lines, _get_tree, dead_binding_lines
        )
        if not dead_caller_spans and not dead_binding_lines:
            return None
        return _TransitiveDeadGrepFilter(
            root, dead_callees, dead_caller_spans, dead_binding_lines
        )

    @staticmethod
    def _matching_alias_span(
        node: ast.Import | ast.ImportFrom, line: int, binding_name: str
    ) -> tuple[int, int] | None:
        for alias in node.names:
            alias_name = alias.asname or alias.name.split(".", 1)[0]
            if alias_name == binding_name or alias.name == binding_name:
                a_start = getattr(alias, "lineno", None) or line
                a_end = getattr(alias, "end_lineno", None) or a_start
                return (a_start, a_end)
        return None

    @staticmethod
    def _import_alias_span(
        tree: ast.Module | None, line: int, binding_name: str
    ) -> tuple[int, int]:
        if tree is None:
            return (line, line)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
            if not (node.lineno <= line <= end_line):
                continue
            matched = Skylos._matching_alias_span(node, line, binding_name)
            if matched is not None:
                return matched
        return (line, line)

    def _class_declares_attr(self, defn, attr_name: str) -> bool:
        node = getattr(defn, "node", None)
        if not isinstance(node, ast.ClassDef):
            return False

        for item in node.body:
            targets = []
            if isinstance(item, ast.Assign):
                targets.extend(item.targets)
            elif isinstance(item, ast.AnnAssign):
                targets.append(item.target)
            else:
                continue

            for target in targets:
                if isinstance(target, ast.Name) and target.id == attr_name:
                    return True
        return False

    def _suppress_standalone_orm_models(self) -> None:
        concrete_by_file = defaultdict(list)
        for defn in self.defs.values():
            if defn.type != "class":
                continue
            if not self._class_declares_attr(defn, "__tablename__"):
                continue
            concrete_by_file[str(Path(defn.filename).resolve())].append(defn)

        for model_defs in concrete_by_file.values():
            has_live_model = any(
                defn.references > 0 or defn.is_exported for defn in model_defs
            )
            if has_live_model:
                continue

            for defn in model_defs:
                if defn.references == 0 and not defn.is_exported:
                    defn.confidence = 0
                    defn.skip_reason = "standalone ORM model module"

    def _has_complete_python_reachability_scope(self):
        # Negative reachability needs the whole selected project. File-only,
        # subdirectory, changed-file and failed scans retain their prior policy.
        scope = getattr(self, "_analysis_scope", {})
        if (
            scope.get("kind")
            not in {"repository_root", "repository_root_with_exclusions"}
            or scope.get("changed_files_only")
            or not set(scope.get("excluded_folders", ())).issubset(
                DEFAULT_EXCLUDE_FOLDERS
            )
        ):
            return False
        return Path(scope["scan_path"]).resolve() == Path(self._project_root).resolve()

    def _prepare_python_reachability(
        self, files, analysis_errors, *, module_names=None
    ):
        self.__dict__.pop("_python_reachability_report", None)
        if _python_blocking_analysis_errors(analysis_errors):
            return
        try:
            if not self._has_complete_python_reachability_scope():
                return
            from skylos.deadcode.reachability import analyze_python_reachability

            liveness = getattr(self, "_dead_code_liveness_report", None)
            report = analyze_python_reachability(
                self.defs,
                files,
                self._project_root,
                module_names=module_names,
                display_sites={
                    hook.display_site
                    for hook, _ in getattr(liveness, "ipython_hooks", ())
                    if hook.display_site is not None
                },
                ignored_load_sites=getattr(
                    getattr(self, "_fastapi_liveness_report", None),
                    "registration_argument_sites",
                    (),
                ),
            )
            if not report.complete:
                return
            generated = getattr(self, "_generated_file_scope", None)
            if not (generated and generated.excluded) and not any(
                Path(file).suffix.lower() == ".pyw" for file in files
            ):
                report.identify_data_spellings()
        except Exception:
            logger.debug("Python reachability unavailable", exc_info=True)
            return
        self._python_reachability_report = report
        self._apply_python_reachability(report)

    def _retain_reachability_uncertainty(self, report):
        unnamed = report.unnamed_receiver_methods()
        unnamed.update(report.literal_data_sites.keys() - report.name_exposed_keys)
        for key in report.protected_keys:
            defn = self.defs.get(key)
            if defn is not None and key not in unnamed:
                # Possible dynamic dispatch is retention evidence, not proof
                # that this callable has an actual reachable invocation.
                defn.references = max(1, defn.references)
                defn.heuristic_refs.pop("dynamic_pattern", None)
                defn.heuristic_refs["unresolved_receiver"] = 1.0
        for key in report.protected_callback_keys - unnamed:
            defn = self.defs.get(key)
            if defn is not None and defn.references <= 0:
                defn.references = 1
                defn.heuristic_refs["unresolved_callback"] = 1.0

    def _apply_python_reachability(self, report):
        self._retain_reachability_uncertainty(report)
        from skylos.deadcode.closed_type_registries import apply_closed_registry_proof
        apply_closed_registry_proof(
            self.defs, getattr(report, "_closed_type_registry_unused", ())
        )
        for key in report.proven_reachable_keys:
            defn = self.defs.get(key)
            if defn is not None and defn.references <= 0:
                defn.references = 1
                defn.heuristic_refs["reachable_from_root"] = 1.0
        for key in report.unreachable_keys:
            defn = self.defs.get(key)
            if defn is None:
                continue
            attribute_hints = max(0, getattr(defn, "_attr_name_ref_count", 0))
            has_references = defn.references > attribute_hints or bool(defn.called_by)
            defn.references = 0
            # A compatibility name-pattern hint cannot override a complete
            # source graph that proved this callable has no reachable use.
            defn.heuristic_refs.pop("dynamic_pattern", None)
            if not has_references:
                continue
            defn.heuristic_refs["unreachable_group"] = 1.0
            reason = report.reasons[key]
            if reason not in defn.why_unused:
                defn.why_unused.append(reason)
        self._mark_dynamic_lookup_candidates(report)

    def _mark_dynamic_lookup_candidates(self, report):
        for key in report.dynamic_lookup_keys:
            defn = self.defs.get(key)
            if defn is not None and "dynamic_lookup" not in defn.confidence_factors:
                defn.confidence_factors.append("dynamic_lookup")

    def _refresh_after_rescue(self):
        self._restore_transitive_dead_callees()
        self._refresh_python_reachability()
        self._restore_transitive_dead_callees()

    def _refresh_python_reachability(self):
        report = getattr(self, "_python_reachability_report", None)
        if report is None:
            return
        previously_unreachable = set(report.unreachable_keys)
        previous_reasons = dict(report.reasons)
        revived_roots = {
            key for key in previously_unreachable if self.defs[key].references > 0
        }
        report.refresh(self.defs, additional_roots=revived_roots)
        self._retain_reachability_uncertainty(report)
        from skylos.deadcode.closed_type_registries import apply_closed_registry_proof
        apply_closed_registry_proof(
            self.defs, getattr(report, "_closed_type_registry_unused", ())
        )
        self._mark_dynamic_lookup_candidates(report)
        # An external callback or a later grep rescue may establish a real
        # caller. Its callees must be restored in this same scan.
        for key in previously_unreachable - report.unreachable_keys:
            defn = self.defs.get(key)
            if defn is None:
                continue
            defn.references = max(1, defn.references)
            defn.heuristic_refs.pop("unreachable_group", None)
            if key in report.proven_reachable_keys:
                defn.heuristic_refs["reachable_from_root"] = 1.0
            reason = previous_reasons.get(key)
            if reason in defn.why_unused:
                defn.why_unused.remove(reason)

    def _grep_verify(self, *, use_project_cache: bool = True, progress_callback=None):
        """Post-pass: use grep strategies to rescue false-positive dead code."""
        from skylos.core.grep_cache import GrepCache
        from skylos.core.grep_verify import grep_verify_findings
        from skylos.core.grep_verify_common import (
            grep_backend_name,
            grep_verification_scope,
        )

        self.__dict__.pop("_grep_verify_incomplete_candidates", None)
        report = getattr(self, "_grep_verify_report", None)
        if not isinstance(report, dict):
            report = {
                "enabled": True,
                "rescued_count": 0,
                "project_cache_enabled": bool(use_project_cache),
            }
            self._grep_verify_report = report
        for key in (
            "complete",
            "status",
            "candidate_count",
            "candidate_file_count",
            "time_budget_seconds",
            "incomplete_reason",
        ):
            report.pop(key, None)

        receiver_evidence = getattr(self, "_attribute_receiver_evidence", None)
        reachability = getattr(self, "_python_reachability_report", None)
        candidates, candidate_defs = _collect_grep_verify_candidates(
            self.defs,
            getattr(self, "_dead_code_scope_keys", None),
            getattr(receiver_evidence, "rules_out", None),
            getattr(receiver_evidence, "bare_reads_stay_local", None),
            getattr(receiver_evidence, "private_method_stays_in_project", None),
            getattr(reachability, "closed_module_function", None),
        )
        if not candidates:
            return 0

        project_root = str(getattr(self, "_project_root", ""))
        if not project_root:
            return 0

        grep_root = find_git_root(project_root) or Path(project_root)
        report["backend"] = grep_backend_name(project_root)
        grep_cache = GrepCache()
        if use_project_cache:
            grep_cache.load(grep_root)
        try:
            grep_budget = float(os.getenv("SKYLOS_GREP_BUDGET", "120"))
            report_filter = getattr(self, "_python_reachability_report", None)
            rust_filter = getattr(self, "_rust_reachability_report", None)
            transitive_filter = self._build_transitive_dead_grep_filter()
            evidence_filters = [
                value
                for value in (report_filter, rust_filter, transitive_filter)
                if value is not None
            ]

            def filter_evidence(finding, results):
                for value in evidence_filters:
                    results = value.filter_grep_results(finding, results)
                return results

            filter_kwargs = (
                {"evidence_filter": filter_evidence} if evidence_filters else {}
            )
            with grep_verification_scope(
                project_root,
                getattr(self, "_analysis_scope", {}).get("excluded_folders"),
            ):
                verdicts = grep_verify_findings(
                    candidates,
                    project_root,
                    cache=grep_cache,
                    time_budget=grep_budget,
                    progress_callback=progress_callback,
                    **filter_kwargs,
                )
            start_phase(progress_callback, "applying verification results")
        finally:
            if use_project_cache:
                grep_cache.save(grep_root)

        if not getattr(verdicts, "complete", True):
            # Keep what was verified: rescued candidates stay rescued and
            # verified-dead ones are reported. Only candidates grep never
            # reached are withheld, as abstentions.
            from skylos.core.grep_verify import _finding_verdict_key

            verified_keys = getattr(verdicts, "verified_keys", frozenset())
            unverified = tuple(
                candidate
                for candidate in candidates
                if _finding_verdict_key(candidate) not in verified_keys
            )
            self._grep_verify_incomplete_candidates = unverified
            candidate_file_count = len(
                {
                    str(candidate.get("file"))
                    for candidate in unverified
                    if candidate.get("file")
                }
            )
            report.update(
                {
                    "complete": False,
                    "status": "incomplete",
                    "candidate_count": len(candidates),
                    "verified_candidate_count": len(candidates) - len(unverified),
                    "unverified_candidate_count": len(unverified),
                    "candidate_file_count": candidate_file_count,
                    "time_budget_seconds": grep_budget,
                    "incomplete_reason": getattr(
                        verdicts,
                        "incomplete_reason",
                        "verification_incomplete",
                    ),
                }
            )
            rescued = _apply_grep_verify_verdicts(
                candidate_defs,
                {
                    key: verdict
                    for key, verdict in verdicts.items()
                    if key in verified_keys
                },
            )
            self._refresh_after_rescue()
            return rescued

        rescued = _apply_grep_verify_verdicts(candidate_defs, verdicts)
        self._refresh_after_rescue()

        if rescued:
            logger.info(f"Grep verify: rescued {rescued} findings from dead code")
        return rescued

    def _apply_dead_code_liveness(self, files, progress_callback=None):
        try:
            from skylos.deadcode.liveness import apply_dead_code_liveness

            report = apply_dead_code_liveness(
                self.defs,
                self.refs,
                getattr(self, "_project_root", Path(".")),
                files,
                exclude_folders=getattr(self, "_analysis_scope", {}).get(
                    "excluded_folders"
                ),
                module_names=getattr(self, "_module_names_by_file", None),
                module_root=getattr(self, "_module_root_path", None),
                django_converter_classes=getattr(
                    self, "_global_django_path_converter_classes", None
                ),
                progress_callback=progress_callback,
            )
            self._dead_code_liveness_report = report
            if report.rescued:
                logger.info(
                    "Dead-code liveness rescued %d definitions",
                    len(report.rescued),
                )
        except Exception:
            self._dead_code_liveness_report = None
            if os.getenv("SKYLOS_DEBUG"):
                logger.error(traceback.format_exc())

    def _restore_protocol_reads(self, reached: set[int]) -> None:
        """Restore data reads removed before their protocol callback became live."""
        killed = self._transitive_dead_kills
        key_for_caller = self._transitive_dead_caller_key
        for key in list(killed):
            defn = self.defs.get(key)
            if defn is None or defn.type != "variable" or defn.references:
                continue
            if not _is_python_source_file(defn.filename):
                continue
            counts = self._collect_explicit_called_by_counts(defn, key_for_caller)
            readers = (
                counts.keys()
                if counts is not None
                else self._resolved_callers_for_def(defn, key_for_caller)
            )
            if any(id(self.defs[reader]) in reached for reader in readers):
                defn.references = killed.pop(key)

    def _apply_external_protocol_liveness(self, files):
        report = getattr(self, "_dead_code_liveness_report", None)
        if report is None:
            return
        try:
            from skylos.deadcode.liveness import apply_external_protocol_liveness

            reached = apply_external_protocol_liveness(
                self.defs, self._project_root, files, report
            )
            if reached:
                self._restore_protocol_reads(reached)
        except Exception:
            if os.getenv("SKYLOS_DEBUG"):
                logger.error(traceback.format_exc())

    def _collect_ts_dynamic_computed_call_files(self) -> None:
        from skylos.visitors.languages.typescript.ts_computed_call_targets import (
            partition_ts_dynamic_call_refs,
        )

        self.refs, dynamic_call_files, dynamic_call_targets = (
            partition_ts_dynamic_call_refs(self.refs)
        )
        self._ts_dynamic_computed_call_files = dynamic_call_files
        self._ts_dynamic_computed_call_targets = dynamic_call_targets

    @pin_html_index_snapshot()
    def _mark_refs(self, progress_callback=None, *, scan_root=None):
        self._collect_ts_dynamic_computed_call_files()
        import_to_original = {}
        file_families = {}
        family_candidates = {}
        ts_module_scope_cache: dict[str, bool] = {}

        def _is_ts_module_file(filename) -> bool:
            key = str(filename)
            cached = ts_module_scope_cache.get(key)
            if cached is None:
                cached = is_ts_js_module_file(key)
                ts_module_scope_cache[key] = cached
            return cached

        def _ts_cross_file_ref_visible(defn, source_file) -> bool:
            if str(defn.filename) == str(source_file):
                return True
            if getattr(defn, "is_private_member", False) or defn.simple_name.startswith("#"):
                return False
            if defn.type == "method":
                return True
            return not _is_ts_module_file(defn.filename)

        def _source_family(filename):
            if not isinstance(filename, (str, Path)):
                return None
            file_name = str(filename)
            if file_name not in file_families:
                file_families[file_name] = _reference_language_family(file_name)
            return file_families[file_name]

        def _compatible_family(definition, ref_family):
            definition_family = _source_family(definition.filename)
            # Legacy callers can supply references without source filenames.
            return (
                ref_family is None
                or definition_family is None
                or definition_family == ref_family
            )

        def _candidates_in_family(definitions, ref_family):
            if ref_family is None or not definitions:
                return definitions
            cache_key = (id(definitions), ref_family)
            if cache_key not in family_candidates:
                filtered = [
                    definition
                    for definition in definitions
                    if _compatible_family(definition, ref_family)
                ]
                # Retain the source bucket so its id cannot be reused. Filtering
                # preserves the sorted order required by _qualified_candidates.
                family_candidates[cache_key] = (definitions, filtered)
            return family_candidates[cache_key][1]

        non_import_defs = {k: v for k, v in self.defs.items() if v.type != "import"}
        receiver_evidence = AttributeReceiverEvidence(
            getattr(self, "_attribute_receiver_facts", None) or ReceiverFacts(),
            self.defs,
            getattr(self, "_module_names_by_file", None),
        )
        self._attribute_receiver_evidence = receiver_evidence

        type_def_lookup = defaultdict(list)
        for k, d in non_import_defs.items():
            if d.type in ("method", "variable") and "." in d.name:
                parts = d.name.rsplit(".", 1)
                type_def_lookup[parts[0]].append((parts[1], d))
                simple_owner = parts[0].split(".")[-1]
                if simple_owner != parts[0]:
                    type_def_lookup[simple_owner].append((parts[1], d))

        simple_to_keys = defaultdict(list)
        for k, d in non_import_defs.items():
            simple_to_keys[d.simple_name].append(k)

        import_by_simple = defaultdict(list)
        for k, d in self.defs.items():
            if d.type == "import":
                import_by_simple[d.simple_name].append(k)

        same_name_groups = SameNameGroups(
            self.defs, _reference_language_family, scan_root=scan_root
        )
        from skylos.deadcode.typescript_definitions import SameFileDefinitions

        ts_same_file_definitions = SameFileDefinitions(self.defs)

        def _resolve_import_target(import_def_key: str, import_def_obj) -> str | None:
            target_fqn = import_def_obj.name
            if not target_fqn:
                return None

            ref_family = _source_family(import_def_obj.filename)
            if target_fqn in non_import_defs and _compatible_family(
                non_import_defs[target_fqn], ref_family
            ):
                return target_fqn

            for prefix in self._module_alias_prefix_values:
                if target_fqn.startswith(prefix + "."):
                    stripped_target = target_fqn[len(prefix) + 1 :]
                    if stripped_target in non_import_defs and _compatible_family(
                        non_import_defs[stripped_target], ref_family
                    ):
                        return stripped_target

            simple = target_fqn.split(".")[-1]
            if "." not in target_fqn:
                return None
            cands = [
                key
                for key in simple_to_keys.get(simple, [])
                if _compatible_family(non_import_defs[key], ref_family)
                and "." in non_import_defs[key].name
                and (
                    non_import_defs[key].name.endswith(f".{target_fqn}")
                    or target_fqn.endswith(f".{non_import_defs[key].name}")
                )
            ]
            if len(cands) == 1:
                return cands[0]

            return None

        import_obj_to_original: dict[int, str] = {}
        for def_key, def_obj in self.defs.items():
            if def_obj.type != "import":
                continue
            resolved = _resolve_import_target(def_key, def_obj)
            if resolved and resolved != def_key:
                import_to_original[def_key] = resolved
                import_obj_to_original[id(def_obj)] = resolved
                if def_obj.is_exported:
                    self.defs[resolved].references += 1
        self._import_to_original = import_to_original
        refs_from_file: dict[int, Counter[str]] = defaultdict(Counter)
        self._refs_from_file = refs_from_file
        refs_through_import: dict[str, Counter[str]] = defaultdict(Counter)
        self._refs_through_import = refs_through_import

        def _credit_ref(defn_obj, source_file) -> None:
            defn_obj.references += 1
            if source_file:
                refs_from_file[id(defn_obj)][str(source_file)] += 1

        def _credit_import_original(import_key, source_file) -> None:
            original = import_to_original.get(import_key)
            if original in self.defs:
                _credit_ref(self.defs[original], source_file)
                refs_through_import[original][import_key] += 1

        simple_name_lookup = defaultdict(list)
        non_import_by_simple = defaultdict(list)
        non_import_by_file_and_simple = defaultdict(list)
        for definition in self.defs.values():
            if definition.is_private_member and definition.type in ("variable", "method"):
                continue
            simple_name_lookup[definition.simple_name].append(definition)
            if definition.type != "import":
                non_import_by_simple[definition.simple_name].append(definition)
                non_import_by_file_and_simple[
                    (str(definition.filename), definition.simple_name)
                ].append(definition)

        for definitions in non_import_by_simple.values():
            definitions.sort(key=_definition_name)
        for definitions in non_import_by_file_and_simple.values():
            definitions.sort(key=_definition_name)

        _methods_by_file_and_name = defaultdict(list)
        for d in self.defs.values():
            if d.type == "method":
                _methods_by_file_and_name[(str(d.filename), d.simple_name)].append(d)

        reexported_import_bindings, reexported_import_aliases = (
            _python_import_bindings_by_module_attr(
                self.defs.values(),
                getattr(self, "_module_names_by_file", None),
                getattr(self, "_module_root_path", None) or scan_root,
                self._module_alias_prefix_values,
            )
        )

        csharp_by_name = defaultdict(list)
        csharp_by_simple = defaultdict(list)
        for definition in self.defs.values():
            if str(definition.filename).endswith(_CSHARP_SOURCE_EXTS):
                csharp_by_name[definition.name].append(definition)
                csharp_by_simple[definition.simple_name].append(definition)

        from skylos.deadcode.csharp_references import (
            CSharpReferenceIndex,
            _arity_matches as _csharp_arity_matches,
        )

        csharp_references = CSharpReferenceIndex(
            csharp_by_name,
            getattr(self, "_csharp_reference_context_by_file", {}),
        )

        def _matching_type_members(
            type_name: str, member_name: str, ref_file: str
        ) -> list:
            ref_family = _source_family(ref_file)
            matches = [
                member_def
                for candidate_member_name, member_def in type_def_lookup.get(
                    type_name, []
                )
                if candidate_member_name == member_name
                and _compatible_family(member_def, ref_family)
            ]
            if len(matches) <= 1:
                return matches

            same_file = [
                member_def
                for member_def in matches
                if str(member_def.filename) == str(ref_file)
            ]
            return same_file or matches

        def _csharp_matching_arity(definitions, arity):
            if arity is None:
                return definitions
            matches = []
            for definition in definitions:
                if definition.type != "method":
                    continue
                if _csharp_arity_matches(definition, arity):
                    matches.append(definition)
            return matches

        php_definitions = [
            definition
            for definition in self.defs.values()
            if _source_family(definition.filename) == "php"
        ]
        php_inheritance = PhpInheritance(php_definitions)
        php_spelled_targets = defaultdict(list)
        for definition in php_definitions:
            if definition.type in {"function", "class"}:
                php_spelled_targets[definition.name.casefold()].append(definition)
        ruby_defs = [
            definition
            for definition in self.defs.values()
            if _source_family(definition.filename) == "ruby"
        ]
        ruby_inheritance = RubyInheritance(
            ruby_defs,
            [ref for ref, ref_file in self.refs if _source_family(ref_file) == "ruby"]
            if ruby_defs
            else [],
        )
        java_defs = [
            definition
            for definition in self.defs.values()
            if _source_family(definition.filename) == "jvm"
        ]
        java_methods = JavaMethods(
            java_defs,
            [ref for ref, _file in self.refs if ref.startswith(JAVA_CALL_PREFIX)]
            if java_defs
            else [],
            same_name_groups,
        )
        for definition in php_inheritance.supplied_elsewhere(laravel_decides):
            if definition.references == 0:
                definition.references = 1
                definition.heuristic_refs["framework_root"] = 1.0

        tick_every = int(os.getenv("SKYLOS_MARKREFS_TICK", str(MARKREFS_TICK_DEFAULT)))
        rust_project = getattr(self, "_rust_project", None)
        dart_bound_files = getattr(self, "_dart_bound_files", ())
        ref_file_str_cache: dict[object, str] = {}
        ref_file_family_cache: dict[object, str | None] = {}
        module_names_by_file = getattr(self, "_module_names_by_file", None)
        reexport_script_prefixes = _build_reexport_script_prefixes(
            module_names_by_file, reexported_import_bindings
        )

        for ref, ref_file in counted_items(
            self.refs,
            progress_callback,
            "mark refs",
            len(self.refs),
            interval=max(1, tick_every),
        ):
            ref_file_str = ref_file_str_cache.get(ref_file)
            if ref_file_str is None:
                ref_file_str = str(ref_file)
                ref_file_str_cache[ref_file] = ref_file_str
                ref_file_family_cache[ref_file] = (
                    _source_family(ref_file_str)
                    if isinstance(ref_file, (str, Path))
                    else None
                )
            ref_family = ref_file_family_cache[ref_file]

            if ref_family == "dart" and ref_file_str in dart_bound_files:
                # The project binder has resolved this file's references in
                # its Dart library/import scope. Bare-name fallback would
                # incorrectly credit private members in unrelated libraries.
                continue

            if ref_family == "rust" and ref.startswith("@rust-import:"):
                from skylos.visitors.languages.rust.import_bindings import (
                    mark_import_reference,
                )

                mark_import_reference(self.defs, ref_file, ref)
                rust_import_key = f"{ref_file}:{ref}"
                if rust_import_key in import_to_original:
                    original = import_to_original[rust_import_key]
                    if original in self.defs:
                        self.defs[original].references += 1
                continue

            if ref_family != "python" and ref_file_str.endswith(_CSHARP_SOURCE_EXTS):
                if csharp_references.mark(ref, ref_file):
                    continue
                if ref.startswith("@type:"):
                    type_name = ref[len("@type:") :]
                    matches = [
                        definition
                        for definition in csharp_by_name.get(type_name, [])
                        if definition.type == "class"
                    ]
                    if not matches:
                        simple = type_name.rsplit(".", 1)[-1]
                        candidates = [
                            definition
                            for definition in csharp_by_simple.get(simple, [])
                            if definition.type == "class"
                        ]
                        if "." in type_name:
                            qualified = [
                                definition
                                for definition in candidates
                                if definition.name.endswith(f".{type_name}")
                            ]
                            if qualified:
                                candidates = qualified
                        same_file = [
                            definition
                            for definition in candidates
                            if str(definition.filename) == str(ref_file)
                        ]
                        matches = same_file or candidates
                    for definition in matches:
                        definition.references += 1
                    csharp_references.mark_owners(matches, ref, ref_file)
                    continue

                ref_name, separator, arity_text = ref.rpartition("#")
                arity = int(arity_text) if separator and arity_text.isdigit() else None
                if arity is None:
                    ref_name = ref

                matches = _csharp_matching_arity(
                    csharp_by_name.get(ref_name, []), arity
                )
                if not matches:
                    simple = ref_name.rsplit(".", 1)[-1]
                    candidates = _csharp_matching_arity(
                        csharp_by_simple.get(simple, []), arity
                    )
                    if "." in ref_name:
                        qualified = [
                            definition
                            for definition in candidates
                            if definition.name.endswith(f".{ref_name}")
                        ]
                        if qualified:
                            candidates = qualified
                    same_file = [
                        definition
                        for definition in candidates
                        if str(definition.filename) == str(ref_file)
                    ]
                    matches = same_file or candidates
                for definition in matches:
                    definition.references += 1
                csharp_references.mark_owners(matches, ref, ref_file)
                continue

            if ref.startswith(PHP_SPELLED_PREFIX):
                # A PHP string names a function or class exactly; it selects no
                # method, constant or property of the same spelling.
                spelled = ref[len(PHP_SPELLED_PREFIX) :].casefold()
                for definition in php_spelled_targets.get(spelled, ()):
                    definition.references += 1
                continue

            if ref.startswith(PHP_CLASS_PATTERN_PREFIX):
                pattern = php_class_pattern(ref)
                for definition in php_definitions:
                    if definition.type == "class" and pattern.fullmatch(
                        definition.name
                    ):
                        definition.references += 1
                continue

            if ref.startswith(JAVA_CALL_PREFIX):
                for definition in java_methods.called(ref, str(ref_file)):
                    definition.references += 1
                continue

            if ref.startswith(RUBY_LINEAGE_PREFIX):
                continue

            if ref.startswith((RUBY_SELF_CALL_PREFIX, RUBY_SUPER_PREFIX)):
                reached = (
                    ruby_inheritance.above(ref)
                    if ref.startswith(RUBY_SUPER_PREFIX)
                    else ruby_inheritance.called(ref)
                )
                for definition in reached:
                    # The file's own analysis already recorded these callers.
                    if not (
                        definition.called_by
                        and str(definition.filename) == str(ref_file)
                    ):
                        definition.references += 1
                continue

            if ref.startswith(PHP_OVERRIDE_PREFIX):
                member = ref[len(PHP_OVERRIDE_PREFIX) :]
                for definition in php_inheritance.overrides(member):
                    definition.references += 1
                continue

            if ref.startswith("~method."):
                # A proven shadow of a nonescaped TS namespace can dispatch to
                # object methods, but cannot read that module's free function.
                method_name = ref[len("~method.") :]
                for definition in _candidates_in_family(
                    simple_name_lookup.get(method_name, []), ref_family
                ):
                    if definition.type == "method":
                        definition.references += 1
                continue

            if ref.startswith("~."):
                # Property access (`x.foo`): dynamic dispatch can reach any
                # method of this name, so credit them all.
                ref = ref[2:]
                for d in _candidates_in_family(
                    simple_name_lookup.get(ref, []), ref_family
                ):
                    if d.type == "method":
                        d.references += 1
                continue

            reexport_credited_originals = set()
            if ref_family in {None, "python"} and reexported_import_bindings:
                reexport_ref = (
                    ref.split("::import::", 1)[1] if "::import::" in ref else ref
                )
                matched_reexports = _resolve_reexported_import_bindings(
                    reexport_ref,
                    ref_file,
                    reexported_import_bindings,
                    reexported_import_aliases,
                    module_names_by_file,
                    reexport_script_prefixes,
                )
                if matched_reexports:
                    for binding in matched_reexports:
                        if str(binding.filename) != ref_file_str:
                            _credit_ref(binding, ref_file)
                            original = import_obj_to_original.get(id(binding))
                            if original and original in self.defs:
                                _credit_ref(self.defs[original], ref_file)
                                reexport_credited_originals.add(original)

            if ref_family == "jvm" and ref_file_str.endswith(".java"):
                # Calls arrive as ``~java.``, so this is a class or a variable.
                same_name = simple_name_lookup.get(ref)
                if same_name and all(d.type == "method" for d in same_name):
                    continue

            file_key = f"{ref_file_str}:{ref}"
            if (
                reexport_credited_originals
                and file_key not in self.defs
                and ref not in self.defs
            ):
                continue
            group_targets = None
            if ref_family == "typescript" and not (
                file_key in self.defs and self.defs[file_key].type == "import"
            ):
                group_targets = ts_same_file_definitions.targets(ref_file, ref)
            if group_targets is None and same_name_groups and not (
                file_key in self.defs and self.defs[file_key].type == "import"
            ):
                group_targets = same_name_groups.targets(ref, ref_file, ref_family)
            if group_targets is not None:
                for definition in group_targets:
                    _credit_ref(definition, ref_file)
                continue

            if file_key in self.defs:
                definition = self.defs[file_key]
                # Preserve provider liveness independently of the guarded binding.
                if not getattr(definition, "unread_type_checking_import", False):
                    _credit_ref(definition, ref_file)
                _credit_import_original(file_key, ref_file)
                continue

            if ref in self.defs and _compatible_family(self.defs[ref], ref_family):
                if ref_family == "jvm" and str(self.defs[ref].filename) != str(
                    ref_file
                ):
                    for definition in non_import_by_file_and_simple.get(
                        (str(ref_file), ref), ()
                    ):
                        _credit_ref(definition, ref_file)
                if ref_family == "rust" and rust_project is not None:
                    # A crate root's `Config` owns the bare key `Config`, but
                    # crate B cannot name crate A's private items: also credit
                    # the definitions this file's own crate can see.
                    for definition in _rust_visible_same_name(
                        rust_project,
                        self.defs[ref],
                        ref,
                        ref_file,
                        non_import_by_file_and_simple,
                        non_import_by_simple,
                    ):
                        _credit_ref(definition, ref_file)
                _credit_ref(self.defs[ref], ref_file)
                _credit_import_original(ref, ref_file)
                continue

            if "." in ref:
                ref_mod, simple = ref.rsplit(".", 1)
            else:
                ref_mod, simple = "", ref
            candidates = _candidates_in_family(
                simple_name_lookup.get(simple, []), ref_family
            )
            same_file_candidates = []

            if ref_mod:
                if ref_mod in ("cls", "self"):
                    cls_candidates = []
                    for d in candidates:
                        if d.type == "variable" and "." in d.name:
                            cls_candidates.append(d)

                    if cls_candidates:
                        for d in cls_candidates:
                            _credit_ref(d, ref_file)
                        continue

                else:
                    candidates = _qualified_candidates(
                        _candidates_in_family(
                            non_import_by_simple.get(simple, []), ref_family
                        ),
                        ref_mod,
                    )
            else:
                candidates = _candidates_in_family(
                    non_import_by_simple.get(simple, []), ref_family
                )
                if ref_family == "typescript":
                    candidates = [
                        d for d in candidates if _ts_cross_file_ref_visible(d, ref_file)
                    ]

            if len(candidates) > 1:
                if ref_mod in ("cls", "self"):
                    same_file_candidates = [
                        d for d in candidates if str(d.filename) == str(ref_file)
                    ]
                else:
                    same_file_candidates = non_import_by_file_and_simple.get(
                        (str(ref_file), simple), []
                    )
                    if ref_mod:
                        same_file_candidates = _qualified_candidates(
                            same_file_candidates, ref_mod
                        )
                if len(same_file_candidates) == 1:
                    candidates = same_file_candidates

            if len(candidates) == 1:
                _credit_ref(candidates[0], ref_file)
                continue

            if len(candidates) > 1 and simple in same_name_groups.simple_names:
                group_targets = same_name_groups.resolve(
                    same_file_candidates, ref_file, ref_family
                )
                if group_targets is None:
                    full_candidates = _candidates_in_family(
                        non_import_by_simple.get(simple, []), ref_family
                    )
                    if ref_mod and ref_mod not in ("self", "cls"):
                        full_candidates = _qualified_candidates(
                            full_candidates, ref_mod, limit=None
                        )
                    group_targets = same_name_groups.resolve(
                        full_candidates, ref_file, ref_family
                    )
                if group_targets is not None:
                    for definition in group_targets:
                        _credit_ref(definition, ref_file)
                    continue

            if len(candidates) > 1:
                if ref_mod in ("self", "cls"):
                    if same_file_candidates:
                        for d in same_file_candidates:
                            _credit_ref(d, ref_file)
                    continue
                if not ref_mod:
                    continue

            # when ref_mod is a type we know about ..look up members of that type directly
            if ref_mod and ref_mod not in ("self", "cls") and len(candidates) != 1:
                matched_members = _matching_type_members(ref_mod, simple, ref_file)
                if matched_members:
                    for member_def in matched_members:
                        _credit_ref(member_def, ref_file)
                    continue

                # This map comes from Python inference, not the other visitors.
                resolved_type = (
                    self._global_type_map.get(ref_mod)
                    if ref_family in {None, "python"}
                    else None
                )
                if resolved_type:
                    matched_members = _matching_type_members(
                        resolved_type, simple, ref_file
                    )
                    if matched_members:
                        for member_def in matched_members:
                            _credit_ref(member_def, ref_file)
                        continue

            non_import_defs_fallback = _candidates_in_family(
                non_import_by_simple.get(simple, []), ref_family
            )
            if ref_family == "typescript":
                non_import_defs_fallback = [
                    d
                    for d in non_import_defs_fallback
                    if _ts_cross_file_ref_visible(d, ref_file)
                ]
            if (
                ref_mod
                and ref_mod not in {"self", "cls"}
                and ref_family
                in {
                    "php",
                    "rust",
                    "dart",
                }
            ):
                # These visitors resolve known receiver owners. A missing
                # Other.process must not become Dormant.process by leaf name.
                # Keep PHP's namespaced-to-global free-function fallback.
                non_import_defs_fallback = [
                    definition
                    for definition in non_import_defs_fallback
                    if definition.type != "method"
                ]

            group_targets = None
            if simple in same_name_groups.simple_names:
                group_targets = same_name_groups.resolve(
                    non_import_defs_fallback, ref_file, ref_family
                )
            if group_targets is not None:
                for definition in group_targets:
                    _credit_ref(definition, ref_file)
                continue

            if len(non_import_defs_fallback) == 1:
                candidate = non_import_defs_fallback[0]
                if ref_mod and (
                    receiver_evidence.rules_out(candidate)
                    or receiver_evidence.is_external_module(ref_mod)
                ):
                    continue
                _credit_ref(candidate, ref_file)
                continue

            if "." in ref:
                ref_simple = ref.split(".")[-1]
                same_file_methods = _methods_by_file_and_name.get(
                    (str(ref_file), ref_simple), []
                )

                if same_file_methods and ref_mod in {"self", "cls"}:
                    for m in same_file_methods:
                        _credit_ref(m, ref_file)
                    continue

                if non_import_defs_fallback and not ref_mod:
                    for d in non_import_defs_fallback:
                        _credit_ref(d, ref_file)
                    continue

        start_phase(progress_callback, "implicit references")
        from skylos.analysis.implicit_refs import pattern_tracker as global_tracker

        global_tracker.apply_class_member_strings(self.defs)
        if global_tracker._class_patterns or global_tracker.has_class_member_names():
            global_tracker.set_class_hierarchy(self._python_subclass_map())

        if (
            global_tracker.traced_calls
            or global_tracker.coverage_hits
            or global_tracker.known_refs
            or global_tracker._compiled_patterns
            or global_tracker._class_patterns
            or global_tracker.has_class_member_names()
            or getattr(global_tracker, "known_qualified_refs", None)
        ):
            for def_obj in self.defs.values():
                should_mark, confidence, reason = global_tracker.should_mark_as_used(
                    def_obj
                )
                if should_mark:
                    def_obj.references += 1
                    marker = _implicit_ref_evidence_marker(reason)
                    if marker is not None:
                        _mark_evidence_ref(
                            def_obj,
                            marker,
                            _confidence_as_unit_interval(confidence),
                        )

        entrypoint_classes = {
            name
            for name in getattr(self, "_entrypoint_target_qnames", ())
            if getattr(self.defs.get(name), "type", None) == "class"
        }
        if entrypoint_classes:
            for def_obj in self.defs.values():
                if def_obj.type not in ("method", "variable"):
                    continue
                if def_obj.simple_name.startswith("_"):
                    continue
                if def_obj.name.rsplit(".", 1)[0] not in entrypoint_classes:
                    continue
                def_obj.references += 1
                _mark_evidence_ref(def_obj, "package_entrypoint", 1.0)

        used_attr_names = getattr(self, "_all_used_attr_names", set())
        used_attr_context = getattr(self, "_all_used_attr_context", set())
        same_class_private_attr_uses = set()
        if used_attr_context:
            for attr_name, mod, cls_ctx, _line_no in used_attr_context:
                if cls_ctx and attr_name.startswith("_"):
                    same_class_private_attr_uses.add((mod, cls_ctx, attr_name))

        if used_attr_names:
            for defn in self.defs.values():
                if not _compatible_family(defn, "python"):
                    continue
                if defn.references > 0:
                    continue
                if defn.type == "method":
                    continue
                if defn.type == "function":
                    pass
                elif (
                    defn.type == "variable"
                    and "." in defn.name
                    and not _is_function_local_definition(defn, self.defs)
                ):
                    pass
                else:
                    continue
                if defn.type == "method" and defn.simple_name.startswith("_"):
                    defn_mod, defn_cls = _definition_module_and_class(defn)
                    if (
                        defn_mod,
                        defn_cls,
                        defn.simple_name,
                    ) in same_class_private_attr_uses:
                        continue
                if defn.simple_name in used_attr_names:
                    if receiver_evidence.rules_out(defn):
                        continue
                    defn.references += 1
                    defn._attr_name_ref_count += 1

        if used_attr_context:
            from skylos.analysis.attribute_refs import AttributeContextIndex

            attribute_contexts = AttributeContextIndex(
                used_attr_context,
                definitions=self.defs,
                compatible_family=_compatible_family,
            )

            for defn in self.defs.values():
                if not _compatible_family(defn, "python"):
                    continue
                if defn.type == "method":
                    pass
                elif defn.type == "function":
                    if receiver_evidence.rules_out(defn):
                        continue
                elif defn.type == "variable" and "." in defn.name:
                    if receiver_evidence.rules_out(defn):
                        continue
                else:
                    continue

                attribute_contexts.mark(defn, _heuristic_weights)

    def _python_subclass_map(self):
        children_of = defaultdict(set)
        for name, defn in self.defs.items():
            if defn.type != "class":
                continue
            for base_qname in getattr(defn, "base_classes", None) or ():
                children_of[base_qname].add(name)
        return children_of

    def _mark_reflected_module_members(self, module_names):
        """Mark members of modules that code enumerates by reflection.

        ``for name in dir(module)`` (directly, or in a function that receives
        the module as an argument) reaches every member the loop does not
        filter out. ``issubclass(obj, Base)`` and ``name.startswith(prefix)``
        filters narrow the members to those subclasses or names.
        """
        from skylos.analysis.implicit_refs import (
            _compile_pattern_ref,
            pattern_tracker as global_tracker,
        )

        targets = set(getattr(global_tracker, "reflected_modules", ()) or ())
        reflective_params = getattr(global_tracker, "reflective_params", {}) or {}
        for callee, index, name in getattr(global_tracker, "module_call_args", ()):
            for name_filter in reflective_params.get((callee, index), ()):
                targets.add((name, name_filter))
        targets = {
            (module, name_filter)
            for module, name_filter in targets
            if module in module_names
        }
        if not targets:
            return 0

        children_of = self._python_subclass_map()
        descendants = {}

        def subclasses(base):
            if base not in descendants:
                seen = set()
                stack = list(children_of.get(base, ()))
                while stack:
                    child = stack.pop()
                    if child not in seen:
                        seen.add(child)
                        stack.extend(children_of.get(child, ()))
                descendants[base] = seen
            return descendants[base]

        members_by_module = defaultdict(list)
        for defn in self.defs.values():
            if defn.type not in ("class", "function", "variable"):
                continue
            owner, _, simple = defn.name.rpartition(".")
            if owner and simple == defn.simple_name:
                members_by_module[owner].append(defn)

        marked = set()
        for module, (bases, patterns) in targets:
            allowed = set()
            for base in bases:
                allowed |= subclasses(base)
            regexes = [_compile_pattern_ref(pattern) for pattern in patterns]
            for defn in members_by_module.get(module, ()):
                if defn.name in marked:
                    continue
                if bases and defn.name not in allowed:
                    continue
                if regexes and not any(r.match(defn.simple_name) for r in regexes):
                    continue
                defn.references += 1
                _mark_evidence_ref(defn, "dynamic_pattern")
                marked.add(defn.name)
        return len(marked)

    def _mark_discovered_subclasses(self) -> int:
        """Only reachable discovery of classes whose modules really load."""
        from skylos.analysis.implicit_refs import pattern_tracker
        from skylos.deadcode.subclass_proofs import discovered_classes

        report = getattr(self, "_python_reachability_report", None)
        discoveries = getattr(pattern_tracker, "discovered_subclass_bases", ())
        if not discoveries or report is None or not report.complete:
            return 0
        found = discovered_classes(
            discoveries,
            report,
            self.defs,
            self._python_subclass_map(),
        )
        marked = 0
        for name in found:
            defn = self.defs.get(name)
            if defn is None or defn.type != "class" or defn.references > 0:
                continue
            defn.references += 1
            _mark_evidence_ref(defn, "dynamic_pattern")
            marked += 1
        return marked

    def _mark_call_arg_method_refs(self):
        param_method_refs = getattr(self, "_param_method_refs", {})
        call_arg_types = getattr(self, "_call_arg_types", {})
        if not param_method_refs or not call_arg_types:
            return

        for callee, arg_types in call_arg_types.items():
            method_refs = param_method_refs.get(callee)
            if not method_refs:
                continue

            typed_call_args = []
            for arg_ref in arg_types:
                if len(arg_ref) == 3:
                    caller, position, type_name = arg_ref
                elif len(arg_ref) == 2:
                    position, type_name = arg_ref
                    caller = ""
                else:
                    continue
                if isinstance(position, (int, str)) and isinstance(type_name, str):
                    typed_call_args.append((str(caller or ""), position, type_name))

            for position, _param_type, method_name in method_refs:
                for caller, arg_position, arg_type in typed_call_args:
                    if arg_position != position:
                        continue
                    target = f"{arg_type}.{method_name}"
                    defn = self.defs.get(target)
                    if defn is None or defn.type != "method":
                        continue
                    defn.references += 1
                    defn.called_by.add(caller or callee)

    def _get_base_classes(self, class_name):
        if class_name not in self.defs:
            return []

        class_def = self.defs[class_name]

        if hasattr(class_def, "base_classes"):
            return class_def.base_classes

        return []

    def _collect_tracker_class_pattern_owners(self) -> set[str]:
        from skylos.analysis.implicit_refs import pattern_tracker as global_tracker

        owners: set[str] = set()
        trackers = [global_tracker, *getattr(self, "pattern_trackers", {}).values()]
        for tracker in trackers:
            for entry in getattr(tracker, "_class_patterns", ()) or ():
                if len(entry) >= 4 and isinstance(entry[3], str):
                    owners.add(entry[3])
        return owners

    def _collect_dynamic_visitor_owners(self, class_names) -> set[str]:
        owners = self._collect_tracker_class_pattern_owners()
        for defn in self.defs.values():
            signals = getattr(defn, "dynamic_signals", None)
            if isinstance(signals, (list, set, tuple, frozenset)) and "getattr_self" in signals:
                owner = defn.name if defn.type == "class" else defn.name.rsplit(".", 1)[0]
                if defn.type == "class" or "." in defn.name:
                    owners.add(owner)
        for cls_name in class_names:
            cls_def = self.defs.get(cls_name)
            if cls_def is not None and _class_body_has_getattr_self(
                getattr(cls_def, "node", None)
            ):
                owners.add(cls_name)
        return owners

    def _class_has_open_external_ancestor(
        self, cls_name: str, ancestors: set[str], parents_of: dict[str, list[str]]
    ) -> bool:
        from skylos.analysis.external_bases import external_bases_statically_closed

        external = [
            anc
            for anc in ancestors
            if anc not in parents_of
            and str(anc).rsplit(".", 1)[-1]
            not in {"object", "ABC", "Generic", "Protocol"}
        ]
        if not external:
            return False
        cls_def = self.defs.get(cls_name)
        return cls_def is None or not external_bases_statically_closed(
            cls_def, self, external
        )

    def _verified_visitor_classes(self) -> set[str]:
        parents_of, suffix_to_qname = _build_class_hierarchy_maps(self.defs)
        dynamic_owners = self._collect_dynamic_visitor_owners(parents_of)
        verified: set[str] = set()
        for cls_name in parents_of:
            ancestors = _class_ancestors(cls_name, parents_of, suffix_to_qname)
            if (
                (ancestors | {cls_name}) & dynamic_owners
                or any(
                    str(anc).rsplit(".", 1)[-1] in _VISITOR_BASE_LEAVES
                    for anc in ancestors
                )
                or self._class_has_open_external_ancestor(
                    cls_name, ancestors, parents_of
                )
            ):
                verified.add(cls_name)
        return verified

    def _apply_heuristics(self):
        class_methods = defaultdict(list)
        for definition in self.defs.values():
            if definition.type in ("method", "function") and "." in definition.name:
                cls = definition.name.rsplit(".", 1)[0]
                if cls in self.defs and self.defs[cls].type == "class":
                    class_methods[cls].append(definition)

        verified_visitors = self._verified_visitor_classes()

        for cls, methods in class_methods.items():
            class_def = self.defs[cls]
            base_classes = getattr(class_def, "base_classes", [])
            is_textual_app = any(
                str(base).split(".")[-1] == "App" for base in base_classes
            )
            is_visitor_class = cls in verified_visitors

            if self.defs[cls].references > 0:
                for method in methods:
                    if method.simple_name in AUTO_CALLED:
                        method.references += 1

                    if is_visitor_class and (
                        method.simple_name.startswith("visit_")
                        or method.simple_name.startswith("leave_")
                        or method.simple_name.startswith("transform_")
                    ):
                        method.references += 1

                    if method.simple_name == "format" and cls.endswith("Formatter"):
                        method.references += 1

            if is_textual_app:
                for method in methods:
                    if method.simple_name == "compose":
                        method.references += 1
                    elif method.simple_name.startswith("action_"):
                        method.references += 1

        referenced_class_names = {
            name
            for name, definition in self.defs.items()
            if definition.type == "class" and definition.references > 0
            and name in verified_visitors
        }
        if referenced_class_names:
            for definition in self.defs.values():
                if definition.type not in ("method", "variable"):
                    continue

                if definition.references > 0:
                    continue

                if not (
                    definition.simple_name.startswith("visit_")
                    or definition.simple_name.startswith("leave_")
                    or definition.simple_name.startswith("transform_")
                ):
                    continue

                ancestor = definition.name
                while "." in ancestor:
                    ancestor = ancestor.rsplit(".", 1)[0]
                    if ancestor in referenced_class_names:
                        definition.references += 1
                        break

        http_handler_metadata = {
            "protocol_version",
            "server_version",
            "sys_version",
        }
        for definition in self.defs.values():
            if definition.type != "variable":
                continue

            if definition.simple_name not in http_handler_metadata:
                continue

            if "." not in definition.name:
                continue

            cls = definition.name.rsplit(".", 1)[0]
            class_def = self.defs.get(cls)
            if class_def is None or class_def.type != "class":
                continue

            base_classes = getattr(class_def, "base_classes", [])
            for base in base_classes:
                if str(base).split(".")[-1] == "BaseHTTPRequestHandler":
                    definition.references += 1
                    break

        for definition in self.defs.values():
            if definition.type != "method":
                continue

            if definition.simple_name not in HTTP_HANDLER_CALLBACKS:
                continue

            if "." not in definition.name:
                continue

            cls = definition.name.rsplit(".", 1)[0]
            class_def = self.defs.get(cls)
            if class_def is None or class_def.type != "class":
                continue

            base_classes = getattr(class_def, "base_classes", [])
            for base in base_classes:
                if str(base).split(".")[-1] in {
                    "BaseHTTPRequestHandler",
                    "SimpleHTTPRequestHandler",
                }:
                    definition.references += 1
                    break

        for definition in self.defs.values():
            if definition.type != "method":
                continue

            if definition.simple_name not in HTML_PARSER_CALLBACKS:
                continue

            if "." not in definition.name:
                continue

            cls = definition.name.rsplit(".", 1)[0]
            class_def = self.defs.get(cls)
            if class_def is None or class_def.type != "class":
                continue

            if _class_has_base_leaf(class_def, {"HTMLParser"}):
                definition.references += 1

        for definition in self.defs.values():
            if definition.type != "method":
                continue

            if not _URLLIB_REQUEST_PROTOCOL_HOOK_RE.match(definition.simple_name):
                continue

            if "." not in definition.name:
                continue

            cls = definition.name.rsplit(".", 1)[0]
            class_def = self.defs.get(cls)
            if class_def is None or class_def.type != "class":
                continue

            if _class_has_base_leaf(class_def, _URLLIB_REQUEST_HANDLER_BASES):
                definition.references += 1

        textual_app_metadata = {"BINDINGS", "CSS", "TITLE", "SUB_TITLE"}
        for definition in self.defs.values():
            if definition.type != "variable":
                continue

            if definition.simple_name not in textual_app_metadata:
                continue

            if "." not in definition.name:
                continue

            cls = definition.name.rsplit(".", 1)[0]
            class_def = self.defs.get(cls)
            if class_def is None or class_def.type != "class":
                continue

            base_classes = getattr(class_def, "base_classes", [])
            for base in base_classes:
                if str(base).split(".")[-1] == "App":
                    definition.references += 1
                    break

        registry_bases = set()
        for name, defn in self.defs.items():
            if defn.type == "method" and defn.simple_name == "__init_subclass__":
                parent_cls = name.rsplit(".", 1)[0]
                registry_bases.add(parent_cls)

        if registry_bases:
            parents_of, suffix_to_qname = _build_class_hierarchy_maps(self.defs)

            for name, defn in self.defs.items():
                if defn.type == "class":
                    if _class_ancestors(name, parents_of, suffix_to_qname) & registry_bases:
                        defn.references += 1

    def _resolve_hierarchy_refs(self):
        children_of = defaultdict(set)
        for name, defn in self.defs.items():
            if defn.type != "class":
                continue
            for base_qname in getattr(defn, "base_classes", []):
                children_of[base_qname].add(name)

        if not children_of:
            return

        class_methods = defaultdict(dict)
        for name, defn in self.defs.items():
            if defn.type == "method" and "." in defn.name:
                parts = defn.name.rsplit(".", 1)
                class_methods[parts[0]][parts[1]] = defn

        for class_qname, methods in class_methods.items():
            if class_qname not in children_of:
                continue
            referenced_methods = [
                method_name
                for method_name, method_def in methods.items()
                if method_def.references != 0
            ]
            if not referenced_methods:
                continue

            stack = list(children_of[class_qname])
            visited = set()
            while stack:
                child = stack.pop()
                if child in visited:
                    continue
                visited.add(child)

                child_methods = class_methods.get(child)
                if child_methods:
                    for method_name in referenced_methods:
                        child_def = child_methods.get(method_name)
                        if child_def is not None:
                            child_def.references += 1

                stack.extend(children_of.get(child, set()))

    def _build_def_call_graph(self, definitions=None):
        definitions = self.defs if definitions is None else definitions
        call_graph = defaultdict(set)
        dart_graph = getattr(self, "_dart_binding_call_graph", {})
        for key, defn in definitions.items():
            if str(defn.filename) in getattr(self, "_dart_bound_files", ()):
                call_graph[key].update(dart_graph.get(key, ()))
                continue
            calls = getattr(defn, "calls", None)
            if calls and isinstance(calls, (set, list, frozenset)):
                call_graph[defn.name].update(calls)
        return call_graph

    def _is_python_test_case_method(self, defn) -> bool:
        if defn.type != "method" or "." not in defn.name:
            return False
        owner = self.defs.get(defn.name.rsplit(".", 1)[0])
        bases = getattr(owner, "base_classes", None) or ()
        return any(str(base).rsplit(".", 1)[-1].endswith("TestCase") for base in bases)

    def _is_test_entry_reachability_root(self, defn) -> bool:
        filename = str(defn.filename or "")
        if filename.lower().endswith(_TS_JS_SOURCE_EXTS):
            return _is_ts_test_source_file(filename)
        if not _is_python_source_file(filename):
            return True
        basename = Path(filename).name.lower()
        if (
            TEST_FILE_RE.search(filename)
            or basename == "conftest.py"
            or basename.startswith("test_")
        ):
            return True
        return self._is_python_test_case_method(defn)

    def _is_entry_reachability_root(self, defn) -> bool:
        if getattr(defn, "suppression_code", None) == "configured_entrypoint":
            return True
        if _has_evidence_marker(defn, ("configured_entrypoint",)):
            return True
        if str(defn.filename).endswith("__main__.py"):
            return True
        if defn.type == "function" and defn.is_exported:
            return True
        if defn.references > 0 and defn.type in ("function", "method"):
            return True
        if defn.simple_name.startswith("test_") and self._is_test_entry_reachability_root(
            defn
        ):
            return True
        return defn.type == "function" and defn.simple_name in (
            "main",
            "cli",
            "run",
            "app",
            "create_app",
        )

    def _entry_reachability_roots(self, definitions=None) -> set[str]:
        definitions = self.defs if definitions is None else definitions
        entry_points = set()
        for key, defn in definitions.items():
            if self._is_entry_reachability_root(defn):
                entry_points.add(
                    key
                    if str(defn.filename) in getattr(self, "_dart_bound_files", ())
                    else defn.name
                )
        return entry_points

    def _walk_call_graph(self, roots: set[str], call_graph) -> set[str]:
        reachable = set()
        stack = list(roots)
        while stack:
            current = stack.pop()
            if current in reachable:
                continue
            reachable.add(current)
            for callee in call_graph.get(current, []):
                if callee not in reachable:
                    stack.append(callee)
        return reachable

    def _mark_evidence_reachable_defs(
        self, evidence_roots: set[str], call_graph, definitions=None
    ) -> None:
        definitions = self.defs if definitions is None else definitions
        for name in self._walk_call_graph(evidence_roots, call_graph):
            if name in evidence_roots:
                continue
            defn = definitions.get(name)
            if defn is not None:
                _mark_evidence_ref(defn, "reachable_from_root")

    def _mark_entry_reachable_defs(self, reachable: set[str], definitions=None) -> None:
        definitions = self.defs if definitions is None else definitions
        for name, defn in definitions.items():
            if defn.type not in ("function", "method"):
                continue
            if defn.references > 0:
                continue
            if defn.is_exported:
                continue

            if name in reachable:
                defn.references += 1

    def _apply_entry_reachability(self, evidence_root_names=None):
        definitions_by_family = defaultdict(dict)
        for name, defn in self.defs.items():
            family = _reference_language_family(defn.filename)
            definitions_by_family[family][name] = defn

        # Unknown filenames retain the wildcard behavior of legacy references.
        # Real source files still resolve only within their language family.
        unknown_definitions = definitions_by_family.pop(None, {})
        if not definitions_by_family:
            definitions_by_family[None] = unknown_definitions
        elif unknown_definitions:
            for definitions in definitions_by_family.values():
                definitions.update(unknown_definitions)

        # Snapshot roots before marking shared legacy definitions, so group
        # iteration order cannot turn a newly reached helper into another root.
        groups = [
            (
                definitions,
                self._build_def_call_graph(definitions),
                self._entry_reachability_roots(definitions),
            )
            for definitions in definitions_by_family.values()
        ]
        for definitions, call_graph, entry_points in groups:
            evidence_roots = set(evidence_root_names or ()).intersection(definitions)
            if not entry_points and not evidence_roots:
                continue

            if evidence_roots:
                self._mark_evidence_reachable_defs(
                    evidence_roots, call_graph, definitions
                )

            reachable = self._walk_call_graph(entry_points, call_graph)
            self._mark_entry_reachable_defs(reachable, definitions)

    def _discover_files(self, path, exclude_folders, suffixes=None):
        """Discover and deduplicate files to analyze, return (files, root) or None.

        ``suffixes`` replaces the analysed source suffixes, for example to find
        the component and stylesheet files read by the npm dependency check.
        """
        if isinstance(path, (list, tuple)):
            all_files = []
            seen = set()
            roots = []
            for p in path:
                f, r = self._get_python_files(p, exclude_folders, suffixes)
                for fp in f:
                    resolved = fp.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        all_files.append(fp)
                roots.append(r)
            files = all_files
            if roots:
                root = Path(os.path.commonpath(roots))
            else:
                root = Path(".").resolve()
        else:
            files, root = self._get_python_files(path, exclude_folders, suffixes)

        return files, root

    def _build_result(
        self,
        files,
        thr,
        exclude_folders,
        enable_secrets,
        enable_danger,
        enable_quality,
        enable_ai_defects,
        enable_sca,
        all_secrets,
        all_dangers,
        all_quality,
        all_ai_defects,
        all_sca,
        all_suppressed,
        empty_files,
        modmap,
        all_raw_imports,
        path,
        unused_ts_exports=None,
        workspace_inventory=None,
        architecture_abstractness=None,
        architecture_loc=None,
        architecture_main_guard_modules=None,
        pyproject_entrypoint_qnames=None,
        pyproject_entrypoint_modules=None,
        ts_importers_of=None,
        config_file=None,
        analysis_errors=None,
        include_review_proofs=False,
        review_config=None,
        enable_dead_code=True,
        include_bulk_context=True,
    ):
        from skylos.reporting.result_builder import build_analysis_result

        return build_analysis_result(
            self,
            files,
            thr,
            exclude_folders,
            enable_secrets,
            enable_danger,
            enable_quality,
            enable_ai_defects,
            enable_sca,
            all_secrets,
            all_dangers,
            all_quality,
            all_ai_defects,
            all_sca,
            all_suppressed,
            empty_files,
            modmap,
            all_raw_imports,
            path,
            unused_ts_exports=unused_ts_exports,
            workspace_inventory=workspace_inventory,
            architecture_abstractness=architecture_abstractness,
            architecture_loc=architecture_loc,
            architecture_main_guard_modules=architecture_main_guard_modules,
            pyproject_entrypoint_qnames=pyproject_entrypoint_qnames,
            pyproject_entrypoint_modules=pyproject_entrypoint_modules,
            ts_importers_of=ts_importers_of,
            config_file=config_file,
            analysis_errors=analysis_errors,
            include_review_proofs=include_review_proofs,
            review_config=review_config,
            enable_dead_code=enable_dead_code,
            include_bulk_context=include_bulk_context,
        )

    @releases_python_ast_cache
    @pin_html_index_snapshot()
    def analyze(
        self,
        path,
        thr=60,
        exclude_folders=None,
        enable_secrets=False,
        enable_danger=False,
        enable_quality=False,
        enable_ai_defects=False,
        enable_dependency_hallucinations=True,
        extra_visitors=None,
        progress_callback=None,
        custom_rules_data=None,
        changed_files=None,
        grep_verify=True,
        enable_sca=False,
        trace_file=None,
        config_file=None,
        project_config_overrides=None,
        required_config_rules=None,
        grep_cache=True,
        dependency_bump_diff_base=None,
        include_review_proofs=False,
        include_review_context=False,
        skip_generated=False,
        generated_keep_paths=None,
        all_advice=True,
        changed_file_exclude_folders=None,
        config_exclude_folders=None,
        enable_dead_code=True,
        _return_dict=False,
        _include_bulk_context=True,
    ) -> str | dict:
        if not isinstance(path, (str, list, tuple)):
            raise TypeError(
                f"path must be str, list, or tuple, got {type(path).__name__}"
            )
        if not (0 <= thr <= 100):
            raise ValueError(f"thr must be 0-100, got {thr}")

        if extra_visitors is not None and not isinstance(extra_visitors, tuple):
            extra_visitors = tuple(extra_visitors)
        include_review_context = bool(include_review_context or include_review_proofs)

        if self._has_analyzed:
            self._reset_run_state()
        self._has_analyzed = True
        clear_go_cache()
        clear_drupal_cache()
        self._sca_coverage = None
        self._supply_chain_summary = None

        start_phase(progress_callback, "file discovery")
        raw_first = Path(
            path[0] if isinstance(path, (list, tuple)) else path
        ).expanduser()
        first_is_symlink = raw_first.is_symlink() is True
        if isinstance(path, (list, tuple)):
            _first = (
                Path(os.path.abspath(raw_first))
                if first_is_symlink
                else raw_first.resolve()
            )
            all_resolved = [Path(p).resolve() for p in path]
            project_root = Path(os.path.commonpath(all_resolved))
        else:
            _first = (
                Path(os.path.abspath(raw_first))
                if first_is_symlink
                else raw_first.resolve()
            )
            project_root = _first
        if not project_root.is_dir():
            project_root = project_root.parent
        if project_root.exists():
            project_root = _resolve_analysis_root(project_root)
        scans_repository_root = (
            not isinstance(path, (list, tuple))
            and not first_is_symlink
            and _first.is_dir()
            and _first.resolve(strict=False) == project_root.resolve(strict=False)
        )
        scope_is_full_root = (
            scans_repository_root
            and not exclude_folders
            and changed_files is None
        )
        self._analysis_scope = {
            "kind": (
                "repository_root"
                if scope_is_full_root
                else "symlink"
                if first_is_symlink
                else "file"
                if _first.is_file()
                else "multiple_paths"
                if isinstance(path, (list, tuple))
                else "changed_files"
                if changed_files is not None
                else "repository_root_with_exclusions"
                if exclude_folders
                else "subdirectory"
            ),
            "scan_path": str(_first),
            "repository_root": str(project_root),
            "complete_repository": scope_is_full_root,
            "excluded_folders": list(exclude_folders or []),
            "changed_files_only": changed_files is not None,
        }
        self._project_root = project_root

        # CLI/CI callers distinguish explicit policy from automatic defaults.
        # Re-include only requested changed files, without walking dependency
        # trees or overriding an operator's explicit exclusions.
        diff_scope_enabled = changed_file_exclude_folders is not None and (
            changed_files is not None or bool(os.environ.get("SKYLOS_DIFF_BASE"))
        )
        changed_source_paths = []
        if diff_scope_enabled and not first_is_symlink:
            from skylos.core.diff_scope import changed_source_files

            changed_source_paths = changed_source_files(
                path,
                project_root,
                changed_files=changed_files,
                explicit_exclude_folders=changed_file_exclude_folders,
                diff_base=os.environ.get("SKYLOS_DIFF_BASE"),
                include_unsafe_secret_text=enable_secrets,
            )
        files, root = self._discover_files(path, exclude_folders)
        changed_secret_configs = [
            candidate
            for candidate in changed_source_paths
            if _is_secret_config_candidate(candidate)
        ]
        if changed_source_paths:
            files = list(
                dict.fromkeys(
                    [
                        *files,
                        *(
                            candidate
                            for candidate in changed_source_paths
                            if candidate.suffix.lower() in ANALYZED_SOURCE_SUFFIXES
                        ),
                    ]
                )
            )
        # SQL has no project-wide reference graph. Read only the SQL files for
        # which this run requested quality or security checks.
        if not (enable_quality or enable_danger) or changed_files is not None:
            changed_sql = (
                {str(Path(f).absolute()) for f in changed_files}
                if (enable_quality or enable_danger) and changed_files is not None else set()
            )
            files = [
                f for f in files
                if f.suffix.lower() != ".sql" or str(f.absolute()) in changed_sql
            ]
        self._generated_file_scope = None
        if skip_generated and files:
            files, self._generated_file_scope = _skip_generated_files(
                path,
                files,
                root,
                generated_keep_paths,
                changed_files=changed_source_paths,
            )
        start_phase(progress_callback, "scan preparation")
        verification_surface_root = _verification_surface_root(
            path,
            root,
            project_root,
        )
        if enable_ai_defects:
            from skylos.core.verification_registry import (
                expected_ai_verification_checks,
            )

            self._ai_verification_expectations = expected_ai_verification_checks(files)
        else:
            self._ai_verification_expectations = None
        self._ai_verification_checks = [] if enable_ai_defects else None
        self._language_engine_reports = {}
        go_engine_report = _go_engine_analysis_report(files)
        language_engine_errors = []
        if go_engine_report is not None:
            self._language_engine_reports["go"] = go_engine_report
            go_engine_error = _go_engine_analysis_error(files, go_engine_report)
            if go_engine_error is not None:
                language_engine_errors.append(go_engine_error)
        dart_engine_report = _dart_engine_analysis_report(files)
        if dart_engine_report is not None:
            self._language_engine_reports["dart"] = dart_engine_report
            dart_engine_error = _dart_engine_analysis_error(files, dart_engine_report)
            if dart_engine_error is not None:
                language_engine_errors.append(dart_engine_error)

        from skylos.visitors.languages.typescript.workspace import (
            discover_workspace_inventory,
        )

        workspace_inventory = discover_workspace_inventory(project_root)
        project_cfg = load_config(project_root, config_file=config_file)
        if project_config_overrides:
            project_cfg = _merge_project_config_overrides(
                project_cfg, project_config_overrides
            )
        project_ignore = set(project_cfg.get("ignore", []))
        from skylos.visitors.languages.typescript.knip_config import (
            configure as configure_knip_config,
        )

        configure_knip_config(
            enabled=project_cfg.get("knip_config") is not False,
            ignore_workspaces=project_cfg.get("knip_ignore_workspaces") is True,
        )
        resolution_scope_limited = _resolution_scope_limited(project_cfg, thr)
        requested_changed_files = changed_files

        def refresh_review_context(effective_changed_files):
            if not include_review_context:
                self._review_context = None
                return
            self._review_context = build_analysis_review_context(
                project_root,
                path,
                config=project_cfg,
                threshold=thr,
                exclude_folders=exclude_folders,
                requested_changed_files=requested_changed_files,
                effective_changed_files=effective_changed_files,
                enable_secrets=enable_secrets,
                enable_danger=enable_danger,
                enable_quality=enable_quality,
                enable_ai_defects=enable_ai_defects,
                enable_sca=enable_sca,
                enable_dependency_hallucinations=enable_dependency_hallucinations,
                grep_verify=grep_verify,
                trace_file=trace_file,
                required_config_rules=required_config_rules,
                dependency_bump_diff_base=dependency_bump_diff_base,
                custom_rules_data=custom_rules_data,
                extra_visitors=extra_visitors,
                analysis_scope=self._analysis_scope,
            )

        refresh_review_context(changed_files)
        secret_checked_files: set[str] = set()
        # A failed check does not invalidate an independent source parse.
        # Keep these diagnostics out of project liveness decisions.
        check_diagnostics = []

        if not files:
            start_phase(progress_callback, "configuration checks")
            if enable_danger:
                logger.info(
                    f"No application source files in {path}; running configuration checks"
                )
            else:
                logger.warning(f"No supported source files found in {path}")
            no_source_scan_target, no_source_manifest_root = _no_source_danger_targets(
                _first,
                Path(root),
            )
            result = {
                "unused_functions": [],
                "unused_imports": [],
                "unused_classes": [],
                "unused_variables": [],
                "unused_parameters": [],
                "unused_files": [],
                "analysis_errors": [],
                "analysis_summary": {
                    "total_files": 0,
                    "languages": {},
                    "grade_categories": [
                        *(["security"] if enable_danger else []),
                        *(["quality"] if enable_quality else []),
                        *(["ai_defects"] if enable_ai_defects else []),
                        *(["dead_code"] if enable_dead_code else []),
                        *(["dependencies"] if enable_sca else []),
                        *(["secrets"] if enable_secrets else []),
                    ],
                    "excluded_folders": exclude_folders if exclude_folders else [],
                    "analysis_error_count": 0,
                    "resolution_scope_limited": resolution_scope_limited,
                    "comparison_scope": dict(self._analysis_scope),
                    "monorepo_detected": workspace_inventory.is_monorepo,
                    "workspace_count": len(workspace_inventory.packages),
                    "workspace_total_packages": workspace_inventory.total_packages,
                    "workspace_diagnostic_count": len(workspace_inventory.diagnostics),
                },
                "workspaces": workspace_inventory.to_dict(project_root),
            }
            if self._generated_file_scope is not None:
                result["analysis_summary"]["generated_files"] = (
                    self._generated_file_scope.summary()
                )
            if isinstance(self._review_context, dict):
                result["analysis_summary"]["review_context"] = dict(
                    self._review_context
                )
            if (enable_quality or enable_danger) and not first_is_symlink:
                from skylos.security.contracts import resolve_diff_base_ref
                from skylos.security.regression_gate import collect_control_regressions

                try:
                    context = GitContext.from_path(root)
                    diff_base = resolve_diff_base_ref(root)
                    signals = changed_files
                    if signals is None and not diff_base:
                        detected = context.run_bytes(
                            "diff", "--name-only", "--no-relative", "-z", "HEAD"
                        )
                        if detected.returncode == 0 and isinstance(
                            detected.stdout, bytes
                        ):
                            signals = {
                                str(context.root / os.fsdecode(name))
                                for name in detected.stdout.split(b"\0")
                                if name
                            }
                        elif _requires_security_control_history(context, None, ()):
                            # A new Git repository has no HEAD to compare yet.
                            # Existing or damaged history must fail visibly.
                            repository = context.run("rev-parse", "--git-dir")
                            history = context.run("rev-list", "--all", "--max-count=1")
                            if (
                                repository.returncode != 0
                                or history.returncode != 0
                                or history.stdout.strip()
                            ):
                                from skylos.config import ConfigError

                                raise ConfigError(
                                    "Could not inspect compared security controls"
                                )
                    if (diff_base or signals) and _requires_security_control_history(
                        context, diff_base, signals or ()
                    ):
                        comparison_base = (
                            _working_tree_diff_start(context, diff_base)
                            or diff_base
                            or "HEAD"
                        )
                        result["quality"] = collect_control_regressions(
                            path,
                            (
                                {**project_cfg, "exclude": exclude_folders}
                                if exclude_folders is not None
                                else project_cfg
                            ),
                            comparison_base,
                            changed_files=(
                                _scoped_changed_paths(
                                    root, path, signals, resolve_symlinks=False
                                )
                                if signals is not None
                                else None
                            ),
                        )
                        result["analysis_summary"]["quality_count"] = len(
                            result["quality"]
                        )
                except Exception as exc:
                    result["analysis_errors"].append(
                        _analysis_error_payload(
                            root, exc, kind="security_regression_unavailable"
                        )
                    )
                    result["analysis_summary"]["analysis_error_count"] = len(
                        result["analysis_errors"]
                    )
            if first_is_symlink and required_config_rules:
                result["analysis_errors"].append(
                    _analysis_error_payload(
                        raw_first,
                        RuntimeError(
                            "Refusing to analyze a symlink scan root; pass the "
                            "resolved project directory explicitly"
                        ),
                        kind="symlink_scan_root",
                    )
                )
                result["analysis_summary"]["analysis_error_count"] = 1
            if enable_danger or enable_ai_defects:
                danger_findings = []
                ai_defect_findings = []
                try:
                    from skylos.rules.config import scan_config_files

                    if enable_danger and not first_is_symlink:
                        config_findings = scan_config_files(
                            no_source_scan_target,
                            changed_files=changed_files,
                            ignore=project_ignore,
                            required_rules=required_config_rules,
                            analysis_errors=result["analysis_errors"],
                            scan_paths=path
                            if isinstance(path, (list, tuple))
                            else None,
                            configuration_coverage=result[
                                "analysis_summary"
                            ].setdefault("configuration_coverage", {}),
                            exclude_folders=(
                                config_exclude_folders
                                if config_exclude_folders is not None
                                else exclude_folders
                            ),
                        )
                        if config_findings:
                            danger_findings = collect_check_diagnostics(
                                config_findings,
                                check_diagnostics,
                                category="security",
                            )
                        result["analysis_summary"]["analysis_error_count"] = len(
                            result["analysis_errors"]
                        )
                except Exception as exc:
                    result["analysis_errors"].append(
                        _analysis_error_payload(
                            no_source_scan_target,
                            exc,
                            kind="config_scan_error",
                        )
                    )
                    result["analysis_summary"]["analysis_error_count"] = len(
                        result["analysis_errors"]
                    )
                    logger.debug("Config scan failed", exc_info=True)

                if (
                    enable_ai_defects
                    and enable_dependency_hallucinations
                    and not first_is_symlink
                ):
                    try:
                        from skylos.core.dependency_registry_coverage import (
                            build_dependency_import_notes,
                            dependency_registry_verification_check,
                        )
                        from skylos.rules.ai_defect.manifest_dependency_hallucination import (
                            scan_manifest_dependency_hallucinations,
                        )

                        manifest_findings = scan_manifest_dependency_hallucinations(
                            no_source_manifest_root,
                        )
                        dep_notes = build_dependency_import_notes(
                            manifest_findings=manifest_findings,
                            project_ignore=project_ignore,
                        )
                        if dep_notes is not None:
                            result["analysis_summary"]["dependency_imports"] = dep_notes
                        reg_check = dependency_registry_verification_check(dep_notes)
                        if (
                            reg_check is not None
                            and isinstance(self._ai_verification_checks, list)
                        ):
                            self._ai_verification_checks.append(reg_check)
                        for finding in manifest_findings:
                            if finding.get("rule_id") in project_ignore:
                                continue
                            ai_defect_findings.append(finding)
                    except Exception as exc:
                        if {"SKY-D222", "SKY-D225"} - project_ignore:
                            result["analysis_errors"].append(
                                _analysis_error_payload(
                                    no_source_manifest_root,
                                    exc,
                                    kind="dependency_hallucination_scan_error",
                                )
                            )
                            result["analysis_summary"]["analysis_error_count"] = len(
                                result["analysis_errors"]
                            )
                            if isinstance(self._ai_verification_checks, list):
                                from skylos.core.dependency_registry_coverage import (
                                    dependency_registry_error_check,
                                )

                                self._ai_verification_checks.append(
                                    dependency_registry_error_check()
                                )
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(
                                "Manifest dependency scan failed", exc_info=True
                            )

                if danger_findings:
                    from skylos.rules.danger.danger_sql.sql_source_policy import (
                        resolve_source_required_findings,
                    )

                    danger_findings = resolve_source_required_findings(
                        danger_findings,
                        scan_path=path,
                        project_root=project_root,
                        suppressed=result.setdefault("suppressed", []),
                    )
                    from skylos.rules.compliance import (
                        enrich_findings_with_compliance,
                    )
                    from skylos.reporting.finding_categories import (
                        split_security_reliability_findings,
                    )

                    security_findings, reliability_findings = (
                        split_security_reliability_findings(danger_findings)
                    )
                    if security_findings:
                        result["danger"] = enrich_findings_with_compliance(
                            security_findings
                        )
                        result["analysis_summary"]["danger_count"] = len(
                            security_findings
                        )
                    if reliability_findings:
                        from skylos.core.evidence_contract import (
                            attach_evidence_contract,
                        )

                        result["reliability"] = [
                            attach_evidence_contract(finding)
                            for finding in reliability_findings
                        ]
                        result["analysis_summary"]["reliability_count"] = len(
                            reliability_findings
                        )
                if enable_ai_defects and not first_is_symlink:
                    ai_defect_findings.extend(
                        _dependency_bump_findings(
                            project_root,
                            path,
                            changed_files,
                            exclude_folders
                            if exclude_folders is not None
                            else project_cfg.get("exclude", []),
                            project_ignore,
                            diff_base=dependency_bump_diff_base,
                        )
                    )
                    # Reviewer settings and scanner markers live in files
                    # Skylos may not otherwise analyze (YAML, Markdown, Ruby,
                    # PHP, Terraform): compare them even without source files.
                    try:
                        from skylos.rules.ai_defect.guardrails import (
                            scan_git_changes,
                        )
                        from skylos.security.contracts import resolve_diff_base_ref

                        ai_defect_findings.extend(
                            scan_git_changes(
                                project_root,
                                changed_files,
                                resolve_diff_base_ref(root),
                                project_ignore=project_ignore,
                                scope=path,
                            )
                        )
                    except Exception:
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.exception("Guardrail diff scan failed")
                if ai_defect_findings:
                    result["ai_defects"] = ai_defect_findings
                    result["analysis_summary"]["ai_defects_count"] = len(
                        ai_defect_findings
                    )
            if enable_secrets:
                result["analysis_summary"]["secrets_files_scanned"] = 0
            if enable_secrets and (
                not first_is_symlink
                or isinstance(path, (list, tuple))
                or _is_provider_only_secret_text(_first)
            ):
                secret_only_target = (
                    _first
                    if _is_provider_only_secret_text(_first)
                    and (first_is_symlink or not _first.is_dir())
                    else no_source_scan_target
                )
                secret_findings = _scan_secret_config_candidates(
                    root=(
                        _first.parent
                        if not isinstance(path, (list, tuple))
                        and secret_only_target == _first
                        and _is_provider_only_secret_text(_first)
                        else Path(root)
                    ),
                    scan_target=(
                        path if isinstance(path, (list, tuple)) else secret_only_target
                    ),
                    changed_files=changed_files,
                    exclude_folders=exclude_folders,
                    analysis_errors=check_diagnostics,
                    included_files=changed_secret_configs,
                    included_file_exclude_folders=changed_file_exclude_folders,
                    checked_files=secret_checked_files,
                )
                if secret_findings:
                    result["secrets"] = secret_findings
                    result["analysis_summary"]["secrets_count"] = len(secret_findings)
                result["analysis_summary"]["secrets_files_scanned"] = len(
                    secret_checked_files
                )
            if enable_sca:
                if first_is_symlink:
                    self._sca_coverage = {
                        "status": "incomplete",
                        "complete": False,
                        "category_complete": False,
                        "reason": "symlink_scan_root",
                    }
                else:
                    try:
                        from skylos.rules.sca.vulnerability_scanner import (
                            scan_dependencies,
                        )

                        sca_findings = scan_dependencies(project_root)
                        sca_receipt = getattr(sca_findings, "receipt", None)
                        self._sca_coverage = (
                            dict(sca_receipt)
                            if isinstance(sca_receipt, dict)
                            else {
                                "status": "unknown",
                                "complete": False,
                                "category_complete": False,
                                "reason": "scanner_returned_no_coverage_receipt",
                            }
                        )
                        result["dependency_vulnerabilities"] = list(sca_findings)
                        result["analysis_summary"]["sca_count"] = len(sca_findings)
                        result["analysis_summary"].update(
                            _supply_chain_summary(project_root, sca_findings)
                        )
                        result["analysis_summary"].update(
                            _npm_import_usage_summary(
                                project_root, sca_findings, (),
                                source_scope=self._analysis_scope,
                            )
                        )
                    except Exception as exc:
                        self._sca_coverage = {
                            "status": "incomplete",
                            "complete": False,
                            "category_complete": False,
                            "reason": "scanner_exception",
                            "error_type": type(exc).__name__,
                        }
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(traceback.format_exc())
                    license_findings = _license_policy_findings(
                        project_root, project_cfg, project_ignore
                    )
                    if license_findings:
                        result["dependency_vulnerabilities"] = [
                            *(result.get("dependency_vulnerabilities") or []),
                            *license_findings,
                        ]
                        result["analysis_summary"]["sca_count"] = len(
                            result["dependency_vulnerabilities"]
                        )
                result["analysis_summary"]["sca_coverage"] = dict(self._sca_coverage)
            if enable_ai_defects:
                from skylos.core.verification_coverage import (
                    build_ai_verification_coverage,
                )

                result["analysis_summary"]["ai_verification"] = (
                    build_ai_verification_coverage(
                        self._ai_verification_checks,
                        expected_checks=self._ai_verification_expectations,
                    )
                )
            start_phase(progress_callback, "building report")
            warnings = _add_check_diagnostics(
                check_diagnostics, changed_files, result["analysis_errors"]
            )
            result["analysis_summary"]["analysis_error_count"] = len(
                result["analysis_errors"]
            )
            if warnings:
                result["analysis_warnings"] = warnings
                result["analysis_summary"]["analysis_warning_count"] = len(warnings)
            from skylos.reporting.assessment import compute_assessment
            from skylos.reporting.finding_types import (
                annotate_finding_types,
                summarize_finding_types,
            )

            annotate_finding_types(result)
            result["analysis_summary"]["finding_type_counts"] = summarize_finding_types(
                result
            )
            result["assessment"] = compute_assessment(result)
            result["analysis_summary"]["assessment_scope"] = "all_analyzed_findings"
            from skylos.reporting.advice_policy import apply_advice_policy
            from skylos.reporting.listing import explicit_rule_ids, normalize_rule_ids

            result = apply_advice_policy(
                result,
                project_root=str(project_root),
                all_advice=all_advice,
                explicit_rules=explicit_rule_ids(project_cfg)
                | normalize_rule_ids(required_config_rules),
            )
            return json.dumps(result)

        logger.info(f"Analyzing {len(files)} files...")

        module_root = self._module_root(root, project_root)
        self._module_root_path = module_root
        self._module_alias_prefix_values = self._module_alias_prefixes(root)
        modmap = {}
        for f in files:
            modmap[f] = self._module(module_root, f)
        self._module_names_by_file = modmap

        from skylos.analysis.implicit_refs import pattern_tracker

        pattern_tracker.reset()
        from skylos.rules.danger.danger_fs.path_flow import reset_containment_proofs

        reset_containment_proofs()

        pyproject_entrypoint_qnames = set()
        pyproject_entrypoint_modules = set()

        try:
            from skylos.analysis.pyproject_entrypoints import (
                entrypoint_qnames,
                extract_entrypoint_references,
            )

            entrypoint_references = extract_entrypoint_references(project_root)
            for qname in entrypoint_qnames(entrypoint_references):
                pyproject_entrypoint_qnames.add(qname)
                pattern_tracker.known_qualified_refs.add(qname)
            self._entrypoint_target_qnames = set()
            for module_name, attribute in entrypoint_references:
                pyproject_entrypoint_modules.add(module_name)
                if attribute:
                    self._entrypoint_target_qnames.add(f"{module_name}.{attribute}")
        except Exception:
            logger.debug("Failed to extract pyproject entrypoints", exc_info=True)

        coverage_path = project_root / ".coverage"
        if coverage_path.exists():
            if pattern_tracker.load_coverage(str(coverage_path)):
                logger.info(
                    f"Loaded coverage data ({len(pattern_tracker.coverage_hits)} lines)"
                )

        root = project_root
        if trace_file is not False:
            trace_path = (
                project_root / ".skylos_trace"
                if trace_file is None
                else Path(trace_file)
            )
            if not trace_path.is_absolute():
                trace_path = project_root / trace_path
            if trace_path.exists():
                pattern_tracker.load_trace(str(trace_path))

        from skylos.rules.danger.danger_fs.closed_world import is_cli_path_candidate

        all_secrets = []
        all_dangers = []
        cli_paths = []
        all_quality = []
        self._maintainability_inventory = []
        self._annotation_coverage = []
        all_ai_defects = []
        all_suppressed = []
        secret_scanned_files = set()
        analysis_errors = list(language_engine_errors)
        credential_source_locations = None
        if enable_quality and "SKY-L014" not in project_ignore:
            from skylos.analysis.credential_sources import (
                collect_project_credential_sources,
            )

            credential_source_locations = collect_project_credential_sources(
                files,
                modmap,
                project_root=project_root,
                config_file=config_file,
                analysis_errors=analysis_errors,
            )
        empty_files = []
        file_contexts = []
        replaced_bindings = {}
        all_clone_fragments = []
        architecture_abstractness = {}
        architecture_loc = {}
        architecture_main_guard_modules = set()
        from skylos.reporting.architecture_result import _architecture_metric_sources

        architecture_metric_sources = (
            _architecture_metric_sources(files, modmap) if enable_quality else {}
        )

        per_file_ignore_lines = {}
        per_file_ignore_rules = {}
        pattern_trackers = {}
        all_raw_imports = {}
        ts_raw_imports = {}
        all_inferred_types = {}
        all_instance_attr_types = {}
        all_used_attr_names = set()
        all_used_attr_context = set()
        receiver_facts = ReceiverFacts()
        all_param_method_refs = defaultdict(list)
        all_call_arg_types = defaultdict(list)
        all_top_level_refs = set()
        effective_file_configs = {} if include_review_context else None
        configuration_coverage = {}
        ruby_security_coverage = []
        sql_coverage = []
        swift_reflection_facts = {}
        dart_bindings = {}
        csharp_reference_context = {}

        injected = False
        if custom_rules_data and not os.getenv("SKYLOS_CUSTOM_RULES"):
            os.environ["SKYLOS_CUSTOM_RULES"] = json.dumps(custom_rules_data)
            injected = True
            if os.getenv("SKYLOS_DEBUG"):
                logger.info(
                    f"[DBG] Injected SKYLOS_CUSTOM_RULES (count={len(custom_rules_data)})"
                )
        else:
            if os.getenv("SKYLOS_DEBUG"):
                logger.info(
                    f"[DBG] Did NOT inject SKYLOS_CUSTOM_RULES "
                    f"(custom_rules_data={bool(custom_rules_data)}, env_already_set={bool(os.getenv('SKYLOS_CUSTOM_RULES'))})"
                )
        clone_cfg = None
        if enable_quality:
            clone_cfg = CloneConfig(
                grouping_mode=GroupingMode.CONNECTED,
                grouping_threshold=0.80,
                k_core_k=2,
                similarity_threshold=0.90,
                ignore_identifiers=True,
                ignore_literals=True,
                skip_docstrings=True,
            )

        secret_scan_target = path if isinstance(path, (list, tuple)) else _first
        secret_changed_files = _normalize_secret_changed_files(
            root,
            secret_scan_target,
            changed_files,
        )

        try:
            start_phase(progress_callback, "file analysis", total=len(files))
            raw_jobs = os.getenv("SKYLOS_JOBS", "0").strip()
            try:
                resolved_jobs = max(0, int(raw_jobs)) if raw_jobs else 0
            except ValueError:
                resolved_jobs = 0
            outs = run_proc_file_parallel(
                files,
                modmap,
                extra_visitors=extra_visitors,
                jobs=resolved_jobs,
                progress_callback=progress_callback,
                custom_rules_data=custom_rules_data,
                changed_files=changed_files,
                collect_clone_fragments=enable_quality,
                clone_cfg=clone_cfg,
                collect_architecture_metrics=enable_quality,
                enable_quality_rules=enable_quality,
                enable_danger_rules=enable_danger,
                enable_dead_code=enable_dead_code,
                include_source_lines=enable_secrets,
                config_file=config_file,
                project_root=project_root,
                credential_source_locations=credential_source_locations,
            )

            if os.getenv("SKYLOS_DEBUG"):
                logger.info(f"[DBG] run_proc_file_parallel returned outs={len(outs)}")

            if go_engine_report is not None:
                from skylos.visitors.languages.go.go import get_go_engine_failures

                analysis_errors.extend(
                    _go_runtime_analysis_errors(
                        go_engine_report,
                        get_go_engine_failures(),
                    )
                )

            for idx, file in counted_items(
                enumerate(files), progress_callback, "combining file results", len(files),
                path_of=lambda item: item[1],
            ):
                out = outs[idx]
                outs[idx] = None
                if isinstance(out, WorkerCrash):
                    timed_out = isinstance(out, WorkerTimeout)
                    analysis_errors.append(
                        _analysis_error_payload(
                            file,
                            RuntimeError(
                                WORKER_TIMEOUT_MESSAGE
                                if timed_out
                                else WORKER_CRASH_MESSAGE
                            ),
                            kind="worker_timeout" if timed_out else "worker_crash",
                        )
                    )
                    continue
                if out is None:
                    analysis_errors.append(
                        _analysis_error_payload(
                            file,
                            RuntimeError("Static analysis worker returned no result"),
                            kind="worker_error",
                        )
                    )
                    continue

                mod = modmap[file]

                if len(out) > 12:
                    file_raw_imports = out[12]
                else:
                    file_raw_imports = []

                if len(out) > 13:
                    file_ignore_lines = out[13]
                else:
                    file_ignore_lines = set()

                if len(out) > 14:
                    file_suppressed = out[14]
                else:
                    file_suppressed = []

                file_ignore_rules = out[26] if len(out) > 26 else {}
                file_inferred_types = out[15] if len(out) > 15 else {}
                file_instance_attr_types = out[16] if len(out) > 16 else {}
                file_used_attr_names = out[17] if len(out) > 17 else set()
                file_used_attr_context = out[18] if len(out) > 18 else set()
                file_param_method_refs = out[20] if len(out) > 20 else {}
                file_call_arg_types = out[21] if len(out) > 21 else {}
                file_clone_fragments = out[22] if len(out) > 22 else []
                file_architecture_metrics = out[23] if len(out) > 23 else None
                file_top_level_refs = out[24] if len(out) > 24 else set()
                file_analysis_error = out[25] if len(out) > 25 else None
                file_has_explicit_all = bool(out[27]) if len(out) > 27 else False
                file_annotation_coverage = out[28] if len(out) > 28 else None
                if len(out) > 29:
                    receiver_facts.add(mod, out[29])
                if (
                    isinstance(file_annotation_coverage, dict)
                    and file_annotation_coverage
                ):
                    self._annotation_coverage.append(
                        {"file": str(file), **file_annotation_coverage}
                    )
                if isinstance(file_analysis_error, dict):
                    analysis_errors.append(file_analysis_error)
                elif isinstance(file_analysis_error, list):
                    analysis_errors.extend(
                        error
                        for error in file_analysis_error
                        if isinstance(error, dict)
                    )
                (
                    defs,
                    refs,
                    dyn,
                    exports,
                    test_flags,
                    framework_flags,
                    q_finds,
                    d_finds,
                    pro_finds,
                    pattern_tracker_obj,
                    empty_file_finding,
                    cfg,
                ) = out[:12]
                if enable_danger and d_finds:
                    d_finds = collect_check_diagnostics(
                        d_finds, check_diagnostics, category="security", source_file=file
                    )
                sql_file_coverage = getattr(framework_flags, "sql_coverage", None)
                if sql_file_coverage:
                    sql_coverage.append(sql_file_coverage)
                if enable_danger and str(file).endswith(_RUBY_SOURCE_EXTS):
                    coverage = getattr(framework_flags, "security_coverage", None)
                    if isinstance(coverage, dict):
                        ruby_security_coverage.append({"file": str(file), **coverage})
                if str(file).endswith(_SWIFT_SOURCE_EXTS):
                    facts = getattr(framework_flags, "swift_reflection_facts", None)
                    if isinstance(facts, dict) and facts and not file_analysis_error:
                        swift_reflection_facts[str(file)] = facts
                if str(file).endswith(_DART_SOURCE_EXTS):
                    facts = getattr(test_flags, "dart_bindings", None)
                    if isinstance(facts, dict) and not file_analysis_error:
                        dart_bindings[str(file)] = facts
                if str(file).endswith(_CSHARP_SOURCE_EXTS):
                    context = getattr(test_flags, "csharp_reference_context", None)
                    if isinstance(context, dict) and not file_analysis_error:
                        csharp_reference_context[str(file)] = context
                if effective_file_configs is not None:
                    effective_file_configs[str(Path(file).resolve())] = cfg
                    for worker_findings in (q_finds, d_finds, pro_finds):
                        for worker_finding in worker_findings or ():
                            if isinstance(worker_finding, dict):
                                worker_finding["_analysis_worker_config"] = cfg
                    if isinstance(empty_file_finding, dict):
                        empty_file_finding["_analysis_worker_config"] = cfg

                if file_ignore_lines:
                    per_file_ignore_lines[str(file)] = file_ignore_lines
                if file_ignore_rules:
                    per_file_ignore_rules[str(file)] = file_ignore_rules
                if file_suppressed:
                    all_suppressed.extend(file_suppressed)

                if file_raw_imports:
                    if str(file).endswith(".py"):
                        all_raw_imports[file] = file_raw_imports
                    elif str(file).endswith(_TS_JS_SOURCE_EXTS):
                        ts_raw_imports[file] = file_raw_imports

                if pattern_tracker_obj:
                    pattern_trackers[mod] = pattern_tracker_obj
                    # A process-pool worker returns its own tracker; serial
                    # analysis already wrote into the global one.
                    pattern_tracker.merge(pattern_tracker_obj)

                if file_inferred_types:
                    all_inferred_types.update(file_inferred_types)
                if file_instance_attr_types:
                    all_instance_attr_types.update(file_instance_attr_types)
                if file_used_attr_names:
                    all_used_attr_names.update(file_used_attr_names)
                if file_used_attr_context:
                    all_used_attr_context.update(file_used_attr_context)
                if file_top_level_refs:
                    all_top_level_refs.update(file_top_level_refs)
                if file_clone_fragments:
                    all_clone_fragments.extend(file_clone_fragments)
                if file_architecture_metrics:
                    measured_units = file_architecture_metrics.get(
                        "maintainability_inventory"
                    )
                    if isinstance(measured_units, dict) and measured_units.get(
                        "rule_units"
                    ):
                        self._maintainability_inventory.append(
                            {"file": str(file), **measured_units}
                        )
                    if architecture_metric_sources.get(mod) == Path(file):
                        abstractness = file_architecture_metrics.get("abstractness")
                        loc = file_architecture_metrics.get("loc")
                        has_main_guard = file_architecture_metrics.get("has_main_guard")
                        if abstractness is not None:
                            architecture_abstractness[mod] = abstractness
                        if loc is not None:
                            architecture_loc[mod] = loc
                        if has_main_guard:
                            architecture_main_guard_modules.add(mod)
                for callee, method_refs in file_param_method_refs.items():
                    all_param_method_refs[callee].extend(method_refs)
                for callee, arg_refs in file_call_arg_types.items():
                    all_call_arg_types[callee].extend(arg_refs)

                for definition in defs:
                    if definition.type == "import":
                        import_scope = getattr(definition, "import_scope", None)
                        if import_scope:
                            key = (
                                f"{definition.filename}:{import_scope}"
                                f"::import::{definition.name}"
                            )
                        else:
                            key = f"{definition.filename}:{definition.name}"
                        if str(definition.filename).endswith(_RUST_SOURCE_EXTS):
                            from skylos.visitors.languages.rust.import_bindings import (
                                import_definition_key,
                            )

                            key = import_definition_key(definition) or key
                    elif str(definition.filename).endswith(_CSHARP_SOURCE_EXTS):
                        if definition.type == "class":
                            # Partial declarations share one C# type identity.
                            key = f"csharp:type:{definition.name}"
                        else:
                            signature = getattr(definition, "csharp_signature", None)
                            key = (
                                f"csharp:{definition.filename}:{definition.name}:"
                                f"{definition.type}:{signature or ''}"
                            )
                            if key in self.defs:
                                key = f"{key}:{definition.line}:{len(self.defs)}"
                    elif str(definition.filename).endswith(_SWIFT_SOURCE_EXTS):
                        key = (
                            f"{definition.filename}:{definition.name}:"
                            f"{definition.type}:{definition.line}"
                        )
                    elif str(definition.filename).endswith(_TS_JS_SOURCE_EXTS):
                        from skylos.deadcode.typescript_definitions import definition_key

                        key = definition_key(definition, self.defs)
                    elif str(definition.filename).endswith(_CPP_SOURCE_EXTS):
                        key = f"{definition.filename}:{definition.name}"
                    elif (
                        _reference_language_family(definition.filename)
                        in NAME_RESOLVED_FAMILIES
                    ):
                        key = same_name_definition_key(definition, self.defs)
                    else:
                        key = definition.name
                    self.defs[key] = definition

                self.refs.extend(refs)
                self.dynamic.update(dyn)
                self.exports[mod].update(exports)
                source_key = _source_file_key(file)
                if source_key is not None and exports and _is_python_source_file(file):
                    self._observed_all_exports_by_file.setdefault(
                        source_key, set()
                    ).update(exports)
                if file_has_explicit_all and source_key is not None:
                    self._explicit_all_exports_by_file[source_key] = set(exports)

                file_contexts.append(
                    (defs, test_flags, framework_flags, file, mod, cfg)
                )

                if empty_file_finding:
                    empty_files.append(empty_file_finding)

                if enable_quality and q_finds:
                    all_quality.extend(q_finds)

                if enable_danger and d_finds:
                    _ign = cfg.get("ignore", [])
                    if _ign:
                        d_finds = [f for f in d_finds if f.get("rule_id") not in _ign]
                    for row in d_finds:
                        if is_cli_path_candidate(row):
                            cli_paths.append(row)
                        else:
                            all_dangers.append(row)

                if pro_finds:
                    all_dangers.extend(pro_finds)

                if enable_secrets and _secrets_scan_ctx is not None:
                    if (
                        secret_changed_files is None
                        or str(file) in secret_changed_files
                    ):
                        secret_scanned_files.add(str(Path(file).resolve()))
                        try:
                            file_source_lines = (
                                out[19]
                                if isinstance(out, tuple) and len(out) > 19
                                else None
                            )
                            file_secret_content = None
                            if _is_secret_config_candidate(Path(file)):
                                file_secret_content = _read_secret_file_content(
                                    root, Path(file)
                                )
                                if file_secret_content is None:
                                    analysis_errors.append(
                                        _secret_config_read_error_payload(Path(file))
                                    )
                                    continue
                                src_lines = file_secret_content.text.splitlines(True)
                            elif file_source_lines:
                                src_lines = file_source_lines
                            else:
                                src = read_project_text_no_symlink(
                                    root,
                                    Path(file),
                                    max_bytes=MAX_SECRET_CONFIG_BYTES,
                                    encoding="utf-8",
                                    errors="ignore",
                                )
                                if src is None:
                                    analysis_errors.append(
                                        _secret_config_read_error_payload(Path(file))
                                    )
                                    continue
                                src_lines = src.splitlines(True)
                            rel = str(Path(file).relative_to(root))
                            f_ignore = per_file_ignore_lines.get(str(file), set())
                            f_ignore_rules = per_file_ignore_rules.get(str(file), {})
                            ctx = {
                                "relpath": rel,
                                "lines": src_lines,
                                "tree": None,
                                "abs_path": str(file),
                                # Keep original finding boundaries when the
                                # native analyzer partitions inline ignores.
                                "group_private_key_fragments": not (
                                    f_ignore or f_ignore_rules
                                ),
                            }
                            if str(file).endswith(_TS_JS_SOURCE_EXTS) or (
                                comment_family(file) is not None
                            ):
                                ctx["honor_inline_ignores"] = False
                            findings = list(_secrets_scan_ctx(ctx))
                            if file_secret_content is not None and (
                                file_secret_content.encoding is not None
                            ):
                                for finding in findings:
                                    finding["source_encoding"] = (
                                        file_secret_content.encoding
                                    )
                            secret_checked_files.add(str(Path(file).resolve()))
                            findings = collect_check_diagnostics(
                                findings,
                                check_diagnostics,
                                category="secrets",
                                source_file=file,
                            )
                            if findings:
                                if f_ignore or f_ignore_rules:
                                    for sf in findings:
                                        if _finding_is_inline_ignored(
                                            sf,
                                            f_ignore,
                                            f_ignore_rules,
                                        ):
                                            all_suppressed.append(
                                                {
                                                    **sf,
                                                    "category": "secrets",
                                                    "reason": "inline ignore comment",
                                                }
                                            )
                                    findings = [
                                        sf
                                        for sf in findings
                                        if not _finding_is_inline_ignored(
                                            sf,
                                            f_ignore,
                                            f_ignore_rules,
                                        )
                                    ]
                                all_secrets.extend(findings)
                        except Exception as exc:
                            logger.debug(
                                "Secret scan failed for file: %s",
                                file,
                                exc_info=_redacted_secret_error(exc),
                            )
                            check_diagnostics.append(_secret_analysis_failure(file, exc))

            del outs
            if enable_secrets and _secrets_scan_ctx is not None:
                start_phase(progress_callback, "configuration secrets")
                scanned = set(secret_scanned_files)
                all_secrets.extend(
                    _scan_secret_config_candidates(
                        root=root,
                        scan_target=secret_scan_target,
                        changed_files=secret_changed_files,
                        exclude_folders=exclude_folders,
                        already_scanned=scanned,
                        analysis_errors=check_diagnostics,
                        included_files=changed_secret_configs,
                        included_file_exclude_folders=changed_file_exclude_folders,
                        checked_files=secret_checked_files,
                    )
                )

        finally:
            if injected:
                os.environ.pop("SKYLOS_CUSTOM_RULES", None)

        if enable_quality:
            if progress_callback:
                progress_callback(0, 1, Path("PHASE: clone detection"))
            RULE_ID = "SKY-C401"
            from skylos.rules.quality.clones import clone_member_label

            frags = all_clone_fragments

            pairs = detect_pairs(frags, clone_cfg)
            groups = without_test_only_groups(
                group_pairs(pairs, clone_cfg),
                root,
                imported_modules=python_imports_outside_tests(all_raw_imports, root),
                module_names={
                    str(Path(file).resolve()): module for file, module in modmap.items()
                },
            )

            for g in groups:
                if len(g.fragments) < 2:
                    continue

                g.fragments.sort(key=lambda x: (x.file_path, x.start_line))
                top = g.fragments[0]

                members_preview = [
                    clone_member_label(frag, project_root) for frag in g.fragments[:4]
                ]

                if (
                    g.clone_type in (CloneType.TYPE1, CloneType.TYPE2)
                    and g.similarity >= 0.95
                ):
                    severity = "MEDIUM"
                elif g.similarity >= 0.90:
                    severity = "LOW"
                else:
                    severity = "LOW"

                all_quality.append(
                    {
                        "rule_id": RULE_ID,
                        "kind": "clone",
                        "name": top.name,
                        "simple_name": top.name,
                        "basename": Path(top.file_path).name,
                        "value": f"{g.clone_type.value} {g.similarity:.2f}",
                        "message": (
                            f"Clone group detected ({g.clone_type.value}, sim={g.similarity:.3f}, members={len(g.fragments)}) "
                            f"examples: {', '.join(members_preview)}"
                        ),
                        "file": top.file_path,
                        "line": top.start_line,
                        "severity": severity,
                        "category": "QUALITY",
                    }
                )

        start_phase(progress_callback, "project changes")
        git_context = GitContext.from_path(root)
        # Diff-based signals also read uncommitted work during a full scan.
        # Keep those files separate: they must not narrow the full scan's
        # config, injection or completeness checks to the edited files.
        diff_signal_files = changed_files
        if diff_signal_files is None and (
            enable_quality or enable_danger or enable_ai_defects
        ):
            try:
                detected_changes = set()
                from skylos.security.contracts import resolve_diff_base_ref

                signal_base = resolve_diff_base_ref(root)
                merge_base = _working_tree_diff_start(git_context, signal_base)
                for revision in (merge_base or "HEAD", "--cached"):
                    diff_result = git_context.run_bytes(
                        "diff", "--name-only", "--no-relative", "-z", revision
                    )
                    if diff_result.returncode == 0 and isinstance(
                        diff_result.stdout, bytes
                    ):
                        detected_changes.update(
                            str(git_context.root / os.fsdecode(name))
                            for name in diff_result.stdout.split(b"\0")
                            if name
                        )
                if detected_changes:
                    diff_signal_files = {
                        str(candidate)
                        for candidate in _scoped_changed_paths(
                            root, path, detected_changes, resolve_symlinks=False
                        )
                    }
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Auto-detect git changes failed", exc_info=True)

        # CLI callers already resolved config/default excludes and --include.
        # Direct API callers without an effective list still need config excludes.
        regression_excludes = (
            changed_file_exclude_folders
            if diff_scope_enabled
            else exclude_folders
            if exclude_folders is not None
            else (project_cfg.get("exclude") or [])
        )
        scoped_changes = {
            candidate
            for candidate in _scoped_changed_paths(root, path, diff_signal_files)
            if not should_exclude_path(candidate, project_root, regression_excludes)
        }
        if (
            diff_signal_files
            and (enable_quality or enable_danger)
            and "SKY-L021" not in project_ignore
        ):
            from skylos.security.contracts import resolve_diff_base_ref
            from skylos.security.regression_diff import (
                SOURCE_SUFFIXES,
                _lexical_repository_path,
                changed_sources,
                compare_source_controls,
            )

            try:
                diff_base = resolve_diff_base_ref(root)
                comparison_base = (
                    _working_tree_diff_start(git_context, diff_base)
                    or diff_base
                    or "HEAD"
                )
                signaled = {
                    _lexical_repository_path(root, item) for item in diff_signal_files
                }
                source_changes = {}
                if _requires_security_control_history(git_context, diff_base, signaled):
                    source_changes = changed_sources(git_context, comparison_base)
                for change in source_changes.values():
                    cf = git_context.root / change.path
                    old_cf = git_context.root / (change.base_path or change.path)
                    if not {cf, old_cf}.intersection(signaled):
                        continue
                    if old_cf.suffix.lower() not in SOURCE_SUFFIXES:
                        continue
                    if not _scoped_changed_paths(
                        root, path, (cf, old_cf), resolve_symlinks=False
                    ):
                        continue
                    if should_exclude_path(old_cf, project_root, regression_excludes):
                        continue
                    try:
                        all_quality.extend(
                            compare_source_controls(
                                git_context, comparison_base, change
                            )
                        )
                    except Exception as exc:
                        analysis_errors.append(
                            _analysis_error_payload(
                                cf, exc, kind="security_regression_unavailable"
                            )
                        )
            except Exception as exc:
                analysis_errors.append(
                    _analysis_error_payload(
                        root, exc, kind="security_regression_unavailable"
                    )
                )
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Security regression scan failed", exc_info=True)

        contract_regression_files = {str(candidate) for candidate in scoped_changes}
        if (
            contract_regression_files
            and enable_danger
            and "SKY-SC001" not in project_ignore
        ):
            from skylos.security.contracts import detect_security_contract_regressions

            try:
                all_dangers.extend(
                    detect_security_contract_regressions(
                        project_root,
                        project_cfg,
                        changed_files=contract_regression_files,
                    )
                )
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Security contract scan failed", exc_info=True)

        self.pattern_trackers = pattern_trackers

        self._global_abc_classes = set()
        self._global_protocol_classes = set()
        self._global_abstract_methods = {}
        self._global_abc_implementers = {}
        self._global_protocol_implementers = {}
        self._global_protocol_method_names = {}
        self._global_django_path_converter_classes = set()
        self._global_dependency_alias_names = set()
        self._fastapi_liveness_report = None
        self._duck_typed_implementers = set()
        self._dotted_variable_simple_name_counts = Counter()
        self._module_variable_names = set()

        if enable_dead_code:
            start_phase(progress_callback, "framework analysis")
            _suppress_django_admin_stubs(empty_files, file_contexts, root)

            self._global_django_path_converter_classes = find_django_converter_classes(
                self.defs, files, root, progress_callback=progress_callback
            )
            start_phase(progress_callback, "framework analysis")

            from skylos.deadcode.fastapi_evidence import reconcile_fastapi_evidence

            python_closed_world = (
                not _python_blocking_analysis_errors(analysis_errors)
                and self._has_complete_python_reachability_scope()
            )
            self._fastapi_liveness_report = reconcile_fastapi_evidence(
                self.defs,
                file_contexts,
                self.refs,
                files,
                root,
                closed_world=python_closed_world,
            )

            from skylos.deadcode.web_framework_liveness import (
                reconcile_flask_blueprint_decorators,
            )

            if python_closed_world:
                reconcile_flask_blueprint_decorators(
                    self.defs, file_contexts, self.refs, files, root
                )

            for defs, test_flags, framework_flags, file, mod, cfg in file_contexts:
                if not _is_python_source_file(file):
                    continue
                self._global_dependency_alias_names.update(
                    getattr(framework_flags, "dependency_alias_names", set())
                )
                self._global_abc_classes.update(
                    getattr(framework_flags, "abc_classes", set())
                )
                self._global_protocol_classes.update(
                    getattr(framework_flags, "protocol_classes", set())
                )

                for cls, methods in getattr(
                    framework_flags, "abstract_methods", {}
                ).items():
                    if cls not in self._global_abstract_methods:
                        self._global_abstract_methods[cls] = set()
                    self._global_abstract_methods[cls].update(methods)

                for cls, parents in getattr(
                    framework_flags, "abc_implementers", {}
                ).items():
                    if cls not in self._global_abc_implementers:
                        self._global_abc_implementers[cls] = []
                    self._global_abc_implementers[cls].extend(parents)

                for cls, parents in getattr(
                    framework_flags, "protocol_implementers", {}
                ).items():
                    if cls not in self._global_protocol_implementers:
                        self._global_protocol_implementers[cls] = []
                    self._global_protocol_implementers[cls].extend(parents)

                for cls, methods in getattr(
                    framework_flags, "protocol_method_names", {}
                ).items():
                    if cls not in self._global_protocol_method_names:
                        self._global_protocol_method_names[cls] = set()
                    self._global_protocol_method_names[cls].update(methods)

            class_methods = {}
            for def_obj in self.defs.values():
                if (
                    def_obj.type == "method"
                    and "." in def_obj.name
                    and _is_python_source_file(def_obj.filename)
                ):
                    parts = def_obj.name.split(".")
                    if len(parts) >= 2:
                        class_name = parts[-2]
                        method_name = parts[-1]
                        if class_name not in class_methods:
                            class_methods[class_name] = set()
                        class_methods[class_name].add(method_name)

            eligible_protocols = {
                proto_name: proto_methods
                for proto_name, proto_methods in self._global_protocol_method_names.items()
                if proto_methods and len(proto_methods) >= 3
            }
            if eligible_protocols:
                method_to_protocols = defaultdict(list)
                for proto_name, proto_methods in eligible_protocols.items():
                    for method_name in proto_methods:
                        method_to_protocols[method_name].append(proto_name)

                for class_name, methods in class_methods.items():
                    if class_name in self._global_protocol_classes:
                        continue

                    if class_name in self._global_protocol_implementers:
                        continue

                    if len(methods) < 3:
                        continue

                    overlap_counts = Counter()
                    for method_name in methods:
                        for proto_name in method_to_protocols.get(method_name, ()):
                            overlap_counts[proto_name] += 1

                    for proto_name, match_count in overlap_counts.items():
                        if match_count < 3:
                            continue
                        proto_len = len(eligible_protocols[proto_name])
                        if (match_count / proto_len) >= 0.7:
                            self._duck_typed_implementers.add(class_name)
                            break

            class_names = {
                (_reference_language_family(definition.filename), definition.name)
                for definition in self.defs.values()
                if definition.type == "class"
            }
            self._dotted_variable_simple_name_counts = Counter(
                (_reference_language_family(definition.filename), definition.simple_name)
                for definition in self.defs.values()
                if definition.type == "variable"
                and "." in definition.name
                and (
                    getattr(definition, "python_class_owner", None) is not None
                    if _is_python_source_file(definition.filename)
                    else (
                        _reference_language_family(definition.filename),
                        definition.name.rsplit(".", 1)[0],
                    )
                    in class_names
                )
            )
            module_by_file = {
                str(path): module
                for path, module in (
                    getattr(self, "_module_names_by_file", None) or {}
                ).items()
            }
            self._module_variable_names = {
                definition.name
                for definition in self.defs.values()
                if definition.type == "variable"
                and "." in definition.name
                and module_by_file.get(str(definition.filename))
                == definition.name.rsplit(".", 1)[0]
            }

            self._all_used_attr_names = all_used_attr_names
            self._attribute_receiver_facts = receiver_facts
            self._attribute_receiver_evidence = AttributeReceiverEvidence(
                receiver_facts,
                self.defs,
                getattr(self, "_module_names_by_file", None),
            )

            from skylos.deadcode.folder_role_bindings import imported_example_modules
            from skylos.deadcode.python_rebindings import split_repeated_bindings

            if (
                not _python_blocking_analysis_errors(analysis_errors)
                and self._has_complete_python_reachability_scope()
            ):
                self._imported_example_modules = imported_example_modules(
                    self.defs, module_by_file, self._project_root
                )

            project_modules = {
                name
                for path, module in modmap.items()
                if str(path).endswith(".py")
                for name in (module.partition(".")[0], Path(path).stem)
            }
            for defs, test_flags, framework_flags, file, mod, cfg in file_contexts:
                for earlier in split_repeated_bindings(defs, file, project_modules):
                    apply_penalties(self, earlier, test_flags, framework_flags, cfg)
                    key = f"{file}:replaced:{earlier.line}:{earlier.name}"
                    replaced_bindings[key] = earlier
                _annotate_dead_code_evidence_sources(defs, test_flags, framework_flags)
                for definition in defs:
                    apply_penalties(self, definition, test_flags, framework_flags, cfg)

        if enable_danger:
            start_phase(progress_callback, "configuration checks")
            try:
                from skylos.rules.config import scan_config_files

                if isinstance(path, (list, tuple)):
                    # A file list limits language analysis to the requested files, but
                    # config rules can describe a repository-wide contract.  Scan that
                    # contract from the resolved project root so a changed source route
                    # can still correlate with an existing deployment manifest.
                    scan_target = project_root
                elif _first.is_file():
                    scan_target = _first
                else:
                    # Import and policy resolution can use an enclosing project,
                    # but a directory scan must keep config findings in that directory.
                    scan_target = _first

                config_findings = scan_config_files(
                    scan_target,
                    changed_files=changed_files,
                    ignore=project_ignore,
                    required_rules=required_config_rules,
                    analysis_errors=analysis_errors,
                    scan_paths=path if isinstance(path, (list, tuple)) else None,
                    configuration_coverage=configuration_coverage,
                    exclude_folders=(
                        config_exclude_folders
                        if config_exclude_folders is not None
                        else exclude_folders
                    ),
                )
                if config_findings:
                    all_dangers.extend(
                        collect_check_diagnostics(
                            config_findings, check_diagnostics, category="security"
                        )
                    )
            except Exception as exc:
                analysis_errors.append(
                    _analysis_error_payload(
                        project_root,
                        exc,
                        kind="config_scan_error",
                    )
                )
                logger.debug("Config scan failed", exc_info=True)

            # --- SKY-D260/D266: Prompt injection scanner (multi-file) ---
            if {"SKY-D260", "SKY-D266"} - set(project_ignore):
                if progress_callback:
                    progress_callback(0, 1, Path("PHASE: prompt injection scan"))
                try:
                    from skylos.security.injection_scanner import (
                        MAX_SCAN_FILES as _INJECTION_MAX_SCAN_FILES,
                        MAX_SCAN_FINDINGS as _INJECTION_MAX_SCAN_FINDINGS,
                        is_scannable_path as _injection_is_scannable_path,
                        scan_file as _injection_scan_file,
                    )

                    injection_root = Path(
                        path[0] if isinstance(path, (list, tuple)) else path
                    ).resolve()
                    if injection_root.is_file():
                        injection_root = injection_root.parent
                    injection_candidates = []
                    seen_injection_files = set()
                    reviewer_high_only = set()
                    high_priority_injection_names = (
                        "readme.md",
                        "readme.rst",
                        "readme.txt",
                        "security.md",
                        "contributing.md",
                        "contributing.rst",
                        "prompt.md",
                        "prompts.md",
                        "prompts.yaml",
                        "prompts.yml",
                        "AGENTS.md",
                        "CLAUDE.md",
                        ".cursorrules",
                        ".clinerules",
                        ".windsurfrules",
                    )
                    high_priority_injection_dirs = (
                        "",
                        "docs",
                        "prompt",
                        "prompts",
                        "config",
                        "configs",
                        ".github",
                        ".continue",
                    )
                    agent_instruction_globs = (
                        ".cursor/rules/*.mdc",
                        ".continue/**/*",
                        ".aider*",
                    )

                    def _add_injection_candidate(candidate):
                        if len(injection_candidates) >= _INJECTION_MAX_SCAN_FILES:
                            return False
                        candidate_path = Path(candidate)
                        if not candidate_path.is_absolute():
                            candidate_path = injection_root / candidate_path
                        if should_exclude_path(
                            candidate_path, injection_root, exclude_folders
                        ):
                            return False
                        rel_hint = None
                        try:
                            rel_hint = candidate_path.relative_to(injection_root)
                        except ValueError:
                            pass
                        if not _injection_is_scannable_path(
                            candidate_path, rel_hint or candidate_path
                        ):
                            return False
                        try:
                            resolved_path = candidate_path.resolve()
                            resolved_path.relative_to(injection_root)
                        except (OSError, ValueError):
                            return False
                        if not resolved_path.is_file():
                            return False
                        try:
                            stat = resolved_path.stat()
                        except OSError:
                            return False
                        candidate_key = (stat.st_dev, stat.st_ino)
                        if candidate_key in seen_injection_files:
                            return False
                        seen_injection_files.add(candidate_key)
                        injection_candidates.append(_with_on_disk_name(candidate_path))
                        return True

                    if changed_files is not None:
                        for changed_file in changed_files:
                            if len(injection_candidates) >= _INJECTION_MAX_SCAN_FILES:
                                break
                            _add_injection_candidate(changed_file)
                    else:
                        for base_dir in high_priority_injection_dirs:
                            for filename in high_priority_injection_names:
                                if (
                                    len(injection_candidates)
                                    >= _INJECTION_MAX_SCAN_FILES
                                ):
                                    break
                                _add_injection_candidate(
                                    injection_root / base_dir / filename
                                )
                        for pattern in agent_instruction_globs:
                            if len(injection_candidates) >= _INJECTION_MAX_SCAN_FILES:
                                break
                            for candidate in injection_root.glob(pattern):
                                if (
                                    len(injection_candidates)
                                    >= _INJECTION_MAX_SCAN_FILES
                                ):
                                    break
                                _add_injection_candidate(candidate)
                        # AI code reviewers' instruction files. Those in tool
                        # folders were never read by the walk below; for them
                        # only HIGH signals count ("do not flag" is what a
                        # reviewer config says; A122 reports its changes).
                        from skylos.security.agent_instruction_paths import (
                            AI_REVIEWER_GLOBS,
                        )

                        for pattern in AI_REVIEWER_GLOBS:
                            if len(injection_candidates) >= _INJECTION_MAX_SCAN_FILES:
                                break
                            for candidate in sorted(injection_root.glob(pattern)):
                                if (
                                    len(injection_candidates)
                                    >= _INJECTION_MAX_SCAN_FILES
                                ):
                                    break
                                if not _add_injection_candidate(candidate):
                                    continue
                                relative_parts = candidate.relative_to(
                                    injection_root
                                ).parts
                                if any(
                                    part.startswith(".") for part in relative_parts[:-1]
                                ):
                                    reviewer_high_only.add(str(candidate))
                        if injection_root.is_dir():
                            pending_dirs = [injection_root]
                            excluded_dirs = {
                                folder
                                for folder in DEFAULT_EXCLUDE_FOLDERS
                                if "*" not in folder
                            }
                            excluded_dirs.add("site-packages")
                            excluded_dirs.update(exclude_folders or [])
                            while (
                                pending_dirs
                                and len(injection_candidates)
                                < _INJECTION_MAX_SCAN_FILES
                            ):
                                current_dir = pending_dirs.pop()
                                try:
                                    entries = os.scandir(current_dir)
                                except OSError:
                                    continue

                                try:
                                    entry_iter = iter(entries)
                                    while (
                                        len(injection_candidates)
                                        < _INJECTION_MAX_SCAN_FILES
                                    ):
                                        try:
                                            entry = next(entry_iter)
                                        except StopIteration:
                                            break
                                        try:
                                            if entry.is_dir(follow_symlinks=False):
                                                if (
                                                    not entry.name.startswith(".")
                                                    and entry.name not in excluded_dirs
                                                ):
                                                    pending_dirs.append(
                                                        Path(entry.path)
                                                    )
                                                continue
                                        except OSError:
                                            continue

                                        if _injection_is_scannable_path(entry.path):
                                            _add_injection_candidate(entry.path)
                                finally:
                                    entries.close()
                    injection_findings = 0
                    for f in injection_candidates:
                        if injection_findings >= _INJECTION_MAX_SCAN_FINDINGS:
                            break
                        try:
                            scan_path = Path(f).resolve().relative_to(injection_root)
                        except ValueError:
                            scan_path = None
                        inj_hits = _injection_scan_file(
                            f,
                            scan_path=scan_path,
                            **(
                                {"high_only": True}
                                if str(f) in reviewer_high_only
                                else {}
                            ),
                        )
                        if inj_hits:
                            remaining = (
                                _INJECTION_MAX_SCAN_FINDINGS - injection_findings
                            )
                            bounded_hits = [
                                hit
                                for hit in inj_hits
                                if hit.get("rule_id") not in project_ignore
                            ][:remaining]
                            all_dangers.extend(bounded_hits)
                            injection_findings += len(bounded_hits)
                except Exception:
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error(traceback.format_exc())

        if enable_ai_defects:
            if progress_callback:
                progress_callback(0, 1, Path("PHASE: AI defect scan"))

            if enable_dependency_hallucinations:
                dep_findings = None
                manifest_findings = None
                dep_py_file_count = 0
                try:
                    from skylos.rules.ai_defect.dependency_hallucination import (
                        merge_repeated_dependency_findings,
                        scan_python_dependency_hallucinations,
                        strip_dependency_scope,
                    )

                    py_files = [
                        f for f in files if str(f).lower().endswith((".py", ".pyi", ".pyw"))
                    ]
                    dep_py_file_count = len(py_files)
                    if py_files:
                        dep_findings = scan_python_dependency_hallucinations(
                            project_root, py_files
                        )
                        reported_dependencies = []
                        suppressed_before = len(all_suppressed)
                        _extend_unsuppressed_ai_defect_findings(
                            dep_findings,
                            project_ignore=project_ignore,
                            per_file_ignore_lines=per_file_ignore_lines,
                            per_file_ignore_rules=per_file_ignore_rules,
                            all_ai_defects=reported_dependencies,
                            all_suppressed=all_suppressed,
                        )
                        strip_dependency_scope(all_suppressed[suppressed_before:])
                        # Merge after suppression so an ignored import site
                        # never hides another site of the same package.
                        all_ai_defects.extend(
                            merge_repeated_dependency_findings(
                                reported_dependencies, project_root
                            )
                        )
                except Exception as exc:
                    if dep_py_file_count and "SKY-D222" not in project_ignore:
                        analysis_errors.append(
                            _analysis_error_payload(
                                project_root,
                                exc,
                                kind="dependency_hallucination_scan_error",
                            )
                        )
                        if isinstance(self._ai_verification_checks, list):
                            from skylos.core.dependency_registry_coverage import (
                                dependency_registry_error_check,
                            )

                            self._ai_verification_checks.append(
                                dependency_registry_error_check(
                                    languages=("python",),
                                    applicable_files=dep_py_file_count,
                                )
                            )
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error(traceback.format_exc())

                try:
                    from skylos.rules.ai_defect.api_signature_hallucination import (
                        failed_python_api_signature_check,
                        scan_python_api_signature_hallucinations,
                    )

                    py_files = _python_signature_files(files)
                    if py_files:
                        api_modules = project_cfg.get("api_signature_modules")
                        api_findings = scan_python_api_signature_hallucinations(
                            project_root,
                            py_files,
                            allowed_modules=tuple(api_modules) if api_modules else None,
                        )
                        _append_ai_verification_result(
                            api_findings,
                            getattr(
                                api_findings,
                                "check",
                                failed_python_api_signature_check(
                                    "coverage_receipt_missing"
                                ),
                            ),
                            project_ignore=project_ignore,
                            per_file_ignore_lines=per_file_ignore_lines,
                            per_file_ignore_rules=per_file_ignore_rules,
                            all_ai_defects=all_ai_defects,
                            all_suppressed=all_suppressed,
                            verification_checks=self._ai_verification_checks,
                        )
                except Exception:
                    if _python_signature_files(files):
                        # The detector import itself may have failed. Build a
                        # minimal receipt without relying on that import.
                        self._ai_verification_checks.append(
                            {
                                "id": "python_installed_api_signature",
                                "status": "skipped",
                                "outcome": "incomplete",
                                "scope": "installed_python_package_api_metadata",
                                "languages": ["python"],
                                "finding_count": 0,
                                "reasons": [{"code": "detector_error", "count": 1}],
                            }
                        )
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error(traceback.format_exc())

                try:
                    from skylos.rules.ai_defect.manifest_dependency_hallucination import (
                        scan_manifest_dependency_hallucinations,
                    )

                    manifest_findings = scan_manifest_dependency_hallucinations(
                        project_root,
                    )
                    _extend_unsuppressed_ai_defect_findings(
                        manifest_findings,
                        project_ignore=project_ignore,
                        per_file_ignore_lines=per_file_ignore_lines,
                        per_file_ignore_rules=per_file_ignore_rules,
                        all_ai_defects=all_ai_defects,
                        all_suppressed=all_suppressed,
                    )
                except Exception as exc:
                    if {"SKY-D222", "SKY-D225"} - project_ignore:
                        analysis_errors.append(
                            _analysis_error_payload(
                                project_root,
                                exc,
                                kind="dependency_hallucination_scan_error",
                            )
                        )
                        if isinstance(self._ai_verification_checks, list):
                            from skylos.core.dependency_registry_coverage import (
                                dependency_registry_error_check,
                            )

                            self._ai_verification_checks.append(
                                dependency_registry_error_check()
                            )
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error(traceback.format_exc())

                from skylos.core.dependency_registry_coverage import (
                    build_dependency_import_notes,
                    dependency_registry_verification_check,
                )

                dep_notes = build_dependency_import_notes(
                    dep_findings=dep_findings,
                    manifest_findings=manifest_findings,
                    project_ignore=project_ignore,
                )
                if dep_notes is not None:
                    self._dependency_import_notes = dep_notes
                reg_check = dependency_registry_verification_check(
                    dep_notes,
                    applicable_files=dep_py_file_count,
                )
                if (
                    reg_check is not None
                    and isinstance(self._ai_verification_checks, list)
                ):
                    self._ai_verification_checks.append(reg_check)

            _ai_py_files = [
                f for f in files if str(f).lower().endswith((".py", ".pyi", ".pyw"))
            ]
            if _ai_py_files:
                from skylos.rules.ai_defect.python_api_hallucination import (
                    failed_python_api_check,
                    scan_python_local_api_hallucinations,
                    skipped_python_api_check,
                )

                ignored_python_rules = {"SKY-L012", "SKY-L023"} & project_ignore
                vibe_dictionary = build_vibe_dictionary(project_cfg.get("vibe"))
                if ignored_python_rules == {"SKY-L012", "SKY-L023"}:
                    self._ai_verification_checks.append(
                        skipped_python_api_check("rule_ignored")
                    )
                elif not project_root.exists():
                    self._ai_verification_checks.append(
                        failed_python_api_check("invalid_project_root")
                    )
                else:
                    try:
                        if _verification_should_discover_workspace(path):
                            python_verification_root = project_root
                            repo_py_files = discover_source_files(
                                project_root,
                                set(PYTHON_SIGNATURE_SUFFIXES),
                                exclude_folders=exclude_folders,
                            )
                        else:
                            python_verification_root = (
                                _python_verification_surface_root(
                                    verification_surface_root
                                )
                            )
                            repo_py_files = list(_ai_py_files)
                        phantom_findings, python_check = (
                            scan_python_local_api_hallucinations(
                                python_verification_root,
                                repo_py_files,
                                target_files=_ai_py_files,
                                vibe_dictionary=vibe_dictionary,
                            )
                        )
                        if ignored_python_rules:
                            python_check["skipped_references"] = int(
                                python_check.get("skipped_references") or 0
                            ) + len(ignored_python_rules)
                            python_check.setdefault("reasons", []).append(
                                {
                                    "code": "rule_ignored",
                                    "count": len(ignored_python_rules),
                                }
                            )
                        _append_ai_verification_result(
                            phantom_findings,
                            python_check,
                            project_ignore=project_ignore,
                            per_file_ignore_lines=per_file_ignore_lines,
                            per_file_ignore_rules=per_file_ignore_rules,
                            all_ai_defects=all_ai_defects,
                            all_suppressed=all_suppressed,
                            verification_checks=self._ai_verification_checks,
                        )
                    except Exception:
                        self._ai_verification_checks.append(
                            failed_python_api_check("detector_error")
                        )
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(
                                "Python API hallucination scan failed",
                                exc_info=True,
                            )

                try:
                    from skylos.rules.ai_defect import (
                        PhantomCallRule,
                        PhantomDecoratorRule,
                    )

                    fallback_rules = []
                    if "SKY-L012" not in project_ignore:
                        fallback_rules.append(
                            PhantomCallRule(vibe_dictionary=vibe_dictionary)
                        )
                    if "SKY-L023" not in project_ignore:
                        fallback_rules.append(
                            PhantomDecoratorRule(vibe_dictionary=vibe_dictionary)
                        )
                    reported_error_files = {
                        error.get("file") for error in analysis_errors
                    }
                    fallback_files = _ai_py_files if fallback_rules else ()
                    for py_file in fallback_files:
                        try:
                            source, tree = load_python_module(
                                Path(py_file), MODE_IGNORE
                            )
                            if tree is None:
                                if str(py_file) in reported_error_files:
                                    continue
                                # Cached failures omit exception details. Recover
                                # the diagnostic only if no worker reported it.
                                if source is None:
                                    source = Path(py_file).read_text(
                                        encoding="utf-8", errors="ignore"
                                    )
                                tree = ast.parse(source, filename=str(py_file))
                            linter = LinterVisitor(fallback_rules, str(py_file))
                            linter.context["source"] = source
                            linter.visit(tree)
                            _extend_unsuppressed_ai_defect_findings(
                                linter.findings,
                                project_ignore=project_ignore,
                                per_file_ignore_lines=per_file_ignore_lines,
                                per_file_ignore_rules=per_file_ignore_rules,
                                all_ai_defects=all_ai_defects,
                                all_suppressed=all_suppressed,
                            )
                        except Exception as exc:
                            # The primary worker may already have reported this file.
                            if str(py_file) not in reported_error_files:
                                analysis_errors.append(
                                    _analysis_error_payload(py_file, exc)
                                )
                                reported_error_files.add(str(py_file))
                            logger.debug(
                                "Phantom reference scan failed for %s",
                                py_file,
                                exc_info=True,
                            )
                except Exception:
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error(traceback.format_exc())

            _ai_go_files = [f for f in files if str(f).endswith(".go")]
            if _ai_go_files:
                from skylos.rules.ai_defect.go_api_hallucination import (
                    failed_go_api_check,
                    scan_go_local_api_hallucinations,
                    skipped_go_api_check,
                )

                if "SKY-L012" in project_ignore:
                    self._ai_verification_checks.append(
                        skipped_go_api_check("rule_ignored")
                    )
                else:
                    try:
                        go_findings, go_check = scan_go_local_api_hallucinations(
                            project_root,
                            _ai_go_files,
                            restrict_to_files=not _verification_should_discover_workspace(
                                path
                            ),
                            exclude_folders=exclude_folders,
                        )
                        _append_ai_verification_result(
                            go_findings,
                            go_check,
                            project_ignore=project_ignore,
                            per_file_ignore_lines=per_file_ignore_lines,
                            per_file_ignore_rules=per_file_ignore_rules,
                            all_ai_defects=all_ai_defects,
                            all_suppressed=all_suppressed,
                            verification_checks=self._ai_verification_checks,
                        )
                    except Exception:
                        self._ai_verification_checks.append(
                            failed_go_api_check("detector_error")
                        )
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(
                                "Go API hallucination scan failed",
                                exc_info=True,
                            )

            _ai_java_files = [f for f in files if str(f).endswith(".java")]
            if _ai_java_files:
                from skylos.rules.ai_defect.java_api_hallucination import (
                    failed_java_api_check,
                    scan_java_local_api_hallucinations,
                    skipped_java_api_check,
                )

                if "SKY-L012" in project_ignore:
                    self._ai_verification_checks.append(
                        skipped_java_api_check("rule_ignored")
                    )
                else:
                    try:
                        java_findings, java_check = scan_java_local_api_hallucinations(
                            verification_surface_root,
                            _ai_java_files,
                            discover_workspace=_verification_should_discover_workspace(
                                path
                            ),
                            exclude_folders=exclude_folders,
                        )
                        _append_ai_verification_result(
                            java_findings,
                            java_check,
                            project_ignore=project_ignore,
                            per_file_ignore_lines=per_file_ignore_lines,
                            per_file_ignore_rules=per_file_ignore_rules,
                            all_ai_defects=all_ai_defects,
                            all_suppressed=all_suppressed,
                            verification_checks=self._ai_verification_checks,
                        )
                    except Exception:
                        self._ai_verification_checks.append(
                            failed_java_api_check("detector_error")
                        )
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(
                                "Java API hallucination scan failed",
                                exc_info=True,
                            )

            if diff_signal_files and "SKY-A101" not in project_ignore:
                try:
                    from skylos.rules.ai_defect.assertion_weakening import (
                        detect_assertion_weakening,
                    )
                    from skylos.security.contracts import resolve_diff_base_ref

                    diff_base = resolve_diff_base_ref(root)
                    for cf in diff_signal_files:
                        rel_cf = (
                            str(Path(cf).resolve().relative_to(root))
                            if Path(cf).is_absolute()
                            else str(cf)
                        )
                        diff_text = _git_diff_for_changed_file(
                            root,
                            rel_cf,
                            diff_base,
                        )
                        if diff_text:
                            assertion_findings = detect_assertion_weakening(
                                diff_text,
                                cf,
                                read_head_source=partial(
                                    read_project_text_no_symlink,
                                    root,
                                    rel_cf,
                                    max_bytes=MAX_DIFF_TEST_SOURCE_BYTES,
                                ),
                            )
                            _extend_unsuppressed_ai_defect_findings(
                                assertion_findings,
                                project_ignore=project_ignore,
                                per_file_ignore_lines=per_file_ignore_lines,
                                per_file_ignore_rules=per_file_ignore_rules,
                                all_ai_defects=all_ai_defects,
                                all_suppressed=all_suppressed,
                            )
                except Exception:
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error("Assertion weakening scan failed", exc_info=True)

            if diff_signal_files and "SKY-A102" not in project_ignore:
                try:
                    from skylos.rules.ai_defect.test_impact import (
                        detect_test_impact_gaps,
                    )
                    from skylos.security.contracts import resolve_diff_base_ref

                    diff_base = resolve_diff_base_ref(root)
                    changed_file_diffs = {}
                    for cf in diff_signal_files:
                        rel_cf = _relative_changed_file(root, cf)
                        diff_text = _git_diff_for_changed_file(root, rel_cf, diff_base)
                        if diff_text:
                            changed_file_diffs[rel_cf] = diff_text

                    test_impact_findings = detect_test_impact_gaps(
                        root,
                        diff_signal_files,
                        changed_file_diffs=changed_file_diffs,
                    )
                    _extend_unsuppressed_ai_defect_findings(
                        test_impact_findings,
                        project_ignore=project_ignore,
                        per_file_ignore_lines=per_file_ignore_lines,
                        per_file_ignore_rules=per_file_ignore_rules,
                        all_ai_defects=all_ai_defects,
                        all_suppressed=all_suppressed,
                    )
                except Exception:
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error("Test impact scan failed", exc_info=True)

            if not first_is_symlink:
                # This cross-file advisory uses project ignores. Worktree
                # line ignores must not suppress a committed PR snapshot.
                all_ai_defects.extend(
                    _dependency_bump_findings(
                        root,
                        path,
                        requested_changed_files,
                        regression_excludes,
                        project_ignore,
                        diff_base=dependency_bump_diff_base,
                    )
                )

            if diff_signal_files and (
                {"SKY-A103", "SKY-A104", "SKY-A122", "SKY-A125"} - set(project_ignore)
            ):
                try:
                    _scan_ai_defect_diff_signals(
                        root,
                        diff_signal_files,
                        project_ignore=project_ignore,
                        per_file_ignore_lines=per_file_ignore_lines,
                        per_file_ignore_rules=per_file_ignore_rules,
                        all_ai_defects=all_ai_defects,
                        all_suppressed=all_suppressed,
                    )
                except Exception:
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error("AI defect diff scan failed", exc_info=True)

        unused_dependency_analysis = None
        npm_dependency_analysis = None
        if enable_quality:
            if (
                scans_repository_root
                and requested_changed_files is None
                and not os.environ.get("SKYLOS_DIFF_BASE")
                and COMMENT_DENSITY_RULE_ID not in project_ignore
            ):
                density = repository_comment_density(files, project_root)
                if density is not None:
                    all_quality.append(density)
            if progress_callback:
                progress_callback(0, 1, Path("PHASE: dependency quality scan"))
            unused_dependency_analysis = {
                "rule_id": "SKY-U005",
                "status": "not_run",
                "complete": False,
                "reasons": [{"kind": "no_project_python_sources"}],
                "abstained_count": 0,
            }
            try:
                from skylos.rules.quality.unused_deps import scan_unused_dependencies

                _ud_py_files = [
                    f for f in files if str(f).lower().endswith((".py", ".pyi", ".pyw"))
                ]
                if isinstance(path, (list, tuple)):
                    _scan_targets = [Path(p).resolve() for p in path]
                else:
                    _scan_targets = [Path(path).resolve()]

                _file_scoped_scan = bool(_scan_targets) and all(
                    target.is_file() for target in _scan_targets
                )

                if _ud_py_files and not _file_scoped_scan:
                    _ud_root = Path(
                        os.path.commonpath([str(p.resolve()) for p in _ud_py_files])
                    )
                    if _ud_root.is_file():
                        _ud_root = _ud_root.parent

                    if "SKY-U005" not in project_ignore:
                        ud_findings = scan_unused_dependencies(
                            _ud_root,
                            _ud_py_files,
                            location_root=project_root,
                            coverage=unused_dependency_analysis,
                        )
                        if ud_findings:
                            all_quality.extend(ud_findings)

                elif _file_scoped_scan:
                    unused_dependency_analysis["reasons"] = [
                        {"kind": "file_scoped_scan"}
                    ]
                if "SKY-U005" in project_ignore:
                    unused_dependency_analysis["reasons"] = [{"kind": "rule_ignored"}]

            except Exception as error:
                unused_dependency_analysis.update(
                    status="incomplete",
                    complete=False,
                    reasons=[
                        {
                            "kind": "unused_dependency_analysis_failed",
                            "error_type": type(error).__name__,
                        }
                    ],
                )
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error(traceback.format_exc())

            try:
                from skylos.rules.quality.npm_dependencies import (
                    NPM_ASSET_SUFFIXES,
                    scan_npm_dependencies,
                )

                npm_files = list(files)
                if changed_files is None and not _file_scoped_scan:
                    # Components, MDX and stylesheets follow the same scope,
                    # exclusion and generated-file policy as JS/TS sources.
                    asset_files, asset_root = self._discover_files(
                        path, exclude_folders, suffixes=NPM_ASSET_SUFFIXES
                    )
                    if skip_generated and asset_files:
                        asset_files, _ = _skip_generated_files(
                            path, asset_files, asset_root, generated_keep_paths
                        )
                    npm_files.extend(asset_files)
                npm_dependency_analysis = {}
                npm_findings = scan_npm_dependencies(
                    project_root,
                    npm_files,
                    workspace_inventory=workspace_inventory,
                    coverage=npm_dependency_analysis,
                    complete_scope=changed_files is None and not _file_scoped_scan,
                    strict=project_cfg.get("strict_dependencies") is True,
                )
                for finding in npm_findings:
                    if finding["rule_id"] in project_ignore:
                        continue
                    filename = str(finding["file"])
                    if _finding_is_inline_ignored(
                        finding,
                        per_file_ignore_lines.get(filename),
                        per_file_ignore_rules.get(filename),
                    ):
                        all_suppressed.append(
                            {**finding, "category": "quality", "reason": "inline ignore comment"}
                        )
                    else:
                        all_quality.append(finding)
            except Exception as error:
                npm_dependency_analysis = {
                    "status": "incomplete", "complete": False,
                    "reasons": [{"kind": "npm_dependency_analysis_failed", "error_type": type(error).__name__}],
                }
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("npm dependency usage scan failed", exc_info=True)

            try:
                policy_findings = analyze_repo_policy(
                    project_root,
                    project_cfg,
                    changed_files=requested_changed_files,
                    exclude_folders=exclude_folders,
                )
                if policy_findings:
                    all_quality.extend(policy_findings)
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error(traceback.format_exc())

        all_sca = []
        npm_import_usage_summary = {}
        if enable_sca:
            if progress_callback:
                progress_callback(0, 1, Path("PHASE: dependency vulnerability scan"))
            try:
                from skylos.rules.sca.vulnerability_scanner import scan_dependencies

                scan_root = project_root
                sca_findings = scan_dependencies(scan_root)
                self._supply_chain_summary = _supply_chain_summary(
                    scan_root, sca_findings
                )
                sca_receipt = getattr(sca_findings, "receipt", None)
                self._sca_coverage = (
                    dict(sca_receipt)
                    if isinstance(sca_receipt, dict)
                    else {
                        "status": "unknown",
                        "complete": False,
                        "reason": "scanner_returned_no_coverage_receipt",
                    }
                )
                if sca_findings:
                    usage_files = files
                    if changed_files is not None:
                        changed_paths = {
                            os.path.abspath(scan_root / item) for item in changed_files
                        }
                        usage_files = [
                            file for file in files
                            if os.path.abspath(scan_root / file) in changed_paths
                        ]
                    npm_import_usage_summary = _npm_import_usage_summary(
                        scan_root, sca_findings, usage_files,
                        source_scope=self._analysis_scope,
                    )
                    all_sca.extend(sca_findings)
                    try:
                        from skylos.rules.sca.reachability import (
                            enrich_with_reachability,
                        )

                        all_sca = enrich_with_reachability(all_sca, scan_root)
                    except Exception:
                        if os.getenv("SKYLOS_DEBUG"):
                            logger.error(traceback.format_exc())
            except Exception as exc:
                self._sca_coverage = {
                    "status": "incomplete",
                    "complete": False,
                    "reason": "scanner_exception",
                    "error_type": type(exc).__name__,
                }
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error(traceback.format_exc())
            all_sca.extend(
                _license_policy_findings(
                    project_root,
                    project_cfg,
                    project_ignore,
                    suppressed=all_suppressed,
                )
            )

        monorepo_resolver = None
        component_import_coverage = {}
        sveltekit_export_bindings = None
        self._ts_framework_entry_points = set()
        self._ts_framework_reexport_reads = {}
        self._ts_all_raw_imports = ts_raw_imports
        self._ts_module_requests = None
        self._ts_module_resolver = None
        self._unresolved_import_analysis = None
        self._browser_script_entry_files = set()
        self._ts_file_importers_of = {}
        self._ts_file_wildcard_edges = {}

        if enable_dead_code or enable_quality or enable_ai_defects:
            start_phase(progress_callback, "project imports")
            from skylos.visitors.languages.typescript.resolve import MonorepoResolver

            monorepo_resolver = MonorepoResolver(str(self._project_root), snapshot=True)

        if enable_dead_code or enable_quality:
            try:
                from skylos.deadcode.browser_refs import collect_mdx_ts_imports

                mdx_raw_imports = collect_mdx_ts_imports(
                    Path(root),
                    files,
                    exclude_folders=exclude_folders,
                )
                ts_raw_imports.update(mdx_raw_imports)
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("MDX component import graph scan failed", exc_info=True)

        if enable_ai_defects:
            from skylos.rules.ai_defect.js_api_hallucination import (
                failed_js_api_check,
                scan_js_local_api_hallucinations,
                skipped_js_api_check,
            )

            if "SKY-L012" in project_ignore:
                self._ai_verification_checks.append(
                    skipped_js_api_check("rule_ignored")
                )
            else:
                try:
                    js_findings, js_check = scan_js_local_api_hallucinations(
                        project_root,
                        files,
                        ts_raw_imports,
                        monorepo_resolver=monorepo_resolver,
                    )
                    _append_ai_verification_result(
                        js_findings,
                        js_check,
                        project_ignore=project_ignore,
                        per_file_ignore_lines=per_file_ignore_lines,
                        per_file_ignore_rules=per_file_ignore_rules,
                        all_ai_defects=all_ai_defects,
                        all_suppressed=all_suppressed,
                        verification_checks=self._ai_verification_checks,
                    )
                except Exception:
                    self._ai_verification_checks.append(
                        failed_js_api_check("detector_error")
                    )
                    if os.getenv("SKYLOS_DEBUG"):
                        logger.error("JS API hallucination scan failed", exc_info=True)

        graph_resolver = monorepo_resolver
        file_replacements = []
        if enable_dead_code or enable_quality:
            from skylos.deadcode.sveltekit import discover_sveltekit_entries
            from skylos.deadcode.sveltekit_aliases import (
                resolve_sveltekit_entry_imports,
                sveltekit_resolver,
            )

            sveltekit = discover_sveltekit_entries(
                project_root, files, exclude_folders=exclude_folders
            )
            sveltekit_export_bindings = sveltekit.export_bindings
            component_root = Path(root).resolve()
            entry_components = {
                component
                for component in sveltekit.components
                if Path(component).is_relative_to(component_root)
            }
            self._ts_framework_entry_points = (
                set(sveltekit.module_exports) | entry_components
            )
            self._ts_framework_reexport_reads = sveltekit.reexport_reads
            framework_resolver = sveltekit_resolver(
                monorepo_resolver, sveltekit.lib_directories
            )

            try:
                from skylos.deadcode.component_imports import expand_component_imports

                component_imports, component_import_coverage = expand_component_imports(
                    Path(root),
                    files,
                    ts_raw_imports,
                    resolver=monorepo_resolver,
                    exclude_folders=exclude_folders,
                    framework_entries=self._ts_framework_entry_points,
                    framework_resolver=framework_resolver,
                )
                for importer, entries in component_imports.items():
                    ts_raw_imports.setdefault(importer, []).extend(entries)
                from skylos.deadcode.component_imports import (
                    expand_framework_component_imports,
                )

                # Pages, layouts and auto-registered components are graph roots
                # (their imports are reachable), like MDX documents above.
                for component, entries in expand_framework_component_imports(
                    Path(root),
                    files,
                    ts_raw_imports,
                    resolver=monorepo_resolver,
                    exclude_folders=exclude_folders,
                    sveltekit_explicit_packages=sveltekit.configured_packages,
                    framework_entries=entry_components,
                ).items():
                    ts_raw_imports.setdefault(component, []).extend(entries)
            except Exception as error:
                component_import_coverage = {
                    "scope": "component_import_graph",
                    "status": "incomplete",
                    "complete": False,
                    "issues": [
                        {
                            "reason": "component_import_scan_failed",
                            "error_type": type(error).__name__,
                        }
                    ],
                }
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Component import graph scan failed", exc_info=True)

            resolve_sveltekit_entry_imports(
                ts_raw_imports, self._ts_framework_entry_points, framework_resolver
            )

            if component_import_coverage.get("complete") is False:
                for issue in component_import_coverage.get("issues", []):
                    analysis_errors.append(
                        {
                            "kind": "component_import_graph_incomplete",
                            "error_type": "ComponentImportError",
                            "file": issue.get("file", str(project_root)),
                            "line": issue.get("line", 1),
                            "message": "Component import graph incomplete: "
                            + issue.get("reason", "unknown"),
                        }
                    )

            jest_mappings, file_replacements = [], []
            try:
                jest_mappings, file_replacements = discover_ts_build_aliases(
                    files,
                    project_root=str(self._project_root),
                    workspace_inventory=workspace_inventory,
                    exclude_folders=exclude_folders,
                )
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("JS/TS build config alias scan failed", exc_info=True)
            if jest_mappings:
                # Under Jest, moduleNameMapper decides what a bare import loads;
                # the analysis resolver is only asked first.
                graph_resolver = JestMappedResolver(
                    monorepo_resolver,
                    jest_mappings,
                    {
                        os.path.realpath(str(f))
                        for f in files
                        if str(f).endswith(_TS_JS_SOURCE_EXTS)
                    },
                )
            expand_computed_imports(
                ts_raw_imports,
                files,
                lambda name, importer: resolve_ts_module(name, importer, graph_resolver),
            )
            self._ts_all_raw_imports = ts_raw_imports
            self._build_ts_import_graph(
                ts_raw_imports, graph_resolver, credit_references=False
            )
            apply_ts_module_substitutions(
                file_replacements,
                self.ts_consumed_exports,
                self._ts_importers_of,
                self._ts_wildcard_edges,
            )
            if any(str(f).endswith(_TS_JS_SOURCE_EXTS) for f in files):
                self._collect_ts_module_requests(
                    project_root,
                    files,
                    ts_raw_imports,
                    graph_resolver,
                    exclude_folders=exclude_folders,
                    enable_quality=enable_quality,
                    project_ignore=project_ignore,
                    per_file_ignore_lines=per_file_ignore_lines,
                    per_file_ignore_rules=per_file_ignore_rules,
                    all_quality=all_quality,
                    all_suppressed=all_suppressed,
                )
            # File findings and architecture describe syntactic dependency edges,
            # including imports inside disconnected modules. Only symbol demand is
            # rebuilt without those consumers.
            self._ts_file_importers_of = self._ts_importers_of
            self._ts_file_wildcard_edges = self._ts_wildcard_edges

        self._global_type_map = {}
        self._all_used_attr_names = set()
        self._all_used_attr_context = set()
        self._attribute_receiver_facts = receiver_facts
        self._param_method_refs = {}
        self._call_arg_types = {}

        self._rust_project = None
        has_rust_files = any(str(file).endswith(_RUST_SOURCE_EXTS) for file in files)
        scan_dependency_usage = (
            enable_quality
            and "SKY-U005" not in project_ignore
            and scans_repository_root
            and requested_changed_files is None
            and not os.environ.get("SKYLOS_DIFF_BASE")
        )
        if has_rust_files and (enable_dead_code or enable_danger):
            from skylos.visitors.languages.rust.project_model import build_project

            self._rust_project = build_project(root, files)
        if has_rust_files and scan_dependency_usage:
            try:
                from skylos.rules.quality.cargo_dependencies import scan_cargo_dependencies

                all_quality.extend(
                    scan_cargo_dependencies(
                        project_root,
                        strict=project_cfg.get("strict_dependencies") is True,
                        files=files,
                        exclude_folders=exclude_folders,
                        rust_project=self._rust_project,
                    )
                )
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("cargo dependency usage scan failed", exc_info=True)
        has_go_files = any(str(file).endswith(".go") for file in files)
        if has_go_files and scan_dependency_usage:
            try:
                from skylos.rules.quality.go_dependencies import scan_go_dependencies

                all_quality.extend(
                    scan_go_dependencies(
                        project_root,
                        exclude_folders=exclude_folders,
                    )
                )
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("go dependency usage scan failed", exc_info=True)
        self._dart_bound_files = set()
        self._dart_binding_call_graph = {}
        self._csharp_reference_context_by_file = csharp_reference_context
        grep_verify_report = {
            "enabled": bool(grep_verify and enable_dead_code),
            "rescued_count": 0,
        }
        self._grep_verify_report = grep_verify_report
        unused_ts_exports = []
        ts_export_hygiene = {
            "exports": [],
            "namespace_members": [],
            "namespace_receipt": {
                "status": "not_run",
                "complete": False,
                "scope": "internal_module_namespaces",
                "reasons": [{"kind": "dead_code_disabled"}],
            },
        }

        if enable_dead_code:
            self._global_type_map.update(all_inferred_types)
            self._global_type_map.update(all_instance_attr_types)
            self._all_used_attr_names = all_used_attr_names
            self._all_used_attr_context = all_used_attr_context
            self._param_method_refs = all_param_method_refs
            self._call_arg_types = all_call_arg_types

            try:
                from skylos.deadcode.java_fxml_refs import collect_java_fxml_refs

                java_fxml_refs = collect_java_fxml_refs(
                    Path(root),
                    files,
                    exclude_folders=exclude_folders,
                )
                self.refs.extend(java_fxml_refs)
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Java FXML liveness scan failed", exc_info=True)

            try:
                from skylos.deadcode.deployed_scripts import deployed_exports
                from skylos.visitors.languages.typescript.file_references import (
                    loaded_exports,
                )

                self._deployed_exports = deployed_exports(
                    Path(root), files, exclude_folders
                ) | loaded_exports(str(root), files)
                self.refs.extend(sorted(self._deployed_exports))
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Deployed function scan failed", exc_info=True)

            try:
                from skylos.deadcode.browser_refs import (
                    collect_browser_script_entry_files,
                )

                self._browser_script_entry_files = collect_browser_script_entry_files(
                    Path(root), files, exclude_folders=exclude_folders
                )
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error("Browser script entry scan failed", exc_info=True)

            try:
                from skylos.deadcode.browser_refs import (
                    collect_browser_event_handler_refs,
                )

                browser_handler_refs = collect_browser_event_handler_refs(
                    Path(root),
                    files,
                    exclude_folders=exclude_folders,
                )
                self.refs.extend(browser_handler_refs)
            except Exception:
                if os.getenv("SKYLOS_DEBUG"):
                    logger.error(
                        "Browser event handler liveness scan failed", exc_info=True
                    )

            # Framework entries protect live consumers during pruning.
            live_ts_imports, dead_ts_modules = prune_dead_ts_import_consumers(
                ts_raw_imports,
                self.defs,
                files,
                self._ts_importers_of,
                self._ts_wildcard_edges,
                project_root=str(self._project_root),
                workspace_inventory=workspace_inventory,
                exclude_folders=exclude_folders,
                browser_entry_points=self._browser_script_entry_files,
                monorepo_resolver=graph_resolver,
                analysis_errors=analysis_errors,
                framework_entry_points=self._ts_framework_entry_points,
            )
            if dead_ts_modules:
                realpath_cache: dict[str, str] = {}

                def _cached_realpath(path_value) -> str:
                    key = str(path_value)
                    resolved = realpath_cache.get(key)
                    if resolved is None:
                        resolved = os.path.realpath(key)
                        realpath_cache[key] = resolved
                    return resolved

                local_import_reads = set()
                for definition in self.defs.values():
                    if definition.type != "import":
                        continue
                    real_filename = _cached_realpath(definition.filename)
                    if real_filename in dead_ts_modules:
                        local_import_reads.add((definition.simple_name, real_filename))

                filtered_refs = []
                for name, filename in self.refs:
                    real_filename = _cached_realpath(filename)
                    if (
                        real_filename not in dead_ts_modules
                        or (name, real_filename) in local_import_reads
                    ):
                        filtered_refs.append((name, filename))
                self.refs = filtered_refs
            reexport_context = discover_ts_reexport_context(
                files,
                live_ts_imports,
                project_root=str(self._project_root),
                workspace_inventory=workspace_inventory,
                exclude_folders=exclude_folders,
                browser_entry_points=self._browser_script_entry_files,
                analysis_errors=analysis_errors,
            )
            self._build_ts_import_graph(
                live_ts_imports,
                graph_resolver,
                reexport_context=reexport_context,
                framework_reexport_reads=self._ts_framework_reexport_reads,
            )
            if self._ts_reexport_ref_counts:
                from skylos.visitors.languages.typescript.reexport_demand import (
                    remove_reexport_only_refs,
                )

                self.refs = remove_reexport_only_refs(
                    self.refs, self._ts_reexport_ref_counts
                )
            apply_ts_module_substitutions(
                file_replacements,
                self.ts_consumed_exports,
                self._ts_importers_of,
                self._ts_wildcard_edges,
            )

            for top_level_ref in all_top_level_refs:
                defn = self.defs.get(top_level_ref)
                if defn is not None:
                    if self._fastapi_liveness_report is not None:
                        from skylos.deadcode.fastapi_evidence import (
                            suppress_synthetic_fastapi_execution,
                        )

                        if suppress_synthetic_fastapi_execution(
                            defn, self._fastapi_liveness_report
                        ):
                            continue
                    _mark_evidence_ref(defn, "top_level_execution")

            start_phase(progress_callback, "reference indexing")
            if has_rust_files:
                from skylos.visitors.languages.rust.project_traits import (
                    apply_project_trait_imports,
                )

                apply_project_trait_imports(
                    self.defs,
                    files,
                    scan_root=root,
                    analysis_scope=self._analysis_scope,
                    analysis_errors=analysis_errors,
                )
                from skylos.visitors.languages.rust.effective_visibility import (
                    apply_effective_visibility,
                )

                apply_effective_visibility(
                    self.defs, self._rust_project, self._analysis_scope, analysis_errors
                )
            if swift_reflection_facts:
                from skylos.visitors.languages.swift.project_reflection import (
                    apply_project_reflection,
                )

                analysis_errors.extend(
                    apply_project_reflection(
                        self.defs, swift_reflection_facts, scan_root=root
                    )
                )
            if dart_bindings:
                from skylos.visitors.languages.dart.bindings import (
                    apply_dart_project_bindings,
                )

                binding_report = apply_dart_project_bindings(
                    self.defs, dart_bindings, root
                )
                self._dart_bound_files = set(binding_report.get("processed_files", ()))
                self._dart_binding_call_graph = binding_report.get("call_graph", {})
            complete_ts_scope = (
                scans_repository_root
                and requested_changed_files is None
                and not diff_scope_enabled
                and set(exclude_folders or ()).issubset(DEFAULT_EXCLUDE_FOLDERS)
                and not analysis_errors
                and not (
                    self._generated_file_scope and self._generated_file_scope.excluded
                )
            )
            if any(str(file).lower().endswith(_TS_JS_SOURCE_EXTS) for file in files):
                from skylos.visitors.languages.typescript.ts_private_members import (
                    apply_private_member_observations,
                )

                self.refs = apply_private_member_observations(
                    self.defs.values(),
                    self.refs,
                    complete_scope=complete_ts_scope,
                    importers_of=getattr(self, "_ts_importers_of", None),
                    ts_raw_imports=(
                        getattr(self, "_ts_source_raw_imports", None)
                        or getattr(self, "_ts_all_raw_imports", None)
                    ),
                    ts_resolver=getattr(self, "_ts_source_resolver", None),
                )
            self._mark_refs(progress_callback=progress_callback, scan_root=root)
            if has_rust_files:
                from skylos.visitors.languages.rust.project_liveness import (
                    apply_project_liveness,
                )

                apply_project_liveness(
                    self.defs,
                    self.refs,
                    self._rust_project,
                    exclude_folders=exclude_folders,
                )
            self._mark_reflected_module_members(set(modmap.values()))
            self._mark_call_arg_method_refs()
            mark_signature_contract_parameters(self.defs)

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: dead-code liveness"))
            self._apply_dead_code_liveness(files, progress_callback=progress_callback)

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: hierarchy refs"))
            self._resolve_hierarchy_refs()

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: heuristics"))
            self._apply_heuristics()

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: exports"))
            self._mark_exports()

            from skylos.deadcode.csharp_markup_refs import credit_csharp_markup_names
            from skylos.deadcode.kotlin_hidden_names import (
                credit_kotlin_hidden_names,
            )
            from skylos.visitors.languages.csharp.reachability import (
                demote_application_public_symbols,
            )
            from skylos.visitors.languages.java.reachability import (
                demote_unreachable_public_methods,
            )

            credit_csharp_markup_names(
                self.defs.values(), project_root, files, exclude_folders=exclude_folders
            )
            credit_kotlin_hidden_names(
                self.defs.values(),
                self.refs,
                project_root,
                files,
                exclude_folders=exclude_folders,
            )
            demote_application_public_symbols(
                self.defs.values(),
                project_root,
                files,
                analysis_scope=self._analysis_scope,
                analysis_errors=analysis_errors,
                exclude_folders=exclude_folders,
            )
            demote_unreachable_public_methods(
                self.defs.values(),
                self.refs,
                project_root,
                analysis_scope=self._analysis_scope,
                analysis_errors=analysis_errors,
                exclude_folders=exclude_folders,
            )

            self._demote_unconsumed_ts_exports(
                files,
                exclude_folders,
                workspace_inventory=workspace_inventory,
                framework_bindings=sveltekit_export_bindings,
                complete_scope=complete_ts_scope,
            )
            self._credit_ts_intra_class_private_methods()

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: entry reachability"))
            evidence_root_names = {
                name
                for name, defn in self.defs.items()
                if (
                    getattr(defn, "type", None) in ("function", "method")
                    and _has_evidence_marker(defn, _ROOT_EVIDENCE_MARKERS)
                )
                or _has_evidence_marker(defn, ("configured_entrypoint",))
            }
            self._apply_entry_reachability(evidence_root_names=evidence_root_names)

            if progress_callback:
                progress_callback(0, 1, Path("PHASE: transitive dead code"))
            self._propagate_transitive_dead(
                analysis_errors=analysis_errors, files=files, threshold=thr
            )
            self._prepare_python_reachability(
                files, analysis_errors, module_names=modmap
            )
            from skylos.deadcode.wildcard_provider_imports import (
                wildcard_provider_import_reads,
            )

            for key in wildcard_provider_import_reads(
                self.defs, getattr(self, "_python_reachability_report", None)
            ):
                self.defs[key].references = max(1, self.defs[key].references)
                self.defs[key].heuristic_refs["wildcard_binding_read"] = 1.0
            # Resolve library callbacks from surviving callers, so speculative
            # callback cycles cannot become roots or consume ordinary references.
            self._apply_external_protocol_liveness(files)
            self._refresh_python_reachability()
            if self._mark_discovered_subclasses():
                self._refresh_python_reachability()
            self._suppress_standalone_orm_models()

            # Only the final binding participates in cross-file name resolution.
            self.defs.update(replaced_bindings)
            self._dead_code_scope_keys = _without_generated_definitions(
                _changed_definition_keys(
                    self.defs,
                    project_root,
                    requested_changed_files,
                ),
                self.defs,
                project_root,
                getattr(self, "_generated_file_scope", None),
            )
            if grep_verify:
                grep_verify_report["project_cache_enabled"] = bool(grep_cache)
                if progress_callback:
                    progress_callback(0, 1, Path("PHASE: grep verify"))
                grep_verify_report["rescued_count"] = self._grep_verify(
                    use_project_cache=grep_cache, progress_callback=progress_callback
                )
                if grep_verify_report.get("complete") is False:
                    analysis_errors.append(
                        _grep_verify_error_payload(
                            project_root,
                            grep_verify_report,
                            getattr(self, "_grep_verify_incomplete_candidates", ()),
                        )
                    )
            elif self._import_chains is not None and self._import_chains.followed:
                self._refresh_after_rescue()

            start_phase(progress_callback, "unused files and exports")
            dead_ts_files = self._find_dead_ts_files(
                files, exclude_folders, workspace_inventory=workspace_inventory
            )
            _extend_unsuppressed_dead_file_findings(
                dead_ts_files,
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                unused_files=empty_files,
                all_suppressed=all_suppressed,
            )
            if self._rust_project is not None:
                from skylos.visitors.languages.rust.orphan_files import (
                    find_orphan_rust_files,
                )

                dead_rust_files = find_orphan_rust_files(
                    files,
                    self._rust_project,
                    self._analysis_scope,
                    analysis_errors,
                )
                _extend_unsuppressed_dead_file_findings(
                    dead_rust_files,
                    project_ignore=project_ignore,
                    per_file_ignore_lines=per_file_ignore_lines,
                    per_file_ignore_rules=per_file_ignore_rules,
                    unused_files=empty_files,
                    all_suppressed=all_suppressed,
                )

            unused_ts_exports = self._find_unused_ts_exports(
                files,
                exclude_folders,
                workspace_inventory=workspace_inventory,
            )
            ts_export_hygiene = self._find_ts_export_hygiene(
                files,
                exclude_folders,
                workspace_inventory=workspace_inventory,
                analysis_errors=analysis_errors,
            )
            _extend_unsuppressed_dead_file_findings(
                ts_export_hygiene["exports"],
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                unused_files=unused_ts_exports,
                all_suppressed=all_suppressed,
            )

        if enable_quality:
            from skylos.analysis.typing_scope import scope_typing_findings

            all_quality = scope_typing_findings(
                all_quality,
                modmap,
                all_raw_imports,
                project_root,
                production_modules=(
                    pyproject_entrypoint_modules | architecture_main_guard_modules
                ),
            )
        self._review_file_configs = effective_file_configs
        if effective_file_configs is None or any(
            _resolution_scope_limited(config, thr)
            for config in effective_file_configs.values()
        ):
            resolution_scope_limited = True
        refresh_review_context(diff_signal_files)
        analysis_errors = dedupe_source_analysis_errors(analysis_errors)
        analysis_errors, outside_diff_warnings = _split_outside_diff_analysis_errors(
            analysis_errors, changed_files
        )
        if enable_danger and self._rust_project is not None:
            from skylos.visitors.languages.rust.project_security import (
                sibling_security_findings,
            )

            rust_file_ignores = {
                str(file): frozenset(cfg.get("ignore", ()))
                for _, _, _, file, _, cfg in file_contexts
                if str(file).endswith(".rs")
            }
            existing = {
                (row.get("rule_id"), row.get("file"), row.get("line"))
                for row in all_dangers
            }
            _extend_unsuppressed_danger_findings(
                (
                    row
                    for row in sibling_security_findings(
                        self._rust_project, set(rust_file_ignores)
                    )
                    if row.get("rule_id") not in project_ignore
                    and row.get("rule_id") not in rust_file_ignores.get(row["file"], ())
                    and (row.get("rule_id"), row["file"], row["line"]) not in existing
                ),
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                all_dangers=all_dangers,
                all_suppressed=all_suppressed,
            )
        if enable_danger:
            from skylos.rules.danger.request_flows import (
                only_new,
                request_flow_findings,
                without_weaker,
            )

            flow_findings = request_flow_findings(
                {
                    str(file): frozenset(cfg.get("ignore", ()))
                    for _, _, _, file, _, cfg in file_contexts
                },
                project_root,
            )
            all_dangers = without_weaker(all_dangers, flow_findings)
            _extend_unsuppressed_danger_findings(
                only_new(flow_findings, [*all_dangers, *all_suppressed]),
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                all_dangers=all_dangers,
                all_suppressed=all_suppressed,
            )
        complete_project_scope = (
            scans_repository_root
            and requested_changed_files is None
            and not diff_scope_enabled
            and not os.getenv("SKYLOS_DIFF_BASE")
            and set(exclude_folders or ()).issubset(DEFAULT_EXCLUDE_FOLDERS)
            and not (analysis_errors or outside_diff_warnings)
            and not (self._generated_file_scope and self._generated_file_scope.excluded)
        )
        tito_index = None
        if enable_danger and any(Path(file).suffix in {".py", ".pyw"} for file in files):
            from skylos.rules.danger.tito_summaries import scan_python_tito_sinks

            tito_hits, tito_index = scan_python_tito_sinks(
                files, project_root, complete_scope=complete_project_scope
            )
            existing_positions = {
                (row.get("rule_id"), row.get("file"), row.get("line"), row.get("col"))
                for row in all_dangers
            }
            _extend_unsuppressed_danger_findings(
                (
                    row for row in tito_hits
                    if (row.get("rule_id"), row.get("file"), row.get("line"), row.get("col"))
                    not in existing_positions
                ),
                project_ignore=project_ignore,
                per_file_ignore_lines=per_file_ignore_lines,
                per_file_ignore_rules=per_file_ignore_rules,
                all_dangers=all_dangers,
                all_suppressed=all_suppressed,
            )
        if cli_paths:
            # A local CLI origin must never displace a cross-file request flow
            # or consume a resolution budget before an existing finding.
            occupied = {
                (row.get("file"), row.get("line"), row.get("col"))
                for row in all_dangers if row.get("rule_id") == "SKY-D215"
            }
            all_dangers.extend(
                row for row in cli_paths
                if (row["file"], row["line"], row["col"]) not in occupied
            )
        if enable_danger and all_dangers:
            if self._rust_project is not None:
                from skylos.visitors.languages.rust.danger import drop_non_unix_permission_reviews

                all_dangers = drop_non_unix_permission_reviews(
                    all_dangers, self._rust_project, self._analysis_scope,
                    analysis_errors or outside_diff_warnings,
                )
            from skylos.rules.danger.danger_fs.closed_world import (
                drop_closed_world_helper_findings,
            )

            all_dangers = drop_closed_world_helper_findings(
                all_dangers, scan_path=path, suppressed=all_suppressed
            )
            from skylos.rules.danger.danger_sql.sql_source_policy import (
                resolve_source_required_findings,
            )

            all_dangers = resolve_source_required_findings(
                all_dangers,
                scan_path=path,
                project_root=project_root,
                suppressed=all_suppressed,
            )
            from skylos.rules.danger.constant_refutation import (
                refute_constant_argument_findings,
            )

            all_dangers = refute_constant_argument_findings(
                all_dangers, project_root=project_root, suppressed=all_suppressed
            )
            from skylos.rules.danger.cross_file_sinks import (
                reconcile_python_cross_file_findings,
            )

            all_dangers = reconcile_python_cross_file_findings(all_dangers)
            from skylos.rules.danger.path_refutation import refute_infeasible_path_findings

            all_dangers = refute_infeasible_path_findings(
                all_dangers,
                tito_index=tito_index,
                project_root=project_root,
                suppressed=all_suppressed,
            )
            from skylos.visitors.languages.typescript.weak_hash_callers import (
                list_weak_hashes_of_credentials,
            )

            list_weak_hashes_of_credentials(all_dangers, files, project_root)
            from skylos.security.static_trace import attach_security_traces

            attach_security_traces(
                all_dangers,
                project_root=project_root,
                files=files,
                secrets=all_secrets,
            )
        if enable_danger:
            from skylos.reporting.metadata_paths import relativize_receiver_paths
            from skylos.rules.danger.cross_file_sinks import (
                strip_python_cross_file_metadata,
            )

            strip_python_cross_file_metadata(all_dangers)
            strip_python_cross_file_metadata(all_suppressed)
            relativize_receiver_paths(all_dangers, project_root)
            relativize_receiver_paths(all_suppressed, project_root)
        member_filter = {
            "project_root": project_root,
            "requested_changed_files": requested_changed_files,
            "project_cfg": project_cfg,
            "thr": thr,
            "per_file_ignore_lines": per_file_ignore_lines,
            "per_file_ignore_rules": per_file_ignore_rules,
            "all_suppressed": all_suppressed,
        }
        self._enum_member_findings = []
        enum_member_coverage = {
            "status": "not_run",
            "complete": False,
            "scope": "local_and_internal_module_enums",
            "reasons": [
                {
                    "kind": "rule_ignored"
                    if enable_dead_code
                    else "dead_code_disabled"
                }
            ],
        }
        if enable_dead_code and "SKY-U007" not in project_ignore:
            from skylos.visitors.languages.typescript.unused_enum_members import (
                find_unused_ts_enum_members,
            )

            enum_member_coverage = {}
            enum_findings = find_unused_ts_enum_members(
                files,
                project_root=project_root,
                analysis_errors=analysis_errors,
                resolver=monorepo_resolver,
                workspace_inventory=workspace_inventory,
                coverage=enum_member_coverage,
                export_surface=getattr(self, "_ts_export_surface", None),
            )
            self._enum_member_findings = _report_member_findings(
                enum_findings, enum_member_coverage, "SKY-U007", **member_filter
            )
        self._rust_variants_below_threshold = False
        if (
            enable_dead_code
            and self._rust_project is not None
            and "SKY-U009" not in project_ignore
        ):
            from skylos.deadcode.confidence import CONFIDENCE_CAPS
            from skylos.visitors.languages.rust.unused_variants import (
                find_unused_variants,
            )

            rust_variants = find_unused_variants(
                self._rust_project, self._analysis_scope, analysis_errors
            )
            rust_coverage = {}
            self._enum_member_findings.extend(
                _report_member_findings(
                    rust_variants, rust_coverage, "SKY-U009", **member_filter
                )
            )
            self._rust_variants_below_threshold = (
                thr > CONFIDENCE_CAPS["experimental_language"]
                and rust_coverage["below_threshold_count"] > 0
            )
        if (
            enable_dead_code
            and self._rust_project is not None
            and "SKY-U003" not in project_ignore
        ):
            from skylos.visitors.languages.rust.unused_fields import (
                find_unused_struct_fields,
            )

            dead_fn_lines: dict[Path, set[int]] = defaultdict(set)
            for defn in self.defs.values():
                if (
                    defn.type in {"function", "method"}
                    and defn.references == 0
                    and not defn.is_exported
                    and str(defn.filename).endswith(".rs")
                ):
                    try:
                        dead_fn_lines[Path(defn.filename).resolve()].add(defn.line)
                    except OSError:
                        pass
            rust_unused_fields = find_unused_struct_fields(
                self._rust_project,
                self._analysis_scope,
                analysis_errors,
                dead_fn_lines=dead_fn_lines,
            )
            field_coverage = {}
            self._enum_member_findings.extend(
                _report_member_findings(
                    rust_unused_fields, field_coverage, "SKY-U003", **member_filter
                )
            )
        if (
            enable_dead_code
            and "SKY-U003" not in project_ignore
            and self._has_complete_python_reachability_scope()
            and not (self._generated_file_scope and self._generated_file_scope.excluded)
            and (receivers := getattr(self, "_attribute_receiver_evidence", None))
            is not None
        ):
            from skylos.deadcode.private_attributes import (
                find_unused_private_attributes,
            )

            py_unused_attrs = find_unused_private_attributes(
                files,
                project_root,
                _python_blocking_analysis_errors(analysis_errors),
                receivers.subclassed_class_sites(),
            )
            if py_unused_attrs:
                attr_coverage = {}
                self._enum_member_findings.extend(
                    _report_member_findings(
                        py_unused_attrs, attr_coverage, "SKY-U003", **member_filter
                    )
                )
        self._namespace_member_findings = []
        namespace_member_coverage = {
            "status": "not_run",
            "complete": False,
            "scope": "internal_module_namespaces",
            "reasons": [
                {
                    "kind": "rule_ignored"
                    if enable_dead_code
                    else "dead_code_disabled"
                }
            ],
        }
        if enable_dead_code and "SKY-U008" not in project_ignore:
            namespace_member_coverage = ts_export_hygiene["namespace_receipt"]
            self._namespace_member_findings = _report_member_findings(
                ts_export_hygiene["namespace_members"],
                namespace_member_coverage,
                "SKY-U008",
                **member_filter,
            )
        outside_diff_warnings.extend(
            _add_check_diagnostics(check_diagnostics, changed_files, analysis_errors)
        )
        start_phase(progress_callback, "building report")
        result = self._build_result(
            files,
            thr,
            exclude_folders,
            enable_secrets,
            enable_danger,
            enable_quality,
            enable_ai_defects,
            enable_sca,
            all_secrets,
            all_dangers,
            all_quality,
            all_ai_defects,
            all_sca,
            all_suppressed,
            empty_files,
            modmap,
            all_raw_imports,
            path,
            unused_ts_exports=unused_ts_exports,
            workspace_inventory=workspace_inventory,
            architecture_abstractness=architecture_abstractness,
            architecture_loc=architecture_loc,
            architecture_main_guard_modules=architecture_main_guard_modules,
            pyproject_entrypoint_qnames=pyproject_entrypoint_qnames,
            pyproject_entrypoint_modules=pyproject_entrypoint_modules,
            ts_importers_of=getattr(
                self, "_ts_file_importers_of", getattr(self, "_ts_importers_of", {})
            ),
            config_file=config_file,
            analysis_errors=analysis_errors,
            include_review_proofs=include_review_proofs,
            review_config=project_cfg,
            enable_dead_code=enable_dead_code,
            include_bulk_context=_include_bulk_context,
        )
        result["analysis_summary"]["enum_member_analysis"] = enum_member_coverage
        result["analysis_summary"]["namespace_member_analysis"] = (
            namespace_member_coverage
        )
        result["test_only_dead_code"] = []
        if enable_dead_code and "SKY-A137" not in project_ignore:
            from skylos.deadcode.test_only_zombies import find_test_only_zombies

            zombie_findings, zombie_summary = find_test_only_zombies(
                files,
                project_root,
                complete_scope=complete_project_scope,
                rust_project=self._rust_project,
            )
            result["test_only_dead_code"] = zombie_findings
            result["analysis_summary"]["test_only_zombie_analysis"] = zombie_summary
        result["analysis_summary"].update(npm_import_usage_summary)
        result["analysis_summary"]["component_import_graph"] = component_import_coverage
        if npm_dependency_analysis is not None:
            result["analysis_summary"]["npm_dependency_analysis"] = npm_dependency_analysis
        if getattr(self, "_unresolved_import_analysis", None) is not None:
            result["analysis_summary"]["unresolved_import_analysis"] = (
                self._unresolved_import_analysis
            )
        if enable_secrets:
            result["analysis_summary"]["secrets_files_scanned"] = len(
                secret_checked_files
            )
        if configuration_coverage:
            result["analysis_summary"]["configuration_coverage"] = (
                configuration_coverage
            )
        if sql_coverage:
            checked = sum(row["status"] == "checked" for row in sql_coverage)
            result["analysis_summary"]["sql_analysis"] = {
                "checked_files": checked,
                "unchecked_files": len(sql_coverage) - checked,
                "files": sorted(sql_coverage, key=lambda row: row["file"]),
            }
        if ruby_security_coverage:
            result["analysis_summary"]["ruby_security_coverage"] = (
                ruby_security_coverage
            )
        if outside_diff_warnings:
            result["analysis_warnings"] = outside_diff_warnings
            result["analysis_summary"]["analysis_warning_count"] = len(
                outside_diff_warnings
            )
        result["analysis_summary"]["resolution_scope_limited"] = (
            resolution_scope_limited
        )
        if enable_danger:
            from skylos.security.trace_report import trace_coverage

            result["analysis_summary"]["security_trace_coverage"] = trace_coverage(
                all_dangers
            )
        if unused_dependency_analysis is not None:
            result["analysis_summary"]["unused_dependency_analysis"] = (
                unused_dependency_analysis
            )
        # The repository's own Knip config: findings it ignores move to
        # ``suppressed`` (only keys that remove findings are honoured).
        from skylos.visitors.languages.typescript.knip_config import apply_knip_config

        apply_knip_config(result, str(project_root))
        # The CLI asks for focused advice, so its terminal, JSON, SARIF, gate
        # and upload read one result. Library callers keep every check.
        from skylos.reporting.advice_policy import apply_advice_policy
        from skylos.reporting.listing import explicit_rule_ids, normalize_rule_ids

        result = apply_advice_policy(
            result,
            project_root=str(project_root),
            all_advice=all_advice,
            explicit_rules=explicit_rule_ids(project_cfg)
            | normalize_rule_ids(required_config_rules),
        )

        if _return_dict:
            return result
        return json.dumps(result, indent=2)


def _skip_generated_files(path, files, root, keep_paths, *, changed_files=()):
    """Apply the default generated/vendored scope (``skylos.core.generated_files``).

    Files named on the command line or selected for diff review are never skipped.
    """
    from skylos.core.generated_files import partition_generated_files

    targets = path if isinstance(path, (list, tuple)) else [path]
    explicit_files = [Path(target) for target in targets if Path(target).is_file()]
    explicit_files.extend(changed_files)
    return partition_generated_files(
        files,
        Path(root),
        keep_paths=keep_paths,
        explicit_files=explicit_files,
    )


def _add_check_diagnostics(diagnostics, changed_files, errors):
    if not diagnostics:
        return []
    blocking, warnings = _split_outside_diff_analysis_errors(diagnostics, changed_files)
    errors.extend(blocking)
    return warnings


def _split_outside_diff_analysis_errors(analysis_errors, changed_files):
    """With a diff scope, only files in the diff may make the scan incomplete.

    A per-file analysis error (syntax error, parser crash, unreadable file) in
    a file outside the diff is downgraded to a warning: it is reported, but it
    does not block the verdict for the changed files. Errors that are not tied
    to one existing file (engine/tool failures) stay blocking.
    """
    if changed_files is None:
        return analysis_errors, []
    changed = set()
    for changed_file in changed_files:
        try:
            changed.add(str(Path(changed_file).resolve()))
        except (OSError, RuntimeError, ValueError):
            changed.add(str(changed_file))
    errors, warnings = [], []
    for error in analysis_errors:
        if isinstance(error, dict) and error.get("kind") == "secret_text_unsafe_input":
            # The secret-only collector emits these only for selected paths.
            # Their public file names are root-relative, not relative to cwd.
            errors.append(error)
            continue
        if (
            isinstance(error, dict)
            and error.get("kind") == "language_engine_unavailable"
        ):
            # One record covers every file of the language; it names only the
            # first. It blocks the diff when any changed file needs the engine.
            if _changed_files_need_engine(error, changed):
                errors.append(error)
            else:
                warning = dict(error)
                warning["severity"] = "LOW"
                warning["outside_diff"] = True
                warnings.append(warning)
            continue
        file_value = error.get("file") if isinstance(error, dict) else None
        resolved = None
        if file_value:
            try:
                candidate = Path(str(file_value)).resolve()
                if candidate.is_file():
                    resolved = str(candidate)
            except (OSError, RuntimeError, ValueError):
                resolved = None
        if resolved is None or resolved in changed:
            errors.append(error)
            continue
        warning = dict(error)
        warning["severity"] = "LOW"
        warning["outside_diff"] = True
        warnings.append(warning)
    return errors, warnings


_ENGINE_LANGUAGE_SUFFIXES = {
    "go": (".go",),
    "dart": _DART_SOURCE_EXTS,
}


def _changed_files_need_engine(error, changed):
    suffixes = _ENGINE_LANGUAGE_SUFFIXES.get(str(error.get("language") or ""))
    if not suffixes:
        return True
    return any(str(path).endswith(suffixes) for path in changed)


def proc_file(
    file_or_args,
    mod=None,
    extra_visitors=None,
    full_scan=True,
    collect_clone_fragments=False,
    clone_cfg=None,
    collect_architecture_metrics=False,
    enable_quality_rules=True,
    enable_danger_rules=True,
    config_file=None,
    project_root=None,
    credential_source_locations=(),
    go_scan_scope=None,
    csharp_route_facts=None,
    *,
    enable_dead_code=True,
    include_source_lines=True,
) -> tuple | None:
    return process_file(
        file_or_args,
        mod,
        extra_visitors=extra_visitors,
        full_scan=full_scan,
        collect_clone_fragments=collect_clone_fragments,
        clone_cfg=clone_cfg,
        collect_architecture_metrics=collect_architecture_metrics,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        enable_dead_code=enable_dead_code,
        include_source_lines=include_source_lines,
        config_file=config_file,
        project_root=project_root,
        credential_source_locations=credential_source_locations,
        go_scan_scope=go_scan_scope,
        csharp_route_facts=csharp_route_facts,
        visitor_class=Visitor,
        test_aware_visitor_class=TestAwareVisitor,
        framework_aware_visitor_class=FrameworkAwareVisitor,
    )


def _with_on_disk_name(path: Path) -> Path:
    """``path`` with its last component spelled as the directory lists it, for
    a name that matched only because the filesystem ignores case."""
    try:
        names = os.listdir(path.parent)
    except OSError:
        return path
    if path.name in names:
        return path
    folded = [name for name in names if name.lower() == path.name.lower()]
    if len(folded) == 1:
        return path.with_name(folded[0])
    return path


def analyze(
    path,
    conf=60,
    exclude_folders=None,
    enable_secrets=False,
    enable_danger=False,
    enable_quality=False,
    enable_ai_defects=False,
    enable_dependency_hallucinations=True,
    extra_visitors=None,
    progress_callback=None,
    custom_rules_data=None,
    changed_files=None,
    grep_verify=True,
    enable_sca=False,
    trace_file=None,
    config_file=None,
    project_config_overrides=None,
    required_config_rules=None,
    grep_cache=True,
    dependency_bump_diff_base=None,
    include_review_proofs=False,
    include_review_context=False,
    skip_generated=False,
    generated_keep_paths=None,
    all_advice=True,
    changed_file_exclude_folders=None,
    config_exclude_folders=None,
    enable_dead_code=True,
    _return_dict=False,
    _include_bulk_context=True,
) -> str | dict:
    return Skylos().analyze(
        path,
        thr=conf,
        exclude_folders=exclude_folders,
        enable_secrets=enable_secrets,
        enable_danger=enable_danger,
        enable_quality=enable_quality,
        enable_ai_defects=enable_ai_defects,
        enable_dependency_hallucinations=enable_dependency_hallucinations,
        extra_visitors=extra_visitors,
        progress_callback=progress_callback,
        custom_rules_data=custom_rules_data,
        changed_files=changed_files,
        grep_verify=grep_verify,
        grep_cache=grep_cache,
        enable_sca=enable_sca,
        trace_file=trace_file,
        config_file=config_file,
        project_config_overrides=project_config_overrides,
        required_config_rules=required_config_rules,
        dependency_bump_diff_base=dependency_bump_diff_base,
        include_review_proofs=include_review_proofs,
        include_review_context=include_review_context,
        skip_generated=skip_generated,
        generated_keep_paths=generated_keep_paths,
        all_advice=all_advice,
        changed_file_exclude_folders=changed_file_exclude_folders,
        config_exclude_folders=config_exclude_folders,
        enable_dead_code=enable_dead_code,
        _return_dict=_return_dict,
        _include_bulk_context=_include_bulk_context,
    )


if __name__ == "__main__":
    enable_secrets = "--secrets" in sys.argv
    enable_danger = "--danger" in sys.argv
    enable_quality = "--quality" in sys.argv
    enable_ai_defects = "--ai-defects" in sys.argv

    positional = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not positional:
        print(
            "Usage: python Skylos.py <path> [confidence_threshold] [--secrets] [--danger] [--quality] [--ai-defects]"
        )
        sys.exit(2)
    p = positional[0]
    confidence = int(positional[1]) if len(positional) > 1 else 60

    result = analyze(
        p,
        confidence,
        enable_secrets=enable_secrets,
        enable_danger=enable_danger,
        enable_quality=enable_quality,
        enable_ai_defects=enable_ai_defects,
    )
    data = json.loads(result)
    print("\n Python Static Analysis Results")
    print("===================================\n")

    total_dead = 0
    for key, items in data.items():
        if key.startswith("unused_") and isinstance(items, list):
            total_dead += len(items)

    danger_count = (
        data.get("analysis_summary", {}).get("danger_count", 0) if enable_danger else 0
    )
    secrets_count = (
        data.get("analysis_summary", {}).get("secrets_count", 0)
        if enable_secrets
        else 0
    )

    print("Summary:")
    workspace_data = data.get("workspaces") or {}
    has_workspace_report = bool(
        workspace_data.get("root_package")
        or workspace_data.get("packages")
        or workspace_data.get("diagnostics")
    )
    if has_workspace_report:
        print(
            " * Workspaces: "
            f"{workspace_data.get('total_packages', 0)} packages "
            f"({workspace_data.get('package_count', 0)} child workspaces)"
        )
        if workspace_data.get("diagnostic_count"):
            print(
                f" * Workspace diagnostics: {workspace_data.get('diagnostic_count', 0)}"
            )
    if data["unused_functions"]:
        print(f" * Unreachable functions: {len(data['unused_functions'])}")
    if data["unused_imports"]:
        print(f" * Unused imports: {len(data['unused_imports'])}")
    if data["unused_classes"]:
        print(f" * Unused classes: {len(data['unused_classes'])}")
    if data["unused_variables"]:
        print(f" * Unused variables: {len(data['unused_variables'])}")
    if data["unused_files"]:
        print(f" * Empty files: {len(data['unused_files'])}")
    if enable_danger:
        print(f" * Security issues: {danger_count}")
    if enable_secrets:
        print(f" * Secrets found: {secrets_count}")

    if data["unused_functions"]:
        print("\n - Unreachable Functions")
        print("=======================")
        for i, func in enumerate(data["unused_functions"], 1):
            print(f" {i}. {func['name']}")
            print(f"    └─ {func['file']}:{func['line']}")

    if data["unused_imports"]:
        print("\n - Unused Imports")
        print("================")
        for i, imp in enumerate(data["unused_imports"], 1):
            print(f" {i}. {imp['simple_name']}")
            print(f"    └─ {imp['file']}:{imp['line']}")

    if data["unused_classes"]:
        print("\n - Unused Classes")
        print("=================")
        for i, cls in enumerate(data["unused_classes"], 1):
            print(f" {i}. {cls['name']}")
            print(f"    └─ {cls['file']}:{cls['line']}")

    if data["unused_variables"]:
        print("\n - Unused Variables")
        print("==================")
        for i, var in enumerate(data["unused_variables"], 1):
            print(f" {i}. {var['name']}")
            print(f"    └─ {var['file']}:{var['line']}")

    if data["unused_files"]:
        print("\n - Empty Files")
        print("==============")
        for i, f in enumerate(data["unused_files"], 1):
            print(f" {i}. {f['file']}")
            print(f"    └─ Line {f['line']}")

    if enable_danger and data.get("danger"):
        print("\n - Security Issues")
        print("================")
        for i, f in enumerate(data["danger"], 1):
            print(
                f" {i}. {f['message']} [{f['rule_id']}] ({f['file']}:{f['line']}) Severity: {f['severity']}"
            )

            if f.get("compliance_display"):
                ## just show 3 first
                tags = ", ".join(f["compliance_display"][:3])
                print(f"    └─ Compliance: {tags}")

    if enable_secrets and data.get("secrets"):
        print("\n - Secrets")
        print("==========")
        for i, s in enumerate(data["secrets"], 1):
            rid = s.get("rule_id", "SECRET")
            msg = s.get("message", "Potential secret")
            file = s.get("file")
            line = s.get("line", 1)
            sev = s.get("severity", "HIGH")
            print(f" {i}. {msg} [{rid}] ({file}:{line}) Severity: {sev}")

    if has_workspace_report:
        print("\n - Workspaces")
        print("============")
        root_pkg = workspace_data.get("root_package")
        if root_pkg:
            print(
                f" Root: {root_pkg.get('name')} "
                f"({root_pkg.get('relative_path', root_pkg.get('path'))})"
            )
        for pkg in workspace_data.get("packages", []):
            print(f" * {pkg.get('name')} ({pkg.get('relative_path', pkg.get('path'))})")
        for diag in workspace_data.get("diagnostics", [])[:5]:
            print(f" ! {diag.get('message')}")

    print("\n" + "─" * 50)
    if enable_danger:
        print(
            f"Found {total_dead} dead code items and {danger_count} security flaws. Add this badge to your README:"
        )
    else:
        print(f"Found {total_dead} dead code items. Add this badge to your README:")
    print("```markdown")
    print(
        f"[![Dead Code: {total_dead}](https://img.shields.io/badge/Dead_Code-{total_dead}_detected-orange)](https://github.com/duriantaco/skylos)"
    )
    print("```")

    print("\nNext steps:")
    print("  * Use --interactive to select specific items to remove")
    print("  * Use --dry-run to preview changes before applying them")
