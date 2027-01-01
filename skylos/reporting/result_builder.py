from __future__ import annotations

import os
import traceback
from pathlib import Path

from skylos.analysis.penalties import DEAD_CODE_RULE_BY_TYPE
from skylos.config import load_config, path_override_ignore_reason
from skylos.core.evidence_contract import attach_evidence_contract
from skylos.core.review_context import review_config_hash_for_category
from skylos.reporting.architecture_result import attach_circular_and_architecture
from skylos.core.generated_files import finding_in_files
from skylos.reporting.dead_code_result import (
    _candidate_disposition,
    _evidence_by_name,
    dead_code_candidate_decisions,
    dead_code_evidence,
    dead_code_search_facts,
    definition_context,
    whitelisted_definitions,
)
from skylos.reporting.finding_categories import (
    split_security_reliability_findings,
)
from skylos.reporting.report_scope import (
    apply_report_scope,
    report_only_file_keys,
    without_report_only_files,
)
from skylos.reporting.rollups import attach_directory_rollups

AI_DEFECT_RULE_IDS = {
    "SKY-A101",
    "SKY-L012",
    "SKY-L023",
    "SKY-D222",
    "SKY-D224",
    "SKY-D225",
}


def _debug_traceback():
    if os.getenv("SKYLOS_DEBUG"):
        traceback.print_exc()


def _primary_path(path):
    if not isinstance(path, (list, tuple)):
        return path

    for item in path:
        return item

    return "."


def _normal_set(values):
    return set(values or ())


def build_analysis_result(
    analyzer,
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
    """Assemble the final result dict from analysis outputs."""
    architecture_main_guard_modules = _normal_set(architecture_main_guard_modules)
    pyproject_entrypoint_qnames = _normal_set(pyproject_entrypoint_qnames)
    pyproject_entrypoint_modules = _normal_set(pyproject_entrypoint_modules)

    project_cfg = (
        dict(review_config)
        if isinstance(review_config, dict)
        else load_config(_primary_path(path), config_file=config_file)
    )
    from skylos.deadcode.confidence import (
        BELOW_THRESHOLD_SHOW_WITH,
        calibrate_dead_code_confidence,
        experimental_hidden_counts,
        mark_direct_call_parameters,
    )

    if enable_dead_code:
        mark_direct_call_parameters(
            analyzer.defs, getattr(analyzer, "_python_reachability_report", None)
        )
        # Before the threshold and the evidence ledger read ``confidence``.
        calibrate_dead_code_confidence(
            analyzer.defs, getattr(analyzer, "_ts_demoted_exports", ())
        )
        search = dead_code_search_facts(analyzer, path, files_searched=len(files or ()))
        evidence_names = (
            None
            if include_bulk_context
            else {
                definition.name
                for definition in analyzer.defs.values()
                if definition.references == 0
                and not definition.is_exported
                and definition.confidence > 0
            }
        )
        ledger, evidence = dead_code_evidence(
            analyzer,
            path,
            pyproject_entrypoint_qnames,
            threshold=thr,
            search=search,
            qualified_names=evidence_names,
        )
        evidence_by_name = _evidence_by_name(evidence)
        unused, rescued, abstained = dead_code_candidate_decisions(
            analyzer,
            thr,
            evidence,
            review_config=project_cfg,
            include_review_proofs=include_review_proofs,
            search=search,
            evidence_by_name=evidence_by_name,
        )
        unused = _without_config_ignored_dead_code(unused, project_cfg)
        chains = getattr(analyzer, "_import_chains", None)
        if chains is not None:
            unused = chains.reported(unused)
        examples = getattr(analyzer, "_imported_example_modules", {})
        for item in unused:
            if item.get("type") == "function" and item.get("file") in examples:
                item["review_only"] = True
            elif (
                item.get("type") in {"function", "method", "class", "variable"}
                and str(item.get("file")).endswith(".py")
                and any(
                    caller != item.get("full_name")
                    for caller in item.get("called_by") or ()
                )
            ):
                # Removing a callee alone can break a caller retained by the user.
                item["review_only"] = True
        # Definitions in generated files (Django migrations) are already outside
        # the dead-code scope; empty generated files are not reported either.
        empty_files = without_report_only_files(
            empty_files, report_only_file_keys(analyzer)
        )
        context_map = (
            definition_context(analyzer, thr, evidence, evidence_by_name=evidence_by_name)
            if include_bulk_context
            else {}
        )
        whitelisted = whitelisted_definitions(analyzer, all_suppressed)
    else:
        from skylos.deadcode.evidence import EvidenceLedger

        ledger = EvidenceLedger()
        evidence = ledger.to_dict(None, threshold=thr)
        unused, rescued, abstained = [], [], []
        empty_files = []
        context_map = {}
        whitelisted = []

    result = _base_result(
        analyzer,
        files,
        exclude_folders,
        context_map,
        whitelisted,
        all_suppressed,
        evidence,
        ledger,
        rescued,
        abstained,
        unused,
        analysis_errors,
    )
    _attach_analysis_reports(analyzer, result)
    _attach_workspace(analyzer, result, workspace_inventory, path)
    _attach_findings(
        result,
        enable_secrets,
        enable_danger,
        enable_ai_defects,
        enable_sca,
        all_secrets,
        all_dangers,
        all_ai_defects,
        all_sca,
    )
    _attach_quality(result, enable_quality, enable_ai_defects, all_quality)
    _attach_empty_files(result, empty_files)
    _enrich_danger(result, enable_danger)
    _bucket_unused_definitions(result, unused)
    _attach_entrypoint_hints(analyzer, result["unused_variables"])
    result["unused_variables"].extend(getattr(analyzer, "_enum_member_findings", ()))
    result["unused_variables"].extend(
        getattr(analyzer, "_namespace_member_findings", ())
    )
    _attach_unused_ts_exports(result, unused_ts_exports, project_cfg)
    _apply_path_override_ignores(
        result,
        project_cfg,
        getattr(analyzer, "_project_root", None),
    )
    fold_findings_into_unused_files(result)
    if enable_dead_code:
        hidden_parameters = _hidden_parameter_count(
            analyzer, thr, evidence, project_cfg, evidence_by_name=evidence_by_name
        )
        if hidden_parameters:
            # Unused parameters are below the default threshold (callback and
            # override signatures); say how many and how to list them.
            result["analysis_summary"]["dead_code_below_threshold"] = {
                "unused_parameters": {
                    "count": hidden_parameters,
                    "show_with": BELOW_THRESHOLD_SHOW_WITH["signature_parameter"],
                }
            }
        hidden = experimental_hidden_counts(analyzer.defs, thr)
        if getattr(analyzer, "_rust_variants_below_threshold", False):
            hidden.setdefault("rust", 1)
        if hidden:
            # Never silent: say that experimental-language candidates exist below
            # the threshold and how to list them.
            result["analysis_summary"]["dead_code_experimental"] = {
                language: {"listed": False, "show_with": "--confidence 40"}
                for language in sorted(hidden)
            }

    attach_circular_and_architecture(
        result,
        project_cfg,
        files,
        modmap,
        all_raw_imports,
        enable_quality,
        all_quality,
        architecture_abstractness,
        architecture_loc,
        architecture_main_guard_modules,
        pyproject_entrypoint_qnames,
        pyproject_entrypoint_modules,
        ts_importers_of=ts_importers_of,
        project_root=getattr(analyzer, "_project_root", None),
        workspace_inventory=workspace_inventory,
        ts_module_requests=getattr(analyzer, "_ts_module_requests", None),
        ts_module_resolver=getattr(analyzer, "_ts_module_resolver", None),
    )
    graded_files = files
    apply_report_scope(result, analyzer, modmap=modmap, raw_imports=all_raw_imports)
    if isinstance(getattr(analyzer, "_review_context", None), dict):
        _attach_effective_review_config_hashes(result, project_cfg)
    measured_paths = {str(file) for file in graded_files}
    result["analysis_summary"]["maintainability_inventory"] = [
        item
        for item in getattr(analyzer, "_maintainability_inventory", [])
        if item.get("file") in measured_paths
    ]
    from skylos.reporting.typing_coverage import summarize_typing_coverage

    typing_coverage = summarize_typing_coverage(
        getattr(analyzer, "_annotation_coverage", []), measured_paths=measured_paths
    )
    if typing_coverage is not None:
        result["analysis_summary"]["typing_coverage"] = typing_coverage
    _attach_grade(
        result,
        graded_files,
        enable_danger,
        enable_quality,
        enable_ai_defects,
        enable_sca,
        enable_secrets,
        enable_dead_code=enable_dead_code,
    )
    attach_directory_rollups(result, getattr(analyzer, "_project_root", None))
    from skylos.reporting.finding_types import (
        annotate_finding_types,
        summarize_finding_types,
    )

    annotate_finding_types(result)
    result["analysis_summary"]["finding_type_counts"] = summarize_finding_types(result)
    if result.get("assessment"):
        result["analysis_summary"]["assessment_scope"] = "all_analyzed_findings"
    return result


def _has_hidden_parameter_at_cap(definitions, cap: int) -> bool:
    for definition in definitions:
        if (
            getattr(definition, "type", None) == "parameter"
            and getattr(definition, "references", 0) == 0
            and getattr(definition, "confidence", 0) == cap
        ):
            return True
    return False


def _is_hidden_parameter_candidate(
    definition, *, cap, thr, evidence_by_name, norm_cache, report_only_keys
) -> bool:
    if (
        getattr(definition, "type", None) != "parameter"
        or getattr(definition, "references", 0) != 0
        or getattr(definition, "is_exported", False)
    ):
        return False
    conf = getattr(definition, "confidence", 0)
    if conf < cap or conf >= thr:
        return False
    if (
        _candidate_disposition(definition, cap, evidence_by_name, norm_cache)
        != "reported"
    ):
        return False
    return not (
        report_only_keys
        and finding_in_files({"file": str(definition.filename)}, report_only_keys)
    )


def _hidden_parameter_count(
    analyzer, thr, evidence, project_cfg, *, evidence_by_name=None
) -> int:
    """Unused parameters the threshold hides, counted as the report would list
    them at the parameter cap (same decisions, same report-scope filtering)."""
    from skylos.deadcode.confidence import CONFIDENCE_CAPS

    cap = CONFIDENCE_CAPS["signature_parameter"]
    if cap >= thr or not _has_hidden_parameter_at_cap(analyzer.defs.values(), cap):
        return 0
    if evidence_by_name is None:
        evidence_by_name = _evidence_by_name(evidence)
    report_only_keys = report_only_file_keys(analyzer)
    scoped_keys = getattr(analyzer, "_dead_code_scope_keys", None)
    norm_cache: dict[str, str] = {}
    return sum(
        1
        for key, definition in analyzer.defs.items()
        if (scoped_keys is None or key in scoped_keys)
        and _is_hidden_parameter_candidate(
            definition,
            cap=cap,
            thr=thr,
            evidence_by_name=evidence_by_name,
            norm_cache=norm_cache,
            report_only_keys=report_only_keys,
        )
    )


def _attach_effective_review_config_hashes(result, root_config):
    """Bind worker findings to the config their worker actually consumed."""
    from skylos.core.review_decisions import FINDING_SECTIONS

    root_hashes: dict[str, str | None] = {}
    effective_hashes: dict[tuple[int, str], str | None] = {}
    for section, category, _default_rule_id in FINDING_SECTIONS:
        findings = result.get(section)
        if not isinstance(findings, list):
            continue
        root_hash = root_hashes.setdefault(
            category,
            review_config_hash_for_category(root_config, category),
        )
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if "_analysis_worker_config" not in finding:
                continue
            effective_config = finding.pop("_analysis_worker_config")
            if root_hash is None or not isinstance(effective_config, dict):
                finding["_analysis_config_hash"] = "invalid"
                continue
            cache_key = (id(effective_config), category)
            if cache_key not in effective_hashes:
                effective_hashes[cache_key] = review_config_hash_for_category(
                    effective_config,
                    category,
                )
            effective_hash = effective_hashes[cache_key]
            if effective_hash is None:
                finding["_analysis_config_hash"] = "invalid"
            elif effective_hash != root_hash:
                finding["_analysis_config_hash"] = effective_hash


def _base_result(
    analyzer,
    files,
    exclude_folders,
    context_map,
    whitelisted,
    all_suppressed,
    dead_code_evidence,
    dead_code_ledger,
    dead_code_rescues,
    dead_code_abstentions,
    reported_dead_code,
    analysis_errors,
):
    normalized_analysis_errors = [
        dict(error) for error in (analysis_errors or []) if isinstance(error, dict)
    ]
    evidence_summary = dead_code_ledger.summary()
    evidence_summary["candidate_decisions"] = {
        "reported": len(reported_dead_code),
        "rescued": len(dead_code_rescues),
        "abstained": len(dead_code_abstentions),
    }
    return {
        "definitions": context_map,
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "unused_parameters": [],
        "unused_files": [],
        "analysis_errors": normalized_analysis_errors,
        "whitelisted": whitelisted,
        "suppressed": all_suppressed,
        "dead_code_evidence": dead_code_evidence,
        "dead_code_rescues": dead_code_rescues,
        "dead_code_abstentions": dead_code_abstentions,
        "analysis_summary": {
            "total_files": len(files),
            "excluded_folders": exclude_folders or [],
            "languages": analyzer._count_languages(files),
            "analysis_error_count": len(normalized_analysis_errors),
            "dead_code_evidence": evidence_summary,
        },
    }


def _attach_analysis_reports(analyzer, result):
    review_context = getattr(analyzer, "_review_context", None)
    if isinstance(review_context, dict):
        result["analysis_summary"]["review_context"] = dict(review_context)

    analysis_scope = getattr(analyzer, "_analysis_scope", None)
    if isinstance(analysis_scope, dict):
        result["analysis_summary"]["comparison_scope"] = dict(analysis_scope)

    liveness_report = getattr(analyzer, "_dead_code_liveness_report", None)
    if liveness_report is not None:
        result["analysis_summary"]["dead_code_liveness"] = liveness_report.to_dict()

    grep_verify_report = getattr(analyzer, "_grep_verify_report", None)
    if grep_verify_report is not None:
        result["analysis_summary"]["grep_verify"] = dict(grep_verify_report)

    sca_coverage = getattr(analyzer, "_sca_coverage", None)
    if isinstance(sca_coverage, dict):
        result["analysis_summary"]["sca_coverage"] = dict(sca_coverage)
    supply_chain_summary = getattr(analyzer, "_supply_chain_summary", None)
    if isinstance(supply_chain_summary, dict):
        result["analysis_summary"].update(supply_chain_summary)

    dependency_import_notes = getattr(analyzer, "_dependency_import_notes", None)
    if isinstance(dependency_import_notes, dict):
        result["analysis_summary"]["dependency_imports"] = dict(dependency_import_notes)

    verification_checks = getattr(analyzer, "_ai_verification_checks", None)
    if isinstance(verification_checks, list):
        from skylos.core.verification_coverage import build_ai_verification_coverage

        expected_checks = getattr(analyzer, "_ai_verification_expectations", None)
        result["analysis_summary"]["ai_verification"] = build_ai_verification_coverage(
            verification_checks,
            expected_checks=expected_checks
            if isinstance(expected_checks, list)
            else None,
        )

    language_engines = getattr(analyzer, "_language_engine_reports", None)
    if isinstance(language_engines, dict) and language_engines:
        result["analysis_summary"]["language_engines"] = {
            str(language): dict(report)
            for language, report in language_engines.items()
            if isinstance(report, dict)
        }
        incomplete_languages = sorted(
            str(language)
            for language, report in language_engines.items()
            if isinstance(report, dict) and report.get("status") == "partial"
        )
        if incomplete_languages:
            result["analysis_summary"]["incomplete_languages"] = incomplete_languages


def _attach_workspace(analyzer, result, workspace_inventory, path):
    if workspace_inventory is None:
        return
    if hasattr(analyzer, "_project_root"):
        project_root = analyzer._project_root
    else:
        project_root = Path(_primary_path(path)).resolve()
    summary = result["analysis_summary"]
    result["workspaces"] = workspace_inventory.to_dict(project_root)
    summary["monorepo_detected"] = workspace_inventory.is_monorepo
    summary["workspace_count"] = len(workspace_inventory.packages)
    summary["workspace_total_packages"] = workspace_inventory.total_packages
    summary["workspace_diagnostic_count"] = len(workspace_inventory.diagnostics)


def _attach_findings(
    result,
    enable_secrets,
    enable_danger,
    enable_ai_defects,
    enable_sca,
    all_secrets,
    all_dangers,
    all_ai_defects,
    all_sca,
):
    summary = result["analysis_summary"]
    if enable_secrets and all_secrets:
        result["secrets"] = all_secrets
        summary["secrets_count"] = len(all_secrets)
    if enable_danger and all_dangers:
        security_findings, reliability = split_security_reliability_findings(
            all_dangers
        )
        core_danger, ai_defects = _split_ai_defect_findings(security_findings)
        if core_danger:
            result["danger"] = [
                attach_evidence_contract(finding, analyzer_owned=True)
                for finding in core_danger
            ]
            summary["danger_count"] = len(core_danger)
        if reliability:
            result["reliability"] = [
                attach_evidence_contract(finding, analyzer_owned=True)
                for finding in reliability
            ]
            summary["reliability_count"] = len(reliability)
        if enable_ai_defects:
            _append_ai_defects(result, ai_defects)
    if enable_ai_defects:
        _append_ai_defects(result, all_ai_defects)
    if enable_sca:
        result["dependency_vulnerabilities"] = all_sca
        summary["sca_count"] = len(all_sca)


def _split_ai_defect_findings(findings):
    ai_defects = []
    remaining = []
    for finding in findings:
        rule_id = str(finding.get("rule_id", ""))
        if rule_id in AI_DEFECT_RULE_IDS:
            ai_defects.append(finding)
        else:
            remaining.append(finding)
    return remaining, ai_defects


def _append_ai_defects(result, findings):
    if not findings:
        return
    ai_defects = result.setdefault("ai_defects", [])
    ai_defects.extend(
        attach_evidence_contract(finding, analyzer_owned=True) for finding in findings
    )
    result["analysis_summary"]["ai_defects_count"] = len(ai_defects)


def _split_quality_findings(all_quality):
    custom_hits = []
    non_custom = []
    for finding in all_quality:
        rule_id = str(finding.get("rule_id", ""))
        if rule_id.startswith("CUSTOM-"):
            custom_hits.append(finding)
        else:
            non_custom.append(finding)
    core_quality, ai_defects = _split_ai_defect_findings(non_custom)
    return core_quality, custom_hits, ai_defects


def _attach_quality(result, enable_quality, enable_ai_defects, all_quality):
    if not enable_quality or not all_quality:
        return
    core_quality, custom_hits, ai_defects = _split_quality_findings(all_quality)
    if ai_defects or core_quality:
        from skylos.rules.quality.standards import enrich_finding

        for finding in ai_defects + core_quality:
            enrich_finding(finding)
    if enable_ai_defects:
        _append_ai_defects(result, ai_defects)
    if core_quality:
        result["quality"] = core_quality
        result["analysis_summary"]["quality_count"] = len(core_quality)
    if custom_hits:
        result["custom_rules"] = custom_hits
        result["analysis_summary"]["custom_rules_count"] = len(custom_hits)


def _attach_empty_files(result, empty_files):
    if not empty_files:
        return
    result["unused_files"] = empty_files
    result["analysis_summary"]["unused_files_count"] = len(empty_files)


_PYTHON_SUFFIXES = (".py", ".pyi", ".pyw")


def _attach_python_security_cwes(findings) -> None:
    """Python security findings carry their rule's CWE ids for SARIF and
    compliance consumers. A finding that already names its CWEs keeps them."""
    from skylos.rules.quality.standards import security_cwe_entries

    for finding in findings:
        if not isinstance(finding, dict) or finding.get("cwe"):
            continue
        if not str(finding.get("file") or "").lower().endswith(_PYTHON_SUFFIXES):
            continue
        entries = security_cwe_entries(finding.get("rule_id"))
        if entries:
            finding["cwe"] = entries


def _enrich_danger(result, enable_danger):
    if not enable_danger or not result.get("danger"):
        return
    from skylos.rules.compliance import enrich_findings_with_compliance

    _attach_python_security_cwes(result["danger"])
    result["danger"] = enrich_findings_with_compliance(result["danger"])


def _without_config_ignored_dead_code(unused, project_cfg):
    ignored = set((project_cfg or {}).get("ignore") or ())
    if not ignored:
        return unused
    return [
        item
        for item in unused
        if DEAD_CODE_RULE_BY_TYPE.get(item.get("type")) not in ignored
    ]


def _bucket_unused_definitions(result, unused):
    buckets = {
        "function": "unused_functions",
        "method": "unused_functions",
        "import": "unused_imports",
        "class": "unused_classes",
        "type": "unused_classes",
        "variable": "unused_variables",
        "constant": "unused_variables",
        "parameter": "unused_parameters",
    }
    for item in unused:
        bucket = buckets.get(item["type"])
        if bucket:
            result[bucket].append(item)


def _attach_entrypoint_hints(analyzer, variables):
    """Add guidance only after reachability and confidence have been decided."""
    report = getattr(analyzer, "_dead_code_liveness_report", None)
    hints = getattr(report, "entrypoint_hints", None)
    if not hints:
        return
    for item in variables:
        key = (item.get("file"), item.get("line"), item.get("full_name"))
        if key in hints:
            item["entrypoint_hint"] = hints[key]


def _attach_unused_ts_exports(result, unused_ts_exports, project_cfg):
    ignored = set((project_cfg or {}).get("ignore") or ())
    if unused_ts_exports and ignored:
        unused_ts_exports = [
            item for item in unused_ts_exports if item.get("rule_id") not in ignored
        ]
    if not unused_ts_exports:
        return
    result.setdefault("unused_exports", []).extend(unused_ts_exports)
    result["analysis_summary"]["unused_exports_count"] = len(unused_ts_exports)


_OVERRIDE_SECTION_COUNT_KEYS = {
    "danger": "danger_count",
    "reliability": "reliability_count",
    "quality": "quality_count",
    "ai_defects": "ai_defects_count",
    "secrets": "secrets_count",
    "custom_rules": "custom_rules_count",
    "unused_files": "unused_files_count",
    "unused_exports": "unused_exports_count",
}
_OVERRIDE_TARGET_SECTIONS = (
    "danger",
    "reliability",
    "quality",
    "ai_defects",
    "secrets",
    "custom_rules",
    "unused_functions",
    "unused_imports",
    "unused_variables",
    "unused_classes",
    "unused_parameters",
    "unused_files",
    "unused_exports",
)


def _finding_rule_id_for_override(item: dict, section: str) -> str | None:
    rule_id = item.get("rule_id") or item.get("id")
    if isinstance(rule_id, str) and rule_id.strip():
        return rule_id.strip().upper()
    if section == "unused_files":
        return "SKY-E002"
    if section == "unused_exports":
        return "SKY-U000"
    item_type = item.get("type")
    if isinstance(item_type, str):
        return DEAD_CODE_RULE_BY_TYPE.get(item_type)
    return None


def _apply_path_override_ignores(result, project_cfg, project_root) -> None:
    if not isinstance(project_cfg, dict) or not project_cfg.get("overrides"):
        return
    suppressed = result.setdefault("suppressed", [])
    summary = result.get("analysis_summary")
    for section in _OVERRIDE_TARGET_SECTIONS:
        rows = result.get(section)
        if not isinstance(rows, list) or not rows:
            continue
        kept = []
        changed = False
        for item in rows:
            if not isinstance(item, dict):
                kept.append(item)
                continue
            item_file = item.get("file") or item.get("file_path")
            rule_id = _finding_rule_id_for_override(item, section)
            reason = path_override_ignore_reason(
                item_file, rule_id, project_cfg, project_root=project_root
            )
            if reason is not None:
                suppressed.append(
                    {
                        **item,
                        "category": section,
                        "reason": reason,
                        "suppression_code": "path_override",
                    }
                )
                changed = True
            else:
                kept.append(item)
        if changed:
            result[section] = kept
            count_key = _OVERRIDE_SECTION_COUNT_KEYS.get(section)
            if count_key and isinstance(summary, dict) and count_key in summary:
                summary[count_key] = len(kept)


# Findings about the contents of a file: once the whole file is reported
# unused, deleting it resolves them too.
_FILE_CONTENT_SECTIONS = (
    "unused_functions",
    "unused_imports",
    "unused_classes",
    "unused_variables",
    "unused_parameters",
    "unused_exports",
)
_FILE_CONTENT_QUALITY_RULES = frozenset({"SKY-Q408", "SKY-Q414"})


def fold_findings_into_unused_files(result) -> int:
    """Report an unused JS/TS file once, not once per symbol inside it.

    A file no entry reaches is one "unused file" finding; judging every
    symbol inside it as well would make a missed entry cost a file finding
    plus one finding per symbol. Symbol, export, import, unlisted-dependency
    (SKY-Q408) and unresolved-import (SKY-Q414) findings inside a file that
    SKY-E003 reports are folded into that finding: the file finding lists
    them under ``folded_findings`` (rule, name, line) and
    ``analysis_summary.dead_code_folded_into_unused_files`` counts them.
    """
    unused = {}
    for item in result.get("unused_files") or ():
        if item.get("rule_id") == "SKY-E003" and item.get("file"):
            unused[os.path.realpath(str(item["file"]))] = item
    if not unused:
        return 0
    folded_by_rule = {}

    def keep(item, section) -> bool:
        path = item.get("file")
        if not path or os.path.realpath(str(path)) not in unused:
            return True
        rule = item.get("rule_id") or section
        folded_by_rule[rule] = folded_by_rule.get(rule, 0) + 1
        unused[os.path.realpath(str(path))].setdefault("folded_findings", []).append(
            {
                "rule_id": rule,
                "name": item.get("name") or item.get("simple_name") or "",
                "full_name": item.get("full_name"),
                "type": item.get("type"),
                "line": item.get("line"),
                "confidence": item.get("confidence"),
            }
        )
        # The row stays in its section (Done, cleanup, PR impact and editor
        # integrations read it there); reports group it under the file.
        item["folded_into"] = unused[os.path.realpath(str(path))]["file"]
        return True

    for section in _FILE_CONTENT_SECTIONS:
        items = result.get(section)
        if items:
            result[section] = [item for item in items if keep(item, section)]
    quality = result.get("quality")
    if quality:
        result["quality"] = [
            item
            for item in quality
            if item.get("rule_id") not in _FILE_CONTENT_QUALITY_RULES
            or keep(item, "quality")
        ]
        result["analysis_summary"]["quality_count"] = len(result["quality"])
    if "unused_exports" in result:
        result["analysis_summary"]["unused_exports_count"] = len(
            result["unused_exports"]
        )
    folded = sum(folded_by_rule.values())
    if folded:
        result["analysis_summary"]["dead_code_folded_into_unused_files"] = {
            "count": folded,
            "by_rule": dict(sorted(folded_by_rule.items())),
        }
    return folded


def with_folded_findings(result):
    """A copy of ``result`` with folded findings back in their sections.

    For harnesses that score symbol-level findings: a symbol folded into an
    unused file's SKY-E003 finding is still reported.
    """
    if not isinstance(result, dict):
        return result
    expanded = dict(result)
    present = {
        (
            section,
            str(item.get("file")),
            item.get("line"),
            item.get("name") or item.get("simple_name"),
        )
        for section in _FILE_CONTENT_SECTIONS
        for item in result.get(section) or ()
        if isinstance(item, dict)
    }
    for row in result.get("unused_files") or ():
        if not isinstance(row, dict):
            continue
        for folded in row.get("folded_findings") or ():
            section = folded.get("rule_id")
            if section not in _FILE_CONTENT_SECTIONS:
                continue
            if (
                section,
                str(row.get("file")),
                folded.get("line"),
                folded.get("name"),
            ) in present:
                continue
            if expanded.get(section) is result.get(section):
                expanded[section] = list(result.get(section) or ())
            expanded[section].append(
                {
                    "name": folded.get("name"),
                    "simple_name": folded.get("name"),
                    "full_name": folded.get("full_name") or folded.get("name"),
                    "type": folded.get("type"),
                    "file": row.get("file"),
                    "line": folded.get("line"),
                    "confidence": folded.get("confidence"),
                    "folded_into": "SKY-E003",
                }
            )
    return expanded


def _attach_grade(
    result,
    files,
    enable_danger,
    enable_quality,
    enable_ai_defects,
    enable_sca,
    enable_secrets,
    *,
    enable_dead_code=True,
):
    try:
        from skylos.reporting.grader import count_lines_of_code
        from skylos.reporting.assessment import compute_assessment

        total_loc = count_lines_of_code(files)
        categories = _grade_categories(
            enable_danger,
            enable_quality,
            enable_ai_defects,
            enable_sca,
            enable_secrets,
            enable_dead_code=enable_dead_code,
        )
        # A supplemental finding is evidence of risk, not evidence that an
        # entire scanner phase ran. Assessment counts every finding separately.
        result["analysis_summary"]["total_loc"] = total_loc
        result["analysis_summary"]["grade_categories"] = categories
        if result.get("analysis_errors") or result["analysis_summary"].get(
            "incomplete_languages"
        ):
            result["analysis_summary"]["grade_unavailable_reason"] = (
                "analysis_incomplete"
            )
        result["assessment"] = compute_assessment(result, scanned_checks=categories)
    except Exception:
        _debug_traceback()


def _grade_categories(
    enable_danger,
    enable_quality,
    enable_ai_defects,
    enable_sca,
    enable_secrets,
    *,
    enable_dead_code=True,
):
    categories = []
    if enable_danger:
        categories.append("security")
    if enable_quality:
        categories.append("quality")
    if enable_ai_defects:
        categories.append("ai_defects")
    if enable_dead_code:
        categories.append("dead_code")
    if enable_sca:
        categories.append("dependencies")
    if enable_secrets:
        categories.append("secrets")
    return categories
