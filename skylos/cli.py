import argparse
import importlib
import importlib.util
import json
import sys
import re
import logging
import os
import secrets as secrets_lib
import tempfile
from types import SimpleNamespace
from skylos.core.ci_env import auto_diff_base_ref
from skylos.cli_core.dispatch import (
    EARLY_COMMAND_HANDLERS as EARLY_COMMAND_HANDLERS,
    dispatch_early_command,
    is_first_level_help_request,
    run_early_command_help,
)
from skylos.cli_core.main_parser import (
    apply_main_output_format,
    build_main_parser,
    parse_main_cli_args,
)
from skylos.constants import (
    parse_config_exclude_folders,
    parse_exclude_folders,
    DEFAULT_EXCLUDE_FOLDERS,
    get_non_library_dir_kind,
)
from skylos.config import (
    ConfigError as ConfigError,
    load_config,
    resolve_config_file_path,
)
from skylos.cloud.credentials import PROVIDERS
from skylos.core.result_cache import (
    build_trace_cache_key,
    load_trace_cache,
    read_trace_payload,
    save_trace_cache,
    write_trace_payload,
)
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.core.standard_streams import prepare_standard_streams
from skylos.remediation.safety import resolve_remediation_path

from pathlib import Path
import pathlib
import skylos
from io import StringIO
import subprocess
import textwrap

from skylos.core.git_safety import (
    read_only_git_command,
    read_only_git_environment,
    worktree_safe_git_command,
)

from skylos.reporting.github_annotations import (
    _emit_github_annotation as _emit_github_annotation,
    _emit_github_annotations,
    _emit_github_grade_annotation as _emit_github_grade_annotation,
    _filter_github_annotations_by_severity as _filter_github_annotations_by_severity,
    _github_annotation_items as _github_annotation_items,
    _github_annotation_sort_key as _github_annotation_sort_key,
    _github_dead_code_annotation as _github_dead_code_annotation,
    _github_finding_annotation as _github_finding_annotation,
)
from skylos.reporting.llm_report import (
    _collect_llm_report_findings as _collect_llm_report_findings,
    _default_dead_code_llm_fields as _default_dead_code_llm_fields,
    _format_llm_report_section as _format_llm_report_section,
    _generate_llm_report as _generate_llm_report,
    _llm_report_code_block as _llm_report_code_block,
    _llm_report_secret_block as _llm_report_secret_block,
    _llm_report_sort_key as _llm_report_sort_key,
)
from skylos.ui.rich_report import (
    _dead_code_why as _dead_code_why,
    _display_cap as _display_cap,
    _display_rule_name as _display_rule_name,
    _format_confidence as _format_confidence,
    _grep_verify_pill as _grep_verify_pill,
    _quality_detail as _quality_detail,
    _render_circular_deps as _render_circular_deps,
    _render_custom_rules as _render_custom_rules,
    _render_danger as _render_danger,
    _render_grade as _render_grade,
    _render_quality as _render_quality,
    _render_result_tree as _render_result_tree,
    _render_sca as _render_sca,
    _render_secrets as _render_secrets,
    _render_unused as _render_unused,
    _render_unused_simple as _render_unused_simple,
    _results_pill as _results_pill,
    _score_style as _score_style,
    _verification_label as _verification_label,
    _verification_proof as _verification_proof,
    render_results,
)

from rich.console import Console
from rich.markup import escape as _escape_markup
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress as Progress
from rich.progress import SpinnerColumn as SpinnerColumn
from rich.progress import TextColumn as TextColumn
from rich.theme import Theme
from rich.logging import RichHandler
from rich.rule import Rule


class _LazyInquirer:
    """Import inquirer only when an interactive prompt is actually used."""

    _module = None

    def _load(self):
        if self._module is None:
            self._module = importlib.import_module("inquirer")
        return self._module

    def __getattr__(self, name):
        return getattr(self._load(), name)


def _inquirer_available() -> bool:
    try:
        return importlib.util.find_spec("inquirer") is not None
    except (ImportError, ValueError):
        return False


INTERACTIVE_AVAILABLE = _inquirer_available()
inquirer = _LazyInquirer() if INTERACTIVE_AVAILABLE else None


def _get_inquirer():
    return inquirer if INTERACTIVE_AVAILABLE else None


logger = logging.getLogger(__name__)

SarifExporter = None
SkylosLLM = None
AnalyzerConfig = None
LLM_AVAILABLE = False

DEFAULT_AGENT_MODEL = "gpt-4.1"
AGENT_PROVIDER_CHOICES = (
    "openai",
    "anthropic",
    "google",
    "mistral",
    "groq",
    "xai",
    "together",
    "deepseek",
    "ollama",
)
AGENT_PROVIDER_HELP = "Force LLM provider"
AGENT_BASE_URL_HELP = "OpenAI-compatible base URL (Ollama/LM Studio/vLLM)"


def _codemods_module():
    return importlib.import_module("skylos.remediation.codemods")


def remove_unused_import_cst(*args, **kwargs):
    return _codemods_module().remove_unused_import_cst(*args, **kwargs)


def remove_unused_function_cst(*args, **kwargs):
    return _codemods_module().remove_unused_function_cst(*args, **kwargs)


def comment_out_unused_import_cst(*args, **kwargs):
    return _codemods_module().comment_out_unused_import_cst(*args, **kwargs)


def comment_out_unused_function_cst(*args, **kwargs):
    return _codemods_module().comment_out_unused_function_cst(*args, **kwargs)


def run_analyze(*args, **kwargs):
    from skylos.analyzer import analyze as run_analyze_impl

    return run_analyze_impl(*args, **kwargs)


_REAL_RUN_ANALYZE = run_analyze


def resolve_llm_runtime(*args, **kwargs):
    from skylos.llm.runtime import resolve_llm_runtime as resolve_llm_runtime_impl

    return resolve_llm_runtime_impl(*args, **kwargs)


def run_gate_interaction(*args, **kwargs):
    from skylos.core.gatekeeper import run_gate_interaction as run_gate_interaction_impl

    return run_gate_interaction_impl(*args, **kwargs)


def upload_report(*args, **kwargs):
    from skylos.api import upload_report as upload_report_impl

    return upload_report_impl(*args, **kwargs)


def run_pipeline(*args, **kwargs):
    from skylos.pipeline import run_pipeline as run_pipeline_impl

    return run_pipeline_impl(*args, **kwargs)


def review_security_scan_result(*args, **kwargs):
    from skylos.llm.security_taskflow import (
        review_security_analysis_result as review_security_analysis_result_impl,
    )

    return review_security_analysis_result_impl(*args, **kwargs)["result"]


def run_security_taskflow(*args, **kwargs):
    from skylos.llm.security_taskflow import (
        run_security_taskflow as run_security_taskflow_impl,
    )

    return run_security_taskflow_impl(*args, **kwargs)


def discover_source_files(*args, **kwargs):
    from skylos.core.file_discovery import (
        discover_source_files as discover_source_files_impl,
    )

    return discover_source_files_impl(*args, **kwargs)


def _read_staged_text(project_root: Path, relpath: str) -> str | None:
    from skylos.core.source_encoding import (
        ECMASCRIPT_SOURCE_SUFFIXES,
        decode_ecmascript_source,
    )

    command = worktree_safe_git_command(["show", f":{relpath}"], project_root)
    if command is None:
        return None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            cwd=project_root,
            env=read_only_git_environment(),
            timeout=30,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    if Path(relpath).suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
        try:
            return decode_ecmascript_source(result.stdout)
        except UnicodeError:
            # Keep scanning the staged bytes for secrets in unrecognized encodings.
            pass
    return result.stdout.decode("utf-8", errors="replace")


def _scan_staged_secret_files(
    project_root: Path,
    relpaths: list[str],
    *,
    ignore_tests: bool,
) -> list[dict]:
    from skylos.rules.secrets import scan_ctx as secret_scan_ctx

    findings: list[dict] = []
    for relpath in relpaths:
        src = _read_staged_text(project_root, relpath)
        if src is None:
            candidate = (project_root / relpath).resolve()
            try:
                src = candidate.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
        ctx = {
            "relpath": relpath,
            "lines": src.splitlines(True),
            "tree": None,
        }
        findings.extend(list(secret_scan_ctx(ctx, ignore_tests=ignore_tests)))
    return findings


def _join_phrase(parts: list[str]) -> str:
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return " ".join((parts[0], "and", parts[1]))
    return f"{', '.join(parts[:-1])}, {' '.join(('and', parts[-1]))}"


def _list_dirty_relevant_paths(
    project_root: Path, is_relevant_path
) -> list[str] | None:
    # ``status`` hashes stat-dirty files through the repository's clean
    # filters: neutralize every configured filter/diff driver, or report
    # "cannot tell" (None) so the caller falls back to a staged snapshot.
    command = worktree_safe_git_command(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"], project_root
    )
    if command is None:
        return None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            cwd=project_root,
            env=read_only_git_environment(),
            timeout=30,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    relevant = []
    records = iter(os.fsdecode(result.stdout).split("\0"))
    for record in records:
        if len(record) <= 3:
            continue
        status, relpath = record[:2], record[3:]
        # Porcelain -z lists the destination first, then the original path.
        original = next(records, None) if "R" in status or "C" in status else None
        if status[1] != " ":
            relevant.extend(
                path
                for path in (relpath, original)
                if path and is_relevant_path(Path(path))
            )
    return relevant


def _deep_audit_output_exclude_paths(
    audit_path: pathlib.Path,
    output_path: str | None,
) -> list[pathlib.Path] | None:
    if not output_path:
        return None

    target = audit_path.resolve()
    project_root = target.parent if target.is_file() else target
    output = pathlib.Path(output_path).expanduser()
    if not output.is_absolute():
        output = pathlib.Path.cwd() / output
    output = output.resolve()
    try:
        output.relative_to(project_root)
    except ValueError:
        return None
    return [output]


def _deep_audit_project_root(audit_path: pathlib.Path) -> pathlib.Path:
    target = audit_path.resolve()
    return target.parent if target.is_file() else target


def _empty_changed_deep_audit_payload(
    audit_path: pathlib.Path,
    *,
    fail_on: str | None,
    export_format: str,
    severity: str | None,
    verdicts: list[str] | None,
) -> tuple[dict, object | None]:
    from skylos.audit.export import build_deep_audit_export
    from skylos.audit.store import AuditStore
    from skylos.audit.types import AuditCIGateSummary, AuditScanSummary

    project_root = _deep_audit_project_root(audit_path)
    store = AuditStore(project_root)
    summary = AuditScanSummary(
        project_id=store.project_id,
        project_root=str(project_root),
        files_scanned=0,
        records_written=0,
        candidate_count=0,
        redacted_candidates=0,
        pending_files=0,
        not_analyzed_files=0,
        complete=True,
    )
    payload = {
        "mode": "deep_no_changes",
        "changed_scope": True,
        "no_changed_files": True,
        "summary": summary.to_dict(),
        "audit_project_dir": str(store.project_dir),
        "changed_files": [],
    }
    if fail_on:
        payload["ci"] = AuditCIGateSummary(
            fail_on=fail_on,
            exit_code=0,
            blocking_counts={
                "findings": 0,
                "pending": 0,
                "not_analyzed": 0,
                "skipped": 0,
                "error": 0,
                "locked": 0,
                "stale_analyzed": 0,
                "limited": 0,
                "rejected_source_files": 0,
            },
            complete=True,
            reason="no changed files to audit",
        ).to_dict()

    export_payload = None
    if export_format in {"json", "sarif", "md", "markdown", "md-dir"}:
        export_payload = build_deep_audit_export(
            store=store,
            min_severity=severity,
            verdicts=verdicts,
            allowed_files=[],
        )
        payload["export"] = export_payload
    return payload, export_payload


def _write_deep_audit_payload(path: str | pathlib.Path, payload: dict) -> None:
    from skylos.audit.export import write_deep_audit_export

    write_deep_audit_export(payload, path, "json")


def _handle_empty_changed_deep_audit(
    agent_args,
    audit_path: pathlib.Path,
    console,
) -> int:
    export_format = getattr(agent_args, "format", "table")
    output_path = getattr(agent_args, "output", None)
    quiet = getattr(agent_args, "quiet", False)
    payload, export_payload = _empty_changed_deep_audit_payload(
        audit_path,
        fail_on=getattr(agent_args, "fail_on", None),
        export_format=export_format,
        severity=getattr(agent_args, "severity", None),
        verdicts=getattr(agent_args, "verdict", None),
    )

    if export_format in {"sarif", "md", "markdown", "md-dir"}:
        if export_payload is None:
            return 1
        from skylos.audit.export import (
            render_deep_audit_export,
            write_deep_audit_export,
        )

        if output_path:
            written_paths = write_deep_audit_export(
                export_payload,
                output_path,
                export_format,
            )
            if not quiet:
                console.print(
                    f"[dim]No changed files to audit. Written "
                    f"{len(written_paths)} empty export file(s) to "
                    f"{output_path}[/dim]"
                )
        elif not quiet:
            print(render_deep_audit_export(export_payload, export_format), end="")
        return 0

    if output_path:
        _write_deep_audit_payload(output_path, payload)

    if export_format == "json":
        if not quiet:
            print(json.dumps(payload, indent=2, sort_keys=True))
    elif not quiet:
        if output_path:
            console.print(
                f"[dim]No changed files to audit. Wrote empty audit report "
                f"to {output_path}[/dim]"
            )
        else:
            console.print("[dim]No changed files to audit.[/dim]")
    return 0


def _create_precommit_snapshot(project_root: Path):
    snapshot_dir = tempfile.TemporaryDirectory(prefix="skylos_precommit_")
    snapshot_root = Path(snapshot_dir.name).resolve()
    # ``checkout-index`` runs the repository's smudge filters while writing the
    # snapshot: neutralize every configured filter, or skip the snapshot.
    command = worktree_safe_git_command(
        [
            "checkout-index",
            "--all",
            "--force",
            f"--prefix={str(snapshot_root) + os.sep}",
        ],
        project_root,
    )
    if command is None:
        snapshot_dir.cleanup()
        return None, None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            cwd=project_root,
            env=read_only_git_environment(),
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        snapshot_dir.cleanup()
        return None, None
    if result.returncode != 0:
        snapshot_dir.cleanup()
        return None, None
    return snapshot_dir, snapshot_root


def _remap_precommit_result_files(
    result: dict, source_root: Path, target_root: Path
) -> dict:
    if source_root.resolve() == target_root.resolve():
        return result

    remapped = dict(result)
    for category in [
        "unused_functions",
        "unused_imports",
        "unused_classes",
        "unused_variables",
        "unused_parameters",
        "unused_files",
        "danger",
        "reliability",
        "quality",
        "ai_defects",
        "secrets",
        "custom_rules",
        "dependency_vulnerabilities",
        "publisher_change_findings",
        "reviewed_findings",
    ]:
        items = result.get(category, [])
        if not items:
            continue

        mapped_items = []
        for item in items:
            if not isinstance(item, dict):
                mapped_items.append(item)
                continue

            mapped = dict(item)
            file_value = mapped.get("file")
            if file_value:
                mapped["file"] = _remap_precommit_file_value(
                    file_value, source_root, target_root
                )
            related_locations = mapped.get("related_locations")
            if isinstance(related_locations, list):
                mapped["related_locations"] = [
                    {
                        **location,
                        "file": _remap_precommit_file_value(
                            location.get("file", ""), source_root, target_root
                        ),
                    }
                    if isinstance(location, dict) and location.get("file")
                    else location
                    for location in related_locations
                ]
            mapped_items.append(mapped)

        remapped[category] = mapped_items

    return remapped


def _remap_precommit_file_value(
    file_value: object, source_root: Path, target_root: Path
) -> str:
    file_path = Path(str(file_value))
    if file_path.is_absolute():
        try:
            relpath = file_path.resolve().relative_to(source_root.resolve())
        except ValueError:
            return str(file_value)
    else:
        relpath = file_path
    return str((target_root / relpath).resolve())


_PRECOMMIT_CONTRACT_EVIDENCE_SUFFIXES = {
    ".bash",
    ".bazel",
    ".bzl",
    ".c",
    ".cc",
    ".cmake",
    ".cpp",
    ".cu",
    ".cuh",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".make",
    ".mk",
    ".sh",
    ".yaml",
    ".yml",
    ".zsh",
}
_PRECOMMIT_CONTRACT_EVIDENCE_NAMES = {
    "cmakelists.txt",
    "gnumakefile",
    "makefile",
}


def _is_precommit_contract_evidence(path: Path) -> bool:
    name = path.name.lower()
    is_dockerfile = (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
    )
    return (
        is_dockerfile
        or name in _PRECOMMIT_CONTRACT_EVIDENCE_NAMES
        or path.suffix.lower() in _PRECOMMIT_CONTRACT_EVIDENCE_SUFFIXES
    )


def _is_precommit_dependency_metadata(path: Path) -> bool:
    from skylos.rules.ai_defect.dependency_version_bump import is_supported_path

    return is_supported_path(path.as_posix())


def _replace_precommit_dependency_bumps(
    result, project_root, changed_files, exclude_folders, project_config
):
    # The ordinary pass may use a worktree or a non-Git staged snapshot.
    # Replace this cross-file signal with one consistent HEAD-to-index pass.
    findings = [
        finding
        for finding in result.get("ai_defects", [])
        if finding.get("rule_id") != "SKY-A106"
    ]
    if changed_files and "SKY-A106" not in project_config.get("ignore", []):
        try:
            from skylos.rules.ai_defect.dependency_bump_scan import (
                scan_mirrored_dependency_bumps,
            )

            findings.extend(
                scan_mirrored_dependency_bumps(
                    project_root,
                    scan_paths=project_root,
                    changed_files=changed_files,
                    exclude_folders=exclude_folders,
                    staged=True,
                )
            )
        except Exception:
            if os.getenv("SKYLOS_DEBUG"):
                logging.getLogger("Skylos").error(
                    "Staged dependency bump scan failed", exc_info=True
                )
    result["ai_defects"] = findings


def _attach_precommit_manual_review_context(
    result,
    *,
    analysis_root,
    analysis_targets,
    project_config,
    threshold,
    exclude_folders,
    staged_dependency_files,
    snapshot_exact,
):
    """Bind manually assembled pre-commit findings to their staged inputs."""
    from skylos.core.review_context import (
        REVIEW_CONTEXT_SCHEMA,
        build_analysis_review_context,
    )

    summary = result.setdefault("analysis_summary", {})
    if not snapshot_exact:
        summary["review_context"] = {
            "schema": REVIEW_CONTEXT_SCHEMA,
            "complete": False,
        }
        return

    targets = sorted(analysis_targets)
    summary["review_context"] = build_analysis_review_context(
        analysis_root,
        targets,
        config=project_config,
        threshold=threshold,
        exclude_folders=exclude_folders,
        requested_changed_files=targets,
        effective_changed_files=targets,
        enable_secrets=True,
        enable_danger=False,
        enable_quality=False,
        enable_ai_defects=bool(staged_dependency_files),
        enable_sca=False,
        enable_dependency_hallucinations=False,
        grep_verify=False,
        trace_file=None,
        required_config_rules=None,
        dependency_bump_diff_base="staged-index" if staged_dependency_files else None,
        custom_rules_data=None,
        extra_visitors=None,
        analysis_scope={
            "kind": "precommit_staged_manual",
            "complete_repository": False,
        },
    )


def _precommit_finding_targets_report_file(
    finding: dict, project_root: Path, report_targets: set[str]
) -> bool:
    file_values = [finding.get("file", "")]
    related_locations = finding.get("related_locations")
    if isinstance(related_locations, list):
        file_values.extend(
            location.get("file", "")
            for location in related_locations
            if isinstance(location, dict)
        )

    for file_value in file_values:
        if not file_value:
            continue
        candidate = Path(str(file_value))
        if not candidate.is_absolute():
            candidate = project_root / candidate
        try:
            if str(candidate.resolve()) in report_targets:
                return True
        except OSError:
            continue
    return False


def _normalize_precommit_path(path: str) -> str:
    return str(path).replace("\\", "/").lstrip("./")


def _path_suffixes(path: str) -> tuple[str, ...]:
    normalized = _normalize_precommit_path(path)
    if not normalized:
        return ()
    parts = normalized.split("/")
    return tuple("/".join(parts[idx:]) for idx in range(len(parts)))


def _build_changed_range_index(
    changed_ranges: list[dict],
) -> dict[str, list[tuple[int, int]]]:
    index: dict[str, list[tuple[int, int]]] = {}
    for entry in changed_ranges:
        key = _normalize_precommit_path(entry["file"])
        index.setdefault(key, []).append((entry["start"], entry["end"]))
    return index


def _ranges_for_precommit_file(
    file_path: str, changed_range_index: dict[str, list[tuple[int, int]]]
) -> list[tuple[int, int]]:
    for candidate in _path_suffixes(file_path):
        ranges = changed_range_index.get(candidate)
        if ranges:
            return ranges
    return []


def _finding_is_in_changed_lines(
    finding: dict, changed_range_index: dict[str, list[tuple[int, int]]]
) -> bool:
    if str(finding.get("rule_id", "")) == "SKY-L021":
        return True

    file_ranges = _ranges_for_precommit_file(
        str(finding.get("file", "")), changed_range_index
    )
    line = int(finding.get("line") or 0)
    if any(start <= line <= end for start, end in file_ranges):
        return True

    related_locations = finding.get("related_locations")
    if not isinstance(related_locations, list):
        return False
    for location in related_locations:
        if not isinstance(location, dict):
            continue
        ranges = _ranges_for_precommit_file(
            str(location.get("file", "")), changed_range_index
        )
        try:
            start_line = int(location.get("start_line") or 0)
            end_line = int(location.get("end_line") or start_line)
        except (TypeError, ValueError):
            continue
        if start_line < 1 or end_line < start_line:
            continue
        if any(
            changed_start <= end_line and start_line <= changed_end
            for changed_start, changed_end in ranges
        ):
            return True
    return False


def _get_cached_changed_line_ranges(
    project_root: Path, staged_paths: list[str] | None = None
) -> list[dict] | None:
    from skylos.cicd.review import _parse_unified_diff

    chunks: list[list[str] | None] = (
        [staged_paths[i : i + 200] for i in range(0, len(staged_paths), 200)]
        if staged_paths
        else [None]
    )
    all_ranges: list[dict] = []
    for chunk in chunks:
        args = [
            "diff",
            "--cached",
            "--unified=0",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ]
        if chunk:
            args.extend(["--", *chunk])
        # A rendered diff runs configured textconv and diff drivers: neutralize
        # them, or report "cannot tell" (None).
        command = worktree_safe_git_command(args, project_root, literal_pathspecs=True)
        if command is None:
            return None
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                cwd=project_root,
                env=read_only_git_environment(),
                timeout=30,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        if result.returncode != 0:
            return None
        all_ranges.extend(_parse_unified_diff(result.stdout.decode("utf-8", errors="replace")))
    return all_ranges


def _filter_precommit_findings_to_changed_lines(
    findings: list[dict], changed_ranges: list[dict] | None
) -> list[dict]:
    if changed_ranges is None:
        return findings

    changed_range_index = _build_changed_range_index(changed_ranges)
    return [
        finding
        for finding in findings
        if _finding_is_in_changed_lines(finding, changed_range_index)
    ]


LOCAL_PRECOMMIT_BLOCKING_QUALITY_RULE_IDS = {"SKY-L021"}
LOCAL_PRECOMMIT_BLOCKING_QUALITY_SEVERITIES = {"CRITICAL", "HIGH"}
LOCAL_PRECOMMIT_ADVISORY_QUALITY_RULE_IDS = {"SKY-Q802", "SKY-Q803"}


def _precommit_blocks_finding(finding: dict) -> bool:
    from skylos.reporting.listing import (
        POSTGRESQL_QUALITY_ADVISORIES,
        POSTGRESQL_SECURITY_REVIEWS,
    )

    category = str(finding.get("category", "")).lower()
    rule_id = str(finding.get("rule_id", ""))
    if category == "security" and rule_id in POSTGRESQL_SECURITY_REVIEWS:
        return False
    if category != "quality":
        return True

    if rule_id in POSTGRESQL_QUALITY_ADVISORIES:
        return False
    if (
        rule_id in LOCAL_PRECOMMIT_ADVISORY_QUALITY_RULE_IDS
        and finding.get("advisory") is True
    ):
        return False

    if rule_id in LOCAL_PRECOMMIT_BLOCKING_QUALITY_RULE_IDS:
        return True

    severity = str(finding.get("severity", "")).upper()
    return severity in LOCAL_PRECOMMIT_BLOCKING_QUALITY_SEVERITIES


def _apply_precommit_gate_policy(findings: list[dict]) -> tuple[list[dict], int]:
    blocking = []
    suppressed = 0
    for finding in findings:
        if _precommit_blocks_finding(finding):
            blocking.append(finding)
        else:
            suppressed += 1
    return blocking, suppressed


def llm_estimate_cost(files, model):
    try:
        from skylos.llm.ui import estimate_cost as llm_estimate_cost_impl
    except ImportError:
        approx_tokens = 0
        for file_path in files:
            try:
                approx_tokens += max(Path(file_path).stat().st_size // 4, 1)
            except OSError:
                approx_tokens += 1
        return approx_tokens, 0.0

    return llm_estimate_cost_impl(files, model)


def _get_sarif_exporter_class():
    global SarifExporter

    if SarifExporter is None:
        from skylos.reporting.sarif import SarifExporter as sarif_exporter_impl

        SarifExporter = sarif_exporter_impl

    return SarifExporter


def _ensure_llm_support() -> bool:
    global SkylosLLM, AnalyzerConfig, LLM_AVAILABLE

    if SkylosLLM is not None:
        LLM_AVAILABLE = True
        return True

    from skylos.llm.runtime import llm_extra_importable

    if not llm_extra_importable():
        LLM_AVAILABLE = False
        return False

    try:
        from skylos.llm.analyzer import (
            SkylosLLM as skylos_llm_impl,
            AnalyzerConfig as analyzer_config_impl,
        )
    except ImportError:
        LLM_AVAILABLE = False
        return False

    SkylosLLM = skylos_llm_impl
    AnalyzerConfig = analyzer_config_impl
    LLM_AVAILABLE = True
    return True


def _exit_without_llm_extra() -> None:
    from skylos.llm.runtime import LLM_EXTRA_MISSING_MESSAGE

    Console(stderr=True).print(
        f"[bold red]{_escape_markup(LLM_EXTRA_MISSING_MESSAGE)}[/bold red]"
    )
    sys.exit(2)


def _build_analyzer_config(**kwargs):
    global AnalyzerConfig

    if AnalyzerConfig is None:
        try:
            from skylos.llm.analyzer import AnalyzerConfig as analyzer_config_impl
        except ImportError:
            return SimpleNamespace(**kwargs)
        AnalyzerConfig = analyzer_config_impl

    return AnalyzerConfig(**kwargs)


class CleanFormatter(logging.Formatter):
    def format(self, record):
        return record.getMessage()


def _skylos_console_theme():
    return Theme(
        {
            "good": "bold green",
            "warn": "bold yellow",
            "bad": "bold red",
            "muted": "dim",
            "brand": "bold cyan",
        }
    )


def setup_logger(output_file=None, *, stderr=False, log_to_stderr=False):
    console = Console(theme=_skylos_console_theme(), stderr=stderr)
    # Machine-readable reports own stdout; a log line there corrupts them.
    log_console = (
        Console(theme=_skylos_console_theme(), stderr=True)
        if log_to_stderr and not stderr
        else console
    )

    logger = logging.getLogger("skylos")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    rich_handler = RichHandler(
        console=log_console, show_time=False, show_path=False, markup=True
    )
    rich_handler.setFormatter(CleanFormatter())
    logger.addHandler(rich_handler)

    if output_file:
        file_formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
        file_handler = logging.FileHandler(output_file, encoding="utf-8")
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    logger.propagate = False
    logger.console = console
    return logger


def remove_unused_import(file_path, import_name, line_number, *, root_path=None):
    try:
        path = resolve_remediation_path(file_path, root_path=root_path)
        with path.open(encoding="utf-8", newline="") as source:
            src = source.read()
        new_code, changed = remove_unused_import_cst(src, import_name, line_number)
        if not changed:
            return False
        path.write_text(new_code, encoding="utf-8", newline="")
        return True

    except Exception as e:
        logging.error(f"Failed to remove import {import_name} from {file_path}: {e}")
        return False


def remove_unused_function(file_path, function_name, line_number, *, root_path=None):
    try:
        path = resolve_remediation_path(file_path, root_path=root_path)
        with path.open(encoding="utf-8", newline="") as source:
            src = source.read()
        new_code, changed = remove_unused_function_cst(src, function_name, line_number)
        if not changed:
            return False
        path.write_text(new_code, encoding="utf-8", newline="")
        return True

    except Exception as e:
        logging.error(
            f"Failed to remove function {function_name} from {file_path}: {e}"
        )
        return False


def comment_out_unused_import(
    file_path, import_name, line_number, marker="SKYLOS DEADCODE", *, root_path=None
):
    try:
        path = resolve_remediation_path(file_path, root_path=root_path)
        with path.open(encoding="utf-8", newline="") as source:
            src = source.read()
        new_code, changed = comment_out_unused_import_cst(
            src, import_name, line_number, marker=marker
        )
        if not changed:
            return False
        path.write_text(new_code, encoding="utf-8", newline="")
        return True

    except Exception as e:
        logging.error(
            f"Failed to comment out import {import_name} from {file_path}: {e}"
        )
        return False


def comment_out_unused_function(
    file_path, function_name, line_number, marker="SKYLOS DEADCODE", *, root_path=None
):
    try:
        path = resolve_remediation_path(file_path, root_path=root_path)
        with path.open(encoding="utf-8", newline="") as source:
            src = source.read()
        new_code, changed = comment_out_unused_function_cst(
            src, function_name, line_number, marker=marker
        )
        if not changed:
            return False
        path.write_text(new_code, encoding="utf-8", newline="")
        return True

    except Exception as e:
        logging.error(
            f"Failed to comment out function {function_name} from {file_path}: {e}"
        )
        return False


def _shorten_path(path, root_path=None, keep_parts=3):
    if not path:
        return "?"

    try:
        p = Path(path).resolve()
        cwd = Path.cwd().resolve()

        rel = p.relative_to(cwd)
        return str(rel)

    except ValueError:
        return str(p)
    except Exception:
        return str(path)


def find_project_root(path):
    try:
        p = Path(path).resolve()
    except Exception:
        return Path.cwd().resolve()

    if p.is_file():
        cur = p.parent
    else:
        cur = p

    while True:
        if (cur / "pyproject.toml").exists():
            return cur
        if (cur / ".git").exists():
            return cur

        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    return Path.cwd().resolve()


def _rel_to_project_root(file_path: str, project_root: Path) -> str:
    if not file_path:
        return "?"
    try:
        p = Path(file_path).resolve()
        root = Path(project_root).resolve()
        return str(p.relative_to(root)).replace("\\", "/")
    except Exception:
        return str(file_path).replace("\\", "/")


def _normalize_agent_findings(payload, project_root: Path):
    if isinstance(payload, dict):
        items = payload.get("findings") or payload.get("merged_findings") or []
        payload = dict(payload)
        payload["findings"] = _normalize_agent_findings(items, project_root)
        return payload

    out = []
    for f in payload or []:
        if not isinstance(f, dict):
            continue
        ff = dict(f)
        ff["file"] = _rel_to_project_root(ff.get("file", ""), project_root)
        try:
            ff["line"] = int(ff.get("line") or 1)
        except Exception:
            ff["line"] = 1
        out.append(ff)
    return out


def _agent_findings_to_result_json(findings, *, review_context=None):
    result = {
        "danger": [],
        "reliability": [],
        "ai_defects": [],
        "quality": [],
        "secrets": [],
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "unused_files": [],
    }
    if isinstance(review_context, dict):
        result["analysis_summary"] = {"review_context": dict(review_context)}

    category_map = {
        "security": "danger",
        "danger": "danger",
        "reliability": "reliability",
        "ai_defects": "ai_defects",
        "quality": "quality",
        "secret": "secrets",
        "secrets": "secrets",
    }

    dead_code_map = {
        "SKY-U001": "unused_functions",
        "SKY-U002": "unused_imports",
        "SKY-U003": "unused_variables",
        "SKY-U004": "unused_classes",
        "SKY-U006": "unused_parameters",
        "SKY-E002": "unused_files",
        "SKY-E003": "unused_files",
    }

    for f in findings or []:
        item = dict(f)
        item.setdefault("file_path", item.get("file", ""))
        item.setdefault("line_number", item.get("line", 1))

        cat = str(item.get("_category") or item.get("category") or "").lower()
        rule_id = str(item.get("rule_id") or item.get("rule") or "")

        if cat == "dead_code" or rule_id in dead_code_map:
            bucket = dead_code_map.get(rule_id, "unused_functions")
            result[bucket].append(item)
        elif cat in category_map:
            result[category_map[cat]].append(item)
        else:
            result["quality"].append(item)

    return result


_AGENT_REVIEW_INDEX = "_skylos_agent_review_index"


def _apply_agent_review_memory(
    findings,
    project_root: Path,
    *,
    include_identities=False,
    review_context=None,
):
    """Project trusted review decisions while retaining an auditable upload set."""
    tagged = []
    for index, finding in enumerate(findings or []):
        if not isinstance(finding, dict):
            continue
        item = dict(finding)
        item[_AGENT_REVIEW_INDEX] = index
        tagged.append(item)

    from skylos.core.review_decisions import (
        FINDING_SECTIONS,
        apply_trusted_review_decisions,
    )

    projected = apply_trusted_review_decisions(
        _agent_findings_to_result_json(tagged, review_context=review_context),
        project_root,
        include_identities=include_identities,
    )
    active = []
    for section, _category, _default_rule_id in FINDING_SECTIONS:
        for item in projected.get(section, []) or []:
            if isinstance(item, dict):
                active.append(item)
    active.sort(key=lambda item: int(item.get(_AGENT_REVIEW_INDEX, 0)))

    for item in active:
        item.pop(_AGENT_REVIEW_INDEX, None)
    for item in projected.get("reviewed_findings", []) or []:
        if isinstance(item, dict):
            item.pop(_AGENT_REVIEW_INDEX, None)
    return active, projected


def _is_tty():
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except Exception:
        return False


def _is_main_machine_output(args) -> bool:
    return bool(
        getattr(args, "json", False)
        or getattr(args, "llm", False)
        or getattr(args, "github", False)
        or getattr(args, "format", "rich") == "gitlab"
        or getattr(args, "concise", False)
    )


def _has_high_intent_findings(result: dict) -> bool:
    secrets = result.get("secrets") or []
    if len(secrets) > 0:
        return True

    def _is_highish(item: dict) -> bool:
        sev = str(item.get("severity", "")).strip().lower()
        return sev in ("high", "critical")

    for item in result.get("danger") or []:
        if _is_highish(item):
            return True

    for item in result.get("custom_rules") or []:
        if _is_highish(item):
            return True

    return False


def _set_no_upload_prompt(project_root: Path, value: bool) -> bool:
    pyproject = project_root / "pyproject.toml"
    if not pyproject.exists():
        return False

    content = pyproject.read_text(encoding="utf-8", errors="ignore")

    key_line = f"no_upload_prompt = {'true' if value else 'false'}"

    if "[tool.skylos]" not in content:
        content = content.rstrip() + "\n\n[tool.skylos]\n" + key_line + "\n"
        pyproject.write_text(content, encoding="utf-8")
        return True

    if re.search(r"(?m)^\s*no_upload_prompt\s*=\s*(true|false)\s*$", content):
        content = re.sub(
            r"(?m)^\s*no_upload_prompt\s*=\s*(true|false)\s*$",
            key_line,
            content,
        )
        pyproject.write_text(content, encoding="utf-8")
        return True

    content = re.sub(
        r"(?m)^\[tool\.skylos\]\s*$",
        "[tool.skylos]\n" + key_line,
        content,
        count=1,
    )
    pyproject.write_text(content, encoding="utf-8")
    return True


def _detect_link_file(project_root: Path) -> Path | None:
    p = project_root / ".skylos" / "link.json"

    if p.exists():
        return p
    else:
        return None


def _resolve_upload_destination(project_root: Path):
    from skylos.cloud.upload_destination import resolve_upload_destination

    return resolve_upload_destination(project_root)


def _print_upload_receipt(console: Console, destination, upload_resp) -> None:
    if destination is None or not isinstance(upload_resp, dict):
        return
    if not upload_resp.get("success"):
        return
    from skylos.api import BASE_URL
    from skylos.cloud.upload_destination import receipt_lines

    for line in receipt_lines(destination, upload_resp, BASE_URL):
        console.print(_escape_markup(line), soft_wrap=True)


def _refuse_mismatched_upload(console: Console | None, destination) -> bool:
    from skylos.cloud.upload_destination import (
        mismatch_refusal_lines,
        should_refuse_upload,
    )

    if destination is None or not should_refuse_upload(destination):
        return False
    for line in mismatch_refusal_lines(destination):
        if console is None:
            print(line, file=sys.stderr)
        else:
            console.print(f"[bad]{_escape_markup(line)}[/bad]", soft_wrap=True)
    return True


def _print_upload_destination(console: Console, project_root: Path, destination=None):
    using_env = bool(os.getenv("SKYLOS_TOKEN"))
    link_path = _detect_link_file(project_root)
    has_link = link_path is not None

    from skylos.cloud.upload_destination import UPLOAD_CONTENTS_LINE

    if destination is not None and destination.key_source != "none":
        from skylos.cloud.upload_destination import destination_lines

        for line in destination_lines(destination):
            console.print(f"[brand]{_escape_markup(line)}[/brand]", soft_wrap=True)
        console.print(f"[muted]{_escape_markup(UPLOAD_CONTENTS_LINE)}[/muted]", soft_wrap=True)
        return has_link, using_env

    if using_env:
        console.print("[brand]Auto-uploading:[/brand] SKYLOS_TOKEN")
    elif has_link:
        console.print(
            f"[brand]Auto-uploading:[/brand] linked project ([muted]{link_path}[/muted])"
        )
    else:
        console.print(
            "[warn]Upload destination:[/warn] default token (no repo link found)"
        )
    console.print(f"[muted]{_escape_markup(UPLOAD_CONTENTS_LINE)}[/muted]", soft_wrap=True)

    return has_link, using_env


def _selected_main_upload_static_categories(args) -> list[str]:
    categories = ["dead_code"]
    if getattr(args, "danger", False):
        categories.append("danger")
        categories.append("reliability")
    if getattr(args, "ai_defects", False):
        categories.append("ai_defects")
    if getattr(args, "quality", False):
        categories.append("quality")
    if getattr(args, "secrets", False):
        categories.append("secrets")
    if getattr(args, "sca", False):
        categories.append("dependency")
    return categories


def _print_main_upload_manifest(console: Console, args, result) -> None:
    from skylos.cloud.upload_manifest import (
        build_code_scan_manifest,
        print_upload_manifest,
    )

    print_upload_manifest(
        console,
        [
            build_code_scan_manifest(
                _selected_main_upload_static_categories(args),
                provenance_attached=bool((result or {}).get("provenance")),
            )
        ],
        auto_upload=not getattr(args, "_explicit_upload_requested", False),
    )


CI_NO_CREDENTIAL = (
    "this CI job has no Skylos Cloud sign-in. On GitHub Actions, install the "
    "Skylos GitHub App on this repository and keep `permissions: id-token: write` "
    "(no secret needed). On other CI, add a SKYLOS_TOKEN secret."
)


def _render_upload_failure(console: Console, upload_resp: dict[str, object]) -> None:
    code = str(upload_resp.get("code") or "")
    err = str(upload_resp.get("error") or "").strip()
    if code == "UPLOAD_PROTOCOL_UNSUPPORTED":
        console.print(
            "[warn]Upload unavailable:[/warn] this Skylos Cloud endpoint only supports inline scan uploads right now."
        )
        console.print(
            "[dim]Large scans need artifact upload support via /api/report/init and /api/report/complete.[/dim]"
        )
        return

    if err == "No token found. Run 'skylos login', or set SKYLOS_TOKEN.":
        if _is_ci():
            console.print(f"[warn]Not uploaded:[/warn] {CI_NO_CREDENTIAL}", soft_wrap=True)
        return
    if err:
        # Server wording is plain text; never let it act as Rich markup.
        from rich.markup import escape as _escape_markup

        console.print(f"[warn]Upload failed:[/warn] {_escape_markup(err)}")


def _is_ci():
    return any(
        os.getenv(v)
        for v in (
            "CI",
            "GITHUB_ACTIONS",
            "JENKINS_URL",
            "BUILD_NUMBER",
            "CIRCLECI",
            "GITLAB_CI",
            "BITBUCKET_PIPELINE_UUID",
            "AZURE_PIPELINES",
            "TF_BUILD",
        )
    )


def interactive_selection(
    console: Console, unused_functions, unused_imports, root_path=None
):
    prompt = _get_inquirer()
    if prompt is None:
        console.print(
            "[bad]Interactive mode requires 'inquirer'. Install with: pip install inquirer[/bad]"
        )
        return [], []

    selected_functions = []
    selected_imports = []

    if unused_functions:
        console.print(
            "\n[brand][bold]Select unused functions to remove (space to select):[/bold][/brand]"
        )

        function_choices = []
        for item in unused_functions:
            short = _shorten_path(item.get("file"), root_path)
            choice_text = f"{item['name']} ({short}:{item['line']})"
            function_choices.append((choice_text, item))

        questions = [
            prompt.Checkbox(
                "functions",
                message="Select functions to remove",
                choices=function_choices,
            )
        ]
        answers = prompt.prompt(questions)
        if answers:
            selected_functions = answers["functions"]

    if unused_imports:
        console.print(
            "\n[brand][bold]Select unused imports to act on (space to select):[/bold][/brand]"
        )

        import_choices = []
        for item in unused_imports:
            short = _shorten_path(item.get("file"), root_path)
            choice_text = f"{item['name']} ({short}:{item['line']})"
            import_choices.append((choice_text, item))

        questions = [
            prompt.Checkbox(
                "imports", message="Select imports to remove", choices=import_choices
            )
        ]
        answers = prompt.prompt(questions)
        if answers:
            selected_imports = answers["imports"]

    return selected_functions, selected_imports


def print_badge(
    dead_code_count,
    logger,
    *,
    danger_enabled=False,
    danger_count=0,
    reliability_enabled=False,
    reliability_count=0,
    quality_enabled=False,
    quality_count=0,
    show_badge=True,
    uncertainty_count=0,
    summary=None,
    ai_review_line=None,
):
    """Print the closing count line, plus a README badge unless one was shown.

    The grade panel already offers the Skylos grade badge; ``show_badge=False``
    keeps a second badge prompt out of the same scan.
    """
    console: Console = logger.console
    console.print(Rule(style="muted"))

    has_dead_code = dead_code_count > 0
    has_danger = danger_enabled and danger_count > 0
    has_reliability = reliability_enabled and reliability_count > 0
    has_quality = quality_enabled and quality_count > 0

    if not has_dead_code and not has_danger and not has_reliability and not has_quality:
        headline = "No dead-code candidates found at current settings."
        if uncertainty_count:
            noun = "symbol" if uncertainty_count == 1 else "symbols"
            headline += f" Usage remains uncertain for {uncertainty_count} {noun}."
        if summary:
            headline = summary
        if ai_review_line:
            headline = f"{headline}\n{ai_review_line}"
        if not show_badge:
            console.print(headline)
            return
        console.print(
            Panel.fit(
                f"{headline}\nAdd this scan badge to your README:",
                border_style="warn" if uncertainty_count else "good",
            )
        )
        console.print("```markdown")
        badge_value = "0_candidates"
        badge_color = "brightgreen"
        if uncertainty_count:
            badge_value += f"%2C_{uncertainty_count}_uncertain"
            badge_color = "yellow"
        console.print(
            f"[![Skylos dead-code scan](https://img.shields.io/badge/Dead_Code-{badge_value}-{badge_color})](https://github.com/duriantaco/skylos)"
        )
        console.print("```")
        return

    counts = [_plural_count(dead_code_count, "dead-code item")]
    if danger_enabled:
        counts.append(_plural_count(danger_count, "security issue"))
    if reliability_enabled:
        counts.append(_plural_count(reliability_count, "reliability issue"))
    if quality_enabled:
        counts.append(_plural_count(quality_count, "quality issue"))
    if len(counts) > 1:
        headline = f"Found {', '.join(counts[:-1])} and {counts[-1]}."
    else:
        headline = f"Found {counts[0]}."
    if summary:
        headline = summary
    if ai_review_line:
        headline = f"{headline}\n{ai_review_line}"

    if not show_badge:
        console.print(headline)
        return
    console.print(
        Panel.fit(f"{headline} Add this badge to your README:", border_style="warn")
    )
    console.print("```markdown")
    console.print(
        f"[![Dead Code: {dead_code_count}](https://img.shields.io/badge/Dead_Code-{dead_code_count}_detected-orange)](https://github.com/duriantaco/skylos)"
    )
    console.print("```")


def _plural_count(count, noun):
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


_DISPLAY_FILTER_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "warn": 2,
    "warning": 2,
    "low": 1,
}
_DISPLAY_FILTER_CATEGORY_MAP = {
    "unused_functions": "dead_code",
    "unused_imports": "dead_code",
    "unused_parameters": "dead_code",
    "unused_variables": "dead_code",
    "unused_classes": "dead_code",
    "unused_files": "dead_code",
    "unused_fixtures": "dead_code",
    "unused_exports": "dead_code",
    "forgotten": "dead_code",
    "danger": "security",
    "reliability": "reliability",
    "ai_defects": "ai_defects",
    "secrets": "secret",
    "quality": "quality",
    "circular_dependencies": "quality",
    "custom_rules": "quality",
    "dependency_vulnerabilities": "dependency",
    "publisher_change_findings": "publisher_change",
}

_RULE_SELECTION_DEFAULT_IDS = {
    "analysis_errors": "SKY-ANALYSIS-INCOMPLETE",
    "unused_functions": "SKY-U001",
    "unused_imports": "SKY-U002",
    "unused_variables": "SKY-U003",
    "unused_classes": "SKY-U004",
    "unused_parameters": "SKY-U006",
    "unused_files": "SKY-E002",
    "unused_fixtures": "SKY-U000",
    "forgotten": "SKY-U001",
    "danger": "SKY-D000",
    "reliability": "SKY-R000",
    "ai_defects": "SKY-AI000",
    "quality": "SKY-Q000",
    "secrets": "SKY-S000",
    "unused_exports": "SKY-E004",
    "custom_rules": "CUSTOM",
    "circular_dependencies": "SKY-CIRC",
    "dependency_vulnerabilities": "SKY-SCA-000",
    "publisher_change_findings": "SKY-SCA-NPM-PUB001",
}

_RULE_SELECTION_FINDING_CATEGORIES = (
    "unused_functions",
    "unused_imports",
    "unused_variables",
    "unused_classes",
    "unused_parameters",
    "unused_files",
    "unused_fixtures",
    "unused_exports",
    "forgotten",
    "danger",
    "reliability",
    "ai_defects",
    "quality",
    "secrets",
    "custom_rules",
    "circular_dependencies",
    "dependency_vulnerabilities",
    "publisher_change_findings",
)

_RULE_SELECTION_SUMMARY_COUNTS = {
    "unused_functions": "unused_functions_count",
    "unused_imports": "unused_imports_count",
    "unused_variables": "unused_variables_count",
    "unused_classes": "unused_classes_count",
    "unused_parameters": "unused_parameters_count",
    "unused_files": "unused_files_count",
    "unused_fixtures": "unused_fixtures_count",
    "unused_exports": "unused_exports_count",
    "danger": "danger_count",
    "reliability": "reliability_count",
    "ai_defects": "ai_defects_count",
    "quality": "quality_count",
    "secrets": "secrets_count",
    "custom_rules": "custom_rules_count",
    "circular_dependencies": "circular_dependencies_count",
    "dependency_vulnerabilities": "sca_count",
    "publisher_change_findings": "publisher_change_count",
}

_RULE_SELECTION_ANALYSIS_CATEGORY_OVERRIDES = {
    # These rules are semantically dead-code findings, but their detectors run
    # in the quality analysis phase.
    "SKY-U005": "quality",
    "SKY-UC001": "quality",
    "SKY-UC002": "quality",
    # D223 is presented as a security finding, but dependency declaration
    # analysis runs in the AI-defect phase.
    "SKY-D223": "ai_defect",
    # Generic normalized IDs are not first-class catalog entries.
    "SKY-AI000": "ai_defect",
    "SKY-D000": "security",
    "SKY-Q000": "quality",
    "SKY-S000": "secrets",
    "SKY-SCA-000": "dependency",
}

# Some rules only make a claim after a prerequisite contract has been proven
# valid.  Keep that prerequisite visible when users request a leaf rule so a
# malformed or missing contract cannot disappear behind --select and make a
# release gate pass open.
_RULE_SELECTION_PREREQUISITES = {
    "SKY-GPU001": ("SKY-GPU000",),
    "SKY-GPU002": ("SKY-GPU000",),
    "SKY-GPU003": ("SKY-GPU000",),
}


def _display_filter_min_rank(severity):
    if severity:
        return _DISPLAY_FILTER_SEVERITY_RANK.get(str(severity).lower(), 0)
    return 0


def _display_filter_allowed_categories(category):
    if category:
        return {c.strip().lower() for c in category.split(",")}
    return None


def _validate_display_category(args) -> None:
    category = getattr(args, "category", None)
    if not category:
        return
    import difflib

    valid = sorted(set(_DISPLAY_FILTER_CATEGORY_MAP.values()))
    unknown = []
    for raw_value in str(category).split(","):
        value = raw_value.strip().lower()
        if value and value not in valid and value not in unknown:
            unknown.append(value)
    if not unknown:
        return
    described = []
    for value in unknown:
        matches = difflib.get_close_matches(value, valid, n=1, cutoff=0.6)
        if matches:
            described.append(f"{value} (did you mean '{matches[0]}'?)")
        else:
            described.append(value)
    raise ConfigError(
        f"Unknown --category value(s): {', '.join(described)}. "
        f"Valid categories: {', '.join(valid)}."
    )


def _display_filter_matches_file(item, file_filter):
    if not file_filter:
        return True
    return file_filter in (item.get("file") or item.get("file_path") or "")


def _display_filter_passes_severity(item, min_rank, section):
    from skylos.reporting.advice_display import default_display_severity

    sev = str(item.get("severity") or default_display_severity(section)).lower()
    return _DISPLAY_FILTER_SEVERITY_RANK.get(sev, 0) >= min_rank


def _display_filter_items(items, file_filter, min_rank, section):
    kept = items
    if file_filter:
        kept = [
            item for item in kept if _display_filter_matches_file(item, file_filter)
        ]

    if min_rank > 0 and kept:
        kept = [
            item
            for item in kept
            if _display_filter_passes_severity(item, min_rank, section)
        ]

    return kept


def _incomplete_grep_verify_report(summary):
    report = summary.get("grep_verify") if isinstance(summary, dict) else None
    if isinstance(report, dict) and report.get("complete") is False:
        return report
    return None


def _filter_architecture_advisories(result, filtered, keep_signal):
    """Keep coalesced architecture signals in sync with report filters."""
    metrics = result.get("architecture_metrics")
    if not isinstance(metrics, dict) or not isinstance(metrics.get("advisories"), list):
        return
    advisories = []
    for advisory in metrics["advisories"]:
        if not isinstance(advisory, dict):
            continue
        signals = [
            signal
            for signal in advisory.get("signals", [])
            if isinstance(signal, dict) and keep_signal(signal)
        ]
        if not signals:
            continue
        selected = dict(advisory)
        selected["signals"] = signals
        selected["rule_ids"] = [signal["rule_id"] for signal in signals]
        advisories.append(selected)
    selected_metrics = dict(metrics)
    selected_metrics["advisories"] = advisories
    selected_metrics["advisory_count"] = len(advisories)
    selected_metrics["advisory_signal_count"] = sum(
        len(advisory["signals"]) for advisory in advisories
    )
    filtered["architecture_metrics"] = selected_metrics


def _standalone_aws_access_key_id(item):
    return (
        isinstance(item, dict)
        and item.get("provider") == "aws_access_key_id"
        and not item.get("structured_credential")
        and not item.get("credential_context")
    )


def _apply_display_filters(
    result,
    severity=None,
    category=None,
    file_filter=None,
    *,
    preserve_grade=True,
    secrets_credential_material_only=False,
):
    import copy

    min_rank = _display_filter_min_rank(severity)
    allowed_cats = _display_filter_allowed_categories(category)

    filtered = copy.copy(result)
    hidden_aws_ids = 0

    for key, cat in _DISPLAY_FILTER_CATEGORY_MAP.items():
        items = result.get(key, []) or []
        if key not in result and not items:
            continue

        if allowed_cats and cat not in allowed_cats:
            filtered[key] = []
            continue

        visible = _display_filter_items(items, file_filter, min_rank, key)
        if key == "secrets" and secrets_credential_material_only:
            unfiltered_count = len(visible)
            visible = [item for item in visible if not _standalone_aws_access_key_id(item)]
            hidden_aws_ids = unfiltered_count - len(visible)
        filtered[key] = visible

    _filter_architecture_advisories(
        result,
        filtered,
        lambda signal: (
            (not allowed_cats or "quality" in allowed_cats)
            and bool(_display_filter_items([signal], file_filter, min_rank, "quality"))
        ),
    )

    reviewed_items = result.get("reviewed_findings")
    if isinstance(reviewed_items, list):
        reviewed_kept = []
        for item in reviewed_items:
            if not isinstance(item, dict):
                continue
            reviewed_category = _DISPLAY_FILTER_CATEGORY_MAP.get(
                str(item.get("section") or "")
            )
            if reviewed_category is None:
                reviewed_category = str(item.get("category") or "").lower()
            if allowed_cats and reviewed_category not in allowed_cats:
                continue
            if not _display_filter_items(
                [item], file_filter, min_rank, str(item.get("section") or "")
            ):
                continue
            if (
                secrets_credential_material_only
                and reviewed_category == "secret"
                and _standalone_aws_access_key_id(item)
            ):
                hidden_aws_ids += 1
                continue
            reviewed_kept.append(item)
        filtered["reviewed_findings"] = reviewed_kept
        reviewed_summary = copy.copy(result.get("reviewed_findings_summary") or {})
        reviewed_summary["suppressed_count"] = len(reviewed_kept)
        filtered["reviewed_findings_summary"] = reviewed_summary

    summary = copy.copy(result.get("analysis_summary") or {})
    if secrets_credential_material_only:
        summary["secrets_display_scope"] = "credential_material_only"
        summary["aws_access_key_identifiers_hidden"] = hidden_aws_ids
    summary.pop("by_directory", None)
    if not secrets_credential_material_only or severity or category or file_filter:
        incomplete_grep_verify = _incomplete_grep_verify_report(summary)
        summary.pop("dead_code_evidence", None)
        summary.pop("grep_verify", None)
        if incomplete_grep_verify is not None:
            summary["grep_verify"] = incomplete_grep_verify
    for key, count_key in _RULE_SELECTION_SUMMARY_COUNTS.items():
        if key in result or count_key in summary:
            summary[count_key] = len(filtered.get(key) or [])
    if "architecture_advisory_count" in summary:
        summary["architecture_advisory_count"] = len(
            (filtered.get("architecture_metrics") or {}).get("advisories") or []
        )
    if "reviewed_findings_summary" in filtered:
        summary["reviewed_findings"] = copy.copy(filtered["reviewed_findings_summary"])
    from skylos.reporting.finding_types import summarize_finding_types

    summary["finding_type_counts"] = summarize_finding_types(filtered)
    if result.get("grade") and preserve_grade:
        # Display filters do not change the code or the scan's grade. The
        # scope explicitly includes findings outside the current view.
        summary["grade_scope"] = "all_analyzed_findings"
        summary["grade_includes_filtered_findings"] = True
    if result.get("assessment") and preserve_grade:
        summary["assessment_scope"] = "all_analyzed_findings"
        summary["assessment_includes_filtered_findings"] = True
    elif not preserve_grade:
        filtered.pop("assessment", None)
        summary.pop("assessment_scope", None)
        summary.pop("assessment_includes_filtered_findings", None)
    if not preserve_grade:
        filtered.pop("grade", None)
        summary.pop("grade_scope", None)
        summary.pop("grade_includes_filtered_findings", None)
    filtered["analysis_summary"] = summary

    # These aggregates describe the unfiltered result and must not be emitted
    # alongside a filtered machine-readable finding set.
    filtered.pop("ai_security_stats", None)
    filtered.pop("provenance_summary", None)

    from skylos.reporting.advice_policy import refresh_listing_summary

    return refresh_listing_summary(filtered, preserve_assessment=preserve_grade)


def _normalize_selected_rules(selectors) -> list[str]:
    if not selectors:
        return []
    if isinstance(selectors, str):
        selectors = [selectors]

    selected: list[str] = []
    seen: set[str] = set()
    for selector in selectors:
        for raw_rule_id in str(selector).split(","):
            rule_id = raw_rule_id.strip().upper()
            if rule_id and rule_id not in seen:
                selected.append(rule_id)
                seen.add(rule_id)
    for rule_id in tuple(selected):
        for prerequisite in _RULE_SELECTION_PREREQUISITES.get(rule_id, ()):
            if prerequisite not in seen:
                selected.append(prerequisite)
                seen.add(prerequisite)
    return selected


def _selected_rule_prerequisite_ids(selectors) -> set[str]:
    selected = set(_normalize_selected_rules(selectors))
    prerequisites = {
        prerequisite
        for values in _RULE_SELECTION_PREREQUISITES.values()
        for prerequisite in values
    }
    return selected & prerequisites


def _finding_rule_id(item, category: str) -> str:
    if isinstance(item, dict):
        for key in ("rule_id", "rule", "code", "id"):
            value = item.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    return _RULE_SELECTION_DEFAULT_IDS.get(category, "")


def _apply_rule_selection(result: dict, selectors) -> dict:
    import copy

    selected_rules = _normalize_selected_rules(selectors)
    if not selected_rules:
        return result

    allowed = set(selected_rules)
    filtered = copy.copy(result)
    if result.get("suppressed"):
        from skylos.reporting.issue_summary import unresolved_path_status

        filtered["suppressed"] = [
            row for row in result["suppressed"]
            if not unresolved_path_status(row) or row["rule_id"] in allowed
        ]
    for category in _RULE_SELECTION_FINDING_CATEGORIES:
        if category not in result:
            continue
        filtered[category] = [
            item
            for item in (result.get(category) or [])
            if _finding_rule_id(item, category).upper() in allowed
        ]

    _filter_architecture_advisories(
        result,
        filtered,
        lambda signal: _finding_rule_id(signal, "quality").upper() in allowed,
    )

    summary = copy.copy(result.get("analysis_summary") or {})
    incomplete_grep_verify = _incomplete_grep_verify_report(summary)
    summary["selected_rules"] = selected_rules
    summary.pop("by_directory", None)
    summary.pop("dead_code_evidence", None)
    summary.pop("grep_verify", None)
    if incomplete_grep_verify is not None:
        summary["grep_verify"] = incomplete_grep_verify
    for category, count_key in _RULE_SELECTION_SUMMARY_COUNTS.items():
        if category in result or count_key in summary:
            summary[count_key] = len(filtered.get(category) or [])
    if "architecture_advisory_count" in summary:
        summary["architecture_advisory_count"] = len(
            (filtered.get("architecture_metrics") or {}).get("advisories") or []
        )
    filtered["analysis_summary"] = summary

    # Aggregate grades describe the unfiltered scan and would be misleading in
    # a rule-selected report.
    filtered.pop("grade", None)
    filtered.pop("assessment", None)
    summary.pop("assessment_scope", None)
    summary.pop("assessment_includes_filtered_findings", None)
    from skylos.reporting.advice_policy import refresh_listing_summary

    return refresh_listing_summary(filtered)


def _apply_selected_rule_analysis_flags(args) -> None:
    selected_rules = _normalize_selected_rules(getattr(args, "select", None))
    args.select = selected_rules
    if not selected_rules:
        return

    if "SKY-D414" in selected_rules:
        raise ConfigError(
            "SKY-D414 requires a Terraform plan. "
            "Run 'skylos rules terraform-plan PLAN.json' to evaluate it."
        )

    from skylos.rules.catalog import get_rule_catalog

    categories_by_rule = {
        str(entry["id"]).upper(): str(entry["category"]) for entry in get_rule_catalog()
    }
    known_rule_ids = (
        set(categories_by_rule)
        | set(_RULE_SELECTION_ANALYSIS_CATEGORY_OVERRIDES)
        | set(_RULE_SELECTION_DEFAULT_IDS.values())
    )
    unknown_rule_ids = [
        rule_id
        for rule_id in selected_rules
        if rule_id not in known_rule_ids
        and not rule_id.startswith("CUSTOM-")
        and not rule_id.startswith("SKY-SCA-")
    ]
    if unknown_rule_ids:
        unknown_text = ", ".join(unknown_rule_ids)
        raise ConfigError(
            f"Unknown --select rule ID(s): {unknown_text}. "
            "Run 'skylos rules list' to discover valid IDs."
        )
    for rule_id in selected_rules:
        if rule_id == "SKY-SCA-NPM-PUB001":
            args.sca = True
            args.scan_publisher_changes = True
            continue
        category = _RULE_SELECTION_ANALYSIS_CATEGORY_OVERRIDES.get(
            rule_id,
            categories_by_rule.get(rule_id),
        )
        if category in {"security", "reliability"}:
            args.danger = True
        elif category == "ai_defect":
            args.ai_defects = True
        elif category == "quality":
            args.quality = True
        elif category == "secrets":
            args.secrets = True
        elif category == "dead_code" or rule_id in _RULE_SELECTION_DEFAULT_IDS.values():
            args.no_dead_code = False
        elif category == "dependency" or rule_id.startswith("SKY-SCA-"):
            args.sca = True
        elif rule_id.startswith("CUSTOM-"):
            args.quality = True


def render_pretty_results(
    console: Console,
    result: dict,
    *,
    root_path=None,
    limit=None,
    expand_advice=False,
    all_advice=False,
    config=None,
):
    from skylos.ui.terminal_report import render_pretty_results as render_impl

    return render_impl(
        console,
        result,
        root_path=root_path,
        limit=limit,
        **({"expand_advice": True} if expand_advice else {}),
        **({"all_advice": True} if all_advice else {}),
        config=config,
    )


def _write_rich_report_output(
    output_file: str,
    result: dict,
    *,
    tree: bool = False,
    root_path=None,
    limit=None,
    expand_advice=False,
    all_advice=False,
    config=None,
    verbose=False,
):
    buffer = StringIO()
    file_console = Console(
        theme=_skylos_console_theme(),
        file=buffer,
        force_terminal=False,
    )
    render_results(
        file_console,
        result,
        tree=tree,
        root_path=root_path,
        limit=limit,
        copy_badge=False,
        **({"expand_advice": True} if expand_advice else {}),
        **({"all_advice": True} if all_advice else {}),
        config=config,
        verbose=verbose,
    )
    if not write_text_no_symlink(output_file, buffer.getvalue(), encoding="utf-8"):
        raise OSError(f"could not safely write output file: {output_file}")


def _write_pretty_report_output(
    output_file: str,
    result: dict,
    *,
    root_path=None,
    limit=None,
    expand_advice=False,
    all_advice=False,
):
    buffer = StringIO()
    file_console = Console(
        theme=_skylos_console_theme(),
        file=buffer,
        force_terminal=False,
    )
    render_pretty_results(
        file_console,
        result,
        root_path=root_path,
        limit=limit,
        **({"expand_advice": True} if expand_advice else {}),
        **({"all_advice": True} if all_advice else {}),
    )
    if not write_text_no_symlink(output_file, buffer.getvalue(), encoding="utf-8"):
        raise OSError(f"could not safely write output file: {output_file}")


def run_init():
    from skylos.commands.init_cmd import run_init_command

    return run_init_command()


def run_whitelist(pattern=None, reason=None, show=False):
    from skylos.commands.whitelist_cmd import run_whitelist as run_whitelist_impl

    return run_whitelist_impl(pattern=pattern, reason=reason, show=show)


def get_git_changed_files(
    root_path,
    base_ref=None,
    *,
    strict_base=False,
    include_deleted=False,
):
    from skylos.core.cli_shared import (
        get_git_changed_files as get_git_changed_files_impl,
    )

    return get_git_changed_files_impl(
        root_path,
        base_ref=base_ref,
        strict_base=strict_base,
        include_deleted=include_deleted,
    )


def estimate_cost(files):
    from skylos.core.cli_shared import estimate_cost as estimate_cost_impl

    return estimate_cost_impl(files)


def _run_clean_command(argv):
    from skylos.commands.clean_cmd import run_clean_command

    return run_clean_command(argv)


def _run_cleanup_command(argv):
    from skylos.commands.cleanup_cmd import run_cleanup_command

    return run_cleanup_command(argv)


def _run_lint_command(argv):
    from skylos.commands.lint_cmd import run_lint_command

    return run_lint_command(argv)


def _run_cache_command(argv):
    from skylos.commands.cache_cmd import run_cache_command

    return run_cache_command(argv, console_factory=Console)


def run_debt_command(argv):
    from skylos.commands.debt_cmd import run_debt_command as run_debt_command_impl
    from skylos.api import upload_debt_report

    return run_debt_command_impl(
        argv,
        console_factory=Console,
        get_git_changed_files_func=get_git_changed_files,
        resolve_llm_runtime_func=resolve_llm_runtime,
        parse_exclude_folders_func=parse_exclude_folders,
        load_config_func=load_config,
        upload_debt_report_func=upload_debt_report,
    )


def run_defend_command(argv):
    from skylos.commands.defend_cmd import run_defend_command as run_defend_command_impl

    return run_defend_command_impl(
        argv,
        console_factory=Console,
        progress_factory=Progress,
    )


def run_suite_command(argv):
    from skylos.api import (
        get_git_root,
        upload_debt_report,
        upload_defense_report,
    )
    from skylos.commands.suite_cmd import run_suite_command as run_suite_command_impl

    return run_suite_command_impl(
        argv,
        console_factory=Console,
        progress_factory=Progress,
        parse_exclude_folders_func=parse_exclude_folders,
        load_config_func=load_config,
        run_analyze_func=run_analyze,
        get_git_root_func=get_git_root,
        upload_report_func=upload_report,
        upload_defense_report_func=upload_defense_report,
        upload_debt_report_func=upload_debt_report,
    )


def run_ingest_command(argv):
    from skylos.commands.ingest_cmd import run_ingest_command as run_ingest_command_impl

    return run_ingest_command_impl(
        argv,
        console_factory=Console,
    )


def _run_image_command(argv):
    from skylos.commands.image_cmd import run_image_command

    return run_image_command(argv)


def _run_secrets_history_command(argv):
    from skylos.commands.secret_history_cmd import run_secret_history_command

    return run_secret_history_command(argv, console_factory=Console)


def run_provenance_command(argv):
    from skylos.api import get_git_root
    from skylos.commands.provenance_cmd import (
        run_provenance_command as run_provenance_command_impl,
    )

    return run_provenance_command_impl(
        argv,
        console_factory=Console,
        progress_factory=Progress,
        get_git_root_func=get_git_root,
    )


def run_cicd_command(argv):
    from skylos.commands.cicd_cmd import run_cicd_command as run_cicd_command_impl

    return run_cicd_command_impl(
        argv,
        console_factory=Console,
        load_config_func=load_config,
        run_gate_interaction_func=run_gate_interaction,
        emit_github_annotations_func=_emit_github_annotations,
    )


def _load_addopts():
    from skylos.core.cli_shared import load_addopts

    return load_addopts()


def _handle_rules_command(argv):
    from skylos.commands.rules_cmd import run_rules_command

    return run_rules_command(argv, console_factory=Console)


def _handle_contract_command(argv):
    from skylos.commands.contract_cmd import run_contract_command

    return run_contract_command(argv, console_factory=Console)


def _rules_install(console, rules_dir, pack_or_url):
    from skylos.commands.rules_cmd import install_rules

    return install_rules(console, rules_dir, pack_or_url)


def _rules_list(console, rules_dir):
    from skylos.commands.rules_cmd import list_rules

    return list_rules(console, rules_dir)


def _rules_remove(console, rules_dir, name):
    from skylos.commands.rules_cmd import remove_rules

    exit_code = remove_rules(console, rules_dir, name)
    if exit_code:
        raise SystemExit(exit_code)
    return exit_code


def _run_command_overview(_argv):
    from skylos.ui.help import print_command_overview

    print_command_overview(Console())
    return 0


def _run_commands_command(_argv):
    from skylos.ui.help import print_flat_commands

    print_flat_commands(Console())
    return 0


def _run_tour_command(_argv):
    from skylos.ui.tour import run_tour

    run_tour(Console())
    return 0


def _run_key_command(argv):
    from skylos.commands.key_cmd import run_key_command

    return run_key_command(argv or ["menu"])


def _run_credits_command(_argv):
    from skylos.commands.credits_cmd import run_credits_command

    return run_credits_command()


def _run_upload_command(argv):
    from skylos.commands.upload_cmd import run_upload_command

    return run_upload_command(argv)


def _run_init_command(_argv):
    return run_init()


def _run_baseline_command(argv):
    from skylos.commands.baseline_cmd import run_baseline_command

    return run_baseline_command(argv)


def _run_sbom_command(argv):
    from skylos.commands.sbom_cmd import run_sbom_command

    return run_sbom_command(argv)


def _run_badge_command(argv):
    from skylos.commands.badge_cmd import run_badge_command

    return run_badge_command(argv)


def _run_whitelist_command(argv):
    from skylos.commands.whitelist_cmd import run_whitelist_command

    return run_whitelist_command(argv)


def _run_doctor_command(argv):
    from skylos.commands.doctor_cmd import run_doctor_command

    return run_doctor_command(argv)


def _run_feedback_command(argv):
    from skylos.commands.feedback_cmd import run_feedback_command

    return run_feedback_command(argv)


def _run_whoami_command(_argv):
    from skylos.commands.whoami_cmd import run_whoami_command

    return run_whoami_command()


def _run_login_command(_argv):
    from skylos.commands.login_cmd import run_login_command

    return run_login_command()


def _run_cloud_command(argv):
    from skylos.commands.cloud_cmd import run_cloud_command

    return run_cloud_command(argv, cli_module=sys.modules[__name__])


def _run_report_command(argv):
    from skylos.commands.report_cmd import run_report_command

    return run_report_command(argv, cli_module=sys.modules[__name__])


def _run_sync_command(argv):
    from skylos.commands.sync_cmd import run_sync_command

    return run_sync_command(argv)


def _run_project_command(argv):
    from skylos.commands.project_cmd import run_project_command

    return run_project_command(argv)


def _run_sonar_command(argv):
    from skylos.commands.sonar_cmd import run_sonar_command

    return run_sonar_command(argv, console_factory=Console)


def _run_compare_command(argv):
    from skylos.commands.compare_cmd import run_compare_command

    return run_compare_command(argv, console_factory=Console)


def _run_verify_command(argv):
    from skylos.commands.verify_cmd import run_verify_command

    return run_verify_command(argv)


def _run_verify_verdict_command(argv):
    from skylos.commands.verify_verdict_cmd import run_verify_verdict_command

    return run_verify_verdict_command(argv)


def _run_hook_command(argv):
    from skylos.commands.hook_cmd import run_hook_command

    return run_hook_command(argv)


def _run_done_command(argv):
    from skylos.commands.done_cmd import run_done_command

    return run_done_command(argv)


def _run_stack_command(argv):
    from skylos.commands.stack_cmd import run_stack_command

    return run_stack_command(argv)


def _run_graph_command(argv):
    from skylos.commands.graph_cmd import run_graph_command

    return run_graph_command(argv)


def _run_setup_command(argv):
    from skylos.commands.setup_cmd import run_setup_command

    return run_setup_command(argv)


def _run_open_command(argv):
    from skylos.commands.open_cmd import run_open_command

    return run_open_command(argv)


def _run_mcp_command(argv):
    from skylos.commands.mcp_cmd import run_mcp_command

    return run_mcp_command(argv)


def _run_preflight_command(argv):
    from skylos.commands.preflight_cmd import run_preflight_command

    return run_preflight_command(argv, console_factory=Console)


def _run_review_command(argv):
    from skylos.commands.review_cmd import run_review_command

    return run_review_command(argv, console_factory=Console)


def _run_explain_command(argv):
    from skylos.commands.security_explain import run_explain_command

    return run_explain_command(argv, console_factory=Console)


def _attach_upload_project_context(result: dict, project_root: pathlib.Path) -> None:
    try:
        from skylos.api import get_git_root as _get_git_root
        from skylos.cloud.project_context import project_context_for_upload

        git_root = _get_git_root()
        if (
            os.getenv("GITLAB_CI") == "true"
            and os.getenv("CI_SERVER_URL") == "https://gitlab.com"
        ):
            from skylos.core.file_discovery import find_git_root

            git_root = find_git_root(project_root)
        upload_context = project_context_for_upload(project_root, git_root)
        result["project_root"] = upload_context["project_root"]
        result.setdefault("analysis_summary", {})["project_root"] = upload_context[
            "project_root"
        ]
    except (ImportError, OSError, ValueError, TypeError, AttributeError) as exc:
        logger.debug("Failed to attach upload project context: %s", exc)


def _upload_agent_run_best_effort(
    command: str,
    summary: dict,
    *,
    requested: bool,
    model: str | None = None,
    provider: str | None = None,
    duration_seconds: float | None = None,
) -> None:
    # Only an explicit --upload on this command sends the run summary; a
    # saved login, SKYLOS_TOKEN or CI OIDC token alone never does.
    if requested is not True:
        return
    try:
        from skylos.api import upload_agent_run
    except ImportError as exc:
        logger.debug("Agent run upload unavailable: %s", exc)
        return

    upload_agent_run(
        command,
        summary,
        requested=True,
        model=model,
        provider=provider,
        duration_seconds=duration_seconds,
    )


def _run_removed_city_command(_argv):
    console = Console()
    console.print("[bold red]Error:[/bold red] `skylos city` has been removed.")
    console.print(
        "[dim]Use[/dim] [bold]skylos suite .[/bold] [dim]for the full local bundle,[/dim] "
        "[bold]skylos debt .[/bold] [dim]for technical debt hotspots, or[/dim] "
        "[bold]skylos discover .[/bold] [dim]for codebase mapping.[/dim]"
    )
    raise SystemExit(2)


def _run_discover_command(argv):
    from skylos.commands.discover_cmd import run_discover_command

    return run_discover_command(argv)


def _run_removed_run_command(_argv):
    console = Console()
    console.print("[bold red]Error:[/bold red] `skylos run` has been removed.")
    console.print(
        "[dim]Use[/dim] [bold]skylos . -a[/bold] [dim]for local analysis or[/dim] "
        "[bold]skylos suite .[/bold] [dim]for the full local bundle.[/dim]"
    )
    raise SystemExit(2)


def _run_scan_command(argv):
    from skylos.commands.scan_cmd import run_scan_command

    return run_scan_command(argv, cli_module=sys.modules[__name__])


def _is_first_level_help_request(argv):
    return is_first_level_help_request(argv)


def _run_early_command_help(command):
    return run_early_command_help(command, console_factory=Console)


def _dispatch_early_command(argv):
    return dispatch_early_command(argv, globals(), console_factory=Console)


def _rules_validate(console, path_str):
    from skylos.commands.rules_cmd import validate_rules

    return validate_rules(console, path_str)


def _build_main_parser():
    return build_main_parser(version=skylos.__version__)


def _apply_main_output_format(parser, args):
    return apply_main_output_format(parser, args)


def _parse_main_cli_args(parser, argv):
    return parse_main_cli_args(parser, argv, addopts_loader=_load_addopts)


def _resolve_main_project_root(paths):
    project_root = pathlib.Path(paths[0]).resolve()
    if project_root.is_file():
        project_root = project_root.parent
    if len(paths) > 1:
        all_resolved = [pathlib.Path(path).resolve() for path in paths]
        project_root = pathlib.Path(os.path.commonpath(all_resolved))
    return project_root


def _print_default_excludes(console):
    console.print("[brand]Default excluded folders:[/brand]")
    for folder in sorted(DEFAULT_EXCLUDE_FOLDERS):
        console.print(f" {folder}")
    console.print(f"\n[muted]Total: {len(DEFAULT_EXCLUDE_FOLDERS)} folders[/muted]")
    console.print("\nUse --no-default-excludes to disable these exclusions")
    console.print("Use --include-folder <folder> to force include specific folders")
    console.print("\n[brand]Generated and vendored files skipped by default:[/brand]")
    console.print(
        " Django migrations (<app>/migrations/*.py defining class Migration; "
        "still read for references, security and secret findings kept)"
    )
    console.print(" static/**/lib/** JS/CSS, *.min.js, *.min.css")
    console.print(" JS/CSS files that open with a vendored-library licence banner")
    console.print(
        "\nUse --include-generated (or \\[tool.skylos] include_generated = true) "
        "to scan them"
    )


def _build_main_scan_context(args):
    if getattr(args, "all_checks", False):
        args.danger = True
        args.secrets = True
        args.quality = True
        args.ai_defects = True
        args.sca = True
    if getattr(args, "review_upgrades", False):
        args.sca = True

    _apply_selected_rule_analysis_flags(args)
    _validate_display_category(args)

    project_root = _resolve_main_project_root(args.path)
    if getattr(args, "format", "rich") == "gitlab":
        logger = setup_logger(stderr=True)
    elif _is_main_machine_output(args):
        logger = setup_logger(log_to_stderr=True)
    else:
        logger = setup_logger()
    console = logger.console

    if args.verbose:
        logger.setLevel(logging.DEBUG)
        logger.debug(f"Analyzing path(s): {args.path}")
        if args.exclude_folders:
            logger.debug(f"Excluding folders: {args.exclude_folders}")

    use_defaults = not args.no_default_excludes
    config_file = resolve_config_file_path(getattr(args, "config_file", None))
    project_cfg = load_config(project_root, config_file=config_file)
    final_exclude_folders = parse_exclude_folders(
        user_exclude_folders=args.exclude_folders,
        config_exclude_folders=project_cfg.get("exclude"),
        use_defaults=use_defaults,
        include_folders=args.include_folders,
    )
    _apply_config_driven_analysis_flags(args, project_cfg, console)
    _print_config_warnings(args, console, project_cfg, project_root)

    return SimpleNamespace(
        project_root=project_root,
        logger=logger,
        console=console,
        final_exclude_folders=final_exclude_folders,
        config=project_cfg,
        config_file=config_file,
    )


def _print_config_warnings(args, console, project_cfg, project_root) -> None:
    """Say which configured settings hide nothing or have no effect."""
    from skylos.config import whitelist_warnings
    from skylos.core.gatekeeper import gate_config_notes

    warnings = whitelist_warnings(project_cfg)
    if getattr(args, "gate", False):
        warnings.extend(gate_config_notes(project_cfg))
    if getattr(args, "quality", False):
        from skylos.rules.project_rules import project_rule_warnings

        try:
            warnings.extend(project_rule_warnings(project_root))
        except ConfigError:
            pass
    for warning in warnings:
        if _is_main_machine_output(args):
            print(f"Warning: {warning}", file=sys.stderr)
        else:
            console.print(f"[warn]{_escape_markup(warning)}[/warn]", soft_wrap=True)


def _gate_outcome(result: dict, config: dict, args, *, provenance=None):
    """The --gate decision: config limits, strict when --strict or configured."""
    from skylos.core.gate_outcome import evaluate_gate

    config = config or {}
    gate_cfg = config.get("gate") or {}
    strict = bool(getattr(args, "strict", False) or gate_cfg.get("strict", False))
    return evaluate_gate(result, config, strict=strict, provenance=provenance)


def _strict_outcome(result: dict):
    """The --strict decision without --gate: any finding fails, no config."""
    from skylos.core.gate_outcome import evaluate_gate

    return evaluate_gate(result, {}, strict=True)


def _gate_record(result: dict, config: dict, args, *, provenance=None):
    """The result's top-level ``gate`` object, or None when no gate applies.

    --gate checks the configured policy; --strict alone checks every finding,
    except with --force, which skips that evaluation.
    """
    from skylos.core.gate_outcome import gate_record

    force = bool(getattr(args, "force", False))
    if bool(getattr(args, "gate", False)):
        outcome = _gate_outcome(result, config, args, provenance=provenance)
        return gate_record(outcome, scope="local_configured_policy", force=force)
    if bool(getattr(args, "strict", False)) and not force:
        return gate_record(
            _strict_outcome(result), scope="local_strict_policy", force=force
        )
    return None


def _machine_report_on_stdout(args) -> bool:
    return bool(getattr(args, "json", False)) and not getattr(args, "output", None)


def _announce_outcome(outcome, args, *, gate: bool = True) -> None:
    """Print the verdict and reasons on stderr; stdout stays machine-readable.

    JSON written to stdout carries the verdict in its ``gate`` object instead,
    so nothing is added there.
    """
    if outcome is None or _machine_report_on_stdout(args):
        return
    from skylos.core.gate_outcome import outcome_text_lines

    lines = outcome_text_lines(
        outcome, force=bool(getattr(args, "force", False)), gate=gate
    )
    sys.stdout.flush()
    print("\n".join(lines), file=sys.stderr)


def _announce_incomplete_scan(result: dict, args) -> None:
    from skylos.core.gate_outcome import incomplete_scan_outcome

    _announce_outcome(
        incomplete_scan_outcome(result, strict=_scan_strict(args)), args, gate=False
    )


def _scan_strict(args) -> bool:
    return bool(getattr(args, "strict", False))


def _announce_coverage_gaps(result: dict, args) -> None:
    """A scan that finished with coverage gaps says what was not analysed.

    Printed on stderr; JSON on stdout carries the same facts in
    ``analysis_summary.analysis_coverage`` instead.
    """
    if _machine_report_on_stdout(args):
        return
    from skylos.core.gate_outcome import coverage_gap_reasons, coverage_warning_lines

    lines = coverage_warning_lines(
        coverage_gap_reasons(result, strict=_scan_strict(args))
    )
    if lines:
        sys.stdout.flush()
        print("\n".join(lines), file=sys.stderr)


def _attach_analysis_coverage(result: dict, config: dict, args) -> dict:
    """Record what was and was not analysed, as this run's exit code sees it."""
    from skylos.core.gate_incomplete import coverage_record
    from skylos.core.gatekeeper import gate_analysis_coverage

    gate = bool(getattr(args, "gate", False))
    gate_cfg = (config or {}).get("gate") or {}
    strict = _scan_strict(args) or (gate and bool(gate_cfg.get("strict", False)))
    coverage = gate_analysis_coverage(
        result, strict=strict, config=config if gate else None
    )
    record = coverage_record(coverage)
    summary = result.setdefault("analysis_summary", {})
    if isinstance(summary, dict):
        summary["analysis_coverage"] = record
    return record


def _formatted_output_gate_exit_code(
    result: dict,
    config: dict,
    args,
    *,
    provenance=None,
) -> int:
    """Evaluate --gate for output modes that must not print gate UI on stdout.

    The verdict and its reasons go to stderr (JSON on stdout carries them in
    its ``gate`` object instead).
    """
    from contextlib import redirect_stdout

    from skylos.core.gate_outcome import INCOMPLETE, PASSED
    from skylos.core.gatekeeper import build_summary_markdown, write_github_summary

    outcome = _gate_outcome(result, config, args, provenance=provenance)

    if bool(getattr(args, "summary", False)):
        # Without $GITHUB_STEP_SUMMARY the markdown is printed; keep it off the
        # machine-readable report on stdout.
        with redirect_stdout(sys.stderr):
            write_github_summary(
                build_summary_markdown(
                    result,
                    outcome.verdict == PASSED,
                    outcome.reasons,
                    incomplete=outcome.verdict == INCOMPLETE,
                )
            )

    _announce_outcome(outcome, args)
    return outcome.exit_code(force=bool(getattr(args, "force", False)))


def _finish_formatted_scan(result: dict, config: dict, args, *, provenance=None) -> int:
    """Exit code for --gate/--strict in non-rich output, verdict on stderr."""
    if bool(getattr(args, "gate", False)):
        return _formatted_output_gate_exit_code(
            result, config, args, provenance=provenance
        )
    exit_code = _strict_scan_exit_code(result, args)
    if bool(getattr(args, "strict", False)):
        _announce_outcome(_strict_outcome(result), args)
    elif exit_code == 2:
        _announce_incomplete_scan(result, args)
    else:
        _announce_coverage_gaps(result, args)
    return exit_code


def _concise_scan_exit_code(
    result: dict, config: dict, args, *, display_result=None, provenance=None
) -> int:
    if bool(getattr(args, "gate", False)):
        return _formatted_output_gate_exit_code(
            result,
            config,
            args,
            provenance=provenance,
        )

    incomplete_exit_code = _analysis_incomplete_exit_code(
        result, strict=_scan_strict(args)
    )
    if incomplete_exit_code:
        _announce_incomplete_scan(result, args)
        return incomplete_exit_code
    _announce_coverage_gaps(result, args)

    if getattr(args, "force", False) or not _has_concise_findings(result):
        return 0

    limit = getattr(args, "limit", None)
    if display_result is not None and (
        display_result is not result or limit is not None
    ):
        _explain_hidden_concise_findings(result, display_result, limit)
    return 1


def _explain_hidden_concise_findings(result: dict, display_result: dict, limit) -> None:
    if _has_concise_findings(display_result, limit=limit):
        return

    if limit is not None and _has_concise_findings(display_result):
        print(
            "--limit hid the findings that caused exit 1. Rerun without --limit.",
            file=sys.stderr,
        )
        return

    # Removing display options leaves the default credential view in effect.
    summary = display_result.get("analysis_summary") or {}
    if summary.get("secrets_display_scope") == "credential_material_only":
        secrets = [
            item
            for item in result.get("secrets") or []
            if not _standalone_aws_access_key_id(item)
        ]
        if not _has_concise_findings({**result, "secrets": secrets}):
            return

    options = "the filters and --limit" if limit is not None else "the filters"
    print(
        "Display filters hid the findings that caused exit 1. "
        f"Rerun without {options} to see them.",
        file=sys.stderr,
    )


CONCISE_FINDING_CATEGORIES = (
    ("analysis_errors", "analysis error"),
    ("unused_functions", "unused function"),
    ("unused_imports", "unused import"),
    ("unused_classes", "unused class"),
    ("unused_variables", "unused variable"),
    ("unused_parameters", "unused parameter"),
    ("unused_files", "unused file"),
    ("unused_fixtures", "unused fixture"),
    ("danger", "security issue"),
    ("reliability", "reliability issue"),
    ("ai_defects", "AI defect"),
    ("quality", "quality issue"),
    ("circular_dependencies", "circular dependency"),
    ("secrets", "secret"),
    ("custom_rules", "custom rule"),
    ("dependency_vulnerabilities", "dependency vulnerability"),
    ("publisher_change_findings", "npm publisher review"),
)


def _has_concise_findings(result: dict, *, limit=None) -> bool:
    from skylos.reporting.assessment_display import is_repository_policy_finding
    from skylos.reporting.listing import is_informational_quality_finding

    for category, _label in CONCISE_FINDING_CATEGORIES:
        if category == "publisher_change_findings":
            continue
        items = result.get(category)
        if limit is not None and items:
            items = items[:limit]
        if category == "quality" and isinstance(items, list):
            items = [
                item
                for item in items
                if not is_repository_policy_finding(item)
                and not is_informational_quality_finding(item)
            ]
        if items:
            return True
    return False


def _concise_line(
    item: dict,
    label: str,
    *,
    category: str,
    root_path=None,
) -> str:
    file_path = item.get("file") or item.get("file_path") or "?"
    line = item.get("line") or item.get("line_number") or 1
    try:
        line = max(1, int(line))
    except (TypeError, ValueError):
        line = 1
    rule_id = _finding_rule_id(item, category)
    prefix = (
        "Repository"
        if item.get("scope") == "repository"
        else f"{_shorten_path(file_path, root_path)}:{line}"
    )
    if rule_id:
        return f"{prefix}  {rule_id}  {label}"
    return f"{prefix}  {label}"


def _format_concise_results(result: dict, *, root_path=None, limit=None) -> str:
    from skylos.reporting.assessment_display import dependency_coverage_lines

    lines: list[str] = dependency_coverage_lines(result.get("analysis_summary"))

    for category, fallback_label in CONCISE_FINDING_CATEGORIES:
        items = list(result.get(category, []) or [])
        if limit is not None:
            items = items[:limit]
        for item in items:
            if not isinstance(item, dict):
                continue
            label = item.get("message") or item.get("msg") or item.get("detail")
            if not label:
                name = item.get("name") or item.get("simple_name") or item.get("symbol")
                label = f"{fallback_label}: {name}" if name else fallback_label
            lines.append(
                _concise_line(
                    item,
                    str(label),
                    category=category,
                    root_path=root_path,
                )
            )

    metrics = result.get("architecture_metrics")
    advisories = metrics.get("advisories") if isinstance(metrics, dict) else None
    if isinstance(advisories, list):
        for advisory in advisories[:limit] if limit is not None else advisories:
            if not isinstance(advisory, dict):
                continue
            rule_ids = advisory.get("rule_ids")
            if not isinstance(rule_ids, list):
                continue
            selected = dict(advisory)
            selected["rule_id"] = "/".join(str(rule_id) for rule_id in rule_ids)
            name = advisory.get("name") or advisory.get("file") or "module"
            lines.append(
                _concise_line(
                    selected,
                    f"architecture advisory: {name}",
                    category="quality",
                    root_path=root_path,
                )
            )

    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _strict_scan_exit_code(result: dict, args) -> int:
    """Evaluate --strict when it is used without --gate.

    Coverage gaps (a file that did not parse, a missing language engine,
    unverified dead-code candidates) exit 2 only with --strict, or when most
    of the code was not analysed.
    """
    incomplete_exit_code = _analysis_incomplete_exit_code(
        result, strict=_scan_strict(args)
    )
    if incomplete_exit_code:
        return incomplete_exit_code

    if not bool(getattr(args, "strict", False)):
        return 0
    if bool(getattr(args, "gate", False)) or bool(getattr(args, "force", False)):
        return 0

    from skylos.core.gatekeeper import check_gate

    passed, _reasons = check_gate(result, {}, strict=True)
    return 0 if passed else 1


def _analysis_incomplete_exit_code(result: dict, *, strict: bool = False) -> int:
    """Return exit 2 when analysis could not produce a usable result.

    Coverage gaps do not count unless ``strict``; see
    :func:`skylos.core.gate_incomplete.analysis_coverage`.
    """
    from skylos.core.gatekeeper import _analysis_blocking_reasons

    return 2 if _analysis_blocking_reasons(result, strict=strict) else 0


def _print_rich_scan_outcome(console, result: dict, args) -> None:
    """End a rich scan with the --strict verdict, why it is incomplete, or
    what it did not analyse."""
    from skylos.core.gate_outcome import (
        coverage_gap_reasons,
        incomplete_scan_outcome,
        print_coverage_warning,
        print_outcome,
    )

    if bool(getattr(args, "strict", False)):
        print_outcome(
            console,
            _strict_outcome(result),
            force=bool(getattr(args, "force", False)),
        )
        return
    outcome = incomplete_scan_outcome(result)
    if outcome is not None:
        print_outcome(console, outcome, gate=False)
        return
    print_coverage_warning(console, coverage_gap_reasons(result))


def _print_rich_incomplete_gate(console, result: dict, args) -> int:
    """--gate on an incomplete scan: the step summary if asked, then the verdict.

    Incompleteness alone decides this outcome, so gate limits are not read.
    """
    from skylos.core.gate_outcome import incomplete_scan_outcome, print_outcome
    from skylos.core.gatekeeper import build_summary_markdown, write_github_summary

    outcome = incomplete_scan_outcome(result, strict=_scan_strict(args))
    if outcome is None:
        return 0
    if bool(getattr(args, "summary", False)):
        write_github_summary(
            build_summary_markdown(result, False, outcome.reasons, incomplete=True)
        )
    print_outcome(console, outcome)
    return outcome.exit_code()


GATE_ERROR_VERDICT = "Quality Gate: ERROR — could not decide (exit 1)"
DIFF_UNAVAILABLE_HINT = (
    "Check that the base ref exists in this clone (fetch it; CI checkouts often "
    "need full history), or pass a ref that exists to --diff or --diff-base."
)


def _gate_requested(args) -> bool:
    return bool(getattr(args, "gate", False) or getattr(args, "strict", False))


def _announce_gate_stop(
    console, args, reason: str, *, exit_code: int, hint=None, fetch_hint=None
):
    """A --gate/--strict run that stopped early still ends with a verdict.

    Rich and pretty output print on the console; every other format prints on
    stderr because stdout belongs to its report.
    """
    from skylos.core.gatekeeper import INCOMPLETE_VERDICT

    verdict = INCOMPLETE_VERDICT if exit_code == 2 else GATE_ERROR_VERDICT
    lines = [verdict, f"   • {reason}"]
    if hint:
        lines.append(f"       {hint}")
    if fetch_hint:
        lines.append(f"       {fetch_hint}")
    if console is None or _is_main_machine_output(args):
        sys.stdout.flush()
        print("\n".join(lines), file=sys.stderr)
        return
    console.print(f"\n[bold red]{_escape_markup(verdict)}[/bold red]", soft_wrap=True)
    for line in lines[1:]:
        console.print(_escape_markup(line), soft_wrap=True)


POLICY_BASE_HINT = (
    "A compared gate reads its policy from the base ref, so that ref must exist "
    "in this clone: fetch it (CI checkouts often need full history), or pass a "
    "ref that exists to --diff or --diff-base."
)


def _exit_config_error(parser, args, message: str):
    """Report a configuration error (exit 2); a gate also states its verdict."""
    if not _gate_requested(args):
        parser.error(message)
    # Same usage and error lines as argparse, then the verdict last.
    parser.print_usage(sys.stderr)
    print(f"{parser.prog}: error: {message}", file=sys.stderr)
    hint = POLICY_BASE_HINT if "PR policy base" in message else None
    fetch_hint = None
    if hint:
        fetch_hint = _base_fetch_hint(args)
    _announce_gate_stop(
        None, args, message, exit_code=2, hint=hint, fetch_hint=fetch_hint
    )
    raise SystemExit(2)


def _base_fetch_hint(args):
    """The git command that fetches a missing `--diff` base, or None."""
    base = getattr(args, "diff_base", None) or getattr(args, "diff", None)
    if base == "auto":
        base = auto_diff_base_ref()
    try:
        from skylos.cicd.platforms import missing_base_hint

        return missing_base_hint(
            base, _resolve_main_project_root(getattr(args, "path", None) or ["."])
        )
    except Exception:
        return None


def _exit_diff_unavailable(args, message: str):
    """Stop with exit 2 when the diff base cannot be read; gates say so."""
    reason = f"Skylos diff unavailable: {message}"
    fetch_hint = _base_fetch_hint(args)
    if _gate_requested(args):
        _announce_gate_stop(
            None,
            args,
            reason,
            exit_code=2,
            hint=DIFF_UNAVAILABLE_HINT,
            fetch_hint=fetch_hint,
        )
    else:
        print(reason, file=sys.stderr)
        if fetch_hint:
            print(fetch_hint, file=sys.stderr)
    raise SystemExit(2)


def _apply_config_driven_analysis_flags(args, project_cfg, console):
    security_contracts_configured = bool(project_cfg.get("security_contracts") or [])
    explicit_category_flags = any(
        getattr(args, name, False)
        for name in ("danger", "secrets", "quality", "ai_defects")
    )
    gate = project_cfg.get("gate")
    secrets_required_by_policy = bool(project_cfg.get("secrets_enabled", False)) or (
        isinstance(gate, dict) and gate.get("block_secrets") is True
    )

    enabled_from_policy = []
    coverage_policy = gate.get("coverage", {}) if isinstance(gate, dict) else {}
    required_coverage = (
        coverage_policy.get("required", [])
        if isinstance(coverage_policy, dict)
        else []
    )
    if isinstance(required_coverage, str):
        required_coverage = [required_coverage]
    if isinstance(required_coverage, list):
        required_coverage = [
            str(category).strip().lower() for category in required_coverage
        ]
    if bool(project_cfg.get("sca_enabled", False)) or (
        isinstance(required_coverage, list) and "sca" in required_coverage
    ) or (
        isinstance(coverage_policy, dict)
        and (
            coverage_policy.get("require_resolved_versions") is True
            or coverage_policy.get("require_resolved_versions") == "true"
        )
    ):
        if not getattr(args, "sca", False):
            args.sca = True
            enabled_from_policy.append("sca")
    if isinstance(required_coverage, list) and "custom_rules" in required_coverage:
        if not getattr(args, "quality", False):
            args.quality = True
            enabled_from_policy.append("quality")
    path_provenance_required = (
        isinstance(required_coverage, list) and "path_provenance" in required_coverage
    )
    if not explicit_category_flags:
        if (
            bool(project_cfg.get("security_enabled", False))
            or security_contracts_configured
            or path_provenance_required
        ):
            args.danger = True
            enabled_from_policy.append("danger")
        if secrets_required_by_policy:
            args.secrets = True
            enabled_from_policy.append("secrets")
        if bool(project_cfg.get("quality_enabled", False)):
            args.quality = True
            enabled_from_policy.append("quality")
        if bool(project_cfg.get("ai_defects_enabled", False)):
            args.ai_defects = True
            enabled_from_policy.append("ai_defects")

        if enabled_from_policy and not _is_main_machine_output(args):
            console.print(
                "[brand]Using synced/local Skylos policy:[/brand] enabling "
                + ", ".join(enabled_from_policy)
                + " analysis."
            )
        return

    # Explicit category selection cannot bypass an enabled secret scan or a
    # gate that always blocks exposed secrets. The gate only sees categories
    # that the analysis actually ran.
    if secrets_required_by_policy and not getattr(args, "secrets", False):
        args.secrets = True
        if not _is_main_machine_output(args):
            console.print(
                "[brand]Secret policy configured:[/brand] enabling secrets analysis automatically."
            )

    if not getattr(args, "danger", False) and (
        security_contracts_configured or path_provenance_required
    ):
        args.danger = True
        if not _is_main_machine_output(args):
            policy = (
                "Security contracts configured"
                if security_contracts_configured
                else "Path provenance required"
            )
            console.print(
                f"[brand]{policy}:[/brand] enabling danger analysis automatically."
            )


def _print_main_scan_banner(args, console, final_exclude_folders):
    if args.list_default_excludes:
        _print_default_excludes(console)
        return True

    if _is_main_machine_output(args):
        return False

    if getattr(args, "format", "rich") == "pretty":
        console.print(
            f"[brand]skylos[/brand] [muted]v{skylos.__version__} · scanning...[/muted]"
        )
        if final_exclude_folders and getattr(args, "verbose", False):
            console.print(
                f"[muted]excluding: {', '.join(sorted(final_exclude_folders))}[/muted]"
            )
        return False

    banner = (
        "[bold cyan]"
        " ███████ ██   ██ ██    ██ ██       ██████  ███████\n"
        " ██      ██  ██   ██  ██  ██      ██    ██ ██     \n"
        " ███████ █████     ████   ██      ██    ██ ███████\n"
        "      ██ ██  ██     ██    ██      ██    ██      ██\n"
        " ███████ ██   ██    ██    ███████  ██████  ███████\n"
        "[/bold cyan]\n"
        "  [bold white]v" + skylos.__version__ + "[/bold white]"
        "  [dim]│[/dim]  [blue]github.com/duriantaco/skylos[/blue]"
    )
    console.print(Panel(banner, border_style="cyan", padding=(1, 2)))
    console.print()

    if final_exclude_folders:
        console.print(
            f"[warn] Excluding:[/warn] {', '.join(sorted(final_exclude_folders))}"
        )
    else:
        console.print("[good] No folders excluded[/good]")

    return False


def _trace_cache_requested(args) -> bool:
    if not getattr(args, "trace", False):
        return False
    if getattr(args, "no_cache", False):
        return False
    if getattr(args, "pytest_fixtures", False):
        return False
    return bool(getattr(args, "cache", False) or getattr(args, "refresh_cache", False))


def _trusted_module_file(module_name: str) -> Path:
    module = importlib.import_module(module_name)
    module_file = getattr(module, "__file__", None)
    if not module_file:
        raise RuntimeError(f"Could not resolve trusted module path: {module_name}")
    return Path(module_file).resolve()


def _trace_subprocess_script() -> str:
    return textwrap.dedent("""\
import importlib.util
import os
import sys

project_root = os.path.realpath(sys.argv[1])
trace_output = os.path.realpath(sys.argv[2])
tracer_module_path = os.path.realpath(sys.argv[3])
fixtures_output = os.path.realpath(sys.argv[4])
fixtures_plugin_path = os.path.realpath(sys.argv[5]) if sys.argv[5] else ""
use_fixtures = sys.argv[6] == "1"


def _entry_realpath(entry):
    if not entry:
        entry = os.getcwd()
    if not os.path.isabs(entry):
        entry = os.path.join(os.getcwd(), entry)
    try:
        return os.path.realpath(entry)
    except OSError:
        return None


sys.path[:] = [
    entry for entry in sys.path if _entry_realpath(entry) != project_root
]


def _load_trusted_module(name, module_path):
    spec = importlib.util.spec_from_file_location(name, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load trusted module: {name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


tracer_module = _load_trusted_module("_skylos_trusted_tracer", tracer_module_path)
CallTracer = tracer_module.CallTracer
if use_fixtures:
    _load_trusted_module(
        "skylos.plugins.pytest_unused_fixtures",
        fixtures_plugin_path,
    )

import pytest

sys.path.insert(0, project_root)

tracer = CallTracer(exclude_patterns=["site-packages", "venv", ".venv", "pytest", "_pytest"])
tracer.start()

ret = 0
try:
    pytest_args = ["-q"]
    if use_fixtures:
        os.environ["SKYLOS_UNUSED_FIXTURES_OUT"] = fixtures_output
        pytest_args += ["-p", "skylos.plugins.pytest_unused_fixtures"]

    ret = pytest.main(pytest_args)

finally:
    tracer.stop()
    tracer.save(trace_output)

sys.exit(ret)
""")


def _trace_subprocess_command(
    project_root: Path,
    trace_file: Path,
    *,
    pytest_fixtures: bool,
) -> list[str]:
    tracer_module_path = _trusted_module_file("skylos.core.tracer")
    fixtures_plugin_path = (
        _trusted_module_file("skylos.plugins.pytest_unused_fixtures")
        if pytest_fixtures
        else ""
    )
    return [
        sys.executable,
        "-c",
        _trace_subprocess_script(),
        str(project_root),
        str(trace_file),
        str(tracer_module_path),
        str(project_root / ".skylos_unused_fixtures.json"),
        str(fixtures_plugin_path),
        "1" if pytest_fixtures else "0",
    ]


def _coverage_execution_allowed(args) -> bool:
    return bool(getattr(args, "allow_coverage_execution", False))


def _run_pre_analysis_steps(args, project_root, console):
    pytest_fixtures_ok = None
    trace_file_for_analysis = None
    quiet_output = _is_main_machine_output(args)

    if args.coverage:
        if not _coverage_execution_allowed(args):
            if not quiet_output:
                console.print(
                    "[warn]Skipping --coverage test execution. "
                    "Re-run with --allow-coverage-execution only for trusted repositories.[/warn]"
                )
        else:
            if not quiet_output:
                console.print("[brand]Running tests with coverage...[/brand]")

            cmd = ["coverage", "run", "-m", "pytest", "-q"]
            env = os.environ.copy()

            if args.pytest_fixtures:
                env["SKYLOS_UNUSED_FIXTURES_OUT"] = str(
                    project_root / ".skylos_unused_fixtures.json"
                )
                cmd += ["-p", "skylos.plugins.pytest_unused_fixtures"]

            pytest_result = subprocess.run(
                cmd,
                cwd=project_root,
                capture_output=True,
                env=env,
            )

            if pytest_result.returncode != 0:
                if not quiet_output:
                    console.print("[warn]pytest failed, trying unittest...[/warn]")
                subprocess.run(
                    ["coverage", "run", "-m", "unittest", "discover"],
                    cwd=project_root,
                    capture_output=True,
                )

            if not quiet_output:
                console.print("[good]Coverage data collected[/good]")

    if args.trace:
        if not quiet_output:
            console.print("[brand]Running tests with call tracing...[/brand]")

        trace_file = project_root / ".skylos_trace"
        trace_cache_enabled = _trace_cache_requested(args)
        trace_cache_key = None
        trace_cache_fingerprint = None
        trace_cache_hit = False

        if trace_cache_enabled:
            trace_cache_key, trace_cache_fingerprint = build_trace_cache_key(
                project_root,
                args.path,
                pytest_args=["-q"],
                pytest_fixtures=bool(args.pytest_fixtures),
                return_fingerprint=True,
            )
            if not getattr(args, "refresh_cache", False):
                cached_entry = load_trace_cache(project_root, trace_cache_key)
                if cached_entry is not None:
                    write_trace_payload(trace_file, cached_entry["trace"])
                    trace_file_for_analysis = trace_file
                    trace_cache_hit = True
                    if not quiet_output:
                        console.print(
                            "[brand]Trace cache hit:[/brand] reusing cached pytest call trace."
                        )

        if not trace_cache_hit:
            try:
                trace_file.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass

            trace_result = subprocess.run(
                _trace_subprocess_command(
                    project_root,
                    trace_file,
                    pytest_fixtures=bool(args.pytest_fixtures),
                ),
                cwd=project_root,
                capture_output=True,
                text=True,
                encoding="locale",
                errors="replace",
            )

            trace_payload = read_trace_payload(trace_file)
            if trace_payload is not None:
                trace_file_for_analysis = trace_file
            else:
                trace_file_for_analysis = False

            if trace_result.returncode != 0 and not quiet_output:
                if trace_payload is not None:
                    console.print(
                        "[warn]Tests had failures, but trace data was collected.[/warn]"
                    )
                else:
                    console.print(
                        "[warn]Trace run failed; continuing without trace.[/warn]"
                    )
                    if trace_result.stderr:
                        console.print(trace_result.stderr)
            elif trace_payload is None and not quiet_output:
                console.print(
                    "[warn]Trace run completed but no usable trace was produced.[/warn]"
                )
            elif not quiet_output:
                console.print("[good]Trace data collected[/good]")

            if (
                trace_cache_enabled
                and trace_cache_key is not None
                and trace_payload is not None
                and trace_result.returncode == 0
            ):
                save_trace_cache(
                    project_root,
                    trace_cache_key,
                    trace_payload,
                    pytest_returncode=trace_result.returncode,
                    fingerprint_summary=trace_cache_fingerprint,
                )

    if args.pytest_fixtures and (not args.coverage) and (not args.trace):
        if not quiet_output:
            console.print(
                "[brand]Running tests to detect unused pytest fixtures...[/brand]"
            )

        env = os.environ.copy()
        env["SKYLOS_UNUSED_FIXTURES_OUT"] = str(
            project_root / ".skylos_unused_fixtures.json"
        )

        pytest_targets = []
        if len(args.path) == 1:
            path = pathlib.Path(args.path[0]).resolve()
            if path.is_file():
                pytest_targets = [str(path)]

        fixture_result = subprocess.run(
            [
                "pytest",
                "-q",
                *pytest_targets,
                "-p",
                "skylos.plugins.pytest_unused_fixtures",
            ],
            cwd=project_root,
            capture_output=True,
            text=True,
            encoding="locale",
            errors="replace",
            env=env,
        )

        pytest_fixtures_ok = fixture_result.returncode == 0

        if not quiet_output:
            if pytest_fixtures_ok:
                console.print("[good]Unused fixture report collected[/good]")
            else:
                console.print(
                    "[warn]pytest had failures; unused fixture report may be partial[/warn]"
                )

    # Rendering must never decide which checks execute. Keep a bounded receipt
    # when Cloud rules cannot be loaded, rather than treating an outage as an
    # authoritative empty ruleset.
    custom_rules_data = None
    try:
        from skylos.cloud.sync import load_custom_rules
        from skylos.commands.project_context import command_project_context

        with command_project_context(project_root):
            loaded_rules = load_custom_rules()
        custom_rules_data = loaded_rules.get("rules") or []
        custom_rules_coverage = {
            key: value for key, value in loaded_rules.items() if key != "rules"
        }
        custom_rules_coverage["rule_count"] = sum(
            bool(rule.get("enabled", True)) for rule in custom_rules_data
        )
        if custom_rules_coverage.get("status") == "complete" and any(
            rule.get("enabled", True) and rule.get("rule_type") != "yaml"
            for rule in custom_rules_data
        ):
            custom_rules_coverage.update(
                status="unsupported", reason="unsupported_custom_rule_type"
            )
        if custom_rules_data and not quiet_output:
            console.print(
                f"[brand]Loaded {len(custom_rules_data)} configured custom rules[/brand]"
            )
    except Exception as error:
        custom_rules_coverage = {
            "status": "unavailable", "rule_count": 0,
            "reason": "rule_loader_error", "error_type": type(error).__name__,
        }

    changed_files = None
    if getattr(args, "diff", None) and not getattr(args, "diff_base", None):
        signal_base = args.diff
        if signal_base == "auto":
            signal_base = auto_diff_base_ref()
        if signal_base:
            os.environ["SKYLOS_DIFF_BASE"] = signal_base
    if getattr(args, "diff_base", None):
        try:
            from skylos.core.file_discovery import find_git_root

            diff_root = find_git_root(project_root) or project_root
            os.environ["SKYLOS_DIFF_BASE"] = args.diff_base
            # Compare the merge base with the working tree so committed,
            # staged and unstaged edits all count, plus untracked files.
            merge_base_result = subprocess.run(
                read_only_git_command(["merge-base", args.diff_base, "HEAD"]),
                cwd=diff_root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=read_only_git_environment(),
            )
            merge_base = (
                merge_base_result.stdout.strip()
                if merge_base_result.returncode == 0
                else ""
            )
            if merge_base:
                # A worktree diff runs the repository's clean filters: route it
                # through the filter-neutralizing builder, or refuse.
                diff_cmd = worktree_safe_git_command(
                    ["diff", "--name-only", "--no-relative", "-z", merge_base],
                    diff_root,
                )
                if diff_cmd is None:
                    _exit_diff_unavailable(
                        args,
                        "the repository configures Git content filters that "
                        "could not be inspected safely",
                    )
                diff_result = subprocess.run(
                    diff_cmd,
                    cwd=diff_root,
                    capture_output=True,
                    env=read_only_git_environment(),
                )
            else:
                diff_result = merge_base_result
            if merge_base and diff_result.returncode == 0:
                from skylos.cicd.review import get_untracked_files

                changed_files = set()
                for line in os.fsdecode(diff_result.stdout).split("\0"):
                    if line:
                        changed_files.add(str(diff_root / line))
                for line in get_untracked_files(diff_root):
                    changed_files.add(str(diff_root / line))
                if not quiet_output:
                    console.print(
                        f"[brand]--diff-base:[/brand] {len(changed_files)} changed files "
                        f"(full scan on changed, defs/refs-only on rest)"
                    )
            else:
                _exit_diff_unavailable(
                    args,
                    "Git diff failed; check that the base ref exists in the "
                    "scanned repository",
                )
        except FileNotFoundError:
            _exit_diff_unavailable(args, "git is not installed")

    return SimpleNamespace(
        pytest_fixtures_ok=pytest_fixtures_ok,
        custom_rules_data=custom_rules_data,
        custom_rules_coverage=custom_rules_coverage,
        changed_files=changed_files,
        trace_file=trace_file_for_analysis,
        dependency_bump_diff_base=_dependency_bump_cli_diff_base(args),
    )


def _dependency_bump_cli_diff_base(args):
    # Do not change other detectors' existing --diff/--diff-base semantics.
    base = getattr(args, "diff_base", None) or getattr(args, "diff", None)
    if base == "auto":
        base = auto_diff_base_ref()
    return base


def _add_agent_model_arg(parser, *, default=DEFAULT_AGENT_MODEL):
    parser.add_argument("--model", default=default)


def _add_agent_output_arg(parser):
    parser.add_argument("--output", "-o", help="Output file")


def _add_agent_quiet_arg(parser):
    parser.add_argument("--quiet", "-q", action="store_true")


def _add_agent_provider_arg(parser):
    parser.add_argument(
        "--provider",
        choices=AGENT_PROVIDER_CHOICES,
        default=None,
        help=AGENT_PROVIDER_HELP,
    )


def _add_agent_base_url_arg(parser):
    parser.add_argument(
        "--base-url",
        default=None,
        help=AGENT_BASE_URL_HELP,
    )


PROMPT_TEMPLATE_KINDS = {"security", "quality", "security_audit", "review"}


def _add_agent_prompt_template_arg(parser):
    parser.add_argument(
        "--prompt-template",
        action="append",
        default=None,
        metavar="KIND=PATH",
        help=(
            "Trusted prompt template file to append. KIND must be one of "
            "security, quality, security_audit, or review. Repeatable."
        ),
    )


def _add_agent_security_quick_args(parser):
    parser.add_argument(
        "path", nargs="?", default=".", help="File or directory to analyze"
    )
    _add_agent_model_arg(parser)
    parser.add_argument(
        "--format", choices=["table", "tree", "json", "sarif"], default="table"
    )
    _add_agent_output_arg(parser)
    _add_agent_quiet_arg(parser)
    _add_agent_provider_arg(parser)
    _add_agent_base_url_arg(parser)
    _add_agent_prompt_template_arg(parser)
    parser.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Interactive file selection",
    )


def _add_agent_security_deep_args(parser):
    parser.add_argument("path", nargs="?", default=".")
    _add_agent_model_arg(parser)
    _add_agent_provider_arg(parser)
    _add_agent_base_url_arg(parser)
    _add_agent_prompt_template_arg(parser)
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help=(
            "Stage 1 only: update static threat-model/candidate state without LLM calls"
        ),
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume pending Deep Mode processing work",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force Deep Mode reprocessing for already analyzed files",
    )
    parser.add_argument(
        "--changed",
        action="store_true",
        help="Restrict Deep Mode security work to git-changed files",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Base ref for changed-file scans",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit Deep Mode agent processing; scan-only records all candidates",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit 1 when Deep Mode work at or above this severity remains",
    )
    parser.add_argument(
        "--revalidate",
        action="store_true",
        help="Stage 2 validation: revalidate stored Deep Mode findings",
    )
    parser.add_argument(
        "--challenge",
        action="store_true",
        help="Challenge prior uncertain Deep Mode revalidation verdicts",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "sarif", "md", "markdown", "md-dir"],
        default="table",
    )
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default=None,
        help="Filter Deep Mode export entries to this severity or higher",
    )
    parser.add_argument(
        "--verdict",
        action="append",
        choices=[
            "true_positive",
            "false_positive",
            "fixed",
            "uncertain",
            "pending",
            "not_analyzed",
            "error",
            "skipped",
            "deleted",
        ],
        help="Filter Deep Mode export entries by verdict/status",
    )
    parser.add_argument(
        "--include-deleted",
        action="store_true",
        help="Include deleted Deep Mode audit records in exports",
    )
    parser.add_argument("--out", "--output", "-o", dest="output")
    _add_agent_quiet_arg(parser)


def _security_deep_workflow_payload(
    *,
    mode: str,
    summary,
    process_summary=None,
    revalidation_summary=None,
):
    discovery_status = "queued"
    discovery_detail = "Static candidates were recorded for later agent processing."
    if process_summary is not None:
        discovery_status = "completed" if process_summary.complete else "incomplete"
        discovery_detail = (
            f"Processed {process_summary.processed_files} file(s), "
            f"added {process_summary.findings_added} finding(s)."
        )
    elif revalidation_summary is not None:
        discovery_status = (
            "completed" if revalidation_summary.complete else "incomplete"
        )
        discovery_detail = (
            f"Revalidated {revalidation_summary.revalidated_findings} finding(s), "
            f"challenged {revalidation_summary.challenged_findings}."
        )

    remediation_status = "handoff"
    remediation_detail = (
        "Validated findings are kept in Deep Mode state/export formats; patch "
        "application remains explicit through `skylos agent remediate`."
    )
    if process_summary is None and revalidation_summary is None:
        remediation_status = "pending" if summary.candidate_count else "not_needed"
        remediation_detail = (
            "Run `skylos agent security-deep` without `--scan-only` or run "
            "`--revalidate` before remediation."
        )
    if summary.candidate_count == 0 and process_summary is None:
        remediation_status = "not_needed"
        remediation_detail = "No Deep Mode security candidates were found."

    return {
        "name": "security-deep",
        "compatibility": (
            "Equivalent to `skylos agent audit --deep` with clearer workflow naming."
        ),
        "mode": mode,
        "stages": [
            {
                "number": 1,
                "name": "threat_model_context",
                "status": "completed",
                "detail": (
                    f"Scanned {summary.files_scanned} file(s), recorded "
                    f"{summary.candidate_count} security candidate(s), and "
                    "updated persisted Deep Mode project context."
                ),
            },
            {
                "number": 2,
                "name": "discovery_validation",
                "status": discovery_status,
                "detail": discovery_detail,
            },
            {
                "number": 3,
                "name": "remediation_handoff",
                "status": remediation_status,
                "detail": remediation_detail,
            },
        ],
    }


def _print_security_deep_workflow(console, workflow):
    console.print("[brand]Security Deep stages:[/brand]")
    for stage in workflow.get("stages", []):
        console.print(f"  Stage {stage['number']}: {stage['name']} ({stage['status']})")


def _explicit_prompt_templates_from_args(agent_args, console):
    values = list(getattr(agent_args, "prompt_template", None) or [])
    if not values:
        return None, None

    templates = {}
    for raw_value in values:
        if "=" not in raw_value:
            console.print(
                "[bad]--prompt-template must use KIND=PATH, for example "
                "security_audit=/trusted/templates/audit.md[/bad]"
            )
            sys.exit(2)

        kind, raw_path = raw_value.split("=", 1)
        kind = kind.strip()
        raw_path = raw_path.strip()
        if kind not in PROMPT_TEMPLATE_KINDS:
            valid = ", ".join(sorted(PROMPT_TEMPLATE_KINDS))
            console.print(
                f"[bad]Unknown prompt template kind '{kind}'. Valid: {valid}[/bad]"
            )
            sys.exit(2)
        if not raw_path:
            console.print("[bad]--prompt-template path must not be empty[/bad]")
            sys.exit(2)

        path = pathlib.Path(raw_path).expanduser()
        if not path.is_absolute():
            path = pathlib.Path.cwd() / path
        if path.is_symlink():
            console.print(
                f"[bad]Prompt template must not be a symlink: {raw_path}[/bad]"
            )
            sys.exit(2)
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            console.print(
                f"[bad]Prompt template not found: {_escape_markup(str(raw_path))}[/bad]"
            )
            sys.exit(2)
        if not resolved.is_file():
            console.print(
                "[bad]Prompt template is not a file: "
                f"{_escape_markup(str(raw_path))}[/bad]"
            )
            sys.exit(2)

        templates[kind] = str(resolved)

    return templates, pathlib.Path("/")


def _build_agent_parser():
    agent_parser = argparse.ArgumentParser(prog="skylos agent")
    agent_sub = agent_parser.add_subparsers(dest="agent_cmd", required=True)

    p_scan = agent_sub.add_parser("scan", help="Hybrid analysis (static + LLM)")
    p_scan.add_argument(
        "path", nargs="?", default=".", help="File or directory to analyze"
    )
    _add_agent_model_arg(p_scan)
    p_scan.add_argument(
        "--format", choices=["table", "tree", "json", "sarif"], default="table"
    )
    _add_agent_output_arg(p_scan)
    p_scan.add_argument(
        "--min-confidence", choices=["high", "medium", "low"], default="low"
    )
    p_scan.add_argument(
        "--llm-only", action="store_true", help="Skip static, run LLM only"
    )
    _add_agent_quiet_arg(p_scan)
    _add_agent_provider_arg(p_scan)
    _add_agent_base_url_arg(p_scan)
    _add_agent_prompt_template_arg(p_scan)
    p_scan.add_argument(
        "--upload",
        action="store_true",
        help=(
            "Upload findings and this run's summary (counts, model, provider, "
            "duration, commit, branch, actor) to Skylos Cloud. Off by default"
        ),
    )
    p_scan.add_argument(
        "--force",
        action="store_true",
        help="Force upload even if quality gate fails",
    )
    p_scan.add_argument(
        "--strict",
        action="store_true",
        help="Exit with error code if findings are reported",
    )
    p_scan.add_argument(
        "--verification-mode",
        choices=["judge_all", "production"],
        default="production",
        help="Dead-code verifier mode when --verify-dead-code is enabled",
    )
    p_scan.add_argument(
        "--verify-dead-code",
        action="store_true",
        help="Run the slower LLM dead-code verification pass before showing final results",
    )
    jev_scan_mode = p_scan.add_mutually_exclusive_group()
    jev_scan_mode.add_argument(
        "--dead-code-review",
        choices=["llm", "jev", "jev-llm"],
        default="llm",
        help=(
            "Dead-code review mode with --verify-dead-code: llm (default) "
            "or jev-llm; Jev-only review is available via agent verify"
        ),
    )
    jev_scan_mode.add_argument(
        "--jev-precheck",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    jev_scan_mode.add_argument(
        "--jev-judge",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    p_scan.add_argument(
        "--with-fixes",
        action="store_true",
        help="Generate fix suggestions for findings (slower)",
    )
    p_scan.add_argument(
        "--no-fixes",
        action="store_true",
        help="Disable fix suggestions (compatibility alias; fixes are off by default)",
    )
    p_scan.add_argument(
        "--changed",
        action="store_true",
        help="Analyze only git-changed files",
    )
    p_scan.add_argument(
        "--security",
        action="store_true",
        help="Security-only LLM audit mode",
    )
    p_scan.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Interactive file selection (with --security)",
    )

    p_audit = agent_sub.add_parser(
        "audit",
        help="Deep security audit state and candidate workflow",
    )
    p_audit.add_argument("path", nargs="?", default=".")
    _add_agent_model_arg(p_audit)
    _add_agent_provider_arg(p_audit)
    _add_agent_base_url_arg(p_audit)
    _add_agent_prompt_template_arg(p_audit)
    p_audit.add_argument(
        "--deep",
        action="store_true",
        help="Enable the explicit Deep Mode audit workflow",
    )
    p_audit.add_argument(
        "--scan-only",
        action="store_true",
        help="Create/update static audit candidates without LLM calls",
    )
    p_audit.add_argument(
        "--resume",
        action="store_true",
        help="Resume pending Deep Mode processing work",
    )
    p_audit.add_argument(
        "--force",
        action="store_true",
        help="Force Deep Mode reprocessing for already analyzed files",
    )
    p_audit.add_argument(
        "--changed",
        action="store_true",
        help="Restrict Deep Mode audit work to git-changed files",
    )
    p_audit.add_argument(
        "--base",
        default=None,
        help="Base ref for changed-file scans",
    )
    p_audit.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit Deep Mode agent processing; scan-only records all candidates",
    )
    p_audit.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit 1 when Deep Mode work at or above this severity remains",
    )
    p_audit.add_argument(
        "--revalidate",
        action="store_true",
        help="Persistently revalidate stored Deep Mode findings",
    )
    p_audit.add_argument(
        "--challenge",
        action="store_true",
        help="Challenge prior uncertain Deep Mode revalidation verdicts",
    )
    p_audit.add_argument(
        "--format",
        choices=["table", "json", "sarif", "md", "markdown", "md-dir"],
        default="table",
    )
    p_audit.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default=None,
        help="Filter Deep Mode export entries to this severity or higher",
    )
    p_audit.add_argument(
        "--verdict",
        action="append",
        choices=[
            "true_positive",
            "false_positive",
            "fixed",
            "uncertain",
            "pending",
            "not_analyzed",
            "error",
            "skipped",
            "deleted",
        ],
        help="Filter Deep Mode export entries by verdict/status",
    )
    p_audit.add_argument(
        "--include-deleted",
        action="store_true",
        help="Include deleted Deep Mode audit records in exports",
    )
    p_audit.add_argument("--out", "--output", "-o", dest="output")
    _add_agent_quiet_arg(p_audit)

    p_security_quick = agent_sub.add_parser(
        "security-quick",
        help="Quick one-shot LLM security audit (alias for scan --security)",
    )
    _add_agent_security_quick_args(p_security_quick)

    p_security_deep = agent_sub.add_parser(
        "security-deep",
        help=(
            "Three-stage security workflow: threat model/context, "
            "discovery/validation, and remediation handoff"
        ),
    )
    _add_agent_security_deep_args(p_security_deep)

    p_remediate = agent_sub.add_parser(
        "remediate",
        help="Scan, fix, optionally test, and create PR for security/quality issues",
    )
    p_remediate.add_argument("path", nargs="?", default=".")
    _add_agent_model_arg(p_remediate)
    p_remediate.add_argument(
        "--max-fixes",
        type=int,
        default=10,
        help="Maximum number of findings to fix (default: 10)",
    )
    p_remediate.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be fixed without applying changes",
    )
    p_remediate.add_argument(
        "--auto-pr",
        action="store_true",
        help="Automatically create a PR with fixes",
    )
    p_remediate.add_argument(
        "--branch-prefix", default="skylos/fix", help="Git branch prefix"
    )
    p_remediate.add_argument(
        "--test-cmd",
        default=None,
        help="Trusted custom test command to run without a shell",
    )
    p_remediate.add_argument(
        "--auto-test",
        action="store_true",
        help="Opt in to auto-detected project tests after applying fixes",
    )
    p_remediate.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Only fix findings at or above this severity",
    )
    p_remediate.add_argument(
        "--standards",
        nargs="?",
        const="__builtin__",
        default=None,
        help="Enable LLM-guided cleanup mode (optional: path to custom standards .md file)",
    )
    p_remediate.add_argument(
        "--upload",
        action="store_true",
        help=(
            "Send this run's summary (counts, model, provider, duration, "
            "commit, branch, actor) to Skylos Cloud. Off by default"
        ),
    )
    _add_agent_quiet_arg(p_remediate)
    _add_agent_provider_arg(p_remediate)
    _add_agent_base_url_arg(p_remediate)

    from skylos.commands.agent_verify_cmd import add_agent_verify_parser

    add_agent_verify_parser(
        agent_sub,
        add_model_arg=_add_agent_model_arg,
        add_output_arg=_add_agent_output_arg,
        add_quiet_arg=_add_agent_quiet_arg,
        add_provider_arg=_add_agent_provider_arg,
        add_base_url_arg=_add_agent_base_url_arg,
    )

    from skylos.commands.agent_replay_cmd import add_agent_replay_parser

    add_agent_replay_parser(agent_sub)

    from skylos.commands.agent_recap_cmd import add_agent_recap_parser

    add_agent_recap_parser(agent_sub)

    from skylos.commands.install_hooks_cmd import add_install_hooks_parser

    add_install_hooks_parser(agent_sub)

    from skylos.commands.agent_harden_cmd import add_agent_harden_parser

    add_agent_harden_parser(agent_sub)

    from skylos.commands.install_standards_cmd import add_install_standards_parser

    add_install_standards_parser(agent_sub)

    p_check_standards = agent_sub.add_parser(
        "check-standards",
        help="Check selected project coding standards with Skylos",
    )
    p_check_standards.add_argument(
        "path", nargs="?", default=".", help="Project directory (default: .)"
    )
    p_check_standards.add_argument("--format", choices=["text", "json"], default="text")

    from skylos.commands.warm_cache_cmd import add_warm_cache_parser

    add_warm_cache_parser(agent_sub)

    from skylos.commands.agent_test_cmd import add_agent_test_parsers

    add_agent_test_parsers(agent_sub)

    p_watch = agent_sub.add_parser(
        "watch",
        help="Continuously maintain active-agent state for a repository",
    )
    p_watch.add_argument("path", nargs="?", default=".")
    p_watch.add_argument("--interval", type=float, default=5.0)
    p_watch.add_argument(
        "--cycles",
        type=int,
        default=0,
        help="Number of refresh cycles to run (0 means keep watching)",
    )
    p_watch.add_argument("--once", action="store_true")
    p_watch.add_argument("--conf", type=int, default=80)
    p_watch.add_argument("--no-baseline", action="store_true")
    p_watch.add_argument("--state-file", default=None)
    p_watch.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )
    p_watch.add_argument("--limit", type=int, default=10)
    p_watch.add_argument(
        "--learn", action="store_true", help="Enable triage pattern learning"
    )

    p_precommit = agent_sub.add_parser(
        "pre-commit",
        help="Staged local hook: security, secrets, and quality for staged source/config files",
    )
    p_precommit.add_argument("path", nargs="?", default=".")
    p_precommit.add_argument("--conf", type=int, default=80)
    p_precommit.add_argument("--state-file", default=None, help=argparse.SUPPRESS)
    p_precommit.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )

    p_triage = agent_sub.add_parser(
        "triage",
        help="Manage finding triage (suggest, dismiss, snooze, restore)",
    )
    triage_sub = p_triage.add_subparsers(dest="triage_cmd", required=True)

    t_suggest = triage_sub.add_parser(
        "suggest",
        help="Show auto-triage candidates based on learned patterns",
    )
    t_suggest.add_argument("path", nargs="?", default=".")
    t_suggest.add_argument("--state-file", default=None)
    t_suggest.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )

    t_dismiss = triage_sub.add_parser(
        "dismiss",
        help="Dismiss a ranked action",
    )
    t_dismiss.add_argument("path", nargs="?", default=".")
    t_dismiss.add_argument("action_id")
    t_dismiss.add_argument("--state-file", default=None)
    t_dismiss.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )
    t_dismiss.add_argument("--limit", type=int, default=10)

    t_snooze = triage_sub.add_parser(
        "snooze",
        help="Temporarily snooze a ranked action",
    )
    t_snooze.add_argument("path", nargs="?", default=".")
    t_snooze.add_argument("action_id")
    t_snooze.add_argument("--hours", type=float, default=24.0)
    t_snooze.add_argument("--state-file", default=None)
    t_snooze.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )
    t_snooze.add_argument("--limit", type=int, default=10)

    t_restore = triage_sub.add_parser(
        "restore",
        help="Restore a dismissed or snoozed action",
    )
    t_restore.add_argument("path", nargs="?", default=".")
    t_restore.add_argument("action_id")
    t_restore.add_argument("--state-file", default=None)
    t_restore.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )
    t_restore.add_argument("--limit", type=int, default=10)

    p_status = agent_sub.add_parser(
        "status",
        help="Show the latest active-agent summary",
    )
    p_status.add_argument("path", nargs="?", default=".")
    p_status.add_argument("--state-file", default=None)
    p_status.add_argument("--refresh", action="store_true")
    p_status.add_argument("--conf", type=int, default=80)
    p_status.add_argument("--no-baseline", action="store_true")
    p_status.add_argument(
        "--format",
        choices=["table", "json", "feed"],
        default="table",
    )
    p_status.add_argument("--limit", type=int, default=10)

    p_serve = agent_sub.add_parser(
        "serve",
        help="Run a local cross-platform HTTP API for the active-agent state",
    )
    p_serve.add_argument("path", nargs="?", default=".")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=5089)
    p_serve.add_argument("--token", default=None)
    p_serve.add_argument("--state-file", default=None)
    p_serve.add_argument("--conf", type=int, default=80)
    p_serve.add_argument("--no-baseline", action="store_true")
    p_serve.add_argument("--limit", type=int, default=10)
    p_serve.add_argument("--refresh-on-start", action="store_true")
    p_serve.add_argument(
        "--allowed-origin",
        dest="allowed_origins",
        action="append",
        default=None,
        help="Trusted browser origin for the agent API CORS allow-list. Repeatable.",
    )

    _hide_agent_subcommands(agent_sub)
    return agent_parser


# Still run for anyone who uses them, but left out of `skylos agent --help`
# and `skylos commands`. security-quick is `agent scan --security`; the VS Code
# extension runs status and triage, and suggests watch.
HIDDEN_AGENT_COMMANDS = frozenset(
    {"security-quick", "watch", "status", "serve", "triage"}
)


def _hide_agent_subcommands(agent_sub) -> None:
    agent_sub._choices_actions = [
        action
        for action in agent_sub._choices_actions
        if action.dest not in HIDDEN_AGENT_COMMANDS
    ]
    # Without a metavar, usage would list every choice, hidden ones included.
    agent_sub.metavar = "COMMAND"


def _configure_agent_dead_code_review(
    agent_args, cmd: str, console: Console
) -> int | None:
    """Normalize review flags and reject modes that cannot run safely."""
    if cmd not in {"scan", "verify"}:
        return None

    mode = getattr(agent_args, "dead_code_review", "llm")
    if mode in {"jev", "jev-llm"}:
        agent_args.jev_judge = True
    agent_args.jev_only = mode == "jev"

    if cmd == "scan":
        if agent_args.jev_only:
            console.print(
                "[bad]Jev-only review is available with `skylos agent verify "
                "PATH --dead-code-review jev`. Agent scan has other LLM "
                "phases.[/bad]"
            )
            return 2
        if (
            getattr(agent_args, "jev_precheck", False)
            or getattr(agent_args, "jev_judge", False)
        ) and not getattr(agent_args, "verify_dead_code", False):
            console.print(
                "[bad]Jev dead-code review requires --verify-dead-code "
                "with `skylos agent scan`.[/bad]"
            )
            return 2

    uses_jev = getattr(agent_args, "jev_precheck", False) or getattr(
        agent_args, "jev_judge", False
    )
    if uses_jev and not os.environ.get("TYPESAFE_API_KEY", "").strip():
        console.print(
            "[bad]Jev review requires TYPESAFE_API_KEY. Get a key at "
            "https://console.typesafe.ai/ and set it in your environment "
            "(for example, `export TYPESAFE_API_KEY=...`). Do not put "
            "the key in a command argument or commit it.[/bad]"
        )
        return 1
    return None


def main() -> None:
    """
    Dispatch top-level skylos CLI command.

    Calls: skylos/cli_core/dispatch.py _dispatch_early_command;
        skylos/cli.py _build_agent_parser; skylos/cli.py _run_scan_command;
        skylos/cli.py _run_removed_run_command; skylos/cli.py run_pipeline.

    Called from: pyproject.toml skylos; skylos/cli.py __main__.
    """
    prepare_standard_streams()
    dispatch_result = _dispatch_early_command(sys.argv[1:])
    if dispatch_result is not None:
        sys.exit(dispatch_result)

    if len(sys.argv) > 1 and sys.argv[1] == "agent":
        agent_parser = _build_agent_parser()
        agent_args = agent_parser.parse_args(sys.argv[2:])
        console = Console()
        cmd = agent_args.agent_cmd
        if cmd == "security-quick":
            agent_args.security = True
            agent_args.agent_cmd = "scan"
            agent_args.security_workflow_alias = "security-quick"
            cmd = "scan"
        elif cmd == "security-deep":
            agent_args.deep = True
            agent_args.agent_cmd = "audit"
            agent_args.security_workflow_alias = "security-deep"
            cmd = "audit"

        review_error = _configure_agent_dead_code_review(agent_args, cmd, console)
        if review_error is not None:
            sys.exit(review_error)

        if cmd == "install-hooks":
            from skylos.commands.install_hooks_cmd import run_install_hooks_command

            sys.exit(run_install_hooks_command(agent_args))

        if cmd == "harden":
            from skylos.commands.agent_harden_cmd import run_agent_harden_command

            sys.exit(run_agent_harden_command(agent_args))

        if cmd == "install-standards":
            from skylos.commands.install_standards_cmd import (
                run_install_standards_command,
            )

            sys.exit(run_install_standards_command(agent_args))

        if cmd == "check-standards":
            from skylos.commands.check_standards_cmd import (
                run_check_standards_command,
            )

            sys.exit(
                run_check_standards_command(
                    agent_args.path, output_format=agent_args.format
                )
            )

        if cmd == "warm-cache":
            from skylos.commands.warm_cache_cmd import run_warm_cache_command

            sys.exit(run_warm_cache_command(agent_args))

        if cmd == "recap":
            from skylos.commands.agent_recap_cmd import run_agent_recap_command

            sys.exit(run_agent_recap_command(agent_args))

        if cmd == "replay":
            from skylos.commands.agent_replay_cmd import run_agent_replay_command

            sys.exit(run_agent_replay_command(agent_args, console))

        if cmd == "init":
            from skylos.commands.agent_test_cmd import run_agent_behavior_init

            sys.exit(run_agent_behavior_init(agent_args, console))

        if cmd == "test":
            from skylos.commands.agent_test_cmd import run_agent_behavior_test

            sys.exit(run_agent_behavior_test(agent_args, console))

        if cmd in {"watch", "pre-commit", "triage", "status", "serve"}:
            from skylos.agents.center import (
                clear_action_triage,
                command_center_payload,
                load_agent_state,
                normalize_findings,
                refresh_agent_state,
                render_status_table,
                update_action_triage,
                watch_project,
            )

            def _print_agent_table(state, limit):
                rendered = render_status_table(state, limit=limit)
                console.print(
                    f"[bold]{_escape_markup(str(rendered['headline']))}[/bold]"
                )
                if rendered["subtitle"]:
                    console.print(
                        f"[dim]{_escape_markup(str(rendered['subtitle']))}[/dim]"
                    )

                actions = rendered["actions"]
                if not actions:
                    console.print("[green]No ranked actions.[/green]")
                    return

                table = Table(title="Active Agent Queue", expand=True)
                table.add_column("#", style="dim", width=3)
                table.add_column("Severity", width=9)
                table.add_column("Category", width=10)
                table.add_column("Action")
                table.add_column("Location", style="dim", width=28)
                table.add_column("Reason", overflow="fold")

                for idx, action in enumerate(actions[:limit], 1):
                    table.add_row(
                        str(idx),
                        _escape_markup(str(action.get("severity", ""))),
                        _escape_markup(str(action.get("category", ""))),
                        _escape_markup(str(action.get("title", ""))),
                        _escape_markup(
                            f"{action.get('file', '?')}:{action.get('line', '?')}"
                        ),
                        _escape_markup(str(action.get("reason", ""))),
                    )
                console.print(table)

            def _resolve_state(refresh=False):
                state = (
                    None
                    if refresh
                    else load_agent_state(
                        agent_args.path,
                        state_file=getattr(agent_args, "state_file", None),
                    )
                )
                if state is None:
                    state, _ = refresh_agent_state(
                        agent_args.path,
                        conf=getattr(agent_args, "conf", 80),
                        use_baseline=not getattr(agent_args, "no_baseline", False),
                        state_file=getattr(agent_args, "state_file", None),
                        force=True,
                    )
                return state

            if cmd == "watch":
                state = watch_project(
                    agent_args.path,
                    interval=agent_args.interval,
                    cycles=None if agent_args.cycles == 0 else agent_args.cycles,
                    once=agent_args.once,
                    conf=agent_args.conf,
                    use_baseline=not agent_args.no_baseline,
                    state_file=agent_args.state_file,
                    enable_learning=agent_args.learn,
                )
                if agent_args.format == "json":
                    print(json.dumps(state, indent=2, default=str))
                else:
                    _print_agent_table(state, agent_args.limit)
                sys.exit(0)

            if cmd == "pre-commit":
                import subprocess as _sp
                from skylos.core.baseline import filter_new_findings, load_baseline

                source_exts = {
                    ".py",
                    ".go",
                    ".ts",
                    ".tsx",
                    ".js",
                    ".jsx",
                    ".mts",
                    ".cts",
                    ".mjs",
                    ".cjs",
                    ".java",
                    ".cpp",
                    ".cc",
                    ".cxx",
                    ".hpp",
                    ".hh",
                    ".hxx",
                    ".php",
                    ".module",
                    ".install",
                    ".inc",
                    ".theme",
                    ".profile",
                    ".engine",
                    ".rs",
                    ".dart",
                    ".kt",
                    ".kts",
                }
                config_exts = {
                    ".yaml",
                    ".yml",
                    ".json",
                    ".toml",
                    ".ini",
                    ".cfg",
                    ".conf",
                }

                def _is_config_candidate(path: Path) -> bool:
                    name = path.name.lower()
                    if name == ".env" or name.startswith(".env."):
                        return True
                    return path.suffix.lower() in config_exts

                project_root = find_project_root(agent_args.path)
                staged_command = worktree_safe_git_command(
                    ["diff", "--cached", "--name-only", "-z"], project_root
                )
                if staged_command is None:
                    console.print(
                        "[bad]Cannot list staged files: the repository "
                        "configures Git content filters that could not be "
                        "inspected safely[/bad]"
                    )
                    sys.exit(2)
                staged_result = _sp.run(
                    staged_command,
                    capture_output=True,
                cwd=project_root,
                    env=read_only_git_environment(),
                )
                if staged_result.returncode != 0:
                    console.print("[bad]Cannot list staged files: git diff failed[/bad]")
                    sys.exit(2)
                staged_candidates = [
                    path
                    for path in os.fsdecode(staged_result.stdout).split("\0")
                    if path
                ]
                if not staged_candidates:
                    console.print("[good]No staged files to analyze[/good]")
                    sys.exit(0)

                staged_source_files = []
                staged_config_files = []
                staged_contract_files = []
                staged_dependency_files = []
                staged_secret_only_files = {
                    "test": [],
                    "benchmark": [],
                    "example": [],
                }
                report_targets = set()
                skipped_staged_files = 0
                for relpath in staged_candidates:
                    relpath_obj = Path(relpath)
                    if _is_precommit_dependency_metadata(relpath_obj):
                        staged_dependency_files.append(relpath)
                        report_targets.add(str((project_root / relpath).resolve()))
                    if relpath_obj.suffix.lower() in source_exts:
                        kind = get_non_library_dir_kind(relpath_obj, project_root)
                        if kind in staged_secret_only_files:
                            staged_secret_only_files[kind].append(relpath)
                            report_targets.add(str((project_root / relpath).resolve()))
                            continue
                        staged_source_files.append(relpath)
                        abs_path = str((project_root / relpath).resolve())
                        report_targets.add(abs_path)
                        continue
                    if _is_config_candidate(relpath_obj):
                        staged_config_files.append(relpath)
                        if _is_precommit_contract_evidence(relpath_obj):
                            staged_contract_files.append(relpath)
                        abs_path = str((project_root / relpath).resolve())
                        report_targets.add(abs_path)
                        continue
                    if _is_precommit_contract_evidence(relpath_obj):
                        staged_config_files.append(relpath)
                        staged_contract_files.append(relpath)
                        abs_path = str((project_root / relpath).resolve())
                        report_targets.add(abs_path)
                        continue
                    if relpath in staged_dependency_files:
                        continue
                    skipped_staged_files += 1

                if not report_targets:
                    notes = []
                    if skipped_staged_files:
                        notes.append(
                            f"skipped {skipped_staged_files} unsupported staged file(s)"
                        )
                    if notes:
                        console.print(
                            "[good]No staged source or config files to analyze[/good] "
                            f"[dim]({' ; '.join(notes)})[/dim]"
                        )
                    else:
                        console.print(
                            "[good]No staged source or config files to analyze[/good]"
                        )
                    sys.exit(0)

                staged_changed_files = list(
                    dict.fromkeys(
                        staged_source_files
                        + staged_config_files
                        + staged_dependency_files
                        + [
                            relpath
                            for paths in staged_secret_only_files.values()
                            for relpath in paths
                        ]
                    )
                )
                changed_ranges = _get_cached_changed_line_ranges(
                    project_root,
                    staged_changed_files,
                )
                snapshot_dir = None
                analysis_root = project_root
                review_snapshot_exact = True
                analysis_targets = {
                    str((analysis_root / relpath).resolve())
                    for relpath in staged_changed_files
                }
                analysis_source_paths = [
                    str((project_root / relpath).resolve())
                    for relpath in staged_source_files
                ]
                analysis_scan_target: str | list[str] = analysis_source_paths
                snapshot_note = ""

                def _is_relevant_analysis_path(path: Path) -> bool:
                    return (
                        path.suffix.lower() in source_exts
                        or _is_config_candidate(path)
                        or _is_precommit_contract_evidence(path)
                        or _is_precommit_dependency_metadata(path)
                    )

                has_static_analysis_targets = bool(
                    staged_source_files or staged_contract_files
                )
                if staged_changed_files:
                    unstaged_relevant = _list_dirty_relevant_paths(
                        project_root, _is_relevant_analysis_path
                    )
                    if unstaged_relevant is None or unstaged_relevant:
                        snapshot_dir, snapshot_root = _create_precommit_snapshot(
                            project_root
                        )
                        if snapshot_root is not None:
                            analysis_root = snapshot_root
                            analysis_targets = {
                                str((analysis_root / relpath).resolve())
                                for relpath in staged_changed_files
                            }
                            analysis_source_paths = [
                                str((analysis_root / relpath).resolve())
                                for relpath in staged_source_files
                            ]
                            snapshot_note = (
                                " Using staged git snapshot for exact commit results."
                            )
                        else:
                            review_snapshot_exact = False
                            snapshot_note = " Exact staged snapshot unavailable; using working tree context."

                if staged_contract_files:
                    analysis_scan_target = str(analysis_root)
                else:
                    analysis_scan_target = analysis_source_paths

                project_config = load_config(analysis_root)
                exclude_folders = parse_exclude_folders(
                    use_defaults=True,
                    config_exclude_folders=project_config.get("exclude"),
                )
                baseline = load_baseline(project_root)
                analyzer_logger = logging.getLogger("Skylos")
                analyzer_logger_level = analyzer_logger.level
                from skylos.core.review_decisions import (
                    apply_trusted_review_decisions,
                    review_scan_requirements,
                )

                (
                    include_review_context,
                    include_review_proofs,
                ) = review_scan_requirements(project_root)

                try:
                    if agent_args.format != "json":
                        scope_parts = []
                        if staged_source_files:
                            scope_parts.append(f"{len(staged_source_files)} source")
                        if staged_config_files:
                            scope_parts.append(f"{len(staged_config_files)} config")
                        metadata_only_files = set(staged_dependency_files) - set(
                            staged_source_files + staged_config_files
                        )
                        if metadata_only_files:
                            scope_parts.append(
                                f"{len(metadata_only_files)} dependency metadata"
                            )
                        for kind in ("test", "benchmark", "example"):
                            paths = staged_secret_only_files[kind]
                            if paths:
                                scope_parts.append(f"{len(paths)} {kind}")
                        scope_desc = " and ".join(scope_parts)
                        skipped_note = (
                            f" Skipped {skipped_staged_files} unsupported staged file(s)."
                            if skipped_staged_files
                            else ""
                        )
                        secret_only_kinds = [
                            kind
                            for kind in ("test", "benchmark", "example")
                            if staged_secret_only_files[kind]
                        ]
                        staged_test_note = (
                            " Staged "
                            f"{_join_phrase(secret_only_kinds)} files are secrets-only in local commit checks."
                            if secret_only_kinds
                            else ""
                        )
                        baseline_note = (
                            " Baseline filtering is active." if baseline else ""
                        )
                        mode_note = (
                            " Running secrets check only."
                            if not has_static_analysis_targets
                            and not staged_dependency_files
                            else ""
                        )
                        scope_note = (
                            "Checks security, secrets, and high-signal quality regressions on production source/config."
                            if has_static_analysis_targets
                            else "Checks secrets and dependency-version advisories."
                            if staged_dependency_files
                            else "Checks secrets only."
                        )
                        console.print(
                            "[brand]Commit check:[/brand] "
                            f"reviewing {scope_desc} staged file(s). "
                            f"{scope_note}"
                            f"{mode_note}"
                            f"{snapshot_note}"
                            f"{staged_test_note}"
                            f"{skipped_note}"
                            f"{baseline_note}"
                        )

                    staged_secret_only_secrets = _scan_staged_secret_files(
                        project_root,
                        [
                            relpath
                            for paths in staged_secret_only_files.values()
                            for relpath in paths
                        ],
                        ignore_tests=False,
                    )

                    if not has_static_analysis_targets:
                        secrets = _scan_staged_secret_files(
                            project_root,
                            staged_config_files,
                            ignore_tests=True,
                        )
                        secrets.extend(staged_secret_only_secrets)
                        result = {
                            "unused_functions": [],
                            "unused_imports": [],
                            "unused_classes": [],
                            "unused_variables": [],
                            "unused_parameters": [],
                            "unused_files": [],
                            "danger": [],
                            "quality": [],
                            "ai_defects": [],
                            "secrets": secrets,
                            "custom_rules": [],
                        }
                    else:
                        progress_state = {"last": 0}

                        def _update_precommit_progress(current, total, file):
                            if agent_args.format == "json":
                                return
                            step = max(total // 10, 1)
                            should_print = (
                                total <= 20
                                or current == 1
                                or current == total
                                or current - progress_state["last"] >= step
                            )
                            if not should_print:
                                return
                            progress_state["last"] = current
                            console.print(
                                "[muted]Commit check progress:[/muted] "
                                f"[{current}/{total}] {file.name}"
                            )

                        analyzer_logger.setLevel(logging.WARNING)
                        analysis_options = {
                            "conf": agent_args.conf,
                            "enable_secrets": True,
                            "enable_danger": True,
                            "enable_quality": True,
                            "enable_ai_defects": True,
                            "exclude_folders": list(exclude_folders),
                            "config_exclude_folders": sorted(
                                parse_config_exclude_folders(
                                    config_exclude_folders=project_config.get("exclude")
                                )
                            ),
                            "changed_files": analysis_targets,
                            "grep_verify": False,
                            "progress_callback": _update_precommit_progress,
                        }
                        analysis_options["all_advice"] = bool(
                            getattr(agent_args, "all_advice", False)
                            or getattr(agent_args, "select", None)
                        )
                        if include_review_proofs:
                            analysis_options["include_review_proofs"] = True
                        if include_review_context:
                            analysis_options["include_review_context"] = True
                        raw_result = run_analyze(
                            analysis_scan_target,
                            **analysis_options,
                        )
                        result = (
                            json.loads(raw_result)
                            if isinstance(raw_result, str)
                            else raw_result
                        )
                        if staged_secret_only_secrets:
                            result["secrets"] = list(result.get("secrets") or [])
                            result["secrets"].extend(staged_secret_only_secrets)
                    _replace_precommit_dependency_bumps(
                        result,
                        project_root,
                        staged_dependency_files,
                        list(exclude_folders),
                        project_config,
                    )
                    if include_review_context and (
                        not has_static_analysis_targets or not review_snapshot_exact
                    ):
                        _attach_precommit_manual_review_context(
                            result,
                            analysis_root=analysis_root,
                            analysis_targets=analysis_targets,
                            project_config=project_config,
                            threshold=agent_args.conf,
                            exclude_folders=list(exclude_folders),
                            staged_dependency_files=staged_dependency_files,
                            snapshot_exact=review_snapshot_exact,
                        )
                    # Static analysis already points at ``analysis_root``. The
                    # staged-only secret and dependency passes point at the
                    # worktree, so normalize those paths to the same source
                    # snapshot before creating review identities.
                    result = _remap_precommit_result_files(
                        result,
                        project_root,
                        analysis_root,
                    )
                    result = apply_trusted_review_decisions(
                        result,
                        project_root,
                        analysis_root=analysis_root,
                    )
                    result = _remap_precommit_result_files(
                        result,
                        analysis_root,
                        project_root,
                    )
                finally:
                    analyzer_logger.setLevel(analyzer_logger_level)
                    if snapshot_dir is not None:
                        snapshot_dir.cleanup()

                if baseline is not None:
                    result = filter_new_findings(
                        result,
                        baseline,
                        dependency_disabled_reason="precommit_requires_full_dependencies",
                    )

                for category in [
                    "unused_functions",
                    "unused_imports",
                    "unused_classes",
                    "unused_variables",
                    "unused_parameters",
                    "unused_files",
                    "danger",
                    "reliability",
                    "quality",
                    "ai_defects",
                    "secrets",
                    "custom_rules",
                ]:
                    items = result.get(category, [])
                    if items:
                        result[category] = [
                            item
                            for item in items
                            if _precommit_finding_targets_report_file(
                                item, project_root, report_targets
                            )
                        ]

                staged_findings = normalize_findings(
                    result,
                    project_root,
                    changed_files=staged_changed_files,
                    include_dead_code=False,
                )
                staged_findings = [
                    finding
                    for finding in staged_findings
                    if str(finding.get("category", "")).lower() != "debt"
                ]
                staged_findings = _filter_precommit_findings_to_changed_lines(
                    staged_findings, changed_ranges
                )
                staged_findings, suppressed_local_findings = (
                    _apply_precommit_gate_policy(staged_findings)
                )
                if staged_findings:
                    if agent_args.format == "json":
                        print(json.dumps(staged_findings, indent=2, default=str))
                    else:
                        category_counts = {
                            "security": 0,
                            "reliability": 0,
                            "secrets": 0,
                            "quality": 0,
                            "ai_defects": 0,
                        }
                        for finding in staged_findings:
                            category = str(finding.get("category", "")).lower()
                            if category in category_counts:
                                category_counts[category] += 1
                        count_bits = [
                            f"{count} {'AI defect' if name == 'ai_defects' else name}"
                            for name, count in category_counts.items()
                            if count
                        ]
                        count_suffix = (
                            f" ({', '.join(count_bits)})" if count_bits else ""
                        )
                        console.print(
                            f"[warn]{len(staged_findings)} issue(s) found in staged files{count_suffix}:[/warn]"
                        )
                        for f in staged_findings[:20]:
                            sev = f.get("severity", "INFO")
                            console.print(
                                f"  [{sev.lower()}]{sev}[/{sev.lower()}] {f['file']}:{f['line']} {f['message']}"
                            )
                        console.print(
                            "[dim]Scope: staged files only. Full repo and diff-aware enforcement run in CI.[/dim]"
                        )
                        console.print(
                            "[dim]Next: fix the issues below and commit again. "
                            "Use `skylos .` for a full local scan when needed.[/dim]"
                        )
                        console.print(
                            "[dim]Note: this hook blocked the commit before Git created a new commit. "
                            "If you push now, GitHub will still show this branch as identical to main.[/dim]"
                        )
                    sys.exit(1)
                if suppressed_local_findings and agent_args.format != "json":
                    console.print(
                        "[dim]Local pre-commit suppressed "
                        f"{suppressed_local_findings} non-blocking quality finding(s) or "
                        "security review(s). See the full scan for details.[/dim]"
                    )
                console.print(
                    "[good]No staged security, reliability, secrets, quality, or AI-defect issues[/good]"
                )
                sys.exit(0)

            if cmd == "triage":
                tcmd = agent_args.triage_cmd

                if tcmd == "suggest":
                    from skylos.agents.triage_learner import TriageLearner

                    project_root = find_project_root(agent_args.path)
                    learner = TriageLearner()
                    learner.load(str(project_root))

                    state = load_agent_state(
                        project_root, state_file=agent_args.state_file
                    )
                    if not state:
                        console.print(
                            "[dim]No agent state found. Run 'skylos agent watch --once' first.[/dim]"
                        )
                        sys.exit(1)

                    findings = state.get("findings", [])
                    candidates = learner.get_auto_triage_candidates(findings)

                    if not candidates:
                        console.print(
                            "[dim]No auto-triage candidates (need more observations)[/dim]"
                        )
                        sys.exit(0)

                    if agent_args.format == "json":
                        out = [
                            {"finding": f, "action": a, "confidence": c}
                            for f, a, c in candidates
                        ]
                        print(json.dumps(out, indent=2, default=str))
                    else:
                        console.print(
                            f"[brand]Auto-triage candidates ({len(candidates)}):[/brand]"
                        )
                        for finding, action, confidence in candidates:
                            console.print(
                                f"  {action.upper()} ({confidence:.0%}) "
                                f"{finding.get('file', '?')}:{finding.get('line', '?')} "
                                f"{finding.get('message', '?')}"
                            )
                    sys.exit(0)

                if tcmd == "dismiss":
                    state = update_action_triage(
                        agent_args.path,
                        agent_args.action_id,
                        status="dismissed",
                        state_file=agent_args.state_file,
                    )
                elif tcmd == "snooze":
                    state = update_action_triage(
                        agent_args.path,
                        agent_args.action_id,
                        status="snoozed",
                        state_file=agent_args.state_file,
                        snooze_hours=agent_args.hours,
                    )
                elif tcmd == "restore":
                    state = clear_action_triage(
                        agent_args.path,
                        agent_args.action_id,
                        state_file=agent_args.state_file,
                    )

                if agent_args.format == "json":
                    print(json.dumps(state, indent=2, default=str))
                else:
                    _print_agent_table(state, agent_args.limit)
                sys.exit(0)

            if cmd == "status":
                state = _resolve_state(refresh=agent_args.refresh)
                if agent_args.format == "feed":
                    print(
                        json.dumps(
                            command_center_payload(state, limit=agent_args.limit),
                            indent=2,
                            default=str,
                        )
                    )
                elif agent_args.format == "json":
                    print(json.dumps(state, indent=2, default=str))
                else:
                    _print_agent_table(state, agent_args.limit)
                sys.exit(0)

            if cmd == "serve":
                from skylos.agents.service import create_agent_service

                token = agent_args.token or secrets_lib.token_urlsafe(24)
                server = create_agent_service(
                    agent_args.path,
                    host=agent_args.host,
                    port=agent_args.port,
                    token=token,
                    state_file=agent_args.state_file,
                    conf=agent_args.conf,
                    use_baseline=not agent_args.no_baseline,
                    default_limit=agent_args.limit,
                    refresh_on_start=agent_args.refresh_on_start,
                    allowed_origins=agent_args.allowed_origins,
                )
                address = server.server_address
                console.print(
                    f"[bold]Skylos Agent API[/bold] listening on http://{address[0]}:{address[1]}"
                )
                console.print(
                    f"[dim]Repo:[/dim] {_escape_markup(str(agent_args.path))}"
                )
                console.print("[dim]Auth header:[/dim] X-Skylos-Agent-Token")
                console.print(f"[dim]Session token:[/dim] {token}")
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    console.print("\n[dim]Stopping Skylos Agent API[/dim]")
                finally:
                    server.server_close()
                sys.exit(0)

        if cmd == "audit":
            if not getattr(agent_args, "deep", False):
                console.print(
                    "[bad]Deep audit is explicit. Re-run with `--deep`.[/bad]"
                )
                sys.exit(2)

            if getattr(agent_args, "scan_only", False) and getattr(
                agent_args, "resume", False
            ):
                console.print(
                    "[warn]Deep audit `--resume` requires processing mode, "
                    "not `--scan-only`.[/warn]"
                )
                sys.exit(2)

            if getattr(agent_args, "scan_only", False) and getattr(
                agent_args, "force", False
            ):
                console.print(
                    "[warn]Deep audit `--force` requires processing mode, "
                    "not `--scan-only`.[/warn]"
                )
                sys.exit(2)

            if getattr(agent_args, "scan_only", False) and getattr(
                agent_args, "revalidate", False
            ):
                console.print(
                    "[warn]Deep audit `--revalidate` requires revalidation mode, "
                    "not `--scan-only`.[/warn]"
                )
                sys.exit(2)

            if getattr(agent_args, "challenge", False) and not getattr(
                agent_args, "revalidate", False
            ):
                console.print(
                    "[warn]Deep audit `--challenge` requires `--revalidate`.[/warn]"
                )
                sys.exit(2)

            audit_path = pathlib.Path(agent_args.path)
            if not audit_path.exists():
                console.print(
                    f"[bad]Path not found: {_escape_markup(str(audit_path))}[/bad]"
                )
                sys.exit(1)

            changed_files = None
            changed_scope = bool(getattr(agent_args, "changed", False)) or bool(
                getattr(agent_args, "base", None)
            )
            if changed_scope:
                try:
                    changed_files = get_git_changed_files(
                        audit_path,
                        base_ref=getattr(agent_args, "base", None),
                        strict_base=bool(getattr(agent_args, "base", None)),
                        include_deleted=True,
                    )
                except ValueError as exc:
                    console.print(f"[bad]{exc}[/bad]")
                    sys.exit(2)
                if not changed_files:
                    sys.exit(
                        _handle_empty_changed_deep_audit(
                            agent_args,
                            audit_path,
                            console,
                        )
                    )

            from skylos.audit.candidates import scan_deep_audit_candidates

            output_exclude_paths = _deep_audit_output_exclude_paths(
                audit_path,
                getattr(agent_args, "output", None),
            )
            scan_kwargs = {"changed_files": changed_files}
            if output_exclude_paths:
                scan_kwargs["exclude_paths"] = output_exclude_paths
            summary, store = scan_deep_audit_candidates(
                audit_path,
                **scan_kwargs,
            )
            audit_project_root = pathlib.Path(summary.project_root)
            process_summary = None
            revalidation_summary = None
            ci_summary = None
            mode = "deep_scan_only"

            if not getattr(agent_args, "scan_only", False):
                if not _ensure_llm_support():
                    _exit_without_llm_extra()

                model = agent_args.model
                provider_override = getattr(agent_args, "provider", None)
                if provider_override and model == "gpt-4.1":
                    provider_default_models = {
                        "anthropic": "claude-sonnet-4-20250514",
                        "google": "gemini/gemini-2.0-flash",
                        "mistral": "mistral/mistral-large-latest",
                        "groq": "groq/llama3-70b-8192",
                        "deepseek": "deepseek/deepseek-chat",
                        "xai": "xai/grok-2",
                        "together": (
                            "together/meta-llama/Meta-Llama-3-70B-Instruct-Turbo"
                        ),
                        "ollama": "ollama/llama3",
                    }
                    if provider_override in provider_default_models:
                        model = provider_default_models[provider_override]

                provider, api_key, base_url, is_local = resolve_llm_runtime(
                    model=model,
                    provider_override=provider_override,
                    base_url_override=getattr(agent_args, "base_url", None),
                    console=console,
                    allow_prompt=_is_tty(),
                )
                if base_url:
                    os.environ["OPENAI_BASE_URL"] = base_url
                    os.environ["SKYLOS_LLM_BASE_URL"] = base_url
                if api_key is None or api_key == "":
                    if not is_local:
                        env_var = (
                            PROVIDERS.get(provider) or f"{provider.upper()}_API_KEY"
                        )
                        console.print(
                            f"[bad]No {env_var} configured. Run `skylos key` or "
                            "set the environment variable.[/bad]"
                        )
                        sys.exit(1)

                (
                    prompt_templates,
                    prompt_template_root,
                ) = _explicit_prompt_templates_from_args(agent_args, console)
                config = _build_analyzer_config(
                    model=model,
                    api_key=api_key,
                    provider=provider,
                    base_url=base_url,
                    quiet=getattr(agent_args, "quiet", False),
                    enable_security=True,
                    enable_quality=False,
                    prompt_templates=prompt_templates,
                    prompt_template_root=prompt_template_root,
                )
                analyzer = SkylosLLM(config)

                if getattr(agent_args, "revalidate", False):
                    from skylos.audit.revalidator import (
                        revalidate_deep_audit_findings,
                    )

                    revalidation_summary = revalidate_deep_audit_findings(
                        store=store,
                        verifier=analyzer,
                        model=model,
                        provider=provider,
                        limit=getattr(agent_args, "limit", None),
                        force=getattr(agent_args, "force", False),
                        challenge=getattr(agent_args, "challenge", False),
                        allowed_files=changed_files if changed_scope else None,
                    )
                    mode = (
                        "deep_challenge"
                        if getattr(agent_args, "challenge", False)
                        else "deep_revalidate"
                    )
                else:
                    from skylos.audit.processor import process_deep_audit_records

                    process_summary = process_deep_audit_records(
                        store=store,
                        analyzer=analyzer,
                        model=model,
                        provider=provider,
                        limit=getattr(agent_args, "limit", None),
                        force=getattr(agent_args, "force", False),
                        allowed_files=changed_files if changed_scope else None,
                    )
                    mode = "deep_process"

            if getattr(agent_args, "fail_on", None):
                from skylos.audit.ci import evaluate_deep_audit_ci_gate

                ci_summary = evaluate_deep_audit_ci_gate(
                    store=store,
                    fail_on=getattr(agent_args, "fail_on"),
                    model=locals().get("model"),
                    provider=locals().get("provider"),
                    allowed_files=changed_files if changed_scope else None,
                    scan_summary=summary,
                    process_summary=process_summary,
                    finding_run_id=(
                        process_summary.run_id
                        if changed_scope and process_summary is not None
                        else None
                    ),
                )

            payload = {
                "mode": mode,
                "summary": summary.to_dict(),
                "audit_project_dir": str(store.project_dir),
            }
            if process_summary is not None:
                payload["processing"] = process_summary.to_dict()
            if revalidation_summary is not None:
                payload["revalidation"] = revalidation_summary.to_dict()
            if ci_summary is not None:
                payload["ci"] = ci_summary.to_dict()
            if getattr(agent_args, "security_workflow_alias", None) == "security-deep":
                payload["workflow"] = _security_deep_workflow_payload(
                    mode=mode,
                    summary=summary,
                    process_summary=process_summary,
                    revalidation_summary=revalidation_summary,
                )

            export_payload = None
            export_format = getattr(agent_args, "format", "table")
            if export_format in {"json", "sarif", "md", "markdown", "md-dir"}:
                iter_records = getattr(store, "iter_file_records", None)
                if callable(iter_records):
                    from skylos.audit.export import build_deep_audit_export

                    export_payload = build_deep_audit_export(
                        store=store,
                        min_severity=getattr(agent_args, "severity", None),
                        verdicts=getattr(agent_args, "verdict", None),
                        allowed_files=changed_files if changed_scope else None,
                        include_deleted=getattr(agent_args, "include_deleted", False),
                    )
                    payload["export"] = export_payload

            if export_format in {"sarif", "md", "markdown", "md-dir"}:
                if export_payload is None:
                    console.print(
                        "[bad]Deep audit export requires persisted audit state.[/bad]"
                    )
                    sys.exit(1)

                from skylos.audit.export import (
                    render_deep_audit_export,
                    write_deep_audit_export,
                )

                if agent_args.output:
                    written_paths = write_deep_audit_export(
                        export_payload,
                        agent_args.output,
                        export_format,
                    )
                    if not getattr(agent_args, "quiet", False):
                        console.print(
                            f"[dim]Written {len(written_paths)} export file(s) "
                            f"to {agent_args.output}[/dim]"
                        )
                elif export_format == "md-dir":
                    default_output = store.exports_dir / "markdown"
                    written_paths = write_deep_audit_export(
                        export_payload,
                        default_output,
                        export_format,
                    )
                    if not getattr(agent_args, "quiet", False):
                        console.print(
                            f"[dim]Written {len(written_paths)} export file(s) "
                            f"to {default_output}[/dim]"
                        )
                elif not getattr(agent_args, "quiet", False):
                    print(
                        render_deep_audit_export(export_payload, export_format),
                        end="",
                    )
            elif agent_args.output:
                pathlib.Path(agent_args.output).write_text(
                    json.dumps(payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

            if export_format == "json":
                if not getattr(agent_args, "quiet", False):
                    print(json.dumps(payload, indent=2, sort_keys=True))
            elif export_format in {"sarif", "md", "markdown", "md-dir"}:
                pass
            elif not getattr(agent_args, "quiet", False):
                heading = "scan-only" if process_summary is None else "scan"
                if (
                    summary.candidate_count == 0
                    and summary.rejected_source_files == 0
                    and process_summary is None
                    and revalidation_summary is None
                    and ci_summary is None
                ):
                    console.print(
                        f"[brand]Deep audit {heading}:[/brand] no candidates found"
                    )
                    console.print(f"  Files scanned: {summary.files_scanned}")
                    if summary.deleted_files:
                        console.print(f"  Deleted records: {summary.deleted_files}")
                    console.print(f"  Store: {store.project_dir}")
                else:
                    console.print(
                        f"[brand]Deep audit {heading}:[/brand] static queue updated"
                    )
                    console.print(f"  Project: {summary.project_root}")
                    console.print(f"  Files scanned: {summary.files_scanned}")
                    console.print(f"  Candidates: {summary.candidate_count}")
                    console.print(
                        f"  Redacted candidates: {summary.redacted_candidates}"
                    )
                    console.print(f"  Pending files: {summary.pending_files}")
                    console.print(f"  Processing files: {summary.processing_files}")
                    console.print(f"  Error files: {summary.error_files}")
                    console.print(
                        f"  Rejected source files: {summary.rejected_source_files}"
                    )
                    console.print(f"  Not analyzed: {summary.not_analyzed_files}")
                    if summary.deleted_files:
                        console.print(f"  Deleted records: {summary.deleted_files}")
                if process_summary is not None:
                    console.print("[brand]Deep audit processing:[/brand] finished")
                    console.print(
                        f"  Processed files: {process_summary.processed_files}"
                    )
                    console.print(f"  Findings added: {process_summary.findings_added}")
                    console.print(
                        f"  Skipped secret files: "
                        f"{process_summary.skipped_secret_files}"
                    )
                    console.print(
                        f"  Unsupported files: {process_summary.unsupported_files}"
                    )
                    console.print(
                        f"  Remaining work: {process_summary.remaining_pending_files}"
                    )
                if revalidation_summary is not None:
                    console.print("[brand]Deep audit revalidation:[/brand] finished")
                    console.print(
                        f"  Revalidated findings: "
                        f"{revalidation_summary.revalidated_findings}"
                    )
                    console.print(
                        f"  Challenged findings: "
                        f"{revalidation_summary.challenged_findings}"
                    )
                    console.print(
                        f"  Uncertain verdicts: {revalidation_summary.uncertain}"
                    )
                if ci_summary is not None:
                    console.print(
                        "[brand]Deep audit CI:[/brand] "
                        f"{_escape_markup(str(ci_summary.reason))}"
                    )
                console.print(f"  Store: {store.project_dir}")
                if workflow := payload.get("workflow"):
                    _print_security_deep_workflow(console, workflow)
            sys.exit(ci_summary.exit_code if ci_summary is not None else 0)

        jev_only_verify = cmd == "verify" and agent_args.jev_only
        if jev_only_verify:
            from skylos.benchmarks._jev_dead_code_dataset import JEV_MODEL

            model = JEV_MODEL
            provider, api_key, base_url = "typesafe", None, None
        else:
            remediation_plan_only = (
                cmd == "remediate"
                and getattr(agent_args, "dry_run", False)
                and not getattr(agent_args, "standards", None)
            )
            if not remediation_plan_only and not _ensure_llm_support():
                _exit_without_llm_extra()

            model = agent_args.model
        if not jev_only_verify and remediation_plan_only:
            provider, api_key, base_url = None, None, None
        elif not jev_only_verify:
            _provider_override = getattr(agent_args, "provider", None)
            if _provider_override and model == "gpt-4.1":
                _provider_default_models = {
                    "anthropic": "claude-sonnet-4-20250514",
                    "google": "gemini/gemini-2.0-flash",
                    "mistral": "mistral/mistral-large-latest",
                    "groq": "groq/llama3-70b-8192",
                    "deepseek": "deepseek/deepseek-chat",
                    "xai": "xai/grok-2",
                    "together": "together/meta-llama/Meta-Llama-3-70B-Instruct-Turbo",
                    "ollama": "ollama/llama3",
                }
                if _provider_override in _provider_default_models:
                    model = _provider_default_models[_provider_override]

            provider, api_key, base_url, _is_local = resolve_llm_runtime(
                model=model,
                provider_override=_provider_override,
                base_url_override=getattr(agent_args, "base_url", None),
                console=console,
                allow_prompt=_is_tty(),
            )

            if base_url:
                os.environ["OPENAI_BASE_URL"] = base_url
                os.environ["SKYLOS_LLM_BASE_URL"] = base_url

            if api_key is None or api_key == "":
                if not _is_local:
                    env_var = PROVIDERS.get(provider) or f"{provider.upper()}_API_KEY"
                    console.print(
                        f"[bad]No {env_var} configured. Run `skylos key` or set the environment variable.[/bad]"
                    )
                    if cmd == "remediate":
                        console.print(
                            "[muted]To see the plan without a model or key: "
                            "skylos agent remediate PATH --dry-run[/muted]"
                        )
                    sys.exit(1)

        agent_project_cfg = load_config(getattr(agent_args, "path", Path.cwd()))
        agent_exclude_folders = list(
            parse_exclude_folders(
                use_defaults=True,
                config_exclude_folders=agent_project_cfg.get("exclude"),
            )
        )

        if cmd == "scan":
            if getattr(agent_args, "security", False):
                path = pathlib.Path(agent_args.path)
                if not path.exists():
                    console.print(
                        f"[bad]Path not found: {_escape_markup(str(path))}[/bad]"
                    )
                    sys.exit(1)

                if path.is_file():
                    files = [path]
                else:
                    files = discover_source_files(
                        path,
                        [".py"],
                        exclude_folders=agent_exclude_folders,
                    )

                if not files:
                    console.print("[warn]No Python files found[/warn]")
                    sys.exit(0)

                if (
                    INTERACTIVE_AVAILABLE
                    and getattr(agent_args, "interactive", False)
                    and len(files) > 1
                ):
                    prompt = _get_inquirer()
                    if prompt is None:
                        console.print(
                            "[bad]Interactive mode requires 'inquirer'. Install with: pip install inquirer[/bad]"
                        )
                        sys.exit(2)
                    if not _is_tty():
                        console.print(
                            "[bad]--interactive file selection requires an "
                            "interactive terminal; run without --interactive to "
                            "audit every file under the path.[/bad]"
                        )
                        sys.exit(2)
                    choices = [
                        (f"{f.name} ({f.stat().st_size / 1024:.1f}KB)", f)
                        for f in files
                    ]
                    questions = [
                        prompt.Checkbox(
                            "files", message="Select files", choices=choices
                        )
                    ]
                    answers = prompt.prompt(questions)
                    if not answers or not answers["files"]:
                        sys.exit(0)
                    files = answers["files"]

                tokens, cost = llm_estimate_cost(files, model)
                console.print(
                    f"\n[brand]Security audit:[/brand] {len(files)} files, ~{tokens:,} tokens, ~${cost:.4f}"
                )

                if (
                    INTERACTIVE_AVAILABLE
                    and _is_tty()
                    and (prompt := _get_inquirer()) is not None
                    and not prompt.confirm("Proceed?", default=True)
                ):
                    sys.exit(0)

                (
                    prompt_templates,
                    prompt_template_root,
                ) = _explicit_prompt_templates_from_args(agent_args, console)
                config = _build_analyzer_config(
                    model=model,
                    api_key=api_key,
                    provider=provider,
                    base_url=base_url,
                    quiet=getattr(agent_args, "quiet", False),
                    prompt_templates=prompt_templates,
                    prompt_template_root=prompt_template_root,
                )
                analyzer = SkylosLLM(config)
                taskflow = run_security_taskflow(
                    path=path,
                    files=files,
                    analyzer=analyzer,
                    model=model,
                    api_key=api_key,
                    provider=provider,
                    base_url=base_url,
                )
                llm_result = taskflow.result
                analyzer.print_results(
                    llm_result, format=agent_args.format, output_file=agent_args.output
                )
                blockers_attr = getattr(llm_result, "has_blockers", False)
                has_blockers = (
                    blockers_attr() if callable(blockers_attr) else bool(blockers_attr)
                )
                sys.exit(1 if has_blockers else 0)

            (
                prompt_templates,
                prompt_template_root,
            ) = _explicit_prompt_templates_from_args(agent_args, console)
            agent_args.prompt_templates = prompt_templates
            agent_args.prompt_template_root = prompt_template_root

            changed_files = None
            if getattr(agent_args, "changed", False):
                path = pathlib.Path(agent_args.path)
                console.print("[brand]Finding git-changed files...[/brand]")
                changed_files = get_git_changed_files(path)

                if not changed_files:
                    console.print("[dim]No changed files[/dim]")
                    sys.exit(0)

                console.print(f"Found {len(changed_files)} changed files")

            agent_args.with_fixes = bool(getattr(agent_args, "with_fixes", False))
            if getattr(agent_args, "no_fixes", False):
                agent_args.with_fixes = False
            agent_args.skip_verification = not bool(
                getattr(agent_args, "verify_dead_code", False)
            )

            path = pathlib.Path(agent_args.path)
            if not path.exists():
                console.print(f"[bad]Path not found: {_escape_markup(str(path))}[/bad]")
                sys.exit(1)

            project_root = find_project_root(path)

            import time as _time

            _scan_start = _time.time()
            pipeline_stats = {}
            merged_findings = run_pipeline(
                path=str(path),
                model=model,
                api_key=api_key,
                agent_args=agent_args,
                console=console,
                changed_files=changed_files,
                exclude_folders=agent_exclude_folders,
                stats_out=pipeline_stats,
                provider=provider,
                base_url=base_url,
                project_root=project_root,
                project_config=agent_project_cfg,
            )

            merged_findings = _normalize_agent_findings(merged_findings, project_root)
            raw_finding_count = len(merged_findings)
            merged_findings, reviewed_result = _apply_agent_review_memory(
                merged_findings,
                project_root,
                include_identities=bool(getattr(agent_args, "upload", False)),
                review_context=pipeline_stats.get("review_context"),
            )
            reviewed_count = len(reviewed_result.get("reviewed_findings", []) or [])

            static_only = 0
            llm_only = 0
            both = 0

            for f in merged_findings:
                source = f.get("_source")
                if source == "static":
                    static_only += 1
                elif source == "llm":
                    llm_only += 1
                elif source in ("static+llm", "static+jev"):
                    both += 1

            console.print("\n[brand]Results:[/brand]")
            console.print(f"  Total findings: {len(merged_findings)}")
            console.print(f"  [green]HIGH confidence (both agree):[/green] {both}")
            console.print(f"  [yellow]MEDIUM (static only):[/yellow] {static_only}")
            console.print(
                f"  [yellow]MEDIUM (LLM only, needs review):[/yellow] {llm_only}"
            )
            if reviewed_count:
                console.print(
                    f"  [dim]Previously reviewed and excluded: {reviewed_count}[/dim]"
                )
            if pipeline_stats:
                console.print("[dim]Timings:[/dim]")
                console.print(
                    f"  static={pipeline_stats.get('phase_1_seconds', 0):.1f}s "
                    f"verify={pipeline_stats.get('phase_2a_seconds', 0):.1f}s "
                    f"audit={pipeline_stats.get('phase_2b_seconds', 0):.1f}s "
                    f"fixes={pipeline_stats.get('phase_3_seconds', 0):.1f}s "
                    f"total={pipeline_stats.get('elapsed_seconds', 0):.1f}s"
                )

            if agent_args.format == "json":
                output = json.dumps(merged_findings, indent=2, default=str)
                if agent_args.output:
                    pathlib.Path(agent_args.output).write_text(output, encoding="utf-8")
                else:
                    print(output)
            else:
                title = (
                    "Hybrid Review Results (Changed Files)"
                    if changed_files
                    else "Hybrid Analysis Results"
                )
                if merged_findings:
                    table = Table(title=title, expand=True)
                    table.add_column("#", style="dim", width=3)
                    table.add_column("Conf", width=6)
                    table.add_column("Source", width=10)
                    table.add_column("Category", width=10)
                    table.add_column("Message", overflow="fold")
                    table.add_column("Location", style="dim", width=30)

                    for i, f in enumerate(merged_findings[:100], 1):
                        conf = f.get("_confidence", "?")
                        if conf == "high":
                            conf_style = "[green]HIGH[/green]"
                        else:
                            conf_style = "[yellow]MED[/yellow]"

                        source = f.get("_source", "?")
                        cat = f.get("_category", "?")
                        msg = (f.get("message", "?") or "?")[:120]
                        file_rel = f.get("file", "?")
                        loc = f"{file_rel}:{f.get('line', '?')}"

                        table.add_row(
                            str(i),
                            conf_style,
                            _escape_markup(str(source)),
                            _escape_markup(str(cat)),
                            _escape_markup(str(msg)),
                            _escape_markup(loc),
                        )

                    console.print(table)
                else:
                    console.print("[good]No issues found![/good]")

            cloud_gate_failed = False
            upload_failed = False
            if getattr(agent_args, "upload", False) and raw_finding_count:
                _attach_upload_project_context(reviewed_result, project_root)
                upload_response = upload_report(
                    reviewed_result,
                    is_forced=getattr(agent_args, "force", False),
                    strict=getattr(agent_args, "strict", False),
                    analysis_mode="hybrid",
                    analyzer_owned=True,
                    failed_gate_note=bool(getattr(agent_args, "force", False)),
                )
                if not isinstance(upload_response, dict) or not upload_response.get(
                    "success"
                ):
                    upload_failed = True
                    if isinstance(upload_response, dict):
                        _render_upload_failure(console, upload_response)
                    else:
                        console.print(
                            "[bad]Upload failed: invalid Cloud response[/bad]"
                        )
                else:
                    cloud_gate_passed = upload_response.get("quality_gate_passed")
                    if cloud_gate_passed is None:
                        cloud_gate_passed = (
                            upload_response.get("quality_gate") or {}
                        ).get("passed", True)
                    cloud_gate_failed = cloud_gate_passed is False and not getattr(
                        agent_args, "force", False
                    )

            _upload_agent_run_best_effort(
                "scan",
                requested=bool(getattr(agent_args, "upload", False)),
                summary={
                    "total": len(merged_findings),
                    "reviewed": reviewed_count,
                    "static_only": static_only,
                    "llm_only": llm_only,
                    "both": both,
                },
                model=model,
                provider=provider,
                duration_seconds=round(_time.time() - _scan_start, 1),
            )

            if upload_failed or cloud_gate_failed:
                sys.exit(1)
            if merged_findings and getattr(agent_args, "strict", False):
                sys.exit(1)
            sys.exit(0)

        if cmd == "verify":
            from skylos.commands.agent_verify_cmd import run_agent_verify_command

            sys.exit(
                run_agent_verify_command(
                    agent_args,
                    console,
                    model=model,
                    api_key=api_key,
                    provider=provider,
                    base_url=base_url,
                    exclude_folders=agent_exclude_folders,
                    upload_agent_run=_upload_agent_run_best_effort,
                )
            )

        if cmd == "remediate":
            standards_raw = getattr(agent_args, "standards", None)

            if standards_raw:
                standards_path = (
                    None if standards_raw == "__builtin__" else standards_raw
                )

                from skylos.llm.cleanup_orchestrator import CleanupOrchestrator

                test_cmd = getattr(agent_args, "test_cmd", None)
                auto_test = getattr(agent_args, "auto_test", False)
                orchestrator = CleanupOrchestrator(
                    model=model,
                    api_key=api_key,
                    provider=provider,
                    base_url=base_url,
                    test_cmd=test_cmd,
                    allow_test_execution=bool(test_cmd) or auto_test,
                    auto_detect_tests=auto_test,
                    standards_path=standards_path,
                )

                summary = orchestrator.run(
                    agent_args.path,
                    max_fixes=getattr(agent_args, "max_fixes", 20),
                    dry_run=getattr(agent_args, "dry_run", False),
                    quiet=getattr(agent_args, "quiet", False),
                )

                if getattr(agent_args, "quiet", False):
                    import json as _json_mod

                    print(_json_mod.dumps(summary, indent=2))

                _upload_agent_run_best_effort(
                    "cleanup",
                    requested=bool(getattr(agent_args, "upload", False)),
                    summary={
                        "total_items": summary.get("total_items", 0),
                        "applied": summary.get("applied", 0),
                        "reverted": summary.get("reverted", 0),
                        "skipped": summary.get("skipped", 0),
                        "total_analyzed_files": summary.get("total_analyzed_files", 0),
                    },
                    model=model,
                    provider=provider,
                    duration_seconds=summary.get("elapsed_seconds"),
                )

                sys.exit(
                    0
                    if summary.get("applied", 0) > 0
                    or summary.get("total_items", 0) == 0
                    else 1
                )
            else:
                from skylos.llm.orchestrator import RemediationAgent

                test_cmd = getattr(agent_args, "test_cmd", None)
                auto_test = getattr(agent_args, "auto_test", False)
                agent = RemediationAgent(
                    model=model,
                    api_key=api_key,
                    test_cmd=test_cmd,
                    severity_filter=getattr(agent_args, "severity", None),
                    provider=provider,
                    base_url=base_url,
                    allow_test_execution=bool(test_cmd) or auto_test,
                    auto_detect_tests=auto_test,
                )

                summary = agent.run(
                    agent_args.path,
                    dry_run=getattr(agent_args, "dry_run", False),
                    max_fixes=getattr(agent_args, "max_fixes", 10),
                    auto_pr=getattr(agent_args, "auto_pr", False),
                    branch_prefix=getattr(agent_args, "branch_prefix", "skylos/fix"),
                    quiet=getattr(agent_args, "quiet", False),
                )

                if getattr(agent_args, "quiet", False):
                    import json as _json_mod

                    print(_json_mod.dumps(summary, indent=2))

                _upload_agent_run_best_effort(
                    "remediate",
                    requested=bool(getattr(agent_args, "upload", False)),
                    summary={
                        "total_findings": summary.get("total_findings", 0),
                        "fixed": summary.get("fixed", 0),
                        "failed": summary.get("failed", 0),
                        "skipped": summary.get("skipped", 0),
                        "pr_url": summary.get("pr_url"),
                    },
                    model=model,
                    provider=provider,
                    duration_seconds=summary.get("elapsed_seconds"),
                )

                remediation_exit = 1
                if (
                    getattr(agent_args, "dry_run", False)
                    or summary.get("fixed", 0) > 0
                    or summary.get("total_findings", 0) == 0
                ):
                    remediation_exit = 0
                sys.exit(remediation_exit)

    if len(sys.argv) > 1 and sys.argv[1] == "run":
        _run_removed_run_command(sys.argv[2:])
        return

    _run_scan_command(sys.argv[1:])


if __name__ == "__main__":
    main()
