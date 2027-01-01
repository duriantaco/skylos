from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext, redirect_stdout
from types import ModuleType
from typing import Sequence

from rich.markup import escape

from skylos.core.cli_shared import quiet_analyzer_logs
from skylos.core.diff_scope import DiffBaseUnavailable
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.constants import RIPGREP_INSTALL_URL
from skylos.reporting.issue_summary import unresolved_path_status
from skylos.typecheck.cli import scan_type_check_exit
from skylos.ui.dead_code_evidence import dead_code_uncertainty_summary


_DIFF_FINDING_CATEGORIES = (
    "unused_functions",
    "unused_imports",
    "unused_classes",
    "unused_variables",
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


@contextmanager
def _scoped_runtime_overrides(args):
    import os

    updates: dict[str, str] = {}
    if getattr(args, "jobs", None) is not None:
        updates["SKYLOS_JOBS"] = str(args.jobs)
    if getattr(args, "max_file_size", None) is not None:
        updates["SKYLOS_MAX_FILE_BYTES"] = str(args.max_file_size)
    if getattr(args, "file_timeout", None) is not None:
        updates["SKYLOS_FILE_TIMEOUT"] = str(args.file_timeout)
    if getattr(args, "no_cache", False):
        updates["SKYLOS_NO_FILE_CACHE"] = "1"
    if getattr(args, "refresh_cache", False):
        updates["SKYLOS_REFRESH_FILE_CACHE"] = "1"
    if not updates:
        yield
        return
    previous = {key: os.environ.get(key) for key in updates}
    try:
        os.environ.update(updates)
        yield
    finally:
        for key, old_value in previous.items():
            if old_value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old_value


def _write_scan_output(path: str, text: str) -> None:
    if not write_text_no_symlink(path, text, encoding="utf-8"):
        raise OSError(f"could not safely write output file: {path}")


# Top-level ledger/context blobs omitted by `--format json-ci`. These back the
# full scan state (cloud upload, TUI detail views, SARIF enrichment) but dwarf
# the findings themselves: on a mid-size repo they measured ~31 MB and ~17 MB
# against 96 findings. `--format json` is untouched.
_CI_JSON_OMITTED_TOP_LEVEL_KEYS = ("dead_code_evidence", "definitions")
CLOUD_GATE_FAILED_TEXT = (
    "Quality Gate: FAILED\n"
    "   • Skylos Cloud quality gate failed for this upload; the scan page in "
    "Skylos Cloud lists the reasons."
)


def _build_ci_json_payload(payload):
    """Return a copy of `payload` without the top-level bulk fields.

    Findings, per-finding evidence, summary counts (including the small
    dead-code aggregate), analysis errors and exit behavior all survive. The
    input is never mutated, so cloud upload and other consumers retain the
    complete result.
    """
    if not isinstance(payload, dict):
        return payload

    return {
        k: v for k, v in payload.items() if k not in _CI_JSON_OMITTED_TOP_LEVEL_KEYS
    }


def _check_managed_gitlab_delivery(response: dict) -> None:
    if "gitlab_delivery_exit_code" not in response:
        return
    import sys

    print(response["gitlab_delivery_message"], file=sys.stderr)
    if response["gitlab_delivery_exit_code"] == 2:
        raise SystemExit(2)


def _closing_summary(result: dict, uncertainty_count) -> str | None:
    checks = (result.get("analysis_summary") or {}).get("grade_categories")
    if not isinstance(checks, (list, tuple)) or all(
        check == "dead_code" for check in checks
    ):
        return None
    from skylos.reporting.assessment_display import closing_summary

    return closing_summary(result, uncertainty_count=uncertainty_count)


def _ai_review_closing_line(result: dict) -> str | None:
    from skylos.llm.ai_review import closing_line

    line = closing_line(result)
    if line:
        return f"[muted]{escape(line)}[/muted]"
    return None


def _rewritable_dead_code(items, project_root):
    from skylos.remediation.safety import python_rewrite_blocker, review_only_blocker

    rewritable = []
    blocked = []
    blockers = {}
    for item in items or []:
        if reason := review_only_blocker(item):
            blocked.append((item, reason))
            continue
        file_key = str(item.get("file") or "")
        if file_key not in blockers:
            blockers[file_key] = python_rewrite_blocker(
                file_key, root_path=project_root
            )
        if blockers[file_key] is None:
            rewritable.append(item)
        else:
            blocked.append((item, blockers[file_key]))
    return rewritable, blocked


def _print_blocked_dead_code(console, blocked) -> None:
    if not blocked:
        return
    by_file = {}
    for item, reason in blocked:
        by_file.setdefault(str(item.get("file") or ""), reason)
    examples = "; ".join(
        f"{_display_location(path)}: {reason}"
        for path, reason in list(by_file.items())[:3]
    )
    if len(by_file) > 3:
        examples += f"; and {len(by_file) - 3} more files"
    console.print(
        f"[warn]Not offering {len(blocked)} item(s) Skylos cannot edit safely "
        f"({escape(examples)}).[/warn]"
    )


def _display_location(path) -> str:
    import pathlib

    try:
        resolved = pathlib.Path(path).resolve()
        return str(resolved.relative_to(pathlib.Path.cwd().resolve()))
    except (OSError, ValueError):
        return str(path)


def _ci_workflow_exists(project_root) -> bool:
    return (project_root / ".github" / "workflows" / "skylos.yml").exists()


def _print_local_next_steps(
    console, project_root, *, first_fix=None, config_tip=None
) -> None:
    from skylos.cloud.cloud_receipt import local_next_steps

    steps = local_next_steps(ci_configured=_ci_workflow_exists(project_root))
    width = max(len(command) for command, _ in steps)
    label = "Next:"
    console.print()
    if first_fix:
        console.print(f"[bold]{label:<5}[/bold] {escape(first_fix)}", soft_wrap=True)
        label = ""
    if config_tip:
        console.print(
            f"[bold]{label:<5}[/bold] [dim]{escape(config_tip)}[/dim]",
            soft_wrap=True,
        )
        label = ""
    for command, purpose in steps:
        console.print(
            f"[bold]{label:<5}[/bold] [brand]{escape(command.ljust(width))}[/brand]"
            f"  [muted]{escape(purpose)}[/muted]",
            soft_wrap=True,
        )
        label = ""


def _print_cloud_upload_start(console) -> None:
    from skylos.api import _print_pending_upload_reminder

    _print_pending_upload_reminder()
    console.print("[muted]Uploading findings to Skylos Cloud…[/muted]")


def _print_cloud_gate_exit(console, args) -> None:
    flag = "--gate"
    if getattr(args, "strict", False):
        flag = "--strict"
    console.print(
        "\n[bad]Exiting with code 1 because the Skylos Cloud quality gate "
        f"failed ({flag}).[/bad]"
    )


def _print_cloud_receipt(
    console,
    project_root,
    destination,
    upload_resp,
    *,
    in_ci: bool,
    done_receipt=None,
    done_note=None,
) -> None:
    from skylos.api import BASE_URL
    from skylos.cloud.cloud_receipt import cloud_receipt_lines, sent_line

    lines = cloud_receipt_lines(
        destination,
        upload_resp,
        BASE_URL,
        ci_configured=in_ci or _ci_workflow_exists(project_root),
        sent=sent_line(done_receipt, upload_resp, done_note),
    )
    for line in lines:
        console.print(escape(line), soft_wrap=True)


def _print_failed_gate_exit_note(console, args, passed) -> None:
    if passed is not False:
        return
    flag = None
    if getattr(args, "strict", False):
        flag = "--strict"
    if getattr(args, "gate", False):
        flag = "--gate"
    if flag and not getattr(args, "force", False):
        console.print(
            "\n[bad]Exiting with code 1 because the Skylos Cloud quality gate "
            f"failed ({flag}).[/bad]"
        )
        return
    if flag:
        console.print(
            "\n[warn]⚠️ --force: the failed quality gate does not change this "
            "command's exit code.[/warn]"
        )
        return
    console.print(
        "\n[warn]⚠️ The failed quality gate does not change this command's exit "
        "code; add --gate to make it fail.[/warn]"
    )


def _public_upload_receipt(response: dict) -> dict:
    """Keep a small public outcome beside the scan, never transport credentials."""
    from copy import deepcopy
    import re

    from skylos.api import BASE_URL
    from skylos.cloud.upload_status import (
        TRUSTED_UPLOADS,
        upload_trust,
        verification_receipt,
    )

    receipt = {"status": "uploaded" if response.get("success") else "failed"}
    scan_id = response.get("scan_id")
    if isinstance(scan_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", scan_id):
        receipt["scan_id"] = scan_id
        receipt["url"] = f"{BASE_URL.rstrip('/')}/dashboard/scans/{scan_id}"
    if response.get("success"):
        receipt["upload_trust"] = upload_trust(response)
        receipt["verification"] = verification_receipt(response, BASE_URL)
    gate = response.get("quality_gate")
    gate = gate if isinstance(gate, dict) else {}
    public_gate = {
        key: deepcopy(gate[key])
        for key in ("passed", "reasons", "message", "new_violations", "coverage_failures")
        if key in gate
    }
    if (
        "passed" not in public_gate
        and response.get("quality_gate_reported") is not False
        and isinstance(response.get("quality_gate_passed"), bool)
    ):
        public_gate["passed"] = response["quality_gate_passed"]
    if public_gate:
        receipt["quality_gate"] = public_gate
        receipt["quality_gate_status"] = (
            "reported" if upload_trust(response) in TRUSTED_UPLOADS else "preview"
        )
    if response.get("quality_gate_reported") is False:
        receipt["quality_gate_status"] = "not_reported"
    if response.get("success") and "previous_gate" in response:
        from skylos.cloud.gate_status import clean_previous_gate

        receipt["previous_gate"] = clean_previous_gate(response["previous_gate"])
    if isinstance(response.get("gitlab_delivery"), dict):
        receipt["delivery"] = {
            key: deepcopy(response["gitlab_delivery"][key])
            for key in ("status", "reason", "created", "updated", "resolved", "eligible")
            if key in response["gitlab_delivery"]
        }
        if "gitlab_delivery_exit_code" in response:
            receipt["delivery"]["exit_code"] = response["gitlab_delivery_exit_code"]
    if not response.get("success"):
        for key in ("code", "error", "retryable"):
            if key in response:
                receipt[key] = deepcopy(response[key])
    return receipt


def _verify_security_findings(
    result: dict, args, console, *, project_root, machine_output: bool
) -> None:
    """Plan 7.3: attach AI evidence levels to high-severity security findings.

    Display only. A missing key or a failed provider leaves findings unchecked;
    unchecked and unverified findings still block exactly as before.
    """
    import os
    from pathlib import Path

    from skylos.llm.finding_verification import (
        VerificationSettings,
        verify_security_findings,
    )
    from skylos.llm.runtime import (
        LLM_EXTRA_INSTALL_COMMAND,
        llm_extra_installed,
        resolve_llm_runtime,
    )

    def note(message: str) -> None:
        if not machine_output:
            console.print(message)

    runs = int(getattr(args, "verify_runs", 3) or 3)
    max_findings = int(getattr(args, "verify_max", 20) or 0)
    if not 1 <= runs <= 9 or max_findings < 0:
        note(
            "[warn]AI verification skipped: --verify-runs must be 1-9 and --verify-max 0 or more.[/warn]"
        )
        return
    if not llm_extra_installed():
        note(
            "[warn]AI verification skipped: the LLM extra is not installed "
            f"({escape(LLM_EXTRA_INSTALL_COMMAND)}). "
            "Findings stay unchecked and keep blocking as before.[/warn]"
        )
        return
    model = (
        getattr(args, "verify_model", None)
        or os.getenv("SKYLOS_VERIFY_MODEL")
        or "gpt-4.1"
    )
    provider, api_key, base_url, local = resolve_llm_runtime(
        model=model,
        provider_override=getattr(args, "verify_provider", None),
        base_url_override=getattr(args, "api_base", None),
        console=None,
        allow_prompt=False,
    )
    if not api_key and not local:
        note(
            f"[warn]AI verification skipped: no API key for {provider}. "
            "Findings stay unchecked and keep blocking as before.[/warn]"
        )
        return

    root = Path(project_root)

    def read_source(path: str) -> str:
        file_path = Path(path)
        return (file_path if file_path.is_absolute() else root / file_path).read_text(
            encoding="utf-8",
        )

    findings = [item for item in (result.get("danger") or []) if isinstance(item, dict)]
    try:
        counts = verify_security_findings(
            findings,
            model=model,
            api_key=api_key,
            provider=provider,
            base_url=base_url,
            settings=VerificationSettings(runs=runs, max_findings=max_findings),
            read_source=read_source,
        )
    except Exception as exc:  # Never let the optional check break a scan.
        note(
            f"[warn]AI verification failed: {type(exc).__name__}. Findings are unchanged.[/warn]"
        )
        return
    result["security_verification"] = {"model": model, "runs": runs, **counts}
    checked = sum(
        counts[key] for key in ("traced", "ai_verified", "refuted", "unverified")
    )
    if checked or counts.get("not_checked"):
        note(
            f"[muted]AI check ({model}, {runs} runs):[/muted] "
            f"{counts['traced']} traced, {counts['ai_verified']} AI-verified, "
            f"{counts['refuted']} likely false positive, {counts['unverified']} unverified, "
            f"{counts['not_checked']} not checked. Blocking is unchanged."
        )


def _run_ai_review(
    result: dict, args, console, *, project_root, machine_output: bool
) -> None:
    import os

    from skylos.llm import ai_review
    from skylos.llm.runtime import (
        LLM_EXTRA_INSTALL_COMMAND,
        llm_extra_installed,
        resolve_llm_runtime,
    )

    def note(message: str) -> None:
        if not machine_output:
            console.print(message)

    model = (
        getattr(args, "model", None)
        or getattr(args, "verify_model", None)
        or os.getenv("SKYLOS_VERIFY_MODEL")
        or ai_review.DEFAULT_MODEL
    )
    if not getattr(args, "verify_model", None):
        args.verify_model = model
    use_llm = False
    provider = None
    api_key = None
    base_url = None
    if llm_extra_installed():
        provider, api_key, base_url, local = resolve_llm_runtime(
            model=model,
            provider_override=getattr(args, "verify_provider", None),
            base_url_override=getattr(args, "api_base", None),
            console=None,
            allow_prompt=False,
        )
        use_llm = bool(api_key or local)
    use_jev = ai_review.jev_available()
    if use_llm:
        refusal = ai_review.provider_refusal(
            model=model, api_key=api_key, provider=provider, base_url=base_url
        )
        if refusal:
            use_llm = False
            note(
                f"[warn]AI review: {escape(model)} refused the request: "
                f"{escape(refusal)}[/warn]"
            )
            if not use_jev:
                note(
                    "[warn]AI review skipped. Issues and blocking are unchanged.[/warn]"
                )
                return
    if not use_llm and not use_jev:
        install = ""
        if not llm_extra_installed():
            install = f" Install the LLM extra first ({escape(LLM_EXTRA_INSTALL_COMMAND)})."
        note(
            "[warn]AI review skipped: no LLM API key (skylos key) and no "
            f"{ai_review.JEV_KEY_ENV}.{install} Issues and blocking are unchanged.[/warn]"
        )
        return
    if use_llm:
        _verify_security_findings(
            result,
            args,
            console,
            project_root=project_root,
            machine_output=machine_output,
        )
        ai_review.attach_security_reviews(result)
    try:
        ai_review.review_dead_code(
            result,
            project_root=str(project_root),
            model=model,
            api_key=api_key,
            provider=provider,
            base_url=base_url,
            use_llm=use_llm,
            use_jev=use_jev,
        )
    except Exception as exc:
        note(
            f"[warn]AI review of unused code failed: {type(exc).__name__}. Issues are unchanged.[/warn]"
        )


def _report_scope_options(args, config):
    """Default report scope for this scan (see ``skylos.core.generated_files``)."""
    config = config or {}
    include_generated = bool(
        getattr(args, "include_generated", False)
        or getattr(args, "no_default_excludes", False)
        or config.get("include_generated", False)
    )
    return {
        "skip_generated": not include_generated,
        "generated_keep_paths": list(getattr(args, "include_folders", None) or []),
    }


def _changed_file_scope_options(args, config, changed_files):
    """Automatic exclusions must not hide the files a diff asks us to review."""
    import os

    from skylos.constants import parse_exclude_folders

    if not (
        changed_files is not None
        or getattr(args, "diff", None)
        or getattr(args, "diff_base", None)
        or os.environ.get("SKYLOS_DIFF_BASE")
    ):
        return {}
    return {
        "changed_file_exclude_folders": sorted(
            parse_exclude_folders(
                user_exclude_folders=getattr(args, "exclude_folders", None),
                config_exclude_folders=(config or {}).get("exclude"),
                use_defaults=False,
                include_folders=getattr(args, "include_folders", None),
            )
        ),
    }


def _config_scope_options(args, config):
    """Source defaults such as .vscode must not hide active security config."""
    from skylos.constants import parse_config_exclude_folders

    return {
        "config_exclude_folders": sorted(
            parse_config_exclude_folders(
                user_exclude_folders=getattr(args, "exclude_folders", None),
                config_exclude_folders=(config or {}).get("exclude"),
                use_defaults=not getattr(args, "no_default_excludes", False),
                include_folders=getattr(args, "include_folders", None),
            )
        ),
    }


def _required_config_rules(args, config):
    selected = args.select
    if not getattr(args, "gate", False):
        return selected

    from skylos.reporting.listing import explicit_rule_ids
    from skylos.rules.config.kubernetes.scanner import REPORTED_RULES
    from skylos.rules.config.web.subresource_integrity import RULE as SRI_RULE

    configured = explicit_rule_ids(config)
    if configured & (REPORTED_RULES | {SRI_RULE}):
        args.danger = True
    return sorted(set(selected or ()) | configured)


# Commands dispatched by name before a scan path is read (`skylos done`, ...).
# Removed commands are left out so a typo is never steered to them.
_REMOVED_COMMANDS = frozenset({"city", "run"})


def _terminal_output() -> bool:
    import sys

    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _start_update_check() -> None:
    if not _terminal_output():
        return
    from skylos.core.update_check import refresh_in_background

    refresh_in_background()


def _print_upgrade_notice(console) -> None:
    if not _terminal_output():
        return
    import skylos
    from skylos.core.update_check import upgrade_notice

    notice = upgrade_notice(str(skylos.__version__))
    if notice:
        console.print(f"[dim]{notice}[/dim]")


def _command_names() -> list[str]:
    from skylos.cli_core.dispatch import EARLY_COMMAND_HANDLERS

    names = set(EARLY_COMMAND_HANDLERS) | {"agent"}
    return sorted(names - _REMOVED_COMMANDS)


def _exit_on_missing_scan_paths(args, *, cli_module) -> None:
    """A path that does not exist is an error, never an empty passing scan.

    A single missing argument that looks like a mistyped command (``skylos
    donee``) gets a "did you mean" line. An existing folder is always scanned,
    whatever its name; ``./done`` scans a folder named ``done``.
    """
    import difflib
    import os
    import sys

    paths = [str(path) for path in (getattr(args, "path", None) or [])]
    missing = [path for path in paths if not os.path.exists(path)]
    if not missing:
        return
    lines = []
    reason = None
    if len(paths) == 1 and os.sep not in missing[0] and "/" not in missing[0]:
        word = missing[0]
        matches = difflib.get_close_matches(word, _command_names(), n=2, cutoff=0.6)
        if matches:
            reason = f"'{word}' is not a skylos command or an existing path"
            lines = [
                f"skylos: {reason}.",
                "Did you mean: " + " or ".join(f"skylos {name}" for name in matches),
            ]
    if not lines:
        noun = "path does not exist" if len(missing) == 1 else "paths do not exist"
        reason = f"{noun}: {', '.join(missing)}"
        lines = [f"skylos: {reason}"]
    lines.append(
        "Pass an existing folder or file to scan (for example `skylos .`), or run "
        "`skylos commands` to list every command."
    )
    sys.stdout.flush()
    print("\n".join(lines), file=sys.stderr)
    if cli_module._gate_requested(args):
        cli_module._announce_gate_stop(None, args, reason, exit_code=2)
    raise SystemExit(2)


def run_scan_command(
    argv: Sequence[str],
    *,
    cli_module: ModuleType,
    cloud: bool = False,
    cloud_gate: bool = False,
    cloud_done_note: str | None = None,
) -> None:
    """Keep compared gates and impact scans on one immutable policy."""
    import os

    from skylos.cicd.policy import base_policy_context

    parser = cli_module._build_main_parser()
    args = cli_module._parse_main_cli_args(parser, argv)
    args._cloud_command = cloud
    args._cloud_gate = cloud_gate
    args._cloud_done_note = cloud_done_note
    from skylos.typecheck.cli import validate_type_check_args

    validate_type_check_args(parser, args)
    from skylos.coverage.cli import validate_coverage_args

    validate_coverage_args(parser, args)
    from skylos.duplication.cli import validate_duplication_args

    validate_duplication_args(parser, args)
    health_base = getattr(args, "code_health_base", None)
    if health_base and (getattr(args, "diff", None) or getattr(args, "diff_base", None)):
        parser.error("--code-health-base keeps a full scan and cannot be combined with --diff or --diff-base")
    if getattr(args, "type_check", False) and len(args.path) != 1:
        parser.error("--type-check requires one project path per invocation")
    _exit_on_missing_scan_paths(args, cli_module=cli_module)
    if getattr(args, "profile_output", None) is not None:
        from skylos.core.analysis_profile import validate_profile_output

        try:
            validate_profile_output(args.profile_output, getattr(args, "output", None))
        except ValueError as exc:
            parser.error(str(exc))
    base = (
        (getattr(args, "diff_base", None) or getattr(args, "diff", None) or health_base)
        if (
            getattr(args, "gate", False)
            or getattr(args, "diff_mode", "lines") == "impact"
        )
        else None
    )
    if base == "auto":
        base = cli_module.auto_diff_base_ref()
    previous_diff = os.environ.get("SKYLOS_DIFF_BASE")
    _start_update_check()
    try:
        with ExitStack() as progress_stack, base_policy_context(
            cli_module._resolve_main_project_root(args.path), base
        ):
            if base and getattr(args, "gate", False):
                args.danger = True
                args.quality = True
            return _run_scan_command(
                argv,
                cli_module=cli_module,
                parser=parser,
                args=args,
                progress_stack=progress_stack,
            )
    except DiffBaseUnavailable as exc:
        cli_module._exit_diff_unavailable(args, str(exc))
    except cli_module.ConfigError as exc:
        cli_module._exit_config_error(parser, args, str(exc))
    finally:
        if previous_diff is None:
            os.environ.pop("SKYLOS_DIFF_BASE", None)
        else:
            os.environ["SKYLOS_DIFF_BASE"] = previous_diff
        if getattr(args, "_profile_output_failed", False):
            import sys

            pending = sys.exc_info()[1]
            if pending is None or (
                isinstance(pending, SystemExit) and pending.code in (None, 0, 1)
            ):
                raise SystemExit(2)


def _add_supply_chain_diff_findings(result, project_root, base_ref, args, config):
    """SKY-SCA-HRD001/UPG001/UPG002 and SKY-D375 for a diff-scoped scan.

    They compare the merge base with the working tree, so they are diff
    scoped by construction and are kept outside changed lines. A check that
    could not run is an analysis error, which a diff-scoped gate treats as
    incomplete.
    """
    from skylos.core.file_discovery import find_git_root
    from skylos.rules.sca.supply_chain_diff import supply_chain_diff_findings

    ignore = set()
    if isinstance(config, dict):
        ignore = {str(rule).upper() for rule in config.get("ignore") or []}
    try:
        findings, receipt, errors = supply_chain_diff_findings(
            find_git_root(project_root) or project_root,
            base_ref,
            dependencies=bool(getattr(args, "sca", False)),
            security=bool(getattr(args, "danger", False)),
            review_upgrades=bool(getattr(args, "review_upgrades", False)),
            ignore=ignore,
        )
    except Exception as exc:
        import logging

        logging.getLogger(__name__).debug(
            "supply-chain diff checks failed", exc_info=True
        )
        findings, receipt = [], {"status": "failed", "error_type": type(exc).__name__}
        errors = [
            {
                "kind": "supply_chain_check_unavailable",
                "component": "supply_chain",
                "message": f"Supply-chain diff checks failed ({type(exc).__name__})",
                "severity": "HIGH",
            }
        ]
    summary = result.setdefault("analysis_summary", {})
    summary["supply_chain_diff"] = receipt
    for finding in findings:
        section = "dependency_vulnerabilities"
        if finding.get("category") == "SECURITY":
            section = "danger"
        result.setdefault(section, []).append(finding)
    if findings:
        summary["sca_count"] = len(result.get("dependency_vulnerabilities") or [])
    if errors:
        result.setdefault("analysis_errors", []).extend(errors)
        summary["analysis_error_count"] = len(result["analysis_errors"])


def _config_change_finding(item) -> bool:
    """An agent/editor-config or publish-job finding (SKY-D365-D377) that
    carries its change identity."""
    from skylos.rules.config.agent_publish import (
        AGENT_RULE_IDS,
        IDENTITY_KEY,
        PUBLISH_RULE_IDS,
    )

    return (
        isinstance(item, dict)
        and item.get("kind") == "config"
        and str(item.get("rule_id") or "").upper() in AGENT_RULE_IDS | PUBLISH_RULE_IDS
        and isinstance(item.get(IDENTITY_KEY), str)
    )


def _config_findings_new_since_base(
    result, diff_root, base_ref, changed_ranges, console, machine_output
):
    """ids of SKY-D365-D377 findings that are new against the merge base.

    These findings sit on the command line, but what makes one new can be
    another line (``"runOptions": {"runOn": "folderOpen"}`` added to an
    existing task, a hook moved from ``Stop`` to ``SessionStart``), so a
    finding is new when its rule, path and identity (event or job name plus
    the unredacted command) are not among the base's findings, whatever
    lines changed. When the base cannot be compared, every such finding in a
    changed file (or behind a changed link) counts as new.
    """
    import os
    import pathlib

    from skylos.rules.config.agent_files import link_components
    from skylos.rules.config.agent_publish import IDENTITY_KEY

    items = [
        item
        for category in _DIFF_FINDING_CATEGORIES
        for item in result.get(category) or ()
        if _config_change_finding(item)
    ]
    if not items:
        return set()
    from skylos.rules.sca.supply_chain_diff import config_base_identities

    top = pathlib.Path(os.path.realpath(diff_root))
    try:
        known = config_base_identities(top, base_ref)
    except Exception:  # noqa: BLE001 - an unusable base falls back to changed files
        known = None
    summary = result.setdefault("analysis_summary", {})
    if known is not None:
        summary["config_diff_basis"] = "base_findings"
        new = set()
        for item in items:
            lexical = pathlib.Path(os.path.abspath(str(item.get("file") or "")))
            try:
                relative = lexical.relative_to(top).as_posix()
            except ValueError:
                new.add(id(item))
                continue
            identity = (str(item["rule_id"]).upper(), relative, item[IDENTITY_KEY])
            if identity not in known:
                new.add(id(item))
        return new
    summary["config_diff_basis"] = "changed_files"
    if not machine_output:
        console.print(
            "[muted]--diff: the base's agent configs and workflows could not be "
            "compared; every agent-config and publish-job finding in a changed "
            "file counts as new.[/muted]"
        )
    changed = set()
    for entry in changed_ranges or ():
        if isinstance(entry, dict) and entry.get("file"):
            changed.add(pathlib.Path(os.path.abspath(top / entry["file"])))
    new = set()
    for item in items:
        lexical = pathlib.Path(os.path.abspath(str(item.get("file") or "")))
        candidates = {lexical, pathlib.Path(os.path.realpath(lexical))}
        candidates.update(link_components(lexical, top))
        if candidates & changed:
            new.add(id(item))
    return new


def _policy_base_baseline(project_root):
    """Under ``SKYLOS_POLICY_BASE`` (pull-request CI), the baseline the base
    commit holds: supply-chain trust-boundary findings are baselined only
    when it lists them too, so a pull request cannot excuse its own."""
    import os

    from skylos.config import POLICY_BASE_ENV_VAR

    ref = str(os.environ.get(POLICY_BASE_ENV_VAR) or "").strip()
    if not ref:
        return {}, None
    from skylos.core.baseline_source import load_git_baseline

    baseline, receipt = load_git_baseline(project_root, ref)
    return {"policy_base": True, "policy_baseline": baseline}, receipt


def _note_policy_base_baseline(result, receipt, console, machine_output):
    if receipt is None:
        return
    summary = result.setdefault("analysis_summary", {})
    record = summary.setdefault("baseline_policy_base", {"not_honoured": 0})
    record["status"] = receipt.get("status")
    record["error"] = receipt.get("error")
    count = int(record.get("not_honoured") or 0)
    if count and not machine_output:
        console.print(
            f"[warn]Baseline: {count} supply-chain finding(s) not in the policy "
            "base commit's baseline counted as new.[/warn]"
        )


def _record_baseline_rule_coverage(result, baseline, args):
    """Which supply-chain config rules the baseline saw, and an analysis
    error when this run's ca9 can no longer decide rules the baseline
    covered (the comparison would pass without them)."""
    from skylos.core.baseline import baseline_rule_coverage
    from skylos.core.gatekeeper import BASELINE_RULE_COVERAGE_KEY
    from skylos.rules.config.agent_publish import available_rule_ids
    from skylos.rules.sca import supply_chain

    covered = baseline_rule_coverage(baseline)
    if covered is None:
        return
    summary = result.setdefault("analysis_summary", {})
    summary[BASELINE_RULE_COVERAGE_KEY] = covered
    if not getattr(args, "danger", False):
        return
    lost = sorted(set(covered) - available_rule_ids(supply_chain.load_ca9_api()))
    if not lost:
        return
    result.setdefault("analysis_errors", []).append(
        {
            "kind": "supply_chain_check_unavailable",
            "component": "supply_chain",
            "message": (
                f"The baseline covers {', '.join(lost[:4])} but this run could not "
                "check them: ca9 is not installed or too old. Upgrade ca9 "
                "(pip install -U ca9) and rerun."
            ),
            "severity": "HIGH",
        }
    )
    summary["analysis_error_count"] = len(result["analysis_errors"])


@scan_type_check_exit
def _run_scan_command(
    argv: Sequence[str],
    *,
    cli_module: ModuleType,
    parser,
    args,
    progress_stack: ExitStack,
) -> None:
    """
    Run the main scan command after top-level CLI dispatch.

    Calls: skylos/analyzer.py analyze; skylos/core/gatekeeper.py run_gate_interaction;
        skylos/api/__init__.py upload_report; skylos/ui/nudge.py pick_nudge.

    Called from: skylos/cli.py _run_scan_command.
    """
    INTERACTIVE_AVAILABLE = cli_module.INTERACTIVE_AVAILABLE
    Progress = cli_module.Progress
    Rule = cli_module.Rule
    SpinnerColumn = cli_module.SpinnerColumn
    TextColumn = cli_module.TextColumn
    _apply_display_filters = cli_module._apply_display_filters
    _apply_rule_selection = cli_module._apply_rule_selection
    _attach_upload_project_context = cli_module._attach_upload_project_context
    _build_main_scan_context = cli_module._build_main_scan_context
    _concise_scan_exit_code = cli_module._concise_scan_exit_code
    _emit_github_annotations = cli_module._emit_github_annotations
    _format_concise_results = cli_module._format_concise_results
    _finish_formatted_scan = cli_module._finish_formatted_scan
    _generate_llm_report = cli_module._generate_llm_report
    _get_sarif_exporter_class = cli_module._get_sarif_exporter_class
    _is_ci = cli_module._is_ci
    _is_main_machine_output = cli_module._is_main_machine_output
    _is_tty = cli_module._is_tty
    _precommit_finding_targets_report_file = (
        cli_module._precommit_finding_targets_report_file
    )
    _print_main_scan_banner = cli_module._print_main_scan_banner
    _print_main_upload_manifest = cli_module._print_main_upload_manifest
    _print_upload_destination = cli_module._print_upload_destination
    _print_upload_receipt = cli_module._print_upload_receipt
    _refuse_mismatched_upload = cli_module._refuse_mismatched_upload
    _resolve_upload_destination = cli_module._resolve_upload_destination
    _render_upload_failure = cli_module._render_upload_failure
    _run_pre_analysis_steps = cli_module._run_pre_analysis_steps
    _selected_rule_prerequisite_ids = cli_module._selected_rule_prerequisite_ids
    _strict_scan_exit_code = cli_module._strict_scan_exit_code
    _write_pretty_report_output = cli_module._write_pretty_report_output
    _write_rich_report_output = cli_module._write_rich_report_output
    comment_out_unused_function = cli_module.comment_out_unused_function
    comment_out_unused_import = cli_module.comment_out_unused_import
    inquirer = cli_module.inquirer
    interactive_selection = cli_module.interactive_selection
    json = cli_module.json
    logging = cli_module.logging
    pathlib = cli_module.pathlib
    print_badge = cli_module.print_badge
    remove_unused_function = cli_module.remove_unused_function
    remove_unused_import = cli_module.remove_unused_import
    render_pretty_results = cli_module.render_pretty_results
    render_results = cli_module.render_results
    run_analyze = cli_module.run_analyze
    run_gate_interaction = cli_module.run_gate_interaction
    subprocess = cli_module.subprocess
    sys = cli_module.sys
    upload_report = cli_module.upload_report

    if getattr(args, "scan_publisher_changes", False) or getattr(args, "sca_threat_intel", False):
        args.sca = True
    if getattr(args, "jobs", None) is not None and args.jobs < 0:
        parser.error("--jobs must be >= 0 (0 = auto, 1 = sequential)")
    if getattr(args, "max_file_size", None) is not None and args.max_file_size <= 0:
        parser.error("--max-file-size must be a positive integer (bytes)")
    if getattr(args, "file_timeout", None) is not None and args.file_timeout < 0:
        parser.error("--file-timeout must be >= 0 (seconds; 0 disables timeout)")
    if getattr(args, "no_upload", False):
        # --no-upload always wins over --upload, with or without --gate.
        args.upload = False
    if getattr(args, "diff_mode", "lines") == "impact":
        if not getattr(args, "diff", None):
            parser.error("--diff-mode impact requires --diff")
        if getattr(args, "diff_base", None):
            parser.error("--diff-mode impact requires a full head scan; use --diff without --diff-base")
    if args.upload and (args.diff or args.diff_base):
        parser.error(
            "diff-scoped results cannot be uploaded as a full scan; "
            "run a separate scan without --diff or --diff-base to upload"
        )
    done_receipt = None
    if getattr(args, "done_receipt", None):
        if not args.upload:
            parser.error("--done-receipt is sent with an upload; add --upload")
        from skylos.done.receipt import load_receipt_for_upload

        done_receipt, receipt_error = load_receipt_for_upload(
            args.done_receipt, args.path[0]
        )
        if receipt_error:
            parser.error(receipt_error)
    regression_replay = None
    if getattr(args, "regression_replay", None):
        if not args.upload:
            parser.error("--regression-replay is sent with an upload; add --upload")
        from skylos.api._pr_eval_receipts import load_regression_replay_for_upload

        regression_replay, replay_error = load_regression_replay_for_upload(
            args.regression_replay
        )
        if replay_error:
            parser.error(replay_error)
    gitlab_output = getattr(args, "format", "rich") == "gitlab"
    if getattr(args, "baseline_ref", None) is not None:
        args.baseline = True
    if getattr(args, "tui", False):
        if getattr(args, "output", None):
            parser.error(
                "--tui is screen-only; use --format pretty --output for a file report"
            )
        if not _is_tty():
            parser.error("--tui requires an interactive terminal")
    if getattr(args, "interactive", False) and not _is_tty():
        parser.error(
            "--interactive requires an interactive terminal; without one, preview "
            "edits with 'skylos clean PATH --dry-run' and apply them with --apply"
        )
    args._explicit_upload_requested = bool(getattr(args, "upload", False))

    try:
        with redirect_stdout(sys.stderr) if gitlab_output else nullcontext():
            context = _build_main_scan_context(args)
    except cli_module.ConfigError as exc:
        cli_module._exit_config_error(parser, args, str(exc))

    project_root = context.project_root
    logger = context.logger
    console = context.console
    final_exclude_folders = context.final_exclude_folders
    config = context.config
    config_file = context.config_file
    required_config_rules = _required_config_rules(args, config)
    report_scope_options = _report_scope_options(args, config)
    machine_output = _is_main_machine_output(args)
    from skylos.commands.project_context import command_project_context

    # Cloud credentials and git metadata belong to the scanned repository,
    # even when an absolute target was passed from another working directory.
    raw_upload_report = upload_report
    raw_resolve_destination = _resolve_upload_destination
    raw_print_destination = _print_upload_destination

    def upload_report(*upload_args, **upload_kwargs):
        with command_project_context(project_root):
            return raw_upload_report(*upload_args, **upload_kwargs)

    def _resolve_upload_destination(root):
        with command_project_context(root):
            return raw_resolve_destination(root)

    def _print_upload_destination(output_console, root, destination):
        with command_project_context(root):
            return raw_print_destination(output_console, root, destination)

    if args.upload and not getattr(args, "_cloud_command", False):
        from skylos.commands.cloud_cmd import _ensure_connected

        with command_project_context(project_root):
            if not _ensure_connected(cli_module, project_root, machine_output=machine_output):
                raise SystemExit(1)
    explicit_rich_upload = (
        getattr(args, "_explicit_upload_requested", False)
        and getattr(args, "format", "rich") == "rich"
        and not machine_output
    )
    selected_prerequisite_ids = _selected_rule_prerequisite_ids(args.select)
    if _print_main_scan_banner(args, console, final_exclude_folders):
        return
    if explicit_rich_upload:
        console.print(
            "[muted]Analyzing locally; Cloud upload starts after the scan completes.[/muted]"
        )

    from skylos.ui.scan_progress_output import scan_progress_output

    human_report = (
        not machine_output and getattr(args, "format", "rich") in {"rich", "pretty"}
    )
    scan_progress = progress_stack.enter_context(
        scan_progress_output(
            console,
            mode=getattr(args, "progress", "auto"),
            human=human_report,
            stream=sys.stderr,
            project_root=project_root,
        )
    )
    with redirect_stdout(sys.stderr) if gitlab_output else nullcontext():
        pre_analysis = _run_pre_analysis_steps(args, project_root, console)
    pytest_fixtures_ok = pre_analysis.pytest_fixtures_ok
    custom_rules_data = pre_analysis.custom_rules_data
    changed_files = pre_analysis.changed_files
    trace_file = pre_analysis.trace_file
    changed_file_scope_options = _changed_file_scope_options(
        args, config, changed_files
    )

    from skylos.cloud.gitlab import cli_full_scan

    gitlab_full_scan = cli_full_scan(
        args, config, project_root, changed_files=changed_files
    )

    from skylos.core.review_decisions import review_scan_requirements

    review_context_needed, review_proofs_needed = review_scan_requirements(project_root)
    include_review_context = bool(args.upload) or review_context_needed
    include_review_proofs = bool(args.upload) or review_proofs_needed

    try:
        if len(args.path) > 1:
            scan_path = args.path
        else:
            scan_path = args.path[0]

        analysis_profile_summary = None

        def call_main_analysis(progress_callback=None):
            need_bulk_context = bool(
                args.upload
                or getattr(args, "ai_review", False)
                or getattr(args, "interactive", False)
                or getattr(args, "fix", False)
                or (args.json and not getattr(args, "json_ci", False))
            )
            direct_dict_kwargs = (
                {
                    "_return_dict": True,
                    "_include_bulk_context": need_bulk_context,
                }
                if run_analyze is getattr(cli_module, "_REAL_RUN_ANALYZE", None)
                else {}
            )
            return run_analyze(
                scan_path,
                all_advice=bool(
                    getattr(args, "all_advice", False) or getattr(args, "select", None)
                ),
                conf=args.confidence,
                enable_secrets=bool(args.secrets),
                enable_danger=bool(args.danger),
                enable_quality=bool(args.quality),
                enable_ai_defects=bool(getattr(args, "ai_defects", False)),
                enable_dead_code=not getattr(args, "no_dead_code", False),
                exclude_folders=list(final_exclude_folders),
                progress_callback=progress_callback,
                custom_rules_data=custom_rules_data,
                changed_files=changed_files,
                dependency_bump_diff_base=getattr(
                    pre_analysis, "dependency_bump_diff_base", None
                ),
                grep_verify=not getattr(args, "no_grep_verify", False),
                enable_sca=bool(args.sca),
                trace_file=trace_file,
                config_file=config_file,
                required_config_rules=required_config_rules,
                include_review_proofs=include_review_proofs,
                include_review_context=include_review_context,
                **report_scope_options,
                **changed_file_scope_options,
                **_config_scope_options(args, config),
                **direct_dict_kwargs,
            )

        def run_main_analysis(progress_callback=None):
            nonlocal analysis_profile_summary
            if not (
                getattr(args, "profile", False)
                or getattr(args, "profile_output", None) is not None
            ):
                return call_main_analysis(progress_callback)

            from skylos.core.analysis_profile import (
                profile_scan,
                render_profile,
                write_profile_output,
            )

            scanner_failed = True
            try:
                with profile_scan(True) as profile:
                    result_json = call_main_analysis(
                        profile.progress_callback(progress_callback)
                    )
                scanner_failed = False
                return result_json
            finally:
                # The profiling context has stopped before formatting or I/O.
                # An output failure never replaces an active scanner exception.
                analysis_profile_summary = profile.summary()
                render_profile(analysis_profile_summary)
                output_path = getattr(args, "profile_output", None)
                if output_path is not None:
                    try:
                        write_profile_output(analysis_profile_summary, output_path)
                    except OSError as exc:
                        print(f"Skylos profile output unavailable: {exc}", file=sys.stderr)
                        if not scanner_failed:
                            args._profile_output_failed = True

        def run_main_analysis_with_notice(progress_callback=None):
            try:
                return run_main_analysis(progress_callback)
            except KeyboardInterrupt:
                if explicit_rich_upload:
                    console.print(
                        "[warn]Scan interrupted before upload; no Cloud scan was created.[/warn]"
                    )
                    raise SystemExit(130) from None
                raise

        quiet_analysis_output = (
            machine_output or getattr(args, "format", "rich") == "pretty"
        )

        # The analyzer logs progress ("Analyzing 7 files...") at INFO through
        # the root logger, timestamps included; only --verbose shows it.
        analyzer_logger = logging.getLogger("Skylos")
        analyzer_logger_level = analyzer_logger.level
        if quiet_analysis_output or not getattr(args, "verbose", False):
            analyzer_logger.setLevel(logging.WARNING)
        try:
            with (
                _scoped_runtime_overrides(args),
                redirect_stdout(sys.stderr) if gitlab_output else nullcontext(),
            ):
                result_json = run_main_analysis_with_notice(scan_progress)
        finally:
            analyzer_logger.setLevel(analyzer_logger_level)

        if scan_progress is not None:
            scan_progress.reporting()
        result = result_json if isinstance(result_json, dict) else json.loads(result_json)
        del result_json
        if getattr(args, "type_check", False):
            if scan_progress is not None:
                scan_progress.reporting("Running type checker")
            import os
            import sys

            from skylos.typecheck.cli import attach_type_check, render_type_check

            type_base = (
                os.environ.get("SKYLOS_DIFF_BASE")
                or getattr(args, "diff_base", None)
                or getattr(args, "diff", None)
            )
            if type_base == "auto":
                type_base = cli_module.auto_diff_base_ref()
            report = attach_type_check(
                result, args, path=args.path[0], base_ref=type_base,
            )
            print(render_type_check(report), file=sys.stderr)
            if scan_progress is not None:
                scan_progress.reporting()
        if analysis_profile_summary is not None:
            result["profiling"] = analysis_profile_summary

        rules_receipt = getattr(pre_analysis, "custom_rules_coverage", None)
        if isinstance(rules_receipt, dict):
            rules_receipt = dict(rules_receipt)
            if rules_receipt.get("status") == "complete" and rules_receipt.get("rule_count", 0):
                if not args.quality:
                    rules_receipt.update(status="not_scanned", reason="quality_not_enabled")
                elif not (result.get("analysis_summary", {}).get("languages") or {}).get("Python"):
                    rules_receipt.update(status="unsupported", reason="no_python_custom_rule_targets")
            result.setdefault("analysis_summary", {})["custom_rules_coverage"] = rules_receipt
            if rules_receipt.get("status") == "unavailable":
                warning = {
                    "kind": "custom_rules_unavailable", "file": str(project_root),
                    "message": "Cloud custom rules could not be loaded; those rules were not checked.",
                }
                required = ((config.get("gate") or {}).get("coverage") or {}).get("required", [])
                if isinstance(required, list) and "custom_rules" in required:
                    warning.update(rule_id="SKY-ANALYSIS-INCOMPLETE", severity="HIGH")
                    result.setdefault("analysis_errors", []).append(warning)
                    result.setdefault("analysis_summary", {})["analysis_error_count"] = len(result["analysis_errors"])
                else:
                    result.setdefault("analysis_warnings", []).append(warning)
                if not machine_output:
                    console.print("[warn]Cloud custom rules unavailable; those rules were not checked.[/warn]")

        grep_report = (result.get("analysis_summary") or {}).get("grep_verify") or {}
        if (
            not machine_output
            and getattr(args, "format", "rich") in {"rich", "pretty"}
            and grep_report.get("backend") in {"in_process", "serial_grep"}
        ):
            console.print(
                "[warn]ripgrep (rg) unavailable to Skylos; using fallback "
                "verification. For faster scans, install ripgrep and ensure "
                f"rg is on PATH: {RIPGREP_INSTALL_URL}[/warn]"
            )

        if getattr(args, "sca", False) and "dependency_vulnerabilities" not in result:
            try:
                from skylos.rules.sca.vulnerability_scanner import scan_dependencies

                sca_findings = scan_dependencies(project_root)
                if sca_findings:
                    from skylos.analyzer import _npm_import_usage_summary

                    result.setdefault("analysis_summary", {}).update(
                        _npm_import_usage_summary(project_root, sca_findings, ())
                    )
                    try:
                        from skylos.rules.sca.reachability import (
                            enrich_with_reachability,
                        )

                        sca_findings = enrich_with_reachability(
                            sca_findings, project_root
                        )
                    except (ImportError, OSError, RuntimeError, ValueError) as exc:
                        logger.debug("SCA reachability enrichment failed: %s", exc)
                    result["dependency_vulnerabilities"] = sca_findings
                    result.setdefault("analysis_summary", {})["sca_count"] = len(
                        sca_findings
                    )
            except Exception as e:
                if args.verbose:
                    console.print(f"[warn]SCA scan error: {e}[/warn]")

        if getattr(args, "sca_threat_intel", False):
            from skylos.rules.sca.threat_intel import enrich_with_threat_context

            threat_receipt = enrich_with_threat_context(
                result.get("dependency_vulnerabilities") or [], project_root
            )
            result.setdefault("analysis_summary", {})["sca_threat_intel"] = threat_receipt
            if not machine_output and threat_receipt.get("status") in {"partial", "unknown"}:
                if threat_receipt.get("reason") == "ca9_threat_context_unavailable_requires_0_9_0":
                    console.print(
                        "[warn]EPSS/CISA KEV context unavailable: install ca9>=0.9.0 "
                        "when released. CVEs and gate decisions are unchanged.[/warn]"
                    )
                else:
                    console.print(
                        "[warn]EPSS/CISA KEV context is partly stale or unknown; "
                        "check the provider dates. CVEs and gate decisions are unchanged.[/warn]"
                    )

        if getattr(args, "scan_publisher_changes", False):
            try:
                from skylos.rules.sca.publisher_changes import scan_publisher_changes

                publisher_scan = scan_publisher_changes(project_root, enabled=True)
                result["publisher_change_findings"] = list(publisher_scan.findings)
                summary = result.setdefault("analysis_summary", {})
                summary["publisher_change_count"] = len(publisher_scan.findings)
                receipt = dict(publisher_scan.receipt)
                receipt["warnings"] = list(publisher_scan.warnings)
                summary["publisher_change_scan"] = receipt
            except Exception as exc:
                result["publisher_change_findings"] = []
                summary = result.setdefault("analysis_summary", {})
                summary["publisher_change_count"] = 0
                summary["publisher_change_scan"] = {
                    "status": "incomplete",
                    "complete": False,
                    "reason": "scanner_exception",
                    "error_type": type(exc).__name__,
                }
                logger.debug("npm publisher scan failed", exc_info=True)

        supply_chain_base = getattr(args, "diff", None) or getattr(
            args, "diff_base", None
        )
        if supply_chain_base == "auto":
            from skylos.core.ci_env import auto_diff_base_ref

            supply_chain_base = auto_diff_base_ref()
        if supply_chain_base and (
            getattr(args, "sca", False) or getattr(args, "danger", False)
        ):
            _add_supply_chain_diff_findings(
                result, project_root, supply_chain_base, args, config
            )

        changed_ranges = None
        if getattr(args, "diff", None):
            from skylos.cicd.review import (
                get_changed_line_ranges,
                filter_findings_to_diff,
            )
            from skylos.core.file_discovery import find_git_root

            base_ref = args.diff
            if base_ref == "auto":
                from skylos.core.ci_env import auto_diff_base_ref

                base_ref = auto_diff_base_ref()

            diff_root = find_git_root(project_root) or project_root
            try:
                changed_ranges = get_changed_line_ranges(
                    base_ref,
                    cwd=diff_root,
                    raise_on_error=True,
                    include_deletion_anchors=False,
                    # Local runs must see uncommitted work: compare the merge
                    # base with the working tree (committed + staged + unstaged)
                    # and treat untracked files as fully changed.
                    include_working_tree=True,
                )
            except ValueError as exc:
                cli_module._exit_diff_unavailable(args, str(exc))

            if getattr(args, "diff_mode", "lines") == "impact" and not getattr(
                args, "no_dead_code", False
            ):
                from skylos.core.pr_impact import annotate_dead_code_impact

                impact_logs = nullcontext()
                if quiet_analysis_output or not getattr(args, "verbose", False):
                    impact_logs = quiet_analyzer_logs()
                with impact_logs:
                    annotate_dead_code_impact(
                        result, scan_path, project_root=project_root, base_ref=base_ref,
                        config=config, confidence=args.confidence,
                        config_file=config_file,
                        exclude_folders=final_exclude_folders,
                        grep_verify=not args.no_grep_verify,
                    )

        if args.pytest_fixtures:
            report_path = project_root / ".skylos_unused_fixtures.json"

            if pytest_fixtures_ok is False:
                result["unused_fixtures"] = []
                result["unused_fixtures_counts"] = {}
            elif report_path.exists():
                try:
                    data = json.loads(report_path.read_text(encoding="utf-8"))
                    fixtures = data.get("unused_fixtures", []) or []
                    counts = data.get("counts", {}) or {}

                    p = pathlib.Path(args.path[0]).resolve()
                    if len(args.path) == 1 and p.is_file():
                        allowed = {str(p)}
                        allowed.add(str(p.parent / "conftest.py"))
                        fixtures = [
                            f for f in fixtures if str(f.get("file")) in allowed
                        ]

                    for f in fixtures:
                        f.setdefault("confidence", 100)

                    result["unused_fixtures"] = fixtures
                    result["unused_fixtures_counts"] = counts

                except Exception as e:
                    result["unused_fixtures"] = []
                    result["unused_fixtures_counts"] = {}
                    if args.verbose and not machine_output:
                        console.print(
                            f"[warn]Could not read unused fixture report: {e}[/warn]"
                        )
            else:
                result["unused_fixtures"] = []
                result["unused_fixtures_counts"] = {}

        if changed_files is not None:
            from skylos.core.file_discovery import find_git_root

            diff_root = find_git_root(project_root) or project_root
            for category in (*_DIFF_FINDING_CATEGORIES, "suppressed"):
                items = result.get(category, [])
                if items:
                    result[category] = [
                        item
                        for item in items
                        if (category == "suppressed" and not unresolved_path_status(item))
                        or _precommit_finding_targets_report_file(
                            item, project_root, changed_files
                        )
                        or (
                            diff_root != project_root
                            and _precommit_finding_targets_report_file(
                                item, diff_root, changed_files
                            )
                        )
                        or str(item.get("rule_id", "")).upper()
                        in selected_prerequisite_ids
                        or _config_change_finding(item)
                        or item.get("kind") == "supply_chain_diff"
                    ]
            result.pop("unused_fixtures_counts", None)
            result = _apply_display_filters(result, preserve_grade=False)

        if getattr(args, "diff", None):
            from skylos.analyzer import _split_outside_diff_analysis_errors

            # Every file error left after the split below is in the changed
            # code under review, so it keeps the scan incomplete (exit 2).
            result.setdefault("analysis_summary", {})["diff_scoped"] = True

            def _diff_scope(ranges):
                return {
                    str((pathlib.Path(diff_root) / r["file"]).resolve())
                    for r in ranges
                    if isinstance(r, dict) and r.get("file")
                }

            all_errors = list(result.get("analysis_errors") or [])
            kept_errors, outside_warnings = _split_outside_diff_analysis_errors(
                all_errors, _diff_scope(changed_ranges)
            )
            if outside_warnings:
                # Only now pay for a second diff: deletion anchors keep
                # delete-only files (a removed brace can break parsing) in the
                # scope that decides whether the scan is incomplete.
                try:
                    anchored = get_changed_line_ranges(
                        base_ref,
                        cwd=diff_root,
                        raise_on_error=True,
                        include_deletion_anchors=True,
                        include_working_tree=True,
                    )
                except ValueError as exc:
                    cli_module._exit_diff_unavailable(args, str(exc))
                kept_errors, outside_warnings = _split_outside_diff_analysis_errors(
                    all_errors, _diff_scope(changed_ranges) | _diff_scope(anchored)
                )
            if outside_warnings and getattr(args, "diff_mode", "lines") != "impact":
                result["analysis_errors"] = kept_errors
                result["analysis_warnings"] = (
                    list(result.get("analysis_warnings") or []) + outside_warnings
                )
                summary = result.setdefault("analysis_summary", {})
                summary["analysis_error_count"] = len(kept_errors)
                summary["analysis_warning_count"] = len(result["analysis_warnings"])
            config_new = _config_findings_new_since_base(
                result, diff_root, base_ref, changed_ranges, console, machine_output
            )
            for category in (*_DIFF_FINDING_CATEGORIES, "suppressed"):
                items = result.get(category, [])
                if items:
                    try:
                        scoped = items
                        if category == "suppressed":
                            scoped = [row for row in items if unresolved_path_status(row)]
                            if not scoped:
                                continue
                        diff_findings = filter_findings_to_diff(
                            scoped, changed_ranges, project_root=diff_root,
                            postgres_base_ref=base_ref if category == "danger" else None,
                            include_working_tree=True,
                        )
                    except ValueError as exc:
                        cli_module._exit_diff_unavailable(args, str(exc))
                    diff_finding_ids = {
                        id(item)
                        for item in diff_findings
                        if not _config_change_finding(item)
                    } | config_new
                    result[category] = [
                        item
                        for item in items
                        if (category == "suppressed" and not unresolved_path_status(item))
                        or id(item) in diff_finding_ids
                        or item.get("report_scope") == "dependency_impact"
                        # These findings describe removed controls; their
                        # deletion anchor need not be an added source line.
                        or (
                            item.get("rule_id") == "SKY-L021"
                            and item.get("kind") == "security_regression"
                        )
                        # Base-against-head comparisons (reviewer settings
                        # removed, a config file deleted) are diff-scoped by
                        # construction and need not sit on an added line.
                        or (
                            item.get("rule_id") in {"SKY-A122", "SKY-A125"}
                            and item.get("kind") == "guardrail_tamper"
                        )
                        or item.get("kind") == "supply_chain_diff"
                        or (
                            not _config_change_finding(item)
                            and str(item.get("rule_id", "")).upper()
                            in selected_prerequisite_ids
                        )
                    ]
            # Fixture totals and aggregate grades describe the full scan, not
            # the findings visible in a diff-scoped report.
            result.pop("unused_fixtures_counts", None)
            result = _apply_display_filters(result, preserve_grade=False)
            if not changed_ranges and not machine_output:
                if any(result.get(category) for category in _DIFF_FINDING_CATEGORIES):
                    console.print(
                        f"[muted]--diff: no changed lines vs {base_ref}; "
                        "showing selected prerequisite findings.[/muted]"
                    )
                else:
                    console.print(
                        f"[muted]--diff: no changed lines vs {base_ref}; "
                        "no diff findings.[/muted]"
                    )
            elif not machine_output:
                console.print(
                    f"[brand]--diff:[/brand] filtered to {len(changed_ranges)} "
                    f"changed line ranges from {base_ref}"
                )
            if getattr(args, "diff_mode", "lines") == "impact" and not machine_output:
                impact = (result.get("analysis_summary") or {}).get("pr_impact", {})
                console.print(
                    f"[muted]PR impact: {impact.get('status', 'incomplete')}; "
                    f"{impact.get('introduced_count', 0)} newly unused findings, "
                    "including definitions outside changed lines.[/muted]"
                )

        from skylos.commands.code_health import bind_code_health_base, resolve_code_health_base

        code_health_base = getattr(args, "code_health_base", None) or getattr(args, "diff_base", None) or (
            base_ref if getattr(args, "diff", None) else None
        )
        code_health_commit = resolve_code_health_base(project_root, code_health_base)
        evidence_base = code_health_commit or code_health_base
        evidence_ranges = (
            changed_ranges
            if changed_ranges is not None and evidence_base == base_ref
            else None
        )
        from skylos.coverage.cli import attach_test_coverage, render_test_coverage

        cov_report = attach_test_coverage(
            result,
            args,
            config=config,
            project_root=project_root,
            diff_base=evidence_base,
            changed_ranges=evidence_ranges,
        )
        bind_code_health_base(cov_report, code_health_base, code_health_commit)
        if cov_report is not None and not machine_output:
            console.print(render_test_coverage(cov_report), markup=False)

        from skylos.duplication.cli import attach_duplication, render_duplication

        dup_report = attach_duplication(
            result,
            args,
            config=config,
            project_root=project_root,
            diff_base=evidence_base,
            changed_ranges=evidence_ranges,
        )
        bind_code_health_base(dup_report, code_health_base, code_health_commit)
        if dup_report is not None and not machine_output:
            console.print(render_duplication(dup_report), markup=False)

        if code_health_base and (
            changed_files is not None or getattr(args, "diff", None)
        ):
            # Diff/PR scope: size, complexity and style metrics are code health,
            # not findings. Only ones the change introduced or worsened are
            # listed (in ``code_health``), and they never count toward the gate.
            from skylos.core.file_discovery import find_git_root
            from skylos.rules.quality.code_health import (
                partition_code_health,
                resolve_merge_base,
            )

            health_root = pathlib.Path(find_git_root(project_root) or project_root)
            result = partition_code_health(
                result,
                git_root=health_root,
                base_commit=resolve_merge_base(code_health_base, health_root),
            )

        if getattr(args, "select", None):
            result = _apply_rule_selection(result, args.select)

        if args.verify and not machine_output:
            try:
                from skylos.api import verify_report

                with command_project_context(project_root):
                    vresp = verify_report(result, quiet=False)
                if vresp.get("success"):
                    console.print("[good]✓ Verified evidence attached[/good]")
                else:
                    msg = vresp.get("error") or "Verification unavailable."
                    console.print(f"[warn]{escape(str(msg))}[/warn]")
            except Exception as e:
                console.print(f"[warn]Verification failed: {escape(str(e))}[/warn]")

        prov_report = None
        result["provenance"] = None
        _skip_provenance = getattr(args, "no_provenance", False) or getattr(
            args, "concise", False
        )
        if _skip_provenance:
            # Upload-only metadata: the cloud reports this reason instead of
            # reading the missing provenance as "no agent-written code".
            result["provenance_status"] = {
                "ran": False,
                "reason": "skipped with --no-provenance"
                if getattr(args, "no_provenance", False)
                else "skipped with --concise",
            }
        if _skip_provenance and getattr(args, "upload", False) and not machine_output:
            # The upload then carries no provenance, and Skylos Cloud agent
            # rules treat "which code did agents write" as unknown.
            console.print(
                "[warn]Agent provenance skipped (--no-provenance/--concise): "
                "Skylos Cloud cannot tell which code agents wrote for this upload.[/warn]"
            )
        if not _skip_provenance:
            try:
                from skylos.reporting.provenance import (
                    analyze_provenance,
                    annotate_findings_with_provenance,
                    compute_ai_security_stats_for_report,
                )
                from skylos.api import get_git_root

                with command_project_context(project_root):
                    git_root = get_git_root()
                if not git_root:
                    raise RuntimeError("not a git repository")
                prov_base = getattr(args, "provenance_base", None)

                if scan_progress is not None:
                    scan_progress.reporting("Checking Git provenance")
                prov_report = analyze_provenance(git_root, base_ref=prov_base)

                _finding_categories = [
                    "danger",
                    "reliability",
                    "ai_defects",
                    "quality",
                    "secrets",
                    "custom_rules",
                    "unused_functions",
                    "unused_imports",
                    "unused_classes",
                    "unused_variables",
                    "unused_parameters",
                    "unused_files",
                    "dependency_vulnerabilities",
                    "publisher_change_findings",
                ]
                all_annotatable = []
                for cat in _finding_categories:
                    items = result.get(cat)
                    if items:
                        for item in items:
                            item.setdefault("category", cat)
                        all_annotatable.extend(items)

                annotate_findings_with_provenance(all_annotatable, prov_report)

                ai_stats = compute_ai_security_stats_for_report(
                    result, _finding_categories
                )
                result["ai_security_stats"] = ai_stats
                result["provenance_summary"] = prov_report.summary
                result["provenance"] = prov_report.to_dict()

                if not machine_output:
                    ai_count = ai_stats["ai_authored_findings"]
                    ai_pct = ai_stats["ai_authored_pct"]
                    if ai_count > 0:
                        console.print(
                            f"[brand]Provenance:[/brand] [red]{ai_count}[/red] of "
                            f"{ai_stats['total_findings']} findings ({ai_pct}%) are AI-authored"
                        )
                        agents = ai_stats.get("by_agent", {})
                        if agents:
                            agent_parts = [
                                f"{name}: {cnt}" for name, cnt in sorted(agents.items())
                            ]
                            console.print(
                                f"  [muted]Agents: {', '.join(agent_parts)}[/muted]"
                            )
            except Exception as e:
                result["provenance_status"] = {
                    "ran": False,
                    "reason": f"provenance analysis failed ({type(e).__name__})",
                }
                if args.verbose:
                    console.print(f"[warn]Provenance annotation failed: {e}[/warn]")

        if scan_progress is not None:
            scan_progress.reporting()
        from skylos.core.review_decisions import apply_trusted_review_decisions

        result = apply_trusted_review_decisions(
            result,
            project_root,
            include_identities=bool(args.upload),
        )
        reviewed_count = int(
            (result.get("reviewed_findings_summary") or {}).get("suppressed_count", 0)
            or 0
        )
        if reviewed_count and not machine_output:
            console.print(
                "[muted]Reviewed decisions:[/muted] "
                f"{reviewed_count} finding{'s' if reviewed_count != 1 else ''} "
                "excluded from local results (retained for audit and upload)."
            )

        if args.baseline:
            from skylos.core.baseline import load_baseline, filter_new_findings

            baseline = load_baseline(project_root)
            policy_options, policy_receipt = _policy_base_baseline(project_root)
            if "dependency_vulnerabilities" in result:
                from skylos.config import dependency_baseline_policy_locked
                from skylos.core.baseline_source import load_dependency_baseline

                dependency_baseline, dependency_source = load_dependency_baseline(
                    project_root, ref=getattr(args, "baseline_ref", None)
                )
                disabled_reason = None
                gate_config = config.get("gate")
                if args.upload:
                    disabled_reason = "upload_requires_full_findings"
                elif args.strict or (
                    isinstance(gate_config, dict) and gate_config.get("strict")
                ):
                    disabled_reason = "strict_requires_full_findings"
                elif dependency_baseline_policy_locked(config):
                    disabled_reason = "synced_policy_requires_full_findings"
                elif dependency_baseline is None:
                    disabled_reason = dependency_source["status"]
                result = filter_new_findings(
                    result,
                    baseline or {},
                    project_root=project_root,
                    dependency_baseline=dependency_baseline or {},
                    dependency_disabled_reason=disabled_reason,
                    dependency_source=dependency_source,
                    **policy_options,
                )
                if not machine_output:
                    receipt = result["analysis_summary"]["dependency_baseline"]
                    console.print(
                        f"[muted]Dependency baseline: {receipt['existing_count']} existing, "
                        f"{receipt['new_count']} remaining ({receipt['status']}).[/muted]"
                    )
            elif baseline is None:
                console.print(
                    "[warn]No baseline found. Run 'skylos baseline .' first.[/warn]"
                )
            else:
                result = filter_new_findings(
                    result, baseline, project_root=project_root, **policy_options
                )
            if baseline is not None:
                result.setdefault("analysis_summary", {})["baseline_scoped"] = True
                _record_baseline_rule_coverage(result, baseline, args)
                _note_policy_base_baseline(
                    result, policy_receipt, console, machine_output
                )

        if getattr(args, "ai_review", False):
            if scan_progress is not None:
                scan_progress.reporting("Reviewing findings")
            _run_ai_review(
                result,
                args,
                console,
                project_root=project_root,
                machine_output=machine_output,
            )
        elif getattr(args, "verify_security", False):
            if scan_progress is not None:
                scan_progress.reporting("Verifying findings")
            _verify_security_findings(
                result,
                args,
                console,
                project_root=project_root,
                machine_output=machine_output,
            )

        if scan_progress is not None:
            scan_progress.reporting()
        cli_module._attach_analysis_coverage(result, config, args)
        if isinstance(result.get("assessment"), dict):
            from skylos.reporting.assessment import compute_assessment

            result["assessment"] = compute_assessment(result)
        # This is a local report projection, decided on the full result before
        # display filters. The existing execution and Cloud gate paths still
        # evaluate and enforce their policy.
        gate_record = cli_module._gate_record(
            result, config, args, provenance=prov_report
        )
        if gate_record is not None:
            result["gate"] = gate_record
        from skylos.reporting.finding_types import (
            annotate_finding_types,
            summarize_finding_types,
        )

        annotate_finding_types(result)
        result.setdefault("analysis_summary", {})["finding_type_counts"] = (
            summarize_finding_types(result)
        )
        from skylos.reporting.advice_policy import refresh_listing_summary

        result = refresh_listing_summary(result)
        output_result = result
        display_filters = {
            key: getattr(args, key)
            for key in ("severity", "category", "file_filter")
            if getattr(args, key, None)
        }
        # Review local secrets as credential material. Keep machine reports
        # complete in CI and avoid rebuilding reports with nothing to hide.
        if (
            args.secrets
            and not getattr(args, "secrets_include_aws_key_ids", False)
            and not (
                getattr(args, "json_ci", False)
                or args.sarif
                or gitlab_output
                or args.github
                or _is_ci()
            )
            and any(
                cli_module._standalone_aws_access_key_id(finding)
                for section in ("secrets", "reviewed_findings")
                for finding in result.get(section) or ()
            )
        ):
            display_filters["secrets_credential_material_only"] = True
        if display_filters:
            output_result = _apply_display_filters(result, **display_filters)
        if args.json:
            # Only JSON output consumes this normalized, independent snapshot.
            # Other formats render output_result and upload the complete result.
            json_result = (
                _build_ci_json_payload(result)
                if getattr(args, "json_ci", False)
                else dict(result)
            )
            json_result.pop("provenance_status", None)
            if _skip_provenance and json_result.get("provenance") is None:
                json_result.pop("provenance", None)
            light_result = {
                k: v
                for k, v in json_result.items()
                if k not in _CI_JSON_OMITTED_TOP_LEVEL_KEYS
            }
            normalized_light = json.loads(json.dumps(light_result))
            json_output_result = {
                k: (
                    json_result[k]
                    if k in _CI_JSON_OMITTED_TOP_LEVEL_KEYS
                    else normalized_light[k]
                )
                for k in json_result
            }
            if display_filters:
                json_output_result = _apply_display_filters(
                    json_output_result, **display_filters
                )
            from skylos.reporting.top_risks import add_report_guidance

            add_report_guidance(
                json_output_result, project_root=project_root, config=config
            )
            display_payload = json_output_result
            if getattr(args, "json_ci", False):
                display_payload = _build_ci_json_payload(json_output_result)

        progress_stack.close()

        def upload_formatted_result(*, defer_exit=False):
            if not args.upload:
                return None, 0
            if _strict_scan_exit_code(result, args) == 2:
                receipt = {"status": "skipped", "reason": "analysis_incomplete"}
                if not defer_exit:
                    raise SystemExit(2)
                return receipt, 2
            formatted_destination = _resolve_upload_destination(project_root)
            if _refuse_mismatched_upload(None, formatted_destination):
                receipt = {"status": "skipped", "reason": formatted_destination.refusal_reason}
                if not defer_exit:
                    raise SystemExit(1)
                return receipt, 1
            _attach_upload_project_context(result, project_root)
            if done_receipt is not None:
                result["done_receipt"] = done_receipt
            if regression_replay is not None:
                result["regression_replay"] = regression_replay
            try:
                upload_resp = upload_report(
                    result,
                    is_forced=args.force,
                    # Enforce after rendering so a rejected Cloud gate still
                    # has one complete JSON report and its upload receipt.
                    strict=False,
                    quiet=True,
                    analyzer_owned=True,
                    gitlab_full_scan=gitlab_full_scan,
                )
            except Exception:
                upload_resp = {
                    "success": False,
                    "code": "UPLOAD_UNAVAILABLE",
                    "error": "Cloud upload failed before a receipt was returned",
                }
            if not isinstance(upload_resp, dict):
                upload_resp = {
                    "success": False,
                    "code": "UPLOAD_RESPONSE_INVALID",
                    "error": "Cloud upload returned no usable receipt",
                }
            receipt = _public_upload_receipt(upload_resp)
            if receipt["status"] == "uploaded" and receipt.get("url"):
                # Keep formatted stdout parseable and leave the exact saved
                # scan reachable even when the Cloud gate exits below.
                from skylos.api import BASE_URL as _cloud_base_url
                from skylos.cloud.gate_status import formatted_gate_line

                link_line = formatted_gate_line(upload_resp, _cloud_base_url)
                if link_line is None:
                    from skylos.cloud.upload_status import verification_heading

                    link_line = f"{verification_heading(upload_resp)} — Results: {receipt['url']}"
                print(link_line, file=sys.stderr)
                if formatted_destination is not None:
                    from skylos.cloud.upload_destination import (
                        branch_label,
                        project_label,
                        with_cloud_destination,
                    )

                    reported_destination = with_cloud_destination(
                        formatted_destination, upload_resp
                    )
                    print(
                        f"Skylos Cloud project: {project_label(reported_destination)}; "
                        f"branch: {branch_label(reported_destination)}",
                        file=sys.stderr,
                    )
            delivery_exit = upload_resp.get("gitlab_delivery_exit_code", 0)
            if "gitlab_delivery_exit_code" in upload_resp:
                print(upload_resp.get("gitlab_delivery_message", ""), file=sys.stderr)
            exit_code = 2 if delivery_exit == 2 else 0 if upload_resp.get("success") else 1
            cloud_gate_passed = upload_resp.get("quality_gate_passed")
            if cloud_gate_passed is None:
                cloud_gate_passed = (upload_resp.get("quality_gate") or {}).get(
                    "passed", True
                )
            if (
                cloud_gate_passed is False
                and (args.strict or args.gate)
                and not args.force
            ):
                # The upload ran quietly, so nothing else explains this exit.
                sys.stdout.flush()
                print(CLOUD_GATE_FAILED_TEXT, file=sys.stderr)
                exit_code = max(exit_code, 1)
            if exit_code and not defer_exit:
                raise SystemExit(exit_code)
            return receipt, exit_code

        if args.sarif:
            all_findings = []
            exported_records = []

            def _add(items, category, default_rule_id):
                for item in items or []:
                    exported_records.append(item)
                    f = dict(item)
                    rid = (
                        f.get("rule_id")
                        or f.get("rule")
                        or f.get("code")
                        or f.get("id")
                        or default_rule_id
                        or "SKYLOS-UNKNOWN"
                    )
                    f["rule_id"] = str(rid)
                    f["category"] = category
                    f["file_path"] = f.get("file_path") or f.get("file") or "unknown"

                    line_raw = f.get("line_number") or f.get("line") or 1
                    try:
                        line = int(line_raw)
                    except Exception:
                        line = 1

                    f["line_number"] = max(1, line)

                    f["file"] = f.get("file") or f.get("file_path") or "unknown"
                    f["line"] = f.get("line") or f.get("line_number") or 1

                    if not f.get("message"):
                        name = (
                            f.get("name") or f.get("symbol") or f.get("function") or ""
                        )
                        if category == "DEAD_CODE" and name:
                            f["message"] = f"Dead code: {name}"
                        else:
                            f["message"] = f.get("detail") or f.get("msg") or "Issue"
                    if not f.get("severity"):
                        f["severity"] = "LOW"
                    all_findings.append(f)

            _add(output_result.get("danger", []), "SECURITY", None)
            _add(output_result.get("reliability", []), "RELIABILITY", None)
            _add(output_result.get("ai_defects", []), "AI_DEFECT", None)
            _add(output_result.get("quality", []), "QUALITY", None)
            _add(output_result.get("secrets", []), "SECRET", None)
            _add(
                output_result.get("dependency_vulnerabilities", []), "DEPENDENCY", None
            )
            _add(
                output_result.get("publisher_change_findings", []),
                "PUBLISHER_CHANGE",
                "SKY-SCA-NPM-PUB001",
            )
            _add(output_result.get("custom_rules", []), "CUSTOM", None)
            _add(
                output_result.get("analysis_errors", []),
                "ANALYSIS",
                "SKY-ANALYSIS-INCOMPLETE",
            )

            _add(
                output_result.get("unused_functions", []),
                "DEAD_CODE",
                "SKYLOS-DEADCODE-UNUSED_FUNCTION",
            )
            _add(
                output_result.get("unused_imports", []),
                "DEAD_CODE",
                "SKYLOS-DEADCODE-UNUSED_IMPORT",
            )
            _add(
                output_result.get("unused_variables", []),
                "DEAD_CODE",
                "SKYLOS-DEADCODE-UNUSED_VARIABLE",
            )
            _add(
                output_result.get("unused_classes", []),
                "DEAD_CODE",
                "SKYLOS-DEADCODE-UNUSED_CLASS",
            )
            _add(
                output_result.get("unused_parameters", []),
                "DEAD_CODE",
                "SKYLOS-DEADCODE-UNUSED_PARAMETER",
            )
            _add(
                output_result.get("unused_files", []),
                "DEAD_CODE",
                "SKY-E002",
            )
            # Include canonical families not covered by the historical list
            # above. Match original records before adding transport defaults;
            # consume one occurrence at a time so repeated evidence stays.
            from skylos.reporting.finding_types import iter_result_findings
            from collections import Counter

            remaining = Counter(
                json.dumps(row, sort_keys=True) for row in exported_records
            )
            sarif_categories = {
                "dead_code": "DEAD_CODE",
                "quality": "QUALITY",
                "custom_rules": "CUSTOM",
                "security": "SECURITY",
                "secrets": "SECRET",
                "dependencies": "DEPENDENCY",
                "ai_defects": "AI_DEFECT",
                "reliability": "RELIABILITY",
            }
            for category, finding in iter_result_findings(output_result):
                key = json.dumps(finding, sort_keys=True)
                if remaining[key]:
                    remaining[key] -= 1
                else:
                    _add([finding], sarif_categories[category], None)
            for reviewed in output_result.get("reviewed_findings", []) or []:
                if isinstance(reviewed, dict):
                    _add(
                        [reviewed],
                        str(reviewed.get("category") or "QUALITY").upper(),
                        None,
                    )

            exporter = _get_sarif_exporter_class()(
                all_findings,
                tool_name="Skylos",
                analyzer_owned=True,
            )
            sarif_data = exporter.generate()
            from skylos.api._code_health_receipts import code_health_upload_receipts

            receipts = code_health_upload_receipts(output_result)
            if receipts:
                sarif_data["runs"][0].setdefault("properties", {}).update(receipts)
            grade_data = output_result.get("grade")
            if grade_data:
                sarif_data["runs"][0].setdefault("properties", {})["grade"] = grade_data
            summary = output_result.get("analysis_summary")
            if isinstance(summary, dict):
                from skylos.rules.sca.posture import UPLOAD_SUMMARY_KEYS

                coverage = {
                    key: summary[key]
                    for key in UPLOAD_SUMMARY_KEYS
                    if isinstance(summary.get(key), dict)
                }
                if coverage:
                    sarif_data["runs"][0].setdefault("properties", {})["summary"] = coverage
            if output_result.get("assessment"):
                sarif_data["runs"][0].setdefault("properties", {})["assessment"] = (
                    output_result["assessment"]
                )
            if output_result.get("gate"):
                sarif_data["runs"][0].setdefault("properties", {})["gate"] = (
                    output_result["gate"]
                )
            output_summary = output_result.get("analysis_summary") or {}
            if "finding_type_counts" in output_summary:
                run_properties = sarif_data["runs"][0].setdefault("properties", {})
                run_properties["findingTypeCounts"] = output_summary[
                    "finding_type_counts"
                ]
            import json as _json

            _write_scan_output(args.sarif, _json.dumps(sarif_data, indent=2))

        if gitlab_output:
            from skylos.core.file_discovery import find_git_root
            from skylos.reporting.gitlab import build_gitlab_report

            # GitLab resolves locations from the checkout root, even when the
            # user scans only a subdirectory or a single file. Anchor discovery
            # to the scan target, not the invoking shell's unrelated checkout.
            report_root = find_git_root(project_root) or project_root
            report = build_gitlab_report(output_result, project_root=report_root)
            report_json = json.dumps(report.findings, separators=(",", ":")) + "\n"
            if args.output:
                _write_scan_output(args.output, report_json)
            else:
                print(report_json, end="")

            for diagnostic in report.diagnostics:
                print(f"Skylos GitLab report incomplete: {diagnostic}", file=sys.stderr)
            incomplete_exit_code = _strict_scan_exit_code(result, args)
            if not report.complete or incomplete_exit_code == 2:
                if not report.diagnostics:
                    print("Skylos GitLab scan incomplete.", file=sys.stderr)
                if incomplete_exit_code == 2:
                    _finish_formatted_scan(result, config, args, provenance=prov_report)
                elif cli_module._gate_requested(args):
                    cli_module._announce_gate_stop(
                        None,
                        args,
                        "GitLab Code Quality report incomplete: "
                        + " ".join(report.diagnostics or ["see the lines above."]),
                        exit_code=2,
                    )
                raise SystemExit(2)

            with redirect_stdout(sys.stderr):
                upload_formatted_result()
                exit_code = _finish_formatted_scan(
                    result, config, args, provenance=prov_report
                )
            if exit_code:
                raise SystemExit(exit_code)
            return

        if args.json:
            incomplete_exit_code = _strict_scan_exit_code(result, args)
            upload_receipt, upload_exit_code = upload_formatted_result(defer_exit=True)
            if upload_receipt is not None:
                display_payload["upload"] = upload_receipt
            report_format = getattr(args, "report_format", None)
            if report_format:
                from skylos.reporting.report_page import render_report

                output_result_json = render_report(
                    json_output_result,
                    report_format,
                    project_root=project_root,
                    config=config,
                )
            else:
                output_result_json = json.dumps(display_payload)
            if args.output:
                _write_scan_output(args.output, output_result_json)
                if report_format:
                    verdict = (json_output_result.get("issue_summary") or {}).get(
                        "verdict"
                    ) or {}
                    print(
                        f"Report written to {args.output}: {verdict.get('text', '')}",
                        file=sys.stderr,
                    )
            elif report_format:
                print(output_result_json, end="")
            else:
                print(output_result_json)

            if incomplete_exit_code == 2:
                # Incomplete scans never upload; still state the verdict.
                _finish_formatted_scan(result, config, args, provenance=prov_report)
                raise SystemExit(incomplete_exit_code)
            if upload_exit_code:
                raise SystemExit(upload_exit_code)

            exit_code = _finish_formatted_scan(
                result, config, args, provenance=prov_report
            )
            if exit_code:
                raise SystemExit(exit_code)
            return

        if args.concise:
            from skylos.core.gatekeeper import sca_coverage_warnings

            for warning in sca_coverage_warnings(result):
                print(warning, file=sys.stderr)
            display_result = output_result
            _cli_limit = getattr(args, "limit", None)

            concise_output = _format_concise_results(
                display_result,
                root_path=project_root,
                limit=_cli_limit,
            )
            if args.output:
                _write_scan_output(args.output, concise_output)
            elif concise_output:
                print(concise_output, end="")

            upload_formatted_result()

            exit_code = _concise_scan_exit_code(
                result,
                config,
                args,
                display_result=display_result,
                provenance=prov_report,
            )
            if exit_code:
                raise SystemExit(exit_code)
            return

        if args.llm:
            llm_report = _generate_llm_report(
                output_result,
                project_root,
                expand_advice=bool(getattr(args, "expand_advice", False)),
                **(
                    {"all_advice": True}
                    if getattr(args, "all_advice", False)
                    or getattr(args, "select", None)
                    else {}
                ),
            )
            if args.output:
                _write_scan_output(args.output, llm_report)
            else:
                print(llm_report)

            upload_formatted_result()

            exit_code = _finish_formatted_scan(
                result, config, args, provenance=prov_report
            )
            if exit_code:
                raise SystemExit(exit_code)
            return

        if args.github:
            _emit_github_annotations(output_result, root_path=project_root)
            upload_formatted_result()
            exit_code = _finish_formatted_scan(
                result, config, args, provenance=prov_report
            )
            if exit_code:
                raise SystemExit(exit_code)
            return

    except DiffBaseUnavailable as exc:
        cli_module._exit_diff_unavailable(args, str(exc))
    except cli_module.ConfigError as exc:
        cli_module._exit_config_error(parser, args, str(exc))
    except Exception as e:
        if gitlab_output:
            # Exceptions can contain scanned text, credentials, or host paths.
            # Do not put them in the artifact or claim a clean/complete report.
            gitlab_failure = (
                "Skylos GitLab scan incomplete: analysis or report writing failed."
            )
            if cli_module._gate_requested(args):
                cli_module._announce_gate_stop(None, args, gitlab_failure, exit_code=2)
            else:
                print(gitlab_failure, file=sys.stderr)
            raise SystemExit(2) from None
        logger.error(f"Error during analysis: {e}")
        if cli_module._gate_requested(args):
            cli_module._announce_gate_stop(
                console, args, f"Error during analysis: {e}"[:400], exit_code=1
            )
        sys.exit(1)

    from skylos.core.gatekeeper import sca_coverage_warnings

    if not args.gate:
        for warning in sca_coverage_warnings(result):
            console.print(f"[warn]{escape(warning)}[/warn]", soft_wrap=True)
        from skylos.rules.sca.posture import POSTURE_KEY, posture_line

        posture = posture_line((result.get("analysis_summary") or {}).get(POSTURE_KEY))
        if posture:
            console.print(f"[muted]{escape(posture)}[/muted]", soft_wrap=True)

    if args.gate:
        incomplete_exit_code = _strict_scan_exit_code(result, args)
        if incomplete_exit_code == 2:
            if explicit_rich_upload:
                console.print(
                    "[bad]Scan incomplete; Cloud upload was not started.[/bad]"
                )
            render_results(
                console,
                result,
                tree=args.tree,
                root_path=project_root,
                limit=getattr(args, "limit", None),
                copy_badge=not getattr(args, "no_clipboard", False),
            )
            cli_module._print_rich_incomplete_gate(console, result, args)
            raise SystemExit(incomplete_exit_code)

        if explicit_rich_upload:
            console.print(
                "[muted]Source analysis complete; preparing Cloud upload.[/muted]"
            )

        should_upload_gate = bool(getattr(args, "upload", False)) and not bool(
            getattr(args, "no_upload", False)
        )

        gate_destination = None
        if should_upload_gate:
            gate_destination = _resolve_upload_destination(project_root)
            refusal_console = console
            if args.json:
                refusal_console = None
            if _refuse_mismatched_upload(refusal_console, gate_destination):
                raise SystemExit(1)

        if should_upload_gate and not args.json:
            _print_upload_destination(console, project_root, gate_destination)
            _print_main_upload_manifest(console, args, result)

        if should_upload_gate:
            _attach_upload_project_context(result, project_root)
            if done_receipt is not None:
                result["done_receipt"] = done_receipt
            if regression_replay is not None:
                result["regression_replay"] = regression_replay
            from skylos.api._pr_eval_collect import attach_branch_pr_eval_receipts

            attach_branch_pr_eval_receipts(
                result, project_root, done_receipt=done_receipt
            )
            upload_resp = upload_report(
                result,
                is_forced=args.force,
                strict=False,
                analyzer_owned=True,
                gitlab_full_scan=gitlab_full_scan,
                failed_gate_note=bool(args.force),
            )
            if not upload_resp.get("success"):
                _check_managed_gitlab_delivery(upload_resp)
                _render_upload_failure(console, upload_resp)
                if getattr(args, "_explicit_upload_requested", False):
                    raise SystemExit(1)
            else:
                _check_managed_gitlab_delivery(upload_resp)
                if not args.json:
                    _print_upload_receipt(console, gate_destination, upload_resp)
                cloud_gate_passed = upload_resp.get("quality_gate_passed")
                if cloud_gate_passed is None:
                    cloud_gate_passed = (upload_resp.get("quality_gate") or {}).get(
                        "passed", True
                    )
                if (
                    cloud_gate_passed is False
                    and (args.strict or args.gate)
                    and not args.force
                ):
                    console.print(
                        "\n[bold red]Quality Gate: FAILED[/bold red] (Skylos Cloud "
                        "quality gate for this upload; reasons above)"
                    )
                    raise SystemExit(1)

        if not machine_output:
            from skylos.reporting.assessment_display import dependency_coverage_lines
            from skylos.ui.scope_notes import scope_note_lines

            for note in scope_note_lines(result):
                console.print(f"[muted]{escape(note)}[/muted]")
            for note in dependency_coverage_lines(result.get("analysis_summary")):
                console.print(f"[muted]{escape(note)}[/muted]")
            # Files outside the diff that could not be analysed: named, not
            # blocking (the gate output does not render the result tables).
            from skylos.ui.rich_report import _render_analysis_warnings

            _render_analysis_warnings(
                console,
                result,
                root_path=project_root,
                limit=getattr(args, "limit", None),
            )

        exit_code = run_gate_interaction(
            result=result,
            config=config,
            strict=bool(args.strict),
            force=bool(args.force),
            summary=bool(getattr(args, "summary", False)),
            provenance=prov_report,
        )
        sys.exit(exit_code)

    if args.interactive and result.get("analysis_errors"):
        render_results(
            console,
            result,
            tree=args.tree,
            root_path=project_root,
            limit=getattr(args, "limit", None),
            copy_badge=not getattr(args, "no_clipboard", False),
        )
        cli_module._print_rich_scan_outcome(console, result, args)
        # Removing code needs every reference: a file that was not analysed
        # could still call a candidate.
        console.print(
            "[bad]Interactive removal needs a complete scan; nothing was "
            "changed. Fix or exclude the files that were not analysed and "
            "rerun.[/bad]"
        )
        raise SystemExit(2)

    if args.interactive:
        interactive_failures = 0
        unused_functions, blocked_functions = _rewritable_dead_code(
            result.get("unused_functions", []), project_root
        )
        unused_imports, blocked_imports = _rewritable_dead_code(
            result.get("unused_imports", []), project_root
        )
        _print_blocked_dead_code(console, blocked_functions + blocked_imports)

        if not (unused_functions or unused_imports):
            console.print("[good]No unused functions/imports to process.[/good]")
        else:
            selected_functions, selected_imports = interactive_selection(
                console, unused_functions, unused_imports, root_path=project_root
            )

            if selected_functions or selected_imports:
                if not args.dry_run:
                    if args.comment_out:
                        action_func_fn = comment_out_unused_function
                        action_func_imp = comment_out_unused_import
                        action_past = "Commented out"
                        action_verb = "comment out"
                    else:
                        action_func_fn = remove_unused_function
                        action_func_imp = remove_unused_import
                        action_past = "Removed"
                        action_verb = "remove"

                    if INTERACTIVE_AVAILABLE:
                        confirm_q = [
                            inquirer.Confirm(
                                "confirm",
                                message="Proceed with changes?",
                                default=False,
                            )
                        ]
                        answers = inquirer.prompt(confirm_q)
                        proceed = answers and answers.get("confirm")
                    else:
                        proceed = True

                    if proceed:
                        console.print("[warn]Applying changes…[/warn]")
                        for func in selected_functions:
                            ok = action_func_fn(
                                func["file"],
                                func["name"],
                                func["line"],
                                root_path=project_root,
                            )
                            if ok:
                                console.print(
                                    f"[good] ✓ {action_past} function:[/good] {func['name']}"
                                )
                            else:
                                interactive_failures += 1
                                console.print(
                                    f"[bad] x Failed to {action_verb} function:[/bad] {func['name']}"
                                )

                        for imp in selected_imports:
                            ok = action_func_imp(
                                imp["file"],
                                imp["name"],
                                imp["line"],
                                root_path=project_root,
                            )
                            if ok:
                                console.print(
                                    f"[good] ✓ {action_past} import:[/good] {imp['name']}"
                                )
                            else:
                                interactive_failures += 1
                                console.print(
                                    f"[bad] x Failed to {action_verb} import:[/bad] {imp['name']}"
                                )
                        if interactive_failures:
                            console.print(
                                f"[bad]Cleanup incomplete: {interactive_failures} "
                                "change(s) failed; see above.[/bad]"
                            )
                            raise SystemExit(1)
                        console.print("[good]Cleanup complete![/good]")
                    else:
                        console.print("[warn]Operation cancelled.[/warn]")
                else:
                    console.print("[warn]Dry run — no files modified.[/warn]")
            else:
                console.print("[muted]No items selected.[/muted]")

    if args.tui:
        from skylos.ui.tui import run_tui

        run_tui(output_result, root_path=project_root)
    elif not args.upload or getattr(args, "_cloud_command", False) or args.output:
        display_result = output_result
        _cli_limit = getattr(args, "limit", None)
        advice_options = {}
        if getattr(args, "expand_advice", False):
            advice_options["expand_advice"] = True
        if getattr(args, "all_advice", False) or getattr(args, "select", None):
            advice_options["all_advice"] = True
        if getattr(args, "format", "rich") == "pretty":
            render_pretty_results(
                console,
                display_result,
                root_path=project_root,
                limit=_cli_limit,
                config=config,
                **advice_options,
            )
            if args.output:
                _write_pretty_report_output(
                    args.output,
                    display_result,
                    root_path=project_root,
                    limit=_cli_limit,
                    **advice_options,
                )
        else:
            view_options = {"config": config}
            if getattr(args, "verbose", False):
                view_options["verbose"] = True
            render_results(
                console,
                display_result,
                tree=args.tree,
                root_path=project_root,
                limit=_cli_limit,
                copy_badge=not getattr(args, "no_clipboard", False),
                **advice_options,
                **view_options,
            )
            if args.output:
                _write_rich_report_output(
                    args.output,
                    display_result,
                    tree=args.tree,
                    root_path=project_root,
                    limit=_cli_limit,
                    **advice_options,
                    **view_options,
                )

    display_filtered = bool(display_filters)
    unused_total = sum(
        len(output_result.get(k, []))
        for k in (
            "unused_functions",
            "unused_imports",
            "unused_variables",
            "unused_classes",
            "unused_parameters",
            "unused_files",
        )
    )
    danger_count = len(output_result.get("danger", []) or [])
    reliability_count = len(output_result.get("reliability", []) or [])
    quality_count = len(output_result.get("quality", []) or [])
    if (
        getattr(args, "format", "rich") != "pretty"
        and not result.get("analysis_errors")
        and not getattr(args, "diff", None)
        and changed_files is None
    ):
        uncertainty_count = dead_code_uncertainty_summary(result)["count"]
        print_badge(
            unused_total,
            logging.getLogger("skylos"),
            danger_enabled=bool(danger_count),
            danger_count=danger_count,
            reliability_enabled=bool(reliability_count),
            reliability_count=reliability_count,
            quality_enabled=bool(quality_count),
            quality_count=quality_count,
            uncertainty_count=uncertainty_count,
            summary=_closing_summary(output_result, uncertainty_count),
            ai_review_line=_ai_review_closing_line(output_result),
            # The grade panel above already offered the Skylos grade badge.
            show_badge=not (
                display_filtered
                or output_result.get("assessment")
                or output_result.get("grade")
                and not args.upload
                and not args.tui
            ),
        )
        _print_upgrade_notice(console)

    if (
        getattr(args, "diff", None)
        and changed_ranges
        and not result.get("analysis_errors")
        and not any(result.get(category) for category in _DIFF_FINDING_CATEGORIES)
    ):
        console.print("[good]No issues found on changed lines.[/good]")
    elif (
        changed_files
        and not getattr(args, "diff", None)
        and not result.get("analysis_errors")
        and not any(result.get(category) for category in _DIFF_FINDING_CATEGORIES)
    ):
        console.print("[good]No issues found in changed files.[/good]")

    diff_ref = getattr(args, "diff", None) or getattr(args, "diff_base", None)
    if diff_ref and not args.tui and not result.get("analysis_errors"):
        from skylos.ui.nudge import done_tip

        if diff_ref == "auto":
            from skylos.core.ci_env import auto_diff_base_ref

            diff_ref = auto_diff_base_ref()
        tip = done_tip(diff_ref, project_root)
        if tip:
            # One unbroken line, so the command copies cleanly.
            console.print(f"[dim]{escape(tip)}[/dim]", soft_wrap=True)

    strict_exit_code = _strict_scan_exit_code(result, args)
    if strict_exit_code and (strict_exit_code == 2 or not args.upload):
        if explicit_rich_upload:
            from skylos.core.gatekeeper import _analysis_incomplete_reasons

            reasons = _analysis_incomplete_reasons(result)
            console.print(
                "[bad]Scan incomplete; Cloud upload was not started.[/bad]"
                if reasons
                else "[bad]Scan did not pass --strict; Cloud upload was not started.[/bad]"
            )
            if reasons and result.get("analysis_errors"):
                from skylos.ui.rich_report import _render_analysis_errors

                _render_analysis_errors(
                    console,
                    result,
                    root_path=project_root,
                    limit=getattr(args, "limit", None),
                )
        # Last lines: the --strict verdict, or why the scan is incomplete.
        cli_module._print_rich_scan_outcome(console, result, args)
        raise SystemExit(strict_exit_code)
    # The --strict verdict, or what this scan did not analyse.
    cli_module._print_rich_scan_outcome(console, result, args)

    if explicit_rich_upload:
        console.print(
            "[muted]Source analysis complete; preparing Cloud upload.[/muted]"
        )

    first_fix = None
    if not args.json and getattr(args, "format", "rich") != "pretty":
        from skylos.ui.risk_view import next_fix_line

        first_fix = next_fix_line(
            output_result,
            root_path=project_root,
            config=config,
            # An upload is judged by the Cloud policy, printed after it.
            local_gate=not args.upload,
        )
    if (
        not args.json
        and getattr(args, "format", "rich") != "pretty"
        and _is_tty()
        and (not args.upload)
    ):
        total_findings = 0
        for k in (
            "unused_functions",
            "unused_imports",
            "unused_variables",
            "unused_classes",
            "unused_parameters",
            "unused_files",
            "danger",
            "reliability",
            "ai_defects",
            "quality",
            "secrets",
            "custom_rules",
            "dependency_vulnerabilities",
        ):
            total_findings += len(result.get(k, []) or [])

        if total_findings > 0:
            from skylos.ui.config_hints import terminal_config_tip
            from skylos.ui.nudge import _is_ci, _nudges_enabled

            config_tip = None
            if not _is_ci() and _nudges_enabled(project_root):
                config_tip = terminal_config_tip(output_result, project_root)
            _print_local_next_steps(
                console, project_root, first_fix=first_fix, config_tip=config_tip
            )
        elif not getattr(args, "diff", None) and changed_files is None:
            console.print()
            console.print("[good]No findings reported at current settings.[/good]")
            if not dead_code_uncertainty_summary(result)["count"]:
                console.print(
                    "[dim]Add an Analyzed with Skylos badge: [/dim][bold cyan]skylos badge[/bold cyan]"
                )
            from skylos.ui.nudge import pick_nudge

            nudge = pick_nudge(result, args, project_root)
            if nudge:
                console.print(f"\n  {nudge}")

    elif first_fix:
        console.print(f"[bold]Next:[/bold] {escape(first_fix)}", soft_wrap=True)

    forgotten = result.get("forgotten", [])
    if forgotten:
        console.print(
            "\n[bold red]Forgotten / Dead Functions (Last 30 Days)[/bold red]"
        )
        console.print("=====================================================")
        for item in forgotten:
            status = item["status"]

            if "EXPIRED" in status:
                style = "dim"
            else:
                style = "bold red"

            console.print(
                f" [{style}]{escape(str(status))}[/{style}] {escape(str(item['name']))}"
            )
            console.print(f"    └─ {escape(str(item['file']))}:{item['line']}")

    if args.upload and not args.json:
        upload_destination = _resolve_upload_destination(project_root)
        _print_upload_destination(console, project_root, upload_destination)

        if _refuse_mismatched_upload(console, upload_destination):
            raise SystemExit(1)

        # Uploads never cost credits, so the CLI never checks the balance first.
        if not getattr(args, "_cloud_command", False):
            _print_main_upload_manifest(console, args, result)
        _attach_upload_project_context(result, project_root)
        if done_receipt is not None:
            result["done_receipt"] = done_receipt
        if regression_replay is not None:
            result["regression_replay"] = regression_replay
        from skylos.api._pr_eval_collect import attach_branch_pr_eval_receipts

        attach_branch_pr_eval_receipts(
            result, project_root, done_receipt=done_receipt
        )
        cloud_command = getattr(args, "_cloud_command", False)
        if cloud_command:
            with command_project_context(project_root):
                _print_cloud_upload_start(console)
        upload_resp = upload_report(
            result,
            is_forced=args.force,
            quiet=cloud_command,
            strict=False,
            analyzer_owned=True,
            gitlab_full_scan=gitlab_full_scan,
            failed_gate_note=False,
        )

        if not upload_resp.get("success"):
            _check_managed_gitlab_delivery(upload_resp)
            _render_upload_failure(console, upload_resp)
            if getattr(args, "_explicit_upload_requested", False):
                raise SystemExit(1)
        elif cloud_command:
            _check_managed_gitlab_delivery(upload_resp)
            _print_cloud_receipt(
                console,
                project_root,
                upload_destination,
                upload_resp,
                in_ci=_is_ci(),
                done_receipt=done_receipt,
                done_note=getattr(args, "_cloud_done_note", None),
            )
            cloud_passed = upload_resp.get("quality_gate_passed")
            cloud_gate = getattr(args, "_cloud_gate", False)
            if cloud_passed is False and (args.strict or cloud_gate) and not args.force:
                _print_cloud_gate_exit(console, args)
                raise SystemExit(1)
        else:
            _check_managed_gitlab_delivery(upload_resp)
            passed = upload_resp.get("quality_gate_passed")
            if passed is None:
                passed = (upload_resp.get("quality_gate") or {}).get("passed", True)

            qg = upload_resp.get("quality_gate") or {}
            new_v = qg.get("new_violations", 0)
            if new_v > 0:
                from skylos.cloud.gate_status import new_issues_text

                text = new_issues_text(new_v, upload_resp.get("new_issue_baseline"))
                console.print(f"[bold red]  {escape(text)}[/bold red]")
            _print_failed_gate_exit_note(console, args, passed)
            _print_upload_receipt(console, upload_destination, upload_resp)

            if passed is False and (args.strict or args.gate) and not args.force:
                raise SystemExit(1)

    if strict_exit_code:
        if args.upload:
            console.print("[bad]Scan did not pass --strict.[/bad]")
            render_results(
                console,
                result,
                tree=args.tree,
                root_path=project_root,
                limit=getattr(args, "limit", None),
                copy_badge=not getattr(args, "no_clipboard", False),
            )
        raise SystemExit(strict_exit_code)

    if args.command and not args.gate:
        cmd_list = args.command
        if cmd_list[0] == "--":
            cmd_list = cmd_list[1:]

        console.print(Rule(style="brand"))
        console.print(f"[brand]Executing Deployment:[/brand] {' '.join(cmd_list)}")

        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True,
            ) as progress:
                task = progress.add_task("[cyan]Initializing deployment...", total=None)

                process = subprocess.Popen(
                    cmd_list,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="locale",
                    errors="replace",
                    bufsize=1,
                )

                for line in process.stdout:
                    line = line.strip()
                    if line:
                        progress.update(task, description=f"[cyan]{line}")
                        console.print(f"[dim]{line}[/dim]")

                process.wait()

            if process.returncode == 0:
                console.print("[bold green]✓ Deployment Successful[/bold green]")
                sys.exit(0)
            else:
                console.print(
                    f"[bold red]x Deployment Failed (Exit Code {process.returncode})[/bold red]"
                )
                sys.exit(process.returncode)

        except Exception as e:
            console.print(f"[bad]Failed to execute command: {e}[/bad]")
            sys.exit(1)
