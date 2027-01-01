from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import time
from typing import Any, Callable

from rich.console import Console
from rich.table import Table

from skylos.analysis.errors import analysis_result_incomplete
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.remediation.safety import review_only_blocker


UploadAgentRun = Callable[..., None]


def add_agent_verify_parser(
    agent_sub,
    *,
    add_model_arg,
    add_output_arg,
    add_quiet_arg,
    add_provider_arg,
    add_base_url_arg,
) -> None:
    parser = agent_sub.add_parser(
        "verify",
        help="LLM review of unused-code findings (AI-code mistakes: skylos verify)",
    )
    parser.add_argument("path", help="File or directory to analyze")
    add_model_arg(parser)
    parser.add_argument(
        "--conf",
        type=int,
        default=60,
        help="Static analysis confidence threshold",
    )
    parser.add_argument(
        "--max-verify",
        type=int,
        default=50,
        help="Max dead-code findings to review (default: 50)",
    )
    parser.add_argument(
        "--max-challenge",
        type=int,
        default=20,
        help="Max survivors to challenge with LLM (default: 20)",
    )
    parser.add_argument(
        "--no-entry-discovery",
        action="store_true",
        help="Skip entry point discovery pass",
    )
    parser.add_argument(
        "--no-survivor-challenge",
        action="store_true",
        help="Skip survivor challenge pass",
    )
    parser.add_argument(
        "--verification-mode",
        choices=["judge_all", "production"],
        default="judge_all",
        help=(
            "Dead-code verifier mode: judge_all sends nearly every refs==0 "
            "candidate for review"
        ),
    )
    jev_mode = parser.add_mutually_exclusive_group()
    jev_mode.add_argument(
        "--dead-code-review",
        choices=["llm", "jev", "jev-llm"],
        default="llm",
        help=(
            "Review mode: llm (default), jev only, or jev first with LLM "
            "fallback; Jev modes require TYPESAFE_API_KEY"
        ),
    )
    jev_mode.add_argument(
        "--jev-precheck",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    jev_mode.add_argument(
        "--jev-judge",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
    )
    add_output_arg(parser)
    add_quiet_arg(parser)
    add_provider_arg(parser)
    add_base_url_arg(parser)
    parser.add_argument(
        "--grep-workers",
        type=int,
        default=4,
        help="Number of parallel grep workers (default: 4)",
    )
    parser.add_argument(
        "--parallel-grep",
        action="store_true",
        help="Enable parallel grep execution for faster verification",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Generate removal patches for confirmed dead code",
    )
    parser.add_argument(
        "--fix-mode",
        choices=["delete", "comment"],
        default="delete",
        help="Fix mode: delete removes code, comment comments it out (default: delete)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply generated patches (use with --fix)",
    )
    parser.add_argument(
        "--pr",
        action="store_true",
        help="Create a branch, apply patches, and commit (use with --fix)",
    )
    parser.add_argument(
        "--upload",
        action="store_true",
        help=(
            "Send this run's summary (counts, model, provider, duration, "
            "commit, branch, actor) to Skylos Cloud. Off by default"
        ),
    )


def run_agent_verify_command(
    args,
    console: Console,
    *,
    model: str,
    api_key: str | None,
    provider: str | None,
    base_url: str | None,
    exclude_folders: list[str],
    upload_agent_run: UploadAgentRun,
) -> int:
    path = pathlib.Path(args.path)
    if not path.exists():
        console.print(f"[bad]Path not found: {path}[/bad]")
        return 1

    project_root = _project_root_for_path(path)
    from skylos.core.review_decisions import (
        apply_trusted_review_decisions,
        review_scan_requirements,
    )

    include_review_context, include_review_proofs = review_scan_requirements(
        project_root
    )

    console.print("[brand]Step 1/2: Running static analysis...[/brand]")
    static_result = _run_static_dead_code_scan(
        path,
        conf=args.conf,
        exclude_folders=exclude_folders,
        include_review_context=include_review_context,
        include_review_proofs=include_review_proofs,
    )
    if analysis_result_incomplete(static_result):
        console.print(
            "[bad]Static analysis did not complete; refusing to verify or "
            "generate fixes.[/bad]"
        )
        return 2
    static_result = apply_trusted_review_decisions(static_result, project_root)
    all_findings = _collect_dead_code_findings(static_result)
    reviewed_dead_code = _reviewed_dead_code_findings(static_result)
    protected_definitions = _finding_keys(reviewed_dead_code, project_root)
    defs_map = _without_reviewed_definitions(
        static_result.get("definitions", {}),
        protected_definitions,
        project_root,
    )
    # A rediscovered definition can arrive without the original finding's flags.
    protected_definitions.update(
        _finding_keys([f for f in all_findings if review_only_blocker(f)], project_root)
    )

    if not all_findings:
        console.print("[good]No dead code findings to verify![/good]")
        return 0

    console.print(f"  Found {len(all_findings)} dead code findings")
    if getattr(args, "jev_only", False):
        console.print("\n[brand]Step 2/2: Jev dead-code review...[/brand]")
    elif getattr(args, "jev_judge", False):
        console.print("\n[brand]Step 2/2: Jev review with LLM fallback...[/brand]")
    else:
        console.print("\n[brand]Step 2/2: LLM verification (4-pass)...[/brand]")

    result = _run_verification_harness(
        args,
        path,
        findings=all_findings,
        defs_map=defs_map,
        model=model,
        api_key=api_key,
        provider=provider,
        base_url=base_url,
    )
    stats = result["stats"]
    verified = result["verified_findings"]
    new_dead = result["new_dead_code"]

    if not _write_or_print_verify_result(args, console, result):
        return 2
    _print_verify_summary(args, console, result, stats, verified, new_dead)
    _print_net_result(console, stats, jev_only=bool(getattr(args, "jev_only", False)))

    if getattr(args, "fix", False):
        _handle_verify_fixes(
            args,
            console,
            path,
            defs_map=defs_map,
            verified=verified,
            new_dead=new_dead,
            protected_definitions=protected_definitions,
        )

    upload_agent_run(
        "verify",
        requested=bool(getattr(args, "upload", False)),
        summary={
            "total_findings": stats["total_findings"],
            "verified_true_positive": stats["verified_true_positive"],
            "verified_false_positive": stats["verified_false_positive"],
            "entry_points_discovered": stats["entry_points_discovered"],
            "llm_calls": stats["llm_calls"],
            "elapsed_seconds": stats["elapsed_seconds"],
        },
        model=model,
        provider=provider,
        duration_seconds=stats.get("elapsed_seconds"),
    )
    return 0


def _run_static_dead_code_scan(
    path: pathlib.Path,
    *,
    conf: int,
    exclude_folders: list[str],
    include_review_context: bool = False,
    include_review_proofs: bool = False,
) -> dict[str, Any]:
    from skylos.analyzer import analyze as run_static

    options = {
        "conf": conf,
        "enable_danger": False,
        "enable_quality": False,
        "enable_secrets": False,
        "exclude_folders": exclude_folders,
    }
    if include_review_proofs:
        options["include_review_proofs"] = True
    if include_review_context:
        options["include_review_context"] = True
    raw = run_static(str(path), **options)
    return json.loads(raw) if isinstance(raw, str) else raw


def _collect_dead_code_findings(static_result: dict[str, Any]) -> list[dict[str, Any]]:
    from skylos.deadcode.collect import collect_dead_code_findings

    return collect_dead_code_findings(static_result)


def _reviewed_dead_code_findings(
    static_result: dict[str, Any],
) -> list[dict[str, Any]]:
    return [
        finding
        for finding in static_result.get("reviewed_findings", []) or []
        if isinstance(finding, dict)
        and str(finding.get("category") or "").upper() == "DEAD_CODE"
    ]


def _finding_key(
    finding: dict[str, Any],
    project_root: pathlib.Path,
) -> tuple[str, str] | None:
    from skylos.core.review_decisions import normalize_repo_path

    file_path = normalize_repo_path(
        finding.get("file_path") or finding.get("file"),
        project_root,
        allow_absolute=True,
    )
    name = str(
        finding.get("full_name") or finding.get("symbol") or finding.get("name") or ""
    ).strip()
    if file_path is None or not name:
        return None
    return file_path, name


def _finding_keys(
    findings: list[dict[str, Any]],
    project_root: pathlib.Path,
) -> set[tuple[str, str]]:
    return {
        key
        for finding in findings
        if (key := _finding_key(finding, project_root)) is not None
    }


def _without_reviewed_definitions(
    defs_map: Any,
    protected_definitions: set[tuple[str, str]],
    project_root: pathlib.Path,
) -> dict[str, Any]:
    if not isinstance(defs_map, dict) or not protected_definitions:
        return defs_map if isinstance(defs_map, dict) else {}

    active: dict[str, Any] = {}
    for name, info in defs_map.items():
        definition = info if isinstance(info, dict) else {}
        key = _finding_key(
            {
                "file": definition.get("file"),
                "full_name": name,
            },
            project_root,
        )
        if key not in protected_definitions:
            active[name] = info
    return active


def _run_verification_harness(
    args,
    path: pathlib.Path,
    *,
    findings: list[dict[str, Any]],
    defs_map: dict[str, Any],
    model: str,
    api_key: str | None,
    provider: str | None,
    base_url: str | None,
) -> dict[str, Any]:
    from skylos.llm.harness import run_verification_harness

    harness_result = run_verification_harness(
        findings=findings,
        defs_map=defs_map,
        project_root=str(_project_root_for_path(path)),
        model=model,
        api_key=api_key,
        provider=provider,
        base_url=base_url,
        max_verify=args.max_verify,
        max_challenge=args.max_challenge,
        enable_entry_discovery=not args.no_entry_discovery,
        enable_survivor_challenge=not args.no_survivor_challenge,
        quiet=getattr(args, "quiet", False),
        verification_mode=getattr(args, "verification_mode", "judge_all"),
        jev_precheck=bool(getattr(args, "jev_precheck", False)),
        jev_judge=bool(getattr(args, "jev_judge", False)),
        jev_only=bool(getattr(args, "jev_only", False)),
        grep_workers=getattr(args, "grep_workers", 4),
        parallel_grep=bool(
            getattr(args, "parallel_grep", False) or getattr(args, "fix", False)
        ),
    )
    result = harness_result.output
    harness_summary = harness_result.run.summary_dict()
    result["harness"] = harness_summary
    return result


def _write_or_print_verify_result(
    args, console: Console, result: dict[str, Any]
) -> bool:
    if args.format != "json":
        return True

    output = json.dumps(result, indent=2, default=str)
    if args.output:
        if not write_text_no_symlink(args.output, output, encoding="utf-8"):
            console.print(
                "[bad]Cannot safely write output: use a writable regular file "
                "with no symlinks or hard links and an existing parent directory.[/bad]"
            )
            return False
        console.print(f"[dim]Written to {args.output}[/dim]")
    else:
        print(output)
    return True


def _print_verify_summary(
    args,
    console: Console,
    result: dict[str, Any],
    stats: dict[str, Any],
    verified: list[dict[str, Any]],
    new_dead: list[dict[str, Any]],
) -> None:
    if args.format == "json":
        return

    console.print("\n[brand]Verification Summary[/brand]")
    summary_table = Table(expand=False)
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="bold")
    summary_table.add_row("Total findings", str(stats["total_findings"]))
    summary_table.add_row(
        "Confirmed dead (TRUE_POSITIVE)",
        f"[red]{stats['verified_true_positive']}[/red]",
    )
    summary_table.add_row(
        "False positives removed",
        f"[green]{stats['verified_false_positive']}[/green]",
    )
    summary_table.add_row("Uncertain", str(stats["uncertain"]))
    if getattr(args, "jev_precheck", False):
        summary_table.add_row(
            "Jev agreed / broad verifier skipped",
            str(stats.get("jev_agreed", 0)),
        )
        summary_table.add_row(
            "Jev disagreement / uncertain / unavailable",
            " / ".join(
                str(stats.get(key, 0))
                for key in ("jev_disagreed", "jev_uncertain", "jev_unavailable")
            ),
        )
    elif getattr(args, "jev_judge", False):
        summary_table.add_row(
            "Jev judged unused / used (LLM skipped)",
            " / ".join(
                str(stats.get(key, 0))
                for key in ("jev_agreed", "jev_judged_retained")
            ),
        )
        summary_table.add_row(
            (
                "Jev uncertain / unavailable (unverified)"
                if getattr(args, "jev_only", False)
                else "Jev uncertain / unavailable (LLM fallback)"
            ),
            " / ".join(
                str(stats.get(key, 0))
                for key in ("jev_uncertain", "jev_unavailable")
            ),
        )
    summary_table.add_row(
        "Entry points discovered",
        str(stats["entry_points_discovered"]),
    )
    summary_table.add_row(
        "Survivors challenged",
        str(stats["survivors_challenged"]),
    )
    summary_table.add_row(
        "New dead code found",
        f"[red]{stats['survivors_reclassified_dead']}[/red]",
    )
    summary_table.add_row("LLM calls", str(stats["llm_calls"]))
    summary_table.add_row("Time", f"{stats['elapsed_seconds']}s")
    console.print(summary_table)

    harness_artifact = _harness_artifact_dir(result)
    if harness_artifact:
        console.print(f"\n[dim]Harness run: {harness_artifact}[/dim]")

    _print_false_positives(console, verified)
    _print_new_dead_code(console, new_dead)
    _print_entry_points(console, result)


def _harness_artifact_dir(result: dict[str, Any]) -> str | None:
    harness_summary = result.get("harness")
    if not isinstance(harness_summary, dict) or not harness_summary.get("state_path"):
        return None
    return str(pathlib.Path(harness_summary["state_path"]).parent)


def _print_false_positives(
    console: Console,
    verified: list[dict[str, Any]],
) -> None:
    fps = [
        f
        for f in verified
        if f.get("_llm_verdict") == "FALSE_POSITIVE"
        or f.get("_jev_judged_retained") is True
    ]
    if not fps:
        return

    console.print(f"\n[green]False positives removed ({len(fps)}):[/green]")
    table = Table(expand=True)
    table.add_column("Name", style="green")
    table.add_column("File", style="dim")
    table.add_column("Rationale", overflow="fold")
    for finding in fps[:30]:
        table.add_row(
            finding.get("name", "?"),
            f"{finding.get('file', '?')}:{finding.get('line', '?')}",
            (
                finding.get("_llm_rationale")
                or finding.get("_jev_rationale")
                or ""
            )[:100],
        )
    console.print(table)


def _print_new_dead_code(
    console: Console,
    new_dead: list[dict[str, Any]],
) -> None:
    if not new_dead:
        return

    console.print(f"\n[red]New dead code discovered ({len(new_dead)}):[/red]")
    table = Table(expand=True)
    table.add_column("Name", style="red")
    table.add_column("File", style="dim")
    table.add_column("Rationale", overflow="fold")
    for finding in new_dead[:30]:
        table.add_row(
            finding.get("full_name", finding.get("name", "?")),
            f"{finding.get('file', '?')}:{finding.get('line', '?')}",
            finding.get("_llm_rationale", "")[:100],
        )
    console.print(table)


def _print_entry_points(console: Console, result: dict[str, Any]) -> None:
    entry_points = result.get("entry_points", [])
    if not entry_points:
        return

    console.print(f"\n[cyan]Entry points discovered ({len(entry_points)}):[/cyan]")
    for entry_point in entry_points:
        console.print(f"  - {entry_point['name']} (from {entry_point['source']})")


def _print_net_result(
    console: Console, stats: dict[str, Any], *, jev_only: bool = False
) -> None:
    total_removed = stats["verified_false_positive"]
    total_added = stats["survivors_reclassified_dead"]
    net = stats["total_findings"] - total_removed + total_added
    result_label = (
        "retained findings (unverified included)"
        if jev_only
        else "verified findings"
    )
    console.print(
        f"\n[brand]Net result:[/brand] {stats['total_findings']} findings "
        f"-> [green]-{total_removed} FP[/green] "
        f"[red]+{total_added} new[/red] "
        f"= {net} {result_label}"
    )


def _handle_verify_fixes(
    args,
    console: Console,
    path: pathlib.Path,
    *,
    defs_map: dict[str, Any],
    verified: list[dict[str, Any]],
    new_dead: list[dict[str, Any]],
    protected_definitions: set[tuple[str, str]] | None = None,
) -> None:
    dead_findings = _confirmed_dead_findings(verified, new_dead)
    if protected_definitions:
        project_root_path = _project_root_for_path(path)
        dead_findings = [
            finding
            for finding in dead_findings
            if _finding_key(finding, project_root_path) not in protected_definitions
        ]
    if not dead_findings:
        console.print("\n[dim]No confirmed dead code to fix[/dim]")
        return

    project_root = str(_project_root_for_path(path))
    patches = _generate_verify_patches(args, defs_map, dead_findings, project_root)
    if not patches:
        console.print("\n[dim]No patches generated[/dim]")
        return

    errors = _validate_and_print_patch_warnings(console, patches, project_root)
    summary = _print_generated_fix_plan(console, patches, project_root)
    _run_requested_fix_action(args, console, patches, project_root, summary, errors)


def _confirmed_dead_findings(
    verified: list[dict[str, Any]],
    new_dead: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        finding
        for finding in verified
        if finding.get("_llm_verdict") == "TRUE_POSITIVE"
        and not (
            finding.get("_jev_agreed") or finding.get("_jev_judged_retained")
        )
    ] + (new_dead or [])


def _generate_verify_patches(
    args,
    defs_map: dict[str, Any],
    dead_findings: list[dict[str, Any]],
    project_root: str,
) -> list[Any]:
    from skylos.remediation.fixgen import (
        generate_removal_plan,
    )

    return generate_removal_plan(
        dead_findings,
        defs_map,
        project_root,
        mode=getattr(args, "fix_mode", "delete"),
    )


def _validate_and_print_patch_warnings(
    console: Console,
    patches: list[Any],
    project_root: str,
) -> list[str]:
    from skylos.remediation.fixgen import validate_patches

    errors = validate_patches(patches, project_root)
    if errors:
        console.print("\n[warn]Patch validation warnings:[/warn]")
        for error in errors:
            console.print(f"  [yellow]! {error}[/yellow]")
    return errors


def _print_generated_fix_plan(
    console: Console,
    patches: list[Any],
    project_root: str,
) -> dict[str, Any]:
    from skylos.remediation.fixgen import generate_fix_summary, generate_unified_diff

    summary = generate_fix_summary(patches)
    _print_fix_plan(console, summary)
    _print_unified_diff(console, generate_unified_diff(patches, project_root))
    return summary


def _run_requested_fix_action(
    args,
    console: Console,
    patches: list[Any],
    project_root: str,
    summary: dict[str, Any],
    errors: list[str],
) -> None:
    from skylos.remediation.fixgen import apply_patches

    if getattr(args, "pr", False) and not errors:
        _create_fix_branch(console, patches, project_root, summary)
    elif getattr(args, "apply", False) and not errors:
        apply_patches(patches, project_root, dry_run=False)
        console.print("\n[good]Patches applied successfully![/good]")
    elif (getattr(args, "apply", False) or getattr(args, "pr", False)) and errors:
        console.print("\n[warn]Skipping apply due to validation errors[/warn]")


def _print_fix_plan(console: Console, summary: dict[str, Any]) -> None:
    console.print("\n[brand]Fix Plan:[/brand]")
    console.print(f"  Patches: {summary['total_patches']}")
    console.print(f"  Files affected: {summary['files_affected']}")
    console.print(f"  Lines to remove: {summary['total_lines_removed']}")
    console.print(f"  Avg safety: {summary['avg_safety_score']}")


def _print_unified_diff(console: Console, diff: str) -> None:
    if not diff:
        return
    console.print("\n[brand]Unified Diff:[/brand]")
    print(diff)


def _create_fix_branch(
    console: Console,
    patches: list[Any],
    project_root: str,
    summary: dict[str, Any],
) -> None:
    from skylos.remediation.fixgen import apply_patches

    branch_name = f"skylos/fix-deadcode-{int(time.time())}"
    try:
        subprocess.run(
            ["git", "checkout", "-b", branch_name],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        apply_patches(patches, project_root, dry_run=False)
        subprocess.run(
            ["git", "add", "-A"],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        commit_msg = (
            f"fix: remove {summary['total_patches']} dead code items "
            f"({summary['total_lines_removed']} lines)"
        )
        subprocess.run(
            ["git", "commit", "-m", commit_msg],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        _print_pr_guidance(console, branch_name, commit_msg)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        console.print(
            f"\n[warn]Git operation failed: {getattr(exc, 'stderr', None) or exc}[/warn]"
        )


def _print_pr_guidance(console: Console, branch_name: str, commit_msg: str) -> None:
    console.print(f"\n[good]Branch created: {branch_name}[/good]")
    console.print(f"[good]Committed: {commit_msg}[/good]")
    if shutil.which("gh"):
        console.print(
            f"\n[brand]Create PR with:[/brand]\n"
            f'  gh pr create --title "{commit_msg}" '
            f'--body "Automated dead code removal by Skylos"'
        )
    else:
        console.print(
            f"\n[dim]Push and create PR:[/dim]\n"
            f"  git push -u origin {branch_name}\n"
            f"  # then open PR on GitHub"
        )


def _project_root_for_path(path: pathlib.Path) -> pathlib.Path:
    return path if path.is_dir() else path.parent
