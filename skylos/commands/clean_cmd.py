import argparse
import json
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule

from skylos.config import load_config
from skylos.constants import parse_exclude_folders
from skylos.core.cli_shared import quiet_analyzer_logs
from skylos.remediation.codemods import (
    comment_out_unused_function_cst,
    comment_out_unused_import_cst,
    remove_unused_function_cst,
    remove_unused_import_cst,
)
from skylos.remediation.safety import (
    python_rewrite_blocker,
    resolve_remediation_path,
    review_only_blocker,
)

SUPPORTED_FINDING_TYPES = {"function", "import"}
DEFAULT_NONINTERACTIVE_CONFIDENCE = 80
BLOCKED_FILES_SHOWN = 10
TYPE_ALIASES = {
    "function": "function",
    "functions": "function",
    "import": "import",
    "imports": "import",
}


def run_analyze(*args, **kwargs):
    from skylos.analyzer import analyze as run_analyze_impl

    return run_analyze_impl(*args, **kwargs)


def _apply_codemod(
    file_path, transform, *transform_args, root_path=None, **transform_kwargs
):
    path = resolve_remediation_path(file_path, root_path=root_path)
    with path.open(encoding="utf-8", newline="") as source:
        src = source.read()
    new_code, changed = transform(src, *transform_args, **transform_kwargs)
    if changed:
        path.write_text(new_code, encoding="utf-8", newline="")
    return changed


def _collect_findings(items, finding_type):
    return [
        {
            "type": finding_type,
            "name": item.get("name", ""),
            "file": item.get("file", ""),
            "line": item.get("line", 0),
            "confidence": item.get("confidence", 100),
            "review_only": item.get("review_only", False),
        }
        for item in items
    ]


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="skylos clean",
        description=(
            "Preview or apply Python dead-code edits for imports and functions."
        ),
        epilog=(
            "With no mode flag, Skylos asks about each edit and can write files only "
            "after final confirmation. --dry-run never writes. --apply writes matching "
            "edits without prompting.\n\n"
            "Only Python files are edited. Findings in other languages, symlinked "
            "files, files outside the scan path and files the Python rewriter cannot "
            "parse are listed and never offered.\n\n"
            "Exit 0 means every selected edit was written (or previewed with "
            "--dry-run). Exit 1 means at least one edit failed; each failure is "
            "printed. Exit 2 means invalid options."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="Python file or source directory to scan (default: current directory)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the edits Skylos would apply without writing files.",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply matching dead-code cleanup edits without prompting.",
    )
    parser.add_argument(
        "--confidence",
        type=int,
        default=None,
        help=(
            "Minimum confidence for actionable findings. Defaults to 80 in "
            "noninteractive mode and the analyzer default in interactive mode."
        ),
    )
    parser.add_argument(
        "--types",
        default=None,
        help="Comma-separated cleanup types to include: import,function.",
    )
    parser.add_argument(
        "--comment-out",
        action="store_true",
        help="Use comment-out transforms instead of removal in noninteractive mode.",
    )
    parser.add_argument(
        "--exclude",
        "--exclude-folder",
        nargs="+",
        action="extend",
        dest="exclude_folders",
        default=None,
        help="Additional folders to exclude from analysis.",
    )
    parser.add_argument(
        "--include-folder",
        action="append",
        dest="include_folders",
        help="Force include a folder that would otherwise be excluded.",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Do not exclude default folders; only exclude folders from config or --exclude.",
    )
    return parser


def _parse_types(raw_types):
    if raw_types is None:
        return set(SUPPORTED_FINDING_TYPES)

    selected = set()
    for raw_type in raw_types.split(","):
        type_name = raw_type.strip().lower()
        if not type_name:
            continue
        normalized = TYPE_ALIASES.get(type_name)
        if normalized is None:
            allowed = ", ".join(sorted(SUPPORTED_FINDING_TYPES))
            raise ValueError(f"Unsupported cleanup type: {type_name}. Use: {allowed}")
        selected.add(normalized)

    if not selected:
        raise ValueError("--types must include at least one cleanup type")
    return selected


def _effective_confidence(args, noninteractive):
    if args.confidence is not None:
        return args.confidence
    if noninteractive:
        return DEFAULT_NONINTERACTIVE_CONFIDENCE
    return None


def _analyze(path, confidence, exclude_folders):
    kwargs = {"exclude_folders": sorted(exclude_folders)}
    if confidence is not None:
        kwargs["conf"] = confidence
    scan_root = Path(path).resolve()
    if scan_root.is_file():
        scan_root = scan_root.parent
    from skylos.core.file_discovery import find_git_root
    from skylos.core.review_decisions import (
        apply_trusted_review_decisions,
        review_scan_requirements,
    )

    project_root = find_git_root(scan_root) or scan_root
    include_review_context, include_review_proofs = review_scan_requirements(
        project_root
    )
    if include_review_context:
        kwargs["include_review_context"] = True
    if include_review_proofs:
        kwargs["include_review_proofs"] = True
    result = json.loads(run_analyze(path, **kwargs))
    return apply_trusted_review_decisions(result, project_root)


def _collect_all_findings(result):
    all_findings = []
    all_findings.extend(
        _collect_findings(result.get("unused_functions", []), "function")
    )
    all_findings.extend(_collect_findings(result.get("unused_imports", []), "import"))
    all_findings.extend(
        _collect_findings(result.get("unused_variables", []), "variable")
    )
    all_findings.extend(_collect_findings(result.get("unused_classes", []), "class"))
    all_findings.sort(key=lambda f: -f["confidence"])
    return all_findings


def _filter_findings(all_findings, selected_types, confidence, scan_root=None):
    findings = []
    unsupported_findings = []
    filtered_findings = []
    blocked_findings = []
    blockers = {}

    for finding in all_findings:
        if finding["type"] not in SUPPORTED_FINDING_TYPES:
            unsupported_findings.append(finding)
            continue
        if finding["type"] not in selected_types:
            filtered_findings.append(finding)
            continue
        if confidence is not None and finding["confidence"] < confidence:
            filtered_findings.append(finding)
            continue
        if reason := review_only_blocker(finding):
            blocked_findings.append((finding, reason))
            continue
        file_key = str(finding["file"])
        if file_key not in blockers:
            blockers[file_key] = python_rewrite_blocker(file_key, root_path=scan_root)
        if blockers[file_key] is not None:
            blocked_findings.append((finding, blockers[file_key]))
            continue
        findings.append(finding)

    return findings, unsupported_findings, filtered_findings, blocked_findings


def _item_count(count):
    if count == 1:
        return "1 dead code item"
    return f"{count} dead code items"


def _print_blocked_summary(console, blocked_findings):
    if not blocked_findings:
        return
    console.print(
        f"[yellow]Not offering {_item_count(len(blocked_findings))} in files "
        "skylos clean cannot edit safely:[/yellow]"
    )
    by_file = {}
    for finding, reason in blocked_findings:
        entry = by_file.setdefault(finding["file"], {"reason": reason, "count": 0})
        entry["count"] += 1
    files = list(by_file.items())
    for file_path, entry in files[:BLOCKED_FILES_SHOWN]:
        console.print(
            escape(
                f"  {_display_path(file_path)} ({_item_count(entry['count'])}): "
                f"{entry['reason']}"
            )
        )
    if len(files) > BLOCKED_FILES_SHOWN:
        console.print(
            f"  [dim]... and {len(files) - BLOCKED_FILES_SHOWN} more files[/dim]"
        )
    console.print()


def _print_skipped_summary(
    console, unsupported_findings, filtered_findings, blocked_findings=()
):
    if unsupported_findings:
        unsupported_types = ", ".join(
            sorted({finding["type"] for finding in unsupported_findings})
        )
        count = len(unsupported_findings)
        console.print(
            f"[yellow]Skipping {count} unsupported dead code item{'s' if count != 1 else ''} "
            f"({unsupported_types}). Automatic edits currently support imports and functions only.[/yellow]\n"
        )

    if filtered_findings:
        count = len(filtered_findings)
        console.print(
            f"[dim]Skipping {count} dead code item{'s' if count != 1 else ''} "
            "outside the selected type or confidence filters.[/dim]\n"
        )

    _print_blocked_summary(console, blocked_findings)


def _transform_for(finding_type, action):
    if action == "remove":
        if finding_type == "import":
            return remove_unused_import_cst
        if finding_type == "function":
            return remove_unused_function_cst
    if action == "comment":
        if finding_type == "import":
            return comment_out_unused_import_cst
        if finding_type == "function":
            return comment_out_unused_function_cst
    return None


def _action_verb(action):
    if action == "remove":
        return "remove"
    return "comment out"


def _apply_edits(edits_by_file, scan_root, console):
    applied = 0
    failed = 0

    for file_edits in edits_by_file.values():
        file_edits.sort(key=lambda x: -x[0]["line"])
        for finding, action in file_edits:
            location = f"{_display_path(finding['file'])}:{finding['line']}"
            try:
                transform = _transform_for(finding["type"], action)
                if transform and _apply_codemod(
                    finding["file"],
                    transform,
                    finding["name"],
                    finding["line"],
                    root_path=scan_root,
                ):
                    applied += 1
                    continue
                reason = (
                    f"no matching {finding['type']} at {location}; the file may "
                    "have changed since the scan"
                )
            except Exception as e:
                reason = f"{location}: {e}"
            failed += 1
            console.print(
                f"  [red]Failed to {_action_verb(action)} "
                f"{escape(str(finding['name']))}: {escape(reason)}[/red]"
            )

    return applied, failed


def _print_failed_summary(console, failed):
    if failed == 1:
        console.print("[red]1 edit failed; see the error above.[/red]")
        return
    console.print(f"[red]{failed} edits failed; see the errors above.[/red]")


def _display_path(file_path):
    path = Path(file_path)
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except (OSError, ValueError):
        return str(path)


def _edits_by_file(findings, action):
    edits_by_file = {}
    for finding in findings:
        edits_by_file.setdefault(finding["file"], []).append((finding, action))
    return edits_by_file


def _print_dry_run_plan(console, findings, action):
    verb = "comment out" if action == "comment" else "remove"
    console.print(
        f"[bold]Dry run:[/bold] would {verb} {len(findings)} dead code "
        f"item{'s' if len(findings) != 1 else ''}."
    )

    for file_path, file_edits in _edits_by_file(findings, action).items():
        console.print(f"\n[bold]{escape(_display_path(file_path))}[/bold]")
        for finding, _action in sorted(file_edits, key=lambda x: x[0]["line"]):
            console.print(
                escape(
                    f"  L{finding['line']} {finding['type']} "
                    f"{finding['name']} ({finding['confidence']}%)"
                )
            )


def _run_noninteractive_clean(console, findings, scan_root, args):
    action = "comment" if args.comment_out else "remove"

    if args.dry_run:
        _print_dry_run_plan(console, findings, action)
        return 0

    edits_by_file = _edits_by_file(findings, action)
    applied, failed = _apply_edits(edits_by_file, scan_root, console)
    verb = "commented out" if action == "comment" else "removed"
    console.print(f"\n[green]Done![/green] {verb.capitalize()} {applied} item(s).")
    if failed:
        _print_failed_summary(console, failed)
        return 1
    return 0


def _run_interactive_clean(console, findings, scan_root):
    console.print(f"Found [bold]{len(findings)}[/bold] actionable dead code items.\n")

    to_remove = []
    to_comment = []
    skipped = 0

    for i, finding in enumerate(findings, 1):
        console.print(Rule(style="dim"))
        console.print(
            f"[bold][{i}/{len(findings)}][/bold] Unused {escape(str(finding['type']))} "
            f"[bold cyan]{escape(str(finding['name']))}[/bold cyan] at "
            f"{escape(_display_path(finding['file']))}:{finding['line']}"
        )
        console.print(f"         Confidence: [bold]{finding['confidence']}%[/bold]")

        try:
            choice = (
                input("\n  [R]emove  [C]omment-out  [S]kip  [Q]uit > ").strip().lower()
            )
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]Interrupted.[/dim]")
            break

        if choice in ("r", "remove"):
            to_remove.append(finding)
            console.print("  [green]Marked for removal[/green]")
        elif choice in ("c", "comment", "comment-out"):
            to_comment.append(finding)
            console.print("  [yellow]Marked for comment-out[/yellow]")
        elif choice in ("q", "quit"):
            console.print("[dim]Stopping early.[/dim]")
            break
        else:
            skipped += 1
            console.print("  [dim]Skipped[/dim]")

    if not to_remove and not to_comment:
        console.print("\n[dim]No changes to apply.[/dim]")
        return 0

    console.print(Rule(style="blue"))
    console.print(
        f"\n[bold]Summary:[/bold] {len(to_remove)} to remove, "
        f"{len(to_comment)} to comment out, {skipped} skipped\n"
    )

    try:
        confirm = input("Apply changes? (y/N): ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        console.print("\n[dim]Cancelled.[/dim]")
        return 0

    if confirm not in ("y", "yes"):
        console.print("[dim]No changes applied.[/dim]")
        return 0

    edits_by_file = {}
    for finding in to_remove:
        edits_by_file.setdefault(finding["file"], []).append((finding, "remove"))
    for finding in to_comment:
        edits_by_file.setdefault(finding["file"], []).append((finding, "comment"))

    applied, failed = _apply_edits(edits_by_file, scan_root, console)
    console.print(
        f"\n[green]Done![/green] Applied {applied} changes "
        f"({len(to_remove)} removed, {len(to_comment)} commented out)."
    )
    if failed:
        _print_failed_summary(console, failed)
        return 1
    return 0


def run_clean_command(argv: list[str]) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()
    noninteractive = args.dry_run or args.apply

    if args.comment_out and not noninteractive:
        console.print("[red]--comment-out requires --dry-run or --apply.[/red]")
        return 2

    try:
        selected_types = _parse_types(args.types)
    except ValueError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        return 2

    path = args.path
    scan_root = Path(path).resolve()
    if scan_root.is_file():
        scan_root = scan_root.parent
    exclude_folders = parse_exclude_folders(
        user_exclude_folders=args.exclude_folders,
        config_exclude_folders=load_config(scan_root).get("exclude"),
        use_defaults=not args.no_default_excludes,
        include_folders=args.include_folders,
    )

    console.print(
        Panel(
            "[bold]Skylos Clean[/bold] — Dead Code Cleanup",
            border_style="blue",
        )
    )
    console.print(f"Scanning [bold]{escape(str(path))}[/bold]...\n")

    confidence = _effective_confidence(args, noninteractive)
    # The analyzer logs progress at INFO; keep it out of the cleanup screen.
    with quiet_analyzer_logs():
        result = _analyze(path, confidence, exclude_folders)
    all_findings = _collect_all_findings(result)

    if not all_findings:
        console.print("[green]No dead code found. Your codebase is clean![/green]")
        return 0

    findings, unsupported_findings, filtered_findings, blocked_findings = (
        _filter_findings(all_findings, selected_types, confidence, scan_root)
    )
    _print_skipped_summary(
        console, unsupported_findings, filtered_findings, blocked_findings
    )

    if not findings:
        console.print("[dim]No actionable dead code edits found.[/dim]")
        return 0

    if noninteractive:
        return _run_noninteractive_clean(console, findings, scan_root, args)
    return _run_interactive_clean(console, findings, scan_root)
