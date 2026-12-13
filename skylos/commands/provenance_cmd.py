import argparse
import json
from pathlib import Path

from rich.markup import escape
from rich.panel import Panel
from rich.progress import SpinnerColumn, TextColumn
from rich.table import Table


def run_provenance_command(
    argv: list[str],
    *,
    console_factory,
    progress_factory,
    get_git_root_func,
) -> int:
    prov_parser = argparse.ArgumentParser(
        prog="skylos provenance",
        description="Read recorded agent attribution and declared commit associations",
    )
    prov_parser.add_argument("path", nargs="?", default=".", help="Path to scan")
    prov_parser.add_argument(
        "--json", action="store_true", dest="output_json", help="Output as JSON"
    )
    prov_parser.add_argument(
        "--diff-base",
        default=None,
        help=(
            "Base ref to diff against (default: the CI base, else origin/main, "
            "else the branch a pull request would merge into)"
        ),
    )
    prov_parser.add_argument(
        "-o", "--output", dest="output_file", help="Write output to file"
    )
    prov_parser.add_argument(
        "--with-risk",
        action="store_true",
        help="Cross-reference with discover+defend for local risk analysis",
    )

    prov_args = prov_parser.parse_args(argv)
    console = console_factory()

    from skylos.reporting.provenance import analyze_provenance

    target = Path(prov_args.path).resolve()
    found_git_root = get_git_root_func()
    git_root = found_git_root or str(target)

    with progress_factory(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
        disable=prov_args.output_json,
    ) as progress:
        progress.add_task("Analyzing provenance...", total=None)
        report = analyze_provenance(git_root, base_ref=prov_args.diff_base)

    risk_data = None
    if prov_args.with_risk:
        from skylos.reporting.provenance import compute_risk_intersections

        with progress_factory(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
            disable=prov_args.output_json,
        ) as progress:
            progress.add_task("Computing risk intersections...", total=None)
            risk_data = compute_risk_intersections(git_root, report)

    if prov_args.output_json:
        out_dict = report.to_dict()
        if risk_data:
            out_dict["risk_intersection"] = risk_data.to_dict()
        output = json.dumps(out_dict, indent=2)
        if prov_args.output_file:
            Path(prov_args.output_file).write_text(output, encoding="utf-8")
            console.print(f"[green]Written to {prov_args.output_file}[/green]")
        else:
            print(output)
        return 0

    summary = report.summary
    if not report.status.get("ran", True) and not summary.get("total_files"):
        # No table of zeros when nothing was read.
        _print_run_status(
            console, report.status, has_files=False, in_git_repo=bool(found_git_root)
        )
        _write_report_file(console, prov_args.output_file, report, risk_data)
        console.print()
        return 0

    console.print()
    console.print(
        Panel(
            f"[bold]AI Provenance Report[/bold]\n"
            f"Confidence: [{'green' if report.confidence == 'low' else 'yellow' if report.confidence == 'medium' else 'red'}]{report.confidence}[/]",
            border_style="cyan",
        )
    )

    table = Table(title="File Breakdown", show_lines=False)
    table.add_column("Category", style="bold")
    table.add_column("Count", justify="right")
    table.add_row("Total files changed", str(summary.get("total_files", 0)))
    table.add_row("Recorded agent lines (files)", str(summary.get("recorded_count", 0)))
    table.add_row(
        "Declared agent association (files)", str(summary.get("declared_count", 0))
    )
    table.add_row(
        "Recorded human contribution (files)", str(summary.get("human_count", 0))
    )
    table.add_row("Unknown attribution (files)", str(summary.get("unknown_count", 0)))
    if summary.get("automation_count"):
        table.add_row("Automation (bots)", str(summary.get("automation_count", 0)))
    console.print(table)

    agents = summary.get("agents_seen", [])
    if agents:
        console.print(
            f"\n[bold]Agents recorded or declared:[/bold] {', '.join(agents)}"
        )

    if report.agent_files:
        console.print("\n[bold]Files with agent evidence:[/bold]")
        for agent_file in report.agent_files:
            file_provenance = report.files.get(agent_file)
            agent_label = (
                f" ({file_provenance.agent_name})"
                if file_provenance and file_provenance.agent_name
                else ""
            )
            ranges = ""
            if file_provenance and file_provenance.agent_lines:
                range_strs = [f"L{s}-{e}" for s, e in file_provenance.agent_lines[:5]]
                if len(file_provenance.agent_lines) > 5:
                    range_strs.append(
                        f"...+{len(file_provenance.agent_lines) - 5} more"
                    )
                ranges = f" [{', '.join(range_strs)}]"
            level = file_provenance.attribution_level if file_provenance else "unknown"
            console.print(f"  [red]•[/red] {agent_file}{agent_label}{ranges} ({level})")

    if risk_data:
        console.print()
        risk_table = Table(title="Risk Intersection", show_lines=False)
        risk_table.add_column("File", style="bold")
        risk_table.add_column("Agent")
        risk_table.add_column("Risk Level", justify="center")
        risk_table.add_column("Reasons")

        for entry in risk_data.high_risk:
            risk_table.add_row(
                entry["file_path"],
                entry.get("agent_name") or "unknown",
                "[red bold]HIGH[/red bold]",
                ", ".join(entry["reasons"]),
            )
        for entry in risk_data.medium_risk:
            risk_table.add_row(
                entry["file_path"],
                entry.get("agent_name") or "unknown",
                "[yellow]MEDIUM[/yellow]",
                ", ".join(entry["reasons"]),
            )

        if risk_data.high_risk or risk_data.medium_risk:
            console.print(risk_table)
        else:
            console.print(
                Panel(
                    "[green]No risk intersections found[/green]",
                    title="Risk Intersection",
                    border_style="green",
                )
            )

        console.print(
            f"  Summary: [red]{risk_data.summary['high']} high[/red], "
            f"[yellow]{risk_data.summary['medium']} medium[/yellow] "
            f"(of {risk_data.summary['total_ai_files']} AI files)"
        )

    _print_run_status(
        console, report.status, has_files=True, in_git_repo=bool(found_git_root)
    )
    _write_report_file(console, prov_args.output_file, report, risk_data)

    console.print()
    return 0


def _print_run_status(console, status, *, has_files, in_git_repo):
    """Say when the commit history was not read, or only partly read."""
    reason = status.get("reason")
    ran = status.get("ran", True)
    if ran and not reason:
        return
    reason = reason or "unknown reason"
    if not ran and status.get("fallback_range") and status.get("base_ref"):
        reason += f" (no merge base with {status['base_ref']})"
    if ran:
        label = "Partial"
    else:
        label = "Commit history not read" if has_files else "Didn't run"
    gap = "\n" if has_files else ""
    console.print(f"{gap}[yellow]{label}:[/yellow] {escape(reason)}")
    if not ran or status.get("fallback_range"):
        console.print(
            "Try: skylos provenance --diff-base <branch or commit>"
            if in_git_repo
            else "Run it inside a Git repository."
        )


def _write_report_file(console, output_file, report, risk_data):
    if not output_file:
        return
    out_dict = report.to_dict()
    if risk_data:
        out_dict["risk_intersection"] = risk_data.to_dict()
    Path(output_file).write_text(json.dumps(out_dict, indent=2), encoding="utf-8")
    console.print(f"\n[green]Written to {output_file}[/green]")
