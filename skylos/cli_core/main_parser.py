from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence


class _ScanArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        prefix = "unrecognized arguments: "
        if not message.startswith(prefix):
            super().error(message)
        hint = _closest_option(self, message[len(prefix) :].split())
        if hint:
            message = f"{message} (did you mean {hint}?)"
        self.exit(
            2, f"{self.prog}: error: {message}\nSee the scan flags: skylos . --help\n"
        )


def _closest_option(parser: argparse.ArgumentParser, unknown: list[str]):
    import difflib

    options = [
        option for option in parser._option_string_actions if option.startswith("--")
    ]
    for token in unknown:
        if not token.startswith("--"):
            continue
        matches = difflib.get_close_matches(
            token.split("=", 1)[0], options, n=1, cutoff=0.75
        )
        if matches:
            return matches[0]
    return None


def build_main_parser(*, version: str) -> argparse.ArgumentParser:
    from skylos.constants import SUPPORTED_LANGUAGES_TEXT

    parser = _ScanArgumentParser(
        prog="skylos",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Find dead code, secrets, and risky flows in\n"
            f"{SUPPORTED_LANGUAGES_TEXT}.\n"
            "Coverage is deepest in Python, TypeScript/JavaScript and Java; see\n"
            "Language Support in the README for the other languages."
        ),
        epilog=(
            "Exit codes:\n"
            "  0  scan finished (findings alone do not fail a default scan)\n"
            "  1  findings with --format concise or --strict, or a failed --gate\n"
            "     (--force exits 0 instead)\n"
            "  2  usage error or incomplete analysis\n"
            "\n"
            "Run 'skylos commands' for a full list of all available commands.\n"
            "Run 'skylos tour' for a guided walkthrough of capabilities."
        ),
    )
    parser.add_argument("path", nargs="+", help="Path(s) to the project")
    parser.add_argument(
        "--config-file",
        metavar="PATH",
        default=None,
        help=(
            "Read Skylos config from this TOML file instead of discovering "
            "pyproject.toml. Relative paths are resolved from the current directory."
        ),
    )
    from skylos.typecheck.cli import add_type_check_args

    add_type_check_args(parser)
    from skylos.coverage.cli import add_coverage_args

    add_coverage_args(parser)
    from skylos.duplication.cli import add_duplication_args

    add_duplication_args(parser)
    parser.add_argument(
        "--code-health-base",
        metavar="REF",
        help="Compare new-code coverage and duplication with REF while keeping a full findings scan.",
    )
    parser.add_argument(
        "--gate",
        action="store_true",
        help="Run as a quality gate (block deployment on failure)",
    )
    parser.add_argument(
        "--upload",
        action="store_true",
        help="Upload this code scan to Skylos Cloud",
    )
    parser.add_argument(
        "--done-receipt",
        metavar="PATH",
        help=(
            "With --upload: attach a receipt written by 'skylos done' for this "
            "commit (e.g. .skylos/receipts/latest.json)"
        ),
    )
    parser.add_argument(
        "--regression-replay",
        metavar="PATH",
        help=(
            "With --upload: attach an advisory regression replay receipt JSON "
            "for this pull request commit"
        ),
    )
    parser.add_argument(
        "--no-upload",
        action="store_true",
        help="Never upload this scan, even if --upload is also given",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "(Skylos Cloud source-scan option; Free workspaces have a daily limit) "
            "Verify scan findings with the neuro-symbolic prover. For AI-code "
            "verification and the Python working-tree model, use "
            "'skylos verify [path]'."
        ),
    )
    parser.add_argument(
        "--trace",
        action="store_true",
        help="Run tests with call tracing to capture dynamic dispatch (e.g., visitor patterns)",
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help="Profile Skylos analysis phases and scanner functions; does not enable target-code execution.",
    )
    parser.add_argument(
        "--profile-output",
        metavar="PATH",
        default=None,
        help="Write analysis profiling JSON to this file (also enables --profile).",
    )
    parser.add_argument(
        "--cache",
        action="store_true",
        help="Cache successful --trace pytest call-tracing runs.",
    )
    parser.add_argument(
        "--refresh-cache",
        action="store_true",
        help="Recompute and overwrite persistent file-analysis and --trace caches.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable persistent file-analysis and --trace caches.",
    )
    parser.add_argument(
        "--coverage",
        action="store_true",
        help=(
            "Use coverage data during analysis. Does not execute project tests unless "
            "--allow-coverage-execution is also set."
        ),
    )
    parser.add_argument(
        "--allow-coverage-execution",
        action="store_true",
        help=(
            "Allow --coverage to execute pytest/unittest in the target project. "
            "Only use for trusted repositories."
        ),
    )
    parser.add_argument(
        "--pytest-fixtures",
        action="store_true",
        help="Run pytest runtime fixture tracker and report unused fixtures",
    )
    parser.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Bypass the quality gate (exit 0 even if issues found)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if ANY issue is found; with --gate, use strict gate rules",
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch interactive TUI dashboard",
    )
    parser.add_argument(
        "--tree", action="store_true", help="Show findings in tree format"
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="Model for --ai-review. Examples: gpt-4.1, claude-sonnet-4-20250514, groq/llama3-70b-8192. Full list: https://docs.litellm.ai/docs/providers",
    )
    parser.add_argument(
        "--api-base",
        type=str,
        default=None,
        help="Custom API URL for a self-hosted model used by --ai-review or --verify-security",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"skylos {version}",
        help="Show version and exit",
    )
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    parser.add_argument(
        "--llm",
        action="store_true",
        help="Output LLM-optimized report (structured findings with code context for AI agents to fix)",
    )
    parser.add_argument(
        "--format",
        choices=(
            "rich",
            "pretty",
            "json",
            "json-ci",
            "llm",
            "github",
            "gitlab",
            "concise",
            "report-md",
            "report-html",
        ),
        default="rich",
        help=(
            "Output format. Use 'pretty' for grouped human output or "
            "'report-md'/'report-html' for a one-page summary to share "
            "(verdict, top risks with fixes, counts, coverage gaps; see "
            "skylos report), or "
            "'concise' for IDE-friendly file:line findings only. Without "
            "--gate, 'concise' exits 1 when it lists findings or when display "
            "filters or --limit hide them. If all are hidden, stderr explains why. "
            "Repository-policy advice alone does not count. --force exits 0. "
            "'json-ci' is a compact JSON for CI and agents: it keeps "
            "findings, per-finding evidence and summary counts but omits "
            "the top-level 'dead_code_evidence' and 'definitions' bulk. "
            "'json' is unchanged."
        ),
    )
    parser.set_defaults(concise=False)
    parser.add_argument(
        "--comment-out",
        action="store_true",
        help="Comment out selected dead code instead of deleting item",
    )
    parser.add_argument("--output", "-o", type=str, help="Write output to file")
    parser.add_argument(
        "--progress",
        choices=("auto", "plain", "off"),
        default="auto",
        help=(
            "Show live scan stages in a terminal and periodic stderr updates for "
            "redirected human reports. Use plain for stderr updates with any "
            "format, or off to disable progress."
        ),
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help=(
            "Show detail in the rich report: finding Type, a Fix line on every "
            "row, every test-code finding, full dead-code evidence, and "
            "progress logs"
        ),
    )
    parser.add_argument(
        "--confidence",
        "-c",
        type=int,
        default=60,
        help="Confidence threshold (0-100). Lower = include more. Default: 60",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Worker processes for parallel file analysis "
            "(0 = auto, 1 = sequential; overrides SKYLOS_JOBS)."
        ),
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=None,
        metavar="BYTES",
        help=(
            "Maximum source file size in bytes to parse "
            "(default: 2000000; overrides SKYLOS_MAX_FILE_BYTES)."
        ),
    )
    parser.add_argument(
        "--file-timeout",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Per-file worker timeout in seconds for parallel analysis "
            "(0 disables timeout, default: 120; overrides SKYLOS_FILE_TIMEOUT)."
        ),
    )
    parser.add_argument(
        "--interactive", "-i", action="store_true", help="Select items to remove"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Show what would be removed"
    )

    parser.add_argument(
        "--exclude",
        action="append",
        dest="exclude_folders",
        help=(
            "Exclude folders from analysis. Can be repeated. By default, common folders like __pycache__, "
            ".git, venv are excluded. Use --no-default-excludes to disable default exclusions."
        ),
    )
    parser.add_argument(
        "--exclude-folder",
        action="append",
        dest="exclude_folders",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--include-folder",
        action="append",
        dest="include_folders",
        help=(
            "Force include a folder that would otherwise be excluded (overrides both default and custom exclusions). "
            "Example: --include-folder venv"
        ),
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Do not exclude default folders (__pycache__, .git, venv, etc.). Only exclude folders from config or --exclude.",
    )
    parser.add_argument(
        "--list-default-excludes",
        action="store_true",
        help="List the default excluded folders and exit.",
    )
    parser.add_argument(
        "--include-generated",
        action="store_true",
        help=(
            "Also scan generated and vendored files that are skipped by default: "
            "Django migrations, static/**/lib/**, *.min.js, *.min.css and files "
            "that start with a vendored-library licence banner. "
            "Config: [tool.skylos] include_generated = true."
        ),
    )
    parser.add_argument(
        "--secrets", action="store_true", help="Scan for credentials. Off by default."
    )
    aws_id_display = parser.add_mutually_exclusive_group()
    aws_id_display.add_argument(
        "--secrets-include-aws-key-ids",
        action="store_true",
        help=(
            "Include standalone AWS access-key IDs in local secrets reports."
        ),
    )
    aws_id_display.add_argument(
        "--secrets-credential-material-only",
        dest="secrets_include_aws_key_ids",
        action="store_false",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--danger",
        "--security",
        action="store_true",
        dest="danger",
        help="Scan for security issues. Off by default.",
    )
    parser.add_argument(
        "--no-dead-code",
        action="store_true",
        help="Skip dead-code analysis for faster security, secrets, or quality scans.",
    )
    parser.add_argument(
        "--ai-review",
        action="store_true",
        dest="ai_review",
        help=(
            "Ask an AI model to double-check security and unused-code issues "
            "(and Jev too, when TYPESAFE_API_KEY is set). Each issue gets an AI "
            "verdict: confirmed, AI disagrees, or unsure. Nothing is hidden and "
            "blocking never changes. Needs an LLM API key or TYPESAFE_API_KEY."
        ),
    )
    parser.add_argument(
        "--verify-security",
        action="store_true",
        dest="verify_security",
        help=(
            "Ask an AI model to check high-severity security findings several times "
            "and record an evidence level on each (traced, AI-verified, likely false "
            "positive, unverified). Needs an LLM API key. Display only: it never "
            "changes which findings block."
        ),
    )
    parser.add_argument(
        "--verify-runs",
        type=int,
        default=3,
        dest="verify_runs",
        help="Independent AI runs per finding for --verify-security (1-9, default 3).",
    )
    parser.add_argument(
        "--verify-max",
        type=int,
        default=20,
        dest="verify_max",
        help="Most findings to check with --verify-security (default 20, worst first).",
    )
    parser.add_argument(
        "--verify-model",
        default=None,
        dest="verify_model",
        help="Model for --verify-security (default: SKYLOS_VERIFY_MODEL or gpt-4.1).",
    )
    parser.add_argument(
        "--verify-provider",
        default=None,
        dest="verify_provider",
        help="Provider for --verify-security (default: detected from the model).",
    )
    parser.add_argument(
        "--quality",
        action="store_true",
        help="Run code quality checks. Off by default.",
    )
    parser.add_argument(
        "--ai-defects",
        action="store_true",
        dest="ai_defects",
        help="Run evidence-backed AI defect checks. Off by default.",
    )
    parser.add_argument(
        "--sca",
        action="store_true",
        help="Scan dependencies for known vulnerabilities (CVEs) via OSV.dev.",
    )
    parser.add_argument(
        "--sca-threat-intel",
        action="store_true",
        help=(
            "Add dated EPSS/CISA KEV context to dependency CVEs (implies --sca; "
            "requires ca9>=0.9.0). Optional provider lookups never change severity or gates."
        ),
    )
    parser.add_argument(
        "--review-upgrades",
        action="store_true",
        dest="review_upgrades",
        help=(
            "With --diff or --diff-base (implies --sca), download the old and new "
            "version of each npm/PyPI package the change upgrades and report new "
            "install hooks, .pth/sitecustomize code and other risky code "
            "(SKY-SCA-UPG001/UPG002), and your lines that use Python API the "
            "upgrade removed (SKY-SCA-API001). Never installs or runs them."
        ),
    )
    parser.add_argument(
        "--scan-publisher-changes",
        action="store_true",
        help=(
            "Review direct npm dependencies for publisher changes after dormancy "
            "via the npm registry (implies --sca)."
        ),
    )
    parser.add_argument(
        "-a",
        "--all",
        action="store_true",
        dest="all_checks",
        help=(
            "Enable the main source analyzers: --danger --secrets --quality "
            "--ai-defects --sca"
        ),
    )
    parser.add_argument(
        "--no-grep-verify",
        action="store_true",
        help="Disable grep-based verification pass (reduces false positives by default).",
    )

    parser.add_argument(
        "--sarif",
        nargs="?",
        const="skylos.sarif.json",
        default=None,
        help="Write SARIF (2.1.0). Optional path. Example: --sarif or --sarif results.sarif.json",
    )
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="Only report findings not in the baseline. Run 'skylos baseline .' first.",
    )
    parser.add_argument(
        "--baseline-ref",
        metavar="REF",
        default=None,
        help="Read dependency baseline from a trusted Git revision (implies --baseline). "
        "Required for dependency baseline filtering in CI; use the target branch commit SHA.",
    )
    parser.add_argument(
        "--diff-base",
        type=str,
        default=None,
        metavar="REF",
        help="Only report findings in files changed since REF (e.g. origin/main), "
        "including staged, unstaged and untracked files. "
        "Unchanged files are still parsed for cross-file dead code accuracy, "
        "but quality/danger/secrets rules are skipped on them.",
    )
    parser.add_argument(
        "--diff",
        type=str,
        default=None,
        nargs="?",
        const="auto",
        metavar="BASE_REF",
        help="Only report findings in lines changed since BASE_REF (e.g. --diff origin/main), "
        "including staged, unstaged and untracked changes (--diff HEAD = uncommitted work). "
        "Use --diff without a value to auto-detect the PR target branch "
        "(GitHub Actions, GitLab CI, Jenkins, Bitbucket, Azure Pipelines, "
        "Buildkite, Travis CI, Drone, Woodpecker) or origin/main.",
    )
    parser.add_argument(
        "--diff-mode",
        choices=("lines", "impact"),
        default="lines",
        help="With --diff, 'impact' also reports newly unused symbols outside changed lines "
        "by comparing static dead-code findings with the base commit. Default: lines.",
    )
    parser.add_argument(
        "--github",
        action="store_true",
        help="Output GitHub Actions annotations (::warning / ::error) for inline PR comments.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Write markdown summary to $GITHUB_STEP_SUMMARY (use with --gate)",
    )

    parser.add_argument(
        "--severity",
        type=str,
        default=None,
        metavar="LEVEL",
        help="Filter findings by minimum severity: critical, high, medium, low. "
        "Example: --severity high shows only CRITICAL and HIGH.",
    )
    parser.add_argument(
        "--category",
        type=str,
        default=None,
        metavar="CAT",
        help="Show only specific category: security, reliability, secret, quality, "
        "ai_defects, dead_code, dependency, publisher_change. Comma-separated "
        "for multiple. "
        "Example: --category reliability,security",
    )
    parser.add_argument(
        "--select",
        action="append",
        default=None,
        metavar="RULE",
        help=(
            "Only report exact rule ID(s), case-insensitively. Repeat the option "
            "or use commas for multiple rules. Matching analyzer families are "
            "enabled automatically; required contract rules remain visible. "
            "Example: --select SKY-L012,SKY-D225"
        ),
    )
    parser.add_argument(
        "--all-advice",
        action="store_true",
        help=(
            "Include optional advice about non-production code, Boolean signatures "
            "without call evidence and file-level architecture metrics in terminal "
            "and LLM reports. JSON records and gate limits always retain all findings."
        ),
    )
    parser.add_argument(
        "--expand-advice",
        action="store_true",
        help=(
            "Show locations and messages for the selected Advice view instead of "
            "rule summaries. Add --all-advice to include optional advice. Related "
            "function metrics remain grouped; JSON records and gates are unchanged."
        ),
    )
    parser.add_argument(
        "--file-filter",
        type=str,
        default=None,
        metavar="PATTERN",
        help="Only show findings in files matching this substring. "
        "This changes the display only. The exit code still covers the full scan. "
        "Example: --file-filter auth/ or --file-filter models.py",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help="Max findings to display per category. In concise output, "
        "--limit 0 hides all findings without changing the exit code. "
        "Example: --limit 20",
    )

    parser.add_argument(
        "--provenance",
        action="store_true",
        help="(Deprecated - provenance is now automatic in git repos.) "
        "Kept for backwards compatibility; has no effect.",
    )
    parser.add_argument(
        "--no-clipboard",
        action="store_true",
        help="Disable clipboard access (also: SKYLOS_NO_CLIPBOARD=1). "
        "Assessments do not automatically copy badges.",
    )
    parser.add_argument(
        "--no-provenance",
        action="store_true",
        help="Disable automatic AI provenance detection.",
    )
    parser.add_argument(
        "--provenance-base",
        type=str,
        default=None,
        metavar="REF",
        help="Base ref for provenance detection (default: auto-detect).",
    )

    parser.add_argument("command", nargs="*", help="Command to run if gate passes")
    return parser


def apply_main_output_format(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> argparse.Namespace:
    output_format = getattr(args, "format", "rich")
    flag_by_format = {
        "json": "json",
        "json-ci": "json",
        "report-md": "json",
        "report-html": "json",
        "llm": "llm",
        "github": "github",
    }
    selected_flags = [
        name for name in ("json", "llm", "github") if bool(getattr(args, name, False))
    ]

    if output_format != "rich":
        matching_flag = flag_by_format.get(output_format)
        conflicts = [name for name in selected_flags if name != matching_flag]
        if conflicts:
            parser.error(
                f"--format {output_format} cannot be combined with "
                + ", ".join(f"--{name}" for name in conflicts)
            )

        if output_format in flag_by_format:
            setattr(args, flag_by_format[output_format], True)
        elif output_format == "concise":
            args.concise = True

    # Track whether the compact CI/agent JSON was requested. The stripped
    # variant shares the plain `json` output path; only the payload building
    # differs, so the two are distinguished here rather than downstream.
    setattr(args, "json_ci", output_format == "json-ci")
    report_format = None
    if output_format in {"report-md", "report-html"}:
        report_format = output_format.removeprefix("report-")
    setattr(args, "report_format", report_format)

    return args


def parse_main_cli_args(
    parser: argparse.ArgumentParser,
    argv: Sequence[str],
    *,
    addopts_loader: Callable[[], list[str]],
) -> argparse.Namespace:
    user_argv = list(argv)
    addopts = list(addopts_loader() or [])
    if "--" in addopts:
        addopts = addopts[: addopts.index("--")]

    if "--" in user_argv:
        split = user_argv.index("--")
        main_argv = addopts + user_argv[:split]
        cmd_argv = user_argv[split + 1 :]
    else:
        main_argv = addopts + user_argv
        cmd_argv = []

    if cmd_argv:
        args, extra = parser.parse_known_args(main_argv)
        args.command = cmd_argv + (extra or [])
        return apply_main_output_format(parser, args)

    args = parser.parse_args(main_argv)
    args.command = []
    return apply_main_output_format(parser, args)
