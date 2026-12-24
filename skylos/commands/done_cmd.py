"""``skylos done``: check that a change is finished and write a receipt."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.text import Text

logger = logging.getLogger(__name__)

CODEX_MARKERS = ("CODEX_THREAD_ID", "CODEX_SESSION_ID", "CODEX_SANDBOX")
EXIT_PASS = 0
EXIT_BLOCKED = 1
EXIT_ERROR = 2

_STATUS_STYLES = {
    "FAIL": "bold red",
    "UNFINISHED": "bold yellow",
    "WARN": "yellow",
    "NOT RUN": "dim",
}



def detect_agent(env) -> str:
    if any(env.get(name) for name in CODEX_MARKERS):
        return "codex"
    if env.get("CLAUDECODE"):
        return "claude-code"
    return "unknown"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skylos done",
        description=(
            "Check that a change is finished: Skylos runs the tests itself and "
            "looks for deleted or skipped tests, loosened test settings, edits "
            "to Skylos settings, added secrets and imports that do not exist. "
            "Settings come from [tool.skylos.done] at the base, never from the "
            "change. Exit 0 pass, 1 fail or unfinished, 2 could not run."
        ),
    )
    parser.add_argument(
        "path", nargs="?", default=".", help="Repository to check (default: .)"
    )
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument(
        "--base",
        metavar="REF",
        help=(
            "Compare with the merge base of REF (for a pull request: its target, "
            "e.g. origin/main). Default: HEAD, so only uncommitted changes count; "
            "with none, the branch's commits are compared with the branch pull "
            "requests merge into (origin/HEAD, else main or master)."
        ),
    )
    baseline.add_argument(
        "--session",
        metavar="ID",
        help="Recheck the entire working tree against this agent session's captured baseline.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--no-tests",
        action="store_true",
        help=(
            "Do not run the tests (a blocking tests check becomes unfinished; "
            "this cannot produce a passing receipt under the default policy)"
        ),
    )
    parser.add_argument(
        "--agent",
        default=None,
        metavar="CLIENT",
        help="Agent that made the change, e.g. claude-code, codex, cursor (default: detected when Claude Code or Codex runs skylos done, else unknown)",
    )
    parser.add_argument(
        "--map",
        action="store_true",
        help=(
            "Also print the change map (what the change touches, riskiest first) after the "
            "verdict, in text or markdown. It never changes the verdict, receipt or exit code. "
            "For JSON use `skylos done map --format json`."
        ),
    )
    parser.add_argument(
        "--type-check",
        action="store_true",
        help="Run the repository's type checker and block on introduced errors or an incomplete comparison.",
    )
    parser.add_argument(
        "--type-checker",
        choices=("auto", "mypy", "pyright", "pyrefly", "tsc"),
        help="Checker to use with --type-check (default: trusted policy, otherwise auto).",
    )
    return parser


def build_map_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skylos done map",
        description=(
            "Show changed functions and methods in Python, TypeScript/JavaScript and Go. "
            "List documentation, Markdown sections, assets and files marked generated. "
            "Compare old and new code, calls and callers, and see what to read first. "
            "The map uses static analysis. "
            "Exit 0 shown, 2 could not run."
        ),
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository (default: .)")
    parser.add_argument(
        "--check-doc-links",
        action="store_true",
        help="Check relative document and asset links in changed Markdown against Git paths, offline",
    )
    parser.add_argument(
        "--base",
        metavar="REF",
        default="HEAD",
        help="Compare with the merge base of REF, e.g. origin/main (default: HEAD, uncommitted changes only)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    return parser


def build_receipt_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skylos done receipt",
        description="Print the latest receipt written by skylos done in this repository.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository (default: .)")
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    return parser


def run_done_command(argv: list[str], *, console: Console | None = None) -> int:
    if argv and argv[0] == "receipt":
        return _run_receipt_command(argv[1:], console=console)
    if argv and argv[0] == "map":
        return _run_map_command(argv[1:], console=console)
    if argv and argv[0] == "replay":
        from skylos.done.regression_replay import main as run_replay

        return run_replay(argv[1:], prog="skylos done replay")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.type_checker is not None and not args.type_check:
        parser.error("--type-checker requires --type-check")
    out = console or Console(highlight=False)
    err = Console(stderr=True, highlight=False)

    from skylos.done.base import DoneError
    from skylos.done.engine import run
    from skylos.done.receipt import (
        build_receipt,
        render_markdown,
        validate_receipt,
        write_receipt,
    )

    try:
        type_check_options = {}
        if args.type_check:
            type_check_options["type_check"] = True
            if args.type_checker is not None:
                type_check_options["checker"] = args.type_checker
        result = run(
            args.path,
            base_ref=args.base,
            run_tests=not args.no_tests,
            session_id=args.session,
            **type_check_options,
        )
        receipt = build_receipt(
            result, agent_client=args.agent or detect_agent(os.environ), session_id=args.session
        )
        problems = validate_receipt(receipt)
        if problems:  # a bug in Skylos, never the user's change
            logger.warning(
                "done receipt does not match the upload contract: %s", problems
            )
            _invalidate_latest_receipt(result.comparison.root, err)
            err.print(
                Text(
                    "skylos done: verification is unfinished because the receipt failed validation",
                    style="red",
                )
            )
            return EXIT_ERROR
        written = write_receipt(result.comparison.root, receipt)
        if written is None:
            _invalidate_latest_receipt(result.comparison.root, err)
            err.print(
                Text(
                    "skylos done: verification is unfinished because the receipt could not be saved",
                    style="red",
                )
            )
            return EXIT_ERROR
    except DoneError as exc:
        _invalidate_latest_receipt(args.path, err)
        err.print(Text(f"skylos done: {exc}", style="red"))
        return EXIT_ERROR
    except Exception:
        logger.debug("Done verification or receipt publication failed", exc_info=True)
        _invalidate_latest_receipt(args.path, err)
        err.print(
            Text(
                "skylos done: verification could not complete; no new receipt was verified",
                style="red",
            )
        )
        return EXIT_ERROR

    # Without --base, a clean checkout is compared with its target branch.
    base = args.base or result.comparison.base_ref
    shown = {
        "base_ref": base,
        "auto_base": bool(base and not args.base),
        "rerun": _rerun_command(argv),
        "runner_setup": _runner_setup(result.comparison.root, receipt),
        "code_changed": _code_changed(result.comparison),
    }
    if args.format == "json":
        print(json.dumps(receipt, indent=2))
    elif args.format == "markdown":
        print(render_markdown(receipt, **shown))
    else:
        notes = [f"Setting ignored: {problem}" for problem in result.config.problems]
        if written is not None:
            notes.append(f"Receipt: {_display_path(written, result.comparison.root)}")
        _print_text(out, receipt, notes=notes, **shown)
        if args.map:
            _print_change_map(out, args.path, base, "text")
    if args.map and args.format == "markdown":
        _print_change_map(out, args.path, base, "markdown")

    _write_step_summary(lambda: render_markdown(receipt, **shown))
    return EXIT_PASS if receipt["verdict"] == "pass" else EXIT_BLOCKED


def _change_map_text(path: str, base: str | None, fmt: str) -> str:
    from skylos import changemap

    change_map = changemap.build_change_map(path, base or "HEAD")
    _remember_review(path, change_map)
    if fmt == "markdown":
        return changemap.render_markdown(change_map)
    return changemap.render_text(change_map)


def _print_change_map(out: Console, path: str, base: str | None, fmt: str) -> None:
    try:
        text = _change_map_text(path, base, fmt)
    except Exception as exc:
        logger.debug("change map failed", exc_info=True)
        out.print(Text(f"Change map unavailable: {exc}", style="yellow"))
        return
    if fmt == "markdown":
        print(text)
        return
    out.print()
    out.print(Text(text.rstrip("\n")), soft_wrap=True)


def _remember_review(path: str, change_map: dict) -> None:
    try:
        from skylos.graph.pipeline import save_review

        save_review(path, change_map)
    except Exception:
        logger.debug("could not save the review summary", exc_info=True)


def _run_map_command(argv: list[str], *, console: Console | None) -> int:
    from skylos import changemap

    args = build_map_parser().parse_args(argv)
    out = console or Console(highlight=False)
    err = Console(stderr=True, highlight=False)
    try:
        change_map = changemap.build_change_map(args.path, args.base, check_doc_links=args.check_doc_links)
    except ValueError as exc:
        err.print(Text(f"skylos done map: {exc}", style="red"))
        return EXIT_ERROR
    except Exception:
        logger.debug("change map failed", exc_info=True)
        err.print(Text("skylos done map: the change map could not be built", style="red"))
        return EXIT_ERROR
    _remember_review(args.path, change_map)
    if args.format == "json":
        print(json.dumps(change_map, indent=2))
    elif args.format == "markdown":
        print(changemap.render_markdown(change_map))
    else:
        out.print(Text(changemap.render_text(change_map).rstrip("\n")), soft_wrap=True)
    return EXIT_PASS


def _invalidate_latest_receipt(path: str | Path, err: Console) -> None:
    """A failed invocation must not leave an earlier success usable as latest."""
    from skylos.core.git_context import GitContext
    from skylos.done.session import invalidate_latest_receipt

    try:
        root = Path(GitContext.from_path(path).root)
        if invalidate_latest_receipt(root):
            return
    except Exception:
        logger.debug("could not invalidate the latest Done receipt", exc_info=True)
    err.print(
        Text(
            "skylos done: could not invalidate the latest receipt; earlier receipts do not verify this attempt",
            style="yellow",
        )
    )


def _run_receipt_command(argv: list[str], *, console: Console | None) -> int:
    args = build_receipt_parser().parse_args(argv)
    out = console or Console(highlight=False)

    from skylos.core.git_context import GitContext
    from skylos.done.receipt import (
        LATEST_NAME,
        RECEIPTS_DIR,
        read_receipt,
        render_markdown,
    )

    root = Path(GitContext.from_path(Path(args.path).resolve()).root)
    receipt = read_receipt(root / RECEIPTS_DIR / LATEST_NAME)
    if receipt is None:
        Console(stderr=True).print(
            "No receipt yet. Run [bold]skylos done[/bold] first."
        )
        return EXIT_ERROR
    if args.format == "json":
        print(json.dumps(receipt, indent=2))
    elif args.format == "markdown":
        print(render_markdown(receipt))
    else:
        _print_text(out, receipt)
    return EXIT_PASS


def _runner_setup(root: Path, receipt: dict):
    """Where Done's settings go in this repository and, when package.json
    names a runner Skylos can read JUnit from, the lines to add for it.
    Only looked up when the tests did not run for want of a test command."""
    from skylos.done.receipt import RunnerSetup, needs_test_command

    if not needs_test_command(receipt):
        return None
    try:
        return _detected_runner_setup(Path(root))
    except Exception:
        logger.debug("could not read the test runner settings", exc_info=True)
        return RunnerSetup()


def _detected_runner_setup(root: Path):
    from skylos.cicd.init_setup import _read_package_json, js_runner_settings
    from skylos.commands.setup_cmd import _done_header
    from skylos.done.config import working_tree_config_file
    from skylos.done.receipt import RunnerSetup

    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
        import tomli as tomllib

    path = working_tree_config_file(root)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        data = {}
    header = _done_header(path, data)
    runner = js_runner_settings(root)
    if runner is not None:
        _name, lines, install = runner
        return RunnerSetup(path.name, (header, *lines), install)
    command = _node_test_command(_read_package_json(root))
    if command:
        return RunnerSetup(
            path.name,
            (header, f"test_command = {json.dumps(command)}", 'junit_xml = "junit.xml"'),
        )
    return RunnerSetup(path.name)


def _node_test_command(package: dict) -> str | None:
    """A package.json "node --test ..." script with node's JUnit reporter."""
    import shlex

    scripts = package.get("scripts")
    script = scripts.get("test") if isinstance(scripts, dict) else None
    if not isinstance(script, str):
        return None
    try:
        parts = shlex.split(script)
    except ValueError:
        return None
    if (
        parts[:2] != ["node", "--test"]
        or any(set(part) & set("&|;<>$`") for part in parts)
        or any(part.startswith("--test-reporter") for part in parts)
    ):
        return None  # a shell pipeline, or a reporter already chosen
    junit = ["--test-reporter=junit", "--test-reporter-destination=junit.xml"]
    return shlex.join([*parts[:2], *junit, *parts[2:]])


def _rerun_command(argv: list[str]) -> str:
    """The command this run came from, to run again after a fix."""
    import shlex

    return shlex.join(["skylos", "done", *argv])


def _print_text(console: Console, receipt: dict, **shown) -> None:
    from skylos.done.receipt import render_text

    for line in render_text(receipt, **shown).splitlines():
        word = next((w for w in _STATUS_STYLES if line.startswith(w + " ")), None)
        text = Text(line)
        if word:
            text.stylize(_STATUS_STYLES[word], 0, len(word))
        elif line.startswith("Verdict:"):
            text.stylize(
                "bold green" if line.startswith("Verdict: PASS") else "bold red"
            )
        elif line.startswith(("Compared ", "Receipt: ")):
            text.stylize("dim")
        elif line.startswith("Setting ignored: "):
            text.stylize("yellow")
        elif line.startswith("Next: "):
            text.stylize("bold", 0, len("Next:"))
        elif line.endswith(" passed") or line == "No code changed":
            text.stylize("green")
        console.print(text, soft_wrap=True)


# Files that are never code: docs, settings, data and images. Anything else
# (an unknown suffix, a script without one) counts as code.
_NOT_CODE_SUFFIXES = frozenset(
    {
        ".md", ".markdown", ".rst", ".txt", ".adoc", ".org",
        ".toml", ".cfg", ".ini", ".yaml", ".yml", ".json", ".lock",
        ".csv", ".tsv", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".pdf",
    }
)


def _code_changed(comparison) -> bool:
    """Whether the change touches anything but docs, settings and data."""
    for item in comparison.changed:
        for path in (item.path, item.base_path):
            if not path:
                continue
            name = Path(path).name
            suffix = Path(path).suffix.lower()
            if suffix in _NOT_CODE_SUFFIXES:
                continue
            # .gitignore, .editorconfig; LICENSE, README, CODEOWNERS.
            if not suffix and (name.startswith(".") or name == name.upper()):
                continue
            return True
    return False


def _display_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _write_step_summary(build_markdown) -> None:
    """Append the receipt to $GITHUB_STEP_SUMMARY; never affects the exit code."""
    if not os.environ.get("GITHUB_STEP_SUMMARY"):
        return
    from skylos.commands.defend_cmd import (
        _append_github_step_summary,
        _github_step_summary_path,
    )

    path = _github_step_summary_path(os.environ["GITHUB_STEP_SUMMARY"])
    if path is None:
        return
    try:
        markdown = build_markdown()
    except Exception:
        logger.debug("could not render the done summary", exc_info=True)
        return
    _append_github_step_summary(path, markdown)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run_done_command(sys.argv[1:]))
