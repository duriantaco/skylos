import json
import re
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from skylos.config import (
    is_standalone_config_name,
    load_config,
    resolve_config_file_path,
)

_PYPROJECT_NAME = "pyproject.toml"
_SKYLOS_TOML_NAME = "skylos.toml"
_DOT_SKYLOS_TOML_NAME = ".skylos.toml"
_CONFIG_CANDIDATES = (_PYPROJECT_NAME, _DOT_SKYLOS_TOML_NAME, _SKYLOS_TOML_NAME)
_MAX_CONFIG_BYTES = 2 * 1024 * 1024


def _detect_newline(content: str) -> str:
    """Use the first line ending for inserted lines, defaulting to LF."""
    match = re.search(r"\r\n?|\n", content)
    return match.group() if match else "\n"


def _find_editable_config_path() -> Path | None:
    for name in _CONFIG_CANDIDATES:
        candidate = Path(name)
        if candidate.is_file():
            return candidate
    return None


def _print_whitelist_usage(console: Console) -> None:
    console.print(
        "[warn]Usage: skylos whitelist <pattern> [--reason 'why'] | --show | --suggest [path][/warn]"
    )
    console.print("\nExamples:")
    console.print(
        "  skylos whitelist --suggest                # suggest entrypoints and grouped rules"
    )
    console.print(
        "  skylos whitelist --suggest . -a           # include security/quality folder overrides"
    )
    console.print("  skylos whitelist 'handle_*'")
    console.print("  skylos whitelist dark_logic --reason 'Called via globals()'")
    console.print("  skylos whitelist --show")
    console.print(
        "\n[muted]Tip: for custom decorators, base classes, or plugin folders, "
        "prefer [bold]dead_code.entrypoints[/bold] / [bold]overrides[/bold] "
        "(or [bold]skylos baseline .[/bold]) over long symbol lists.[/muted]"
    )


def _print_bullet_section(console: Console, title: str, lines: list[str]) -> bool:
    if not lines:
        return False
    console.print(f"\n[dim]{title}:[/dim]")
    for line in lines:
        console.print(f"  • {escape(line)}")
    return True


def _entrypoint_summary_lines(cfg: dict) -> list[str]:
    dead_code = cfg.get("dead_code") or {}
    lines = [f"path: {item}" for item in dead_code.get("entrypoint_paths") or ()]
    lines.extend(f"module: {item}" for item in dead_code.get("entrypoint_modules") or ())
    lines.extend(f"rule: {rule}" for rule in dead_code.get("entrypoints") or ())
    return lines


def _print_whitelist_entries(console: Console, cfg: dict) -> None:
    console.print("[bold]Current whitelist & entrypoints:[/bold]")

    names = [str(name) for name in cfg.get("whitelist", [])]
    documented = [
        f"{name} → {reason}"
        for name, reason in cfg.get("whitelist_documented", {}).items()
    ]
    temporary = [
        f"{name} → {conf.get('reason', '')} (expires: {conf.get('expires', '')})"
        for name, conf in cfg.get("whitelist_temporary", {}).items()
    ]
    entrypoints = _entrypoint_summary_lines(cfg)
    overrides = [
        f"{pattern} → {rules}"
        for pattern, rules in (cfg.get("overrides") or {}).items()
    ]

    printed = any(
        (
            _print_bullet_section(console, "whitelist.names", names),
            _print_bullet_section(console, "whitelist.documented", documented),
            _print_bullet_section(console, "whitelist.temporary", temporary),
            _print_bullet_section(console, "dead_code entrypoints", entrypoints),
            _print_bullet_section(console, "overrides", overrides),
        )
    )
    if not printed:
        console.print(
            "\n[muted]No whitelist, entrypoint, or override entries yet.[/muted]"
        )


def _read_config_text(path: Path) -> str:
    with path.open(encoding="utf-8", newline="") as handle:
        return handle.read(_MAX_CONFIG_BYTES)


def _insert_whitelist_entry(path: Path, pattern: str, reason: str | None) -> str:
    standalone = is_standalone_config_name(path.name)
    section_prefix = "" if standalone else "tool.skylos."
    content = _read_config_text(path)
    newline = _detect_newline(content)

    if reason:
        header = f"[{section_prefix}whitelist.documented]"
        if header in content:
            content = re.sub(
                re.escape(header),
                f'{header}{newline}"{pattern}" = "{reason}"',
                content,
                count=1,
            )
        else:
            content += f'{newline}{header}{newline}"{pattern}" = "{reason}"{newline}'
        path.write_text(content, encoding="utf-8", newline="")
        return "whitelist.documented"

    header = f"[{section_prefix}whitelist]"
    match = re.search(
        rf"({re.escape(header)}[^\[]*?)(names\s*=\s*\[)", content, re.DOTALL
    )
    if match:
        end = match.end(2)
        content = content[:end] + f'{newline}    "{pattern}",' + content[end:]
    elif header in content:
        content = re.sub(
            re.escape(header),
            f'{header}{newline}names = [{newline}    "{pattern}",{newline}]',
            content,
            count=1,
        )
    else:
        content += (
            f"{newline}{header}{newline}names = "
            f'[{newline}    "{pattern}",{newline}]{newline}'
        )
    path.write_text(content, encoding="utf-8", newline="")
    return "whitelist.names"


def _scan_for_suggestions(target: Path, project_root: Path, *, all_checks: bool) -> dict:
    from skylos import analyze as run_analyze
    from skylos.constants import parse_config_exclude_folders, parse_exclude_folders
    from skylos.core.cli_shared import quiet_analyzer_logs

    config_file = resolve_config_file_path()
    cfg = load_config(project_root, config_file=config_file)
    exclude_folders = sorted(
        parse_exclude_folders(config_exclude_folders=cfg.get("exclude"))
    )
    config_excludes = sorted(
        parse_config_exclude_folders(config_exclude_folders=cfg.get("exclude"))
    )
    with quiet_analyzer_logs():
        raw = run_analyze(
            str(target),
            enable_danger=all_checks,
            enable_quality=all_checks,
            enable_ai_defects=all_checks,
            exclude_folders=exclude_folders,
            config_exclude_folders=config_excludes,
            config_file=config_file,
        )
    return json.loads(raw)


def _render_suggestions(
    console: Console, suggestions: list[dict], target_file: str
) -> None:
    if not suggestions:
        console.print(
            "[good]No repeated repo-shape clusters found "
            "(3+ findings sharing a decorator, class, or folder).[/good]"
        )
        console.print(
            "[muted]For one-off symbols use [bold]skylos whitelist <name> --reason '...'[/bold], "
            "or freeze existing findings with [bold]skylos baseline .[/bold].[/muted]"
        )
        return

    console.print(
        f"\n[bold]Suggested rules to review and paste into {escape(target_file)}:[/bold]"
    )
    if any(entry["kind"] == "entrypoint_variable" for entry in suggestions):
        console.print(
            "[muted]Check which app celery -A loads. Add only its block, "
            "then rerun the scan and check unrelated findings.[/muted]\n"
        )
    else:
        console.print(
            "[muted]Only add rules for code that is genuinely live or exempt by design.[/muted]\n"
        )
    for index, entry in enumerate(suggestions, start=1):
        console.print(f"[bold]{index}. {escape(entry['summary'])}[/bold]")
        if entry.get("samples"):
            console.print(f"   [dim]Examples: {escape(', '.join(entry['samples']))}[/dim]")
        for line in entry["toml"].splitlines():
            console.print(f"   [cyan]{escape(line)}[/cyan]", soft_wrap=True)
        console.print()
    console.print(
        "[muted]Need to adopt Skylos on legacy code without editing config yet? "
        "Run [bold]skylos baseline .[/bold] then scan with [bold]--baseline[/bold].[/muted]"
    )


def run_whitelist_suggest(path: str = ".", *, all_checks: bool = False) -> int:
    from skylos.ui.config_hints import suggest_config_rules, suggestion_file

    console = Console()
    target = Path(path).expanduser().resolve()
    project_root = target.parent if target.is_file() else target
    console.print(
        f"[bold]Scanning {escape(path)} for entrypoints and repeated findings...[/bold]"
    )
    result = _scan_for_suggestions(target, project_root, all_checks=all_checks)
    has_hint = any(
        item.get("entrypoint_hint") for item in result.get("unused_variables", ())
    )
    target_file = suggestion_file(
        project_root, default=_PYPROJECT_NAME if has_hint else _SKYLOS_TOML_NAME
    )
    suggestions = suggest_config_rules(
        result,
        project_root=project_root,
        standalone=is_standalone_config_name(target_file),
    )
    _render_suggestions(console, suggestions, target_file)
    return 0


def run_whitelist(pattern=None, reason=None, show=False):
    console = Console()
    path = _find_editable_config_path()

    if not show and not pattern:
        _print_whitelist_usage(console)
        return

    if path is None:
        console.print(
            f"[bad]No {_PYPROJECT_NAME} or {_SKYLOS_TOML_NAME} found. Run 'skylos init' first.[/bad]"
        )
        return

    cfg = load_config(path)
    if show:
        _print_whitelist_entries(console, cfg)
        return

    bucket = _insert_whitelist_entry(path, pattern, reason)
    console.print(f"[good]✓ Added '{escape(str(pattern))}' to {bucket}[/good]")
    console.print("[muted]Run 'skylos whitelist --show' to see all entries[/muted]")


def _parse_whitelist_argv(argv: list[str]) -> dict:
    parsed = {
        "pattern": None,
        "reason": None,
        "show": False,
        "suggest": False,
        "all_checks": False,
        "help": False,
    }
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--show", "-s"):
            parsed["show"] = True
        elif arg in ("--suggest", "--from-scan"):
            parsed["suggest"] = True
        elif arg in ("-a", "--all"):
            parsed["all_checks"] = True
        elif arg in ("-h", "--help"):
            parsed["help"] = True
        elif arg in ("--reason", "-r") and i + 1 < len(argv):
            parsed["reason"] = argv[i + 1]
            i += 1
        elif not arg.startswith("-"):
            parsed["pattern"] = arg
        i += 1
    return parsed


def run_whitelist_command(argv: list[str]) -> int:
    parsed = _parse_whitelist_argv(argv)
    if parsed["help"]:
        _print_whitelist_usage(Console())
        return 0
    if parsed["suggest"]:
        return run_whitelist_suggest(
            parsed["pattern"] or ".", all_checks=parsed["all_checks"]
        )
    run_whitelist(
        pattern=parsed["pattern"], reason=parsed["reason"], show=parsed["show"]
    )
    return 0
