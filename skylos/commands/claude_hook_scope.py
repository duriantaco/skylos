"""Claude Code hook locations and their effect on unattended PR watches."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

SHELL_MATCHER = "Bash|PowerShell"
PROJECT_NOTE = (
    "Claude Code can refuse to start /steward because .claude/settings.json "
    "sets a PreToolUse hook for Bash. For PR watches, run "
    "`skylos agent install-hooks --claude --user` with Skylos installed outside "
    "any checkout. This leaves the project hook in place. Review its removal "
    "with your team."
)
USER_NOTE = (
    "These hooks apply to all projects for your user. Existing project hooks "
    "stay in place. Use a Skylos executable outside any checkout."
)


def _shell_commands(config: dict[str, Any]) -> Iterator[str]:
    groups = config["hooks"].get("PreToolUse")
    if not isinstance(groups, list):
        return
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            continue
        # Recognize the installer's shell matcher without running project regexes.
        if group.get("matcher") not in (SHELL_MATCHER, "Bash", "^Bash$"):
            continue
        for handler in group["hooks"]:
            if isinstance(handler, dict) and isinstance(handler.get("command"), str):
                yield handler["command"]


def _inside_project(executable: str, project: Path) -> bool:
    path = Path(executable)
    if not path.is_absolute():
        return False
    try:
        return path.is_relative_to(project) or path.resolve().is_relative_to(project)
    except (OSError, RuntimeError, ValueError):
        return False


def project_notes(
    config: dict[str, Any], project: Path, pre_bash_paths: dict[str, str]
) -> list[str]:
    """Only report Skylos pre-bash commands attached to a shell PreToolUse group."""
    paths = [
        pre_bash_paths[cmd] for cmd in _shell_commands(config) if cmd in pre_bash_paths
    ]
    if not paths:
        return []
    notes = [PROJECT_NOTE]
    if any(_inside_project(path, project) for path in paths):
        notes.append("The pre-bash executable is inside this checkout.")
    return notes
