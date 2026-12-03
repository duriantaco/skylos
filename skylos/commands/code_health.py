"""Bind code-health receipts to the Git reference used for comparison."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from skylos.core.git_context import GitContext

_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def resolve_code_health_base(project_root: Path, ref: str | None) -> str | None:
    if not ref or ref.startswith("-") or any(ord(char) < 32 for char in ref):
        return None
    try:
        git = GitContext.from_path(project_root)
        result = git.run(
            "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and _COMMIT.fullmatch(commit) else None


def bind_code_health_base(
    report: dict | None, ref: str | None, commit: str | None
) -> None:
    new_code = report.get("new_code") if report is not None else None
    if isinstance(new_code, dict) and commit is not None:
        new_code["base_ref"] = ref
        new_code["base_commit"] = commit
