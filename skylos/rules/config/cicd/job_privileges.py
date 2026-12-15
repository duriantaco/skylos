"""What code that runs inside a workflow job can take from it.

A check here answers yes only when the workflow text proves it; anything it
cannot read leaves the finding listed.
"""

from __future__ import annotations

import re
from typing import Any

# Programs that run code from elsewhere: package managers run the scripts and
# tools of the packages they install, build tools run plugins and build
# scripts, and what a local script or a container image runs is not visible.
_RUNS_OTHER_CODE_RE = re.compile(
    r"(?<![\w./$-])(?:"
    r"npm|npx|pnpm|yarn|bunx?|deno|node|corepack|pip3?|pipx|uvx?|poetry|hatch|tox|nox"
    r"|python[\d.]*|ruby|gem|bundle|rake|perl|php|composer|cargo|cross|go|goreleaser"
    r"|gradle|mvn|ant|sbt|java|dotnet|msbuild|swift|xcodebuild|fastlane|flutter|dart"
    r"|cmake|ctest|make|ninja|meson|just|task|bazel|nix(?:-\w+)?|docker|podman"
    r"|bash|sh|zsh|dash|ksh|fish|pwsh|powershell|cmd|eval|source|xargs"
    r")(?:\.exe|\.cmd)?(?![\w./-])"
)
# A command that is a path, a variable or ``.`` can be any program, and so can
# one that a function gets as an argument. Outside functions a step has no
# positional arguments, so ``$1`` there belongs to awk.
_UNKNOWN_COMMAND_RE = re.compile(
    r"(?m)(?:^|(?<!\\)[;&|(`!{]|\b(?:then|do|else|if|while|until|sudo|exec|env|time"
    r"|nohup|command|timeout[ \t]+\S+|-exec|-execdir)\b)[ \t]*"
    r"[\"']?(?:~?(?:\.{0,2}/)[\w.]|[\w.-]+/[\w./-]*[ \t]*(?:$|[ \t;&|])"
    r"|\$[A-Za-z_{@*]|\.[ \t])"
    r"|[\w-]+[ \t]*\([ \t]*\)[ \t\n]*\{"
)
_POSIX_SHELLS = frozenset({"bash", "sh"})


def later_steps_hold_the_job_token(
    data: dict[str, Any], job: dict[str, Any], later: list[dict[str, Any]]
) -> bool:
    """No step after a checkout gains the job token from ``.git/config``.

    GitHub gives every action the token through ``github.token``, passed or
    not. That is not so for a ``docker://`` image, a job container, or a
    ``run`` step that runs code from elsewhere."""
    if "container" in job:
        return False
    default_shell = _default_shell(job) or _default_shell(data) or "bash"
    return all(_holds_the_job_token(step, default_shell) for step in later)


def _default_shell(mapping: dict[str, Any]) -> Any:
    defaults = mapping.get("defaults")
    run = defaults.get("run") if isinstance(defaults, dict) else None
    return run.get("shell") if isinstance(run, dict) else None


def _holds_the_job_token(step: dict[str, Any], default_shell: Any) -> bool:
    uses = step.get("uses")
    if isinstance(uses, str):
        return not uses.strip().lower().startswith(("docker://", "."))
    run = step.get("run")
    if not isinstance(run, str) or step.get("shell", default_shell) not in _POSIX_SHELLS:
        return False
    return not (_RUNS_OTHER_CODE_RE.search(run) or _UNKNOWN_COMMAND_RE.search(run))
