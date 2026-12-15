"""What code that runs inside a workflow job can take from it.

Two rules report a true exposure whose weight depends on the job around it.
Each check here answers yes only when the workflow text proves it; anything
it cannot read leaves the finding listed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from skylos.rules.config.cicd.actions_expressions import template_spans
from skylos.rules.config.cicd.runner_labels import runner_is_github_hosted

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
_READ_LEVELS = frozenset({"read", "none"})
_SECRET_RE = re.compile(r"\bsecrets\b(?!\s*\.\s*GITHUB_TOKEN\b)", re.IGNORECASE)
# Actions that hand files from this job to another job or a later run.
_KEEPS_FILES_RE = re.compile(r"upload|cache|artifact", re.IGNORECASE)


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


def job_has_nothing_to_take(data: dict[str, Any], job: dict[str, Any]) -> bool:
    """The job declares a token without any write scope, names no secret, runs
    on a machine that is thrown away, and passes no files or outputs on."""
    return (
        _declares_read_only_token(job.get("permissions", data.get("permissions")))
        and runner_is_github_hosted(job)
        and not _names_a_secret([job, data.get("env")])
        and not job.get("outputs")
        and "cache-mode" not in job
        and "cache-mode" not in data
        and not _keeps_files(job)
    )


def _declares_read_only_token(permissions: Any) -> bool:
    if isinstance(permissions, str):
        return permissions.strip() == "read-all"
    return isinstance(permissions, dict) and all(
        str(level).strip().lower() in _READ_LEVELS for level in permissions.values()
    )


def _names_a_secret(value: Any) -> bool:
    return any(
        _SECRET_RE.search(expression)
        for text in _strings(value)
        for expression, _start, _end in template_spans(text)
    )


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _keeps_files(job: dict[str, Any]) -> bool:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return True
    return any(
        isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and (
            step["uses"].strip().startswith(".")
            or _KEEPS_FILES_RE.search(step["uses"]) is not None
        )
        for step in steps
    )
