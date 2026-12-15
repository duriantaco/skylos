"""Package versions a workflow fixes outside the ``run:`` text (SKY-D341).

``npx -y "typescript@$TS_VERSION"`` runs one known version when every value
``TS_VERSION`` can have is an exact version written in the workflow: in the
step's, the job's or the workflow's ``env:``, or in the job's matrix.

A job or workflow value can change on the way to the step, through
``$GITHUB_ENV`` or a local action, so it counts only when the job has neither.
A name the script sets itself, or that the workflow does not write out, stays
as it is in the text.
"""

from __future__ import annotations

import re
from typing import Any

from skylos.rules.config.cicd.env_file_values import fixed_variables
from skylos.rules.config.cicd.runner_labels import matrix_values
from skylos.security.command_guard_policy import EXACT_VERSION

_EXACT_VERSION_RE = re.compile(EXACT_VERSION)
_VARIABLE_RE = re.compile(
    r"\$\{(?P<braced>[A-Za-z_]\w*)\}|\$(?P<plain>[A-Za-z_]\w*)"
    r"|\$\{\{\s*(?P<context>env|matrix)\.(?P<name>[A-Za-z_][\w-]*)\s*\}\}"
)


def with_fixed_versions(
    run: str, data: dict[str, Any], job: dict[str, Any], step: dict[str, Any]
) -> str:
    """``run`` with each variable that always holds an exact version replaced
    by such a version."""
    if fixed_variables(run) is None:
        return run

    def replace(match: re.Match[str]) -> str:
        if match.group("context") == "matrix":
            versions = matrix_values(job, match.group("name"))
        else:
            name = match.group("braced") or match.group("plain") or match.group("name")
            versions = _environment_values(name, run, data, job, step)
        if versions and all(_is_exact_version(version) for version in versions):
            return versions[0]
        return match.group(0)

    return _VARIABLE_RE.sub(replace, run)


def _is_exact_version(value: Any) -> bool:
    return isinstance(value, str) and _EXACT_VERSION_RE.fullmatch(value) is not None


def _environment_values(
    name: str,
    run: str,
    data: dict[str, Any],
    job: dict[str, Any],
    step: dict[str, Any],
) -> list[Any] | None:
    if re.search(rf"(?<![\w${{.]){re.escape(name)}\b", run):
        return None
    layers = [step.get("env"), job.get("env"), data.get("env")]
    if "container" in job or not all(
        layer is None or isinstance(layer, dict) for layer in layers
    ):
        return None
    for layer in layers:
        spelled = [key for key in layer or {} if str(key).lower() == name.lower()]
        if not spelled:
            continue
        if spelled != [name] or (layer is not step.get("env") and _env_can_change(job)):
            return None
        return _written_values(layer[name], job)
    return None


def _written_values(value: Any, job: dict[str, Any]) -> list[Any] | None:
    if not isinstance(value, str) or "${{" not in value:
        return [value]
    match = _VARIABLE_RE.fullmatch(value.strip())
    if match is None or match.group("context") != "matrix":
        return None
    return matrix_values(job, match.group("name"))


def _env_can_change(job: dict[str, Any]) -> bool:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return True
    return any(_step_sets_environment(step) for step in steps if isinstance(step, dict))


def _step_sets_environment(step: dict[str, Any]) -> bool:
    uses = step.get("uses")
    if isinstance(uses, str) and uses.strip().startswith("."):
        return True
    return "GITHUB_ENV" in str(step.get("run") or "").upper()
