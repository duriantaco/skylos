"""GitHub Actions workflow discovery and OIDC job extraction for Terraform proofs."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.core.file_discovery import should_exclude_path
from skylos.rules.config.cicd.yaml_source import YamlSource

MAX_WORKFLOW_FILES = 128
MAX_YAML_BYTES = 1_000_000

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".terraform",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "build",
        "dist",
        "__pycache__",
    }
)
_ROLE_ARN_NAME_RE = re.compile(
    r":role/(?:[A-Za-z0-9+=,.@_-]+/)*([A-Za-z0-9+=,.@_-]+)\Z"
)
_ENV_EXPR_RE = re.compile(r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_DYNAMIC_EXPR_RE = re.compile(r"\$\{\{[^}]+\}\}")
_COOKIECUTTER_RE = re.compile(r"\{\{.*\}\}")


@dataclass(frozen=True)
class WorkflowOidcJob:
    file: Path
    line: int
    job_id: str
    triggers: dict[str, Any]
    role_name: str | None
    role_expr: str
    is_dynamic_ref: bool
    environment: str | None
    job_if: Any
    step_if: Any


def _keep_walk_dir(
    parent: Path,
    name: str,
    root: Path,
    exclude_folders: list[str] | tuple[str, ...] | None,
) -> bool:
    return (
        name not in _SKIP_DIRS
        and not _COOKIECUTTER_RE.search(name)
        and not (parent / name).is_symlink()
        and not should_exclude_path(parent / name, root, exclude_folders)
    )


def _collect_workflow_paths(
    parent: Path,
    names: list[str],
    root: Path,
    exclude_folders: list[str] | tuple[str, ...] | None,
) -> list[Path]:
    paths: list[Path] = []
    for name in sorted(names):
        path = parent / name
        if (
            name.lower().endswith((".yml", ".yaml"))
            and not path.is_symlink()
            and not should_exclude_path(path, root, exclude_folders)
        ):
            paths.append(path)
    return paths


def discover_workflow_files(
    root: Path, exclude_folders: list[str] | tuple[str, ...] | None
) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        return []
    found: list[Path] = []
    for current, dirs, names in os.walk(root, followlinks=False, onerror=lambda _e: None):
        parent = Path(current)
        dirs[:] = [
            name
            for name in sorted(dirs)
            if _keep_walk_dir(parent, name, root, exclude_folders)
        ]
        if parent.name != "workflows" or parent.parent.name != ".github":
            continue
        found.extend(_collect_workflow_paths(parent, names, root, exclude_folders))
        if len(found) >= MAX_WORKFLOW_FILES:
            return found[:MAX_WORKFLOW_FILES]
    return found


def _normalize_triggers(data: dict[str, Any]) -> dict[str, Any]:
    raw_on = data.get("on") if "on" in data else data.get(True)
    if isinstance(raw_on, str):
        return {raw_on.strip(): {}}
    if isinstance(raw_on, list):
        return {item.strip(): {} for item in raw_on if isinstance(item, str)}
    if isinstance(raw_on, dict):
        return {
            str(key).strip(): (val if isinstance(val, dict) else {})
            for key, val in raw_on.items()
        }
    return {}


def _has_id_token_write(job: dict[str, Any], workflow_perms: Any) -> bool:
    perms = job.get("permissions") if "permissions" in job else workflow_perms
    if isinstance(perms, str):
        return perms.strip().lower() == "write-all"
    if isinstance(perms, dict):
        return str(perms.get("id-token", "")).strip().lower() == "write"
    return False


def _extract_env_name(job: dict[str, Any]) -> str | None:
    raw = job.get("environment")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, dict):
        name = raw.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return None


def _resolve_role_input(
    raw_role: str, merged_env: dict[str, str]
) -> tuple[str | None, bool]:
    text = raw_role.strip()
    match = _ENV_EXPR_RE.fullmatch(text)
    if match is not None and match.group(1) in merged_env:
        text = merged_env[match.group(1)].strip()
    suffix_match = _ROLE_ARN_NAME_RE.search(text)
    if suffix_match is not None and not _DYNAMIC_EXPR_RE.search(suffix_match.group(1)):
        return suffix_match.group(1), False
    return None, bool(_DYNAMIC_EXPR_RE.search(text))


def _merge_literal_env(*mappings: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    for mapping in mappings:
        if not isinstance(mapping, dict):
            continue
        for key, value in mapping.items():
            if isinstance(key, str) and isinstance(value, str):
                merged[key] = value
    return merged


def _step_to_oidc_job(
    step: Any,
    idx: int,
    *,
    path: Path,
    job_id: str,
    job: dict[str, Any],
    triggers: dict[str, Any],
    workflow_env: Any,
    source: YamlSource,
) -> WorkflowOidcJob | None:
    if not isinstance(step, dict):
        return None
    uses = str(step.get("uses") or "").strip()
    if not uses.lower().startswith("aws-actions/configure-aws-credentials@"):
        return None
    with_map = step.get("with")
    raw_role = with_map.get("role-to-assume") if isinstance(with_map, dict) else None
    if not isinstance(raw_role, str) or not raw_role.strip():
        return None
    merged_env = _merge_literal_env(workflow_env, job.get("env"), step.get("env"))
    role_name, is_dynamic = _resolve_role_input(raw_role, merged_env)
    line = source.line_for_path(("jobs", job_id, "steps", idx, "uses")) or 1
    return WorkflowOidcJob(
        file=path,
        line=line,
        job_id=job_id,
        triggers=triggers,
        role_name=role_name,
        role_expr=raw_role.strip(),
        is_dynamic_ref=is_dynamic,
        environment=_extract_env_name(job),
        job_if=job.get("if"),
        step_if=step.get("if"),
    )


def _extract_job_oidc_steps(
    path: Path,
    job_id: str,
    job: dict[str, Any],
    *,
    triggers: dict[str, Any],
    workflow_env: Any,
    source: YamlSource,
) -> list[WorkflowOidcJob]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    found: list[WorkflowOidcJob] = []
    for idx, step in enumerate(steps):
        parsed = _step_to_oidc_job(
            step,
            idx,
            path=path,
            job_id=job_id,
            job=job,
            triggers=triggers,
            workflow_env=workflow_env,
            source=source,
        )
        if parsed is not None:
            found.append(parsed)
    return found


def extract_workflow_oidc_jobs(
    path: Path, data: dict[str, Any], source: YamlSource
) -> list[WorkflowOidcJob]:
    triggers = _normalize_triggers(data)
    raw_jobs = data.get("jobs")
    if not triggers or not isinstance(raw_jobs, dict):
        return []
    workflow_perms = data.get("permissions")
    workflow_env = data.get("env")
    jobs: list[WorkflowOidcJob] = []
    for job_id, job in raw_jobs.items():
        if (
            isinstance(job_id, str)
            and isinstance(job, dict)
            and _has_id_token_write(job, workflow_perms)
        ):
            jobs.extend(
                _extract_job_oidc_steps(
                    path,
                    job_id,
                    job,
                    triggers=triggers,
                    workflow_env=workflow_env,
                    source=source,
                )
            )
    return jobs
