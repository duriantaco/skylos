"""Cross-layer GitHub Actions <-> Terraform AWS OIDC trust takeover proof."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.config.cicd.yaml_source import load_yaml_with_locations
from skylos.rules.config.findings import config_finding
from skylos.rules.config.terraform.model import Project, load_project
from skylos.rules.config.terraform.oidc_github_yaml import (
    MAX_YAML_BYTES,
    WorkflowOidcJob,
    discover_workflow_files,
    extract_workflow_oidc_jobs,
)
from skylos.rules.config.terraform.oidc_if_proof import (
    condition_blocks_event,
    condition_gates_actor_or_same_repo,
    condition_gates_protected_ref,
)
from skylos.rules.config.terraform.oidc_roles import (
    TerraformOidcRole,
    extract_github_oidc_roles,
)

OIDC_WORKFLOW_RULE = "SKY-D440"
SUPPORTED_RULES = frozenset({OIDC_WORKFLOW_RULE})

_PROTECTED_BRANCHES = frozenset({"main", "master", "prod", "production", "release"})


def _is_unrestricted_branch_pattern(entry: Any) -> bool:
    if not isinstance(entry, str):
        return False
    cleaned = entry.strip()
    if cleaned.startswith("!"):
        return False
    if cleaned in {"*", "**"}:
        return True
    return cleaned.lower() not in _PROTECTED_BRANCHES and not cleaned.startswith(
        "release/"
    )


def _push_allows_arbitrary_branch(push_cfg: dict[str, Any]) -> bool:
    if "tags" in push_cfg and "branches" not in push_cfg:
        return False
    branches = push_cfg.get("branches")
    if not isinstance(branches, list) or not branches:
        return True
    return any(_is_unrestricted_branch_pattern(entry) for entry in branches)


def _match_named_role(
    role_name: str, roles: list[TerraformOidcRole]
) -> list[tuple[TerraformOidcRole, str]]:
    matched: list[tuple[TerraformOidcRole, str]] = []
    for role in roles:
        if role.role_name == role_name:
            matched.append((role, "exact_role_name"))
        elif role.role_name_prefix and role_name.startswith(role.role_name_prefix):
            matched.append((role, "role_name_prefix"))
    return matched


def _match_job_to_roles(
    job: WorkflowOidcJob,
    roles: list[TerraformOidcRole],
    has_unresolved_role: bool,
) -> list[tuple[TerraformOidcRole, str]]:
    if job.role_name is not None:
        return _match_named_role(job.role_name, roles)
    if job.is_dynamic_ref and len(roles) == 1 and not has_unresolved_role:
        return [(roles[0], "unique_repo_oidc_role")]
    return []


def _job_or_step_excludes_event(job: WorkflowOidcJob, event_name: str) -> bool:
    return condition_blocks_event(job.job_if, event_name) or condition_blocks_event(
        job.step_if, event_name
    )


def _job_or_step_actor_gated(job: WorkflowOidcJob, event_name: str) -> bool:
    return condition_gates_actor_or_same_repo(
        job.job_if, event_name
    ) or condition_gates_actor_or_same_repo(job.step_if, event_name)


def _job_or_step_ref_gated(job: WorkflowOidcJob) -> bool:
    return condition_gates_protected_ref(job.job_if) or condition_gates_protected_ref(
        job.step_if
    )


def _is_privileged_event_unguarded(
    event: str, job: WorkflowOidcJob, role: TerraformOidcRole
) -> bool:
    if event not in job.triggers:
        return False
    if _job_or_step_excludes_event(job, event) or _job_or_step_actor_gated(job, event):
        return False
    if job.environment and not (role.trust.allows_any_ref or role.trust.allows_any_repo):
        return False
    return not (job.environment and role.trust.locked_to_environments_only)


def _prove_privileged_event_bypass(
    job: WorkflowOidcJob, role: TerraformOidcRole
) -> tuple[str, str] | None:
    if not (role.trust.allows_default_branch_ref or role.trust.allows_any_repo):
        return None
    for event in ("pull_request_target", "issue_comment"):
        if _is_privileged_event_unguarded(event, job, role):
            return (
                "pull_request_target_oidc_bypass",
                (
                    f"Job '{job.job_id}' runs on '{event}' with id-token: write "
                    f"and assumes Terraform role '{role.resource_address}', whose OIDC trust "
                    "policy accepts base-branch or wildcard subjects; untrusted fork PRs or "
                    "comments can mint base-branch OIDC tokens to assume this AWS role."
                ),
            )
    return None


def _prove_pull_request_takeover(
    job: WorkflowOidcJob, role: TerraformOidcRole
) -> tuple[str, str] | None:
    trust = role.trust
    if (
        "pull_request" not in job.triggers
        or _job_or_step_excludes_event(job, "pull_request")
        or _job_or_step_actor_gated(job, "pull_request")
        or _job_or_step_ref_gated(job)
        or (job.environment and trust.locked_to_environments_only)
        or not trust.allows_pull_request
    ):
        return None
    return (
        "pull_request_oidc_assumption",
        (
            f"Job '{job.job_id}' runs on 'pull_request' with id-token: write "
            f"and assumes Terraform role '{role.resource_address}', whose OIDC trust "
            "policy permits pull_request or wildcard subjects."
        ),
    )


def _prove_branch_or_dispatch_takeover(
    job: WorkflowOidcJob, role: TerraformOidcRole
) -> tuple[str, str] | None:
    if job.environment or not role.trust.allows_any_ref or _job_or_step_ref_gated(job):
        return None
    if (
        "push" in job.triggers
        and not _job_or_step_excludes_event(job, "push")
        and _push_allows_arbitrary_branch(job.triggers["push"])
    ):
        return (
            "unrestricted_branch_oidc_assumption",
            (
                f"Job '{job.job_id}' runs on unrestricted branch pushes with id-token: write "
                f"and assumes Terraform role '{role.resource_address}', whose OIDC trust "
                "policy permits any branch or wildcard subject."
            ),
        )
    if "workflow_dispatch" in job.triggers and not _job_or_step_excludes_event(
        job, "workflow_dispatch"
    ):
        return (
            "unrestricted_dispatch_oidc_assumption",
            (
                f"Job '{job.job_id}' runs on 'workflow_dispatch' without an approval-gated "
                f"environment and assumes Terraform role '{role.resource_address}', whose OIDC "
                "trust policy allows any ref or wildcard subject."
            ),
        )
    return None


def _prove_cross_layer_takeover(
    job: WorkflowOidcJob, role: TerraformOidcRole
) -> tuple[str, str] | None:
    return (
        _prove_privileged_event_bypass(job, role)
        or _prove_pull_request_takeover(job, role)
        or _prove_branch_or_dispatch_takeover(job, role)
    )


def _matches_changed_scope(
    changed_paths: set[Path] | None, workflow_file: Path, role_file: str
) -> bool:
    if changed_paths is None:
        return True
    return (
        workflow_file.resolve() in changed_paths
        or Path(role_file).resolve() in changed_paths
    )


def _build_cross_layer_finding(
    wf_path: Path,
    job: WorkflowOidcJob,
    role: TerraformOidcRole,
    *,
    link_kind: str,
    attack_kind: str,
    message: str,
) -> dict[str, Any]:
    finding = config_finding(
        rule_id=OIDC_WORKFLOW_RULE,
        domain="cloud",
        provider="aws",
        name=f"{job.job_id}->{role.resource_address}",
        message=message,
        file=wf_path,
        line=job.line,
        severity="HIGH",
        value=f"{job.job_id}:{role.resource_address}",
        finding_type="terraform",
    )
    finding["metadata"] = {
        "cross_layer": {
            "attack_kind": attack_kind,
            "link_kind": link_kind,
            "workflow_file": str(wf_path),
            "workflow_line": job.line,
            "job_id": job.job_id,
            "triggers": sorted(job.triggers),
            "role_resource": role.resource_address,
            "role_name": role.role_name,
            "role_file": role.file,
            "role_line": role.line,
            "oidc_sub_patterns": list(role.trust.sub_patterns),
            "attached_policies": list(role.attached_policies),
        }
    }
    return finding


def _load_workflows_and_roles(
    resolved_root: Path,
    *,
    project: Project | None,
    changed_files: set[str] | None,
    exclude_folders: list[str] | tuple[str, ...] | None,
) -> tuple[list[Path], list[TerraformOidcRole], bool]:
    if project is not None and changed_files is None:
        roles, has_unresolved = extract_github_oidc_roles(project)
        if not roles:
            return [], [], has_unresolved
        return discover_workflow_files(resolved_root, exclude_folders), roles, has_unresolved
    workflows = discover_workflow_files(resolved_root, exclude_folders)
    if not workflows:
        return [], [], False
    loaded_project = load_project(resolved_root, exclude_folders=exclude_folders)
    roles, has_unresolved = extract_github_oidc_roles(loaded_project)
    return workflows, roles, has_unresolved


def _scan_workflow_file(
    resolved_root: Path,
    wf_path: Path,
    *,
    roles: list[TerraformOidcRole],
    has_unresolved_role: bool,
    changed_paths: set[Path] | None,
    seen: set[tuple[str, int, str]],
) -> list[dict[str, Any]]:
    raw = read_project_text_no_symlink(
        resolved_root, wf_path, max_bytes=MAX_YAML_BYTES, encoding="utf-8"
    )
    if raw is None:
        return []
    loaded = load_yaml_with_locations(raw)
    if loaded is None or not isinstance(loaded[0], dict):
        return []
    data, source = loaded
    if source.has_ambiguous_mappings():
        return []
    findings: list[dict[str, Any]] = []
    for job in extract_workflow_oidc_jobs(wf_path, data, source):
        for role, link_kind in _match_job_to_roles(job, roles, has_unresolved_role):
            if not _matches_changed_scope(changed_paths, wf_path, role.file):
                continue
            proof = _prove_cross_layer_takeover(job, role)
            key = (str(wf_path), job.line, role.resource_address)
            if proof is None or key in seen:
                continue
            seen.add(key)
            findings.append(
                _build_cross_layer_finding(
                    wf_path,
                    job,
                    role,
                    link_kind=link_kind,
                    attack_kind=proof[0],
                    message=proof[1],
                )
            )
    return findings


def _resolve_changed_paths(
    resolved_root: Path, changed_files: set[str] | None
) -> set[Path] | None:
    if changed_files is None:
        return None
    return {
        (resolved_root / name if not Path(name).is_absolute() else Path(name)).resolve()
        for name in changed_files
    }


def scan_github_terraform_oidc(
    root: str | Path,
    *,
    project: Project | None = None,
    changed_files: set[str] | None = None,
    ignore: set[str] | None = None,
    exclude_folders: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Prove cross-layer GitHub Actions <-> Terraform AWS OIDC takeover paths."""
    if OIDC_WORKFLOW_RULE in set(ignore or ()):
        return []
    root_path = Path(os.path.abspath(root))
    if root_path.is_symlink() or not root_path.is_dir():
        return []
    resolved_root = root_path.resolve()
    workflow_files, roles, has_unresolved_role = _load_workflows_and_roles(
        resolved_root,
        project=project,
        changed_files=changed_files,
        exclude_folders=exclude_folders,
    )
    if not workflow_files or not roles:
        return []
    changed_paths = _resolve_changed_paths(resolved_root, changed_files)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for wf_path in workflow_files:
        findings.extend(
            _scan_workflow_file(
                resolved_root,
                wf_path,
                roles=roles,
                has_unresolved_role=has_unresolved_role,
                changed_paths=changed_paths,
                seen=seen,
            )
        )
    return findings
