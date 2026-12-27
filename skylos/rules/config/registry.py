from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from skylos.core.file_discovery import should_exclude_path
from skylos.core.git_context import GitContext
from skylos.rules.config.agent_publish import scan_agent_publish
from skylos.rules.config.cicd.github_actions import (
    scan_github_actions,
    scan_github_actions_file,
    workflow_yaml_session,
)
from skylos.rules.config.cicd.gitlab_ci import scan_gitlab_ci, scan_gitlab_ci_file
from skylos.rules.config.container.dockerfile import scan_dockerfiles
from skylos.rules.config.deployment.exposure import scan_deployment_exposure
from skylos.rules.config.deployment.spring import scan_spring_actuator
from skylos.rules.config.edge.docker_compose import scan_docker_compose
from skylos.rules.config.edge.envoy import scan_envoy_http1
from skylos.rules.config.edge.systemd import scan_systemd
from skylos.rules.config.gpu.compatibility import scan_gpu_compatibility
from skylos.rules.config.kubernetes import scan_kubernetes
from skylos.rules.config.kubernetes.model import load_project as load_yaml_project
from skylos.rules.config.terraform.scanner import scan_terraform
from skylos.rules.config.web import scan_subresource_integrity


def _subfolder_repository(
    root: str | Path, scan_paths: list[str] | tuple[str, ...] | None = None
) -> Path | None:
    """The Git top when ``root`` is a subfolder of that worktree (and every
    list target belongs to it); None otherwise."""
    requested = Path(root)
    if requested.is_symlink() or not requested.is_dir():
        return None
    scope = requested.resolve()
    try:
        context = GitContext.from_path(scope)
        proof = context.run("rev-parse", "--show-toplevel")
    except (OSError, subprocess.SubprocessError):
        # Git proof is optional. Selected-directory checks must still run.
        return None
    if proof.returncode != 0 or not proof.stdout.strip():
        return None
    repository = Path(proof.stdout.strip()).resolve()
    if repository != context.root.resolve() or not scope.is_relative_to(repository):
        return None
    if scope == repository:
        return None  # The selected-root scanners already cover these files.
    # A common configuration directory does not prove that separate list
    # targets belong to its worktree (for example, nested repositories).
    if scan_paths is not None:
        for target in scan_paths:
            try:
                owner = GitContext.from_path(target)
                owner_proof = owner.run("rev-parse", "--show-toplevel")
            except (OSError, subprocess.SubprocessError):
                return None
            if (
                owner_proof.returncode != 0
                or not owner_proof.stdout.strip()
                or Path(owner_proof.stdout.strip()).resolve() != repository
                or owner.root.resolve() != repository
            ):
                return None
    return repository


def _repository_workflows(repository: Path) -> list[Path]:
    """Workflow files GitHub, Gitea and Forgejo run from the repository top."""
    found: list[Path] = []
    for forge in (".github", ".gitea", ".forgejo"):
        folder = repository / forge
        workflows = folder / "workflows"
        if folder.is_symlink() or workflows.is_symlink() or not workflows.is_dir():
            continue
        found.extend(
            path
            for path in sorted(workflows.iterdir())
            if path.suffix.lower() in {".yml", ".yaml"}
            and path.is_file()
            and not path.is_symlink()
        )
    return found


def _repository_ci_findings(
    root: str | Path,
    *,
    changed_files: set[str] | None,
    ignore: set[str] | None,
    analysis_errors: list[dict[str, Any]] | None = None,
    scan_paths: list[str] | tuple[str, ...] | None = None,
    repository: Path | None = None,
) -> list[dict[str, Any]]:
    """Active worktree CI contracts also apply to a source-directory scan."""
    if repository is None:
        repository = _subfolder_repository(root, scan_paths)
    if repository is None:
        return []
    scope = Path(root).resolve()
    selected = (
        None
        if changed_files is None
        else {Path(os.path.abspath(repository / path)) for path in changed_files}
    )
    candidates: list[tuple[Path, Any]] = [
        (path, scan_github_actions_file) for path in _repository_workflows(repository)
    ]
    gitlab = repository / ".gitlab-ci.yml"
    if gitlab.is_file() and not gitlab.is_symlink():
        candidates.append((gitlab, scan_gitlab_ci_file))

    findings: list[dict[str, Any]] = []
    for path, scanner in candidates:
        if path.is_relative_to(scope) or (
            selected is not None and path not in selected
        ):
            continue
        if scanner is scan_github_actions_file:
            findings.extend(
                scanner(
                    path,
                    root=repository,
                    ignore=ignore,
                    analysis_errors=analysis_errors,
                )
            )
        else:
            findings.extend(scanner(path, root=repository, ignore=ignore))
    return findings


def scan_config_files(
    root: str | Path,
    *,
    changed_files: set[str] | None = None,
    ignore: set[str] | None = None,
    analysis_errors: list[dict[str, Any]] | None = None,
    required_rules: str | list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None,
    scan_paths: list[str] | tuple[str, ...] | None = None,
    configuration_coverage: dict[str, Any] | None = None,
    exclude_folders: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    findings.extend(
        scan_terraform(
            root,
            changed_files=changed_files,
            ignore=ignore,
            analysis_errors=analysis_errors,
            required_rules=required_rules,
            scan_paths=scan_paths,
            configuration_coverage=configuration_coverage,
            exclude_folders=exclude_folders,
        )
    )
    yaml_project = load_yaml_project(
        root,
        changed_files=changed_files,
        scan_paths=scan_paths,
        exclude_folders=exclude_folders,
    )
    findings.extend(scan_envoy_http1(yaml_project.manifests, ignore=ignore))
    findings.extend(
        scan_kubernetes(
            root,
            project=yaml_project,
            ignore=ignore,
            analysis_errors=analysis_errors,
            required_rules=required_rules,
            configuration_coverage=configuration_coverage,
        )
    )
    subfolder_repo = _subfolder_repository(root, scan_paths)
    with workflow_yaml_session():
        findings.extend(
            scan_github_actions(
                root,
                changed_files=changed_files,
                ignore=ignore,
                analysis_errors=analysis_errors,
            )
        )
        findings.extend(scan_gitlab_ci(root, changed_files=changed_files, ignore=ignore))
        findings.extend(
            scan_agent_publish(
                root,
                changed_files=changed_files,
                ignore=ignore,
                repository=subfolder_repo,
            )
        )
        findings.extend(
            _repository_ci_findings(
                root,
                changed_files=changed_files,
                ignore=ignore,
                analysis_errors=analysis_errors,
                scan_paths=scan_paths,
                repository=subfolder_repo,
            )
        )
    findings.extend(scan_dockerfiles(root, changed_files=changed_files, ignore=ignore))
    findings.extend(
        scan_docker_compose(root, changed_files=changed_files, ignore=ignore)
    )
    findings.extend(scan_systemd(root, changed_files=changed_files, ignore=ignore))
    findings.extend(
        scan_deployment_exposure(root, changed_files=changed_files, ignore=ignore)
    )
    findings.extend(
        scan_spring_actuator(
            root,
            changed_files=changed_files,
            ignore=ignore,
            scan_paths=scan_paths,
            exclude_folders=exclude_folders,
        )
    )
    findings.extend(
        scan_subresource_integrity(
            root,
            changed_files=changed_files,
            ignore=ignore,
            scan_paths=scan_paths,
            exclude_folders=exclude_folders,
            required_rules=required_rules,
            analysis_errors=analysis_errors,
            configuration_coverage=configuration_coverage,
        )
    )
    selection_values = (
        [required_rules] if isinstance(required_rules, str) else required_rules or ()
    )
    normalized_selection = {
        str(rule_id).strip().upper() for rule_id in selection_values
    }
    findings.extend(
        scan_gpu_compatibility(
            root,
            changed_files=changed_files,
            ignore=ignore,
            require_contract=bool(
                normalized_selection
                & {"SKY-GPU000", "SKY-GPU001", "SKY-GPU002", "SKY-GPU003"}
            ),
        )
    )
    return _outside_excluded_folders(findings, root, exclude_folders)


def _outside_excluded_folders(
    findings: list[dict[str, Any]],
    root: str | Path,
    exclude_folders: list[str] | tuple[str, ...] | None,
) -> list[dict[str, Any]]:
    if not exclude_folders:
        return findings
    base = Path(root).resolve()
    if base.is_file():
        base = base.parent
    kept = []
    for finding in findings:
        raw = finding.get("file")
        if not raw:
            kept.append(finding)
            continue
        path = Path(raw)
        if not path.is_absolute():
            path = base / path
        if should_exclude_path(path, base, exclude_folders):
            continue
        kept.append(finding)
    return kept
