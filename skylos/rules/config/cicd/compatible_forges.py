"""Pinning rules for GitHub-style workflows that Gitea and Forgejo run.

Gitea reads ``.gitea/workflows`` and Forgejo ``.forgejo/workflows`` with the
same ``uses:``, ``container:`` and ``services:`` syntax as GitHub Actions, and
both download actions by mutable tag unless the ref is a commit ID. Other
GitHub Actions rules (permissions, triggers, token scopes) describe GitHub's
own behaviour and are not applied to these files.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from skylos.rules.config.cicd import github_actions as gha
from skylos.rules.config.cicd.forge_workflow_paths import (
    compatible_workflow_platform,
    is_repository_workflow,
)

# Action owners run by the forge projects themselves, by host. A bare
# ``actions/x@v1`` is fetched from GitHub by Gitea and from data.forgejo.org
# by Forgejo, so it is graded like these.
_FORGE_VENDOR_OWNERS = {
    "github.com": frozenset({"actions", "github"}),
    "code.forgejo.org": frozenset({"actions", "forgejo"}),
    "data.forgejo.org": frozenset({"actions", "forgejo"}),
    "gitea.com": frozenset({"actions"}),
}
# Gitea and Forgejo also host SHA-256 repositories, whose commit IDs have 64.
FULL_COMMIT_ID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)
_ABSOLUTE_USES_RE = re.compile(
    r"https://(?P<host>[^/@\s]+)/(?P<owner>[^/@\s]+)/(?P<rest>.+)"
)


def _uses_is_reported(value: str) -> bool:
    """A Gitea or Forgejo ``uses`` that downloads a movable ref.

    Both forges resolve ``owner/repo@ref`` against their default action
    host (GitHub for Gitea, data.forgejo.org for Forgejo) and also accept an
    absolute ``https://host/owner/repo@ref`` or Gitea's ``self:`` prefix; each
    is reported unless the ref is a full SHA-1 or SHA-256 commit ID. Local
    ``./``, ``../`` and ``$/`` paths and Gitea's ``builtin:`` runner actions
    are not downloaded. A ``${{ }}`` ref cannot be read, so it is left alone.
    """
    text = value.strip()
    if (
        not text
        or text.startswith(("./", "../", "$/", "docker://"))
        or text.lower().startswith("builtin:")
        or "${{" in text
    ):
        return False
    _name, at, ref = text.rpartition("@")
    return not (at and FULL_COMMIT_ID_RE.fullmatch(ref.strip()))


def _uses_severity(value: str) -> str:
    """LOW for a tag of an action the forge projects publish, HIGH otherwise."""
    text = value.strip()
    match = _ABSOLUTE_USES_RE.fullmatch(text)
    if match is None:
        return gha._unpinned_uses_severity(text)
    owners = _FORGE_VENDOR_OWNERS.get(match["host"].lower(), frozenset())
    if match["owner"].lower() not in owners:
        return "HIGH"
    return gha._unpinned_uses_severity(f"actions/{match['rest']}")


def _uses_finding(
    message: str,
    path: Path,
    lines: list[str],
    value: str,
    yaml_path: tuple[Any, ...],
) -> dict[str, Any]:
    return gha._finding(
        rule_id="SKY-D292",
        name="github-actions-unpinned-uses",
        message=message,
        file=path,
        line=gha._line_at(lines, yaml_path, value),
        severity=_uses_severity(value),
        value=value,
    )


def _scan_uses(
    data: dict[str, Any], path: Path, lines: list[str], findings: list[dict[str, Any]]
) -> None:
    for job_uses, uses_path in gha._job_uses_from_workflow(data):
        if _uses_is_reported(job_uses):
            gha._add_finding(
                findings,
                lines,
                _uses_finding(
                    "Reusable workflow reference is not pinned to a full commit SHA.",
                    path,
                    lines,
                    job_uses,
                    uses_path,
                ),
            )
    for step, step_path in gha._steps_with_paths(data, is_workflow=True):
        uses_value = step.get("uses")
        if isinstance(uses_value, str) and _uses_is_reported(uses_value):
            gha._add_finding(
                findings,
                lines,
                _uses_finding(
                    "Action reference is not pinned to a full commit SHA.",
                    path,
                    lines,
                    uses_value,
                    (*step_path, "uses"),
                ),
            )


def _runs_on_lxc(job: dict[str, Any]) -> bool:
    labels = job.get("runs-on")
    values = labels if isinstance(labels, list) else [labels]
    return any(isinstance(label, str) and "lxc" in label.lower() for label in values)


def _job_image_is_oci(image: Any, job: dict[str, Any], platform: str) -> bool:
    """A Forgejo LXC runner reads a job's ``image`` as an LXC
    ``template:release`` such as ``debian:bookworm``, which has no digest.
    Only a name with a registry or namespace path is surely an OCI image."""
    if platform != "forgejo":
        return True
    return isinstance(image, str) and "/" in image and not _runs_on_lxc(job)


_DeclaredImage = tuple[Any, str, tuple[Any, ...]]
_IMAGE = "image"


def _image_and_path(value: Any, path: tuple[Any, ...]) -> tuple[Any, tuple[Any, ...]]:
    """A ``container`` or service is an image name or a mapping with ``image``."""
    if isinstance(value, dict):
        return value.get(_IMAGE), (*path, _IMAGE)
    return value, path


def _job_images(
    job_id: Any, job: dict[str, Any], platform: str
) -> list[_DeclaredImage]:
    container, container_path = _image_and_path(
        job.get("container"), ("jobs", job_id, "container")
    )
    declared = [(container, f"job {job_id}", container_path)]
    services = job.get("services")
    if isinstance(services, dict):
        for service, config in services.items():
            image, path = _image_and_path(config, ("jobs", job_id, "services", service))
            declared.append((image, f"service {service}", path))
    return [item for item in declared if _job_image_is_oci(item[0], job, platform)]


def _declared_images(data: dict[str, Any], platform: str) -> list[_DeclaredImage]:
    images: list[_DeclaredImage] = []
    for job_id, job in gha._jobs(data):
        images.extend(_job_images(job_id, job, platform))
    for step, step_path in gha._steps_with_paths(data, is_workflow=True):
        uses_value = step.get("uses")
        if isinstance(uses_value, str) and uses_value.startswith("docker://"):
            images.append(
                (uses_value[len("docker://") :], "docker action", (*step_path, "uses"))
            )
    return images


def _scan_images(
    data: dict[str, Any],
    path: Path,
    lines: list[str],
    findings: list[dict[str, Any]],
    platform: str,
) -> None:
    for image, location, yaml_path in _declared_images(data, platform):
        if not isinstance(image, str) or not image.strip() or "${{" in image:
            continue
        gha._scan_image_value(
            image=image,
            rule_id="SKY-D296",
            path=path,
            lines=lines,
            findings=findings,
            location=location,
            yaml_path=yaml_path,
        )


def scan_compatible_workflow(
    data: dict[str, Any],
    path: Path,
    lines: list[str],
    ignore: set[str],
    platform: str,
) -> list[dict[str, Any]]:
    """SKY-D292 and SKY-D296 for one Gitea or Forgejo workflow file.

    Images named only inside ``run:`` scripts are not read here: a job can
    build and tag an image before running it, so the name alone does not
    show a download.
    """
    findings: list[dict[str, Any]] = []
    if "SKY-D292" not in ignore:
        _scan_uses(data, path, lines, findings)
    if "SKY-D296" not in ignore:
        _scan_images(data, path, lines, findings, platform)
    for finding in findings:
        finding["provider"] = f"{platform}_actions"
    return findings


def scan_workflow_file(
    file_path: Path, root_path: Path | None, ignore: set[str] | None
) -> list[dict[str, Any]]:
    """Like the GitLab CI reader, an unreadable file is skipped: these forges
    parse YAML differently, and a gap here must not fail a GitHub gate."""
    ignored = set(ignore or ())
    platform = compatible_workflow_platform(file_path)
    if (
        platform is None
        or not is_repository_workflow(file_path, root_path)
        or ignored >= {"SKY-D292", "SKY-D296"}
    ):
        return []
    loaded = gha._load_yaml(file_path, root=root_path, analysis_errors=None)
    if loaded is None:
        return []
    data, lines = loaded
    return scan_compatible_workflow(data, file_path, lines, ignored, platform)
