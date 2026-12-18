"""Bounded AWS ECS task definition security analysis (SKY-D443)."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

from skylos.rules.config.findings import config_finding
from skylos.rules.config.terraform.iam_common import _evaluate_resource, _result
from skylos.rules.config.terraform.model import Project, Resource, is_unknown
from skylos.rules.config.terraform.policy_doc import resolve_json_value

ECS_TASK_RISK_RULE = "SKY-D443"
ECS_RESOURCES = frozenset({"aws_ecs_task_definition"})
SUPPORTED_RULES = frozenset({ECS_TASK_RISK_RULE})
SUPPORTED_RESOURCES = ECS_RESOURCES

_DANGEROUS_CAPS = frozenset(
    {"ALL", "DAC_OVERRIDE", "NET_ADMIN", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"}
)
_SENSITIVE_HOST_DIRS = frozenset({"/etc", "/proc", "/sys", "/var/lib/kubelet"})
_SENSITIVE_HOST_SOCKETS = frozenset(
    f"{prefix}/{suffix}"
    for prefix in ("/run", "/var/run")
    for suffix in (
        "docker.sock",
        "containerd/containerd.sock",
        "crio/crio.sock",
        "cri-dockerd.sock",
        "dockershim.sock",
        "k3s/containerd/containerd.sock",
        "podman/podman.sock",
    )
)
_SECRET_ENV_NAME_RE = re.compile(
    r"(?:^|_)(?:API_KEY|ACCESS_KEY|CLIENT_SECRET|CREDENTIALS?|PASSWORD|PASSWD|"
    r"PRIVATE_KEY|SECRET_KEY|SECRET|TOKEN|AUTH_TOKEN|SIGNING_KEY)(?:_|$)",
    re.I,
)
_NON_SECRET_SUFFIXES = (
    "_FILE",
    "_PATH",
    "_DIR",
    "_NAME",
    "_ARN",
    "_ID",
    "_URL",
    "_URI",
    "_HOST",
    "_PORT",
    "_USER",
    "_USERNAME",
    "_EMAIL",
    "_REGION",
    "_ENABLED",
    "_MODE",
    "_TIMEOUT",
    "_TTL",
    "_HEADER",
    "_ALGO",
    "_ALGORITHM",
    "_TYPE",
    "_FORMAT",
    "_VERSION",
    "_PREFIX",
    "_SUFFIX",
    "_BUCKET",
    "_TABLE",
    "_ENDPOINT",
    "_ISSUER",
    "_AUDIENCE",
    "_SCOPE",
    "_SCOPES",
    "_LENGTH",
    "_BITS",
    "_ROUNDS",
    "_COUNT",
)
_PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "dummy",
        "example",
        "fake",
        "none",
        "null",
        "placeholder",
        "replace_me",
        "replace-me",
        "sample",
        "test",
        "todo",
        "true",
        "false",
        "xxx",
        "your_secret_here",
        "your-secret-here",
    }
)
_MESSAGE = (
    "Terraform declares a high-risk Amazon ECS task definition (privileged "
    "container, host PID namespace, dangerous capability, sensitive host "
    "volume mount, or plaintext secret in environment). Harden the task "
    "definition and inject secrets via secrets[].valueFrom."
)


def _is_sensitive_host_path(path_value: str) -> bool:
    cleaned = path_value.strip()
    if not cleaned.startswith("/"):
        return False
    normalized = posixpath.normpath(cleaned)
    if normalized == "/" or normalized in _SENSITIVE_HOST_SOCKETS:
        return True
    return any(
        normalized == prefix or normalized.startswith(f"{prefix}/")
        for prefix in _SENSITIVE_HOST_DIRS
    )


def _is_sensitive_env_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    upper = name.strip().upper()
    if not upper or upper.endswith(_NON_SECRET_SUFFIXES):
        return False
    return _SECRET_ENV_NAME_RE.search(upper) is not None


def _is_plaintext_secret_env(name: Any, value: Any) -> bool:
    if not _is_sensitive_env_name(name) or not isinstance(value, str):
        return False
    cleaned = value.strip()
    if len(cleaned) < 4 or cleaned.lower() in _PLACEHOLDER_VALUES:
        return False
    if cleaned.startswith(("${", "arn:aws:secretsmanager:", "arn:aws:ssm:", "<")):
        return False
    return not cleaned.isdigit()


def _collect_sensitive_task_volumes(
    project: Project, resource: Resource
) -> dict[str, str]:
    raw_vols = resource.attributes.get("volume")
    blocks = (
        [raw_vols]
        if resource.file.endswith(".tf.json") and isinstance(raw_vols, dict)
        else raw_vols
    )
    if not isinstance(blocks, list):
        return {}
    sensitive: dict[str, str] = {}
    for block in blocks:
        if not isinstance(block, dict):
            continue
        vol_name = project.resolve(block.get("name"), resource)
        host_path = project.resolve(block.get("host_path"), resource)
        if (
            isinstance(vol_name, str)
            and isinstance(host_path, str)
            and _is_sensitive_host_path(host_path)
        ):
            sensitive[vol_name] = posixpath.normpath(host_path.strip())
    return sensitive


def _inspect_ecs_capabilities(
    cname: str, container: dict[str, Any]
) -> list[dict[str, Any]]:
    linux_params = container.get("linuxParameters")
    if not isinstance(linux_params, dict):
        return []
    caps = linux_params.get("capabilities")
    if not isinstance(caps, dict) or not isinstance(caps.get("add"), list):
        return []
    bad_caps = sorted(
        {
            c.strip().upper().removeprefix("CAP_")
            for c in caps["add"]
            if isinstance(c, str)
            and c.strip().upper().removeprefix("CAP_") in _DANGEROUS_CAPS
        }
    )
    if not bad_caps:
        return []
    return [
        {
            "kind": "ecs_dangerous_capability",
            "container": cname,
            "capabilities": bad_caps,
        }
    ]


def _inspect_ecs_mounts(
    cname: str, container: dict[str, Any], sensitive_volumes: dict[str, str]
) -> list[dict[str, Any]]:
    mounts = container.get("mountPoints")
    if not isinstance(mounts, list):
        return []
    issues: list[dict[str, Any]] = []
    for mount in mounts:
        if not isinstance(mount, dict):
            continue
        src = mount.get("sourceVolume")
        if isinstance(src, str) and src in sensitive_volumes:
            issues.append(
                {
                    "kind": "ecs_sensitive_host_volume",
                    "container": cname,
                    "volume": src,
                    "host_path": sensitive_volumes[src],
                }
            )
    return issues


def _inspect_ecs_env(
    cname: str, container: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    env_items = container.get("environment")
    if not isinstance(env_items, list):
        return [], False
    issues: list[dict[str, Any]] = []
    has_unknown = False
    for entry in env_items:
        if not isinstance(entry, dict):
            continue
        env_name, env_val = entry.get("name"), entry.get("value")
        if _is_plaintext_secret_env(env_name, env_val):
            issues.append(
                {
                    "kind": "ecs_plaintext_secret_env",
                    "container": cname,
                    "env_name": env_name,
                }
            )
        elif _is_sensitive_env_name(env_name) and not isinstance(env_val, str):
            has_unknown = True
    return issues, has_unknown


def _inspect_ecs_container(
    container: dict[str, Any], sensitive_volumes: dict[str, str]
) -> tuple[list[dict[str, Any]], bool]:
    issues: list[dict[str, Any]] = []
    has_unknown = False
    cname = (
        container.get("name")
        if isinstance(container.get("name"), str)
        else "<unnamed>"
    )
    if container.get("privileged") is True:
        issues.append({"kind": "ecs_privileged_container", "container": cname})
    elif "privileged" in container and container.get("privileged") is not False:
        has_unknown = True
    issues.extend(_inspect_ecs_capabilities(cname, container))
    issues.extend(_inspect_ecs_mounts(cname, container, sensitive_volumes))
    env_issues, env_unknown = _inspect_ecs_env(cname, container)
    issues.extend(env_issues)
    return issues, (has_unknown or env_unknown)


def _resolve_ecs_containers(
    project: Project, resource: Resource
) -> tuple[list[dict[str, Any]] | None, str | None]:
    containers, err = resolve_json_value(
        project, resource, resource.attributes.get("container_definitions")
    )
    if isinstance(containers, list) and all(isinstance(item, dict) for item in containers):
        return containers, None
    return None, err or "ECS container_definitions is unresolved or not a list of objects"


def _inspect_all_ecs_containers(
    containers: list[dict[str, Any]], sensitive_volumes: dict[str, str]
) -> tuple[list[dict[str, Any]], bool]:
    issues: list[dict[str, Any]] = []
    has_unknown = False
    for container in containers:
        c_issues, c_unknown = _inspect_ecs_container(container, sensitive_volumes)
        issues.extend(c_issues)
        has_unknown = has_unknown or c_unknown
    return issues, has_unknown


def _evaluate_ecs_task(project: Project, resource: Resource) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    has_unknown = False
    pid_mode = project.resolve(resource.attributes.get("pid_mode"), resource)
    if pid_mode == "host":
        issues.append({"kind": "ecs_host_pid_mode"})
    elif is_unknown(pid_mode) and "pid_mode" in resource.attributes:
        has_unknown = True
    containers, err = _resolve_ecs_containers(project, resource)
    if containers is None:
        if issues:
            return _result(
                "unsafe", "ECS task definition uses host PID namespace", issues=issues
            )
        return _result("unknown", err or "ECS container_definitions is unresolved")
    c_issues, c_unknown = _inspect_all_ecs_containers(
        containers, _collect_sensitive_task_volumes(project, resource)
    )
    issues.extend(c_issues)
    if issues:
        return _result(
            "unsafe",
            "ECS task definition declares privileged, host, or plaintext-secret settings",
            issues=issues,
        )
    if has_unknown or c_unknown:
        return _result(
            "unknown",
            "ECS task definition has unresolved privileged or secret fields",
        )
    return _result(
        "safe",
        "ECS task definition containers are non-privileged and free of plaintext secrets",
    )


def evaluate_project(
    project: Project, *, ignore: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if ECS_TASK_RISK_RULE in set(ignore or ()):
        return [], []
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for resource in project.resources:
        if resource.resource_type not in ECS_RESOURCES:
            continue
        result = _evaluate_resource(project, resource, _evaluate_ecs_task)
        check = {
            "rule_id": ECS_TASK_RISK_RULE,
            "resource": f"{resource.resource_type}.{resource.name}",
            "resource_type": resource.resource_type,
            "file": resource.file,
            "line": resource.line,
            **result,
        }
        checks.append(check)
        if result["status"] == "unsafe":
            finding = config_finding(
                rule_id=ECS_TASK_RISK_RULE,
                domain="cloud",
                provider="aws",
                name=check["resource"],
                message=_MESSAGE,
                file=Path(resource.file),
                line=resource.line,
                severity="HIGH",
                value=check["resource"],
                finding_type="terraform",
            )
            finding["resource"] = check["resource"]
            finding["metadata"] = {
                "terraform": {**check, "scope": "declaration_policy"}
            }
            findings.append(finding)
    return checks, findings
