"""SKY-D421: a workload container whose pod and container ``securityContext``
change neither privilege default.

Unless ``allowPrivilegeEscalation: false`` or a non-root user
(``runAsNonRoot: true`` or a ``runAsUser`` above 0, the container's value
replacing the pod's) is set, Kubernetes allows privilege escalation and runs
the image's own user, often root. A context that sets only other fields, or
none at all, leaves both in place and is reported once per container; one
that changes either default is a hardening choice left to review. Only
literal manifests that are applied as written are judged: anything a
renderer, overlay or admission policy in the same repository could change is
left alone.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from skylos.core.file_discovery import find_git_root
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.config.deployment.exposure import SKIP_DIR_NAMES
from skylos.rules.config.findings import config_finding

RULE = "SKY-D421"
NAME = "Kubernetes container without a securityContext"
MAX_CHECKS = 4096
MAX_REPOSITORY_DIRECTORIES = 20_000
MAX_REPOSITORY_FILES = 4_000
MAX_REPOSITORY_BYTES = 32_000_000
MAX_FILE_BYTES = 1_000_000
_SEARCH_BUDGET = "repository_search_budget"
# Not judged because a renderer or overlay may change the applied manifest.
# A run that requires this rule reports these as incomplete.
ABSTENTION_REASONS = frozenset(
    {
        "helm_chart",
        "kpt_mutator",
        "kustomize_patch",
        "mutating_policy",
        _SEARCH_BUDGET,
        "template_syntax",
        "unreadable_kustomization",
    }
)

_WORKLOADS = frozenset(
    {
        ("v1", "Pod"),
        ("apps/v1", "Deployment"),
        ("apps/v1", "DaemonSet"),
        ("apps/v1", "ReplicaSet"),
        ("apps/v1", "StatefulSet"),
        ("batch/v1", "Job"),
        ("batch/v1", "CronJob"),
    }
)
CONTAINER_GROUPS = frozenset({"containers", "initContainers"})
# Folders of fixtures, walkthroughs and development setups, not deployments.
_NON_DEPLOYMENT_DIRS = frozenset(
    {
        "__fixtures__",
        "demo",
        "demos",
        "doc",
        "docs",
        "e2e",
        "example",
        "examples",
        "fixtures",
        "hack",
        "sample",
        "samples",
        "test",
        "test-data",
        "testdata",
        "tests",
    }
)
# Helm, Jinja, envsubst, ERB, Concourse and ytt markers: the file is an input
# to a renderer, so the applied manifest may differ.
_TEMPLATE_TEXT = re.compile(r"\{\{|\{%|\$\{|<%|#\{|\(\(|^[ \t]*#@", re.MULTILINE)
_KUSTOMIZATION_NAMES = frozenset(
    {"kustomization.yaml", "kustomization.yml", "Kustomization"}
)
_KUSTOMIZE_MUTATION = re.compile(
    r"^[ \t]*(?:patches|patchesStrategicMerge|patchesJson6902|components"
    r"|transformers|replacements)[ \t]*:|^[ \t]*kind[ \t]*:[ \t]*[\"']?Component\b",
    re.MULTILINE,
)
_KPT_MUTATION = re.compile(r"^[ \t]*mutators[ \t]*:", re.MULTILINE)
# Documents that can add a securityContext at deploy or admission time:
# Flux and Argo CD apply patches and plugins, Kyverno, Gatekeeper, Kubewarden
# and jsPolicy mutate pods, so can a mutating webhook or admission policy,
# OpenShift SCCs and PodSecurityPolicy set defaults, Helmfile patches
# releases, and ytt overlays rewrite other files.
_POLICY_MUTATION = re.compile(
    r"^[ \t]*[\"']?apiVersion[\"']?[ \t]*:[ \t]*[\"']?(?:"
    r"kyverno\.io/|mutations\.gatekeeper\.sh/|kustomize\.toolkit\.fluxcd\.io/"
    r"|argoproj\.io/|[a-z0-9.-]*openshift\.io/|kustomize\.config\.k8s\.io/"
    r"|policies\.kubewarden\.io/|policy\.jspolicy\.com/)"
    r"|^[ \t]*[\"']?kind[\"']?[ \t]*:[ \t]*[\"']?"
    r"(?:MutatingWebhookConfiguration|MutatingAdmissionPolicy|PodSecurityPolicy"
    r"|SecurityContextConstraints)\b"
    r"|^[ \t]*(?:strategicMergePatches|jsonPatches)[ \t]*:"
    r"|#@[ \t]*overlay/|@ytt:overlay",
    re.MULTILINE,
)


def _mapping_path(value: Any, path: tuple[Any, ...]) -> Any:
    for part in path:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _windows_pod(spec: dict[str, Any]) -> bool:
    """Privilege escalation and Linux users do not apply to Windows pods."""
    os_name = _mapping_path(spec, ("os", "name"))
    selector = spec.get("nodeSelector")
    labels = (
        (selector.get("kubernetes.io/os"), selector.get("beta.kubernetes.io/os"))
        if isinstance(selector, dict)
        else ()
    )
    return any(
        isinstance(value, str) and value.lower() == "windows"
        for value in (os_name, *labels)
    )


class _Repository:
    """Repository facts that decide whether a literal manifest is final."""

    def __init__(self, scan_root: Path):
        start = scan_root.parent if scan_root.is_file() else scan_root
        self.top = find_git_root(start) or start
        self._mutation: str | None = None
        self._searched = False
        self._text: dict[Path, str | None] = {}

    def text(self, path: Path) -> str | None:
        if path not in self._text:
            self._text[path] = read_project_text_no_symlink(
                path.parent, path, max_bytes=MAX_FILE_BYTES, encoding="utf-8"
            )
        return self._text[path]

    def in_helm_chart(self, path: Path) -> bool:
        for folder in path.parents:
            if (folder / "Chart.yaml").is_file() or (folder / "Chart.yml").is_file():
                return True
            if folder == self.top or folder == folder.parent:
                return False
        return False

    def mutation_source(self) -> str | None:
        """Why a manifest here may be changed before it runs, or None."""
        if not self._searched:
            self._searched = True
            self._mutation = self._search()
        return self._mutation

    def _candidate_files(self):
        """``(kind, path)`` for files that may mutate manifests; ``None``
        once a directory or file budget is used up."""
        files = 0
        for count, (directory, dirs, names) in enumerate(
            os.walk(self.top, followlinks=False), 1
        ):
            if count > MAX_REPOSITORY_DIRECTORIES:
                yield None
                return
            parent = Path(directory)
            dirs[:] = [
                name
                for name in dirs
                if name not in SKIP_DIR_NAMES and not (parent / name).is_symlink()
            ]
            for name in names:
                kind = _mutation_candidate(name)
                if kind is None or (parent / name).is_symlink():
                    continue
                files += 1
                if files > MAX_REPOSITORY_FILES:
                    yield None
                    return
                yield kind, parent / name

    def _search(self) -> str | None:
        total = 0
        for candidate in self._candidate_files():
            if candidate is None:
                return _SEARCH_BUDGET
            kind, path = candidate
            text = read_project_text_no_symlink(
                self.top, path, max_bytes=MAX_FILE_BYTES, encoding="utf-8"
            )
            if text is None:
                if kind != "yaml":
                    return "unreadable_kustomization"
                continue
            total += len(text)
            if total > MAX_REPOSITORY_BYTES:
                return _SEARCH_BUDGET
            reason = _mutation_reason(kind, text)
            if reason is not None:
                return reason
        return None


def _mutation_candidate(name: str) -> str | None:
    if name in _KUSTOMIZATION_NAMES:
        return "kustomization"
    if name == "Kptfile":
        return "kpt"
    if name.lower().endswith((".yaml", ".yml")):
        return "yaml"
    return None


def _mutation_reason(kind: str, text: str) -> str | None:
    if kind == "kustomization":
        return "kustomize_patch" if _KUSTOMIZE_MUTATION.search(text) else None
    if kind == "kpt":
        return "kpt_mutator" if _KPT_MUTATION.search(text) else None
    return "mutating_policy" if _POLICY_MUTATION.search(text) else None


class SecurityContextPolicy:
    """Collects SKY-D421 findings and coverage rows for literal workloads."""

    def __init__(self, scan_root: str | Path, ignore: set[str] | None):
        self.enabled = RULE not in set(ignore or ())
        self.repository = _Repository(Path(scan_root).resolve())
        self.checks: list[dict[str, Any]] = []
        self._candidates: list[tuple[Any, tuple[Any, ...], dict[str, Any]]] = []
        self._exhausted = False

    def _row(self, manifest, resource, path, status, reason, evidence=None):
        if not self.enabled or self._exhausted:
            return None
        if len(self.checks) >= MAX_CHECKS:
            self._exhausted = True
            status, reason, evidence = "unknown", "policy_evaluation_budget", None
        row = {
            "rule_id": RULE,
            "resource": resource,
            "resource_type": "kubernetes_workload",
            "file": str(manifest.file),
            "line": manifest.line(path),
            "status": status,
            "reason": reason,
            "evidence": evidence or {},
        }
        self.checks.append(row)
        return None if self._exhausted else row

    def unknown(self, manifest, resource, path, reason):
        self._row(manifest, resource, path, "unknown", reason)

    def _file_abstention(self, manifest) -> str | None:
        file = Path(manifest.file)
        try:
            relative = file.resolve().relative_to(self.repository.top)
        except ValueError:
            relative = Path(file.name)
        if any(part.lower() in _NON_DEPLOYMENT_DIRS for part in relative.parts[:-1]):
            return "test_example_or_documentation_path"
        if self.repository.in_helm_chart(file):
            return "helm_chart"
        text = self.repository.text(file)
        if text is None or _TEMPLATE_TEXT.search(text):
            return "template_syntax"
        return None

    def begin_workload(self, manifest, resource, path, spec, api_kind) -> bool:
        """Return whether this parsed workload can be evaluated by this rule."""
        if not self.enabled or self._exhausted or api_kind not in _WORKLOADS:
            return False
        reason = self._file_abstention(manifest)
        if reason is None and _windows_pod(spec):
            reason = "windows_pod"
        if reason is not None:
            self._row(manifest, resource, path, "not_applicable", reason)
            return False
        return True

    def container(self, manifest, resource, at, group, spec, container):
        evidence = {"container": container["name"], "container_group": group}
        pod = spec.get("securityContext")
        own = container.get("securityContext")
        pod = {} if pod is None else pod
        own = {} if own is None else own
        if not isinstance(pod, dict) or not isinstance(own, dict):
            self._row(
                manifest, resource, at, "unknown", "invalid_security_context", evidence
            )
            return
        status, reason = _defaults_kept(pod, own)
        if reason == "security_context_keeps_defaults" and not (
            spec.get("securityContext") is not None
            or container.get("securityContext") is not None
        ):
            reason = "no_security_context"
        if "securityContext" in container:
            evidence["security_context_line"] = manifest.line(at + ("securityContext",))
        row = self._row(manifest, resource, at, status, reason, evidence)
        if status == "unsafe" and row is not None:
            self._candidates.append((manifest, at, row))

    def finish(self) -> list[dict[str, Any]]:
        if not self._candidates:
            return []
        abstention = self.repository.mutation_source()
        if abstention is not None:
            status = (
                "unknown"
                if abstention in {_SEARCH_BUDGET, "unreadable_kustomization"}
                else "not_applicable"
            )
            for _manifest, _path, row in self._candidates:
                row.update(status=status, reason=abstention)
            return []
        return [
            _finding(manifest, row["resource"], at, row["evidence"], row["reason"])
            for manifest, at, row in self._candidates
        ]


def _effective(pod: dict[str, Any], own: dict[str, Any], key: str) -> Any:
    """A container's own setting replaces the pod's."""
    value = own.get(key)
    return pod.get(key) if value is None else value


def _adds_sys_admin(context: dict[str, Any]) -> bool:
    capabilities = context.get("capabilities")
    added = capabilities.get("add") if isinstance(capabilities, dict) else None
    return isinstance(added, list) and any(
        isinstance(name, str) and name.upper().removeprefix("CAP_") == "SYS_ADMIN"
        for name in added
    )


def _defaults_kept(pod: dict[str, Any], own: dict[str, Any]) -> tuple[str, str]:
    """Whether the declared contexts leave both defaults in place: privilege
    escalation allowed and the image's own user. Either one changed is a
    hardening decision the rule leaves to review; a privileged container is
    SKY-D409's finding. A value Kubernetes would reject is not judged."""
    if own.get("privileged") is True:
        return "not_applicable", "privileged_container"
    escalation = own.get("allowPrivilegeEscalation")
    non_root = _effective(pod, own, "runAsNonRoot")
    user = _effective(pod, own, "runAsUser")
    if any(
        value is not None and not isinstance(value, bool)
        for value in (escalation, non_root)
    ) or (
        user is not None
        and (isinstance(user, bool) or not isinstance(user, int) or user < 0)
    ):
        return "unknown", "invalid_security_context"
    explicit_root = user == 0
    explicit_escalation = escalation is True
    if escalation is False and not _adds_sys_admin(own) and not explicit_root:
        return "safe", "privilege_escalation_disabled"
    if (non_root is True or (user is not None and user > 0)) and not explicit_escalation:
        return "safe", "runs_as_non_root"
    if escalation is False and _adds_sys_admin(own):
        return "unsafe", "sys_admin_keeps_privilege_escalation"
    return "unsafe", "security_context_keeps_defaults"


def _finding(manifest, resource, at, evidence, reason) -> dict[str, Any]:
    name = evidence["container"]
    kind = (
        "Init container"
        if evidence["container_group"] == "initContainers"
        else "Container"
    )
    if reason == "no_security_context":
        what = "sets no securityContext, and neither does its pod"
    elif reason == "sys_admin_keeps_privilege_escalation":
        what = (
            "adds SYS_ADMIN, which allows privilege escalation despite "
            "allowPrivilegeEscalation: false, and sets no non-root user"
        )
    else:
        what = (
            "and its pod set no allowPrivilegeEscalation: false and no "
            "non-root user in their securityContext"
        )
    finding = config_finding(
        rule_id=RULE,
        domain="deployment",
        provider="kubernetes",
        name=NAME,
        message=(
            f"{kind} {name} in {resource} {what}. Kubernetes then allows "
            "privilege escalation and runs the image's own user, often root. "
            "Set allowPrivilegeEscalation: false and runAsNonRoot: true, and "
            "drop capabilities it does not need."
        ),
        file=manifest.file,
        line=evidence.get("security_context_line") or manifest.line(at),
        severity="LOW",
        value=resource,
        finding_type="kubernetes_security",
    )
    finding["metadata"] = {
        "resource": resource,
        "policy_scope": "declaration_policy",
        "review_required": True,
        **evidence,
    }
    return finding
