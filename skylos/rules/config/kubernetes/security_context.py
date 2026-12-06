"""SKY-D421: a workload container that sets no securityContext at any level.

Without a container or pod ``securityContext`` Kubernetes allows privilege
escalation and runs the image's own user, often root. Only literal manifests
that are applied as written are judged: anything a renderer, overlay or
admission policy in the same repository could change is left alone.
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

_WORKLOADS = {
    ("v1", "Pod"): ("spec",),
    **{
        ("apps/v1", kind): ("spec", "template", "spec")
        for kind in ("Deployment", "DaemonSet", "ReplicaSet", "StatefulSet")
    },
    ("batch/v1", "Job"): ("spec", "template", "spec"),
    ("batch/v1", "CronJob"): ("spec", "jobTemplate", "spec", "template", "spec"),
}
_GROUPS = ("containers", "initContainers")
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


def _literal_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 63
        and not any(marker in value for marker in ("{{", "}}", "${", "$(", "\n"))
    )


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


def _named_containers(spec: dict[str, Any]):
    """``(group, index, container)`` for containers with a unique literal name."""
    entries = [
        (group, index, item)
        for group in _GROUPS
        for index, item in enumerate(
            spec.get(group) if isinstance(spec.get(group), list) else []
        )
        if isinstance(item, dict)
    ]
    names = [item.get("name") for _group, _index, item in entries]
    return [
        (group, index, item)
        for group, index, item in entries
        if _literal_name(item.get("name")) and names.count(item.get("name")) == 1
    ]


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
        self._candidates: list[tuple[Any, str, tuple[Any, ...], dict[str, Any]]] = []
        self.findings: list[dict[str, Any]] = []

    def _row(self, manifest, resource, path, status, reason, evidence=None):
        if len(self.checks) >= MAX_CHECKS:
            return
        self.checks.append(
            {
                "rule_id": RULE,
                "resource": resource,
                "resource_type": "kubernetes_workload",
                "file": str(manifest.file),
                "line": manifest.line(path),
                "status": status,
                "reason": reason,
                "evidence": evidence or {},
            }
        )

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

    def workload(self, manifest, data, resource, api_kind, prefix) -> None:
        """Judge one workload document ``data``; ``prefix`` locates it in its file."""
        spec_path = _WORKLOADS.get(api_kind)
        if not self.enabled or spec_path is None:
            return
        path = prefix + spec_path
        spec = _mapping_path(data, spec_path)
        if not isinstance(spec, dict):
            return
        reason = self._file_abstention(manifest)
        if reason is None and _windows_pod(spec):
            reason = "windows_pod"
        if reason is not None:
            self._row(manifest, resource, path, "not_applicable", reason)
            return
        pod_context = "securityContext" in spec
        for group, index, container in _named_containers(spec):
            at = path + (group, index)
            evidence = {"container": container["name"], "container_group": group}
            if pod_context or "securityContext" in container:
                self._row(
                    manifest,
                    resource,
                    at,
                    "safe",
                    "security_context_declared",
                    evidence,
                )
            else:
                self._candidates.append((manifest, resource, at, evidence))

    def finish(self) -> list[dict[str, Any]]:
        if not self._candidates:
            return []
        abstention = self.repository.mutation_source()
        for manifest, resource, at, evidence in self._candidates:
            if abstention is not None:
                self._row(
                    manifest, resource, at, "not_applicable", abstention, evidence
                )
                continue
            self._row(manifest, resource, at, "unsafe", "no_security_context", evidence)
            self.findings.append(_finding(manifest, resource, at, evidence))
        return self.findings


def _finding(manifest, resource, at, evidence) -> dict[str, Any]:
    name = evidence["container"]
    kind = (
        "Init container"
        if evidence["container_group"] == "initContainers"
        else "Container"
    )
    finding = config_finding(
        rule_id=RULE,
        domain="deployment",
        provider="kubernetes",
        name=NAME,
        message=(
            f"{kind} {name} in {resource} sets no securityContext, and neither "
            "does its pod. Kubernetes then allows privilege escalation and runs "
            "the image's own user, often root. Set allowPrivilegeEscalation: "
            "false and runAsNonRoot: true, and drop capabilities it does not need."
        ),
        file=manifest.file,
        line=manifest.line(at),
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
