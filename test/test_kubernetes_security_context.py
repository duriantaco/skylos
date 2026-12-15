"""SKY-D421: a literal workload container with no securityContext at all.

Only manifests that are applied exactly as written are judged. Any
securityContext, a Helm chart or template, a Kustomize patch or another
mutation source in the repository, and test or example folders keep it quiet.
"""

import pytest

from skylos.core.gatekeeper import gate_analysis_coverage
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config.kubernetes import scan_kubernetes, security_context

RULE = "SKY-D421"


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text.lstrip("\n"), encoding="utf-8")
    return path


def _scan(root, **kwargs):
    coverage = {}
    findings = scan_kubernetes(root, configuration_coverage=coverage, **kwargs)
    return findings, coverage["kubernetes"]


def _found(root, **kwargs):
    findings, _coverage = _scan(root, **kwargs)
    return [
        (
            item["file"].removeprefix(str(root)),
            item["line"],
            item["metadata"]["container"],
        )
        for item in findings
        if item["rule_id"] == RULE
    ]


_DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
{pod}      containers:
        - name: web
          image: registry.example.com/web:1.4.2
{container}          ports:
            - containerPort: 8080
"""


def _deployment(pod="", container=""):
    return _DEPLOYMENT.format(pod=pod, container=container)


def test_container_without_any_security_context_is_reported(tmp_path):
    _write(tmp_path, "deploy/web.yaml", _deployment())

    findings, coverage = _scan(tmp_path)

    assert [(item["rule_id"], item["line"], item["severity"]) for item in findings] == [
        (RULE, 15, "LOW")
    ]
    assert findings[0]["value"] == "Deployment/web"
    assert "allows privilege escalation" in findings[0]["message"]
    assert coverage["status"] == "complete"
    assert RULE in coverage["supported_rules"]
    assert [
        (row["status"], row["reason"])
        for row in coverage["checks"]
        if row["rule_id"] == RULE
    ] == [("unsafe", "no_security_context")]


@pytest.mark.parametrize(
    ("pod", "container"),
    [
        ("      securityContext:\n        runAsNonRoot: true\n", ""),
        ("      securityContext:\n        runAsUser: 1000\n", ""),
        (
            "      securityContext:\n        runAsUser: 1000\n",
            "          securityContext:\n            runAsUser: null\n",
        ),
        (
            "",
            "          securityContext:\n            allowPrivilegeEscalation: false\n",
        ),
        (
            "      securityContext:\n        runAsNonRoot: false\n",
            "          securityContext:\n            runAsUser: 10001\n",
        ),
        ("", "          securityContext:\n            privileged: true\n"),
    ],
)
def test_a_context_that_changes_either_default_is_quiet(tmp_path, pod, container):
    _write(tmp_path, "deploy/web.yaml", _deployment(pod, container))

    assert _found(tmp_path) == []


@pytest.mark.parametrize(
    ("pod", "container", "line"),
    [
        ("      securityContext: {}\n", "", 16),
        ("", "          securityContext: {}\n", 17),
        ("      securityContext:\n        fsGroup: 2000\n", "", 17),
        (
            "",
            "          securityContext:\n            capabilities:\n"
            "              add: [IPC_LOCK]\n",
            17,
        ),
        ("", "          securityContext:\n            runAsUser: 0\n", 17),
        (
            "",
            "          securityContext:\n            allowPrivilegeEscalation: true\n",
            17,
        ),
        (
            "      securityContext:\n        runAsNonRoot: true\n",
            "          securityContext:\n            runAsNonRoot: false\n",
            19,
        ),
        (
            "",
            "          securityContext:\n            allowPrivilegeEscalation: false\n"
            "            runAsUser: 0\n",
            17,
        ),
        (
            "",
            "          securityContext:\n            runAsNonRoot: true\n"
            "            allowPrivilegeEscalation: true\n",
            17,
        ),
    ],
)
def test_a_context_that_keeps_both_defaults_is_reported_once(
    tmp_path, pod, container, line
):
    _write(tmp_path, "deploy/web.yaml", _deployment(pod, container))

    findings, coverage = _scan(tmp_path)

    assert [(item["rule_id"], item["line"]) for item in findings] == [(RULE, line)]
    assert "no allowPrivilegeEscalation: false and no non-root user" in (
        findings[0]["message"]
    )
    assert [row["reason"] for row in coverage["checks"] if row["rule_id"] == RULE] == [
        "security_context_keeps_defaults"
    ]


@pytest.mark.parametrize(
    "container",
    [
        "          securityContext:\n            allowPrivilegeEscalation: 'false'\n",
        "          securityContext:\n            runAsUser: '1000'\n",
    ],
)
def test_a_value_kubernetes_would_reject_is_not_judged(tmp_path, container):
    _write(tmp_path, "deploy/web.yaml", _deployment(container=container))

    findings, coverage = _scan(tmp_path)

    assert findings == []
    assert [row["status"] for row in coverage["checks"] if row["rule_id"] == RULE] == [
        "unknown"
    ]


def test_sys_admin_keeps_privilege_escalation_enabled(tmp_path):
    context = (
        "          securityContext:\n"
        "            allowPrivilegeEscalation: false\n"
        "            capabilities:\n"
        "              add: [SYS_ADMIN]\n"
    )
    _write(tmp_path, "deploy/web.yaml", _deployment(container=context))

    findings, coverage = _scan(tmp_path)

    assert [item["line"] for item in findings if item["rule_id"] == RULE] == [17]
    assert [row["reason"] for row in coverage["checks"] if row["rule_id"] == RULE] == [
        "sys_admin_keeps_privilege_escalation"
    ]


def test_privileged_container_keeps_its_existing_finding_only(tmp_path):
    _write(
        tmp_path,
        "deploy/web.yaml",
        _deployment(
            container="          securityContext:\n            privileged: true\n"
        ),
    )

    findings, _coverage = _scan(tmp_path)

    assert [item["rule_id"] for item in findings] == ["SKY-D409"]


_WORKLOADS = {
    "pod": """
apiVersion: v1
kind: Pod
metadata:
  name: tool
spec:
  containers:
    - name: tool
      image: busybox:1.36
""",
    "statefulset": """
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
spec:
  serviceName: db
  selector:
    matchLabels: {app: db}
  template:
    metadata:
      labels: {app: db}
    spec:
      containers:
        - name: db
          image: postgres:16
""",
    "cronjob": """
apiVersion: batch/v1
kind: CronJob
metadata:
  name: report
spec:
  schedule: "0 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: OnFailure
          initContainers:
            - name: fetch
              image: alpine:3.20
          containers:
            - name: report
              image: alpine:3.20
""",
    "list": """
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: DaemonSet
    metadata:
      name: agent
    spec:
      selector:
        matchLabels: {app: agent}
      template:
        metadata:
          labels: {app: agent}
        spec:
          containers:
            - name: agent
              image: agent:2
""",
}


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("pod", [(7, "tool")]),
        ("statefulset", [(14, "db")]),
        ("cronjob", [(16, "report"), (13, "fetch")]),
        ("list", [(16, "agent")]),
    ],
)
def test_each_workload_kind_and_init_container_is_reported(tmp_path, kind, expected):
    _write(tmp_path, f"k8s/{kind}.yaml", _WORKLOADS[kind])

    assert [(line, name) for _file, line, name in _found(tmp_path)] == expected


def test_multi_document_file_reports_the_workload_container(tmp_path):
    _write(
        tmp_path,
        "deploy/app.yaml",
        "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: data\n"
        "spec:\n  accessModes: [ReadWriteOnce]\n---\n" + _deployment().lstrip("\n"),
    )

    assert _found(tmp_path) == [("/deploy/app.yaml", 22, "web")]


@pytest.mark.parametrize(
    "text",
    [
        """
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  ports: [{port: 80}]
""",
        """
apiVersion: v1
kind: ReplicationController
metadata:
  name: legacy
spec:
  template:
    spec:
      containers:
        - name: legacy
          image: nginx:1.25
""",
        """
apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.25
""",
        """
apiVersion: v1
kind: Pod
metadata:
  name: debug
spec:
  securityContext:
    runAsNonRoot: true
  ephemeralContainers:
    - name: shell
      image: busybox:1.36
  containers:
    - name: app
      image: app:1
      securityContext: {}
""",
        """
apiVersion: v1
kind: Pod
metadata:
  name: twins
spec:
  containers:
    - name: same
      image: a:1
    - name: same
      image: b:1
""",
        """
apiVersion: v1
kind: Pod
metadata:
  name: win
spec:
  nodeSelector:
    kubernetes.io/os: windows
  containers:
    - name: iis
      image: mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022
""",
        """
apiVersion: v1
kind: Pod
metadata:
  name: win2
spec:
  os:
    name: windows
  containers:
    - name: iis
      image: iis:1
""",
    ],
)
def test_non_workloads_out_of_scope_and_windows_pods_are_not_reported(tmp_path, text):
    _write(tmp_path, "deploy/app.yaml", text)

    assert _found(tmp_path) == []


@pytest.mark.parametrize(
    "marker",
    [
        "          env:\n            - name: VERSION\n              value: '{{ .Values.version }}'\n",
        "          env:\n            - name: IMAGE\n              value: ${IMAGE_TAG}\n",
        "          args: ['<%= port %>']\n",
    ],
)
def test_templated_manifest_files_are_not_reported(tmp_path, marker):
    _write(tmp_path, "deploy/web.yaml", _deployment(container=marker))

    assert _found(tmp_path) == []


def test_ytt_annotated_file_is_not_reported(tmp_path):
    _write(
        tmp_path, "deploy/web.yaml", '#@ load("@ytt:data", "data")\n' + _deployment()
    )

    assert _found(tmp_path) == []


def test_literal_file_inside_a_helm_chart_is_not_reported(tmp_path):
    _write(
        tmp_path, "charts/web/Chart.yaml", "apiVersion: v2\nname: web\nversion: 1.0.0\n"
    )
    _write(tmp_path, "charts/web/templates/deployment.yaml", _deployment())
    _write(tmp_path, "charts/web/crds/extra.yaml", _deployment())

    assert _found(tmp_path) == []


@pytest.mark.parametrize(
    "folder",
    [
        "test",
        "tests",
        "testdata",
        "e2e",
        "fixtures",
        "examples",
        "samples",
        "demo",
        "docs",
        "hack",
    ],
)
def test_test_example_and_documentation_folders_are_not_reported(tmp_path, folder):
    _write(tmp_path, f"{folder}/manifests/web.yaml", _deployment())

    findings, coverage = _scan(tmp_path)

    assert [item for item in findings if item["rule_id"] == RULE] == []
    assert [row["reason"] for row in coverage["checks"] if row["rule_id"] == RULE] == [
        "test_example_or_documentation_path"
    ]


@pytest.mark.parametrize(
    "kustomization",
    [
        "resources: [web.yaml]\npatches:\n  - path: hardening.yaml\n",
        "resources: [web.yaml]\npatchesStrategicMerge: [hardening.yaml]\n",
        "resources: [web.yaml]\npatchesJson6902:\n  - path: p.yaml\n",
        "resources: [../base]\ncomponents: [../components/hardening]\n",
        "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
        "resources: [../base]\ntransformers: [sec.yaml]\n",
        "resources: [../base]\nreplacements:\n  - path: r.yaml\n",
    ],
)
def test_a_kustomize_patch_anywhere_in_the_repository_silences_the_rule(
    tmp_path, kustomization
):
    _write(tmp_path, "base/web.yaml", _deployment())
    _write(tmp_path, "overlays/prod/kustomization.yaml", kustomization)

    findings, coverage = _scan(tmp_path)

    assert [item for item in findings if item["rule_id"] == RULE] == []
    assert [row["reason"] for row in coverage["checks"] if row["rule_id"] == RULE] == [
        "kustomize_patch"
    ]
    _findings, without_rule = _scan(tmp_path, ignore={RULE})
    assert coverage["status"] == without_rule["status"]


def test_kustomization_without_patches_does_not_change_the_manifest(tmp_path):
    _write(tmp_path, "base/web.yaml", _deployment())
    _write(
        tmp_path,
        "base/kustomization.yaml",
        "resources: [web.yaml]\nnamespace: prod\ncommonLabels: {team: web}\n"
        "images:\n  - name: registry.example.com/web\n    newTag: 1.4.3\n",
    )

    assert _found(tmp_path) == [("/base/web.yaml", 15, "web")]


def test_a_patch_outside_the_scanned_folder_still_counts(tmp_path):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "base/web.yaml", _deployment())
    _write(
        tmp_path,
        "overlays/prod/kustomization.yaml",
        "resources: [../../base]\npatches: []\n",
    )

    assert _found(tmp_path / "base") == []


@pytest.mark.parametrize(
    "document",
    [
        "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: add-sc\n",
        "apiVersion: mutations.gatekeeper.sh/v1\nkind: Assign\nmetadata:\n  name: sc\n",
        "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: apps\n",
        "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n",
        "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata:\n  name: web\n",
        "apiVersion: admissionregistration.k8s.io/v1\nkind: MutatingWebhookConfiguration\nmetadata:\n  name: inject\n",
        "apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata:\n  name: restricted\n",
        '#@ load("@ytt:overlay", "overlay")\n#@overlay/match by=overlay.all\n---\nspec: {}\n',
        "apiVersion: admissionregistration.k8s.io/v1alpha1\nkind: MutatingAdmissionPolicy\nmetadata:\n  name: sc\n",
        "apiVersion: policies.kubewarden.io/v1\nkind: ClusterAdmissionPolicy\nmetadata:\n  name: psp\n",
        "releases:\n  - name: web\n    chart: ./deploy\n    strategicMergePatches:\n      - spec: {}\n",
    ],
)
def test_mutation_sources_in_the_repository_silence_the_rule(tmp_path, document):
    _write(tmp_path, "deploy/web.yaml", _deployment())
    _write(tmp_path, "platform/policy.yaml", document)

    assert _found(tmp_path) == []


def test_kpt_mutators_silence_the_rule(tmp_path):
    _write(tmp_path, "deploy/web.yaml", _deployment())
    _write(
        tmp_path,
        "deploy/Kptfile",
        "apiVersion: kpt.dev/v1\nkind: Kptfile\npipeline:\n  mutators:\n"
        "    - image: gcr.io/kpt-fn/set-labels:v0.2\n",
    )

    assert _found(tmp_path) == []


def test_ignored_rule_adds_no_rows_and_keeps_coverage_complete(tmp_path):
    _write(tmp_path, "deploy/web.yaml", _deployment())

    findings, coverage = _scan(tmp_path, ignore={RULE})

    assert findings == []
    assert [row for row in coverage["checks"] if row["rule_id"] == RULE] == []
    assert coverage["status"] == "complete"


def test_required_rule_reports_an_abstention_as_incomplete(tmp_path):
    _write(tmp_path, "base/web.yaml", _deployment())
    _write(tmp_path, "overlays/prod/kustomization.yaml", "patches: []\n")
    errors = []

    scan_kubernetes(tmp_path, analysis_errors=errors, required_rules=[RULE])

    assert [error.get("required_rule") for error in errors] == [RULE]


def test_required_rule_with_a_judged_container_is_complete(tmp_path):
    _write(tmp_path, "deploy/web.yaml", _deployment())
    errors = []

    findings = scan_kubernetes(tmp_path, analysis_errors=errors, required_rules=[RULE])

    assert errors == []
    assert [item["rule_id"] for item in findings] == [RULE]


@pytest.mark.parametrize(
    ("spec", "reason"),
    [
        ("spec: []", "invalid_pod_spec"),
        ("spec: {}", "invalid_container_list"),
        ("spec: {containers: []}", "invalid_container_list"),
        ("spec: {containers: [{image: example/web:1}]}", "invalid_or_ambiguous_container"),
        (
            "spec: {containers: [{name: web}, {name: web}]}",
            "invalid_or_ambiguous_container",
        ),
        (
            "spec: {containers: [{name: web, securityContext: []}]}",
            "invalid_security_context",
        ),
    ],
)
def test_required_rule_records_unknown_workload_declarations(tmp_path, spec, reason):
    path = _write(tmp_path, "deploy/pod.yaml", f"apiVersion: v1\nkind: Pod\n{spec}\n")
    errors = []
    findings, coverage = _scan(tmp_path, analysis_errors=errors, required_rules=[RULE])

    assert [finding for finding in findings if finding["rule_id"] == RULE] == []
    checks = [row for row in coverage["checks"] if row["rule_id"] == RULE]
    assert checks
    assert {(row["status"], row["reason"]) for row in checks} == {("unknown", reason)}
    assert coverage["status"] == "incomplete"
    assert [error["required_rule"] for error in errors] == [RULE]
    assert errors[0]["file"] == str(path)


def test_check_budget_records_gap_and_bounds_findings(tmp_path, monkeypatch):
    _write(tmp_path, "deploy/a.yaml", _deployment())
    _write(tmp_path, "deploy/b.yaml", _deployment())
    monkeypatch.setattr(security_context, "MAX_CHECKS", 1)
    errors = []

    findings, coverage = _scan(tmp_path, analysis_errors=errors, required_rules=[RULE])

    assert [finding["rule_id"] for finding in findings] == [RULE]
    assert [
        (row["status"], row["reason"])
        for row in coverage["checks"]
        if row["rule_id"] == RULE
    ] == [("unsafe", "no_security_context"), ("unknown", "policy_evaluation_budget")]
    assert coverage["status"] == "incomplete"
    assert [row["kind"] for row in coverage["coverage_gaps"]] == [
        "kubernetes_policy_evaluation_budget"
    ]
    assert [error["required_rule"] for error in errors] == [RULE]


def test_incomplete_declaration_counts_for_d421_coverage(tmp_path):
    _write(tmp_path, "deploy/pod.yaml", "apiVersion: v1\nkind: Pod\nspec: {}\n")
    _findings, coverage = _scan(tmp_path)
    result = {"analysis_summary": {"configuration_coverage": {"kubernetes": coverage}}}

    assert gate_analysis_coverage(result).status == "partial"
    assert gate_analysis_coverage(
        result, config={"gate": {"rules": [RULE]}}
    ).status == "incomplete"
    assert gate_analysis_coverage(
        result, config={"gate": {"rules": ["SKY-D410"]}}
    ).status == "partial"
