"""Helm chart templates only become manifests once Helm renders them.

A template that fails to parse is reported as unchecked coverage, not as
malformed Kubernetes YAML. The same text outside a chart's templates folder,
YAML that is broken without template syntax, and a required Kubernetes rule
still make the scan incomplete.
"""

import json

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config.kubernetes import scan_kubernetes
from test import test_gate_verdict_output as gate_tests

gate_project = gate_tests.project

_TEMPLATE = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "web.fullname" . }}
spec:
  template:
    spec:
      containers:
        - name: web
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          {{- with .Values.securityContext }}
          securityContext:
            {{- toYaml . | nindent 12 }}
          {{- end }}
"""

_BROKEN = """
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
    - name: web
      image: example/web:1.4.2
     ports: [80
"""

_PRIVILEGED = """
apiVersion: v1
kind: Pod
metadata:
  name: debug
spec:
  containers:
    - name: debug
      image: example/debug:1.0.0
      securityContext:
        privileged: true
"""


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text.lstrip("\n"), encoding="utf-8")
    return path


def _chart(root, folder="chart"):
    _write(root, f"{folder}/Chart.yaml", "apiVersion: v2\nname: web\nversion: 1.0.0\n")


def _scan(root, **kwargs):
    errors = []
    coverage = {}
    findings = scan_kubernetes(
        root, analysis_errors=errors, configuration_coverage=coverage, **kwargs
    )
    return findings, errors, coverage["kubernetes"]


def _kinds(records):
    return [record["kind"] for record in records]


def test_unparsed_chart_template_is_unchecked_coverage_not_an_error(tmp_path):
    _chart(tmp_path)
    _write(tmp_path, "chart/templates/deployment.yaml", _TEMPLATE)
    _write(tmp_path, "chart/templates/web/service.yaml", _TEMPLATE)

    findings, errors, coverage = _scan(tmp_path)

    assert findings == []
    assert errors == []
    assert coverage["status"] == "incomplete"
    assert _kinds(coverage["discovery_errors"]) == [
        "kubernetes_template_unrendered",
        "kubernetes_template_unrendered",
    ]


def test_required_kubernetes_rule_still_fails_closed_on_a_template(tmp_path):
    _chart(tmp_path)
    _write(tmp_path, "chart/templates/deployment.yaml", _TEMPLATE)

    _findings, errors, _coverage = _scan(tmp_path, required_rules=["SKY-D409"])

    assert _kinds(errors) == ["kubernetes_evaluation_incomplete"]


def test_template_text_outside_a_chart_templates_folder_is_malformed(tmp_path):
    _chart(tmp_path)
    _write(tmp_path, "chart/files/deployment.yaml", _TEMPLATE)
    _write(tmp_path, "deploy/templates/deployment.yaml", _TEMPLATE)

    _findings, errors, _coverage = _scan(tmp_path)

    assert _kinds(errors) == ["kubernetes_parse_error", "kubernetes_parse_error"]


def test_broken_yaml_without_template_syntax_in_a_chart_is_malformed(tmp_path):
    _chart(tmp_path)
    _write(tmp_path, "chart/templates/pod.yaml", _BROKEN)

    _findings, errors, _coverage = _scan(tmp_path)

    assert _kinds(errors) == ["kubernetes_parse_error"]


def test_chart_template_that_parses_is_still_checked(tmp_path):
    _chart(tmp_path)
    _write(tmp_path, "chart/templates/debug.yaml", _PRIVILEGED)

    findings, errors, _coverage = _scan(tmp_path)

    assert errors == []
    assert "SKY-D409" in [item["rule_id"] for item in findings]


@pytest.mark.parametrize(
    ("flags", "policy", "status", "exit_code", "required_rules"),
    [
        (("--danger",), "", "partial", 0, []),
        (("--danger", "--strict"), "", "incomplete", 2, []),
        (("--select", "SKY-D409"), "", "incomplete", 2, ["SKY-D409"]),
        (
            ("--gate",),
            '[tool.skylos.gate]\nrules = ["SKY-D409"]\n',
            "incomplete",
            2,
            ["SKY-D409"],
        ),
        (
            ("--gate", "--danger"),
            "[tool.skylos.gate.coverage]\nrequire_complete = true\n",
            "incomplete",
            2,
            [],
        ),
    ],
)
def test_cli_reports_unrendered_chart_in_aggregate_coverage(
    gate_project, monkeypatch, capsys, flags, policy, status, exit_code, required_rules
):
    _chart(gate_project)
    _write(gate_project, "chart/templates/web.yaml", _TEMPLATE)
    if policy:
        _write(gate_project, "pyproject.toml", policy)

    code, stdout, _stderr = gate_tests._scan(
        monkeypatch, capsys, "--format", "json", "--no-dead-code", *flags
    )

    assert code == exit_code
    result = json.loads(stdout)
    summary = result["analysis_summary"]
    assert summary["configuration_coverage"]["kubernetes"]["status"] == "incomplete"
    assert summary["analysis_coverage"]["status"] == status
    assert [error["required_rule"] for error in result.get("analysis_errors", [])] == (
        required_rules
    )


def test_gate_input_honors_chart_coverage_from_an_earlier_report(
    gate_project, monkeypatch, capsys
):
    _chart(gate_project)
    _write(gate_project, "chart/templates/web.yaml", _TEMPLATE)
    code, stdout, _stderr = gate_tests._scan(
        monkeypatch, capsys, "--format", "json", "--no-dead-code", "--danger"
    )
    assert code == 0
    _write(gate_project, "report.json", stdout)
    _write(gate_project, "pyproject.toml", '[tool.skylos.gate]\nrules = ["SKY-D409"]\n')

    code, gate_stdout, stderr = gate_tests._run(
        monkeypatch, capsys, "cicd", "gate", "--input", "report.json"
    )

    assert code == 2
    assert "Render the Helm chart" in gate_stdout + stderr
