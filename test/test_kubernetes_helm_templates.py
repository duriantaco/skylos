"""Helm chart templates only become manifests once Helm renders them.

A template that fails to parse is reported as unchecked coverage, not as
malformed Kubernetes YAML. The same text outside a chart's templates folder,
YAML that is broken without template syntax, and a required Kubernetes rule
still make the scan incomplete.
"""

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config.kubernetes import scan_kubernetes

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
