import json

from skylos.analyzer import analyze
from skylos.cli import _apply_selected_rule_analysis_flags, _build_main_parser
from skylos.core.gatekeeper import blocking_gate_issues
from skylos.reporting.listing import is_gate_exempt_review
from skylos.rules.danger.danger import scan_ctx
from skylos.visitors.languages.typescript import scan_typescript_file


def test_loopback_rule_runs_as_portability_advice(tmp_path):
    path = tmp_path / "client.ts"
    path.write_text('export const endpoint = "http://localhost:3000/service";\n')
    selected = _build_main_parser().parse_args([str(tmp_path), "--select", "SKY-D248"])
    _apply_selected_rule_analysis_flags(selected)
    assert selected.quality and not selected.danger

    result = json.loads(
        analyze(
            str(path),
            enable_quality=True,
            enable_danger=False,
            enable_dead_code=False,
        )
    )
    advice = [finding for finding in result["quality"] if finding["rule_id"] == "SKY-D248"]
    assert len(advice) == 1 and advice[0]["severity"] == "LOW"
    assert not any(
        finding["rule_id"] == "SKY-D248"
        for finding in blocking_gate_issues(result, {"gate": {"max_quality": 0}})
    )


def test_redirect_review_preserves_request_proof(tmp_path):
    path = tmp_path / "routes.ts"
    path.write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "function show(res, destination) { res.redirect(destination); }\n"
        "app.get('/next', (req, res) => res.redirect(req.query.destination));\n"
    )
    reports = [
        finding
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] == "SKY-D230"
    ]
    by_line = {finding["line"]: finding for finding in reports}
    assert set(by_line) == {3, 4}
    assert is_gate_exempt_review(by_line[3])
    assert by_line[4]["security_evidence"]
    assert not is_gate_exempt_review(by_line[4])


def test_xss_parameter_review_requires_an_unresolved_caller(tmp_path):
    path = tmp_path / "views.py"
    path.write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "def format_label(label):\n"
        "    return f'<span>{label}</span>'\n"
        "@app.get('/label/<title>')\n"
        "def label_page(title):\n"
        "    return f'<span>{title}</span>'\n"
        "def format_route_label(label):\n"
        "    return f'<span>{label}</span>'\n"
        "@app.get('/alternate/<title>')\n"
        "def alternate_page(title):\n"
        "    return format_route_label(title)\n"
    )
    reports = {
        finding["symbol"]: finding
        for finding in scan_ctx(tmp_path, [path])
        if finding["rule_id"] == "SKY-D228"
    }
    assert is_gate_exempt_review(reports["format_label"])
    assert reports["format_label"]["severity"] == "MEDIUM"
    assert not is_gate_exempt_review(reports["label_page"])
    assert reports["label_page"]["severity"] == "HIGH"
    assert not is_gate_exempt_review(reports["format_route_label"])
    assert reports["format_route_label"]["severity"] == "HIGH"


def test_generated_protobuf_review_requires_the_native_proof_marker():
    finding = {
        "rule_id": "SKY-G206",
        "severity": "LOW",
        "review_item": {"kind": "generated_protobuf", "blocking": False},
    }
    assert not is_gate_exempt_review(finding)
    finding["metadata"] = {"go_source": "generated_protobuf_descriptor"}
    assert is_gate_exempt_review(finding)
