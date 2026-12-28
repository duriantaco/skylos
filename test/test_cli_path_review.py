"""Regression guards for the source-only report in issue 1440."""

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.cli import _apply_rule_selection
from skylos.core.gate_outcome import evaluate_gate, gate_record
from skylos.core.gatekeeper import check_gate
from skylos.reporting.top_risks import add_report_guidance
from test import test_diff_default_exclusions as diff_scope
from test.fixture_paths import write_fixture

cli_environment = diff_scope.cli_environment
FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "corpus/fixtures/python_cli_path_review/reader.py"
)
POLICY = {"gate": {"coverage": {"required": ["path_provenance"]}}}


def _scan(path):
    report = json.loads(analyze(str(path), enable_danger=True))
    assert not report.get("analysis_errors")
    assert not report.get("danger")
    return report


def _reviews(report):
    return {
        row["symbol"]: row
        for row in report["suppressed"]
        if row["rule_id"] == "SKY-D215"
    }


def test_partial_scan_records_direct_and_helper_arguments_without_listing_them(
    tmp_path,
):
    source = write_fixture(tmp_path, "reader.py", FIXTURE.read_text(encoding="utf-8"))
    report = _scan(source)
    rows = _reviews(report)
    assert set(rows) == {"read_checked", "read_unchecked", "run"}
    for name, row in rows.items():
        record = row["metadata"]["path_provenance"]
        assert record["status"] == "unknown"
        assert not record["complete_project"]
        assert "CLI arguments" in record["operator"][0][0]
        if name == "read_checked":
            check = record["validation_uncertainty"]
            assert check["check"] == "posix_filename_component"
            assert check["status"] == "unverified"
            assert "no containment check" not in row["message"]
        else:
            assert "validation_uncertainty" not in record
    assert check_gate(report, {})[0]
    assert check_gate(report, {}, strict=True)[0]
    for strict in (False, True):
        passed, reasons = check_gate(report, POLICY, strict=strict)
        assert not passed
        assert len(reasons) == 1
        assert "Unresolved path provenance for 3 candidates" in reasons[0]
        assert {item["symbol"] for item in reasons[0].issues} == set(rows)
    summary = add_report_guidance(report)["issue_summary"]
    assert summary["total"] == 0
    assert summary["verdict"]["status"] == "review"
    assert not report["top_risks"]
    assert check_gate(_apply_rule_selection(report, ["SKY-D325"]), POLICY)[0]


def test_complete_scan_keeps_operator_only_input_quiet(tmp_path):
    write_fixture(tmp_path, "pyproject.toml", '[project]\nname = "reader"\n')
    write_fixture(tmp_path, "reader.py", FIXTURE.read_text(encoding="utf-8"))
    report = _scan(tmp_path)
    rows = _reviews(report)
    assert set(rows) == {"read_checked", "read_unchecked"}
    assert all(
        row["metadata"]["path_provenance"]["status"] == "safe" for row in rows.values()
    )
    assert check_gate(report, POLICY)[0]


def test_unrelated_gate_failure_keeps_unresolved_paths_in_review(tmp_path):
    source = write_fixture(tmp_path, "reader.py", FIXTURE.read_text(encoding="utf-8"))
    report = _scan(source)
    policy = {"gate": {"coverage": {"required": ["custom_rules"]}}}
    report["gate"] = gate_record(
        evaluate_gate(report, policy), scope="local_configured_policy"
    )
    assert report["gate"]["verdict"] == "failed"
    assert "custom rule coverage" in report["gate"]["reasons"][0]
    summary = add_report_guidance(report, config=policy)["issue_summary"]
    assert summary["verdict"]["status"] == "review"


def test_dot_checks_alone_do_not_establish_a_component(tmp_path):
    source = FIXTURE.read_text(encoding="utf-8").replace(' or "/" in text', "")
    row = _reviews(_scan(write_fixture(tmp_path, "reader.py", source)))["read_checked"]
    assert "validation_uncertainty" not in row["metadata"]["path_provenance"]


def test_required_path_coverage_needs_a_security_scan(tmp_path):
    write_fixture(tmp_path, "reader.py", FIXTURE.read_text(encoding="utf-8"))
    report = json.loads(analyze(str(tmp_path), enable_danger=False))
    passed, reasons = check_gate(report, POLICY)
    assert not passed
    assert any("no security scan" in reason for reason in reasons)


def test_path_coverage_gate_uses_the_selected_diff(tmp_path, cli_environment):
    write_fixture(
        tmp_path,
        "pyproject.toml",
        '[tool.skylos.gate.coverage]\nrequired = ["path_provenance"]\n',
    )
    reader = write_fixture(tmp_path, "reader.py", FIXTURE.read_text(encoding="utf-8"))
    diff_scope._git(tmp_path, "init", "-q")
    diff_scope._git(tmp_path, "add", "--", "pyproject.toml", "reader.py")
    diff_scope._git(tmp_path, "commit", "-qm", "Original reader")
    args = ["reader.py", "--gate", "--diff", "HEAD", "--format", "json"]

    original = reader.read_text(encoding="utf-8")
    reader.write_text(original + "\n# Comment only.\n", encoding="utf-8")
    unchanged = diff_scope._cli(tmp_path, args, cli_environment)
    assert unchanged.returncode == 0, unchanged.stderr
    assert json.loads(unchanged.stdout)["gate"]["passed"]

    reader.write_text(
        original.replace("os.open(options.name,", "os.open(options.name, "),
        encoding="utf-8",
    )
    changed = diff_scope._cli(tmp_path, args, cli_environment)
    assert changed.returncode == 1, changed.stderr
    report = json.loads(changed.stdout)
    assert report["gate"]["verdict"] == "failed"
    assert report["issue_summary"]["verdict"]["status"] == "not_ready"
    assert report["issue_summary"]["total"] == 0
    assert set(_reviews(report)) == {"run"}
    assert report["gate"]["reason_details"][0]["coverage_category"] == "path_provenance"
    assert "SKY-D215" in report["gate"]["reason_details"][0]["details"][0]
