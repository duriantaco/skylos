"""Incomplete checks belong to the scan status, including after rule selection."""

import json
import logging

import pytest

from skylos import analyzer, cli
from skylos.analysis.errors import analysis_result_incomplete
from skylos.analysis.finding_filter import partition_inline_ignored_findings
from skylos.core.gatekeeper import check_gate
from test.fixture_paths import write_fixture
from test.test_diff_default_exclusions import _git


def _diagnostic(file):
    return {
        "rule_id": "SKY-ANALYSIS-INCOMPLETE",
        "file": str(file),
        "line": 1,
        "severity": "HIGH",
        "kind": "processing_error",
        "message": "The check could not finish",
        "metadata": {"analysis_complete": False, "analysis_diagnostics": ["bounded"]},
    }


def _scan(root, **options):
    return json.loads(
        analyzer.analyze(
            str(root), grep_verify=False, enable_dead_code=False, **options
        )
    )


def _check_diagnostic(result, file):
    assert analysis_result_incomplete(result)
    assert result["analysis_summary"]["analysis_error_count"] == 1
    (error,) = result["analysis_errors"]
    for key, value in _diagnostic(file).items():
        assert error[key] == value
    assert "_analysis_worker_config" not in error
    filtered = cli._apply_rule_selection(result, ["SKY-U001"])
    assert filtered["analysis_errors"] == [error]
    passed, reasons = check_gate(filtered, {})
    assert not passed
    assert any("Analysis incomplete" in reason for reason in reasons)


@pytest.mark.parametrize("name", ["app.py", "settings.json"])
@pytest.mark.parametrize("extra_sources", [True, False])
def test_secret_check_diagnostics_survive_selection(
    tmp_path, monkeypatch, name, extra_sources
):
    file = write_fixture(
        tmp_path, name, "value = 1\n" if name.endswith(".py") else "{}\n"
    )
    if extra_sources:
        for i in range(3):
            write_fixture(tmp_path, f"other{i}.py", "value = 1\n")

    def findings(ctx):
        if ctx["relpath"] != name:
            return []
        item = dict(_diagnostic(name), component="parser")
        other = dict(item, rule_id="SKY-S101", message="Separate finding")
        return [item, other]

    monkeypatch.setattr(analyzer, "_secrets_scan_ctx", findings)
    result = _scan(tmp_path, enable_secrets=True)
    assert [row["rule_id"] for row in result["secrets"]] == ["SKY-S101"]
    assert result["analysis_summary"]["secrets_count"] == 1
    (error,) = result["analysis_errors"]
    assert error["component"] == "parser"
    assert error["check_category"] == "secrets"
    _check_diagnostic(result, file)


@pytest.mark.parametrize("with_sources", [True, False])
def test_config_check_diagnostic_is_not_a_finding(tmp_path, monkeypatch, with_sources):
    from skylos.rules import config

    file = write_fixture(tmp_path, "settings.json", "{}\n")
    if with_sources:
        write_fixture(tmp_path, "app.py", "value = 1\n")
    monkeypatch.setattr(
        config, "scan_config_files", lambda *a, **kw: [_diagnostic(file)]
    )
    result = _scan(tmp_path, enable_danger=True)
    assert not result.get("danger")
    assert not result["analysis_summary"].get("danger_count")
    _check_diagnostic(result, file)


def test_config_only_diff_warns_about_unchanged_file(tmp_path, monkeypatch):
    from skylos.rules import config

    old = write_fixture(tmp_path, "old.json", "{}\n")
    changed = write_fixture(tmp_path, "updated.json", "{}\n")
    monkeypatch.setattr(
        config,
        "scan_config_files",
        lambda *a, **kw: [_diagnostic(old), _diagnostic(changed)],
    )
    result = _scan(tmp_path, enable_danger=True, changed_files={str(changed)})
    assert result["analysis_summary"]["total_files"] == 0
    _check_diagnostic(result, changed)
    (warning,) = result["analysis_warnings"]
    assert warning["file"] == str(old)
    assert warning["outside_diff"] is True
    assert result["analysis_summary"]["analysis_warning_count"] == 1


def test_worker_check_diagnostic_respects_diff_scope(tmp_path, monkeypatch):
    from skylos.visitors.languages import typescript

    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "commit", "--allow-empty", "-qm", "initial")
    file = write_fixture(tmp_path, "module.ts", "export const value = 1;\n")
    other = write_fixture(tmp_path, "app.py", "value = 1\n")
    monkeypatch.setattr(typescript, "scan_danger", lambda *a, **kw: [_diagnostic(file)])
    result = _scan(tmp_path, enable_danger=True, include_review_context=True)
    assert not result.get("danger")
    _check_diagnostic(result, file)
    assert (
        result["analysis_summary"]["grade_unavailable_reason"] == "analysis_incomplete"
    )

    outside = _scan(tmp_path, enable_danger=True, changed_files={str(other)})
    assert not outside.get("danger")
    assert not outside["analysis_errors"]
    (warning,) = outside["analysis_warnings"]
    assert warning["file"] == str(file)
    assert warning["outside_diff"] is True


def test_inline_filters_cannot_hide_scan_status():
    row = _diagnostic("module.ts")
    active, suppressed = partition_inline_ignored_findings(
        [row], "security", {1}, {1: {row["rule_id"]}}
    )
    assert active == [row]
    assert not suppressed


@pytest.mark.parametrize("name", ["app.py", "settings.json"])
def test_interrupted_secret_check_does_not_return_a_clean_scan(
    tmp_path, monkeypatch, name, caplog
):
    path = write_fixture(tmp_path, name, "{}\n")

    def interrupted(ctx):
        raise ValueError("private text from the input")

    monkeypatch.setattr(analyzer, "_secrets_scan_ctx", interrupted)
    with caplog.at_level(logging.DEBUG, logger=analyzer.logger.name):
        result = _scan(tmp_path, enable_secrets=True)
    (error,) = result["analysis_errors"]
    assert error["rule_id"] == "SKY-ANALYSIS-INCOMPLETE"
    assert error["file"] == str(path)
    assert error["kind"] == "secret_analysis_incomplete"
    assert error["error_type"] == "ValueError"
    assert result["analysis_summary"]["secrets_files_scanned"] == 0
    assert "private text from the input" not in json.dumps(result)
    assert "Secret scan failed" in caplog.text
    assert "interrupted:" in caplog.text
    assert "private text from the input" not in caplog.text
    assert not check_gate(result, {})[0]


def test_incomplete_check_preserves_dead_code_results(tmp_path, monkeypatch):
    from test.test_typescript_unused_reexports import _barrel_project

    _barrel_project(tmp_path)
    file = tmp_path / "src" / "lib" / "index.ts"

    def check(ctx):
        return [_diagnostic(ctx["relpath"])] if ctx["abs_path"] == str(file) else []

    def scan():
        return json.loads(
            analyzer.analyze(
                str(tmp_path), conf=0, grep_verify=False, enable_secrets=True
            )
        )

    monkeypatch.setenv("SKYLOS_JOBS", "1")
    monkeypatch.setattr(analyzer, "_secrets_scan_ctx", lambda ctx: [])
    complete = scan()
    assert not complete["analysis_errors"]
    assert any(
        r["type"] == "reexport" and r["name"] == "SpareShape"
        for r in complete["unused_exports"]
    )
    monkeypatch.setattr(analyzer, "_secrets_scan_ctx", check)
    partial = scan()
    _check_diagnostic(partial, file)

    def unused(result):
        return {k: v for k, v in result.items() if k.startswith("unused_")}

    assert unused(partial) == unused(complete)
