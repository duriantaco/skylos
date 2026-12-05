from __future__ import annotations

import json
import sys

from skylos.analyzer import analyze
from skylos.cli import main as cli_main


def _write_sample_project(root):
    (root / "app.py").write_text(
        """
import os
import pickle
import subprocess


def unused_helper():
    unused_local = 42
    return unused_local


class UnusedThing:
    pass


def handle_payload(user_data, cmd):
    eval(user_data)
    pickle.loads(user_data)
    subprocess.run(cmd, shell=True)
    eval(user_data)  # skylos: ignore


GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"
""".lstrip(),
        encoding="utf-8",
    )
    (root / "empty_mod.py").write_text("", encoding="utf-8")


def test_enable_dead_code_false_preserves_security_and_secrets(tmp_path):
    _write_sample_project(tmp_path)

    full = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_secrets=True,
            enable_dead_code=True,
            grep_verify=False,
        )
    )
    fast = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_secrets=True,
            enable_dead_code=False,
            grep_verify=True,
        )
    )

    full_danger = {(item["rule_id"], item["line"]) for item in full.get("danger", ())}
    fast_danger = {(item["rule_id"], item["line"]) for item in fast.get("danger", ())}
    assert full_danger
    assert fast_danger == full_danger

    full_secrets = {(item["rule_id"], item["line"]) for item in full.get("secrets", ())}
    fast_secrets = {(item["rule_id"], item["line"]) for item in fast.get("secrets", ())}
    assert full_secrets
    assert fast_secrets == full_secrets

    full_suppressed = {
        (item["rule_id"], item["line"]) for item in full.get("suppressed", ())
    }
    fast_suppressed = {
        (item["rule_id"], item["line"]) for item in fast.get("suppressed", ())
    }
    assert full_suppressed
    assert fast_suppressed == full_suppressed

    assert full["unused_functions"]
    for key in (
        "unused_functions",
        "unused_imports",
        "unused_classes",
        "unused_variables",
        "unused_parameters",
        "unused_files",
    ):
        assert fast[key] == []

    assert "dead_code" in full["analysis_summary"]["grade_categories"]
    assert "dead_code" not in fast["analysis_summary"]["grade_categories"]
    assert "security" in fast["analysis_summary"]["grade_categories"]
    assert "secrets" in fast["analysis_summary"]["grade_categories"]
    assert fast["analysis_summary"]["grep_verify"]["enabled"] is False


def test_enable_dead_code_false_with_quality_keeps_quality_coverage(tmp_path):
    (tmp_path / "complex.py").write_text(
        """
def unused_complex(a, b, c, d, e, f, g, h, i):
    try:
        return a + b + c + d + e + f + g + h + i
    except:
        return 0
""".lstrip(),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_quality=True,
            enable_dead_code=False,
        )
    )
    assert result["unused_functions"] == []
    assert result.get("quality")
    assert "quality" in result["analysis_summary"]["grade_categories"]
    assert "dead_code" not in result["analysis_summary"]["grade_categories"]


def test_enable_dead_code_false_with_no_source_files_omits_dead_code_category(tmp_path):
    result = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_dead_code=False,
        )
    )
    assert "dead_code" not in result["analysis_summary"]["grade_categories"]
    assert "security" in result["analysis_summary"]["grade_categories"]


def test_enable_dead_code_false_parallel_matches_serial(tmp_path, monkeypatch):
    _write_sample_project(tmp_path)
    (tmp_path / "second.py").write_text(
        "def run_cmd(x):\n    eval(x)\n", encoding="utf-8"
    )

    serial = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_secrets=True,
            enable_dead_code=False,
        )
    )
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("SKYLOS_JOBS", "2")
    parallel = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_secrets=True,
            enable_dead_code=False,
        )
    )

    serial_danger = {
        (item["file"], item["rule_id"], item["line"]) for item in serial["danger"]
    }
    parallel_danger = {
        (item["file"], item["rule_id"], item["line"]) for item in parallel["danger"]
    }
    assert parallel_danger == serial_danger
    assert parallel["unused_functions"] == []


def test_cli_no_dead_code_flag_and_select_override(tmp_path, monkeypatch, capsys):
    _write_sample_project(tmp_path)

    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", str(tmp_path), "--danger", "--no-dead-code", "--format", "json"],
    )
    cli_main()
    fast = json.loads(capsys.readouterr().out)
    assert fast.get("danger")
    assert fast["unused_functions"] == []
    assert "dead_code" not in fast["analysis_summary"]["grade_categories"]

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            str(tmp_path),
            "--no-dead-code",
            "--select",
            "SKY-U001",
            "--format",
            "json",
        ],
    )
    cli_main()
    selected = json.loads(capsys.readouterr().out)
    assert selected["unused_functions"]
