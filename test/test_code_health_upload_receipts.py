"""Tests for bounded test coverage and code duplication Cloud upload receipts."""

from __future__ import annotations

import yaml

from skylos.api import _build_report_metadata
from skylos.api._code_health_receipts import (
    duplication_upload_receipt,
)
from skylos.api._code_health_receipts import (
    test_coverage_upload_receipt as build_test_coverage_receipt,
)
from skylos.config import load_config


def test_test_coverage_upload_receipt_bounds_and_sanitizes():
    result = {
        "test_coverage": {
            "status": "fail",
            "complete": True,
            "formats": ["cobertura", "lcov"],
            "excluded_files_count": 3,
            "overall": {
                "covered": 80,
                "uncovered": 20,
                "total": 100,
                "percent": 80.0,
                "extra_source": "should_not_be_uploaded",
            },
            "new_code": {
                "base_ref": "origin/main",
                "refactor_aware": True,
                "covered": 8,
                "uncovered": 2,
                "total": 10,
                "percent": 80.0,
                "raw_covered": 10,
                "raw_total": 15,
                "raw_percent": 66.67,
                "exempted_refactor_lines": 5,
                "refactor_breakdown": {"move": 3, "rename": 2, "zero": 0},
                "min_new_lines": 20,
                "below_min_new_lines": True,
                "uncovered_files": [
                    {
                        "file": f"src/file_{i}.py",
                        "covered": 1,
                        "total": 20,
                        "uncovered_lines": list(range(1, 30)),
                        "uncovered_count": 29,
                        "source_snippet": "secret = 123",
                    }
                    for i in range(15)
                ],
            },
            "errors": [f"err-{i}" for i in range(6)],
        }
    }

    receipt = build_test_coverage_receipt(result)
    assert receipt is not None
    assert receipt["version"] == 1
    assert receipt["complete"] is True
    assert receipt["overall"] == {
        "covered": 80,
        "uncovered": 20,
        "total": 100,
        "percent": 80.0,
    }
    assert len(receipt["errors"]) == 3
    new_code = receipt["new_code"]
    assert new_code is not None
    assert new_code["exempted_refactor_lines"] == 5
    assert new_code["refactor_breakdown"] == {"move": 3, "rename": 2}
    assert new_code["below_min_new_lines"] is True
    assert len(new_code["uncovered_files"]) == 10
    assert len(new_code["uncovered_files"][0]["uncovered_lines"]) == 15
    assert "source_snippet" not in new_code["uncovered_files"][0]


def test_duplication_upload_receipt_bounds_and_omits_when_absent():
    assert build_test_coverage_receipt({}) is None
    assert duplication_upload_receipt({}) is None

    result = {
        "duplication": {
            "status": "fail",
            "complete": True,
            "engine": "rust",
            "total_blocks": 14,
            "excluded_files_count": 1,
            "overall": {
                "files_analyzed": 12,
                "total_lines": 500,
                "duplicated_lines": 40,
                "percent": 8.0,
            },
            "new_code": {
                "base_ref": "origin/main",
                "refactor_aware": True,
                "total_lines": 50,
                "duplicated_lines": 10,
                "percent": 20.0,
                "raw_total_lines": 60,
                "raw_duplicated_lines": 15,
                "raw_percent": 25.0,
                "exempted_refactor_lines": 10,
                "refactor_breakdown": {"move": 10},
                "min_new_lines": 20,
                "below_min_new_lines": False,
                "blocks": [
                    {
                        "file_a": f"src/a_{i}.py",
                        "start_a": 1,
                        "end_a": 12,
                        "file_b": f"src/b_{i}.py",
                        "start_b": 10,
                        "end_b": 21,
                        "lines": 12,
                        "tokens": 110,
                        "family": "python",
                    }
                    for i in range(14)
                ],
            },
            "blocks": [
                {
                    "file_a": f"src/a_{i}.py",
                    "start_a": 1,
                    "end_a": 12,
                    "file_b": f"src/b_{i}.py",
                    "start_b": 10,
                    "end_b": 21,
                    "lines": 12,
                    "tokens": 110,
                    "family": "python",
                }
                for i in range(14)
            ],
            "errors": [],
        }
    }

    receipt = duplication_upload_receipt(result)
    assert receipt is not None
    assert receipt["engine"] == "rust"
    assert receipt["total_blocks"] == 14
    assert len(receipt["blocks"]) == 10
    assert receipt["new_code"] is not None
    assert len(receipt["new_code"]["blocks"]) == 10


def test_build_report_metadata_attaches_code_health_receipts():
    without = _build_report_metadata(
        commit_hash="abc123",
        branch="main",
        actor="tester",
    )
    assert "test_coverage" not in without
    assert "duplication" not in without

    with_receipts = _build_report_metadata(
        commit_hash="abc123",
        branch="main",
        actor="tester",
        test_coverage={"version": 1, "complete": True},
        duplication={"version": 1, "complete": True},
    )
    assert with_receipts["test_coverage"] == {"version": 1, "complete": True}
    assert with_receipts["duplication"] == {"version": 1, "complete": True}


def test_synced_cloud_gate_thresholds_load_into_cli_config(tmp_path):
    skylos_dir = tmp_path / ".skylos"
    skylos_dir.mkdir()
    synced = {
        "gate": {
            "enabled": True,
            "mode": "zero-new",
            "min_coverage": 75.0,
            "min_new_coverage": 85.0,
            "max_duplication": 5.0,
            "max_new_duplication": 3.0,
        }
    }
    (skylos_dir / "config.yaml").write_text(yaml.safe_dump(synced), encoding="utf-8")

    cfg = load_config(tmp_path)
    gate = cfg["gate"]
    assert gate["min_coverage"] == 75.0
    assert gate["min_new_coverage"] == 85.0
    assert gate["max_duplication"] == 5.0
    assert gate["max_new_duplication"] == 3.0
