from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from skylos.api._code_health_receipts import code_health_upload_receipts

_SOURCE = """def price(amount, shipping):
    subtotal = amount + shipping
    tax = subtotal * 0.08
    return round(subtotal + tax, 2)
"""


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.mark.parametrize("upload", [False, True])
def test_full_scan_emits_compared_receipts_in_json_and_sarif(
    tmp_path, monkeypatch, capsys, upload
):
    from skylos import cli
    from skylos.commands import cloud_cmd

    repo = tmp_path.resolve()
    _git(repo, "init", "-qb", "main")
    _git(repo, "config", "user.name", "Coverage Fixture")
    _git(repo, "config", "user.email", "fixture@example.com")
    (repo / "original.py").write_text(_SOURCE, encoding="utf-8")
    _git(repo, "add", "original.py")
    _git(repo, "commit", "-qm", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "copy.py").write_text(_SOURCE, encoding="utf-8")
    (repo / "coverage.info").write_text(
        "SF:original.py\nDA:1,1\nend_of_record\nSF:copy.py\nDA:1,0\nend_of_record\n",
        encoding="utf-8",
    )
    sarif = repo / "scan.sarif"
    cloud = Mock(return_value={"success": True, "quality_gate_passed": True})
    monkeypatch.setattr(cli, "upload_report", cloud)
    monkeypatch.setattr(cloud_cmd, "_ensure_connected", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(cli, "_resolve_upload_destination", lambda _root: None)
    monkeypatch.setattr(cli, "_refuse_mismatched_upload", lambda *_args: False)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            str(repo),
            "--code-health-base",
            "main",
            "--upload" if upload else "--no-upload",
            "--json",
            "--sarif",
            str(sarif),
            "--coverage-report",
            "coverage.info",
            "--min-new-coverage",
            "80",
            "--duplication",
            "--duplication-min-lines",
            "4",
            "--duplication-min-tokens",
            "15",
        ],
    )
    cli.main()

    report = json.loads(capsys.readouterr().out)
    assert any(
        Path(item["file"]).name == "original.py" for item in report["unused_functions"]
    )
    assert report["test_coverage"]["new_code"]["uncovered"] == 1
    assert report["duplication"]["new_code"]["duplicated_lines"] == 4
    properties = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["properties"]
    receipts = code_health_upload_receipts(report)
    if upload:
        cloud.assert_called_once()
        assert code_health_upload_receipts(cloud.call_args.args[0]) == receipts
    else:
        cloud.assert_not_called()
    for key in ("test_coverage", "duplication"):
        assert report[key]["new_code"]["base_ref"] == "main"
        assert report[key]["new_code"]["base_commit"] == base
        assert properties[key] == receipts[key]
        assert receipts[key]["new_code"]["base_commit"] == base
