"""Regression checks for protected path audits in Done receipts."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from skylos.done.engine import run
from skylos.done.protected_paths import MAX_PROTECTED_GLOBS
from skylos.done.receipt import (
    MAX_MANIFEST_PATH,
    MAX_PATH,
    build_receipt,
    render_markdown,
    render_text,
    validate_receipt,
)
from test.test_done_graph_state import check, repo


def _receipt(root, settings, files=None):
    config = (
        f"[tool.skylos.done]\n{settings}\n"
        '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    repo(root, {"pyproject.toml": config, **(files or {})})
    receipt = build_receipt(run(root, base_ref="HEAD", run_tests=False))
    assert validate_receipt(receipt) == []
    return receipt


@pytest.fixture
def full_receipt(tmp_path):
    return _receipt(
        tmp_path,
        'protected_paths = []\nprotected_paths_file = "data/plan.txt"\n'
        "max_protected_paths = 1",
        {"data/plan.txt": "data/a.csv\n"},
    )


def test_legacy_receipt_without_protected_paths_remains_valid(full_receipt):
    del full_receipt["protected_paths"]
    assert validate_receipt(full_receipt) == []


def test_nullable_fields_are_required_when_report_is_present(full_receipt):
    for field in ("manifest_file", "omitted_digest"):
        broken = copy.deepcopy(full_receipt)
        del broken["protected_paths"][field]
        assert validate_receipt(broken)


def test_matching_counts_cannot_exceed_limit(full_receipt):
    report = full_receipt["protected_paths"]
    evidence = check(full_receipt, "gate_tampering")["evidence"]
    report["requested"] = report["effective"] = 2
    evidence.update(
        protected_paths=2, protected_paths_requested=2, protected_paths_effective=2
    )
    assert validate_receipt(full_receipt)


def test_gate_evidence_must_agree_with_report(full_receipt):
    evidence = check(full_receipt, "gate_tampering")["evidence"]
    evidence["protected_paths_requested"] += 1
    assert validate_receipt(full_receipt)
    evidence["protected_paths_requested"] -= 1
    evidence["protected_paths_file"] = "different.txt"
    assert validate_receipt(full_receipt)
    evidence["protected_paths_file"] = "data/plan.txt"
    full_receipt["protected_paths"]["manifest_file"] = None
    assert validate_receipt(full_receipt)
    full_receipt["protected_paths"]["manifest_file"] = "data/plan.txt"
    assert validate_receipt(full_receipt) == []
    evidence["protected_paths_complete"] = 1
    assert validate_receipt(full_receipt)


def test_long_manifest_name_remains_identifiable(tmp_path):
    path = ("a" * 128 + "/") * 4 + "plan.txt"
    receipt = _receipt(
        tmp_path, f'protected_paths_file = "{path}"', {path: "data/a.csv\n"}
    )
    report = receipt["protected_paths"]
    assert report["manifest_file"] == path
    report["manifest_file"] += "x" * MAX_MANIFEST_PATH
    assert validate_receipt(receipt)


def test_complete_sample_preserves_whitespace_and_binds_digest(tmp_path):
    patterns = ["data/a  b.csv", "data/a b.csv", "some folder/", "./ leading*.txt"]
    omitted = [*patterns[:-1], " leading*.txt", " literal name "]
    receipt = _receipt(
        tmp_path,
        'max_protected_paths = 1\nprotected_paths = ["kept"]\n'
        f"extra_protected_paths = {json.dumps(patterns)}\n"
        'protected_paths_file = "plan.txt"',
        {"plan.txt": " literal name \n"},
    )
    report = receipt["protected_paths"]
    assert report["omitted_paths"] == omitted
    assert report["omitted_truncated"] == 0
    encoded = b"".join(path.encode() + b"\0" for path in omitted)
    assert report["omitted_digest"] == "sha256:" + hashlib.sha256(encoded).hexdigest()
    report["omitted_paths"].reverse()
    assert validate_receipt(receipt)
    report["omitted_paths"][0] = "\ud800"
    assert validate_receipt(receipt)


def test_oversized_omission_counts_as_unlisted(tmp_path):
    long_path = "dir/" * (MAX_PATH // 4) + "item.csv"
    receipt = _receipt(
        tmp_path,
        'max_protected_paths = 1\nprotected_paths = ["kept"]\n'
        f'extra_protected_paths = ["{long_path}", "another"]',
    )
    report = receipt["protected_paths"]
    assert report["omitted"] == 2
    assert report["omitted_paths"] == ["another"]
    assert report["omitted_truncated"] == 1
    assert "max_protected_paths" in render_text(receipt)
    assert "move literal paths" not in render_markdown(receipt)


def test_glob_overflow_advice_targets_the_glob_limit(tmp_path):
    globs = [f"items/{i}/*" for i in range(MAX_PROTECTED_GLOBS + 1)]
    receipt = _receipt(tmp_path, f"protected_paths = {json.dumps(globs)}")
    assert receipt["verdict"] == "incomplete"
    for output in (render_text(receipt), render_markdown(receipt)):
        assert "Raise max_protected_paths" not in output
        assert "protected_paths_file" in output
