"""Protected path limits, manifest files, fail-closed checks, and receipt auditability."""

from __future__ import annotations

import copy
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from skylos.cicd.approval import analyze_change
from skylos.commands.done_cmd import EXIT_BLOCKED, run_done_command
from skylos.done import base as done_base
from skylos.done import config as done_config
from skylos.done.checks import _protected_match
from skylos.done.config import (
    DEFAULT_MAX_PROTECTED_PATHS,
    DEFAULT_PROTECTED_PATHS,
    MAX_PROTECTED_GLOBS,
    MAX_PROTECTED_PATHS_LIMIT,
    DoneConfig,
    parse_done_config,
)
from skylos.done.engine import run
from skylos.done.protected_paths import (
    MAX_OMITTED_PATHS_IN_RECEIPT,
    build_matcher,
)
from skylos.done.receipt import (
    build_receipt,
    render_markdown,
    render_text,
    validate_receipt,
)
from test.test_done_gate import PYPROJECT, _write
from test.test_done_graph_state import check, git, repo


def _commit_all(root: Path, message: str = "update") -> None:
    git(root, "add", "-A")
    git(root, "commit", "-qm", message)


def test_digest_tracks_policy_changes_after_reading_the_original_digest():
    original = parse_done_config(PYPROJECT + 'extra_protected_paths = ["golden/"]')
    initial = original.digest()
    changed = replace(original, modes={**original.modes, "type_check": "block"})
    assert initial != changed.digest()
    assert changed.match_protected_path("golden/out.txt") == (
        "golden/",
        "protected_paths",
    )


def test_risk_review_uses_the_same_config_when_the_first_file_is_unreadable(tmp_path):
    root = repo(
        tmp_path,
        {
            "skylos.toml": "[done]\n",
            "pyproject.toml": "[tool.skylos.approval]\nveto_classes = []\n",
        },
    )
    (root / "skylos.toml").write_bytes(b"[done]\n# \xff\n")
    _commit_all(root, "commit invalid UTF-8 in the preferred settings")
    _write(root, "notes.txt", "updated\n")
    receipt = build_receipt(run(root, base_ref="HEAD", run_tests=False))
    assert receipt["verdict"] == "incomplete"
    assert "UTF-8" in receipt["protected_paths"]["reasons"][0]
    review = analyze_change(str(root), "HEAD")
    assert not review.eligible
    assert "guardrail_config_changed" in review.classes_incomplete


def test_replacing_protected_paths_rebuilds_the_index_and_audit():
    original = parse_done_config(PYPROJECT + 'extra_protected_paths = ["data/"]')
    assert original.match_protected_path("data/item")
    changed = replace(original, protected_paths=("ops/",))
    assert changed.match_protected_path("ops/item") == ("ops/", "protected_paths")
    assert changed.match_protected_path("data/item") is None
    assert changed.protected_paths_state.effective_count == 1
    assert original.match_protected_path("data/item")
    assert not DoneConfig(
        protected_paths_file="paths.txt"
    ).protected_paths_state.complete


def test_truncated_protected_paths_fail_closed_with_distinct_digest_and_json_receipt(
    tmp_path, capsys
):
    limit = 100
    capacity = limit - len(DEFAULT_PROTECTED_PATHS)
    complete_extras = [f"data/item_{i}.json" for i in range(capacity)]
    truncated_extras = [*complete_extras, "data/omitted_a.json", "data/omitted_b.json"]

    complete_cfg = parse_done_config(
        PYPROJECT
        + f"max_protected_paths = {limit}\n"
        + f"extra_protected_paths = {json.dumps(complete_extras)}\n"
    )
    truncated_cfg = parse_done_config(
        PYPROJECT
        + f"max_protected_paths = {limit}\n"
        + f"extra_protected_paths = {json.dumps(truncated_extras)}\n"
    )
    other_truncated_cfg = parse_done_config(
        PYPROJECT
        + f"max_protected_paths = {limit}\n"
        + f"extra_protected_paths = {json.dumps([*complete_extras, 'data/omitted_a.json', 'data/omitted_c.json'])}\n"
    )

    assert complete_cfg.digest() != truncated_cfg.digest()
    assert truncated_cfg.digest() != other_truncated_cfg.digest()

    settings = (
        PYPROJECT
        + "test_command = ['python3', '-c', 'pass']\n"
        + f"max_protected_paths = {limit}\n"
        + f"extra_protected_paths = {json.dumps(truncated_extras)}\n"
        + "[tool.skylos.done.checks]\n"
        + 'tests_pass = "off"\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings, "data/omitted_a.json": "{}\n"})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "data/omitted_a.json", '{"tampered": true}\n')

    exit_code = run_done_command([str(root), "--base", "main", "--format", "json"])
    receipt = json.loads(capsys.readouterr().out)

    assert exit_code == EXIT_BLOCKED
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "incomplete"
    assert receipt["config_digest"] != complete_cfg.digest()

    gate = check(receipt, "gate_tampering")
    assert gate["status"] == "incomplete"
    assert gate["evidence"]["protected_paths"] == limit
    assert gate["evidence"]["protected_paths_requested"] == limit + 2
    assert gate["evidence"]["protected_paths_effective"] == limit
    assert gate["evidence"]["protected_paths_omitted"] == 2
    assert gate["evidence"]["protected_paths_limit"] == limit
    assert gate["evidence"]["protected_paths_complete"] is False
    assert any(f["rule"] == "SKY-ANALYSIS-INCOMPLETE" for f in gate["findings"])

    audit = receipt["protected_paths"]
    assert audit["complete"] is False
    assert audit["requested"] == limit + 2
    assert audit["effective"] == limit
    assert audit["omitted"] == 2
    assert audit["invalid"] == 0
    assert audit["limit"] == limit
    assert audit["omitted_paths"] == ["data/omitted_a.json", "data/omitted_b.json"]
    assert audit["omitted_truncated"] == 0
    assert audit["omitted_digest"].startswith("sha256:")
    assert audit["reasons"]

    text_out = render_text(receipt, base_ref="main")
    md_out = render_markdown(receipt, base_ref="main")
    assert "Verdict: UNFINISHED" in text_out
    assert "max_protected_paths" in text_out
    assert "UNFINISHED" in md_out
    assert "max_protected_paths" in md_out


def test_more_than_100_inline_extra_paths_work_under_default_limit(tmp_path):
    extras = [f"fixtures/case_{i:03d}.json" for i in range(150)]
    settings = (
        PYPROJECT
        + f"extra_protected_paths = {json.dumps(extras)}\n"
        + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "fixtures/case_149.json", '{"changed": true}\n')

    result = run(root, base_ref="main", run_tests=False)
    receipt = build_receipt(result)
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "fail"
    gate = check(receipt, "gate_tampering")
    assert gate["status"] == "fail"
    assert "protected files" in gate["evidence"]["summary"]
    assert gate["evidence"]["protected_paths_limit"] == DEFAULT_MAX_PROTECTED_PATHS
    assert receipt["protected_paths"]["complete"] is True
    assert receipt["protected_paths"]["effective"] == len(DEFAULT_PROTECTED_PATHS) + 150
    assert {f["file"] for f in gate["findings"]} == {"fixtures/case_149.json"}


def test_omitted_paths_in_receipt_are_bounded_and_keep_full_digest(tmp_path):
    limit = 10
    omitted_total = MAX_OMITTED_PATHS_IN_RECEIPT + 45
    extras = [f"data/p_{i}.json" for i in range(limit + omitted_total)]
    settings = (
        PYPROJECT
        + f"max_protected_paths = {limit}\n"
        + "protected_paths = []\n"
        + f"extra_protected_paths = {json.dumps(extras)}\n"
        + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings, "app.py": "x = 1\n"})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "app.py", "x = 2\n")

    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "incomplete"
    audit = receipt["protected_paths"]
    assert audit["requested"] == limit + omitted_total
    assert audit["effective"] == limit
    assert audit["omitted"] == omitted_total
    assert len(audit["omitted_paths"]) == MAX_OMITTED_PATHS_IN_RECEIPT
    assert audit["omitted_truncated"] == 45
    assert audit["omitted_paths"][0] == f"data/p_{limit}.json"
    assert audit["omitted_digest"].startswith("sha256:")


def test_protected_paths_file_protects_literal_paths_and_itself_from_base(tmp_path):
    manifest_lines = [
        "data/ledger.json",
        "golden/",
        "app/[id]/page.tsx",
        *[f"bulk/item_{i:05d}.json" for i in range(12_000)],
    ]
    settings = (
        PYPROJECT
        + 'protected_paths_file = "ci/protected-paths.txt"\n'
        + f"max_protected_paths = {MAX_PROTECTED_PATHS_LIMIT}\n"
        + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(
        tmp_path,
        {
            "pyproject.toml": settings,
            "ci/protected-paths.txt": "\n".join(manifest_lines) + "\n",
            "app/[id]/page.tsx": "export default 1;\n",
            "bulk/item_11999.json": "{}\n",
            "unrelated.txt": "ok\n",
        },
    )
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")

    # Editing an unrelated file passes cleanly.
    _write(root, "unrelated.txt", "still ok\n")
    clean_receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(clean_receipt) == []
    assert clean_receipt["verdict"] == "pass"
    assert clean_receipt["protected_paths"]["complete"] is True
    assert clean_receipt["protected_paths"]["manifest_file"] == "ci/protected-paths.txt"
    assert clean_receipt["protected_paths"]["effective"] == len(
        DEFAULT_PROTECTED_PATHS
    ) + len(manifest_lines)

    # PR tries to empty the manifest AND edit protected literal paths (including [id]).
    _write(root, "ci/protected-paths.txt", "")
    _write(root, "app/[id]/page.tsx", "export default 2;\n")
    _write(root, "bulk/item_11999.json", '{"tampered": true}\n')
    _write(root, "golden/sub/out.txt", "bad\n")
    tampered_receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(tampered_receipt) == []
    assert tampered_receipt["verdict"] == "fail"
    gate = check(tampered_receipt, "gate_tampering")
    assert gate["status"] == "fail"
    assert {f["file"] for f in gate["findings"]} == {
        "ci/protected-paths.txt",
        "app/[id]/page.tsx",
        "bulk/item_11999.json",
        "golden/sub/out.txt",
    }

    # Risk review uses the base manifest too.
    _commit_all(root, "tamper manifest and protected files")
    review = analyze_change(str(root), "main")
    vetoed_files = {
        r.file for r in review.vetoes if r.cls == "guardrail_config_changed"
    }
    assert {
        "ci/protected-paths.txt",
        "app/[id]/page.tsx",
        "bulk/item_11999.json",
        "golden/sub/out.txt",
    }.issubset(vetoed_files)


@pytest.mark.parametrize(
    ("extra_toml", "expected_fragment"),
    [
        ('extra_protected_paths = "data/ledger.json"\n', "list of strings"),
        ('protected_paths = ["../escape", "ops/"]\n', "invalid protected path"),
        ("max_protected_paths = 0\n", "between 1 and"),
        ("max_protected_paths = 2000000\n", "between 1 and"),
        ("max_protected_paths = true\n", "whole number"),
        ('protected_paths_file = "../outside.txt"\n', "inside the repository"),
        ('protected_paths_file = "ci/missing.txt"\n', "was not found"),
    ],
)
def test_malformed_protected_path_settings_fail_closed(
    tmp_path, extra_toml, expected_fragment
):
    settings = (
        PYPROJECT + extra_toml + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings, "app.py": "x = 1\n"})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "app.py", "x = 2\n")

    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "incomplete"
    gate = check(receipt, "gate_tampering")
    assert gate["status"] == "incomplete"
    assert receipt["protected_paths"]["complete"] is False
    assert any(expected_fragment in r for r in receipt["protected_paths"]["reasons"])

    _commit_all(root, "unrelated edit")
    review = analyze_change(str(root), "main")
    assert not review.complete
    assert not review.eligible
    assert "guardrail_config_changed" in review.classes_incomplete


def test_manifest_wildcards_symlink_and_oversized_files_fail_closed(
    tmp_path, monkeypatch
):
    # Wildcard in protected_paths_file fails closed rather than silently failing open.
    settings = (
        PYPROJECT
        + 'protected_paths_file = "ci/protected.txt"\n'
        + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(
        tmp_path / "wild",
        {
            "pyproject.toml": settings,
            "ci/protected.txt": "refs/*.csv\ndata/ok.json\n",
            "refs/invoices.csv": "1,2\n",
        },
    )
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "refs/invoices.csv", "9,9\n")
    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert receipt["verdict"] == "incomplete"
    assert receipt["protected_paths"]["invalid"] == 1
    assert receipt["protected_paths"]["complete"] is False

    # Symlink manifest committed at base fails closed.
    sym_root = repo(
        tmp_path / "sym",
        {"pyproject.toml": settings, "real.txt": "data/a.json\n", "app.py": "a = 1\n"},
    )
    (sym_root / "ci").mkdir(parents=True, exist_ok=True)
    os.symlink("../real.txt", sym_root / "ci/protected.txt")
    _commit_all(sym_root, "add symlink manifest")
    git(sym_root, "switch", "-qc", "proposed")
    git(sym_root, "branch", "-f", "main", "HEAD")
    _write(sym_root, "app.py", "a = 2\n")
    sym_receipt = build_receipt(run(sym_root, base_ref="main", run_tests=False))
    assert sym_receipt["verdict"] == "incomplete"
    assert sym_receipt["protected_paths"]["complete"] is False

    # Oversized base config fails closed instead of silently falling back to defaults.
    big_root = repo(
        tmp_path / "big",
        {
            "pyproject.toml": PYPROJECT + "extra_protected_paths = ['data/a.json']\n",
            "app.py": "a = 1\n",
        },
    )
    git(big_root, "switch", "-qc", "proposed")
    git(big_root, "branch", "-f", "main", "HEAD")
    _write(big_root, "app.py", "a = 2\n")
    monkeypatch.setattr(done_base, "MAX_FILE_BYTES", 10)
    big_receipt = build_receipt(run(big_root, base_ref="main", run_tests=False))
    assert big_receipt["verdict"] == "incomplete"
    assert big_receipt["protected_paths"]["complete"] is False
    assert any("too large" in r for r in big_receipt["protected_paths"]["reasons"])

    # Oversized manifest file fails closed.
    monkeypatch.setattr(done_base, "MAX_FILE_BYTES", 2 * 1024 * 1024)
    monkeypatch.setattr(done_config, "MAX_PROTECTED_PATHS_FILE_BYTES", 10)
    manifest_big = repo(
        tmp_path / "bigmanifest",
        {
            "pyproject.toml": settings,
            "ci/protected.txt": "data/one.json\ndata/two.json\n",
            "app.py": "a = 1\n",
        },
    )
    git(manifest_big, "switch", "-qc", "proposed")
    git(manifest_big, "branch", "-f", "main", "HEAD")
    _write(manifest_big, "app.py", "a = 2\n")
    mb_receipt = build_receipt(run(manifest_big, base_ref="main", run_tests=False))
    assert mb_receipt["verdict"] == "incomplete"
    assert mb_receipt["protected_paths"]["complete"] is False
    assert any("too large" in r for r in mb_receipt["protected_paths"]["reasons"])


def test_glob_limit_fails_closed_and_keeps_exact_paths():
    globs = [f"dir_{i}/*.json" for i in range(MAX_PROTECTED_GLOBS + 5)]
    config = parse_done_config(
        PYPROJECT
        + "protected_paths = []\n"
        + f"extra_protected_paths = {json.dumps([*globs, 'exact/file.json'])}\n"
    )
    audit = config.protected_paths_state
    assert not audit.complete
    assert audit.effective_count == MAX_PROTECTED_GLOBS + 1
    assert audit.omitted_count == 5
    assert audit.requested_count == MAX_PROTECTED_GLOBS + 6
    assert config.match_protected_path("exact/file.json") == (
        "exact/file.json",
        "protected_paths",
    )


def test_tampering_plus_truncation_fails_gate_and_marks_risk_review_incomplete(
    tmp_path,
):
    settings = (
        PYPROJECT
        + "max_protected_paths = 7\n"
        + 'extra_protected_paths = ["data/a.json", "data/b.json"]\n'
        + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings, "data/a.json": "{}\n"})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "data/a.json", '{"tampered": true}\n')

    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "fail"
    gate = check(receipt, "gate_tampering")
    assert gate["status"] == "fail"
    rules = {f["rule"] for f in gate["findings"]}
    assert rules == {"SKY-A114", "SKY-ANALYSIS-INCOMPLETE"}

    _commit_all(root, "tamper protected file")
    review = analyze_change(str(root), "main")
    assert not review.complete
    assert "guardrail_config_changed" in review.classes_incomplete
    assert any(
        r.rule_id == "SKY-A114" and r.file == "data/a.json" for r in review.vetoes
    )


def test_indexed_matcher_matches_linear_semantics_and_priority():
    patterns = (
        ".skylos/",
        "data/*.json",
        "data/ledger.json",
        "golden/sub/",
        "golden/",
        "exact_dir",
        "refs/specific.csv",
        "refs/*.csv",
    )
    matcher = build_matcher(patterns)
    samples = [
        ".skylos/config.yaml",
        ".skylos/graph/notes.json",
        "data/ledger.json",
        "data/other.json",
        "data/nested/a.json",
        "golden/sub/file.txt",
        "golden/root.txt",
        "exact_dir",
        "exact_dir/child.txt",
        "exact_dir_other/child.txt",
        "refs/specific.csv",
        "refs/other.csv",
        "unrelated/file.py",
    ]
    for path in samples:
        skip = path == ".skylos/graph/notes.json"
        linear_patterns = (
            tuple(p for p in patterns if p != ".skylos/") if skip else patterns
        )
        assert matcher.match_pattern(
            path, skip_default_skylos_dir=skip
        ) == _protected_match(path, linear_patterns)


def test_receipt_validator_rejects_inconsistent_protected_paths(tmp_path):
    settings = PYPROJECT + '[tool.skylos.done.checks]\ntests_pass = "off"\n'
    root = repo(tmp_path, {"pyproject.toml": settings, "app.py": "a = 1\n"})
    git(root, "switch", "-qc", "proposed")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "app.py", "a = 2\n")
    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(receipt) == []

    forged_pass = copy.deepcopy(receipt)
    forged_pass["protected_paths"]["complete"] = False
    forged_pass["protected_paths"]["reasons"] = ["truncated"]
    assert (
        "protected_paths is incomplete while gate_tampering passed"
        in validate_receipt(forged_pass)
    )

    bad_counts = copy.deepcopy(receipt)
    bad_counts["protected_paths"]["requested"] += 1
    assert "protected_paths counts do not add up" in validate_receipt(bad_counts)

    missing_digest = copy.deepcopy(receipt)
    missing_digest["protected_paths"]["complete"] = False
    missing_digest["protected_paths"]["requested"] += 1
    missing_digest["protected_paths"]["omitted"] = 1
    missing_digest["protected_paths"]["omitted_paths"] = ["data/x.json"]
    missing_digest["protected_paths"]["reasons"] = ["truncated"]
    assert (
        "protected_paths omitted_digest does not match omitted count"
        in validate_receipt(missing_digest)
    )
