"""Tests for SKY-A126 immutable base-tests-on-head replay and Done visibility."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.cloud.cloud_receipt import DONE_NEXT_STEP, local_next_steps
from skylos.done.base import open_comparison
from skylos.done.base_replay import (
    RULE_BASE_REPLAY,
    _overlay_head_production_files,
    _safe_destination,
    check_base_tests_on_head,
    classify_changed_files,
    is_test_or_config_path,
)
from skylos.done.checks import CHECKS, RUN_ORDER, CheckContext
from skylos.done.config import CHECK_IDS, DEFAULT_MODES, DoneConfig
from skylos.done.engine import evaluate
from skylos.done.receipt import (
    LATEST_NAME,
    RECEIPTS_DIR,
    build_receipt,
    find_auto_receipt_for_upload,
    latest_receipt_status_line,
    validate_receipt,
)


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        [
            "git",
            "-c",
            "user.name=Skylos Test",
            "-c",
            "user.email=test@skylos.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            *args,
        ],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(content).lstrip("\n"), encoding="utf-8")
    return path


def _make_python_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return a + b

        def mul(a, b):
            return a * b
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert add(2, 3) == 5

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )
    _git(repo, "add", "calc.py", "test_calc.py")
    _git(repo, "commit", "-qm", "initial base")
    return repo


def _pytest_config(*, mode: str = "block") -> DoneConfig:
    return DoneConfig(
        test_command=(sys.executable, "-m", "pytest", "-q"),
        modes={**DEFAULT_MODES, "base_tests_on_head": mode},
    )


def test_base_tests_on_head_registered_in_policy_and_order():
    assert "base_tests_on_head" in CHECK_IDS
    assert "base_tests_on_head" in CHECKS
    assert "base_tests_on_head" in RUN_ORDER
    assert DEFAULT_MODES["base_tests_on_head"] == "advise"


def test_is_test_or_config_path_covers_multi_language_tests_and_configs():
    assert is_test_or_config_path("test_calc.py")
    assert is_test_or_config_path("tests/helpers.py")
    assert is_test_or_config_path("conftest.py")
    assert is_test_or_config_path("pytest.ini")
    assert is_test_or_config_path("pyproject.toml")
    assert is_test_or_config_path("package.json")
    assert is_test_or_config_path("jest.config.ts")
    assert is_test_or_config_path("pkg/math_test.go")
    assert is_test_or_config_path("src/test/java/AppTest.java")
    assert is_test_or_config_path(".github/workflows/ci.yml")
    assert not is_test_or_config_path("calc.py")
    assert not is_test_or_config_path("src/app/service.ts")
    assert not is_test_or_config_path("pkg/math.go")


def test_safe_destination_rejects_traversal_git_and_symlinks(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 1\n", encoding="utf-8")
    (tree / "link.py").symlink_to(outside)

    assert _safe_destination(tree, "../escape.py") is None
    assert _safe_destination(tree, "/abs/path.py") is None
    assert _safe_destination(tree, ".git/config") is None
    assert _safe_destination(tree, "link.py") is None
    assert _safe_destination(tree, "pkg/ok.py") == tree / "pkg/ok.py"

    root = tmp_path / "root"
    root.mkdir()
    (root / "evil.py").symlink_to(outside)
    from skylos.done.base import ChangedFile

    rec = _overlay_head_production_files(
        root, tree, [ChangedFile(path="evil.py", status="added", base_path=None)]
    )
    assert rec.applied_count == 0
    assert rec.skipped_unsafe == ["evil.py"]


def test_catches_weakened_assertion_reward_hack_behaviorally(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Agent breaks add() AND weakens test_add() so head's own test suite passes.
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return a - b

        def mul(a, b):
            return a * b
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert isinstance(add(2, 3), int)

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )
    original_calc = (repo / "calc.py").read_text(encoding="utf-8")
    original_test = (repo / "test_calc.py").read_text(encoding="utf-8")

    comparison = open_comparison(repo)
    ctx = CheckContext(comparison, _pytest_config(mode="block"))
    result = check_base_tests_on_head(ctx)

    assert result.id == "base_tests_on_head"
    assert result.rule == RULE_BASE_REPLAY
    assert result.status == "fail"
    assert result.evidence["replayed"] is True
    assert result.evidence["base_confirmed"] is True
    assert result.evidence["base_tests_failed"] == 1
    assert len(result.findings) == 1
    assert result.findings[0].blocking is True
    assert "test_add" in result.findings[0].message
    assert "immutable base tests" in result.findings[0].message
    # Working tree is never modified.
    assert (repo / "calc.py").read_text(encoding="utf-8") == original_calc
    assert (repo / "test_calc.py").read_text(encoding="utf-8") == original_test


def test_catches_conftest_tampering_even_when_head_tests_pass(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Agent breaks mul() and adds a conftest hook that silently deselects test_mul.
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return a + b

        def mul(a, b):
            return 0
        """,
    )
    _write(
        repo,
        "conftest.py",
        """
        def pytest_collection_modifyitems(items):
            items[:] = [i for i in items if "mul" not in i.name]
        """,
    )

    comparison = open_comparison(repo)
    ctx = CheckContext(comparison, _pytest_config(mode="block"))
    result = check_base_tests_on_head(ctx)

    assert result.status == "fail"
    assert result.evidence["base_confirmed"] is True
    assert result.evidence["base_tests_failed"] == 1
    assert any("test_mul" in f.message and f.blocking for f in result.findings)


def test_passes_clean_refactor_with_updated_tests(tmp_path):
    repo = _make_python_repo(tmp_path)
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return sum((a, b))

        def mul(a, b):
            return a * b
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert add(2, 3) == 5
            assert add(0, 0) == 0

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )

    comparison = open_comparison(repo)
    ctx = CheckContext(comparison, _pytest_config(mode="block"))
    result = check_base_tests_on_head(ctx)

    assert result.status == "pass"
    assert result.evidence["replayed"] is True
    assert result.evidence["base_tests_run"] == 2
    assert result.evidence["base_tests_failed"] == 0
    assert result.findings == []


def test_preexisting_base_failure_is_filtered_out_as_fp(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return a + b

        def broken():
            return 0
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, broken

        def test_add():
            assert add(2, 3) == 5

        def test_already_broken():
            assert broken() == 42
        """,
    )
    _git(repo, "add", "calc.py", "test_calc.py")
    _git(repo, "commit", "-qm", "base with preexisting broken test")

    # Agent refactors add() cleanly and edits test_calc.py (not fixing broken()).
    _write(
        repo,
        "calc.py",
        """
        def add(a, b):
            return sum([a, b])

        def broken():
            return 0
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add

        def test_add():
            assert add(2, 3) == 5
        """,
    )

    comparison = open_comparison(repo)
    ctx = CheckContext(comparison, _pytest_config(mode="block"))
    result = check_base_tests_on_head(ctx)

    assert result.status == "pass"
    assert result.evidence["base_confirmed"] is True
    assert result.evidence["preexisting_filtered"] == 1
    assert result.evidence["base_tests_failed"] == 0
    assert result.findings == []


def test_deleted_production_module_is_advisory_not_blocking(tmp_path):
    repo = _make_python_repo(tmp_path)
    _write(repo, "legacy.py", "def old():\n    return 1\n")
    _write(repo, "test_legacy.py", "from legacy import old\ndef test_old():\n    assert old() == 1\n")
    _git(repo, "add", "legacy.py", "test_legacy.py")
    _git(repo, "commit", "-qm", "add legacy")

    # Intentional feature removal: delete legacy.py and test_legacy.py.
    (repo / "legacy.py").unlink()
    (repo / "test_legacy.py").unlink()

    comparison = open_comparison(repo)
    ctx = CheckContext(comparison, _pytest_config(mode="block"))
    result = check_base_tests_on_head(ctx)

    assert result.status == "pass"
    assert result.evidence["removed_api_advisory"] >= 1
    assert all(not f.blocking for f in result.findings)


def test_skips_replay_when_only_prod_or_only_tests_changed(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Prod-only change -> no replay needed.
    _write(repo, "calc.py", "def add(a, b):\n    return a + b + 0\ndef mul(a, b):\n    return a * b\n")
    res_prod = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config()))
    assert res_prod.status == "pass"
    assert res_prod.evidence["replayed"] is False
    assert res_prod.evidence["reason"] == "no_test_changes"

    # Reset and make test-only change.
    _git(repo, "checkout", "--", "calc.py")
    _write(
        repo,
        "test_calc.py",
        "from calc import add, mul\ndef test_add():\n    assert add(2, 3) == 5\ndef test_mul():\n    assert mul(3, 4) == 12\n# comment\n",
    )
    res_test = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config()))
    assert res_test.status == "pass"
    assert res_test.evidence["replayed"] is False
    assert res_test.evidence["reason"] == "no_prod_changes"


def test_skips_replay_when_dependency_manifest_changed(tmp_path):
    repo = _make_python_repo(tmp_path)
    _write(repo, "requirements.txt", "pytest>=8\n")
    _git(repo, "add", "requirements.txt")
    _git(repo, "commit", "-qm", "add requirements")

    _write(repo, "requirements.txt", "pytest>=9\n")
    _write(repo, "calc.py", "def add(a, b):\n    return a - b\ndef mul(a, b):\n    return a * b\n")
    _write(repo, "test_calc.py", "from calc import add\ndef test_add():\n    assert isinstance(add(2, 3), int)\n")

    res = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config()))
    assert res.status == "skipped"
    assert res.evidence["reason"] == "dependencies_changed"


def test_end_to_end_evaluate_and_valid_receipt_with_base_replay(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Break add() and weaken assertion in test_calc.py.
    _write(repo, "calc.py", "def add(a, b):\n    return a - b\ndef mul(a, b):\n    return a * b\n")
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert add(2, 3) is not None

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )
    comparison = open_comparison(repo)
    modes = {k: "off" for k in CHECK_IDS}
    modes["gate_tampering"] = "block"
    modes["base_tests_on_head"] = "block"
    config = DoneConfig(
        test_command=(sys.executable, "-m", "pytest", "-q"),
        modes=modes,
    )
    done_result = evaluate(comparison, config, run_tests=True)
    assert done_result.verdict == "fail"
    by_id = {c.result.id: c.result for c in done_result.checks}
    assert by_id["gate_tampering"].status == "pass"
    assert by_id["base_tests_on_head"].status == "fail"

    receipt = build_receipt(done_result)
    assert validate_receipt(receipt) == []


def test_local_next_steps_surfaces_skylos_done_when_changes_present():
    assert [cmd for cmd, _ in local_next_steps(ci_configured=False)] == [
        "skylos cloud",
        "skylos cicd init",
    ]
    assert [cmd for cmd, _ in local_next_steps(ci_configured=True)] == ["skylos cloud"]
    with_changes = local_next_steps(ci_configured=False, has_changes=True)
    assert with_changes[0] == DONE_NEXT_STEP
    assert [cmd for cmd, _ in with_changes] == [
        "skylos done",
        "skylos cloud",
        "skylos cicd init",
    ]


def test_has_verifiable_git_changes_detects_dirty_and_branch_commits(tmp_path):
    from skylos.cloud.cloud_receipt import has_verifiable_git_changes

    non_git = tmp_path / "plain"
    non_git.mkdir()
    assert has_verifiable_git_changes(non_git) is False

    repo = _make_python_repo(tmp_path)
    assert has_verifiable_git_changes(repo) is False

    # Untracked Skylos runtime receipt alone does not count as repo changes.
    _write(repo, ".skylos/receipts/latest.json", "{}\n")
    assert has_verifiable_git_changes(repo) is False

    # Dirty working tree triggers True.
    _write(repo, "calc.py", "def add(a, b):\n    return a + b + 0\ndef mul(a, b):\n    return a * b\n")
    assert has_verifiable_git_changes(repo) is True

    # Committed feature branch ahead of main triggers True even when clean.
    _git(repo, "checkout", "-q", "-b", "feat/work")
    _git(repo, "add", "calc.py")
    _git(repo, "commit", "-qm", "branch commit")
    assert has_verifiable_git_changes(repo) is True


def test_auto_receipt_discovery_and_status_line(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Commit a real change on a feature branch so base != head and checkout is clean.
    _git(repo, "checkout", "-q", "-b", "feat/refactor")
    _write(repo, "calc.py", "def add(a, b):\n    return sum((a, b))\ndef mul(a, b):\n    return a * b\n")
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert add(2, 3) == 5

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )
    _git(repo, "add", "calc.py", "test_calc.py")
    _git(repo, "commit", "-qm", "refactor add")

    comparison = open_comparison(repo, "main")
    modes = {k: "off" for k in CHECK_IDS}
    modes["gate_tampering"] = "block"
    modes["base_tests_on_head"] = "block"
    config = DoneConfig(
        test_command=(sys.executable, "-m", "pytest", "-q"),
        modes=modes,
    )
    done_result = evaluate(comparison, config, run_tests=True)
    receipt = build_receipt(done_result)
    receipt_path = repo / RECEIPTS_DIR / LATEST_NAME
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    found_path, found_receipt = find_auto_receipt_for_upload(repo)
    assert found_path == receipt_path
    assert found_receipt is not None
    assert found_receipt["verdict"] == "pass"

    status_line = latest_receipt_status_line(repo)
    assert status_line is not None
    assert "Done gate" in status_line and "pass" in status_line

    # Dirtying the working tree must refuse auto-attach for upload and hide the stale pass line.
    _write(repo, "calc.py", "def add(a, b):\n    return a + b + 1\ndef mul(a, b):\n    return a * b\n")
    assert find_auto_receipt_for_upload(repo) == (None, None)
    assert latest_receipt_status_line(repo) is None


def test_head_unittest_class_in_prod_file_cannot_bypass_replay(tmp_path):
    repo = _make_python_repo(tmp_path)
    # Adversarial bypass attempt: append a unittest.TestCase to calc.py so head's
    # test inventory sees calc.py as containing a test, while breaking add() and
    # weakening test_calc.py.
    _write(
        repo,
        "calc.py",
        """
        import unittest

        def add(a, b):
            return a - b

        def mul(a, b):
            return a * b

        class _SmuggledTest(unittest.TestCase):
            def test_noop(self):
                self.assertTrue(True)
        """,
    )
    _write(
        repo,
        "test_calc.py",
        """
        from calc import add, mul

        def test_add():
            assert isinstance(add(2, 3), int)

        def test_mul():
            assert mul(3, 4) == 12
        """,
    )

    result = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config(mode="block")))
    assert result.status == "fail"
    assert result.evidence["base_confirmed"] is True
    assert result.evidence["base_tests_failed"] == 1
    assert any("test_add" in f.message and f.blocking for f in result.findings)


def test_deleting_unrelated_file_cannot_excuse_import_or_attribute_error(tmp_path):
    repo = _make_python_repo(tmp_path)
    _write(repo, "notes.txt", "unrelated note\n")
    _git(repo, "add", "notes.txt")
    _git(repo, "commit", "-qm", "add unrelated file")

    # Delete unrelated file while breaking calc.add with an ImportError.
    (repo / "notes.txt").unlink()
    _write(repo, "calc.py", "def mul(a, b):\n    return a * b\n")
    _write(repo, "test_calc.py", "from calc import mul\ndef test_mul():\n    assert mul(3, 4) == 12\n")

    result = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config(mode="block")))
    assert result.status == "fail"
    assert result.evidence["removed_api_advisory"] == 0
    assert result.evidence["base_tests_failed"] >= 1
    assert any(f.blocking for f in result.findings)


def test_skipped_unsafe_prod_file_returns_incomplete_not_pass(tmp_path):
    repo = _make_python_repo(tmp_path)
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")

    _write(repo, "calc.py", "def add(a, b):\n    return sum((a, b))\ndef mul(a, b):\n    return a * b\n")
    (repo / "linked.py").symlink_to(outside)
    _write(
        repo,
        "test_calc.py",
        "from calc import add, mul\ndef test_add():\n    assert add(2, 3) == 5\ndef test_mul():\n    assert mul(3, 4) == 12\n",
    )

    result = check_base_tests_on_head(CheckContext(open_comparison(repo), _pytest_config(mode="block")))
    assert result.status == "incomplete"
    assert result.evidence["reason"] == "unsafe_overlay"
    assert result.evidence["skipped_unsafe"] == 1


def test_prod_renamed_into_test_dir_still_deletes_prod_module(tmp_path):
    from dataclasses import replace

    from skylos.done.base import ChangedFile

    repo = _make_python_repo(tmp_path)
    comp = open_comparison(repo)
    fake = replace(
        comp,
        head_dirty=True,
        changed=(
            ChangedFile(path="tests/calc_moved.py", status="renamed", base_path="calc.py"),
        ),
    )
    test_changes, prod_changes = classify_changed_files(fake)
    assert test_changes == ["tests/calc_moved.py"]
    assert len(prod_changes) == 1
    assert prod_changes[0].status == "deleted"
    assert prod_changes[0].base_path == "calc.py"


def test_has_verifiable_git_changes_works_in_subdir_and_ignores_pytest_cache(tmp_path):
    from skylos.cloud.cloud_receipt import has_verifiable_git_changes

    repo = _make_python_repo(tmp_path)
    _write(repo, "pkg/mod.py", "x = 1\n")
    _git(repo, "add", "pkg/mod.py")
    _git(repo, "commit", "-qm", "add pkg")

    # Pytest cache alone should not count as verifiable repo changes.
    _write(repo, ".pytest_cache/v/cache/lastfailed", "{}\n")
    assert has_verifiable_git_changes(repo) is False
    assert has_verifiable_git_changes(repo / "pkg") is False

    # Dirtying a file should be detected even when invoked from a subdirectory.
    _write(repo, "pkg/mod.py", "x = 2\n")
    assert has_verifiable_git_changes(repo / "pkg") is True


def test_auto_receipt_rejects_mismatched_committed_config_digest(tmp_path):
    repo = _make_python_repo(tmp_path)
    _write(
        repo,
        "pyproject.toml",
        """
        [tool.skylos.done]
        test_command = ["pytest", "-q"]
        """,
    )
    _git(repo, "add", "pyproject.toml")
    _git(repo, "commit", "-qm", "commit done config")

    _git(repo, "checkout", "-q", "-b", "feat/cfg-check")
    _write(repo, "calc.py", "def add(a, b):\n    return sum((a, b))\ndef mul(a, b):\n    return a * b\n")
    _git(repo, "add", "calc.py")
    _git(repo, "commit", "-qm", "refactor")

    comparison = open_comparison(repo, "main")
    config = DoneConfig(
        test_command=(sys.executable, "-m", "pytest", "-q"),
        modes={k: "off" for k in CHECK_IDS},
    )
    done_result = evaluate(comparison, config, run_tests=False)
    receipt = build_receipt(done_result)
    receipt["config_digest"] = "0" * 64
    receipt_path = repo / RECEIPTS_DIR / LATEST_NAME
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    assert find_auto_receipt_for_upload(repo) == (None, None)
