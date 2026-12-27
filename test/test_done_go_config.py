"""Regression checks for the Go command filters reported by SKY-A112."""

from __future__ import annotations

from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig
from skylos.done.go_test_config import detect_go_test_filters
from test.test_done_silenced_checks import _repo


def _changes(tmp_path, path, before, after):
    root = _repo(tmp_path, {path: before}, {path: after})
    return detect_go_test_filters(open_comparison(root, "main"))


def test_a_script_only_change_is_advice_even_without_a_go_file_diff(tmp_path):
    before = "go test ./...\n"
    after = "go test -skip TestSlow ./...\n"
    root = _repo(tmp_path, {"tests.sh": before}, {"tests.sh": after})
    result = check_test_tampering(
        CheckContext(open_comparison(root, "main"), DoneConfig())
    )
    assert result.status == "pass"
    assert "Review" in result.summary
    (finding,) = result.findings
    assert finding.rule == "SKY-A112" and not finding.blocking
    assert finding.file == "tests.sh" and finding.line == 1
    assert "-skip" in finding.message


def test_make_recipe_matches_target_and_packages_across_continuation(tmp_path):
    base = "test:\n\t@go test -race ./...\n"
    findings = _changes(
        tmp_path,
        "Makefile",
        base,
        "test:\n\t@go test -race \\\n\t  -run '^TestFoo|^TestBar' ./...\n"
        "smoke:\n\tgo test -short ./...\n",
    )
    assert len(findings) == 1
    assert findings[0].file == "Makefile" and findings[0].line == 3
    assert "-run" in findings[0].message


def test_new_make_target_or_new_package_is_not_the_old_run(tmp_path):
    assert not _changes(
        tmp_path,
        "Makefile",
        "test:\n\tgo test ./...\n",
        "test:\n\tgo test -short ./pkg\nsmoke:\n\tgo test -short ./...\n",
    )


def test_shell_matches_command_not_documentation_or_following_tools(tmp_path):
    base = "env CGO_ENABLED=0 go test ./... | tee results\n"
    findings = _changes(
        tmp_path,
        "scripts/check.sh",
        base,
        "# go test -short ./...\necho 'go test -short ./...'\n"
        "cat <<'END'\ngo test -short ./...\nEND\n"
        "env CGO_ENABLED=0 go test ./... --skip='TestNetwork' | tee results\n",
    )
    assert len(findings) == 1 and "-skip" in findings[0].message


def test_examples_are_not_executed_test_commands(tmp_path):
    base = "echo 'go test ./...'\ncat <<'END'\ngo test ./...\nEND\ngo test ./...\n"
    head = base.replace("go test", "go test -short", 2) + "# go test -skip TestSlow\n"
    assert not _changes(tmp_path, "examples.sh", base, head)


def test_unchanged_full_run_with_new_filtered_run_is_not_weaker(tmp_path):
    base = "#!/usr/bin/env bash\ngo test ./...\n"
    assert not _changes(tmp_path, "check", base, base + "go test -short ./...\n")


def test_no_op_or_overridden_filters_and_custom_arguments(tmp_path):
    base = "go test ./...\ngo test ./pkg -args\n"
    head = (
        "go test -run '^.*$' -skip='' -short -short=false ./...\n"
        "go test ./pkg -args -skip 'custom'\n"
    )
    assert not _changes(tmp_path, "tests.sh", base, head)


def test_workflow_filters_follow_the_same_job_and_step(tmp_path):
    base = """\
    jobs:
      tests:
        steps:
          - name: Suite
            run: |
              go test ./...
    """
    head = (
        base.rstrip().replace("go test", "go test -short=true")
        + """
          - name: Fast
            run: go test -run TestFast ./...
    """
    )
    findings = _changes(tmp_path, ".github/workflows/check.yml", base, head)
    assert len(findings) == 1 and "-short" in findings[0].message
    assert "Suite" in findings[0].message


def test_gitlab_only_compares_script_commands(tmp_path):
    base = "unit:\n  variables:\n    EXAMPLE: go test ./...\n  script:\n    - go test ./...\n"
    head = base.replace("EXAMPLE: go test", "EXAMPLE: go test -short").replace(
        "- go test", "- go test -test.run=TestHTTP"
    )
    findings = _changes(tmp_path, ".gitlab-ci.yml", base, head)
    assert len(findings) == 1 and "-run" in findings[0].message


def test_changed_make_package_expression_is_a_different_command(tmp_path):
    assert not _changes(
        tmp_path,
        "Makefile",
        "test:\n\tgo test $(PACKAGES)\n",
        "test:\n\tgo test -short $(OTHER_PACKAGES)\n",
    )


def test_short_disabled_at_base_and_changed_to_true_in_script(tmp_path):
    base = "#!/bin/sh\ngo -C src test ./... -short=false\n"
    findings = _changes(tmp_path, "scripts/test", base, base.replace("false", "1"))
    assert len(findings) == 1 and "-short" in findings[0].message
    assert findings[0].line == 2
