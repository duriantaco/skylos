from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from skylos.core.gate_outcome import evaluate_gate
from skylos.coverage.evaluate import evaluate_test_coverage


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _ranges(file: str, start: int, end: int | None = None) -> list[dict]:
    return [{"file": file, "start": start, "end": end if end is not None else start}]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.email", "fixture@example.com")
    _git(tmp_path, "config", "user.name", "Coverage Fixture")
    _write(tmp_path, "existing.py", "result = 42\n")
    _git(tmp_path, "add", "existing.py")
    _git(tmp_path, "commit", "-m", "base")
    _write(tmp_path, "coverage.info", "SF:existing.py\nDA:1,1\nend_of_record\n")
    return tmp_path


def test_missing_changed_source_is_incomplete_before_small_diff_floor(repo: Path):
    _write(repo, "new.py", "result = 1\n")

    report = evaluate_test_coverage(
        ["coverage.info"], repo, diff_base="main", min_new_coverage=80
    )

    assert report["status"] == "incomplete"
    assert report["new_code"]["untracked_changed_files"] == ["new.py"]
    assert "omit changed source files: new.py" in report["errors"][0]
    assert evaluate_gate({"test_coverage": report}, {}).exit_code() == 2


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("notes.md", "# Release notes\n"),
        ("empty.py", "# A comment\n"),
        ("doc.py", '"""A multiline\ndocstring."""\n'),
        ("notes.go", "/* A multiline\nGo comment. */\n"),
        ("notes.js", "/* A multiline\nJS comment. */\n"),
        ("tests/test_new.py", "def test_result():\n    assert 1 == 1\n"),
        ("types.d.ts", "export interface T { key: string }\n"),
    ],
)
def test_non_executable_or_test_changes_can_lack_coverage(
    repo: Path, path: str, source: str
):
    _write(repo, path, source)

    report = evaluate_test_coverage(
        ["coverage.info"], repo, diff_base="main", min_new_coverage=100, min_new_lines=0
    )

    assert report["status"] == "pass"
    assert report["new_code"]["untracked_changed_files"] == []


def test_code_on_last_comment_line_needs_coverage(repo: Path):
    _write(repo, "new.js", "/* line 1\n*/ export const added = 1;\n")

    report = evaluate_test_coverage(
        ["coverage.info"], repo, diff_base="main", min_new_coverage=80
    )

    assert report["status"] == "incomplete"
    assert report["new_code"]["untracked_changed_files"] == ["new.js"]


def test_deletions_and_coverage_exclusions_do_not_need_coverage(repo: Path):
    _write(repo, "old.py", "result = 3\n")
    _git(repo, "add", "old.py")
    _git(repo, "commit", "-m", "track old source")
    (repo / "old.py").unlink()
    _write(repo, "generated/schema.py", "result = 5\n")

    report = evaluate_test_coverage(
        ["coverage.info"],
        repo,
        diff_base="main",
        min_new_coverage=80,
        exclude=["generated/**"],
    )

    assert report["status"] == "pass"
    assert report["new_code"]["untracked_changed_files"] == []


@pytest.mark.parametrize("diff_base", [None, "missing-ref"])
def test_new_code_gate_requires_available_comparison_base(repo: Path, diff_base):
    report = evaluate_test_coverage(
        ["coverage.info"], repo, diff_base=diff_base, min_new_coverage=90
    )

    assert report["status"] == "incomplete"
    assert "base" in report["errors"][0]
    assert evaluate_gate({"test_coverage": report}, {}).exit_code() == 2


def test_changed_file_keeps_leading_dot(repo: Path):
    _write(repo, ".github/tool.py", "result = 3\n")
    coverage = _write(
        repo, "coverage.info", "SF:.github/tool.py\nDA:1,0\nend_of_record\n"
    )

    report = evaluate_test_coverage(
        [coverage], repo, diff_base="main", min_new_lines=0, min_new_coverage=90
    )

    assert report["status"] == "fail"
    assert report["new_code"]["uncovered_files"][0]["file"] == ".github/tool.py"


def test_overall_gate_requires_in_scope_evidence(repo: Path):
    _write(repo, "service/core.py", "result = 1\n")

    report = evaluate_test_coverage(
        ["coverage.info"], repo, scan_paths=(repo / "service",), min_coverage=80
    )

    assert report["status"] == "incomplete"
    assert report["overall"]["total"] == 0
    assert "no executable lines in the scan scope" in report["errors"][0]


def test_overall_gate_respects_coverage_exclude_for_all_evidence(repo: Path):
    report = evaluate_test_coverage(
        ["coverage.info"], repo, exclude=["existing.py"], min_coverage=80
    )

    assert report["status"] == "pass"
    assert report["excluded_files_count"] == 1


def test_coverage_gates_compare_unrounded_ratios(repo: Path):
    total = 22_000
    _write(repo, "existing.py", "result = 42\n" * total)
    records = "".join(f"DA:{line},1\n" for line in range(1, total))
    report_file = _write(
        repo, "coverage.info", f"SF:existing.py\n{records}DA:{total},0\nend_of_record\n"
    )

    report = evaluate_test_coverage(
        [report_file],
        repo,
        diff_base="main",
        changed_ranges=_ranges("existing.py", 1, total),
        refactor_aware=False,
        min_coverage=100,
        min_new_coverage=100,
    )

    assert report["overall"]["percent"] == 100.0
    assert report["new_code"]["percent"] == 100.0
    assert report["status"] == "fail"
    assert report["gate_failures"].keys() == {"overall", "new_code"}
    assert all("99.995" in message for message in report["gate_reasons"])


def test_coverage_gates_pass_at_exact_decimal_threshold(repo: Path):
    _write(repo, "existing.py", "result = 42\n" * 100)
    records = "".join(f"DA:{line},{int(line <= 58)}\n" for line in range(1, 101))
    report_file = _write(
        repo, "coverage.info", f"SF:existing.py\n{records}end_of_record\n"
    )

    report = evaluate_test_coverage(
        [report_file],
        repo,
        diff_base="main",
        changed_ranges=_ranges("existing.py", 1, 100),
        refactor_aware=False,
        min_coverage=58,
        min_new_coverage=58,
    )

    assert report["status"] == "pass"
    assert report["overall"]["percent"] == report["new_code"]["percent"] == 58.0


def test_gate_reasons_show_only_relevant_uncovered_files(repo: Path):
    _write(repo, "new.py", "result = 1\n")
    _write(repo, "more.py", "result = 3\nresult = 4\n")
    report_file = _write(
        repo,
        "coverage.info",
        "SF:existing.py\nDA:1,0\nend_of_record\n"
        "SF:more.py\nDA:1,0\nDA:2,0\nend_of_record\n"
        "SF:new.py\nDA:1,0\nend_of_record\n",
    )

    report = evaluate_test_coverage(
        [report_file],
        repo,
        diff_base="main",
        changed_ranges=_ranges("new.py", 1),
        min_coverage=80,
        min_new_coverage=80,
        min_new_lines=0,
    )

    outcome = evaluate_gate({"test_coverage": report}, {})
    assert outcome.exit_code() == 1
    overall, new_code = outcome.reasons
    assert overall.details == (
        "more.py: uncovered lines 1, 2",
        "existing.py: uncovered lines 1",
        "new.py: uncovered lines 1",
    )
    assert new_code.details == ("new.py: uncovered lines 1",)
