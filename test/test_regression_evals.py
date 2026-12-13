"""The regression evals notice a changed answer and ignore an unchanged one."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import finding_diff, go_deadcode_compare
from scripts import rewrite_check as rewrite_cli
from skylos.benchmarks import harmless_edits, rewrite_check, shape_matrix

ROOT = Path(__file__).resolve().parent.parent


def small_matrix(tmp_path, **changes):
    matrix = {
        "language": "python",
        "file": "{cell}.py",
        "extra_files": {},
        "program": "import os\nfrom flask import request\n\n\ndef view_{cell}():\n{body}\n",
        "indent": "    ",
        "use_prefix": "",
        "uses": {"run_shell": {"rules": ["SKY-D212"], "code": "os.system('ls ' + x)"}},
        "shapes": {
            "direct": {"report": True, "code": ["x = request.args['v']"]},
            "constant": {"report": False, "code": ["x = 'docs'"]},
        },
        "known_wrong": {"missed": [], "false_alarm": []},
        **changes,
    }
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(matrix), encoding="utf-8")
    return path


def test_matrix_accepts_right_answers(tmp_path):
    result = shape_matrix.run_matrix(small_matrix(tmp_path))
    assert (result.cells, result.unchanged) == (2, True)


def test_matrix_names_each_new_wrong_cell(tmp_path):
    path = small_matrix(
        tmp_path,
        shapes={
            "constant": {"report": True, "code": ["x = 'docs'"]},
            "direct": {"report": False, "code": ["x = request.args['v']"]},
        },
    )
    result = shape_matrix.run_matrix(path)
    assert result.new("missed") == ["run_shell/constant"]
    assert result.new("false_alarm") == ["run_shell/direct"]
    assert not result.unchanged

    shape_matrix.save_known_wrong(path, result)
    assert shape_matrix.run_matrix(path).unchanged


def test_matrix_reports_a_cell_that_is_right_again(tmp_path):
    path = small_matrix(
        tmp_path, known_wrong={"missed": ["run_shell/direct"], "false_alarm": []}
    )
    result = shape_matrix.run_matrix(path)
    assert result.fixed("missed") == ["run_shell/direct"]
    assert not result.unchanged


@pytest.mark.parametrize(
    "changes",
    [
        {"known_wrong": {"missed": ["run_shell/renamed"], "false_alarm": []}},
        {"shapes": {"direct": {"report": True, "code": ["x = request.args['v']"]}}},
        {"uses": {}},
        {"file": "same.py"},
    ],
)
def test_matrix_rejects_a_file_that_checks_nothing(tmp_path, changes):
    with pytest.raises(ValueError):
        shape_matrix.load_matrix(small_matrix(tmp_path, **changes))


@pytest.mark.parametrize("path", sorted(ROOT.glob("benchmarks/shape_matrix/*.json")))
def test_shipped_matrices_load(path):
    assert shape_matrix.load_matrix(path)["uses"]


PROGRAM = """import os


@staticmethod
def first(value):
    \"\"\"Say something.\"\"\"
    return str(value)


async def second():
    for item in range(3):
        print(item)
    return os.getcwd()
"""


def _run(source):
    scope = {}
    exec(compile(source, "edited.py", "exec"), scope)  # our own constant program
    return scope["first"].__func__(3)


@pytest.mark.parametrize("edit", harmless_edits.EDITS)
def test_edits_change_the_text_and_keep_the_behaviour(edit):
    edited = harmless_edits.EDITS[edit](PROGRAM, ".py")
    assert edited and edited != PROGRAM
    assert _run(edited) == "3"


@pytest.mark.parametrize("edit", harmless_edits.EDITS)
def test_edits_leave_other_files_alone(edit):
    assert harmless_edits.EDITS[edit]("a,b\n1,2\n", ".csv") is None


def test_edits_that_move_code_keep_suppressed_files_alone():
    source = PROGRAM.replace("print(item)", "print(item)  # skylos: ignore")
    for name, edit in harmless_edits.EDITS.items():
        edited = edit(source, ".py")
        assert edited is None or "# skylos: ignore" in edited, name


def fake_suite(tmp_path, monkeypatch, scan):
    (tmp_path / "benchmarks/security/cases/one").mkdir(parents=True)
    (tmp_path / "benchmarks/security/cases/one/app.py").write_text(PROGRAM)
    monkeypatch.setattr(rewrite_check, "_scan", scan)
    return rewrite_check.check_case(
        str(tmp_path), "security", {"id": "one", "path": "cases/one"}
    )


def test_rewrite_check_accepts_equal_findings(tmp_path, monkeypatch):
    assert fake_suite(tmp_path, monkeypatch, lambda *_: rewrite_check.Counter("a")) == []


def test_rewrite_check_names_the_edit_that_changes_a_result(tmp_path, monkeypatch):
    def scan(_suite, folder, _case):
        wrapped = "try:" in (folder / "app.py").read_text()
        return rewrite_check.Counter() if wrapped else rewrite_check.Counter(["found"])

    differences = fake_suite(tmp_path, monkeypatch, scan)
    assert [item.key for item in differences] == ["security/one/try_around_body"]
    assert "lost ['found']" in differences[0].detail


def test_rewrite_check_skips_a_case_that_cannot_be_scanned(tmp_path, monkeypatch):
    def scan(*_):
        raise RuntimeError("no parser")

    assert fake_suite(tmp_path, monkeypatch, scan) is None


@pytest.mark.parametrize("update", [False, True])
def test_rewrite_cli_rejects_skipped_cases(tmp_path, monkeypatch, update):
    known = tmp_path / "known.json"
    known.write_text("[]")
    monkeypatch.setattr(rewrite_cli, "KNOWN", known)
    monkeypatch.setattr(rewrite_cli, "load_cases", lambda *_: [{"id": "one"}])
    monkeypatch.setattr(rewrite_cli, "check_cases", lambda *_: ([], ["dead_code/one"]))
    monkeypatch.setattr(sys, "argv", ["check"] + (["--update"] if update else []))
    assert rewrite_cli.main() == 2
    assert known.read_text() == "[]"


def test_rewrite_check_does_not_compare_an_incomplete_edit(tmp_path, monkeypatch):
    def scan(_suite, folder, _case):
        if "try:" in (folder / "app.py").read_text():
            raise RuntimeError("no parser")
        return rewrite_check.Counter()

    assert fake_suite(tmp_path, monkeypatch, scan) is None


def test_rewrite_check_does_not_pass_when_no_edits_apply(tmp_path, monkeypatch):
    monkeypatch.setattr(rewrite_check, "EDITS", {})
    assert fake_suite(tmp_path, monkeypatch, lambda *_: rewrite_check.Counter()) is None


def test_rewrite_check_exercises_cpp():
    source = "int main() { return 0; }\n"
    assert harmless_edits.move_lines_down(source, ".cpp").endswith("\n" + source)


def test_rewrite_scan_preserves_paths_under_the_case(tmp_path, monkeypatch):
    def scan(folder, _case):
        return {
            "analysis_summary": {"total_files": 2},
            "unused_functions": [
                {"file": str(folder / subdir / "app.py"), "name": "old"}
                for subdir in ("one", "two")
            ],
        }

    monkeypatch.setattr(rewrite_check.dead_code, "_scan_case", scan)
    assert rewrite_check._scan("dead_code", tmp_path, {}) == {
        ("unused_functions", "one/app.py", "old"): 1,
        ("unused_functions", "two/app.py", "old"): 1,
    }


@pytest.mark.parametrize(
    "status, report",
    [
        (2, {"analysis_summary": {"total_files": 1}}),
        (0, {}),
        (0, {"analysis_summary": {"total_files": 0}}),
        (0, {"analysis_summary": {"total_files": 1}, "analysis_errors": [{}]}),
    ],
)
def test_comparisons_reject_unusable_scans(tmp_path, monkeypatch, status, report):
    report["unused_functions"] = []
    run = subprocess.CompletedProcess([], status, json.dumps(report), "")
    monkeypatch.setattr(finding_diff.subprocess, "run", lambda *a, **kw: run)
    with pytest.raises(RuntimeError):
        finding_diff.scan(tmp_path, tmp_path, [], sys.executable, 1)
    with pytest.raises(SystemExit, match="Skylos"):
        go_deadcode_compare.reported(tmp_path)


def test_go_comparison_reads_complete_scans(tmp_path, monkeypatch):
    report = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"file": "app.go", "name": "old", "line": 3}],
    }
    run = subprocess.CompletedProcess([], 0, json.dumps(report), "")
    monkeypatch.setattr(go_deadcode_compare.subprocess, "run", lambda *a, **kw: run)
    assert go_deadcode_compare.reported(tmp_path) == {("app.go", 3): "old"}


def test_finding_diff_keeps_named_findings_on_the_same_line(tmp_path):
    rows = [
        {"name": name, "file": "a.py", "line": 1, "rule_id": "SKY-U002"}
        for name in ("os", "re")
    ]
    assert finding_diff.reported_findings({"unused_imports": rows}, tmp_path) == {
        ("SKY-U002", "a.py", 1, "os"),
        ("SKY-U002", "a.py", 1, "re"),
    }


def test_finding_diff_lists_what_changed(tmp_path, monkeypatch):
    (tmp_path / "app").mkdir()
    (tmp_path / "app/a.py").write_text("one()\ntwo()\n")
    (tmp_path / "app/.env").write_text("SECRET=1\n")
    copied = []

    def scan(checkout, target, *_):
        copied.append(sorted(path.name for path in Path(target).iterdir()))
        line = 1 if checkout.name == "old" else 2
        return {("SKY-D212", "a.py", line, "")}

    monkeypatch.setattr(finding_diff, "scan", scan)
    args = argparse.Namespace(
        before=Path("old"), after=Path("new"), flags=[], python="python", timeout=1
    )
    result = finding_diff.compare(tmp_path / "app", args)
    assert [row["code"] for row in result["disappeared"]] == ["one()"]
    assert [row["code"] for row in result["appeared"]] == ["two()"]
    assert copied == [["a.py"], ["a.py"]]


def test_finding_diff_reads_every_reported_group(tmp_path):
    report = {
        "danger": [{"rule_id": "SKY-D212", "file": "a.py", "line": 3}],
        "unused_functions": [{"name": "old", "file": "b.py", "line": 4}],
        "suppressed": [{"rule_id": "SKY-D215", "file": "a.py", "line": 9}],
    }
    assert finding_diff.reported_findings(report, str(tmp_path)) == {
        ("SKY-D212", "a.py", 3, ""),
        ("unused_functions", "b.py", 4, "old"),
    }
