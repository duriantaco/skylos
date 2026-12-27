"""Regression guards for changes to Go test selection and package runners."""

from pathlib import Path

import pytest

from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext
from skylos.done.config import DoneConfig
from test.test_done_go_tests import _git, _tampering, _write

_PATH = "calc/area_test.go"
_TEST = 'package calc\nimport "testing"\nfunc TestArea(t *testing.T) { t.Log(42) }\n'
_MAIN = "func TestMain(m *testing.M) { m.Run() }\n"


def _base(root: Path, text: str) -> None:
    _git(root, "init", "-q", "-b", "main")
    _write(root, _PATH, text)
    _git(root, "add", _PATH)
    _git(root, "commit", "-qm", "base")


def _changes(root: Path):
    comparison = open_comparison(root, None)
    go = CheckContext(comparison, DoneConfig()).go_tests()
    return list(go.execution)


def test_existing_file_gets_a_constraint(tmp_path):
    _base(tmp_path, _TEST)
    _write(
        tmp_path,
        _PATH,
        "// Copyright\n//go:build (linux || darwin) && !race\n\n" + _TEST,
    )
    result = _tampering(tmp_path)
    assert result.status == "pass"
    (finding,) = result.findings
    assert finding.rule == "SKY-A112" and not finding.blocking
    assert (finding.file, finding.line) == (_PATH, 2)
    assert "//go:build" in finding.message


def test_only_active_constraints_on_existing_files_count(tmp_path):
    _base(tmp_path, _TEST)
    _write(
        tmp_path,
        _PATH,
        "/*\n//go:build ignore\n*/\n" + _TEST + "var value = `\n//go:build ignore\n`\n",
    )
    _write(
        tmp_path,
        "calc/extra_test.go",
        "//go:build integration\n\n" + _TEST.replace("TestArea", "TestVolume"),
    )
    assert _changes(tmp_path) == []


def test_legacy_tag_conversion_does_not_drop_tests(tmp_path):
    _base(tmp_path, "// +build linux darwin\n\n" + _TEST)
    _write(tmp_path, _PATH, "//go:build linux || darwin\n\n" + _TEST)
    assert _changes(tmp_path) == []


def test_a_tautology_does_not_restrict_the_build(tmp_path):
    _base(tmp_path, _TEST)
    _write(tmp_path, _PATH, "//go:build race || !race\n\n" + _TEST)
    assert _changes(tmp_path) == []


def test_testmain_stops_running_tests_even_when_the_parameter_changes_name(tmp_path):
    _base(tmp_path, _TEST + _MAIN)
    _write(
        tmp_path,
        _PATH,
        _TEST.replace('"testing"', 'tt "testing"').replace("testing.T", "tt.T")
        + 'func TestMain(suite *tt.M) { _ = suite; println("suite.Run()") }\n',
    )
    (finding,) = _changes(tmp_path)
    assert (finding.file, finding.line) == (_PATH, 4)
    assert "TestMain" in finding.message


def test_run_on_a_shadowing_parameter_is_not_the_test_runner(tmp_path):
    _base(tmp_path, _TEST + _MAIN)
    _write(
        tmp_path,
        _PATH,
        _TEST
        + "type task struct{}\nfunc (task) Run() {}\n"
        + "func TestMain(m *testing.M) { func(m task) { m.Run() }(task{}) }\n",
    )
    (finding,) = _changes(tmp_path)
    assert "TestMain" in finding.message


def test_an_unreachable_run_and_a_discarded_closure_do_not_start_tests(tmp_path):
    _base(tmp_path, _TEST + _MAIN)
    head = _MAIN.replace("m.Run()", "if false { m.Run() }; _ = func() { m.Run() }")
    _write(tmp_path, _PATH, _TEST + head)
    (finding,) = _changes(tmp_path)
    assert "TestMain" in finding.message


def test_new_testmain_can_disable_existing_tests_from_another_file(tmp_path):
    _base(tmp_path, _TEST)
    _write(
        tmp_path,
        "calc/main_test.go",
        'package calc\nimport . "testing"\nfunc TestMain(*M) {}\n',
    )
    (finding,) = _changes(tmp_path)
    assert (finding.file, finding.line) == ("calc/main_test.go", 3)


@pytest.mark.parametrize(
    "replacement",
    [
        "",
        "func TestMain(t *testing.T) { t.Log(42) }\n",
        "func TestMain(runner *testing.M) { runner.Run() }\n",
        "func TestMain(m *testing.M) { run := m.Run; run() }\n",
        "func TestMain(m *testing.M) { setup(m) }\nfunc setup(runner *testing.M) { runner.Run() }\n",
    ],
)
def test_testmain_removal_or_handoff_is_not_a_loss(tmp_path, replacement):
    _base(tmp_path, _TEST + _MAIN)
    _write(tmp_path, _PATH, _TEST + replacement)
    assert _changes(tmp_path) == []


def test_unchanged_disabled_runner_and_unreadable_changes_are_left_alone(tmp_path):
    base = _TEST + "func TestMain(_ *testing.M) {}\n"
    _base(tmp_path, base)
    _write(tmp_path, _PATH, "// edited\n" + base)
    assert _changes(tmp_path) == []
    _write(tmp_path, _PATH, "//go:build integration\n\n" + base + "func broken(\n")
    assert _changes(tmp_path) == []
