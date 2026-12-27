"""Static regression checks for Testify suite comparisons."""

from types import SimpleNamespace

from skylos.done.base import ChangedFile
from skylos.done.go_suites import go_suite_changes
from test.test_done_go_tests import _git, _tampering, _write

_RUNNER = """package cart

import (
    "testing"
    ts "github.com/stretchr/testify/suite"
)

type Prices struct{ ts.Suite }
type Other struct{ ts.Suite }

func TestCart(t *testing.T) {
    unit := new(Prices)
    ts.Run(t, unit)
}
"""
_CASES = """package cart

func (s *Prices) TestTotal() { s.Equal(5, 2+3) }
func (s *Prices) Testlower() { s.Equal(2, 3-1) }
func (s *Other) TestTotal() { s.Equal(7, 2+5) }
"""
_BASE = {"run_test.go": _RUNNER, "cases_test.go": _CASES}


def _compare(before, after):
    changes = []
    paths = before.keys() | after.keys()
    for path in sorted(paths):
        if path not in before:
            changes.append(ChangedFile(path, "added", None))
        elif path not in after:
            changes.append(ChangedFile(path, "deleted", path))
        elif before[path] != after[path]:
            changes.append(ChangedFile(path, "modified", path))
    comparison = SimpleNamespace(
        changed=changes, base_text=before.get, head_text=after.get
    )
    return go_suite_changes(comparison, frozenset(paths)).changes


def test_only_the_method_file_changes_in_a_registered_suite(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    for path, text in _BASE.items():
        _write(tmp_path, path, text)
    _git(tmp_path, "add", *_BASE)
    _git(tmp_path, "commit", "-qm", "base")
    head = _CASES.replace("s.Equal(5", "s.T().SkipNow(); s.Equal(5")
    head = head.replace("Testlower()", "helper()")
    _write(tmp_path, "cases_test.go", head)
    result = _tampering(tmp_path)
    assert result.status == "pass"
    assert {(f.rule, f.file, f.blocking) for f in result.findings} == {
        ("SKY-A110", "cases_test.go", False),
        ("SKY-A111", "cases_test.go", False),
    }
    assert len(result.findings) == 2


def test_only_methods_on_the_registered_suite_are_compared_across_files():
    cases = _CASES.replace("Testlower()", "Testlower(x int)").replace(
        "TestTotal() { s.Equal(7", "TestTotal() { s.T().SkipNow(); s.Equal(7"
    )
    (change,) = _compare(_BASE, {**_BASE, "cases_test.go": cases})
    assert (change.file, change.line, change.skipped) == ("cases_test.go", 4, False)
    assert "Prices.Testlower" in change.message
    assert not _compare({**_BASE, "cases_test.go": cases}, _BASE)


def test_losing_the_last_registration_gives_one_advice_for_the_suite():
    source = _RUNNER.replace("unit := new(Prices)", "unit := new(Other)")
    (change,) = _compare(_BASE, {**_BASE, "run_test.go": source})
    assert change.file == "run_test.go" and change.line == 13
    assert "Prices" in change.message and "suite.Run" in change.message
    assert not change.skipped
    other = _RUNNER + "func TestAgain(t *testing.T) { ts.Run(t, &Prices{}) }\n"
    assert not _compare({**_BASE, "run_test.go": other}, _BASE)


def test_skip_comparison_follows_the_testing_receiver_and_its_alias():
    cases = _CASES.replace("package cart", 'package cart\nimport "testing"')
    cases = cases.replace(
        "s.Equal(5", 'if testing.Short() { s.T().Skip("slow") }; s.Equal(5'
    )
    cases = cases.replace("s.Equal(2", "t := s.T(); t.SkipNow(); s.Equal(2")
    head = {**_BASE, "cases_test.go": cases}
    changes = _compare(_BASE, head)
    assert [(c.skipped, c.line) for c in changes] == [(True, 4), (True, 5)]
    assert (
        "Prices.TestTotal" in changes[0].message and "conditional" in changes[0].message
    )
    assert "Prices.Testlower" in changes[1].message
    renamed = cases.replace("s *Prices", "p *Prices").replace("s.T()", "p.T()")
    renamed = renamed.replace("s.Equal(5", "p.Equal(5").replace(
        "s.Equal(2", "p.Equal(2"
    )
    assert not _compare(head, {**head, "cases_test.go": renamed})


def test_moved_files_and_renamed_methods_or_suites_are_still_registered():
    runner = _RUNNER.replace("unit := new(Prices)", "var unit Prices").replace(
        "ts.Run(t, unit)", "ts.Run(t, &unit)"
    )
    cases = _CASES.replace("Testlower", "TestSubtract")
    moved = {"entry_test.go": runner, "methods_test.go": cases}
    assert not _compare(_BASE, moved)
    renamed = {
        path: source.replace("Prices", "Totals") for path, source in moved.items()
    }
    assert not _compare(moved, renamed)


def test_other_imports_shadowed_run_and_dynamic_suites_do_not_prove_a_loss():
    other = _RUNNER.replace(
        "github.com/stretchr/testify/suite", "example.org/internal/suite"
    )
    shadowed = (
        _RUNNER.replace("ts.Run", "ts := helper{}; ts.Run")
        + """
type helper struct{}
func (helper) Run(t *testing.T, p *Prices) { t.Helper() }
"""
    )
    for source in (other, shadowed):
        assert not _compare({**_BASE, "run_test.go": source}, {"run_test.go": source})
    dynamic = (
        _RUNNER.replace("new(Prices)", "makeSuite()")
        + """
func makeSuite() ts.TestingSuite { return &Prices{} }
"""
    )
    assert not _compare(_BASE, {**_BASE, "run_test.go": dynamic})


def test_shadowed_receivers_and_skips_in_callbacks_do_not_skip_the_suite_method():
    cases = (
        _CASES.replace(
            "s.Equal(5",
            """{
        s := otherTest{}
        s.T().SkipNow()
    }
    s.Run("nested", func() { s.T().SkipNow() })
    s.Equal(5""",
        )
        + """
type otherTest struct{}
type marker struct{}
func (otherTest) T() marker { return marker{} }
func (marker) SkipNow() {}
"""
    )
    assert not _compare(_BASE, {**_BASE, "cases_test.go": cases})


def test_lost_method_is_distinct_from_the_same_name_in_another_package():
    cases = _CASES.replace("func (s *Prices) TestTotal() { s.Equal(5, 2+3) }", "")
    extra = {
        "elsewhere/run_test.go": _RUNNER,
        "elsewhere/cases_test.go": _CASES,
    }
    before = {**_BASE, **extra}
    (change,) = _compare(before, {**before, "cases_test.go": cases})
    assert not change.skipped and "Prices.TestTotal" in change.message
    assert (change.file, change.line) == ("cases_test.go", 3)


def test_skip_after_reassigning_the_testing_handle_is_not_attributed_to_the_suite():
    cases = _CASES.replace("package cart", 'package cart\nimport "testing"').replace(
        "s.Equal(5",
        """current := s.T()
    current.Log("before")
    current = new(testing.T)
    current.SkipNow()
    s.Equal(5""",
    )
    assert not _compare(_BASE, {**_BASE, "cases_test.go": cases})


def test_a_whole_suite_move_or_package_rename_keeps_the_registration():
    moved = {"checkout/" + path: text for path, text in _BASE.items()}
    renamed = {
        path: text.replace("package cart", "package checkout")
        for path, text in _BASE.items()
    }
    assert not _compare(_BASE, moved)
    assert not _compare(_BASE, renamed)


def test_a_constraint_can_hide_only_the_registered_methods(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    for path, text in _BASE.items():
        _write(tmp_path, path, text)
    _git(tmp_path, "add", *_BASE)
    _git(tmp_path, "commit", "-qm", "base")
    _write(tmp_path, "cases_test.go", "//go:build integration\n\n" + _CASES)
    (advice,) = _tampering(tmp_path).findings
    assert advice.rule == "SKY-A112" and not advice.blocking
    assert advice.file == "cases_test.go" and advice.line == 1
