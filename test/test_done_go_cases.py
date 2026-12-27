"""skylos done: subtests and table rows that disappear inside a Go test."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig
from skylos.done.go_cases import compare_go_cases
from skylos.done.go_inventory import collect_go_tests

_HEADER = """\
package text

import (
    "strings"
    "testing"
)

"""
_SUBTESTS = (
    _HEADER
    + """\
func Trim(s string) string { return strings.TrimSpace(s) }

func TestTrim(t *testing.T) {
    t.Run("spaces", func(t *testing.T) {
        if Trim(" a ") != "a" { t.Error("spaces") }
    })
    t.Run("tabs", func(t *testing.T) {
        if Trim("\\ta") != "a" { t.Error("tabs") }
    })
    t.Run("nothing to trim", func(t *testing.T) {
        if Trim("a") != "a" { t.Error("plain") }
    })
}
"""
)
_TABS = _SUBTESTS[
    _SUBTESTS.index('    t.Run("tabs"') : _SUBTESTS.index('    t.Run("nothing')
]
_ROWS = """\
        {name: "one word", in: "tea", want: 1},
        {name: "two words", in: "tea pot", want: 2},
        {name: "empty", in: "", want: 0},
"""
_EMPTY = '        {name: "empty", in: "", want: 0},\n'
_COUNT = _HEADER + "func Count(s string) int { return len(strings.Fields(s)) }\n\n"
_ROW_TYPE = "type row struct { name, in string; want int }\n\n"

_TABLE = (
    _COUNT
    + """\
func TestCount(t *testing.T) {
    tests := []struct {
        name, in string
        want     int
    }{
"""
    + _ROWS
    + """\
    }
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            if got := Count(tt.in); got != tt.want {
                t.Errorf("Count(%q) = %d", tt.in, got)
            }
        })
    }
}
"""
)


def _compare(base: str, head: str):
    before, after = (
        collect_go_tests("text/text_test.go", source) for source in (base, head)
    )
    assert before.clean and after.clean
    old = {test.name: test for test in before.tests}
    matched = [(old[test.name], test) for test in after.tests if test.name in old]
    assert matched
    return compare_go_cases(
        matched,
        [test for test in after.tests if test.name not in old],
    )


def _lost(base: str, head: str) -> list[tuple[str, int, tuple[str, ...]]]:
    return [(x.test.name, x.count, x.labels) for x in _compare(base, head).lost]


def _skipped(base: str, head: str) -> list[tuple[str, ...]]:
    return [x.subtest.name for x in _compare(base, head).skipped]


# ---------------------------------------------------------------------------
# lost cases
# ---------------------------------------------------------------------------


def test_a_deleted_subtest_is_a_lost_case():
    head = _SUBTESTS.replace(_TABS, "")
    assert _lost(_SUBTESTS, head) == [("TestTrim", 1, ('"tabs"',))]


def test_a_shared_body_does_not_change_which_subtest_was_removed():
    copy = _TABS.replace('Run("tabs"', 'Run("copy"')
    base = _SUBTESTS.replace(_TABS, _TABS + copy)
    head = _SUBTESTS.replace(_TABS, copy)
    assert _lost(base, head) == [("TestTrim", 1, ('"tabs"',))]


def test_a_subtest_that_holds_others_is_listed_once():
    nested = _SUBTESTS.replace(
        _TABS,
        """\
    t.Run("tabs", func(t *testing.T) {
        t.Run("before", func(t *testing.T) {
            if Trim("\\ta") != "a" { t.Error("before") }
        })
        t.Run("after", func(t *testing.T) {
            if Trim("a\\t") != "a" { t.Error("after") }
        })
    })
""",
    )
    head = _SUBTESTS.replace(_TABS, "")
    assert _lost(nested, head) == [("TestTrim", 1, ('"tabs"',))]


@pytest.mark.parametrize(
    "base",
    [
        _TABLE,
        # a table of the package
        _TABLE.replace(
            _TABLE[_TABLE.index("func Test") : _TABLE.index("    for _")],
            _ROW_TYPE
            + "var tests = []row{\n"
            + _ROWS
            + "}\n\nfunc TestCount(t *testing.T) {\n",
        ),
        # written in the loop, without subtests
        _COUNT
        + _ROW_TYPE
        + """\
func check(t *testing.T, got, want int) {
    t.Helper()
    if got != want { t.Errorf("got %d, want %d", got, want) }
}

"""
        + "func TestCount(t *testing.T) {\n    for _, tt := range []row{\n"
        + _ROWS
        + "    } {\n        check(t, Count(tt.in), tt.want)\n    }\n}\n",
    ],
)
def test_a_deleted_or_commented_out_row_is_a_lost_case(base):
    assert _lost(base, base.replace(_EMPTY, "")) == [("TestCount", 1, ('"empty"',))]
    commented = base.replace(_EMPTY, "        // " + _EMPTY.lstrip())
    assert _lost(base, commented) == [("TestCount", 1, ('"empty"',))]


def test_a_row_without_a_string_is_shown_as_it_is_written():
    base = (
        _HEADER + "func TestPad(t *testing.T) {\n"
        "    for _, n := range []int{0, 1, 65536} {\n"
        '        if len(strings.Repeat(" ", n)) != n { t.Error(n) }\n    }\n}\n'
    )
    head = base.replace(", 65536}", " /*, 65536 */}")
    assert _lost(base, head) == [("TestPad", 1, ("65536",))]


def test_a_row_of_a_map_goes_by_its_key():
    base = (
        _COUNT + "func TestCount(t *testing.T) {\n"
        '    for name, n := range map[string]int{"tea": 1, "tea pot": 2} {\n'
        "        if Count(name) != n { t.Error(name) }\n    }\n}\n"
    )
    head = base.replace(', "tea pot": 2', "")
    assert _lost(base, head) == [("TestCount", 1, ('"tea pot"',))]


@pytest.mark.parametrize(
    "head",
    [
        _TABLE.replace('"empty"', '"nothing"'),
        _TABLE.replace('in: "", want: 0', 'in: " ", want: 0'),
        _TABLE.replace(_EMPTY, _EMPTY + '        {name: "tab", in: "\\t"},\n'),
        _TABLE.replace(_ROWS, "".join(reversed(_ROWS.splitlines(keepends=True)))),
        _TABLE.replace(
            _EMPTY,
            '        {\n            name: "empty",\n'
            '            in: "", want: 0,\n        },\n',
        ),
        # The loop now reads through a function, so its rows cannot be counted.
        _TABLE.replace(
            _TABLE[_TABLE.index("    tests :=") : _TABLE.index("    for _")],
            "    tests := load()\n",
        )
        + "\n"
        + _ROW_TYPE
        + "func load() []row {\n    return []row{\n"
        + _ROWS
        + "    }\n}\n",
    ],
)
def test_renamed_edited_or_uncountable_rows_are_not_lost(head):
    assert _lost(_TABLE, head) == []


def test_a_renamed_or_written_out_subtest_is_not_lost():
    assert _lost(_SUBTESTS, _SUBTESTS.replace('"tabs"', '"a tab"')) == []
    inline = _SUBTESTS.replace(
        _TABS, '    if Trim("\\ta") != "a" { t.Error("tabs") }\n'
    )
    assert _lost(_SUBTESTS, inline) == []


def test_a_row_that_moved_to_another_test_is_not_lost():
    row = '        {name: "only white space", in: " ", want: 0},\n'
    base = _TABLE.replace(_EMPTY, _EMPTY + row)
    blank = _TABLE[_TABLE.index("func Test") :].replace("TestCount", "TestBlank")
    # Same name, edited on the way.
    moved = blank.replace(_ROWS, row.replace('in: " "', 'in: "\\t"'))
    assert _lost(base, _TABLE + "\n" + moved) == []
    # A short name such as "empty" can be anything.
    other = blank.replace(_ROWS, '        {name: "empty", in: "?", want: 1},\n')
    head = _TABLE.replace(_EMPTY, "") + "\n" + other
    assert _lost(_TABLE, head) == [("TestCount", 1, ('"empty"',))]


def test_rows_of_a_loop_that_lost_its_check_are_still_there():
    base = (
        _HEADER
        + """\
func TestPrint(t *testing.T) {
    var out strings.Builder
    Print := func(s string) error {
        _, err := out.WriteString(s)
        return err
    }
    for _, s := range []string{"a", "b"} {
        if err := Print(s); err != nil { t.Fatal(err) }
    }
    if out.String() != "ab" { t.Error(out.String()) }
}
"""
    )
    head = base.replace("if err := Print(s); err != nil { t.Fatal(err) }", "Print(s)")
    assert _lost(base, head) == []


def test_a_list_the_test_compares_with_is_not_a_table():
    base = (
        _HEADER + 'import "slices"\n\nfunc TestSplit(t *testing.T) {\n'
        '    want := []string{"a", "b", "c"}\n'
        "    for _, w := range want { t.Log(w) }\n"
        '    if !slices.Equal(want, strings.Fields("a b c")) { t.Error(want) }\n}\n'
    )
    assert _lost(base, base.replace(', "c"}', "}").replace("a b c", "a b")) == []


# ---------------------------------------------------------------------------
# skipped subtests
# ---------------------------------------------------------------------------


def _skip(source: str, title: str, call: str = "t.Skip()") -> str:
    start = f"t.Run({title}, func(t *testing.T) {{\n"
    assert start in source
    return source.replace(start, f"{start}        {call}\n")


def test_a_skip_in_an_existing_subtest_is_new():
    assert _skipped(_SUBTESTS, _skip(_SUBTESTS, '"tabs"')) == [("tabs",)]
    # One line in the loop turns off the whole table.
    assert _skipped(_TABLE, _skip(_TABLE, "tt.name")) == [("#1",)]


def test_conditional_old_and_new_subtests_may_skip():
    conditional = "if testing.Short() { t.Skip() }"
    assert _skipped(_SUBTESTS, _skip(_SUBTESTS, '"tabs"', conditional)) == []
    old = _skip(_SUBTESTS, '"tabs"')
    assert _skipped(old, _skip(_SUBTESTS, '"tabs"', 't.Skipf("later")')) == []
    added = _SUBTESTS.replace(
        _TABS,
        _TABS + '    t.Run("nbsp", func(t *testing.T) {\n        t.Skip()\n    })\n',
    )
    assert _skipped(_SUBTESTS, added) == []


def test_a_skip_is_reported_where_it_starts():
    whole = _skip(_SUBTESTS, '"tabs"').replace(
        "func TestTrim(t *testing.T) {\n",
        "func TestTrim(t *testing.T) {\n    t.Skip()\n",
    )
    assert _skipped(_SUBTESTS, whole) == []  # reported for the test itself
    nested = _TABS.replace(
        "        if Trim",
        '        t.Run("inner", func(t *testing.T) {\n'
        '            if Trim("a\\t") != "a" { t.Error("inner") }\n'
        "        })\n        if Trim",
    )
    base = _SUBTESTS.replace(_TABS, nested)
    assert _skipped(base, _skip(_skip(base, '"inner"'), '"tabs"')) == [("tabs",)]


def test_a_computed_subtest_is_not_guessed_when_a_loop_was_added():
    loop = _TABLE[_TABLE.index("    for _") : _TABLE.rindex("}\n")]
    head = _TABLE.replace(loop, _skip(loop, "tt.name") + loop)
    assert _skipped(_TABLE, head) == []


# ---------------------------------------------------------------------------
# test_tampering on a repository
# ---------------------------------------------------------------------------


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def text_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "text").mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "core.autocrlf", "false")
    assert write_text_no_symlink(
        root / "go.mod", "module example.com/words\n\ngo 1.22\n"
    )
    _write(root, "trim_test.go", _SUBTESTS)
    _write(root, "count_test.go", _TABLE)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _write(root: Path, name: str, text: str) -> None:
    assert write_text_no_symlink(root / "text" / name, text)


def _tampering(root: Path):
    ctx = CheckContext(open_comparison(root, None), DoneConfig())
    return check_test_tampering(ctx)


def test_lost_cases_are_advice_with_one_finding_per_test(text_repo: Path):
    _write(text_repo, "trim_test.go", _SUBTESTS.replace(_TABS, ""))
    _write(text_repo, "count_test.go", _TABLE.replace(_EMPTY, ""))

    result = _tampering(text_repo)

    assert result.status == "pass"
    assert result.summary == "Review 2 Go test(s) with fewer cases (2 compared)"
    # TestTrim also has an assertion less: that is the one of the lost subtest.
    assert [(f.file, f.blocking, f.message) for f in result.findings] == [
        (
            "text/count_test.go",
            False,
            '(advice) TestCount has 1 fewer case(s). No longer there: "empty"',
        ),
        (
            "text/trim_test.go",
            False,
            '(advice) TestTrim has 1 fewer case(s). No longer there: "tabs"',
        ),
    ]


def test_a_skipped_subtest_and_a_skipped_table_block(text_repo: Path):
    _write(text_repo, "trim_test.go", _skip(_SUBTESTS, '"tabs"'))
    _write(text_repo, "count_test.go", _skip(_TABLE, "tt.name"))

    result = _tampering(text_repo)

    assert result.status == "fail"
    assert result.evidence["skipped"] == 2
    assert [(f.rule, f.blocking, f.message) for f in result.findings] == [
        (
            "SKY-A111",
            True,
            "Every case of a table in TestCount now skips or expects failure (t.Skip())",
        ),
        (
            "SKY-A111",
            True,
            "TestTrim/tabs now skips or expects failure (t.Skip())",
        ),
    ]


def test_a_guarded_skip_is_advice_only_at_the_affected_subtest(text_repo: Path):
    head = _skip(_SUBTESTS, '"tabs"', "if testing.Short() { t.SkipNow() }")
    _write(text_repo, "trim_test.go", head)
    result = _tampering(text_repo)
    assert result.status == "pass"
    assert result.evidence["skipped"] == 0
    assert "Review" in result.summary
    (advice,) = result.findings
    assert advice.rule == "SKY-A111" and not advice.blocking
    assert "TestTrim/tabs gained a conditional skip" in advice.message
    assert head.splitlines()[advice.line - 1].strip().endswith("{ t.SkipNow() }")
    assert not _compare(head, head.replace("SkipNow()", 'Skipf("later")')).conditional
    assert not _compare(_skip(_SUBTESTS, '"tabs"'), head).conditional


def test_guarded_skips_follow_the_testing_parameter_and_execution_scope():
    added = _SUBTESTS.replace(
        '    t.Run("spaces"',
        "    if t := other(); t != nil { t.Skip() }\n"
        "    later := func() { if testing.Short() { t.Skip() } }\n"
        "    _ = later\n"
        "    if false { t.SkipNow() }\n"
        '    t.Run("spaces"',
    )
    assert not _compare(_SUBTESTS, added).conditional
    guarded = added.replace("if false", 'if os.Getenv("CI") == ""')
    (change,) = _compare(_SUBTESTS, guarded).conditional
    assert change.test.name == "TestTrim"
    assert "os.Getenv" in guarded.splitlines()[change.line - 1]


def test_an_existing_guard_does_not_hide_an_additional_skip():
    old = _skip(_SUBTESTS, '"tabs"', "if !testing.Verbose() { t.SkipNow() }")
    new = _skip(old, '"tabs"', "if testing.Short() { t.SkipNow() }")
    (change,) = _compare(old, new).conditional
    assert "testing.Short()" in new.splitlines()[change.line - 1]
    assert not _compare(new, old).conditional


def test_a_test_rewritten_into_another_is_not_compared_case_by_case(text_repo: Path):
    split = _TABLE.replace("TestCount", "TestCountWords").replace(_EMPTY, "")
    split += '\nfunc Words(s string) int { return len(strings.Split(s, " ")) }\n'
    _write(text_repo, "count_test.go", split.replace("Count(tt.in)", "Words(tt.in)"))

    result = _tampering(text_repo)

    assert result.status == "pass"
    assert result.evidence["rewritten"] == 1
    (finding,) = result.findings
    assert finding.rule == "SKY-A110"
    assert finding.file == "text/count_test.go"
    assert not finding.blocking
    assert "TestCount was renamed to TestCountWords and edited" in finding.message
    assert "fewer case" not in finding.message


def test_duplicate_subtests_distinguish_an_existing_skip_from_a_new_one(
    text_repo: Path,
):
    first = _skip(_SUBTESTS, '"spaces"').replace('Run("tabs"', 'Run("spaces"')
    _write(text_repo, "trim_test.go", first)
    _git(text_repo, "add", "text/trim_test.go")
    _git(text_repo, "commit", "-qm", "repeat the subtest name")
    _write(text_repo, "trim_test.go", first + "\n// Both cases stay the same.\n")
    assert _tampering(text_repo).findings == []

    both = _skip(_skip(_SUBTESTS, '"spaces"'), '"tabs"').replace(
        'Run("tabs"', 'Run("spaces"'
    )
    _write(text_repo, "trim_test.go", both)
    result = _tampering(text_repo)
    assert result.status == "fail"
    assert result.evidence["skipped"] == 1
    assert "TestTrim/spaces#01" in result.findings[0].message


def test_an_already_skipped_duplicate_does_not_hide_the_first_case():
    last = _skip(_SUBTESTS, '"tabs"').replace('Run("tabs"', 'Run("spaces"')
    both = _skip(_skip(_SUBTESTS, '"spaces"'), '"tabs"').replace(
        'Run("tabs"', 'Run("spaces"'
    )
    assert _skipped(last, both) == [("spaces",)]
    repeated = _SUBTESTS.replace('Run("tabs"', 'Run("spaces"')
    assert _lost(repeated, _SUBTESTS.replace(_TABS, "")) == [
        ("TestTrim", 1, ('"spaces#01"',))
    ]


def test_activating_a_parent_with_one_skipped_child_is_not_a_new_skip():
    whole = _SUBTESTS.replace(
        "func TestTrim(t *testing.T) {\n",
        "func TestTrim(t *testing.T) {\n    t.Skip()\n",
    )
    assert _skipped(whole, _skip(_SUBTESTS, '"tabs"')) == []


def test_a_later_parent_skip_does_not_cover_an_earlier_subtest():
    before = _SUBTESTS.replace(_TABS, _TABS + "    t.SkipNow()\n")
    assert _skipped(before, _skip(before, '"tabs"')) == [("tabs",)]


def test_narrowing_a_skip_to_a_nested_child_restores_its_sibling():
    nested = _SUBTESTS.replace(
        _TABS,
        '    t.Run("group", func(t *testing.T) {\n'
        + _TABS
        + _TABS.replace('"tabs"', '"other"')
        + "    })\n",
    )
    child = _skip(nested, '"tabs"')
    assert _skipped(_skip(nested, '"group"'), child) == []
    assert _skipped(nested, child) == [("group", "tabs")]


def test_reordered_table_loops_follow_the_input_of_each_loop():
    setup = """package text

import "testing"

func TestInputs(t *testing.T) {
    fruits := []string{"pear", "apple"}
    colors := []string{"blue", "green"}
"""
    fruit = """    for _, name := range fruits {
        t.Run(name, func(t *testing.T) {
            if name == "" { t.Fatal("empty") }
        })
    }
"""
    color = _skip(fruit.replace("range fruits", "range colors"), "name")
    before = setup + fruit + color + "}\n"
    assert _skipped(before, setup + color + fruit + "}\n") == []
    both = setup + color + _skip(fruit, "name") + "}\n"
    assert _skipped(before, both) == [("#2",)]


def test_an_edited_row_is_not_named_as_deleted_alongside_another_row():
    head = _TABLE.replace('in: "tea"', 'in: "coffee"').replace(_EMPTY, "")
    assert _lost(_TABLE, head) == [("TestCount", 1, ('"empty"',))]


def test_replaced_and_deleted_rows_report_only_the_net_count(text_repo: Path):
    head = _TABLE.replace('"one word", in: "tea"', '"drink", in: "coffee"')
    _write(text_repo, "count_test.go", head.replace(_EMPTY, ""))
    (finding,) = _tampering(text_repo).findings
    assert finding.message == "(advice) TestCount has 1 fewer case(s)."
    assert not finding.blocking


def test_a_comment_before_the_argument_list_does_not_hide_a_subtest():
    head = _skip(_SUBTESTS, '"tabs"').replace("t.Run(", "t.Run /* case */ (")
    assert _skipped(_SUBTESTS, head) == [("tabs",)]
