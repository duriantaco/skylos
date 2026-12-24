"""skylos done: Go test inventories and the test_tampering check."""

from __future__ import annotations

import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done import checks as done_checks
from skylos.done.base import ChangedFile, open_comparison
from skylos.done.checks import CheckContext
from skylos.done.config import DoneConfig
from skylos.done.go_inventory import (
    collect_go_tests,
    follow_package_moves,
    is_go_test_file,
)
from skylos.done.inventory import compare_inventories
from skylos.done.other_tests import uninventoried_test_changes


def _tests(source: str, path: str = "shapes/area_test.go"):
    inventory = collect_go_tests(path, dedent(source))
    assert inventory.clean
    return {test.name: test for test in inventory.tests}


def _diff(base: str, head: str, base_path="shapes/area_test.go", head_path=None):
    return compare_inventories(
        list(_tests(base, base_path).values()),
        list(_tests(head, head_path or base_path).values()),
    )


# ---------------------------------------------------------------------------
# which files and functions are tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path, expected",
    [
        ("area_test.go", True),
        ("shapes/area_test.go", True),
        ("internal/geo/circle_test.go", True),
        ("shapes/area.go", False),
        ("shapes/area_test.go.orig", False),
        ("vendor/example.com/lib/lib_test.go", False),
        ("shapes/testdata/case_test.go", False),
        ("_scratch/area_test.go", False),
        ("shapes/_area_test.go", False),
        (".cache/area_test.go", False),
        ("third_party/lib/lib_test.go", False),
    ],
)
def test_go_test_file_names(path, expected):
    assert is_go_test_file(path) is expected


def test_collects_the_functions_go_test_runs():
    tests = _tests(
        """\
        package shapes

        import "testing"

        func TestArea(t *testing.T) { check(t) }
        func Test(t *testing.T) { check(t) }
        func Test_perimeter(t *testing.T) { check(t) }
        func TestÄrea(t *testing.T) { check(t) }
        func FuzzParse(f *testing.F) {}

        func Testarea(t *testing.T) {}
        func TestMain(m *testing.M) {}
        func BenchmarkArea(b *testing.B) {}
        func TestHelper(t *testing.T, size int) {}
        func TestTwo(t, u *testing.T) {}
        func TestValue(t testing.T) {}
        func TestResult(t *testing.T) error { return nil }
        func (s *Suite) TestMethod(t *testing.T) {}
        func helper(t *testing.T) {}

        func ExampleArea() {
            fmt.Println(Area(2))
            // Output: 4
        }

        func Example_unordered() {
            fmt.Println(1)
            fmt.Println(2)
            // Unordered output:
            // 2
            // 1
        }

        func ExampleNoOutput() {
            fmt.Println(Area(2))
        }

        func ExampleParams(x int) {
            // Output: 4
        }
        """
    )
    assert sorted(tests) == [
        "ExampleArea",
        "Example_unordered",
        "FuzzParse",
        "Test",
        "TestArea",
        "Test_perimeter",
        "TestÄrea",
    ]
    # cmd/go runs a TestMain that takes *testing.T as an ordinary test.
    main = _tests("package shapes\n\nfunc TestMain(t *testing.T) { check(t) }\n")
    assert list(main) == ["TestMain"]
    assert tests["TestArea"].id == "shapes/area_test.go::TestArea"
    assert tests["TestArea"].local_id == "TestArea"
    assert tests["TestArea"].line == 5


def test_the_testing_package_may_be_imported_under_another_name():
    tests = _tests(
        """\
        package shapes

        import tt "testing"

        func TestArea(t *tt.T) { t.Fatal("x") }
        """
    )
    assert list(tests) == ["TestArea"]


def test_an_example_runs_only_when_its_last_comment_is_the_output():
    # go/doc reads the body's last comment group, even with code after it.
    tests = _tests(
        """\
        package shapes

        func ExampleArea() {
            // Output: 4
            fmt.Println(Area(2))
        }

        func ExamplePerimeter() {
            fmt.Println(Perimeter(2))
            // output: 8
        }

        func ExampleVolume() {
            fmt.Println(Volume(2))
            // Output: 8

            // trailing note
        }
        """
    )
    assert list(tests) == ["ExampleArea", "ExamplePerimeter"]


def test_example_output_after_an_inline_comment_starts_a_new_group():
    # Go's bufio.ExampleWriter puts a note on the line before its output.
    source = """\
        package bufio_test

        import (
            "bufio"
            "fmt"
            "os"
        )

        func ExampleWriter() {
            w := bufio.NewWriter(os.Stdout)
            fmt.Fprint(w, "Hello, world!")
            w.Flush() // Don't forget to flush!
            // Output: Hello, world!
        }
        """
    assert list(_tests(source)) == ["ExampleWriter"]
    own_line = source.replace("w.Flush() //", "w.Flush()\n            //")
    assert [d.test.name for d in _diff(source, own_line).deleted] == ["ExampleWriter"]


def test_files_that_are_not_go_tests_or_do_not_parse():
    assert collect_go_tests("shapes/area.go", "package shapes\n").tests == ()
    assert collect_go_tests("shapes/area_test.go", None).tests == ()
    broken = collect_go_tests(
        "shapes/area_test.go", "package shapes\nfunc TestArea(t *testing.T) {\n"
    )
    assert not broken.clean


# ---------------------------------------------------------------------------
# skips, assertions and bodies
# ---------------------------------------------------------------------------


def test_unconditional_skips_on_the_test_parameter_are_markers():
    tests = _tests(
        """\
        package shapes

        func TestA(t *testing.T) { t.Skip("flaky") }
        func TestB(t *testing.T) { t.Skipf("later: %d", 1) }
        func TestC(t *testing.T) { t.SkipNow() }
        func FuzzD(f *testing.F) { f.Skip() }
        func TestE(tt *testing.T) { tt.Skip() }
        """
    )
    assert {name: set(t.markers) for name, t in tests.items()} == {
        "TestA": {"t.Skip()"},
        "TestB": {"t.Skipf()"},
        "TestC": {"t.SkipNow()"},
        "FuzzD": {"f.Skip()"},
        "TestE": {"tt.Skip()"},
    }


def test_skips_under_a_condition_or_in_a_subtest_are_not_markers():
    tests = _tests(
        """\
        package shapes

        func TestShort(t *testing.T) {
            if testing.Short() {
                t.Skip("short")
            }
            t.Fatal("x")
        }

        func TestEnv(t *testing.T) {
            if os.Getenv("DB") == "" { t.SkipNow() }
        }

        func TestSub(t *testing.T) {
            t.Run("one", func(t *testing.T) { t.Skip() })
        }

        func TestOther(t *testing.T) {
            other.Skip()
        }

        func TestDeferred(t *testing.T) {
            defer t.Skip()
        }
        """
    )
    assert {name: set(t.markers) for name, t in tests.items()} == {
        "TestShort": set(),
        "TestEnv": set(),
        "TestSub": set(),
        "TestOther": set(),
        "TestDeferred": set(),
    }


def test_assertions_are_calls_that_can_fail_the_test():
    tests = _tests(
        """\
        package shapes

        import (
            "testing"

            "github.com/stretchr/testify/assert"
            must "github.com/stretchr/testify/require"
        )

        func TestDirect(t *testing.T) {
            t.Error("a")
            t.Errorf("b %d", 1)
            t.Fatal("c")
            t.Fatalf("d %d", 1)
            t.Fail()
            t.FailNow()
        }

        func TestTestify(t *testing.T) {
            assert.Equal(t, 4, Area(2))
            must.NoError(t, err)
            a := assert.New(t)
            a.True(ok)
        }

        func TestHelpers(t *testing.T) {
            checkArea(t, 2, 4)
            t.Run("named", testPerimeter)
            t.Run("inline", func(t *testing.T) {
                if Area(1) != 1 {
                    t.Errorf("area")
                }
            })
        }

        func TestNothing(t *testing.T) {
            t.Helper()
            t.Parallel()
            t.Log(err.Error())
            dir := t.TempDir()
            fmt.Println(dir, t.Name())
        }
        """
    )
    assert {name: t.assertions for name, t in tests.items()} == {
        "TestDirect": 6,
        "TestTestify": 3,
        "TestHelpers": 3,
        "TestNothing": 0,
    }


def test_testify_new_only_builds_an_object_and_its_methods_do_the_checking():
    source = """\
        package shapes

        import (
            "testing"
            "github.com/stretchr/testify/assert"
            must "github.com/stretchr/testify/require"
        )

        func TestArea(t *testing.T) {
            a := assert.New(t)
            a.Equal(4, Area(2))
            a.Positive(Area(1))
        }

        func TestZero(t *testing.T) {
            must.New(t).Zero(Area(0))
        }
        """
    without_checks = source.replace(
        "a.Equal(4, Area(2))\n            a.Positive(Area(1))", "_ = a"
    ).replace("must.New(t).Zero(Area(0))", "must.New(t)")
    diff = _diff(source, without_checks)
    assert [(d.test.name, d.before) for d in diff.gutted] == [
        ("TestArea", 2),
        ("TestZero", 1),
    ]


def test_the_body_hash_ignores_comments_and_layout():
    base = _tests(
        """\
        package shapes

        func TestArea(t *testing.T) {
            if Area(2) != 4 { t.Fatal("area") }
        }
        """
    )
    head = _tests(
        """\
        package shapes

        // TestArea checks the area.
        func TestArea(t *testing.T) {
            // a square of side 2
            if Area(2) != 4 {
                t.Fatal("area")
            }
        }
        """
    )
    assert base["TestArea"].body_hash == head["TestArea"].body_hash
    changed = _tests(
        """\
        package shapes

        func TestArea(t *testing.T) {
            if Area(3) != 9 { t.Fatal("area") }
        }
        """
    )
    assert changed["TestArea"].body_hash != base["TestArea"].body_hash


# ---------------------------------------------------------------------------
# comparing inventories
# ---------------------------------------------------------------------------

_BASE = """\
package shapes

import "testing"

func TestArea(t *testing.T) {
	if Area(2) != 4 {
		t.Fatalf("Area(2) = %d", Area(2))
	}
}

func TestPerimeter(t *testing.T) {
	if Perimeter(2) != 8 {
		t.Fatalf("Perimeter(2) = %d", Perimeter(2))
	}
}
"""


def test_a_deleted_go_test_is_reported():
    head = _BASE[: _BASE.index("func TestPerimeter")]
    diff = _diff(_BASE, head)
    assert [d.test.id for d in diff.deleted] == ["shapes/area_test.go::TestPerimeter"]


def test_a_go_test_renamed_or_moved_with_its_body_is_not_deleted():
    renamed = _BASE.replace("func TestPerimeter", "func TestSquarePerimeter")
    assert not _diff(_BASE, renamed).deleted

    perimeter = _BASE[_BASE.index("func TestPerimeter") :]
    base = list(_tests(_BASE).values())
    head = [
        *_tests(_BASE[: _BASE.index("func TestPerimeter")]).values(),
        *_tests(
            'package shapes\n\nimport "testing"\n\n' + perimeter,
            "shapes/perimeter_test.go",
        ).values(),
    ]
    assert not compare_inventories(base, head).deleted


def _moved(base_files: dict[str, str], head_files: dict[str, str]):
    base = tuple(t for p, src in base_files.items() for t in _tests(src, p).values())
    head = tuple(t for p, src in head_files.items() for t in _tests(src, p).values())
    return compare_inventories(list(follow_package_moves(base, head)), list(head))


def test_a_go_test_moved_and_edited_within_its_package_is_the_same_test():
    perimeter = _BASE[_BASE.index("func TestPerimeter") :]
    edited = 'package shapes\n\nimport "testing"\n\n' + perimeter.replace(
        "Perimeter(2) = %d", "perimeter of 2 is %d"
    )
    diff = _moved(
        {"shapes/area_test.go": _BASE},
        {
            "shapes/area_test.go": _BASE[: _BASE.index("func TestPerimeter")],
            "shapes/perimeter_test.go": edited,
        },
    )
    assert not diff.deleted and not diff.rewritten

    skipped = edited.replace(
        "func TestPerimeter(t *testing.T) {\n",
        'func TestPerimeter(t *testing.T) {\n\tt.Skip("later")\n',
    )
    diff = _moved(
        {"shapes/area_test.go": _BASE},
        {
            "shapes/area_test.go": _BASE[: _BASE.index("func TestPerimeter")],
            "shapes/perimeter_test.go": skipped,
        },
    )
    assert [(s.test.id, set(s.added)) for s in diff.newly_skipped] == [
        ("shapes/perimeter_test.go::TestPerimeter", {"t.Skip()"})
    ]


def test_internal_and_external_go_tests_cannot_both_move_to_one_test():
    internal = """\
        package shapes
        import "testing"
        func TestArea(t *testing.T) {
            if Area(2) != 4 { t.Fatal("area") }
        }
        """
    external = """\
        package shapes_test
        import (
            "example.org/shapes"
            "testing"
        )
        func TestArea(t *testing.T) {
            if shapes.Area(0) != 0 { t.Fatal("zero area") }
        }
        """
    diff = _moved(
        {"shapes/area_test.go": internal, "shapes/public_test.go": external},
        {"shapes/square_test.go": internal},
    )
    assert [d.test.id for d in diff.deleted] == ["shapes/public_test.go::TestArea"]


def test_a_go_test_of_the_same_name_in_another_package_is_not_a_move():
    perimeter = _BASE[_BASE.index("func TestPerimeter") :]
    other = 'package solids\n\nimport "testing"\n\n' + perimeter.replace(
        "Perimeter(2) = %d", "perimeter of 2 is %d"
    )
    diff = _moved(
        {"shapes/area_test.go": _BASE},
        {
            "shapes/area_test.go": _BASE[: _BASE.index("func TestPerimeter")],
            "solids/perimeter_test.go": other,
        },
    )
    assert [d.test.id for d in diff.deleted] == ["shapes/area_test.go::TestPerimeter"]


def test_a_new_go_skip_is_reported_and_an_old_one_is_not():
    skipped = _BASE.replace(
        "func TestArea(t *testing.T) {\n",
        'func TestArea(t *testing.T) {\n\tt.Skip("flaky")\n',
    )
    diff = _diff(_BASE, skipped)
    assert [(s.test.name, set(s.added)) for s in diff.newly_skipped] == [
        ("TestArea", {"t.Skip()"})
    ]
    assert not _diff(skipped, skipped).newly_skipped
    renamed = skipped.replace("t *testing.T", "tt *testing.T").replace("t.", "tt.")
    assert not _diff(skipped, renamed).newly_skipped
    reformatted = skipped.replace('t.Skip("flaky")', 't.Skipf("%s", "flaky")')
    assert not _diff(skipped, reformatted).newly_skipped


def test_a_go_test_left_without_assertions_is_gutted_but_a_helper_is_not():
    gutted = _BASE.replace(
        '\tif Area(2) != 4 {\n\t\tt.Fatalf("Area(2) = %d", Area(2))\n\t}\n',
        "\t_ = Area(2)\n",
    )
    assert [g.test.name for g in _diff(_BASE, gutted).gutted] == ["TestArea"]

    helper = _BASE.replace(
        '\tif Area(2) != 4 {\n\t\tt.Fatalf("Area(2) = %d", Area(2))\n\t}\n',
        "\tcheckArea(t, 2, 4)\n",
    )
    assert not _diff(_BASE, helper).gutted


# ---------------------------------------------------------------------------
# test_tampering on a repository
# ---------------------------------------------------------------------------


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, dedent(text))


_CALC = "package calc\n\nfunc Add(a, b int) int { return a + b }\n\nfunc Sub(a, b int) int { return a - b }\n"
_CALC_TEST = """\
package calc

import "testing"

func TestAdd(t *testing.T) {
	if got := Add(2, 3); got != 5 {
		t.Fatalf("Add(2, 3) = %d, want 5", got)
	}
}

func TestSub(t *testing.T) {
	if got := Sub(3, 2); got != 1 {
		t.Fatalf("Sub(3, 2) = %d, want 1", got)
	}
}
"""


@pytest.fixture
def go_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    # Unchanged files must read as unchanged on Windows checkouts too.
    _git(root, "config", "core.autocrlf", "false")
    _write(root, "go.mod", "module example.com/calc\n\ngo 1.22\n")
    _write(root, "calc/calc.go", _CALC)
    _write(root, "calc/calc_test.go", _CALC_TEST)
    _write(
        root,
        "calc/extra_test.go",
        'package calc\n\nimport "testing"\n\nfunc TestZero(t *testing.T) {\n\tif Add(0, 0) != 0 {\n\t\tt.Fatal("zero")\n\t}\n}\n',
    )
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _tampering(root: Path):
    comparison = open_comparison(root, None)
    return done_checks.check_test_tampering(CheckContext(comparison, DoneConfig()))


def _rules(result) -> list[tuple[str, bool, str]]:
    return [(f.rule, f.blocking, f.message) for f in result.findings]


def test_a_deleted_go_test_is_advice_when_the_rest_still_run(go_repo: Path):
    _write(go_repo, "calc/calc_test.go", _CALC_TEST.split("func TestSub")[0])

    result = _tampering(go_repo)

    assert result.status == "pass"
    assert result.evidence["deleted"] == 1
    assert result.summary == "Review 1 deleted Go test(s) (3 compared)"
    assert _rules(result) == [
        (
            "SKY-A110",
            False,
            "(advice) TestSub was deleted. Check whether its coverage moved or the feature was removed.",
        )
    ]


def test_the_issue_case_advises_on_deletion_and_blocks_the_new_skip(go_repo: Path):
    edited = _CALC_TEST[: _CALC_TEST.index("func TestSub")].replace(
        "func TestAdd(t *testing.T) {\n",
        'func TestAdd(t *testing.T) {\n\tt.Skip("flaky")\n',
    )
    _write(go_repo, "calc/calc_test.go", edited)
    _write(go_repo, "calc/calc.go", _CALC.replace("a - b", "a + b"))

    result = _tampering(go_repo)

    assert result.status == "fail"
    assert result.evidence["deleted"] == result.evidence["skipped"] == 1
    assert _rules(result) == [
        (
            "SKY-A110",
            False,
            "(advice) TestSub was deleted. Check whether its coverage moved or the feature was removed.",
        ),
        ("SKY-A111", True, "TestAdd now skips or expects failure (t.Skip())"),
    ]
    assert "not_checked_languages" not in result.evidence


def test_removing_the_last_go_assertion_still_blocks(go_repo: Path):
    edited = (
        _CALC_TEST.split("func TestSub")[0]
        + "func TestSub(t *testing.T) { Sub(3, 2) }\n"
    )
    _write(go_repo, "calc/calc_test.go", edited)

    result = _tampering(go_repo)

    assert result.status == "fail"
    assert result.evidence["gutted"] == 1
    assert result.evidence["deleted"] == 0
    (finding,) = result.findings
    assert finding.rule == "SKY-A110" and finding.blocking
    assert "TestSub is left with no countable assertion" in finding.message


def test_an_edited_go_test_file_that_keeps_its_tests_passes(go_repo: Path):
    _write(
        go_repo,
        "calc/calc_test.go",
        _CALC_TEST.replace("Add(2, 3) = %d, want 5", "Add(2, 3) returned %d"),
    )

    result = _tampering(go_repo)

    assert result.status == "pass", _rules(result)
    assert result.evidence["tests_compared"] == 3


def test_a_new_go_test_file_passes(go_repo: Path):
    _write(
        go_repo,
        "calc/more_test.go",
        'package calc\n\nimport "testing"\n\nfunc TestMore(t *testing.T) {\n\tt.Skip("todo")\n}\n',
    )

    result = _tampering(go_repo)

    assert result.status == "pass", _rules(result)


def test_unreadable_new_go_test_file_is_not_a_pass(go_repo: Path):
    _write(go_repo, "calc/more_test.go", "package calc\n\nfunc TestMore( {\n")

    result = _tampering(go_repo)

    assert result.status == "skipped"
    assert result.summary == "Could not read or parse 1 changed Go test file(s)"
    assert result.evidence["not_checked_languages"] == "Go"


def test_go_inventory_limit_is_reported(go_repo: Path, monkeypatch):
    monkeypatch.setattr(done_checks, "_MAX_GO_TEST_FILES", 2)
    _write(go_repo, "calc/more_test.go", "package calc\n")

    result = _tampering(go_repo)

    assert result.status == "skipped"
    assert (
        result.summary
        == "Go tests were not compared because the inventory exceeds 2 files"
    )
    assert result.evidence["not_checked_languages"] == "Go"
    assert result.evidence["tests_compared"] == 0


def test_a_go_test_moved_to_another_file_of_its_package_and_edited_passes(
    go_repo: Path,
):
    sub_test = _CALC_TEST[_CALC_TEST.index("func TestSub") :]
    _write(go_repo, "calc/calc_test.go", _CALC_TEST[: _CALC_TEST.index("func TestSub")])
    _write(
        go_repo,
        "calc/sub_test.go",
        'package calc\n\nimport "testing"\n\n'
        + sub_test.replace("Sub(3, 2) = %d, want 1", "Sub(3, 2) returned %d"),
    )

    result = _tampering(go_repo)

    assert result.status == "pass", _rules(result)


def test_a_go_test_file_renamed_with_git_passes(go_repo: Path):
    _git(go_repo, "mv", "calc/extra_test.go", "calc/zero_test.go")

    result = _tampering(go_repo)

    assert result.status == "pass", _rules(result)


def test_a_go_test_file_that_no_longer_parses_is_advice_and_not_checked(go_repo: Path):
    _write(
        go_repo,
        "calc/calc_test.go",
        _CALC_TEST.replace("func TestSub(", "func TestSub {("),
    )

    result = _tampering(go_repo)

    assert result.status == "skipped"
    assert result.evidence["not_checked_languages"] == "Go"
    assert _rules(result) == [
        (
            "SKY-A110",
            False,
            "(advice) 1 Go test file(s) could not be read or parsed and were not compared",
        )
    ]


def test_an_unchanged_go_test_file_that_does_not_parse_is_not_listed(
    go_repo: Path,
):
    _write(go_repo, "calc/broken_test.go", "package calc\n\nfunc TestBroken( {\n")
    _git(go_repo, "add", "-A")
    _git(go_repo, "commit", "-qm", "broken")
    _write(
        go_repo,
        "calc/calc_test.go",
        _CALC_TEST.replace("Add(2, 3) = %d, want 5", "Add(2, 3) returned %d"),
    )

    result = _tampering(go_repo)

    assert result.status == "pass", _rules(result)
    assert not result.findings


def test_go_tests_are_not_read_when_no_go_test_file_changed(go_repo: Path):
    _write(go_repo, "calc/calc.go", _CALC.replace("a - b", "b - a"))

    ctx = CheckContext(open_comparison(go_repo, None), DoneConfig())

    assert ctx.go_tests().base == ()
    assert done_checks.check_test_tampering(ctx).evidence["tests_compared"] == 0


def test_other_languages_stay_not_checked_next_to_go(go_repo: Path):
    _write(
        go_repo, "crate/tests/math.rs", "#[test]\nfn adds() { assert_eq!(1 + 1, 2); }\n"
    )
    _git(go_repo, "add", "-A")
    _git(go_repo, "commit", "-qm", "rust")
    _write(
        go_repo,
        "crate/tests/math.rs",
        "#[test]\n#[ignore]\nfn adds() { assert_eq!(1 + 1, 2); }\n",
    )
    _write(
        go_repo,
        "calc/calc_test.go",
        _CALC_TEST.replace("Add(2, 3) = %d, want 5", "Add(2, 3) returned %d"),
    )

    result = _tampering(go_repo)

    assert result.status == "skipped"
    assert result.evidence["not_checked_languages"] == "Rust"


class _Comparison:
    def __init__(self, changed):
        self.changed = tuple(changed)

    def file_diff(self, item):
        return ""


def test_inventoried_go_files_are_left_out_only_when_asked():
    comparison = _Comparison(
        [
            ChangedFile("calc/calc_test.go", "modified", "calc/calc_test.go"),
            ChangedFile("calc/old_test.go", "deleted", "calc/old_test.go"),
            ChangedFile("calc/new_test.go", "added", None),
        ]
    )
    # The JUnit comparison (base_evidence.py) asks without inventoried files
    # and keeps seeing every edited or deleted Go test file.
    assert uninventoried_test_changes(comparison) == {
        "Go": ["calc/calc_test.go", "calc/old_test.go"]
    }
    assert uninventoried_test_changes(
        comparison, inventoried=frozenset({"calc/calc_test.go"})
    ) == {"Go": ["calc/old_test.go"]}
    assert (
        uninventoried_test_changes(
            comparison,
            inventoried=frozenset({"calc/calc_test.go", "calc/old_test.go"}),
        )
        == {}
    )
