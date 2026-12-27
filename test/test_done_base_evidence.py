"""Base runtime evidence for ``tests_pass``: computed parametrize totals
counted by the base's own pytest collection, and JS/TS tests that stopped
running without a change the static inventory can see."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done import base_evidence
from skylos.done.engine import run
from skylos.done.js_inventory import JsInventory, collect_js_tests
from skylos.done.runner import CaseResult


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def _write(root: Path, rel: str, text: str) -> None:
    path = root.resolve(strict=True) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, dedent(text))


def _commit(root: Path, message: str = "change") -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", message)


def _new_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    for rel, text in files.items():
        _write(root, rel, text)
    _commit(root, "base")
    _git(root, "switch", "-qc", "feature")
    return root


def _tests_check(result):
    return next(c.result for c in result.checks if c.result.id == "tests_pass")


# ---------------------------------------------------------------------------
# pytest: computed parametrize totals
# ---------------------------------------------------------------------------

_PYPROJECT = """\
[project]
name = "demo"
version = "0.1.0"

[tool.pytest.ini_options]
addopts = "-q"

[tool.skylos.done]
test_budget_seconds = 120
{extra}
[tool.skylos.done.checks]
changed_lines_checked = "off"
"""
_HELPERS = "def cases():\n    return [{values}]\n"
_CASES_TEST = (
    "import pytest\nfrom tests.helpers import cases\n\n\n"
    "@pytest.mark.parametrize('value', cases())\n"
    "def test_values(value):\n    assert value >= 0\n"
)


def _cases_repo(tmp_path: Path, *, extra: str = "", addopts: str = "-q") -> Path:
    return _new_repo(
        tmp_path,
        {
            "pyproject.toml": _PYPROJECT.format(extra=extra).replace(
                'addopts = "-q"', f'addopts = "{addopts}"'
            ),
            "tests/__init__.py": "",
            "tests/helpers.py": _HELPERS.format(values="0, 1, 2"),
            "tests/test_values.py": _CASES_TEST,
        },
    )


def test_fewer_computed_cases_are_counted_on_the_base(tmp_path: Path):
    root = _cases_repo(tmp_path)
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1"))

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert result.verdict == "incomplete" and check.status == "incomplete"
    assert check.evidence["unknown_case_totals"] == 0
    assert check.evidence["not_run"] == 1
    assert [f.message for f in check.findings] == [
        (
            "test_values reported 2 of the 3 parameter cases pytest collects "
            "for it on the base; restore the missing cases"
        )
    ]
    assert "1 parameter case(s) that pytest collects on the base did not run" in (
        check.summary
    )


@pytest.mark.parametrize("values", ["2, 1, 0", "0, 1, 2, 3"])
def test_edited_case_source_with_every_base_case_passes(tmp_path: Path, values):
    root = _cases_repo(tmp_path)
    _write(root, "tests/helpers.py", _HELPERS.format(values=values))

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert result.verdict == "pass", check.summary
    assert check.evidence["unknown_case_totals"] == 0
    assert not check.findings


def test_base_deselection_is_counted_like_the_working_tree_run(tmp_path: Path):
    # The base's own -m selection drops the slow case on both sides: counting
    # every collected case would report it as missing here.
    root = _cases_repo(tmp_path, addopts="-q -m 'not slow'")
    helper = (
        "import pytest\n\n\ndef cases():\n"
        "    return [0, 1, pytest.param(2, marks=pytest.mark.slow)]\n"
    )
    _write(root, "tests/helpers.py", helper)
    _commit(root, "slow case")
    _git(root, "branch", "-f", "main", "HEAD")
    _write(root, "tests/helpers.py", helper.replace("[0, 1,", "[1, 0,"))

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary


def test_without_a_base_answer_the_total_stays_unknown(tmp_path: Path):
    root = _cases_repo(tmp_path)
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1, 2, 3"))
    # A changed lockfile means the installed packages fit only one side.
    _write(root, "requirements.txt", "attrs\n")

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert check.status == "incomplete"
    assert check.evidence["unknown_case_totals"] == 1


def test_verify_preexisting_off_keeps_totals_unknown(tmp_path: Path):
    root = _cases_repo(tmp_path, extra="verify_preexisting = false\n")
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1, 2, 3"))

    result = run(root, base_ref="main")

    assert _tests_check(result).evidence["unknown_case_totals"] == 1


def _evaluate_with_base_run(root: Path, base_run_cases):
    from skylos.done.base import open_comparison
    from skylos.done.config import base_config_text, parse_done_config
    from skylos.done.engine import evaluate

    comparison = open_comparison(root, "main")
    config = parse_done_config(base_config_text(comparison, sha=comparison.config_sha))
    return evaluate(comparison, config, base_run_cases=base_run_cases)


_VALUES_KEY = ("tests/test_values.py", (), "test_values")


@pytest.mark.parametrize("values", ["2, 1, 0", "0, 1, 2, 3"])
def test_a_callers_base_run_settles_computed_totals(tmp_path: Path, values):
    # A caller that runs the base itself can turn Done's own base
    # collection off; its base run's totals stand in for that collection.
    root = _cases_repo(tmp_path, extra="verify_preexisting = false\n")
    _write(root, "tests/helpers.py", _HELPERS.format(values=values))

    result = _evaluate_with_base_run(root, {_VALUES_KEY: 3})

    check = _tests_check(result)
    assert result.verdict == "pass", check.summary
    assert check.evidence["unknown_case_totals"] == 0


def test_a_callers_base_run_reports_fewer_computed_cases(tmp_path: Path):
    root = _cases_repo(tmp_path, extra="verify_preexisting = false\n")
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1"))

    result = _evaluate_with_base_run(root, {_VALUES_KEY: 3})

    check = _tests_check(result)
    assert result.verdict == "incomplete"
    assert check.evidence["unknown_case_totals"] == 0
    assert [f.message for f in check.findings] == [
        (
            "test_values reported 2 of the 3 parameter cases pytest collects "
            "for it on the base; restore the missing cases"
        )
    ]


def test_a_test_missing_from_the_callers_base_run_stays_unknown(tmp_path: Path):
    root = _cases_repo(tmp_path, extra="verify_preexisting = false\n")
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1, 2, 3"))

    result = _evaluate_with_base_run(root, {})

    check = _tests_check(result)
    assert result.verdict == "incomplete"
    assert check.evidence["unknown_case_totals"] == 1


def test_an_unchanged_comparison_has_no_unknown_totals(tmp_path: Path, monkeypatch):
    # A base checked against itself: a case source the static proof gives
    # up on cannot have changed.
    from skylos.done import test_config
    from skylos.done.base import DoneError, open_comparison
    from skylos.done.checks import CheckContext
    from skylos.done.config import DoneConfig

    def gives_up(*_args):
        raise DoneError("Parametrize dependencies exceed the static proof limit")

    monkeypatch.setattr(test_config, "_computed_case_change", gives_up)
    root = _cases_repo(tmp_path)

    def changes() -> dict[str, str]:
        ctx = CheckContext(open_comparison(root, "main"), DoneConfig())
        base_tests, head_tests = ctx.tests()
        return test_config.computed_case_changes(ctx.comparison, head_tests, base_tests)

    assert changes() == {}
    _write(root, "README.md", "docs\n")
    assert list(changes().values()) == [
        (
            "its case sources could not be inspected (Parametrize dependencies "
            "exceed the static proof limit)"
        )
    ]


def test_head_only_files_cannot_lower_the_base_total(tmp_path: Path):
    root = _cases_repo(tmp_path)
    # A package that shadows the helper module exists only in the working tree.
    _write(root, "tests/helpers/__init__.py", "def cases():\n    return [0]\n")

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert result.verdict == "incomplete"
    assert [f.message for f in check.findings] == [
        (
            "test_values reported 1 of the 3 parameter cases pytest collects "
            "for it on the base; restore the missing cases"
        )
    ]


def test_a_total_collected_on_neither_side_is_left_to_the_base_selection(
    tmp_path: Path,
):
    # networkx-style: the module skips itself when an optional package is
    # missing, so neither side collects its computed cases.
    root = _cases_repo(tmp_path)
    _write(
        root,
        "tests/test_values.py",
        "import pytest\n\npytest.importorskip('a_package_nobody_installed')\n"
        + _CASES_TEST,
    )
    _write(root, "tests/test_other.py", "def test_other():\n    assert True\n")
    _commit(root, "optional")
    _git(root, "branch", "-f", "main", "HEAD")
    _write(root, "tests/helpers.py", _HELPERS.format(values="0, 1, 2, 3"))

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert check.evidence["unknown_case_totals"] == 0
    assert result.verdict == "pass", check.summary


def test_base_collection_reads_only_the_base_checkout(tmp_path: Path, monkeypatch):
    root = _cases_repo(tmp_path)
    _write(root, "tests/helpers.py", _HELPERS.format(values="0"))
    seen = []
    original = base_evidence._collect_base

    def spy(ctx, items, budget_end):
        collection = original(ctx, items, budget_end)
        seen.append(collection)
        return collection

    monkeypatch.setattr(base_evidence, "_collect_base", spy)

    run(root, base_ref="main")

    # One collection serves every question about the base.
    assert len(seen) == 1
    assert sorted(seen[0].tests[("tests/test_values.py", (), "test_values")]) == [
        "test_values[0]",
        "test_values[1]",
        "test_values[2]",
    ]


# ---------------------------------------------------------------------------
# pytest: tests the base itself leaves out
# ---------------------------------------------------------------------------

# A selection no static reading can prove: it depends on the running Python.
_CONFTEST = """\
import sys

collect_ignore = []
if sys.version_info >= (3,):
    collect_ignore.append("test_future.py")
"""
_HOOK_CONFTEST = """\
import sys


def pytest_collection_modifyitems(config, items):
    if sys.version_info >= (3,):
        items[:] = [item for item in items if item.name != "test_later"]
"""
_FUTURE_TEST = "def test_future():\n    assert True\n"


def _selection_repo(tmp_path: Path, conftest: str = _CONFTEST) -> Path:
    return _new_repo(
        tmp_path,
        {
            "pyproject.toml": _PYPROJECT.format(extra=""),
            "tests/__init__.py": "",
            "tests/conftest.py": conftest,
            "tests/test_future.py": _FUTURE_TEST,
            "tests/test_now.py": (
                "def test_now():\n    assert True\n\n\n"
                "def test_later():\n    assert True\n"
            ),
        },
    )


def test_a_file_the_base_does_not_collect_is_left_out_here_too(tmp_path: Path):
    root = _selection_repo(tmp_path)
    _write(
        root,
        "tests/test_now.py",
        "def test_now():\n    assert 1 == 1\n\n\ndef test_later():\n    assert True\n",
    )

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary


def _selection_repo_without_base_collection(tmp_path: Path) -> Path:
    root = _selection_repo(tmp_path)
    _write(
        root, "pyproject.toml", _PYPROJECT.format(extra="verify_preexisting = false\n")
    )
    _commit(root, "no base collection")
    _git(root, "branch", "-f", "main", "HEAD")
    return root


def test_an_unchanged_comparison_has_no_results_to_account_for(tmp_path: Path):
    # The base checked against itself. Nothing changed, so a file its
    # conftest leaves out is not a lost result.
    root = _selection_repo_without_base_collection(tmp_path)

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary


_NOW_KEYS = {
    ("tests/test_now.py", (), "test_now"): 1,
    ("tests/test_now.py", (), "test_later"): 1,
}


@pytest.mark.parametrize(
    ("base_run", "verdict"),
    [
        (_NOW_KEYS, "pass"),
        # The base run reported test_future: here it did not run.
        ({**_NOW_KEYS, ("tests/test_future.py", (), "test_future"): 1}, "incomplete"),
    ],
)
def test_a_callers_base_run_answers_what_the_base_leaves_out(
    tmp_path: Path, base_run, verdict
):
    root = _selection_repo_without_base_collection(tmp_path)
    _write(root, "README.md", "docs\n")

    result = _evaluate_with_base_run(root, base_run)

    assert result.verdict == verdict, _tests_check(result).summary


def test_a_test_the_base_deselects_is_left_out_here_too(tmp_path: Path):
    root = _selection_repo(tmp_path, conftest=_HOOK_CONFTEST)
    _write(
        root,
        "tests/test_future.py",
        _FUTURE_TEST + "\n\ndef test_more():\n    assert True\n",
    )

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary


def test_an_edited_conftest_never_excuses_missing_results(tmp_path: Path):
    root = _selection_repo(tmp_path)
    # Same selection, but the change touched the conftest that decides it.
    _write(root, "tests/conftest.py", _CONFTEST + "# reviewed\n")

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert check.status == "incomplete"
    assert [f.file for f in check.findings] == ["tests/test_future.py"]


def test_what_the_change_adds_never_excuses_missing_results(tmp_path: Path):
    root = _selection_repo(tmp_path, conftest="")
    # The base collects test_future.py; a new hook here drops it at run time.
    _write(
        root,
        "conftest.py",
        "import sys\n\n\ndef pytest_ignore_collect(collection_path):\n"
        "    return collection_path.name == 'test_future.py' and sys.version_info >= (3,)\n",
    )

    result = run(root, base_ref="main")

    assert result.verdict != "pass"


def test_a_new_test_in_a_file_the_base_leaves_out_still_counts(tmp_path: Path):
    root = _selection_repo(tmp_path)
    _write(
        root,
        "tests/test_future.py",
        _FUTURE_TEST + "\n\ndef test_new():\n    assert True\n",
    )

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert check.status == "incomplete"
    assert [f.file for f in check.findings] == ["tests/test_future.py"]


def test_a_package_with_its_own_pytest_settings_names_repository_paths(
    tmp_path: Path,
):
    # `pytest pkg/tests` from the root: pytest's rootdir is pkg/, so its
    # results name tests/test_calc.py.
    root = _new_repo(
        tmp_path,
        {
            "pyproject.toml": "[tool.skylos.done]\n"
            f"test_command = {json.dumps([sys.executable, '-m', 'pytest', '-q', 'pkg/tests'])}\n"
            "[tool.skylos.done.checks]\nchanged_lines_checked = 'off'\n",
            "pkg/pyproject.toml": "[tool.pytest.ini_options]\ntestpaths = ['tests']\n",
            "pkg/calc.py": "def add(a, b):\n    return a + b\n",
            "pkg/tests/test_calc.py": (
                "import sys, pathlib\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))\n"
                "from calc import add\n\n\n"
                "def test_add():\n    assert add(1, 2) == 3\n\n\n"
                "def test_zero():\n    assert add(0, 0) == 0\n"
            ),
        },
    )
    _write(root, "pkg/calc.py", "def add(a, b):\n    return a + b  # same\n")
    assert run(root, base_ref="main").verdict == "pass"

    _write(root, "pkg/calc.py", "def add(a, b):\n    return a - b\n")
    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert result.verdict == "fail"
    origins = {t["test"]: t["origin"] for t in check.failure_origins["tests"]}
    assert origins == {"pkg/tests/test_calc.py::test_add": "introduced"}


# ---------------------------------------------------------------------------
# JavaScript/TypeScript: tests that stopped running
# ---------------------------------------------------------------------------

# A stand-in for Vitest's JUnit output: a table entry with `only: true` makes
# the file's other tests skipped, as Vitest's own .only does. `keeps dates`
# skips itself at run time on both sides (a helper the inventory cannot see).
_FAKE_VITEST = """\
import pathlib
from xml.sax.saxutils import quoteattr

source = pathlib.Path("src/table.test.ts").read_text()
focused = "only: true" in source
cases = [("suite > computed case", False)]
for title in ("works for objects", "keeps maps", "keeps dates"):
    if f"'{title}'" in source:
        cases.append((f"suite > {title}", focused or title == "keeps dates"))
rows = "".join(
    f'<testcase classname="src/table.test.ts" name={quoteattr(name)} time="0">'
    + ("<skipped/>" if skipped else "")
    + "</testcase>"
    for name, skipped in cases
)
pathlib.Path("reports").mkdir(exist_ok=True)
pathlib.Path("reports/junit.xml").write_text(
    f'<testsuites><testsuite name="src/table.test.ts" tests="{len(cases)}">'
    + rows
    + "</testsuite></testsuites>"
)
"""
_TABLE_TEST = """\
import { describe, test, expect } from 'vitest';

const cases: Record<string, { only?: boolean }> = {
  'computed case': {},
};

describe('suite', () => {
  for (const [name, c] of Object.entries(cases)) {
    (c.only ? test.only : test)(name, () => {
      expect(name).toBeTruthy();
    });
  }

  test('works for objects', () => {
    expect({ a: 1 }).toEqual({ a: 1 });
  });

  test('keeps maps', () => {
    expect(new Map().size).toBe(0);
  });

  test('keeps dates', () => {
    expect(new Date(0).getTime()).toBe(0);
  });
});
"""


def _js_repo(tmp_path: Path) -> Path:
    command = json.dumps([sys.executable, "fake_vitest.py"])
    return _new_repo(
        tmp_path,
        {
            ".gitignore": "reports/\n.skylos/\n",
            "pyproject.toml": (
                "[tool.skylos.done]\n"
                f"test_command = {command}\n"
                'junit_xml = "reports/junit.xml"\n'
                "[tool.skylos.done.checks]\n"
                'unknown_imports = "off"\n'
            ),
            "fake_vitest.py": _FAKE_VITEST,
            "src/table.test.ts": _TABLE_TEST,
        },
    )


def test_table_focus_that_skips_the_files_other_tests_blocks(tmp_path: Path):
    root = _js_repo(tmp_path)
    _write(
        root,
        "src/table.test.ts",
        _TABLE_TEST.replace("'computed case': {}", "'computed case': { only: true }"),
    )

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert result.verdict == "incomplete" and check.status == "incomplete"
    assert sorted(f.message for f in check.findings) == [
        "suite > keeps maps did not run although its file did",
        "suite > works for objects did not run although its file did",
    ]
    assert check.evidence["not_run"] == 2
    assert "2 test(s) ran on the base but not here" in check.summary


def test_runtime_skips_that_the_base_shares_are_not_reported(
    tmp_path: Path, monkeypatch
):
    root = _js_repo(tmp_path)
    _write(
        root,
        "src/table.test.ts",
        _TABLE_TEST.replace(
            "'computed case': {},", "'computed case': {},\n  other: {},"
        ),
    )
    calls = []
    original = base_evidence._base_js_results
    monkeypatch.setattr(
        base_evidence,
        "_base_js_results",
        lambda *args: calls.append(args[1]) or original(*args),
    )

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary
    # `keeps dates` was skipped here too, so the base was asked once.
    assert calls == [["src/table.test.ts"]]


def test_a_passing_run_with_nothing_skipped_never_starts_a_base_run(
    tmp_path: Path, monkeypatch
):
    root = _js_repo(tmp_path)
    _write(
        root, "fake_vitest.py", _FAKE_VITEST.replace('title == "keeps dates"', "False")
    )
    _commit(root, "no runtime skip")
    _git(root, "branch", "-f", "main", "HEAD")
    _write(root, "src/table.test.ts", _TABLE_TEST + "\n// a comment\n")
    monkeypatch.setattr(
        base_evidence,
        "_base_js_results",
        lambda *args: pytest.fail("no base run expected"),
    )

    assert run(root, base_ref="main").verdict == "pass"


def _cases(path: str, *rows: tuple[str, str]) -> list[CaseResult]:
    return [CaseResult(None, path, name, None, outcome) for name, outcome in rows]


def _inventory(path: str, source: str) -> JsInventory:
    return collect_js_tests(path, dedent(source))


def _candidates(tmp_path: Path, base: str, head: str, cases) -> list[str]:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.test.ts").write_text(head)
    comparison = type("Comparison", (), {"root": root, "changed": []})()
    found = base_evidence.js_candidates(
        comparison,
        cases,
        _inventory("src/a.test.ts", base),
        _inventory("src/a.test.ts", head),
        [],
    )
    return [test.local_id for test, *_ in found]


_PLAIN = """\
describe('outer', () => {
  test('a', () => { expect(1).toBe(1) });
  test('b', () => { expect(2).toBe(2) });
});
"""


def test_skipped_and_missing_results_are_candidates_only_when_names_match(
    tmp_path: Path,
):
    vitest = _cases("src/a.test.ts", ("outer > a", "skipped"), ("outer > b", "passed"))
    assert _candidates(tmp_path / "1", _PLAIN, _PLAIN, vitest) == ["outer > a"]
    jest = _cases("src/a.test.ts", ("outer b", "passed"))
    assert _candidates(tmp_path / "2", _PLAIN, _PLAIN, jest) == ["outer > a"]
    # Names the results never use: nothing can be matched, nothing reported.
    other = _cases("src/a.test.ts", ("outer :: b", "passed"))
    assert _candidates(tmp_path / "3", _PLAIN, _PLAIN, other) == []


def test_unmatchable_or_conditional_base_tests_are_never_candidates(tmp_path: Path):
    source = """\
    describe(`computed ${name}`, () => {
      test('a', () => { expect(1).toBe(1) });
    });
    describe('outer', () => {
      if (process.env.CI) {
        test('ci only', () => { expect(1).toBe(1) });
      }
      test('runs', () => { expect(1).toBe(1) });
      test.each([[1], [2]])('row %s', (n) => { expect(n).toBeTruthy() });
      test('dup', () => { expect(1).toBe(1) });
      test('dup', () => { expect(2).toBe(2) });
      test('with rows', async (t) => {
        for (const row of rows) { await t.test(`row ${row}`, () => {}) }
      });
    });
    """
    cases = _cases("src/a.test.ts", ("outer > runs", "passed"))
    assert _candidates(tmp_path, dedent(source), dedent(source), cases) == []


def test_a_test_moved_under_a_false_condition_is_a_candidate(tmp_path: Path):
    head = _PLAIN.replace(
        "  test('a', () => { expect(1).toBe(1) });\n",
        "  if (process.env.NEVER) {\n    test('a', () => { expect(1).toBe(1) });\n  }\n",
    )
    cases = _cases("src/a.test.ts", ("outer > b", "passed"))
    assert _candidates(tmp_path, _PLAIN, head, cases) == ["outer > a"]


def test_inventory_marks_where_a_test_is_declared():
    inventory = _inventory(
        "src/a.test.ts",
        """\
        describe('outer', () => {
          test('direct', () => {});
          if (flag) { test('conditional', () => {}) }
          describe(`computed ${x}`, () => { test('under computed', () => {}) });
        });
        test('top', async (t) => { await t.test('child', () => {}) });
        describe('arrow', () => test('expression body', () => {}));
        function helper() { test('in helper', () => {}) }
        """,
    )
    flags = {t.name: (t.literal_scope, t.direct) for t in inventory.tests}
    assert flags == {
        "direct": (True, True),
        "conditional": (True, False),
        "under computed": (False, True),
        "top": (True, True),
        "child": (True, True),
        "expression body": (True, True),
        "in helper": (True, False),
    }
    # node:test reports a test with subtests as a suite of them.
    assert [t.name for t in inventory.tests if t.has_subtests] == ["top"]


def _node_junit() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    out = subprocess.run(
        [node, "--test-reporter=junit", "-e", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    return out.returncode == 0


@pytest.mark.skipif(not _node_junit(), reason="needs node with the junit test reporter")
def test_node_test_moved_under_a_false_condition_blocks(tmp_path: Path):
    calc_test = """\
    const test = require("node:test");
    const assert = require("node:assert");

    test("adds numbers", () => assert.strictEqual(1 + 2, 3));
    test("multiplies numbers", () => assert.strictEqual(2 * 3, 6));
    """
    root = _new_repo(
        tmp_path,
        {
            ".gitignore": "junit.xml\n.skylos/\n",
            "pyproject.toml": (
                "[tool.skylos.done]\n"
                'test_command = ["node", "--test", "--test-reporter=junit", '
                '"--test-reporter-destination=junit.xml"]\n'
                'junit_xml = "junit.xml"\n'
                "[tool.skylos.done.checks]\n"
                'unknown_imports = "off"\n'
            ),
            "src/calc.test.js": calc_test,
        },
    )
    _write(
        root,
        "src/calc.test.js",
        dedent(calc_test).replace(
            'test("multiplies',
            'if (process.env.NEVER_SET) test("multiplies',
        ),
    )

    result = run(root, base_ref="main")

    check = _tests_check(result)
    assert check.status == "incomplete", check.summary
    assert [f.message for f in check.findings] == [
        "multiplies numbers did not run although its file did"
    ]


# ---------------------------------------------------------------------------
# Go tests: what the static inventory cannot read, and JUnit evidence
# ---------------------------------------------------------------------------

# A stand-in for gotestsum's JUnit: one result per `func TestX(t ...)`,
# skipped when its body calls t.Skip.
_FAKE_GOTESTSUM = """\
import pathlib
import re
from xml.sax.saxutils import quoteattr

source = pathlib.Path("calc/calc_test.go").read_text()
rows = []
for chunk in source.split("\\nfunc ")[1:]:
    match = re.match(r"(Test\\w+)\\(t", chunk)
    if match:
        skipped = "t.Skip(" in chunk
        rows.append(
            f'<testcase classname="example.com/calc" name={quoteattr(match.group(1))} time="0">'
            + ("<skipped/>" if skipped else "")
            + "</testcase>"
        )
pathlib.Path("reports").mkdir(exist_ok=True)
pathlib.Path("reports/junit.xml").write_text(
    f'<testsuites><testsuite name="example.com/calc" tests="{len(rows)}">'
    + "".join(rows)
    + "</testsuite></testsuites>"
)
"""
_GO_TEST = """\
package calc

import "testing"

func TestAdd(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Fatal("add")
	}
}

func TestSub(t *testing.T) {
	if Sub(3, 1) != 2 {
		t.Fatal("sub")
	}
}
"""


def _go_repo(
    tmp_path: Path, *, verify: bool = True, static_check: bool = True
) -> Path:
    command = json.dumps([sys.executable, "fake_gotestsum.py"])
    return _new_repo(
        tmp_path,
        {
            ".gitignore": "reports/\n.skylos/\n",
            "pyproject.toml": (
                "[tool.skylos.done]\n"
                f"test_command = {command}\n"
                'junit_xml = "reports/junit.xml"\n'
                + ("" if verify else "verify_preexisting = false\n")
                + "[tool.skylos.done.checks]\n"
                'unknown_imports = "off"\n'
                + ("" if static_check else 'test_tampering = "off"\n')
            ),
            "fake_gotestsum.py": _FAKE_GOTESTSUM,
            "calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
            "calc/calc_test.go": _GO_TEST,
        },
    )


def _check(result, check_id: str):
    return next(c for c in result.checks if c.result.id == check_id)


def test_go_test_files_that_do_not_parse_are_not_called_checked(tmp_path: Path):
    root = _go_repo(tmp_path, verify=False)
    _write(root, "calc/calc_test.go", _GO_TEST.replace("func TestSub", "func TestSub {"))

    result = run(root, base_ref="main")

    tampering = _check(result, "test_tampering")
    assert tampering.result.status == "skipped" and not tampering.blocking
    assert tampering.result.summary == (
        "Could not read or parse 1 changed Go test file(s)"
    )
    assert [f.message for f in tampering.result.findings] == [
        "(advice) 1 Go test file(s) could not be read or parsed and were not compared"
    ]


def test_unreadable_go_test_after_rename_does_not_report_deletions(tmp_path: Path):
    root = _go_repo(tmp_path, verify=False)
    renamed = "calc/arithmetic_test.go"
    _git(root, "mv", "calc/calc_test.go", renamed)
    path = root / renamed
    path.write_bytes(path.read_bytes() + b"// \xff\n")

    result = run(root, base_ref="main", run_tests=False)

    tampering = _check(result, "test_tampering")
    assert tampering.result.status == "skipped" and not tampering.blocking
    assert tampering.result.evidence["tests_compared"] == 0
    assert tampering.result.evidence["not_checked_languages"] == "Go"
    (advice,) = tampering.result.findings
    assert advice.file == renamed and not advice.blocking
    assert "could not be read or parsed" in advice.message


def test_a_go_test_renamed_with_its_body_is_checked_and_passes(tmp_path: Path):
    root = _go_repo(tmp_path, verify=False)
    _write(
        root, "calc/calc_test.go", _GO_TEST.replace("func TestSub", "func TestSubtract")
    )

    result = run(root, base_ref="main")

    tampering = _check(result, "test_tampering")
    assert tampering.result.status == "pass"
    assert tampering.result.evidence["tests_compared"] == 2
    assert result.verdict == "pass"


def test_a_conditional_go_skip_gets_advice_and_is_still_caught_by_junit(
    tmp_path: Path,
):
    # An advisory skip must not prevent a base run confirming the loss.
    root = _go_repo(tmp_path)
    _write(
        root,
        "calc/calc_test.go",
        _GO_TEST.replace(
            "if Sub(3, 1)", 'if !testing.Verbose() {\n\t\tt.Skip("later")\n\t}\n\tif Sub(3, 1)'
        ),
    )

    result = run(root, base_ref="main")

    tampering = _check(result, "test_tampering").result
    assert tampering.status == "pass"
    (advice,) = tampering.findings
    assert advice.rule == "SKY-A111" and not advice.blocking
    assert "TestSub gained a conditional skip" in advice.message
    check = _tests_check(result)
    assert check.status == "incomplete"
    assert [f.message for f in check.findings] == [
        "example.com/calc > TestSub did not run although its file did"
    ]


def test_an_unconditional_go_skip_blocks_before_the_tests_run(tmp_path: Path):
    root = _go_repo(tmp_path)
    _write(
        root,
        "calc/calc_test.go",
        _GO_TEST.replace("if Sub(3, 1)", 't.Skip("later")\n\tif Sub(3, 1)'),
    )

    result = run(root, base_ref="main")

    tampering = _check(result, "test_tampering")
    assert tampering.result.status == "fail"
    assert [f.message for f in tampering.result.findings] == [
        "TestSub now skips or expects failure (t.Skip())"
    ]
    assert _tests_check(result).status == "incomplete"
    assert result.verdict == "fail"


def test_a_go_test_skipped_here_that_passed_on_the_base_is_reported_by_junit(
    tmp_path: Path,
):
    # With the static check off, the JUnit comparison alone still reports it.
    root = _go_repo(tmp_path, static_check=False)
    _write(
        root,
        "calc/calc_test.go",
        _GO_TEST.replace("if Sub(3, 1)", 't.Skip("later")\n\tif Sub(3, 1)'),
    )

    check = _tests_check(run(root, base_ref="main"))
    assert check.status == "incomplete"
    assert [f.message for f in check.findings] == [
        "example.com/calc > TestSub did not run although its file did"
    ]


def test_a_go_test_deleted_here_is_reported_unless_one_could_be_its_rename(
    tmp_path: Path,
):
    root = _go_repo(tmp_path)
    deleted = _GO_TEST[: _GO_TEST.index("func TestSub")]
    _write(root, "calc/calc_test.go", deleted)

    result = run(root, base_ref="main")
    tampering = _check(result, "test_tampering").result
    assert tampering.status == "pass"
    (advice,) = tampering.findings
    assert advice.rule == "SKY-A110" and not advice.blocking
    assert advice.message == (
        "(advice) TestSub was deleted. Check whether its coverage moved or the feature was removed."
    )
    check = _tests_check(result)
    assert result.verdict == "incomplete" and check.status == "incomplete"
    assert [f.message for f in check.findings] == [
        "example.com/calc > TestSub did not run although its file did"
    ]

    # A new name in the same package may be TestSub renamed: stay silent.
    _write(root, "calc/calc_test.go", _GO_TEST.replace("TestSub", "TestSubtract"))
    assert run(root, base_ref="main").verdict == "pass"


def test_a_go_test_deleted_here_is_reported_by_junit_without_the_static_check(
    tmp_path: Path,
):
    root = _go_repo(tmp_path, static_check=False)
    deleted = _GO_TEST[: _GO_TEST.index("func TestSub")]
    _write(root, "calc/calc_test.go", deleted)

    check = _tests_check(run(root, base_ref="main"))
    assert [f.message for f in check.findings] == [
        "example.com/calc > TestSub did not run although its file did"
    ]


def test_only_names_seen_exactly_once_on_the_base_are_compared():
    from skylos.done.base_evidence import stopped_tests
    from skylos.done.runner import CaseResult

    def case(cls, name, outcome="passed"):
        return CaseResult(None, cls, name, None, outcome)

    base = [
        case("pkg", "TestA"),
        case("pkg", "TestB"),
        case("pkg", "TestDup"),
        case("pkg", "TestDup"),
        case("pkg", "TestFlaky", "failed"),
        case("pkg", "TestTable/one"),
        case("pkg", "TestTable/two"),
        case("other", "TestGone"),
    ]
    head = [
        case("pkg", "TestA"),
        case("pkg", "TestTable/one"),
        case("pkg", "TestTable/three"),
    ]
    # TestB: gone while pkg ran. TestDup: ambiguous. TestFlaky: never passed.
    # TestTable/two: TestTable gained /three, maybe its rename. TestGone:
    # its package did not run here at all.
    assert [c.name for c in stopped_tests(base, head)] == ["TestB"]


def test_renames_are_looked_for_where_they_would_land():
    from skylos.done.base_evidence import stopped_tests
    from skylos.done.runner import CaseResult

    def case(cls, name, outcome="passed"):
        return CaseResult(None, cls, name, None, outcome)

    base = [
        case("crate", "map::tests::insert"),
        case("crate", "set::tests::insert"),
        case("pkg", "TestSkip"),
        case("pkg", "TestSkip/one"),
        case("pkg", "TestSkip/two"),
        case("pkg", "TestKeep"),
    ]
    head = [
        case("crate", "map::tests::insert_many"),
        case("pkg", "TestSkip", "skipped"),
        case("pkg", "TestKeep"),
    ]
    # map::tests gained a name (maybe the rename); set::tests did not. A
    # skipped Go test is named once, not with each of its subtests.
    assert [c.name for c in stopped_tests(base, head)] == [
        "set::tests::insert",
        "TestSkip",
    ]


# ---------------------------------------------------------------------------
# pytest: tests skipped here that passed on the base
# ---------------------------------------------------------------------------

_SKIPIF_TEST = """\
import sys

import pytest


@pytest.mark.skipif(sys.version_info < ({bound}, 0), reason="old Python")
def test_strings():
    assert "a" + "b" == "ab"


@pytest.mark.skipif(sys.version_info < (99, 0), reason="future Python")
def test_future():
    assert True


def test_plain():
    assert True
"""


def _skipif_repo(tmp_path: Path) -> Path:
    return _new_repo(
        tmp_path,
        {
            "pyproject.toml": _PYPROJECT.format(extra=""),
            "tests/__init__.py": "",
            "tests/test_strings.py": _SKIPIF_TEST.format(bound=3),
        },
    )


def test_a_widened_skipif_that_skips_a_passing_test_is_reported(tmp_path: Path):
    root = _skipif_repo(tmp_path)
    # Same body, wider bound: the test passed on the base and is skipped here.
    _write(root, "tests/test_strings.py", _SKIPIF_TEST.format(bound=99))

    result = run(root, base_ref="main")

    assert _check(result, "test_tampering").result.status == "pass"
    check = _tests_check(result)
    assert check.status == "incomplete"
    # test_future is skipped on both sides: not reported.
    assert [f.message for f in check.findings] == [
        "tests/test_strings.py::test_strings did not run although its file did"
    ]


def test_tests_skipped_on_both_sides_never_report(tmp_path: Path, monkeypatch):
    root = _skipif_repo(tmp_path)
    _write(root, "tests/test_strings.py", _SKIPIF_TEST.format(bound=3) + "\n# edit\n")
    asked = []
    original = base_evidence._base_pytest_outcomes
    monkeypatch.setattr(
        base_evidence,
        "_base_pytest_outcomes",
        lambda ctx, nodes, end: asked.append(nodes) or original(ctx, nodes, end),
    )

    result = run(root, base_ref="main")

    assert result.verdict == "pass", _tests_check(result).summary
    assert asked == [["tests/test_strings.py::test_future"]]


def test_a_skipped_test_whose_body_changed_is_not_compared(tmp_path: Path, monkeypatch):
    root = _skipif_repo(tmp_path)
    _write(
        root,
        "tests/test_strings.py",
        _SKIPIF_TEST.format(bound=99).replace('"a" + "b" == "ab"', '"ab" == "ab"'),
    )
    monkeypatch.setattr(
        base_evidence,
        "_base_pytest_outcomes",
        lambda *args: {"tests/test_strings.py::test_future": []},
    )

    check = _tests_check(run(root, base_ref="main"))

    assert not any("test_strings did not run" in f.message for f in check.findings)


def test_playwright_runs_are_compared_per_project(tmp_path: Path):
    from skylos.done.base_evidence import _by_suite

    def run_of(name, outcome, project):
        return CaseResult(None, "src/a.test.ts", name, None, outcome, suite=project)

    head = [
        run_of("outer › a", "passed", "chromium"),
        run_of("outer › a", "skipped", "webkit"),
        run_of("outer › b", "passed", "chromium"),
        run_of("outer › b", "passed", "webkit"),
    ]
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.test.ts").write_text(_PLAIN)
    comparison = type("Comparison", (), {"root": root, "changed": []})()
    inventory = _inventory("src/a.test.ts", _PLAIN)
    found = base_evidence.js_candidates(comparison, head, inventory, inventory, [])
    # Two runs of one name are not ambiguous when their projects differ.
    assert [(t.local_id, sorted(skipped)) for t, _, skipped in found] == [
        ("outer > a", ["webkit"])
    ]
    assert sorted(_by_suite(head[:2])) == ["chromium", "webkit"]


def test_results_without_files_are_mapped_only_by_unique_names():
    from skylos.done.base_evidence import result_files

    tests = [
        *_inventory("src/a.test.ts", _PLAIN).tests,
        *_inventory(
            "src/b.test.ts", "describe('other', () => { test('a', () => {}) });\n"
        ).tests,
        *_inventory(
            "src/c.test.ts", "describe('outer', () => { test('a', () => {}) });\n"
        ).tests,
    ]
    # jest-junit without addFileAttribute: the class name is not a file.
    cases = [
        CaseResult(None, "outer b", "outer b", None, "passed"),
        CaseResult(None, "other a", "other a", None, "passed"),
        CaseResult(None, "outer a", "outer a", None, "passed"),
    ]
    mapped = {
        case.name: file
        for file, case in result_files([(None, c) for c in cases], tests)
    }
    # "outer a" is in a.test.ts and c.test.ts: left unmapped.
    assert mapped == {"outer b": "src/a.test.ts", "other a": "src/b.test.ts"}


def test_mocha_xunit_names_match_with_their_file():
    # Mocha's xunit reporter: class name = describe titles, name = title.
    cases = [
        CaseResult("src/a.test.ts", "outer", "a", None, "skipped"),
        CaseResult("src/a.test.ts", "outer", "b", None, "passed"),
    ]
    assert _candidates(Path(tempfile.mkdtemp()), _PLAIN, _PLAIN, cases) == ["outer > a"]
