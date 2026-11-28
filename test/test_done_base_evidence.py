"""Base runtime evidence for ``tests_pass``: computed parametrize totals
counted by the base's own pytest collection."""

from __future__ import annotations

import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done import base_evidence
from skylos.done.engine import run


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


def test_base_collection_reads_only_the_base_checkout(tmp_path: Path, monkeypatch):
    root = _cases_repo(tmp_path)
    _write(root, "tests/helpers.py", _HELPERS.format(values="0"))
    seen = {}
    original = base_evidence._base_case_ids

    def spy(ctx, tests, budget_end):
        totals = original(ctx, tests, budget_end)
        seen.update(totals or {})
        return totals

    monkeypatch.setattr(base_evidence, "_base_case_ids", spy)

    run(root, base_ref="main")

    assert {key: sorted(ids) for key, ids in seen.items()} == {
        "tests/test_values.py::test_values": [
            "test_values[0]",
            "test_values[1]",
            "test_values[2]",
        ]
    }
