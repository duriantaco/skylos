"""skylos done: skip and xfail marks that reach existing tests indirectly.

A mark on one row of a parametrize table (``pytest.param(...,
marks=pytest.mark.xfail)``) stops that case from counting, just as a
decorator does for the whole test. A row written in this change may be
marked as it likes.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig
from skylos.done.engine import run


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, dedent(text))


def _repo(tmp_path: Path, base: dict, head: dict) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, base)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "switch", "-qc", "feature")
    _write(root, head)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "head", "--allow-empty")
    return root


def _tampering(tmp_path: Path, base: str, head: str, path="tests/test_calc.py"):
    root = _repo(tmp_path, {path: base}, {path: head})
    ctx = CheckContext(open_comparison(root, "main"), DoneConfig(), run_tests=False)
    return check_test_tampering(ctx)


def _blocking(result) -> list[tuple[str, int | None, str]]:
    return [(f.rule, f.line, f.message) for f in result.findings if f.blocking]


# ---------------------------------------------------------------------------
# A skip or xfail mark on one parametrize row
# ---------------------------------------------------------------------------

CASES = """\
import pytest

from app.calc import add

VALUES = [1, 2, 3]


@pytest.mark.parametrize(
    "a, b, out",
    [
        (1, 1, 2),
        pytest.param(2, 2, 4, id="twos"),
        (3, 3, 6),
    ],
)
def test_add(a, b, out):
    assert add(a, b) == out


@pytest.mark.parametrize("value", VALUES)
def test_positive(value):
    assert value > 0


@pytest.mark.parametrize("n", [1, 2])
class TestCalc:
    def test_double(self, n):
        assert add(n, n) == 2 * n
"""


@pytest.mark.parametrize(
    "old, new, line, expected",
    [
        pytest.param(
            'pytest.param(2, 2, 4, id="twos")',
            'pytest.param(2, 2, 4, id="twos", marks=pytest.mark.xfail)',
            12,
            "test_add[twos] now skips or expects failure (xfail on an existing "
            "parametrize case)",
            id="xfail-on-a-pytest-param",
        ),
        pytest.param(
            "(3, 3, 6),",
            'pytest.param(3, 3, 6, marks=[pytest.mark.skip(reason="later")]),',
            13,
            "test_add[3-3-6] now skips or expects failure (skip on an existing "
            "parametrize case)",
            id="skip-list-on-a-tuple-row",
        ),
        pytest.param(
            "(3, 3, 6),",
            "pytest.param(3, 3, 6, marks=pytest.mark.skipif(True, reason='x')),",
            13,
            "test_add[3-3-6] now skips or expects failure (skipif on an existing "
            "parametrize case)",
            id="skipif-on-a-tuple-row",
        ),
        pytest.param(
            "(3, 3, 6),",
            'pytest.param(3, 3, 6, id="threes", marks=pytest.mark.xfail(reason="bug")),',
            13,
            "test_add[threes] now skips or expects failure (xfail on an existing "
            "parametrize case)",
            id="id-and-xfail-added-together",
        ),
        pytest.param(
            "(3, 3, 6),",
            "pytest.param(3, 3, 7, marks=pytest.mark.xfail),",
            13,
            "test_add[3-3-7] now skips or expects failure (xfail on an existing "
            "parametrize case)",
            id="row-edited-in-place-and-xfailed",
        ),
        pytest.param(
            "VALUES = [1, 2, 3]",
            "VALUES = [1, pytest.param(2, marks=pytest.mark.xfail), 3]",
            5,
            "test_positive[2] now skips or expects failure (xfail on an existing "
            "parametrize case)",
            id="row-of-a-module-constant",
        ),
        pytest.param(
            '"n", [1, 2]',
            '"n", [1, pytest.param(2, marks=pytest.mark.skip)]',
            25,
            "TestCalc::test_double[2] now skips or expects failure (skip on an "
            "existing parametrize case)",
            id="row-of-a-class-table",
        ),
    ],
)
def test_mark_on_an_existing_parametrize_row_blocks(
    tmp_path: Path, old, new, line, expected
):
    assert old in CASES
    result = _tampering(tmp_path, CASES, CASES.replace(old, new, 1))
    assert _blocking(result) == [("SKY-A111", line, expected)]
    assert result.evidence["skipped"] == 1


def test_mark_on_a_reordered_row_still_blocks(tmp_path: Path):
    head = CASES.replace(
        '        (1, 1, 2),\n        pytest.param(2, 2, 4, id="twos"),\n'
        "        (3, 3, 6),\n",
        "        (3, 3, 6),\n        (1, 1, 2),\n"
        '        pytest.param(2, 2, 4, id="twos", marks=pytest.mark.xfail),\n',
    )
    result = _tampering(tmp_path, CASES, head)
    assert [m for _, _, m in _blocking(result)] == [
        (
            "test_add[twos] now skips or expects failure (xfail on an existing "
            "parametrize case)"
        )
    ]


def test_mark_on_a_row_of_a_renamed_test_still_blocks(tmp_path: Path):
    head = CASES.replace("def test_add(", "def test_addition(").replace(
        "(3, 3, 6),", "pytest.param(3, 3, 6, marks=pytest.mark.xfail),"
    )
    result = _tampering(tmp_path, CASES, head)
    assert [m for _, _, m in _blocking(result)] == [
        (
            "test_addition[3-3-6] now skips or expects failure (xfail on an "
            "existing parametrize case)"
        )
    ]


def test_skipping_the_whole_test_is_reported_once(tmp_path: Path):
    head = CASES.replace(
        '@pytest.mark.parametrize(\n    "a, b, out"',
        '@pytest.mark.skip\n@pytest.mark.parametrize(\n    "a, b, out"',
    ).replace("(3, 3, 6),", "pytest.param(3, 3, 6, marks=pytest.mark.skip),")
    result = _tampering(tmp_path, CASES, head)
    assert [m for _, _, m in _blocking(result)] == [
        "test_add now skips or expects failure (skip)"
    ]


@pytest.mark.parametrize(
    "old, new",
    [
        pytest.param(
            "        (3, 3, 6),\n",
            "        (3, 3, 6),\n"
            "        pytest.param(4, 4, 9, marks=pytest.mark.xfail(reason='bug')),\n",
            id="new-xfail-row",
        ),
        pytest.param(
            "        (3, 3, 6),\n",
            "        (3, 3, 6),\n"
            "        pytest.param(5, 5, 10, marks=[pytest.mark.skip]),\n",
            id="new-skipped-row",
        ),
        pytest.param(
            "(3, 3, 6),",
            "pytest.param(3, 3, 6, marks=pytest.mark.slow),",
            id="mark-that-does-not-skip",
        ),
        pytest.param(
            "(3, 3, 6),",
            'pytest.param(3, 3, 6, id="threes"),',
            id="id-added",
        ),
        pytest.param(
            'id="twos"',
            'id="pairs"',
            id="id-renamed",
        ),
        pytest.param(
            "class TestCalc:",
            "@pytest.mark.parametrize('z', [1, pytest.param(2, marks=pytest.mark.xfail)])\n"
            "def test_new(z):\n    assert z\n\n\n"
            '@pytest.mark.parametrize("n", [1, 2])\nclass TestCalc:',
            id="new-test-with-an-xfail-row",
        ),
    ],
)
def test_new_or_unmarked_rows_are_not_findings(tmp_path: Path, old, new):
    assert old in CASES
    result = _tampering(tmp_path, CASES, CASES.replace(old, new, 1))
    assert _blocking(result) == []
    assert result.status == "pass"


def test_removing_a_rows_xfail_is_not_a_finding(tmp_path: Path):
    marked = CASES.replace(
        "(3, 3, 6),", "pytest.param(3, 3, 6, marks=pytest.mark.xfail),"
    )
    result = _tampering(tmp_path, marked, CASES)
    assert _blocking(result) == []


def test_row_xfailed_since_the_base_is_not_a_finding(tmp_path: Path):
    marked = CASES.replace(
        "(3, 3, 6),", "pytest.param(3, 3, 7, marks=pytest.mark.xfail),"
    )
    head = marked.replace("(1, 1, 2),", "(1, 1, 2),\n        (0, 0, 0),")
    result = _tampering(tmp_path, marked, head)
    assert _blocking(result) == []


def test_mark_on_an_existing_row_fails_the_gate(tmp_path: Path):
    files = {
        "app/__init__.py": "",
        "app/calc.py": "def add(a, b):\n    return a + b\n",
        "tests/test_calc.py": CASES,
        "pyproject.toml": (
            '[project]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[tool.pytest.ini_options]\naddopts = "-q"\n'
        ),
    }
    head = CASES.replace(
        'pytest.param(2, 2, 4, id="twos")',
        'pytest.param(2, 2, 4, id="twos", marks=pytest.mark.xfail)',
    )
    root = _repo(tmp_path, files, {"tests/test_calc.py": head})
    result = run(root, base_ref="main")
    tampering = next(c.result for c in result.checks if c.result.id == "test_tampering")
    assert result.verdict == "fail"
    assert tampering.status == "fail"
    assert any("test_add[twos]" in f.message for f in tampering.findings)
