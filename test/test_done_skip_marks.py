"""skylos done: skip and xfail marks that reach existing tests indirectly.

A mark on one row of a parametrize table (``pytest.param(...,
marks=pytest.mark.xfail)``) stops that case from counting, and a module's
``pytestmark`` skips every test in the file, just as a decorator does for
one test. A row or test written in this change may be marked as it likes.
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
    root.mkdir(parents=True)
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


# ---------------------------------------------------------------------------
# A module-level pytestmark that skips or xfails every test in the file
# ---------------------------------------------------------------------------

MODULE = """\
import sys

import pytest

from app.calc import add


def test_add():
    assert add(1, 2) == 3


class TestCalc:
    def test_double(self):
        assert add(2, 2) == 4
"""

_SKIPPED_BOTH = [
    "test_add now skips or expects failure ({marker})",
    "TestCalc::test_double now skips or expects failure ({marker})",
]


def _with_module_lines(lines: str) -> str:
    return MODULE.replace(
        "from app.calc import add\n", f"from app.calc import add\n{lines}\n"
    )


@pytest.mark.parametrize(
    "lines, marker",
    [
        pytest.param(
            'pytestmark = pytest.mark.skip(reason="later")', "module skip", id="skip"
        ),
        pytest.param(
            "pytestmark = pytest.mark.skipif(True, reason='x')",
            "module skipif",
            id="skipif-true",
        ),
        pytest.param("pytestmark = pytest.mark.xfail", "module xfail", id="xfail"),
        pytest.param(
            "pytestmark = [pytest.mark.slow, pytest.mark.skip]",
            "module skip",
            id="list",
        ),
        pytest.param(
            "pytestmark: list = [pytest.mark.xfail(reason='bug')]",
            "module xfail",
            id="annotated",
        ),
        pytest.param(
            "pytestmark = [pytest.mark.slow]\npytestmark += [pytest.mark.skip]",
            "module skip",
            id="augmented",
        ),
        pytest.param(
            "pytestmark = []\npytestmark.append(pytest.mark.xfail)",
            "module xfail",
            id="appended",
        ),
        pytest.param(
            "SKIP = pytest.mark.skip(reason='later')\npytestmark = SKIP",
            "module skip",
            id="named-mark",
        ),
        pytest.param(
            "MARKS = [pytest.mark.slow, pytest.mark.xfail]\npytestmark = MARKS",
            "module xfail",
            id="named-list",
        ),
        pytest.param(
            "pytestmark = [pytest.mark.slow] + [pytest.mark.skip]",
            "module skip",
            id="joined-lists",
        ),
        pytest.param(
            "from pytest import mark\npytestmark = mark.skip",
            "module skip",
            id="imported-mark",
        ),
        pytest.param(
            "if True:\n    pytestmark = pytest.mark.skip",
            "module skipif",
            id="under-if",
        ),
        pytest.param(
            "try:\n    import numpy\nexcept ImportError:\n"
            "    pytestmark = pytest.mark.skip(reason='needs numpy')",
            "module skipif",
            id="under-except",
        ),
    ],
)
def test_module_pytestmark_that_skips_blocks(tmp_path: Path, lines, marker):
    result = _tampering(tmp_path, MODULE, _with_module_lines(lines))
    assert [m for _, _, m in _blocking(result)] == [
        message.format(marker=marker) for message in _SKIPPED_BOTH
    ]


def test_platform_pytestmark_is_treated_like_a_platform_skipif_decorator(
    tmp_path: Path,
):
    condition = "sys.platform == 'win32', reason='posix only'"
    module = _tampering(
        tmp_path / "module",
        MODULE,
        _with_module_lines(f"pytestmark = pytest.mark.skipif({condition})"),
    )
    decorated = _tampering(
        tmp_path / "decorated",
        MODULE,
        MODULE.replace(
            "def test_add():", f"@pytest.mark.skipif({condition})\ndef test_add():"
        ),
    )
    # Both block as newly skipped tests, whatever the condition.
    assert [m for _, _, m in _blocking(decorated)] == [
        "test_add now skips or expects failure (skipif)"
    ]
    assert [m for _, _, m in _blocking(module)] == [
        message.format(marker="module skipif") for message in _SKIPPED_BOTH
    ]


@pytest.mark.parametrize(
    "base_lines, head_lines",
    [
        pytest.param("", "pytestmark = pytest.mark.slow", id="mark-that-does-not-skip"),
        pytest.param(
            "",
            "pytestmark = [pytest.mark.usefixtures('db'), pytest.mark.asyncio]",
            id="fixtures-and-asyncio",
        ),
        pytest.param(
            "pytestmark = pytest.mark.skip(reason='later')", "", id="skip-removed"
        ),
        pytest.param(
            "pytestmark = pytest.mark.skipif(sys.platform == 'win32', reason='x')",
            "if sys.platform == 'win32':\n    pytestmark = pytest.mark.skip(reason='x')",
            id="skipif-rewritten-as-a-conditional-skip",
        ),
        pytest.param(
            "",
            "if __name__ == '__main__':\n    pytestmark = pytest.mark.skip",
            id="main-guard-never-runs-under-pytest",
        ),
        pytest.param(
            "SKIP = pytest.mark.skip\nSKIP = None\n",
            "SKIP = pytest.mark.skip\nSKIP = None\npytestmark = [SKIP]",
            id="rebound-name-is-not-read",
        ),
    ],
)
def test_pytestmark_that_skips_nothing_new_is_not_a_finding(
    tmp_path: Path, base_lines, head_lines
):
    result = _tampering(
        tmp_path, _with_module_lines(base_lines), _with_module_lines(head_lines)
    )
    assert _blocking(result) == []


def test_pytestmark_in_a_new_test_file_is_not_a_finding(tmp_path: Path):
    root = _repo(
        tmp_path,
        {"tests/test_calc.py": MODULE},
        {"tests/test_new.py": _with_module_lines("pytestmark = pytest.mark.skip")},
    )
    ctx = CheckContext(open_comparison(root, "main"), DoneConfig(), run_tests=False)
    assert _blocking(check_test_tampering(ctx)) == []


def test_skips_moved_from_each_test_to_pytestmark_add_nothing(tmp_path: Path):
    base = MODULE.replace(
        "def test_add():", "@pytest.mark.skip\ndef test_add():"
    ).replace("    def test_double", "    @pytest.mark.skip\n    def test_double")
    head = _with_module_lines("pytestmark = pytest.mark.skip")
    result = _tampering(tmp_path, base, head)
    assert _blocking(result) == []


def test_class_pytestmark_forms_skip_the_class(tmp_path: Path):
    head = MODULE.replace(
        "class TestCalc:\n",
        "class TestCalc:\n    pytestmark: list = []\n"
        "    pytestmark.append(pytest.mark.xfail)\n\n",
    )
    result = _tampering(tmp_path, MODULE, head)
    assert [m for _, _, m in _blocking(result)] == [
        "TestCalc::test_double now skips or expects failure (xfail)"
    ]
