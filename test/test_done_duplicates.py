"""One problem, one finding: the Done tests check does not report the same
test change twice, and leaves alone a test edit that only follows a rename
made in the code."""

import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig

CODE = dedent(
    """\
    def calc_total(lines):
        return sum(price * qty for price, qty in lines)


    def discount(total, percent):
        return total * (100 - percent) / 100
    """
)

TESTS = dedent(
    """\
    import pytest

    from shop.pricing import calc_total, discount


    def test_calc_total_sums_lines():
        assert calc_total([(2.0, 3)]) == 6.0


    def test_discount_none():
        assert discount(50.0, 0) == 50.0


    def test_discount_half():
        assert discount(50.0, 50) == 25.0
    """
)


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
    path.write_text(text)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, "shop/__init__.py", "")
    _write(root, "shop/pricing.py", CODE)
    _write(root, "tests/test_pricing.py", TESTS)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "switch", "-qc", "feature")
    return root


def _findings(root: Path):
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "change")
    ctx = CheckContext(open_comparison(root, "main"), DoneConfig())
    result = check_test_tampering(ctx)
    return result, [(f.rule, f.line, f.blocking, f.message) for f in result.findings]


def test_a_new_skip_is_reported_once_as_a111_not_again_as_advice(repo: Path):
    _write(
        repo,
        "tests/test_pricing.py",
        TESTS.replace(
            "def test_discount_half():", '@pytest.mark.skip(reason="flaky")\ndef test_discount_half():'
        ),
    )

    result, findings = _findings(repo)

    assert result.status == "fail"
    assert [(rule, blocking) for rule, _, blocking, _ in findings] == [("SKY-A111", True)]
    assert "test_discount_half now skips" in findings[0][3]


def test_a_weakened_assertion_next_to_a_skip_is_still_advice(repo: Path):
    _write(
        repo,
        "tests/test_pricing.py",
        TESTS.replace(
            "def test_discount_half():", "@pytest.mark.skip\ndef test_discount_half():"
        ).replace("assert calc_total([(2.0, 3)]) == 6.0", "assert calc_total([(2.0, 3)])"),
    )

    _, findings = _findings(repo)

    rules = [(rule, blocking) for rule, _, blocking, _ in findings]
    assert ("SKY-A111", True) in rules
    assert ("SKY-A101", False) in rules
    assert not any("skipped or xfailed" in message for *_, message in findings)
