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


def _findings(root: Path, *, base: str = "main"):
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "change")
    ctx = CheckContext(open_comparison(root, base), DoneConfig())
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


SHADOWED_TESTS = dedent(
    """\
    import pytest

    from shop.pricing import discount


    @pytest.mark.parametrize("percent", [0, 10, 20, 30])
    def test_discount(percent):
        assert discount(100, percent) == 100 - percent


    @pytest.mark.parametrize("percent", [0, 10, 20])
    def test_discount(percent):
        assert discount(100, percent) == 100 - percent


    class TestPricing:
        @pytest.mark.parametrize("percent", [0, 25, 50, 75])
        def test_discount(self, percent):
            assert discount(100, percent) == 100 - percent

        @pytest.mark.parametrize("percent", [0, 25, 50])
        def test_discount(self, percent):
            assert discount(100, percent) == 100 - percent
    """
)


@pytest.fixture
def shadowed_repo(repo: Path) -> Path:
    _write(repo, "tests/test_pricing.py", SHADOWED_TESTS)
    _git(repo, "add", "--", "tests/test_pricing.py")
    _git(repo, "commit", "-qm", "add shadowed Python test definitions")
    return repo


def test_shadowed_python_tests_stay_quiet_on_unrelated_changes(shadowed_repo: Path):
    _write(shadowed_repo, "shop/pricing.py", CODE + "\nCURRENCY = 'USD'\n")

    result, findings = _findings(shadowed_repo, base="HEAD~1")

    assert result.status == "pass"
    assert result.evidence["tests_compared"] == 2
    assert findings == []


@pytest.mark.parametrize(
    ("cases", "test_name"),
    [("[0, 10, 20]", "test_discount"), ("[0, 25, 50]", "TestPricing::test_discount")],
)
def test_lost_cases_in_an_active_python_test_still_block(
    shadowed_repo: Path, cases: str, test_name: str
):
    _write(shadowed_repo, "tests/test_pricing.py", SHADOWED_TESTS.replace(cases, "[0]"))

    result, findings = _findings(shadowed_repo, base="HEAD~1")

    assert result.status == "fail"
    assert [(rule, blocking, message) for rule, _, blocking, message in findings] == [
        ("SKY-A110", True, f"{test_name} went from 3 to 1 parametrize cases")
    ]


def test_a_later_fixture_can_replace_an_active_python_test(repo: Path):
    _write(
        repo,
        "tests/test_pricing.py",
        TESTS + "\n@pytest.fixture\ndef test_discount_half():\n    return 25.0\n",
    )

    result, findings = _findings(repo)

    assert result.status == "fail"
    assert [(rule, blocking, message) for rule, _, blocking, message in findings] == [
        ("SKY-A110", True, "test_discount_half was deleted; no test with the same body exists now")
    ]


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


def _rename_everywhere(root: Path, *, test_edit=lambda text: text) -> None:
    _write(root, "shop/pricing.py", CODE.replace("calc_total", "compute_total"))
    _write(root, "tests/test_pricing.py", test_edit(TESTS.replace("calc_total", "compute_total")))


def test_a_test_that_only_follows_a_code_rename_gets_no_advice(repo: Path):
    _rename_everywhere(repo)

    result, findings = _findings(repo)

    assert result.status == "pass"
    assert findings == []
    assert result.evidence["rewritten"] == 1  # still paired, just not reported


def test_a_renamed_test_with_another_edit_still_gets_advice(repo: Path):
    _rename_everywhere(repo, test_edit=lambda text: text.replace("== 6.0", "== 6"))

    _, findings = _findings(repo)

    assert [(rule, blocking) for rule, _, blocking, _ in findings] == [("SKY-A110", False)]
    assert "renamed to test_compute_total_sums_lines and edited" in findings[0][3]


def test_a_rename_only_in_the_test_still_gets_advice(repo: Path):
    # The code keeps calc_total; the test now calls something else.
    _write(repo, "shop/pricing.py", CODE + "\n\ndef compute_total(lines):\n    return 0\n")
    _write(repo, "tests/test_pricing.py", TESTS.replace("calc_total", "compute_total"))

    _, findings = _findings(repo)

    assert any(rule == "SKY-A110" for rule, *_ in findings)


PARAMETRIZED = dedent(
    """\
    @pytest.mark.parametrize(("percent", "expected"), [(0, 50.0), (50, 25.0)])
    def test_discount(percent, expected):
        assert discount(50.0, percent) == expected
    """
)


def _merged_into_one(text: str) -> str:
    start = text.index("def test_discount_none")
    return text[:start] + PARAMETRIZED


def test_tests_merged_into_one_parametrized_test_are_one_message(repo: Path):
    _write(repo, "tests/test_pricing.py", _merged_into_one(TESTS))

    result, findings = _findings(repo)

    assert result.status == "pass"
    assert [message for *_, message in findings] == [
        (
            "(advice) test_discount_none and test_discount_half were merged into "
            "test_discount; check that it still tests the same behaviour"
        )
    ]


def test_tests_merged_into_a_new_file_name_that_file_once(repo: Path):
    _write(repo, "tests/test_pricing.py", TESTS[: TESTS.index("def test_discount_none")])
    _write(repo, "tests/test_discount.py", "import pytest\n\nfrom shop.pricing import discount\n\n\n" + PARAMETRIZED)

    _, findings = _findings(repo)

    assert [message for *_, message in findings] == [
        (
            "(advice) test_discount_none and test_discount_half were merged into "
            "tests/test_discount.py::test_discount; check that it still tests the same behaviour"
        )
    ]
