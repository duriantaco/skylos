import subprocess
from pathlib import Path

import pytest

from skylos.core.gate_outcome import evaluate_gate
from skylos.duplication import DuplicationOptions, evaluate_duplication
from skylos.duplication.models import DuplicationLimitExceeded


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "Duplication Fixture")
    _git(tmp_path, "config", "user.email", "fixture@example.com")
    return tmp_path


def _commit_base(repo: Path) -> None:
    _git(repo, "add", "--", *(file.name for file in repo.iterdir() if file.is_file()))
    _git(repo, "commit", "-m", "base")


def _new_code_gate(repo: Path, *, min_lines: int, min_tokens: int) -> dict:
    return evaluate_duplication(
        repo,
        diff_base="main",
        max_new_duplication=0,
        options=DuplicationOptions(
            min_lines=min_lines, min_tokens=min_tokens, min_new_lines=0
        ),
    )


def test_local_rename_that_creates_first_duplicate_counts_as_new(repo: Path):
    body = (
        "    total = 1\n"
        "    total += total * 2\n"
        "    total -= total // 3\n"
        "    total += len(str(total))\n"
        "    total *= total - 1\n"
        "    return total\n"
    )
    (repo / "older.py").write_text("def earlier():\n" + body, encoding="utf-8")
    changed = repo / "current.py"
    changed.write_text(
        "def current():\n" + body.replace("total", "amount"), encoding="utf-8"
    )
    _commit_base(repo)
    assert _new_code_gate(repo, min_lines=5, min_tokens=22)["total_blocks"] == 0

    changed.write_text("def current():\n" + body, encoding="utf-8")
    result = _new_code_gate(repo, min_lines=5, min_tokens=22)
    assert result["status"] == "fail"
    assert result["new_code"]["duplicated_lines"] == 6
    assert result["new_code"]["exempted_refactor_lines"] == 0


def _write_go(repo: Path, name: str, source: str) -> None:
    (repo / name).write_text("package sample\n\n" + source, encoding="utf-8")


def test_exact_move_that_joins_two_short_spans_creates_new_duplicate(repo: Path):
    first = "const alpha = 4\nconst bravo = 10\nconst charlie = 13\n"
    second = "const delta = 14\nconst echo = 20\nconst foxtrot = 31\n"
    _write_go(repo, "old.go", first)
    _write_go(repo, "destination.go", second)
    _write_go(repo, "existing.go", second + first)
    _commit_base(repo)
    assert _new_code_gate(repo, min_lines=6, min_tokens=14)["total_blocks"] == 0

    _write_go(repo, "old.go", "")
    _write_go(repo, "destination.go", second + first)
    result = _new_code_gate(repo, min_lines=6, min_tokens=14)
    assert result["status"] == "fail"
    assert result["new_code"]["duplicated_lines"] == 3
    assert result["new_code"]["exempted_refactor_lines"] == 0


@pytest.mark.parametrize("add_new_counterpart", [False, True])
def test_shifted_old_partner_and_new_partner_are_tracked_separately(
    repo: Path, add_new_counterpart: bool
):
    block = "".join(f"const item{i} = {i}\n" for i in range(6))
    old_tail = "var marker = 11\n"
    dest_head = "const earlier = 42\n"
    _write_go(repo, "old.go", block + old_tail)
    _write_go(repo, "destination.go", dest_head)
    _write_go(repo, "old_partner.go", block)
    if add_new_counterpart:
        _write_go(repo, "new_partner.go", block.replace("item3 = 3", "item3 = 99"))
    _commit_base(repo)
    assert _new_code_gate(repo, min_lines=6, min_tokens=20)["total_blocks"] == 1

    _write_go(repo, "old.go", old_tail)
    _write_go(repo, "destination.go", dest_head + block)
    _write_go(repo, "old_partner.go", "var inserted = 98\n" + block)
    if add_new_counterpart:
        _write_go(repo, "new_partner.go", block)

    result = _new_code_gate(repo, min_lines=6, min_tokens=20)
    new_code = result["new_code"]
    if add_new_counterpart:
        assert result["status"] == "fail"
        assert new_code["duplicated_lines"] == 7
        assert new_code["exempted_refactor_lines"] == 0
    else:
        assert result["status"] == "pass"
        assert new_code["duplicated_lines"] == 0
        assert new_code["refactor_breakdown"] == {"moved_block": 6}


def test_exact_decimal_threshold_equality_passes_overall_and_new_code(repo: Path):
    _git(repo, "commit", "--allow-empty", "-m", "base")
    block = "".join(f"block_{i} = {i}\n" for i in range(23))
    for name in ("a.py", "b.py", "c.py"):
        (repo / name).write_text(block, encoding="utf-8")
    (repo / "unique.py").write_text(
        "".join(f"padding_{i} = {i}\n" for i in range(306)), encoding="utf-8"
    )
    result = evaluate_duplication(
        repo, diff_base="main", max_duplication=18.4, max_new_duplication=18.4
    )
    assert result["status"] == "pass"
    for section in ("overall", "new_code"):
        assert result[section]["duplicated_lines"] == 69
        assert result[section]["total_lines"] == 375


def test_unrelated_move_does_not_dilute_newly_duplicated_lines(repo: Path):
    moved = "".join(f"const move{i} = {i}\n" for i in range(6))
    copied = "".join(f"const copy{i} = {i}\n" for i in range(6))
    initial = "const anchor = 100\n"
    _write_go(repo, "old.go", moved)
    _write_go(repo, "destination.go", initial)
    _write_go(repo, "source.go", copied)
    _commit_base(repo)

    _write_go(repo, "old.go", "")
    _write_go(repo, "destination.go", initial + moved)
    _write_go(repo, "copy.go", copied)
    result = evaluate_duplication(
        repo,
        diff_base="main",
        max_new_duplication=75,
        options=DuplicationOptions(min_lines=6, min_tokens=20, min_new_lines=0),
    )
    assert result["status"] == "fail"
    new_code = result["new_code"]
    assert new_code["raw_percent"] == 50
    assert new_code["percent"] == 100
    assert new_code["refactor_breakdown"] == {"moved_block": 6}


def test_match_limit_reports_unavailable_density(tmp_path: Path, monkeypatch):
    def raise_match_limit(*args, **kwargs):
        raise DuplicationLimitExceeded("Duplication comparison limit reached")

    monkeypatch.setattr(
        "skylos.duplication.evaluate.find_duplicates", raise_match_limit
    )
    result = evaluate_duplication(tmp_path, max_duplication=0)
    assert result["status"] == "incomplete"
    assert result["overall"]["duplicated_lines"] is None
    assert result["errors"] == ["Duplication comparison limit reached"]
    assert evaluate_gate({"duplication": result}, {}).exit_code() == 2
