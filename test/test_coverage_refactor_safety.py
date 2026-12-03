import subprocess
from pathlib import Path

import pytest

from skylos.coverage.refactor import (
    REASON_FILE_RENAME,
    REASON_MOVED_BLOCK,
    REASON_SAME_LOGIC,
    REASON_SYMBOL_MOVED,
    detect_refactor_exemptions,
)


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )
    return result.stdout


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "Coverage Fixture")
    _git(tmp_path, "config", "user.email", "coverage@example.com")
    return tmp_path


def _commit(repo, *paths):
    _git(repo, "add", "--", *paths)
    _git(repo, "commit", "-m", "base")


def test_class_docstring_proof_does_not_exempt_a_changed_method(repo):
    source = repo / "cart.py"
    code = (
        'class Cart:\n    """Old docs."""\n\n    def price(self):\n        return 10\n'
    )
    source.write_text(code, encoding="utf-8")
    _commit(repo, "cart.py")

    source.write_text(code.replace("Old docs", "New docs"), encoding="utf-8")
    exemptions = detect_refactor_exemptions(repo, "main", {"cart.py": {2}})
    assert exemptions.reason_for("cart.py", 2) == REASON_SAME_LOGIC

    source.write_text(
        code.replace("Old docs", "New docs").replace("return 10", "return 20"),
        encoding="utf-8",
    )
    exemptions = detect_refactor_exemptions(repo, "main", {"cart.py": {2, 5}})
    assert exemptions.reason_for("cart.py", 5) is None


def test_class_move_can_exempt_unchanged_method_but_keeps_changed_method(repo):
    old = repo / "old.py"
    new = repo / "new.py"
    code = (
        "class Cart:\n"
        "    def unchanged(self):\n"
        "        return 5\n"
        "\n"
        "    def price(self):\n"
        "        return 10\n"
    )
    old.write_text(code + "\nold_anchor = 1\n", encoding="utf-8")
    new.write_text("new_anchor = 2\n", encoding="utf-8")
    _commit(repo, "old.py", "new.py")
    old.write_text("old_anchor = 1\n", encoding="utf-8")
    new.write_text(
        "new_anchor = 2\n\n" + code.replace("return 10", "return 20"),
        encoding="utf-8",
    )

    exemptions = detect_refactor_exemptions(repo, "main", {"new.py": set(range(3, 9))})

    assert exemptions.reason_for("new.py", 5) == REASON_SYMBOL_MOVED
    assert exemptions.reason_for("new.py", 8) is None


@pytest.mark.parametrize(
    ("suffix", "body"),
    [
        (
            ".py",
            "def value():\n    subtotal = 1\n    tax = 2\n    return subtotal + tax\n",
        ),
        (".go", "package pkg\nconst a = 1\nconst b = 2\nconst c = 3\n"),
    ],
)
def test_file_rename_does_not_let_a_second_copy_claim_the_same_source(
    repo, suffix, body
):
    old, renamed, copy = (name + suffix for name in ("old", "a_renamed", "z_copy"))
    (repo / old).write_text(body, encoding="utf-8")
    _commit(repo, old)
    _git(repo, "mv", old, renamed)
    (repo / copy).write_text(body, encoding="utf-8")
    _git(repo, "add", "--", copy)
    name_status = _git(repo, "diff", "-M", "--name-status", "main")
    assert f"R100\t{old}\t{renamed}" in name_status
    assert f"A\t{copy}" in name_status

    lines = set(range(1, len(body.splitlines()) + 1))
    exemptions = detect_refactor_exemptions(repo, "main", {renamed: lines, copy: lines})

    assert exemptions.reason_counts == {REASON_FILE_RENAME: len(lines)}
    assert exemptions.exempt_lines.get(copy) is None


def test_moved_blocks_compare_whitespace_inside_string_literals(repo):
    old = repo / "one.go"
    new = repo / "other file.go"
    package = "package pkg\n"
    block = 'const a = "a  b"\nconst b = 2\nconst c = 3\n'
    old.write_text(package + block, encoding="utf-8")
    new.write_text(package, encoding="utf-8")
    _commit(repo, old.name, new.name)
    old.write_text(package, encoding="utf-8")
    changed = {new.name: {2, 3, 4}}

    new.write_text(package + block, encoding="utf-8")
    exemptions = detect_refactor_exemptions(repo, "main", changed)
    assert exemptions.reason_counts == {REASON_MOVED_BLOCK: 3}

    new.write_text(package + block.replace("a  b", "a b"), encoding="utf-8")
    exemptions = detect_refactor_exemptions(repo, "main", changed)
    assert exemptions.total_lines == 0


def test_moved_python_symbol_with_changed_global_stays_in_coverage(repo):
    old = repo / "old.py"
    new = repo / "new.py"
    body = "def rate():\n    subtotal = PRICE + 1\n    taxed = subtotal + 2\n    return taxed\n"
    old.write_text("PRICE = 1\n\n" + body, encoding="utf-8")
    new.write_text("PRICE = 2\n", encoding="utf-8")
    _commit(repo, old.name, new.name)
    old.write_text("PRICE = 1\n", encoding="utf-8")
    new.write_text("PRICE = 2\n\n" + body, encoding="utf-8")

    exemptions = detect_refactor_exemptions(repo, "main", {new.name: {3, 4, 5, 6}})

    assert exemptions.total_lines == 0


def test_refactor_proof_handles_git_patches_with_windows_1252_bytes(repo):
    source = repo / "component.js"
    source.write_bytes(b'export const greeting = "caf\xe9";\n')
    _commit(repo, source.name)
    source.write_bytes(b'export const greeting = "th\xe9";\n')

    exemptions = detect_refactor_exemptions(repo, "main", {source.name: {1}})

    assert exemptions.total_lines == 0
