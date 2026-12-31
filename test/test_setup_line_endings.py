"""Check that `skylos setup` keeps the line endings of the files it edits."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from skylos.commands import install_hooks_cmd, setup_cmd


def _git_repo(tmp_path: Path) -> Path:
    root = tmp_path / "shop"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def _assert_line_ending(data: bytes, eol: bytes) -> None:
    if eol == b"\r\n":
        assert data.count(b"\n") == data.count(b"\r\n")
    else:
        assert b"\r" not in data


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_setup_agent_files_follow_the_files_line_ending(tmp_path, eol):
    root = _git_repo(tmp_path)
    agents = root / "AGENTS.md"
    agents.write_bytes(b"# Agents" + eol + eol + b"Notes." + eol)
    step = setup_cmd.write_agent_files(root, "origin/main")
    assert step.ok
    written = agents.read_bytes()
    assert written.startswith(b"# Agents" + eol + eol + b"Notes." + eol + eol)
    assert b"<!-- skylos:start -->" + eol in written
    _assert_line_ending(written, eol)


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_setup_refreshing_its_block_keeps_the_files_line_ending(tmp_path, eol):
    root = _git_repo(tmp_path)
    claude = root / "CLAUDE.md"
    claude.write_bytes(
        b"# Claude" + eol + eol + b"<!-- skylos:start -->" + eol + b"old steps" + eol
        + b"<!-- skylos:end -->" + eol + eol + b"Tail." + eol
    )
    step = setup_cmd.write_agent_files(root, "origin/main")
    assert "updated" in step.text
    written = claude.read_bytes()
    assert b"old steps" not in written
    assert b"Tail." + eol in written
    assert b"graph_relevant for the files you" in written
    _assert_line_ending(written, eol)


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_setup_agent_files_are_unchanged_when_run_twice(tmp_path, eol):
    root = _git_repo(tmp_path)
    agents = root / "AGENTS.md"
    agents.write_bytes(b"# Agents" + eol + eol + b"Notes." + eol)
    setup_cmd.write_agent_files(root, "origin/main")
    first = agents.read_bytes()
    setup_cmd.write_agent_files(root, "origin/main")
    assert agents.read_bytes() == first


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_setup_done_table_follows_the_pyproject_line_ending(tmp_path, eol):
    root = _git_repo(tmp_path)
    (root / "tests").mkdir()
    (root / "tests" / "test_shop.py").write_bytes(
        b"def test_total():" + eol + b"    assert 1 + 1 == 2" + eol
    )
    pyproject = root / "pyproject.toml"
    pyproject.write_bytes(
        b"[project]" + eol + b'name = "shop"' + eol + b'version = "0"' + eol
    )
    step = setup_cmd.write_done_table(root)
    assert "[tool.skylos.done]" in step.text
    written = pyproject.read_bytes()
    assert b"[tool.skylos.done]" + eol in written
    assert b"test_budget_seconds = 300" + eol in written
    _assert_line_ending(written, eol)


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_install_hooks_gitignore_follows_the_files_line_ending(tmp_path, eol):
    root = _git_repo(tmp_path)
    gitignore = root / ".gitignore"
    gitignore.write_bytes(b"dist/" + eol + b"build/" + eol)
    note = install_hooks_cmd.ensure_gitignored(root)
    assert note is not None and ".gitignore" in note
    written = gitignore.read_bytes()
    assert written.startswith(b"dist/" + eol + b"build/" + eol)
    assert b".skylos/cache/" + eol in written
    _assert_line_ending(written, eol)
