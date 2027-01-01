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
        assert data.count(b"\r") == data.count(b"\r\n")
    elif eol == b"\r":
        assert b"\n" not in data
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


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r"], ids=["lf", "crlf", "cr"])
def test_setup_refreshing_its_block_keeps_the_files_line_ending(tmp_path, eol):
    root = _git_repo(tmp_path)
    claude = root / "CLAUDE.md"
    original = (
        b"# Claude\n\n<!-- skylos:start -->\nold steps\n<!-- skylos:end -->\n\nTail.\n"
    )
    claude.write_bytes(original.replace(b"\n", eol))
    step = setup_cmd.write_agent_files(root, "origin/main")
    assert "updated" in step.text
    written = claude.read_bytes()
    assert b"old steps" not in written
    assert b"Tail." + eol in written
    assert written.endswith(b"<!-- skylos:end -->" + eol + eol + b"Tail." + eol)
    assert b"graph_relevant for the files you" in written
    _assert_line_ending(written, eol)


def test_refresh_preserves_mixed_line_breaks_after_the_end_marker(tmp_path):
    agents = tmp_path / "AGENTS.md"
    tail = b"<!-- skylos:end -->\r\n\nTail.\n"
    agents.write_bytes(b"# Agents\r\r<!-- skylos:start -->\rold steps\r" + tail)
    assert setup_cmd.write_agent_files(tmp_path, "origin/main").ok
    updated = agents.read_bytes()
    assert b"old steps" not in updated
    assert updated.endswith(tail)
    assert setup_cmd.write_agent_files(tmp_path, "origin/main").ok
    assert agents.read_bytes() == updated


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r"], ids=["lf", "crlf", "cr"])
def test_setup_agent_files_are_unchanged_when_run_twice(tmp_path, eol):
    root = _git_repo(tmp_path)
    agents = root / "AGENTS.md"
    agents.write_bytes(b"# Agents" + eol + eol + b"Notes." + eol)
    assert setup_cmd.write_agent_files(root, "origin/main").ok
    first = agents.read_bytes()
    assert first.endswith(b"<!-- skylos:end -->" + eol)
    assert setup_cmd.write_agent_files(root, "origin/main").ok
    assert agents.read_bytes() == first


@pytest.mark.parametrize(
    "original, separator, eol",
    [
        (b"# Agents\r\nNotes.\n", b"\r\n", b"\r\n"),
        (b"# Agents\nNotes.\r\n\r\n", b"", b"\n"),
        (b"# Agents\r\nNotes.\n\r\n", b"", b"\r\n"),
        (b"# Agents\nNotes.\r", b"\n\n", b"\n"),
    ],
)
def test_setup_counts_trailing_line_breaks_in_mixed_files(
    tmp_path, original, separator, eol
):
    agents = tmp_path / "AGENTS.md"
    agents.write_bytes(original)
    assert setup_cmd.write_agent_files(tmp_path, "origin/main").ok
    written = agents.read_bytes()
    assert written.startswith(original + separator + b"<!-- skylos:start -->" + eol)
    _assert_line_ending(written[len(original) :], eol)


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


@pytest.mark.parametrize("relative", [".gitignore", ".skylos/.gitignore"])
def test_git_recognizes_hook_entries_after_bare_cr(tmp_path, relative):
    root = _git_repo(tmp_path)
    ignore = root / relative
    ignore.parent.mkdir(exist_ok=True)
    prefix = b".skylos/" if relative == ".gitignore" else b""
    original = b"dist/\r" + prefix + b"cache/\r"
    ignore.write_bytes(original)
    assert install_hooks_cmd.ensure_gitignored(root)
    written = ignore.read_bytes()
    assert written.startswith(original + b"\n# Skylos")
    paths = [
        ".skylos/cache/x",
        ".skylos/agent-session.json",
        ".skylos/hook.log",
        ".skylos/receipts/latest.json",
        ".skylos/agent-traces/x",
    ]
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert result.stdout.splitlines() == paths
    assert install_hooks_cmd.ensure_gitignored(root) is None
    assert ignore.read_bytes() == written


def test_gitignore_repairs_a_trace_pattern_after_an_embedded_cr(tmp_path):
    root = _git_repo(tmp_path)
    ignore = root / ".gitignore"
    original = (
        b".skylos/cache/\r\n.skylos/agent-session.*\n.skylos/hook.log*\n"
        b".skylos/receipts/\n# local\r.skylos/agent-traces/\n"
    )
    ignore.write_bytes(original)
    assert install_hooks_cmd.ensure_gitignored(root)
    written = ignore.read_bytes()
    assert written.startswith(original + b"# Skylos")
    assert written.endswith(b"\r\n.skylos/agent-traces/\r\n")
    subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", "--", ".skylos/agent-traces/x"],
        cwd=root,
        check=True,
        timeout=10,
    )
