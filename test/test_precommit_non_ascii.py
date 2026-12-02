import shutil
import subprocess

import pytest

from skylos import cli
from skylos.analyzer import _compute_git_diff_for_changed_file

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git required")

_REAL_RUN = subprocess.run


def _ascii_locale_run(*args, **kwargs):
    # Windows decodes text-mode output with the ANSI code page unless the
    # caller names an encoding. Forcing ASCII for those calls reproduces that
    # failure on any CI runner, whatever its own locale is.
    if kwargs.get("text") and "encoding" not in kwargs:
        kwargs["encoding"] = "ascii"
    return _REAL_RUN(*args, **kwargs)


def _git(repo, *args):
    _REAL_RUN(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo_with_cjk_change(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "app.py").write_bytes(b"def used():\n    return 1\n")
    (repo / "café.py").write_bytes(b"X = 1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / "app.py").write_bytes(
        "def used():\n    return 1\n\n\n# 中文註解 😀\nTOKEN = 'x'\n".encode()
    )
    (repo / "café.py").write_bytes(b"X = 1\nY = 2\n")
    _git(repo, "add", ".")
    monkeypatch.setattr(subprocess, "run", _ascii_locale_run)
    return repo


def test_cached_line_ranges_decode_non_ascii_content_and_paths(repo_with_cjk_change):
    ranges = cli._get_cached_changed_line_ranges(
        repo_with_cjk_change, ["app.py", "café.py"]
    )

    assert ranges is not None
    assert {(r["file"], r["start"], r["end"]) for r in ranges} == {
        ("app.py", 3, 6),
        ("café.py", 2, 2),
    }


def test_read_staged_text_keeps_cjk_text(repo_with_cjk_change):
    text = cli._read_staged_text(repo_with_cjk_change, "app.py")

    assert text is not None
    assert "# 中文註解 😀" in text


def test_git_context_diff_keeps_cjk_text(repo_with_cjk_change):
    diff = _compute_git_diff_for_changed_file(repo_with_cjk_change, "app.py", None)

    assert "+# 中文註解 😀" in diff
