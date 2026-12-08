import json
import os
import shutil
import subprocess
import sys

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


def _git(repo, *args, stdin=None):
    return _REAL_RUN(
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
        input=stdin,
    ).stdout


@pytest.fixture
def repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "core.quotePath", "true")
    return repo


@pytest.fixture
def repo_with_cjk_change(repo, monkeypatch):
    (repo / "app.py").write_bytes(b"def used():\n    return 1\n")
    (repo / "café.py").write_bytes(b"X = 1\n")
    _git(repo, "add", "--", "app.py", "café.py")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / "app.py").write_bytes(
        "def used():\n    return 1\n\n\n# 中文註解 😀\nTOKEN = 'x'\n".encode()
    )
    (repo / "café.py").write_bytes(b"X = 1\nY = 2\n")
    _git(repo, "add", "--", "app.py", "café.py")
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


def test_changed_file_discovery_keeps_non_ascii_paths(repo_with_cjk_change):
    repo = repo_with_cjk_change
    untracked = repo / "新增文件.py"
    untracked.write_bytes(b"Z = 3\n")

    files = cli.get_git_changed_files(repo)

    assert repo / "app.py" in files
    assert repo / "café.py" in files
    assert untracked in files


def test_per_file_diff_keeps_cp1252_and_utf8_lines(repo, monkeypatch):
    path = repo / "app.ts"
    path.write_bytes("// Status – ready\n".encode("cp1252"))
    _git(repo, "add", "--", path.name)
    _git(repo, "commit", "-q", "-m", "base")
    path.write_bytes("// 中文註解 😀\n".encode())
    _git(repo, "add", "--", path.name)
    monkeypatch.setattr(subprocess, "run", _ascii_locale_run)

    diff = _compute_git_diff_for_changed_file(repo, path.name, None)

    assert "-// Status – ready\n+// 中文註解 😀\n" in diff


def _precommit_findings(repo, monkeypatch, capsys):
    monkeypatch.setattr(
        sys, "argv", ["skylos", "agent", "pre-commit", str(repo), "--format", "json"]
    )
    monkeypatch.setattr(subprocess, "run", _ascii_locale_run)
    with pytest.raises(SystemExit) as exc_info:
        cli.main()

    captured = capsys.readouterr()
    assert exc_info.value.code == 1, captured.out + captured.err
    assert "Traceback" not in captured.err
    return json.loads(captured.out)


def test_precommit_checks_only_staged_lines_in_unicode_path_with_space(
    repo, monkeypatch, capsys
):
    path = repo / "café space.py"
    unchanged = "old_password = 'bamboo-cloud-paper-wind'\n\n# Labels\n"
    path.write_bytes(unchanged.encode("utf-8"))
    _git(repo, "add", "--", path.name)
    _git(repo, "commit", "-q", "-m", "base")
    path.write_bytes(
        (unchanged + "# 中文註解 😀\npassword = 'violet-moon-orchid-river'\n").encode(
            "utf-8"
        )
    )
    _git(repo, "add", "--", path.name)
    path.write_bytes((unchanged + "# Working copy\nlabel = 'draft'\n").encode("utf-8"))

    findings = _precommit_findings(repo, monkeypatch, capsys)

    assert [
        (finding["file"], finding["line"])
        for finding in findings
        if finding["rule_id"] == "SKY-L014"
    ] == [(path.name, 5)]


def test_cached_diff_and_staged_blob_support_cp1252_typescript(repo, monkeypatch):
    path = repo / "app.ts"
    source = "// Status – ready\nexport const status = 'ready';\n"
    path.write_bytes(source.encode("cp1252"))
    _git(repo, "add", "--", path.name)
    monkeypatch.setattr(subprocess, "run", _ascii_locale_run)

    assert cli._get_cached_changed_line_ranges(repo, [path.name]) == [
        {"file": path.name, "start": 1, "end": 2}
    ]
    assert cli._read_staged_text(repo, path.name) == source


def test_read_staged_typescript_keeps_bom_encoded_utf16_text(repo, monkeypatch):
    path = repo / "app.ts"
    source = "// 中文註解 😀\nexport const status = 'ready';\n"
    path.write_bytes(source.encode("utf-16"))
    _git(repo, "add", "--", path.name)
    monkeypatch.setattr(subprocess, "run", _ascii_locale_run)

    assert cli._read_staged_text(repo, path.name) == source


@pytest.mark.skipif(os.name != "posix", reason="requires byte-oriented Git paths")
def test_precommit_lists_source_alongside_non_utf8_git_path(repo, monkeypatch, capsys):
    path = repo / "app.py"
    path.write_bytes(b"password = 'violet-moon-orchid-river'\n")
    _git(repo, "add", "--", path.name)
    blob = _git(repo, "hash-object", "-w", "--stdin", stdin=b"data\n").strip()
    _git(
        repo,
        "update-index",
        "-z",
        "--index-info",
        stdin=b"100644 " + blob + b"\tartifact-\xe9.bin\0",
    )

    findings = _precommit_findings(repo, monkeypatch, capsys)

    assert any(
        finding["rule_id"] == "SKY-L014"
        and finding["file"] == path.name
        and finding["line"] == 1
        for finding in findings
    )
