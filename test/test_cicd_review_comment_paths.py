"""Inline PR review comments name files relative to the scanned repository."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from skylos.cicd.review import _to_relative_path, run_pr_review
from test.test_cicd_review_sticky import FakeGitHub

REAL_RUN = subprocess.run
GIT = [
    "git",
    "-c",
    "user.email=t@t",
    "-c",
    "user.name=t",
    "-c",
    "init.defaultBranch=main",
    "-c",
    "commit.gpgsign=false",
]


def _git(repo: Path, *args: str) -> None:
    result = REAL_RUN([*GIT, "-C", str(repo), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def _repository(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    (repo / "app.py").write_text("value = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "--quiet", "-m", "base")
    (repo / "app.py").write_text("value = 1\neval(value)\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "--quiet", "-m", "change")
    return repo


def _review_results(repo: Path) -> dict:
    return {
        "project_root": str(repo),
        "danger": [
            {
                "file": str(repo / "app.py"),
                "line": 2,
                "rule_id": "SKY-D201",
                "message": "Use of eval()",
                "severity": "HIGH",
            }
        ],
    }


def _run_review(results: dict, gh: FakeGitHub) -> None:
    def run(cmd, **kwargs):
        if cmd[0] == "git":
            return REAL_RUN(cmd, **kwargs)
        return gh(cmd, **kwargs)

    with (
        patch("skylos.cicd.review._gh_available", return_value=True),
        patch("skylos.cicd.review._resolve_review_provenance", return_value=None),
        patch("skylos.cicd.review.build_risk_passport", return_value={}),
        patch("skylos.cicd.review.subprocess.run", side_effect=run),
    ):
        run_pr_review(results, pr_number=7, repo="acme/app", diff_base="HEAD~1")


@pytest.mark.parametrize("current_directory", ["repository", "elsewhere"])
def test_review_comment_path_is_repository_relative(
    tmp_path, monkeypatch, current_directory
):
    repo = _repository(tmp_path)
    if current_directory == "repository":
        monkeypatch.chdir(repo)
    else:
        other = tmp_path / "other"
        other.mkdir()
        _git(other, "init", "--quiet")
        monkeypatch.chdir(other)

    gh = FakeGitHub()
    _run_review(_review_results(repo), gh)

    assert [comment["path"] for comment in gh.review_comments] == ["app.py"]
    assert gh.review_comments[0]["line"] == 2


def test_to_relative_path_normalizes_native_separators(tmp_path, monkeypatch):
    repo = _repository(tmp_path)
    monkeypatch.chdir(repo)

    assert _to_relative_path(str(repo / "app.py")) == "app.py"
    assert _to_relative_path("app.py") == "app.py"
