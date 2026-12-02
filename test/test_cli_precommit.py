import json
import subprocess
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

import skylos.cli as cli


_INJECTED_DIFF_GUARDS = frozenset({"--no-ext-diff", "--no-textconv"})


@pytest.fixture(autouse=True)
def _no_repo_filters():
    """These fakes replace ``subprocess.run`` wholesale, which would also feed
    the hardened helper's filter-config inspection. Stub it to "no filters
    configured"; the real inspection and its command-execution guard are
    covered by ``test_git_repo_config_exec.py``.
    """
    with patch(
        "skylos.core.git_safety.content_filter_config_overrides",
        return_value=(),
    ):
        yield


def _git_args(cmd):
    """Subcommand + args from a command built by the ``git_safety`` helpers.

    Strips the safety prefix (``git`` plus global flags and ``-c`` overrides)
    and the injected ``--no-ext-diff``/``--no-textconv`` so these fakes can
    assert on the Git subcommand without pinning the hardening flags.
    """
    if not cmd or cmd[0] != "git":
        return list(cmd)
    i = 1
    while i < len(cmd):
        if cmd[i] == "-c":
            i += 2
            continue
        if cmd[i].startswith("--"):
            i += 1
            continue
        break
    return [arg for arg in cmd[i:] if arg not in _INJECTED_DIFF_GUARDS]


def test_agent_pre_commit_does_not_block_an_exact_reviewed_finding(
    tmp_path, monkeypatch
):
    from skylos.analyzer import analyze
    from skylos.constants import parse_exclude_folders
    from skylos.core import review_decisions

    cloud_cache = tmp_path / "cloud-review-cache"
    local_cache = tmp_path / "local-review-cache"
    monkeypatch.setattr(
        review_decisions,
        "_cache_root",
        lambda value=None: Path(value) if value is not None else cloud_cache,
    )
    monkeypatch.setattr(
        review_decisions,
        "_local_cache_root",
        lambda value=None: Path(value) if value is not None else local_cache,
    )
    for key in (
        "CI",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_JOB",
        "CI_PIPELINE_ID",
        "BUILD_BUILDID",
        "CIRCLE_WORKFLOW_ID",
        "BUILD_TAG",
    ):
        monkeypatch.delenv(key, raising=False)

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    source = repo / "app.py"
    source.write_text(
        "def save_report():\n"
        "    path = input('path: ')\n"
        "    open(path, 'w').write('data')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)

    excludes = list(parse_exclude_folders(use_defaults=True))
    raw = analyze(
        [str(source.resolve())],
        conf=80,
        enable_secrets=True,
        enable_danger=True,
        enable_quality=True,
        enable_ai_defects=True,
        exclude_folders=excludes,
        changed_files={str(source.resolve())},
        grep_verify=False,
        include_review_context=True,
    )
    result = json.loads(raw) if isinstance(raw, str) else raw
    findings = review_decisions.annotate_result_identities(result, repo)["danger"]
    assert {finding["rule_id"] for finding in findings} == {"SKY-D215", "SKY-D324"}
    for index, finding in enumerate(findings, 1):
        review_decisions.record_local_decision(
            repo,
            {
                "decision_id": f"precommit-reviewed-{index}",
                "fingerprint_version": finding["fingerprint_version"],
                "stable_fingerprint": finding["stable_fingerprint"],
                "context_hash": finding["context_hash"],
                "rule_revision": finding["rule_revision"],
                "rule_id": finding["rule_id"],
                "file_path": finding["file_path"],
                "line_number": finding["line"],
                "disposition": "false_positive",
                "reason": "validated path handling is intentional",
                "created_at": "2026-09-12T00:00:00Z",
                "language": finding["language"],
                "symbol": finding["symbol"],
                "section": finding["section"],
                "category": "SECURITY",
            },
        )

    # Leave the reviewed unsafe bytes in the index, then diverge the worktree.
    # The command must build identities from its checkout-index snapshot rather
    # than the safe worktree file.
    source.write_text(
        "def save_report():\n"
        "    path = 'report.txt'\n"
        "    open(path, 'w').write('data')\n",
        encoding="utf-8",
    )

    real_run_analyze = cli.run_analyze
    analyze_calls = []

    def capture_analyze(*args, **kwargs):
        analyze_calls.append(dict(kwargs))
        return real_run_analyze(*args, **kwargs)

    console = Mock()
    monkeypatch.setattr(cli, "run_analyze", capture_analyze)
    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    assert len(analyze_calls) == 1
    assert "include_review_proofs" not in analyze_calls[0]
    assert ".vscode" in analyze_calls[0]["exclude_folders"]
    assert ".vscode" not in analyze_calls[0]["config_exclude_folders"]
    assert "node_modules" in analyze_calls[0]["config_exclude_folders"]
    rendered = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "SKY-D215" not in rendered
    assert "SKY-D324" not in rendered
    assert "No staged security" in rendered
    assert "Using staged git snapshot for exact commit results" in rendered


def test_agent_pre_commit_scans_only_staged_source_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / "notes.txt").write_text("hello\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"app.py\0notes.txt\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -3 +3 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [
            {
                "rule_id": "SKY-D201",
                "file": "app.py",
                "line": 3,
                "severity": "HIGH",
                "message": "SQL injection",
            },
            {
                "rule_id": "SKY-D202",
                "file": "other.py",
                "line": 9,
                "severity": "HIGH",
                "message": "Command injection",
            },
        ],
        "quality": [],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with patch("skylos.cli.run_analyze") as mock_analyze:

            def fake_analyze(*args, **kwargs):
                kwargs["progress_callback"](1, 1, Path(repo / "app.py"))
                return json.dumps(result)

            mock_analyze.side_effect = fake_analyze
            with pytest.raises(SystemExit) as exc_info:
                cli.main()

    assert exc_info.value.code == 1
    assert mock_analyze.call_args.args[0] == [str((repo / "app.py").resolve())]
    assert mock_analyze.call_args.kwargs["changed_files"] == {
        str((repo / "app.py").resolve())
    }
    assert mock_analyze.call_args.kwargs["grep_verify"] is False

    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Commit check:" in printed
    assert (
        "Checks security, secrets, and high-signal quality regressions on production source/config."
        in printed
    )
    assert "Commit check progress:" in printed
    assert "[1/1] app.py" in printed
    assert "app.py:3" in printed
    assert "other.py" not in printed
    assert "issue(s) found in staged files" in printed
    assert "Full repo and diff-aware enforcement run in CI." in printed
    assert "fix the issues below and commit again" in printed
    assert "hook blocked the commit before Git created a new commit" in printed


def test_agent_pre_commit_reports_ai_defects(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def handler(token):\n    return validate_token(token)\n",
        encoding="utf-8",
    )

    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -2 +2 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [],
        "ai_defects": [
            {
                "rule_id": "SKY-L012",
                "file": "app.py",
                "line": 2,
                "severity": "CRITICAL",
                "message": "Call to 'validate_token()' but this function is never defined.",
            }
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    assert mock_analyze.call_args.kwargs["enable_ai_defects"] is True
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "1 AI defect" in printed
    assert "app.py:2" in printed
    assert "validate_token" in printed


def test_agent_pre_commit_includes_staged_config_files(tmp_path):
    from skylos.core.review_context import review_context_is_valid

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("SAFE_VALUE=1\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b".env\0", returncode=0)
    cached_diff = Mock(
        stdout=(b"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n"),
        returncode=0,
    )
    staged_blob = Mock(stdout=b"API_KEY=test\n", returncode=0)
    seen_ctx = {}
    seen_review_context = {}

    def fake_scan_ctx(ctx, **kwargs):
        seen_ctx["lines"] = list(ctx["lines"])
        return []

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return Mock(stdout=b"", returncode=0)
        if _git_args(cmd) == ["show", ":.env"]:
            return staged_blob
        raise AssertionError(f"Unexpected command: {cmd}")

    def capture_review_decisions(result, *args, **kwargs):
        seen_review_context.update(result["analysis_summary"]["review_context"])
        return result

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze") as mock_analyze,
        patch("skylos.rules.secrets.scan_ctx", side_effect=fake_scan_ctx),
        patch("skylos.core.baseline.load_baseline", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(True, False),
        ),
        patch(
            "skylos.core.review_decisions.apply_trusted_review_decisions",
            side_effect=capture_review_decisions,
        ),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    mock_analyze.assert_not_called()
    assert "".join(seen_ctx["lines"]) == "API_KEY=test\n"
    assert review_context_is_valid(seen_review_context)
    assert seen_review_context["scope"]["kind"] == "precommit_staged_manual"
    assert seen_review_context["options"]["enabled_categories"] == ["secrets"]

    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "reviewing 1 config staged file(s)" in printed
    assert "Checks secrets only." in printed
    assert "Running secrets check only." in printed
    assert (
        "No staged security, reliability, secrets, quality, or AI-defect issues"
        in printed
    )


@pytest.mark.parametrize(
    ("status_stdout", "status_returncode"),
    [(b" M .env\0", 0), (b"", 1)],
)
def test_agent_pre_commit_manual_review_context_fails_open_without_staged_snapshot(
    tmp_path, status_stdout, status_returncode
):
    from skylos.core.review_context import review_context_is_valid

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("WORKTREE_VALUE=1\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b".env\0", returncode=0)
    cached_diff = Mock(
        stdout=b"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n",
        returncode=0,
    )
    dirty_status = Mock(stdout=status_stdout, returncode=status_returncode)
    staged_blob = Mock(stdout=b"API_KEY=staged\n", returncode=0)
    failed_checkout = Mock(stdout="", stderr="checkout failed", returncode=1)
    seen_review_context = {}

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return dirty_status
        if _git_args(cmd)[:3] == ["checkout-index", "--all", "--force"]:
            return failed_checkout
        if _git_args(cmd) == ["show", ":.env"]:
            return staged_blob
        raise AssertionError(f"Unexpected command: {cmd}")

    def capture_review_decisions(result, *args, **kwargs):
        seen_review_context.update(result["analysis_summary"]["review_context"])
        return result

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.rules.secrets.scan_ctx", return_value=[]),
        patch("skylos.core.baseline.load_baseline", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(True, False),
        ),
        patch(
            "skylos.core.review_decisions.apply_trusted_review_decisions",
            side_effect=capture_review_decisions,
        ),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    assert not review_context_is_valid(seen_review_context)
    assert seen_review_context["complete"] is False
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Exact staged snapshot unavailable" in printed


def test_agent_pre_commit_static_review_context_fails_open_without_staged_snapshot(
    tmp_path,
):
    from skylos.core.review_context import (
        REVIEW_CONTEXT_SCHEMA,
        review_context_is_valid,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    source = repo / "app.py"
    source.write_text("print('worktree')\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    dirty_status = Mock(stdout=b" M app.py\0", returncode=0)
    failed_checkout = Mock(stdout="", stderr="checkout failed", returncode=1)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "unused_parameters": [],
        "unused_files": [],
        "danger": [],
        "quality": [],
        "ai_defects": [],
        "secrets": [],
        "custom_rules": [],
        "analysis_summary": {
            "review_context": {
                "schema": "skylos.analysis-review-context.v1",
                "complete": True,
                "context_hash": "worktree-context-that-must-not-be-trusted",
            }
        },
    }
    seen_review_context = {}

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return dirty_status
        if _git_args(cmd)[:3] == ["checkout-index", "--all", "--force"]:
            return failed_checkout
        raise AssertionError(f"Unexpected command: {cmd}")

    def capture_review_decisions(scan_result, *args, **kwargs):
        seen_review_context.update(scan_result["analysis_summary"]["review_context"])
        return scan_result

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as scan,
        patch("skylos.core.baseline.load_baseline", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(True, False),
        ),
        patch(
            "skylos.core.review_decisions.apply_trusted_review_decisions",
            side_effect=capture_review_decisions,
        ),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    scan.assert_called_once()
    assert not review_context_is_valid(seen_review_context)
    assert seen_review_context == {
        "schema": REVIEW_CONTEXT_SCHEMA,
        "complete": False,
    }


def test_agent_pre_commit_scans_staged_cross_layer_manifest(tmp_path):
    repo = tmp_path / "repo"
    deploy = repo / "deploy"
    deploy.mkdir(parents=True)
    (repo / "app.py").write_text("app.run(debug=True)\n", encoding="utf-8")
    manifest = deploy / "rendered.yaml"
    manifest.write_text("kind: Ingress\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"deploy/rendered.yaml\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/deploy/rendered.yaml b/deploy/rendered.yaml\n"
            b"--- a/deploy/rendered.yaml\n"
            b"+++ b/deploy/rendered.yaml\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "reliability": [
            {
                "rule_id": "SKY-DEP003",
                "file": str(repo / "app.py"),
                "line": 1,
                "severity": "MEDIUM",
                "message": "External Ingress reaches reload mode.",
                "related_locations": [
                    {
                        "file": str(manifest),
                        "start_line": 1,
                        "end_line": 1,
                    }
                ],
            }
        ],
        "quality": [],
        "ai_defects": [],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as scan,
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    assert scan.call_args.args[0] == str(repo)
    assert scan.call_args.kwargs["changed_files"] == {str(manifest.resolve())}
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "1 reliability" in printed
    assert "External Ingress reaches reload mode" in printed


def test_agent_pre_commit_uses_staged_snapshot_for_untracked_source_changes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('working tree')\n", encoding="utf-8")
    (repo / "other.py").write_text("print('other')\n", encoding="utf-8")

    snapshot_root = tmp_path / "snapshot"
    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -3 +3 @@\n"
        ),
        returncode=0,
    )
    dirty_status = Mock(stdout=b"?? other.py\0", returncode=0)
    checkout = Mock(stdout="", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [
            {
                "rule_id": "SKY-D201",
                "file": str((snapshot_root / "app.py").resolve()),
                "line": 3,
                "severity": "HIGH",
                "message": "SQL injection",
            }
        ],
        "quality": [],
        "secrets": [],
    }

    class FakeTempDir:
        def __init__(self, path):
            self.name = str(path)

        def cleanup(self):
            pass

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return dirty_status
        if _git_args(cmd)[:3] == ["checkout-index", "--all", "--force"]:
            snapshot_root.mkdir()
            (snapshot_root / "app.py").write_text(
                "print('staged snapshot')\n", encoding="utf-8"
            )
            (snapshot_root / "other.py").write_text(
                "print('snapshot other')\n", encoding="utf-8"
            )
            return checkout
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch(
            "skylos.cli.tempfile.TemporaryDirectory",
            return_value=FakeTempDir(snapshot_root),
        ),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    assert mock_analyze.call_args.args[0] == [str((snapshot_root / "app.py").resolve())]
    assert mock_analyze.call_args.kwargs["changed_files"] == {
        str((snapshot_root / "app.py").resolve())
    }

    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Using staged git snapshot for exact commit results." in printed
    assert "app.py:3" in printed
    assert str(snapshot_root) not in printed


def test_agent_pre_commit_reports_skipped_unsupported_staged_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / "logo.png").write_bytes(b"png")

    console = Mock()
    staged = Mock(stdout=b"app.py\0logo.png\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Skipped 1 unsupported staged file(s)." in printed


def test_agent_pre_commit_handles_only_unsupported_staged_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "notes.md").write_text("# hi\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"notes.md\0", returncode=0)

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.subprocess.run", return_value=staged),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "No staged source or config files to analyze" in printed
    assert "skipped 1 unsupported staged file(s)" in printed.lower()


def test_agent_pre_commit_scans_staged_test_files_for_secrets_only(tmp_path):
    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "test_rules.py").write_text(
        "def test_ok():\n    pass\n", encoding="utf-8"
    )

    console = Mock()
    staged = Mock(stdout=b"test/test_rules.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/test/test_rules.py b/test/test_rules.py\n"
            b"--- a/test/test_rules.py\n"
            b"+++ b/test/test_rules.py\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    staged_blob = Mock(stdout=b"def test_ok():\n    pass\n", returncode=0)
    seen_ignore_tests = []

    def fake_scan_ctx(ctx, *, ignore_tests=True, **kwargs):
        seen_ignore_tests.append(ignore_tests)
        return []

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return Mock(stdout=b"", returncode=0)
        if _git_args(cmd) == ["show", ":test/test_rules.py"]:
            return staged_blob
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.rules.secrets.scan_ctx", side_effect=fake_scan_ctx),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    assert seen_ignore_tests == [False]
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "reviewing 1 test staged file(s)" in printed
    assert "Checks secrets only." in printed
    assert "Staged test files are secrets-only in local commit checks." in printed
    assert (
        "No staged security, reliability, secrets, quality, or AI-defect issues"
        in printed
    )


def test_agent_pre_commit_scans_staged_benchmark_files_for_secrets_only(tmp_path):
    repo = tmp_path / "repo"
    (repo / "benchmarks/agent_review" / "fixtures").mkdir(parents=True)
    bench_file = repo / "benchmarks/agent_review" / "fixtures" / "demo" / "app.py"
    bench_file.parent.mkdir(parents=True)
    bench_file.write_text("def demo():\n    pass\n", encoding="utf-8")

    console = Mock()
    staged = Mock(
        stdout=b"benchmarks/agent_review/fixtures/demo/app.py\0",
        returncode=0,
    )
    cached_diff = Mock(
        stdout=(
            b"diff --git a/benchmarks/agent_review/fixtures/demo/app.py "
            b"b/benchmarks/agent_review/fixtures/demo/app.py\n"
            b"--- a/benchmarks/agent_review/fixtures/demo/app.py\n"
            b"+++ b/benchmarks/agent_review/fixtures/demo/app.py\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    staged_blob = Mock(stdout=b"def demo():\n    pass\n", returncode=0)
    seen_ignore_tests = []

    def fake_scan_ctx(ctx, *, ignore_tests=True, **kwargs):
        seen_ignore_tests.append(ignore_tests)
        return []

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return Mock(stdout=b"", returncode=0)
        if _git_args(cmd) == ["show", ":benchmarks/agent_review/fixtures/demo/app.py"]:
            return staged_blob
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.rules.secrets.scan_ctx", side_effect=fake_scan_ctx),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    assert seen_ignore_tests == [False]
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "reviewing 1 benchmark staged file(s)" in printed
    assert "Checks secrets only." in printed
    assert "Staged benchmark files are secrets-only in local commit checks." in printed
    assert (
        "No staged security, reliability, secrets, quality, or AI-defect issues"
        in printed
    )


def test_agent_pre_commit_scans_staged_test_files_for_secrets_alongside_source(
    tmp_path,
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / "test").mkdir()
    (repo / "test" / "test_rules.py").write_text(
        "API_KEY='real-secret'\n",
        encoding="utf-8",
    )

    console = Mock()
    staged = Mock(stdout=b"app.py\0test/test_rules.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n"
            b"--- a/app.py\n"
            b"+++ b/app.py\n"
            b"@@ -1 +1 @@\n"
            b"diff --git a/test/test_rules.py b/test/test_rules.py\n"
            b"--- a/test/test_rules.py\n"
            b"+++ b/test/test_rules.py\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    staged_blob = Mock(stdout=b"API_KEY='real-secret'\n", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    def fake_scan_ctx(ctx, *, ignore_tests=True, **kwargs):
        assert ctx["relpath"] == "test/test_rules.py"
        assert ignore_tests is False
        return [
            {
                "rule_id": "SKY-S101",
                "file": "test/test_rules.py",
                "line": 1,
                "severity": "CRITICAL",
                "message": "Potential OpenAI secret detected",
            }
        ]

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        if _git_args(cmd) == ["show", ":test/test_rules.py"]:
            return staged_blob
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("skylos.rules.secrets.scan_ctx", side_effect=fake_scan_ctx),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    assert mock_analyze.call_args.args[0] == [str((repo / "app.py").resolve())]
    assert mock_analyze.call_args.kwargs["changed_files"] == {
        str((repo / "app.py").resolve()),
        str((repo / "test" / "test_rules.py").resolve()),
    }
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Potential OpenAI secret detected" in printed
    assert "test/test_rules.py:1" in printed
    assert "Staged test files are secrets-only in local commit checks." in printed


def test_agent_pre_commit_filters_non_regression_findings_to_changed_lines(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -3 +3 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [
            {
                "rule_id": "SKY-D201",
                "file": "app.py",
                "line": 3,
                "severity": "HIGH",
                "message": "SQL injection",
            }
        ],
        "quality": [
            {
                "rule_id": "SKY-Q001",
                "file": "app.py",
                "line": 40,
                "severity": "HIGH",
                "message": "Old whole-file noise",
            },
            {
                "rule_id": "SKY-L021",
                "file": "app.py",
                "line": 80,
                "severity": "HIGH",
                "message": "Security control regression: TLS verification downgraded from verify=True to verify=False",
            },
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "app.py:3" in printed
    assert "TLS verification downgraded" in printed
    assert "Old whole-file noise" not in printed


def test_agent_pre_commit_deletion_only_diffs_drop_whole_file_noise(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n"
            b"--- a/app.py\n"
            b"+++ b/app.py\n"
            b"@@ -3,1 +3,0 @@\n"
            b"-dangerous_call()\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-Q001",
                "file": "app.py",
                "line": 40,
                "severity": "HIGH",
                "message": "Old whole-file noise",
            },
            {
                "rule_id": "SKY-L021",
                "file": "app.py",
                "line": 3,
                "severity": "HIGH",
                "message": "Security control regression: validation call was removed",
            },
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "validation call was removed" in printed
    assert "Old whole-file noise" not in printed


def test_agent_pre_commit_suppresses_structural_quality_noise_locally(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "taskflow.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"taskflow.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/taskflow.py b/taskflow.py\n"
            b"--- a/taskflow.py\n"
            b"+++ b/taskflow.py\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-Q301",
                "file": "taskflow.py",
                "line": 1,
                "severity": "MEDIUM",
                "message": "Function is 54 lines long (limit: 50).",
            },
            {
                "rule_id": "SKY-Q302",
                "file": "taskflow.py",
                "line": 1,
                "severity": "LOW",
                "message": "String literal 'result' repeated 3 times (threshold: 3).",
            },
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "non-blocking quality finding(s)" in printed
    assert (
        "No staged security, reliability, secrets, quality, or AI-defect issues"
        in printed
    )
    assert "Function is 54 lines long" not in printed


def test_agent_pre_commit_blocks_high_severity_quality_findings(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("password = 'secret'\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"app.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-L014",
                "file": "app.py",
                "line": 1,
                "severity": "HIGH",
                "message": "Hardcoded credential in 'password'.",
            },
            {
                "rule_id": "SKY-Q301",
                "file": "app.py",
                "line": 1,
                "severity": "MEDIUM",
                "message": "Function is 54 lines long (limit: 50).",
            },
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 1
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "1 issue(s) found in staged files" in printed
    assert "1 quality" in printed
    assert "Hardcoded credential" in printed
    assert "Function is 54 lines long" not in printed


def test_agent_pre_commit_suppresses_advisory_architecture_findings(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "module.py").write_text("def run():\n    return 1\n", encoding="utf-8")

    console = Mock()
    staged = Mock(stdout=b"module.py\0", returncode=0)
    cached_diff = Mock(
        stdout=(
            b"diff --git a/module.py b/module.py\n"
            b"--- a/module.py\n"
            b"+++ b/module.py\n"
            b"@@ -1 +1 @@\n"
        ),
        returncode=0,
    )
    unstaged = Mock(stdout=b"", returncode=0)
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-Q802",
                "advisory": True,
                "file": "module.py",
                "line": 1,
                "severity": "HIGH",
                "message": "Module is far from the Main Sequence.",
            }
        ],
        "secrets": [],
    }

    def fake_run(cmd, **kwargs):
        if _git_args(cmd) == ["diff", "--cached", "--name-only", "-z"]:
            return staged
        if _git_args(cmd)[:3] == ["diff", "--cached", "--unified=0"]:
            return cached_diff
        if _git_args(cmd) == ["status", "--porcelain=v1", "-z", "--untracked-files=all"]:
            return unstaged
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("sys.argv", ["skylos", "agent", "pre-commit", str(repo)]),
        patch("skylos.cli.Console", return_value=console),
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.find_project_root", return_value=repo),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.parse_exclude_folders", return_value=set()),
        patch("skylos.cli.subprocess.run", side_effect=fake_run),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.core.baseline.load_baseline", return_value=None),
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()

    assert exc_info.value.code == 0
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "non-blocking quality finding(s)" in printed
    assert (
        "No staged security, reliability, secrets, quality, or AI-defect issues"
        in printed
    )
    assert "Main Sequence" not in printed
