import json
import sys
import pytest
from unittest.mock import Mock, mock_open, patch
from rich.panel import Panel

import skylos.cli as cli

_INJECTED_DIFF_GUARDS = ("--no-ext-diff", "--no-textconv")


def _plain_git(cmd):
    """``["git", subcommand, ...]`` without the ``git_safety`` hardening prefix
    (global flags, ``-c`` overrides) or the injected diff guards."""
    if not cmd or cmd[0] != "git":
        return list(cmd)
    i = 1
    while i < len(cmd):
        if cmd[i] == "-c":
            i += 2
        elif cmd[i].startswith("--"):
            i += 1
        else:
            break
    return ["git", *(arg for arg in cmd[i:] if arg not in _INJECTED_DIFF_GUARDS)]


@pytest.fixture(autouse=True)
def _no_repo_filters():
    # Inspecting the repository's filter config is covered for real by
    # test_git_repo_config_exec; these fakes stub git wholesale.
    with patch(
        "skylos.core.git_safety.content_filter_config_overrides",
        return_value=(),
    ):
        yield


def _progress_ctx():
    cm = Mock()
    cm.__enter__ = Mock(
        return_value=Mock(add_task=Mock(return_value="t"), update=Mock())
    )
    cm.__exit__ = Mock(return_value=False)
    return cm


@pytest.fixture
def connected_upload(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    monkeypatch.setattr(
        "skylos.cloud.sync.load_custom_rules",
        lambda: {"rules": [], "status": "complete"},
    )


def test_shorten_path_none():
    assert cli._shorten_path(None) == "?"


def test_shorten_path_relative_to_cwd(tmp_path, monkeypatch):
    root = tmp_path / "proj"
    (root / "a").mkdir(parents=True)
    f = root / "a" / "b.py"
    f.write_text("x=1", encoding="utf-8")
    monkeypatch.chdir(root)

    out = cli._shorten_path(str(f))
    assert out.replace("\\", "/") == "a/b.py"


def test_shorten_path_from_parent_dir(tmp_path, monkeypatch):
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    f = root / "src" / "m.py"
    f.write_text("x=1", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    out = cli._shorten_path(str(f))
    assert out.replace("\\", "/") == "proj/src/m.py"


def test_run_init_creates_pyproject_when_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    mock_console = Mock()

    with patch("skylos.commands.init_cmd.Console", return_value=mock_console):
        cli.run_init()

    p = tmp_path / "pyproject.toml"
    assert p.exists()
    content = p.read_text(encoding="utf-8")
    assert "[tool.skylos]" in content
    assert "[tool.skylos.gate]" in content
    assert mock_console.print.called


def test_run_init_resets_existing_tool_section(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    py = tmp_path / "pyproject.toml"
    py.write_text(
        """
[tool.skylos]
complexity = 999

[tool.other]
x = 1
""".strip(),
        encoding="utf-8",
    )

    mock_console = Mock()
    with patch("skylos.commands.init_cmd.Console", return_value=mock_console):
        cli.run_init()

    content = py.read_text(encoding="utf-8")
    assert "[tool.other]" in content
    assert "complexity = 10" in content


def test_run_whitelist_requires_pyproject(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    mock_console = Mock()

    with patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console):
        cli.run_whitelist(pattern="x")

    assert not (tmp_path / "pyproject.toml").exists()
    assert mock_console.print.called


def test_run_whitelist_show_mode_prints(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.skylos]
exclude = []

[tool.skylos.whitelist]
names = ["a", "b"]

[tool.skylos.whitelist.documented]
"handle_*" = "called via getattr"

[tool.skylos.whitelist.temporary]
"legacy_*" = { reason = "old", expires = "2099-01-01" }
""".strip(),
        encoding="utf-8",
    )

    mock_console = Mock()
    with (
        patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console),
        patch(
            "skylos.commands.whitelist_cmd.load_config",
            return_value={
                "whitelist": ["a", "b"],
                "whitelist_documented": {"handle_*": "called via getattr"},
                "whitelist_temporary": {
                    "legacy_*": {"reason": "old", "expires": "2099-01-01"}
                },
            },
        ),
    ):
        cli.run_whitelist(show=True)

    assert mock_console.print.called


def test_run_whitelist_no_pattern_prints_usage(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("[tool.skylos]\n", encoding="utf-8")

    mock_console = Mock()
    with patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console):
        cli.run_whitelist(pattern=None)

    parts = []
    for call in mock_console.print.call_args_list:
        if not call.args:
            continue
        parts.append(str(call.args[0]))
    printed = " ".join(parts)

    assert ("Usage" in printed) or ("Examples" in printed)


def test_run_whitelist_adds_documented_reason(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    py = tmp_path / "pyproject.toml"
    py.write_text("[tool.skylos]\n", encoding="utf-8")

    mock_console = Mock()
    with patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console):
        cli.run_whitelist(pattern="handle_*", reason="Called via getattr")

    content = py.read_text(encoding="utf-8")
    assert "[tool.skylos.whitelist.documented]" in content
    assert '"handle_*" = "Called via getattr"' in content


def test_run_whitelist_adds_names_when_section_exists(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    py = tmp_path / "pyproject.toml"
    py.write_text(
        """
[tool.skylos]
exclude = []

[tool.skylos.whitelist]
names = [
    "existing",
]
""".strip(),
        encoding="utf-8",
    )

    mock_console = Mock()
    with patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console):
        cli.run_whitelist(pattern="new_name")

    content = py.read_text(encoding="utf-8")
    assert '"new_name",' in content


def test_run_whitelist_creates_names_section_if_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    py = tmp_path / "pyproject.toml"
    py.write_text("[tool.skylos]\n", encoding="utf-8")

    mock_console = Mock()
    with patch("skylos.commands.whitelist_cmd.Console", return_value=mock_console):
        cli.run_whitelist(pattern="dark_logic")

    content = py.read_text(encoding="utf-8")
    assert "[tool.skylos.whitelist]" in content
    assert "names = [" in content
    assert '"dark_logic"' in content


def test_get_git_changed_files_returns_existing_supported_files_only(tmp_path):
    root = tmp_path
    (root / "a.py").write_text("x=1", encoding="utf-8")
    (root / "a.pyi").write_text("x: int", encoding="utf-8")
    (root / "a.pyw").write_text("x=1", encoding="utf-8")
    (root / "b.tsx").write_text("export const x = 1", encoding="utf-8")
    (root / "c.go").write_text("package main", encoding="utf-8")
    (root / "c.cs").write_text("class C {}", encoding="utf-8")
    (root / "c.kt").write_text("class C", encoding="utf-8")
    (root / "c.kts").write_text("val x = 1", encoding="utf-8")
    (root / "widget.cpp").write_text("int widget() { return 1; }", encoding="utf-8")
    (root / "widget.hpp").write_text("int widget();", encoding="utf-8")
    (root / "d.js").write_text("console.log('x')", encoding="utf-8")
    (root / "e.jsx").write_text("export const X = () => null", encoding="utf-8")
    (root / "b.txt").write_text("no", encoding="utf-8")

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return (
                b"a.py\na.pyi\na.pyw\nb.tsx\nc.go\nc.cs\nc.kt\nc.kts\n"
                b"d.js\ne.jsx\nwidget.cpp\nwidget.hpp\nb.txt\nmissing.py\nmissing.ts\n"
            )
        raise AssertionError("unexpected cmd")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(root)

    names = []
    for p in files:
        names.append(p.name)
    names.sort()

    assert names == [
        "a.py",
        "a.pyi",
        "a.pyw",
        "b.tsx",
        "c.cs",
        "c.go",
        "c.kt",
        "c.kts",
        "d.js",
        "e.jsx",
        "widget.cpp",
        "widget.hpp",
    ]


def test_get_git_changed_files_includes_untracked_supported_files(tmp_path):
    root = tmp_path
    (root / "tracked.py").write_text("x=1", encoding="utf-8")
    (root / "untracked.kt").write_text("val x = 1", encoding="utf-8")
    (root / "untracked.txt").write_text("ignored", encoding="utf-8")

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd == ["git", "diff", "--name-only", "HEAD"]:
            return b"tracked.py\n"
        if cmd == ["git", "ls-files", "--others", "--exclude-standard"]:
            return b"untracked.kt\nuntracked.txt\ntracked.py\n"
        raise AssertionError("unexpected cmd")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(root)

    assert files == [root / "tracked.py", root / "untracked.kt"]


def test_get_git_changed_files_unions_worktree_and_branch_changes(
    tmp_path, monkeypatch
):
    # The mocked repository below has origin/main, independent of the host CI.
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    root = tmp_path
    for name in ("working.py", "untracked.py", "committed.py"):
        (root / name).write_text("x=1", encoding="utf-8")

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd == ["git", "diff", "--name-only", "HEAD"]:
            return b"working.py\n"
        if cmd == ["git", "ls-files", "--others", "--exclude-standard"]:
            return b"untracked.py\n"
        if cmd == ["git", "diff", "--name-only", "origin/main...HEAD"]:
            return b"committed.py\nworking.py\n"
        raise AssertionError(f"unexpected cmd: {cmd}")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(root)

    assert files == [
        root / "working.py",
        root / "untracked.py",
        root / "committed.py",
    ]


def test_get_git_changed_files_can_include_deleted_supported_files(tmp_path):
    root = tmp_path

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return b"deleted.py\ndeleted.txt\n"
        raise AssertionError("unexpected cmd")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(root, include_deleted=True)

    assert files == [root / "deleted.py"]


def test_get_git_changed_files_uses_repo_root_for_subdir_targets(tmp_path):
    root = tmp_path
    src = root / "src"
    src.mkdir()
    (src / "a.py").write_text("x=1", encoding="utf-8")

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return b"src/a.py\n"
        raise AssertionError("unexpected cmd")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(src)

    assert files == [src / "a.py"]


def test_get_git_changed_files_on_error_returns_empty(tmp_path):
    with patch("skylos.cli.subprocess.check_output", side_effect=Exception("no git")):
        files = cli.get_git_changed_files(tmp_path)
    assert files == []


def test_get_git_changed_files_with_base_ref_uses_pr_diff(tmp_path):
    root = tmp_path
    (root / "changed.py").write_text("x=1", encoding="utf-8")
    seen = []
    raw = []

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        raw.append(cmd)
        cmd = _plain_git(cmd)
        seen.append(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return b"changed.py\n"
        raise AssertionError("unexpected cmd")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        files = cli.get_git_changed_files(root, base_ref="origin/main")

    assert files == [root / "changed.py"]
    assert ["git", "diff", "--name-only", "origin/main...HEAD"] in seen
    # The diff runs with repository-configured commands disabled.
    diff_cmd = next(cmd for cmd in raw if "origin/main...HEAD" in cmd)
    assert "core.fsmonitor=false" in diff_cmd
    assert "--no-ext-diff" in diff_cmd and "--no-textconv" in diff_cmd


def test_get_git_changed_files_strict_base_raises_on_invalid_ref(tmp_path):
    root = tmp_path

    def fake_check_output(cmd, cwd=None, stderr=None, **kwargs):
        cmd = _plain_git(cmd)
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return str(root).encode("utf-8")
        raise Exception("bad ref")

    with patch("skylos.cli.subprocess.check_output", side_effect=fake_check_output):
        with pytest.raises(ValueError):
            cli.get_git_changed_files(
                root,
                base_ref="origin/nope",
                strict_base=True,
            )


def test_estimate_cost_counts_chars(tmp_path):
    f1 = tmp_path / "a.py"
    f2 = tmp_path / "b.py"
    f1.write_text("abcd", encoding="utf-8")
    f2.write_text("12345678", encoding="utf-8")  # 8 chars

    tokens, usd = cli.estimate_cost([f1, f2])
    assert tokens == pytest.approx((12 / 4), rel=1e-9)
    assert usd > 0


def test_estimate_cost_ignores_read_errors(tmp_path):
    f1 = tmp_path / "a.py"
    f1.write_text("abcd", encoding="utf-8")

    bad = Mock()
    bad.read_text.side_effect = OSError("boom")

    tokens, usd = cli.estimate_cost([f1, bad])
    assert tokens == pytest.approx((4 / 4), rel=1e-9)


def test_main_list_default_excludes_returns_without_analysis(monkeypatch):
    test_args = ["skylos", ".", "--list-default-excludes"]
    fake_logger = Mock()
    fake_logger.console = Mock()

    monkeypatch.setattr(sys, "argv", test_args)

    with patch("skylos.cli.setup_logger", return_value=fake_logger):
        cli.main()

    assert fake_logger.console.print.called


def test_main_merges_config_excludes_into_scan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.skylos]
exclude = ["customenv", ".claude/worktrees"]
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["skylos", ".", "--json"])

    result = {
        "analysis_summary": {"total_files": 0},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("builtins.print"),
    ):
        cli.main()

    excludes = set(mock_analyze.call_args.kwargs["exclude_folders"])
    assert "customenv" in excludes
    assert ".claude/worktrees" in excludes


def test_main_include_folder_overrides_config_excludes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.skylos]
exclude = ["customenv"]
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys, "argv", ["skylos", ".", "--json", "--include-folder", "customenv"]
    )

    result = {
        "analysis_summary": {"total_files": 0},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("builtins.print"),
    ):
        cli.main()

    excludes = set(mock_analyze.call_args.kwargs["exclude_folders"])
    assert "customenv" not in excludes


def test_main_no_default_excludes_keeps_config_excludes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.skylos]
exclude = ["customenv"]
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["skylos", ".", "--json", "--no-default-excludes"])

    result = {
        "analysis_summary": {"total_files": 0},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("builtins.print"),
    ):
        cli.main()

    excludes = set(mock_analyze.call_args.kwargs["exclude_folders"])
    assert excludes == {"customenv"}


def test_main_writes_sarif_and_prints_json(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "skylos.cloud.sync.load_custom_rules",
        lambda: {"rules": [], "status": "not_connected"},
    )
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "u", "file": "a.py", "line": 1}],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }
    sarif_path = tmp_path / "out.sarif.json"
    test_args = ["skylos", ".", "--sarif", str(sarif_path), "--json", "--no-provenance"]
    monkeypatch.setattr(sys, "argv", test_args)

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.SarifExporter") as SarifExporter,
        patch("builtins.print") as p,
        patch("builtins.open", create=True),
    ):
        exp = Mock()
        exp.generate = Mock(return_value={"runs": [{}]})
        SarifExporter.return_value = exp

        cli.main()

        exp.generate.assert_called_once()
        p.assert_called_once()
        payload = json.loads(p.call_args.args[0])
        expected = {
            **result,
            "unused_functions": [{**result["unused_functions"][0], "finding_type": "review"}],
            "analysis_summary": {
                **result["analysis_summary"],
                "custom_rules_coverage": {
                    "status": "not_connected", "rule_count": 0,
                },
                "finding_type_counts": {
                    "defect": 0, "review": 1, "advice": 0, "advice_groups": 0,
                },
            },
        }
        assert payload["analysis_summary"].pop("analysis_coverage")["status"] == (
            "complete"
        )
        from skylos.reporting.top_risks import add_report_guidance

        assert payload == add_report_guidance(expected, config={})


def test_shorten_path_returns_absolute_when_outside_cwd(tmp_path, monkeypatch):
    cwd_dir = tmp_path / "cwd"
    cwd_dir.mkdir()

    outside = tmp_path / "other" / "file.py"
    outside.parent.mkdir(parents=True)
    outside.write_text("x=1", encoding="utf-8")

    monkeypatch.chdir(cwd_dir)

    out = cli._shorten_path(str(outside))
    assert out == str(outside.resolve())


def test_main_coverage_runs_pytest_then_unittest_on_failure(tmp_path, monkeypatch):
    test_args = [
        "skylos",
        str(tmp_path),
        "--coverage",
        "--allow-coverage-execution",
        "--json",
    ]
    monkeypatch.setattr(sys, "argv", test_args)

    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }

    pytest_run = Mock(returncode=1)
    unittest_run = Mock(returncode=0)

    def run_side_effect(cmd, cwd=None, capture_output=None, text=None, **kwargs):
        if cmd[:4] == ["coverage", "run", "-m", "pytest"]:
            return pytest_run
        if cmd[:4] == ["coverage", "run", "-m", "unittest"]:
            return unittest_run
        return Mock(returncode=0)

    with (
        patch("skylos.cli.subprocess.run", side_effect=run_side_effect) as sprun,
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("builtins.print"),
    ):
        cli.main()

    calls = []
    for call in sprun.call_args_list:
        calls.append(call.args[0])

    found_pytest = False
    found_unittest = False

    for cmd in calls:
        if cmd == ["coverage", "run", "-m", "pytest", "-q"]:
            found_pytest = True
        if cmd == ["coverage", "run", "-m", "unittest", "discover"]:
            found_unittest = True

    assert found_pytest is True
    assert found_unittest is True


def test_main_trace_runs_python_c_script(tmp_path, monkeypatch):
    test_args = ["skylos", str(tmp_path), "--trace", "--json"]
    monkeypatch.setattr(sys, "argv", test_args)

    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }

    with (
        patch("skylos.cli.subprocess.run", return_value=Mock(returncode=0)) as sprun,
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("builtins.print"),
    ):
        cli.main()

    called_cmds = []
    for call in sprun.call_args_list:
        called_cmds.append(call.args[0])

    found_python_c = False
    for cmd in called_cmds:
        if len(cmd) >= 2 and cmd[0] == sys.executable and cmd[1] == "-c":
            found_python_c = True
            break

    assert found_python_c is True


def test_remove_unused_import_returns_false_when_no_change():
    with (
        patch("pathlib.Path.open", mock_open(read_data="import os\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch("skylos.cli.remove_unused_import_cst", return_value=("SAME", False)),
    ):
        ok = cli.remove_unused_import("x.py", "os", 1)

    assert ok is False
    mock_write.assert_not_called()


def test_remove_unused_function_returns_false_when_no_change():
    with (
        patch("pathlib.Path.open", mock_open(read_data="def f():\n    pass\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch("skylos.cli.remove_unused_function_cst", return_value=("SAME", False)),
    ):
        ok = cli.remove_unused_function("x.py", "f", 1)

    assert ok is False
    mock_write.assert_not_called()


def test_comment_out_unused_import_returns_false_when_no_change():
    with (
        patch("pathlib.Path.open", mock_open(read_data="import os\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch("skylos.cli.comment_out_unused_import_cst", return_value=("SAME", False)),
    ):
        ok = cli.comment_out_unused_import("x.py", "os", 1, marker="M")

    assert ok is False
    mock_write.assert_not_called()


def test_comment_out_unused_import_writes_when_changed():
    with (
        patch("pathlib.Path.open", mock_open(read_data="import os\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch("skylos.cli.comment_out_unused_import_cst", return_value=("NEW", True)),
    ):
        ok = cli.comment_out_unused_import("x.py", "os", 1, marker="M")

    assert ok is True
    mock_write.assert_called_once_with("NEW", encoding="utf-8", newline="")


def test_comment_out_unused_function_returns_false_when_no_change():
    with (
        patch("pathlib.Path.open", mock_open(read_data="def f():\n    pass\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch(
            "skylos.cli.comment_out_unused_function_cst", return_value=("SAME", False)
        ),
    ):
        ok = cli.comment_out_unused_function("x.py", "f", 1, marker="M")

    assert ok is False
    mock_write.assert_not_called()


def test_comment_out_unused_function_writes_when_changed():
    with (
        patch("pathlib.Path.open", mock_open(read_data="def f():\n    pass\n")),
        patch("pathlib.Path.write_text") as mock_write,
        patch("skylos.cli.comment_out_unused_function_cst", return_value=("NEW", True)),
    ):
        ok = cli.comment_out_unused_function("x.py", "f", 1, marker="M")

    assert ok is True
    mock_write.assert_called_once_with("NEW", encoding="utf-8", newline="")


@pytest.fixture
def _sample_unused_items():
    functions = [
        {"name": "unused_func1", "file": "test1.py", "line": 10},
        {"name": "unused_func2", "file": "test2.py", "line": 20},
    ]
    imports = [
        {"name": "unused_import1", "file": "test1.py", "line": 1},
        {"name": "unused_import2", "file": "test2.py", "line": 2},
    ]
    return functions, imports


@patch("skylos.cli.inquirer")
def test_interactive_selection_with_selections_returns_expected(
    mock_inquirer, _sample_unused_items
):
    functions, imports = _sample_unused_items
    console = Mock()

    mock_inquirer.prompt.side_effect = [
        {"functions": [functions[0]]},
        {"imports": [imports[1]]},
    ]

    with patch("skylos.cli.INTERACTIVE_AVAILABLE", True):
        selected_functions, selected_imports = cli.interactive_selection(
            console, functions, imports
        )

    assert selected_functions == [functions[0]]
    assert selected_imports == [imports[1]]
    assert mock_inquirer.prompt.call_count == 2


def test_print_badge_includes_danger_and_quality_in_headline():
    logger = Mock()
    logger.console = Mock()

    cli.print_badge(
        3,
        logger,
        danger_enabled=True,
        danger_count=2,
        quality_enabled=True,
        quality_count=4,
    )

    printed = []
    for call in logger.console.print.call_args_list:
        if call.args:
            printed.append(call.args[0])

    panels = [x for x in printed if isinstance(x, Panel)]
    assert panels, "Expected a Panel to be printed"

    renderable = panels[0].renderable
    text = renderable.plain if hasattr(renderable, "plain") else str(renderable)

    assert "Found 3 dead-code items" in text
    assert "2 security issues" in text
    assert "4 quality issues" in text


def _progress_ctx():
    cm = Mock()
    cm.__enter__ = Mock(
        return_value=Mock(add_task=Mock(return_value="t"), update=Mock())
    )
    cm.__exit__ = Mock(return_value=False)
    return cm


def test_main_gate_exits_with_run_gate_interaction_code(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    test_args = ["skylos", ".", "--gate"]
    monkeypatch.setattr(cli.sys, "argv", test_args)

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch("skylos.cli.run_gate_interaction", return_value=1) as gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    gate.assert_called_once()


def test_main_gate_passes_agent_provenance_to_the_gate(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
    }
    provenance = Mock(summary={}, agent_files=["ai.py"])
    provenance.to_dict.return_value = {}
    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--gate", "--no-upload"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch("skylos.api.get_git_root", return_value="."),
        patch(
            "skylos.reporting.provenance.analyze_provenance",
            return_value=provenance,
        ),
        patch("skylos.reporting.provenance.annotate_findings_with_provenance"),
        patch(
            "skylos.reporting.provenance.compute_ai_security_stats_for_report",
            return_value={},
        ),
        patch("skylos.cli.run_gate_interaction", return_value=0) as gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 0
    assert gate.call_args.kwargs["provenance"] is provenance


def test_formatted_gate_summary_stays_off_machine_stdout(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    result = {"danger": [{"rule_id": "SKY-D290", "severity": "HIGH", "file": "w.yml"}]}
    args = Mock(strict=False, summary=True, force=False)

    code = cli._formatted_output_gate_exit_code(result, {"gate": {"max_high": 0}}, args)

    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "1 high severity issue (max: 0)" in captured.err
    assert "SKY-D290  w.yml" in captured.err


@pytest.mark.parametrize("output_flags", [[], ["--json"]])
def test_main_agent_gate_enforces_absolute_finding_paths(
    monkeypatch, tmp_path, capsys, output_flags
):
    from skylos.reporting.provenance import ProvenanceReport

    result = {
        "analysis_summary": {"total_files": 1},
        "danger": [
            {"rule_id": "SKY-D201", "file": str(tmp_path / "ai.py"), "severity": "HIGH"}
        ],
    }
    provenance = ProvenanceReport(agent_files=["ai.py"], scan_root=str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli.sys, "argv", ["skylos", ".", "--gate", "--no-upload", *output_flags]
    )
    logger = Mock()
    logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {"agent": {"max_high": 0}}}),
        patch("skylos.api.get_git_root", return_value=str(tmp_path)),
        patch("skylos.reporting.provenance.analyze_provenance", return_value=provenance),
        patch("skylos.cli._is_tty", return_value=False),
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 1
    if output_flags:
        assert json.loads(capsys.readouterr().out)["danger"][0]["file"] == str(
            tmp_path / "ai.py"
        )


def test_main_gate_does_not_upload_without_upload_flag(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--gate", "--no-upload"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch("skylos.cli.upload_report") as upload,
        patch("skylos.cli.run_gate_interaction", return_value=0) as gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 0
    upload.assert_not_called()
    gate.assert_called_once()


def test_main_gate_uploads_when_upload_flag_is_set(monkeypatch, connected_upload):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--gate", "--upload"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": True, "quality_gate_passed": True},
        ) as upload,
        patch("skylos.cli.run_gate_interaction", return_value=0) as gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 0
    upload.assert_called_once()
    gate.assert_called_once()


def test_main_gate_honors_cloud_rejection_before_local_projection(
    monkeypatch, connected_upload
):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--gate", "--upload"])
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": True, "quality_gate_passed": False},
        ) as upload,
        patch("skylos.cli.run_gate_interaction", return_value=0) as local_gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as error:
            cli.main()

    assert error.value.code == 1
    upload.assert_called_once()
    local_gate.assert_not_called()


@pytest.mark.parametrize(
    "output_args",
    (["--format", "concise"], ["--llm"], ["--github"]),
    ids=("concise", "llm", "github"),
)
def test_formatted_upload_modes_honor_cloud_gate_rejection(
    monkeypatch, output_args, connected_upload
):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", *output_args, "--gate", "--upload", "--no-provenance"],
    )
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {}}),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": True, "quality_gate_passed": False},
        ) as upload,
        patch("skylos.cli.run_gate_interaction", return_value=0) as local_gate,
        patch("builtins.print"),
    ):
        with pytest.raises(SystemExit) as error:
            cli.main()

    assert error.value.code == 1
    upload.assert_called_once()
    local_gate.assert_not_called()


def test_main_interactive_dry_run_does_not_modify(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("import os\n\ndef u():\n    return 1\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_is_tty", lambda: True)
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "u", "file": "a.py", "line": 1}],
        "unused_imports": [{"name": "os", "file": "a.py", "line": 1}],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    test_args = ["skylos", ".", "--interactive", "--dry-run"]
    monkeypatch.setattr(cli.sys, "argv", test_args)

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch(
            "skylos.cli.interactive_selection",
            return_value=(result["unused_functions"], result["unused_imports"]),
        ),
        patch("skylos.cli.remove_unused_function") as rm_fn,
        patch("skylos.cli.remove_unused_import") as rm_imp,
        patch("skylos.cli.comment_out_unused_function") as c_fn,
        patch("skylos.cli.comment_out_unused_import") as c_imp,
        patch("builtins.print"),
        patch("skylos.api.get_project_token", return_value=None),
    ):
        cli.main()

    rm_fn.assert_not_called()
    rm_imp.assert_not_called()
    c_fn.assert_not_called()
    c_imp.assert_not_called()


def test_main_interactive_comment_out_uses_comment_functions(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("import os\n\ndef u():\n    return 1\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_is_tty", lambda: True)
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "u", "file": "a.py", "line": 1}],
        "unused_imports": [{"name": "os", "file": "a.py", "line": 1}],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    test_args = ["skylos", ".", "--interactive", "--comment-out"]
    monkeypatch.setattr(cli.sys, "argv", test_args)

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.INTERACTIVE_AVAILABLE", True),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli.inquirer.prompt", return_value={"confirm": True}),
        patch(
            "skylos.cli.interactive_selection",
            return_value=(result["unused_functions"], result["unused_imports"]),
        ),
        patch("skylos.cli.remove_unused_function") as rm_fn,
        patch("skylos.cli.remove_unused_import") as rm_imp,
        patch("skylos.cli.comment_out_unused_function", return_value=True) as c_fn,
        patch("skylos.cli.comment_out_unused_import", return_value=True) as c_imp,
        patch("builtins.print"),
        patch("skylos.api.get_project_token", return_value=None),
    ):
        cli.main()

    rm_fn.assert_not_called()
    rm_imp.assert_not_called()

    c_fn.assert_called_once()
    c_imp.assert_called_once()
