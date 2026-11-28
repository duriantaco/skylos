import argparse
import json
import os
import subprocess
import sys
import tomllib
import types
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

import skylos.cli as cli
from skylos.cli_core.dispatch import EARLY_COMMAND_HANDLERS
from skylos.cli_core.main_parser import build_main_parser
from skylos.commands.scan_cmd import run_scan_command
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.debt.result import DebtHotspot, DebtScore, DebtSnapshot
from skylos.ui.help import COMMANDS


@pytest.fixture(autouse=True)
def _placeholder_scan_paths(monkeypatch):
    """These tests mock the analyzer and pass placeholder paths such as
    ``test_path``; the missing-path check has its own tests."""
    import skylos.commands.scan_cmd as scan_cmd

    monkeypatch.setattr(
        scan_cmd, "_exit_on_missing_scan_paths", lambda args, *, cli_module: None
    )


@pytest.fixture(autouse=True)
def _isolate_github_step_summary(monkeypatch):
    # These tests run inside GitHub Actions where GITHUB_STEP_SUMMARY is set;
    # commands would otherwise append real summaries during unit tests.
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def _debt_snapshot(project: Path, *, hotspot_scope: str = "project") -> DebtSnapshot:
    hotspot = DebtHotspot(
        fingerprint="hotspot:app/services.py",
        file="app/services.py",
        score=27.87,
        priority_score=38.87,
        signal_count=2,
        dimension_count=2,
        primary_dimension="complexity",
        baseline_status="worsened",
    )
    score = DebtScore(
        total_points=27.87,
        normalizer=4.0,
        score_pct=68,
        risk_rating="MEDIUM",
        hotspot_count=2,
        signal_count=3,
        scope="project",
    )
    return DebtSnapshot(
        version="1.0",
        timestamp="2026-03-28T00:00:00+00:00",
        project=str(project),
        files_scanned=4,
        total_loc=120,
        score=score,
        hotspots=[hotspot],
        all_hotspots=[hotspot],
        summary={
            "scope": {"score": "project", "hotspots": hotspot_scope},
            "project_hotspot_count": 2,
            "visible_hotspot_count": 1 if hotspot_scope == "changed" else 2,
            "changed_files": ["app/services.py", "web/app.js"]
            if hotspot_scope == "changed"
            else [],
        },
    )


def _progress_ctx():
    cm = Mock()
    cm.__enter__ = Mock(return_value=Mock(add_task=Mock(return_value="t")))
    cm.__exit__ = Mock(return_value=False)
    return cm


def test_cli_public_entrypoint_stays_compatibility_facade():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    metadata = tomllib.loads(pyproject.read_text(encoding="utf-8"))

    # The console script is a thin shim: agent hooks skip the full CLI
    # import, everything else is delegated to the cli.main facade.
    assert metadata["project"]["scripts"]["skylos"] == "skylos.entry:main"
    import skylos.entry as entry

    assert callable(entry.main)
    assert callable(cli.main)
    assert cli.EARLY_COMMAND_HANDLERS is EARLY_COMMAND_HANDLERS
    assert build_main_parser.__module__ == "skylos.cli_core.main_parser"
    assert run_scan_command.__module__ == "skylos.commands.scan_cmd"


def test_command_map_covers_every_active_early_command_family():
    documented = {item["name"].split()[1] for item in COMMANDS}
    active = set(EARLY_COMMAND_HANDLERS) - {"city"}

    assert active <= documented


def test_command_map_covers_every_direct_agent_subcommand():
    parser = cli._build_agent_parser()
    subparsers = next(
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    documented = {
        parts[2]
        for item in COMMANDS
        if len(parts := item["name"].split()) >= 3
        and parts[:2] == ["skylos", "agent"]
    }

    assert set(subparsers.choices) - cli.HIDDEN_AGENT_COMMANDS <= documented
    assert not documented & cli.HIDDEN_AGENT_COMMANDS


def test_cli_grade_render_only_shows_scanned_categories():
    console = Console(record=True, width=120, theme=cli._skylos_console_theme())
    grade_data = {
        "overall": {"score": 85, "letter": "B"},
        "scanned_categories": ["dead_code"],
        "categories": {
            "dead_code": {
                "score": 85,
                "letter": "B",
                "weight": 1.0,
                "key_issue": "10 dead symbols (5.0/1K LOC)",
            }
        },
        "total_loc": 2000,
    }

    cli._render_grade(console, grade_data, copy_badge=False)

    rendered = console.export_text()
    assert "Dead Code" in rendered
    assert "100%" in rendered
    assert "Security" not in rendered
    assert "Quality" not in rendered


def test_cli_guardrail_overview_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos"])

    with (
        patch("skylos.ui.help.print_command_overview") as mock_overview,
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_overview.assert_called_once()


@pytest.mark.parametrize("help_flag", ["--help", "-h"])
def test_cli_guardrail_root_help_uses_command_chooser(monkeypatch, help_flag):
    monkeypatch.setattr(sys, "argv", ["skylos", help_flag])

    with (
        patch("skylos.ui.help.print_command_overview") as mock_overview,
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_overview.assert_called_once()


def test_command_overview_distinguishes_source_artifact_and_image_checks():
    from skylos.ui.help import print_command_overview

    console = Console(record=True, width=100, color_system=None)

    print_command_overview(console)

    output = console.export_text()
    assert "skylos verify [PATH]" in output
    assert "Python working changes" in output
    assert "skylos preflight [ARTIFACT]" in output
    assert "built GPU artifact" in output
    assert "skylos image scan IMAGE" in output
    assert "container vulnerabilities" in output
    assert "100% accuracy" not in output


def test_command_overview_leads_with_setup_open_scan_and_cloud():
    from skylos.ui.help import print_command_overview

    console = Console(record=True, width=100, color_system=None)

    print_command_overview(console)

    output = console.export_text()
    start = output.index("Start here")
    more = output.index("More commands")
    common = [
        output.index("skylos setup"),
        output.index("skylos open"),
        output.index("skylos . -a"),
        output.index("skylos cloud"),
    ]
    assert start < min(common) and max(common) < more
    assert more < output.index("skylos done --base main")
    assert "coding agent" in output
    assert more < output.index("skylos preflight [ARTIFACT]")
    assert more < output.index("skylos image scan IMAGE")


def test_command_map_shows_the_common_path_before_every_command():
    from skylos.ui.help import print_flat_commands

    console = Console(record=True, width=120, color_system=None)

    print_flat_commands(console)

    output = console.export_text()
    assert output.index("Start here") < output.index("skylos setup") < output.index("All commands")
    assert output.index("All commands") < output.index("skylos done [path]")
    assert "skylos agent audit [path]" in output
    done = next(c for c in COMMANDS if c["name"].startswith("skylos done "))
    assert "AI agent" in done["desc"]


def test_preflight_help_names_scope_configuration_and_exit_codes(
    monkeypatch, capsys
):
    monkeypatch.setattr(sys, "argv", ["skylos", "preflight", "--help"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert ".skylos/gpu-targets.yml" in output
    assert "Scope: source changes and container CVEs are outside this check" in output
    assert "Valid reports are concise on a terminal and JSON when redirected" in output
    assert "Exit codes: 0 PASS, 1 FAIL, 2 UNKNOWN" in output


@pytest.mark.parametrize(
    ("command", "required_text"),
    [
        (
            "verify",
            (
                "--stdin",
                "--contract",
                "--no-dependency-hallucinations",
                "human report on a terminal",
            ),
        ),
        (
            "suite",
            (
                "--families",
                "--static-categories",
                "may query OSV.dev",
                "Findings are report-only",
            ),
        ),
        (
            "defend",
            (
                "--fail-on",
                "--min-score",
                "Python and TypeScript/JavaScript",
                "Findings are report-only",
            ),
        ),
        (
            "image",
            (
                "IMAGE",
                "--platform",
                "trusted Trivy executable",
                "Without --fail-on",
            ),
        ),
    ],
)
def test_primary_command_help_exposes_real_options_and_semantics(
    monkeypatch, capsys, command, required_text
):
    monkeypatch.setattr(sys, "argv", ["skylos", command, "--help"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    output = capsys.readouterr().out
    for expected in required_text:
        assert expected in output


def test_cli_guardrail_commands_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "commands"])

    with (
        patch("skylos.ui.help.print_flat_commands") as mock_commands,
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_commands.assert_called_once()


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("debt", "usage: skylos debt [-h]"),
        ("sonar", "skylos sonar import [properties_file]"),
    ],
)
def test_active_command_family_help_has_real_usage(
    monkeypatch, capsys, command, expected
):
    monkeypatch.setattr(sys, "argv", ["skylos", command, "--help"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    assert expected in capsys.readouterr().out


def test_cli_guardrail_tour_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "tour"])

    with (
        patch("skylos.ui.tour.run_tour") as mock_tour,
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_tour.assert_called_once()


def test_cli_guardrail_key_dispatch_defaults_to_menu(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "key"])

    with (
        patch("skylos.commands.key_cmd.run_key_command", return_value=0) as mock_key,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_key.assert_called_once_with(["menu"])


def test_cli_guardrail_badge_dispatch_exits_zero(monkeypatch):
    console = Mock()
    fake_pyperclip = types.SimpleNamespace(copy=Mock())
    monkeypatch.setattr(sys, "argv", ["skylos", "badge"])

    with (
        patch("skylos.commands.badge_cmd.Console", return_value=console),
        patch.dict(sys.modules, {"pyperclip": fake_pyperclip}),
        patch("skylos.ui.clipboard.clipboard_copy_allowed", return_value=True),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    fake_pyperclip.copy.assert_called_once()


def test_cli_guardrail_credits_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "credits"])

    with (
        patch(
            "skylos.commands.credits_cmd.run_credits_command", return_value=0
        ) as mock_credits,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_credits.assert_called_once_with()


def test_cli_guardrail_doctor_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "doctor"])

    with (
        patch(
            "skylos.commands.doctor_cmd.run_doctor_command", return_value=0
        ) as mock_doctor,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_doctor.assert_called_once_with([])


def test_cli_guardrail_init_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "init"])

    with (
        patch("skylos.commands.init_cmd.run_init_command", return_value=0) as mock_init,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_init.assert_called_once_with()


@pytest.mark.parametrize("help_flag", ["--help", "-h"])
def test_cli_guardrail_init_help_has_no_side_effects(tmp_path, monkeypatch, help_flag):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["skylos", "init", help_flag])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    assert not (tmp_path / "pyproject.toml").exists()


@pytest.mark.parametrize("help_flag", ["--help", "-h"])
def test_cli_guardrail_baseline_help_has_no_side_effects(
    tmp_path, monkeypatch, help_flag
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["skylos", "baseline", help_flag])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    assert not (tmp_path / "--help").exists()
    assert not (tmp_path / "-h").exists()
    assert not (tmp_path / ".skylos").exists()


def test_cli_guardrail_whitelist_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "whitelist", "handle_*", "--reason", "Called via getattr"],
    )

    with (
        patch(
            "skylos.commands.whitelist_cmd.run_whitelist_command", return_value=0
        ) as mock_whitelist,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_whitelist.assert_called_once_with(
        ["handle_*", "--reason", "Called via getattr"]
    )


def test_whitelist_command_parser_preserves_reason_and_show_flags():
    with patch("skylos.commands.whitelist_cmd.run_whitelist") as mock_whitelist:
        from skylos.commands.whitelist_cmd import run_whitelist_command

        exit_code = run_whitelist_command(
            ["handle_*", "--reason", "Called via getattr", "--show"]
        )

    assert exit_code == 0
    mock_whitelist.assert_called_once_with(
        pattern="handle_*", reason="Called via getattr", show=True
    )


def test_cli_guardrail_clean_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "clean", "pkg"])

    with (
        patch(
            "skylos.commands.clean_cmd.run_clean_command", return_value=0
        ) as mock_clean,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_clean.assert_called_once_with(["pkg"])


def test_cli_guardrail_lint_dispatch_forwards_native_options(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "lint", "src", "--diff", "HEAD", "--format", "json"],
    )

    with (
        patch("skylos.commands.lint_cmd.run_lint_command", return_value=1) as mock_lint,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 1
    mock_lint.assert_called_once_with(["src", "--diff", "HEAD", "--format", "json"])


def test_cli_guardrail_lint_help_documents_native_checks(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["skylos", "lint", "--help"])

    with (
        patch("skylos.commands.lint_cmd.scan_architecture") as mock_scan,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_scan.assert_not_called()
    output = capsys.readouterr().out
    assert "usage: skylos lint" in output
    assert "import cycles and configured layers" in output
    assert "--diff REF" in output


def test_cli_guardrail_clean_help_lists_noninteractive_flags(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["skylos", "clean", "--help"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "usage: skylos clean" in output
    assert "--confidence" in output
    assert "--types" in output
    assert "--exclude" in output
    assert "--comment-out" in output
    assert "With no mode flag" in output
    assert "--dry-run never writes" in output


def test_cli_guardrail_whoami_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "whoami"])

    with (
        patch(
            "skylos.commands.whoami_cmd.run_whoami_command", return_value=0
        ) as mock_whoami,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_whoami.assert_called_once_with()


def test_cli_guardrail_login_dispatch_exits_zero(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "login"])

    with (
        patch(
            "skylos.commands.login_cmd.run_login_command", return_value=0
        ) as mock_login,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_login.assert_called_once_with()


def test_cli_guardrail_sync_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["skylos", "sync", "status"])

    with (
        patch("skylos.commands.sync_cmd.run_sync_command", return_value=0) as mock_sync,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_sync.assert_called_once_with(["status"])


def test_cli_guardrail_removed_city_command_exits_with_error(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "city", "repo"],
    )

    with (
        patch("skylos.cli.Console") as mock_console,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 2
    assert mock_console.return_value.print.call_count == 2


def test_cli_guardrail_removed_run_command_exits_with_error(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "run"],
    )

    with (
        patch("skylos.cli.Console") as mock_console,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 2
    printed = " ".join(
        str(call.args[0])
        for call in mock_console.return_value.print.call_args_list
        if call.args
    )
    assert "`skylos run` has been removed" in printed
    assert "skylos . -a" in printed
    assert "skylos suite ." in printed


def test_cli_guardrail_discover_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "discover", "repo", "--json", "--exclude", "venv"],
    )

    with (
        patch(
            "skylos.commands.discover_cmd.run_discover_command", return_value=0
        ) as mock_discover,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_discover.assert_called_once_with(["repo", "--json", "--exclude", "venv"])


def test_cli_guardrail_verify_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "verify", "repo", "--file", "app.py", "--range", "2:5"],
    )

    with (
        patch(
            "skylos.commands.verify_cmd.run_verify_command", return_value=0
        ) as mock_verify,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_verify.assert_called_once_with(["repo", "--file", "app.py", "--range", "2:5"])


def test_cli_guardrail_defend_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "defend", "repo", "--json", "--fail-on", "high"],
    )

    with (
        patch("skylos.cli.run_defend_command", return_value=0) as mock_defend,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_defend.assert_called_once_with(["repo", "--json", "--fail-on", "high"])


def test_cli_guardrail_ingest_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "ingest", "claude-security", "--input", "scan.json", "--json"],
    )

    with (
        patch("skylos.cli.run_ingest_command", return_value=0) as mock_ingest,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_ingest.assert_called_once_with(
        ["claude-security", "--input", "scan.json", "--json"]
    )


def test_cli_guardrail_debt_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "debt", "repo", "--changed", "--json"],
    )

    with (
        patch("skylos.cli.run_debt_command", return_value=0) as mock_debt,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_debt.assert_called_once_with(["repo", "--changed", "--json"])


def test_cli_guardrail_provenance_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "provenance", "repo", "--json", "--diff-base", "origin/main"],
    )

    with (
        patch("skylos.cli.run_provenance_command", return_value=0) as mock_provenance,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_provenance.assert_called_once_with(
        ["repo", "--json", "--diff-base", "origin/main"]
    )


def test_cli_guardrail_cicd_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "cicd", "gate", "--input", "results.json", "--strict"],
    )

    with (
        patch("skylos.cli.run_cicd_command", return_value=0) as mock_cicd,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_cicd.assert_called_once_with(["gate", "--input", "results.json", "--strict"])


def test_cli_guardrail_rules_dispatch_preserves_argv(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "rules", "validate", "community.yml"],
    )

    with (
        patch(
            "skylos.commands.rules_cmd.run_rules_command", return_value=0
        ) as mock_rules,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_rules.assert_called_once_with(
        ["validate", "community.yml"], console_factory=cli.Console
    )


def test_cli_guardrail_baseline_subcommand_writes_baseline(tmp_path, monkeypatch):
    target = tmp_path / "repo"
    target.mkdir()
    baseline_path = target / ".skylos" / "baseline.json"
    result = {
        "unused_functions": [{"name": "legacy_worker"}],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }
    console = Mock()
    monkeypatch.setattr(sys, "argv", ["skylos", "baseline", str(target)])

    with (
        patch(
            "skylos.commands.baseline_cmd.run_analyze",
            return_value=json.dumps(result),
        ) as mock_analyze,
        patch(
            "skylos.commands.baseline_cmd.save_baseline",
            return_value=baseline_path,
        ) as mock_save,
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(False, False),
        ),
        patch("skylos.commands.baseline_cmd.Console", return_value=console),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    mock_analyze.assert_called_once_with(
        str(target),
        enable_danger=True,
        enable_quality=True,
        enable_secrets=True,
        enable_ai_defects=True,
        exclude_folders=sorted(cli.DEFAULT_EXCLUDE_FOLDERS),
        config_exclude_folders=sorted(cli.DEFAULT_EXCLUDE_FOLDERS - {".vscode"}),
    )
    mock_save.assert_called_once()


def test_baseline_command_defaults_to_current_directory():
    result = {
        "unused_functions": [],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    with (
        patch(
            "skylos.commands.baseline_cmd.run_analyze",
            return_value=json.dumps(result),
        ) as mock_analyze,
        patch(
            "skylos.commands.baseline_cmd.save_baseline",
            return_value=Path(".skylos/baseline.json"),
        ),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(False, False),
        ),
        patch("skylos.commands.baseline_cmd.load_config", return_value={}),
        patch(
            "skylos.commands.baseline_cmd.resolve_config_file_path",
            return_value=None,
        ),
        patch("skylos.commands.baseline_cmd.Console", return_value=Mock()),
    ):
        from skylos.commands.baseline_cmd import run_baseline_command

        exit_code = run_baseline_command([])

    assert exit_code == 0
    mock_analyze.assert_called_once_with(
        ".",
        enable_danger=True,
        enable_quality=True,
        enable_secrets=True,
        enable_ai_defects=True,
        exclude_folders=sorted(cli.DEFAULT_EXCLUDE_FOLDERS),
        config_exclude_folders=sorted(cli.DEFAULT_EXCLUDE_FOLDERS - {".vscode"}),
    )


def test_doctor_command_reports_core_statuses(tmp_path):
    repo = tmp_path / "repo"
    workflow = repo / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        "[tool.skylos]\nexclude=['venv']\n", encoding="utf-8"
    )
    (workflow / "skylos.yml").write_text("name: skylos\n", encoding="utf-8")

    home = tmp_path / "home"
    rules = home / ".skylos" / "rules"
    rules.mkdir(parents=True)
    (rules / "community.yml").write_text("rules: []\n", encoding="utf-8")

    console = Mock()

    with (
        patch("skylos.commands.doctor_cmd.Console", return_value=console),
        patch("skylos.commands.doctor_cmd.skylos.__version__", "9.9.9"),
        patch(
            "skylos.commands.doctor_cmd.platform.python_version", return_value="3.12.1"
        ),
        patch("skylos.commands.doctor_cmd._rust_available", return_value=True),
        patch("skylos.commands.doctor_cmd._llm_available", return_value=True),
        patch("skylos.commands.doctor_cmd._interactive_available", return_value=True),
        patch("skylos.commands.doctor_cmd._ripgrep_available", return_value=False),
        patch(
            "skylos.commands.doctor_cmd._go_engine_status",
            return_value={"status": "available", "binary": "/bin/skylos-go"},
        ),
        patch(
            "skylos.commands.doctor_cmd.load_config", return_value={"exclude": ["venv"]}
        ),
        patch("skylos.commands.doctor_cmd.Path.cwd", return_value=repo),
        patch("skylos.commands.doctor_cmd.Path.home", return_value=home),
        patch("skylos.api.get_project_token", return_value="tok"),
        patch(
            "skylos.api.get_credit_balance", return_value={"plan": "free", "balance": 5}
        ),
    ):
        from skylos.commands.doctor_cmd import run_doctor_command

        exit_code = run_doctor_command()

    assert exit_code == 0
    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Python 3.12.1" in printed
    assert "Skylos 9.9.9" in printed
    assert "Go engine available" in printed
    assert "Cloud connected" in printed
    # Escaped so Rich prints the brackets instead of reading a style tag.
    assert "pyproject.toml \\[tool.skylos] config found" in printed
    assert "GitHub Actions workflow found" in printed
    assert "community rule pack(s) installed" in printed
    assert "ripgrep (rg) unavailable to Skylos" in printed
    assert "https://github.com/BurntSushi/ripgrep#installation" in printed


def test_doctor_command_json_reports_unavailable_go_engine(capsys):
    with (
        patch("skylos.commands.doctor_cmd.skylos.__version__", "9.9.9"),
        patch(
            "skylos.commands.doctor_cmd.platform.python_version", return_value="3.12.1"
        ),
        patch("skylos.commands.doctor_cmd._rust_available", return_value=True),
        patch("skylos.commands.doctor_cmd._llm_available", return_value=False),
        patch("skylos.commands.doctor_cmd._interactive_available", return_value=True),
        patch("skylos.commands.doctor_cmd._ripgrep_available", return_value=False),
        patch(
            "skylos.commands.doctor_cmd._go_engine_status",
            return_value={
                "status": "unavailable",
                "reason": "Go engine binary not found",
                "configured_by": "discovery",
            },
        ),
    ):
        from skylos.commands.doctor_cmd import run_doctor_command

        exit_code = run_doctor_command(["--format", "json"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["status"] == "degraded"
    assert payload["checks"]["go_engine"]["status"] == "unavailable"
    assert payload["checks"]["go_engine"]["reason"] == "Go engine binary not found"
    assert payload["checks"]["ripgrep"]["status"] == "unavailable"
    assert payload["checks"]["ripgrep"]["install_url"] == (
        "https://github.com/BurntSushi/ripgrep#installation"
    )


def test_discover_command_json_output_prints_report(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    payload = '{"integrations": []}'

    with (
        patch("skylos.commands.discover_cmd.Console", return_value=Mock()),
        patch("skylos.commands.discover_cmd.Progress", return_value=_progress_ctx()),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ) as mock_collect,
        patch(
            "skylos.discover.detector.detect_integrations", return_value=([], {})
        ) as mock_detect,
        patch("skylos.discover.report.format_json", return_value=payload),
        patch("builtins.print") as mock_print,
    ):
        from skylos.commands.discover_cmd import run_discover_command

        exit_code = run_discover_command([str(target), "--json"])

    assert exit_code == 0
    mock_collect.assert_called_once()
    mock_detect.assert_called_once()
    mock_print.assert_called_once_with(payload)


def test_defend_command_json_output_prints_empty_report(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ) as mock_collect,
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=([], {}),
        ) as mock_detect,
        patch("builtins.print") as mock_print,
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), "--json"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    mock_collect.assert_called_once()
    mock_detect.assert_called_once()
    payload = json.loads(mock_print.call_args.args[0])
    assert payload["summary"]["integrations_found"] == 0
    assert payload["summary"]["score_pct"] == 100
    assert payload["owasp_framework"] == "llm"
    assert payload["owasp_version"] == "2025"
    assert "LLM01" in payload["owasp_coverage"]
    assert payload["ops_score"]["rating"] == "EXCELLENT"


def test_defend_command_json_output_writes_empty_report_file(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    output_file = tmp_path / "defense.json"
    console = Mock()

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ),
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=([], {}),
        ),
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), "--json", "-o", str(output_file)],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    payload = json.loads(output_file.read_text(encoding="utf-8"))
    assert payload["summary"]["integrations_found"] == 0
    assert payload["summary"]["score_pct"] == 100
    assert payload["owasp_framework"] == "llm"
    assert payload["owasp_version"] == "2025"
    assert "LLM01" in payload["owasp_coverage"]
    assert payload["ops_score"]["rating"] == "EXCELLENT"


def test_defend_command_rejects_invalid_owasp_version(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    exit_code = run_defend_command(
        [str(target), "--owasp-version", "2026"],
        console_factory=lambda: console,
        progress_factory=lambda *args, **kwargs: _progress_ctx(),
    )

    assert exit_code == 1
    assert "Unsupported OWASP version" in console.print.call_args.args[0]


def test_defend_command_ignores_repo_policy_without_explicit_flag(
    tmp_path, monkeypatch
):
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text(
        """
import openai
client = openai.OpenAI()

def run():
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "hello"}],
    )
    return eval(response.choices[0].message.content)
""",
        encoding="utf-8",
    )
    (target / "skylos-defend.yaml").write_text(
        "rules:\n  no-dangerous-sink:\n    enabled: false\n",
        encoding="utf-8",
    )
    console = Mock()
    monkeypatch.chdir(target)

    from skylos.commands.defend_cmd import run_defend_command

    with patch("builtins.print"):
        exit_code = run_defend_command(
            [".", "--json", "--fail-on", "critical"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 1


def test_defend_command_applies_policy_when_explicit(tmp_path, monkeypatch):
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text(
        """
import openai
client = openai.OpenAI()

def run():
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "hello"}],
    )
    return eval(response.choices[0].message.content)
""",
        encoding="utf-8",
    )
    policy_path = target / "skylos-defend.yaml"
    policy_path.write_text(
        "rules:\n  no-dangerous-sink:\n    enabled: false\n",
        encoding="utf-8",
    )
    console = Mock()
    monkeypatch.chdir(target)

    from skylos.commands.defend_cmd import run_defend_command

    with patch("builtins.print"):
        exit_code = run_defend_command(
            [
                ".",
                "--json",
                "--fail-on",
                "critical",
                "--policy",
                str(policy_path),
            ],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0


def test_defend_command_json_upload_formats_once(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()
    score = Mock(score_pct=100)
    ops_score = Mock()
    json_payload = '{"summary":{"score_pct":100}}'

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ),
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=(["app.py"], {}),
        ),
        patch(
            "skylos.defend.engine.run_defense_checks",
            return_value=([], score, ops_score),
        ),
        patch("skylos.defend.policy.compute_owasp_coverage", return_value={}),
        patch(
            "skylos.defend.report.format_defense_json", return_value=json_payload
        ) as mock_json,
        patch(
            "skylos.api.upload_defense_report", return_value={"success": True}
        ) as mock_upload,
        patch("builtins.print") as mock_print,
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), "--json", "--upload"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    mock_json.assert_called_once()
    mock_upload.assert_called_once_with(json_payload, quiet=True)
    mock_print.assert_called_once_with(json_payload)


@pytest.mark.parametrize(
    ("extra_args", "shows_owasp"),
    [
        ([], False),
        (["--owasp-framework", "llm"], True),
        (["--owasp-version", "2025"], True),
        (["--owasp", "LLM01"], True),
    ],
)
def test_defend_command_table_output_uses_formatter_arguments(
    tmp_path, extra_args, shows_owasp
):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()
    result = types.SimpleNamespace(category="defense", passed=True, severity="low")
    score = types.SimpleNamespace(score_pct=92)
    ops_score = types.SimpleNamespace(score_pct=100)
    coverage = {"LLM01": {"passed": 1, "total": 1}}
    integrations = [{"kind": "openai"}]
    table_output = "TABLE OUTPUT"

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ),
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=(integrations, {"nodes": []}),
        ),
        patch(
            "skylos.defend.engine.run_defense_checks",
            return_value=([result], score, ops_score),
        ),
        patch(
            "skylos.commands.defend_cmd.compute_owasp_coverage",
            return_value=coverage,
        ),
        patch(
            "skylos.defend.report.format_defense_table",
            return_value=table_output,
        ) as mock_table,
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), *extra_args],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    mock_table.assert_called_once_with(
        [result],
        score,
        len(integrations),
        1,
        coverage if shows_owasp else None,
        ops_score,
        owasp_framework="llm",
        owasp_version="2025",
    )
    console.print.assert_called_once_with(table_output)


def test_defend_command_table_upload_failure_sets_exit_code(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()
    score = types.SimpleNamespace(score_pct=100)
    ops_score = types.SimpleNamespace(score_pct=100)
    json_payload = '{"summary":{"score_pct":100}}'
    table_output = "TABLE OUTPUT"

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ),
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=(["app.py"], {"nodes": []}),
        ),
        patch(
            "skylos.defend.engine.run_defense_checks",
            return_value=([], score, ops_score),
        ),
        patch("skylos.commands.defend_cmd.compute_owasp_coverage", return_value={}),
        patch("skylos.defend.report.format_defense_json", return_value=json_payload),
        patch("skylos.defend.report.format_defense_table", return_value=table_output),
        patch("skylos.cloud.upload_manifest.build_defense_manifest", return_value={}),
        patch("skylos.cloud.upload_manifest.print_upload_manifest"),
        patch(
            "skylos.api.upload_defense_report",
            return_value={"success": False, "error": "boom"},
        ) as mock_upload,
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), "--upload"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    printed = [call.args[0] for call in console.print.call_args_list]
    assert exit_code == 1
    assert table_output in printed
    assert "[red]Upload failed: boom[/red]" in printed
    mock_upload.assert_called_once_with(json_payload, quiet=False)


def test_defend_command_fail_on_threshold_sets_exit_code(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()
    result = types.SimpleNamespace(category="defense", passed=False, severity="high")
    score = types.SimpleNamespace(score_pct=100)
    ops_score = types.SimpleNamespace(score_pct=100)
    table_output = "TABLE OUTPUT"

    with (
        patch("skylos.defend.policy.load_policy", return_value=None),
        patch(
            "skylos.discover.detector._collect_ai_files",
            return_value=[target / "app.py"],
        ),
        patch(
            "skylos.discover.detector.detect_integrations",
            return_value=(["app.py"], {"nodes": []}),
        ),
        patch(
            "skylos.defend.engine.run_defense_checks",
            return_value=([result], score, ops_score),
        ),
        patch("skylos.commands.defend_cmd.compute_owasp_coverage", return_value={}),
        patch("skylos.defend.report.format_defense_table", return_value=table_output),
    ):
        from skylos.commands.defend_cmd import run_defend_command

        exit_code = run_defend_command(
            [str(target), "--fail-on", "high"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 1
    console.print.assert_called_once_with(table_output)


def test_ingest_command_json_output_prints_normalized_result():
    console = Mock()
    result = {"success": True, "result": {"danger": []}, "findings_count": 0}

    with (
        patch(
            "skylos.integrations.ingest.ingest_claude_security", return_value=result
        ) as mock_ingest,
        patch("builtins.print") as mock_print,
    ):
        from skylos.commands.ingest_cmd import run_ingest_command

        exit_code = run_ingest_command(
            ["claude-security", "--input", "scan.json", "--json", "--no-upload"],
            console_factory=lambda: console,
        )

    assert exit_code == 0
    mock_ingest.assert_called_once_with(
        "scan.json",
        upload=False,
        token=None,
        cross_reference_path=None,
    )
    assert json.loads(mock_print.call_args.args[0]) == {"danger": []}
    console.print.assert_called_once_with("[green]Ingested 0 findings[/green]")


def test_provenance_command_json_output_prints_report(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    report = Mock()
    report.to_dict.return_value = {"summary": {"total_files": 0}, "agent_files": []}

    with (
        patch(
            "skylos.reporting.provenance.analyze_provenance", return_value=report
        ) as mock_analyze,
        patch("builtins.print") as mock_print,
    ):
        from skylos.commands.provenance_cmd import run_provenance_command

        exit_code = run_provenance_command(
            [str(target), "--json"],
            console_factory=lambda: Mock(),
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
            get_git_root_func=lambda: None,
        )

    assert exit_code == 0
    mock_analyze.assert_called_once_with(str(target.resolve()), base_ref=None)
    assert json.loads(mock_print.call_args.args[0])["summary"]["total_files"] == 0


@pytest.mark.parametrize("gate_exit", [0, 1])
def test_cicd_gate_command_reads_input_and_returns_gate_exit(tmp_path, gate_exit):
    # A compared gate needs its own tracked base; CI's checkout is unrelated
    # to this dispatch fixture and must not become its policy/security scope.
    assert write_text_no_symlink(tmp_path / "example.py", "ANSWER = 42\n")
    for arguments in (
        ("init", "-q"),
        ("add", "example.py"),
        (
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "gate fixture base",
        ),
    ):
        subprocess.run(
            ["git", *arguments], cwd=tmp_path, check=True, capture_output=True
        )
    results_path = tmp_path / "results.json"
    result = {"project_root": str(tmp_path), "danger": [], "quality": []}
    assert write_text_no_symlink(results_path, json.dumps(result))
    from skylos.commands.cicd_cmd import run_cicd_command

    mock_gate = Mock(return_value=gate_exit)

    exit_code = run_cicd_command(
        [
            "gate",
            str(tmp_path),
            "--input",
            str(results_path),
            "--strict",
            "--diff-base",
            "HEAD",
        ],
        console_factory=lambda: Mock(),
        load_config_func=lambda path: {},
        run_gate_interaction_func=mock_gate,
        emit_github_annotations_func=Mock(),
    )

    assert exit_code == gate_exit
    mock_gate.assert_called_once()
    assert mock_gate.call_args.kwargs["strict"] is True
    assert mock_gate.call_args.kwargs["result"] == result


def test_cicd_init_rejects_control_characters_in_scan_path(tmp_path):
    from skylos.commands.cicd_cmd import run_cicd_command

    console = Mock()
    output = tmp_path / "skylos.yml"
    exit_code = run_cicd_command(
        [
            "init",
            "--scan-path",
            "apps/api\n      - name: Injected",
            "--output",
            str(output),
        ],
        console_factory=lambda: console,
        load_config_func=lambda path: {},
        run_gate_interaction_func=Mock(),
        emit_github_annotations_func=Mock(),
    )

    assert exit_code == 1
    assert not output.exists()
    assert "Invalid workflow option" in console.print.call_args.args[0]


def test_cicd_review_command_passes_evidence_cards_flag(tmp_path, monkeypatch):
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"project_root": str(tmp_path), "danger": []}))
    defense_path = tmp_path / "defense.json"
    defense_path.write_text(json.dumps({"findings": []}))
    monkeypatch.chdir(tmp_path)
    from skylos.commands.cicd_cmd import run_cicd_command

    with patch("skylos.cicd.review.run_pr_review") as mock_review:
        exit_code = run_cicd_command(
            [
                "review",
                "--input",
                str(results_path),
                "--pr",
                "12",
                "--repo",
                "owner/repo",
                "--evidence-cards",
                "--defense-input",
                defense_path.name,
            ],
            console_factory=lambda: Mock(),
            load_config_func=lambda path: {},
            run_gate_interaction_func=Mock(),
            emit_github_annotations_func=Mock(),
        )

    assert exit_code == 0
    assert mock_review.call_args.kwargs["evidence_cards"] is True
    assert mock_review.call_args.kwargs["defense_report"] == {"findings": []}
    assert mock_review.call_args.kwargs["pr_number"] == 12


def test_cicd_review_rejects_symlink_defense_sidecar(tmp_path, monkeypatch):
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"project_root": str(tmp_path), "danger": []}))
    target = tmp_path / "outside.json"
    target.write_text(json.dumps({"findings": ["outside"]}))
    defense_path = tmp_path / "defense.json"
    try:
        defense_path.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    monkeypatch.chdir(tmp_path)
    from skylos.commands.cicd_cmd import run_cicd_command

    console = Mock()
    with patch("skylos.cicd.review.run_pr_review") as mock_review:
        exit_code = run_cicd_command(
            [
                "review",
                "--input",
                str(results_path),
                "--pr",
                "12",
                "--repo",
                "owner/repo",
                "--defense-input",
                defense_path.name,
            ],
            console_factory=lambda: console,
            load_config_func=lambda path: {},
            run_gate_interaction_func=Mock(),
            emit_github_annotations_func=Mock(),
        )

    assert exit_code == 0
    assert mock_review.call_args.kwargs["defense_report"] is None
    assert "Could not read defense results" in console.print.call_args.args[0]


def test_cicd_review_sidecar_accepts_runner_temp_path(tmp_path, monkeypatch):
    defense_path = tmp_path / "defense.json"
    defense_path.write_text(json.dumps({"findings": []}))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    from skylos.commands.cicd_cmd import _read_review_sidecar_json

    assert _read_review_sidecar_json(
        str(defense_path),
        label="--defense-input",
    ) == {"findings": []}


def test_cicd_review_sidecar_rejects_oversized_file(tmp_path, monkeypatch):
    defense_path = tmp_path / "defense.json"
    defense_path.write_text("[]" * 10, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    from skylos.commands import cicd_cmd

    monkeypatch.setattr(cicd_cmd, "REVIEW_SIDECAR_MAX_BYTES", 4)

    with pytest.raises(ValueError, match="too large"):
        cicd_cmd._read_review_sidecar_json(
            defense_path.name,
            label="--defense-input",
        )


def test_cli_guardrail_static_json_output_passthrough(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "skylos.cloud.sync.load_custom_rules",
        lambda: {"rules": [], "status": "not_connected"},
    )
    result = {
        "unused_functions": [{"name": "unused_func", "file": "test.py", "line": 10}],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "analysis_summary": {"total_files": 1, "excluded_folders": []},
    }
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", str(tmp_path), "--json", "--no-provenance"],
    )

    with (
        patch(
            "skylos.cli.run_analyze", return_value=json.dumps(result)
        ) as mock_analyze,
        patch("skylos.cli.setup_logger"),
        patch("skylos.cli.Progress") as mock_progress,
        patch("builtins.print") as mock_print,
    ):
        mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
        cli.main()

    mock_analyze.assert_called_once()
    mock_print.assert_called_once()
    payload = json.loads(mock_print.call_args.args[0])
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
    coverage = payload["analysis_summary"].pop("analysis_coverage")
    assert coverage["status"] == "complete"
    assert coverage["exit_blocking"] is False
    from skylos.reporting.top_risks import add_report_guidance

    assert payload == add_report_guidance(expected, config={})


def test_cli_guardrail_debt_changed_json_keeps_project_scope(tmp_path, monkeypatch):
    snapshot = _debt_snapshot(tmp_path, hotspot_scope="changed")
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "debt", str(tmp_path), "--changed", "--json"],
    )

    with (
        patch(
            "skylos.cli.get_git_changed_files",
            return_value=[tmp_path / "app/services.py"],
        ),
        patch("skylos.debt.run_debt_analysis", return_value=snapshot),
        patch("skylos.debt.load_policy", return_value=None),
        patch("skylos.cli.Console", return_value=Mock()),
        patch("builtins.print") as mock_print,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    payload = json.loads(mock_print.call_args.args[0])
    assert payload["score"]["scope"] == "project"
    assert payload["summary"]["scope"]["score"] == "project"
    assert payload["summary"]["scope"]["hotspots"] == "changed"
    assert payload["hotspots"][0]["priority_score"] == 38.87


def test_cli_guardrail_debt_uses_uniform_exclude_flags_and_config(
    tmp_path, monkeypatch
):
    snapshot = _debt_snapshot(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            "debt",
            str(tmp_path),
            "--no-default-excludes",
            "--exclude",
            "build",
            "dist",
            "--exclude-folder",
            "legacy",
            "--include-folder",
            "vendor",
        ],
    )

    with (
        patch(
            "skylos.cli.load_config",
            return_value={"exclude": ["generated", "vendor"]},
        ),
        patch("skylos.debt.run_debt_analysis", return_value=snapshot) as mock_debt,
        patch("skylos.debt.load_policy", return_value=None),
        patch("skylos.debt.format_debt_table", return_value="ok"),
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    assert set(mock_debt.call_args.kwargs["exclude_folders"]) == {
        "build",
        "dist",
        "generated",
        "legacy",
    }


def test_cli_guardrail_debt_subdir_save_baseline_rejected(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    target = project / "src"
    target.mkdir(parents=True)
    snapshot = _debt_snapshot(project)
    console = Mock()
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "debt", str(target), "--save-baseline"],
    )

    with (
        patch("skylos.debt.run_debt_analysis", return_value=snapshot),
        patch("skylos.debt.load_policy", return_value=None),
        patch("skylos.debt.save_baseline") as mock_save,
        patch("skylos.cli.Console", return_value=console),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 1
    mock_save.assert_not_called()
    assert (
        "--save-baseline only supports project-root scans"
        in console.print.call_args.args[0]
    )


def test_cli_guardrail_debt_top_flag_overrides_policy(tmp_path, monkeypatch):
    snapshot = _debt_snapshot(tmp_path)
    policy = Mock(report_top=1, gate_min_score=None, gate_fail_on_status=None)
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "debt", str(tmp_path), "--top", "2"],
    )

    with (
        patch("skylos.debt.run_debt_analysis", return_value=snapshot),
        patch("skylos.debt.load_policy", return_value=policy),
        patch("skylos.debt.format_debt_table", return_value="ok") as mock_table,
        patch("skylos.cli.Console", return_value=Mock()),
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    assert mock_table.call_args.kwargs["top"] == 2


def test_cli_guardrail_agent_watch_forwards_learn_flag(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", "agent", "watch", "repo", "--once", "--learn", "--format", "json"],
    )

    with (
        patch(
            "skylos.agents.center.watch_project", return_value={"summary": {}}
        ) as mock_watch,
        patch("builtins.print") as mock_print,
        pytest.raises(SystemExit) as exc,
    ):
        cli.main()

    assert exc.value.code == 0
    assert mock_watch.call_args.kwargs["enable_learning"] is True
    mock_print.assert_called_once()


_DEFEND_FIXTURE_APP = """
import openai
from flask import request
client = openai.OpenAI()

def run():
    msg = request.get_json()["message"]
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": msg}],
    )
    return eval(response.choices[0].message.content)
"""


def _write_defend_fixture(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    _write_fixture_file_no_follow(target / "app.py", _DEFEND_FIXTURE_APP)
    return target


def _write_fixture_file_no_follow(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd: int | None = None
    try:
        fd = os.open(  # skylos: ignore[SKY-D215] pytest tmp_path fixture controls the fixture root
            path, flags, 0o600
        )
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(text)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def test_defend_command_format_json_matches_json_flag(tmp_path):
    target = _write_defend_fixture(tmp_path)
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    printed = []
    with patch("builtins.print", side_effect=lambda *a, **k: printed.append(a[0])):
        exit_alias = run_defend_command(
            [str(target), "--json"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )
        exit_format = run_defend_command(
            [str(target), "--format", "json"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_alias == exit_format == 0
    alias_payload = json.loads(printed[0])
    format_payload = json.loads(printed[1])
    assert alias_payload["version"] == format_payload["version"] == "1.1"
    assert alias_payload["skylos_version"] == format_payload["skylos_version"]
    assert (
        alias_payload["attestation"]["digest"]
        == format_payload["attestation"]["digest"]
    )
    assert "framework_evidence" in alias_payload
    assert alias_payload["findings"] == format_payload["findings"]


def test_defend_command_json_conflicts_with_other_format(tmp_path):
    target = _write_defend_fixture(tmp_path)
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    exit_code = run_defend_command(
        [str(target), "--json", "--format", "md"],
        console_factory=lambda: console,
        progress_factory=lambda *args, **kwargs: _progress_ctx(),
    )

    assert exit_code == 1
    assert "--json conflicts with --format md" in console.print.call_args.args[0]


def test_defend_command_format_md_prints_evidence_report(tmp_path):
    target = _write_defend_fixture(tmp_path)
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    with patch("builtins.print") as mock_print:
        exit_code = run_defend_command(
            [str(target), "--format", "md"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    mock_print.assert_called_once()
    markdown = mock_print.call_args.args[0]
    assert "# Skylos Agent Verification Report" in markdown
    assert "## Attestation" in markdown
    assert "## Regulatory Framework Evidence" in markdown
    assert "OWASP Agentic Top 10 2026" in markdown


def test_defend_command_format_sarif_writes_failed_checks_only(tmp_path):
    target = _write_defend_fixture(tmp_path)
    output_file = tmp_path / "out.sarif"
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    exit_code = run_defend_command(
        [str(target), "--format", "sarif", "-o", str(output_file)],
        console_factory=lambda: console,
        progress_factory=lambda *args, **kwargs: _progress_ctx(),
    )

    assert exit_code == 0
    sarif = json.loads(output_file.read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Skylos Defend"
    assert run["results"], "expected failed defense checks in SARIF"
    for result in run["results"]:
        assert result["ruleId"]
    assert "skylos_attestation" in run["properties"]


def test_defend_command_sarif_gate_still_sets_exit_code(tmp_path):
    target = _write_defend_fixture(tmp_path)
    output_file = tmp_path / "out.sarif"
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    exit_code = run_defend_command(
        [
            str(target),
            "--format",
            "sarif",
            "-o",
            str(output_file),
            "--fail-on",
            "critical",
        ],
        console_factory=lambda: console,
        progress_factory=lambda *args, **kwargs: _progress_ctx(),
    )

    assert exit_code == 1
    assert output_file.exists()


def test_defend_command_writes_github_step_summary(tmp_path, monkeypatch):
    target = _write_defend_fixture(tmp_path)
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    exit_code = run_defend_command(
        [str(target), "--fail-on", "critical"],
        console_factory=lambda: console,
        progress_factory=lambda *args, **kwargs: _progress_ctx(),
    )

    assert exit_code == 1
    summary = summary_file.read_text(encoding="utf-8")
    assert "## Skylos Agent Verification" in summary
    assert "Defense score" in summary
    assert "FAIL" in summary


def test_defend_github_step_summary_rejects_symlink(tmp_path, monkeypatch):
    real_summary = tmp_path / "real.md"
    real_summary.write_text("existing\n", encoding="utf-8")
    summary_link = tmp_path / "summary.md"
    try:
        summary_link.symlink_to(real_summary)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_link))

    from skylos.commands.defend_cmd import _write_defend_github_summary

    _write_defend_github_summary(lambda: "new summary")

    assert real_summary.read_text(encoding="utf-8") == "existing\n"


def test_defend_command_empty_path_supports_md_and_sarif(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    with patch("builtins.print") as mock_print:
        exit_md = run_defend_command(
            [str(target), "--format", "md"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )
    markdown = mock_print.call_args.args[0]
    assert exit_md == 0
    assert "# Skylos Agent Verification Report" in markdown

    with patch("builtins.print") as mock_print:
        exit_sarif = run_defend_command(
            [str(target), "--format", "sarif"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )
    sarif = json.loads(mock_print.call_args.args[0])
    assert exit_sarif == 0
    assert sarif["runs"][0]["results"] == []


def test_defend_command_empty_json_carries_attestation(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    console = Mock()

    from skylos.commands.defend_cmd import run_defend_command

    with patch("builtins.print") as mock_print:
        exit_code = run_defend_command(
            [str(target), "--json"],
            console_factory=lambda: console,
            progress_factory=lambda *args, **kwargs: _progress_ctx(),
        )

    assert exit_code == 0
    payload = json.loads(mock_print.call_args.args[0])
    assert payload["version"] == "1.1"
    assert payload["skylos_version"]
    assert payload["project"]
    assert len(payload["attestation"]["digest"]) == 64
