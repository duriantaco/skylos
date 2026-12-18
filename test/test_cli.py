#!/usr/bin/env python3
from io import StringIO
from pathlib import Path
from copy import deepcopy

import pytest
import json
import logging
from unittest.mock import Mock, mock_open, patch
import sys
import types
from rich.console import Console
from rich.table import Table
from rich.tree import Tree as RichTree
import skylos.cli as cli
from skylos.api import BASE_URL

from skylos.cli import (
    CleanFormatter,
    setup_logger,
    remove_unused_import,
    remove_unused_function,
    interactive_selection,
    print_badge,
    main,
)
from skylos.commands.scan_cmd import _write_scan_output
from skylos.reporting.provenance import ProvenanceReport
from skylos.reporting.finding_types import (
    annotate_finding_types,
    summarize_finding_types,
)


@pytest.fixture(autouse=True)
def _placeholder_scan_paths(monkeypatch):
    """These tests mock the analyzer and pass placeholder paths such as
    ``test_path``; the missing-path check has its own tests."""
    import skylos.commands.scan_cmd as scan_cmd

    monkeypatch.setattr(
        scan_cmd, "_exit_on_missing_scan_paths", lambda args, *, cli_module: None
    )


def _with_finding_type_metadata(result, *, strict=False):
    """Expected scan output for a disconnected Cloud custom-rule loader."""
    from skylos.core.gate_incomplete import analysis_coverage, coverage_record

    expected = deepcopy(result)
    expected.setdefault("analysis_summary", {})["custom_rules_coverage"] = {
        "status": "not_connected",
        "rule_count": 0,
    }
    # What was and was not analysed, as this run's exit code sees it
    # (test/test_coverage_gaps.py covers the record itself).
    expected["analysis_summary"]["analysis_coverage"] = coverage_record(
        analysis_coverage(expected, strict=strict)
    )
    annotate_finding_types(expected)
    expected.setdefault("analysis_summary", {})["finding_type_counts"] = (
        summarize_finding_types(expected)
    )
    from skylos.reporting.top_risks import add_report_guidance

    add_report_guidance(expected, config={})
    return expected


@pytest.fixture
def disconnected_custom_rules(monkeypatch, tmp_path):
    """These output-contract tests do not load a developer's Cloud rules."""
    monkeypatch.setattr(
        "skylos.cloud.sync.load_custom_rules",
        lambda: {"rules": [], "status": "not_connected"},
    )
    monkeypatch.chdir(tmp_path)


def test_scan_output_rejects_symlink_without_clobbering_target(tmp_path):
    victim = tmp_path / "victim.json"
    victim.write_text("KEEP", encoding="utf-8")
    output_file = tmp_path / "scan.json"
    try:
        output_file.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")

    with pytest.raises(OSError, match="could not safely write"):
        _write_scan_output(str(output_file), '{"scan":true}')

    assert victim.read_text(encoding="utf-8") == "KEEP"


def test_agent_findings_result_json_preserves_ai_defect_category():
    result = cli._agent_findings_to_result_json(
        [
            {
                "_category": "ai_defects",
                "rule_id": "SKY-A101",
                "file": "app.py",
                "line": 4,
            }
        ]
    )

    assert [item["rule_id"] for item in result["ai_defects"]] == ["SKY-A101"]
    assert result["quality"] == []


def test_agent_findings_result_json_preserves_unused_file_category():
    result = cli._agent_findings_to_result_json(
        [{"rule_id": "SKY-E003", "file": "unused.js", "line": 1}]
    )

    assert [item["rule_id"] for item in result["unused_files"]] == ["SKY-E003"]
    assert result["quality"] == []


class TestCleanFormatter:
    def test_clean_formatter_removes_metadata(self):
        """Test that CleanFormatter only returns the message."""
        formatter = CleanFormatter()

        record = Mock()
        record.getMessage.return_value = "Test message"

        result = formatter.format(record)
        assert result == "Test message"

        record.getMessage.assert_called_once()


class TestSetupLogger:
    def teardown_method(self):
        logger = logging.getLogger("skylos")
        logger.handlers.clear()
        logger.propagate = True

    @patch("skylos.cli.logging.FileHandler")
    @patch("skylos.cli.RichHandler")
    def test_setup_logger_console_only(self, mock_rich_handler, mock_file_handler):
        """Test logger setup without output file."""
        mock_handler = Mock()
        mock_rich_handler.return_value = mock_handler

        logger = setup_logger()

        assert logger.name == "skylos"
        mock_rich_handler.assert_called_once()
        mock_file_handler.assert_not_called()

    @patch("skylos.cli.logging.FileHandler")
    @patch("skylos.cli.RichHandler")
    def test_setup_logger_with_output_file(self, mock_rich_handler, mock_file_handler):
        """Test logger setup with output file."""
        mock_rich_handler.return_value = Mock()
        mock_file_handler.return_value = Mock()

        logger = setup_logger("output.log")

        assert logger.name == "skylos"
        mock_rich_handler.assert_called_once()
        mock_file_handler.assert_called_once_with("output.log", encoding="utf-8")

    def test_setup_logger_can_keep_logs_off_stdout(self, capsys):
        logger = setup_logger(log_to_stderr=True)

        logger.warning("registry lookup failed")

        captured = capsys.readouterr()
        assert captured.out == ""
        assert "registry lookup failed" in captured.err
        assert logger.console.stderr is False

    def test_main_json_output_sends_logs_to_stderr(self):
        with (
            patch("sys.argv", ["cli.py", "test_path", "--json"]),
            patch("skylos.cli.setup_logger", side_effect=RuntimeError("stop")) as setup,
            pytest.raises(RuntimeError),
        ):
            main()

        setup.assert_called_once_with(log_to_stderr=True)

    def test_remove_simple_import(self):
        """Test removing a simple import statement."""
        content = """import os
import sys
import json

def main():
    print(sys.version)
"""

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)) as mock_read,
            patch("pathlib.Path.write_text") as mock_write,
            patch(
                "skylos.cli.remove_unused_import_cst", return_value=("NEW_CODE", True)
            ) as mock_codemod,
        ):
            result = remove_unused_import("test.py", "os", 1)

            assert result is True
            mock_read.assert_called_once()
            mock_codemod.assert_called_once()
            mock_write.assert_called_once_with("NEW_CODE", encoding="utf-8", newline="")

    def test_remove_from_multi_import(self):
        content = "import os, sys, json\n"

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)),
            patch("pathlib.Path.write_text") as mock_write,
            patch("skylos.cli.remove_unused_import_cst", return_value=("X", True)),
        ):
            result = remove_unused_import("test.py", "os", 1)

            assert result is True
            mock_write.assert_called_once()

    def test_remove_from_import_statement(self):
        content = "from collections import defaultdict, Counter\n"

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)),
            patch("pathlib.Path.write_text") as mock_write,
            patch("skylos.cli.remove_unused_import_cst", return_value=("X", True)),
        ):
            result = remove_unused_import("test.py", "Counter", 1)

            assert result is True
            mock_write.assert_called_once()

    def test_remove_entire_from_import(self):
        content = "from collections import defaultdict\n"

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)),
            patch("pathlib.Path.write_text") as mock_write,
            patch("skylos.cli.remove_unused_import_cst", return_value=("", True)),
        ):
            result = remove_unused_import("test.py", "defaultdict", 1)

            assert result is True
            mock_write.assert_called_once_with("", encoding="utf-8", newline="")

    def test_remove_import_file_error(self):
        """handling file errors when removing imports."""
        with patch(
            "pathlib.Path.open", side_effect=FileNotFoundError("File not found")
        ):
            result = remove_unused_import("nonexistent.py", "os", 1)
            assert result is False


class TestRemoveUnusedFunction:
    def test_remove_simple_function(self):
        """test remove a simple function."""
        content = """def used_function():
    return "used"

def unused_function():
    return "unused"

def another_function():
    return "another"
"""

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)),
            patch("pathlib.Path.write_text") as mock_write,
            patch(
                "skylos.cli.remove_unused_function_cst",
                return_value=("NEW_FUNC_CODE", True),
            ),
        ):
            result = remove_unused_function("test.py", "unused_function", 4)

        assert result is True
        mock_write.assert_called_once_with(
            "NEW_FUNC_CODE", encoding="utf-8", newline=""
        )

    def test_remove_function_with_decorators(self):
        """removing function with decorators."""
        content = """@property
@decorator
def unused_function():
    return "unused"
"""

        with (
            patch("pathlib.Path.open", mock_open(read_data=content)),
            patch("pathlib.Path.write_text") as mock_write,
            patch("skylos.cli.remove_unused_function_cst", return_value=("X", True)),
        ):
            result = remove_unused_function("test.py", "unused_function", 3)

        assert result is True
        mock_write.assert_called_once()

    def test_remove_function_file_error(self):
        with patch(
            "pathlib.Path.open", side_effect=FileNotFoundError("File not found")
        ):
            result = remove_unused_function("nonexistent.py", "func", 1)
            assert result is False

    def test_remove_function_parse_error(self):
        with patch("pathlib.Path.open", side_effect=SyntaxError("Invalid syntax")):
            result = remove_unused_function("test.py", "func", 1)
            assert result is False


class TestInteractiveSelection:
    @pytest.fixture
    def mock_console(self):
        return Mock()

    @pytest.fixture
    def sample_unused_items(self):
        """create fake sample unused items for testing"""
        functions = [
            {"name": "unused_func1", "file": "test1.py", "line": 10},
            {"name": "unused_func2", "file": "test2.py", "line": 20},
        ]
        imports = [
            {"name": "unused_import1", "file": "test1.py", "line": 1},
            {"name": "unused_import2", "file": "test2.py", "line": 2},
        ]
        return functions, imports

    def test_interactive_selection_unavailable(self, mock_console, sample_unused_items):
        functions, imports = sample_unused_items

        with patch("skylos.cli.INTERACTIVE_AVAILABLE", False):
            selected_functions, selected_imports = interactive_selection(
                mock_console, functions, imports
            )

        assert selected_functions == []
        assert selected_imports == []
        mock_console.print.assert_called_once()

    @patch("skylos.cli.inquirer")
    def test_interactive_selection_with_selections(
        self, mock_inquirer, mock_console, sample_unused_items
    ):
        functions, imports = sample_unused_items

        mock_inquirer.prompt.side_effect = [
            {"functions": [functions[0]]},
            {"imports": [imports[1]]},
        ]

        with patch("skylos.cli.INTERACTIVE_AVAILABLE", True):
            selected_functions, selected_imports = interactive_selection(
                mock_console, functions, imports
            )

            assert selected_functions == [functions[0]]
            assert selected_imports == [imports[1]]
            assert mock_inquirer.prompt.call_count == 2
            assert mock_console.print.call_count >= 1
            printed_messages = [
                str(call.args[0]) for call in mock_console.print.call_args_list
            ]

            assert any("Select" in msg for msg in printed_messages)

    @patch("skylos.cli.inquirer")
    def test_interactive_selection_no_selections(
        self, mock_inquirer, mock_console, sample_unused_items
    ):
        functions, imports = sample_unused_items

        mock_inquirer.prompt.return_value = None

        with patch("skylos.cli.INTERACTIVE_AVAILABLE", True):
            selected_functions, selected_imports = interactive_selection(
                mock_console, functions, imports
            )

        assert selected_functions == []
        assert selected_imports == []

    def test_interactive_selection_empty_lists(self, mock_console):
        selected_functions, selected_imports = interactive_selection(
            mock_console, [], []
        )

        assert selected_functions == []
        assert selected_imports == []


class TestPrintBadge:
    @pytest.fixture
    def mock_logger(self):
        logger = Mock()
        logger.console = Mock()
        return logger

    def test_print_badge_zero_dead_code(self, mock_logger):
        """Test badge printing with zero dead code."""
        print_badge(0, mock_logger)

        calls = [c.args[0] for c in mock_logger.console.print.call_args_list]
        badge_call = next(
            (c for c in calls if isinstance(c, str) and "Dead_Code-0_candidates" in c),
            None,
        )
        assert badge_call is not None
        assert "brightgreen" in badge_call

    def test_print_badge_with_dead_code(self, mock_logger):
        print_badge(5, mock_logger)

        calls = [c.args[0] for c in mock_logger.console.print.call_args_list]
        badge_call = next(
            (c for c in calls if isinstance(c, str) and "Dead_Code-5" in c),
            None,
        )
        assert badge_call is not None
        assert "orange" in badge_call


class TestBadgeSummary:
    def _printed(self, logger):
        return [
            call.args[0] for call in logger.console.print.call_args_list if call.args
        ]

    def test_counts_use_singular_and_plural(self):
        logger = Mock()
        logger.console = Mock()

        print_badge(
            1,
            logger,
            danger_enabled=True,
            danger_count=1,
            quality_enabled=True,
            quality_count=7,
            show_badge=False,
        )

        printed = self._printed(logger)
        assert "Found 1 dead-code item, 1 security issue and 7 quality issues." in (
            printed
        )

    @pytest.mark.parametrize("dead_code", [0, 6])
    def test_no_second_badge_after_the_grade_badge(self, dead_code):
        logger = Mock()
        logger.console = Mock()

        print_badge(dead_code, logger, show_badge=False)

        printed = self._printed(logger)
        assert not any(isinstance(item, cli.Panel) for item in printed)
        assert not any("img.shields.io" in str(item) for item in printed)

    @pytest.mark.parametrize("dead_code", [0, 6])
    def test_badge_is_skylos_branded(self, dead_code):
        logger = Mock()
        logger.console = Mock()

        print_badge(dead_code, logger)

        badges = [p for p in self._printed(logger) if "img.shields.io" in str(p)]
        assert len(badges) == 1
        assert "codacy" not in badges[0] and "logo=" not in badges[0]
        assert badges[0].endswith("(https://github.com/duriantaco/skylos)")

    @pytest.mark.parametrize(("graded", "show_badge"), [(True, False), (False, True)])
    def test_scan_offers_a_badge_once(self, monkeypatch, graded, show_badge):
        result = {"analysis_summary": {"total_files": 1}, "quality": []}
        if graded:
            result["grade"] = {"overall": {"letter": "A", "score": 95}}
        monkeypatch.setattr(cli.sys, "argv", ["skylos", "."])

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.render_results"),
            patch("skylos.cli.print_badge") as badge,
            patch("skylos.cli._is_tty", return_value=False),
        ):
            cli.main()

        assert badge.call_args.kwargs["show_badge"] is show_badge


class TestMainFunction:
    @pytest.fixture
    def mock_skylos_result(self):
        return {
            "unused_functions": [
                {"name": "unused_func", "file": "test.py", "line": 10}
            ],
            "unused_imports": [{"name": "unused_import", "file": "test.py", "line": 1}],
            "unused_parameters": [],
            "unused_variables": [],
            "analysis_summary": {"total_files": 2, "excluded_folders": []},
        }

    def test_main_json_output(
        self, mock_skylos_result, disconnected_custom_rules, tmp_path
    ):
        """testing main function with JSON output"""
        test_args = ["cli.py", str(tmp_path), "--json", "--no-provenance"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print") as mock_print,
            patch("skylos.cli.setup_logger"),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            mock_analyze.assert_called_once()
            mock_print.assert_called_once_with(
                json.dumps(_with_finding_type_metadata(mock_skylos_result))
            )

    @pytest.mark.parametrize("format_args", [["--json"], ["--format", "json"]])
    def test_main_json_remains_parseable_when_analysis_logs(
        self, mock_skylos_result, tmp_path, monkeypatch, capsys, format_args,
        disconnected_custom_rules,
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            ["skylos", str(tmp_path), *format_args, "--no-provenance"],
        )

        def analyze_with_warning(*_args, **_kwargs):
            logging.getLogger("skylos").warning("dependency inventory unavailable")
            return json.dumps(mock_skylos_result)

        with (
            patch("skylos.cli.run_analyze", side_effect=analyze_with_warning),
            patch("skylos.cli.load_config", return_value={}),
        ):
            main()

        captured = capsys.readouterr()
        assert json.loads(captured.out) == _with_finding_type_metadata(
            mock_skylos_result
        )
        assert "dependency inventory unavailable" in captured.err

    def test_main_config_file_is_loaded_and_forwarded(
        self, mock_skylos_result, tmp_path, monkeypatch
    ):
        config_dir = tmp_path / "quality"
        config_dir.mkdir()
        config_path = config_dir / "skylos.toml"
        config_path.write_text("[skylos]\nquality_enabled = true", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        test_args = [
            "cli.py",
            ".",
            "--json",
            "--config-file",
            "quality/skylos.toml",
            "--no-provenance",
        ]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger"),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            assert mock_analyze.call_args.kwargs["enable_quality"] is True
            assert mock_analyze.call_args.kwargs["config_file"] == config_path.resolve()

    def test_main_verbose_output(self, mock_skylos_result):
        """with verbose"""
        test_args = ["cli.py", "test_path", "--verbose"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.Progress") as mock_progress,
            patch("skylos.cli.upload_report") as mock_upload,
            # The closing badge reads the console from the real "skylos"
            # logger, which the mocked setup_logger never configures.
            patch("skylos.cli.print_badge"),
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_analyze.return_value = json.dumps(mock_skylos_result)
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_upload.return_value = {"success": True, "quality_gate_passed": True}

            main()

            mock_logger.setLevel.assert_called_with(logging.DEBUG)

    def test_main_analysis_error(self):
        test_args = ["cli.py", "test_path"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze", side_effect=Exception("Analysis failed")),
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.parse_exclude_folders", return_value=set()),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())

            with pytest.raises(SystemExit):
                main()

            mock_logger.error.assert_called_with(
                "Error during analysis: Analysis failed"
            )

    def test_main_auto_enables_danger_for_security_contracts(self, mock_skylos_result):
        test_args = ["cli.py", "test_path", "--json", "--no-provenance"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.load_config") as mock_load_config,
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_load_config.return_value = {
                "exclude": [],
                "security_contracts": [
                    {
                        "framework": "fastapi",
                        "file": "app/api/routes.py",
                        "handler": "list_users",
                        "guards": ["require_admin"],
                    }
                ],
            }
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            assert mock_analyze.call_args.kwargs["enable_danger"] is True

    def test_main_ai_defects_flag_enables_ai_defect_scan(self, mock_skylos_result):
        test_args = ["cli.py", "test_path", "--ai-defects", "--json", "--no-provenance"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger"),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            assert mock_analyze.call_args.kwargs["enable_ai_defects"] is True

    def test_main_all_includes_ai_defect_scan(self, mock_skylos_result):
        test_args = ["cli.py", "test_path", "--all", "--json", "--no-provenance"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger"),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            assert mock_analyze.call_args.kwargs["enable_ai_defects"] is True

    def test_main_uses_policy_enabled_categories_when_no_flags(
        self, mock_skylos_result
    ):
        test_args = ["cli.py", "test_path", "--json", "--no-provenance"]

        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.load_config") as mock_load_config,
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_load_config.return_value = {
                "exclude": [],
                "security_enabled": True,
                "secrets_enabled": True,
                "quality_enabled": True,
                "ai_defects_enabled": True,
            }
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

            assert mock_analyze.call_args.kwargs["enable_danger"] is True
            assert mock_analyze.call_args.kwargs["enable_secrets"] is True
            assert mock_analyze.call_args.kwargs["enable_quality"] is True
            assert mock_analyze.call_args.kwargs["enable_ai_defects"] is True

    @pytest.mark.parametrize(
        "policy",
        [
            {"secrets_enabled": True},
            {"gate": {"enabled": True, "block_secrets": True}},
        ],
    )
    def test_main_gate_scans_secrets_when_policy_requires_them_with_danger_flag(
        self, mock_skylos_result, policy
    ):
        test_args = [
            "cli.py",
            "test_path",
            "--danger",
            "--gate",
            "--json",
            "--no-provenance",
        ]
        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.load_config", return_value={"exclude": [], **policy}),
            patch("skylos.cli._formatted_output_gate_exit_code", return_value=0),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

        assert mock_analyze.call_args.kwargs["enable_danger"] is True
        assert mock_analyze.call_args.kwargs["enable_secrets"] is True

    def test_main_explicit_danger_keeps_secrets_off_without_secret_policy(
        self, mock_skylos_result
    ):
        test_args = ["cli.py", "test_path", "--danger", "--json", "--no-provenance"]
        with (
            patch("sys.argv", test_args),
            patch("skylos.cli.run_analyze") as mock_analyze,
            patch("builtins.print"),
            patch("skylos.cli.setup_logger") as mock_setup_logger,
            patch("skylos.cli.load_config", return_value={"exclude": []}),
            patch("skylos.cli.Progress") as mock_progress,
        ):
            mock_logger = Mock()
            mock_logger.console = Mock()
            mock_setup_logger.return_value = mock_logger
            mock_progress.return_value.__enter__.return_value = Mock(add_task=Mock())
            mock_analyze.return_value = json.dumps(mock_skylos_result)

            main()

        assert mock_analyze.call_args.kwargs["enable_secrets"] is False


def _progress_ctx():
    cm = Mock()
    cm.__enter__ = Mock(
        return_value=Mock(add_task=Mock(return_value="t"), update=Mock())
    )
    cm.__exit__ = Mock(return_value=False)
    return cm


_FAKE_MERGE_BASE = "0123456789abcdef0123456789abcdef01234567"
_INJECTED_DIFF_GUARDS = ("--no-ext-diff", "--no-textconv")


def _git_subcommand(cmd):
    """Git argv after the ``git_safety`` hardening prefix (global flags, -c)."""
    i = 1
    while i < len(cmd):
        if cmd[i] == "-c":
            i += 2
        elif cmd[i].startswith("--"):
            i += 1
        else:
            break
    return list(cmd[i:])


def _plain_git(cmd):
    """``["git", subcommand, ...]`` without the hardening prefix or guards."""
    if not cmd or cmd[0] != "git":
        return list(cmd)
    return [
        "git",
        *(arg for arg in _git_subcommand(cmd) if arg not in _INJECTED_DIFF_GUARDS),
    ]


def _fake_git(diff_stdout="", untracked=(), merge_base=_FAKE_MERGE_BASE):
    """subprocess.run stand-in answering merge-base, diff and ls-files."""

    def run(cmd, *args, **kwargs):
        if _plain_git(cmd)[:2] == ["git", "merge-base"]:
            return Mock(returncode=0, stdout=f"{merge_base}\n", stderr="")
        if _plain_git(cmd)[:2] == ["git", "ls-files"]:
            return Mock(
                returncode=0, stdout="".join(f"{p}\0" for p in untracked), stderr=""
            )
        return Mock(returncode=0, stdout=diff_stdout, stderr="")

    return run


def test_shorten_path_non_pathlike_returns_str():
    assert cli._shorten_path(123) == "123"


def test_apply_display_filters_severity_filters_without_crashing():
    result = {
        "analysis_summary": {"total_files": 1},
        "quality": [
            {"severity": "LOW", "file": "src/a.py", "message": "low"},
            {"severity": "MEDIUM", "file": "src/b.py", "message": "medium"},
            {"severity": "HIGH", "file": "src/c.py", "message": "high"},
        ],
        "danger": [],
        "secrets": [],
        "unused_functions": [{"name": "unused", "file": "src/a.py", "line": 1}],
    }

    filtered = cli._apply_display_filters(result, severity="medium")

    assert filtered["quality"] == [
        {"severity": "MEDIUM", "file": "src/b.py", "message": "medium"},
        {"severity": "HIGH", "file": "src/c.py", "message": "high"},
    ]
    assert filtered["unused_functions"] == []
    assert filtered["analysis_summary"]["total_files"] == 1
    assert filtered["analysis_summary"]["quality_count"] == 2


def test_apply_display_filters_preserves_incomplete_grep_status():
    grep_verify = {
        "enabled": True,
        "complete": False,
        "status": "incomplete",
        "incomplete_reason": "budget_exhausted",
    }
    result = {
        "analysis_summary": {"total_files": 1, "grep_verify": grep_verify},
        "analysis_errors": [{"kind": "grep_budget_exhausted"}],
        "quality": [],
    }

    filtered = cli._apply_display_filters(result, severity="high")

    assert filtered["analysis_summary"]["grep_verify"] == grep_verify
    assert filtered["analysis_errors"] == result["analysis_errors"]


def test_apply_display_filters_combines_category_file_and_severity():
    result = {
        "analysis_summary": {"total_files": 1},
        "quality": [
            {"severity": "HIGH", "file": "src/keep.py", "message": "keep"},
            {"severity": "LOW", "file": "src/keep.py", "message": "drop severity"},
            {"severity": "HIGH", "file": "src/drop.py", "message": "drop file"},
        ],
        "danger": [
            {"severity": "HIGH", "file": "src/keep.py", "message": "drop category"}
        ],
        "secrets": [],
        "unused_functions": [],
    }

    filtered = cli._apply_display_filters(
        result, severity="medium", category="quality", file_filter="keep.py"
    )

    assert filtered["quality"] == [
        {"severity": "HIGH", "file": "src/keep.py", "message": "keep"}
    ]
    assert filtered["danger"] == []


def test_apply_display_filters_separates_reliability_from_security():
    security = {
        "category": "SECURITY",
        "severity": "HIGH",
        "file": "Dockerfile",
    }
    reliability = {
        "category": "RELIABILITY",
        "severity": "HIGH",
        "file": "Dockerfile",
    }
    security_subcategory = {
        "category": "cookie_security",
        "severity": "MEDIUM",
        "file": "src/auth.java",
    }
    result = {
        "danger": [security, security_subcategory],
        "reliability": [reliability],
    }

    reliability_only = cli._apply_display_filters(result, category="reliability")
    assert reliability_only["danger"] == []
    assert reliability_only["reliability"] == [reliability]
    security_only = cli._apply_display_filters(result, category="security")
    assert security_only["danger"] == [
        security,
        security_subcategory,
    ]
    assert security_only["reliability"] == []


def test_precommit_changed_line_filter_uses_related_location_span():
    finding = {
        "rule_id": "SKY-DEP001",
        "file": "/snapshot/app/main.py",
        "line": 20,
        "related_locations": [
            {
                "file": "/snapshot/deploy/rendered.yaml",
                "start_line": 40,
                "end_line": 70,
            }
        ],
    }
    index = cli._build_changed_range_index(
        [{"file": "deploy/rendered.yaml", "start": 55, "end": 55}]
    )

    assert cli._finding_is_in_changed_lines(finding, index) is True


@pytest.mark.parametrize(
    "path",
    [
        "Dockerfile",
        "containers/release.dockerfile",
        "CMakeLists.txt",
        "build/kernel.cu",
        "scripts/package.sh",
        ".skylos/gpu-targets.yml",
        "deploy/rendered.yaml",
    ],
)
def test_precommit_recognizes_release_contract_evidence(path):
    assert cli._is_precommit_contract_evidence(Path(path)) is True


def test_precommit_diff_parser_keeps_deletion_only_hunk_anchor():
    from skylos.cicd.review import _parse_unified_diff

    diff = """diff --git a/app/main.py b/app/main.py
--- a/app/main.py
+++ b/app/main.py
@@ -7 +6,0 @@
-def require_admin(): ...
"""

    assert _parse_unified_diff(diff) == [
        {"file": "app/main.py", "start": 6, "end": 6}
    ]


def test_precommit_snapshot_remaps_related_location_files(tmp_path):
    source_root = tmp_path / "snapshot"
    target_root = tmp_path / "project"
    source_root.mkdir()
    target_root.mkdir()
    result = {
        "danger": [
            {
                "file": str(source_root / "app" / "main.py"),
                "line": 20,
                "related_locations": [
                    {
                        "file": str(source_root / "deploy" / "rendered.yaml"),
                        "start_line": 40,
                        "end_line": 70,
                    }
                ],
            }
        ],
        "reviewed_findings": [
            {
                "file": str(source_root / "app" / "reviewed.py"),
                "line": 7,
                "category": "SECURITY",
            }
        ],
    }

    remapped = cli._remap_precommit_result_files(result, source_root, target_root)

    finding = remapped["danger"][0]
    assert finding["file"] == str((target_root / "app" / "main.py").resolve())
    assert finding["related_locations"][0]["file"] == str(
        (target_root / "deploy" / "rendered.yaml").resolve()
    )
    assert remapped["reviewed_findings"][0]["file"] == str(
        (target_root / "app" / "reviewed.py").resolve()
    )


def test_apply_rule_selection_filters_exact_ids_and_preserves_analysis_errors():
    result = {
        "analysis_summary": {"total_files": 2},
        "analysis_errors": [
            {
                "rule_id": "SKY-ANALYSIS-INCOMPLETE",
                "file": "broken.py",
                "line": 1,
            }
        ],
        "ai_defects": [
            {"rule_id": "SKY-L012", "file": "keep.py", "line": 3},
            {"rule_id": "SKY-D225", "file": "drop.py", "line": 4},
        ],
        "danger": [{"rule_id": "SKY-D211", "file": "drop.py", "line": 5}],
        "unused_functions": [{"name": "drop_dead_code", "file": "drop.py", "line": 6}],
    }

    filtered = cli._apply_rule_selection(result, ["sky-l012"])

    assert filtered["analysis_errors"] == result["analysis_errors"]
    assert filtered["ai_defects"] == [result["ai_defects"][0]]
    assert filtered["danger"] == []
    assert filtered["unused_functions"] == []
    assert filtered["analysis_summary"]["selected_rules"] == ["SKY-L012"]


def test_architecture_advisories_support_rule_selection_and_display_filters():
    q802 = {
        "rule_id": "SKY-Q802",
        "file": "src/shared.ts",
        "line": 1,
        "severity": "HIGH",
    }
    q803 = {
        "rule_id": "SKY-Q803",
        "file": "src/shared.ts",
        "line": 1,
        "severity": "MEDIUM",
    }
    result = {
        "quality": [{"rule_id": "SKY-Q301", "file": "src/other.ts"}],
        "architecture_metrics": {
            "module_metrics": {"src.shared": {"distance": 1.0}},
            "advisories": [
                {
                    "name": "src.shared",
                    "file": "src/shared.ts",
                    "rule_ids": ["SKY-Q802", "SKY-Q803"],
                    "signals": [q802, q803],
                }
            ],
            "advisory_count": 1,
            "advisory_signal_count": 2,
        },
        "analysis_summary": {
            "quality_count": 1,
            "architecture_advisory_count": 1,
        },
    }

    selected = cli._apply_rule_selection(result, ["SKY-Q803"])
    metrics = selected["architecture_metrics"]
    assert selected["quality"] == []
    assert metrics["module_metrics"] == result["architecture_metrics"]["module_metrics"]
    assert metrics["advisory_count"] == 1
    assert metrics["advisory_signal_count"] == 1
    assert metrics["advisories"][0]["rule_ids"] == ["SKY-Q803"]
    assert metrics["advisories"][0]["signals"] == [q803]
    assert selected["analysis_summary"]["architecture_advisory_count"] == 1
    assert (
        cli._apply_rule_selection(result, ["SKY-Q301"])["architecture_metrics"][
            "advisories"
        ]
        == []
    )
    high = cli._apply_display_filters(result, severity="high")
    assert high["architecture_metrics"]["advisories"][0]["signals"] == [q802]
    assert (
        cli._apply_display_filters(result, category="security")["architecture_metrics"][
            "advisories"
        ]
        == []
    )
    assert result["architecture_metrics"]["advisories"][0]["signals"] == [
        q802,
        q803,
    ]


def test_concise_shows_selected_architecture_advisory_without_blocking():
    result = {
        "quality": [],
        "architecture_metrics": {
            "advisories": [
                {
                    "file": "src/shared.ts",
                    "line": 1,
                    "name": "src.shared",
                    "rule_ids": ["SKY-Q802", "SKY-Q803"],
                    "signals": [
                        {"rule_id": "SKY-Q802", "file": "src/shared.ts"},
                        {"rule_id": "SKY-Q803", "file": "src/shared.ts"},
                    ],
                }
            ]
        },
        "analysis_summary": {"quality_count": 0},
    }

    selected = cli._apply_rule_selection(result, ["SKY-Q802"])
    assert cli._format_concise_results(selected) == (
        "src/shared.ts:1  SKY-Q802  architecture advisory: src.shared\n"
    )
    assert cli._has_concise_findings(selected) is False
    assert cli._format_concise_results(result).count("\n") == 1


def test_rich_summary_counts_architecture_advisories_separately():
    console = Mock()
    cli.render_results(
        console,
        {
            "analysis_summary": {"total_files": 1},
            "quality": [],
            "architecture_metrics": {"advisory_count": 1},
        },
    )

    printed = "\n".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Quality: " not in printed
    assert "Architecture advisories: 1" in printed


def test_apply_rule_selection_preserves_incomplete_grep_status():
    grep_verify = {
        "enabled": True,
        "complete": False,
        "status": "incomplete",
        "incomplete_reason": "budget_exhausted",
    }
    result = {
        "analysis_summary": {"total_files": 1, "grep_verify": grep_verify},
        "analysis_errors": [{"kind": "grep_budget_exhausted"}],
        "quality": [{"rule_id": "SKY-Q301", "file": "app.py", "line": 1}],
    }

    filtered = cli._apply_rule_selection(result, ["SKY-Q301"])

    assert filtered["analysis_summary"]["grep_verify"] == grep_verify
    assert filtered["analysis_errors"] == result["analysis_errors"]


def test_apply_rule_selection_uses_public_ids_for_dead_code_without_rule_ids():
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "keep", "file": "app.py", "line": 1}],
        "unused_imports": [{"name": "drop", "file": "app.py", "line": 2}],
        "unused_classes": [],
        "unused_variables": [],
        "unused_parameters": [],
    }

    filtered = cli._apply_rule_selection(result, ["SKY-U001"])

    assert filtered["unused_functions"] == result["unused_functions"]
    assert filtered["unused_imports"] == []


def test_e003_rule_selection_keeps_only_typescript_unused_files():
    result = {
        "analysis_summary": {"total_files": 2, "unused_files_count": 2},
        "unused_files": [
            {"rule_id": "SKY-E002", "file": "empty.py", "line": 1},
            {"rule_id": "SKY-E003", "file": "unused.js", "line": 1},
        ],
    }

    filtered = cli._apply_rule_selection(result, ["SKY-E003"])

    assert filtered["unused_files"] == [result["unused_files"][1]]
    assert filtered["analysis_summary"]["unused_files_count"] == 1


def test_e003_is_accepted_as_a_selected_dead_code_rule():
    args = types.SimpleNamespace(
        select=["SKY-E003"],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == ["SKY-E003"]
    assert args.danger is False
    assert args.ai_defects is False
    assert args.quality is False


def test_selected_rule_analysis_flags_use_catalog_categories_not_prefixes():
    args = types.SimpleNamespace(
        select=[
            "SKY-D225,sky-l026",
            "SKY-S101",
            "SKY-SCA-CVE-TEST",
            "SKY-UC001",
        ],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == [
        "SKY-D225",
        "SKY-L026",
        "SKY-S101",
        "SKY-SCA-CVE-TEST",
        "SKY-UC001",
    ]
    assert args.ai_defects is True
    assert args.quality is True
    assert args.secrets is True
    assert args.sca is True
    assert args.danger is False


@pytest.mark.parametrize("rule_id", ["SKY-T103", "SKY-T104", "SKY-T105"])
def test_selected_typescript_type_safety_rule_enables_quality_analysis(rule_id):
    args = types.SimpleNamespace(
        select=[rule_id],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == [rule_id]
    assert args.quality is True
    assert args.danger is False
    assert args.ai_defects is False


def test_selected_d223_enables_its_ai_defect_analyzer():
    args = types.SimpleNamespace(
        select=["SKY-D223"],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == ["SKY-D223"]
    assert args.ai_defects is True
    assert args.danger is False


def test_selected_reliability_rule_enables_danger_analysis():
    args = types.SimpleNamespace(
        select=["SKY-GPU001"],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == ["SKY-GPU001", "SKY-GPU000"]
    assert args.danger is True


def test_gpu_rule_selection_keeps_contract_prerequisite_visible():
    result = {
        "analysis_summary": {"total_files": 2, "reliability_count": 3},
        "reliability": [
            {"rule_id": "SKY-GPU000", "file": ".skylos/gpu-targets.yml"},
            {"rule_id": "SKY-GPU001", "file": "Dockerfile"},
            {"rule_id": "SKY-GPU002", "file": "CMakeLists.txt"},
        ],
    }

    filtered = cli._apply_rule_selection(result, ["SKY-GPU001"])

    assert [item["rule_id"] for item in filtered["reliability"]] == [
        "SKY-GPU000",
        "SKY-GPU001",
    ]
    assert filtered["analysis_summary"]["selected_rules"] == [
        "SKY-GPU001",
        "SKY-GPU000",
    ]


def test_selected_deployment_rules_enable_danger_analysis():
    args = types.SimpleNamespace(
        select=["SKY-DEP001,SKY-DEP003"],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    cli._apply_selected_rule_analysis_flags(args)

    assert args.select == ["SKY-DEP001", "SKY-DEP003"]
    assert args.danger is True


def test_unknown_selected_rule_is_rejected_instead_of_passing_open():
    args = types.SimpleNamespace(
        select=["SKY-GUP001"],
        danger=False,
        ai_defects=False,
        quality=False,
        secrets=False,
        sca=False,
    )

    with pytest.raises(cli.ConfigError, match="Unknown --select rule ID"):
        cli._apply_selected_rule_analysis_flags(args)


def test_main_unknown_selected_rule_exits_two(monkeypatch, capsys):
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", "--select", "SKY-GUP001", "--gate", "--format", "json"],
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 2
    assert "Unknown --select rule ID" in capsys.readouterr().err


def test_comment_out_unused_import_handles_exception_and_returns_false():
    with (
        patch("pathlib.Path.open", mock_open(read_data="import os\n")),
        patch(
            "skylos.cli.comment_out_unused_import_cst", side_effect=RuntimeError("boom")
        ),
        patch("pathlib.Path.write_text") as w,
        patch("skylos.cli.logging.error") as logerr,
    ):
        ok = cli.comment_out_unused_import("x.py", "os", 1, marker="M")

    assert ok is False
    w.assert_not_called()
    assert logerr.called


def test_comment_out_unused_function_handles_exception_and_returns_false():
    with (
        patch("pathlib.Path.open", mock_open(read_data="def f():\n    pass\n")),
        patch(
            "skylos.cli.comment_out_unused_function_cst",
            side_effect=RuntimeError("boom"),
        ),
        patch("pathlib.Path.write_text") as w,
        patch("skylos.cli.logging.error") as logerr,
    ):
        ok = cli.comment_out_unused_function("x.py", "f", 1, marker="M")

    assert ok is False
    w.assert_not_called()
    assert logerr.called


def test_comment_out_unused_function_refuses_symlink_outside_root(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("def unused():\n    return 1\n", encoding="utf-8")
    link = repo / "link.py"
    link.symlink_to(outside)

    ok = cli.comment_out_unused_function(link, "unused", 1, root_path=repo)

    assert ok is False
    assert outside.read_text(encoding="utf-8") == "def unused():\n    return 1\n"


def test_remove_unused_import_refuses_file_outside_root(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("import os\n", encoding="utf-8")

    ok = cli.remove_unused_import(outside, "os", 1, root_path=repo)

    assert ok is False
    assert outside.read_text(encoding="utf-8") == "import os\n"


@pytest.mark.parametrize(
    ("edit", "name", "line"),
    [
        (cli.remove_unused_import, "os", 1),
        (cli.comment_out_unused_import, "os", 1),
        (cli.remove_unused_function, "old", 4),
        (cli.comment_out_unused_function, "old", 4),
    ],
)
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_dead_code_edits_keep_line_endings(tmp_path, edit, name, line, newline):
    target = tmp_path / "sample.py"
    lines = [b"import os", b"import sys", b"", b"def old():", b"    return 1", b""]
    target.write_bytes(newline.join(lines))

    assert edit(target, name, line, root_path=tmp_path) is True

    written = target.read_bytes()
    assert b"import sys" + newline in written
    assert written.count(b"\n") == written.count(newline)


@pytest.mark.parametrize(
    ("edit", "name", "line"),
    [
        (cli.remove_unused_import, "os", 1),
        (cli.comment_out_unused_import, "os", 1),
        (cli.remove_unused_function, "old", 4),
        (cli.comment_out_unused_function, "old", 4),
    ],
)
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_dead_code_edits_keep_a_leading_utf8_bom(tmp_path, edit, name, line, newline):
    target = tmp_path / "sample.py"
    bom = b"\xef\xbb\xbf"
    lines = [b"import os", b"import sys", b"", b"def old():", b"    return 1", b""]
    target.write_bytes(bom + newline.join(lines))

    assert edit(target, name, line, root_path=tmp_path) is True

    written = target.read_bytes()
    assert written.startswith(bom)
    assert written.count(bom) == 1
    assert b"import sys" + newline in written


def test_generate_llm_report_formats_findings_and_defaults_dead_code(tmp_path):
    src = tmp_path / "app.py"
    src.write_text(
        "\n".join(
            [
                "def live():",
                "    value = input()",
                "    eval(value)",
                "    return value",
                "",
                "def unused():",
                "    return 2",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    result = {
        "danger": [
            {
                "rule_id": "SKY-D201",
                "severity": "HIGH",
                "message": "eval used",
                "file": str(src),
                "line": 3,
                "name": "live",
            }
        ],
        "secrets": [],
        "quality": [
            {
                "rule_id": "SKY-Q301",
                "severity": "MEDIUM",
                "message": "complex",
                "file": str(src),
                "line": 1,
                "name": "live",
            }
        ],
        "custom_rules": [],
        "unused_functions": [
            {"name": "unused", "file": str(src), "line": 6, "why_unused": ["no refs"]}
        ],
        "unused_imports": [],
        "unused_classes": [],
        "unused_variables": [],
        "unused_parameters": [],
        "unused_files": [],
    }

    original = deepcopy(result)
    # The sample advice is one complexity metric, listed with --all-advice.
    report = cli._generate_llm_report(
        result, tmp_path, expand_advice=True, all_advice=True
    )

    assert report.startswith(
        "# Skylos Report\n\n0 defects · 2 review · 1 advice in 1 group."
    )
    assert "## 1. SKY-D201 | HIGH | Security\n" in report
    assert "## 2. SKY-Q301 | MEDIUM | Quality\n" in report
    assert "## 3. SKY-DC001 | MEDIUM | Dead Code\n" in report
    assert ">>>    3 |     eval(value)" in report
    assert "Unused function 'unused' is never used (no refs)" in report
    assert result == original


def test_generate_llm_report_uses_secret_preview_without_source_context(tmp_path):
    raw_secret = "ghp_" + "1234567890" + "abcdefghijklmnop" + "qrstuvwxyzABCD"
    src = tmp_path / "settings.py"
    src.write_text(f'TOKEN = "{raw_secret}"\n', encoding="utf-8")
    result = {
        "danger": [],
        "secrets": [
            {
                "rule_id": "SKY-S101",
                "severity": "CRITICAL",
                "provider": "github",
                "message": "Potential github secret detected",
                "file": str(src),
                "line": 1,
                "preview": "ghp_…ABCD",
            }
        ],
        "quality": [],
        "custom_rules": [],
    }

    report = cli._generate_llm_report(result, tmp_path)

    assert "## 1. SKY-S101 | CRITICAL | Secrets" in report
    assert "ghp_…ABCD" in report
    assert raw_secret not in report
    assert 'TOKEN = "' not in report


def test_llm_report_code_block_returns_empty_for_invalid_line(tmp_path):
    src = tmp_path / "app.py"
    src.write_text("print('ok')\n", encoding="utf-8")

    assert cli._llm_report_code_block(str(src), "bad", tmp_path, {}) == ""


def test_llm_report_code_block_handles_unreadable_file(tmp_path, monkeypatch):
    src = tmp_path / "app.py"
    src.write_text("print('ok')\n", encoding="utf-8")

    def fail_read_text(self, *args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr(cli.pathlib.Path, "read_text", fail_read_text)

    assert cli._llm_report_code_block(str(src), 1, tmp_path, {}) == ""


def test_render_results_includes_ai_defect_summary_and_table():
    console = Mock()
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
        "ai_defects": [
            {
                "rule_id": "SKY-L012",
                "severity": "CRITICAL",
                "message": "Call to a missing local helper",
                "file": "/root/app/views.py",
                "line": 5,
                "name": "security.require_auth",
            }
        ],
    }

    cli.render_results(console, result, tree=False, root_path="/root", verbose=True)

    printed = "\n".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "SKY-L012" in printed and "blocks the gate" in printed
    console.rule.assert_any_call("[bold]AI Code")

    tables = [
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], Table)
    ]
    ai_table = next(
        table for table in tables if any(col.header == "Type" for col in table.columns)
    )
    columns = {column.header: list(column._cells) for column in ai_table.columns}

    assert "SKY-L012" in columns["Rule"][0]
    assert columns["Type"] == ["Review"]
    assert columns["Severity"] == ["CRITICAL"]
    assert "Call to a missing local helper" in columns["Message"][0]
    assert "security.require_auth" in columns["Message"][0]
    assert columns["Location"] == ["app/views.py:5"]
    assert result["ai_defects"][0]["file"] == "/root/app/views.py"


def test_render_results_includes_unused_files_in_summary_and_table():
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        color_system=None,
        width=120,
        theme=cli._skylos_console_theme(),
    )
    result = {
        "analysis_summary": {"total_files": 2},
        "unused_files": [
            {
                "rule_id": "SKY-E003",
                "severity": "LOW",
                "message": "Unused TypeScript/JavaScript file",
                "file": "/root/src/unused.js",
                "line": 1,
            }
        ],
    }

    cli.render_results(
        console,
        result,
        tree=False,
        root_path="/root",
        copy_badge=False,
    )

    rendered = output.getvalue()
    assert "Dead code: 1 file" in rendered
    assert "Unused Files" in rendered
    assert "SKY-E003" in rendered
    assert "src/unused.js:1" in rendered
    assert "Unused TypeScript/JavaScript file" in rendered


def test_render_results_tree_includes_unused_files():
    console = Mock()
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_files": [
            {
                "rule_id": "SKY-E003",
                "severity": "LOW",
                "message": "Unused TypeScript/JavaScript file",
                "file": "/root/src/unused.js",
                "line": 1,
            }
        ],
    }

    cli.render_results(console, result, tree=True, root_path="/root")

    tree = next(
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], RichTree)
    )
    labels = [
        str(finding.label)
        for file_node in tree.children
        for finding in file_node.children
    ]
    assert any("SKY-E003" in label for label in labels)


def test_render_results_ai_defect_message_is_visible_at_narrow_terminal_width():
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        color_system=None,
        width=80,
        theme=cli._skylos_console_theme(),
    )
    result = {
        "analysis_summary": {"total_files": 1},
        "ai_defects": [
            {
                "rule_id": "SKY-L012",
                "severity": "CRITICAL",
                "message": "Call to a missing local helper",
                "file": "/root/app/views.py",
                "line": 5,
                "name": "security.require_auth",
            }
        ],
    }

    cli.render_results(
        console,
        result,
        tree=False,
        root_path="/root",
        copy_badge=False,
    )

    rendered = output.getvalue()
    assert "AI Code" in rendered
    assert "Needs review" in rendered
    assert "Call to a missing" in rendered
    assert "local helper" in rendered
    assert "security.require_" in rendered


def test_render_results_tree_mode_includes_ai_defects():
    console = Mock()
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
        "ai_defects": [
            {
                "rule_id": "SKY-A103",
                "severity": "HIGH",
                "message": "Workflow permissions expanded",
                "file": "/root/.github/workflows/ci.yml",
                "line": 9,
            }
        ],
    }

    cli.render_results(console, result, tree=True, root_path="/root")

    tree = next(
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], RichTree)
    )
    finding_labels = [
        str(finding.label)
        for file_node in tree.children
        for finding in file_node.children
    ]

    assert any(
        "SKY-A103" in label and "Workflow permissions expanded" in label
        for label in finding_labels
    )


def test_render_results_unused_table_keeps_confidence_in_readable_message():
    console = Mock()

    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [
            {"name": "hi", "file": "/root/a.py", "line": 10, "confidence": 95},  # red
            {
                "name": "mid",
                "file": "/root/a.py",
                "line": 20,
                "confidence": 80,
            },  # yellow
            {"name": "lo", "file": "/root/a.py", "line": 30, "confidence": 50},  # dim
        ],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root")

    tables = []
    for call in console.print.call_args_list:
        if not call.args:
            continue
        arg0 = call.args[0]
        if isinstance(arg0, Table):
            tables.append(arg0)

    assert tables, "Expected at least one Table printed by render_results()"

    t = tables[0]

    headers = []
    for col in t.columns:
        headers.append(col.header)

    assert "Type" not in headers and "Severity" in headers
    columns = {column.header: list(column._cells) for column in t.columns}
    for message, confidence in zip(columns["Message"], (95, 80, 50)):
        assert f"Confidence: {confidence}%" in message


def test_render_results_unused_table_includes_compact_dead_code_reason():
    console = Mock()

    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [
            {
                "name": "old_helper",
                "file": "/root/a.py",
                "line": 10,
                "confidence": 95,
                "dead_code_reason_tags": [
                    "uncertainty",
                    "no_refs",
                    "not_exported",
                    "no_entrypoint",
                    "confidence_ge_threshold",
                ],
            }
        ],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root")

    tables = [
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], Table)
    ]
    assert tables

    table = tables[0]
    headers = [column.header for column in table.columns]
    assert "Type" not in headers and "Severity" in headers
    message_col = next(column for column in table.columns if column.header == "Message")
    assert "Evidence: uncertain · no refs · not exported" in list(message_col._cells)[0]


def test_render_results_shows_grep_verify_summary():
    console = Mock()
    result = {
        "analysis_summary": {
            "total_files": 1,
            "grep_verify": {"enabled": True, "rescued_count": 3},
        },
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root", verbose=True)

    printed = "\n".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Grep verify: on" in printed
    assert "rescued 3" in printed


def test_render_results_shows_incomplete_grep_verification():
    console = Mock()
    result = {
        "analysis_summary": {
            "total_files": 1,
            "grep_verify": {
                "enabled": True,
                "rescued_count": 0,
                "complete": False,
                "candidate_count": 12,
            },
        },
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root")

    printed = "\n".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Grep verify: incomplete" in printed
    assert "12 candidates affected" in printed


def test_render_results_shows_analysis_errors_without_grade():
    console = Mock()
    result = {
        "analysis_summary": {"total_files": 1, "analysis_error_count": 1},
        "analysis_errors": [
            {
                "kind": "syntax_error",
                "message": "invalid syntax",
                "file": "/root/future.py",
                "line": 1,
                "python_version": "3.12.13",
                "affected_file_count": 7,
            }
        ],
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root", verbose=True)

    tables = [
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], Table)
    ]
    console.rule.assert_any_call("[bold]Analysis Errors")
    error_table = next(
        table for table in tables if any(col.header == "Type" for col in table.columns)
    )
    columns = {column.header: list(column._cells) for column in error_table.columns}
    assert columns["Type"] == ["Review"]
    assert columns["Severity"] == ["HIGH"]
    assert "invalid syntax" in columns["Message"][0]
    panels = [
        call.args[0]
        for call in console.print.call_args_list
        if call.args and isinstance(call.args[0], cli.Panel)
    ]
    assert any("Analysis incomplete" in str(panel.renderable) for panel in panels)
    assert any("7 affected files" in str(panel.renderable) for panel in panels)
    assert all("Codebase Grade" not in str(panel.renderable) for panel in panels)


def test_render_results_uses_dedicated_reliability_section():
    console = Mock()
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_parameters": [],
        "unused_variables": [],
        "unused_classes": [],
        "quality": [],
        "danger": [],
        "reliability": [
            {
                "rule_id": "SKY-GPU001",
                "severity": "HIGH",
                "message": "CUDA/driver mismatch",
                "file": "/root/Dockerfile",
                "line": 1,
            }
        ],
        "secrets": [],
    }

    cli.render_results(console, result, tree=False, root_path="/root")

    rule_text = [str(call.args[0]) for call in console.rule.call_args_list if call.args]
    assert any("Reliability" in text for text in rule_text)
    assert all("Security" not in text for text in rule_text)


def test_render_results_tree_mode_groups_by_file_and_sorts_by_line():
    console = Mock()

    result = {
        "analysis_summary": {"total_files": 2},
        "unused_functions": [{"name": "u1", "file": "/p/a.py", "line": 20}],
        "unused_imports": [{"name": "os", "file": "/p/a.py", "line": 5}],
        "unused_parameters": [{"name": "p", "file": "/p/b.py", "line": 1}],
        "unused_variables": [],
        "unused_classes": [],
        "danger": [
            {
                "rule_id": "SKY-D211",
                "severity": "high",
                "message": "SQLi",
                "file": "/p/b.py",
                "line": 9,
            }
        ],
        "secrets": [],
        "quality": [],
    }

    cli.render_results(console, result, tree=True, root_path="/p")

    trees = []
    for call in console.print.call_args_list:
        if not call.args:
            continue
        arg0 = call.args[0]
        if isinstance(arg0, RichTree):
            trees.append(arg0)

    assert trees, "Expected a Tree printed in tree mode"

    tree = trees[0]
    assert "/p" in str(tree.label)

    child_labels = []
    for ch in tree.children:
        child_labels.append(str(ch.label))

    has_a = False
    has_b = False
    for s in child_labels:
        if "a.py" in s:
            has_a = True
        if "b.py" in s:
            has_b = True

    assert has_a is True
    assert has_b is True

    a_node = None
    for ch in tree.children:
        if "a.py" in str(ch.label):
            a_node = ch
            break

    assert a_node is not None, "Expected a.py node in tree"

    a_msgs = []
    for gc in a_node.children:
        a_msgs.append(str(gc.label))

    idx5 = None
    idx20 = None
    for i, s in enumerate(a_msgs):
        if idx5 is None and "L5" in s:
            idx5 = i
        if idx20 is None and "L20" in s:
            idx20 = i

    assert idx5 is not None, "Expected L5 entry under a.py"
    assert idx20 is not None, "Expected L20 entry under a.py"
    assert idx5 < idx20


def test_main_init_subcommand_calls_run_init_and_exits(monkeypatch):
    monkeypatch.setattr(cli.sys, "argv", ["skylos", "init"])
    with patch("skylos.commands.init_cmd.run_init_command", return_value=0) as r:
        with pytest.raises(SystemExit) as e:
            cli.main()
    assert e.value.code == 0
    r.assert_called_once()


def test_main_whitelist_subcommand_calls_run_whitelist_and_exits(monkeypatch):
    monkeypatch.setattr(
        cli.sys, "argv", ["skylos", "whitelist", "handle_*", "--reason", "x"]
    )
    with patch(
        "skylos.commands.whitelist_cmd.run_whitelist_command", return_value=0
    ) as w:
        with pytest.raises(SystemExit) as e:
            cli.main()
    assert e.value.code == 0
    w.assert_called_once()
    assert w.call_args.args == (["handle_*", "--reason", "x"],)


def test_main_sync_subcommand_calls_sync_main_and_exits(monkeypatch):
    fake_sync = types.SimpleNamespace(main=Mock())
    monkeypatch.setitem(sys.modules, "skylos.cloud.sync", fake_sync)

    monkeypatch.setattr(cli.sys, "argv", ["skylos", "sync", "--pull"])
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 0
    fake_sync.main.assert_called_once_with(["--pull"])


def test_main_project_subcommand_calls_project_main_and_exits(monkeypatch):
    fake_project = types.SimpleNamespace(run_project_command=Mock(return_value=0))
    monkeypatch.setitem(sys.modules, "skylos.commands.project_cmd", fake_project)

    monkeypatch.setattr(cli.sys, "argv", ["skylos", "project", "status"])
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 0
    fake_project.run_project_command.assert_called_once_with(["status"])


def test_main_sarif_maps_categories_rule_ids_and_lines(monkeypatch, tmp_path):
    result = {
        "analysis_summary": {"total_files": 1},
        "danger": [
            {
                "rule_id": "SKY-D211",
                "file": "a.py",
                "line": "7",
                "message": "SQLi",
                "severity": "HIGH",
            },
        ],
        "reliability": [
            {
                "rule_id": "SKY-GPU001",
                "file": "Dockerfile",
                "line": 1,
                "message": "CUDA/driver mismatch",
                "severity": "HIGH",
                "category": "RELIABILITY",
            },
            {
                "rule_id": "SKY-DEP003",
                "file": "deploy/rendered.yaml",
                "line": 12,
                "message": "Reload mode is externally reachable",
                "severity": "MEDIUM",
                "category": "RELIABILITY",
                "evidence_contract": {"proof_state": "candidate"},
            },
        ],
        "quality": [
            {
                "kind": "nesting",
                "file": "b.py",
                "line": 0,
                "value": 9,
                "threshold": 3,
            }
        ],
        "secrets": [
            {"provider": "generic", "file": "c.py", "line": None, "message": "Secret"}
        ],
        "unused_functions": [{"name": "u", "file": "d.py", "line": -5}],
        "unused_imports": [{"name": "os", "file": "e.py", "line": "not-an-int"}],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "unused_files": [
            {
                "rule_id": "SKY-E003",
                "file": "src/unused.js",
                "line": 1,
                "message": "Unused TypeScript/JavaScript file",
                "severity": "LOW",
            }
        ],
    }

    sarif_path = tmp_path / "out.sarif.json"
    monkeypatch.setattr(
        cli.sys, "argv", ["skylos", ".", "--sarif", str(sarif_path), "--json"]
    )

    captured = {}

    def fake_exporter_ctor(findings, tool_name=None, *, analyzer_owned=False):
        captured["findings"] = findings
        captured["analyzer_owned"] = analyzer_owned
        exp = Mock()
        exp.write = Mock()
        exp.generate = Mock(return_value={"runs": [{}]})
        return exp

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.SarifExporter", side_effect=fake_exporter_ctor),
        patch("builtins.print"),
    ):
        cli.main()

    findings = captured.get("findings")
    assert findings, "Expected SARIF exporter to receive findings"
    assert captured["analyzer_owned"] is True

    cats = set()
    for f in findings:
        cats.add(f["category"])

    assert "SECURITY" in cats
    assert "RELIABILITY" in cats
    assert "QUALITY" in cats
    assert "SECRET" in cats
    assert "DEAD_CODE" in cats

    deployment = next(
        finding for finding in findings if finding["rule_id"] == "SKY-DEP003"
    )
    assert deployment["category"] == "RELIABILITY"
    assert deployment["evidence_contract"]["proof_state"] == "candidate"

    dead_rules = set()
    for f in findings:
        if f["category"] == "DEAD_CODE":
            dead_rules.add(f["rule_id"])

    assert "SKYLOS-DEADCODE-UNUSED_FUNCTION" in dead_rules
    assert "SKYLOS-DEADCODE-UNUSED_IMPORT" in dead_rules
    assert "SKY-E003" in dead_rules

    for f in findings:
        assert isinstance(f["line_number"], int)
        assert f["line_number"] >= 1


def test_main_sarif_category_reliability_excludes_security_deployment_findings(
    monkeypatch, tmp_path
):
    result = {
        "analysis_summary": {"total_files": 2},
        "danger": [
            {
                "rule_id": "SKY-DEP001",
                "file": "app/main.py",
                "line": 8,
                "message": "External route is missing its required auth guard",
                "severity": "HIGH",
                "category": "SECURITY",
            },
        ],
        "reliability": [
            {
                "rule_id": "SKY-DEP003",
                "file": "deploy/rendered.yaml",
                "line": 22,
                "message": "Reload mode is externally reachable",
                "severity": "MEDIUM",
                "category": "RELIABILITY",
            },
        ],
        "quality": [],
        "secrets": [],
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }
    sarif_path = tmp_path / "reliability.sarif.json"
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--sarif",
            str(sarif_path),
            "--json",
            "--category",
            "reliability",
            "--no-provenance",
        ],
    )

    captured = {}

    def fake_exporter_ctor(findings, tool_name=None, *, analyzer_owned=False):
        captured["findings"] = findings
        captured["analyzer_owned"] = analyzer_owned
        exporter = Mock()
        exporter.generate.return_value = {"runs": [{}]}
        return exporter

    with (
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.SarifExporter", side_effect=fake_exporter_ctor),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print"),
    ):
        cli.main()

    assert [finding["rule_id"] for finding in captured["findings"]] == ["SKY-DEP003"]
    assert captured["findings"][0]["category"] == "RELIABILITY"
    assert captured["analyzer_owned"] is True


def test_main_json_category_reliability_excludes_security_deployment_findings(
    monkeypatch,
):
    result = {
        "analysis_summary": {
            "total_files": 2,
            "danger_count": 1,
            "reliability_count": 1,
            "by_directory": [{"path": ".", "total": 2}],
        },
        "grade": {"overall": {"score": 90, "letter": "A-"}},
        "ai_security_stats": {"total_findings": 2},
        "provenance_summary": {"total_files": 2},
        "danger": [
            {
                "rule_id": "SKY-DEP001",
                "file": "app/main.py",
                "line": 8,
                "message": "External route is missing its required auth guard",
                "severity": "HIGH",
                "category": "SECURITY",
            },
        ],
        "reliability": [
            {
                "rule_id": "SKY-DEP003",
                "file": "deploy/rendered.yaml",
                "line": 22,
                "message": "Reload mode is externally reachable",
                "severity": "MEDIUM",
                "category": "RELIABILITY",
            },
        ],
        "quality": [],
        "secrets": [],
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--json",
            "--category",
            "reliability",
            "--no-provenance",
        ],
    )

    with (
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    output = json.loads(mock_print.call_args.args[0])
    assert output["danger"] == []
    assert [finding["rule_id"] for finding in output["reliability"]] == ["SKY-DEP003"]
    assert output["reliability"][0]["category"] == "RELIABILITY"
    assert output["analysis_summary"]["danger_count"] == 0
    assert output["analysis_summary"]["reliability_count"] == 1
    assert "by_directory" not in output["analysis_summary"]
    assert output["grade"] == result["grade"]
    assert output["analysis_summary"]["grade_scope"] == "all_analyzed_findings"
    assert output["analysis_summary"]["grade_includes_filtered_findings"] is True
    assert "ai_security_stats" not in output
    assert "provenance_summary" not in output


def test_main_json_ai_security_categories_match_finding_arrays(monkeypatch, tmp_path):
    result = {
        "analysis_summary": {"total_files": 1, "danger_count": 2},
        "danger": [
            {
                "rule_id": "SKY-D201",
                "file": "app.py",
                "line": 1,
                "message": "SQL injection",
                "severity": "HIGH",
                "category": "SECURITY",
            },
            {
                "rule_id": "SKY-D211",
                "file": "app.py",
                "line": 2,
                "message": "Unsafe input",
                "severity": "MEDIUM",
                "category": "danger",
            },
        ],
        "quality": [],
        "secrets": [],
        "dependency_vulnerabilities": [],
    }
    monkeypatch.setattr(cli.sys, "argv", ["skylos", str(tmp_path), "-a", "--json"])

    with (
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.api.get_git_root", return_value=str(tmp_path)),
        patch(
            "skylos.reporting.provenance.analyze_provenance",
            return_value=ProvenanceReport(),
        ),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    output = json.loads(mock_print.call_args.args[0])
    assert len(output["danger"]) == 2
    assert [finding["category"] for finding in output["danger"]] == [
        "SECURITY",
        "danger",
    ]
    assert output["ai_security_stats"]["by_category"]["danger"] == {
        "total": 2,
        "ai": 0,
    }
    assert "security" not in output["ai_security_stats"]["by_category"]


def test_main_upload_gate_failed_exits_when_not_forced(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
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
        cli.sys, "argv", ["skylos", ".", "--upload", "--strict", "--no-provenance"]
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli._print_upload_destination", return_value=(True, False)),
        patch(
            "skylos.cli.upload_report",
            return_value={
                "success": True,
                "scan_id": "scan123",
                "quality_gate_passed": False,
            },
        ) as upload,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

        assert e.value.code == 1
    upload.assert_called_once()
    assert upload.call_args.kwargs["is_forced"] is False


def test_explicit_rich_upload_shows_analysis_stages(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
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
    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--upload", "--no-provenance"])
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli._print_upload_destination", return_value=(True, False)),
        patch("skylos.api.get_project_token", return_value="test-token"),
        patch("skylos.api.get_credit_balance", return_value=None),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": True, "scan_id": "scan123"},
        ) as upload,
    ):
        cli.main()

    messages = [
        call.args[0] for call in fake_logger.console.print.call_args_list if call.args
    ]
    start = next(
        i for i, message in enumerate(messages) if "Analyzing locally" in str(message)
    )
    complete = next(
        i
        for i, message in enumerate(messages)
        if "Source analysis complete" in str(message)
    )
    assert start < complete
    upload.assert_called_once()


@pytest.mark.parametrize(
    ("in_ci", "destination"),
    [(False, (True, False)), (True, (False, True))],
    ids=["free-workspace", "ci-upload"],
)
def test_upload_with_zero_credits_still_uploads(
    monkeypatch, in_ci, destination, disconnected_custom_rules
):
    """Uploads never cost credits, so a 0-credit workspace still uploads."""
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
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--upload", "--no-provenance"])
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli._is_ci", return_value=in_ci),
        patch("skylos.cli._print_upload_destination", return_value=destination),
        patch("skylos.api.get_project_token", return_value="test-token"),
        patch(
            "skylos.api.get_credit_balance",
            return_value={"plan": "free", "balance": 0},
        ) as balance,
        patch(
            "skylos.cli.upload_report",
            return_value={"success": True, "scan_id": "scan123"},
        ) as upload,
    ):
        cli.main()

    upload.assert_called_once()
    balance.assert_not_called()
    printed = " ".join(
        str(call.args[0])
        for call in fake_logger.console.print.call_args_list
        if call.args
    )
    assert "upload skipped" not in printed
    assert "credits remaining" not in printed.lower()


def test_explicit_rich_upload_interrupted_during_analysis_reports_no_upload(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--upload"])
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", side_effect=KeyboardInterrupt),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.upload_report") as upload,
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 130
    messages = [
        call.args[0] for call in fake_logger.console.print.call_args_list if call.args
    ]
    assert any("Analyzing locally" in str(message) for message in messages)
    assert any("no Cloud scan was created" in str(message) for message in messages)
    assert not any("Source analysis complete" in str(message) for message in messages)
    upload.assert_not_called()


def test_explicit_rich_upload_reports_incomplete_scan_before_exit(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    result = {
        "analysis_summary": {
            "total_files": 1,
            "sca_coverage": {"status": "unavailable"},
        },
        "analysis_errors": [],
        "dependency_vulnerabilities": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", "-a", "--upload", "--no-provenance"],
    )
    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli.upload_report") as upload,
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 2
    messages = [
        str(call.args[0])
        for call in fake_logger.console.print.call_args_list
        if call.args
    ]
    assert any("Cloud upload was not started" in message for message in messages)
    assert any(
        "Dependency vulnerability scan incomplete" in message for message in messages
    )
    upload.assert_not_called()


def test_main_json_upload_calls_upload_report_quiet(
    monkeypatch, tmp_path, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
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

    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--json", "--upload"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.api.get_git_root", return_value=str(tmp_path)),
        patch(
            "skylos.reporting.provenance.analyze_provenance",
            return_value=ProvenanceReport(),
        ),
        patch(
            "skylos.cli.upload_report",
            return_value={
                "success": True,
                "scan_id": "fixture-scan",
                "quality_gate_passed": True,
            },
        ) as mock_upload,
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    mock_upload.assert_called_once()
    upload_result = mock_upload.call_args.args[0]
    assert upload_result["project_root"] == ""
    upload_summary = dict(upload_result["analysis_summary"])
    assert upload_summary.pop("analysis_coverage")["status"] == "complete"
    assert upload_summary == {
        "total_files": 1,
        "project_root": "",
        "custom_rules_coverage": {
            "status": "not_connected", "rule_count": 0,
        },
        "finding_type_counts": {
            "defect": 0,
            "review": 0,
            "advice": 0,
            "advice_groups": 0,
        },
    }
    assert upload_result["danger"] == []
    assert upload_result["quality"] == []
    assert upload_result["secrets"] == []
    assert "provenance_summary" in upload_result
    assert mock_upload.call_args.kwargs == {
        "is_forced": False,
        "strict": False,
        "quiet": True,
        "analyzer_owned": True,
        "gitlab_full_scan": False,
    }
    stdout_calls = [
        call
        for call in mock_print.call_args_list
        if call.kwargs.get("file", sys.stdout) is sys.stdout
    ]
    assert len(stdout_calls) == 1
    assert [
        call.args[0]
        for call in mock_print.call_args_list
        if call.kwargs.get("file") is sys.stderr
    ] == [
        "Scan uploaded — verification status not reported · gate (not blocking): pass — "
        f"Results: {BASE_URL.rstrip('/')}/dashboard/scans/fixture-scan"
    ]
    printed_payload = json.loads(stdout_calls[0].args[0])
    assert (
        printed_payload["analysis_summary"]
        == _with_finding_type_metadata(result)["analysis_summary"]
    )
    assert printed_payload["danger"] == []
    assert printed_payload["quality"] == []
    assert printed_payload["secrets"] == []
    assert "provenance_summary" in printed_payload
    # A passing policy response without upload identity is only a preview.
    assert printed_payload["upload"] == {
        "status": "uploaded",
        "scan_id": "fixture-scan",
        "url": f"{BASE_URL.rstrip('/')}/dashboard/scans/fixture-scan",
        "upload_trust": "unknown",
        "verification": {
            "status": "unknown",
            "message": (
                "Your scan is saved. Cloud did not report its upload verification status."
            ),
        },
        "quality_gate": {"passed": True},
        "quality_gate_status": "preview",
    }


def test_main_linked_repo_does_not_upload_without_upload_flag(monkeypatch):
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

    monkeypatch.setattr(cli.sys, "argv", ["skylos", "."])
    monkeypatch.setenv("SKYLOS_TOKEN", "token")

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch("skylos.cli._detect_link_file", return_value=".skylos/link.json"),
        patch("skylos.cli.upload_report") as mock_upload,
    ):
        cli.main()

    mock_upload.assert_not_called()


def test_main_json_gate_failure_exits_nonzero(
    monkeypatch, disconnected_custom_rules
):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-Q001",
                "file": "app.py",
                "line": 1,
                "severity": "LOW",
                "message": "quality issue",
            }
        ],
        "secrets": [],
    }

    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", "--json", "--gate", "--strict", "--no-provenance"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    mock_print.assert_called_once()
    printed = json.loads(mock_print.call_args.args[0])
    gate = printed.pop("gate")
    assert printed == _with_finding_type_metadata(result)
    assert gate["verdict"] == "failed"
    assert gate["exit_code"] == 1
    assert gate["strict"] is True
    assert gate["headline"] == "Quality Gate: FAILED"
    assert gate["passed"] is False
    assert gate["scope"] == "local_configured_policy"
    assert gate["reasons"] == ["Strict mode: 1 issue found"]
    assert gate["reason_details"][0]["details"] == [
        "SKY-Q001  app.py:1  quality issue"
    ]


def test_main_concise_outputs_clickable_dead_code_and_exits_nonzero(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [
            {"name": "unused_function", "file": "src/test.py", "line": 1}
        ],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [{"name": "UnusedClass", "file": "src/test.py", "line": 5}],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }

    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", "--format", "concise", "--no-provenance", "src/test.py"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress") as progress,
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results") as render_results,
        patch("skylos.cli.print_badge") as print_badge,
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    mock_print.assert_called_once_with(
        "src/test.py:1  SKY-U001  unused function: unused_function\n"
        "src/test.py:5  SKY-U004  unused class: UnusedClass\n",
        end="",
    )
    progress.assert_not_called()
    render_results.assert_not_called()
    print_badge.assert_not_called()


@pytest.mark.parametrize(
    ("category", "finding", "expected_line"),
    [
        (
            "dependency_vulnerabilities",
            {
                "package": "badpkg",
                "file": "requirements.txt",
                "line": 1,
                "message": "CVE-TEST vulnerable dependency",
            },
            "requirements.txt:1  SKY-SCA-000  CVE-TEST vulnerable dependency\n",
        ),
        (
            "custom_rules",
            {
                "rule_id": "CUSTOM-001",
                "file": "src/test.py",
                "line": 3,
                "message": "custom rule hit",
            },
            "src/test.py:3  CUSTOM-001  custom rule hit\n",
        ),
    ],
)
def test_main_concise_exits_nonzero_for_reported_extra_categories(
    monkeypatch, category, finding, expected_line
):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "unused_files": [],
        "unused_fixtures": [],
        "danger": [],
        "quality": [],
        "secrets": [],
        "custom_rules": [],
        "dependency_vulnerabilities": [],
    }
    result[category] = [finding]

    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", "--format", "concise", "--no-provenance", "--sca", "src/test.py"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress") as progress,
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results") as render_results,
        patch("skylos.cli.print_badge") as print_badge,
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    mock_print.assert_called_once_with(expected_line, end="")
    progress.assert_not_called()
    render_results.assert_not_called()
    print_badge.assert_not_called()


def test_main_concise_clean_output_prints_nothing(monkeypatch):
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
        ["skylos", "--format", "concise", "--no-provenance", "src/test.py"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress") as progress,
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    mock_print.assert_not_called()
    progress.assert_not_called()


def test_main_select_d223_enables_ai_defect_execution_family(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "ai_defects": [
            {
                "rule_id": "SKY-D223",
                "file": "app.py",
                "line": 1,
                "message": "undeclared dependency",
            }
        ],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--select=SKY-D223",
            "--format",
            "json",
            "--no-provenance",
        ],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as analyze,
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    assert analyze.call_args.kwargs["enable_ai_defects"] is True
    assert analyze.call_args.kwargs["enable_danger"] is False
    selected_result = json.loads(mock_print.call_args.args[0])
    assert [finding["rule_id"] for finding in selected_result["ai_defects"]] == [
        "SKY-D223"
    ]


def test_main_select_ai_rule_enables_family_and_filters_concise_output(monkeypatch):
    full_message = (
        "Call to 'security.require_auth()' resolves to no definition on local "
        "modules and should remain completely visible."
    )
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [
            {"name": "unselected_dead_code", "file": "app.py", "line": 1}
        ],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "ai_defects": [
            {
                "rule_id": "SKY-L012",
                "file": "app.py",
                "line": 4,
                "message": full_message,
            },
            {
                "rule_id": "SKY-D225",
                "file": "app.py",
                "line": 8,
                "message": "unselected AI defect",
            },
        ],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--select",
            "sky-l012",
            "--format",
            "concise",
            "--no-provenance",
        ],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as analyze,
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 1
    assert analyze.call_args.kwargs["enable_ai_defects"] is True
    assert analyze.call_args.kwargs["enable_quality"] is False
    mock_print.assert_called_once_with(
        f"app.py:4  SKY-L012  {full_message}\n",
        end="",
    )


def test_main_select_filters_json_without_gate_failure(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "drop", "file": "app.py", "line": 1}],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [
            {
                "rule_id": "SKY-D211",
                "file": "app.py",
                "line": 2,
                "message": "keep",
            },
            {
                "rule_id": "SKY-D215",
                "file": "app.py",
                "line": 3,
                "message": "drop",
            },
        ],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--select=SKY-D211",
            "--format",
            "json",
            "--no-provenance",
        ],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as analyze,
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    assert analyze.call_args.kwargs["enable_danger"] is True
    assert analyze.call_args.kwargs["required_config_rules"] == ["SKY-D211"]
    selected_result = json.loads(mock_print.call_args.args[0])
    assert [finding["rule_id"] for finding in selected_result["danger"]] == ["SKY-D211"]
    assert selected_result["unused_functions"] == []


def test_main_select_with_no_matching_concise_findings_exits_zero(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "drop", "file": "app.py", "line": 1}],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "ai_defects": [],
        "quality": [],
        "secrets": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--select=SKY-L012",
            "--format",
            "concise",
            "--no-provenance",
        ],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        cli.main()

    mock_print.assert_not_called()


def test_main_rich_output_writes_report_file(monkeypatch, tmp_path):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "dead", "file": "app.py", "line": 1}],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [],
        "secrets": [],
    }
    output_path = tmp_path / "skylos.txt"

    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--output",
            str(output_path),
            "--no-provenance",
            "--no-upload",
        ],
    )

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
    ):
        cli.main()

    output = output_path.read_text(encoding="utf-8")
    assert "Static Analysis Results" in output
    assert "1 issue: dead code 1" in output
    assert "Unused Functions" in output
    assert "dead" in output


def test_main_ignores_pyproject_addopts_output_clobber(monkeypatch, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        f"""
[tool.skylos]
addopts = ["--output", "{victim}"]
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "dead", "file": "app.py", "line": 1}],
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
        ["skylos", ".", "--no-provenance", "--no-upload"],
    )

    with (
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
    ):
        cli.main()

    assert victim.read_text(encoding="utf-8") == "KEEP\n"


def test_main_json_strict_failure_exits_nonzero(
    monkeypatch, disconnected_custom_rules
):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "dead", "file": "app.py", "line": 1}],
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
        ["skylos", ".", "--json", "--strict", "--no-provenance"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    mock_print.assert_called_once()
    printed = json.loads(mock_print.call_args.args[0])
    gate = printed.pop("gate")
    assert printed == _with_finding_type_metadata(result)
    assert gate["verdict"] == "failed"
    assert gate["exit_code"] == 1
    assert gate["scope"] == "local_strict_policy"
    assert gate["reasons"] == ["Strict mode: 1 issue found"]


@pytest.mark.parametrize(
    ("output_format", "extra_args", "incomplete", "expected_exit", "show_cycle"),
    [
        pytest.param("concise", [], False, 1, True, id="concise"),
        pytest.param("concise", ["--limit", "0"], False, 1, False, id="concise-limit"),
        pytest.param("json", ["--strict"], False, 1, True, id="json-strict"),
        pytest.param(
            "json", ["--strict", "--gate"], False, 1, True, id="json-strict-gate"
        ),
        pytest.param("pretty", ["--strict"], False, 1, True, id="pretty-strict"),
        pytest.param("rich", ["--strict"], False, 1, True, id="rich-strict"),
        pytest.param(
            "concise",
            ["--strict", "--select=SKY-L012"],
            False,
            0,
            False,
            id="concise-unselected",
        ),
        pytest.param(
            "json",
            ["--strict", "--gate", "--select=SKY-L012"],
            False,
            0,
            False,
            id="json-strict-gate-unselected",
        ),
        pytest.param("json", ["--gate"], False, 0, True, id="json-ordinary-gate"),
        pytest.param("concise", ["--gate"], False, 0, True, id="concise-ordinary-gate"),
        pytest.param("json", ["--strict", "--force"], False, 0, True, id="json-forced"),
        pytest.param(
            "json", ["--strict", "--gate"], True, 2, True, id="json-incomplete"
        ),
        # One of two files did not parse: a coverage gap, so --force decides
        # the exit; --strict still makes the scan incomplete.
        pytest.param(
            "concise", ["--force"], True, 0, True, id="concise-coverage-gap-forced"
        ),
        pytest.param("concise", [], True, 1, True, id="concise-coverage-gap"),
        pytest.param(
            "concise", ["--strict"], True, 2, True, id="concise-coverage-gap-strict"
        ),
    ],
)
def test_main_circular_dependency_reporting_and_exit_codes(
    monkeypatch,
    capsys,
    output_format,
    extra_args,
    incomplete,
    expected_exit,
    show_cycle,
):
    cycle = {
        "rule_id": "SKY-CIRC",
        "kind": "circular_dependency",
        "category": "ARCHITECTURE",
        "severity": "MEDIUM",
        "file": "pkg/left.py",
        "line": 4,
        "message": "Circular dependency: pkg.left → pkg.right → pkg.left",
        "cycle": ["pkg.left", "pkg.right"],
        "cycle_length": 2,
        "suggested_break": "pkg.left → pkg.right",
    }
    result = {
        "analysis_summary": {"total_files": 2},
        "circular_dependencies": [cycle],
    }
    if incomplete:
        result["analysis_errors"] = [
            {
                "rule_id": "SKY-ANALYSIS-INCOMPLETE",
                "kind": "syntax_error",
                "severity": "HIGH",
                "file": "broken.py",
                "line": 1,
                "message": "invalid syntax",
            }
        ]
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--format",
            output_format,
            "--no-provenance",
            "--no-upload",
            *extra_args,
        ],
    )
    terminal_output = StringIO()
    fake_logger = Mock()
    fake_logger.console = Console(
        file=terminal_output,
        width=160,
        force_terminal=False,
        theme=cli._skylos_console_theme(),
    )
    exit_code = 0
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={"gate": {"max_quality": 0}}),
        patch("skylos.cli.print_badge"),
    ):
        try:
            cli.main()
        except SystemExit as exc:
            exit_code = exc.code

    output = capsys.readouterr().out + terminal_output.getvalue()
    assert exit_code == expected_exit
    if output_format == "json":
        rendered = json.loads(output)
        assert rendered.get("circular_dependencies", []) == (
            _with_finding_type_metadata({"circular_dependencies": [cycle]})[
                "circular_dependencies"
            ]
            if show_cycle
            else []
        )
    elif show_cycle:
        # Human output ends with the --strict verdict, which lists the cycle
        # again as the reason; the report itself shows it once.
        report = output.split("Quality Gate:")[0]
        if output_format in {"rich", "pretty"} and "--strict" in extra_args:
            assert "Quality Gate: FAILED" in output
            assert "Strict mode: 1 issue found" in output
        if output_format == "rich":
            assert "Circular Dependencies" in report
            assert "pkg.left → pkg.right → pkg.left" in report
        elif output_format == "pretty":
            # Not counting the rule page link.
            assert report.count("SKY-CIRC") - report.count("/rules/SKY-CIRC") == 2
            assert "Top risks" in report.split("SKY-CIRC")[0]
            assert "pkg/left.py:4" in report
            assert cycle["message"] in report
        else:
            assert report.count("SKY-CIRC") == 1
            assert "pkg/left.py:4" in report
            assert cycle["message"] in report
    else:
        assert "SKY-CIRC" not in output
        assert cycle["message"] not in output
    if incomplete:
        assert "SKY-ANALYSIS-INCOMPLETE" in output


def test_concise_circular_dependency_without_location_remains_visible():
    result = {
        "circular_dependencies": [
            {
                "rule_id": "SKY-CIRC",
                "message": "Circular dependency: left → right → left",
            }
        ]
    }

    assert cli._format_concise_results(result) == (
        "?:1  SKY-CIRC  Circular dependency: left → right → left\n"
    )


def test_main_json_incomplete_analysis_exits_two_after_output(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    result = {
        "analysis_summary": {
            "total_files": 1,
            "analysis_error_count": 1,
            "grade_unavailable_reason": "analysis_incomplete",
        },
        "analysis_errors": [
            {
                "rule_id": "SKY-ANALYSIS-INCOMPLETE",
                "severity": "HIGH",
                "kind": "syntax_error",
                "message": "invalid syntax",
                "file": "app.py",
                "line": 1,
                "python_version": "3.12.13",
            }
        ],
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", "--json", "--upload", "--no-provenance"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.upload_report") as upload_report,
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 2
    expected = _with_finding_type_metadata(result)
    expected["upload"] = {"status": "skipped", "reason": "analysis_incomplete"}
    mock_print.assert_called_once_with(json.dumps(expected))
    upload_report.assert_not_called()


def test_incomplete_language_summary_uses_operational_exit_code():
    result = {
        "analysis_errors": [],
        "analysis_summary": {"incomplete_languages": ["go"]},
    }

    assert cli._analysis_incomplete_exit_code(result) == 2


@pytest.mark.parametrize(
    ("receipt", "expected_exit"),
    [
        ({"status": "incomplete", "complete": False}, 2),
        ({"status": "unavailable", "complete": False}, 2),
        ({"status": "unknown", "complete": False}, 2),
        ({"status": "no_supported_manifests", "complete": False}, 0),
        ({"status": "complete", "complete": True}, 0),
        (
            {
                "status": "complete_with_unresolved_versions",
                "complete": True,
                "unresolved_dependency_count": 3,
            },
            0,
        ),
        ({}, 0),
    ],
)
@pytest.mark.parametrize("gate_args", [[], ["--gate"]])
def test_main_json_sca_operational_status_controls_exit_and_upload(
    monkeypatch, receipt, expected_exit, gate_args, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
    result = {
        "analysis_summary": {
            "total_files": 1,
            "sca_coverage": {**receipt, "category_complete": False},
        },
        "analysis_errors": [],
        "dependency_vulnerabilities": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            ".",
            "--json",
            "--sca",
            "--force",
            "--upload",
            "--no-provenance",
            *gate_args,
        ],
    )
    fake_logger = Mock()
    fake_logger.console = Mock()
    exit_code = 0
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch(
            "skylos.cli.upload_report",
            return_value={
                "success": True,
                "scan_id": "fixture-sca-scan",
                "quality_gate_passed": True,
            },
        ) as upload,
        patch("builtins.print") as mock_print,
    ):
        try:
            cli.main()
        except SystemExit as exc:
            exit_code = exc.code

    assert exit_code == expected_exit
    expected = _with_finding_type_metadata(result)
    expected["upload"] = (
        {"status": "skipped", "reason": "analysis_incomplete"}
        if expected_exit else {
            "status": "uploaded",
            "scan_id": "fixture-sca-scan",
            "url": f"{BASE_URL.rstrip('/')}/dashboard/scans/fixture-sca-scan",
            "upload_trust": "unknown",
            "verification": {
                "status": "unknown",
                "message": (
                    "Your scan is saved. Cloud did not report its upload verification status."
                ),
            },
            "quality_gate": {"passed": True},
            "quality_gate_status": "preview",
        }
    )
    stdout_calls = [
        call
        for call in mock_print.call_args_list
        if call.kwargs.get("file", sys.stdout) is sys.stdout
    ]
    assert len(stdout_calls) == 1
    assert [
        call.args[0]
        for call in mock_print.call_args_list
        if call.kwargs.get("file") is sys.stderr
    ] == (
        []
        if expected_exit
        else [
            "Scan uploaded — verification status not reported · gate (not blocking): pass — "
            f"Results: {BASE_URL.rstrip('/')}/dashboard/scans/fixture-sca-scan"
        ]
    )
    printed = json.loads(stdout_calls[0].args[0])
    gate = printed.pop("gate", None)
    assert printed == expected
    if gate_args:
        # --gate reports the same verdict it exits with (--force: exit 0 on fail).
        assert gate["verdict"] == ("incomplete" if expected_exit else "passed")
        assert gate["exit_code"] == expected_exit
    else:
        assert gate is None
    if expected_exit:
        upload.assert_not_called()
    else:
        upload.assert_called_once()


def test_main_incomplete_analysis_renders_without_badge_then_exits_two(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1, "analysis_error_count": 1},
        "analysis_errors": [
            {
                "message": "invalid syntax",
                "file": "app.py",
                "line": 1,
            }
        ],
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
    }
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", "--no-provenance", "--no-upload"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results") as render_results,
        patch("skylos.cli.print_badge") as badge,
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main()

    assert exc.value.code == 2
    render_results.assert_called_once()
    badge.assert_not_called()


def test_main_strict_failure_renders_results_then_exits_nonzero(monkeypatch):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [{"name": "dead", "file": "app.py", "line": 1}],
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
        ["skylos", ".", "--strict", "--no-provenance"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results") as render_results,
        patch("skylos.cli.print_badge") as badge,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    render_results.assert_called_once()
    badge.assert_called_once()


@pytest.mark.parametrize("llm_args", (["--llm"], ["--format", "llm"]))
def test_main_llm_output_is_quiet_and_gate_failure_exits_nonzero(monkeypatch, llm_args):
    result = {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": [],
        "quality": [
            {
                "rule_id": "SKY-Q001",
                "file": "app.py",
                "line": 1,
                "severity": "LOW",
                "message": "quality issue",
            }
        ],
        "secrets": [],
    }

    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["skylos", ".", *llm_args, "--gate", "--strict", "--no-provenance"],
    )

    fake_logger = Mock()
    fake_logger.console = Mock()
    analyzer_logger = logging.getLogger("Skylos")
    original_level = analyzer_logger.level
    observed = {}

    def fake_analyze(*args, **kwargs):
        observed["analyzer_level"] = analyzer_logger.level
        return json.dumps(result)

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress") as progress,
        patch("skylos.cli.run_analyze", side_effect=fake_analyze),
        patch("skylos.cli.load_config", return_value={}),
        patch("builtins.print") as mock_print,
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 1
    report_call, verdict_call = mock_print.call_args_list
    assert report_call.args[0].startswith("# Skylos Report")
    # The verdict ends the run on stderr; the report on stdout stays clean.
    assert verdict_call.kwargs["file"] is sys.stderr
    assert verdict_call.args[0].startswith("Quality Gate: FAILED\n")
    assert "Strict mode: 1 issue found" in verdict_call.args[0]
    assert observed["analyzer_level"] == logging.WARNING
    assert analyzer_logger.level == original_level
    fake_logger.console.print.assert_not_called()
    progress.assert_not_called()


def test_main_upload_gate_failed_does_not_exit_when_forced(
    monkeypatch, disconnected_custom_rules
):
    monkeypatch.setenv("SKYLOS_TOKEN", "fixture-project-token")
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
        ["skylos", ".", "--upload", "--strict", "--force", "--no-provenance"],
    )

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
            "skylos.cli.upload_report",
            return_value={
                "success": True,
                "scan_id": "scan123",
                "quality_gate": {"passed": False, "message": "Too many issues"},
            },
        ) as upload,
        patch("skylos.cli.sys.exit") as sx,
    ):
        cli.main()

    sx.assert_not_called()
    upload.assert_called_once()
    assert upload.call_args.kwargs["is_forced"] is True


def test_main_command_exec_success_exits_zero(monkeypatch):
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

    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--", "echo", "hi"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    proc = Mock()
    proc.stdout = iter(["line1\n", "line2\n"])
    proc.wait = Mock()
    proc.returncode = 0

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": False, "error": "No token found"},
        ),
        patch("skylos.cli.subprocess.Popen", return_value=proc) as popen,
        patch("skylos.api.get_project_token", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(False, False),
        ),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 0

    echo_calls = [c for c in popen.call_args_list if c.args[0] == ["echo", "hi"]]
    assert len(echo_calls) == 1


def test_main_ignores_pyproject_addopts_deployment_command(
    tmp_path, monkeypatch, disconnected_custom_rules
):
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.skylos]
addopts = [".", "--", "sh", "-c", "touch SHOULD_NOT_RUN"]
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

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

    monkeypatch.setattr(cli.sys, "argv", ["skylos", "."])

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
            "skylos.cli.upload_report",
            return_value={"success": False, "error": "No token found"},
        ),
        patch("skylos.cli.subprocess.Popen") as popen,
        patch("skylos.api.get_project_token", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(False, False),
        ),
    ):
        cli.main()

    dangerous_calls = [
        call
        for call in popen.call_args_list
        if call.args and call.args[0] == ["sh", "-c", "touch SHOULD_NOT_RUN"]
    ]
    assert dangerous_calls == []


def test_main_command_exec_failure_exits_with_code(monkeypatch):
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

    monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--", "false"])

    fake_logger = Mock()
    fake_logger.console = Mock()

    proc = Mock()
    proc.stdout = iter(["oops\n"])
    proc.wait = Mock()
    proc.returncode = 7

    with (
        patch("skylos.cli.setup_logger", return_value=fake_logger),
        patch("skylos.cli.Progress", return_value=_progress_ctx()),
        patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
        patch("skylos.cli.load_config", return_value={}),
        patch("skylos.cli.render_results"),
        patch("skylos.cli.print_badge"),
        patch(
            "skylos.cli.upload_report",
            return_value={"success": False, "error": "No token found"},
        ),
        patch("skylos.cli.subprocess.Popen", return_value=proc),
        patch("skylos.api.get_project_token", return_value=None),
        patch(
            "skylos.core.review_decisions.review_scan_requirements",
            return_value=(False, False),
        ),
    ):
        with pytest.raises(SystemExit) as e:
            cli.main()

    assert e.value.code == 7


def test_render_upload_failure_shows_large_upload_guidance():
    console = Mock()

    cli._render_upload_failure(
        console,
        {
            "success": False,
            "code": "UPLOAD_PROTOCOL_UNSUPPORTED",
            "error": "protocol mismatch",
        },
    )

    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Upload unavailable:" in printed
    assert "only supports inline scan uploads right now" in printed
    assert "/api/report/init and /api/report/complete" in printed


def test_render_upload_failure_shows_generic_error_for_other_failures():
    console = Mock()

    cli._render_upload_failure(
        console,
        {
            "success": False,
            "error": "network timeout",
        },
    )

    printed = " ".join(
        str(call.args[0]) for call in console.print.call_args_list if call.args
    )
    assert "Upload failed:" in printed
    assert "network timeout" in printed


class TestDiffFlag:
    """Tests for --diff line-level filtering."""

    @pytest.fixture(autouse=True)
    def _no_repo_filters(self):
        # The git fakes replace subprocess.run wholesale, which would also feed
        # the hardened helper's filter-config inspection; stub it to "no
        # filters configured" (covered for real by test_git_repo_config_exec).
        with patch(
            "skylos.core.git_safety.content_filter_config_overrides",
            return_value=(),
        ):
            yield

    @pytest.mark.parametrize("scope_flag", ["--diff", "--diff-base"])
    def test_diff_scoped_scan_cannot_upload_as_full_scan(
        self, monkeypatch, capsys, scope_flag
    ):
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", ".", scope_flag, "HEAD", "--upload", "--json"],
        )

        with (
            patch("skylos.cli.run_analyze") as analyze,
            patch("skylos.cli.upload_report") as upload,
            pytest.raises(SystemExit) as exit_info,
        ):
            cli.main()

        assert exit_info.value.code == 2
        assert "diff-scoped results cannot be uploaded" in capsys.readouterr().err
        analyze.assert_not_called()
        upload.assert_not_called()

    def test_diff_flag_parses_with_explicit_ref(self, monkeypatch):
        """--diff origin/main sets args.diff to 'origin/main'."""
        monkeypatch.setattr(
            cli.sys, "argv", ["skylos", ".", "--diff", "origin/develop"]
        )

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

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.render_results"),
            patch("skylos.cli.print_badge"),
            patch(
                "skylos.cli.upload_report",
                return_value={"success": False, "error": "No token found"},
            ),
            patch("skylos.cicd.review.subprocess.run") as mock_git,
            patch("skylos.api.get_project_token", return_value=None),
        ):
            mock_git.side_effect = _fake_git()
            cli.main()
            base_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "merge-base"]
            ]
            assert _plain_git(base_calls[0].args[0])[2] == "origin/develop"
            diff_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "diff"]
            ]
            assert len(diff_calls) == 1
            assert _git_subcommand(diff_calls[0].args[0]) == [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                _FAKE_MERGE_BASE,
            ]
            assert "core.fsmonitor=false" in diff_calls[0].args[0]

    def test_diff_flag_without_value_defaults_to_auto(self, monkeypatch):
        """--diff without value uses 'auto' which resolves to origin/main."""
        monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--diff"])
        monkeypatch.delenv("GITHUB_BASE_REF", raising=False)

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

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.render_results"),
            patch("skylos.cli.print_badge"),
            patch(
                "skylos.cli.upload_report",
                return_value={"success": False, "error": "No token found"},
            ),
            patch("skylos.cicd.review.subprocess.run") as mock_git,
            patch("skylos.api.get_project_token", return_value=None),
        ):
            mock_git.side_effect = _fake_git()
            cli.main()
            base_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "merge-base"]
            ]
            assert _plain_git(base_calls[0].args[0])[2] == "origin/main"
            diff_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "diff"]
            ]
            assert len(diff_calls) == 1
            assert _git_subcommand(diff_calls[0].args[0]) == [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                _FAKE_MERGE_BASE,
            ]
            assert "core.fsmonitor=false" in diff_calls[0].args[0]

    def test_diff_auto_uses_github_base_ref(self, monkeypatch):
        """--diff auto-detection picks up GITHUB_BASE_REF env var."""
        monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--diff"])
        monkeypatch.setenv("GITHUB_BASE_REF", "develop")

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

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.render_results"),
            patch("skylos.cli.print_badge"),
            patch(
                "skylos.cli.upload_report",
                return_value={"success": False, "error": "No token found"},
            ),
            patch("skylos.cicd.review.subprocess.run") as mock_git,
            patch("skylos.api.get_project_token", return_value=None),
        ):
            mock_git.side_effect = _fake_git()
            cli.main()
            base_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "merge-base"]
            ]
            assert _plain_git(base_calls[0].args[0])[2] == "origin/develop"
            diff_calls = [
                c
                for c in mock_git.call_args_list
                if _plain_git(c.args[0])[:2] == ["git", "diff"]
            ]
            assert len(diff_calls) == 1
            assert _git_subcommand(diff_calls[0].args[0]) == [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                _FAKE_MERGE_BASE,
            ]
            assert "core.fsmonitor=false" in diff_calls[0].args[0]

    def test_diff_filters_findings_to_changed_lines(self, monkeypatch):
        """--diff filters findings to only those in changed line ranges."""
        monkeypatch.setattr(
            cli.sys, "argv", ["skylos", ".", "--diff", "origin/main", "--json"]
        )

        result = {
            "analysis_summary": {"total_files": 1},
            "unused_functions": [
                {"name": "foo", "file": "src/app.py", "line": 10},
                {"name": "bar", "file": "src/app.py", "line": 50},
            ],
            "unused_imports": [],
            "unused_variables": [],
            "unused_classes": [],
            "unused_parameters": [],
            "danger": [
                {
                    "rule_id": "SKY-D201",
                    "file": "src/app.py",
                    "line": 12,
                    "message": "eval",
                },
            ],
            "ai_defects": [
                {
                    "rule_id": "SKY-A103",
                    "file": "src/app.py",
                    "line": 12,
                    "message": "CI permission expanded",
                },
                {
                    "rule_id": "SKY-A104",
                    "file": "src/app.py",
                    "line": 50,
                    "message": "CLI flag removed",
                },
            ],
            "quality": [],
            "secrets": [],
        }

        diff_output = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -8,5 +8,7 @@ some context\n"
            "+new line\n"
        )

        git_result = Mock(returncode=0, stdout=diff_output)

        captured_output = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run", return_value=git_result),
            patch("builtins.print", side_effect=lambda x: captured_output.append(x)),
        ):
            cli.main()

        assert len(captured_output) == 1
        output = json.loads(captured_output[0])
        assert len(output["unused_functions"]) == 1
        assert output["unused_functions"][0]["name"] == "foo"
        assert len(output["danger"]) == 1
        assert output["danger"][0]["line"] == 12
        assert len(output["ai_defects"]) == 1
        assert output["ai_defects"][0]["rule_id"] == "SKY-A103"

    def test_diff_with_no_changed_lines_hides_existing_findings(self, monkeypatch):
        monkeypatch.setattr(
            cli.sys, "argv", ["skylos", ".", "--diff", "HEAD", "--json"]
        )
        result = {
            "analysis_summary": {"total_files": 1, "unused_functions_count": 1},
            "unused_functions": [{"name": "old", "file": "src/app.py", "line": 1}],
            "grade": {"overall": {"score": 0, "letter": "F"}},
        }
        printed = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
            patch("builtins.print", side_effect=lambda value: printed.append(value)),
        ):
            git_diff.side_effect = _fake_git()
            cli.main()

        output = json.loads(printed[0])
        assert output["unused_functions"] == []
        assert output["analysis_summary"]["unused_functions_count"] == 0
        assert "grade" not in output

    def test_diff_without_findings_does_not_claim_entire_codebase_is_clean(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", "--diff", "HEAD"])
        result = {
            "analysis_summary": {"total_files": 1},
            "unused_functions": [{"name": "old", "file": "src/app.py", "line": 1}],
        }

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
            patch("skylos.cli.render_results"),
            patch("skylos.cli.print_badge") as badge,
            patch("skylos.cli._is_tty", return_value=True),
        ):
            git_diff.side_effect = _fake_git()
            cli.main()

        badge.assert_not_called()
        output = capsys.readouterr().out
        assert "no diff findings" in output
        assert "100% dead-code free" not in output
        assert "Clean codebase" not in output

    @pytest.mark.parametrize(
        ("argv", "git_stdout", "clean_line", "command"),
        [
            (
                ["--diff", "origin/main"],
                "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n"
                "+++ b/src/app.py\n@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n",
                "No issues found on changed lines.",
                "skylos done --base origin/main",
            ),
            (
                ["--diff-base", "release/2.0"],
                "src/app.py\n",
                "No issues found in changed files.",
                "skylos done --base release/2.0",
            ),
        ],
    )
    def test_diff_scan_points_to_skylos_done_with_the_users_ref(
        self, monkeypatch, capsys, argv, git_stdout, clean_line, command
    ):
        from skylos.ui import nudge

        monkeypatch.setattr(nudge, "_is_ci", lambda: False)
        monkeypatch.setattr(cli.sys, "argv", ["skylos", ".", *argv])
        result = {"analysis_summary": {"total_files": 1}}

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
            patch("skylos.cli.subprocess.run") as git_name_only,
            patch("skylos.cli.render_results"),
            patch("skylos.cli._is_tty", return_value=False),
        ):
            git_diff.side_effect = _fake_git(git_stdout)
            git_name_only.side_effect = _fake_git(git_stdout)
            cli.main()

        output = " ".join(capsys.readouterr().out.split())
        assert clean_line in output
        assert (
            "To check a branch an AI agent wrote (deleted tests, loosened CI, "
            f"test-only shortcuts), run: {command}"
        ) in output

    def test_machine_readable_diff_scan_has_no_done_tip(self, monkeypatch, capsys):
        from skylos.ui import nudge

        monkeypatch.setattr(nudge, "_is_ci", lambda: False)
        monkeypatch.setattr(
            cli.sys, "argv", ["skylos", ".", "--diff", "origin/main", "--json"]
        )
        result = {"analysis_summary": {"total_files": 1}}

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
        ):
            git_diff.side_effect = _fake_git()
            cli.main()

        assert "skylos done" not in capsys.readouterr().out

    def test_diff_without_changed_lines_reports_retained_prerequisite(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", ".", "--select", "SKY-GPU001", "--diff", "HEAD"],
        )
        result = {
            "analysis_summary": {"total_files": 1},
            "reliability": [
                {
                    "rule_id": "SKY-GPU000",
                    "file": ".skylos/gpu-targets.yml",
                    "line": 1,
                    "message": "GPU target contract is required",
                }
            ],
        }

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
            patch("skylos.cli.render_results"),
            patch("skylos.cli._is_tty", return_value=True),
        ):
            git_diff.side_effect = _fake_git()
            cli.main()

        output = capsys.readouterr().out
        assert "showing selected prerequisite findings" in output
        assert "no diff findings" not in output
        assert "No issues found on changed lines" not in output

    def test_diff_in_subdirectory_matches_git_root_relative_path(
        self, monkeypatch, tmp_path
    ):
        scan_path = tmp_path / "src"
        scan_path.mkdir()
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", str(scan_path), "--diff", "HEAD~1", "--json"],
        )
        result = {
            "analysis_summary": {"total_files": 1},
            "unused_functions": [
                {"name": "new_dead", "file": str(scan_path / "foo.py"), "line": 1}
            ],
        }
        diff_output = (
            "diff --git a/src/foo.py b/src/foo.py\n"
            "--- a/src/foo.py\n"
            "+++ b/src/foo.py\n"
            "@@ -0,0 +1 @@\n"
            "+def new_dead(): pass\n"
        )
        printed = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.core.file_discovery.find_git_root", return_value=tmp_path),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
            patch("builtins.print", side_effect=lambda value: printed.append(value)),
        ):
            git_diff.return_value = Mock(returncode=0, stdout=diff_output)
            cli.main()

        diff_calls = [
            call
            for call in git_diff.call_args_list
            if _plain_git(call.args[0])[:3] == ["git", "diff", "--unified=0"]
        ]
        assert len(diff_calls) == 1
        assert diff_calls[0].kwargs["cwd"] == tmp_path
        assert json.loads(printed[0])["unused_functions"][0]["name"] == "new_dead"

    def test_diff_with_invalid_base_fails_instead_of_reporting_full_scan(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(
            cli.sys, "argv", ["skylos", ".", "--diff", "missing", "--json"]
        )
        result = {
            "analysis_summary": {"total_files": 1},
            "unused_functions": [{"name": "old", "file": "src/app.py", "line": 1}],
        }

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cicd.review.subprocess.run") as git_diff,
        ):
            git_diff.return_value = Mock(returncode=128, stdout="", stderr="bad ref")
            with pytest.raises(SystemExit) as exit_info:
                cli.main()

        assert exit_info.value.code == 2
        output = capsys.readouterr()
        assert output.out == ""
        assert "Skylos diff unavailable" in output.err

    def test_diff_base_filters_ai_defects_to_changed_files(self, monkeypatch):
        """--diff-base filters ai_defects to changed files."""
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", ".", "--diff-base", "origin/main", "--json", "--no-provenance"],
        )

        result = {
            "analysis_summary": {"total_files": 2},
            "unused_functions": [],
            "unused_imports": [],
            "unused_variables": [],
            "unused_classes": [],
            "unused_parameters": [],
            "danger": [],
            "ai_defects": [
                {
                    "rule_id": "SKY-A103",
                    "file": "src/app.py",
                    "line": 12,
                    "message": "CI permission expanded",
                },
                {
                    "rule_id": "SKY-A104",
                    "file": "legacy/app.py",
                    "line": 20,
                    "message": "CLI flag removed",
                },
            ],
            "quality": [],
            "secrets": [],
        }

        captured_output = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.subprocess.run") as mock_git,
            patch("builtins.print", side_effect=lambda x: captured_output.append(x)),
        ):
            mock_git.side_effect = _fake_git("src/app.py\0")
            cli.main()

        output = json.loads(captured_output[0])
        assert len(output["ai_defects"]) == 1
        assert output["ai_defects"][0]["file"] == "src/app.py"

    def test_diff_base_with_no_changed_files_drops_old_findings_and_grade(
        self, monkeypatch
    ):
        monkeypatch.setattr(
            cli.sys,
            "argv",
            [
                "skylos",
                ".",
                "--diff-base",
                "HEAD",
                "--json",
                "--strict",
                "--no-provenance",
            ],
        )
        result = {
            "analysis_summary": {"total_files": 2, "circular_dependencies_count": 1},
            "circular_dependencies": [
                {"rule_id": "SKY-CIRC", "file": "src/old.py", "line": 1}
            ],
            "unused_functions": [
                {"rule_id": "SKY-U001", "file": "src/old.py", "line": 3}
            ],
            "grade": {"grade": "A+"},
        }
        printed = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.subprocess.run") as git_diff,
            patch("skylos.cli.print_badge") as badge,
            patch("builtins.print", side_effect=lambda value: printed.append(value)),
        ):
            git_diff.side_effect = _fake_git()
            cli.main()

        output = json.loads(printed[0])
        assert output["circular_dependencies"] == []
        assert output["unused_functions"] == []
        assert output["analysis_summary"]["circular_dependencies_count"] == 0
        assert "grade" not in output
        badge.assert_not_called()

    def test_diff_base_with_invalid_ref_fails_before_analysis(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", ".", "--diff-base", "missing", "--json", "--no-provenance"],
        )

        with (
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.cli.run_analyze") as analyze,
            patch("skylos.cli.subprocess.run") as git_diff,
        ):
            git_diff.return_value = Mock(returncode=128, stdout="", stderr="bad ref")
            with pytest.raises(SystemExit) as exit_info:
                cli.main()

        assert exit_info.value.code == 2
        analyze.assert_not_called()
        output = capsys.readouterr()
        assert output.out == ""
        assert "Skylos diff unavailable" in output.err

    def test_diff_base_in_subdirectory_uses_git_root_paths(self, monkeypatch, tmp_path):
        scan_path = tmp_path / "src"
        scan_path.mkdir()
        monkeypatch.setattr(
            cli.sys,
            "argv",
            ["skylos", str(scan_path), "--diff-base", "HEAD~1", "--json"],
        )
        result = {
            "analysis_summary": {"total_files": 1},
            "unused_functions": [
                {"name": "new_dead", "file": "src/dead.py", "line": 1},
                {"name": "scan_relative_dead", "file": "dead.py", "line": 2},
                {"name": "old_dead", "file": "src/old.py", "line": 1},
            ],
        }
        printed = []

        with (
            patch("skylos.cli.Progress", return_value=_progress_ctx()),
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)) as analyze,
            patch("skylos.cli.load_config", return_value={}),
            patch("skylos.core.file_discovery.find_git_root", return_value=tmp_path),
            patch("skylos.cli.subprocess.run") as git_diff,
            patch("builtins.print", side_effect=lambda value: printed.append(value)),
        ):
            git_diff.side_effect = _fake_git("src/dead.py\0")
            cli.main()

        diff_calls = [
            call
            for call in git_diff.call_args_list
            if _plain_git(call.args[0])[:3] == ["git", "diff", "--name-only"]
        ]
        assert len(diff_calls) == 1
        assert diff_calls[0].kwargs["cwd"] == tmp_path
        assert analyze.call_args.kwargs["changed_files"] == {
            str(tmp_path / "src" / "dead.py")
        }
        assert [
            item["name"] for item in json.loads(printed[0])["unused_functions"]
        ] == ["new_dead", "scan_relative_dead"]

    def test_diff_keeps_selected_gpu_contract_prerequisite(self, monkeypatch):
        monkeypatch.setattr(
            "skylos.cicd.policy.resolve_policy_base", lambda _path, _ref: "a" * 40
        )
        monkeypatch.setattr(
            cli.sys,
            "argv",
            [
                "skylos",
                ".",
                "--select",
                "SKY-GPU001",
                "--diff",
                "origin/main",
                "--json",
                "--gate",
                "--no-provenance",
            ],
        )
        result = {
            "analysis_summary": {"total_files": 1, "reliability_count": 1},
            "unused_functions": [],
            "unused_imports": [],
            "unused_variables": [],
            "unused_classes": [],
            "unused_parameters": [],
            "danger": [],
            "reliability": [
                {
                    "rule_id": "SKY-GPU000",
                    "severity": "HIGH",
                    "file": ".skylos/gpu-targets.yml",
                    "line": 1,
                    "message": "GPU target contract is required",
                }
            ],
            "quality": [],
            "secrets": [],
        }
        diff_output = (
            "diff --git a/Dockerfile b/Dockerfile\n"
            "--- a/Dockerfile\n"
            "+++ b/Dockerfile\n"
            "@@ -1 +1 @@\n"
            "+FROM nvidia/cuda:12.4-runtime-ubuntu22.04\n"
        )
        captured_output = []

        with (
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch(
                "skylos.cicd.review.subprocess.run",
                return_value=Mock(returncode=0, stdout=diff_output),
            ),
            patch(
                "builtins.print",
                side_effect=lambda value: captured_output.append(value),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()

        assert exc.value.code == 1
        output = json.loads(captured_output[0])
        assert [item["rule_id"] for item in output["reliability"]] == ["SKY-GPU000"]

    def test_diff_base_keeps_selected_gpu_contract_prerequisite(self, monkeypatch):
        monkeypatch.setattr(
            "skylos.cicd.policy.resolve_policy_base", lambda _path, _ref: "a" * 40
        )
        monkeypatch.setattr(
            cli.sys,
            "argv",
            [
                "skylos",
                ".",
                "--select",
                "SKY-GPU001",
                "--diff-base",
                "origin/main",
                "--json",
                "--gate",
                "--no-provenance",
            ],
        )
        result = {
            "analysis_summary": {"total_files": 1, "reliability_count": 1},
            "unused_functions": [],
            "unused_imports": [],
            "unused_variables": [],
            "unused_classes": [],
            "unused_parameters": [],
            "danger": [],
            "reliability": [
                {
                    "rule_id": "SKY-GPU000",
                    "severity": "HIGH",
                    "file": ".skylos/gpu-targets.yml",
                    "line": 1,
                    "message": "GPU target contract is required",
                }
            ],
            "quality": [],
            "secrets": [],
        }
        captured_output = []

        with (
            patch("skylos.cli.run_analyze", return_value=json.dumps(result)),
            patch("skylos.cli.load_config", return_value={}),
            patch(
                "skylos.cli.subprocess.run",
                return_value=Mock(returncode=0, stdout="Dockerfile\n"),
            ),
            patch(
                "builtins.print",
                side_effect=lambda value: captured_output.append(value),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()

        assert exc.value.code == 1
        output = json.loads(captured_output[0])
        assert [item["rule_id"] for item in output["reliability"]] == ["SKY-GPU000"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


def test_repository_policy_advice_alone_does_not_fail_a_concise_scan():
    policy = [
        {"rule_id": "SKY-R103", "kind": "repo_policy", "severity": "LOW"},
        {"rule_id": "SKY-R104", "kind": "repo_policy", "severity": "LOW"},
    ]
    assert cli._has_concise_findings({"quality": policy}) is False
    assert cli._has_concise_findings(
        {"quality": policy + [{"rule_id": "SKY-Q301", "severity": "MEDIUM"}]}
    )
    assert cli._has_concise_findings(
        {"quality": policy, "danger": [{"rule_id": "SKY-D211"}]}
    )
