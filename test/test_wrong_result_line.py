"""After the findings, a scan says once where to report a wrong result."""

import pytest
from rich.console import Console

from skylos.cli import _skylos_console_theme
from skylos.core.report_context import WRONG_RESULT_LINE
from skylos.ui.rich_report import render_results
from skylos.ui.terminal_report import render_pretty_results


def _console():
    return Console(
        record=True, width=80, theme=_skylos_console_theme(), color_system=None
    )


def _result(*, findings: bool):
    danger = [
        {
            "file": "app.py",
            "line": 6,
            "severity": "HIGH",
            "rule_id": "SKY-D210",
            "message": "TLS verification disabled",
        }
    ]
    return {
        "analysis_summary": {"total_files": 1},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_classes": [],
        "unused_parameters": [],
        "danger": danger if findings else [],
    }


def _render(fmt, result, **options):
    console = _console()
    if fmt == "pretty":
        render_pretty_results(console, result, **options)
    else:
        render_results(console, result, copy_badge=False, **options)
    return console.export_text()


@pytest.mark.parametrize(
    ("fmt", "options"),
    [("rich", {}), ("rich", {"tree": True}), ("pretty", {})],
    ids=["table", "tree", "pretty"],
)
def test_findings_end_with_one_unbroken_report_line(fmt, options):
    text = _render(fmt, _result(findings=True), **options)

    assert text.count(WRONG_RESULT_LINE) == 1
    # Fits 80 columns with the pretty renderer's two-space indent.
    assert len(WRONG_RESULT_LINE) <= 78
    assert "skylos feedback --rule <RULE-ID>" in WRONG_RESULT_LINE
    assert "https://skylos.dev/feedback" in WRONG_RESULT_LINE


@pytest.mark.parametrize("fmt", ["rich", "pretty"])
def test_a_clean_scan_has_no_report_line(fmt):
    assert "Wrong result?" not in _render(fmt, _result(findings=False))
