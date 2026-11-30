"""Static ECMAScript scans and comparisons with non-UTF-8 source."""

import json
import os
import subprocess
from codecs import BOM_UTF16_BE
from pathlib import Path

import pytest

from skylos import cli
from skylos.visitors.languages.typescript import scan_typescript_file


@pytest.fixture(autouse=True)
def local_scan_environment(monkeypatch):
    for name in tuple(os.environ):
        if name.startswith("GIT_") or name in {
            "GITHUB_STEP_SUMMARY",
            "SKYLOS_CONFIG_FILE",
            "SKYLOS_CUSTOM_RULES",
            "SKYLOS_DIFF_BASE",
            "SKYLOS_POLICY_BASE",
        }:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        "skylos.cloud.sync.load_custom_rules",
        lambda: {"status": "complete", "rules": []},
    )


def _run_scan(root, monkeypatch, capsys, *args):
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "skylos",
            str(root),
            "--danger",
            "--no-grep-verify",
            "--no-provenance",
            "--format",
            "json",
            *args,
        ],
    )
    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code
    capture = capsys.readouterr()
    assert capture.out, capture.err
    return exit_code, json.loads(capture.out)


def _git(root, *arguments):
    subprocess.run(
        [
            "git",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Encoding Test",
            "-c",
            "user.email=fixture@example.invalid",
            *arguments,
        ],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=10,
    )


def _commit_base(root, name):
    _git(root, "init", "-q", "-b", "encoding-fixture")
    _git(root, "add", "--", name)
    _git(root, "commit", "-qm", "add fixture base")


@pytest.mark.parametrize(
    ("encoding", "prefix"),
    [
        ("utf-8", b""),
        ("utf-8-sig", b""),
        ("cp1252", b""),
        ("utf-16", b""),
        ("utf-16-be", BOM_UTF16_BE),
    ],
)
@pytest.mark.parametrize(("name", "newline"), [("note.ts", "\n"), ("note.mjs", "\r\n")])
def test_static_scan_preserves_names_imports_and_lines(
    tmp_path, name, newline, encoding, prefix
):
    path = tmp_path / name
    source = (
        "/** Example — title */\n"
        'import { display } from "./guide—labels";\n'
        "export function spareLabel() {\n"
        '  return display("Reference — example");\n'
        "}\n"
    )
    path.write_bytes(prefix + source.replace("\n", newline).encode(encoding))

    result = scan_typescript_file(str(path), _include_analysis_metadata=True)

    assert result[25] is None
    assert {item.name: item.line for item in result[0]} == {
        "display": 2,
        "spareLabel": 3,
    }
    assert [(item["source"], item["line"]) for item in result[12]] == [
        ("./guide—labels", 2)
    ]


@pytest.mark.parametrize(
    ("base_encoding", "working_encoding", "diff_flag", "removed"),
    [
        ("utf-8", "utf-8", "--diff-base", True),
        ("cp1252", "utf-8", "--diff", True),
        ("utf-8", "cp1252", "--diff-base", True),
        ("utf-16", "utf-8-sig", "--diff", True),
        ("cp1252", "utf-16", "--diff-base", False),
    ],
)
def test_security_diff_compares_supported_encodings(
    tmp_path, monkeypatch, capsys, base_encoding, working_encoding, diff_flag, removed
):
    source = tmp_path / "headers.mjs"
    before = "app.use(helmet());\n/** Example — header policy */\n"
    after = (
        before.replace("app.use(helmet());", "app.use(compress());")
        if removed
        else before.replace("Example", "Updated example")
    )
    source.write_bytes(before.replace("\n", "\r\n").encode(base_encoding))
    _commit_base(tmp_path, source.name)
    source.write_bytes(after.encode(working_encoding))

    exit_code, report = _run_scan(
        tmp_path, monkeypatch, capsys, "--quality", diff_flag, "HEAD"
    )

    assert exit_code == 0, report
    assert not report.get("analysis_errors")
    regressions = [
        (Path(item["file"]).name, item["line"], item["control_type"])
        for item in report.get("quality", [])
        if item["rule_id"] == "SKY-L021"
    ]
    assert regressions == ([("headers.mjs", 1, "headers")] if removed else [])


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(
            b"/** invalid \x81 */\nexport const label = 1;\n", id="undefined-cp1252"
        ),
        pytest.param(b"/** embedded \x00 */\nexport const label = 1;\n", id="nul"),
        pytest.param(b"\xff\xfeA", id="truncated-utf16"),
    ],
)
def test_invalid_source_leaves_scan_incomplete_and_keeps_valid_findings(
    tmp_path, monkeypatch, capsys, raw
):
    (tmp_path / "broken.mjs").write_bytes(raw)
    (tmp_path / "readable.ts").write_text(
        "export function spareLabel() { return 'reference'; }\n", encoding="utf-8"
    )

    exit_code, report = _run_scan(tmp_path, monkeypatch, capsys, "--strict")

    assert exit_code == 2, report
    assert [
        (Path(item["file"]).name, item["line"], item["kind"])
        for item in report["analysis_errors"]
    ] == [("broken.mjs", 1, "source_read_error")]
    assert any(
        item["name"] == "spareLabel" and Path(item["file"]).name == "readable.ts"
        for item in report.get("unused_functions", [])
    )


def test_invalid_base_source_keeps_security_comparison_incomplete(
    tmp_path, monkeypatch, capsys
):
    source = tmp_path / "legacy.mjs"
    source.write_bytes(b"/** Unsupported \x81 */\nexport const label = 1;\n")
    _commit_base(tmp_path, source.name)
    source.write_text("export const label = 2;\n", encoding="utf-8")

    exit_code, report = _run_scan(tmp_path, monkeypatch, capsys, "--diff-base", "HEAD")

    assert exit_code == 2, report
    assert [
        (Path(item["file"]).name, item["kind"]) for item in report["analysis_errors"]
    ] == [("legacy.mjs", "security_regression_unavailable")]
    assert "base security source" in report["analysis_errors"][0]["message"]
