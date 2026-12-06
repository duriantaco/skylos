import json
from pathlib import Path

import pytest

from skylos import analyzer, cli
from skylos.cli_core.main_parser import build_main_parser
from skylos.commands.scan_cmd import _file_limit_options
from skylos.scale import worker_deadlines


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--file-timeout", "inf"),
        ("--file-timeout", "nan"),
        ("--file-timeout", "-1"),
        ("--max-file-bytes", "-1"),
        ("--max-file-bytes", "100000000000000000000000"),
    ],
)
def test_scan_rejects_invalid_resource_limits(flag, value):
    with pytest.raises(SystemExit) as error:
        build_main_parser(version="0").parse_args([".", flag, value])
    assert error.value.code == 2


def test_cli_file_deadline_uses_environment_and_explicit_zero(monkeypatch):
    parser = build_main_parser(version="0")
    monkeypatch.delenv("SKYLOS_FILE_TIMEOUT", raising=False)
    default_args = parser.parse_args(["."])
    assert _file_limit_options(default_args)["file_timeout"] == 30
    monkeypatch.setenv("SKYLOS_FILE_TIMEOUT", "4.5")
    assert _file_limit_options(default_args)["file_timeout"] == 4.5
    disabled = parser.parse_args([".", "--file-timeout", "0"])
    assert _file_limit_options(disabled)["file_timeout"] == 0


@pytest.mark.parametrize("include_source", [False, True])
def test_secrets_tasks_report_per_file_timeouts_and_keep_siblings(
    tmp_path, monkeypatch, include_source
):
    (tmp_path / "settings.conf").write_text("mode = local\n", encoding="utf-8")
    (tmp_path / "healthy.c").write_text("int setting = 1;\n", encoding="utf-8")
    if include_source:
        (tmp_path / "example.py").write_text("value = 1\n", encoding="utf-8")
    original_static = analyzer.run_proc_file_parallel
    scheduled = set()

    def run_static(*args, **kwargs):
        kwargs["file_timeout"] = 0
        return original_static(*args, **kwargs)

    def run_deadline_jobs(jobs, worker, *, file_timeout, **kwargs):
        assert file_timeout == 1
        results = []
        for file, job in jobs:
            name = Path(file).name
            scheduled.add(name)
            result = (
                worker(job)
                if name == "healthy.c"
                else worker_deadlines.WorkerTimeout(file, file_timeout)
            )
            results.append((file, result))
        return results

    monkeypatch.setattr(analyzer, "run_proc_file_parallel", run_static)
    monkeypatch.setattr(worker_deadlines, "run_guarded_file_jobs", run_deadline_jobs)
    report = json.loads(
        analyzer.analyze(str(tmp_path), enable_secrets=True, file_timeout=1)
    )

    expected_timeouts = {"settings.conf"}
    if include_source:
        expected_timeouts.add("example.py")
    assert scheduled == expected_timeouts | {"healthy.c"}
    assert {
        (Path(error["file"]).name, error["kind"])
        for error in report["analysis_errors"]
    } == {(name, "file_timeout") for name in expected_timeouts}
    assert report["analysis_summary"]["secrets_files_scanned"] == 1


_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _secret_rows(report):
    def rows(findings):
        return sorted(
            (Path(row["file"]).name, row["rule_id"], row["line"]) for row in findings
        )

    suppressed = [row for row in report["suppressed"] if row.get("category") == "secrets"]
    return rows(report.get("secrets", [])), rows(suppressed)


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("app.py", f'TOKEN = "{_TOKEN}"\nSAFE = "{_TOKEN}"  # skylos: ignore\n'),
        (
            "app.ts",
            (
                f'export const TOKEN = "{_TOKEN}";\n'
                f'export const SAFE = "{_TOKEN}"; // skylos: ignore\n'
            ),
        ),
        (
            "app.cpp",
            (
                f'const char *TOKEN = "{_TOKEN}";\n'
                f'const char *SAFE = "{_TOKEN}"; // skylos: ignore\n'
            ),
        ),
    ],
)
def test_static_timeout_keeps_the_independent_secrets_check(
    tmp_path, monkeypatch, name, source
):
    (tmp_path / name).write_text(source, encoding="utf-8")

    def scan():
        return json.loads(
            analyzer.analyze(
                str(tmp_path), enable_secrets=True, enable_dead_code=False, file_timeout=0
            )
        )

    expected = scan()
    monkeypatch.setattr(
        analyzer,
        "run_proc_file_parallel",
        lambda files, *_args, **_kwargs: [
            worker_deadlines.WorkerTimeout(str(file), 5.0) for file in files
        ],
    )
    timed_out = scan()

    found, suppressed = _secret_rows(expected)
    assert found == [(name, "SKY-S101", 1)]
    assert suppressed == [(name, "SKY-S101", 2)]
    assert _secret_rows(timed_out) == (found, suppressed)
    assert [
        (Path(error["file"]).name, error["kind"]) for error in timed_out["analysis_errors"]
    ] == [(name, "file_timeout")]


def _secret_sites(report):
    def sites(findings):
        return sorted((row["rule_id"], row["line"], row["col"]) for row in findings)

    suppressed = [row for row in report["suppressed"] if row.get("category") == "secrets"]
    return sites(report.get("secrets", [])), sites(suppressed)


def _time_out_static_analysis(monkeypatch):
    monkeypatch.setattr(
        analyzer,
        "run_proc_file_parallel",
        lambda files, *_args, **_kwargs: [
            worker_deadlines.WorkerTimeout(str(file), 5.0) for file in files
        ],
    )


def _secrets_scan(root):
    return json.loads(
        analyzer.analyze(
            str(root), enable_secrets=True, enable_dead_code=False, file_timeout=0
        )
    )


_IGNORED = "skylos: ignore"


_RECOVERY_SOURCES = {
    "utf16.ts": f'export const TOKEN = "{_TOKEN}";\n'.encode("utf-16"),
    "lone_cr.ts": (
        f'export const TOKEN = "{_TOKEN}"; // {_IGNORED}\rexport const B = 1;\r'.encode()
    ),
    "form_feed.ts": f'\fexport const TOKEN = "{_TOKEN}";\n'.encode(),
    "windows.ts": (
        b"// caf\x97\nexport const T = \"" + _TOKEN.encode() + b'"; // skylos: ignore\n'
    ),
    "bom.py": f'\ufeffTOKEN = "{_TOKEN}"\n'.encode(),
    "invalid.py": b"# caf\x97\nT = \"" + _TOKEN.encode() + b'"  # skylos: ignore\n',
    "lone_cr.go": f'package a\nvar T = "{_TOKEN}" // {_IGNORED}\rvar U = 1\n'.encode(),
    "lone_cr.rs": (
        f'const T: &str = "{_TOKEN}"; // {_IGNORED}\rconst U: u8 = 1;\n'.encode()
    ),
    "crlf.swift": f'let t = "{_TOKEN}"\r\nlet u = 1\n'.encode(),
}


@pytest.mark.parametrize("name", sorted(_RECOVERY_SOURCES))
def test_static_timeout_recovery_reads_source_like_the_static_worker(
    tmp_path, monkeypatch, name
):
    (tmp_path / name).write_bytes(_RECOVERY_SOURCES[name])
    expected = _secret_sites(_secrets_scan(tmp_path))
    _time_out_static_analysis(monkeypatch)
    timed_out = _secrets_scan(tmp_path)

    assert expected != ([], [])
    assert _secret_sites(timed_out) == expected
    assert [error["kind"] for error in timed_out["analysis_errors"]] == ["file_timeout"]


def test_static_timeout_recovery_parses_only_sources_with_directives(
    tmp_path, monkeypatch
):
    from skylos.visitors.languages import typescript

    (tmp_path / "plain.ts").write_text(
        f'export const TOKEN = "{_TOKEN}";\n', encoding="utf-8"
    )
    (tmp_path / "directed.ts").write_text(
        f'export const TOKEN = "{_TOKEN}"; // {_IGNORED}\n', encoding="utf-8"
    )
    parsed = []
    core = typescript.TypeScriptCore

    def record_parse(file_path, *args, **kwargs):
        parsed.append(Path(file_path).name)
        return core(file_path, *args, **kwargs)

    _time_out_static_analysis(monkeypatch)
    monkeypatch.setattr(typescript, "TypeScriptCore", record_parse)
    found, suppressed = _secret_sites(_secrets_scan(tmp_path))

    assert parsed == ["directed.ts"]
    assert len(found) == len(suppressed) == 1


@pytest.mark.parametrize("strict", [False, True])
def test_cli_reports_a_size_gap_with_strict_exit(strict, tmp_path, monkeypatch, capsys):
    (tmp_path / "oversized.py").write_text("# ordinary comment\n" * 20, encoding="utf-8")
    for name in ("one.py", "two.py"):
        (tmp_path / name).write_text("value = 1\n", encoding="utf-8")
    args = [
        "skylos", str(tmp_path), "--secrets", "--no-dead-code", "--format", "json",
        "--file-timeout", "0", "--max-file-bytes", "120", "--no-upload",
    ]
    if strict:
        args.append("--strict")
    monkeypatch.setattr(cli.sys, "argv", args)
    monkeypatch.setenv("SKYLOS_NO_TELEMETRY", "1")
    if strict:
        with pytest.raises(SystemExit) as error:
            cli.main()
        assert error.value.code == 2
    else:
        cli.main()
    report = json.loads(capsys.readouterr().out)
    assert [(Path(error["file"]).name, error["kind"]) for error in report["analysis_errors"]] == [
        ("oversized.py", "file_too_large"),
    ]
    assert report["analysis_summary"]["secrets_files_scanned"] == 2
