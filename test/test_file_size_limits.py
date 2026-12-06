import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from skylos import analyzer
from skylos.analysis import credential_sources, file_processing, file_worker
from skylos.analysis.source_limits import (
    SourceFileTooLarge,
    read_source_text,
    resolve_max_file_bytes,
)
from skylos.engines import go_runner
from skylos.engines.go_contract import ENGINE_ID
from skylos.visitors.languages import typescript
from skylos.visitors.languages.go import go


@pytest.mark.parametrize("suffix", [".py", ".js", ".go", ".sql", ".cs"])
def test_worker_reports_oversized_source(tmp_path, suffix):
    source = tmp_path / ("oversized" + suffix)
    source.write_bytes(b" " * 129)

    out = analyzer.proc_file(source, max_file_bytes=128, project_root=tmp_path)

    assert out[0] == []
    assert out[25]["kind"] == "file_too_large"
    assert out[25]["size_bytes"] == 129
    assert out[25]["max_file_bytes"] == 128


def test_zero_overrides_size_environment_variable(monkeypatch, tmp_path):
    source = tmp_path / "module.py"
    source.write_text("value = 42\n", encoding="utf-8")
    monkeypatch.setenv("SKYLOS_MAX_FILE_BYTES", "2")
    monkeypatch.setattr(file_worker, "MAX_PYTHON_SOURCE_BYTES", 2)

    limited = analyzer.proc_file(source, "module", project_root=tmp_path)
    unlimited = analyzer.proc_file(source, "module", project_root=tmp_path, max_file_bytes=0)

    assert limited[25]["kind"] == "file_too_large"
    assert unlimited[25] is None
    assert unlimited[19] == ["value = 42\n"]


@pytest.mark.parametrize("limit", [-10, sys.maxsize, sys.maxsize * 2])
def test_invalid_size_environment_keeps_default(monkeypatch, limit):
    monkeypatch.setenv("SKYLOS_MAX_FILE_BYTES", str(limit))
    assert resolve_max_file_bytes(default_bytes=17) == 17
    with pytest.raises(ValueError, match="non-negative"):
        resolve_max_file_bytes(limit)


def test_missing_source_is_a_read_error_not_a_size_error(tmp_path):
    missing = tmp_path / "missing.py"
    out = analyzer.proc_file(missing, "missing", project_root=tmp_path, max_file_bytes=16)
    assert out[25]["kind"] == "source_read_error"


def test_source_reader_counts_raw_bytes_before_decoding(tmp_path):
    source = tmp_path / "document.js"
    source.write_bytes(b"\xc3\xa9\r\n")
    with pytest.raises(SourceFileTooLarge):
        read_source_text(source, 3, project_root=tmp_path)
    assert read_source_text(source, 4, project_root=tmp_path) == "é\n"
    assert read_source_text(source, 4, project_root=tmp_path, newline="") == "é\r\n"


def test_inline_directives_count_raw_bytes_at_the_limit(tmp_path):
    # One Windows-1252 byte decodes to a three-byte replacement character.
    source = (
        b"#include <cstring>\n// caf\x97\n"
        b"void copy(char *d, const char *s) {\n"
        b"    strcpy(d, s); // skylos: ignore[SKY-D435]\n}\n"
    )
    path = tmp_path / "copy.cpp"
    path.write_bytes(source)

    out = analyzer.proc_file(
        path, "copy", project_root=tmp_path, max_file_bytes=len(source)
    )

    assert [finding["rule_id"] for finding in out[7]] == []
    assert [finding["rule_id"] for finding in out[14]] == ["SKY-D435"]
    assert out[25] is None


@pytest.mark.parametrize(
    ("name", "source", "addition"),
    [
        ("grow.ts", "export const small = 1;\n", "export function grown() {}\n"),
        ("grow.cpp", "int small = 1;\n", "void grown(char *d, char *s) { strcpy(d, s); }\n"),
    ],
)
def test_source_that_grows_after_admission_is_a_size_gap(
    tmp_path, monkeypatch, name, source, addition
):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    admit = file_processing.check_source_file_size
    parsed_sizes = []
    parser_bytes = typescript.ecmascript_parser_bytes

    def grow_after_admission(file, limit):
        admit(file, limit)
        if path.stat().st_size <= limit:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(addition * 20)

    def record_parser_input(raw):
        parsed_sizes.append(len(raw))
        return parser_bytes(raw)

    monkeypatch.setattr(file_processing, "check_source_file_size", grow_after_admission)
    monkeypatch.setattr(typescript, "ecmascript_parser_bytes", record_parser_input)
    out = analyzer.proc_file(path, "grow", project_root=tmp_path, max_file_bytes=64)

    assert (out[0], out[6], out[7]) == ([], [], [])
    assert out[25]["kind"] == "file_too_large"
    assert out[25]["size_bytes"] == path.stat().st_size
    assert all(size <= 64 for size in parsed_sizes)


def test_oversized_sources_stay_out_of_prepass_and_secrets(tmp_path, monkeypatch):
    paths = [tmp_path / name for name in ("heavy.py", "heavy.js", "table.c")]
    for path in paths:
        path.write_text(" " * 129, encoding="utf-8")
    small = tmp_path / "small.py"
    small.write_text("value = 42\n", encoding="utf-8")
    credentials_checked = []
    secrets_checked = []

    def credentials(files, _modmap, **options):
        credentials_checked.extend(files)
        assert options["max_file_bytes"] == 128
        return {}

    def scan_secrets(context):
        secrets_checked.append(Path(context["abs_path"]))
        return []

    monkeypatch.setattr(credential_sources, "collect_project_credential_sources", credentials)
    monkeypatch.setattr(analyzer, "_secrets_scan_ctx", scan_secrets)
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    result = json.loads(
        analyzer.analyze(
            str(tmp_path),
            enable_quality=True,
            enable_secrets=True,
            enable_dead_code=False,
            max_file_bytes=128,
            file_timeout=0,
        )
    )

    assert credentials_checked == [small]
    assert secrets_checked == [small]
    assert {Path(row["file"]) for row in result["analysis_errors"]} == set(paths)
    assert {row["kind"] for row in result["analysis_errors"]} == {"file_too_large"}


def test_out_of_scope_files_never_become_size_gaps(tmp_path, monkeypatch):
    vendored = tmp_path / "static" / "lib" / "vendor.min.js"
    vendored.parent.mkdir(parents=True)
    vendored.write_text("var a=1;" * 40, encoding="utf-8")
    (tmp_path / "LICENSE").write_text("Permission is granted.\n" * 10, encoding="utf-8")
    (tmp_path / "deploy").write_text("#!/bin/sh\n" + "# step\n" * 40, encoding="utf-8")
    (tmp_path / "app.js").write_text("// ordinary\n" * 20, encoding="utf-8")
    (tmp_path / "small.py").write_text("value = 1\n", encoding="utf-8")
    monkeypatch.setenv("SKYLOS_JOBS", "1")

    result = json.loads(
        analyzer.analyze(
            str(tmp_path),
            enable_secrets=True,
            enable_dead_code=False,
            skip_generated=True,
            max_file_bytes=128,
            file_timeout=0,
        )
    )

    assert sorted(
        (Path(row["file"]).name, row["kind"]) for row in result["analysis_errors"]
    ) == [("app.js", "file_too_large"), ("deploy", "file_too_large")]


def test_all_oversized_sources_keep_coverage_errors(tmp_path):
    source = tmp_path / "oversized.py"
    source.write_text("#" * 129, encoding="utf-8")

    result = json.loads(analyzer.analyze(str(tmp_path), max_file_bytes=128))

    assert result["analysis_summary"]["total_files"] == 1
    assert result["analysis_summary"]["analysis_error_count"] == 1
    assert [row["kind"] for row in result["analysis_errors"]] == ["file_too_large"]


def test_go_module_pass_never_admits_an_oversized_sibling(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module example.test/mod\n", encoding="utf-8")
    first = tmp_path / "first.go"
    first.write_text("package module\n", encoding="utf-8")
    second = tmp_path / "second.go"
    second.write_text("package module\n", encoding="utf-8")
    huge = tmp_path / "huge.go"
    huge.write_text("// " + " " * 129, encoding="utf-8")
    admitted = []

    def engine(module_root, *, source_files=None):
        assert module_root == tmp_path
        admitted.append(source_files)
        return {"findings": [], "symbols": None}

    monkeypatch.setattr(go, "run_go_engine_for_module", engine)
    monkeypatch.setattr(
        analyzer, "_go_engine_analysis_report",
        lambda files: {"status": "available", "file_count": len(files)},
    )
    try:
        result = json.loads(
            analyzer.analyze(str(first), max_file_bytes=128, file_timeout=0)
        )
    finally:
        go.clear_go_cache()
    assert admitted == [(str(first), str(second))]
    assert [(row["file"], row["kind"]) for row in result["analysis_errors"]] == [
        (str(huge), "file_too_large")
    ]
    assert result["analysis_summary"]["total_files"] == 2


def test_standalone_go_scan_measures_siblings_again(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module example.test/mod\n", encoding="utf-8")
    first = tmp_path / "a.go"
    first.write_text("package mod\n", encoding="utf-8")
    sibling = tmp_path / "b.go"
    sibling.write_text("package mod\n// " + "x" * 120 + "\n", encoding="utf-8")

    def engine(module_root, *, source_files=None):
        files = source_files
        if files is None:
            files = sorted(str(path) for path in Path(module_root).glob("*.go"))
        return {
            "findings": [
                {"rule_id": "SKY-D211", "file": file, "line": 1, "message": "probe"}
                for file in files
            ],
            "symbols": None,
        }

    monkeypatch.setattr(go, "run_go_engine_for_module", engine)
    try:
        analyzer.proc_file(first, "a", max_file_bytes=128)
        sibling.write_text("package mod\n", encoding="utf-8")
        out = analyzer.proc_file(sibling, "b", max_file_bytes=128)
    finally:
        go.clear_go_cache()

    assert [finding["rule_id"] for finding in out[7]] == ["SKY-D211"]


@pytest.mark.skipif(os.name == "nt", reason="builds 1,000-character paths")
def test_go_module_too_large_to_list_keeps_engine_results(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module example.test/mod\n", encoding="utf-8")
    first = tmp_path / "first.go"
    first.write_text("package mod\n", encoding="utf-8")
    (tmp_path / "huge.go").write_text("// " + " " * 129, encoding="utf-8")
    deep = tmp_path.joinpath(*(letter * 200 for letter in "defg"))
    deep.mkdir(parents=True)
    stem = "h" * (1000 - len(str(deep)) - 9)
    for index in range((4 << 20) // 1000 + 100):
        (deep / f"{stem}{index:05}.go").write_text("package mod\n", encoding="utf-8")
    engine_runs = []
    run = subprocess.run

    def engine(argv, **options):
        if argv[0] != "skylos-go":
            return run(argv, **options)
        engine_runs.append(argv)
        finding = {"rule_id": "SKY-D211", "file": str(first.resolve()), "line": 1}
        output = {"engine": ENGINE_ID, "version": "test", "findings": [finding]}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(output), stderr="")

    monkeypatch.setattr(go_runner, "resolve_go_engine_bin", lambda: "skylos-go")
    monkeypatch.setattr(go_runner.subprocess, "run", engine)
    try:
        out = analyzer.proc_file(first, "first", max_file_bytes=128)
        failures = go.get_go_engine_failures()
        size_errors = go.get_go_source_size_errors()
    finally:
        go.clear_go_cache()

    assert failures == []
    assert [finding["rule_id"] for finding in out[7]] == ["SKY-D211"]
    assert [Path(error["file"]).name for error in size_errors] == ["huge.go"]
    assert len(engine_runs) == 1 and "--source-files" not in engine_runs[0]
