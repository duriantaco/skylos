"""Regression tests for coverage report validation and source paths."""

from pathlib import Path

import pytest

from skylos.coverage import parse_coverage_reports, parsers


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_standard_jacoco_declaration_is_accepted_without_loading_dtd(
    tmp_path, encoding
):
    (tmp_path / "Sample.java").touch()
    (tmp_path / "report.dtd").write_text("unused local file", encoding="utf-8")
    report = tmp_path / "jacoco.xml"
    report.write_text(
        f'<?xml version="1.0" encoding="{encoding.removesuffix("-sig")}" standalone="yes"?>'
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">'
        '<report name="sample"><package name=""><sourcefile name="Sample.java">'
        '<line nr="1" mi="3" ci="0" mb="0" cb="0"/>'
        "</sourcefile></package></report>",
        encoding=encoding,
    )

    parsed = parse_coverage_reports([report], tmp_path)

    assert parsed.errors == []
    assert parsed.formats == ["jacoco"]
    assert parsed.files["Sample.java"].lines == {1: 0}


@pytest.mark.parametrize(
    "doctype",
    [
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "other.dtd">',
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" []>',
        '<!DOCTYPE coverage SYSTEM "coverage.dtd">',
    ],
)
def test_other_doctypes_are_rejected(tmp_path, doctype):
    report = tmp_path / "coverage.xml"
    report.write_text(
        f'<?xml version="1.0"?>\n<!--{" " * 5000}-->\n{doctype}\n<report/>',
        encoding="utf-16",
    )

    parsed = parse_coverage_reports([report], tmp_path)

    assert len(parsed.errors) == 1
    assert "DOCTYPE" in parsed.errors[0]
    assert parsed.files == {}


@pytest.mark.parametrize(
    ("contents", "expected_error"),
    [
        ("SF:sample.py\nDA:1,1\nDA:2,invalid\nend_of_record\n", "LCOV hit count"),
        ("SF:sample.py\nDA:1,1\n", "missing end_of_record"),
        ("mode: set\nsample.py:1.1,2.1 2 invalid\n", "Go coverprofile record"),
        (
            (
                '<coverage><class filename="sample.py"><lines><line number="1" hits="invalid"/>'
                "</lines></class></coverage>"
            ),
            "Cobertura hit count",
        ),
        (
            (
                '<report><package name=""><sourcefile name="sample.py"><line nr="1" mi="0"/>'
                "</sourcefile></package></report>"
            ),
            "JaCoCo covered instruction count",
        ),
        (
            (
                '<CoverageSession><Files><File uid="1" fullPath="sample.py"/></Files>'
                '<Methods><Method><SequencePoints><SequencePoint sl="1" vc="invalid" fileid="1"/>'
                "</SequencePoints></Method></Methods></CoverageSession>"
            ),
            "OpenCover visit count",
        ),
    ],
)
def test_malformed_records_make_a_merge_incomplete(tmp_path, contents, expected_error):
    (tmp_path / "sample.py").touch()
    good = tmp_path / "good.info"
    good.write_text("SF:sample.py\nDA:1,0\nend_of_record\n", encoding="utf-8")
    malformed = tmp_path / "malformed"
    malformed.write_text(contents, encoding="utf-8")

    parsed = parse_coverage_reports([good, malformed], tmp_path)

    assert len(parsed.errors) == 1
    assert expected_error in parsed.errors[0]
    assert str(malformed) in parsed.errors[0]
    assert parsed.files["sample.py"].lines == {1: 0}


@pytest.mark.parametrize(
    "contents",
    [
        "mode: count\n",
        "<coverage/>",
        "SF:sample.py\nend_of_record\n",
    ],
)
def test_empty_reports_report_missing_line_evidence(tmp_path, contents):
    report = tmp_path / "no-lines"
    report.write_text(contents, encoding="utf-8")

    parsed = parse_coverage_reports([report], tmp_path)

    assert len(parsed.errors) == 1
    assert "No usable line coverage records" in parsed.errors[0]


def test_partial_mapping_reports_missing_paths(tmp_path):
    (tmp_path / "sample.py").touch()
    report = tmp_path / "coverage.info"
    report.write_text(
        "SF:sample.py\nDA:1,1\nend_of_record\n"
        "SF:/workspace/missing.py\nDA:1,0\nend_of_record\n",
        encoding="utf-8",
    )

    parsed = parse_coverage_reports([report], tmp_path)

    assert parsed.files["sample.py"].lines == {1: 1}
    assert parsed.unresolved_paths == ["/workspace/missing.py"]
    assert len(parsed.errors) == 1
    assert "Could not map coverage source paths" in parsed.errors[0]


def test_go_coverprofile_limits_total_expanded_line_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(parsers, "_MAX_GO_EXPANDED_LINES", 3)
    (tmp_path / "sample.go").touch()
    report = tmp_path / "coverage.out"
    report.write_text(
        "mode: atomic\nsample.go:1.1,2.1 2 1\nsample.go:3.1,4.1 2 0\n",
        encoding="utf-8",
    )

    parsed = parse_coverage_reports([report], tmp_path)

    assert "Too many line entries" in parsed.errors[0]
    assert parsed.files == {}


@pytest.mark.parametrize(
    "source_root",
    ["/home/runner/work/project/services/b", r"C:\workspace\project\services\b"],
)
def test_cobertura_ci_source_root_disambiguates_basenames(tmp_path, source_root):
    for service in ("a", "b"):
        folder = tmp_path / "services" / service
        folder.mkdir(parents=True)
        (folder / "shared.py").touch()
    report = tmp_path / "coverage.xml"
    report.write_text(
        f"<coverage><sources><source>{source_root}</source></sources>"
        '<class filename="shared.py"><lines><line number="5" hits="0"/>'
        "</lines></class></coverage>",
        encoding="utf-8",
    )

    parsed = parse_coverage_reports([report], tmp_path)

    assert parsed.errors == []
    assert parsed.files["services/b/shared.py"].lines == {5: 0}
    assert "services/a/shared.py" not in parsed.files


def test_relative_subproject_reports_use_repo_relative_source_keys(tmp_path: Path):
    service = tmp_path / "service"
    service.mkdir()
    (tmp_path / "app.py").touch()
    (service / "app.py").touch()
    (service / "worker.go").touch()
    (service / "go.mod").write_text("module example.org/service\n", encoding="utf-8")
    (service / "coverage.info").write_text(
        "SF:app.py\nDA:1,0\nend_of_record\nSF:service/app.py\nDA:1,1\nend_of_record\n",
        encoding="utf-8",
    )
    (service / "coverage.out").write_text(
        "mode: count\nexample.org/service/worker.go:1.1,1.2 1 1\n",
        encoding="utf-8",
    )

    parsed = parse_coverage_reports(
        ["coverage.info", "coverage.out"], tmp_path, report_root=service
    )

    assert parsed.errors == []
    assert parsed.files["service/app.py"].lines == {1: 1}
    assert parsed.files["service/worker.go"].lines == {1: 1}
    assert "app.py" not in parsed.files
