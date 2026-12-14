"""Ruby request data through helpers, objects, models and other files.

Each case in ``fixtures/ruby_flows`` is a small project. ``#~ RULE`` marks every
line that has to be reported; every other line has to stay quiet.
"""

import json
import re
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.ruby import scan_ruby_file

_FIXTURES = Path(__file__).parent / "fixtures" / "ruby_flows"
_MARK = re.compile(r"#~ (SKY-D\d+)")
_RULES = frozenset(
    """SKY-D204 SKY-D206 SKY-D211 SKY-D212 SKY-D216 SKY-D226 SKY-D230
    SKY-D357""".split()
)


def _cases():
    for path in sorted(_FIXTURES.glob("*.txt")):
        for section in re.split(r"^=== ", path.read_text(encoding="utf-8"), flags=re.M):
            name, _, files = section.partition("\n")
            if name:
                yield pytest.param(files, id=f"{path.stem}: {name}")


_CASES = list(_cases())


def _write(folder, text):
    expected = set()
    for part in re.split(r"^--- ", text, flags=re.M)[1:]:
        name, _, source = part.partition("\n")
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
        for number, line in enumerate(source.splitlines(), 1):
            expected |= {(name, number, rule) for rule in _MARK.findall(line)}
    return expected


def _found(folder, findings):
    return {
        (Path(row["file"]).relative_to(folder).as_posix(), row["line"], row["rule_id"])
        for row in findings
        if row["rule_id"] in _RULES
    }


@pytest.mark.parametrize("files", _CASES)
def test_request_data_is_followed_through_the_project(tmp_path, files):
    folder = tmp_path.resolve()
    expected = _write(folder, files)

    report = json.loads(analyze(str(folder), enable_danger=True, conf=0))

    assert not report["analysis_errors"]
    rows = [
        {**row, "file": str(folder / row["file"])} for row in report.get("danger", [])
    ]
    assert _found(folder, rows) == expected


@pytest.mark.parametrize("files", _CASES)
def test_one_file_alone_never_reports_more_than_the_project(tmp_path, files):
    folder = tmp_path.resolve()
    expected = _write(folder, files)

    for path in folder.rglob("*.rb"):
        rows = [{**row, "file": str(path)} for row in scan_ruby_file(str(path))[7]]
        assert _found(folder, rows) <= expected


def test_yaml_of_an_argument_that_nobody_passes_is_a_review(tmp_path):
    source = "require 'yaml'\ndef read(text)\n  YAML.unsafe_load(text)\nend\n"
    (tmp_path / "a.rb").write_text(source, encoding="utf-8")

    report = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))

    assert [(row["rule_id"], row["severity"]) for row in report["danger"]] == [
        ("SKY-D206", "MEDIUM")
    ]


def test_suppressed_line_stays_suppressed_once(tmp_path):
    source = (
        "class CController < ActionController::Base\n  def a\n"
        '    system("ping #{params[:h]}") # skylos: ignore[SKY-D212] lab tool\n'
        "  end\nend\n"
    )
    (tmp_path / "c_controller.rb").write_text(source, encoding="utf-8")

    report = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))

    assert not report.get("danger")
    rows = [row for row in report["suppressed"] if row.get("rule_id") == "SKY-D212"]
    assert len(rows) == 1
