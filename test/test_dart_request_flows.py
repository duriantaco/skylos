"""Requests that a Dart server receives, followed to processes, URLs and files.

Each case in ``fixtures/dart_flows`` is one file. ``//~ RULE`` marks every line
that has to be reported; every other line has to stay quiet.
"""

import re
from pathlib import Path

import pytest

from skylos.visitors.languages.dart import scan_dart_file

pytest.importorskip(
    "tree_sitter_dart_orchard", reason='needs the optional "skylos[dart]" extra'
)

_FIXTURES = Path(__file__).parent / "fixtures" / "dart_flows"
_MARK = re.compile(r"//~ (SKY-D\d+)")


def _cases():
    for path in sorted(_FIXTURES.glob("*.txt")):
        for section in re.split(r"^=== ", path.read_text(encoding="utf-8"), flags=re.M):
            name, _, source = section.partition("\n")
            if name:
                yield pytest.param(source, id=f"{path.stem}: {name}")


@pytest.mark.parametrize("source", list(_cases()))
def test_only_the_marked_lines_are_reported(tmp_path, source):
    expected = {
        (number, rule)
        for number, line in enumerate(source.splitlines(), 1)
        for rule in _MARK.findall(line)
    }
    target = tmp_path / "server.dart"
    target.write_text(source, encoding="utf-8")

    findings = scan_dart_file(str(target))[7]

    assert {(row["line"], row["rule_id"]) for row in findings} == expected
