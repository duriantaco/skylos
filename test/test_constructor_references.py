"""Check receiver identity against the parser that Skylos uses for CI conditions."""

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze


@pytest.mark.parametrize("replaced", [False, True])
def test_immediate_call_tracks_the_actual_parser_method(tmp_path, replaced):
    package = Path(__file__).resolve().parents[1] / "skylos"
    source = package / "rules/config/cicd/ai_agent_expressions.py"
    text = source.read_text(encoding="utf-8")
    if replaced:
        # Instance lookup now selects the existing expression parser directly.
        assignment = "        self.pos = 0\n"
        assert text.count(assignment) == 1
        text = text.replace(assignment, assignment + "        self.parse = self._or\n")
    (tmp_path / "expressions.py").write_text(text, encoding="utf-8")

    report = json.loads(
        analyze(str(tmp_path), grep_verify=False, exclude_folders=["build-artifacts"])
    )
    assert not report.get("analysis_errors")
    definitions = report["definitions"]
    caller = "expressions.parse_condition"
    method = "expressions._Parser.parse"
    assert (method in definitions[caller]["calls"]) == (not replaced)
    assert (caller in definitions[method]["called_by"]) == (not replaced)
