"""A helper is only dead when Skylos also calls all of its callers dead."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture

_SOURCE = """
class {name}:
    def flags(self):
        return self._helper()

    def _helper(self):
        return 1

    def _forgotten(self):
        return 2


print({owner}())
"""


def _reported(root, name: str) -> set[str]:
    source = _SOURCE.format(name=name, owner=name.partition("(")[0])
    write_fixture(root, "job.py", source.lstrip("\n"))
    result = json.loads(analyze(str(root), conf=60, grep_cache=False))
    return {item["simple_name"] for item in result["unused_functions"]}


@pytest.mark.parametrize("name", ["BuildSettings", "BuildSettings(object)"])
def test_helper_of_a_withheld_method_is_not_reported(tmp_path, name):
    assert _reported(tmp_path, name) == {"_forgotten"}


def test_helper_returns_when_only_an_unparsed_file_uses_the_class(tmp_path):
    source = _SOURCE.format(name="BuildSettings", owner="str")
    write_fixture(tmp_path, "main.py", "from job import BuildSettings\nprint 1\n")
    write_fixture(tmp_path, "job.py", source.lstrip("\n"))
    result = json.loads(analyze(str(tmp_path), conf=60, grep_cache=False))
    reported = {item["simple_name"] for item in result["unused_functions"]}
    assert reported == {"_forgotten"}


@pytest.mark.parametrize("name", ["Build", "Build(object)"])
def test_helper_of_a_reported_method_is_reported(tmp_path, name):
    assert _reported(tmp_path, name) == {"flags", "_helper", "_forgotten"}
