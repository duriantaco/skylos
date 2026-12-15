"""A letters-and-digits test on a native string proves one filename component."""

import ast
import pytest

from skylos.rules.danger.danger_fs.path_flow import scan
from skylos.rules.danger.danger_fs.path_provenance import (
    resolve_helper_parameter_findings,
)


STORAGE = """def load(path):
    with open(path, 'r') as stream:
        return stream.read()
"""


def _scan(tmp_path, helper, *, annotation=": str"):
    source = (
        "from pathlib import Path\nfrom fastapi import FastAPI\n"
        "from storage import load\napp = FastAPI()\n"
        + helper
        + "@app.get('/files/{raw}')\ndef view(raw"
        + annotation
        + "):\n"
        + "    return load(Path('/srv/flights') / f'{checked(raw)}.json')\n"
    )
    (tmp_path / "pyproject.toml").write_text('[project]\nname="character-test"\n')
    findings = []
    for filename, text in [("app.py", source), ("storage.py", STORAGE)]:
        path = tmp_path / filename
        path.write_text(text)
        scan(ast.parse(text), path, findings)
    suppressed = []
    kept = resolve_helper_parameter_findings(
        findings, scan_path=tmp_path, project_root=tmp_path, suppressed=suppressed
    )
    traversal = [f for f in kept if f["rule_id"] == "SKY-D215"]
    read = [f for f in kept if f["rule_id"] == "SKY-D325"]
    return traversal, read, suppressed


@pytest.mark.parametrize(
    "helper",
    [
        "def checked(raw):\n    if raw.isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    token = raw.strip()\n"
        "    if token.replace('_', '').isalnum():\n        return token\n    return 'default'\n",
        "def checked(raw):\n    if raw.replace('-', '').replace('_', '').isalnum():\n"
        "        return raw\n    raise ValueError('invalid')\n",
        "def checked(raw):\n    if not raw.isidentifier():\n        raise ValueError('invalid')\n"
        "    return raw\n",
        "def checked(raw):\n    if not raw or not raw.isdigit():\n        raise ValueError('invalid')\n"
        "    return raw\n",
    ],
    ids=["positive-branch", "underscores-removed", "dashes-and-underscores", "rejects", "rejects-or"],
)
def test_letters_and_digits_test_is_a_traversal_guard(tmp_path, helper):
    traversal, read, suppressed = _scan(tmp_path, helper)
    assert traversal == []
    assert [
        f["metadata"]["path_provenance"]["status"]
        for f in suppressed
        if f["rule_id"] == "SKY-D215"
    ] == ["safe"]
    assert len(read) == 1
    assert read[0]["review_item"]["blocking"] is False
    assert read[0]["metadata"]["path_provenance"]["component_review"]["status"] == (
        "caller_selects_one_filename_component"
    )


@pytest.mark.parametrize(
    "helper",
    [
        "def checked(raw):\n    if raw.replace('.', '').isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if raw.replace('/', '').isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if raw.replace('_', '-').isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if raw.isalnum() or raw.startswith('x'):\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if not raw.isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if raw.isalnum():\n        raw = raw + '/..'\n        return raw\n"
        "    return 'default'\n",
        "def checked(raw):\n    if not raw.isalnum():\n        print('odd')\n    return raw\n",
        "def checked(raw):\n    if raw.isalnum():\n        raise ValueError('invalid')\n    return raw\n",
        "def checked(raw):\n    if raw.lower().isalnum():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    if raw.isascii():\n        return raw\n    return 'default'\n",
        "def checked(raw):\n    other = raw.strip()\n    if other.isalnum():\n        return raw\n"
        "    return 'default'\n",
    ],
    ids=[
        "dots-removed",
        "slashes-removed",
        "replaced-not-removed",
        "or-with-other-test",
        "inverted",
        "rebound-in-branch",
        "check-does-not-reject",
        "rejects-the-safe-ones",
        "tests-a-transform",
        "ascii-only",
        "checks-another-value",
    ],
)
def test_tests_that_prove_nothing_still_report(tmp_path, helper):
    traversal, _, _ = _scan(tmp_path, helper)
    assert [f["metadata"]["path_provenance"]["status"] for f in traversal] == ["untrusted"]


def test_character_test_needs_a_native_string(tmp_path):
    helper = "def checked(raw):\n    if raw.isalnum():\n        return raw\n    return 'default'\n"
    traversal, _, _ = _scan(tmp_path, helper, annotation="")
    assert [f["metadata"]["path_provenance"]["status"] for f in traversal] == ["untrusted"]


SERVER = """import os
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lists')

def write_text(path, text):
    with open(f'{path}.tmp', 'w', encoding='utf-8') as stream:
        stream.write(text)

def list_path(token):
    return os.path.join(ROOT, f'{checked(token)}.txt')

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        query = parse_qs(urlparse(self.path).query)
        write_text(list_path(query.get('token', ['main'])[0]), 'saved')
"""


def _scan_server(tmp_path, helper, prelude=""):
    text = prelude + helper + SERVER
    (tmp_path / "pyproject.toml").write_text('[project]\nname="lists"\n')
    path = tmp_path / "server.py"
    path.write_text(text)
    findings = []
    scan(ast.parse(text), path, findings)
    kept = resolve_helper_parameter_findings(
        findings, scan_path=tmp_path, project_root=tmp_path, suppressed=[]
    )
    return [f for f in kept if f["rule_id"] == "SKY-D215"]


CONVERTED = (
    "def checked(value):\n    token = str(value or 'main').strip()\n"
    "    if token.replace('_', '').isalnum():\n        return token\n    return 'main'\n"
)


@pytest.mark.parametrize(
    "prelude",
    [
        "",
        "class Label(str):\n    pass\n",
        "from enum import Enum\nclass Color(str, Enum):\n    RED = 'red'\n"
        "    def __str__(self):\n        return self.value\n",
        "class Shelf:\n    def strip(self):\n        return self\n",
    ],
    ids=["plain", "plain-str-subclass", "text-enum", "unrelated-method"],
)
def test_converted_value_checked_in_a_helper_behind_a_path_helper(tmp_path, prelude):
    assert _scan_server(tmp_path, CONVERTED, prelude) == []


@pytest.mark.parametrize(
    ("helper", "prelude"),
    [
        (
            "def checked(value):\n    token = str(value or 'main').strip()\n"
            "    if token.replace('_', '').isalnum():\n        return token\n"
            "    return str(value)\n",
            "",
        ),
        (
            "def checked(value, strict=False):\n    token = str(value or 'main').strip()\n"
            "    if strict and not token.isalnum():\n        return 'main'\n"
            "    return token\n",
            "",
        ),
        (
            "def checked(value):\n    token = str(value or 'main').strip()\n"
            "    if token.replace('_', '').isalnum():\n        token = str(value)\n"
            "        return token\n    return 'main'\n",
            "",
        ),
        (CONVERTED, "def str(value):\n    return value\n"),
        (
            CONVERTED,
            "class Loose(str):\n    def isalnum(self):\n        return True\n",
        ),
        (
            CONVERTED,
            "class Loose(str):\n    def strip(self, chars=None):\n        return self\n"
            "    isalnum = str.isprintable\n",
        ),
    ],
    ids=[
        "other-branch-returns-the-raw-value",
        "check-is-optional",
        "rebound-after-the-check",
        "str-is-a-project-function",
        "str-subclass-answers-the-test",
        "str-subclass-aliases-the-test",
    ],
)
def test_converted_value_that_is_not_always_checked_still_reports(
    tmp_path, helper, prelude
):
    assert [
        f["metadata"]["path_provenance"]["status"]
        for f in _scan_server(tmp_path, helper, prelude)
    ] == ["untrusted"]
