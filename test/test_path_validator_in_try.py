"""A name-checking helper still proves its result when its body is in ``try``,
unless a handler can give the rejected name back."""

import ast

import pytest

from skylos.rules.danger.danger_fs.path_flow import scan

APP = """import os
import re
from fastapi import FastAPI, HTTPException
app = FastAPI()
NAME = re.compile(r"^[a-zA-Z0-9_-]{{1,50}}$")
def checked(name: str) -> str:
{body}
@app.delete("/accounts/{{name}}")
def delete(name: str):
    account = checked(name)
    os.remove(os.path.join("state", f"{{account}}.json"))
"""
CHECK = """    try:
        trimmed = name.strip()
        if not NAME.match(trimmed):
            raise ValueError("bad name")
        return trimmed
"""


def _traversal(tmp_path, body):
    path = tmp_path / "app.py"
    source = APP.format(body=body)
    path.write_text(source, encoding="utf-8")
    findings = []
    scan(ast.parse(source), path, findings)
    return [item for item in findings if item["rule_id"] == "SKY-D215"]


@pytest.mark.parametrize(
    "handler",
    [
        "    finally:\n        print(name)",
        "    except ValueError:\n        raise HTTPException(status_code=400)",
        "    except ValueError:\n        return 'unnamed'",
    ],
)
def test_the_checked_name_is_safe(tmp_path, handler):
    assert _traversal(tmp_path, CHECK + handler) == []


@pytest.mark.parametrize(
    "handler",
    [
        "    except ValueError:\n        return name",
        "    except ValueError:\n        return trimmed",
        "    finally:\n        return name",
        "    except ValueError:\n        pass\n    return name",
    ],
)
def test_a_name_a_handler_gives_back_is_reported(tmp_path, handler):
    assert _traversal(tmp_path, CHECK + handler)


def test_a_check_that_only_logs_in_try_is_reported(tmp_path):
    body = (
        "    try:\n        if not NAME.match(name):\n            print('bad')\n"
        "        return name\n    finally:\n        pass"
    )
    assert _traversal(tmp_path, body)
