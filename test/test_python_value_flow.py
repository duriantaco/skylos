"""Request data that reaches a call through a choice, a copy or a loop, and the
checks that do or do not stop it. ``benchmarks/shape_matrix`` covers each shape
against each rule; these are the cases where a near-copy has the other answer."""

import textwrap

import pytest

from skylos.benchmarks.security import _scan_case

HEADER = """
import os
import sys

import requests
from flask import Flask, abort, redirect, request
from markupsafe import Markup

app = Flask(__name__)
ALLOWED = {"a", "b"}
CHOICES = ["a", "b"]
"""


def reported(tmp_path, body, files=None):
    folder = tmp_path / "app"
    folder.mkdir()
    source = textwrap.dedent(HEADER) + "\n" + textwrap.dedent(body)
    (folder / "web.py").write_text(source, encoding="utf-8")
    for name, text in (files or {}).items():
        (folder / name).write_text(textwrap.dedent(text), encoding="utf-8")
    report = _scan_case(folder)
    assert not report.get("analysis_errors")
    return {
        item["rule_id"]
        for item in report.get("danger", [])
        if (item.get("review_item") or {}).get("blocking") is not False
    }


def view(lines, call="open(x).read()"):
    body = textwrap.indent(textwrap.dedent(lines).strip(), "    ")
    return f'\n@app.get("/v")\ndef view():\n{body}\n    return {call}\n'


SAFE = {
    "copied after the check": """
        v = request.args["v"]
        if v not in ALLOWED:
            abort(400)
        x = v
    """,
    "logged after the check": """
        x = request.args["v"]
        if x not in ALLOWED:
            abort(400)
        app.logger.info(x)
    """,
    "copied in one branch": """
        v = request.args["v"]
        if v in ALLOWED:
            x = v
        else:
            x = "a"
    """,
    "checked by an aliased abort": """
        from werkzeug.exceptions import abort as stop
        x = request.args["v"]
        if x not in ALLOWED:
            stop(400)
    """,
    "picked from a filtered list": """
        wanted = request.args["v"]
        x = [choice for choice in CHOICES if choice == wanted][0]
    """,
    "default is also allowed": """
        x = request.args.get("v") or "a"
        if x not in ALLOWED:
            raise ValueError(x)
    """,
}

UNSAFE = {
    "abort is another function": """
        abort = print
        x = request.args["v"]
        if x not in ALLOWED:
            abort(400)
    """,
    "check is on the old value": """
        x = request.args["v"]
        if x not in ALLOWED:
            abort(400)
        x = request.args["w"] or x
    """,
    "allowlist takes the input first": """
        allowed = ["a"]
        x = request.args["v"]
        allowed.append(x)
        if x not in allowed:
            abort(400)
    """,
    "allowlist changed through another name": """
        allowed = ["a"]
        alias = allowed
        x = request.args["v"]
        alias.append(x)
        if x not in allowed:
            abort(400)
    """,
    "filtered list gets the input added": """
        names = [choice for choice in CHOICES if choice != "a"]
        names.append(request.args["v"])
        x = names[-1]
    """,
    "next falls back to the input": """
        v = request.args["v"]
        x = next((choice for choice in CHOICES if choice == v), v)
    """,
    "filter keeps unlisted values": """
        x = [v for v in request.args.getlist("v") if v not in ALLOWED][0]
    """,
    "check in a function that is never called": """
        x = request.args["v"]
        def check():
            if x not in ALLOWED:
                abort(400)
    """,
}


@pytest.mark.parametrize("label", SAFE)
@pytest.mark.parametrize(
    ("call", "rule"),
    [
        ("open(x).read()", "SKY-D215"),
        ("requests.get(x).text", "SKY-D216"),
        ("str(os.system('ls ' + x))", "SKY-D212"),
        ("redirect(x)", "SKY-D230"),
    ],
)
def test_a_checked_value_stays_checked(tmp_path, label, call, rule):
    assert rule not in reported(tmp_path, view(SAFE[label], call))


@pytest.mark.parametrize("label", UNSAFE)
@pytest.mark.parametrize(
    ("call", "rule"),
    [
        ("open(x).read()", "SKY-D215"),
        ("requests.get(x).text", "SKY-D216"),
        ("str(os.system('ls ' + x))", "SKY-D212"),
    ],
)
def test_a_lookalike_check_does_not_hide_input(tmp_path, label, call, rule):
    assert rule in reported(tmp_path, view(UNSAFE[label], call))


def test_a_project_function_named_abort_may_return(tmp_path):
    body = view(
        """
        x = request.args["v"]
        if x not in ALLOWED:
            abort(400)
        """
    )
    quiet = "\ndef abort(code):\n    print(code)\n"
    raising = "\ndef abort(code):\n    raise ValueError(code)\n"
    assert "SKY-D215" in reported(tmp_path, quiet + body)
    (tmp_path / "second").mkdir()
    assert "SKY-D215" not in reported(tmp_path / "second", raising + body)


def test_input_used_to_look_something_up_is_not_the_result(tmp_path):
    body = view(
        """
        record = load_record(request.args["v"])
        x = record.path or "default"
        """
    )
    assert "SKY-D215" not in reported(
        tmp_path, "from store import load_record\n" + body
    )


def test_a_helper_parameter_alone_is_not_request_data(tmp_path):
    body = """
        def figure(label, scale=1):
            size = "" if scale == 1 else ' data-scale="%s"' % scale
            return "<b%s>figure</b>" % size


        def read(path=None):
            path = path or "settings.json"
            return open(path).read()
    """
    assert reported(tmp_path, body) == set()


@pytest.mark.parametrize(
    "lines",
    [
        'name = request.args.get("n") or "guest"',
        'name = request.args.get("n")\nif not name:\n    name = "guest"',
        'name = request.args["n"] if "n" in request.args else "guest"',
    ],
)
def test_html_built_from_a_defaulted_field(tmp_path, lines):
    assert "SKY-D228" in reported(tmp_path, view(lines, '"<b>%s</b>" % name'))
    (tmp_path / "second").mkdir()
    checked = lines + "\nif name not in ALLOWED:\n    abort(400)"
    assert "SKY-D228" not in reported(
        tmp_path / "second", view(checked, '"<b>%s</b>" % name')
    )


def test_a_parsed_uuid_is_safe_text_but_what_is_added_to_it_is_not(tmp_path):
    call = 'str(os.system(f"ls {x}"))'
    body = 'import uuid\nx = uuid.UUID(request.args["v"])'
    assert "SKY-D212" not in reported(tmp_path, view(body, call))
    (tmp_path / "second").mkdir()
    longer = 'import uuid\nx = uuid.UUID(request.args["v"]).hex + request.args["w"]'
    assert "SKY-D212" in reported(tmp_path / "second", view(longer, call))
