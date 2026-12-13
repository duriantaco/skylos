"""D226/D228 for markup put together step by step, and typed request reads."""

import ast
import textwrap

import pytest

from skylos.rules.danger.danger import scan_file_with_tree

HEADER = """
import bleach, html, json, os, re, sqlite3
from flask import Flask, Response, abort, jsonify, request
from markupsafe import Markup, escape

app = Flask(__name__)
COLORS = ("red", "blue")
LABELS = {"a": "Alpha"}

@app.route("/")
def index():
    name = request.args.get("n")
    rows = request.args.getlist("r")
"""


def rules(body, header=HEADER):
    source = header + textwrap.indent(textwrap.dedent(body), "    ")
    found = []
    scan_file_with_tree(ast.parse(source), "app.py", found, source=source)
    return {finding["rule_id"] for finding in found}


LIST = "page = '<ul>'\nfor r in rows:\n    page += f'<li>{%s}</li>'\npage += '</ul>'\n"


@pytest.mark.parametrize(
    "body, rule",
    [
        ("page = f'<p>{name}</p>'\nreturn page", "SKY-D228"),
        ("page = '<p>' + name + '</p>'\nreturn page", "SKY-D228"),
        (LIST % "r" + "return page", "SKY-D228"),
        (LIST % "r" + "return Markup(page)", "SKY-D226"),
        (LIST % "r" + "return f'<div>{page}</div>'", "SKY-D228"),
        (
            "page = ''\nfor r in rows:\n    page = page + f'<li>{r}</li>'\n"
            "return f'<ul>{page}</ul>'",
            "SKY-D228",
        ),
        ("a, b = name, 1\nreturn f'<p>{a}</p>'", "SKY-D228"),
        (
            "page = ''\nfor i, r in enumerate(rows):\n    page += f'<li>{r}</li>'\n"
            "return f'<ul>{page}</ul>'",
            "SKY-D228",
        ),
    ],
)
def test_request_data_in_built_markup_is_reported(body, rule):
    assert rule in rules(body)


@pytest.mark.parametrize(
    "body",
    [
        LIST % "html.escape(r)" + "return page",
        LIST % "escape(r)" + "return f'<div>{page}</div>'",
        "page = f'<p>{html.escape(name)}</p>'\nreturn page",
        "name = html.escape(name)\npage = f'<p>{name}</p>'\nreturn page",
        "page = f'<p>{int(name)}</p>'\nreturn page",
        "n = request.args.get('n', 1, type=int)\npage = f'<p>{n}</p>'\nreturn page",
        "page = ''\nfor i, r in enumerate(rows):\n    page += f'<li>{i}</li>'\n"
        "return f'<ul>{page}</ul>'",
        "n = 0\nfor r in rows:\n    n += 1\npage = f'<p>{n}</p>'\nreturn page",
        "if name not in COLORS:\n    abort(400)\npage = f'<p>{name}</p>'\nreturn page",
        "label = LABELS.get(name, 'x')\npage = f'<p>{label}</p>'\nreturn page",
        "page = f'<p>{bleach.clean(name)}</p>'\nreturn page",
        "page = Markup('<p>{}</p>').format(name)\nreturn page",
        "page = f'<p>{name}</p>'\nreturn Response(page, mimetype='text/plain')",
        "page = f'<p>{name}</p>'\npage = 'ok'\nreturn page",
        "page = f'hello {name}'\nreturn page",
        "page = json.dumps({'n': name})\nreturn page",
    ],
)
def test_safe_built_markup_is_not_reported(body):
    assert not rules(body) & {"SKY-D226", "SKY-D228"}


def test_markup_built_from_plain_parameters_is_not_reported():
    header = "def render(name, rows):\n"
    assert not rules(LIST % "r" + "return page", header) & {"SKY-D226", "SKY-D228"}


@pytest.mark.parametrize(
    "read, reported",
    [
        ("request.args.get('n', 1, type=int)", False),
        ("request.form.get('n', type=float)", False),
        ("request.args.get('n', default=3, type=int)", False),
        ("request.args.get('n')", True),
        ("request.args.get('n', type=str)", True),
        ("request.args.get('n', type=clean)", True),
        ("request.args.get('n', request.args.get('m'), type=int)", True),
    ],
)
def test_a_request_value_read_as_a_number_cannot_carry_sql(read, reported):
    body = (
        f"n = {read}\nsqlite3.connect('x').execute(f'SELECT * FROM t LIMIT {{n}}')\n"
        "return 'ok'"
    )
    assert ("SKY-D211" in rules(body)) == reported
