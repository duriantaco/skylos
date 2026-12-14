"""Which returned text a browser receives as HTML, by web framework."""

import json

import pytest

from skylos.analyzer import analyze

_FLASK = """from flask import Flask, Response, make_response, request
from markupsafe import escape
app = Flask(__name__)
@app.route("/")
def view():
    name = request.args.get("name", "")
"""
_FASTAPI = """from fastapi import APIRouter, FastAPI, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
app = FastAPI()
router = APIRouter()
"""
_DJANGO = """from django.http import HttpResponse
from django.utils.html import conditional_escape, escape
def view(request):
    name = request.GET.get("name")
"""


def _lines(tmp_path, source):
    (tmp_path / "views.py").write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))
    return [item["line"] for item in result.get("danger", []) if item["rule_id"] == "SKY-D228"]


def _view(head, body):
    return head + "".join(f"    {line}\n" for line in body.split("\n"))


@pytest.mark.parametrize(
    "body",
    [
        'return make_response(f"<b>{name}</b>")',
        'return make_response(f"<b>{name}</b>", 404)',
        'return make_response((f"<b>{name}</b>", 200))',
        'return make_response(f"<b>{name}</b>"), 200',
        'return f"<b>{name}</b>", 200',
        'return f"<b>{name}</b>", 200, {"X-Frame-Options": "DENY"}',
        'return Response(f"<b>{name}</b>", 200, None, "text/html")',
        'page = make_response("<b>" + name + "</b>")\nreturn page',
        'page = make_response("<b>" + name + "</b>")\npage.headers["X-A"] = "1"\nreturn page',
        'page = "<ul>"\nfor item in name.split(","):\n    page += f"<li>{item}</li>"\n'
        "return make_response(page, 200)",
        'from flask import make_response as respond\nreturn respond(f"<b>{name}</b>")',
    ],
)
def test_flask_sends_the_text_as_html(tmp_path, body):
    assert _lines(tmp_path, _view(_FLASK, body))


@pytest.mark.parametrize(
    "body",
    [
        'return make_response(f"<b>{escape(name)}</b>")',
        'return f"<b>{escape(name)}</b>", 200',
        'return f"<b>{name}</b>", 200, {"Content-Type": "text/plain"}',
        'return Response(f"<b>{name}</b>", mimetype="text/plain")',
        'return Response(f"<b>{name}</b>", 200, None, "application/json")',
        'page = make_response("<b>" + name + "</b>")\npage.mimetype = "text/plain"\nreturn page',
        'page = make_response("<b>" + name + "</b>")\n'
        'page.headers["Content-Type"] = "text/plain"\nreturn page',
        'page = make_response("<b>" + name + "</b>")\n'
        'page.headers.set("Content-Type", "text/plain")\nreturn page',
        'page = "<ul>"\nfor item in name.split(","):\n    page += f"<li>{escape(item)}</li>"\n'
        "return make_response(page, 200)",
    ],
)
def test_flask_text_that_is_escaped_or_not_html(tmp_path, body):
    assert _lines(tmp_path, _view(_FLASK, body)) == []


@pytest.mark.parametrize(
    "route, body",
    [
        ('@app.get("/")', 'return HTMLResponse(f"<b>{name}</b>")'),
        ('@app.get("/")', 'return HTMLResponse(content=f"<b>{name}</b>")'),
        ('@app.get("/")', 'page = f"<b>{name}</b>"\nreturn HTMLResponse(page)'),
        ('@app.get("/")', 'return Response(f"<b>{name}</b>", media_type="text/html")'),
        ('@app.get("/", response_class=HTMLResponse)', 'return f"<b>{name}</b>"'),
        ('@router.get("/", response_class=HTMLResponse)', 'return f"<b>{name}</b>"'),
    ],
)
def test_fastapi_html_response(tmp_path, route, body):
    source = _view(f"{_FASTAPI}{route}\nasync def view(name: str):\n", body)
    assert _lines(tmp_path, source)


@pytest.mark.parametrize(
    "route, body",
    [
        ('@app.get("/")', 'return f"<b>{name}</b>"'),
        ('@router.get("/")', 'return f"<b>{name}</b>"'),
        ('@app.get("/", response_class=PlainTextResponse)', 'return f"<b>{name}</b>"'),
        ('@app.get("/")', 'return Response(f"<b>{name}</b>")'),
        ('@app.get("/")', 'return Response(f"<b>{name}</b>", media_type="text/plain")'),
    ],
)
def test_fastapi_sends_other_text_as_json_or_plain_text(tmp_path, route, body):
    source = _view(f"{_FASTAPI}{route}\nasync def view(name: str):\n", body)
    assert _lines(tmp_path, source) == []


def test_fastapi_app_that_answers_with_html_by_default(tmp_path):
    head = _FASTAPI.replace("= FastAPI()", "= FastAPI(default_response_class=HTMLResponse)")
    route = '@app.get("/")\nasync def view(name: str):\n'
    assert _lines(tmp_path, _view(head + route, 'return f"<b>{name}</b>"'))


@pytest.mark.parametrize(
    "body, is_reported",
    [
        ('return HttpResponse(content=f"<b>{name}</b>")', True),
        ('return HttpResponse(f"<b>{escape(name)}</b>")', False),
        ('return HttpResponse(f"<b>{conditional_escape(name)}</b>")', False),
        ('return HttpResponse(f"<b>{name}</b>", "text/plain")', False),
        ('return HttpResponse(f"<script>var a = {escape(name)}</script>")', True),
        (
            "from xml.sax.saxutils import escape as text\n"
            'return HttpResponse(f"<b>{text(name)}</b>")',
            False,
        ),
        (
            "from xml.sax.saxutils import escape as text\n"
            "return HttpResponse(f'<b title=\"{text(name)}\">a</b>')",
            True,
        ),
    ],
)
def test_django_responses_and_escaping(tmp_path, body, is_reported):
    assert bool(_lines(tmp_path, _view(_DJANGO, body))) is is_reported


def test_a_function_that_is_only_named_escape(tmp_path):
    head = _DJANGO.replace(
        "from django.utils.html import conditional_escape, escape\n",
        "def escape(value):\n    return value\n",
    )
    assert _lines(tmp_path, _view(head, 'return HttpResponse(f"<b>{escape(name)}</b>")'))
