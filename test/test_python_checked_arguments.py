"""A check counts the same before a helper call as before the sink itself."""

import json

import pytest

from skylos.analyzer import analyze

HEADER = """from flask import Flask, request, abort
from urllib.parse import urlparse
import os, re, requests, shutil, sqlite3
app = Flask(__name__)
HOSTS = {"a.com", "b.com"}
NAMES = ("a.txt", "b.txt")
ROOT = "/srv/d"
"""
HELPERS = {
    "wipe": ("SKY-D215", "def wipe(p):\n    shutil.rmtree(p)\n"),
    "fetch": ("SKY-D216", "def fetch(u):\n    return requests.get(u).text\n"),
    "sql": (
        "SKY-D211",
        "def sql(x):\n    cur = sqlite3.connect('a').cursor()\n"
        "    cur.execute('SELECT * FROM t ORDER BY ' + x)\n",
    ),
}
READ = 'v = request.args["v"]'
REAL = 'v = os.path.realpath(os.path.join(ROOT, request.args["v"]))'
CHECKED = [
    ("wipe", READ, "v not in NAMES", "v"),
    ("wipe", READ, 'v != "a.txt"', "v"),
    ("wipe", REAL, "not v.startswith(ROOT + os.sep)", "v"),
    ("wipe", READ, "not v", "os.path.join(ROOT, os.path.basename(v))"),
    ("sql", READ, "v not in NAMES", "v"),
    ("sql", READ, 'not re.fullmatch(r"[a-z]+", v)', "v"),
    ("fetch", READ, "urlparse(v).hostname not in HOSTS", "v"),
    ("fetch", READ, 'urlparse(v).hostname != "a.com"', "v"),
    ("fetch", READ, 'not v.startswith("https://a.com/")', "v"),
    ("fetch", READ, "not v", '"https://a.com/" + v'),
]
UNCHECKED = [
    ("wipe", READ, "not v", "v"),
    ("wipe", READ, "v in NAMES", "v"),
    ("wipe", READ, "v not in NAMES and not app.debug", "v"),
    ("wipe", READ, "v not in NAMES", 'request.args["w"]'),
    ("wipe", REAL, 'not v.startswith("/srv/d")', "v"),
    (
        "wipe",
        REAL,
        "not v.startswith(ROOT + os.sep)",
        'os.path.join(v, request.args["w"])',
    ),
    ("wipe", READ, "urlparse(v).hostname not in HOSTS", "v"),
    ("sql", READ, 'not re.match(r"[a-z]+", v)', "v"),
    ("fetch", READ, 'urlparse(v).hostname == "a.com"', "v"),
    ("fetch", READ, 'urlparse(v).hostname != request.args["h"]', "v"),
    ("fetch", READ, "urlparse(v).hostname not in HOSTS", 'v + request.args["w"]'),
    ("fetch", READ, 'not v.startswith("https://a.com")', "v"),
]


def rules(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))
    return {finding["rule_id"] for finding in result.get("danger", [])}


def caller_files(helper, read, test, argument, layout):
    body = f"    {read}\n    if {test}:\n        abort(400)\n"
    source = HELPERS[helper][1]
    if layout == "inside the helper":
        inner = body.replace('request.args["v"]', "raw", 1)
        low = f"def low(raw):\n{inner}    return {helper}({argument})\n"
        route = '@app.route("/")\ndef h():\n    return low(request.args["v"])\n'
        return {"app.py": HEADER + source + low + route}
    route = f'@app.route("/")\ndef h():\n{body}    return {helper}({argument})\n'
    if layout == "other file":
        library = "import requests, shutil, sqlite3\n" + source
        return {
            "lib.py": library,
            "app.py": HEADER + f"from lib import {helper}\n" + route,
        }
    return {"app.py": HEADER + source + route}


LAYOUTS = ("same file", "other file", "inside the helper")


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("helper,read,test,argument", CHECKED)
def test_checked_value_is_quiet(tmp_path, helper, read, test, argument, layout):
    files = caller_files(helper, read, test, argument, layout)
    assert HELPERS[helper][0] not in rules(tmp_path, files)


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("helper,read,test,argument", UNCHECKED)
def test_unchecked_value_is_reported(tmp_path, helper, read, test, argument, layout):
    files = caller_files(helper, read, test, argument, layout)
    assert HELPERS[helper][0] in rules(tmp_path, files)


SERVICE = (
    "import requests\n"
    "class Service:\n    def fetch(self, u):\n        return requests.get(u).text\n"
)
OTHER = "class Other:\n    def fetch(self, u):\n        return u\n"
FLASK = "from flask import Flask, request\napp = Flask(__name__)\n"
FASTAPI = "from fastapi import FastAPI, Depends\napp = FastAPI()\n"
ROUTE = '@app.route("/")\ndef h():\n    return s.fetch(request.args["u"])\n'
OBJECTS = {
    "module object": (FLASK, "s = Service()\n" + ROUTE),
    "dependency": (
        FASTAPI,
        '@app.get("/")\ndef h(u: str, s: Service = Depends()):\n    return s.fetch(u)\n',
    ),
    "attribute": (
        FLASK,
        "class View:\n    def __init__(self):\n        self.s = Service()\n"
        '    @app.route("/")\n    def h(self):\n'
        '        return self.s.fetch(request.args["u"])\n',
    ),
    "own base class": (
        FLASK,
        'class View(Service):\n    @app.route("/")\n    def h(self):\n'
        '        return self.fetch(request.args["u"])\n',
    ),
}


@pytest.mark.parametrize("header,code", OBJECTS.values(), ids=OBJECTS)
@pytest.mark.parametrize("split", [False, True])
def test_service_object_is_followed(tmp_path, header, code, split):
    files = {"app.py": header + SERVICE + code}
    if split:
        files = {
            "lib.py": SERVICE,
            "app.py": header + "from lib import Service\n" + code,
        }
    assert "SKY-D216" in rules(tmp_path, files)


@pytest.mark.parametrize(
    "binding", ["s = Other()\n", "s = Service()\ns = Other()\n", "s = make()\n"]
)
def test_unproven_service_object_is_quiet(tmp_path, binding):
    make = "def make():\n    return object()\n"
    files = {"app.py": FLASK + SERVICE + OTHER + make + binding + ROUTE}
    assert "SKY-D216" not in rules(tmp_path, files)
