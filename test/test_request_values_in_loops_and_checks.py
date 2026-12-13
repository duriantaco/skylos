"""Request values that loops, checks and defaults change on the way."""

import json
import logging

import pytest

from skylos.analyzer import analyze

HEAD = """import os, re, sqlite3, string
import bleach
from html import escape
from flask import Flask, request, abort, render_template, render_template_string
from markupsafe import Markup
app = Flask(__name__)
BASE = "/srv/data"
LANGS = ["en", "de"]
SAFE_CHARS = set(string.ascii_letters + string.digits + "-_")

@app.route("/x")
def view(cur: sqlite3.Cursor):
"""

RULES = {
    "SKY-D211",
    "SKY-D212",
    "SKY-D215",
    "SKY-D216",
    "SKY-D226",
    "SKY-D228",
    "SKY-D230",
    "SKY-D349",
}

UNSAFE = {
    'loop_cmd': (
        "for h in ('host','target'):\n"
        '    h = request.args.get(h)\n'
        "os.system('ping ' + h)\n"
    ),
    'loop_sql': (
        "for h in ('host','target'):\n"
        '    h = request.args.get(h)\n'
        "cur.execute('select ' + h)\n"
    ),
    'loop_aug': (
        "for h in ('a','b'):\n"
        "    h += request.args['x']\n"
        "os.system('ls ' + h)\n"
    ),
    'loop_enum': (
        "for n, v in enumerate(request.args.getlist('z')):\n"
        '    n = v\n'
        "os.system('ls ' + n)\n"
    ),
    'loop_else': (
        "for h in ('a','b'):\n"
        '    h = request.args.get(h)\n'
        'else:\n'
        "    os.system('ls ' + h)\n"
    ),
    'loop_break': (
        "for h in ('a','b'):\n"
        '    h = request.args.get(h)\n'
        '    break\n'
        "os.system('ls ' + h)\n"
    ),
    'loop_html': (
        "for h in ('a','b'):\n"
        '    h = request.args.get(h)\n'
        'return Markup(h)\n'
    ),
    'falsy_other': (
        "n = request.args.get('n') or ''\n"
        'if not n:\n'
        "    n = 'x'\n"
        'return Markup(n)\n'
    ),
    'falsy_true': (
        "n = request.args.get('n')\n"
        'if n:\n'
        '    return Markup(n)\n'
        "return 'x'\n"
    ),
    'setdefault': (
        "pages = {'home': 'hi'}\n"
        "k = request.args['k']\n"
        "old = pages.setdefault(k, request.args['v'])\n"
        'return render_template_string(pages[k])\n'
    ),
    'aug_raw': (
        "b = ''\n"
        "for i in request.args.getlist('i'):\n"
        "    b += '<li>' + i + '</li>'\n"
        'return b\n'
    ),
    'aug_raw_then_tmpl': (
        "b = ''\n"
        "for i in request.args.getlist('i'):\n"
        '    b += i\n'
        "    b += render_template('r.html', i=i)\n"
        "return '<ul>' + b + '</ul>'\n"
    ),
    'charfilter_slash': (
        "n = ''.join(c for c in request.args['n'] if c.isalnum() or c in './')\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'charfilter_rebound': (
        "string = request\n"
        "n = ''.join(c for c in request.args['n'] if c in string.ascii_letters)\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'charfilter_cmd': (
        "n = ''.join(c for c in request.args['n'] if c.isalnum() or c in ';| ')\n"
        "os.system('ls ' + n)\n"
    ),
    'isalnum_some': (
        "n = request.args.get('n') or 'x'\n"
        'if not n[0].isalnum():\n'
        '    abort(400)\n'
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'isalnum_other': (
        "n = request.args.get('n') or 'x'\n"
        "m = request.args.get('m') or 'x'\n"
        'if not m.isalnum():\n'
        '    abort(400)\n'
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'or_plain': (
        "n = request.args.get('n') or 'x'\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'lang_header': (
        "n = request.headers.get('Accept-Language') or 'en'\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'inner_fill': (
        "parts = ['id']\n"
        'def add(value):\n'
        '    parts.append(value)\n'
        "add(request.args['p'])\n"
        'for part in parts:\n'
        "    cur.execute('select ' + part)\n"
    ),
}

SAFE = {
    'loop_const': (
        "for h in ('host','target'):\n"
        '    pass\n'
        "os.system('ping ' + h)\n"
    ),
    'loop_const_before': (
        "h = 'x'\n"
        "for h in ('host','target'):\n"
        '    print(h)\n'
        "os.system('ping ' + h)\n"
    ),
    'loop_in_body': (
        "for h in ('host','target'):\n"
        "    os.system('ping ' + h)\n"
    ),
    'loop_reset': (
        "for h in ('a','b'):\n"
        '    h = request.args.get(h)\n'
        "    h = 'c'\n"
        "os.system('ls ' + h)\n"
    ),
    'bleach_if': (
        "n = request.args.get('n') or ''\n"
        'if n:\n'
        '    n = bleach.clean(n)\n'
        'return Markup(n)\n'
    ),
    'bleach_if_plain': (
        "n = request.args.get('n', '')\n"
        'if n:\n'
        '    n = escape(n)\n'
        'return Markup(n)\n'
    ),
    'tmpl_loop': (
        "b = ''\n"
        "for i in request.args.getlist('i'):\n"
        "    b += render_template('r.html', i=i)\n"
        "return '<ul>' + b + '</ul>'\n"
    ),
    'escaped_loop': (
        "b = ''\n"
        "for i in request.args.getlist('i'):\n"
        "    b += f'<li>{escape(i)}</li>'\n"
        'return b\n'
    ),
    'charfilter': (
        "n = ''.join(c for c in request.args['n'] if c.isalnum() or c in '-_')\n"
        "return open(os.path.join(BASE, n + '.txt')).read()\n"
    ),
    'charfilter_list': (
        "n = ''.join([c for c in request.args['n'] if c in '-_' or c.isalnum()])\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'charfilter_class': (
        "n = ''.join(c for c in request.args['n'] if c in string.ascii_letters)\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'charfilter_named': (
        "n = ''.join(c for c in request.args['n'] if c in SAFE_CHARS)\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'charfilter_dot': (
        "n = ''.join(c for c in request.args['n'] if c.isalnum() or c in '._- ')\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'isalnum_or': (
        "n = request.args.get('n') or 'home'\n"
        'if not n.isalnum():\n'
        '    abort(400)\n'
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'isalnum_default': (
        "n = request.args.get('n', 'home')\n"
        'if not n.isalnum():\n'
        '    abort(400)\n'
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'regex_or': (
        "n = request.args.get('n') or 'x'\n"
        "if not re.fullmatch(r'[a-z0-9]+', n):\n"
        '    abort(400)\n'
        "return open('/srv/' + n).read()\n"
    ),
    'best_match_or': (
        "n = request.accept_languages.best_match(['en','de']) or 'en'\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'best_match_name': (
        'n = request.accept_languages.best_match(LANGS)\n'
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'best_match_config': (
        "n = request.accept_languages.best_match(app.config['LANGS'], default='en')\n"
        'return open(os.path.join(BASE, n)).read()\n'
    ),
    'inner_read': (
        "parts = ['id', 'name']\n"
        'def known(value):\n'
        '    return value in parts\n'
        'for part in parts:\n'
        "    cur.execute('select ' + part)\n"
    ),
}


def reported(folder, body):
    logging.getLogger("Skylos").setLevel(logging.WARNING)
    (folder / "pyproject.toml").write_text('[project]\nname = "x"\n')
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    (folder / "app.py").write_text(HEAD + lines)
    report = json.loads(analyze(str(folder), enable_danger=True, grep_verify=False))
    return {item["rule_id"] for item in report.get("danger", [])} & RULES


@pytest.mark.parametrize("name", UNSAFE)
def test_the_request_value_still_arrives(tmp_path, name):
    assert reported(tmp_path, UNSAFE[name])


@pytest.mark.parametrize("name", SAFE)
def test_the_value_was_made_safe(tmp_path, name):
    assert not reported(tmp_path, SAFE[name])
