import ast
import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.rules.danger._tito_bindings import python_guard_bindings

FLASK = "from flask import Flask, request\n\napp = Flask(__name__)\n"


def _scan(tmp_path, files):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_dead_code=False,
            enable_dependency_hallucinations=False,
        )
    )
    assert not result.get("analysis_errors")
    reported = {(row["rule_id"], row["line"]) for row in result.get("danger", [])}
    refuted = {
        (row["rule_id"], row["line"]): row.get("suppression_reason")
        for row in result.get("suppressed", [])
    }
    return reported, refuted


def _line(source, needle):
    return next(
        number for number, text in enumerate(source.splitlines(), 1) if needle in text
    )


GLOBAL_FLAG = (
    "import os\n" + FLASK + 'BASE = "/srv/files"\n'
    "DOWNLOADS_ENABLED = False\n"
    "{writer}"
    '@app.route("/download")\n'
    "def download():\n"
    "    if DOWNLOADS_ENABLED:\n"
    '        name = request.args.get("name")\n'
    "        return open(os.path.join(BASE, name)).read()\n"
    '    return "disabled"\n'
)
GLOBAL_WRITER = (
    "def init_app(config):\n"
    "    global DOWNLOADS_ENABLED\n"
    '    DOWNLOADS_ENABLED = bool(config.get("DOWNLOADS"))\n'
)


def test_module_flag_changed_through_global_keeps_the_guarded_sink(tmp_path):
    source = GLOBAL_FLAG.format(writer=GLOBAL_WRITER)
    reported, _ = _scan(tmp_path, {"app.py": source})
    assert ("SKY-D215", _line(source, "open(")) in reported


LOCAL_WRITER = (
    "def init_app(config):\n"
    '    DOWNLOADS_ENABLED = bool(config.get("DOWNLOADS"))\n'
    "    return DOWNLOADS_ENABLED\n"
)


def test_same_named_local_still_refutes_the_dead_branch(tmp_path):
    source = GLOBAL_FLAG.format(writer=LOCAL_WRITER)
    reported, refuted = _scan(tmp_path, {"app.py": source})
    sink = ("SKY-D215", _line(source, "open("))
    assert sink not in reported
    assert refuted[sink] == "path_refutation:contradictory_constant_branch"


@pytest.mark.parametrize(
    ("source", "finding"),
    [
        (
            "import sqlite3\n" + FLASK + "USE_RAW_SQL = False\n"
            "def enable_raw_sql():\n"
            "    global USE_RAW_SQL\n"
            "    USE_RAW_SQL = True\n"
            '@app.route("/user")\n'
            "def user():\n"
            '    db = sqlite3.connect("app.db")\n'
            '    uid = request.args.get("id")\n'
            "    if USE_RAW_SQL:\n"
            '        return str(db.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall())\n'
            '    return str(db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchall())\n',
            ("SKY-D211", "db.execute(f"),
        ),
        (
            "import subprocess\n" + FLASK + 'MODE = "safe"\n'
            "def configure(settings):\n"
            "    global MODE\n"
            '    MODE = settings["mode"]\n'
            '@app.route("/ping")\n'
            "def ping():\n"
            '    host = request.args.get("host")\n'
            '    if MODE == "legacy":\n'
            '        return subprocess.check_output("ping -c 1 " + host, shell=True)\n'
            '    return subprocess.check_output(["ping", "-c", "1", host])\n',
            ("SKY-D212", "shell=True"),
        ),
    ],
    ids=["sql-flag", "command-mode"],
)
def test_global_rebinding_is_not_a_constant_branch(tmp_path, source, finding):
    reported, _ = _scan(tmp_path, {"app.py": source})
    rule, needle = finding
    assert (rule, _line(source, needle)) in reported


def test_stable_module_scalars_exclude_names_declared_global(tmp_path):
    path = tmp_path / "settings.py"
    source = (
        'ROOT = "/srv"\n'
        'LABEL = "fixed"\n'
        "class Loader:\n"
        "    def load(self):\n"
        "        def apply(value):\n"
        "            global ROOT\n"
        "            ROOT = value\n"
        "        return apply\n"
    )
    path.write_text(source, encoding="utf-8")
    bindings = python_guard_bindings(ast.parse(source), Path(path))
    assert set(bindings.stable_module_bindings()) == {"LABEL"}
    assert bindings.stable_module_scalars() == {"LABEL": "fixed"}


MARKUP = "from markupsafe import Markup, escape\n" + FLASK
ESCAPED_SINKS = {
    "href": (
        MARKUP + '@app.route("/go")\n'
        "def go():\n"
        '    target = request.args.get("next", "/")\n'
        "    return Markup(f'<a href=\"{escape(target)}\">Continue</a>')\n"
    ),
    "html-escape-href": (
        "import html\n" + MARKUP + '@app.route("/go")\n'
        "def go():\n"
        '    target = request.args.get("next", "/")\n'
        "    return Markup('<a href=\"' + html.escape(target) + '\">Go</a>')\n"
    ),
    "unquoted-attribute": (
        MARKUP + '@app.route("/box")\n'
        "def box():\n"
        '    color = request.args.get("color", "red")\n'
        '    return Markup(f"<div class={escape(color)}>box</div>")\n'
    ),
    "script-block": (
        MARKUP + '@app.route("/page")\n'
        "def page():\n"
        '    count = request.args.get("count", "0")\n'
        '    return Markup(f"<script>var count = {escape(count)};</script>")\n'
    ),
    "django-href": (
        "import html\n"
        "from django.utils.safestring import mark_safe\n"
        "def go(request):\n"
        '    target = request.GET.get("next", "/")\n'
        "    return mark_safe(f'<a href=\"{html.escape(target)}\">Go</a>')\n"
    ),
    "helper-href": (
        MARKUP + "def _attr(value):\n"
        "    return escape(value)\n"
        '@app.route("/go")\n'
        "def go():\n"
        '    target = request.args.get("next", "/")\n'
        "    return Markup(f'<a href=\"{_attr(target)}\">Go</a>')\n"
    ),
}


@pytest.mark.parametrize("name", sorted(ESCAPED_SINKS))
def test_html_escaping_does_not_refute_an_unsafe_html_context(tmp_path, name):
    source = ESCAPED_SINKS[name]
    reported, _ = _scan(tmp_path, {"app.py": source})
    assert ("SKY-D226", len(source.splitlines())) in reported


@pytest.mark.parametrize(
    "hole",
    ["{escape(name)}", "{int(name)}"],
    ids=["escaped-text", "integer-text"],
)
def test_escaped_or_numeric_element_text_stays_quiet(tmp_path, hole):
    source = (
        MARKUP + '@app.route("/hello")\n'
        "def hello():\n"
        '    name = request.args.get("name", "")\n'
        f'    return Markup(f"<p>Hello {hole}</p>")\n'
    )
    reported, _ = _scan(tmp_path, {"app.py": source})
    assert not {row for row in reported if row[0] in {"SKY-D226", "SKY-D228"}}


def test_escaping_helper_is_not_a_proven_xss_clearing_summary(tmp_path):
    from skylos.rules.danger._tito_guards import TAINT_XSS
    from skylos.rules.danger.tito_summaries import scan_python_tito_sinks

    path = tmp_path / "helpers.py"
    path.write_text(
        "import html\n"
        "def attr(value):\n"
        "    return html.escape(value)\n"
        "def count(value):\n"
        "    return int(value)\n",
        encoding="utf-8",
    )
    _, index = scan_python_tito_sinks([path], tmp_path)
    summaries = {s.func.name: s for s in index.summaries.values()}
    assert summaries["attr"].ret_from_param[0] & TAINT_XSS
    assert not summaries["attr"].ret_proven_cleared & TAINT_XSS
    assert summaries["count"].ret_proven_cleared & TAINT_XSS


def _refutation(tmp_path, source, needle="open("):
    from skylos.rules.danger._path_refute_py import python_path_refutes
    from skylos.rules.danger._tito_guards import TAINT_PATH
    from skylos.rules.danger.tito_summaries import scan_python_tito_sinks

    path = tmp_path / "app.py"
    path.write_text(source, encoding="utf-8")
    _, index = scan_python_tito_sinks([path], tmp_path, complete_scope=True)
    return python_path_refutes(
        path, _line(source, needle), "SKY-D215", TAINT_PATH, index
    )


REPORT_HELPER = (
    FLASK + 'BASE = "/srv/reports"\n'
    "def _read_report(name):\n"
    '    with open(f"{{BASE}}/{{name}}") as fh:\n'
    "        return fh.read()\n"
    "def _report_for(name):\n"
    "{middle}"
    "    return _read_report(name)\n"
    '@app.route("/report")\n'
    "def report():\n"
    '    return _report_for("summary.txt")\n'
)
REBINDINGS = {
    "conditional-assign": (
        '    if request.args.get("custom"):\n'
        '        name = request.args.get("name")\n'
    ),
    "for-target": '    for name in request.args.getlist("name"):\n        break\n',
    "augmented": '    name += request.args.get("suffix", "")\n',
    "walrus": '    if (name := request.args.get("name")) is None:\n        return ""\n',
    "nested-nonlocal": (
        "    def pick():\n"
        "        nonlocal name\n"
        '        name = request.args.get("name")\n'
        "    pick()\n"
    ),
}


@pytest.mark.parametrize("shape", sorted(REBINDINGS))
def test_constant_caller_does_not_prove_a_rebound_middle_parameter(tmp_path, shape):
    source = REPORT_HELPER.format(middle=REBINDINGS[shape])
    assert _refutation(tmp_path, source) is None


def test_constant_caller_still_proves_an_untouched_middle_parameter(tmp_path):
    source = REPORT_HELPER.format(middle='    print(request.args.get("user"))\n')
    assert _refutation(tmp_path, source) == "param_selective_constant_helper_arg"


def test_middle_function_reassigning_the_parameter_keeps_the_path_finding(tmp_path):
    source = REPORT_HELPER.format(middle=REBINDINGS["conditional-assign"])
    reported, _ = _scan(tmp_path, {"app.py": source})
    assert ("SKY-D215", _line(source, "open(")) in reported
