"""Common + adversarial edge-case tests for Python security and dead-code gap closures."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from textwrap import dedent

from skylos.analyzer import analyze


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text).lstrip(), encoding="utf-8")
    return path


def _scan(root: Path) -> dict:
    return json.loads(
        analyze(
            str(root),
            conf=40,
            enable_quality=True,
            enable_danger=True,
            enable_secrets=False,
        )
    )


def test_python_direct_template_ssti_and_safe_boundaries(tmp_path):
    _write(
        tmp_path,
        "views.py",
        """
        import os
        import string
        import jinja2
        from mako.template import Template as MakoTemplate
        from flask import Flask, request

        app = Flask(__name__)

        @app.route("/ssti")
        def bad():
            q = request.args.get("q")
            jinja2.Template(q).render()
            MakoTemplate(q).render()
            return "ok"

        @app.route("/safe")
        def safe():
            q = request.args.get("q")
            string.Template(q).safe_substitute(x="1")
            jinja2.Template("Hello {{ name }}").render(name=q)
            jinja2.Template(os.environ.get("TMPL", "hi")).render()
            return "ok"
        """,
    )
    rep = _scan(tmp_path)
    ssti = [d for d in rep.get("danger", []) if d["rule_id"] == "SKY-D349"]
    lines = sorted(d["line"] for d in ssti)
    assert lines == [12, 13], f"unexpected SKY-D349 findings: {ssti}"


def test_python_http_context_manager_ssrf_and_guards(tmp_path):
    _write(
        tmp_path,
        "clients.py",
        """
        from urllib.parse import urlparse
        import aiohttp
        import httpx
        import requests
        from fastapi import FastAPI

        ALLOWED = {"api.example.com"}
        api = FastAPI()

        @api.get("/fetch")
        async def bad(url: str):
            async with aiohttp.ClientSession() as s:
                await s.get(url)
            with httpx.Client() as c:
                c.post(url)
            with requests.Session() as sess:
                sess.get(url)

        @api.get("/safe")
        async def safe(item: str, url: str):
            async with aiohttp.ClientSession() as s:
                await s.get(f"https://api.example.com/items/{item}")
            if urlparse(url).hostname not in ALLOWED:
                raise ValueError("blocked")
            with httpx.Client() as c:
                c.get(url)
        """,
    )
    rep = _scan(tmp_path)
    ssrf = [d for d in rep.get("danger", []) if d["rule_id"] == "SKY-D216"]
    lines = sorted(d["line"] for d in ssrf)
    assert lines == [13, 15, 17], f"unexpected SKY-D216 findings: {ssrf}"


def test_python_cross_file_sinks_2hop_methods_and_sanitizers(tmp_path):
    from skylos.rules.danger.cross_file_sinks import scan_cross_file_sinks

    _write(tmp_path, "app/__init__.py", "")
    _write(
        tmp_path,
        "app/repo.py",
        """
        import os
        import shlex
        import subprocess
        import requests
        import jinja2

        def run_shell(x):
            return subprocess.run(x, shell=True)

        def run_safe_argv(x):
            return subprocess.run(["git", "log", x])

        def run_safe_quoted(x):
            return os.system(f"echo {shlex.quote(x)}")

        def fetch_any(x):
            return requests.get(x)

        def fetch_fixed(x):
            return requests.get(f"https://api.example.com/v1/{x}")

        def render_raw(x):
            return jinja2.Template(x).render()

        class Repo:
            def __init__(self, conn):
                self.conn = conn

            def find_unsafe(self, x):
                return self.conn.execute(f"SELECT * FROM u WHERE n = '{x}'")

            def find_safe(self, x):
                return self.conn.execute("SELECT * FROM u WHERE n = %s", (x,))
        """,
    )
    _write(
        tmp_path,
        "app/service.py",
        """
        from app.repo import (
            run_shell,
            run_safe_argv,
            run_safe_quoted,
            fetch_any,
            fetch_fixed,
            render_raw,
        )

        def svc_cmd(v):
            return run_shell(v)

        def svc_cmd_safe(v):
            run_safe_argv(v)
            run_safe_quoted(v)

        def svc_fetch(v):
            return fetch_any(v)

        def svc_fetch_safe(v):
            return fetch_fixed(v)

        def svc_render(v):
            return render_raw(v)

        def cyc_a(v):
            return cyc_b(v)

        def cyc_b(v):
            return cyc_a(v)
        """,
    )
    routes = _write(
        tmp_path,
        "app/routes.py",
        """
        from flask import Flask, request
        from app.repo import Repo
        from app.service import (
            svc_cmd,
            svc_cmd_safe,
            svc_fetch,
            svc_fetch_safe,
            svc_render,
            cyc_a,
        )

        app = Flask(__name__)

        @app.route("/x")
        def handler(conn):
            q = request.args.get("q")
            svc_cmd(q)
            svc_cmd_safe(q)
            svc_fetch(q)
            svc_fetch_safe(q)
            svc_render(q)
            cyc_a(q)
            repo = Repo(conn)
            repo.find_unsafe(q)
            repo.find_safe(q)
            return "ok"
        """,
    )
    caller_findings = []
    scan_cross_file_sinks(
        ast.parse(routes.read_text(encoding="utf-8")),
        routes,
        caller_findings,
        project_root=tmp_path,
    )
    caller_sql = [row for row in caller_findings if row["rule_id"] == "SKY-D211"]
    assert [(row["line"], row["col"]) for row in caller_sql] == [(24, 4)]
    assert (
        "repo.py:Repo.find_unsafe"
        in caller_sql[0]["security_evidence"]["cross_file_chain"]
    )

    rep = _scan(tmp_path)
    route_hits = {
        (d["rule_id"], d["line"])
        for d in rep.get("danger", [])
        if Path(d["file"]).name == "routes.py"
    }
    assert ("SKY-D212", 17) in route_hits
    assert ("SKY-D216", 19) in route_hits
    assert ("SKY-D349", 21) in route_hits
    sql = [row for row in rep.get("danger", []) if row["rule_id"] == "SKY-D211"]
    assert [(Path(row["file"]).name, row["line"], row["col"]) for row in sql] == [
        ("repo.py", 30, 15),
    ]
    assert sql[0]["metadata"]["sql_provenance"]["status"] == "untrusted"
    # Safe helpers must NOT fire on routes.py
    assert all(line not in {18, 20, 22, 25} for _, line in route_hits), route_hits


def test_python_regex_redos_and_setattr_mass_assignment_edge_cases(tmp_path):
    _write(
        tmp_path,
        "handlers.py",
        """
        import os
        import re
        from flask import Flask, request

        ALLOWED_ATTRS = {"title", "summary"}
        app = Flask(__name__)

        @app.route("/ops")
        def ops(obj):
            pat = request.args.get("pat")
            re.compile(pat)
            re.search(rf"^{pat}$", "hello")
            re.compile(re.escape(pat))
            safe_pat = re.escape(pat)
            re.match(rf"^{safe_pat}$", "hello")
            re.compile(os.environ.get("PAT", "a+"))

            key = request.form.get("field")
            val = request.form.get("val")
            setattr(obj, request.args["k"], val)
            setattr(obj, key, val)
            setattr(obj, "fixed_attr", val)
            if key in ALLOWED_ATTRS:
                setattr(obj, key, val)
            if key != "__class__":
                setattr(obj, key, val)
            if key not in ALLOWED_ATTRS:
                raise ValueError("nope")
            setattr(obj, key, val)
            return "ok"
        """,
    )
    rep = _scan(tmp_path)
    redos = sorted(
        d["line"] for d in rep.get("danger", []) if d["rule_id"] == "SKY-D389"
    )
    mass = sorted(
        d["line"] for d in rep.get("danger", []) if d["rule_id"] == "SKY-D234"
    )
    assert redos == [11, 12], f"unexpected SKY-D389: {redos}"
    assert mass == [20, 21, 26], f"unexpected SKY-D234: {mass}"


def test_python_unread_private_instance_attributes_and_safe_exclusions(tmp_path):
    _write(
        tmp_path,
        "models.py",
        """
        from dataclasses import dataclass

        class ClosedWorker:
            def __init__(self):
                self._used = 1
                self._write_only = 2
                self._aug = 0
                self._ext_read = 3

            def run(self):
                self._write_only = 99
                self._aug += 1
                return self._used

        class Parent:
            def __init__(self):
                self._shared = 1

        class Child(Parent):
            def read_it(self):
                return self._shared

        @dataclass
        class DataRec:
            _meta: int = 0

        def entry():
            w = ClosedWorker()
            _ = w.run()
            _ = w._ext_read
            _ = Child().read_it()
            _ = DataRec()
        """,
    )
    _write(
        tmp_path,
        "dynamic_mod.py",
        """
        class Dynamic:
            def __init__(self):
                self._via_getattr = 42

            def get(self, name):
                return getattr(self, name)
        """,
    )
    rep = _scan(tmp_path)
    unused_vars = {x["name"] for x in rep.get("unused_variables", [])}
    assert "ClosedWorker._write_only" in unused_vars
    for safe in (
        "ClosedWorker._used",
        "ClosedWorker._aug",
        "ClosedWorker._ext_read",
        "Parent._shared",
        "DataRec._meta",
        "Dynamic._via_getattr",
    ):
        assert safe not in unused_vars, f"unexpected FP: {safe} in {unused_vars}"


def test_python_gap_rules_keep_benign_dispatch_and_local_values_quiet(tmp_path):
    _write(
        tmp_path,
        "helpers.py",
        """
        import sqlite3

        class ReceiptPrinter:
            def execute(self, text):
                return text.strip()

        def receipt(name):
            return ReceiptPrinter().execute(f"Receipt for {name}")

        def preview_label(name):
            conn = sqlite3.connect(":memory:")
            name = "sample"
            return conn.execute(f"SELECT '{name}'").fetchone()

        async def format_receipt(name):
            return ReceiptPrinter().execute(f"Receipt for {name}")
        """,
    )
    _write(
        tmp_path,
        "views.py",
        """
        from contextlib import nullcontext
        import re
        import requests
        from flask import Flask, request
        from jinja2 import Template
        from helpers import receipt, preview_label, format_receipt

        app = Flask(__name__)

        @app.route("/")
        def display():
            name = request.args.get("name")
            receipt(name)
            preview_label(name)
            pending = format_receipt(name)
            pending.close()

            with requests.Session() as records:
                with nullcontext({"help": "FAQ"}) as records:
                    label = records.get(name)
                second_label = records.get(name)

            patterns = {"intro": r"^hello$", "details": r"^world$"}
            templates = {"intro": "Hello {{ person }}", "details": "Welcome {{ person }}"}
            regex = re.compile(patterns[name])
            preview = Template(templates[name]).render(person=name)
            return label, second_label, regex.pattern, preview

        @app.route("/lookup")
        def lookup():
            def select(_obj, name, _value):
                return {"help": "FAQ"}.get(name)
            setattr = select
            name = request.args.get("name")
            return setattr(None, name, None)

        @app.route("/label")
        def label():
            name = request.args.get("name")
            receipt = str
            return receipt(name)
        """,
    )
    report = _scan(tmp_path)
    assert not report.get("analysis_errors")
    relevant = {"SKY-D211", "SKY-D216", "SKY-D234", "SKY-D349", "SKY-D389"}
    found = [
        (item["rule_id"], item["line"])
        for item in report.get("danger", [])
        if Path(item["file"]).name == "views.py" and item["rule_id"] in relevant
    ]
    assert found == []


def test_allowlist_proof_requires_dominance_and_a_fixed_collection(tmp_path):
    from skylos.rules.danger.input_gaps import _InputGapsVisitor

    tree = ast.parse(
        dedent("""
        from flask import Flask, request

        ALLOWED = {"name", "title"}
        app = Flask(__name__)

        @app.route("/")
        def registered(supplied, preview):
            field = request.args.get("field")
            if field in supplied:
                display_dynamic(field)
            if preview:
                if field not in ALLOWED:
                    return
            display_after_preview(field)
            if field not in ALLOWED:
                return
            display_checked(field)
            field = request.args.get("next")
            display_reassigned(field)
    """)
    )
    handler = tree.body[-1]
    visitor = _InputGapsVisitor(tree, tmp_path / "views.py", [])
    results = {
        node.func.id: visitor._attr_name_is_allowlisted(node.args[0], node, handler)
        for node in ast.walk(handler)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert results == {
        "display_dynamic": False,
        "display_after_preview": False,
        "display_checked": True,
        "display_reassigned": False,
    }


def test_regex_escape_proof_tracks_the_bound_value(tmp_path):
    from skylos.rules.danger.input_gaps import _InputGapsVisitor

    tree = ast.parse(
        dedent("""
        import re

        def labels(value):
            def int(text):
                return text
            a = re.escape(value)
            b = re.escape(value)
            a += value
            return display(a, b, int(value))
    """)
    )
    visitor = _InputGapsVisitor(tree, tmp_path / "labels.py", [])
    function = tree.body[-1]
    args = function.body[-1].value.args
    assert [visitor._regex_expr_is_fixed(arg, function) for arg in args] == [
        False,
        True,
        False,
    ]


def test_cross_file_resolution_tracks_real_bindings_and_coroutine_dispatch(tmp_path):
    from skylos.rules.danger.cross_file_sinks import _HelperScan
    from skylos.rules.danger.project_imports import project_import_context

    _write(
        tmp_path,
        "helpers.py",
        """
        def label(value):
            return str(value)

        async def later(value):
            return str(value)
    """,
    )
    path = _write(
        tmp_path,
        "views.py",
        """
        from helpers import label, later

        async def display(value):
            label(value)
            pending = later(value)
            pending.close()
            return await later(value)

        def overridden(value):
            label = str
            return label(value)
    """,
    )
    tree = ast.parse(path.read_text(encoding="utf-8"))
    context = project_import_context(tree, path.resolve(), tmp_path)
    assert context is not None
    scanner = _HelperScan(context)

    resolved = {}
    for function in (
        item
        for item in tree.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
            target = scanner.resolve_target(path.resolve(), tree, function, call)
            resolved[call.lineno] = target.func.name if target is not None else None

    assert resolved == {4: "label", 5: None, 6: None, 7: "later", 11: None}


def test_cross_file_sql_deduplicates_only_exact_native_destinations(tmp_path):
    from skylos.rules.danger.cross_file_sinks import (
        _SQL_DESTINATIONS,
        reconcile_python_cross_file_findings,
        strip_python_cross_file_metadata,
    )

    database = str(tmp_path / "database.py")
    native = {
        "rule_id": "SKY-D211",
        "file": database,
        "line": 4,
        "col": 8,
        "metadata": {
            "source_status": "untrusted",
            "security_evidence": {"source": "request data"},
        },
    }
    caller = {
        "rule_id": "SKY-D211",
        "file": str(tmp_path / "views.py"),
        "line": 10,
        "col": 4,
        "message": "First sink",
        "security_evidence": {"source": "request data", "cross_file_chain": ["first"]},
        "metadata": {
            _SQL_DESTINATIONS: [
                ((database, 4, 8), "First sink", ("first",)),
                ((database, 4, 21), "Second sink", ("second",)),
            ],
        },
    }
    rows = reconcile_python_cross_file_findings([native, caller])
    assert rows == [
        native,
        {
            **{key: value for key, value in caller.items() if key != "metadata"},
            "message": "Second sink (via second)",
            "security_evidence": {
                "source": "request data",
                "cross_file_chain": ["second"],
            },
        },
    ]
    second = {**native, "col": 21}
    assert reconcile_python_cross_file_findings([native, second, caller]) == [
        native,
        second,
    ]
    suppressed = [{**caller, "reason": "ignored by the user"}]
    strip_python_cross_file_metadata(suppressed)
    assert "metadata" not in suppressed[0]
    assert suppressed[0]["reason"] == "ignored by the user"
