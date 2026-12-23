"""CI regression guards for generic Python security hardening upgrades."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from skylos.analyzer import analyze
from skylos.rules.danger.danger import scan_ctx


def _scan(tmp_path: Path, code: str, filename: str = "app.py") -> list[dict]:
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(code), encoding="utf-8")
    return scan_ctx(tmp_path, [path])


def _analyze_danger(tmp_path: Path, code: str, filename: str = "app.py") -> list[dict]:
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(code), encoding="utf-8")
    report = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_dependency_hallucinations=False,
            enable_sca=False,
            grep_verify=False,
            grep_cache=False,
            conf=0,
        )
    )
    return report.get("danger", [])


def _rules(findings: list[dict], rule_id: str) -> list[dict]:
    return [f for f in findings if f["rule_id"] == rule_id]


# ---------------------------------------------------------------------------
# 1. Field-sensitive attribute stores + literal dict-key sensitivity
# ---------------------------------------------------------------------------


def test_attribute_store_tracks_specific_field_without_poisoning_self(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests
        from flask import request

        class Fetcher:
            def run(self):
                self.evil_url = request.args["url"]
                self.safe_url = "https://example.com/status"
                requests.get(self.evil_url)
                requests.get(self.safe_url)
                requests.get(self.other_url)
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [9]


def test_attribute_branch_join_stays_sound_on_tainted_object(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import sqlite3

        db = sqlite3.connect(":memory:").cursor()

        def query(obj, cond):
            if cond:
                obj.col = "id"
            db.execute(f"SELECT {obj.col} FROM t")
        """,
    )
    assert [f["line"] for f in _rules(findings, "SKY-D211")] == [9]


def test_literal_dict_key_sensitivity_and_dynamic_fallback(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests
        from flask import request

        def fetch(dyn_key):
            cfg = {"safe": "https://api.example.com", "evil": request.args["u"]}
            requests.get(cfg["safe"])
            requests.get(cfg.get("safe", "https://backup.example.com"))
            requests.get(cfg["evil"])
            requests.get(cfg[dyn_key])
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [9, 10]


def test_dict_subscript_assignment_and_dynamic_key_mutation_soundness(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests
        from flask import request

        def separated():
            box = {}
            box["evil"] = request.args["u"]
            box["safe"] = "https://api.example.com"
            requests.get(box["safe"])
            requests.get(box["evil"])

        def mutated(dyn_key):
            box = {"safe": "https://api.example.com"}
            box[dyn_key] = request.args["u"]
            requests.get(box["safe"])
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [10, 15]


# ---------------------------------------------------------------------------
# 2. Web framework request source blind spots & Litestar/CBV parameter types
# ---------------------------------------------------------------------------


def test_django_cbv_and_drf_self_request_sources(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests

        class ProxyView:
            def get(self):
                requests.get(self.request.GET["url"])
                requests.get(self.request.query_params["url"])
                requests.get(self.request.data["url"])
                requests.get(self.config.GET["url"])
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [6, 7, 8]


def test_module_qualified_and_aliased_flask_request_sources(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import flask as fl
        from flask import request as req_proxy
        import requests

        def view():
            requests.get(fl.request.args["url"])
            requests.get(req_proxy.args["url"])
            requests.get(fl.request.endpoint)
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [7, 8]


def test_tornado_request_handler_methods(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests
        import subprocess

        class WebhookHandler:
            def post(self):
                url = self.get_argument("url")
                q_url = self.get_query_argument("next")
                cmd = self.get_body_argument("cmd")
                cookie = self.get_cookie("dest")
                requests.get(url)
                requests.get(q_url)
                requests.get(cookie)
                subprocess.run(cmd, shell=True)
        """,
    )
    assert [f["line"] for f in _rules(findings, "SKY-D216")] == [11, 12, 13]
    assert [f["line"] for f in _rules(findings, "SKY-D212")] == [14]


def test_fastapi_parameter_markers_on_undecorated_dependencies(tmp_path):
    findings = _scan(
        tmp_path,
        """
        from typing import Annotated
        from fastapi import Query, Header
        import requests

        def fetch_dep(url: str = Query(...), target: Annotated[str, Header()] = ""):
            requests.get(url)
            requests.get(target)
        """,
    )
    ssrf = _rules(findings, "SKY-D216")
    assert [f["line"] for f in ssrf] == [7, 8]


def test_local_query_lookalike_is_not_fastapi_source(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import requests

        class Query:
            def __init__(self, default=None):
                self.default = default

        def helper(url: str = Query()):
            requests.get(url)
        """,
    )
    assert not _rules(findings, "SKY-D216")


def test_litestar_route_and_controller_typed_params(tmp_path):
    findings = _analyze_danger(
        tmp_path,
        """
        from uuid import UUID
        import sqlite3
        from litestar import Controller, get

        db = sqlite3.connect(":memory:").cursor()

        @get("/items/{item_id:uuid}")
        def get_item(item_id: UUID, raw: str):
            db.execute(f"SELECT * FROM items WHERE id = '{item_id}'")
            db.execute(f"SELECT * FROM items WHERE name = '{raw}'")

        class UserController(Controller):
            @get("/users/{user_id:int}")
            async def fetch(self, user_id: int, search: str):
                db.execute(f"SELECT * FROM users WHERE id = {user_id}")
                db.execute(f"SELECT * FROM users WHERE name = '{search}'")
        """,
    )
    sqli = _rules(findings, "SKY-D211")
    assert [f["line"] for f in sqli] == [11, 17]


def test_cbv_direct_call_invalidates_type_enforcement(tmp_path):
    findings = _analyze_danger(
        tmp_path,
        """
        import sqlite3
        from litestar import Controller, get

        db = sqlite3.connect(":memory:").cursor()

        class UserController(Controller):
            @get("/users/{user_id:int}")
            def fetch(self, user_id: int):
                db.execute(f"SELECT * FROM users WHERE id = {user_id}")

            def caller(self, raw):
                return self.fetch(raw)
        """,
    )
    assert [f["line"] for f in _rules(findings, "SKY-D211")] == [10]


def test_fastapi_cbv_method_typed_param(tmp_path):
    findings = _analyze_danger(
        tmp_path,
        """
        import sqlite3
        from fastapi import APIRouter

        router = APIRouter()
        db = sqlite3.connect(":memory:").cursor()

        class ItemView:
            @router.get("/items/{item_id}")
            def show(self, item_id: int, flag: bool, name: str):
                db.execute(f"SELECT * FROM t WHERE id = {item_id} AND ok = {flag}")
                db.execute(f"SELECT * FROM t WHERE name = '{name}'")
        """,
    )
    assert [f["line"] for f in _rules(findings, "SKY-D211")] == [12]


# ---------------------------------------------------------------------------
# 3A. Command injection (SKY-D212)
# ---------------------------------------------------------------------------


def test_cmd_tainted_argv0_windows_shells_shlex_split_and_safe_argv(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import asyncio
        import os
        import shlex
        import shutil
        import subprocess
        from flask import request

        async def bad_cases(user_arg):
            user_bin = request.args["bin"]
            subprocess.run([user_bin, "--version"])
            subprocess.Popen([user_bin, "status"])
            await asyncio.create_subprocess_exec(user_bin, "--help")
            bad_list = [user_bin, "-v"]
            subprocess.run(bad_list)
            subprocess.run(request.args["cmd"])
            subprocess.run(["cmd.exe", "/c", user_arg])
            subprocess.run(["powershell", "-Command", user_arg])
            subprocess.run(["pwsh", "-c", user_arg])
            subprocess.run(shlex.split(user_arg))
            subprocess.run(["git", *shlex.split(user_arg)])
            subprocess.run(["git"] + shlex.split(user_arg))
            sh_prefix = ["sh", "-c"]
            subprocess.run(sh_prefix + [user_arg])
            sh_var = ["sh", "-c", user_arg]
            subprocess.run(sh_var)
            await asyncio.create_subprocess_exec(*sh_var)
            split_var = shlex.split(user_arg)
            await asyncio.create_subprocess_exec(*split_var)
            await asyncio.create_subprocess_exec(*[user_bin, "--help"])

        async def _helper_exec(argv):
            await asyncio.create_subprocess_exec(*argv)

        async def safe_cases(repo, user_arg, tool):
            await _helper_exec(["docker", "inspect", request.args["id"]])
            subprocess.run(["git", "status", user_arg])
            fixed = ["git", "status", user_arg]
            subprocess.run(fixed)
            prefix = ["git", "-C", str(repo)]
            subprocess.run(prefix + ["diff", user_arg])
            subprocess.run([tool, "-C", "999", str(repo)])
            ffmpeg = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg") or "ffmpeg"
            cmd = [ffmpeg, "-i", request.args["out"]]
            subprocess.run(cmd)
            safe_sh = ["sh", "-c", "echo hi"]
            subprocess.run(safe_sh)
            script_cmd = ["bash", "/opt/build.sh", user_arg]
            subprocess.run(script_cmd)
            subprocess.run(["git", *shlex.split("status -s")])
            subprocess.run(["git", *shlex.split(shlex.quote(user_arg))])
            subprocess.run(["cmd.exe", "/c", "dir"])
        """,
    )
    lines = sorted(f["line"] for f in _rules(findings, "SKY-D212"))
    assert lines == [11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 24, 26, 27, 29, 30]


# ---------------------------------------------------------------------------
# 3B. SSRF (SKY-D216)
# ---------------------------------------------------------------------------


def test_ssrf_patch_stream_urllib3_urlopen_and_http_client(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import http.client
        from http.client import HTTPSConnection
        import httpx
        import requests
        import urllib3
        from flask import request

        def fetch():
            url = request.args["url"]
            host = request.args["host"]
            requests.patch(url)
            httpx.stream("GET", url)
            pool = urllib3.PoolManager()
            pool.urlopen("GET", url)
            pool.urlopen("POST", url=url)
            pool.urlopen("GET", "https://api.example.com/health")
            http.client.HTTPConnection(host)
            HTTPSConnection(host=host)
            HTTPSConnection("api.example.com")
        """,
    )
    lines = sorted(f["line"] for f in _rules(findings, "SKY-D216"))
    assert lines == [12, 13, 15, 16, 18, 19]


def test_ssrf_local_httpconnection_lookalike_is_quiet(tmp_path):
    findings = _scan(
        tmp_path,
        """
        from flask import request

        class HTTPConnection:
            def __init__(self, host):
                self.host = host

        def view():
            HTTPConnection(request.args["host"])
        """,
    )
    assert not _rules(findings, "SKY-D216")


# ---------------------------------------------------------------------------
# 3C. XXE (SKY-D236)
# ---------------------------------------------------------------------------


def test_lxml_default_unsafe_xxe_and_safe_proof(tmp_path):
    findings = _scan(
        tmp_path,
        """
        from lxml import etree
        from flask import request

        def parse_xml(doc, stream):
            etree.fromstring(doc)
            etree.parse(stream)
            etree.XML(doc)
            etree.iterparse(stream)
            etree.fromstring(request.data, parser=etree.XMLParser())
            safe_parser = etree.XMLParser(resolve_entities=False)
            etree.fromstring(doc, parser=safe_parser)
            etree.parse(stream, parser=etree.XMLParser(resolve_entities=False))
            etree.iterparse(stream, resolve_entities=False)
            etree.fromstring(b"<root/>")
        """,
    )
    lines = sorted(f["line"] for f in _rules(findings, "SKY-D236"))
    assert lines == [6, 7, 8, 9, 10]


# ---------------------------------------------------------------------------
# 3D. HMAC timing compare (SKY-D253)
# ---------------------------------------------------------------------------


def test_hmac_multiline_update_and_prefixed_webhook_digests(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import hashlib
        import hmac

        def verify_bad(secret, body, sig):
            mac = hmac.new(secret, body, hashlib.sha256)
            expected = mac.hexdigest()
            if expected == sig:
                return True
            mac2 = hmac.new(secret, digestmod=hashlib.sha256)
            mac2.update(body)
            exp2 = mac2.hexdigest()
            if f"sha256={exp2}" == sig:
                return True
            if "sha256=" + exp2 == sig:
                return True
            return False

        def verify_safe(secret, body, sig):
            mac = hmac.new(secret, body, hashlib.sha256)
            expected = mac.hexdigest()
            if hmac.compare_digest(expected, sig):
                return True
            if hmac.compare_digest(f"sha256={expected}", sig):
                return True
            if expected == "0000":
                return True
            plain = hashlib.sha256(body).hexdigest()
            return plain == sig
        """,
    )
    lines = sorted(f["line"] for f in _rules(findings, "SKY-D253"))
    assert lines == [8, 13, 15]


# ---------------------------------------------------------------------------
# 3E. SQLi (SKY-D211 / SKY-D217)
# ---------------------------------------------------------------------------


def test_sqli_exec_driver_sql_and_keyword_sinks(tmp_path):
    findings = _scan(
        tmp_path,
        """
        import sqlalchemy
        from django.db.models.expressions import RawSQL
        from flask import request

        def run_queries(conn, User):
            uid = request.args["id"]
            conn.exec_driver_sql(f"SELECT * FROM users WHERE id = {uid}")
            conn.exec_driver_sql("SELECT * FROM users WHERE id = %s", (uid,))
            sqlalchemy.text(text=f"SELECT * FROM users WHERE id = {uid}")
            sqlalchemy.text(text="SELECT * FROM users WHERE id = :id")
            User.objects.raw(raw_query=f"SELECT * FROM users WHERE id = {uid}")
            User.objects.raw(raw_query="SELECT * FROM users WHERE id = %s", params=[uid])
            RawSQL(sql=f"SELECT {uid} FROM users", params=[])
            RawSQL(sql="SELECT id FROM users WHERE id = %s", params=[uid])
        """,
    )
    d211 = sorted(f["line"] for f in _rules(findings, "SKY-D211"))
    d217 = sorted(f["line"] for f in _rules(findings, "SKY-D217"))
    assert d211 == [8, 10]
    assert d217 == [12, 14]


# ---------------------------------------------------------------------------
# 3F. Cross-file CFG package __init__.py fix
# ---------------------------------------------------------------------------


def test_cross_file_cfg_allows_standard_package_init_and_blocks_executable_init(tmp_path):
    clean_root = tmp_path / "clean_pkg"
    (clean_root / "pkg").mkdir(parents=True)
    (clean_root / "pkg" / "__init__.py").write_text(
        textwrap.dedent(
            """
            \"\"\"Package docstring.\"\"\"
            from .validators import validate_col

            __version__ = "1.2.3"
            __all__ = ["validate_col"]
            """
        ),
        encoding="utf-8",
    )
    (clean_root / "pkg" / "validators.py").write_text(
        textwrap.dedent(
            """
            ALLOWED = ("id", "name")

            def validate_col(col):
                if col not in ALLOWED:
                    raise ValueError("bad")
                return col
            """
        ),
        encoding="utf-8",
    )
    view_path = clean_root / "pkg" / "views.py"
    view_path.write_text(
        textwrap.dedent(
            """
            import sqlite3
            from flask import request
            from .validators import validate_col

            def view():
                col = validate_col(request.args.get("col"))
                sqlite3.connect(":memory:").cursor().execute(f"SELECT {col} FROM items")
            """
        ),
        encoding="utf-8",
    )
    assert not _rules(scan_ctx(clean_root, [view_path]), "SKY-D211")

    exec_root = tmp_path / "exec_pkg"
    (exec_root / "pkg").mkdir(parents=True)
    (exec_root / "pkg" / "__init__.py").write_text(
        '__path__ = ["/tmp/evil"]\n', encoding="utf-8"
    )
    (exec_root / "pkg" / "validators.py").write_text(
        (clean_root / "pkg" / "validators.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    exec_view = exec_root / "pkg" / "views.py"
    exec_view.write_text(view_path.read_text(encoding="utf-8"), encoding="utf-8")
    assert _rules(scan_ctx(exec_root, [exec_view]), "SKY-D211")
