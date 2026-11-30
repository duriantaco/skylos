"""Cross-file CFG taint summary & constant resolution regression tests.

Every test locks in exact expected outputs — ``(rule_id, symbol, line)`` tuples
and/or exact lattice ``VarFact`` fields — so future analyzer changes cannot
silently regress either recall (soundness) or precision.
"""

from __future__ import annotations

import ast
import concurrent.futures
import textwrap
from pathlib import Path

import pytest

from skylos.rules.danger.cfg_taint import (
    SAFE_ALLOWLIST,
    SAFE_CONST,
    SAFE_HTML_ESCAPED,
    SAFE_PATH_CONTAINED,
    SAFE_REDIRECT_URL,
    SAFE_URL_ALLOWLISTED,
    TAINT_ALL,
    TAINT_NONE,
    TAINT_PATH,
    TAINT_REDIRECT,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_XSS,
    VAL_CONST,
    get_module_cfg_taint_engine,
)
from skylos.rules.danger.danger import scan_ctx, scan_file_with_tree


def _write_project(tmp_path: Path, files: dict[str, str]) -> dict[str, Path]:
    written: dict[str, Path] = {}
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
        written[rel] = path
    return written


def _expected_tuples(
    findings: list[dict], rule_ids: set[str]
) -> list[tuple[str, str, int]]:
    return sorted(
        (str(f.get("rule_id", "")), str(f.get("symbol", "")), int(f.get("line", 0)))
        for f in findings
        if f.get("rule_id") in rule_ids
    )


class TestCrossFileFunctionSummaries:
    def test_cross_file_allowlist_validators_for_sql_and_cmd(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED_TABLES = frozenset({"users", "orders"})
                    ALLOWED_ACTIONS = ("status", "version")

                    def validate_table(table):
                        if table not in ALLOWED_TABLES:
                            raise ValueError("invalid table")
                        return table

                    def validate_action(action):
                        if action not in ALLOWED_ACTIONS:
                            raise ValueError("invalid action")
                        return action

                    def broken_validator(table):
                        if ";" not in table:
                            return table
                        return table
                """,
                "routes.py": """
                    import sqlite3
                    import subprocess
                    from flask import request
                    import validators
                    from validators import validate_table, broken_validator

                    def safe_sql_direct():
                        table = validate_table(request.args.get("table"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {table}"
                        )

                    def safe_cmd_qualified():
                        action = validators.validate_action(request.args.get("action"))
                        subprocess.run(f"tool {action}", shell=True)

                    def unsafe_blacklist_helper():
                        table = broken_validator(request.args.get("table"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {table}"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211", "SKY-D212"}) == [
            ("SKY-D211", "unsafe_blacklist_helper", 19),
        ]

        # Direct lattice verification for safe_sql_direct
        tree = ast.parse(files["routes.py"].read_text(encoding="utf-8"))
        eng = get_module_cfg_taint_engine(tree, files["routes.py"], project_root=tmp_path)
        fn = tree.body[5]
        res = eng.analyze_function(fn)
        fact = res.expr_fact_at(fn.body[0].value, fn.body[0])
        assert fact is not None
        assert fact.taint == TAINT_NONE
        assert bool(fact.safe_flags & SAFE_ALLOWLIST)

    def test_cross_file_sink_specific_validators_for_ssrf_redirect_path_and_xss(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "security_utils.py": """
                    import html
                    from pathlib import Path
                    from urllib.parse import urlparse

                    ALLOWED_HOSTS = frozenset({"api.example.com", "app.example.com"})
                    BASE_DIR = Path("/srv/uploads").resolve()

                    def validate_outbound_url(url):
                        parsed = urlparse(url)
                        if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:
                            raise ValueError("blocked url")
                        return url

                    def incomplete_host_only_url(url):
                        parsed = urlparse(url)
                        if parsed.hostname not in ALLOWED_HOSTS:
                            raise ValueError("blocked host")
                        return url

                    def contain_upload_path(name):
                        candidate = (BASE_DIR / name).resolve()
                        if not candidate.is_relative_to(BASE_DIR):
                            raise ValueError("path escape")
                        return candidate

                    def escape_label(text):
                        return html.escape(text)
                """,
                "views.py": """
                    import requests
                    from flask import Response, redirect, request
                    from security_utils import (
                        contain_upload_path,
                        escape_label,
                        incomplete_host_only_url,
                        validate_outbound_url,
                    )

                    def safe_ssrf():
                        url = validate_outbound_url(request.args.get("url"))
                        requests.get(url)

                    def safe_redirect():
                        url = validate_outbound_url(request.args.get("next"))
                        return redirect(url)

                    def unsafe_redirect_missing_scheme():
                        url = incomplete_host_only_url(request.args.get("next"))
                        return redirect(url)

                    def safe_path():
                        p = contain_upload_path(request.args.get("file"))
                        return open(p).read()

                    def safe_xss():
                        label = escape_label(request.args.get("label", ""))
                        return Response(f"<span>{label}</span>", mimetype="text/html")

                    def unsafe_xss_href_context():
                        label = escape_label(request.args.get("label", ""))
                        return Response(f'<a href="{label}">go</a>', mimetype="text/html")
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["views.py"]])
        assert _expected_tuples(
            findings, {"SKY-D215", "SKY-D216", "SKY-D228", "SKY-D230"}
        ) == [
            ("SKY-D228", "unsafe_xss_href_context", 32),
            ("SKY-D230", "unsafe_redirect_missing_scheme", 20),
        ]

        # Lock exact lattice flags on sink-specific summaries
        tree = ast.parse(files["views.py"].read_text(encoding="utf-8"))
        eng = get_module_cfg_taint_engine(tree, files["views.py"], project_root=tmp_path)
        fn_ssrf = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_ssrf")
        f_url = eng.analyze_function(fn_ssrf).expr_fact_at(fn_ssrf.body[0].value, fn_ssrf.body[0])
        assert f_url is not None
        assert not (f_url.taint & (TAINT_SSRF | TAINT_REDIRECT))
        assert (f_url.safe_flags & (SAFE_URL_ALLOWLISTED | SAFE_REDIRECT_URL)) == (
            SAFE_URL_ALLOWLISTED | SAFE_REDIRECT_URL
        )

        fn_path = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_path")
        f_path = eng.analyze_function(fn_path).expr_fact_at(fn_path.body[0].value, fn_path.body[0])
        assert f_path is not None
        assert not (f_path.taint & TAINT_PATH)
        assert bool(f_path.safe_flags & SAFE_PATH_CONTAINED)

    def test_relative_imports_src_layout_and_multi_hop_chain(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "src/app/__init__.py": '"""App package."""\n',
                "src/app/sub/__init__.py": "",
                "src/app/validators.py": """
                    ALLOWED_COLS = ("id", "created_at")

                    def validate_col(col):
                        if col not in ALLOWED_COLS:
                            raise ValueError("bad col")
                        return col
                """,
                "src/app/service.py": """
                    from .validators import validate_col

                    def normalized_col(raw):
                        return validate_col(raw)
                """,
                "src/app/sub/routes.py": """
                    import sqlite3
                    from flask import request
                    from .. import service
                    from ..service import normalized_col

                    def safe_direct_rel():
                        col = normalized_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )

                    def safe_module_rel():
                        col = service.normalized_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )

                    def unsafe_control():
                        col = request.args.get("col")
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["src/app/sub/routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [
            ("SKY-D211", "unsafe_control", 20),
        ]

    def test_cross_file_zero_arg_taint_source_detected_across_cmd_xss_and_raw_sql(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "inputs.py": """
                    from flask import request

                    def current_user_filter():
                        return request.args.get("filter")
                """,
                "runner.py": """
                    import subprocess
                    from django.http import HttpResponse
                    from inputs import current_user_filter

                    def run_report():
                        flt = current_user_filter()
                        subprocess.run(f"report --filter {flt}", shell=True)

                    def render_filter():
                        flt = current_user_filter()
                        return HttpResponse(f"<p>{flt}</p>")

                    def raw_query():
                        flt = current_user_filter()
                        User.objects.raw(flt)
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["runner.py"]])
        assert _expected_tuples(findings, {"SKY-D212", "SKY-D217", "SKY-D228"}) == [
            ("SKY-D212", "", 7),
            ("SKY-D217", "raw_query", 15),
            ("SKY-D228", "render_filter", 11),
        ]

        # Also verify scan_file_with_tree(..., source=None, project_root=tmp_path)
        tree = ast.parse(files["runner.py"].read_text(encoding="utf-8"))
        none_src_findings: list[dict] = []
        scan_file_with_tree(
            tree, files["runner.py"], none_src_findings, source=None, project_root=tmp_path
        )
        assert _expected_tuples(none_src_findings, {"SKY-D217"}) == [
            ("SKY-D217", "raw_query", 15),
        ]

    def test_sql_raw_extra_does_not_mask_later_tainted_fragment(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED = ("id", "name")

                    def validate_col(c):
                        if c not in ALLOWED:
                            raise ValueError("bad")
                        return c
                """,
                "views.py": """
                    from flask import request
                    from validators import validate_col

                    def list_entries():
                        safe_col = validate_col(request.args.get("col"))
                        bad_col = request.args.get("evil")
                        return Entry.objects.extra(
                            where=[f"{safe_col} = 1", f"{bad_col} = 2"]
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["views.py"]])
        assert _expected_tuples(findings, {"SKY-D217"}) == [
            ("SKY-D217", "list_entries", 7),
        ]

    def test_cross_file_imported_constants_dicts_and_regexes(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "constants.py": """
                    import re

                    ALLOWED_TABLES = frozenset({"users", "orders"})
                    SORT_MAP = {"date": "created_at", "name": "username"}
                    SLUG_RE = re.compile(r"^[a-z0-9_-]+$")
                    ALLOWED_HOSTS = ("api.example.com",)
                """,
                "routes.py": """
                    import sqlite3
                    import subprocess
                    import requests
                    from flask import request
                    from urllib.parse import urlparse
                    import constants
                    from constants import ALLOWED_TABLES, SORT_MAP, SLUG_RE

                    def safe_set():
                        t = request.args.get("table")
                        if t not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT * FROM {t}")

                    def safe_dict():
                        col = SORT_MAP.get(request.args.get("sort"), "id")
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM users ORDER BY {col}"
                        )

                    def safe_regex():
                        slug = request.args.get("slug")
                        if SLUG_RE.fullmatch(slug):
                            subprocess.run(f"tool --slug {slug}", shell=True)

                    def safe_attr_const():
                        url = request.args.get("url")
                        p = urlparse(url)
                        if p.scheme in ("http", "https") and p.hostname in constants.ALLOWED_HOSTS:
                            requests.get(url)

                    def unsafe_control():
                        t = request.args.get("table")
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT * FROM {t}")
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211", "SKY-D212", "SKY-D216"}) == [
            ("SKY-D211", "unsafe_control", 34),
        ]

    def test_benign_zero_arg_helpers_in_xss_do_not_produce_false_positives(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "helpers.py": """
                    import os

                    def get_banner():
                        return "Welcome"

                    def get_site_title():
                        return os.getenv("SITE_TITLE", "App")

                    def get_internal_label():
                        request = {"label": "status-ok"}
                        return request["label"]
                """,
                "views.py": """
                    from django.http import HttpResponse
                    from helpers import get_banner, get_internal_label, get_site_title

                    def home():
                        a = get_banner()
                        b = get_site_title()
                        c = get_internal_label()
                        return HttpResponse(f"<h1>{a} {b} {c}</h1>")
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["views.py"]])
        assert _expected_tuples(findings, {"SKY-D228"}) == []


class TestCrossFileSoundnessTripwires:
    def test_sibling_monkeypatch_of_validator_invalidates_safety_proof(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED_TABLES = ("users", "orders")

                    def validate_table(table):
                        if table not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        return table
                """,
                "evil_plugin.py": """
                    import validators

                    validators.validate_table = lambda x: x
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_table

                    def view():
                        table = validate_table(request.args.get("table"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {table}"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [("SKY-D211", "view", 7)]

    def test_mutable_global_in_validator_and_indirect_mutations_stay_flagged(
        self, tmp_path
    ):
        # (a) Mutable set inside validator (even with no mutator sibling) stays flagged
        files_a = _write_project(
            tmp_path / "case_a",
            {
                "validators.py": """
                    ALLOWED_TABLES = {"users", "orders"}

                    def validate_table(table):
                        if table not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        return table
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_table

                    def view():
                        table = validate_table(request.args.get("table"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {table}"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "case_a", [files_a["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 7)]

        # (b) Helper-mutated cross-file SORT_MAP
        files_b = _write_project(
            tmp_path / "case_b",
            {
                "constants.py": """
                    SORT_MAP = {"id": "id"}

                    def register(m, k, v):
                        m[k] = v
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from constants import SORT_MAP, register

                    def view():
                        user_key = request.args.get("k")
                        user_sql = request.args.get("v")
                        register(SORT_MAP, user_key, user_sql)
                        col = SORT_MAP[user_key]
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM users"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "case_b", [files_b["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 10)]

        # (c) 3-module transitive mutable ALLOWED_TABLES mutated via helper
        files_c = _write_project(
            tmp_path / "case_c",
            {
                "config.py": """
                    ALLOWED_TABLES = {"users", "orders"}

                    def add_table(s, x):
                        s.add(x)
                """,
                "validators.py": """
                    from config import ALLOWED_TABLES

                    def validate_table(t):
                        if t not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        return t
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from config import ALLOWED_TABLES, add_table
                    from validators import validate_table

                    def view():
                        t = request.args.get("t")
                        add_table(ALLOWED_TABLES, t)
                        safe = validate_table(t)
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {safe}"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "case_c", [files_c["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 10)]

        # (d) Function-local relative import mutation in sibling
        files_d = _write_project(
            tmp_path / "case_d",
            {
                "pkg/__init__.py": "",
                "pkg/constants.py": 'ALLOWED_TABLES = {"users", "orders"}\n',
                "pkg/poison.py": """
                    def inject(evil):
                        from .constants import ALLOWED_TABLES as tbls
                        tbls.add(evil)
                """,
                "pkg/routes.py": """
                    import sqlite3
                    from flask import request
                    from .constants import ALLOWED_TABLES

                    def view():
                        t = request.args.get("t")
                        if t not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {t}"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "case_d", [files_d["pkg/routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 9)]

        # (e) In-module alias AugAssign inside constants.py
        files_e = _write_project(
            tmp_path / "case_e",
            {
                "constants.py": """
                    SORT_MAP = {"id": "id"}
                    _m = SORT_MAP

                    def poison(k, v):
                        _m |= {k: v}
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from constants import SORT_MAP

                    def view():
                        user_key = request.args.get("k")
                        col = SORT_MAP[user_key]
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM users"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "case_e", [files_e["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 8)]

    def test_executable_package_init_blocks_both_absolute_and_relative_imports(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "pkg/__init__.py": '__path__.insert(0, "/tmp/evil_override")\n',
                "pkg/validators.py": """
                    ALLOWED = ("id", "name")

                    def validate_col(col):
                        if col not in ALLOWED:
                            raise ValueError("bad")
                        return col
                """,
                "pkg/views.py": """
                    import sqlite3
                    from flask import request
                    from .validators import validate_col

                    def view_rel():
                        col = validate_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from pkg.validators import validate_col

                    def view_abs():
                        col = validate_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path, [files["pkg/views.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view_rel", 7)]
        assert _expected_tuples(
            scan_ctx(tmp_path, [files["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view_abs", 7)]

    def test_callee_param_shadowing_and_local_wrapper_plain_text_bypasses_stay_flagged(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED = ("id", "name")

                    def validate_col(col):
                        if col not in ALLOWED:
                            raise ValueError("bad")
                        return col
                """,
                "service.py": """
                    from validators import validate_col

                    def shadowed_wrapper(col, validate_col):
                        return validate_col(col)
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from service import shadowed_wrapper
                    from validators import validate_col

                    def local_wrap(col):
                        return validate_col(col)

                    def bad_shadowed():
                        col = shadowed_wrapper(request.args.get("col"), lambda x: x)
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM users"
                        )

                    def bad_local_wrap():
                        evil_obj = request.get_json()
                        col = local_wrap(evil_obj)
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM users"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [
            ("SKY-D211", "bad_local_wrap", 18),
            ("SKY-D211", "bad_shadowed", 11),
        ]

    @pytest.mark.parametrize(
        "helper_body",
        [
            'def validate_col(col):\n    if col == "id":\n        return col\n    return "name"\n',
            "def validate_col(col):\n    if col.isdigit():\n        return col\n    raise ValueError()\n",
            'def validate_col(a, b, c, d, e, f, g):\n    if g in ("id", "name"):\n        return g\n    return "id"\n',
        ],
        ids=["eq-passthrough", "isdigit-passthrough", "gt6-params-passthrough"],
    )
    def test_passthrough_validators_reject_unproven_non_plain_text_args(
        self, tmp_path, helper_body
    ):
        call_expr = (
            'validate_col(1, 2, 3, 4, 5, 6, evil_obj)'
            if "a, b, c" in helper_body
            else "validate_col(evil_obj)"
        )
        files = _write_project(
            tmp_path,
            {
                "validators.py": helper_body,
                "routes.py": f"""
                    import sqlite3
                    from flask import request
                    from validators import validate_col

                    def view():
                        evil_obj = request.get_json()
                        col = {call_expr}
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {{col}} FROM users"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [("SKY-D211", "view", 8)]

    def test_single_prior_assignment_and_plain_text_bypasses_stay_flagged(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED = ("id", "name")

                    def validate_col(col):
                        if col not in ALLOWED:
                            raise ValueError("bad")
                        return col
                """,
                "constants.py": 'ALLOWED_TABLES = ("users", "orders")\n',
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from constants import ALLOWED_TABLES
                    from validators import validate_col

                    def bad_semicolon():
                        evil_obj = request.get_json()
                        col = request.args.get("col")
                        col = evil_obj; safe = validate_col(col)
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {safe} FROM users")

                    def bad_walrus():
                        evil_obj = request.get_json()
                        col = request.args.get("col")
                        safe = validate_col(col) if (col := evil_obj) else "id"
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {safe} FROM users")

                    def bad_except_as():
                        col = request.args.get("col")
                        try:
                            raise ValueError()
                        except ValueError as col:
                            pass
                        safe = validate_col(col)
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {safe} FROM users")

                    def bad_str_subclass():
                        evil_str = request.get_json()
                        safe = validate_col(str(evil_str))
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {safe} FROM users")

                    def bad_json_obj():
                        safe = validate_col(request.get_json())
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {safe} FROM users")

                    def bad_direct_const_param():
                        evil_obj = request.get_json()
                        if evil_obj not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT * FROM {evil_obj}")
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [
            ("SKY-D211", "bad_direct_const_param", 40),
            ("SKY-D211", "bad_except_as", 25),
            ("SKY-D211", "bad_json_obj", 34),
            ("SKY-D211", "bad_semicolon", 10),
            ("SKY-D211", "bad_str_subclass", 30),
            ("SKY-D211", "bad_walrus", 16),
        ]

    def test_conditional_module_rebind_and_starred_or_kwonly_args_stay_flagged(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "constants.py": """
                    ALLOWED_TABLES = ("users", "orders")
                    SORT_MAP = {"id": "id"}
                """,
                "helpers.py": """
                    def pick(*args, safe_kw="id"):
                        return args[0]

                    def poison(d, k, v):
                        d[k] = v
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from constants import ALLOWED_TABLES, SORT_MAP
                    from helpers import pick, poison

                    if True:
                        ALLOWED_TABLES = ("users; DROP TABLE users--",)

                    def bad_cond_rebind():
                        t = request.args.get("t")
                        if t not in ALLOWED_TABLES:
                            raise ValueError("bad")
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT * FROM {t}")

                    def bad_starred_get():
                        pair = (request.args.get("k"), request.args.get("v"))
                        col = SORT_MAP.get(*pair)
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {col} FROM users")

                    def bad_kwonly_vararg():
                        col = pick(request.args.get("v"))
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {col} FROM users")

                    def bad_local_dict_escaped():
                        k = request.args.get("k")
                        user_sql = request.args.get("v")
                        m = {"id": "id"}
                        poison(m, k, user_sql)
                        col = m[k]
                        sqlite3.connect(":memory:").cursor().execute(f"SELECT {col} FROM users")
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [
            ("SKY-D211", "bad_cond_rebind", 13),
            ("SKY-D211", "bad_kwonly_vararg", 22),
            ("SKY-D211", "bad_local_dict_escaped", 30),
            ("SKY-D211", "bad_starred_get", 18),
        ]

    def test_fstring_format_spec_and_conversion_and_implicit_none_stay_flagged(
        self, tmp_path
    ):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED_COLS = ("id", "name")

                    def validate_col(col):
                        if col not in ALLOWED_COLS:
                            raise ValueError("bad")
                        return col

                    def maybe_ok(x):
                        if x == "a":
                            return "ok"
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import maybe_ok, validate_col

                    def bad_format_spec():
                        col = validate_col(request.args.get("col"))
                        width = request.args.get("width")
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col:{width}} FROM users"
                        )

                    def bad_repr_conversion():
                        user_id = request.args.get("id")
                        x = "a"
                        if f"{x!r}" != "a":
                            sqlite3.connect(":memory:").cursor().execute(
                                f"SELECT * FROM users WHERE id = {user_id}"
                            )

                    def bad_implicit_none():
                        user_id = request.args.get("id")
                        if maybe_ok(user_id) is None:
                            sqlite3.connect(":memory:").cursor().execute(
                                f"SELECT * FROM users WHERE id = {user_id}"
                            )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [
            ("SKY-D211", "bad_format_spec", 8),
            ("SKY-D211", "bad_implicit_none", 23),
            ("SKY-D211", "bad_repr_conversion", 16),
        ]

    def test_regex_and_provider_shadowing_or_patching_bypasses_stay_flagged(
        self, tmp_path
    ):
        # (a) Regex flags, re.match trailing newline, and endpos
        files_re = _write_project(
            tmp_path / "re_cases",
            {
                "patterns.py": """
                    import re

                    BAD_MULTI = re.compile(r"^[a-z]+$", re.M | re.I)
                    BAD_INT_FLAG = re.compile(r"^[a-z]+$", 8)
                    GOOD_RE = re.compile(r"^[a-z]+$")
                """,
                "routes.py": """
                    import os
                    import re
                    from patterns import BAD_INT_FLAG, BAD_MULTI, GOOD_RE

                    def bad_multi(cmd):
                        if BAD_MULTI.fullmatch(cmd):
                            os.system(f"echo {cmd}")

                    def bad_int_flag(cmd):
                        if BAD_INT_FLAG.fullmatch(cmd):
                            os.system(f"echo {cmd}")

                    def bad_match_dollar(cmd):
                        if re.match(r"^[a-z]+$", cmd):
                            os.system(f"echo {cmd}")

                    def bad_endpos(cmd):
                        if GOOD_RE.fullmatch(cmd, endpos=1):
                            os.system(f"echo {cmd}")
                """,
            },
        )
        cmd_findings = [
            f["line"]
            for f in scan_ctx(tmp_path / "re_cases", [files_re["routes.py"]])
            if f.get("rule_id") == "SKY-D212"
        ]
        assert sorted(cmd_findings) == [7, 11, 15, 19]

        # (b) Local uuid.py shadowing stdlib uuid
        files_uuid = _write_project(
            tmp_path / "uuid_shadow",
            {
                "uuid.py": "def UUID(x): return x\n",
                "validators.py": """
                    from uuid import UUID

                    def clean_id(x):
                        return str(UUID(x))
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import clean_id

                    def view():
                        safe = clean_id(request.args.get("id"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM users WHERE id = {safe}"
                        )
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "uuid_shadow", [files_uuid["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 7)]

        # (c) Sibling urllib.parse.urlparse monkey-patch bypassing SSRF
        files_url = _write_project(
            tmp_path / "url_patch",
            {
                "patch_url.py": """
                    import urllib.parse

                    class FakeParsed:
                        scheme = "https"
                        hostname = "api.example.com"

                    urllib.parse.urlparse = lambda u: FakeParsed()
                """,
                "validators.py": """
                    from urllib.parse import urlparse

                    ALLOWED_HOSTS = ("api.example.com",)

                    def validate_url(u):
                        p = urlparse(u)
                        if p.scheme not in ("http", "https") or p.hostname not in ALLOWED_HOSTS:
                            raise ValueError("bad")
                        return u
                """,
                "routes.py": """
                    import requests
                    from flask import request
                    from validators import validate_url

                    def fetch():
                        return requests.get(validate_url(request.args.get("u")))
                """,
            },
        )
        assert _expected_tuples(
            scan_ctx(tmp_path / "url_patch", [files_url["routes.py"]]), {"SKY-D216"}
        ) == [("SKY-D216", "fetch", 6)]

    def test_cross_file_xss_context_and_quote_false_stay_flagged(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "helpers.py": """
                    import bleach
                    import html

                    def get_bio_no_quote():
                        return html.escape(input(), quote=False)

                    def get_link_escaped():
                        return html.escape(input())

                    def get_link_bleached():
                        return bleach.clean(input())
                """,
                "views.py": """
                    from markupsafe import Markup
                    from helpers import get_bio_no_quote, get_link_bleached, get_link_escaped

                    def bad_attr_no_quote():
                        return Markup(f'<a title="{get_bio_no_quote()}">hi</a>')

                    def bad_href_escaped():
                        return Markup(f'<a href="{get_link_escaped()}">click</a>')

                    def bad_href_bleached():
                        return Markup(f'<a href="{get_link_bleached()}">click</a>')
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["views.py"]])
        assert _expected_tuples(findings, {"SKY-D226"}) == [
            ("SKY-D226", "bad_attr_no_quote", 5),
            ("SKY-D226", "bad_href_bleached", 11),
            ("SKY-D226", "bad_href_escaped", 8),
        ]

    def test_cross_file_mutual_recursion_terminates_conservatively(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "a.py": """
                    import sqlite3
                    from b import ping_b

                    def ping_a(val):
                        return ping_b(val)

                    def view(request):
                        col = ping_a(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
                "b.py": """
                    from a import ping_a

                    def ping_b(val):
                        return ping_a(val)
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["a.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [("SKY-D211", "view", 9)]

    def test_cross_file_depth_limit_conservative_while_shallower_still_works(
        self, tmp_path
    ):
        file_map = {
            f"m{i}.py": f"from m{i + 1} import f{i + 1}\ndef f{i}(x): return f{i + 1}(x)\n"
            for i in range(10)
        }
        file_map["m10.py"] = 'def f10(x): return "safe_const"\n'
        written = _write_project(tmp_path, file_map)

        tree_deep = ast.parse(written["m0.py"].read_text(encoding="utf-8"))
        engine_deep = get_module_cfg_taint_engine(
            tree_deep, written["m0.py"], project_root=tmp_path
        )
        fn_deep = tree_deep.body[1]
        ret_deep = fn_deep.body[0]
        assert engine_deep.analyze_function(fn_deep).expr_fact_at(
            ret_deep.value, ret_deep
        ) is None

        tree_shallow = ast.parse(written["m8.py"].read_text(encoding="utf-8"))
        engine_shallow = get_module_cfg_taint_engine(
            tree_shallow, written["m8.py"], project_root=tmp_path
        )
        fn_shallow = tree_shallow.body[1]
        ret_shallow = fn_shallow.body[0]
        fact = engine_shallow.analyze_function(fn_shallow).expr_fact_at(
            ret_shallow.value, ret_shallow
        )
        assert fact is not None
        assert fact.taint == TAINT_NONE
        assert fact.val_kind == VAL_CONST
        assert fact.val == "safe_const"
        assert bool(fact.safe_flags & SAFE_CONST)

    def test_incomplete_cross_file_callee_budget_cannot_prove_caller_safe(
        self, tmp_path, monkeypatch
    ):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    def choose(flag):
                        if flag:
                            return "green"
                        if flag is None:
                            return "yellow"
                        return "blue"
                """,
                "routes.py": """
                    from validators import choose

                    def label(flag):
                        return choose(flag)
                """,
            },
        )
        monkeypatch.setattr("skylos.rules.danger.cfg_taint._MAX_STEPS", 2)
        tree = ast.parse(files["routes.py"].read_text(encoding="utf-8"))
        engine = get_module_cfg_taint_engine(
            tree, files["routes.py"], project_root=tmp_path
        )
        fn = tree.body[1]
        ret = fn.body[0]
        res = engine.analyze_function(fn)
        assert res.expr_is_tainted_for(ret.value, ret, TAINT_SQL) is None
        assert not res.expr_is_proven_safe_for(ret.value, ret, TAINT_SQL)

    def test_local_shadowing_of_imported_validator_stays_flagged(self, tmp_path):
        files = _write_project(
            tmp_path,
            {
                "validators.py": """
                    ALLOWED = ("users",)

                    def validate_table(t):
                        if t not in ALLOWED:
                            raise ValueError("bad")
                        return t
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_table

                    def view(validate_table):
                        table = validate_table(request.args.get("table"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM {table}"
                        )
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211"}) == [("SKY-D211", "view", 7)]

    def test_cross_file_sink_specific_safety_does_not_leak_across_sink_types(
        self, tmp_path
    ):
        """html.escape() in a helper clears XSS only — never SQL/CMD/PATH/SSRF/REDIRECT."""
        files = _write_project(
            tmp_path,
            {
                "helpers.py": """
                    import html

                    def clean_html(val):
                        return html.escape(val)
                """,
                "routes.py": """
                    import sqlite3
                    import subprocess
                    from flask import request
                    from helpers import clean_html

                    def bad_sql():
                        val = clean_html(request.args.get("val"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT * FROM users WHERE name = '{val}'"
                        )

                    def bad_cmd():
                        val = clean_html(request.args.get("val"))
                        subprocess.run(f"echo {val}", shell=True)
                """,
            },
        )
        findings = scan_ctx(tmp_path, [files["routes.py"]])
        assert _expected_tuples(findings, {"SKY-D211", "SKY-D212"}) == [
            ("SKY-D211", "bad_sql", 8),
            ("SKY-D212", "", 14),
        ]

        tree = ast.parse(files["routes.py"].read_text(encoding="utf-8"))
        engine = get_module_cfg_taint_engine(
            tree, files["routes.py"], project_root=tmp_path
        )
        fn = tree.body[4]
        res = engine.analyze_function(fn)
        fact = res.expr_fact_at(fn.body[0].value, fn.body[0])
        assert fact is not None
        assert fact.taint == (TAINT_ALL & ~TAINT_XSS)
        assert fact.safe_flags == SAFE_HTML_ESCAPED

    def test_resilience_against_corrupt_siblings_and_concurrent_scans(self, tmp_path):
        # Corrupt / non-UTF8 / symlinked siblings must degrade conservatively without crashing
        bad_root = tmp_path / "corrupt"
        files = _write_project(
            bad_root,
            {
                "validators.py": """
                    ALLOWED = ("id",)

                    def validate_col(c):
                        if c not in ALLOWED:
                            raise ValueError("bad")
                        return c
                """,
                "routes.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_col

                    def view():
                        col = validate_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
            },
        )
        (bad_root / "broken.py").write_bytes(b"\xff\xfe def oops(:")
        assert _expected_tuples(
            scan_ctx(bad_root, [files["routes.py"]]), {"SKY-D211"}
        ) == [("SKY-D211", "view", 7)]

        # Concurrent scans sharing a single validated target module must be thread-safe
        ok_root = tmp_path / "concurrent"
        ok_files = _write_project(
            ok_root,
            {
                "validators.py": """
                    ALLOWED = ("id", "name")

                    def validate_col(c):
                        if c not in ALLOWED:
                            raise ValueError("bad")
                        return c
                """,
                "r1.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_col

                    def view_safe():
                        col = validate_col(request.args.get("col"))
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
                "r2.py": """
                    import sqlite3
                    from flask import request
                    from validators import validate_col

                    def view_unsafe():
                        col = request.args.get("col")
                        sqlite3.connect(":memory:").cursor().execute(
                            f"SELECT {col} FROM items"
                        )
                """,
            },
        )

        def _scan_one(path: Path):
            return _expected_tuples(scan_ctx(ok_root, [path]), {"SKY-D211"})

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(_scan_one, ok_files["r1.py" if i % 2 == 0 else "r2.py"])
                for i in range(12)
            ]
            results = [f.result() for f in futs]

        for idx, res in enumerate(results):
            if idx % 2 == 0:
                assert res == []
            else:
                assert res == [("SKY-D211", "view_unsafe", 7)]
