"""Tests for cross-file imported bindings and typed web-framework sources in static_trace."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

from skylos.security.static_trace import attach_security_traces


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def test_cross_file_imported_value_traces_to_source(tmp_path):
    root = tmp_path.resolve()
    _write(
        root,
        "inputs.py",
        """
        import os

        RAW_FILTER = os.getenv("USER_FILTER")
        """,
    )
    _write(
        root,
        "db.py",
        """
        import sqlite3
        from inputs import RAW_FILTER

        def fetch():
            conn = sqlite3.connect(":memory:")
            return conn.execute(f"SELECT * FROM users WHERE name = {RAW_FILTER}")
        """,
    )
    findings = [
        {
            "rule_id": "SKY-D211",
            "file": str(root / "db.py"),
            "line": 6,
            "message": "SQL injection",
        }
    ]
    attach_security_traces(findings, project_root=root)
    trace = findings[0]["metadata"]["security_trace"]
    assert trace["status"] == "source_to_sink"
    step_files = {step["file"] for step in trace["steps"]}
    assert "inputs.py" in step_files
    assert "db.py" in step_files
    assert any(step["kind"] == "source" and step["file"] == "inputs.py" for step in trace["steps"])


def test_typed_django_and_fastapi_request_sources_produce_source_to_sink(tmp_path):
    root = tmp_path.resolve()
    _write(
        root,
        "django_views.py",
        """
        import sqlite3
        from django.http import HttpRequest

        def search(request: HttpRequest):
            term = request.GET.get("q")
            conn = sqlite3.connect(":memory:")
            return conn.execute(f"SELECT * FROM items WHERE name = {term}")
        """,
    )
    _write(
        root,
        "fastapi_views.py",
        """
        import os
        from fastapi import Request

        def run(request: Request):
            target = request.query_params.get("host")
            return os.system("ping -c 1 " + target)
        """,
    )
    findings = [
        {
            "rule_id": "SKY-D211",
            "file": str(root / "django_views.py"),
            "line": 7,
            "message": "SQL injection",
        },
        {
            "rule_id": "SKY-D212",
            "file": str(root / "fastapi_views.py"),
            "line": 6,
            "message": "OS command injection",
        },
    ]
    attach_security_traces(findings, project_root=root)

    django_trace = findings[0]["metadata"]["security_trace"]
    fastapi_trace = findings[1]["metadata"]["security_trace"]
    assert django_trace["status"] == "source_to_sink"
    assert any("Django" in s["message"] for s in django_trace["steps"] if s["kind"] == "source")
    assert fastapi_trace["status"] == "source_to_sink"
    assert any("FastAPI" in s["message"] for s in fastapi_trace["steps"] if s["kind"] == "source")


def test_local_shadowed_django_module_is_not_treated_as_framework_source(tmp_path):
    root = tmp_path.resolve()
    _write(root, "django/http.py", "class HttpRequest:\n    GET = {}\n")
    _write(
        root,
        "views.py",
        """
        import sqlite3
        from django.http import HttpRequest

        def search(request: HttpRequest):
            term = request.GET.get("q")
            conn = sqlite3.connect(":memory:")
            return conn.execute(f"SELECT * FROM items WHERE name = {term}")
        """,
    )
    findings = [
        {
            "rule_id": "SKY-D211",
            "file": str(root / "views.py"),
            "line": 7,
            "message": "SQL injection",
        }
    ]
    attach_security_traces(findings, project_root=root)
    trace = findings[0]["metadata"]["security_trace"]
    assert not any("Django" in s["message"] for s in trace["steps"] if s["kind"] == "source")
