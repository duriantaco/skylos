"""Leading UTF-8 BOM in cleanup planning, edits, comparison and context."""

from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import io
import json

import pytest

from skylos.cleanup_checks import compare_cleanup_behavior
from skylos.cleanup_context import build_cleanup_context
from skylos.cleanup_execution import apply_cleanup_edit, plan_cleanup_edit
from skylos.cleanup_identity import source_anchor_digest, source_anchor_from_text
from skylos.commands.cleanup_cmd import run_cleanup_command

BOM = "\ufeff"


def _report(root, **sections):
    return {
        "quality": [],
        "analysis_errors": [],
        "analysis_summary": {
            "total_files": 1,
            "grade_categories": ["quality", "ai_defects", "dead_code"],
            "comparison_scope": {"scan_path": str(root), "excluded_folders": []},
            "ai_verification": {"state": "complete"},
        },
        **sections,
    }


def _task(root, source, *, rule="SKY-U002", line=1, name="math", column=None):
    path = root / "app.py"
    path.write_bytes(source.encode("utf-8"))
    finding = {
        "rule_id": rule,
        "file": str(path),
        "line": line,
        "name": name,
        "severity": "LOW",
    }
    if column is not None:
        finding["col"] = column
    section = (
        "unused_imports"
        if rule == "SKY-U002"
        else "unused_functions"
        if rule == "SKY-U001"
        else "quality"
    )
    return {
        "id": "task-1",
        "rule_id": rule,
        "file": "app.py",
        "line": line,
        "name": name,
        "category": "dead_code" if rule.startswith("SKY-U") else "quality",
        "finding": finding,
        "source_sha256": sha256(path.read_bytes()).hexdigest(),
        "source_anchor": source_anchor_digest(finding, root),
        "scope": {
            "target": str(root),
            "project_root": str(root),
            "config_digest": "fixed",
        },
        "_baseline_report": _report(root, **{section: [deepcopy(finding)]}),
    }


def test_source_anchor_ignores_a_leading_utf8_bom(tmp_path):
    plain = "import math\nanswer = 42\n"
    finding = {
        "rule_id": "SKY-U002",
        "file": "app.py",
        "line": 1,
        "name": "math",
        "severity": "LOW",
    }
    (tmp_path / "app.py").write_bytes((BOM + plain).encode("utf-8"))
    (tmp_path / "plain.py").write_bytes(plain.encode("utf-8"))
    anchored = source_anchor_digest(finding, tmp_path)
    assert anchored is not None
    assert anchored == source_anchor_digest({**finding, "file": "plain.py"}, tmp_path)
    assert source_anchor_from_text(finding, BOM + plain) == source_anchor_from_text(
        finding, plain
    )


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_import_preview_and_apply_keep_a_leading_bom(tmp_path, newline):
    source = BOM + "import math" + newline + "answer = 42" + newline
    task = _task(tmp_path, source)
    assert task["source_anchor"] is not None
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_source"] == source
    assert edit["_replacement"] == BOM + "answer = 42" + newline
    assert edit["source_sha256"] == sha256(source.encode("utf-8")).hexdigest()
    assert f"-{BOM}import math" in edit["patch"]
    assert (tmp_path / "app.py").read_bytes() == source.encode("utf-8")
    receipt = apply_cleanup_edit(edit, tmp_path)
    assert receipt["status"] == "applied_unverified"
    assert receipt["behavior"]["status"] == "skipped"
    assert (tmp_path / "app.py").read_bytes() == (
        BOM + "answer = 42" + newline
    ).encode("utf-8")


def test_function_and_l038_previews_keep_a_leading_bom(tmp_path):
    source = BOM + "def unused():\n    return 1\n\nanswer = 42\n"
    task = _task(tmp_path, source, rule="SKY-U001", name="unused")
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_replacement"].startswith(BOM)
    assert edit["_replacement"].count(BOM) == 1
    assert "def unused" not in edit["_replacement"]
    assert "answer = 42" in edit["_replacement"]

    source = BOM + 'def render(value):\n    return f"result {str(value):>10}"\n'
    task = _task(
        tmp_path, source, rule="SKY-L038", line=2, name="str() in f-string", column=21
    )
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_source"] == source
    assert edit["_replacement"] == (
        BOM + 'def render(value):\n    return f"result {value!s:>10}"\n'
    )


def test_behavior_model_parses_sources_with_a_leading_bom():
    same = compare_cleanup_behavior(
        "app.py",
        BOM + "def f(x):\n    return x\n",
        BOM + "def f(x):\n    result = x\n    return result\n",
    )
    assert same["status"] == "passed"
    different = compare_cleanup_behavior(
        "app.py",
        BOM + "def f(x):\n    return x\n",
        BOM + "def f(x):\n    return 42\n",
    )
    assert different["status"] == "failed"


def test_real_cleanup_roundtrip_preserves_a_leading_bom(tmp_path):
    file = tmp_path / "app.py"
    file.write_bytes((BOM + "import math\nprint('ready')\n").encode("utf-8"))
    output = io.StringIO()
    code = run_cleanup_command([str(tmp_path), "--format", "json"], stdout=output)
    plan = json.loads(output.getvalue())
    assert code == 0, plan
    task = next(task for task in plan["tasks"] if task["rule_id"] == "SKY-U002")
    assert task["source_anchor"] is not None
    output = io.StringIO()
    code = run_cleanup_command(
        [str(tmp_path), "--task", task["id"], "--apply", "--format", "json"],
        stdout=output,
    )
    receipt = json.loads(output.getvalue())
    assert code == 0, receipt
    assert receipt["execution"]["status"] == "applied_unverified"
    assert receipt["execution"]["rescan"]["status"] == "passed"
    assert file.read_bytes() == (BOM + "print('ready')\n").encode("utf-8")


def test_context_parses_python_with_a_leading_bom(tmp_path):
    (tmp_path / "app.py").write_bytes(
        (BOM + "def process():\n    return 1\n").encode("utf-8")
    )
    (tmp_path / "caller.py").write_bytes(
        (BOM + "from app import process\nresult = process()\n").encode("utf-8")
    )
    task = {
        "id": "task",
        "file": "app.py",
        "line": 1,
        "name": "process",
        "rule_id": "SKY-U001",
    }
    context = build_cleanup_context([task], tmp_path)
    assert context["limitations"] == []
    assert any(row["file"] == "caller.py" for row in context["candidate_callers"])
    imports = {row["file"]: row["imports"] for row in context["imports"]}
    assert imports["caller.py"] == ["from app import process"]
    assert any(row["file"] == "app.py" for row in context["files"])
