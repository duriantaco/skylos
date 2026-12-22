"""Leading UTF-8 BOM in cleanup planning, edits, comparison and context."""

from __future__ import annotations

import io
import json
import os
from hashlib import sha256

import pytest

from skylos.cleanup import build_cleanup_plan
from skylos.cleanup_checks import changed_lines, compare_cleanup_behavior
from skylos.cleanup_context import build_cleanup_context
from skylos.cleanup_execution import apply_cleanup_edit, plan_cleanup_edit
from skylos.cleanup_identity import source_anchor_digest, source_anchor_from_text
from skylos.commands.cleanup_cmd import _scan, run_cleanup_command

BOM = "\ufeff"
GUARDED_WRITES = os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
WRITE_ERROR = "safe cleanup writes are unavailable on this platform"


def _task(root, source, rule="SKY-U002"):
    (root / "app.py").write_bytes(source.encode("utf-8"))
    report = _scan(root, root, None)
    queue = build_cleanup_plan(report, project_root=root, all_advice=True, top=None)
    assert queue["status"] == "ready", queue["limitations"]
    matches = [
        item
        for item in queue["tasks"] + queue["advisories"]
        if item["file"] == "app.py" and item["rule_id"] == rule
    ]
    assert len(matches) == 1, queue
    return {**matches[0], "baseline_report": report}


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
    snapshot = source_anchor_from_text(finding, BOM + plain)
    assert snapshot is not None
    assert snapshot == source_anchor_from_text(finding, plain)
    assert sha256(snapshot.encode("utf-8")).hexdigest() == anchored


def test_changed_lines_ignores_only_the_leading_bom():
    retained = "# retained comment\nanswer = 42\n"
    before = BOM + "import math\n" + retained
    assert changed_lines(before, BOM + retained) == []
    assert changed_lines(before, BOM + retained.replace("42", "43")) == [2]
    assert changed_lines(BOM + "s = 'a'\n", BOM + "s = 'a\ufeff'\n") == [1]


def _assert_writes_unavailable(task, root):
    path = root / "app.py"
    before = path.read_bytes()
    with pytest.raises(ValueError, match=WRITE_ERROR):
        plan_cleanup_edit(task, root)
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("rule", "declaration"),
    [
        ("SKY-U002", "import math"),
        ("SKY-U001", "def unused(): pass"),
    ],
)
def test_deletion_checks_new_encoding_declarations(tmp_path, rule, declaration):
    source = BOM + declaration + "\n# coding: ascii\nprint('ready')\n"
    compile(source.encode("utf-8"), "app.py", "exec")
    task = _task(tmp_path, source, rule)
    if not GUARDED_WRITES:
        _assert_writes_unavailable(task, tmp_path)
        return
    with pytest.raises(ValueError, match="encoding declaration"):
        plan_cleanup_edit(task, tmp_path)
    assert (tmp_path / "app.py").read_bytes() == source.encode("utf-8")

    valid = source.replace("ascii", "utf-8")
    task = _task(tmp_path, valid, rule)
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_replacement"] == BOM + "# coding: utf-8\nprint('ready')\n"
    compile(edit["_replacement"].encode("utf-8"), "app.py", "exec")


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_import_preview_and_apply_keep_a_leading_bom(tmp_path, newline):
    source = BOM + "import math" + newline + "answer = 42" + newline
    task = _task(tmp_path, source)
    assert task["source_anchor"] is not None
    if not GUARDED_WRITES:
        _assert_writes_unavailable(task, tmp_path)
        return
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_source"] == source
    assert edit["_replacement"] == BOM + "answer = 42" + newline
    assert edit["source_sha256"] == sha256(source.encode("utf-8")).hexdigest()
    assert f"-{BOM}import math" in edit["patch"]
    assert (tmp_path / "app.py").read_bytes() == source.encode("utf-8")
    receipt = apply_cleanup_edit(edit, tmp_path)
    assert receipt["status"] == "applied_unverified"
    assert receipt["behavior"]["status"] == "skipped"
    assert (tmp_path / "app.py").read_bytes() == (BOM + "answer = 42" + newline).encode(
        "utf-8"
    )


def test_function_and_l038_previews_keep_a_leading_bom(tmp_path):
    source = BOM + "def unused():\n    return 1\n\nanswer = 42\n"
    task = _task(tmp_path, source, "SKY-U001")
    if not GUARDED_WRITES:
        _assert_writes_unavailable(task, tmp_path)
        return
    edit = plan_cleanup_edit(task, tmp_path)
    assert edit["_replacement"].startswith(BOM)
    assert edit["_replacement"].count(BOM) == 1
    assert "def unused" not in edit["_replacement"]
    assert "answer = 42" in edit["_replacement"]

    source = BOM + 'def render(value):\n    return f"result {str(value):>10}"\n'
    task = _task(tmp_path, source, "SKY-L038")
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
    original = (BOM + "import math\nprint('ready')\n").encode("utf-8")
    file.write_bytes(original)
    args = [str(tmp_path), "--format", "json"]
    if not GUARDED_WRITES:
        args.append("--no-state")
    output = io.StringIO()
    code = run_cleanup_command(args, stdout=output)
    plan = json.loads(output.getvalue())
    assert code == 0, plan
    task = next(task for task in plan["tasks"] if task["rule_id"] == "SKY-U002")
    assert task["source_anchor"] is not None
    output = io.StringIO()
    code = run_cleanup_command(
        [*args, "--task", task["id"], "--apply"],
        stdout=output,
    )
    receipt = json.loads(output.getvalue())
    if not GUARDED_WRITES:
        assert code == 2, receipt
        assert receipt["status"] == "incomplete"
        assert any(WRITE_ERROR in item for item in receipt["limitations"])
        assert file.read_bytes() == original
        return
    assert code == 0, receipt
    assert receipt["execution"]["status"] == "applied_unverified"
    assert receipt["execution"]["rescan"]["status"] == "passed"
    assert file.read_bytes() == (BOM + "print('ready')\n").encode("utf-8")


def test_context_parses_python_with_a_leading_bom(tmp_path):
    (tmp_path / "app.py").write_bytes(
        (BOM + "def process():\n    return 1\n").encode("utf-8")
    )
    (tmp_path / "caller.py").write_bytes(
        (BOM + "from app import process\n\ndef run():\n    return process()\n").encode(
            "utf-8"
        )
    )
    task = {
        "id": "task",
        "file": "app.py",
        "line": 1,
        "name": "process",
        "source_sha256": sha256((tmp_path / "app.py").read_bytes()).hexdigest(),
    }
    context = build_cleanup_context([task], tmp_path)
    assert context["limitations"] == []
    (impact,) = context["impact"]["tasks"]
    assert impact["resolution"] == "static_symbol"
    assert {row["file"] for row in impact["callers"]} == {"caller.py"}
    assert any(row["file"] == "caller.py" for row in context["candidate_callers"])
    imports = {row["file"]: row["imports"] for row in context["imports"]}
    assert imports["caller.py"] == ["from app import process"]
    assert any(row["file"] == "app.py" for row in context["files"])
