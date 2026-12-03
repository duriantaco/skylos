"""Tests for multi-language code duplication (CPD) and New-Code gating."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from skylos.config import ConfigError, load_config
from skylos.core.gate_outcome import FAILED, INCOMPLETE, PASSED, evaluate_gate
from skylos.coverage.refactor import REASON_SYMBOL_MOVED
from skylos.duplication import (
    DuplicationOptions,
    evaluate_duplication,
    find_duplicates,
    tokenize_source,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    return repo


def _ts_handler(name: str, extra: str = "") -> str:
    return (
        f"export function {name}(items: number[], discount: number): number {{\n"
        "  let subtotal = 0;\n"
        "  for (const item of items) {\n"
        "    if (item > 0) {\n"
        "      subtotal += item * 1.08;\n"
        "    }\n"
        "  }\n"
        "  const capped = Math.min(discount, 0.5);\n"
        "  const net = subtotal * (1 - capped);\n"
        "  const rounded = Math.round(net * 100) / 100;\n"
        f"{extra}"
        "  return rounded > 0 ? rounded : 0;\n"
        "}\n"
    )


def test_multi_language_cpd_detects_ts_go_java_and_ignores_imports_comments(tmp_path: Path):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "cart.ts").write_text(
        "import { a } from './a';\n"
        "import { b } from './b';\n"
        "// Original billing calculation\n"
        + _ts_handler("calcCart"),
        encoding="utf-8",
    )
    (tmp_path / "web" / "invoice.ts").write_text(
        "import { x } from './x';\n"
        "/* Copied with different comment style */\n"
        + _ts_handler("calcInvoice"),
        encoding="utf-8",
    )

    go_body = (
        "package billing\n\n"
        "import (\n"
        '    "fmt"\n'
        '    "math"\n'
        ")\n\n"
        "func Compute(values []float64, rate float64) float64 {\n"
        "    total := 0.0\n"
        "    for _, v := range values {\n"
        "        if v > 0 {\n"
        "            total += v * rate\n"
        "        }\n"
        "    }\n"
        "    adj := math.Round(total*100) / 100\n"
        '    fmt.Println("computed", adj)\n'
        "    if adj < 0 {\n"
        "        return 0\n"
        "    }\n"
        "    return adj\n"
        "}\n"
    )
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.go").write_text(go_body, encoding="utf-8")
    (tmp_path / "pkg" / "b.go").write_text(go_body, encoding="utf-8")

    # Distinct Java file with shared imports only must NOT be flagged.
    (tmp_path / "java").mkdir()
    shared_imports = "\n".join(f"import java.util.List{i};" for i in range(15))
    (tmp_path / "java" / "One.java").write_text(
        shared_imports + "\nclass One { int x() { return 1; } }\n", encoding="utf-8"
    )
    (tmp_path / "java" / "Two.java").write_text(
        shared_imports + "\nclass Two { String y() { return \"ok\"; } }\n", encoding="utf-8"
    )

    report = evaluate_duplication(
        tmp_path,
        max_duplication=10.0,
        options=DuplicationOptions(min_lines=8, min_tokens=30),
    )

    assert report["complete"] is True
    assert report["status"] == "fail"
    assert report["overall"]["files_analyzed"] == 6
    assert report["overall"]["duplicated_lines"] > 0
    families = {block["family"] for block in report["blocks"]}
    assert "ecmascript" in families
    assert "go" in families
    assert "java" not in families

    outcome = evaluate_gate({"duplication": report}, {})
    assert outcome.verdict == FAILED
    assert outcome.exit_code() == 1
    assert any("web/cart.ts" in d or "pkg/a.go" in d for d in outcome.reasons[0].details)


def test_intra_file_duplication_and_type2_identifier_normalization():
    py_source = (
        "def process_orders(orders, tax):\n"
        "    total = 0\n"
        "    for item in orders:\n"
        "        if item > 0:\n"
        "            total += item * tax\n"
        "    fee = 2.5 if total > 50 else 0\n"
        "    result = round(total + fee, 2)\n"
        "    if result < 0:\n"
        "        return 0\n"
        "    return result\n\n"
        "def process_invoices(invoices, rate):\n"
        "    sum_val = 0\n"
        "    for entry in invoices:\n"
        "        if entry > 0:\n"
        "            sum_val += entry * rate\n"
        "    charge = 2.5 if sum_val > 50 else 0\n"
        "    final = round(sum_val + charge, 2)\n"
        "    if final < 0:\n"
        "        return 0\n"
        "    return final\n"
    )

    strict_tok = tokenize_source("app.py", py_source, ignore_identifiers=False)
    type2_tok = tokenize_source("app.py", py_source, ignore_identifiers=True)
    assert strict_tok is not None and type2_tok is not None

    strict_res = find_duplicates([strict_tok], min_tokens=25, min_lines=8)
    type2_res = find_duplicates([type2_tok], min_tokens=25, min_lines=8)

    assert strict_res.blocks == []
    assert len(type2_res.blocks) == 1
    assert type2_res.blocks[0].file_a == "app.py"
    assert type2_res.blocks[0].file_b == "app.py"


def test_new_code_duplication_catches_copy_paste_but_exempts_moved_function(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "src").mkdir()
    shared_fn = (
        "def calculate_score(records, weight):\n"
        "    total = 0.0\n"
        "    for rec in records:\n"
        "        if rec > 0:\n"
        "            total += rec * weight\n"
        "    bonus = 5.0 if total > 100 else 1.0\n"
        "    adjusted = round(total + bonus, 2)\n"
        "    if adjusted < 0:\n"
        "        return 0.0\n"
        "    return adjusted\n"
    )
    # Pre-existing duplicate across legacy_a.py and legacy_b.py on main.
    (repo / "src" / "legacy_a.py").write_text(shared_fn, encoding="utf-8")
    (repo / "src" / "legacy_b.py").write_text(shared_fn, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    # Move legacy_b.py's function verbatim into src/moved.py and add unique new code.
    (repo / "src" / "legacy_b.py").write_text("# moved\n", encoding="utf-8")
    (repo / "src" / "moved.py").write_text(
        shared_fn
        + "\n\ndef unique_new_helper(a, b):\n"
        "    first = a + b\n"
        "    second = first * 3\n"
        "    return second - 7\n",
        encoding="utf-8",
    )

    aware = evaluate_duplication(
        repo,
        diff_base="main",
        max_new_duplication=3.0,
        options=DuplicationOptions(
            min_lines=8, min_tokens=25, min_new_lines=1, refactor_aware=True
        ),
    )
    raw = evaluate_duplication(
        repo,
        diff_base="main",
        max_new_duplication=3.0,
        options=DuplicationOptions(
            min_lines=8, min_tokens=25, min_new_lines=1, refactor_aware=False
        ),
    )

    assert raw["status"] == "fail"
    assert raw["new_code"]["percent"] > 50.0

    assert aware["status"] == "pass"
    assert aware["new_code"]["percent"] == 0.0
    assert aware["new_code"]["exempted_refactor_lines"] == 10
    assert REASON_SYMBOL_MOVED in aware["new_code"]["refactor_breakdown"]
    assert evaluate_gate({"duplication": aware}, {}).verdict == PASSED

    # Adding a second copy for the same deleted symbol is ambiguous (duplicate copy),
    # so neither copy is exempted and both count as duplicated new code.
    (repo / "src" / "copied.py").write_text(shared_fn, encoding="utf-8")
    ambiguous = evaluate_duplication(
        repo,
        diff_base="main",
        max_new_duplication=3.0,
        options=DuplicationOptions(
            min_lines=8, min_tokens=25, min_new_lines=1, refactor_aware=True
        ),
    )
    assert ambiguous["status"] == "fail"
    assert ambiguous["new_code"]["duplicated_lines"] == 20
    assert any(
        b["file_a"] == "src/copied.py" or b["file_b"] == "src/copied.py"
        for b in ambiguous["new_code"]["blocks"]
    )

    # Pure copy-paste on top of a clean commit (nothing deleted) flags exactly the 10 copied lines.
    _git(repo, "add", "src/legacy_b.py", "src/moved.py")
    _git(repo, "commit", "-m", "commit move")
    pure_copy = evaluate_duplication(
        repo,
        diff_base="HEAD",
        max_new_duplication=3.0,
        options=DuplicationOptions(
            min_lines=8, min_tokens=25, min_new_lines=1, refactor_aware=True
        ),
    )
    assert pure_copy["status"] == "fail"
    assert pure_copy["new_code"]["duplicated_lines"] == 10
    assert pure_copy["new_code"]["exempted_refactor_lines"] == 0


def test_pre_rounding_threshold_and_min_new_lines_floor_and_excludes(tmp_path: Path):
    (tmp_path / "generated").mkdir()
    dup_block = _ts_handler("handler")
    (tmp_path / "generated" / "a.ts").write_text(dup_block, encoding="utf-8")
    (tmp_path / "generated" / "b.ts").write_text(dup_block, encoding="utf-8")
    (tmp_path / "app.ts").write_text(
        dup_block
        + "\n"
        + "\n".join(f"export const v{i} = {i} * 2 + 1;" for i in range(400)),
        encoding="utf-8",
    )
    (tmp_path / "copy.ts").write_text(dup_block, encoding="utf-8")

    # Exclude generated/** so only app.ts & copy.ts count.
    report = evaluate_duplication(
        tmp_path,
        exclude=["**/generated/**"],
        max_duplication=5.0,
        options=DuplicationOptions(min_lines=8, min_tokens=30),
    )
    assert report["excluded_files_count"] == 2
    # 22 duplicated lines out of ~422 total (~5.21%) -> fails > 5.0%.
    assert report["status"] == "fail"

    # Pre-rounding check: duplicated/total = 22/422 = 5.21327% > 5.21% -> fails even though
    # a 1-decimal display says 5.2%.
    exact_pct = (report["overall"]["duplicated_lines"] * 100.0) / report["overall"]["total_lines"]
    border = evaluate_duplication(
        tmp_path,
        exclude=["**/generated/**"],
        max_duplication=exact_pct - 0.0001,
        options=DuplicationOptions(min_lines=8, min_tokens=30),
    )
    assert border["status"] == "fail"


def test_unreadable_source_fails_closed_when_gated(tmp_path: Path):
    (tmp_path / "bad.py").write_bytes(b"\xff\xfe\x00\x80\x81")
    report = evaluate_duplication(tmp_path, max_duplication=5.0)
    assert report["complete"] is False
    assert report["status"] == "incomplete"
    outcome = evaluate_gate({"duplication": report}, {})
    assert outcome.verdict == INCOMPLETE
    assert outcome.exit_code() == 2


def test_config_inheritance_and_invalid_threshold_raises_config_error(tmp_path: Path):
    parent = tmp_path / "repo"
    child = parent / "services" / "api"
    child.mkdir(parents=True)
    (parent / ".git").mkdir()
    (parent / "pyproject.toml").write_text(
        "[tool.skylos.duplication]\n"
        "min_lines = 12\n"
        'exclude = ["**/generated/**"]\n',
        encoding="utf-8",
    )
    (child / "skylos.toml").write_text(
        "[duplication]\n"
        "min_tokens = 60\n\n"
        "[gate]\n"
        "max_new_duplication = 3.0\n",
        encoding="utf-8",
    )

    cfg = load_config(child)
    assert cfg["duplication"]["min_lines"] == 12
    assert cfg["duplication"]["min_tokens"] == 60
    assert cfg["duplication"]["exclude"] == ["**/generated/**"]
    assert cfg["gate"]["max_new_duplication"] == 3.0

    from types import SimpleNamespace

    from skylos.duplication.cli import attach_duplication

    bad_args = SimpleNamespace(
        duplication=True,
        max_duplication=None,
        max_new_duplication=None,
        duplication_min_lines=None,
        duplication_min_tokens=None,
        min_new_lines=None,
        no_refactor_aware_duplication=False,
        gate=True,
        strict=False,
        path=[str(child)],
    )
    with pytest.raises(ConfigError, match="gate.max_duplication"):
        attach_duplication(
            {},
            bad_args,
            config={"gate": {"max_duplication": 150}},
            project_root=child,
        )


def test_cli_duplication_new_code_gate_end_to_end(tmp_path: Path, capsys, monkeypatch):
    from skylos.cli import main

    repo = _init_repo(tmp_path)
    block = _ts_handler("calc")
    (repo / "a.ts").write_text(block, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "b.ts").write_text(block, encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            str(repo),
            "--diff",
            "main",
            "--gate",
            "--max-new-duplication",
            "3",
            "--duplication-min-lines",
            "8",
            "--duplication-min-tokens",
            "25",
            "--min-new-lines",
            "1",
            "--format",
            "json",
        ],
    )
    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["duplication"]["status"] == "fail"
    assert payload["duplication"]["new_code"]["percent"] == 100.0
    assert payload["gate"]["passed"] is False
    assert any("New-code duplication" in r for r in payload["gate"]["reasons"])
