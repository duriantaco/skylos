"""Tests for multi-format, refactor-aware test coverage ingestion and gating."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from skylos.config import load_config
from skylos.core.gate_outcome import FAILED, INCOMPLETE, PASSED, evaluate_gate
from skylos.coverage import (
    REASON_FILE_RENAME,
    REASON_MOVED_BLOCK,
    REASON_SAME_LOGIC,
    REASON_SYMBOL_MOVED,
    evaluate_test_coverage,
    parse_coverage_reports,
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


def test_parsers_lcov_cobertura_jacoco_go_opencover_and_merge(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")
    (tmp_path / "src" / "ui.ts").write_text("export const a = 1;\nexport const b = 2;\n", encoding="utf-8")
    (tmp_path / "src" / "main" / "java" / "com" / "acme").mkdir(parents=True)
    (tmp_path / "src" / "main" / "java" / "com" / "acme" / "Svc.java").write_text(
        "class Svc {}\n", encoding="utf-8"
    )
    (tmp_path / "go.mod").write_text("module github.com/acme/demo\n", encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "worker.go").write_text("package pkg\nfunc f() {}\n", encoding="utf-8")
    (tmp_path / "Api.cs").write_text("class Api {}\n", encoding="utf-8")

    lcov = tmp_path / "lcov.info"
    lcov.write_text(
        "TN:\n"
        f"SF:{tmp_path / 'src' / 'ui.ts'}\n"
        "DA:1,3\n"
        "DA:2,0\n"
        "end_of_record\n",
        encoding="utf-8",
    )

    cobertura = tmp_path / "cobertura.xml"
    cobertura.write_text(
        '<?xml version="1.0"?>\n'
        "<coverage>\n"
        "  <sources><source>src</source></sources>\n"
        "  <packages><package><classes>\n"
        '    <class filename="app.py"><lines>\n'
        '      <line number="1" hits="2"/>\n'
        '      <line number="2" hits="0"/>\n'
        '      <line number="3" hits="1"/>\n'
        "    </lines></class>\n"
        "  </classes></package></packages>\n"
        "</coverage>\n",
        encoding="utf-8",
    )

    jacoco = tmp_path / "jacoco.xml"
    jacoco.write_text(
        '<?xml version="1.0"?>\n'
        '<report name="demo">\n'
        '  <package name="com/acme">\n'
        '    <sourcefile name="Svc.java">\n'
        '      <line nr="1" mi="0" ci="4"/>\n'
        '      <line nr="2" mi="3" ci="0"/>\n'
        "    </sourcefile>\n"
        "  </package>\n"
        "</report>\n",
        encoding="utf-8",
    )

    go_cov = tmp_path / "coverage.out"
    go_cov.write_text(
        "mode: set\n"
        "github.com/acme/demo/pkg/worker.go:1.1,2.10 2 1\n"
        "github.com/acme/demo/pkg/worker.go:3.1,3.10 1 0\n",
        encoding="utf-8",
    )

    opencover = tmp_path / "opencover.xml"
    opencover.write_text(
        '<?xml version="1.0"?>\n'
        "<CoverageSession><Modules><Module>\n"
        f'  <Files><File uid="1" fullPath="{tmp_path / "Api.cs"}"/></Files>\n'
        "  <Classes><Class><Methods><Method><SequencePoints>\n"
        '    <SequencePoint vc="5" sl="1" fileid="1"/>\n'
        '    <SequencePoint vc="0" sl="2" fileid="1"/>\n'
        "  </SequencePoints></Method></Methods></Class></Classes>\n"
        "</Module></Modules></CoverageSession>\n",
        encoding="utf-8",
    )

    # Second LCOV covers previously uncovered line 2 of ui.ts to verify merge semantics.
    lcov_extra = tmp_path / "lcov-e2e.info"
    lcov_extra.write_text(
        "SF:src/ui.ts\nDA:2,1\nend_of_record\n",
        encoding="utf-8",
    )

    parsed = parse_coverage_reports(
        [lcov, lcov_extra, cobertura, jacoco, go_cov, opencover], tmp_path
    )

    assert parsed.errors == []
    assert set(parsed.formats) == {
        "lcov",
        "cobertura",
        "jacoco",
        "go-coverprofile",
        "opencover",
    }
    assert parsed.files["src/ui.ts"].lines == {1: 3, 2: 1}
    assert parsed.files["src/app.py"].lines == {1: 2, 2: 0, 3: 1}
    assert parsed.files["src/main/java/com/acme/Svc.java"].lines == {1: 4, 2: 0}
    assert parsed.files["pkg/worker.go"].lines == {1: 1, 2: 1, 3: 0}
    assert parsed.files["Api.cs"].lines == {1: 5, 2: 0}


def test_xml_doctype_rejected_fail_closed(tmp_path: Path):
    evil = tmp_path / "evil.xml"
    evil.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE coverage SYSTEM "http://127.0.0.1/xxe">\n'
        "<coverage/>\n",
        encoding="utf-8",
    )
    report = evaluate_test_coverage([evil], tmp_path, min_coverage=50.0)
    assert report["complete"] is False
    assert report["status"] == "incomplete"
    assert any("DOCTYPE" in err for err in report["errors"])

    outcome = evaluate_gate({"test_coverage": report}, {})
    assert outcome.verdict == INCOMPLETE
    assert outcome.exit_code() == 2


def test_refactor_aware_exempts_moved_python_function_and_passes_gate(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "src" / "legacy.py").write_text(
        "def compute_tax(amount, rate):\n"
        "    subtotal = amount * rate\n"
        "    rounded = round(subtotal, 2)\n"
        "    fee = 1.5 if rounded > 10 else 0.0\n"
        "    total = rounded + fee\n"
        "    return total\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Move compute_tax verbatim into src/billing.py (uncovered legacy function)
    # and add a brand-new covered function compute_discount.
    (repo / "src" / "legacy.py").write_text("# moved to billing.py\n", encoding="utf-8")
    (repo / "src" / "billing.py").write_text(
        "def compute_tax(amount, rate):\n"
        "    subtotal = amount * rate\n"
        "    rounded = round(subtotal, 2)\n"
        "    fee = 1.5 if rounded > 10 else 0.0\n"
        "    total = rounded + fee\n"
        "    return total\n"
        "\n"
        "\n"
        "def compute_discount(amount):\n"
        "    if amount <= 0:\n"
        "        return 0\n"
        "    return amount * 0.1\n",
        encoding="utf-8",
    )

    lcov = repo / "lcov.info"
    lcov.write_text(
        "SF:src/billing.py\n"
        "DA:1,0\nDA:2,0\nDA:3,0\nDA:4,0\nDA:5,0\nDA:6,0\n"
        "DA:9,1\nDA:10,1\nDA:11,1\nDA:12,1\n"
        "end_of_record\n",
        encoding="utf-8",
    )

    aware = evaluate_test_coverage(
        [lcov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )
    strict_raw = evaluate_test_coverage(
        [lcov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=False,
    )

    # Sonar-style raw mode fails (4/10 = 40.0%); refactor-aware mode passes (4/4 = 100.0%).
    assert strict_raw["status"] == "fail"
    assert strict_raw["new_code"]["percent"] == 40.0

    assert aware["status"] == "pass"
    assert aware["new_code"]["percent"] == 100.0
    assert aware["new_code"]["raw_percent"] == 40.0
    assert aware["new_code"]["exempted_refactor_lines"] == 6
    assert REASON_SYMBOL_MOVED in aware["new_code"]["refactor_breakdown"]

    assert evaluate_gate({"test_coverage": aware}, {}).verdict == PASSED
    assert evaluate_gate({"test_coverage": strict_raw}, {}).verdict == FAILED


def test_copy_paste_without_deletion_is_never_exempted(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "src").mkdir()
    body = (
        "def helper(x):\n"
        "    a = x + 1\n"
        "    b = a * 2\n"
        "    c = b - 3\n"
        "    return c\n"
    )
    (repo / "src" / "a.py").write_text(body, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    # Duplicate into b.py WITHOUT deleting from a.py -> must NOT be exempted.
    (repo / "src" / "b.py").write_text(body, encoding="utf-8")

    lcov = repo / "lcov.info"
    lcov.write_text(
        "SF:src/b.py\nDA:1,0\nDA:2,0\nDA:3,0\nDA:4,0\nDA:5,0\nend_of_record\n",
        encoding="utf-8",
    )

    report = evaluate_test_coverage(
        [lcov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )

    assert report["status"] == "fail"
    assert report["new_code"]["exempted_refactor_lines"] == 0
    assert report["new_code"]["percent"] == 0.0


def test_file_rename_exempts_unchanged_lines_only(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "pkg").mkdir()
    (repo / "pkg" / "old.go").write_text(
        "package pkg\n"
        "func a() int {\n"
        "    x := 1\n"
        "    y := 2\n"
        "    z := x + y\n"
        "    return z\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    _git(repo, "mv", "pkg/old.go", "pkg/renamed.go")
    (repo / "pkg" / "renamed.go").write_text(
        "package pkg\n"
        "func a() int {\n"
        "    x := 1\n"
        "    y := 2\n"
        "    z := x + y\n"
        "    return z\n"
        "}\n"
        "func b() int {\n"
        "    return 42\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "pkg/renamed.go")

    go_cov = repo / "coverage.out"
    go_cov.write_text(
        "mode: set\n"
        "pkg/renamed.go:2.1,6.2 4 0\n"
        "pkg/renamed.go:8.1,9.13 2 1\n",
        encoding="utf-8",
    )

    # Default git diff already skips unchanged renamed lines.
    report = evaluate_test_coverage(
        [go_cov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )
    assert report["status"] == "pass"
    assert report["new_code"]["covered"] == 2
    assert report["new_code"]["total"] == 2

    # When CI passes whole-file changed ranges for a renamed file, refactor-aware
    # exemption still recognizes the git rename and exempts the 5 unchanged lines.
    whole_file_report = evaluate_test_coverage(
        [go_cov],
        repo,
        diff_base="main",
        changed_ranges=[{"file": "pkg/renamed.go", "start": 1, "end": 10}],
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )
    assert whole_file_report["status"] == "pass"
    assert whole_file_report["new_code"]["exempted_refactor_lines"] == 5
    assert REASON_FILE_RENAME in whole_file_report["new_code"]["refactor_breakdown"]
    assert whole_file_report["new_code"]["covered"] == 2
    assert whole_file_report["new_code"]["total"] == 2


def test_moved_block_exempts_cross_language_go_refactor(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "pkg").mkdir()
    (repo / "pkg" / "one.go").write_text(
        "package pkg\n"
        "func Keep() int { return 1 }\n"
        "func MoveMe(a int) int {\n"
        "    x := a + 10\n"
        "    y := x * 3\n"
        "    return y - 1\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "two.go").write_text("package pkg\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "pkg" / "one.go").write_text(
        "package pkg\nfunc Keep() int { return 1 }\n", encoding="utf-8"
    )
    (repo / "pkg" / "two.go").write_text(
        "package pkg\n"
        "func MoveMe(a int) int {\n"
        "    x := a + 10\n"
        "    y := x * 3\n"
        "    return y - 1\n"
        "}\n",
        encoding="utf-8",
    )

    go_cov = repo / "coverage.out"
    go_cov.write_text("mode: set\npkg/two.go:2.1,5.16 4 0\n", encoding="utf-8")

    report = evaluate_test_coverage(
        [go_cov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )

    assert report["status"] == "pass"
    assert report["new_code"]["total"] == 0
    assert report["new_code"]["exempted_refactor_lines"] == 4
    assert REASON_MOVED_BLOCK in report["new_code"]["refactor_breakdown"]


def test_same_logic_local_rename_is_exempted(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "calc.py").write_text(
        "def total(price, qty):\n"
        "    raw = price * qty\n"
        "    tax = raw * 0.1\n"
        "    return raw + tax\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "calc.py").write_text(
        "def total(price, qty):\n"
        '    """Compute total price with tax."""\n'
        "    subtotal = price * qty\n"
        "    vat = subtotal * 0.1\n"
        "    return subtotal + vat\n",
        encoding="utf-8",
    )

    lcov = repo / "lcov.info"
    lcov.write_text(
        "SF:calc.py\nDA:1,0\nDA:3,0\nDA:4,0\nDA:5,0\nend_of_record\n",
        encoding="utf-8",
    )

    report = evaluate_test_coverage(
        [lcov],
        repo,
        diff_base="main",
        min_new_coverage=80.0,
        min_new_lines=1,
        refactor_aware=True,
    )

    assert report["status"] == "pass"
    assert report["new_code"]["exempted_refactor_lines"] == 3
    assert REASON_SAME_LOGIC in report["new_code"]["refactor_breakdown"]


def test_min_new_lines_floor_and_coverage_exclusions(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "migrations").mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "app.py").write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")
    (repo / "migrations" / "0001.py").write_text("a = 1\nb = 2\n", encoding="utf-8")

    lcov = repo / "lcov.info"
    lcov.write_text(
        "SF:app.py\nDA:1,1\nDA:2,0\nDA:3,0\nend_of_record\n"
        "SF:migrations/0001.py\nDA:1,0\nDA:2,0\nend_of_record\n",
        encoding="utf-8",
    )

    report = evaluate_test_coverage(
        [lcov],
        repo,
        diff_base="main",
        exclude=["**/migrations/**"],
        min_new_coverage=80.0,
        min_new_lines=20,
    )

    assert report["excluded_files_count"] == 1
    assert report["overall"]["total"] == 3
    assert report["new_code"]["total"] == 2
    assert report["new_code"]["below_min_new_lines"] is True
    assert report["status"] == "pass"


def test_config_sanitizes_test_coverage_section(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        "[tool.skylos.test_coverage]\n"
        'reports = ["coverage.xml"]\n'
        'exclude = ["**/migrations/**"]\n'
        "refactor_aware = false\n"
        "min_new_lines = 5\n\n"
        "[tool.skylos.gate]\n"
        "min_new_coverage = 85.0\n"
        "min_coverage = 75.0\n",
        encoding="utf-8",
    )

    cfg = load_config(tmp_path)
    assert cfg["test_coverage"] == {
        "reports": ["coverage.xml"],
        "exclude": ["**/migrations/**"],
        "refactor_aware": False,
        "min_new_lines": 5,
    }
    assert cfg["gate"]["min_new_coverage"] == 85.0
    assert cfg["gate"]["min_coverage"] == 75.0


def test_cli_scan_coverage_report_and_gate_end_to_end(tmp_path: Path, capsys, monkeypatch):
    import sys

    from skylos.cli import main

    repo = _init_repo(tmp_path)
    (repo / "mod.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "mod.py").write_text(
        "def a():\n    return 1\n\ndef b(x):\n    y = x + 1\n    return y\n",
        encoding="utf-8",
    )
    lcov = repo / "lcov.info"
    lcov.write_text(
        "SF:mod.py\nDA:1,1\nDA:2,1\nDA:4,0\nDA:5,0\nDA:6,0\nend_of_record\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            str(repo),
            "--diff",
            "main",
            "--gate",
            "--coverage-report",
            str(lcov),
            "--min-new-coverage",
            "80",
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
    assert payload["test_coverage"]["status"] == "fail"
    assert payload["test_coverage"]["new_code"]["percent"] == 0.0
    assert payload["gate"]["passed"] is False
    assert any("New-code test coverage" in r for r in payload["gate"]["reasons"])


def _run_coverage_gate(monkeypatch, target: Path, *args: str) -> int:
    import sys

    from skylos.cli import main

    monkeypatch.setattr(
        sys,
        "argv",
        ["skylos", str(target), "--gate", "--no-upload", "--format", "json-ci", *args],
    )
    with pytest.raises(SystemExit) as exc:
        main()
    return exc.value.code


@pytest.mark.parametrize("diff_flag", ["--diff", "--diff-base"])
def test_cli_subproject_uses_repo_relative_coverage_paths(
    tmp_path, capsys, monkeypatch, diff_flag
):
    repo = _init_repo(tmp_path)
    service = repo / "service"
    service.mkdir()
    for folder in (repo, service):
        (folder / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", "app.py", "service/app.py")
    _git(repo, "commit", "-m", "base")
    for folder in (repo, service):
        (folder / "app.py").write_text("def value():\n    return 2\n", encoding="utf-8")
    (service / "coverage.info").write_text(
        "SF:app.py\nDA:2,0\nend_of_record\nSF:../app.py\nDA:2,1\nend_of_record\n",
        encoding="utf-8",
    )

    exit_code = _run_coverage_gate(
        monkeypatch,
        service,
        diff_flag,
        "main",
        "--coverage-report",
        "coverage.info",
        "--min-new-coverage",
        "90",
        "--min-new-lines",
        "0",
    )
    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    report = payload["test_coverage"]
    assert report["overall"]["total"] == 1
    assert report["new_code"]["uncovered_files"][0]["file"] == "service/app.py"
    assert payload["gate"]["verdict"] == "failed"


def test_cli_uses_inherited_base_coverage_policy_for_subproject(
    tmp_path, capsys, monkeypatch
):
    repo = _init_repo(tmp_path)
    service = repo / "service"
    service.mkdir()
    config = repo / "skylos.toml"
    config.write_text(
        '[test_coverage]\nreports = ["coverage.info"]\nmin_new_lines = 0\n'
        "[gate]\nmin_new_coverage = 90\n",
        encoding="utf-8",
    )
    (service / "skylos.toml").write_text(
        "[test_coverage]\nrefactor_aware = false\n", encoding="utf-8"
    )
    source = service / "app.py"
    source.write_text("def value():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", "skylos.toml", "service")
    _git(repo, "commit", "-m", "base")
    config.write_text(
        '[test_coverage]\nexclude = ["app.py"]\n[gate]\nmin_new_coverage = 0\n',
        encoding="utf-8",
    )
    source.write_text("def value():\n    return 2\n", encoding="utf-8")
    (service / "coverage.info").write_text(
        "SF:app.py\nDA:2,0\nend_of_record\n", encoding="utf-8"
    )

    assert _run_coverage_gate(monkeypatch, service, "--diff", "main") == 1
    report = json.loads(capsys.readouterr().out)["test_coverage"]
    assert report["thresholds"]["min_new_coverage"] == 90
    assert report["thresholds"]["min_new_lines"] == 0
    assert report["new_code"]["refactor_aware"] is False
    assert report["new_code"]["uncovered"] == 1


@pytest.mark.parametrize("content", [None, "SF:app.py\nDA:1,broken\nend_of_record\n"])
def test_cli_gate_with_configured_report_requires_usable_evidence(
    tmp_path, capsys, monkeypatch, content
):
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
    (repo / "skylos.toml").write_text(
        '[test_coverage]\nreports = ["coverage.info"]\n', encoding="utf-8"
    )
    if content is not None:
        (repo / "coverage.info").write_text(content, encoding="utf-8")

    assert _run_coverage_gate(monkeypatch, repo) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["gate"]["verdict"] == "incomplete"
    assert payload["test_coverage"]["errors"]


def test_cli_gate_rejects_invalid_configured_threshold(tmp_path, capsys, monkeypatch):
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
    (repo / "skylos.toml").write_text(
        '[gate]\nmin_coverage = "80%"\n', encoding="utf-8"
    )

    assert _run_coverage_gate(monkeypatch, repo) == 2
    assert (
        "gate.min_coverage must be a number between 0 and 100" in capsys.readouterr().err
    )
