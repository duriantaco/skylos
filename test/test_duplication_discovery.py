from __future__ import annotations

import errno
import json
import subprocess
import sys
from pathlib import Path

import pytest

from skylos.duplication import DuplicationOptions, discovery, evaluate_duplication

_SOURCE = """def order_total(amount, shipping):
    subtotal = amount + shipping
    tax = subtotal * 0.08
    discount = amount * 0.1
    adjustment = max(0, discount - tax)
    due = subtotal + tax - adjustment
    return round(due, 2)
"""
_OPTIONS = DuplicationOptions(min_lines=5, min_tokens=20)


def _init_git(root: Path) -> None:
    subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)


def _write_source(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_SOURCE, encoding="utf-8")


@pytest.mark.parametrize("force_include", [False, True])
def test_cli_gate_respects_gitignore_and_path_filters(
    tmp_path, monkeypatch, capsys, force_include
):
    from skylos.cli import main

    _init_git(tmp_path)
    (tmp_path / ".gitignore").write_text("buildcache/\n", encoding="utf-8")
    for rel in ("app.py", "buildcache/clone.py", "examples/clone.py"):
        _write_source(tmp_path / rel)

    argv = [
        "skylos",
        str(tmp_path),
        "--gate",
        "--no-upload",
        "--format",
        "json-ci",
        "--max-duplication",
        "0",
        "--duplication-min-lines",
        "5",
        "--duplication-min-tokens",
        "20",
        "--exclude",
        "examples",
    ]
    if force_include:
        argv += ["--include-folder", "buildcache"]
    monkeypatch.setattr(sys, "argv", argv)
    if force_include:
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
    else:
        main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["gate"]["exit_code"] == int(force_include)
    assert payload["duplication"]["overall"]["files_analyzed"] == 1 + int(force_include)


@pytest.mark.parametrize("include_tests", [False, True])
def test_subproject_test_paths_are_relative_to_the_service(tmp_path, include_tests):
    _init_git(tmp_path)
    service = tmp_path / "services" / "api"
    _write_source(service / "app.py")
    _write_source(service / "tests" / "helper.py")

    report = evaluate_duplication(
        service,
        scan_paths=(service,),
        max_duplication=0,
        options=DuplicationOptions(
            min_lines=5, min_tokens=20, include_tests=include_tests
        ),
    )

    assert report["status"] == ("fail" if include_tests else "pass")
    assert report["overall"]["files_analyzed"] == (2 if include_tests else 1)


@pytest.mark.parametrize("ignored", [False, True])
def test_unreadable_directory_is_incomplete_when_in_scope(
    tmp_path, monkeypatch, ignored
):
    _init_git(tmp_path)
    _write_source(tmp_path / "app.py")
    (tmp_path / "locked").mkdir()
    if ignored:
        (tmp_path / ".gitignore").write_text("locked/\n", encoding="utf-8")

    def walk(target, *, onerror):
        yield str(target), ["locked"], ["app.py"]
        onerror(
            PermissionError(errno.EACCES, "Permission denied", str(target / "locked"))
        )

    monkeypatch.setattr(discovery.os, "walk", walk)
    report = evaluate_duplication(tmp_path, max_duplication=0, options=_OPTIONS)

    assert report["status"] == ("pass" if ignored else "incomplete")
    assert report["overall"]["files_analyzed"] == 1
    assert bool(report["errors"]) is not ignored


def test_source_limit_applies_after_file_filtering_and_is_reported(
    tmp_path, monkeypatch
):
    for index in range(4):
        (tmp_path / f"asset-{index}.txt").write_text("asset", encoding="utf-8")
    for rel in ("source.py", "twin.py"):
        _write_source(tmp_path / rel)

    monkeypatch.setattr(discovery, "_MAX_SCAN_FILES", 2)
    complete = evaluate_duplication(tmp_path, max_duplication=0, options=_OPTIONS)
    assert complete["status"] == "fail"
    assert complete["overall"]["files_analyzed"] == 2

    monkeypatch.setattr(discovery, "_MAX_SCAN_FILES", 1)
    partial = evaluate_duplication(tmp_path, max_duplication=0, options=_OPTIONS)
    assert partial["status"] == "incomplete"
    assert "1-source-file limit" in partial["errors"][0]
