"""A caller and its helpers cannot be removed independently."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.engines.go_runner import run_go_engine_for_module
from skylos.visitors.languages.go import clear_go_cache
from test.fixture_paths import write_fixture


@pytest.mark.parametrize("missing", [True, False])
def test_internal_entry_owns_only_its_resolved_dependencies(tmp_path, missing):
    write_fixture(tmp_path, "go.mod", "module example.org/demo\n\ngo 1.22\n")
    write_fixture(
        tmp_path,
        "main.go",
        'package main\nimport "example.org/demo/internal/cache"\n'
        "func main() { cache.Current() }\n",
    )
    optional = 'import "example.invalid/events"\n' if missing else ""
    callback = "events.On(func() { go s.start() })" if missing else "go s.start()"
    write_fixture(
        tmp_path,
        "internal/cache/entry.go",
        "package cache\n"
        + optional
        + """
type Store struct{}
type Other struct{}
func (s Store) Obsolete() { prepare(); prepare(); """
        + callback
        + """ }
func (s Store) Another() { prepare() }
func (s Store) start() {}
func (s Other) start() {}
func prepare() {}
func Current() { active() }
func active() {}
func Alpha() { Beta() }
func Beta() { Alpha() }
func Self() { Self() }
func NotACall() { prepare := func() {}; prepare() }
""",
    )
    clear_go_cache()
    native = run_go_engine_for_module(tmp_path)
    defs = {d["name"]: d for d in native["symbols"]["defs"]}
    prefix = "internal/cache."
    assert defs[prefix + "Store.Obsolete"].get("dead_helpers") == [
        prefix + "Store.start",
        prefix + "prepare",
    ]
    assert defs[prefix + "Store.Another"].get("dead_helpers") == [prefix + "prepare"]
    assert defs[prefix + "prepare"]["reachability"] == "unreachable"
    for name in ("Alpha", "Beta", "Self", "NotACall", "Current"):
        assert not defs[prefix + name].get("dead_helpers")
    report = json.loads(
        analyze(
            str(tmp_path),
            grep_cache=False,
            enable_danger=False,
            enable_quality=False,
            enable_secrets=False,
        )
    )
    assert not report.get("analysis_errors")
    findings = {r["full_name"]: r for r in report["unused_functions"]}
    assert set(findings) == {
        prefix + name
        for name in (
            "Store.Obsolete",
            "Store.Another",
            "Other.start",
            "Alpha",
            "Beta",
            "Self",
            "NotACall",
        )
    }
    assert any(
        "Store.start" in reason and "prepare" in reason
        for reason in findings[prefix + "Store.Obsolete"]["why_unused"]
    )
