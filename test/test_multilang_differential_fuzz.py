"""Tests for the multi-language differential fuzzer & minimal-graph shrinker."""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO / "scripts"))

import diff_fuzz_languages as dfl  # noqa: E402
import diff_fuzz_rust_vs_python as df  # noqa: E402


@pytest.mark.parametrize("language", dfl.SUPPORTED_LANGUAGES)
def test_renderer_generates_valid_structured_files_for_every_language(tmp_path, language):
    rng = random.Random(42)
    graph = df.generate_deadcode_graph(rng, min_mods=2, max_mods=3)
    files = dfl.render_graph_for_language(graph, tmp_path, language)

    assert files, f"No files generated for {language}"
    combined = "\n".join(files.values())
    for fn in graph.funcs:
        assert fn.name in combined, f"Missing function {fn.name} in rendered {language}"
    if language == "python":
        for rel, src in files.items():
            compile(src, rel, "exec")


@pytest.mark.parametrize("language", dfl.SUPPORTED_LANGUAGES)
def test_oracle_fuzzer_shrinks_injected_fp_to_minimal_program(language):
    """A scanner that blindly flags every function shrinks an FP down to 1 entrypoint function."""

    def overly_aggressive_scanner(root: Path) -> set[str]:
        # Flags every function matching `fn_pkg_*` regardless of reachability.
        found: set[str] = set()
        for path in root.rglob("*"):
            if path.is_file():
                found.update(re.findall(r"\bfn_pkg_\d+_\d+\b", path.read_text(encoding="utf-8")))
        return found

    failure = dfl.fuzz_language_against_oracle(
        language, overly_aggressive_scanner, mode="fp", trials=25, seed=3
    )
    assert failure is not None
    assert len(failure.minimal_graph.funcs) == 1
    assert failure.minimal_graph.funcs[0].is_entrypoint is True
    assert failure.expected_dead == ()
    assert len(failure.actual_dead) == 1
    assert f"[{language}]" in failure.summary


@pytest.mark.parametrize("language", dfl.SUPPORTED_LANGUAGES)
def test_oracle_fuzzer_shrinks_injected_fn_to_single_dead_function(language):
    """A scanner that reports nothing shrinks an FN down to 1 unreachable function."""

    def blind_scanner(_root: Path) -> set[str]:
        return set()

    failure = dfl.fuzz_language_against_oracle(
        language, blind_scanner, mode="fn", trials=25, seed=3
    )
    assert failure is not None
    assert len(failure.minimal_graph.funcs) == 1
    assert failure.minimal_graph.funcs[0].is_entrypoint is False
    assert len(failure.expected_dead) == 1
    assert failure.actual_dead == ()


@pytest.mark.parametrize("language", ("python", "typescript", "go", "java", "rust"))
def test_differential_old_vs_new_shrinks_regression_to_minimal_counterexample(language):
    """Comparing an old exact scanner vs a regressed new scanner shrinks to a 1-or-2-node repro."""
    fn_re = re.compile(r"\bfn_pkg_\d+_\d+\b")

    def old_scanner(root: Path) -> set[str]:
        # Simulates a scanner that flags functions whose name appears only once (definition only).
        counts: dict[str, int] = {}
        for path in root.rglob("*"):
            if path.is_file():
                for name in fn_re.findall(path.read_text(encoding="utf-8")):
                    counts[name] = counts.get(name, 0) + 1
        return {name for name, c in counts.items() if c == 1}

    def regressed_new_scanner(root: Path) -> set[str]:
        # Regression: drops dead functions ending with `_1` (false negative regression).
        return {name for name in old_scanner(root) if not name.endswith("_1")}

    failure = dfl.fuzz_language_differential(
        language, old_scanner, regressed_new_scanner, trials=40, seed=9
    )
    assert failure is not None
    assert failure.mode == "differential"
    assert len(failure.minimal_graph.funcs) == 1
    assert failure.expected_dead[0].endswith("_1")
    assert failure.actual_dead == ()


def test_rendered_python_entrypoint_can_start_across_module_cycle(tmp_path):
    graph = df.DeadCodeGraph(
        ("pkg_0", "pkg_1"),
        (
            df.FuncNode("pkg_0", "start", (("pkg_1", "ready"),), True),
            df.FuncNode("pkg_0", "helper"),
            df.FuncNode("pkg_1", "ready"),
            df.FuncNode("pkg_1", "unused", (("pkg_0", "helper"),)),
        ),
    )
    dfl.render_graph_for_language(graph, tmp_path, "python")
    result = subprocess.run(
        [sys.executable, "-E", "-B", "pkg_0.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_java_graph_methods_are_callable_within_package(tmp_path):
    graph = df.DeadCodeGraph(
        ("pkg_0", "pkg_1"),
        (
            df.FuncNode("pkg_0", "start", (("pkg_1", "helper"),), True),
            df.FuncNode("pkg_1", "helper"),
        ),
    )
    files = dfl.render_graph_for_language(graph, tmp_path, "java")
    assert files["Pkg1.java"].startswith("public class Pkg1")
    assert "    static int helper()" in files["Pkg1.java"]
    assert "Pkg1.helper();" in files["Pkg0.java"]
    assert "Pkg0.start();" in files["Main.java"]


@pytest.mark.parametrize(
    ("summary", "errors", "message"),
    [
        ({"total_files": 1}, [{"kind": "syntax_error"}], "did not complete"),
        (
            {"total_files": 1, "analysis_coverage": {"status": "partial"}},
            [],
            "did not complete",
        ),
        ({"total_files": 0}, [], "analyzed 0 of 1"),
    ],
)
def test_cli_rejects_incomplete_or_empty_scan(
    tmp_path, monkeypatch, summary, errors, message
):
    (tmp_path / "pkg_0.py").write_text("pass\n", encoding="utf-8")
    payload = {
        "analysis_summary": summary,
        "analysis_errors": errors,
        "unused_functions": [],
    }
    monkeypatch.setattr(
        dfl.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            [], 0, json.dumps(payload), ""
        ),
    )
    scan = dfl._cli_scan_unused_functions(["skylos"], 40)
    with pytest.raises(dfl.ScanError, match=message):
        scan(tmp_path)


def test_oracle_shrinker_keeps_the_original_mismatch(monkeypatch):
    graph = df.DeadCodeGraph(
        ("pkg_0",),
        (
            df.FuncNode("pkg_0", "start", is_entrypoint=True),
            df.FuncNode("pkg_0", "other"),
        ),
    )
    monkeypatch.setattr(dfl, "generate_deadcode_graph", lambda *args, **kwargs: graph)

    def scan(root):
        source = (root / "pkg_0.py").read_text(encoding="utf-8")
        if "def other()" not in source:
            return set()
        if "    start()" in source:
            return {"start", "other"}
        return set()

    failure = dfl.fuzz_language_against_oracle("python", scan, mode="both", trials=1)
    assert failure is not None
    assert "start" in failure.actual_dead
    assert "start" not in failure.expected_dead


def test_differential_scanners_receive_independent_source_trees():
    def old_scan(root):
        (root / "scanner-cache").touch()
        return set()

    def new_scan(root):
        assert not (root / "scanner-cache").exists()
        return set()

    assert dfl.fuzz_language_differential("python", old_scan, new_scan, trials=1) is None


def test_deadcode_graph_shrinking_respects_evaluation_budget():
    graph = df.generate_deadcode_graph(random.Random(42))
    candidates = []

    def agrees(candidate):
        candidates.append(candidate)
        return False

    assert df.shrink_deadcode_graph(graph, agrees, max_steps=1) == graph
    assert len(candidates) == 1
