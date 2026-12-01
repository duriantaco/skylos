"""Differential fuzzing & minimal counterexample shrinking tests for Rust vs Python parity.

The shrinker and determinism tests always run (even when ``skylos_fast`` is not
compiled locally) by testing against injected faulty-accelerator oracles. When
``skylos_fast`` IS installed (e.g. in ``.github/workflows/parity.yml``), the
live Rust-vs-Python differential fuzz suites run and automatically shrink any
mismatch down to the smallest counterexample.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO / "scripts"))

import diff_fuzz_rust_vs_python as df  # noqa: E402


# ---------------------------------------------------------------------------
# Always-on tests: shrinker correctness + Python reference invariance
# ---------------------------------------------------------------------------


def test_cycle_shrinker_reduces_noisy_graph_to_minimal_self_loop():
    """An injected accelerator that drops self-loops shrinks a 10-node graph to 1 node, 1 edge."""
    noisy = df.CycleGraph(
        modules=tuple(f"mod_{i}" for i in range(10)),
        edges=(
            ("mod_0", "mod_1"),
            ("mod_1", "mod_2"),
            ("mod_2", "mod_0"),
            ("mod_3", "mod_4"),
            ("mod_4", "mod_5"),
            ("mod_5", "mod_6"),
            ("mod_7", "mod_7"),  # The bug triggers here.
            ("mod_8", "mod_9"),
            ("mod_9", "mod_3"),
        ),
    )

    def buggy_rust(g: df.CycleGraph):
        # Bug: ignores self-loops.
        no_self = df.CycleGraph(
            modules=g.modules, edges=tuple((u, v) for u, v in g.edges if u != v)
        )
        return df.py_find_cycles(no_self)

    minimal = df.shrink_cycle_graph(
        noisy, lambda g: df.py_find_cycles(g) != buggy_rust(g)
    )
    assert minimal.modules == ("m0",)
    assert minimal.edges == (("m0", "m0"),)


def test_cycle_shrinker_reduces_noisy_graph_to_minimal_3_cycle():
    """An injected accelerator that misses cycles of length >= 3 shrinks to a 3-node triangle."""

    def buggy_rust(g: df.CycleGraph):
        return [c for c in df.py_find_cycles(g) if len(c) < 3]

    failure = df.fuzz_cycles(df.py_find_cycles, buggy_rust, trials=100, seed=7)
    assert failure is not None
    assert len(failure.minimal.modules) == 3
    assert len(failure.minimal.edges) == 3
    assert "3 node(s), 3 edge(s)" in failure.summary


def test_python_cycle_finder_is_order_invariant_across_150_random_graphs():
    """Shuffling module and edge order must never change Python's cycle output."""
    rng = random.Random(123)
    for _ in range(150):
        g = df.generate_cycle_graph(rng, min_nodes=2, max_nodes=8)
        rev = df.CycleGraph(modules=tuple(reversed(g.modules)), edges=tuple(reversed(g.edges)))
        assert df.py_find_cycles(g) == df.py_find_cycles(rev)


def test_coupling_shrinker_reduces_multi_class_drift_to_minimal_snippet():
    """An injected coupling bug on `list[T]` annotations shrinks to <= 2 classes."""

    def buggy_rust_coupling(source: str):
        # Bug: ignores `list[...]` field annotations (treats them as `int`).
        fixed = "\n".join(
            line.split(": list[", 1)[0] + ": int" if ": list[" in line else line
            for line in source.splitlines()
        )
        return df.py_coupling_from_source(fixed or "pass\n")

    failure = df.fuzz_coupling(
        df.py_coupling_from_source, buggy_rust_coupling, trials=80, seed=11
    )
    assert failure is not None
    assert len(failure.minimal) <= 2
    assert ": list[" in df.render_coupling_program(failure.minimal)


def test_discovery_shrinker_reduces_case_sensitivity_bug_to_single_file():
    """An injected case-sensitive extension bug (.PY missed) shrinks to 1 file."""

    def buggy_rust_discover(root: str, extensions: list[str], exclude_dirs: list[str]):
        # Bug: forgets `.lower()` on file suffixes.
        ext_set = {"." + e for e in extensions}
        exclude_set = set(exclude_dirs)
        found = set()
        for dirpath, dirnames, filenames in __import__("os").walk(root):
            dirnames[:] = [d for d in dirnames if d not in exclude_set]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.suffix in ext_set:
                    found.add(str(fpath))
        return found

    failure = df.fuzz_discovery(
        df.py_discover_files, buggy_rust_discover, trials=80, seed=5
    )
    assert failure is not None
    assert len(failure.minimal.files) == 1
    assert failure.minimal.files[0].endswith(".PY")
    assert failure.minimal.excludes == ()


def test_deadcode_graph_shrinker_reduces_reachability_bug_to_minimal_chain(tmp_path):
    """An injected bug that fails to follow cross-module calls shrinks to 2 nodes."""
    # Exact reachability oracle vs buggy oracle that ignores cross-module edges.
    def exact_dead(g: df.DeadCodeGraph) -> set[tuple[str, str]]:
        adj = {(f.module, f.name): f.calls for f in g.funcs}
        seen = {(f.module, f.name) for f in g.funcs if f.is_entrypoint}
        stack = list(seen)
        while stack:
            cur = stack.pop()
            for nxt in adj.get(cur, ()):
                if nxt in adj and nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return set(adj) - seen

    def buggy_dead(g: df.DeadCodeGraph) -> set[tuple[str, str]]:
        adj = {
            (f.module, f.name): tuple(c for c in f.calls if c[0] == f.module)
            for f in g.funcs
        }
        seen = {(f.module, f.name) for f in g.funcs if f.is_entrypoint}
        stack = list(seen)
        while stack:
            cur = stack.pop()
            for nxt in adj.get(cur, ()):
                if nxt in adj and nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return set(adj) - seen

    rng = random.Random(19)
    found = None
    for _ in range(100):
        g = df.generate_deadcode_graph(rng, min_mods=2, max_mods=3)
        if exact_dead(g) != buggy_dead(g):
            found = df.shrink_deadcode_graph(
                g, lambda cand: exact_dead(cand) != buggy_dead(cand)
            )
            break
    assert found is not None
    assert len(found.funcs) == 2
    assert len(found.modules) == 2
    # Also verify the shrunk minimal graph renders valid Python modules.
    df.render_deadcode_package(found, tmp_path)
    for mod in found.modules:
        src = (tmp_path / f"{mod}.py").read_text(encoding="utf-8")
        compile(src, f"{mod}.py", "exec")


# ---------------------------------------------------------------------------
# Live Rust vs Python differential fuzz suites (run when skylos_fast is built)
# ---------------------------------------------------------------------------


def test_live_rust_vs_python_cycles_differential_fuzz():
    skylos_fast = pytest.importorskip("skylos_fast")
    failure = df.fuzz_cycles(
        df.py_find_cycles,
        lambda g: skylos_fast.find_cycles(list(g.edges), list(g.modules)),
        trials=300,
        seed=42,
    )
    assert failure is None, failure.summary


def test_live_rust_vs_python_coupling_differential_fuzz():
    skylos_fast = pytest.importorskip("skylos_fast")
    failure = df.fuzz_coupling(
        df.py_coupling_from_source,
        lambda s: df._normalize_coupling(skylos_fast.analyze_coupling(s, "fuzz.py")),
        trials=100,
        seed=42,
    )
    assert failure is None, failure.summary


def test_live_rust_vs_python_discovery_differential_fuzz():
    skylos_fast = pytest.importorskip("skylos_fast")
    failure = df.fuzz_discovery(
        df.py_discover_files,
        skylos_fast.discover_files,
        trials=80,
        seed=42,
    )
    assert failure is None, failure.summary
