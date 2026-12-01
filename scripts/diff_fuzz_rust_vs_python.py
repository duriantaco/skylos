"""Differential fuzzer and minimal-counterexample shrinker for Rust vs Python parity.

Compares Skylos's optional Rust accelerator (``skylos_fast``) against the
reference Python implementations across shared-contract operations:

1. Import cycle detection (``find_cycles`` vs ``CircularDependencyAnalyzer._find_cycles_py``)
2. Python class coupling (``analyze_coupling`` vs ``skylos.rules.quality.coupling.analyze_coupling``)
3. Source-file discovery (``discover_files`` vs ``os.walk``)
4. Multi-module dead-code definition/reference graphs (shrinkable package generator)

When a disagreement is found, a shrinker tries removing nodes, edges, classes,
methods or files while the comparison still disagrees, within an evaluation budget.
"""

from __future__ import annotations

import argparse
import ast
import os
import random
import sys
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from skylos.analysis.circular_deps import CircularDependencyAnalyzer
from skylos.rules.quality.coupling import analyze_coupling as py_analyze_coupling

# ---------------------------------------------------------------------------
# 1. Cycle graph differential fuzzing + shrinking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CycleGraph:
    modules: tuple[str, ...]
    edges: tuple[tuple[str, str], ...]

    def size(self) -> tuple[int, int]:
        return (len(self.edges), len(self.modules))


@dataclass(frozen=True)
class DifferentialFailure:
    domain: str
    trial: int
    seed: int
    original: Any
    minimal: Any
    python_result: Any
    candidate_result: Any
    summary: str


def generate_cycle_graph(
    rng: random.Random, *, min_nodes: int = 2, max_nodes: int = 10
) -> CycleGraph:
    n = rng.randint(min_nodes, max_nodes)
    modules = [f"mod_{i}" for i in range(n)]
    edge_prob = rng.uniform(0.15, 0.55)
    edges: list[tuple[str, str]] = []
    for frm in modules:
        for to in modules:
            if frm == to and rng.random() > 0.08:
                continue
            if rng.random() < edge_prob:
                edges.append((frm, to))
    # Occasionally include duplicate edges or shuffled ordering to test determinism.
    if edges and rng.random() < 0.25:
        edges.append(rng.choice(edges))
    rng.shuffle(modules)
    rng.shuffle(edges)
    return CycleGraph(modules=tuple(modules), edges=tuple(edges))


def py_find_cycles(graph: CycleGraph) -> list[list[str]]:
    analyzer = CircularDependencyAnalyzer()
    for mod in graph.modules:
        analyzer.modules[mod] = f"{mod}.py"
    for frm, to in graph.edges:
        analyzer.dependencies[frm].add(to)
    return analyzer._find_cycles_py()


def _relabel_cycle_graph(graph: CycleGraph) -> CycleGraph:
    names = sorted(
        set(graph.modules) | {u for u, _ in graph.edges} | {v for _, v in graph.edges}
    )
    mapping = {name: f"m{i}" for i, name in enumerate(names)}
    modules = tuple(sorted({mapping[m] for m in graph.modules}))
    edges = tuple(sorted({(mapping[u], mapping[v]) for u, v in graph.edges}))
    return CycleGraph(modules=modules, edges=edges)


def shrink_cycle_graph(
    graph: CycleGraph,
    disagrees: Callable[[CycleGraph], bool],
    *,
    max_steps: int = 400,
) -> CycleGraph:
    """Delta-debug ``graph`` to a 1-minimal disagreeing directed graph."""
    current = graph
    steps = 0

    # First try deduplicating identical edges / modules if disagreement persists.
    deduped = CycleGraph(
        modules=tuple(dict.fromkeys(current.modules)),
        edges=tuple(dict.fromkeys(current.edges)),
    )
    if deduped != current and disagrees(deduped):
        current = deduped

    changed = True
    while changed and steps < max_steps:
        changed = False
        # Coarse halving on edges when graph is large.
        if len(current.edges) >= 6:
            mid = len(current.edges) // 2
            for subset in (current.edges[:mid], current.edges[mid:]):
                steps += 1
                cand = CycleGraph(modules=current.modules, edges=subset)
                if disagrees(cand):
                    current = cand
                    changed = True
                    break
            if changed:
                continue

        # Try removing each single edge.
        for idx in range(len(current.edges)):
            steps += 1
            cand = CycleGraph(
                modules=current.modules,
                edges=current.edges[:idx] + current.edges[idx + 1 :],
            )
            if disagrees(cand):
                current = cand
                changed = True
                break
        if changed:
            continue

        # Try removing each module (along with incident edges).
        for idx, mod in enumerate(current.modules):
            steps += 1
            cand = CycleGraph(
                modules=current.modules[:idx] + current.modules[idx + 1 :],
                edges=tuple((u, v) for u, v in current.edges if u != mod and v != mod),
            )
            if disagrees(cand):
                current = cand
                changed = True
                break

    # Canonical relabeling to m0, m1, ... if disagreement still reproduces.
    relabeled = _relabel_cycle_graph(current)
    if disagrees(relabeled):
        current = relabeled
    return current


def fuzz_cycles(
    py_fn: Callable[[CycleGraph], Any],
    candidate_fn: Callable[[CycleGraph], Any],
    *,
    trials: int = 300,
    seed: int = 0,
) -> DifferentialFailure | None:
    rng = random.Random(seed)
    for trial in range(trials):
        graph = generate_cycle_graph(rng)
        py_res = py_fn(graph)
        cand_res = candidate_fn(graph)
        if py_res != cand_res:
            minimal = shrink_cycle_graph(graph, lambda g: py_fn(g) != candidate_fn(g))
            min_py = py_fn(minimal)
            min_cand = candidate_fn(minimal)
            summary = (
                f"Cycle mismatch shrunk to {len(minimal.modules)} node(s), "
                f"{len(minimal.edges)} edge(s): modules={list(minimal.modules)}, "
                f"edges={list(minimal.edges)} | Python={min_py} vs Candidate={min_cand}"
            )
            return DifferentialFailure(
                domain="cycles",
                trial=trial,
                seed=seed,
                original=graph,
                minimal=minimal,
                python_result=min_py,
                candidate_result=min_cand,
                summary=summary,
            )
    return None


# ---------------------------------------------------------------------------
# 2. Class coupling differential fuzzing + shrinking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldSpec:
    name: str
    type_expr: str


@dataclass(frozen=True)
class MethodSpec:
    name: str
    params: tuple[tuple[str, str], ...]
    calls: tuple[str, ...]
    attr_reads: tuple[str, ...]


@dataclass(frozen=True)
class ClassSpec:
    name: str
    bases: tuple[str, ...]
    fields: tuple[FieldSpec, ...]
    methods: tuple[MethodSpec, ...]


def generate_coupling_program(
    rng: random.Random, *, min_classes: int = 2, max_classes: int = 5
) -> tuple[ClassSpec, ...]:
    n = rng.randint(min_classes, max_classes)
    names = [f"Cls{i}" for i in range(n)]
    classes: list[ClassSpec] = []
    for idx, cname in enumerate(names):
        # Acyclic inheritance (bases strictly earlier classes).
        bases: list[str] = []
        if idx > 0 and rng.random() < 0.45:
            bases.append(rng.choice(names[:idx]))
        fields: list[FieldSpec] = []
        for fidx in range(rng.randint(0, 3)):
            target = rng.choice(names)
            kind = rng.choice(["plain", "list", "optional", "builtin"])
            if kind == "plain":
                texpr = target
            elif kind == "list":
                texpr = f"list[{target}]"
            elif kind == "optional":
                texpr = f"{target} | None"
            else:
                texpr = rng.choice(["int", "str", "bool"])
            fields.append(FieldSpec(name=f"f{fidx}", type_expr=texpr))

        methods: list[MethodSpec] = []
        for midx in range(rng.randint(1, 3)):
            params: list[tuple[str, str]] = []
            if rng.random() < 0.5:
                params.append(("arg", rng.choice(names)))
            calls: list[str] = []
            if rng.random() < 0.6:
                other = rng.choice(names)
                calls.append(f"{other}()")
            attr_reads: list[str] = []
            if fields and rng.random() < 0.6:
                attr_reads.append(rng.choice(fields).name)
            methods.append(
                MethodSpec(
                    name=f"m{midx}",
                    params=tuple(params),
                    calls=tuple(calls),
                    attr_reads=tuple(attr_reads),
                )
            )
        classes.append(
            ClassSpec(
                name=cname,
                bases=tuple(bases),
                fields=tuple(fields),
                methods=tuple(methods),
            )
        )
    return tuple(classes)


def render_coupling_program(classes: tuple[ClassSpec, ...]) -> str:
    if not classes:
        return "pass\n"
    blocks: list[str] = ["from __future__ import annotations"]
    for cls in classes:
        header = (
            f"class {cls.name}({', '.join(cls.bases)}):"
            if cls.bases
            else f"class {cls.name}:"
        )
        lines = [header]
        for fld in cls.fields:
            lines.append(f"    {fld.name}: {fld.type_expr}")
        for method in cls.methods:
            pstr = ", ".join(["self", *(f"{p}: {t}" for p, t in method.params)])
            lines.append(f"    def {method.name}({pstr}):")
            body = [*(f"        _ = self.{a}" for a in method.attr_reads), *(f"        {c}" for c in method.calls)]
            if not body:
                body = ["        return None"]
            lines.extend(body)
        if len(lines) == 1:
            lines.append("    pass")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def _normalize_coupling(result: dict[str, Any]) -> dict[str, Any]:
    """Compare the shared class-coupling contract between Python and skylos_fast."""
    classes = result.get("classes") or {}
    normalized: dict[str, Any] = {}
    for name in sorted(classes):
        info = classes[name] or {}
        raw_breakdown = info.get("breakdown") or {}
        normalized[name] = {
            "efferent_coupling": info.get("efferent_coupling"),
            "afferent_coupling": info.get("afferent_coupling"),
            "total_coupling": info.get("total_coupling"),
            "efferent_classes": sorted(set(info.get("efferent_classes") or ())),
            "afferent_classes": sorted(set(info.get("afferent_classes") or ())),
            "methods": sorted(set(info.get("methods") or ())),
            "breakdown": {
                k: sorted(set(raw_breakdown.get(k) or ()))
                for k in (
                    "inheritance",
                    "type_hints",
                    "instantiation",
                    "attribute_access",
                    "decorator",
                    "protocol_abc",
                )
            },
        }
    return normalized


def py_coupling_from_source(source: str, filename: str = "fuzz.py") -> dict[str, Any]:
    return _normalize_coupling(py_analyze_coupling(ast.parse(source), filename))


def shrink_coupling_program(
    classes: tuple[ClassSpec, ...],
    disagrees: Callable[[tuple[ClassSpec, ...]], bool],
    *,
    max_steps: int = 300,
) -> tuple[ClassSpec, ...]:
    """Shrink a synthetic class program to the smallest disagreeing subset."""
    current = classes
    steps = 0
    changed = True
    while changed and steps < max_steps:
        changed = False
        # 1. Drop whole classes (also drop references to them in bases).
        for idx, cls in enumerate(current):
            steps += 1
            remaining = tuple(
                replace(
                    c,
                    bases=tuple(b for b in c.bases if b != cls.name),
                )
                for i, c in enumerate(current)
                if i != idx
            )
            if disagrees(remaining):
                current = remaining
                changed = True
                break
        if changed:
            continue

        # 2. Drop methods, fields, and bases inside each remaining class.
        for idx, cls in enumerate(current):
            for midx in range(len(cls.methods)):
                steps += 1
                updated = replace(
                    cls, methods=cls.methods[:midx] + cls.methods[midx + 1 :]
                )
                cand = current[:idx] + (updated,) + current[idx + 1 :]
                if disagrees(cand):
                    current = cand
                    changed = True
                    break
            if changed:
                break
            for fidx in range(len(cls.fields)):
                steps += 1
                updated = replace(
                    cls, fields=cls.fields[:fidx] + cls.fields[fidx + 1 :]
                )
                cand = current[:idx] + (updated,) + current[idx + 1 :]
                if disagrees(cand):
                    current = cand
                    changed = True
                    break
            if changed:
                break
            for bidx in range(len(cls.bases)):
                steps += 1
                updated = replace(cls, bases=cls.bases[:bidx] + cls.bases[bidx + 1 :])
                cand = current[:idx] + (updated,) + current[idx + 1 :]
                if disagrees(cand):
                    current = cand
                    changed = True
                    break
            if changed:
                break
    return current


def fuzz_coupling(
    py_fn: Callable[[str], dict[str, Any]],
    candidate_fn: Callable[[str], dict[str, Any]],
    *,
    trials: int = 100,
    seed: int = 0,
) -> DifferentialFailure | None:
    rng = random.Random(seed)
    for trial in range(trials):
        classes = generate_coupling_program(rng)
        src = render_coupling_program(classes)
        py_res = py_fn(src)
        cand_res = candidate_fn(src)
        if py_res != cand_res:
            minimal = shrink_coupling_program(
                classes,
                lambda c: py_fn(render_coupling_program(c))
                != candidate_fn(render_coupling_program(c)),
            )
            min_src = render_coupling_program(minimal)
            min_py = py_fn(min_src)
            min_cand = candidate_fn(min_src)
            summary = (
                f"Coupling mismatch shrunk to {len(minimal)} class(es):\n"
                f"{min_src}\nPython={min_py}\nCandidate={min_cand}"
            )
            return DifferentialFailure(
                domain="coupling",
                trial=trial,
                seed=seed,
                original=classes,
                minimal=minimal,
                python_result=min_py,
                candidate_result=min_cand,
                summary=summary,
            )
    return None


# ---------------------------------------------------------------------------
# 3. File discovery differential fuzzing + shrinking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DiscoverySpec:
    files: tuple[str, ...]
    extensions: tuple[str, ...]
    excludes: tuple[str, ...]


def generate_discovery_spec(rng: random.Random) -> DiscoverySpec:
    dirs = ["", "pkg", "pkg/sub", "build", "node_modules", ".hidden", "src/app"]
    exts = ["py", "ts", "js", "go", "txt", "PY"]
    files: set[str] = set()
    for i in range(rng.randint(2, 10)):
        d = rng.choice(dirs)
        ext = rng.choice(exts)
        name = f"f{i}.{ext}"
        files.add(f"{d}/{name}" if d else name)
    chosen_exts = tuple(sorted(rng.sample(["py", "ts", "js", "go"], rng.randint(1, 3))))
    chosen_excludes = tuple(
        sorted(rng.sample(["build", "node_modules", ".hidden"], rng.randint(0, 2)))
    )
    return DiscoverySpec(
        files=tuple(sorted(files)),
        extensions=chosen_exts,
        excludes=chosen_excludes,
    )


def py_discover_files(root: str, extensions: list[str], exclude_dirs: list[str]) -> set[str]:
    ext_set = {"." + e.lower() for e in extensions}
    exclude_set = set(exclude_dirs)
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude_set]
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            if Path(fpath).suffix.lower() in ext_set:
                found.add(os.path.relpath(fpath, root))
    return found


def eval_discovery_spec(
    spec: DiscoverySpec,
    discover_fn: Callable[[str, list[str], list[str]], set[str] | list[str]],
) -> set[str]:
    with tempfile.TemporaryDirectory(prefix="skylos-diff-disc-") as td:
        root = Path(td)
        for rel in spec.files:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("# x\n", encoding="utf-8")
        raw = discover_fn(str(root), list(spec.extensions), list(spec.excludes))
        return {
            os.path.relpath(p, str(root)) if os.path.isabs(p) else p for p in raw
        }


def shrink_discovery_spec(
    spec: DiscoverySpec,
    disagrees: Callable[[DiscoverySpec], bool],
) -> DiscoverySpec:
    current = spec
    changed = True
    while changed:
        changed = False
        for idx in range(len(current.files)):
            cand = replace(
                current, files=current.files[:idx] + current.files[idx + 1 :]
            )
            if disagrees(cand):
                current = cand
                changed = True
                break
        if changed:
            continue
        for idx in range(len(current.excludes)):
            cand = replace(
                current, excludes=current.excludes[:idx] + current.excludes[idx + 1 :]
            )
            if disagrees(cand):
                current = cand
                changed = True
                break
    return current


def fuzz_discovery(
    py_fn: Callable[[str, list[str], list[str]], set[str]],
    candidate_fn: Callable[[str, list[str], list[str]], set[str] | list[str]],
    *,
    trials: int = 80,
    seed: int = 0,
) -> DifferentialFailure | None:
    rng = random.Random(seed)
    for trial in range(trials):
        spec = generate_discovery_spec(rng)
        py_res = eval_discovery_spec(spec, py_fn)
        cand_res = eval_discovery_spec(spec, candidate_fn)
        if py_res != cand_res:
            minimal = shrink_discovery_spec(
                spec,
                lambda s: eval_discovery_spec(s, py_fn)
                != eval_discovery_spec(s, candidate_fn),
            )
            min_py = eval_discovery_spec(minimal, py_fn)
            min_cand = eval_discovery_spec(minimal, candidate_fn)
            summary = (
                f"Discovery mismatch shrunk to {len(minimal.files)} file(s): "
                f"files={list(minimal.files)}, exts={list(minimal.extensions)}, "
                f"excludes={list(minimal.excludes)} | Python={sorted(min_py)} "
                f"vs Candidate={sorted(min_cand)}"
            )
            return DifferentialFailure(
                domain="discovery",
                trial=trial,
                seed=seed,
                original=spec,
                minimal=minimal,
                python_result=sorted(min_py),
                candidate_result=sorted(min_cand),
                summary=summary,
            )
    return None


# ---------------------------------------------------------------------------
# 4. Multi-module dead-code definition/reference graph generator & shrinker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FuncNode:
    module: str
    name: str
    calls: tuple[tuple[str, str], ...] = ()  # (target_module, target_func)
    is_entrypoint: bool = False


@dataclass(frozen=True)
class DeadCodeGraph:
    modules: tuple[str, ...]
    funcs: tuple[FuncNode, ...]


def generate_deadcode_graph(
    rng: random.Random, *, min_mods: int = 1, max_mods: int = 3
) -> DeadCodeGraph:
    mods = tuple(f"pkg_{i}" for i in range(rng.randint(min_mods, max_mods)))
    all_defs: list[tuple[str, str]] = []
    for mod in mods:
        for fidx in range(rng.randint(1, 3)):
            all_defs.append((mod, f"fn_{mod}_{fidx}"))
    funcs: list[FuncNode] = []
    for idx, (mod, fname) in enumerate(all_defs):
        calls = tuple(
            target
            for target in all_defs
            if target != (mod, fname) and rng.random() < 0.25
        )
        funcs.append(
            FuncNode(
                module=mod,
                name=fname,
                calls=calls,
                is_entrypoint=(idx == 0 or rng.random() < 0.15),
            )
        )
    return DeadCodeGraph(modules=mods, funcs=tuple(funcs))


def render_deadcode_package(graph: DeadCodeGraph, root: Path) -> None:
    by_mod: dict[str, list[FuncNode]] = {m: [] for m in graph.modules}
    for fn in graph.funcs:
        by_mod.setdefault(fn.module, []).append(fn)

    for mod, fns in by_mod.items():
        lines: list[str] = []
        entry_calls: list[str] = []
        for fn in fns:
            lines.append(f"def {fn.name}():")
            for tmod, tname in fn.calls:
                if tmod != mod:
                    lines.append(f"    from {tmod} import {tname}")
                lines.append(f"    {tname}()")
            lines.append("    return 1")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"    {fn.name}()")
        if entry_calls:
            lines.append('if __name__ == "__main__":')
            lines.extend(entry_calls)
            lines.append("")
        (root / f"{mod}.py").write_text("\n".join(lines) or "pass\n", encoding="utf-8")


def _deadcode_reductions(graph: DeadCodeGraph) -> Iterator[DeadCodeGraph]:
    # First remove individual call edges.
    for fidx, fn in enumerate(graph.funcs):
        for cidx in range(len(fn.calls)):
            updated = replace(fn, calls=fn.calls[:cidx] + fn.calls[cidx + 1 :])
            yield replace(
                graph, funcs=graph.funcs[:fidx] + (updated,) + graph.funcs[fidx + 1 :]
            )

    # Then remove whole functions and calls to them, keeping a renderable graph.
    if len(graph.funcs) > 1:
        for fidx, fn in enumerate(graph.funcs):
            dropped = (fn.module, fn.name)
            rem_funcs = tuple(
                replace(
                    other,
                    calls=tuple(c for c in other.calls if c != dropped),
                )
                for i, other in enumerate(graph.funcs)
                if i != fidx
            )
            used_mods = {f.module for f in rem_funcs}
            yield DeadCodeGraph(
                modules=tuple(m for m in graph.modules if m in used_mods),
                funcs=rem_funcs,
            )

    for fidx, fn in enumerate(graph.funcs):
        if fn.is_entrypoint:
            updated = replace(fn, is_entrypoint=False)
            yield replace(
                graph, funcs=graph.funcs[:fidx] + (updated,) + graph.funcs[fidx + 1 :]
            )


def shrink_deadcode_graph(
    graph: DeadCodeGraph,
    disagrees: Callable[[DeadCodeGraph], bool],
    *,
    max_steps: int = 300,
) -> DeadCodeGraph:
    """Greedily retain disagreeing single deletions up to ``max_steps`` trials."""
    current = graph
    steps_left = max_steps
    while steps_left > 0:
        for candidate in _deadcode_reductions(current):
            if steps_left <= 0:
                return current
            steps_left -= 1
            if disagrees(candidate):
                current = candidate
                break
        else:
            break
    return current


# ---------------------------------------------------------------------------
# CLI runner
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Differential fuzzer & shrinker for skylos_fast (Rust) vs Python"
    )
    parser.add_argument("--trials", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--allow-missing-rust",
        action="store_true",
        help="Exit 0 when skylos_fast is not installed in this environment",
    )
    args = parser.parse_args(argv)

    try:
        import skylos_fast
    except ImportError:
        msg = "skylos_fast is not installed; build with 'python -m pip install ./rust'"
        if args.allow_missing_rust:
            print(f"SKIP: {msg}")
            return 0
        print(f"ERROR: {msg}", file=sys.stderr)
        return 2

    failures: list[DifferentialFailure] = []

    cyc = fuzz_cycles(
        py_find_cycles,
        lambda g: skylos_fast.find_cycles(list(g.edges), list(g.modules)),
        trials=args.trials,
        seed=args.seed,
    )
    if cyc is not None:
        failures.append(cyc)

    coup = fuzz_coupling(
        py_coupling_from_source,
        lambda s: _normalize_coupling(skylos_fast.analyze_coupling(s, "fuzz.py")),
        trials=max(20, args.trials // 2),
        seed=args.seed,
    )
    if coup is not None:
        failures.append(coup)

    disc = fuzz_discovery(
        py_discover_files,
        skylos_fast.discover_files,
        trials=max(20, args.trials // 3),
        seed=args.seed,
    )
    if disc is not None:
        failures.append(disc)

    if failures:
        for fail in failures:
            print(f"FAIL [{fail.domain}] (seed={fail.seed}, trial={fail.trial}):")
            print(f"  {fail.summary}")
        return 1

    print(
        f"OK: Rust vs Python differential fuzzing passed "
        f"(cycles={args.trials}, coupling={max(20, args.trials // 2)}, "
        f"discovery={max(20, args.trials // 3)}, seed={args.seed})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
