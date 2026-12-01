"""Language-agnostic differential fuzzer and graph shrinker for Skylos.

Renders the same abstract call graph (``DeadCodeGraph``) into 8 languages:
Python, TypeScript, JavaScript, Go, Java, Rust, PHP, and Ruby.

Supports two verification modes for each language:

1. **Ground-truth oracle fuzzing (FPs and FNs):**
   Compares the scanner's findings with reachability from the graph's modeled
   entrypoints and reduces any mismatch while preserving its direction.

2. **Differential fuzzing (`old` vs `new` or `fast` vs `fallback`):**
   Runs two scanner builds or backends on the same rendered repo. Both modes
   reduce the graph by trying single deletions within an evaluation budget.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPT_DIR.parent
for _p in (str(_REPO_ROOT), str(_SCRIPT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from diff_fuzz_rust_vs_python import (  # noqa: E402
    DeadCodeGraph,
    FuncNode,
    generate_deadcode_graph,
    render_deadcode_package,
    shrink_deadcode_graph,
)

SUPPORTED_LANGUAGES = (
    "python",
    "typescript",
    "javascript",
    "go",
    "java",
    "rust",
    "php",
    "ruby",
)
_SOURCE_SUFFIXES = {".py", ".ts", ".js", ".go", ".java", ".rs", ".php", ".rb"}


class ScanError(RuntimeError):
    """The scanner output cannot be compared with the oracle or another scan."""


@dataclass(frozen=True)
class LanguageFuzzFailure:
    language: str
    mode: str  # "fp", "fn", "both", or "differential"
    trial: int
    seed: int
    minimal_graph: DeadCodeGraph
    rendered_files: dict[str, str]
    expected_dead: tuple[str, ...]
    actual_dead: tuple[str, ...]
    summary: str


def exact_reachability(graph: DeadCodeGraph) -> tuple[set[str], set[str]]:
    """Return ``(reachable_func_names, unreachable_func_names)`` for the graph."""
    by_key = {(fn.module, fn.name): fn for fn in graph.funcs}
    seen: set[tuple[str, str]] = {
        (fn.module, fn.name) for fn in graph.funcs if fn.is_entrypoint
    }
    stack = list(seen)
    while stack:
        cur = stack.pop()
        fn = by_key.get(cur)
        if fn is None:
            continue
        for nxt in fn.calls:
            if nxt in by_key and nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    reachable = {name for _mod, name in seen}
    all_names = {fn.name for fn in graph.funcs}
    return reachable, all_names - reachable


def _by_module(graph: DeadCodeGraph) -> dict[str, list[FuncNode]]:
    grouped: dict[str, list[FuncNode]] = {m: [] for m in graph.modules}
    for fn in graph.funcs:
        grouped.setdefault(fn.module, []).append(fn)
    return grouped


def _render_ts_js(graph: DeadCodeGraph, root: Path, *, typed: bool) -> dict[str, str]:
    ext = "ts" if typed else "js"
    ret_ann = ": number" if typed else ""
    by_mod = _by_module(graph)
    # Functions imported from another module must be exported there.
    imported_targets: set[tuple[str, str]] = {
        target for fn in graph.funcs for target in fn.calls if target[0] != fn.module
    }
    files: dict[str, str] = {}
    for mod, fns in by_mod.items():
        imports_by_src: dict[str, list[str]] = {}
        for fn in fns:
            for tmod, tname in fn.calls:
                if tmod != mod:
                    imports_by_src.setdefault(tmod, []).append(tname)
        lines: list[str] = []
        for tmod in sorted(imports_by_src):
            names = ", ".join(sorted(set(imports_by_src[tmod])))
            lines.append(f'import {{ {names} }} from "./{tmod}";')
        if lines:
            lines.append("")
        entry_calls: list[str] = []
        for fn in fns:
            prefix = "export " if (mod, fn.name) in imported_targets else ""
            lines.append(f"{prefix}function {fn.name}(){ret_ann} {{")
            for _tmod, tname in fn.calls:
                lines.append(f"  {tname}();")
            lines.append("  return 1;")
            lines.append("}")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"{fn.name}();")
        if entry_calls:
            lines.extend(entry_calls)
            lines.append("")
        content = "\n".join(lines) or "export {};\n"
        rel = f"{mod}.{ext}"
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content
    return files


def _render_go(graph: DeadCodeGraph, root: Path) -> dict[str, str]:
    by_mod = _by_module(graph)
    files: dict[str, str] = {}
    gomod = "module fuzz.example/app\n\ngo 1.22\n"
    (root / "go.mod").write_text(gomod, encoding="utf-8")
    files["go.mod"] = gomod

    entry_calls: list[str] = []
    for mod, fns in by_mod.items():
        lines = ["package main", ""]
        for fn in fns:
            lines.append(f"func {fn.name}() int {{")
            for _tmod, tname in fn.calls:
                lines.append(f"\t_ = {tname}()")
            lines.append("\treturn 1")
            lines.append("}")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"\t_ = {fn.name}()")
        rel = f"{mod}.go"
        content = "\n".join(lines)
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content

    main_lines = ["package main", "", "func main() {"]
    main_lines.extend(entry_calls)
    main_lines.append("}")
    main_lines.append("")
    main_content = "\n".join(main_lines)
    (root / "main.go").write_text(main_content, encoding="utf-8")
    files["main.go"] = main_content
    return files


def _java_class_name(mod: str) -> str:
    return "".join(part.capitalize() for part in mod.split("_")) or "Mod"


def _render_java(graph: DeadCodeGraph, root: Path) -> dict[str, str]:
    by_mod = _by_module(graph)
    files: dict[str, str] = {}
    entry_calls: list[str] = []
    for mod, fns in by_mod.items():
        cls = _java_class_name(mod)
        lines = [f"public class {cls} {{"]
        for fn in fns:
            lines.append(f"    static int {fn.name}() {{")
            for tmod, tname in fn.calls:
                target_cls = _java_class_name(tmod)
                call = f"{tname}()" if tmod == mod else f"{target_cls}.{tname}()"
                lines.append(f"        {call};")
            lines.append("        return 1;")
            lines.append("    }")
            if fn.is_entrypoint:
                entry_calls.append(f"        {cls}.{fn.name}();")
        lines.append("}")
        lines.append("")
        rel = f"{cls}.java"
        content = "\n".join(lines)
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content

    main_lines = ["public class Main {", "    public static void main(String[] args) {"]
    main_lines.extend(entry_calls)
    main_lines.append("    }")
    main_lines.append("}")
    main_lines.append("")
    main_content = "\n".join(main_lines)
    (root / "Main.java").write_text(main_content, encoding="utf-8")
    files["Main.java"] = main_content
    return files


def _render_rust(graph: DeadCodeGraph, root: Path) -> dict[str, str]:
    by_mod = _by_module(graph)
    files: dict[str, str] = {}
    entry_calls: list[str] = []
    mod_decls: list[str] = []
    for mod, fns in by_mod.items():
        mod_decls.append(f"mod {mod};")
        lines: list[str] = []
        for fn in fns:
            lines.append(f"pub(crate) fn {fn.name}() -> i32 {{")
            for tmod, tname in fn.calls:
                call = f"{tname}()" if tmod == mod else f"crate::{tmod}::{tname}()"
                lines.append(f"    let _ = {call};")
            lines.append("    1")
            lines.append("}")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"    let _ = {mod}::{fn.name}();")
        rel = f"{mod}.rs"
        content = "\n".join(lines) or "// empty\n"
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content

    main_lines = [*sorted(mod_decls), "", "fn main() {"]
    main_lines.extend(entry_calls)
    main_lines.append("}")
    main_lines.append("")
    main_content = "\n".join(main_lines)
    (root / "main.rs").write_text(main_content, encoding="utf-8")
    files["main.rs"] = main_content
    return files


def _render_php(graph: DeadCodeGraph, root: Path) -> dict[str, str]:
    by_mod = _by_module(graph)
    files: dict[str, str] = {}
    for mod, fns in by_mod.items():
        lines = ["<?php"]
        required = sorted({tmod for fn in fns for tmod, _ in fn.calls if tmod != mod})
        for tmod in required:
            lines.append(f'require_once __DIR__ . "/{tmod}.php";')
        if required:
            lines.append("")
        entry_calls: list[str] = []
        for fn in fns:
            lines.append(f"function {fn.name}() {{")
            for _tmod, tname in fn.calls:
                lines.append(f"    {tname}();")
            lines.append("    return 1;")
            lines.append("}")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"{fn.name}();")
        lines.extend(entry_calls)
        lines.append("")
        rel = f"{mod}.php"
        content = "\n".join(lines)
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content
    return files


def _render_ruby(graph: DeadCodeGraph, root: Path) -> dict[str, str]:
    by_mod = _by_module(graph)
    files: dict[str, str] = {}
    for mod, fns in by_mod.items():
        lines: list[str] = []
        required = sorted({tmod for fn in fns for tmod, _ in fn.calls if tmod != mod})
        for tmod in required:
            lines.append(f'require_relative "{tmod}"')
        if required:
            lines.append("")
        entry_calls: list[str] = []
        for fn in fns:
            lines.append(f"def {fn.name}")
            for _tmod, tname in fn.calls:
                lines.append(f"  {tname}()")
            lines.append("  1")
            lines.append("end")
            lines.append("")
            if fn.is_entrypoint:
                entry_calls.append(f"{fn.name}()")
        lines.extend(entry_calls)
        lines.append("")
        rel = f"{mod}.rb"
        content = "\n".join(lines)
        (root / rel).write_text(content, encoding="utf-8")
        files[rel] = content
    return files


def render_graph_for_language(
    graph: DeadCodeGraph, root: Path, language: str
) -> dict[str, str]:
    """Render ``graph`` into ``root`` for any supported language, returning ``{relpath: source}``."""
    lang = language.lower()
    if lang == "python":
        render_deadcode_package(graph, root)
        return {
            f"{m}.py": (root / f"{m}.py").read_text(encoding="utf-8")
            for m in graph.modules
            if (root / f"{m}.py").is_file()
        }
    if lang == "typescript":
        return _render_ts_js(graph, root, typed=True)
    if lang == "javascript":
        return _render_ts_js(graph, root, typed=False)
    if lang == "go":
        return _render_go(graph, root)
    if lang == "java":
        return _render_java(graph, root)
    if lang == "rust":
        return _render_rust(graph, root)
    if lang == "php":
        return _render_php(graph, root)
    if lang == "ruby":
        return _render_ruby(graph, root)
    raise ValueError(
        f"Unsupported language {language!r}; choose from {SUPPORTED_LANGUAGES}"
    )


def _normalize_reported_names(reported: set[str], graph: DeadCodeGraph) -> set[str]:
    """Match reported symbol names (possibly qualified like ``pkg_0.fn_0``) to graph func names."""
    known = {fn.name for fn in graph.funcs}
    matched: set[str] = set()
    for raw in reported:
        tail = raw.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if tail in known:
            matched.add(tail)
    return matched


def _eval_graph_in_tempdir(
    graph: DeadCodeGraph,
    language: str,
    scan_fn: Callable[[Path], set[str]],
) -> tuple[set[str], dict[str, str]]:
    with tempfile.TemporaryDirectory(prefix=f"skylos-fuzz-{language}-") as td:
        root = Path(td)
        files = render_graph_for_language(graph, root, language)
        reported = _normalize_reported_names(scan_fn(root), graph)
        return reported, files


def _mismatch_signature(
    expected: set[str], actual: set[str], mode: str = "both"
) -> set[tuple[str, str]]:
    mismatches = set()
    if mode != "fn":
        mismatches.update(("actual", name) for name in actual - expected)
    if mode != "fp":
        mismatches.update(("expected", name) for name in expected - actual)
    return mismatches


def fuzz_language_against_oracle(
    language: str,
    scan_fn: Callable[[Path], set[str]],
    *,
    mode: str = "fp",
    trials: int = 40,
    seed: int = 0,
) -> LanguageFuzzFailure | None:
    """Fuzz ``scan_fn`` on ``language`` against exact reachability and shrink any mismatch.

    * ``mode="fp"``: fails on False Positives (reachable function flagged as dead).
    * ``mode="fn"``: fails on False Negatives (unreachable function missed).
    * ``mode="both"``: fails on either FP or FN.
    """
    if mode not in {"fp", "fn", "both"}:
        raise ValueError("mode must be 'fp', 'fn', or 'both'")
    rng = random.Random(seed)

    for trial in range(trials):
        graph = generate_deadcode_graph(rng, min_mods=1, max_mods=3)
        _, dead = exact_reachability(graph)
        actual, _ = _eval_graph_in_tempdir(graph, language, scan_fn)
        original = _mismatch_signature(dead, actual, mode)
        if original:

            def disagrees(candidate: DeadCodeGraph) -> bool:
                _, dead = exact_reachability(candidate)
                reported, _ = _eval_graph_in_tempdir(candidate, language, scan_fn)
                return bool(original & _mismatch_signature(dead, reported, mode))

            minimal = shrink_deadcode_graph(graph, disagrees)
            _, expected_dead = exact_reachability(minimal)
            actual_dead, files = _eval_graph_in_tempdir(minimal, language, scan_fn)
            if not original & _mismatch_signature(expected_dead, actual_dead, mode):
                raise ScanError("Oracle mismatch did not reproduce after shrinking")
            summary = (
                f"[{language}] {mode.upper()} mismatch shrunk to "
                f"{len(files)} file(s), {len(minimal.funcs)} function(s): "
                f"expected_dead={sorted(expected_dead)} vs actual_dead={sorted(actual_dead)}"
            )
            return LanguageFuzzFailure(
                language=language,
                mode=mode,
                trial=trial,
                seed=seed,
                minimal_graph=minimal,
                rendered_files=files,
                expected_dead=tuple(sorted(expected_dead)),
                actual_dead=tuple(sorted(actual_dead)),
                summary=summary,
            )
    return None


def fuzz_language_differential(
    language: str,
    old_scan_fn: Callable[[Path], set[str]],
    new_scan_fn: Callable[[Path], set[str]],
    *,
    trials: int = 40,
    seed: int = 0,
) -> LanguageFuzzFailure | None:
    """Compare ``old_scan_fn`` vs ``new_scan_fn`` on any language and shrink disagreements."""
    rng = random.Random(seed)

    def compare(g: DeadCodeGraph) -> tuple[set[str], set[str], dict[str, str]]:
        old_res, files = _eval_graph_in_tempdir(g, language, old_scan_fn)
        new_res, _ = _eval_graph_in_tempdir(g, language, new_scan_fn)
        return old_res, new_res, files

    for trial in range(trials):
        graph = generate_deadcode_graph(rng, min_mods=1, max_mods=3)
        old_res, new_res, _ = compare(graph)
        original = _mismatch_signature(old_res, new_res)
        if original:

            def disagrees(candidate: DeadCodeGraph) -> bool:
                old, new, _ = compare(candidate)
                return bool(original & _mismatch_signature(old, new))

            minimal = shrink_deadcode_graph(graph, disagrees)
            old_res, new_res, files = compare(minimal)
            if not original & _mismatch_signature(old_res, new_res):
                raise ScanError("Differential mismatch did not reproduce after shrinking")
            summary = (
                f"[{language}] old vs new mismatch shrunk to "
                f"{len(files)} file(s), {len(minimal.funcs)} function(s): "
                f"old_dead={sorted(old_res)} vs new_dead={sorted(new_res)}"
            )
            return LanguageFuzzFailure(
                language=language,
                mode="differential",
                trial=trial,
                seed=seed,
                minimal_graph=minimal,
                rendered_files=files,
                expected_dead=tuple(sorted(old_res)),
                actual_dead=tuple(sorted(new_res)),
                summary=summary,
            )
    return None


def _cli_scan_unused_functions(
    skylos_cmd: list[str], confidence: int
) -> Callable[[Path], set[str]]:
    def _run(root: Path) -> set[str]:
        expected_files = sum(
            path.is_file() and path.suffix in _SOURCE_SUFFIXES for path in root.iterdir()
        )
        if not expected_files:
            raise ScanError("No rendered source files to scan")
        try:
            proc = subprocess.run(
                [
                    *skylos_cmd,
                    str(root),
                    "--confidence",
                    str(confidence),
                    "--no-grep-verify",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            raise ScanError(f"Could not start scanner: {exc}") from exc
        if proc.returncode:
            raise ScanError(f"Scanner exited {proc.returncode}: {proc.stderr.strip()}")
        try:
            payload = json.loads(proc.stdout)
        except ValueError as exc:
            raise ScanError("Scanner did not return valid JSON") from exc
        summary = payload.get("analysis_summary") if isinstance(payload, dict) else None
        if not isinstance(summary, dict):
            raise ScanError("Scanner report has no analysis summary")
        errors = payload.get("analysis_errors")
        coverage = summary.get("analysis_coverage")
        incomplete_coverage = coverage is not None and (
            not isinstance(coverage, dict) or coverage.get("status") != "complete"
        )
        if (
            errors
            or summary.get("analysis_error_count")
            or summary.get("incomplete_languages")
            or incomplete_coverage
        ):
            raise ScanError(
                f"Scanner did not complete analysis: {errors or coverage or summary}"
            )
        scanned_files = summary.get("total_files")
        if type(scanned_files) is not int or scanned_files != expected_files:
            raise ScanError(
                f"Scanner analyzed {scanned_files} of {expected_files} rendered source files"
            )
        return {
            str(item.get("name", ""))
            for item in (payload.get("unused_functions") or [])
            if isinstance(item, dict)
        }

    return _run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Multi-language dead-code oracle fuzzer with graph shrinking"
    )
    parser.add_argument(
        "--language",
        choices=[*SUPPORTED_LANGUAGES, "all"],
        default="python",
    )
    parser.add_argument("--mode", choices=["fp", "fn", "both"], default="fp")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--confidence", type=int, default=40)
    parser.add_argument("--skylos", default="skylos", help="Path to skylos CLI binary")
    args = parser.parse_args(argv)

    langs = SUPPORTED_LANGUAGES if args.language == "all" else (args.language,)
    scan_fn = _cli_scan_unused_functions([args.skylos], args.confidence)
    failed = False
    for lang in langs:
        try:
            failure = fuzz_language_against_oracle(
                lang, scan_fn, mode=args.mode, trials=args.trials, seed=args.seed
            )
        except ScanError as exc:
            print(f"ERROR [{lang}] {exc}", file=sys.stderr)
            return 2
        if failure is not None:
            failed = True
            print(f"FAIL {failure.summary}")
            for rel, src in sorted(failure.rendered_files.items()):
                print(f"--- {rel} ---\n{src}")
        else:
            print(f"OK [{lang}] mode={args.mode} trials={args.trials} seed={args.seed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
