from __future__ import annotations

import ast
import time
from bisect import bisect_right
from types import SimpleNamespace

from skylos.analysis.ast_cache import python_ast_cache_session
from skylos.analysis.file_worker import process_file
from skylos.config import load_config
from skylos.deadcode._reachability_graph import ReferenceGraph
from skylos.deadcode.review_proof import (
    _edge_records,
    prepare_dead_code_review_proofs,
)
from skylos.rules.danger.danger_fs.closed_world import _FROM_IMPORT_RE, _ProjectIndex
from skylos.scale.parallel_static import _worker, run_proc_file_parallel
from skylos.visitors.base import Definition
from skylos.visitors.languages.cpp import core as cpp
from skylos.visitors.languages.cpp.core import scan_source as scan_cpp_source
from skylos.visitors.languages.csharp.core import scan_symbols as scan_csharp_symbols
from skylos.visitors.languages.dart.bindings import apply_dart_project_bindings
from skylos.visitors.languages.dart.core import Definition as DartDefinition
from skylos.visitors.languages.go import go as go_mod
from skylos.visitors.languages.java.core import JavaCore
from skylos.visitors.languages.typescript.analysis import build_ts_import_graph
from skylos.visitors.languages.typescript.resolve import MonorepoResolver


def test_bipartite_reachability_graph_scales_linearly_and_preserves_review_edges(tmp_path):
    keys = {f"mod_{i}.run" for i in range(300)}
    graph = ReferenceGraph()
    for key in keys:
        graph.protect_name("run", keys, key)

    t0 = time.perf_counter()
    visited = graph.traverse(["mod_0.run"], keys, uncertainty=True)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    assert visited == keys
    assert graph.uncertain_destinations("mod_0.run") == keys
    assert len(graph.uncertain_edges) == 0
    assert len(graph.uncertain_name_edges) == 300

    small_keys = {"a.run", "b.run"}
    small_graph = ReferenceGraph()
    small_graph.protect_name("run", small_keys, "a.run")
    report = SimpleNamespace(graph=small_graph, project_root=tmp_path)
    ctx = prepare_dead_code_review_proofs(
        SimpleNamespace(_python_reachability_report=report)
    )
    assert "a.run" in ctx.reverse_edges["b.run"]
    edges = _edge_records(
        {owner: small_graph.uncertain_destinations(owner) for owner in small_keys},
        small_keys,
    )
    assert ["a.run", "b.run"] in edges


def test_file_worker_keeps_parent_links_and_omits_source_lines_when_disabled(tmp_path):
    target = tmp_path / "sample.py"
    target.write_text(
        "import os\n"
        "VALUE = 1\n"
        "class Box:\n"
        "    def show(self, item):\n"
        "        return os.path.basename(str(item)) + str(VALUE)\n",
        encoding="utf-8",
    )

    out_default = process_file(target, "sample", project_root=tmp_path)
    out_no_lines = process_file(
        target, "sample", project_root=tmp_path, include_source_lines=False
    )

    assert out_default[19]
    assert out_no_lines[19] == []

    defs_by_name = {d.name: d for d in out_no_lines[0]}
    assert isinstance(defs_by_name["sample.Box"].node, ast.ClassDef)
    assert isinstance(defs_by_name["sample.Box.show"].node, ast.FunctionDef)
    assert defs_by_name["sample.Box.show"].node.parent is defs_by_name["sample.Box"].node
    for defn in out_no_lines[0]:
        if defn.type in ("variable", "import", "parameter"):
            assert defn.node is None


def test_parallel_workers_omit_source_lines_when_disabled(tmp_path):
    files = [tmp_path / name for name in ("one.py", "two.py")]
    for file in files:
        file.write_text("value = 1\n", encoding="utf-8")
    modmap = {file: file.stem for file in files}
    for jobs in (1, 2):
        outputs = run_proc_file_parallel(
            files,
            modmap,
            jobs=jobs,
            _worker_fn=_worker,
            enable_dead_code=False,
            include_source_lines=False,
        )
        assert len(outputs) == 2
        assert [out[19] for out in outputs] == [[], []]


def test_closed_world_from_import_regex_linear_and_cached(tmp_path):
    evil = "from " + "." * 8000 + " import x"
    t0 = time.perf_counter()
    match = _FROM_IMPORT_RE.match(evil)
    elapsed = time.perf_counter() - t0

    assert match is not None
    assert len(match.group(1)) == 8000
    assert match.group(2) is None
    assert elapsed < 0.2

    src = tmp_path / "mod.py"
    src_text = "from pkg.sub import helper\n"
    src.write_text(src_text, encoding="utf-8")
    index = _ProjectIndex(tmp_path, {src: src_text}, {})
    first = index._cached_imported_modules(src, src_text, raw=False)
    second = index._cached_imported_modules(src, src_text, raw=False)
    assert first is second
    assert "pkg.sub" in first


def test_load_config_memoizes_and_returns_isolated_copies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[tool.skylos]\ncomplexity = 15\n", encoding="utf-8"
    )
    with python_ast_cache_session():
        cfg1 = load_config(tmp_path)
        cfg1["ignore"].append("SKY-MUTATED")
        cfg2 = load_config(tmp_path)
        assert cfg2["complexity"] == 15
        assert "SKY-MUTATED" not in cfg2["ignore"]


def test_typescript_resolver_cache_and_namespace_reexport_scaling(tmp_path):
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@app/*": ["src/*"]}}}\n',
        encoding="utf-8",
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    target = src_dir / "util.ts"
    target.write_text("export function helper() { return 1; }\n", encoding="utf-8")
    importer = src_dir / "deep" / "a" / "page.ts"
    importer.parent.mkdir(parents=True)
    importer.write_text("import { helper } from '@app/util';\n", encoding="utf-8")

    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("@app/util", str(importer)) == str(target)
    t0 = time.perf_counter()
    for _ in range(500):
        assert resolver.resolve("@app/util", str(importer)) == str(target)
        assert resolver.resolve("react", str(importer)) is None
    assert time.perf_counter() - t0 < 0.5

    defs = {}
    ts_raw_imports = {}
    barrel = str(src_dir / "index.ts")
    ts_raw_imports[barrel] = []
    for i in range(60):
        mod_file = str(src_dir / f"m{i}.ts")
        fn_def = Definition(f"fn{i}", "function", mod_file, 1)
        fn_def.is_exported = True
        defs[f"{mod_file}:fn{i}"] = fn_def
        ts_raw_imports[barrel].append(
            {"source": f"./m{i}", "names": ["*"], "is_reexport": True}
        )
    ns_def = Definition("ns", "import", barrel, 1)
    defs[f"{barrel}:ns"] = ns_def

    t1 = time.perf_counter()
    consumed, wildcard, _importers = build_ts_import_graph(
        ts_raw_imports, defs, resolver
    )
    assert time.perf_counter() - t1 < 1.0
    assert isinstance(consumed, dict)
    assert isinstance(wildcard, dict)


def test_go_module_index_avoids_rescanning_all_files(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    files = []
    raw_defs = []
    raw_findings = []
    for i in range(80):
        go_file = tmp_path / f"f{i}.go"
        go_file.write_text(f"package demo\nfunc F{i}() int {{ return {i} }}\n", encoding="utf-8")
        resolved = str(go_file.resolve())
        files.append(go_file)
        raw_defs.append(
            {
                "name": f"F{i}",
                "type": "function",
                "file": resolved,
                "line": 2,
                "is_exported": True,
                "reachability": "reachable",
            }
        )
        raw_findings.append(
            {"file": resolved, "line": 2, "rule_id": "SKY-G211", "message": "sql"}
        )

    go_mod.clear_go_cache()
    monkeypatch.setattr(
        go_mod,
        "run_go_engine_for_module",
        lambda root, source_files=None: {
            "findings": raw_findings,
            "symbols": {"defs": raw_defs, "refs": []},
        },
    )
    try:
        t0 = time.perf_counter()
        for idx, go_file in enumerate(files):
            out = go_mod.scan_go_file(go_file, {"ignore": []})
            assert len(out[0]) == 1
            assert out[0][0].name == f"F{idx}"
            assert len(out[7]) == 1
            assert out[7][0]["rule_id"] == "SKY-D211"
        assert time.perf_counter() - t0 < 2.0
    finally:
        go_mod.clear_go_cache()


def test_go_scope_and_module_reuse_inventory_hashes(tmp_path, monkeypatch):
    class CountedPath(str):
        calls = 0

        def __hash__(self):
            CountedPath.calls += 1
            return super().__hash__()

    paths = []
    for index in range(64):
        path = tmp_path / f"source{index}.go"
        path.write_text("package demo\n", encoding="utf-8")
        paths.append(path)
    inventory = tuple(CountedPath(path) for path in paths)
    scope = (tmp_path, inventory)
    engine_calls = []

    def run_engine(root, *, source_files):
        engine_calls.append((root, source_files))
        return {"findings": [], "symbols": None}

    monkeypatch.setenv("GOWORK", "off")
    monkeypatch.setattr(go_mod, "run_go_engine_for_module", run_engine)
    go_mod.clear_go_cache()
    try:
        for file in paths:
            root, selected = go_mod._scoped_go_context(
                file, tmp_path, scope, legacy_project=True
            )
            go_mod._get_module_entry(root, file, source_files=selected)
        assert engine_calls == [(tmp_path, tuple(sorted(map(str, paths))))]
        assert CountedPath.calls <= len(inventory)
    finally:
        go_mod.clear_go_cache()


def test_dart_extension_dispatch_and_parts_scaling(tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir()
    ext_file = lib / "ext.dart"
    ext_file.write_text("", encoding="utf-8")
    main_file = lib / "main.dart"
    main_file.write_text("", encoding="utf-8")

    ext_def = DartDefinition("MyExt", "extension", str(ext_file), 1)
    ext_def.dart_extension_target = "String"
    ext_method = DartDefinition("MyExt.shout", "method", str(ext_file), 2)
    definitions = {
        "ext": ext_def,
        "ext_method": ext_method,
    }
    uses = [
        {
            "name": "s.shout",
            "target": "s.shout",
            "member": "shout",
            "receiver_type": "String",
            "import_eligible": True,
        }
        for _ in range(100)
    ]
    metadata = {
        str(ext_file): {"imports": [], "exports": [], "parts": [], "uses": []},
        str(main_file): {
            "imports": [{"sources": ["ext.dart"], "line": 1}],
            "exports": [],
            "parts": [],
            "uses": uses,
        },
    }

    t0 = time.perf_counter()
    apply_dart_project_bindings(definitions, metadata, tmp_path)
    assert time.perf_counter() - t0 < 0.5
    assert ext_def.references > 0
    assert ext_method.references > 0


def test_unused_dart_extension_members_are_not_expanded_per_importer(tmp_path):
    class CountedMember(str):
        visibility_checks = 0

        def startswith(self, prefix, *args):
            CountedMember.visibility_checks += 1
            return super().startswith(prefix, *args)

    class QualifiedMember(str):
        def rpartition(self, separator):
            extension, separator, member = super().rpartition(separator)
            return extension, separator, CountedMember(member)

    provider = tmp_path / "extension.dart"
    definition = DartDefinition("TextExt", "extension", str(provider), 1)
    definition.dart_extension_target = "String"
    definitions = {"extension": definition}
    for index in range(64):
        member = QualifiedMember(f"TextExt.member{index}")
        definitions[member] = DartDefinition(member, "method", str(provider), index + 2)
    metadata = {str(provider): {}}
    for index in range(64):
        consumer = tmp_path / f"consumer{index}.dart"
        metadata[str(consumer)] = {"imports": [{"sources": [provider.name]}]}

    apply_dart_project_bindings(definitions, metadata, tmp_path)

    assert CountedMember.visibility_checks <= 64
    assert definition.references == 0


def test_cpp_local_bindings_index_scales_linearly(tmp_path):
    body_lines = ["static int helper(int x) { return x + 1; }", "int main() {"]
    for i in range(400):
        body_lines.append(f"    int v{i} = {i};")
    body_lines.append("    return v0 + helper(v399);")
    body_lines.append("}")
    cpp_file = tmp_path / "big.cpp"
    source = "\n".join(body_lines) + "\n"
    cpp_file.write_text(source, encoding="utf-8")

    t0 = time.perf_counter()
    defs, refs, _q, _d = scan_cpp_source(str(cpp_file), source)
    assert time.perf_counter() - t0 < 1.0
    ref_names = {name for name, _ in refs}
    assert "helper" in ref_names
    assert "v0" not in ref_names
    assert any(d.name == "helper" for d in defs)


def test_cpp_repeated_local_name_uses_logarithmic_scope_lookups(tmp_path, monkeypatch):
    comparisons = 0
    def count_comparisons(spans, position, *, key):
        def count(span):
            nonlocal comparisons
            comparisons += 1
            return key(span)

        return bisect_right(spans, position, key=count)

    monkeypatch.setattr(cpp, "bisect_right", count_comparisons, raising=False)
    source = "\n".join(
        ["static int value() { return 1; }"]
        + [f"int f{i}() {{ int value = {i}; return value; }}" for i in range(128)]
        + ["int outside() { return value(); }"]
    )
    _, refs, _, _ = scan_cpp_source(str(tmp_path / "scopes.cpp"), source)

    assert sum(name == "value" for name, _ in refs) == 1
    assert 128 <= comparisons <= 129 * 8


def test_java_containing_class_has_main_cached(tmp_path):
    lines = ["public class App {", "    public static void main(String[] args) {}"]
    for i in range(150):
        lines.append(f"    public static int helper{i}() {{ return {i}; }}")
    lines.append("}")
    source = "\n".join(lines).encode("utf-8")
    java_file = tmp_path / "App.java"
    java_file.write_text(source.decode("utf-8"), encoding="utf-8")

    t0 = time.perf_counter()
    core = JavaCore(str(java_file), source)
    core.scan()
    defs = core.defs
    assert time.perf_counter() - t0 < 1.5
    assert len(core._class_has_main_cache) == 1
    helpers = [d for d in defs if d.name.startswith("App.helper")]
    assert len(helpers) == 150
    assert all(not d.is_exported for d in helpers)


def test_csharp_private_field_shadow_index_scales_and_preserves_accuracy(tmp_path):
    lines = ["namespace Demo {", "public class Service {"]
    for i in range(60):
        lines.append(f"    private int _used{i};")
        lines.append(f"    private int _unused{i};")
    lines.append("    private int _paramShadowed;")
    lines.append("    private int _localShadowed;")
    lines.append("    private int _qualifiedUsed;")
    for i in range(60):
        lines.append(f"    public int Get{i}() {{ return _used{i}; }}")
    lines.append(
        "    public int CheckParam(int _paramShadowed) { return _paramShadowed; }"
    )
    lines.append(
        "    public int CheckLocal() { int _localShadowed = 1; return _localShadowed; }"
    )
    lines.append(
        "    public int CheckQualified(int _qualifiedUsed) { return this._qualifiedUsed; }"
    )
    lines.extend(["}", "}"])
    cs_file = tmp_path / "Service.cs"
    source = "\n".join(lines) + "\n"
    cs_file.write_text(source, encoding="utf-8")

    t0 = time.perf_counter()
    ref_ctx = {}
    defs, _refs, _imports = scan_csharp_symbols(
        str(cs_file), source, reference_context=ref_ctx
    )
    assert time.perf_counter() - t0 < 1.5

    by_name = {d.name: d for d in defs}
    assert by_name["Demo.Service._used0"].references == 1
    assert by_name["Demo.Service._used59"].references == 1
    assert by_name["Demo.Service._unused0"].references == 0
    assert by_name["Demo.Service._unused59"].references == 0
    assert by_name["Demo.Service._paramShadowed"].references == 0
    assert by_name["Demo.Service._localShadowed"].references == 0
    assert by_name["Demo.Service._qualifiedUsed"].references == 1
