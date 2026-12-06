"""Indexes and caches shared across a scan answer like the code they replaced.

Large scans rebuild nothing per candidate or per pass: binding owners and
module reads are indexed once per file, a definition index resolves each
filename once and knows its importing paths, evidence is grouped by file, and
project source indexes reuse the run's trees. Each test pins one of these to
the old answers.
"""

import ast
import gc
import random
import textwrap
from pathlib import Path
from types import SimpleNamespace

from skylos.analysis.ast_cache import (
    MODE_STRICT,
    load_python_module,
    parse_source_text,
    python_ast_cache_session,
)
from skylos.analyzer import analyze
from skylos.core import python_local_bindings as bindings
from skylos.deadcode.framework_liveness import _DefinitionIndex
from skylos.deadcode.python_ast import ParsedPythonFile
from skylos.deadcode.python_project_sources import ProjectSourceIndex
from skylos.reporting import dead_code_result
from skylos.visitors.languages.typescript import file_references

_BINDINGS_SOURCE = textwrap.dedent(
    """
    import os
    counter = 0
    total = 1

    def outer(value):
        local = value + counter
        def inner(item):
            local = item
            return local
        helper = lambda x: x + total
        return inner(local), helper

    async def runner(rows):
        global counter
        counter += 1
        for row in rows:
            seen = row
        return seen

    class Box:
        def method(self, other):
            local = other
            return local

    total += counter
    """
).lstrip()


def _reference_binds_at(node, name, line):
    if isinstance(node, ast.Name):
        return (
            node.id == name and isinstance(node.ctx, ast.Store) and node.lineno == line
        )
    if isinstance(node, ast.ExceptHandler):
        return node.name == name and node.lineno == line
    return False


def _reference_owner(tree, name, line):
    owner = None
    for node in ast.walk(tree):
        if not isinstance(node, bindings._SCOPES):
            continue
        end = getattr(node, "end_lineno", None)
        if end is None or not node.lineno <= line <= end:
            continue
        if owner is None or node.lineno > owner.lineno:
            owner = node
    if owner is None:
        return None
    binds = False
    for node in ast.walk(owner):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        if _reference_binds_at(node, name, line):
            binds = True
    return owner if binds else None


def _reference_module_reads(tree, name):
    reads = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return None
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            if node.target.id == name:
                reads.add(node.lineno)
        if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
            continue
        if node.id in bindings._NAMESPACE_READERS:
            return None
        if node.id == name:
            reads.add(node.lineno)
    return sorted(reads)


def _reference_local_reads(owner, name):
    return sorted(
        {
            node.lineno
            for node in ast.walk(owner)
            if isinstance(node, ast.Name)
            and node.id == name
            and isinstance(node.ctx, ast.Load)
        }
    )


def test_binding_indexes_match_a_full_walk(tmp_path):
    path = tmp_path / "module.py"
    path.write_text(_BINDINGS_SOURCE)
    tree = ast.parse(_BINDINGS_SOURCE)
    names = ["local", "item", "value", "seen", "row", "counter", "total", "x", "os"]
    lines = range(1, _BINDINGS_SOURCE.count("\n") + 2)
    for name in names:
        assert bindings.module_binding_reads(str(path), name) == (
            _reference_module_reads(tree, name)
        )
        for line in lines:
            got = bindings.local_binding_owner(str(path), name, line)
            want = _reference_owner(tree, name, line)
            assert (got is None, getattr(got, "lineno", None)) == (
                want is None,
                getattr(want, "lineno", None),
            ), (name, line)
            reads = bindings.local_binding_reads(str(path), name, line)
            assert reads == (
                None if want is None else _reference_local_reads(want, name)
            ), (name, line)


def test_binding_indexes_follow_file_changes(tmp_path):
    path = tmp_path / "module.py"
    path.write_text("value = 1\nprint(value)\n")
    assert bindings.module_binding_reads(str(path), "value") == [2]
    path.write_text("value = 1\n\n\nprint(value)\nprint(globals())\n")
    assert bindings.module_binding_reads(str(path), "value") is None
    path.write_text("value = 1\nobj.__dict__\n")
    assert bindings.module_binding_reads(str(path), "value") is None


def _definition_index(tmp_path):
    root = tmp_path.resolve()
    sources = {
        "app/web.py": "import flask\n\ndef create_app():\n    return flask.Flask(__name__)\n",
        "app/views.py": "from flask.views import MethodView\n\ndef page():\n    return 1\n",
        "app/urls.py": "from django.urls import path\n\ndef routes():\n    return []\n",
    }
    parsed = []
    definitions = {}
    for index, (relative, source) in enumerate(sorted(sources.items())):
        file_path = root / relative
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(source)
        tree = ast.parse(source)
        parsed.append(ParsedPythonFile(path=file_path, tree=tree))
        module = relative[:-3].replace("/", ".")
        filename = str(file_path) if index % 2 else file_path
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    full = (
                        f"{node.module}.{alias.name}"
                        if isinstance(node, ast.ImportFrom)
                        else alias.name
                    )
                    definitions[f"{module}:{full}"] = SimpleNamespace(
                        type="import", name=full, simple_name=alias.name,
                        filename=filename, line=node.lineno, node=node,
                    )
            elif isinstance(node, ast.FunctionDef):
                definitions[f"{module}.{node.name}"] = SimpleNamespace(
                    type="function", name=f"{module}.{node.name}",
                    simple_name=node.name, filename=filename,
                    line=node.lineno, node=node,
                )
    return _DefinitionIndex(definitions, parsed, root), definitions, root


def test_definition_index_importing_paths_match_an_import_scan(tmp_path):
    index, _definitions, root = _definition_index(tmp_path)
    for package in ("flask", "django", "celery"):
        scanned = {
            path for path, name in index.imports if name.split(".", 1)[0] == package
        }
        assert index.importing_paths(package) == scanned
    assert index.importing_paths("flask") == {
        root / "app/web.py",
        root / "app/views.py",
    }


def test_definition_path_matches_resolving_each_filename(tmp_path):
    index, definitions, _root = _definition_index(tmp_path)
    for definition in definitions.values():
        assert index.definition_path(definition) == index._resolve_path(
            Path(definition.filename)
        )
    assert {type(item.filename) for item in definitions.values()} == {str, type(_root)}


def _reference_evidence_for_definition(evidence_by_name, definition):
    def normalized(value):
        return Path(str(value or "")).as_posix().removeprefix("./")

    def same_source(entry_file, definition_file):
        entry_path = normalized(entry_file)
        if not entry_path or not definition_file:
            return False
        if entry_path == definition_file:
            return True
        if not Path(entry_path).is_absolute():
            return definition_file.endswith(f"/{entry_path}")
        return False

    candidates = evidence_by_name.get(getattr(definition, "name", ""), [])
    if not candidates:
        return None
    definition_file = normalized(getattr(definition, "filename", ""))
    file_matches = [
        entry for entry in candidates if same_source(entry.get("file"), definition_file)
    ]
    definition_line = getattr(definition, "line", 0) or 0
    definition_kind = str(getattr(definition, "type", ""))
    if len(candidates) == 1:
        entry = candidates[0]
        if entry.get("file") and not file_matches:
            return None
        if entry.get("kind") and str(entry["kind"]) != definition_kind:
            return None
        if entry.get("line") and definition_line and entry["line"] != definition_line:
            return None
        return entry
    exact = [
        entry
        for entry in file_matches
        if (entry.get("line", 0) or 0) == definition_line
        and str(entry.get("kind", "")) == definition_kind
    ]
    return exact[0] if len(exact) == 1 else None


def test_evidence_index_matches_scanning_every_entry():
    rng = random.Random(7)
    files = [
        None, "", ".", "mod.py", "pkg/mod.py", "a/pkg/mod.py", "./pkg/mod.py",
        "/abs/pkg/mod.py", "/abs/mod.py", "pkg/", "/", "other.py",
    ]
    definition_files = files + [Path("/abs/pkg/mod.py"), Path("pkg/mod.py")]
    names = ["A", "B", "C"]
    for _ in range(1500):
        symbols = []
        for _ in range(rng.randint(0, 6)):
            entry = {"qualified_name": rng.choice(names)}
            if rng.random() < 0.85:
                entry["file"] = rng.choice(files)
            if rng.random() < 0.7:
                entry["line"] = rng.choice([0, 1, 2])
            if rng.random() < 0.7:
                entry["kind"] = rng.choice(["function", "class"])
            symbols.append(entry)
        reference = {}
        for entry in symbols:
            reference.setdefault(entry["qualified_name"], []).append(entry)
        indexed = dead_code_result._evidence_by_name({"symbols": symbols})
        for _ in range(6):
            definition = SimpleNamespace(
                name=rng.choice(names + ["Z"]),
                filename=rng.choice(definition_files),
                line=rng.choice([0, 1, 2, None]),
                type=rng.choice(["function", "class"]),
            )
            want = _reference_evidence_for_definition(reference, definition)
            got = dead_code_result._evidence_for_definition(indexed, definition)
            assert got is want, (symbols, definition)


def test_same_file_duplicates_resolve_by_location_from_one_index(monkeypatch):
    symbols = [
        {"qualified_name": "same", "file": "src/app.ts", "line": line, "kind": "function"}
        for line in range(1, 513)
    ]
    symbols.append(
        {"qualified_name": "same", "file": "src/app.ts", "line": 7, "kind": "function"}
    )
    builds = []
    original = dead_code_result._NamedEvidence._index

    def counted(self):
        builds.append(self)
        original(self)

    monkeypatch.setattr(dead_code_result._NamedEvidence, "_index", counted)
    indexed = dead_code_result._evidence_by_name({"symbols": symbols})
    for line in range(1, 513):
        definition = SimpleNamespace(
            name="same", filename="/repo/src/app.ts", line=line, type="function"
        )
        found = dead_code_result._evidence_for_definition(indexed, definition)
        assert found is (None if line == 7 else symbols[line - 1])
    assert len(builds) == 1


def test_project_source_trees_are_shared_only_for_identical_text(tmp_path):
    tmp_path = tmp_path.resolve()
    plain = tmp_path / "plain.py"
    plain.write_text("value = 1\n")
    marked = tmp_path / "marked.py"
    marked.write_bytes(b"\xef\xbb\xbfvalue = 2\n")
    with python_ast_cache_session():
        _, cached = load_python_module(plain, MODE_STRICT)
        first = ProjectSourceIndex(tmp_path, [plain, marked])
        second = ProjectSourceIndex(tmp_path, [plain, marked])
        assert first.trees[plain.resolve()] is cached
        assert second.trees[plain.resolve()] is cached
        source = marked.read_text(encoding="utf-8")
        try:
            ast.parse(source)
            parses_with_mark = True
        except SyntaxError:
            parses_with_mark = False
        assert (marked.resolve() in first.trees) is parses_with_mark
        assert parse_source_text(plain, "value = 3\n") is not cached
    outside_first = ProjectSourceIndex(tmp_path, [plain])
    outside_second = ProjectSourceIndex(tmp_path, [plain])
    assert outside_first.trees[plain.resolve()] is not outside_second.trees[
        plain.resolve()
    ]
    assert parse_source_text(plain, "def broken(:\n") is None


def test_rendered_scripts_follow_a_handler_edited_between_passes(tmp_path):
    tmp_path = tmp_path.resolve()
    web = tmp_path / "web"
    web.mkdir()
    scripts = {str(web / "shapes.js"), str(web / "legacy.js")}
    for script in scripts:
        Path(script).write_text("var value = 1;\n")
    handler = tmp_path / "app.py"

    def render(script):
        handler.write_text(
            "from flask import Flask\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/")\n'
            "def index():\n"
            f"    return '<script src=\"web/{script}\"></script>'\n"
        )
        roots, _ = file_references.collect_ts_path_references(
            tmp_path, scripts, scripts
        )
        return {Path(root).name for root in roots}

    with python_ast_cache_session():
        assert render("shapes.js") == {"shapes.js"}
        assert render("legacy.js") == {"legacy.js"}


def test_dynamic_module_reads_are_decided_once_per_file(tmp_path, monkeypatch):
    names = [f"value_{index}" for index in range(40)]
    source = "".join(f"{name} = {index}\n" for index, name in enumerate(names))
    path = tmp_path / "module.py"
    path.write_text(source + "print(globals())\n")
    builds = []
    original = bindings._index_module_reads

    def counted(tree):
        builds.append(tree)
        return original(tree)

    monkeypatch.setattr(bindings, "_index_module_reads", counted)
    assert all(bindings.module_binding_reads(str(path), name) is None for name in names)
    assert len(builds) == 1


def test_function_locals_share_one_walk_of_the_module(tmp_path, monkeypatch):
    names = [f"local_{index}" for index in range(40)]
    body = "".join(f"    {name} = {index}\n" for index, name in enumerate(names))
    path = tmp_path / "module.py"
    path.write_text("def owner():\n" + body + "    return local_0\n")
    builds = []
    original = bindings._index_scopes

    def counted(tree):
        builds.append(tree)
        return original(tree)

    monkeypatch.setattr(bindings, "_index_scopes", counted)
    for line, name in enumerate(names, start=2):
        assert bindings.local_binding_owner(str(path), name, line) is not None
        expected = [len(names) + 2] if name == "local_0" else []
        assert bindings.local_binding_reads(str(path), name, line) == expected
    assert len(builds) == 1


def test_nested_global_declarations_cost_one_pass_over_the_module(tmp_path, monkeypatch):
    depth = 30
    lines = []
    for level in range(depth):
        pad = "    " * level
        lines.append(f"{pad}def f{level}():")
        lines.append(f"{pad}    global g{level}")
        lines.append(f"{pad}    g{level} = {level}")
    pad = "    " * depth
    lines.append(f"{pad}return " + " + ".join(f"r{index}" for index in range(400)))
    source = "\n".join(lines) + "\n"
    path = tmp_path / "module.py"
    path.write_text(source)
    tree = ast.parse(source)
    for level in range(depth):
        line = 3 * level + 3
        assert bindings.local_binding_owner(str(path), f"g{level}", line) is None
        assert _reference_owner(tree, f"g{level}", line) is None
    visits = []
    original = ast.iter_child_nodes

    def counted(node):
        visits.append(node)
        return original(node)

    bindings._parse_cached.cache_clear()
    monkeypatch.setattr(ast, "iter_child_nodes", counted)
    for level in range(depth):
        bindings.local_binding_owner(str(path), f"g{level}", 3 * level + 3)
    monkeypatch.setattr(ast, "iter_child_nodes", original)
    nodes = sum(1 for _ in ast.walk(tree))
    assert len(visits) <= 2 * nodes


def test_scan_leaves_the_host_collector_alone(tmp_path):
    (tmp_path / "module.py").write_text("def used():\n    return 1\n\nused()\n")
    frozen = gc.get_freeze_count()
    assert gc.isenabled()
    analyze(str(tmp_path), conf=0, grep_verify=True)
    assert gc.isenabled()
    assert gc.get_freeze_count() == frozen


def test_shared_trees_survive_a_scan_unchanged(tmp_path):
    tmp_path = tmp_path.resolve()
    source = "import os\n\ndef used():\n    return os.sep\n\nused()\n"
    path = tmp_path / "module.py"
    path.write_text(source)
    with python_ast_cache_session():
        _, tree = load_python_module(path, MODE_STRICT)
        before = ast.dump(tree, include_attributes=True)
        ProjectSourceIndex(tmp_path, [path])
        bindings.local_binding_owner(str(path), "x", 4)
        assert ast.dump(tree, include_attributes=True) == before
