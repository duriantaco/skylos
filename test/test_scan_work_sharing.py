"""Indexes and caches shared across a scan answer like the code they replaced.

Large scans rebuild nothing per candidate or per pass: binding owners and
module reads are indexed once per file, a definition index resolves each
filename once and knows its importing paths, evidence is grouped by file,
project source indexes reuse the run's trees, and long-lived objects stay out
of full garbage collections. Each test pins one of these to the old answers.
"""

import ast
import gc
import random
import textwrap
from pathlib import Path
from types import SimpleNamespace

from skylos.analysis.ast_cache import (
    MODE_STRICT,
    freeze_run_heap,
    load_python_module,
    parse_paused,
    parse_source_text,
    python_ast_cache_session,
)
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
        if bindings._binds_at(node, name, line):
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


def test_rendered_script_entries_are_interpreted_once_per_run(tmp_path, monkeypatch):
    from skylos.deadcode import python_browser_effects

    one = tmp_path / "one.py"
    two = tmp_path / "two.py"
    one.write_text("a = 1\n")
    two.write_text("b = 2\n")
    calls = []

    def fake_entries(index, *, classic_only=False):
        calls.append(sorted(index.trees))
        return {tmp_path / "static" / "app.js"}

    monkeypatch.setattr(python_browser_effects, "project_script_entry_files", fake_entries)
    with python_ast_cache_session():
        first = file_references._rendered_script_entry_files(tmp_path, [one, two])
        second = file_references._rendered_script_entry_files(tmp_path, [two, one])
    assert first == second == frozenset({tmp_path / "static" / "app.js"})
    assert len(calls) == 1
    file_references._rendered_script_entry_files(tmp_path, [one, two])
    file_references._rendered_script_entry_files(tmp_path, [one, two])
    assert len(calls) == 3


def test_paused_parse_restores_the_collector_state():
    assert gc.isenabled()
    assert isinstance(parse_paused("value = 1\n"), ast.Module)
    assert gc.isenabled()
    try:
        parse_paused("def broken(:\n")
    except SyntaxError:
        pass
    assert gc.isenabled()
    gc.disable()
    try:
        parse_paused("value = 1\n")
        assert not gc.isenabled()
    finally:
        gc.enable()


def test_run_heap_is_frozen_only_inside_a_session_and_released_after():
    assert gc.get_freeze_count() == 0
    freeze_run_heap()
    assert gc.get_freeze_count() == 0
    with python_ast_cache_session():
        with python_ast_cache_session():
            freeze_run_heap()
            assert gc.get_freeze_count() > 0
        assert gc.get_freeze_count() > 0
    assert gc.get_freeze_count() == 0


def test_run_heap_leaves_a_host_freeze_alone():
    gc.freeze()
    try:
        host_frozen = gc.get_freeze_count()
        with python_ast_cache_session():
            freeze_run_heap()
            assert gc.get_freeze_count() == host_frozen
        assert gc.get_freeze_count() == host_frozen
    finally:
        gc.unfreeze()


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
