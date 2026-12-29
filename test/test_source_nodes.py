import ast
import io
import json
import pickle

import pytest

from skylos.analysis.ast_cache import (
    MODE_STRICT,
    load_python_module,
    python_ast_cache_session,
    release_python_trees,
)
from skylos.analysis.file_worker import process_file
from skylos.analyzer import Skylos
from skylos.core.python_local_bindings import parsed_python_source
from skylos.visitors.base import Definition

SOURCE = '''\
import os as system


class Base:
    """Docs."""

    size: int = 1

    def run(self, value, *rest, key=None):
        def inner(item=lambda x: x):
            return item

        return inner() if value else key


class Child(Base):
    async def wait(self):
        first, second = 1, 2
        return first
'''


def _definitions(path):
    return process_file(path, "sample", project_root=path.parent, detach_nodes=True)


class TreeFreeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        assert module not in {"ast", "_ast"}, f"the result holds a {name} node"
        return super().find_class(module, name)


def _dump(node):
    return ast.dump(node, include_attributes=True)


@pytest.mark.parametrize("session", [True, False])
def test_nodes_read_back_after_a_worker_round_trip(tmp_path, session):
    path = tmp_path / "sample.py"
    path.write_text(SOURCE, encoding="utf-8")
    expected = {
        (type(node), node.lineno, node.col_offset): _dump(node)
        for node in ast.walk(ast.parse(SOURCE))
        if hasattr(node, "lineno")
    }

    result = TreeFreeUnpickler(io.BytesIO(pickle.dumps(_definitions(path)))).load()

    def check():
        nodes = [item.node for item in result[0] if item.node is not None]
        assert {"Base", "Child", "run", "wait"} <= {
            getattr(node, "name", None) for node in nodes
        }
        for node in nodes:
            assert _dump(node) == expected[type(node), node.lineno, node.col_offset]
        class_defs = result[5].class_defs
        assert set(class_defs) == {"Base", "Child"}
        assert "Missing" not in class_defs and class_defs.get("Missing") is None
        assert class_defs["Child"].bases[0].id == "Base"

    if session:
        with python_ast_cache_session():
            check()
            _, tree = load_python_module(path, MODE_STRICT)
            assert result[5].class_defs["Base"] in tree.body
    else:
        check()


def test_nodes_describe_the_analyzed_text_when_the_file_changes(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text(SOURCE, encoding="utf-8")
    result = _definitions(path)
    path.write_text("value = 1\n", encoding="utf-8")

    with python_ast_cache_session():
        child = next(item for item in result[0] if item.simple_name == "Child")
        assert child.node.name == "Child"
        assert child.node.lineno == child.line


def test_nodes_keep_the_configured_body_mask(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.skylos.masking]\nnames = ["run"]\n', encoding="utf-8"
    )
    path = tmp_path / "sample.py"
    path.write_text(SOURCE, encoding="utf-8")

    with python_ast_cache_session():
        result = _definitions(path)
        run = next(item for item in result[0] if item.simple_name == "run")
        assert [type(node) for node in run.node.body] == [ast.Pass]
        _, tree = load_python_module(path, MODE_STRICT)
        assert len(tree.body[1].body[2].body) == 2


def test_verification_reads_the_shared_tree_until_it_is_released(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text(SOURCE, encoding="utf-8")

    with python_ast_cache_session():
        _, tree = load_python_module(path, MODE_STRICT)
        assert parsed_python_source(str(path)) is tree

        release_python_trees()

        parsed = parsed_python_source(str(path))
        assert parsed is not tree
        assert _dump(parsed) == _dump(tree)


def test_a_file_that_does_not_parse_has_no_shared_tree(tmp_path):
    path = tmp_path / "broken.py"
    path.write_text("def broken(:\n", encoding="utf-8")

    with python_ast_cache_session():
        assert load_python_module(path, MODE_STRICT)[1] is None
        assert parsed_python_source(str(path)) is None


def test_only_empty_containers_are_dropped():
    definition = Definition("mod.run", "function", "mod.py", 3)
    definition.calls.add("mod.other")
    assert definition.called_by == set()
    assert definition.why_unused == []

    definition.drop_empty_containers()

    assert definition.calls == {"mod.other"}
    definition.called_by.add("mod.main")
    definition.why_unused.append("no caller")
    restored = pickle.loads(pickle.dumps(definition))
    assert restored.calls == {"mod.other"}
    assert restored.called_by == {"mod.main"}
    assert restored.why_unused == ["no caller"]
    assert restored.decorators == []


def test_a_scan_that_frees_its_sources_reports_the_same(tmp_path):
    (tmp_path / "sample.py").write_text(SOURCE, encoding="utf-8")
    (tmp_path / "main.py").write_text(
        "from sample import Child\n\n\ndef unused():\n    return Child().run(1)\n",
        encoding="utf-8",
    )
    reports = []
    for keep_sources in (True, False):
        scanner = Skylos(keep_sources=keep_sources)
        reports.append(json.loads(scanner.analyze(str(tmp_path), trace_file=False)))
        nodes = [item._node for item in scanner.defs.values() if item._node]
        assert nodes and not any(isinstance(node, ast.AST) for node in nodes)
        modules = scanner._python_reachability_report.index.modules
        assert len(modules) == (2 if keep_sources else 0)

    assert reports[0] == reports[1]
    assert "main.unused" in {row["full_name"] for row in reports[0]["unused_functions"]}
