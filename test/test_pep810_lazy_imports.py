import ast
import json
import sys

import pytest

from skylos.analysis.architecture_support import find_package_boundary_modules
from skylos.analysis.circular_deps import CircularDependencyRule
from skylos.analysis.file_processing import collect_python_raw_imports
from skylos.analysis.file_worker import _parse_python_source
from skylos.analyzer import analyze
from skylos.rules.quality.clones import python_imports_outside_tests
from skylos.visitors.base import Visitor


def _scan(tmp_path, files):
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), grep_verify=True, trace_file=False))
    assert not result.get("analysis_errors")
    return result


@pytest.mark.skipif(sys.version_info < (3, 15), reason="Requires PEP 810 syntax")
def test_issue_1358(tmp_path):
    result = _scan(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/a.py": (
                "lazy import json\n"
                "lazy import readline\n"
                "lazy import pkg.b\n"
                "import os\n\n"
                '__lazy_modules__ = ["os"]\n\n'
                "def dump(x):\n"
                "    return json.dumps(x), pkg.b.helper()\n"
            ),
            "pkg/b.py": "lazy from pkg import a\n\ndef helper():\n    return a.dump\n",
        },
    )
    assert {(f["name"], f["line"]) for f in result["unused_imports"]} == {
        ("readline", 2),
        ("os", 4),
    }
    assert not result.get("unused_variables")
    assert not result.get("circular_dependencies")


def test_metadata_does_not_count_as_an_import_use(tmp_path):
    result = _scan(
        tmp_path,
        {"mod.py": '__lazy_modules__ = ["os"]\n\n\nimport os\n'},
    )
    assert [f["name"] for f in result["unused_imports"]] == ["os"]


def test_real_string_lookup_still_counts(tmp_path):
    result = _scan(
        tmp_path,
        {"mod.py": 'import os\n\n\nprint(globals()["os"])\n'},
    )
    assert not result.get("unused_imports")


def test_only_eager_imports_get_side_effect_credit():
    tree = ast.parse(
        'import readline\n__lazy_modules__ = ["readline", "rlcompleter"]\n'
        "import rlcompleter as completion\n"
    )
    visitor = Visitor("mod", "mod.py")
    visitor.visit(tree)
    refs = {name for name, _ in visitor.refs}
    assert "readline" in refs
    assert "rlcompleter" not in refs
    assert not any(d.simple_name == "__lazy_modules__" for d in visitor.defs)


@pytest.mark.parametrize("mode", ["ast", "raw"])
@pytest.mark.parametrize(
    ("source", "explicit"),
    [
        ("import pkg.b as dep", True),
        ("from . import b as dep", True),
        ('__lazy_modules__ = ["pkg.b"]\nimport pkg.b as dep', False),
        ('__lazy_modules__ = ("pkg",)\nfrom . import b as dep', False),
        ('__lazy_modules__: set[str] = {"pkg.b"}\nfrom .b import f as dep', False),
    ],
)
def test_deferred_edges_stay_in_architecture_only(mode, source, explicit):
    tree = ast.parse(source + "\ndef use():\n    return dep\n")
    if explicit:
        tree.body[0].is_lazy = 1
    rule = CircularDependencyRule()
    for module, ast_tree in (("pkg.a", tree), ("pkg.b", ast.parse("import pkg.a"))):
        path = module.replace(".", "/") + ".py"
        if mode == "raw":
            imports = collect_python_raw_imports(ast_tree, path, module)
            rule.add_file_imports(path, module, imports)
        else:
            rule.add_file(ast_tree, path, module)

    assert rule.analyze() == []
    analyzer = rule._analyzer
    assert dict(analyzer.dependencies) == {"pkg.b": {"pkg.a"}}
    assert dict(analyzer.architecture_dependencies) == {
        "pkg.a": {"pkg.b"},
        "pkg.b": {"pkg.a"},
    }
    assert {d.to_module for d in analyzer.architecture_imports} == {"pkg.a", "pkg.b"}


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ('import pkg.b\n__lazy_modules__ = ["pkg.b"]', 1),
        ('__lazy_modules__ = ["pkg.b"]\nfrom . import b', 2),
        ('__lazy_modules__ = ["pkg"]\nimport pkg.b', 2),
        ('__lazy_modules__ = ["pkg.b"]\nfrom .b import *', 2),
        ('__lazy_modules__ = ["pkg.b"]\n__lazy_modules__ = build()\nimport pkg.b', 3),
        ('__lazy_modules__ = ["pkg.b"]\n__lazy_modules__.clear()\nimport pkg.b', 3),
        ('__lazy_modules__ = ["pkg.b"]\nimport pkg.b\nprint(pkg.b.x)', 2),
        ('__lazy_modules__ = ["pkg.b"]\nimport pkg.b as b\ndef use(x=b.f): pass', 2),
        (
            '__lazy_modules__ = ["pkg.b"]\nimport pkg.b\nimport pkg.b as __lazy_modules__\nimport pkg.b',
            4,
        ),
    ],
)
def test_eager_cycle_keeps_import_locations(source, line):
    rule = CircularDependencyRule()
    rule.add_file(ast.parse(source), "pkg/a.py", "pkg.a")
    rule.add_file(ast.parse("import pkg.a"), "pkg/b.py", "pkg.b")
    (finding,) = rule.analyze()
    assert finding["rule_id"] == "SKY-CIRC"
    locations = {
        (loc["file"], loc["start_line"]) for loc in finding["related_locations"]
    }
    assert locations == {
        ("pkg/a.py", line),
        ("pkg/b.py", 1),
    }


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "import pkg.b, pkg.c\nprint(pkg.b.value)",
            [("pkg.b", 1, "import", ["pkg.b"]), ("pkg.c", 1, "lazy_import", ["pkg.c"])],
        ),
        (
            "from . import b as dep, c\nprint(dep)",
            [("pkg", 1, "from_import", ["b"]), ("pkg", 1, "lazy_from_import", ["c"])],
        ),
    ],
)
def test_reading_one_lazy_name_leaves_the_other_deferred(source, expected):
    tree = ast.parse(source)
    tree.body[0].is_lazy = 1
    assert collect_python_raw_imports(tree, "pkg/a.py", "pkg.a") == expected


def test_type_checking_and_script_only_reads_do_not_force_import():
    tree = ast.parse(
        "from typing import TYPE_CHECKING\n"
        "import pkg.b\n"
        "if TYPE_CHECKING:\n    check(pkg.b)\n"
        "if __name__ == '__main__':\n    print(pkg.b)\n"
    )
    tree.body[1].is_lazy = 1
    assert collect_python_raw_imports(tree, "pkg/a.py", "pkg.a")[1] == (
        "pkg.b",
        2,
        "lazy_import",
        ["pkg.b"],
    )


def test_lazy_package_reexports_keep_boundaries_and_production_references(tmp_path):
    path = tmp_path / "pkg" / "__init__.py"
    tree = ast.parse('__lazy_modules__ = ["pkg"]\nfrom . import child')
    imports = {path: collect_python_raw_imports(tree, path, "pkg")}
    modules = {"pkg": str(path), "pkg.child": str(path.parent / "child.py")}
    assert find_package_boundary_modules(imports, {path: "pkg"}, modules) == {
        "pkg.child"
    }
    assert python_imports_outside_tests(imports, tmp_path) == {"pkg", "pkg.child"}


@pytest.mark.parametrize(
    "source", ["def f():\n    lazy import os", "lazy from pkg import *", "lazy import"]
)
def test_invalid_lazy_imports_still_raise(source):
    with pytest.raises(SyntaxError):
        _parse_python_source(source, "mod.py")
