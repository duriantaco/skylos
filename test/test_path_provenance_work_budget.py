"""Caller discovery limits keep findings visible without depending on timing."""

import ast
import json

import pytest

from skylos.analyzer import analyze
from skylos.rules.danger.danger_fs import path_provenance
from test.fixture_paths import write_fixture


def _scan(tmp_path, source):
    write_fixture(tmp_path, "pyproject.toml", '[project]\nname = "proj"\n')
    write_fixture(tmp_path, "app.py", source)
    return json.loads(analyze(str(tmp_path), enable_danger=True))


def _path_rows(report, symbol, category="danger"):
    return [
        row
        for row in report.get(category, [])
        if row["rule_id"] == "SKY-D215" and row.get("symbol") == symbol
    ]


def _operand_findings(path, source, symbols):
    findings = []
    for function in ast.parse(source).body:
        if not isinstance(function, ast.FunctionDef) or function.name not in symbols:
            continue
        operand = next(
            node for node in ast.walk(function) if isinstance(node, ast.BinOp)
        )
        findings.append(
            {
                "rule_id": "SKY-D215",
                "file": str(path),
                "line": operand.lineno,
                "symbol": function.name,
                "metadata": {
                    "path_source": "helper_parameter",
                    "path_operand": {
                        "line": operand.lineno,
                        "col": operand.col_offset,
                        "end_line": operand.end_lineno,
                        "end_col": operand.end_col_offset,
                    },
                },
            }
        )
    return findings


def test_acyclic_parameter_name_collisions_bound_caller_discovery(
    tmp_path, monkeypatch
):
    # Each reference makes values() ask for another function's callers with
    # depth=0. An expression-depth check alone cannot stop this acyclic chain.
    project = path_provenance._Project(tmp_path, complete=True)
    source = "def f0():\n    pass\n\n" + "".join(
        f"def f{index}(f{index - 1}):\n    return f{index - 1}\n\n"
        for index in range(1, 96)
    )
    project._add_python(tmp_path / "app.py", source)
    project._index()
    unit, _, scope, _ = next(iter(project.function_info.values()))
    entered = []
    original = project._call_sites

    def counting(unit, fn):
        entered.append(fn.name)
        return original(unit, fn)

    monkeypatch.setattr(project, "_call_sites", counting)

    with pytest.raises(path_provenance._ResolutionLimit, match="depth limit"):
        project.call_sites(unit, scope.node)

    assert len(entered) <= path_provenance._MAX_RESOLUTION_DEPTH
    assert not project._sites_active
    assert not project._value_active
    assert not project._param_value_active


@pytest.mark.parametrize("limit", ["depth", "work"])
def test_exhausted_caller_resolution_keeps_original_findings(
    tmp_path, monkeypatch, limit
):
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    if limit == "depth":
        monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_DEPTH", 4)
    else:
        monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_WORK", 24)
    source = (
        "from pathlib import Path\n\n"
        "def f0(name):\n    return (Path('/srv') / name).read_text()\n\n"
        + "".join(
            f"def f{index}(f{index - 1}):\n    return f{index - 1}\n\n"
            for index in range(1, 20)
        )
    )

    report = _scan(tmp_path, source)

    rows = _path_rows(report, "f0")
    assert rows
    assert not _path_rows(report, "f0", "suppressed")
    for row in rows:
        record = row["metadata"]["path_provenance"]
        assert record["status"] == "incomplete"
        assert any(
            f"caller resolution {limit}" in step
            for chain in record["incomplete"]
            for step in chain
        )


def test_work_budget_is_shared_by_findings_and_interrupted_facts_are_not_reused(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_WORK", 24)
    source = (
        "from pathlib import Path\n\n"
        "def f0(name):\n    return (Path('/srv') / name).read_text()\n\n"
        + "".join(
            f"def f{index}(f{index - 1}):\n    return f{index - 1}\n\n"
            for index in range(1, 20)
        )
        + "def second(name):\n    return (Path('/srv') / name).read_text()\n\n"
        "second('notes.txt')\n"
    )
    path = write_fixture(tmp_path, "app.py", source)
    findings = _operand_findings(path, source, {"f0", "second"})
    projects = []
    original = path_provenance._Project.load

    def loading(*args, **kwargs):
        project = original(*args, **kwargs)
        projects.append(project)
        return project

    monkeypatch.setattr(path_provenance._Project, "load", loading)
    suppressed = []

    kept = path_provenance.resolve_helper_parameter_findings(
        findings, scan_path=str(tmp_path), project_root=tmp_path, suppressed=suppressed
    )

    assert [row["symbol"] for row in kept] == ["f0", "second"]
    assert not suppressed
    assert all(
        row["metadata"]["path_provenance"]["status"] == "incomplete"
        for row in kept
    )
    assert len(projects) == 1
    assert projects[0]._resolution_work == 25


def test_partial_subclass_cache_is_not_reused_after_a_limit(tmp_path, monkeypatch):
    source = (
        "from pathlib import Path\n"
        "class Base:\n"
        "    def __init__(self, name):\n        self.name = name\n"
        "class Child(Base):\n    pass\n"
        "base = Base('notes.txt')\n"
        "def before(name):\n    return (Path('/srv') / name).read_text()\n"
        "before('safe.txt')\n"
        "def first():\n    return (Path('/srv') / base.name).read_text()\n"
        "def second():\n    return (Path('/srv') / base.name).read_text()\n"
    )
    path = write_fixture(tmp_path, "app.py", source)
    findings = _operand_findings(path, source, {"before", "first", "second"})
    projects = []
    original_subclasses = path_provenance._Project.subclasses

    def interrupted_subclasses(project, node):
        if project._subclasses is None:
            # The real index seeds an empty dictionary before resolving bases.
            # Exhaust work on the next base lookup, leaving that cache partial.
            monkeypatch.setattr(
                path_provenance, "_MAX_RESOLUTION_WORK", project._resolution_work
            )
            projects.append(project)
        return original_subclasses(project, node)

    monkeypatch.setattr(
        path_provenance._Project, "subclasses", interrupted_subclasses
    )
    classified = []
    original_classify = path_provenance._classify

    def counting(project, tracers, finding):
        classified.append(finding["symbol"])
        return original_classify(project, tracers, finding)

    monkeypatch.setattr(path_provenance, "_classify", counting)
    suppressed = []

    kept = path_provenance.resolve_helper_parameter_findings(
        findings, scan_path=str(tmp_path), project_root=tmp_path, suppressed=suppressed
    )

    assert classified == ["before", "first"]
    assert len(projects) == 1
    assert projects[0]._subclasses == {}
    assert [row["symbol"] for row in kept] == ["first", "second"]
    assert all(
        row["metadata"]["path_provenance"]["status"] == "incomplete"
        for row in kept
    )
    assert [row["symbol"] for row in suppressed] == ["before"]
    assert suppressed[0]["metadata"]["path_provenance"]["status"] == "safe"


@pytest.mark.parametrize("untrusted", [False, True])
def test_short_caller_chains_still_resolve_safe_and_untrusted_values(
    tmp_path, monkeypatch, untrusted
):
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    source = (
        "from pathlib import Path\n\n"
        "def read_file(name):\n    return (Path('/srv') / name).read_text()\n\n"
    )
    if untrusted:
        source += (
            "from flask import Flask, request\napp = Flask(__name__)\n"
            "@app.route('/read')\ndef view():\n"
            "    return read_file(request.args['name'])\n"
        )
    else:
        source += "read_file('notes.txt')\n"

    report = _scan(tmp_path, source)

    category = "danger" if untrusted else "suppressed"
    rows = _path_rows(report, "read_file", category)
    assert rows
    assert all(
        row["metadata"]["path_provenance"]["status"]
        == ("untrusted" if untrusted else "safe")
        for row in rows
    )


@pytest.mark.parametrize("command", [False, True])
def test_dynamic_import_and_argv_limits_remain_visible_without_source_claims(
    tmp_path, monkeypatch, command
):
    from skylos.rules.danger.python_security_gaps import scan

    monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_WORK", 0)
    if command:
        source = (
            "import subprocess, shlex\n"
            "def consume(cmd):\n    return subprocess.run(cmd)\n"
            "def another(cmd):\n    return subprocess.run(cmd)\n"
        )
    else:
        source = (
            "import importlib\n"
            "def load(name):\n    return importlib.import_module(name)\n"
            "def another(name):\n    return importlib.import_module(name)\n"
        )
    path = write_fixture(tmp_path, "app.py", source)
    charges = []
    original = path_provenance._Project._charge_resolution

    def charging(project):
        charges.append(project)
        return original(project)

    monkeypatch.setattr(path_provenance._Project, "_charge_resolution", charging)
    findings = []

    scan(ast.parse(source), path, findings, project_root=tmp_path)

    rows = [row for row in findings if row["rule_id"] in {"SKY-D357", "SKY-D212"}]
    assert [row["rule_id"] for row in rows] == [
        "SKY-D212" if command else "SKY-D357"
    ] * 2
    assert len(charges) == 1
    for row in rows:
        record = row["metadata"]["source_provenance"]
        assert record["status"] == "incomplete"
        assert "caller resolution work budget" in record["limits"][0]
        assert "security_evidence" not in row
        assert "could not complete" in row["message"]

    monkeypatch.setenv("SKYLOS_JOBS", "1")
    report = json.loads(analyze(str(tmp_path), enable_danger=True))
    reported = [
        row
        for row in report.get("danger", [])
        if row["rule_id"] in {"SKY-D357", "SKY-D212"}
    ]
    assert len(reported) == 2
    assert all(
        row["metadata"]["source_provenance"]["status"] == "incomplete"
        for row in reported
    )
    assert not any(
        row.get("rule_id") == "analysis_error"
        for row in report.get("danger", [])
    )


@pytest.mark.parametrize("command_first", [False, True])
def test_import_and_command_tracers_do_not_share_interrupted_project_caches(
    tmp_path, monkeypatch, command_first
):
    from skylos.rules.danger.project_security_sources import ProjectSources

    monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_WORK", 0)
    cases = [
        (
            "loader.py",
            "import importlib\ndef load(name):\n    importlib.import_module(name)\n",
            "import_evidence",
        ),
        (
            "command.py",
            "import subprocess, shlex\ndef consume(cmd):\n    subprocess.run(cmd)\n",
            "command_evidence",
        ),
    ]
    # Construct a single shared graph after both source files exist.
    for relative, source, _ in cases:
        write_fixture(tmp_path, relative, source)
    sources = ProjectSources(tmp_path)
    if command_first:
        cases.reverse()
    markers = []
    for relative, source, method in cases:
        call = next(
            node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
        )
        markers.append(getattr(sources, method)(tmp_path / relative, call))

    assert markers[0] == markers[1]
    assert "caller resolution work budget" in markers[0]["resolution_incomplete"]
    assert sources.project._resolution_work == 1


def test_sql_and_redirect_limits_share_a_sticky_incomplete_verdict(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    monkeypatch.setattr(path_provenance, "_MAX_RESOLUTION_WORK", 0)
    charges = []
    original = path_provenance._Project._charge_resolution

    def charging(project):
        charges.append(project)
        return original(project)

    monkeypatch.setattr(path_provenance._Project, "_charge_resolution", charging)

    report = _scan(
        tmp_path,
        "from flask import redirect\n"
        "def lookup(query):\n    cursor.execute(query)\n"
        "def finish(target):\n    return redirect(target)\n",
    )

    rows = [
        row
        for row in report.get("danger", [])
        if row["rule_id"] in {"SKY-D211", "SKY-D230"}
    ]
    assert {row["rule_id"] for row in rows} == {"SKY-D211", "SKY-D230"}
    assert len(charges) == 1
    for row in rows:
        provenance = (
            "sql_provenance" if row["rule_id"] == "SKY-D211"
            else "redirect_provenance"
        )
        record = row["metadata"][provenance]
        assert record["status"] == "incomplete"
        assert "caller resolution work budget" in record["limits"][0]
        assert not row["metadata"].get("security_evidence")
    assert not any(
        row["rule_id"] in {"SKY-D211", "SKY-D230"}
        for row in report.get("suppressed", [])
    )


def test_depth_limited_diamond_call_graph_stays_bounded_and_sound(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(path_provenance, "_MAX_CALLER_DEPTH", 6)
    lines = [
        "from pathlib import Path",
        "",
        "def sink_deep(p):",
        "    return (Path('/srv') / p).read_text()",
        "",
        "def sink_shallow(p):",
        "    return (Path('/srv') / p).read_text()",
        "",
    ]
    for i in range(10):
        nxt = "sink_deep" if i == 0 else f"d{i - 1}"
        lines.append(f"def d{i}(p):")
        lines.append(f"    {nxt}(p)")
        lines.append(f"    return {nxt}(p)")
        lines.append("")
    lines.extend(
        [
            "def safe_entry():",
            "    d9('ok.txt')",
            "    sink_shallow('ok.txt')",
            "    return d4('ok.txt')",
            "",
        ]
    )
    source = "\n".join(lines)
    path = write_fixture(tmp_path, "app.py", source)
    findings = _operand_findings(path, source, {"sink_deep", "sink_shallow"})
    suppressed = []
    kept = path_provenance.resolve_helper_parameter_findings(
        findings, scan_path=str(tmp_path), project_root=tmp_path, suppressed=suppressed
    )

    assert [row["symbol"] for row in kept] == ["sink_deep"]
    assert kept[0]["metadata"]["path_provenance"]["status"] == "incomplete"
    assert [row["symbol"] for row in suppressed] == ["sink_shallow"]
    assert suppressed[0]["metadata"]["path_provenance"]["status"] == "safe"


def test_depth_memo_does_not_leak_incomplete_to_shallower_call(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(path_provenance, "_MAX_CALLER_DEPTH", 4)
    source = (
        "from pathlib import Path\n\n"
        "def shared_sink(p):\n"
        "    return (Path('/srv') / p).read_text()\n\n"
        "def mid(p):\n"
        "    return shared_sink(p)\n\n"
        "def deep1(p):\n"
        "    return mid(p)\n\n"
        "def deep2(p):\n"
        "    return deep1(p)\n\n"
        "def deep3(p):\n"
        "    return deep2(p)\n\n"
        "def deep_sink(p):\n"
        "    deep3(p)\n"
        "    return (Path('/srv') / p).read_text()\n\n"
        "def root():\n"
        "    deep_sink('a.txt')\n"
        "    mid('b.txt')\n"
    )
    path = write_fixture(tmp_path, "app.py", source)
    findings = _operand_findings(path, source, {"deep_sink", "shared_sink"})
    suppressed = []
    kept = path_provenance.resolve_helper_parameter_findings(
        findings, scan_path=str(tmp_path), project_root=tmp_path, suppressed=suppressed
    )
    all_rows = {row["symbol"]: row for row in [*kept, *suppressed]}
    assert all_rows["shared_sink"]["metadata"]["path_provenance"]["status"] == "incomplete"
    assert all_rows["deep_sink"]["metadata"]["path_provenance"]["status"] == "safe"


def test_depth_limited_parent_does_not_pollute_permanent_param_memo(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(path_provenance, "_MAX_CALLER_DEPTH", 3)
    source = (
        "from pathlib import Path\n\n"
        "def leaf(p):\n"
        "    return (Path('/srv') / p).read_text()\n\n"
        "def mid(p):\n"
        "    return leaf(p)\n\n"
        "def c1(p):\n"
        "    return mid(p)\n\n"
        "def c2(p):\n"
        "    return c1(p)\n\n"
        "def shallow_sink(p):\n"
        "    return (Path('/srv') / p).read_text()\n\n"
        "def caller():\n"
        "    c2('ok.txt')\n"
        "    mid('ok.txt')\n"
        "    shallow_sink('ok.txt')\n"
    )
    project = path_provenance._Project(tmp_path, complete=True)
    unit = project._add_python(tmp_path / "app.py", source)
    project._index()
    tracer = path_provenance._Tracer(project, path_provenance.TRAVERSAL_RULE)
    fns = {fn.name: fn for fn in unit.tree.body if isinstance(fn, ast.FunctionDef)}

    # Entering mid at depth 2 makes c1 -> c2 exceed _MAX_CALLER_DEPTH=3.
    tracer.active_params.extend([("pad", 0), ("pad", 1)])
    deep_facts = tracer._callers(unit, fns["mid"], "p")
    tracer.active_params.clear()
    assert deep_facts.chains[path_provenance.INCOMPLETE]
    assert ("param", id(fns["mid"]), "p") not in tracer.param_memo

    # Entering mid at depth 0 must recompute and resolve cleanly without leaking INCOMPLETE.
    shallow_facts = tracer._callers(unit, fns["mid"], "p")
    assert not shallow_facts.chains[path_provenance.INCOMPLETE]
    assert shallow_facts.chains[path_provenance.SAFE]


def test_work_exhausted_trace_short_circuits_and_never_caches(
    tmp_path, monkeypatch
):
    source = (
        "from pathlib import Path\n\n"
        "def helper(p):\n"
        "    return (Path('/srv') / p).read_text()\n\n"
        "def c1():\n    return helper('a.txt')\n"
        "def c2():\n    return helper('b.txt')\n"
        "def c3():\n    return helper('c.txt')\n"
    )
    project = path_provenance._Project(tmp_path, complete=True)
    unit = project._add_python(tmp_path / "app.py", source)
    project._index()
    tracer = path_provenance._Tracer(project, path_provenance.TRAVERSAL_RULE)
    helper_fn = next(
        fn for fn in unit.tree.body if isinstance(fn, ast.FunctionDef) and fn.name == "helper"
    )

    monkeypatch.setattr(path_provenance, "_MAX_WORK", 1)
    limited_facts = tracer._callers(unit, helper_fn, "p")
    assert limited_facts.chains[path_provenance.INCOMPLETE]
    assert ("param", id(helper_fn), "p") not in tracer.param_memo
    assert (id(tracer.param_memo), ("param", id(helper_fn), "p")) not in tracer.depth_memo

    monkeypatch.setattr(path_provenance, "_MAX_WORK", 1000)
    tracer.work = 0
    resolved_facts = tracer._callers(unit, helper_fn, "p")
    assert not resolved_facts.chains[path_provenance.INCOMPLETE]
    assert resolved_facts.chains[path_provenance.SAFE]


def test_facts_distinct_origins_and_mutable_attribute_index(tmp_path):
    token = path_provenance._CHAIN_POLICY.set((2, True))
    try:
        a = path_provenance._Facts()
        a.add(path_provenance._Facts.leaf(path_provenance.UNTRUSTED, "orig_a"))
        b = path_provenance._Facts()
        b.chains[path_provenance.UNTRUSTED] = [
            ("orig_a", "step2"),
            ("orig_b", "step1"),
            ("orig_c", "step1"),
        ]
        a.add(b)
        assert a.chains[path_provenance.UNTRUSTED] == [
            ("orig_a",),
            ("orig_b", "step1"),
        ]
    finally:
        path_provenance._CHAIN_POLICY.reset(token)

    source = (
        "from pathlib import Path\n\n"
        "def mutate(items):\n"
        "    items.append('x')\n\n"
        "class Box:\n"
        "    def __init__(self):\n"
        "        self.items = []\n"
        "        self.label = 'fixed'\n\n"
        "    def read_mutable(self):\n"
        "        mutate(self.items)\n"
        "        return (Path('/srv') / self.items[0]).read_text()\n\n"
        "    def read_immutable(self):\n"
        "        mutate(self.label)\n"
        "        return (Path('/srv') / self.label).read_text()\n"
    )
    project = path_provenance._Project(tmp_path, complete=True)
    project._add_python(tmp_path / "app.py", source)
    project._index()
    assert "items" in project.attr_escapes_by_name
    assert "label" in project.attr_escapes_by_name
    tracer = path_provenance._Tracer(project, path_provenance.TRAVERSAL_RULE)
    cls_node = next(n for n in project.units[0].tree.body if isinstance(n, ast.ClassDef))
    assert tracer._mutable_attribute(cls_node, "items") is True
    assert tracer._mutable_attribute(cls_node, "label") is False


def test_module_namespace_cache_respects_module_name_and_optional_args():
    from skylos.rules.danger.module_namespace import (
        attribute_write_names,
        has_mock_api_patching,
        module_rebinding,
    )

    source = (
        "import sys\n"
        "import pkg.other as other\n"
        "other.X = 1\n"
        "setattr(sys.modules[__name__], 'TARGET', 2)\n"
    )
    tree = ast.parse(source)
    dyn_a, rebound_a = module_rebinding(tree, module_name="self_mod")
    dyn_b, rebound_b = module_rebinding(tree, module_name="other")
    assert (dyn_a, rebound_a) == module_rebinding(tree, module_name="self_mod")
    assert "TARGET" in rebound_a
    assert "X" in rebound_b
    assert "X" not in rebound_a

    events: dict[str, list[ast.AST]] = {}
    module_rebinding(tree, module_name="self_mod", rebound_events=events)
    assert "TARGET" in events

    names_default, computed_default = attribute_write_names(tree)
    assert "X" in names_default
    assert computed_default is False
    attr_node = next(n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "X")
    names_iso, _ = attribute_write_names(tree, isolated_writes=frozenset({id(attr_node)}))
    assert "X" not in names_iso

    mock_tree = ast.parse("from unittest.mock import patch\npatch('os.path.join')\n")
    assert has_mock_api_patching(mock_tree) is True
    assert has_mock_api_patching(mock_tree) is True
    assert has_mock_api_patching(tree) is False


def test_untrusted_source_shared_module_cache_isolates_local_imports():
    from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

    source = (
        "import os\n\n"
        "def plain():\n"
        "    return os.getcwd()\n\n"
        "def shadowed():\n"
        "    import pathlib as os\n"
        "    return os.Path('.')\n"
    )
    tree = ast.parse(source)
    fns = {fn.name: fn for fn in tree.body if isinstance(fn, ast.FunctionDef)}

    t1 = UntrustedSourceIndex(tree)
    t2 = UntrustedSourceIndex(tree)

    plain_1 = t1._import_bindings_for(fns["plain"])
    plain_2 = t2._import_bindings_for(fns["plain"])
    shadow_1 = t1._import_bindings_for(fns["shadowed"])
    plain_after = t1._import_bindings_for(fns["plain"])

    assert plain_1["os"] == "os"
    assert plain_2["os"] == "os"
    assert shadow_1["os"] == "pathlib"
    assert plain_after["os"] == "os"
