import ast
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from skylos.rules.danger import _tito_bindings, _tito_expr, tito_summaries
from skylos.rules.danger._path_refute_py import PyRefuteCtx, _step_preceding_stmt
from skylos.rules.danger._path_refute_py_sinks import sink_arg_node
from skylos.rules.danger._tito_bindings import python_guard_bindings
from skylos.rules.danger._tito_guards import (
    TAINT_PATH,
    TAINT_XSS,
    _guarded_var_and_bits,
    regex_cleared_bits,
)
from skylos.rules.danger.tito_summaries import scan_python_tito_sinks


def _expr(text):
    return ast.parse(text, mode="eval").body


def _unresolved_call_probe():
    return _tito_expr.ProbeState(
        index=SimpleNamespace(resolve_call=lambda *args: None),
        caller=SimpleNamespace(provider=lambda node, **options: "", bindings=None),
        local_classes={},
        probe_param=None,
        emitted=None,
        local_consts={},
        local_regexes={},
    )


def test_tito_only_proves_providers_used_by_its_models(tmp_path, monkeypatch):
    path = tmp_path / "labels.py"
    path.write_text(
        "from html import escape as escaped\n"
        "from os.path import isdir as exists\n"
        "from werkzeug.utils import secure_filename as cleaned\n"
        "from pathlib import Path\n"
        "base = Path('assets')\n"
        "def display(label):\n"
        "    exists(label)\n"
        "    return cleaned(escaped(label))\n",
        encoding="utf-8",
    )
    proof = _tito_bindings.provider_binding_is_stable
    checked = []

    def record_provider(name, *args):
        checked.append(name)
        return proof(name, *args)

    monkeypatch.setattr(_tito_bindings, "provider_binding_is_stable", record_provider)
    _, index = scan_python_tito_sinks([path], tmp_path)

    mask = next(iter(index.summaries.values())).ret_from_param[0]
    assert mask & TAINT_XSS
    assert not mask & TAINT_PATH
    assert checked == ["werkzeug.utils.secure_filename"]


def test_tito_evaluates_neutral_attribute_inputs_once(monkeypatch):
    expr = _expr("label.strip().lower().title().split().copy().count('word')")
    visits = Counter()
    evaluate = _tito_expr.eval_expr

    def track(node, *args):
        visits[node] += 1
        return evaluate(node, *args)

    monkeypatch.setattr(_tito_expr, "eval_expr", track)

    assert _tito_expr.eval_expr(expr, {}, {}, _unresolved_call_probe()) == (0, ())
    assert max(visits.values()) == 1


def test_tito_reuses_mutation_facts_only_within_a_project_index(tmp_path, monkeypatch):
    path = tmp_path / "labels.py"
    path.write_text(
        "def label(prefix, suffix):\n    parts = [prefix, suffix]\n"
        "    parts.append(prefix)\n    return parts\n",
        encoding="utf-8",
    )
    visits = Counter()
    collect = tito_summaries.all_mutated_in_subtree

    def record_visit(stmt):
        visits[stmt] += 1
        return collect(stmt)

    monkeypatch.setattr(tito_summaries, "all_mutated_in_subtree", record_visit)
    _, first = scan_python_tito_sinks([path], tmp_path)
    (summary,) = first.summaries.values()
    assignment, call, _ = summary.func.body
    assert visits == {assignment: 1, call: 1}
    assert first.mutated_names(call) == frozenset({"parts"})
    assert first.mutated_names.cache_info().hits > 0

    _, second = scan_python_tito_sinks([path], tmp_path)
    assert second.mutated_names.cache_info().misses == 2
    assert second.mutated_names is not first.mutated_names


def test_tito_zero_mask_fallback_includes_argument_evidence():
    expr = _expr("catalog.get(name, 'default')")
    mask, hops = _tito_expr.eval_expr(
        expr,
        {"name": TAINT_PATH},
        {"name": ("name",), "catalog": ("catalog",)},
        _unresolved_call_probe(),
    )
    assert (mask, hops) == (TAINT_PATH, ("name",))


@pytest.mark.parametrize("pattern", ["[0-z]+", r"\.\."])
def test_regex_requires_a_safe_alphabet_for_path_proof(pattern):
    assert regex_cleared_bits("[A-Za-z0-9_-]+") & TAINT_PATH
    assert not regex_cleared_bits(pattern) & TAINT_PATH


def test_regex_match_requires_whole_string_and_grouped_alternatives():
    assert regex_cleared_bits(r"\A(?:orange|green)\Z", anchored_required=True)
    assert not regex_cleared_bits(r"\Aorange|green\Z", anchored_required=True)
    assert not regex_cleared_bits("^orange$", anchored_required=True)


def test_dollar_anchored_match_proves_path_only():
    call = _expr("alphabet.match(name)")
    for pattern, expected in (
        ("^[A-Za-z0-9_-]{1,50}$", ("name", TAINT_PATH)),
        ("^[A-Za-z0-9_-]{1,50}", None),
        ("^green|orange$", None),
    ):
        assert (
            _guarded_var_and_bits(
                call, {}, negated=False, compiled_regexes={"alphabet": pattern}
            )
            == expected
        )


def test_branch_bindings_do_not_leak_and_rebinding_expires_proof(tmp_path):
    tree = ast.parse(
        "def label(color):\n"
        "    colors = ['green', 'orange']\n"
        "    colors = read_options()\n"
    )
    func = tree.body[0]
    providers = python_guard_bindings(tree, tmp_path / "catalog.py")
    initial = PyRefuteCtx(None, None, {}, {}, {}, providers=providers, function=func)
    branch = initial.copy()
    _step_preceding_stmt(func.body[0], branch)
    predicate = _expr("color in colors")
    assert branch.guard(predicate, negated=False) is not None
    assert initial.guard(predicate, negated=False) is None
    _step_preceding_stmt(func.body[1], branch)
    assert branch.guard(predicate, negated=False) is None


def test_unresolved_abort_does_not_prove_termination():
    ctx = PyRefuteCtx(None, None, {}, {}, {})
    stmt = ast.parse("if label not in ('green', 'orange'):\n    job.abort()\n").body[0]
    _step_preceding_stmt(stmt, ctx)
    assert "label" not in ctx.safe_vars


def test_containment_requires_provider_canonical_candidate_and_matching_base():
    stmt = _expr("paths.commonpath([BASE, candidate]) == BASE")
    roots = {"BASE": "/srv/example", "OTHER": "/srv/other"}
    resolve = lambda _: "os.path.commonpath"
    assert _guarded_var_and_bits(
        stmt,
        {},
        negated=False,
        resolve=resolve,
        roots=roots,
        canonical_paths={"candidate"},
    ) == ("candidate", TAINT_PATH)
    assert (
        _guarded_var_and_bits(
            stmt,
            {},
            negated=False,
            resolve=lambda _: "",
            roots=roots,
            canonical_paths={"candidate"},
        )
        is None
    )
    assert (
        _guarded_var_and_bits(
            _expr("paths.commonpath([BASE, candidate]) == OTHER"),
            {},
            negated=False,
            resolve=resolve,
            roots=roots,
            canonical_paths={"candidate"},
        )
        is None
    )
    assert (
        _guarded_var_and_bits(
            stmt,
            {},
            negated=False,
            resolve=resolve,
            roots=roots,
        )
        is None
    )


def test_sink_selection_requires_the_finding_column_on_a_shared_line():
    stmt = ast.parse("record(open('catalog.txt'), open(other_label))").body[0]
    first, second = stmt.value.args
    assert sink_arg_node(stmt, "SKY-D215", line=1) is None
    assert (
        sink_arg_node(stmt, "SKY-D215", line=1, col=first.col_offset) is first.args[0]
    )
    assert (
        sink_arg_node(stmt, "SKY-D215", line=1, col=second.col_offset) is second.args[0]
    )


def test_unparseable_source_keeps_the_python_index_incomplete(tmp_path):
    draft = tmp_path / "draft.py"
    valid = tmp_path / "catalog.py"
    draft.write_text("def draft(\n", encoding="utf-8")
    valid.write_text("def label():\n    return 'green'\n", encoding="utf-8")
    findings, index = scan_python_tito_sinks(
        [draft, valid],
        Path(tmp_path),
        complete_scope=True,
    )
    assert not findings
    assert not index.complete_scope
    assert valid.resolve() in index.parsed_trees


def test_parameter_shadow_does_not_supply_builtin_conversion_proof(tmp_path):
    tree = ast.parse("def convert(int, label):\n    return int(label)\n")
    func = tree.body[0]
    providers = python_guard_bindings(tree, tmp_path / "catalog.py")
    assert not providers.resolve(func, func.body[0].value.func)


@pytest.mark.parametrize(
    ("suffix", "dependencies"), [("'.bin'", set()), ("label", {0})]
)
def test_temporary_path_return_slot_keeps_allocation_dependencies(
    tmp_path, suffix, dependencies
):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "catalog"\n', encoding="utf-8"
    )
    path = tmp_path / "catalog.py"
    path.write_text(
        "import tempfile\n"
        "def prepare(label):\n"
        f"    descriptor, path = tempfile.mkstemp(suffix={suffix})\n"
        "    return label, path\n",
        encoding="utf-8",
    )
    _, index = scan_python_tito_sinks([path], tmp_path, complete_scope=True)
    (summary,) = index.summaries.values()
    assert summary.ret_tuple_params == {0: {0}, 1: dependencies}


def test_project_scan_keeps_literal_api_use_diagnostics(tmp_path):
    import json

    from skylos.analyzer import analyze

    (tmp_path / "utilities.py").write_text(
        "import os\n\n"
        "def greet():\n"
        '    os.system("echo hello")\n\n'
        "def calculate():\n"
        '    return eval("1 + 1")\n',
        encoding="utf-8",
    )
    result = json.loads(
        analyze(
            str(tmp_path),
            enable_danger=True,
            enable_dead_code=False,
            enable_dependency_hallucinations=False,
        )
    )
    assert {"SKY-D201", "SKY-D203"} <= {
        row["rule_id"] for row in result.get("danger", [])
    }
