"""Memoized proofs respect the same lookup context as cold proofs."""

import ast

import pytest

from skylos.rules.danger.danger_sql.cosmos_provenance import CosmosQueryProvenance
from skylos.rules.danger.import_proof import _effects


def _import_aliases():
    aliases = [
        "from math import tau",
        "value_0 = tau",
        *(f"value_{i} = value_{i - 1}" for i in range(1, 41)),
        "value_18",
        "value_40",
    ]
    tree = ast.parse("\n".join(aliases))
    return _effects(tree), tree.body[-2].value, tree.body[-1].value


def test_import_reference_memo_keeps_depth_limit_after_short_lookup():
    cold, _, deep = _import_aliases()
    assert not cold.canonical_reference(deep)
    assert not cold.complete

    warmed, short, deep = _import_aliases()
    assert warmed.canonical_reference(short)
    assert warmed.complete
    assert not warmed.canonical_reference(deep)
    assert not warmed.complete


def test_import_reference_memo_respects_active_dependencies():
    effects, short, _ = _import_aliases()
    assert effects.canonical_reference(short)
    seen = {effects.lookup_key(ast.Name(id="value_0"))}
    assert not effects.canonical_reference(short, seen)


def _cosmos_proof(tmp_path, lines):
    source = "\n".join(["from azure.cosmos import CosmosClient", *lines, ""])
    path = tmp_path / "catalog.py"
    path.write_text(source, encoding="utf-8")
    tree = ast.parse(source)
    proof = CosmosQueryProvenance(tree, path, tmp_path)
    assert proof.enabled
    return proof, tree


@pytest.mark.parametrize("field", [False, True])
@pytest.mark.parametrize("warm_first", [False, True])
def test_cosmos_memo_keeps_lookup_depth(tmp_path, field, warm_first):
    allocation = "CosmosClient('https://example.invalid')"
    if field:
        proof, tree = _cosmos_proof(
            tmp_path,
            [
                "class Catalog:",
                "    def __init__(self):",
                f"        self.base = {allocation}",
                "        self.current = self.base",
                "    def inspect(self):",
                "        self.current",
            ],
        )
        expression = tree.body[-1].body[-1].body[-1].value
    else:
        proof, tree = _cosmos_proof(
            tmp_path, [f"base = {allocation}", "current = base", "current"]
        )
        expression = tree.body[-1].value
    scope = proof.scopes[expression]

    if warm_first:
        assert proof._value(expression, scope).kind == "instance"
    assert proof._value(expression, scope, depth=23) is None
    assert proof._value(expression, scope).kind == "instance"


def test_cosmos_memo_respects_active_dependencies(tmp_path):
    proof, tree = _cosmos_proof(
        tmp_path,
        ["base = CosmosClient('https://example.invalid')", "current = base", "current"],
    )
    expression = tree.body[-1].value
    scope = proof.scopes[expression]
    assert proof._value(expression, scope).kind == "instance"
    assert proof._value(expression, scope, active={(id(scope), "base")}) is None


def test_cosmos_memo_reuses_recursive_diamond_dependencies(tmp_path, monkeypatch):
    levels = 8
    lines = ["value_0 = CosmosClient('https://example.invalid')"]
    for level in range(1, levels + 1):
        lines.extend([f"value_{level} = value_{level - 1}"] * 2)
    proof, tree = _cosmos_proof(tmp_path, [*lines, f"value_{levels}"])
    expression = tree.body[-1].value
    visits = 0
    resolve = proof._value

    def counted(*args, **kwargs):
        nonlocal visits
        visits += 1
        return resolve(*args, **kwargs)

    monkeypatch.setattr(proof, "_value", counted)
    result = proof._value(expression, proof.scopes[expression])
    assert result.kind == "instance"
    assert result.steps == {(2, "azure.cosmos.CosmosClient")}
    assert visits <= 2 * levels + 3


def test_cosmos_memo_declines_cyclic_bindings(tmp_path):
    proof, tree = _cosmos_proof(tmp_path, ["first = second", "second = first", "first"])
    expression = tree.body[-1].value
    scope = proof.scopes[expression]
    assert proof._value(expression, scope) is None
    assert proof._value(expression, scope) is None
