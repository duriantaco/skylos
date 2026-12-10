"""Refute only the SQL argument at a uniquely identified scanner finding."""

from __future__ import annotations

from pathlib import Path

from skylos.analysis.ast_cache import run_memo
from skylos.rules.danger._path_refute_polyglot_params import GoNumericSqlProof
from skylos.rules.danger._poly_refute_guards import (
    FUNCTION_NODES,
    SqlFacts,
    TsSqlProof,
    node_field,
    walk_nodes,
)
from skylos.rules.danger._tito_guards import TAINT_SQL
from skylos.visitors.languages.typescript.js_module_names import call_arguments

_TS_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", ".cts"})
_SQL_RULES = frozenset({"SKY-D211", "SKY-G211"})
_QUERY_METHODS = frozenset({"query", "execute", "raw", "prepare"})
_BLOCK = "statement_block"
_CONDITION = "condition"
_CONTAINERS = frozenset({_BLOCK, "else_clause", "if_statement"})
_EXITS = frozenset({"return_statement", "throw_statement"})
_PROOF_TYPES = {suffix: TsSqlProof for suffix in _TS_SUFFIXES} | {
    ".go": GoNumericSqlProof
}


def _sink_arg(proof, node):
    if node.type != "call_expression":
        return None
    callee = node_field(node, "function")
    method = node_field(callee, "property")
    if method is None or proof.names.text(method) not in _QUERY_METHODS:
        return None
    args = call_arguments(node)
    return args[0] if args else None


def _select_sink(proof, line, col):
    candidates = []
    for node in walk_nodes(proof.root, row=line - 1):
        if (argument := _sink_arg(proof, node)) is None:
            continue
        anchors = {node.start_point, argument.start_point}
        if any(
            row == line - 1 and (col is None or column == col)
            for row, column in anchors
        ):
            candidates.append((node, argument))
    return candidates[0] if len(candidates) == 1 else None


def _immediate_exit(node):
    if node is not None and node.type == _BLOCK:
        statements = [item for item in node.named_children if item.type != "comment"]
        node = statements[0] if len(statements) == 1 else None
    return node is not None and node.type in _EXITS


def _prior_guards(proof, statement):
    facts = SqlFacts()
    for prior in statement.parent.named_children:
        if prior == statement:
            break
        if prior.type != "if_statement" or node_field(prior, "alternative") is not None:
            continue
        if not _immediate_exit(node_field(prior, "consequence")):
            continue
        facts = facts.including(proof.predicate(node_field(prior, _CONDITION), False))
    return facts


def _path_statements(node):
    cursor = node
    while cursor.parent is not None and cursor.parent.type not in FUNCTION_NODES:
        parent = cursor.parent
        if parent.type not in _CONTAINERS and cursor.type in _CONTAINERS:
            return None
        cursor = parent
    if cursor.parent is None or cursor.type != _BLOCK:
        return None
    route = []
    while node != cursor:
        route.append(node)
        node = node.parent
    return route


def _facts_at(proof, node):
    route = _path_statements(node)
    if route is None:
        return None
    facts = SqlFacts()
    for child in route:
        parent = child.parent
        if parent.type == _BLOCK:
            added = _prior_guards(proof, child)
        elif parent.type == "if_statement":
            if child == node_field(parent, _CONDITION):
                continue
            added = proof.predicate(
                node_field(parent, _CONDITION),
                child == node_field(parent, "consequence"),
            )
        else:
            continue
        facts = facts.including(added)
    return facts


def _load_proof(proof_type, file_path, project_root):
    try:
        return proof_type.from_file(file_path, project_root)
    except (OSError, UnicodeError, ValueError):
        return None


def _ts_proves(proof, line, col):
    selected = _select_sink(proof, line, col)
    if selected is None:
        return False
    sink, argument = selected
    facts = _facts_at(proof, sink)
    return facts is not None and proof.query_argument_safe(argument, facts)


def polyglot_path_refutes(
    file_path: Path,
    line: int,
    req_bit: int,
    *,
    col: int | None = None,
    rule_id: str | None = None,
    project_root: Path | None = None,
) -> str | None:
    if req_bit != TAINT_SQL or rule_id not in _SQL_RULES or project_root is None:
        return None
    if (proof_type := _PROOF_TYPES.get(file_path.suffix)) is None:
        return None
    proof = run_memo(
        ("polyglot-sql-refutation", file_path, project_root),
        lambda: _load_proof(proof_type, file_path, project_root),
    )
    if isinstance(proof, GoNumericSqlProof):
        return "scoped_numeric_sql_guard" if proof.proof_at(line, col) else None
    if isinstance(proof, TsSqlProof) and _ts_proves(proof, line, col):
        return "scoped_sql_argument_guard"
    return None
