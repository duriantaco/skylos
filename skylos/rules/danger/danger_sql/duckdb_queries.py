"""DuckDB runs SQL text through methods no other driver has:
``duckdb.sql(text)`` and ``connection.sql(text)``.

DuckDB is mostly used by local tools that query their own files, so a query is
reported only when request data reaches it, not for text that the person who
runs the tool chose."""

from __future__ import annotations

import ast

from skylos.rules.danger.danger_fs.path_flow import is_operator_source

DUCKDB_QUERY_METHODS = frozenset({"sql", "query", "from_query", "execute"})
_TYPED_SOURCES = ("`input", "`raw_input", "`sys.stdin")


def check_duckdb_query(checker, node: ast.Call) -> None:
    if not _is_duckdb_query(checker, node):
        return
    query = node.args[0] if node.args else _named_query(node)
    if (
        query is None
        or not checker.is_tainted(query)
        or checker._is_safe_query(query)
        or checker._escaped_literal_query(node, query)
        or not _holds_request_data(checker, query)
    ):
        return
    checker._sqli_finding(
        node,
        checker.SEVERITY_CRITICAL,
        "Possible SQL injection: request data reaches a DuckDB query.",
        query,
        f"SQL text passed to .{node.func.attr}()",
    )


def _is_duckdb_query(checker, node: ast.Call) -> bool:
    function = node.func
    if not isinstance(function, ast.Attribute) or function.attr not in DUCKDB_QUERY_METHODS:
        return False
    if function.attr == "execute" and (
        checker._is_likely_db_receiver(node) or checker._is_chained_db_receiver(node)
    ):
        return False  # the check for every driver judges it
    return checker.is_embedded_connection(function.value) or (
        isinstance(function.value, ast.Name)
        and checker.untrusted_sources.resolved_import(
            checker._current_function(), function.value.id
        )
        == "duckdb"
    )


def _named_query(node: ast.Call) -> ast.AST | None:
    return next(
        (word.value for word in node.keywords if word.arg in {"query", "sql"}), None
    )


def _holds_request_data(checker, query: ast.AST) -> bool:
    facts = checker.untrusted_sources.for_function(checker._current_function())
    return any(
        not is_operator_source(label) and not label.startswith(_TYPED_SOURCES)
        for label in facts.sources_in(query)
    )
