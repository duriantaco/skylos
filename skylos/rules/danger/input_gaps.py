"""Targeted Python input-handling security checks:
- SKY-D389: Untrusted request text passed as a regular-expression pattern (ReDoS).
- SKY-D234: Untrusted request text passed as the attribute name of `setattr()`
  (mass assignment / attribute injection).
"""

from __future__ import annotations

import ast
from functools import cached_property
from pathlib import Path

from skylos.rules.danger._literal_tables import LiteralTables
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.cfg_taint import (
    SAFE_ALLOWLIST,
    _dotted_name,
    get_module_cfg_taint_engine,
)
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_REGEX_PATTERN_FUNCS = frozenset(
    {
        "re.compile",
        "re.search",
        "re.match",
        "re.fullmatch",
        "re.findall",
        "re.finditer",
        "re.sub",
        "re.subn",
        "re.split",
        "regex.compile",
        "regex.search",
        "regex.match",
        "regex.fullmatch",
        "regex.findall",
        "regex.finditer",
        "regex.sub",
        "regex.subn",
        "regex.split",
    }
)
_REGEX_ESCAPERS = frozenset({"re.escape", "regex.escape"})
_NUMERIC_BARRIERS = frozenset({"int", "float", "bool", "len"})
_OPERATOR_MARKERS = (
    "os.environ",
    "os.getenv",
    "sys.argv",
    "argparse",
    "click",
    "typer",
    "input(",
)


def _is_operator_only(sources: list[str]) -> bool:
    if not sources:
        return True
    return all(
        any(marker in label for marker in _OPERATOR_MARKERS) for label in sources
    )


def _first_arg_or_kw(call: ast.Call, pos: int, kw_name: str) -> ast.AST | None:
    if len(call.args) > pos:
        return call.args[pos]
    for kw in call.keywords:
        if kw.arg == kw_name:
            return kw.value
    return None


def _compare_checks_allowlist(test, name, holds, tables, scope):
    if (
        len(test.ops) != 1
        or not isinstance(test.left, ast.Name)
        or test.left.id != name
    ):
        return False
    op, right = test.ops[0], test.comparators[0]
    if isinstance(op, ast.In if holds else ast.NotIn):
        return tables.finite_string_membership(right, scope)
    return (
        isinstance(op, ast.Eq if holds else ast.NotEq)
        and isinstance(right, ast.Constant)
        and isinstance(right.value, str)
    )


def _test_checks_allowlist(test, name, holds, tables, scope):
    if isinstance(test, ast.Compare):
        return _compare_checks_allowlist(test, name, holds, tables, scope)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _test_checks_allowlist(test.operand, name, not holds, tables, scope)
    if isinstance(test, ast.BoolOp) and isinstance(
        test.op, ast.And if holds else ast.Or
    ):
        return any(
            _test_checks_allowlist(part, name, holds, tables, scope)
            for part in test.values
        )
    return False


def _containing_body(parent, child):
    for _, nodes in ast.iter_fields(parent):
        if isinstance(nodes, list) and child in nodes and isinstance(child, ast.stmt):
            return nodes
    return ()


def _preceding_rejection_tests(stmts, child):
    for stmt in stmts:
        if stmt is child:
            break
        if (
            isinstance(stmt, ast.If)
            and not stmt.orelse
            and stmt.body
            and isinstance(stmt.body[-1], (ast.Return, ast.Raise))
        ):
            yield stmt.test, False


def _enclosing_allowlist_tests(node, scope, parents):
    child = node
    while (parent := parents.get(child)) is not None:
        if isinstance(parent, ast.If) and (
            child in parent.body or child in parent.orelse
        ):
            yield parent.test, child in parent.body
        yield from _preceding_rejection_tests(_containing_body(parent, child), child)
        if parent is scope:
            break
        child = parent


class _InputGapsVisitor(ast.NodeVisitor):
    def __init__(self, tree: ast.AST, file_path: str | Path, findings: list[dict]):
        self.tree = tree
        self.file_path = str(file_path)
        self.findings = findings
        self._sources: UntrustedSourceIndex | None = None
        self._func_stack: list[ast.AST] = []
        self.tables = LiteralTables(tree)

    @property
    def sources(self) -> UntrustedSourceIndex:
        if self._sources is None:
            self._sources = UntrustedSourceIndex(self.tree)
        return self._sources

    def _current_func(self) -> ast.AST | None:
        return self._func_stack[-1] if self._func_stack else None

    def _current_symbol(self) -> str:
        func = self._current_func()
        return getattr(func, "name", "<module>") if func is not None else "<module>"

    @cached_property
    def _builtin_calls(self):
        return builtin_references(self.tree, _NUMERIC_BARRIERS | {"setattr"})

    def _regex_expr_is_fixed(self, expr, func, depth=0):
        if depth >= 12:
            return False
        if isinstance(expr, ast.Constant):
            return True
        if isinstance(expr, ast.Name):
            binding = self.tables.bound_value(expr, func or self.tree, module=False)
            return binding is not None and self._regex_expr_is_fixed(
                binding[1], func, depth + 1
            )
        if (
            isinstance(expr, ast.Call)
            and self._is_regex_escape(expr, func)
            or self.tables.finite_string_lookup(expr, func or self.tree)
        ):
            return True
        return self._compound_regex_is_fixed(expr, func, depth)

    def _is_regex_escape(self, expr, func):
        if id(expr.func) in self._builtin_calls:
            return True
        qualified = _dotted_name(expr.func)
        return bool(
            qualified
            and self.sources.resolved_import(func, qualified) in _REGEX_ESCAPERS
        )

    def _compound_regex_is_fixed(self, expr, func, depth):
        if isinstance(expr, ast.JoinedStr):
            return all(
                isinstance(part, ast.Constant)
                or (
                    isinstance(part, ast.FormattedValue)
                    and part.conversion in {-1, ord("s")}
                    and part.format_spec is None
                    and self._regex_expr_is_fixed(part.value, func, depth + 1)
                )
                for part in expr.values
            )
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return self._regex_expr_is_fixed(
                expr.left, func, depth + 1
            ) and self._regex_expr_is_fixed(expr.right, func, depth + 1)
        return False

    def _attr_name_is_allowlisted(self, expr, node, func):
        if not isinstance(expr, ast.Name) or func is None:
            return False
        tests = _enclosing_allowlist_tests(node, func, self.tables.parents)
        if not any(
            _test_checks_allowlist(test, expr.id, holds, self.tables, func)
            for test, holds in tests
        ):
            return False
        result = get_module_cfg_taint_engine(
            self.tree, self.file_path
        ).analyze_function(func)
        fact = result.expr_fact_at(expr, node)
        return (
            fact is not None
            and not fact.taint
            and bool(fact.safe_flags & SAFE_ALLOWLIST)
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node)
        self.generic_visit(node)
        self._func_stack.pop()

    def _check_regex_call(self, node: ast.Call, qn: str, func: ast.AST | None) -> None:
        resolved = self.sources.resolved_import(func, qn)
        if resolved not in _REGEX_PATTERN_FUNCS:
            return
        pat_arg = _first_arg_or_kw(node, 0, "pattern")
        if pat_arg is None or isinstance(pat_arg, ast.Constant):
            return
        if self._regex_expr_is_fixed(pat_arg, func):
            return
        evidence = self.sources.evidence(
            func,
            pat_arg,
            sink=f"`{resolved}()` regular expression pattern",
            missing_guard="escape untrusted input with `re.escape()` or use a fixed pattern",
            evidence_kind="python_regex_taint",
        )
        if evidence is None or _is_operator_only(evidence.get("sources", [])):
            return
        self.findings.append(
            {
                "rule_id": "SKY-D389",
                "severity": "MEDIUM",
                "message": (
                    "Untrusted input reaches a regular expression pattern in "
                    f"{resolved}() (ReDoS risk). Escape user input with re.escape() "
                    "or use a fixed pattern."
                ),
                "file": self.file_path,
                "line": node.lineno,
                "col": node.col_offset,
                "symbol": self._current_symbol(),
                "security_evidence": evidence,
            }
        )

    def _check_setattr_call(self, node: ast.Call, func: ast.AST | None) -> None:
        if len(node.args) < 3 or id(node.func) not in self._builtin_calls:
            return
        attr_arg = node.args[1]
        if isinstance(attr_arg, ast.Constant):
            return
        if self._attr_name_is_allowlisted(attr_arg, node, func):
            return
        evidence = self.sources.evidence(
            func,
            attr_arg,
            sink="`setattr()` attribute name",
            missing_guard="restrict attribute names to an explicit allowlist",
            evidence_kind="python_setattr_mass_assignment",
        )
        if evidence is None or _is_operator_only(evidence.get("sources", [])):
            return
        self.findings.append(
            {
                "rule_id": "SKY-D234",
                "severity": "HIGH",
                "message": (
                    "Mass assignment / attribute injection: untrusted input "
                    f"({evidence['source']}) controls the attribute name passed to "
                    "setattr(). Restrict writable fields to an explicit allowlist."
                ),
                "file": self.file_path,
                "line": node.lineno,
                "col": node.col_offset,
                "symbol": self._current_symbol(),
                "security_evidence": evidence,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        func = self._current_func()
        qn = _dotted_name(node.func)
        if qn == "setattr":
            self._check_setattr_call(node, func)
        elif qn:
            self._check_regex_call(node, qn, func)
        self.generic_visit(node)


def scan_python_input_gaps(
    tree: ast.AST, file_path: str | Path, findings: list[dict]
) -> None:
    _InputGapsVisitor(tree, file_path, findings).visit(tree)
