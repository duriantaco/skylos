"""Review changes that can remove existing Go tests from a package run."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from skylos.done.base import Comparison
from skylos.done.go_syntax import (
    _descendants,
    _param_name,
    _parameters,
    _single_pointer_param,
    _text,
)
from skylos.done.test_config import ConfigFinding

if TYPE_CHECKING:
    from skylos.done.go_suites import GoSuiteComparison


def _restricts(expression: str) -> bool:
    """Look for a tag assignment that excludes the file, independent of this host."""
    tokens = re.findall(r"[\w.]+|&&|\|\||[^ \t]", expression)
    # Each nested expression uses two stack frames. Decline very deep input.
    if not tokens or len(tokens) > 256:
        return False
    tags = dict.fromkeys(t for t in tokens if re.fullmatch(r"[\w.]+", t))
    # A truth table for up to eight independent tags. Beyond that, group
    # extra tags together. A false row still witnesses a false expression.
    rows = range(1 << min(len(tags), 8))
    values = {
        tag: sum(1 << row for row in rows if row & (1 << min(i, 7)))
        for i, tag in enumerate(tags)
    }
    tokens.reverse()

    def term() -> int:
        token = tokens.pop()
        negate = token == "!"
        if negate:
            token = tokens.pop()
        if token == "(":
            value = disjunction()
            if tokens.pop() != ")":
                raise ValueError
        else:
            value = values[token]
        return ~value if negate else value

    def disjunction() -> int:
        result = 0
        value = term()
        while tokens and tokens[-1] in {"&&", "||"}:
            if tokens.pop() == "||":
                result |= value
                value = term()
            else:
                value &= term()
        return result | value

    try:
        included = disjunction()
    except (IndexError, KeyError, ValueError):
        return False
    return not tokens and (~included & ((1 << len(rows)) - 1)) != 0


def _legacy_constraint(source: str) -> bool:
    """go/build scans +build only through the last blank line of a // header."""
    found = False
    for line in source.removeprefix("\ufeff").split("\n"):
        line = line.strip()
        if not line:
            if found:
                return True
        elif not line.startswith("//"):
            break
        elif re.match(r"//\s*\+build(?:\s|$)", line):
            found = True
    return False


def _constraint(root, source: str) -> int | None:
    if "//go:build" not in source:
        return None
    lines = source.removeprefix("\ufeff").split("\n")
    directives = []
    for node in root.named_children:
        if node.type != "comment":
            break
        line = node.start_point[0]
        match = re.fullmatch(r"//go:build\s+(.+)", lines[line].strip())
        if match and _text(node).strip() == lines[line].strip():
            directives.append((line + 1, match[1]))
    if len(directives) == 1 and _restricts(directives[0][1]):
        return directives[0][0]
    return None


def _discarded(node) -> bool:
    """Pointer comparisons and blank assignments cannot run the tests."""
    while node.parent.type in {"parenthesized_expression", "selector_expression"}:
        node = node.parent
    values = node.parent
    if values.type == "binary_expression":
        return True
    if values.type != "expression_list" or len(values.named_children) != 1:
        return False
    target = values.parent
    return (
        _text(target.child_by_field_name("left") or target.child_by_field_name("name"))
        == "_"
    )


def _inactive(node, body) -> bool:
    """A reference in a discarded closure or a constant-false branch cannot run."""
    while node != body:
        parent = node.parent
        if node.type == "func_literal" and _discarded(node):
            return True
        if parent.type == "if_statement":
            condition = parent.child_by_field_name("condition")
            if condition.type == "false" and node == parent.child_by_field_name(
                "consequence"
            ):
                return True
            if condition.type == "true" and node == parent.child_by_field_name(
                "alternative"
            ):
                return True
        node = parent
    return False


def _runner(body, name: str | None) -> bool | None:
    """True for an explicit Run call, unknown for an alias or helper handoff."""
    if not name:
        return False
    from skylos.done.go_names import _Scope

    scope = _Scope(body)
    called: bool | None = False
    for node in _descendants(body):
        if node.type != "identifier" or _text(node) != name or scope.binds(node):
            continue
        if _discarded(node) or _inactive(node, body):
            continue
        field = node.parent
        if (
            field.type == "selector_expression"
            and _text(field.child_by_field_name("field")) == "Run"
            and field.parent.type == "call_expression"
        ):
            return True
        called = None
    return called


@dataclass(frozen=True)
class GoExecution:
    tests: bool = False
    constraint: int | None = None
    legacy: bool = False
    main_line: int | None = None
    runs: bool | None = None


def inspect_execution(root, source: str, tests: bool) -> GoExecution:
    """Reuse the syntax tree and test list from the ordinary Go inventory."""
    constraint = _constraint(root, source)
    legacy = "+build" in source and _legacy_constraint(source)
    if "TestMain" in source:
        for node in root.named_children:
            if (
                node.type != "function_declaration"
                or _text(node.child_by_field_name("name")) != "TestMain"
                or node.child_by_field_name("result")
                or node.child_by_field_name("type_parameters")
            ):
                continue
            body = node.child_by_field_name("body")
            params = _parameters(node)
            if body and _single_pointer_param(params, "M"):
                return GoExecution(
                    tests,
                    constraint,
                    legacy,
                    node.start_point[0] + 1,
                    _runner(body, _param_name(params[0])),
                )
    return GoExecution(tests, constraint, legacy)


def _running_tests(package: list[GoExecution]) -> bool:
    mains = [file for file in package if file.main_line]
    if mains:
        return all(file.runs for file in mains)
    # Without a TestMain, go test generates a call to m.Run itself.
    return any(file.tests for file in package)


def go_execution_changes(
    comparison: Comparison,
    base: dict[str, GoExecution],
    head: dict[str, GoExecution],
    suites: GoSuiteComparison,
) -> list[ConfigFinding]:
    """Only inventoried test files count. Removing TestMain restores Go's runner."""
    findings = []
    packages = defaultdict(list)
    for path, old in base.items():
        packages[posixpath.dirname(path)].append(old)
    for change in comparison.changed:
        path = change.head_path
        if path not in head:
            continue
        current = head[path]
        old = base.get(change.base_path)
        if (
            current.constraint
            and old
            and (old.tests or change.base_path in suites.base_files)
            and (current.tests or path in suites.head_files)
            and not old.constraint
            and not old.legacy
        ):
            findings.append(
                ConfigFinding(
                    path,
                    current.constraint,
                    "Go tests gained a //go:build constraint. Check which builds still run them.",
                )
            )
        if current.runs is False and _running_tests(packages[posixpath.dirname(path)]):
            findings.append(
                ConfigFinding(
                    path,
                    current.main_line,
                    "TestMain does not call m.Run(). Check that the package tests still run.",
                )
            )
    return findings
