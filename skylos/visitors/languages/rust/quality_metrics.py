"""Maintainability metrics for Rust functions (Q301, Q302, Q306, C303, C304)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .core import _is_test_path
from .test_regions import _walk as mark_test_lines
from .test_regions import declared_test_module

_IF_EXPR = "if_expression"
_IMPL_ITEM = "impl_item"
_COMMENTS = frozenset({"line_comment", "block_comment"})
_MACROS = frozenset({"macro_invocation", "macro_definition", "token_tree"})
_BOUNDARIES = frozenset({"function_item", "closure_expression"})
_NESTING_NODES = frozenset(
    {
        _IF_EXPR,
        "for_expression",
        "while_expression",
        "loop_expression",
        "match_expression",
    }
)
_CYCLOMATIC_NODES = frozenset(
    {_IF_EXPR, "for_expression", "while_expression", "loop_expression"}
)
_STRUCTURAL_COGNITIVE = frozenset(
    {"for_expression", "while_expression", "loop_expression", "match_expression"}
)


@dataclass(frozen=True)
class _MetricSpec:
    rule_id: str
    severity: str
    value: int
    threshold: int
    message: str


def _node_text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _skip_path(file_path: str) -> bool:
    lower = str(file_path).lower().replace("\\", "/")
    return (
        _is_test_path(file_path)
        or "/examples/" in lower
        or declared_test_module(file_path)
    )


def _is_else_if(node) -> bool:
    parent = node.parent
    return node.type == _IF_EXPR and parent is not None and parent.type == "else_clause"


def _is_wildcard_arm(arm, source: bytes) -> bool:
    pattern = arm.child_by_field_name("pattern")
    return pattern is not None and _node_text(pattern, source).strip() == "_"


def _logical_op(node, source: bytes) -> str | None:
    if node is None or node.type != "binary_expression":
        return None
    op = node.child_by_field_name("operator")
    text = _node_text(op, source) if op is not None else ""
    return text if text in {"&&", "||"} else None


def _cyclomatic_complexity(body, source: bytes) -> int:
    total = 1
    stack = [body]
    while stack:
        node = stack.pop()
        kind = node.type
        if (
            kind in _MACROS
            or kind in _COMMENTS
            or (node is not body and kind in _BOUNDARIES)
        ):
            continue
        if (
            kind in _CYCLOMATIC_NODES
            or (kind == "match_arm" and not _is_wildcard_arm(node, source))
            or _logical_op(node, source) is not None
        ):
            total += 1
        stack.extend(reversed(node.named_children))
    return total


def _max_nesting(body) -> int:
    best = 0
    stack = [(body, 0)]
    while stack:
        node, depth = stack.pop()
        kind = node.type
        if (
            kind in _MACROS
            or kind in _COMMENTS
            or (node is not body and kind in _BOUNDARIES)
        ):
            continue
        next_depth = (
            depth + 1 if (kind in _NESTING_NODES and not _is_else_if(node)) else depth
        )
        best = max(best, next_depth)
        stack.extend((child, next_depth) for child in reversed(node.named_children))
    return best


def _logical_sequence(node, source: bytes) -> int:
    groups = 0
    previous = None
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            groups += int(current != previous)
            previous = current
            continue
        op = _logical_op(current, source)
        if op is not None:
            stack.extend(
                (
                    current.child_by_field_name("right"),
                    op,
                    current.child_by_field_name("left"),
                )
            )
    return groups


def _cognitive_step(node, depth: int) -> tuple[int, int]:
    kind = node.type
    if kind == _IF_EXPR:
        return (1, depth) if _is_else_if(node) else (1 + depth, depth + 1)
    if kind in _STRUCTURAL_COGNITIVE:
        return 1 + depth, depth + 1
    if kind == "else_clause":
        has_else_if = any(c.type == _IF_EXPR for c in node.named_children)
        return (0 if has_else_if else 1), depth
    if kind in {"break_expression", "continue_expression"} and any(
        c.type == "label" for c in node.named_children
    ):
        return 1, depth
    return 0, depth


def _cognitive_delta(node, depth: int, source: bytes, is_root: bool) -> tuple[int, int]:
    if not is_root and node.type == "closure_expression":
        return 0, depth + 1
    if _logical_op(node, source) is not None:
        delta = (
            _logical_sequence(node, source)
            if _logical_op(node.parent, source) is None
            else 0
        )
        return delta, depth
    return _cognitive_step(node, depth)


def _cognitive_complexity(body, source: bytes) -> int:
    total = 0
    stack = [(body, 0)]
    while stack:
        node, depth = stack.pop()
        kind = node.type
        if (
            kind in _MACROS
            or kind in _COMMENTS
            or (node is not body and kind == "function_item")
        ):
            continue
        delta, next_depth = _cognitive_delta(node, depth, source, node is body)
        total += delta
        stack.extend((c, next_depth) for c in reversed(node.named_children))
    return total


def _code_line_count(func_node, source: bytes) -> int:
    start, end = func_node.start_byte, func_node.end_byte
    comments = []
    stack = [func_node]
    while stack:
        node = stack.pop()
        if node.type in _COMMENTS:
            comments.append((node.start_byte, node.end_byte))
        else:
            stack.extend(node.named_children)
    pieces = []
    pos = start
    for left, right in sorted(comments):
        pieces.append(source[pos:left])
        pieces.append(re.sub(rb"[^\r\n]", b" ", source[left:right]))
        pos = right
    pieces.append(source[pos:end])
    return sum(bool(line.strip()) for line in b"".join(pieces).splitlines())


def _param_count(func_node) -> int:
    params = func_node.child_by_field_name("parameters")
    return (
        sum(1 for c in params.named_children if c.type == "parameter")
        if params is not None
        else 0
    )


def _limits(config: dict | None) -> dict[str, int]:
    cfg = config if isinstance(config, dict) else {}
    rust_cfg = cfg.get("languages", {}).get("rust", {})
    if not isinstance(rust_cfg, dict):
        rust_cfg = {}

    def _get(key: str, default: int) -> int:
        val = rust_cfg.get(key, cfg.get(key, default))
        return int(val) if isinstance(val, int) and val > 0 else default

    return {
        "complexity": _get("complexity", 10),
        "nesting": _get("nesting", 4),
        "cognitive": _get("cognitive_complexity", 15),
        "max_args": _get("max_args", 5),
        "max_lines": _get("max_lines", 50),
    }


def _build_finding(spec: _MetricSpec, name: str, file_path: str, line: int) -> dict:
    return {
        "rule_id": spec.rule_id,
        "kind": "quality",
        "severity": spec.severity,
        "type": "function",
        "name": name,
        "simple_name": name.rsplit(".", 1)[-1],
        "message": spec.message,
        "file": str(file_path),
        "basename": Path(file_path).name,
        "line": line,
        "col": 0,
        "value": spec.value,
        "threshold": spec.threshold,
    }


def _parameter_spec(func_node, name: str, limit: int) -> _MetricSpec:
    params = _param_count(func_node)
    return _MetricSpec(
        "SKY-C303",
        "LOW",
        params,
        limit,
        f"Function '{name}' has {params} parameters (limit: {limit})",
    )


def _collect_specs(
    func_node, name: str, source: bytes, limits: dict[str, int], *, is_trait_impl: bool
) -> list[_MetricSpec]:
    body = func_node.child_by_field_name("body")
    if body is None:
        return []
    cyc = _cyclomatic_complexity(body, source)
    nest = _max_nesting(body)
    cog = _cognitive_complexity(body, source)
    length = _code_line_count(func_node, source)
    specs = [
        _MetricSpec(
            "SKY-Q301",
            "MEDIUM",
            cyc,
            limits["complexity"],
            f"Function '{name}' has cyclomatic complexity {cyc} (limit: {limits['complexity']})",
        ),
        _MetricSpec(
            "SKY-Q302",
            "MEDIUM",
            nest,
            limits["nesting"],
            f"Function '{name}' has nesting depth {nest} (limit: {limits['nesting']})",
        ),
        _MetricSpec(
            "SKY-Q306",
            "MEDIUM",
            cog,
            limits["cognitive"],
            f"Function '{name}' has cognitive complexity {cog} (limit: {limits['cognitive']})",
        ),
        _MetricSpec(
            "SKY-C304",
            "LOW",
            length,
            limits["max_lines"],
            f"Function '{name}' has {length} code lines (limit: {limits['max_lines']}); blank and comment lines are not counted",
        ),
    ]
    if not is_trait_impl:
        specs.append(_parameter_spec(func_node, name, limits["max_args"]))
    return [spec for spec in specs if spec.value > spec.threshold]


def _qualify(prefix: str, ident_node, source: bytes) -> str:
    return ".".join(
        filter(
            None,
            [prefix, _node_text(ident_node, source) if ident_node is not None else ""],
        )
    )


def _handle_function_item(node, prefix: str, in_trait: bool, ctx: tuple) -> list[tuple]:
    file_path, source, limits, test_lines, findings = ctx
    line = node.start_point[0] + 1
    fn_name = _qualify(prefix, node.child_by_field_name("name"), source)
    if line not in test_lines and fn_name:
        specs = _collect_specs(node, fn_name, source, limits, is_trait_impl=in_trait)
        findings.extend(_build_finding(s, fn_name, file_path, line) for s in specs)
    body = node.child_by_field_name("body")
    return [(body, fn_name or prefix, False)] if body is not None else []


def _next_metric_frames(node, prefix: str, in_trait: bool, ctx: tuple) -> list[tuple]:
    source = ctx[1]
    if node.type == "function_item":
        return _handle_function_item(node, prefix, in_trait, ctx)
    if node.type in {_IMPL_ITEM, "mod_item"}:
        field = "type" if node.type == _IMPL_ITEM else "name"
        next_prefix = _qualify(prefix, node.child_by_field_name(field), source)
        is_trait = (
            node.type == _IMPL_ITEM and node.child_by_field_name("trait") is not None
        )
        body = node.child_by_field_name("body")
        return [(body, next_prefix, is_trait)] if body is not None else []
    return [(child, prefix, in_trait) for child in reversed(node.named_children)]


def scan_rust_metrics(
    root_node,
    file_path: str,
    source: bytes,
    config: dict | None = None,
) -> list[dict]:
    if root_node is None or root_node.has_error or _skip_path(file_path):
        return []
    test_lines: set[int] = set()
    mark_test_lines(root_node, source, test_lines)
    findings: list[dict] = []
    ctx = (file_path, source, _limits(config), test_lines, findings)
    stack: list[tuple[object, str, bool]] = [(root_node, "", False)]

    while stack:
        node, prefix, in_trait = stack.pop()
        if node.type in _MACROS or node.type in _COMMENTS:
            continue
        stack.extend(_next_metric_frames(node, prefix, in_trait, ctx))
    return findings
