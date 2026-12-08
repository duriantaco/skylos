"""Recursive and nested-key prototype pollution detection for TS/JS (SKY-D510)."""

from __future__ import annotations

from ._pattern_imports import node_text as _text
from .js_module_names import JsModuleNames, call_arguments, unwrap

_FUNC_NODES = frozenset(
    {
        "arrow_function",
        "function",
        "function_declaration",
        "function_expression",
        "method_definition",
    }
)
_INHERITED_PROTOTYPE_KEYS = frozenset({"__proto__", "constructor"})
_PROTOTYPE_KEYS = _INHERITED_PROTOTYPE_KEYS | {"prototype"}
_IDENT = "identifier"
_SUBSCRIPT = "subscript_expression"
_ARRAY_PATTERN = "array_pattern"
_FIELD_RIGHT = "right"


def _fn_name(fn_node, source: bytes) -> str:
    name = fn_node.child_by_field_name("name")
    if name is not None:
        return _text(name, source)
    parent = fn_node.parent
    if parent is not None and parent.type == "variable_declarator":
        vname = parent.child_by_field_name("name")
        if vname is not None and vname.type == _IDENT:
            return _text(vname, source)
    return ""


def _is_object_entries_call(node, names: JsModuleNames) -> bool:
    expr = unwrap(node)
    if expr is None or expr.type != "call_expression":
        return False
    callee = unwrap(expr.child_by_field_name("function"))
    if callee is None or callee.type != "member_expression" or not call_arguments(expr):
        return False
    obj = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    return (
        obj is not None
        and prop is not None
        and names.text(obj) == "Object"
        and names.text(prop) == "entries"
        and names.is_global_at(obj)
    )


def _entries_key(loop_node, pattern, names: JsModuleNames):
    operator = loop_node.child_by_field_name("operator")
    if operator is None or operator.type != "of":
        return None
    if not _is_object_entries_call(loop_node.child_by_field_name(_FIELD_RIGHT), names):
        return None
    first = next(
        (child for child in pattern.children[1:] if child.type != "comment"), None
    )
    return first if first is not None and first.type == _IDENT else None


def _loop_key(loop_node, names: JsModuleNames):
    if loop_node.type != "for_in_statement":
        return None
    left = loop_node.child_by_field_name("left")
    if left is None:
        return None
    if left.type == _IDENT:
        return left
    if left.type == _ARRAY_PATTERN:
        return _entries_key(loop_node, left, names)
    return None


def _loop_decl_is_const(key) -> bool:
    parent = key.parent
    if parent is None:
        return False
    if parent.type == _ARRAY_PATTERN and parent.parent is not None:
        parent = parent.parent
    return any(child.type == "const" for child in parent.children)


def _is_key_ident(
    node, key, names: JsModuleNames, *, require_binding: bool = False
) -> bool:
    if node is None or node.type != _IDENT or names.text(node) != names.text(key):
        return False
    pattern = key.parent
    destructured = pattern is not None and pattern.type == _ARRAY_PATTERN
    allow_assigned = _loop_decl_is_const(key) or (destructured and not require_binding)
    binding = names.binding(node, allow_assigned=allow_assigned)
    if binding is None:
        return not (require_binding or destructured)
    return binding[-1].id == (pattern.id if destructured else key.id)


def _assignment_writes_key(assign_node, key, names: JsModuleNames) -> tuple[bool, bool]:
    """Return (writes_key_bracket, writes_nested_bracket)."""
    if assign_node.type != "assignment_expression":
        return False, False
    left = assign_node.child_by_field_name("left")
    if left is None or left.type != _SUBSCRIPT:
        return False, False
    idx = left.child_by_field_name("index")
    obj = left.child_by_field_name("object")
    if _is_key_ident(idx, key, names):
        return True, obj is not None and obj.type == _SUBSCRIPT
    if obj is not None and obj.type == _SUBSCRIPT:
        if _is_key_ident(obj.child_by_field_name("index"), key, names):
            return True, True
    return False, False


def _callee_matches_name(fn, self_name: str, source: bytes) -> bool:
    if fn is None:
        return False
    if fn.type == _IDENT:
        return _text(fn, source) == self_name
    if fn.type == "member_expression":
        prop = fn.child_by_field_name("property")
        return prop is not None and _text(prop, source) == self_name
    return False


def _calls_self(call_node, self_name: str, source: bytes) -> bool:
    if not self_name:
        return False
    args = call_node.child_by_field_name("arguments")
    has_target_and_src = (
        args is not None
        and sum(1 for c in args.named_children if c.type != "comment") >= 2
    )
    return has_target_and_src and _callee_matches_name(
        call_node.child_by_field_name("function"), self_name, source
    )


def _iter_loop_body(loop_node):
    stack = [loop_node]
    while stack:
        curr = stack.pop()
        if curr is not loop_node and curr.type in _FUNC_NODES:
            continue
        yield curr
        stack.extend(reversed(curr.named_children))


def _comparison_domain(node, op: str, truth: bool, key, names: JsModuleNames):
    left = unwrap(node.child_by_field_name("left"))
    right = unwrap(node.child_by_field_name(_FIELD_RIGHT))
    for candidate, literal in ((left, right), (right, left)):
        if _is_key_ident(candidate, key, names, require_binding=True):
            value = names.string(literal)
            if value is not None:
                return ({value}, set()) if (op == "===") == truth else (None, {value})
    return None, set()


def _key_domain(condition, truth: bool, key, names: JsModuleNames, depth: int = 0):
    """Finite allowlist (when known) and keys excluded by this branch."""
    node = unwrap(condition)
    if node is None or depth >= 12:
        return None, set()
    operator = node.child_by_field_name("operator")
    op = operator.type if operator is not None else ""
    if node.type == "unary_expression" and op == "!":
        return _key_domain(
            node.child_by_field_name("argument"), not truth, key, names, depth + 1
        )
    if node.type == "binary_expression":
        if op in {"===", "!=="}:
            return _comparison_domain(node, op, truth, key, names)
        if op in {"&&", "||"}:
            return _logical_key_domain(node, op, truth, key, names, depth=depth)
    return None, set()


def _logical_key_domain(
    node, op: str, truth: bool, key, names: JsModuleNames, *, depth: int
):
    a, blocked_a = _key_domain(
        node.child_by_field_name("left"), truth, key, names, depth + 1
    )
    b, blocked_b = _key_domain(
        node.child_by_field_name(_FIELD_RIGHT), truth, key, names, depth + 1
    )
    if truth == (op == "&&"):
        allowed = b if a is None else a if b is None else a & b
        return allowed, blocked_a | blocked_b
    allowed = None if a is None or b is None else a | b
    return allowed, blocked_a & blocked_b


def _blocks_prototype_keys(
    guard, key, names: JsModuleNames, *, truth: bool, forbidden
) -> bool:
    allowed, blocked = _key_domain(
        guard.child_by_field_name("condition"), truth, key, names
    )
    return forbidden <= blocked or (
        allowed is not None and allowed.isdisjoint(forbidden - blocked)
    )


def _exits_branch(node) -> bool:
    if node is None:
        return False
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in {
            "continue_statement",
            "return_statement",
            "throw_statement",
        }:
            return True
        if current.type == "statement_block":
            pending.extend(current.named_children)
    return False


def _exit_guards(nodes, key, names: JsModuleNames, forbidden) -> dict[int, int]:
    guards: dict[int, int] = {}
    for node in nodes:
        if node.type != "if_statement":
            continue
        block = node.parent
        if block is None or block.type != "statement_block" or block.id in guards:
            continue
        if _exits_branch(
            node.child_by_field_name("consequence")
        ) and _blocks_prototype_keys(
            node, key, names, truth=False, forbidden=forbidden
        ):
            guards[block.id] = node.end_byte
    return guards


def _guarded_branch(parent, branch, key, names: JsModuleNames, forbidden) -> bool:
    if parent.type == "else_clause" and parent.parent is not None:
        return _blocks_prototype_keys(
            parent.parent, key, names, truth=False, forbidden=forbidden
        )
    if parent.type != "if_statement":
        return False
    consequence = parent.child_by_field_name("consequence")
    return (
        consequence is not None
        and consequence.id == branch.id
        and _blocks_prototype_keys(parent, key, names, truth=True, forbidden=forbidden)
    )


def _key_filtered(
    write, loop, key, names: JsModuleNames, guards: dict[int, int], *, forbidden
) -> bool:
    branch = write
    while branch.parent is not None and branch.id != loop.id:
        parent = branch.parent
        end = guards.get(parent.id)
        if end is not None and end <= branch.start_byte:
            return True
        if _guarded_branch(parent, branch, key, names, forbidden):
            return True
        branch = parent
    return False


def _inspect_loop(loop_node, key, self_name: str, names: JsModuleNames):
    nodes = list(_iter_loop_body(loop_node))
    has_recurse = any(
        c.type == "call_expression" and _calls_self(c, self_name, names.source)
        for c in nodes
    )
    guards = {}
    for node in nodes:
        writes, nested = _assignment_writes_key(node, key, names)
        if not writes or not (nested or has_recurse):
            continue
        # An ordinary recursive merge reaches inherited prototypes through
        # __proto__ or constructor. A chained write also selects prototype directly.
        forbidden = _PROTOTYPE_KEYS if nested else _INHERITED_PROTOTYPE_KEYS
        if forbidden not in guards:
            guards[forbidden] = _exit_guards(nodes, key, names, forbidden)
        if not _key_filtered(
            node, loop_node, key, names, guards[forbidden], forbidden=forbidden
        ):
            return node
    return None


def _check_function_proto(fn_node, names: JsModuleNames, file_path: str) -> dict | None:
    body = fn_node.child_by_field_name("body")
    if body is None:
        return None
    self_name = _fn_name(fn_node, names.source)
    stack = [body]
    while stack:
        node = stack.pop()
        if node is not body and node.type in _FUNC_NODES:
            continue
        key = _loop_key(node, names)
        if key is not None:
            hit = _inspect_loop(node, key, self_name, names)
            if hit is not None:
                key_var = names.text(key)
                return {
                    "rule_id": "SKY-D510",
                    "severity": "HIGH",
                    "message": (
                        f"Recursive or nested dynamic property assignment using loop key '{key_var}' "
                        "without filtering '__proto__', 'constructor', or 'prototype' enables prototype pollution."
                    ),
                    "file": str(file_path),
                    "line": hit.start_point[0] + 1,
                    "col": hit.start_point[1],
                }
        stack.extend(reversed(node.named_children))
    return None


def scan_prototype_pollution(root_node, source: bytes, file_path: str) -> list[dict]:
    """Find recursive or nested bracket-assignment merge functions lacking prototype guards."""
    from .danger import _JsBindings

    names = JsModuleNames(source, _JsBindings(root_node, source))
    findings: list[dict] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type in _FUNC_NODES:
            hit = _check_function_proto(node, names, file_path)
            if hit is not None:
                findings.append(hit)
        stack.extend(reversed(node.named_children))
    return findings
