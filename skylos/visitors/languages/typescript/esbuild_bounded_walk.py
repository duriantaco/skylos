"""Iterative bounded generator walker and callable return-expression scanner for esbuild."""

from __future__ import annotations

from dataclasses import dataclass

from .core import dead_branch_node
from .esbuild_param_helpers import static_iterable_min_yields
from .esbuild_scope_helpers import (
    _ASSIGNS,
    _DECL_STMTS,
    _FUNCS,
    _LOOP_NODE_TYPES,
    _ident,
    _text,
    iterated_consumption_for_node,
)
from .esbuild_static import _MAX_STEPS as _STATIC_MAX_STEPS, _unwrap, decode_js_ident

_MAX_STEPS = 100_000
_MAX_RETURN_SCAN_STEPS = 512
_UNVISITED = object()
_WRAPPER_TYPES = frozenset({"as_expression", "parenthesized_expression", "satisfies_expression"})
_VALUE_IDENT_TYPES = frozenset({"identifier", "shorthand_property_identifier"})
_SKIP_WALK = frozenset({*_FUNCS, "class_declaration", "class", "method_definition"})
_TERMINATING_STMTS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_BRANCH_OR_LOOP = frozenset(
    {
        "if_statement",
        "ternary_expression",
        "switch_statement",
        "try_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
    }
)
_POST_VISIT_TYPES = frozenset(
    {
        "call_expression",
        "variable_declarator",
        "assignment_expression",
        "new_expression",
        "for_in_statement",
        "spread_element",
        "yield_expression",
    }
)


def _return_stmt_value(stmt):
    return next((c for c in stmt.named_children if c.type != "comment"), None)


def _resolve_local_return_expr(
    source: bytes, expr, local_vals: dict[str, object], shadowed: frozenset[str]
):
    curr = _unwrap(expr)
    seen: set[str] = set()
    while curr is not None and curr.type == "identifier":
        name = _ident(source, curr)
        if name in shadowed or name in seen or name not in local_vals:
            break
        seen.add(name)
        curr = _unwrap(local_vals[name])
    return curr


def _record_decl_stmt(source: bytes, stmt, local_vals: dict[str, object]) -> None:
    for decl in stmt.named_children:
        if decl.type != "variable_declarator":
            continue
        name = decl.child_by_field_name("name")
        if name is None or name.type != "identifier":
            continue
        val = decl.child_by_field_name("value")
        key = _ident(source, name)
        if val is not None:
            local_vals[key] = val
        else:
            local_vals.pop(key, None)


def _record_assign_stmt(source: bytes, stmt, local_vals: dict[str, object]) -> None:
    inner = _return_stmt_value(stmt)
    if inner is None or inner.type != "assignment_expression":
        return
    left = _unwrap(inner.child_by_field_name("left"))
    if left is not None and left.type == "identifier":
        local_vals[_ident(source, left)] = inner.child_by_field_name("right")


def _block_declared_names(source: bytes, block) -> set[str]:
    names: set[str] = set()
    for stmt in block.named_children:
        if stmt.type not in _DECL_STMTS:
            continue
        for decl in stmt.named_children:
            if decl.type == "variable_declarator":
                name = decl.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    names.add(_ident(source, name))
    return names


def _reachable_return_children(source: bytes, node) -> list:
    dead = dead_branch_node(node, source)
    children: list = []
    for child in node.named_children:
        if child != dead and child.type not in _SKIP_WALK:
            children.append(child)
        if node.type == "statement_block" and child.type in _TERMINATING_STMTS:
            break
    return children


def _invalidate_nested_assign(
    source: bytes, node, local_vals: dict[str, object], shadowed: frozenset[str]
) -> None:
    if node.type not in _ASSIGNS:
        return
    left = _unwrap(node.child_by_field_name("left"))
    if left is not None and left.type == "identifier":
        name = _ident(source, left)
        if name not in shadowed:
            local_vals.pop(name, None)


def _append_resolved_return(
    source: bytes, stmt, local_vals: dict[str, object], shadowed: frozenset[str], returns: list
) -> None:
    val = _return_stmt_value(stmt)
    if val is None:
        return
    resolved = _resolve_local_return_expr(source, val, local_vals, shadowed)
    if resolved is not None:
        returns.append(resolved)


def _scan_nested_returns(
    source: bytes, root, local_vals: dict[str, object], returns: list, budget: list[int]
) -> None:
    stack: list[tuple[object, frozenset[str]]] = [(root, frozenset())]
    while stack and budget[0] < _MAX_RETURN_SCAN_STEPS:
        node, shadowed = stack.pop()
        budget[0] += 1
        if node.type in _SKIP_WALK:
            continue
        if node.type == "return_statement":
            _append_resolved_return(source, node, local_vals, shadowed, returns)
            continue
        _invalidate_nested_assign(source, node, local_vals, shadowed)
        next_shadowed = (
            shadowed | _block_declared_names(source, node)
            if node.type == "statement_block"
            else shadowed
        )
        for child in reversed(_reachable_return_children(source, node)):
            stack.append((child, next_shadowed))


def _step_callable_stmt(
    source: bytes, stmt, local_vals: dict[str, object], returns: list, budget: list[int]
) -> None:
    if stmt.type in _DECL_STMTS:
        _record_decl_stmt(source, stmt, local_vals)
    elif stmt.type == "expression_statement":
        _record_assign_stmt(source, stmt, local_vals)
    elif stmt.type in _BRANCH_OR_LOOP or stmt.type == "statement_block":
        _scan_nested_returns(source, stmt, local_vals, returns, budget)


def callable_return_exprs(source: bytes, fn_node) -> list:
    """Return statically reachable return expressions of a callable function AST node."""
    body = fn_node.child_by_field_name("body")
    if body is None:
        return []
    if fn_node.type == "arrow_function" and body.type != "statement_block":
        return [body]
    if body.type != "statement_block":
        return []
    local_vals: dict[str, object] = {}
    returns: list = []
    budget = [0]
    for stmt in body.named_children:
        if stmt.type == "comment":
            continue
        if stmt.type == "return_statement":
            _append_resolved_return(source, stmt, local_vals, frozenset(), returns)
            break
        if stmt.type in _TERMINATING_STMTS:
            break
        _step_callable_stmt(source, stmt, local_vals, returns, budget)
    return returns


@dataclass
class _BoundedWalkRunner:
    """Iterative frame machine for bounded generator traversal."""

    walker: object
    state: object
    frames: list
    active_delegates: set

    def _push_children(
        self, node, caller_byte, in_loop: bool, active_fn_key, in_branch: bool, ret_box
    ) -> None:
        for child in reversed(self.walker._reachable_children(node)):
            self.frames.append(("enter", child, caller_byte, in_loop, active_fn_key, in_branch, ret_box))

    def _enter_loop_or_try(
        self, node, remaining: int, caller_byte, in_loop: bool, active_fn_key, ret_box
    ) -> None:
        is_loop = node.type in _LOOP_NODE_TYPES
        if is_loop and remaining > 1:
            self.state.worklist.append((node, caller_byte, None, True, active_fn_key))
            return
        child_loop = in_loop or is_loop
        if node.type == "for_in_statement":
            self.walker._visit_node(
                node, caller_byte, self.state, in_loop=child_loop, active_fn_key=active_fn_key, in_branch=True
            )
        self.frames.append(("restore", remaining))
        for child in reversed(node.named_children):
            if child.type not in _SKIP_WALK:
                self.frames.append(("enter", child, caller_byte, child_loop, active_fn_key, True, ret_box))
                self.frames.append(("restore", remaining))

    def _enter_special(
        self, node, remaining: int, caller_byte, in_loop: bool, active_fn_key, in_branch: bool, ret_box
    ) -> bool:
        kind = node.type
        if kind in {"if_statement", "ternary_expression"}:
            self.frames.append(("after_cond", node, caller_byte, in_loop, active_fn_key, in_branch, ret_box))
            self.frames.append(("enter", node.child_by_field_name("condition"), caller_byte, in_loop, active_fn_key, in_branch, ret_box))
            return True
        if self.walker._is_short_circuit(node):
            self.frames.append(("after_sc_left", node, caller_byte, in_loop, active_fn_key, ret_box))
            self.frames.append(("enter", node.child_by_field_name("left"), caller_byte, in_loop, active_fn_key, in_branch, ret_box))
            return True
        if kind in _LOOP_NODE_TYPES or kind in {"switch_statement", "try_statement"}:
            self._enter_loop_or_try(node, remaining, caller_byte, in_loop, active_fn_key, ret_box)
            return True
        if kind == "yield_expression":
            self.frames.append(("after_yield", node, caller_byte, in_loop, active_fn_key, in_branch))
            self._push_children(node, caller_byte, in_loop, active_fn_key, in_branch, ret_box)
            return True
        return False

    def _on_enter(self, frame: tuple, remaining: int) -> int:
        _, node, caller_byte, in_loop, active_fn_key, in_branch, ret_box = frame
        if node is None or remaining <= 0 or node.type in _SKIP_WALK:
            return remaining
        self.state.steps += 1
        if self.state.steps > _MAX_STEPS:
            self.state.exhausted = True
            return 0
        if in_branch and ret_box is not None and node.type in {"return_statement", "throw_statement"}:
            ret_box[0] = True
        if not self._enter_special(node, remaining, caller_byte, in_loop, active_fn_key, in_branch, ret_box):
            if node.type in _POST_VISIT_TYPES:
                self.frames.append(("post_node", node, caller_byte, in_loop, active_fn_key, in_branch))
            self._push_children(node, caller_byte, in_loop, active_fn_key, in_branch, ret_box)
        return remaining

    def _on_post_node(self, frame: tuple, remaining: int) -> int:
        if remaining > 0:
            _, node, caller_byte, in_loop, active_fn_key, in_branch = frame
            self.walker._collect(node, caller_byte, self.state)
            self.walker._visit_node(
                node, caller_byte, self.state, in_loop=in_loop, active_fn_key=active_fn_key, in_branch=in_branch
            )
        return remaining

    def _on_restore(self, frame: tuple, _remaining: int) -> int:
        return frame[1]

    def _on_save_conseq(self, frame: tuple, remaining: int) -> int:
        frame[1][0] = remaining
        return frame[2]

    def _on_merge_branch(self, frame: tuple, remaining: int) -> int:
        return max(frame[1][0], remaining)

    def _on_after_cond(self, frame: tuple, remaining: int) -> int:
        if remaining <= 0:
            return 0
        _, node, caller_byte, in_loop, active_fn_key, in_branch, ret_box = frame
        dead = dead_branch_node(node, self.walker.source)
        conseq, alt = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if dead is not None:
            live = alt if dead == conseq else conseq
            self.frames.append(("enter", live, caller_byte, in_loop, active_fn_key, in_branch, ret_box))
            return remaining
        if conseq is not None and alt is not None:
            box = [remaining]
            self.frames.append(("merge_branch", box))
            self.frames.append(("enter", alt, caller_byte, in_loop, active_fn_key, True, ret_box))
            self.frames.append(("save_conseq", box, remaining))
            self.frames.append(("enter", conseq, caller_byte, in_loop, active_fn_key, True, ret_box))
            return remaining
        only = conseq if conseq is not None else alt
        if only is not None:
            self.frames.append(("restore", remaining))
            self.frames.append(("enter", only, caller_byte, in_loop, active_fn_key, True, ret_box))
        return remaining

    def _on_after_sc_left(self, frame: tuple, remaining: int) -> int:
        if remaining > 0:
            _, node, caller_byte, in_loop, active_fn_key, ret_box = frame
            self.frames.append(("restore", remaining))
            self.frames.append(("enter", node.child_by_field_name("right"), caller_byte, in_loop, active_fn_key, True, ret_box))
        return remaining

    def _record_delegate_pull(self, inst, node, remaining: int, caller_byte, active_fn_key) -> int:
        if active_fn_key is not None and inst not in self.state.func_pulls.get(active_fn_key, ()):
            self.state.func_pulls.setdefault(active_fn_key, []).append(inst)
        prev_pulls = inst.pulls
        site = (node.id, caller_byte)
        if site not in inst.pulled_by:
            inst.pulled_by.add(site)
            inst.pulls += remaining
        total_budget = prev_pulls + remaining
        target_key = (inst.target.start_byte, inst.target.end_byte)
        prev_vis = self.state.visited_budget.get(target_key, _UNVISITED)
        if prev_vis is _UNVISITED or (prev_vis is not None and total_budget > prev_vis):
            self.state.visited_budget[target_key] = total_budget
        return total_budget

    def _delegate_yield_star(
        self, insts: tuple, node, remaining: int, caller_byte, active_fn_key, in_branch: bool
    ) -> int:
        if len(insts) != 1 or insts[0].unbounded:
            for inst in insts:
                self.walker._consume_gen_instance(inst, remaining, node, caller_byte, self.state, active_fn_key)
            return remaining
        inst = insts[0]
        total_budget = self._record_delegate_pull(inst, node, remaining, caller_byte, active_fn_key)
        target_key = (inst.target.start_byte, inst.target.end_byte)
        body = inst.target.child_by_field_name("body")
        if body is None or target_key in self.active_delegates:
            return remaining
        self.active_delegates.add(target_key)
        next_caller = node.start_byte if caller_byte is None else caller_byte
        ret_box = [False]
        self.frames.append(("after_delegate", target_key, remaining, ret_box))
        self.frames.append(("enter", body, next_caller, False, target_key, in_branch, ret_box))
        return total_budget

    def _on_after_yield(self, frame: tuple, remaining: int) -> int:
        if remaining <= 0:
            return 0
        _, node, caller_byte, _in_loop, active_fn_key, in_branch = frame
        if not any(c.type == "*" for c in node.children):
            return remaining - 1
        consumed = iterated_consumption_for_node(
            self.walker.source, node, self.walker._analyzer._is_unshadowed_global
        )
        if consumed is None:
            return remaining
        iter_expr, _ = consumed
        insts = self.walker._resolve_gen_instances(iter_expr, caller_byte, self.state)
        if not insts:
            min_yields = static_iterable_min_yields(
                self.walker.source,
                iter_expr,
                self.walker._const_resolver(self.state, allow_mutable_array=False),
            )
            return max(0, remaining - min_yields)
        return self._delegate_yield_star(insts, node, remaining, caller_byte, active_fn_key, in_branch)

    def _on_after_delegate(self, frame: tuple, remaining: int) -> int:
        self.active_delegates.discard(frame[1])
        return frame[2] if frame[3][0] else min(frame[2], remaining)

    def run(self, remaining: int) -> int:
        handlers = {
            "enter": self._on_enter,
            "post_node": self._on_post_node,
            "restore": self._on_restore,
            "save_conseq": self._on_save_conseq,
            "merge_branch": self._on_merge_branch,
            "after_cond": self._on_after_cond,
            "after_sc_left": self._on_after_sc_left,
            "after_yield": self._on_after_yield,
            "after_delegate": self._on_after_delegate,
        }
        while self.frames and not self.state.exhausted:
            frame = self.frames.pop()
            remaining = handlers[frame[0]](frame, remaining)
        return remaining


def _is_direct_yield_star_operand(node) -> bool:
    curr, parent = node, node.parent
    while parent is not None and parent.type in _WRAPPER_TYPES:
        if parent.type != "parenthesized_expression" and parent.child_by_field_name("expression") != curr:
            return False
        curr, parent = parent, parent.parent
    return (
        parent is not None
        and parent.type == "yield_expression"
        and any(c.type == "*" for c in parent.children)
    )


def _check_yield_array_ident(node, binding, safe: set[tuple[object, str]]) -> None:
    parent = node.parent
    if (
        node.type == "identifier"
        and parent is not None
        and parent.type == "variable_declarator"
        and parent.child_by_field_name("name") == node
    ):
        decl = parent.parent
        if decl is not None and decl.parent is not None and decl.parent.type == "export_statement":
            safe.discard(binding)
        return
    if not _is_direct_yield_star_operand(node):
        safe.discard(binding)


def _const_array_bindings(static_options, excluded: set[tuple[object, str]]) -> set[tuple[object, str]]:
    if static_options.steps > _STATIC_MAX_STEPS or getattr(static_options, "has_malformed_ident", False):
        return set()
    return {
        binding
        for binding, val in static_options.scoped_constants.items()
        if val is not None and val.type == "array" and binding not in excluded
    }


def safe_yield_array_bindings(
    source: bytes, root, static_options, excluded: set[tuple[object, str]]
) -> frozenset[tuple[object, str]]:
    """Return non-exported ``const`` array bindings used solely as direct ``yield*`` operands."""
    safe = _const_array_bindings(static_options, excluded)
    if not safe:
        return frozenset()
    pending, steps = [root], 0
    while pending and safe:
        steps += 1
        if steps > _MAX_STEPS:
            return frozenset()
        node = pending.pop()
        if node.type in _VALUE_IDENT_TYPES:
            decoded = decode_js_ident(_text(source, node))
            if decoded is None:
                return frozenset()
            binding = static_options._resolve(node, decoded)
            if binding in safe:
                _check_yield_array_ident(node, binding, safe)
        pending.extend(reversed(node.named_children))
    return frozenset(safe)


def walk_bounded_generator(
    walker, node, remaining: int, caller_byte: int | None, state,
    in_loop: bool, active_fn_key, in_branch: bool,
) -> int:
    """Iteratively walk a generator AST node with a finite yield budget."""
    active_delegates: set[tuple[int, int]] = set()
    if active_fn_key is not None:
        active_delegates.add(active_fn_key)
    frames: list[tuple] = [("enter", node, caller_byte, in_loop, active_fn_key, in_branch, None)]
    return _BoundedWalkRunner(walker, state, frames, active_delegates).run(remaining)
