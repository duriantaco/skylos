"""Reachable-call, alias, default-parameter, and bounded-generator traversal for esbuild scripts."""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments

from .core import dead_branch_node
from .esbuild_bounded_walk import callable_return_exprs, safe_yield_array_bindings, walk_bounded_generator
from .esbuild_param_helpers import (
    _DEFINED_PROP,
    array_pattern_pulls,
    classify_arg_definedness,
    function_params_info,
    matched_pattern_defaults,
)
from .esbuild_scope_helpers import (
    _BUILD_METHODS,
    _CALLABLE_FUNCS,
    _DECL_STMTS,
    _FUNC_DECLS,
    _FUNCS,
    _GENERATORS,
    _LOOP_NODE_TYPES,
    _MEMBER_ACCESS,
    _ident,
    _pattern_methods,
    _prop_name,
    _text,
    _unwrap_export,
    iterated_consumption_for_node,
)
from .esbuild_static import _unwrap

_TERMINATING_STMTS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_SKIP_WALK = frozenset({*_FUNCS, "class_declaration", "class", "method_definition"})
_SHORT_CIRCUIT_OPS = frozenset({"&&", "||", "??", "&&=", "||=", "??="})
_BRANCH_TYPES = frozenset({"if_statement", "ternary_expression", "switch_statement", "catch_clause"})
_MAX_STEPS = 100_000
_MAX_REVISITS = 8
_MAX_GEN_RETURN_DEPTH = 32
_UNVISITED = object()


@dataclass(frozen=True)
class _CallParamCtx:
    """Call-site context and shared generator-resolution budget for param binding."""

    target: object
    call_node: object
    caller_byte: int | None
    state: _WalkState
    depth: int = 0
    active: frozenset = frozenset()
    default_active: frozenset = frozenset()


@dataclass
class _GenInstance:
    """Single generator-iterator instance created at a call site."""

    inst_id: int
    target: object
    pulls: int = 0
    unbounded: bool = False
    pulled_by: set[tuple[int, int | None]] = field(default_factory=set)


@dataclass
class _WalkState:
    """Mutable traversal state for reachable-call and generator discovery."""

    scoped_funcs: dict[tuple[object, str], object]
    safe_yield_arrays: frozenset[tuple[object, str]] = frozenset()
    func_vars: dict[tuple[object, str], object | None] = field(default_factory=dict)
    gen_vars: dict[tuple[object, str], tuple[_GenInstance, ...]] = field(default_factory=dict)
    call_gen_insts: dict[tuple[int, int | None], tuple[_GenInstance, ...]] = field(default_factory=dict)
    visited_budget: dict[tuple[int, int], object] = field(default_factory=dict)
    visited_defaults: set[tuple[int, int]] = field(default_factory=set)
    revisit_counts: dict[tuple[int, int], int] = field(default_factory=dict)
    func_pulls: dict[tuple[int, int], list[_GenInstance]] = field(default_factory=dict)
    collected: list[tuple[object, int | None]] = field(default_factory=list)
    collected_ids: set[int] = field(default_factory=set)
    worklist: list[tuple[object, int | None, int | None, bool, tuple[int, int] | None]] = field(
        default_factory=list
    )
    steps: int = 0
    exhausted: bool = False
    incomplete: bool = False
    has_generators: bool = False
    next_gen_id: int = 1


class _EsbuildReachabilityWalker:
    """Bounded reachability walker with alias, default-arg, and yield-step precision."""

    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer
        self.source = analyzer.source
        self.root = analyzer.root
        self.static_options = analyzer.static_options

    def _collect(self, node, caller_byte: int | None, state: _WalkState) -> None:
        if node.id not in state.collected_ids:
            state.collected_ids.add(node.id)
            state.collected.append((node, caller_byte))

    def _scoped_func_entry(self, node):
        if node.type in _FUNC_DECLS:
            name_node = node.child_by_field_name("name")
            if name_node is None or name_node.type != "identifier":
                return None
            return (self.static_options.node_lex_scope.get(node.id, self.root), _ident(self.source, name_node)), node
        if node.type != "variable_declarator" or node.parent is None:
            return None
        name_node = node.child_by_field_name("name")
        target = _unwrap(node.child_by_field_name("value"))
        if name_node is None or name_node.type != "identifier" or target is None or target.type not in _FUNCS:
            return None
        return (self.static_options._declaration_scope(node.parent), _ident(self.source, name_node)), target

    def _index_scoped_functions(self) -> tuple[dict[tuple[object, str], object], bool, bool]:
        seen, dupes, candidates = set(), set(self._analyzer.dupes), []
        pending, steps, has_generators = [self.root], 0, False
        while pending and steps < _MAX_STEPS:
            node = pending.pop()
            steps += 1
            has_generators |= node.type in _GENERATORS
            if (entry := self._scoped_func_entry(node)) is not None:
                key, target = entry
                dupes.update({key} & seen)
                seen.add(key)
                candidates.append((key, target))
            dead = dead_branch_node(node, self.source)
            pending.extend(c for c in reversed(node.named_children) if c != dead)
        excluded, exhausted = dupes | self._analyzer.reassigned_bindings, bool(pending)
        funcs = {key: target for key, target in candidates if key not in excluded}
        return funcs, has_generators or exhausted, exhausted

    def _initial_reachable_roots(self) -> list:
        roots: list = []
        for stmt in self.root.named_children:
            node = _unwrap_export(stmt)
            if node.type in _FUNC_DECLS or node.type == "class_declaration":
                continue
            if node.type in _DECL_STMTS:
                roots.extend(d for d in node.named_children if d.type == "variable_declarator")
                continue
            roots.append(stmt)
            if node.type in {"return_statement", "throw_statement"}:
                break
        return roots

    def _resolve_func_expr(self, expr, state: _WalkState):
        expr = _unwrap(expr)
        if expr is None:
            return None
        if expr.type in _FUNCS:
            return expr
        if expr.type != "identifier":
            return None
        binding = self.static_options._resolve(expr, _ident(self.source, expr))
        if binding in state.func_vars:
            return state.func_vars[binding]
        return state.scoped_funcs.get(binding)

    def _const_resolver(self, state: _WalkState, *, allow_mutable_array: bool = True):
        def _resolve(node):
            binding = self.static_options._resolve(node, _ident(self.source, node))
            if binding in self._analyzer.dupes or binding in self._analyzer.reassigned_bindings:
                return None
            if (init := self.static_options.scoped_constants.get(binding)) is not None:
                if init.type == "array" and not allow_mutable_array and binding not in state.safe_yield_arrays:
                    return None
                return init
            return _DEFINED_PROP if binding in state.scoped_funcs else None

        return _resolve

    def _resolve_callable_returned_gens(
        self, target, expr, caller_byte: int | None, state: _WalkState, depth: int, active: frozenset
    ) -> tuple[_GenInstance, ...]:
        target_key = (target.start_byte, target.end_byte)
        if target_key in active:
            return ()
        next_active = active | {target_key}
        self._apply_call_params(target, expr, caller_byte, state, depth + 1, active, next_active)
        next_caller = expr.start_byte
        found, seen_ids = [], set()
        for ret_expr in callable_return_exprs(self.source, target):
            for inst in self._resolve_gen_instances(
                ret_expr, next_caller, state, _depth=depth + 1, _active=next_active
            ):
                if inst.inst_id not in seen_ids:
                    seen_ids.add(inst.inst_id)
                    found.append(inst)
        return tuple(found)

    def _resolve_call_gen_target(
        self, expr, key, caller_byte: int | None, state: _WalkState, depth: int, active: frozenset
    ) -> tuple[_GenInstance, ...]:
        target = self._resolve_func_expr(expr.child_by_field_name("function"), state)
        if target is None:
            return ()
        if target.type in _GENERATORS:
            inst = _GenInstance(state.next_gen_id, target)
            state.next_gen_id += 1
            state.call_gen_insts[key] = (inst,)
            return (inst,)
        if target.type not in _CALLABLE_FUNCS:
            return ()
        res = self._resolve_callable_returned_gens(target, expr, caller_byte, state, depth, active)
        if res:
            state.call_gen_insts[key] = res
        return res

    def _resolve_gen_instances(
        self, expr, caller_byte: int | None, state: _WalkState,
        *, _depth: int = 0, _active: frozenset = frozenset(),
    ) -> tuple[_GenInstance, ...]:
        expr = _unwrap(expr) if state.has_generators else None
        if expr is None or expr.type not in {"identifier", "call_expression"}:
            return ()
        state.steps += 1
        if state.steps > _MAX_STEPS:
            state.exhausted = True
            return ()
        if _depth > _MAX_GEN_RETURN_DEPTH:
            state.incomplete = True
            return ()
        if expr.type == "identifier":
            return state.gen_vars.get(self.static_options._resolve(expr, _ident(self.source, expr)), ())
        key = (expr.id, caller_byte)
        if (existing := state.call_gen_insts.get(key)) is not None:
            return existing
        return self._resolve_call_gen_target(expr, key, caller_byte, state, _depth, _active)

    def _enqueue_target_body(
        self, target, site_byte: int, caller_byte: int | None, state: _WalkState,
        *, budget: int | None = None, force_revisit: bool = False,
    ) -> None:
        body = target.child_by_field_name("body")
        if body is None:
            return
        key = (target.start_byte, target.end_byte)
        prev = state.visited_budget.get(key, _UNVISITED)
        needs_visit = prev is _UNVISITED or (prev is not None and (budget is None or budget > prev))
        if needs_visit:
            state.visited_budget[key] = budget
        elif force_revisit and state.revisit_counts.get(key, 0) < _MAX_REVISITS:
            state.revisit_counts[key] = state.revisit_counts.get(key, 0) + 1
            budget = prev
        else:
            return
        next_caller = site_byte if caller_byte is None else caller_byte
        state.worklist.append((body, next_caller, budget, False, key))

    def _enqueue_default_expr(self, expr, site_byte: int, caller_byte: int | None, state: _WalkState) -> None:
        key = (expr.start_byte, expr.end_byte)
        if key in state.visited_defaults:
            return
        state.visited_defaults.add(key)
        next_caller = site_byte if caller_byte is None else caller_byte
        state.worklist.append((expr, next_caller, None, False, None))

    def _bind_param_arg(
        self, binding, arg, caller_byte: int | None, state: _WalkState,
        *, depth: int = 0, active: frozenset = frozenset(),
    ) -> bool:
        changed = False
        if (fn := self._resolve_func_expr(arg, state)) is not None and state.func_vars.get(binding) != fn:
            state.func_vars[binding], changed = fn, True
        insts = self._resolve_gen_instances(arg, caller_byte, state, _depth=depth, _active=active)
        if insts and state.gen_vars.get(binding) != insts:
            state.gen_vars[binding], changed = insts, True
        if self._analyzer._is_trusted_require_expr(arg) and binding not in self._analyzer.trusted_requires:
            self._analyzer.trusted_requires.add(binding)
            changed = True
        return changed

    def _resolve_param_vals(
        self, idx: int, default_expr, raw_args: list, spread_at: int | None, ctx: _CallParamCtx
    ) -> tuple[object | None, object | None, bool]:
        in_spread = spread_at is not None and idx >= spread_at
        if in_spread or idx >= len(raw_args):
            if default_expr is not None:
                self._enqueue_default_expr(default_expr, ctx.call_node.start_byte, ctx.caller_byte, ctx.state)
            return None, default_expr, in_spread
        arg = raw_args[idx]
        status = classify_arg_definedness(
            self.source, arg, self._analyzer._is_unshadowed_global, self._const_resolver(ctx.state)
        )
        if status == "defined":
            return arg, None, False
        if default_expr is not None:
            self._enqueue_default_expr(default_expr, ctx.call_node.start_byte, ctx.caller_byte, ctx.state)
        return (None, default_expr, False) if status == "undefined" else (arg, default_expr, False)

    def _bind_param_slot(self, pname, pat, val_expr, ctx: _CallParamCtx, active: frozenset) -> bool:
        changed = bool(
            pname is not None and val_expr is not None
            and self._bind_param_arg(
                (ctx.target, pname), val_expr, ctx.caller_byte, ctx.state, depth=ctx.depth, active=active
            )
        )
        if pat is None or pat.type not in {"object_pattern", "array_pattern"}:
            return changed
        defaults, pairs = matched_pattern_defaults(
            self.source, pat, val_expr, self._analyzer._is_unshadowed_global, self._const_resolver(ctx.state)
        )
        for nested in defaults:
            self._enqueue_default_expr(nested, ctx.call_node.start_byte, ctx.caller_byte, ctx.state)
        for local_name, local_val in pairs:
            changed |= self._bind_param_arg(
                (ctx.target, local_name), local_val, ctx.caller_byte, ctx.state, depth=ctx.depth, active=active
            )
        return changed

    def _apply_single_param(
        self, idx: int, param_info, raw_args: list, spread_at: int | None, ctx: _CallParamCtx
    ) -> bool:
        pname, pat, default_expr = param_info
        supplied, trig_default, spread_fb = self._resolve_param_vals(idx, default_expr, raw_args, spread_at, ctx)
        changed = False
        if supplied is not None:
            changed |= self._bind_param_slot(pname, pat, supplied, ctx, ctx.active)
        if trig_default is not None:
            changed |= self._bind_param_slot(pname, pat, trig_default, ctx, ctx.default_active)
        elif spread_fb and supplied is None:
            changed |= self._bind_param_slot(None, pat, None, ctx, ctx.default_active)
        return changed

    def _apply_call_params(
        self, target, call_node, caller_byte: int | None, state: _WalkState,
        depth: int = 0, active: frozenset = frozenset(), default_active: frozenset = frozenset(),
    ) -> bool:
        raw_args = call_arguments(call_node.child_by_field_name("arguments"))
        spread_at = next((i for i, a in enumerate(raw_args) if a.type == "spread_element"), None)
        ctx = _CallParamCtx(target, call_node, caller_byte, state, depth, active, default_active)
        changed = False
        for idx, info in enumerate(function_params_info(self.source, target)):
            changed |= self._apply_single_param(idx, info, raw_args, spread_at, ctx)
        return changed

    def _consume_gen_instance(
        self, inst: _GenInstance, steps: int | None, site_node, caller_byte: int | None,
        state: _WalkState, active_fn_key,
    ) -> None:
        if active_fn_key is not None and inst not in state.func_pulls.get(active_fn_key, ()):
            state.func_pulls.setdefault(active_fn_key, []).append(inst)
        if steps is None:
            inst.unbounded = True
            self._enqueue_target_body(inst.target, site_node.start_byte, caller_byte, state, budget=None)
            return
        site = (site_node.id, caller_byte)
        if site not in inst.pulled_by:
            inst.pulled_by.add(site)
            inst.pulls += steps
        budget = None if inst.unbounded else inst.pulls
        if budget is None or budget > 0:
            self._enqueue_target_body(inst.target, site_node.start_byte, caller_byte, state, budget=budget)

    def _handle_unknown_call_escapes(self, call_node, caller_byte: int | None, state: _WalkState) -> None:
        callee = _unwrap(call_node.child_by_field_name("function"))
        if callee is not None and callee.type in _MEMBER_ACCESS:
            obj = _unwrap(callee.child_by_field_name("object"))
            if obj is not None and obj.type == "identifier" and _ident(self.source, obj) == "console":
                return
        for arg in call_arguments(call_node.child_by_field_name("arguments")):
            unwrapped = _unwrap(arg)
            if unwrapped is not None and unwrapped.type == "identifier":
                for inst in state.gen_vars.get(self.static_options._resolve(unwrapped, _ident(self.source, unwrapped)), ()):
                    self._consume_gen_instance(inst, None, call_node, caller_byte, state, None)

    def _handle_call(self, call_node, caller_byte: int | None, state: _WalkState, active_fn_key) -> None:
        target = self._resolve_func_expr(call_node.child_by_field_name("function"), state)
        if target is None:
            self._handle_unknown_call_escapes(call_node, caller_byte, state)
            return
        changed = self._apply_call_params(target, call_node, caller_byte, state)
        if target.type not in _CALLABLE_FUNCS:
            return
        key = (target.start_byte, target.end_byte)
        if key in state.visited_budget and not changed:
            for inst in state.func_pulls.get(key, ()):
                self._consume_gen_instance(inst, 1, call_node, caller_byte, state, active_fn_key)
            return
        self._enqueue_target_body(target, call_node.start_byte, caller_byte, state, force_revisit=changed)

    def _binding_parts(self, node):
        if node.type == "variable_declarator" and node.parent is not None:
            left, right = node.child_by_field_name("name"), node.child_by_field_name("value")
            if left is not None and left.type == "identifier":
                return (self.static_options._declaration_scope(node.parent), _ident(self.source, left)), left, right
            return None, left, right
        left, right = _unwrap(node.child_by_field_name("left")), node.child_by_field_name("right")
        if left is not None and left.type == "identifier":
            return self.static_options._resolve(left, _ident(self.source, left)), left, right
        return None, left, right

    def _binding_scope(self, node, left):
        if node.type == "variable_declarator" and node.parent is not None:
            return self.static_options._declaration_scope(node.parent)
        if left.type == "identifier":
            return self.static_options._resolve(left, _ident(self.source, left))[0]
        return None

    def _track_dyn_ident(self, binding, val) -> None:
        if binding in self._analyzer.dupes or binding in self._analyzer.reassigned_bindings:
            return
        if self._analyzer._is_trusted_require_expr(val):
            self._analyzer.trusted_requires.add(binding)
        elif self._analyzer._is_require_esbuild(val):
            self._analyzer.namespaces.add(binding)
        elif val.type == "identifier":
            if self._analyzer._binding_ready(val, self._analyzer.namespaces) is not None:
                self._analyzer.namespaces.add(binding)
            elif self._analyzer._binding_ready(val, self._analyzer.direct) is not None:
                self._analyzer.direct.add(binding)
        elif val.type in _MEMBER_ACCESS and _prop_name(self.source, val) in _BUILD_METHODS:
            self._track_dyn_member(binding, _unwrap(val.child_by_field_name("object")))

    def _track_dyn_member(self, binding, obj) -> None:
        is_ns = obj is not None and obj.type == "identifier" and (
            self._analyzer._binding_ready(obj, self._analyzer.namespaces) is not None
        )
        if is_ns or self._analyzer._is_require_esbuild(obj):
            self._analyzer.direct.add(binding)

    def _track_dyn_esbuild_binding(self, node, left, right) -> None:
        val = _unwrap(right)
        if left is None or val is None or (scope := self._binding_scope(node, left)) is None:
            return
        if left.type == "identifier":
            self._track_dyn_ident((scope, _ident(self.source, left)), val)
        elif left.type == "object_pattern" and self._analyzer._is_require_esbuild(val):
            for loc in _pattern_methods(self.source, left):
                self._analyzer.direct.add((scope, loc))

    def _update_binding_vars(self, binding, gen_insts, fn_target, state: _WalkState, in_branch: bool) -> None:
        if gen_insts:
            state.gen_vars[binding] = gen_insts
        elif not in_branch:
            state.gen_vars.pop(binding, None)
        if fn_target is not None:
            state.func_vars[binding] = fn_target
        elif not in_branch:
            state.func_vars[binding] = None

    def _track_binding(
        self, node, caller_byte: int | None, state: _WalkState, active_fn_key, in_branch: bool
    ) -> None:
        binding, left, right = self._binding_parts(node)
        self._track_dyn_esbuild_binding(node, left, right)
        gen_insts = self._resolve_gen_instances(right, caller_byte, state)
        if binding is not None:
            self._update_binding_vars(
                binding, gen_insts, self._resolve_func_expr(right, state), state, in_branch
            )
            return
        if gen_insts and left is not None and left.type == "array_pattern":
            pulls = array_pattern_pulls(left)
            if pulls is None or pulls > 0:
                for inst in gen_insts:
                    self._consume_gen_instance(inst, pulls, node, caller_byte, state, active_fn_key)

    def _visit_node(
        self, node, caller_byte: int | None, state: _WalkState,
        *, in_loop: bool, active_fn_key, in_branch: bool = False, yield_budget: int | None = None,
    ) -> None:
        if node.type == "call_expression":
            self._handle_call(node, caller_byte, state, active_fn_key)
        if node.type in {"variable_declarator", "assignment_expression"}:
            self._track_binding(node, caller_byte, state, active_fn_key, in_branch)
        consumed = iterated_consumption_for_node(
            self.source, node, self._analyzer._is_unshadowed_global
        )
        if consumed is None:
            return
        iter_expr, steps = consumed
        if node.type == "yield_expression" and yield_budget is not None:
            steps = yield_budget
        elif in_loop and steps is not None and _unwrap(iter_expr).type == "identifier":
            steps = None
        for inst in self._resolve_gen_instances(iter_expr, caller_byte, state):
            self._consume_gen_instance(inst, steps, node, caller_byte, state, active_fn_key)

    def _reachable_children(self, node) -> list:
        dead = dead_branch_node(node, self.source)
        children: list = []
        for child in node.named_children:
            if child != dead and child.type not in _SKIP_WALK:
                children.append(child)
            if node.type == "statement_block" and child.type in _TERMINATING_STMTS:
                break
        return children

    def _is_short_circuit(self, node) -> bool:
        if node.type not in {"binary_expression", "augmented_assignment_expression"}:
            return False
        op = node.child_by_field_name("operator")
        return op is not None and _text(self.source, op) in _SHORT_CIRCUIT_OPS

    def _walk_bounded(
        self, node, remaining: int, caller_byte: int | None, state: _WalkState,
        in_loop: bool, active_fn_key, in_branch: bool,
    ) -> int:
        return walk_bounded_generator(
            self, node, remaining, caller_byte, state, in_loop, active_fn_key, in_branch
        )

    def _walk_unbounded(self, root_node, caller_byte, in_loop: bool, active_fn_key, state: _WalkState) -> None:
        stack: list[tuple[object, bool, bool]] = [(root_node, in_loop, False)]
        while stack and state.steps < _MAX_STEPS:
            node, loop_flag, branch_flag = stack.pop()
            state.steps += 1
            self._collect(node, caller_byte, state)
            self._visit_node(
                node, caller_byte, state, in_loop=loop_flag,
                active_fn_key=active_fn_key, in_branch=branch_flag,
            )
            child_loop = loop_flag or node.type in _LOOP_NODE_TYPES
            child_branch = branch_flag or node.type in _BRANCH_TYPES or child_loop
            for child in reversed(self._reachable_children(node)):
                stack.append((child, child_loop, child_branch))
        if stack:
            state.exhausted = True

    def walk(self) -> tuple[list[tuple[object, int | None]], bool]:
        scoped_funcs, has_generators, idx_exhausted = self._index_scoped_functions()
        excluded = self._analyzer.dupes | self._analyzer.reassigned_bindings
        safe_arrays = (
            safe_yield_array_bindings(self.source, self.root, self.static_options, excluded)
            if has_generators and not idx_exhausted else frozenset()
        )
        state = _WalkState(scoped_funcs, safe_arrays, exhausted=idx_exhausted, has_generators=has_generators)
        for stmt in reversed(self._initial_reachable_roots()):
            state.worklist.append((stmt, None, None, False, None))
        while state.worklist and not state.exhausted and state.steps < _MAX_STEPS:
            node, caller_byte, budget, in_loop, active_fn_key = state.worklist.pop()
            if budget is None:
                self._walk_unbounded(node, caller_byte, in_loop, active_fn_key, state)
            else:
                self._walk_bounded(node, budget, caller_byte, state, in_loop, active_fn_key, False)
        return state.collected, state.exhausted or state.incomplete or bool(state.worklist)
