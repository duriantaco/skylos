"""Deterministic URL pathname/href mutation evaluation and AST helpers."""

from __future__ import annotations

from bisect import bisect_left
import posixpath
from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments

from .url_scope_timing import TimelineDepCollector
from .url_scope_timing import apply_replace_method as _apply_replace_method
from .url_scope_timing import apply_slice_method as _apply_slice_method
from .url_scope_timing import file_base_dir as _file_base_dir
from .url_scope_timing import normalize_mutated_path as _normalize_mutated_path
from .url_scope_timing import paths_to_specs as _paths_to_specs

_MAX_URL_EXPR_STEPS = 2048
_MAX_STR_EVAL_DEPTH = 24
_MAX_STR_CANDIDATES = 16
_URL_HREF_PROPS = frozenset({"href", "pathname"})
_URL_MUTABLE_PROPS = frozenset(
    {"href", "pathname", "host", "hostname", "protocol", "port", "username", "password"}
)
_OBJECT_MUTATOR_PAIRS = frozenset(
    {
        ("Object", "assign"),
        ("Object", "defineProperty"),
        ("Object", "defineProperties"),
        ("Reflect", "set"),
        ("Reflect", "defineProperty"),
    }
)
_CONDITIONAL_NODES = frozenset(
    {"if_statement", "switch_case", "switch_default", "ternary_expression", "catch_clause"}
)


@dataclass(frozen=True)
class UrlMutation:
    byte_pos: int
    prop: str | None
    op: str
    rhs_node: object | None
    conditional: bool = False
    ordered: bool = True


def _step_url_call(core, expr):
    from .core import _unwrap_expr_wrappers

    fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
    args = call_arguments(expr.child_by_field_name("arguments"))
    if core._is_zero_arg_to_string(fn, args):
        return fn.child_by_field_name("object"), False, True
    if len(args) == 1 and core._is_string_converter(fn):
        return args[0], True, True
    return None


def step_url_wrapper(core, expr, allow_href: bool):
    """Peel one ``.href`` / ``.pathname`` / ``.toString()`` / ``String(...)`` wrapper."""
    if not allow_href:
        return None
    if expr.type == "member_expression":
        prop = expr.child_by_field_name("property")
        if prop is not None and core._get_text(prop) in _URL_HREF_PROPS:
            return expr.child_by_field_name("object"), False, True
    elif expr.type == "subscript_expression":
        if core._static_subscript_string(expr.child_by_field_name("index")) in _URL_HREF_PROPS:
            return expr.child_by_field_name("object"), False, True
    elif expr.type == "call_expression":
        return _step_url_call(core, expr)
    return None


def find_origin_new_expr_id(core, node) -> int | None:
    """Iteratively unwrap URL-producing wrappers to locate a ``new URL(...)`` node."""
    from .core import _unwrap_expr_wrappers

    current = node
    allow_href = True
    for _ in range(_MAX_URL_EXPR_STEPS):
        expr = _unwrap_expr_wrappers(current)
        if expr is None:
            return None
        if expr.type == "new_expression":
            return expr.id if core._new_url_import_source(expr) else None
        step = step_url_wrapper(core, expr, allow_href)
        if step is None:
            return None
        current, allow_href, _becomes = step
    return None


def destructured_url_props(core, pattern) -> dict[int, str]:
    """Map identifier node IDs in ``{ href, href: link }`` to property names."""
    if pattern is None or pattern.type != "object_pattern":
        return {}
    found: dict[int, str] = {}
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            name = core._get_text(child)
            if name in _URL_HREF_PROPS:
                found[child.id] = name
        elif child.type == "pair_pattern":
            key_node = child.child_by_field_name("key")
            key = _object_pattern_key(core, key_node)
            val = child.child_by_field_name("value")
            if key in _URL_HREF_PROPS and val is not None and val.type == "identifier":
                found[val.id] = key
    return found


def _object_pattern_key(core, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        return core._get_text(key_node)
    return core._static_string_literal(key_node) if key_node.type == "string" else None


def mutable_url_prop_name(core, target) -> tuple[bool, str | None]:
    if target.type == "member_expression":
        prop = target.child_by_field_name("property")
        name = core._get_text(prop) if prop is not None else ""
        return (name in _URL_MUTABLE_PROPS), (name if name in _URL_MUTABLE_PROPS else None)
    key = core._static_subscript_string(target.child_by_field_name("index"))
    if key is None:
        return True, None
    return (key in _URL_MUTABLE_PROPS), (key if key in _URL_MUTABLE_PROPS else None)


def is_object_mutator_fn(core, fn) -> bool:
    from .core import _unwrap_expr_wrappers

    if fn is None or fn.type != "member_expression":
        return False
    owner = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
    prop = fn.child_by_field_name("property")
    return (
        owner is not None
        and prop is not None
        and owner.type == "identifier"
        and (core._get_text(owner), core._get_text(prop)) in _OBJECT_MUTATOR_PAIRS
    )


def is_conditional_mutation(mut_node, binding_scope_node_id: int | None) -> bool:
    """Whether ``mut_node`` executes conditionally relative to its binding scope."""
    curr = mut_node.parent
    while curr is not None:
        if binding_scope_node_id is not None and curr.id == binding_scope_node_id:
            return False
        if curr.type in _CONDITIONAL_NODES:
            return True
        curr = curr.parent
    return False


def _dedup_cap(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))[:_MAX_STR_CANDIDATES]


@dataclass
class _TimelineEnv:
    core: object
    base_dir: str
    target_root: object
    ctx: object
    snap_cache: dict[int, list[str]] = field(default_factory=dict)


class _StringExprEvaluator:
    def __init__(self, env: _TimelineEnv, cur_path: str | None, eval_byte: int = 0) -> None:
        self.env = env
        self.core = env.core
        self.base_dir = env.base_dir
        self.cur_path = cur_path
        self.target_root = env.target_root
        self.ctx = env.ctx
        self.eval_byte = eval_byte

    def _is_target_url(self, node) -> bool:
        if node is None or node.type != "identifier":
            return False
        bound = self.ctx._resolve_binding(node)
        return bound is not None and bound.root_binding() is self.target_root

    def _url_obj_pathnames(self, obj) -> list[str]:
        if self._is_target_url(obj):
            return [self.cur_path] if self.cur_path is not None else []
        if obj.type == "new_expression":
            spec = self.core._new_url_import_source(obj)
            return [posixpath.normpath(posixpath.join(self.base_dir, spec))] if spec else []
        resolved = self.ctx.eval_expr_all(obj, allow_href=False, snapshot=True)
        return _dedup_cap(
            [posixpath.normpath(posixpath.join(self.base_dir, spec)) for _, spec in resolved]
        )

    def _eval_member(self, expr, _depth: int) -> list[str]:
        from .core import _unwrap_expr_wrappers

        obj = _unwrap_expr_wrappers(expr.child_by_field_name("object"))
        prop = expr.child_by_field_name("property")
        prop_name = self.core._get_text(prop) if prop is not None else ""
        if obj is None or prop_name not in _URL_HREF_PROPS:
            return []
        paths = self._url_obj_pathnames(obj)
        return paths if prop_name == "pathname" else [f"file://{p}" for p in paths]

    def _eval_method_call(self, fn, args: list, depth: int) -> list[str]:
        prop = fn.child_by_field_name("property")
        bases = self.eval_all(fn.child_by_field_name("object"), depth + 1) if prop is not None else []
        if not bases:
            return []
        method = self.core._get_text(prop)
        out: list[str] = []
        for base in bases:
            val = None
            if method in {"replace", "replaceAll"} and len(args) == 2:
                val = _apply_replace_method(
                    self.core, base, method, args, lambda a: self._eval_one(a, depth + 1)
                )
            elif method in {"slice", "substring"} and 1 <= len(args) <= 2:
                val = _apply_slice_method(self.core, base, method, args)
            if val is not None:
                out.append(val)
        return _dedup_cap(out)

    def _eval_call(self, expr, depth: int) -> list[str]:
        from .core import _unwrap_expr_wrappers

        fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
        args = call_arguments(expr.child_by_field_name("arguments"))
        if fn is None:
            return []
        if self.core._is_zero_arg_to_string(fn, args):
            obj = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
            if self._is_target_url(obj):
                return [f"file://{self.cur_path}"] if self.cur_path is not None else []
            return []
        if len(args) == 1 and self.core._is_string_converter(fn):
            arg = _unwrap_expr_wrappers(args[0])
            if self._is_target_url(arg):
                return [f"file://{self.cur_path}"] if self.cur_path is not None else []
            return self.eval_all(arg, depth + 1)
        if fn.type == "member_expression":
            return self._eval_method_call(fn, args, depth)
        return []

    def _eval_binary(self, expr, depth: int) -> list[str]:
        op = expr.child_by_field_name("operator")
        if op is None or self.core._get_text(op) != "+":
            return []
        lefts = self.eval_all(expr.child_by_field_name("left"), depth + 1)
        rights = self.eval_all(expr.child_by_field_name("right"), depth + 1)
        return _dedup_cap([l + r for l in lefts for r in rights])

    def _is_same_order_snapshot(self, bound) -> bool:
        from .url_scope_timing import _hoist_fn_scope

        return (
            not bound.in_loop
            and _hoist_fn_scope(bound.scope) is _hoist_fn_scope(self.target_root.scope)
            and bound.decl_byte > 0
        )

    def _eval_ident(self, expr, depth: int) -> list[str]:
        bound = self.ctx._resolve_binding(expr)
        if bound is not None and not bound.reassigned and bound.kind in {"expr", "destructured_prop"}:
            if bound.root_binding() is self.target_root:
                return []
            if (cached := self.env.snap_cache.get(id(bound))) is not None:
                return list(cached)
            if self._is_same_order_snapshot(bound):
                return []
            if bound.kind == "expr":
                return _StringExprEvaluator(self.env, None, bound.decl_byte).eval_all(
                    bound.value_node, depth + 1
                )
            return []
        val = self.core._resolve_static_string_const(expr)
        return [val] if val is not None else []

    def _eval_template(self, expr, depth: int) -> list[str]:
        accum = [""]
        pos = expr.start_byte + 1
        for child in expr.named_children:
            if child.type != "template_substitution":
                continue
            chunk = self.core.source[pos : child.start_byte].decode("utf-8", "replace")
            vals = self.eval_all(next(iter(child.named_children), None), depth + 1)
            if not vals:
                return []
            accum = _dedup_cap([prefix + chunk + v for prefix in accum for v in vals])
            pos = child.end_byte
        tail = self.core.source[pos : expr.end_byte - 1].decode("utf-8", "replace")
        return [prefix + tail for prefix in accum]

    def _eval_one(self, node, depth: int) -> str | None:
        vals = self.eval_all(node, depth)
        return vals[0] if len(vals) == 1 else None

    def eval_all(self, node, depth: int = 0) -> list[str]:
        from .core import _unwrap_expr_wrappers

        if node is None or depth > _MAX_STR_EVAL_DEPTH:
            return []
        expr = _unwrap_expr_wrappers(node)
        if expr is None:
            return []
        if (lit := self.core._static_string_literal(expr)) is not None:
            return [lit]
        handler = {
            "template_string": self._eval_template,
            "binary_expression": self._eval_binary,
            "member_expression": self._eval_member,
            "call_expression": self._eval_call,
            "identifier": self._eval_ident,
        }.get(expr.type)
        return handler(expr, depth) if handler is not None else []


def _is_evaluable_mutation(mut: UrlMutation) -> bool:
    return (
        mut.ordered
        and mut.op != "opaque"
        and mut.prop in _URL_HREF_PROPS
        and mut.rhs_node is not None
    )


def _is_same_fn_snapshot(bound, target_root, root_fn) -> bool:
    from .url_scope_timing import _hoist_fn_scope

    return (
        not bound.reassigned
        and bound.kind in {"expr", "destructured_prop"}
        and bound.root_binding() is not target_root
        and not bound.in_loop
        and bound.decl_byte > 0
        and _hoist_fn_scope(bound.scope) is root_fn
    )


def _enqueue_snapshot_ident(ctx, node, target_root, root_fn, state: tuple) -> None:
    seen_ids, needed, stack = state
    bound = ctx._resolve_binding(node)
    if bound is None or id(bound) in seen_ids:
        return
    if not _is_same_fn_snapshot(bound, target_root, root_fn):
        return
    seen_ids.add(id(bound))
    needed.append(bound)
    if bound.kind == "expr" and bound.value_node is not None:
        stack.append(bound.value_node)


def _collect_needed_snapshots(ctx, mutations: list[UrlMutation], target_root) -> list:
    from .url_scope_timing import _hoist_fn_scope

    root_fn = _hoist_fn_scope(target_root.scope)
    stack = [mut.rhs_node for mut in mutations if _is_evaluable_mutation(mut)]
    seen_ids: set[int] = set()
    needed: list = []
    state = (seen_ids, needed, stack)
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if node.type == "identifier":
            _enqueue_snapshot_ident(ctx, node, target_root, root_fn, state)
            continue
        stack.extend(node.named_children)
    return needed


def _eval_destructured_snapshot(env: _TimelineEnv, paths: list[str], bound) -> None:
    from .core import _unwrap_expr_wrappers

    val = _unwrap_expr_wrappers(bound.value_node)
    src_bound = env.ctx._resolve_binding(val) if val is not None and val.type == "identifier" else None
    if src_bound is not None and src_bound.root_binding() is env.target_root:
        snap_paths = list(paths)
    else:
        resolved = env.ctx.eval_expr_all(bound.value_node, allow_href=False, snapshot=True)
        snap_paths = _dedup_cap(
            [posixpath.normpath(posixpath.join(env.base_dir, spec)) for _, spec in resolved]
        )
    vals = snap_paths if bound.prop_name == "pathname" else [f"file://{p}" for p in snap_paths]
    env.snap_cache[id(bound)] = _dedup_cap(vals)


def _eval_snapshot_event(env: _TimelineEnv, paths: list[str], bound) -> None:
    if bound.kind == "destructured_prop":
        _eval_destructured_snapshot(env, paths, bound)
        return
    states: list[str | None] = list(paths) if paths else [None]
    out = [
        val
        for sp in states
        for val in _StringExprEvaluator(env, sp, bound.decl_byte).eval_all(bound.value_node)
    ]
    env.snap_cache[id(bound)] = _dedup_cap(out)


class _UrlTimelineRunner:
    """Iterative topological URL timeline builder and mutation stepper."""

    @staticmethod
    def _eval_rhs_paths(
        env: _TimelineEnv, cur_states: list[str | None], mut: UrlMutation
    ) -> list[str]:
        next_paths: list[str] = []
        for cur_path in cur_states:
            evaluator = _StringExprEvaluator(env, cur_path, mut.byte_pos)
            for rhs_val in evaluator.eval_all(mut.rhs_node):
                updated = _normalize_mutated_path(mut.prop, mut.op, cur_path, rhs_val)
                if updated is not None:
                    next_paths.append(updated)
        return next_paths

    @staticmethod
    def _blocked_result(
        paths: list[str], mut: UrlMutation, origin_corrupted: bool
    ) -> tuple[list[str], bool] | None:
        kept = list(paths) if mut.conditional else []
        if not _is_evaluable_mutation(mut):
            corrupted = origin_corrupted or (not mut.conditional and mut.prop != "pathname")
            return kept, corrupted
        if origin_corrupted and not (mut.prop == "href" and mut.op == "="):
            return kept, True
        return None

    @staticmethod
    def _next_corrupted(mut: UrlMutation, origin_corrupted: bool, has_next: bool) -> bool:
        if mut.conditional:
            return origin_corrupted
        if not has_next and mut.prop == "href":
            return True
        return origin_corrupted and not has_next

    @classmethod
    def _step_mutation(
        cls,
        env: _TimelineEnv,
        paths: list[str],
        mut: UrlMutation,
        origin_corrupted: bool,
    ) -> tuple[list[str], bool]:
        if (blocked := cls._blocked_result(paths, mut, origin_corrupted)) is not None:
            return blocked
        cur_states: list[str | None] = list(paths) if paths else ([None] if mut.op == "=" else [])
        next_paths = cls._eval_rhs_paths(env, cur_states, mut)
        combined = [*paths, *next_paths] if mut.conditional else next_paths
        return _dedup_cap(combined), cls._next_corrupted(mut, origin_corrupted, bool(next_paths))

    @classmethod
    def _sweep(
        cls, env: _TimelineEnv, initial_spec: str, mutations: list[UrlMutation]
    ) -> tuple[list[int], list[tuple[str, ...]]]:
        initial_pathname = posixpath.normpath(posixpath.join(env.base_dir, initial_spec))
        needed_snaps = _collect_needed_snapshots(env.ctx, mutations, env.target_root)
        events: list[tuple[int, int, object]] = [(snap.decl_byte, 0, snap) for snap in needed_snaps]
        events.extend((mut.byte_pos, 1, mut) for mut in mutations)
        events.sort(key=lambda item: (item[0], item[1]))
        paths: list[str] = [initial_pathname]
        origin_corrupted = False
        mut_bytes: list[int] = []
        states: list[tuple[str, ...]] = [(initial_pathname,)]
        for byte_pos, kind, payload in events:
            if kind == 0:
                _eval_snapshot_event(env, paths, payload)
                continue
            paths, origin_corrupted = cls._step_mutation(env, paths, payload, origin_corrupted)
            mut_bytes.append(byte_pos)
            states.append(tuple(paths))
            if not paths and not payload.ordered:
                break
        return mut_bytes, states

    @staticmethod
    def _expand_frame(
        ctx, frame: tuple[object, str, list[UrlMutation]], work: list, pushed: list
    ) -> None:
        cur_root, cur_spec, cur_muts = frame
        key = (id(cur_root), cur_spec)
        if key in ctx._timeline_cache or key in ctx._timeline_in_progress:
            return
        ctx._timeline_in_progress.add(key)
        pushed.append(key)
        work.append((cur_root, cur_spec, cur_muts, True))
        roots = [mut.rhs_node for mut in cur_muts if _is_evaluable_mutation(mut)]
        for dep_root, dep_spec in TimelineDepCollector(ctx, cur_root).collect(roots):
            dep_key = (id(dep_root), dep_spec)
            if dep_key not in ctx._timeline_cache and dep_key not in ctx._timeline_in_progress:
                work.append((dep_root, dep_spec, dep_root.mutations, False))

    @classmethod
    def build(
        cls, ctx, target_root, initial_spec: str, mutations: list[UrlMutation], base_dir: str
    ) -> tuple[list[int], list[tuple[str, ...]]]:
        root_key = (id(target_root), initial_spec)
        if (cached := ctx._timeline_cache.get(root_key)) is not None:
            return cached
        if root_key in ctx._timeline_in_progress:
            return [], [()]
        work: list[tuple[object, str, list[UrlMutation], bool]] = [
            (target_root, initial_spec, mutations, False)
        ]
        pushed: list[tuple[int, str]] = []
        try:
            while work:
                cur_root, cur_spec, cur_muts, ready = work.pop()
                if not ready:
                    cls._expand_frame(ctx, (cur_root, cur_spec, cur_muts), work, pushed)
                    continue
                key = (id(cur_root), cur_spec)
                if key not in ctx._timeline_cache:
                    env = _TimelineEnv(core=ctx._core, base_dir=base_dir, target_root=cur_root, ctx=ctx)
                    ctx._timeline_cache[key] = cls._sweep(env, cur_spec, cur_muts)
                ctx._timeline_in_progress.discard(key)
        finally:
            for key in pushed:
                ctx._timeline_in_progress.discard(key)
        return ctx._timeline_cache.get(root_key, ([], [()]))


def evaluate_mutated_url_specs(
    core,
    initial_spec: str,
    mutations: list[UrlMutation],
    target_root,
    read_byte: int,
    ctx,
) -> list[str]:
    """Fold straight-line URL mutations prior to ``read_byte`` into module specifiers."""
    base_dir = _file_base_dir(str(core.file_path))
    initial_pathname = posixpath.normpath(posixpath.join(base_dir, initial_spec))
    mut_bytes, states = _UrlTimelineRunner.build(ctx, target_root, initial_spec, mutations, base_dir)
    idx = bisect_left(mut_bytes, read_byte)
    return _paths_to_specs(list(states[idx]), base_dir, initial_pathname, initial_spec)


def evaluate_mutated_url_specs_range(
    core,
    initial_spec: str,
    mutations: list[UrlMutation],
    target_root,
    start_byte: int,
    ctx,
) -> list[str]:
    """Collect reachable URL specifiers across states from ``start_byte`` onward."""
    base_dir = _file_base_dir(str(core.file_path))
    initial_pathname = posixpath.normpath(posixpath.join(base_dir, initial_spec))
    mut_bytes, states = _UrlTimelineRunner.build(ctx, target_root, initial_spec, mutations, base_dir)
    idx = bisect_left(mut_bytes, start_byte)
    all_paths = [p for st in states[idx:] for p in st]
    return _paths_to_specs(_dedup_cap(all_paths), base_dir, initial_pathname, initial_spec)
