"""Deterministic URL pathname/href mutation evaluation and AST helpers."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from skylos.core.js_ast import call_arguments

from .url_scope_timing import file_base_dir as _file_base_dir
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
_SIMPLE_REGEX_FLAGS = frozenset({"g", "i", "m", "s", "u"})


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


def _parse_int_literal(core, node) -> int | None:
    from .core import _unwrap_expr_wrappers

    expr = _unwrap_expr_wrappers(node)
    if expr is None:
        return None
    sign = 1
    if expr.type == "unary_expression":
        op = expr.child_by_field_name("operator")
        op_text = core._get_text(op) if op is not None else ""
        if op_text not in {"+", "-"}:
            return None
        sign = -1 if op_text == "-" else 1
        expr = _unwrap_expr_wrappers(expr.child_by_field_name("argument"))
    if expr is None or expr.type != "number":
        return None
    try:
        return sign * int(core._get_text(expr), 10)
    except ValueError:
        return None


def _js_regex_flags(flags_text: str) -> tuple[int, int] | None:
    if any(ch not in _SIMPLE_REGEX_FLAGS for ch in flags_text):
        return None
    re_flags = (
        (re.IGNORECASE if "i" in flags_text else 0)
        | (re.MULTILINE if "m" in flags_text else 0)
        | (re.DOTALL if "s" in flags_text else 0)
    )
    return re_flags, (0 if "g" in flags_text else 1)


def _apply_regex_replace(core, base: str, regex_node, replacement: str) -> str | None:
    pattern_node = regex_node.child_by_field_name("pattern")
    if pattern_node is None or "$" in replacement:
        return None
    pattern = core._get_text(pattern_node)
    if any(tok in pattern for tok in ("\\p{", "\\P{", "\\u{")):
        return None
    flags_node = regex_node.child_by_field_name("flags")
    parsed_flags = _js_regex_flags(core._get_text(flags_node) if flags_node is not None else "")
    if parsed_flags is None:
        return None
    re_flags, count = parsed_flags
    try:
        return re.sub(pattern, lambda _m: replacement, base, count=count, flags=re_flags)
    except re.error:
        return None


def _apply_replace_method(core, base: str, method: str, args: list, eval_str) -> str | None:
    repl = eval_str(args[1])
    if repl is None or "$" in repl:
        return None
    if args[0].type == "regex" and method == "replace":
        return _apply_regex_replace(core, base, args[0], repl)
    search = eval_str(args[0])
    if search is None:
        return None
    return base.replace(search, repl, 1) if method == "replace" else base.replace(search, repl)


def _apply_slice_method(core, base: str, method: str, args: list) -> str | None:
    start = _parse_int_literal(core, args[0])
    end = _parse_int_literal(core, args[1]) if len(args) == 2 else None
    if start is None or (len(args) == 2 and end is None):
        return None
    if method == "slice":
        return base[start:end]
    s = max(0, start)
    e = len(base) if end is None else max(0, end)
    return base[min(s, e) : max(s, e)]


def _dedup_cap(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))[:_MAX_STR_CANDIDATES]


class _StringExprEvaluator:
    def __init__(
        self,
        core,
        base_dir: str,
        cur_path: str | None,
        target_root,
        ctx,
        *,
        initial_spec: str = "",
        eval_byte: int = 0,
    ) -> None:
        self.core = core
        self.base_dir = base_dir
        self.cur_path = cur_path
        self.target_root = target_root
        self.ctx = ctx
        self.initial_spec = initial_spec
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

    def _eval_with_state(self, state: str | None, value_node, eval_byte: int, depth: int) -> list[str]:
        sub = _StringExprEvaluator(
            self.core,
            self.base_dir,
            state,
            self.target_root,
            self.ctx,
            initial_spec=self.initial_spec,
            eval_byte=eval_byte,
        )
        return sub.eval_all(value_node, depth)

    def _eval_ordered_snapshot(self, bound, depth: int) -> list[str]:
        snap_paths = _evaluate_url_paths_before(
            self.core,
            self.initial_spec,
            self.target_root.mutations,
            self.target_root,
            bound.decl_byte,
            self.ctx,
            base_dir=self.base_dir,
            depth=depth + 1,
        )
        if bound.kind == "destructured_prop":
            if not self._is_target_url(bound.value_node):
                return []
            return snap_paths if bound.prop_name == "pathname" else [f"file://{p}" for p in snap_paths]
        states: list[str | None] = list(snap_paths) if snap_paths else [None]
        out = [
            val
            for sp in states
            for val in self._eval_with_state(sp, bound.value_node, bound.decl_byte, depth + 1)
        ]
        return _dedup_cap(out)

    def _eval_snapshot_binding(self, bound, depth: int) -> list[str]:
        from .url_scope_timing import _hoist_fn_scope

        same_order = (
            not bound.in_loop
            and _hoist_fn_scope(bound.scope) is _hoist_fn_scope(self.target_root.scope)
            and 0 < bound.decl_byte < self.eval_byte
        )
        if same_order:
            return self._eval_ordered_snapshot(bound, depth)
        if bound.kind != "expr":
            return []
        return self._eval_with_state(None, bound.value_node, bound.decl_byte, depth + 1)

    def _eval_ident(self, expr, depth: int) -> list[str]:
        bound = self.ctx._resolve_binding(expr)
        if bound is not None and not bound.reassigned and bound.kind in {"expr", "destructured_prop"}:
            if bound.root_binding() is self.target_root:
                return []
            return self._eval_snapshot_binding(bound, depth + 1)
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


def _normalize_mutated_path(prop: str, op: str, cur_path: str, rhs_val: str) -> str | None:
    if prop == "pathname":
        raw = (cur_path + rhs_val) if op == "+=" else rhs_val
    else:
        raw_href = (f"file://{cur_path}" + rhs_val) if op == "+=" else rhs_val
        if not raw_href.startswith("file://"):
            return None
        raw = raw_href[len("file://") :]
    cleaned = raw.split("?", 1)[0].split("#", 1)[0]
    return posixpath.normpath("/" + cleaned.lstrip("/")) if cleaned else "/"


def _is_evaluable_mutation(mut: UrlMutation) -> bool:
    return (
        mut.ordered
        and mut.op != "opaque"
        and mut.prop in _URL_HREF_PROPS
        and mut.rhs_node is not None
    )


def _step_paths_with_mutation(
    core,
    base_dir: str,
    paths: list[str],
    mut: UrlMutation,
    target_root,
    ctx,
    *,
    initial_spec: str,
    depth: int = 0,
) -> list[str]:
    if not _is_evaluable_mutation(mut):
        return list(paths) if mut.conditional else []
    next_paths: list[str] = []
    for cur_path in paths:
        evaluator = _StringExprEvaluator(
            core,
            base_dir,
            cur_path,
            target_root,
            ctx,
            initial_spec=initial_spec,
            eval_byte=mut.byte_pos,
        )
        for rhs_val in evaluator.eval_all(mut.rhs_node, depth):
            updated = _normalize_mutated_path(mut.prop, mut.op, cur_path, rhs_val)
            if updated is not None:
                next_paths.append(updated)
    combined = [*paths, *next_paths] if mut.conditional else next_paths
    return _dedup_cap(combined)


def _evaluate_url_paths_before(
    core,
    initial_spec: str,
    mutations: list[UrlMutation],
    target_root,
    read_byte: int,
    ctx,
    *,
    base_dir: str | None = None,
    depth: int = 0,
) -> list[str]:
    if depth > _MAX_STR_EVAL_DEPTH:
        return []
    bdir = base_dir if base_dir is not None else _file_base_dir(str(core.file_path))
    initial_pathname = posixpath.normpath(posixpath.join(bdir, initial_spec))
    prior = sorted((m for m in mutations if m.byte_pos < read_byte), key=lambda m: m.byte_pos)
    paths: list[str] = [initial_pathname]
    for mut in prior:
        paths = _step_paths_with_mutation(
            core, bdir, paths, mut, target_root, ctx, initial_spec=initial_spec, depth=depth
        )
        if not paths:
            return []
    return paths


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
    paths = _evaluate_url_paths_before(
        core, initial_spec, mutations, target_root, read_byte, ctx, base_dir=base_dir
    )
    return _paths_to_specs(paths, base_dir, initial_pathname, initial_spec)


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
    paths = _evaluate_url_paths_before(
        core, initial_spec, mutations, target_root, start_byte, ctx, base_dir=base_dir
    )
    all_paths: list[str] = list(paths)
    after = sorted((m for m in mutations if m.byte_pos >= start_byte), key=lambda m: m.byte_pos)
    for mut in after:
        if not paths:
            break
        paths = _step_paths_with_mutation(
            core, base_dir, paths, mut, target_root, ctx, initial_spec=initial_spec
        )
        all_paths.extend(paths)
    return _paths_to_specs(_dedup_cap(all_paths), base_dir, initial_pathname, initial_spec)
