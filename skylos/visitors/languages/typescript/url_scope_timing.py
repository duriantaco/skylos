"""Loop and closure execution-order helpers for URL mutation analysis."""

from __future__ import annotations

import os
import posixpath
import re
from collections import defaultdict
from pathlib import Path

from .require_provenance_ast import enclosing_direct_call, is_ident_read

_SIMPLE_REGEX_FLAGS = frozenset({"g", "i", "m", "s", "u"})


def parse_int_literal(core, node) -> int | None:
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


def apply_replace_method(core, base: str, method: str, args: list, eval_str) -> str | None:
    repl = eval_str(args[1])
    if repl is None or "$" in repl:
        return None
    if args[0].type == "regex" and method == "replace":
        return _apply_regex_replace(core, base, args[0], repl)
    search = eval_str(args[0])
    if search is None:
        return None
    return base.replace(search, repl, 1) if method == "replace" else base.replace(search, repl)


def apply_slice_method(core, base: str, method: str, args: list) -> str | None:
    start = parse_int_literal(core, args[0])
    end = parse_int_literal(core, args[1]) if len(args) == 2 else None
    if start is None or (len(args) == 2 and end is None):
        return None
    if method == "slice":
        return base[start:end]
    s = max(0, start)
    e = len(base) if end is None else max(0, end)
    return base[min(s, e) : max(s, e)]


def file_base_dir(file_path: str) -> str:
    raw = str(file_path or "")
    if raw and os.path.exists(raw):
        return posixpath.dirname(Path(os.path.realpath(raw)).as_posix())
    norm = raw.replace("\\", "/")
    rooted = norm if norm.startswith("/") else "/__skylos__/" + norm.lstrip("/")
    return posixpath.dirname(posixpath.normpath(rooted))


def _rel_specifier(pathname: str, base_dir: str) -> str | None:
    try:
        common = posixpath.commonpath([pathname, base_dir])
    except ValueError:
        return None
    if not common or common == "/":
        return pathname if os.path.isfile(pathname) else None
    rel = posixpath.relpath(pathname, base_dir)
    return rel if rel.startswith("..") else f"./{rel}"


def pathname_to_specifier(
    pathname: str, base_dir: str, initial_pathname: str, initial_spec: str
) -> str | None:
    if not pathname.startswith("/"):
        return None
    if pathname == initial_pathname:
        return initial_spec
    if pathname.startswith(base_dir + "/"):
        rel = pathname[len(base_dir) + 1 :]
        return f"./{rel}" if rel else None
    return _rel_specifier(pathname, base_dir)


def normalize_mutated_path(
    prop: str, op: str, cur_path: str | None, rhs_val: str
) -> str | None:
    if op == "+=" and cur_path is None:
        return None
    if prop == "pathname":
        raw = (cur_path + rhs_val) if op == "+=" else rhs_val
    else:
        raw_href = (f"file://{cur_path}" + rhs_val) if op == "+=" else rhs_val
        if not raw_href.startswith("file://"):
            return None
        raw = raw_href[len("file://") :]
    cleaned = raw.split("?", 1)[0].split("#", 1)[0]
    return posixpath.normpath("/" + cleaned.lstrip("/")) if cleaned else "/"


def paths_to_specs(
    paths: list[str], base_dir: str, initial_pathname: str, initial_spec: str
) -> list[str]:
    specs = [
        spec
        for path in paths
        if (spec := pathname_to_specifier(path, base_dir, initial_pathname, initial_spec))
    ]
    return list(dict.fromkeys(specs))

_LOOP_NODES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
)
_FUNCTION_NODES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)


def _hoist_fn_scope(scope):
    owner = scope
    while owner is not None and owner.parent is not None and not owner.function:
        owner = owner.parent
    return owner


def is_descendant_fn_scope(inner_scope, outer_scope) -> bool:
    """Whether ``inner_scope`` lies inside a nested function below ``outer_scope``."""
    target = _hoist_fn_scope(outer_scope)
    curr = _hoist_fn_scope(inner_scope)
    if curr is None or target is None or curr is target:
        return False
    curr = curr.parent
    while curr is not None:
        if _hoist_fn_scope(curr) is target:
            return True
        curr = curr.parent
    return False


def outermost_loop_in_fn(node, fn_scope_node_id: int | None):
    """Return outermost loop ancestor of ``node`` within ``fn_scope_node_id``."""
    outermost = None
    curr = node.parent
    while curr is not None:
        if fn_scope_node_id is not None and curr.id == fn_scope_node_id:
            break
        if curr.type in _FUNCTION_NODES:
            break
        if curr.type in _LOOP_NODES:
            outermost = curr
        curr = curr.parent
    return outermost


def outermost_nested_fn(node, root_fn_node_id: int | None):
    """Return outermost function ancestor of ``node`` strictly inside ``root_fn_node_id``."""
    outermost = None
    curr = node.parent
    while curr is not None:
        if root_fn_node_id is not None and curr.id == root_fn_node_id:
            break
        if curr.type in _FUNCTION_NODES:
            outermost = curr
        curr = curr.parent
    return outermost


def _fn_decl_binding(ctx, fn_node):
    name_node = fn_node.child_by_field_name("name")
    if name_node is None or fn_node.parent is None:
        return None
    scope = ctx._scopes.get(fn_node.parent.id)
    return _resolve_in_scope(scope, ctx._core._get_text(name_node)) if scope is not None else None


def _fn_binding_for_node(ctx, fn_node):
    """Return the lexical ``_UrlBinding`` owning ``fn_node``, if single and local."""
    if fn_node.type == "function_declaration":
        return _fn_decl_binding(ctx, fn_node)
    parent = fn_node.parent
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    if parent is None or parent.type != "variable_declarator":
        return None
    pat = parent.child_by_field_name("name")
    return ctx._resolve_binding(pat) if (pat is not None and pat.type == "identifier") else None


def _resolve_in_scope(scope, name: str):
    curr = scope
    while curr is not None:
        candidates = curr.bindings.get(name)
        if candidates:
            return candidates[0] if len(candidates) == 1 else None
        curr = curr.parent
    return None


def _is_exported_binding(fn_node, binding) -> bool:
    parent = fn_node.parent
    if parent is not None and parent.type == "export_statement":
        return True
    if parent is not None and parent.type == "variable_declarator":
        decl = parent.parent
        if decl is not None and decl.parent is not None and decl.parent.type == "export_statement":
            return True
    return binding.reassigned


class UrlTimingIndex:
    """Pre-indexed identifier reads for loop/closure ordering of URL mutations."""

    def __init__(self, ctx, nodes: list) -> None:
        self._ctx = ctx
        self._reads: dict[int, list] = defaultdict(list)
        core = ctx._core
        for node in nodes:
            if core._in_dead_branch(node):
                continue
            if node.type in {"identifier", "shorthand_property_identifier"} and is_ident_read(node):
                bound = ctx._resolve_binding(node)
                if bound is not None:
                    self._reads[id(bound)].append(node)

    def _effective_byte_in_fn(self, node, fn_node_id: int | None) -> int:
        loop = outermost_loop_in_fn(node, fn_node_id)
        return loop.start_byte if loop is not None else node.start_byte

    def mutation_timing(self, binding, mut_node) -> tuple[int, bool]:
        """Return ``(effective_byte, is_ordered)`` for a mutation on ``binding``."""
        mut_scope = self._ctx._scopes.get(mut_node.id)
        if mut_scope is None:
            return 0, False
        root_fn = _hoist_fn_scope(binding.scope)
        mut_fn = _hoist_fn_scope(mut_scope)
        if mut_fn is root_fn:
            if mut_node.id not in self._ctx._in_loop:
                return mut_node.start_byte, True
            loop = outermost_loop_in_fn(mut_node, root_fn.node_id)
            return (loop.start_byte if loop is not None else 0), False
        if not is_descendant_fn_scope(mut_scope, binding.scope):
            return 0, False
        nested_fn = outermost_nested_fn(mut_node, root_fn.node_id)
        if nested_fn is None:
            return 0, False
        return self._helper_earliest_byte(nested_fn, root_fn), False

    def _helper_earliest_byte(self, fn_node, root_fn) -> int:
        fn_binding = _fn_binding_for_node(self._ctx, fn_node)
        if fn_binding is None:
            if fn_node.type == "function_declaration":
                return 0
            return self._effective_byte_in_fn(fn_node, root_fn.node_id)
        if _is_exported_binding(fn_node, fn_binding):
            return 0 if fn_node.type == "function_declaration" else self._effective_byte_in_fn(
                fn_node, root_fn.node_id
            )
        reads = self._reads.get(id(fn_binding), ())
        if not reads:
            return 1 << 60
        same_fn = all(
            _hoist_fn_scope(self._ctx._scopes.get(r.id)) is root_fn for r in reads
        )
        if same_fn:
            return min(self._effective_byte_in_fn(r, root_fn.node_id) for r in reads)
        if fn_node.type == "function_declaration":
            return 0
        return self._effective_byte_in_fn(fn_node, root_fn.node_id)

    def _is_direct_call_in_root(self, call, root_fn) -> bool:
        return (
            call is not None
            and call.id not in self._ctx._in_loop
            and _hoist_fn_scope(self._ctx._scopes.get(call.id)) is root_fn
        )

    def _direct_calls_in_root(self, fn_node, root_fn) -> list[int] | None:
        if (iife := enclosing_direct_call(fn_node)) is not None:
            return [iife.end_byte] if self._is_direct_call_in_root(iife, root_fn) else None
        fn_binding = _fn_binding_for_node(self._ctx, fn_node)
        if fn_binding is None or _is_exported_binding(fn_node, fn_binding):
            return None
        reads = self._reads.get(id(fn_binding), ())
        if not reads:
            return None
        calls = [enclosing_direct_call(r) for r in reads]
        if not all(self._is_direct_call_in_root(c, root_fn) for c in calls):
            return None
        return [c.end_byte for c in calls]

    def closure_read_timing(self, root, expr) -> tuple[str, object] | None:
        """Return ``('calls', [bytes])`` or ``('range', start_byte)`` for nested closure read."""
        read_scope = self._ctx._scopes.get(expr.id)
        if read_scope is None or not is_descendant_fn_scope(read_scope, root.scope):
            return None
        root_fn = _hoist_fn_scope(root.scope)
        nested_fn = outermost_nested_fn(expr, root_fn.node_id)
        if nested_fn is None:
            return None
        calls = self._direct_calls_in_root(nested_fn, root_fn)
        if calls:
            return ("calls", calls)
        if nested_fn.type == "function_declaration":
            return ("range", 0)
        return ("range", self._effective_byte_in_fn(nested_fn, root_fn.node_id))


class TimelineDepCollector:
    """Iterative dependency collector for cross-URL timeline evaluation."""

    def __init__(self, ctx, target_root) -> None:
        self._ctx = ctx
        self._target_root = target_root
        self._seen_bindings: set[int] = {id(target_root)}
        self._seen_keys: set[tuple[int, str]] = set()
        self.deps: list[tuple[object, str]] = []

    def _record_dep_root(self, dep_root) -> bool:
        if dep_root is self._target_root or dep_root.reassigned or not dep_root.mutations:
            return False
        for kind, spec in dep_root.resolved_all:
            if kind == "href":
                continue
            key = (id(dep_root), spec)
            if key not in self._seen_keys:
                self._seen_keys.add(key)
                self.deps.append((dep_root, spec))
        return True

    def _visit_ident(self, node, stack: list) -> None:
        bound = self._ctx._resolve_binding(node)
        if bound is None or bound.reassigned:
            return
        if self._record_dep_root(bound.root_binding()):
            return
        if id(bound) in self._seen_bindings or bound.value_node is None:
            return
        if bound.kind in {"expr", "destructured_prop"}:
            self._seen_bindings.add(id(bound))
            stack.append(bound.value_node)

    def collect(self, roots: list) -> list[tuple[object, str]]:
        stack = list(roots)
        while stack:
            node = stack.pop()
            if node is None:
                continue
            if node.type == "identifier":
                self._visit_ident(node, stack)
            else:
                stack.extend(node.named_children)
        return self.deps
