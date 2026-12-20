"""Deterministic URL pathname/href mutation evaluation and AST helpers."""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path

from skylos.core.js_ast import call_arguments

_MAX_URL_EXPR_STEPS = 2048
_MAX_STR_EVAL_DEPTH = 24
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


def _file_base_dir(file_path: str) -> str:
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


def _pathname_to_specifier(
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


class _StringExprEvaluator:
    def __init__(self, core, base_dir: str, cur_path: str, target_root, ctx) -> None:
        self.core = core
        self.base_dir = base_dir
        self.cur_path = cur_path
        self.target_root = target_root
        self.ctx = ctx

    def _is_target_url(self, node) -> bool:
        if node is None or node.type != "identifier":
            return False
        bound = self.ctx._resolve_binding(node)
        return bound is not None and bound.root_binding() is self.target_root

    def _url_obj_pathname(self, obj) -> str | None:
        if self._is_target_url(obj):
            return self.cur_path
        if obj.type == "new_expression":
            spec = self.core._new_url_import_source(obj)
            return posixpath.normpath(posixpath.join(self.base_dir, spec)) if spec else None
        resolved = self.ctx.eval_expr(obj, allow_href=False, snapshot=True)
        if resolved is None:
            return None
        return posixpath.normpath(posixpath.join(self.base_dir, resolved[1]))

    def _eval_member(self, expr, _depth: int) -> str | None:
        from .core import _unwrap_expr_wrappers

        obj = _unwrap_expr_wrappers(expr.child_by_field_name("object"))
        prop = expr.child_by_field_name("property")
        prop_name = self.core._get_text(prop) if prop is not None else ""
        if obj is None or prop_name not in _URL_HREF_PROPS:
            return None
        path = self._url_obj_pathname(obj)
        if path is None:
            return None
        return path if prop_name == "pathname" else f"file://{path}"

    def _eval_method_call(self, fn, args: list, depth: int) -> str | None:
        prop = fn.child_by_field_name("property")
        base = self.eval(fn.child_by_field_name("object"), depth + 1) if prop is not None else None
        if base is None:
            return None
        method = self.core._get_text(prop)
        if method in {"replace", "replaceAll"} and len(args) == 2:
            return _apply_replace_method(
                self.core, base, method, args, lambda a: self.eval(a, depth + 1)
            )
        if method in {"slice", "substring"} and 1 <= len(args) <= 2:
            return _apply_slice_method(self.core, base, method, args)
        return None

    def _eval_call(self, expr, depth: int) -> str | None:
        from .core import _unwrap_expr_wrappers

        fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
        args = call_arguments(expr.child_by_field_name("arguments"))
        if fn is None:
            return None
        if self.core._is_zero_arg_to_string(fn, args):
            obj = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
            return f"file://{self.cur_path}" if self._is_target_url(obj) else None
        if len(args) == 1 and self.core._is_string_converter(fn):
            arg = _unwrap_expr_wrappers(args[0])
            return f"file://{self.cur_path}" if self._is_target_url(arg) else self.eval(arg, depth + 1)
        if fn.type == "member_expression":
            return self._eval_method_call(fn, args, depth)
        return None

    def _eval_binary(self, expr, depth: int) -> str | None:
        op = expr.child_by_field_name("operator")
        if op is None or self.core._get_text(op) != "+":
            return None
        left = self.eval(expr.child_by_field_name("left"), depth + 1)
        right = self.eval(expr.child_by_field_name("right"), depth + 1)
        return (left + right) if (left is not None and right is not None) else None

    def _eval_ident(self, expr, depth: int) -> str | None:
        bound = self.ctx._resolve_binding(expr)
        if bound is not None and not bound.reassigned and bound.kind == "expr":
            return self.eval(bound.value_node, depth + 1)
        return self.core._resolve_static_string_const(expr)

    def _eval_template(self, expr, depth: int) -> str | None:
        parts: list[str] = []
        pos = expr.start_byte + 1
        for child in expr.named_children:
            if child.type != "template_substitution":
                continue
            parts.append(self.core.source[pos : child.start_byte].decode("utf-8", "replace"))
            val = self.eval(next(iter(child.named_children), None), depth + 1)
            if val is None:
                return None
            parts.append(val)
            pos = child.end_byte
        parts.append(self.core.source[pos : expr.end_byte - 1].decode("utf-8", "replace"))
        return "".join(parts)

    def eval(self, node, depth: int = 0) -> str | None:
        from .core import _unwrap_expr_wrappers

        if node is None or depth > _MAX_STR_EVAL_DEPTH:
            return None
        expr = _unwrap_expr_wrappers(node)
        if expr is None:
            return None
        if (lit := self.core._static_string_literal(expr)) is not None:
            return lit
        handler = {
            "template_string": self._eval_template,
            "binary_expression": self._eval_binary,
            "member_expression": self._eval_member,
            "call_expression": self._eval_call,
            "identifier": self._eval_ident,
        }.get(expr.type)
        return handler(expr, depth) if handler is not None else None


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


def _step_paths_with_mutation(
    core, base_dir: str, paths: list[str], mut: UrlMutation, target_root, ctx
) -> list[str]:
    if mut.op == "opaque" or mut.prop not in _URL_HREF_PROPS or mut.rhs_node is None:
        return list(paths) if mut.conditional else []
    next_paths: list[str] = []
    for cur_path in paths:
        rhs_val = _StringExprEvaluator(core, base_dir, cur_path, target_root, ctx).eval(mut.rhs_node)
        if rhs_val is None:
            continue
        updated = _normalize_mutated_path(mut.prop, mut.op, cur_path, rhs_val)
        if updated is not None and updated not in next_paths:
            next_paths.append(updated)
    if mut.conditional:
        return list(dict.fromkeys([*paths, *next_paths]))
    return next_paths


def evaluate_mutated_url_specs(
    core,
    initial_spec: str,
    mutations: list[UrlMutation],
    target_root,
    read_byte: int,
    ctx,
) -> list[str]:
    """Fold straight-line URL mutations prior to ``read_byte`` into module specifiers."""
    if any(m.byte_pos == 0 for m in mutations):
        return []
    prior = sorted((m for m in mutations if m.byte_pos < read_byte), key=lambda m: m.byte_pos)
    if not prior:
        return [initial_spec]
    base_dir = _file_base_dir(str(core.file_path))
    initial_pathname = posixpath.normpath(posixpath.join(base_dir, initial_spec))
    paths: list[str] = [initial_pathname]
    for mut in prior:
        paths = _step_paths_with_mutation(core, base_dir, paths, mut, target_root, ctx)
        if not paths:
            return []
    specs = [
        spec
        for path in paths
        if (spec := _pathname_to_specifier(path, base_dir, initial_pathname, initial_spec))
    ]
    return list(dict.fromkeys(specs))
