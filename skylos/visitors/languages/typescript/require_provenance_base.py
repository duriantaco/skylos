"""Resolution-base path extraction and specifier rebasing for ``createRequire``."""

from __future__ import annotations

from collections import defaultdict
import posixpath

from skylos.core.js_ast import call_arguments

from .require_provenance_ast import (
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    ident_text,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)
from .require_provenance_url import (
    RawDir,
    abs_path_to_rel_dir,
    clean_url_path,
    dir_from_relative_target,
    file_url_or_abs_to_raw_dir,
    has_encoded_slash,
    raw_dir_to_rel_dir,
    rebase_relative_specifier,
    rel_str_to_raw,
    resolve_abs_url_raw_spec,
    resolve_whatwg_raw,
    url_spec_to_raw_dir,
)

__all__ = [
    "build_var_dependents",
    "direct_base_url_node_id",
    "extract_create_require_base_dir",
    "extract_create_require_base_dirs",
    "rebase_relative_specifier",
]

_MAX_BASE_DEPTH = 16


def _single(val: RawDir | None) -> tuple[RawDir, ...]:
    return (val,) if val is not None else ()


class _BaseDirExtractor:
    """Resolve ``createRequire(base)`` arguments to relative directory candidates."""

    def __init__(self, core, collector: RequireScopeCollector, helpers) -> None:
        self.core = core
        self.c = collector
        self.helpers = helpers

    def _is_dirname_expr(self, node) -> bool:
        expr = unwrap_expr(node)
        if expr is None:
            return False
        if expr.type == "identifier":
            return (
                self.core._get_text(expr) == "__dirname"
                and resolve_scope_name(self.c.node_scopes.get(expr.id), "__dirname") is None
            )
        if expr.type == "member_expression":
            obj = expr.child_by_field_name("object")
            prop = expr.child_by_field_name("property")
            return (
                obj is not None
                and prop is not None
                and obj.type == "meta_property"
                and self.core._get_text(obj) == "import.meta"
                and self.core._get_text(prop) == "dirname"
            )
        return False

    def _is_current_file_meta(self, expr) -> bool:
        obj = expr.child_by_field_name("object")
        prop = expr.child_by_field_name("property")
        return (
            obj is not None
            and prop is not None
            and obj.type == "meta_property"
            and self.core._get_text(obj) == "import.meta"
            and self.core._get_text(prop) in {"url", "filename"}
        )

    def _is_unshadowed_url_ctor(self, ctor) -> bool:
        if not self.core._is_url_constructor(ctor):
            return False
        if ctor.type == "identifier":
            return resolve_scope_name(self.c.node_scopes.get(ctor.id), "URL") is None
        return True

    def _extract_two_arg_url(
        self,
        args: list,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        raw = self.core._static_string_literal(unwrap_expr(args[0]))
        cleaned = clean_url_path(raw) if raw else ""
        if not cleaned or (decode_percent and has_encoded_slash(cleaned)):
            return ()
        handled, result = resolve_abs_url_raw_spec(cleaned, decode_percent=decode_percent)
        if handled:
            return _single(result if isinstance(result, tuple) else None)
        parents = self.extract(args[1], seen, depth + 1, decode_percent=decode_percent)
        rel_path = result if isinstance(result, str) else ""
        return tuple(
            dict.fromkeys(
                resolve_whatwg_raw(p, rel_path, is_abs=False, decode_percent=decode_percent)
                for p in parents
            )
        )

    def _extract_new_url(
        self,
        expr,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        ctor = unwrap_expr(expr.child_by_field_name("constructor"))
        if not self._is_unshadowed_url_ctor(ctor):
            return ()
        args = call_arguments(expr.child_by_field_name("arguments"))
        if len(args) == 1:
            return self.extract(args[0], seen, depth + 1, decode_percent=decode_percent)
        if len(args) == 2:
            return self._extract_two_arg_url(args, seen, depth, decode_percent=decode_percent)
        return ()

    def _resolve_abs_path_parts(self, parts: list[str]) -> str | None:
        last_abs = -1
        for idx, piece in enumerate(parts):
            if piece.startswith("/"):
                last_abs = idx
        if last_abs < 0:
            return None
        tail = parts[last_abs:]
        trailing = tail[-1].endswith("/")
        joined = posixpath.join(tail[0], *(p.lstrip("/") for p in tail[1:] if p))
        if trailing and not joined.endswith("/"):
            joined += "/"
        return abs_path_to_rel_dir(self.core, joined)

    def _static_path_parts(self, args: list) -> list[str] | None:
        parts: list[str] = []
        for arg in args:
            piece = self.core._static_string_literal(unwrap_expr(arg))
            if piece is None:
                return None
            parts.append(piece.replace("\\", "/"))
        return parts or None

    def _extract_path_join(self, args: list, *, is_resolve: bool = False) -> str | None:
        if len(args) < 2 or not self._is_dirname_expr(args[0]):
            return None
        parts = self._static_path_parts(args[1:])
        if parts is None:
            return None
        if is_resolve and (abs_rel := self._resolve_abs_path_parts(parts)) is not None:
            return abs_rel
        trailing = parts[-1].endswith("/")
        joined = posixpath.join(".", *(p.lstrip("/") for p in parts if p))
        if trailing and not joined.endswith("/"):
            joined += "/"
        return posixpath.normpath(posixpath.dirname(joined))

    def _extract_call(
        self,
        expr,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        fn = unwrap_expr(expr.child_by_field_name("function"))
        args = call_arguments(expr.child_by_field_name("arguments"))
        if fn is None:
            return ()
        if self.core._is_zero_arg_to_string(fn, args):
            return self.extract(
                fn.child_by_field_name("object"), seen, depth + 1, decode_percent=decode_percent
            )
        if self.helpers is None:
            return ()
        if len(args) == 1 and self.helpers.is_proven_url_passthrough(fn, expr):
            next_decode = decode_percent if self.core._is_string_converter(fn) else True
            return self.extract(args[0], seen, depth + 1, decode_percent=next_decode)
        if (path_fn := self.helpers.expr_path_fn_kind(fn)) is not None:
            return _single(
                rel_str_to_raw(self._extract_path_join(args, is_resolve=(path_fn == "resolve")))
            )
        return ()

    def _extract_binary(self, expr) -> str | None:
        op = expr.child_by_field_name("operator")
        if op is None or self.core._get_text(op) != "+":
            return None
        left = expr.child_by_field_name("left")
        right = self.core._static_string_literal(unwrap_expr(expr.child_by_field_name("right")))
        if right is None or not self._is_dirname_expr(left):
            return None
        cleaned = right.replace("\\", "/")
        if not cleaned.startswith("/"):
            return None
        rel = cleaned.lstrip("/")
        return "." if not rel else dir_from_relative_target(".", rel)

    def _extract_template(self, expr) -> str | None:
        subs = [c for c in expr.named_children if c.type == "template_substitution"]
        if len(subs) != 1:
            return None
        sub = subs[0]
        if self.core.source[expr.start_byte + 1 : sub.start_byte]:
            return None
        if not self._is_dirname_expr(next(iter(sub.named_children), None)):
            return None
        tail = (
            self.core.source[sub.end_byte : expr.end_byte - 1]
            .decode("utf-8", "replace")
            .replace("\\", "/")
        )
        if not tail.startswith("/"):
            return None
        rel = tail.lstrip("/")
        return "." if not rel else dir_from_relative_target(".", rel)

    def _unwrap_string_wrappers(self, node):
        curr = node
        for _ in range(_MAX_BASE_DEPTH):
            curr = unwrap_expr(curr)
            if curr is None or curr.type != "call_expression":
                return curr
            fn = unwrap_expr(curr.child_by_field_name("function"))
            args = call_arguments(curr.child_by_field_name("arguments"))
            if self.core._is_zero_arg_to_string(fn, args):
                curr = fn.child_by_field_name("object")
            elif len(args) == 1 and self.core._is_string_converter(fn):
                curr = args[0]
            else:
                return curr
        return None

    def _url_binding_is_pathname(self, url_ctx, binding) -> bool:
        seen: set[int] = set()
        curr = binding
        while curr is not None and len(seen) < _MAX_BASE_DEPTH:
            root = curr.root_binding()
            if id(root) in seen:
                return False
            seen.add(id(root))
            if root.kind == "destructured_prop":
                return root.prop_name == "pathname"
            expr = self._unwrap_string_wrappers(root.value_node) if root.kind == "expr" else None
            if expr is None:
                return False
            if expr.type in {"member_expression", "subscript_expression"}:
                return static_prop(self.core, expr) == "pathname"
            curr = url_ctx._resolve_binding(expr) if expr.type == "identifier" else None
        return False

    def _extract_url_binding(
        self, expr, *, decode_percent: bool = True
    ) -> tuple[bool, tuple[RawDir, ...]]:
        url_ctx = self.core._get_url_binding_context()
        bound = url_ctx._resolve_binding(expr)
        if bound is None:
            return False, ()
        root = bound.root_binding()
        if root.resolved_all:
            eff_decode = decode_percent and not self._url_binding_is_pathname(url_ctx, bound)
            resolved = url_ctx.eval_expr_all(expr, allow_href=True, snapshot=True)
            dirs = [
                d
                for _, spec in resolved
                if (d := url_spec_to_raw_dir(spec, decode_percent=eff_decode)) is not None
            ]
            return True, tuple(dict.fromkeys(dirs))
        if root.mutated:
            return True, ()
        return False, ()

    def _extract_ident(
        self,
        expr,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        handled, url_dirs = self._extract_url_binding(expr, decode_percent=decode_percent)
        if handled:
            return url_dirs
        name = ident_text(self.core, expr)
        key = resolve_scope_name(self.c.node_scopes.get(expr.id), name)
        if key is None:
            if name == "__filename":
                return ((False, ()),)
            return ((False, ("..",)),) if name == "__dirname" else ()
        if key in seen:
            return ()
        info = self.c.bindings.get(key)
        if info is None or info.reassigned or info.kind != "var" or info.init_expr is None:
            return ()
        return self.extract(info.init_expr, seen | {key}, depth + 1, decode_percent=decode_percent)

    def _extract_member(
        self,
        expr,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        if self._is_current_file_meta(expr):
            return ((False, ()),)
        if self._is_dirname_expr(expr):
            return ((False, ("..",)),)
        prop = static_prop(self.core, expr)
        if prop == "pathname":
            return self.extract(
                expr.child_by_field_name("object"), seen, depth + 1, decode_percent=False
            )
        if prop == "href":
            return self.extract(
                expr.child_by_field_name("object"), seen, depth + 1, decode_percent=decode_percent
            )
        return ()

    def extract(
        self,
        node,
        seen: frozenset[BindingKey],
        depth: int,
        *,
        decode_percent: bool = True,
    ) -> tuple[RawDir, ...]:
        if depth > _MAX_BASE_DEPTH:
            return ()
        expr = unwrap_expr(node)
        if expr is None:
            return ()
        if (lit := self.core._static_string_literal(expr)) is not None:
            return _single(
                file_url_or_abs_to_raw_dir(self.core, lit, decode_percent=decode_percent)
            )
        etype = expr.type
        if etype == "identifier":
            return self._extract_ident(expr, seen, depth, decode_percent=decode_percent)
        if etype in {"member_expression", "subscript_expression"}:
            return self._extract_member(expr, seen, depth, decode_percent=decode_percent)
        if etype == "new_expression":
            return self._extract_new_url(expr, seen, depth, decode_percent=decode_percent)
        if etype == "call_expression":
            return self._extract_call(expr, seen, depth, decode_percent=decode_percent)
        if etype == "binary_expression":
            return _single(rel_str_to_raw(self._extract_binary(expr)))
        if etype == "template_string":
            return _single(rel_str_to_raw(self._extract_template(expr)))
        return ()


def extract_create_require_base_dirs(
    core, base_arg, collector: RequireScopeCollector, helpers=None
) -> tuple[str, ...]:
    """Return candidate resolution directories relative to ``core.file_path``'s directory."""
    raw_dirs = _BaseDirExtractor(core, collector, helpers).extract(base_arg, frozenset(), 0)
    return tuple(
        dict.fromkeys(
            rel
            for raw_dir in raw_dirs
            if (rel := raw_dir_to_rel_dir(core, raw_dir)) is not None
        )
    )


def extract_create_require_base_dir(
    core, base_arg, collector: RequireScopeCollector, helpers=None
) -> str | None:
    """Return single resolution directory relative to ``core.file_path``'s directory, or ``None``."""
    dirs = extract_create_require_base_dirs(core, base_arg, collector, helpers)
    return dirs[0] if len(dirs) == 1 else None


def _unwrap_url_base_step(core, expr, helpers):
    if expr.type in {"member_expression", "subscript_expression"}:
        if static_prop(core, expr) in {"href", "pathname"}:
            return unwrap_expr(expr.child_by_field_name("object"))
        return None
    if expr.type != "call_expression":
        return None
    fn = unwrap_expr(expr.child_by_field_name("function"))
    args = call_arguments(expr.child_by_field_name("arguments"))
    if core._is_zero_arg_to_string(fn, args):
        return unwrap_expr(fn.child_by_field_name("object"))
    if len(args) == 1 and helpers is not None and helpers.is_proven_url_passthrough(fn, expr):
        return unwrap_expr(args[0])
    return None


def direct_base_url_node_id(core, base_arg, helpers=None) -> int | None:
    """Return the ``new URL(...)`` node ID if ``base_arg`` directly wraps one."""
    expr = unwrap_expr(base_arg)
    for _ in range(4):
        if expr is None:
            return None
        if expr.type == "new_expression" and core._is_url_constructor(
            expr.child_by_field_name("constructor")
        ):
            return expr.id
        expr = _unwrap_url_base_step(core, expr, helpers)
    return None


def _expr_dep_keys(core, collector: RequireScopeCollector, expr) -> set[BindingKey]:
    deps: set[BindingKey] = set()
    curr = unwrap_expr(expr)
    for _ in range(32):
        if curr is None:
            break
        if curr.type == "identifier":
            key = resolve_scope_name(collector.node_scopes.get(curr.id), core._get_text(curr))
            if key is not None:
                deps.add(key)
            break
        if curr.type == "call_expression":
            curr = unwrap_expr(curr.child_by_field_name("function"))
        elif curr.type in {"member_expression", "subscript_expression"}:
            curr = unwrap_expr(curr.child_by_field_name("object"))
        else:
            break
    return deps


def build_var_dependents(
    core,
    collector: RequireScopeCollector,
    var_items: list[tuple[BindingKey, BindingInfo]],
) -> dict[BindingKey, list[BindingKey]]:
    """Map each provenance dependency binding to the variables reading it."""
    dependents: dict[BindingKey, list[BindingKey]] = defaultdict(list)
    for key, info in var_items:
        deps: set[BindingKey] = set()
        if info.init_expr is not None:
            deps.update(_expr_dep_keys(core, collector, info.init_expr))
        if info.destructured_from is not None:
            deps.update(_expr_dep_keys(core, collector, info.destructured_from[0]))
        for dep in deps:
            if dep != key:
                dependents[dep].append(key)
    return dependents
