"""Receiver-origin marker classification for TS dynamic computed callables."""

from __future__ import annotations

from ._pattern_imports import node_text as _text
from .ts_computed_call_targets import (
    COMPUTED_CALL_MARKER,
    IMP_CALL_PREFIX,
    IMP_CLS_PREFIX,
    LOCAL_CLS_PREFIX,
)
from .ts_private_context import build_ts_file_class_context
from .ts_private_exports import encode_imp_obs
from .ts_private_graph import (
    _MAX_EXPR_STEPS,
    BindingKey,
    ClassRef,
    TsFileClassContext,
    _expand_compound_expr,
    _unwrap_expr,
)


def _encode_class_refs(refs: frozenset[ClassRef]) -> set[str] | None:
    out: set[str] = set()
    for ref in refs:
        if ref[0] == "local" and ref[3]:
            out.add(LOCAL_CLS_PREFIX + ref[3])
        elif ref[0] == "imp":
            out.add(encode_imp_obs(IMP_CLS_PREFIX, ref[1], ref[2]))
        else:
            return None
    return out if out else None


def _resolve_ident_call_markers(
    callee, scope, class_ctx: TsFileClassContext
) -> set[str] | None:
    name = _text(callee, class_ctx.source)
    key = class_ctx.resolve_name(scope, name) if name else None
    if key is None:
        return None
    if (imp := class_ctx.imported_bindings.get(key)) is not None:
        return {encode_imp_obs(IMP_CALL_PREFIX, imp[0], imp[1])}
    if key in class_ctx.unknown_returns:
        return None
    refs = class_ctx.binding_returns.get(key)
    return _encode_class_refs(refs) if refs else None


def _resolve_call_origin_markers(expr, class_ctx: TsFileClassContext) -> set[str] | None:
    scope = class_ctx.node_scopes.get(expr.id)
    callee = _unwrap_expr(expr.child_by_field_name("function"))
    if callee is None:
        return None
    if callee.type == "identifier":
        return _resolve_ident_call_markers(callee, scope, class_ctx)
    if callee.type == "member_expression":
        imp_ref = class_ctx._resolve_namespace_member(callee, scope)
        if imp_ref is not None and imp_ref[0] == "imp":
            return {encode_imp_obs(IMP_CALL_PREFIX, imp_ref[1], imp_ref[2])}
    return None


def _resolve_ident_receiver(
    core,
    expr,
    call_index,
    class_ctx: TsFileClassContext,
    pending: list,
    seen_keys: set[BindingKey],
) -> set[str] | None:
    scope = class_ctx.node_scopes.get(expr.id)
    key = class_ctx.resolve_name(scope, _text(expr, class_ctx.source))
    if key is not None and key not in class_ctx.unknown_bindings:
        if refs := class_ctx.binding_classes.get(key):
            return _encode_class_refs(refs)
    idx_key = call_index.resolve_ident(core, expr)
    init_expr = call_index.single_init.get(idx_key) if idx_key is not None else None
    if init_expr is not None and idx_key not in seen_keys:
        seen_keys.add(idx_key)
        pending.append(init_expr)
        return set()
    return None


def _resolve_receiver_leaf(
    core,
    expr,
    call_index,
    class_ctx: TsFileClassContext,
    pending: list,
    seen_keys: set[BindingKey],
) -> set[str] | None:
    if expr.type in {"null", "undefined"}:
        return set()
    if expr.type == "new_expression":
        refs, unk = class_ctx._resolve_new_expr(expr, class_ctx.node_scopes.get(expr.id))
        return None if unk else _encode_class_refs(refs)
    if expr.type == "call_expression":
        return _resolve_call_origin_markers(expr, class_ctx)
    if expr.type == "identifier":
        return _resolve_ident_receiver(core, expr, call_index, class_ctx, pending, seen_keys)
    return None


def _resolve_receiver_markers(
    core, receiver, call_index, class_ctx: TsFileClassContext
) -> set[str] | None:
    markers: set[str] = set()
    pending = [receiver]
    seen_keys: set[BindingKey] = set()
    steps = 0
    while pending:
        steps += 1
        expr = _unwrap_expr(pending.pop())
        if steps > _MAX_EXPR_STEPS or expr is None:
            return None
        children, expanded = _expand_compound_expr(expr, class_ctx.source)
        if expanded:
            pending.extend(children)
            continue
        part = _resolve_receiver_leaf(core, expr, call_index, class_ctx, pending, seen_keys)
        if part is None:
            return None
        markers.update(part)
    return markers if markers else None


def collect_computed_callable_markers(
    core, candidate_subscripts: list, non_object_scopes
) -> set[str]:
    """Return deduplicated dynamic computed-call markers for ``candidate_subscripts``."""
    from .ts_computed_calls import get_computed_callable_index

    if not candidate_subscripts:
        return set()
    call_index = get_computed_callable_index(core)
    callable_subs = [
        sub
        for sub in candidate_subscripts
        if call_index.is_callable_subscript(core, sub, non_object_scopes)
    ]
    if not callable_subs:
        return set()
    class_ctx = build_ts_file_class_context(core.root_node, core.source)
    markers: set[str] = set()
    for sub in callable_subs:
        resolved = _resolve_receiver_markers(
            core, sub.child_by_field_name("object"), call_index, class_ctx
        )
        if resolved is None:
            return {COMPUTED_CALL_MARKER}
        markers.update(resolved)
    return markers
