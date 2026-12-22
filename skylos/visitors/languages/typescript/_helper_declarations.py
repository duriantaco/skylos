"""The function, class or object behind a name that a project file exports."""

from __future__ import annotations

from dataclasses import dataclass

from ._helper_targets import export_alias, runtime_export
from .commonjs_exports import WHOLE
from .js_module_names import unwrap
from .local_helpers import (
    created_class,
    non_nullish_returns,
    resolve_factory_method,
    resolve_local_call_method,
    resolve_object_method_binding,
    unwrap_await,
)
from .member_lookup import (
    CALLED_TYPES,
    CLASS_TYPES,
    find_class_method,
    node_text,
)

_DEFAULT_EXPORT = "default"
_IDENT = "identifier"
_MAX_FACTORY_DEPTH = 4


@dataclass(frozen=True, slots=True)
class ProjectCallable:
    module: str
    exported: str
    method: str | None = None
    instance: bool = False
    factory: bool = False


def _var_decl_value(decl_node, source: bytes, export_name: str):
    for decl in decl_node.named_children:
        if decl.type != "variable_declarator":
            continue
        name = decl.child_by_field_name("name")
        if name is not None and node_text(source, name) == export_name:
            return decl.child_by_field_name("value")
    return None


def _unwrap_export_decl(child):
    if child.type != "export_statement":
        return child, False
    is_default = any(tok.type == _DEFAULT_EXPORT for tok in child.children)
    node = child.child_by_field_name("declaration") or child.child_by_field_name(
        "value"
    )
    return node, is_default


def _match_top_level_decl(child, source: bytes, name: str, *, local: bool = False):
    node, is_default = _unwrap_export_decl(child)
    if node is None:
        return None
    if is_default and not local:
        return node if name == _DEFAULT_EXPORT else None
    if node.type in {
        "function_declaration",
        "generator_function_declaration",
        *CLASS_TYPES,
    }:
        declared = node.child_by_field_name("name")
        return (
            node
            if declared is not None and node_text(source, declared) == name
            else None
        )
    if node.type in {"lexical_declaration", "variable_declaration"}:
        return _var_decl_value(node, source, name)
    return None


def exported_declaration(root, source: bytes, export_name: str):
    """Find a locally defined runtime export, including a local export alias."""
    local = None
    for child in root.named_children:
        if (
            not runtime_export(child, source)
            or child.child_by_field_name("source") is not None
        ):
            continue
        hit = _match_top_level_decl(child, source, export_name)
        if hit is not None and hit.type != _IDENT:
            return hit
        alias = export_alias(child, source, export_name) if hit is None else hit
        if alias is not None:
            local = node_text(source, alias)
    return _local_declaration(root, source, local) if local is not None else None


def _local_declaration(root, source: bytes, local: str):
    for child in root.named_children:
        hit = _match_top_level_decl(child, source, local, local=True)
        if hit is not None:
            return hit
    return None


def _commonjs_decl_node(ctx, target: ProjectCallable):
    """``(declaration, method)``: ``lib.read`` of a default import is the
    ``read`` of ``module.exports``."""
    if target.method is not None and target.exported in WHOLE:
        member = ctx.commonjs.find(target.method)
        if member is not None and member.node is not None:
            return member.node, None
    found = ctx.commonjs.find(target.exported)
    return (found.node if found is not None else None), target.method


def _imported_factory_call(names, call_node) -> tuple[str, str] | None:
    call = unwrap_await(call_node)
    if call is None or call.type != "call_expression":
        return None
    callee = unwrap(call.child_by_field_name("function"))
    if callee is None:
        return None
    if callee.type == _IDENT:
        return names.import_binding(callee)
    return names.invoked_member(callee)


def _single_returned_imported_factory(names, fn_node) -> tuple[str, str] | None:
    returns = non_nullish_returns(fn_node)
    if len(returns) != 1:
        return None
    return _imported_factory_call(names, returns[0])


def _resolve_imported_factory(ctx, imported: tuple[str, str], method: str, depth: int):
    if depth >= _MAX_FACTORY_DEPTH or not ctx.file_path:
        return None, None
    next_target = ProjectCallable(*imported, method, factory=True)
    return ctx.helper_sinks.resolve_target(ctx.file_path, next_target, depth + 1)


def _resolve_factory_decl(ctx, decl, method: str | None, depth: int):
    if method is None or decl.type not in CALLED_TYPES:
        return None, None
    local_hit = resolve_factory_method(ctx.module_names, decl, method)
    if local_hit is not None:
        return ctx, local_hit
    imported = _single_returned_imported_factory(ctx.module_names, decl)
    if imported is not None:
        return _resolve_imported_factory(ctx, imported, method, depth)
    return None, None


def _resolve_decl_member(ctx, decl, target: ProjectCallable, depth: int):
    source = ctx.source
    made = created_class(ctx.module_names, decl)
    if made is not None:
        return ctx, find_class_method(made, target.method, source, instance=True)
    if decl.type in CLASS_TYPES:
        return ctx, find_class_method(
            decl, target.method, source, instance=target.instance
        )
    if target.instance:
        return None, None
    if decl.type == "object":
        return ctx, resolve_object_method_binding(ctx.module_names, decl, target.method)
    unwrapped = unwrap_await(decl)
    if unwrapped is not None and unwrapped.type == "call_expression":
        local_hit = resolve_local_call_method(ctx.module_names, unwrapped, target.method)
        if local_hit is not None:
            return ctx, local_hit
        imported = _imported_factory_call(ctx.module_names, unwrapped)
        if imported is not None:
            return _resolve_imported_factory(ctx, imported, target.method, depth)
    return None, None


def resolve_callable_with_ctx(ctx, target: ProjectCallable, depth: int = 0):
    """Resolve ``target`` inside ``ctx``, following bounded factory hops."""
    if depth >= _MAX_FACTORY_DEPTH:
        return None, None
    source = ctx.source
    decl = unwrap(exported_declaration(ctx.root, source, target.exported))
    if decl is None:
        decl, method = _commonjs_decl_node(ctx, target)
        target = ProjectCallable(
            target.module, target.exported, method, target.instance, target.factory
        )
    if decl is None:
        return None, None
    if target.factory:
        return _resolve_factory_decl(ctx, decl, target.method, depth)
    if target.method is None:
        return (ctx, decl) if decl.type in CALLED_TYPES else (None, None)
    return _resolve_decl_member(ctx, decl, target, depth)


def resolve_callable(ctx, target: ProjectCallable):
    _target_ctx, fn = resolve_callable_with_ctx(ctx, target)
    return fn
