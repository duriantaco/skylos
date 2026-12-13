"""The function, class or object behind a name that a project file exports."""

from __future__ import annotations

from dataclasses import dataclass

from ._helper_targets import export_alias, runtime_export
from .commonjs_exports import WHOLE
from .js_module_names import unwrap
from .local_helpers import created_class
from .member_lookup import (
    CALLED_TYPES,
    CLASS_TYPES,
    find_class_method,
    find_object_method,
    node_text,
)

_DEFAULT_EXPORT = "default"
_IDENT = "identifier"


@dataclass(frozen=True, slots=True)
class ProjectCallable:
    module: str
    exported: str
    method: str | None = None
    instance: bool = False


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


def resolve_callable(ctx, target: ProjectCallable):
    source = ctx.source
    decl = unwrap(exported_declaration(ctx.root, source, target.exported))
    if decl is None:
        decl, method = _commonjs_decl_node(ctx, target)
        target = ProjectCallable(target.module, target.exported, method, target.instance)
    if decl is None:
        return None
    made = None if target.method is None else created_class(ctx.module_names, decl)
    if made is not None:
        return find_class_method(made, target.method, source, instance=True)
    if target.method is None:
        return decl if decl.type in CALLED_TYPES else None
    if decl.type in CLASS_TYPES:
        return find_class_method(decl, target.method, source, instance=target.instance)
    if decl.type == "object" and not target.instance:
        return find_object_method(decl, target.method, source)
    return None


