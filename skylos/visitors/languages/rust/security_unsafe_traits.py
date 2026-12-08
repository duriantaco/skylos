"""Generic Rust trait bounds and Send/Sync checks for SKY-D200."""

from __future__ import annotations

import re

from .security_web_patterns import FileCtx, make_finding, node_text, resolve_path

_COMMENTS = frozenset({"line_comment", "block_comment"})
_THREAD_TRAITS = frozenset({"Send", "Sync"})
_MARKER_TRAITS = _THREAD_TRAITS | {"Copy"}
_MARKER_TRAIT_PATHS = _MARKER_TRAITS | {
    f"{crate}::marker::{trait}" for crate in ("core", "std") for trait in _MARKER_TRAITS
}
_PHANTOM_DATA = frozenset({"std::marker::PhantomData", "core::marker::PhantomData"})
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_TYPE_PARAMS = "type_parameters"
_TYPE_ARGS = "type_arguments"
_TYPE_IDENT = "type_identifier"
_LOCAL_TYPES = frozenset({"struct_item", "enum_item", "type_item", "union_item"})


def _function_marker(node, source: bytes, imports: dict[str, str]) -> bool:
    if node.type != "generic_type":
        return False
    name = node.child_by_field_name("type")
    args = node.child_by_field_name(_TYPE_ARGS)
    return (
        name is not None
        and resolve_path(node_text(name, source), imports) in _PHANTOM_DATA
        and args is not None
        and [arg.type for arg in args.named_children if arg.type not in _COMMENTS]
        == ["function_type"]
    )


def _thread_independent_params(
    body, source: bytes, imports: dict[str, str]
) -> set[str]:
    markers: set[str] = set()
    other: set[str] = set()
    stack = [body]
    while stack:
        node = stack.pop()
        if _function_marker(node, source, imports):
            markers.update(_IDENT_RE.findall(node_text(node, source)))
        elif node.type == _TYPE_IDENT:
            other.add(node_text(node, source))
        else:
            stack.extend(node.named_children)
    return markers - other


def _struct_marker(node, source, imports):
    params = node.child_by_field_name(_TYPE_PARAMS)
    body = node.child_by_field_name("body")
    if params is None or body is None:
        return (), set()
    names = tuple(
        node_text(child.child_by_field_name("name") or child, source)
        for child in params.named_children
        if child.type not in _COMMENTS
    )
    return names, _thread_independent_params(body, source, imports)


def thread_independent_markers(root_node, source: bytes, imports: dict[str, str]):
    """Index unambiguous structs with function-pointer-only type markers."""
    result = {}
    for node in root_node.named_children:
        if node.type not in _LOCAL_TYPES:
            continue
        name_node = node.child_by_field_name("name")
        if name_node is None:
            continue
        name = node_text(name_node, source)
        result[name] = (
            _struct_marker(node, source, imports)
            if node.type == "struct_item" and name not in result
            else ((), set())
        )
    return result


def _direct_bounds(node, source: bytes, imports: dict[str, str]) -> set[str]:
    if node is None:
        return set()
    paths = (
        resolve_path(node_text(child, source), imports)
        for child in node.named_children
        if child.type in {_TYPE_IDENT, "scoped_type_identifier"}
    )
    return {path.rsplit("::", 1)[-1] for path in paths if path in _MARKER_TRAIT_PATHS}


def _parse_type_param(
    child, source: bytes, imports: dict[str, str]
) -> tuple[str, set[str]] | None:
    if child.type == _TYPE_IDENT:
        return node_text(child, source), set()
    if child.type not in {"type_parameter", "constrained_type_parameter"}:
        return None
    left = child.child_by_field_name("name") or child.child_by_field_name("left")
    if left is None or left.type != _TYPE_IDENT:
        return None
    bnode = child.child_by_field_name("bounds")
    return node_text(left, source), _direct_bounds(bnode, source, imports)


def generic_type_bounds(
    impl_node, source: bytes, imports: dict[str, str]
) -> dict[str, set[str]]:
    """Return {type_param_name: set_of_inline_bound_names} for `impl_node`."""
    params_node = impl_node.child_by_field_name(_TYPE_PARAMS) or next(
        (c for c in impl_node.named_children if c.type == _TYPE_PARAMS),
        None,
    )
    if params_node is None:
        return {}
    bounds: dict[str, set[str]] = {}
    for child in params_node.named_children:
        parsed = _parse_type_param(child, source, imports)
        if parsed is not None:
            bounds[parsed[0]] = parsed[1]
    for child in impl_node.named_children:
        if child.type == "where_clause":
            _apply_where_clause(child, source, bounds, imports)
    return bounds


def _apply_where_clause(
    clause_node, source: bytes, bounds: dict[str, set[str]], imports
) -> None:
    for pred in clause_node.named_children:
        if pred.type != "where_predicate":
            continue
        left = pred.child_by_field_name("left")
        bnode = pred.child_by_field_name("bounds")
        if left is None or bnode is None:
            continue
        pname = node_text(left, source).strip()
        if pname in bounds:
            bounds[pname].update(_direct_bounds(bnode, source, imports))


def _unsafe_thread_trait(
    impl_node, source: bytes, imports
) -> tuple[str, object] | None:
    if not any(c.type == "unsafe" for c in impl_node.children):
        return None
    trait_node = impl_node.child_by_field_name("trait")
    type_node = impl_node.child_by_field_name("type")
    if trait_node is None or type_node is None:
        return None
    trait_path = resolve_path(node_text(trait_node, source), imports)
    if trait_path not in _MARKER_TRAIT_PATHS:
        return None
    trait_name = trait_path.rsplit("::", 1)[-1]
    return (trait_name, type_node) if trait_name in _THREAD_TRAITS else None


def _independent_impl_args(
    impl_node, type_node, phantom_map, source: bytes
) -> set[str]:
    head = type_node.child_by_field_name("type")
    args = type_node.child_by_field_name(_TYPE_ARGS)
    if head is None or head.type != _TYPE_IDENT or args is None:
        return set()
    if impl_node.parent.type != "source_file":
        return set()
    params, independent = phantom_map.get(node_text(head, source), ([], set()))
    arguments = [arg for arg in args.named_children if arg.type not in _COMMENTS]
    if len(arguments) != len(params):
        return set()
    proven: set[str] = set()
    uncertain: set[str] = set()
    for param, arg in zip(params, arguments):
        targets = proven if param in independent else uncertain
        targets.update(_IDENT_RE.findall(node_text(arg, source)))
    return proven - uncertain


def unsafe_thread_impl_finding(
    impl_node, fctx: FileCtx, phantom_map, imports
) -> dict | None:
    header = _unsafe_thread_trait(impl_node, fctx.source, imports)
    if header is None:
        return None
    trait_name, type_node = header
    bounds = generic_type_bounds(impl_node, fctx.source, imports)
    if not bounds:
        return None
    target_text = node_text(type_node, fctx.source)
    target_head = target_text.split("<", 1)[0].rsplit("::", 1)[-1].strip()
    target_idents = set(_IDENT_RE.findall(target_text))
    phantom_params = _independent_impl_args(
        impl_node, type_node, phantom_map, fctx.source
    )
    unbounded = [
        p
        for p, bset in bounds.items()
        if p in target_idents and p not in phantom_params and trait_name not in bset
    ]
    if not unbounded:
        return None
    joined = ", ".join(sorted(unbounded))
    return make_finding(
        "SKY-D200",
        "HIGH",
        f"`unsafe impl {trait_name}` for '{target_head}' lacks a `{trait_name}` bound on generic parameter(s) `{joined}`; verify the cross-thread safety invariant.",
        fctx.file_path,
        impl_node,
    )
