"""Item-kind and unexposed-type helpers for Rust effective visibility."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .project_model import Impl, Item, TYPE_KINDS, UNKNOWN, allows_dead_code

_BUILTIN_DERIVES = frozenset(
    {
        b"Clone",
        b"Copy",
        b"Debug",
        b"Default",
        b"Eq",
        b"Hash",
        b"Ord",
        b"PartialEq",
        b"PartialOrd",
    }
)
_DERIVE_RE = re.compile(rb"#\[\s*derive\s*\(([^()]*)\)\s*\]")
_VAR_ITEM_KINDS = frozenset({"const", "static"})
_KIND_BY_DEF_TYPE = {
    "function": frozenset({"fn"}),
    "class": TYPE_KINDS,
    "variable": _VAR_ITEM_KINDS,
}
_SAFE_NON_FN_ATTRS = frozenset(
    {
        "doc",
        "allow",
        "expect",
        "warn",
        "deny",
        "forbid",
        "must_use",
        "deprecated",
        "derive",
    }
)
_ITEM_AST_TYPES = frozenset(
    {
        "function_item",
        "struct_item",
        "enum_item",
        "union_item",
        "trait_item",
        "type_item",
        "const_item",
        "static_item",
    }
)
_METHOD_KIND = "method"
_PATH_TYPES = frozenset({"type_identifier", "scoped_type_identifier"})
_SCOPE_NODES = frozenset({"source_file", "mod_item", "declaration_list"})
_API_SKIP_NODES = frozenset(
    {"block", "attribute_item", "line_comment", "block_comment"}
)


@dataclass
class VisibilityCache:
    surfaces: dict = field(default_factory=dict)
    public_types: dict = field(default_factory=dict)
    file_nodes: dict = field(default_factory=dict)
    impls_by_item: dict | None = None


def _decorator_safe_for_type_or_var(raw: str) -> bool:
    inner = raw.strip().removeprefix("#[").removesuffix("]").strip()
    head = re.split(r"[\s(=]", inner, maxsplit=1)[0].rsplit("::", 1)[-1]
    if head not in _SAFE_NON_FN_ATTRS:
        return False
    if head != "derive":
        return True
    match = _DERIVE_RE.fullmatch(raw.strip().encode("utf-8", "replace"))
    if not match:
        return False
    active = {part.strip() for part in match.group(1).split(b",") if part.strip()}
    return bool(active) and active <= _BUILTIN_DERIVES


def _fn_or_method_candidate(definition) -> bool:
    if definition.decorators or definition.simple_name.startswith("test_"):
        return False
    return definition.type == _METHOD_KIND or definition.simple_name != "main"


def is_visibility_candidate(definition) -> bool:
    if not definition.is_exported or not str(definition.filename).endswith(".rs"):
        return False
    if definition.type in {"function", _METHOD_KIND}:
        return _fn_or_method_candidate(definition)
    if definition.type in {"class", "variable"}:
        return all(
            _decorator_safe_for_type_or_var(d) for d in (definition.decorators or ())
        )
    return False


def _matching_top_items(items, allowed_kinds: frozenset[str]) -> bool:
    return bool(items) and all(
        item.kind in allowed_kinds
        and item.public
        and item.owner is None
        and item.module.crate.package is not None
        and not allows_dead_code(item.lints)
        for item in items
    )


def _index_file_nodes(root):
    items: dict[tuple[int, str], object] = {}
    impls: dict[int, object] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _ITEM_AST_TYPES:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = name_node.text.decode("utf-8", "replace")
                key = name_node.start_point[0] + 1, name
                items[key] = None if key in items else node
        elif node.type == "impl_item":
            impls[node.start_byte] = node
        if node.type in _SCOPE_NODES:
            stack.extend(node.named_children)
    return items, impls


def _file_nodes(project, path, cache):
    if path not in cache.file_nodes:
        root = project.source_tree(path)
        cache.file_nodes[path] = (
            _index_file_nodes(root) if root is not None else ({}, {})
        )
    return cache.file_nodes[path]


def _may_be_local(module, first: str) -> bool:
    return (
        first in {"crate", "self", "super"}
        or first in module.items
        or bool(module.globs)
    )


def _resolved_types(project, module, segments) -> set[Item] | None:
    targets = project.resolve(module, segments)
    if UNKNOWN in targets and _may_be_local(module, segments[0]):
        return None
    return {
        target[1]
        for target in targets
        if target[0] == "item"
        and target[1].kind in TYPE_KINDS
        and target[1].module.crate is module.crate
    }


def _type_references(project, module, nodes) -> set[Item] | None:
    source = project.source_bytes(module.file)
    pending = list(nodes)
    referenced: set[Item] = set()
    while pending:
        node = pending.pop()
        if node.type in _API_SKIP_NODES:
            continue
        if node.type == "macro_invocation":
            return None
        segments = project._segments(source, node) if node.type in _PATH_TYPES else ()
        children = node.named_children
        if segments:
            resolved = _resolved_types(project, module, segments)
            if resolved is None:
                return None
            referenced.update(resolved)
            name = node.child_by_field_name("name")
            if name is not None:
                children = [child for child in children if child != name]
        pending.extend(children)
    return referenced


def _public_impl_member(node, trait):
    if node.type in {"type_item", "associated_type"}:
        return True
    if node.type != "function_item":
        return False
    return trait is not None or any(
        child.type == "visibility_modifier" and child.text == b"pub"
        for child in node.children
    )


def _impl_dependencies(project, impl, cache):
    _, impl_nodes = _file_nodes(project, impl.module.file, cache)
    node = impl_nodes.get(impl.start_byte)
    if node is None:
        return None
    body = node.child_by_field_name("body")
    syntax = [child for child in node.named_children if child != body]
    if body is not None:
        syntax.extend(
            child
            for child in body.named_children
            if _public_impl_member(child, impl.trait)
        )
    return _type_references(project, impl.module, syntax)


def _impls_by_public_item(project):
    indexed = defaultdict(list)
    for impl in project.impls:
        if impl.target is not None:
            indexed[impl.target].append(impl)
        for trait in _impl_traits(project, impl):
            indexed[trait].append(impl)
    return indexed


def _impl_traits(project, impl):
    if impl.trait:
        for resolved in project.resolve(impl.module, impl.trait):
            if resolved[0] == "item" and resolved[1].kind == "trait":
                yield resolved[1]


def _public_impl_dependencies(project, item, seen, cache):
    items = set()
    for impl in cache.impls_by_item.get(item, ()):
        if impl in seen or impl.module.crate is not item.module.crate:
            continue
        seen.add(impl)
        dependencies = _impl_dependencies(project, impl, cache)
        if dependencies is None:
            return None
        items.update(dependencies)
    return items


def _exposed_types(project, surface, cache):
    if cache.impls_by_item is None:
        cache.impls_by_item = _impls_by_public_item(project)
    pending = list(surface)
    exposed = set(surface)
    seen_impls = set()
    while pending:
        item = pending.pop()
        item_nodes, _ = _file_nodes(project, item.file, cache)
        node = item_nodes.get((item.line, item.name))
        if node is None:
            return None
        references = _type_references(project, item.module, [node])
        impl_references = _public_impl_dependencies(project, item, seen_impls, cache)
        if references is None or impl_references is None:
            return None
        new = (references | impl_references) - exposed
        exposed.update(new)
        pending.extend(new)
    return exposed


def _type_is_unexposed(item, project, cache, surface_fn):
    crate = item.module.crate
    if crate not in cache.surfaces:
        cache.surfaces[crate] = surface_fn(project, crate)
    surface = cache.surfaces[crate]
    if surface is None or item in surface:
        return False
    if crate not in cache.public_types:
        cache.public_types[crate] = _exposed_types(project, surface, cache)
    exposed = cache.public_types[crate]
    return exposed is not None and item not in exposed


def _is_inherent_public_method(item) -> bool:
    return (
        item.kind == _METHOD_KIND
        and item.public
        and isinstance(item.owner, Impl)
        and item.owner.trait is None
        and item.module.crate.package is not None
        and not allows_dead_code(item.lints)
    )


def _resolve_inherent_owner(item, project):
    if not _is_inherent_public_method(item):
        return None
    resolved = project.resolve(item.owner.module, item.owner.self_type)
    if len(resolved) != 1 or resolved[0][0] != "item":
        return None
    owner_item = resolved[0][1]
    if owner_item.module.crate is not item.module.crate or allows_dead_code(
        owner_item.lints
    ):
        return None
    return owner_item


def _method_owner_is_unexposed(item, project, cache, surface_fn) -> bool:
    owner_item = _resolve_inherent_owner(item, project)
    return owner_item is not None and (
        item.module.crate.kind == "bin"
        or _type_is_unexposed(owner_item, project, cache, surface_fn)
    )


def should_narrow_definition(
    definition, items, project, cache, *, reachable_fn, surface_fn
) -> bool:
    if definition.type == _METHOD_KIND:
        return bool(items) and all(
            _method_owner_is_unexposed(it, project, cache, surface_fn) for it in items
        )
    allowed = _KIND_BY_DEF_TYPE.get(definition.type)
    if allowed is None or not _matching_top_items(items, allowed):
        return False
    if reachable_fn(items, project, cache.surfaces):
        return False
    return definition.type != "class" or all(
        it.module.crate.kind == "bin"
        or _type_is_unexposed(it, project, cache, surface_fn)
        for it in items
    )
