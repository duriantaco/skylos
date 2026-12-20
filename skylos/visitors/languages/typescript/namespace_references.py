"""Bounded namespace-member reads for the TS/JS module graph.

Only statically identified member reads narrow a namespace import. Passing the
namespace elsewhere, reflection, mutation and unknown computed keys keep its
whole export surface. Names are resolved lexically before crediting members.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import node_text

from .namespace_binding_walk import (
    _BLOCKS,
    _FUNCTIONS,
    _MAX_PATH_DEPTH,
    _WRAPPERS,
    _Binding,
    _Scope,
    _bind_import_clause,
    _bind_variable_declarator,
    _build_scopes,
    _is_member_mutation,
    _is_module_namespace,
    _object_pattern_entries,
    _object_pattern_key,
    _pattern_names,
    _plain_string,
    _propagate_aliases,
    _resolve_member_chain_binding,
    _static_member_key,
    _unwrap,
)

_NON_ESCAPING_JSX = frozenset(
    {"jsx_opening_element", "jsx_self_closing_element", "jsx_closing_element"}
)
_ESCAPED_IDENT_TYPES = frozenset(
    {
        "identifier",
        "property_identifier",
        "type_identifier",
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
        "private_property_identifier",
        "statement_identifier",
    }
)
_CALLABLE_DECL_PARENTS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "class",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
    }
)
_GLOBAL_OWNERS = frozenset({"window", "globalThis", "self", "global"})
_MAX_NODES = 50_000


@dataclass
class _ReadContext:
    source: bytes
    scopes: dict[int, _Scope]
    result: dict[str, set[str | tuple[str, ...]] | None]
    member_paths: bool
    local_value_reads: set[int] | None
    dead_nodes: set[int] = field(default_factory=set)
    unrelated_properties: dict[str, set[int]] = field(default_factory=dict)
    used_aliases: set[_Binding] = field(default_factory=set)

    def resolve(self, node) -> _Binding | None:
        name = node_text(self.source, node)
        scope = self.scopes[node.id]
        while scope is not None:
            candidates = scope.bindings.get(name)
            if candidates:
                return candidates[0] if len(candidates) == 1 else None
            scope = scope.parent
        return None


def _has_opaque_syntax(nodes, source: bytes, dead_nodes: set[int]) -> bool:
    for node in nodes:
        if node.id in dead_nodes:
            continue
        if node.type in _ESCAPED_IDENT_TYPES and "\\" in node_text(source, node):
            return True
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if (
                function is not None
                and function.type == "identifier"
                and node_text(source, function) == "eval"
            ):
                return True
    return False


def _import_clause_namespace_nodes(node) -> list:
    found = []
    for child in node.named_children:
        if child.type == "identifier":
            found.append(child)
        elif child.type == "named_imports":
            found.extend(
                spec.child_by_field_name("alias") or spec.child_by_field_name("name")
                for spec in child.named_children
                if spec.type == "import_specifier"
            )
    return found


def _append_local_namespace_target(
    node,
    namespace_nodes: list,
    include_local_enums: bool,
    include_local_namespaces: bool,
) -> None:
    if include_local_enums and node.type == "enum_declaration":
        name = node.child_by_field_name("name")
        if name is not None:
            namespace_nodes.append(name)
    elif include_local_namespaces and _is_module_namespace(node):
        namespace_nodes.append(node.child_by_field_name("name"))


def _append_namespace_targets(
    node,
    namespace_nodes: list,
    *,
    include_named_imports: bool,
    include_local_enums: bool,
    include_local_namespaces: bool,
) -> None:
    if node.type == "namespace_import":
        namespace_nodes.extend(
            c for c in node.named_children if c.type == "identifier"
        )
    elif include_named_imports and node.type == "import_clause":
        namespace_nodes.extend(_import_clause_namespace_nodes(node))
    else:
        _append_local_namespace_target(
            node, namespace_nodes, include_local_enums, include_local_namespaces
        )


def _dead_branch_id(node, source: bytes, in_dead: bool) -> int | None:
    if in_dead or node.type not in {"if_statement", "while_statement"}:
        return None
    from .core import dead_branch_node

    dead = dead_branch_node(node, source)
    return dead.id if dead is not None else None


def _collect_nodes_and_namespaces(
    root,
    source: bytes,
    *,
    include_named_imports: bool,
    include_local_enums: bool,
    include_local_namespaces: bool,
):
    namespace_nodes = []
    nodes = []
    dead_nodes: set[int] = set()
    stack = [(root, False)]
    while stack:
        node, in_dead = stack.pop()
        nodes.append(node)
        if in_dead:
            dead_nodes.add(node.id)
        else:
            _append_namespace_targets(
                node,
                namespace_nodes,
                include_named_imports=include_named_imports,
                include_local_enums=include_local_enums,
                include_local_namespaces=include_local_namespaces,
            )
        if len(nodes) > _MAX_NODES:
            return None, namespace_nodes, dead_nodes
        dead_id = _dead_branch_id(node, source, in_dead)
        stack.extend(
            (child, in_dead or child.id == dead_id)
            for child in reversed(node.named_children)
        )
    return nodes, namespace_nodes, dead_nodes


def _type_member_parent_step(
    parent, expression, has_parts: bool, source: bytes
) -> tuple[str, str, bool]:
    if (
        parent.type == "nested_identifier"
        and parent.child_by_field_name("object") == expression
    ):
        field_node = parent.child_by_field_name("property")
    elif (
        parent.type == "nested_type_identifier"
        and parent.child_by_field_name("module") == expression
    ):
        field_node = parent.child_by_field_name("name")
    else:
        return "stop", "", False
    seg = node_text(source, field_node) if field_node is not None else ""
    if not seg or (not has_parts and seg == "default"):
        return "escape", "", True
    return "advance", seg, True


def _member_parent_step(
    parent, expression, has_parts: bool, source: bytes
) -> tuple[str, str, bool]:
    if (
        parent.type in {"member_expression", "subscript_expression"}
        and parent.child_by_field_name("object") == expression
    ):
        seg = _static_member_key(parent, source)
        if (
            not seg
            or (not has_parts and seg == "default")
            or _is_member_mutation(parent)
        ):
            return "escape", "", False
        return "advance", seg, False
    return _type_member_parent_step(parent, expression, has_parts, source)


def _walk_member_read(node, base_path: tuple[str, ...], source: bytes):
    parts = list(base_path)
    expression = node
    is_type_ref = False
    while len(parts) < _MAX_PATH_DEPTH:
        while expression.parent is not None and expression.parent.type in _WRAPPERS:
            expression = expression.parent
        parent = expression.parent
        if parent is None:
            return expression, parts, True, is_type_ref
        status, seg, step_is_type = _member_parent_step(
            parent, expression, bool(parts), source
        )
        if status != "advance":
            return expression, parts, status == "escape", is_type_ref
        parts.append(seg)
        expression = parent
        is_type_ref = is_type_ref or step_is_type
    return expression, parts, True, is_type_ref


def _is_non_escaping_terminal(expression, parent, parts: list[str]) -> bool:
    if not parts or parent is None:
        return False
    if parent.type == "call_expression":
        return parent.child_by_field_name("function") == expression
    if parent.type == "new_expression":
        return parent.child_by_field_name("constructor") == expression
    if parent.type in _NON_ESCAPING_JSX:
        return parent.child_by_field_name("name") == expression
    return False


def _record_path_read(
    result: dict, namespace: str, parts, *, member_paths: bool, escaped: bool
) -> None:
    members = result[namespace]
    if members is None:
        return
    if not parts:
        result[namespace] = None
        return
    if not member_paths:
        members.add(parts[0])
        return
    path_tuple = tuple(parts)
    members.add(path_tuple)
    if escaped:
        members.add((*path_tuple, "*"))


def _matches_tracked_alias(
    alias: _Binding | None, namespace: str, path: tuple[str, ...]
) -> bool:
    return alias is not None and alias.namespace == namespace and alias.path == path


def _record_destructured_entries(
    entries, namespace: str, parts: list[str], ctx: _ReadContext
) -> None:
    for ident_node, rel_path in entries:
        if not parts and rel_path[0] == "default":
            ctx.result[namespace] = None
            return
        full = (*parts, *rel_path)
        if not ctx.member_paths:
            ctx.result[namespace].add(full[0])
            continue
        alias = ctx.resolve(ident_node) if ident_node is not None else None
        if _matches_tracked_alias(alias, namespace, full):
            continue
        _record_path_read(ctx.result, namespace, full, member_paths=True, escaped=True)


def _handle_declarator_use(
    parent, namespace: str, parts: list[str], ctx: _ReadContext
) -> None:
    pattern = parent.child_by_field_name("name")
    if pattern is not None and pattern.type == "identifier":
        if _matches_tracked_alias(ctx.resolve(pattern), namespace, tuple(parts)):
            if not ctx.member_paths and parts:
                ctx.result[namespace].add(parts[0])
            return
    elif pattern is not None and pattern.type == "object_pattern":
        entries = _object_pattern_entries(pattern, ctx.source)
        if entries is not None:
            _record_destructured_entries(entries, namespace, parts, ctx)
            return
    _record_path_read(
        ctx.result, namespace, parts, member_paths=ctx.member_paths, escaped=True
    )


def _is_local_value_binding(binding: _Binding, value) -> bool:
    return (
        binding.scope.parent is not None
        and binding.node.parent is not None
        and binding.node.parent.type not in _CALLABLE_DECL_PARENTS
        and (value is None or value.type not in _FUNCTIONS | {"class"})
    )


def _is_known_global_value(value, source: bytes) -> bool:
    return (
        value is not None
        and value.type == "identifier"
        and node_text(source, value) in _GLOBAL_OWNERS
    )


def _record_unrelated_property(
    node, parent, name: str, value, ctx: _ReadContext
) -> None:
    if (
        _is_known_global_value(value, ctx.source)
        or parent.type != "member_expression"
        or parent.child_by_field_name("object") != node
    ):
        return
    property_node = parent.child_by_field_name("property")
    if property_node is not None:
        ctx.unrelated_properties.setdefault(name, set()).add(property_node.id)


def _record_non_namespace_read(node, binding: _Binding, ctx: _ReadContext) -> None:
    name = node_text(ctx.source, node)
    parent = node.parent
    value = _unwrap(binding.value)
    if ctx.local_value_reads is not None and _is_local_value_binding(binding, value):
        ctx.local_value_reads.add(node.id)
    if name not in ctx.result or parent is None:
        return
    if parent.type == "nested_type_identifier":
        ctx.result[name] = None
    _record_unrelated_property(node, parent, name, value, ctx)


def _is_declarator_value(parent, expression) -> bool:
    return (
        parent is not None
        and parent.type == "variable_declarator"
        and parent.child_by_field_name("value") == expression
    )


def _record_namespace_node_read(node, binding: _Binding, ctx: _ReadContext) -> None:
    if (
        ctx.local_value_reads is not None
        and binding.path
        and binding.scope.parent is not None
    ):
        ctx.local_value_reads.add(node.id)
    namespace = binding.namespace
    if ctx.result[namespace] is None:
        return
    ctx.used_aliases.add(binding)
    expression, parts, escaped, is_type_ref = _walk_member_read(
        node, binding.path, ctx.source
    )
    parent = expression.parent
    if escaped:
        _record_path_read(
            ctx.result, namespace, parts, member_paths=ctx.member_paths, escaped=True
        )
    elif is_type_ref or _is_non_escaping_terminal(expression, parent, parts):
        _record_path_read(
            ctx.result, namespace, parts, member_paths=ctx.member_paths, escaped=False
        )
    elif _is_declarator_value(parent, expression):
        _handle_declarator_use(parent, namespace, parts, ctx)
    else:
        _record_path_read(
            ctx.result, namespace, parts, member_paths=ctx.member_paths, escaped=True
        )


def _is_dead_type_ref(node) -> bool:
    current = node.parent
    while current is not None:
        if current.type in {"nested_type_identifier", "type_query"}:
            return True
        if current.type not in _WRAPPERS and current.type != "nested_identifier":
            return False
        current = current.parent
    return False


def _process_identifier_nodes(
    nodes, declarations: set[int], ctx: _ReadContext
) -> None:
    for node in nodes:
        if (
            node.type not in {"identifier", "shorthand_property_identifier"}
            or node.id in declarations
            or (node.id in ctx.dead_nodes and not _is_dead_type_ref(node))
        ):
            continue
        binding = ctx.resolve(node)
        if binding is None:
            name = node_text(ctx.source, node)
            if name in ctx.result:
                ctx.result[name] = None
            continue
        if binding.namespace is None:
            _record_non_namespace_read(node, binding, ctx)
            continue
        _record_namespace_node_read(node, binding, ctx)


def _finalize_namespace_reads(
    bindings: list[_Binding],
    ctx: _ReadContext,
    shadowed_properties: set[int] | None,
) -> None:
    for binding in bindings:
        if (
            binding.namespace is not None
            and binding.path
            and binding not in ctx.used_aliases
        ):
            _record_path_read(
                ctx.result,
                binding.namespace,
                binding.path,
                member_paths=ctx.member_paths,
                escaped=False,
            )
    if shadowed_properties is None:
        return
    for name, properties in ctx.unrelated_properties.items():
        if ctx.result[name] is not None:
            shadowed_properties.update(properties)


def namespace_member_reads(
    root,
    source: bytes,
    *,
    shadowed_properties: set[int] | None = None,
    local_value_reads: set[int] | None = None,
    include_named_imports: bool = False,
    include_local_enums: bool = False,
    include_local_namespaces: bool = False,
    member_paths: bool = False,
) -> dict[str, set[str | tuple[str, ...]] | None]:
    """Map namespace locals to read export names; ``None`` means opaque use."""
    nodes, namespace_nodes, dead_nodes = _collect_nodes_and_namespaces(
        root,
        source,
        include_named_imports=include_named_imports,
        include_local_enums=include_local_enums,
        include_local_namespaces=include_local_namespaces,
    )
    if nodes is None:
        return {node_text(source, n): None for n in namespace_nodes}
    if not namespace_nodes and local_value_reads is None:
        return {}
    result: dict[str, set[str | tuple[str, ...]] | None] = {
        node_text(source, n): set() for n in namespace_nodes
    }
    if root.has_error or _has_opaque_syntax(nodes, source, dead_nodes):
        return dict.fromkeys(result)

    scopes, declarations, bindings = _build_scopes(
        root,
        source,
        include_named_imports=include_named_imports,
        include_local_enums=include_local_enums,
        include_local_namespaces=include_local_namespaces,
    )
    ctx = _ReadContext(
        source, scopes, result, member_paths, local_value_reads, dead_nodes
    )
    _propagate_aliases(bindings, ctx.resolve, source)
    _process_identifier_nodes(nodes, declarations, ctx)
    _finalize_namespace_reads(bindings, ctx, shadowed_properties)
    return result


__all__ = [
    "_BLOCKS",
    "_FUNCTIONS",
    "_MAX_NODES",
    "_MAX_PATH_DEPTH",
    "_WRAPPERS",
    "_Binding",
    "_Scope",
    "_bind_import_clause",
    "_bind_variable_declarator",
    "_build_scopes",
    "_is_member_mutation",
    "_is_module_namespace",
    "_object_pattern_entries",
    "_object_pattern_key",
    "_pattern_names",
    "_plain_string",
    "_propagate_aliases",
    "_resolve_member_chain_binding",
    "_static_member_key",
    "_unwrap",
    "namespace_member_reads",
]
