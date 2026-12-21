"""Intra-class dead-member checks and escape analysis for TypeScript classes."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from skylos.core.js_ast import node_text
from skylos.visitors.base import Definition

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core import _member_write_target, _method_decorators, dead_branch_node
from .eager_effects import eager_this_write_names, has_eager_effect
from .namespace_references import _pattern_names
from .ts_private_context import (
    _CLASS_NODES,
    _WRAPPER_EXPRS,
    ClassRef,
    TsFileClassContext,
    _iter_extends_clauses,
    _literal_key,
    _unwrap_expr,
    build_ts_file_class_context,
)
from .ts_private_observations import (
    apply_private_member_observations,
    private_member_observations,
)

__all__ = [
    "TsFileClassContext",
    "TsRegionReceiverResolver",
    "apply_private_member_observations",
    "are_classes_related",
    "build_ts_file_class_context",
    "build_ts_region_receiver_resolver",
    "class_ancestors",
    "collect_unused_ts_private_fields",
    "has_ts_private_modifier",
    "private_member_observations",
    "ts_class_may_escape_ast",
]

_TS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts")
_FIELD_NODES = frozenset({"public_field_definition", "field_definition"})
_REBOUND_THIS_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
    }
)
_BINDING_FIELDS = {
    "abstract_class_declaration": "name",
    "arrow_function": "parameter",
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "catch_clause": "parameter",
    "class_declaration": "name",
    "for_in_statement": "left",
    "function_declaration": "name",
    "generator_function_declaration": "name",
    "optional_parameter": "pattern",
    "required_parameter": "pattern",
    "update_expression": "argument",
    "variable_declarator": "name",
}


def _binding_pattern(node):
    field_name = _BINDING_FIELDS.get(node.type)
    return node.child_by_field_name(field_name) if field_name is not None else None


def _resolve_alias_chain(name: str, aliases: dict[str, str] | None) -> str:
    if not name or not aliases:
        return name
    curr = name
    seen = {curr}
    while curr in aliases:
        nxt = aliases[curr]
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        curr = nxt
    return curr


def class_ancestors(
    cls_name: str,
    class_bases: dict[str, set[str]],
    ctor_aliases: dict[str, str] | None = None,
) -> set[str]:
    start = _resolve_alias_chain(cls_name, ctor_aliases)
    if not start:
        return set()
    ancestors = {start}
    stack = [start]
    while stack:
        curr = stack.pop()
        for base in class_bases.get(curr, ()):
            resolved = _resolve_alias_chain(base, ctor_aliases)
            if resolved and resolved not in ancestors:
                ancestors.add(resolved)
                stack.append(resolved)
    return ancestors


def are_classes_related(
    cls_a: str,
    cls_b: str,
    class_bases: dict[str, set[str]],
    ctor_aliases: dict[str, str] | None = None,
) -> bool:
    a = _resolve_alias_chain(cls_a, ctor_aliases)
    b = _resolve_alias_chain(cls_b, ctor_aliases)
    if not a or not b:
        return False
    if a == b:
        return True
    return b in class_ancestors(a, class_bases, ctor_aliases) or a in class_ancestors(
        b, class_bases, ctor_aliases
    )


@dataclass
class TsRegionReceiverResolver:
    file_ctx: TsFileClassContext | None
    owner_ref: ClassRef | None

    def _ref_is_unrelated(self, cls_ref: ClassRef, owner_class_name: str) -> bool:
        ctx = self.file_ctx
        if cls_ref[0] != "local" or cls_ref not in ctx.local_classes:
            return False
        for ref in ctx.iter_ancestors(cls_ref):
            if ref[0] != "local" or ref in ctx.unknown_base_classes:
                return False
            if self.owner_ref is not None:
                if ref == self.owner_ref:
                    return False
            elif ref[-1] == owner_class_name:
                return False
        if self.owner_ref is not None:
            return cls_ref not in ctx.ancestors_of(self.owner_ref)
        return True

    def is_unrelated_receiver(self, receiver, owner_class_name: str) -> bool:
        if not owner_class_name or receiver is None or self.file_ctx is None:
            return False
        classes, is_unknown = self.file_ctx.resolve_expr(receiver, self.owner_ref)
        if is_unknown or not classes:
            return False
        return all(self._ref_is_unrelated(cls_ref, owner_class_name) for cls_ref in classes)


def build_ts_region_receiver_resolver(
    region_node,
    nodes: list,
    source: bytes,
    file_ctx: TsFileClassContext | None,
) -> TsRegionReceiverResolver:
    del nodes, source
    owner_ref = (
        file_ctx.node_owners.get(region_node.id)
        if file_ctx is not None and region_node is not None
        else None
    )
    return TsRegionReceiverResolver(file_ctx=file_ctx, owner_ref=owner_ref)


def has_ts_private_modifier(member_node, source: bytes) -> bool:
    """True when `member_node` has explicit TS `private` without decorators/override/get/set."""
    if member_node is None:
        return False
    is_private = False
    for child in member_node.children:
        if child.type == "accessibility_modifier" and _text(child, source).strip() == "private":
            is_private = True
        elif child.type in {"abstract", "declare", "decorator", "override_modifier", "get", "set"}:
            return False
    if is_private and member_node.type == "method_definition":
        if any(True for _ in _method_decorators(member_node)):
            return False
    return is_private


def _record_destructure_reads(curr, source: bytes, reads: set[str]) -> None:
    val = _unwrap_expr(curr.child_by_field_name("value"))
    pat = curr.child_by_field_name("name")
    if val is None or val.type != "this" or pat is None or pat.type != "object_pattern":
        return
    for prop in pat.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            reads.add(_text(prop, source))
        elif prop.type == "pair_pattern":
            key = prop.child_by_field_name("key")
            if key is not None:
                reads.add(_literal_key(key, source) or _text(key, source))


def _parameter_object_fields(node, pattern, source: bytes) -> set[str]:
    if node.type not in {"required_parameter", "optional_parameter"}:
        return set()
    annotation = node.child_by_field_name("type")
    if pattern is None or pattern.type != "identifier" or annotation is None:
        return set()
    shape = next((child for child in annotation.named_children if child.type == "object_type"), None)
    if shape is None:
        return set()
    return {
        node_text(source, member.child_by_field_name("name"))
        for member in shape.named_children
        if member.type == "property_signature"
    } - {""}


def _disjoint_parameter_receivers(nodes, source: bytes) -> dict[str, set[str]]:
    bindings = Counter()
    object_parameters = {}
    for node in nodes:
        pattern = _unwrap_expr(_binding_pattern(node))
        names = {_text(part, source) for part in _pattern_names(pattern)}
        bindings.update(names)
        fields = _parameter_object_fields(node, pattern, source)
        if fields:
            object_parameters[_text(pattern, source)] = fields
    # A public object shape cannot name the class's private field. Decline
    # that proof whenever another binding or assignment can reach the name.
    return {name: fields for name, fields in object_parameters.items() if bindings[name] == 1}


def _iter_member_nodes(member_node, source: bytes):
    if member_node.type in _CLASS_NODES:
        return
    stack = [member_node]
    while stack:
        curr = stack.pop()
        if curr.type in _CLASS_NODES:
            continue
        yield curr
        dead = dead_branch_node(curr, source)
        dead_id = dead.id if dead is not None else None
        stack.extend(
            child for child in curr.named_children if child.id != dead_id
        )


def _collect_member_reads(
    member_node,
    source: bytes,
    class_name: str,
    file_ctx: TsFileClassContext | None,
    reads: set[str],
) -> None:
    nodes = list(_iter_member_nodes(member_node, source))
    if not nodes:
        return
    disjoint = _disjoint_parameter_receivers(nodes, source)
    resolver = build_ts_region_receiver_resolver(member_node, nodes, source, file_ctx)
    for curr in nodes:
        if curr.type == "variable_declarator":
            _record_destructure_reads(curr, source, reads)
            continue
        if curr.type != "member_expression":
            continue
        receiver = curr.child_by_field_name("object")
        if _member_write_target(curr):
            reads.update(eager_this_write_names(curr, _unwrap_expr(receiver), source))
            continue
        prop = curr.child_by_field_name("property")
        if prop is None or resolver.is_unrelated_receiver(receiver, class_name):
            continue
        name = _js_unescape(_text(prop, source))
        other_fields = disjoint.get(_text(receiver, source), ()) if receiver is not None else ()
        if name not in other_fields:
            reads.add(name)


def _collect_class_member_reads(
    body_node,
    source: bytes,
    class_name: str = "",
    file_ctx: TsFileClassContext | None = None,
) -> set[str]:
    reads: set[str] = set()
    for member in body_node.named_children:
        _collect_member_reads(member, source, class_name, file_ctx, reads)
    return reads


def _private_field_entry(child, source: bytes):
    if child.type not in _FIELD_NODES or not has_ts_private_modifier(child, source):
        return None
    fname_node = child.child_by_field_name("name")
    if fname_node is None or fname_node.type not in {"property_identifier", "identifier"}:
        return None
    value = child.child_by_field_name("value")
    if value is None:
        return None  # An uninitialized private field can be a type brand.
    if has_eager_effect(value):
        return None
    fname = _js_unescape(_text(fname_node, source))
    if not fname or fname.startswith("_"):
        return None
    return (
        fname,
        fname_node.start_point[0] + 1,
        (fname_node.start_byte, fname_node.end_byte),
    )


def _scan_class_private_fields(
    body_node,
    source: bytes,
    file_path: str,
    fields: list[tuple[str, int, tuple[int, int]]],
    file_ctx: TsFileClassContext | None,
) -> list[Definition]:
    cls = body_node.parent
    name_node = cls.child_by_field_name("name") if cls is not None else None
    class_name = _text(name_node, source) if name_node is not None else ""
    reads = _collect_class_member_reads(body_node, source, class_name, file_ctx)
    out: list[Definition] = []
    for fname, line, decl_span in fields:
        if fname in reads:
            continue
        qual = f"{class_name}.{fname}" if class_name else fname
        defn = Definition(qual, "variable", file_path, line)
        defn.is_exported = False
        defn.is_private_member = True
        defn.decl_span = decl_span
        out.append(defn)
    return out


def _is_ts_private_field_target(root_node, file_path: str) -> bool:
    lower = str(file_path).lower()
    return (
        root_node is not None
        and lower.endswith(_TS_SUFFIXES)
        and not lower.endswith((".d.ts", ".d.mts", ".d.cts"))
    )


def _class_private_field_entries(body_node, source: bytes):
    return [
        entry
        for child in body_node.named_children
        if (entry := _private_field_entry(child, source)) is not None
    ]


def _iter_non_ambient_class_bodies(root_node):
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "ambient_declaration":
            continue
        if node.type == "class_body":
            yield node
        stack.extend(reversed(node.named_children))


def collect_unused_ts_private_fields(root_node, source: bytes, file_path: str) -> list[Definition]:
    """Return Definition entries for unread TypeScript `private` class fields."""
    if not _is_ts_private_field_target(root_node, file_path):
        return []
    out: list[Definition] = []
    file_ctx: TsFileClassContext | None = None
    for body in _iter_non_ambient_class_bodies(root_node):
        fields = _class_private_field_entries(body, source)
        if not fields:
            continue
        if file_ctx is None:
            file_ctx = build_ts_file_class_context(root_node, source)
        out.extend(_scan_class_private_fields(body, source, file_path, fields, file_ctx))
    return out


class _TsClassEscapeAnalyzer:
    """Determine whether instances or constructors of a TS class may escape their file."""

    @staticmethod
    def _climb_wrappers(node):
        curr = node
        while curr.parent is not None and curr.parent.type in _WRAPPER_EXPRS:
            curr = curr.parent
        return curr

    @staticmethod
    def _is_non_escaping_this_destructure(parent, expr) -> bool:
        if parent.type != "variable_declarator" or parent.child_by_field_name("value") != expr:
            return False
        name = parent.child_by_field_name("name")
        return (
            name is not None
            and name.type == "object_pattern"
            and not any(c.type == "rest_pattern" for c in name.named_children)
        )

    @classmethod
    def _this_use_is_non_escaping(
        cls, this_node, source: bytes, *, allow_dynamic_subscript: bool = True
    ) -> bool:
        expr = cls._climb_wrappers(this_node)
        parent = expr.parent
        if parent is None:
            return False
        if parent.type == "member_expression" and parent.child_by_field_name("object") == expr:
            prop = parent.child_by_field_name("property")
            return prop is not None and node_text(source, prop) != "constructor"
        if parent.type == "subscript_expression" and parent.child_by_field_name("object") == expr:
            if allow_dynamic_subscript:
                return True
            return _literal_key(parent.child_by_field_name("index"), source) is not None
        if cls._is_non_escaping_this_destructure(parent, expr):
            return True
        return parent.type in {"binary_expression", "unary_expression"}

    @classmethod
    def _class_body_may_escape_this(
        cls, body_node, source: bytes, *, allow_dynamic_subscript: bool = True
    ) -> bool:
        stack = list(body_node.named_children)
        while stack:
            curr = stack.pop()
            if curr.type in _CLASS_NODES or curr.type in _REBOUND_THIS_FUNCTIONS:
                continue
            if curr.type == "this" and not cls._this_use_is_non_escaping(
                curr, source, allow_dynamic_subscript=allow_dynamic_subscript
            ):
                return True
            stack.extend(curr.named_children)
        return False

    @staticmethod
    def _matched_class_node(node, source: bytes, class_name: str):
        if node.type in _CLASS_NODES:
            name_node = node.child_by_field_name("name")
            if name_node is not None and node_text(source, name_node) == class_name:
                return node
            return None
        if node.type != "variable_declarator":
            return None
        name_node = node.child_by_field_name("name")
        value = _unwrap_expr(node.child_by_field_name("value"))
        if name_node is None or value is None or value.type not in _CLASS_NODES:
            return None
        return value if node_text(source, name_node) == class_name else None

    @classmethod
    def _matching_class_nodes(cls, root_node, source: bytes, class_name: str) -> list:
        matches = []
        stack = [root_node]
        while stack:
            node = stack.pop()
            if node.type == "ambient_declaration":
                continue
            matched = cls._matched_class_node(node, source, class_name)
            if matched is not None:
                matches.append(matched)
            stack.extend(reversed(node.named_children))
        return matches

    @staticmethod
    def _is_class_self_decl(node) -> bool:
        parent = node.parent
        if parent is None:
            return False
        if parent.type in _CLASS_NODES and parent.child_by_field_name("name") == node:
            return True
        if parent.type == "variable_declarator" and parent.child_by_field_name("name") == node:
            value = _unwrap_expr(parent.child_by_field_name("value"))
            return value is not None and value.type in _CLASS_NODES
        return False

    @staticmethod
    def _is_demoted_direct_export(node) -> bool:
        parent = node.parent
        if parent is None:
            return False
        if parent.type == "export_specifier":
            return True
        return parent.type == "export_statement" and any(
            child.type == "default" for child in parent.children
        )

    @classmethod
    def _is_non_escaping_new_member_use(cls, node, source: bytes) -> bool:
        ctor_expr = cls._climb_wrappers(node)
        new_expr = ctor_expr.parent
        if (
            new_expr is None
            or new_expr.type != "new_expression"
            or new_expr.child_by_field_name("constructor") != ctor_expr
        ):
            return False
        inst_expr = cls._climb_wrappers(new_expr)
        member = inst_expr.parent
        if (
            member is None
            or member.type != "member_expression"
            or member.child_by_field_name("object") != inst_expr
        ):
            return False
        prop = member.child_by_field_name("property")
        return prop is not None and node_text(source, prop) != "constructor"

    @classmethod
    def _node_escapes_class(cls, curr, source: bytes, class_name: str) -> bool:
        if curr.type == "shorthand_property_identifier":
            return node_text(source, curr) == class_name
        if curr.type != "identifier" or node_text(source, curr) != class_name:
            return False
        return not (
            cls._is_class_self_decl(curr)
            or cls._is_demoted_direct_export(curr)
            or cls._is_non_escaping_new_member_use(curr, source)
        )

    @classmethod
    def _any_reference_escapes(cls, root_node, source: bytes, class_name: str) -> bool:
        stack = [root_node]
        while stack:
            curr = stack.pop()
            if curr.type == "ambient_declaration":
                continue
            if cls._node_escapes_class(curr, source, class_name):
                return True
            stack.extend(curr.named_children)
        return False

    @classmethod
    def may_escape(
        cls,
        root_node,
        source: bytes,
        class_name: str,
        *,
        allow_dynamic_this_subscript: bool = True,
    ) -> bool:
        if root_node is None or not class_name:
            return True
        class_nodes = cls._matching_class_nodes(root_node, source, class_name)
        if not class_nodes:
            return True
        for cls_node in class_nodes:
            if any(_iter_extends_clauses(cls_node)):
                return True
            body = cls_node.child_by_field_name("body")
            if body is not None and cls._class_body_may_escape_this(
                body, source, allow_dynamic_subscript=allow_dynamic_this_subscript
            ):
                return True
        return cls._any_reference_escapes(root_node, source, class_name)


def ts_class_may_escape_ast(
    root_node,
    source: bytes,
    class_name: str,
    *,
    allow_dynamic_this_subscript: bool = True,
) -> bool:
    """Return True if a TypeScript class or its instances may escape the file."""
    return _TsClassEscapeAnalyzer.may_escape(
        root_node,
        source,
        class_name,
        allow_dynamic_this_subscript=allow_dynamic_this_subscript,
    )
