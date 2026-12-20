"""Class hierarchy, alias resolution, and receiver context for TS private members."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from skylos.core.js_ast import iter_import_clause_bindings, string_literal_value

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .namespace_references import _pattern_names

_CLASS_NODES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_WRAPPER_EXPRS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "non_null_expression",
        "type_assertion",
        "satisfies_expression",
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
_BLOCK_SCOPE_NODES = frozenset(
    {
        "program",
        "statement_block",
        "module",
        "internal_module",
        "namespace_body",
        "switch_body",
        "for_statement",
        "for_in_statement",
        "catch_clause",
    }
)
_FUNCTION_SCOPE_NODES = frozenset(
    {
        "program",
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "class_static_block",
        "module",
        "internal_module",
        "namespace_body",
    }
)


def _unwrap_expr(node):
    while node is not None and node.type in _WRAPPER_EXPRS:
        inner = node.child_by_field_name("expression")
        if inner is None:
            inner = next((c for c in node.named_children if c.type != "comment"), None)
        if inner is None:
            break
        node = inner
    return node


def _literal_key(node, source: bytes) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        literal = string_literal_value(source, node)
    elif node.type == "template_string" and not any(
        child.type == "template_substitution" for child in node.named_children
    ):
        literal = _text(node, source)[1:-1]
    else:
        return None
    return _js_unescape(literal) if literal is not None else None


def _binding_pattern(node):
    field = _BINDING_FIELDS.get(node.type)
    return node.child_by_field_name(field) if field is not None else None


def _binding_names(node, source: bytes) -> list[str]:
    pattern = _unwrap_expr(_binding_pattern(node))
    if pattern is None:
        return []
    if pattern.type == "type_identifier":
        return [_text(pattern, source)]
    return [_text(part, source) for part in _pattern_names(pattern)]


def _simple_new_ctor_name(node, source: bytes) -> str:
    if node is None or node.type != "new_expression":
        return ""
    constructor = _unwrap_expr(node.child_by_field_name("constructor"))
    if constructor is None or constructor.type != "identifier":
        return ""
    return _text(constructor, source)


def _iter_extends_clauses(cls_node):
    for child in cls_node.named_children:
        if child.type == "class_heritage":
            yield from (h for h in child.named_children if h.type == "extends_clause")


def _extends_clause_base(heritage, source: bytes) -> tuple[str | None, bool]:
    value = _unwrap_expr(heritage.child_by_field_name("value"))
    if value is None:
        return None, True
    if value.type == "identifier":
        return _text(value, source) or None, False
    if value.type == "member_expression":
        prop = value.child_by_field_name("property")
        if prop is not None and prop.type == "property_identifier":
            return _text(prop, source) or None, True
    return None, True


def _class_extends_info(cls_node, source: bytes) -> tuple[set[str], bool]:
    bases: set[str] = set()
    has_unknown_base = False
    for heritage in _iter_extends_clauses(cls_node):
        base_name, is_unknown = _extends_clause_base(heritage, source)
        if base_name:
            bases.add(base_name)
        if is_unknown:
            has_unknown_base = True
    return bases, has_unknown_base


def _enclosing_scope_span(node, root_node) -> tuple[int, int]:
    is_var = node.parent is not None and node.parent.type == "variable_declaration"
    targets = _FUNCTION_SCOPE_NODES if is_var else _BLOCK_SCOPE_NODES
    curr = node.parent
    while curr is not None:
        if curr.type in targets:
            return (curr.start_byte, curr.end_byte)
        curr = curr.parent
    return (root_node.start_byte, root_node.end_byte)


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
class TsFileClassContext:
    declared_classes: set[str]
    class_bases: dict[str, set[str]]
    unknown_base_classes: set[str]
    outer_aliases: dict[str, tuple[str, tuple[int, int]]]
    outer_constructed: dict[str, tuple[str, tuple[int, int]]]
    imported_names: set[str]

    def outer_alias_map(self) -> dict[str, str]:
        return {name: target for name, (target, _span) in self.outer_aliases.items()}


class _FileClassBuilder:
    def __init__(self, root_node, source: bytes) -> None:
        self.root_node = root_node
        self.source = source
        self.binding_counts: Counter[str] = Counter()
        self.raw_classes: set[str] = set()
        self.class_bases: dict[str, set[str]] = defaultdict(set)
        self.unknown_base_classes: set[str] = set()
        self.raw_aliases: list[tuple[str, str, tuple[int, int]]] = []
        self.raw_constructed: list[tuple[str, str, tuple[int, int]]] = []
        self.imported_names: set[str] = set()

    def _record_class(self, cls_name: str, cls_node) -> None:
        if not cls_name:
            return
        self.raw_classes.add(cls_name)
        bases, has_unknown_base = _class_extends_info(cls_node, self.source)
        if bases:
            self.class_bases[cls_name].update(bases)
        if has_unknown_base:
            self.unknown_base_classes.add(cls_name)

    def _record_class_expr(self, var_name: str, cls_node) -> None:
        self._record_class(var_name, cls_node)
        inner = cls_node.child_by_field_name("name")
        if inner is not None:
            self._record_class(_text(inner, self.source), cls_node)

    def _record_var_binding(
        self, var_name: str, value, span: tuple[int, int]
    ) -> None:
        if value.type == "identifier":
            target = _text(value, self.source)
            if target:
                self.raw_aliases.append((var_name, target, span))
        elif value.type == "new_expression":
            ctor = _simple_new_ctor_name(value, self.source)
            if ctor:
                self.raw_constructed.append((var_name, ctor, span))

    def _record_var_decl(self, node) -> None:
        name_node = node.child_by_field_name("name")
        value = _unwrap_expr(node.child_by_field_name("value"))
        if name_node is None or name_node.type != "identifier" or value is None:
            return
        var_name = _text(name_node, self.source)
        if not var_name:
            return
        if value.type in _CLASS_NODES:
            self._record_class_expr(var_name, value)
            return
        span = _enclosing_scope_span(node, self.root_node)
        self._record_var_binding(var_name, value, span)

    def visit(self, node) -> None:
        names = _binding_names(node, self.source)
        if names:
            self.binding_counts.update(names)
        if node.type == "import_clause":
            for item in iter_import_clause_bindings(self.source, node):
                if item.local:
                    self.imported_names.add(item.local)
                    self.binding_counts[item.local] += 1
        elif node.type in {"class_declaration", "abstract_class_declaration"}:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                self._record_class(_text(name_node, self.source), node)
        elif node.type == "variable_declarator":
            self._record_var_decl(node)

    def build(self) -> TsFileClassContext:
        declared = {
            name for name in self.raw_classes if self.binding_counts[name] == 1
        }
        aliases = {
            name: (target, span)
            for name, target, span in self.raw_aliases
            if self.binding_counts[name] == 1
        }
        constructed = {
            name: (ctor, span)
            for name, ctor, span in self.raw_constructed
            if self.binding_counts[name] == 1
        }
        return TsFileClassContext(
            declared_classes=declared,
            class_bases=dict(self.class_bases),
            unknown_base_classes=self.unknown_base_classes,
            outer_aliases=aliases,
            outer_constructed=constructed,
            imported_names=self.imported_names,
        )


def build_ts_file_class_context(root_node, source: bytes) -> TsFileClassContext:
    builder = _FileClassBuilder(root_node, source)
    if root_node is None:
        return builder.build()
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "ambient_declaration":
            continue
        builder.visit(node)
        stack.extend(reversed(node.named_children))
    return builder.build()


@dataclass
class TsRegionReceiverResolver:
    source: bytes
    file_ctx: TsFileClassContext | None
    region_span: tuple[int, int]
    region_shadowed: set[str]
    region_aliases: dict[str, str]
    region_constructed: dict[str, str]

    def _lookup_alias(self, name: str) -> str | None:
        if name in self.region_shadowed:
            return self.region_aliases.get(name)
        if self.file_ctx is None:
            return None
        entry = self.file_ctx.outer_aliases.get(name)
        if entry is None:
            return None
        target, (scope_start, scope_end) = entry
        reg_start, reg_end = self.region_span
        if scope_start <= reg_start and reg_end <= scope_end:
            return target
        return None

    def _lookup_constructed(self, name: str) -> str | None:
        if name in self.region_shadowed:
            return self.region_constructed.get(name)
        if self.file_ctx is None:
            return None
        entry = self.file_ctx.outer_constructed.get(name)
        if entry is None:
            return None
        ctor, (scope_start, scope_end) = entry
        reg_start, reg_end = self.region_span
        if scope_start <= reg_start and reg_end <= scope_end:
            return ctor
        return None

    def _follow_var_aliases(self, name: str) -> str:
        curr = name
        seen = {curr}
        while curr:
            if self._lookup_constructed(curr) is not None:
                return curr
            nxt = self._lookup_alias(curr)
            if not nxt or nxt in seen:
                break
            seen.add(nxt)
            curr = nxt
        return curr

    def _resolve_ctor_name(self, ctor: str) -> str | None:
        curr = ctor
        seen = {curr}
        while curr:
            nxt = self._lookup_alias(curr)
            if not nxt or nxt in seen:
                break
            seen.add(nxt)
            curr = nxt
        if not curr or curr in self.region_shadowed:
            return None
        return curr

    def _resolve_receiver_class(self, receiver) -> str | None:
        unwrapped = _unwrap_expr(receiver)
        if unwrapped is None:
            return None
        if unwrapped.type == "new_expression":
            ctor = _simple_new_ctor_name(unwrapped, self.source)
            return self._resolve_ctor_name(ctor) if ctor else None
        if unwrapped.type == "identifier":
            var_name = self._follow_var_aliases(_text(unwrapped, self.source))
            ctor = self._lookup_constructed(var_name) if var_name else None
            return self._resolve_ctor_name(ctor) if ctor else None
        return None

    def is_unrelated_receiver(self, receiver, owner_class_name: str) -> bool:
        if not owner_class_name or receiver is None or self.file_ctx is None:
            return False
        resolved_cls = self._resolve_receiver_class(receiver)
        if not resolved_cls or resolved_cls not in self.file_ctx.declared_classes:
            return False
        outer_aliases = self.file_ctx.outer_alias_map()
        if are_classes_related(
            resolved_cls, owner_class_name, self.file_ctx.class_bases, outer_aliases
        ):
            return False
        ancestors = class_ancestors(
            resolved_cls, self.file_ctx.class_bases, outer_aliases
        )
        if ancestors & self.file_ctx.unknown_base_classes:
            return False
        if (ancestors - {resolved_cls}) & self.file_ctx.imported_names:
            return False
        return True


def _record_region_var_decl(
    node,
    source: bytes,
    raw_aliases: dict[str, str],
    raw_constructed: dict[str, str],
) -> None:
    name_node = node.child_by_field_name("name")
    value = _unwrap_expr(node.child_by_field_name("value"))
    if name_node is None or name_node.type != "identifier" or value is None:
        return
    var_name = _text(name_node, source)
    if value.type == "identifier":
        raw_aliases[var_name] = _text(value, source)
    elif value.type == "new_expression":
        ctor = _simple_new_ctor_name(value, source)
        if ctor:
            raw_constructed[var_name] = ctor


def build_ts_region_receiver_resolver(
    region_node,
    nodes: list,
    source: bytes,
    file_ctx: TsFileClassContext | None,
) -> TsRegionReceiverResolver:
    counts: Counter[str] = Counter()
    raw_aliases: dict[str, str] = {}
    raw_constructed: dict[str, str] = {}
    for node in nodes:
        names = _binding_names(node, source)
        if names:
            counts.update(names)
        if node.type == "variable_declarator":
            _record_region_var_decl(node, source, raw_aliases, raw_constructed)
    region_aliases = {k: v for k, v in raw_aliases.items() if counts[k] == 1}
    region_constructed = {k: v for k, v in raw_constructed.items() if counts[k] == 1}
    return TsRegionReceiverResolver(
        source=source,
        file_ctx=file_ctx,
        region_span=(region_node.start_byte, region_node.end_byte),
        region_shadowed=set(counts),
        region_aliases=region_aliases,
        region_constructed=region_constructed,
    )
