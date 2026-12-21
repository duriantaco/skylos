"""Graph propagation and AST expression helpers for TS private-member analysis."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments, string_literal_value

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core import dead_branch_node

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
_FUNCTION_SCOPE_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "class_static_block",
    }
)
_RETURN_STOP_NODES = _FUNCTION_SCOPE_NODES | _CLASS_NODES | {"ambient_declaration"}
_MAX_EXPR_STEPS = 256
_PRIVATE_MEMBER_NODES = frozenset(
    {"method_definition", "public_field_definition", "field_definition"}
)
_EXCLUDED_PRIVATE_MODS = frozenset(
    {"abstract", "declare", "decorator", "override_modifier", "get", "set"}
)


def _is_soft_private_member(child, source: bytes) -> bool:
    if child.type not in _PRIVATE_MEMBER_NODES:
        return False
    has_priv = any(
        p.type == "accessibility_modifier" and _text(p, source).strip() == "private"
        for p in child.children
    )
    return has_priv and not any(p.type in _EXCLUDED_PRIVATE_MODS for p in child.children)


def _private_member_names_of_class(cls_node, source: bytes) -> set[str]:
    body = cls_node.child_by_field_name("body")
    if body is None:
        return set()
    names: set[str] = set()
    for child in body.named_children:
        if not _is_soft_private_member(child, source):
            continue
        name_node = child.child_by_field_name("name")
        if name_node is not None and (raw := _text(name_node, source)):
            names.add(_js_unescape(raw))
    return names


def _object_pattern_key_name(key_node, source: bytes) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        return _text(key_node, source)
    return string_literal_value(source, key_node) if key_node.type == "string" else None


def _cjs_require_specifier(value, scope: _LexScope, source: bytes) -> str | None:
    if value is None or value.type != "call_expression":
        return None
    fn = _unwrap_expr(value.child_by_field_name("function"))
    if fn is None or fn.type != "identifier" or _text(fn, source) != "require":
        return None
    if TsFileClassContext.resolve_name(scope, "require") is not None:
        return None
    args = call_arguments(value.child_by_field_name("arguments"))
    return string_literal_value(source, args[0]) if len(args) == 1 and args[0].type == "string" else None


def _cjs_destructured_entries(pattern, source: bytes) -> list[tuple[int, str, str]]:
    entries: list[tuple[int, str, str]] = []
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            if name := _text(child, source):
                entries.append((child.id, name, name))
        elif child.type == "pair_pattern":
            prop = _object_pattern_key_name(child.child_by_field_name("key"), source)
            val = child.child_by_field_name("value")
            if prop and val is not None and val.type == "identifier" and (local := _text(val, source)):
                entries.append((val.id, local, prop))
    return entries


def _import_clause_spec(node, source: bytes) -> tuple[str | None, bool]:
    from skylos.core.js_ast import is_type_only

    stmt = node.parent
    stmt_type_only = stmt is not None and is_type_only(stmt)
    src_node = (
        stmt.child_by_field_name("source")
        if stmt is not None and stmt.type == "import_statement"
        else None
    )
    spec = string_literal_value(source, src_node) if src_node is not None else None
    return spec, stmt_type_only


def _expand_expr_leaves(value, source: bytes) -> tuple[list, bool]:
    """Iteratively expand compound value expressions into leaf nodes."""
    leaves: list = []
    pending = [value]
    steps = 0
    while pending:
        steps += 1
        if steps > _MAX_EXPR_STEPS:
            return leaves, True
        expr = _unwrap_expr(pending.pop())
        if expr is None:
            return leaves, True
        children, expanded = _expand_compound_expr(expr, source)
        if expanded:
            pending.extend(children)
        else:
            leaves.append(expr)
    return leaves, False

ClassRef = tuple[str, int, int, str] | tuple[str, str, str] | tuple[str, str]
BindingKey = tuple[int, str]
ValNode = tuple[str, BindingKey]


def anon_class_name(cls_node) -> str:
    """Return a deterministic synthetic local identity for an unnamed class node."""
    return f"<anon:{cls_node.start_byte}:{cls_node.end_byte}>"


def parse_anon_class_span(cls_name: str) -> tuple[int, int] | None:
    """Parse ``(start_byte, end_byte)`` from a synthetic anonymous class identity."""
    if not (cls_name.startswith("<anon:") and cls_name.endswith(">")):
        return None
    start_s, sep, end_s = cls_name[6:-1].partition(":")
    if not sep:
        return None
    try:
        return int(start_s), int(end_s)
    except ValueError:
        return None


@dataclass(eq=False, slots=True)
class _LexScope:
    scope_id: int
    parent: _LexScope | None
    is_function: bool
    bindings: dict[str, BindingKey] = field(default_factory=dict)


def _is_async_fn(node) -> bool:
    return any(child.type == "async" for child in node.children)


def _binary_operator(node, source: bytes) -> str:
    op = node.child_by_field_name("operator")
    return _text(op, source) if op is not None else ""


def _first_expr_child(node):
    return next((c for c in node.named_children if c.type != "comment"), None)


def _live_children_reversed(node, source: bytes):
    dead = dead_branch_node(node, source)
    dead_id = dead.id if dead is not None else None
    return [c for c in reversed(node.named_children) if c.id != dead_id]


def _iter_return_exprs(fn_node, source: bytes):
    body = fn_node.child_by_field_name("body")
    if body is None:
        return
    if fn_node.type == "arrow_function" and body.type != "statement_block":
        yield body
        return
    stack = list(reversed(body.named_children))
    while stack:
        node = stack.pop()
        if node.type in _RETURN_STOP_NODES:
            continue
        if node.type == "return_statement":
            val = _first_expr_child(node)
            if val is not None:
                yield val
            continue
        stack.extend(_live_children_reversed(node, source))


def _unwrap_expr(node):
    while node is not None and node.type in _WRAPPER_EXPRS:
        inner = node.child_by_field_name("expression") or _first_expr_child(node)
        if inner is None:
            break
        node = inner
    return node


def _expand_compound_expr(expr, source: bytes) -> tuple[list, bool]:
    if expr.type == "ternary_expression":
        return [
            expr.child_by_field_name("consequence"),
            expr.child_by_field_name("alternative"),
        ], True
    if expr.type == "binary_expression":
        op = _binary_operator(expr, source)
        if op in {"||", "??"}:
            return [expr.child_by_field_name("left"), expr.child_by_field_name("right")], True
        if op == "&&":
            return [expr.child_by_field_name("right")], True
    if expr.type == "sequence_expression" and expr.named_children:
        return [expr.named_children[-1]], True
    return [], False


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


def _iter_extends_clauses(cls_node):
    for child in cls_node.named_children:
        if child.type == "class_heritage":
            yield from (h for h in child.named_children if h.type == "extends_clause")


def _dfs_postorder(nodes: list, edges: dict) -> list:
    visited: set = set()
    order: list = []
    for start in nodes:
        if start in visited:
            continue
        stack = [(start, False)]
        while stack:
            node, done = stack.pop()
            if done:
                order.append(node)
                continue
            if node in visited:
                continue
            visited.add(node)
            stack.append((node, True))
            stack.extend((t, False) for t in edges.get(node, ()) if t not in visited)
    return order


def _kosaraju_sccs_rev_topo(nodes: list, edges: dict) -> list[list]:
    """Compute SCCs in reverse topological order (sinks first) in O(V + E)."""
    order = _dfs_postorder(nodes, edges)
    rev_edges: dict = defaultdict(list)
    for src, targets in edges.items():
        for dst in targets:
            rev_edges[dst].append(src)
    visited: set = set()
    sccs: list[list] = []
    for start in reversed(order):
        if start in visited:
            continue
        comp: list = []
        stack = [start]
        visited.add(start)
        while stack:
            curr = stack.pop()
            comp.append(curr)
            for nxt in rev_edges.get(curr, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        sccs.append(comp)
    sccs.reverse()
    return sccs


def _merge_scc_values(comp: list, edges: dict, own_values: dict, resolved: dict) -> frozenset:
    own_sets = [s for node in comp if (s := own_values.get(node))]
    ext_sets = [resolved[t] for n in comp for t in edges.get(n, ()) if resolved.get(t)]
    if not own_sets and len(ext_sets) <= 1:
        return ext_sets[0] if ext_sets else frozenset()
    return frozenset().union(*own_sets, *ext_sets)


def propagate_graph_values(
    nodes, edges: dict, own_values: dict, own_flags: set
) -> tuple[dict, set]:
    """Propagate value sets and boolean flags across a directed graph in O(V + E)."""
    all_nodes = list(dict.fromkeys([*nodes, *edges, *own_values, *own_flags]))
    resolved_vals: dict = {}
    resolved_flags: set = set()
    for comp in _kosaraju_sccs_rev_topo(all_nodes, edges):
        scc_val = _merge_scc_values(comp, edges, own_values, resolved_vals)
        scc_flag = any(n in own_flags for n in comp) or any(
            t in resolved_flags for n in comp for t in edges.get(n, ())
        )
        for node in comp:
            resolved_vals[node] = scc_val
            if scc_flag:
                resolved_flags.add(node)
    return resolved_vals, resolved_flags


def _member_prop_name(node, source: bytes) -> str:
    prop = node.child_by_field_name("property")
    return _text(prop, source) if prop is not None and prop.type == "property_identifier" else ""


@dataclass
class TsFileClassContext:
    source: bytes
    node_scopes: dict[int, _LexScope]
    node_owners: dict[int, ClassRef | None]
    local_classes: set[ClassRef]
    class_bases: dict[ClassRef, frozenset[ClassRef]]
    unknown_base_classes: set[ClassRef]
    binding_classes: dict[BindingKey, frozenset[ClassRef]]
    unknown_bindings: set[BindingKey]
    binding_returns: dict[BindingKey, frozenset[ClassRef]]
    unknown_returns: set[BindingKey]
    binding_ctors: dict[BindingKey, frozenset[ClassRef]]
    unknown_ctors: set[BindingKey]
    namespace_imports: dict[BindingKey, str] = field(default_factory=dict)
    imported_bindings: dict[BindingKey, tuple[str, str]] = field(default_factory=dict)
    private_local_classes: frozenset[ClassRef] = frozenset()
    local_private_member_names: frozenset[str] = frozenset()
    top_level_bindings: dict[str, BindingKey] = field(default_factory=dict)
    _ancestor_cache: dict[ClassRef, frozenset[ClassRef]] = field(
        default_factory=dict, repr=False
    )

    @staticmethod
    def resolve_name(scope: _LexScope | None, name: str) -> BindingKey | None:
        curr = scope
        while curr is not None:
            if (key := curr.bindings.get(name)) is not None:
                return key
            curr = curr.parent
        return None

    def iter_ancestors(self, cls_ref: ClassRef):
        """Yield ``cls_ref`` and its transitive bases on demand without O(N^2) precomputation."""
        seen: set[ClassRef] = set()
        stack = [cls_ref]
        while stack:
            curr = stack.pop()
            if curr in seen:
                continue
            seen.add(curr)
            yield curr
            bases = self.class_bases.get(curr)
            if bases:
                stack.extend(bases)

    def ancestors_of(self, cls_ref: ClassRef) -> frozenset[ClassRef]:
        if cls_ref not in self.class_bases:
            return frozenset({cls_ref})
        cached = self._ancestor_cache.get(cls_ref)
        if cached is None:
            cached = frozenset(self.iter_ancestors(cls_ref))
            self._ancestor_cache[cls_ref] = cached
        return cached

    def _resolve_namespace_member(self, expr, scope: _LexScope | None) -> ClassRef | None:
        obj = _unwrap_expr(expr.child_by_field_name("object"))
        prop = _member_prop_name(expr, self.source)
        if obj is None or obj.type != "identifier" or not prop:
            return None
        obj_key = self.resolve_name(scope, _text(obj, self.source))
        if obj_key is None:
            return None
        spec = self.namespace_imports.get(obj_key)
        return ("imp", spec, prop) if spec else None

    def _resolve_new_expr(self, expr, scope: _LexScope | None) -> tuple[frozenset[ClassRef], bool]:
        ctor = _unwrap_expr(expr.child_by_field_name("constructor"))
        if ctor is None:
            return frozenset(), True
        if ctor.type == "identifier" and (ctor_name := _text(ctor, self.source)):
            key = self.resolve_name(scope, ctor_name)
            if key is None:
                return frozenset({("ext", ctor_name)}), False
            ctors = self.binding_ctors.get(key, frozenset())
            return ctors, (key in self.unknown_ctors or not ctors)
        if ctor.type == "member_expression" and (name := _member_prop_name(ctor, self.source)):
            imp_ref = self._resolve_namespace_member(ctor, scope)
            return frozenset({imp_ref or ("ext", name)}), False
        return frozenset(), True

    def _resolve_call_expr(self, expr, scope: _LexScope | None) -> tuple[frozenset[ClassRef], bool]:
        callee = _unwrap_expr(expr.child_by_field_name("function"))
        if callee is not None and callee.type == "identifier" and (name := _text(callee, self.source)):
            key = self.resolve_name(scope, name)
            if key is not None:
                return self.binding_returns.get(key, frozenset()), key in self.unknown_returns
        return frozenset(), True

    def _resolve_leaf(self, expr, owner_ref: ClassRef | None) -> tuple[frozenset[ClassRef], bool]:
        scope = self.node_scopes.get(expr.id)
        if expr.type == "this":
            owner = owner_ref if owner_ref is not None else self.node_owners.get(expr.id)
            if owner is None:
                return frozenset(), True
            return frozenset({owner}), False
        if expr.type == "identifier":
            name = _text(expr, self.source)
            key = self.resolve_name(scope, name) if name else None
            if key is None:
                return frozenset(), True
            return self.binding_classes.get(key, frozenset()), key in self.unknown_bindings
        if expr.type == "new_expression":
            return self._resolve_new_expr(expr, scope)
        if expr.type == "call_expression":
            return self._resolve_call_expr(expr, scope)
        if expr.type in {"null", "undefined"}:
            return frozenset(), False
        return frozenset(), True

    def resolve_expr(self, node, owner_ref: ClassRef | None = None) -> tuple[frozenset[ClassRef], bool]:
        classes: set[ClassRef] = set()
        is_unknown = False
        pending = [node]
        steps = 0
        while pending:
            steps += 1
            if steps > _MAX_EXPR_STEPS:
                return frozenset(classes), True
            expr = _unwrap_expr(pending.pop())
            if expr is None:
                is_unknown = True
                continue
            children, expanded = _expand_compound_expr(expr, self.source)
            if expanded:
                pending.extend(children)
                continue
            part, unk = self._resolve_leaf(expr, owner_ref)
            classes.update(part)
            is_unknown = is_unknown or unk
        return frozenset(classes), is_unknown
