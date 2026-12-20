"""Graph propagation and AST expression helpers for TS private-member analysis."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from skylos.core.js_ast import string_literal_value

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

ClassRef = tuple[str, int, int, str] | tuple[str, str]
BindingKey = tuple[int, str]
ValNode = tuple[str, BindingKey]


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


def _expand_ref_set(
    refs: frozenset[ClassRef], ancestors_map: dict[ClassRef, frozenset[ClassRef]]
) -> frozenset[ClassRef]:
    if len(refs) <= 1:
        return ancestors_map.get(next(iter(refs)), refs) if refs else frozenset()
    return frozenset().union(*(ancestors_map.get(r, (r,)) for r in refs))


def _member_prop_name(node, source: bytes) -> str:
    prop = node.child_by_field_name("property")
    return _text(prop, source) if prop is not None and prop.type == "property_identifier" else ""


@dataclass
class TsFileClassContext:
    source: bytes
    node_scopes: dict[int, _LexScope]
    node_owners: dict[int, ClassRef | None]
    local_classes: set[ClassRef]
    class_ancestors_map: dict[ClassRef, frozenset[ClassRef]]
    unknown_base_classes: set[ClassRef]
    binding_classes: dict[BindingKey, frozenset[ClassRef]]
    unknown_bindings: set[BindingKey]
    binding_returns: dict[BindingKey, frozenset[ClassRef]]
    unknown_returns: set[BindingKey]
    binding_ctors: dict[BindingKey, frozenset[ClassRef]]
    unknown_ctors: set[BindingKey]

    @staticmethod
    def resolve_name(scope: _LexScope | None, name: str) -> BindingKey | None:
        curr = scope
        while curr is not None:
            if (key := curr.bindings.get(name)) is not None:
                return key
            curr = curr.parent
        return None

    def _resolve_new_expr(self, expr, scope: _LexScope | None) -> tuple[frozenset[ClassRef], bool]:
        ctor = _unwrap_expr(expr.child_by_field_name("constructor"))
        if ctor is None:
            return frozenset(), True
        if ctor.type == "identifier" and (ctor_name := _text(ctor, self.source)):
            key = self.resolve_name(scope, ctor_name)
            if key is None:
                return frozenset({("ext", ctor_name)}), False
            ctors = self.binding_ctors.get(key, frozenset())
            return _expand_ref_set(ctors, self.class_ancestors_map), (
                key in self.unknown_ctors or not ctors
            )
        if ctor.type == "member_expression" and (name := _member_prop_name(ctor, self.source)):
            return frozenset({("ext", name)}), False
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
            return self.class_ancestors_map.get(owner, frozenset({owner})), False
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
