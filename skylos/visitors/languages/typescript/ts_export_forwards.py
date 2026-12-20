"""Module-level export forwarding and alias extraction for TS/JS files."""

from __future__ import annotations

from collections import defaultdict

from skylos.core.js_ast import (
    call_arguments,
    is_type_only,
    iter_import_clause_bindings,
    string_literal_value,
)

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core_scopes import is_js_identifier
from .ts_private_graph import (
    _CLASS_NODES,
    _expand_expr_leaves,
    _unwrap_expr,
    anon_class_name,
    propagate_graph_values,
)

_FAST_EXPORT_MARKERS = (b"export", b"exports")
_LOCAL_DECL_NODES = frozenset(
    {
        "class_declaration",
        "abstract_class_declaration",
        "function_declaration",
        "generator_function_declaration",
    }
)


def _static_prop_name(node, source: bytes) -> str | None:
    if node is None:
        return None
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        if prop is not None and prop.type == "property_identifier":
            return _js_unescape(_text(prop, source))
        return None
    if node.type == "subscript_expression":
        idx = _unwrap_expr(node.child_by_field_name("index"))
        if idx is not None and idx.type == "string":
            raw = string_literal_value(source, idx)
            return _js_unescape(raw) if raw is not None else None
    return None


def _pattern_key_name(key_node, source: bytes) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        return _js_unescape(_text(key_node, source))
    if key_node.type == "string":
        raw = string_literal_value(source, key_node)
        return _js_unescape(raw) if raw is not None else None
    return None


def _destructured_pair_entry(child, source: bytes) -> tuple[str, str] | None:
    prop = _pattern_key_name(child.child_by_field_name("key"), source)
    val = child.child_by_field_name("value")
    if prop and val is not None and val.type == "identifier":
        local = _text(val, source)
        return (local, prop) if local else None
    return None


def _destructured_entries(pattern, source: bytes) -> list[tuple[str, str]]:
    if pattern is None or pattern.type != "object_pattern":
        return []
    entries: list[tuple[str, str]] = []
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            if name := _text(child, source):
                entries.append((name, name))
        elif child.type == "pair_pattern":
            if (entry := _destructured_pair_entry(child, source)) is not None:
                entries.append(entry)
    return entries


def _cjs_member_path(node, source: bytes) -> tuple[str, ...] | None:
    parts: list[str] = []
    curr = _unwrap_expr(node)
    for _ in range(4):
        if curr is None:
            return None
        if curr.type == "identifier":
            return (_text(curr, source), *reversed(parts))
        prop = _static_prop_name(curr, source)
        if not prop or not is_js_identifier(prop):
            return None
        parts.append(prop)
        curr = _unwrap_expr(curr.child_by_field_name("object"))
    return None


def _cjs_target_name(left, source: bytes) -> str | None:
    path = _cjs_member_path(left, source)
    if path == ("module", "exports"):
        return "default"
    if path is not None and len(path) == 3 and path[:2] == ("module", "exports"):
        return path[2]
    if path is not None and len(path) == 2 and path[0] == "exports":
        return path[1]
    return None


def _unwrap_cjs_chain(expr, source: bytes) -> tuple[list[str], object | None]:
    targets: list[str] = []
    curr = _unwrap_expr(expr)
    while curr is not None and curr.type == "assignment_expression":
        target = _cjs_target_name(curr.child_by_field_name("left"), source)
        if target is not None:
            targets.append(target)
        curr = _unwrap_expr(curr.child_by_field_name("right"))
    return targets, curr


def _export_spec_name(node, source: bytes) -> str:
    if node.type == "string":
        raw = string_literal_value(source, node)
        if raw and is_js_identifier(raw):
            return raw
    return _text(node, source)


def _class_expr_name(node, source: bytes) -> str:
    inner = node.child_by_field_name("name")
    return _text(inner, source) if inner is not None else anon_class_name(node)


class _ModuleForwardExtractor:
    def __init__(self, root_node, source: bytes, is_shadowed_require=None) -> None:
        self.root = root_node
        self.source = source
        self._is_shadowed_require = is_shadowed_require
        self.top_names: set[str] = set()
        self.own_targets: dict[str, set[tuple]] = defaultdict(set)
        self.own_ns: dict[str, set[str]] = defaultdict(set)
        self.alias_edges: dict[str, set[str]] = defaultdict(set)
        self.member_edges: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self.opaque_bindings: set[str] = set()
        self.local_decls: set[str] = set()
        self.resolved_targets: dict[str, frozenset[tuple]] = {}
        self.resolved_ns: dict[str, frozenset[str]] = {}
        self.resolved_opaque: set[str] = set()

    def _require_specifier(self, expr) -> str | None:
        expr = _unwrap_expr(expr)
        if expr is None or expr.type != "call_expression":
            return None
        fn = _unwrap_expr(expr.child_by_field_name("function"))
        if fn is None or fn.type != "identifier" or _text(fn, self.source) != "require":
            return None
        if self._is_shadowed_require is not None:
            if self._is_shadowed_require(fn):
                return None
        elif "require" in self.top_names:
            return None
        args = call_arguments(expr.child_by_field_name("arguments"))
        if len(args) != 1:
            return None
        return string_literal_value(self.source, _unwrap_expr(args[0]))

    def _bind_import_clause(self, clause, src: str) -> None:
        for item in iter_import_clause_bindings(self.source, clause):
            if item.type_only or not item.local:
                continue
            self.top_names.add(item.local)
            if item.kind == "namespace":
                self.own_ns[item.local].add(src)
            elif item.kind in {"named", "default"} and item.imported:
                self.own_targets[item.local].add(("imp", src, item.imported))

    def _collect_import_stmt(self, stmt) -> None:
        if is_type_only(stmt):
            return
        req_clause = next((c for c in stmt.named_children if c.type == "import_require_clause"), None)
        if req_clause is not None:
            self._collect_import_require(req_clause)
            return
        src = string_literal_value(self.source, stmt.child_by_field_name("source"))
        if not src:
            return
        for child in stmt.named_children:
            if child.type == "import_clause":
                self._bind_import_clause(child, src)

    def _collect_import_require(self, node) -> None:
        ident = next((c for c in node.named_children if c.type == "identifier"), None)
        src = string_literal_value(self.source, node.child_by_field_name("source"))
        if ident is None or not src or not (local := _text(ident, self.source)):
            return
        self.top_names.add(local)
        self.own_targets[local].add(("imp", src, "default"))
        self.own_ns[local].add(src)

    def _bind_expr_leaf(self, local: str, leaf) -> None:
        if leaf.type == "identifier" and (rhs := _text(leaf, self.source)):
            self.alias_edges[local].add(rhs)
            return
        if leaf.type in _CLASS_NODES:
            cname = _class_expr_name(leaf, self.source)
            self.local_decls.add(cname)
            self.own_targets[local].add(("local_class", cname))
            return
        if (req_spec := self._require_specifier(leaf)) is not None:
            self.own_targets[local].add(("imp", req_spec, "default"))
            self.own_ns[local].add(req_spec)
            return
        if leaf.type in {"member_expression", "subscript_expression"}:
            self._bind_member_leaf(local, leaf)
            return
        if leaf.type not in {"null", "undefined"}:
            self.opaque_bindings.add(local)

    def _bind_member_leaf(self, local: str, leaf) -> None:
        prop = _static_prop_name(leaf, self.source)
        obj = _unwrap_expr(leaf.child_by_field_name("object"))
        if not prop or obj is None:
            self.opaque_bindings.add(local)
            return
        if (req_spec := self._require_specifier(obj)) is not None:
            self.own_targets[local].add(("imp", req_spec, prop))
            return
        if obj.type == "identifier" and (obj_name := _text(obj, self.source)):
            self.member_edges[local].add((obj_name, prop))
            return
        self.opaque_bindings.add(local)

    def _record_binding_rhs(self, local: str, value) -> None:
        leaves, hit_unknown = _expand_expr_leaves(value, self.source)
        if hit_unknown or not leaves:
            self.opaque_bindings.add(local)
        for leaf in leaves:
            self._bind_expr_leaf(local, leaf)

    def _record_destructured_var(self, pattern, value) -> None:
        req_spec = self._require_specifier(value)
        obj_name = _text(value, self.source) if value.type == "identifier" else ""
        for local, prop in _destructured_entries(pattern, self.source):
            self.top_names.add(local)
            if req_spec is not None:
                self.own_targets[local].add(("imp", req_spec, prop))
            elif obj_name:
                self.member_edges[local].add((obj_name, prop))
            else:
                self.opaque_bindings.add(local)

    def _record_declarator(self, decl) -> None:
        pattern = decl.child_by_field_name("name")
        value = _unwrap_expr(decl.child_by_field_name("value"))
        if pattern is None:
            return
        if pattern.type == "identifier":
            if local := _text(pattern, self.source):
                self.top_names.add(local)
                if value is not None:
                    self._record_binding_rhs(local, value)
            return
        if pattern.type == "object_pattern" and value is not None:
            self._record_destructured_var(pattern, value)

    def _record_top_decl(self, node) -> None:
        ntype = node.type
        if ntype in _LOCAL_DECL_NODES:
            if (name_node := node.child_by_field_name("name")) is not None:
                if name := _text(name_node, self.source):
                    self.top_names.add(name)
                    self.local_decls.add(name)
                    self.own_targets[name].add(("local", name))
        elif ntype in {"lexical_declaration", "variable_declaration"}:
            for child in node.named_children:
                if child.type == "variable_declarator":
                    self._record_declarator(child)
        elif ntype == "import_statement":
            self._collect_import_stmt(node)
        elif ntype == "import_require_clause":
            self._collect_import_require(node)

    def _collect_top_bindings(self) -> None:
        for stmt in self.root.named_children:
            if stmt.type == "export_statement":
                decl = stmt.child_by_field_name("declaration")
                if decl is not None:
                    self._record_top_decl(decl)
                continue
            if stmt.type == "expression_statement":
                self._record_top_reassignment(stmt)
                continue
            self._record_top_decl(stmt)

    def _record_top_reassignment(self, stmt) -> None:
        expr = next((c for c in stmt.named_children if c.type != "comment"), None)
        expr = _unwrap_expr(expr)
        if expr is None or expr.type != "assignment_expression":
            return
        left = _unwrap_expr(expr.child_by_field_name("left"))
        if left is not None and left.type == "identifier" and (name := _text(left, self.source)):
            self._record_binding_rhs(name, expr.child_by_field_name("right"))

    def _propagate_bindings(self) -> None:
        nodes = (
            self.top_names
            | set(self.alias_edges)
            | set(self.member_edges)
            | set(self.own_targets)
            | set(self.own_ns)
            | self.opaque_bindings
        )
        self.resolved_ns, _ = propagate_graph_values(nodes, self.alias_edges, self.own_ns, set())
        for local, members in self.member_edges.items():
            for obj_name, prop in members:
                specs = self.resolved_ns.get(obj_name)
                if specs:
                    self.own_targets[local].update(("imp", s, prop) for s in specs)
                else:
                    self.opaque_bindings.add(local)
        self.resolved_targets, self.resolved_opaque = propagate_graph_values(
            nodes, self.alias_edges, self.own_targets, self.opaque_bindings
        )

    def _eval_expr_targets(self, expr) -> tuple[set[tuple], set[str], bool]:
        leaves, hit_unknown = _expand_expr_leaves(expr, self.source)
        targets: set[tuple] = set()
        wildcards: set[str] = set()
        opaque = hit_unknown or not leaves
        for leaf in leaves:
            t_set, w_set, is_opq = self._eval_single_leaf(leaf)
            targets.update(t_set)
            wildcards.update(w_set)
            opaque = opaque or is_opq
        return targets, wildcards, opaque

    def _eval_single_leaf(self, leaf) -> tuple[set[tuple], set[str], bool]:
        if leaf.type in {"identifier", "shorthand_property_identifier"} and (
            name := _text(leaf, self.source)
        ):
            t_set = set(self.resolved_targets.get(name, ()))
            w_set = set(self.resolved_ns.get(name, ()))
            is_opq = name in self.resolved_opaque or (not t_set and not w_set)
            return t_set, w_set, is_opq
        if leaf.type in _CLASS_NODES:
            return {("local_class", _class_expr_name(leaf, self.source))}, set(), False
        if (req_spec := self._require_specifier(leaf)) is not None:
            return {("imp", req_spec, "default")}, {req_spec}, False
        if leaf.type in {"member_expression", "subscript_expression"}:
            return self._eval_member_leaf(leaf)
        if leaf.type in {"null", "undefined"}:
            return set(), set(), False
        return set(), set(), True

    def _eval_member_leaf(self, leaf) -> tuple[set[tuple], set[str], bool]:
        prop = _static_prop_name(leaf, self.source)
        obj = _unwrap_expr(leaf.child_by_field_name("object"))
        if not prop or obj is None:
            return set(), set(), True
        if (req_spec := self._require_specifier(obj)) is not None:
            return {("imp", req_spec, prop)}, set(), False
        if obj.type == "identifier" and (obj_name := _text(obj, self.source)):
            specs = self.resolved_ns.get(obj_name)
            if specs:
                return {("imp", s, prop) for s in specs}, set(), False
        return set(), set(), True

    def _emit_object_exports(self, obj_node, named: dict, opaque_out: set, declared: set) -> None:
        for child in obj_node.named_children:
            if child.type == "shorthand_property_identifier":
                prop = _text(child, self.source)
                if prop:
                    self._record_export_expr(prop, child, named, opaque_out, declared)
            elif child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                prop = _pattern_key_name(key_node, self.source)
                if prop and is_js_identifier(prop) and val_node is not None:
                    self._record_export_expr(prop, val_node, named, opaque_out, declared)

    def _record_export_expr(
        self,
        export_name: str,
        expr,
        named: dict[str, set[tuple]],
        opaque_out: set[str],
        declared: set[str],
        *,
        wildcards: set[str] | None = None,
    ) -> None:
        declared.add(export_name)
        unwrapped = _unwrap_expr(expr)
        if unwrapped is None or (
            unwrapped.type in _LOCAL_DECL_NODES and unwrapped.type not in _CLASS_NODES
        ):
            return
        targets, w_set, is_opq = self._eval_expr_targets(unwrapped)
        if targets:
            named[export_name].update(targets)
        if wildcards is not None and w_set:
            wildcards.update(w_set)
        if is_opq:
            opaque_out.add(export_name)

    def _collect_exported_var_pattern(self, pattern, named: dict, opaque_out: set, declared: set) -> None:
        if pattern is None:
            return
        if pattern.type == "identifier":
            name = _text(pattern, self.source)
            if name and name in self.resolved_targets:
                self._record_export_expr(name, pattern, named, opaque_out, declared)
            return
        if pattern.type != "object_pattern":
            return
        for local, _prop in _destructured_entries(pattern, self.source):
            if local not in self.resolved_targets:
                continue
            declared.add(local)
            named[local].update(self.resolved_targets[local])
            if local in self.resolved_opaque:
                opaque_out.add(local)

    def _collect_exported_var_decl(self, decl, named: dict, opaque_out: set, declared: set) -> None:
        for child in decl.named_children:
            if child.type == "variable_declarator":
                self._collect_exported_var_pattern(
                    child.child_by_field_name("name"), named, opaque_out, declared
                )

    def _collect_export_equals(self, stmt, named: dict, wildcards: set, opaque_out: set, declared: set) -> None:
        val = next((c for c in stmt.named_children if c.type != "comment"), None)
        unwrapped = _unwrap_expr(val) if val is not None else None
        if unwrapped is None:
            return
        if unwrapped.type == "object":
            self._emit_object_exports(unwrapped, named, opaque_out, declared)
        else:
            self._record_export_expr("default", unwrapped, named, opaque_out, declared, wildcards=wildcards)

    def _collect_esm_decl_export(self, stmt, decl, named: dict, opaque_out: set, declared: set) -> None:
        if decl.type in {"lexical_declaration", "variable_declaration"}:
            self._collect_exported_var_decl(decl, named, opaque_out, declared)
            return
        if decl.type in _CLASS_NODES and decl.child_by_field_name("name") is None:
            if any(c.type == "default" for c in stmt.children):
                self._record_export_expr("default", decl, named, opaque_out, declared)

    def _collect_esm_export(self, stmt, named: dict, wildcards: set, opaque_out: set, declared: set) -> None:
        if is_type_only(stmt) or stmt.child_by_field_name("source") is not None:
            return
        if (decl := stmt.child_by_field_name("declaration")) is not None:
            self._collect_esm_decl_export(stmt, decl, named, opaque_out, declared)
            return
        if any(c.type == "=" for c in stmt.children):
            self._collect_export_equals(stmt, named, wildcards, opaque_out, declared)
            return
        if any(c.type == "default" for c in stmt.children):
            if (val := stmt.child_by_field_name("value")) is not None:
                self._record_export_expr("default", val, named, opaque_out, declared)
            return
        self._collect_export_clause(stmt, named, opaque_out, declared)

    def _collect_export_specifier(self, spec, named: dict, opaque_out: set, declared: set) -> None:
        if spec.type != "export_specifier" or is_type_only(spec):
            return
        name_node = spec.child_by_field_name("name")
        if name_node is None or name_node.type != "identifier":
            return
        alias_node = spec.child_by_field_name("alias")
        export_name = (
            _export_spec_name(alias_node, self.source)
            if alias_node is not None
            else _text(name_node, self.source)
        )
        self._record_export_expr(export_name, name_node, named, opaque_out, declared)

    def _collect_export_clause(self, stmt, named: dict, opaque_out: set, declared: set) -> None:
        for child in stmt.named_children:
            if child.type == "export_clause":
                for spec in child.named_children:
                    self._collect_export_specifier(spec, named, opaque_out, declared)

    def _collect_cjs_export(self, stmt, named: dict, wildcards: set, opaque_out: set, declared: set) -> None:
        if {"module", "exports"} & self.top_names:
            return
        expr = next((c for c in stmt.named_children if c.type != "comment"), None)
        targets, rhs = _unwrap_cjs_chain(expr, self.source)
        if not targets or rhs is None:
            return
        if rhs.type == "object" and "default" in targets:
            self._emit_object_exports(rhs, named, opaque_out, declared)
            return
        for export_name in targets:
            w_target = wildcards if export_name == "default" else None
            self._record_export_expr(export_name, rhs, named, opaque_out, declared, wildcards=w_target)

    def extract(self) -> dict:
        self._collect_top_bindings()
        self._propagate_bindings()
        named: dict[str, set[tuple]] = defaultdict(set)
        wildcards: set[str] = set()
        opaque_out: set[str] = set()
        declared: set[str] = set()
        for stmt in self.root.named_children:
            if stmt.type == "export_statement":
                self._collect_esm_export(stmt, named, wildcards, opaque_out, declared)
            elif stmt.type == "expression_statement":
                self._collect_cjs_export(stmt, named, wildcards, opaque_out, declared)
        result: dict = {}
        if named:
            result["named"] = {k: sorted(v) for k, v in named.items()}
        if wildcards:
            result["wildcards"] = sorted(wildcards)
        if opaque_out:
            result["opaque"] = sorted(opaque_out)
        if declared:
            result["declared"] = sorted(declared)
        return result


def extract_module_export_forwards(root_node, source: bytes, *, is_shadowed_require=None) -> dict:
    """Extract forwarded ESM/CJS exports through imports, namespaces, and local aliases."""
    if root_node is None or not any(m in source for m in _FAST_EXPORT_MARKERS):
        return {}
    return _ModuleForwardExtractor(root_node, source, is_shadowed_require).extract()
