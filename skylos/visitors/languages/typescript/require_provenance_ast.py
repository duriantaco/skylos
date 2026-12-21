"""Lexical scope and binding AST collection for CJS ``require`` provenance."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from skylos.core.js_ast import (
    call_arguments,
    is_type_only,
    iter_import_clause_bindings,
    string_literal_value,
)

from .ts_private_graph import _LexScope

_NODE_MODULE_SPECS = frozenset({"module", "node:module"})
_NODE_PATH_SPECS = frozenset(
    {"path", "node:path", "path/posix", "node:path/posix", "path/win32", "node:path/win32"}
)
_NODE_URL_SPECS = frozenset({"url", "node:url"})
_PATH_HELPER_NAMES = frozenset({"join", "resolve"})
_URL_HELPER_NAMES = frozenset({"pathToFileURL", "fileURLToPath"})
_TRACKED_MUTATED_PROPS = frozenset(
    {"createRequire", "join", "resolve", "pathToFileURL", "fileURLToPath", "posix", "win32"}
)
_FUNCTION_SCOPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "class_static_block",
    }
)
_BLOCK_SCOPES = frozenset(
    {
        "statement_block",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "switch_body",
        "class",
        "class_declaration",
        "abstract_class_declaration",
    }
)
_OUTER_DECL_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_NON_READ_PARENTS = frozenset(
    {
        "rest_pattern",
        "array_pattern",
        "object_pattern",
        "pair_pattern",
        "import_specifier",
        "namespace_import",
        "import_clause",
        "import_require_clause",
        "import_alias",
        "labeled_statement",
        "break_statement",
        "continue_statement",
    }
)
BindingKey = tuple[int, str]


@dataclass
class BindingInfo:
    key: BindingKey
    scope_node_id: int
    kind: str = "other"
    init_expr: object | None = None
    init_span: tuple[int, int] | None = None
    destructured_from: tuple[object, str] | None = None
    fn_node: object | None = None
    param_info: tuple[object, int, object | None, str] | None = None
    reassigned: bool = False
    reassigned_rhs: list[object | None] = field(default_factory=list)
    exported: bool = False
    prop_mutations: list[tuple[str | None, object]] = field(default_factory=list)


def resolve_scope_name(scope: _LexScope | None, name: str) -> BindingKey | None:
    curr = scope
    while curr is not None:
        if (key := curr.bindings.get(name)) is not None:
            return key
        curr = curr.parent
    return None


def _hoist_var_scope(scope: _LexScope) -> _LexScope:
    curr = scope
    while curr.parent is not None and not curr.is_function:
        curr = curr.parent
    return curr


def unwrap_expr(node):
    from .core import _unwrap_expr_wrappers

    return _unwrap_expr_wrappers(node)


def ident_text(core, node) -> str:
    text = core._get_text(node)
    if "\\" in text:
        from .build_configs import _js_unescape

        return _js_unescape(text)
    return text


def static_prop(core, node) -> str | None:
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return ident_text(core, prop) if prop is not None and prop.type == "property_identifier" else None
    if node.type == "subscript_expression":
        return core._static_subscript_string(node.child_by_field_name("index"))
    return None


def _pair_pattern_entry(core, child) -> tuple[object, str] | None:
    key_node = child.child_by_field_name("key")
    val_node = child.child_by_field_name("value")
    if key_node is None or val_node is None or val_node.type != "identifier":
        return None
    if key_node.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        prop = core._get_text(key_node)
    else:
        prop = core._static_string_literal(key_node)
    return (val_node, prop) if prop else None


def _object_pattern_entries(core, pattern) -> list[tuple[object, str]]:
    if pattern is None or pattern.type != "object_pattern":
        return []
    entries: list[tuple[object, str]] = []
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            entries.append((child, core._get_text(child)))
        elif child.type == "pair_pattern":
            if (entry := _pair_pattern_entry(core, child)) is not None:
                entries.append(entry)
    return entries


_LHS_NON_READ_FIELDS = {
    "variable_declarator": "name",
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "required_parameter": "pattern",
    "optional_parameter": "pattern",
    "assignment_pattern": "left",
    "member_expression": "property",
}
_DECL_NON_READ_PARENTS = _OUTER_DECL_NODES | {
    "function_expression",
    "generator_function",
    "class",
    "catch_clause",
}


def is_ident_read(node) -> bool:
    if node.type == "shorthand_property_identifier":
        return True
    parent = node.parent
    if parent is None or parent.type in _NON_READ_PARENTS:
        return False
    ptype = parent.type
    if (field := _LHS_NON_READ_FIELDS.get(ptype)) is not None:
        return parent.child_by_field_name(field) != node
    if ptype in _DECL_NON_READ_PARENTS:
        return (
            parent.child_by_field_name("name") != node
            and parent.child_by_field_name("parameter") != node
        )
    if ptype == "for_in_statement" and parent.child_by_field_name("left") == node:
        return parent.child_by_field_name("kind") is None
    return True


def enclosing_direct_call(node):
    curr = node
    while curr.parent is not None and curr.parent.type == "parenthesized_expression":
        curr = curr.parent
    parent = curr.parent
    if (
        parent is not None
        and parent.type == "call_expression"
        and parent.child_by_field_name("function") == curr
    ):
        return parent
    return None


def _first_non_comment(node):
    return next((c for c in node.named_children if c.type != "comment"), None)


def iter_return_exprs(core, fn_node):
    body = fn_node.child_by_field_name("body")
    if body is None:
        return
    if fn_node.type == "arrow_function" and body.type != "statement_block":
        yield body
        return
    stop = _FUNCTION_SCOPES | {"class", "class_declaration", "abstract_class_declaration"}
    stack = list(reversed(body.named_children))
    while stack:
        node = stack.pop()
        if node.type in stop or core._in_dead_branch(node):
            continue
        if node.type == "return_statement":
            if (val := _first_non_comment(node)) is not None:
                yield val
            continue
        stack.extend(reversed(node.named_children))


class RequireScopeCollector:
    """Collect lexical scopes, bindings, reassignments, and reads for require analysis."""

    def __init__(self, core) -> None:
        self.core = core
        self.next_id = 0
        self.scope_node_ids: dict[int, int] = {}
        self.node_scopes: dict[int, _LexScope] = {}
        self.bindings: dict[BindingKey, BindingInfo] = {}
        self.fn_owner_key: dict[int, BindingKey] = {}
        self.node_enclosing_fn: dict[int, object | None] = {}
        self.nodes: list = []
        self.reads_by_key: dict[BindingKey, list] = defaultdict(list)
        self.direct_module_mutations: dict[
            str, list[tuple[object, str | None, object]]
        ] = defaultdict(list)

    def _new_scope(self, parent: _LexScope | None, *, is_function: bool, node_id: int) -> _LexScope:
        scope = _LexScope(self.next_id, parent, is_function)
        self.scope_node_ids[scope.scope_id] = node_id
        self.next_id += 1
        return scope

    def _bind(self, scope: _LexScope, name: str, kind: str = "other") -> BindingInfo:
        existing = scope.bindings.get(name)
        if existing is not None:
            info = self.bindings[existing]
            info.reassigned = True
            info.reassigned_rhs.append(None)
            return info
        key = (scope.scope_id, name)
        scope.bindings[name] = key
        info = BindingInfo(key=key, scope_node_id=self.scope_node_ids[scope.scope_id], kind=kind)
        self.bindings[key] = info
        return info

    def _bind_pattern(self, scope: _LexScope, pattern, kind: str = "other") -> None:
        from .core import _pattern_bound_identifiers

        if pattern is None:
            return
        for ident in _pattern_bound_identifiers(pattern):
            self._bind(scope, self.core._get_text(ident), kind)

    def _record_param_pattern(self, fn_node, fn_scope, pat, idx: int, default, pat_fn) -> None:
        if pat is None:
            return
        if pat.type == "identifier":
            info = self._bind(fn_scope, self.core._get_text(pat), "param")
            info.param_info = (fn_node, idx, default, "direct")
            return
        pkind = "rest" if pat.type == "rest_pattern" else "destructured"
        for ident in pat_fn(pat):
            info = self._bind(fn_scope, self.core._get_text(ident), "param")
            info.param_info = (fn_node, idx, None if pkind == "rest" else default, pkind)

    def _bind_fn_params(self, fn_node, fn_scope: _LexScope) -> None:
        from .core import _pattern_bound_identifiers

        params = fn_node.child_by_field_name("parameters")
        if params is None:
            single = fn_node.child_by_field_name("parameter")
            if single is not None and single.type == "identifier":
                info = self._bind(fn_scope, self.core._get_text(single), "param")
                info.param_info = (fn_node, 0, None, "direct")
            return
        idx = 0
        for child in params.named_children:
            if child.type == "comment":
                continue
            if child.type in {"required_parameter", "optional_parameter"}:
                pat = child.child_by_field_name("pattern")
                default = child.child_by_field_name("value")
            elif child.type == "assignment_pattern":
                pat = child.child_by_field_name("left")
                default = child.child_by_field_name("right")
            else:
                pat, default = child, None
            self._record_param_pattern(fn_node, fn_scope, pat, idx, default, _pattern_bound_identifiers)
            idx += 1

    def _enter_scope(self, node, outer: _LexScope) -> _LexScope:
        ntype = node.type
        if ntype in _FUNCTION_SCOPES:
            fn_scope = self._new_scope(outer, is_function=True, node_id=node.id)
            if ntype in {"function_expression", "generator_function"}:
                if (name_node := node.child_by_field_name("name")) is not None:
                    info = self._bind(fn_scope, self.core._get_text(name_node), "function")
                    info.fn_node = node
            self._bind_fn_params(node, fn_scope)
            return fn_scope
        if ntype in _BLOCK_SCOPES:
            parent = node.parent
            fn_body = bool(
                parent is not None
                and parent.type in _FUNCTION_SCOPES
                and parent.child_by_field_name("body") == node
            )
            blk = self._new_scope(outer, is_function=fn_body, node_id=node.id)
            if ntype == "class" and (name_node := node.child_by_field_name("name")) is not None:
                self._bind(blk, self.core._get_text(name_node), "class")
            elif ntype == "catch_clause":
                self._bind_pattern(blk, node.child_by_field_name("parameter"))
            return blk
        return outer

    @staticmethod
    def _classify_named_import(src: str, imported: str | None) -> str:
        if src in _NODE_MODULE_SPECS and imported == "createRequire":
            return "import_create_require"
        if src in _NODE_PATH_SPECS and imported in _PATH_HELPER_NAMES:
            return f"import_path_{imported}"
        if src in _NODE_URL_SPECS and imported in _URL_HELPER_NAMES:
            return "import_url_passthrough"
        return "import"

    @classmethod
    def _classify_import_binding(cls, src: str | None, item, type_stmt: bool) -> str:
        if type_stmt or item.type_only or src is None:
            return "import"
        if item.kind in {"default", "namespace"}:
            return cls._builtin_mod_import_kind(src)
        if item.kind == "named":
            return cls._classify_named_import(src, item.imported)
        return "import"

    @staticmethod
    def _builtin_mod_import_kind(src: str | None) -> str:
        if src in _NODE_MODULE_SPECS:
            return "import_node_module"
        if src in _NODE_PATH_SPECS:
            return "import_node_path"
        if src in _NODE_URL_SPECS:
            return "import_node_url"
        return "import"

    def _record_import_require_clause(self, clause, outer: _LexScope, type_stmt: bool) -> None:
        ident = next((c for c in clause.named_children if c.type == "identifier"), None)
        if ident is None:
            return
        src = string_literal_value(self.core.source, clause.child_by_field_name("source"))
        kind = "import" if type_stmt else self._builtin_mod_import_kind(src)
        self._bind(outer, self.core._get_text(ident), kind)

    def _record_import_stmt(self, stmt, outer: _LexScope) -> None:
        type_stmt = is_type_only(stmt)
        req_clause = next((c for c in stmt.named_children if c.type == "import_require_clause"), None)
        if req_clause is not None:
            self._record_import_require_clause(req_clause, outer, type_stmt)
            return
        src = string_literal_value(self.core.source, stmt.child_by_field_name("source"))
        for child in stmt.named_children:
            if child.type != "import_clause":
                continue
            for item in iter_import_clause_bindings(self.core.source, child):
                if item.local:
                    self._bind(outer, item.local, self._classify_import_binding(src, item, type_stmt))

    def _bind_ident_var(self, target: _LexScope, pattern, value, node, is_exported: bool) -> None:
        info = self._bind(target, self.core._get_text(pattern), "var")
        info.exported = info.exported or is_exported
        if info.reassigned:
            return
        info.init_expr = value
        info.init_span = (node.start_byte, node.end_byte)
        unwrapped = unwrap_expr(value)
        if unwrapped is not None and unwrapped.type in _FUNCTION_SCOPES:
            info.fn_node = unwrapped
            self.fn_owner_key[unwrapped.id] = info.key

    def _record_var_decl(self, node, scope: _LexScope) -> None:
        from .core import _pattern_bound_identifiers

        parent = node.parent
        target = _hoist_var_scope(scope) if (parent is not None and parent.type == "variable_declaration") else scope
        pattern = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        is_exported = bool(
            parent is not None
            and parent.parent is not None
            and parent.parent.type == "export_statement"
        )
        if pattern is None:
            return
        if pattern.type == "identifier":
            self._bind_ident_var(target, pattern, value, node, is_exported)
        elif pattern.type == "object_pattern" and value is not None:
            self._bind_object_destructured(target, pattern, value, node, is_exported, _pattern_bound_identifiers)
        else:
            self._bind_pattern(target, pattern)

    def _bind_object_destructured(
        self, target: _LexScope, pattern, value, decl_node, is_exported: bool, pat_fn
    ) -> None:
        entries = _object_pattern_entries(self.core, pattern)
        matched = {ident.id for ident, _ in entries}
        for ident, prop in entries:
            info = self._bind(target, self.core._get_text(ident), "var")
            info.exported = info.exported or is_exported
            if not info.reassigned:
                info.destructured_from = (value, prop)
                info.init_span = (decl_node.start_byte, decl_node.end_byte)
        for ident in pat_fn(pattern):
            if ident.id not in matched:
                info = self._bind(target, self.core._get_text(ident), "other")
                info.exported = info.exported or is_exported

    def _record_outer_decl(self, node, outer: _LexScope) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        kind = "function" if "function" in node.type else "class"
        info = self._bind(outer, self.core._get_text(name_node), kind)
        if node.parent is not None and node.parent.type == "export_statement":
            info.exported = True
        if kind == "function" and not info.reassigned:
            info.fn_node = node
            self.fn_owner_key[node.id] = info.key

    def _record_misc_binding(self, node, outer: _LexScope, scope: _LexScope) -> None:
        if node.type == "import_alias":
            ident = next((c for c in node.named_children if c.type == "identifier"), None)
            if ident is not None:
                self._bind(outer, self.core._get_text(ident), "import")
            return
        if node.type == "for_in_statement":
            kind = node.child_by_field_name("kind")
            if kind is not None:
                owner = _hoist_var_scope(scope) if kind.type == "var" else scope
                self._bind_pattern(owner, node.child_by_field_name("left"))

    def _record_node(self, node, outer: _LexScope, scope: _LexScope) -> None:
        ntype = node.type
        if ntype in _OUTER_DECL_NODES:
            self._record_outer_decl(node, outer)
        elif ntype == "variable_declarator":
            self._record_var_decl(node, scope)
        elif ntype == "import_statement":
            self._record_import_stmt(node, outer)
        else:
            self._record_misc_binding(node, outer, scope)

    def _record_reassignment(self, node, target, pat_fn) -> None:
        rhs = node.child_by_field_name("right") if node.type == "assignment_expression" else None
        for ident in pat_fn(target):
            key = resolve_scope_name(self.node_scopes.get(ident.id), self.core._get_text(ident))
            if key is not None and (info := self.bindings.get(key)) is not None:
                info.reassigned = True
                info.reassigned_rhs.append(rhs if target.type == "identifier" else None)

    def _mark_export_specifier(self, node) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None or name_node.type != "identifier":
            return
        key = resolve_scope_name(self.node_scopes.get(name_node.id), self.core._get_text(name_node))
        if key is not None and (info := self.bindings.get(key)) is not None:
            info.exported = True

    def _scan_reads_and_writes(self) -> None:
        from .core import _pattern_bound_identifiers
        from .core_scopes import _reassignment_target
        from .require_provenance_mutations import PropMutationRecorder

        recorder = PropMutationRecorder(self)
        for node in self.nodes:
            if self.core._in_dead_branch(node):
                continue
            if node.type == "export_specifier":
                self._mark_export_specifier(node)
            recorder.record(node)
            if (target := _reassignment_target(node)) is not None:
                self._record_reassignment(node, target, _pattern_bound_identifiers)
            if node.type in {"identifier", "shorthand_property_identifier"} and is_ident_read(node):
                key = resolve_scope_name(self.node_scopes.get(node.id), self.core._get_text(node))
                if key is not None:
                    self.reads_by_key[key].append(node)

    def collect(self) -> None:
        root = self.core.root_node
        root_scope = self._new_scope(None, is_function=True, node_id=root.id)
        stack: list[tuple[object, _LexScope, object | None]] = [(root, root_scope, None)]
        while stack:
            node, outer, enc_fn = stack.pop()
            scope = self._enter_scope(node, outer)
            self.node_scopes[node.id] = scope
            self.node_enclosing_fn[node.id] = enc_fn
            self.nodes.append(node)
            self._record_node(node, outer, scope)
            next_fn = node if node.type in _FUNCTION_SCOPES else enc_fn
            stack.extend((c, scope, next_fn) for c in reversed(node.named_children))
        self._scan_reads_and_writes()
