"""Lexical scope construction, destructuring patterns, and alias propagation."""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import node_text, string_literal_value

_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_BLOCKS = frozenset(
    {
        "statement_block",
        "catch_clause",
        "for_statement",
        "for_in_statement",
        "switch_body",
    }
)
_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }
)
_OUTER_DECL_TYPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
    }
)
_CLASS_SCOPE_TYPES = frozenset(
    {"class", "class_declaration", "abstract_class_declaration"}
)
_MAX_PATH_DEPTH = 32


@dataclass(eq=False)
class _Scope:
    parent: _Scope | None
    function: bool = False
    bindings: dict[str, list[_Binding]] = field(default_factory=dict)


@dataclass(eq=False)
class _Binding:
    node: object
    scope: _Scope
    value: object | None = None
    constant: bool = False
    namespace: str | None = None
    path: tuple[str, ...] = ()
    destructured_from: tuple[object, tuple[str, ...]] | None = None


def _pattern_names(pattern):
    if pattern is None:
        return
    stack = [pattern]
    while stack:
        node = stack.pop()
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            yield node
        elif node.type in {
            "pair_pattern",
            "assignment_pattern",
            "object_assignment_pattern",
        }:
            value = node.child_by_field_name("value") or node.child_by_field_name(
                "left"
            )
            if value is not None:
                stack.append(value)
        elif node.type in {"required_parameter", "optional_parameter"}:
            value = node.child_by_field_name("pattern")
            if value is not None:
                stack.append(value)
        elif node.type in {
            "formal_parameters",
            "array_pattern",
            "object_pattern",
            "rest_pattern",
        }:
            stack.extend(reversed(node.named_children))


def _unwrap(node):
    while node is not None and node.type in _WRAPPERS:
        node = next(
            (
                c
                for c in node.named_children
                if c.type
                not in {"type_identifier", "predefined_type", "type_arguments"}
            ),
            None,
        )
    return node


def _is_member_mutation(node) -> bool:
    owner = node.parent
    if owner is None:
        return False
    if (
        owner.type in {"assignment_expression", "augmented_assignment_expression"}
        and owner.child_by_field_name("left") == node
    ):
        return True
    if owner.type == "update_expression":
        return True
    return owner.type == "unary_expression" and any(
        c.type == "delete" for c in owner.children
    )


def _plain_string(source, node):
    if node is None:
        return None
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = node_text(source, node)
        value = raw[1:-1] if len(raw) >= 2 else None
    else:
        value = string_literal_value(source, node)
    if value is None:
        return None
    if "\\" not in value:
        return value
    from .build_configs import _js_unescape

    decoded = _js_unescape(value.replace("\r\n", "\n"))
    return decoded if "\\" not in decoded else None


def _static_member_key(node, source: bytes) -> str | None:
    key = node.child_by_field_name("property") or node.child_by_field_name("index")
    if key is None:
        return None
    if key.type == "property_identifier":
        return node_text(source, key)
    return _plain_string(source, _unwrap(key))


def _is_module_namespace(node):
    """A top-level ``namespace N {}`` (exported or not) with a plain name."""
    if node.type != "internal_module":
        return False
    name = node.child_by_field_name("name")
    if name is None or name.type != "identifier":
        return False
    parent = node.parent
    if parent is not None and parent.type == "export_statement":
        parent = parent.parent
    return parent is not None and parent.type == "program"


def _object_pattern_key(key, source: bytes) -> str | None:
    if key is None:
        return None
    if key.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        return node_text(source, key)
    if key.type == "string":
        return _plain_string(source, key)
    return None


def _object_pattern_pair_entries(
    child, source: bytes, prefix: tuple[str, ...]
) -> list[tuple[object | None, tuple[str, ...]]] | None:
    key_name = _object_pattern_key(child.child_by_field_name("key"), source)
    if key_name is None:
        return None
    val = child.child_by_field_name("value")
    sub_prefix = (*prefix, key_name)
    if val is None:
        return [(None, sub_prefix)]
    if val.type == "identifier":
        return [(val, sub_prefix)]
    if val.type == "object_pattern":
        return _object_pattern_entries(val, source, sub_prefix)
    return [(None, sub_prefix)]


def _object_pattern_child_entries(
    child, source: bytes, prefix: tuple[str, ...]
) -> list[tuple[object | None, tuple[str, ...]]] | None:
    if child.type == "shorthand_property_identifier_pattern":
        return [(child, (*prefix, node_text(source, child)))]
    if child.type == "object_assignment_pattern":
        key_name = _object_pattern_key(child.child_by_field_name("left"), source)
        return None if key_name is None else [(None, (*prefix, key_name))]
    if child.type == "pair_pattern":
        return _object_pattern_pair_entries(child, source, prefix)
    return None


def _object_pattern_entries(
    pattern, source: bytes, prefix: tuple[str, ...] = ()
) -> list[tuple[object | None, tuple[str, ...]]] | None:
    if len(prefix) >= 16:
        return None
    entries: list[tuple[object | None, tuple[str, ...]]] = []
    for child in pattern.named_children:
        if child.type == "comment":
            continue
        child_entries = _object_pattern_child_entries(child, source, prefix)
        if child_entries is None:
            return None
        entries.extend(child_entries)
    return entries


def _extract_member_segments(expr, source: bytes):
    current = _unwrap(expr)
    segments: list[str] = []
    while (
        current is not None
        and current.type in {"member_expression", "subscript_expression"}
        and len(segments) < _MAX_PATH_DEPTH
    ):
        if _is_member_mutation(current):
            return None, None
        seg = _static_member_key(current, source)
        if not seg:
            return None, None
        segments.append(seg)
        current = _unwrap(current.child_by_field_name("object"))
    return current, segments


def _resolve_member_chain_binding(expr, resolve, source: bytes):
    current, segments = _extract_member_segments(expr, source)
    if current is None or current.type != "identifier":
        return None
    origin = resolve(current)
    if origin is None or origin.namespace is None:
        return None
    tail = tuple(reversed(segments))
    if not origin.path and tail and tail[0] == "default":
        return None
    full_path = origin.path + tail
    if len(full_path) > _MAX_PATH_DEPTH:
        return None
    return origin.namespace, full_path


def _propagate_destructured_alias(binding: _Binding, resolve, source: bytes) -> bool:
    src_expr, rel_path = binding.destructured_from
    resolved = _resolve_member_chain_binding(src_expr, resolve, source)
    if resolved is None:
        return False
    ns, base_path = resolved
    if (not base_path and rel_path[0] == "default") or (
        len(base_path) + len(rel_path) > _MAX_PATH_DEPTH
    ):
        return False
    binding.namespace = ns
    binding.path = base_path + rel_path
    return True


def _propagate_single_alias(binding: _Binding, resolve, source: bytes) -> bool:
    if binding.namespace is not None or not binding.constant:
        return False
    if binding.value is not None:
        resolved = _resolve_member_chain_binding(binding.value, resolve, source)
        if resolved is None:
            return False
        binding.namespace, binding.path = resolved
        return True
    if binding.destructured_from is not None:
        return _propagate_destructured_alias(binding, resolve, source)
    return False


def _propagate_aliases(bindings: list[_Binding], resolve, source: bytes) -> None:
    for _ in range(min(len(bindings), _MAX_PATH_DEPTH)):
        changed = False
        for binding in bindings:
            if _propagate_single_alias(binding, resolve, source):
                changed = True
        if not changed:
            break


def _hoist_function_scope(scope: _Scope) -> _Scope:
    owner = scope
    while owner.parent is not None and not owner.function:
        owner = owner.parent
    return owner


def _declarator_destructured_paths(
    pattern, value, constant: bool, source: bytes
) -> dict[int, tuple[str, ...]]:
    if not constant or value is None or pattern is None or pattern.type != "object_pattern":
        return {}
    entries = _object_pattern_entries(pattern, source)
    if entries is None:
        return {}
    return {ident.id: rel_path for ident, rel_path in entries if ident is not None}


def _bind_variable_declarator(node, scope, bind, source: bytes) -> None:
    parent = node.parent
    constant = bool(parent and any(c.type == "const" for c in parent.children))
    owner = (
        _hoist_function_scope(scope)
        if parent is not None and parent.type == "variable_declaration"
        else scope
    )
    pattern = node.child_by_field_name("name")
    value = node.child_by_field_name("value")
    destructured = _declarator_destructured_paths(pattern, value, constant, source)
    for name in _pattern_names(pattern):
        rel = destructured.get(name.id)
        bind(
            owner,
            name,
            value=value if pattern.type == "identifier" else None,
            constant=constant,
            destructured_from=(value, rel) if rel is not None else None,
        )


def _bind_named_imports(
    node, scope, bind, source: bytes, include_named_imports: bool
) -> None:
    for spec in node.named_children:
        if spec.type != "import_specifier":
            continue
        name = spec.child_by_field_name("alias") or spec.child_by_field_name("name")
        if name is None:
            continue
        bind(
            scope,
            name,
            namespace=node_text(source, name) if include_named_imports else None,
        )


def _bind_import_clause(
    node, scope, bind, source: bytes, include_named_imports: bool
) -> None:
    for child in node.named_children:
        if child.type == "identifier":
            bind(
                scope,
                child,
                namespace=node_text(source, child) if include_named_imports else None,
            )
        elif child.type == "named_imports":
            _bind_named_imports(child, scope, bind, source, include_named_imports)


class _ScopeBuilder:
    def __init__(
        self,
        root,
        source: bytes,
        *,
        include_named_imports: bool,
        include_local_enums: bool,
        include_local_namespaces: bool,
    ) -> None:
        self.root = root
        self.source = source
        self.include_named_imports = include_named_imports
        self.include_local_enums = include_local_enums
        self.include_local_namespaces = include_local_namespaces
        self.scopes: dict[int, _Scope] = {}
        self.declarations: set[int] = set()
        self.bindings: list[_Binding] = []

    def bind(
        self,
        scope: _Scope,
        name_node,
        *,
        value=None,
        constant: bool = False,
        namespace: str | None = None,
        destructured_from=None,
    ) -> None:
        if name_node is None:
            return
        name = node_text(self.source, name_node)
        binding = _Binding(
            name_node, scope, value, constant, namespace, (), destructured_from
        )
        scope.bindings.setdefault(name, []).append(binding)
        self.declarations.add(name_node.id)
        self.bindings.append(binding)

    def _bind_outer_declaration(self, node, outer: _Scope) -> None:
        if node.type in _OUTER_DECL_TYPES:
            name = node.child_by_field_name("name")
            namespace = (
                node_text(self.source, name)
                if name is not None
                and self.include_local_enums
                and node.type == "enum_declaration"
                else None
            )
            self.bind(outer, name, namespace=namespace)
        elif self.include_local_namespaces and _is_module_namespace(node):
            name = node.child_by_field_name("name")
            self.bind(outer, name, namespace=node_text(self.source, name))

    def _enter_function_scope(self, node, outer: _Scope) -> _Scope:
        scope = _Scope(outer, function=True)
        if node.type in {"function_expression", "generator_function"}:
            self.bind(scope, node.child_by_field_name("name"))
        parameters = node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
        for name in _pattern_names(parameters):
            self.bind(scope, name)
        return scope

    def _enter_block_scope(self, node, outer: _Scope) -> _Scope:
        function_body = bool(
            node.parent is not None
            and node.parent.type in _FUNCTIONS
            and node.parent.child_by_field_name("body") == node
        )
        scope = _Scope(outer, function=function_body)
        if node.type == "catch_clause":
            for name in _pattern_names(node.child_by_field_name("parameter")):
                self.bind(scope, name)
        return scope

    def _enter_scope(self, node, outer: _Scope) -> _Scope:
        if node.type in _FUNCTIONS:
            return self._enter_function_scope(node, outer)
        if node.type in _CLASS_SCOPE_TYPES:
            scope = _Scope(outer)
            if node.type == "class":
                self.bind(scope, node.child_by_field_name("name"))
            return scope
        if node is not self.root and node.type in _BLOCKS:
            return self._enter_block_scope(node, outer)
        return outer

    def _bind_for_in_statement(self, node, scope: _Scope) -> None:
        kind = node.child_by_field_name("kind")
        if kind is None:
            return
        owner = _hoist_function_scope(scope) if kind.type == "var" else scope
        for name in _pattern_names(node.child_by_field_name("left")):
            self.bind(owner, name)

    def _bind_node_declarations(self, node, scope: _Scope) -> None:
        if node.type == "variable_declarator":
            _bind_variable_declarator(node, scope, self.bind, self.source)
        elif node.type == "for_in_statement":
            self._bind_for_in_statement(node, scope)
        elif node.type == "namespace_import":
            for name in node.named_children:
                if name.type == "identifier":
                    self.bind(
                        scope, name, constant=True, namespace=node_text(self.source, name)
                    )
        elif node.type == "import_clause":
            _bind_import_clause(
                node, scope, self.bind, self.source, self.include_named_imports
            )

    def _dead_branch_id(self, node, in_dead: bool) -> int | None:
        if in_dead or node.type not in {"if_statement", "while_statement"}:
            return None
        from .core import dead_branch_node

        dead = dead_branch_node(node, self.source)
        return dead.id if dead is not None else None

    def build(self) -> tuple[dict[int, _Scope], set[int], list[_Binding]]:
        module = _Scope(None, function=True)
        stack = [(self.root, module, False)]
        while stack:
            node, outer, in_dead = stack.pop()
            if not in_dead:
                self._bind_outer_declaration(node, outer)
            scope = self._enter_scope(node, outer)
            self.scopes[node.id] = scope
            if not in_dead:
                self._bind_node_declarations(node, scope)
            dead_id = self._dead_branch_id(node, in_dead)
            stack.extend(
                (child, scope, in_dead or child.id == dead_id)
                for child in reversed(node.named_children)
            )
        return self.scopes, self.declarations, self.bindings


def _build_scopes(
    root,
    source: bytes,
    *,
    include_named_imports: bool,
    include_local_enums: bool,
    include_local_namespaces: bool,
):
    return _ScopeBuilder(
        root,
        source,
        include_named_imports=include_named_imports,
        include_local_enums=include_local_enums,
        include_local_namespaces=include_local_namespaces,
    ).build()
