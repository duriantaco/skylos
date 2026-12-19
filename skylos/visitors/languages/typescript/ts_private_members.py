"""Intra-class dead-member checks for TypeScript `private` fields and methods."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from skylos.core.js_ast import (
    call_arguments,
    iter_import_clause_bindings,
    node_text,
    string_literal_value,
)
from skylos.visitors.base import Definition

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core import _member_write_target, _method_decorators, dead_branch_node
from .eager_effects import eager_this_write_names, has_eager_effect
from .namespace_references import _pattern_names

_TS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts")
_TS_JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_CLASS_NODES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_FIELD_NODES = frozenset({"public_field_definition", "field_definition"})
_PROPERTY_READ = "@ts-private-read:"
_OWNER_PROPERTY_READ = "@ts-private-owner-prop:"
_REFLECTED_CLASS = "@ts-private-reflect:"
_REFLECTED_FIELDS = "@ts-private-enumerate:"
_ENUMERABLE_READS = frozenset(
    {"JSON.stringify", "Object.assign", "Object.entries", "Object.keys", "Object.values"}
)
_REFLECTIVE_COLLECTIONS = frozenset(
    {
        "Object.getOwnPropertyDescriptors",
        "Object.getOwnPropertyNames",
        "Reflect.ownKeys",
    }
)
_REFLECTIVE_KEYS = frozenset(
    {"Object.getOwnPropertyDescriptor", "Object.hasOwn", "Reflect.get", "Reflect.has"}
)
_DIRECT_VALUES = frozenset(
    {"array", "false", "null", "number", "object", "string", "true", "undefined"}
)
_REFLECTIVE_CALLS = _ENUMERABLE_READS | _REFLECTIVE_COLLECTIONS | _REFLECTIVE_KEYS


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


def _iter_class_nodes(body_node, source: bytes):
    stack = list(body_node.named_children)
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


_WRAPPER_EXPRS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "non_null_expression",
        "type_assertion",
        "satisfies_expression",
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


def _binding_pattern(node):
    fields = {
        "arrow_function": "parameter",
        "assignment_expression": "left",
        "augmented_assignment_expression": "left",
        "catch_clause": "parameter",
        "class_declaration": "name",
        "for_in_statement": "left",
        "function_declaration": "name",
        "optional_parameter": "pattern",
        "required_parameter": "pattern",
        "update_expression": "argument",
        "variable_declarator": "name",
    }
    field = fields.get(node.type)
    return node.child_by_field_name(field) if field is not None else None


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
        pattern = _binding_pattern(node)
        names = {_text(part, source) for part in _pattern_names(pattern)}
        bindings.update(names)
        fields = _parameter_object_fields(node, pattern, source)
        if fields:
            object_parameters[_text(pattern, source)] = fields
    # A public object shape cannot name the class's private field. Decline
    # that proof whenever another binding or assignment can reach the name.
    return {name: fields for name, fields in object_parameters.items() if bindings[name] == 1}


def _collect_class_member_reads(
    body_node, source: bytes, class_name: str = ""
) -> set[str]:
    nodes = list(_iter_class_nodes(body_node, source))
    disjoint = _disjoint_parameter_receivers(nodes, source)
    reads: set[str] = set()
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
        if prop is None or _ReceiverContext.is_unrelated_new(receiver, source, class_name):
            continue
        name = _js_unescape(_text(prop, source))
        other_fields = disjoint.get(_text(receiver, source), ()) if receiver is not None else ()
        if name not in other_fields:
            reads.add(name)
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


def _scan_class_private_fields(body_node, source: bytes, file_path: str) -> list[Definition]:
    fields = [
        entry for child in body_node.named_children
        if (entry := _private_field_entry(child, source)) is not None
    ]
    if not fields:
        return []
    cls = body_node.parent
    name_node = cls.child_by_field_name("name") if cls is not None else None
    class_name = _text(name_node, source) if name_node is not None else ""
    reads = _collect_class_member_reads(body_node, source, class_name)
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


def collect_unused_ts_private_fields(root_node, source: bytes, file_path: str) -> list[Definition]:
    """Return Definition entries for unread TypeScript `private` class fields."""
    lower = str(file_path).lower()
    if root_node is None or not lower.endswith(_TS_SUFFIXES) or lower.endswith((".d.ts", ".d.mts", ".d.cts")):
        return []
    out: list[Definition] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "ambient_declaration":
            continue
        if node.type == "class_body":
            out.extend(_scan_class_private_fields(node, source, file_path))
        stack.extend(reversed(node.named_children))
    return out


def _class_scoped_nodes(root, source: bytes):
    stack = [(root, "")]
    while stack:
        node, owner = stack.pop()
        if node.type == "ambient_declaration":
            continue
        if node.type == "class_body":
            cls = node.parent
            name = cls.child_by_field_name("name") if cls is not None else None
            owner = _text(name, source) if name is not None else ""
        yield node, owner
        dead = dead_branch_node(node, source)
        dead_id = dead.id if dead is not None else None
        stack.extend(
            (child, owner)
            for child in node.named_children
            if child.id != dead_id
        )


def _constructor_name(node, source: bytes) -> str:
    if node.type != "new_expression":
        return ""
    constructor = node.child_by_field_name("constructor")
    if constructor is None:
        return ""
    if constructor.type == "member_expression":
        constructor = constructor.child_by_field_name("property")
    return _text(constructor, source) if constructor is not None else ""


def _instance_binding(node, owner, source: bytes) -> tuple[str, str] | None:
    name = node.child_by_field_name("name")
    value = _unwrap_expr(node.child_by_field_name("value"))
    if name is None or name.type != "identifier" or value is None:
        return None
    constructor = owner if value.type == "this" else _constructor_name(value, source)
    return (_text(name, source), constructor) if constructor else None


def _register_class_receiver(node, receivers, source: bytes) -> None:
    name = node.child_by_field_name("name")
    if name is not None:
        text = _text(name, source)
        receivers[text].add(text)


@dataclass
class _ReceiverContext:
    source: bytes
    bindings: dict[str, set[str]]
    aliases: dict[str, str]

    def classes(self, node, owner) -> set[str]:
        if node is None:
            return set()
        if node.type == "this":
            return {owner} if owner else set()
        if node.type == "identifier":
            return self.bindings.get(_text(node, self.source), set())
        constructor = _constructor_name(node, self.source)
        return {self.aliases.get(constructor, constructor)} if constructor else set()


    @staticmethod
    def is_unrelated_new(receiver, source: bytes, class_name: str) -> bool:
        unwrapped = _unwrap_expr(receiver)
        ctor = _constructor_name(unwrapped, source) if unwrapped is not None else ""
        return bool(class_name and ctor and ctor != class_name)

    def record_property(self, observations, classes: set[str], prop_name: str) -> None:
        if classes:
            observations.update(_OWNER_PROPERTY_READ + f"{cls}.{prop_name}" for cls in classes)
        else:
            observations.add(_PROPERTY_READ + prop_name)

    def record_subscript(self, node, receiver, classes: set[str], observations) -> None:
        key = _literal_key(node.child_by_field_name("index"), self.source)
        if key is None:
            observations.update(_REFLECTED_CLASS + cls for cls in classes)
        elif not self.is_self_method_read(node, receiver, key):
            self.record_property(observations, classes, key)

    def is_self_method_read(self, node, receiver, prop_name: str) -> bool:
        if receiver is None or receiver.type != "this":
            return False
        boundary = _CLASS_NODES | {
            "function_declaration",
            "generator_function_declaration",
            "function_expression",
            "generator_function",
        }
        current = node.parent
        while current is not None:
            if current.type == "method_definition":
                name_node = current.child_by_field_name("name")
                return (
                    name_node is not None
                    and _js_unescape(_text(name_node, self.source)) == prop_name
                )
            if current.type in boundary:
                return False
            current = current.parent
        return False


def _constructed_bindings(nodes, source: bytes):
    aliases = {}
    receivers = defaultdict(set)
    for node, owner in nodes:
        if node.type == "import_clause":
            aliases.update(
                (item.local, item.imported)
                for item in iter_import_clause_bindings(source, node)
                if item.kind == "named"
            )
        elif node.type in _CLASS_NODES:
            _register_class_receiver(node, receivers, source)
        elif node.type == "variable_declarator":
            binding = _instance_binding(node, owner, source)
            if binding is not None:
                name, constructor = binding
                receivers[name].add(constructor)
    bindings = {
        name: {aliases.get(owner, owner) for owner in owners}
        for name, owners in receivers.items()
    }
    return _ReceiverContext(source, bindings, aliases)


def _reflection_receivers(call, source: bytes):
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return "", ()
    base = callee.child_by_field_name("object")
    prop = callee.child_by_field_name("property")
    if base is None or prop is None:
        return "", ()
    name = f"{_text(base, source)}.{_text(prop, source)}"
    if name not in _REFLECTIVE_CALLS:
        return "", ()
    return name, call_arguments(call.child_by_field_name("arguments"))


def _mark_observed_receivers(
    receivers, owner, context, observations, *, prefix
):
    for value in receivers:
        receiver = _unwrap_expr(value)
        if receiver is None or receiver.type in _DIRECT_VALUES:
            continue
        classes = context.classes(receiver, owner)
        observations.update(prefix + cls for cls in (classes or {"*"}))


def _record_property_observation(node, owner, context, observations):
    if _member_write_target(node):
        return
    receiver = _unwrap_expr(node.child_by_field_name("object"))
    classes = context.classes(receiver, owner)
    if node.type == "subscript_expression":
        context.record_subscript(node, receiver, classes, observations)
        return
    if not classes or receiver is None or receiver.type == "this":
        return
    prop = node.child_by_field_name("property")
    if prop is not None and prop.type == "property_identifier":
        context.record_property(observations, classes, _js_unescape(_text(prop, context.source)))


def _record_reflection_observation(node, owner, context, observations):
    if node.type == "spread_element":
        if node.parent is not None and node.parent.type == "object":
            _mark_observed_receivers(
                node.named_children, owner, context, observations, prefix=_REFLECTED_FIELDS
            )
        return
    name, arguments = _reflection_receivers(node, context.source)
    if name in _REFLECTIVE_KEYS and len(arguments) >= 2:
        key = _literal_key(arguments[1], context.source)
        if key is not None:
            classes = context.classes(_unwrap_expr(arguments[0]), owner)
            context.record_property(observations, classes, key)
            return
    if name == "JSON.stringify":
        observations.add(_PROPERTY_READ + "toJSON")
    prefix = _REFLECTED_FIELDS if name in _ENUMERABLE_READS else _REFLECTED_CLASS
    receivers = arguments[1:] if name == "Object.assign" else arguments[:1]
    _mark_observed_receivers(receivers, owner, context, observations, prefix=prefix)


def private_member_observations(root_node, source: bytes) -> set[str]:
    """Collect property evidence because TS `private` is accessible at runtime."""
    if root_node is None or not any(
        marker in source for marker in (b"[", b"new", b"Object", b"Reflect", b"JSON", b"...")
    ):
        return set()
    nodes = list(_class_scoped_nodes(root_node, source))
    context = _constructed_bindings(nodes, source)
    observations: set[str] = set()
    for node, owner in nodes:
        if node.type in {"member_expression", "subscript_expression"}:
            _record_property_observation(node, owner, context, observations)
        elif node.type in {"call_expression", "spread_element"}:
            _record_reflection_observation(node, owner, context, observations)
    return observations


def apply_private_member_observations(definitions, references, *, complete_scope):
    """Credit soft-private candidates before resolving ordinary references."""
    observations = defaultdict(set)
    ordinary = []
    for name, filename in references:
        if name.startswith("@ts-private-"):
            kind, sep, value = name.partition(":")
            observations[kind + sep].add(value)
        else:
            ordinary.append((name, filename))
    for definition in definitions:
        if (
            getattr(definition, "is_private_member", False)
            and str(definition.filename).lower().endswith(_TS_JS_SUFFIXES)
        ):
            if not complete_scope or _private_member_may_be_read(definition, observations):
                definition.references = max(definition.references, 1)
    return ordinary


def _private_member_may_be_read(definition, observations):
    owner = definition.name.rpartition(".")[0].rsplit(".", 1)[-1]
    reflected = observations[_REFLECTED_CLASS]
    if definition.type == "variable":
        reflected = reflected | observations[_REFLECTED_FIELDS]
    owner_prop = f"{owner}.{definition.simple_name}" if owner else ""
    return (
        "*" in reflected
        or owner in reflected
        or (bool(owner_prop) and owner_prop in observations[_OWNER_PROPERTY_READ])
        or definition.simple_name in observations[_PROPERTY_READ]
    )
