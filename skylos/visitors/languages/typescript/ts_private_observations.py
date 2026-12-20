"""Runtime reflection and property observations for TypeScript `private` members."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from skylos.core.js_ast import call_arguments, iter_import_clause_bindings

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core import _member_write_target, dead_branch_node
from .ts_private_context import (
    _CLASS_NODES,
    _class_extends_info,
    _literal_key,
    _unwrap_expr,
)

_TS_JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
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
    constructor = _unwrap_expr(node.child_by_field_name("constructor"))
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


def _expand_alias_targets(
    seeds: set[str], aliases: dict[str, set[str]], declared_classes: set[str]
) -> set[str]:
    resolved: set[str] = set()
    visited: set[str] = set()
    stack = list(seeds)
    while stack:
        curr = stack.pop()
        if not curr or curr in visited:
            continue
        visited.add(curr)
        targets = aliases.get(curr)
        if not targets or curr in declared_classes:
            resolved.add(curr)
        if targets:
            stack.extend(targets)
    return resolved or visited


def _expand_observed_classes(
    seeds: set[str],
    aliases: dict[str, set[str]],
    class_bases: dict[str, set[str]],
    declared_classes: set[str],
) -> set[str]:
    expanded = _expand_alias_targets(seeds, aliases, declared_classes)
    stack = list(expanded)
    while stack:
        curr = stack.pop()
        bases = class_bases.get(curr)
        if not bases:
            continue
        for ancestor in _expand_alias_targets(bases, aliases, declared_classes):
            if ancestor not in expanded:
                expanded.add(ancestor)
                stack.append(ancestor)
    return expanded


@dataclass
class _ReceiverContext:
    source: bytes
    bindings: dict[str, set[str]]
    aliases: dict[str, set[str]]
    class_bases: dict[str, set[str]]
    declared_classes: set[str]

    def _expand(self, seeds: set[str]) -> set[str]:
        return _expand_observed_classes(
            seeds, self.aliases, self.class_bases, self.declared_classes
        )

    def classes(self, node, owner) -> set[str]:
        if node is None:
            return set()
        if node.type == "this":
            return self._expand({owner}) if owner else set()
        if node.type == "identifier":
            return self.bindings.get(_text(node, self.source), set())
        constructor = _constructor_name(node, self.source)
        return self._expand({constructor}) if constructor else set()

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


class _ObservedBindingsBuilder:
    def __init__(self, source: bytes) -> None:
        self.source = source
        self.aliases: dict[str, set[str]] = defaultdict(set)
        self.receivers: dict[str, set[str]] = defaultdict(set)
        self.class_bases: dict[str, set[str]] = defaultdict(set)
        self.declared_classes: set[str] = set()

    def _record_class(self, cls_name: str, cls_node) -> None:
        if not cls_name:
            return
        self.declared_classes.add(cls_name)
        self.receivers[cls_name].add(cls_name)
        bases, _ = _class_extends_info(cls_node, self.source)
        if bases:
            self.class_bases[cls_name].update(bases)

    def _record_var_decl(self, node, owner: str) -> None:
        name_node = node.child_by_field_name("name")
        value = _unwrap_expr(node.child_by_field_name("value"))
        if name_node is None or name_node.type != "identifier" or value is None:
            return
        var_name = _text(name_node, self.source)
        if not var_name:
            return
        if value.type in _CLASS_NODES:
            self._record_class(var_name, value)
        elif value.type == "identifier":
            target = _text(value, self.source)
            if target:
                self.aliases[var_name].add(target)
        else:
            binding = _instance_binding(node, owner, self.source)
            if binding is not None:
                name, constructor = binding
                self.receivers[name].add(constructor)

    def _record_assignment(self, node, owner: str) -> None:
        left = _unwrap_expr(node.child_by_field_name("left"))
        right = _unwrap_expr(node.child_by_field_name("right"))
        if left is None or left.type != "identifier" or right is None:
            return
        constructor = (
            owner if right.type == "this" else _constructor_name(right, self.source)
        )
        if constructor:
            self.receivers[_text(left, self.source)].add(constructor)

    def visit(self, node, owner: str) -> None:
        if node.type == "import_clause":
            for item in iter_import_clause_bindings(self.source, node):
                if item.kind == "named" and item.local and item.imported:
                    self.aliases[item.local].add(item.imported)
        elif node.type in _CLASS_NODES:
            name = node.child_by_field_name("name")
            if name is not None:
                self._record_class(_text(name, self.source), node)
        elif node.type == "variable_declarator":
            self._record_var_decl(node, owner)
        elif node.type == "assignment_expression":
            self._record_assignment(node, owner)

    def build(self) -> _ReceiverContext:
        merged = _propagate_receiver_aliases(self.receivers, self.aliases)
        bindings = {
            name: _expand_observed_classes(
                owners, self.aliases, self.class_bases, self.declared_classes
            )
            for name, owners in merged.items()
        }
        return _ReceiverContext(
            self.source,
            bindings,
            dict(self.aliases),
            dict(self.class_bases),
            self.declared_classes,
        )


def _propagate_receiver_aliases(
    receivers: dict[str, set[str]], aliases: dict[str, set[str]]
) -> dict[str, set[str]]:
    merged: dict[str, set[str]] = defaultdict(set)
    for name, owners in receivers.items():
        merged[name].update(owners)
    for name in aliases:
        visited: set[str] = set()
        stack = list(aliases[name])
        while stack:
            target = stack.pop()
            if not target or target in visited:
                continue
            visited.add(target)
            if target in receivers:
                merged[name].update(receivers[target])
            stack.extend(aliases.get(target, ()))
    return merged


def _constructed_bindings(nodes, source: bytes):
    builder = _ObservedBindingsBuilder(source)
    for node, owner in nodes:
        builder.visit(node, owner)
    return builder.build()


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
    if not classes or receiver is None:
        return
    if receiver.type == "this":
        classes = classes - {owner}
        if not classes:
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
