"""Types of the project: which one a value has, what its fields hold and which
function a call on it reaches."""

from __future__ import annotations

from dataclasses import replace

from ._security_bindings import REQUEST_TEXT, SYMBOLIC, UNKNOWN, Value
from .value_facts import number
from .value_places import place_parts
from .value_types import TYPE_ITEMS, declared_number
from .web_model import NON_TEXT_TYPES

PROJECT = "project_type:"
LOCAL = "local_type"
TUPLE = "typed_tuple"
_COMMENTS = frozenset({"line_comment", "block_comment"})
_FIELDS = "field_declaration_list"
# The receiver itself, or another handle on it.
_SAME_VALUE = frozenset(
    {"as_ref", "borrow", "clone", "deref", "into_inner", "lock", "to_owned"}
)
# ``serde`` conversions and ``validator`` checks in an attribute.
_CONVERSIONS = (b"with=", b"from=", b"regex", b"custom", b"pattern")
_OUTER_TYPES = {"Option": "option_", "Result": "result_"}


def local_kind(item):
    return f"{PROJECT}#{item}"


def _local_item(kind):
    """The type item of this file behind a value's kind, or None."""
    item = (kind or "").removeprefix(f"{PROJECT}#")
    return int(item) if item.isdigit() else None


def _type_name(node):
    """``R`` in ``impl R`` and ``impl<T> R<T>``."""
    if node is not None and node.type == "generic_type":
        node = node.child_by_field_name("type")
    return node.text if node is not None and node.type == "type_identifier" else None


def outer_type(node, text):
    """The prefix and the first argument of ``Option<T>`` and ``Result<T, E>``."""
    if node is None or node.type != "generic_type":
        return "", node
    prefix = _OUTER_TYPES.get(text(node.child_by_field_name("type")).rsplit("::", 1)[-1])
    arguments = node.child_by_field_name("type_arguments")
    parts = [
        child
        for child in (arguments.named_children if arguments is not None else ())
        if child.type not in _COMMENTS | {"lifetime"}
    ]
    return (prefix, parts[0]) if prefix and parts else ("", node)


def _attributes(node):
    found, previous = [], node.prev_named_sibling
    while previous is not None and previous.type in _COMMENTS | {"attribute_item"}:
        if previous.type == "attribute_item":
            found.append(previous.text)
        previous = previous.prev_named_sibling
    return found


def reads_as_written(field):
    """No code or pattern of the project decides what this field can hold."""
    struct = field.parent.parent
    attributes = _attributes(field) + _attributes(struct)
    text = b" ".join(b"".join(attribute.split()) for attribute in attributes)
    return not any(word in text for word in _CONVERSIONS)


def return_sources(function):
    """Labels for everything a caller passes to ``function``."""
    parameters = function.child_by_field_name("parameters")
    count = sum(child.type == "parameter" for child in parameters.named_children)
    key = f"{SYMBOLIC}{function.start_byte}"
    return frozenset(f"{key}#{index}" for index in range(count))


class ProjectTypes:
    """Type facts of ``_SecurityFlow``; it supplies ``declared_kind``."""

    def index_types(self, scope):
        """Methods by the type they belong to, for impls beside that type."""
        items, impls = {}, []
        for child in scope.named_children:
            if child.type in TYPE_ITEMS:
                items.setdefault(child.child_by_field_name("name").text, []).append(child)
            elif child.type == "impl_item":
                impls.append(child)
        for impl in impls:
            owners = items.get(_type_name(impl.child_by_field_name("type")), ())
            if len(owners) == 1:
                self.impl_types[impl.start_byte] = owners[0].start_byte

    def impl_type(self, impl, state):
        """The type ``Self`` names inside an impl block."""
        item = self.impl_types.get(impl.start_byte)
        if item is not None:
            return Value(kind=LOCAL, local_type=item)
        owner = impl.child_by_field_name("type")
        api = state.resolve(self.text(owner)) if _type_name(owner) else None
        return Value(api=api) if api and api.startswith("@crate") else UNKNOWN

    def instance_kind(self, value):
        """The kind of a value of the type, unit struct or variable ``value``."""
        if (value.kind or "").startswith(PROJECT):
            return value.kind
        if value.local_type is not None:
            return local_kind(value.local_type)
        if value.kind is None and (value.api or "").startswith("@crate"):
            return PROJECT + value.api
        return None

    def type_functions(self, item, name):
        """The function ``name`` of a type of this file. Its own functions come
        before those of its traits; several impls leave it open."""
        found = {True: [], False: []}
        for node, impl in self.local_functions.get(name, ()):
            if impl is not None and self.impl_types.get(impl.start_byte) == item:
                found[self.field(impl, "trait") is None].append(node)
        own = found[True] or found[False]
        return own if len(own) == 1 else []

    def function_targets(self, callee, state):
        """The function of this file a call such as ``run(..)``, ``Self::run(..)``
        or ``Repo::run(..)`` reaches."""
        if callee.type == "identifier":
            return self.function_targets_named(self.text(callee), state)
        if callee.type != "scoped_identifier":
            return []
        owner = self.field(callee, "path")
        name = self.text(self.field(callee, "name"))
        if owner is None:
            return []
        if self.text(owner) == "Self":
            return self._sibling_functions(name) or self._type_function(owner, name, state)
        return self._type_function(owner, name, state)

    def function_targets_named(self, name, state):
        """The free function of this file the name ``name`` reaches."""
        item = state.get(name).local_function
        found = self.local_functions.get(name, ())
        return [node for node, impl in found if impl is None and node.start_byte == item]

    def _type_function(self, owner, name, state):
        owner = self.field(owner, "type") if owner.type == "generic_type" else owner
        item = state.path_root(self.text(owner)).local_type
        return [] if item is None else self.type_functions(item, name)

    def _sibling_functions(self, name):
        """Functions of the impl block around the current function."""
        function = self.owner()
        block = function.parent.parent if function is not None else None
        if block is None or block.type != "impl_item":
            return []
        found = self.local_functions.get(name, ())
        return [node for node, impl in found if impl == block]

    def method_targets(self, callee, receiver):
        """The function of this file ``receiver.run(..)`` reaches."""
        name = self.text(self.field(callee, "field"))
        owner = self.field(callee, "value")
        if owner is not None and owner.type == "self":
            found = self._sibling_functions(name)
            if found:
                return found
        item = _local_item(self.instance_kind(receiver))
        return [] if item is None else self.type_functions(item, name)

    def bind_fields(self, structs, state):
        """The declared type of every field of the structs of one scope."""
        for struct in structs.values():
            body = self.field(struct, "body")
            if body is None or body.type != _FIELDS:
                continue
            self.field_values[struct.start_byte] = {
                self.text(self.field(field, "name")): self.typed(field, state)
                for field, conditional in self.scope_statements(body)
                if field.type == "field_declaration" and not conditional
            }

    def typed(self, field, state):
        value = self.type_value(self.field(field, "type"), state)
        return value if reads_as_written(field) else UNKNOWN

    def type_value(self, type_node, state):
        """What is known about any value of a declared type."""
        prefix = declared_number(type_node, state)
        if prefix is not None:
            return number(UNKNOWN, prefix)
        prefix, inner = outer_type(type_node, self.text)
        kind = self.declared_kind(inner, state)
        return Value(kind=prefix + kind) if kind else UNKNOWN

    def extracted(self, type_node, value, state):
        """``value`` after the framework read it from the request as a type."""
        if type_node is None:
            return value
        if type_node.type == "tuple_type":
            parts = [c for c in type_node.named_children if c.type not in _COMMENTS]
            items = tuple(self.extracted(part, value, state) for part in parts)
            return replace(value, kind=TUPLE, items=items)
        known = self.type_value(type_node, state)
        if known.cleared:
            return replace(known, sources=value.sources)
        if self.text(type_node) in NON_TEXT_TYPES:
            return UNKNOWN
        return replace(value, kind=known.kind, decoded=True)

    def struct_fields(self, kind):
        """The declared fields of a project struct, in this file or another."""
        item = _local_item(kind)
        if item is not None:
            return self.field_values.get(item, {})
        if not self.siblings or not (kind or "").startswith(PROJECT):
            return {}
        return self.siblings.types.fields(kind.removeprefix(PROJECT))

    def field_value(self, owner, name):
        """``owner.name`` for an owner whose type is a struct of the project."""
        known = self.struct_fields(owner.kind).get(name, UNKNOWN)
        if owner.kind == TUPLE:
            owner = replace(owner, items=())
        part = self.unmodelled([owner, UNKNOWN])
        if known.cleared:
            return replace(known, sources=part.sources)
        if owner.decoded and name == "0":
            return owner
        text = (known.kind or "").endswith(REQUEST_TEXT)
        if known.kind is None or (text and not owner.decoded):
            return part
        # A service opened the folder it keeps; no caller of it chose that.
        own = known.kind == "path" and not owner.sources
        return replace(part, kind=known.kind, decoded=owner.decoded, server_path=own)

    def pattern_field(self, owner, name):
        """``name`` in the pattern ``Query { name, .. }``."""
        known = name in self.struct_fields(owner.kind)
        return self.field_value(owner, name) if known else owner

    @staticmethod
    def variant_part(value, variant, state):
        """``part`` in the pattern ``Name(part)`` has another type than Name."""
        owner = state.path_root(variant.split("::")[0]).local_type
        if owner is None or owner != _local_item(value.kind):
            return value
        return replace(value, kind=None, decoded=False)

    def path_value(self, node, state):
        """A field path such as ``query.name``, with what a check proved."""
        parts = place_parts(node)
        if parts is None:
            return None
        return self.named_path([self.text(part) for part in parts], state)

    def named_path(self, names, state):
        fact = state.proven_place(names)
        if fact is not None:
            return fact
        value = state.get(names[0])
        for name in names[1:]:
            value = self.part(value, name)
        return value

    def declared_return(self, target, state):
        """The value a function of this file returns, when its type is one whose
        functions matter later."""
        declared = self.field(target, "return_type")
        if declared is None:
            return None
        scope = state.copy()
        block = target.parent.parent
        if block is not None and block.type == "impl_item":
            scope.frames.append({"Self": self.impl_type(block, state)})
        value = self.type_value(declared, scope)
        kind = value.kind or ""
        if value.cleared or kind.endswith(REQUEST_TEXT) or not kind:
            return None
        if PROJECT not in kind:
            return value
        return replace(value, sources=return_sources(target))

    def same_value(self, receiver, name, args):
        """``receiver.name()`` is the receiver, or another handle on it."""
        if args:
            return False
        if name == "into_inner" and (receiver.decoded or receiver.kind == TUPLE):
            return True
        return name in _SAME_VALUE and (receiver.kind or "").startswith(PROJECT)
