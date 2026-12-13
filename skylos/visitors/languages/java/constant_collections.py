"""Recognize sets, lists and maps that only ever hold fixed values.

``ALLOWED.contains(x)`` proves something about ``x`` only if no request can add
to ``ALLOWED``. The contents must be fixed, and either the object is immutable
or every mention of it in the one place that can reach it leaves the contents
fixed.
"""

from __future__ import annotations

from . import models

_IMMUTABLE = "immutable"
_MUTABLE = "mutable"

_FACTORIES = {
    "Set": {"of", "copyOf"},
    "List": {"of", "copyOf"},
    "Map": {"of", "copyOf", "ofEntries"},
    "ImmutableList": {"of", "copyOf"},
    "ImmutableMap": {"of", "copyOf"},
    "ImmutableSet": {"of", "copyOf"},
    "Collections": {
        "emptyList",
        "emptyMap",
        "emptySet",
        "singleton",
        "singletonList",
        "singletonMap",
        "unmodifiableCollection",
        "unmodifiableList",
        "unmodifiableMap",
        "unmodifiableSet",
    },
    "Arrays": {"asList"},
}
_WRAPPERS = ("copyOf", "unmodifiable")
_COLLECTORS = {"toList", "toSet", "toUnmodifiableList", "toUnmodifiableSet"}

READ_METHODS = frozenset(
    {
        "contains",
        "containsAll",
        "containsKey",
        "containsValue",
        "equals",
        "forEach",
        "get",
        "getOrDefault",
        "hashCode",
        "indexOf",
        "isEmpty",
        "keySet",
        "lastIndexOf",
        "size",
        "stream",
        "toString",
        "values",
    }
)
_REMOVING_METHODS = frozenset({"clear", "remove", "removeAll", "removeIf", "retainAll"})
_ADDING_METHODS = frozenset({"add", "addFirst", "addLast", "put", "putIfAbsent"})
_COPYING_METHODS = frozenset({"addAll", "putAll"})
_ACCESSOR_ANNOTATIONS = frozenset({"Data", "Getter", "Setter", "Value"})


class ConstantCollections:
    def __init__(self, analyzer, bindings, types, is_constant) -> None:
        self._analyzer = analyzer
        self._bindings = bindings
        self._types = types
        self._is_constant = is_constant
        self._named: dict[int, bool] = {}

    def holds(self, node) -> bool:
        """Whether ``node`` is a collection or map of fixed values."""
        return self._content(node) is not None

    def _content(self, node) -> str | None:
        node = self._analyzer._strip_parentheses(node)
        if node is None:
            return None
        if node.type in {"identifier", "field_access"}:
            return _IMMUTABLE if self._is_named_constant(node) else None
        if node.type == "method_invocation":
            return self._factory_content(node)
        if node.type == "object_creation_expression":
            return self._copy_content(node)
        return None

    def _factory_content(self, call) -> str | None:
        analyzer = self._analyzer
        method = analyzer._call_name(call)
        args = analyzer._call_args(call)
        if method == "collect":
            return self._collected_content(call, args)
        owner = self._types.static_owner(call)
        if method not in _FACTORIES.get(owner, ()):
            return None
        if method.startswith(_WRAPPERS):
            return _IMMUTABLE if len(args) == 1 and self.holds(args[0]) else None
        if not all(self._is_element(arg) for arg in args):
            return None
        return _MUTABLE if owner == "Arrays" else _IMMUTABLE

    def _collected_content(self, call, args) -> str | None:
        """``Stream.of("a", "b").collect(Collectors.toSet())``"""
        analyzer = self._analyzer
        stream = call.child_by_field_name("object")
        if (
            len(args) != 1
            or args[0].type != "method_invocation"
            or self._types.static_owner(args[0]) != "Collectors"
            or analyzer._call_name(args[0]) not in _COLLECTORS
            or stream is None
            or stream.type != "method_invocation"
            or self._types.static_owner(stream) != "Stream"
            or analyzer._call_name(stream) != "of"
        ):
            return None
        elements = analyzer._call_args(stream)
        return _MUTABLE if all(map(self._is_element, elements)) else None

    def _copy_content(self, node) -> str | None:
        analyzer = self._analyzer
        created = self._types.known_type(
            analyzer._text(node.child_by_field_name("type"))
        )
        if created not in models.LIST_AND_SET_TYPES | models.MAP_TYPES:
            return None
        if any(child.type == "class_body" for child in node.children):
            return None
        args = analyzer._object_creation_args(node)
        if all(arg.type == "decimal_integer_literal" for arg in args):
            return _MUTABLE
        return _MUTABLE if len(args) == 1 and self.holds(args[0]) else None

    def _is_element(self, node) -> bool:
        if (
            node.type == "method_invocation"
            and self._analyzer._call_name(node) == "entry"
            and self._types.static_owner(node) == "Map"
        ):
            return all(map(self._is_constant, self._analyzer._call_args(node)))
        return self._is_constant(node)

    def _is_named_constant(self, node) -> bool:
        if node.type == "identifier":
            binding = self._bindings.binding(node)
        else:
            binding = self._bindings.member(node)
        if binding is None or binding.value is None:
            return False
        if binding.key not in self._named:
            self._named[binding.key] = False
            self._named[binding.key] = self._stays_constant(binding)
        return self._named[binding.key]

    def _stays_constant(self, binding) -> bool:
        if not is_never_reassigned(self._analyzer, self._bindings, binding):
            return False
        content = self._content(binding.value)
        if content != _MUTABLE:
            return content is not None
        if binding.is_field and not self._is_hidden(binding):
            return False
        return all(
            self._keeps_content(mention) for mention in self._bindings.mentions(binding)
        )

    def _is_hidden(self, binding) -> bool:
        """Only code in this file can reach the object the field holds."""
        analyzer = self._analyzer
        owner = analyzer._enclosing_class(binding.declaration)
        return (
            "private" in modifier_words(analyzer, binding.declaration)
            and not analyzer._annotation_names(binding.declaration)
            and owner is not None
            and not analyzer._annotation_names(owner) & _ACCESSOR_ANNOTATIONS
        )

    def _keeps_content(self, mention) -> bool:
        parent = mention.parent
        if parent.type == "enhanced_for_statement":
            return True
        if parent.type != "method_invocation":
            return False
        analyzer = self._analyzer
        if not analyzer._same_node(parent.child_by_field_name("object"), mention.node):
            return False
        method = analyzer._call_name(parent)
        args = analyzer._call_args(parent)
        if method in _ADDING_METHODS:
            return all(map(self._is_constant, args))
        if method in _COPYING_METHODS:
            return all(map(self.holds, args))
        return method in READ_METHODS or method in _REMOVING_METHODS


def modifier_words(analyzer, declaration) -> list[str]:
    return " ".join(
        analyzer._text(child)
        for child in declaration.children
        if child.type == "modifiers"
    ).split()


def is_never_reassigned(analyzer, bindings, binding) -> bool:
    """The variable keeps its initial value. A field needs ``final``, or must be
    out of reach for other files and for frameworks that set fields."""
    if binding.declaration.type == "constant_declaration":
        return True
    words = modifier_words(analyzer, binding.declaration)
    if "final" in words:
        return True
    if bindings.is_assigned(binding):
        return False
    return not binding.is_field or (
        "private" in words
        and "static" in words
        and not analyzer._annotation_names(binding.declaration)
    )
