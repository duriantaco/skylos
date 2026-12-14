"""Dart collections whose content is part of the program.

A ``const`` collection cannot change. Any other collection counts only when it
is local to a function or private to the file, is written as a list of
constants, and is never used in a way that could change it.
"""

from __future__ import annotations

from collections import Counter

ITEMS = "items"
SCALAR = "scalar"
_COLLECTIONS = frozenset({"list_literal", "set_or_map_literal"})
_CONSTANTS = frozenset(
    {
        "decimal_floating_point_literal",
        "decimal_integer_literal",
        "false",
        "hex_integer_literal",
        "null_literal",
        "true",
    }
)
_LAYOUT = frozenset({"comment", "documentation_comment", "type_arguments"})
_CLASS_BODIES = frozenset({"class_body", "enum_body", "extension_body"})
_READS = frozenset(
    {
        "contains",
        "containsKey",
        "containsValue",
        "elementAt",
        "entries",
        "first",
        "firstWhere",
        "indexOf",
        "isEmpty",
        "isNotEmpty",
        "join",
        "keys",
        "last",
        "lastWhere",
        "length",
        "map",
        "toList",
        "toSet",
        "values",
        "where",
    }
)
_VARIABLE_LISTS = frozenset(
    {"initialized_identifier_list", "static_final_declaration_list"}
)
_SELECTORS = frozenset(
    {"conditional_assignable_selector", "unconditional_assignable_selector"}
)
CLOSURES = frozenset({"function_expression", "local_function_declaration"})


def text(node):
    return "" if node is None else node.text.decode("utf-8", "ignore")


def descendants(node):
    pending = [node]
    while pending:
        part = pending.pop()
        yield part
        pending.extend(reversed(part.children))


def first_child(node, kind):
    return next((child for child in node.children if child.type == kind), None)


def constant_text(node):
    """A string literal without interpolation."""
    return node.type == "string_literal" and not any(
        child.type == "template_substitution" for child in node.children
    )


def _constant(node):
    if node.type == "pair":
        return all(_constant(node.child_by_field_name(f)) for f in ("key", "value"))
    return node.type in _CONSTANTS or constant_text(node)


def constant_collection(node):
    """``['a', 'b']``, ``{'a': 'b'}`` or any ``const`` collection."""
    if node.type not in _COLLECTIONS:
        return False
    if first_child(node, "const_builtin") is not None:
        return True
    items = [child for child in node.named_children if child.type not in _LAYOUT]
    return bool(items) and all(_constant(item) for item in items)


def _variables(declaration):
    """(name, value nodes) of every variable in a declaration."""
    for child in declaration.children:
        if child.type not in _VARIABLE_LISTS:
            continue
        for part in child.named_children:
            equals = first_child(part, "=")
            value = [] if equals is None else part.children[part.children.index(equals) + 1 :]
            if part.named_children:
                yield part.named_children[0], value


def _read_only(identifier):
    """This use of a collection cannot change it or hand it to other code."""
    parent = identifier.parent
    if parent.type in _SELECTORS:
        return text(parent.children[-1]) in _READS and parent.children[0] == identifier
    if parent.type == "for_loop_parts":
        return parent.child_by_field_name("value") == identifier
    following = identifier.next_sibling
    if parent.type == "assignable_expression" or following is None:
        return False
    if following.type != "selector":
        return False
    member = following.children[0]
    if first_child(member, "index_selector") is not None:
        return True
    return text(member.children[-1]) in _READS


def _never_changed(name, root):
    """Every use of the variable that ``name`` declares only reads it."""
    return all(
        _read_only(part)
        for part in descendants(root)
        if part.type == "identifier" and part.text == name.text and part != name
    )


class _Container:
    """The constants declared directly in a library or a class."""

    def __init__(self, node, root):
        self.kinds = {}
        self.names = set()
        for declaration in self._declarations(node):
            for name, value in _variables(declaration):
                self.kinds[text(name)] = self._kind(name, value, declaration, root)
        for child in node.children:
            self._add_members(child)
        self.names |= self.kinds.keys()

    @staticmethod
    def _declarations(node):
        if node.type != "program":
            return [child for child in node.children if child.type == "declaration"]
        return [_Statement(part) for part in _top_level_statements(node)]

    @staticmethod
    def _kind(name, value, declaration, root):
        constant = first_child(declaration, "const_builtin") is not None
        if len(value) != 1 or value[0].type not in _COLLECTIONS:
            return SCALAR if constant else None
        if constant:
            return ITEMS
        if first_child(declaration, "final_builtin") is None:
            return None
        if first_child(value[0], "const_builtin") is not None:
            return ITEMS
        private = text(name).startswith("_") and constant_collection(value[0])
        return ITEMS if private and _never_changed(name, root) else None

    def _add_members(self, child):
        for part in (child, *child.children):
            name = part.child_by_field_name("name")
            if name is not None:
                self.names.add(text(name))


class _Statement:
    """Top-level variables are loose tokens up to a ``;`` in the syntax tree."""

    def __init__(self, children):
        self.children = children


def _top_level_statements(program):
    tokens = []
    for child in program.children:
        if child.type == ";":
            yield tokens
            tokens = []
        elif child.type.endswith(("_definition", "_declaration", "function_body")):
            tokens = []
        else:
            tokens.append(child)


class Library:
    """The constants of one file."""

    def __init__(self, root):
        self.root = root
        self.top = _Container(root, root)
        self.classes = {}
        self._bodies = {}
        for part in descendants(root):
            if part.type in _CLASS_BODIES:
                container = _Container(part, root)
                self._bodies[part.id] = container
                owner = part.parent.child_by_field_name("name")
                self.classes[text(owner or first_child(part.parent, "identifier"))] = (
                    container
                )

    def enclosing(self, node):
        while node is not None and node.id not in self._bodies:
            node = node.parent
        return self._bodies[node.id] if node is not None else None


_DECLARING = {
    "for_loop_parts": "name",
    "function_signature": "name",
    "initialized_variable_definition": "name",
}
_PATTERNS = frozenset({"catch_parameters", "variable_pattern"})


def declared_parameter(node):
    """The name of a parameter, or None for every other node."""
    if node.type != "formal_parameter":
        return None
    name = node.child_by_field_name("name") or first_child(node, "identifier")
    return None if name is None else text(name)


def _pattern_names(node):
    if node.type == "pattern_variable_declaration":
        pattern = node.named_children[1] if len(node.named_children) > 1 else node
        return [text(p) for p in descendants(pattern) if p.type == "identifier"]
    if node.type not in _PATTERNS:
        return []
    return [text(c) for c in node.children if c.type == "identifier"]


def _declared_names(node):
    """Names that ``node`` itself introduces into a function."""
    if node.type in _DECLARING:
        name = text(node.child_by_field_name(_DECLARING[node.type]))
    elif node.type == "initialized_identifier":
        name = text(first_child(node, "identifier"))
    else:
        name = declared_parameter(node)
    return [name] if name else _pattern_names(node)


def assigned_name(node):
    """The variable that ``node`` assigns, or None."""
    if node.type not in {"assignment_expression", "postfix_expression", "unary_expression"}:
        return None
    target = first_child(node, "assignable_expression")
    if target is None or len(target.children) != 1:
        return None
    return text(target)


class FunctionNames:
    """What the names inside one function refer to."""

    def __init__(self, library, signature, body):
        self.library = library
        self.classes = library.classes.keys()
        self.owner = library.enclosing(signature.parent)
        self.declared = Counter()
        self.types = {}
        self.assigned = set()
        self.captured_writes = set()
        self._local = {}
        for part in (*descendants(signature), *descendants(body)):
            self._collect(part)
        for part in descendants(body):
            if part.type == "initialized_variable_definition":
                self._add_local(part, body)

    def _collect(self, node):
        names = _declared_names(node)
        self.declared.update(names)
        declared_type = first_child(node, "type_identifier")
        if names and declared_type is not None:
            whole = first_child(node, "type_arguments") is None
            self.types[names[0]] = text(declared_type) if whole else "generic"
        written = assigned_name(node)
        if node.type == "pattern_assignment":
            targets = [text(p) for p in descendants(node) if p.type == "identifier"]
            self.assigned.update(targets)
            self.captured_writes.update(targets)
        if written is not None:
            self.assigned.add(written)
            if _in_closure(node):
                self.captured_writes.add(written)

    def _add_local(self, node, body):
        name = node.child_by_field_name("name")
        value = node.children_by_field_name("value")
        if name is None or not value or self.declared[text(name)] != 1:
            return
        constant = first_child(node, "const_builtin") is not None
        if len(value) != 1 or value[0].type not in _COLLECTIONS:
            self._local[text(name)] = SCALAR if constant else None
        elif constant or self._stays_fixed(name, value[0], body):
            self._local[text(name)] = ITEMS

    def _stays_fixed(self, name, value, body):
        return (
            text(name) not in self.assigned
            and constant_collection(value)
            and _never_changed(name, body)
        )

    def kind(self, name):
        """ITEMS, SCALAR or None for the value that ``name`` refers to."""
        if name in self.declared:
            return self._local.get(name)
        if self.owner is not None and name in self.owner.names:
            return self.owner.kinds.get(name)
        return self.library.top.kinds.get(name)

    def member_kind(self, owner, name):
        """The same for ``Owner.name``."""
        if owner in self.declared or owner not in self.library.classes:
            return None
        return self.library.classes[owner].kinds.get(name)


def _in_closure(node):
    while node is not None:
        if node.type in CLOSURES:
            return True
        node = node.parent
    return False
