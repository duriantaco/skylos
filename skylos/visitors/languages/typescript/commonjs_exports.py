"""What a CommonJS module hands out under a name.

``module.exports = { read }``, ``exports.read = ...`` and
``const file = module.exports; file.read = ...`` are read the way Node runs
them. A name that is written twice, or anywhere but at the top of the file,
stays unknown."""

from __future__ import annotations

from dataclasses import dataclass, field

from .js_module_names import unwrap
from .local_helpers import created_class, declared_value
from .member_lookup import (
    CLASS_TYPES,
    MAY_BE_REPLACED,
    find_class_method,
    literal_property,
)

WHOLE = frozenset({"*", "default"})
_NAMES = frozenset({"identifier", "shorthand_property_identifier"})
_WHOLE_PATHS = frozenset({("module", "exports"), ("exports",)})


@dataclass(frozen=True, slots=True)
class CommonJsExport:
    """The exported expression, or the ``(module, name)`` it is passed on from."""

    node: object = None
    hop: tuple[str, str] | None = None


@dataclass(slots=True)
class _Writes:
    whole: list = field(default_factory=list)
    members: dict[str, list] = field(default_factory=dict)


class CommonJsExports:
    """The ``module.exports`` writes of one file."""

    def __init__(self, names):
        self.names = names
        self.assignments = [
            node
            for node in names.bindings.nodes
            if node.type == "assignment_expression"
        ]
        self.writes = _Writes()
        self.aliases: set[str] = set()
        if not {"module", "exports"} & names.bindings.bindings.keys():
            self.aliases = {"exports", *self._module_aliases()}
            self._collect()

    def find(self, exported: str) -> CommonJsExport | None:
        if exported in WHOLE:
            return self._only(self.writes.whole)
        members = self.writes.members.get(exported, [])
        if members:
            return None if self._in_literal(exported) else self._only(members)
        whole = self._only(self.writes.whole)
        if whole is None:
            return None
        if whole.hop is not None:
            return self._passed_on(whole.hop, exported)
        if whole.node.type != "object":
            return self._method(whole.node, exported)
        value = literal_property(self.names, whole.node, exported)
        return None if value is MAY_BE_REPLACED else self._export(value)

    def _module_aliases(self) -> set[str]:
        """``file`` in ``const file = module.exports``, and ``lib`` in
        ``module.exports = lib``."""
        pairs = [
            (node.child_by_field_name("name"), node.child_by_field_name("value"))
            for node in self.names.bindings.nodes
            if node.type == "variable_declarator"
        ]
        pairs.extend(
            (_last_value(node), node.child_by_field_name("left"))
            for node in self.assignments
        )
        return {
            self.names.text(name)
            for name, whole in pairs
            if name is not None
            and name.type == "identifier"
            and _is_whole(self.names, whole)
        }

    def is_module_object(self, node) -> bool:
        """``exports``, ``module.exports`` or the file's own name for it."""
        path = _path(self.names, node)
        if not self.aliases or path is None:
            return False
        if path in _WHOLE_PATHS:
            return True
        if len(path) > 1 or path[0] not in self.aliases:
            return False
        return self.names.is_top_level(unwrap(node))

    def _collect(self) -> None:
        for node in self.assignments:
            path = _path(self.names, node.child_by_field_name("left"))
            if path is None:
                continue
            if path in _WHOLE_PATHS:
                if not _inside_assignment(node):
                    self.writes.whole.append(node)
            elif path[:-1] in _WHOLE_PATHS or (len(path) == 2 and path[0] in self.aliases):
                self.writes.members.setdefault(path[-1], []).append(node)

    def _only(self, writes: list) -> CommonJsExport | None:
        if len(writes) != 1 or not _runs_on_load(writes[0]):
            return None
        return self._export(_last_value(writes[0]))

    def _in_literal(self, exported: str) -> bool:
        whole = self._only(self.writes.whole)
        if whole is None or whole.node is None or whole.node.type != "object":
            return False
        return literal_property(self.names, whole.node, exported) is not None

    def _passed_on(self, hop, exported: str) -> CommonJsExport | None:
        """``module.exports = require('./impl')``."""
        return CommonJsExport(hop=(hop[0], exported)) if hop[1] == "*" else None

    def _method(self, whole, exported: str) -> CommonJsExport | None:
        """``module.exports = new Service()``, or the class itself."""
        made = created_class(self.names, whole)
        owner = made or (whole if whole.type in CLASS_TYPES else None)
        if owner is None:
            return None
        method = find_class_method(
            owner, exported, self.names.source, instance=made is not None
        )
        return None if method is None else CommonJsExport(node=method)

    def _export(self, value) -> CommonJsExport | None:
        value = unwrap(value)
        if value is None:
            return None
        hop = self.names.required_member(value) or self._imported(value)
        if hop is not None:
            return CommonJsExport(hop=hop)
        if value.type in _NAMES:
            value = declared_value(self.names, value)
        return None if value is None else CommonJsExport(node=value)

    def _imported(self, value) -> tuple[str, str] | None:
        if value.type in _NAMES:
            return self.names.import_binding(value)
        if value.type == "member_expression":
            return self.names.invoked_member(value)
        return None


def _last_value(node):
    """``fn`` in ``exports = module.exports = fn``."""
    node = unwrap(node)
    while node is not None and node.type == "assignment_expression":
        node = unwrap(node.child_by_field_name("right"))
    return node


def _is_whole(names, node) -> bool:
    """``module.exports``, also behind ``module.exports = {...}``."""
    node = unwrap(node)
    while node is not None and node.type == "assignment_expression":
        if _path(names, node.child_by_field_name("left")) in _WHOLE_PATHS:
            return True
        node = unwrap(node.child_by_field_name("right"))
    return _path(names, node) in _WHOLE_PATHS


def _inside_assignment(node) -> bool:
    return node.parent is not None and node.parent.type == "assignment_expression"


def _runs_on_load(node) -> bool:
    """The write is a statement of the file itself."""
    while _inside_assignment(node):
        node = node.parent
    statement = node.parent
    if statement is not None and statement.type == "variable_declarator":
        statement = statement.parent
    return (
        statement is not None
        and statement.parent is not None
        and statement.parent.type == "program"
    )


def _path(names, node) -> tuple[str, ...] | None:
    """``("module", "exports", "read")`` for ``module.exports.read``."""
    parts: list[str] = []
    node = unwrap(node)
    while node is not None and node.type == "member_expression":
        parts.append(names.text(node.child_by_field_name("property")))
        node = unwrap(node.child_by_field_name("object"))
    if node is None or node.type != "identifier":
        return None
    return (names.text(node), *reversed(parts))
