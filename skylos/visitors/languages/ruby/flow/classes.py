"""Classes, modules and methods that one Ruby file defines."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property

from ..core import class_statements, definitions_in_blocks
from .syntax import CONSTANTS, Parameter, RubyFile, call_syntax, key_text, parameters_of

_CALLBACKS = {
    "before_action": "before_action",
    "before_filter": "before_action",
    "prepend_before_action": "before_action",
    "append_before_action": "before_action",
    "skip_before_action": "skip_before_action",
    "skip_before_filter": "skip_before_action",
}
_MACROS = {
    **dict.fromkeys(_CALLBACKS, "_callback"),
    "attr_accessor": "_readers",
    "attr_reader": "_readers",
    "extend": "_extend",
    "has_and_belongs_to_many": "_association",
    "has_many": "_association",
    "include": "_mixins",
    "module_function": "_module_function",
    "prepend": "_mixins",
    "private": "_hide",
    "protected": "_hide",
    "scope": "_scope",
}
_VISIBILITY = frozenset({"private", "protected", "public"})
_INHERITED_BODIES = frozenset({"included", "prepended"})


@dataclass(frozen=True)
class Method:
    file: RubyFile
    owner: str
    name: str
    singleton: bool
    node: object
    parameters: tuple[Parameter, ...]

    @property
    def key(self) -> tuple:
        return self.file.path, self.node.start_byte


@dataclass(frozen=True)
class Callback:
    names: tuple[str, ...]
    only: tuple[str, ...] | None
    skipped: tuple[str, ...]
    certain: bool
    skips: bool


@dataclass
class ClassInfo:
    name: str
    file: RubyFile
    module: bool
    bodies: list = field(default_factory=list)
    bases: list[str] = field(default_factory=list)
    mixins: list[str] = field(default_factory=list)
    methods: dict[str, list[Method]] = field(default_factory=dict)
    singletons: dict[str, list[Method]] = field(default_factory=dict)
    readers: set[str] = field(default_factory=set)
    callbacks: list[Callback] = field(default_factory=list)
    associations: dict[str, str] = field(default_factory=dict)
    constants: dict[str, list] = field(default_factory=dict)
    hidden: set[str] = field(default_factory=set)
    shares_methods: bool = False

    @cached_property
    def stored(self) -> dict[str, list]:
        """The values assigned to each instance variable by the methods here."""
        found: dict[str, list] = {}
        tables = (self.methods, self.singletons)
        pending = [
            method.node
            for table in tables
            for methods in table.values()
            for method in methods
        ]
        while pending:
            node = pending.pop()
            pending.extend(node.named_children)
            left = node.child_by_field_name("left")
            if left is not None and left.type == "instance_variable":
                value = node.child_by_field_name("right")
                found.setdefault(self.file.text(left), []).append(value)
        return found


def symbols(file: RubyFile, node) -> tuple[str, ...]:
    if node is None:
        return ()
    if node.type in {"array", "string_array", "symbol_array"}:
        names = [
            file.text(child) if child.type == "bare_symbol" else key_text(file, child)
            for child in node.named_children
        ]
    else:
        names = [key_text(file, node)]
    return tuple(name for name in names if name)


class ClassReader:
    """Collects the classes of a file; the file itself is the class ``""``."""

    def __init__(self, file: RubyFile):
        self.file = file
        self.classes: dict[str, ClassInfo] = {}

    def class_table(self) -> dict[str, ClassInfo]:
        info = self._info("", module=False)
        self._body(info, self.file.root)
        return self.classes

    def _info(self, name: str, *, module: bool) -> ClassInfo:
        return self.classes.setdefault(name, ClassInfo(name, self.file, module))

    def _body(self, info: ClassInfo, body, *, singleton: bool = False) -> None:
        if body is None:
            return
        if not singleton:
            info.bodies.append(body)
        visibility = "public"
        for node in class_statements(body):
            if node.type == "identifier" and self.file.text(node) in _VISIBILITY:
                visibility = self.file.text(node)
            elif node.type == "method" and not singleton and visibility != "public":
                info.hidden.add(self.file.text(node.child_by_field_name("name")))
            self._statement(info, node, singleton)

    def _statement(self, info: ClassInfo, node, singleton: bool) -> None:
        if node.type in {"class", "module"}:
            self._class(info, node)
        elif node.type in {"method", "singleton_method"}:
            self._method(info, node, singleton)
        elif node.type == "singleton_class":
            if self.file.text(node.child_by_field_name("value")) == "self":
                self._body(info, node.child_by_field_name("body"), singleton=True)
        elif node.type == "assignment":
            self._constant(info, node)
        elif node.type == "call":
            self._macro(info, node, singleton)
        elif self.file.text(node) == "module_function":
            info.shares_methods = True

    def _class(self, outer: ClassInfo, node) -> None:
        name = self.file.constant(node.child_by_field_name("name"))
        if not name:
            return
        if not name.startswith("::") and "." not in name and outer.name:
            name = f"{outer.name}.{name}"
        info = self._info(name.removeprefix("::"), module=node.type == "module")
        superclass = node.child_by_field_name("superclass")
        if superclass is not None and superclass.named_children:
            base = self.file.constant(superclass.named_children[0])
            info.bases.append(base)
        self._body(info, node.child_by_field_name("body"))

    def _method(self, info: ClassInfo, node, singleton: bool) -> None:
        name = self.file.text(node.child_by_field_name("name"))
        if node.type == "singleton_method":
            target = self.file.text(node.child_by_field_name("object"))
            if target not in {"self", info.name.rpartition(".")[2]}:
                return
            singleton = True
        method = Method(
            self.file, info.name, name, singleton, node, parameters_of(self.file, node)
        )
        table = info.singletons if singleton else info.methods
        table.setdefault(name, []).append(method)

    def _constant(self, info: ClassInfo, node) -> None:
        left = node.child_by_field_name("left")
        if left is not None and left.type == "constant":
            value = node.child_by_field_name("right")
            info.constants.setdefault(self.file.text(left), []).append(value)

    def _macro(self, info: ClassInfo, node, singleton: bool) -> None:
        call = call_syntax(self.file, node)
        if call.receiver is not None and call.receiver.type != "self":
            self._block_definitions(info, node, singleton)
            return
        reader = _MACROS.get(call.name)
        if reader is not None:
            getattr(self, reader)(info, call)
        self._blocks(info, call, singleton)

    def _readers(self, info: ClassInfo, call) -> None:
        for argument in call.positional:
            info.readers.update(symbols(self.file, argument))

    def _extend(self, info: ClassInfo, call) -> None:
        info.shares_methods |= any(arg.type == "self" for arg in call.positional)

    def _module_function(self, info: ClassInfo, call) -> None:
        info.shares_methods = True

    def _hide(self, info: ClassInfo, call) -> None:
        info.hidden.update(self._named_methods(call))

    def _named_methods(self, call) -> list[str]:
        names = []
        for argument in call.positional:
            if argument.type == "method":
                names.append(self.file.text(argument.child_by_field_name("name")))
            else:
                names.extend(symbols(self.file, argument))
        return names

    def _blocks(self, info: ClassInfo, call, singleton: bool) -> None:
        for argument in call.positional:
            if argument.type in {"method", "singleton_method"}:
                self._method(
                    info, argument, singleton or call.name.endswith("class_method")
                )
        if call.block is None:
            return
        if call.name in _INHERITED_BODIES:
            self._body(info, call.block.child_by_field_name("body"), singleton=singleton)
        else:
            self._block_definitions(info, call.node, call.name == "class_methods")

    def _block_definitions(self, info: ClassInfo, node, singleton: bool) -> None:
        for definition in definitions_in_blocks(node):
            if definition.type in {"method", "singleton_method"}:
                if definition.parent.type != "argument_list":
                    self._method(info, definition, singleton)
            else:
                self._class(info, definition)

    def _mixins(self, info: ClassInfo, call) -> None:
        for argument in call.positional:
            name = self.file.constant(argument)
            if name:
                info.mixins.append(name)

    def _callback(self, info: ClassInfo, call) -> None:
        names = tuple(
            name for arg in call.positional for name in symbols(self.file, arg)
        )
        only = call.named.get("only")
        info.callbacks.append(
            Callback(
                names,
                None if only is None else symbols(self.file, only),
                symbols(self.file, call.named.get("except")),
                certain=call.plain and not {"if", "unless"} & set(call.named),
                skips=_CALLBACKS[call.name] == "skip_before_action",
            )
        )

    def _association(self, info: ClassInfo, call) -> None:
        names = symbols(self.file, call.positional[0]) if call.positional else ()
        target = key_text(self.file, call.named.get("class_name"))
        for name in names[:1]:
            info.associations[name] = (target or class_name_of(name)).replace("::", ".")

    def _scope(self, info: ClassInfo, call) -> None:
        if len(call.positional) < 2 or call.positional[1].type != "lambda":
            return
        for name in symbols(self.file, call.positional[0]):
            node = call.positional[1]
            method = Method(
                self.file, info.name, name, True, node, parameters_of(self.file, node)
            )
            info.singletons.setdefault(name, []).append(method)


def class_name_of(table: str) -> str:
    """``paid_orders`` as ``PaidOrder``; plurals Rails spells by rule only."""
    if table.endswith("ies"):
        singular = f"{table[:-3]}y"
    elif table.endswith(("sses", "shes", "ches", "xes")):
        singular = table[:-2]
    else:
        singular = table.removesuffix("s")
    return "".join(part[:1].upper() + part[1:] for part in singular.split("_"))


def is_constant(node) -> bool:
    return node is not None and node.type in CONSTANTS
