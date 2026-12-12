"""Functions, methods and classes that PHP code names in strings.

PHP calls ``'name'``, ``'Class::method'`` and ``[$object, 'method']`` like
functions, ``$this->$name()`` picks a method by the text of a string and
``new $name`` a class. Hooks, sort callbacks and dispatch tables reach their
targets only this way.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass, field

SPELLED_PREFIX = "~spelled."
METHOD_PREFIX = "~method."
CLASS_PATTERN_PREFIX = "~classes."

_SLASH = "\\"
_MIN_CLASS_PATTERN = 4

_NAME = re.compile(r"[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff]*")
_NAMESPACE = re.compile(rf"\\?(?:{_NAME.pattern}\\)+")
_QUALIFIED = re.compile(rf"\\?(?:{_NAME.pattern}\\)+{_NAME.pattern}")
_STATIC_METHOD = re.compile(rf"\\?((?:{_NAME.pattern}\\)*{_NAME.pattern})::({_NAME.pattern})")
_EXISTENCE_CHECKS = frozenset({"function_exists", "class_exists"})
_STRINGS = frozenset({"string", "encapsed_string"})
_COMPUTED_CLASSES = frozenset(
    {
        "variable_name",
        "member_access_expression",
        "scoped_property_access_expression",
        "subscript_expression",
        "parenthesized_expression",
    }
)
_TEXT_PARTS = frozenset({"string_content", "escape_sequence"})
_CALLS = {
    "function_call_expression": "function",
    "member_call_expression": "name",
    "nullsafe_member_call_expression": "name",
    "scoped_call_expression": "name",
}
# ``invokeMethod($object, 'name')`` helpers and reflection select by name.
_SELECTS_METHOD = re.compile(r"method|invoke|call", re.IGNORECASE)


def literal_text(node, get_text: Callable) -> str | None:
    """The text of a string literal without interpolated parts."""
    if node is None or node.type not in _STRINGS:
        return None
    if any(child.type not in _TEXT_PARTS for child in node.named_children):
        return None
    return get_text(node)[1:-1].replace("\\\\", "\\")


def _called_name(node, get_text: Callable) -> str:
    """The function or method that receives ``node`` directly as an argument."""
    if node.parent is None or node.parent.type != "argument":
        return ""
    call = node.parent.parent.parent if node.parent.parent else None
    if call is None:
        return ""
    if call.type == "object_creation_expression":
        named = call.named_children
        return get_text(named[0]) if named else ""
    callee = call.child_by_field_name(_CALLS.get(call.type, "name"))
    return get_text(callee) if callee is not None else ""


@dataclass
class SpelledMethods:
    """Method names a file spells, for classes that select methods by value."""

    selects_by_value: bool = False
    creates_by_value: bool = False
    names: set[str] = field(default_factory=set)
    patterns: set[tuple[str, str]] = field(default_factory=set)
    callbacks: list[tuple[str | None, str, int]] = field(default_factory=list)

    def selects(self, method: str) -> bool:
        if not self.selects_by_value:
            return False
        name = method.casefold()
        return name in self.names or any(
            name.startswith(start) and name.endswith(end)
            for start, end in self.patterns
        )

    def add_parts(self, start: str, end: str) -> None:
        """A name built around a computed part, such as ``'migrate_' . $step``."""
        if all(not part or _NAME.fullmatch(f"_{part}") for part in (start, end)):
            if start or end:
                self.patterns.add((start.casefold(), end.casefold()))


class CallableNames:
    """Collect the references one file makes through strings."""

    def __init__(
        self,
        get_text: Callable,
        add_ref: Callable,
        owner_of: Callable,
        spelled: SpelledMethods,
    ):
        self.get_text = get_text
        self.add_ref = add_ref
        self.owner_of = owner_of
        self.spelled = spelled

    def visit(self, node, *, namespace, current_class, current_callable) -> None:
        if node.type in _STRINGS:
            self._string(node, current_class, current_callable)
        elif node.type == "array_creation_expression":
            self._pair(node, current_class, current_callable)
        elif node.type == "binary_expression":
            self._joined(node, current_class, current_callable, namespace)
        elif node.type == "object_creation_expression":
            created = node.named_children[0] if node.named_children else None
            if created is not None and created.type in _COMPUTED_CLASSES:
                self.spelled.creates_by_value = True
        elif node.type in _CALLS and node.type != "function_call_expression":
            name = node.child_by_field_name("name")
            if name is not None and name.type != "name":
                self.spelled.selects_by_value = True

    def _string(self, node, current_class, current_callable) -> None:
        text = literal_text(node, self.get_text)
        if text is None:
            if node.type == "encapsed_string":
                parts = node.named_children
                self._computed(self._edge(parts), self._edge(parts[::-1]), node)
            return
        if not _is_join(node.parent):
            self._text(text, node, current_class, current_callable)

    def _text(self, text, node, current_class, current_callable) -> None:
        if _NAMESPACE.fullmatch(text):
            self._classes(text, "", node.start_byte)
            return
        if _QUALIFIED.fullmatch(text):
            name = text.lstrip(_SLASH).replace("\\", ".")
            self.add_ref(name, node.start_byte, current_callable=None)
            return
        static = _STATIC_METHOD.fullmatch(text)
        if static:
            self._static_method(static, node, current_class)
            return
        text = text.removeprefix(_SLASH)
        if not _NAME.fullmatch(text):
            return
        self.spelled.names.add(text.casefold())
        called = _called_name(node, self.get_text)
        own_name = (current_callable or "").rpartition(".")[2]
        # A guard around a declaration, or a function writing its own name
        # into a message, does not call it.
        if called.casefold().lstrip("\\") in _EXISTENCE_CHECKS or text == own_name:
            return
        self.add_ref(SPELLED_PREFIX + text, node.start_byte, current_callable=None)
        if _SELECTS_METHOD.search(called):
            self.add_ref(METHOD_PREFIX + text, node.start_byte, current_callable=None)

    def _edge(self, parts) -> str:
        """The literal text before the first computed part."""
        known = itertools.takewhile(lambda part: part.type in _TEXT_PARTS, parts)
        texts = [self.get_text(part).replace("\\\\", "\\") for part in known]
        if parts[0].end_byte > parts[-1].end_byte:
            texts.reverse()
        return "".join(texts)

    def _static_method(self, match, node, current_class) -> None:
        owner, method = match.group(1).replace("\\", "."), match.group(2)
        if owner.casefold() in {"self", "static", "parent"}:
            owner = current_class or owner
        self.add_ref(owner, node.start_byte, current_callable=None)
        self.add_ref(f"{owner}.{method}", node.start_byte, current_callable=None)

    def _pair(self, node, current_class, current_callable) -> None:
        """``[$object, 'method']`` and ``[SomeClass::class, 'method']``."""
        values = [child for child in node.named_children if child.type != "comment"]
        if len(values) != 2 or any(len(value.named_children) != 1 for value in values):
            return
        owner_node, name_node = (value.named_children[0] for value in values)
        owner = self._pair_owner(owner_node, current_class)
        if literal_text(name_node, self.get_text) is None and owner == current_class:
            self.spelled.selects_by_value = True
        for method in self._possible_names(name_node):
            if owner:
                self.spelled.callbacks.append(
                    (current_callable, f"{owner}.{method}", node.start_byte)
                )
            else:
                self.add_ref(
                    METHOD_PREFIX + method, node.start_byte, current_callable=None
                )

    def _possible_names(self, node):
        """Method names the second item can hold: a literal, or either branch."""
        if node.type == "conditional_expression":
            branches = [
                node.child_by_field_name("body"),
                node.child_by_field_name("alternative"),
            ]
            for branch in branches:
                if branch is not None:
                    yield from self._possible_names(branch)
            return
        name = literal_text(node, self.get_text) or ""
        if name.casefold().startswith("parent::"):
            name = name[len("parent::") :]
        if _NAME.fullmatch(name):
            yield name

    def _pair_owner(self, node, current_class) -> str | None:
        text = self.get_text(node).lstrip("& ")
        if text in {"$this", "__CLASS__"}:
            return current_class
        if node.type == "class_constant_access_expression":
            owner, *rest = node.named_children
            if rest and self.get_text(rest[-1]).casefold() == "class":
                return self.owner_of(owner)
            return None
        name = literal_text(node, self.get_text)
        if name is not None:
            return name.lstrip("\\").replace("\\", ".") or None
        return None

    def _joined(self, node, current_class, current_callable, namespace) -> None:
        """A name built from parts, read once for the whole expression."""
        if not _is_join(node) or _is_join(node.parent):
            return
        parts = []
        pending = [node]
        while pending:
            part = pending.pop()
            if _is_join(part):
                pending += [
                    part.child_by_field_name("right"),
                    part.child_by_field_name("left"),
                ]
            elif self.get_text(part) == "__NAMESPACE__":
                parts.append(namespace.replace(".", "\\"))
            else:
                parts.append(literal_text(part, self.get_text))
        if None not in parts:
            self._text("".join(parts), node, current_class, current_callable)
            return
        start = "".join(itertools.takewhile(_is_known, parts))
        end = "".join(reversed([*itertools.takewhile(_is_known, reversed(parts))]))
        self._computed(start, end, node)

    def _computed(self, start: str, end: str, node) -> None:
        """A name with a part only known at run time."""
        self.spelled.add_parts(start, end)
        if "\\" in start:
            self._classes(start, end, node.start_byte)

    def _classes(self, start: str, end: str, position: int) -> None:
        pattern = f"{start.lstrip(_SLASH)}*{end}".replace("\\", ".")
        self.add_ref(CLASS_PATTERN_PREFIX + pattern, position, current_callable=None)

    def finish(self, private_methods: set[str], refs: list[tuple]) -> None:
        """Settle what needs the whole file: callbacks and class patterns."""
        self._callbacks(private_methods, refs)
        if self.spelled.creates_by_value:
            for start, end in self.spelled.patterns:
                if len(start) + len(end) >= _MIN_CLASS_PATTERN:
                    self._classes(start, end, -1)


    def _callbacks(self, private_methods: set[str], refs: list[tuple]) -> None:
        """A callback named only by an unused private method is unused as well."""
        waiting = self.spelled.callbacks
        while waiting:
            mentioned = {ref[0].rpartition(".")[2].casefold() for ref in refs}
            idle = {
                method
                for method in private_methods
                if method.rpartition(".")[2].casefold() not in mentioned
            }
            live = [callback for callback in waiting if callback[0] not in idle]
            if not live:
                return
            for _caller, target, position in live:
                self.add_ref(target, position, current_callable=None)
            waiting = [callback for callback in waiting if callback[0] in idle]


def _is_known(part: str | None) -> bool:
    return part is not None


def _is_join(node) -> bool:
    if node is None or node.type != "binary_expression":
        return False
    operator = node.child_by_field_name("operator")
    return operator is not None and operator.type == "."


def class_pattern(reference: str) -> re.Pattern[str]:
    """The class names a ``CLASS_PATTERN_PREFIX`` reference can create.

    Without a fixed ending the computed part is one class name, not a whole
    namespace below the fixed start.
    """
    start, _, end = reference[len(CLASS_PATTERN_PREFIX) :].partition("*")
    middle = r".+" if end else r"[^.]+"
    return re.compile(re.escape(start) + middle + re.escape(end), re.IGNORECASE)
