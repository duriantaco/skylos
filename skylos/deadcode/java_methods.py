"""Find the Java methods a call can run, across the files of a project.

A call through ``Shape shape`` runs the method of the object's real class, so
every subclass counts and so does everything it inherits. Methods are told
apart by name and number of arguments; classes by simple name.
"""

from __future__ import annotations

from collections import defaultdict

PREFIX = "~java."
_CLASS = PREFIX + "class:"
_ON_TYPE = PREFIX + "type:"
_ON_ANYTHING = PREFIX + "any:"
_IN_TEXT = PREFIX + "text:"
_SELF = PREFIX + "self:"
_SUPER = PREFIX + "super:"
# Marks a capitalised name that may be a class or a constant.
UNSURE = "?"


def class_fact(name: str, enclosing: str, bases: list[str]) -> str:
    return f"{_CLASS}{name}:{enclosing}:{','.join(bases)}"


def _called(name: str, count: int | None) -> str:
    return f"{name}:{'' if count is None else count}"


def call_on_type(type_name: str, name: str, count: int | None) -> str:
    return f"{_ON_TYPE}{type_name}:{_called(name, count)}"


def call_on_anything(name: str, count: int | None) -> str:
    return f"{_ON_ANYTHING}:{_called(name, count)}"


def named_in_text(name: str) -> str:
    """A string that can select a method by reflection, whoever declares it."""
    return f"{_IN_TEXT}:{_called(name, None)}"


def call_without_receiver(
    classes: list[str], name: str, count: int | None, caller: tuple[int, int]
) -> str:
    """``caller``: line and parameter count of a method that calls its own name."""
    line, parameters = caller
    return f"{_SELF}{','.join(classes)}:{_called(name, count)}:{line}:{parameters}"


def super_call(classes: list[str], name: str, count: int | None) -> str:
    return f"{_SUPER}{','.join(classes)}:{_called(name, count)}"


def _closure(start: set[str], edges) -> set[str]:
    found, pending = set(start), list(start)
    while pending:
        for name in edges.get(pending.pop(), ()):
            if name not in found:
                found.add(name)
                pending.append(name)
    return found


class JavaMethods:
    """Method lookup over every class the project declares."""

    def __init__(self, definitions, references, same_name_groups) -> None:
        self._same_name_groups = same_name_groups
        self._methods = defaultdict(list)
        self._other_languages = set()
        for definition in definitions:
            if not str(definition.filename).endswith(".java"):
                if definition.type == "class":
                    self._other_languages.add(definition.simple_name)
            if definition.type == "method":
                self._methods[definition.simple_name].append(definition)
        self._classes = set()
        self._bases = defaultdict(set)
        self._derived = defaultdict(set)
        for reference in references:
            if not reference.startswith(_CLASS):
                continue
            name, _enclosing, bases = reference[len(_CLASS) :].split(":")
            self._classes.add(name)
            for base in filter(None, bases.split(",")):
                self._bases[name].add(base)
                self._derived[base].add(name)
        self._paths: dict[str, set[str]] = {}

    def called(self, reference: str, file: str) -> list:
        """Definitions ``reference`` can run; empty for a class fact."""
        if reference.startswith(_CLASS):
            return []
        kind, _, rest = reference[len(PREFIX) :].partition(":")
        owners, name, count, *caller = rest.split(":")
        arity = int(count) if count else None
        named = [
            definition
            for definition in self._methods.get(name, ())
            if _accepts(definition, arity)
        ]
        if kind == "text":
            return named
        # A private method can only be called in the file that declares it.
        callable_here = [
            definition
            for definition in named
            if not getattr(definition, "java_private", False)
            or str(definition.filename) == file
        ]
        if kind == "any":
            return callable_here
        if kind == "super":
            return self._above(owners.split(","), named, callable_here)
        if kind == "type":
            found = self._on_type(owners, named, callable_here)
            return self._imported(owners.removesuffix(UNSURE), found, file)
        line, parameters = map(int, caller)
        return self._without_receiver(
            owners.split(","), named, callable_here, (file, line, parameters)
        )

    def _imported(self, type_name: str, found: list, file: str) -> list:
        """Of two classes called ``Util``, keep the one this file imports."""
        direct = [item for item in found if _owner(item) == type_name]
        visible = self._same_name_groups.resolve(direct, file, "jvm")
        if visible is None:
            return found
        return visible + [item for item in found if item not in direct]

    def _on_type(self, type_name: str, named: list, callable_here: list) -> list:
        unsure = type_name.endswith(UNSURE)
        type_name = type_name.removesuffix(UNSURE)
        found = []
        if type_name in self._classes or type_name in self._derived:
            found = self._among(self._path(type_name), named)
        if found:
            return found
        # ``REGISTRY.add(item)`` and ``Kind.Open.start()``: perhaps a constant,
        # even when the project also has a class called ``Open``.
        undecided = (
            unsure
            or type_name in self._other_languages
            or self._has_unseen_parent(type_name)
        )
        return callable_here if undecided else []

    def _has_unseen_parent(self, type_name: str) -> bool:
        """Whether a project class inherits from a type no Java file declares.

        A Kotlin or generated class in between hides what it inherits itself.
        """
        return type_name in self._classes and not (
            _closure({type_name}, self._bases) <= self._classes
        )

    def _above(self, owners: list[str], named: list, callable_here: list) -> list:
        above = _closure(set(owners), self._bases) - set(owners[:1])
        found = self._among(above, named)
        if found or not any(map(self._has_unseen_parent, owners)):
            return found
        return callable_here

    def _without_receiver(
        self,
        owners: list[str],
        named: list,
        callable_here: list,
        caller: tuple[str, int, int],
    ) -> list:
        for owner in owners:
            found = self._among(self._path(owner), named)
            if found:
                return [
                    definition
                    for definition in self._imported(owner, found, caller[0])
                    if (
                        str(definition.filename),
                        definition.line,
                        getattr(definition, "java_parameters", None),
                    )
                    != caller
                ]
            if self._has_unseen_parent(owner):
                break
        # A static import, or a method of a base class outside the project.
        return callable_here

    @staticmethod
    def _among(classes: set[str], named: list) -> list:
        return [item for item in named if _owner(item) in classes]

    def _path(self, type_name: str) -> set[str]:
        """Classes that supply the methods of an object declared as ``type_name``."""
        path = self._paths.get(type_name)
        if path is None:
            path = _closure(_closure({type_name}, self._derived), self._bases)
            self._paths[type_name] = path
        return path


def _owner(definition) -> str:
    """``Shape`` for a method in the body of ``new Shape() { ... }``."""
    return (
        getattr(definition, "java_anonymous_base", None)
        or definition.name.rpartition(".")[0]
    )


def _accepts(definition, arity: int | None) -> bool:
    least = getattr(definition, "java_parameters", None)
    if arity is None or least is None:
        return True
    return arity >= least if definition.java_variadic else arity == least
