"""Find the project function that a Kotlin call runs, across files."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from skylos.visitors.languages.kotlin._names import CLASS_RE, FUN_RE, parse_param
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    skip_space,
    split_top_level,
)

_PACKAGE_RE = re.compile(r"(?m)^\s*package\s+(?P<name>[\w.`]+)")
_HEADER_NAME_RE = re.compile(r"[:,]\s*(?P<name>[A-Z]\w*)")
_HEADER_REACH = 600
_SUPERTYPE_RE = re.compile(
    rf"\s*(?:{IDENT}\s*\.\s*)*(?P<name>{IDENT})\s*(?:{GENERIC})?\s*(?:\(|\bby\b|$)"
)
_LENDING_RE = re.compile(
    r"(?:\bwith\s*\((?:[^()\n]|\([^()\n]*\))*\)|\.\s*(?:apply|run))\s*\{"
)
_PRIVATE_RE = re.compile(r"\bprivate\s+(?:[a-z]+\s+)*$")
_MODIFIER_REACH = 60
_MAX_PARENTS = 4


@dataclass(frozen=True)
class Place:
    """One function and the file it is written in."""

    file: KotlinFile
    function: object


@dataclass(frozen=True)
class CallShape:
    """What is written at a call: ``receiver`` is a type, "" when there is none."""

    name: str
    receiver: str
    count: int
    labels: frozenset[str]
    position: int


class KotlinFile:
    def __init__(self, path: str, scanner) -> None:
        self.path = path
        self.scanner = scanner
        package = _PACKAGE_RE.search(scanner.code)
        self.package = package.group("name").replace("`", "") if package else ""

    def __hash__(self) -> int:
        return hash(self.path)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, KotlinFile) and other.path == self.path

    def named(self, name: str) -> list:
        return [item for item in self.scanner.functions if item.name == name]

    def is_private(self, function) -> bool:
        first = max(0, function.keyword - _MODIFIER_REACH)
        return bool(_PRIVATE_RE.search(self.scanner.code[first : function.keyword]))

    def is_nested(self, function) -> bool:
        return any(
            other.start <= function.keyword < other.end
            for other in self.scanner.functions
            if other is not function
        )


def supertypes(header: str) -> list[str]:
    """The names written after the colon of a class header."""
    depth = 0
    for index, char in enumerate(header):
        if char in "([<":
            depth += 1
        elif char in ")]>":
            depth -= 1
        elif char == ":" and depth == 0:
            found = [
                _SUPERTYPE_RE.match(part)
                for part in split_top_level(header[index + 1 :])
            ]
            return [match.group("name").strip("`") for match in found if match]
    return []


@dataclass
class _Index:
    """File paths by what a quick read of their text says they declare."""

    classes: dict[str, list[str]] = field(default_factory=dict)
    functions: dict[str, list[str]] = field(default_factory=dict)
    mentioned: dict[str, list[str]] = field(default_factory=dict)

    def add(self, path: str, text: str) -> None:
        for match in CLASS_RE.finditer(text):
            name = match.group("name").strip("`")
            _remember(self.classes, name, path)
            header = text[match.end() : match.end() + _HEADER_REACH].partition("{")[0]
            for parent in _HEADER_NAME_RE.finditer(header):
                _remember(self.mentioned, parent.group("name"), path)
        for match in FUN_RE.finditer(text):
            _remember(self.functions, match.group("name").strip("`"), path)


def _remember(index: dict[str, list[str]], name: str, path: str) -> None:
    paths = index.setdefault(name, [])
    if path not in paths[-1:]:
        paths.append(path)


class KotlinProject:
    """Resolves types and calls; every doubtful answer is "unknown"."""

    def __init__(self, open_file: Callable[[str], KotlinFile | None]) -> None:
        self.open_file = open_file
        self.index = _Index()
        self._enums: dict[tuple[str, str], bool] = {}

    def classes_named(
        self, file: KotlinFile, name: str
    ) -> list[tuple[KotlinFile, object]]:
        """The classes ``name`` can mean in ``file``; more than one is unknown."""
        name = name.rpartition(".")[2]
        own = [(file, item) for item in file.scanner.classes if item.name == name]
        if own:
            return own
        path = file.scanner.origins.imports.bindings.get(name)
        if path is not None:
            package, _, name = path.rpartition(".")
            packages = {package, package.rpartition(".")[0]}
        else:
            packages = {file.package, *self._star_packages(file)}
        return [
            (other, item)
            for other in self._files(self.index.classes, name)
            if other.package in packages
            for item in other.scanner.classes
            if item.name == name
        ]

    def property_type(self, file: KotlinFile, type_name: str, name: str) -> str | None:
        found = self.classes_named(file, type_name)
        if len(found) != 1:
            return None
        other, owner = found[0]
        declared = other.scanner._declared_property(owner, name)
        return (
            declared if declared and other.scanner._is_scalar_type(declared) else None
        )

    def is_enum(self, file: KotlinFile, name: str) -> bool:
        if name not in self.index.classes:
            return False
        key = (file.path, name)
        if key not in self._enums:
            found = self.classes_named(file, name)
            self._enums[key] = len(found) == 1 and found[0][0].scanner.origins.is_enum(
                found[0][1].name
            )
        return self._enums[key]

    def targets(self, file: KotlinFile, call: CallShape) -> list[Place]:
        """The project functions a call can run."""
        if call.receiver:
            places = self._methods_of_type(file, call)
            places = places or self._extensions(file, call)
        else:
            places = self._unqualified(file, call)
        return [
            place
            for place in places
            if _accepts(place, call)
            and (place.file is file or not place.file.is_private(place.function))
        ]

    def _files(self, index: dict[str, list[str]], name: str) -> Iterable[KotlinFile]:
        for path in index.get(name, ()):
            file = self.open_file(path)
            if file is not None:
                yield file

    @staticmethod
    def _star_packages(file: KotlinFile) -> set[str]:
        return {path.rstrip(".") for path in file.scanner.origins.imports.packages}

    def _methods_of_type(self, file: KotlinFile, call: CallShape) -> list[Place]:
        found = self.classes_named(file, call.receiver)
        if len(found) != 1:
            return []
        methods = self._methods(*found[0], call.name)
        return methods or self._implementations(*found[0], call.name)

    def _methods(
        self, file: KotlinFile, owner, name: str, depth: int = 0
    ) -> list[Place]:
        """Functions of a class or, when it has none, of its project parents."""
        own = [
            Place(file, item)
            for item in file.named(name)
            if item.owner is owner and not item.receiver and not file.is_nested(item)
        ]
        if own or depth == _MAX_PARENTS:
            return own
        for parent in supertypes(owner.header):
            found = self.classes_named(file, parent)
            if len(found) == 1 and found[0][1] is not owner:
                own += self._methods(*found[0], name, depth + 1)
        return own

    def _implementations(self, file: KotlinFile, owner, name: str) -> list[Place]:
        """The functions of the classes that implement an interface."""
        found = []
        for other in self._files(self.index.mentioned, owner.name):
            for item in other.scanner.classes:
                if owner.name not in supertypes(item.header):
                    continue
                parents = self.classes_named(other, owner.name)
                if len(parents) == 1 and parents[0][1] is owner:
                    found += self._methods(other, item, name)
        return found

    def _extensions(self, file: KotlinFile, call: CallShape) -> list[Place]:
        return [
            place
            for place in self._top_level(file, call.name)
            if place.function.receiver == call.receiver
        ]

    def _unqualified(self, file: KotlinFile, call: CallShape) -> list[Place]:
        if file.scanner.origins.bindings.visible(call.name, call.position) is not None:
            return []
        if _has_lent_receiver(file, call.position):
            return []
        local = _local_functions(file, call)
        if local:
            return local
        around = [
            item
            for item in file.scanner.classes
            if item.start < call.position < item.end
        ]
        for owner in sorted(around, key=lambda item: -item.start):
            methods = self._methods(file, owner, call.name)
            if methods:
                return methods
        return self._top_level(file, call.name)

    def _top_level(self, file: KotlinFile, name: str) -> list[Place]:
        own = _free_functions(file, name)
        if own:
            return own
        path = file.scanner.origins.imports.bindings.get(name)
        if path is not None:
            package, _, name = path.rpartition(".")
            packages = {package}
        else:
            packages = {file.package, *self._star_packages(file)}
        return [
            place
            for other in self._files(self.index.functions, name)
            if other.package in packages
            for place in _free_functions(other, name)
        ]


def _has_lent_receiver(file: KotlinFile, position: int) -> bool:
    """Whether a call is in ``with(x) { }``, where it can be a method of ``x``."""
    function = min(
        (item for item in file.scanner.functions if item.start <= position < item.end),
        key=lambda item: item.end - item.start,
        default=None,
    )
    if function is None:
        return False
    lexed = file.scanner.lexed
    return any(
        position < lexed.close_of(match.end() - 1)
        for match in _LENDING_RE.finditer(lexed.code, function.start, position)
    )


def _local_functions(file: KotlinFile, call: CallShape) -> list[Place]:
    """Functions declared inside a function that the call is in."""
    around = [
        item
        for item in file.scanner.functions
        if item.start <= call.position < item.end
    ]
    return [
        Place(file, item)
        for item in file.named(call.name)
        if any(
            other is not item and other.start <= item.keyword < other.end
            for other in around
        )
    ]


def _free_functions(file: KotlinFile, name: str) -> list[Place]:
    return [
        Place(file, item)
        for item in file.named(name)
        if item.owner is None and not file.is_nested(item)
    ]


def parameter_texts(file: KotlinFile, function) -> list[str]:
    code = file.scanner.code
    match = FUN_RE.match(code, function.keyword)
    if match is None:
        return []
    opening = skip_space(code, match.end() - 1)
    closing = file.scanner.lexed.close_of(opening)
    return split_top_level(code[opening + 1 : closing])


def _accepts(place: Place, call: CallShape) -> bool:
    """Whether a function can be called with this many arguments and these labels."""
    texts = parameter_texts(place.file, place.function)
    params = [parse_param(text) for text in texts]
    if any(param is None for param in params):
        return False
    if not call.labels <= {param.name for param in params}:
        return False
    if any(re.match(r"\s*(?:\w+\s+)*vararg\b", text) for text in texts):
        return True
    required = sum("=" not in text.replace("=>", "") for text in texts)
    return required <= call.count <= len(texts)
