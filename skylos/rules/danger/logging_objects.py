"""What an object built from a credential gives back.

``client = Api(token)`` keeps the token, but ``client.list_issues()`` answers
with issues and ``client.region`` with a region. Only a member named for a
credential, or a method that writes out the whole object, returns what the
object holds, and so do the few that hand back what was put in, such as the
headers of a request. Text and containers are different: their methods return
what they contain.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

_CREDENTIAL_MEMBER = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|passphrase|secrets?|token|credentials?|creds|"
    r"key|apikey|auth|authorization|bearer|jwt)(?:_|$)"
)
_WORD_START = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WRITES_OUT_OBJECT = frozenset(
    {
        "__repr__",
        "__str__",
        "_asdict",
        "as_dict",
        "asdict",
        "copy",
        "dict",
        "dumps",
        "model_copy",
        "model_dump",
        "model_dump_json",
        "serialize",
        "to_dict",
        "to_json",
        "to_string",
    }
)
# The whole URL, password included.
_FULL_URL_METHODS = frozenset({"geturl", "human_repr", "tostr", "unicode_string"})
_GIVES_BACK_INPUT = _FULL_URL_METHODS | {"as_bytes", "as_string", "headers"}
_CONTENT_METHODS = (
    frozenset(
        name
        for kind in (str, bytes, bytearray, list, tuple, dict, set, frozenset)
        for name in dir(kind)
        if not name.startswith("_")
    )
    | _FULL_URL_METHODS
    | {"digest", "getvalue", "hexdigest"}
)
_MAPPING_CLASS = re.compile(r"(?:Dict|Headers|Mapping)$")
PROCESS_TYPES = frozenset({"subprocess.CompletedProcess", "subprocess.Popen"})
_PROPERTIES = frozenset({"cached_property", "property"})
_CONTENT_MODULES = ("collections", "io", "pathlib", "string", "types")
_YIELDS = (ast.Yield, ast.YieldFrom, ast.Await)


def names_credential(name: str) -> bool:
    return bool(_CREDENTIAL_MEMBER.search(_WORD_START.sub("_", name).lower()))


def writes_out_object(method: str, built: bool) -> bool:
    return method in _WRITES_OUT_OBJECT or (built and method == "json")


def returns_content(method: str) -> bool:
    return method in _CONTENT_METHODS


def gives_back_input(member: str) -> bool:
    return member in _GIVES_BACK_INPUT


def _called_name(func: ast.AST) -> str:
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def builds_mapping(func: ast.AST) -> bool:
    """``CaseInsensitiveDict(headers)`` is looked up and looped over as
    ``headers`` is."""
    return bool(_MAPPING_CLASS.search(_called_name(func)))


def builds_object(func: ast.AST, api: str | None) -> bool:
    """A call of a class, going by its name. Standard containers and text
    buffers are left out: what they return is what was put in."""
    if not _called_name(func).lstrip("_")[:1].isupper():
        return False
    return (api or "").split(".", 1)[0] not in _CONTENT_MODULES


@dataclass(frozen=True, eq=False)
class ProjectClass:
    """A class of the scanned module whose methods can be read. ``supers``
    gives, for each method by identity, what ``super()`` finds there."""

    name: str
    methods: dict[str, ast.FunctionDef]
    properties: dict[str, ast.FunctionDef]
    attributes: frozenset[str]
    supers: dict[int, dict[str, ast.FunctionDef]]
    parameters: tuple[str, ...]
    prints_fields: bool


def project_classes(statements: list[ast.stmt]) -> dict[str, ProjectClass]:
    """Classes in source order, so that a base is known before what extends it."""
    classes: dict[str, ProjectClass] = {}
    for node in statements:
        if isinstance(node, ast.ClassDef) and not node.keywords:
            classes[node.name] = _project_class(node, classes)
    return classes


def _project_class(
    node: ast.ClassDef, known: dict[str, ProjectClass]
) -> ProjectClass:
    methods, properties = _own_members(node)
    functions = {
        child.name
        for child in node.body
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    attributes = _class_attributes(node)
    named = [base for base in node.bases if _last_name(base) != "object"]
    bases = [known[base.id] for base in named if getattr(base, "id", None) in known]
    inherited: dict[str, dict[str, ast.FunctionDef]] = {"methods": {}, "properties": {}}
    supers: dict[int, dict[str, ast.FunctionDef]] = {}
    parameters: dict[str, None] = {}
    for base in reversed(bases):
        inherited["methods"].update(base.methods)
        inherited["properties"].update(base.properties)
        supers.update(base.supers)
        parameters.update(dict.fromkeys(base.parameters))
    supers.update({id(method): inherited["methods"] for method in methods.values()})
    replaced = functions | attributes
    return ProjectClass(
        name=node.name,
        methods=_without(inherited["methods"], replaced) | methods,
        properties=_without(inherited["properties"], replaced) | properties,
        attributes=attributes.union(*(base.attributes for base in bases)) - functions,
        supers=supers,
        parameters=tuple(parameters | dict.fromkeys(_declared_fields(node))),
        prints_fields=bool(node.decorator_list)
        or len(bases) < len(named)
        or any(base.prints_fields for base in bases)
        or bool(functions & {"__repr__", "__str__", "__format__"}),
    )


def _without(table: dict, names: set[str]) -> dict:
    return {name: value for name, value in table.items() if name not in names}


def _own_members(node: ast.ClassDef) -> tuple[dict, dict]:
    """The methods and properties defined once, with a body that can be read."""
    kinds: dict[str, list] = {}
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = _member_kind(child)
            if kind != "accessor":
                kinds.setdefault(child.name, []).append((kind, child))
    members = {name: found[0] for name, found in kinds.items() if len(found) == 1}
    return tuple(
        {name: child for name, (kind, child) in members.items() if kind == wanted}
        for wanted in ("method", "property")
    )


def _member_kind(function: ast.AST) -> str:
    decorators = [_last_name(item) for item in function.decorator_list]
    if decorators in (["setter"], ["deleter"]):
        return "accessor"
    if not _is_readable(function):
        return "unreadable"
    if not decorators:
        return "method"
    if len(decorators) == 1 and decorators[0] in _PROPERTIES:
        return "property"
    return "unreadable"


def _class_attributes(node: ast.ClassDef) -> set[str]:
    """Names given a value in the class body, before any credential arrives."""
    names = set()
    for child in node.body:
        targets = child.targets if isinstance(child, ast.Assign) else []
        if isinstance(child, ast.AnnAssign) and child.value is not None:
            targets = [child.target]
        names.update(target.id for target in targets if isinstance(target, ast.Name))
    return names


def _is_readable(function: ast.AST) -> bool:
    return (
        isinstance(function, ast.FunctionDef)
        and bool(function.args.posonlyargs or function.args.args)
        and not any(isinstance(node, _YIELDS) for node in ast.walk(function))
    )


def _declared_fields(node: ast.ClassDef) -> tuple[str, ...]:
    """The order in which a dataclass takes its fields."""
    if "dataclass" not in {_last_name(item) for item in node.decorator_list}:
        return ()
    return tuple(
        child.target.id
        for child in node.body
        if isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name)
    )


def _last_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return getattr(node, "id", "")
