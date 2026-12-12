"""What an object built from a credential gives back.

``client = Api(token)`` keeps the token, but ``client.list_issues()`` answers
with issues and ``client.region`` with a region. Only a member named for a
credential, or a method that writes out the whole object, returns what the
object holds. Text and containers are different: their methods return what they
contain.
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
_CONTENT_METHODS = frozenset(
    name
    for kind in (str, bytes, bytearray, list, tuple, dict, set, frozenset)
    for name in dir(kind)
    if not name.startswith("_")
) | {"digest", "getvalue", "hexdigest"}
_CONTENT_MODULES = ("collections", "io", "pathlib", "string", "types")
_YIELDS = (ast.Yield, ast.YieldFrom, ast.Await)


def names_credential(name: str) -> bool:
    return bool(_CREDENTIAL_MEMBER.search(_WORD_START.sub("_", name).lower()))


def writes_out_object(method: str, built: bool) -> bool:
    return method in _WRITES_OUT_OBJECT or (built and method == "json")


def returns_content(method: str) -> bool:
    return method in _CONTENT_METHODS


def builds_object(func: ast.AST, api: str | None) -> bool:
    """A call of a class, going by its name. Standard containers and text
    buffers are left out: what they return is what was put in."""
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    if not name.lstrip("_")[:1].isupper():
        return False
    return (api or "").split(".", 1)[0] not in _CONTENT_MODULES


@dataclass(frozen=True, eq=False)
class ProjectClass:
    """A class of the scanned module whose methods can be read."""

    name: str
    methods: dict[str, ast.FunctionDef]
    properties: dict[str, ast.FunctionDef]
    parameters: tuple[str, ...]
    prints_fields: bool


def project_classes(statements: list[ast.stmt]) -> dict[str, ProjectClass]:
    return {
        node.name: _project_class(node)
        for node in statements
        if isinstance(node, ast.ClassDef) and not node.keywords
    }


def _project_class(node: ast.ClassDef) -> ProjectClass:
    methods, properties, seen = {}, {}, set()
    for child in node.body:
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for table in (methods, properties):
            table.pop(child.name, None)
        if child.name in seen or not _is_readable(child):
            continue
        seen.add(child.name)
        if not child.decorator_list:
            methods[child.name] = child
        elif [_last_name(item) for item in child.decorator_list] == ["property"]:
            properties[child.name] = child
    plain_bases = all(_last_name(base) == "object" for base in node.bases)
    own = {child.name for child in node.body if isinstance(child, ast.FunctionDef)}
    return ProjectClass(
        name=node.name,
        methods=methods,
        properties=properties,
        parameters=_declared_fields(node),
        prints_fields=bool(node.decorator_list)
        or not plain_bases
        or bool(own & {"__repr__", "__str__", "__format__"}),
    )


def _is_readable(function: ast.AST) -> bool:
    return (
        isinstance(function, ast.FunctionDef)
        and bool(function.args.posonlyargs or function.args.args)
        and function.args.vararg is None
        and function.args.kwarg is None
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
