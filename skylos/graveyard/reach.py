"""Decide when reading names cannot prove that code is unused.

A name can also be reached from a framework, a string built at run time, a
parent class or another project. Code that might be reached that way gets no
tombstone, whether it is dead or not.
"""

from __future__ import annotations

import ast
import os
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from skylos.graveyard.history import listed_files
from skylos.graveyard.source_names import without_comment

# pytest hooks, Jupyter's _repr_html_, AWS Lambda and WSGI entry points, Ansible
# modules, Hugging Face endpoints, Apps Script triggers, GDB printers and the
# middleware methods of Falcon, Django and Scrapy.
_PLATFORM_NAME = re.compile(
    r"pytest_\w+|_\w+_|(lambda_)?handler|application|(Filter|Test|Vars)Module|EndpointHandler"
    r"|on(Open|Edit|Install|SelectionChange|FormSubmit)|do(Get|Post)"
    r"|to_string|children|display_hint"
    r"|process_(request|resource|response|startup|shutdown|view|exception|template_response"
    r"|item|spider_\w+)(_ws)?(_async)?"
)
_PLATFORM_SIGNATURES = (["event", "context"], ["environ", "start_response"])
_ROUTED_FOLDER = re.compile(r"(^|/)(pages|routes|app|screens|functions|api)/")
_TOOL_CONFIG = re.compile(r"\.config\.\w+$")
_KEPT_ON_PURPOSE = re.compile(
    r"\btests?\b|compat|deprecat|legacy|\bold\b|\bexternal|\bplugins?\b"
    r"|\bkept (only )?(for|so|to)\b|\b(do not|don.t|never) (remove|delete)\b",
    re.I,
)
_DYNAMIC_LOOKUP = re.compile(
    rb"\bgetattr\(|\bglobals\(|\bimport_module\b|\bhasattr\(|\b__dict__\b|\bvars\("
)
_LOOKS_UP_ANYTHING = frozenset(
    ("globals", "locals", "vars", "eval", "exec", "import_module", "__import__", "Fire")
)
# A class with any other parent can be found or called through that parent.
_PLAIN_BASES = frozenset(
    (
        "object Generic ABC Exception RuntimeError ValueError TypeError KeyError UserWarning "
        "Warning NamedTuple TypedDict Enum str int dict list tuple"
    ).split()
)
_ANY = "\0"
_MAX_DEFINITION_LINES = 2000


def definition_size(root: Path | str, path: str, line: int) -> int:
    """Lines of the definition, by indentation or by brackets."""
    try:
        text = (
            (Path(root) / path).read_text("utf-8", "replace").splitlines()[line - 1 :]
        )
    except OSError:
        return 1
    if not text:
        return 1
    indent = len(text[0]) - len(text[0].lstrip())
    last = 1
    for number, row in enumerate(text[1:_MAX_DEFINITION_LINES], 2):
        stripped = row.strip()
        if not stripped:
            continue
        if len(row) - len(row.lstrip()) <= indent and stripped[0] not in ")}]":
            break
        last = number
    return last


def _fixed_text(node: ast.AST) -> str:
    """A string the code puts together, with ``_ANY`` for each unknown part."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else _ANY
    if isinstance(node, ast.JoinedStr):
        return "".join(_fixed_text(part) for part in node.values)
    if isinstance(node, ast.BinOp):
        return _fixed_operator_text(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        template = node.func.value
        if node.func.attr == "format" and isinstance(template, ast.Constant):
            return re.sub(r"\{[^{}]*\}", _ANY, str(template.value))
    return _ANY


def _fixed_operator_text(node: ast.BinOp) -> str:
    if isinstance(node.op, ast.Add):
        return _fixed_text(node.left) + _fixed_text(node.right)
    if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
        return re.sub(r"%\w", _ANY, str(node.left.value))
    return _ANY


def name_fits(name: str, text: str) -> bool:
    if _ANY not in text:
        return name == text
    first, *middle, last = text.split(_ANY)
    start, end = len(first), len(name) - len(last)
    if start > end or not name.startswith(first) or not name.endswith(last):
        return False
    for part in middle:
        start = name.find(part, start, end)
        if start < 0:
            return False
        start += len(part)
    return True


def _name_patterns(tree: ast.AST) -> Iterator[str]:
    for node in ast.walk(tree):
        if not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
            continue
        try:
            text = _fixed_text(node)
        except RecursionError:
            continue
        known = text.replace(_ANY, "")
        if re.fullmatch(r"\w+", known) and re.search(r"[A-Za-z_]{3}", known):
            yield text


def built_name_patterns(root: Path | str) -> set[str]:
    """Patterns of the names that any Python file here builds and then looks up."""
    found: set[str] = set()
    for path in listed_files(root, "--", "*.py"):
        file = Path(root) / path
        if file.is_symlink() or not file.is_file():
            continue
        source = file.read_bytes()
        if not _DYNAMIC_LOOKUP.search(source):
            continue
        try:
            found.update(_name_patterns(ast.parse(source)))
        except (SyntaxError, ValueError, RecursionError):
            continue
    return found


def build_backends(root: Path | str) -> tuple[str, ...]:
    """Modules that pyproject.toml names as build backend, whose functions pip calls."""
    found = []
    for path in listed_files(root, "--", "pyproject.toml", "*/pyproject.toml"):
        try:
            data = tomllib.loads((Path(root) / path).read_text("utf-8"))
            backend = data.get("build-system", {}).get("build-backend", "")
        except (OSError, ValueError, AttributeError):
            continue
        found.append(str(backend).split(":")[0].replace(".", "/"))
    return tuple(filter(None, found))


def _base_name(base: ast.expr) -> str:
    if isinstance(base, ast.Subscript):
        base = base.value
    if isinstance(base, ast.Attribute):
        return base.attr
    return getattr(base, "id", "?")


def _has_parent(cls: ast.ClassDef) -> bool:
    return bool(cls.keywords) or any(
        _base_name(base) not in _PLAIN_BASES for base in cls.bases
    )


def _is_called_from_java(cls: ast.ClassDef) -> bool:
    """Py4J calls a class whose inner class ``Java`` lists the interfaces it implements."""
    return any(
        getattr(target, "id", "") == "implements"
        for inner in cls.body
        if isinstance(inner, ast.ClassDef) and inner.name == "Java"
        for statement in inner.body
        if isinstance(statement, ast.Assign)
        for target in statement.targets
    )


@dataclass
class _PythonFile:
    """What a file can reach through a name it only has while it runs.

    ``globals()[word]`` can return anything in the file. ``getattr(thing, word)``
    only returns what belongs to that thing, so it can reach a method, and a
    plain function only when the thing is a module.
    """

    tree: ast.AST | None
    looks_up_anything: bool = False
    looks_up_methods: bool = False

    @classmethod
    def read(cls, file: Path) -> _PythonFile:
        try:
            tree = ast.parse(file.read_bytes())
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            return cls(None, looks_up_anything=True)
        found = cls(tree)
        for node in ast.walk(tree):
            found._note_lookup(node)
        return found

    def _note_lookup(self, node: ast.AST) -> None:
        if isinstance(node, ast.Attribute):
            self.looks_up_anything |= node.attr in ("modules", "import_module", "Fire")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            self.looks_up_anything |= node.func.id in _LOOKS_UP_ANYTHING
            if node.func.id == "getattr" and len(node.args) > 1:
                self.looks_up_methods |= not isinstance(node.args[1], ast.Constant)


def _is_type_checking_block(node: ast.AST) -> bool:
    return isinstance(node, ast.If) and any(
        "TYPE_CHECKING" in (getattr(part, "id", ""), getattr(part, "attr", ""))
        for part in ast.walk(node.test)
    )


_Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


def _find_definition(
    tree: ast.AST, name: str
) -> tuple[ast.AST, _Definition, bool] | None:
    """The parent, the definition, and whether only a type checker reads it."""
    typing_only: set[int] = set()
    for parent in ast.walk(tree):
        for node in ast.iter_child_nodes(parent):
            if _is_type_checking_block(node):
                typing_only.update(id(inner) for inner in ast.walk(node))
            if isinstance(node, _Definition) and node.name == name:
                return parent, node, id(node) in typing_only
    return None


def _definition_may_be_called(node: _Definition) -> bool:
    if node.decorator_list or _KEPT_ON_PURPOSE.search(ast.get_docstring(node) or ""):
        return True
    if isinstance(node, ast.ClassDef):
        return _has_parent(node)
    return [arg.arg for arg in node.args.args[:2]] in _PLATFORM_SIGNATURES


def _class_may_call_its_methods(cls: ast.ClassDef) -> bool:
    return _has_parent(cls) or bool(cls.decorator_list) or _is_called_from_java(cls)


@dataclass
class ReachCheck:
    root: Path
    built_names: set[str] = field(init=False)
    backends: tuple[str, ...] = field(init=False)
    _files: dict[str, _PythonFile] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.built_names = built_name_patterns(self.root)
        self.backends = build_backends(self.root)

    def may_be_reached(self, name: str, path: str, line: int, kind: str) -> bool:
        return (
            self._is_called_by_convention(name, path)
            or self._comment_says_keep(path, line)
            or self._code_may_reach(name, path, line, kind)
        )

    def _is_called_by_convention(self, name: str, path: str) -> bool:
        module = os.path.splitext(path)[0].removesuffix("/__init__")
        return (
            bool(_PLATFORM_NAME.fullmatch(name))
            or any(name_fits(name, text) for text in self.built_names)
            or module.endswith(self.backends)
            or bool(_TOOL_CONFIG.search(path))
        )

    def _lines(self, path: str) -> list[str]:
        return (self.root / path).read_text("utf-8", "replace").splitlines()

    def _comment_says_keep(self, path: str, line: int) -> bool:
        lines = self._lines(path)
        first = above = line - 1
        if first >= len(lines):
            return False
        while above > 0 and _is_blank_or_comment(lines[above - 1]):
            above -= 1
        body = lines[first : first + definition_size(self.root, path, line)]
        remarks = lines[above:first]
        remarks += [row[len(without_comment(row, path)) :] for row in body]
        return bool(_KEPT_ON_PURPOSE.search("\n".join(remarks)))

    def _code_may_reach(self, name: str, path: str, line: int, kind: str) -> bool:
        if not path.endswith((".py", ".pyi")):
            return kind != "function" or self._export_may_be_loaded(name, path, line)
        return self._python_may_reach(name, path)

    def _python_may_reach(self, name: str, path: str) -> bool:
        if path not in self._files:
            self._files[path] = _PythonFile.read(self.root / path)
        file = self._files[path]
        if file.looks_up_anything or file.tree is None:
            return True
        found = _find_definition(file.tree, name)
        if found is None:
            return True
        parent, node, typing_only = found
        if typing_only or _definition_may_be_called(node):
            return True
        return isinstance(parent, ast.ClassDef) and (
            file.looks_up_methods or _class_may_call_its_methods(parent)
        )

    def _export_may_be_loaded(self, name: str, path: str, line: int) -> bool:
        """A framework can look for a named export, such as ``loader``.

        A default export is reached through its file, so reading names only settles
        it when the file has the same name and no router reads its folder.
        """
        lines = self._lines(path)
        first = lines[line - 1] if line <= len(lines) else ""
        exported = re.match(r"\s*export\s+(default\b)?", first)
        if not exported:
            return False
        named_after_file = bool(exported[1]) and Path(path).stem == name
        return not named_after_file or bool(_ROUTED_FOLDER.search(path))


def _is_blank_or_comment(line: str) -> bool:
    text = line.strip()
    return not text or text.startswith(("#", "//", "/*", "*"))
