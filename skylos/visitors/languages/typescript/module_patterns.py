"""What the argument of ``import()`` or ``require()`` can name.

``import(`./pages/${name}.js`)`` loads one of the files of ``pages``. A part
that the source does not fix becomes ``*``, so the answer is a glob pattern
such as ``./pages/*.js``. It starts with ``/`` for a path that is built from
the working directory of the process."""

from __future__ import annotations

import re

from .file_references import _is_path_join_call, _node_text, path_module_bindings

HOLE = "*"
_MAX_DEPTH = 6
_MODULE_FOLDERS = frozenset(
    {"__dirname", "import.meta.dirname", "import.meta.dir", "path.dirname(__filename)"}
)
_URL_FUNCTIONS = frozenset({"pathToFileURL", "url.pathToFileURL", "String"})
_URL_MEMBERS = frozenset({"href", "toString"})
_WRAPPERS = frozenset({"await_expression", "parenthesized_expression", "as_expression"})
_FOLDER_RE = re.compile(r"^(?:\.{1,2}/|/|[@~#$\w][^*]*/)")


class ModulePatterns:
    def __init__(self, source: bytes, root) -> None:
        self._source = source
        self._root = root
        self._paths: tuple[set[str], set[str]] | None = None
        self._constants: dict[str, object] | None = None

    def pattern(self, node) -> str | None:
        """The files that ``node`` can name; None when they can be anywhere."""
        text = self._text(node, 0).removeprefix("file://")
        text = re.sub(r"\*+", HOLE, text)
        if HOLE in text and not _FOLDER_RE.match(text):
            return None
        return text if "/" in text else None

    def _text(self, node, depth: int) -> str:
        if node is None or depth > _MAX_DEPTH:
            return HOLE
        if node.type == "string":
            return _node_text(self._source, node)[1:-1]
        if node.type in _WRAPPERS and node.named_children:
            return self._text(node.named_children[0], depth + 1)
        read = {
            "binary_expression": self._of_sum,
            "call_expression": self._of_call,
            "identifier": self._of_name,
            "member_expression": self._of_member,
            "template_string": self._of_template,
        }.get(node.type)
        return HOLE if read is None else read(node, depth + 1)

    def _of_template(self, node, depth: int) -> str:
        parts = []
        position = node.start_byte + 1
        for child in node.named_children:
            if child.type != "template_substitution":
                continue
            parts.append(self._source[position : child.start_byte].decode("utf-8", "replace"))
            parts.append(self._text(next(iter(child.named_children), None), depth))
            position = child.end_byte
        parts.append(self._source[position : node.end_byte - 1].decode("utf-8", "replace"))
        return "".join(parts)

    def _of_sum(self, node, depth: int) -> str:
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type != "+":
            return HOLE
        sides = (node.child_by_field_name(side) for side in ("left", "right"))
        return "".join(self._text(side, depth) for side in sides)

    def _of_name(self, node, depth: int) -> str:
        name = _node_text(self._source, node)
        if name in _MODULE_FOLDERS:
            return "."
        return self._text(self._declared(name), depth)

    def _of_member(self, node, depth: int) -> str:
        if _node_text(self._source, node) in _MODULE_FOLDERS:
            return "."
        member = node.child_by_field_name("property")
        if member is not None and _node_text(self._source, member) in _URL_MEMBERS:
            return self._text(node.child_by_field_name("object"), depth)
        return HOLE

    def _of_call(self, node, depth: int) -> str:
        text = _node_text(self._source, node)
        if text in _MODULE_FOLDERS:
            return "."
        if text == "process.cwd()":
            return ""
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        given = arguments.named_children if arguments is not None else []
        if self._is_join(node):
            return "/".join(self._text(argument, depth) for argument in given)
        if function is not None and given:
            if _node_text(self._source, function) in _URL_FUNCTIONS:
                return self._text(given[0], depth)
        return self._of_member(function, depth) if _is_member(function) else HOLE

    def _is_join(self, node) -> bool:
        if self._paths is None:
            self._paths = path_module_bindings(self._source, self._root)
        return _is_path_join_call(self._source, node, *self._paths)

    def _declared(self, name: str):
        """The value of the only ``const`` of this name in the file."""
        if self._constants is None:
            self._constants = {}
            for declared, value in self._declarations():
                is_known = declared in self._constants
                self._constants[declared] = None if is_known else value
        return self._constants.get(name)

    def _declarations(self):
        pending = [self._root]
        while pending:
            node = pending.pop()
            pending.extend(node.named_children)
            if node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    is_fixed = node.parent.children[0].type == "const"
                    value = node.child_by_field_name("value") if is_fixed else None
                    yield _node_text(self._source, name), value


def _is_member(node) -> bool:
    return node is not None and node.type == "member_expression"


def context_pattern(source: bytes, arguments: list) -> dict | None:
    """``require.context("./pages", true, /\\.js$/)`` of webpack."""
    if not arguments or arguments[0].type != "string":
        return None
    folder = _node_text(source, arguments[0])[1:-1].rstrip("/")
    is_deep = len(arguments) < 2 or _node_text(source, arguments[1]) != "false"
    found = {"pattern": f"{folder}/**" if is_deep else f"{folder}/*"}
    if len(arguments) > 2 and arguments[2].type == "regex":
        body = arguments[2].child_by_field_name("pattern")
        found["name_filter"] = _node_text(source, body) if body is not None else ""
    return found
