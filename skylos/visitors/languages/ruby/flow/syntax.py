"""Ruby syntax tree helpers for the request flow analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property

from ..core import descendants, parse

REST = "..."
CONSTANTS = frozenset({"constant", "scope_resolution"})
DEFINITIONS = frozenset(
    {"class", "method", "module", "singleton_class", "singleton_method"}
)
_PARAMETER_KINDS = {
    "identifier": "positional",
    "optional_parameter": "positional",
    "destructured_parameter": "positional",
    "splat_parameter": "rest",
    "keyword_parameter": "keyword",
    "hash_splat_parameter": "options",
    "block_parameter": "block",
    "forward_parameter": REST,
}


class RubyFile:
    """One Ruby source file, parsed when its tree is first needed."""

    def __init__(self, path: str, source: bytes, root=None):
        self.path = path
        self.source = source
        if root is not None:
            self.root = root

    @cached_property
    def root(self):
        return parse(self.source)

    @property
    def readable(self) -> bool:
        return self.root is not None and not self.root.has_error

    def text(self, node) -> str:
        if node is None:
            return ""
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    @cached_property
    def heredocs(self) -> dict[int, object]:
        """The body of each heredoc, by the node that announces it."""
        starts, bodies = [], []
        if b"<<" in self.source:
            for node in descendants(self.root):
                if node.type == "heredoc_beginning":
                    starts.append(node)
                elif node.type == "heredoc_body":
                    bodies.append(node)
        starts.sort(key=lambda node: node.start_byte)
        bodies.sort(key=lambda node: node.start_byte)
        return {start.id: body for start, body in zip(starts, bodies)}

    def constant(self, node) -> str:
        """``::A::B`` as ``::A.B``; empty when the path is not constant."""
        if node is None or node.type not in CONSTANTS:
            return ""
        text = self.text(node)
        root = "::" if text.startswith("::") else ""
        parts = text.removeprefix("::").split("::")
        if not all(part[:1].isupper() and part.isidentifier() for part in parts):
            return ""
        return root + ".".join(parts)


@dataclass(frozen=True)
class Parameter:
    name: str
    kind: str


@dataclass
class CallSyntax:
    """A call split into the parts that decide what it does."""

    node: object
    name: str
    receiver: object | None
    positional: list = field(default_factory=list)
    named: dict = field(default_factory=dict)
    splats: list = field(default_factory=list)
    block: object | None = None
    block_argument: object | None = None

    @property
    def plain(self) -> bool:
        return not self.splats


def field_of(node, name: str):
    return None if node is None else node.child_by_field_name(name)


def key_text(file: RubyFile, node) -> str | None:
    """The name of a hash key; a symbol and a string count as one key."""
    if node is None:
        return None
    if node.type in {"simple_symbol", "hash_key_symbol"}:
        return file.text(node).removeprefix(":")
    if node.type == "integer":
        return file.text(node)
    if node.type in {"string", "bare_string"}:
        parts = node.named_children
        if all(part.type == "string_content" for part in parts):
            return "".join(file.text(part) for part in parts)
    return None


def _add_argument(file: RubyFile, call: CallSyntax, node) -> None:
    if node.type == "pair":
        key = key_text(file, node.child_by_field_name("key"))
        value = node.child_by_field_name("value")
        if key is None:
            call.splats.append(node)
        else:
            call.named[key] = value if value is not None else node
    elif node.type in {"splat_argument", "hash_splat_argument", "forward_argument"}:
        call.splats.append(node)
    elif node.type == "block_argument":
        call.block_argument = node
    elif node.type != "comment":
        call.positional.append(node)


def call_syntax(file: RubyFile, node) -> CallSyntax:
    receiver = node.child_by_field_name("receiver")
    method = node.child_by_field_name("method")
    call = CallSyntax(
        node,
        file.text(method) if method is not None else "call",
        receiver,
        block=node.child_by_field_name("block"),
    )
    arguments = node.child_by_field_name("arguments")
    for argument in arguments.named_children if arguments is not None else ():
        _add_argument(file, call, argument)
    return call


def _parameter_name(file: RubyFile, node) -> str:
    if node.type == "identifier":
        return file.text(node)
    if node.type == "forward_parameter":
        return REST
    return file.text(node.child_by_field_name("name"))


def parameters_of(file: RubyFile, node) -> tuple[Parameter, ...]:
    parameters = node.child_by_field_name("parameters")
    if parameters is None:
        return ()
    return tuple(
        Parameter(_parameter_name(file, child), _PARAMETER_KINDS[child.type])
        for child in parameters.named_children
        if child.type in _PARAMETER_KINDS
    )


def default_of(node, file: RubyFile, name: str):
    """The default value written for parameter ``name`` of a definition."""
    parameters = node.child_by_field_name("parameters")
    for child in parameters.named_children if parameters is not None else ():
        if _PARAMETER_KINDS.get(child.type) and _parameter_name(file, child) == name:
            return child.child_by_field_name("value")
    return None


def body_of(node):
    """The code of a method, block or lambda."""
    body = node.child_by_field_name("body")
    if node.type == "lambda" and body is not None and body.type in {"block", "do_block"}:
        return body.child_by_field_name("body")
    return body
