"""Source-bound SQL argument proofs for the supported ECMAScript shapes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from skylos.core.source_encoding import read_ecmascript_source_no_symlink
from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.danger import _JsBindings
from skylos.visitors.languages.typescript.js_module_names import (
    JsModuleNames,
    call_arguments,
    unwrap,
)

_SQL_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_IDENTIFIER_REGEX = re.compile(r"\^\[(?:a-z|A-Z|0-9|_)+-?\][+*]\$")
_SQL_FRAGMENT = re.compile(r"[A-Za-z0-9_\s,.*$=()'+-]*")
_MAX_EXPRESSION_DEPTH = 24
_IDENTIFIER = "identifier"
_RECEIVER_FIELD = "object"
FUNCTION_NODES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)


@dataclass(frozen=True)
class SqlFacts:
    plain_text: frozenset = frozenset()
    fixed_words: frozenset = frozenset()
    strings: frozenset = frozenset()

    def including(self, other):
        return SqlFacts(
            self.plain_text | other.plain_text,
            self.fixed_words | other.fixed_words,
            self.strings | other.strings,
        )


def walk_nodes(root, *, row=None):
    pending = [root]
    while pending:
        node = pending.pop()
        if row is not None and not node.start_point.row <= row <= node.end_point.row:
            continue
        yield node
        pending.extend(reversed(node.named_children))


def node_field(node, field):
    return node.child_by_field_name(field) if node is not None else None


def function_scope(node):
    while node is not None and node.type not in FUNCTION_NODES:
        node = node.parent
    return node


def literal_fragment(names, node):
    if node is None:
        return None
    value = names.string(node)
    return value if value is not None and _SQL_WORD.fullmatch(value) else None


class TsSqlProof:
    def __init__(self, source, root):
        self.root = root
        self.names = JsModuleNames(source, _JsBindings(root, source))
        self._readonly_sets = {}

    @classmethod
    def from_file(cls, path: Path, root: Path):
        text = read_ecmascript_source_no_symlink(
            path, max_bytes=256 * 1024, project_root=root
        )
        if not text:
            return None
        source = text.encode("utf-8")
        syntax = TypeScriptCore(str(path), source).root_node
        if syntax is None or syntax.has_error:
            return None
        return cls(source, syntax)

    def name_key(self, node):
        node = unwrap(node)
        if node is None or node.type != _IDENTIFIER:
            return None
        binding = self.names.binding(node)
        scope = function_scope(node)
        if not binding or scope is None or function_scope(binding[4]) != scope:
            return None
        return binding[4].id, self.names.text(node)

    def regex_subject(self, callee, args):
        receiver = node_field(callee, _RECEIVER_FIELD)
        if receiver is None or receiver.type != "regex" or len(args) != 1:
            return None
        flags = node_field(receiver, "flags")
        if flags is not None and self.names.text(flags) not in {"u", ""}:
            return None
        pattern = node_field(receiver, "pattern")
        if pattern is not None and _IDENTIFIER_REGEX.fullmatch(
            self.names.text(pattern)
        ):
            return self.name_key(args[0])
        return None

    def readonly_set(self, receiver):
        receiver = unwrap(receiver)
        if receiver is None or receiver.type != _IDENTIFIER:
            return False
        binding = self.names.binding(receiver)
        if not binding or binding[0] != "const":
            return False
        value, declared = binding[1], binding[4]
        if declared.id not in self._readonly_sets:
            self._readonly_sets[declared.id] = self._literal_set(
                value, declared, receiver
            )
        return self._readonly_sets[declared.id]

    def _literal_set(self, value, declared, receiver):
        value = unwrap(value)
        constructor = node_field(value, "constructor")
        if constructor is None or self.names.text(constructor) != "Set":
            return False
        if not self.names.is_global_at(constructor, allow_member_writes=False):
            return False
        args = call_arguments(value)
        if len(args) != 1 or args[0].type != "array":
            return False
        items = args[0].named_children
        if not items or not all(literal_fragment(self.names, item) for item in items):
            return False
        return self._set_uses_are_reads(declared, receiver)

    def _set_uses_are_reads(self, declared, receiver):
        statement = declared
        while statement is not None and statement.type != "lexical_declaration":
            statement = statement.parent
        if statement is None or statement.parent != self.root:
            return False
        if not any(
            n.type in {"import_statement", "export_statement"}
            for n in self.root.named_children
        ):
            return False
        name = self.names.text(receiver)
        return all(
            node == declared or self._is_has_receiver(node)
            for node in self.references.get(name, ())
        )

    @cached_property
    def references(self):
        references = {}
        for node in walk_nodes(self.root):
            if node.type in {_IDENTIFIER, "shorthand_property_identifier"}:
                references.setdefault(self.names.text(node), []).append(node)
        return references

    def _is_has_receiver(self, node):
        member = node.parent
        use = member.parent if member else None
        prop = node_field(member, "property")
        return (
            node_field(member, _RECEIVER_FIELD) == node
            and prop is not None
            and self.names.text(prop) == "has"
            and use is not None
            and use.type == "call_expression"
            and node_field(use, "function") == member
        )

    def predicate(self, node, truth, depth=0):
        node = unwrap(node)
        if node is None or depth >= _MAX_EXPRESSION_DEPTH:
            return SqlFacts()
        operator = node_field(node, "operator")
        op = self.names.text(operator) if operator is not None else ""
        if node.type == "unary_expression" and op == "!":
            return self.predicate(node_field(node, "argument"), not truth, depth + 1)
        if node.type == "binary_expression":
            return self._binary_proof(node, op, truth, depth + 1)
        return (
            self._positive_call(node)
            if truth and node.type == "call_expression"
            else SqlFacts()
        )

    def _binary_proof(self, node, op, truth, depth):
        left, right = node_field(node, "left"), node_field(node, "right")
        if op == ("&&" if truth else "||"):
            return self.predicate(left, truth, depth).including(
                self.predicate(right, truth, depth)
            )
        if op == ("===" if truth else "!==") and self.names.string(right) == "string":
            key = self._typeof_subject(left)
            return SqlFacts(strings=frozenset({key})) if key else SqlFacts()
        return SqlFacts()

    def _typeof_subject(self, node):
        node = unwrap(node)
        op = node_field(node, "operator")
        if op is None or self.names.text(op) != "typeof":
            return None
        return self.name_key(node_field(node, "argument"))

    def _positive_call(self, call):
        callee = node_field(call, "function")
        prop = node_field(callee, "property")
        args = call_arguments(call)
        if prop is None or len(args) != 1:
            return SqlFacts()
        name = self.names.text(prop)
        if name == "test" and (key := self.regex_subject(callee, args)):
            return SqlFacts(plain_text=frozenset({key}))
        if name == "has" and self.readonly_set(node_field(callee, _RECEIVER_FIELD)):
            if key := self.name_key(args[0]):
                return SqlFacts(fixed_words=frozenset({key}))
        return SqlFacts()

    def value_safe(self, node, facts, *, quoted, depth=0):
        node = unwrap(node)
        if node is None or depth >= _MAX_EXPRESSION_DEPTH:
            return False
        if node.type != "ternary_expression":
            return self._safe_scalar(node, facts, quoted)
        for arm, truth in (("consequence", True), ("alternative", False)):
            added = self.predicate(node_field(node, "condition"), truth)
            combined = facts.including(added)
            if not self.value_safe(
                node_field(node, arm), combined, quoted=quoted, depth=depth + 1
            ):
                return False
        return True

    def _safe_scalar(self, node, facts, quoted):
        if literal_fragment(self.names, node):
            return True
        key = self.name_key(node)
        return key in facts.fixed_words or (
            quoted and key in facts.plain_text and key in facts.strings
        )

    def query_argument_safe(self, node, facts):
        node = unwrap(node)
        if node is None or node.type != "template_string":
            return False
        quoted = False
        saw_interpolation = False
        for piece in node.named_children:
            if piece.type == "string_fragment":
                parity = _fragment_quote_parity(self.names.text(piece))
                if parity is None:
                    return False
                quoted ^= parity
                continue
            if not self._safe_interpolation(piece, facts, quoted):
                return False
            saw_interpolation = True
        return saw_interpolation and not quoted

    def _safe_interpolation(self, piece, facts, quoted):
        return (
            piece.type == "template_substitution"
            and len(piece.named_children) == 1
            and self.value_safe(piece.named_children[0], facts, quoted=quoted)
        )


def _fragment_quote_parity(text) -> bool | None:
    if not _SQL_FRAGMENT.fullmatch(text) or "--" in text or "$$" in text:
        return None
    return bool(text.count("'") % 2)
