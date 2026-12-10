"""AST-backed Go SQL checks for values validated by a real numeric parse."""

from __future__ import annotations

from tree_sitter import Parser

from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.danger._poly_refute_guards import node_field, walk_nodes
from skylos.visitors.languages.go.quality import GO_LANG

_SQL_OPERAND = {
    "Query": 0,
    "Exec": 0,
    "QueryRow": 0,
    "Prepare": 0,
    "QueryContext": 1,
    "ExecContext": 1,
    "QueryRowContext": 1,
    "PrepareContext": 1,
}
_STRING_LITERALS = frozenset({"interpreted_string_literal", "raw_string_literal"})
_IDENTIFIER = "identifier"
_OPERATOR = "operator"
_LEFT = "left"
_RIGHT = "right"
_SHORT_DECLARATION = "short_var_declaration"
_DECLARATIONS = frozenset({"parameter_declaration", "var_spec", "const_spec"})


class GoNumericSqlProof:
    def __init__(self, source, root):
        self.source = source
        self.root = root

    @classmethod
    def from_file(cls, path, project_root):
        if GO_LANG is None:
            return None
        text = read_project_text_no_symlink(project_root, path, max_bytes=256 * 1024)
        if not text:
            return None
        source = text.encode("utf-8")
        root = Parser(GO_LANG).parse(source).root_node
        return None if root.has_error else cls(source, root)

    def text(self, node):
        return (
            self.source[node.start_byte : node.end_byte].decode("utf-8") if node else ""
        )

    def select_argument(self, line, col):
        matched = []
        for node in walk_nodes(self.root, row=line - 1):
            if node.type != "call_expression" or node.start_point.row != line - 1:
                continue
            if col is not None and node.start_point.column != col - 1:
                continue
            selector = node_field(node, "function")
            pos = _SQL_OPERAND.get(self.text(node_field(selector, "field")))
            arguments = node_field(node, "arguments")
            if (
                pos is not None
                and arguments is not None
                and len(arguments.named_children) > pos
            ):
                matched.append((node, arguments.named_children[pos]))
        return matched[0] if len(matched) == 1 else None

    def proof_at(self, line, col):
        selection = self.select_argument(line, col)
        if selection is None:
            return False
        call, argument = selection
        label = self._numeric_sql_piece(argument)
        parent = call
        while parent is not None and parent.type != "statement_list":
            statement = parent
            parent = parent.parent
        if not label or parent is None:
            return False
        return self._preceding_parse_guard(parent, statement, label)

    def _numeric_sql_piece(self, node):
        if (
            node.type != "binary_expression"
            or self.text(node_field(node, _OPERATOR)) != "+"
        ):
            return ""
        left, right = node_field(node, _LEFT), node_field(node, _RIGHT)
        if (
            left is None
            or right is None
            or left.type not in _STRING_LITERALS
            or right.type != _IDENTIFIER
        ):
            return ""
        prefix = self.text(left)[1:-1]
        if prefix and prefix[-1] in " (=," and "\\" not in prefix:
            return self.text(right)
        return ""

    def _preceding_parse_guard(self, block, statement, label):
        scope = block
        while scope is not None and scope.type not in {
            "function_declaration",
            "method_declaration",
            "func_literal",
        }:
            scope = scope.parent
        if scope is None or not self._stable_label(scope, label):
            return False
        for prior in block.named_children:
            if prior == statement:
                break
            if self._checks_parse(prior, scope, label):
                return True
        return False

    def _stable_label(self, scope, label):
        declarations = 0
        for node in walk_nodes(scope):
            if node.type == "goto_statement":
                return False
            if node.type != _IDENTIFIER or self.text(node) != label:
                continue
            kind = self._label_binding(node)
            if kind is None:
                return False
            declarations += kind
        return declarations == 1

    def _label_binding(self, node) -> int | None:
        """Count a declaration or read, and reject writable or escaping values."""
        parent = node.parent
        if parent is None:
            return None
        if parent.type == "unary_expression":
            return None if self.text(node_field(parent, _OPERATOR)) == "&" else 0
        owner = parent.parent if parent.type == "expression_list" else parent
        if owner is None or owner.type in {"range_clause", "receive_statement"}:
            return None
        return _declaration_count(owner, node)

    def _checks_parse(self, stmt, scope, label):
        if stmt.type != "if_statement" or node_field(stmt, "alternative") is not None:
            return False
        condition = node_field(stmt, "condition")
        if not _unconditional_return(node_field(stmt, "consequence")):
            return False
        parsed = self._parse_assignment(node_field(stmt, "initializer"))
        if parsed is None:
            return False
        err, call = parsed
        return self._checks_error(condition, err) and self._stdlib_atoi(
            call, scope, label
        )

    def _parse_assignment(self, initializer):
        if initializer is None or initializer.type != _SHORT_DECLARATION:
            return None
        lhs = node_field(initializer, _LEFT)
        rhs = node_field(initializer, _RIGHT)
        if (
            lhs is None
            or rhs is None
            or len(lhs.named_children) != 2
            or len(rhs.named_children) != 1
        ):
            return None
        ignored, err = map(self.text, lhs.named_children)
        return (err, rhs.named_children[0]) if ignored == "_" else None

    def _checks_error(self, condition, err):
        return (
            condition is not None
            and condition.type == "binary_expression"
            and self.text(node_field(condition, _OPERATOR)) == "!="
            and self.text(node_field(condition, _LEFT)) == err
            and self.text(node_field(condition, _RIGHT)) == "nil"
        )

    def _stdlib_atoi(self, call, scope, label):
        if call.type != "call_expression":
            return False
        callee = node_field(call, "function")
        receiver = self.text(node_field(callee, "operand"))
        arguments = node_field(call, "arguments")
        return (
            bool(receiver)
            and self.text(node_field(callee, "field")) == "Atoi"
            and arguments is not None
            and len(arguments.named_children) == 1
            and arguments.named_children[0].type == _IDENTIFIER
            and self.text(arguments.named_children[0]) == label
            and self._valid_stdlib_import(receiver, scope)
        )

    def _valid_stdlib_import(self, receiver, scope):
        if any(
            node.type == _IDENTIFIER and self.text(node) == "nil"
            for node in walk_nodes(self.root)
        ):
            return False
        for node in walk_nodes(self.root):
            if (
                node.type != "import_spec"
                or self.text(node_field(node, "path")) != '"strconv"'
            ):
                continue
            if self.text(node_field(node, "name")) in {"", receiver} and (
                node_field(node, "name") is not None or receiver == "strconv"
            ):
                return self._receiver_unshadowed(receiver, scope)
        return False

    def _receiver_unshadowed(self, receiver, scope):
        for node in walk_nodes(scope):
            if node.type != _IDENTIFIER:
                continue
            if self.text(node) != receiver:
                continue
            if node.parent is None or node.parent.type != "selector_expression":
                return False
            if node_field(node.parent, "operand") != node:
                return False
        return True


def _declaration_count(owner, node) -> int | None:
    if owner.type not in {"assignment_statement", _SHORT_DECLARATION}:
        return int(owner.type in _DECLARATIONS)
    left = node_field(owner, _LEFT)
    if left is None or not left.start_byte <= node.start_byte < left.end_byte:
        return 0
    return 1 if owner.type == _SHORT_DECLARATION else None


def _unconditional_return(node):
    statements = (
        next((n for n in node.named_children if n.type == "statement_list"), None)
        if node is not None
        else None
    )
    if statements is None:
        return False
    body = [n for n in statements.named_children if n.type != "comment"]
    return len(body) == 1 and body[0].type == "return_statement"
