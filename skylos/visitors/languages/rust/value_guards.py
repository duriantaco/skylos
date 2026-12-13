"""Which variables a condition proves equal to a constant of the program."""

from __future__ import annotations

from ._security_bindings import UNKNOWN
from .value_facts import fixed, fixed_collection
from .value_methods import TEXT_READS, VIEWS
from .value_places import place_name, token_path

_COMMENTS = frozenset({"line_comment", "block_comment"})
_LITERALS = frozenset(
    {"char_literal", "integer_literal", "raw_string_literal", "string_literal"}
)
_CHANGES = frozenset(
    {
        "assignment_expression",
        "compound_assignment_expr",
        "mutable_specifier",
        "unsafe_block",
    }
)
_CALL = "call_expression"
_MEMBERSHIP = frozenset({"contains", "contains_key"})


def _children(node):
    return [child for child in node.named_children if child.type not in _COMMENTS]


def _text(node):
    return "" if node is None else node.text.decode("utf-8", "replace")


def _descendants(node):
    pending = [node]
    while pending:
        part = pending.pop()
        yield part
        pending.extend(part.named_children)


def _identifiers(node):
    names = {"identifier", "shorthand_field_identifier"}
    return {_text(part) for part in _descendants(node) if part.type in names}


def settled_conditions(chain):
    """The tests of ``a && let p = b && c`` that no later ``let`` can rename."""
    parts = _children(chain)
    last = max(i for i, part in enumerate(parts) if part.type == "let_condition")
    return parts[last + 1 :]


def _unwrapped(node):
    """The expression inside shared borrows, dereferences and parentheses."""
    while node is not None:
        children = _children(node)
        if node.type in {"reference_expression", "parenthesized_expression"}:
            if len(children) != 1:
                return None
        elif node.type != "unary_expression" or node.children[0].type != "*":
            return node
        node = children[-1]
    return None


def _method_call(node):
    """(receiver, method name, arguments) of ``receiver.name(..)``."""
    callee = node.child_by_field_name("function")
    if callee is None or callee.type != "field_expression":
        return None, "", []
    arguments = node.child_by_field_name("arguments")
    return (
        callee.child_by_field_name("value"),
        _text(callee.child_by_field_name("field")),
        _children(arguments) if arguments is not None else [],
    )


def _viewed(flow, node):
    """``text`` in ``text[..]`` and ``text.as_str()``, or None."""
    if node.type == "index_expression":
        base, *index = _children(node)
        return base if len(index) == 1 and index[0].text == b".." else None
    if node.type != _CALL:
        return None
    base, name, arguments = _method_call(node)
    whole = name in VIEWS and not arguments and flow.standard_method(name)
    return base if whole else None


def subject(flow, node):
    """The variable or field path whose whole text ``node`` reads, such as
    ``&x.as_str()``."""
    node = _unwrapped(node)
    while node is not None and place_name(node) is None:
        node = _unwrapped(_viewed(flow, node))
    return place_name(node)


class _Condition:
    def __init__(self, flow, state):
        self.flow = flow
        self.state = state

    def value(self, node):
        """A constant operand. Closures are not evaluated a second time."""
        closures = {"block", "closure_expression"}
        if any(part.type in closures for part in _descendants(node)):
            return UNKNOWN
        return self.flow.expression(node, self.state.copy())

    def names(self, node, truth):
        """Variables that hold a constant whenever ``node`` is ``truth``."""
        if node is None:
            return set()
        if node.type == "parenthesized_expression":
            return self.names(_children(node)[0], truth)
        if node.type == "unary_expression" and node.children[0].type == "!":
            return self.names(_children(node)[-1], not truth)
        if node.type == "binary_expression":
            return self._binary(node, truth)
        when_true = {
            _CALL: self._member,
            "macro_invocation": self._matches,
            "let_chain": self._chain,
        }
        return when_true[node.type](node) if truth and node.type in when_true else set()

    def _chain(self, node):
        """``a && let Some(x) = b && c``. A ``let`` can rename what the parts
        before it have tested."""
        found, tested = set(), set()
        for part in _children(node):
            if part.type != "let_condition":
                found |= self.names(part, True)
                tested |= _identifiers(part)
            elif tested & _identifiers(part.child_by_field_name("pattern")):
                found = set()
        return found

    def _binary(self, node, truth):
        operator = _text(node.child_by_field_name("operator"))
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if operator in {"&&", "||"}:
            first, second = self.names(left, truth), self.names(right, truth)
            return first | second if (operator == "&&") == truth else first & second
        if operator not in {"==", "!="} or (operator == "==") != truth:
            return set()
        return self._equal(left, right) | self._equal(right, left)

    def _equal(self, candidate, constant):
        name = subject(self.flow, candidate)
        if name is None or not fixed(self.value(constant)):
            return set()
        return {name}

    def _member(self, node):
        collection, method, arguments = _method_call(node)
        if len(arguments) != 1 or not self.flow.library_method(method):
            return set()
        if method == "any":
            name = self._any_equals(arguments[0])
        elif method in _MEMBERSHIP:
            name = subject(self.flow, arguments[0])
        else:
            return set()
        if name is None or not fixed_collection(self.value(collection)):
            return set()
        return {name}

    def _any_equals(self, closure):
        """``x`` in ``|item| *item == x``."""
        parameters = closure.child_by_field_name("parameters")
        body = closure.child_by_field_name("body")
        patterns = _children(parameters) if parameters is not None else []
        if len(patterns) != 1 or body is None or body.type != "binary_expression":
            return None
        if _text(body.child_by_field_name("operator")) != "==":
            return None
        item = _text(patterns[0]).lstrip("&")
        sides = {
            subject(self.flow, body.child_by_field_name(side))
            for side in ("left", "right")
        }
        return (sides - {item}).pop() if item in sides and len(sides) == 2 else None

    def _matches(self, node):
        tokens = _macro_tokens(node)
        if not self.flow.standard_macro(node, "matches") or "," not in _kinds(tokens):
            return set()
        comma = _kinds(tokens).index(",")
        name = _token_subject(tokens[:comma])
        pattern = [token for token in tokens[comma + 1 :] if token.type != "|"]
        if name is None or not pattern or not set(_kinds(pattern)) <= _LITERALS:
            return set()
        return {name}


def _kinds(tokens):
    return [token.type for token in tokens]


def _macro_tokens(node):
    tree = next((c for c in node.named_children if c.type == "token_tree"), None)
    if tree is None:
        return []
    tokens = [c for c in tree.children[1:-1] if c.type not in _COMMENTS]
    return tokens[:-1] if tokens and tokens[-1].type == "," else tokens


def _token_subject(tokens):
    while tokens and tokens[0].type in {"&", "*"}:
        tokens = tokens[1:]
    if not tokens or tokens[0].type != "identifier":
        return None
    names, end = token_path(tokens, 0)
    rest = tokens[end:]
    view = (
        len(rest) == 3
        and rest[0].type == "."
        and _text(rest[1]) in VIEWS
        and not _children(rest[2])
    )
    return ".".join(map(_text, names)) if view or not rest else None


def _may_change(node, names, flow):
    """``node`` runs code that can change one of the variables it tests."""
    if node.type in _CHANGES:
        return True
    if node.type == "macro_invocation":
        return not flow.standard_macro(node, "matches")
    if node.type != _CALL:
        return False
    receiver, name, _arguments = _method_call(node)
    if place_name(_unwrapped(receiver)) not in names:
        return False
    return name not in TEXT_READS or not flow.standard_method(name)


def proven_names(flow, condition, truth, state):
    if condition is None:
        return set()
    names = _Condition(flow, state).names(condition, truth)
    if any(_may_change(part, names, flow) for part in _descendants(condition)):
        return set()
    return names


def _alternatives(node):
    """The patterns of ``a | b`` and ``(a)``, without a match guard."""
    if node.type not in {"match_pattern", "or_pattern", "tuple_pattern"}:
        return []
    condition = node.child_by_field_name("condition")
    parts = [child for child in node.children if child != condition]
    return [p for p in parts if p.type not in _COMMENTS | {"|", "if", "(", ")"}]


def literal_pattern(node):
    """A match arm that only accepts literal text."""
    if node is None:
        return False
    if node.type in _LITERALS:
        return True
    alternatives = _alternatives(node)
    return bool(alternatives) and all(map(literal_pattern, alternatives))
