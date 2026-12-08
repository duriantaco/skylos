"""Bounded proofs for request values used in unsafe Rust APIs."""

from . import request_patterns
from ._security_bindings import Value

BYTE_VECTOR = "rust_byte_vector"
UTF8_BYTES = "rust_utf8_bytes"
_COMMENTS = {"line_comment", "block_comment"}
_TEXT_BYTES = {"as_bytes", "into_bytes"}
_CHECKED_UTF8 = {"std::str::from_utf8", "core::str::from_utf8"}
_UNCHECKED_UTF8 = {
    "std::string::String::from_utf8_unchecked",
    "alloc::string::String::from_utf8_unchecked",
    "std::str::from_utf8_unchecked",
    "core::str::from_utf8_unchecked",
}
_TRANSMUTE = {"std::mem::transmute", "core::mem::transmute"}
_SHARED_SLICE = {"std::slice::from_raw_parts", "core::slice::from_raw_parts"}
_MUTABLE_SLICE = {"std::slice::from_raw_parts_mut", "core::slice::from_raw_parts_mut"}
_SLICE = _SHARED_SLICE | _MUTABLE_SLICE
APIS = _UNCHECKED_UTF8 | _TRANSMUTE | _SLICE
_RESTRICTED_TRANSMUTES = {"bool": {"u8", "i8"}, "char": {"u32", "i32"}}
_TYPE_ARGUMENTS = "type_arguments"
_FUNCTION = "function"
_ARGUMENTS = "arguments"
_CALL_EXPRESSION = "call_expression"
_WRAPPERS = {
    "expression_statement",
    "unsafe_block",
    "parenthesized_expression",
    "return_expression",
}


def request_byte_vector(node, state):
    """Recognize the native byte vector under a request extractor type."""
    if node is None:
        return False
    inner = node.child_by_field_name(_TYPE_ARGUMENTS)
    arguments = _children(inner)
    if len(arguments) != 1 or not request_patterns.integer_vec(arguments[0], state):
        return False
    items = _children(arguments[0].child_by_field_name(_TYPE_ARGUMENTS))
    return items[0].text == b"u8"


def text_bytes(receiver, name, args):
    if name in _TEXT_BYTES and not args and not receiver.items:
        return Value(sources=receiver.sources, kind=UTF8_BYTES)
    return None


def _children(node):
    return (
        [child for child in node.named_children if child.type not in _COMMENTS]
        if node is not None
        else []
    )


def _without_parentheses(node):
    while node is not None and node.type == "parenthesized_expression":
        node = next(iter(_children(node)), None)
    return node


def _shared_name(node):
    node = _without_parentheses(node)
    if node is not None and node.type == "reference_expression":
        if any(child.type == "mutable_specifier" for child in node.named_children):
            return None
        node = _without_parentheses(node.child_by_field_name("value"))
    if node is not None and node.type == "identifier":
        return node.text
    return None


def _method_call(node, method: bytes, *, bare_receiver=False):
    node = _without_parentheses(node)
    if node is None or node.type != _CALL_EXPRESSION:
        return None
    target = node.child_by_field_name(_FUNCTION)
    if target is None or target.type != "field_expression":
        return None
    member = target.child_by_field_name("field")
    if (
        member is None
        or member.text != method
        or _children(node.child_by_field_name(_ARGUMENTS))
    ):
        return None
    owner = target.child_by_field_name("value")
    return _shared_name(owner) if bare_receiver else owner


def _previous_statement(node):
    prior = node.prev_named_sibling
    while prior is not None and prior.type in _COMMENTS:
        prior = prior.prev_named_sibling
    return prior


def _starts_evaluation(child, parent):
    kind = parent.type
    if kind in _WRAPPERS:
        return True
    if kind in {"field_expression", "let_declaration"}:
        return child == parent.child_by_field_name("value")
    if kind == _ARGUMENTS:
        return child == next(iter(_children(parent)), None)
    if kind == _CALL_EXPRESSION:
        callee = parent.child_by_field_name(_FUNCTION)
        return child == callee or (
            child == parent.child_by_field_name(_ARGUMENTS)
            and callee is not None
            and callee.type in {"identifier", "scoped_identifier"}
        )
    return False


def _matching_checked_utf8(node, name, state, flow):
    if node is None or node.type != _CALL_EXPRESSION:
        return False
    target = node.child_by_field_name(_FUNCTION)
    if target is None or state.resolve(flow.text(target)) not in _CHECKED_UTF8:
        return False
    arguments = flow.argument_nodes(node)
    return len(arguments) == 1 and _shared_name(arguments[0]) == name


def _previous_utf8_check(node, name, state, flow):
    if node.type != "expression_statement" or flow.attributes(node):
        return False
    expression = next(iter(_children(node)), None)
    if expression is None or expression.type != "try_expression":
        return False
    return _matching_checked_utf8(
        next(iter(_children(expression)), None), name, state, flow
    )


def _matching_utf8_arm(arm, name, state, flow):
    pattern = arm.child_by_field_name("pattern")
    if flow.cfg_key(pattern) != ("Ok", "(", "_", ")"):
        return False
    match = arm.parent.parent if arm.parent is not None else None
    return (
        match is not None
        and match.type == "match_expression"
        and _matching_checked_utf8(
            match.child_by_field_name("value"), name, state, flow
        )
    )


def _preceding_utf8_check(node, name, state, flow):
    # The check must lead directly to the conversion, without an intervening
    # statement, evaluated argument, guard, or mutation of the bytes.
    for _ in range(16):
        parent = node.parent
        if parent is None:
            return False
        if parent.type == "block":
            prior = _previous_statement(node)
            if prior is not None:
                return _previous_utf8_check(prior, name, state, flow)
        elif parent.type == "match_arm":
            return node == parent.child_by_field_name("value") and _matching_utf8_arm(
                parent, name, state, flow
            )
        elif not _starts_evaluation(node, parent):
            return False
        node = parent
    return False


def _valid_utf8(node, argument, value, state, flow):
    if value.kind == UTF8_BYTES:
        conversion = _without_parentheses(argument)
        if conversion is not None and conversion.type == "reference_expression":
            conversion = conversion.child_by_field_name("value")
        return any(
            _method_call(conversion, method.encode()) is not None
            for method in _TEXT_BYTES
        )
    name = _shared_name(argument)
    return (
        value.kind == BYTE_VECTOR
        and name is not None
        and _preceding_utf8_check(node, name, state, flow)
    )


def _restricted_bit_pattern(type_args, state):
    types = _children(type_args)
    if len(types) != 2 or any(node.type != "primitive_type" for node in types):
        return False
    origin, destination = (node.text.decode("ascii") for node in types)
    if any(origin in frame or destination in frame for frame in state.frames):
        return False
    return origin in _RESTRICTED_TRANSMUTES.get(destination, ())


def _same_byte_vector(args, state):
    pointer = _method_call(args[0], b"as_ptr", bare_receiver=True)
    length = _method_call(args[1], b"len", bare_receiver=True)
    return (
        pointer is not None
        and pointer == length
        and state.get(pointer.decode()).kind == BYTE_VECTOR
    )


def _unchecked_utf8(api, node, args, state, flow):
    if len(args) != 1 or not args[0].request_sources:
        return None
    argument = flow.argument_nodes(node)[0]
    if _valid_utf8(node, argument, args[0], state, flow):
        return None
    return f"Request bytes reach `{api}()`. Verify UTF-8 or use a checked conversion."


def _transmute(api, node, args, state):
    if len(args) != 1 or not args[0].request_sources:
        return None
    target = node.child_by_field_name(_FUNCTION)
    types = target.child_by_field_name(_TYPE_ARGUMENTS) if target is not None else None
    if _restricted_bit_pattern(types, state):
        return f"Request data reaches `{api}()` with a destination that rejects some bit patterns."
    return None


def _raw_slice(api, node, args, state, flow):
    if len(args) != 2 or not any(value.request_sources for value in args):
        return None
    if api in _SHARED_SLICE and _same_byte_vector(flow.argument_nodes(node), state):
        return None
    return f"Request data controls a pointer or length in `{api}()`. Verify that the slice stays within its allocation."


def finding(api, node, args, state, flow):
    if api in _UNCHECKED_UTF8:
        return _unchecked_utf8(api, node, args, state, flow)
    if api in _TRANSMUTE:
        return _transmute(api, node, args, state)
    if api in _SLICE:
        return _raw_slice(api, node, args, state, flow)
    return None
