"""Bincode v1 byte limits and output shapes for SKY-D233."""

from ._security_bindings import Value

_OPTIONS = "bincode_v1_options"
_BOUNDED = "bincode_v1_bounded_options"
OPTION_KINDS = frozenset({_OPTIONS, _BOUNDED})
_CONSTRUCTORS = frozenset(
    {
        "bincode::options",
        "bincode::DefaultOptions::new",
        "bincode::config::DefaultOptions::new",
    }
)
_ARITIES = {"deserialize": 1, "deserialize_from": 1, "deserialize_in_place": 2}
_FORMAT_OPTIONS = frozenset(
    {
        "allow_trailing_bytes",
        "reject_trailing_bytes",
        "with_big_endian",
        "with_fixint_encoding",
        "with_little_endian",
        "with_native_endian",
        "with_varint_encoding",
    }
)
_IGNORED_NODES = frozenset({"line_comment", "block_comment", "lifetime"})
_RESULT_TYPES = frozenset(
    {"bincode::Result", "core::result::Result", "std::result::Result"}
)


def constructor(api, args):
    if api in _CONSTRUCTORS and not args:
        return Value(kind=_OPTIONS)
    return None


def options_method(receiver, name, args, arg_nodes):
    if name == "with_limit" and len(args) == 1:
        kind = _BOUNDED if arg_nodes[0].type == "integer_literal" else _OPTIONS
        return Value(kind=kind)
    if name == "with_no_limit" and not args:
        return Value(kind=_OPTIONS)
    if name in _FORMAT_OPTIONS and not args:
        return receiver
    return None


def _type_arguments(node):
    if node is None:
        return []
    return [child for child in node.named_children if child.type not in _IGNORED_NODES]


def _result_item(node, state, reader):
    if node is None or node.type != "generic_type":
        return None
    path = reader.text(reader.field(node, "type"))
    if state.resolve(path) not in _RESULT_TYPES and (
        path != "Result" or any(path in frame for frame in state.frames)
    ):
        return None
    arguments = _type_arguments(reader.field(node, "type_arguments"))
    return arguments[0] if arguments else None


def _annotated_type(call, state, reader):
    node = call
    while node.parent is not None and node.parent.type == "parenthesized_expression":
        node = node.parent
    unwrapped = node.parent is not None and node.parent.type == "try_expression"
    if unwrapped:
        node = node.parent
    binding = node.parent
    if binding is None or binding.type != "let_declaration":
        return None
    annotated = reader.field(binding, "type")
    return annotated if unwrapped else _result_item(annotated, state, reader)


def _type_components(node, reader):
    if node.type == "tuple_type":
        return _type_arguments(node)
    if node.type == "array_type" and reader.field(node, "length") is not None:
        return [reader.field(node, "element")]
    return None


def _bounded_leaf(node, slice_input, state, reader):
    if node.type == "unit_type":
        return True
    name = reader.text(node)
    if node.type == "primitive_type":
        return not any(name in frame for frame in state.frames)
    return slice_input and state.resolve(name) == "std::string::String"


def _bounded_output(node, slice_input, state, reader):
    pending = [node]
    while pending:
        current = pending.pop()
        if current is None:
            return False
        components = _type_components(current, reader)
        if components is not None:
            pending.extend(components)
        elif not _bounded_leaf(current, slice_input, state, reader):
            return False
    return True


def needs_resource_limit(name, call, type_args, args, *, state, reader, receiver=None):
    if _ARITIES.get(name) != len(args) or not args or not args[0].request_sources:
        return False
    slice_input = name == "deserialize"
    # v1 uses an unlimited SliceReader even when Options has a limit.
    if not slice_input and receiver is not None and receiver.kind == _BOUNDED:
        return False
    arguments = _type_arguments(type_args)
    if arguments:
        decoded = arguments[-1]
    elif name == "deserialize_in_place":
        decoded = None
    else:
        decoded = _annotated_type(call, state, reader)
    return not _bounded_output(decoded, slice_input, state, reader)
