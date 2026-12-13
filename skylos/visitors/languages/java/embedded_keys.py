"""Report symmetric keys that are written in the source."""

from __future__ import annotations

from skylos.constants import get_non_library_dir_kind

from .constant_collections import is_never_reassigned

_KEY_TYPES = ("javax.crypto.spec.DESKeySpec", "javax.crypto.spec.SecretKeySpec")
_KEY_CALLS = {
    "HMAC256": "com.auth0.jwt.algorithms.Algorithm",
    "HMAC384": "com.auth0.jwt.algorithms.Algorithm",
    "HMAC512": "com.auth0.jwt.algorithms.Algorithm",
    "hmacShaKeyFor": "io.jsonwebtoken.security.Keys",
}
KEY_METHODS = frozenset(_KEY_CALLS)
# Calls that turn the text of a key into its bytes.
_TEXT_METHODS = frozenset({"getBytes", "toCharArray", "trim"})
_DECODERS = frozenset(
    {"decode", "decodeBase64", "decodeHex", "parseBase64Binary", "parseHexBinary"}
)


def check_key_creation(analyzer, node):
    raw_type = analyzer._text(node.child_by_field_name("type"))
    if any(analyzer._resolves_to(raw_type, known) for known in _KEY_TYPES):
        _check(analyzer, node, analyzer._object_creation_args(node))


def check_key_call(analyzer, call):
    owner = _KEY_CALLS[analyzer._call_name(call)]
    if analyzer._resolves_to(analyzer._receiver_text(call), owner):
        _check(analyzer, call, analyzer._call_args(call))


def _check(analyzer, node, args):
    if not args or get_non_library_dir_kind(analyzer.file_path) == "test":
        return
    if _is_written_out(analyzer, args[0]):
        analyzer._add_finding(
            "SKY-D388",
            "HIGH",
            "A symmetric key is fixed in the source. Load it from secret storage and replace it where it was used.",
            analyzer._line(node),
            category="embedded_key",
            cwe="CWE-321",
        )


def _is_written_out(analyzer, node) -> bool:
    """Whether the bytes or the text of ``node`` are in the source."""
    node = analyzer._strip_parentheses(node)
    while node is not None and node.type in {
        "array_creation_expression",
        "method_invocation",
    }:
        node = _origin(analyzer, node)
    if node is None:
        return False
    if node.type == "string_literal":
        return bool(analyzer._string_literal_value(node))
    if node.type == "array_initializer":
        return _has_only_literals(node)
    return node.type == "identifier" and _is_constant(analyzer, node)


def _origin(analyzer, node):
    """The text or the array that the bytes of ``node`` are made from."""
    if node.type == "array_creation_expression":
        return node.child_by_field_name("value")
    method = analyzer._call_name(node)
    if method in _TEXT_METHODS:
        return analyzer._strip_parentheses(node.child_by_field_name("object"))
    args = analyzer._call_args(node)
    is_decoder = method in _DECODERS and args
    return analyzer._strip_parentheses(args[0]) if is_decoder else None


def _has_only_literals(initializer) -> bool:
    """``{0x01, (byte) 0x9f, -3}``, but not ``{0, 0}``, which is filled later."""
    numbers = set()
    for element in initializer.named_children:
        if element.type == "cast_expression":
            element = element.child_by_field_name("value")
        if element.type == "unary_expression":
            element = element.child_by_field_name("operand")
        if not element.type.endswith("_literal"):
            return False
        numbers.add(element.text)
    return len(numbers) > 1


def _is_constant(analyzer, name_node) -> bool:
    bindings = analyzer.values.bindings
    binding = bindings.binding(name_node)
    if binding is None or binding.value is None:
        return False
    return (
        is_never_reassigned(analyzer, bindings, binding)
        and not _may_be_filled(analyzer, binding)
        and _is_written_out(analyzer, binding.value)
    )


def _may_be_filled(analyzer, binding) -> bool:
    """An array can get its content from ``random.nextBytes(key)``."""
    if analyzer.values.is_string(binding):
        return False
    return any(
        mention.parent.type in {"argument_list", "array_access"}
        and mention.parent.parent.type != "object_creation_expression"
        for mention in analyzer.values.bindings.mentions(binding)
    )
