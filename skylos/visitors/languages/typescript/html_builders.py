"""How JavaScript code puts HTML together by hand: it escapes text with
``replace`` calls and collects pieces in an array that it joins at the end."""

from __future__ import annotations

from skylos.rules.danger.replaced_characters import removed_by_pattern

from .js_module_names import call_arguments, unwrap

MARKUP_CHARACTERS = frozenset("&<>\"'")
_FUNCTIONS = frozenset({"arrow_function", "function_expression", "function"})
_REPLACERS = frozenset({b"replace", b"replaceAll"})
_COLLECTORS = frozenset({b"push", b"unshift"})
_NAMES = frozenset(
    {"identifier", "shorthand_property_identifier", "type_identifier"}
)


def unescaped_characters(call, bindings, values_of, returned_by):
    """The markup characters that a chain of ``replace`` calls can leave in
    any text, or None when the calls are not known to the last character.
    ``&`` counts as escaped once a call replaced it: every entity a later
    call writes starts with one."""
    steps = []
    while (called := _method_call(call, _REPLACERS)) is not None:
        steps.append(call)
        call = called
    if not steps:
        return None
    left = MARKUP_CHARACTERS
    for step in reversed(steps):
        arguments = call_arguments(step)
        written = _written_texts(arguments, values_of, returned_by)
        if written is None:
            return None
        left -= _replaced(arguments[0], _method_name(step), bindings)
        left |= (MARKUP_CHARACTERS - {"&"}) & frozenset("".join(written))
    return left


def json_escape_subject(call, bindings, values_of):
    """The string whose less-than characters are encoded as JSON escapes."""
    owner = _method_call(call, _REPLACERS)
    if owner is None:
        return None
    arguments = call_arguments(call)
    if len(arguments) != 2:
        return None
    pattern, replacement = arguments
    if _replaced(pattern, _method_name(call), bindings) != {"<"}:
        return None
    values = values_of(replacement)
    if values and all(value.lower() == r"\u003c" for value in values):
        return owner
    return None


def collected_pieces(call, bindings):
    """The expressions in a local array that the program only adds to, for
    ``pieces.join(separator)``. None when any other use could change it."""
    owner = _method_call(call, frozenset({b"join"}))
    if owner is None or owner.type != "identifier" or not bindings.native_array_methods:
        return None
    name = owner.text.decode("utf-8")
    binding = bindings.only_binding(name, owner)
    if binding is None or binding[0] not in {"const", "let", "var"}:
        return None
    array = unwrap(binding[1])
    declared = bindings.declaration_nodes[name][0]
    if array is None or array.type != "array" or not _is_private(declared, bindings):
        return None
    pieces = [child for child in array.named_children if child.type != "comment"]
    for node in bindings.nodes:
        if node.type not in _NAMES or node.text != owner.text or node.id == declared.id:
            continue
        added = _added_pieces(node)
        if added is None:
            return None
        pieces += added
    return None if any(piece.type == "spread_element" for piece in pieces) else pieces


def _is_private(declared, bindings) -> bool:
    """Nothing outside this file can reach the variable."""
    node = declared.parent
    while node.type != "program":
        if node.type == "export_statement":
            return False
        if node.type in _FUNCTIONS | {"function_declaration", "method_definition"}:
            return True
        node = node.parent
    return bindings.is_module


def _added_pieces(name):
    """What this use of the array adds to it; None when it can do more."""
    member = name.parent
    if member.type != "member_expression" or member.child_by_field_name("object") != name:
        return None
    method = member.child_by_field_name("property").text
    if method == b"length":
        return []
    call = member.parent
    if call.type != "call_expression" or call.child_by_field_name("function") != member:
        return None
    if method in _COLLECTORS:
        return call_arguments(call)
    return [] if method == b"join" else None


def _method_name(call) -> bytes:
    return unwrap(call.child_by_field_name("function")).child_by_field_name("property").text


def _method_call(call, methods: frozenset[bytes]):
    """The object whose method is called, when it is one of ``methods``."""
    call = unwrap(call)
    if call is None or call.type != "call_expression":
        return None
    callee = unwrap(call.child_by_field_name("function"))
    if callee is None or callee.type != "member_expression":
        return None
    if callee.child_by_field_name("property").text not in methods:
        return None
    return unwrap(callee.child_by_field_name("object"))


def _written_texts(arguments, values_of, returned_by):
    """Every text a replacement can put in. ``$`` in a replacement string can
    copy the match back."""
    if len(arguments) != 2:
        return None
    replacement = unwrap(arguments[1])
    if replacement.type in _FUNCTIONS:
        texts = [values_of(node) for node in returned_by(replacement)]
        return None if None in texts else [text for group in texts for text in group]
    written = values_of(replacement)
    return None if written is None or any("$" in text for text in written) else written


def _replaced(pattern, method: bytes, bindings) -> frozenset[str]:
    pattern = unwrap(pattern)
    if pattern.type == "identifier":
        binding = bindings.only_binding(pattern.text.decode("utf-8"), pattern)
        pattern = unwrap(binding[1]) if binding and binding[0] == "const" else None
    if pattern is None:
        return frozenset()
    if pattern.type == "string":
        text = pattern.text.decode("utf-8")[1:-1]
        return frozenset(text if method == b"replaceAll" and len(text) == 1 else "")
    if pattern.type != "regex":
        return frozenset()
    flags = pattern.child_by_field_name("flags")
    letters = flags.text if flags is not None else b""
    if b"g" not in letters or b"y" in letters:
        return frozenset()
    source = pattern.child_by_field_name("pattern").text.decode("utf-8")
    return removed_by_pattern(source, ignore_case=b"i" in letters)
