"""What is left of request text after the program replaced characters in it.

``name.replace(/[^\\w-]/g, "_")`` can hold no quote, space or slash any more. A
replacement may also put a character back, as in
``encodeURIComponent(name).replace(/%2F/g, "/")``, so the whole chain of string
calls is read."""

from __future__ import annotations

from skylos.rules.danger.replaced_characters import ASCII, removed_by_pattern

from .js_module_names import call_arguments, unwrap

_WORD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_HARMLESS = {
    "cmd": _WORD | frozenset(".,:@%+=/"),
    "code": _WORD,
    "deser": _WORD,
    "nosql": _WORD,
    "path": ASCII - frozenset("./"),
    "redirect": _WORD,
    "sql": _WORD,
    "ssrf": _WORD,
    "xss": _WORD | frozenset("., "),
}
_ENCODED = _WORD | frozenset(".!~*'()%")
KEEPS_CHARACTERS = frozenset(
    {
        "at",
        "charAt",
        "slice",
        "substr",
        "substring",
        "toLocaleLowerCase",
        "toLocaleUpperCase",
        "toLowerCase",
        "toString",
        "toUpperCase",
        "trim",
        "trimEnd",
        "trimStart",
    }
)
_PICKS_ONE = frozenset({"at", "pop", "shift"})
_MAX_CHAIN = 12


def is_harmless(ctx, node, kind: str) -> bool:
    """No character that matters to this kind of sink is left."""
    allowed = _HARMLESS.get(kind)
    if allowed is None:
        return False
    left = characters_left(ctx, node)
    return left is not None and left <= allowed


def is_one_part(ctx, node) -> bool:
    """No ``/`` is left, so a path built with it gets one more part, which
    can still be ``..``."""
    left = characters_left(ctx, node)
    return left is not None and "/" not in left


def puts_slash_back(ctx, node) -> bool:
    replacement = _replacement(ctx, unwrap(node))
    return replacement is not None and "/" in replacement


def characters_left(ctx, node, depth: int = 0) -> frozenset[str] | None:
    """ASCII characters the text may hold; None when no call narrows them."""
    node = unwrap(node)
    if node is None or depth > _MAX_CHAIN:
        return None
    if node.type == "subscript_expression":
        return _piece(ctx, unwrap(node.child_by_field_name("object")), depth)
    if node.type != "call_expression":
        return None
    callee = unwrap(node.child_by_field_name("function"))
    if callee is None:
        return None
    if callee.type == "identifier":
        return _global_call(ctx, node, callee, depth)
    if callee.type != "member_expression":
        return None
    return _method_call(ctx, node, callee, depth)


def _global_call(ctx, node, callee, depth: int):
    name = ctx.module_names.text(callee)
    arguments = call_arguments(node)
    if not arguments or not ctx.is_global(callee):
        return None
    if name == "encodeURIComponent":
        return _ENCODED
    return characters_left(ctx, arguments[0], depth + 1) if name == "String" else None


def _method_call(ctx, node, callee, depth: int):
    owner = unwrap(callee.child_by_field_name("object"))
    method = ctx.module_names.text(callee.child_by_field_name("property"))
    if method in {"replace", "replaceAll"}:
        return _after_replacement(ctx, node, owner, method, depth)
    if method == "join":
        return _joined(ctx, call_arguments(node), owner, depth)
    picked = _piece(ctx, owner, depth) if method in _PICKS_ONE else None
    if picked is None and method in KEEPS_CHARACTERS:
        return characters_left(ctx, owner, depth + 1)
    return picked


def _after_replacement(ctx, node, owner, method: str, depth: int):
    added = _replacement(ctx, node)
    if added is None:
        return None
    left = characters_left(ctx, owner, depth + 1) or ASCII
    return (left - _removed(ctx, call_arguments(node)[0], method)) | frozenset(added)


def _joined(ctx, arguments, owner, depth: int):
    pieces = _piece(ctx, owner, depth)
    joiner = ctx.const_string(arguments[0]) if arguments else ","
    if pieces is None or joiner is None:
        return None
    return pieces | frozenset(joiner)


def _piece(ctx, node, depth: int):
    """Characters in each element of ``text.split(separator)``."""
    if node is None or node.type != "call_expression":
        return None
    callee = unwrap(node.child_by_field_name("function"))
    arguments = call_arguments(node)
    if callee is None or callee.type != "member_expression" or len(arguments) != 1:
        return None
    if ctx.module_names.text(callee.child_by_field_name("property")) != "split":
        return None
    text = callee.child_by_field_name("object")
    left = characters_left(ctx, text, depth + 1) or ASCII
    return left - _removed(ctx, arguments[0], "split")


def _replacement(ctx, node) -> str | None:
    """The fixed text a ``replace`` puts in; ``$&`` and ``$1`` put the match
    back and are not fixed."""
    if node is None or node.type != "call_expression":
        return None
    callee = unwrap(node.child_by_field_name("function"))
    arguments = call_arguments(node)
    if callee is None or callee.type != "member_expression" or len(arguments) != 2:
        return None
    method = ctx.module_names.text(callee.child_by_field_name("property"))
    if method not in {"replace", "replaceAll"}:
        return None
    text = ctx.const_string(arguments[1])
    return None if text is None or "$" in text else text


def _removed(ctx, pattern, method: str) -> frozenset[str]:
    """Characters that no longer occur after ``method`` ran with ``pattern``."""
    pattern = _fixed_value(ctx, unwrap(pattern))
    if pattern is None:
        return frozenset()
    if pattern.type == "regex":
        return _removed_by_regex(ctx, pattern, method)
    literal = ctx.const_string(pattern)
    if literal is None or len(literal) != 1 or method == "replace":
        return frozenset()
    return frozenset(literal)


def _fixed_value(ctx, node):
    if node is None or node.type != "identifier":
        return node
    if ctx.is_touched(node, ctx.assigned):
        return None
    return unwrap(ctx.constant_at(node))


def _removed_by_regex(ctx, pattern, method: str) -> frozenset[str]:
    flags = pattern.child_by_field_name("flags")
    letters = ctx.module_names.text(flags) if flags is not None else ""
    if "y" in letters or (method != "split" and "g" not in letters):
        return frozenset()
    source = ctx.module_names.text(pattern.child_by_field_name("pattern"))
    return removed_by_pattern(source, ignore_case="i" in letters)
