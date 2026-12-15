"""What a macro invocation's raw tokens prove about fields and sibling macros."""

from __future__ import annotations

# Standard macros expand to standard-library code only (`write!`/`writeln!`
# are recorded as a `write_fmt` call by the visitor).
STD_MACROS = frozenset(
    {
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
        "cfg",
        "matches",
        "vec",
        "format",
        "format_args",
        "write",
        "writeln",
        "print",
        "println",
        "eprint",
        "eprintln",
        "panic",
        "todo",
        "unimplemented",
        "unreachable",
        "dbg",
        "stringify",
        "concat",
        "env",
        "option_env",
        "line",
        "column",
        "file",
        "module_path",
        "include_str",
        "include_bytes",
    }
)

# These macros call a sibling by its bare name, so the caller has to import it.
# objc 0.2: `msg_send!` expands to `sel!(..)` and `sel!` to `sel_impl!(..)`.
_BARE_SIBLING_CALLERS = {
    "objc": {
        "sel": frozenset({"msg_send"}),
        "sel_impl": frozenset({"msg_send", "sel"}),
    }
}


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _is_bang_after_name(children, index) -> bool:
    return (
        index >= 2
        and children[index - 1].type == "!"
        and children[index - 2].type == "identifier"
    )


def _enclosing_macro_name(tree) -> str:
    while tree is not None and tree.type == "token_tree":
        parent = tree.parent
        if parent is None:
            return ""
        if parent.type == "macro_invocation":
            name = parent.child_by_field_name("macro")
            return _text(name).rsplit("::", 1)[-1] if name is not None else ""
        index = next(i for i, node in enumerate(parent.children) if node == tree)
        if _is_bang_after_name(parent.children, index):
            return _text(parent.children[index - 2])
        tree = parent
    return ""


def field_read_bytes(tree, local_macros):
    """Start bytes of names in `tree` that can only be fields.

    `.name.` is always a field, because a method needs its parentheses. A name
    that ends the expression is one too, unless the macro could add them.
    """
    children = tree.children
    plain = None
    for index in range(1, len(children) - 1):
        name, following = children[index], children[index + 1]
        if name.type != "identifier" or children[index - 1].type != ".":
            continue
        if following.type in {"token_tree", "::"}:
            continue
        if following.type != ".":
            if plain is None:
                macro = _enclosing_macro_name(tree)
                plain = macro in STD_MACROS and macro not in local_macros
            if not plain:
                continue
        yield name.start_byte


def _token_macros(tree):
    children = tree.children
    for index, child in enumerate(children):
        if child.type == "token_tree" and _is_bang_after_name(children, index):
            yield _text(children[index - 2])


def _invoked_macros(nodes):
    for node in nodes:
        if node.type == "token_tree":
            yield from _token_macros(node)
        elif node.type == "macro_invocation":
            name = node.child_by_field_name("macro")
            if name is not None:
                yield _text(name).rsplit("::", 1)[-1]


def called_by_sibling_macro(provider, original_name, local_name, nodes) -> bool:
    """Whether a macro invoked in `nodes` expands to a bare call of this import."""
    callers = _BARE_SIBLING_CALLERS.get(provider, {}).get(original_name)
    if callers is None or local_name != original_name:
        return False
    return any(name in callers for name in _invoked_macros(nodes))
