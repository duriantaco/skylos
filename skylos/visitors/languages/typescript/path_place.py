"""Where a value stands in the path that a sink receives.

``path.join(ROOT, name)`` puts the value behind a directory and at the end;
``path.join(ROOT, name, "a.json")`` puts another part after it. A value that
can only be one part of a path is harmless in the first place, while in the
second a ``..`` climbs one level."""

from __future__ import annotations

from dataclasses import dataclass

from .cleaned_text import KEEPS_CHARACTERS
from .js_module_names import call_arguments, unwrap

_VALUE_HOLDERS = frozenset(
    {"assignment_expression", "expression_statement", "variable_declarator"}
)
_TRANSPARENT = frozenset(
    {
        "as_expression",
        "await_expression",
        "non_null_expression",
        "parenthesized_expression",
        "satisfies_expression",
        "template_substitution",
    }
)
_SAME_TEXT_CALLS = frozenset({"String", "decodeURI", "decodeURIComponent"})
_USES_A_DIRECTORY = frozenset(
    {
        "copy",
        "cp",
        "cpSync",
        "emptyDir",
        "emptyDirSync",
        "move",
        "opendir",
        "opendirSync",
        "readdir",
        "readdirSync",
        "remove",
        "removeSync",
        "rename",
        "renameSync",
        "rm",
        "rmSync",
        "rmdir",
        "rmdirSync",
    }
)


@dataclass(frozen=True, slots=True)
class Place:
    behind: bool = False
    """Text stands in front, so a leading ``/`` of the value does not start
    the path."""
    below: bool = False
    """A directory stands in front, also one that a leading ``/`` would drop."""
    followed: bool = False
    """Another part comes after the value, or what comes after is unknown."""
    worded: bool = False
    """Program text shares the part with the value: ``${name}.png``."""


NOWHERE = Place()


def place_of(ctx, leaf, sink_expr, outer: Place = NOWHERE) -> Place:
    """The place of ``leaf`` in ``sink_expr``, or in the variable it is kept
    in, which itself stands at ``outer``."""
    steps = list(_steps(leaf, sink_expr))
    followed = outer.followed or any(_is_followed(ctx, *step) for step in steps)
    return Place(
        behind=outer.behind or _is_behind(ctx, steps),
        below=outer.below or any(_comes_second(ctx, *step) for step in steps),
        followed=followed,
        worded=_shares_its_part(ctx, steps),
    )


def names_one_entry(ctx, place: Place, sink) -> bool:
    """A value without ``/`` names an entry of a program directory here. What
    is left is ``..``, the directory above, which no file call opens."""
    if place.worded:
        return True
    if place.followed or not place.below:
        return False
    callee = sink.child_by_field_name("function")
    return ctx.fs_member(callee) not in _USES_A_DIRECTORY


def starts_the_path(ctx, leaf, sink_expr) -> bool:
    """``leaf`` is the path of the sink, or ``path.join(leaf, 'a.txt')``."""
    steps = list(_steps(leaf, sink_expr))
    reached = steps[-1][0] if steps else leaf
    if sink_expr is None or reached.id != sink_expr.id:
        return False
    return not any(
        _comes_second(ctx, parent, child) or _is_unknown(ctx, parent, child)
        for parent, child in steps
    )


def _steps(leaf, sink_expr):
    """``(parent, child)`` from the leaf up to the whole expression."""
    current = leaf
    while sink_expr is not None and current.id != sink_expr.id:
        parent = current.parent
        if parent is None or parent.type in _VALUE_HOLDERS:
            return
        yield parent, current
        current = parent


def _is_behind(ctx, steps) -> bool:
    if any(ctx.path_method(parent) == "resolve" for parent, _ in steps):
        return False
    return any(follows_text(ctx, parent, child) for parent, child in steps)


def follows_text(ctx, parent, child) -> bool:
    if parent.type == "binary_expression":
        return parent.child_by_field_name("right") == child
    if parent.type == "template_string":
        return child.start_byte > parent.start_byte + 1
    if parent.type == "array":
        return parent.named_children[0] != child
    if parent.type != "arguments":
        return False
    method = ctx.path_method(parent.parent)
    if method is None:
        return not _hands_on_its_text(ctx, parent.parent)
    return method == "join" and call_arguments(parent.parent)[0] != child


def _comes_second(ctx, parent, child) -> bool:
    if parent.type == "arguments" and ctx.path_method(parent.parent) == "resolve":
        return call_arguments(parent.parent)[0] != child
    return follows_text(ctx, parent, child)


def _hands_on_its_text(ctx, call) -> bool:
    callee = unwrap(call.child_by_field_name("function"))
    return callee is not None and ctx.module_names.text(callee) in _SAME_TEXT_CALLS


def _is_followed(ctx, parent, child) -> bool:
    if parent.type in {"template_string", "binary_expression"}:
        after = _text_after(ctx, parent, child)
        return after is None or "/" in after
    if parent.type == "arguments" and ctx.path_method(parent.parent) is not None:
        return call_arguments(parent.parent)[-1] != child
    return _is_unknown(ctx, parent, child)


def _is_unknown(ctx, parent, child) -> bool:
    """The parent may do anything with the text of its child."""
    if parent.type in _TRANSPARENT or parent.type == "template_string":
        return False
    if parent.type == "binary_expression":
        return ctx.module_names.text(parent.child_by_field_name("operator")) != "+"
    if parent.type == "arguments":
        call = parent.parent
        return ctx.path_method(call) is None and not _hands_on_its_text(ctx, call)
    if parent.type == "call_expression":
        return child.type == "member_expression" and not _keeps_characters(ctx, child)
    if parent.type == "member_expression":
        return not _keeps_characters(ctx, parent)
    return True


def _keeps_characters(ctx, member) -> bool:
    name = ctx.module_names.text(member.child_by_field_name("property"))
    return name in KEEPS_CHARACTERS


def _shares_its_part(ctx, steps) -> bool:
    for parent, child in steps:
        if parent.type in _TRANSPARENT:
            continue
        if parent.type not in {"template_string", "binary_expression"}:
            return False
        before = _text_before(ctx, parent, child)
        after = _text_after(ctx, parent, child)
        if _is_word(before.rpartition("/")[2]) or _is_word((after or "").split("/")[0]):
            return True
    return False


def _is_word(text: str) -> bool:
    return text.strip(".") != ""


def _text_after(ctx, parent, child) -> str | None:
    """Fixed text right after ``child``; None when a value comes next."""
    if parent.type == "binary_expression":
        if parent.child_by_field_name("left") != child:
            return ""
        return ctx.const_string(parent.child_by_field_name("right"))
    after = [node for node in parent.named_children if node.start_byte > child.start_byte]
    if any(node.type == "template_substitution" for node in after):
        return None
    return "".join(ctx.module_names.text(node) for node in after)


def _text_before(ctx, parent, child) -> str:
    if parent.type == "binary_expression":
        left = parent.child_by_field_name("left")
        if left == child:
            return ""
        if left.type == "binary_expression":
            left = left.child_by_field_name("right")
        return ctx.const_string(left) or ""
    before = [node for node in parent.named_children if node.end_byte <= child.start_byte]
    if not before or before[-1].type == "template_substitution":
        return ""
    return ctx.module_names.text(before[-1])
