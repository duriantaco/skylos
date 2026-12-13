"""Nodes of a parsed C# expression."""

from __future__ import annotations

from dataclasses import dataclass

# Wrappers that stand for the expression inside them.
WRAPPERS = frozenset({"named", "same"})


@dataclass(frozen=True)
class Node:
    """``parts`` are the operands in source order; ``text`` is the operator,
    name, type or literal, depending on ``kind``."""

    kind: str
    start: int
    end: int
    parts: tuple[Node, ...] = ()
    text: str = ""

    def walk(self):
        pending = [self]
        while pending:
            node = pending.pop()
            yield node
            pending.extend(node.parts)


def shifted(node: Node, offset: int) -> Node:
    return Node(
        node.kind,
        node.start + offset,
        node.end + offset,
        tuple(shifted(part, offset) for part in node.parts),
        node.text,
    )


def is_literal(node: Node) -> bool:
    return node.kind == "literal"


def called_member(node: Node) -> str:
    """``Trim`` for ``text.Trim()``; "" when no member is called."""
    if node.kind != "call" or node.parts[0].kind != "member":
        return ""
    return node.parts[0].text


def receiver(call: Node) -> Node:
    """``text`` of ``text.Trim()``."""
    return call.parts[0].parts[0]


def access_path(node: Node) -> str:
    """``request.Sort`` or ``Request.Query["v"]``; "" for anything computed."""
    if node.kind == "same":
        return access_path(node.parts[0])
    if node.kind == "name":
        return node.text
    if node.kind not in {"member", "index"}:
        return ""
    target = access_path(node.parts[0])
    if not target:
        return ""
    if node.kind == "member":
        return node.text if target == "this" else f"{target}.{node.text}"
    if len(node.parts) == 2 and is_literal(node.parts[1]):
        return f"{target}[{node.parts[1].text}]"
    return ""


def binds_names(node: Node) -> bool:
    return any(
        item.kind in {"assign", "declares", "reference"}
        or (item.kind == "pattern" and item.text == "other")
        for item in node.walk()
    )
