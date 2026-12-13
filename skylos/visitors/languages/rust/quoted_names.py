"""Rust names written inside string literals that a macro reads as code.

``#[serde(with = "second::required")]`` calls a function and
``query_as!(Row, r#"select at "at: Stamp""#)`` names a type. The compiler sees
both uses after expansion; the source shows them only as text.
"""

from __future__ import annotations

import re

# Attributes that the compiler reads itself; their strings are never names.
_COMPILER_ATTRIBUTES = frozenset(
    {
        "allow",
        "cfg",
        "deny",
        "deprecated",
        "derive",
        "doc",
        "expect",
        "export_name",
        "forbid",
        "inline",
        "link",
        "link_name",
        "link_section",
        "must_use",
        "path",
        "repr",
        "warn",
    }
)
# Keys whose value is shown to people or written to data.
_TEXT_KEYS = frozenset(
    {
        "about",
        "alias",
        "content",
        "description",
        "doc",
        "expecting",
        "feature",
        "help",
        "message",
        "name",
        "rename",
        "rename_all",
        "rename_all_fields",
        "tag",
        "target_arch",
        "target_os",
        "title",
    }
)
_ATTRIBUTE_NAME = re.compile(r"#!?\[\s*([A-Za-z_]\w*)")
_QUOTED_VALUE = re.compile(r'\b([A-Za-z_]\w*)\s*=\s*r?#*"([^"\\]*)"')
_PATH_TEXT = re.compile(r"[A-Za-z_][\w:]*(?:<[\w:<>, '&]*>)?(?:\(\))?")
_PATH = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")
_WORD = re.compile(r"[A-Za-z_]\w*")
_STRINGS = frozenset({"raw_string_literal", "string_literal"})


def attribute_paths(text: str) -> list[str]:
    """Paths that the strings of a macro attribute name, such as ``Raw<T>``."""
    name = _ATTRIBUTE_NAME.match(text)
    if name is None or name.group(1) in _COMPILER_ATTRIBUTES:
        return []
    return [
        path
        for key, value in _QUOTED_VALUE.findall(text)
        if key not in _TEXT_KEYS and _PATH_TEXT.fullmatch(value)
        for path in _PATH.findall(value)
    ]


def macro_string_words(nodes, text_of, standard_macros) -> frozenset[str]:
    """Words in the strings of every macro that is not a standard one."""
    words: set[str] = set()
    for node in nodes:
        if node.type != "macro_invocation" or not node.named_children:
            continue
        macro = text_of(node.named_children[0]).rpartition("::")[2]
        if macro in standard_macros:
            continue
        pending = list(node.named_children[1:])
        while pending:
            token = pending.pop()
            if token.type in _STRINGS:
                words.update(_WORD.findall(text_of(token)))
            else:
                pending.extend(token.named_children)
    return frozenset(words)
