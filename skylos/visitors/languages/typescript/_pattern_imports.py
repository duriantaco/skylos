"""Shared tree-sitter import/require extraction helpers for TS/JS pattern scanners."""

from __future__ import annotations

_IDENT = "identifier"


def node_text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def strip_quotes(raw: str) -> str:
    return raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"} else raw


def require_specifier(val, source: bytes) -> str | None:
    if val is None or val.type != "call_expression":
        return None
    fn = val.child_by_field_name("function")
    args = val.child_by_field_name("arguments")
    if fn is None or node_text(fn, source) != "require" or args is None or not args.named_children:
        return None
    return strip_quotes(node_text(args.named_children[0], source))


def _record_named_imports(node, mod: str, source: bytes, direct: dict[str, tuple[str, str]]) -> None:
    for spec in node.named_children:
        if spec.type != "import_specifier":
            continue
        orig = spec.child_by_field_name("name")
        alias = spec.child_by_field_name("alias") or orig
        if orig is not None and alias is not None:
            direct[node_text(alias, source)] = (mod, node_text(orig, source))


def record_clause_items(
    clause,
    mod: str,
    source: bytes,
    namespaces: dict[str, str],
    direct: dict[str, tuple[str, str]],
) -> None:
    for item in clause.named_children:
        if item.type == _IDENT:
            namespaces[node_text(item, source)] = mod
        elif item.type == "namespace_import":
            ident = next((c for c in item.named_children if c.type == _IDENT), None)
            if ident is not None:
                namespaces[node_text(ident, source)] = mod
        elif item.type == "named_imports":
            _record_named_imports(item, mod, source, direct)


def record_object_pattern(pat, mod: str, source: bytes, direct: dict[str, tuple[str, str]]) -> None:
    for prop in pat.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            ident = node_text(prop, source)
            direct[ident] = (mod, ident)
        elif prop.type == "pair_pattern":
            key = prop.child_by_field_name("key")
            vpat = prop.child_by_field_name("value")
            if key is not None and vpat is not None and vpat.type == _IDENT:
                direct[node_text(vpat, source)] = (mod, node_text(key, source))
