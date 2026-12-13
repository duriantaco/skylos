"""Web, template, and CORS security helpers for Rust AST analysis."""

from __future__ import annotations

from dataclasses import dataclass

from .web_model import (
    REQUEST_EXTRACTORS,
    REQUEST_OBJECTS,
    ROCKET_ROUTE_ATTRIBUTES,
    ROCKET_SEGMENT_RE,
)

_COMMENTS = frozenset({"line_comment", "block_comment"})
_LITERAL_TYPES = frozenset(
    {
        "string_literal",
        "raw_string_literal",
        "char_literal",
        "integer_literal",
        "float_literal",
        "boolean_literal",
    }
)
_WILDCARD_ORIGIN_PATHS = frozenset(
    {
        "Any",
        "tower_http::cors::Any",
        "AllowOrigin::any",
        "tower_http::cors::AllowOrigin::any",
    }
)

_CALL_EXPR = "call_expression"
_FIELD_EXPR = "field_expression"
_IDENT_NODE = "identifier"
_SCOPED_IDENT = "scoped_identifier"
_FIELD_FN = "function"
_FIELD_ARGS = "arguments"


@dataclass(frozen=True)
class FileCtx:
    file_path: str
    source: bytes
    test_lines: frozenset[int]


@dataclass(frozen=True)
class FnCtx:
    name: str
    imports: dict[str, str]
    in_async_or_spawn: bool
    handler_params: frozenset[str]


def node_text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def resolve_path(path_text: str, imports: dict[str, str]) -> str:
    cleaned = path_text.strip().removeprefix("::")
    parts = cleaned.split("::")
    if parts and parts[0] in imports:
        base = imports[parts[0]].removeprefix("::")
        return "::".join([base, *parts[1:]]) if len(parts) > 1 else base
    return cleaned


def call_path(call_node, source: bytes, imports: dict[str, str]) -> str:
    fn = call_node.child_by_field_name(_FIELD_FN)
    if fn is not None and fn.type == "generic_function":
        fn = fn.child_by_field_name(_FIELD_FN)
    if fn is None or fn.type not in {_IDENT_NODE, _SCOPED_IDENT}:
        return ""
    return resolve_path(node_text(fn, source), imports)


def method_name(call_node, source: bytes) -> str:
    fn = call_node.child_by_field_name(_FIELD_FN)
    if fn is not None and fn.type == "generic_function":
        fn = fn.child_by_field_name(_FIELD_FN)
    if fn is None or fn.type != _FIELD_EXPR:
        return ""
    field = fn.child_by_field_name("field")
    return node_text(field, source) if field is not None else ""


def make_finding(rule_id: str, severity: str, message: str, file_path: str, node) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "file": str(file_path),
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
        "category": "danger",
        "metadata": {"security_evidence": {"evidence_kind": "rust_security_pattern"}},
    }


def has_crate_in_scope(imports: dict[str, str], crate: str, body_node, source: bytes) -> bool:
    prefix = f"{crate}::"
    if any(v == crate or v.startswith(prefix) for v in imports.values()):
        return True
    stack = [body_node]
    while stack:
        curr = stack.pop()
        if curr.type in _COMMENTS or curr.type in _LITERAL_TYPES:
            continue
        if curr.type == _SCOPED_IDENT and node_text(curr, source).removeprefix("::").startswith(prefix):
            return True
        stack.extend(curr.named_children)
    return False


def node_uses_any_ident(node, names: frozenset[str], source: bytes) -> bool:
    if node is None or not names or node.type in _LITERAL_TYPES:
        return False
    stack = [node]
    while stack:
        curr = stack.pop()
        if curr.type in _COMMENTS or curr.type in _LITERAL_TYPES:
            continue
        if curr.type == _IDENT_NODE and node_text(curr, source) in names:
            return True
        stack.extend(curr.named_children)
    return False


def enclosing_let_name(node, source: bytes) -> str:
    curr = node.parent
    while curr is not None and curr.type not in {"block", "function_item"}:
        if curr.type == "let_declaration":
            pat = curr.child_by_field_name("pattern")
            return node_text(pat, source) if pat is not None else ""
        curr = curr.parent
    return ""


def _extract_pattern_idents(node, source: bytes) -> set[str]:
    names: set[str] = set()
    stack = [node]
    while stack:
        curr = stack.pop()
        if curr.type == _IDENT_NODE:
            names.add(node_text(curr, source))
            continue
        if curr.type not in _COMMENTS and curr.type != "type_identifier":
            stack.extend(curr.named_children)
    return names


def _route_segment_names(func_node, source: bytes) -> frozenset[str] | None:
    """Names bound by ``<name>``, ``<name..>``, ``?<name>`` and ``data =
    "<name>"`` in a Rocket route attribute, or None when there is none. Other
    route parameters are request guards such as ``&State<T>``."""
    names: set[str] = set()
    is_route = False
    prev = func_node.prev_named_sibling
    while prev is not None and prev.type in {"attribute_item", *_COMMENTS}:
        if prev.type == "attribute_item":
            attr_text = node_text(prev, source)
            if any(f"[{v}(" in attr_text or f"::{v}(" in attr_text for v in ROCKET_ROUTE_ATTRIBUTES):
                is_route = True
                names.update(ROCKET_SEGMENT_RE.findall(attr_text))
        prev = prev.prev_named_sibling
    return frozenset(names) if is_route else None


def handler_param_names(func_node, source: bytes, imports: dict[str, str]) -> frozenset[str]:
    params = func_node.child_by_field_name("parameters")
    if params is None:
        return frozenset()
    segments = _route_segment_names(func_node, source)
    tainted: set[str] = set()
    for param in params.named_children:
        if param.type != "parameter":
            continue
        pat = param.child_by_field_name("pattern")
        typ = param.child_by_field_name("type")
        if pat is None:
            continue
        head = node_text(typ, source).split("<", 1)[0].strip().lstrip("&").replace("mut ", "").strip() if typ else ""
        resolved = resolve_path(head, imports)
        idents = _extract_pattern_idents(pat, source)
        if (segments is not None and idents & segments) or resolved in REQUEST_EXTRACTORS or resolved in REQUEST_OBJECTS:
            tainted.update(idents)
    return frozenset(tainted)


def _cors_chain_calls(node, source: bytes) -> list[tuple[str, list]]:
    calls: list[tuple[str, list]] = []
    curr = node
    while curr is not None and curr.type == _CALL_EXPR:
        fn = curr.child_by_field_name(_FIELD_FN)
        args_node = curr.child_by_field_name(_FIELD_ARGS)
        args = list(args_node.named_children) if args_node is not None else []
        if fn is None or fn.type != _FIELD_EXPR:
            break
        field = fn.child_by_field_name("field")
        calls.append((node_text(field, source) if field is not None else "", args))
        curr = fn.child_by_field_name("value")
    return calls


def _is_wildcard_origin_call(method: str, args: list, source: bytes, imports: dict[str, str]) -> bool:
    if method in {"send_wildcard", "allow_any_origin"}:
        return True
    if method != "allow_origin" or not args:
        return False
    arg_head = node_text(args[0], source).split("(", 1)[0]
    return resolve_path(arg_head, imports) in _WILDCARD_ORIGIN_PATHS


def _has_creds_call(calls: list[tuple[str, list]], source: bytes) -> bool:
    return any(
        m == "supports_credentials" or (m == "allow_credentials" and args and node_text(args[0], source).strip() == "true")
        for m, args in calls
    )


def check_cors_chain(node, fctx: FileCtx, fn_ctx: FnCtx, *, has_cors: bool) -> dict | None:
    parent = node.parent
    if not has_cors or (parent is not None and parent.type in {_FIELD_EXPR, _CALL_EXPR}):
        return None
    calls = _cors_chain_calls(node, fctx.source)
    if not _has_creds_call(calls, fctx.source):
        return None
    if not any(_is_wildcard_origin_call(m, a, fctx.source, fn_ctx.imports) for m, a in calls):
        return None
    return make_finding(
        "SKY-D247",
        "HIGH",
        "Permissive CORS configuration allows wildcard origin with credentials enabled.",
        fctx.file_path,
        node,
    )


def _first_arg(node):
    args = node.child_by_field_name(_FIELD_ARGS)
    return args.named_children[0] if args is not None and args.named_children else None


def _check_hbs_method(node, mname: str, fctx: FileCtx, fn_ctx: FnCtx) -> dict | None:
    first = _first_arg(node)
    if first is None:
        return None
    if mname == "register_escape_fn" and node_text(first, fctx.source).rsplit("::", 1)[-1] == "no_escape":
        return make_finding("SKY-D355", "HIGH", "Handlebars HTML escaping disabled via 'no_escape'.", fctx.file_path, node)
    if mname == "render_template" and fn_ctx.handler_params and node_uses_any_ident(first, fn_ctx.handler_params, fctx.source):
        return make_finding("SKY-D349", "HIGH", "Request-derived template string passed to Handlebars 'render_template' (SSTI).", fctx.file_path, node)
    return None


def check_method_call(node, fctx: FileCtx, fn_ctx: FnCtx, crates: tuple[bool, bool]) -> dict | None:
    has_tera, has_hbs = crates
    mname = method_name(node, fctx.source)
    if mname == "autoescape_on" and has_tera:
        args = node.child_by_field_name(_FIELD_ARGS)
        if args is not None and node_text(args, fctx.source).replace(" ", "") in {"(vec![])", "(&[])"}:
            return make_finding("SKY-D355", "HIGH", "Tera HTML autoescaping disabled with an empty extension list.", fctx.file_path, node)
    return _check_hbs_method(node, mname, fctx, fn_ctx) if has_hbs else None
