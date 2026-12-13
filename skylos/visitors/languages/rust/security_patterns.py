"""High-precision Rust security pattern checks (CORS, JWT, RNG, timing, ZipSlip, SSTI, unsafe)."""

from __future__ import annotations

import re

from ._security_bindings import use_bindings
from .core import _is_test_path
from .security_unsafe_patterns import scan_unsafe_soundness
from .security_web_patterns import (
    FileCtx,
    FnCtx,
    call_path,
    check_cors_chain,
    check_method_call,
    enclosing_let_name,
    handler_param_names,
    has_crate_in_scope,
    make_finding,
    node_text,
    node_uses_any_ident,
)
from .test_regions import _walk as mark_test_lines, declared_test_module

_COMMENTS = frozenset({"line_comment", "block_comment"})
_MACROS = frozenset({"macro_definition", "token_tree"})
_CALL_EXPR = "call_expression"
_FN_ITEM = "function_item"
_FIELD_ARGS = "arguments"

_DIRECT_CALL_RULES: dict[str, tuple[str, str, str]] = {
    "tower_http::cors::CorsLayer::permissive": (
        "SKY-D247",
        "HIGH",
        "Permissive CORS policy '{path}()' allows any origin, method, and header.",
    ),
    "tower_http::cors::CorsLayer::very_permissive": (
        "SKY-D247",
        "HIGH",
        "Permissive CORS policy '{path}()' allows any origin, method, and header.",
    ),
    "actix_cors::Cors::permissive": (
        "SKY-D247",
        "HIGH",
        "Permissive CORS policy '{path}()' allows any origin, method, and header.",
    ),
    "std::mem::uninitialized": (
        "SKY-D200",
        "CRITICAL",
        "'{path}()' produces immediate undefined behavior for most Rust types; use MaybeUninit.",
    ),
    "core::mem::uninitialized": (
        "SKY-D200",
        "CRITICAL",
        "'{path}()' produces immediate undefined behavior for most Rust types; use MaybeUninit.",
    ),
}
_WEAK_RNG_CTORS = frozenset(
    {
        "rand::rngs::SmallRng::from_entropy",
        "rand::rngs::SmallRng::from_os_rng",
        "rand::rngs::SmallRng::seed_from_u64",
        "rand::rngs::SmallRng::from_seed",
        "rand::rngs::StdRng::seed_from_u64",
        "rand_chacha::ChaCha8Rng::seed_from_u64",
        "rand_chacha::ChaCha12Rng::seed_from_u64",
        "rand_chacha::ChaCha20Rng::seed_from_u64",
        "fastrand::u64",
        "fastrand::u32",
        "fastrand::u128",
        "fastrand::alphanumeric",
        "fastrand::Rng::new",
        "fastrand::Rng::with_seed",
    }
)
_ENV_MUTATION_PATHS = frozenset({"std::env::set_var", "std::env::remove_var"})
_SPAWN_CALLS = frozenset({"spawn", "spawn_blocking", "join", "scope"})

_SECURITY_RNG_NAME_RE = re.compile(
    r"(?:session_?token|auth_?token|csrf_?token|bearer_?token|verify_?token|reset_?token|access_?token|refresh_?token|secret|nonce|salt|password|passwd|csrf|otp|api_?key|credential|reset_code|verify_code|signing_key|encryption_key|private_key)",
    re.I,
)
_LEXER_TOKEN_RE = re.compile(r"(?:parse|lex|scan|next|peek|tokenize|token_stream)", re.I)
_TIMING_SECRET_NAME_RE = re.compile(
    r"(?:hmac|webhook_sig|expected_sig|expected_mac|expected_token|api_?key|auth_token|csrf_token|bearer_token|secret_token|secret_key|signing_secret|client_secret|password_hash|session_token|verify_token|\bsignature\b)",
    re.I,
)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A secret's identifier, count, length or kind is not the secret itself.
_NON_SECRET_LAST_SEGMENTS = frozenset(
    {"id", "ids", "count", "kind", "len", "length", "type", "name", "idx", "index", "version", "num"}
)
_INTEGER_TYPES = frozenset(
    {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}
)
_NON_SECRET_SIG_RE = re.compile(
    r"(?:fn|func|function|type|method|abi|file|magic|call|header|ast|ir|wasm|elf|pe)_signature|(?:checksum|file_hash|content_hash|actual_hash|upload_hash)",
    re.I,
)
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
_TRIVIAL_SUFFIXES = (".len()", ".is_empty()", ".is_some()", ".is_none()", ".is_ok()", ".is_err()", ".kind()")


def _skip_path(file_path: str) -> bool:
    lower = str(file_path).lower().replace("\\", "/")
    return _is_test_path(file_path) or "/examples/" in lower or declared_test_module(file_path)


def _scope_imports(scope_node, source: bytes, test_lines: frozenset[int]) -> dict[str, str]:
    imports: dict[str, str] = {}
    for child in scope_node.named_children:
        if child.type != "use_declaration" or (child.start_point[0] + 1) in test_lines:
            continue
        for local, full in use_bindings(child, lambda n: node_text(n, source)):
            if local and local not in {"*", "_"}:
                imports[local] = full
    return imports


def _first_arg(node):
    args = node.child_by_field_name(_FIELD_ARGS)
    return args.named_children[0] if args is not None and args.named_children else None


def _check_weak_rng(node, path: str, fctx: FileCtx, fn_ctx: FnCtx) -> dict | None:
    context_name = f"{fn_ctx.name} {enclosing_let_name(node, fctx.source)}"
    if _SECURITY_RNG_NAME_RE.search(context_name) and not _LEXER_TOKEN_RE.search(context_name):
        return make_finding(
            "SKY-D250",
            "HIGH",
            f"Non-cryptographic or fixed-seed RNG '{path}' used in a security-sensitive context; use OsRng or getrandom.",
            fctx.file_path,
            node,
        )
    return None


def _check_contextual_path_call(node, path: str, fctx: FileCtx, fn_ctx: FnCtx) -> dict | None:
    if path in _WEAK_RNG_CTORS:
        return _check_weak_rng(node, path, fctx, fn_ctx)
    first = _first_arg(node)
    if first is None:
        return None
    if path == "tera::Tera::one_off" and fn_ctx.handler_params and node_uses_any_ident(first, fn_ctx.handler_params, fctx.source):
        return make_finding("SKY-D349", "HIGH", "Request-derived template string passed to 'Tera::one_off' (SSTI).", fctx.file_path, node)
    return None


def _check_path_call(node, path: str, fctx: FileCtx, fn_ctx: FnCtx) -> dict | None:
    direct = _DIRECT_CALL_RULES.get(path)
    if direct is not None:
        rule_id, severity, template = direct
        return make_finding(rule_id, severity, template.format(path=path), fctx.file_path, node)
    if path in _ENV_MUTATION_PATHS and fn_ctx.in_async_or_spawn:
        return make_finding(
            "SKY-D200",
            "HIGH",
            f"'{path}()' mutates process environment inside async or spawned thread code (data-race UB on Unix).",
            fctx.file_path,
            node,
        )
    return _check_contextual_path_call(node, path, fctx, fn_ctx)


def _is_non_timing_operand(node, source: bytes) -> bool:
    if node is None or node.type in _LITERAL_TYPES or node.type == "scoped_identifier":
        return True
    text = node_text(node, source).strip()
    if text in {"None", "true", "false", "0", '""', "&[]"} or text.endswith(_TRIVIAL_SUFFIXES):
        return True
    return bool(_NON_SECRET_SIG_RE.search(text))


def _names_timing_secret(text: str) -> bool:
    """A secret name must start an identifier or one of its ``_`` segments,
    and the identifier must not end in an id, count, length or kind segment:
    ``api_key_id`` and ``myhmac`` are not secrets, ``expected_hmac`` is."""
    for ident in _IDENT_RE.findall(text):
        if ident.lower().rsplit("_", 1)[-1] in _NON_SECRET_LAST_SEGMENTS:
            continue
        for match in _TIMING_SECRET_NAME_RE.finditer(ident):
            if match.start() == 0 or ident[match.start() - 1] == "_":
                return True
    return False


def _integer_parameter(node, source: bytes) -> bool:
    """An operand that is a parameter of the enclosing function declared with
    an integer type holds a number, not secret bytes or text."""
    if node is None or node.type != "identifier":
        return False
    func = node.parent
    while func is not None and func.type != "function_item":
        func = func.parent
    if func is None:
        return False
    name = node_text(node, source)
    if _rebinds(func.child_by_field_name("body"), name, source):
        return False
    return _parameter_type(func, name, source) in _INTEGER_TYPES


def _parameter_type(func, name: str, source: bytes) -> str:
    params = func.child_by_field_name("parameters")
    for param in params.named_children if params is not None else ():
        pattern = param.child_by_field_name("pattern")
        type_node = param.child_by_field_name("type")
        if pattern is not None and type_node is not None and node_text(pattern, source) == name:
            return node_text(type_node, source).strip()
    return ""


def _rebinds(body, name: str, source: bytes) -> bool:
    stack = [body] if body is not None else []
    while stack:
        curr = stack.pop()
        if curr.type in {"let_declaration", "closure_parameters", "match_arm", "for_expression", "if_let_expression", "let_condition"}:
            pattern = curr.child_by_field_name("pattern")
            scope = pattern if pattern is not None else curr
            if name in _IDENT_RE.findall(node_text(scope, source)):
                return True
        stack.extend(curr.named_children)
    return False


def _check_timing_compare(node, fctx: FileCtx, fn_ctx: FnCtx) -> dict | None:
    op = node.child_by_field_name("operator")
    if op is None or node_text(op, fctx.source) not in {"==", "!="}:
        return None
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if _is_non_timing_operand(left, fctx.source) or _is_non_timing_operand(right, fctx.source):
        return None
    if _integer_parameter(left, fctx.source) or _integer_parameter(right, fctx.source):
        return None
    if _names_timing_secret(node_text(left, fctx.source)) or _names_timing_secret(node_text(right, fctx.source)):
        return make_finding(
            "SKY-D253",
            "MEDIUM",
            "Non-constant-time equality comparison on secret/signature material; use subtle::ConstantTimeEq or ring::constant_time.",
            fctx.file_path,
            node,
        )
    return None


def _is_spawn_closure(node, source: bytes) -> bool:
    if node.type != "closure_expression":
        return False
    parent = node.parent
    if parent is None or parent.type != _FIELD_ARGS or parent.parent is None:
        return False
    call = parent.parent
    if call.type != _CALL_EXPR:
        return False
    fn = call.child_by_field_name("function")
    return fn is not None and node_text(fn, source).rsplit("::", 1)[-1] in _SPAWN_CALLS


def _collect_node_hits(node, fctx: FileCtx, fn_ctx: FnCtx, crates: tuple[bool, bool, bool]) -> list[dict]:
    if node.type == "binary_expression":
        hit = _check_timing_compare(node, fctx, fn_ctx)
        return [hit] if hit is not None else []
    if node.type != _CALL_EXPR:
        return []
    path = call_path(node, fctx.source, fn_ctx.imports)
    candidates = (
        _check_path_call(node, path, fctx, fn_ctx) if path else None,
        check_method_call(node, fctx, fn_ctx, crates[:2]),
        check_cors_chain(node, fctx, fn_ctx, has_cors=crates[2]),
    )
    return [hit for hit in candidates if hit is not None]


def _walk_body(body_node, fctx: FileCtx, initial_fn: FnCtx, crates: tuple[bool, bool, bool], findings: list[dict]) -> None:
    stack: list[tuple[object, FnCtx]] = [(body_node, initial_fn)]
    while stack:
        node, fn_ctx = stack.pop()
        if node.type in _MACROS or node.type in _COMMENTS or (node.start_point[0] + 1) in fctx.test_lines:
            continue
        findings.extend(_collect_node_hits(node, fctx, fn_ctx, crates))
        next_async = fn_ctx.in_async_or_spawn or node.type == "async_block" or _is_spawn_closure(node, fctx.source)
        next_fn = (
            fn_ctx
            if next_async == fn_ctx.in_async_or_spawn
            else FnCtx(fn_ctx.name, fn_ctx.imports, next_async, fn_ctx.handler_params)
        )
        stack.extend((child, next_fn) for child in reversed(node.named_children) if child.type != _FN_ITEM)


def _scan_function_item(node, imports: dict[str, str], fctx: FileCtx, findings: list[dict]) -> tuple[object, dict[str, str]] | None:
    body = node.child_by_field_name("body")
    if body is None:
        return None
    local_imports = {**imports, **_scope_imports(body, fctx.source, fctx.test_lines)}
    if (node.start_point[0] + 1) not in fctx.test_lines:
        ident = node.child_by_field_name("name")
        in_async = any(c.type == "function_modifiers" and "async" in node_text(c, fctx.source) for c in node.named_children)
        fn_ctx = FnCtx(
            name=node_text(ident, fctx.source) if ident is not None else "",
            imports=local_imports,
            in_async_or_spawn=in_async,
            handler_params=handler_param_names(node, fctx.source, local_imports),
        )
        crates = (
            has_crate_in_scope(local_imports, "tera", body, fctx.source),
            has_crate_in_scope(local_imports, "handlebars", body, fctx.source),
            has_crate_in_scope(local_imports, "tower_http", body, fctx.source) or has_crate_in_scope(local_imports, "actix_cors", body, fctx.source),
        )
        _walk_body(body, fctx, fn_ctx, crates, findings)
    return body, local_imports


def _next_security_frames(node, imports: dict[str, str], fctx: FileCtx, findings: list[dict]) -> list[tuple[object, dict[str, str]]]:
    if node.type == _FN_ITEM:
        res = _scan_function_item(node, imports, fctx, findings)
        return [res] if res is not None else []
    if node.type == "mod_item":
        body = node.child_by_field_name("body")
        return [(body, _scope_imports(body, fctx.source, fctx.test_lines))] if body is not None else []
    return [(child, imports) for child in reversed(node.named_children)]


def scan_security_patterns(root_node, file_path: str, source: bytes) -> list[dict]:
    if root_node is None or root_node.has_error or _skip_path(file_path):
        return []
    test_lines: set[int] = set()
    mark_test_lines(root_node, source, test_lines)
    fctx = FileCtx(str(file_path), source, frozenset(test_lines))
    root_imports = _scope_imports(root_node, source, fctx.test_lines)
    findings: list[dict] = scan_unsafe_soundness(root_node, fctx, root_imports)
    stack: list[tuple[object, dict[str, str]]] = [(root_node, root_imports)]
    while stack:
        node, imports = stack.pop()
        if node.type in _MACROS or node.type in _COMMENTS or (node.start_point[0] + 1) in fctx.test_lines:
            continue
        stack.extend(_next_security_frames(node, imports, fctx, findings))
    return findings
