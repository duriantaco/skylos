"""Rudra-class Rust `unsafe` soundness checks (SKY-D200).

Detects:
- `unsafe impl<T> Send / Sync for Type<T>` missing the matching bound
  when `T` is used in `Type<...>`.
- Panic-safety double-free: `ptr::read(...)` followed by a potentially panicking
  call before `mem::forget`, `ManuallyDrop`, or `ptr::write`.
- Uninitialized buffer exposure: `buf.set_len(...)` followed by `*.read(&mut buf)`
  or `*.read_exact(&mut buf)` inside `unsafe`.
"""

from __future__ import annotations

import re

from .security_unsafe_traits import (
    generic_type_bounds,
    thread_independent_markers,
    unsafe_thread_impl_finding,
)
from .security_web_patterns import (
    FileCtx,
    call_path,
    make_finding,
    method_name,
    node_text,
    resolve_path,
)
from .web_model import NON_TEXT_TYPES

_COMMENTS = frozenset({"line_comment", "block_comment"})
_PTR_READ_PATHS = frozenset({"std::ptr::read", "core::ptr::read", "ptr::read"})
_RELEASE_PATHS = frozenset(
    {
        "std::mem::forget",
        "core::mem::forget",
        "mem::forget",
        "std::ptr::write",
        "core::ptr::write",
        "ptr::write",
    }
)
_PANICKING_METHODS = frozenset({"clone", "unwrap", "expect"})
_PANICKING_MACROS = frozenset(
    {"panic", "todo", "unimplemented", "assert", "assert_eq", "assert_ne"}
)
_READ_METHODS = frozenset({"read", "read_exact"})
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_FIELD_ARGS = "arguments"
_TYPE_ARGS = "type_arguments"
_PATTERN = "pattern"
_IDENT_NODE = "identifier"
_LET_DECLARATION = "let_declaration"
_VEC_MACROS = frozenset({"std::vec", "alloc::vec", "vec"})
_VEC_MACRO_DEFINITION = re.compile(rb"\b(?:macro_rules\s*!|macro)\s+vec\b")
_CALL_EXPR = "call_expression"
_INTEGER_RE = re.compile(r"([0-9][0-9_]*)(?:usize)?\Z")


def _copy_type(node, source: bytes, copy_types: frozenset[str]) -> bool:
    if node is None:
        return False
    if node.type in {"pointer_type", "unit_type"}:
        return True
    if node.type == "reference_type":
        return not any(
            child.type == "mutable_specifier" for child in node.named_children
        )
    return node_text(node, source) in copy_types


def _sole_argument(node, field):
    arguments = node.child_by_field_name(field) if node is not None else None
    names = [
        arg
        for arg in (arguments.named_children if arguments is not None else ())
        if arg.type not in _COMMENTS
    ]
    return names[0] if len(names) == 1 else None


def _read_copies_value(call, stmt, source, copy_types, copy_pointees) -> bool:
    if call == stmt.child_by_field_name("value") and _copy_type(
        stmt.child_by_field_name("type"), source, copy_types
    ):
        return True
    function = call.child_by_field_name("function")
    if _copy_type(_sole_argument(function, _TYPE_ARGS), source, copy_types):
        return True
    argument = _sole_argument(call, _FIELD_ARGS)
    return (
        argument is not None
        and argument.type == _IDENT_NODE
        and node_text(argument, source) in copy_pointees
    )


def _stmt_binds_ptr_read(
    stmt, source, imports, copy_types, copy_pointees
) -> str | None:
    if stmt.type != _LET_DECLARATION:
        return None
    pat = stmt.child_by_field_name(_PATTERN)
    val = stmt.child_by_field_name("value")
    if pat is None or pat.type != _IDENT_NODE or val is None:
        return None
    if "ManuallyDrop" in node_text(val, source):
        return None
    stack = [val]
    while stack:
        curr = stack.pop()
        if (
            curr.type == _CALL_EXPR
            and call_path(curr, source, imports) in _PTR_READ_PATHS
            and not _read_copies_value(curr, stmt, source, copy_types, copy_pointees)
        ):
            return node_text(pat, source)
        stack.extend(curr.named_children)
    return None


def _stmt_releases_var(
    stmt, var_name: str, source: bytes, imports: dict[str, str]
) -> bool:
    stack = [stmt]
    while stack:
        curr = stack.pop()
        if curr.type == _CALL_EXPR:
            path = call_path(curr, source, imports)
            args = curr.child_by_field_name(_FIELD_ARGS)
            if path in _RELEASE_PATHS and (
                args is None
                or var_name in node_text(args, source)
                or "ptr::write" in path
            ):
                return True
        stack.extend(curr.named_children)
    return False


def _stmt_may_panic(stmt, source: bytes) -> bool:
    stack = [stmt]
    while stack:
        curr = stack.pop()
        if curr.type == _CALL_EXPR and method_name(curr, source) in _PANICKING_METHODS:
            return True
        if curr.type == "macro_invocation":
            macro = curr.child_by_field_name("macro")
            if (
                macro is not None
                and node_text(macro, source).rsplit("::", 1)[-1] in _PANICKING_MACROS
            ):
                return True
        stack.extend(curr.named_children)
    return False


def _previous_statement(node):
    previous = node.prev_named_sibling
    while previous is not None and previous.type in _COMMENTS:
        previous = previous.prev_named_sibling
    return previous


def _before_resize(stmt):
    previous = _previous_statement(stmt)
    if previous is not None:
        return previous
    block = stmt.parent
    if block is None or block.parent is None or block.parent.type != "unsafe_block":
        return None
    unsafe = block.parent
    outer = unsafe.parent
    if outer is not None and outer.type == "expression_statement":
        return _previous_statement(outer)
    return _previous_statement(unsafe)


def _literal_length(node, source):
    if node is None or node.type != "integer_literal":
        return None
    match = _INTEGER_RE.fullmatch(node_text(node, source))
    digits = match[1].replace("_", "") if match is not None else ""
    return int(digits) if 0 < len(digits) <= 20 else None


def _initialized_vec_length(initializer, source, imports):
    if initializer is None or initializer.type != "macro_invocation":
        return None
    macro = initializer.child_by_field_name("macro")
    if (
        macro is None
        or resolve_path(node_text(macro, source), imports) not in _VEC_MACROS
    ):
        return None
    tokens = initializer.named_children[-1]
    if (
        tokens.type == "token_tree"
        and len(tokens.named_children) == 2
        and any(child.type == ";" for child in tokens.children)
    ):
        return _literal_length(tokens.named_children[-1], source)
    return None


def _before_direct_resize(stmt, call, obj, source):
    if call != stmt and (stmt.type != "expression_statement" or call.parent != stmt):
        return None
    initialization = _before_resize(stmt)
    if initialization is None or initialization.type != _LET_DECLARATION:
        return None
    name = initialization.child_by_field_name(_PATTERN)
    if (
        name is not None
        and name.type == _IDENT_NODE
        and node_text(name, source) == node_text(obj, source)
    ):
        return initialization.child_by_field_name("value")
    return None


def _is_vector_shrink(stmt, call, obj, source, imports):
    new_length = _literal_length(_sole_argument(call, _FIELD_ARGS), source)
    if new_length is None or new_length == 0:
        return new_length == 0
    initializer = _before_direct_resize(stmt, call, obj, source)
    length = _initialized_vec_length(initializer, source, imports)
    return length is not None and new_length <= length


def _set_len_receiver(stmt, source: bytes, imports: dict[str, str]) -> str | None:
    stack = [stmt]
    while stack:
        curr = stack.pop()
        if curr.type == _CALL_EXPR and method_name(curr, source) == "set_len":
            fn = curr.child_by_field_name("function")
            obj = fn.child_by_field_name("value") if fn is not None else None
            if (
                obj is not None
                and obj.type == _IDENT_NODE
                and not _is_vector_shrink(stmt, curr, obj, source, imports)
            ):
                return node_text(obj, source)
        stack.extend(curr.named_children)
    return None


def _stmt_read_targets(stmt, source: bytes) -> set[str]:
    targets: set[str] = set()
    stack = [stmt]
    while stack:
        curr = stack.pop()
        if curr.type == _CALL_EXPR and method_name(curr, source) in _READ_METHODS:
            args = curr.child_by_field_name(_FIELD_ARGS)
            if args is not None:
                targets.update(
                    re.findall(
                        r"&mut\s+([A-Za-z_][A-Za-z0-9_]*)\b", node_text(args, source)
                    )
                )
        stack.extend(curr.named_children)
    return targets


def _check_panic_double_free(
    stmt, fctx: FileCtx, imports: dict[str, str], live_reads: dict[str, object]
) -> list[dict]:
    for var in [
        v for v in live_reads if _stmt_releases_var(stmt, v, fctx.source, imports)
    ]:
        live_reads.pop(var, None)
    if not live_reads or not _stmt_may_panic(stmt, fctx.source):
        return []
    hits = [
        make_finding(
            "SKY-D200",
            "HIGH",
            f"Panic-safety double-free risk: `ptr::read` binding '{var}' is followed by a potentially panicking operation without `ManuallyDrop`/`mem::forget`.",
            fctx.file_path,
            origin,
        )
        for var, origin in live_reads.items()
    ]
    live_reads.clear()
    return hits


def _check_uninit_buf_reads(
    stmt, fctx: FileCtx, uninit_bufs: dict[str, object]
) -> list[dict]:
    if not uninit_bufs:
        return []
    hits: list[dict] = []
    for buf in _stmt_read_targets(stmt, fctx.source):
        origin = uninit_bufs.pop(buf, None)
        if origin is not None:
            hits.append(
                make_finding(
                    "SKY-D200",
                    "HIGH",
                    f"Uninitialized buffer '{buf}' resized with `set_len()` is passed to `Read::read()`, causing UB on uninitialized memory.",
                    fctx.file_path,
                    origin,
                )
            )
    return hits


def _check_unsafe_block_stmts(
    block_node, fctx: FileCtx, imports: dict[str, str], copy_types, copy_pointees
) -> list[dict]:
    findings: list[dict] = []
    live_reads: dict[str, object] = {}
    uninit_bufs: dict[str, object] = {}
    for stmt in block_node.named_children:
        if stmt.type in _COMMENTS:
            continue
        findings.extend(_check_panic_double_free(stmt, fctx, imports, live_reads))
        findings.extend(_check_uninit_buf_reads(stmt, fctx, uninit_bufs))
        bound = _stmt_binds_ptr_read(
            stmt, fctx.source, imports, copy_types, copy_pointees
        )
        if bound is not None:
            live_reads[bound] = stmt
        buf_name = _set_len_receiver(stmt, fctx.source, imports)
        if buf_name is not None:
            uninit_bufs[buf_name] = stmt
    return findings


def _fn_is_unsafe(fn_node, source: bytes) -> bool:
    return any(
        c.type == "function_modifiers" and "unsafe" in node_text(c, source)
        for c in fn_node.named_children
    )


def _shadowed_pointees(body, source: bytes) -> set[str]:
    shadowed = set()
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type == "function_item":
            continue
        if node.type in {
            _LET_DECLARATION,
            "let_condition",
            "for_expression",
            "match_arm",
        }:
            pattern = node.child_by_field_name(_PATTERN)
            if pattern is not None:
                shadowed.update(_IDENT_RE.findall(node_text(pattern, source)))
        elif node.type == "closure_parameters":
            shadowed.update(_IDENT_RE.findall(node_text(node, source)))
        stack.extend(node.named_children)
    return shadowed


def _copy_parameter_pointees(fn_node, source, copy_types, body) -> set[str]:
    params = fn_node.child_by_field_name("parameters")
    names = set()
    for param in params.named_children if params is not None else ():
        pattern = param.child_by_field_name(_PATTERN)
        kind = param.child_by_field_name("type")
        if (
            pattern is not None
            and pattern.type == _IDENT_NODE
            and kind is not None
            and kind.type in {"pointer_type", "reference_type"}
            and _copy_type(kind.child_by_field_name("type"), source, copy_types)
        ):
            names.add(node_text(pattern, source))
    return names - _shadowed_pointees(body, source) if names else names


def _handle_fn_item(node, fctx: FileCtx, imports: dict[str, str]):
    body = node.child_by_field_name("body")
    if body is None:
        return [], []
    bounds = generic_type_bounds(node, fctx.source, imports)
    copy_types = NON_TEXT_TYPES | frozenset(
        name for name, traits in bounds.items() if "Copy" in traits
    )
    copy_pointees = _copy_parameter_pointees(node, fctx.source, copy_types, body)
    hits = (
        _check_unsafe_block_stmts(body, fctx, imports, copy_types, copy_pointees)
        if _fn_is_unsafe(node, fctx.source)
        else []
    )
    return hits, [(body, (copy_types, copy_pointees))]


def _handle_unsafe_node(
    node,
    copy_facts,
    fctx: FileCtx,
    imports: dict[str, str],
    phantom_map,
):
    if node.type == "function_item":
        return _handle_fn_item(node, fctx, imports)
    if node.type == "unsafe_block":
        blk = next((c for c in node.named_children if c.type == "block"), None)
        if blk is None:
            return [], []
        return _check_unsafe_block_stmts(blk, fctx, imports, *copy_facts), [
            (blk, copy_facts)
        ]
    hits: list[dict] = []
    if node.type == "impl_item":
        hit = unsafe_thread_impl_finding(node, fctx, phantom_map, imports)
        if hit is not None:
            hits.append(hit)
    return hits, [(c, copy_facts) for c in reversed(node.named_children)]


def scan_unsafe_soundness(
    root_node, fctx: FileCtx, imports: dict[str, str]
) -> list[dict]:
    """Scan a Rust AST for Rudra-class `unsafe` soundness bugs."""
    if _VEC_MACRO_DEFINITION.search(fctx.source):
        imports = {**imports, "vec": ""}
    phantom_map = thread_independent_markers(root_node, fctx.source, imports)
    findings: list[dict] = []
    stack = [(root_node, (NON_TEXT_TYPES, set()))]
    while stack:
        node, copy_facts = stack.pop()
        if node.type in _COMMENTS or (node.start_point[0] + 1) in fctx.test_lines:
            continue
        hits, next_nodes = _handle_unsafe_node(
            node, copy_facts, fctx, imports, phantom_map
        )
        findings.extend(hits)
        stack.extend(next_nodes)
    return findings
