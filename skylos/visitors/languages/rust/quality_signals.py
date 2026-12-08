"""Conservative Rust code-quality signals (L007, L026, Q401, P402)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ._security_bindings import use_bindings
from .core import _is_test_path
from .quality_async import check_locks_across_await, is_async_callable
from .test_regions import _walk as mark_test_lines
from .test_regions import declared_test_module

_COMMENTS = frozenset({"line_comment", "block_comment"})
_MACROS = frozenset({"macro_definition", "token_tree"})
_LOOP_NODES = frozenset({"for_expression", "while_expression", "loop_expression"})

_FN_ITEM = "function_item"
_CLOSURE = "closure_expression"
_ASYNC_BLOCK = "async_block"
_BLOCK = "block"
_CALL_EXPR = "call_expression"
_MACRO_INV = "macro_invocation"
_MATCH_ARM = "match_arm"
_FIELD_FN = "function"
_FIELD_PAT = "pattern"

_STD_FS_BLOCKING = frozenset(
    {
        "std::fs::read",
        "std::fs::read_to_string",
        "std::fs::write",
        "std::fs::copy",
        "std::fs::rename",
        "std::fs::remove_file",
        "std::fs::remove_dir",
        "std::fs::remove_dir_all",
        "std::fs::read_dir",
        "std::fs::metadata",
        "std::fs::symlink_metadata",
        "std::fs::create_dir",
        "std::fs::create_dir_all",
        "std::fs::canonicalize",
        "std::fs::File::open",
        "std::fs::File::create",
        "std::fs::File::create_new",
        "std::fs::OpenOptions::open",
        "std::thread::sleep",
    }
)
_REGEX_CTORS = frozenset(
    {
        "regex::Regex::new",
        "regex::RegexBuilder::new",
        "regex::RegexSet::new",
        "regex::bytes::Regex::new",
        "fancy_regex::Regex::new",
    }
)
_BLOCKING_WRAPPERS = frozenset({"spawn_blocking", "block_in_place", "unblock"})
_CATCHALL_ERR_RE = re.compile(
    r"^(?:(?:std|core)::result::)?(?:Result::)?Err\(\s*(?:_|_e|_err|_error|\.\.)\s*\)$"
)
_ERR_PATTERN_RE = re.compile(r"(?:(?:std|core)::result::)?(?:Result::)?Err\s*\(")


@dataclass(frozen=True)
class _FileCtx:
    file_path: str
    source: bytes
    test_lines: frozenset[int]
    has_lock_types: bool


@dataclass(frozen=True)
class _BodyState:
    fn_name: str
    imports: dict[str, str]
    in_async: bool
    in_loop: bool
    in_trait_impl: bool
    has_cfg_attr: bool


def _text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _skip_path(file_path: str) -> bool:
    lower = str(file_path).lower().replace("\\", "/")
    return (
        _is_test_path(file_path)
        or "/examples/" in lower
        or declared_test_module(file_path)
    )


def _finding(
    rule_id: str,
    severity: str,
    node,
    message: str,
    *,
    state: _BodyState,
    fctx: _FileCtx,
) -> dict:
    return {
        "rule_id": rule_id,
        "kind": "quality",
        "severity": severity,
        "type": _FIELD_FN,
        "name": state.fn_name,
        "simple_name": state.fn_name.rsplit(".", 1)[-1] if state.fn_name else "",
        "message": message,
        "file": str(fctx.file_path),
        "basename": Path(fctx.file_path).name,
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
    }


def _resolve_path(path_text: str, imports: dict[str, str]) -> str:
    cleaned = path_text.strip().removeprefix("::")
    parts = cleaned.split("::")
    if parts and parts[0] in imports:
        base = imports[parts[0]].removeprefix("::")
        return "::".join([base, *parts[1:]]) if len(parts) > 1 else base
    return cleaned


def _call_target_path(call_node, source: bytes, imports: dict[str, str]) -> str:
    fn = call_node.child_by_field_name(_FIELD_FN)
    if fn is not None and fn.type == "generic_function":
        fn = fn.child_by_field_name(_FIELD_FN)
    if fn is None or fn.type not in {"identifier", "scoped_identifier"}:
        return ""
    return _resolve_path(_text(fn, source), imports)


def _scope_imports(
    scope_node, source: bytes, test_lines: frozenset[int]
) -> dict[str, str]:
    imports: dict[str, str] = {}
    for child in scope_node.named_children:
        if child.type != "use_declaration" or (child.start_point[0] + 1) in test_lines:
            continue
        for local, full in use_bindings(child, lambda n: _text(n, source)):
            if local and local not in {"*", "_"}:
                imports[local] = full
    return imports


def _has_cfg_attribute(node, source: bytes) -> bool:
    prev = node.prev_named_sibling
    while prev is not None and prev.type in {"attribute_item", *_COMMENTS}:
        if prev.type == "attribute_item" and _text(prev, source).lstrip().startswith(
            "#[cfg("
        ):
            return True
        prev = prev.prev_named_sibling
    return False


def _is_empty_uncommented_body(body_node, source: bytes) -> bool:
    if body_node is None:
        return False
    if body_node.type == "unit_expression":
        return True
    if body_node.type != _BLOCK or body_node.named_children:
        return False
    raw = _text(body_node, source)
    return "//" not in raw and "/*" not in raw


def _has_surrounding_comment(node, source: bytes) -> bool:
    prev = node.prev_sibling
    if prev is not None and prev.type in _COMMENTS:
        return True
    line_start = source.rfind(b"\n", 0, node.end_byte)
    line_end = source.find(b"\n", node.end_byte)
    segment = source[
        (line_start + 1) if line_start >= 0 else 0 : (
            line_end if line_end >= 0 else len(source)
        )
    ]
    return b"//" in segment or b"/*" in segment


def _has_prior_err_arm(arm_node, source: bytes) -> bool:
    prev = arm_node.prev_named_sibling
    while prev is not None:
        if prev.type == _MATCH_ARM:
            pat = prev.child_by_field_name(_FIELD_PAT)
            if pat is not None and _ERR_PATTERN_RE.search(_text(pat, source)):
                return True
        prev = prev.prev_named_sibling
    return False


def _check_empty_err(
    node, pattern, body, message: str, *, state: _BodyState, fctx: _FileCtx
) -> dict | None:
    if pattern is None or not _CATCHALL_ERR_RE.match(
        _text(pattern, fctx.source).strip()
    ):
        return None
    if not _is_empty_uncommented_body(body, fctx.source) or _has_surrounding_comment(
        node, fctx.source
    ):
        return None
    return _finding("SKY-L007", "MEDIUM", node, message, state=state, fctx=fctx)


def _check_unfinished_macro(
    macro_node, state: _BodyState, fctx: _FileCtx
) -> dict | None:
    macro = macro_node.child_by_field_name("macro")
    name = _text(macro, fctx.source).rsplit("::", 1)[-1] if macro is not None else ""
    if name == "todo":
        return _finding(
            "SKY-L026",
            "LOW",
            macro_node,
            "Unfinished 'todo!()' placeholder left in non-test Rust code.",
            state=state,
            fctx=fctx,
        )
    if name != "unimplemented" or state.in_trait_impl or state.has_cfg_attr:
        return None
    tree = next((c for c in macro_node.named_children if c.type == "token_tree"), None)
    if tree is not None and len(_text(tree, fctx.source).strip("()[]{} ")) > 0:
        return None
    return _finding(
        "SKY-L026",
        "LOW",
        macro_node,
        "Unfinished 'unimplemented!()' placeholder left in non-test Rust code.",
        state=state,
        fctx=fctx,
    )


def _inside_return_expr(node) -> bool:
    curr = node.parent
    while curr is not None and curr.type not in {_BLOCK, _FN_ITEM}:
        if curr.type == "return_expression":
            return True
        curr = curr.parent
    return False


def _check_call_signal(node, state: _BodyState, fctx: _FileCtx) -> list[dict]:
    target = _call_target_path(node, fctx.source, state.imports)
    if not target:
        return []
    out: list[dict] = []
    if state.in_async and target in _STD_FS_BLOCKING:
        out.append(
            _finding(
                "SKY-Q401",
                "HIGH",
                node,
                f"Blocking call '{target}' inside async context; use async I/O or spawn_blocking.",
                state=state,
                fctx=fctx,
            )
        )
    if state.in_loop and target in _REGEX_CTORS and not _inside_return_expr(node):
        args = node.child_by_field_name("arguments")
        if (
            args is not None
            and args.named_children
            and args.named_children[0].type in {"string_literal", "raw_string_literal"}
        ):
            out.append(
                _finding(
                    "SKY-P402",
                    "MEDIUM",
                    node,
                    f"'{target}' compiles a constant regex inside a loop; compile once with OnceLock/LazyLock outside the loop.",
                    state=state,
                    fctx=fctx,
                )
            )
    return out


def _check_match_or_if_err(node, state: _BodyState, fctx: _FileCtx) -> dict | None:
    if node.type == _MATCH_ARM:
        if node.child_by_field_name("condition") is not None or _has_prior_err_arm(
            node, fctx.source
        ):
            return None
        return _check_empty_err(
            node,
            node.child_by_field_name(_FIELD_PAT),
            node.child_by_field_name("value"),
            "Empty Err(_) branch silently discards errors without logging or comment.",
            state=state,
            fctx=fctx,
        )
    cond = node.child_by_field_name("condition")
    if cond is None or cond.type != "let_condition":
        return None
    return _check_empty_err(
        node,
        cond.child_by_field_name(_FIELD_PAT),
        node.child_by_field_name("consequence"),
        "Empty 'if let Err(...)' block silently discards errors.",
        state=state,
        fctx=fctx,
    )


def _dispatch_node_signal(node, state: _BodyState, fctx: _FileCtx) -> list[dict]:
    kind = node.type
    if kind == _MACRO_INV:
        hit = _check_unfinished_macro(node, state, fctx)
        return [hit] if hit is not None else []
    if kind in {_MATCH_ARM, "if_expression"}:
        hit = _check_match_or_if_err(node, state, fctx)
        return [hit] if hit is not None else []
    if kind == _CALL_EXPR:
        return _check_call_signal(node, state, fctx)
    return []


def _is_blocking_wrapper_call(node, source: bytes) -> bool:
    if node.type != _CALL_EXPR:
        return False
    fn = node.child_by_field_name(_FIELD_FN)
    return (
        fn is not None
        and _text(fn, source).rsplit("::", 1)[-1].rsplit(".", 1)[-1]
        in _BLOCKING_WRAPPERS
    )


def _next_body_state(node, state: _BodyState) -> _BodyState:
    in_async = (
        is_async_callable(node)
        if node.type == _CLOSURE
        else (state.in_async or node.type == _ASYNC_BLOCK)
    )
    in_loop = (
        False if node.type == _CLOSURE else (state.in_loop or node.type in _LOOP_NODES)
    )
    if in_async == state.in_async and in_loop == state.in_loop:
        return state
    return _BodyState(
        state.fn_name,
        state.imports,
        in_async,
        in_loop,
        state.in_trait_impl,
        state.has_cfg_attr,
    )


def _scan_body(
    body_node, initial_state: _BodyState, fctx: _FileCtx, findings: list[dict]
) -> None:
    stack: list[tuple[object, _BodyState]] = [(body_node, initial_state)]
    while stack:
        node, state = stack.pop()
        if (
            node.type in _MACROS
            or node.type in _COMMENTS
            or (node.start_point[0] + 1) in fctx.test_lines
        ):
            continue
        if _is_blocking_wrapper_call(node, fctx.source):
            continue
        findings.extend(_dispatch_node_signal(node, state, fctx))
        if node.type == _MACRO_INV:
            continue
        next_state = _next_body_state(node, state)
        stack.extend(
            (child, next_state)
            for child in reversed(node.named_children)
            if child.type != _FN_ITEM
        )


def _enter_function(
    node,
    scope: tuple[str, dict[str, str], bool],
    fctx: _FileCtx,
    findings: list[dict],
) -> list[tuple]:
    prefix, imports, in_trait = scope
    source = fctx.source
    ident = node.child_by_field_name("name")
    fn_name = ".".join(filter(None, [prefix, _text(ident, source) if ident else ""]))
    body = node.child_by_field_name("body")
    if body is None:
        return []
    local_imports = {**imports, **_scope_imports(body, source, fctx.test_lines)}
    state = _BodyState(
        fn_name,
        local_imports,
        is_async_callable(node),
        False,
        in_trait,
        _has_cfg_attribute(node, source),
    )
    _scan_body(body, state, fctx, findings)
    if fctx.has_lock_types:
        findings.extend(
            check_locks_across_await(
                node,
                source,
                local_imports,
                fctx.test_lines,
                lambda guard, name: _finding(
                    "SKY-Q401",
                    "HIGH",
                    guard,
                    f"Synchronous lock guard '{name}' is held across an '.await' point, which can deadlock the async runtime.",
                    state=state,
                    fctx=fctx,
                ),
            )
        )
    return [(body, fn_name or prefix, local_imports, False)]


def _next_scope_frames(
    node,
    scope: tuple[str, dict[str, str], bool],
    fctx: _FileCtx,
    findings: list[dict],
) -> list[tuple]:
    prefix, imports, in_trait = scope
    source = fctx.source
    if node.type == _FN_ITEM:
        return _enter_function(node, scope, fctx, findings)
    if node.type == "impl_item":
        ident = node.child_by_field_name("type")
        next_prefix = ".".join(
            filter(None, [prefix, _text(ident, source) if ident else ""])
        )
        is_trait = node.child_by_field_name("trait") is not None
        return [
            (c, next_prefix, imports, is_trait) for c in reversed(node.named_children)
        ]
    if node.type == "mod_item":
        ident = node.child_by_field_name("name")
        next_prefix = ".".join(
            filter(None, [prefix, _text(ident, source) if ident else ""])
        )
        body = node.child_by_field_name("body")
        mod_imports = (
            _scope_imports(body, source, fctx.test_lines) if body is not None else {}
        )
        return [(body, next_prefix, mod_imports, False)] if body is not None else []
    return [(c, prefix, imports, in_trait) for c in reversed(node.named_children)]


def scan_rust_quality_signals(root_node, file_path: str, source: bytes) -> list[dict]:
    if root_node is None or root_node.has_error or _skip_path(file_path):
        return []
    test_lines: set[int] = set()
    mark_test_lines(root_node, source, test_lines)
    has_lock_types = b"async" in source and (b"Mutex" in source or b"RwLock" in source)
    fctx = _FileCtx(str(file_path), source, frozenset(test_lines), has_lock_types)
    findings: list[dict] = []
    stack: list[tuple[object, str, dict[str, str], bool]] = [
        (root_node, "", _scope_imports(root_node, source, fctx.test_lines), False)
    ]
    while stack:
        node, prefix, imports, in_trait = stack.pop()
        if (
            node.type in _MACROS
            or node.type in _COMMENTS
            or (node.start_point[0] + 1) in fctx.test_lines
        ):
            continue
        stack.extend(
            _next_scope_frames(node, (prefix, imports, in_trait), fctx, findings)
        )
    return findings
