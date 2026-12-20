"""Resolution-base path extraction and specifier rebasing for ``createRequire``."""

from __future__ import annotations

from collections import defaultdict, deque
import posixpath
import re

from skylos.core.js_ast import call_arguments

from .require_provenance_ast import (
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)
from .url_scope_timing import file_base_dir

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_URL_PASSTHROUGH_FNS = frozenset({"pathToFileURL", "fileURLToPath", "String"})
_PATH_JOIN_FNS = frozenset({"join", "resolve"})
_MAX_BASE_DEPTH = 16


def rebase_relative_specifier(spec: str, base_rel_dir: str | None) -> str:
    """Rebase a relative module specifier from ``base_rel_dir`` to the file's directory."""
    if not base_rel_dir or base_rel_dir == ".":
        return spec
    if not (spec in {".", ".."} or spec.startswith(("./", "../"))):
        return spec
    joined = posixpath.normpath(posixpath.join(base_rel_dir, spec))
    if joined == ".":
        return "."
    if joined == ".." or joined.startswith("../"):
        return joined
    return f"./{joined}"


def _clean_url_path(raw: str) -> str:
    return raw.split("?", 1)[0].split("#", 1)[0]


def _abs_path_to_rel_dir(core, abs_path: str) -> str | None:
    cleaned = _clean_url_path(abs_path)
    if not cleaned.startswith("/"):
        return None
    target_dir = posixpath.dirname(cleaned)
    base_dir = file_base_dir(str(core.file_path))
    try:
        return posixpath.relpath(target_dir, base_dir)
    except ValueError:
        return None


def _file_url_or_abs_to_rel_dir(core, raw: str) -> str | None:
    cleaned = _clean_url_path(raw)
    if cleaned.startswith("file://"):
        return _abs_path_to_rel_dir(core, cleaned[len("file://") :])
    if cleaned.startswith("/"):
        return _abs_path_to_rel_dir(core, cleaned)
    return None


def _is_dirname_expr(core, node) -> bool:
    expr = unwrap_expr(node)
    if expr is None:
        return False
    if expr.type == "identifier":
        return core._get_text(expr) == "__dirname"
    if expr.type == "member_expression":
        obj = expr.child_by_field_name("object")
        prop = expr.child_by_field_name("property")
        return (
            obj is not None
            and prop is not None
            and obj.type == "meta_property"
            and core._get_text(obj) == "import.meta"
            and core._get_text(prop) == "dirname"
        )
    return False


def _is_current_file_meta(core, expr) -> bool:
    obj = expr.child_by_field_name("object")
    prop = expr.child_by_field_name("property")
    return (
        obj is not None
        and prop is not None
        and obj.type == "meta_property"
        and core._get_text(obj) == "import.meta"
        and core._get_text(prop) in {"url", "filename"}
    )


def _dir_from_relative_target(parent_dir: str, rel_target: str) -> str:
    target = rel_target
    if target in {".", ".."} or target.endswith(("/.", "/..")):
        target += "/"
    joined = posixpath.join(parent_dir, target)
    return posixpath.normpath(posixpath.dirname(joined))


def _extract_new_url_base(
    core, expr, collector: RequireScopeCollector, seen: frozenset[BindingKey], depth: int
) -> str | None:
    if not core._is_url_constructor(expr.child_by_field_name("constructor")):
        return None
    args = call_arguments(expr.child_by_field_name("arguments"))
    if len(args) == 1:
        return _extract_base(core, args[0], collector, seen, depth + 1)
    if len(args) != 2:
        return None
    raw = core._static_string_literal(unwrap_expr(args[0]))
    if not raw:
        return None
    cleaned = _clean_url_path(raw)
    if not cleaned:
        return None
    if cleaned.startswith("file://") or cleaned.startswith("/"):
        return _file_url_or_abs_to_rel_dir(core, cleaned)
    if _URL_SCHEME_RE.match(cleaned):
        return None
    parent_dir = _extract_base(core, args[1], collector, seen, depth + 1)
    if parent_dir is None:
        return None
    return _dir_from_relative_target(parent_dir, cleaned)


def _extract_path_join_base(core, args: list) -> str | None:
    if len(args) < 2 or not _is_dirname_expr(core, args[0]):
        return None
    parts: list[str] = []
    for arg in args[1:]:
        piece = core._static_string_literal(unwrap_expr(arg))
        if piece is None:
            return None
        parts.append(piece.replace("\\", "/"))
    if not parts:
        return None
    trailing = parts[-1].endswith("/")
    joined = posixpath.join(".", *(p.lstrip("/") for p in parts if p))
    if trailing and not joined.endswith("/"):
        joined += "/"
    return posixpath.normpath(posixpath.dirname(joined))


def _extract_call_base(
    core, expr, collector: RequireScopeCollector, seen: frozenset[BindingKey], depth: int
) -> str | None:
    fn = unwrap_expr(expr.child_by_field_name("function"))
    args = call_arguments(expr.child_by_field_name("arguments"))
    if fn is None:
        return None
    if core._is_zero_arg_to_string(fn, args):
        return _extract_base(core, fn.child_by_field_name("object"), collector, seen, depth + 1)
    fn_name = core._get_text(fn) if fn.type == "identifier" else static_prop(core, fn)
    if len(args) == 1 and fn_name in _URL_PASSTHROUGH_FNS:
        return _extract_base(core, args[0], collector, seen, depth + 1)
    if fn_name in _PATH_JOIN_FNS:
        return _extract_path_join_base(core, args)
    return None


def _extract_binary_base(core, expr) -> str | None:
    op = expr.child_by_field_name("operator")
    if op is None or core._get_text(op) != "+":
        return None
    left = expr.child_by_field_name("left")
    right = core._static_string_literal(unwrap_expr(expr.child_by_field_name("right")))
    if right is None or not _is_dirname_expr(core, left):
        return None
    cleaned = right.replace("\\", "/")
    if not cleaned.startswith("/"):
        return None
    rel = cleaned.lstrip("/")
    if not rel:
        return "."
    return _dir_from_relative_target(".", rel)


def _extract_template_base(core, expr) -> str | None:
    subs = [c for c in expr.named_children if c.type == "template_substitution"]
    if len(subs) != 1:
        return None
    sub = subs[0]
    prefix = core.source[expr.start_byte + 1 : sub.start_byte].decode("utf-8", "replace")
    if prefix:
        return None
    inner = next(iter(sub.named_children), None)
    if not _is_dirname_expr(core, inner):
        return None
    tail = core.source[sub.end_byte : expr.end_byte - 1].decode("utf-8", "replace").replace("\\", "/")
    if not tail.startswith("/"):
        return None
    rel = tail.lstrip("/")
    return "." if not rel else _dir_from_relative_target(".", rel)


def _extract_ident_base(
    core, expr, collector: RequireScopeCollector, seen: frozenset[BindingKey], depth: int
) -> str | None:
    name = core._get_text(expr)
    if name == "__filename":
        return "."
    if name == "__dirname":
        return ".."
    key = resolve_scope_name(collector.node_scopes.get(expr.id), name)
    if key is None or key in seen:
        return None
    info = collector.bindings.get(key)
    if info is None or info.reassigned or info.kind != "var" or info.init_expr is None:
        return None
    return _extract_base(core, info.init_expr, collector, seen | {key}, depth + 1)


def _extract_member_base(
    core, expr, collector: RequireScopeCollector, seen: frozenset[BindingKey], depth: int
) -> str | None:
    if _is_current_file_meta(core, expr):
        return "."
    if _is_dirname_expr(core, expr):
        return ".."
    if static_prop(core, expr) in {"href", "pathname"}:
        return _extract_base(core, expr.child_by_field_name("object"), collector, seen, depth + 1)
    return None


def _extract_base(
    core, node, collector: RequireScopeCollector, seen: frozenset[BindingKey], depth: int
) -> str | None:
    if depth > _MAX_BASE_DEPTH:
        return None
    expr = unwrap_expr(node)
    if expr is None:
        return None
    if (lit := core._static_string_literal(expr)) is not None:
        return _file_url_or_abs_to_rel_dir(core, lit)
    etype = expr.type
    if etype == "identifier":
        return _extract_ident_base(core, expr, collector, seen, depth)
    if etype in {"member_expression", "subscript_expression"}:
        return _extract_member_base(core, expr, collector, seen, depth)
    if etype == "new_expression":
        return _extract_new_url_base(core, expr, collector, seen, depth)
    if etype == "call_expression":
        return _extract_call_base(core, expr, collector, seen, depth)
    if etype == "binary_expression":
        return _extract_binary_base(core, expr)
    if etype == "template_string":
        return _extract_template_base(core, expr)
    return None


def extract_create_require_base_dir(
    core, base_arg, collector: RequireScopeCollector
) -> str | None:
    """Return resolution directory relative to ``core.file_path``'s directory, or ``None``."""
    return _extract_base(core, base_arg, collector, frozenset(), 0)


def _unwrap_url_base_step(core, expr):
    if expr.type in {"member_expression", "subscript_expression"}:
        if static_prop(core, expr) in {"href", "pathname"}:
            return unwrap_expr(expr.child_by_field_name("object"))
        return None
    if expr.type != "call_expression":
        return None
    fn = unwrap_expr(expr.child_by_field_name("function"))
    args = call_arguments(expr.child_by_field_name("arguments"))
    if core._is_zero_arg_to_string(fn, args):
        return unwrap_expr(fn.child_by_field_name("object"))
    fn_name = (
        core._get_text(fn)
        if fn is not None and fn.type == "identifier"
        else (static_prop(core, fn) if fn is not None else None)
    )
    if len(args) == 1 and fn_name in _URL_PASSTHROUGH_FNS:
        return unwrap_expr(args[0])
    return None


def direct_base_url_node_id(core, base_arg) -> int | None:
    """Return the ``new URL(...)`` node ID if ``base_arg`` directly wraps one."""
    expr = unwrap_expr(base_arg)
    for _ in range(4):
        if expr is None:
            return None
        if expr.type == "new_expression" and core._is_url_constructor(
            expr.child_by_field_name("constructor")
        ):
            return expr.id
        expr = _unwrap_url_base_step(core, expr)
    return None


def _bfs_reachable(
    seeds: set[BindingKey], adj: dict[BindingKey, list[BindingKey]]
) -> set[BindingKey]:
    seen = set(seeds)
    queue = deque(seeds)
    while queue:
        curr = queue.popleft()
        for nxt in adj.get(curr, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def _alias_target_key(
    core, collector: RequireScopeCollector, key: BindingKey, info: BindingInfo
) -> BindingKey | None:
    if info.reassigned or info.kind != "var" or info.init_expr is None:
        return None
    expr = unwrap_expr(info.init_expr)
    if expr is None or expr.type != "identifier":
        return None
    rhs_key = resolve_scope_name(collector.node_scopes.get(expr.id), core._get_text(expr))
    return rhs_key if rhs_key is not None and rhs_key != key else None


def build_mutated_obj_keys(core, collector: RequireScopeCollector) -> set[BindingKey]:
    """Compute bindings whose ``createRequire`` property was mutated or aliased to one."""
    seeds = {k for k, info in collector.bindings.items() if info.prop_mutated}
    if not seeds:
        return set()
    adj: dict[BindingKey, list[BindingKey]] = defaultdict(list)
    for key, info in collector.bindings.items():
        if (rhs_key := _alias_target_key(core, collector, key, info)) is not None:
            adj[key].append(rhs_key)
            adj[rhs_key].append(key)
    return _bfs_reachable(seeds, adj)


def _expr_dep_keys(core, collector: RequireScopeCollector, expr) -> set[BindingKey]:
    deps: set[BindingKey] = set()
    curr = unwrap_expr(expr)
    for _ in range(32):
        if curr is None:
            break
        if curr.type == "identifier":
            key = resolve_scope_name(collector.node_scopes.get(curr.id), core._get_text(curr))
            if key is not None:
                deps.add(key)
            break
        if curr.type == "call_expression":
            curr = unwrap_expr(curr.child_by_field_name("function"))
        elif curr.type in {"member_expression", "subscript_expression"}:
            curr = unwrap_expr(curr.child_by_field_name("object"))
        else:
            break
    return deps


def build_var_dependents(
    core,
    collector: RequireScopeCollector,
    var_items: list[tuple[BindingKey, BindingInfo]],
) -> dict[BindingKey, list[BindingKey]]:
    """Map each provenance dependency binding to the variables reading it."""
    dependents: dict[BindingKey, list[BindingKey]] = defaultdict(list)
    for key, info in var_items:
        deps: set[BindingKey] = set()
        if info.init_expr is not None:
            deps.update(_expr_dep_keys(core, collector, info.init_expr))
        if info.destructured_from is not None:
            deps.update(_expr_dep_keys(core, collector, info.destructured_from[0]))
        for dep in deps:
            if dep != key:
                dependents[dep].append(key)
    return dependents
