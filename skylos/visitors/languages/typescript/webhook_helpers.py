"""Generic webhook provider, raw-body reader, and delegation helpers.

Resolves imported project webhook SDK clients (e.g. ``export const stripe =
new Stripe(...)`` or ``export const getStripe = lazyValue(async () => new
StripeSdk(...))``), raw-body streaming readers, and same-file route delegation
strictly from AST/module facts — never from identifier names alone.
"""

from __future__ import annotations

import os

from .security_flow import EventKind, FlowEvent, RouteScope, SecurityFlow, SymbolId

_NODE_CALL = "call_expression"
_NODE_MEMBER = "member_expression"
_NODE_IDENT = "identifier"
_FIELD_FUNC = "function"
_FIELD_ARGS = "arguments"
_FIELD_OBJ = "object"

_VERIFIER_LEAVES = frozenset(
    {
        "constructEvent",
        "constructEventAsync",
        "construct_event",
        "verify",
        "verifyAndReceive",
    }
)
_PROVIDER_LEAVES: dict[str, frozenset[str]] = {
    "stripe": frozenset({"constructEvent", "constructEventAsync", "construct_event"}),
    "svix": frozenset({"verify"}),
    "octokit": frozenset({"verify", "verifyAndReceive"}),
}
_LOCAL_CONTAINER_CTORS = frozenset({"Headers", "Map", "Set", "URLSearchParams"})
_LOCAL_CONTAINER_MUTATORS = frozenset({"add", "append", "clear", "delete", "set"})
_TRACING_SPAN_METHODS = frozenset(
    {"setAttribute", "setAttributes", "addEvent", "setStatus"}
)
_TRACING_SDK_MODULES = frozenset(
    {
        "cloudflare:workers",
        "@opentelemetry/api",
        "@sentry/nextjs",
        "@sentry/node",
        "@sentry/core",
        "dd-trace",
    }
)
_TRACING_ENTER_METHODS = frozenset(
    {"enterSpan", "startActiveSpan", "startSpan", "startSpanManual", "trace"}
)
_FUNCTION_NODE_TYPES = frozenset(
    {"arrow_function", "function_expression", _FIELD_FUNC, "function_declaration"}
)
_CALLBACK_WRAPPERS = frozenset(
    {_FIELD_ARGS, "pair", _FIELD_OBJ, "parenthesized_expression"}
)


def _project_root_for(flow: SecurityFlow, module: str) -> tuple[str, str] | None:
    from .project_helpers import _is_project_module, nearest_project_root

    if not _is_project_module(module):
        return None
    importer = os.path.realpath(flow.file_path)
    root = nearest_project_root(importer)
    return (root, importer) if root is not None else None


def verifier_leaf_name(flow: SecurityFlow, event: FlowEvent) -> str:
    """Leaf method name for a verifier call, including factory-returned receivers
    such as ``(await getStripe()).webhooks.constructEventAsync(...)``."""
    if event.callee is not None and event.callee.member_path:
        return event.callee.member_path[-1]
    if event._node is None or event._node.type != _NODE_CALL:
        return ""
    fn = flow.unwrap(event._node.child_by_field_name(_FIELD_FUNC))
    if fn is None or fn.type != _NODE_MEMBER:
        return ""
    prop = fn.child_by_field_name("property")
    return flow.node_text(prop) if prop is not None else ""


def is_verifier_candidate(flow: SecurityFlow, event: FlowEvent) -> bool:
    return verifier_leaf_name(flow, event) in _VERIFIER_LEAVES


def _unshadowed_call_import(flow: SecurityFlow, call_node, event: FlowEvent):
    fn = flow.unwrap(call_node.child_by_field_name(_FIELD_FUNC))
    if fn is None or fn.type != _NODE_IDENT:
        return None
    name = flow.node_text(fn)
    if flow.has_visible_binding(name, event.span.start_byte, event.scope_id):
        return None
    return flow.imports.get(name)


def _factory_import_identity(flow: SecurityFlow, event: FlowEvent):
    """For ``(await getStripe()).webhooks.constructEventAsync(...)`` return
    the ``ImportIdentity`` of ``getStripe`` if it is an unshadowed project import."""
    if event._node is None or event._node.type != _NODE_CALL:
        return None
    cur = flow.unwrap(event._node.child_by_field_name(_FIELD_FUNC))
    for _ in range(12):
        if cur is None:
            return None
        if cur.type == _NODE_MEMBER:
            cur = flow.unwrap(cur.child_by_field_name(_FIELD_OBJ))
            continue
        if cur.type == _NODE_CALL:
            return _unshadowed_call_import(flow, cur, event)
        return None
    return None


def project_provider_kind(flow: SecurityFlow, event: FlowEvent) -> str | None:
    """Resolve ``'stripe'``, ``'svix'``, or ``'octokit'`` when the verifier
    receiver comes from an imported project singleton or factory function."""
    leaf = verifier_leaf_name(flow, event)
    if leaf not in _VERIFIER_LEAVES:
        return None
    identity = event.callee.import_id if event.callee is not None else None
    identity = identity or _factory_import_identity(flow, event)
    if identity is None:
        return None
    resolved = _project_root_for(flow, identity.module)
    if resolved is None:
        return None
    from .project_helpers import helper_provider_kind

    kind = helper_provider_kind(
        resolved[0], resolved[1], identity.module, identity.exported
    )
    allowed = _PROVIDER_LEAVES.get(kind or "")
    return kind if allowed is not None and leaf in allowed else None


def is_project_provider_receiver_stable(
    flow: SecurityFlow, event: FlowEvent
) -> bool:
    """Return True when the verifier receiver is an immutable ES import or a
    direct call to an immutable imported factory function."""
    if project_provider_kind(flow, event) is None:
        return False
    if event.callee is not None and event.callee.import_id is not None:
        root_name = event.callee.member_path[0] if event.callee.member_path else None
        return root_name is not None and not flow.has_visible_binding(
            root_name, event.span.start_byte, event.scope_id
        )
    return _factory_import_identity(flow, event) is not None


def is_project_provider_factory_call(flow: SecurityFlow, event: FlowEvent) -> bool:
    """Return True when ``event`` is a direct call to an imported project
    factory (e.g. ``getStripe()``) proven to construct a trusted webhook SDK."""
    if event.kind != EventKind.CALL or event.callee is None:
        return False
    identity = event.callee.import_id
    if identity is None or len(event.callee.member_path) != 1:
        return False
    resolved = _project_root_for(flow, identity.module)
    if resolved is None:
        return False
    from .project_helpers import helper_provider_kind

    return (
        helper_provider_kind(
            resolved[0], resolved[1], identity.module, identity.exported
        )
        is not None
    )


def _local_container_new_expr(flow: SecurityFlow, obj, event: FlowEvent, route: RouteScope):
    if obj is None:
        return None
    if obj.type == "new_expression":
        return obj
    if obj.type != _NODE_IDENT:
        return None
    binding = flow.resolve_unique_binding(
        flow.node_text(obj), event.span.start_byte, event.scope_id
    )
    if binding is None or binding.symbol.scope_id != route.scope_id:
        return None
    val = flow.unwrap(binding.value_node)
    return val if val is not None and val.type == "new_expression" else None


def _is_unshadowed_container_ctor(flow: SecurityFlow, val, scope_id: int) -> bool:
    ctor = flow.unwrap(val.child_by_field_name("constructor")) if val is not None else None
    if ctor is None or ctor.type != _NODE_IDENT:
        return False
    ctor_name = flow.node_text(ctor)
    return ctor_name in _LOCAL_CONTAINER_CTORS and flow.is_unshadowed_global_name(
        ctor_name, val.start_byte, scope_id
    )


def is_local_builtin_container_mutation(
    flow: SecurityFlow, event: FlowEvent, route: RouteScope
) -> bool:
    """Return True for ``headers.set(...)`` / ``params.append(...)`` /
    ``seen.add(...)`` on a local ``new Headers/URLSearchParams/Map/Set(...)``
    constructed inside the route scope."""
    if event.kind != EventKind.CALL or event._node is None:
        return False
    fn = flow.unwrap(event._node.child_by_field_name(_FIELD_FUNC))
    if fn is None or fn.type != _NODE_MEMBER:
        return False
    prop = fn.child_by_field_name("property")
    if prop is None or flow.node_text(prop) not in _LOCAL_CONTAINER_MUTATORS:
        return False
    val = _local_container_new_expr(
        flow, flow.unwrap(fn.child_by_field_name(_FIELD_OBJ)), event, route
    )
    return _is_unshadowed_container_ctor(flow, val, event.scope_id)


def node_mentions_any_name(flow: SecurityFlow, node, names: set[str]) -> bool:
    if node is None or not names:
        return False
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in {_NODE_IDENT, "shorthand_property_identifier"}:
            if flow.node_text(cur) in names:
                return True
        stack.extend(reversed(cur.named_children))
    return False


def _call_is_tracing_entry(flow: SecurityFlow, call_node, scope_id: int) -> bool:
    """True if ``call_node`` invokes a recognised tracing SDK entry or a
    project helper proven to wrap one (e.g. ``withSpan``)."""
    if call_node is None or call_node.type != _NODE_CALL:
        return False
    path = flow.callee_path(call_node)
    if not path or flow.has_visible_binding(path[0], call_node.start_byte, scope_id):
        return False
    identity = flow.imports.get(path[0])
    if identity is None:
        return False
    if identity.module in _TRACING_SDK_MODULES and path[-1] in _TRACING_ENTER_METHODS:
        return True
    if len(path) != 1:
        return False
    resolved = _project_root_for(flow, identity.module)
    if resolved is None:
        return False
    from .project_helpers import helper_is_tracing_wrapper

    return helper_is_tracing_wrapper(
        resolved[0], resolved[1], identity.module, identity.exported
    )


def _param_pattern_ident(flow: SecurityFlow, param) -> str | None:
    if param.type == _NODE_IDENT:
        return flow.node_text(param)
    if param.type in {"required_parameter", "optional_parameter"}:
        pat = param.child_by_field_name("pattern")
        if pat is not None and pat.type == _NODE_IDENT:
            return flow.node_text(pat)
    return None


def _first_param_name(flow: SecurityFlow, fn_node) -> str | None:
    if fn_node is None:
        return None
    single = fn_node.child_by_field_name("parameter")
    if single is not None and single.type == _NODE_IDENT:
        return flow.node_text(single)
    params = fn_node.child_by_field_name("parameters")
    first = next(iter(params.named_children), None) if params is not None else None
    return _param_pattern_ident(flow, first) if first is not None else None


def _enclosing_call_for_callback(fn_node):
    parent = fn_node.parent
    while parent is not None and parent.type in _CALLBACK_WRAPPERS:
        parent = parent.parent
    return parent if parent is not None and parent.type == _NODE_CALL else None


def _tracing_callback_param(flow: SecurityFlow, fn_node, scope_id: int) -> str | None:
    call_node = _enclosing_call_for_callback(fn_node)
    if call_node is None or not _call_is_tracing_entry(flow, call_node, scope_id):
        return None
    return _first_param_name(flow, fn_node)


def _enclosing_tracing_span_names(flow: SecurityFlow, node, scope_id: int) -> set[str]:
    """Collect callback parameter names supplied by enclosing proven tracing
    entries (e.g. ``withSpan({ run: (span) => ... })``)."""
    span_names: set[str] = set()
    cur = node
    while cur is not None:
        if cur.type in _FUNCTION_NODE_TYPES:
            pname = _tracing_callback_param(flow, cur, scope_id)
            if pname:
                span_names.add(pname)
        cur = cur.parent
    return span_names


def is_trusted_tracing_span_call(
    flow: SecurityFlow,
    event: FlowEvent,
    request_names: set[str],
    raw_names: set[str],
    extra_span_names: frozenset[str] = frozenset(),
) -> bool:
    """Pure, non-awaited observability annotation (``span.setAttribute(...)``)
    on a receiver proven to originate from a tracing SDK/wrapper, whose
    arguments do not read or leak request/body data."""
    if event.kind != EventKind.CALL or event.callee is None or event._node is None:
        return False
    path = event.callee.member_path
    if len(path) != 2 or path[1] not in _TRACING_SPAN_METHODS:
        return False
    parent = event._node.parent
    if parent is not None and parent.type == "await_expression":
        return False
    args_node = event._node.child_by_field_name(_FIELD_ARGS)
    if node_mentions_any_name(flow, args_node, request_names | raw_names):
        return False
    return path[0] in extra_span_names or path[0] in _enclosing_tracing_span_names(
        flow, event._node, event.scope_id
    )


def _passed_object_keys(flow: SecurityFlow, obj_node, source_names: set[str]) -> set[str]:
    keys: set[str] = set()
    for prop in obj_node.named_children:
        if prop.type == "shorthand_property_identifier":
            key = flow.node_text(prop)
            if key in source_names:
                keys.add(key)
        elif prop.type == "pair":
            k = prop.child_by_field_name("key")
            v = prop.child_by_field_name("value")
            if k is not None and node_mentions_any_name(flow, v, source_names):
                keys.add(flow.node_text(k).strip("'\""))
    return keys


def _match_object_pattern_keys(flow: SecurityFlow, pat, passed_keys: set[str]) -> set[str]:
    matched: set[str] = set()
    for child in pat.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            name = flow.node_text(child)
            if name in passed_keys:
                matched.add(name)
        elif child.type == "pair_pattern":
            k = child.child_by_field_name("key")
            v = child.child_by_field_name("value")
            if (
                k is not None
                and v is not None
                and v.type == _NODE_IDENT
                and flow.node_text(k).strip("'\"") in passed_keys
            ):
                matched.add(flow.node_text(v))
    return matched


def _formal_param_patterns(target_fn_node) -> list:
    params_node = target_fn_node.child_by_field_name("parameters")
    if params_node is None:
        single = target_fn_node.child_by_field_name("parameter")
        raw = [single] if single is not None else []
    else:
        raw = [c for c in params_node.named_children if c.type != "comment"]
    patterns = []
    for param in raw:
        if param.type in {"required_parameter", "optional_parameter"}:
            patterns.append(param.child_by_field_name("pattern"))
        else:
            patterns.append(param)
    return patterns


def _match_single_param(flow: SecurityFlow, arg, pat, source_names: set[str]) -> set[str]:
    if pat is None:
        return set()
    arg_val = flow.unwrap(arg)
    if pat.type == _NODE_IDENT and node_mentions_any_name(flow, arg_val, source_names):
        return {flow.node_text(pat)}
    if pat.type == "object_pattern" and arg_val is not None and arg_val.type == _FIELD_OBJ:
        keys = _passed_object_keys(flow, arg_val, source_names)
        return _match_object_pattern_keys(flow, pat, keys)
    return set()


def _match_forwarded_param_names(
    flow: SecurityFlow, call_args_node, target_fn_node, source_names: set[str]
) -> set[str]:
    """Map caller argument expressions mentioning ``source_names`` directly to
    the callee's formal parameter identifiers (positional or destructured)."""
    if call_args_node is None or target_fn_node is None or not source_names:
        return set()
    call_args = [c for c in call_args_node.named_children if c.type != "comment"]
    patterns = _formal_param_patterns(target_fn_node)
    matched: set[str] = set()
    for arg, pat in zip(call_args, patterns):
        matched.update(_match_single_param(flow, arg, pat, source_names))
    return matched


def _same_file_scope_by_name(flow: SecurityFlow, name: str):
    matches = [
        scope
        for scope in flow.scopes
        if scope.parent_id == 0 and scope.name == name and scope._node is not None
    ]
    return matches[0] if len(matches) == 1 else None


def _sub_event_reads_raw(
    flow: SecurityFlow, sub_event: FlowEvent, helper_req_names: set[str], depth: int
) -> bool:
    if sub_event.kind != EventKind.CALL:
        return False
    sub_path = sub_event.callee.member_path if sub_event.callee else ()
    if (
        len(sub_path) >= 2
        and sub_path[0] in helper_req_names
        and sub_path[-1] in {"text", "arrayBuffer"}
    ):
        return True
    return is_raw_body_helper_call(flow, sub_event, helper_req_names, depth + 1)


def _same_file_helper_reads_raw(
    flow: SecurityFlow, name: str, depth: int
) -> bool:
    helper_scope = _same_file_scope_by_name(flow, name)
    if helper_scope is None or helper_scope._body is None:
        return False
    helper_req_names = {sym.name for sym in helper_scope.params}
    return any(
        _sub_event_reads_raw(flow, sub_event, helper_req_names, depth)
        for sub_event in helper_scope.events
    )


def is_raw_body_helper_call(
    flow: SecurityFlow,
    event: FlowEvent,
    request_names: set[str],
    depth: int = 0,
) -> bool:
    """Whether ``event`` calls a project or same-file helper passing the request
    whose body reads the raw request body without JSON parsing."""
    if depth > 2 or event.callee is None or not event.callee.member_path:
        return False
    args = flow.call_arguments(event)
    if not any(node_mentions_any_name(flow, arg, request_names) for arg in args):
        return False

    identity = event.callee.import_id
    if identity is not None:
        resolved = _project_root_for(flow, identity.module)
        if resolved is not None:
            from .project_helpers import helper_reads_raw_body

            if helper_reads_raw_body(
                resolved[0], resolved[1], identity.module, identity.exported
            ):
                return True

    if len(event.callee.member_path) == 1:
        return _same_file_helper_reads_raw(flow, event.callee.member_path[0], depth)
    return False


def _object_pattern_bound_names(flow: SecurityFlow, pat) -> set[str]:
    names: set[str] = set()
    for child in pat.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            names.add(flow.node_text(child))
        elif child.type == "pair_pattern":
            inner = child.child_by_field_name("value")
            if inner is not None and inner.type == _NODE_IDENT:
                names.add(flow.node_text(inner))
    return names


def collect_destructured_raw_aliases(
    flow: SecurityFlow, route: RouteScope, raw_names: set[str]
) -> set[str]:
    """Propagate ``const { body } = bodyRead`` when ``bodyRead`` came from a
    proven raw-body helper."""
    if not raw_names:
        return set()
    extra: set[str] = set()
    for node in flow.iter_scope_nodes(route):
        if node.type != "variable_declarator":
            continue
        pat = node.child_by_field_name("name")
        val = flow.unwrap(node.child_by_field_name("value"))
        if pat is None or val is None or val.type != _NODE_IDENT:
            continue
        if flow.node_text(val) not in raw_names:
            continue
        if pat.type == _NODE_IDENT:
            extra.add(flow.node_text(pat))
        elif pat.type == "object_pattern":
            extra.update(_object_pattern_bound_names(flow, pat))
    return extra


def _build_delegated_route(
    route: RouteScope, target, req_syms: tuple[SymbolId, ...]
) -> RouteScope:
    return RouteScope(
        scope_id=target.id,
        kind=route.kind,
        methods=route.methods,
        path=route.path,
        request_symbols=req_syms,
        request_body_symbols=(),
        request_raw_body_symbols=(),
        request_header_symbols=(),
        response_symbols=route.response_symbols,
        registration=route.registration,
        handler_index=route.handler_index,
        handler_count=route.handler_count,
        _region=target._body,
    )


def _resolve_delegated_target(
    flow: SecurityFlow,
    route: RouteScope,
    call_node,
    request_names: set[str],
    seen_scopes: set[int],
):
    fn = flow.unwrap(call_node.child_by_field_name(_FIELD_FUNC))
    args_node = call_node.child_by_field_name(_FIELD_ARGS)
    if (
        fn is None
        or fn.type != _NODE_IDENT
        or args_node is None
        or not node_mentions_any_name(flow, args_node, request_names)
    ):
        return None
    target = _same_file_scope_by_name(flow, flow.node_text(fn))
    if (
        target is None
        or target.id == route.scope_id
        or target.id in seen_scopes
        or target._body is None
    ):
        return None
    return target, args_node


def _delegated_route_for_call(
    flow: SecurityFlow,
    route: RouteScope,
    call_node,
    request_names: set[str],
    seen_scopes: set[int],
) -> tuple[RouteScope, frozenset[str]] | None:
    resolved = _resolve_delegated_target(flow, route, call_node, request_names, seen_scopes)
    if resolved is None:
        return None
    target, args_node = resolved
    matched_req = _match_forwarded_param_names(
        flow, args_node, target._node, request_names
    )
    if not matched_req:
        return None
    seen_scopes.add(target.id)
    req_syms = tuple(
        sym
        for sym in target.params
        if isinstance(sym, SymbolId) and sym.name in matched_req
    )
    caller_spans = _enclosing_tracing_span_names(flow, call_node, route.scope_id)
    forwarded_spans = frozenset(
        _match_forwarded_param_names(flow, args_node, target._node, caller_spans)
    )
    return _build_delegated_route(route, target, req_syms), forwarded_spans


def delegated_webhook_routes(
    flow: SecurityFlow, route: RouteScope, request_names: set[str]
) -> list[tuple[RouteScope, frozenset[str]]]:
    """Find same-file helper functions invoked by ``route`` (directly or inside
    a wrapper callback such as ``withSpan({ run: () => handleWebhook({ request }) })``)
    that receive a request parameter, along with any forwarded tracing-span
    parameter names."""
    if not request_names or route._region is None:
        return []
    seen_scopes: set[int] = set()
    delegated: list[tuple[RouteScope, frozenset[str]]] = []
    stack = [route._region]
    while stack:
        node = stack.pop()
        if node.type == _NODE_CALL:
            entry = _delegated_route_for_call(flow, route, node, request_names, seen_scopes)
            if entry is not None:
                delegated.append(entry)
        stack.extend(reversed(node.named_children))
    return delegated
