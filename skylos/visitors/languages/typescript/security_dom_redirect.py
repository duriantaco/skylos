"""Track browser URL inputs that choose a client navigation target."""

from __future__ import annotations

from .express_taint import (
    OBJECT,
    TEXT,
    _BLOCK_TYPES,
    _FUNCTION_TYPES,
    _MAX_NODES,
    _FileContext,
    _HandlerSpec,
    _HandlerTaint,
    _Taint,
    _always_exits,
    _contains,
    _iter_nodes,
    _join,
)
from .js_module_names import JsModuleNames, call_arguments, unwrap

_NEXT_ROUTER_MODULES = frozenset({"next/navigation", "next/router"})
_LOCATION_METHODS = frozenset({"assign", "replace"})
_ROUTER_METHODS = frozenset({"push", "replace"})
_BROWSER_ROOTS = frozenset({"window", "document", "globalThis"})
_URL_INPUT_FIELDS = frozenset({"search", "hash"})
_IDENTIFIER = "identifier"
_CALL_EXPRESSION = "call_expression"
_ORIGIN_FIELD = "origin"
_RIGHT_FIELD = "right"
_FUNCTION_FIELD = "function"
_BINDING_FIELDS = {
    "variable_declarator": "name",
    "catch_clause": "parameter",
}


def _member(node, names: JsModuleNames):
    node = unwrap(node)
    if node is None or node.type != "member_expression":
        return None, ""
    prop = node.child_by_field_name("property")
    obj = unwrap(node.child_by_field_name("object"))
    return obj, names.text(prop) if prop is not None else ""


def _is_location(node, names: JsModuleNames) -> bool:
    node = unwrap(node)
    if node is None:
        return False
    if node.type == _IDENTIFIER:
        return names.text(node) == "location" and names.is_global_at(
            node, allow_member_writes=True
        )
    obj, member = _member(node, names)
    return (
        member == "location"
        and obj is not None
        and obj.type == _IDENTIFIER
        and names.text(obj) in _BROWSER_ROOTS
        and names.is_global_at(obj, allow_member_writes=True)
    )


def _location_member(node, field: str, names: JsModuleNames) -> bool:
    owner, member = _member(node, names)
    return member == field and _is_location(owner, names)


def _router_push(receiver, names: JsModuleNames) -> bool:
    if receiver is None or receiver.type != _IDENTIFIER:
        return False
    value = unwrap(names.bound_value(receiver))
    return (
        value is not None
        and value.type == _CALL_EXPRESSION
        and names.module_function(
            value.child_by_field_name(_FUNCTION_FIELD),
            _NEXT_ROUTER_MODULES,
            "useRouter",
        )
    )


def _is_navigation(callee, names: JsModuleNames) -> bool:
    obj, prop = _member(callee, names)
    return (prop in _LOCATION_METHODS and _is_location(obj, names)) or (
        prop in _ROUTER_METHODS and _router_push(obj, names)
    )


def _navigation_target(node, names: JsModuleNames):
    if node.type == "assignment_expression":
        left = unwrap(node.child_by_field_name("left"))
        if _is_location(left, names) or _location_member(left, "href", names):
            return node.child_by_field_name(_RIGHT_FIELD), names.text(left)
    if node.type == _CALL_EXPRESSION:
        callee = unwrap(node.child_by_field_name(_FUNCTION_FIELD))
        args = call_arguments(node)
        if args and _is_navigation(callee, names):
            return args[0], f"{names.text(callee)}()"
    return None, ""


def _binding_key(node, names: JsModuleNames) -> str | None:
    if node is None or node.type not in {_IDENTIFIER, "shorthand_property_identifier"}:
        return None
    binding = names.binding(node, allow_assigned=True)
    if binding is None:
        return None
    return f"{names.text(node)}:{binding[-1].start_byte}"


def _scope_contents(body):
    stack = [body]
    visited = 0
    while stack and visited < _MAX_NODES:
        node = stack.pop()
        visited += 1
        if node.id != body.id and node.type in _FUNCTION_TYPES:
            continue
        yield node
        stack.extend(reversed(node.named_children))


class _BrowserTaint(_HandlerTaint):
    def _collect(self) -> None:
        body = self.body if self.body is not None else self.func
        self.nodes = list(_scope_contents(body))
        super()._collect()
        events = self.events
        self.events = {}
        for group in events.values():
            for event in group:
                field = _BINDING_FIELDS.get(event.node.type, "left")
                target = unwrap(event.node.child_by_field_name(field))
                key = _binding_key(target, self.ctx.module_names)
                if key is not None:
                    self.events.setdefault(key, []).append(event)

    def _selected_events(self, name: str, use):
        key = _binding_key(use, self.ctx.module_names)
        return super()._selected_events(key, use) if key is not None else ([], False)

    def _identifier_taint(self, node, kind: str) -> _Taint | None:
        selected, _ = self._selected_events(self.ctx.module_names.text(node), node)
        result = None
        for event in selected:
            result = _join(result, self._event_taint(event, kind))
        if selected:
            return result
        value = self.ctx.module_names.bound_value(node)
        if value is not None and value.end_byte <= node.start_byte:
            return self.taint(value, kind)
        return None

    def _source_taint(self, node) -> _Taint | None:
        names = self.ctx.module_names
        obj, field = _member(node, names)
        if field in _URL_INPUT_FIELDS and _is_location(obj, names):
            return _Taint(f"browser location.{field}", TEXT)
        return None

    def _call_source(self, node, callee, args) -> _Taint | None:
        if self.ctx.module_names.module_function(
            callee, {"next/navigation"}, "useSearchParams"
        ):
            return _Taint("browser search parameters", OBJECT)
        return None


def _guard_truth(guard, write) -> bool | None:
    consequence = guard.child_by_field_name("consequence")
    if _contains(consequence, write):
        return True
    if _contains(guard.child_by_field_name("alternative"), write):
        return False
    parent = guard.parent
    if (
        guard.end_byte <= write.start_byte
        and parent is not None
        and parent.type in _BLOCK_TYPES
        and _contains(parent, write)
        and _always_exits(consequence)
    ):
        return False
    return None


def _required_conditions(condition, truth: bool, depth: int = 0):
    node = unwrap(condition)
    if node is None or depth >= 12:
        return
    operator = node.child_by_field_name("operator")
    operator = operator.type if operator is not None else ""
    if node.type == "unary_expression" and operator == "!":
        yield from _required_conditions(
            node.child_by_field_name("argument"), not truth, depth + 1
        )
    elif node.type == "binary_expression" and operator == ("&&" if truth else "||"):
        yield from _required_conditions(
            node.child_by_field_name("left"), truth, depth + 1
        )
        yield from _required_conditions(
            node.child_by_field_name(_RIGHT_FIELD), truth, depth + 1
        )
    else:
        yield node, truth


def _same_value(left, right, names: JsModuleNames) -> bool:
    if (
        left is None
        or right is None
        or left.type != _IDENTIFIER
        or right.type != _IDENTIFIER
    ):
        return False
    if names.text(left) != names.text(right):
        return False
    a = names.binding(left)
    b = names.binding(right)
    return a is not None and b is not None and a[-1].id == b[-1].id


def _path_prefix(value: str | None, *, allow_root: bool = False) -> bool:
    if allow_root and value == "/":
        return True
    return (
        value is not None
        and len(value) > 1
        and value.startswith("/")
        and (value[1].isascii() and value[1].isalnum() or value[1] in "._-")
    )


def _native_url_with_browser_base(node, names: JsModuleNames) -> bool:
    value = unwrap(names.bound_value(node))
    if value is None or value.type != "new_expression":
        return False
    constructor = unwrap(value.child_by_field_name("constructor"))
    args = call_arguments(value)
    return (
        constructor is not None
        and constructor.type == _IDENTIFIER
        and names.text(constructor) == "URL"
        and names.is_global_at(constructor)
        and len(args) == 2
        and _location_member(args[1], _ORIGIN_FIELD, names)
    )


def _matches_checked_origin(target, left, right, names: JsModuleNames) -> bool:
    checked, member = _member(left, names)
    destination, serializer = _member(target, names)
    if (
        member != _ORIGIN_FIELD
        or serializer != "href"
        or not _location_member(right, _ORIGIN_FIELD, names)
    ):
        return False
    if not _same_value(
        checked, destination, names
    ) or not _native_url_with_browser_base(checked, names):
        return False
    from .danger import _url_object_keeps_origin

    return _url_object_keeps_origin(checked, names.source, names.bindings)


def _equal_guard(target, check, truth: bool, names: JsModuleNames) -> bool:
    operator = check.child_by_field_name("operator")
    if operator is None or operator.type != ("===" if truth else "!=="):
        return False
    left = unwrap(check.child_by_field_name("left"))
    right = unwrap(check.child_by_field_name(_RIGHT_FIELD))
    return any(
        (
            _same_value(target, subject, names)
            and _path_prefix(names.string(value), allow_root=True)
        )
        or _matches_checked_origin(target, subject, value, names)
        for subject, value in ((left, right), (right, left))
    )


def _literal_path_list(node, names: JsModuleNames) -> bool:
    if node.type != "array":
        return False
    entries = [item for item in node.named_children if item.type != "comment"]
    return bool(entries) and all(
        _path_prefix(names.string(item), allow_root=True) for item in entries
    )


def _allowlist_guard(target, check, names: JsModuleNames) -> bool:
    owner, name = _member(check.child_by_field_name(_FUNCTION_FIELD), names)
    args = call_arguments(check)
    if owner is None or len(args) != 1:
        return False
    if name == "startsWith" and _same_value(owner, target, names):
        return _path_prefix(names.string(args[0]))
    return (
        name == "includes"
        and _same_value(unwrap(args[0]), target, names)
        and _literal_path_list(owner, names)
    )


def _guard_covers_target(target, atom, truth: bool, names: JsModuleNames) -> bool:
    if atom.type == "binary_expression":
        return _equal_guard(target, atom, truth, names)
    return (
        truth
        and atom.type == _CALL_EXPRESSION
        and _allowlist_guard(target, atom, names)
    )


def _target_guarded(expr, write, taint: _BrowserTaint) -> bool:
    target = unwrap(expr)
    names = taint.ctx.module_names
    for guard in taint.if_nodes:
        if guard.start_byte >= write.start_byte:
            break
        truth = _guard_truth(guard, write)
        if truth is None:
            continue
        atoms = _required_conditions(guard.child_by_field_name("condition"), truth)
        if any(
            _guard_covers_target(target, atom, possible, names)
            for atom, possible in atoms
        ):
            return True
    return False


def _sink_scope(node, root):
    current = node.parent
    while current is not None and current.type not in _FUNCTION_TYPES:
        current = current.parent
    return current if current is not None else root


def _finding(node, label: str, file_path: str) -> dict:
    return {
        "rule_id": "SKY-D230",
        "severity": "HIGH",
        "message": f"Untrusted URL input chooses the client navigation target of {label}. "
        "Check the parsed origin or allow only fixed destinations.",
        "file": str(file_path),
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
    }


def _navigation_sinks(root_node, names: JsModuleNames):
    for node in _iter_nodes(root_node):
        if node.type not in {"assignment_expression", _CALL_EXPRESSION}:
            continue
        expr, label = _navigation_target(node, names)
        if expr is not None:
            yield node, expr, label


def _has_source_hint(source: bytes) -> bool:
    return (
        b"useSearchParams" in source
        or b"location" in source
        and any(hint in source for hint in (b"search", b"hash", b"URLSearchParams"))
    )


def scan_dom_redirects(root_node, source: bytes, file_path: str) -> list[dict]:
    if not _has_source_hint(source):
        return []
    ctx = _FileContext(source, root_node, file_path)
    scopes = {}
    findings: list[dict] = []
    for node, expr, label in _navigation_sinks(root_node, ctx.module_names):
        scope = _sink_scope(node, root_node)
        if scope.id not in scopes:
            scopes[scope.id] = _BrowserTaint(ctx, _HandlerSpec(scope, "browser"))
        taint = scopes[scope.id]
        if taint.taint(expr, "redirect") is not None and not _target_guarded(
            expr, node, taint
        ):
            findings.append(_finding(node, label, file_path))
    return findings
