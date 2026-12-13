"""Servlet CORS responses that echo the request Origin with credentials."""

from .transport_policy import single_binding

_ALLOW_ORIGIN = "access-control-allow-origin"
_ALLOW_CREDENTIALS = "access-control-allow-credentials"
HEADER_SETTERS = frozenset({"setHeader", "addHeader"})
_RESPONSE_TYPES = (
    "javax.servlet.http.HttpServletResponse",
    "jakarta.servlet.http.HttpServletResponse",
)
_REQUEST_TYPES = (
    "javax.servlet.http.HttpServletRequest",
    "jakarta.servlet.http.HttpServletRequest",
)


def _declared_as(analyzer, name, state, kinds):
    declared = state.source_types.get(name or "", "")
    return any(analyzer._resolves_to(declared, kind) for kind in kinds)


def _header_write(analyzer, call, state):
    """(lower-cased name, value) of a header written on a servlet response."""
    if call is None or call.type != "method_invocation":
        return None
    if analyzer._call_name(call) not in HEADER_SETTERS:
        return None
    if not _declared_as(
        analyzer, analyzer._receiver_name(call), state, _RESPONSE_TYPES
    ):
        return None
    args = analyzer._call_args(call)
    name = analyzer._string_literal_value(args[0]) if len(args) == 2 else None
    if name is None:
        return None
    return name.lower(), args[1]


def _is_origin_read(analyzer, node, state):
    node = analyzer._strip_parentheses(node)
    if node is None or node.type != "method_invocation":
        return False
    args = analyzer._call_args(node)
    header = analyzer._string_literal_value(args[0]) if len(args) == 1 else None
    receiver = analyzer._receiver_name(node)
    return (
        analyzer._call_name(node) == "getHeader"
        and header is not None
        and header.lower() == "origin"
        and (
            receiver in state.request_vars
            or _declared_as(analyzer, receiver, state, _REQUEST_TYPES)
        )
    )


def _is_echo_value(analyzer, node, state):
    while node.parent is not None and node.parent.type == "parenthesized_expression":
        node = node.parent
    arguments = node.parent
    call = arguments.parent if arguments is not None else None
    header = _header_write(analyzer, call, state)
    return (
        header is not None
        and header[0] == _ALLOW_ORIGIN
        and analyzer._same_node(header[1], node)
    )


def _origin_only_echoed(analyzer, method, state, name):
    """Every read of the Origin (or of the local holding it) is an echo, so no
    allowlist, comparison or reset can stand between the request and the header."""
    for node in analyzer._iter_nodes(method):
        if name is None:
            if _is_origin_read(analyzer, node, state) and not _is_echo_value(
                analyzer, node, state
            ):
                return False
            continue
        if node.type != "identifier" or analyzer._text(node) != name:
            continue
        parent = node.parent
        if parent.type == "variable_declarator" and analyzer._same_node(
            parent.child_by_field_name("name"), node
        ):
            continue
        if not _is_echo_value(analyzer, node, state):
            return False
    return True


def _sends_credentials(analyzer, method, state):
    for node in analyzer._iter_nodes(method):
        header = _header_write(analyzer, node, state)
        if header is None or header[0] != _ALLOW_CREDENTIALS:
            continue
        value = analyzer._string_literal_value(analyzer._strip_parentheses(header[1]))
        if value is not None and value.strip().lower() == "true":
            return True
    return False


def check_reflected_cors(analyzer, call, state):
    header = _header_write(analyzer, call, state)
    method = analyzer._enclosing_method(call)
    if header is None or header[0] != _ALLOW_ORIGIN or method is None:
        return
    value = analyzer._strip_parentheses(header[1])
    name = None
    if value is not None and value.type == "identifier":
        name = analyzer._text(value)
        value = single_binding(analyzer, method, name, value.start_byte)
    if not _is_origin_read(analyzer, value, state):
        return
    if _sends_credentials(analyzer, method, state) and _origin_only_echoed(
        analyzer, method, state, name
    ):
        analyzer._add_finding(
            "SKY-D231",
            "HIGH",
            "CORS: the response echoes the request Origin and allows credentials, "
            "so any site can read this user's responses. Check the origin against "
            "an allowlist first.",
            analyzer._line(call),
            category="cors_origin_reflection",
            cwe="CWE-942",
        )
