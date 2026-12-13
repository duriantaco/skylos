"""Report login cookies that are added without the ``Secure`` flag."""

from __future__ import annotations

_COOKIES = ("javax.servlet.http.Cookie", "jakarta.servlet.http.Cookie")
# The names that the same rule uses for Rust, and the one of the servlet API.
_SESSION_NAMES = frozenset(
    {
        "access_token",
        "auth_token",
        "connect.sid",
        "jsessionid",
        "jwt",
        "refresh_token",
        "session",
        "session_id",
        "sessionid",
        "sid",
    }
)


def check_session_cookie(analyzer, call, state):
    args = analyzer._call_args(call)
    if len(args) != 1:
        return
    cookie = analyzer._strip_parentheses(args[0])
    if cookie.type == "identifier":
        cookie = _creation_without_flags(analyzer, cookie)
    if cookie is not None and _is_session_cookie(analyzer, cookie, state):
        analyzer._add_finding(
            "SKY-D252",
            "MEDIUM",
            "Login cookie is added without the Secure flag. Call setSecure(true) before adding it.",
            analyzer._line(call),
            category="cookie_security",
            cwe="CWE-614",
        )


def _creation_without_flags(analyzer, name_node):
    """The ``new Cookie(...)`` of a local that nothing else can have secured."""
    bindings = analyzer.values.bindings
    binding = bindings.binding(name_node)
    if binding is None or binding.is_field or bindings.is_assigned(binding):
        return None
    for mention in bindings.mentions(binding):
        parent = mention.parent
        if parent.type == "argument_list":
            parent = parent.parent
            is_known = analyzer._call_name(parent) == "addCookie"
        elif parent.type == "method_invocation":
            is_known = analyzer._call_name(parent) != "setSecure"
            is_known = is_known and not _removes(analyzer, parent)
        else:
            is_known = False
        if not is_known:
            return None
    return binding.value


def _removes(analyzer, call) -> bool:
    """``setMaxAge(0)`` tells the browser to forget the cookie."""
    args = analyzer._call_args(call)
    return analyzer._call_name(call) == "setMaxAge" and analyzer._text(args[0]) == "0"


def _is_session_cookie(analyzer, node, state) -> bool:
    if node.type != "object_creation_expression":
        return False
    raw_type = analyzer._text(node.child_by_field_name("type"))
    args = analyzer._object_creation_args(node)
    if len(args) != 2 or not any(
        analyzer._resolves_to(raw_type, known) for known in _COOKIES
    ):
        return False
    name = analyzer._crypto_algorithm(args[0], state)
    has_value = args[1].type != "null_literal" and analyzer._text(args[1]) != '""'
    return name is not None and name.lower() in _SESSION_NAMES and has_value
