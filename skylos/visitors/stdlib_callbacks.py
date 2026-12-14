"""Standard library callbacks on Python classes declared inside functions."""

import ast

HTML_PARSER_CALLBACKS = {
    "handle_starttag",
    "handle_startendtag",
    "handle_endtag",
    "handle_data",
    "handle_entityref",
    "handle_charref",
    "handle_comment",
    "handle_decl",
    "handle_pi",
    "unknown_decl",
}

HTTP_HANDLER_CALLBACKS = {
    "do_CONNECT",
    "do_DELETE",
    "do_GET",
    "do_HEAD",
    "do_OPTIONS",
    "do_PATCH",
    "do_POST",
    "do_PUT",
    "end_headers",
    "log_message",
    "send_error",
    "version_string",
}

_HTTP_BASES = {
    "http.server.BaseHTTPRequestHandler",
    "http.server.SimpleHTTPRequestHandler",
}
_SERVERS = {
    "http.server.HTTPServer",
    "http.server.ThreadingHTTPServer",
    "socketserver.TCPServer",
    "socketserver.ThreadingTCPServer",
    "socketserver.ForkingTCPServer",
}


def _constructs(value, name):
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id == name
    )


def _feeds_parser(statements, name):
    instance = None
    for stmt in statements:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if not isinstance(target, ast.Name) or target.id == name:
                return False
            if not _constructs(stmt.value, name):
                return False
            instance = target.id
            continue
        if not isinstance(stmt, (ast.Expr, ast.Return)) or not isinstance(
            stmt.value, ast.Call
        ):
            return False
        method = stmt.value.func
        if not isinstance(method, ast.Attribute) or method.attr != "feed":
            return False
        receiver = method.value
        return _constructs(receiver, name) or (
            isinstance(receiver, ast.Name) and receiver.id == instance
        )
    return False


def _handler_argument(call):
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    if len(call.args) >= 2:
        return call.args[1]
    return next(
        (kw.value for kw in call.keywords if kw.arg == "RequestHandlerClass"), None
    )


def _registers_handler(statements, name, resolve_import):
    for stmt in statements:
        if isinstance(stmt, ast.With):
            call = stmt.items[0].context_expr
        elif isinstance(stmt, (ast.Assign, ast.Expr, ast.Return)):
            call = stmt.value
        else:
            return False
        if isinstance(call, ast.Call):
            if resolve_import(call.func) not in _SERVERS:
                return False
            handler = _handler_argument(call)
            return isinstance(handler, ast.Name) and handler.id == name
        # Server settings can be assigned before construction. Stop at any
        # change of bindings, including replacement of the handler class.
        if not (
            isinstance(stmt, ast.Assign)
            and isinstance(call, ast.Constant)
            and all(
                isinstance(target, ast.Attribute)
                and resolve_import(target.value) in _SERVERS
                for target in stmt.targets
            )
        ):
            return False
    return False


def local_callbacks(cls, function, resolve_import):
    """Return direct overrides dispatched by this function's own statements."""
    if len(cls.bases) != 1 or cls.decorator_list or cls.keywords:
        return ()
    base = resolve_import(cls.bases[0])
    if base != "html.parser.HTMLParser" and base not in _HTTP_BASES:
        return ()
    if cls not in function.body:
        return ()
    following = function.body[function.body.index(cls) + 1 :]
    methods = {
        method.name for method in cls.body if isinstance(method, ast.FunctionDef)
    }
    if base == "html.parser.HTMLParser":
        if "feed" in methods or not _feeds_parser(following, cls.name):
            return ()
        callbacks = HTML_PARSER_CALLBACKS
    else:
        if methods & {"handle", "handle_one_request"} or not _registers_handler(
            following, cls.name, resolve_import
        ):
            return ()
        callbacks = HTTP_HANDLER_CALLBACKS
    return sorted(methods & callbacks)
