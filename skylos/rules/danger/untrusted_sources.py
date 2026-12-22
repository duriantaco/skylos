"""Name the untrusted source behind a Python taint finding.

The Python taint checkers treat every function parameter as tainted, which is
right for a review but says nothing about *where* the data comes from. This
module recognises the same "real" sources the agent-hook policy
(``skylos.commands.hook_policy``) accepts -- parameters of a web-route / CLI /
MCP-tool entry point, ``request.*``, ``input()``, ``sys.argv``,
``os.environ`` / ``os.getenv`` and ``sys.stdin`` -- and turns them into a
``security_evidence`` packet (``source`` / ``sink`` / ``path``) that SARIF
``codeFlows`` and evidence contracts can use.

A finding gets a packet only when such a source reaches the sink expression.
The constants below must stay in sync with ``hook_policy``; a test checks it.
"""

from __future__ import annotations

import ast
from typing import Any, Callable
from weakref import WeakKeyDictionary

from skylos.rules.danger.receiver_classes import receiver_classes
from skylos.rules.danger.value_flow import list_addition

_MODULE_SHARED_CACHE: WeakKeyDictionary[ast.AST, dict[str, Any]] = WeakKeyDictionary()

ROUTE_DECORATOR_NAMES = frozenset(
    {
        # web frameworks
        "route", "get", "post", "put", "patch", "delete", "head", "options",
        "websocket", "api_route", "api_view", "view_config", "action",
        # CLIs (click / typer)
        "command", "group", "callback", "argument", "option",
        # MCP / agent tools: arguments come from the model
        "tool", "resource", "prompt",
    }
)  # fmt: skip
_CLI_DECORATORS = frozenset({"command", "group", "callback", "argument", "option"})
_MOCK_MODULES = frozenset({"unittest.mock", "mock"})
_KNOWN_CLI_DECORATOR_ROOTS = frozenset({"click", "typer"})
_TOOL_DECORATORS = frozenset({"tool", "resource", "prompt"})
REQUEST_ANNOTATIONS = frozenset(
    {"Request", "HttpRequest", "WebSocket", "UploadFile", "HTTPConnection"}
)
REQUEST_NAMES = frozenset({"request", "req"})
SOURCE_CALLS = frozenset(
    {"input", "raw_input", "os.getenv", "os.environ.get", "sys.stdin.read",
     "sys.stdin.readline", "sys.stdin.readlines"}
)  # fmt: skip
SOURCE_ATTRS = frozenset({"sys.argv", "os.environ", "sys.stdin"})

_MAX_PROPAGATION_ROUNDS = 4
_MAX_SOURCES = 4
_REQUEST_PROXY_QUALIFIED = frozenset({"flask.request", "quart.request", "bottle.request"})
_SERVER_DEFINED_REQUEST_FIELDS = frozenset(
    {"endpoint", "blueprint", "blueprints", "url_rule"}
)
_TORNADO_REQUEST_METHODS = frozenset(
    {
        "get_argument",
        "get_query_argument",
        "get_body_argument",
        "get_arguments",
        "get_query_arguments",
        "get_body_arguments",
        "get_cookie",
    }
)
_FASTAPI_PARAM_MARKERS = frozenset(
    {"Query", "Path", "Header", "Cookie", "Body", "Form", "File"}
)
_FASTAPI_PARAM_MODULES = frozenset({"fastapi", "fastapi.params"})
_TYPING_ANNOTATED_QUALIFIED = frozenset({"typing.Annotated", "typing_extensions.Annotated"})


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _params(func: ast.AST) -> list[ast.arg]:
    args = func.args  # type: ignore[attr-defined]
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg:
        params.append(args.vararg)
    if args.kwarg:
        params.append(args.kwarg)
    return params


def _is_mock_patch(dotted: str, import_bindings: dict[str, str | None] | None) -> bool:
    """``@patch(...)`` from ``unittest.mock`` swaps an attribute for a test;
    it is not the HTTP PATCH route decorator. Requires a proven import."""
    if not import_bindings:
        return False
    head, separator, rest = dotted.partition(".")
    imported = import_bindings.get(head)
    if not imported:
        return False
    qualified = f"{imported}.{rest}" if separator else imported
    module, _, name = qualified.rpartition(".")
    return name == "patch" and module in _MOCK_MODULES


def entrypoint_decorator(
    func: ast.AST, import_bindings: dict[str, str | None] | None = None
) -> str | None:
    """Return the dotted decorator that makes ``func`` an entry point."""
    cli_decorator = None
    for decorator in getattr(func, "decorator_list", []) or []:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Name):
            name = target.id
        else:
            continue
        if name in ROUTE_DECORATOR_NAMES:
            dotted = _dotted(target) or name
            if _is_mock_patch(dotted, import_bindings):
                continue
            if _entrypoint_kind(dotted) != "CLI parameter":
                return dotted
            cli_decorator = dotted
    return cli_decorator


def _entrypoint_kind(decorator: str) -> str:
    last = decorator.rsplit(".", 1)[-1]
    root = decorator.split(".", 1)[0]
    # A bare `.command()` can also expose a Discord/chat bot to remote users.
    # Only known Click/Typer decorators prove operator-owned CLI input.
    if last in _CLI_DECORATORS and root in _KNOWN_CLI_DECORATOR_ROOTS:
        return "CLI parameter"
    if last in _TOOL_DECORATORS:
        return "MCP/agent tool argument"
    return "route parameter"


def _annotation_is_request(annotation: ast.AST | None) -> bool:
    if annotation is None:
        return False
    for node in ast.walk(annotation):
        if isinstance(node, ast.Attribute):
            name = node.attr
        elif isinstance(node, ast.Name):
            name = node.id
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            name = node.value
        else:
            continue
        if name in REQUEST_ANNOTATIONS:
            return True
    return False


def _collect_target_names(target: ast.AST, out: list[str]) -> None:
    if isinstance(target, ast.Name):
        out.append(target.id)
    elif isinstance(target, ast.Attribute):
        dotted = _dotted(target)
        if dotted:
            out.append(dotted)
    elif isinstance(target, ast.Subscript):
        _collect_target_names(target.value, out)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_target_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_target_names(target.value, out)


def _target_names(targets: list[ast.AST]) -> list[str]:
    names: list[str] = []
    for target in targets:
        _collect_target_names(target, names)
    return names


def _param_defaults(func: ast.AST) -> dict[str, ast.AST]:
    args = func.args  # type: ignore[attr-defined]
    positional = [*args.posonlyargs, *args.args]
    defaults = list(args.defaults)
    pairs = list(zip(positional[len(positional) - len(defaults) :], defaults))
    pairs.extend(zip(args.kwonlyargs, args.kw_defaults))
    return {arg.arg: val for arg, val in pairs if val is not None}


def _resolve_binding(dotted: str, import_bindings: dict[str, str | None]) -> str | None:
    if not dotted or not import_bindings:
        return None
    head, sep, tail = dotted.partition(".")
    imported = import_bindings.get(head)
    if not imported:
        return None
    return f"{imported}.{tail}" if sep else imported


def _fastapi_marker_call(
    node: ast.AST | None, import_bindings: dict[str, str | None]
) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    qualified = _resolve_binding(_dotted(node.func), import_bindings)
    if not qualified:
        return None
    pkg, _, marker = qualified.rpartition(".")
    if marker in _FASTAPI_PARAM_MARKERS and pkg in _FASTAPI_PARAM_MODULES:
        return marker
    return None


def _fastapi_param_marker(
    param: ast.arg,
    default: ast.AST | None,
    import_bindings: dict[str, str | None],
) -> str | None:
    marker = _fastapi_marker_call(default, import_bindings)
    if marker:
        return marker
    ann = param.annotation
    if not isinstance(ann, ast.Subscript):
        return None
    if _resolve_binding(_dotted(ann.value), import_bindings) not in _TYPING_ANNOTATED_QUALIFIED:
        return None
    items = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
    for meta in items[1:]:
        marker = _fastapi_marker_call(meta, import_bindings)
        if marker:
            return marker
    return None


def _assign_parts(node: ast.AST) -> tuple[ast.AST | None, list[str]]:
    if isinstance(node, ast.Assign):
        return node.value, _target_names(node.targets)
    if isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        return node.value, _target_names([node.target])
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return node.iter, _target_names([node.target])
    if isinstance(node, ast.withitem):
        targets = [node.optional_vars] if node.optional_vars is not None else []
        return node.context_expr, _target_names(targets)
    if isinstance(node, ast.NamedExpr):
        return node.value, _target_names([node.target])
    added = list_addition(node)
    if added is not None:
        name, values = added
        return values[0], [name]
    return None, []


def _module_level_nodes(tree: ast.AST):
    stack = list(getattr(tree, "body", []) or [])
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _immediate_nested_functions(func: ast.AST):
    stack = list(getattr(func, "body", []) or [])
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node
            continue
        if isinstance(node, ast.ClassDef):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _scope_bindings(scope: ast.AST) -> dict[str, str | None]:
    """Names bound in a scope, with unambiguous imports where available.

    Any assignment or competing import makes a binding uncertain. In that
    case, a spelling such as ``urllib.request`` cannot prove it is the module.
    """
    imports: dict[str, str | None] = {}
    other_bindings: set[str] = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        other_bindings.update(param.arg for param in _params(scope))

    # _module_level_nodes intentionally skips nested definitions, but their
    # names still rebind imports in the surrounding scope.
    stack = list(getattr(scope, "body", []) or [])
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            other_bindings.add(node.name)
            continue
        stack.extend(ast.iter_child_nodes(node))

    for node in _module_level_nodes(scope):
        if isinstance(node, ast.Import):
            pairs = (
                (alias.asname or alias.name.split(".", 1)[0],
                 alias.name if alias.asname else alias.name.split(".", 1)[0])
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            pairs = (
                (alias.asname or alias.name,
                 f"{node.module}.{alias.name}" if node.module and not node.level else None)
                for alias in node.names
                if alias.name != "*"
            )
        else:
            pairs = ()
            other_bindings.update(_assign_parts(node)[1])
            if isinstance(node, ast.ExceptHandler) and node.name:
                other_bindings.add(node.name)
            elif isinstance(node, ast.comprehension):
                other_bindings.update(_target_names([node.target]))
            elif isinstance(node, ast.Lambda):
                other_bindings.update(param.arg for param in _params(node))
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                other_bindings.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                other_bindings.add(node.rest)
        for name, qualified in pairs:
            if name in imports and imports[name] != qualified:
                other_bindings.add(name)
            imports[name] = qualified

    return {
        **{name: None for name in other_bindings},
        **{name: qualified for name, qualified in imports.items()
           if name not in other_bindings},
    }


def _assignment_targets(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.Assign):
        return node.targets
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return [node.target]
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return [node.target]
    if isinstance(node, ast.withitem) and node.optional_vars is not None:
        return [node.optional_vars]
    if isinstance(node, ast.Delete):
        return node.targets
    return []


def _is_globals_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "globals"
        and not node.args
        and not node.keywords
    )


def _module_dict_root(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        dotted = _dotted(node.value)
        return dotted.split(".", 1)[0] if dotted else None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "vars"
        and len(node.args) == 1
    ):
        dotted = _dotted(node.args[0])
        return dotted.split(".", 1)[0] if dotted else None
    return None


def _unsafe_import_roots(module: ast.AST) -> tuple[set[str], bool]:
    """Find writes that can replace an imported module or one of its members.

    This deliberately overapproximates aliases across scopes: uncertain module
    identity must not be used as proof that ``request`` means urllib's module.
    """
    aliases: dict[str, set[str]] = {}
    unsafe: set[str] = set()
    unknown_global_write = False

    for node in ast.walk(module):
        targets = _assignment_targets(node)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(
            node.value, (ast.Name, ast.Attribute)
        ):
            source = _dotted(node.value) if isinstance(node.value, ast.Attribute) else node.value.id
            if source:
                root = source.split(".", 1)[0]
                for target in targets:
                    if isinstance(target, ast.Name):
                        aliases.setdefault(target.id, set()).add(root)

        for target in targets:
            for part in ast.walk(target):
                if isinstance(part, ast.Attribute):
                    dotted = _dotted(part)
                    if dotted:
                        unsafe.add(dotted.split(".", 1)[0])
                elif isinstance(part, ast.Subscript) and _is_globals_call(part.value):
                    key = part.slice
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        unsafe.add(key.value)
                    else:
                        unknown_global_write = True
                elif isinstance(part, ast.Subscript):
                    if isinstance(part.value, ast.Name):
                        unsafe.add(part.value.id)
                    else:
                        root = _module_dict_root(part.value)
                        if root:
                            unsafe.add(root)

        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in {"setattr", "delattr"}
                and node.args
            ):
                dotted = _dotted(node.args[0])
                if dotted:
                    unsafe.add(dotted.split(".", 1)[0])
            elif (
                isinstance(node.func, ast.Attribute)
                and _is_globals_call(node.func.value)
                and node.func.attr in {"update", "__setitem__", "pop", "clear"}
            ):
                # Dynamic updates may replace any imported root.
                unknown_global_write = True
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {
                "update", "__setitem__", "__delitem__", "setdefault",
                "pop", "popitem", "clear",
            }:
                receiver = node.func.value
                if isinstance(receiver, ast.Name):
                    unsafe.add(receiver.id)
                else:
                    root = _module_dict_root(receiver)
                    if root:
                        unsafe.add(root)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = list(_module_level_nodes(node))
            declared = {
                name
                for part in body
                if isinstance(part, ast.Global)
                for name in part.names
            }
            writes = {
                name
                for part in body
                for name in _assign_parts(part)[1]
            }
            unsafe.update(declared & writes)

    pending = list(unsafe)
    while pending:
        name = pending.pop()
        for source in aliases.get(name, ()):
            if source not in unsafe:
                unsafe.add(source)
                pending.append(source)
    return unsafe, unknown_global_write


def _attribute_source(
    node: ast.Attribute,
    request_names: set[str],
    import_bindings: dict[str, str | None] | None = None,
) -> str | None:
    dotted = _dotted(node)
    segments = dotted.split(".") if dotted else []
    if segments and import_bindings:
        imported = import_bindings.get(segments[0])
        if imported:
            qualified = ".".join((imported, *segments[1:]))
            # Suppress only a proven import binding, never a same-named local.
            if qualified in {
                "urllib.request",
                "urllib.request.Request",
                "urllib.request.urlopen",
            }:
                return None
    for idx, seg in enumerate(segments[:-1]):
        if seg in request_names:
            if segments[idx + 1] in _SERVER_DEFINED_REQUEST_FIELDS:
                return None
            return f"request data `{dotted}`"
    if dotted in SOURCE_ATTRS or any(
        dotted.startswith(src + ".") for src in SOURCE_ATTRS
    ):
        return f"`{dotted}`"
    return None


def _argument_parser_names(
    body: list[ast.AST], import_bindings: dict[str, str | None],
    parser_factories=frozenset(), scope: ast.AST | None = None,
) -> set[str]:
    """Names whose assignments all construct a proven argparse parser."""
    assigned: dict[str, bool] = {}
    factory_receivers: set[str] = set()
    for node in body:
        value, targets = _assign_parts(node)
        if value is None or not targets:
            continue
        callee = _dotted(value.func) if isinstance(value, ast.Call) else ""
        head, _, tail = callee.partition(".")
        imported = import_bindings.get(head)
        canonical = f"{imported}.{tail}" if imported and tail else imported
        is_parser = canonical == "argparse.ArgumentParser"
        is_factory = callee in parser_factories and not value.args and not value.keywords
        for target in targets:
            assigned[target] = assigned.get(target, True) and (is_parser or is_factory)
            if is_factory:
                factory_receivers.add(target)
    # A factory result is new proof, so decline it if the parser escapes or
    # gets configured/replaced after construction. Explicit argv/namespace
    # remains unknown here: it can come from an HTTP caller, not the process.
    if factory_receivers and scope is not None:
        parents = {
            id(child): parent for parent in ast.walk(scope)
            for child in ast.iter_child_nodes(parent)
        }
        for node in ast.walk(scope):
            if not isinstance(node, ast.Name) or node.id not in factory_receivers:
                continue
            if not isinstance(node.ctx, ast.Load):
                continue
            parent = parents.get(id(node))
            call = parents.get(id(parent))
            if not (
                isinstance(parent, ast.Attribute) and parent.attr == "parse_args"
                and isinstance(call, ast.Call) and call.func is parent
                and not call.args and not call.keywords
            ):
                assigned[node.id] = False
    return {name for name, is_parser in assigned.items() if is_parser}


def _plain_parser_factory(func, bindings, module_values):
    """Prove one bounded factory shape, without trusting its name/annotation.

    Custom actions/type callbacks, parser escapes, decorators and arbitrary
    defaults can introduce data from outside argv. Leave those factories
    unknown rather than granting them an operator-source label.
    """
    if not isinstance(func, ast.FunctionDef) or func.decorator_list or _params(func):
        return False
    statements = list(func.body)
    if statements and isinstance(statements[0], ast.Expr) and isinstance(
        statements[0].value, ast.Constant
    ) and isinstance(statements[0].value.value, str):
        statements = statements[1:]
    if len(statements) < 2 or not isinstance(statements[-1], ast.Return):
        return False
    first = statements[0]
    if not (
        isinstance(first, ast.Assign) and len(first.targets) == 1
        and isinstance(first.targets[0], ast.Name)
        and isinstance(first.value, ast.Call)
    ):
        return False
    receiver = first.targets[0].id
    callee = _dotted(first.value.func)
    head, _, tail = callee.partition(".")
    imported = bindings.get(head)
    canonical = f"{imported}.{tail}" if imported and tail else imported
    if canonical != "argparse.ArgumentParser":
        return False
    if not isinstance(statements[-1].value, ast.Name) or statements[-1].value.id != receiver:
        return False

    def plain(value, depth=0):
        if depth > 5:
            return False
        if isinstance(value, ast.Constant):
            return isinstance(value.value, (str, int, float, bool, type(None)))
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
            return all(plain(item, depth + 1) for item in value.elts)
        if isinstance(value, ast.Name):
            resolved = module_values.get(value.id)
            # A module list can be mutated through append()/an escaped alias
            # without rebinding its name. Only immutable literal constants
            # are proof here; local literal choices/defaults are separate.
            return immutable_literal(resolved, depth + 1)
        return False

    def immutable_literal(value, depth):
        if depth > 5:
            return False
        if isinstance(value, ast.Constant):
            return plain(value, depth)
        if isinstance(value, ast.Tuple):
            return all(immutable_literal(item, depth + 1) for item in value.elts)
        if isinstance(value, ast.Name):
            return immutable_literal(module_values.get(value.id), depth + 1)
        return False

    if any(not plain(arg) for arg in first.value.args) or any(
        kw.arg is None or not plain(kw.value) for kw in first.value.keywords
    ):
        return False
    for statement in statements[1:-1]:
        if not (
            isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Attribute)
            and isinstance(statement.value.func.value, ast.Name)
            and statement.value.func.value.id == receiver
            and statement.value.func.attr == "add_argument"
        ):
            return False
        call = statement.value
        if any(not plain(arg) for arg in call.args):
            return False
        for kw in call.keywords:
            if kw.arg == "type":
                if not (
                    isinstance(kw.value, ast.Name)
                    and kw.value.id in {"str", "int", "float", "bool"}
                    and kw.value.id not in bindings
                ):
                    return False
            elif kw.arg is None or not plain(kw.value):
                return False
    return True


def converted_request_read(call: ast.AST) -> tuple[ast.Name, ast.AST | None] | None:
    """``request.args.get("page", 1, type=int)`` gives a number, or its default
    when the text does not convert. Returns the conversion and the default; the
    caller checks that the conversion is the builtin."""
    if not isinstance(call, ast.Call) or len(call.args) > 2:
        return None
    parts = _dotted(call.func).split(".")
    if len(parts) != 3 or parts[0] != "request" or parts[2] != "get":
        return None
    options = {keyword.arg: keyword.value for keyword in call.keywords}
    conversion = options.get("type")
    if (
        parts[1] not in {"args", "form", "values", "cookies", "headers"}
        or set(options) - {"type", "default"}
        or any(isinstance(arg, ast.Starred) for arg in call.args)
        or not isinstance(conversion, ast.Name)
        or conversion.id not in {"int", "float", "bool"}
    ):
        return None
    default = call.args[1] if len(call.args) == 2 else options.get("default")
    return conversion, default


def is_negotiated_choice(node: ast.AST) -> bool:
    """``request.accept_languages.best_match(LANGUAGES)`` returns one of the
    values it is given, never text from the header."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "best_match"
        and isinstance(node.func.value, ast.Attribute)
        and node.func.value.attr.startswith("accept_")
        and bool(node.args)
        and not any(isinstance(arg, ast.Starred) for arg in node.args)
    )


def _call_source(node: ast.Call, cli_parser_names=frozenset()) -> str | None:
    if (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "self"
        and node.func.attr in _TORNADO_REQUEST_METHODS
    ):
        return f"request data `self.{node.func.attr}()`"
    name = _dotted(node.func)
    if name in SOURCE_CALLS:
        return f"`{name}()`"
    if name.endswith(".parse_args"):
        receiver = name.rsplit(".", 1)[0]
        if receiver in cli_parser_names:
            return f"CLI arguments `{name}()`"
        return f"parser arguments `{name}()`"
    return None


def _attribute_origin_labels(
    node: ast.Attribute, origins: dict[str, list[str]], request_names: set[str]
) -> list[str] | None:
    dotted = _dotted(node)
    if not dotted:
        return None
    parts = dotted.split(".")
    for end in range(len(parts), 1, -1):
        prefix = ".".join(parts[:end])
        if prefix in origins:
            return origins[prefix]
    root = parts[0]
    if root in origins and root not in request_names:
        return origins[root]
    return None


def _node_sources(
    node: ast.AST,
    origins: dict[str, list[str]],
    request_names: set[str],
    import_bindings: dict[str, str | None] | None = None,
    cli_parser_names=frozenset(),
) -> list[str]:
    if isinstance(node, ast.Name):
        return origins.get(node.id, [])
    if isinstance(node, ast.Attribute):
        inherited = _attribute_origin_labels(node, origins, request_names)
        if inherited is not None:
            return inherited
        label = _attribute_source(node, request_names, import_bindings)
        return [label] if label else []
    if isinstance(node, ast.Call):
        label = _call_source(node, cli_parser_names)
        return [label] if label else []
    return []


_UUID_FACTORIES = frozenset({"uuid.uuid1", "uuid.uuid3", "uuid.uuid4", "uuid.uuid5", "uuid.UUID"})
_SAFE_TOKEN_CALLS = frozenset({"secrets.token_hex", "secrets.token_urlsafe", "int"})


def _dotted_call_name(node: ast.AST) -> str | None:
    func = node.func if isinstance(node, ast.Call) else None
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name):
        return None
    parts.append(func.id)
    return ".".join(reversed(parts))


def is_traversal_safe_value(node: ast.AST) -> bool:
    """A value that cannot contain a path separator or "..": a hash's
    ``hexdigest()``, a UUID (``uuid.uuid4()``, ``.hex``, ``str(uuid...)``),
    ``secrets.token_hex()`` / ``token_urlsafe()``, ``int(...)``, or the program's
    own value that an ``Accept-*`` header picked.
    ``digest()`` is not one: raw bytes can contain "/"."""
    if isinstance(node, ast.Attribute) and node.attr == "hex":
        return _dotted_call_name(node.value) in _UUID_FACTORIES
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Attribute) and node.func.attr == "hexdigest":
        return True
    if is_negotiated_choice(node):
        return True
    name = _dotted_call_name(node)
    if name in _UUID_FACTORIES or name in _SAFE_TOKEN_CALLS:
        return True
    return (
        name == "str"
        and len(node.args) == 1
        and _dotted_call_name(node.args[0]) in _UUID_FACTORIES
    )


def _direct_sources(
    node: ast.AST,
    origins: dict[str, list[str]],
    request_names: set[str],
    import_bindings: dict[str, str | None] | None = None,
    cli_parser_names=frozenset(),
    skip=None,
) -> list[str]:
    """Source labels referenced anywhere inside ``node``, in source order.
    ``skip`` marks subexpressions whose value carries no source."""
    found: list[str] = []
    stack = [node]
    while stack:
        sub = stack.pop()
        if skip is not None and skip(sub):
            continue
        labels = _node_sources(
            sub, origins, request_names, import_bindings, cli_parser_names
        )
        if not labels:
            if isinstance(sub, ast.Call):
                # Prefer data arguments over a misleading source-like method name.
                children = [*sub.args, *(k.value for k in sub.keywords), sub.func]
            else:
                children = list(ast.iter_child_nodes(sub))
            stack.extend(reversed(children))
            continue
        for label in labels:
            if label not in found:
                found.append(label)
        if isinstance(sub, ast.Call):
            # input(prompt) / os.getenv(name): arguments may name more sources.
            stack.extend(reversed([*sub.args, *(k.value for k in sub.keywords)]))

    return found


class _FunctionSources:
    """Untrusted names in one function (or the module) and where they came from."""

    def __init__(
        self,
        func: ast.AST | None,
        module: ast.AST | None,
        incoming: dict[str, list[str]] | None = None,
        traversal_incoming: dict[str, list[str]] | None = None,
        import_bindings: dict[str, str | None] | None = None,
        parser_factories=frozenset(),
    ):
        self.func = func
        self.request_names: set[str] = set(REQUEST_NAMES)
        self.import_bindings = import_bindings or {}
        for local_name, qualified in self.import_bindings.items():
            if qualified in _REQUEST_PROXY_QUALIFIED:
                self.request_names.add(local_name)
        # name -> human label of the original untrusted source
        self.origins: dict[str, list[str]] = {}
        self.traversal_origins: dict[str, list[str]] = {}
        body: list[ast.AST] = []
        if func is not None:
            self._seed_function_params(func)
            body = list(_module_level_nodes(func))
        elif module is not None:
            body = list(_module_level_nodes(module))
        self.cli_parser_names = _argument_parser_names(
            body, self.import_bindings, parser_factories, func or module
        )
        for name, labels in (incoming or {}).items():
            self._merge_origin(self.origins, name, labels)
        for name, labels in (traversal_incoming or {}).items():
            self._merge_origin(self.traversal_origins, name, labels)
        self._propagate(body)

    def _seed_function_params(self, func: ast.AST) -> None:
        decorator = entrypoint_decorator(func, self.import_bindings)
        fname = getattr(func, "name", "<lambda>")
        defaults = _param_defaults(func)
        for param in _params(func):
            if _annotation_is_request(param.annotation):
                self.request_names.add(param.arg)
            if param.arg in {"self", "cls"}:
                continue
            label = self._param_origin_label(param, decorator, fname, defaults)
            if label:
                self.origins[param.arg] = [label]
                self.traversal_origins[param.arg] = [label]

    def _param_origin_label(
        self,
        param: ast.arg,
        decorator: str | None,
        fname: str,
        defaults: dict[str, ast.AST],
    ) -> str | None:
        if decorator:
            kind = _entrypoint_kind(decorator)
            return f"{kind} `{param.arg}` of `{fname}` (@{decorator})"
        marker = _fastapi_param_marker(
            param, defaults.get(param.arg), self.import_bindings
        )
        if marker:
            return f"FastAPI {marker} parameter `{param.arg}` of `{fname}`"
        return None

    @staticmethod
    def _merge_origin(origins: dict[str, list[str]], name: str, labels: list[str]) -> bool:
        if not labels:
            return False
        current = origins.setdefault(name, [])
        fresh = [label for label in labels if label not in current]
        if not fresh:
            return False
        current.extend(fresh)
        return True

    def _propagate(self, body: list[ast.AST]) -> None:
        assigns = [
            parts
            for parts in (_assign_parts(node) for node in body)
            if parts[0] is not None
        ]
        for _ in range(_MAX_PROPAGATION_ROUNDS):
            changed = False
            for parts in assigns:
                changed = self._propagate_one(*parts) or changed
            if not changed:
                break

    def _propagate_one(self, value: ast.AST, targets: list[str]) -> bool:
        labels = _direct_sources(
            value,
            self.origins,
            self.request_names,
            self.import_bindings,
            self.cli_parser_names,
        )
        traversal_labels = self.traversal_sources_in(value)
        changed = False
        for name in targets:
            changed = self._merge_origin(self.origins, name, labels) or changed
            changed = (
                self._merge_origin(self.traversal_origins, name, traversal_labels)
                or changed
            )
        return changed

    def sources_in(self, expr: ast.AST) -> list[str]:
        return _direct_sources(
            expr,
            self.origins,
            self.request_names,
            self.import_bindings,
            self.cli_parser_names,
        )

    def traversal_sources_in(self, expr: ast.AST) -> list[str]:
        # A hex digest, UUID, token or int of untrusted data cannot traverse.
        return _direct_sources(
            expr,
            self.traversal_origins,
            self.request_names,
            self.import_bindings,
            self.cli_parser_names,
            skip=is_traversal_safe_value,
        )

    def direct_sources_in(self, expr: ast.AST) -> list[str]:
        """Sources written directly in an expression, excluding derived names."""
        labels: list[str] = []
        for node in ast.walk(expr):
            if isinstance(node, ast.Attribute):
                label = _attribute_source(
                    node, self.request_names, self.import_bindings
                )
            elif isinstance(node, ast.Call):
                label = _call_source(node, self.cli_parser_names)
            else:
                label = None
            if label and label not in labels:
                labels.append(label)
        return labels

    def derived_names_in(self, expr: ast.AST) -> list[str]:
        names = []
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name) and sub.id in self.origins:
                if sub.id not in names:
                    names.append(sub.id)
            elif isinstance(sub, ast.Attribute):
                dotted = _dotted(sub)
                if dotted and dotted in self.origins and dotted not in names:
                    names.append(dotted)
        return names


class UntrustedSourceIndex:
    """Caches per-function source facts for one file."""

    def __init__(
        self, module: ast.AST | None = None, *, follow_local_calls: bool = False,
        prove_parser_factories: bool = False,
        argument_is_checked: Callable[[ast.AST, ast.Call, ast.AST], bool] | None = None,
    ):
        self.module = module
        # (caller, call, argument): a check before the call already makes the
        # argument harmless for the rule that owns this index.
        self.argument_is_checked = argument_is_checked
        self.follow_local_calls = follow_local_calls
        # Opt-in: only the SSRF operator-source distinction consumes this
        # stronger parser proof. Other rule families retain their old facts.
        self.prove_parser_factories = prove_parser_factories
        self._parser_factories_cache: dict[int, frozenset[str]] = {}
        self._module_parser_factory_cache: frozenset[str] | None = None
        self._cache: dict[int, _FunctionSources] = {}
        self._calls_indexed = False
        self._parents: dict[int, ast.AST] | None = None
        self._scope_bindings_cache: dict[int, dict[str, str | None]] = {}
        self._import_bindings_cache: dict[int, dict[str, str | None]] = {}
        self._unsafe_import_roots: tuple[set[str], bool] | None = None

    def _parser_factories_for(self, func):
        if not self.prove_parser_factories or self.module is None:
            return frozenset()
        key = id(func)
        cached = self._parser_factories_cache.get(key)
        if cached is not None:
            return cached
        factories = set(self._module_parser_factories())
        if not factories:
            self._parser_factories_cache[key] = frozenset()
            return frozenset()
        if func is not None:
            if self._parents is None:
                self._parents = {
                    id(child): parent for parent in ast.walk(self.module)
                    for child in ast.iter_child_nodes(parent)
                }
            current = func
            while current is not None and current is not self.module:
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    factories.difference_update(_scope_bindings(current))
                current = self._parents.get(id(current))
        result = frozenset(factories)
        self._parser_factories_cache[key] = result
        return result

    def _module_parser_factories(self):
        if self._module_parser_factory_cache is not None:
            return self._module_parser_factory_cache
        if self._unsafe_import_roots is None:
            self._unsafe_import_roots = _unsafe_import_roots(self.module)
        unsafe, computed = self._unsafe_import_roots
        # Attribute/subscript mutation and dynamic namespace writes can alter
        # argv, constructors, callbacks or factory bindings. Decline the proof.
        if unsafe or computed:
            self._module_parser_factory_cache = frozenset()
            return frozenset()
        definitions = {}
        values = {}
        competing = set()
        for node in ast.walk(self.module):
            if (
                isinstance(node, ast.ImportFrom)
                and any(
                    alias.name == '*' or node.module == 'sys' and alias.name == 'argv'
                    for alias in node.names
                )
            ) or (
                isinstance(node, ast.Attribute) and node.attr == 'argv'
            ) or (
                isinstance(node, ast.Call)
                and _dotted(node.func) in {
                    'exec', 'eval', 'builtins.exec', 'builtins.eval',
                    'globals', 'locals', 'vars',
                }
            ):
                self._module_parser_factory_cache = frozenset()
                return frozenset()
            if isinstance(node, ast.Global):
                competing.update(node.names)
        for statement in self.module.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if statement.decorator_list:
                    self._module_parser_factory_cache = frozenset()
                    return frozenset()
                if statement.name in definitions or statement.name in values:
                    competing.add(statement.name)
                definitions[statement.name] = statement
            elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value, targets = _assign_parts(statement)
                for name in targets:
                    if name in values or name in definitions:
                        competing.add(name)
                    values[name] = value
        # _module_level_nodes deliberately skips function/class definitions.
        # A conditional second definition still rebinds the module name.
        stack = list(self.module.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if definitions.get(node.name) is not node:
                    competing.add(node.name)
                continue
            stack.extend(ast.iter_child_nodes(node))
        # Conditional/repeated bindings are not the single top-level value.
        for node in _module_level_nodes(self.module):
            value, targets = _assign_parts(node)
            for name in targets:
                if values.get(name) is not value:
                    competing.add(name)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    competing.add(alias.asname or alias.name.split('.', 1)[0])
            if isinstance(node, ast.ExceptHandler) and node.name:
                competing.add(node.name)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                competing.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                competing.add(node.rest)
        stable_values = {name: value for name, value in values.items() if name not in competing}
        factories = set()
        for name, factory in definitions.items():
            if name in competing:
                continue
            local = _scope_bindings(factory)
            literals = {name: value for name, value in stable_values.items() if name not in local}
            if _plain_parser_factory(factory, self._import_bindings_for(factory), literals):
                factories.add(name)
        if factories:
            parents = {
                id(child): parent for parent in ast.walk(self.module)
                for child in ast.iter_child_nodes(parent)
            }
            imports = self._import_bindings_for(None)
            protected = {
                name: imported for name, imported in imports.items()
                if imported in {'argparse', 'argparse.ArgumentParser'}
            }
            for node in ast.walk(self.module):
                if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
                    continue
                parent = parents.get(id(node))
                if node.id in definitions:
                    if not (isinstance(parent, ast.Call) and parent.func is node):
                        # A function object exposes its module globals, so
                        # leaking even another helper invalidates all proofs.
                        factories.clear()
                        break
                if node.id not in protected:
                    continue
                referenced = node
                if protected[node.id] == 'argparse':
                    if not (
                        isinstance(parent, ast.Attribute)
                        and parent.attr in {'ArgumentParser', 'ArgumentTypeError'}
                    ):
                        factories.clear()
                        break
                    referenced = parent
                    parent = parents.get(id(referenced))
                if not (isinstance(parent, ast.Call) and parent.func is referenced):
                    # Aliases, annotations and arguments can expose the
                    # constructor/module to code that replaces its behavior.
                    factories.clear()
                    break
        self._module_parser_factory_cache = frozenset(factories)
        return self._module_parser_factory_cache

    def _shared_module_state(self) -> dict[str, Any]:
        state = _MODULE_SHARED_CACHE.get(self.module)
        if state is None:
            state = {}
            _MODULE_SHARED_CACHE[self.module] = state
        return state

    def _module_parents(self) -> dict[int, ast.AST]:
        if self._parents is not None:
            return self._parents
        state = self._shared_module_state()
        parents = state.get("parents")
        if parents is None:
            parents = {
                id(child): parent
                for parent in ast.walk(self.module)
                for child in ast.iter_child_nodes(parent)
            }
            state["parents"] = parents
        self._parents = parents
        return parents

    def _module_unsafe_roots(self) -> tuple[frozenset[str], bool]:
        if self._unsafe_import_roots is not None:
            return self._unsafe_import_roots
        state = self._shared_module_state()
        unsafe = state.get("unsafe_import_roots")
        if unsafe is None:
            unsafe = _unsafe_import_roots(self.module)
            state["unsafe_import_roots"] = unsafe
        self._unsafe_import_roots = unsafe
        return unsafe

    def _sanitized_module_bindings(self) -> dict[str, str | None]:
        state = self._shared_module_state()
        base = state.get("sanitized_module_bindings")
        if base is None:
            raw = _scope_bindings(self.module)
            unsafe, unknown_global_write = self._module_unsafe_roots()
            base = {
                name: (None if (name in unsafe or unknown_global_write) else val)
                for name, val in raw.items()
            }
            state["sanitized_module_bindings"] = base
        return base

    def _import_bindings_for(self, func: ast.AST | None) -> dict[str, str | None]:
        if self.module is None:
            return {}
        key = id(func)
        cached = self._import_bindings_cache.get(key)
        if cached is not None:
            return cached
        base = self._sanitized_module_bindings()
        if func is None:
            self._import_bindings_cache[key] = base
            return base
        parents = self._module_parents()
        chain: list[ast.AST] = []
        current: ast.AST | None = func
        while current is not None and current is not self.module:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                chain.append(current)
            current = parents.get(id(current))
        local_layers: list[dict[str, str | None]] = []
        for scope in reversed(chain):
            scope_bindings = self._scope_bindings_cache.get(id(scope))
            if scope_bindings is None:
                scope_bindings = _scope_bindings(scope)
                self._scope_bindings_cache[id(scope)] = scope_bindings
            if scope_bindings:
                local_layers.append(scope_bindings)
        if not local_layers:
            self._import_bindings_cache[key] = base
            return base
        bindings = dict(base)
        unsafe, unknown_global_write = self._module_unsafe_roots()
        for layer in local_layers:
            for name, val in layer.items():
                bindings[name] = None if (name in unsafe or unknown_global_write) else val
        self._import_bindings_cache[key] = bindings
        return bindings

    def entrypoint_decorator(self, func: ast.AST) -> str | None:
        """``entrypoint_decorator`` with this module's import bindings."""
        return entrypoint_decorator(func, self._import_bindings_for(func))

    def resolved_import(self, func: ast.AST | None, name: str) -> str | None:
        """Resolve a dotted name through an unambiguous import binding."""
        root, separator, rest = name.partition(".")
        imported = self._import_bindings_for(func).get(root)
        if imported is None:
            return None
        return f"{imported}.{rest}" if separator else imported

    def _index_local_calls(self) -> None:
        """Carry entry-point sources through direct calls in the same module."""
        if self._calls_indexed or self.module is None or not self.follow_local_calls:
            return
        self._calls_indexed = True
        functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        globals_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef | None] = {}
        methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
        owners: dict[int, str | None] = {}
        parents: dict[int, int | None] = {}
        local_defs: dict[int, dict[str, ast.FunctionDef | ast.AsyncFunctionDef | None]] = {}
        local_bindings: dict[int, set[str]] = {}

        def register(func, owner, parent):
            fid = id(func)
            functions.append(func)
            owners[fid] = owner
            parents[fid] = id(parent) if parent is not None else None
            children = list(_immediate_nested_functions(func))
            definitions = {}
            for child in children:
                definitions[child.name] = (
                    child if child.name not in definitions else None
                )
            local_defs[fid] = definitions
            bindings = {arg.arg for arg in _params(func)} | set(definitions)
            for node in _module_level_nodes(func):
                bindings.update(_assign_parts(node)[1])
            local_bindings[fid] = bindings
            for child in children:
                register(child, owner, func)

        for statement in getattr(self.module, "body", []):
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                register(statement, None, None)
                globals_by_name[statement.name] = (
                    statement if statement.name not in globals_by_name else None
                )
            elif isinstance(statement, ast.ClassDef):
                for method in statement.body:
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        register(method, statement.name, None)
                        methods[(statement.name, method.name)] = method

        class CallCollector(ast.NodeVisitor):
            def __init__(self):
                self.calls: list[ast.Call] = []

            def visit_Call(self, node: ast.Call) -> None:
                self.calls.append(node)
                self.generic_visit(node)

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                pass

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                pass

            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                pass

        def resolve_local(caller_id, name):
            scope_id = caller_id
            while scope_id is not None:
                definitions = local_defs[scope_id]
                if name in definitions:
                    return definitions[name]
                if name in local_bindings[scope_id]:
                    return None
                scope_id = parents[scope_id]
            return globals_by_name.get(name)

        receivers = receiver_classes(self.module)
        edges: list[tuple[ast.AST, ast.Call, int, str, ast.AST]] = []
        direct_calls: set[tuple[int, int]] = set()
        for caller in functions:
            collector = CallCollector()
            for statement in caller.body:
                collector.visit(statement)
            owner = owners[id(caller)]
            for call in collector.calls:
                callee = None
                bound = False
                if isinstance(call.func, ast.Name):
                    callee = resolve_local(id(caller), call.func.id)
                elif isinstance(call.func, ast.Attribute):
                    receiver = call.func.value
                    name = receiver.id if isinstance(receiver, ast.Name) else None
                    if owner and name in {"self", "cls", owner}:
                        callee = methods.get((owner, call.func.attr))
                        bound = name in {"self", "cls"}
                    if callee is None:
                        callee = receivers.method_for(caller, call.func)
                        bound = True
                if callee is None:
                    continue
                direct_calls.add((id(caller), id(callee)))
                params = _params(callee)
                if bound and params and params[0].arg in {"self", "cls"}:
                    params = params[1:]
                for param, argument in zip(params, call.args):
                    edges.append((caller, call, id(callee), param.arg, argument))
                param_names = {param.arg for param in params}
                for keyword in call.keywords:
                    if keyword.arg in param_names:
                        edges.append(
                            (caller, call, id(callee), keyword.arg, keyword.value)
                        )

        facts = {
            id(func): _FunctionSources(
                func, None, import_bindings=self._import_bindings_for(func),
                parser_factories=self._parser_factories_for(func),
            )
            for func in functions
        }
        incoming: dict[int, dict[str, list[str]]] = {id(func): {} for func in functions}
        traversal_incoming: dict[int, dict[str, list[str]]] = {
            id(func): {} for func in functions
        }

        def add_labels(targets, name, labels):
            current = targets.setdefault(name, [])
            fresh = [label for label in labels if label not in current]
            current.extend(fresh)
            return bool(fresh)

        captures = []
        for func in functions:
            fid = id(func)
            parent_id = parents[fid]
            if parent_id is None or (parent_id, fid) not in direct_calls:
                continue
            loaded = {
                node.id
                for node in _module_level_nodes(func)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            }
            captures.extend(
                (parent_id, fid, name)
                for name in loaded - local_bindings[fid]
            )

        for _ in range(max(1, len(functions) * _MAX_SOURCES)):
            changed: set[int] = set()
            for caller, call, callee_id, param, argument in edges:
                caller_facts = facts[id(caller)]
                if (
                    self.argument_is_checked is not None
                    and caller_facts.sources_in(argument)
                    and self.argument_is_checked(caller, call, argument)
                ):
                    continue
                if add_labels(
                    incoming[callee_id], param, caller_facts.sources_in(argument)
                ):
                    changed.add(callee_id)
                if add_labels(
                    traversal_incoming[callee_id],
                    param,
                    caller_facts.traversal_sources_in(argument),
                ):
                    changed.add(callee_id)
            for parent_id, child_id, name in captures:
                parent_facts = facts[parent_id]
                if add_labels(
                    incoming[child_id], name, parent_facts.origins.get(name, [])
                ):
                    changed.add(child_id)
                if add_labels(
                    traversal_incoming[child_id],
                    name,
                    parent_facts.traversal_origins.get(name, []),
                ):
                    changed.add(child_id)
            if not changed:
                break
            for func in functions:
                if id(func) in changed:
                    fid = id(func)
                    facts[fid] = _FunctionSources(
                        func,
                        None,
                        incoming[fid],
                        traversal_incoming[fid],
                        import_bindings=self._import_bindings_for(func),
                        parser_factories=self._parser_factories_for(func),
                    )
        self._cache.update(facts)

    def for_function(self, func: ast.AST | None) -> _FunctionSources:
        self._index_local_calls()
        key = id(func)
        facts = self._cache.get(key)
        if facts is None:
            facts = _FunctionSources(
                func,
                self.module if func is None else None,
                import_bindings=self._import_bindings_for(func),
                parser_factories=self._parser_factories_for(func),
            )
            self._cache[key] = facts
        return facts

    def evidence(
        self,
        func: ast.AST | None,
        expr: ast.AST | None,
        *,
        sink: str,
        missing_guard: str,
        evidence_kind: str,
    ) -> dict[str, Any] | None:
        """Return a ``security_evidence`` packet, or None without a real source.

        The packet is deliberately free of file paths and line numbers: review
        decisions hash it into the finding context, so it must stay stable when
        lines shift or the file is analysed from a temporary snapshot. SARIF
        anchors these textual steps at the finding location.
        """
        if expr is None:
            return None
        facts = self.for_function(func)
        labels = facts.sources_in(expr)
        if not labels:
            return None
        labels = labels[:_MAX_SOURCES]
        path = [
            f"untrusted `{name}` from {facts.origins[name][0]}"
            for name in facts.derived_names_in(expr)[:_MAX_SOURCES]
        ]
        if not path:
            path = [f"untrusted input from {labels[0]}"]
        path.append(f"reaches {sink}")
        return {
            "evidence_kind": evidence_kind,
            "source": labels[0],
            "sources": labels,
            "sink": sink,
            "path": path,
            "guards_seen": [],
            "guards_missing": [missing_guard],
            "analysis_complete": False,
        }
