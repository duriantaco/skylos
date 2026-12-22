"""Request-taint sinks for TypeScript/JavaScript server handlers.

A bounded, single-file, intra-handler taint analysis. A handler is an Express,
Fastify, Hapi or Next.js pages-API function (``(req, res)``), a Koa or
``getServerSideProps`` function (``ctx``), a NestJS controller method with
``@Body()``/``@Query()``/``@Param()``/``@Headers()`` parameters, a Next.js
App Router ``route`` handler or a Remix ``loader``/``action``. A finding is
produced only when request data reaches:

* SQL query text: ``query``/``execute``/``raw``/``$queryRawUnsafe``/knex
  ``whereRaw``/TypeORM query-builder conditions (SKY-D211)
* ``child_process.exec``/``execSync`` command text (SKY-D212)
* ``fs`` paths, ``res.sendFile``/``res.download`` (SKY-D215)
* the host of an outgoing request: ``fetch``, axios, got, undici, ``http(s)``
  (SKY-D216)
* HTML sent in a response: Express ``res.send``, Koa ``ctx.body`` (SKY-D228)
* a redirect target (SKY-D230)
* a MongoDB/Mongoose query object or ``$where`` (SKY-D238)
* property names of a two-level write or an unguarded recursive merge
  (SKY-D510)

Taint follows local bindings in source order (a later plain assignment in the
same block replaces an earlier value), destructuring, string building and
string methods, ``path.join``/``resolve``, ``new URL``, ``JSON.parse`` and
same-file helper functions. Calls into other modules stop it. Sanitizers are
recognised by what they are, never by their name: numeric coercion, ``path``
module ``basename`` imported from ``path``, a same-file helper whose result
escapes ``<``, and guards whose failing branch returns or throws.

It also reports ``process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`` and
``rejectUnauthorized: false`` (SKY-D210), which need no source evidence.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from skylos.core.test_paths import is_test_source_file
from skylos.visitors.languages.typescript import cleaned_text, project_checks
from skylos.visitors.languages.typescript._helper_targets import runtime_invocation
from skylos.visitors.languages.typescript.child_process_shell import ShellProcessCalls
from skylos.visitors.languages.typescript.commonjs_exports import CommonJsExports
from skylos.visitors.languages.typescript.execa_shell import ExecaShellCalls
from skylos.visitors.languages.typescript.fetch_types import is_typeof_fetch_callee
from skylos.visitors.languages.typescript.server_actions import server_action_spec
from skylos.visitors.languages.typescript.js_module_names import JsModuleNames
from skylos.visitors.languages.typescript.local_helpers import declared_value
from skylos.visitors.languages.typescript.parameter_labels import (
    destructured_field,
    field_label,
    joined_label,
)
from skylos.visitors.languages.typescript.path_place import (
    NOWHERE,
    Place,
    names_one_entry,
    place_of,
    starts_the_path,
)
from skylos.visitors.languages.typescript.request_regex import (
    LOOKUP_FACT,
    REGEX_KIND,
    check_request_regex,
    looked_up,
    lookup_key,
    without_test_findings,
)

_MAX_NODES = 200_000
_MAX_LABEL = 80
_MAX_TAINT_DEPTH = 40
_MAX_SUMMARY_DEPTH = 3
_MAX_LEAF_DEPTH = 3
_TEMPLATE_SUBSTITUTION = "template_substitution"

TEXT = "text"
OBJECT = "object"
UPLOAD = "upload"

_CHILD_PROCESS_MODULES = frozenset({"child_process", "node:child_process"})
_EXEC_FUNCS = frozenset({"exec", "execSync"})
_PATH_MODULES = frozenset(
    {
        "path",
        "node:path",
        "path/posix",
        "node:path/posix",
        "path/win32",
        "node:path/win32",
        "upath",
        "pathe",
    }
)
_PATH_BUILDERS = frozenset({"join", "resolve", "normalize", "relative", "format"})
_PATH_NORMALIZERS = frozenset({"join", "resolve", "normalize"})
_REALPATH_CALLS = frozenset({"realpath", "realpathSync"})
_FS_MODULES = frozenset(
    {
        "fs",
        "node:fs",
        "fs/promises",
        "node:fs/promises",
        "fs-extra",
        "graceful-fs",
        "original-fs",
    }
)
_FS_PATH_FUNCS = frozenset(
    {
        "readFile",
        "readFileSync",
        "createReadStream",
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "createWriteStream",
        "unlink",
        "unlinkSync",
        "rm",
        "rmSync",
        "rmdir",
        "rmdirSync",
        "readdir",
        "readdirSync",
        "open",
        "openSync",
        "mkdir",
        "mkdirSync",
        "truncate",
        "truncateSync",
        "readJson",
        "readJSON",
        "readJsonSync",
        "writeJson",
        "writeJSON",
        "writeJsonSync",
        "outputFile",
        "outputFileSync",
        "outputJson",
        "outputJsonSync",
        "remove",
        "removeSync",
        "emptyDir",
        "emptyDirSync",
        "ensureFile",
        "ensureFileSync",
    }
)
_FS_TWO_PATH_FUNCS = frozenset(
    {
        "rename",
        "renameSync",
        "copyFile",
        "copyFileSync",
        "cp",
        "cpSync",
        "link",
        "linkSync",
        "symlink",
        "symlinkSync",
        "copy",
        "copySync",
        "move",
        "moveSync",
    }
)
_HTTP_VERBS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
_FETCH_MODULES = frozenset({"node-fetch", "cross-fetch", "isomorphic-fetch"})
_HTTP_CLIENT_MODULES = frozenset(
    {"axios", "got", "superagent", "request", "needle", "ky", "ky-universal"}
)
_NODE_HTTP_MODULES = frozenset({"http", "https", "node:http", "node:https"})
_URL_CONFIG_KEYS = ("url", "uri", "baseURL", "host", "hostname", "origin")
_REDIRECT_IMPORT_MODULES = frozenset(
    {
        "next/navigation",
        "@remix-run/node",
        "@remix-run/server-runtime",
        "@remix-run/cloudflare",
        "react-router",
        "@sveltejs/kit",
    }
)
_MATHJS_EVALUATORS = frozenset({"eval", "evaluate", "compile", "parse"})
_VM_MODULES = frozenset({"vm", "node:vm"})
_VM_CODE_FUNCS = frozenset(
    {"runInContext", "runInNewContext", "runInThisContext", "compileFunction"}
)
# Library evaluators that run attacker-chosen expressions. notevil and
# safe-eval are sandboxes with published escapes and no loop limit.
_LIBRARY_EVALUATORS = frozenset(
    {
        ("notevil", "eval"),
        ("notevil", "Function"),
        ("safe-eval", "default"),
        ("safe-eval", "*"),
        ("static-eval", "default"),
        ("static-eval", "*"),
    }
)
# Deserializers that rebuild functions from their input.
_UNSAFE_DESERIALIZERS = frozenset(
    {
        ("node-serialize", "unserialize"),
        ("serialize-to-js", "deserialize"),
        ("funcster", "deepDeserialize"),
    }
)
_XML_ENTITY_PARSERS = frozenset({"parseXml", "parseXmlString", "parseXmlAsync"})
_XML_ENTITY_MODULES = frozenset({"libxmljs", "libxmljs2"})
_MONGO_MODULES = frozenset(
    {
        "mongoose",
        "mongodb",
        "@nestjs/mongoose",
        "@typegoose/typegoose",
        "mongojs",
        "monk",
    }
)
_MONGO_FILTER_METHODS = frozenset(
    {
        "find",
        "findOne",
        "findOneAndUpdate",
        "findOneAndDelete",
        "findOneAndRemove",
        "findOneAndReplace",
        "updateOne",
        "updateMany",
        "update",
        "deleteOne",
        "deleteMany",
        "remove",
        "replaceOne",
        "countDocuments",
        "count",
        "exists",
        "where",
    }
)
_COLLECTION_NAME_RE = re.compile(r"(?:^|[a-z_])(?:[Cc]ollection|Col)$|^col$")
_ORM_OPTION_KEYS = frozenset(
    {"where", "select", "include", "relations", "order", "orderBy", "data"}
)
_MONGO_LOGICAL_KEYS = frozenset({"$and", "$or", "$nor"})
_NEST_MODULES = frozenset({"@nestjs/common", "routing-controllers"})
_NEST_SOURCE_DECORATORS = {
    "Body": OBJECT,
    "Query": OBJECT,
    "Param": TEXT,
    "Params": TEXT,
    "Headers": TEXT,
    "HostParam": TEXT,
    "UploadedFile": TEXT,
    "UploadedFiles": TEXT,
    "QueryParam": OBJECT,
    "QueryParams": OBJECT,
    "BodyParam": OBJECT,
    "HeaderParam": TEXT,
    "CookieParam": TEXT,
}
_NEST_REQUEST_DECORATORS = frozenset({"Req", "Request"})
_NEST_RESPONSE_DECORATORS = frozenset({"Res", "Response"})
_NEST_SANITIZING_PIPES = frozenset(
    {"ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe"}
)
_UNTYPED_DTO_NAMES = frozenset(
    {"Record", "Object", "Partial", "Array", "Map", "Readonly", "Any", "Express"}
)

# multer, formidable and express-fileupload pick these themselves.
_STORED_UPLOAD_FIELDS = frozenset(
    {"destination", "filename", "filepath", "newFilename", "path", "tempFilePath"}
)
_EXPRESS_FIELDS = {
    "body": OBJECT,
    "query": OBJECT,
    "params": TEXT,
    "headers": TEXT,
    "cookies": OBJECT,
    "signedCookies": OBJECT,
    "files": UPLOAD,
    "file": UPLOAD,
    "url": TEXT,
    "originalUrl": TEXT,
    "path": TEXT,
    "hostname": TEXT,
    "host": TEXT,
    "payload": OBJECT,
    "state": TEXT,
}
_STRING_QUERY_FRAMEWORKS = frozenset({"fastify", "hapi", "next-pages"})
_LONE_REQUEST = "express-helper"
_LONE_REQUEST_FIELDS = frozenset(
    {"body", "query", "params", "headers", "cookies", "signedCookies"}
)
_EXPRESS_ACCESSORS = frozenset({"get", "header", "param"})
_FETCH_FIELDS = frozenset(
    {"url", "nextUrl", "headers", "cookies", "body", "referrer", "geo", "ip"}
)
_FETCH_BODY_METHODS = {
    "json": OBJECT,
    "text": TEXT,
    "formData": TEXT,
    "arrayBuffer": TEXT,
    "blob": TEXT,
}
_KOA_REQUEST_FIELDS = {
    "body": OBJECT,
    "query": TEXT,
    "headers": TEXT,
    "header": TEXT,
    "url": TEXT,
    "href": TEXT,
    "path": TEXT,
    "querystring": TEXT,
    "search": TEXT,
    "files": UPLOAD,
    "host": TEXT,
    "hostname": TEXT,
    "origin": TEXT,
}
_KOA_CONTEXT_FIELDS = frozenset(
    {
        "query",
        "params",
        "headers",
        "header",
        "querystring",
        "url",
        "originalUrl",
        "href",
        "path",
        "search",
        "host",
        "hostname",
        "origin",
        "resolvedUrl",
    }
)
_REQUEST_PARAM_NAMES = frozenset({"req", "request"})
_CONTEXT_PARAM_NAMES = frozenset({"ctx", "context"})
_RESPONSE_NAMES = frozenset({"res", "response", "reply"})
_NESTED_REQUEST_NAMES = frozenset({"req", "request"})
_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "all", "use", "options", "head"}
)
_REQUEST_TYPE_RE = re.compile(
    r"\b(?:Request|FastifyRequest|IncomingMessage|NextApiRequest|NextRequest)\b"
)
_CONTEXT_TYPE_RE = re.compile(
    r"\b(?:Context|ParameterizedContext|RouterContext|GetServerSidePropsContext)\b"
)
_NEXT_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)app/(?:.+/)?route\.(?:[cm]?[jt]sx?)$", re.IGNORECASE
)
_NEXT_APP_PAGE_FILE_RE = re.compile(
    r"(?:^|/)app/(?:.+/)?(?:page|layout)\.(?:[cm]?[jt]sx?)$", re.IGNORECASE
)
_NEXT_ROUTE_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
_NEXT_PAGE_METADATA_EXPORTS = frozenset({"generateMetadata", "generateViewport"})
_NEXT_PAGE_FIELDS = frozenset({"params", "searchParams"})
_HONO_REQ_FIELDS = frozenset({"path", "url", "routePath", "raw"})
_GLOBAL_FETCH_HOSTS = frozenset({"globalThis", "window"})
_REMIX_HANDLERS = frozenset({"loader", "action"})

_STRING_METHODS = frozenset(
    {
        "trim",
        "trimStart",
        "trimEnd",
        "toLowerCase",
        "toUpperCase",
        "toLocaleLowerCase",
        "toLocaleUpperCase",
        "toString",
        "slice",
        "substring",
        "substr",
        "replace",
        "replaceAll",
        "concat",
        "padStart",
        "padEnd",
        "normalize",
        "at",
        "join",
        "split",
        "valueOf",
        "toJSON",
    }
)
_CONTAINER_GETTERS = frozenset({"get", "getAll", "values", "entries", "item"})
_IN_LIST_SAFE_KINDS = frozenset(
    {"sql", "cmd", "xss", "nosql", "redirect", "code", "deser", REGEX_KIND}
)
_NUMERIC_CALLS = frozenset(
    {"Number", "parseInt", "parseFloat", "Boolean", "BigInt", "isNaN", "isFinite"}
)
_COLLECTION_WRITERS = frozenset({"push", "unshift", "splice", "add", "fill"})
_PASSTHROUGH_CALLS = frozenset({"String", "decodeURIComponent", "decodeURI", "unescape"})
_GLOBAL_ENCODERS = {
    "encodeURIComponent": frozenset({"xss", "path", "cmd", "redirect", "ssrf"}),
    "encodeURI": frozenset({"xss"}),
    "escape": frozenset({"xss"}),
}
_HTML_TAG_RE = re.compile(r"<\s*[A-Za-z!/]")
_HTML_START_RE = re.compile(r"^\s*<")
_UNWRAP_TYPES = frozenset(
    {
        "parenthesized_expression",
        "await_expression",
        "as_expression",
        "non_null_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_FUNCTION_TYPES = frozenset(
    {
        "arrow_function",
        "function_expression",
        "function",
        "function_declaration",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_LOOP_TYPES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
)
_BLOCK_TYPES = frozenset({"statement_block", "program", "switch_case", "switch_default"})
_EXIT_TYPES = frozenset(
    {"return_statement", "throw_statement", "continue_statement", "break_statement"}
)
_SQL_TEXT_RE = re.compile(
    r"\bselect\b[\s\S]*\bfrom\b|\binsert\s+into\b|\bupdate\b[\s\S]*\bset\b"
    r"|\bdelete\s+from\b|\breplace\s+into\b|\bmerge\s+into\b"
    r"|\b(?:create|drop|alter|truncate)\s+(?:table|index|view|database|schema)\b"
    r"|\bwhere\b[\s\S]*(?:=|<|>|\blike\b|\bin\b|\bis\b|\bbetween\b)"
    r"|\border\s+by\b|\bgroup\s+by\b|\bunion\s+(?:all\s+)?select\b"
    r"|\bcall\s+\w+\s*\(|\bexec(?:ute)?\s+\w+",
    re.IGNORECASE,
)
_SQL_RAW_FRAGMENT_METHODS = frozenset(
    {
        "$queryRawUnsafe",
        "$executeRawUnsafe",
        "whereRaw",
        "orWhereRaw",
        "andWhereRaw",
        "havingRaw",
        "orHavingRaw",
        "orderByRaw",
        "groupByRaw",
        "joinRaw",
        "fromRaw",
    }
)
_SQL_TEXT_METHODS = frozenset(
    {
        "query",
        "execute",
        "exec",
        "prepare",
        "all",
        "get",
        "run",
        "each",
        "raw",
        "unsafe",
        "literal",
    }
)
_QUERY_BUILDER_METHODS = frozenset(
    {
        "where",
        "andWhere",
        "orWhere",
        "having",
        "andHaving",
        "orHaving",
        "orderBy",
        "addOrderBy",
        "groupBy",
        "addGroupBy",
    }
)
_SOURCE_HINT_RE = re.compile(
    rb"\b(?:req|request|ctx|context|searchParams|hono|procedure|publicProcedure|protectedProcedure)\b|@sveltejs/kit|@trpc/server"
    rb"|@(?:Body|Query|Param|Params|Headers|Req|Request"
    rb"|UploadedFiles?|HostParam|QueryParams?|BodyParam|HeaderParam|CookieParam)\b"
    rb"|\b(?:loader|action)\b"
    rb"|\}\s*:\s*(?:Request|FastifyRequest)\b"
)
_TRPC_HANDLER_METHODS = {"query", "mutation", "subscription"}
_TRPC_HANDLER_HINT = re.compile(rb"\.\s*(?:query|mutation|subscription)\s*\(")
_WS_HANDLER_HINT = re.compile(rb"\.\s*(?:on|once|addEventListener)\s*\(")
_GQL_RESOLVER_HINT = re.compile(rb"\b(?:Query|Mutation|Subscription)['\"]?\s*:")
_WS_SERVER_CONSTRUCTORS = frozenset(
    {
        ("ws", "Server"),
        ("ws", "WebSocketServer"),
        ("socket.io", "Server"),
    }
)
_WS_CLIENT_CONSTRUCTORS = frozenset(
    {
        ("ws", "default"),
        ("ws", "WebSocket"),
        ("isomorphic-ws", "default"),
        ("partysocket", "default"),
        ("partysocket", "PartySocket"),
        ("reconnecting-websocket", "default"),
    }
)
_WS_CLIENT_FACTORIES = frozenset({("socket.io-client", "io"), ("socket.io-client", "default")})
_WS_MESSAGE_METHODS = frozenset({"on", "once", "addEventListener"})
_WS_CONNECTION_METHODS = frozenset({"on", "once"})
_GQL_SERVER_CONSTRUCTORS = frozenset(
    (module, "ApolloServer") for module in ("@apollo/server", "apollo-server", "apollo-server-express")
)
_GQL_SCHEMA_FACTORIES = frozenset(
    {
        ("graphql-yoga", "createSchema"),
        ("graphql-tools", "makeExecutableSchema"),
        ("@graphql-tools/schema", "makeExecutableSchema"),
    }
)
_GQL_ROOT_KEYS = frozenset({"Query", "Mutation", "Subscription"})
_WS_EVENT_FRAMEWORK = "websocket-event"
_SOURCE_ONLY_FIELDS = {
    _WS_EVENT_FRAMEWORK: {"data"},
    "trpc": {"input"},
    "next-page": _NEXT_PAGE_FIELDS,
}
_EXTRA_SOURCE_FIELDS = {
    "svelte-event": {"url", "params", "cookies", "request"},
    "fetch": _FETCH_FIELDS,
}
_TRPC_PROCEDURE = "procedure"
_TRPC_INITIALIZER = "initializer"
_TRPC_BUILDER_STEPS = {
    _TRPC_INITIALIZER: {
        "context": _TRPC_INITIALIZER,
        "meta": _TRPC_INITIALIZER,
        "create": "router",
    },
    _TRPC_PROCEDURE: dict.fromkeys(("input", "output", "use", "meta"), _TRPC_PROCEDURE),
}
_HOST_CHECK_RE = re.compile(r"\.(?:hostname|host|origin)\b")
_HOST_COMPARE_RE = re.compile(
    r"\.(?:some|every|find|findIndex)\s*\(\s*(?:\(?[\w$,\s]*\)?\s*=>|function\b)"
    r"[\s\S]*(?:===|==|\.endsWith\s*\(|\.startsWith\s*\()"
)
_TLS_ENV = "NODE_TLS_REJECT_UNAUTHORIZED"
_REJECT_UNAUTHORIZED = "rejectUnauthorized"
_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass(frozen=True)
class _Taint:
    label: str
    shape: str


@dataclass
class _Fact:
    subject: str
    kind: str
    guard_end: int
    data: Any = None


@dataclass
class _Event:
    pos: int
    node: Any
    value: Any
    mode: str


@dataclass
class _HandlerSpec:
    func: Any
    framework: str
    request_names: dict[str, str] = field(default_factory=dict)
    response_names: set[str] = field(default_factory=set)
    seeded: dict[str, _Taint] = field(default_factory=dict)


@dataclass
class RequestTaintResult:
    findings: list[dict[str, Any]]
    safe_sink_lines: dict[str, set[int]]


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _unwrap(node):
    while node is not None and node.type in _UNWRAP_TYPES:
        inner = None
        for child in node.named_children:
            if child.type not in {"type_annotation", "type_identifier", "comment"}:
                inner = child
                break
        if inner is None:
            break
        node = inner
    return node


def _iter_nodes(root):
    stack = [root]
    count = 0
    while stack:
        node = stack.pop()
        count += 1
        if count > _MAX_NODES:
            return
        yield node
        stack.extend(reversed(node.children))


def _contains(outer, inner) -> bool:
    return (
        outer is not None
        and outer.start_byte <= inner.start_byte
        and inner.end_byte <= outer.end_byte
    )


def _string_value(source: bytes, node) -> str | None:
    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "string":
        return _text(source, node)[1:-1]
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        return _text(source, node)[1:-1]
    return None


def _member_path(source: bytes, node) -> list[str] | None:
    """Return ['req', 'params', 'x'] for req.params.x / req['params'].x."""
    parts: list[str] = []
    node = _unwrap(node)
    while node is not None:
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is None:
                return None
            parts.append(_text(source, prop))
            node = _unwrap(node.child_by_field_name("object"))
        elif node.type == "subscript_expression":
            index = node.child_by_field_name("index")
            value = None
            if index is not None:
                value = _string_value(source, index)
            if value is None:
                value = "*"
            parts.append(value)
            node = _unwrap(node.child_by_field_name("object"))
        elif node.type in {"identifier", "this"}:
            parts.append(_text(source, node))
            parts.reverse()
            return parts
        else:
            return None
    return None


def _chain_root(source: bytes, node):
    """The identifier a call/member chain starts from: ``res`` for
    ``res.status(404).type('txt')``."""
    node = _unwrap(node)
    depth = 0
    while node is not None and depth < 32:
        depth += 1
        if node.type in {"identifier", "this"}:
            return node
        if node.type in {"member_expression", "subscript_expression"}:
            node = _unwrap(node.child_by_field_name("object"))
        elif node.type == "call_expression":
            node = _unwrap(node.child_by_field_name("function"))
        else:
            return None
    return None


def _chain_calls(source: bytes, node) -> list[tuple[str, list]]:
    calls: list[tuple[str, list]] = []
    node = _unwrap(node)
    depth = 0
    while node is not None and depth < 32:
        depth += 1
        if node.type == "call_expression":
            callee = _unwrap(node.child_by_field_name("function"))
            if callee is not None and callee.type == "member_expression":
                prop = callee.child_by_field_name("property")
                if prop is not None:
                    calls.append((_text(source, prop), _call_args(node)))
            node = callee
        elif node.type in {"member_expression", "subscript_expression"}:
            node = _unwrap(node.child_by_field_name("object"))
        else:
            break
    return calls


def _callee_last_name(source: bytes, callee) -> str | None:
    callee = _unwrap(callee)
    if callee is None:
        return None
    if callee.type == "identifier":
        return _text(source, callee)
    if callee.type == "member_expression":
        prop = callee.child_by_field_name("property")
        if prop is not None:
            return _text(source, prop)
    return None


def _call_args(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None or args.type != "arguments":
        return []
    return [c for c in args.named_children if c.type != "comment"]


def _pattern_names(source: bytes, pattern) -> list[str]:
    names: list[str] = []
    for node in _iter_nodes(pattern):
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            parent = node.parent
            if (
                parent is not None
                and parent.type in {"assignment_pattern", "object_assignment_pattern"}
                and parent.child_by_field_name("right") == node
            ):
                continue
            names.append(_text(source, node))
    return names


def _param_nodes(func) -> list:
    params = func.child_by_field_name("parameters")
    if params is None:
        single = func.child_by_field_name("parameter")
        if single is not None:
            return [single]
        return []
    return [c for c in params.named_children if c.type != "comment"]


def _param_pattern(param):
    if param.type in {"identifier", "object_pattern", "array_pattern"}:
        return param
    return param.child_by_field_name("pattern")


def _param_name_and_type(source: bytes, param) -> tuple[str | None, str]:
    if param.type == "identifier":
        return _text(source, param), ""
    pattern = param.child_by_field_name("pattern")
    type_node = param.child_by_field_name("type")
    type_text = ""
    if type_node is not None:
        type_text = _text(source, type_node)
    if pattern is not None and pattern.type == "identifier":
        return _text(source, pattern), type_text
    return None, type_text


def _is_route_callback(source: bytes, func) -> bool:
    parent = func.parent
    if parent is None or parent.type != "arguments":
        return False
    call = parent.parent
    if call is None or call.type != "call_expression":
        return False
    return _callee_last_name(source, call.child_by_field_name("function")) in (
        _ROUTE_METHODS
    )


def _function_name(source: bytes, func) -> str | None:
    name = func.child_by_field_name("name")
    if name is not None:
        return _text(source, name)
    parent = func.parent
    if parent is not None and parent.type == "variable_declarator":
        declared = parent.child_by_field_name("name")
        if declared is not None and declared.type == "identifier":
            return _text(source, declared)
    return None


def _is_exported(func) -> bool:
    node = func.parent
    depth = 0
    while node is not None and depth < 4:
        depth += 1
        if node.type == "export_statement":
            return True
        if node.type not in {"variable_declarator", "lexical_declaration"}:
            return False
        node = node.parent
    return False


def _label(source: bytes, node, prefix: str = "request data") -> str:
    text = " ".join(_text(source, node).split())
    if len(text) > _MAX_LABEL:
        text = text[:_MAX_LABEL] + "..."
    return f"{prefix} `{text}`"


def _subject(source: bytes, node) -> str:
    node = _unwrap(node)
    if node is None:
        return ""
    return re.sub(r"\s+|!(?=[.\[)])", "", _text(source, node)).replace("?.", ".")


def _join(left: _Taint | None, right: _Taint | None) -> _Taint | None:
    if left is None:
        return right
    if right is None:
        return left
    label = joined_label(left.label, right.label)
    if left.shape == OBJECT or right.shape == OBJECT:
        return _Taint(label, OBJECT)
    return _Taint(label, left.shape)


def _as_text(taint: _Taint | None) -> _Taint | None:
    if taint is None:
        return None
    return _Taint(taint.label, TEXT)


def _member_name(source: bytes, node) -> str | None:
    prop = node.child_by_field_name("property")
    return None if prop is None else _text(source, prop)


def _upload_part(taint: _Taint, name: str | None, kind: str) -> _Taint | None:
    """``req.file.path`` is where the server put the upload. The client cannot
    steer it to another file, though it may still hold part of a file name."""
    if taint.shape != UPLOAD or name not in _STORED_UPLOAD_FIELDS:
        return taint
    return None if kind == "path" else _as_text(taint)


def is_stored_upload(taint: _Taint, field: str | None, kind: str) -> bool:
    return _upload_part(taint, field, kind) is None


def _always_exits(node) -> bool:
    if node is None:
        return False
    if node.type in _EXIT_TYPES:
        return True
    if node.type == "statement_block":
        return any(_always_exits(child) for child in node.named_children)
    if node.type == "else_clause":
        return any(_always_exits(child) for child in node.named_children)
    if node.type == "if_statement":
        alternative = node.child_by_field_name("alternative")
        return _always_exits(node.child_by_field_name("consequence")) and (
            _always_exits(alternative)
        )
    return False


def _strict_regex(pattern: str, flags: str) -> bool:
    """An anchored allowlist regex (``^[\\w-]+$``, ``^\\d+$``) whose matches
    cannot hold a quote, space, slash, dot or newline."""
    if "m" in flags:
        return False
    if not (pattern.startswith("^") and pattern.endswith("$")) or pattern.endswith("\\$"):
        return False
    body = pattern[1:-1]
    if not body or "|" in body:
        return False
    body = re.sub(r"\\[dw]|\\-|\\_", "", body)
    return re.fullmatch(r"[A-Za-z0-9_\-\[\]+*?{},()]*", body) is not None


class _FileContext:
    def __init__(self, source: bytes, root, file_path: str | os.PathLike[str]):
        self.source = source
        self.root = root
        self.file_path = os.fspath(file_path).replace("\\", "/")
        self.imports: dict[str, tuple[str, str]] = {}
        self.declarations: dict[str, int] = {}
        self.functions: dict[str, Any] = {}
        self.const_values: dict[str, Any] = {}
        self.assigned: dict[str, list] = {}
        self.mutated: dict[str, list] = {}
        self.extended: dict[str, list] = {}
        self.axios_instances: set[str] = set()
        self.http_service_props: set[str] = set()
        self.mongo = False
        self.mongo_sanitized = False
        self.nest = False
        self.next_route_file = bool(_NEXT_ROUTE_FILE_RE.search(self.file_path))
        self.next_page_file = bool(_NEXT_APP_PAGE_FILE_RE.search(self.file_path))
        self.cp_names = _ChildProcessNames()
        self.function_nodes: list = []
        self.summary_memo: dict[tuple, str | None] = {}
        self.merge_memo: dict[int, bool] = {}
        self.summary_active: set[int] = set()
        self.check_memo: dict[tuple, dict] = {}
        self._collect()
        self.shell_process_calls = (
            ShellProcessCalls(source, root) if b"child_process" in source else None
        )
        self.execa_shell_calls = (
            ExecaShellCalls(source, root)
            if (b"execa" in source or b"cross-spawn" in source)
            else None
        )

    @cached_property
    def module_names(self) -> JsModuleNames:
        from .danger import js_bindings

        return JsModuleNames(self.source, js_bindings(self.root, self.source))

    @cached_property
    def commonjs(self) -> CommonJsExports:
        return CommonJsExports(self.module_names)

    @cached_property
    def helper_sinks(self):
        from .helper_sinks import HelperSinkAnalysis

        return HelperSinkAnalysis(self.file_path)

    @cached_property
    def imports_template_engine(self) -> bool:
        return any(module in _SSTI_MODULES for module, _ in self.imports.values())

    @cached_property
    def graphql_resolver_maps(self) -> set[int]:
        return _graphql_registrations(self)

    @cached_property
    def next_page_exported_locals(self) -> set[str]:
        return _next_page_exported_locals(self.root, self.source)

    def _declare(self, name: str) -> None:
        self.declarations[name] = self.declarations.get(name, 0) + 1

    def _collect(self) -> None:
        source = self.source
        candidate_functions: dict[str, Any] = {}
        candidate_consts: dict[str, Any] = {}
        for node in _iter_nodes(self.root):
            kind = node.type
            if kind in _FUNCTION_TYPES:
                self.function_nodes.append(node)
            if kind in {"import_statement", "variable_declarator"}:
                self.cp_names.visit(source, node)
            if kind == "import_statement":
                self._import(node)
            elif kind == "variable_declarator":
                name = node.child_by_field_name("name")
                value = _unwrap(node.child_by_field_name("value"))
                if name is None:
                    continue
                for bound in _pattern_names(source, name):
                    self._declare(bound)
                if value is not None:
                    self._require(name, value)
                if name.type == "identifier":
                    bound = _text(source, name)
                    if value is not None and value.type in {
                        "arrow_function",
                        "function_expression",
                        "function",
                    }:
                        candidate_functions[bound] = value
                    parent = node.parent
                    if (
                        value is not None
                        and parent is not None
                        and parent.type == "lexical_declaration"
                        and _text(source, parent).startswith("const")
                    ):
                        candidate_consts[bound] = value
                    if value is not None and self._is_axios_create(value):
                        self.axios_instances.add(bound)
            elif kind in {"function_declaration", "generator_function_declaration"}:
                name = node.child_by_field_name("name")
                if name is not None:
                    bound = _text(source, name)
                    self._declare(bound)
                    candidate_functions[bound] = node
            elif kind in {"class_declaration", "class"}:
                name = node.child_by_field_name("name")
                if name is not None:
                    self._declare(_text(source, name))
            elif kind in {"required_parameter", "optional_parameter"}:
                pattern = node.child_by_field_name("pattern")
                if pattern is not None:
                    for bound in _pattern_names(source, pattern):
                        self._declare(bound)
                type_node = node.child_by_field_name("type")
                if (
                    pattern is not None
                    and pattern.type == "identifier"
                    and type_node is not None
                    and re.search(r"\bHttpService\b", _text(source, type_node))
                ):
                    self.http_service_props.add(_text(source, pattern))
            elif kind in {"formal_parameters"}:
                for child in node.named_children:
                    if child.type in {"identifier", "object_pattern", "array_pattern"}:
                        for bound in _pattern_names(source, child):
                            self._declare(bound)
            elif kind == "arrow_function":
                single = node.child_by_field_name("parameter")
                if single is not None:
                    self._declare(_text(source, single))
            elif kind == "catch_clause":
                param = node.child_by_field_name("parameter")
                if param is not None:
                    for bound in _pattern_names(source, param):
                        self._declare(bound)
            elif kind in {"assignment_expression", "augmented_assignment_expression"}:
                left = _unwrap(node.child_by_field_name("left"))
                if left is not None and left.type == "identifier":
                    self.assigned.setdefault(_text(source, left), []).append(left)
                elif left is not None and left.type in {
                    "member_expression",
                    "subscript_expression",
                }:
                    root = _chain_root(source, left)
                    if root is not None:
                        self.mutated.setdefault(_text(source, root), []).append(root)
            elif kind == "call_expression":
                self._call_facts(node)
        for name, value in candidate_functions.items():
            if self.declarations.get(name, 0) == 1 and name not in self.assigned:
                self.functions[name] = value
        for name, value in candidate_consts.items():
            if self.declarations.get(name, 0) == 1:
                self.const_values[name] = value
        text = source.decode("utf-8", "replace")
        if re.search(r"sanitizeFilter['\"]?\s*[,:]\s*true", text):
            self.mongo_sanitized = True

    def _import(self, node) -> None:
        source_node = node.child_by_field_name("source")
        module = None
        if source_node is not None:
            module = _string_value(self.source, source_node)
        if module is None:
            for child in node.named_children:
                if child.type == "import_require_clause":
                    self._import_require(child)
            return
        if module in _MONGO_MODULES:
            self.mongo = True
        if module in _NEST_MODULES:
            self.nest = True
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for child in clause.named_children:
                if child.type == "identifier":
                    self._bind_import(_text(self.source, child), module, "default")
                elif child.type == "namespace_import":
                    for sub in child.named_children:
                        if sub.type == "identifier":
                            self._bind_import(_text(self.source, sub), module, "*")
                elif child.type == "named_imports":
                    for spec in child.named_children:
                        if spec.type != "import_specifier":
                            continue
                        imported = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or imported
                        if imported is None or alias is None:
                            continue
                        self._bind_import(
                            _text(self.source, alias),
                            module,
                            _text(self.source, imported),
                        )

    def _import_require(self, node) -> None:
        name = None
        module = None
        for child in node.named_children:
            if child.type == "identifier":
                name = _text(self.source, child)
            elif child.type == "string":
                module = _string_value(self.source, child)
        if name and module:
            self._bind_import(name, module, "*")
            if module in _MONGO_MODULES:
                self.mongo = True

    def _bind_import(self, local: str, module: str, imported: str) -> None:
        self.imports[local] = (module, imported)
        self._declare(local)

    def _require_module(self, node) -> tuple[str | None, list[str]]:
        node = _unwrap(node)
        members: list[str] = []
        while node is not None and node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is None:
                return None, []
            members.append(_text(self.source, prop))
            node = _unwrap(node.child_by_field_name("object"))
        if node is None or node.type != "call_expression":
            return None, []
        callee = node.child_by_field_name("function")
        if callee is None or _text(self.source, callee) != "require":
            return None, []
        args = _call_args(node)
        if not args:
            return None, []
        members.reverse()
        return _string_value(self.source, args[0]), members

    def _require(self, name, value) -> None:
        module, members = self._require_module(value)
        if module is None:
            return
        if module in _MONGO_MODULES:
            self.mongo = True
        if module in _NEST_MODULES:
            self.nest = True
        imported = "*"
        if members:
            imported = members[0]
        if name.type == "identifier":
            self.imports[_text(self.source, name)] = (module, imported)
            return
        if name.type != "object_pattern" or members:
            return
        for child in name.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                local = _text(self.source, child)
                self.imports[local] = (module, local)
            elif child.type == "pair_pattern":
                key = child.child_by_field_name("key")
                val = child.child_by_field_name("value")
                if key is not None and val is not None and val.type == "identifier":
                    self.imports[_text(self.source, val)] = (
                        module,
                        _text(self.source, key),
                    )

    def _is_axios_create(self, value) -> bool:
        value = _unwrap(value)
        if value is None or value.type != "call_expression":
            return False
        callee = _unwrap(value.child_by_field_name("function"))
        path = _member_path(self.source, callee)
        if path is None or len(path) != 2 or path[1] != "create":
            return False
        return self.imports.get(path[0]) in {("axios", "default"), ("axios", "*")}

    def _call_facts(self, node) -> None:
        callee = _unwrap(node.child_by_field_name("function"))
        if callee is None:
            return
        path = _member_path(self.source, callee)
        if path is None:
            return
        text = ".".join(path)
        self._extension(path, callee, _call_args(node))
        if text == "mongoose.set":
            args = _call_args(node)
            if (
                len(args) >= 2
                and _string_value(self.source, args[0]) == "sanitizeFilter"
                and _unwrap(args[1]) is not None
                and _unwrap(args[1]).type == "true"
            ):
                self.mongo_sanitized = True
        if len(path) == 1 and self.imports.get(path[0], ("", ""))[0] == (
            "express-mongo-sanitize"
        ):
            self.mongo_sanitized = True

    def _extension(self, path: list[str], callee, args: list) -> None:
        """``KNOWN.push(value)``, ``KNOWN.add(value)`` and ``Object.assign(KNOWN,
        value)`` put text in a collection that its declaration does not show."""
        if path in (["Object", "assign"], ["Object", "defineProperty"]):
            target = _unwrap(args[0]) if len(args) > 1 else None
            if target is not None and target.type == "identifier":
                self.extended.setdefault(self._name_of(target), []).append(target)
        elif len(path) == 2 and path[1] in _COLLECTION_WRITERS:
            if any(_string_value(self.source, argument) is None for argument in args):
                root = _chain_root(self.source, callee)
                self.extended.setdefault(path[0], []).append(root)

    def module_of(self, ident) -> str | None:
        """The module an identifier stands for where it is used."""
        binding = self.named_import(ident)
        if binding is None or binding[1] not in {"default", "*"}:
            return None
        return binding[0]

    def named_import(self, ident) -> tuple[str, str] | None:
        name = self._name_of(ident)
        if self.declarations.get(name, 0) > 1 and name in self.imports:
            return self.module_names.import_binding(ident)
        return self.imports.get(name)

    def is_global(self, ident) -> bool:
        name = self._name_of(ident)
        if name in self.declarations:
            return self.module_names.is_global_at(ident)
        return name not in self.assigned

    def is_touched(self, ident, *writes: dict[str, list]) -> bool:
        """One of ``writes`` may reach the variable an identifier refers to."""
        name = self._name_of(ident)
        sites = [site for table in writes for site in table.get(name, ())]
        if self.declarations.get(name, 0) <= 1:
            return bool(sites)
        return any(self.module_names.is_same_binding(site, ident) for site in sites)

    def function_at(self, ident):
        """The same-file function an identifier calls."""
        name = self._name_of(ident)
        if self.declarations.get(name, 0) <= 1:
            return self.functions.get(name)
        declared = declared_value(self.module_names, ident)
        is_function = declared is not None and declared.type in _FUNCTION_TYPES
        return declared if is_function else None

    def constant_at(self, ident):
        """The value of the ``const`` an identifier refers to."""
        name = self._name_of(ident)
        if self.declarations.get(name, 0) <= 1:
            return self.const_values.get(name)
        found = self.module_names.binding(ident)
        return found[1] if found is not None and found[0] == "const" else None

    def _name_of(self, ident) -> str:
        return "" if ident is None else _text(self.source, ident)

    def is_exec_call(self, call) -> bool:
        if not self.cp_names.is_exec_call(self.source, call):
            return False
        root = _chain_root(self.source, call.child_by_field_name("function"))
        name = self._name_of(root)
        if self.declarations.get(name, 0) <= 1:
            return True
        return self.module_names.import_binding(root) is not None

    def object_method(self, ident, method: str):
        """The function a same-file ``const owner = { method: (x) => ... }``
        object holds, so a local look-alike of a library sanitizer is followed
        instead of trusted."""
        if self.is_touched(ident, self.mutated, self.assigned):
            return None
        value = _unwrap(self.constant_at(ident))
        if value is None or value.type != "object":
            return None
        for child in value.named_children:
            if child.type == "method_definition":
                name = child.child_by_field_name("name")
                if name is not None and _text(self.source, name) == method:
                    return child
            elif child.type == "pair":
                key = child.child_by_field_name("key")
                function = _unwrap(child.child_by_field_name("value"))
                if (
                    key is not None
                    and _text(self.source, key).strip("'\"") == method
                    and function is not None
                    and function.type in {"arrow_function", "function_expression", "function"}
                ):
                    return function
        return None

    def is_path_module(self, node) -> bool:
        """``path``, ``path.posix`` or ``path.win32``."""
        node = _unwrap(node)
        if node is not None and node.type == "member_expression":
            variant = _text(self.source, node.child_by_field_name("property"))
            if variant not in {"posix", "win32"}:
                return False
            node = _unwrap(node.child_by_field_name("object"))
        if node is None or node.type != "identifier":
            return False
        return self.module_of(node) in _PATH_MODULES

    def path_member(self, node) -> str | None:
        """``resolve`` for ``path.resolve`` and for a ``resolve`` imported
        from ``path``."""
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            binding = self.named_import(node)
            from_path = binding is not None and binding[0] in _PATH_MODULES
            return binding[1] if from_path else None
        if node.type != "member_expression" or not self.is_path_module(
            node.child_by_field_name("object")
        ):
            return None
        return _text(self.source, node.child_by_field_name("property"))

    def path_method(self, call) -> str | None:
        """``resolve`` for the call ``path.resolve(...)``."""
        call = _unwrap(call)
        if call is None or call.type != "call_expression":
            return None
        return self.path_member(call.child_by_field_name("function"))

    def fs_member(self, node) -> str | None:
        """``readFile`` for ``fs.readFile``, ``fs.promises.readFile`` and for a
        ``readFile`` imported from ``fs/promises``."""
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            binding = self.named_import(node)
            from_fs = binding is not None and binding[0] in _FS_MODULES
            return binding[1] if from_fs else None
        if node.type != "member_expression":
            return None
        is_fs = self._is_fs_module(_unwrap(node.child_by_field_name("object")))
        return _text(self.source, node.child_by_field_name("property")) if is_fs else None

    def _is_fs_module(self, node) -> bool:
        """``fs``, ``fs.promises``, or ``promises`` imported from ``fs``."""
        path = _member_path(self.source, node) if node is not None else None
        root = _chain_root(self.source, node) if path else None
        if root is None or path[1:] not in ([], ["promises"]):
            return False
        if self.module_of(root) in _FS_MODULES:
            return True
        binding = self.named_import(root) if len(path) == 1 else None
        if binding is None:
            return False
        return binding[0] in _FS_MODULES and binding[1] == "promises"

    def is_realpath(self, call) -> bool:
        call = _unwrap(call)
        if call is None or call.type != "call_expression" or not _call_args(call):
            return False
        return self.fs_member(call.child_by_field_name("function")) in _REALPATH_CALLS

    def same_file(self, call):
        """``file`` of ``path.resolve(file)`` and ``fs.realpathSync(file)``,
        which only spell the path of that file in another way."""
        call = _unwrap(call)
        if self.is_realpath(call):
            return _unwrap(_call_args(call)[0])
        if self.path_method(call) not in _PATH_NORMALIZERS:
            return None
        args = _call_args(call)
        return _unwrap(args[0]) if len(args) == 1 else None

    def separator_prefix(self, node) -> bool:
        """The prefix provably ends with ``/`` or ``\\`` and is more than
        separators: ``'/srv/files2/x'.startsWith('/srv/files')`` is true."""
        whole = self.const_string(node)
        if whole is not None and whole.strip("/\\") == "":
            return False
        if self._is_path_separator(node, 0):
            return False
        return self._ends_with_separator(node, 0)

    def _is_path_separator(self, node, depth: int) -> bool:
        node = _unwrap(node)
        if node is None or depth > 6:
            return False
        if self.path_member(node) == "sep":
            return True
        if node.type != "identifier" or self.is_touched(node, self.assigned):
            return False
        return self._is_path_separator(self.constant_at(node), depth + 1)

    def _ends_with_separator(self, node, depth: int) -> bool:
        node = _unwrap(node)
        if node is None or depth > 6:
            return False
        value = _string_value(self.source, node)
        if value is not None:
            return value.endswith(("/", "\\"))
        if self.path_member(node) == "sep":
            return True
        if node.type == "identifier":
            if self.is_touched(node, self.assigned):
                return False
            bound = self.constant_at(node)
            if bound is None:
                return False
            return self._ends_with_separator(bound, depth + 1)
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is None or _text(self.source, operator) != "+":
                return False
            return self._ends_with_separator(node.child_by_field_name("right"), depth + 1)
        if node.type == "template_string":
            parts = [child for child in node.named_children if child.type != "comment"]
            text = _text(self.source, node)
            if not parts or parts[-1].type != "template_substitution":
                return text.endswith(("/`", "\\\\`"))
            if not text.endswith("}`"):
                return False
            inner = [child for child in parts[-1].named_children if child.type != "comment"]
            return len(inner) == 1 and self._ends_with_separator(inner[0], depth + 1)
        if self.path_method(node) in {"join", "normalize"} and _call_args(node):
            return self._ends_with_separator(_call_args(node)[-1], depth + 1)
        return False

    def string_list(self, node, depth: int = 0) -> frozenset[str] | None:
        node = _unwrap(node)
        if node is None or depth > 3:
            return None
        if node.type == "array":
            values = []
            for child in node.named_children:
                if child.type == "comment":
                    continue
                value = _string_value(self.source, child)
                if value is None:
                    return None
                values.append(value)
            return frozenset(values)
        if node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args = _call_args(node)
            if ctor is not None and _text(self.source, ctor) == "Set" and len(args) == 1:
                return self.string_list(args[0], depth + 1)
            return None
        if node.type == "identifier":
            if self.is_touched(node, self.mutated, self.assigned, self.extended):
                return None
            value = self.constant_at(node)
            if value is None:
                return None
            return self.string_list(value, depth + 1)
        return None

    def const_string(self, node, depth: int = 0) -> str | None:
        node = _unwrap(node)
        if node is None or depth > 4:
            return None
        value = _string_value(self.source, node)
        if value is not None:
            return value
        if node.type == "identifier":
            if self.is_touched(node, self.assigned):
                return None
            bound = self.constant_at(node)
            if bound is None:
                return None
            return self.const_string(bound, depth + 1)
        return None


class _ChildProcessNames:
    def __init__(self):
        self.functions: set[str] = set()
        self.modules: set[str] = set()

    def visit(self, source: bytes, node) -> None:
        if node.type == "import_statement":
            self._import(source, node)
        elif node.type == "variable_declarator":
            self._require(source, node)

    def _import(self, source: bytes, node) -> None:
        module_node = node.child_by_field_name("source")
        if module_node is None or _string_value(source, module_node) not in (
            _CHILD_PROCESS_MODULES
        ):
            return
        for sub in _iter_nodes(node):
            if sub.type == "import_specifier":
                name = sub.child_by_field_name("name")
                alias = sub.child_by_field_name("alias")
                if name is not None and _text(source, name) in _EXEC_FUNCS:
                    self.functions.add(_text(source, alias or name))
            elif sub.type == "namespace_import":
                for child in sub.named_children:
                    if child.type == "identifier":
                        self.modules.add(_text(source, child))
            elif sub.type == "import_clause":
                for child in sub.named_children:
                    if child.type == "identifier":
                        self.modules.add(_text(source, child))

    def _require(self, source: bytes, node) -> None:
        value = _unwrap(node.child_by_field_name("value"))
        name = node.child_by_field_name("name")
        if (
            value is not None
            and name is not None
            and name.type == "identifier"
            and value.type == "member_expression"
        ):
            # ``const exec = require('child_process').exec``
            prop = value.child_by_field_name("property")
            if (
                prop is not None
                and _text(source, prop) in _EXEC_FUNCS
                and _is_child_process_require(
                    source, _unwrap(value.child_by_field_name("object"))
                )
            ):
                self.functions.add(_text(source, name))
            return
        if value is None or name is None or not _is_child_process_require(
            source, value
        ):
            return
        if name.type == "identifier":
            self.modules.add(_text(source, name))
        elif name.type == "object_pattern":
            for child in name.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    if _text(source, child) in _EXEC_FUNCS:
                        self.functions.add(_text(source, child))
                elif child.type == "pair_pattern":
                    key = child.child_by_field_name("key")
                    val = child.child_by_field_name("value")
                    if (
                        key is not None
                        and val is not None
                        and _text(source, key) in _EXEC_FUNCS
                        and val.type == "identifier"
                    ):
                        self.functions.add(_text(source, val))

    def is_exec_call(self, source: bytes, call) -> bool:
        callee = _unwrap(call.child_by_field_name("function"))
        if callee is None:
            return False
        if callee.type == "identifier":
            return _text(source, callee) in self.functions
        if callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            obj = _unwrap(callee.child_by_field_name("object"))
            if prop is None or obj is None or _text(source, prop) not in _EXEC_FUNCS:
                return False
            if obj.type == "identifier":
                return _text(source, obj) in self.modules
            return _is_child_process_require(source, obj)
        return False


def _is_child_process_require(source: bytes, node) -> bool:
    if node is None or node.type != "call_expression":
        return False
    callee = node.child_by_field_name("function")
    if callee is None or _text(source, callee) != "require":
        return False
    args = _call_args(node)
    return bool(args) and _string_value(source, args[0]) in _CHILD_PROCESS_MODULES


def _has_html_literal(source: bytes, node) -> bool:
    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "template_string":
        for child in node.named_children:
            if child.type == "string_fragment" and _HTML_TAG_RE.search(
                _text(source, child)
            ):
                return True
        return False
    if node.type == "string":
        return bool(_HTML_TAG_RE.search(_text(source, node)))
    if node.type == "binary_expression":
        return _has_html_literal(
            source, node.child_by_field_name("left")
        ) or _has_html_literal(source, node.child_by_field_name("right"))
    return False


def _object_value(source: bytes, node, key: str):
    node = _unwrap(node)
    if node is None or node.type != "object":
        return None
    for child in node.named_children:
        if child.type == "pair":
            k = child.child_by_field_name("key")
            if k is not None and _text(source, k).strip("'\"") == key:
                return child.child_by_field_name("value")
        elif child.type == "shorthand_property_identifier":
            if _text(source, child) == key:
                return child
    return None


def _object_has_key(source: bytes, node, key: str) -> bool:
    return _object_value(source, node, key) is not None


def _decorator_name_and_args(source: bytes, decorator) -> tuple[str | None, list]:
    for child in decorator.named_children:
        if child.type == "call_expression":
            callee = child.child_by_field_name("function")
            return _callee_last_name(source, callee), _call_args(child)
        if child.type in {"identifier", "member_expression"}:
            return _callee_last_name(source, child), []
    return None, []


def _is_dto_type(source: bytes, param) -> bool:
    type_node = param.child_by_field_name("type")
    if type_node is None:
        return False
    named = [c for c in type_node.named_children if c.type != "comment"]
    if len(named) != 1 or named[0].type != "type_identifier":
        return False
    name = _text(source, named[0])
    return name[:1].isupper() and name not in _UNTYPED_DTO_NAMES


def _nest_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    if func.type != "method_definition" or not ctx.nest:
        return None
    spec = _HandlerSpec(func=func, framework="nest")
    found = False
    for param in _param_nodes(func):
        decorators = [c for c in param.named_children if c.type == "decorator"]
        if not decorators:
            continue
        pattern = param.child_by_field_name("pattern")
        if pattern is None or pattern.type != "identifier":
            continue
        name = _text(ctx.source, pattern)
        for decorator in decorators:
            dec_name, dec_args = _decorator_name_and_args(ctx.source, decorator)
            if dec_name is None:
                continue
            binding = ctx.imports.get(dec_name)
            if binding is None or binding[0] not in _NEST_MODULES:
                continue
            if dec_name in _NEST_REQUEST_DECORATORS:
                spec.request_names[name] = "express"
                found = True
            elif dec_name in _NEST_RESPONSE_DECORATORS:
                spec.response_names.add(name)
                found = True
            elif dec_name in _NEST_SOURCE_DECORATORS:
                found = True
                pipes = set()
                for arg in dec_args:
                    inner = _unwrap(arg)
                    if inner is not None and inner.type == "new_expression":
                        inner = inner.child_by_field_name("constructor")
                    if inner is not None and inner.type == "identifier":
                        pipes.add(_text(ctx.source, inner))
                if pipes & _NEST_SANITIZING_PIPES:
                    continue
                shape = _NEST_SOURCE_DECORATORS[dec_name]
                if shape == OBJECT and _is_dto_type(ctx.source, param):
                    shape = TEXT
                spec.seeded[name] = _Taint(
                    _label(ctx.source, param, "request data"), shape
                )
    if not found:
        return None
    return spec


def _next_route_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    if not ctx.next_route_file or func.type not in {
        "function_declaration",
        "arrow_function",
        "function_expression",
        "function",
    }:
        return None
    name = _function_name(ctx.source, func)
    if name not in _NEXT_ROUTE_METHODS or not _is_exported(func):
        return None
    params = _param_nodes(func)
    spec = _HandlerSpec(func=func, framework="fetch")
    if params:
        req_name, _ = _param_name_and_type(ctx.source, params[0])
        if req_name:
            spec.request_names[req_name] = "fetch"
    if len(params) > 1:
        pattern = _param_pattern(params[1])
        if pattern is not None:
            for bound in _pattern_names(ctx.source, pattern):
                spec.seeded[bound] = _Taint(
                    _label(ctx.source, params[1], "route parameter"), TEXT
                )
    return spec


_EXPORT_WRAPPER_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)


def _export_clause_wanted_locals(clause, source: bytes, wanted: set[str]) -> list[str]:
    found: list[str] = []
    for spec in clause.named_children:
        if spec.type != "export_specifier":
            continue
        orig = spec.child_by_field_name("name")
        alias = spec.child_by_field_name("alias") or orig
        if orig is not None and alias is not None and _text(source, alias) in wanted:
            found.append(_text(source, orig))
    return found


def _default_export_ident(stmt, source: bytes) -> str | None:
    if not any(c.type == "default" for c in stmt.children):
        return None
    val = _unwrap(stmt.child_by_field_name("value"))
    return _text(source, val) if val is not None and val.type == "identifier" else None


def _next_page_exported_locals(root, source: bytes) -> set[str]:
    names: set[str] = set()
    wanted = {"default", *_NEXT_PAGE_METADATA_EXPORTS}
    for stmt in root.named_children:
        if stmt.type != "export_statement" or stmt.child_by_field_name("source") is not None:
            continue
        default_name = _default_export_ident(stmt, source)
        if default_name is not None:
            names.add(default_name)
        clause = next((c for c in stmt.named_children if c.type == "export_clause"), None)
        if clause is not None:
            names.update(_export_clause_wanted_locals(clause, source, wanted))
    return names


def _is_top_level_function(root, func) -> bool:
    cur = func.parent
    while cur is not None and cur.type in _EXPORT_WRAPPER_TYPES:
        cur = cur.parent
    if cur is None:
        return False
    if cur.id == root.id:
        return func.type in {"function_declaration", "generator_function_declaration"}
    if cur.type == "variable_declarator":
        decl = cur.parent
        return (
            decl is not None
            and decl.type in {"lexical_declaration", "variable_declaration"}
            and decl.parent is not None
            and decl.parent.id == root.id
        )
    return False


def _is_direct_default_export(root, func) -> bool:
    cur = func.parent
    while cur is not None and cur.type in _EXPORT_WRAPPER_TYPES:
        cur = cur.parent
    return (
        cur is not None
        and cur.type == "export_statement"
        and cur.parent is not None
        and cur.parent.id == root.id
        and any(c.type == "default" for c in cur.children)
    )


def _is_next_page_entry(ctx: _FileContext, func) -> bool:
    if _is_direct_default_export(ctx.root, func):
        return True
    name = _function_name(ctx.source, func)
    if name in _NEXT_PAGE_METADATA_EXPORTS and _is_exported(func):
        return True
    return (
        name is not None
        and name in ctx.next_page_exported_locals
        and _is_top_level_function(ctx.root, func)
    )


def _seed_next_page_pair(source: bytes, child, spec: _HandlerSpec) -> None:
    key = child.child_by_field_name("key")
    value = child.child_by_field_name("value")
    field_name = _text(source, key).strip("'\"`") if key is not None else ""
    if value is None or field_name not in _NEXT_PAGE_FIELDS:
        return
    for bound in _pattern_names(source, value):
        spec.seeded[bound] = _Taint(_label(source, child, f"Next.js {field_name}"), TEXT)


def _seed_next_page_entry(source: bytes, child, spec: _HandlerSpec) -> None:
    if child.type == "shorthand_property_identifier_pattern":
        field_name = _text(source, child)
        if field_name in _NEXT_PAGE_FIELDS:
            spec.seeded[field_name] = _Taint(_label(source, child, f"Next.js {field_name}"), TEXT)
        return
    if child.type == "object_assignment_pattern":
        left = child.child_by_field_name("left")
        if left is not None and _text(source, left) in _NEXT_PAGE_FIELDS:
            field_name = _text(source, left)
            spec.seeded[field_name] = _Taint(_label(source, left, f"Next.js {field_name}"), TEXT)
        return
    if child.type == "pair_pattern":
        _seed_next_page_pair(source, child, spec)


def _seed_next_page_object_pattern(source: bytes, pattern, spec: _HandlerSpec) -> None:
    for child in pattern.named_children:
        _seed_next_page_entry(source, child, spec)


def _next_page_param_pattern(func):
    params = _param_nodes(func)
    if not params:
        return None
    pattern = _param_pattern(params[0])
    if pattern is not None and pattern.type == "assignment_pattern":
        return pattern.child_by_field_name("left")
    return pattern


def _next_page_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    if not ctx.next_page_file or func.type not in {
        "function_declaration",
        "arrow_function",
        "function_expression",
        "function",
    }:
        return None
    if not _is_next_page_entry(ctx, func):
        return None
    pattern = _next_page_param_pattern(func)
    if pattern is None:
        return None
    spec = _HandlerSpec(func=func, framework="next-page")
    if pattern.type == "identifier":
        spec.request_names[_text(ctx.source, pattern)] = "next-page"
        return spec
    if pattern.type == "object_pattern":
        _seed_next_page_object_pattern(ctx.source, pattern, spec)
        return spec if spec.seeded else None
    return None


def _remix_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    name = _function_name(ctx.source, func)
    if name not in _REMIX_HANDLERS or not _is_exported(func):
        return None
    params = _param_nodes(func)
    if not params:
        return None
    pattern = _param_pattern(params[0])
    if pattern is None or pattern.type != "object_pattern":
        return None
    spec = _HandlerSpec(func=func, framework="fetch")
    for child in pattern.named_children:
        if child.type != "shorthand_property_identifier_pattern":
            continue
        bound = _text(ctx.source, child)
        if bound == "request":
            spec.request_names[bound] = "fetch"
        elif bound == "params":
            spec.seeded[bound] = _Taint(_label(ctx.source, child, "route parameter"), TEXT)
    if not spec.request_names and not spec.seeded:
        return None
    return spec


def _destructured_express_spec(ctx: _FileContext, func, params) -> _HandlerSpec | None:
    """``({ body, file }: Request, res: Response) => ...``: an Express-style
    handler whose request parameter is destructured. Each request field the
    pattern takes (``body``, ``query``, ``params``, ``file``, ...) is request
    data under its local name."""
    first = params[0]
    pattern = first.child_by_field_name("pattern")
    if pattern is None or pattern.type != "object_pattern":
        return None
    type_node = first.child_by_field_name("type")
    req_type = _text(ctx.source, type_node) if type_node is not None else ""
    res_name = None
    res_type = ""
    if len(params) > 1:
        res_name, res_type = _param_name_and_type(ctx.source, params[1])
    typed = bool(_REQUEST_TYPE_RE.search(req_type)) and "NextRequest" not in req_type
    response_shaped = res_name in _RESPONSE_NAMES or bool(
        re.search(r"\b(?:Response|FastifyReply)\b", res_type or "")
    )
    if not (typed and (response_shaped or len(params) == 1)) and not (
        response_shaped and _is_route_callback(ctx.source, func)
    ):
        return None
    framework = "fastify" if "FastifyRequest" in req_type or res_name == "reply" else "express"
    spec = _HandlerSpec(func=func, framework=framework)
    if res_name:
        spec.response_names.add(res_name)
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            field_name = local = _text(ctx.source, child)
        elif child.type == "pair_pattern":
            key = child.child_by_field_name("key")
            value = child.child_by_field_name("value")
            if key is None or value is None or value.type != "identifier":
                continue
            field_name = _text(ctx.source, key)
            local = _text(ctx.source, value)
        else:
            continue
        shape = _EXPRESS_FIELDS.get(field_name)
        if shape is None:
            continue
        if framework in _STRING_QUERY_FRAMEWORKS and field_name in {
            "query",
            "cookies",
            "signedCookies",
        }:
            shape = TEXT
        spec.seeded[local] = _Taint(f"request data {field_name}", shape)
    return spec if spec.seeded else None


def _express_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    params = _param_nodes(func)
    if not params:
        return None
    req_name, req_type = _param_name_and_type(ctx.source, params[0])
    if not req_name:
        if params[0].type in {"required_parameter", "optional_parameter"}:
            return _destructured_express_spec(ctx, func, params)
        return None
    if req_name in _CONTEXT_PARAM_NAMES or _CONTEXT_TYPE_RE.search(req_type or ""):
        spec = _HandlerSpec(func=func, framework="koa")
        spec.request_names[req_name] = "koa"
        spec.response_names.add(req_name)
        return spec
    res_name = "res"
    if len(params) > 1:
        name, _ = _param_name_and_type(ctx.source, params[1])
        if name:
            res_name = name
    typed = bool(_REQUEST_TYPE_RE.search(req_type or ""))
    if (
        not typed
        and len(params) == 1
        and req_name in _REQUEST_PARAM_NAMES
        and re.fullmatch(r"(?::\s*any)?", (req_type or "").strip()) is not None
        and not _is_route_callback(ctx.source, func)
    ):
        spec = _HandlerSpec(func=func, framework=_LONE_REQUEST)
        spec.request_names[req_name] = _LONE_REQUEST
        return spec
    if not (
        typed
        or (req_name in _REQUEST_PARAM_NAMES and len(params) >= 2)
        or (
            _is_route_callback(ctx.source, func)
            and (len(params) >= 2 or req_name in _REQUEST_PARAM_NAMES)
        )
    ):
        return None
    framework = "express"
    if "FastifyRequest" in req_type or res_name == "reply":
        framework = "fastify"
    elif "NextApiRequest" in req_type:
        framework = "next-pages"
    elif "NextRequest" in req_type or (
        re.fullmatch(r":\s*Request", req_type or "") and "Request" not in ctx.declarations
    ):
        framework = "fetch"
    elif res_name == "h":
        framework = "hapi"
    spec = _HandlerSpec(func=func, framework=framework)
    spec.request_names[req_name] = framework
    spec.response_names.add(res_name)
    return spec


_HONO_REQ_METHODS = {
    "query": TEXT,
    "queries": TEXT,
    "param": TEXT,
    "header": TEXT,
    "json": OBJECT,
    "text": TEXT,
    "parseBody": OBJECT,
    "formData": TEXT,
    "valid": OBJECT,
}
_SVELTEKIT_ASTRO_FILE_RE = re.compile(
    r"(?:^|/)(?:\+(?:page\.|layout\.)?server\.[cm]?[jt]s$|\+server\.[cm]?[jt]s$|pages/api/.*\.[cm]?[jt]s$)"
)
_SSTI_MODULES: dict[str, frozenset[str]] = {
    "ejs": frozenset({"render", "compile"}),
    "pug": frozenset({"render", "compile"}),
    "jade": frozenset({"render", "compile"}),
    "handlebars": frozenset({"compile", "precompile"}),
    "nunjucks": frozenset({"renderString"}),
    "eta": frozenset({"renderString"}),
    "lodash": frozenset({"template"}),
    "underscore": frozenset({"template"}),
}


def _hono_member(binding: tuple[str, str] | None, member: str) -> bool:
    if binding is None:
        return False
    module, exported = binding
    return exported == member and (module == "hono" or module.startswith("hono/"))


def _hono_context_parameter(ctx: _FileContext, param) -> bool:
    annotation = param.child_by_field_name("type")
    if annotation is None or not annotation.named_children:
        return False
    node = annotation.named_children[-1]
    if node.type == "generic_type":
        node = node.child_by_field_name("name")
    return (
        node is not None
        and node.type == "type_identifier"
        and _hono_member(ctx.module_names.module_member(node), "Context")
    )


def _hono_builder_receiver(source: bytes, node):
    if node.type != "call_expression":
        return None
    callee = _unwrap(node.child_by_field_name("function"))
    if callee is None or callee.type != "member_expression":
        return None
    method = _text(source, callee.child_by_field_name("property"))
    if method in _ROUTE_METHODS or method in {"basePath", "route"}:
        return callee.child_by_field_name("object")
    return None


def _hono_route_receiver(ctx: _FileContext, node) -> bool:
    for _ in range(8):
        node = _unwrap(node)
        if node is None:
            break
        if node.type == "new_expression":
            constructor = node.child_by_field_name("constructor")
            return _hono_member(ctx.module_names.invoked_member(constructor), "Hono")
        if node.type == "identifier":
            node = ctx.module_names.bound_value(node)
        else:
            node = _hono_builder_receiver(ctx.source, node)
    return False


def _hono_route_callback(ctx: _FileContext, func) -> bool:
    if not _is_route_callback(ctx.source, func):
        return False
    callee = _unwrap(func.parent.parent.child_by_field_name("function"))
    return (
        callee is not None
        and callee.type == "member_expression"
        and _hono_route_receiver(ctx, callee.child_by_field_name("object"))
    )


def _hono_raw_interpolations(call, names: JsModuleNames):
    template = next(
        (node for node in call.named_children if node.type == "template_string"), None
    )
    if template is None:
        return
    for child in template.named_children:
        if child.type != _TEMPLATE_SUBSTITUTION:
            continue
        for inner in child.named_children:
            value = _unwrap(inner)
            if value is None or value.type != "call_expression":
                continue
            if names.invoked_member(value.child_by_field_name("function")) == ("hono/html", "raw"):
                yield value


def _hono_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    if b"hono" not in ctx.source:
        return None
    params = _param_nodes(func)
    if not params:
        return None
    req_name, _ = _param_name_and_type(ctx.source, params[0])
    if not req_name:
        return None
    if not (_hono_context_parameter(ctx, params[0]) or _hono_route_callback(ctx, func)):
        return None
    spec = _HandlerSpec(func=func, framework="hono")
    spec.request_names[req_name] = "hono"
    spec.response_names.add(req_name)
    return spec


def _sveltekit_astro_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    name = _function_name(ctx.source, func)
    if name not in _NEXT_ROUTE_METHODS or not _is_exported(func):
        return None
    imports_fw = any(
        mod in {"@sveltejs/kit", "astro"} or mod.startswith(("astro/", "@sveltejs/kit/"))
        for mod, _orig in ctx.imports.values()
    )
    if not imports_fw and not _SVELTEKIT_ASTRO_FILE_RE.search(ctx.file_path):
        return None
    params = _param_nodes(func)
    if not params:
        return None
    pattern = _param_pattern(params[0])
    if pattern is None:
        return None
    if pattern.type == "identifier":
        event_name = _text(ctx.source, pattern)
        spec = _HandlerSpec(func=func, framework="svelte-event")
        spec.request_names[event_name] = "svelte-event"
        return spec
    if pattern.type != "object_pattern":
        return None
    spec = _HandlerSpec(func=func, framework="fetch")
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            field_name = local = _text(ctx.source, child)
        elif child.type == "pair_pattern":
            key = child.child_by_field_name("key")
            value = child.child_by_field_name("value")
            if key is None or value is None or value.type != "identifier":
                continue
            field_name, local = _text(ctx.source, key), _text(ctx.source, value)
        else:
            continue
        if field_name == "request":
            spec.request_names[local] = "fetch"
        elif field_name in {"params", "url"}:
            spec.seeded[local] = _Taint(_label(ctx.source, child, f"request {field_name}"), TEXT)
        elif field_name == "cookies":
            spec.request_names[local] = "koa"
    return spec if (spec.request_names or spec.seeded) else None


def _trpc_import_value(ctx: _FileContext, node):
    from ._helper_declarations import exported_declaration

    names = ctx.module_names
    binding = (
        names.import_binding(node)
        if node.type == "identifier"
        else names.invoked_member(node)
    )
    if binding is None:
        return None
    module, exported = binding
    path = ctx.helper_sinks.resolve(ctx.file_path, module)
    imported = ctx.helper_sinks.context(path) if path is not None else None
    if imported is None:
        return None
    value = exported_declaration(imported.root, imported.source, exported)
    return imported, value


def _trpc_member_kind(ctx: _FileContext, node, limit: int) -> str | None:
    call = node.type == "call_expression"
    member = _unwrap(node.child_by_field_name("function")) if call else node
    if member is None or member.type != "member_expression":
        return None
    prop = member.child_by_field_name("property")
    if prop is None:
        return None
    name = _text(ctx.source, prop)
    kind = _trpc_value_kind(ctx, member.child_by_field_name("object"), limit - 1)
    if call:
        return _TRPC_BUILDER_STEPS.get(kind, {}).get(name)
    return _TRPC_PROCEDURE if name == _TRPC_PROCEDURE and kind == "router" else None


def _trpc_value_kind(ctx: _FileContext, node, limit: int = 16) -> str | None:
    node = _unwrap(node)
    if node is None or limit == 0:
        return None
    names = ctx.module_names
    if names.invoked_member(node) == ("@trpc/server", "initTRPC"):
        return _TRPC_INITIALIZER
    value = names.bound_value(node) if node.type == "identifier" else None
    if value is not None:
        return _trpc_value_kind(ctx, value, limit - 1)
    kind = _trpc_member_kind(ctx, node, limit)
    if kind is not None:
        return kind
    imported = (
        _trpc_import_value(ctx, node)
        if node.type in {"identifier", "member_expression"}
        else None
    )
    return _trpc_value_kind(*imported, limit=limit - 1) if imported is not None else None


def _trpc_callback_receiver(ctx: _FileContext, func):
    parent = func.parent
    if (
        parent is None
        or parent.type != "arguments"
        or parent.parent is None
        or parent.parent.type != "call_expression"
    ):
        return None
    callee = _unwrap(parent.parent.child_by_field_name("function"))
    if callee is None or callee.type != "member_expression":
        return None
    prop = callee.child_by_field_name("property")
    if prop is None or _text(ctx.source, prop) not in _TRPC_HANDLER_METHODS:
        return None
    return callee.child_by_field_name("object")


def _trpc_input_binding(ctx: _FileContext, child) -> str | None:
    if child.type == "shorthand_property_identifier_pattern":
        return "input" if _text(ctx.source, child) == "input" else None
    if child.type != "pair_pattern":
        return None
    key = child.child_by_field_name("key")
    value = child.child_by_field_name("value")
    if (
        key is not None
        and _text(ctx.source, key) == "input"
        and value is not None
        and value.type == "identifier"
    ):
        return _text(ctx.source, value)
    return None


def _trpc_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    receiver = _trpc_callback_receiver(ctx, func)
    if receiver is None or _trpc_value_kind(ctx, receiver) != _TRPC_PROCEDURE:
        return None
    params = _param_nodes(func)
    pattern = _param_pattern(params[0]) if params else None
    if pattern is None:
        return None
    spec = _HandlerSpec(func=func, framework="trpc")
    if pattern.type == "identifier":
        spec.request_names[_text(ctx.source, pattern)] = "trpc"
        return spec
    if pattern.type != "object_pattern":
        return None
    for child in pattern.named_children:
        name = _trpc_input_binding(ctx, child)
        if name is not None:
            spec.seeded[name] = _Taint(_label(ctx.source, child, "tRPC input"), TEXT)
    return spec if spec.seeded else None


def _event_receiver(ctx: _FileContext, func, event: str, methods):
    parent = func.parent
    call = parent.parent if parent is not None else None
    if call is None or call.type != "call_expression":
        return None, None
    callee = _unwrap(call.child_by_field_name("function"))
    if callee is None or callee.type != "member_expression":
        return None, None
    method = _callee_last_name(ctx.source, callee)
    if method not in methods:
        return None, None
    args = _call_args(call)
    if len(args) < 2 or _string_value(ctx.source, args[0]) != event or args[1] != func:
        return None, None
    return _unwrap(callee.child_by_field_name("object")), method


def _bound_initializer(ctx: _FileContext, node):
    node = _unwrap(node)
    for _ in range(4):
        if node is None or node.type not in {
            "identifier",
            "shorthand_property_identifier",
        }:
            return node
        node = _unwrap(ctx.module_names.bound_value(node))
    return None


def _ws_constructor(
    ctx: _FileContext, value, imports, *, ambient: bool = False
) -> bool:
    if value is None or value.type != "new_expression":
        return False
    ctor = _unwrap(value.child_by_field_name("constructor"))
    if runtime_invocation(ctx.module_names, ctor) in imports:
        return True
    return (
        ambient
        and ctor is not None
        and ctor.type == "identifier"
        and _text(ctx.source, ctor) == "WebSocket"
        and ctx.module_names.is_global_at(ctor)
    )


def _ws_connection_socket(ctx: _FileContext, node) -> bool:
    if node.type != "identifier":
        return False
    binding = ctx.module_names.binding(node)
    if binding is None or binding[0] != "parameter":
        return False
    declared = binding[-1]
    owner = declared.parent
    if owner is None:
        return False
    params = _param_nodes(owner)
    first = _param_pattern(params[0]) if params else None
    if (
        first is None
        or first.type != "identifier"
        or _text(ctx.source, first) != _text(ctx.source, node)
    ):
        return False
    server, _ = _event_receiver(ctx, owner, "connection", _WS_CONNECTION_METHODS)
    return _ws_constructor(
        ctx, _bound_initializer(ctx, server), _WS_SERVER_CONSTRUCTORS
    )


def _ws_message_socket(ctx: _FileContext, node) -> bool:
    value = _bound_initializer(ctx, node)
    if _ws_constructor(ctx, value, _WS_CLIENT_CONSTRUCTORS, ambient=True):
        return True
    if value is not None and value.type == "call_expression":
        factory = value.child_by_field_name("function")
        return runtime_invocation(ctx.module_names, factory) in _WS_CLIENT_FACTORIES
    return _ws_connection_socket(ctx, node)


def _request_argument(ctx, func, index, *, framework, label, shape):
    params = _param_nodes(func)
    if index >= len(params):
        return None
    pattern = _param_pattern(params[index])
    if pattern is None:
        return None
    names = _pattern_names(ctx.source, pattern)
    seeded = {
        name: _Taint(_label(ctx.source, params[index], label), shape) for name in names
    }
    return (
        _HandlerSpec(func=func, framework=framework, seeded=seeded) if seeded else None
    )


def _ws_event_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    params = _param_nodes(func)
    pattern = _param_pattern(params[0]) if params else None
    if pattern is None:
        return None
    if pattern.type == "identifier":
        return _HandlerSpec(
            func=func,
            framework="websocket",
            request_names={_text(ctx.source, pattern): _WS_EVENT_FRAMEWORK},
        )
    if pattern.type != "object_pattern":
        return None
    label = _label(ctx.source, params[0], "WebSocket message")
    seeded = _ws_destructured_data(ctx.source, pattern, label)
    return (
        _HandlerSpec(func=func, framework="websocket", seeded=seeded)
        if seeded
        else None
    )


def _ws_destructured_data(source, pattern, label):
    for entry in pattern.named_children:
        if (
            entry.type == "shorthand_property_identifier_pattern"
            and _text(source, entry) == "data"
        ):
            return {"data": _Taint(label, TEXT)}
        key = entry.child_by_field_name("key")
        value = entry.child_by_field_name("value")
        if (
            key is not None
            and value is not None
            and _text(source, key).strip("'\\\"") == "data"
        ):
            return {name: _Taint(label, TEXT) for name in _pattern_names(source, value)}
    return {}


def _ws_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    receiver, method = _event_receiver(ctx, func, "message", _WS_MESSAGE_METHODS)
    if receiver is None or not _ws_message_socket(ctx, receiver):
        return None
    if method == "addEventListener":
        return _ws_event_spec(ctx, func)
    return _request_argument(
        ctx, func, 0, framework="websocket", label="WebSocket message", shape=TEXT
    )


def _object_member_name(source, child):
    key = child.child_by_field_name("key") or child.child_by_field_name("name")
    if key is None and child.type == "shorthand_property_identifier":
        key = child
    if key is not None and key.type != "computed_property_name":
        return _text(source, key).strip("'\"")
    return None


def _last_object_member(ctx: _FileContext, obj, name: str):
    if obj is None or obj.type != "object":
        return None
    for child in reversed(obj.named_children):
        if child.type == "comment":
            continue
        candidate = _object_member_name(ctx.source, child)
        if candidate is None:
            return None
        if candidate == name:
            return child.child_by_field_name("value") or child
    return None


def _graphql_registration(ctx: _FileContext, node):
    if node.type == "new_expression":
        callee = node.child_by_field_name("constructor")
        apis = _GQL_SERVER_CONSTRUCTORS
    elif node.type == "call_expression":
        callee = node.child_by_field_name("function")
        apis = _GQL_SCHEMA_FACTORIES
    else:
        return None
    if runtime_invocation(ctx.module_names, callee) not in apis:
        return None
    args = _call_args(node)
    options = _bound_initializer(ctx, args[0]) if args else None
    return _bound_initializer(ctx, _last_object_member(ctx, options, "resolvers"))


def _graphql_registrations(ctx: _FileContext) -> set[int]:
    modules = {module for module, _ in _GQL_SERVER_CONSTRUCTORS | _GQL_SCHEMA_FACTORIES}
    if not any(module in modules for module, _ in ctx.imports.values()):
        return set()
    return {
        value.id
        for node in ctx.module_names.bindings.nodes
        if (value := _graphql_registration(ctx, node)) is not None
        and value.type == "object"
    }


def _resolver_method_entry(func):
    holder = func if func.type == "method_definition" else func.parent
    return (
        holder
        if holder is not None and holder.type in {"pair", "method_definition"}
        else None
    )


def _resolver_group(ctx: _FileContext, group):
    entry = group.parent if group is not None and group.type == "object" else None
    if entry is None or entry.type != "pair":
        return None
    key = _object_member_name(ctx.source, entry)
    if (
        key not in _GQL_ROOT_KEYS
        or _last_object_member(ctx, entry.parent, key) != group
    ):
        return None
    return entry.parent


def _resolver_object(ctx: _FileContext, func):
    holder = _resolver_method_entry(func)
    if holder is None:
        return None
    group = holder.parent
    method = _object_member_name(ctx.source, holder)
    if method is None or _last_object_member(ctx, group, method) != func:
        return None
    return _resolver_group(ctx, group)


def _graphql_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    obj = _resolver_object(ctx, func)
    if obj is None or obj.id not in ctx.graphql_resolver_maps:
        return None
    return _request_argument(
        ctx, func, 1, framework="graphql", label="GraphQL args", shape=OBJECT
    )


def _server_action_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    return server_action_spec(
        ctx,
        func,
        make_spec=_HandlerSpec,
        make_taint=_Taint,
        param_nodes=_param_nodes,
        param_pattern=_param_pattern,
        text_shape=TEXT,
        obj_shape=OBJECT,
    )


def _handler_spec(ctx: _FileContext, func) -> _HandlerSpec | None:
    for builder in (
        _nest_spec,
        _next_route_spec,
        _next_page_spec,
        _sveltekit_astro_spec,
        _remix_spec,
        _trpc_spec,
        _ws_spec,
        _graphql_spec,
        _hono_spec,
        _server_action_spec,
        _express_spec,
    ):
        spec = builder(ctx, func)
        if spec is not None:
            return spec
    return None


def _koa_source_shape(path) -> str | None:
    field = path[1]
    if field == "request" and len(path) >= 3:
        return _KOA_REQUEST_FIELDS.get(path[2])
    if field in _KOA_CONTEXT_FIELDS:
        return TEXT
    if (
        field == "req"
        and len(path) >= 3
        and path[2] in {"url", "headers", "rawHeaders", "cookies"}
    ):
        return TEXT
    return None


def _express_source_shape(framework: str, field: str) -> str | None:
    if framework == _LONE_REQUEST and field not in _LONE_REQUEST_FIELDS:
        return None
    if framework in _STRING_QUERY_FRAMEWORKS and field in {
        "query",
        "cookies",
        "signedCookies",
    }:
        return TEXT
    return _EXPRESS_FIELDS.get(field)


def _hono_source_shape(path) -> str | None:
    if len(path) < 3 or path[1] != "req" or path[2] not in _HONO_REQ_FIELDS:
        return None
    if path[2] == "raw" and len(path) >= 4:
        return TEXT if path[3] in _FETCH_FIELDS else None
    return TEXT


def _request_source_shape(framework: str, path) -> str | None:
    if framework == "koa":
        return _koa_source_shape(path)
    if framework == "hono":
        return _hono_source_shape(path)
    field = path[1]
    if framework in _SOURCE_ONLY_FIELDS:
        return TEXT if field in _SOURCE_ONLY_FIELDS[framework] else None
    if field in _EXTRA_SOURCE_FIELDS.get(framework, ()):
        return TEXT
    return _express_source_shape(framework, field)


class _HandlerTaint:
    def __init__(self, ctx: _FileContext, spec: _HandlerSpec, depth: int = 0):
        self.ctx = ctx
        self.source = ctx.source
        self.spec = spec
        self.func = spec.func
        self.depth = depth
        self.res = next(iter(spec.response_names), "res")
        body = spec.func.child_by_field_name("body")
        self.body = body
        self.nodes = []
        if body is not None:
            self.nodes = list(_iter_nodes(body))
        self.events: dict[str, list[_Event]] = {}
        self.inner_params: list[tuple[Any, set[str]]] = []
        self.if_nodes = []
        self.call_statements = []
        self._memo: dict[tuple[int, str], _Taint | None] = {}
        self._active: set[tuple[int, str]] = set()
        self._fact_memo: dict[int, list[_Fact]] = {}
        self._collect()

    def _add_event(self, name: str, pos: int, node, value, mode: str) -> None:
        self.events.setdefault(name, []).append(_Event(pos, node, value, mode))

    def _collect(self) -> None:
        source = self.source
        for node in self.nodes:
            kind = node.type
            if kind == "variable_declarator":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                if name is None:
                    continue
                if name.type == "identifier":
                    self._add_event(_text(source, name), node.end_byte, node, value, "decl")
                else:
                    for bound in _pattern_names(source, name):
                        self._add_event(bound, node.end_byte, node, value, "destructure")
            elif kind == "assignment_expression":
                left = _unwrap(node.child_by_field_name("left"))
                right = node.child_by_field_name("right")
                if left is None:
                    continue
                if left.type == "identifier":
                    self._add_event(_text(source, left), node.end_byte, node, right, "assign")
                elif left.type in {"object_pattern", "array_pattern"}:
                    for bound in _pattern_names(source, left):
                        self._add_event(bound, node.end_byte, node, right, "destructure")
            elif kind == "augmented_assignment_expression":
                left = _unwrap(node.child_by_field_name("left"))
                right = node.child_by_field_name("right")
                if left is not None and left.type == "identifier":
                    self._add_event(_text(source, left), node.end_byte, node, right, "aug")
            elif kind == "for_in_statement":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                operator = node.child_by_field_name("operator")
                mode = "forof"
                if operator is not None and _text(source, operator) == "in":
                    mode = "forin"
                if left is not None and right is not None:
                    for bound in _pattern_names(source, left):
                        self._add_event(bound, right.end_byte, node, right, mode)
            elif kind == "catch_clause":
                param = node.child_by_field_name("parameter")
                if param is not None:
                    for bound in _pattern_names(source, param):
                        self._add_event(bound, param.end_byte, node, None, "decl")
            elif kind in _FUNCTION_TYPES and node.id != self.func.id:
                names: set[str] = set()
                for param in _param_nodes(node):
                    pattern = _param_pattern(param)
                    if pattern is not None:
                        names.update(_pattern_names(source, pattern))
                if names:
                    self.inner_params.append((node, names))
            elif kind == "if_statement":
                self.if_nodes.append(node)
            elif kind == "expression_statement":
                self.call_statements.append(node)

    def _shadowed(self, node, name: str) -> bool:
        for func, names in self.inner_params:
            if name in names and _contains(func, node):
                return True
        return False

    def _is_strong(self, event: _Event, use) -> bool:
        if event.mode not in {"decl", "assign", "destructure"}:
            return False
        node = event.node
        if event.mode == "decl" or (
            event.mode == "destructure" and node.type == "variable_declarator"
        ):
            statement = node.parent
            if statement is None or statement.type not in {
                "lexical_declaration",
                "variable_declaration",
            }:
                return False
        elif node.type == "catch_clause":
            return False
        else:
            statement = node.parent
            while statement is not None and statement.type == "parenthesized_expression":
                statement = statement.parent
            if statement is None or statement.type != "expression_statement":
                return False
        block = statement.parent
        return block is not None and block.type in _BLOCK_TYPES and _contains(block, use)

    def _ends_before(self, node, use) -> bool:
        """No run gets from ``node`` to ``use``: they are in different branches
        of one ``if``, or the branch around ``node`` leaves the function."""
        current = node
        while current.parent is not None and current.id != self.func.id:
            parent = current.parent
            if (
                parent.type == "if_statement"
                and current != parent.child_by_field_name("condition")
                and not _contains(current, use)
                and (_contains(parent, use) or _always_exits(current))
                and not self._loops(parent)
            ):
                return not _contains(parent.child_by_field_name("condition"), use)
            current = parent
        return False

    def _loops(self, node) -> set[int]:
        ids = set()
        current = node.parent
        while current is not None and current.id != self.func.id:
            if current.type in _LOOP_TYPES:
                ids.add(current.id)
            current = current.parent
        return ids

    def _selected_events(self, name: str, use) -> tuple[list[_Event], bool]:
        events = self.events.get(name, [])
        prior = [
            e
            for e in events
            if e.pos <= use.start_byte and not self._ends_before(e.node, use)
        ]
        prior.sort(key=lambda e: e.pos)
        selected: list[_Event] = []
        strong = False
        for event in reversed(prior):
            selected.append(event)
            if self._is_strong(event, use):
                strong = True
                break
        later = [e for e in events if e.pos > use.start_byte]
        if later:
            use_loops = self._loops(use)
            if use_loops:
                for event in later:
                    if self._loops(event.node) & use_loops:
                        selected.append(event)
        return selected, strong

    def _event_taint(self, event: _Event, kind: str) -> _Taint | None:
        if event.value is None:
            return None
        taint = self.taint(event.value, kind)
        if taint is None:
            return None
        if event.mode == "aug":
            return _as_text(taint)
        if event.mode == "forin":
            return _as_text(taint)
        return taint

    def _destructured_request_field(self, event: _Event, name: str) -> _Taint | None:
        framework = self._request_object(event.value)
        if framework is None:
            return None
        bound = destructured_field(self.source, event.node, name)
        if bound is None:
            return None
        shape = _request_source_shape(framework, ["_", bound])
        if shape is None:
            return None
        return _Taint(_label(self.source, event.value, f"request data {bound}"), shape)

    def _identifier_taint(self, node, kind: str) -> _Taint | None:
        name = _text(self.source, node)
        if self._shadowed(node, name):
            return None
        selected, strong = self._selected_events(name, node)
        result = None
        if not strong and name in self.spec.seeded:
            result = self.spec.seeded[name]
        for event in selected:
            taint = self._event_taint(event, kind)
            if taint is None and event.mode == "destructure":
                taint = self._destructured_request_field(event, name)
            elif taint is not None and event.mode == "destructure":
                bound = destructured_field(self.source, event.node, name)
                part = _Taint(field_label(taint.label, bound), taint.shape)
                taint = _upload_part(part, bound, kind)
            result = _join(result, taint)
        return result

    def _source_taint(self, node) -> _Taint | None:
        path = _member_path(self.source, node)
        if not path or len(path) < 2:
            return None
        framework = self.spec.request_names.get(path[0])
        if framework is None or self._shadowed(node, path[0]):
            return None
        shape = _request_source_shape(framework, path)
        return _Taint(_label(self.source, node), shape) if shape is not None else None

    def _call_source(self, node, callee, args) -> _Taint | None:
        if callee is None or callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        method = _text(self.source, prop)
        path = _member_path(self.source, obj)
        if not path:
            return None
        framework = self.spec.request_names.get(path[0])
        if framework is None or self._shadowed(node, path[0]):
            return None
        label = _label(self.source, node)
        if len(path) == 1:
            if framework == "fetch":
                shape = _FETCH_BODY_METHODS.get(method)
                if shape is not None:
                    return _Taint(label, shape)
                return None
            if framework == "koa":
                if method == "get" and args:
                    return _Taint(label, TEXT)
                return None
            if method in _EXPRESS_ACCESSORS and args:
                return _Taint(label, TEXT)
            if method in _FETCH_BODY_METHODS and framework not in {
                "express",
                _LONE_REQUEST,
            }:
                return _Taint(label, _FETCH_BODY_METHODS[method])
            return None
        if framework == "hono" and len(path) >= 2 and path[1] == "req":
            if len(path) == 3 and path[2] == "raw":
                shape = _FETCH_BODY_METHODS.get(method)
                return _Taint(label, shape) if shape is not None else None
            if len(path) == 2:
                shape = _HONO_REQ_METHODS.get(method)
                if shape is not None:
                    if not args and method in {"query", "param", "header"}:
                        return _Taint(label, OBJECT)
                    return _Taint(label, shape)
            return None
        if framework == "svelte-event" and len(path) >= 2:
            if path[1] == "request" and method in _FETCH_BODY_METHODS:
                return _Taint(label, _FETCH_BODY_METHODS[method])
            if path[1] in {"cookies", "url"} and method in {"get", "getAll"}:
                return _Taint(label, TEXT)
            return None
        if framework == "koa" and path[1] in {"cookies", "request"} and method == "get":
            return _Taint(label, TEXT)
        return None

    def taint(self, node, kind: str) -> _Taint | None:
        node = _unwrap(node)
        if node is None:
            return None
        key = (node.id, kind)
        if key in self._memo:
            return self._memo[key]
        if key in self._active or len(self._active) > _MAX_TAINT_DEPTH:
            return None
        self._active.add(key)
        try:
            result = self._taint(node, kind)
        finally:
            self._active.discard(key)
        self._memo[key] = result
        return result

    def _taint(self, node, kind: str) -> _Taint | None:
        t = node.type
        if t == "identifier":
            return self._identifier_taint(node, kind)
        if t == "shorthand_property_identifier":
            return self._identifier_taint(node, kind)
        if t in {"member_expression", "subscript_expression"}:
            source = self._source_taint(node)
            if source is not None:
                return _upload_part(source, _member_name(self.source, node), kind)
            obj = node.child_by_field_name("object")
            if self._request_object(obj) is not None:
                return None
            inner = self.taint(obj, kind)
            if inner is None:
                return None
            if t == "member_expression":
                prop = node.child_by_field_name("property")
                if prop is not None and _text(self.source, prop) == "length":
                    return None
                if prop is not None:
                    name = _text(self.source, prop)
                    part = _Taint(field_label(inner.label, name), inner.shape)
                    return _upload_part(part, name, kind)
            return inner
        if t == "call_expression":
            return self._call_taint(node, kind)
        if t == "new_expression":
            return self._new_taint(node, kind)
        if t == "template_string":
            result = None
            for child in node.named_children:
                if child.type == "template_substitution":
                    for inner in child.named_children:
                        result = _join(result, self.taint(inner, kind))
            return _as_text(result)
        if t == "binary_expression":
            operator = node.child_by_field_name("operator")
            op = ""
            if operator is not None:
                op = _text(self.source, operator)
            left = self.taint(node.child_by_field_name("left"), kind)
            right = self.taint(node.child_by_field_name("right"), kind)
            if op == "+":
                return _as_text(_join(left, right))
            if op in {"||", "??"}:
                return _join(left, right)
            if op == "&&":
                # The left side is the result only when it is falsy, and an
                # empty value carries nothing.
                return right
            return None
        if t == "ternary_expression":
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            # ``['jpg', 'png'].includes(ext) ? ext : 'jpg'``: the branch that
            # repeats the checked value only runs when it is an allowed literal.
            if self._branch_allowlisted(condition, consequence, True):
                return self.taint(alternative, kind)
            if self._branch_allowlisted(condition, alternative, False):
                return self.taint(consequence, kind)
            return _join(self.taint(consequence, kind), self.taint(alternative, kind))
        if t == "array":
            result = None
            for child in node.named_children:
                result = _join(result, self.taint(child, kind))
            return result
        if t == "object":
            result = None
            for child in node.named_children:
                if child.type == "pair":
                    result = _join(result, self.taint(child.child_by_field_name("value"), kind))
                elif child.type in {"shorthand_property_identifier", "spread_element"}:
                    result = _join(result, self.taint(child, kind))
            if result is None:
                return None
            return _Taint(result.label, OBJECT)
        if t == "spread_element":
            for child in node.named_children:
                return self.taint(child, kind)
            return None
        if t == "assignment_expression":
            return self.taint(node.child_by_field_name("right"), kind)
        if t == "sequence_expression":
            children = [c for c in node.named_children if c.type != "comment"]
            if children:
                return self.taint(children[-1], kind)
            return None
        return None

    def _new_taint(self, node, kind: str) -> _Taint | None:
        ctor = _unwrap(node.child_by_field_name("constructor"))
        args = _call_args(node)
        if ctor is None or not args:
            return None
        name = _text(self.source, ctor)
        if name == "URL" and self.ctx.is_global(ctor):
            first = self.taint(args[0], kind)
            if first is not None:
                return _as_text(first)
            if len(args) > 1 and self._is_self_url(args[1]):
                return None
            if len(args) > 1:
                return _as_text(self.taint(args[1], kind))
            return None
        if name in {"URLSearchParams", "String"} and self.ctx.is_global(ctor):
            return _as_text(self.taint(args[0], kind))
        return None

    def _is_self_url(self, node) -> bool:
        node = _unwrap(node)
        path = _member_path(self.source, node)
        if not path or len(path) < 2:
            return False
        framework = self.spec.request_names.get(path[0])
        if framework is None:
            return False
        if len(path) == 2:
            return path[1] in {"url", "nextUrl", "href", "origin"}
        return framework == "hono" and path[1:] in (["req", "url"], ["req", "raw", "url"])

    def _hono_html_tag_taint(self, call_node, kind: str) -> _Taint | None:
        """Hono's `html` tagged template auto-escapes interpolations unless wrapped in `raw()`."""
        for value in _hono_raw_interpolations(call_node, self.ctx.module_names):
            hit = self.taint(value, kind)
            if hit is not None:
                return hit
        return None

    def _call_taint(self, node, kind: str) -> _Taint | None:
        callee = _unwrap(node.child_by_field_name("function"))
        args = _call_args(node)
        source_taint = self._call_source(node, callee, args)
        if source_taint is not None:
            return source_taint
        if callee is None:
            return None
        if cleaned_text.is_harmless(self.ctx, node, kind):
            return None
        path_method = self.ctx.path_member(callee)
        if path_method is not None:
            return self._path_call(path_method, args, kind)
        if self.ctx.is_realpath(node):
            return _as_text(self.taint(args[0], kind))
        if callee.type == "identifier":
            name = _text(self.source, callee)
            if self.ctx.is_global(callee):
                if name in _NUMERIC_CALLS:
                    return None
                if name in _PASSTHROUGH_CALLS and args:
                    return _as_text(self.taint(args[0], kind))
                if name in _GLOBAL_ENCODERS and args:
                    if kind in _GLOBAL_ENCODERS[name]:
                        return None
                    return _as_text(self.taint(args[0], kind))
                return None
            function = self.ctx.function_at(callee)
            if function is not None:
                return self._summary_taint(function, args, kind)
            binding = self.ctx.named_import(callee)
            if binding is not None and binding[0] == "hono/html":
                actual = self.ctx.module_names.module_member(callee)
                if actual == ("hono/html", "html") and kind == "xss":
                    return self._hono_html_tag_taint(node, kind)
                if actual == ("hono/html", "raw") and args:
                    return _as_text(self.taint(args[0], kind))
            if binding is not None:
                return self._project_helper_taint(binding[0], binding[1], args, kind)
            return None
        if callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        method = _text(self.source, prop)
        if obj.type == "identifier":
            owner = _text(self.source, obj)
            if owner == "JSON" and self.ctx.is_global(obj) and args:
                inner = self.taint(args[0], kind)
                if inner is None:
                    return None
                if method == "parse":
                    return _Taint(inner.label, OBJECT)
                if method == "stringify":
                    return _as_text(inner)
                return None
            if owner == "Buffer" and self.ctx.is_global(obj) and method == "from":
                if args:
                    return _as_text(self.taint(args[0], kind))
                return None
            if owner == "Object" and self.ctx.is_global(obj):
                if method in {"assign", "values", "entries", "fromEntries", "keys"}:
                    result = None
                    for arg in args:
                        result = _join(result, self.taint(arg, kind))
                    return result
                return None
            if self.ctx.module_of(obj) in {"url", "node:url"} and method == "parse":
                if args:
                    return _as_text(self.taint(args[0], kind))
                return None
            if self.ctx.module_of(obj) in {"querystring", "node:querystring"}:
                if method == "parse" and args:
                    return _as_text(self.taint(args[0], kind))
                return None
            if self.ctx.module_of(obj) == "qs" and method == "parse" and args:
                inner = self.taint(args[0], kind)
                if inner is None:
                    return None
                return _Taint(inner.label, OBJECT)
        if obj.type == "identifier":
            method_function = self.ctx.object_method(obj, method)
            if method_function is not None:
                return self._summary_taint(method_function, args, kind)
            namespace = self.ctx.named_import(obj)
            if namespace is not None and namespace[1] == "*":
                helper = self._project_helper_taint(namespace[0], method, args, kind)
                if helper is not None:
                    return helper
        receiver = self.taint(obj, kind)
        if method in _STRING_METHODS:
            if method in {"replace", "replaceAll"} and kind == REGEX_KIND:
                return None
            if method in {"replace", "replaceAll"} and kind == "xss":
                escaping = self._html_replacement(args)
                if escaping is True:
                    return None
                if escaping is False:
                    return _as_text(self.taint(obj, "raw"))
            result = receiver
            if kind == "path" and cleaned_text.puts_slash_back(self.ctx, node):
                result = self.taint(obj, "raw")
            if method in {"concat", "join"}:
                for arg in args:
                    result = _join(result, self.taint(arg, kind))
            if method == "split" and result is not None:
                return result
            return _as_text(result)
        if receiver is not None and method in _CONTAINER_GETTERS:
            if method == "get" and receiver.shape == OBJECT:
                return receiver
            return _as_text(receiver)
        return None

    def _project_helper_taint(self, module: str, exported: str, args, kind: str):
        """``utils.trunc(req.params.id, 40)``: a project helper (another file)
        that returns a transformed copy of an argument keeps that argument's
        taint (``project_helpers.helper_returned_parameters``)."""
        from skylos.visitors.languages.typescript.project_helpers import (
            _is_project_module,
            helper_returned_parameters,
            nearest_project_root,
        )

        if not args or kind == REGEX_KIND or not _is_project_module(module):
            return None
        importer = os.path.realpath(self.ctx.file_path)
        root = nearest_project_root(importer)
        if root is None:
            return None
        result = None
        for index in helper_returned_parameters(root, importer, module, exported):
            if index < len(args):
                result = _join(result, self.taint(args[index], kind))
        return _as_text(result)

    def _path_call(self, method: str, args, kind: str) -> _Taint | None:
        if method == "basename":
            if kind == "path" or not args:
                return None
            return _as_text(self.taint(args[0], kind))
        if method in _PATH_BUILDERS or method in {"dirname", "extname", "toNamespacedPath"}:
            result = None
            for arg in args:
                result = _join(result, self.taint(arg, kind))
            return _as_text(result)
        return None

    def _html_replacement(self, args) -> bool | None:
        """True for a replace that turns ``<`` into an entity, False for one
        that writes a raw ``<`` back, None for any other replace."""
        if len(args) < 2:
            return None
        replacement = self.ctx.const_string(args[1])
        if replacement is None:
            return None
        if "<" in replacement:
            return False
        pattern = _unwrap(args[0])
        if pattern is None or pattern.type not in {"regex", "string"}:
            return None
        if "<" not in _text(self.source, pattern):
            return None
        if pattern.type == "regex":
            flags = pattern.child_by_field_name("flags")
            if flags is None or "g" not in _text(self.source, flags):
                return None
        elif pattern.type == "string":
            return None
        if re.search(r"&lt;|&#0*60;|&#x0*3c;", replacement, re.IGNORECASE):
            return True
        return None

    def _summary_taint(self, function, args, kind: str) -> _Taint | None:
        params = _param_nodes(function)
        seeded: dict[str, _Taint] = {}
        requests: dict[str, str] = {}
        first_label = None
        shapes = []
        for index, param in enumerate(params):
            if index >= len(args):
                break
            pattern = _param_pattern(param)
            if pattern is None or pattern.type != "identifier":
                continue
            framework = self._request_object(args[index])
            if framework is not None:
                requests[_text(self.source, pattern)] = framework
                shapes.append((index, framework))
                first_label = first_label or _label(self.source, args[index])
                continue
            arg_taint = self.taint(args[index], kind)
            if arg_taint is None:
                continue
            seeded[_text(self.source, pattern)] = arg_taint
            shapes.append((index, arg_taint.shape))
            if first_label is None:
                first_label = arg_taint.label
        if not (seeded or requests) or self.depth >= _MAX_SUMMARY_DEPTH:
            return None
        key = (function.id, tuple(shapes), kind)
        if key in self.ctx.summary_memo:
            shape = self.ctx.summary_memo[key]
            if shape is None:
                return None
            return _Taint(first_label, shape)
        if function.id in self.ctx.summary_active:
            return None
        self.ctx.summary_active.add(function.id)
        try:
            spec = _HandlerSpec(
                func=function, framework="helper", request_names=requests, seeded=seeded
            )
            result = _HandlerTaint(self.ctx, spec, self.depth + 1).returned_taint(kind)
        finally:
            self.ctx.summary_active.discard(function.id)
        shape = result.shape if result is not None else None
        self.ctx.summary_memo[key] = shape
        if shape is None:
            return None
        return _Taint(first_label, shape)

    def _hono_raw_request_object(self, node) -> str | None:
        path = _member_path(self.source, node)
        if path is None or len(path) != 3 or path[1:] != ["req", "raw"]:
            return None
        if self._shadowed(node, path[0]):
            return None
        return "fetch" if self.spec.request_names.get(path[0]) == "hono" else None

    def _request_object(self, node) -> str | None:
        """The framework of a request object that is passed on as a whole."""
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            name = _text(self.source, node)
            return None if self._shadowed(node, name) else self.spec.request_names.get(name)
        if node.type == "member_expression":
            return self._hono_raw_request_object(node)
        return None

    def return_values(self) -> list:
        body = self.body
        if body is None:
            return []
        if body.type != "statement_block":
            return [body]
        values = []
        for node in self.nodes:
            if node.type != "return_statement":
                continue
            if self._inside_inner_function(node):
                continue
            for child in node.named_children:
                if child.type != "comment":
                    values.append(child)
                    break
        return values

    def returned_taint(self, kind: str) -> _Taint | None:
        result = None
        for expr in self.return_values():
            if not self.is_guarded(expr, kind):
                result = _join(result, self.taint(expr, kind))
        return result

    def is_guarded(self, expr, kind: str) -> bool:
        """Checks on the way to ``expr`` answer for all its request data."""
        leaves = self.tainted_leaves(expr, kind)
        return bool(leaves) and all(
            self.leaf_safe(leaf, kind, expr, expr, proof_only=True) for leaf in leaves
        )

    def _inside_inner_function(self, node) -> bool:
        current = node.parent
        while current is not None and current.id != self.func.id:
            if current.type in _FUNCTION_TYPES:
                return True
            current = current.parent
        return False

    def derived_names(self, node, kind: str) -> list[tuple[str, str]]:
        names: list[tuple[str, str]] = []
        seen: set[str] = set()
        for sub in _iter_nodes(node):
            if sub.type != "identifier":
                continue
            name = _text(self.source, sub)
            if name in seen:
                continue
            taint = self.taint(sub, kind)
            if taint is None:
                continue
            seen.add(name)
            names.append((name, taint.label))
            if len(names) >= 4:
                break
        return names

    def _branch_allowlisted(self, condition, branch, truth: bool) -> bool:
        if condition is None or branch is None:
            return False
        subject = _subject(self.source, branch)
        return any(
            fact.subject == subject
            and (
                fact.kind == "strict"
                or (fact.kind == "in_list" and _safe_path_values(fact.data))
            )
            for fact in self._condition_facts(condition, truth, 0)
        )

    def _membership_result_facts(self, subject, guard_end: int) -> list[_Fact]:
        """``const r = await lookup(key); if (r == null) return 404;`` where the
        same-file ``lookup`` returns a non-null value only inside
        ``if (known.has(param))``: past the guard, ``key`` is a member of a
        server-side collection (``in_set``)."""
        subject = _unwrap(subject)
        if subject is None or subject.type != "identifier":
            return []
        selected, _ = self._selected_events(_text(self.source, subject), subject)
        if len(selected) != 1 or selected[0].mode not in {"decl", "assign"}:
            return []
        value = _unwrap(selected[0].value)
        if value is None or value.type != "call_expression":
            return []
        callee = _unwrap(value.child_by_field_name("function"))
        if callee is None or callee.type != "identifier":
            return []
        function = self.ctx.function_at(callee)
        args = _call_args(value)
        if function is None:
            return []
        index = _membership_lookup_parameter(self.ctx, function)
        if index is None or index >= len(args):
            return []
        return [_Fact(_subject(self.source, args[index]), "in_set", guard_end)]

    def facts_at(self, sink) -> list[_Fact]:
        if sink.id in self._fact_memo:
            return self._fact_memo[sink.id]
        facts: list[_Fact] = []
        for node in self.if_nodes:
            if node.start_byte >= sink.start_byte:
                break
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if condition is None:
                continue
            guarded = False
            if _contains(consequence, sink):
                facts.extend(
                    self._condition_facts(condition, True, consequence.start_byte)
                )
                guarded = True
            elif alternative is not None and _contains(alternative, sink):
                facts.extend(
                    self._condition_facts(condition, False, alternative.start_byte)
                )
                guarded = True
            elif (
                node.end_byte <= sink.start_byte
                and _always_exits(consequence)
                and node.parent is not None
                and node.parent.type in _BLOCK_TYPES
                and _contains(_exit_scope(node.parent), sink)
            ):
                facts.extend(self._condition_facts(condition, False, node.end_byte))
                guarded = True
            condition_text = _text(self.source, condition)
            if guarded and _HOST_CHECK_RE.search(condition_text) and (
                _HOST_COMPARE_RE.search(condition_text)
            ):
                facts.append(_Fact("", "host_check", node.end_byte, condition_text))
        facts.extend(project_checks.facts_before(self, self.call_statements, sink))
        facts.extend(project_checks.same_file_facts(self, facts))
        self._fact_memo[sink.id] = facts
        return facts

    def _condition_facts(self, condition, truth: bool, guard_end: int) -> list[_Fact]:
        node = _unwrap(condition)
        if node is None:
            return []
        if node.type == "unary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and _text(self.source, operator) == "!":
                return self._condition_facts(
                    node.child_by_field_name("argument"), not truth, guard_end
                )
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            op = ""
            if operator is not None:
                op = _text(self.source, operator)
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (op == "&&" and truth) or (op == "||" and not truth):
                return self._condition_facts(
                    left, truth, guard_end
                ) + self._condition_facts(right, truth, guard_end)
            if op in {"&&", "||"}:
                return self._either_facts(left, right, truth, guard_end)
            if op in {"===", "==", "!==", "!="}:
                equal = op in {"===", "=="}
                return self._comparison_facts(left, right, equal == truth, guard_end)
            if op in {"<", ">=", ">", "<="}:
                return self._index_facts(left, right, op, truth, guard_end)
            return []
        key = lookup_key(self, node, truth)
        if key is not None:
            return [_Fact(_subject(self.source, key), LOOKUP_FACT, guard_end, key)]
        if node.type == "call_expression":
            return self._call_facts(
                node, truth, guard_end
            ) or project_checks.condition_facts(self, node, guard_end, truth=truth)
        if node.type == "identifier" and truth:
            return self._membership_result_facts(node, guard_end)
        if node.type == "identifier":
            return self._same_place(node, guard_end)
        return []

    def _either_facts(self, left, right, truth: bool, guard_end: int) -> list[_Fact]:
        """``a || b`` came out true (or ``a && b`` false), so only what both
        sides prove holds: ``type === 'asc' || type === 'desc'``, and
        ``file === root || file.startsWith(root + sep)``."""
        ours = self._condition_facts(left, truth, guard_end)
        theirs = self._condition_facts(right, truth, guard_end)
        facts = project_checks.shared_facts(ours, theirs)
        for proven, other in ((theirs, left), (ours, right)):
            facts.extend(
                fact for fact in proven if self._is_its_directory(other, truth, fact)
            )
        return facts

    def _is_its_directory(self, condition, truth: bool, fact: _Fact) -> bool:
        """``condition`` says the path equals the very directory that ``fact``
        keeps it in."""
        node = _unwrap(condition)
        if fact.kind != "starts" or node is None or node.type != "binary_expression":
            return False
        op = _text(self.source, node.child_by_field_name("operator"))
        if op not in ({"===", "=="} if truth else {"!==", "!="}):
            return False
        left = _subject(self.source, node.child_by_field_name("left"))
        right = _subject(self.source, node.child_by_field_name("right"))
        if fact.subject not in {left, right}:
            return False
        directory = right if fact.subject == left else left
        return re.match(rf"(?:`\$\{{)?{re.escape(directory)}(?![\w$.(\[])", fact.data["base"]) is not None

    def _comparison_facts(self, left, right, equal: bool, guard_end: int) -> list[_Fact]:
        left = _unwrap(left)
        right = _unwrap(right)
        if left is None or right is None:
            return []
        if not equal:
            for subject, other in ((left, right), (right, left)):
                if other.type in {"null", "undefined"}:
                    facts = self._membership_result_facts(subject, guard_end)
                    if facts:
                        return facts
        for subject, other in ((left, right), (right, left)):
            literal = self.ctx.const_string(other)
            if subject.type == "unary_expression" and literal is not None:
                operator = subject.child_by_field_name("operator")
                argument = subject.child_by_field_name("argument")
                if operator is not None and _text(self.source, operator) == "typeof":
                    if (equal and literal in {"string", "number", "boolean"}) or (
                        not equal and literal == "object"
                    ):
                        return [_Fact(_subject(self.source, argument), "typed", guard_end)]
                    return []
            if literal == "" and equal:
                same = self._same_place(subject, guard_end)
                if same:
                    return same
            if literal is not None and equal:
                return [_Fact(_subject(self.source, subject), "in_list", guard_end, {literal})]
            if literal is not None and other.type in {"string", "template_string"}:
                return [
                    _Fact(_subject(self.source, subject), "not_in_list", guard_end, {literal})
                ]
            if subject.type == "call_expression" and other.type in {"number", "unary_expression"}:
                number = _text(self.source, other).replace(" ", "")
                facts = self._indexof_fact(subject, number, equal, guard_end)
                if facts:
                    return facts
            if subject.type == "true" or other.type == "true":
                continue
        if left.type == "call_expression" and right.type in {"true", "false"}:
            truth = (right.type == "true") == equal
            return self._call_facts(left, truth, guard_end)
        return []

    def _index_facts(self, left, right, op: str, truth: bool, guard_end: int) -> list[_Fact]:
        left = _unwrap(left)
        right = _unwrap(right)
        if left is None or right is None or left.type != "call_expression":
            return []
        number = _text(self.source, right).replace(" ", "")
        found = (op == ">=" and number == "0") or (op == ">" and number == "-1")
        missing = (op == "<" and number == "0") or (op == "<=" and number == "-1")
        if not found and not missing:
            return []
        present = (found and truth) or (missing and not truth)
        return self._indexof_presence(left, present, guard_end)

    def _indexof_fact(self, call, number: str, equal: bool, guard_end: int) -> list[_Fact]:
        if number != "-1":
            return []
        return self._indexof_presence(call, not equal, guard_end)

    def _indexof_presence(self, call, present: bool, guard_end: int) -> list[_Fact]:
        callee = _unwrap(call.child_by_field_name("function"))
        args = _call_args(call)
        if callee is None or callee.type != "member_expression" or not args:
            return []
        prop = callee.child_by_field_name("property")
        if prop is None or _text(self.source, prop) != "indexOf":
            return []
        obj = callee.child_by_field_name("object")
        needle = self.ctx.const_string(args[0])
        if needle is not None and ".." in needle and not present:
            return [_Fact(_subject(self.source, obj), "no_dotdot", guard_end)]
        if needle == "/" and not present:
            return [_Fact(_subject(self.source, obj), "one_segment", guard_end)]
        values = self.ctx.string_list(obj)
        if values is not None and present:
            return [_Fact(_subject(self.source, args[0]), "in_list", guard_end, set(values))]
        return []

    def _joined_start_fact(self, joined, prefix, truth, guard_end) -> list[_Fact]:
        """``path.resolve(root, name).startsWith(root + path.sep)``."""
        kind = project_checks.joined_kind(self, joined)
        if (
            not truth
            or kind is None
            or not self.ctx.separator_prefix(prefix)
            or self.taint(prefix, "raw") is not None
        ):
            return []
        return [_Fact(_subject(self.source, _call_args(joined)[-1]), kind, guard_end)]

    def _relative_path_call(self, node):
        """``path.relative(root, file)`` behind ``const rel = ...``."""
        if node.type != "identifier":
            return node
        events = self.events.get(_text(self.source, node), [])
        if len(events) != 1 or events[0].mode != "decl":
            return node
        value = _unwrap(events[0].value)
        if self.ctx.path_method(value) != "relative":
            return node
        for arg in _call_args(value):
            if arg.type == "identifier" and self.reassigned_between(
                _text(self.source, arg), value.end_byte, node.start_byte
            ):
                return node
        return value

    def _same_place(self, relative, guard_end: int) -> list[_Fact]:
        """``path.relative(root, file) === ''``: the file is ``root``."""
        relative = self._relative_path_call(_unwrap(relative))
        args = _call_args(relative) if self.ctx.path_method(relative) == "relative" else []
        if len(args) != 2 or self.taint(args[0], "raw") is not None:
            return []
        return [_Fact(_subject(self.source, args[1]), "contained", guard_end, {})]

    def _call_facts(self, call, truth: bool, guard_end: int) -> list[_Fact]:
        callee = _unwrap(call.child_by_field_name("function"))
        args = _call_args(call)
        if callee is None:
            return []
        if callee.type == "identifier":
            name = _text(self.source, callee)
            binding = self.ctx.named_import(callee)
            if truth and args and (
                name == "isValidObjectId"
                or (binding is not None and binding[1] in {"isValidObjectId", "isMongoId"})
            ):
                return [_Fact(_subject(self.source, args[0]), "typed", guard_end)]
            return []
        if callee.type != "member_expression":
            return []
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return []
        method = _text(self.source, prop)
        if method == "startsWith" and args:
            prefix = self.ctx.const_string(args[0])
            subject = obj
            normalized = False
            obj = self._relative_path_call(obj)
            inner_method = self.ctx.path_method(obj)
            inner_args = _call_args(obj) if inner_method is not None else []
            if inner_method == "relative" and len(inner_args) == 2:
                if (
                    prefix is not None
                    and prefix.startswith("..")
                    and not truth
                    and self.taint(inner_args[0], "raw") is None
                ):
                    target = _subject(self.source, inner_args[1])
                    return [_Fact(target, "contained", guard_end, {})]
                return []
            if inner_method in _PATH_NORMALIZERS and inner_args:
                subject = inner_args[-1]
                normalized = True
                if len(inner_args) > 1:
                    return self._joined_start_fact(obj, args[0], truth, guard_end)
            kind = "starts"
            if not truth:
                kind = "not_starts"
            data = {
                "prefix": prefix,
                "normalized": normalized,
                "prefix_tainted": self.taint(args[0], "raw") is not None,
                "separator": self.ctx.separator_prefix(args[0]),
                "base": _subject(self.source, args[0]),
            }
            return [_Fact(_subject(self.source, subject), kind, guard_end, data)]
        if method == "endsWith" and args and truth:
            suffix = self.ctx.const_string(args[0])
            if suffix is not None and suffix.startswith(".") and len(suffix) > 3:
                return [_Fact(_subject(self.source, obj), "host_suffix", guard_end, suffix)]
            return []
        if method == "includes" and args:
            needle = self.ctx.const_string(args[0])
            if needle is not None and ".." in needle and not truth:
                return [_Fact(_subject(self.source, obj), "no_dotdot", guard_end)]
            if needle == "/" and not truth:
                return [_Fact(_subject(self.source, obj), "one_segment", guard_end)]
            values = self.ctx.string_list(obj)
            if values is not None and truth:
                return [_Fact(_subject(self.source, args[0]), "in_list", guard_end, set(values))]
            if values is not None:
                return [
                    _Fact(_subject(self.source, args[0]), "not_in_list", guard_end, set(values))
                ]
            return []
        if method == "hasOwnProperty" and args and truth:
            return [_Fact(_subject(self.source, args[-1]), "own_key", guard_end)]
        if method == "hasOwn" and len(args) == 2 and truth:
            return [_Fact(_subject(self.source, args[1]), "own_key", guard_end)]
        if method == "call" and len(args) == 2 and truth:
            if _text(self.source, obj).replace(" ", "").endswith("hasOwnProperty"):
                return [_Fact(_subject(self.source, args[1]), "own_key", guard_end)]
        if method == "has" and args and truth:
            values = self.ctx.string_list(obj)
            if values is not None:
                return [_Fact(_subject(self.source, args[0]), "in_list", guard_end, set(values))]
            return []
        if method == "test" and args and obj.type == "regex":
            pattern = obj.child_by_field_name("pattern")
            flags = obj.child_by_field_name("flags")
            pattern_text = ""
            flags_text = ""
            if pattern is not None:
                pattern_text = _text(self.source, pattern)
            if flags is not None:
                flags_text = _text(self.source, flags)
            if truth and _strict_regex(pattern_text, flags_text):
                return [_Fact(_subject(self.source, args[0]), "strict", guard_end)]
            if not truth and re.fullmatch(r"\\\.\\\.", pattern_text):
                return [_Fact(_subject(self.source, args[0]), "no_dotdot", guard_end)]
            return []
        callee_path = _member_path(self.source, callee) or []
        if (
            args
            and truth
            and (
                method in {"isValidObjectId", "isMongoId"}
                or (method == "isValid" and "ObjectId" in callee_path)
            )
        ):
            return [_Fact(_subject(self.source, args[0]), "typed", guard_end)]
        if method in {"isInteger", "isSafeInteger", "isInt", "isUUID", "isNumeric"} and args and truth:
            return [_Fact(_subject(self.source, args[0]), "strict", guard_end)]
        return []

    def reassigned_between(self, name: str, start: int, end: int, sink=None) -> bool:
        for event in self.events.get(name, []):
            if not start < event.pos <= end:
                continue
            if event.mode == "aug" and self.ctx.const_string(event.value) is not None:
                continue
            if sink is not None and self._ends_before(event.node, sink):
                continue
            return True
        return False

    def tainted_leaves(self, expr, kind: str) -> list:
        leaves: list = []
        stack = [_unwrap(expr)]
        while stack:
            node = _unwrap(stack.pop())
            if node is None or node.type in _FUNCTION_TYPES:
                continue
            if node.type in {"identifier", "shorthand_property_identifier"}:
                if self.taint(node, kind) is not None:
                    leaves.append(node)
                continue
            if node.type in {"member_expression", "subscript_expression"}:
                if self.taint(node, kind) is not None:
                    leaves.append(node)
                continue
            if node.type == "call_expression":
                if self.taint(node, kind) is None:
                    continue
                callee = _unwrap(node.child_by_field_name("function"))
                args = _call_args(node)
                if self._call_source(node, callee, args) is not None or (
                    kind == "path" and cleaned_text.is_one_part(self.ctx, node)
                ):
                    leaves.append(node)
                    continue
                if callee is not None and callee.type == "member_expression":
                    stack.append(callee.child_by_field_name("object"))
                stack.extend(args)
                continue
            stack.extend(node.named_children)
        return leaves

    def all_leaves(self, expr) -> list:
        leaves: list = []
        stack = [_unwrap(expr)]
        while stack:
            node = _unwrap(stack.pop())
            if node is None or node.type in _FUNCTION_TYPES:
                continue
            if node.type in {"identifier", "member_expression", "subscript_expression"}:
                leaves.append(node)
                continue
            if node.type in {"string", "template_string", "number", "true", "false", "null"}:
                if node.type == "template_string":
                    for child in node.named_children:
                        if child.type == "template_substitution":
                            stack.extend(child.named_children)
                continue
            if node.type == "call_expression":
                callee = _unwrap(node.child_by_field_name("function"))
                if callee is not None and callee.type == "member_expression":
                    stack.append(callee.child_by_field_name("object"))
                stack.extend(_call_args(node))
                continue
            stack.extend(node.named_children)
        return leaves

    def leaf_safe(
        self,
        leaf,
        kind: str,
        sink,
        sink_expr,
        depth: int = 0,
        proof_only: bool = False,
        *,
        outer: Place = NOWHERE,
    ) -> bool:
        subject = _subject(self.source, leaf)
        facts = []
        for fact in self.facts_at(sink):
            if leaf.type == "identifier" and self.reassigned_between(
                subject, fact.guard_end, sink.start_byte, sink
            ):
                continue
            facts.append(fact)
        own = [f for f in facts if f.subject == subject]
        if any(f.kind == "strict" for f in own):
            return True
        if kind in _IN_LIST_SAFE_KINDS and any(f.kind == "in_list" for f in own):
            return True
        if kind == REGEX_KIND and looked_up(
            self, subject, facts, lambda node: _subject(self.source, node)
        ):
            return True
        if kind == "nosql" and any(f.kind == "typed" for f in own):
            return True
        place = place_of(self.ctx, leaf, sink_expr, outer) if kind == "path" else outer
        if kind == "path" and (
            self._path_fact_safe(leaf, own, sink_expr, place)
            or (self._is_one_part(leaf) and names_one_entry(self.ctx, place, sink))
        ):
            return True
        if kind == "path" and any(
            f.kind == "in_set"
            or (f.kind == "in_list" and _safe_path_values(f.data))
            for f in own
        ):
            return True
        if kind in {"ssrf", "redirect"}:
            for base in self._url_bases(leaf):
                if self._host_fact_safe(base, facts, [f for f in facts if f.subject == base]):
                    return True
            root = _chain_root(self.source, leaf)
            if not proof_only and root is not None:
                pattern = re.compile(rf"(?<![\w$.]){re.escape(_text(self.source, root))}\b")
                if any(
                    f.kind == "host_check" and pattern.search(f.data) for f in facts
                ):
                    return True
        if kind == "redirect" and self._relative_redirect_safe(own):
            return True
        if leaf.type == "identifier" and depth < _MAX_LEAF_DEPTH:
            selected, _ = self._selected_events(subject, leaf)
            values = [
                e.value
                for e in selected
                if e.value is not None
                and not (
                    e.mode == "destructure"
                    and self._destructured_request_field(e, subject) is not None
                )
            ]
            if values and all(
                self._value_safe(
                    value, kind, sink, sink_expr, depth + 1, proof_only, outer=place
                )
                for value in values
            ):
                return True
        return False

    def _value_safe(
        self,
        value,
        kind: str,
        sink,
        sink_expr,
        depth: int,
        proof_only: bool,
        *,
        outer: Place,
    ) -> bool:
        if self.taint(value, kind) is None:
            return not proof_only
        leaves = self.tainted_leaves(value, kind)
        if not leaves:
            return False
        return all(
            self.leaf_safe(
                leaf, kind, sink, sink_expr, depth, proof_only, outer=outer
            )
            for leaf in leaves
        )

    def _is_one_part(self, leaf) -> bool:
        """The text was cleaned of every ``/``."""
        if leaf.type != "identifier":
            return cleaned_text.is_one_part(self.ctx, leaf)
        selected, _ = self._selected_events(_text(self.source, leaf), leaf)
        return bool(selected) and all(
            event.mode in {"decl", "assign"}
            and cleaned_text.is_one_part(self.ctx, event.value)
            for event in selected
        )

    def _path_fact_safe(
        self, leaf, own: list[_Fact], sink_expr, place: Place
    ) -> bool:
        for fact in own:
            if fact.kind == "contained":
                return True
            if (
                fact.kind == "starts"
                and fact.data.get("prefix") not in {"", "/", "."}
                and fact.data.get("separator")
                and not fact.data.get("prefix_tainted")
            ):
                if fact.data.get("normalized") or self._is_normalized(leaf):
                    return True
            if (
                fact.kind == "starts"
                and not fact.data.get("prefix_tainted")
                and fact.data.get("prefix") not in {"", "/", "."}
                and self._joins_rooted_normalized(leaf)
            ):
                # A prefix without a trailing separator is weak in general:
                # '/srv/files-old/x' starts with '/srv/files'. It holds here
                # because the request part went through path.normalize() while
                # rooted (it starts with '/'), which resolves every '..' at
                # the root, so nothing joined under the base can climb out of
                # it into a sibling such as '/srv/files-old'.
                return True
            if (
                fact.kind == project_checks.INSIDE_WHEN_RESOLVED
                and (place.behind or self._under_program_directory(leaf))
            ):
                return True
            if fact.kind == project_checks.INSIDE_AS_IT_IS and starts_the_path(
                self.ctx, leaf, sink_expr
            ):
                return True
            if fact.kind == "no_dotdot" and place.behind:
                return True
            if fact.kind == "one_segment" and (
                place.worded or self._segment_under_directory(leaf, sink_expr)
            ):
                # Without '/', the value is one path segment: under a fixed
                # directory it names an entry of that directory, or with '..'
                # the parent directory itself, which no file read returns.
                # Windows '\\' separators are outside this proof.
                return True
        return False

    def _under_program_directory(self, leaf) -> bool:
        """``path.join(ROOT, leaf)``, or a leaf that was built that way."""
        arguments = leaf.parent
        if arguments is not None and arguments.type == "arguments":
            if self._starts_at_program_directory(arguments.parent, leaf):
                return True
        if leaf.type != "identifier":
            return False
        selected, _ = self._selected_events(_text(self.source, leaf), leaf)
        return bool(selected) and all(
            event.mode in {"decl", "assign"}
            and self._starts_at_program_directory(_unwrap(event.value), None)
            for event in selected
        )

    def _starts_at_program_directory(self, call, leaf) -> bool:
        if self.ctx.path_method(call) not in {"join", "resolve"}:
            return False
        first = _unwrap(_call_args(call)[0]) if _call_args(call) else None
        if first is None or (leaf is not None and first.id == leaf.id):
            return False
        return self.taint(first, "raw") is None

    def _segment_under_directory(self, leaf, sink_expr) -> bool:
        """The leaf is the last argument of ``path.join/resolve`` whose
        earlier arguments are untainted and not empty."""
        parent = leaf.parent
        if parent is None or parent.type != "arguments":
            return False
        call = parent.parent
        if self.ctx.path_method(call) not in {"join", "resolve"}:
            return False
        args = _call_args(call)
        if (
            len(args) < 2
            or _unwrap(args[-1]) is None
            or _unwrap(args[-1]).id != leaf.id
        ):
            return False
        bases = args[:-1]
        return all(self.taint(base, "raw") is None for base in bases) and any(
            self.ctx.const_string(base) not in {None, "", "/", "."} for base in bases
        )

    def _joins_rooted_normalized(self, leaf) -> bool:
        """``path.resolve(base, path.normalize(req.path).replace(/^\\/+/, ''))``:
        an untainted base joined with a request part that was normalized while
        it started with '/'."""
        if leaf.type != "identifier":
            return False
        selected, _ = self._selected_events(_text(self.source, leaf), leaf)
        if len(selected) != 1 or selected[0].mode != "decl":
            return False
        value = _unwrap(selected[0].value)
        if self.ctx.path_method(value) not in {"join", "resolve"}:
            return False
        args = _call_args(value)
        if len(args) < 2:
            return False
        if any(self.taint(arg, "raw") is not None for arg in args[:-1]):
            return False
        part = _unwrap(args[-1])
        for _ in range(4):
            if part is None or part.type != "call_expression":
                return False
            inner_callee = _unwrap(part.child_by_field_name("function"))
            inner_args = _call_args(part)
            if self.ctx.path_method(part) == "normalize" and inner_args:
                return self._rooted(inner_args[0])
            if inner_callee is None or inner_callee.type != "member_expression":
                return False
            method = _text(self.source, inner_callee.child_by_field_name("property"))
            receiver = _unwrap(inner_callee.child_by_field_name("object"))
            if method not in {"replace", "replaceAll"} or len(inner_args) != 2:
                return False
            replacement = self.ctx.const_string(inner_args[1])
            if replacement is None or ".." in replacement:
                return False
            part = receiver
        return False

    def _rooted(self, node) -> bool:
        """The value starts with '/': Express ``req.path``, or a literal,
        template or ``+`` chain whose fixed start is '/'."""
        node = _unwrap(node)
        if node is None:
            return False
        path = _member_path(self.source, node)
        if (
            path is not None
            and len(path) == 2
            and path[1] == "path"
            and self.spec.request_names.get(path[0]) in {"express", _LONE_REQUEST}
        ):
            return True
        return self.static_prefix(node).startswith("/")

    def _is_normalized(self, leaf) -> bool:
        if leaf.type != "identifier":
            return False
        selected, _ = self._selected_events(_text(self.source, leaf), leaf)
        if not selected:
            return False
        return all(
            event.mode == "decl" and self._normalizes(event.value) for event in selected
        )

    def _normalizes(self, call) -> bool:
        if self.ctx.is_realpath(call):
            return True
        return self.ctx.path_method(call) in _PATH_NORMALIZERS and not (
            self._climbs_first(_call_args(_unwrap(call)))
        )

    def _climbs_first(self, args) -> bool:
        """``path.join('..', name)`` keeps a leading ``..`` that a prefix
        check cannot tell from one in ``name``."""
        first = self.ctx.const_string(args[0]) if args else None
        return first is not None and first.startswith("..")

    def _url_bases(self, leaf) -> list[str]:
        """``u.href`` is checked through ``u``: a guard on ``u.hostname``
        covers every serialisation of the same URL object."""
        bases = [_subject(self.source, leaf)]
        node = _unwrap(leaf)
        while node is not None and node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is None or _text(self.source, prop) not in {
                "href",
                "toString",
                "pathname",
                "search",
                "hash",
            }:
                break
            node = _unwrap(node.child_by_field_name("object"))
            bases.append(_subject(self.source, node))
        return bases

    def _host_fact_safe(self, subject: str, facts: list[_Fact], own: list[_Fact]) -> bool:
        hosts = {
            subject + ".hostname",
            subject + ".host",
            subject + ".origin",
            "newURL(" + subject + ").hostname",
            "newURL(" + subject + ").host",
            "newURL(" + subject + ").origin",
        }
        for fact in facts:
            if fact.subject in hosts and fact.kind in {"in_list", "host_suffix"}:
                return True
        for fact in own:
            if fact.kind == "starts" and _fixed_host_prefix(fact.data.get("prefix") or ""):
                return True
            if fact.kind == "in_list":
                return True
        return False

    def _relative_redirect_safe(self, own: list[_Fact]) -> bool:
        starts_slash = any(
            f.kind == "starts" and f.data.get("prefix") == "/" for f in own
        )
        rejects_double = any(
            f.kind == "not_starts" and f.data.get("prefix") in {"//", "/\\"} for f in own
        )
        relative_prefix = any(
            f.kind == "starts" and _safe_relative_prefix(f.data.get("prefix") or "")
            for f in own
        )
        return relative_prefix or (starts_slash and rejects_double)

    def static_prefix(self, node, depth: int = 0) -> str:
        node = _unwrap(node)
        if node is None or depth > 6:
            return ""
        value = self.ctx.const_string(node)
        if value is not None:
            return value
        if node.type == "template_string":
            prefix = ""
            for child in node.children:
                if child.type == "`":
                    continue
                if child.type == "template_substitution":
                    inner = next(iter(child.named_children), None)
                    prefix += self.static_prefix(inner, depth + 1)
                    return prefix
                prefix += _text(self.source, child)
            return prefix
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is None or _text(self.source, operator) != "+":
                return ""
            left = node.child_by_field_name("left")
            left_value = self.ctx.const_string(left)
            if left_value is not None:
                return left_value + self.static_prefix(node.child_by_field_name("right"), depth + 1)
            return self.static_prefix(left, depth + 1)
        if node.type == "identifier" and depth < 6:
            selected, strong = self._selected_events(_text(self.source, node), node)
            if strong and len(selected) == 1 and selected[0].mode == "decl":
                return self.static_prefix(selected[0].value, depth + 1)
        return ""


def _fixed_host_prefix(prefix: str) -> bool:
    match = re.match(r"^https?://([^/?#\\]+)([/?#].*)", prefix, re.IGNORECASE)
    return bool(match and match.group(1))


def _safe_relative_prefix(prefix: str) -> bool:
    if not prefix:
        return False
    if prefix[0] in "?#":
        return True
    if prefix.startswith(("./", "../")):
        return True
    if prefix[0] == "/" and len(prefix) > 1 and prefix[1] not in "/\\":
        return True
    return False


def safe_redirect_prefix(prefix: str) -> bool:
    return _fixed_host_prefix(prefix) or _safe_relative_prefix(prefix)


def _evidence(
    taint: _HandlerTaint,
    expr,
    label: str,
    kind: str,
    *,
    sink: str,
    missing_guard: str,
) -> dict[str, Any]:
    path = [
        f"untrusted `{name}` from {origin}"
        for name, origin in taint.derived_names(expr, kind)
    ]
    if not path:
        path = [f"untrusted input from {label}"]
    path.append(f"reaches {sink}")
    return {
        "evidence_kind": "ts_request_taint",
        "framework": taint.spec.framework,
        "source": label,
        "sources": [label],
        "sink": sink,
        "path": path,
        "guards_seen": [],
        "guards_missing": [missing_guard],
        "analysis_complete": False,
    }


def _finding(
    file_path: str,
    node,
    rule_id: str,
    severity: str,
    message: str,
    evidence: dict[str, Any] | None,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "file": str(file_path),
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
    }
    if evidence is not None:
        finding["security_evidence"] = evidence
    return finding


def _check_tls_env(source: bytes, root, file_path: str) -> list[dict[str, Any]]:
    findings = []
    for node in _iter_nodes(root):
        if node.type != "assignment_expression":
            continue
        left = node.child_by_field_name("left")
        right = _unwrap(node.child_by_field_name("right"))
        if left is None or right is None:
            continue
        path = _member_path(source, left)
        if path != ["process", "env", _TLS_ENV]:
            continue
        value = _string_value(source, right)
        if value is None and right.type == "number":
            value = _text(source, right)
        if value is None or value.strip() != "0":
            continue
        findings.append(
            _finding(
                file_path,
                node,
                "SKY-D210",
                "HIGH",
                "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate "
                "verification for every outbound connection in the process",
                None,
            )
        )
    return findings


def _check_reject_unauthorized(
    source: bytes, root, file_path: str
) -> list[dict[str, Any]]:
    """``{ rejectUnauthorized: false }`` in an options object (``https.Agent``,
    ``tls.connect``, ``https.request``, ``pg``'s ``ssl``): certificate
    verification off for that connection."""
    findings = []
    for node in _iter_nodes(root):
        if node.type != "pair":
            continue
        key = node.child_by_field_name("key")
        value = _unwrap(node.child_by_field_name("value"))
        if key is None or value is None or value.type != "false":
            continue
        name = _text(source, key)
        if key.type == "string":
            name = _string_value(source, key)
        if name != _REJECT_UNAUTHORIZED:
            continue
        findings.append(
            _finding(
                file_path,
                node,
                "SKY-D210",
                "HIGH",
                "rejectUnauthorized: false disables TLS certificate "
                "verification for this connection",
                None,
            )
        )
    return findings


def _exit_scope(block):
    """The block an early exit in ``block`` guards. An exit inside a ``try``
    body also guards the statements after the ``try`` when every ``catch``
    exits too and there is no ``finally``."""
    for _ in range(4):
        statement = block.parent
        if (
            statement is None
            or statement.type != "try_statement"
            or statement.child_by_field_name("finalizer") is not None
        ):
            return block
        body = statement.child_by_field_name("body")
        handler = statement.child_by_field_name("handler")
        if body is None or body.id != block.id:
            return block
        if handler is not None:
            handler_body = handler.child_by_field_name("body")
            if handler_body is None or not _always_exits(handler_body):
                return block
        outer = statement.parent
        if outer is None or outer.type not in _BLOCK_TYPES:
            return block
        block = outer
    return block


def _safe_path_values(values) -> bool:
    """Allowlisted literals that cannot leave a directory."""
    return bool(values) and all(
        isinstance(value, str)
        and ".." not in value
        and not value.startswith(("/", "\\"))
        and ":" not in value
        for value in values
    )


def _membership_lookup_parameter(ctx: _FileContext, function) -> int | None:
    """The parameter a same-file lookup checks for membership before it
    returns anything but null: every non-null ``return`` sits inside
    ``if (collection.has(param))`` (or a literal-list ``includes``)."""
    source = ctx.source
    params = []
    for param in _param_nodes(function):
        pattern = _param_pattern(param)
        params.append(_text(source, pattern) if pattern is not None else None)
    body = function.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return None
    checked: set[int] = set()
    found_guarded_return = False
    for node in _iter_nodes(body):
        if node is not body and node.type in _FUNCTION_TYPES:
            continue
        if node.type != "return_statement":
            continue
        value = _unwrap(next(iter(node.named_children), None))
        if value is None or value.type in {"null", "undefined", "false"}:
            continue
        guard = node.parent
        index = None
        while guard is not None and guard.id != body.id:
            if guard.type == "if_statement":
                consequence = guard.child_by_field_name("consequence")
                if consequence is not None and _contains(consequence, node):
                    index = _membership_test_parameter(
                        source, ctx, guard.child_by_field_name("condition"), params
                    )
                    if index is not None:
                        break
            guard = guard.parent
        if index is None:
            return None
        checked.add(index)
        found_guarded_return = True
    if not found_guarded_return or len(checked) != 1:
        return None
    return checked.pop()


def _membership_test_parameter(source: bytes, ctx: _FileContext, condition, params):
    condition = _unwrap(condition)
    if condition is None or condition.type != "call_expression":
        return None
    callee = _unwrap(condition.child_by_field_name("function"))
    args = _call_args(condition)
    if callee is None or callee.type != "member_expression" or len(args) != 1:
        return None
    method = _text(source, callee.child_by_field_name("property"))
    receiver = _unwrap(callee.child_by_field_name("object"))
    if method == "includes" and ctx.string_list(receiver) is None:
        return None
    if method not in {"has", "includes"}:
        return None
    root = _chain_root(source, receiver)
    if root is not None and _text(source, root) in params:
        # A collection the caller passes in proves nothing.
        return None
    name = _text(source, _unwrap(args[0]))
    return params.index(name) if name in params else None


def _object_option_true(source: bytes, node, key: str) -> bool:
    node = _unwrap(node)
    if node is None or node.type != "object":
        return False
    for child in node.named_children:
        if child.type != "pair":
            continue
        name = child.child_by_field_name("key")
        value = _unwrap(child.child_by_field_name("value"))
        if (
            name is not None
            and _text(source, name).strip("'\"") == key
            and value is not None
            and value.type == "true"
        ):
            return True
    return False


def _calls_in_code(code: str) -> list[tuple[list[str], list[str]]]:
    """``[(callee path, identifier arguments)]`` for the calls in a short
    JavaScript code string (``'safeEval(orderLinesData)'`` gives
    ``[(['safeEval'], ['orderLinesData'])]``)."""
    from skylos.visitors.languages.typescript.core import TypeScriptCore

    source = code.encode("utf-8", errors="replace")
    core = TypeScriptCore("sandbox.js", source)
    root = core.root_node
    if root is None or root.has_error:
        return []
    calls = []
    for node in _iter_nodes(root):
        if node.type != "call_expression":
            continue
        path = _member_path(source, node.child_by_field_name("function"))
        if path is None or len(path) > 2:
            continue
        arguments = [
            _text(source, arg)
            for arg in _call_args(node)
            if _unwrap(arg) is not None and _unwrap(arg).type == "identifier"
        ]
        calls.append((path, arguments))
    return calls


def _js_yaml_load_is_unsafe(file_path: str) -> bool:
    """js-yaml before 4 resolves ``!!js/function`` in ``load`` (the full
    schema); 4 removed it. Only a declared major version below 4 counts."""
    from skylos.visitors.languages.typescript.conventions import (
        declared_dependency_version,
    )

    spec = declared_dependency_version("js-yaml", file_path)
    if spec is None:
        return False
    match = re.search(r"(\d+)", spec)
    return match is not None and int(match.group(1)) < 4


class _SinkChecker:
    def __init__(
        self,
        ctx: _FileContext,
        taint: _HandlerTaint,
        file_path: str,
        *,
        helper_ancestry: tuple = (),
    ):
        self.ctx = ctx
        self.source = ctx.source
        self.taint = taint
        self.file_path = file_path
        self.helper_ancestry = helper_ancestry
        self.findings: list[dict[str, Any]] = []
        self.safe_lines: dict[str, set[int]] = {}

    def _safe(self, rule_id: str, node) -> None:
        lines = self.safe_lines.setdefault(rule_id, set())
        lines.add(node.start_point[0] + 1)
        args = node.child_by_field_name("arguments")
        if args is not None:
            lines.add(args.start_point[0] + 1)

    def _report(self, node, rule_id, severity, message, expr, label, kind, sink, guard):
        item = _finding(
            self.file_path,
            node,
            rule_id,
            severity,
            message,
            _evidence(
                self.taint,
                expr,
                label,
                kind,
                sink=sink,
                missing_guard=guard,
            ),
        )
        if rule_id == "SKY-D211":
            item["_ts_sql_sink_span"] = (node.start_byte, node.end_byte)
        self.findings.append(item)

    def _unguarded(self, expr, kind: str, sink) -> _Taint | None:
        found = self.taint.taint(expr, kind)
        if found is None:
            return None
        leaves = self.taint.tainted_leaves(expr, kind)
        if leaves and all(
            self.taint.leaf_safe(leaf, kind, sink, expr) for leaf in leaves
        ):
            return None
        return found

    def run(self) -> None:
        for node in self.taint.nodes:
            if node.type == "call_expression":
                self._call(node)
            elif node.type == "new_expression":
                self._new(node)
            elif node.type == "assignment_expression":
                self._assignment(node)

    def _ssti_sink_label(self, callee) -> str | None:
        imported = self.ctx.module_names.invoked_member(callee)
        if imported is not None and imported[1] in _SSTI_MODULES.get(imported[0], ()):
            return f"{imported[0]}.{imported[1]}()"
        return None

    def _ssti(self, node, callee, args) -> None:
        if not args or not self.ctx.imports_template_engine:
            return
        sink_label = self._ssti_sink_label(callee)
        if sink_label is None:
            return
        found = self._unguarded(args[0], "template", node)
        if found is None:
            return
        self._report(
            node,
            "SKY-D349",
            "CRITICAL",
            f"Server-side template injection: request data reaches {sink_label} template source. Pass user input as template data, never as the template string.",
            args[0],
            found.label,
            "template",
            f"{sink_label} template",
            "passing user input as template context values instead of template source",
        )

    def _render(self, node, callee, args) -> None:
        """``res.render(view, locals)``: request data that names the view, or
        a request object spread into the locals, chooses which template file
        the view engine reads (``layout``, ``settings``, ``filename``)."""
        if callee.type != "member_expression":
            return
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if (
            prop is None
            or _text(self.source, prop) != "render"
            or obj is None
            or obj.type != "identifier"
            or _text(self.source, obj) not in self.taint.spec.response_names
        ):
            return
        view_taint = self._unguarded(args[0], "path", node)
        if view_taint is not None:
            self._report(
                node,
                "SKY-D215",
                "HIGH",
                "Path traversal: request data chooses the template that "
                "res.render() reads. Map the input to a fixed view name.",
                args[0],
                view_taint.label,
                "path",
                "res.render() view name",
                "a fixed view name or an allowlist",
            )
            return
        if len(args) < 2:
            return
        locals_node = _unwrap(args[1])
        candidates = []
        if locals_node is not None and locals_node.type == "object":
            for child in locals_node.named_children:
                if child.type == "spread_element":
                    candidates.append(next(iter(child.named_children), None))
                elif child.type == "pair":
                    key = child.child_by_field_name("key")
                    if key is not None and _text(self.source, key).strip(
                        "'\""
                    ) in {"layout", "settings", "filename", "root", "views"}:
                        candidates.append(child.child_by_field_name("value"))
        elif locals_node is not None:
            candidates.append(locals_node)
        for candidate in candidates:
            if candidate is None:
                continue
            found = self.taint.taint(candidate, "path")
            if found is None:
                continue
            spread = candidate.parent is not None and candidate.parent.type == "spread_element"
            # Only a request object brings its own keys; a local object
            # literal of request values (`{ userName, email }`) has fixed keys
            # and cannot set `layout`.
            if (spread or candidate is locals_node) and (
                found.shape != OBJECT or self._built_object_literal(candidate)
            ):
                continue
            self._report(
                node,
                "SKY-D215",
                "HIGH",
                "Path traversal: request data sets res.render() locals, so a "
                "field such as `layout` makes the view engine read any file. "
                "Pass only the fields the template needs.",
                candidate,
                found.label,
                "path",
                "res.render() view options",
                "copy named fields instead of spreading the request",
            )
            return

    def _built_object_literal(self, node) -> bool:
        node = _unwrap(node)
        if node is None:
            return False
        if node.type == "object":
            return True
        if node.type != "identifier":
            return False
        selected, _ = self.taint._selected_events(_text(self.source, node), node)
        values = [_unwrap(event.value) for event in selected]
        return bool(values) and all(
            value is not None and value.type == "object" for value in values
        )

    def _library_target(self, callee) -> tuple[str, str] | None:
        """(module, function) of ``mod.fn(...)`` through a default, namespace
        or ``require`` binding, or of ``fn(...)`` through a named import."""
        callee = _unwrap(callee)
        if callee is None:
            return None
        if callee.type in {"identifier", "shorthand_property_identifier"}:
            return self.ctx.named_import(callee)
        path = _member_path(self.source, callee)
        if path is None or len(path) != 2:
            return None
        module = self.ctx.module_of(_chain_root(self.source, callee))
        if module is None:
            return None
        return module, path[1]

    def _new(self, node) -> None:
        """``new vm.Script(code)``, ``new RegExp(pattern)``."""
        ctor = node.child_by_field_name("constructor")
        args = _call_args(node)
        check_request_regex(self, node, _unwrap(ctor), args, constructed=True)
        target = self._library_target(ctor)
        if target is None or not args:
            return
        module, name = target
        if module in _VM_MODULES and name == "Script":
            self._code_sink(node, args[0], "SKY-D202", "CRITICAL", "vm.Script()")

    def _library(self, node, callee, args) -> None:
        target = self._library_target(callee)
        if target is None:
            return
        module, name = target
        if module == "mathjs" and name in _MATHJS_EVALUATORS:
            self._code_sink(node, args[0], "SKY-D201", "CRITICAL", f"mathjs.{name}()")
        elif module in _VM_MODULES and name in _VM_CODE_FUNCS:
            if _string_value(self.source, _unwrap(args[0])) is not None:
                self._vm_sandbox_code(node, args)
            else:
                self._code_sink(node, args[0], "SKY-D202", "CRITICAL", f"vm.{name}()")
        elif (module, name) in _LIBRARY_EVALUATORS:
            self._code_sink(node, args[0], "SKY-D201", "HIGH", f"{module} {name}()")
        elif (module, name) in _UNSAFE_DESERIALIZERS:
            self._deserialize_sink(node, args[0], "CRITICAL", f"{module} {name}()")
        elif module == "js-yaml" and name in {"load", "loadAll"}:
            if _js_yaml_load_is_unsafe(self.file_path):
                self._deserialize_sink(
                    node, args[0], "HIGH", f"js-yaml 3 {name}() (full schema)"
                )
        elif (
            module in _XML_ENTITY_MODULES
            and name in _XML_ENTITY_PARSERS
            and len(args) > 1
            and _object_option_true(self.source, args[1], "noent")
        ):
            found = self._unguarded(args[0], "deser", node)
            if found is not None:
                self._report(
                    node,
                    "SKY-D236",
                    "CRITICAL",
                    f"XML external entity (XXE): request data is parsed by "
                    f"{module}.{name}() with noent: true, which substitutes "
                    "external entities. Remove noent.",
                    args[0],
                    found.label,
                    "deser",
                    f"{module}.{name}() with noent",
                    "parse without noent (entity substitution off)",
                )

    def _code_sink(self, node, code, rule_id, severity, sink_label) -> None:
        found = self._unguarded(code, "code", node)
        if found is None:
            return
        self._report(
            node,
            rule_id,
            severity,
            f"Code injection: request data is evaluated as code by {sink_label}.",
            code,
            found.label,
            "code",
            sink_label,
            "never evaluate request data; parse it with a fixed grammar",
        )

    def _deserialize_sink(self, node, data, severity, sink_label) -> None:
        found = self._unguarded(data, "deser", node)
        if found is None:
            return
        self._report(
            node,
            "SKY-D233",
            severity,
            f"Unsafe deserialization: request data reaches {sink_label}, which "
            "can rebuild and run functions.",
            data,
            found.label,
            "deser",
            sink_label,
            "JSON.parse or a safe schema loader",
        )

    def _vm_sandbox_code(self, node, args) -> None:
        """``vm.runInContext('safeEval(input)', { safeEval, input })``: the
        code is a fixed string, but it calls a sandbox function on sandbox
        data. Each call in the code is checked as if written in the handler,
        with sandbox names mapped to the values the sandbox object holds."""
        if len(args) < 2:
            return
        sandbox = self._object_literal(args[1])
        code = _string_value(self.source, _unwrap(args[0]))
        if sandbox is None or not code or len(code) > 2000:
            return
        for callee_names, arg_names in _calls_in_code(code):
            if not callee_names or callee_names[0] not in sandbox:
                continue
            holder = _unwrap(sandbox[callee_names[0]])
            if len(callee_names) == 1:
                target = self._library_target(holder)
            elif holder is not None and holder.type in {
                "identifier",
                "shorthand_property_identifier",
            }:
                module = self.ctx.module_of(holder)
                target = (module, callee_names[1]) if module else None
            else:
                target = None
            if target is None:
                continue
            for arg_name in arg_names:
                value = sandbox.get(arg_name)
                if value is None:
                    continue
                module, name = target
                label = f"{module} {name}() inside vm sandbox code"
                if (module, name) in _LIBRARY_EVALUATORS or (
                    module == "mathjs" and name in _MATHJS_EVALUATORS
                ):
                    self._code_sink(node, value, "SKY-D201", "HIGH", label)
                elif (module, name) in _UNSAFE_DESERIALIZERS or (
                    module == "js-yaml"
                    and name in {"load", "loadAll"}
                    and _js_yaml_load_is_unsafe(self.file_path)
                ):
                    self._deserialize_sink(node, value, "HIGH", label)

    def _object_literal(self, node, depth: int = 0) -> dict[str, Any] | None:
        node = _unwrap(node)
        if node is None or depth > 2:
            return None
        if node.type == "identifier":
            name = _text(self.source, node)
            if self.ctx.is_touched(node, self.ctx.mutated, self.ctx.assigned):
                return None
            selected, _ = self.taint._selected_events(name, node)
            if len(selected) != 1 or selected[0].value is None:
                return None
            return self._object_literal(selected[0].value, depth + 1)
        if node.type != "object":
            return None
        values: dict[str, Any] = {}
        for child in node.named_children:
            if child.type == "shorthand_property_identifier":
                values[_text(self.source, child)] = child
            elif child.type == "pair":
                key = child.child_by_field_name("key")
                value = child.child_by_field_name("value")
                if key is not None and value is not None:
                    values[_text(self.source, key).strip("'\"")] = value
            elif child.type == "spread_element":
                return None
        return values

    def _call(self, node) -> None:
        callee = _unwrap(node.child_by_field_name("function"))
        if callee is None:
            return
        args = _call_args(node)
        if self.ctx.is_exec_call(node):
            if args:
                self._command(node, args[0])
            return
        shell_call = (
            self.ctx.shell_process_calls.command_parts(node)
            if self.ctx.shell_process_calls is not None
            else None
        )
        if shell_call is not None:
            method, parts = shell_call
            for part in parts:
                if self._unguarded(part, "cmd", node) is not None:
                    self._command(node, part, method)
                    break
            return
        extra_shell = (
            self.ctx.execa_shell_calls.extra_command_parts(node)
            if self.ctx.execa_shell_calls is not None
            else None
        )
        if extra_shell is not None:
            provider, method, parts = extra_shell
            for part in parts:
                if self._unguarded(part, "cmd", node) is not None:
                    self._command(node, part, method, provider=provider)
                    break
            return
        if not args:
            return
        self._sql(node, callee, args)
        self._fs(node, callee, args)
        self._ssrf(node, callee, args)
        self._redirect(node, callee, args)
        self._response(node, callee, args)
        self._nosql(node, callee, args)
        self._merge(node, callee, args)
        self._library(node, callee, args)
        self._render(node, callee, args)
        self._ssti(node, callee, args)
        check_request_regex(self, node, callee, args, constructed=False)
        from .helper_sinks import check_project_helper_sink

        check_project_helper_sink(self, node, callee, args)

    def _command(
        self, node, first, method: str = "exec", provider: str = "child_process"
    ) -> None:
        found = self._unguarded(first, "cmd", node)
        if found is None:
            return
        self._report(
            node,
            "SKY-D212",
            "CRITICAL",
            f"Command injection: request data reaches {provider}.{method}() "
            "shell command text. Use an argument array with the shell disabled.",
            first,
            found.label,
            "cmd",
            f"{provider}.{method}() command",
            "argument array (execFile/spawn) or shell quoting",
        )

    def _is_request(self, obj) -> bool:
        """``req`` or the ``c.req`` of a context, not a handle it carries such
        as ``req.db``."""
        if obj.type == "member_expression":
            prop = obj.child_by_field_name("property")
            if _text(self.source, prop) not in _NESTED_REQUEST_NAMES:
                return False
            obj = obj.child_by_field_name("object")
        return self.taint._request_object(obj) is not None

    def _belongs_to_http_object(self, obj) -> bool:
        root = _chain_root(self.source, obj)
        if root is None:
            return False
        name = _text(self.source, root)
        return name in self.taint.spec.request_names or name in self.taint.spec.response_names

    def _sql(self, node, callee, args) -> None:
        if callee.type != "member_expression":
            return
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return
        method = _text(self.source, prop)
        if self._is_request(obj) or self._ssrf_target(callee, args):
            return
        if obj.type == "identifier" and _text(self.source, obj) in {
            "Promise",
            "Array",
            "Object",
            "JSON",
            "Math",
            "String",
            "Reflect",
        }:
            return
        query = args[0]
        inner = _unwrap(query)
        if inner is not None and inner.type == "object":
            query = _object_value(self.source, inner, "text") or _object_value(
                self.source, inner, "sql"
            )
            if query is None:
                return
        if method in _SQL_RAW_FRAGMENT_METHODS:
            needs_text = False
        elif method in _SQL_TEXT_METHODS:
            needs_text = True
        elif method in _QUERY_BUILDER_METHODS:
            if not any(
                name == "createQueryBuilder" for name, _ in _chain_calls(self.source, obj)
            ):
                return
            needs_text = False
        else:
            return
        found = self._unguarded(query, "sql", node)
        if found is None:
            return
        if needs_text and not self._looks_like_sql(query):
            return
        receiver = _text(self.source, obj)
        if len(receiver) > 40:
            receiver = receiver[:40] + "..."
        self._report(
            node,
            "SKY-D211",
            "CRITICAL",
            f"SQL injection: request data is built into the query text passed "
            f"to {receiver}.{method}(). Use placeholders with a values array or "
            "a tagged sql template.",
            query,
            found.label,
            "sql",
            f"{receiver}.{method}() query text",
            "parameterized query",
        )

    def _looks_like_sql(self, expr) -> bool:
        pieces: list[str] = []
        self._literal_pieces(expr, pieces, 0)
        text = " ".join(pieces)
        if _SQL_TEXT_RE.search(text):
            return True
        return False

    def _literal_pieces(self, node, pieces: list[str], depth: int) -> None:
        node = _unwrap(node)
        if node is None or depth > 6 or len(pieces) > 64:
            return
        if node.type == "string":
            pieces.append(_text(self.source, node)[1:-1])
            return
        if node.type == "template_string":
            for child in node.named_children:
                if child.type == "string_fragment":
                    pieces.append(_text(self.source, child))
                elif child.type == "template_substitution":
                    for inner in child.named_children:
                        self._literal_pieces(inner, pieces, depth + 1)
            return
        if node.type == "binary_expression":
            self._literal_pieces(node.child_by_field_name("left"), pieces, depth + 1)
            self._literal_pieces(node.child_by_field_name("right"), pieces, depth + 1)
            return
        if node.type == "identifier":
            name = _text(self.source, node)
            for event in self.taint.events.get(name, []):
                if event.value is not None and event.mode in {"decl", "assign", "aug"}:
                    self._literal_pieces(event.value, pieces, depth + 1)
            value = self.ctx.constant_at(node)
            if value is not None and name not in self.taint.events:
                self._literal_pieces(value, pieces, depth + 1)
            return
        if node.type == "call_expression":
            callee = _unwrap(node.child_by_field_name("function"))
            if callee is not None and callee.type == "member_expression":
                self._literal_pieces(callee.child_by_field_name("object"), pieces, depth + 1)
            for arg in _call_args(node):
                self._literal_pieces(arg, pieces, depth + 1)
            return
        if node.type in {"ternary_expression", "array"}:
            for child in node.named_children:
                self._literal_pieces(child, pieces, depth + 1)

    def _fs_paths(self, callee, args) -> tuple[str, list] | None:
        method = self.ctx.fs_member(callee)
        if method is None:
            return None
        label = f"{'.'.join(_member_path(self.source, callee) or [method])}()"
        if method in _FS_PATH_FUNCS:
            return label, args[:1]
        if method in _FS_TWO_PATH_FUNCS:
            return label, args[:2]
        return None

    def _fs(self, node, callee, args) -> None:
        targets = self._fs_paths(callee, args)
        if targets is None:
            self._send_file(node, callee, args)
            return
        label, paths = targets
        for path_expr in paths:
            found = self._unguarded(path_expr, "path", node)
            if found is None:
                continue
            self._report(
                node,
                "SKY-D215",
                "HIGH",
                f"Path traversal: request data reaches the {label} path without "
                "path.basename or a rejecting containment check",
                path_expr,
                found.label,
                "path",
                f"{label} path",
                "path.basename, or path.resolve plus a startsWith(root) check that rejects",
            )
            return

    def _send_file(self, node, callee, args) -> None:
        if callee.type != "member_expression":
            return
        obj = _unwrap(callee.child_by_field_name("object"))
        prop = callee.child_by_field_name("property")
        if obj is None or prop is None or obj.type != "identifier":
            return
        method = _text(self.source, prop)
        receiver = _text(self.source, obj)
        if method not in {"sendFile", "download"}:
            return
        if receiver not in self.taint.spec.response_names and receiver not in _RESPONSE_NAMES:
            return
        if len(args) > 1 and _object_has_key(self.source, args[1], "root"):
            return
        found = self._unguarded(args[0], "path", node)
        if found is None:
            return
        self._report(
            node,
            "SKY-D215",
            "HIGH",
            f"Path traversal: request data reaches {receiver}.{method}() "
            "without a root option or normalized-prefix check",
            args[0],
            found.label,
            "path",
            f"{receiver}.{method}() path",
            "{ root } option, path.basename, or startsWith check on the resolved path",
        )

    def _config_url(self, node):
        node = _unwrap(node)
        if node is None or node.type != "object":
            return node
        for key in _URL_CONFIG_KEYS:
            value = _object_value(self.source, node, key)
            if value is not None:
                return value
        return None

    def _ssrf_target(self, callee, args):
        if callee.type == "identifier":
            name = _text(self.source, callee)
            if name == "fetch" and self.ctx.is_global(callee):
                return "fetch()", args[0]
            if name in self.ctx.axios_instances:
                return f"{name}()", self._config_url(args[0])
            if is_typeof_fetch_callee(self.ctx, callee):
                return f"{name}()", args[0]
            binding = self.ctx.named_import(callee)
            if binding is None:
                return None
            module, imported = binding
            if module in _FETCH_MODULES and imported in {"default", "*", "fetch"}:
                return f"{name}()", args[0]
            if module == "undici" and imported in {"fetch", "request", "stream"}:
                return f"{name}()", args[0]
            if module in _HTTP_CLIENT_MODULES and imported in {"default", "*"}:
                if module == "needle" and len(args) > 1 and _string_value(self.source, args[0]):
                    return f"{name}()", args[1]
                return f"{name}()", self._config_url(args[0])
            if module in _NODE_HTTP_MODULES and imported in {"get", "request"}:
                return f"{name}()", self._config_url(args[0])
            return None
        if callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        method = _text(self.source, prop)
        if (
            method == "fetch"
            and obj.type == "identifier"
            and _text(self.source, obj) in _GLOBAL_FETCH_HOSTS
            and self.ctx.is_global(obj)
        ):
            return f"{_text(self.source, obj)}.fetch()", args[0]
        if is_typeof_fetch_callee(self.ctx, callee):
            path = _member_path(self.source, obj)
            label = f"{'.'.join(path)}.{method}()" if path else f"{method}()"
            return label, args[0]
        if method not in _HTTP_VERBS and method not in {"stream", "fetch"}:
            return None
        path = _member_path(self.source, obj)
        if not path:
            return None
        label = f"{'.'.join(path)}.{method}()"
        target = args[0]
        if method == "request":
            target = self._config_url(args[0])
        if len(path) == 1:
            module = self.ctx.module_of(_chain_root(self.source, obj))
            if (
                module in _HTTP_CLIENT_MODULES
                or module in _NODE_HTTP_MODULES
                or module == "undici"
                or path[0] in self.ctx.axios_instances
            ):
                if module in _NODE_HTTP_MODULES:
                    target = self._config_url(args[0])
                return label, target
            return None
        if path[0] == "this" and len(path) >= 2 and path[1] in self.ctx.http_service_props:
            if len(path) == 2 or (len(path) == 3 and path[2] == "axiosRef"):
                return label, target
        return None

    def _ssrf(self, node, callee, args) -> None:
        target = self._ssrf_target(callee, args)
        if target is None:
            return
        label, url = target
        if url is None:
            return
        if self._host_fixed(url):
            self._safe("SKY-D216", node)
            return
        found = self.taint.taint(url, "ssrf")
        if found is None:
            if self._all_leaves_guarded(url, "ssrf", node):
                self._safe("SKY-D216", node)
            return
        if self._unguarded(url, "ssrf", node) is None:
            self._safe("SKY-D216", node)
            return
        if not self._host_choosing(url, "ssrf", node):
            return
        self._report(
            node,
            "SKY-D216",
            "HIGH",
            f"SSRF: request data chooses the URL of the {label} request. "
            "Check the host against an allowlist before sending it.",
            url,
            found.label,
            "ssrf",
            f"{label} URL",
            "fixed scheme://host/ prefix or an allowlist check on the parsed hostname",
        )

    def _host_fixed(self, url) -> bool:
        inner = _unwrap(url)
        if inner is not None and inner.type == "new_expression":
            ctor = inner.child_by_field_name("constructor")
            new_args = _call_args(inner)
            if ctor is not None and _text(self.source, ctor) == "URL" and len(new_args) > 1:
                first = self.taint.static_prefix(new_args[0])
                base = self.taint.static_prefix(new_args[1])
                if _safe_relative_prefix(first) and _fixed_host_prefix(base):
                    return True
            return False
        prefix = self.taint.static_prefix(url)
        if not prefix:
            return False
        if _fixed_host_prefix(prefix):
            return True
        lowered = prefix.lower()
        if lowered.startswith(("http://", "https://", "//")) or ":" in lowered.split("/")[0]:
            return False
        return True

    def _all_leaves_guarded(self, expr, kind: str, sink) -> bool:
        leaves = self.taint.all_leaves(expr)
        if not leaves:
            return False
        return all(
            self.taint.leaf_safe(leaf, kind, sink, expr, proof_only=True)
            for leaf in leaves
        )

    def _resolve_single(self, node, depth: int = 0):
        node = _unwrap(node)
        while node is not None and node.type == "identifier" and depth < 4:
            depth += 1
            selected, strong = self.taint._selected_events(_text(self.source, node), node)
            if not strong or len(selected) != 1 or selected[0].mode != "decl":
                return node
            node = _unwrap(selected[0].value)
        return node

    def _is_host_header(self, node) -> bool:
        node = _unwrap(node)
        if node is None:
            return False
        path = _member_path(self.source, node)
        if path and path[0] in self.taint.spec.request_names:
            if path[1:] in (["hostname"], ["host"]):
                return True
            if len(path) == 3 and path[1] in {"headers", "header"}:
                return path[2].lower() in {"host", "x-forwarded-host"}
        if node.type == "call_expression":
            callee = _unwrap(node.child_by_field_name("function"))
            args = _call_args(node)
            if callee is not None and callee.type == "member_expression" and args:
                name = _string_value(self.source, args[0])
                obj_path = _member_path(self.source, callee.child_by_field_name("object"))
                if (
                    name is not None
                    and name.lower() in {"host", "x-forwarded-host"}
                    and obj_path
                    and obj_path[0] in self.taint.spec.request_names
                ):
                    return True
        return False

    def _path_like(self, node, depth: int = 0) -> bool:
        """A value that starts with ``/``: ``req.path``, ``nextUrl.pathname``,
        a Node ``req.url``, or text built from one."""
        node = self._resolve_single(node)
        if node is None or depth > 6:
            return False
        if node.type in {"member_expression", "subscript_expression"}:
            path = _member_path(self.source, node)
            if not path:
                return False
            if path[-1] in {"pathname", "path", "originalUrl"}:
                return True
            framework = self.taint.spec.request_names.get(path[0])
            return (
                len(path) == 2
                and path[1] == "url"
                and framework is not None
                and framework != "fetch"
            )
        if node.type == "template_string":
            for child in node.children:
                if child.type == "`":
                    continue
                if child.type == "template_substitution":
                    inner = next(iter(child.named_children), None)
                    return self._path_like(inner, depth + 1)
                return _text(self.source, child).startswith("/")
            return False
        if node.type == "string":
            return _text(self.source, node)[1:].startswith("/")
        if node.type == "binary_expression":
            return self._path_like(node.child_by_field_name("left"), depth + 1)
        if node.type == "call_expression":
            callee = _unwrap(node.child_by_field_name("function"))
            if callee is not None and callee.type == "member_expression":
                method = _text(self.source, callee.child_by_field_name("property"))
                if method in _STRING_METHODS:
                    return self._path_like(callee.child_by_field_name("object"), depth + 1)
        return False

    def _url_parts(self, node, depth: int = 0) -> list[tuple[str, Any]]:
        node = self._resolve_single(node)
        if node is None or depth > 6:
            return []
        if node.type == "string":
            return [("lit", _text(self.source, node)[1:-1])]
        if node.type == "template_string":
            parts: list[tuple[str, Any]] = []
            for child in node.children:
                if child.type == "`":
                    continue
                if child.type == "template_substitution":
                    inner = next(iter(child.named_children), None)
                    parts.extend(self._url_parts(inner, depth + 1))
                else:
                    parts.append(("lit", _text(self.source, child)))
            return parts
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and _text(self.source, operator) == "+":
                return self._url_parts(
                    node.child_by_field_name("left"), depth + 1
                ) + self._url_parts(node.child_by_field_name("right"), depth + 1)
        return [("expr", node)]

    def _host_choosing(self, expr, kind: str, sink, depth: int = 0) -> bool:
        """Whether request data can decide the host of ``expr``: it starts the
        URL, or fills the authority after ``scheme://`` or after a clean base
        URL. A value that starts with ``/`` after a base only adds a path."""
        node = self._resolve_single(expr)
        if node is None or depth > 4:
            return True
        if node.type in {"member_expression", "call_expression"}:
            base = node
            if node.type == "call_expression":
                callee = _unwrap(node.child_by_field_name("function"))
                if callee is not None and callee.type == "member_expression" and _text(
                    self.source, callee.child_by_field_name("property")
                ) in {"toString", "toJSON", "valueOf"}:
                    base = callee.child_by_field_name("object")
            if base.type == "member_expression" and _text(
                self.source, base.child_by_field_name("property")
            ) in {"href", "toString", "origin"}:
                base = base.child_by_field_name("object")
            resolved = self._resolve_single(base)
            if resolved is not None and resolved.type == "new_expression":
                node = resolved
        if node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            new_args = _call_args(node)
            if ctor is not None and _text(self.source, ctor) == "URL" and new_args:
                if self.taint.taint(new_args[0], kind) is not None and not (
                    self._path_like(new_args[0])
                ):
                    return self._host_choosing(new_args[0], kind, sink, depth + 1)
                if len(new_args) > 1 and not self.taint._is_self_url(new_args[1]):
                    return self.taint.taint(new_args[1], kind) is not None and (
                        self._host_choosing(new_args[1], kind, sink, depth + 1)
                    )
                return False
        state = "start"
        for part_kind, value in self._url_parts(node):
            if part_kind == "lit":
                text = value
                if state == "start":
                    if not text:
                        continue
                    match = re.match(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//|^[/\\]$", text)
                    if match is None:
                        return False
                    state = "authority"
                    text = text[match.end() :]
                if re.search(r"[/?#\\]", text):
                    return False
                continue
            clean = (
                (kind == "redirect" and self._is_host_header(value))
                or self._unguarded(value, kind, sink) is None
            )
            if state == "start":
                if not clean:
                    return True
                state = "authority"
                continue
            if self._path_like(value):
                return False
            if not clean:
                return True
        return False

    def _redirect_target(self, callee, args):
        if callee.type == "identifier":
            name = _text(self.source, callee)
            binding = self.ctx.named_import(callee)
            if binding is None or binding[0] not in _REDIRECT_IMPORT_MODULES:
                return None
            if binding[1] not in {"redirect", "permanentRedirect", "redirectDocument"}:
                return None
            return f"{name}()", self._pick_target(args)
        if callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        method = _text(self.source, prop)
        root = _chain_root(self.source, obj)
        if root is None:
            return None
        receiver = _text(self.source, root)
        is_response = receiver in self.taint.spec.response_names
        if method == "redirect":
            if is_response or (
                obj.type == "identifier" and receiver in {"NextResponse", "Response"}
            ):
                return f"{receiver}.redirect()", self._pick_target(args)
            return None
        if not is_response:
            return None
        if method == "location":
            return f"{receiver}.location()", args[0]
        if method in {"setHeader", "set", "header"} and len(args) >= 2:
            name = _string_value(self.source, args[0])
            if name is not None and name.lower() == "location":
                return f"{receiver}.{method}('Location')", args[1]
            return None
        if method == "writeHead" and len(args) >= 2:
            headers = _unwrap(args[-1])
            for key in ("Location", "location"):
                value = _object_value(self.source, headers, key)
                if value is not None:
                    return f"{receiver}.writeHead() Location", value
        return None

    def _pick_target(self, args):
        if len(args) >= 2:
            first = _unwrap(args[0])
            second = _unwrap(args[1])
            if first is not None and first.type == "number":
                return args[1]
            if second is not None and second.type == "number":
                return args[0]
        return args[0]

    def _redirect(self, node, callee, args) -> None:
        target = self._redirect_target(callee, args)
        if target is None:
            return
        label, value = target
        if value is None:
            return
        if self._redirect_prefix_safe(value):
            self._safe("SKY-D230", node)
            return
        found = self.taint.taint(value, "redirect")
        if found is None:
            if self._all_leaves_guarded(value, "redirect", node):
                self._safe("SKY-D230", node)
            return
        if self._unguarded(value, "redirect", node) is None:
            self._safe("SKY-D230", node)
            return
        if not self._host_choosing(value, "redirect", node):
            return
        self._report(
            node,
            "SKY-D230",
            "HIGH",
            f"Open redirect: request data chooses the target of {label}. "
            "Allow only relative paths or a fixed list of destinations.",
            value,
            found.label,
            "redirect",
            f"{label} target",
            "relative-path check that rejects '//' or an allowlist of destinations",
        )

    def _redirect_prefix_safe(self, value) -> bool:
        inner = _unwrap(value)
        if inner is not None and inner.type == "new_expression":
            ctor = inner.child_by_field_name("constructor")
            new_args = _call_args(inner)
            if ctor is not None and _text(self.source, ctor) == "URL" and new_args:
                first = self.taint.static_prefix(new_args[0])
                if self.taint.taint(new_args[0], "redirect") is not None:
                    return safe_redirect_prefix(first)
                if _safe_relative_prefix(first) and len(new_args) > 1:
                    if self.taint._is_self_url(new_args[1]):
                        return True
                    return _fixed_host_prefix(self.taint.static_prefix(new_args[1]))
                return safe_redirect_prefix(first)
            return False
        return safe_redirect_prefix(self.taint.static_prefix(value))

    def _content_type_blocks_html(self, node, receiver_root) -> bool:
        receiver = _text(self.source, receiver_root)
        for name, call_args in _chain_calls(self.source, node.child_by_field_name("function")):
            if self._non_html_type(name, call_args):
                return True
        for other in self.taint.nodes:
            if other.start_byte >= node.start_byte:
                break
            if other.type == "call_expression":
                callee = _unwrap(other.child_by_field_name("function"))
                if callee is None or callee.type != "member_expression":
                    continue
                root = _chain_root(self.source, callee)
                if root is None or _text(self.source, root) != receiver:
                    continue
                for name, call_args in _chain_calls(self.source, other):
                    if self._non_html_type(name, call_args):
                        return True
            elif other.type == "assignment_expression":
                path = _member_path(self.source, other.child_by_field_name("left"))
                if path in ([receiver, "type"], [receiver, "response", "type"]):
                    value = self.ctx.const_string(other.child_by_field_name("right"))
                    if value is not None and not _html_capable(value):
                        return True
        return False

    def _non_html_type(self, method: str, args) -> bool:
        if method in {"type", "contentType"} and args:
            value = self.ctx.const_string(args[0])
            return value is not None and not _html_capable(value)
        if method in {"set", "header", "setHeader"} and args:
            if len(args) >= 2:
                name = _string_value(self.source, args[0])
                value = self.ctx.const_string(args[1])
                if name is not None and name.lower() == "content-type" and value is not None:
                    return not _html_capable(value)
                return False
            headers = _unwrap(args[0])
            for key in ("Content-Type", "content-type"):
                value_node = _object_value(self.source, headers, key)
                if value_node is not None:
                    value = self.ctx.const_string(value_node)
                    return value is not None and not _html_capable(value)
        if method == "writeHead" and len(args) >= 2:
            headers = _unwrap(args[-1])
            for key in ("Content-Type", "content-type"):
                value_node = _object_value(self.source, headers, key)
                if value_node is not None:
                    value = self.ctx.const_string(value_node)
                    return value is not None and not _html_capable(value)
        return False

    def _whole_container(self, expr) -> bool:
        node = _unwrap(expr)
        if node is None:
            return False
        path = _member_path(self.source, node)
        if path is not None and len(path) == 2 and path[0] in self.taint.spec.request_names:
            return True
        if node.type == "identifier":
            name = _text(self.source, node)
            if name in self.taint.spec.seeded and not self.taint.events.get(name):
                return self.taint.spec.seeded[name].shape == OBJECT
            selected, strong = self.taint._selected_events(name, node)
            if strong and len(selected) == 1 and selected[0].mode == "decl":
                return self._whole_container(selected[0].value)
        return False

    def _response(self, node, callee, args) -> None:
        if callee.type != "member_expression":
            return
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None:
            return
        method = _text(self.source, prop)
        is_hono_html = self.taint.spec.framework == "hono" and method == "html"
        if method not in {"send", "write", "end"} and not is_hono_html:
            return
        root = _chain_root(self.source, obj)
        if root is None:
            return
        receiver = _text(self.source, root)
        if receiver not in self.taint.spec.response_names and receiver not in _RESPONSE_NAMES:
            return
        if self.taint.spec.framework == "koa":
            return
        first = args[0]
        found = self._unguarded(first, "xss", node)
        if found is None:
            return
        html = is_hono_html or _has_html_literal(self.source, first) or self._html_binding(first)
        if not html:
            express_send = (
                method == "send"
                and self.taint.spec.framework in {"express", "nest", "next-pages"}
                and receiver in self.taint.spec.response_names
            )
            literal = _unwrap(first)
            if (
                not express_send
                or self._whole_container(first)
                or (literal is not None and literal.type in {"object", "array"})
            ):
                return
        if self._content_type_blocks_html(node, root):
            return
        self._report(
            node,
            "SKY-D228",
            "HIGH",
            f"XSS: request data is sent as HTML with {receiver}.{method}() "
            "without escaping",
            first,
            found.label,
            "xss",
            f"{receiver}.{method}() HTML response",
            "HTML escaping, a non-HTML content type, or a template engine with autoescape",
        )

    def _html_binding(self, expr) -> bool:
        node = _unwrap(expr)
        if node is None or node.type != "identifier":
            return False
        for event in self.taint.events.get(_text(self.source, node), []):
            if event.value is not None and _has_html_literal(self.source, event.value):
                return True
        return False

    def _assignment(self, node) -> None:
        left = _unwrap(node.child_by_field_name("left"))
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        self._koa_body(node, left, right)
        self._two_level_write(node, left, right)

    def _koa_body(self, node, left, right) -> None:
        if self.taint.spec.framework != "koa":
            return
        path = _member_path(self.source, left)
        if path is None or len(path) < 2:
            return
        if path[0] not in self.taint.spec.response_names:
            return
        if path[1:] not in (["body"], ["response", "body"]):
            return
        found = self._unguarded(right, "xss", node)
        if found is None or self._whole_container(right):
            return
        if not (_starts_with_html(self.source, right) or self._starts_tainted(right)):
            return
        root = _chain_root(self.source, left)
        if root is not None and self._content_type_blocks_html(node, root):
            return
        self._report(
            node,
            "SKY-D228",
            "HIGH",
            f"XSS: request data is sent as HTML through {path[0]}.body "
            "without escaping",
            right,
            found.label,
            "xss",
            f"{path[0]}.body HTML response",
            "HTML escaping, a non-HTML ctx.type, or a template engine with autoescape",
        )

    def _starts_tainted(self, expr) -> bool:
        node = _unwrap(expr)
        if node is None:
            return False
        if node.type == "template_string":
            for child in node.children:
                if child.type == "`":
                    continue
                if child.type == "template_substitution":
                    inner = next(iter(child.named_children), None)
                    return self.taint.taint(inner, "xss") is not None
                return False
            return False
        if node.type == "binary_expression":
            return self._starts_tainted(node.child_by_field_name("left"))
        if node.type == "ternary_expression":
            return self._starts_tainted(
                node.child_by_field_name("consequence")
            ) or self._starts_tainted(node.child_by_field_name("alternative"))
        return self.taint.taint(node, "xss") is not None

    def _two_level_write(self, node, left, right) -> None:
        if left.type != "subscript_expression":
            return
        inner = _unwrap(left.child_by_field_name("object"))
        if inner is None or inner.type != "subscript_expression":
            return
        outer_key = left.child_by_field_name("index")
        inner_key = inner.child_by_field_name("index")
        if outer_key is None or inner_key is None:
            return
        if _string_value(self.source, outer_key) is not None:
            return
        found = self.taint.taint(inner_key, "proto")
        if found is None or self._key_guarded(inner_key, node):
            return
        if self._null_prototype_base(inner.child_by_field_name("object")):
            return
        self._report(
            node,
            "SKY-D510",
            "HIGH",
            "Prototype pollution: request data chooses the first property name of "
            "a nested write; '__proto__' makes the second write change "
            "Object.prototype",
            inner_key,
            found.label,
            "proto",
            "obj[key][key2] = value",
            "reject '__proto__', 'constructor' and 'prototype' keys or use a Map",
        )

    def _key_guarded(self, key, sink) -> bool:
        subject = _subject(self.source, key)
        for fact in self.taint.facts_at(sink):
            if fact.subject != subject:
                continue
            if fact.kind in {"in_list", "strict", "own_key", "typed"}:
                return True
            if fact.kind == "not_in_list" and "__proto__" in fact.data:
                return True
        return False

    def _null_prototype_base(self, target) -> bool:
        root = _chain_root(self.source, target)
        if root is None or root.type != "identifier":
            return False
        name = _text(self.source, root)
        values = []
        selected, _ = self.taint._selected_events(name, root)
        for event in selected:
            values.append(event.value)
        constant = self.ctx.constant_at(root)
        if not selected and constant is not None:
            values.append(constant)
        if not values:
            return False
        for value in values:
            text = ""
            if value is not None:
                text = _text(self.source, _unwrap(value)).replace(" ", "")
            if text != "Object.create(null)" and not text.startswith("newMap("):
                return False
        return True

    def _nosql(self, node, callee, args) -> None:
        if self.ctx.mongo_sanitized:
            return
        if callee.type != "member_expression":
            return
        prop = callee.child_by_field_name("property")
        obj = _unwrap(callee.child_by_field_name("object"))
        if prop is None or obj is None or obj.type == "array":
            return
        is_collection = self._collection_receiver(obj)
        if self._belongs_to_http_object(obj) and not is_collection:
            return
        if not (self.ctx.mongo or is_collection or self._has_where_key(args[0])):
            # Without a Mongo driver import, a query needs a collection-shaped
            # receiver (``db.ordersCollection``, ``db.collection('x')``, a DAO's
            # ``usersCol``) or Mongo-only ``$where`` syntax.
            return
        method = _text(self.source, prop)
        if method in {"$where"}:
            found = self._unguarded(args[0], "nosql", node)
            if found is not None:
                self._nosql_report(node, args[0], found, method, "$where")
            return
        if method == "distinct":
            if len(args) < 2:
                return
            target = args[1]
        elif method == "aggregate":
            target = self._match_stage(args[0])
            if target is None:
                return
        elif method in _MONGO_FILTER_METHODS:
            target = args[0]
        else:
            return
        result = self._injectable(target, node, 0)
        if result is None:
            return
        found, why = result
        self._nosql_report(node, target, found, method, why)

    def _collection_receiver(self, obj) -> bool:
        current = _unwrap(obj)
        for _ in range(8):
            if current is None:
                return False
            if current.type == "member_expression":
                prop = current.child_by_field_name("property")
                if prop is not None and _COLLECTION_NAME_RE.search(_text(self.source, prop)):
                    return True
                current = _unwrap(current.child_by_field_name("object"))
            elif current.type == "call_expression":
                current = _unwrap(current.child_by_field_name("function"))
            elif current.type == "identifier":
                return bool(_COLLECTION_NAME_RE.search(_text(self.source, current)))
            else:
                return False
        return False

    def _has_where_key(self, expr, depth: int = 0) -> bool:
        node = _unwrap(expr)
        if node is None or depth > 2:
            return False
        if node.type == "identifier":
            selected, _ = self.taint._selected_events(_text(self.source, node), node)
            return any(
                event.value is not None and self._has_where_key(event.value, depth + 1)
                for event in selected
            )
        return node.type == "object" and _object_has_key(self.source, node, "$where")

    def _match_stage(self, pipeline):
        pipeline = _unwrap(pipeline)
        if pipeline is None or pipeline.type != "array":
            return None
        for stage in pipeline.named_children:
            value = _object_value(self.source, stage, "$match")
            if value is not None:
                return value
        return None

    def _injectable(self, expr, sink, depth: int):
        node = _unwrap(expr)
        if node is None or depth > 4:
            return None
        if node.type == "object":
            keys = set()
            for child in node.named_children:
                if child.type == "pair":
                    key = child.child_by_field_name("key")
                    if key is not None:
                        keys.add(_text(self.source, key).strip("'\""))
            if keys & _ORM_OPTION_KEYS:
                return None
            for child in node.named_children:
                if child.type == "spread_element":
                    inner = next(iter(child.named_children), None)
                    found = self._object_taint(inner, sink)
                    if found is not None:
                        return found, "spread into the query object"
                    continue
                if child.type == "shorthand_property_identifier":
                    found = self._object_taint(child, sink)
                    if found is not None:
                        return found, f"value of `{_text(self.source, child)}`"
                    continue
                if child.type != "pair":
                    continue
                key_node = child.child_by_field_name("key")
                value = child.child_by_field_name("value")
                if key_node is None or value is None:
                    continue
                key = _text(self.source, key_node).strip("'\"")
                if key == "$where":
                    found = self._unguarded(value, "nosql", sink)
                    if found is not None:
                        return found, "$where JavaScript"
                    continue
                if key in _MONGO_LOGICAL_KEYS:
                    inner_value = _unwrap(value)
                    if inner_value is not None and inner_value.type == "array":
                        for item in inner_value.named_children:
                            result = self._injectable(item, sink, depth + 1)
                            if result is not None:
                                return result
                    continue
                if key.startswith("$"):
                    continue
                found = self._object_taint(value, sink)
                if found is not None:
                    return found, f"value of `{key}`"
            return None
        if node.type == "identifier" and depth < 4:
            found = self._object_taint(node, sink)
            if found is not None:
                return found, "query object"
            selected, strong = self.taint._selected_events(_text(self.source, node), node)
            for event in selected:
                if event.mode == "decl" and event.value is not None:
                    result = self._injectable(event.value, sink, depth + 1)
                    if result is not None:
                        return result
            return None
        found = self._object_taint(node, sink)
        if found is not None:
            return found, "query object"
        return None

    def _object_taint(self, expr, sink) -> _Taint | None:
        found = self._unguarded(expr, "nosql", sink)
        if found is None or found.shape != OBJECT:
            return None
        return found

    def _nosql_report(self, node, expr, found: _Taint, method: str, why: str) -> None:
        if "$where" in why:
            detail = (
                f"NoSQL injection: request data is built into the $where "
                f"JavaScript of the {method}() query, so it can run code in the "
                "database. Use query operators with typed values instead."
            )
        else:
            detail = (
                f"NoSQL injection: request data reaches the {method}() query ({why}); "
                "a JSON body such as {\"$ne\": null} becomes a query operator. "
                "Cast values to strings or validate them first."
            )
        self._report(
            node,
            "SKY-D238",
            "HIGH",
            detail,
            expr,
            found.label,
            "nosql",
            f"{method}() query filter",
            "String()/typeof check, schema validation, or mongo-sanitize",
        )

    def _merge(self, node, callee, args) -> None:
        if callee.type != "identifier":
            return
        name = _text(self.source, callee)
        function = self.ctx.function_at(callee)
        if function is None or not _is_unsafe_merge(self.ctx, function):
            return
        for arg in args[1:]:
            found = self.taint.taint(arg, "proto")
            if found is None or found.shape != OBJECT:
                continue
            self._report(
                node,
                "SKY-D510",
                "HIGH",
                f"Prototype pollution: request data is merged by {name}(), which "
                "copies keys recursively without rejecting '__proto__' and "
                "'constructor'",
                arg,
                found.label,
                "proto",
                f"{name}() recursive merge",
                "skip '__proto__', 'constructor' and 'prototype' keys or check hasOwnProperty on the target",
            )
            return


def _html_capable(content_type: str) -> bool:
    lowered = content_type.lower()
    return "html" in lowered or "xml" in lowered or "svg" in lowered


def _starts_with_html(source: bytes, node) -> bool:
    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "string":
        return bool(_HTML_START_RE.search(_text(source, node)[1:-1]))
    if node.type == "template_string":
        for child in node.children:
            if child.type == "`":
                continue
            if child.type == "string_fragment":
                return bool(_HTML_START_RE.search(_text(source, child)))
            return False
        return False
    if node.type == "binary_expression":
        return _starts_with_html(source, node.child_by_field_name("left"))
    return False


def _is_unsafe_merge(ctx: _FileContext, function) -> bool:
    if function.id in ctx.merge_memo:
        return ctx.merge_memo[function.id]
    result = _unsafe_merge_shape(ctx, function)
    ctx.merge_memo[function.id] = result
    return result


def _unsafe_merge_shape(ctx: _FileContext, function) -> bool:
    source = ctx.source
    params = []
    for param in _param_nodes(function):
        pattern = _param_pattern(param)
        if pattern is None or pattern.type != "identifier":
            return False
        params.append(_text(source, pattern))
    if len(params) < 2:
        return False
    body = function.child_by_field_name("body")
    if body is None:
        return False
    name = _function_name(source, function)
    body_text = _text(source, body)
    if re.search(r"['\"`](?:__proto__|constructor|prototype)['\"`]", body_text):
        return False
    if re.search(r"hasOwnProperty|Object\.hasOwn\b|Object\.create\(\s*null\s*\)", body_text):
        return False
    keys: set[str] = set()
    for node in _iter_nodes(body):
        if node.type == "for_in_statement":
            left = node.child_by_field_name("left")
            right = _unwrap(node.child_by_field_name("right"))
            if left is None or right is None:
                continue
            right_text = _text(source, right)
            if not any(
                re.fullmatch(rf"(?:Object\.(?:keys|entries)\()?{re.escape(p)}\)?", right_text)
                for p in params
            ):
                continue
            keys.update(_pattern_names(source, left))
    if not keys:
        return False
    recursive = False
    copies = False
    for node in _iter_nodes(body):
        if node.type == "call_expression" and name is not None:
            callee = _unwrap(node.child_by_field_name("function"))
            if callee is not None and _text(source, callee) == name:
                recursive = True
        if node.type == "assignment_expression":
            left = _unwrap(node.child_by_field_name("left"))
            if left is None or left.type != "subscript_expression":
                continue
            target = _unwrap(left.child_by_field_name("object"))
            index = _unwrap(left.child_by_field_name("index"))
            if (
                target is not None
                and index is not None
                and target.type == "identifier"
                and _text(source, target) in params
                and _text(source, index) in keys
            ):
                copies = True
    return recursive and copies


def _scan(
    root_node, source: bytes, file_path: str
) -> tuple[list[dict[str, Any]], dict[str, set[int]]]:
    ctx = _FileContext(source, root_node, file_path)
    findings: list[dict[str, Any]] = []
    safe_lines: dict[str, set[int]] = {}
    seen: set[tuple[str, int, int]] = set()
    for node in ctx.function_nodes:
        spec = _handler_spec(ctx, node)
        if spec is None:
            continue
        taint = _HandlerTaint(ctx, spec)
        checker = _SinkChecker(ctx, taint, file_path)
        checker.run()
        for rule_id, lines in checker.safe_lines.items():
            safe_lines.setdefault(rule_id, set()).update(lines)
        for finding in checker.findings:
            key = (finding["rule_id"], finding["line"], finding["col"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
    for finding in findings:
        lines = safe_lines.get(finding["rule_id"])
        if lines is not None:
            lines.discard(finding["line"])
    if (
        (ctx.shell_process_calls is not None and not ctx.shell_process_calls.complete)
        or (ctx.execa_shell_calls is not None and not ctx.execa_shell_calls.complete)
    ):
        findings.append(
            {
                "rule_id": "SKY-ANALYSIS-INCOMPLETE",
                "severity": "HIGH",
                "kind": "processing_error",
                "message": (
                    "TypeScript child_process shell-option analysis exceeded its "
                    "bounded work budget; a security candidate remains unresolved."
                ),
                "file": str(file_path),
                "line": 1,
                "col": 0,
            }
        )
    return findings, safe_lines


def _has_request_source_hint(source: bytes, file_path: str = "") -> bool:
    normalized = os.fspath(file_path).replace("\\", "/") if file_path else ""
    return bool(
        _SOURCE_HINT_RE.search(source)
        or b"use server" in source
        or (b"input" in source and _TRPC_HANDLER_HINT.search(source))
        or (b"message" in source and _WS_HANDLER_HINT.search(source))
        or _GQL_RESOLVER_HINT.search(source)
        or (normalized and _NEXT_APP_PAGE_FILE_RE.search(normalized))
    )


def scan_request_taint(
    root_node, source: bytes, file_path: str, *, is_test_file: bool = False
) -> RequestTaintResult:
    findings: list[dict[str, Any]] = []
    safe_lines: dict[str, set[int]] = {}
    if not is_test_file and _TLS_ENV.encode() in source:
        findings.extend(_check_tls_env(source, root_node, file_path))
    if not is_test_file and _REJECT_UNAUTHORIZED.encode() in source:
        findings.extend(_check_reject_unauthorized(source, root_node, file_path))
    if _has_request_source_hint(source, file_path):
        taint_findings, safe_lines = _scan(root_node, source, file_path)
        if is_test_file or is_test_source_file(file_path):
            taint_findings = without_test_findings(taint_findings)
        findings.extend(taint_findings)
    return RequestTaintResult(findings, safe_lines)


def scan_express_taint_sinks(
    root_node, source: bytes, file_path: str, *, is_test_file: bool = False
) -> list[dict[str, Any]]:
    findings = scan_request_taint(
        root_node, source, file_path, is_test_file=is_test_file
    ).findings
    for finding in findings:
        finding.pop("_ts_sql_sink_span", None)
    return findings


def merge_express_taint_findings(
    findings: list[dict[str, Any]], new_findings: list[dict[str, Any]]
) -> None:
    """Append new findings. A same-line same-rule pattern finding gains the
    request evidence, and the proven severity and message when they rank higher."""
    for finding in new_findings:
        existing = next(
            (
                f
                for f in findings
                if f.get("rule_id") == finding["rule_id"]
                and f.get("line") == finding["line"]
            ),
            None,
        )
        if existing is None:
            findings.append(finding)
            continue
        if "security_evidence" in finding and "security_evidence" not in existing:
            existing["security_evidence"] = finding["security_evidence"]
            if _SEVERITY_RANK.get(finding["severity"], 0) > _SEVERITY_RANK.get(
                existing.get("severity", ""), 0
            ):
                existing["severity"] = finding["severity"]
                existing["message"] = finding["message"]
