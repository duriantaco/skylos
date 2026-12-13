"""Small lexical binding and value facts for the Rust security visitor."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .sensitive import PasswordWrite


@dataclass(frozen=True)
class Value:
    sources: frozenset[str] = frozenset()
    return_sources: frozenset[str] = frozenset()
    kind: str | None = None
    api: str | None = None
    guarded_api: tuple[frozenset[tuple[str, ...]], str] | None = None
    literal: str | None = None
    network_read_statement: int | None = None
    interpolated_request_pattern: bool = False
    canonical: bool = False
    contained: bool = False
    server_path: bool = False
    path_fields: frozenset[str] = frozenset()
    shell: bool = False
    shell_switch: bool = False
    items: tuple["Value", ...] = ()
    # Rules whose sinks an encoder made this value safe for (a percent-encoded
    # string cannot choose a URL's host or open an HTML tag).
    cleared: frozenset[str] = frozenset()
    # For a URL string: the part that chooses the host. ``None`` means the
    # whole value; a value without sources means a literal fixed the host.
    host: Value | None = None
    # An async helper's effects take place when the caller polls its future.
    pending_sinks: tuple[tuple[str, str, Value], ...] = ()
    awaited: Value | None = None
    local_function: int | None = None
    # Start of the struct, enum or union item of this file this name stands for.
    local_type: int | None = None
    # Everything in this value was read from the request.
    decoded: bool = False
    # A verified password write records only bind positions and secret exposure.
    password_write: PasswordWrite | None = None
    # QueryBuilder::reset restores exactly the SQL passed to its constructor.
    sql_initial_sources: frozenset[str] = frozenset()
    cookie_secure: bool | None = None
    http_transport: str | None = None
    secret_in_url: bool = False

    @property
    def real_sources(self):
        """Sources other than the symbolic ``param#`` labels that record which
        of the enclosing function's parameters a value came from."""
        return frozenset(s for s in self.sources if not s.startswith(SYMBOLIC))

    @property
    def request_sources(self):
        return frozenset(s for s in self.sources if s.startswith(REQUEST))

    @property
    def tainted(self):
        return bool(self.real_sources) and not self.contained


SYMBOLIC = "param#"
REQUEST = "request:"
REQUEST_TEXT = "rust_request_string"
REMOTE_TEXT = "reqwest_response_text"
EMPTY_TEXT = "rust_empty_string_buffer"
STRING = "string"
# Content fixed when the program was written: one item, or a collection of them.
FIXED = "rust_fixed"
FIXED_ITEMS = "rust_fixed_items"
NUMBER = "rust_number"
NUMBER_TEXT = "rust_number_text"
STRING_KINDS = frozenset({REQUEST_TEXT, REMOTE_TEXT, EMPTY_TEXT, STRING, NUMBER_TEXT})
UNKNOWN = Value()


def joined(values):
    values = tuple(values)
    if not values:
        return UNKNOWN
    first = values[0]
    if len(values) == 1:
        return first
    items = first.items if all(v.items == first.items for v in values) else ()
    if not items and any(v.items for v in values):
        items = (
            Value(
                sources=frozenset().union(*(v.sources for v in values)),
                kind="unknown_args",
            ),
        )
    sourced = [v.cleared for v in values if v.sources]
    return Value(
        sources=frozenset().union(*(v.sources for v in values)),
        password_write=first.password_write
        if all(v.password_write == first.password_write for v in values)
        else None,
        sql_initial_sources=frozenset().union(*(v.sql_initial_sources for v in values)),
        return_sources=frozenset().union(*(v.return_sources for v in values)),
        cleared=frozenset.intersection(*sourced) if sourced else frozenset(),
        host=joined([v.host for v in values])
        if all(v.host is not None for v in values)
        else None,
        kind=first.kind if all(v.kind == first.kind for v in values) else None,
        api=first.api if all(v.api == first.api for v in values) else None,
        guarded_api=first.guarded_api
        if all(v.guarded_api == first.guarded_api for v in values)
        else None,
        local_function=first.local_function
        if all(v.local_function == first.local_function for v in values)
        else None,
        local_type=first.local_type
        if all(v.local_type == first.local_type for v in values)
        else None,
        decoded=all(v.decoded for v in values),
        pending_sinks=tuple(
            dict.fromkeys(effect for v in values for effect in v.pending_sinks)
        ),
        cookie_secure=first.cookie_secure
        if all(v.cookie_secure == first.cookie_secure for v in values)
        else None,
        http_transport=first.http_transport
        if all(v.http_transport == first.http_transport for v in values)
        else None,
        secret_in_url=all(v.secret_in_url for v in values),
        awaited=joined(v.awaited for v in values)
        if all(v.awaited is not None for v in values)
        else None,
        literal=first.literal
        if all(v.literal == first.literal for v in values)
        else None,
        network_read_statement=first.network_read_statement
        if all(v.network_read_statement == first.network_read_statement for v in values)
        else None,
        interpolated_request_pattern=all(
            v.interpolated_request_pattern for v in values
        ),
        canonical=all(v.canonical for v in values),
        contained=all(v.contained for v in values),
        server_path=all(v.server_path for v in values),
        path_fields=frozenset.intersection(*(v.path_fields for v in values)),
        shell=any(v.shell for v in values),
        shell_switch=any(v.shell_switch for v in values),
        items=items,
    )


def string_kind(values):
    """The kind of a string made from ``values``, keeping the least trusted
    text any of them can contribute."""
    kinds = {value.kind for value in values}
    for kind in (REMOTE_TEXT, REQUEST_TEXT):
        if kind in kinds:
            return kind
    return STRING


def merged(values):
    """What a variable holds where the branches that set it meet. All of them
    have one type, so text stays text when only some branches know its origin."""
    values = tuple(values)
    result = joined(values)
    if result.kind is None and all(
        value.kind in STRING_KINDS | {FIXED} and not value.items for value in values
    ):
        return replace(result, kind=string_kind(values))
    return result


def bind_http_return(template, function_key, arguments, *, use_host=True):
    """Replace formal destination parameters in a helper's returned HTTP value."""
    prefix = f"{SYMBOLIC}{function_key}#"
    sources = []
    for label in template.sources:
        if label.startswith(prefix):
            index = int(label[len(prefix) :])
            if index < len(arguments):
                value = arguments[index]
                sources.append(
                    value.host if use_host and value.host is not None else value
                )
        elif not label.startswith("parameter:"):
            sources.append(Value(sources=frozenset({label})))
    bound = joined(sources)
    return replace(
        template,
        sources=bound.sources,
        cleared=template.cleared | bound.cleared,
        host=bind_http_return(template.host, function_key, arguments)
        if template.host is not None
        else None,
        pending_sinks=tuple(
            (
                rule,
                via,
                bind_http_return(
                    value, function_key, arguments, use_host=rule in {"SKY-D216", "SKY-D230"}
                ),
            )
            for rule, via, value in template.pending_sinks
        ),
        awaited=bind_http_return(template.awaited, function_key, arguments)
        if template.awaited is not None
        else None,
    )


# Crate roots whose paths the security rules model. A local item or module of
# the same name shadows the crate, as in Rust's own resolution.
KNOWN_CRATES = frozenset(
    {
        "std",
        "core",
        "tokio",
        "async_std",
        "axum",
        "axum_extra",
        "actix_files",
        "actix_web",
        "warp",
        "cookie",
        "awc",
        "rocket",
        "hyper",
        "hyper_util",
        "http",
        "tonic",
        "reqwest",
        "reqwest_middleware",
        "ureq",
        "surf",
        "isahc",
        "attohttpc",
        "minreq",
        "webmention",
        "url",
        "percent_encoding",
        "urlencoding",
        "form_urlencoded",
        "html_escape",
        "htmlescape",
        "v_htmlescape",
        "askama_escape",
        "ammonia",
        "rustls",
        "rusqlite",
        "sqlx",
        "diesel",
        "diesel_async",
        "mysql",
        "mysql_async",
        "tokio_postgres",
        "postgres",
        "deadpool_postgres",
        "bincode",
        "tar",
        "tokio_tar",
        "async_tar",
        "futures",
        "futures_util",
        "tokio_stream",
        "tokio_rustls",
        "native_tls",
        "curl",
        "tokio_native_tls",
        "openssl",
        "regex",
        "fancy_regex",
        "jsonwebtoken",
        "zip",
        "secrecy",
        "serde_json",
        "log",
        "tracing",
        "phf",
        "once_cell",
        "anyhow",
        "eyre",
        "color_eyre",
        "md5",
        "digest",
        "aes_gcm",
        "aead",
        "cbc",
        "des",
        "cipher",
        "sha1",
    }
)


class _ValueScope(dict):
    """Value bindings can coexist with a crate or import in Rust's type namespace."""

    def __init__(self, frame):
        super().__init__(frame)
        self.type_names = dict(frame.type_names) if isinstance(frame, _ValueScope) else {}

    def copy(self):
        return _ValueScope(self)


def _shared_places(branches):
    if not branches:
        return {}
    first, *others = (branch.places for branch in branches)
    return {
        name: fact
        for name, fact in first.items()
        if all(places.get(name) == fact for places in others)
    }


class State:
    def __init__(self, frames=None, conditions=frozenset(), places=None):
        self.frames = frames if frames is not None else [{}]
        self.conditions = conditions
        # Field paths a check proved, with the variable they were proved for.
        self.places = places if places is not None else {}

    def copy(self):
        frames = [frame.copy() for frame in self.frames]
        return State(frames, self.conditions, self.places.copy())

    def prove_place(self, name, value):
        self.places[name] = (self.get(name.partition(".")[0]), value)

    def proven_place(self, names):
        """What a check proved about ``names[0].names[1]``, or None."""
        owner, value = self.places.get(".".join(names), (None, None))
        return value if owner is not None and owner == self.get(names[0]) else None

    def get(self, name):
        for frame in reversed(self.frames):
            if name in frame:
                value = frame[name]
                if value.guarded_api is not None:
                    guards, api = value.guarded_api
                    return replace(
                        value, api=api if guards <= self.conditions else None
                    )
                return value
        if name in KNOWN_CRATES:
            return Value(api=name)
        if name == "Vec":
            return Value(api="std::vec::Vec")
        if name == "String":
            return Value(api="std::string::String")
        if name == "Box":
            return Value(api="std::boxed::Box")
        if name == "AsRef":
            return Value(api="std::convert::AsRef")
        if name in {"format", "format_args", "write", "writeln"}:
            return Value(api=f"std::{name}")
        return UNKNOWN

    def bind(self, name, value):
        self.frames[-1][name] = value

    def bind_value(self, name, value):
        # Cookie APIs are resolved from qualified type paths. A same-name let
        # binding or function parameter changes only the value namespace.
        original = self.path_root(name)
        api = original.guarded_api[1] if original.guarded_api else original.api
        if api and api.partition("::")[0] in {"cookie", "actix_web", "axum_extra"}:
            frame = self.frames[-1]
            if not isinstance(frame, _ValueScope):
                frame = self.frames[-1] = _ValueScope(frame)
            frame.type_names[name] = original
        self.bind(name, value)

    def path_root(self, name):
        for frame in reversed(self.frames):
            if name in frame:
                if isinstance(frame, _ValueScope) and name in frame.type_names:
                    return frame.type_names[name]
                return frame[name]
        return self.get(name)

    def assign(self, name, value):
        for frame in reversed(self.frames):
            if name in frame:
                frame[name] = value
                return
        self.bind(name, value)

    def resolve(self, path):
        if path.startswith(("::std::", "::core::", "::tokio::", "::async_std::")):
            return path[2:]
        if path.startswith(
            (
                "::reqwest::",
                "::reqwest_middleware::",
                "::native_tls::",
                "::curl::",
                "::rusqlite::",
                "::sqlx::",
                "::diesel::",
                "::diesel_async::",
                "::mysql::",
                "::mysql_async::",
                "::tokio_postgres::",
                "::postgres::",
                "::deadpool_postgres::",
                "::bincode::",
                "::tar::",
                "::tokio_tar::",
                "::async_tar::",
                "::jsonwebtoken::",
                "::zip::",
            )
        ):
            root = path.split("::", 2)[1]
            if not any(root in frame for frame in self.frames):
                return path[2:]
        parts = path.split("::")
        root = self.path_root(parts[0]) if len(parts) > 1 else self.get(parts[0])
        if root.guarded_api:
            guards, guarded_api = root.guarded_api
            base = guarded_api if guards <= self.conditions else None
        else:
            base = root.api
        return "::".join([base, *parts[1:]]) if base else None

    def merge(self, branches):
        self.places = _shared_places(branches)
        for index, frame in enumerate(self.frames):
            for name in frame:
                frame[name] = merged(
                    branch.frames[index].get(name, UNKNOWN) for branch in branches
                )


def use_bindings(node, text, prefix=""):
    """Expand tree-sitter use trees without interpreting comments as paths."""
    if node is None:
        return []
    kind = node.type
    if kind == "use_declaration":
        return use_bindings(node.child_by_field_name("argument"), text, prefix)
    if kind == "scoped_use_list":
        path = node.child_by_field_name("path")
        base = "::".join(part for part in (prefix, text(path)) if part)
        return use_bindings(node.child_by_field_name("list"), text, base)
    if kind == "use_list":
        return [
            item
            for child in node.named_children
            for item in use_bindings(child, text, prefix)
        ]
    if kind == "use_as_clause":
        path = node.child_by_field_name("path")
        alias = node.child_by_field_name("alias")
        full = (
            prefix
            if path.type == "self"
            else "::".join(part for part in (prefix, text(path)) if part)
        )
        return [(text(alias), full)]
    if kind in {"identifier", "scoped_identifier", "self"}:
        path = (
            prefix
            if kind == "self"
            else "::".join(part for part in (prefix, text(node)) if part)
        )
        return [(path.rsplit("::", 1)[-1], path)]
    if kind == "use_wildcard":
        # ``use actix_web::web::*``: the caller decides which names a glob of
        # a known module provides; an explicit import always wins.
        module = next(
            (
                child
                for child in node.named_children
                if child.type in {"identifier", "scoped_identifier"}
            ),
            None,
        )
        path = "::".join(
            part
            for part in (prefix, text(module) if module is not None else "")
            if part
        )
        return [("*", path)] if path else []
    return []


def unwrap(value):
    kind = value.kind
    if kind and kind.startswith(("result_", "option_")):
        return replace(value, kind=kind.split("_", 1)[1])
    return value
