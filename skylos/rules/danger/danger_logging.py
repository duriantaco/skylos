"""Track proven credential values into Python console and logging output.

This is a local source-to-sink analysis. A variable called ``password`` is not
itself evidence: supported sources are credential-labelled environment reads,
credential prompts, and getpass. Container and string operations preserve the
source; literal replacement and projections onto public fields do not.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, replace
import re
import string

from .import_proof import provider_binding_is_stable
from .logging_objects import (
    PROCESS_TYPES,
    ProjectClass,
    builds_mapping,
    builds_object,
    gives_back_input,
    names_credential,
    project_classes,
    returns_content,
    writes_out_object,
)
from .module_namespace import module_name_for, module_rebinding
from .untrusted_sources import UntrustedSourceIndex


_SECRET_WORDS = re.compile(
    r"(?:^|[^a-z0-9])(?:password|passwd|secret|token|credential|credentials|"
    r"api[ _-]?key|private[ _-]?key|access[ _-]?key)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_LOG_METHODS = {
    "debug",
    "info",
    "warning",
    "warn",
    "error",
    "exception",
    "critical",
    "fatal",
    "log",
}
_BUILTINS = {
    "print",
    "input",
    "str",
    "repr",
    "ascii",
    "list",
    "tuple",
    "set",
    "dict",
    "len",
    "bool",
    "vars",
}
_TRY_NODES = (ast.Try,) + ((ast.TryStar,) if hasattr(ast, "TryStar") else ())
_HTTP_VERBS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
_HTTP_REQUEST_FUNCTIONS = frozenset(
    {
        f"{module}.{verb}"
        for module in ("requests", "requests.api", "httpx")
        for verb in _HTTP_VERBS
    }
    | {"urllib3.request", "aiohttp.request"}
)
_HTTP_CLIENT_TYPES = frozenset(
    {
        "requests.Session",
        "requests.session",
        "requests.sessions.Session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "urllib3.PoolManager",
        "urllib3.ProxyManager",
        "urllib3.HTTPConnectionPool",
        "urllib3.HTTPSConnectionPool",
        "urllib3.connection_from_url",
    }
)
_HTTP_CLIENT_METHODS = _HTTP_VERBS | {
    "send",
    "urlopen",
    "request_encode_url",
    "request_encode_body",
}
_RESPONSE_DATA_MEMBERS = frozenset(
    {
        "status_code",
        "status",
        "reason",
        "reason_phrase",
        "ok",
        "text",
        "content",
        "json",
        "data",
        "headers",
        "cookies",
        "links",
        "encoding",
        "apparent_encoding",
        "charset_encoding",
        "content_type",
        "content_length",
        "elapsed",
        "http_version",
        "version",
        "is_redirect",
        "is_permanent_redirect",
        "is_success",
        "is_error",
        "is_client_error",
        "is_server_error",
        "is_informational",
        "read",
        "aread",
        "iter_content",
        "iter_lines",
        "iter_bytes",
        "iter_text",
        "iter_raw",
        "getheader",
        "getheaders",
        "close",
        "aclose",
        "release",
    }
)
_KEY_ARGUMENT_ENCODERS = {
    "jwt.encode": (1, "key"),
    "jwt.api_jwt.encode": (1, "key"),
    "jose.jwt.encode": (1, "key"),
    "jose.jws.sign": (1, "key"),
    "authlib.jose.jwt.encode": (2, "key"),
}
_KEY_ARGUMENT_TRANSFORMS = {
    **_KEY_ARGUMENT_ENCODERS,
    "stripe.Webhook.construct_event": (2, "secret"),
    "jwt.decode": (1, "key"),
    "jwt.api_jwt.decode": (1, "key"),
    "jose.jwt.decode": (1, "key"),
    "jose.jws.verify": (1, "key"),
    "authlib.jose.jwt.decode": (1, "key"),
    "jwt.decode_complete": (1, "key"),
    "jwt.api_jwt.decode_complete": (1, "key"),
}
_CREDENTIAL_FREE_RESULTS = frozenset(
    {
        "hmac.compare_digest",
        "secrets.compare_digest",
        "stripe.WebhookSignature.verify_header",
        "bcrypt.checkpw",
        "werkzeug.security.check_password_hash",
    }
)


# Printing one shows asterisks; ``get_secret_value`` returns the content.
_MASKED_TYPES = frozenset(
    {
        "pydantic.SecretStr",
        "pydantic.SecretBytes",
        "pydantic.types.SecretStr",
        "pydantic.types.SecretBytes",
    }
)


@dataclass(frozen=True)
class _Value:
    """``sources`` show when the value is printed; ``held`` are kept inside an
    object and show only through one of its members. ``given`` are those an
    object received as text, and ``answer`` marks what an unknown call returned:
    text or a connection, nothing here tells which."""

    sources: frozenset[str] = frozenset()
    api: str | None = None
    literal: str | int | None = None
    items: tuple[_Value, ...] | None = None
    pairs: tuple[tuple[str | int, _Value], ...] | None = None
    fields: tuple[tuple[str, _Value], ...] | None = None
    http: str | None = None
    text: bool = False
    held: frozenset[str] = frozenset()
    given: frozenset[str] = frozenset()
    answer: bool = False
    cls: ProjectClass | None = None


_UNKNOWN = _Value()
_HTTP_CLIENT = "client"
_HTTP_RESPONSE = "response"


def _combined(values):
    return _Value(sources=frozenset().union(*(v.sources for v in values)))


def _carried(values):
    return frozenset().union(*(v.sources | v.held for v in values))


def _fields_of(value):
    if value.cls is not None:
        return _mapping(value.fields or ())
    return _Value(sources=value.sources | value.held)


def _given(values):
    """The credentials among ``values`` that are text or sit in a container. A
    connection or a reply keeps its credential to itself."""
    return _combined(
        value
        for value in values
        if not (value.held or value.answer or value.http is not None)
    ).sources


def _element(iterable):
    """What a loop over ``iterable`` yields. An object built from a credential
    yields its answers and a mapping its names, not the credential."""
    if iterable.held or iterable.pairs is not None:
        return _UNKNOWN
    columns = _columns([row.items for row in iterable.items or ()])
    return _sequence(columns) if columns else _Value(sources=iterable.sources)


def _columns(rows):
    """``(name, value)`` rows of one length, joined position by position."""
    if not all(rows) or len({len(row) for row in rows}) != 1:
        return []
    return [_combined(column) for column in zip(*rows)]


def _with_field(base, name, value):
    """``base`` after ``base.name = value``."""
    fields = dict(base.fields or ())
    inherited = base.sources - _combined(fields.values()).sources
    fields[name] = value
    stored = _combined(fields.values()).sources
    printed = base.cls is None or base.cls.prints_fields
    return _Value(
        sources=inherited | stored if printed else inherited,
        fields=tuple(fields.items()),
        held=base.held if printed else base.held | stored,
        given=base.given,
        cls=base.cls,
    )


def _named_fields(keyword_args):
    return {name: value for name, value in keyword_args if name is not None}


def _sequence(values):
    values = tuple(values)
    return _Value(sources=_combined(values).sources, items=values)


def _mapping(pairs):
    pairs = tuple(dict(pairs).items())
    return _Value(sources=_combined(v for _, v in pairs).sources, pairs=pairs)


def _view(mapping, method):
    """What ``keys()``, ``values()`` or ``items()`` of a known mapping lists."""
    if method == "values":
        return _sequence(value for _, value in mapping.pairs)
    names = [(_Value(literal=name), value) for name, value in mapping.pairs]
    if method == "keys":
        return _sequence(name for name, _ in names)
    return _sequence(_sequence(pair) for pair in names)


def _joined(left, right):
    if left == right:
        return left
    if left.fields is not None or right.fields is not None:
        left_fields, right_fields = dict(left.fields or ()), dict(right.fields or ())
        left_unknown = _Value(sources=left.sources) if left.fields is None else _UNKNOWN
        right_unknown = (
            _Value(sources=right.sources) if right.fields is None else _UNKNOWN
        )
        fields = tuple(
            (
                name,
                _joined(
                    left_fields.get(name, left_unknown),
                    right_fields.get(name, right_unknown),
                ),
            )
            for name in sorted(left_fields.keys() | right_fields.keys())
        )
        return _Value(
            sources=left.sources | right.sources,
            fields=fields,
            held=_joined_held(left, right),
            given=left.given | right.given,
            cls=left.cls if left.cls is right.cls else None,
        )
    carriers = [value for value in (left, right) if value.sources]
    return _Value(
        sources=left.sources | right.sources,
        text=bool(carriers) and all(value.text for value in carriers),
        held=_joined_held(left, right),
        answer=left.answer or right.answer,
    )


def _joined_held(left, right):
    """Still an object when neither side can be bare credential text."""
    if any(value.sources and not value.held for value in (left, right)):
        return frozenset()
    return left.held | right.held


class _MemberAssignments(ast.NodeTransformer):
    """Turn ``root.member = value`` (a plain, non-dunder member of one of
    ``roots``) into the bare expression ``value`` and record the member
    written. The value is kept, so any call or namespace write inside it still
    counts for import provenance."""

    def __init__(self, roots):
        self.roots = roots
        self.members = {}

    def visit_Assign(self, node):
        if node.targets and all(
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in self.roots
            and not (target.attr.startswith("__") and target.attr.endswith("__"))
            for target in node.targets
        ):
            for target in node.targets:
                self.members.setdefault(target.value.id, set()).add(target.attr)
            return ast.copy_location(ast.Expr(value=self.visit(node.value)), node)
        return self.generic_visit(node)


class _LocalNames(ast.NodeVisitor):
    def __init__(self):
        self.names = set()

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_Import(self, node):
        self.names.update(a.asname or a.name.split(".")[0] for a in node.names)

    def visit_ImportFrom(self, node):
        self.names.update(a.asname or a.name for a in node.names)

    def visit_FunctionDef(self, node):
        self.names.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node):
        pass


_HELPER_DEPTH = 3
_FRAGMENT_CHARACTERS = 8


def _bound_once(tree, kind):
    """Module-level definitions whose name has no other binding."""
    counts, rebound = {}, set()
    for statement in tree.body:
        names = _LocalNames()
        names.visit(statement)
        for name in names.names:
            counts[name] = counts.get(name, 0) + 1
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            rebound.update(node.names)
    return [
        statement
        for statement in tree.body
        if isinstance(statement, kind)
        and counts.get(statement.name) == 1
        and statement.name not in rebound
    ]


def _module_helpers(tree):
    return {
        statement.name: statement
        for statement in _bound_once(tree, ast.FunctionDef)
        if not statement.decorator_list
        and statement.args.vararg is None
        and statement.args.kwarg is None
        and not any(
            isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await))
            for node in ast.walk(statement)
        )
    }


def _fragment_slice(node):
    """A slice that keeps at most a few characters: ``[:n]``, ``[-n:]``."""
    if not isinstance(node, ast.Slice) or node.step is not None:
        return False

    def bound(part):
        if part is None:
            return None
        try:
            value = ast.literal_eval(part)
        except (ValueError, SyntaxError):
            return False
        if type(value) is not int:
            return False
        return value

    lower, upper = bound(node.lower), bound(node.upper)
    if lower is False or upper is False:
        return False
    if lower is None and upper is not None:
        return 0 <= upper <= _FRAGMENT_CHARACTERS
    if upper is None and lower is not None:
        return -_FRAGMENT_CHARACTERS <= lower < 0
    if lower is None or upper is None:
        return False
    same_side = (lower >= 0) == (upper >= 0)
    return same_side and 0 <= upper - lower <= _FRAGMENT_CHARACTERS


class _LoggingFlow:
    def __init__(self, filename, tree):
        self.filename = str(filename)
        self.values = {}
        self.symbol = "<module>"
        self.findings = {}
        self.imports = UntrustedSourceIndex(tree)
        self.tree = tree
        self._dynamic_namespace = None
        self._configured_imports = None
        self.written_members = {}
        self.import_names = set()
        self.function = None
        self._call_refs = []
        self.helpers = _module_helpers(tree)
        self.classes = project_classes(_bound_once(tree, ast.ClassDef))
        self._helper_values = {}
        self._helper_stack = []
        self._returns = []
        self._module_values = None
        declared = _LocalNames()
        for statement in tree.body:
            declared.visit(statement)
        self.builtin_shadows = declared.names & _BUILTINS

    def _name(self, name):
        return self.values.get(
            name,
            _Value(api="builtins." + name)
            if name in _BUILTINS and name not in self.builtin_shadows
            else _UNKNOWN,
        )

    def _replace(self, previous, replacement):
        if previous is _UNKNOWN:
            return
        # A list or mapping stores the object identity, not a snapshot of its
        # fields. Keep those aliases in sync after a field write or redaction.
        cache = {id(previous): replacement}
        remaining = 10_000

        def replace_container(value, depth=0):
            nonlocal remaining
            if id(value) in cache:
                return cache[id(value)]
            if depth >= 24 or remaining <= 0:
                return value
            remaining -= 1
            updated = value
            if value.items is not None:
                items = tuple(
                    replace_container(item, depth + 1) for item in value.items
                )
                if any(new is not old for new, old in zip(items, value.items)):
                    updated = _sequence(items)
            elif value.pairs is not None:
                pairs = tuple(
                    (key, replace_container(item, depth + 1))
                    for key, item in value.pairs
                )
                if any(
                    new is not old for (_, new), (_, old) in zip(pairs, value.pairs)
                ):
                    updated = _mapping(pairs)
            cache[id(value)] = updated
            return updated

        for name, value in list(self.values.items()):
            self.values[name] = replace_container(value)
        for reference in self._call_refs:
            reference[0] = replace_container(reference[0])

    def _assign(self, target, value):
        if isinstance(target, ast.Name):
            self.values[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, element in enumerate(target.elts):
                part = (
                    value.items[index]
                    if value.items is not None and index < len(value.items)
                    else _Value(sources=value.sources)
                )
                self._assign(element, part)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, value)
        elif isinstance(target, ast.Attribute):
            base = self.expr(target.value)
            if base.api:
                self.values[base.api + "." + target.attr] = value
                if (
                    value.sources
                    and isinstance(target.value, ast.Name)
                    and base.api in self.written_members
                ):
                    self.values[target.value.id] = replace(
                        base, sources=base.sources | value.sources
                    )
            elif base is not _UNKNOWN:
                self._replace(base, _with_field(base, target.attr, value))
        elif isinstance(target, ast.Subscript):
            base, key = self.expr(target.value), self.expr(target.slice).literal
            if base.pairs is not None and key is not None:
                fields = dict(base.pairs)
                fields[key] = value
                self._replace(base, _mapping(fields.items()))
            elif (
                base.items is not None
                and isinstance(key, int)
                and -len(base.items) <= key < len(base.items)
            ):
                elements = list(base.items)
                elements[key] = value
                self._replace(base, _sequence(elements))
            else:
                self._replace(base, _combined([base, value]))

    def expr(self, node):
        if node is None:
            return _UNKNOWN
        if isinstance(node, ast.Name):
            return self._name(node.id)
        if isinstance(node, ast.Constant):
            return (
                _Value(literal=node.value)
                if isinstance(node.value, (str, int))
                else _UNKNOWN
            )
        if isinstance(node, ast.Attribute):
            base = self.expr(node.value)
            return self._member(base, node.attr)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _sequence(self.expr(x) for x in node.elts)
        if isinstance(node, ast.Dict):
            pairs = [
                (self.expr(k).literal, self.expr(v))
                for k, v in zip(node.keys, node.values)
            ]
            if all(k is not None for k, _ in pairs):
                return _mapping(pairs)
            return _combined(v for _, v in pairs)
        if isinstance(node, ast.Subscript):
            base, key = self.expr(node.value), self.expr(node.slice).literal
            if (
                base.api == "os.environ"
                and isinstance(key, str)
                and _SECRET_WORDS.search(key)
            ):
                return _Value(
                    sources=frozenset({"environment variable " + key}), text=True
                )
            if base.items is not None and isinstance(key, int):
                return (
                    base.items[key]
                    if -len(base.items) <= key < len(base.items)
                    else _UNKNOWN
                )
            if base.pairs is not None and key is not None:
                return dict(base.pairs).get(key, _UNKNOWN)
            if base.held:
                return self._part(base, key if isinstance(key, str) else "")
            return _Value(sources=base.sources)
        if isinstance(node, ast.NamedExpr):
            value = self.expr(node.value)
            self._assign(node.target, value)
            return value
        if isinstance(node, ast.IfExp):
            self.expr(node.test)
            return _joined(self.expr(node.body), self.expr(node.orelse))
        if isinstance(node, ast.BoolOp):
            return _combined(self.expr(x) for x in node.values)
        if isinstance(node, ast.BinOp):
            if self._explicit_text_mask(node):
                return _UNKNOWN
            return _combined([self.expr(node.left), self.expr(node.right)])
        if isinstance(node, ast.JoinedStr):
            return _combined(self.expr(x) for x in node.values)
        if isinstance(node, ast.FormattedValue):
            return self.expr(node.value)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.Starred):
            return self.expr(node.value)
        if isinstance(
            node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            saved = self.values.copy()
            for generator in node.generators:
                iterable = self.expr(generator.iter)
                self._assign(generator.target, _element(iterable))
                for condition in generator.ifs:
                    self.expr(condition)
            value = (
                _combined([self.expr(node.key), self.expr(node.value)])
                if isinstance(node, ast.DictComp)
                else self.expr(node.elt)
            )
            self.values = saved
            return _Value(sources=value.sources)
        # Conditions and unsupported expressions can contain output calls, but
        # their boolean results do not themselves disclose the credential.
        for child in ast.iter_child_nodes(node):
            self.expr(child)
        return _UNKNOWN

    def _explicit_text_mask(self, node):
        """Only the complete ``text[:n] + '...' + text[-m:]`` mask.

        Individual fragments retain their source: they can be recombined into
        a whole credential, and even one short slice can disclose a password.
        Keep the existing conventional prefix/suffix masking policy bounded
        to one native text value and an explicit ellipsis between its ends.
        """
        if not isinstance(node.op, ast.Add):
            return False
        if isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.Add):
            parts = (node.left.left, node.left.right, node.right)
        elif isinstance(node.right, ast.BinOp) and isinstance(node.right.op, ast.Add):
            parts = (node.left, node.right.left, node.right.right)
        else:
            return False
        if not isinstance(parts[1], ast.Constant):
            return False
        if parts[1].value != "...":
            return False
        left, right = parts[0], parts[2]
        if not all(
            isinstance(part, ast.Subscript)
            and isinstance(part.value, ast.Name)
            and isinstance(part.slice, ast.Slice)
            and _fragment_slice(part.slice)
            for part in (left, right)
        ):
            return False
        return (
            left.value.id == right.value.id
            and left.slice.lower is None
            and left.slice.upper is not None
            and right.slice.lower is not None
            and right.slice.upper is None
            and self.expr(left.value).text
        )

    def _member(self, base, name):
        if base.api:
            qualified = base.api + "." + name
            if name in self.written_members.get(base.api, ()):
                return self.values.get(qualified, _UNKNOWN)
            return self.values.get(qualified, _Value(api=qualified))
        if base.http == _HTTP_RESPONSE and name in _RESPONSE_DATA_MEMBERS:
            return _UNKNOWN
        if name == "__dict__":
            return _fields_of(base)
        fields = dict(base.fields or ())
        if name in fields:
            return fields[name]
        if base.cls is not None and name in base.cls.properties:
            returned = self._method_result(base, base.cls.properties[name], [], [])
            if returned is not None:
                return returned
        return self._part(
            replace(base, sources=base.sources - _combined(fields.values()).sources),
            name,
        )

    @staticmethod
    def _part(base, name):
        carried = base.sources | base.held
        if not base.held or names_credential(name):
            return _Value(sources=carried)
        declared = base.cls is not None and name in base.cls.attributes
        if base.given and gives_back_input(name) and not declared:
            return _Value(sources=base.given)
        return _Value(held=carried)

    def _call_inputs(self, node):
        # Python binds a method before evaluating arguments. Retain that
        # object even if an argument rebinds its name, while _replace refreshes
        # its fields when an argument mutates the same object in place.
        start = len(self._call_refs)

        def retain(value):
            reference = [value]
            self._call_refs.append(reference)
            return reference

        try:
            receiver = None
            if isinstance(node.func, ast.Attribute):
                receiver = retain(self.expr(node.func.value))
                func = self._member(receiver[0], node.func.attr)
            else:
                func = self.expr(node.func)
            arguments = [retain(self.expr(arg)) for arg in node.args]
            keywords = [(kw.arg, retain(self.expr(kw.value))) for kw in node.keywords]
            return (
                func,
                [value[0] for value in arguments],
                [(name, value[0]) for name, value in keywords],
                receiver[0] if receiver is not None else None,
            )
        finally:
            del self._call_refs[start:]

    def _call(self, node):
        func, args, keyword_args, base = self._call_inputs(node)
        keywords = dict(keyword_args)
        api = func.api or ""
        if api in {"os.getenv", "os.environ.get"}:
            key = args[0].literal if args else keywords.get("key", _UNKNOWN).literal
            if isinstance(key, str) and _SECRET_WORDS.search(key):
                return _Value(
                    sources=frozenset({"environment variable " + key}), text=True
                )
        if api == "getpass.getpass":
            return _Value(sources=frozenset({"getpass credential input"}), text=True)
        if api == "builtins.input":
            prompt = (
                args[0].literal if args else keywords.get("prompt", _UNKNOWN).literal
            )
            if isinstance(prompt, str) and _SECRET_WORDS.search(prompt):
                return _Value(sources=frozenset({"credential input prompt"}), text=True)
        if api == "logging.getLogger":
            return _Value(api="logging.Logger")
        if api == "logging.LoggerAdapter":
            if args and args[0].api == "logging.Logger":
                return _Value(api="logging.Logger")
        if api == "builtins.print":
            self._emit(
                node, args + [v for k, v in keywords.items() if k in {"sep", "end"}]
            )
            return _UNKNOWN
        if (
            api.rpartition(".")[0] in {"logging", "logging.Logger"}
            and api.rpartition(".")[2] in _LOG_METHODS
        ):
            logged = args[1:] if api.endswith(".log") else args
            self._emit(
                node,
                logged
                + [v for k, v in keywords.items() if k in {"msg", "args", "extra"}],
            )
            return _UNKNOWN
        if api in {"builtins.len", "builtins.bool"} or api in _CREDENTIAL_FREE_RESULTS:
            return _UNKNOWN
        if api == "builtins.vars" and args:
            return _fields_of(args[0])
        passed = args + [value for _, value in keyword_args]
        if api in _HTTP_CLIENT_TYPES:
            return _Value(sources=_combined(passed).sources, http=_HTTP_CLIENT)
        if api in _HTTP_REQUEST_FUNCTIONS:
            return _Value(sources=_combined(passed).sources, http=_HTTP_RESPONSE)
        if api in _KEY_ARGUMENT_TRANSFORMS:
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                return _combined(passed)
            if api in _KEY_ARGUMENT_ENCODERS and not provider_binding_is_stable(
                api, self.tree, self.filename
            ):
                return _combined(passed)
            position, keyword = _KEY_ARGUMENT_TRANSFORMS[api]
            return _combined(
                [value for index, value in enumerate(args) if index != position]
                + [value for name, value in keyword_args if name != keyword]
            )
        if api in {"builtins.str", "builtins.repr", "builtins.ascii", "json.dumps"}:
            return _combined(args[:1])
        if api == "builtins.dict":
            return self._dictionary(args, keyword_args)
        if api in {"builtins.list", "builtins.tuple", "builtins.set"}:
            return _combined(args + list(keywords.values()))
        if builds_object(node.func, api) and _carried(passed):
            return self._built_object(node, api, args, keyword_args)
        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            owner, found = self._readable_method(node.func, base)
            if found is not None:
                returned = self._method_result(owner, found, args, keyword_args)
                if returned is not None:
                    return returned
            if base.http == _HTTP_CLIENT and method in _HTTP_CLIENT_METHODS:
                return _Value(
                    sources=_combined([base] + passed).sources, http=_HTTP_RESPONSE
                )
            if base.http == _HTTP_RESPONSE and method == "raise_for_status":
                return base
            if base.http == _HTTP_RESPONSE and method in _RESPONSE_DATA_MEMBERS:
                return _combined(passed)
            if base.pairs is not None and method == "update":
                updated = base
                for value in args:
                    updated = self._mapping_update(updated, value)
                for key, value in keyword_args:
                    updated = self._mapping_update(
                        updated,
                        value if key is None else _mapping([(key, value)]),
                    )
                self._replace(base, updated)
                # dict.update mutates its receiver and returns None. Its
                # arguments are not the value of the call expression.
                return _UNKNOWN
            if base.pairs is not None and method == "setdefault" and args:
                fields = dict(base.pairs)
                key = args[0].literal
                default = args[1] if len(args) > 1 else _UNKNOWN
                if key is not None:
                    if key in fields:
                        return fields[key]
                    fields[key] = default
                    self._replace(base, _mapping(fields.items()))
                    return default
                # An unknown key may select an existing value or insert the
                # default. Neither alternative justifies dropping sources.
                value = _combined([base] + args)
                self._replace(base, value)
                return value
            if method == "get" and base.pairs is not None and args:
                return dict(base.pairs).get(
                    args[0].literal, args[1] if len(args) > 1 else _UNKNOWN
                )
            if method in {"items", "keys", "values"} and base.pairs is not None:
                return _view(base, method)
            if method in {"append", "extend", "insert"} and base.items is not None:
                value = args[-1] if args else _UNKNOWN
                elements = list(base.items)
                if method == "extend" and value.items is not None:
                    elements.extend(value.items)
                elif method == "append":
                    elements.append(value)
                else:
                    self._replace(base, _combined([base, value]))
                    return _UNKNOWN
                self._replace(base, _sequence(elements))
                return _UNKNOWN
            if method == "join":
                return _combined([base] + args[:1])
            if method == "format" and isinstance(base.literal, str):
                used = []
                try:
                    automatic = 0
                    for _, field, _, _ in string.Formatter().parse(base.literal):
                        if field is None:
                            continue
                        key = field.split(".", 1)[0].split("[", 1)[0]
                        if not key:
                            key, automatic = str(automatic), automatic + 1
                        used.append(
                            args[int(key)]
                            if key.isdigit() and int(key) < len(args)
                            else keywords.get(key, _UNKNOWN)
                        )
                except ValueError:
                    return _UNKNOWN
                return _combined(used)
            if method in {
                "encode",
                "decode",
                "strip",
                "lstrip",
                "rstrip",
                "lower",
                "upper",
            }:
                return _Value(sources=base.sources, text=base.text)
            handed_back = self._handed_back(base, method, args, keywords)
            if handed_back is not None:
                return handed_back
            return replace(
                _combined([self._answer(base, method)] + passed), answer=True
            )
        # A helper called redact(), hash(), or sanitize() is not proof that its
        # result omits the credential. Keep unknown transforms reviewable.
        helper = self._helper(node)
        if helper is not None:
            return self._helper_result(helper, args, keyword_args)
        return replace(_combined(args + list(keywords.values())), answer=True)

    def _dictionary(self, args, keyword_args):
        result = _mapping(())
        for value in args:
            result = self._mapping_update(result, value)
        for key, value in keyword_args:
            result = self._mapping_update(
                result, value if key is None else _mapping([(key, value)])
            )
        return result

    def _readable_method(self, func, base):
        """The object ``func`` is called on and the method it reaches."""
        if base.cls is not None:
            return base, base.cls.methods.get(func.attr)
        called = func.value.func if isinstance(func.value, ast.Call) else None
        if getattr(called, "id", None) != "super" or not self._helper_stack:
            return base, None
        caller = self._helper_stack[-1]
        spec = caller.args.posonlyargs + caller.args.args
        owner = self.values.get(spec[0].arg, _UNKNOWN) if spec else _UNKNOWN
        if owner.cls is None:
            return base, None
        return owner, owner.cls.supers.get(id(caller), {}).get(func.attr)

    @staticmethod
    def _answer(base, method):
        """What calling ``method`` on ``base`` says about its credential."""
        carried = base.sources | base.held
        if names_credential(method) or writes_out_object(method, bool(base.held)):
            return _Value(sources=carried)
        if not base.held and returns_content(method):
            return base
        if base.held and gives_back_input(method):
            return _Value(sources=base.given)
        return _UNKNOWN

    def _handed_back(self, base, method, args, keywords):
        """Methods that return the request or the URL an object was built from."""
        if method == "prepare" and base.given:
            return replace(base, sources=frozenset())
        if method == "header_items" and base.held:
            return self._member(base, "headers")
        if method == "render_as_string" and _shows_password(args, keywords):
            return _Value(sources=base.sources | base.given)
        return None

    def _built_object(self, node, api, args, keyword_args):
        passed = args + [value for _, value in keyword_args]
        carried = _carried(passed)
        if api in _MASKED_TYPES:
            return _Value(held=carried)
        cls = self._own_definition(node, self.classes)
        if cls is not None:
            fields = self._own_fields(cls, args, keyword_args)
            shown = carried if cls.prints_fields else frozenset()
        elif builds_mapping(node.func) and (
            entries := self._dictionary(args, keyword_args)
        ).pairs is not None:
            return entries
        else:
            fields = _named_fields(keyword_args)
            if api in PROCESS_TYPES and args:
                fields["args"] = args[0]
            shown = carried
        return _Value(
            sources=shown,
            held=carried,
            given=_given(passed),
            fields=tuple(fields.items()),
            cls=cls,
        )

    def _own_fields(self, cls, args, keyword_args):
        """What each field of a class of this module holds once it is built."""
        if "__init__" in cls.methods:
            fresh = _Value(fields=(), cls=cls)
            run = self._run(cls.methods["__init__"], [fresh, *args], keyword_args)
            if run is not None:
                return dict(run[1].fields or ())
        return {**dict(zip(cls.parameters, args)), **_named_fields(keyword_args)}

    def _method_result(self, base, method, args, keyword_args):
        if method in self._helper_stack or len(self._helper_stack) >= _HELPER_DEPTH:
            return None
        run = self._run(method, [base, *args], keyword_args)
        if run is None:
            return None
        returned, changed = run
        if changed is not base:
            self._replace(base, changed)
        return self._narrowed(returned, [changed, *args, *(v for _, v in keyword_args)])

    def _own_definition(self, node, table):
        """The module's own function or class ``node`` calls, when its name
        cannot mean anything else."""
        if not isinstance(node.func, ast.Name) or node.func.id not in table:
            return None
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            keyword.arg is None for keyword in node.keywords
        ):
            return None
        name = node.func.id
        if name in self.values:
            if self.values[name] is not self._helper_values.get(name):
                return None
        elif self.function is None:
            return None
        if self._namespace_is_dynamic():
            return None
        return table[name]

    def _helper(self, node):
        helper = self._own_definition(node, self.helpers)
        if helper in self._helper_stack or len(self._helper_stack) >= _HELPER_DEPTH:
            return None
        return helper

    def _helper_result(self, helper, args, keyword_args):
        """What ``helper`` returns for these arguments, read from its body.
        Its own output calls are reported where it is defined, not here. The
        result only narrows what the arguments carry: a credential the helper
        reads by itself is not added to its callers."""
        passed = args + [value for _, value in keyword_args]
        run = self._run(helper, args, keyword_args)
        if run is None:
            return _combined(passed)
        return self._narrowed(run[0], passed)

    @staticmethod
    def _narrowed(returned, passed):
        if not returned:
            return _UNKNOWN
        result, carried = _joined_states(returned), _carried(passed)
        if result.sources | result.held <= carried:
            return result
        return _Value(sources=result.sources & carried, held=result.held & carried)

    def _run(self, helper, args, keyword_args):
        """The values ``helper`` returns and what its first parameter holds at
        the end, or ``None`` when these arguments do not fit it."""
        spec = helper.args
        positional = spec.posonlyargs + spec.args
        received = self._received(spec, args, keyword_args)
        if received is None:
            return None
        saved = (self.values, self.symbol, self.function, self.findings)
        base = self.values
        if self.function is not None and self._module_values is not None:
            base = self._module_values
        self.values = dict(base)
        self.findings = {}
        local = _LocalNames()
        for statement in helper.body:
            local.visit(statement)
        for name in local.names | {p.arg for p in positional + spec.kwonlyargs}:
            self.values[name] = _Value()
        self.values.update(received)
        self.function, self.symbol = helper, helper.name
        self._helper_stack.append(helper)
        self._returns.append([])
        try:
            self.block(helper.body)
            first = self.values[positional[0].arg] if positional else _UNKNOWN
            return self._returns[-1], first
        finally:
            self._returns.pop()
            self._helper_stack.pop()
            self.values, self.symbol, self.function, self.findings = saved

    def _received(self, spec, args, keyword_args):
        """The value of each parameter given one, or ``None`` when these
        arguments do not fit."""
        positional = spec.posonlyargs + spec.args
        named = {p.arg for p in spec.args + spec.kwonlyargs}
        surplus = args[len(positional) :]
        extra = [pair for pair in keyword_args if pair[0] not in named]
        if (surplus and spec.vararg is None) or (extra and spec.kwarg is None):
            return None
        received = {p.arg: value for p, value in zip(positional, args)}
        received.update(pair for pair in keyword_args if pair[0] in named)
        if spec.vararg is not None:
            received[spec.vararg.arg] = _sequence(surplus)
        if spec.kwarg is not None:
            received[spec.kwarg.arg] = self._dictionary([], extra)
        return received

    def _mapping_update(self, base, value):
        pairs = value.pairs
        if pairs is None and value.items is not None:
            entries = []
            for item in value.items:
                if (
                    item.items is None
                    or len(item.items) != 2
                    or item.items[0].literal is None
                ):
                    break
                entries.append((item.items[0].literal, item.items[1]))
            else:
                pairs = tuple(entries)
        if base.pairs is None or pairs is None:
            return _combined([base, value])
        fields = dict(base.pairs)
        fields.update(pairs)
        return _mapping(fields.items())

    def _emit(self, node, values):
        sources = _combined(values).sources
        if sources:
            labels = sorted(sources)
            sink = self.expr(node.func).api or "console/log output"
            self.findings[(node.lineno, node.col_offset)] = {
                "rule_id": "SKY-D251",
                "severity": "HIGH",
                "message": "Sensitive data from "
                + ", ".join(sorted(sources))
                + " reaches console/log output. Remove or redact it before logging.",
                "file": self.filename,
                "line": node.lineno,
                "col": node.col_offset,
                "symbol": self.symbol,
                "metadata": {
                    "security_evidence": {
                        "evidence_kind": "source_to_sink",
                        "source": labels[0],
                        "sources": labels,
                        "sink": sink,
                        "path": [
                            "credential value from " + labels[0],
                            "local assignments, containers or formatting preserve the value",
                            "reaches " + sink,
                        ],
                        "guards_seen": [],
                        "guards_missing": ["remove or redact credential before output"],
                        "analysis_complete": False,
                    }
                },
            }

    def block(self, statements):
        for node in statements:
            if not self.statement(node):
                return False
        return True

    def _branches(self, branches):
        saved, continuing = self.values.copy(), []
        for body in branches:
            self.values = saved.copy()
            if self.block(body):
                continuing.append(self.values)
        if continuing:
            names = set().union(*(state.keys() for state in continuing))
            self.values = {
                name: self._joined_branch_value(name, continuing) for name in names
            }
        else:
            self.values = saved
        return bool(continuing)

    def _joined_branch_value(self, name, states):
        """A name bound only on some paths is unbound on the others, where a
        read raises NameError, so an import that every binding path agrees on
        is the only value a later read can see. Only names bound by an import
        statement qualify. Builtins are excluded: their unbound alternative is
        the builtin itself. So is a module that can bind globals out of sight
        (star import, ``globals()``, ``exec``)."""
        present = [state[name] for state in states if name in state]
        if (
            name in self.import_names
            and name not in _BUILTINS
            and len(present) < len(states)
            and present[0].api
            and all(value == present[0] for value in present)
            and not self._namespace_is_dynamic()
        ):
            return present[0]
        return _joined_states([state.get(name, _UNKNOWN) for state in states])

    def _namespace_is_dynamic(self):
        if self._dynamic_namespace is None:
            self._dynamic_namespace = module_rebinding(
                self.tree, module_name_for(self.filename)
            )[0]
        return self._dynamic_namespace

    def _import_value(self, name):
        self.import_names.add(name)
        resolved = self.imports.resolved_import(self.function, name)
        if resolved is None and self.function is None:
            resolved = self._configured_import(name)
        return _Value(api=resolved)

    def _configured_import(self, name):
        """The module a module-level import binds when the shared index
        declines it only because the module assigns plain members on it
        (``stripe.api_key = ...``). Such an assignment replaces that member
        alone; the members written never resolve to the library's own."""
        if self._configured_imports is None:
            self._configured_imports = {}
            roots = set()
            pending = list(self.tree.body)
            while pending:
                node = pending.pop()
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    roots.update(
                        alias.asname or alias.name.split(".")[0] for alias in node.names
                    )
                elif not isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    pending.extend(
                        child
                        for child in ast.iter_child_nodes(node)
                        if isinstance(
                            child, (ast.stmt, ast.excepthandler, ast.match_case)
                        )
                    )
            if not any(
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name)
                and node.value.id in roots
                for node in ast.walk(self.tree)
            ):
                return None
            pruner = _MemberAssignments(roots)
            pruned = UntrustedSourceIndex(pruner.visit(copy.deepcopy(self.tree)))
            resolved = {
                root: pruned.resolved_import(None, root) for root in pruner.members
            }
            if resolved and all(resolved.values()):
                self._configured_imports = resolved
                for root, members in pruner.members.items():
                    self.written_members.setdefault(resolved[root], set()).update(
                        members
                    )
        return self._configured_imports.get(name)

    def statement(self, node):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                self.values[name] = self._import_value(name)
        elif isinstance(node, ast.ImportFrom):
            if node.module and not node.level:
                for alias in node.names:
                    name = alias.asname or alias.name
                    self.values[name] = self._import_value(name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = self.expr(node.value)
            for target in (
                node.targets if isinstance(node, ast.Assign) else [node.target]
            ):
                self._assign(target, value)
        elif isinstance(node, ast.AugAssign):
            self._assign(
                node.target, _combined([self.expr(node.target), self.expr(node.value)])
            )
        elif isinstance(node, ast.Expr):
            self.expr(node.value)
        elif isinstance(node, ast.If):
            self.expr(node.test)
            return self._branches([node.body, node.orelse])
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            saved = self.values.copy()
            if isinstance(node, ast.While):
                self.expr(node.test)
            else:
                self._assign(node.target, _element(self.expr(node.iter)))
            self.block(node.body)
            for name in self.values.keys() | saved.keys():
                self.values[name] = _joined(
                    self.values.get(name, _UNKNOWN), saved.get(name, _UNKNOWN)
                )
            self.block(node.orelse)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                self.expr(decorator)
            for default in node.args.defaults + node.args.kw_defaults:
                self.expr(default)
            self.values[node.name] = _UNKNOWN
            if self.function is None and self.helpers.get(node.name) is node:
                marker = self._helper_values.setdefault(node.name, _Value())
                self.values[node.name] = marker
            saved, symbol = self.values.copy(), self.symbol
            if self.function is None:
                self._module_values = saved
            previous_function, self.function = self.function, node
            local = _LocalNames()
            for statement in node.body:
                local.visit(statement)
            parameters = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            parameters += [p for p in [node.args.vararg, node.args.kwarg] if p]
            for name in local.names | {p.arg for p in parameters}:
                # Parameters are not credential sources. Distinct identities
                # let a local field write be tracked without contaminating
                # unrelated parameters or relying on an attribute's spelling.
                self.values[name] = _Value()
            self.symbol = node.name
            self.block(node.body)
            self.values, self.symbol = saved, symbol
            self.function = previous_function
        elif isinstance(node, ast.ClassDef):
            saved, symbol = self.values.copy(), self.symbol
            self.symbol = node.name
            self.block(node.body)
            self.values, self.symbol = saved, symbol
            self.values[node.name] = _UNKNOWN
            if self.function is None and node.name in self.classes:
                marker = self._helper_values.setdefault(node.name, _Value())
                self.values[node.name] = marker
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.expr(item.context_expr)
                if item.optional_vars:
                    self._assign(item.optional_vars, value)
            return self.block(node.body)
        elif isinstance(node, _TRY_NODES):
            self._branches([node.body + node.orelse] + [h.body for h in node.handlers])
            return self.block(node.finalbody)
        elif isinstance(node, (ast.Return, ast.Raise)):
            value = self.expr(
                getattr(node, "value", None) or getattr(node, "exc", None)
            )
            if isinstance(node, ast.Return) and self._returns:
                self._returns[-1].append(value)
            return False
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self._assign(target, _UNKNOWN)
        else:
            for child in ast.iter_child_nodes(node):
                self.expr(child)
        return True


def _shows_password(args, keywords):
    """SQLAlchemy prints ``***`` unless ``hide_password`` is false."""
    hidden = args[0] if args else keywords.get("hide_password", _UNKNOWN)
    return hidden.literal is False


def _joined_states(values):
    result = values[0]
    for value in values[1:]:
        result = _joined(result, value)
    return result


def scan(tree, context):
    """Return D251 findings without executing or importing the scanned source."""
    checker = _LoggingFlow(
        context.get("filename", context.get("file_path", "<unknown>")), tree
    )
    checker.block(tree.body)
    return list(checker.findings.values())
