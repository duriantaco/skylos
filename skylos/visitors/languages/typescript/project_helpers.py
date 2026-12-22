"""Bounded reads of project helper functions in other files.

Two facts are read from a helper that a route imports from the project
(``./x``, ``@/x``, ``~/x``, ``#x``), never from ``node_modules``:

``helper_authenticates`` (SKY-D280): Next.js routes often authenticate
through the project's own helper rather than calling next-auth or Clerk
directly::

    const { auth, error } = await parseRequest(request, schema);
    if (error) return error();

The helper counts as authentication only when its body reaches a recognised
verification: a JWT verify (``jsonwebtoken``, ``jose``), a session lookup of
an auth library (next-auth, Auth.js, Clerk, iron-session, Auth0, Supabase,
Firebase Admin, Lucia, better-auth, Passport) or a password-hash check
(bcrypt, argon2), either directly or through same-file functions and other
project modules it calls.

``helper_returned_parameters`` (request taint): the parameters whose value a
helper returns as a transformed copy (``trunc(str, n)`` returning
``str.substr(0, n) + '...'``). Only string operations, concatenation and
ternaries count; anything else ends taint as before.

Bounds: at most ``_MAX_DEPTH`` nested helper calls, ``_MAX_FUNCTIONS``
function bodies and ``_MAX_FILES`` files per proof, files under
``_MAX_FILE_BYTES``, only files inside the project root. Anything beyond the
bounds, unresolved or dynamic is not a proof.
"""

from __future__ import annotations

import os
import re
from collections import OrderedDict

from skylos.core.source_encoding import read_ecmascript_source_no_symlink

_MAX_DEPTH = 4
_MAX_FUNCTIONS = 32
_MAX_FILES = 12
_MAX_FILE_BYTES = 256 * 1024
_CACHE_LIMIT = 256

_FUNCTION_TYPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "generator_function_declaration",
    }
)
_WRAPPERS = frozenset(
    {
        "as_expression",
        "await_expression",
        "non_null_expression",
        "parenthesized_expression",
        "satisfies_expression",
        "type_assertion",
    }
)

# module -> functions or methods whose call verifies an identity.
_VERIFIERS: dict[str, frozenset[str]] = {
    "jsonwebtoken": frozenset({"verify"}),
    "jose": frozenset({"jwtVerify", "jwtDecrypt"}),
    "next-auth": frozenset({"getServerSession"}),
    "next-auth/next": frozenset({"getServerSession"}),
    "next-auth/jwt": frozenset({"getToken"}),
    "@clerk/nextjs": frozenset({"auth", "currentUser"}),
    "@clerk/nextjs/server": frozenset({"auth", "currentUser"}),
    "@clerk/backend": frozenset({"verifyToken", "authenticateRequest"}),
    "iron-session": frozenset({"getIronSession", "unsealData"}),
    "@auth0/nextjs-auth0": frozenset({"getSession"}),
    "firebase-admin": frozenset({"verifyIdToken", "verifySessionCookie"}),
    "firebase-admin/auth": frozenset({"verifyIdToken", "verifySessionCookie"}),
    "@supabase/supabase-js": frozenset({"getUser"}),
    "@supabase/ssr": frozenset({"getUser"}),
    "@supabase/auth-helpers-nextjs": frozenset({"getUser", "getSession"}),
    "lucia": frozenset(
        {"validateSession", "validateSessionCookie", "validateBearerToken"}
    ),
    "better-auth": frozenset({"getSession"}),
    "passport": frozenset({"authenticate"}),
    "bcrypt": frozenset({"compare", "compareSync"}),
    "bcryptjs": frozenset({"compare", "compareSync"}),
    "argon2": frozenset({"verify"}),
}

_facts_cache: OrderedDict[tuple[str, int, int], _ModuleFacts | None] = OrderedDict()
_proof_cache: OrderedDict[tuple[str, int, str], bool] = OrderedDict()
_provider_cache: OrderedDict[tuple[str, int, str], str | None] = OrderedDict()
_safe_action_cache: OrderedDict[tuple[str, int, str], bool] = OrderedDict()
_wrapper_param_cache: OrderedDict[tuple[str, int, str, int], frozenset[int]] = OrderedDict()
_raw_body_cache: OrderedDict[tuple[str, int, str], bool] = OrderedDict()
_tracing_wrapper_cache: OrderedDict[tuple[str, int, str], bool] = OrderedDict()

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

_WEBHOOK_PROVIDER_CTORS: dict[str, tuple[str, frozenset[str]]] = {
    "stripe": ("stripe", frozenset({"default", "*", "Stripe"})),
    "svix": ("svix", frozenset({"Webhook"})),
    "@octokit/webhooks": ("octokit", frozenset({"Webhooks"})),
}


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap(node):
    for _ in range(16):
        if node is None or node.type not in _WRAPPERS:
            return node
        inner = next(
            (
                child
                for child in node.named_children
                if not child.type.endswith("_type")
                and child.type not in {"type_annotation", "type_arguments"}
            ),
            None,
        )
        if inner is None:
            return node
        node = inner
    return node


def _string_value(source: bytes, node) -> str | None:
    if node is None or node.type != "string":
        return None
    text = _text(source, node)
    if len(text) >= 2 and text[0] in "'\"" and text[-1] == text[0]:
        return text[1:-1]
    return None


class _ModuleFacts:
    def __init__(self, path: str, source: bytes, root):
        self.path = path
        self.source = source
        self.root = root
        self.imports: dict[str, tuple[str, str]] = {}
        self.functions: dict[str, object] = {}
        self.instances: dict[str, tuple[str, str]] = {}
        self.exports: dict[str, str] = {}
        self.reexports: dict[str, tuple[str, str]] = {}
        self.constants: dict[str, str] = {}
        self.values: dict[str, object] = {}
        self._collect(root)

    def _collect(self, root) -> None:
        source = self.source
        for statement in root.named_children:
            node = statement
            exported = False
            if node.type == "export_statement":
                source_node = node.child_by_field_name("source")
                module = _string_value(source, source_node)
                clause = next(
                    (c for c in node.named_children if c.type == "export_clause"),
                    None,
                )
                if clause is not None:
                    for spec in clause.named_children:
                        if spec.type != "export_specifier":
                            continue
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name is None or alias is None:
                            continue
                        if module is not None:
                            self.reexports[_text(source, alias)] = (
                                module,
                                _text(source, name),
                            )
                        else:
                            self.exports[_text(source, alias)] = _text(source, name)
                    continue
                declaration = node.child_by_field_name("declaration")
                if declaration is None:
                    continue
                node = declaration
                exported = True
            if node.type == "import_statement":
                self._import(node)
            elif node.type in {
                "function_declaration",
                "generator_function_declaration",
            }:
                name = node.child_by_field_name("name")
                if name is not None:
                    self.functions[_text(source, name)] = node
                    if exported:
                        self.exports[_text(source, name)] = _text(source, name)
            elif node.type in {"lexical_declaration", "variable_declaration"}:
                for declarator in node.named_children:
                    if declarator.type != "variable_declarator":
                        continue
                    name = declarator.child_by_field_name("name")
                    value = _unwrap(declarator.child_by_field_name("value"))
                    if name is None or name.type != "identifier" or value is None:
                        continue
                    bound = _text(source, name)
                    if exported:
                        self.exports[bound] = bound
                    self.values[bound] = value
                    if value.type in _FUNCTION_TYPES:
                        self.functions[bound] = value
                    elif value.type == "call_expression":
                        self._require_or_instance(bound, value)
                    elif _text(source, node).startswith("const"):
                        literal = _string_value(source, value)
                        if (
                            literal is None
                            and value.type == "template_string"
                            and not any(
                                child.type == "template_substitution"
                                for child in value.named_children
                            )
                        ):
                            literal = _text(source, value)[1:-1]
                        if literal is not None:
                            self.constants[bound] = literal

    def _import(self, node) -> None:
        source = self.source
        module = _string_value(source, node.child_by_field_name("source"))
        if module is None:
            return
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for child in clause.named_children:
                if child.type == "identifier":
                    self.imports[_text(source, child)] = (module, "default")
                elif child.type == "namespace_import":
                    for sub in child.named_children:
                        if sub.type == "identifier":
                            self.imports[_text(source, sub)] = (module, "*")
                elif child.type == "named_imports":
                    for spec in child.named_children:
                        if spec.type != "import_specifier":
                            continue
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name is not None and alias is not None:
                            self.imports[_text(source, alias)] = (
                                module,
                                _text(source, name),
                            )

    def _require_or_instance(self, bound: str, call) -> None:
        """``const jwt = require('jsonwebtoken')`` or a client made by an
        imported factory (``const supabase = createClient(...)``)."""
        callee = _unwrap(call.child_by_field_name("function"))
        if callee is None:
            return
        if callee.type == "identifier" and _text(self.source, callee) == "require":
            args = call.child_by_field_name("arguments")
            first = next(iter(args.named_children), None) if args else None
            module = _string_value(self.source, first)
            if module is not None:
                self.imports[bound] = (module, "*")
            return
        root = callee
        while root is not None and root.type in {
            "member_expression",
            "call_expression",
        }:
            root = _unwrap(
                root.child_by_field_name("object")
                if root.type == "member_expression"
                else root.child_by_field_name("function")
            )
        if root is not None and root.type == "identifier":
            binding = self.imports.get(_text(self.source, root))
            if binding is not None:
                self.instances[bound] = binding


def _load_facts(project_root: str, path: str) -> _ModuleFacts | None:
    try:
        stat = os.stat(path)
    except OSError:
        return None
    if stat.st_size > _MAX_FILE_BYTES:
        return None
    key = (path, int(stat.st_mtime_ns), int(stat.st_size))
    if key in _facts_cache:
        _facts_cache.move_to_end(key)
        return _facts_cache[key]
    facts = None
    try:
        text = read_ecmascript_source_no_symlink(
            path, max_bytes=_MAX_FILE_BYTES, project_root=project_root
        )
    except (OSError, UnicodeError, ValueError):
        text = None
    if text is not None:
        source = text.encode("utf-8")
        from skylos.visitors.languages.typescript.core import TypeScriptCore

        core = TypeScriptCore(path, source)
        root = core.root_node
        if root is not None and not getattr(root, "has_error", False):
            facts = _ModuleFacts(path, source, root)
    _facts_cache[key] = facts
    while len(_facts_cache) > _CACHE_LIMIT:
        _facts_cache.popitem(last=False)
    return facts


def _is_project_module(module: str) -> bool:
    return module.startswith((".", "@/", "~/", "#", "src/"))


def _resolve(project_root: str, importer: str, module: str) -> str | None:
    if not _is_project_module(module):
        return None
    try:
        if module.startswith("."):
            from skylos.visitors.languages.typescript.analysis import (
                resolve_ts_module,
            )

            resolved = resolve_ts_module(module, importer)
        else:
            from skylos.visitors.languages.typescript.resolve import MonorepoResolver

            resolved = MonorepoResolver(project_root).resolve(module, importer)
    except (OSError, RuntimeError, ValueError):
        return None
    if not resolved:
        return None
    target = os.path.realpath(resolved)
    try:
        if os.path.commonpath((project_root, target)) != project_root:
            return None
    except ValueError:
        return None
    if f"{os.sep}node_modules{os.sep}" in target:
        return None
    return target if os.path.isfile(target) else None


def _is_verifier(module: str, exported: str, segments: tuple[str, ...]) -> bool:
    names = _VERIFIERS.get(module)
    if names is None:
        return False
    if exported not in {"*", "default"} and len(segments) == 1:
        return exported in names
    return bool(segments) and segments[-1] in names


def _callee_parts(source: bytes, callee) -> tuple[str | None, tuple[str, ...]]:
    """Root identifier and member names of a callee; calls along the chain
    (``getAuth().verifyIdToken``) are stepped through."""
    segments: list[str] = []
    current = _unwrap(callee)
    for _ in range(16):
        if current is None:
            return None, ()
        if current.type == "identifier":
            return _text(source, current), (_text(source, current), *reversed(segments))
        if current.type == "member_expression":
            prop = current.child_by_field_name("property")
            if prop is None:
                return None, ()
            segments.append(_text(source, prop))
            current = _unwrap(current.child_by_field_name("object"))
        elif current.type == "call_expression":
            current = _unwrap(current.child_by_field_name("function"))
        else:
            return None, ()
    return None, ()


class _Search:
    def __init__(self, project_root: str):
        self.project_root = project_root
        self.functions = 0
        self.files: set[str] = set()
        self.seen: set[tuple[str, str]] = set()

    def module(self, importer: str, module: str) -> _ModuleFacts | None:
        target = _resolve(self.project_root, importer, module)
        if target is None:
            return None
        if target not in self.files and len(self.files) >= _MAX_FILES:
            return None
        self.files.add(target)
        return _load_facts(self.project_root, target)

    def exported(self, facts: _ModuleFacts, name: str, depth: int) -> bool:
        if name in facts.reexports and depth <= _MAX_DEPTH:
            module, imported = facts.reexports[name]
            target = self.module(facts.path, module)
            return target is not None and self.exported(target, imported, depth + 1)
        local = facts.exports.get(name, name)
        if local in facts.imports and depth <= _MAX_DEPTH:
            # ``import { x } from './y'; export { x }``
            module, imported = facts.imports[local]
            target = self.module(facts.path, module)
            return target is not None and self.exported(target, imported, depth + 1)
        return self.function(facts, local, depth)

    def function(self, facts: _ModuleFacts, name: str, depth: int) -> bool:
        key = (facts.path, name)
        if key in self.seen or depth > _MAX_DEPTH:
            return False
        self.seen.add(key)
        function = facts.functions.get(name)
        if function is None:
            return False
        self.functions += 1
        if self.functions > _MAX_FUNCTIONS:
            return False
        body = function.child_by_field_name("body") or function
        stack = [body]
        calls = []
        while stack:
            node = stack.pop()
            if node.type in {"call_expression", "new_expression"}:
                calls.append(node)
            stack.extend(reversed(node.children))
        for call in calls:
            if self._call_verifies(facts, call, depth):
                return True
        return False

    def _call_verifies(self, facts: _ModuleFacts, call, depth: int) -> bool:
        callee = call.child_by_field_name("function") or call.child_by_field_name(
            "constructor"
        )
        root, segments = _callee_parts(facts.source, callee)
        if root is None:
            return False
        members = segments[1:]
        binding = facts.imports.get(root)
        if binding is not None:
            module, exported = binding
            if _is_verifier(module, exported, members or (exported,)):
                return True
            if not _is_project_module(module):
                return False
            if exported == "*" and len(members) == 1:
                function_name = members[0]
            elif not members:
                function_name = exported
            else:
                return False
            target = self.module(facts.path, module)
            return target is not None and self.exported(
                target, function_name, depth + 1
            )
        instance = facts.instances.get(root)
        if instance is not None:
            module, _exported = instance
            names = _VERIFIERS.get(module, frozenset())
            return bool(members) and members[-1] in names
        if not members and root in facts.functions:
            return self.function(facts, root, depth + 1)
        return False


def helper_authenticates(
    project_root: str, importer: str, module: str, exported: str
) -> bool:
    """Whether ``exported`` from ``module`` (as imported by ``importer``)
    reaches a recognised identity verification."""
    if not _is_project_module(module):
        return False
    target = _resolve(project_root, importer, module)
    if target is None:
        return False
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return False
    key = (target, stamp, exported)
    if key in _proof_cache:
        _proof_cache.move_to_end(key)
        return _proof_cache[key]
    search = _Search(project_root)
    search.files.add(target)
    facts = _load_facts(project_root, target)
    result = facts is not None and search.exported(facts, exported, 0)
    _proof_cache[key] = result
    while len(_proof_cache) > _CACHE_LIMIT:
        _proof_cache.popitem(last=False)
    return result


_STRING_TRANSFORMS = frozenset(
    {
        "at",
        "charAt",
        "concat",
        "normalize",
        "padEnd",
        "padStart",
        "replace",
        "replaceAll",
        "slice",
        "substr",
        "substring",
        "toLowerCase",
        "toString",
        "toUpperCase",
        "trim",
        "trimEnd",
        "trimStart",
    }
)
_summary_cache: OrderedDict[tuple[str, int, str], frozenset[int]] = OrderedDict()


def nearest_project_root(path: str) -> str | None:
    """The directory of the nearest package, or else of the repository: some
    projects keep their ``package.json`` beside the code that uses it."""
    current = os.path.dirname(os.path.realpath(path))
    repository = None
    for _ in range(32):
        if os.path.isfile(os.path.join(current, "package.json")) or os.path.isfile(
            os.path.join(current, "tsconfig.json")
        ):
            return current
        if repository is None and os.path.exists(os.path.join(current, ".git")):
            repository = current
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return repository


def _derived(source: bytes, node, name: str, depth: int = 0) -> str:
    """'derived' when ``node`` is a transformed copy of ``name``, 'neutral'
    for literals, '' otherwise."""
    node = _unwrap(node)
    if node is None or depth > 12:
        return ""
    if node.type == "identifier":
        return "derived" if _text(source, node) == name else ""
    if node.type in {"string", "number", "true", "false", "null", "undefined"}:
        return "neutral"
    if node.type == "template_string":
        parts = [
            _derived(source, next(iter(child.named_children), None), name, depth + 1)
            for child in node.named_children
            if child.type == "template_substitution"
        ]
        return _combine(parts) if parts else "neutral"
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type != "+":
            return ""
        return _combine(
            [
                _derived(source, node.child_by_field_name("left"), name, depth + 1),
                _derived(source, node.child_by_field_name("right"), name, depth + 1),
            ]
        )
    if node.type == "ternary_expression":
        return _combine(
            [
                _derived(source, node.child_by_field_name(field), name, depth + 1)
                for field in ("consequence", "alternative")
            ]
        )
    if node.type == "call_expression":
        callee = _unwrap(node.child_by_field_name("function"))
        if callee is None or callee.type != "member_expression":
            return ""
        prop = callee.child_by_field_name("property")
        if prop is None or _text(source, prop) not in _STRING_TRANSFORMS:
            return ""
        return (
            "derived"
            if _derived(source, callee.child_by_field_name("object"), name, depth + 1)
            == "derived"
            else ""
        )
    return ""


def _combine(parts: list[str]) -> str:
    if any(part == "" for part in parts):
        return ""
    return "derived" if "derived" in parts else "neutral"


def _parameter_names(function, source: bytes) -> list[str | None]:
    single = function.child_by_field_name("parameter")
    if single is not None:
        return [_text(source, single) if single.type == "identifier" else None]
    params = function.child_by_field_name("parameters")
    names: list[str | None] = []
    for child in params.named_children if params is not None else []:
        pattern = (
            child.child_by_field_name("pattern")
            if child.type in {"required_parameter", "optional_parameter"}
            else child
        )
        names.append(
            _text(source, pattern)
            if pattern is not None and pattern.type == "identifier"
            else None
        )
    return names


def _returned_parameters(facts: _ModuleFacts, function) -> frozenset[int]:
    source = facts.source
    body = function.child_by_field_name("body")
    if body is None:
        return frozenset()
    returns = []
    assignments: dict[str, list] = {}
    if body.type != "statement_block":
        returns.append(body)
    else:
        stack = [body]
        while stack:
            node = stack.pop()
            if node is not body and node.type in _FUNCTION_TYPES:
                continue
            if node.type == "return_statement":
                value = next(iter(node.named_children), None)
                if value is None:
                    return frozenset()
                returns.append(value)
            elif node.type in {
                "assignment_expression",
                "augmented_assignment_expression",
            }:
                left = _unwrap(node.child_by_field_name("left"))
                if left is not None and left.type == "identifier":
                    assignments.setdefault(_text(source, left), []).append(
                        node.child_by_field_name("right")
                        if node.type == "assignment_expression"
                        else None
                    )
            stack.extend(node.children)
    if not returns:
        return frozenset()
    if re.search(r"&(?:lt|gt|amp|quot|#\d+);", _text(source, body)):
        # An HTML-escaping helper is a sanitizer for some sinks; keep the
        # earlier behaviour of ending taint at it.
        return frozenset()
    result = set()
    for index, name in enumerate(_parameter_names(function, source)):
        if name is None:
            continue
        if any(
            value is None or _derived(source, value, name) != "derived"
            for value in assignments.get(name, ())
        ):
            continue
        if all(_derived(source, value, name) == "derived" for value in returns):
            result.add(index)
    return frozenset(result)


def helper_returned_parameters(
    project_root: str, importer: str, module: str, exported: str
) -> frozenset[int]:
    """Indices of the parameters that ``exported`` from ``module`` returns as
    a transformed copy, or an empty set."""
    target = _resolve(project_root, importer, module)
    if target is None:
        return frozenset()
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return frozenset()
    key = (target, stamp, exported)
    if key in _summary_cache:
        _summary_cache.move_to_end(key)
        return _summary_cache[key]
    facts = _load_facts(project_root, target)
    result: frozenset[int] = frozenset()
    if facts is not None:
        local = facts.exports.get(exported, exported)
        function = facts.functions.get(local)
        if function is not None:
            result = _returned_parameters(facts, function)
    _summary_cache[key] = result
    while len(_summary_cache) > _CACHE_LIMIT:
        _summary_cache.popitem(last=False)
    return result


def exported_constant_string(
    project_root: str, importer: str, module: str, exported: str
) -> str | None:
    """The literal an ``export const NAME = '...'`` in a project module holds
    (one re-export hop is followed), or None."""
    if not _is_project_module(module):
        return None
    target = _resolve(project_root, importer, module)
    if target is None:
        return None
    facts = _load_facts(project_root, target)
    if facts is None:
        return None
    if exported in facts.reexports:
        inner_module, inner_name = facts.reexports[exported]
        inner = _resolve(project_root, facts.path, inner_module)
        facts = _load_facts(project_root, inner) if inner is not None else None
        if facts is None:
            return None
        exported = inner_name
    local = facts.exports.get(exported)
    if local is None:
        return None
    return facts.constants.get(local)


def _dynamic_imports_in(source: bytes, root) -> dict[str, tuple[str, str]]:
    """Collect ``const { default: Sdk } = await import('stripe')`` and
    ``const Sdk = (await import('stripe')).default`` inside a scope."""
    found: dict[str, tuple[str, str]] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            pat = node.child_by_field_name("name")
            val = _unwrap(node.child_by_field_name("value"))
            if pat is not None and val is not None:
                mod = _dynamic_import_module(source, val)
                if mod is not None:
                    _bind_import_pattern(source, pat, mod, found)
                elif val.type == "member_expression":
                    obj = _unwrap(val.child_by_field_name("object"))
                    prop = val.child_by_field_name("property")
                    inner_mod = _dynamic_import_module(source, obj)
                    if (
                        inner_mod is not None
                        and prop is not None
                        and pat.type == "identifier"
                    ):
                        found[_text(source, pat)] = (inner_mod, _text(source, prop))
        stack.extend(reversed(node.named_children))
    return found


def _dynamic_import_module(source: bytes, node) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = _unwrap(node.child_by_field_name("function"))
    if fn is None or fn.type != "import":
        return None
    args = node.child_by_field_name("arguments")
    first = next(iter(args.named_children), None) if args else None
    return _string_value(source, first)


def _bind_import_pattern(
    source: bytes, pat, mod: str, out: dict[str, tuple[str, str]]
) -> None:
    if pat.type == "identifier":
        out[_text(source, pat)] = (mod, "*")
    elif pat.type == "object_pattern":
        for child in pat.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                name = _text(source, child)
                out[name] = (mod, name)
            elif child.type == "pair_pattern":
                key = child.child_by_field_name("key")
                val = child.child_by_field_name("value")
                if key is not None and val is not None and val.type == "identifier":
                    out[_text(source, val)] = (mod, _text(source, key).strip("'\""))


def _provider_from_new(
    source: bytes,
    new_expr,
    imports: dict[str, tuple[str, str]],
) -> str | None:
    ctor = _unwrap(new_expr.child_by_field_name("constructor"))
    root, segments = _callee_parts(source, ctor)
    if root is None:
        return None
    binding = imports.get(root)
    if binding is None:
        return None
    module, exported = binding
    entry = _WEBHOOK_PROVIDER_CTORS.get(module)
    if entry is None:
        return None
    provider, allowed = entry
    if len(segments) == 1:
        return provider if exported in allowed else None
    return provider if segments[-1] in allowed else None


def _function_returns_provider(
    facts: _ModuleFacts,
    fn_node,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> str | None:
    body = fn_node.child_by_field_name("body")
    if body is None:
        return None
    local_imports = dict(facts.imports)
    local_imports.update(_dynamic_imports_in(facts.source, body))
    returns: list = []
    if body.type != "statement_block":
        returns.append(body)
    else:
        stack = [body]
        while stack:
            node = stack.pop()
            if node is not body and node.type in _FUNCTION_TYPES:
                continue
            if node.type == "return_statement":
                val = next(
                    (c for c in node.named_children if c.type != "comment"), None
                )
                if val is not None:
                    returns.append(val)
            stack.extend(reversed(node.named_children))
    for ret in returns:
        expr = _unwrap(ret)
        if expr is None:
            continue
        if expr.type == "new_expression":
            kind = _provider_from_new(facts.source, expr, local_imports)
            if kind is not None:
                return kind
        elif expr.type == "identifier":
            kind = _local_provider_kind(
                facts, _text(facts.source, expr), project_root, depth + 1, seen
            )
            if kind is not None:
                return kind
        elif expr.type == "call_expression":
            kind = _call_returns_provider(
                facts, expr, project_root, depth + 1, seen
            )
            if kind is not None:
                return kind
    return None


def _call_returns_provider(
    facts: _ModuleFacts,
    call,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> str | None:
    if depth > _MAX_DEPTH:
        return None
    callee = _unwrap(call.child_by_field_name("function"))
    root, segments = _callee_parts(facts.source, callee)
    if root is None:
        return None
    if len(segments) == 1 and root in facts.functions:
        return _function_returns_provider(
            facts, facts.functions[root], project_root, depth + 1, seen
        )
    args = call.child_by_field_name("arguments")
    if args is not None:
        for arg in args.named_children:
            inner = _unwrap(arg)
            if inner is not None and inner.type in _FUNCTION_TYPES:
                kind = _function_returns_provider(
                    facts, inner, project_root, depth + 1, seen
                )
                if kind is not None:
                    return kind
    binding = facts.imports.get(root)
    if binding is not None and _is_project_module(binding[0]):
        target = _resolve(project_root, facts.path, binding[0])
        if target is not None:
            sub = _load_facts(project_root, target)
            if sub is not None:
                exp = segments[1] if binding[1] == "*" and len(segments) == 2 else binding[1]
                return _exported_provider_kind(
                    sub, exp, project_root, depth + 1, seen
                )
    return None


def _local_provider_kind(
    facts: _ModuleFacts,
    name: str,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> str | None:
    key = (facts.path, name)
    if key in seen or depth > _MAX_DEPTH:
        return None
    seen.add(key)
    if name in facts.functions:
        return _function_returns_provider(
            facts, facts.functions[name], project_root, depth, seen
        )
    val = _unwrap(facts.values.get(name))
    if val is not None:
        if val.type == "new_expression":
            return _provider_from_new(facts.source, val, facts.imports)
        if val.type == "call_expression":
            return _call_returns_provider(facts, val, project_root, depth, seen)
        if val.type == "identifier":
            return _local_provider_kind(
                facts, _text(facts.source, val), project_root, depth + 1, seen
            )
    if name in facts.imports:
        module, imported = facts.imports[name]
        if _is_project_module(module):
            target = _resolve(project_root, facts.path, module)
            if target is not None:
                sub = _load_facts(project_root, target)
                if sub is not None:
                    return _exported_provider_kind(
                        sub, imported, project_root, depth + 1, seen
                    )
    return None


def _exported_provider_kind(
    facts: _ModuleFacts,
    exported: str,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> str | None:
    if depth > _MAX_DEPTH:
        return None
    if exported in facts.reexports:
        mod, inner_name = facts.reexports[exported]
        target = _resolve(project_root, facts.path, mod)
        sub = _load_facts(project_root, target) if target is not None else None
        if sub is None:
            return None
        return _exported_provider_kind(sub, inner_name, project_root, depth + 1, seen)
    local = facts.exports.get(exported, exported)
    return _local_provider_kind(facts, local, project_root, depth, seen)


def helper_provider_kind(
    project_root: str, importer: str, module: str, exported: str
) -> str | None:
    """Return ``'stripe'``, ``'svix'``, or ``'octokit'`` when an imported
    project singleton or factory function constructs that SDK client."""
    if not _is_project_module(module):
        return None
    target = _resolve(project_root, importer, module)
    if target is None:
        return None
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return None
    key = (target, stamp, exported)
    if key in _provider_cache:
        _provider_cache.move_to_end(key)
        return _provider_cache[key]
    facts = _load_facts(project_root, target)
    result = (
        _exported_provider_kind(facts, exported, project_root, 0, set())
        if facts is not None
        else None
    )
    _provider_cache[key] = result
    while len(_provider_cache) > _CACHE_LIMIT:
        _provider_cache.popitem(last=False)
    return result


def _is_safe_action_local(
    facts: _ModuleFacts,
    name: str,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> bool:
    key = (facts.path, name)
    if key in seen or depth > _MAX_DEPTH:
        return False
    seen.add(key)
    binding = facts.imports.get(name)
    if binding is not None:
        mod, exp = binding
        if mod == "next-safe-action" and exp == "createSafeActionClient":
            return True
        if _is_project_module(mod):
            target = _resolve(project_root, facts.path, mod)
            sub = _load_facts(project_root, target) if target is not None else None
            if sub is not None:
                return _is_safe_action_exported(sub, exp, project_root, depth + 1, seen)
        return False
    val = _unwrap(facts.values.get(name))
    if val is None:
        return False
    root, _segments = _callee_parts(facts.source, val)
    if root is None:
        return False
    return _is_safe_action_local(facts, root, project_root, depth + 1, seen)


def _is_safe_action_exported(
    facts: _ModuleFacts,
    exported: str,
    project_root: str,
    depth: int,
    seen: set[tuple[str, str]],
) -> bool:
    if depth > _MAX_DEPTH:
        return False
    if exported in facts.reexports:
        mod, inner_name = facts.reexports[exported]
        target = _resolve(project_root, facts.path, mod)
        sub = _load_facts(project_root, target) if target is not None else None
        return sub is not None and _is_safe_action_exported(
            sub, inner_name, project_root, depth + 1, seen
        )
    local = facts.exports.get(exported, exported)
    return _is_safe_action_local(facts, local, project_root, depth, seen)


def is_safe_action_client(
    project_root: str, importer: str, module: str, exported: str
) -> bool:
    """Whether an imported project binding traces to ``createSafeActionClient``
    from ``next-safe-action``."""
    if not _is_project_module(module):
        return False
    target = _resolve(project_root, importer, module)
    if target is None:
        return False
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return False
    key = (target, stamp, exported)
    if key in _safe_action_cache:
        _safe_action_cache.move_to_end(key)
        return _safe_action_cache[key]
    facts = _load_facts(project_root, target)
    result = (
        _is_safe_action_exported(facts, exported, project_root, 0, set())
        if facts is not None
        else False
    )
    _safe_action_cache[key] = result
    while len(_safe_action_cache) > _CACHE_LIMIT:
        _safe_action_cache.popitem(last=False)
    return result


def _expr_uses_names(source: bytes, expr, names: set[str], depth: int = 0) -> bool:
    expr = _unwrap(expr)
    if expr is None or depth > 12:
        return False
    if expr.type == "identifier":
        return _text(source, expr) in names
    if expr.type in {"member_expression", "subscript_expression"}:
        return _expr_uses_names(
            source, expr.child_by_field_name("object"), names, depth + 1
        )
    if expr.type == "call_expression":
        callee = _unwrap(expr.child_by_field_name("function"))
        args = expr.child_by_field_name("arguments")
        if callee is not None and callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            method = _text(source, prop) if prop is not None else ""
            if method in {"fromEntries", "parse", "safeParse", "get", "getAll"}:
                if args is not None and any(
                    _expr_uses_names(source, a, names, depth + 1)
                    for a in args.named_children
                ):
                    return True
            if _expr_uses_names(
                source, callee.child_by_field_name("object"), names, depth + 1
            ):
                return True
        return False
    if expr.type in {"object", "array", "spread_element", "pair"}:
        return any(
            _expr_uses_names(source, c, names, depth + 1) for c in expr.named_children
        )
    return False


def forwarded_callback_params_in_node(
    source: bytes, wrapper_fn, callback_index: int
) -> frozenset[int]:
    """Given a higher-order wrapper function ``wrap(..., callback)`` that returns
    ``async (...outerArgs) => { ... callback(a0, a1, ...) }``, return the
    argument indices of ``callback`` derived from ``outerArgs``."""
    outer_names = _parameter_names(wrapper_fn, source)
    if callback_index >= len(outer_names) or outer_names[callback_index] is None:
        return frozenset()
    cb_name = outer_names[callback_index]
    body = wrapper_fn.child_by_field_name("body")
    if body is None:
        return frozenset()

    returned_fns: list = []
    if body.type in _FUNCTION_TYPES:
        returned_fns.append(body)
    else:
        stack = [body]
        while stack:
            node = stack.pop()
            if node is not body and node.type in _FUNCTION_TYPES:
                continue
            if node.type == "return_statement":
                val = _unwrap(
                    next((c for c in node.named_children if c.type != "comment"), None)
                )
                if val is not None and val.type in _FUNCTION_TYPES:
                    returned_fns.append(val)
            stack.extend(reversed(node.named_children))

    forwarded: set[int] = set()
    for inner_fn in returned_fns:
        tainted = {n for n in _parameter_names(inner_fn, source) if n}
        if not tainted:
            continue
        inner_body = inner_fn.child_by_field_name("body")
        if inner_body is None:
            continue
        # Walk statements in source order to track local derivations from outerArgs.
        nodes: list = []
        stack = [inner_body]
        while stack:
            n = stack.pop()
            if n is not inner_body and n.type in _FUNCTION_TYPES:
                continue
            nodes.append(n)
            stack.extend(reversed(n.named_children))
        for n in nodes:
            if n.type == "variable_declarator":
                pat = n.child_by_field_name("name")
                val = n.child_by_field_name("value")
                if (
                    pat is not None
                    and pat.type == "identifier"
                    and val is not None
                    and _expr_uses_names(source, val, tainted)
                ):
                    tainted.add(_text(source, pat))
            elif n.type == "call_expression":
                callee = _unwrap(n.child_by_field_name("function"))
                if callee is not None and callee.type == "identifier" and _text(source, callee) == cb_name:
                    args_node = n.child_by_field_name("arguments")
                    args = (
                        [c for c in args_node.named_children if c.type != "comment"]
                        if args_node is not None
                        else []
                    )
                    for idx, arg in enumerate(args):
                        if _expr_uses_names(source, arg, tainted):
                            forwarded.add(idx)
    return frozenset(forwarded)


def wrapper_forwarded_callback_params(
    project_root: str,
    importer: str,
    module: str,
    exported: str,
    callback_index: int,
) -> frozenset[int]:
    """Bounded cross-file version of ``forwarded_callback_params_in_node``."""
    if not _is_project_module(module):
        return frozenset()
    target = _resolve(project_root, importer, module)
    if target is None:
        return frozenset()
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return frozenset()
    key = (target, stamp, exported, callback_index)
    if key in _wrapper_param_cache:
        _wrapper_param_cache.move_to_end(key)
        return _wrapper_param_cache[key]
    facts = _load_facts(project_root, target)
    result: frozenset[int] = frozenset()
    if facts is not None:
        local = facts.exports.get(exported, exported)
        fn = facts.functions.get(local)
        if fn is not None:
            result = forwarded_callback_params_in_node(
                facts.source, fn, callback_index
            )
    _wrapper_param_cache[key] = result
    while len(_wrapper_param_cache) > _CACHE_LIMIT:
        _wrapper_param_cache.popitem(last=False)
    return result


def _body_reads_raw_without_json(source: bytes, body) -> bool:
    reads_raw = False
    parses_json = False
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = _unwrap(node.child_by_field_name("function"))
            if fn is not None and fn.type == "member_expression":
                prop = fn.child_by_field_name("property")
                method = _text(source, prop) if prop is not None else ""
                if method in {"text", "arrayBuffer", "getReader"}:
                    reads_raw = True
                elif method == "json":
                    parses_json = True
                elif method == "parse":
                    obj = _unwrap(fn.child_by_field_name("object"))
                    if obj is not None and obj.type == "identifier" and _text(source, obj) == "JSON":
                        parses_json = True
        stack.extend(reversed(node.named_children))
    return reads_raw and not parses_json


def helper_reads_raw_body(
    project_root: str, importer: str, module: str, exported: str
) -> bool:
    """Whether an imported project helper reads the raw HTTP request body
    (``request.text()``, ``request.arrayBuffer()``, or ``request.body.getReader()``)
    without calling ``JSON.parse()`` or ``.json()``."""
    if not _is_project_module(module):
        return False
    target = _resolve(project_root, importer, module)
    if target is None:
        return False
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return False
    key = (target, stamp, exported)
    if key in _raw_body_cache:
        _raw_body_cache.move_to_end(key)
        return _raw_body_cache[key]
    facts = _load_facts(project_root, target)
    result = False
    if facts is not None:
        local = facts.exports.get(exported, exported)
        fn = facts.functions.get(local)
        if fn is not None:
            body = fn.child_by_field_name("body")
            if body is not None:
                result = _body_reads_raw_without_json(facts.source, body)
    _raw_body_cache[key] = result
    while len(_raw_body_cache) > _CACHE_LIMIT:
        _raw_body_cache.popitem(last=False)
    return result


def helper_is_tracing_wrapper(
    project_root: str, importer: str, module: str, exported: str
) -> bool:
    """Whether an imported project helper wraps a recognised tracing SDK span
    entry (Cloudflare Workers ``tracing.enterSpan``, OpenTelemetry
    ``startActiveSpan``/``startSpan``, Sentry ``startSpan``, Datadog ``trace``)."""
    if not _is_project_module(module):
        return False
    target = _resolve(project_root, importer, module)
    if target is None:
        return False
    try:
        stamp = os.stat(target).st_mtime_ns
    except OSError:
        return False
    key = (target, stamp, exported)
    if key in _tracing_wrapper_cache:
        _tracing_wrapper_cache.move_to_end(key)
        return _tracing_wrapper_cache[key]
    facts = _load_facts(project_root, target)
    result = False
    if facts is not None:
        local = facts.exports.get(exported, exported)
        fn = facts.functions.get(local)
        body = fn.child_by_field_name("body") if fn is not None else None
        if body is not None:
            stack = [body]
            while stack and not result:
                node = stack.pop()
                if node.type == "call_expression":
                    callee = node.child_by_field_name("function")
                    root, segments = _callee_parts(facts.source, callee)
                    if root is not None and segments:
                        imp = facts.imports.get(root)
                        if (
                            imp is not None
                            and imp[0] in _TRACING_SDK_MODULES
                            and segments[-1] in _TRACING_ENTER_METHODS
                        ):
                            result = True
                            break
                stack.extend(reversed(node.named_children))
    _tracing_wrapper_cache[key] = result
    while len(_tracing_wrapper_cache) > _CACHE_LIMIT:
        _tracing_wrapper_cache.popitem(last=False)
    return result
