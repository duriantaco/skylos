"""Whether a deserialized file is the program's own output (SKY-D265).

A load reads the program's own output when the immediately preceding
statement writes the same fixed path with the matching serializer. A
cache initialized on another branch or in another function can already
exist when the loader runs.

It does not hold when the file can come from another party: a path in a shared
temporary directory (a ``/tmp``-style literal, ``tempfile.gettempdir()`` or
``mktemp()``), where any local user can create the name first; a directory
taken from a function parameter, whose callers are not followed; a name that
is rebound, declared ``global`` elsewhere, or passed to a download, copy or
move.
"""

from __future__ import annotations

import ast

_LOADERS = {
    "numpy.load": ("numpy", 0, "file"),
    "joblib.load": ("joblib", 0, "filename"),
    "torch.load": ("torch", 0, "f"),
    "torch.serialization.load": ("torch", 0, "f"),
}
_SAVERS = {
    "numpy.save": ("numpy", 0, "file"),
    "numpy.savez": ("numpy", 0, "file"),
    "numpy.savez_compressed": ("numpy", 0, "file"),
    "joblib.dump": ("joblib", 1, "filename"),
    "torch.save": ("torch", 1, "f"),
}
_SAVER_SUFFIXES = {
    "numpy.save": ".npy",
    "numpy.savez": ".npz",
    "numpy.savez_compressed": ".npz",
}
_READ_ONLY_CALLS = frozenset(
    {"os.path.exists", "os.path.isfile", "os.path.getsize", "os.path.getmtime",
     "os.path.basename", "os.path.dirname", "print", "str", "repr", "len"}
)  # fmt: skip
_PASSTHROUGH_TEXT_CALLS = frozenset({"os.path.basename", "os.path.dirname", "str", "repr"})
_READ_ONLY_ATTRIBUTES = frozenset({"exists", "is_file", "stat", "name", "stem", "suffix"})
_SETTLED_PATH_ATTRIBUTES = frozenset(
    {"parent", "parents", "name", "stem", "suffix", "anchor", "root", "drive"}
)
_TEMP_ENV_VARS = frozenset({"TMPDIR", "TEMP", "TMP"})
_SETTLED_FUNCTIONS = frozenset(
    {"os.path.join", "os.path.dirname", "os.path.abspath", "os.path.realpath",
     "os.path.normpath", "os.path.expanduser", "os.path.basename", "os.getcwd",
     "os.environ.get", "os.getenv", "pathlib.Path", "pathlib.Path.cwd",
     "pathlib.Path.home", "pathlib.PurePath", "str", "os.fspath"}
)  # fmt: skip
_SETTLED_METHODS = frozenset(
    {"strip", "rstrip", "lstrip", "split", "rsplit", "replace", "lower",
     "upper", "format", "joinpath", "with_suffix", "with_name", "with_stem",
     "resolve", "absolute", "expanduser", "startswith", "endswith"}
)  # fmt: skip
_SHARED_TEMP_PREFIXES = (
    "/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp"
)  # fmt: skip
_SETTLED_DEPTH = 8


class OwnOutputProof:
    """Answers per load call; ``owner``, ``parent`` and ``qualified`` come
    from the caller's index of the same tree."""

    def __init__(self, tree, owner, parent, qualified, imported):
        self._tree = tree
        self._owner = owner
        self._parent = parent
        self._qualified = qualified
        self._imported = imported
        self._names = None
        self._imports = None

    def loads_own_output(self, node: ast.Call, loader: str) -> bool:
        if loader not in _LOADERS or self._tree is None:
            return False
        family, position, keyword = _LOADERS[loader]
        path = _argument(node, position, keyword)
        if not isinstance(path, ast.Name):
            return False
        scope = self._defining_scope(path)
        if scope is None:
            return False
        value = self._single_binding(path.id, scope)
        filename = _fixed_file_name(value)
        if (
            filename is None
            or not self._settled(value, scope, 0)
            or self._assembles_shared_temp(value, scope, 0)
        ):
            return False
        return self._preceding_save(path, family, node, filename) and self._uses_are_own(
            path.id, scope, family, node
        )

    def _preceding_save(self, path, family, load, filename):
        statement = self._parent(load)
        if not isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)):
            return False
        if statement.value is not load:
            return False
        container = self._parent(statement)
        if container is None:
            return False
        for _, suite in ast.iter_fields(container):
            if isinstance(suite, list) and statement in suite:
                index = suite.index(statement)
                return index > 0 and self._saves_path(
                    suite[index - 1], path, family, filename
                )
        return False

    def _saves_path(self, statement, path, family, filename):
        if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
            return False
        call = statement.value
        name = self._imported(call)
        saver = _SAVERS.get(name)
        if saver is None or saver[0] != family:
            return False
        if not filename.endswith(_SAVER_SUFFIXES.get(name, "")):
            return False
        destination = _argument(call, *saver[1:])
        return isinstance(destination, ast.Name) and destination.id == path.id

    def _scope_of(self, node):
        owner = self._owner(node)
        return self._tree if owner is None else owner

    def _defining_scope(self, name: ast.Name):
        origin = self._scope_of(name)
        scope = origin
        while True:
            if not (scope is not origin and isinstance(scope, ast.ClassDef)):
                if _binds_locally(scope, name.id, self):
                    return scope
            if scope is self._tree:
                return None
            scope = self._scope_of(scope)

    def _name_nodes(self):
        if self._names is None:
            self._names = {}
            for node in ast.walk(self._tree):
                if isinstance(node, ast.Name):
                    self._names.setdefault(node.id, []).append(node)
        return self._names

    def _single_binding(self, name: str, scope):
        stores = [
            node
            for node in self._name_nodes().get(name, ())
            if not isinstance(node.ctx, ast.Load) and self._scope_of(node) is scope
        ]
        if len(stores) != 1 or _declared_elsewhere(self._tree, name, scope):
            return None
        binding = self._parent(stores[0])
        if isinstance(binding, ast.Assign) and binding.targets == [stores[0]]:
            return binding.value
        if isinstance(binding, ast.AnnAssign) and binding.value is not None:
            return binding.value
        return None

    def imports_name(self, scope, name) -> bool:
        if self._imports is None:
            self._imports = {
                (id(self._scope_of(node)), alias.asname or alias.name.split(".")[0])
                for node in ast.walk(self._tree)
                if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names
            }
        return (id(scope), name) in self._imports

    def _resolves_to(self, node: ast.Name, scope) -> bool:
        current = self._scope_of(node)
        while current is not scope:
            if _binds_locally(current, node.id, self) or current is self._tree:
                return False
            current = self._scope_of(current)
        return True

    def _uses_are_own(self, name, scope, family, load) -> bool:
        for node in self._name_nodes().get(name, ()):
            if not isinstance(node.ctx, ast.Load) or not self._resolves_to(node, scope):
                continue
            role = self._use_role(node, family, load)
            if role is None:
                return False
        return True

    def _use_role(self, node, family, load):
        parent = self._parent(node)
        if parent is load:
            return "load"
        if isinstance(parent, ast.Call) and node in parent.args:
            return self._argument_role(node, parent, family)
        if isinstance(parent, ast.keyword):
            return self._keyword_role(parent, family, load)
        if isinstance(parent, ast.Attribute):
            return self._attribute_role(parent)
        if isinstance(parent, ast.Compare):
            return "read"
        if isinstance(parent, ast.FormattedValue):
            return "read" if self._text_result_stays_read_only(self._parent(parent)) else None
        return None

    def _argument_role(self, node, call, family):
        called = self._qualified(call) or ""
        if _LOADERS.get(called, ("",))[0] == family:
            return "load"
        saver = _SAVERS.get(called)
        if saver is not None and saver[0] == family:
            return "save" if _argument(call, *saver[1:]) is node else None
        if called in _PASSTHROUGH_TEXT_CALLS:
            return "read" if self._text_result_stays_read_only(call) else None
        return "read" if called in _READ_ONLY_CALLS else None

    def _text_result_stays_read_only(self, expr) -> bool:
        """``str(CKPT)``, ``f"{CKPT}"`` or ``os.path.dirname(CKPT)`` is read-only
        only when its enclosing expression is also a read-only display/check."""
        current = expr
        for _ in range(4):
            parent = self._parent(current)
            if parent is None or isinstance(parent, (ast.Expr, ast.Compare, ast.Assert)):
                return True
            if isinstance(parent, (ast.FormattedValue, ast.JoinedStr, ast.BinOp)):
                current = parent
                continue
            if isinstance(parent, ast.Call):
                called = self._qualified(parent) or ""
                if called in _READ_ONLY_CALLS or called.startswith("logging.") or (
                    isinstance(parent.func, ast.Attribute)
                    and parent.func.attr in {"debug", "info", "warning", "error", "exception"}
                ):
                    return called not in _PASSTHROUGH_TEXT_CALLS or self._text_result_stays_read_only(parent)
            return False
        return False

    def _keyword_role(self, keyword, family, load):
        call = self._parent(keyword)
        if call is load:
            return "load"
        saver = _SAVERS.get(self._qualified(call) or "") if call else None
        if saver is not None and saver[0] == family and keyword.arg == saver[2]:
            return "save"
        return None

    def _attribute_role(self, attribute):
        if attribute.attr == "parent":
            return "read" if self._creates_directory(attribute) else None
        return "read" if attribute.attr in _READ_ONLY_ATTRIBUTES else None

    def _creates_directory(self, attribute: ast.Attribute) -> bool:
        """``path.parent.mkdir(...)``: makes the folder the saver writes into."""
        method = self._parent(attribute)
        if not isinstance(method, ast.Attribute) or method.attr != "mkdir":
            return False
        call = self._parent(method)
        return isinstance(call, ast.Call) and call.func is method

    def _settled(self, node, scope, depth) -> bool:
        """No part of the path can come from a caller or a shared temporary
        directory; ``depth`` counts the names followed."""
        if depth > _SETTLED_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return not _in_shared_temp(node.value)
        if isinstance(node, ast.Name):
            return self._settled_name(node, scope, depth)
        parts = self._settled_parts(node)
        return parts is not None and all(self._settled(part, scope, depth) for part in parts)

    def _settled_parts(self, node):
        if isinstance(node, ast.Call):
            return self._settled_call_parts(node)
        if isinstance(node, ast.Attribute):
            return [node.value] if node.attr in _SETTLED_PATH_ATTRIBUTES else None
        if isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Attribute)
                and node.value.attr == "parents"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, int)
            ):
                return [node.value]
            return None
        if isinstance(node, _SETTLED_CONTAINERS):
            return [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        return None

    def _settled_call_parts(self, node: ast.Call):
        """The values a known path or string helper combines; None for any
        other call."""
        parts = [*node.args, *(keyword.value for keyword in node.keywords)]
        called = self._qualified(node) or ""
        if called in _SETTLED_FUNCTIONS:
            if called in {"os.environ.get", "os.getenv"} and not _safe_env_lookup(node):
                return None
            return parts
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SETTLED_METHODS:
            return [*parts, node.func.value]
        return None

    def _settled_name(self, node: ast.Name, scope, depth) -> bool:
        if node.id == "__file__":
            return True
        defining = self._defining_scope(node)
        if (
            defining is None
            or node.id in _parameters(defining)
            or self.imports_name(defining, node.id)
            or _declared_elsewhere(self._tree, node.id, defining)
        ):
            return False
        values = self._assigned_values(node.id, defining)
        if not values:
            return False
        return all(
            self._settled(value, defining, depth + 1) for value in values
        )

    def _assembles_shared_temp(self, node, scope, depth) -> bool:
        """Detect multi-part shared temp joins such as ``os.path.join('/', 'tmp', 'm.pt')``."""
        assembled = _constant_path_text(self, node, scope, depth)
        return assembled is not None and _in_shared_temp(assembled)

    def _assigned_values(self, name: str, scope):
        """Every value ``name`` is assigned in ``scope``; None when it is
        bound any other way."""
        values = []
        for store in self._name_nodes().get(name, ()):
            if isinstance(store.ctx, ast.Load) or self._scope_of(store) is not scope:
                continue
            binding = self._parent(store)
            if not (
                isinstance(binding, ast.Assign) and store in binding.targets
                or isinstance(binding, ast.AnnAssign) and binding.value is not None
            ):
                return None
            values.append(binding.value)
        return values


_SETTLED_CONTAINERS = (
    ast.BinOp, ast.BoolOp, ast.IfExp, ast.JoinedStr, ast.FormattedValue,
    ast.Tuple, ast.Compare, ast.UnaryOp,
)  # fmt: skip


def _constant_path_text(proof: OwnOutputProof, node, scope, depth: int) -> str | None:
    if depth > _SETTLED_DEPTH:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return _constant_name_path(proof, node, depth)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _constant_div_path(proof, node, scope, depth)
    if isinstance(node, ast.Call):
        return _constant_call_path(proof, node, scope, depth)
    return None


def _constant_name_path(proof: OwnOutputProof, node: ast.Name, depth: int) -> str | None:
    defining = proof._defining_scope(node)
    if defining is None:
        return None
    values = proof._assigned_values(node.id, defining)
    if not values or len(values) != 1:
        return None
    return _constant_path_text(proof, values[0], defining, depth + 1)


def _constant_div_path(proof: OwnOutputProof, node: ast.BinOp, scope, depth: int) -> str | None:
    left = _constant_path_text(proof, node.left, scope, depth + 1)
    right = _constant_path_text(proof, node.right, scope, depth + 1)
    if left is None or right is None:
        return None
    return f"{left.rstrip('/')}/{right.lstrip('/')}"


def _constant_call_path(proof: OwnOutputProof, node: ast.Call, scope, depth: int) -> str | None:
    if node.keywords:
        return None
    called = proof._qualified(node) or ""
    raw_args = None
    if called in {"os.path.join", "pathlib.Path", "pathlib.PurePath"}:
        raw_args = list(node.args)
    elif isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
        raw_args = [node.func.value, *node.args]
    if not raw_args:
        return None
    parts = [_constant_path_text(proof, arg, scope, depth + 1) for arg in raw_args]
    return "/".join(parts) if all(part is not None for part in parts) else None


def _safe_env_lookup(node: ast.Call) -> bool:
    key = _argument(node, 0, "key")
    return (
        isinstance(key, ast.Constant)
        and isinstance(key.value, str)
        and key.value.upper() not in _TEMP_ENV_VARS
    )


def _argument(call: ast.Call, position: int, keyword: str):
    if len(call.args) > position and not any(
        isinstance(arg, ast.Starred) for arg in call.args[: position + 1]
    ):
        return call.args[position]
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    return None


def _fixed_file_name(value) -> str | None:
    """Return the file name written in code, including any suffix."""
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value.rsplit("/", 1)[-1] or None
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
        return value.right.value if _is_name_literal(value.right) else None
    if isinstance(value, ast.Call) and _joins_file_name(value):
        return value.args[-1].value
    if isinstance(value, ast.JoinedStr) and value.values:
        last = value.values[-1]
        if isinstance(last, ast.Constant) and isinstance(last.value, str) and "/" in last.value:
            name = ast.Constant(last.value.rsplit("/", 1)[-1])
            return name.value if _is_name_literal(name) else None
    return None


def _joins_file_name(call: ast.Call) -> bool:
    return (
        bool(call.args)
        and not call.keywords
        and isinstance(call.func, ast.Attribute)
        and call.func.attr in {"join", "joinpath"}
        and _is_name_literal(call.args[-1])
    )


def _in_shared_temp(value) -> bool:
    if not isinstance(value, str):
        return False
    normalized = "/" + value.lstrip("/") if value.startswith("/") else value
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    return (normalized + "/").startswith(
        tuple(prefix + "/" for prefix in _SHARED_TEMP_PREFIXES)
    )


def _is_name_literal(node) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value not in {"", ".", ".."}
        and "/" not in node.value
        and "\\" not in node.value
    )


def _parameters(scope) -> set:
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        return set()
    args = scope.args
    return {
        parameter.arg
        for parameter in (
            *args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg,
        )
        if parameter is not None
    }  # fmt: skip


def _binds_locally(scope, name, proof) -> bool:
    if name in _parameters(scope) or proof.imports_name(scope, name):
        return True
    return any(
        not isinstance(node.ctx, ast.Load) and proof._scope_of(node) is scope
        for node in proof._name_nodes().get(name, ())
    )


def _declared_elsewhere(tree, name, scope) -> bool:
    """``global``/``nonlocal`` of the name, ``match`` binding, or ``del`` anywhere."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
        if isinstance(node, ast.MatchAs) and node.name == name:
            return True
        if isinstance(node, ast.Delete) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return True
    return False
