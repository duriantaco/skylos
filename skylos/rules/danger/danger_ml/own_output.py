"""Whether a deserialized file is the program's own output (SKY-D265).

A load reads data the code itself stored when one scope binds the path name
once to a fixed file name, writes that name with the matching serializer
(``numpy.save``/``savez`` for ``numpy.load``, ``torch.save`` for
``torch.load``, ``joblib.dump`` for ``joblib.load``), and gives the name to
nothing else that could put a file there: only existence and size checks,
formatting, and the load and the save themselves read it. Such a file holds
what the program wrote, not a pickle from elsewhere.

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
_READ_ONLY_CALLS = frozenset(
    {"os.path.exists", "os.path.isfile", "os.path.getsize", "os.path.getmtime",
     "os.path.basename", "os.path.dirname", "print", "str", "repr", "len"}
)  # fmt: skip
_READ_ONLY_ATTRIBUTES = frozenset({"exists", "is_file", "stat", "name", "stem", "suffix"})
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

    def __init__(self, tree, owner, parent, qualified):
        self._tree = tree
        self._owner = owner
        self._parent = parent
        self._qualified = qualified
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
        if value is None or not _names_fixed_file(value):
            return False
        if not self._settled(value, scope, 0):
            return False
        return self._uses_are_own(path.id, scope, family, node)

    def _scope_of(self, node):
        owner = self._owner(node)
        return self._tree if owner is None else owner

    def _defining_scope(self, name: ast.Name):
        scope = self._scope_of(name)
        while True:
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
        saved = False
        for node in self._name_nodes().get(name, ()):
            if not isinstance(node.ctx, ast.Load) or not self._resolves_to(node, scope):
                continue
            role = self._use_role(node, family, load)
            if role is None:
                return False
            saved = saved or role == "save"
        return saved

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
        if isinstance(parent, (ast.FormattedValue, ast.Compare)):
            return "read"
        return None

    def _argument_role(self, node, call, family):
        called = self._qualified(call) or ""
        if _LOADERS.get(called, ("",))[0] == family:
            return "load"
        saver = _SAVERS.get(called)
        if saver is not None and saver[0] == family:
            return "save" if _argument(call, *saver[1:]) is node else None
        return "read" if called in _READ_ONLY_CALLS else None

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
            return [node.value]
        if isinstance(node, _SETTLED_CONTAINERS):
            return [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        return None

    def _settled_call_parts(self, node: ast.Call):
        """The values a known path or string helper combines; None for any
        other call."""
        parts = [*node.args, *(keyword.value for keyword in node.keywords)]
        if (self._qualified(node) or "") in _SETTLED_FUNCTIONS:
            return parts
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SETTLED_METHODS:
            return [*parts, node.func.value]
        return None

    def _settled_name(self, node: ast.Name, scope, depth) -> bool:
        if node.id == "__file__":
            return True
        defining = self._defining_scope(node)
        if defining is None or node.id in _parameters(defining):
            return False
        values = self._assigned_values(node.id, defining)
        if values is None:
            return False
        if self.imports_name(defining, node.id):
            return not values
        return bool(values) and all(
            self._settled(value, defining, depth + 1) for value in values
        )

    def _assigned_values(self, name: str, scope):
        """Every value ``name`` is assigned in ``scope``; None when it is
        bound any other way."""
        values = []
        for store in self._name_nodes().get(name, ()):
            if isinstance(store.ctx, ast.Load) or self._scope_of(store) is not scope:
                continue
            binding = self._parent(store)
            if isinstance(binding, ast.Assign) and store in binding.targets:
                values.append(binding.value)
            elif isinstance(binding, ast.AnnAssign) and binding.value is not None:
                values.append(binding.value)
            else:
                return None
        return values


_SETTLED_CONTAINERS = (
    ast.BinOp, ast.BoolOp, ast.IfExp, ast.JoinedStr, ast.FormattedValue,
    ast.Subscript, ast.Tuple, ast.List, ast.Compare, ast.UnaryOp, ast.Slice,
)  # fmt: skip


def _argument(call: ast.Call, position: int, keyword: str):
    if len(call.args) > position and not any(
        isinstance(arg, ast.Starred) for arg in call.args[: position + 1]
    ):
        return call.args[position]
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    return None


def _names_fixed_file(value) -> bool:
    """The path ends in a file name written in the code."""
    if isinstance(value, ast.Constant):
        return isinstance(value.value, str) and bool(value.value.rsplit("/", 1)[-1])
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
        return _is_name_literal(value.right)
    if isinstance(value, ast.Call):
        return _joins_file_name(value)
    if isinstance(value, ast.JoinedStr) and value.values:
        return _ends_in_file_name(value.values[-1])
    return False


def _joins_file_name(call: ast.Call) -> bool:
    return (
        bool(call.args)
        and not call.keywords
        and isinstance(call.func, ast.Attribute)
        and call.func.attr in {"join", "joinpath"}
        and _is_name_literal(call.args[-1])
    )


def _ends_in_file_name(last) -> bool:
    if not isinstance(last, ast.Constant) or not isinstance(last.value, str):
        return False
    return "/" in last.value and _is_name_literal(
        ast.Constant(last.value.rsplit("/", 1)[-1])
    )


def _in_shared_temp(value) -> bool:
    return isinstance(value, str) and (value + "/").startswith(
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
    """``global``/``nonlocal`` of the name, or ``del`` of it, anywhere."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
        if isinstance(node, ast.Delete) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return True
    return False
