"""``eval``, ``exec`` and ``vars`` calls that cannot replace a global.

``module_rebinding`` distrusts every global of a module that runs code or reads
a namespace. ``eval("1 + 1")``, ``exec(code, {})`` and ``vars(options)`` do
neither to this module, so its fixed lists stay fixed."""

from __future__ import annotations

import ast
from weakref import WeakKeyDictionary

from .builtin_bindings import builtin_references
from .module_names import FUNCTIONS, dotted_name
from .module_namespace import module_rebinding

_CODE_RUNNERS = frozenset({"eval", "exec"})
# ``module_rebinding`` knows these by spelling only. A module that has its own
# ``setattr`` or ``print`` could hand itself to one, so nothing is exempt there.
_KNOWN_BY_SPELLING = frozenset(
    {"setattr", "delattr", "getattr", "hasattr", "print", "isinstance", "type", "dir",
     "id", "repr", "str"}
)  # fmt: skip
_MODULE_LOADERS = frozenset({"importlib", "import_module", "sys", "inspect", "getmodule", "__import__"})
_NAMES = _CODE_RUNNERS | {"vars", "dict"}
_CACHE: WeakKeyDictionary[ast.AST, dict] = WeakKeyDictionary()


def module_value_rebinding(
    tree: ast.AST | None, module_name: str | None = None
) -> tuple[bool, frozenset[str]]:
    """``module_rebinding`` for a consumer that trusts the module's constants."""
    if tree is None:
        return False, frozenset()
    results = _CACHE.setdefault(tree, {})
    if module_name not in results:
        results[module_name] = _value_rebinding(tree, module_name)
    return results[module_name]


def _value_rebinding(tree: ast.AST, module_name: str | None):
    found = module_rebinding(tree, module_name)
    if not found[0]:
        return found
    calls = _HarmlessCalls(tree)
    if not calls.code and not calls.reads:
        return found
    return module_rebinding(
        tree,
        module_name,
        isolated_code_calls=calls.code,
        isolated_namespace_reads=calls.reads,
    )


def _is_plain_expression(code: object) -> bool:
    """``"1 + 1"``: an expression of literals and operators only."""
    if not isinstance(code, str):
        return False
    try:
        tree = ast.parse(code.strip(), mode="eval")
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return False
    return not any(
        isinstance(node, (ast.Name, ast.Call, ast.Attribute, ast.Subscript))
        for node in ast.walk(tree)
    )


def _imports(nodes: list[ast.AST]) -> list[ast.alias]:
    imports = (n for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom)))
    return [alias for node in imports for alias in node.names]


def _bound_by(imports: list[ast.alias]) -> set[str]:
    return {alias.asname or alias.name.split(".")[0] for alias in imports}


def _parents(nodes: list[ast.AST]) -> dict[int, ast.AST]:
    return {id(child): node for node in nodes for child in ast.iter_child_nodes(node)}


def _loads_modules(imports: list[ast.alias], names: list[ast.Name]) -> bool:
    used = {alias.name.split(".")[0] for alias in imports}
    used.update(name.id for name in names)
    return not _MODULE_LOADERS.isdisjoint(used)


def _named_calls(nodes: list[ast.AST]) -> list[ast.Call]:
    calls = (node for node in nodes if isinstance(node, ast.Call))
    return [call for call in calls if isinstance(call.func, ast.Name)]


def _is_spelled_out(call: ast.Call) -> bool:
    return bool(call.args) and not any(
        isinstance(argument, ast.Starred) for argument in call.args
    )


def _globals_argument(call: ast.Call) -> ast.AST | None:
    named = [keyword.value for keyword in call.keywords if keyword.arg == "globals"]
    return next(iter([*named, *call.args[1:2]]), None)


def _uses_only_builtins(tree: ast.AST, names: list[ast.Name], apart: frozenset) -> bool:
    """Each name this module reads by spelling is the builtin of that name."""
    known = _NAMES | _KNOWN_BY_SPELLING
    builtins = builtin_references(tree, known, isolated_code_calls=apart)
    return all(id(name) in builtins for name in names if name.id in known)


class _HarmlessCalls:
    """Ids of the harmless ``eval``/``exec`` calls and ``vars`` reads."""

    def __init__(self, tree: ast.AST) -> None:
        nodes = list(ast.walk(tree))
        self._parents = _parents(nodes)
        names = [node for node in nodes if isinstance(node, ast.Name)]
        imports = _imports(nodes)
        self._imported = _bound_by(imports)
        self._loads_modules = _loads_modules(imports, names)
        calls = _named_calls(nodes)
        self.code = frozenset(id(call) for call in calls if self._runs_apart(call))
        self.reads = frozenset(id(call) for call in calls if self._reads_own_object(call))
        if not _uses_only_builtins(tree, names, self.code):
            self.code = self.reads = frozenset()

    def _reads_own_object(self, call: ast.Call) -> bool:
        """``vars(options)``: the fields of an object that is not a module. A
        module handed to a function is an escape on its own."""
        if call.func.id != "vars" or len(call.args) != 1:
            return False
        (argument,) = call.args
        root = (dotted_name(argument) or "").split(".")[0]
        if not root or root in self._imported:
            return False
        return isinstance(argument, ast.Attribute) or all(
            value is None or (isinstance(value, ast.Call) and not self._loads_modules)
            for value in self._values_of(argument)
        )

    def _runs_apart(self, call: ast.Call) -> bool:
        """The code holds no name, or its names live in a dict of their own."""
        if call.func.id not in _CODE_RUNNERS or not _is_spelled_out(call):
            return False
        if isinstance(call.args[0], ast.Constant):
            return _is_plain_expression(call.args[0].value)
        namespace = _globals_argument(call)
        if isinstance(namespace, ast.Name):
            values = self._values_of(namespace)
            return bool(values) and all(map(self._is_own_dict, values))
        return self._is_own_dict(namespace)

    def _is_own_dict(self, node: ast.AST | None) -> bool:
        if isinstance(node, ast.Call):
            return (
                dotted_name(node.func) == "dict"
                and not node.args
                and not node.keywords
            )
        return isinstance(node, ast.Dict) and all(
            key is not None
            and (isinstance(value, ast.Constant) or self._is_own_dict(value))
            for key, value in zip(node.keys, node.values)
        )

    def _values_of(self, name: ast.Name) -> list[ast.AST | None]:
        """Every value bound to ``name`` in its scope; None for a binding that
        is not a plain assignment."""
        scope = self._parents.get(id(name))
        while not isinstance(scope, (*FUNCTIONS, ast.Lambda, ast.Module)):
            scope = self._parents[id(scope)]
        bindings = [
            node
            for node in ast.walk(scope)
            if getattr(node, "arg" if isinstance(node, ast.arg) else "id", None) == name.id
            and not isinstance(getattr(node, "ctx", None), ast.Load)
        ]
        return [self._assigned_value(binding) for binding in bindings]

    def _assigned_value(self, binding: ast.AST) -> ast.AST | None:
        parent = self._parents[id(binding)]
        return parent.value if isinstance(parent, (ast.Assign, ast.AnnAssign)) else None
