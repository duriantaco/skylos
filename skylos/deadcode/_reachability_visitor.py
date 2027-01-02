"""AST source ownership, with explicit boundaries for deferred execution."""

from __future__ import annotations
import ast
import builtins
import fnmatch
import operator
import re
from skylos.constants import is_test_path
from skylos.deadcode._reachability_doors import (
    global_membership_key,
    only_literal_global_checks,
)
from skylos.deadcode._reachability_bindings import (
    MODULE_BINDING,
    QUALIFIED_BINDING,
    Binding,
    Bindings,
    FunctionNode,
    ModuleInfo,
    ScopeBindings,
    _push_non_leaf_children,
    argument_nodes,
    bound_names,
    default_expressions,
    glob_literal,
    import_bindings,
    namespace_name,
    relative_parent,
)
from skylos.deadcode._reachability_namespaces import selected_names
from skylos.deadcode._reachability_receivers import (
    CLASS_BINDING,
    INSTANCE_BINDING,
    RECEIVER_BINDINGS,
    function_receivers,
)
from skylos.deadcode._reachability_graph import (
    ReferenceGraph,
    SourceIndex,
    SourceReference,
)

_EXPORT_LIST = "__all__"
_WORD_RE = re.compile(r"\w+")
_STORING_METHODS = {
    "add",
    "append",
    "appendleft",
    "extend",
    "insert",
    "put",
    "put_nowait",
    "setdefault",
    "update",
}


def _single_module_function(tree: ast.Module, name: str):
    found = [
        statement
        for statement in tree.body
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        and statement.name == name
    ]
    if len(found) != 1 or bound_names(tree.body).counts[name] != 1:
        return None
    return found[0]


def _arguments(args: ast.arguments) -> list[ast.arg]:
    found = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg is not None:
        found.append(args.vararg)
    if args.kwarg is not None:
        found.append(args.kwarg)
    return found


def _own_nodes(function: ast.AST):
    pending = list(ast.iter_child_nodes(function))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            pending.extend(ast.iter_child_nodes(node))


def attribute_pattern(node: ast.AST | None) -> str:
    """Constrain only literal portions. Every unknown portion is arbitrary."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return glob_literal(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(attribute_pattern(part) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return attribute_pattern(node.left) + attribute_pattern(node.right)
    return "*"


def _is_star_exported(name: str, exported: set[str] | None) -> bool:
    if exported is None:
        return not name.startswith("_")
    return name in exported


def _literal_export_list(tree: ast.Module) -> set[str] | None:
    """Names in a module-level literal ``__all__``, or None without one."""
    for statement in tree.body:
        if not (
            isinstance(statement, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == _EXPORT_LIST
                for target in statement.targets
            )
            and isinstance(statement.value, (ast.List, ast.Tuple))
        ):
            continue
        names = set()
        for element in statement.value.elts:
            if not (isinstance(element, ast.Constant) and isinstance(element.value, str)):
                return None
            names.add(element.value)
        return names
    return None

_DYNAMIC_NAMES = {
    "eval",
    "exec",
    "globals",
    "locals",
    "__import__",
    "__builtins__",
    "getattr",
    "setattr",
    "delattr",
    "vars",
}
_DYNAMIC_ATTRIBUTES = {
    "import_module",
    "__getattribute__",
    "__dict__",
    "__globals__",
    "__builtins__",
}
_LITERAL_RECEIVER_NODES = (
    ast.Constant,
    ast.JoinedStr,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)
_DYNAMIC_CLASS_STRING_LOOKUPS = frozenset(
    {"eval", "exec", "globals", "locals", "vars", "getattr"}
)
_DOCSTRING_READERS = frozenset({"__doc__", "getdoc", "cleandoc"})
_PATCH_OBJECT_TARGETS = frozenset(
    {"unittest.mock.patch.object", "mock.patch.object"}
)
_MONKEYPATCH_CLASS_TARGETS = frozenset(
    {"pytest.MonkeyPatch", "_pytest.monkeypatch.MonkeyPatch"}
)
_MONKEYPATCH_CONTEXT_TARGETS = frozenset(
    {"pytest.MonkeyPatch.context", "_pytest.monkeypatch.MonkeyPatch.context"}
)
_PURE_CONSTANT_TYPES = (bool, int, float, str, bytes, type(None))
_STATIC_COMPARE_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}


def _static_compare(node: ast.Compare) -> bool | None:
    if not (
        isinstance(node.left, ast.Constant)
        and isinstance(node.left.value, _PURE_CONSTANT_TYPES)
    ):
        return None
    left = node.left.value
    for op, comparator in zip(node.ops, node.comparators):
        fn = _STATIC_COMPARE_OPS.get(type(op))
        if fn is None or not (
            isinstance(comparator, ast.Constant)
            and isinstance(comparator.value, _PURE_CONSTANT_TYPES)
        ):
            return None
        try:
            if not fn(left, comparator.value):
                return False
        except TypeError:
            return None
        left = comparator.value
    return True


def _static_bool_op(node: ast.BoolOp) -> bool | None:
    is_and = isinstance(node.op, ast.And)
    for value in node.values:
        decision = _static_bool(value)
        if decision is None:
            return None
        if is_and != decision:
            return decision
    return is_and


def _static_empty_container(node: ast.AST) -> bool | None:
    if isinstance(node, (ast.List, ast.Tuple)) and not node.elts:
        return False
    if isinstance(node, ast.Dict) and not node.keys:
        return False
    return None


def _static_bool(node: ast.AST) -> bool | None:
    if isinstance(node, (ast.Name, ast.Attribute)):
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, _PURE_CONSTANT_TYPES):
        return bool(node.value)
    empty = _static_empty_container(node)
    if empty is not None:
        return empty
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _static_bool(node.operand)
        return None if inner is None else (not inner)
    if isinstance(node, ast.BoolOp):
        return _static_bool_op(node)
    if isinstance(node, ast.Compare):
        return _static_compare(node)
    return None


def _block_terminates(statements: list[ast.stmt]) -> bool:
    return any(_statement_terminates(statement) for statement in statements)


def _statement_terminates(statement: ast.stmt) -> bool:
    if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if isinstance(statement, ast.If):
        decision = _static_bool(statement.test)
        if decision is True:
            return _block_terminates(statement.body)
        if decision is False:
            return _block_terminates(statement.orelse)
        return bool(statement.orelse) and (
            _block_terminates(statement.body) and _block_terminates(statement.orelse)
        )
    return False


def _is_standalone_docstring(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and ">>>" not in node.value.value
    )


def _module_flag_token(node: ast.AST) -> tuple[str | None, bool]:
    if isinstance(node, ast.Name):
        return node.id, isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.Attribute):
        return node.attr, True
    if isinstance(node, ast.alias):
        return node.name, True
    return None, False


def _scan_module_flags(tree: ast.Module) -> tuple[bool, bool]:
    reads_docstrings = False
    has_dynamic_lookup = False
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Constant):
            continue
        token, checks_dynamic = _module_flag_token(node)
        if token is not None:
            reads_docstrings = reads_docstrings or token in _DOCSTRING_READERS
            has_dynamic_lookup = has_dynamic_lookup or (
                checks_dynamic and token in _DYNAMIC_CLASS_STRING_LOOKUPS
            )
            if reads_docstrings and has_dynamic_lookup:
                return True, True
        if not isinstance(node, (ast.Name, ast.alias)):
            _push_non_leaf_children(node, stack)
    return reads_docstrings, has_dynamic_lookup


def _decorator_leaf(decorator: ast.expr) -> str | None:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _is_test_or_fixture_function(module: ModuleInfo, node: FunctionNode) -> bool:
    return (
        is_test_path(module.path)
        or module.path.name == "conftest.py"
        or node.name.startswith("test_")
        or any(_decorator_leaf(dec) == "fixture" for dec in node.decorator_list)
    )


def _literal_str_value(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_has_unpacking(node: ast.Call) -> bool:
    return any(isinstance(arg, ast.Starred) for arg in node.args) or any(
        kw.arg is None for kw in node.keywords
    )


def _bind_positional_or_kw(
    node: ast.Call, names: tuple[str, ...]
) -> tuple[dict[str, ast.expr], list[ast.expr]] | None:
    if _call_has_unpacking(node) or len(node.args) > len(names):
        return None
    bound: dict[str, ast.expr] = {}
    for name, value in zip(names, node.args):
        bound[name] = value
    extras: list[ast.expr] = []
    for kw in node.keywords:
        if kw.arg in bound:
            return None
        if kw.arg in names:
            bound[kw.arg] = kw.value
        else:
            extras.append(kw.value)
    return bound, extras


class SourceVisitor(ast.NodeVisitor):
    _attribute_pattern = staticmethod(attribute_pattern)

    def __init__(
        self,
        index: SourceIndex,
        graph: ReferenceGraph,
        module: ModuleInfo,
        *,
        ignored_load_sites=frozenset(),
        display_sites=frozenset(),
    ) -> None:
        self.index = index
        self.graph = graph
        self.module = module
        self._literal_globals: bool | None = None
        self.local: Bindings = {}
        self.owner: str | None = None
        self.proven_context = True
        self.outside_consumer = False
        self.ignored_load_sites = ignored_load_sites
        self.display_sites = display_sites
        self._has_classes = bool(index.classes)
        self.attribute_names = self._attribute_assignments(module.tree.body, {})
        self._external_containers: set[ast.AST] = set()
        self._reads_docstrings, self._has_dynamic_lookup = _scan_module_flags(
            module.tree
        )
        self._enclosing_class_key: str | None = None
        self._monkeypatch_names: set[str] = self._collect_monkeypatch_names(
            module.tree.body, set()
        )

    def _protect_binding(
        self,
        binding: Binding | None,
        *,
        retain_class: bool = False,
        display_only: bool = False,
    ) -> None:
        targets = self.index.escaped_symbols(binding)
        self.graph.protect(targets, self.owner)
        if self.outside_consumer and not display_only:
            self.graph.spelled_targets.update(targets)
        if binding and (
            binding[0] == "instance" or (binding[0] == CLASS_BINDING and retain_class)
        ):
            destination = (
                self.graph.receiver_roots
                if self.owner is None
                else self.graph.receiver_edges[self.owner]
            )
            destination.update(targets)

    def _record_external_container(self, value: ast.AST) -> None:
        """External code may dispatch on a stored instance without spelling a name."""
        if isinstance(value, ast.Call):
            value = value.func
        while isinstance(value, (ast.Attribute, ast.Subscript)):
            value = value.value
        if not isinstance(value, ast.Name):
            return
        data = self._attribute_expression(value)
        if not isinstance(data, (ast.List, ast.Dict, ast.Tuple, ast.Set)):
            return
        if data in self._external_containers:
            return
        self._external_containers.add(data)
        for item in ast.walk(data):
            if isinstance(item, ast.Name):
                binding = self.index.resolve(item, self.module, self.local)
                if binding and binding[0] in RECEIVER_BINDINGS:
                    self.graph.external_container_members.update(
                        self.index.escaped_symbols(binding)
                    )

    def _protect_value(
        self, expression: ast.AST, *, retain_class: bool = True, stored: bool = False
    ) -> None:
        # Result-carrying expressions can hide instances: conditionals,
        # comprehensions, boolean expressions, and callbacks all escape their
        # possible receiver constituents when the whole value escapes.
        pending = [expression]
        ignored = self.ignored_load_sites
        index = self.index
        module = self.module
        local = self.local
        while pending:
            part = pending.pop()
            part_type = type(part)
            if part_type is ast.Constant:
                continue
            if part_type is ast.Name and ignored and (
                part.lineno, part.col_offset
            ) in ignored:
                continue
            binding = index.resolve(part, module, local)
            if self.outside_consumer:
                self._record_external_container(part)
            unbound_method = self._unbound_method(part)
            if unbound_method is not None:
                # A consumer of an unbound method supplies its own receiver.
                # Its first parameter is no longer known to be this class.
                self._unknown_method_receiver(unbound_method)
            if binding and binding[0] in RECEIVER_BINDINGS:
                if stored:
                    self.graph.external_container_members.update(
                        self.index.escaped_symbols(binding)
                    )
                # Restrict only the actual display argument. Constructor
                # arguments and other uses keep their normal escape evidence.
                display_only = (
                    bool(self.display_sites)
                    and part is expression
                    and (
                        self.module.path,
                        getattr(part, "lineno", None),
                        getattr(part, "col_offset", None),
                    )
                    in self.display_sites
                )
                self._protect_binding(
                    binding, retain_class=retain_class, display_only=display_only
                )
            if isinstance(part, ast.Call):
                # Calling a method does not by itself pass its receiver as the
                # returned value. Its body records any actual receiver return.
                # A bounded builtin lookup does not hand its receiver to
                # arbitrary code. Protect only the possible attribute values
                # when the call is visited, including a supplied default.
                start = (
                    1
                    if isinstance(part.func, ast.Name)
                    and part.func.id == "getattr"
                    and self._getattr_receiver(part) is not None
                    else 0
                )
                pending.extend(part.args[start:])
                if part.keywords:
                    pending.extend(kw.value for kw in part.keywords)
            elif part_type is not ast.Attribute and part_type is not ast.Name:
                _push_non_leaf_children(part, pending)

    def _binding_is_ambiguous(self, name: str) -> bool:
        return self.index.resolve_name(name, self.module, self.local) is None

    def visit_Constant(self, node: ast.Constant) -> None:
        value = node.value
        if not isinstance(value, str) or (
            self.ignored_load_sites
            and (node.lineno, node.col_offset) in self.ignored_load_sites
        ):
            return
        if len(value) > 65_536:
            self._opaque()
            self.graph.unread_text = True
            self.graph.references[self.module.path, node.lineno].append(
                SourceReference("*", None, self.owner)
            )
            return
        words = (value,) if value.isidentifier() else set(_WORD_RE.findall(value))
        for name in words:
            if self._has_dynamic_lookup:
                binding = self.index.resolve_name(name, self.module, self.local)
                if binding and binding[0] in RECEIVER_BINDINGS:
                    self._protect_binding(binding)
            if name in self.index.by_simple_name:
                self.graph.record(
                    self.index, self.module, node, name, None, owner=self.owner
                )

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            registration_only = (node.lineno, node.col_offset) in self.ignored_load_sites
            if node.id in _DYNAMIC_NAMES:
                self._opaque()
            binding = self.index.resolve(node, self.module, self.local)
            self.graph.record(
                self.index,
                self.module,
                node,
                node.id,
                binding,
                owner=self.owner,
                registration_only=registration_only,
                proven=self.proven_context,
            )
            if (
                not registration_only
                and binding
                and binding[0] in {MODULE_BINDING, *RECEIVER_BINDINGS}
            ):
                self._protect_binding(binding)

    def _mismatched_private_method(self, class_key: str, name: str) -> str | None:
        """A missing lookup cannot call a declaration bound under a different key."""
        if not name.startswith("__") or name.endswith("__"):
            return None
        info = self.index.classes.get(class_key)
        if info is None:
            return None
        declared = namespace_name(info.node.name, name)
        if declared == name or declared == namespace_name(
            getattr(self.local, "class_name", ""), name
        ):
            return None
        key = info.methods.get(declared)
        if key is None:
            return None
        candidate = self.index.candidates.get(key)
        if candidate is not None and candidate.simple_name == name:
            return key
        return None

    def _visit_attribute_load(
        self, node: ast.Attribute, base: Binding | None
    ) -> None:
        if node.attr in _DYNAMIC_ATTRIBUTES:
            self._opaque()
        binding = self.index.resolve(node, self.module, self.local)
        missing_plain_instance_attr = (
            binding is None and base is not None and base[0] == INSTANCE_BINDING
        )
        excluded_target = None
        if missing_plain_instance_attr and base is not None and self.proven_context:
            excluded_target = self._mismatched_private_method(base[1], node.attr)
        self.graph.record(
            self.index,
            self.module,
            node,
            node.attr,
            binding,
            owner=self.owner,
            protect_unresolved=not missing_plain_instance_attr,
            proven=self.proven_context,
            excluded_target=excluded_target,
        )
        if missing_plain_instance_attr and base is not None:
            subclass_targets = self.index.subclass_methods(base[1], node.attr)
            if subclass_targets:
                self.graph.protect(subclass_targets, self.owner)

    def _visit_receiver_attribute(
        self, node: ast.Attribute, base: Binding
    ) -> None:
        if self.owner is not None and isinstance(node.ctx, ast.Load):
            self.graph.receiver_spellings[self.owner].add(
                attribute_pattern(ast.Constant(node.attr))
            )
        member_name = namespace_name(
            getattr(self.local, "class_name", ""), node.attr
        )
        if not isinstance(node.ctx, ast.Load) and (
            base[0] == CLASS_BINDING
            or member_name in self.index.classes[base[1]].methods
            or node.attr in {"__class__", "__dict__"}
        ):
            self._protect_binding(base, retain_class=True)
        self._visit_receiver_value(node.value)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, _LITERAL_RECEIVER_NODES):
            if isinstance(node.ctx, ast.Load) and node.attr in _DYNAMIC_ATTRIBUTES:
                self._opaque()
            self.visit(node.value)
            return
        base = self.index.resolve(node.value, self.module, self.local)
        if isinstance(node.ctx, ast.Load):
            self._visit_attribute_load(node, base)
        if base and base[0] in RECEIVER_BINDINGS:
            self._visit_receiver_attribute(node, base)
            return
        if isinstance(node.value, ast.Name) and base and base[0] == MODULE_BINDING:
            return
        self.generic_visit(node)

    def _visit_receiver_value(self, node: ast.AST) -> None:
        """A resolved receiver lookup/alias doesn't itself expose the object."""
        if isinstance(node, ast.Name):
            return
        self.visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            binding = import_bindings(node, self.module).get(
                alias.asname or alias.name.split(".")[0]
            )
            self.graph.record(
                self.index,
                self.module,
                alias,
                alias.name,
                binding,
                owner=self.owner,
                import_only=True,
            )
            if self._binding_is_ambiguous(alias.asname or alias.name.split(".")[0]):
                self._protect_binding(binding)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if any(alias.name == "*" for alias in node.names):
            self._protect_star_exports(node)
        bindings = import_bindings(node, self.module)
        for alias in node.names:
            self._visit_import_alias(node, alias, bindings)

    def _protect_star_exports(self, node: ast.ImportFrom) -> None:
        source = node.module
        if node.level:
            source = relative_parent(node, self.module)
        if source is None:
            self._opaque()
            return
        if self.module.path.name != "__init__.py":
            return
        targets = set()
        for module in self.index.module_names.get(source, ()):
            exported = _literal_export_list(module.tree)
            for key in module.functions.values():
                definition = self.index.candidates.get(key)
                if definition is None:
                    continue
                if _is_star_exported(definition.simple_name, exported):
                    targets.add(key)
        self.graph.protect(targets, self.owner)
        self.graph.spelled_targets.update(targets)
        destination = (
            self.graph.receiver_roots
            if self.owner is None
            else self.graph.receiver_edges[self.owner]
        )
        destination.update(targets)

    def _visit_import_alias(
        self, node: ast.ImportFrom, alias: ast.alias, bindings: Bindings
    ) -> None:
        if node.module in {"builtins", "importlib"} and alias.name in (
            _DYNAMIC_NAMES | _DYNAMIC_ATTRIBUTES
        ):
            self._opaque()
        binding = bindings.get(alias.asname or alias.name)
        if binding and binding[0] == "qualified":
            binding = self.index.qualified(binding[1])
        self.graph.record(
            self.index,
            self.module,
            alias,
            alias.name,
            binding,
            owner=self.owner,
            import_only=binding is not None,
        )
        if self._binding_is_ambiguous(alias.asname or alias.name):
            self._protect_binding(binding)

    def _opaque(self) -> None:
        if self.owner is None:
            self.graph.opaque_root = True
        else:
            self.graph.opaque_owners.add(self.owner)

    def visit_Compare(self, node: ast.Compare) -> None:
        """A literal membership test observes one global key, never the values."""
        key = global_membership_key(node)
        if key is not None and self._literal_globals is None:
            self._literal_globals = only_literal_global_checks(self.module.tree)
        if (
            key is not None
            and self._literal_globals
            and not self._scope_binding("globals")[0]
        ):
            namespace = node.comparators[0]
            self.visit(node.left)
            self.visit(namespace.func)
            # Imported aliases can have a different spelling from the definition.
            binding = self.index.resolve(ast.Name(id=key), self.module, {})
            if binding and binding[0] in {"symbol", CLASS_BINDING}:
                self._protect_binding(binding)
            return
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self._visit_getattr_lookup(node):
            return
        if self._visit_literal_attr_call(node):
            return
        self._protect_namespace_lookup(node)
        self._expose_selected_members(node)
        self._mark_unknown_call_receivers(node)
        self.outside_consumer = self._hands_arguments_outside(node.func)
        # A later mutation is absent from the container's literal initializer.
        stored = (
            isinstance(node.func, ast.Attribute) and node.func.attr in _STORING_METHODS
        )
        for argument in [*node.args, *(kw.value for kw in node.keywords)]:
            self._protect_value(argument, stored=stored)
        self.outside_consumer = False
        callee = self.index.resolve(node.func, self.module, self.local)
        if (
            callee
            and callee[0] == "symbol"
            and isinstance(node.func, ast.Name)
            and node.func.id not in self.local
            and self.module.bindings.get(node.func.id) == callee
        ):
            self.index.module_calls.add(node)
        if callee and callee[0] == CLASS_BINDING:
            self._visit_constructor(node, callee[1])
            return
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == _EXPORT_LIST
            and not all(
                isinstance(argument, ast.Constant) and isinstance(argument.value, str)
                for argument in node.args
            )
        ):
            for identity in self.module.names:
                self._protect_binding((MODULE_BINDING, identity))
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self._expose_selected_members(node)
        self.generic_visit(node)

    def _expose_selected_members(self, node: ast.AST) -> None:
        patterns = selected_names(self, node)
        if not patterns:
            return
        targets = {
            key
            for key in self._own_members()
            if any(
                fnmatch.fnmatchcase(self.index.candidates[key].simple_name, pattern)
                for pattern in patterns
            )
        }
        self.graph.protect(targets, self.owner)
        destination = (
            self.graph.receiver_roots
            if self.owner is None
            else self.graph.receiver_edges[self.owner]
        )
        destination.update(targets)

    def _own_members(self) -> set[str]:
        members = set(self.module.functions.values())
        for binding in self.module.bindings.values():
            if binding and binding[0] == QUALIFIED_BINDING:
                binding = self.index.qualified(binding[1])
            if binding and binding[0] == "symbol":
                members.add(binding[1])
        return members.intersection(self.index.candidates)

    def _hands_arguments_outside(self, func: ast.AST) -> bool:
        """The callee is not project code, a builtin or a container store.

        Code outside the project can call members of an object it receives
        by names the project never spells.
        """
        if self.index.resolve(func, self.module, self.local):
            return False
        root = func
        while isinstance(root, ast.Attribute):
            root = root.value
        imported = isinstance(root, ast.Name) and self._imported_from_outside(root.id)
        if isinstance(func, ast.Name):
            return imported or self._holds_unknown_value(func.id)
        if imported:
            return True
        if isinstance(func, ast.Attribute):
            return (
                func.attr not in _STORING_METHODS
                and func.attr not in self.index.by_simple_name
                and not (func.attr.startswith("__") and func.attr.endswith("__"))
            )
        return True

    def _in_project(self, dotted: str) -> bool:
        parts = dotted.split(".")
        return any(
            self.index.module_names.get(".".join(parts[:end]))
            for end in range(len(parts), 0, -1)
        )

    def _scope_binding(self, name: str) -> tuple[bool, Binding | None]:
        if name in self.local:
            return True, self.local.get(name)
        if name in self.module.bindings:
            return True, self.module.bindings.get(name)
        return False, None

    def _holds_unknown_value(self, name: str) -> bool:
        bound, binding = self._scope_binding(name)
        if not bound:
            return not hasattr(builtins, name)
        return binding is None

    def _imported_from_outside(self, name: str) -> bool:
        _bound, binding = self._scope_binding(name)
        if binding is None:
            return False
        if binding[0] in (QUALIFIED_BINDING, MODULE_BINDING):
            return not self._in_project(binding[1])
        return False

    def _protect_namespace_lookup(self, node: ast.Call) -> None:
        if not (
            isinstance(node.func, ast.Name)
            and node.func.id in {"globals", "locals", "vars"}
            and not node.args
            and not node.keywords
            and node.func.id not in self.local
            and node.func.id not in self.module.bindings
        ):
            return
        if node.func.id != "globals" and self.owner is not None:
            nested = {
                key
                for key, parent in self.index.nested_parents.items()
                if parent == self.owner
            }
            self.graph.protect(nested, self.owner)
            return
        targets = set(self.module.functions.values())
        for binding in self.module.bindings.values():
            if binding and binding[0] == "qualified":
                binding = self.index.qualified(binding[1])
            if binding and binding[0] == "symbol":
                targets.add(binding[1])
            elif binding and binding[0] == CLASS_BINDING:
                targets.update(self.index.escaped_symbols(binding))
        self.graph.protect(targets, self.owner)

    def _mark_unknown_call_receivers(self, node: ast.Call) -> None:
        if (
            self._builtin_getattr(node)
            and node.args
            and not self._importlib_module_lookup(node.args[0])
        ):
            if self.owner is None:
                self.graph.opaque_receiver_root = True
            else:
                self.graph.opaque_receiver_owners.add(self.owner)
            if len(node.args) >= 2:
                self._protect_spelled_targets(node.args[1])
                # A runtime name can select any member of a receiver whose
                # possible values we can identify (including conditionals).
                # Keep that uncertainty on those receivers, not every class
                # in the project merely because one lookup is opaque.
                pattern = attribute_pattern(self._attribute_expression(node.args[1]))
                if not pattern.strip("*"):
                    previous = self.outside_consumer
                    self.outside_consumer = True
                    self._protect_value(node.args[0])
                    self.outside_consumer = previous

        unbound_method = self._unbound_method(node.func)
        if unbound_method is not None:
            receiver = (
                self.index.resolve(node.args[0], self.module, self.local)
                if node.args
                else None
            )
            class_key = self.index.method_classes[unbound_method]
            if (
                not receiver
                or receiver[0] not in RECEIVER_BINDINGS
                or receiver[1] != class_key
            ):
                self._unknown_method_receiver(unbound_method)

    def _protect_spelled_targets(self, attribute: ast.AST) -> None:
        pattern = attribute_pattern(self._attribute_expression(attribute))
        if not pattern.strip("*"):
            return
        matcher = re.compile(fnmatch.translate(pattern))
        targets = {
            key
            for key, definition in self.index.candidates.items()
            if matcher.fullmatch(definition.simple_name)
        }
        self.graph.protect(targets, self.owner)
        self.graph.spelled_targets.update(targets)
        destination = (
            self.graph.receiver_roots
            if self.owner is None
            else self.graph.receiver_edges[self.owner]
        )
        destination.update(targets)

    def _unknown_method_receiver(self, method: str) -> None:
        self.graph.opaque_owners.add(method)
        self.graph.opaque_receiver_owners.add(method)
        self.graph.unbound_receiver_owners.add(method)

    def _unbound_method(self, node: ast.AST) -> str | None:
        if not isinstance(node, ast.Attribute):
            return None
        base = self.index.resolve(node.value, self.module, self.local)
        binding = self.index.resolve(node, self.module, self.local)
        if (
            base
            and base[0] == CLASS_BINDING
            and binding
            and binding[0] == "symbol"
            and binding[1] in self.index.method_classes
        ):
            return binding[1]
        return None

    def _external_dotted_name(self, node: ast.AST) -> str | None:
        attrs: list[str] = []
        current = node
        while isinstance(current, ast.Attribute):
            attrs.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None
        bound, binding = self._scope_binding(current.id)
        if not bound or binding is None:
            return None
        if binding[0] not in (MODULE_BINDING, QUALIFIED_BINDING):
            return None
        if self._in_project(binding[1]):
            return None
        attrs.reverse()
        return ".".join([binding[1], *attrs])

    def _is_monkeypatch_constructor(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and not node.args
            and not node.keywords
            and self._external_dotted_name(node.func) in _MONKEYPATCH_CLASS_TARGETS
        )

    def _is_monkeypatch_context(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and not node.args
            and not node.keywords
            and self._external_dotted_name(node.func) in _MONKEYPATCH_CONTEXT_TARGETS
        )

    def _assignment_monkeypatch_targets(
        self, statement: ast.stmt
    ) -> list[ast.expr]:
        if isinstance(statement, ast.Assign):
            targets, value = statement.targets, statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets, value = [statement.target], statement.value
        else:
            return []
        return targets if self._is_monkeypatch_constructor(value) else []

    def _collect_monkeypatch_names(
        self,
        statements: list[ast.stmt],
        inherited: set[str],
        *,
        param_names: set[str] | None = None,
        allow_fixture_param: bool = False,
    ) -> set[str]:
        counts = bound_names(statements).counts
        params = param_names or set()
        names = inherited - set(counts) - params
        if allow_fixture_param and "monkeypatch" in params and not counts["monkeypatch"]:
            names.add("monkeypatch")
        for statement in statements:
            names.update(
                target.id
                for target in self._assignment_monkeypatch_targets(statement)
                if isinstance(target, ast.Name)
                and counts[target.id] == 1
                and target.id not in params
            )
        return names

    def _is_verified_monkeypatch(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self._monkeypatch_names
        return self._is_monkeypatch_constructor(node)

    def _is_unshadowed_attr_builtin(self, node: ast.Call) -> bool:
        return (
            isinstance(node.func, ast.Name)
            and node.func.id in {"setattr", "delattr", "hasattr"}
            and node.func.id not in self.local
            and node.func.id not in self.module.bindings
        )

    def _extract_builtin_literal_attr_call(
        self, node: ast.Call
    ) -> tuple[ast.expr, str, list[ast.expr], bool] | None:
        if (
            not self._is_unshadowed_attr_builtin(node)
            or node.keywords
            or _call_has_unpacking(node)
        ):
            return None
        func_name = node.func.id
        expected_argc = 3 if func_name == "setattr" else 2
        if len(node.args) != expected_argc:
            return None
        name_arg = node.args[1]
        if not (isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str)):
            return None
        extras = [node.args[2]] if func_name == "setattr" else []
        return node.args[0], name_arg.value, extras, func_name != "hasattr"

    def _is_monkeypatch_attr_call(self, node: ast.Call) -> bool:
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"setattr", "delattr"}
            and self._is_verified_monkeypatch(node.func.value)
        )

    def _extract_monkeypatch_literal_attr_call(
        self, node: ast.Call
    ) -> tuple[ast.expr, str, list[ast.expr], bool] | None:
        if not self._is_monkeypatch_attr_call(node):
            return None
        is_set = node.func.attr == "setattr"
        params = ("target", "name", "value", "raising") if is_set else ("target", "name", "raising")
        parsed = _bind_positional_or_kw(node, params)
        if parsed is None:
            return None
        bound, extras = parsed
        target, attr_name = bound.get("target"), _literal_str_value(bound.get("name"))
        if target is None or attr_name is None or (is_set and "value" not in bound):
            return None
        extras.extend(bound[k] for k in ("value", "raising") if k in bound)
        return target, attr_name, extras, True

    def _extract_patch_object_literal_attr_call(
        self, node: ast.Call
    ) -> tuple[ast.expr, str, list[ast.expr], bool] | None:
        if (
            self._external_dotted_name(node.func) not in _PATCH_OBJECT_TARGETS
            or _call_has_unpacking(node)
        ):
            return None
        kw_map = {kw.arg: kw.value for kw in node.keywords}
        target = node.args[0] if node.args else kw_map.get("target")
        attr_name = _literal_str_value(
            node.args[1] if len(node.args) >= 2 else kw_map.get("attribute")
        )
        if target is None or attr_name is None:
            return None
        extras = [
            *node.args[2:],
            *(kw.value for kw in node.keywords if kw.arg not in {"target", "attribute"}),
        ]
        return target, attr_name, extras, True

    def _credit_symbol_member(
        self, node: ast.Call, attr_name: str, member: Binding
    ) -> None:
        self.graph.record(
            self.index,
            self.module,
            node,
            attr_name,
            member,
            owner=self.owner,
            proven=self.proven_context,
        )
        self.graph.protect([member[1]], self.owner)
        self.graph.spelled_targets.add(member[1])

    def _credit_module_literal_attr(
        self, node: ast.Call, module_name: str, attr_name: str
    ) -> None:
        member = self.index.qualified(f"{module_name}.{attr_name}")
        if member is not None:
            if member[0] == "symbol":
                self._credit_symbol_member(node, attr_name, member)
            else:
                self._protect_binding(member, retain_class=True)
            return
        ambiguous = {
            key
            for mod in self.index.module_names.get(module_name, ())
            if attr_name in mod.bindings and mod.bindings[attr_name] is None
            for key in mod.functions.values()
            if (defn := self.index.candidates.get(key)) is not None
            and defn.simple_name == attr_name
        }
        if ambiguous:
            self.graph.protect(ambiguous, self.owner)
            self.graph.spelled_targets.update(ambiguous)

    def _credit_receiver_literal_attr(
        self, node: ast.Call, target_binding: Binding, attr_name: str
    ) -> None:
        class_key = target_binding[1]
        mangled = namespace_name(getattr(self.local, "class_name", ""), attr_name)
        member = self.index.receiver_member(
            target_binding, mangled
        ) or self.index.receiver_member(target_binding, attr_name)
        if member is not None and member[0] == "symbol":
            self._credit_symbol_member(node, attr_name, member)
        if self.owner is not None:
            self.graph.receiver_spellings[self.owner].add(
                attribute_pattern(ast.Constant(attr_name))
            )
        subclass_targets = self.index.subclass_methods(class_key, attr_name)
        if subclass_targets:
            self.graph.protect(subclass_targets, self.owner)
            self.graph.spelled_targets.update(subclass_targets)

    def _resolve_literal_attr_receiver(self, target_expr: ast.expr) -> Binding | None:
        binding = self.index.resolve(target_expr, self.module, self.local)
        if binding is None:
            binding = self._current_module_receiver(target_expr)
        if binding is None or binding[0] not in {MODULE_BINDING, *RECEIVER_BINDINGS}:
            return None
        return binding

    def _visit_literal_attr_extras(
        self, func: ast.AST, other_exprs: list[ast.expr]
    ) -> None:
        previous_outside = self.outside_consumer
        self.outside_consumer = self._hands_arguments_outside(func)
        for expr in other_exprs:
            self._protect_value(expr)
        self.outside_consumer = previous_outside
        for expr in other_exprs:
            self.visit(expr)

    def _visit_literal_attr_call(self, node: ast.Call) -> bool:
        extracted = (
            self._extract_builtin_literal_attr_call(node)
            or self._extract_monkeypatch_literal_attr_call(node)
            or self._extract_patch_object_literal_attr_call(node)
        )
        if extracted is None:
            return False
        target_expr, attr_name, other_exprs, is_mutating = extracted
        if is_mutating and attr_name in {"__class__", "__dict__"}:
            return False
        target_binding = self._resolve_literal_attr_receiver(target_expr)
        if target_binding is None:
            return False
        if target_binding[0] == MODULE_BINDING:
            self._credit_module_literal_attr(node, target_binding[1], attr_name)
        else:
            self._credit_receiver_literal_attr(node, target_binding, attr_name)
        if self._current_module_receiver(target_expr) is None:
            self._visit_receiver_value(target_expr)
        self._visit_literal_attr_extras(node.func, other_exprs)
        return True

    def _builtin_getattr(self, node: ast.Call) -> bool:
        return (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and "getattr" not in self.local
            and "getattr" not in self.module.bindings
        )

    def _importlib_module_lookup(self, node: ast.AST) -> bool:
        # Literal plugin registries are handled by the existing liveness pass.
        # Preserve that finite-module policy while treating other unknown
        # receiver expressions as possible arbitrary object dispatch.
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
            return self.index.resolve(node.func.value, self.module, self.local) == (
                MODULE_BINDING,
                "importlib",
            )
        if isinstance(node.func, ast.Name):
            bindings = (
                self.local if node.func.id in self.local else self.module.bindings
            )
            return bindings.get(node.func.id) == (
                "qualified",
                "importlib.import_module",
            )
        return False

    def _getattr_receiver(self, node: ast.Call) -> Binding | None:
        if not (
            self._builtin_getattr(node)
            and 2 <= len(node.args) <= 3
            and not node.keywords
        ):
            return None
        binding = self.index.resolve(node.args[0], self.module, self.local)
        if binding is None:
            binding = self._current_module_receiver(node.args[0])
        if binding is None:
            binding = self._module_returned_by_call(node.args[0])
        if binding is None:
            binding = self._optional_import(node.args[0])
        if binding and binding[0] in {MODULE_BINDING, *RECEIVER_BINDINGS}:
            return binding
        return None

    def _optional_import(self, node: ast.AST) -> Binding | None:
        if not isinstance(node, ast.Name) or node.id in self.local:
            return None
        binding = self.module.optional_imports.get(node.id)
        if binding and binding[0] == QUALIFIED_BINDING:
            binding = self.index.qualified(binding[1])
        return binding

    def _module_returned_by_call(self, node: ast.AST) -> Binding | None:
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and not node.args
            and not node.keywords
            and node.func.id not in self.local
        ):
            return None
        helper = _single_module_function(self.module.tree, node.func.id)
        if helper is None:
            return None
        local_names = set(bound_names(helper.body).counts)
        local_names.update(argument.arg for argument in _arguments(helper.args))
        if local_names & {"sys", "__name__"}:
            return None
        returned = set()
        for statement in _own_nodes(helper):
            if isinstance(statement, ast.Return):
                if statement.value is None:
                    return None
                returned.add(self._current_module_receiver(statement.value, {}))
        if len(returned) == 1 and None not in returned:
            return returned.pop()
        return None

    def _current_module_receiver(self, node: ast.AST, local=None) -> Binding | None:
        if local is None:
            local = self.local
        if not (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "modules"
            and self.index.resolve(node.value.value, self.module, local)
            == (MODULE_BINDING, "sys")
        ):
            return None
        if (
            isinstance(node.slice, ast.Name)
            and node.slice.id == "__name__"
            and "__name__" not in local
            and "__name__" not in self.module.bindings
        ):
            return (MODULE_BINDING, min(self.module.names))
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            if len(self.index.module_names.get(node.slice.value, ())) == 1:
                return (MODULE_BINDING, node.slice.value)
        return None

    @staticmethod
    def _attribute_assignments(statements, inherited):
        counts = bound_names(statements).counts
        values = {**inherited, **{name: None for name in counts}}
        for statement in statements:
            if isinstance(statement, ast.Assign):
                targets, value = statement.targets, statement.value
            elif isinstance(statement, ast.AnnAssign):
                targets, value = [statement.target], statement.value
            else:
                continue
            for target in targets:
                if isinstance(target, ast.Name) and counts[target.id] == 1:
                    values[target.id] = value
        return values

    def _attribute_expression(self, node: ast.AST) -> ast.AST:
        seen = set()
        while isinstance(node, ast.Name) and node.id not in seen and len(seen) < 16:
            seen.add(node.id)
            value = self.attribute_names.get(node.id)
            if value is None:
                break
            node = value
        return node

    def _visit_attribute_name(self, node: ast.AST) -> None:
        # Literal attribute spelling is not a reference to a same-named
        # function elsewhere. Expressions that compute the spelling still run.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                self._visit_attribute_name(part)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            self._visit_attribute_name(node.left)
            self._visit_attribute_name(node.right)
            return
        self.visit(node)

    def _visit_getattr_lookup(self, node: ast.Call) -> bool:
        binding = self._getattr_receiver(node)
        if binding is None:
            return False
        targets = self._getattr_targets(node, binding)
        names = self._fixed_names(node, binding)
        if names is not None:
            self.graph.fixed_lookups.add(binding[1])
            # An object read from the module can still pick its own methods.
            targets = set(self.index.method_classes).intersection(targets)
            for name in names:
                targets |= self._module_attribute_targets(node, binding[1], name)
        self.graph.protect(targets, self.owner)
        self.graph.spelled_targets.update(targets)
        destination = (
            self.graph.receiver_roots
            if self.owner is None
            else self.graph.receiver_edges[self.owner]
        )
        destination.update(targets)
        # A sys.modules lookup is also a bounded module value. Visit only
        # expressions used to compute its key, not its resolved module name.
        if self._current_module_receiver(node.args[0]) is None:
            self._visit_receiver_value(node.args[0])
        self._visit_attribute_name(node.args[1])
        for argument in node.args[2:]:
            self._protect_value(argument)
            self.visit(argument)
        return True

    def _fixed_names(self, node: ast.Call, binding: Binding) -> frozenset[str] | None:
        if binding[0] != MODULE_BINDING:
            return None
        attribute = _literal_str_value(node.args[1])
        if (
            attribute is not None
            and self.index.resolve(node.args[0], self.module, self.local) is None
            and self._optional_import(node.args[0]) is not None
        ):
            return frozenset({attribute})
        if not self.index.run_time_doors().closed(binding[1]):
            return None
        if attribute is not None:
            return frozenset({attribute})
        return self.index.caller_names().passed_to(node, node.args[1])

    def _module_attribute_targets(
        self, node: ast.Call, module_name: str, attribute: str
    ) -> set[str]:
        """``getattr(module, "name")`` reads what ``module.name`` reads."""
        member = self.index.qualified(f"{module_name}.{attribute}")
        if member is None:
            return set(self.index.by_simple_name.get(attribute, ()))
        if member[0] == "symbol":
            self._credit_symbol_member(node, attribute, member)
            return {member[1]}
        return self._escaped_targets(member)

    def _escaped_targets(self, binding: Binding) -> set[str]:
        targets = self.index.escaped_symbols(binding)
        for key in targets:
            if key in self.index.method_classes:
                self._unknown_method_receiver(key)
        return targets

    def _getattr_targets(self, node: ast.Call, binding: Binding) -> set[str]:
        if binding[0] not in RECEIVER_BINDINGS:
            # Modules can re-export objects under arbitrary names. Retaining
            # known exports avoids keeping the entire project for reflection.
            return self._escaped_targets(binding)
        # fnmatch compiles wildcard runs using bounded matching rather
        # than repeated arbitrary regex groups that can backtrack badly.
        attribute_name = self._attribute_expression(node.args[1])
        spelling = attribute_pattern(attribute_name)
        if self.owner is not None:
            self.graph.receiver_spellings[self.owner].add(spelling)
        pattern = re.compile(fnmatch.translate(spelling))
        targets = {
            key
            for name, key in self.index.classes[binding[1]].methods.items()
            if pattern.fullmatch(name)
        }
        if binding[0] == CLASS_BINDING:
            for key in targets:
                self._unknown_method_receiver(key)
        self._account_getattr_hints(pattern, attribute_name, node.args[1])
        return targets

    def _account_getattr_hints(
        self, pattern: re.Pattern[str], attribute_name: ast.AST, original: ast.AST
    ) -> None:
        # The earlier compatibility visitor registers module-wide name
        # hints for reflection. Account for those hints here so they do
        # not become independent roots outside this proven receiver.
        hints = 1
        if attribute_name is not original and isinstance(attribute_name, ast.JoinedStr):
            # The assignment finalizer and implicit reference pass each add
            # this same pattern hint.
            hints += 1
        for key in self.module.functions.values():
            definition = self.index.candidates.get(key)
            if not definition or not pattern.fullmatch(definition.simple_name):
                continue
            if "dynamic_pattern" in definition.heuristic_refs or isinstance(
                attribute_name, ast.Constant
            ):
                self.graph.observed[key] += hints

    def _visit_constructor(self, node: ast.Call, class_key: str) -> None:
        info = self.index.classes[class_key]
        initializer = info.methods.get("__init__")
        if initializer is not None:
            self.graph.record(
                self.index,
                self.module,
                node,
                "__init__",
                ("symbol", initializer),
                owner=self.owner,
                proven=self.proven_context,
            )
        self._visit_receiver_value(node.func)
        for argument in [*node.args, *(kw.value for kw in node.keywords)]:
            self.visit(argument)

    def visit_Return(self, node: ast.Return | ast.Yield | ast.YieldFrom) -> None:
        if node.value is not None:
            if self._has_classes:
                self.outside_consumer = self._owner_is_module_api()
                self._protect_value(node.value)
                self.outside_consumer = False
            self.visit(node.value)

    def _owner_is_module_api(self) -> bool:
        """Code outside the project can call the function that returns this value."""
        if self.owner is None:
            return False
        definition = self.index.candidates.get(self.owner)
        if definition is None:
            return False
        name = definition.simple_name
        if name.startswith("_"):
            return False
        exported = _literal_export_list(self.module.tree)
        if exported is not None:
            return name in exported
        return self.module.path.name == "__init__.py"

    visit_Yield = visit_Return
    visit_YieldFrom = visit_Return

    def visit_List(self, node: ast.List | ast.Tuple | ast.Set) -> None:
        if self._has_classes:
            for item in node.elts:
                self._protect_value(item, retain_class=False)
        self.generic_visit(node)

    visit_Tuple = visit_List
    visit_Set = visit_List

    def visit_Dict(self, node: ast.Dict) -> None:
        if self._has_classes:
            for item in node.keys:
                if item is not None:
                    self._protect_value(item, retain_class=False)
            for item in node.values:
                if item is not None:
                    self._protect_value(item, retain_class=False)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._expose_selected_members(node)
        if any(
            isinstance(target, ast.Name) and target.id == _EXPORT_LIST
            for target in node.targets
        ):
            self._check_exports(node.value)
        if self._has_classes and self._receiver_assignment(node.targets, node.value):
            return
        self.generic_visit(node)

    def _receiver_assignment(
        self, targets: list[ast.expr], value: ast.expr | None
    ) -> bool:
        if value is None:
            return False
        binding = self.index.resolve(value, self.module, self.local)
        stored = any(isinstance(target, ast.Subscript) for target in targets)
        if not binding or binding[0] not in RECEIVER_BINDINGS:
            self._protect_value(value, retain_class=False, stored=stored)
            return False
        if stored:
            self.graph.external_container_members.update(
                self.index.escaped_symbols(binding)
            )
        # Only stable, direct aliases avoid an escape. Container/attribute
        # storage and unresolved/reassigned targets retain every possible member.
        if not all(
            isinstance(target, ast.Name)
            and self.index.resolve(target, self.module, self.local) == binding
            for target in targets
        ):
            self._protect_binding(binding)
        self._visit_receiver_value(value)
        for target in targets:
            self.visit(target)
        return True

    def visit_AnnAssign(self, node: ast.AnnAssign | ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and node.target.id == _EXPORT_LIST:
            self._check_exports(node.value)
        if self._has_classes and isinstance(node, ast.AnnAssign) and self._receiver_assignment(
            [node.target], node.value
        ):
            if node.annotation is not None:
                self.visit(node.annotation)
            return
        self.generic_visit(node)

    visit_AugAssign = visit_AnnAssign

    def _check_exports(self, expression: ast.AST | None) -> None:
        if not (
            isinstance(expression, (ast.List, ast.Tuple, ast.Set))
            and all(
                isinstance(item, ast.Constant) and isinstance(item.value, str)
                for item in expression.elts
            )
        ):
            for identity in self.module.names:
                self._protect_binding((MODULE_BINDING, identity))

    def _record_dead_node(self, node: ast.AST) -> None:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name = node.id
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            name = node.attr
        else:
            return
        binding = self.index.resolve(node, self.module, self.local)
        if binding and binding[0] == "symbol":
            self.graph.record(
                self.index,
                self.module,
                node,
                name,
                binding,
                owner=self.owner,
                dead_code=True,
            )

    def _record_dead_statements(self, statements: list[ast.stmt]) -> None:
        for statement in statements:
            if _is_standalone_docstring(statement) and not self._reads_docstrings:
                continue
            for node in ast.walk(statement):
                self._record_dead_node(node)

    def _visit_statements(self, statements: list[ast.stmt]) -> None:
        for idx, statement in enumerate(statements):
            if _is_standalone_docstring(statement) and not self._reads_docstrings:
                continue
            self.visit(statement)
            if _statement_terminates(statement):
                self._record_dead_statements(statements[idx + 1 :])
                return

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_statements(node.body)

    def visit_Expr(self, node: ast.Expr) -> None:
        if _is_standalone_docstring(node) and not self._reads_docstrings:
            return
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        decision = _static_bool(node.test)
        if decision is True:
            self._visit_statements(node.body)
            self._record_dead_statements(node.orelse)
            return
        if decision is False:
            self._record_dead_statements(node.body)
            self._visit_statements(node.orelse)
            return
        self.visit(node.test)
        self._visit_statements(node.body)
        self._visit_statements(node.orelse)

    def visit_While(self, node: ast.While) -> None:
        decision = _static_bool(node.test)
        if decision is False:
            self._record_dead_statements(node.body)
            self._visit_statements(node.orelse)
            return
        if decision is None:
            self.visit(node.test)
        self._visit_statements(node.body)
        if decision is not True:
            self._visit_statements(node.orelse)
        else:
            self._record_dead_statements(node.orelse)

    def visit_For(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.target)
        self.visit(node.iter)
        self._visit_statements(node.body)
        self._visit_statements(node.orelse)

    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With | ast.AsyncWith) -> None:
        added_mp: set[str] = set()
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self.visit(item.optional_vars)
                if (
                    isinstance(item.optional_vars, ast.Name)
                    and self._is_monkeypatch_context(item.context_expr)
                    and bound_names(node.body).counts.get(item.optional_vars.id, 0) == 0
                ):
                    added_mp.add(item.optional_vars.id)
        if added_mp:
            previous_mp = self._monkeypatch_names
            self._monkeypatch_names = previous_mp | added_mp
            self._visit_statements(node.body)
            self._monkeypatch_names = previous_mp
            return
        self._visit_statements(node.body)

    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_statements(node.body)
        for handler in node.handlers:
            if handler.type is not None:
                self.visit(handler.type)
            self._visit_statements(handler.body)
        self._visit_statements(node.orelse)
        self._visit_statements(node.finalbody)

    visit_TryStar = visit_Try

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        for case in node.cases:
            self.visit(case.pattern)
            if case.guard is not None:
                self.visit(case.guard)
            self._visit_statements(case.body)

    def visit_FunctionDef(self, node: FunctionNode) -> None:
        self._visit_function_header(node)
        previous = (
            self.owner,
            self.local,
            self.proven_context,
            self.attribute_names,
            self._monkeypatch_names,
        )
        self.owner = self.module.functions.get(node.lineno)
        self.proven_context = self.owner is not None
        if self.owner in self.index.nested_parents and node.decorator_list:
            parent = self.index.nested_parents[self.owner]
            self.graph.protect([self.owner], parent)
        # Captures are resolved before local receiver aliases; actual methods
        # discard the class execution namespace inside function_receivers.
        self.local, scope_writes = function_receivers(
            self.index, self.module, node, self.local
        )
        self.attribute_names = self._attribute_assignments(
            node.body, {**self.attribute_names, **{name: None for name in self.local}}
        )
        params = {arg.arg for arg in argument_nodes(node.args)}
        inherited_mp = (
            set()
            if self.owner in self.index.method_classes
            else self._monkeypatch_names
        )
        self._monkeypatch_names = self._collect_monkeypatch_names(
            node.body,
            inherited_mp,
            param_names=params,
            allow_fixture_param=_is_test_or_fixture_function(self.module, node),
        )
        if scope_writes:
            self._opaque()
        self._visit_statements(node.body)
        (
            self.owner,
            self.local,
            self.proven_context,
            self.attribute_names,
            self._monkeypatch_names,
        ) = previous

    def _visit_function_header(self, node: FunctionNode) -> None:
        expressions = [*node.decorator_list, *default_expressions(node.args)]
        expressions.extend(
            arg.annotation
            for arg in argument_nodes(node.args)
            if arg.annotation is not None
        )
        if node.returns is not None:
            expressions.append(node.returns)
        for expression in expressions:
            self.visit(expression)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expression in [
            *node.decorator_list,
            *node.bases,
            *(item.value for item in node.keywords),
        ]:
            self.visit(expression)
        previous_local = self.local
        previous_mp = self._monkeypatch_names
        previous_class = self._enclosing_class_key
        self.local = {
            **previous_local,
            **{name: None for name in bound_names(node.body).counts},
        }
        self._monkeypatch_names = set()
        self._enclosing_class_key = self.index.class_locations.get(
            (self.module.path, node.lineno)
        )
        self._visit_statements(node.body)
        self.local = previous_local
        self._monkeypatch_names = previous_mp
        self._enclosing_class_key = previous_class

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for expression in default_expressions(node.args):
            self.visit(expression)
        previous = self.owner, self.local, self.proven_context
        self.owner = None
        self.proven_context = False
        self.local = ScopeBindings(
            self.local, class_name=getattr(self.local, "class_name", "")
        )
        self.local.update(dict.fromkeys(arg.arg for arg in argument_nodes(node.args)))
        self.visit(node.body)
        self.owner, self.local, self.proven_context = previous
