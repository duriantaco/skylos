"""AST source ownership, with explicit boundaries for deferred execution."""

from __future__ import annotations
import ast
import builtins
import fnmatch
import re
from skylos.deadcode._reachability_bindings import (
    MODULE_BINDING,
    QUALIFIED_BINDING,
    Binding,
    Bindings,
    FunctionNode,
    ModuleInfo,
    ScopeBindings,
    argument_nodes,
    bound_names,
    default_expressions,
    import_bindings,
    namespace_name,
    relative_parent,
)
from skylos.deadcode._reachability_receivers import (
    CLASS_BINDING,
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


class SourceVisitor(ast.NodeVisitor):
    def __init__(
        self,
        index: SourceIndex,
        graph: ReferenceGraph,
        module: ModuleInfo,
        *,
        ignored_load_sites=frozenset(),
    ) -> None:
        self.index = index
        self.graph = graph
        self.module = module
        self.local: Bindings = {}
        self.owner: str | None = None
        self.proven_context = True
        self.outside_consumer = False
        self.ignored_load_sites = ignored_load_sites
        self._has_classes = bool(index.classes)
        self._track_attribute_names = (
            module.source is None or "getattr" in module.source
        )
        self.attribute_names = (
            self._attribute_assignments(module.tree.body, {})
            if self._track_attribute_names
            else {}
        )

    def _protect_binding(
        self, binding: Binding | None, *, retain_class: bool = False
    ) -> None:
        targets = self.index.escaped_symbols(binding)
        self.graph.protect(targets, self.owner)
        if self.outside_consumer:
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

    def _protect_value(self, expression: ast.AST, *, retain_class: bool = True) -> None:
        if not self._has_classes:
            return
        # Result-carrying expressions can hide instances: conditionals,
        # comprehensions, boolean expressions, and callbacks all escape their
        # possible receiver constituents when the whole value escapes.
        pending = [expression]
        ignored = self.ignored_load_sites
        index = self.index
        module = self.module
        local = self.local
        method_classes = index.method_classes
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
            if (
                part_type is ast.Attribute
                and binding is not None
                and binding[0] == "symbol"
                and binding[1] in method_classes
            ):
                base = index.resolve(part.value, module, local)
                if base and base[0] == CLASS_BINDING:
                    self._unknown_method_receiver(binding[1])
            if binding and binding[0] in RECEIVER_BINDINGS:
                self._protect_binding(binding, retain_class=retain_class)
            if part_type is ast.Call:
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
                pending.extend(ast.iter_child_nodes(part))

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
        if not words:
            return
        by_simple_name = self.index.by_simple_name
        has_classes = self._has_classes
        for name in words:
            if has_classes:
                binding = self.index.resolve_name(name, self.module, self.local)
                if binding and binding[0] in RECEIVER_BINDINGS:
                    self._protect_binding(binding)
            if name in by_simple_name:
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

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load):
            if node.attr in _DYNAMIC_ATTRIBUTES:
                self._opaque()
            binding = self.index.resolve(node, self.module, self.local)
            self.graph.record(
                self.index,
                self.module,
                node,
                node.attr,
                binding,
                owner=self.owner,
                proven=self.proven_context,
            )
        # Looking up a resolved module attribute does not itself pass the
        # module object to unknown code. A standalone module value does.
        if self._has_classes or type(node.value) is ast.Name:
            base = self.index.resolve(node.value, self.module, self.local)
            if base and base[0] in RECEIVER_BINDINGS:
                if self.owner is not None and isinstance(node.ctx, ast.Load):
                    self.graph.receiver_spellings[self.owner].add(
                        self._attribute_pattern(ast.Constant(node.attr))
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
                return
            if type(node.value) is ast.Name and base and base[0] == MODULE_BINDING:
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

    def visit_Call(self, node: ast.Call) -> None:
        if self._visit_getattr_lookup(node):
            return
        self._protect_namespace_lookup(node)
        self._mark_unknown_call_receivers(node)
        if self._has_classes and (node.args or node.keywords):
            self.outside_consumer = self._hands_arguments_outside(node.func)
            for argument in node.args:
                self._protect_value(argument)
            for kw in node.keywords:
                self._protect_value(kw.value)
            self.outside_consumer = False
        if self._has_classes:
            constructor = self.index.resolve(node.func, self.module, self.local)
            if constructor and constructor[0] == CLASS_BINDING:
                self._visit_constructor(node, constructor[1])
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
                pattern = self._attribute_pattern(
                    self._attribute_expression(node.args[1])
                )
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
        pattern = self._attribute_pattern(self._attribute_expression(attribute))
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
        if binding and binding[0] in {MODULE_BINDING, *RECEIVER_BINDINGS}:
            return binding
        return None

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

    def _attribute_pattern(self, node: ast.AST) -> str:
        """Constrain only literal portions; every unknown portion is arbitrary."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return (
                node.value.replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")
            )
        if isinstance(node, ast.JoinedStr):
            return "".join(self._attribute_pattern(part) for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._attribute_pattern(node.left) + self._attribute_pattern(
                node.right
            )
        return "*"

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

    def _getattr_targets(self, node: ast.Call, binding: Binding) -> set[str]:
        if binding[0] not in RECEIVER_BINDINGS:
            # Modules can re-export objects under arbitrary names. Retaining
            # known exports avoids keeping the entire project for reflection.
            targets = self.index.escaped_symbols(binding)
            for key in targets:
                if key in self.index.method_classes:
                    self._unknown_method_receiver(key)
            return targets
        # fnmatch compiles wildcard runs using bounded matching rather
        # than repeated arbitrary regex groups that can backtrack badly.
        attribute_name = self._attribute_expression(node.args[1])
        spelling = self._attribute_pattern(attribute_name)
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
        if not binding or binding[0] not in RECEIVER_BINDINGS:
            self._protect_value(value, retain_class=False)
            return False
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

    def visit_FunctionDef(self, node: FunctionNode) -> None:
        self._visit_function_header(node)
        previous = self.owner, self.local, self.proven_context, self.attribute_names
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
        if self._track_attribute_names:
            self.attribute_names = self._attribute_assignments(
                node.body,
                {**self.attribute_names, **{name: None for name in self.local}},
            )
        if scope_writes:
            self._opaque()
        for statement in node.body:
            self.visit(statement)
        self.owner, self.local, self.proven_context, self.attribute_names = previous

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
        previous = self.local
        self.local = {
            **previous,
            **{name: None for name in bound_names(node.body).counts},
        }
        for statement in node.body:
            self.visit(statement)
        self.local = previous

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
