"""Bounded, syntax-aware Ruby symbols, visibility, and source-visible calls.

Public Ruby APIs are retained. Private methods are candidates only where no
source-visible call or unresolved dispatch could reach them. This is not a
Ruby interpreter, Rails route evaluator, or whole-project type resolver.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from skylos.deadcode.ruby_inheritance import (
    ANY_METHOD,
    SELF_CALL_PREFIX,
    SUPER_PREFIX,
    lineage_reference,
)
from skylos.visitors.base import Definition

try:
    from tree_sitter import Language, Parser
    import tree_sitter_ruby
except ImportError:  # Reported by the adapter, never treated as a clean scan.
    Language = Parser = tree_sitter_ruby = None


_SELECTOR_METHODS = frozenset(
    {
        "__send__",
        "instance_method",
        "method",
        "public_method",
        "public_send",
        "send",
    }
)
_DECLARATION_MACROS = frozenset(
    {
        "private",
        "protected",
        "public",
        "private_class_method",
        "public_class_method",
        "module_function",
        "private_constant",
        "attr_reader",
        "attr_writer",
        "attr_accessor",
        "alias_method",
        "define_method",
        "undef_method",
        "remove_method",
    }
)


# Blocks that run as part of the class body around them.
_INLINE_BLOCKS = frozenset(
    """
    begin body_statement case else elsif ensure if if_modifier rescue then unless
    unless_modifier when
    """.split()
)
_DEFINITIONS = frozenset({"class", "module", "method", "singleton_method"})


def class_statements(body):
    """Statements of a class body, conditional ones included."""
    for node in body.named_children:
        if node.type in _INLINE_BLOCKS:
            yield from class_statements(node)
        else:
            yield node


def definitions_in_blocks(node):
    """Definitions a macro such as ``class_methods do`` creates somewhere."""
    for child in node.named_children:
        if child.type in _DEFINITIONS:
            yield child
        else:
            yield from definitions_in_blocks(child)


def parse(source: bytes):
    if tree_sitter_ruby is None or Language is None or Parser is None:
        return None
    return Parser(Language(tree_sitter_ruby.language())).parse(source).root_node


def descendants(node):
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


@dataclass
class Scope:
    body: object
    owner: str = ""
    singleton: bool = False
    method: str = ""
    locals: set[str] = field(default_factory=set)
    bindings: dict[str, str] = field(default_factory=dict)
    assignments: Counter = field(default_factory=Counter)
    written: set[str] = field(default_factory=set)


class RubyCore:
    def __init__(self, file_path: str, source: bytes):
        self.file_path = file_path
        self.source = source
        self.root_node = parse(source)
        self.defs = []
        self.refs = []
        self.raw_imports = []
        self.scopes = []
        self.classes = {}
        self.base_nodes = {}
        self.methods = {}
        self.dynamic_dispatch = []
        self.rails_classes = set()
        self.alias_bindings = defaultdict(list)
        self.class_aliases = {}
        self.alias_budget_exhausted = False
        self._referenced = set()
        self._methods_by_name = defaultdict(list)
        self._method_bodies = {}
        # Methods defined under a condition or in a block, and their class.
        self._conditional = False
        self._conditional_methods = []

    def text(self, node):
        return (
            self.source[node.start_byte : node.end_byte].decode("utf-8") if node else ""
        )

    def method_name(self, owner, name, singleton=False):
        return f"{owner}{'.' if singleton else '#'}{name}" if owner else name

    def _class_name(self, node, owner):
        name = self.text(node).removeprefix("::").replace("::", ".")
        if self.text(node).startswith("::") or "." in name or not owner:
            return name
        return f"{owner}.{name}"

    def _add_method(self, node, owner, singleton, visibility):
        name = self.text(node.child_by_field_name("name"))
        if node.type == "singleton_method":
            receiver = node.named_children[0]
            if self.text(receiver) != "self":
                owner = self.text(receiver).replace("::", ".")
            singleton = True
        canonical = self.method_name(owner, name, singleton)
        definition = Definition(
            canonical,
            "method" if owner else "function",
            self.file_path,
            node.start_point[0] + 1,
        )
        definition.simple_name = definition.binding_name = name
        definition.is_exported = bool(
            owner and (visibility != "private" or name == "initialize")
        )
        self.defs.append(definition)
        if self._conditional:
            self._conditional_methods.append((owner, definition))
        self.methods.setdefault(canonical, []).append(definition)
        body = node.child_by_field_name("body")
        self._method_bodies[canonical] = body
        scope = Scope(body, owner, singleton, canonical)
        parameters = node.child_by_field_name("parameters")
        if parameters:
            scope.locals.update(
                self.text(n) for n in descendants(parameters) if n.type == "identifier"
            )
        self.scopes.append(scope)

    def _add_class(self, node, owner):
        name = self._class_name(node.child_by_field_name("name"), owner)
        definition = Definition(name, "class", self.file_path, node.start_point[0] + 1)
        definition.is_exported = True
        superclass = node.child_by_field_name("superclass")
        if superclass and superclass.named_children:
            self.base_nodes[name] = superclass.named_children[0]
            definition.base_classes = [
                self.text(superclass.named_children[0])
                .removeprefix("::")
                .replace("::", ".")
            ]
            self._reference(lineage_reference(name, definition.base_classes[0]))
        self.defs.append(definition)
        self.classes[name] = definition
        self._collect(node.child_by_field_name("body"), name)

    def _collect(self, body, owner="", singleton=False):
        if body is None:
            return
        self.scopes.append(Scope(body, owner, bool(owner) or singleton))
        pending = list(body.named_children)
        while pending:
            node = pending.pop()
            if node.type in {
                "class",
                "module",
                "method",
                "singleton_method",
                "singleton_class",
            }:
                continue
            if node.type in {"assignment", "operator_assignment"}:
                left = node.child_by_field_name("left")
                if left and left.type in {"constant", "scope_resolution"}:
                    self.alias_bindings[self._class_name(left, owner)].append(
                        (
                            node.child_by_field_name("right"),
                            owner,
                            node.type == "assignment" and node.parent == body,
                        )
                    )
            pending.extend(node.named_children)
        visibility = "public"
        updates = []
        conditional = self._conditional
        for node in class_statements(body):
            self._conditional = conditional or node.parent != body
            if node.type in {"class", "module"}:
                self._add_class(node, owner)
            elif node.type in {"method", "singleton_method"}:
                # ``private`` does not apply to ``def self.name``.
                mode = visibility if node.type == "method" else "public"
                self._add_method(node, owner, singleton, mode)
            elif (
                node.type == "singleton_class"
                and self.text(node.child_by_field_name("value")) == "self"
            ):
                self._collect(node.child_by_field_name("body"), owner, True)
            elif node.type == "identifier" and self.text(node) in {
                "private",
                "protected",
                "public",
            }:
                visibility = self.text(node)
            elif node.type == "call":
                method = self.text(node.child_by_field_name("method"))
                args = node.child_by_field_name("arguments")
                receiver = node.child_by_field_name("receiver")
                if (
                    receiver is None
                    and method
                    in {
                        "private",
                        "protected",
                        "public",
                        "private_class_method",
                        "public_class_method",
                    }
                    and args
                ):
                    for arg in args.named_children:
                        if arg.type in {"method", "singleton_method"}:
                            self._add_method(arg, owner, singleton, method)
                        elif arg.type == "simple_symbol":
                            updates.append((self.text(arg)[1:], method))
                    continue
                self._collect_blocks(node, owner, singleton)
            else:
                self._collect_blocks(node, owner, singleton)
        self._conditional = conditional
        for name, mode in updates:
            canonical = self.method_name(
                owner, name, singleton or mode.endswith("class_method")
            )
            for definition in self.methods.get(canonical, []):
                definition.is_exported = not mode.startswith("private")

    def _collect_blocks(self, node, owner, singleton):
        """Definitions inside a block belong to whatever runs the block."""
        self._conditional = True
        for definition in definitions_in_blocks(node):
            if definition.type in {"class", "module"}:
                self._add_class(definition, owner)
            else:
                self._add_method(definition, owner, singleton, "public")
                self.defs[-1].is_exported = True

    def _constant(self, node, scope, visited=None, at=None):
        if node is None or node.type not in {"constant", "scope_resolution"}:
            return ""
        value = self.text(node).removeprefix("::").replace("::", ".")
        if self.text(node).startswith("::"):
            return self._expand_alias(value, visited, at)
        parts = scope.owner.split(".")
        for size in range(len(parts), -1, -1):
            candidate = ".".join([*parts[:size], value])
            candidate_parts = candidate.split(".")
            if candidate in self.classes or any(
                ".".join(candidate_parts[:end]) in self.class_aliases
                for end in range(1, len(candidate_parts) + 1)
            ):
                return self._expand_alias(candidate, visited, at)
        return self._expand_alias(value, visited, at)

    def _expand_alias(self, value, visited=None, at=None):
        visited = set() if visited is None else visited
        if len(visited) >= 64:
            self.alias_budget_exhausted = True
            return ""
        parts = value.split(".")
        for size in range(len(parts), 0, -1):
            alias = ".".join(parts[:size])
            if alias not in self.class_aliases:
                continue
            if alias in visited:
                return ""
            node, owner = self.class_aliases[alias]
            if at is not None and node.start_byte >= at:
                return value
            target = self._constant(
                node, Scope(node, owner), visited | {alias}, at=node.start_byte
            )
            return ".".join([target, *parts[size:]]) if target else ""
        return value

    def _class_method_overridden(self, owner, method):
        return self._inherited(owner, method, True) is not None

    def _inherited(self, owner, method, singleton):
        """The definition in this file that ``owner`` runs for ``method``."""
        pending, visited = [owner], set()
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            canonical = self.method_name(current, method, singleton)
            if canonical in self.methods:
                return canonical
            if current in self.classes:
                pending.extend(self.classes[current].base_classes)
        return None

    def _has_unseen_base(self, owner):
        """Whether code outside this file supplies methods to ``owner``."""
        pending, visited = [owner], set()
        while pending:
            current = pending.pop()
            if current in visited or current not in self.classes:
                continue
            visited.add(current)
            for base in self.classes[current].base_classes:
                if base in self.classes:
                    pending.append(base)
                elif base and base not in self.alias_bindings:
                    return True
        return False

    def _keep_conditional_overrides(self):
        """Under a condition, a private method can stand in for a library's own.

        ``if defined?(Lib); class Tree < Lib::Tree`` patches the library, whose
        code then calls the method. Nothing here shows which names it calls.
        """
        for owner, definition in self._conditional_methods:
            if self._has_unseen_base(owner):
                definition.is_exported = True

    def _can_run_callbacks(self, receiver, owner, method, singleton):
        """Whether ``method`` may call a method it is given the name of."""
        if method in _DECLARATION_MACROS or method in _SELECTOR_METHODS:
            return False
        canonical = self._inherited(owner, method, singleton)
        if canonical is None:
            return (
                receiver is not None
                or not owner
                or method == "respond_to?"
                or self._has_unseen_base(owner)
            )
        body = self._method_bodies[canonical]
        return body is not None and any(
            node.type in {"call", "super", "yield"} for node in descendants(body)
        )

    def _macro_symbols(self, args, *, nested):
        """Symbols among ``args``; ``nested`` also looks inside ``{...}``."""
        names = []
        pending = list(args)
        while pending:
            node = pending.pop()
            if node is None:
                continue
            if node.type == "simple_symbol":
                names.append(self.text(node)[1:])
            elif node.type == "pair":
                pending.append(node.child_by_field_name("value"))
            elif node.type == "array" or (node.type == "hash" and nested):
                pending.extend(node.named_children)
        return names

    def _receiver(self, node, scope):
        if node is None or node.type == "self":
            return scope.owner, scope.singleton
        if node.type in {"constant", "scope_resolution"}:
            return self._constant(node, scope), True
        if node.type == "identifier":
            return scope.bindings.get(self.text(node), ""), False
        if (
            node.type == "call"
            and self.text(node.child_by_field_name("method")) == "new"
        ):
            return self._constant(node.child_by_field_name("receiver"), scope), False
        return "", False

    def _ref(self, name, scope=None):
        definitions = self.methods.get(name, [])
        if name not in self.classes and not definitions:
            return
        if scope and scope.method == name:
            return  # Recursion alone does not establish an entrypoint.
        if name not in self._referenced:
            self.refs.append((name, self.file_path))
            self._referenced.add(name)
        if scope is None:
            return
        if scope.method:
            for caller in self.methods.get(scope.method, []):
                caller.calls.add(name)
            for definition in definitions:
                definition.called_by.add(scope.method)
            return
        # Code outside any method body runs when the file is loaded, so this
        # caller can never be proven dead by transitive propagation.
        for definition in definitions:
            definition.called_by.add("<module>")

    def _resolve_call(self, owner, method, singleton, scope, visited=None):
        visited = set() if visited is None else visited
        if owner in visited:
            return False
        visited.add(owner)
        canonical = self.method_name(owner, method, singleton)
        if canonical in self.methods:
            self._ref(canonical, scope)
            return True
        definition = self.classes.get(owner)
        if definition:
            for base in definition.base_classes:
                if self._resolve_call(base, method, singleton, scope, visited):
                    return True
        return False

    def _reference(self, name):
        if name not in self._referenced:
            self.refs.append((name, self.file_path))
            self._referenced.add(name)

    def _name_pattern(self, selector):
        """``step_*`` for ``"step_#{name}"``; a lone ``*`` is any method."""
        if selector is None or selector.type not in {"string", "delimited_symbol"}:
            return ANY_METHOD
        parts = selector.named_children
        if not any(part.type == "interpolation" for part in parts):
            return ANY_METHOD
        start, end = (
            self.text(part) if part.type == "string_content" else ""
            for part in (parts[0], parts[-1])
        )
        return f"{start}{ANY_METHOD}{end}"

    def _self_call(self, name, scope):
        """A call on ``self`` can run an override that another file defines."""
        running = scope.method.replace("#", ".").rpartition(".")[2]
        if scope.owner and name != running:
            self._reference(f"{SELF_CALL_PREFIX}{scope.owner}.{name}")

    def _super_call(self, scope):
        running = scope.method.replace("#", ".").rpartition(".")[2]
        if scope.owner and running:
            self._reference(f"{SUPER_PREFIX}{scope.owner}.{running}")

    def _mixin(self, receiver, args, scope):
        """``include Tools`` in a class, or ``Cleaner.prepend(Linux::Cleaner)``."""
        owner = scope.owner
        if receiver is not None and receiver.type != "self":
            if receiver.type not in {"constant", "scope_resolution"}:
                return
            owner = self._constant(receiver, scope)
        for arg in args:
            if owner and arg.type in {"constant", "scope_resolution"}:
                base = self.text(arg).removeprefix("::").replace("::", ".")
                self._reference(lineage_reference(owner, base))

    def _named_method(self, name, scope, *, anywhere):
        """A symbol handed to a call: callbacks and ``send`` work this way.

        The receiver that runs it is unknown, so every method of that name
        counts. ``anywhere`` includes other files: a macro or a helper called
        on ``self`` often names a method the class inherits.
        """
        for canonical in self._methods_by_name.get(name, ()):
            self._ref(canonical, scope)
        if anywhere and scope.method != name:
            self._reference(name)

    def _global_call(self, name, scope):
        # A bare Ruby call may target Object's private top-level methods in
        # another required source file. Keep the actual call spelling, never
        # a string/symbol or a same-named receiver method.
        if name in self.methods:
            self._ref(name, scope)
        else:
            self._reference(name)

    def _uncertain(self, owner, scope, node, reason, method=""):
        self.dynamic_dispatch.append(
            {"line": node.start_point[0] + 1, "reason": reason}
        )
        for name, definitions in self.methods.items():
            matches_owner = (
                not owner
                or name.startswith(owner + "#")
                or name.startswith(owner + ".")
            )
            if matches_owner and (not method or definitions[0].simple_name == method):
                self._ref(name, scope)
                for definition in definitions:
                    if reason not in definition.dynamic_signals:
                        definition.dynamic_signals.append(reason)

    def _prepare_locals(self, scope):
        if scope.body is None:
            return
        assignments = []
        pending = [scope.body]
        while pending:
            node = pending.pop()
            if node is not scope.body and node.type in {
                "method",
                "singleton_method",
                "class",
                "module",
                "singleton_class",
                "block",
                "do_block",
                "lambda",
            }:
                continue
            if node.type in {"assignment", "operator_assignment"}:
                left = node.child_by_field_name("left")
                if left and left.type == "identifier":
                    name = self.text(left)
                    assignments.append((name, node.child_by_field_name("right")))
            pending.extend(node.named_children)
        scope.assignments = Counter(name for name, _ in assignments)

    def _parameter_names(self, parameters):
        if parameters is None:
            return set()
        names = set()
        for node in parameters.named_children:
            if node.type == "identifier":
                names.add(self.text(node))
            elif node.type == "destructured_parameter":
                names.update(self._parameter_names(node))
            else:
                name = node.child_by_field_name("name")
                if name and name.type == "identifier":
                    names.add(self.text(name))
        return names

    def _walk_closure(self, node, scope):
        parameters = node.child_by_field_name("parameters")
        body = node.child_by_field_name("body")
        if node.type == "lambda" and body and body.type in {"block", "do_block"}:
            body = body.child_by_field_name("body")
        child = Scope(
            body,
            scope.owner,
            scope.singleton,
            scope.method,
            locals=set(scope.locals),
            bindings=dict(scope.bindings),
        )
        parameters_ = self._parameter_names(parameters)
        child.locals.update(parameters_)
        for name in parameters_:
            child.bindings.pop(name, None)
        self._prepare_locals(child)
        self._walk(parameters, child)
        self._walk(body, child)
        # Captures can write existing outer locals; parameters and newly
        # introduced block locals cannot replace their outer namesakes.
        outer_writes = (child.written & scope.locals) - parameters_
        for name in outer_writes:
            scope.bindings.pop(name, None)
        scope.written.update(outer_writes)

    def _assignment_names(self, node):
        if node is None:
            return set()
        if node.type == "identifier":
            return {self.text(node)}
        if node.type in {"left_assignment_list", "rest_assignment"}:
            return {
                name
                for child in node.named_children
                for name in self._assignment_names(child)
            }
        return set()

    def _walk(self, node, scope):
        if node is None or (
            node is not scope.body
            and node.type
            in {"class", "module", "method", "singleton_method", "singleton_class"}
        ):
            return
        if node.type in {"block", "do_block", "lambda"}:
            self._walk_closure(node, scope)
            return
        if node.type in {"assignment", "operator_assignment"}:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            owner, singleton = self._receiver(right, scope)
            names = self._assignment_names(left)
            scope.locals.update(names)
            scope.written.update(names)
            for name in names:
                scope.bindings.pop(name, None)
            if (
                left
                and left.type == "identifier"
                and scope.assignments[self.text(left)] == 1
                and node.type == "assignment"
                and owner
                and not singleton
            ):
                scope.bindings[self.text(left)] = owner
            if not names:
                self._walk(left, scope)
            self._walk(right, scope)
            return
        if node.type in {"constant", "scope_resolution"}:
            self._ref(self._constant(node, scope), scope)
            if node.type == "scope_resolution":
                return
        elif node.type == "identifier":
            name = self.text(node)
            if name not in scope.locals and name not in {
                "private",
                "protected",
                "public",
            }:
                self._self_call(name, scope)
                if not self._resolve_call(scope.owner, name, scope.singleton, scope):
                    self._global_call(name, scope)
            return
        elif node.type == "super":
            self._super_call(scope)
        elif node.type == "call":
            method_node = node.child_by_field_name("method")
            method = self.text(method_node)
            receiver = node.child_by_field_name("receiver")
            args_node = node.child_by_field_name("arguments")
            args = args_node.named_children if args_node else []
            owner, singleton = self._receiver(receiver, scope)
            if receiver is None or receiver.type == "self":
                self._self_call(method, scope)
            if method in {"include", "prepend", "extend"}:
                self._mixin(receiver, args, scope)
            if method == "new" and receiver is not None:
                self._ref(owner, scope)
                if not self._resolve_call(owner, "new", True, scope):
                    self._resolve_call(owner, "initialize", False, scope)
            else:
                resolved = self._resolve_call(owner, method, singleton, scope)
                if receiver is None and not resolved:
                    self._global_call(method, scope)
                if receiver is not None and not owner and not resolved:
                    self._uncertain("", scope, node, "unresolved Ruby receiver", method)
            if method in _SELECTOR_METHODS:
                selector = args[0] if args else None
                if selector and selector.type in {"simple_symbol", "string"}:
                    value = (
                        self.text(selector)[1:]
                        if selector.type == "simple_symbol"
                        else self.literal_string(selector)
                    )
                    if value:
                        if not self._resolve_call(owner, value, singleton, scope):
                            self._named_method(value, scope, anywhere=True)
                    else:
                        self._uncertain(
                            owner, scope, node, "dynamic Ruby method selector"
                        )
                else:
                    self._uncertain(owner, scope, node, "dynamic Ruby method selector")
                    value = None
                if not value and (receiver is None or receiver.type == "self"):
                    self._self_call(self._name_pattern(selector), scope)
            if method in {
                "eval",
                "instance_eval",
                "class_eval",
                "module_eval",
                "include",
                "prepend",
                "extend",
                "alias_method",
                "define_method",
            }:
                self._uncertain(
                    owner, scope, node, "Ruby metaprogramming changes dispatch"
                )
            if (
                method
                in {"before_action", "before_filter", "after_action", "around_action"}
                and receiver is None
                and scope.owner in self.rails_classes
                and not scope.method
            ):
                if not self._class_method_overridden(scope.owner, method):
                    for arg in args:
                        if arg.type == "simple_symbol":
                            self._resolve_call(
                                scope.owner, self.text(arg)[1:], False, scope
                            )
                        elif arg.type not in {"pair", "hash"}:
                            self._uncertain(
                                scope.owner,
                                scope,
                                node,
                                "dynamic Rails callback selector",
                            )
                    block = node.child_by_field_name("block")
                    if block:
                        self._walk(
                            block,
                            Scope(
                                block,
                                scope.owner,
                                False,
                                locals=set(scope.locals),
                                bindings=dict(scope.bindings),
                            ),
                        )
            if self._can_run_callbacks(receiver, owner, method, singleton):
                # ``render json: { state: :open }``: inside a method, a hash
                # handed to a method we cannot see is data.
                nested = (
                    not scope.method
                    or self._inherited(owner, method, singleton) is not None
                )
                for name in self._macro_symbols(args, nested=nested):
                    self._named_method(name, scope, anywhere=receiver is None)
            if (
                method == "action"
                and owner in self.rails_classes
                and args
                and args[0].type == "simple_symbol"
            ):
                self._resolve_call(owner, self.text(args[0])[1:], False, scope)
            if (
                receiver is None
                and method in {"require", "require_relative", "load"}
                and args
            ):
                source = self.literal_string(args[0])
                if source:
                    self.raw_imports.append(
                        {"source": source, "names": [], "line": node.start_point[0] + 1}
                    )
            for child in node.named_children:
                if child != method_node and not (
                    child.type in {"block", "do_block"}
                    and method
                    in {
                        "before_action",
                        "before_filter",
                        "after_action",
                        "around_action",
                    }
                    and scope.owner in self.rails_classes
                ):
                    self._walk(child, scope)
            return
        elif node.type in {"alias", "undef"}:
            self._uncertain(
                scope.owner, scope, node, "Ruby alias or undef changes dispatch"
            )
        for child in node.named_children:
            self._walk(child, scope)

    def literal_string(self, node):
        if (
            node is None
            or node.type != "string"
            or any(n.type != "string_content" for n in node.named_children)
        ):
            return None
        # Escapes/interpolation have runtime semantics; don't invent a value.
        raw = self.text(node)
        return raw[1:-1] if len(raw) >= 2 and "\\" not in raw else None

    def scan(self):
        if self.root_node is None or self.root_node.has_error:
            return
        self._collect(self.root_node)
        self.class_aliases = {
            name: (values[0][0], values[0][1])
            for name, values in self.alias_bindings.items()
            if len(values) == 1
            and name not in self.classes
            and values[0][2]
            and values[0][0] is not None
            and values[0][0].type in {"constant", "scope_resolution"}
        }
        for name, node in self.base_nodes.items():
            self.alias_budget_exhausted = False
            base = self._constant(
                node, Scope(node, name.rpartition(".")[0]), at=node.start_byte
            )
            self.classes[name].base_classes = [base]
            if not base:
                self._uncertain(
                    name,
                    Scope(node, name),
                    node,
                    "Ruby class ancestry alias resolution limit"
                    if self.alias_budget_exhausted
                    else "unresolved Ruby class ancestry alias",
                )
        action_controller_shadowed = any(
            n == "ActionController" or n.startswith("ActionController.")
            for n in set(self.classes) | set(self.alias_bindings)
        )
        if not action_controller_shadowed:
            children = defaultdict(set)
            for name, definition in self.classes.items():
                for base in definition.base_classes:
                    children[base].add(name)
            pending = ["ActionController.Base", "ActionController.API"]
            while pending:
                for name in children[pending.pop()]:
                    if name not in self.rails_classes:
                        self.rails_classes.add(name)
                        pending.append(name)
        for name, definitions in self.methods.items():
            self._methods_by_name[definitions[0].simple_name].append(name)
        for scope in self.scopes:
            self._prepare_locals(scope)
            self._walk(scope.body, scope)
        self._keep_conditional_overrides()
        # Reopened definitions cannot be safely removed in isolation.
        for name, definitions in self.methods.items():
            if len(definitions) > 1:
                for definition in definitions:
                    definition.is_exported = True
                    definition.dynamic_signals.append("Ruby method is redefined")
