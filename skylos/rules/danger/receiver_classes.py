"""Which class stands behind ``service.fetch(url)``.

The answer is the class name as the module spells it, and only when every
binding of the receiver agrees: ``service = Service()``, a parameter declared
as ``service: Service``, or ``self.service`` filled the same way."""

from __future__ import annotations

import ast

from skylos.analysis.ast_cache import run_memo
from skylos.rules.danger.module_names import dotted_name

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_WRAPPERS = frozenset({"Annotated", "Optional"})


def _annotated_class(node):
    """``S`` in ``S``, ``"S"``, ``S | None``, ``Optional[S]`` and
    ``Annotated[S, Depends()]``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except (SyntaxError, ValueError):
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        sides = [side for side in (node.left, node.right) if not _is_none(side)]
        return _annotated_class(sides[0]) if len(sides) == 1 else None
    if isinstance(node, ast.Subscript):
        wrapper = (dotted_name(node.value) or "").rsplit(".", 1)[-1]
        if wrapper not in _WRAPPERS:
            return None
        inner = node.slice
        if isinstance(inner, ast.Tuple):
            inner = inner.elts[0] if inner.elts else None
        return _annotated_class(inner)
    return dotted_name(node) if isinstance(node, (ast.Name, ast.Attribute)) else None


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _parameters(function):
    args = function.args
    return [*args.posonlyargs, *args.args, *args.kwonlyargs]


class _Scope:
    """The values each name of one function or module may hold. ``None``
    stands for a binding that is not a plain assignment."""

    def __init__(self, node):
        self.values = {}
        self.shared = set()
        self.annotations = {}
        if isinstance(node, _FUNCTIONS):
            extra = (node.args.vararg, node.args.kwarg)
            for parameter in (*_parameters(node), *filter(None, extra)):
                self.annotations[parameter.arg] = parameter.annotation
        plain = set()
        pending = list(node.body)
        while pending:
            child = pending.pop()
            if isinstance(child, (*_FUNCTIONS, ast.ClassDef)):
                self._add(child.name, None)
            elif not isinstance(child, ast.Lambda):
                self._record(child, plain)
                pending.extend(ast.iter_child_nodes(child))

    def _add(self, name, value):
        self.values.setdefault(name, []).append(value)

    def _record(self, node, plain):
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            self.shared.update(node.names)
        elif isinstance(node, ast.alias):
            self._add(node.asname or node.name.split(".", 1)[0], None)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    plain.add(id(target))
                    self._add(target.id, node.value)
        elif (
            isinstance(node, ast.Name)
            and not isinstance(node.ctx, ast.Load)
            and id(node) not in plain
        ):
            self._add(node.id, None)

    def binds(self, name):
        return name not in self.shared and (
            name in self.values or name in self.annotations
        )


class ReceiverClasses:
    """Receiver classes of one module."""

    def __init__(self, module):
        self.module = module
        self._scopes = {}
        self._outer = {}
        self._owners = {}
        self._attributes = {}
        self._place(module.body, None, None)
        self._shared = {}
        for function in self._outer:
            scope = self._scope(function)
            for name in scope.shared:
                self._shared.setdefault(name, []).extend(scope.values.get(name, ()))

    def _place(self, body, function, owner):
        pending = list(body)
        while pending:
            node = pending.pop()
            if isinstance(node, _FUNCTIONS):
                self._outer[node] = function
                self._owners[node] = owner
                self._place(node.body, node, None)
            elif isinstance(node, ast.ClassDef):
                self._place(node.body, function, node)
            else:
                pending.extend(ast.iter_child_nodes(node))

    def _scope(self, node):
        if node not in self._scopes:
            self._scopes[node] = _Scope(node)
        return self._scopes[node]

    def name_for(self, function, receiver, depth=0):
        """The dotted class name behind ``receiver`` in ``function`` (``None``
        for the module's own statements), or None."""
        if depth > 3:
            return None
        if isinstance(receiver, ast.Call):
            return dotted_name(receiver.func)
        if isinstance(receiver, ast.Name):
            return self._class_of_name(function, receiver.id, depth)
        if isinstance(receiver, ast.Attribute) and isinstance(receiver.value, ast.Name):
            owner = self._owners.get(function)
            if owner is not None and receiver.value.id == self._self_name(function):
                return self._class_of_attribute(owner, receiver.attr, depth)
        return None

    def method_for(self, function, reference):
        """The method ``service.fetch`` names, when the class is this
        module's own."""
        owner = self.owner_of(function, reference.value)
        if owner is None:
            name = self.name_for(function, reference.value)
            if name is None or self._is_shadowed(function, name):
                return None
            owner = self._own_class(name)
        return self._inherited(owner, reference.attr, set())

    def owner_of(self, function, receiver):
        """The class around ``function`` when ``receiver`` is its ``self``."""
        owner = self._owners.get(function)
        if (
            owner is not None
            and isinstance(receiver, ast.Name)
            and receiver.id == self._self_name(function)
        ):
            return owner
        return None

    def _is_shadowed(self, function, name):
        root = name.split(".", 1)[0]
        while function is not None:
            if self._scope(function).binds(root):
                return True
            function = self._outer.get(function)
        return False

    def _own_class(self, name):
        """The one top-level class ``name``; nothing else binds that name."""
        if self._scope(self.module).values.get(name) != [None] or name in self._shared:
            return None
        return next(
            (
                node
                for node in self.module.body
                if isinstance(node, ast.ClassDef) and node.name == name
            ),
            None,
        )

    def _inherited(self, owner, method, seen):
        if owner is None or owner in seen:
            return None
        seen.add(owner)
        found = [
            node
            for node in owner.body
            if isinstance(node, _FUNCTIONS) and node.name == method
        ]
        if found:
            return found[0] if len(found) == 1 else None
        for base in owner.bases:
            name = dotted_name(base)
            found = name and self._inherited(self._own_class(name), method, seen)
            if found:
                return found
        return None

    @staticmethod
    def _self_name(function):
        parameters = _parameters(function)
        return parameters[0].arg if parameters else None

    def _class_of_name(self, function, name, depth):
        while function is not None:
            scope = self._scope(function)
            if scope.binds(name):
                return self._agreed_class(
                    function, scope.values.get(name, ()), depth, name
                )
            function = self._outer.get(function)
        values = [
            *self._scope(self.module).values.get(name, ()),
            *self._shared.get(name, ()),
        ]
        return self._agreed_class(None, values, depth)

    def _agreed_class(self, function, values, depth, parameter=None):
        classes = set()
        if function is not None and parameter in self._scope(function).annotations:
            annotation = self._scope(function).annotations[parameter]
            classes.add(_annotated_class(annotation))
        for value in values:
            if value is None:
                return None
            if not _is_none(value):
                classes.add(self.name_for(function, value, depth + 1))
        return classes.pop() if len(classes) == 1 else None

    def _class_of_attribute(self, owner, attribute, depth):
        key = owner, attribute
        if key not in self._attributes:
            self._attributes[key] = None
            self._attributes[key] = self._stored_class(owner, attribute, depth)
        return self._attributes[key]

    def _stored_class(self, owner, attribute, depth):
        classes = set()
        for function, holder in self._owners.items():
            if holder is not owner:
                continue
            own_name = self._self_name(function)
            for node in ast.walk(function):
                for target, value in _attribute_stores(node):
                    if (
                        target.attr == attribute
                        and isinstance(target.value, ast.Name)
                        and target.value.id == own_name
                        and not (value is not None and _is_none(value))
                    ):
                        classes.add(
                            value and self.name_for(function, value, depth + 1)
                        )
        return classes.pop() if len(classes) == 1 else None


def _attribute_stores(node):
    """Each ``x.name`` that ``node`` assigns and the value it gets, None when
    the value is not written out."""
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Attribute):
                yield target, node.value
            elif isinstance(target, (ast.Tuple, ast.List)):
                for part in ast.walk(target):
                    if isinstance(part, ast.Attribute):
                        yield part, None
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(
        node.target, ast.Attribute
    ):
        if isinstance(node, ast.AugAssign):
            yield node.target, None
        elif node.value is not None:
            yield node.target, node.value


def receiver_classes(module) -> ReceiverClasses:
    return run_memo(("receiver classes", module), lambda: ReceiverClasses(module))
