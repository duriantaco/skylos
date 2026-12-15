"""When a parameter is known to hold no text an outsider chose.

A type (``number``, a literal union, a same-file enum) is a promise by the
callers, and ``req.body`` breaks it without a compile error. It counts only for
a standalone function whose same-file callers all pass a proven value.
``helper_sinks`` follows callers in other files of the same package, so an
exported function also needs to be in a project that is one package. A type
never counts for a method, which an injected instance can reach unseen, or for
a function a framework calls: a route handler, a decorated parameter, a server
action.

Without such a type, the values themselves decide, for a function that is not
exported or a private method: every call is in the file and passes a proven
value.
"""

from __future__ import annotations

import os
import re
from functools import cached_property

from .declared_types import DeclaredTypes, is_array_type
from .express_taint import (
    _call_args,
    _handler_spec,
    _param_nodes,
    _param_pattern,
    _text,
    _unwrap,
)
from .function_scopes import Binding, FunctionScopes, static_key
from .private_calls import private_method_calls

_MAX_PARENTS = 32
_CONVERTING_PIPES = re.compile(r"\bParse(?:Int|Float|Bool|UUID|Enum)Pipe\b")
_USE_SERVER = re.compile(rb"""['"]use server['"]""")
# Frameworks call the functions of these files with values taken from a URL.
_FRAMEWORK_ENTRY = re.compile(
    r"(?:^|/)(?:pages|routes)/|(?:^|/)(?:page|layout|route|loader|action|\+[\w.-]+)\.[cm]?[jt]sx?$"
)


def _is_decorated(parameter) -> bool:
    return any(child.type == "decorator" for child in parameter.named_children)


class TypedParameters:
    """``is_proven(node, call)`` answers for the argument of a same-file call."""

    def __init__(self, scopes: FunctionScopes, types: DeclaredTypes, is_proven) -> None:
        self.ctx = scopes.ctx
        self.source = scopes.ctx.source
        self.scopes = scopes
        self.types = types
        self.is_proven = is_proven

    def is_fixed(self, binding: Binding, name: str) -> bool:
        """The parameter ``name`` holds a number or a listed literal."""
        parameter = binding.parameter
        if _is_decorated(parameter):
            return bool(_CONVERTING_PIPES.search(_text(self.source, parameter)))
        pattern = _param_pattern(parameter)
        if pattern is None:
            return False
        if pattern.type == "identifier":
            annotation = parameter.child_by_field_name("type")
            return self.types.is_fixed(annotation) and self._holds(binding, None)
        return self._unpacks(pattern, name) and self.is_fixed_member(binding, name)

    def is_always_passed_fixed(self, binding: Binding) -> bool:
        """Every caller is in view and passes a proven value."""
        parameter = binding.parameter
        pattern = _param_pattern(parameter)
        if pattern is None or pattern.type != "identifier":
            return False
        if self._is_called_by_framework(binding):
            return False
        calls = self._all_calls(binding.function)
        default = parameter.child_by_field_name("value")
        index = self._index(binding)
        return (
            bool(calls)
            and (default is None or self.is_proven(default, default))
            and all(self._passes_type(call, index, None) for call in calls)
        )

    def _all_calls(self, function) -> list:
        """What uses a private method or a function that is not exported."""
        if function.type == "method_definition":
            return private_method_calls(self.source, self.ctx.root, function)
        name = self._only_name(function)
        uses = [] if name is None else list(self.scopes.uses(name))
        declarations = [use for use in uses if self._is_declaration(use)]
        if any(map(self._is_exported, declarations)):
            return []
        return [use.parent for use in uses if use not in declarations]

    def _index(self, binding: Binding) -> int:
        parameters = [other.id for other in _param_nodes(binding.function)]
        return parameters.index(binding.parameter.id)

    def is_fixed_member(self, binding: Binding, member: str) -> bool:
        """``options.limit`` where ``options: { limit: number }``."""
        annotation = binding.parameter.child_by_field_name("type")
        return self.types.is_fixed(self.types.member(annotation, member)) and (
            self._holds(binding, member)
        )

    def is_list(self, binding: Binding) -> bool:
        annotation = binding.parameter.child_by_field_name("type")
        return is_array_type(annotation) and self._holds(binding, None)

    def is_fixed_list(self, binding: Binding) -> bool:
        pattern = _param_pattern(binding.parameter)
        annotation = binding.parameter.child_by_field_name("type")
        return (
            pattern is not None
            and pattern.type == "identifier"
            and self.types.is_fixed_list(annotation)
            and self._holds(binding, None)
        )

    def _unpacks(self, pattern, name: str) -> bool:
        return pattern.type == "object_pattern" and any(
            child.type == "shorthand_property_identifier_pattern"
            and _text(self.source, child) == name
            for child in pattern.named_children
        )

    def _holds(self, binding: Binding, member: str | None) -> bool:
        """Nothing in view can break the declared type of the parameter, or of
        its ``member``."""
        name = self._only_name(binding.function)
        if name is None or self._is_called_by_framework(binding):
            return False
        uses = list(self.scopes.uses(name))
        declarations = [use for use in uses if self._is_declaration(use)]
        if any(map(self._is_exported, declarations)) and not self._is_one_package:
            return False
        index = self._index(binding)
        return all(
            self._passes_type(use.parent, index, member)
            for use in uses
            if use not in declarations
        )

    def _is_called_by_framework(self, binding: Binding) -> bool:
        return bool(
            _USE_SERVER.search(self.source)
            or _FRAMEWORK_ENTRY.search(self.ctx.file_path)
            or _is_decorated(binding.parameter)
            or _handler_spec(self.ctx, binding.function)
        )

    def _only_name(self, function) -> str | None:
        """The only name a function has: ``function f`` or ``const f = () =>``."""
        node = function
        if node.type != "function_declaration":
            node = node.parent
            while node.type == "parenthesized_expression":
                node = node.parent
            if node.type != "variable_declarator":
                return None
        name = _text(self.source, node.child_by_field_name("name"))
        declared = self.ctx.functions.get(name)
        return name if declared is not None and declared.id == function.id else None

    def _is_declaration(self, use) -> bool:
        return use.parent.type == "export_specifier" or (
            use.parent.child_by_field_name("name") == use
        )

    def _is_exported(self, use) -> bool:
        node = use.parent
        while node is not None:
            if node.type in {"export_statement", "export_specifier"}:
                return True
            node = node.parent
        return False

    def _passes_type(self, call, index: int, member: str | None) -> bool:
        if call.type != "call_expression":
            return False
        args = _call_args(call)
        if any(argument.type == "spread_element" for argument in args):
            return False
        if index >= len(args):
            return True
        argument = _unwrap(args[index])
        if member is None:
            return self.is_proven(argument, call)
        return argument.type == "object" and self._passes_member(argument, call, member)

    def _passes_member(self, argument, call, member: str) -> bool:
        for child in argument.named_children:
            if child.type == "pair":
                key = static_key(self.source, child.child_by_field_name("key"))
                value = child.child_by_field_name("value")
            elif child.type == "shorthand_property_identifier":
                key, value = _text(self.source, child), child
            elif child.type == "comment":
                continue
            else:
                return False
            if key == member and not self.is_proven(value, call):
                return False
        return True

    @cached_property
    def _is_one_package(self) -> bool:
        """The file's project has one ``package.json``. In a workspace, another
        package can call this one without ``helper_sinks`` following it."""
        directory = os.path.dirname(os.path.realpath(self.ctx.file_path))
        packages = 0
        for _ in range(_MAX_PARENTS):
            packages += any(
                os.path.isfile(os.path.join(directory, name))
                for name in ("package.json", "pnpm-workspace.yaml")
            )
            parent = os.path.dirname(directory)
            if parent == directory or os.path.exists(os.path.join(directory, ".git")):
                break
            directory = parent
        return packages == 1
