"""Compare the methods selected by Testify's suite.Run across Go test files."""

from __future__ import annotations

import posixpath
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from skylos.done.base import Comparison
from skylos.done.go_inventory import TESTIFY_SUITE, _is_test
from skylos.done.go_names import _Scope
from skylos.done.go_packages import Declaration, GoFile, read_go_file
from skylos.done.go_subtests import (
    _SKIP_METHODS,
    GuardedSkips,
    _new_guarded_skip,
    _skip_site,
)
from skylos.done.go_syntax import (
    _arguments,
    _body_calls,
    _body_tokens,
    _descendants,
    _digest,
    _method_on,
    _param_name,
    _parameters,
    _single_pointer_param,
    _text,
)

# Directory, declared package (internal or external), receiver type.
_Suite = tuple[str, str, str]


@dataclass(frozen=True)
class GoSuiteChange:
    file: str
    line: int
    message: str
    skipped: bool = False


@dataclass(frozen=True)
class GoSuiteComparison:
    changes: tuple[GoSuiteChange, ...] = ()
    base_files: frozenset[str] = frozenset()
    head_files: frozenset[str] = frozenset()


@dataclass(frozen=True)
class _Method:
    file: str
    line: int
    digest: str
    skip_line: int = 0
    conditional: GuardedSkips = ()


@dataclass
class _Suites:
    runs: dict[_Suite, tuple[str, int]] = field(default_factory=dict)
    methods: dict[_Suite, dict[str, _Method]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    unresolved: set[tuple[str, str]] = field(default_factory=set)

    def registered_files(self) -> frozenset[str]:
        return frozenset(
            method.file for key in self.runs for method in self.methods[key].values()
        )

    def collect(self, path: str, file: GoFile) -> None:
        package = (file.directory, file.package)
        aliases = {
            alias or "suite" for alias, src in file.imports if src == TESTIFY_SUITE
        }
        for decl in file.declarations:
            if decl.node.type == "method_declaration" and decl.owner:
                method = _method(path, decl)
                if method:
                    self.methods[(*package, decl.owner)][decl.name] = method
            elif aliases and decl.node.type == "function_declaration":
                for name, line in _registrations(decl, aliases):
                    if name is None:
                        self.unresolved.add(package)
                    else:
                        self.runs[(*package, name)] = (path, line)


class _SuiteScope(_Scope):
    """Track a specific receiver, which can change even if its type stays fixed."""

    def __init__(self, function):
        super().__init__(function)
        self._writes = {}
        for node in _descendants(function):
            if node.type != "assignment_statement":
                continue
            for target in node.child_by_field_name("left").named_children:
                if target.type == "identifier":
                    self._writes.setdefault(self._binding(target), node.end_byte)

    def source(self, node):
        while node is not None:
            if node.type == "identifier":
                binding = self._binding(node)
                if (
                    binding is None
                    or self._writes.get(binding, node.end_byte) <= node.start_byte
                ):
                    return None
                node = binding.source
            elif node.type == "parenthesized_expression":
                node = node.named_children[0]
            else:
                return node
        return None


def _suite_name(value, scope: _SuiteScope) -> str | None:
    value = scope.source(value)
    if value is None:
        return None
    if (
        value.type == "unary_expression"
        and _text(value.child_by_field_name("operator")) == "&"
    ):
        value = scope.source(value.child_by_field_name("operand"))
        if value is not None and value.type == "composite_literal":
            value = value.child_by_field_name("type")
    elif value.type == "call_expression":
        function = value.child_by_field_name("function")
        arguments = _arguments(value)
        if _text(function) != "new" or scope.binds(function) or len(arguments) != 1:
            return None
        value = arguments[0]
    elif value.type == "pointer_type":
        value = value.named_children[0]
    else:
        return None
    if value is not None and value.type == "type_identifier" and not scope.binds(value):
        return _text(value)
    return None


def _registrations(decl: Declaration, aliases: set[str]):
    node = decl.node
    body = node.child_by_field_name("body")
    params = _parameters(node)
    if (
        body is None
        or b"Run" not in body.text
        or not _is_test(decl.name, "Test")
        or node.child_by_field_name("result") is not None
        or not _single_pointer_param(params, "T")
    ):
        return
    testing = params[0].child_by_field_name("type")
    scope = _SuiteScope(node)
    for call, _ in _body_calls(body):
        function = call.child_by_field_name("function")
        if _method_on(call, aliases) == "Run":
            symbol = function.child_by_field_name("operand")
        elif "." in aliases and _text(function) == "Run":
            symbol = function
        else:
            continue
        if scope.binds(symbol):
            continue
        args = _arguments(call)
        if len(args) == 2 and scope.source(args[0]) == testing:
            yield _suite_name(args[1], scope), call.start_point[0] + 1


def _skip(body, method, parameter):
    if b"Skip" not in body.text:
        return 0, ()
    receiver_type = parameter.child_by_field_name("type")
    scope = _SuiteScope(method)
    sites = []
    for call, conditional in _body_calls(body):
        selector = call.child_by_field_name("function")
        if _text(selector.child_by_field_name("field")) not in _SKIP_METHODS:
            continue
        testing = scope.source(selector.child_by_field_name("operand"))
        if testing is None or testing.type != "call_expression" or _arguments(testing):
            continue
        getter = testing.child_by_field_name("function")
        if _text(getter.child_by_field_name("field")) != "T":
            continue
        if scope.source(getter.child_by_field_name("operand")) != receiver_type:
            continue
        if not conditional:
            return call.start_point[0] + 1, ()
        sites.append(_skip_site(call))
    return 0, tuple(sites)


def _method(path: str, decl: Declaration) -> _Method | None:
    # Testify reflects every Test-prefixed method, even Testlowercase. Only a
    # method with no arguments or results can run as a suite test.
    body = decl.node.child_by_field_name("body")
    result = decl.node.child_by_field_name("result")
    if (
        not decl.name.startswith("Test")
        or body is None
        or _parameters(decl.node)
        or (result is not None and _body_tokens(result) != ["(", ")"])
    ):
        return None
    receiver = decl.node.child_by_field_name("receiver")
    parameter = next(
        (
            child
            for child in receiver.named_children
            if child.type == "parameter_declaration"
        ),
        None,
    )
    if parameter is None:
        return None
    name = _param_name(parameter)
    tokens = ("$receiver" if token == name else token for token in _body_tokens(body))
    digest = _digest(" ".join(tokens))
    return _Method(
        path, decl.node.start_point[0] + 1, digest, *_skip(body, decl.node, parameter)
    )


def _compare_methods(owner: str, old: dict[str, _Method], new: dict[str, _Method]):
    gained = Counter(new[name].digest for name in new.keys() - old.keys())
    for name, before in old.items():
        label = f"Testify method {owner}.{name}"
        after = new.get(name)
        if after is None:
            if gained[before.digest]:
                gained[before.digest] -= 1
                continue
            yield GoSuiteChange(
                before.file, before.line, f"{label} is no longer a runnable test"
            )
        elif not before.skip_line:
            line = after.skip_line or _new_guarded_skip(
                before.conditional, after.conditional
            )
            if line:
                how = "skips" if after.skip_line else "conditionally skips"
                yield GoSuiteChange(after.file, line, f"{label} now {how}", True)


def _changes(before: _Suites, after: _Suites):
    def identity(methods):
        return tuple(sorted((name, method.digest) for name, method in methods.items()))

    additions = defaultdict(list)
    for key in after.runs:
        if key not in before.runs:
            additions[identity(after.methods[key])].append(key)
    for key, (path, line) in before.runs.items():
        methods = before.methods[key]
        if not methods:
            continue
        if key in after.runs:
            yield from _compare_methods(key[2], methods, after.methods[key])
        elif key[:2] not in after.unresolved:
            # Pair a renamed suite in its package, or a uniquely moved
            # suite of the same type, only when every method still matches.
            candidates = additions[identity(methods)]
            matches = [k for k in candidates if k[:2] == key[:2]]
            if not matches:
                matches = [k for k in candidates if k[2] == key[2]]
            if len(matches) == 1:
                candidates.remove(matches[0])
                continue
            yield GoSuiteChange(
                path, line, f"Testify suite {key[2]} lost its suite.Run registration"
            )


def go_suite_changes(comparison: Comparison, read: frozenset[str]) -> GoSuiteComparison:
    """Compare registrations across touched packages, including moves."""
    if not read:
        return GoSuiteComparison()
    changed = {
        path
        for item in comparison.changed
        for path in (item.base_path, item.path)
        if path and path in read
    }
    added = {item.path for item in comparison.changed if item.base_path is None}
    directories = {posixpath.dirname(path) for path in changed}
    before, after = _Suites(), _Suites()
    for path in sorted(read):
        if posixpath.dirname(path) not in directories:
            continue
        if path in added:
            base = None
        elif path in changed:
            base = comparison.base_text(path)
        else:
            base = comparison.head_text(path)
        head = comparison.head_text(path) if path in changed else base
        old = read_go_file(path, base) if base and "Test" in base else None
        new = old
        if head != base:
            new = read_go_file(path, head) if head and "Test" in head else None
        if old and old.clean:
            before.collect(path, old)
        if new and new.clean:
            after.collect(path, new)
    return GoSuiteComparison(
        tuple(_changes(before, after)),
        before.registered_files(),
        after.registered_files(),
    )
