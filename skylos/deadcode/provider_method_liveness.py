"""Bounded source receivers for calls through local provider factories."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

from skylos.deadcode._registration_common import _FUNCTION_NODES, _executed_nodes
from skylos.deadcode._registration_receivers import _RegistrationReceivers

_INSTANCE = "instance"


class _ProofLimit(Exception):
    pass


_MAX_PROVIDER_FILES = 2048
_MAX_PROVIDER_NODES = 1_500_000


def _eager_returns(function):
    """Collect return sites or identify a body deferred until await/iteration."""
    if isinstance(function, ast.AsyncFunctionDef):
        return None
    sites = []
    for node in _executed_nodes(function.body):
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return None
        if isinstance(node, ast.Return):
            sites.append(node)
    return sites


class _StatementBlock:
    """A site can run only if every preceding statement can fall through."""

    def __init__(self, statements):
        self.statements = statements
        self.positions = {node: i for i, node in enumerate(statements)}
        self.checked = 0
        self.exited = False

    def exits_before(self, index, source):
        # Later queries may be for an earlier sibling, even before the exit.
        while not self.exited and self.checked < index:
            statement = self.statements[self.checked]
            self.exited = source.block_exits((statement,))
            self.checked += 1
        return self.exited and index >= self.checked


class _ProviderCalls(_RegistrationReceivers):
    def __init__(self, definitions, parsed_files):
        if len(parsed_files) > _MAX_PROVIDER_FILES:
            raise _ProofLimit
        super().__init__(definitions, parsed_files)
        self.steps = 0
        self.django_lookups = None
        self.returns = {}
        self.blocks = {}
        for parsed in parsed_files:
            self.prepare(parsed)
            if len(self.parents) > _MAX_PROVIDER_NODES:
                raise _ProofLimit

    def step(self):
        self.steps += 1
        if self.steps > 50_000:
            raise _ProofLimit

    def definition_at(self, node):
        matches = self.definitions_by_location.get(
            (self.file_for_node[node], node.lineno), ()
        )
        return matches[0] if len(matches) == 1 else None

    def possible(self, expression, context, seen=frozenset()):
        """Finite class/instance choices; unrelated module calls yield none."""
        self.step()
        if expression is None or expression in seen or len(seen) >= 48:
            return set()
        seen = seen | {expression}
        if isinstance(expression, ast.Call):
            return self._call_results(expression.func, context, seen)
        if isinstance(expression, ast.Name):
            value, scope = self._lookup(expression.id, context)
            if isinstance(value, (ast.Call, ast.Name, ast.IfExp)):
                return self.possible(value, scope, seen)
        if isinstance(expression, ast.IfExp):
            return self._conditional_results(expression, context, seen)
        direct = self.resolve(expression, context)
        return {direct} if direct is not None else set()

    def _conditional_results(self, expression, context, seen):
        if isinstance(expression.test, ast.Constant):
            branch = expression.body if expression.test.value else expression.orelse
            return self.possible(branch, context, seen)
        return self.possible(expression.body, context, seen) | self.possible(
            expression.orelse, context, seen
        )

    def _call_results(self, callee, context, seen):
        values = set()
        for target, kind in self.possible(callee, context, seen):
            if kind == "class":
                values.update(self._constructed_instances(target, seen))
            elif kind == "function":
                values.update(self._factory_results(target, seen))
        if not values and self.django_lookups is not None:
            model = self.django_lookups.result_class(self, callee, context)
            if model is not None:
                values.add((model, "django_instance"))
        return values

    def _constructed_instances(self, cls, seen):
        # Only a resolved replacement from __new__ displaces the usual receiver.
        # Delegation to an external base can still allocate an instance of cls.
        ordinary = {(cls, _INSTANCE)}
        scope = self.method_scope(cls)
        constructors = scope.class_methods.get("__new__", ()) if scope else ()
        if not constructors or constructors[0].decorator_list:
            return ordinary
        return self._factory_results(constructors[0], seen, fallback=ordinary)

    def _factory_results(self, target, seen, *, fallback=()):
        values = set()
        if target in seen:
            return values
        for node in self.return_sites(target) or ():
            self.step()
            if self.possible_site(node):
                choices = self.possible(node.value, target, seen | {target})
                values.update(choices or fallback)
        return values

    def return_sites(self, function):
        if function not in self.returns:
            self.returns[function] = _eager_returns(function)
        return self.returns[function]

    def deferred_body(self, function):
        return self.return_sites(function) is None

    def executes_body(self, function, call):
        if not self.deferred_body(function):
            return True
        parent = self.parents.get(call)
        if isinstance(function, ast.AsyncFunctionDef):
            return isinstance(parent, ast.Await)
        if isinstance(parent, ast.For) and parent.iter is call:
            return True
        if (
            isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Name)
            and parent.func.id in {"next", "list", "tuple", "set", "sum", "any", "all"}
        ):
            binding, scope = self._lookup(parent.func.id, self.context(parent))
            return binding is None and scope is None
        return False

    def possible_site(self, node):
        """A reachable owner does not make statements after return execute."""
        child = node
        parent = self.parents.get(child)
        while parent is not None:
            self.step()
            if isinstance(parent, (ast.If, ast.IfExp)):
                truth = self.literal_truth(parent.test)
                if truth is not None:
                    if isinstance(parent, ast.IfExp):
                        selected = parent.body if truth else parent.orelse
                        if (
                            child in (parent.body, parent.orelse)
                            and child is not selected
                        ):
                            return False
                    elif (child in parent.body and not truth) or (
                        child in parent.orelse and truth
                    ):
                        return False
            if isinstance(parent, ast.BoolOp) and child in parent.values:
                for previous in parent.values[: parent.values.index(child)]:
                    truth = self.literal_truth(previous)
                    if (isinstance(parent.op, ast.And) and truth is False) or (
                        isinstance(parent.op, ast.Or) and truth is True
                    ):
                        return False
            if isinstance(child, ast.stmt) and not self._statement_reached(
                parent, child
            ):
                return False
            child, parent = parent, self.parents.get(parent)
        return True

    def _statement_reached(self, parent, child):
        for field in ("body", "orelse", "finalbody"):
            statements = getattr(parent, field, None)
            if not isinstance(statements, list) or not statements:
                continue
            first = statements[0]
            if first not in self.blocks:
                self.blocks[first] = _StatementBlock(statements)
            block = self.blocks[first]
            index = block.positions.get(child)
            if index is None:
                continue
            if (
                field == "body"
                and isinstance(parent, (ast.For, ast.AsyncFor))
                and isinstance(parent.iter, (ast.Tuple, ast.List, ast.Set))
                and not parent.iter.elts
            ):
                return False
            return not block.exits_before(index, self)
        return True

    def block_exits(self, statements):
        return "fallthrough" not in self.completions(statements)

    def literal_truth(self, node, depth=0):
        self.step()
        if depth >= 24:
            return None
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = self.literal_truth(node.operand, depth + 1)
            return None if inner is None else not inner
        if isinstance(node, ast.BoolOp):
            unknown = False
            for value in node.values:
                truth = self.literal_truth(value, depth + 1)
                if isinstance(node.op, ast.And) and truth is False:
                    return False
                if isinstance(node.op, ast.Or) and truth is True:
                    return True
                unknown |= truth is None
            if not unknown:
                return isinstance(node.op, ast.And)
        return None

    def call_raises(self, node, seen):
        if not isinstance(node, ast.Call):
            return False
        target = self.resolve(node.func, self.context(node))
        if target is None or target[1] != "function":
            return False
        function = target[0]
        # An annotation-only receiver can dispatch an override; do not infer
        # abrupt completion from a base method's NotImplementedError stub.
        if isinstance(self.context(function), ast.ClassDef):
            return False
        if function in seen or len(seen) >= 24 or self.deferred_body(function):
            return False
        return self.completions(function.body, seen | {function}) == {"raise"}

    def completions(self, statements, seen=frozenset()):
        outcomes = {"fallthrough"}
        for statement in statements:
            self.step()
            if "fallthrough" not in outcomes:
                break
            outcomes.remove("fallthrough")
            if isinstance(statement, ast.Return):
                outcomes.add(
                    "raise" if self.call_raises(statement.value, seen) else "return"
                )
            elif isinstance(statement, ast.Raise):
                outcomes.add("raise")
            elif isinstance(statement, ast.Break):
                outcomes.add("break")
            elif isinstance(statement, ast.Continue):
                outcomes.add("continue")
            elif isinstance(statement, ast.If):
                truth = self.literal_truth(statement.test)
                branches = (statement.body, statement.orelse)
                if truth is not None:
                    branches = (statement.body if truth else statement.orelse,)
                for branch in branches:
                    outcomes.update(self.completions(branch, seen))
            elif isinstance(statement, ast.Expr) and self.call_raises(
                statement.value, seen
            ):
                outcomes.add("raise")
            else:
                outcomes.add("fallthrough")
        return outcomes

    def _method_receivers(self, attr, context):
        for receiver, kind in self.possible(attr.value, context):
            if kind in {"class", _INSTANCE}:
                yield receiver, kind
            elif kind == "django_instance" and self.django_lookups.stable_method(
                self.definition_at(receiver), attr.attr
            ):
                yield receiver, _INSTANCE

    def call_targets(self, node):
        context = self.context(node)
        targets = set()
        direct = self.resolve(node.func, context)
        if direct is not None:
            targets.add(direct)
        if isinstance(node.func, ast.Attribute):
            for receiver, kind in self._method_receivers(node.func, context):
                if self.member_rebound(
                    node.func.value,
                    receiver,
                    node.func.attr,
                    context,
                    instance=kind == _INSTANCE,
                ):
                    continue
                scope = self.method_scope(receiver)
                attr = self.mangle_attr(node.func.attr, context)
                methods = scope.class_methods.get(attr, ()) if scope else ()
                if len(methods) == 1:
                    targets.add((methods[0], "function"))
        return targets


def _immediate_calls(source):
    for call in source.parents:
        match call:
            case ast.Call(func=ast.Attribute(value=ast.Call())):
                yield call


def _call_scope(source, call):
    """Skip expressions with their own bindings outside the source index."""
    scope = source.context(call)
    node = call
    while node is not scope:
        if isinstance(
            node,
            (ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.DictComp, ast.SetComp),
        ):
            return None
        node = source.parents[node]
    return scope


def _constructed_method(source, attribute, scope):
    receiver = source.resolve(attribute.value, scope)
    if not receiver or receiver[1] != _INSTANCE or not source.plain_class(receiver[0]):
        return None
    # Resolving the full attribute also checks for instance and class writes.
    method = source.resolve(attribute, scope)
    if method and method[1] == "function":
        return source.definition_at(method[0])
    return None


def _constructor_edges(source):
    for call in _immediate_calls(source):
        source.step()
        scope = _call_scope(source, call)
        if isinstance(scope, ast.Module):
            caller = None
        elif isinstance(scope, _FUNCTION_NODES):
            caller = source.definition_at(scope)
            if caller is None:
                continue
        else:
            continue
        method = _constructed_method(source, call.func, scope)
        if method is not None and source.possible_site(call):
            yield caller, method


def _record_constructor_calls(source):
    """Tie direct calls to their owners so dead callers can still be pruned."""
    try:
        for caller, method in _constructor_edges(source):
            if caller is None:
                method.references = max(1, method.references)
            elif caller.name not in method.called_by:
                caller.calls.add(method.name)
                method.called_by.add(caller.name)
                method.references += 1
    except (_ProofLimit, RecursionError):
        # Each completed lookup stands alone. Leave unresolved calls uncredited.
        return


def _provider_roots(source):
    """Use the lexical index, which already includes nested functions."""
    owners = {}
    framework_owners = []
    pending = [parsed.tree for parsed in source.files.values()]
    root_markers = {
        "framework_root",
        "package_entrypoint",
        "test_entrypoint",
        "top_level_execution",
        "coverage_hit",
        "trace_hit",
        "reachable_from_root",
    }
    for node in source.function_modules:
        definition = source.definition_at(node)
        if definition is None:
            continue
        owners[node] = definition
        evidence = getattr(definition, "heuristic_refs", {})
        if "framework_root" in evidence:
            framework_owners.append(
                (
                    node,
                    "dead_code_liveness:django_web_management_command_handle"
                    in evidence,
                )
            )
        actual_callback = {
            "framework_root",
            "test_entrypoint",
            "coverage_hit",
            "trace_hit",
        }.intersection(evidence)
        ordinary_root = getattr(
            definition, "is_exported", False
        ) or root_markers.intersection(evidence)
        if actual_callback or (ordinary_root and not source.deferred_body(node)):
            pending.append(node)
    return owners, pending, framework_owners


def _reachable_calls(source, pending):
    """Visit each owner once, spending the proof budget only on calls."""
    reached = set()
    while pending:
        owner = pending.pop()
        if owner in reached:
            continue
        reached.add(owner)
        for node in _executed_nodes(owner.body):
            if not isinstance(node, ast.Call):
                continue
            source.step()
            if source.possible_site(node):
                yield owner, node


class _ProviderTargets:
    def __init__(self, source, candidates, owners):
        self.source = source
        self.owners = owners
        self.found = {}
        self.by_location = defaultdict(list)
        self.by_name = defaultdict(list)
        for candidate in candidates:
            key = (str(Path(candidate.filename).resolve()), candidate.line)
            self.by_location[key].append(candidate)
            self.by_name[candidate.simple_name].append(candidate)

    def record(self, target, owner):
        key = (self.source.file_for_node[target], target.lineno)
        matches = self.by_location.get(key, ())
        if len(matches) != 1:
            return
        method = matches[0]
        reason = (
            "top_level_execution"
            if isinstance(owner, ast.Module)
            else "reachable_from_root"
        )
        self.found[id(method)] = method, self.owners.get(owner), reason

    def proxy(self, call, owner, proxy_names, common_proxy_methods):
        attr = call.func
        if not (
            isinstance(attr, ast.Attribute)
            and isinstance(attr.value, ast.Name)
            and attr.value.id in proxy_names
            and not attr.attr.startswith("_")
            and attr.attr not in common_proxy_methods
        ):
            return
        matches = self.by_name.get(attr.attr, ())
        if len(matches) != 1:
            return
        method = matches[0]
        if Path(method.filename).resolve() != Path(self.source.file_for_node[call]):
            self.found.setdefault(id(method), (method, self.owners.get(owner), None))

    def follow(self, pending, proxy_names, common_proxy_methods):
        for owner, call in _reachable_calls(self.source, pending):
            targets = self.source.call_targets(call)
            if not targets:
                self.proxy(call, owner, proxy_names, common_proxy_methods)
            for target, kind in targets:
                if kind == "class":
                    scope = self.source.method_scope(target)
                    initializers = (
                        scope.class_methods.get("__init__", ()) if scope else ()
                    )
                    pending.extend(initializers)
                elif kind == "function" and self.source.executes_body(target, call):
                    pending.append(target)
                    # This walk knows the defining class, but loses the bound
                    # instance. Only the receiver-aware passes below can prove
                    # which private implementation survived overrides and writes.
                    if not target.name.startswith("_"):
                        self.record(target, owner)


def find_provider_method_targets(
    definitions,
    parsed_files,
    candidates,
    *,
    proxy_names,
    common_proxy_methods,
    root=None,
):
    """Record direct method references, then find reachable provider calls.

    A finite factory can return several providers. That permits its returned
    classes' methods, without crediting another class with the same spelling.
    The longstanding current_app proxy contract remains a narrow fallback.
    """
    from skylos.deadcode.django_model_lookup import DjangoModelLookups
    from skylos.deadcode.provider_call_entry import confirmed_entries, recover_entries
    from skylos.deadcode.provider_source_dispatch import _SourceDispatch

    try:
        source = _SourceDispatch(definitions, parsed_files)
        _record_constructor_calls(source)
        if not candidates:
            return []
        source.django_lookups = DjangoModelLookups(definitions, parsed_files, root)
        owners, pending, framework_owners = _provider_roots(source)
    except (_ProofLimit, RecursionError):
        return []

    results = _ProviderTargets(source, candidates, owners)
    # Reuse the lexical index, but keep independent limits for each search.
    source.steps = 0
    try:
        results.follow(pending, proxy_names, common_proxy_methods)
    except (_ProofLimit, RecursionError):
        # Completed source calls stand on their own. A name-only proxy match
        # stays unconfirmed when the remaining calls could not be checked.
        return [proof for proof in results.found.values() if proof[2] is not None]

    source.steps = 0
    try:
        try:
            retained = source.targets(framework_owners)
        except _ProofLimit:
            entries = recover_entries(source)
        else:
            for target, caller in retained:
                results.record(target, caller)
            entries = confirmed_entries(source, retained)
        for target, caller in entries:
            results.record(target, caller)
    except (_ProofLimit, RecursionError):
        # Supplemental dispatch validates mutations across the entire project.
        pass
    return list(results.found.values())
