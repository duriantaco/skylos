"""Bounded cross-file sink summaries for TypeScript/JavaScript request taint.

When a route handler calls an imported project function, namespace function,
or method on a `new ImportedClass()` / imported service object, this module
summarises which positional arguments reach an unguarded sink inside that
helper by reusing `express_taint`'s full taint/sanitizer/sink engine.
"""

from __future__ import annotations

import os
from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from pathlib import Path

from skylos.core.source_encoding import read_ecmascript_source_no_symlink

from ._helper_declarations import ProjectCallable, resolve_callable_with_ctx
from ._helper_targets import export_route, resolve_this_field_binding
from .core import TypeScriptCore
from .js_module_names import unwrap
from .local_helpers import (
    declared_value,
    local_callable,
    non_nullish_returns,
    passed_value,
    unwrap_await,
)
from .member_lookup import node_text
from .parameter_labels import PARAMETER, field_label, field_of, is_parameter
from .parameter_seeds import ParameterSeed, parameter_seeds
from .project_helpers import _is_project_module, _resolve, nearest_project_root

_MAX_FILE_BYTES = 256 * 1024
_CACHE_LIMIT = 256
_MAX_DEPTH = 4
_BARREL_DEPTH = 3
_BARREL_WORK_LIMIT = 256
_IDENT = "identifier"


@dataclass(frozen=True, slots=True)
class _ExportBinding:
    path: str
    local: str | None
    exported: str | None = field(compare=False)
    depth: int = field(compare=False)


@dataclass(frozen=True, slots=True)
class HelperSinkSummary:
    param_idx: int
    rule_id: str
    severity: str
    kind: str
    sink: str
    guard: str
    helper_file: str
    helper_line: int
    helper_name: str
    param_field: str | None
    node: object = field(compare=False, repr=False)
    request_label: str | None = None


@dataclass(frozen=True, slots=True)
class _HandedOn:
    """Positions where a handler passes its request or response object."""

    requests: tuple[tuple[int, str], ...] = ()
    responses: frozenset[int] = frozenset()


_NOTHING_HANDED_ON = _HandedOn()


class HelperSinkAnalysis:
    """Hold source and summary caches for one request-taint scan."""

    def __init__(self, importer: str):
        self.project_root = nearest_project_root(importer) if importer else None
        self.contexts = OrderedDict()
        self.cache = OrderedDict()
        self.exports = OrderedDict()

    def resolve(self, importer: str, module: str) -> str | None:
        if self.project_root is None or not _is_project_module(module):
            return None
        target = _resolve(self.project_root, importer, module)
        return target if target != os.path.realpath(importer) else None

    def context(self, target_path: str):
        if target_path not in self.contexts:
            self.contexts[target_path] = self._read_context(target_path)
        self.contexts.move_to_end(target_path)
        ctx = self.contexts[target_path]
        if len(self.contexts) > _CACHE_LIMIT:
            self.contexts.popitem(last=False)
        return ctx

    def _read_context(self, target_path: str):
        try:
            text = read_ecmascript_source_no_symlink(
                target_path, max_bytes=_MAX_FILE_BYTES, project_root=self.project_root
            )
        except (OSError, UnicodeError, ValueError):
            return None
        if not text:
            return None
        source = text.encode("utf-8")
        root = TypeScriptCore(target_path, source).root_node
        if root is None or root.has_error:
            return None
        from .express_taint import _FileContext

        ctx = _FileContext(source, root, target_path)
        ctx.helper_sinks = self
        return ctx

    def summaries(
        self,
        importer: str,
        target: ProjectCallable,
        ancestry: tuple,
        handed: _HandedOn = _NOTHING_HANDED_ON,
    ):
        if len(ancestry) >= _MAX_DEPTH:
            return ()
        path = self.resolve(importer, target.module)
        if path is None:
            return ()
        identity = (
            path,
            target.exported,
            target.method,
            target.instance,
            target.factory,
            handed,
        )
        if identity in ancestry:
            return ()
        chain = (*ancestry, identity)
        return self._cached(chain, lambda: self._summaries(path, target, chain, handed))

    def local_summaries(self, ctx, function, name: str, ancestry: tuple, handed):
        """Like ``summaries``, for a function of the calling file itself."""
        identity = (os.path.realpath(ctx.file_path), function.start_byte, handed)
        if len(ancestry) >= _MAX_DEPTH or identity in ancestry:
            return ()
        chain = (*ancestry, identity)
        return self._cached(
            chain, lambda: _summarize_callable(ctx, function, name, chain, handed)
        )

    def _cached(self, chain: tuple, summarise):
        if chain not in self.cache:
            self.cache[chain] = summarise()
        self.cache.move_to_end(chain)
        result = self.cache[chain]
        if len(self.cache) > _CACHE_LIMIT:
            self.cache.popitem(last=False)
        return result

    def _export_step(self, path, exported, depth):
        if exported is None:
            return _ExportBinding(path, None, None, depth), ()
        ctx = self.context(path)
        if ctx is None:
            return None, None
        route = export_route(ctx.root, ctx.module_names, exported)
        if route.local is not None:
            return _ExportBinding(path, route.local, exported, depth), ()
        found = None if route.hops else ctx.commonjs.find(exported)
        if found is not None and found.hop is None:
            return _ExportBinding(path, exported, exported, depth), ()
        return None, route.hops if found is None else (found.hop,)

    def _enqueue_exports(self, path, hops, depth, seen, pending) -> bool:
        for module, exported in hops:
            resolved = self.resolve(path, module)
            if resolved is None:
                return False
            key = (resolved, exported)
            if key in seen:
                continue
            if depth >= _BARREL_DEPTH:
                return False
            seen.add(key)
            pending.append((*key, depth + 1))
        return True

    def _barrel_binding(self, path, exported, depth):
        # Visit each export at its shortest depth so a diamond is evaluated once.
        seen = {(path, exported)}
        pending = deque([(path, exported, depth)])
        resolved = None
        work = 0
        while pending:
            path, exported, depth = pending.popleft()
            binding, hops = self._export_step(path, exported, depth)
            if binding is not None:
                if resolved is not None and binding != resolved:
                    return None
                resolved = binding
            if hops is None:
                return None
            work += len(hops)
            if work > _BARREL_WORK_LIMIT or not self._enqueue_exports(
                path, hops, depth, seen, pending
            ):
                return None
        return resolved

    def _cached_export(self, path, exported, depth=0):
        key = (path, exported, depth)
        if key not in self.exports:
            self.exports[key] = self._barrel_binding(*key)
        self.exports.move_to_end(key)
        if len(self.exports) > _CACHE_LIMIT:
            self.exports.popitem(last=False)
        return self.exports[key]

    def _resolve_across_barrels(
        self, path: str, target: ProjectCallable, depth: int = 0
    ):
        binding = self._cached_export(path, target.exported)
        if (
            binding is not None
            and binding.local is None
            and target.method is not None
            and not target.factory
        ):
            binding = self._cached_export(binding.path, target.method, binding.depth)
            target = ProjectCallable(target.module, target.method)
        if binding is None or binding.exported is None:
            return None, None
        ctx = self.context(binding.path)
        if ctx is None:
            return None, None
        resolved = ProjectCallable(
            target.module,
            binding.exported,
            target.method,
            target.instance,
            target.factory,
        )
        return resolve_callable_with_ctx(ctx, resolved, depth)

    def resolve_target(self, importer: str, target: ProjectCallable, depth: int = 0):
        if depth >= _MAX_DEPTH or not _is_project_module(target.module):
            return None, None
        path = self.resolve(importer, target.module)
        if path is None:
            return None, None
        return self._resolve_across_barrels(path, target, depth)

    def function(self, importer: str, target: ProjectCallable):
        """``(file context, function node)`` of an imported project function."""
        return self.resolve_target(importer, target, 0)

    def _summaries(self, path: str, target: ProjectCallable, ancestry: tuple, handed):
        ctx, fn = self._resolve_across_barrels(path, target)
        if ctx is None or fn is None:
            return ()
        label = (
            f"{target.exported}.{target.method}" if target.method else target.exported
        )
        return _summarize_callable(ctx, fn, label, ancestry, handed)


@dataclass(frozen=True, slots=True)
class _HandlerObjects:
    """Parameter names that hold the caller's request and response."""

    requests: dict[str, str]
    responses: set[str]

    @classmethod
    def named(cls, seeds, handed: _HandedOn):
        requests = dict(handed.requests)
        whole = [seed for seed in seeds if seed.field is None]
        return cls(
            {s.name: requests[s.index] for s in whole if s.index in requests},
            {s.name for s in whole if s.index in handed.responses},
        )


@dataclass(frozen=True, slots=True)
class _Helper:
    """One project function, read for the sinks its parameters reach."""

    ctx: object
    function: object
    label: str
    ancestry: tuple
    objects: _HandlerObjects


def _summarize_callable(
    ctx, fn_node, helper_label: str, ancestry: tuple, handed: _HandedOn
) -> tuple[HelperSinkSummary, ...]:
    """The sinks each parameter reaches. One parameter is followed at a time,
    so every item names the argument that a caller has to answer for."""
    seeds = list(parameter_seeds(fn_node, ctx.source))
    objects = _HandlerObjects.named(seeds, handed)
    helper = _Helper(ctx, fn_node, helper_label, ancestry, objects)
    recorded = [item for seed in seeds for item in _sinks_of(helper, seed)]
    for seed in _request_seeds(helper, seeds):
        recorded.extend(_sinks_of(helper, seed))
    return tuple(recorded)


def _request_seeds(helper: _Helper, seeds) -> list[ParameterSeed]:
    """Parameters that are the request object itself. A function that is
    recognised as a handler already is reported where it stands."""
    from .express_taint import _handler_spec

    requests = helper.objects.requests
    if not requests or _handler_spec(helper.ctx, helper.function) is not None:
        return []
    return [
        replace(seed, is_request=True)
        for seed in seeds
        if seed.field is None and seed.name in requests
    ]


def _sinks_of(helper: _Helper, seed: ParameterSeed) -> list[HelperSinkSummary]:
    from .express_taint import TEXT, _HandlerSpec, _HandlerTaint, _SinkChecker, _Taint

    recorded: list[HelperSinkSummary] = []

    class _SummaryChecker(_SinkChecker):
        def _report(self, *report_args):
            node, rule_id, severity, _msg, _expr, label, kind, sink, guard = report_args
            if seed.is_request or is_parameter(label):
                recorded.append(
                    HelperSinkSummary(
                        param_idx=seed.index,
                        rule_id=rule_id,
                        severity=severity,
                        kind=kind,
                        sink=sink,
                        guard=guard,
                        helper_file=helper.ctx.file_path,
                        helper_line=node.start_point[0] + 1,
                        helper_name=helper.label,
                        param_field=seed.field or field_of(label),
                        node=node,
                        request_label=label if seed.is_request else None,
                    )
                )

    spec = _HandlerSpec(
        func=helper.function,
        framework="helper",
        request_names=dict(helper.objects.requests),
        response_names=set(helper.objects.responses),
    )
    if not seed.is_request:
        spec.seeded[seed.name] = _Taint(PARAMETER, TEXT)
    ctx = helper.ctx
    _SummaryChecker(
        ctx,
        _HandlerTaint(ctx, spec),
        ctx.file_path,
        helper_ancestry=helper.ancestry,
    ).run()
    return recorded


def _resolve_ctor_member(names, obj, method: str) -> ProjectCallable | None:
    bound = unwrap(names.bound_value(obj)) if obj.type == _IDENT else obj
    if bound is None or bound.type != "new_expression":
        return None
    ctor = unwrap(bound.child_by_field_name("constructor"))
    if ctor is None:
        return None
    imported = (
        names.import_binding(ctor)
        if ctor.type == _IDENT
        else names.invoked_member(ctor)
    )
    return ProjectCallable(*imported, method, instance=True) if imported is not None else None


def _follow_bound_expr(names, node):
    seen: set[int] = set()
    cur = unwrap_await(node)
    for _ in range(_MAX_DEPTH):
        if cur is None or cur.type != _IDENT or cur.id in seen:
            return cur
        seen.add(cur.id)
        nxt = names.bound_value(cur)
        if nxt is None:
            return cur
        cur = unwrap_await(nxt)
    return cur


def _imported_call_target(names, call_node, depth: int = 0) -> tuple[str, str] | None:
    if depth >= _MAX_DEPTH:
        return None
    call = unwrap_await(call_node)
    if call is None or call.type != "call_expression":
        return None
    callee = unwrap(call.child_by_field_name("function"))
    if callee is None:
        return None
    imported = (
        names.import_binding(callee)
        if callee.type == _IDENT
        else names.invoked_member(callee)
    )
    if imported is not None:
        return imported
    if callee.type != _IDENT:
        return None
    local_fn = declared_value(names, callee)
    if local_fn is None:
        return None
    returns = non_nullish_returns(local_fn)
    if len(returns) != 1:
        return None
    return _imported_call_target(names, _follow_bound_expr(names, returns[0]), depth + 1)


def _resolve_factory_member(names, obj, method: str) -> ProjectCallable | None:
    bound = _follow_bound_expr(names, obj)
    if bound is None or bound.type != "call_expression":
        return None
    imported = _imported_call_target(names, bound)
    return ProjectCallable(*imported, method, factory=True) if imported is not None else None


def _resolve_member_callee(checker, names, callee) -> ProjectCallable | None:
    obj = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    if obj is None or prop is None:
        return None
    method = node_text(checker.source, prop)
    binding = names.import_binding(obj) if obj.type == _IDENT else None
    if binding is not None:
        return (
            ProjectCallable(binding[0], method)
            if binding[1] == "*"
            else ProjectCallable(*binding, method)
        )
    di_binding = resolve_this_field_binding(names, obj, checker.source)
    if di_binding is not None:
        return ProjectCallable(*di_binding, method, instance=True)
    return _resolve_ctor_member(names, obj, method) or _resolve_factory_member(
        names, obj, method
    )


def _resolve_callee_target(checker, callee) -> ProjectCallable | None:
    names = checker.ctx.module_names
    if callee.type == _IDENT:
        binding = names.import_binding(callee)
        return ProjectCallable(*binding) if binding is not None else None
    if callee.type == "member_expression":
        return _resolve_member_callee(checker, names, callee)
    return None


def _tainted_arguments(checker, args) -> dict[int, object]:
    """Arguments with request data, up to a spread that hides the positions."""
    tainted = {}
    for index, arg in enumerate(args):
        if arg.type == "spread_element":
            break
        if checker.taint._request_object(arg) is not None:
            continue
        if checker.taint.taint(arg, "raw") is not None:
            tainted[index] = arg
    return tainted


def _handed_on(checker, args) -> _HandedOn:
    requests = {}
    responses = set()
    for index, arg in enumerate(args):
        if arg.type == "spread_element":
            break
        framework = checker.taint._request_object(arg)
        if framework is not None:
            requests[index] = framework
        if (
            arg.type == _IDENT
            and node_text(checker.source, arg) in checker.taint.spec.response_names
        ):
            responses.add(index)
    return _HandedOn(tuple(requests.items()), frozenset(responses))


def check_project_helper_sink(checker, node, callee, args) -> None:
    """Propagate request taint through project functions and class methods."""
    if not checker.file_path:
        return
    passed = _tainted_arguments(checker, args)
    handed = _handed_on(checker, args)
    if not passed and not handed.requests:
        return
    passed.update({index: args[index] for index, _ in handed.requests})
    local = local_callable(checker.ctx, callee)
    if local is not None:
        _check_local_helper(checker, node, local, passed, handed)
        return
    resolved = _resolve_callee_target(checker, callee)
    if resolved is None or not _is_project_module(resolved.module):
        return
    summaries = checker.ctx.helper_sinks.summaries(
        checker.file_path, resolved, checker.helper_ancestry, handed
    )
    handed_req_indices = frozenset(index for index, _ in handed.requests)
    for reach in _reached(checker, node, summaries, passed, handed_req_indices):
        item = reach.item
        place = f"{Path(item.helper_file).name}:{item.helper_name}()"
        message = (
            f"Request data reaches {item.sink} via {place} (line {item.helper_line})."
        )
        _report_helper(checker, node, reach, message, place)


def _check_local_helper(checker, node, local, passed, handed) -> None:
    """The dangerous line is in this file, so the finding is put there."""
    function, name = local
    summaries = checker.ctx.helper_sinks.local_summaries(
        checker.ctx, function, name, checker.helper_ancestry, handed
    )
    handed_req_indices = frozenset(index for index, _ in handed.requests)
    for reach in _reached(checker, node, summaries, passed, handed_req_indices):
        message = (
            f"Request data reaches {reach.item.sink} through {name}(), "
            f"called on line {node.start_point[0] + 1}."
        )
        _report_helper(checker, reach.item.node, reach, message, f"{name}()")


@dataclass(frozen=True, slots=True)
class _Reach:
    """An argument of a call that gets to a sink of the called function."""

    item: HelperSinkSummary
    arg: object
    label: str


def _reached(checker, node, summaries, passed, handed_requests=frozenset()):
    for item in summaries:
        arg = passed.get(item.param_idx)
        if arg is None:
            continue
        if item.request_label is None and item.param_idx in handed_requests:
            continue
        reach = (
            _argument_reach(checker, node, item, arg)
            if item.request_label is None
            else _request_reach(checker, node, item, arg)
        )
        if reach is not None:
            yield reach


def _request_reach(checker, node, item, request) -> _Reach | None:
    if _request_is_checked(checker, request, node):
        return None
    return _Reach(item, request, item.request_label)


def _argument_reach(checker, node, item, whole) -> _Reach | None:
    from .express_taint import is_stored_upload

    arg = passed_value(checker.ctx, whole, item.param_field)
    if arg is None or _target_is_fixed(checker, arg, item.kind):
        return None
    field = item.param_field if arg is whole else None
    found = checker._unguarded(arg, item.kind, node)
    if found is None or is_stored_upload(found, field, item.kind):
        return None
    return _Reach(item, arg, field_label(found.label, field))


def _request_is_checked(checker, request, node) -> bool:
    """The handler looked at a field of the request before it passed it on."""
    prefix = f"{node_text(checker.source, request)}."
    return any(
        fact.subject.startswith(prefix) for fact in checker.taint.facts_at(node)
    )


def _target_is_fixed(checker, arg, kind: str) -> bool:
    """``load('https://api.example.com/' + name)``."""
    from .express_taint import _fixed_host_prefix, safe_redirect_prefix

    prefix = checker.taint.static_prefix(arg)
    if kind == "redirect":
        return safe_redirect_prefix(prefix)
    return kind == "ssrf" and _fixed_host_prefix(prefix)


def _report_helper(checker, node, reach: _Reach, message: str, place: str) -> None:
    item = reach.item
    checker._report(
        node,
        item.rule_id,
        item.severity,
        message,
        reach.arg,
        reach.label,
        item.kind,
        f"{place} -> {item.sink}",
        item.guard,
    )
