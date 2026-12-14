"""Bounded cross-file Python interprocedural sink propagation (depth <= 2).

Resolves calls from request-handling Python modules into imported project-local
functions and class methods across up to two hops, tracking tainted parameters
into SQLi (SKY-D211), Command Injection (SKY-D212), SSRF (SKY-D216),
SSTI (SKY-D349), and dynamic code execution (SKY-D201/SKY-D202).
"""

from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import cache
from os.path import realpath
from pathlib import Path

from skylos.rules.danger._cross_file_matchers import (
    FuncState,
    SinkHit,
    check_direct_sink,
)
from skylos.rules.danger._cross_file_target import (
    CallScope,
    ResolvedTarget,
    imports_in_scope,
    module_import_map,
    resolve_call_target,
)
from skylos.rules.danger._literal_tables import LiteralTables
from skylos.rules.danger.cfg_taint import _dotted_name, get_module_cfg_taint_engine
from skylos.rules.danger.checked_arguments import CheckedArguments
from skylos.rules.danger.project_imports import project_import_context
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_MAX_HOPS = 2
_METADATA = "metadata"
_SQL_DESTINATIONS = "python_cross_file_sql_destinations"
_PYTHON_SINK_LOCATIONS = "python_cross_file_sink_locations"
_OPERATOR_MARKERS = (
    "os.environ",
    "os.getenv",
    "sys.argv",
    "argparse",
    "click",
    "typer",
    "input(",
)


@dataclass(frozen=True)
class _CallSiteCtx:
    node: ast.Call
    func_name: str
    source_path: Path
    base_ev: dict


def _is_operator_only(sources: list[str]) -> bool:
    if not sources:
        return True
    return all(any(m in label for m in _OPERATOR_MARKERS) for label in sources)


def _function_calls(func):
    stack = list(reversed(func.body))
    while stack:
        node = stack.pop()
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.GeneratorExp,
            ),
        ):
            continue
        if isinstance(node, ast.Call):
            yield node
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _call_dispatches_target(target, call, tables, func, sources):
    if not isinstance(target.func, ast.AsyncFunctionDef):
        return True
    parent = tables.parents.get(call)
    if isinstance(parent, ast.Await):
        return True
    if not isinstance(parent, ast.Call) or call not in parent.args:
        return False
    qualified = _dotted_name(parent.func)
    resolved = sources.resolved_import(func, qualified) if qualified else None
    return resolved in {
        "asyncio.run",
        "asyncio.run_coroutine_threadsafe",
        "asyncio.create_task",
        "asyncio.ensure_future",
        "asyncio.gather",
    }


def _target_param_names(target: ResolvedTarget) -> list[str]:
    params = [a.arg for a in (*target.func.args.posonlyargs, *target.func.args.args)]
    if target.class_name is not None and params and params[0] in {"self", "cls"}:
        return params[1:]
    return params


def _bind_tainted_params(
    target: ResolvedTarget, call: ast.Call, arg_is_tainted
) -> set[str]:
    params = _target_param_names(target)
    tainted_params = {
        params[idx]
        for idx, arg in enumerate(call.args)
        if idx < len(params) and arg_is_tainted(arg)
    }
    valid_kw = set(params) | {a.arg for a in target.func.args.kwonlyargs}
    tainted_params.update(
        kw.arg
        for kw in call.keywords
        if kw.arg in valid_kw and arg_is_tainted(kw.value)
    )
    return tainted_params


def _sink_chain(hit, display):
    return replace(hit, chain=(display, *hit.chain))


class _HelperScan:
    def __init__(self, context):
        self.context = context
        self.file_proofs = {}
        self.function_proofs = {}
        self.taint_flows = {}
        self.checked = {}

    def argument_is_checked(self, caller, rule_id, call, argument, carries_input):
        """``caller`` is ``(tree, path, func)``."""
        tree, path, func = caller
        return self.checks_of(tree, path).proves(
            rule_id, func, call, argument, carries_input
        )

    def checks_of(self, tree, path):
        if tree not in self.checked:
            self.checked[tree] = CheckedArguments(tree, path, self.context.root)
        return self.checked[tree]

    def trace_call(self, caller, target, call, is_tainted, reach):
        """Sinks behind ``call`` that an unchecked argument reaches. A check
        counts only for the rule it answers, so each rule follows the
        arguments that stay open for it."""
        visited, depth = reach
        params = _bind_tainted_params(target, call, is_tainted)
        hits = self.trace_target(target, params, visited, depth)
        kept = []
        for rule_id in dict.fromkeys(hit.rule_id for hit in hits):
            open_params = _bind_tainted_params(
                target,
                call,
                lambda argument, rule=rule_id: is_tainted(argument)
                and not self.argument_is_checked(
                    caller, rule, call, argument, is_tainted
                ),
            )
            if open_params != params:
                rule_hits = self.trace_target(target, open_params, visited, depth)
            else:
                rule_hits = hits
            kept.extend(hit for hit in rule_hits if hit.rule_id == rule_id)
        return kept

    def _file_facts(self, tree, path):
        if tree not in self.file_proofs:
            self.file_proofs[tree] = (
                LiteralTables(tree),
                UntrustedSourceIndex(tree),
                module_import_map(tree, path),
            )
        return self.file_proofs[tree]

    def function_facts(self, tree, path, func):
        if func not in self.function_proofs:
            tables, sources, imports = self._file_facts(tree, path)
            active_imports = imports_in_scope(imports, func, tables)
            self.function_proofs[func] = tables, sources, active_imports
        return self.function_proofs[func]

    def resolve_target(self, path, tree, func, node):
        tables, sources, imports = self.function_facts(tree, path, func)
        scope = CallScope(path, func, imports, tables)
        target = resolve_call_target(self.context, scope, node)
        if target is not None and _call_dispatches_target(
            target, node, tables, func, sources
        ):
            return target
        return None

    def _func_state(self, target, tainted_params):
        key = (target.func, frozenset(tainted_params))
        if key not in self.taint_flows:
            engine = get_module_cfg_taint_engine(
                target.tree, target.path, project_root=self.context.root
            )
            flow = engine.analyze_function_inputs(target.func, tainted_params)
            state = None
            if flow is not None and not engine._is_generator_function(target.func):
                tables, sources, _ = self.function_facts(
                    target.tree, target.path, target.func
                )
                state = FuncState(
                    target.func,
                    tables,
                    sources,
                    flow,
                    target.path,
                    self.context.root,
                    self.context.modules,
                    self.checks_of(target.tree, target.path),
                )
            self.taint_flows[key] = state
        return self.taint_flows[key]

    def trace_target(self, target, tainted_params, visited, depth):
        key = (target.path, target.class_name, target.func.name)
        if not tainted_params or key in visited:
            return []
        state = self._func_state(target, tainted_params)
        if state is None:
            return []
        next_visited = visited | {key}
        hits = []
        for node in _function_calls(target.func):
            if state.flow.is_node_unreachable(node):
                continue
            direct = check_direct_sink(node, state)
            if direct is not None:
                hits.append(_sink_chain(direct, target.display))
            elif depth < _MAX_HOPS:
                hits.extend(self._nested_hits(target, node, state, next_visited, depth))
        return hits

    def _nested_hits(self, target, node, state, visited, depth):
        nested = self.resolve_target(target.path, target.tree, target.func, node)
        if nested is None:
            return []
        hits = self.trace_call(
            (target.tree, target.path, target.func),
            nested,
            node,
            lambda expr: state.tainted(expr, node),
            (visited, depth + 1),
        )
        return [_sink_chain(hit, target.display) for hit in hits]


def _caller_arg_tainted(
    expr: ast.AST, func: ast.AST, sources: UntrustedSourceIndex
) -> dict | None:
    if isinstance(expr, ast.Constant):
        return None
    evidence = sources.evidence(
        func,
        expr,
        sink="cross-file helper call",
        missing_guard="validate or sanitize untrusted input before crossing module boundary",
        evidence_kind="python_cross_file_sink",
    )
    if evidence is None or _is_operator_only(evidence.get("sources", [])):
        return None
    return evidence


def _emit_cross_file_hits(
    site: _CallSiteCtx,
    hits: list[SinkHit],
    seen_hits: set[tuple[int, str]],
    findings: list[dict],
) -> None:
    by_rule = defaultdict(list)
    for hit in hits:
        by_rule[hit.rule_id].append(hit)
    for rule_id, rule_hits in by_rule.items():
        dedup = (site.node.lineno, rule_id)
        if rule_id != "SKY-D211" and dedup in seen_hits:
            continue
        seen_hits.add(dedup)
        hit = rule_hits[0]
        finding = {
            "rule_id": rule_id,
            "severity": hit.severity,
            "message": f"{hit.message} (via {' -> '.join(hit.chain)})",
            "file": str(site.source_path),
            "line": site.node.lineno,
            "col": site.node.col_offset,
            "symbol": site.func_name,
            "security_evidence": {**site.base_ev, "cross_file_chain": list(hit.chain)},
        }
        anchors = list(dict.fromkeys(item.destination for item in rule_hits))
        finding[_METADATA] = {_PYTHON_SINK_LOCATIONS: anchors}
        if rule_id == "SKY-D211":
            finding[_METADATA].update(
                {
                    _SQL_DESTINATIONS: [
                        (item.destination, item.message, item.chain)
                        for item in dict.fromkeys(rule_hits)
                    ],
                }
            )
        findings.append(finding)


def _authoritative_native_sql(finding):
    if finding.get("rule_id") != "SKY-D211":
        return False
    metadata = finding.get(_METADATA) or {}
    return (
        _SQL_DESTINATIONS not in metadata
        and metadata.get("source_status") == "untrusted"
        and not metadata.get("audit_only")
        and bool((metadata.get("security_evidence") or {}).get("source"))
    )


def _native_locations(findings, canonical_file):
    return {
        (canonical_file(item["file"]), item.get("line"), item.get("col"))
        for item in findings
        if _authoritative_native_sql(item)
    }


def _first_uncovered_sink(destinations, native_locations, canonical_file):
    for destination, message, chain in destinations:
        if not destination:
            return message, chain
        file, line, col = destination
        if (canonical_file(file), line, col) not in native_locations:
            return message, chain
    return None


def _without_cross_file_metadata(item):
    metadata = item.get(_METADATA) or {}
    if _SQL_DESTINATIONS not in metadata:
        return item
    remaining = dict(metadata)
    del remaining[_SQL_DESTINATIONS]
    retained = dict(item)
    if remaining:
        retained[_METADATA] = remaining
    else:
        del retained[_METADATA]
    return retained


def strip_python_cross_file_metadata(findings):
    """Remove internal sink anchors from findings excluded before reconciliation."""
    for index, item in enumerate(findings):
        stripped = _without_cross_file_metadata(item)
        metadata = stripped.get(_METADATA) or {}
        if _PYTHON_SINK_LOCATIONS not in metadata:
            findings[index] = stripped
            continue
        remaining = {
            key: value
            for key, value in metadata.items()
            if key != _PYTHON_SINK_LOCATIONS
        }
        findings[index] = {**stripped, _METADATA: remaining}
        if not remaining:
            del findings[index][_METADATA]


def _public_call_finding(item, uncovered):
    message, chain = uncovered
    retained = _without_cross_file_metadata(item)
    retained["message"] = f"{message} (via {' -> '.join(chain)})"
    retained["security_evidence"] = {
        **item.get("security_evidence", {}),
        "cross_file_chain": list(chain),
    }
    return retained


def reconcile_python_cross_file_findings(findings):
    """Keep caller-side SQL evidence only for sinks unresolved by the native scan."""
    if not any(_SQL_DESTINATIONS in (item.get(_METADATA) or {}) for item in findings):
        return findings

    canonical_file = cache(realpath)
    native_locations = _native_locations(findings, canonical_file)
    result = []
    for item in findings:
        metadata = item.get(_METADATA) or {}
        destinations = metadata.get(_SQL_DESTINATIONS)
        if destinations is None:
            result.append(item)
            continue
        uncovered = _first_uncovered_sink(
            destinations, native_locations, canonical_file
        )
        if uncovered is not None:
            result.append(_public_call_finding(item, uncovered))
    return result


def _scan_function_calls(helper_scan, source_path, tree, func, findings):
    seen_hits: set[tuple[int, str]] = set()
    _, sources, _ = helper_scan.function_facts(tree, source_path, func)
    flow = get_module_cfg_taint_engine(
        tree, source_path, project_root=helper_scan.context.root
    ).analyze_function(func)
    for node in _function_calls(func):
        if flow.is_node_unreachable(node):
            continue
        target = helper_scan.resolve_target(source_path, tree, func, node)
        if target is None:
            continue
        evidences: list[dict] = []

        def _is_arg_tainted(arg: ast.AST, call=node, evidence_out=evidences) -> bool:
            fact = flow.expr_fact_at(arg, call)
            if fact is not None and not fact.taint and fact.is_constant_argument():
                return False
            ev = _caller_arg_tainted(arg, func, sources)
            if ev is not None:
                evidence_out.append(ev)
                return True
            return False

        hits = helper_scan.trace_call(
            (tree, source_path, func), target, node, _is_arg_tainted, (frozenset(), 1)
        )
        if not evidences:
            continue
        site = _CallSiteCtx(node, func.name, source_path, evidences[0])
        _emit_cross_file_hits(site, hits, seen_hits, findings)


def _func_may_have_untrusted_input(
    func: ast.FunctionDef | ast.AsyncFunctionDef, sources: UntrustedSourceIndex
) -> bool:
    fn_sources = sources.for_function(func)
    if fn_sources.origins:
        return True
    req_names = fn_sources.request_names
    if not req_names:
        return False
    return any(isinstance(n, ast.Name) and n.id in req_names for n in ast.walk(func))


def scan_cross_file_sinks(
    tree: ast.AST,
    file_path: str | Path,
    findings: list[dict],
    *,
    project_root=None,
) -> None:
    if not isinstance(tree, ast.Module) or not project_root:
        return
    sources = UntrustedSourceIndex(tree)
    source_path = Path(file_path).resolve()
    if not module_import_map(tree, source_path):
        return
    helper_scan = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not _func_may_have_untrusted_input(node, sources):
            continue
        if helper_scan is None:
            context = project_import_context(tree, source_path, project_root)
            if context is None:
                return
            helper_scan = _HelperScan(context)
        _scan_function_calls(helper_scan, source_path, tree, node, findings)
