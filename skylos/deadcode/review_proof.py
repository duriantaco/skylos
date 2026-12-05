"""Bounded, analyzer-owned proof snapshots for reusable dead-code reviews."""

from __future__ import annotations

import hashlib
import json
import os
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.core.review_context import review_config_projection
from skylos.deadcode._reachability_graph import ReferenceGraph
from skylos.deadcode.evidence import CLASSIFICATION_POLICY

PROOF_SCHEMA = "skylos.dead-code-review-proof-v1"
_MAX_SLICE_NODES = 4_096
_MAX_SLICE_EDGES = 16_384
_MAX_SLICE_REFERENCES = 16_384
_MAX_INDEX_ITEMS = 2_000_000


@dataclass(frozen=True)
class DeadCodeReviewProofContext:
    report: Any | None
    root: Path | None
    reverse_edges: Mapping[str, frozenset[str]]
    references_by_node: Mapping[str, tuple[dict[str, Any], ...]]
    incomplete_reason: str | None = None


@dataclass(frozen=True, eq=False)
class _ReverseEdges(Mapping[str, frozenset[str]]):
    direct: Mapping[str, frozenset[str]]
    named: Mapping[str, frozenset[str]]

    def __getitem__(self, target: str) -> frozenset[str]:
        if target in self.direct:
            named = self.named.get(target)
            return self.direct[target] if named is None else self.direct[target] | named
        return self.named[target]

    def __iter__(self) -> Iterator[str]:
        yield from self.direct
        yield from (target for target in self.named if target not in self.direct)

    def __len__(self) -> int:
        return len(self.direct.keys() | self.named.keys())


def _canonical_digest(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _strings(values: Any, *, maximum: int = 1_024) -> list[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    result = sorted({str(value)[:500] for value in values})
    return result[:maximum]


def _mapping(value: Any, *, maximum: int = 1_024) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    result: dict[str, Any] = {}
    for key in sorted(value, key=lambda item: str(item))[:maximum]:
        item = value[key]
        if item is None or isinstance(item, (bool, int, float, str)):
            result[str(key)[:500]] = item if not isinstance(item, str) else item[:2_000]
    return result


def _relative_path(value: Any, root: Path) -> str | None:
    try:
        path = Path(str(value)).resolve(strict=False)
        return path.relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None


def _named_reverse_groups(
    graph: ReferenceGraph,
) -> tuple[dict[str, frozenset[str]] | None, int]:
    owners_by_name: dict[str, set[str]] = defaultdict(set)
    for owner, names in graph.uncertain_name_edges.items():
        for name in names:
            owners_by_name[name].add(str(owner))

    groups: dict[str, frozenset[str]] = {}
    edge_count = 0
    for name, owners in owners_by_name.items():
        targets = graph.name_targets(name)
        shared = frozenset(owners)
        edge_count += len(targets) * len(shared)
        for target in targets:
            key = str(target)
            if key in groups:
                return None, 0
            groups[key] = shared
        if edge_count > _MAX_INDEX_ITEMS:
            break
    return groups, edge_count


def _index_reverse_edges(graph: ReferenceGraph) -> _ReverseEdges | None:
    groups, edge_count = _named_reverse_groups(graph)
    if edge_count > _MAX_INDEX_ITEMS:
        return None
    reverse: dict[str, set[str]] = defaultdict(set)
    edge_count = _add_reverse_edges(reverse, graph.edges.items(), {}, edge_count)
    if edge_count > _MAX_INDEX_ITEMS:
        return None
    # Definition names normally partition targets. A manually built graph can
    # overlap buckets, so count its resolved union once per owner.
    if groups is None:
        uncertain = (
            (owner, graph.uncertain_destinations(owner))
            for owner in graph.iter_uncertain_owners()
        )
        groups = {}
    else:
        uncertain = graph.uncertain_edges.items()
    if _add_reverse_edges(reverse, uncertain, groups, edge_count) > _MAX_INDEX_ITEMS:
        return None
    return _ReverseEdges(
        {target: frozenset(owners) for target, owners in reverse.items()}, groups
    )


def _add_reverse_edges(
    reverse: dict[str, set[str]],
    edges: Iterable[tuple[str, set[str]]],
    covered: Mapping[str, frozenset[str]],
    edge_count: int,
) -> int:
    for owner, destinations in edges:
        owner = str(owner)
        for destination in destinations:
            target = str(destination)
            if owner in covered.get(target, ()):
                continue
            edge_count += 1
            if edge_count > _MAX_INDEX_ITEMS:
                return edge_count
            reverse[target].add(owner)
    return edge_count


def _reference_record(reference: Any, relative: str) -> dict[str, str | None]:
    target = getattr(reference, "target", None)
    owner = getattr(reference, "owner", None)
    # Line movement leaves the ownership and resolution proof unchanged.
    return {
        "file": relative,
        "name": str(getattr(reference, "name", ""))[:500],
        "target": str(target) if target is not None else None,
        "owner": str(owner) if owner is not None else None,
    }


def _index_references(
    graph: ReferenceGraph, root: Path
) -> tuple[dict[str, tuple[dict[str, Any], ...]], str | None]:
    references_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    reference_count = 0
    for (path, _line), references in graph.references.items():
        relative = _relative_path(path, root)
        if relative is None:
            return {}, "invalid_reference_path"
        reference_count += len(references)
        if reference_count > _MAX_INDEX_ITEMS:
            return {}, "proof_reference_index_limit_exceeded"
        for reference in references:
            record = _reference_record(reference, relative)
            for node in {record["target"], record["owner"]} - {None}:
                references_by_node[str(node)].append(record)
    return {key: tuple(value) for key, value in references_by_node.items()}, None


def prepare_dead_code_review_proofs(analyzer: Any) -> DeadCodeReviewProofContext:
    """Index shared graph inputs once for all findings in an analysis."""
    report = getattr(analyzer, "_python_reachability_report", None)
    if report is None:
        return DeadCodeReviewProofContext(None, None, {}, {})
    try:
        root = Path(report.project_root).resolve()
    except (OSError, RuntimeError, ValueError):
        return DeadCodeReviewProofContext(
            report, None, {}, {}, "invalid_project_root"
        )

    reverse = _index_reverse_edges(report.graph)
    if reverse is None:
        return DeadCodeReviewProofContext(
            report, root, {}, {}, "proof_graph_limit_exceeded"
        )

    references_by_node, reason = _index_references(report.graph, root)
    if reason:
        return DeadCodeReviewProofContext(report, root, {}, {}, reason)

    return DeadCodeReviewProofContext(
        report=report,
        root=root,
        reverse_edges=reverse,
        references_by_node=references_by_node,
    )


def _inbound_slice(
    context: DeadCodeReviewProofContext, target: str
) -> tuple[set[str], bool]:
    expanded: set[frozenset[str]] = set()
    nodes = {target}
    pending = deque([target])
    while pending:
        destination = pending.popleft()
        for owners in _reverse_owner_groups(context.reverse_edges, destination):
            if not owners or owners in expanded:
                continue
            if len(owners) > _MAX_SLICE_NODES:
                return set(), False
            expanded.add(owners)
            unseen = owners.difference(nodes)
            nodes.update(unseen)
            if len(nodes) > _MAX_SLICE_NODES:
                return set(), False
            pending.extend(unseen)
    return nodes, True


def _reverse_owner_groups(
    reverse: Mapping[str, frozenset[str]], destination: str
) -> tuple[frozenset[str] | None, ...]:
    if isinstance(reverse, _ReverseEdges):
        return reverse.direct.get(destination), reverse.named.get(destination)
    return (reverse.get(destination),)


def _edge_records(edge_map: Any, nodes: set[str]) -> list[list[str]] | None:
    return _edge_records_from(lambda owner: edge_map.get(owner, ()), nodes)


def _edge_records_from(
    destinations: Callable[[str], Iterable[str]], nodes: set[str]
) -> list[list[str]] | None:
    records: list[list[str]] = []
    for owner in sorted(nodes):
        for destination in sorted(destinations(owner)):
            if destination not in nodes:
                continue
            records.append([owner, str(destination)])
            if len(records) > _MAX_SLICE_EDGES:
                return None
    return records


def _uncertain_edge_records(
    graph: ReferenceGraph, nodes: set[str]
) -> list[list[str]] | None:
    targets_by_name: dict[str, frozenset[str]] = {}

    def destinations(owner: str) -> set[str]:
        targets = nodes.intersection(graph.uncertain_edges.get(owner, ()))
        for name in graph.uncertain_name_edges.get(owner, ()):
            if name not in targets_by_name:
                targets_by_name[name] = graph.name_targets(name).intersection(nodes)
            targets.update(targets_by_name[name])
        return targets

    return _edge_records_from(destinations, nodes)


def _reference_records(
    context: DeadCodeReviewProofContext, nodes: set[str]
) -> list[dict[str, Any]] | None:
    unique: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for node in nodes:
        for record in context.references_by_node.get(node, ()):
            key = (
                record["file"],
                record["name"],
                record["target"] or "",
                record["owner"] or "",
            )
            unique[key] = record
            if len(unique) > _MAX_SLICE_REFERENCES:
                return None
    records = list(unique.values())
    records.sort(
        key=lambda item: (
            item["file"],
            item["name"],
            item["target"] or "",
            item["owner"] or "",
        )
    )
    return records


def build_dead_code_review_proof(
    analyzer: Any,
    key: str,
    definition: Any,
    evidence_entry: Mapping[str, Any] | None,
    *,
    threshold: int,
    context: DeadCodeReviewProofContext | None = None,
    review_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Snapshot the exact Python graph facts used for one reported symbol.

    Unsupported languages or incomplete graphs receive ``complete: false``;
    the review layer can then use a conservative repository fallback or refuse
    to persist the decision.
    """
    context = context or prepare_dead_code_review_proofs(analyzer)
    report = context.report
    suffix = Path(str(getattr(definition, "filename", ""))).suffix.lower()
    reasons: list[str] = []
    if suffix not in {".py", ".pyi", ".pyw"}:
        reasons.append("language_has_no_review_proof_slice")
    if report is None:
        reasons.append("python_reachability_unavailable")
    elif context.incomplete_reason:
        reasons.append(context.incomplete_reason)
    elif not bool(getattr(report, "complete", False)):
        reasons.extend(
            str(reason)[:500]
            for reason in getattr(report, "incomplete_reasons", ())
        )
    elif key not in getattr(report.index, "candidates", {}):
        reasons.append("definition_not_in_reachability_graph")
    if reasons:
        return {
            "schema": PROOF_SCHEMA,
            "complete": False,
            "reasons": sorted(set(reasons)),
        }

    nodes, bounded = _inbound_slice(context, key)
    proven_edges = _edge_records(report.graph.edges, nodes) if bounded else None
    uncertain_edges = _uncertain_edge_records(report.graph, nodes) if bounded else None
    root = context.root
    references = _reference_records(context, nodes) if bounded else None
    if (
        not bounded
        or root is None
        or proven_edges is None
        or uncertain_edges is None
        or references is None
    ):
        return {
            "schema": PROOF_SCHEMA,
            "complete": False,
            "reasons": ["proof_slice_limit_exceeded"],
        }

    decision = evidence_entry.get("decision") if isinstance(evidence_entry, Mapping) else None
    analysis_scope = getattr(analyzer, "_analysis_scope", None)
    normalized_scope: dict[str, Any] = {}
    if isinstance(analysis_scope, Mapping):
        scan_path = _relative_path(analysis_scope.get("scan_path"), root)
        normalized_scope = {
            "kind": str(analysis_scope.get("kind") or "")[:120],
            "scan_path": scan_path,
            "complete_repository": bool(
                analysis_scope.get("complete_repository", False)
            ),
            "changed_files_only": bool(
                analysis_scope.get("changed_files_only", False)
            ),
            "excluded_folders": _strings(
                analysis_scope.get("excluded_folders", ())
            ),
        }
    try:
        dead_code_config = review_config_projection(
            dict(review_config) if isinstance(review_config, Mapping) else {},
            "dead_code",
        )
    except (MemoryError, RecursionError, TypeError, ValueError):
        return {
            "schema": PROOF_SCHEMA,
            "complete": False,
            "reasons": ["review_config_not_canonical"],
        }

    payload = {
        "schema": PROOF_SCHEMA,
        "policy": CLASSIFICATION_POLICY,
        "definition": {
            "key": str(key),
            "name": str(getattr(definition, "name", "")),
            "kind": str(getattr(definition, "type", "")),
            "file": _relative_path(getattr(definition, "filename", ""), root),
            "references": int(getattr(definition, "references", 0) or 0),
            "exported": bool(getattr(definition, "is_exported", False)),
            "confidence": int(getattr(definition, "confidence", 0) or 0),
            "threshold": int(threshold),
            "calls": _strings(getattr(definition, "calls", ())),
            "called_by": _strings(getattr(definition, "called_by", ())),
            "decorators": _strings(getattr(definition, "decorators", ())),
            "heuristic_refs": _mapping(
                getattr(definition, "heuristic_refs", {})
            ),
            "dynamic_signals": _strings(
                getattr(definition, "dynamic_signals", ())
            ),
            "framework_signals": _strings(
                getattr(definition, "framework_signals", ())
            ),
            "uncertainty": _strings(
                getattr(definition, "why_confidence_reduced", ())
            ),
        },
        "decision": decision if isinstance(decision, Mapping) else {},
        "analysis": {
            "scope": normalized_scope,
            "config": dead_code_config,
            "dead_code_liveness": str(
                os.environ.get("SKYLOS_DEAD_CODE_LIVENESS", "1")
            )[:40],
        },
        "graph": {
            "nodes": sorted(nodes),
            "proven_edges": proven_edges,
            "uncertain_edges": uncertain_edges,
            "roots": sorted(nodes.intersection(report.graph.roots)),
            "uncertain_roots": sorted(
                nodes.intersection(report.graph.uncertain_roots)
            ),
            "opaque_owners": sorted(nodes.intersection(report.graph.opaque_owners)),
            "reachable": sorted(nodes.intersection(report.reachable_keys)),
            "proven_reachable": sorted(
                nodes.intersection(report.proven_reachable_keys)
            ),
            "protected": sorted(nodes.intersection(report.protected_keys)),
            "protected_callbacks": sorted(
                nodes.intersection(report.protected_callback_keys)
            ),
            "unreachable": sorted(nodes.intersection(report.unreachable_keys)),
            "references": references,
        },
    }
    try:
        digest = _canonical_digest(payload)
    except (MemoryError, RecursionError, TypeError, ValueError):
        return {
            "schema": PROOF_SCHEMA,
            "complete": False,
            "reasons": ["proof_payload_not_canonical"],
        }
    return {"schema": PROOF_SCHEMA, "complete": True, "digest": digest}
