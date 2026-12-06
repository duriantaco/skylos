from __future__ import annotations

import functools
from pathlib import Path


REPORTABLE_DEAD_CODE_CLASSIFICATIONS = {
    "dead",
    "likely_dead",
    "validated_dead",
}


def _primary_path(path):
    if not isinstance(path, (list, tuple)):
        return path

    for item in path:
        return item

    return "."


def _sorted_values(values):
    if not values:
        return []
    return sorted(values)


def dead_code_search_facts(analyzer, path, files_searched=None):
    from skylos.deadcode.evidence import SearchFacts

    return SearchFacts(
        analyzer.defs,
        project_root=_evidence_root(analyzer, path),
        files_searched=files_searched,
        explicit_all_files=getattr(analyzer, "_explicit_all_exports_by_file", None),
    )


def _evidence_root(analyzer, path):
    evidence_root = getattr(analyzer, "_project_root", None)
    if evidence_root is None:
        evidence_root = Path(_primary_path(path))
        if evidence_root.is_file():
            evidence_root = evidence_root.parent
    return evidence_root


def dead_code_evidence(
    analyzer,
    path,
    pyproject_entrypoint_qnames,
    threshold=None,
    search=None,
):
    evidence_root = _evidence_root(analyzer, path)

    from skylos.deadcode.evidence import (
        EvidenceEvent,
        EvidenceKind,
        SymbolKey,
        build_dead_code_evidence,
    )

    ledger = build_dead_code_evidence(
        analyzer.defs,
        project_root=evidence_root,
        pyproject_entrypoint_qnames=pyproject_entrypoint_qnames,
        threshold=threshold,
        search=search,
    )
    for finding in getattr(analyzer, "_grep_verify_incomplete_candidates", ()):
        ledger.add(
            SymbolKey.from_finding(finding),
            EvidenceEvent(
                kind=EvidenceKind.UNCERTAINTY,
                reason="grep verification did not complete",
                source="grep_verify",
            ),
        )
    return ledger, ledger.to_dict(
        evidence_root,
        definitions=analyzer.defs,
        threshold=threshold,
    )


class _NamedEvidence:
    """Evidence entries sharing one qualified name, indexed by source location."""

    __slots__ = ("entries", "_exact", "_relative")

    def __init__(self):
        self.entries = []
        self._exact = None
        self._relative = None

    def _index(self):
        self._exact = {}
        self._relative = {}
        for entry in self.entries:
            entry_path = _normalized_file(entry.get("file"))
            if not entry_path:
                continue
            location = (
                entry_path,
                entry.get("line", 0) or 0,
                str(entry.get("kind", "")),
            )
            self._exact.setdefault(location, []).append(entry)
            if not Path(entry_path).is_absolute():
                self._relative.setdefault(location, []).append(entry)

    def located(self, definition_file, line, kind):
        """Entries naming ``definition_file`` (or a relative suffix of it) at ``line`` with ``kind``."""
        if not definition_file:
            return []
        if self._exact is None:
            self._index()
        found = list(self._exact.get((definition_file, line, kind), ()))
        slash = definition_file.find("/")
        while slash != -1:
            found.extend(
                self._relative.get((definition_file[slash + 1 :], line, kind), ())
            )
            slash = definition_file.find("/", slash + 1)
        return found


def _names_definition_file(entry, definition_file) -> bool:
    entry_path = _normalized_file(entry.get("file"))
    if not entry_path or not definition_file:
        return False
    if entry_path == definition_file:
        return True
    return not Path(entry_path).is_absolute() and definition_file.endswith(
        "/" + entry_path
    )


def _evidence_by_name(dead_code_evidence_payload):
    by_name = {}
    for entry in dead_code_evidence_payload.get("symbols", []):
        group = by_name.get(entry["qualified_name"])
        if group is None:
            group = by_name[entry["qualified_name"]] = _NamedEvidence()
        group.entries.append(entry)
    return by_name


def _evidence_for_definition(evidence_by_name, definition):
    group = evidence_by_name.get(getattr(definition, "name", ""))
    if group is None:
        return None
    candidates = group.entries

    definition_file = _normalized_file(getattr(definition, "filename", ""))
    definition_line = getattr(definition, "line", 0) or 0
    definition_kind = str(getattr(definition, "type", ""))

    if len(candidates) == 1:
        entry = candidates[0]
        if entry.get("file") and not _names_definition_file(entry, definition_file):
            return None
        if entry.get("kind") and str(entry["kind"]) != definition_kind:
            return None
        if entry.get("line") and definition_line and entry["line"] != definition_line:
            return None
        return entry

    exact_matches = group.located(definition_file, definition_line, definition_kind)
    if len(exact_matches) == 1:
        return exact_matches[0]
    return None


@functools.lru_cache(maxsize=8192)
def _normalized_file_text(value: str) -> str:
    return Path(value).as_posix().removeprefix("./")


def _normalized_file(value):
    return _normalized_file_text(str(value or ""))


def _attach_evidence(target: dict, definition, evidence_by_name) -> None:
    entry = _evidence_for_definition(evidence_by_name, definition)
    if not entry:
        return
    _attach_evidence_entry(target, entry)


def _attach_reported_candidate_evidence(target: dict, definition, thr, search) -> None:
    if "dead_code_classification" in target:
        return
    from skylos.deadcode.evidence import build_reported_candidate_evidence

    _attach_evidence_entry(
        target,
        build_reported_candidate_evidence(definition, threshold=thr, search=search),
    )


def _attach_evidence_entry(target: dict, entry) -> None:
    target["dead_code_classification"] = entry["classification"]
    target["dead_code_evidence"] = list(entry.get("evidence") or [])
    decision = entry.get("decision") or {}
    if isinstance(decision, dict):
        target["dead_code_decision"] = dict(decision)
        target["dead_code_reason"] = decision.get("primary_reason")
        target["dead_code_reason_tags"] = list(decision.get("reason_tags") or [])


def _candidate_disposition(definition, thr, evidence_by_name):
    if not _is_dead_definition(definition, thr):
        return None

    entry = _evidence_for_definition(evidence_by_name, definition)
    if not isinstance(entry, dict):
        return "reported"

    classification = str(entry.get("classification") or "")
    if classification == "alive":
        return "rescued"
    if classification == "uncertain":
        return "abstained"
    if classification in REPORTABLE_DEAD_CODE_CLASSIFICATIONS:
        return "reported"

    # Unknown evidence states must not become destructive dead-code findings.
    return "abstained"


def _is_dead_definition(definition, thr):
    if definition.references != 0:
        return False
    if definition.is_exported:
        return False
    if definition.confidence <= 0:
        return False
    return definition.confidence >= thr


def _class_key_by_name_file(analyzer):
    by_name_file = {}
    for key, definition in analyzer.defs.items():
        if definition.type not in ("class", "type"):
            continue
        filename = str(Path(definition.filename).resolve())
        by_name_file[(definition.name, filename)] = key
    return by_name_file


def _method_owner_key(definition, class_keys):
    if definition.type != "method":
        return None
    if "." not in definition.name:
        return None
    owner = definition.name.rsplit(".", 1)[0]
    filename = str(Path(definition.filename).resolve())
    return class_keys.get((owner, filename))


def unused_definitions(analyzer, thr, dead_code_evidence_payload):
    reported, _, _ = dead_code_candidate_decisions(
        analyzer,
        thr,
        dead_code_evidence_payload,
    )
    return reported


def dead_code_candidate_decisions(
    analyzer,
    thr,
    dead_code_evidence_payload,
    *,
    review_config=None,
    include_review_proofs=False,
    search=None,
):
    from skylos.deadcode.review_proof import prepare_dead_code_review_proofs

    evidence_by_name = _evidence_by_name(dead_code_evidence_payload)
    review_proof_context = (
        prepare_dead_code_review_proofs(analyzer) if include_review_proofs else None
    )
    scoped_keys = getattr(analyzer, "_dead_code_scope_keys", None)
    dispositions = {}
    for key, definition in analyzer.defs.items():
        if scoped_keys is not None and key not in scoped_keys:
            dispositions[key] = None
            continue
        dispositions[key] = _candidate_disposition(
            definition,
            thr,
            evidence_by_name,
        )

    reported = []
    rescued = []
    abstained = []
    reported_classes = {
        key
        for key, definition in analyzer.defs.items()
        if definition.type in ("class", "type") and dispositions.get(key) == "reported"
    }
    class_keys = _class_key_by_name_file(analyzer)
    for key, definition in analyzer.defs.items():
        disposition = dispositions.get(key)
        if disposition is None:
            continue
        owner_key = _method_owner_key(definition, class_keys)
        if disposition == "reported" and owner_key in reported_classes:
            continue
        item = definition.to_dict()
        if disposition == "reported":
            review_file_configs = getattr(analyzer, "_review_file_configs", None)
            if isinstance(review_file_configs, dict):
                try:
                    definition_path = str(Path(definition.filename).resolve())
                except (OSError, RuntimeError, ValueError):
                    item["_analysis_worker_config"] = "invalid"
                else:
                    item["_analysis_worker_config"] = review_file_configs.get(
                        definition_path,
                        "invalid",
                    )
        _attach_evidence(item, definition, evidence_by_name)
        if disposition == "reported":
            _attach_reported_candidate_evidence(item, definition, thr, search)
        item["dead_code_disposition"] = disposition
        if disposition == "reported" and include_review_proofs:
            from skylos.deadcode.review_proof import build_dead_code_review_proof

            item["dead_code_review_proof"] = build_dead_code_review_proof(
                analyzer,
                key,
                definition,
                _evidence_for_definition(evidence_by_name, definition),
                threshold=thr,
                context=review_proof_context,
                review_config=review_config,
            )
            reported.append(item)
        elif disposition == "reported":
            reported.append(item)
        elif disposition == "rescued":
            rescued.append(item)
        else:
            abstained.append(item)
    return reported, rescued, abstained


def _definition_loc(definition):
    node = getattr(definition, "node", None)
    if node is None:
        return 1
    start = getattr(node, "lineno", None)
    end = getattr(node, "end_lineno", None)
    if start is None or end is None:
        return 1
    return max(1, end - start + 1)


def _context_entry(definition, thr, evidence_by_name):
    entry = {
        "name": definition.name,
        "file": str(definition.filename),
        "line": definition.line,
        "type": definition.type,
        "loc": _definition_loc(definition),
        "complexity": getattr(definition, "complexity", 1),
        "calls": _sorted_values(definition.calls),
        "called_by": _sorted_values(definition.called_by),
        "dead": _is_dead_definition(definition, thr),
    }
    _attach_evidence(entry, definition, evidence_by_name)
    return entry


def definition_context(analyzer, thr, dead_code_evidence_payload):
    evidence_by_name = _evidence_by_name(dead_code_evidence_payload)
    context = {}
    for name, definition in analyzer.defs.items():
        module_value = definition.type in {"variable", "constant"} and Path(
            definition.filename
        ).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
        if definition.type not in ("class", "function", "method") and not module_value:
            continue
        if name.startswith("_"):
            continue
        context[name] = _context_entry(definition, thr, evidence_by_name)
    return context


def whitelisted_definitions(analyzer, all_suppressed):
    whitelisted = []
    for definition in analyzer.defs.values():
        reason = getattr(definition, "skip_reason", None)
        if not reason:
            continue
        entry = _whitelist_entry(definition)
        whitelisted.append(entry)
        if reason == "inline ignore comment":
            all_suppressed.append(entry)
    return whitelisted


def _whitelist_entry(definition):
    return {
        "name": definition.simple_name,
        "file": str(definition.filename),
        "line": definition.line,
        "reason": definition.skip_reason,
        "category": "dead_code",
        "suppression_code": getattr(definition, "suppression_code", None),
        "folder_role": getattr(definition, "folder_role", None),
    }
