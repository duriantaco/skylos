from __future__ import annotations

import concurrent.futures
import json as _json
import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from skylos.core.grep_search_state import (
    MAX_EVIDENCE_LINES_PER_STRATEGY,
    GrepSearchResults,
    UNCLASSIFIED_STRATEGY,
    track_grep_evidence_limits,
)
from skylos.core.grep_verify_common import (
    GrepRequest,
    _GrepDeadlineExceeded,
    _GrepEvidence,
    _GrepExecutionIncomplete,
    _grep_line_content,
    _grep_line_number,
    _grep_line_path,
    _grep_paths_equal,
    _run_grep,
    detect_language,
    execute_grep_batch,
    filter_grep_results,
    grep_execution_deadline,
    is_definition_line,
    is_substring_match,
    module_candidates,
    parameter_owner_name,
    record_grep_requests,
    replay_grep_results,
    repo_relative_path,
    source_globs_for_language,
)
from skylos.core.grep_verify_language_strategies import (
    _deterministic_suppress_multilang,
    _run_go_strategies,
    _run_java_strategies,
    _run_rust_strategies,
    _run_ts_strategies,
)
from skylos.core.grep_verify_parallel import parallel_multi_strategy_search_impl
from skylos.core.python_local_bindings import local_binding_span
from skylos.core.grep_verify_python_strategy import (
    multi_strategy_search as _multi_strategy_search_impl,
)
from skylos.core.grep_verify_strategies import (
    _DEFAULT_GREP_WORKERS,
    _MAX_RESULTS_PER_STRATEGY,
    _STRONG_ALIVE_STRATEGIES,
)
from skylos.core.grep_verify_ts_strategies import ts_evidence_outside_dead_branch

logger = logging.getLogger(__name__)

GrepEvidenceFilter = Callable[[dict, dict[str, list[str]]], dict[str, list[str]]]

__all__ = [
    "_STRONG_ALIVE_STRATEGIES",
    "GrepStrategy",
    "GrepVerdict",
    "GrepVerificationResult",
    "_cached_group_results",
    "_deterministic_suppress_multilang",
    "_run_go_strategies",
    "_run_grep",
    "_run_java_strategies",
    "_run_rust_strategies",
    "_run_ts_strategies",
    "detect_language",
    "filter_grep_results",
    "grep_verify_findings",
    "is_definition_line",
    "is_substring_match",
    "module_candidates",
    "multi_strategy_search",
    "parallel_multi_strategy_search",
    "parameter_owner_name",
    "repo_relative_path",
    "source_globs_for_language",
]


@dataclass
class GrepVerdict:
    alive: bool
    suppression_code: str | None = None
    rationale: str = ""
    evidence: list[str] = field(default_factory=list)


class GrepVerificationResult(dict[str, GrepVerdict]):
    """Verdicts plus whether every candidate was safely verified.

    This remains a ``dict`` so existing callers can keep using membership,
    indexing, and equality without an API migration. When verification stops
    early, the dict still holds the verdicts of every candidate whose
    verification finished, and ``verified_keys`` names those candidates (alive
    or not); any other candidate was not verified. Callers that need every
    candidate verified must check ``complete``.
    """

    def __init__(
        self,
        verdicts: dict[str, GrepVerdict] | None = None,
        *,
        candidate_count: int,
        verified_count: int,
        time_budget: float,
        incomplete_reason: str | None = None,
        verified_keys=None,
    ) -> None:
        super().__init__(verdicts or {})
        self.candidate_count = candidate_count
        self.verified_count = verified_count
        self.time_budget = time_budget
        self.incomplete_reason = incomplete_reason
        self.complete = incomplete_reason is None
        self.budget_exhausted = incomplete_reason == "budget_exhausted"
        self.verified_keys = frozenset(verified_keys or ())


@dataclass
class GrepStrategy:
    name: str
    build_pattern: Callable[..., str | list[str]]
    include_globs: list[str] = field(default_factory=list)
    is_strong: bool = False
    languages: list[str] = field(default_factory=lambda: ["python"])
    use_regex: bool = True
    fixed_string: bool = False
    filter_definitions: bool = True
    result_key: str = ""

    @property
    def key(self) -> str:
        return self.result_key or self.name


@dataclass(frozen=True, slots=True)
class _PendingBatchFinding:
    finding: dict
    group_name: str
    requests: tuple[GrepRequest, ...]


_GREP_VERIFY_CACHE_VERSION = "v20"
_GREP_FINDING_BATCH_SIZE = 32
_GREP_CACHE_MAX_STRATEGIES = 64
_GREP_CACHE_MAX_EVIDENCE_CHARS = 1_000_000


class _FileHashMemo:
    __slots__ = ("_lock", "_hashes")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hashes: dict[tuple[str, int, int, int, int], str] = {}

    def get_hash(self, file_path: str) -> str:
        if not file_path:
            return ""
        from skylos.core.grep_cache import file_content_hash as _fch

        try:
            st = os.stat(file_path)
            stat_key = (
                os.path.realpath(file_path),
                st.st_ino,
                st.st_mtime_ns,
                st.st_ctime_ns,
                st.st_size,
            )
        except OSError:
            return _fch(file_path)
        with self._lock:
            cached = self._hashes.get(stat_key)
            if cached is not None:
                return cached
        digest = _fch(file_path)
        with self._lock:
            self._hashes[stat_key] = digest
        return digest


_ACTIVE_FILE_HASH_MEMO: ContextVar[_FileHashMemo | None] = ContextVar(
    "active_file_hash_memo", default=None
)

_DETERMINISTIC_RULES: list[tuple[str, str, str]] = [
    ("method_calls", "real_method_call", "Direct method-call usage found via grep"),
    ("imports", "imported_elsewhere", "Symbol is imported elsewhere in the project"),
    ("string_dispatch", "dynamic_dispatch", "Dynamic dispatch references this symbol"),
    ("qualified_references", "qualified_reference", "Qualified reference found"),
    ("test_references", "test_reference", "Tests reference this symbol"),
    ("config_references", "config_reference", "Referenced in config files"),
    ("cast_protocol", "protocol_required", "Cast to protocol type requires this"),
    (
        "ts_imports",
        "ts_imported",
        "TypeScript/JavaScript import references this symbol",
    ),
    ("ts_require", "ts_required", "CommonJS require references this symbol"),
    ("ts_jsx_usage", "ts_jsx_usage", "JSX element usage found via grep"),
    ("ts_barrel_export", "ts_barrel_export", "Re-exported in a barrel export"),
    ("ts_decorator", "ts_decorator", "Decorator usage found via grep"),
    ("ts_implements", "ts_implements", "Implemented by a class via grep"),
]


def _cached_group_results(
    cache: Any,
    group_name: str,
    finding: dict,
    search_fn: Callable[[], dict[str, list[str]]],
) -> dict[str, list[str]]:
    cached = _load_cached_group_results(cache, group_name, finding)
    if cached is not None:
        return cached
    results = search_fn()
    _store_cached_group_results(cache, group_name, finding, results)
    return results


def _cache_finding_file_key(cache: Any, finding_file: str) -> str:
    if not finding_file:
        return ""
    raw = Path(finding_file)
    try:
        resolved = raw.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        resolved = raw
    root = getattr(cache, "repository_root", None)
    if isinstance(root, Path):
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            pass
    return resolved.as_posix()


def _cache_search_scope(finding_file: str) -> str:
    return "file_local" if _is_file_local_ts_js_file(finding_file) else "repo"


_CACHED_FACTS = (
    "attribute_reads_resolved",
    "module_scoped_name",
    "private_method_stays_in_project",
    "closed_module_function",
)


def _cached_facts_suffix(finding: dict) -> str:
    facts = (fact for fact in _CACHED_FACTS if finding.get(fact))
    return "".join(f":{fact.replace('_', '-')}" for fact in facts)


def _cache_key(cache: Any, group_name: str, finding: dict) -> str | None:
    if cache is None or not group_name:
        return None

    repository_fingerprint = getattr(cache, "repository_fingerprint", None)
    if not isinstance(repository_fingerprint, str) or not repository_fingerprint:
        return None

    simple_name = finding.get("simple_name", finding.get("name", ""))
    finding_file = str(finding.get("file", "") or "")
    memo = _ACTIVE_FILE_HASH_MEMO.get()
    if memo is not None:
        content_hash = memo.get_hash(finding_file)
    else:
        from skylos.core.grep_cache import file_content_hash as _fch

        content_hash = _fch(finding_file) if finding_file else ""
    file_key = _cache_finding_file_key(cache, finding_file)
    line_num = finding.get("line", "")
    search_scope = _cache_search_scope(finding_file)
    key = (
        f"{_GREP_VERIFY_CACHE_VERSION}:group:{group_name}:"
        f"{simple_name}:{finding.get('full_name', '')}:"
        f"{finding.get('type', '')}:{content_hash}:"
        f"file:{_json.dumps(file_key)}:line:{line_num}:scope:{search_scope}:"
        f"repo:{repository_fingerprint}"
    )
    return key + _cached_facts_suffix(finding)


def _load_cached_group_results(
    cache: Any, group_name: str, finding: dict
) -> dict[str, list[str]] | None:
    cache_key = _cache_key(cache, group_name, finding)
    if cache_key is None:
        return None
    cached = cache.get(cache_key)
    if cached is None:
        return None
    try:
        decoded = _json.loads(cached[0]) if cached else {}
    except (_json.JSONDecodeError, TypeError, ValueError) as exc:
        logger.debug("Ignoring invalid grep verification cache entry: %s", exc)
        return None

    if not isinstance(decoded, dict):
        return None
    truncated = decoded.get("truncated_strategies")
    if (
        not isinstance(truncated, list)
        or len(truncated) > _GREP_CACHE_MAX_STRATEGIES
        or not all(isinstance(name, str) for name in truncated)
    ):
        return None
    evidence = _normalize_cached_group_results(decoded.get("evidence"))
    if evidence is None:
        return None
    return GrepSearchResults(evidence, truncated_strategies=frozenset(truncated))


def _normalize_cached_group_results(
    decoded: object,
) -> dict[str, list[str]] | None:
    if not isinstance(decoded, dict) or len(decoded) > _GREP_CACHE_MAX_STRATEGIES:
        logger.debug("Ignoring invalid grep verification cache result shape")
        return None

    normalized: dict[str, list[str]] = {}
    evidence_chars = 0
    for strategy, lines in decoded.items():
        if (
            not isinstance(strategy, str)
            or not isinstance(lines, list)
            or len(lines) > MAX_EVIDENCE_LINES_PER_STRATEGY
            or not all(isinstance(line, str) for line in lines)
        ):
            logger.debug("Ignoring invalid grep verification cache strategy")
            return None
        evidence_chars += sum(len(line) for line in lines)
        if evidence_chars > _GREP_CACHE_MAX_EVIDENCE_CHARS:
            logger.debug("Ignoring oversized grep verification cache evidence")
            return None
        normalized[strategy] = lines
    return normalized


def _store_cached_group_results(
    cache: Any,
    group_name: str,
    finding: dict,
    results: dict[str, list[str]],
) -> None:
    normalized = _normalize_cached_group_results(results)
    if normalized is None:
        return
    if any(
        isinstance(line, _GrepEvidence) and ":" in line.path
        for lines in normalized.values()
        for line in lines
    ):
        logger.debug("Skipping cache entry with an ambiguous legacy evidence path")
        return
    cache_key = _cache_key(cache, group_name, finding)
    if cache_key is None:
        return
    try:
        payload = {
            "evidence": normalized,
            "truncated_strategies": sorted(
                getattr(results, "truncated_strategies", ())
            ),
        }
        cache.put(cache_key, [_json.dumps(payload)])
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        logger.debug("Failed to write grep verification cache entry: %s", exc)


def _finding_simple_name(finding: dict) -> str:
    return finding.get("simple_name", finding.get("name", ""))


def _finding_verdict_key(finding: dict) -> str:
    # Search strategies retain full_name; this key only routes the verdict.
    return finding.get("_verification_key") or finding.get(
        "full_name", finding.get("name", "")
    )


def _finding_language(finding: dict) -> str:
    return detect_language(finding.get("file", ""))


_LANGUAGE_SEARCH_STRATEGIES: dict[
    str, Callable[[dict, str, int], dict[str, list[str]]]
] = {
    "typescript": _run_ts_strategies,
    "go": _run_go_strategies,
    "java": _run_java_strategies,
    "rust": _run_rust_strategies,
}


def multi_strategy_search(
    finding: dict,
    project_root: str,
    *,
    max_per_strategy: int = _MAX_RESULTS_PER_STRATEGY,
    early_exit_threshold: int = 5,
    stop_after_strong_evidence: bool = True,
) -> dict[str, list[str]]:
    lang = _finding_language(finding)
    strategy = _LANGUAGE_SEARCH_STRATEGIES.get(lang)
    if strategy is not None:
        return strategy(finding, project_root, max_per_strategy)
    if lang != "python":
        return {}
    return _multi_strategy_search_impl(
        finding,
        project_root,
        max_per_strategy=max_per_strategy,
        early_exit_threshold=early_exit_threshold,
        stop_after_strong_evidence=stop_after_strong_evidence,
    )


def parallel_multi_strategy_search(
    finding: dict,
    project_root: str,
    *,
    max_per_strategy: int = _MAX_RESULTS_PER_STRATEGY,
    early_exit_threshold: int = 5,
    max_workers: int = _DEFAULT_GREP_WORKERS,
    cache: Any = None,
) -> dict[str, list[str]]:
    return parallel_multi_strategy_search_impl(
        finding,
        project_root,
        cached_group_results=_cached_group_results,
        multi_strategy_search_fn=multi_strategy_search,
        logger=logger,
        max_per_strategy=max_per_strategy,
        early_exit_threshold=early_exit_threshold,
        max_workers=max_workers,
        cache=cache,
    )


def _apply_deterministic_rules(
    search_results: dict[str, list[str]],
    finding: dict,
    evidence_filter: GrepEvidenceFilter | None = None,
) -> GrepVerdict | None:
    search_results = _filter_evidence(finding, search_results, evidence_filter)
    refs = search_results.get("references", [])
    if refs:
        simple_name = finding.get("simple_name", "")
        filtered = (
            [r for r in refs if not is_substring_match(r, simple_name)]
            if simple_name
            else refs
        )
        if filtered:
            return GrepVerdict(
                alive=True,
                suppression_code="grep_reference",
                rationale="Grep found usage references in the project",
                evidence=filtered[:3],
            )

    if search_results.get("exported_in_all") and search_results.get("imports"):
        return GrepVerdict(
            alive=True,
            suppression_code="exported_in_all",
            rationale="Exported in __all__ and imported elsewhere",
            evidence=(
                search_results["exported_in_all"][:2] + search_results["imports"][:1]
            ),
        )

    for strategy_key, code, rationale in _DETERMINISTIC_RULES:
        if search_results.get(strategy_key):
            return GrepVerdict(
                alive=True,
                suppression_code=code,
                rationale=rationale,
                evidence=search_results[strategy_key][:3],
            )

    decision_strategies = {"references", UNCLASSIFIED_STRATEGY} | {
        key for key, _code, _rationale in _DETERMINISTIC_RULES
    }
    if decision_strategies.intersection(
        getattr(search_results, "truncated_strategies", ())
    ):
        raise _GrepExecutionIncomplete(
            "Grep evidence was truncated before verification"
        )
    return None


def _filter_language_evidence(
    finding: dict, results: dict[str, list[str]]
) -> dict[str, list[str]]:
    lang = _finding_language(finding)
    if lang in {"python", "typescript"}:
        return results
    allowed_suffixes = frozenset(
        glob[1:].lower()
        for glob in source_globs_for_language(lang)
        if glob.startswith("*.")
    )
    if not allowed_suffixes:
        return results
    filtered: dict[str, list[str]] = {}
    for strategy, evidence in results.items():
        matched = [
            line
            for line in evidence
            if (path := _grep_line_path(line))
            and Path(path).suffix.lower() in allowed_suffixes
        ]
        if matched:
            filtered[strategy] = matched
    return GrepSearchResults(
        filtered,
        truncated_strategies=getattr(results, "truncated_strategies", frozenset()),
    )


def _filter_evidence(finding, results, evidence_filter):
    # These adapters resolve private declarations in their source scopes.
    # A text match cannot establish the receiver or lexical binding.
    if _finding_language(finding) in {"ruby", "swift", "csharp"}:
        return GrepSearchResults({})
    filtered = _filter_language_evidence(finding, results)
    filtered = _filter_typescript_binding_evidence(finding, filtered)
    filtered = _filter_python_local_binding_evidence(finding, filtered)
    if evidence_filter is None:
        return filtered
    try:
        filtered = evidence_filter(finding, filtered)
        return GrepSearchResults(
            filtered,
            truncated_strategies=getattr(results, "truncated_strategies", frozenset()),
        )
    except Exception as exc:
        # A failed ownership check cannot justify a negative verdict.
        raise _GrepExecutionIncomplete("Source ownership verification failed") from exc


_TYPESCRIPT_BINDING_EXTENSIONS = frozenset(
    {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
)
_PYTHON_LOCAL_BINDING_EXTENSIONS = frozenset({".py", ".pyi"})


def _filter_python_local_binding_evidence(
    finding: dict, results: dict[str, list[str]]
) -> dict[str, list[str]]:
    finding_file = str(finding.get("file", ""))
    if Path(finding_file).suffix.lower() not in _PYTHON_LOCAL_BINDING_EXTENSIONS:
        return results
    if finding.get("type") != "variable":
        return results
    name = str(finding.get("simple_name") or "")
    line = finding.get("line")
    if not name or not isinstance(line, int):
        return results
    span = local_binding_span(finding_file, name, line)
    if span is None:
        return results
    start, end = span
    filtered: dict[str, list[str]] = {}
    for strategy, evidence in results.items():
        owned = []
        for grep_line in evidence:
            path = _grep_line_path(grep_line)
            number = _grep_line_number(grep_line)
            if not path or number is None:
                continue
            if "f_locals" in _grep_line_content(grep_line):
                owned.append(grep_line)
                continue
            if not start <= number <= end:
                continue
            if _grep_paths_equal(finding_file, path):
                owned.append(grep_line)
        if owned:
            filtered[strategy] = owned
    return GrepSearchResults(
        filtered,
        truncated_strategies=getattr(results, "truncated_strategies", frozenset()),
    )


def _is_file_local_ts_js_file(finding_file: str) -> bool:
    """Return True when ``finding_file`` has file-local TS/JS module scope.

    Explicit module extensions (.mjs/.cjs/.mts/.cts) are always file-local.
    Existing script-capable files (.js/.jsx/.ts/.tsx) use ``is_ts_js_module_file``
    so classic scripts retain cross-file global scope; unreadable or virtual
    paths stay file-local.
    """
    if not finding_file:
        return False
    path = Path(finding_file)
    if path.suffix.lower() not in _TYPESCRIPT_BINDING_EXTENSIONS:
        return False
    from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

    if is_ts_js_module_file(finding_file):
        return True
    try:
        return not path.is_file()
    except OSError:
        return True


def _evidence_belongs_to_file(
    evidence_path: str, finding_file: str, resolved_finding_file: Path | None
) -> bool:
    if not evidence_path:
        return False
    if _grep_paths_equal(finding_file, evidence_path):
        return True
    if resolved_finding_file is None:
        return False
    try:
        return Path(evidence_path).resolve(strict=False) == resolved_finding_file
    except (OSError, RuntimeError, ValueError):
        return False


def _ts_evidence_line_kept(
    line: str,
    *,
    file_local: bool,
    finding_file: str,
    resolved_finding_file: Path | None,
    simple_name: str,
) -> bool:
    if file_local and not _evidence_belongs_to_file(
        _grep_line_path(line), finding_file, resolved_finding_file
    ):
        return False
    return ts_evidence_outside_dead_branch(line, simple_name)


def _filter_typescript_binding_evidence(
    finding: dict, results: dict[str, list[str]]
) -> dict[str, list[str]]:
    """Keep grep rescues within the lexical owner of a TS/JS module binding.

    TypeScript/JavaScript module imports and non-exported declarations are
    file-local bindings. Classic scripts share global scope across files and
    therefore keep cross-file evidence.
    """
    finding_file = str(finding.get("file", ""))
    if Path(finding_file).suffix.lower() not in _TYPESCRIPT_BINDING_EXTENSIONS:
        return results
    if finding.get("type") == "import":
        return {}
    file_local = _is_file_local_ts_js_file(finding_file)
    simple_name = _finding_simple_name(finding)
    resolved_finding_file: Path | None = None
    if file_local:
        try:
            resolved_finding_file = Path(finding_file).resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            resolved_finding_file = None

    filtered: dict[str, list[str]] = {}
    for strategy, evidence in results.items():
        owned_evidence = [
            line
            for line in evidence
            if _ts_evidence_line_kept(
                line,
                file_local=file_local,
                finding_file=finding_file,
                resolved_finding_file=resolved_finding_file,
                simple_name=simple_name,
            )
        ]
        if owned_evidence:
            filtered[strategy] = owned_evidence
    return GrepSearchResults(
        filtered,
        truncated_strategies=getattr(results, "truncated_strategies", frozenset()),
    )


def _search_verification_evidence(
    finding, project_root, *, search_all_strategies=False
):
    lang = _finding_language(finding)
    if lang not in {"python", "typescript"}:
        return GrepSearchResults({})
    finding_file = str(finding.get("file", ""))
    if Path(finding_file).suffix.lower() in _TYPESCRIPT_BINDING_EXTENSIONS:
        if finding.get("type") == "import":
            return GrepSearchResults({})
        search_root = (
            finding_file
            if _is_file_local_ts_js_file(finding_file)
            and finding_file
            and Path(finding_file).is_file()
            else project_root
        )
        return multi_strategy_search(finding, search_root)
    if search_all_strategies and lang == "python":
        # Search every strategy; retained evidence is still bounded. A lost
        # match must not silently become a negative ownership conclusion.
        with track_grep_evidence_limits() as limits:
            results = multi_strategy_search(
                finding, project_root, stop_after_strong_evidence=False
            )
        return GrepSearchResults(
            results, truncated_strategies=limits.truncated_strategies
        )
    return multi_strategy_search(finding, project_root)


def _serial_group_name(finding: dict) -> str:
    language = _finding_language(finding)
    return "python_core" if language == "python" else f"serial_{language}"


def _plan_batched_finding(
    finding: dict,
    project_root: str,
    cache: Any,
    evidence_filter: GrepEvidenceFilter | None = None,
) -> tuple[GrepVerdict | None, _PendingBatchFinding | None]:
    deterministic_verdict = _deterministic_suppression_verdict(finding)
    if deterministic_verdict:
        return deterministic_verdict, None

    group_name = _serial_group_name(finding)
    if evidence_filter is not None:
        group_name += ":all_strategies"
    cached = _load_cached_group_results(cache, group_name, finding)
    if cached is not None:
        return _apply_deterministic_rules(cached, finding, evidence_filter), None

    with record_grep_requests() as recorded:
        planned_results = _search_verification_evidence(
            finding, project_root, search_all_strategies=evidence_filter is not None
        )
    unique_requests = tuple(dict.fromkeys(recorded))
    if unique_requests:
        return None, _PendingBatchFinding(finding, group_name, unique_requests)

    _store_cached_group_results(cache, group_name, finding, planned_results)
    return _apply_deterministic_rules(planned_results, finding, evidence_filter), None


def _execute_pending_findings(
    pending: list[_PendingBatchFinding],
    project_root: str,
    cache: Any,
    deadline: float,
    evidence_filter: GrepEvidenceFilter | None = None,
) -> tuple[dict[str, GrepVerdict], list[str], str | None]:
    """Run one batch; return its verdicts, the keys it verified, and why
    verification is not complete.

    A finding whose searches did not finish safely stays unverified and the
    others are still verified (``"verification_incomplete"``). Only the
    deadline stops the batch (``"budget_exhausted"``). ``None`` means every
    pending finding was verified.
    """
    requests = [request for item in pending for request in item.requests]
    try:
        batch_results = execute_grep_batch(requests, deadline=deadline)
    except _GrepExecutionIncomplete as exc:
        reason = (
            "budget_exhausted"
            if isinstance(exc, _GrepDeadlineExceeded) or time.monotonic() >= deadline
            else "verification_incomplete"
        )
        return {}, [], reason
    incomplete_requests = getattr(batch_results, "incomplete_requests", set())
    verdicts: dict[str, GrepVerdict] = {}
    verified: list[str] = []
    unverified = False
    for index, item in enumerate(pending):
        if time.monotonic() >= deadline:
            return verdicts, verified, "budget_exhausted"
        if any(request not in batch_results for request in item.requests):
            if time.monotonic() >= deadline:
                return verdicts, verified, "budget_exhausted"
            unverified = True
            continue
        try:
            with replay_grep_results(batch_results, deadline=deadline):
                search_results = _search_verification_evidence(
                    item.finding,
                    project_root,
                    search_all_strategies=evidence_filter is not None,
                )
        except _GrepExecutionIncomplete as exc:
            logger.debug("grep replay was incomplete: %s", exc)
            if isinstance(exc, _GrepDeadlineExceeded) or time.monotonic() >= deadline:
                return verdicts, verified, "budget_exhausted"
            unverified = True
            continue
        request_incomplete = any(
            request in incomplete_requests for request in item.requests
        )
        if not request_incomplete:
            _store_cached_group_results(
                cache, item.group_name, item.finding, search_results
            )
        try:
            verdict = _apply_deterministic_rules(
                search_results, item.finding, evidence_filter
            )
        except _GrepExecutionIncomplete as exc:
            # Truncated evidence cannot prove that a candidate is unused.
            logger.debug("grep evidence incomplete for one candidate: %s", exc)
            if isinstance(exc, _GrepDeadlineExceeded) or time.monotonic() >= deadline:
                return verdicts, verified, "budget_exhausted"
            unverified = True
            continue
        if request_incomplete and not (verdict and verdict.alive):
            # Partial search results can prove a use, never its absence.
            unverified = True
            continue
        if verdict:
            verdicts[_finding_verdict_key(item.finding)] = verdict
        verified.append(_finding_verdict_key(item.finding))
        if time.monotonic() >= deadline and index + 1 < len(pending):
            return verdicts, verified, "budget_exhausted"
    return verdicts, verified, "verification_incomplete" if unverified else None


_VERIFICATION_PHASE = Path("PHASE: candidate verification")


def _report_verified(callback, count, total):
    if callback is not None and total:
        callback(count, total, _VERIFICATION_PHASE)


def _grep_verify_findings_batched(
    findings: list[dict],
    project_root: str,
    time_budget: float,
    cache: Any,
    start_time: float,
    evidence_filter: GrepEvidenceFilter | None = None,
    progress_callback=None,
) -> GrepVerificationResult:
    eligible_findings = [
        finding for finding in findings if _finding_verdict_key(finding)
    ]
    verdicts: dict[str, GrepVerdict] = {}
    pending: list[_PendingBatchFinding] = []
    deadline = start_time + time_budget
    verified: set[str] = set()
    verified_count = 0
    incomplete_reason: str | None = None
    partial_reason: str | None = None
    candidate_count = len(eligible_findings)
    _report_verified(progress_callback, 0, candidate_count)

    for finding in eligible_findings:
        if time.monotonic() >= deadline:
            incomplete_reason = "budget_exhausted"
            break
        full_name = _finding_verdict_key(finding)

        try:
            if evidence_filter is None:
                verdict, planned = _plan_batched_finding(finding, project_root, cache)
            else:
                verdict, planned = _plan_batched_finding(
                    finding, project_root, cache, evidence_filter
                )
        except _GrepExecutionIncomplete as exc:
            if isinstance(exc, _GrepDeadlineExceeded) or time.monotonic() >= deadline:
                incomplete_reason = "budget_exhausted"
                break
            # This candidate stays unverified; the others are still checked.
            logger.debug("grep verification incomplete for one candidate: %s", exc)
            partial_reason = "verification_incomplete"
            continue
        if verdict:
            verdicts[full_name] = verdict
        if planned:
            pending.append(planned)
        else:
            verified.add(full_name)
            verified_count += 1
            _report_verified(progress_callback, verified_count, candidate_count)
        if len(pending) < _GREP_FINDING_BATCH_SIZE:
            continue
        if time.monotonic() >= deadline:
            incomplete_reason = "budget_exhausted"
            break
        batch_verdicts, batch_verified, batch_reason = _execute_pending_findings(
            pending, project_root, cache, deadline, evidence_filter
        )
        verdicts.update(batch_verdicts)
        verified.update(batch_verified)
        verified_count += len(batch_verified)
        if batch_verified:
            _report_verified(progress_callback, verified_count, candidate_count)
        pending.clear()
        if batch_reason == "budget_exhausted":
            incomplete_reason = batch_reason
            break
        # A finding that could not be verified safely stays unverified; the
        # remaining findings are still checked.
        partial_reason = partial_reason or batch_reason

    if pending and incomplete_reason is None:
        if time.monotonic() >= deadline:
            incomplete_reason = "budget_exhausted"
        else:
            batch_verdicts, batch_verified, batch_reason = _execute_pending_findings(
                pending, project_root, cache, deadline, evidence_filter
            )
            verdicts.update(batch_verdicts)
            verified.update(batch_verified)
            verified_count += len(batch_verified)
            if batch_verified:
                _report_verified(progress_callback, verified_count, candidate_count)
            if batch_reason == "budget_exhausted":
                incomplete_reason = batch_reason
            else:
                partial_reason = partial_reason or batch_reason
    incomplete_reason = incomplete_reason or partial_reason

    if incomplete_reason is None and verified_count != candidate_count:
        incomplete_reason = "verification_incomplete"

    # Verdicts are only ever recorded for verified candidates, so a partial
    # result keeps them: verified candidates need not be withheld.
    return GrepVerificationResult(
        {key: verdict for key, verdict in verdicts.items() if key in verified},
        candidate_count=candidate_count,
        verified_count=verified_count,
        time_budget=time_budget,
        incomplete_reason=incomplete_reason,
        verified_keys=verified,
    )


def _process_finding(
    finding: dict,
    search_fn: Callable[[dict], dict[str, list[str]]],
    deadline: float | None = None,
) -> tuple[str, GrepVerdict | None]:
    full_name = _finding_verdict_key(finding)
    if not full_name:
        return "", None

    deterministic_verdict = _deterministic_suppression_verdict(finding)
    if deterministic_verdict:
        return full_name, deterministic_verdict

    with grep_execution_deadline(deadline):
        search_results = search_fn(finding)
    return full_name, _apply_deterministic_rules(search_results, finding)


_FindingFuture = concurrent.futures.Future[tuple[str, GrepVerdict | None]]


def _submit_next_finding(
    executor: concurrent.futures.ThreadPoolExecutor,
    pending: set[_FindingFuture],
    findings: Iterator[dict],
    search_fn: Callable[[dict], dict[str, list[str]]],
    deadline: float,
) -> bool:
    if time.monotonic() >= deadline:
        return False
    for finding in findings:
        if not _finding_verdict_key(finding):
            continue
        pending.add(executor.submit(_process_finding, finding, search_fn, deadline))
        return True
    return False


def _collect_finished_findings(
    done: set[_FindingFuture],
    verdicts: dict[str, GrepVerdict],
    deadline: float | None = None,
    verified: set[str] | None = None,
) -> tuple[int, str | None]:
    completed: list[tuple[str, GrepVerdict | None]] = []
    incomplete_reasons: set[str] = set()
    for future in done:
        try:
            completed.append(future.result())
        except Exception as exc:
            logger.debug("grep verification failed: %s", exc)
            incomplete_reasons.add(
                "budget_exhausted"
                if isinstance(exc, _GrepDeadlineExceeded)
                or (
                    isinstance(exc, _GrepExecutionIncomplete)
                    and deadline is not None
                    and time.monotonic() >= deadline
                )
                else "verification_incomplete"
            )
    for full_name, verdict in sorted(completed, key=lambda item: item[0]):
        if full_name and verdict:
            verdicts[full_name] = verdict
        if full_name and verified is not None:
            verified.add(full_name)
    if "verification_incomplete" in incomplete_reasons:
        reason = "verification_incomplete"
    elif "budget_exhausted" in incomplete_reasons:
        reason = "budget_exhausted"
    else:
        reason = None
    return len(completed), reason


def _grep_verify_findings_parallel(
    findings: list[dict],
    search_fn: Callable[[dict], dict[str, list[str]]],
    time_budget: float,
    max_workers: int,
    start_time: float,
    progress_callback=None,
) -> GrepVerificationResult:
    eligible_findings = [
        finding for finding in findings if _finding_verdict_key(finding)
    ]
    verdicts: dict[str, GrepVerdict] = {}
    worker_count = max(1, int(max_workers or _DEFAULT_GREP_WORKERS))
    deadline = start_time + time_budget
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
    pending: set[_FindingFuture] = set()
    findings_iter = iter(eligible_findings)
    verified_count = 0
    candidate_count = len(eligible_findings)
    _report_verified(progress_callback, 0, candidate_count)
    verified: set[str] = set()
    incomplete_reason: str | None = None

    try:
        for _ in range(worker_count):
            if not _submit_next_finding(
                executor, pending, findings_iter, search_fn, deadline
            ):
                break

        while pending and time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            done, pending = concurrent.futures.wait(
                pending,
                timeout=remaining,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if not done:
                break
            newly_verified, incomplete_reason = _collect_finished_findings(
                done, verdicts, deadline, verified
            )
            verified_count += newly_verified
            if newly_verified:
                _report_verified(progress_callback, verified_count, candidate_count)
            if incomplete_reason:
                break
            for _ in done:
                _submit_next_finding(
                    executor, pending, findings_iter, search_fn, deadline
                )
    finally:
        for future in pending:
            future.cancel()
        executor.shutdown(
            wait=not (pending and time.monotonic() >= deadline),
            cancel_futures=True,
        )

    if incomplete_reason is None and verified_count != candidate_count:
        incomplete_reason = (
            "budget_exhausted"
            if time.monotonic() >= deadline
            else "verification_incomplete"
        )
    return GrepVerificationResult(
        {key: verdict for key, verdict in verdicts.items() if key in verified},
        candidate_count=candidate_count,
        verified_count=verified_count,
        time_budget=time_budget,
        incomplete_reason=incomplete_reason,
        verified_keys=verified,
    )


def _run_parallel_grep_verification(
    findings: list[dict],
    project_root: str,
    time_budget: float,
    max_workers: int,
    cache: Any,
    evidence_filter: GrepEvidenceFilter | None,
    progress_callback,
    start_time: float,
    hash_memo: _FileHashMemo,
) -> GrepVerificationResult:
    base_search_fn = _build_grep_search_fn(
        project_root,
        parallel=False,
        max_workers=max_workers,
        cache=cache,
        search_all_strategies=evidence_filter is not None,
    )

    def search_fn(finding):
        worker_token = _ACTIVE_FILE_HASH_MEMO.set(hash_memo)
        try:
            raw = base_search_fn(finding)
            return _filter_evidence(finding, raw, evidence_filter) if evidence_filter is not None else raw
        finally:
            _ACTIVE_FILE_HASH_MEMO.reset(worker_token)

    return _grep_verify_findings_parallel(
        findings, search_fn, time_budget, max_workers, start_time, progress_callback
    )


def grep_verify_findings(
    findings: list[dict],
    project_root: str,
    time_budget: float = 30.0,
    *,
    parallel: bool = False,
    max_workers: int = _DEFAULT_GREP_WORKERS,
    cache: Any = None,
    evidence_filter: GrepEvidenceFilter | None = None,
    progress_callback=None,
) -> GrepVerificationResult:
    from skylos.visitors.languages.typescript.module_scope_config import (
        pin_html_index_snapshot,
    )

    cache_binder = getattr(type(cache), "bind_repository", None)
    if callable(cache_binder):
        cache_binder(cache, project_root)
    pin_fn = getattr(cache, "pin_repository_snapshot", None)
    snapshot_ctx = pin_fn() if callable(pin_fn) else nullcontext()
    hash_memo = _FileHashMemo()
    memo_token = _ACTIVE_FILE_HASH_MEMO.set(hash_memo)
    start_time = time.monotonic()
    try:
        with pin_html_index_snapshot(), snapshot_ctx:
            if not parallel:
                try:
                    return _grep_verify_findings_batched(
                        findings, project_root, time_budget, cache, start_time, evidence_filter, progress_callback
                    )
                except _GrepExecutionIncomplete:
                    return GrepVerificationResult(
                        {},
                        candidate_count=sum(bool(_finding_verdict_key(f)) for f in findings),
                        verified_count=0,
                        time_budget=time_budget,
                        incomplete_reason="verification_incomplete",
                    )
            return _run_parallel_grep_verification(
                findings, project_root, time_budget, max_workers, cache, evidence_filter, progress_callback, start_time, hash_memo
            )
    finally:
        _ACTIVE_FILE_HASH_MEMO.reset(memo_token)


def _build_grep_search_fn(
    project_root: str,
    *,
    parallel: bool,
    max_workers: int,
    cache: Any,
    search_all_strategies: bool = False,
) -> Callable[[dict], dict[str, list[str]]]:
    if parallel and not search_all_strategies:

        def search_fn(finding: dict) -> dict[str, list[str]]:
            return parallel_multi_strategy_search(
                finding, project_root, max_workers=max_workers, cache=cache
            )

        return search_fn

    def search_fn(finding: dict) -> dict[str, list[str]]:
        if cache is None:
            return _search_verification_evidence(
                finding, project_root, search_all_strategies=search_all_strategies
            )
        return _cached_serial_search_results(
            finding, project_root, cache, search_all_strategies=search_all_strategies
        )

    return search_fn


def _cached_serial_search_results(
    finding: dict, project_root: str, cache: Any, *, search_all_strategies: bool = False
) -> dict[str, list[str]]:
    lang = _finding_language(finding)
    group_name = "python_core" if lang == "python" else f"serial_{lang}"
    if search_all_strategies:
        group_name += ":all_strategies"
    return _cached_group_results(
        cache,
        group_name,
        finding,
        lambda: _search_verification_evidence(
            finding, project_root, search_all_strategies=search_all_strategies
        ),
    )


def _deterministic_suppression_verdict(finding: dict) -> GrepVerdict | None:
    if not _deterministic_suppress_multilang(finding):
        return None
    return GrepVerdict(
        alive=True,
        suppression_code="lang_deterministic",
        rationale=(
            "Language-specific deterministic suppression "
            f"({_finding_language(finding)})"
        ),
        evidence=[finding.get("file", "")],
    )
