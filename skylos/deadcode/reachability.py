"""Conservative source ownership for ordinary Python function reachability.

References are edges, not roots. Unknown bindings, unsupported owners and real
external-use evidence remain conservative. No target modules are imported.
"""

from __future__ import annotations

import ast
import fnmatch
import re
import textwrap
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from skylos.analysis.known_patterns import PYTEST_HOOKS
from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.core.file_discovery import discover_source_files
from skylos.core.grep_verify_common import _grep_line_number, _grep_line_path
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.deadcode._reachability_bindings import (
    FUNCTION_NODES,
    FunctionNode,
    ModuleInfo,
    bound_names,
    import_bindings,
    optional_import_bindings,
)
from skylos.deadcode._reachability_graph import (
    ReferenceGraph,
    SourceIndex,
    SourceReference,
)
from skylos.deadcode._reachability_receivers import bind_classes, stable_receivers
from skylos.deadcode._reachability_scopes import bind_nested_functions
from skylos.deadcode._reachability_spellings import NameSpellings, data_spellings
from skylos.deadcode._reachability_visitor import SourceVisitor
from skylos.deadcode.data_names import names_in_data
from skylos.deadcode.python_ast import ParsedPythonFile, parse_python_files

if TYPE_CHECKING:
    from skylos.visitors.base import Definition

_ROOT_MARKERS = {
    "framework_root",
    "package_entrypoint",
    "configured_entrypoint",
    "test_entrypoint",
    "top_level_execution",
    "coverage_hit",
    "trace_hit",
    "grep_verify",
    "reachable_from_root",
}
_EXTERNAL_EVIDENCE = (
    "is_exported",
    "decorators",
    "dynamic_signals",
    "framework_signals",
    "is_closure",
    "is_lambda",
)
_MAX_FILES = 4096
_MAX_NODES = 2_000_000
_DATA_NAME_SUFFIXES = (
    ".json",
    ".jsonc",
    ".json5",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".csv",
    ".html",
    ".htm",
    ".jinja",
    ".jinja2",
    ".j2",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".vue",
    ".svelte",
)
_MAX_DATA_FILES = 20_000
_MAX_DATA_FILE_BYTES = 512 * 1024
_UNREACHABLE_REASON = (
    "No reachable entrypoint or unresolved external use; references occur only "
    "within unreachable Python function groups."
)
_DYNAMIC_LOOKUP_REASON = (
    "No reachable code was found that uses this name. A dynamic lookup, "
    "exec, eval, or wildcard import could still reach it."
)
DefinitionLocations = dict[tuple[Path, int, str], list[tuple[str, "Definition"]]]
_WORD_RE = re.compile(r"\w+")


def _path(
    value: str | Path, root: Path, cache: dict[str | Path, Path] | None = None
) -> Path:
    if cache is not None:
        cached = cache.get(value)
        if cached is not None:
            return cached
    path = Path(value)
    resolved = (root / path if not path.is_absolute() else path).resolve()
    if cache is not None:
        cache[value] = resolved
    return resolved


def _source_reference_count(definition: Definition) -> int:
    """Exclude the analyzer's tracked global simple-name attribute hints."""
    return max(
        0,
        getattr(definition, "references", 0)
        - getattr(definition, "_attr_name_ref_count", 0),
    )


class PythonReachabilityReport:
    def __init__(self, definitions: Mapping[str, Definition], root: Path) -> None:
        self.project_root = root
        self.complete = True
        self.incomplete_reasons: list[str] = []
        self.unreachable_keys: set[str] = set()
        self.reachable_keys: set[str] = set()
        self.proven_reachable_keys: set[str] = set()
        self.protected_keys: set[str] = set()
        self.protected_callback_keys: set[str] = set()
        self.dynamic_lookup_keys: set[str] = set()
        self.opaque_lookup = False
        self.name_exposed_keys: set[str] = set()
        # Unnamed methods without other live evidence, and functions nested in
        # them: code whose body cannot run.
        self.silent_keys: set[str] = set()
        self._spellings: NameSpellings | None = None
        self.literal_data_sites: dict[str, set[tuple[Path, int]]] = {}
        self.reasons: dict[str, str] = {}
        self._data_names: frozenset[str] | None = None
        self._cog_imports: frozenset[tuple[str, str]] | None = None
        self._pytest_modules: dict[Path, bool] = {}
        self._path_cache: dict[str | Path, Path] = {}
        self._definitions = definitions
        self.index = SourceIndex()
        self.graph = ReferenceGraph()

    def refresh(
        self,
        definitions: Mapping[str, Definition] | None = None,
        *,
        additional_roots: Iterable[str] = (),
    ) -> PythonReachabilityReport:
        """Recompute callback or grep roots while retaining the source graph."""
        if definitions is not None:
            self._definitions = definitions
        roots, proven_roots = self._current_roots(additional_roots)
        candidates = self.index.candidates.keys()
        reached = self.graph.traverse(
            roots, candidates, uncertainty=True, expand_opaque=False
        )
        data_named: set[str] = set()
        if self._has_opaque_lookup(reached):
            names = self._names_held_as_data()
            data_named = {
                key
                for key, definition in self.index.candidates.items()
                if definition.simple_name in names
            }
            reached |= self.graph.traverse(
                data_named, candidates, uncertainty=True, expand_opaque=False
            )
        spelled: set[str] = set()
        for _ in range(8):
            more = self._receiver_spelled_targets(reached) - spelled
            if not more:
                break
            spelled |= more
            reached |= self.graph.traverse(
                more, candidates, uncertainty=True, expand_opaque=False
            )
        self.reachable_keys = reached.intersection(candidates)
        self.proven_reachable_keys = self.graph.traverse(
            proven_roots,
            candidates,
            uncertainty=False,
        ).intersection(candidates)
        self.name_exposed_keys = data_named | spelled | self.graph.spelled_targets
        exposed_receivers = set(self.graph.receiver_roots) | data_named | spelled
        for owner in reached:
            exposed_receivers.update(self.graph.receiver_edges.get(owner, ()))
        protected = self.graph.traverse(
            exposed_receivers, candidates, uncertainty=True, expand_opaque=False
        )
        self.protected_keys = (
            protected.intersection(candidates) - self.proven_reachable_keys
        )
        # A nested callback can be used by a decorator or an unsupported
        # deferred owner (for example a lambda) without a proven invocation.
        callbacks = self.reachable_keys.intersection(self.index.nested_parents)
        callbacks -= self.proven_reachable_keys
        self.protected_callback_keys = (
            self.graph.traverse(
                callbacks, candidates, uncertainty=True, expand_opaque=False
            ).intersection(candidates)
            - self.proven_reachable_keys
        )
        self.unreachable_keys = set(candidates) - reached if self.complete else set()
        if self.complete:
            explicit_roots = {
                "package_entrypoint",
                "test_entrypoint",
                "trace_hit",
                "coverage_hit",
            }
            if any(
                explicit_roots.intersection(getattr(d, "heuristic_refs", {}))
                for d in self._definitions.values()
            ):
                for key in getattr(self, "_closed_type_registry_unused", ()):
                    definition = self._definitions.get(key)
                    if definition is not None:
                        definition.heuristic_refs.pop(
                            "closed_type_registry_unused", None
                        )
                        definition.heuristic_refs.pop("unreachable_group", None)
                        definition.heuristic_refs["unresolved_callback"] = 1.0
                        definition.references = max(1, definition.references)
                self._closed_type_registry_unused = set()
            if not hasattr(self, "_closed_type_registry_unused"):
                from skylos.deadcode.closed_type_registries import (
                    closed_type_registry_unused,
                )

                self._closed_type_registry_unused = closed_type_registry_unused(
                    self._definitions, list(self.index.modules), self.project_root
                )
            closed_unused = self._closed_type_registry_unused
            self.reachable_keys.difference_update(closed_unused)
            self.proven_reachable_keys.difference_update(closed_unused)
            self.protected_keys.difference_update(closed_unused)
            self.protected_callback_keys.difference_update(closed_unused)
            self.unreachable_keys.update(closed_unused)
        opaque = self._has_opaque_lookup(reached | protected)
        self.opaque_lookup = opaque
        self.dynamic_lookup_keys = set()
        if opaque:
            self.dynamic_lookup_keys = set(self.unreachable_keys)
        self.reasons = {
            key: (
                _DYNAMIC_LOOKUP_REASON
                if key in self.dynamic_lookup_keys
                else _UNREACHABLE_REASON
            )
            for key in self.unreachable_keys
        }
        return self

    def closed_module_function(self, definition: Definition) -> bool:
        """Running the file is no use of this function by a run-time name."""
        if definition.type != "function" or not self.complete:
            return False
        path = Path(definition.filename).resolve()
        module = self.index.modules.get(path)
        return module is not None and self.index.run_time_doors().closed_file(
            path, module.names
        )

    def identify_data_spellings(self) -> None:
        """Record data keys only after the analyzer confirms full source coverage."""
        if not self.complete or not self.graph.fixed_lookups:
            return
        keys = {
            key
            for key in self.protected_keys - self.name_exposed_keys
            if (d := self.index.candidates[key]).type == "function"
            and key not in self.index.nested_parents
            and not self.graph.observed[key]
            and not d.references
            and not d.called_by
            and d.simple_name not in self._names_held_as_data()
            and not self._is_pytest_hook(key, d)
            and not self._needs_conservative_root(key, d, d.heuristic_refs)
        }
        self.literal_data_sites = data_spellings(
            self.index, self.graph.fixed_lookups, keys
        )

    def unnamed_receiver_methods(self) -> set[str]:
        """Protected methods that no spelling in the project can select.

        An escaped instance exposes a method only to code that names it: an
        attribute access, a lookup pattern, a string or a data file. A method
        whose name appears nowhere has no caller that an unresolved receiver
        could hide. Its body never runs unless other evidence keeps it, so the
        names spelled only there select nothing either.
        """
        self.silent_keys = set()
        if self.graph.unread_text:
            return set()
        spellings = self._name_spellings()
        live = Counter()
        for names in spellings.by_owner.values():
            live.update(names)
        eligible = self._unnamed_method_candidates()
        unnamed: set[str] = set()
        while True:
            found = {
                key
                for key in eligible - unnamed
                if live[self.index.candidates[key].simple_name] <= 0
                or self._only_delegates(key, spellings, live)
            }
            if not found:
                return unnamed
            unnamed |= found
            for key in found:
                definition = self._definitions.get(key, self.index.candidates[key])
                if getattr(definition, "references", 0) <= 0:
                    spellings.silence(key, live, self.silent_keys)

    def _only_delegates(
        self, key: str, spellings: NameSpellings, live: Counter[str]
    ) -> bool:
        """A call to self.backend.flush() inside flush cannot invoke the outer method."""
        if (
            self.opaque_lookup
            or spellings.indirect_access
            or key in self.silent_keys
            or key in self.graph.external_container_members
            or not spellings.delegations[key]
        ):
            return False
        definition = self._definitions.get(key, self.index.candidates[key])
        name = definition.simple_name
        return definition.references == 0 and live[name] == spellings.delegations[key]

    def _unnamed_method_candidates(self) -> set[str]:
        shared = Counter(
            definition.simple_name
            for definition in self._definitions.values()
            if getattr(definition, "type", None) == "method"
        )
        retained = self.protected_keys | self.protected_callback_keys
        eligible = set()
        for key in retained - self.name_exposed_keys:
            if key not in self.index.method_classes:
                continue
            definition = self.index.candidates[key]
            name = definition.simple_name
            if name.startswith("__") and name.endswith("__"):
                continue
            if getattr(definition, "decorators", None) or shared[name] != 1:
                continue
            eligible.add(key)
        return eligible

    def direct_call_sites(self, names: set[str]) -> tuple[set[str], set[str]]:
        """Names the project only calls as ``name(...)``, and only as ``self.name(...)``.

        A value use, a string spelling, argument unpacking at a call site or a
        call on any other receiver leaves the callee or its arguments unknown.
        """
        if not names:
            return set(), set()
        bare: set[str] = set()
        on_self: set[str] = set()
        unknown: set[str] = set()
        remaining = set(names)
        for module in self.index.modules.values():
            nodes = list(ast.walk(module.tree))
            calls: dict[int, ast.Call] = {}
            for node in nodes:
                if type(node) is ast.Call:
                    fn = node.func
                    fn_type = type(fn)
                    if (fn_type is ast.Name and fn.id in names) or (
                        fn_type is ast.Attribute and fn.attr in names
                    ):
                        calls[id(fn)] = node
            for node in nodes:
                node_type = type(node)
                if node_type is ast.Constant:
                    val = node.value
                    if isinstance(val, str):
                        if len(val) > 65_536:
                            return set(), set()
                        if val.isidentifier():
                            if val in remaining:
                                unknown.add(val)
                                remaining.discard(val)
                                if not remaining:
                                    return set(), set()
                        else:
                            hit = remaining.intersection(_WORD_RE.findall(val))
                            if hit:
                                unknown.update(hit)
                                remaining.difference_update(hit)
                                if not remaining:
                                    return set(), set()
                    continue
                if node_type is ast.Name:
                    name = node.id
                    if name not in remaining or not isinstance(node.ctx, ast.Load):
                        continue
                    call = calls.get(id(node))
                    if call is None or _unpacks_arguments(call):
                        unknown.add(name)
                        remaining.discard(name)
                        if not remaining:
                            return set(), set()
                    else:
                        bare.add(name)
                elif node_type is ast.Attribute:
                    attr = node.attr
                    if attr not in remaining or not isinstance(node.ctx, ast.Load):
                        continue
                    call = calls.get(id(node))
                    if call is None or _unpacks_arguments(call):
                        unknown.add(attr)
                        remaining.discard(attr)
                        if not remaining:
                            return set(), set()
                    elif type(node.value) is ast.Name and node.value.id in (
                        "self",
                        "cls",
                    ):
                        on_self.add(attr)
                    else:
                        unknown.add(attr)
                        remaining.discard(attr)
                        if not remaining:
                            return set(), set()
        wanted = names - unknown
        return wanted & (bare - on_self), wanted & (on_self - bare)

    def _name_spellings(self) -> NameSpellings:
        if self._spellings is None:
            self._spellings = NameSpellings.collect(self.index)
        return self._spellings

    def _receiver_spelled_targets(self, reached: set[str]) -> set[str]:
        patterns = {
            spelling
            for owner in reached.intersection(self.graph.unbound_receiver_owners)
            for spelling in self.graph.receiver_spellings.get(owner, ())
            if spelling.strip("*")
        }
        if not patterns:
            return set()
        matcher = re.compile(
            "|".join(
                f"(?:{fnmatch.translate(pattern)})" for pattern in sorted(patterns)
            )
        )
        return {
            key
            for key, definition in self.index.candidates.items()
            if matcher.fullmatch(definition.simple_name)
        }

    def _has_opaque_lookup(self, reached: set[str]) -> bool:
        graph = self.graph
        return (
            graph.opaque_root
            or graph.opaque_receiver_root
            or bool(
                reached.intersection(graph.opaque_owners | graph.opaque_receiver_owners)
            )
        )

    def _names_held_as_data(self) -> frozenset[str]:
        if self._data_names is None:
            self._data_names = _collect_data_names(self.project_root)
        return self._data_names

    def _current_roots(self, additional: Iterable[str]) -> tuple[set[str], set[str]]:
        proven = self.graph.roots | set(additional)
        roots = proven | self.graph.uncertain_roots
        for key, original in self.index.candidates.items():
            definition = self._definitions.get(key, original)
            markers = getattr(definition, "heuristic_refs", {}) or {}
            if _ROOT_MARKERS.intersection(markers):
                proven.add(key)
            if self._needs_conservative_root(key, definition, markers):
                roots.add(key)
            if self._is_cog_import(original):
                proven.add(key)
            if self._is_pytest_hook(key, original):
                roots.add(key)
        return roots | proven, proven

    def _is_pytest_hook(self, key: str, definition: Definition) -> bool:
        if definition.simple_name not in PYTEST_HOOKS:
            return False
        if key in self.index.method_classes or key in self.index.nested_parents:
            return False
        path = _path(
            str(getattr(definition, "filename", "")),
            self.project_root,
            self._path_cache,
        )
        module = self.index.modules.get(path)
        if module is None:
            return False
        if module.path.name == "conftest.py":
            return True
        if module.path not in self._pytest_modules:
            self._pytest_modules[module.path] = _imports_pytest(module.tree)
        return self._pytest_modules[module.path]

    def _is_cog_import(self, definition: Definition) -> bool:
        if self._cog_imports is None:
            self._cog_imports = _cog_block_imports(self.project_root)
        if not self._cog_imports:
            return False
        stem = Path(str(getattr(definition, "filename", ""))).stem
        return (stem, definition.simple_name) in self._cog_imports

    def _needs_conservative_root(
        self,
        key: str,
        definition: Definition,
        markers: Mapping[str, float],
    ) -> bool:
        external = any(
            getattr(definition, attr, False)
            for attr in _EXTERNAL_EVIDENCE
            if key not in self.index.nested_parents
            or attr not in {"is_closure", "decorators"}
            if attr != "decorators"
            or not getattr(definition, "_registration_decorator_inactive", False)
        )
        class_key = self.index.method_classes.get(key)
        if class_key is not None:
            owning_class = self.index.classes[class_key].definition
            external |= any(
                getattr(owning_class, attr, False) for attr in _EXTERNAL_EVIDENCE
            )
            external |= definition.simple_name.startswith(
                "__"
            ) and definition.simple_name.endswith("__")
        callback = any(name.startswith("dead_code_liveness:") for name in markers)
        return (
            external
            or callback
            or key in self.index.uncertain_nested_keys
            or self._unaccounted_reference(key, definition)
        )

    def _unaccounted_reference(self, key: str, definition: Definition) -> bool:
        references = max(
            self.index.initial_references.get(key, 0),
            _source_reference_count(definition),
        )
        unknown_caller = any(
            len(self.index.by_name.get(caller, ())) != 1
            for caller in getattr(definition, "called_by", ())
        )
        return references > self.graph.observed[key] or unknown_caller

    def filter_grep_results(
        self,
        finding: Mapping[str, Any],
        raw_results: dict[str, Any],
    ) -> dict[str, Any]:
        """Discard source matches only for candidates proved unreachable or silent."""
        target = self._finding_target(finding)
        if target is None:
            return raw_results
        if target in self.literal_data_sites:
            sites = self.literal_data_sites[target]
            return {
                kind: [hit for hit in hits if not self._is_data_hit(hit, sites)]
                if kind in {"references", "string_dispatch"} and isinstance(hits, list)
                else hits
                for kind, hits in raw_results.items()
            }
        name = self.index.candidates[target].simple_name
        return {
            strategy: [
                value for value in values if self._relevant_hit(value, name, target)
            ]
            if isinstance(values, list)
            else values
            for strategy, values in raw_results.items()
        }

    def _is_data_hit(self, hit, sites) -> bool:
        if not isinstance(hit, str) or not (source := _grep_line_path(hit)):
            return False
        try:
            return (_path(source, self.project_root), _grep_line_number(hit)) in sites
        except (ValueError, OSError, RuntimeError):
            return False

    def _finding_target(self, finding: Mapping[str, Any]) -> str | None:
        try:
            file = _path(finding.get("file", ""), self.project_root)
        except (ValueError, OSError, RuntimeError):
            return None
        target = self.index.by_location.get((file, finding.get("line")))
        if (
            target in self.unreachable_keys
            or target in self.silent_keys
            or target in self.literal_data_sites
        ):
            return target
        return None

    def _relevant_hit(self, value: Any, name: str, target: str) -> bool:
        references = self._hit_references(value, name, target)
        return not references or not all(
            ref.excluded_target == target
            or (
                ref.target is not None
                and (
                    ref.target != target
                    or ref.registration_only
                    or ref.dead_code
                    or ref.owner in self.unreachable_keys
                    or ref.owner in self.silent_keys
                )
            )
            for ref in references
        )

    def _hit_references(
        self, value: Any, name: str, target: str
    ) -> list[SourceReference] | None:
        if not isinstance(value, str):
            return None
        source, line = _grep_line_path(value), _grep_line_number(value)
        if not source or not line:
            return None
        try:
            path = _path(source, self.project_root)
        except (ValueError, OSError, RuntimeError):
            return None
        return [
            ref
            for ref in self.graph.references.get((path, line), ())
            if ref.name in {name, "*"} or ref.target == target
        ]


def _unpacks_arguments(call: ast.Call) -> bool:
    return any(isinstance(argument, ast.Starred) for argument in call.args) or any(
        keyword.arg is None for keyword in call.keywords
    )


def _source_paths(files: Iterable[str | Path], root: Path) -> tuple[list[Path], bool]:
    selected = []
    complete = True
    for value in files:
        path = Path(value)
        if path.suffix != ".py":
            continue
        try:
            if path.is_symlink():
                raise ValueError("symlink source")
            path = path.resolve()
            path.relative_to(root)
            selected.append(path)
        except (OSError, ValueError, RuntimeError):
            complete = False
    return sorted(set(selected)), complete


def _canonical_modules(
    module_names: Mapping[str | Path, str] | None,
    root: Path,
    path_cache: dict[str | Path, Path] | None = None,
) -> dict[Path, str] | None:
    if module_names is None:
        return None
    canonical = {}
    for path, identity in module_names.items():
        if not isinstance(identity, str):
            continue
        try:
            canonical[_path(path, root, path_cache)] = identity
        except (OSError, ValueError, RuntimeError):
            continue
    return canonical


def _definition_module_identity(
    module: ModuleInfo,
    locations: DefinitionLocations,
) -> str | None:
    identities = set()
    for node in module.tree.body:
        if not isinstance(node, FUNCTION_NODES):
            continue
        matches = locations.get((module.path, node.lineno, node.name), ())
        if len(matches) == 1:
            identity, separator, _name = matches[0][1].name.rpartition(".")
            if separator:
                identities.add(identity)
    return next(iter(identities)) if len(identities) == 1 else None


def _load_modules(
    report: PythonReachabilityReport,
    parsed: list[ParsedPythonFile],
    locations: DefinitionLocations,
    module_names: dict[Path, str] | None,
) -> bool:
    node_count = 0
    missing_identity = False
    for source in parsed:
        node_count += sum(1 for _ in ast.walk(source.tree))
        if node_count > _MAX_NODES:
            _incomplete(report, "Python reachability AST limit exceeded")
            return False
        module = ModuleInfo(source.path, source.tree, source=source.source)
        identity = (
            _definition_module_identity(module, locations)
            if module_names is None
            else module_names.get(source.path)
        )
        if identity is not None:
            module.names.add(identity)
        else:
            missing_identity = True
        report.index.modules[source.path] = module
    if missing_identity:
        _incomplete(
            report,
            "Python reachability has sources without canonical module identities",
        )
    return True


def _definition_locations(
    definitions: Mapping[str, Definition],
    root: Path,
    path_cache: dict[str | Path, Path] | None = None,
) -> DefinitionLocations:
    indexed: DefinitionLocations = defaultdict(list)
    for key, definition in definitions.items():
        if getattr(definition, "type", "") not in {"function", "method"}:
            continue
        try:
            file = _path(definition.filename, root, path_cache)
        except (ValueError, OSError, RuntimeError):
            continue
        indexed[file, definition.line, definition.simple_name].append((key, definition))
    return indexed


def _bind_function(
    report: PythonReachabilityReport,
    module: ModuleInfo,
    node: FunctionNode,
    counts: Counter[str],
    locations: DefinitionLocations,
) -> None:
    matches = locations.get((module.path, node.lineno, node.name), ())
    if len(matches) != 1 or counts[node.name] != 1:
        return
    key, definition = matches[0]
    index = report.index
    index.add_function(module, node, key, definition)
    module.bindings[node.name] = ("symbol", key)
    if (
        node.decorator_list
        and not getattr(definition, "_registration_decorator_inactive", False)
    ) or node.name in {"__getattr__", "__dir__"}:
        report.graph.uncertain_roots.add(key)


def _bind_module_imports(module: ModuleInfo, counts: Counter[str]) -> None:
    for node in module.tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module.bindings.update(
                {
                    name: binding
                    for name, binding in import_bindings(node, module).items()
                    if counts[name] == 1
                }
            )


def _bind_module(
    report: PythonReachabilityReport, module: ModuleInfo, locations: DefinitionLocations
) -> None:
    counts = bound_names(module.tree.body).counts
    for node in module.tree.body:
        if isinstance(node, FUNCTION_NODES):
            _bind_function(report, module, node, counts, locations)
    for name in counts:
        module.bindings.setdefault(name, None)
    _bind_module_imports(module, counts)
    module.optional_imports = optional_import_bindings(module, counts)
    for name in module.names:
        if name:
            report.index.module_names[name].append(module)


def _incomplete(report: PythonReachabilityReport, reason: str) -> None:
    report.complete = False
    report.incomplete_reasons.append(reason)


def analyze_python_reachability(
    definitions: Mapping[str, Definition],
    files: Iterable[str | Path],
    project_root: str | Path,
    *,
    module_names: Mapping[str | Path, str] | None = None,
    ignored_load_sites: Iterable[tuple[Path, int, int]] = (),
    display_sites: Iterable[tuple[Path, int, int]] = (),
) -> PythonReachabilityReport:
    """Resolve function groups using analyzer identities or Definition metadata.

    Missing module identities disable negative conclusions. This pass does not
    independently infer source roots from directory names.
    """
    root = Path(project_root).resolve()
    if root.is_file():
        root = root.parent
    report = PythonReachabilityReport(definitions, root)
    selected, report.complete = _source_paths(files, root)
    if len(selected) > _MAX_FILES:
        _incomplete(report, "Python reachability source limit exceeded")
        return report
    parsed = parse_python_files(selected)
    if len(parsed) != len(selected):
        _incomplete(report, "Python reachability has unreadable or unparsed sources")
    from skylos.deadcode.finite_dispatch import record_finite_dispatch_references

    dispatch_edges = record_finite_dispatch_references(definitions, parsed)
    locations = _definition_locations(definitions, root, report._path_cache)
    canonical = _canonical_modules(module_names, root, report._path_cache)
    if not _load_modules(report, parsed, locations, canonical):
        return report
    for module in report.index.modules.values():
        _bind_module(report, module, locations)
    bind_classes(report.index, definitions)
    bind_nested_functions(report.index, locations)
    for module in report.index.modules.values():
        module.bindings = stable_receivers(
            report.index, module, module.tree.body, module.bindings
        )
    report.index._qualified_cache.clear()
    report.index._cache_qualified = True
    ignored_by_module: dict[Path, set[tuple[int, int]]] = defaultdict(set)
    displays = frozenset(display_sites)
    for path, line, column in ignored_load_sites:
        ignored_by_module[path].add((line, column))
    for module in report.index.modules.values():
        SourceVisitor(
            report.index,
            report.graph,
            module,
            ignored_load_sites=ignored_by_module.get(module.path, ()),
            display_sites=displays,
        ).visit(module.tree)
    identities = {id(definition): key for key, definition in definitions.items()}
    for target, caller in dispatch_edges:
        target_key, caller_key = identities[id(target)], identities[id(caller)]
        if (
            target_key in report.index.candidates
            and caller_key in report.index.candidates
        ):
            report.graph.edges[caller_key].add(target_key)
            report.graph.observed[target_key] += 1
    return report.refresh()


def _imports_pytest(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(
                alias.name.split(".", 1)[0] in ("pytest", "_pytest")
                for alias in node.names
            ):
                return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".", 1)[0] in ("pytest", "_pytest"):
                return True
    return False


_COG_SUFFIXES = (
    ".rst",
    ".md",
    ".txt",
    ".html",
    ".py",
    ".cfg",
    ".toml",
    ".yml",
    ".yaml",
    ".in",
)


def _collect_data_names(project_root: Path) -> frozenset[str]:
    names: set[str] = set()
    files = discover_source_files(
        project_root,
        _DATA_NAME_SUFFIXES,
        exclude_folders=sorted(DEFAULT_EXCLUDE_FOLDERS),
    )
    for path in files[:_MAX_DATA_FILES]:
        text = read_text_no_symlink(
            path,
            max_bytes=_MAX_DATA_FILE_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
        if text:
            names.update(names_in_data(Path(path).suffix, text))
    return frozenset(names)


def _cog_block_imports(root: Path) -> frozenset[tuple[str, str]]:
    from skylos.analysis.ast_cache import MODE_STRICT, load_python_source

    found: set[tuple[str, str]] = set()
    files = discover_source_files(
        root, _COG_SUFFIXES, exclude_folders=sorted(DEFAULT_EXCLUDE_FOLDERS)
    )
    for path in files[:_MAX_DATA_FILES]:
        p = Path(path)
        if p.suffix == ".py":
            text = load_python_source(p, MODE_STRICT)
            if text is not None and len(text.encode("utf-8", errors="ignore")) > _MAX_DATA_FILE_BYTES:
                text = None
        else:
            text = read_text_no_symlink(
                path, max_bytes=_MAX_DATA_FILE_BYTES, encoding="utf-8", errors="ignore"
            )
        if not text or "[[[cog" not in text:
            continue
        for block in _cog_blocks(text):
            found.update(_imports_in_cog_block(block))
    return frozenset(found)


@lru_cache(maxsize=128)
def _imports_in_cog_block(block: str) -> frozenset[tuple[str, str]]:
    try:
        tree = ast.parse(block)
    except (SyntaxError, ValueError, RecursionError):
        return frozenset()
    return frozenset(
        (node.module.rsplit(".", 1)[-1], alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0
        for alias in node.names
    )


def _cog_blocks(text: str) -> list[str]:
    blocks = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = lines[index].find("[[[cog")
        if start < 0:
            index += 1
            continue
        prefix = lines[index][:start]
        body = []
        index += 1
        while index < len(lines) and "]]]" not in lines[index]:
            line = lines[index]
            if prefix.strip() and line.startswith(prefix):
                line = line[len(prefix) :]
            body.append(line)
            index += 1
        blocks.append(textwrap.dedent("\n".join(body)))
        index += 1
    return blocks
