"""Follow an import to the project definition it names.

Each read can contribute to both a local binding and its provider. A binding
used only by dead code can be unused while the provider remains live. If both
are unused, removing only the provider would break the import statement.
"""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from functools import cached_property
from pathlib import Path
from typing import Any

from skylos.analysis.ast_cache import MODE_STRICT, load_python_module
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode._run_time_names import RunTimeNames
from skylos.visitors.test_aware import is_test_name

IMPORT_READ_BY_DEAD_CODE = "Only dead code reads this import"


class ImportChains:
    """The imports of one complete scan that may fall with their readers."""

    def __init__(
        self,
        definitions: Mapping[str, Any],
        import_to_original: Mapping[str, str],
        *,
        files: Iterable[Any],
        root: Path,
        threshold: int,
        class_lineage: Callable[[str], tuple[list[Any], bool]],
    ) -> None:
        self._definitions = definitions
        self._files = files
        self._root = root
        self._threshold = threshold
        self._class_lineage = class_lineage
        self.binding_only: set[str] = set()
        self._edges: dict[Path, dict[str, tuple[int, Path]]] = {}
        self._reachable: dict[str, bool] = {}
        self._dependencies: dict[str, set[str]] = {}
        self.originals = {
            key: original
            for key, original in import_to_original.items()
            if original in definitions
            and _can_follow(definitions[key], definitions[original])
        }

    @cached_property
    def _run_time_names(self) -> RunTimeNames:
        return RunTimeNames(self._files, self._root)

    def dead_imports(
        self,
        readers: Mapping[str, set[str]],
        accounted: Mapping[str, int],
        is_dead: Callable[[str], bool],
    ) -> set[str]:
        """Imports whose every read is explained by code that is reported."""
        return {
            key
            for key in self.originals
            if readers.get(key)
            and 0 < self._definitions[key].references <= accounted[key]
            and all(
                is_dead(reader) and self._is_reported(reader) for reader in readers[key]
            )
            and not self._is_needed_at_run_time(key)
        }

    def unused_bindings(self, readers, accounted, credits, killed, protected):
        """An unused binding cannot make a provider with other readers dead."""
        retained = {
            key
            for key in self.originals
            if self._definitions[key].references > 0
            and (
                self._definitions[key].references > accounted[key]
                or any(
                    self._definitions[r].references > 0 for r in readers.get(key, ())
                )
            )
        }
        for key, original in self.originals.items():
            binding = self._definitions[key]
            callers = readers.get(key)
            if (
                not callers
                or key in killed
                or key in protected
                or not 0 < binding.references == accounted[key]
                or credits.get(id(binding), {}).get(str(binding.filename))
                != binding.references
                or key in retained
            ):
                continue
            owners = [self._definitions[k] for k in callers]
            if not all(
                owner.filename == binding.filename and self._isolated_owner(owner)
                for owner in owners
            ):
                continue
            if not self._independent_provider(key, original, credits, retained):
                continue
            if not _only_body_reads(binding, owners):
                continue
            self.binding_only.add(key)
            self._dependencies[key] = callers
            killed[key] = binding.references
            binding.references = 0
            binding.why_unused.append(IMPORT_READ_BY_DEAD_CODE)

    def _independent_provider(self, key, original, credits, retained) -> bool:
        binding, target = self._definitions[key], self._definitions[original]
        if target.type != "function" or not target.references:
            return False
        source, provider = Path(binding.filename), Path(target.filename)
        if not any(
            path != str(source) and count > 0
            for path, count in credits.get(id(target), {}).items()
        ):
            return False
        if self._run_time_names.may_reach(source, {binding.binding_name}):
            return False
        # Loading this module must already be guaranteed by a preceding import.
        # A reader in some other file alone cannot establish initialization order.
        imports = self._eager_edges(source)
        if key not in imports:
            return False
        statement, _ = imports[key]
        for earlier, (line, path) in imports.items():
            if earlier not in retained or line >= statement:
                continue
            if path == provider or any(
                dependency in retained and origin == provider
                for dependency, (_, origin) in self._eager_edges(path).items()
            ):
                return True
        return False

    @cached_property
    def _sources(self):
        origins = defaultdict(dict)
        for key, original in self.originals.items():
            binding = self._definitions[key]
            site = binding.line, binding.binding_name
            target = self._definitions[original]
            if binding.binding_name == target.simple_name:
                origins[Path(binding.filename)][site] = key, Path(target.filename)
        return origins

    def _eager_edges(self, path):
        if path not in self._edges:
            self._edges[path] = _eager_from_imports(path, self._sources[path])
        return self._edges[path]

    def local_value_reads(self, owner: Any, node: ast.AST) -> Iterable[tuple[str, int]]:
        """Ignore only a module value read into a local, never the whole body."""
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if not self._isolated_owner(owner):
            return
        module = owner.name.rpartition(".")[0]
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
                continue
            if not _local_target(stmt.targets[0], owner, self._definitions):
                continue
            for read in _direct_reads(stmt.value):
                key = f"{module}.{read.id}"
                target = self._definitions.get(key)
                if (
                    target is not None
                    and target.type == "variable"
                    and target.filename == owner.filename
                    and target.called_by == {owner.name}
                ):
                    yield key, read.lineno

    def _isolated_owner(self, owner: Any) -> bool:
        """A single plain function with no static or dynamic entry path."""
        return (
            owner.type == "function"
            and len(owner.suppression_lines) == 1
            and not owner.references
            and not owner.called_by
            and not owner.is_exported
            and not owner.framework_signals
            and not owner.dynamic_signals
            and owner.confidence >= self._threshold
            and not is_test_name(owner.simple_name)
            and self._run_time_names.isolated_function(
                Path(owner.filename), owner.line, owner.simple_name
            )
        )

    def _is_reported(self, reader: str) -> bool:
        """The reader, or the class around it, is a finding of its own."""
        definition = self._definitions.get(reader)
        if (
            definition is None
            or definition.decorators
            or is_test_name(definition.simple_name)
        ):
            return False
        if self._run_time_names.may_reach(
            Path(definition.filename), {definition.simple_name}
        ):
            return False
        classes, has_outside_base = self._class_lineage(reader)
        if has_outside_base or self._run_time_names.may_collect(
            [owner.simple_name for owner in classes]
        ):
            return False
        if definition.references == 0:
            return definition.confidence >= self._threshold
        return bool(classes) and classes[0].confidence >= self._threshold

    def _is_needed_at_run_time(self, key: str) -> bool:
        if key not in self._reachable:
            definition = self._definitions[key]
            original = self._definitions[self.originals[key]]
            names = self._run_time_names
            provider = Path(original.filename)
            self._reachable[key] = (
                names.works_on_import(provider)
                or names.may_reach(provider, {original.simple_name})
                or names.may_reach(
                    Path(definition.filename),
                    {definition.binding_name, original.simple_name},
                )
            )
        return self._reachable[key]

    def follow(
        self, key: str, readers: Mapping[str, set[str]], killed: dict[str, int]
    ) -> set[str]:
        """Track the proof so final confidence and suppressions can invalidate it."""
        callers = readers[key]
        imports = callers.intersection(self.originals)
        for name in imports:
            binding = self._definitions[name]
            killed[name] = binding.references
            binding.references = 0
            binding.why_unused.append(IMPORT_READ_BY_DEAD_CODE)
            self._dependencies[name] = readers[name] | {key}
        if imports or not callers.isdisjoint(self._dependencies):
            self._dependencies[key] = callers
        return imports

    @property
    def followed(self) -> bool:
        return bool(self._dependencies)

    def reported(self, items: list[dict]) -> list[dict]:
        """Keep each import paired with its provider and all reported readers."""
        if not self._dependencies:
            return items
        by_site = {
            (item["file"], item["line"], item["type"], item["full_name"]): item
            for item in items
        }
        visible = {}
        keys = set(self._dependencies)
        for required in self._dependencies.values():
            keys.update(required)
        for key in keys:
            definition = self._definitions.get(key)
            if definition is None:
                continue
            site = (
                str(definition.filename),
                definition.line,
                definition.type,
                definition.name,
            )
            if site in by_site:
                visible[key] = by_site[site]
            elif definition.type == "method":
                owners, _ = self._class_lineage(key)
                if owners:
                    owner = owners[0]
                    parent = (str(owner.filename), owner.line, owner.type, owner.name)
                    if parent in by_site:
                        visible[key] = by_site[parent]
        return self._linked_findings(items, visible)

    def _linked_findings(self, items, visible):
        dependents = defaultdict(set)
        for key, required in self._dependencies.items():
            for caller in required:
                dependents[caller].add(key)
        missing = set(dependents).difference(visible)
        pending = list(missing)
        while pending:
            for key in dependents[pending.pop()] - missing:
                missing.add(key)
                pending.append(key)
        hidden = set()
        import_lines = set()
        for key, required in self._dependencies.items():
            if key not in visible:
                continue
            item = visible[key]
            if key in missing:
                hidden.add(id(item))
                continue
            item["review_only"] = True
            item["dead_code_dependencies"] = [
                {
                    field: visible[k][field]
                    for field in ("type", "full_name", "file", "line")
                }
                for k in sorted(required)
            ]
            if item["type"] == "import":
                lines = self._definitions[key].suppression_lines or {item["line"]}
                import_lines.update(
                    (item["file"], n) for n in range(min(lines), max(lines) + 1)
                )
        # Some editors remove a whole import statement, including its other aliases.
        for item in items:
            if (
                item["type"] == "import"
                and (item["file"], item["line"]) in import_lines
            ):
                item["review_only"] = True
        return [item for item in items if id(item) not in hidden]


def _only_body_reads(binding, owners) -> bool:
    """Check actual loads as caller counts can merge aliases or omit a read."""
    _, tree = load_python_module(Path(binding.filename), MODE_STRICT)
    if tree is None:
        return False
    sites = {(owner.line, owner.simple_name) for owner in owners}
    bodies = {
        node
        for fn in tree.body
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
        and (fn.lineno, fn.name) in sites
        for stmt in fn.body
        for node in ast.walk(stmt)
        if isinstance(node, ast.Name)
    }
    reads = {
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == binding.binding_name
        and isinstance(node.ctx, ast.Load)
    }
    return len(reads) == binding.references and reads <= bodies


def _eager_from_imports(path: Path, origins) -> dict[str, tuple[int, Path]]:
    """Only explicit single bindings at module scope can guarantee an earlier load."""
    _, tree = load_python_module(path, MODE_STRICT)
    if tree is None:
        return {}
    counts = bound_names(tree.body).counts
    if "__lazy_modules__" in counts or "__getattr__" in counts:
        return {}
    targets = Counter(
        node.name for node in ast.walk(tree) if isinstance(node, ast.alias)
    )
    edges = {}
    for stmt in tree.body:
        if not isinstance(stmt, ast.ImportFrom) or getattr(stmt, "is_lazy", False):
            continue
        for alias in stmt.names:
            if alias.name == "*":
                edges.clear()
                continue
            name = alias.asname or alias.name
            site = alias.lineno, name
            if (
                not alias.asname
                and site in origins
                and counts[name] == targets[name] == 1
            ):
                key, provider = origins[site]
                edges[key] = stmt.lineno, provider
    return edges


def _direct_reads(value: ast.expr) -> Iterable[ast.Name]:
    """Nested scopes and assignment expressions need separate binding analysis."""
    nodes = list(ast.walk(value))
    if any(
        isinstance(n, (ast.Lambda, ast.comprehension, ast.NamedExpr)) for n in nodes
    ):
        return
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            yield node


def _local_target(target: ast.expr, owner: Any, definitions: Mapping[str, Any]) -> bool:
    names = target.elts if isinstance(target, ast.Tuple) else [target]
    return all(
        isinstance(name, ast.Name)
        and (local := definitions.get(f"{owner.name}.{name.id}")) is not None
        and local.type == "variable"
        and local.filename == owner.filename
        for name in names
    )


def _can_follow(definition: Any, original: Any) -> bool:
    # Running a script by filename can put its directory on sys.path. Running
    # it as a module can resolve that same absolute import to a different file.
    # A suffix or sibling match is evidence of possible use only.
    module = definition.name.split(".")[:-1]
    if not module or not all(part.isidentifier() for part in module):
        return False
    return (
        definition.name == original.name
        and str(definition.filename).endswith(".py")
        and str(original.filename).endswith(".py")
        and not definition.import_scope
        and definition.confidence > 0
        and not definition.is_exported
        and not definition.in_init
        and not getattr(definition, "conditional_import", False)
        and not getattr(definition, "unread_type_checking_import", False)
    )


def with_import_callers(
    caller_counts: Mapping[str, Counter[str]],
    definitions: Mapping[str, Any],
    refs_through_import: Mapping[str, Counter[str]],
    refs_from_file: Mapping[int, Counter[str]],
) -> dict[str, Counter[str]]:
    """Name the import as the caller for the reads that it passed on.

    Reads from one file are never explained twice: a caller already recorded in
    the importing file takes its share first.
    """
    combined = dict(caller_counts)
    for original_key, imports in refs_through_import.items():
        original = definitions.get(original_key)
        if original is None:
            continue
        per_file = refs_from_file.get(id(original), {})
        counts = Counter(caller_counts.get(original_key, {}))
        explained: Counter[str] = Counter()
        for caller, count in counts.items():
            if caller in definitions:
                explained[str(definitions[caller].filename)] += count
        for import_key, passed_on in imports.items():
            source = str(definitions[import_key].filename)
            count = min(passed_on, per_file.get(source, 0) - explained[source])
            if count > 0:
                counts[import_key] += count
                explained[source] += count
        combined[original_key] = counts
    return combined


def restore_imports_of_live(
    import_to_original: Mapping[str, str],
    definitions: Mapping[str, Any],
    killed: dict[str, int],
    is_live: Callable[[str], bool],
    binding_only: set[str] | frozenset[str] = frozenset(),
) -> int:
    """A definition that turned out to be used keeps its import as well."""
    restored = 0
    for import_key, original_key in import_to_original.items():
        if (
            import_key not in killed
            or import_key in binding_only
            or not is_live(original_key)
        ):
            continue
        definition = definitions[import_key]
        definition.references = max(killed.pop(import_key), 1)
        restored += 1
    return restored


def drop_stale_reasons(
    import_to_original: Mapping[str, str], definitions: Mapping[str, Any]
) -> None:
    for import_key in import_to_original:
        definition = definitions.get(import_key)
        if definition is None or definition.references <= 0:
            continue
        if IMPORT_READ_BY_DEAD_CODE in definition.why_unused:
            definition.why_unused.remove(IMPORT_READ_BY_DEAD_CODE)
