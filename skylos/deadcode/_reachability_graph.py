"""Definition identities, source references and separate uncertainty edges."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from skylos.deadcode._reachability_bindings import (
    MODULE_BINDING,
    QUALIFIED_BINDING,
    Binding,
    Bindings,
    FunctionNode,
    ModuleInfo,
    namespace_name,
)
from skylos.deadcode._reachability_call_names import CallerNames
from skylos.deadcode._reachability_doors import RunTimeDoors
from skylos.deadcode._reachability_receivers import (
    CLASS_BINDING,
    INSTANCE_BINDING,
    RECEIVER_BINDINGS,
    ClassInfo,
)

if TYPE_CHECKING:
    from skylos.visitors.base import Definition

_MISSING = object()


@dataclass(frozen=True)
class SourceReference:
    name: str
    target: str | None
    owner: str | None
    registration_only: bool = False
    dead_code: bool = False
    excluded_target: str | None = None


@dataclass
class SourceIndex:
    modules: dict[Path, ModuleInfo] = field(default_factory=dict)
    module_names: dict[str, list[ModuleInfo]] = field(
        default_factory=lambda: defaultdict(list)
    )
    candidates: dict[str, Definition] = field(default_factory=dict)
    by_location: dict[tuple[Path, int], str] = field(default_factory=dict)
    by_name: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    by_simple_name: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    initial_references: dict[str, int] = field(default_factory=dict)
    binding_targets: dict[Binding | None, frozenset[str]] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    class_locations: dict[tuple[Path, int], str] = field(default_factory=dict)
    method_classes: dict[str, str] = field(default_factory=dict)
    class_subclasses: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    nested_parents: dict[str, str] = field(default_factory=dict)
    uncertain_nested_keys: set[str] = field(default_factory=set)
    scope_classes: dict[str, str] = field(default_factory=dict)
    local_functions: dict[str, Bindings] = field(
        default_factory=lambda: defaultdict(dict)
    )
    _qualified_cache: dict[str, Binding | None] = field(default_factory=dict)
    _cache_qualified: bool = False
    module_calls: set[ast.Call] = field(default_factory=set)
    _caller_names: CallerNames | None = None
    _run_time_doors: RunTimeDoors | None = None

    def caller_names(self) -> CallerNames:
        if self._caller_names is None:
            self._caller_names = CallerNames(self)
        return self._caller_names

    def run_time_doors(self) -> RunTimeDoors:
        if self._run_time_doors is None:
            self._run_time_doors = RunTimeDoors(self)
        return self._run_time_doors

    def subclass_methods(self, class_key: str, attr_name: str) -> set[str]:
        subclasses = self.class_subclasses.get(class_key)
        if not subclasses:
            return set()
        return {
            key
            for key in self.by_simple_name.get(attr_name, ())
            if self.method_classes.get(key) in subclasses
        }

    def add_function(
        self, module: ModuleInfo, node: FunctionNode, key: str, definition: Definition
    ) -> None:
        self.candidates[key] = definition
        self.by_location[module.path, node.lineno] = key
        self.by_name[definition.name].append(key)
        self.by_simple_name[definition.simple_name].add(key)
        self.initial_references[key] = max(
            0, definition.references - getattr(definition, "_attr_name_ref_count", 0)
        )
        module.functions[node.lineno] = key

    def qualified(self, name: str, seen: tuple[str, ...] = ()) -> Binding | None:
        if not seen and self._cache_qualified:
            cached = self._qualified_cache.get(name, _MISSING)
            if cached is not _MISSING:
                return cached
        if name in seen or len(seen) >= 24:
            return None
        parts = name.split(".")
        result = None
        for end in range(len(parts), 0, -1):
            modules = self.module_names.get(".".join(parts[:end]), ())
            if len(modules) == 1:
                result = self._module_member(modules[0], name, parts, end, seen)
                break
        if not seen and self._cache_qualified:
            self._qualified_cache[name] = result
        return result

    def _module_member(
        self,
        module: ModuleInfo,
        name: str,
        parts: list[str],
        end: int,
        seen: tuple[str, ...],
    ) -> Binding | None:
        if end == len(parts):
            return (MODULE_BINDING, name)
        binding = module.bindings.get(parts[end])
        if binding and binding[0] == QUALIFIED_BINDING:
            binding = self.qualified(binding[1], (*seen, name))
        for member in parts[end + 1 :]:
            binding = self.receiver_member(binding, member)
        return binding

    def receiver_member(self, binding: Binding | None, name: str) -> Binding | None:
        if binding and binding[0] in RECEIVER_BINDINGS:
            key = self.classes[binding[1]].methods.get(name)
            if key is not None:
                return ("symbol", key)
        return None

    def resolve_name(
        self, name: str, module: ModuleInfo, local: Bindings
    ) -> Binding | None:
        binding = local.get(name, _MISSING)
        if binding is _MISSING:
            class_name = getattr(local, "class_name", "")
            if class_name and name.startswith("__") and not name.endswith("__"):
                name = namespace_name(class_name, name)
            binding = module.bindings.get(name)
        if binding is not None and binding[0] == QUALIFIED_BINDING:
            return self.qualified(binding[1])
        return binding

    def resolve(
        self, node: ast.AST, module: ModuleInfo, local: Bindings
    ) -> Binding | None:
        node_type = type(node)
        if node_type is ast.Name:
            return self.resolve_name(node.id, module, local)
        if node_type is ast.Attribute:
            base = self.resolve(node.value, module, local)
            if base is None:
                return None
            attr = node.attr
            class_name = getattr(local, "class_name", "")
            if class_name and attr.startswith("__") and not attr.endswith("__"):
                name = namespace_name(class_name, attr)
            else:
                name = attr
            if base[0] == MODULE_BINDING:
                return self.qualified(f"{base[1]}.{name}")
            binding = self.receiver_member(base, name)
            if base[0] == INSTANCE_BINDING and attr == "__class__":
                return (CLASS_BINDING, base[1])
            return binding
        if node_type is ast.Call:
            constructor = self.resolve(node.func, module, local)
            if constructor and constructor[0] == CLASS_BINDING:
                return (INSTANCE_BINDING, constructor[1])
        return None

    def escaped_symbols(self, binding: Binding | None) -> frozenset[str]:
        cached = self.binding_targets.get(binding)
        if cached is not None:
            return cached
        possible: set[str] = set()
        todo = [binding]
        seen = set()
        while todo:
            current = todo.pop()
            if current and current not in seen:
                seen.add(current)
                self._expand_binding(current, possible, todo)
        result = frozenset(possible)
        self.binding_targets[binding] = result
        return result

    def _expand_binding(
        self, binding: Binding, possible: set[str], todo: list[Binding | None]
    ) -> None:
        kind, name = binding
        if kind == "symbol":
            possible.add(name)
        elif kind in RECEIVER_BINDINGS:
            possible.update(self.classes[name].methods.values())
        elif kind == QUALIFIED_BINDING:
            todo.append(self.qualified(name))
        elif kind == MODULE_BINDING:
            for module in self.module_names.get(name, ()):
                possible.update(module.functions.values())
                todo.extend(module.bindings.values())


@dataclass
class ReferenceGraph:
    edges: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    uncertain_edges: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    uncertain_name_edges: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    _name_targets: dict[str, frozenset[str]] = field(default_factory=dict)
    _protected_root_names: set[str] = field(default_factory=set)
    opaque_owners: set[str] = field(default_factory=set)
    opaque_root: bool = False
    opaque_receiver_root: bool = False
    opaque_receiver_owners: set[str] = field(default_factory=set)
    roots: set[str] = field(default_factory=set)
    uncertain_roots: set[str] = field(default_factory=set)
    receiver_roots: set[str] = field(default_factory=set)
    receiver_edges: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    unbound_receiver_owners: set[str] = field(default_factory=set)
    spelled_targets: set[str] = field(default_factory=set)
    fixed_lookups: set[str] = field(default_factory=set)
    external_container_members: set[str] = field(default_factory=set)
    unread_text: bool = False
    receiver_spellings: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    observed: Counter[str] = field(default_factory=Counter)
    references: dict[tuple[Path, int], list[SourceReference]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def protect(self, symbols: Iterable[str], owner: str | None) -> None:
        destination = (
            self.uncertain_roots if owner is None else self.uncertain_edges[owner]
        )
        destination.update(symbols)

    def protect_name(
        self, name: str, symbols: Iterable[str], owner: str | None
    ) -> None:
        if not symbols:
            return
        if owner is None:
            if name not in self._protected_root_names:
                self._protected_root_names.add(name)
                self.uncertain_roots.update(symbols)
            return
        self.uncertain_name_edges[owner].add(name)
        if name not in self._name_targets:
            self._name_targets[name] = frozenset(symbols)

    def name_targets(self, name: str) -> frozenset[str]:
        return self._name_targets.get(name, frozenset())

    def iter_uncertain_owners(self) -> set[str]:
        return set(self.uncertain_edges) | set(self.uncertain_name_edges)

    def uncertain_destinations(self, owner: str) -> set[str]:
        combined = set(self.uncertain_edges.get(owner, ()))
        for name in self.uncertain_name_edges.get(owner, ()):
            combined.update(self.name_targets(name))
        return combined

    def _record_target_edge(
        self,
        index: SourceIndex,
        name: str,
        target: str | None,
        owner: str | None,
        *,
        import_only: bool,
        registration_only: bool,
        dead_code: bool,
        protect_unresolved: bool,
        proven: bool,
    ) -> None:
        creates_edge = not (import_only or registration_only or dead_code)
        if target is None:
            if creates_edge and protect_unresolved:
                self.protect_name(name, index.by_simple_name.get(name, ()), owner)
            return
        if not (import_only or dead_code):
            self.observed[target] += 1
        if creates_edge:
            self._add_edge(target, owner, proven=proven)

    def record(
        self,
        index: SourceIndex,
        module: ModuleInfo,
        node: ast.AST,
        name: str,
        binding: Binding | None,
        *,
        owner: str | None,
        import_only: bool = False,
        registration_only: bool = False,
        dead_code: bool = False,
        protect_unresolved: bool = True,
        proven: bool = True,
        excluded_target: str | None = None,
    ) -> None:
        target = binding[1] if binding and binding[0] == "symbol" else None
        self._record_lines(
            module.path,
            node,
            SourceReference(
                name,
                target,
                owner,
                registration_only=registration_only,
                dead_code=dead_code,
                excluded_target=excluded_target,
            ),
        )
        self._record_target_edge(
            index,
            name,
            target,
            owner,
            import_only=import_only,
            registration_only=registration_only,
            dead_code=dead_code,
            protect_unresolved=protect_unresolved,
            proven=proven,
        )

    def _record_lines(
        self, path: Path, node: ast.AST, reference: SourceReference
    ) -> None:
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        if start == end:
            if start > 0:
                self.references[path, start].append(reference)
            return
        if 0 < start < end and end - start < 64:
            for line in range(start, end + 1):
                self.references[path, line].append(reference)

    def _add_edge(self, target: str, owner: str | None, *, proven: bool) -> None:
        if owner is None:
            (self.roots if proven else self.uncertain_roots).add(target)
        else:
            self.edges[owner].add(target)

    def traverse(
        self,
        roots: Iterable[str],
        candidates: Iterable[str],
        *,
        uncertainty: bool,
        expand_opaque: bool = True,
    ) -> set[str]:
        """Keys reachable from ``roots``.

        With ``expand_opaque`` an opaque owner (or opaque module code) reaches
        every candidate. Without it, traversal follows only edges that name
        their target; the caller decides what an opaque lookup still means.
        """
        reached = set()
        todo = list(roots)
        expanded_opaque = False
        expanded_names: set[str] = set()
        if uncertainty and expand_opaque and self.opaque_root:
            todo.extend(candidates)
            expanded_opaque = True
        while todo:
            key = todo.pop()
            if key in reached:
                continue
            reached.add(key)
            todo.extend(self.edges.get(key, ()))
            if uncertainty:
                todo.extend(self.uncertain_edges.get(key, ()))
                for name in self.uncertain_name_edges.get(key, ()):
                    if name not in expanded_names:
                        expanded_names.add(name)
                        todo.extend(self._name_targets.get(name, ()))
                if expand_opaque and key in self.opaque_owners and not expanded_opaque:
                    todo.extend(candidates)
                    expanded_opaque = True
        return reached
