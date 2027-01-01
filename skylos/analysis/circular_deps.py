from __future__ import annotations
import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set, Tuple, Any
from collections import defaultdict, deque

try:
    from skylos_fast import (
        find_cycles as _fast_find_cycles,
    )  # skylos: ignore[SKY-D222] optional native extension
except ImportError:
    _fast_find_cycles = None


def _module_root(module_name: str) -> str:
    return module_name.split(".")[0] if module_name else ""


def _is_module_or_descendant(module_name: str, ancestor: str) -> bool:
    return module_name == ancestor or module_name.startswith(f"{ancestor}.")


def _is_ancestor_fallback(from_module: str, import_module: str, target: str) -> bool:
    return import_module.startswith(f"{target}.") and _is_module_or_descendant(
        from_module, target
    )


def _without_ancestor_fallbacks(
    from_module: str,
    import_module: str,
    targets: Dict[str, List[str]],
) -> Dict[str, List[str]]:
    return {
        target: target_names
        for target, target_names in targets.items()
        if not _is_ancestor_fallback(from_module, import_module, target)
    }


def _known_module_names(module_name: str) -> Set[str]:
    if not module_name:
        return set()
    return {module_name, _module_root(module_name)}


def _resolve_known_module(module_name: str, known_modules: Set[str]) -> str | None:
    parts = module_name.split(".")
    for end in range(len(parts), 0, -1):
        candidate = ".".join(parts[:end])
        if candidate in known_modules:
            return candidate
    return None


def _resolve_from_import_targets(
    import_module: str, imported_names: List[str], known_modules: Set[str]
) -> Dict[str, List[str]]:
    base_target = _resolve_known_module(import_module, known_modules)
    targets: Dict[str, List[str]] = defaultdict(list)

    if not imported_names:
        if base_target:
            targets[base_target] = []
        return dict(targets)

    for imported_name in imported_names:
        member_target = _resolve_known_module(
            f"{import_module}.{imported_name}", known_modules
        )
        target = member_target or base_target
        if target:
            targets[target].append(imported_name)

    return dict(targets)


def _import_targets(
    import_module: str, import_type: str, names: List[str], known_modules: Set[str]
) -> Dict[str, List[str]]:
    if import_type == "from_import":
        return _resolve_from_import_targets(import_module, names, known_modules)
    target = _resolve_known_module(import_module, known_modules)
    return {target: names} if target else {}


def _circular_import_targets(
    from_module: str,
    import_module: str,
    names: List[str],
    targets: Dict[str, List[str]],
) -> Dict[str, List[str]]:
    """Preserve same-package identities without changing cross-package reports.

    Collapsing ``pkg -> pkg.child`` to ``pkg -> pkg`` invents a self-cycle,
    while discarding that edge would hide a real child-to-package cycle.
    Keep the exact resolved graph within a package; unresolved symbols still
    fall back to their known containing module. A missing descendant that falls
    back to the importer or one of its ancestors does not add a real dependency.
    Keep fallbacks into sibling packages because importing them can execute the
    sibling package initializer.
    """
    if not targets:
        return {}
    root = _module_root(import_module)
    if _module_root(from_module) == root:
        return _without_ancestor_fallbacks(from_module, import_module, targets)
    return {root: names}


def _absolute_from_module(
    node: ast.ImportFrom, module_name: str, file_path: str
) -> str | None:
    if node.level == 0:
        return node.module
    # Match the package context used by collect_python_raw_imports so the AST
    # and worker-tuple paths resolve ordinary relative imports identically.
    package = module_name
    if Path(file_path).name != "__init__.py" and "." in module_name:
        package = module_name.rsplit(".", 1)[0]
    parts = package.split(".") if package else []
    up = node.level - 1
    if up > len(parts):
        return None
    base = ".".join(parts[: len(parts) - up])
    return f"{base}.{node.module}" if node.module and base else node.module or base


CIRCULAR_DEPENDENCY_SEVERITY = "LOW"


@dataclass
class ModuleDependency:
    from_module: str
    to_module: str
    import_line: int
    import_type: str
    imported_names: List[str] = field(default_factory=list)


@dataclass
class CircularDependency:
    cycle: List[str]
    suggested_break: str
    severity: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": "SKY-CIRC",
            "kind": "circular_dependency",
            "category": "ARCHITECTURE",
            "severity": self.severity,
            "message": f"Circular dependency: {' → '.join(self.cycle)} → {self.cycle[0]}",
            "cycle": self.cycle,
            "cycle_length": len(self.cycle),
            "suggested_break": self.suggested_break,
        }


class DependencyGraphBuilder(ast.NodeVisitor):
    def __init__(self, module_name: str, file_path: str, known_modules: Set[str]):
        self.module_name = module_name
        self.file_path = file_path
        self.known_modules = known_modules
        self.dependencies: List[ModuleDependency] = []
        self.architecture_dependencies: List[ModuleDependency] = []
        self.architecture_imports: list[ModuleDependency] = []

    def generic_visit(self, node):
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self._record_import(
                alias.name, node.lineno, "import", [alias.asname or alias.name]
            )

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = _absolute_from_module(node, self.module_name, self.file_path)
        if module:
            names = [a.name for a in node.names if a.name != "*"]
            self._record_import(module, node.lineno, "from_import", names)

    def _record_import(self, module, line, import_type, names):
        targets = _import_targets(module, import_type, names, self.known_modules)
        architecture_targets = _without_ancestor_fallbacks(
            self.module_name, module, targets
        )
        circular_targets = _circular_import_targets(
            self.module_name, module, names, targets
        )
        for graph, graph_targets in (
            (self.dependencies, circular_targets),
            (self.architecture_dependencies, architecture_targets),
        ):
            for target, target_names in graph_targets.items():
                dep = ModuleDependency(
                    from_module=self.module_name,
                    to_module=target,
                    import_line=line,
                    import_type=import_type,
                    imported_names=target_names,
                )
                graph.append(dep)
                if graph is self.architecture_dependencies and _is_module_or_descendant(
                    target, module
                ):
                    self.architecture_imports.append(dep)

    def _is_internal_module(self, module: str) -> bool:
        return _resolve_known_module(module, self.known_modules) is not None


class CircularDependencyAnalyzer:
    def __init__(self):
        self.modules: Dict[str, str] = {}
        self.dependencies: Dict[str, Set[str]] = defaultdict(set)
        self.architecture_dependencies: Dict[str, Set[str]] = defaultdict(set)
        # Source evidence for exact imports, without a fallback to an ancestor.
        self.architecture_imports: list[ModuleDependency] = []
        self.all_deps: List[ModuleDependency] = []
        self.known_modules: Set[str] = set()

    def add_file(self, tree: ast.AST, file_path: str, module_name: str):
        self.modules[module_name] = file_path
        self.known_modules.update(_known_module_names(module_name))

    def build_graph_from_raw_imports(self, raw_imports_by_module: Dict[str, list]):
        for module_name in self.modules:
            self.known_modules.update(_known_module_names(module_name))

        for module_name, raw_imports in raw_imports_by_module.items():
            for import_module, line, import_type, names in raw_imports:
                targets = _import_targets(
                    import_module, import_type, names, self.known_modules
                )
                architecture_targets = _without_ancestor_fallbacks(
                    module_name, import_module, targets
                )
                circular_targets = _circular_import_targets(
                    module_name, import_module, names, targets
                )
                for target, target_names in circular_targets.items():
                    dep = ModuleDependency(
                        from_module=module_name,
                        to_module=target,
                        import_line=line,
                        import_type=import_type,
                        imported_names=target_names,
                    )
                    self.dependencies[dep.from_module].add(dep.to_module)
                    self.all_deps.append(dep)
                for target, target_names in architecture_targets.items():
                    self.architecture_dependencies[module_name].add(target)
                    if _is_module_or_descendant(target, import_module):
                        self.architecture_imports.append(
                            ModuleDependency(
                                from_module=module_name,
                                to_module=target,
                                import_line=line,
                                import_type=import_type,
                                imported_names=target_names,
                            )
                        )

    def build_graph(self, trees: Dict[str, ast.AST]):
        for module_name in self.modules:
            self.known_modules.update(_known_module_names(module_name))

        for module_name, file_path in self.modules.items():
            if module_name in trees:
                builder = DependencyGraphBuilder(
                    module_name, file_path, self.known_modules
                )
                builder.visit(trees[module_name])

                for dep in builder.dependencies:
                    self.dependencies[dep.from_module].add(dep.to_module)
                    self.all_deps.append(dep)
                for dep in builder.architecture_dependencies:
                    self.architecture_dependencies[dep.from_module].add(dep.to_module)
                self.architecture_imports.extend(builder.architecture_imports)

    def find_simple_cycles(self) -> List[List[str]]:
        if _fast_find_cycles is not None:
            return self._find_cycles_fast()
        return self._find_cycles_py()

    def _find_cycles_fast(self) -> List[List[str]]:
        """Rust-accelerated cycle detection."""
        # Sorted so the traversal is a pure function of the graph rather than
        # of set iteration order (PYTHONHASHSEED) or file discovery order.
        edges = sorted(
            (frm, to) for frm, tos in self.dependencies.items() for to in tos
        )
        modules = sorted(self.modules)
        return _fast_find_cycles(edges, modules)

    def _find_cycles_py(self) -> List[List[str]]:
        """Pure Python iterative Tarjan-pruned DFS cycle detection."""
        adjacency = {
            node: sorted(neighbors) for node, neighbors in self.dependencies.items()
        }
        all_nodes = sorted(
            set(self.modules)
            | set(adjacency)
            | {target for targets in adjacency.values() for target in targets}
        )
        if not all_nodes or not adjacency:
            return []

        sccs = _tarjan_scc_iterative(all_nodes, adjacency)
        scc_id: Dict[str, int] = {}
        in_cyclic_scc = set()
        for cid, component in enumerate(sccs):
            for member in component:
                scc_id[member] = cid
            if len(component) > 1 or (
                len(component) == 1 and component[0] in self.dependencies.get(component[0], ())
            ):
                in_cyclic_scc.update(component)
        if not in_cyclic_scc:
            return []

        reverse_adj: Dict[str, List[str]] = defaultdict(list)
        for frm, tos in adjacency.items():
            for to in tos:
                reverse_adj[to].append(frm)

        can_reach_cycle = set(in_cyclic_scc)
        queue = deque(in_cyclic_scc)
        while queue:
            node = queue.popleft()
            for prev in reverse_adj.get(node, ()):
                if prev not in can_reach_cycle:
                    can_reach_cycle.add(prev)
                    queue.append(prev)

        pruned_adj = {
            node: [target for target in neighbors if target in can_reach_cycle]
            for node, neighbors in adjacency.items()
            if node in can_reach_cycle
        }

        pure_sink_cycle_scc: Set[int] = set()
        for cid, component in enumerate(sccs):
            if not component or component[0] not in in_cyclic_scc:
                continue
            if all(
                len(pruned_adj.get(member, ())) == 1
                and scc_id.get(pruned_adj[member][0]) == cid
                for member in component
            ):
                pure_sink_cycle_scc.add(cid)

        unique_cycles: List[List[str]] = []
        seen_sorted: Set[Tuple[str, ...]] = set()
        finished_sink_cycles: Set[int] = set()
        max_dfs_steps = 5_000_000
        max_unique_cycles = 10_000
        total_steps = 0

        for start_node in sorted(self.modules):
            if start_node not in can_reach_cycle:
                continue
            if scc_id[start_node] in finished_sink_cycles:
                continue

            visited: Set[str] = set()
            path: List[str] = [start_node]
            path_set: Set[str] = {start_node}
            stack: List[Tuple[str, int]] = [(start_node, 0)]

            while stack:
                cur, next_idx = stack[-1]
                neighbors = pruned_adj.get(cur, ())
                if next_idx < len(neighbors):
                    stack[-1] = (cur, next_idx + 1)
                    neighbor = neighbors[next_idx]
                    total_steps += 1
                    if total_steps > max_dfs_steps:
                        return unique_cycles
                    if neighbor in path_set:
                        cycle_start = path.index(neighbor)
                        cycle_slice = path[cycle_start:]
                        min_idx = cycle_slice.index(min(cycle_slice))
                        normalized = cycle_slice[min_idx:] + cycle_slice[:min_idx]
                        sort_key = tuple(sorted(normalized))
                        if sort_key not in seen_sorted:
                            seen_sorted.add(sort_key)
                            unique_cycles.append(normalized)
                            if len(unique_cycles) >= max_unique_cycles:
                                return unique_cycles
                    elif neighbor not in visited:
                        # Only a simple sink cycle yields the same result at every
                        # entry. Skipping one vertex in a larger component can
                        # hide a back edge when this walk reaches another entry.
                        if scc_id[neighbor] in finished_sink_cycles:
                            continue
                        path.append(neighbor)
                        path_set.add(neighbor)
                        stack.append((neighbor, 0))
                else:
                    stack.pop()
                    path.pop()
                    path_set.discard(cur)
                    visited.add(cur)
                    if scc_id[cur] in pure_sink_cycle_scc:
                        finished_sink_cycles.add(scc_id[cur])

        return unique_cycles

    def _incoming_degree_map(self) -> Dict[str, int]:
        counts: Dict[str, int] = defaultdict(int)
        for other_deps in self.dependencies.values():
            for dep in other_deps:
                counts[dep] += 1
        return counts

    def suggest_break_point(
        self, cycle: List[str], incoming_counts: Dict[str, int] | None = None
    ) -> str:
        if not cycle:
            return ""

        if incoming_counts is None:
            incoming_counts = self._incoming_degree_map()

        best = cycle[0]
        best_score = float("inf")

        for module in cycle:
            outgoing = len(self.dependencies.get(module, set()))
            incoming = incoming_counts.get(module, 0)
            score = incoming - outgoing
            if score < best_score:
                best_score = score
                best = module

        return best

    def analyze(self) -> List[CircularDependency]:
        cycles = self.find_simple_cycles()
        incoming_counts = self._incoming_degree_map() if cycles else {}

        findings = []
        for cycle in cycles:
            # A module-level import cycle is a design (maintainability) finding:
            # Pylint reports ``cyclic-import`` (R0401) in its Refactor class, and
            # a cycle that breaks at import time fails the first test run. Its
            # length says nothing about impact (it made django's long, diffuse
            # cycles 144 x HIGH), so every cycle is LOW.
            severity = CIRCULAR_DEPENDENCY_SEVERITY
            suggested = self.suggest_break_point(cycle, incoming_counts)

            findings.append(
                CircularDependency(
                    cycle=cycle,
                    suggested_break=suggested,
                    severity=severity,
                )
            )

        findings.sort(key=lambda f: (len(f.cycle), f.cycle))

        return findings

    def get_findings(self) -> List[Dict[str, Any]]:
        cycles = [
            (cd, list(zip(cd.cycle, cd.cycle[1:] + cd.cycle[:1])))
            for cd in self.analyze()
        ]
        if not cycles:
            return []

        # Use recorded import edges, not filenames guessed from module names.
        # A graph assembled without source evidence should remain locationless.
        locations_by_edge: dict[tuple[str, str], set[tuple[str, int]]] = {
            edge: set() for _, edges in cycles for edge in edges
        }
        for dep in self.all_deps:
            edge = (dep.from_module, dep.to_module)
            if edge not in locations_by_edge:
                continue
            source = self.modules.get(dep.from_module)
            if source and dep.import_line > 0:
                locations_by_edge[edge].add((str(source), dep.import_line))

        findings = []
        for cd, edges in cycles:
            finding = cd.to_dict()
            locations = [
                (file, line, importer, imported)
                for importer, imported in edges
                for file, line in sorted(locations_by_edge[importer, imported])
            ]
            if locations:
                # Stable across file discovery order and repeated imports. Only
                # edges in this cycle qualify, not chords forming another cycle.
                finding["file"], finding["line"], _, _ = min(locations)
                finding["related_locations"] = [
                    {
                        "file": file,
                        "start_line": line,
                        "message": f"{importer} imports {imported}",
                    }
                    for file, line, importer, imported in locations
                ]
            findings.append(finding)
        return findings

    def get_core_infrastructure(self) -> Set[str]:
        cycles = self.find_simple_cycles()
        module_cycle_count = defaultdict(int)

        for cycle in cycles:
            for module in cycle:
                module_cycle_count[module] += 1

        return {m for m, count in module_cycle_count.items() if count >= 2}


class CircularDependencyRule:
    rule_id = "SKY-CIRC"
    name = "Circular Dependencies"
    severity = CIRCULAR_DEPENDENCY_SEVERITY
    category = "architecture"

    def __init__(self, max_cycles: int = -1):
        self.max_cycles = max_cycles
        self._analyzer = CircularDependencyAnalyzer()
        self._trees: Dict[str, ast.AST] = {}
        self._raw_imports: Dict[str, list] = {}

    def add_file(self, tree: ast.AST, file_path: str, module_name: str):
        self._analyzer.add_file(tree, file_path, module_name)
        self._trees[module_name] = tree

    def add_file_imports(self, file_path: str, module_name: str, raw_imports: list):
        self._analyzer.add_file(None, file_path, module_name)
        self._raw_imports[module_name] = raw_imports

    def analyze(self) -> List[Dict[str, Any]]:
        if self._raw_imports:
            self._analyzer.build_graph_from_raw_imports(self._raw_imports)
        else:
            self._analyzer.build_graph(self._trees)
        return self._analyzer.get_findings()

    def check(self) -> Tuple[bool, str]:
        findings = self.analyze()

        if self.max_cycles < 0:
            return True, f"Found {len(findings)} circular dependencies (warning)"

        if len(findings) > self.max_cycles:
            return (
                False,
                f"Found {len(findings)} circular dependencies (max: {self.max_cycles})",
            )

        return (
            True,
            f"Circular dependency check passed ({len(findings)} <= {self.max_cycles})",
        )


def _tarjan_scc_iterative(
    nodes: List[str], adjacency: Dict[str, List[str]]
) -> List[List[str]]:
    index_of: Dict[str, int] = {}
    low: Dict[str, int] = {}
    on_stack: Set[str] = set()
    tarjan_stack: List[str] = []
    components: List[List[str]] = []
    counter = 0

    for start in nodes:
        if start in index_of:
            continue
        index_of[start] = low[start] = counter
        counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)
        work: List[Tuple[str, int]] = [(start, 0)]

        while work:
            node, next_idx = work[-1]
            neighbors = adjacency.get(node, ())
            if next_idx < len(neighbors):
                work[-1] = (node, next_idx + 1)
                child = neighbors[next_idx]
                if child not in index_of:
                    index_of[child] = low[child] = counter
                    counter += 1
                    tarjan_stack.append(child)
                    on_stack.add(child)
                    work.append((child, 0))
                elif child in on_stack and index_of[child] < low[node]:
                    low[node] = index_of[child]
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    if low[node] < low[parent]:
                        low[parent] = low[node]
                if low[node] == index_of[node]:
                    component: List[str] = []
                    while True:
                        member = tarjan_stack.pop()
                        on_stack.discard(member)
                        component.append(member)
                        if member == node:
                            break
                    components.append(component)

    return components


def analyze_circular_dependencies(
    file_module_pairs: List[Tuple[str, str, ast.AST]],
) -> List[Dict[str, Any]]:
    rule = CircularDependencyRule()

    for file_path, module_name, tree in file_module_pairs:
        rule.add_file(tree, file_path, module_name)

    return rule.analyze()
