"""Metadata-bound static import context for optional provider safety proofs."""

import ast
from bisect import bisect_left
from collections import ChainMap
from pathlib import Path

from skylos.analysis.ast_cache import run_memo

from .project_source import project_source_snapshot


def _base_snapshot_index(root: Path, snapshot: dict, base_roots):
    names_by_path = {}
    packages_by_path = {}
    modules = {}
    for raw_path, _parsed in snapshot.items():
        path = Path(raw_path)
        parts = list(path.relative_to(root).with_suffix("").parts)
        package = parts[-1] == "__init__"
        if package:
            parts.pop()
        names = {".".join(parts)}
        for import_root in base_roots:
            if path.is_relative_to(import_root):
                relative = list(path.relative_to(import_root).with_suffix("").parts)
                if package:
                    relative.pop()
                names.add(".".join(relative))
        if root.name.isidentifier():
            names.add(".".join([root.name, *parts]))
        if not parts:
            names.add("")
        frozen = frozenset(names)
        names_by_path[path] = frozen
        packages_by_path[path] = package
        for name in frozen:
            modules.setdefault(name, []).append(path)
    return (
        frozenset(base_roots),
        names_by_path,
        packages_by_path,
        {name: frozenset(paths) for name, paths in modules.items()},
        sorted(packages_by_path),
    )


def _import_root_overlay(root, sorted_paths, packages, names, modules):
    extra_names = {}
    extra_modules = {}
    start = bisect_left(sorted_paths, root)
    for index in range(start, len(sorted_paths)):
        path = sorted_paths[index]
        if not path.is_relative_to(root):
            break
        parts = path.relative_to(root).with_suffix("").parts
        name = ".".join(parts[:-1] if packages[path] else parts)
        if name not in names[path]:
            extra_names[path] = names[path] | {name}
            extra_modules.setdefault(name, set(modules.get(name, ()))).add(path)
    return extra_names, {name: frozenset(paths) for name, paths in extra_modules.items()}


def _import_nodes(tree):
    return tuple(
        node for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    )


class ProjectImports:
    def __init__(self, tree, source, root, snapshot):
        self.snapshot = snapshot
        self.source = source
        self.root = root
        self.complete = True
        self.modules = {}
        self.names = {}
        self.trees = {}
        self.paths = {}
        self.watch = set()
        self.budget = 8192
        self.provider_results = {}
        try:
            parsed = snapshot.get(source)
            if parsed is None or (
                parsed is not tree
                and ast.dump(parsed, include_attributes=False)
                != ast.dump(tree, include_attributes=False)
            ):
                self.complete = False
                return
            src = root / "src"
            base_roots = (root, src) if src.is_dir() else (root,)
            layout_key = (id(snapshot), base_roots)
            _snapshot, base = run_memo(
                ("project_imports_base", layout_key),
                lambda: (snapshot, _base_snapshot_index(root, snapshot, base_roots)),
            )
            base_roots, base_names, self.paths, base_modules, sorted_paths = base
            self.trees = snapshot if parsed is tree else ChainMap({source: tree}, snapshot)
            self.names, self.modules = base_names, base_modules
            search = set(base_roots)
            if source.parent not in search:
                search.add(source.parent)
                names, modules = run_memo(
                    ("project_imports_overlay", layout_key, source.parent),
                    lambda: _import_root_overlay(
                        source.parent, sorted_paths, self.paths, base_names, base_modules
                    ),
                )
                self.names = ChainMap(names, base_names)
                self.modules = ChainMap(modules, base_modules)
            if len(search) > 256:
                self.complete = False
                return
            self.search = search
            self.watch.update(search)
            pending = [source]
            visited = set()
            self.entries = []
            while pending:
                path = pending.pop()
                if path in visited:
                    continue
                visited.add(path)
                if len(visited) > 128:
                    self.complete = False
                    return
                parsed = self.trees[path]
                self.entries.append((path, parsed))
                imports = self.import_names(path, parsed)
                for imported in imports:
                    if not self.import_metadata_is_plain(imported):
                        self.complete = False
                        return
                    parts = imported.split(".")
                    for count in range(1, len(parts) + 1):
                        name = ".".join(parts[:count])
                        pending.extend(self.modules.get(name, ()))
            self.stamp = self.directory_stamp()
        except (OSError, RuntimeError, ValueError, TypeError, RecursionError):
            self.complete = False

    def import_names(self, path, tree):
        result = set()
        nodes = run_memo(("project_import_nodes", tree), lambda: _import_nodes(tree))
        for node in nodes:
            if isinstance(node, ast.Import):
                result.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    bases = set()
                    for name in self.names[path]:
                        package = name if self.paths[path] else name.rpartition(".")[0]
                        parts = package.split(".") if package else []
                        if node.level <= len(parts) + 1:
                            bases.add(".".join(parts[: len(parts) - node.level + 1]))
                    if not bases:
                        self.complete = False
                        return set()
                else:
                    bases = {""}
                for base in bases:
                    base = ".".join(part for part in (base, node.module) if part)
                    if base:
                        result.add(base)
                    result.update(
                        ".".join(part for part in (base, alias.name) if part)
                        for alias in node.names
                        if alias.name != "*"
                    )
        return result

    def import_metadata_is_plain(self, imported):
        parts = imported.split(".")
        if not all(part.isidentifier() for part in parts):
            return False
        for directory in self.search:
            for count in range(1, len(parts) + 1):
                self.budget -= 1
                if self.budget < 0:
                    return False
                base = directory.joinpath(*parts[:count])
                self.watch.add(base.parent)
                source = []
                for candidate in base.parent.glob(base.name + ".*"):
                    if candidate.is_symlink():
                        return False
                    if candidate.suffix in {".so", ".pyd", ".pyc", ".pyo"}:
                        return False
                    if candidate.suffix in {".py", ".pyw", ".pyi"}:
                        source.append(candidate)
                if len(source) > 1:
                    # Runtime source/stub competition does not prove identity.
                    return False
                if base.is_symlink():
                    return False
                if base.is_dir():
                    self.watch.add(base)
                    initializers = list(base.glob("__init__.*"))
                    if any(
                        item.is_symlink()
                        or item.suffix in {".so", ".pyd", ".pyc", ".pyo"}
                        for item in initializers
                    ):
                        return False
                    if source and initializers:
                        return False
        return True

    def directory_stamp(self):
        result = []
        for path in sorted(self.watch):
            try:
                stat = path.stat(follow_symlinks=False)
                result.append(
                    (
                        str(path),
                        stat.st_mode,
                        stat.st_mtime_ns,
                        stat.st_ctime_ns,
                        stat.st_ino,
                    )
                )
            except FileNotFoundError:
                result.append((str(path), None))
        return tuple(result)

    def fresh(self):
        try:
            return getattr(self, "stamp", None) == self.directory_stamp()
        except (OSError, RuntimeError, ValueError):
            return False

    def qualified_names(self, qualified):
        """Equate source/package/src labels only through actual source paths."""
        result = {qualified}
        parts = qualified.split(".")
        for count in range(len(parts) - 1, 0, -1):
            module = ".".join(parts[:count])
            matches = self.modules.get(module)
            if not matches:
                continue
            suffix = ".".join(parts[count:])
            for path in matches:
                result.update(
                    ".".join(part for part in (name, suffix) if part)
                    for name in self.names[path]
                )
            break
        return frozenset(result)

    def local_symbols(self, path, qualified_names):
        result = set()
        for name in self.names[path]:
            prefix = name + "." if name else ""
            for qualified in qualified_names:
                if qualified.startswith(prefix):
                    rest = qualified[len(prefix) :]
                    if rest:
                        result.add(rest)
        return result


class ProjectSourceChanged(RuntimeError):
    """A project changed while constructing an import proof."""


def project_import_context(tree, filename, project_root=None, *, source_snapshot=None):
    """Resolve imports using a fresh snapshot, or one validated by this proof."""
    try:
        source = Path(filename).resolve()
        root = Path(project_root).resolve() if project_root else source.parent
        if not source.is_relative_to(root):
            return None
        if source_snapshot is None:
            snapshot, complete = project_source_snapshot(root)
            if not complete:
                return None
        else:
            snapshot = source_snapshot
        cached = getattr(tree, "_skylos_project_import_context", None)
        if (
            cached is not None
            and cached.snapshot is snapshot
            and cached.source == source
            and cached.root == root
            and cached.fresh()
        ):
            return cached if cached.complete else None
        context = ProjectImports(tree, source, root, snapshot)
        if not hasattr(context, "stamp"):
            context.stamp = context.directory_stamp()
        tree._skylos_project_import_context = context
    except (OSError, RuntimeError, ValueError, TypeError, RecursionError):
        return None
    if source_snapshot is not None:
        latest, complete = project_source_snapshot(root)
        if not complete or latest is not snapshot:
            raise ProjectSourceChanged
    return context if context.complete else None
