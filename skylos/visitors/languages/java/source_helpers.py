"""Bounded, source-only summaries for directly referenced local Java helpers.

Only exact imports, qualified names, and same-package classes beneath a
package-verified source root are considered. Unknown helpers never prove safety.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING

from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.visitors.languages.java.core import JAVA_LANG, _get_parser
from skylos.visitors.languages.java.tree_nodes import tree_nodes

if TYPE_CHECKING:
    from skylos.visitors.languages.java.helper_sinks import HelperSinks
    from skylos.visitors.languages.java.summaries import JavaHelperSummary


MAX_HELPER_FILES = 32
MAX_KEPT_SUMMARIES = 128
MAX_HELPER_SOURCE_BYTES = 256 * 1024
MAX_HELPER_TOTAL_BYTES = 2 * 1024 * 1024
MAX_HELPER_METHODS = 256
MAX_HELPER_FIELDS = 128
MAX_HELPER_NODES = 50_000
MAX_HELPER_IMPORTS = 256
MAX_HELPER_TYPES = 128
MAX_QUALIFIED_NAME_CHARS = 1024
MAX_PACKAGE_SEGMENTS = 64
MAX_SOURCE_ROOT_ANCESTORS = 64

_FILE_SUMMARIES: dict[tuple[Path, int, bytes], dict] = {}
_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\Z")
_TYPE_DECLARATIONS = {
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
}
_PROJECT_MARKERS = (
    ".git",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
)


def _is_file_or_folder(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(mode) or stat.S_ISDIR(mode)


def _qualified_parts(name: str) -> tuple[str, ...] | None:
    if not name or len(name) > MAX_QUALIFIED_NAME_CHARS:
        return None
    parts = tuple(name.split("."))
    if len(parts) > MAX_PACKAGE_SEGMENTS or any(
        _IDENTIFIER.fullmatch(part) is None for part in parts
    ):
        return None
    return parts


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="strict")


def _package_name(root_node, source: bytes) -> str | None:
    declarations = [
        node for node in root_node.named_children if node.type == "package_declaration"
    ]
    if not declarations:
        return ""
    if len(declarations) != 1:
        return None
    names = [
        node
        for node in declarations[0].named_children
        if node.type in {"identifier", "scoped_identifier"}
    ]
    if len(names) != 1:
        return None
    name = _text(source, names[0])
    return name if _qualified_parts(name) is not None else None


def _is_in_package(root_node, source: bytes, package: tuple[str, ...]) -> bool:
    try:
        declared = _package_name(root_node, source)
    except UnicodeError:
        return False
    return not root_node.has_error and declared == ".".join(package)


def _bounded_nodes(root_node) -> list:
    nodes = [node for node in tree_nodes(root_node).all if node.is_named]
    if len(nodes) > MAX_HELPER_NODES:
        raise ValueError("Java helper node limit exceeded")
    return nodes


@dataclass
class HelperFiles:
    """The other files that one scan has looked into, and what that took."""

    analyzers: dict[str, object] = field(default_factory=dict)
    bytes_read: int = 0
    limit_reached: bool = False
    # See ``HelperSinks``.
    depth: int = 0
    walks: int = 0
    _boundaries: dict[Path, Path | None] = field(default_factory=dict)
    _marked: dict[Path, bool] = field(default_factory=dict)

    def boundary_of(self, folder: Path) -> Path | None:
        """The nearest folder above that holds the sources of a project."""
        if folder not in self._boundaries:
            self._boundaries[folder] = self._find_boundary(folder)
        return self._boundaries[folder]

    def _find_boundary(self, folder: Path) -> Path | None:
        current = folder
        for _ in range(MAX_SOURCE_ROOT_ANCESTORS):
            if (
                current.name == "java"
                and current.parent.name in {"main", "test"}
                and current.parent.parent.name == "src"
            ):
                return current
            if self._has_project_marker(current):
                return current
            if current.parent == current:
                return None
            current = current.parent
        return None

    def _has_project_marker(self, folder: Path) -> bool:
        if folder not in self._marked:
            self._marked[folder] = any(
                _is_file_or_folder(folder / marker) for marker in _PROJECT_MARKERS
            )
        return self._marked[folder]


class JavaSourceHelpers:
    def __init__(
        self,
        root_node,
        file_path: str,
        source_bytes: bytes,
        files: HelperFiles | None = None,
    ) -> None:
        self.files = files or HelperFiles()
        self.package_name: str | None = None
        self._root: Path | None = None
        self._caller_path: Path | None = None
        self._same_package_only = False
        self._imports: dict[str, set[str]] = {}
        self._blocked_names: set[str] = set()
        self._local_types: Counter[str] = Counter()
        self._top_level_types: set[str] = set()
        self._cache: dict[str, dict[tuple[str, int], JavaHelperSummary]] = {}
        self._declarations: dict[str, tuple] = {}
        self._declaration_bytes_read = 0
        self._files: dict[str, bool] = {}
        self._names_valid = False
        if root_node is None or root_node.has_error:
            return
        try:
            self.package_name = _package_name(root_node, source_bytes)
            if self.package_name is None:
                return
            self._collect_names(root_node, source_bytes)
            self._names_valid = True
            self._root, self._caller_path = self._source_root(file_path)
        except (OSError, UnicodeError, ValueError):
            self._root = None
            self._imports.clear()
            self._blocked_names.clear()
            self._local_types.clear()
            self._top_level_types.clear()
            self._names_valid = False

    def matches_type(self, raw_type: str, qualified_name: str) -> bool:
        """Match an exact imported/qualified type without simple-name guessing."""
        return self._names_valid and self._resolve_type(raw_type) == qualified_name

    def local_type_name(self, raw_type: str) -> str | None:
        """Resolve only unambiguous types declared in the caller source file."""
        parts = _qualified_parts(raw_type)
        if parts is None:
            return None
        simple_name = parts[-1]
        if self._local_types[simple_name] != 1:
            return None
        if len(parts) == 1:
            return simple_name
        if simple_name not in self._top_level_types:
            return None
        qualified_name = (
            f"{self.package_name}.{simple_name}" if self.package_name else simple_name
        )
        return simple_name if raw_type == qualified_name else None

    def summary(
        self, raw_type: str, method: str, arity: int
    ) -> JavaHelperSummary | None:
        """Return positive local-source evidence, never an external safety proof."""
        if arity < 0 or _IDENTIFIER.fullmatch(method) is None:
            return None
        qualified_name = self._project_type(raw_type)
        if qualified_name is None:
            return None
        if qualified_name not in self._cache:
            self._cache[qualified_name] = self._load_summaries(qualified_name)
        return self._cache[qualified_name].get((method, arity))

    @property
    def limit_reached(self) -> bool:
        return self.files.limit_reached

    def sink_owners(self, raw_type: str) -> Iterator[tuple[HelperSinks, str]]:
        """Where the methods of a project type are: its own file, and for an
        interface also the class that is named after it and implements it."""
        qualified_name = self._project_type(raw_type)
        analyzer = self._analyzer_for(qualified_name) if qualified_name else None
        if analyzer is None:
            return
        package, _, name = qualified_name.rpartition(".")
        yield analyzer.helper_sinks, name
        if analyzer.declared_type(name).type != "interface_declaration":
            return
        for candidate in (f"{package}.impl.{name}Impl", f"{package}.{name}Impl"):
            analyzer = None
            if not self._same_package_only or candidate.rpartition(".")[0] == package:
                analyzer = self._analyzer_for(candidate)
            if analyzer is not None and analyzer.implements(f"{name}Impl", name):
                yield analyzer.helper_sinks, f"{name}Impl"

    def _analyzer_for(self, qualified_name: str):
        analyzers = self.files.analyzers
        if qualified_name not in analyzers:
            if len(analyzers) >= MAX_HELPER_FILES:
                self.files.limit_reached = True
                return None
            analyzers[qualified_name] = None
            try:
                analyzers[qualified_name] = self._load_analyzer(qualified_name)
            except (OSError, RecursionError, UnicodeError, ValueError):
                return None
        return analyzers[qualified_name]

    def type_declaration(self, raw_type: str) -> tuple:
        """Return the declaration node and source bytes of a project type.

        This has its own read budget, so looking up types cannot use up the one
        for helper summaries."""
        missing = (None, b"")
        qualified_name = self._project_type(raw_type)
        if qualified_name is None:
            return missing
        if qualified_name not in self._declarations:
            if len(self._declarations) >= MAX_HELPER_FILES:
                return missing
            self._declarations[qualified_name] = self._load_declaration(qualified_name)
        return self._declarations[qualified_name]

    def has_file(self, raw_type: str) -> bool:
        """Whether a type of this name is declared in another project file."""
        if raw_type not in self._files:
            qualified_name = self._project_type(raw_type)
            path = self._helper_path(_qualified_parts(qualified_name or ""))
            self._files[raw_type] = path is not None and path.is_file()
        return self._files[raw_type]

    def has_neighbour(self, raw_type: str, name: str) -> bool:
        """Whether the package of a project type may declare the type ``name``."""
        qualified_name = self._project_type(raw_type)
        path = self._helper_path(_qualified_parts(qualified_name or ""))
        return path is None or path.with_name(f"{name}.java").is_file()

    def _project_type(self, raw_type: str) -> str | None:
        if self._root is None:
            return None
        qualified_name = self._resolve_type(raw_type)
        if qualified_name is None:
            return None
        if (
            self._same_package_only
            and qualified_name.rpartition(".")[0] != self.package_name
        ):
            return None
        return qualified_name

    def _collect_names(self, root_node, source: bytes) -> None:
        import_count = 0
        for node in root_node.named_children:
            if node.type in _TYPE_DECLARATIONS:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    self._top_level_types.add(_text(source, name_node))
            if node.type != "import_declaration":
                continue
            import_count += 1
            if import_count > MAX_HELPER_IMPORTS:
                raise ValueError("Java helper import limit exceeded")
            if any(child.type == "asterisk" for child in node.named_children):
                continue
            names = [
                child
                for child in node.named_children
                if child.type in {"identifier", "scoped_identifier"}
            ]
            if len(names) != 1:
                raise ValueError("Ambiguous Java import")
            qualified_name = _text(source, names[0])
            parts = _qualified_parts(qualified_name)
            if parts is None or len(parts) < 2:
                raise ValueError("Unsupported Java import")
            if any(child.type == "static" for child in node.children):
                self._blocked_names.add(parts[-1])
                continue
            self._imports.setdefault(parts[-1], set()).add(qualified_name)
        for node in _bounded_nodes(root_node):
            if node.type not in _TYPE_DECLARATIONS:
                continue
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                self._local_types[_text(source, name_node)] += 1
            if self._local_types.total() > MAX_HELPER_TYPES:
                raise ValueError("Java helper type limit exceeded")

    def _source_root(self, file_path: str) -> tuple[Path | None, Path | None]:
        caller = Path(file_path).absolute()
        if caller.suffix != ".java" or ".." in caller.parts:
            return None, None
        package_parts = self.package_name.split(".") if self.package_name else []
        current = caller.parent
        if caller.is_symlink() or not caller.is_file():
            return None, None
        for component in reversed(package_parts):
            if current.name != component or current.is_symlink():
                return None, None
            current = current.parent
        if current.is_symlink() or current.parent == current:
            return None, None
        root = current.resolve(strict=True)
        boundary = self.files.boundary_of(caller.parent)
        if boundary is not None:
            try:
                root.relative_to(boundary.resolve(strict=True))
            except ValueError:
                return None, None
        # Package text alone is not authority to search across a repository or
        # filesystem. Without an anchor, only the caller's sibling source files
        # are eligible. Default-package helpers likewise stay in one directory.
        self._same_package_only = boundary is None or not self.package_name
        return root, root.joinpath(*package_parts, caller.name)

    def _resolve_type(self, raw_type: str) -> str | None:
        parts = _qualified_parts(raw_type)
        if parts is None:
            return None
        if len(parts) > 1:
            # A leading local type makes this a nested-type reference, not a
            # package-qualified class. Nested ownership is outside this slice.
            if parts[0] in self._local_types or parts[0] in self._imports:
                return None
            return raw_type
        simple_name = parts[0]
        if simple_name in self._local_types or simple_name in self._blocked_names:
            return None
        imports = self._imports.get(simple_name, set())
        if imports:
            return next(iter(imports)) if len(imports) == 1 else None
        return (
            f"{self.package_name}.{simple_name}" if self.package_name else simple_name
        )

    def _helper_path(self, parts: tuple[str, ...] | None) -> Path | None:
        if parts is None or self._root is None or JAVA_LANG is None:
            return None
        candidate = self._root.joinpath(*parts[:-1], f"{parts[-1]}.java")
        if candidate == self._caller_path:
            return None
        boundary = self.files.boundary_of(candidate.parent)
        if boundary is not None:
            try:
                self._root.relative_to(boundary)
            except ValueError:
                return None
        return candidate

    def _read_helper(self, candidate: Path, remaining: int) -> str | None:
        # Most names belong to a library, and the safe way to open a file is slow.
        if not os.path.lexists(candidate):
            return None
        return read_project_text_no_symlink(
            self._root,
            candidate,
            max_bytes=min(MAX_HELPER_SOURCE_BYTES, remaining),
            encoding="utf-8",
        )

    def _load_declaration(self, qualified_name: str) -> tuple:
        missing = (None, b"")
        parts = _qualified_parts(qualified_name)
        candidate = self._helper_path(parts)
        remaining = MAX_HELPER_TOTAL_BYTES - self._declaration_bytes_read
        if candidate is None or remaining <= 0:
            return missing
        text = self._read_helper(candidate, remaining)
        if text is None:
            return missing
        source = text.encode("utf-8")
        self._declaration_bytes_read += len(source)
        root_node = _get_parser(JAVA_LANG).parse(source).root_node
        if not _is_in_package(root_node, source, parts[:-1]):
            return missing
        declared = [
            node
            for node in root_node.named_children
            if node.type in _TYPE_DECLARATIONS
            and _text(source, node.child_by_field_name("name")) == parts[-1]
        ]
        return (declared[0], source) if declared else missing

    def _load_analyzer(self, qualified_name: str):
        """Read and summarize one other file. It gets no summaries of the files
        that it uses itself, but the search for dangerous calls can go on there."""
        from skylos.visitors.languages.java.flow import JavaSecurityFlowAnalyzer
        from skylos.visitors.languages.java.helper_sinks import HelperSinks
        from skylos.visitors.languages.java.summaries import HelperSummaries

        parts = _qualified_parts(qualified_name)
        candidate = self._helper_path(parts)
        if candidate is None:
            return None
        remaining = MAX_HELPER_TOTAL_BYTES - self.files.bytes_read
        if remaining <= 0:
            self.files.limit_reached = True
            return None
        source_text = self._read_helper(candidate, remaining)
        if source_text is None:
            return None
        source = source_text.encode("utf-8")
        self.files.bytes_read += len(source)
        root_node = _get_parser(JAVA_LANG).parse(source).root_node
        if not _is_in_package(root_node, source, parts[:-1]):
            return None
        analyzer = JavaSecurityFlowAnalyzer(
            root_node, str(candidate), source, enable_source_helpers=False
        )
        if not self._valid_helper(root_node, source, parts[-1]):
            return None
        sources = JavaSourceHelpers(root_node, str(candidate), source, self.files)
        analyzer.helper_sinks = HelperSinks(analyzer, sources)
        # What the methods of a file return depends on its text and on the types
        # that the project declares, so the next scanned file can use it again.
        key = (candidate, candidate.parent.stat().st_mtime_ns, source)
        if key not in _FILE_SUMMARIES:
            if len(_FILE_SUMMARIES) >= MAX_KEPT_SUMMARIES:
                _FILE_SUMMARIES.clear()
            analyzer.summarizing = True
            _FILE_SUMMARIES[key] = HelperSummaries(analyzer).collect()
            analyzer.summarizing = False
        analyzer.helper_summaries = _FILE_SUMMARIES[key]
        return analyzer

    def _load_summaries(self, qualified_name: str) -> dict:
        analyzer = self._analyzer_for(qualified_name)
        if analyzer is None:
            return {}
        name = qualified_name.rpartition(".")[2]
        # Argument-only propagation is already covered by the normal call
        # fallback. Returning such a summary would discard receiver taint
        # and could turn this source lookup into an unintended safety proof.
        return {
            (method, arity): summary
            for (owner, method, arity), summary in analyzer.helper_summaries.items()
            if owner == name
            and len(analyzer.methods_of(name, method, arity)) == 1
            and summary.returns_request_source
        }

    @staticmethod
    def _valid_helper(root_node, source: bytes, expected_name: str) -> bool:
        matches = []
        methods = 0
        fields = 0
        for node in _bounded_nodes(root_node):
            if node.type == "method_declaration":
                methods += 1
            elif node.type == "field_declaration":
                fields += len(node.children_by_field_name("declarator"))
            elif node.type in _TYPE_DECLARATIONS:
                name_node = node.child_by_field_name("name")
                if name_node is not None and _text(source, name_node) == expected_name:
                    matches.append(node)
            if methods > MAX_HELPER_METHODS or fields > MAX_HELPER_FIELDS:
                return False
        return len(matches) == 1 and matches[0].parent == root_node
