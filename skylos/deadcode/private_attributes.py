"""Unread / write-only private Python instance attributes (SKY-U003).

Conservatively detects ``self._attr`` attributes assigned inside closed,
non-inherited, non-introspected Python classes when never read anywhere inside
the class or the rest of the scanned project.
"""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.analysis.ast_cache import MODE_SAFE_IGNORE_1MB, load_python_module
from skylos.core.test_paths import is_test_source_file
from skylos.deadcode._reachability_bindings import bound_names, namespace_name
from skylos.deadcode._registration_common import (
    _first_param,
    _own_body_nodes,
)
from skylos.deadcode.confidence import CONFIDENCE_CAPS
from skylos.visitors.base import _class_body_bound_names

RULE_ID = "SKY-U003"
_BUILTINS_MODULE = "builtins"
_ATTRIBUTE_READERS = frozenset({"getattr", "hasattr", "delattr"})

_DYNAMIC_NAMES = frozenset(
    {
        "getattr",
        "setattr",
        "delattr",
        "hasattr",
        "vars",
        "__dict__",
        "asdict",
        "astuple",
        "deepcopy",
        "copy",
        "pickle",
        "cloudpickle",
        "dill",
        "jsonpickle",
        "inspect",
    }
)


def _attr_tail(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _attr_tail(node.func)
    return ""


def _class_is_closed_candidate(cls: ast.ClassDef) -> bool:
    if cls.decorator_list or cls.keywords:
        return False
    for base in cls.bases:
        if not (isinstance(base, ast.Name) and base.id == "object"):
            return False
    return True


def _module_uses_dynamic_introspection(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _DYNAMIC_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in {"__dict__", "__slots__"}:
            return True
    return False


_DESCRIPTOR_DUNDERS = frozenset(
    {
        "__getattr__",
        "__getattribute__",
        "__setattr__",
        "__delattr__",
        "__getstate__",
        "__setstate__",
        "__reduce__",
        "__reduce_ex__",
    }
)


def _is_private_attr_name(name: str) -> bool:
    if not name or not name.startswith("_") or name == "_":
        return False
    if name.startswith("__") and name.endswith("__"):
        return False
    return True


def _is_self_attr(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    )


def _record_self_write(target: ast.AST, writes: dict[str, int]) -> None:
    if _is_self_attr(target) and _is_private_attr_name(target.attr):
        writes.setdefault(target.attr, target.lineno)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _record_self_write(elt, writes)
    elif isinstance(target, ast.Starred):
        _record_self_write(target.value, writes)


def _record_self_assignments(node: ast.AST, writes: dict[str, int]) -> None:
    if isinstance(node, ast.Assign):
        for tgt in node.targets:
            _record_self_write(tgt, writes)
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        _record_self_write(node.target, writes)


def _self_read(node: ast.AST) -> str | None:
    if isinstance(node, ast.AugAssign):
        return node.target.attr if _is_self_attr(node.target) else None
    if _is_self_attr(node) and isinstance(node.ctx, (ast.Load, ast.Del)):
        return node.attr
    return None


def _record_method_attrs(
    stmt: ast.FunctionDef | ast.AsyncFunctionDef,
    writes: dict[str, int],
    reads: set[str],
) -> None:
    if _first_param(stmt) != "self":
        return
    reads.update(name for node in ast.walk(stmt) if (name := _self_read(node)))
    if stmt.decorator_list or "self" in bound_names(stmt.body).counts:
        return
    for node in _own_body_nodes(stmt):
        _record_self_assignments(node, writes)


def _collect_class_self_writes_and_reads(
    cls: ast.ClassDef,
) -> tuple[dict[str, int], set[str]]:
    writes: dict[str, int] = {}
    reads: set[str] = set()
    for stmt in cls.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _record_method_attrs(stmt, writes, reads)
    return writes, reads


def _base_names(trees: dict[Path, ast.Module]) -> set[str]:
    return {
        tail
        for tree in trees.values()
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
        for base in node.bases
        if (tail := _attr_tail(base.value if isinstance(base, ast.Subscript) else base))
    }


def _imported_attribute_readers(node: ast.ImportFrom) -> set[str]:
    return {
        alias.asname or alias.name
        for alias in node.names
        if alias.name in _ATTRIBUTE_READERS
    }


def _attribute_reader_names(tree: ast.Module) -> tuple[set[str], set[str]]:
    readers = set(_ATTRIBUTE_READERS)
    modules = {_BUILTINS_MODULE}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == _BUILTINS_MODULE
            )
        elif isinstance(node, ast.ImportFrom) and (node.module, node.level) == (
            _BUILTINS_MODULE,
            0,
        ):
            readers.update(_imported_attribute_readers(node))
    return readers, modules


def _builtin_reader(node: ast.AST, readers: set[str], modules: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in readers
    return (
        isinstance(node, ast.Attribute)
        and node.attr in _ATTRIBUTE_READERS
        and isinstance(node.value, ast.Name)
        and node.value.id in modules
    )


def _reflected_attribute(
    node: ast.AST, readers: set[str], modules: set[str]
) -> str | None:
    if not isinstance(node, ast.Call) or len(node.args) < 2:
        return None
    if not _builtin_reader(node.func, readers, modules):
        return None
    attr = node.args[1]
    return (
        attr.value
        if isinstance(attr, ast.Constant) and isinstance(attr.value, str)
        else None
    )


def _collect_non_self_attr_reads(trees: dict[Path, ast.Module]) -> set[str]:
    """Collect every attribute name read on any non-``self`` expression across files."""
    read_attrs: set[str] = set()
    for tree in trees.values():
        readers, modules = _attribute_reader_names(tree)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, (ast.Load, ast.Del))
                and not (isinstance(node.value, ast.Name) and node.value.id == "self")
            ):
                read_attrs.add(node.attr)
            reflected = _reflected_attribute(node, readers, modules)
            if reflected is not None:
                read_attrs.add(reflected)
    return read_attrs


def _parse_python_files(files: list[Path], root: Path) -> dict[Path, ast.Module] | None:
    trees: dict[Path, ast.Module] = {}
    for raw in files:
        path = Path(raw)
        if path.suffix != ".py":
            continue
        if path.is_symlink():
            return None
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError):
            return None
        if not resolved.is_relative_to(root):
            return None
        _, tree = load_python_module(resolved, mode=MODE_SAFE_IGNORE_1MB)
        if tree is None:
            return None
        trees[resolved] = tree
    return trees


def _unused_class_writes(
    cls: ast.ClassDef, external_reads: set[str]
) -> list[tuple[str, int]]:
    class_bindings = set().union(*(_class_body_bound_names(stmt) for stmt in cls.body))
    if "__slots__" in class_bindings or _DESCRIPTOR_DUNDERS & class_bindings:
        return []
    writes, reads = _collect_class_self_writes_and_reads(cls)
    excluded = class_bindings | reads
    return [
        (attr, line)
        for attr, line in sorted(writes.items(), key=lambda item: item[1])
        if attr not in excluded
        and attr not in external_reads
        and namespace_name(cls.name, attr) not in external_reads
    ]


def _scan_module_classes(
    path: Path,
    tree: ast.Module,
    subclasses: set[tuple[Path, int]],
    external_reads: set[str],
    conf: int,
) -> list[dict]:
    if is_test_source_file(path) or _module_uses_dynamic_introspection(tree):
        return []
    out: list[dict] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        if (path, node.lineno) in subclasses or not _class_is_closed_candidate(node):
            continue
        for attr, line in _unused_class_writes(node, external_reads):
            out.append(
                {
                    "name": f"{node.name}.{attr}",
                    "simple_name": attr,
                    "type": "variable",
                    "file": str(path),
                    "line": line,
                    "confidence": conf,
                    "rule_id": RULE_ID,
                    "message": (
                        f"Private instance attribute 'self.{attr}' on '{node.name}' "
                        "is written but never read."
                    ),
                }
            )
    return out


def find_unused_private_attributes(
    files: list[Path],
    project_root: str | Path,
    analysis_errors: list,
    subclassed_sites: set[tuple[str, int]],
) -> list[dict]:
    if analysis_errors:
        return []
    trees = _parse_python_files(files, Path(project_root).resolve())
    if not trees:
        return []
    base_names = _base_names(trees)
    subclasses = {(Path(path).resolve(), line) for path, line in subclassed_sites}
    subclasses.update(
        (path, node.lineno)
        for path, tree in trees.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name in base_names
    )
    external_reads = _collect_non_self_attr_reads(trees)
    conf = CONFIDENCE_CAPS.get("python_private_attr", 85)
    findings: list[dict] = []
    for path, tree in sorted(trees.items()):
        findings.extend(
            _scan_module_classes(path, tree, subclasses, external_reads, conf)
        )
    return findings
