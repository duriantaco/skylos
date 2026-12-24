from __future__ import annotations

from pathlib import Path, PurePosixPath

from skylos.changemap.symbols import ParsedFile, module_name, parse_source
from skylos.changemap.ts_imports import Resolver, is_ts_path, ts_module_name
from skylos.changemap.ts_symbols import parse_ts_source

PYTHON_SUFFIX = ".py"
GO_SUFFIX = ".go"
GO_PREFIX = "go:"


def is_mapped(path: str) -> bool:
    return path.endswith(GO_SUFFIX) or supports_refactor_proof(path)


def supports_refactor_proof(path: str) -> bool:
    """A review map alone does not establish equivalent bindings after a move."""
    return path.endswith(PYTHON_SUFFIX) or is_ts_path(path)


def language(path: str) -> str:
    if path.endswith(GO_SUFFIX):
        return "Go"
    if is_ts_path(path):
        return "TypeScript/JavaScript"
    return "Python"


def any_module_name(root: Path, path: str) -> str:
    if path.endswith(GO_SUFFIX):
        from skylos.changemap.go_symbols import package_path

        return package_path(root, PurePosixPath(path).parent)
    if is_ts_path(path):
        return ts_module_name(path)
    return module_name(root, path)


def module_names(root: Path, paths: set[str]) -> dict[str, str]:
    modules = {}
    packages = {}
    for path in sorted(paths):
        if path.endswith(GO_SUFFIX):
            folder = PurePosixPath(path).parent
            if folder not in packages:
                packages[folder] = any_module_name(root, path)
            modules[path] = packages[folder]
        else:
            modules[path] = any_module_name(root, path)
    return modules


def parse_any(module: str, path: str, source: str, resolver: Resolver) -> ParsedFile | None:
    if path.endswith(GO_SUFFIX):
        from skylos.changemap.go_symbols import parse_go_source

        return parse_go_source(module, path, source)
    if is_ts_path(path):
        return parse_ts_source(module, path, source, resolver)
    return parse_source(module, path, source)


def same_language(first: str, second: str) -> bool:
    return language(first) == language(second)
