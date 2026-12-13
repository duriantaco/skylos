"""Lexical source and provider bindings shared by the Python guard passes."""

from __future__ import annotations

import ast
from functools import cached_property
from pathlib import Path

from skylos.analysis.ast_cache import run_memo
from skylos.rules.danger._cross_file_target import (
    _module_bindings,
    dotted_name,
    imports_in_scope,
    module_import_map,
)
from skylos.rules.danger._literal_tables import LiteralTables
from skylos.rules.danger._tito_guards import SAFE_BUILTINS
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.danger_cmd.cmd_flow import shell_data_calls
from skylos.rules.danger.import_proof import provider_binding_is_stable
from skylos.rules.danger.module_namespace import module_name_for, module_rebinding
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_BUILTINS = SAFE_BUILTINS | {"str", "repr", "bytes", "open", "frozenset"}
_NATIVE_ROOTS = frozenset(
    {
        "builtins",
        "os",
        "posixpath",
        "pathlib",
        "re",
        "regex",
        "shlex",
        "subprocess",
        "shutil",
        "requests",
        "httpx",
        "urllib",
        "flask",
        "html",
        "markupsafe",
        "django",
        "psycopg2",
        "psycopg",
        "werkzeug",
        "jinja2",
        "mako",
        "tornado",
        "tempfile",
        "ipaddress",
        "sys",
        "uuid",
        "bottle",
        "flask_restful",
        "flask_restx",
    }
)


class PythonGuardBindings:
    def __init__(self, tree, path, project_root=None):
        self.tree = tree
        self.path = Path(path)
        self.project_root = project_root
        self.tables = LiteralTables(tree)
        self.sources = UntrustedSourceIndex(tree)
        self.provider_cache = {}

    @cached_property
    def builtin_loads(self):
        return builtin_references(self.tree, _BUILTINS)

    @cached_property
    def module_imports(self):
        return module_import_map(self.tree, self.path)

    @cached_property
    def module_writes(self):
        return module_rebinding(self.tree, module_name_for(self.path))

    @cached_property
    def declared_globals(self):
        return frozenset(
            name
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Global)
            for name in node.names
        )

    @cached_property
    def shell_data_calls(self):
        return shell_data_calls(self.tree, self.path, self.project_root)

    def imports_for(self, func):
        return imports_in_scope(self.module_imports, func, self.tables)

    def locals_for(self, func):
        return _module_bindings(func)

    def resolve(self, func, node, local_modules=(), *, candidates=None):
        if isinstance(node, ast.Name) and id(node) in self.builtin_loads:
            return node.id if candidates is None or node.id in candidates else ""
        name = dotted_name(node)
        provider = self.sources.resolved_import(func, name) if name else None
        root = provider.split(".", 1)[0] if provider else ""
        if root not in _NATIVE_ROOTS or root in local_modules:
            return ""
        resolved = provider
        if root == "builtins":
            resolved = provider.partition(".")[2]
            if resolved not in _BUILTINS:
                return ""
        if candidates is not None and resolved not in candidates:
            return ""
        if provider not in self.provider_cache:
            self.provider_cache[provider] = provider_binding_is_stable(
                provider, self.tree, self.path, self.project_root
            )
        return resolved if self.provider_cache[provider] else ""

    def stable_module_bindings(self):
        opaque, rebound = self.module_writes
        if opaque:
            return {}
        return {
            name: value[0]
            for name, value in _module_bindings(self.tree).items()
            if len(value) == 1
            and value[0] is not None
            and name not in rebound
            and name not in self.declared_globals
        }

    def stable_module_scalars(self, func=None):
        local_names = self.locals_for(func) if func is not None else {}
        return {
            name: value.value
            for name, value in self.stable_module_bindings().items()
            if isinstance(value, ast.Constant) and name not in local_names
        }

    def can_use_read_only_value(self, owner, name):
        if owner not in self.tables.mutable_references:
            self.tables.mutable_references[owner] = self.tables._mutable_references(
                owner
            )
        refs = self.tables.mutable_references[owner]
        return refs is not None and name not in refs


def python_guard_bindings(tree, path, *, project_root=None):
    return run_memo(
        ("python guard bindings", tree, path, project_root),
        lambda: PythonGuardBindings(tree, path, project_root),
    )
