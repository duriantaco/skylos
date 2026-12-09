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
from skylos.rules.danger._tito_guards import SAFE_FULL_SANITIZERS
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.import_proof import provider_effects_are_stable
from skylos.rules.danger.module_namespace import module_name_for, module_rebinding
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_BUILTINS = SAFE_FULL_SANITIZERS | {"str", "repr", "bytes", "open", "frozenset"}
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
        "ipaddress",
    }
)


class PythonGuardBindings:
    def __init__(self, tree, path):
        self.tree = tree
        self.path = Path(path)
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

    def imports_for(self, func):
        return imports_in_scope(self.module_imports, func, self.tables)

    def locals_for(self, func):
        return _module_bindings(func)

    def resolve(self, func, node, local_modules=()):
        if isinstance(node, ast.Name) and id(node) in self.builtin_loads:
            return node.id
        name = dotted_name(node)
        provider = self.sources.resolved_import(func, name) if name else None
        root = provider.split(".", 1)[0] if provider else ""
        if root not in _NATIVE_ROOTS or root in local_modules:
            return ""
        if provider not in self.provider_cache:
            self.provider_cache[provider] = provider_effects_are_stable(
                provider, self.tree
            )
        if not self.provider_cache[provider]:
            return ""
        if root == "builtins":
            name = provider.partition(".")[2]
            return name if name in _BUILTINS else ""
        return provider

    def stable_module_bindings(self):
        opaque, rebound = self.module_writes
        if opaque:
            return {}
        return {
            name: value[0]
            for name, value in _module_bindings(self.tree).items()
            if len(value) == 1 and value[0] is not None and name not in rebound
        }

    def can_use_read_only_value(self, owner, name):
        if owner not in self.tables.mutable_references:
            self.tables.mutable_references[owner] = self.tables._mutable_references(
                owner
            )
        refs = self.tables.mutable_references[owner]
        return refs is not None and name not in refs


def python_guard_bindings(tree, path):
    return run_memo(
        ("python guard bindings", tree, path), lambda: PythonGuardBindings(tree, path)
    )
