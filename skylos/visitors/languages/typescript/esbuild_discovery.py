"""Reachable static entry-point discovery for esbuild build scripts."""

from __future__ import annotations

import os
from itertools import islice, repeat

from skylos.core.js_ast import first_call_argument

from .esbuild_param_helpers import (
    module_create_require_imports,
    require_call_callee,
)
from .esbuild_reachability import _EsbuildReachabilityWalker
from .esbuild_scope_helpers import (
    _BUILD_METHODS,
    _ESBUILD_SPEC,
    _MEMBER_ACCESS,
    _NODE_MODULE_SPECS,
    _cjs_bindings,
    _duplicate_top_names,
    _ident,
    _is_name_shadowed_at,
    _is_require_esbuild,
    _mutated_target,
    _node_shadows_name_in_expr_ancestor,
    _pattern_methods,
    _prop_name,
    _top_declarators,
    _top_import_names,
    _top_level_shadows_name,
    esbuild_import_bindings,
)
from .esbuild_static import (
    _MAX_STEPS as _STATIC_MAX_STEPS,
    UNKNOWN,
    EsbuildStaticOptions,
    _nodes,
    _unwrap,
    esbuild_entry_values,
)
from .safe_glob import resolve_bounded_base

_MAX_STEPS = 100_000
_CREATE_REQUIRE_NAMES = frozenset({"createRequire"})


class _ReachableEsbuildStaticOptions(EsbuildStaticOptions):
    """Static option folder that respects local build aliases, bracket calls, and shadowing."""

    def __init__(self, analyzer: _EsbuildScriptAnalyzer) -> None:
        self._analyzer = analyzer
        super().__init__(
            analyzer.source,
            analyzer.root,
            analyzer.config_path,
            analyzer.base_dir,
            {name for scope, name in analyzer.direct if scope == analyzer.root},
            {name for scope, name in analyzer.namespaces if scope == analyzer.root},
        )

    def _index_bindings(self, root) -> None:
        super()._index_bindings(root)
        self._analyzer.static_options = self
        self._analyzer._expand_aliases()

    def _is_build(self, node) -> bool:
        return self._analyzer._is_build_callee(node)

    def evaluate(self, node, *, before=None, local=None, depth=0):
        unwrapped = _unwrap(node)
        if unwrapped is not None and unwrapped.type == "identifier":
            name = self._ident(unwrapped)
            if name is None or (
                (local is None or name not in local)
                and self._resolve(unwrapped, name)[0] != self.root
            ):
                return UNKNOWN
        return super().evaluate(node, before=before, local=local, depth=depth)


class _EsbuildScriptAnalyzer:
    """Bounded reachable-call analyzer for one esbuild script AST."""

    def __init__(
        self,
        source: bytes,
        root_node,
        config_path: str,
        base_dir: str,
        *,
        allow_esm: bool,
        allow_cjs: bool,
    ) -> None:
        self.source, self.root = source, root_node
        self.config_path, self.base_dir = config_path, base_dir
        self.allow_esm, self.allow_cjs = allow_esm, allow_cjs
        self.direct: set[tuple[object, str]] = set()
        self.namespaces: set[tuple[object, str]] = set()
        self.create_require_direct: set[tuple[object, str]] = set()
        self.module_namespaces: set[tuple[object, str]] = set()
        self.trusted_requires: set[tuple[object, str]] = set()
        self.alias_parent: dict[tuple[object, str], tuple[object, str]] = {}
        self.decl_end: dict[tuple[object, str], int] = {}
        self.top_dupes = _duplicate_top_names(source, root_node)
        self.top_imports = _top_import_names(source, root_node)
        self.dupes: set[tuple[object, str]] = {(root_node, name) for name in self.top_dupes}
        self.reassigned: set[str] = set()
        self.reassigned_bindings: set[tuple[object, str]] = set()
        self.require_derived: set[tuple[object, str]] = set()
        self.static_options: EsbuildStaticOptions | None = None
        self.alias_exhausted = False

    def _is_unshadowed_global(self, ident_node, name: str) -> bool:
        if self.static_options is None:
            return not _top_level_shadows_name(self.source, self.root, name)
        scope, _ = self.static_options._resolve(ident_node, name)
        if scope != self.root:
            return False
        if name in self.static_options.scopes.get(self.root, ()) or name in self.top_imports:
            return False
        if (self.root, name) in self.reassigned_bindings:
            return False
        return not _node_shadows_name_in_expr_ancestor(self.source, ident_node, name)

    def _is_trusted_require_ident(self, ident_node) -> bool:
        if ident_node is None or ident_node.type != "identifier":
            return False
        if self.allow_cjs and _ident(self.source, ident_node) == "require":
            if self._is_unshadowed_global(ident_node, "require"):
                return True
        if self.static_options is None:
            return False
        return self._binding_ready(ident_node, self.trusted_requires) is not None

    def _is_require_module(self, node, specs: frozenset[str]) -> bool:
        fn = require_call_callee(self.source, node, specs)
        return fn is not None and self._is_trusted_require_ident(fn)

    def _is_require_esbuild(self, node) -> bool:
        return self._is_require_module(node, _ESBUILD_SPEC)

    def _is_create_require_callee(self, fn) -> bool:
        fn = _unwrap(fn)
        if fn is None:
            return False
        if fn.type == "identifier":
            return self._binding_ready(fn, self.create_require_direct) is not None
        if fn.type not in _MEMBER_ACCESS or _prop_name(self.source, fn) != "createRequire":
            return False
        obj = _unwrap(fn.child_by_field_name("object"))
        if obj is not None and obj.type == "identifier":
            return self._binding_ready(obj, self.module_namespaces) is not None
        return self._is_require_module(obj, _NODE_MODULE_SPECS)

    def _is_trusted_require_expr(self, node) -> bool:
        expr = _unwrap(node)
        if expr is None:
            return False
        if expr.type == "identifier":
            return self._is_trusted_require_ident(expr)
        if expr.type == "call_expression":
            return self._is_create_require_callee(expr.child_by_field_name("function"))
        return False

    def _binding_ready(
        self, ident_node, tracked: set[tuple[object, str]]
    ) -> tuple[object, str] | None:
        binding = self.static_options._resolve(ident_node, _ident(self.source, ident_node))
        if binding not in tracked:
            return None
        decl_end = self.decl_end.get(binding)
        return binding if decl_end is None or decl_end < ident_node.start_byte else None

    def _add_alias(
        self,
        scope,
        local: str,
        src,
        target: set[tuple[object, str]],
        end_byte: int,
        *,
        from_require: bool = False,
    ) -> bool:
        binding = (scope, local)
        if binding in self.dupes or binding in target:
            return False
        target.add(binding)
        if from_require:
            self.require_derived.add(binding)
        if src is not None:
            self.alias_parent[binding] = src
        if scope != self.root:
            self.decl_end[binding] = end_byte
        return True

    def _bind_ns_target(
        self, scope, name, src, end_byte: int, *, from_require: bool = False
    ) -> bool:
        if name.type == "identifier":
            return self._add_alias(
                scope, _ident(self.source, name), src, self.namespaces, end_byte, from_require=from_require
            )
        if name.type == "object_pattern":
            return any(
                self._add_alias(scope, loc, src, self.direct, end_byte, from_require=from_require)
                for loc in _pattern_methods(self.source, name)
            )
        return False

    def _bind_node_module_target(self, scope, name, end_byte: int) -> bool:
        if name.type == "identifier":
            return self._add_alias(
                scope, _ident(self.source, name), None, self.module_namespaces, end_byte, from_require=True
            )
        if name.type == "object_pattern":
            return any(
                self._add_alias(scope, loc, None, self.create_require_direct, end_byte, from_require=True)
                for loc in _pattern_methods(self.source, name, _CREATE_REQUIRE_NAMES)
            )
        return False

    def _apply_alias_decl(self, scope, decl) -> bool:
        name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
        if name is None or val is None:
            return False
        end_byte = decl.end_byte
        if self._is_require_esbuild(val):
            return self._bind_ns_target(scope, name, None, end_byte, from_require=True)
        if self._is_require_module(val, _NODE_MODULE_SPECS):
            return self._bind_node_module_target(scope, name, end_byte)
        if name.type == "identifier" and self._is_trusted_require_expr(val):
            return self._add_alias(
                scope, _ident(self.source, name), None, self.trusted_requires, end_byte, from_require=self.allow_cjs
            )
        if val.type == "identifier":
            return self._apply_ident_alias(scope, name, val, end_byte)
        if val.type in _MEMBER_ACCESS:
            return self._apply_member_alias(scope, name, val, end_byte)
        return False

    def _apply_ident_alias(self, scope, name, val, end_byte: int) -> bool:
        if (src := self._binding_ready(val, self.namespaces)) is not None:
            return self._bind_ns_target(scope, name, src, end_byte)
        if name.type != "identifier":
            return False
        local = _ident(self.source, name)
        if (src := self._binding_ready(val, self.direct)) is not None:
            return self._add_alias(scope, local, src, self.direct, end_byte)
        if (src := self._binding_ready(val, self.create_require_direct)) is not None:
            return self._add_alias(scope, local, src, self.create_require_direct, end_byte)
        return False

    def _apply_create_require_member(self, scope, local: str, obj, end_byte: int) -> bool:
        if obj is not None and obj.type == "identifier":
            src = self._binding_ready(obj, self.module_namespaces)
            return src is not None and self._add_alias(
                scope, local, src, self.create_require_direct, end_byte
            )
        return self._is_require_module(obj, _NODE_MODULE_SPECS) and self._add_alias(
            scope, local, None, self.create_require_direct, end_byte, from_require=True
        )

    def _apply_member_alias(self, scope, name, val, end_byte: int) -> bool:
        if name.type != "identifier":
            return False
        prop = _prop_name(self.source, val)
        local, obj = _ident(self.source, name), _unwrap(val.child_by_field_name("object"))
        if prop == "createRequire":
            return self._apply_create_require_member(scope, local, obj, end_byte)
        if prop not in _BUILD_METHODS:
            return False
        if obj is not None and obj.type == "identifier":
            src = self._binding_ready(obj, self.namespaces)
            return src is not None and self._add_alias(scope, local, src, self.direct, end_byte)
        return self._is_require_esbuild(obj) and self._add_alias(
            scope, local, None, self.direct, end_byte, from_require=True
        )

    def _record_local_decl(self, node, seen: set[tuple[object, str]], declarators: list) -> None:
        scope = self.static_options._declaration_scope(node.parent)
        if scope == self.root:
            return
        parent_names = self.static_options.scopes.get(scope.parent, ()) if scope.type == "statement_block" else ()
        for ident in self.static_options._pattern_names(node.child_by_field_name("name")):
            key = (scope, ident)
            if key in seen or ident in parent_names:
                self.dupes.add(key)
            seen.add(key)
        if node.parent.type == "lexical_declaration" and any(c.type == "const" for c in node.parent.children):
            declarators.append((scope, node))

    def _expand_aliases(self) -> None:
        declarators: list[tuple[object, object]] = list(zip(repeat(self.root), _top_declarators(self.root)))
        seen: set[tuple[object, str]] = set()
        for steps, node in enumerate(_nodes(self.root), 1):
            if steps > _MAX_STEPS:
                self.alias_exhausted = True
                break
            if node.type == "variable_declarator" and node.parent is not None:
                self._record_local_decl(node, seen, declarators)
        max_passes = min(len(declarators) + 1, 64)
        for _ in range(max_passes):
            changed = False
            for scope, decl in declarators:
                if self._apply_alias_decl(scope, decl):
                    changed = True
            if not changed:
                break
        else:
            self.alias_exhausted = True

    def _is_build_callee(self, fn) -> bool:
        fn = _unwrap(fn)
        if fn is None:
            return False
        if fn.type == "identifier":
            return self._binding_ready(fn, self.direct) is not None
        if fn.type not in _MEMBER_ACCESS or _prop_name(self.source, fn) not in _BUILD_METHODS:
            return False
        obj = _unwrap(fn.child_by_field_name("object"))
        if obj is not None and obj.type == "identifier":
            return self._binding_ready(obj, self.namespaces) is not None
        return self._is_require_esbuild(obj)

    def _escaped_ns_args(self, arguments) -> set[tuple[object, str]]:
        if not self.namespaces:
            return set()
        escaped, stack, steps = set(), [arguments], 0
        while stack and steps < 2048:
            curr = stack.pop()
            steps += 1
            if curr is None:
                continue
            if curr.type == "call_expression" and self._is_build_callee(curr.child_by_field_name("function")):
                stack.append(curr.child_by_field_name("arguments"))
                continue
            if curr.type == "identifier":
                binding = self.static_options._resolve(curr, _ident(self.source, curr))
                if binding in self.namespaces:
                    escaped.add(binding)
                continue
            stack.extend(reversed(curr.named_children))
        return escaped

    def _propagate_mutated_aliases(self, mutated: set[tuple[object, str]]) -> set[tuple[object, str]]:
        if not mutated or not self.alias_parent:
            return mutated
        neighbors: dict[tuple[object, str], list[tuple[object, str]]] = {}
        for child, parent in self.alias_parent.items():
            neighbors.setdefault(parent, []).append(child)
            if child in self.namespaces:
                neighbors.setdefault(child, []).append(parent)
        worklist = list(mutated)
        while worklist:
            for nxt in neighbors.get(worklist.pop(), ()):
                if nxt not in mutated:
                    mutated.add(nxt)
                    worklist.append(nxt)
        return mutated

    def _record_node_mutation(self, node, tracked, mutated) -> None:
        target, is_ident_assign = _mutated_target(self.source, node)
        if target is not None and (name := self.static_options._root_name(target)):
            binding = self.static_options._resolve(target, name)
            if binding in tracked:
                mutated.add(binding)
            if is_ident_assign:
                self.reassigned_bindings.add(binding)
                if binding[0] == self.root:
                    self.reassigned.add(name)
            return
        if node.type in {"call_expression", "new_expression"} and not self._is_build_callee(
            node.child_by_field_name("function")
        ):
            mutated.update(self._escaped_ns_args(node.child_by_field_name("arguments")))

    def _find_mutated_bindings(self) -> tuple[set[tuple[object, str]], bool]:
        tracked = self.direct | self.namespaces | self.trusted_requires
        mutated: set[tuple[object, str]] = set()
        for steps, node in enumerate(_nodes(self.root), 1):
            if steps > _MAX_STEPS:
                return mutated, True
            self._record_node_mutation(node, tracked, mutated)
        if (self.root, "require") in self.reassigned_bindings:
            mutated.update(self.require_derived)
        return self._propagate_mutated_aliases(mutated), False

    def _extract_call_entries(self, call_node, caller_byte: int | None = None) -> tuple[bool, list[str], str]:
        first = first_call_argument(call_node.child_by_field_name("arguments"))
        if first is None:
            return True, [], self.base_dir
        options = self.static_options.evaluate(first, before=caller_byte)
        if not isinstance(options, dict):
            return False, [], self.base_dir
        if "entryPoints" not in options:
            return True, [], self.base_dir
        wd = options.get("absWorkingDir")
        base_dir = (
            self.base_dir
            if "absWorkingDir" not in options
            else (resolve_bounded_base(self.base_dir, wd) if isinstance(wd, str) else None)
        )
        entry_values = esbuild_entry_values(options["entryPoints"])
        ok = base_dir is not None and entry_values is not None
        return ok, entry_values if ok else [], base_dir or self.base_dir

    def _seed_esm_bindings(self) -> None:
        esm_d, esm_n = esbuild_import_bindings(self.source, self.root)
        self.direct.update(zip(repeat(self.root), esm_d))
        self.namespaces.update(zip(repeat(self.root), esm_n))
        cr_d, mod_n = module_create_require_imports(self.source, self.root)
        self.create_require_direct.update(zip(repeat(self.root), cr_d))
        self.module_namespaces.update(zip(repeat(self.root), mod_n))

    def _seed_cjs_bindings(self) -> None:
        cjs_d, cjs_n = _cjs_bindings(self.source, self.root)
        cjs_direct = {(self.root, name) for name in cjs_d}
        cjs_ns = {(self.root, name) for name in cjs_n}
        self.direct.update(cjs_direct)
        self.namespaces.update(cjs_ns)
        self.require_derived.update(cjs_direct | cjs_ns)

    def _seed_module_bindings(self) -> bool:
        if self.allow_esm:
            self._seed_esm_bindings()
        if self.allow_cjs:
            self._seed_cjs_bindings()
        if self.direct or self.namespaces:
            return True
        if b"esbuild" not in self.source:
            return False
        return bool(
            self.create_require_direct
            or self.module_namespaces
            or (self.allow_cjs and (b"require" in self.source or b"\\u" in self.source))
        )

    def discover(self, ts_files: set[str], resolve_entry, expand_globs) -> tuple[set[str], bool]:
        if not self._seed_module_bindings():
            return set(), True
        self.static_options = _ReachableEsbuildStaticOptions(self)
        if self.static_options.working_directory_changed or self.alias_exhausted:
            return set(), False
        mutated, mut_exhausted = self._find_mutated_bindings()
        if mut_exhausted:
            return set(), False
        self.direct -= mutated
        self.namespaces -= mutated
        self.trusted_requires -= mutated
        reachable, walk_exhausted = _EsbuildReachabilityWalker(self).walk()
        complete = not (mutated or walk_exhausted or self.static_options.steps > _STATIC_MAX_STEPS)
        return self._collect_calls(reachable, complete, ts_files, resolve_entry, expand_globs)

    def _collect_calls(
        self, reachable, complete: bool, ts_files: set[str], resolve_entry, expand_globs
    ) -> tuple[set[str], bool]:
        matches, globs = set(), set()
        for node, caller_byte in reachable:
            if node.type != "call_expression" or not self._is_build_callee(node.child_by_field_name("function")):
                continue
            ok, entries, base_dir = self._extract_call_entries(node, caller_byte)
            complete &= ok
            for entry in dict.fromkeys(entries):
                if "*" in entry:
                    globs.add((os.path.realpath(base_dir), entry))
                elif resolved := resolve_entry(base_dir, entry, ts_files):
                    matches.add(resolved)
        matches.update(expand_globs(globs, ts_files))
        return matches, complete


def _has_unshadowed_require_esbuild(source: bytes, root_node) -> bool:
    if b"require" not in source and b"\\u" not in source:
        return False
    return any(
        n.type == "call_expression"
        and _is_require_esbuild(source, n)
        and not _is_name_shadowed_at(source, n, root_node, "require")
        for n in islice(_nodes(root_node), _MAX_STEPS)
    )


def script_references_esbuild_ast(
    source: bytes, root_node, *, allow_esm: bool, allow_cjs: bool
) -> bool:
    if b"esbuild" not in source:
        return False
    if allow_esm and (
        any(esbuild_import_bindings(source, root_node))
        or any(module_create_require_imports(source, root_node))
    ):
        return True
    if not allow_cjs:
        return False
    return any(_cjs_bindings(source, root_node)) or _has_unshadowed_require_esbuild(source, root_node)


def discover_esbuild_ast_entries(
    source: bytes,
    root_node,
    config_path: str,
    default_base_dir: str,
    ts_files: set[str],
    *,
    allow_esm: bool,
    allow_cjs: bool,
    resolve_entry,
    expand_globs,
) -> tuple[set[str], bool]:
    """Return statically proven reachable esbuild entry points and completeness."""
    return _EsbuildScriptAnalyzer(
        source, root_node, config_path, default_base_dir, allow_esm=allow_esm, allow_cjs=allow_cjs
    ).discover(ts_files, resolve_entry, expand_globs)
