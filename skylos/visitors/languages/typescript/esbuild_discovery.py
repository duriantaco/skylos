"""Reachable static entry-point discovery for esbuild build scripts."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from itertools import islice, repeat

from skylos.core.js_ast import first_call_argument

from .core import dead_branch_node
from .esbuild_scope_helpers import (
    _BUILD_METHODS,
    _CALLABLE_FUNCS,
    _DECL_STMTS,
    _FUNC_DECLS,
    _FUNCS,
    _GENERATORS,
    _MEMBER_ACCESS,
    _cjs_bindings,
    _duplicate_top_names,
    _is_name_shadowed_at,
    _is_require_esbuild,
    _mutated_target,
    _node_shadows_name_in_expr_ancestor,
    _pattern_methods,
    _prop_name,
    _text,
    _top_declarators,
    _top_import_names,
    _top_level_shadows_name,
    _unwrap_export,
    esbuild_import_bindings,
    iterated_expr_for_node,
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

_TERMINATING_STMTS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_SKIP_WALK = frozenset({*_FUNCS, "class_declaration", "class", "method_definition"})
_MAX_STEPS = 100_000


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
        if (
            unwrapped is not None
            and unwrapped.type == "identifier"
            and (local is None or self._text(unwrapped) not in local)
            and self._resolve(unwrapped, self._text(unwrapped))[0] != self.root
        ):
            return UNKNOWN
        return super().evaluate(node, before=before, local=local, depth=depth)


@dataclass
class _WalkState:
    """Mutable traversal state for reachable-call and generator discovery."""

    scoped_funcs: dict
    stack: list[tuple[object, int | None]]
    gen_vars: dict[tuple[object, str], object] = field(default_factory=dict)
    visited: set[tuple[int, int]] = field(default_factory=set)


class _EsbuildScriptAnalyzer:
    """Bounded reachable-call analyzer for one esbuild script AST."""

    def __init__(self, source: bytes, root_node, config_path: str, base_dir: str, *, allow_esm: bool, allow_cjs: bool) -> None:
        self.source, self.root = source, root_node
        self.config_path, self.base_dir = config_path, base_dir
        self.allow_esm, self.allow_cjs = allow_esm, allow_cjs
        self.direct: set[tuple[object, str]] = set()
        self.namespaces: set[tuple[object, str]] = set()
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

    def _is_require_esbuild(self, node) -> bool:
        if not self.allow_cjs or not _is_require_esbuild(self.source, node):
            return False
        call_node = _unwrap(node)
        fn = _unwrap(call_node.child_by_field_name("function"))
        return self._is_unshadowed_global(fn, "require")

    def _binding_ready(self, ident_node, tracked: set[tuple[object, str]]) -> tuple[object, str] | None:
        binding = self.static_options._resolve(ident_node, _text(self.source, ident_node))
        if binding not in tracked:
            return None
        decl_end = self.decl_end.get(binding)
        return binding if decl_end is None or decl_end < ident_node.start_byte else None

    def _add_alias(self, scope, local: str, src, target: set[tuple[object, str]], end_byte: int, *, from_require: bool = False) -> bool:
        binding = (scope, local)
        if binding in self.dupes or binding in self.direct or binding in self.namespaces:
            return False
        target.add(binding)
        if from_require:
            self.require_derived.add(binding)
        if src is not None:
            self.alias_parent[binding] = src
        if scope != self.root:
            self.decl_end[binding] = end_byte
        return True

    def _bind_ns_target(self, scope, name, src, end_byte: int, *, from_require: bool = False) -> bool:
        if name.type == "identifier":
            return self._add_alias(
                scope, _text(self.source, name), src, self.namespaces, end_byte, from_require=from_require
            )
        if name.type == "object_pattern":
            return any(
                self._add_alias(scope, loc, src, self.direct, end_byte, from_require=from_require)
                for loc in _pattern_methods(self.source, name)
            )
        return False

    def _apply_alias_decl(self, scope, decl) -> bool:
        name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
        if name is None or val is None:
            return False
        end_byte = decl.end_byte
        if self._is_require_esbuild(val):
            return self._bind_ns_target(scope, name, None, end_byte, from_require=True)
        if val.type == "identifier":
            if (src := self._binding_ready(val, self.namespaces)) is not None:
                return self._bind_ns_target(scope, name, src, end_byte)
            if name.type == "identifier" and (src := self._binding_ready(val, self.direct)) is not None:
                return self._add_alias(scope, _text(self.source, name), src, self.direct, end_byte)
            return False
        if val.type in _MEMBER_ACCESS:
            return self._apply_member_alias(scope, name, val, end_byte)
        return False

    def _apply_member_alias(self, scope, name, val, end_byte: int) -> bool:
        if name.type != "identifier" or _prop_name(self.source, val) not in _BUILD_METHODS:
            return False
        local, obj = _text(self.source, name), _unwrap(val.child_by_field_name("object"))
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
                binding = self.static_options._resolve(curr, _text(self.source, curr))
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
        tracked, mutated = self.direct | self.namespaces, set()
        for steps, node in enumerate(_nodes(self.root), 1):
            if steps > _MAX_STEPS:
                return mutated, True
            self._record_node_mutation(node, tracked, mutated)
        if (self.root, "require") in self.reassigned_bindings:
            mutated.update(self.require_derived)
        return self._propagate_mutated_aliases(mutated), False

    def _scoped_func_entry(self, node):
        if node.type in _FUNC_DECLS:
            name_node = node.child_by_field_name("name")
            if name_node is None or name_node.type != "identifier":
                return None
            return (self.static_options.node_lex_scope.get(node.id, self.root), _text(self.source, name_node)), node
        if node.type != "variable_declarator" or node.parent is None:
            return None
        name_node = node.child_by_field_name("name")
        target = _unwrap(node.child_by_field_name("value"))
        if name_node is None or name_node.type != "identifier" or target is None or target.type not in _FUNCS:
            return None
        return (self.static_options._declaration_scope(node.parent), _text(self.source, name_node)), target

    def _index_scoped_functions(self) -> dict[tuple[object, str], object]:
        seen, dupes, candidates = set(), set(self.dupes), []
        pending, steps = [self.root], 0
        while pending and steps < _MAX_STEPS:
            node = pending.pop()
            steps += 1
            if (entry := self._scoped_func_entry(node)) is not None:
                key, target = entry
                if key in seen:
                    dupes.add(key)
                seen.add(key)
                candidates.append((key, target))
            dead = dead_branch_node(node, self.source)
            pending.extend(c for c in reversed(node.named_children) if c != dead)
        excluded = dupes | self.reassigned_bindings
        return {key: target for key, target in candidates if key not in excluded}

    def _enqueue_target_body(self, target, site_byte: int, caller_byte, state: _WalkState) -> None:
        key = (target.start_byte, target.end_byte)
        if key not in state.visited and (body := target.child_by_field_name("body")) is not None:
            state.visited.add(key)
            state.stack.append((body, site_byte if caller_byte is None else caller_byte))

    def _enqueue_call(self, call_node, caller_byte, state: _WalkState) -> None:
        callee = _unwrap(call_node.child_by_field_name("function"))
        if callee is None:
            return
        if callee.type in _CALLABLE_FUNCS:
            if (body := callee.child_by_field_name("body")) is not None:
                state.stack.append((body, caller_byte))
            return
        if callee.type != "identifier":
            return
        binding = self.static_options._resolve(callee, _text(self.source, callee))
        target = state.scoped_funcs.get(binding)
        if target is not None and target.type in _CALLABLE_FUNCS:
            self._enqueue_target_body(target, call_node.start_byte, caller_byte, state)

    def _resolve_generator_expr(self, expr, state: _WalkState):
        expr = _unwrap(expr)
        if expr is None:
            return None
        if expr.type == "call_expression":
            return self._generator_call_target(expr, state.scoped_funcs)
        if expr.type == "identifier":
            return state.gen_vars.get(self.static_options._resolve(expr, _text(self.source, expr)))
        return None

    def _generator_call_target(self, call_node, scoped_funcs):
        callee = _unwrap(call_node.child_by_field_name("function"))
        if callee is None:
            return None
        if callee.type in _GENERATORS:
            return callee
        if callee.type != "identifier":
            return None
        target = scoped_funcs.get(self.static_options._resolve(callee, _text(self.source, callee)))
        return target if target is not None and target.type in _GENERATORS else None

    def _binding_parts(self, node):
        if node.type == "variable_declarator" and node.parent is not None:
            left, right = node.child_by_field_name("name"), node.child_by_field_name("value")
            if left is not None and left.type == "identifier":
                return (self.static_options._declaration_scope(node.parent), _text(self.source, left)), left, right
            return None, left, right
        left, right = _unwrap(node.child_by_field_name("left")), node.child_by_field_name("right")
        if left is not None and left.type == "identifier":
            return self.static_options._resolve(left, _text(self.source, left)), left, right
        return None, left, right

    def _track_generator_binding(self, node, caller_byte, state: _WalkState) -> None:
        binding, left, right = self._binding_parts(node)
        gen_target = self._resolve_generator_expr(right, state)
        if binding is not None:
            if gen_target is not None:
                state.gen_vars[binding] = gen_target
            else:
                state.gen_vars.pop(binding, None)
            return
        if (
            gen_target is not None
            and left is not None
            and left.type == "array_pattern"
            and any(c.type != "comment" for c in left.named_children)
        ):
            self._enqueue_target_body(gen_target, node.start_byte, caller_byte, state)

    def _initial_reachable_roots(self) -> list:
        roots: list = []
        for stmt in self.root.named_children:
            node = _unwrap_export(stmt)
            if node.type in _FUNC_DECLS or node.type == "class_declaration":
                continue
            if node.type in _DECL_STMTS:
                roots.extend(
                    decl for decl in node.named_children
                    if decl.type == "variable_declarator"
                    and (val := _unwrap(decl.child_by_field_name("value"))) is not None
                    and val.type not in _FUNCS
                )
                continue
            roots.append(stmt)
            if node.type in {"return_statement", "throw_statement"}:
                break
        return roots

    def _visit_reachable_node(self, node, caller_byte, state: _WalkState) -> None:
        if node.type == "call_expression":
            self._enqueue_call(node, caller_byte, state)
        if node.type in {"variable_declarator", "assignment_expression"}:
            self._track_generator_binding(node, caller_byte, state)
        iter_expr = iterated_expr_for_node(self.source, node, self._is_unshadowed_global)
        if iter_expr is not None:
            gen_target = self._resolve_generator_expr(iter_expr, state)
            if gen_target is not None:
                self._enqueue_target_body(gen_target, node.start_byte, caller_byte, state)

    def _reachable_children(self, node) -> list:
        dead = dead_branch_node(node, self.source)
        children: list = []
        for child in node.named_children:
            if child != dead and child.type not in _SKIP_WALK:
                children.append(child)
            if node.type == "statement_block" and child.type in _TERMINATING_STMTS:
                break
        return children

    def _walk_reachable(self) -> tuple[list[tuple[object, int | None]], bool]:
        initial = list(zip(reversed(self._initial_reachable_roots()), repeat(None)))
        state = _WalkState(self._index_scoped_functions(), initial)
        collected: list[tuple[object, int | None]] = []
        steps = 0
        while state.stack and steps < _MAX_STEPS:
            node, caller_byte = state.stack.pop()
            steps += 1
            collected.append((node, caller_byte))
            self._visit_reachable_node(node, caller_byte, state)
            state.stack.extend(zip(reversed(self._reachable_children(node)), repeat(caller_byte)))
        return collected, bool(state.stack)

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

    def _seed_module_bindings(self) -> bool:
        if self.allow_esm:
            esm_d, esm_n = esbuild_import_bindings(self.source, self.root)
            self.direct.update(zip(repeat(self.root), esm_d))
            self.namespaces.update(zip(repeat(self.root), esm_n))
        if self.allow_cjs:
            cjs_d, cjs_n = _cjs_bindings(self.source, self.root)
            cjs_direct = {(self.root, name) for name in cjs_d}
            cjs_ns = {(self.root, name) for name in cjs_n}
            self.direct.update(cjs_direct)
            self.namespaces.update(cjs_ns)
            self.require_derived.update(cjs_direct | cjs_ns)
        return bool(self.direct or self.namespaces or (self.allow_cjs and b"require" in self.source and b"esbuild" in self.source))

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
        reachable, walk_exhausted = self._walk_reachable()
        complete = not (mutated or walk_exhausted or self.static_options.steps > _STATIC_MAX_STEPS)
        return self._collect_calls(reachable, complete, ts_files, resolve_entry, expand_globs)

    def _collect_calls(self, reachable, complete: bool, ts_files: set[str], resolve_entry, expand_globs) -> tuple[set[str], bool]:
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


def script_references_esbuild_ast(source: bytes, root_node, *, allow_esm: bool, allow_cjs: bool) -> bool:
    if b"esbuild" not in source:
        return False
    if allow_esm and any(esbuild_import_bindings(source, root_node)):
        return True
    if not allow_cjs:
        return False
    if any(_cjs_bindings(source, root_node)):
        return True
    return b"require" in source and any(
        n.type == "call_expression"
        and _is_require_esbuild(source, n)
        and not _is_name_shadowed_at(source, n, root_node, "require")
        for n in islice(_nodes(root_node), _MAX_STEPS)
    )


def discover_esbuild_ast_entries(
    source: bytes, root_node, config_path: str, default_base_dir: str, ts_files: set[str],
    *, allow_esm: bool, allow_cjs: bool, resolve_entry, expand_globs,
) -> tuple[set[str], bool]:
    """Return statically proven reachable esbuild entry points and completeness."""
    return _EsbuildScriptAnalyzer(
        source, root_node, config_path, default_base_dir, allow_esm=allow_esm, allow_cjs=allow_cjs
    ).discover(ts_files, resolve_entry, expand_globs)
