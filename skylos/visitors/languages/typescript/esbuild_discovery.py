"""Reachable static entry-point discovery for esbuild build scripts."""

from __future__ import annotations

import os
from itertools import islice, repeat

from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)

from .core import dead_branch_node
from .esbuild_static import (
    _MAX_STEPS as _STATIC_MAX_STEPS,
    UNKNOWN,
    EsbuildStaticOptions,
    _nodes,
    _unwrap,
    esbuild_entry_values,
)
from .safe_glob import resolve_bounded_base

_BUILD_METHODS = frozenset({"build", "buildSync", "context"})
_MEMBER_ACCESS = frozenset({"member_expression", "subscript_expression"})
_STR_FRAGS = frozenset({"string_fragment", "escape_sequence"})
_CALLABLE_FUNCS = frozenset(
    {"arrow_function", "function_expression", "function", "function_declaration"}
)
_GENERATORS = frozenset({"generator_function", "generator_function_declaration"})
_FUNCS = _CALLABLE_FUNCS | _GENERATORS
_FUNC_DECLS = frozenset({"function_declaration", "generator_function_declaration"})
_DECL_STMTS = frozenset({"lexical_declaration", "variable_declaration"})
_TERMINATING_STMTS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_SKIP_WALK = frozenset({*_FUNCS, "class_declaration", "class", "method_definition"})
_ASSIGNS = frozenset({"assignment_expression", "augmented_assignment_expression"})
_PATTERN_FIELD = {
    "pair_pattern": "value",
    "assignment_pattern": "left",
    "object_assignment_pattern": "left",
}
_PATTERN_CONTAINERS = frozenset({"object_pattern", "array_pattern", "rest_pattern"})
_MAX_STEPS = 100_000


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap_export(stmt):
    if stmt.type == "export_statement":
        return stmt.child_by_field_name("declaration") or stmt
    return stmt


def _str_val(source: bytes, node, *, reject_escapes: bool = False) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "string":
        return None
    if reject_escapes:
        val = _text(source, node)[1:-1]
        return val if "\\" not in val else None
    parts = [_text(source, c) for c in node.children if c.type in _STR_FRAGS]
    return "".join(parts) if parts else _text(source, node).strip("'\"")


def _prop_name(source: bytes, node) -> str | None:
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return _text(source, prop) if prop and prop.type == "property_identifier" else None
    if node.type == "subscript_expression":
        return _str_val(source, node.child_by_field_name("index"), reject_escapes=True)
    return None


def _pattern_methods(source: bytes, pattern) -> list[str]:
    names: list[str] = []
    for prop in pattern.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            ident = _text(source, prop)
            if ident in _BUILD_METHODS:
                names.append(ident)
        elif prop.type == "pair_pattern":
            key, val = prop.child_by_field_name("key"), prop.child_by_field_name("value")
            key_name = (
                _text(source, key)
                if key and key.type in {"property_identifier", "identifier"}
                else _str_val(source, key, reject_escapes=True)
            )
            if val and val.type == "identifier" and key_name in _BUILD_METHODS:
                names.append(_text(source, val))
    return names


def _top_declarators(root) -> list:
    return [
        child
        for stmt in root.named_children
        if (node := _unwrap_export(stmt)).type in _DECL_STMTS
        for child in node.named_children
        if child.type == "variable_declarator"
    ]


def _is_require_esbuild(source: bytes, node) -> bool:
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return False
    fn = _unwrap(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier" or _text(source, fn) != "require":
        return False
    first = first_call_argument(node.child_by_field_name("arguments"))
    return first is not None and _str_val(source, first) == "esbuild"


def _esbuild_import_clauses(source: bytes, root_node) -> list:
    clauses = []
    for stmt in root_node.named_children:
        if stmt.type != "import_statement" or is_type_only(stmt):
            continue
        if _str_val(source, stmt.child_by_field_name("source")) == "esbuild":
            clauses.extend(c for c in stmt.named_children if c.type == "import_clause")
    return clauses


def esbuild_import_bindings(source: bytes, root_node) -> tuple[set[str], set[str]]:
    """Return named-call, default, and namespace bindings imported from esbuild."""
    direct, namespaces = set(), set()
    for clause in _esbuild_import_clauses(source, root_node):
        for binding in iter_import_clause_bindings(source, clause):
            if binding.type_only:
                continue
            if binding.kind in {"namespace", "default"}:
                namespaces.add(binding.local)
            elif binding.kind == "named" and binding.imported in _BUILD_METHODS:
                direct.add(binding.local)
    return direct, namespaces


def _duplicate_top_names(source: bytes, root) -> set[str]:
    seen, dupes = set(), set()
    pending = [d.child_by_field_name("name") for d in _top_declarators(root)]
    pending.extend(
        _unwrap_export(stmt).child_by_field_name("name")
        for stmt in root.named_children
        if _unwrap_export(stmt).type in _FUNC_DECLS
    )
    for _ in range(2048):
        if not pending:
            break
        node = pending.pop()
        if node is None:
            continue
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            name = _text(source, node)
            dupes.update({name} & seen)
            seen.add(name)
        elif field := _PATTERN_FIELD.get(node.type):
            pending.append(node.child_by_field_name(field))
        elif node.type in _PATTERN_CONTAINERS:
            pending.extend(node.named_children)
    return dupes


def _cjs_bindings(source: bytes, root) -> tuple[set[str], set[str]]:
    direct, namespaces = set(), set()
    dupes = _duplicate_top_names(source, root)
    for decl in _top_declarators(root):
        name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
        if None in (name, val):
            continue
        if name.type == "object_pattern":
            if _is_require_esbuild(source, val):
                direct.update(_pattern_methods(source, name))
            continue
        if name.type != "identifier":
            continue
        if _is_require_esbuild(source, val):
            namespaces.add(_text(source, name))
        elif val.type in _MEMBER_ACCESS and _prop_name(source, val) in _BUILD_METHODS and _is_require_esbuild(source, val.child_by_field_name("object")):
            direct.add(_text(source, name))
    return direct - dupes, namespaces - dupes


def _mutated_target(source: bytes, node):
    if node.type in _ASSIGNS:
        target = node.child_by_field_name("left")
        unwrapped = _unwrap(target)
        return target, unwrapped is not None and unwrapped.type == "identifier"
    if node.type == "update_expression":
        return node.child_by_field_name("argument"), False
    if node.type == "unary_expression" and _text(source, node.child_by_field_name("operator")) == "delete":
        return node.child_by_field_name("argument"), False
    return None, False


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
        self.dupes: set[tuple[object, str]] = {(root_node, name) for name in self.top_dupes}
        self.reassigned: set[str] = set()
        self.static_options: EsbuildStaticOptions | None = None
        self.alias_exhausted = False

    def _binding_ready(self, ident_node, tracked: set[tuple[object, str]]) -> tuple[object, str] | None:
        binding = self.static_options._resolve(ident_node, _text(self.source, ident_node))
        if binding not in tracked:
            return None
        decl_end = self.decl_end.get(binding)
        return binding if decl_end is None or decl_end < ident_node.start_byte else None

    def _add_alias(self, scope, local: str, src, target: set[tuple[object, str]], end_byte: int) -> bool:
        binding = (scope, local)
        if binding in self.dupes or binding in self.direct or binding in self.namespaces:
            return False
        target.add(binding)
        if src is not None:
            self.alias_parent[binding] = src
        if scope != self.root:
            self.decl_end[binding] = end_byte
        return True

    def _bind_ns_target(self, scope, name, src, end_byte: int) -> bool:
        if name.type == "identifier":
            return self._add_alias(scope, _text(self.source, name), src, self.namespaces, end_byte)
        if name.type == "object_pattern":
            return any(self._add_alias(scope, loc, src, self.direct, end_byte) for loc in _pattern_methods(self.source, name))
        return False

    def _apply_alias_decl(self, scope, decl) -> bool:
        name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
        if name is None or val is None:
            return False
        end_byte = decl.end_byte
        if self.allow_cjs and _is_require_esbuild(self.source, val):
            return self._bind_ns_target(scope, name, None, end_byte)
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
        return self.allow_cjs and _is_require_esbuild(self.source, obj) and self._add_alias(scope, local, None, self.direct, end_byte)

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
        return self.allow_cjs and _is_require_esbuild(self.source, obj)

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
        changed = True
        while changed:
            changed = False
            for child, parent in self.alias_parent.items():
                if parent in mutated and child not in mutated:
                    mutated.add(child)
                    changed = True
                elif child in mutated and child in self.namespaces and parent not in mutated:
                    mutated.add(parent)
                    changed = True
        return mutated

    def _find_mutated_bindings(self) -> tuple[set[tuple[object, str]], bool]:
        tracked, mutated = self.direct | self.namespaces, set()
        for steps, node in enumerate(_nodes(self.root), 1):
            if steps > _MAX_STEPS:
                return mutated, True
            target, is_ident_assign = _mutated_target(self.source, node)
            if target is not None and (name := self.static_options._root_name(target)):
                binding = self.static_options._resolve(target, name)
                if binding in tracked:
                    mutated.add(binding)
                if is_ident_assign and binding[0] == self.root:
                    self.reassigned.add(name)
            elif node.type in {"call_expression", "new_expression"} and not self._is_build_callee(node.child_by_field_name("function")):
                mutated.update(self._escaped_ns_args(node.child_by_field_name("arguments")))
        return self._propagate_mutated_aliases(mutated), False

    def _top_level_functions(self) -> dict[str, object]:
        excluded = self.top_dupes | self.reassigned
        candidates: list[tuple[object, object]] = []
        for stmt in self.root.named_children:
            node = _unwrap_export(stmt)
            if node.type == "function_declaration":
                candidates.append((node.child_by_field_name("name"), node))
        for decl in _top_declarators(self.root):
            val = _unwrap(decl.child_by_field_name("value"))
            if val is not None and val.type in _CALLABLE_FUNCS:
                candidates.append((decl.child_by_field_name("name"), val))
        return {
            ident: target
            for name_node, target in candidates
            if name_node is not None and name_node.type == "identifier"
            and (ident := _text(self.source, name_node)) not in excluded
        }

    def _enqueue_call(self, call_node, caller_byte, top_funcs, visited, stack) -> None:
        callee = _unwrap(call_node.child_by_field_name("function"))
        if callee is None:
            return
        if callee.type in _CALLABLE_FUNCS:
            if (body := callee.child_by_field_name("body")) is not None:
                stack.append((body, caller_byte))
            return
        if callee.type != "identifier":
            return
        fn_name = _text(self.source, callee)
        target = top_funcs.get(fn_name)
        if target is None or self.static_options._resolve(callee, fn_name)[0] != self.root:
            return
        key = (target.start_byte, target.end_byte)
        if key not in visited and (body := target.child_by_field_name("body")) is not None:
            visited.add(key)
            stack.append((body, call_node.start_byte if caller_byte is None else caller_byte))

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

    def _walk_reachable(self) -> tuple[list[tuple[object, int | None]], bool]:
        top_funcs = self._top_level_functions()
        visited: set[tuple[int, int]] = set()
        stack: list[tuple[object, int | None]] = list(zip(reversed(self._initial_reachable_roots()), repeat(None)))
        collected: list[tuple[object, int | None]] = []
        steps = 0
        while stack and steps < _MAX_STEPS:
            node, caller_byte = stack.pop()
            steps += 1
            collected.append((node, caller_byte))
            if node.type == "call_expression":
                self._enqueue_call(node, caller_byte, top_funcs, visited, stack)
            dead = dead_branch_node(node, self.source)
            children: list = []
            for child in node.named_children:
                if child != dead and child.type not in _SKIP_WALK:
                    children.append(child)
                if node.type == "statement_block" and child.type in _TERMINATING_STMTS:
                    break
            stack.extend(zip(reversed(children), repeat(caller_byte)))
        return collected, bool(stack)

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
            self.direct.update(zip(repeat(self.root), cjs_d))
            self.namespaces.update(zip(repeat(self.root), cjs_n))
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
        n.type == "call_expression" and _is_require_esbuild(source, n)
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
