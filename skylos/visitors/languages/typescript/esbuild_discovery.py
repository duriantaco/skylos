"""Reachable static entry-point discovery for esbuild build scripts."""

from __future__ import annotations

import os
from itertools import islice

from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)

from .core import dead_branch_node
from .esbuild_static import (
    EsbuildStaticOptions,
    _nodes,
    _unwrap,
    esbuild_entry_values,
)
from .safe_glob import resolve_bounded_base

_BUILD_METHODS = frozenset({"build", "buildSync", "context"})
_STR_FRAGS = frozenset({"string_fragment", "escape_sequence"})
_FUNCS = frozenset(
    {
        "arrow_function",
        "function_expression",
        "function",
        "generator_function",
        "function_declaration",
        "generator_function_declaration",
    }
)
_FUNC_DECLS = frozenset({"function_declaration", "generator_function_declaration"})
_DECL_STMTS = frozenset({"lexical_declaration", "variable_declaration"})
_SKIP_WALK = frozenset({*_FUNCS, "class_declaration", "class", "method_definition"})
_ASSIGNS = frozenset({"assignment_expression", "augmented_assignment_expression"})
_PATTERN_FIELD = {
    "pair_pattern": "value",
    "assignment_pattern": "left",
    "object_assignment_pattern": "left",
}
_PATTERN_CONTAINERS = frozenset({"object_pattern", "array_pattern", "rest_pattern"})
_WRAPPERS = frozenset(
    {"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion"}
)
_MAX_STEPS = 100_000


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap_export(stmt):
    if stmt.type == "export_statement":
        return stmt.child_by_field_name("declaration") or stmt
    return stmt


def _str_val(source: bytes, node) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "string":
        return None
    parts = [_text(source, c) for c in node.children if c.type in _STR_FRAGS]
    return "".join(parts) if parts else _text(source, node).strip("'\"")


def _prop_name(source: bytes, node) -> str | None:
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return _text(source, prop) if prop and prop.type == "property_identifier" else None
    if node.type != "subscript_expression":
        return None
    idx = _unwrap(node.child_by_field_name("index"))
    if idx is None or idx.type != "string":
        return None
    val = _text(source, idx)[1:-1]
    return val if "\\" not in val else None


def _pattern_methods(source: bytes, pattern) -> list[str]:
    names: list[str] = []
    for prop in pattern.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            ident = _text(source, prop)
            if ident in _BUILD_METHODS:
                names.append(ident)
        elif prop.type == "pair_pattern":
            key, val = prop.child_by_field_name("key"), prop.child_by_field_name("value")
            if key and val and val.type == "identifier" and _text(source, key) in _BUILD_METHODS:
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
        elif val.type == "member_expression" and _prop_name(source, val) in _BUILD_METHODS and _is_require_esbuild(source, val.child_by_field_name("object")):
            direct.add(_text(source, name))
    return direct - dupes, namespaces - dupes


class _EsbuildScriptAnalyzer:
    """Bounded reachable-call analyzer for one esbuild script AST."""

    def __init__(self, source: bytes, root_node, config_path: str, base_dir: str, *, allow_esm: bool, allow_cjs: bool) -> None:
        self.source, self.root = source, root_node
        self.config_path, self.base_dir = config_path, base_dir
        self.allow_esm, self.allow_cjs = allow_esm, allow_cjs
        self.direct: set[str] = set()
        self.namespaces: set[str] = set()
        self.alias_parent: dict[str, str] = {}
        self.dupes = _duplicate_top_names(source, root_node)
        self.static_options: EsbuildStaticOptions | None = None
        self.reachable: list[tuple[object, int | None]] = []

    def _is_mod_binding(self, node, name: str) -> bool:
        return self.static_options._resolve(node, name)[0] == self.root

    def _add_alias(self, local: str, src: str, target: set[str]) -> bool:
        if local in self.dupes or local in self.direct or local in self.namespaces:
            return False
        target.add(local)
        self.alias_parent[local] = src
        return True

    def _apply_ident_alias(self, name, src: str) -> bool:
        if name.type == "identifier":
            target = self.namespaces if src in self.namespaces else self.direct if src in self.direct else None
            return target is not None and self._add_alias(_text(self.source, name), src, target)
        if name.type == "object_pattern" and src in self.namespaces:
            return any(self._add_alias(loc, src, self.direct) for loc in _pattern_methods(self.source, name))
        return False

    def _apply_member_alias(self, name, val) -> bool:
        if name.type != "identifier" or _prop_name(self.source, val) not in _BUILD_METHODS:
            return False
        obj = _unwrap(val.child_by_field_name("object"))
        src = _text(self.source, obj) if obj and obj.type == "identifier" else ""
        return src in self.namespaces and self._add_alias(_text(self.source, name), src, self.direct)

    def _expand_aliases(self) -> None:
        declarators = _top_declarators(self.root)
        for _ in range(8):
            changed = False
            for decl in declarators:
                name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
                if name is None or val is None:
                    continue
                if val.type == "identifier":
                    changed |= self._apply_ident_alias(name, _text(self.source, val))
                elif val.type == "member_expression":
                    changed |= self._apply_member_alias(name, val)
            if not changed:
                break

    def _is_build_call(self, call_node) -> bool:
        fn = _unwrap(call_node.child_by_field_name("function"))
        if fn is None:
            return False
        if fn.type == "identifier":
            name = _text(self.source, fn)
            return name in self.direct and self._is_mod_binding(fn, name)
        if fn.type != "member_expression" or _prop_name(self.source, fn) not in _BUILD_METHODS:
            return False
        obj = _unwrap(fn.child_by_field_name("object"))
        if obj is not None and obj.type == "identifier":
            name = _text(self.source, obj)
            return name in self.namespaces and self._is_mod_binding(obj, name)
        return self.allow_cjs and _is_require_esbuild(self.source, obj)

    def _escaped_ns_args(self, arguments) -> set[str]:
        escaped, stack, steps = set(), [arguments], 0
        while stack and steps < 2048:
            curr = stack.pop()
            steps += 1
            if curr is None:
                continue
            if curr.type == "call_expression" and self._is_build_call(curr):
                stack.append(curr.child_by_field_name("arguments"))
                continue
            if curr.type == "identifier":
                name = _text(self.source, curr)
                if name in self.namespaces and self._is_mod_binding(curr, name):
                    escaped.add(name)
                continue
            stack.extend(reversed(curr.named_children))
        return escaped

    def _mutated_target(self, node):
        if node.type in _ASSIGNS:
            return node.child_by_field_name("left")
        if node.type == "update_expression":
            return node.child_by_field_name("argument")
        if node.type == "unary_expression" and _text(self.source, node.child_by_field_name("operator")) == "delete":
            return node.child_by_field_name("argument")
        return None

    def _propagate_mutated_aliases(self, mutated: set[str]) -> set[str]:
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

    def _find_mutated_bindings(self) -> set[str]:
        tracked, mutated = self.direct | self.namespaces, set()
        for node in islice(_nodes(self.root), _MAX_STEPS):
            target = self._mutated_target(node)
            name = self.static_options._root_name(target) if target is not None else None
            if name in tracked and self._is_mod_binding(target, name):
                mutated.add(name)
            elif node.type in {"call_expression", "new_expression"} and self.namespaces and not self._is_build_call(node):
                mutated.update(self._escaped_ns_args(node.child_by_field_name("arguments")))
        return self._propagate_mutated_aliases(mutated)

    def _reassigned_names(self) -> set[str]:
        reassigned: set[str] = set()
        for node in islice(_nodes(self.root), _MAX_STEPS):
            if node.type not in _ASSIGNS:
                continue
            left = _unwrap(node.child_by_field_name("left"))
            if left is not None and left.type == "identifier":
                name = _text(self.source, left)
                if self._is_mod_binding(left, name):
                    reassigned.add(name)
        return reassigned

    def _top_level_functions(self) -> dict[str, object]:
        excluded = self.dupes | self._reassigned_names()
        funcs: dict[str, object] = {}
        for stmt in self.root.named_children:
            node = _unwrap_export(stmt)
            name_node = node.child_by_field_name("name") if node.type in _FUNC_DECLS else None
            if name_node is not None and (ident := _text(self.source, name_node)) not in excluded:
                funcs[ident] = node
        for decl in _top_declarators(self.root):
            name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
            if None in (name, val) or name.type != "identifier" or val.type not in _FUNCS:
                continue
            if (ident := _text(self.source, name)) not in excluded:
                funcs[ident] = val
        return funcs

    def _enqueue_call(self, call_node, caller_byte, top_funcs, visited, stack) -> None:
        callee = _unwrap(call_node.child_by_field_name("function"))
        if callee is None:
            return
        if callee.type in _FUNCS:
            if (body := callee.child_by_field_name("body")) is not None:
                stack.append((body, caller_byte))
            return
        if callee.type != "identifier":
            return
        fn_name = _text(self.source, callee)
        target = top_funcs.get(fn_name)
        if target is None or not self._is_mod_binding(callee, fn_name):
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
            if node.type not in _DECL_STMTS:
                roots.append(stmt)
                continue
            for decl in node.named_children:
                if decl.type != "variable_declarator":
                    continue
                val = _unwrap(decl.child_by_field_name("value"))
                if val is not None and val.type not in _FUNCS:
                    roots.append(decl)
        return roots

    def _walk_reachable(self) -> list[tuple[object, int | None]]:
        top_funcs = self._top_level_functions()
        visited: set[tuple[int, int]] = set()
        stack: list[tuple[object, int | None]] = [(n, None) for n in reversed(self._initial_reachable_roots())]
        collected: list[tuple[object, int | None]] = []
        steps = 0
        while stack and steps < _MAX_STEPS:
            node, caller_byte = stack.pop()
            steps += 1
            collected.append((node, caller_byte))
            dead = dead_branch_node(node, self.source)
            if node.type == "call_expression":
                self._enqueue_call(node, caller_byte, top_funcs, visited, stack)
            for child in reversed(node.named_children):
                if child != dead and child.type not in _SKIP_WALK:
                    stack.append((child, caller_byte))
        return collected

    def _extract_call_entries(self, call_node) -> tuple[bool, list[str], str]:
        first = first_call_argument(call_node.child_by_field_name("arguments"))
        if first is None:
            return True, [], self.base_dir
        options = self.static_options.evaluate(first)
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

    def discover(self, ts_files: set[str], resolve_entry, expand_globs) -> tuple[set[str], bool]:
        if self.allow_esm:
            esm_d, esm_n = esbuild_import_bindings(self.source, self.root)
            self.direct.update(esm_d)
            self.namespaces.update(esm_n)
        if self.allow_cjs:
            cjs_d, cjs_n = _cjs_bindings(self.source, self.root)
            self.direct.update(cjs_d)
            self.namespaces.update(cjs_n)
        if not self.direct and not self.namespaces and not (self.allow_cjs and b"require" in self.source and b"esbuild" in self.source):
            return set(), True
        self._expand_aliases()
        self.static_options = EsbuildStaticOptions(
            self.source, self.root, self.config_path, self.base_dir, self.direct, self.namespaces
        )
        if self.static_options.working_directory_changed:
            return set(), False
        mutated = self._find_mutated_bindings()
        self.direct -= mutated
        self.namespaces -= mutated
        self.reachable = self._walk_reachable()
        return self._collect_calls(not mutated, ts_files, resolve_entry, expand_globs)

    def _collect_calls(self, complete: bool, ts_files: set[str], resolve_entry, expand_globs) -> tuple[set[str], bool]:
        matches, globs = set(), set()
        for node, _caller_byte in self.reachable:
            if node.type != "call_expression" or not self._is_build_call(node):
                continue
            ok, entries, base_dir = self._extract_call_entries(node)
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
