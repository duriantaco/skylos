"""Targeted streaming lookup for truncated bundler alias configurations."""

from __future__ import annotations

import os

from skylos.core.source_encoding import read_ecmascript_source_no_symlink

from .bundler_alias_reader import (
    _FUNCTIONS,
    _MAX_ALIAS_EXPANSION_STEPS,
    _MAX_DEPTH,
    _ConfigReader,
    _single_result,
)
from .config_names import call_arguments, key_name, string_value
from .core import dead_branch_node, static_bool_condition

_MAX_STREAM_NODES = 200_000
_SKIP_SCAN_TYPES = frozenset({"string", "number", "template_string", "regex", "comment"})


def _norm_find(raw_find: str) -> str:
    return raw_find.rstrip("$").rstrip("/")


def _wanted_alias_prefixes(specs: set[str]) -> set[str]:
    wanted: set[str] = set()
    for spec in specs:
        if not spec:
            continue
        wanted.add(spec)
        parts = spec.split("/")
        for idx in range(1, len(parts)):
            wanted.add("/".join(parts[:idx]))
    return wanted


def _member_prop(reader: _ConfigReader, node):
    if node is None or node.type != "member_expression":
        return None, None
    return node.child_by_field_name("object"), reader.text(node.child_by_field_name("property"))


def _obj_key_name(source: bytes, node) -> str | None:
    if node is None:
        return None
    if node.type == "computed_property_name":
        inner = next((c for c in node.named_children if c.type != "comment"), None)
        return string_value(source, inner)
    return key_name(source, node)


def _unwrap_const_ternary(reader: _ConfigReader, node):
    depth = 0
    while node is not None and depth <= _MAX_DEPTH:
        node = reader._unwrap(node)
        if node is None or node.type != "ternary_expression":
            return node
        cond = static_bool_condition(node.child_by_field_name("condition"), reader.source)
        if cond is None:
            return node
        node = node.child_by_field_name("consequence" if cond else "alternative")
        depth += 1
    return node


def _live_scan_children(source: bytes, node) -> list:
    if node.type == "ternary_expression":
        cond = static_bool_condition(node.child_by_field_name("condition"), source)
        skip = None if cond is None else node.child_by_field_name("alternative" if cond else "consequence")
    else:
        skip = dead_branch_node(node, source)
    return list(node.named_children) if skip is None else [c for c in node.named_children if c != skip]


def _merge_dynamic_obj_branches(
    left: tuple[dict[str, object], bool, bool],
    right: tuple[dict[str, object], bool, bool],
    source: bytes,
) -> tuple[dict[str, object], bool, bool]:
    l_ent, l_clr, l_ok = left
    r_ent, r_clr, r_ok = right
    merged: dict[str, object] = {}
    conflict = l_clr or r_clr or not (l_ok and r_ok)
    for key in l_ent.keys() | r_ent.keys():
        lv, rv = l_ent.get(key), r_ent.get(key)
        same = (
            key in l_ent
            and key in r_ent
            and (source[lv.start_byte : lv.end_byte].strip() if lv is not None else None)
            == (source[rv.start_byte : rv.end_byte].strip() if rv is not None else None)
        )
        if same:
            merged[key] = lv
        else:
            conflict = True
    return merged, conflict, not conflict


def _merge_dynamic_arr_branches(
    left: tuple[list[tuple[str, object]], bool, bool],
    right: tuple[list[tuple[str, object]], bool, bool],
    source: bytes,
) -> tuple[list[tuple[str, object]], bool, bool]:
    l_ent, l_blk, l_ok = left
    r_ent, r_blk, r_ok = right
    if l_blk or r_blk or not (l_ok and r_ok):
        return [], True, False
    l_sig = [(k, source[v.start_byte : v.end_byte].strip() if v is not None else None) for k, v in l_ent]
    r_sig = [(k, source[v.start_byte : v.end_byte].strip() if v is not None else None) for k, v in r_ent]
    return (list(l_ent), False, True) if l_sig == r_sig else ([], True, False)


class _TargetedAliasStream:
    """Streams bundler alias entries matching a small set of unresolved specifiers."""

    def __init__(self, reader: _ConfigReader, wanted: set[str]) -> None:
        self.reader = reader
        self.wanted = wanted
        self.matched: list[tuple[str, object]] = []
        self.complete = True
        self._container_steps = 0
        self._active: set[tuple[int, int]] = set()
        self._obj_memo: dict[tuple[int, int], tuple[dict[str, object], bool, bool]] = {}
        self._arr_memo: dict[tuple[int, int], tuple[list[tuple[str, object]], bool, bool]] = {}
        self._seen_chain_calls: set[int] = set()

    def _collect_set_chain(self, node) -> list[tuple[object, object]]:
        chain: list[tuple[object, object]] = []
        curr, owner = node, None
        while curr is not None and curr.type == "call_expression":
            owner, method = _member_prop(self.reader, curr.child_by_field_name("function"))
            args = call_arguments(curr)
            if method != "set" or len(args) != 2:
                return []
            self._seen_chain_calls.add(curr.id)
            chain.append((args[0], args[1]))
            curr = owner
        return chain if chain and _member_prop(self.reader, owner)[1] == "alias" else []

    def _scan_chained_set(self, node) -> None:
        if node.id in self._seen_chain_calls:
            return
        chain = self._collect_set_chain(node)
        if not chain:
            return
        entries: dict[str, object] = {}
        for key_arg, val_arg in reversed(chain):
            find = string_value(self.reader.source, key_arg)
            if find is None:
                entries.clear()
                self.complete = False
            elif _norm_find(find) in self.wanted:
                entries[find] = val_arg
        self.matched.extend(entries.items())

    def _eval_cached(self, raw_node, depth: int, *, memo: dict, empty, copy_fn, dispatch):
        if raw_node is None:
            return copy_fn(empty), False, True
        if depth > _MAX_DEPTH:
            return copy_fn(empty), True, False
        node = self.reader._unwrap(raw_node)
        if node is None:
            return copy_fn(empty), False, True
        key = (node.start_byte, node.end_byte)
        if key in memo:
            ent, flag, ok = memo[key]
            return copy_fn(ent), flag, ok
        if key in self._active or self._container_steps >= _MAX_ALIAS_EXPANSION_STEPS:
            return copy_fn(empty), True, False
        self._container_steps += 1
        self._active.add(key)
        try:
            ent, flag, ok = dispatch(node, depth)
        finally:
            self._active.discard(key)
        if self._container_steps < _MAX_ALIAS_EXPANSION_STEPS:
            memo[key] = (copy_fn(ent), flag, ok)
        return ent, flag, ok

    def _eval_ternary(self, node, depth: int, *, eval_fn, merge_fn):
        cond = static_bool_condition(node.child_by_field_name("condition"), self.reader.source)
        if cond is not None:
            branch = node.child_by_field_name("consequence" if cond else "alternative")
            return eval_fn(branch, depth + 1)
        left = eval_fn(node.child_by_field_name("consequence"), depth + 1)
        right = eval_fn(node.child_by_field_name("alternative"), depth + 1)
        return merge_fn(left, right, self.reader.source)

    def _step_obj_pair(self, child, entries: dict[str, object]) -> tuple[bool, bool]:
        find = _obj_key_name(self.reader.source, child.child_by_field_name("key"))
        if find is None:
            entries.clear()
            return True, False
        if _norm_find(find) in self.wanted:
            entries[find] = child.child_by_field_name("value")
        return False, True

    def _step_obj_child(self, child, depth: int, entries: dict[str, object]) -> tuple[bool, bool]:
        kind = child.type
        if kind == "comment":
            return False, True
        if kind == "pair":
            return self._step_obj_pair(child, entries)
        if kind == "shorthand_property_identifier":
            find = self.reader.text(child)
            if _norm_find(find) in self.wanted:
                entries[find] = child
            return False, True
        if kind == "spread_element":
            inner = next((c for c in child.named_children if c.type != "comment"), None)
            s_ent, s_clr, s_ok = self._eval_obj_node(inner, depth + 1)
            if s_clr:
                entries.clear()
            entries.update(s_ent)
            return s_clr, s_ok
        entries.clear()
        return True, False

    def _eval_obj_literal(self, node, depth: int) -> tuple[dict[str, object], bool, bool]:
        entries: dict[str, object] = {}
        cleared, complete = False, True
        for child in node.named_children:
            c_clr, c_ok = self._step_obj_child(child, depth, entries)
            cleared |= c_clr
            complete &= c_ok
        return entries, cleared, complete

    def _eval_obj_call(self, node, depth: int) -> tuple[dict[str, object], bool, bool]:
        callee = node.child_by_field_name("function")
        if callee is None or self.reader.text(callee).replace(" ", "") not in {"Object.assign", "mergeConfig"}:
            return {}, True, False
        entries: dict[str, object] = {}
        cleared, complete = False, True
        for arg in call_arguments(node):
            a_ent, a_clr, a_ok = self._eval_obj_node(arg, depth + 1)
            if a_clr:
                entries.clear()
                cleared = True
            entries.update(a_ent)
            complete &= a_ok
        return entries, cleared, complete

    def _dispatch_obj_node(self, node, depth: int) -> tuple[dict[str, object], bool, bool]:
        kind = node.type
        if kind == "identifier":
            target = self.reader.value_of(self.reader.text(node))
            return ({}, True, False) if target is None else self._eval_obj_node(target, depth + 1)
        if kind == "object":
            return self._eval_obj_literal(node, depth)
        if kind == "call_expression":
            return self._eval_obj_call(node, depth)
        if kind == "ternary_expression":
            return self._eval_ternary(
                node, depth, eval_fn=self._eval_obj_node, merge_fn=_merge_dynamic_obj_branches
            )
        if kind in _FUNCTIONS:
            result = _single_result(node)
            return ({}, True, False) if result is None else self._eval_obj_node(result, depth + 1)
        return {}, True, False

    def _eval_obj_node(self, raw_node, depth: int) -> tuple[dict[str, object], bool, bool]:
        return self._eval_cached(
            raw_node, depth, memo=self._obj_memo, empty={}, copy_fn=dict, dispatch=self._dispatch_obj_node
        )

    def _parse_array_obj(self, obj_node) -> tuple[tuple[str, object] | None, bool]:
        fields: dict[str, object] = {}
        for child in obj_node.named_children:
            if child.type == "comment":
                continue
            if child.type == "pair":
                key = _obj_key_name(self.reader.source, child.child_by_field_name("key"))
                if key is None:
                    return None, False
                fields[key] = child.child_by_field_name("value")
            elif child.type == "shorthand_property_identifier":
                fields[self.reader.text(child)] = child
            else:
                return None, False
        find = string_value(self.reader.source, fields.get("find"))
        if find is None:
            return None, False
        return ((find, fields.get("replacement")), True) if _norm_find(find) in self.wanted else (None, True)

    def _step_arr_obj(self, child, blocked: bool, entries: list) -> tuple[bool, bool]:
        unwrapped = self.reader._unwrap(child)
        if unwrapped is None or unwrapped.type != "object":
            return True, False
        entry, entry_ok = self._parse_array_obj(unwrapped)
        if not entry_ok:
            return True, False
        if entry is not None and not blocked:
            entries.append(entry)
        return blocked, True

    def _step_arr_child(self, child, depth: int, blocked: bool, entries: list) -> tuple[bool, bool]:
        if child.type == "comment":
            return blocked, True
        if child.type == "spread_element":
            inner = next((c for c in child.named_children if c.type != "comment"), None)
            s_ent, s_blk, s_ok = self._eval_arr_node(inner, depth + 1)
            if not blocked:
                entries.extend(s_ent)
            return blocked or s_blk, s_ok
        return self._step_arr_obj(child, blocked, entries)

    def _eval_arr_literal(self, node, depth: int) -> tuple[list[tuple[str, object]], bool, bool]:
        entries: list[tuple[str, object]] = []
        blocked, complete = False, True
        for child in node.named_children:
            blocked, c_ok = self._step_arr_child(child, depth, blocked, entries)
            complete &= c_ok
        return entries, blocked, complete

    def _dispatch_arr_node(self, node, depth: int) -> tuple[list[tuple[str, object]], bool, bool]:
        kind = node.type
        if kind == "identifier":
            target = self.reader.value_of(self.reader.text(node))
            return ([], True, False) if target is None else self._eval_arr_node(target, depth + 1)
        if kind == "array":
            return self._eval_arr_literal(node, depth)
        if kind == "ternary_expression":
            return self._eval_ternary(
                node, depth, eval_fn=self._eval_arr_node, merge_fn=_merge_dynamic_arr_branches
            )
        if kind in _FUNCTIONS:
            result = _single_result(node)
            return ([], True, False) if result is None else self._eval_arr_node(result, depth + 1)
        return [], True, False

    def _eval_arr_node(self, raw_node, depth: int) -> tuple[list[tuple[str, object]], bool, bool]:
        return self._eval_cached(
            raw_node, depth, memo=self._arr_memo, empty=[], copy_fn=list, dispatch=self._dispatch_arr_node
        )

    def _step_root_kind(self, node) -> tuple[str, object]:
        kind = node.type
        if kind in {"object", "call_expression"}:
            return "obj", node
        if kind == "array":
            return "arr", node
        if kind == "identifier":
            nxt = self.reader.value_of(self.reader.text(node))
            return ("next", nxt) if nxt is not None else ("opaque", None)
        if kind in _FUNCTIONS:
            nxt = _single_result(node)
            return ("next", nxt) if nxt is not None else ("opaque", None)
        if kind == "ternary_expression":
            cond = static_bool_condition(node.child_by_field_name("condition"), self.reader.source)
            if cond is None:
                return "ternary", node
            return "next", node.child_by_field_name("consequence" if cond else "alternative")
        return "opaque", None

    def _resolve_root_kind(self, raw_node) -> tuple[str | None, object]:
        seen: set[tuple[int, int]] = set()
        curr = raw_node
        for _ in range(_MAX_DEPTH + 1):
            node = self.reader._unwrap(curr)
            if node is None:
                return None, None
            key = (node.start_byte, node.end_byte)
            if key in seen:
                return "opaque", None
            seen.add(key)
            tag, target = self._step_root_kind(node)
            if tag != "next":
                return tag, target
            curr = target
        return "opaque", None

    def _stream_container(self, root_node) -> None:
        kind, target = self._resolve_root_kind(root_node)
        if kind is None:
            return
        if kind == "ternary":
            lk, _ = self._resolve_root_kind(target.child_by_field_name("consequence"))
            rk, _ = self._resolve_root_kind(target.child_by_field_name("alternative"))
            kind = lk if lk == rk and lk in {"obj", "arr"} else "opaque"
        if kind == "obj":
            ent, _clr, ok = self._eval_obj_node(target, 0)
            self.matched.extend(ent.items())
            self.complete &= ok
        elif kind == "arr":
            ent, _blk, ok = self._eval_arr_node(target, 0)
            self.matched.extend(ent)
            self.complete &= ok
        else:
            self.complete = False

    def _visit_top_node(self, node) -> bool:
        if node.type == "pair":
            key = _obj_key_name(self.reader.source, node.child_by_field_name("key"))
            if key == "define":
                return False
            if key == "alias":
                self._stream_container(node.child_by_field_name("value"))
                return False
        elif node.type == "shorthand_property_identifier" and self.reader.text(node) == "alias":
            target = self.reader.value_of("alias")
            if target is None:
                self.complete = False
            else:
                self._stream_container(target)
        elif node.type == "call_expression":
            self._scan_chained_set(node)
        return True

    def scan(self, root) -> tuple[list[tuple[str, object]], bool]:
        pending = [root]
        steps = 0
        while pending:
            steps += 1
            if steps > _MAX_STREAM_NODES:
                self.complete = False
                break
            node = pending.pop()
            if node.type in _SKIP_SCAN_TYPES:
                continue
            if self._visit_top_node(node):
                pending.extend(reversed(_live_scan_children(self.reader.source, node)))
        return self.matched, self.complete


def _eval_targeted_matches(
    reader: _ConfigReader, matched: list[tuple[str, object]], directory: str
) -> tuple[list, bool]:
    from .bundler_aliases import _alias

    aliases = []
    complete = True
    for find, val_node in matched:
        val = reader.evaluate(_unwrap_const_ternary(reader, val_node))
        if val is None:
            complete = False
            continue
        if (alias := _alias(find, val, directory)) is not None:
            aliases.append(alias)
    return aliases, complete and not reader.truncated


def _scan_config_file_targeted(
    path: str, directory: str, wanted: set[str]
) -> tuple[list, bool]:
    from .analysis import _entry_parser_for_path, _parse_entry_source
    from .bundler_aliases import _MAX_CONFIG_BYTES

    parser = _entry_parser_for_path(path)
    text = read_ecmascript_source_no_symlink(
        path, max_bytes=_MAX_CONFIG_BYTES, project_root=directory
    )
    if parser is None or text is None:
        return [], False
    if "alias" not in text:
        return [], True
    source = text.encode("utf-8")
    tree = _parse_entry_source(parser, source, path)
    if tree is None or tree.root_node is None or tree.root_node.has_error:
        return [], False
    reader = _ConfigReader(path, source, tree.root_node, "")
    matched, stream_complete = _TargetedAliasStream(reader, wanted).scan(tree.root_node)
    aliases, eval_complete = _eval_targeted_matches(reader, matched, directory)
    return aliases, stream_complete and eval_complete


class _AliasIndex:
    """Exact and prefix index over resolved ``Alias`` objects preserving priority order."""

    def __init__(self, aliases: list) -> None:
        self._exact: dict[str, list[tuple[int, object]]] = {}
        self._prefix: dict[str, list[tuple[int, object]]] = {}
        for idx, alias in enumerate(aliases):
            self._exact.setdefault(alias.find, []).append((idx, alias))
            if not alias.exact:
                self._prefix.setdefault(alias.find, []).append((idx, alias))

    def candidates(self, spec: str) -> list:
        buckets: list[list[tuple[int, object]]] = []
        if (exact := self._exact.get(spec)) is not None:
            buckets.append(exact)
        slash = spec.find("/")
        while slash != -1:
            if (pref := self._prefix.get(spec[:slash])) is not None:
                buckets.append(pref)
            slash = spec.find("/", slash + 1)
        if not buckets:
            return []
        if len(buckets) == 1:
            return [alias for _, alias in buckets[0]]
        merged = [item for bucket in buckets for item in bucket]
        merged.sort(key=lambda item: item[0])
        return [alias for _, alias in merged]


def _resolve_spec_via_aliases(spec: str, aliases: list, project_root: str) -> str | None:
    from .bundler_aliases import in_project
    from .resolve import _source_file

    for alias in aliases:
        target = alias.apply(spec)
        if target is None or not in_project(target, project_root):
            continue
        resolved = _source_file(target)
        if resolved is not None and in_project(resolved, project_root):
            return resolved
    return None


def _list_bundler_config_names(directory: str) -> list[str]:
    from .bundler_aliases import _TEST_CONFIG
    from .unresolved_imports import _BUNDLER_CONFIG_NAME

    try:
        names = [name for name in os.listdir(directory) if _BUNDLER_CONFIG_NAME.match(name)]
    except OSError:
        return []
    return sorted(names, key=lambda item: (bool(_TEST_CONFIG.match(item)), item))


def resolve_targeted_bundler_aliases(
    directory: str, specs: set[str], project_root: str | None
) -> tuple[dict[str, str], bool]:
    """Stream bundler configs in ``directory`` for only the specifiers in ``specs``.

    Returns ``(resolved_by_spec, scan_complete)``. When ``scan_complete`` is True,
    every alias container in ``directory``'s bundler configs was completely scanned
    and any specifier absent from ``resolved_by_spec`` has no matching alias.
    """
    if not specs or not project_root:
        return {}, False
    names = _list_bundler_config_names(directory)
    if not names:
        return {}, False
    wanted = _wanted_alias_prefixes(specs)
    aliases = []
    complete = True
    for name in names:
        file_aliases, file_complete = _scan_config_file_targeted(
            os.path.join(directory, name), directory, wanted
        )
        aliases.extend(file_aliases)
        complete &= file_complete
    alias_index = _AliasIndex(aliases)
    resolved_by_spec = {
        spec: resolved
        for spec in specs
        if (
            resolved := _resolve_spec_via_aliases(
                spec, alias_index.candidates(spec), project_root
            )
        )
        is not None
    }
    return resolved_by_spec, complete
