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


class _TargetedAliasStream:
    """Streams bundler alias entries matching a small set of unresolved specifiers."""

    def __init__(self, reader: _ConfigReader, wanted: set[str]) -> None:
        self.reader = reader
        self.wanted = wanted
        self.matched: list[tuple[str, object]] = []
        self.complete = True
        self._container_steps = 0
        self._seen_containers: set[tuple[int, int]] = set()

    def _record_if_wanted(self, find: str | None, val_node) -> None:
        if find is None:
            self.complete = False
            return
        if _norm_find(find) in self.wanted:
            self.matched.append((find, val_node))

    def _scan_chained_set(self, node) -> None:
        owner, method = _member_prop(self.reader, node.child_by_field_name("function"))
        args = call_arguments(node)
        if method != "set" or len(args) != 2:
            return
        while owner is not None and owner.type == "call_expression":
            owner, _ = _member_prop(self.reader, owner.child_by_field_name("function"))
        if _member_prop(self.reader, owner)[1] == "alias":
            self._record_if_wanted(string_value(self.reader.source, args[0]), args[1])

    def _stream_object(self, node, depth: int, stack: list) -> None:
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                stack.append((next(iter(child.named_children), None), depth + 1))
            elif child.type == "pair":
                find = key_name(self.reader.source, child.child_by_field_name("key"))
                self._record_if_wanted(find, child.child_by_field_name("value"))
            elif child.type == "shorthand_property_identifier":
                self._record_if_wanted(self.reader.text(child), child)
            else:
                self.complete = False

    def _stream_array_obj(self, obj_node) -> None:
        fields: dict[str | None, object] = {}
        for child in obj_node.named_children:
            if child.type == "comment":
                continue
            if child.type != "pair":
                self.complete = False
                return
            fields[key_name(self.reader.source, child.child_by_field_name("key"))] = (
                child.child_by_field_name("value")
            )
        find = string_value(self.reader.source, fields.get("find"))
        self._record_if_wanted(find, fields.get("replacement"))

    def _stream_array(self, node, depth: int, stack: list) -> None:
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                stack.append((next(iter(child.named_children), None), depth + 1))
                continue
            unwrapped = self.reader._unwrap(child)
            if unwrapped is not None and unwrapped.type == "object":
                self._stream_array_obj(unwrapped)
            else:
                self.complete = False

    def _stream_call(self, node, depth: int, stack: list) -> None:
        callee = node.child_by_field_name("function")
        if callee is None or self.reader.text(callee).replace(" ", "") not in {
            "Object.assign",
            "mergeConfig",
        }:
            self.complete = False
            return
        for arg in reversed(call_arguments(node)):
            stack.append((arg, depth + 1))

    def _stream_container_step(self, node, depth: int, stack: list) -> None:
        kind = node.type
        if kind == "identifier":
            target = self.reader.value_of(self.reader.text(node))
            if target is None:
                self.complete = False
            else:
                stack.append((target, depth + 1))
        elif kind == "object":
            self._stream_object(node, depth, stack)
        elif kind == "array":
            self._stream_array(node, depth, stack)
        elif kind == "ternary_expression":
            stack.append((node.child_by_field_name("alternative"), depth + 1))
            stack.append((node.child_by_field_name("consequence"), depth + 1))
        elif kind in _FUNCTIONS:
            result = _single_result(node)
            if result is None:
                self.complete = False
            else:
                stack.append((result, depth + 1))
        elif kind == "call_expression":
            self._stream_call(node, depth, stack)
        else:
            self.complete = False

    def _stream_container(self, root_node) -> None:
        stack: list[tuple[object, int]] = [(root_node, 0)]
        while stack:
            raw_node, depth = stack.pop()
            if raw_node is None:
                continue
            if depth > _MAX_DEPTH or self._container_steps >= _MAX_ALIAS_EXPANSION_STEPS:
                self.complete = False
                return
            node = self.reader._unwrap(raw_node)
            if node is None:
                continue
            key = (node.start_byte, node.end_byte)
            if key in self._seen_containers:
                continue
            self._seen_containers.add(key)
            self._container_steps += 1
            self._stream_container_step(node, depth, stack)

    def _visit_top_node(self, node) -> bool:
        if node.type == "pair":
            key = key_name(self.reader.source, node.child_by_field_name("key"))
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
                pending.extend(reversed(node.named_children))
        return self.matched, self.complete


def _eval_targeted_matches(
    reader: _ConfigReader, matched: list[tuple[str, object]], directory: str
) -> tuple[list, bool]:
    from .bundler_aliases import _alias

    aliases = []
    complete = True
    for find, val_node in matched:
        val = reader.evaluate(val_node)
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
    resolved_by_spec = {
        spec: resolved
        for spec in specs
        if (resolved := _resolve_spec_via_aliases(spec, aliases, project_root)) is not None
    }
    return resolved_by_spec, complete
