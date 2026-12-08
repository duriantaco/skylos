from __future__ import annotations

import re
from pathlib import Path

from tree_sitter import Language, Parser

try:
    import tree_sitter_rust as tsrust
except ImportError:
    tsrust = None

from skylos.visitors.base import Definition

from .syntax import parse_rust_source

try:
    RUST_LANG: Language | None = (
        Language(tsrust.language()) if tsrust is not None else None
    )
except Exception:
    RUST_LANG = None

_PARSER_CACHE: dict[int, Parser] = {}

_FFI_LINK_ATTRS = frozenset(
    {"no_mangle", "export_name", "used", "link_section", "linkage"}
)

_TYPE_ITEM_TYPES = {
    "struct_item",
    "enum_item",
    "trait_item",
    "union_item",
    "type_item",
}

_DEF_CONTAINER_TYPES = {
    *_TYPE_ITEM_TYPES,
    "function_item",
    "function_signature_item",
    "mod_item",
    "impl_item",
    "field_declaration",
}

_IMPLICIT_ENTRYPOINTS = {"main"}

_ATTR_PATH_REF_RE = re.compile(
    r'(?:default|serialize_with|deserialize_with|with)\s*=\s*"([A-Za-z_][A-Za-z0-9_:]*)"'
)
_RUST_KEYWORDS = {
    "as",
    "async",
    "await",
    "break",
    "const",
    "continue",
    "crate",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "type",
    "unsafe",
    "use",
    "where",
    "while",
}
_REGISTRATION_MACROS = {
    "generate_handler",
    "tauri::generate_handler",
    "routes",
    "router",
}

_RUST_EXTERNAL_TRAIT_IMPORTS = {
    "Context": {
        "sources": ("anyhow",),
        "methods": ("context", "with_context"),
        "associated": (),
        "exact_source": True,
    },
    "CommandFactory": {
        "sources": ("clap", "clap_builder"),
        "methods": (),
        "associated": ("command", "command_for_update"),
        "exact_source": True,
    },
    "Rng": {
        "sources": ("rand",),
        "methods": (
            "gen",
            "gen_range",
            "gen_bool",
            "gen_ratio",
            "sample",
            "fill",
            "try_fill",
        ),
        "associated": (),
        "exact_source": True,
    },
    "OwoColorize": {
        "sources": ("owo_colors",),
        "methods": ("color", "on_color", "fg", "bg", "truecolor", "on_truecolor"),
        "associated": (),
        "exact_source": True,
    },
    "Color": {
        "sources": ("owo_colors",),
        "methods": (),
        "associated": ("ANSI_FG", "ANSI_BG"),
        "exact_source": True,
    },
    "Error": {
        "sources": ("std::error", "core::error"),
        "methods": ("source",),
        "associated": (),
    },
    "Read": {
        "sources": ("std::io",),
        "methods": ("read", "read_exact", "read_to_end", "read_to_string"),
        "associated": (),
    },
    "Write": {
        "sources": ("std::io",),
        "methods": ("flush", "write", "write_all", "write_fmt"),
        "associated": (),
    },
    "BufRead": {
        "sources": ("std::io",),
        "methods": ("consume", "fill_buf", "lines", "read_line", "split"),
        "associated": (),
    },
    "AsyncReadExt": {
        "sources": ("tokio::io",),
        "methods": ("read", "read_exact", "read_to_end", "read_to_string"),
        "associated": (),
    },
    "AsyncWriteExt": {
        "sources": ("tokio::io",),
        "methods": ("flush", "shutdown", "write", "write_all"),
        "associated": (),
    },
    "AsyncBufReadExt": {
        "sources": ("tokio::io",),
        "methods": ("lines", "read_line", "split"),
        "associated": (),
    },
    "StreamExt": {
        "sources": ("futures", "futures::stream", "futures_util", "tokio_stream"),
        "methods": (
            "buffer_unordered",
            "chunks",
            "collect",
            "filter",
            "for_each",
            "map",
            "next",
            "then",
        ),
        "associated": (),
    },
    "TryStreamExt": {
        "sources": ("futures", "futures::stream", "futures_util", "tokio_stream"),
        "methods": ("map_err", "map_ok", "try_collect", "try_for_each", "try_next"),
        "associated": (),
    },
    "Row": {
        "sources": ("sqlx",),
        "methods": ("columns", "get", "try_get", "try_get_raw"),
        "associated": (),
    },
    "Column": {
        "sources": ("sqlx",),
        "methods": ("name", "ordinal", "type_info"),
        "associated": (),
    },
    "TypeInfo": {
        "sources": ("sqlx",),
        "methods": ("is_null", "name", "type_compatible"),
        "associated": (),
    },
    "ValueRef": {
        "sources": ("sqlx",),
        "methods": ("is_null", "to_owned", "type_info"),
        "associated": (),
    },
    "Executor": {
        "sources": ("sqlx",),
        "methods": ("execute", "fetch", "fetch_all", "fetch_one", "fetch_optional"),
        "associated": (),
    },
    "Connection": {
        "sources": ("sqlx",),
        "methods": ("close",),
        "associated": ("connect", "connect_with"),
    },
    "Emitter": {
        "sources": ("tauri",),
        "methods": ("emit", "emit_filter", "emit_str", "emit_to"),
        "associated": (),
    },
    "Manager": {
        "sources": ("tauri",),
        "methods": (
            "app_handle",
            "get_webview_window",
            "manage",
            "path",
            "state",
            "webview_windows",
        ),
        "associated": (),
    },
    "UpdaterExt": {
        "sources": ("tauri_plugin_updater",),
        "methods": ("updater",),
        "associated": (),
    },
    "Watcher": {
        "sources": ("notify",),
        "methods": ("unwatch", "watch"),
        "associated": (),
    },
    "Digest": {
        "sources": ("sha2", "digest"),
        "methods": ("finalize", "update"),
        "associated": ("digest", "new"),
    },
    "Engine": {
        "sources": ("base64",),
        "methods": ("decode", "decode_slice", "encode", "encode_string"),
        "associated": (),
    },
    "FromStr": {
        "sources": ("std::str",),
        "methods": (),
        "associated": ("from_str",),
    },
    "BinExt": {
        "sources": ("gtk::prelude", "gtk4::prelude"),
        "methods": ("child",),
        "associated": (),
    },
    "Cast": {
        "sources": ("glib", "glib::prelude", "gtk::prelude", "gtk4::prelude"),
        "methods": ("downcast", "dynamic_cast", "upcast"),
        "associated": (),
    },
    "GtkWindowExt": {
        "sources": ("gtk::prelude", "gtk4::prelude"),
        "methods": ("set_titlebar",),
        "associated": (),
    },
    "HeaderBarExt": {
        "sources": ("gtk::prelude", "gtk4::prelude"),
        "methods": ("pack_end", "pack_start", "set_show_close_button"),
        "associated": (),
    },
    "BuilderVerifierExt": {
        "sources": ("rustls_platform_verifier",),
        "methods": ("with_platform_verifier",),
        "associated": (),
    },
    "PermissionsExt": {
        "sources": ("std::os::unix::fs",),
        "methods": ("mode", "set_mode"),
        "associated": (),
    },
}

# Test and bench harnesses register functions by attribute: libtest's
# `#[test]`/`#[bench]`, and `#[tokio::test]`, `#[divan::bench]`,
# `#[sqlx::test]`... all end in `test` or `bench`. These frameworks use other
# names for the same role.
_HARNESS_ATTRIBUTE_NAMES = frozenset(
    {
        "test",
        "bench",
        "rstest",
        "test_case",
        "test_matrix",
        "wasm_bindgen_test",
        "quickcheck",
        "proptest",
    }
)
_ATTRIBUTE_PATH_RE = re.compile(
    r"#\[\s*((?:r#)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*(?:r#)?[A-Za-z_][A-Za-z0-9_]*)*)"
)
_USE_TOKEN_RE = re.compile(r"::|[{}*,;]|(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
_FORMAT_MACRO_ARGUMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def is_harness_attribute(text: str) -> bool:
    """An outer attribute whose path's last segment names a test harness."""
    match = _ATTRIBUTE_PATH_RE.match(text.strip())
    if match is None:
        return False
    last = match.group(1).split("::")[-1].strip().removeprefix("r#")
    return last in _HARNESS_ATTRIBUTE_NAMES


def use_tree_leaves(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    """Every binding of a `use` tree as (local name, original name, full path).

    `crate::{a::{self, b as c}, d::E}` gives `a` -> crate::a,
    `c` -> crate::a::b and `E` -> crate::d::E. Globs bind no name.
    """
    text = re.sub(r"//[^\n]*|/\*.*?\*/", " ", text, flags=re.DOTALL)
    tokens = _USE_TOKEN_RE.findall(text)
    leaves: list[tuple[str, str, tuple[str, ...]]] = []
    position = 0

    def parse_tree(prefix: tuple[str, ...]) -> None:
        nonlocal position
        path = list(prefix)
        while position < len(tokens):
            token = tokens[position]
            if token in {",", "}", ";"}:
                break
            position += 1
            if token == "::":
                continue
            if token == "*":
                return
            if token == "{":
                while position < len(tokens) and tokens[position] != "}":
                    if tokens[position] == ",":
                        position += 1
                        continue
                    parse_tree(tuple(path))
                position += 1
                return
            if token == "as":
                alias = tokens[position] if position < len(tokens) else ""
                position += 1
                leaf = _use_leaf(path)
                if leaf is not None and alias:
                    leaves.append((alias, leaf[1], leaf[2]))
                return
            path.append(token)
        leaf = _use_leaf(path)
        if leaf is not None and len(path) > len(prefix):
            leaves.append(leaf)

    while position < len(tokens):
        if tokens[position] in {",", ";", "}"}:
            position += 1
            continue
        parse_tree(())
    return leaves


def _format_argument_names(literal: str) -> list[str]:
    """Names a format string reads: `{name}`, `{name:?}`, `{:width$}`."""
    names: list[str] = []
    index = 0
    while index < len(literal):
        if literal.startswith("{{", index):
            index += 2
            continue
        if literal[index] != "{":
            index += 1
            continue
        end = literal.find("}", index)
        if end < 0:
            break
        argument, _, spec = literal[index + 1 : end].partition(":")
        argument = argument.strip()
        if _FORMAT_MACRO_ARGUMENT_RE.fullmatch(argument):
            names.append(argument)
        names.extend(
            match.group(1) for match in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\$", spec)
        )
        index = end + 1
    return names


def _use_leaf(path: list[str]) -> tuple[str, str, tuple[str, ...]] | None:
    if path and path[-1] == "self":
        path = path[:-1]
    if not path or path[-1] in {"crate", "super", "self"}:
        return None
    return path[-1], path[-1], tuple(path)


def _get_parser(lang: Language) -> Parser:
    lang_id = id(lang)
    if lang_id not in _PARSER_CACHE:
        _PARSER_CACHE[lang_id] = Parser(lang)
    return _PARSER_CACHE[lang_id]


def _is_test_path(file_path: str | Path) -> bool:
    lower = str(file_path).lower().replace("\\", "/")
    return (
        "/tests/" in lower
        or lower.endswith("_test.rs")
        or lower.endswith("/tests.rs")
        or "/benches/" in lower
    )


def _module_namespace_for_path(file_path: str | Path) -> str:
    path = Path(file_path)
    parts = path.with_suffix("").parts
    if "src" not in parts:
        return ""

    src_index = len(parts) - 1 - list(reversed(parts)).index("src")
    module_parts = list(parts[src_index + 1 :])
    if not module_parts:
        return ""

    if module_parts[0] == "bin":
        return ""
    if module_parts[-1] in {"lib", "main", "mod"}:
        module_parts = module_parts[:-1]
    return ".".join(part for part in module_parts if part)


class RustCore:
    def __init__(
        self, file_path: str, source_bytes: bytes, *, project_root=None
    ) -> None:
        self.file_path: str = file_path
        self.source: bytes = source_bytes
        self.defs: list[Definition] = []
        self.refs: list[tuple[str, str]] = []
        self.imports: list[dict[str, str | int]] = []
        self.raw_imports: list[dict[str, object]] = []
        self.call_pairs: list[tuple[str, str]] = []
        self.test_decorated_lines: set[int] = set()
        self._rstest_bindings: dict = {}
        self.lang: Language | None = RUST_LANG
        self.is_test_file = _is_test_path(file_path)
        self.root_namespace = _module_namespace_for_path(file_path)
        self.import_aliases: dict[str, set[str]] = {}
        self._module_scoped_callables: set[str] = set()
        self._local_types: set[str] = set()
        self._generic_types: set[str] = set()
        self._deref_types: set[str] = set()
        self._type_aliases: dict[str, tuple[str, object]] = {}
        self._callable_context: dict[str, tuple[str, str | None]] = {}
        self._callable_nodes: dict[str, object] = {}
        self._return_types: dict[str, object] = {}
        self._member_identifier_bytes: set[int] = set()
        self._seen_refs: set[tuple[str, int]] = set()
        self._reference_events: list[tuple[str, int, str | None]] = []
        self._self_reference_events: list[tuple[str, int, str]] = []
        self._trait_call_usage: dict[
            tuple[int, tuple[str, str] | None], tuple[set[str], set[tuple[str, str]]]
        ] = {}
        self._inherent_associated_items: set[str] = set()
        self._uncertain_macro_spans: list[tuple[int, int]] = []
        self._value_pattern_names: dict[int, frozenset[str]] = {}
        self._value_binding_bytes: dict[int, frozenset[int]] = {}
        self._block_value_bindings: dict[int, dict[str, int]] = {}
        self._block_item_names: dict[int, set[str]] = {}
        self._parameter_value_bindings: dict[int, frozenset[str]] = {}
        self._local_trait_imports = None
        self._semantic_import_uses = None
        # The project trait closure re-scans whole crates only for trait
        # proofs; it does not need per-import scope facts.
        self.collect_scope_members = True

        if self.lang:
            self.parser = _get_parser(self.lang)
            self.tree = parse_rust_source(
                self.parser, source_bytes, file_path, project_root
            )
            self.root_node = self.tree.root_node
        else:
            self.tree = None
            self.root_node = None

    def _get_text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "ignore")

    def _child_by_type(self, node, type_name: str):
        for child in node.children:
            if child.type == type_name:
                return child
        return None

    def _children_of_type(self, node, type_name: str) -> list:
        return [child for child in node.children if child.type == type_name]

    def _node_name_text(self, node) -> str:
        if node is None:
            return ""
        return self._get_text(node).strip()

    def _qualified_symbol(self, name: str, namespace: str) -> str:
        return f"{namespace}.{name}" if namespace else name

    def _is_public(self, node) -> bool:
        visibility = self._child_by_type(node, "visibility_modifier")
        return visibility is not None and self._get_text(visibility).strip() == "pub"

    def _attrs_text(self, attrs: list) -> list[str]:
        return [self._get_text(attr).strip() for attr in attrs]

    def _has_attr_prefix(self, attrs: list, prefixes: tuple[str, ...]) -> bool:
        for attr in self._attrs_text(attrs):
            if attr.startswith(prefixes):
                return True
        return False

    def _add_attr_refs(self, attrs: list, *, current_callable: str | None) -> None:
        for attr in attrs:
            text = self._get_text(attr).strip()
            if not text:
                continue
            path_match = re.match(
                r"#\[\s*([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)",
                text,
            )
            if path_match:
                path = path_match.group(1)
                if path not in {"cfg", "allow", "warn", "deny", "derive"}:
                    self._add_ref(
                        path,
                        attr.start_byte + path_match.start(1),
                        current_callable=current_callable,
                        preserve_qualified=True,
                    )
            if text.startswith("#[derive"):
                for name in re.findall(r"\b[A-Z][A-Za-z0-9_]*\b", text):
                    self._add_ref(
                        name,
                        attr.start_byte + text.find(name),
                        current_callable=current_callable,
                    )
            if text.startswith("#[serde") or (
                text.startswith("#[cfg_attr") and "serde" in text
            ):
                # Also `#[cfg_attr(feature = "full", serde(with = "LtreeDef"))]`.
                for path in _ATTR_PATH_REF_RE.findall(text):
                    self._add_ref(
                        path,
                        attr.start_byte + text.find(path),
                        current_callable=current_callable,
                        preserve_qualified=True,
                    )
                    if "::" not in path:
                        # `default = "f"` names `f` in this scope, so it also
                        # reaches an imported `f`'s qualified target.
                        self._add_ref(
                            path,
                            attr.start_byte + text.find(path),
                            current_callable=current_callable,
                        )
            self._add_attribute_expression_refs(attr, current_callable=current_callable)

    def _add_attribute_expression_refs(
        self, attr, *, current_callable: str | None
    ) -> None:
        """Read expression tokens without treating prose or metadata keys as names."""
        stack = [attr]
        attribute = self._child_by_type(attr, "attribute")
        path = (
            attribute.named_children[0]
            if attribute is not None and attribute.named_children
            else None
        )
        metadata_attribute = self._node_name_text(path) in {
            "arg",
            "command",
            "clap",
            "serde",
            "cfg",
            "cfg_attr",
            "allow",
            "warn",
            "deny",
            "forbid",
            "expect",
            "repr",
            "derive",
        }
        while stack:
            node = stack.pop()
            if node.type in {
                "string_literal",
                "raw_string_literal",
                "char_literal",
                "line_comment",
                "block_comment",
            }:
                continue
            if node.type == "token_tree":
                children = node.children
                for index, child in enumerate(children):
                    if child.type not in {"identifier", "type_identifier"}:
                        continue
                    before = children[index - 1].type if index else ""
                    after = (
                        children[index + 1].type if index + 1 < len(children) else ""
                    )
                    # `help = ...` and `action(...)` are metadata keys, while
                    # `Mode::Enabled` and `format_value!(...)` are expressions.
                    # A call after `=` (`select_expression = f()`) or any call
                    # in a non-metadata attribute (`#[default(f())]`) reads `f`.
                    call = (
                        after == "token_tree"
                        and children[index + 1].children
                        and children[index + 1].children[0].type == "("
                        and (before == "=" or not metadata_attribute)
                    )
                    if before == "::" or (after in {"=", "token_tree"} and not call):
                        continue
                    if (
                        metadata_attribute
                        and node.parent is not None
                        and node.parent.type == "attribute"
                        and before != "="
                        and after not in {"::", "!"}
                    ):
                        continue
                    self._add_ref(
                        self._node_name_text(child),
                        child.start_byte,
                        current_callable=current_callable,
                    )
            stack.extend(reversed(node.named_children))

    def _is_test_function(self, name: str, attrs: list, line: int) -> bool:
        attrs_text = self._attrs_text(attrs)
        if self._has_attr_prefix(
            attrs, ("#[test", "#[tokio::test", "#[async_std::test")
        ) or any(is_harness_attribute(attribute) for attribute in attrs_text):
            self.test_decorated_lines.add(line)
            return True
        if self.is_test_file and name.startswith("test_"):
            self.test_decorated_lines.add(line)
            return True
        return False

    def _add_ref(
        self,
        name: str,
        start_byte: int,
        *,
        current_callable: str | None,
        preserve_qualified: bool = False,
    ) -> None:
        if not name:
            return
        normalized = name.replace("::", ".").strip()
        for prefix in ("crate.", "self.", "super."):
            if normalized.startswith(prefix):
                normalized = normalized[len(prefix) :]
                break
        ref_name = (
            normalized
            if preserve_qualified and "." in normalized
            else normalized.split(".")[-1]
        )
        if not ref_name or ref_name in {"self", "Self", "crate", "super"}:
            return
        if (
            current_callable
            and (
                ref_name == current_callable
                or (
                    not preserve_qualified
                    and current_callable in self._module_scoped_callables
                    and self._qualified_symbol(
                        ref_name, self._callable_context[current_callable][0]
                    )
                    == current_callable
                )
            )
            and ref_name not in self._callable_imports(current_callable)
        ):
            # `fn escape() { use super::escape; escape(..) }` calls the
            # import, not itself.
            self._self_reference_events.append((ref_name, start_byte, current_callable))
            return
        from .import_bindings import ImportBindings

        if not hasattr(self, "_import_bindings"):
            self._import_bindings = ImportBindings(self)
        bindings = self._import_bindings.references(ref_name, start_byte)
        for binding in bindings or (ref_name,):
            self._record_ref(binding, start_byte, current_callable=current_callable)

        if preserve_qualified:
            return

        for qualified_ref in self.import_aliases.get(ref_name, ()):
            if qualified_ref != ref_name:
                self._record_ref(
                    qualified_ref,
                    start_byte,
                    current_callable=current_callable,
                )

        sibling_ref = self._sibling_ref(ref_name, current_callable=current_callable)
        if sibling_ref and sibling_ref != ref_name:
            self._record_ref(
                sibling_ref,
                start_byte,
                current_callable=current_callable,
            )
        elif current_callable is None and "." not in ref_name and self.root_namespace:
            # A module-level read (a macro argument such as `make_error! {
            # Empty: no_source, serialize }`) names this module's function,
            # never a same-named method.
            qualified = self._qualified_symbol(ref_name, self.root_namespace)
            context = self._callable_context.get(qualified)
            if context is not None and context[1] is None:
                self._record_ref(qualified, start_byte, current_callable=None)

    def _scope_member_names(self, scope, identity) -> frozenset[str]:
        """Member names an import's scope calls or names, and its macros.

        `use` paths themselves, child modules (their own import scope) and
        inner blocks that import the same item again do not count. Calls
        proven to reach an inherent method of a local type do not count.
        """
        root = scope if scope is not None else self.root_node
        owners = self._reimporting_blocks().get(identity, ())
        skipped = frozenset(
            block
            for block in owners
            if block.id != root.id
            and root.start_byte <= block.start_byte < root.end_byte
        )
        cache = self.__dict__.setdefault("_scope_member_cache", {})
        key = (root.id, frozenset(block.id for block in skipped))
        names = cache.get(key)
        if names is not None:
            return names
        skipped_ids = {block.id for block in skipped}
        found: set[str] = set()
        pending = [root]
        while pending:
            node = pending.pop()
            kind = node.type
            if kind == "use_declaration" or node.id in skipped_ids:
                continue
            if kind == "mod_item" and node is not root:
                continue
            if kind == "token_tree":
                current = self._enclosing_callable(node)
                for receiver, member in self._token_tree_method_calls(node):
                    name = self._node_name_text(member)
                    owner = self._receiver_type(receiver, current)
                    if not self._is_inherent_target(self._member_target(owner, name)):
                        found.add(name)
                # `vec![OsString::from_vec(..)]`: paths inside macro arguments.
                children = node.children
                for index, child in enumerate(children[:-1]):
                    if child.type == "::" and children[index + 1].type == "identifier":
                        found.add(self._node_name_text(children[index + 1]))
            elif kind == "field_expression":
                method = self._trait_method_name_from_node(node)
                if (
                    method
                    and method not in found
                    and not self._known_inherent_method(node)
                ):
                    found.add(method)
            elif kind == "scoped_identifier":
                associated = self._trait_associated_call_from_node(node)
                if (
                    associated is not None
                    and associated[1] not in found
                    and not self._known_inherent_method(node)
                ):
                    found.add(associated[1])
            elif kind == "macro_invocation":
                path = self._node_name_text(node.child_by_field_name("macro"))
                macro = path.rsplit("::", 1)[-1]
                if path in {
                    "std::write",
                    "std::writeln",
                    "core::write",
                    "core::writeln",
                } or (
                    path in {"write", "writeln"}
                    and path not in self._local_macro_names()
                ):
                    member = self._writer_macro_member(node)
                    if member:
                        found.add(member)
                if "::" not in path:
                    # A local macro's body is part of the scope where it is
                    # invoked: `write!` wrapping `std::write!(..)` reaches
                    # `write_fmt`.
                    found.update(self._local_macro_members().get(macro, ()))
                found.add(f"{macro}!")
            pending.extend(node.children)
        names = frozenset(found)
        cache[key] = names
        return names

    def _reimporting_blocks(self) -> dict[str, list]:
        """Blocks and module bodies by the item identity they import, each
        `use` qualified in its own module."""
        blocks = getattr(self, "_reimporting_block_map", None)
        if blocks is None:
            blocks = {}
            pending = [(self.root_node, self.root_namespace)]
            while pending:
                node, namespace = pending.pop()
                if node.type == "mod_item":
                    namespace = self._qualified_symbol(
                        self._node_name_text(node.child_by_field_name("name")),
                        namespace,
                    )
                elif node.type == "use_declaration":
                    source = self._node_name_text(node.child_by_field_name("argument"))
                    for local, original in self._extract_use_bindings(node):
                        identity = self._import_identity(
                            source, local, original, namespace
                        )
                        blocks.setdefault(identity, []).append(node.parent)
                    continue
                pending.extend((child, namespace) for child in node.named_children)
            self._reimporting_block_map = blocks
        return blocks

    def _import_identity(self, source, local, original, namespace) -> str:
        """The item a `use` leaf names, through a module alias such as
        `use std::io as io; use io::Write;` -> std.io.Write."""
        for leaf_local, leaf_original, path in use_tree_leaves(source):
            if leaf_local != local or leaf_original != original:
                continue
            head = path[0] if path else ""
            aliases = self.import_aliases.get(head, ())
            if head not in {"crate", "self", "super"} and len(aliases) == 1:
                target = next(iter(aliases))
                if target != ".".join(path):
                    return ".".join([target, *path[1:]])
            break
        return (
            self._qualify_use_import(
                source, local_name=local, original_name=original, namespace=namespace
            )
            or f"{source}::{original}"
        )

    def _writer_macro_member(self, node) -> str | None:
        """`write!(buffer, ..)` calls `buffer.write_fmt(..)`: `write_fmt@io`
        for a byte buffer, `write_fmt@fmt` for a String, nothing for a local
        type's inherent `write_fmt`, else `write_fmt`."""
        if self._semantic_import_uses is None:
            from .import_uses import SemanticImportUses

            self._semantic_import_uses = SemanticImportUses(self)
        uses = self._semantic_import_uses
        tree = self._child_by_type(node, "token_tree")
        groups = uses._groups(tree) if tree is not None else []
        target = [
            token
            for token in (groups[0] if groups else ())
            if token.type not in {"&", "mutable_specifier"}
        ]
        if len(target) == 1 and target[0].type == "identifier":
            name = self._node_name_text(target[0])
            kind = uses._binding_kind(name, target[0])
            if kind in {"io", "fmt"}:
                return f"write_fmt@{kind}"
            owner = self._receiver_type(target[0], self._enclosing_callable(node))
            if self._is_inherent_target(self._member_target(owner, "write_fmt")):
                return None
        return "write_fmt"

    def _callable_imports(self, callable_name: str) -> frozenset[str]:
        cache = self.__dict__.setdefault("_callable_import_cache", {})
        names = cache.get(callable_name)
        if names is None:
            node = self._callable_nodes.get(callable_name)
            names = frozenset(
                local
                for child in (self._iter_nodes(node) if node is not None else ())
                if child.type == "use_declaration"
                for local, _ in self._extract_use_bindings(child)
            )
            cache[callable_name] = names
        return names

    def _record_ref(
        self,
        ref_name: str,
        start_byte: int,
        *,
        current_callable: str | None,
    ) -> None:
        key = (ref_name, start_byte)
        if key in self._seen_refs:
            return
        self._seen_refs.add(key)
        self._reference_events.append((ref_name, start_byte, current_callable))
        self.refs.append((ref_name, self.file_path))
        if current_callable:
            self.call_pairs.append((current_callable, ref_name))

    def _sibling_ref(
        self, ref_name: str, *, current_callable: str | None
    ) -> str | None:
        if not current_callable or "." in ref_name:
            return None
        if current_callable not in self._module_scoped_callables:
            return None
        namespace = self._callable_context[current_callable][0]
        return f"{namespace}.{ref_name}" if namespace else None

    def scan(self) -> None:
        if not self.root_node:
            return
        self._collect_identity_items(self.root_node, self.root_namespace)
        self._index_callable_context(self.root_node, self.root_namespace, None)
        self._scan_block(
            self.root_node,
            namespace=self.root_namespace,
            current_type=None,
            current_callable=None,
            pending_attrs=[],
        )
        self._build_call_graph()
        self._attach_reference_facts()

    def _attach_reference_facts(self) -> None:
        """Give the global pass exact local provenance, never a local dead verdict.

        Private parent-module functions can be called from another Rust file.
        The analyzer must see those incoming references before proving a cycle
        unreachable. Ambiguous/nested identities and unexpanded external macros
        deliberately supply no proof.
        """
        if (
            self.root_node.has_error
            or self.root_namespace
            or not self._closed_macro_scope()
        ):
            return
        by_name: dict[str, list[Definition]] = {}
        for definition in self.defs:
            by_name.setdefault(definition.name, []).append(definition)
        lines = self.source.decode("utf-8", "replace").splitlines()
        from hashlib import sha256

        digest = sha256(self.source).hexdigest()
        from bisect import bisect_right

        newline_offsets = [
            index for index, value in enumerate(self.source) if value == 10
        ]
        events: dict[str, list[tuple[int, str | None, bool]]] = {}
        for reference, offset, owner in self._reference_events:
            events.setdefault(reference, []).append((offset, owner, True))
        for reference, offset, owner in self._self_reference_events:
            events.setdefault(reference, []).append((offset, owner, False))
        for name, group in by_name.items():
            if len(group) != 1 or "." in name or not name.isidentifier():
                continue
            definition = group[0]
            node = self._callable_nodes.get(name)
            if (
                definition.type != "function"
                or node is None
                or node.parent != self.root_node
            ):
                continue
            name_node = node.child_by_field_name("name")
            owned: dict[str, int] = {}
            sites: list[dict] = []
            uncertain_macro_reference = False
            for offset, owner, counted in events.get(name, ()):
                if any(
                    start <= offset < end for start, end in self._uncertain_macro_spans
                ):
                    # A local macro can generate a separately exported function
                    # even when invoked inside a dead function. Its arguments
                    # cannot safely inherit the surrounding lexical owner.
                    owner = None
                    uncertain_macro_reference = True
                line = bisect_right(newline_offsets, offset) + 1
                sites.append({"line": line, "owner": owner})
                if owner is not None and counted:
                    owned[owner] = owned.get(owner, 0) + 1
            definition.rust_reference_facts = {
                "name": name,
                "file": self.file_path,
                "sha256": digest,
                "span": [node.start_point[0] + 1, node.end_point[0] + 1],
                "declaration_line": name_node.start_point[0] + 1,
                "owned_counts": owned,
                "sites": sites,
                "source_lines": {
                    str(line): lines[line - 1]
                    for line in {site["line"] for site in sites}
                    | {name_node.start_point[0] + 1}
                },
                "guarded": bool(
                    uncertain_macro_reference
                    or definition.decorators
                    or self.is_test_file
                    or any(
                        child.type == "function_modifiers"
                        and "extern" in self._get_text(child)
                        for child in node.children
                    )
                ),
            }

    def _closed_macro_scope(self) -> bool:
        standard_macros = {
            "assert",
            "assert_eq",
            "assert_ne",
            "debug_assert",
            "debug_assert_eq",
            "debug_assert_ne",
            "cfg",
            "matches",
            "vec",
            "format",
            "format_args",
            "write",
            "writeln",
            "print",
            "println",
            "eprint",
            "eprintln",
            "panic",
            "todo",
            "unimplemented",
            "unreachable",
            "dbg",
            "stringify",
            "concat",
            "env",
            "option_env",
            "line",
            "column",
            "file",
            "module_path",
            "include_str",
            "include_bytes",
        }
        passive_attributes = {
            "allow",
            "warn",
            "deny",
            "forbid",
            "expect",
            "cfg",
            "cfg_attr",
            "inline",
            "cold",
            "must_use",
            "deprecated",
            "doc",
            "test",
            "should_panic",
            "ignore",
            "repr",
            "derive",
            "non_exhaustive",
            "track_caller",
            "export_name",
            "no_mangle",
            "link",
            "link_name",
            "link_section",
            "used",
            "automatically_derived",
            "unsafe",
            "macro_export",
            "macro_use",
            "no_std",
            "no_main",
        }
        builtin_derives = {
            "Clone",
            "Copy",
            "Debug",
            "Default",
            "Eq",
            "PartialEq",
            "Ord",
            "PartialOrd",
            "Hash",
        }
        nodes = list(self._iter_nodes(self.root_node))
        local_macros = {
            self._node_name_text(node.child_by_field_name("name"))
            for node in nodes
            if node.type == "macro_definition"
        }
        self._uncertain_macro_spans = []
        for node in nodes:
            if node.type == "macro_invocation":
                path = self._node_name_text(node.named_children[0])
                macro = path.split("::")[-1]
                if "::" in path and path.split("::", 1)[0] not in {"std", "core"}:
                    return False
                if (
                    macro not in standard_macros
                    and macro not in local_macros
                    and macro not in _REGISTRATION_MACROS
                ):
                    return False
                aliases = self.import_aliases.get(macro, ())
                if (
                    macro in local_macros
                    or macro in _REGISTRATION_MACROS
                    or any(not alias.startswith(("std.", "core.")) for alias in aliases)
                ):
                    self._uncertain_macro_spans.append((node.start_byte, node.end_byte))
            elif node.type in {"attribute_item", "inner_attribute_item"}:
                attribute = self._child_by_type(node, "attribute")
                if attribute is None or not self._passive_attribute_tokens(
                    attribute.children, passive_attributes, builtin_derives
                ):
                    return False
        return not re.search(
            r"\b(?:include|concat_idents|paste)\s*!",
            self.source.decode("utf-8", "replace"),
        )

    def _passive_attribute_tokens(
        self, tokens, passive_attributes, builtin_derives
    ) -> bool:
        tokens = [
            node
            for node in tokens
            if node.type not in {"line_comment", "block_comment"}
        ]
        if not tokens or self._get_text(tokens[0]) not in passive_attributes:
            return False
        name = self._get_text(tokens[0])
        if len(tokens) > 1 and tokens[1].type == "::":
            return False
        if name not in {"cfg_attr", "derive", "unsafe"}:
            return True
        arguments = next(
            (node for node in tokens[1:] if node.type == "token_tree"), None
        )
        if arguments is None:
            return False
        groups = [[]]
        for child in arguments.children[1:-1]:
            if child.type == ",":
                groups.append([])
            else:
                groups[-1].append(child)
        groups = [group for group in groups if group]
        if name == "derive":
            return bool(groups) and all(
                len(group) == 1
                and self._get_text(group[0]) in builtin_derives
                and not any(
                    not alias.startswith(("std.", "core."))
                    for alias in self.import_aliases.get(self._get_text(group[0]), ())
                )
                for group in groups
            )
        if name == "cfg_attr":
            # The first item is a cfg condition. Every following item can
            # become an active attribute, including another cfg_attr.
            groups = groups[1:]
        return bool(groups) and all(
            self._passive_attribute_tokens(group, passive_attributes, builtin_derives)
            for group in groups
        )

    def _collect_identity_items(self, node, namespace: str) -> None:
        if node.type == "mod_item":
            namespace = self._qualified_symbol(
                self._node_name_text(node.child_by_field_name("name")), namespace
            )
        if node.type in _TYPE_ITEM_TYPES:
            name = self._node_name_text(node.child_by_field_name("name"))
            if name:
                qualified = self._qualified_symbol(name, namespace)
                self._local_types.add(qualified)
                if node.child_by_field_name("type_parameters") is not None:
                    self._generic_types.add(qualified)
                if node.type == "type_item":
                    self._type_aliases[qualified] = (
                        namespace,
                        node.child_by_field_name("type"),
                    )
        if node.type == "use_declaration":
            source = self._node_name_text(node.child_by_field_name("argument"))
            if "*" in source:
                return
            for local, original in self._extract_use_bindings(node):
                target = self._qualify_use_import(
                    source,
                    local_name=local,
                    original_name=original,
                    namespace=namespace,
                )
                if target:
                    self.import_aliases.setdefault(local, set()).add(target)
            return
        for child in node.named_children:
            self._collect_identity_items(child, namespace)

    def _impl_owner(self, node, namespace: str) -> str | None:
        owner = node.child_by_field_name("type")
        if owner is not None and owner.type == "generic_type":
            owner = owner.child_by_field_name("type")
        if owner is None:
            return None
        return self._resolve_type_name(
            self._node_name_text(owner), None, namespace_override=namespace
        )

    def _index_callable_context(self, node, namespace: str, owner: str | None) -> None:
        """Collect identities before references, independent of declaration order."""
        if node.type == "mod_item":
            namespace = self._qualified_symbol(
                self._node_name_text(node.child_by_field_name("name")), namespace
            )
            owner = None
        elif node.type in _TYPE_ITEM_TYPES:
            name = self._node_name_text(node.child_by_field_name("name"))
            if name and node.type == "trait_item":
                owner = self._qualified_symbol(name, namespace)
        elif node.type == "impl_item":
            type_names = self._impl_header_type_names(node)
            if type_names:
                owner = self._impl_owner(node, namespace)
                if any(child.type == "for" for child in node.children) and any(
                    name in {"Deref", "DerefMut"} for name, _ in type_names[:-1]
                ):
                    self._deref_types.add(owner)
        elif node.type in {"function_item", "function_signature_item"}:
            name = self._node_name_text(node.child_by_field_name("name"))
            qualified = self._qualified_symbol(name, owner or namespace)
            self._callable_context[qualified] = (namespace, owner)
            self._callable_nodes[qualified] = node
            return_type = node.child_by_field_name("return_type")
            if return_type is not None:
                self._return_types[qualified] = return_type
        elif node.type == "const_item" and owner:
            implementation = node.parent
            if implementation is not None and implementation.type == "declaration_list":
                implementation = implementation.parent
            if (
                implementation is not None
                and implementation.type == "impl_item"
                and not any(child.type == "for" for child in implementation.children)
            ):
                name = self._node_name_text(node.child_by_field_name("name"))
                self._inherent_associated_items.add(f"{owner}.{name}")
        for child in node.named_children:
            self._index_callable_context(child, namespace, owner)

    def _type_name(
        self,
        node,
        current_callable: str | None,
        *,
        namespace: str | None = None,
        seen_aliases: frozenset[str] = frozenset(),
    ) -> str | None:
        if node is None:
            return None
        if node.type == "generic_type":
            owner = self._type_name(
                node.child_by_field_name("type"),
                current_callable,
                namespace=namespace,
                seen_aliases=seen_aliases,
            )
            # Local generic types only supply exact, declared member targets.
            # External wrappers have no such local declaration evidence.
            return owner if owner in self._generic_types else None
        if node.type in {"reference_type", "bounded_type"}:
            return self._type_name(
                node.child_by_field_name("type"),
                current_callable,
                namespace=namespace,
                seen_aliases=seen_aliases,
            )
        if node.type not in {"identifier", "type_identifier", "scoped_type_identifier"}:
            return None
        return self._resolve_type_name(
            self._node_name_text(node),
            current_callable,
            namespace_override=namespace,
            seen_aliases=seen_aliases,
        )

    def _resolve_type_alias(
        self, name: str, seen_aliases: frozenset[str]
    ) -> str | None:
        alias = self._type_aliases.get(name)
        if alias is None:
            return name
        if name in seen_aliases or len(seen_aliases) >= 12:
            return None
        namespace, rhs = alias
        return self._type_name(
            rhs,
            None,
            namespace=namespace,
            seen_aliases=seen_aliases | {name},
        )

    def _resolve_type_name(
        self,
        name: str,
        current_callable: str | None,
        *,
        namespace_override: str | None = None,
        seen_aliases: frozenset[str] = frozenset(),
    ) -> str | None:
        namespace, owner = self._callable_context.get(
            current_callable, (self.root_namespace, None)
        )
        if namespace_override is not None:
            namespace = namespace_override
        if name in {"Self", "self"}:
            return owner
        parts = name.split("::")
        context_node = self._callable_nodes.get(current_callable)
        while context_node is not None:
            parameters = context_node.child_by_field_name("type_parameters")
            if parameters is not None:
                for parameter in parameters.named_children:
                    if (
                        self._node_name_text(parameter.child_by_field_name("name"))
                        == parts[0]
                    ):
                        return None
            if context_node.type == "impl_item":
                break
            context_node = context_node.parent
        if parts[0] in {"crate", "self", "super"}:
            resolved = [] if parts[0] == "crate" else namespace.split(".")
            while parts and parts[0] in {"crate", "self", "super"}:
                prefix = parts.pop(0)
                if prefix == "super" and resolved:
                    resolved.pop()
            return self._resolve_type_alias(
                ".".join(part for part in [*resolved, *parts] if part), seen_aliases
            )
        aliases = self.import_aliases.get(parts[0], set())
        if len(aliases) > 1:
            return None
        if len(aliases) == 1:
            return self._resolve_type_alias(
                ".".join([next(iter(aliases)), *parts[1:]]), seen_aliases
            )
        relative = self._qualified_symbol(".".join(parts), namespace)
        if relative in self._local_types:
            return self._resolve_type_alias(relative, seen_aliases)
        absolute = ".".join(parts)
        if absolute in self._local_types or len(parts) > 1:
            return self._resolve_type_alias(absolute, seen_aliases)
        # A signature's explicit type remains useful even if its declaration is
        # in another file. Do not substitute an unrelated local owner by name.
        return relative

    def _binding_type(self, name: str, node, current_callable, depth: int):
        scope = node.parent
        while scope is not None:
            if scope.type == "block":
                for child in reversed(scope.named_children):
                    if (
                        child.end_byte > node.start_byte
                        or child.type != "let_declaration"
                    ):
                        continue
                    pattern = child.child_by_field_name("pattern")
                    if pattern is None or not any(
                        item.type == "identifier" and self._node_name_text(item) == name
                        for item in self._iter_nodes(pattern)
                    ):
                        continue
                    if pattern.type != "identifier":
                        return True, None
                    annotation = child.child_by_field_name("type")
                    if annotation is not None:
                        return True, self._type_name(annotation, current_callable)
                    return True, self._receiver_type(
                        child.child_by_field_name("value"), current_callable, depth + 1
                    )
            if scope.type in {"function_item", "closure_expression"}:
                parameters = scope.child_by_field_name("parameters")
                if parameters is not None:
                    for parameter in parameters.named_children:
                        pattern = parameter.child_by_field_name("pattern")
                        if pattern is not None and any(
                            item.type == "identifier"
                            and self._node_name_text(item) == name
                            for item in self._iter_nodes(pattern)
                        ):
                            if pattern.type != "identifier":
                                return True, None
                            return True, self._type_name(
                                parameter.child_by_field_name("type"), current_callable
                            )
                        if (
                            parameter.type == "identifier"
                            and self._node_name_text(parameter) == name
                        ):
                            return True, None
                if scope.type == "function_item":
                    break
            scope = scope.parent
        return False, None

    def _receiver_type(self, node, current_callable: str | None, depth: int = 0):
        if node is None or depth > 12:
            return None
        if node.type in {"identifier", "self"}:
            name = self._node_name_text(node)
            if name in {"self", "Self"}:
                return self._resolve_type_name(name, current_callable)
            found, owner = self._binding_type(name, node, current_callable, depth)
            if found:
                return owner
            owner = self._resolve_type_name(name, current_callable)
            return owner if owner in self._local_types else None
        if node.type == "struct_expression":
            return self._type_name(node.child_by_field_name("name"), current_callable)
        if node.type in {"reference_expression", "parenthesized_expression"}:
            return self._receiver_type(
                node.named_children[-1], current_callable, depth + 1
            )
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            target = self._qualified_callee(callee, current_callable, depth + 1)
            return_type = self._return_types.get(target)
            if return_type is not None:
                return self._type_name(return_type, target)
        return None

    def _qualified_callee(self, node, current_callable: str | None, depth: int = 0):
        if node is None or depth > 12:
            return None
        if node.type == "generic_function":
            return self._qualified_callee(
                node.child_by_field_name("function"), current_callable, depth + 1
            )
        if node.type == "field_expression":
            owner = self._receiver_type(
                node.child_by_field_name("value"), current_callable, depth + 1
            )
            member = self._node_name_text(node.child_by_field_name("field"))
            return self._member_target(owner, member)
        if node.type == "scoped_identifier":
            text = self._node_name_text(node)
            owner_text, separator, member = text.rpartition("::")
            owner = (
                self._resolve_type_name(owner_text, current_callable)
                if separator
                else None
            )
            target = f"{owner}.{member}" if owner else None
            return (
                target
                if owner in self._local_types or target in self._callable_context
                else None
            )
        return None

    def _member_target(self, owner: str | None, member: str) -> str | None:
        if not owner or not member:
            return None
        target = f"{owner}.{member}"
        if (
            owner in self._generic_types or owner in self._deref_types
        ) and target not in self._callable_context:
            return None
        return target

    def _scan_block(
        self,
        node,
        *,
        namespace: str,
        current_type: str | None,
        current_callable: str | None,
        pending_attrs: list,
    ) -> None:
        attrs: list = list(pending_attrs)
        for child in node.children:
            if child.type == "attribute_item":
                attrs.append(child)
                continue
            if attrs and child.type in {"line_comment", "block_comment"}:
                # A doc comment between `#[tokio::test]` and `fn` keeps the
                # attributes on the item.
                continue

            if child.type == "use_declaration":
                self._scan_use_imports(child, namespace=namespace, attrs=attrs)
                attrs = []
                continue

            if child.type == "mod_item":
                self._scan_mod(child, namespace=namespace, attrs=attrs)
                attrs = []
                continue

            if child.type in _TYPE_ITEM_TYPES:
                self._scan_type_item(child, namespace=namespace, attrs=attrs)
                attrs = []
                continue

            if child.type == "impl_item":
                self._scan_impl(child, namespace=namespace, attrs=attrs)
                attrs = []
                continue

            if child.type == "function_item":
                self._scan_function(
                    child,
                    namespace=namespace,
                    current_type=current_type,
                    attrs=attrs,
                    trait_impl=False,
                )
                attrs = []
                continue

            if (
                child.type in {"const_item", "static_item"}
                and current_type is None
                and current_callable is None
            ):
                self._scan_const_or_static(child, namespace=namespace, attrs=attrs)
                attrs = []
                continue

            if attrs:
                self._add_attr_refs(attrs, current_callable=current_callable)
                attrs = []

            self._scan_refs_in_node(child, current_callable=current_callable)
            self._scan_block(
                child,
                namespace=namespace,
                current_type=current_type,
                current_callable=current_callable,
                pending_attrs=[],
            )
            attrs = []

    def _has_ffi_link_attr(self, attrs: list) -> bool:
        for attr in attrs:
            text = self._get_text(attr)
            for name in _FFI_LINK_ATTRS:
                if name in text:
                    return True
        return False

    def _scan_const_or_static(self, node, *, namespace: str, attrs: list) -> None:
        self._add_attr_refs(attrs, current_callable=None)
        parent = node.parent
        in_foreign = (
            parent is not None
            and parent.parent is not None
            and parent.parent.type == "foreign_mod_item"
        )
        name_node = node.child_by_field_name("name")
        name = self._node_name_text(name_node)
        if not in_foreign and name and name != "_" and not name.startswith("_"):
            qualified = self._qualified_symbol(name, namespace)
            line = name_node.start_point[0] + 1
            d = Definition(qualified, "variable", self.file_path, line)
            d.is_exported = (
                self._is_public(node)
                or self.is_test_file
                or self._has_ffi_link_attr(attrs)
                or self._has_attr_prefix(attrs, ("#[cfg(test)", "#[test"))
            )
            d.decorators = self._attrs_text(attrs)
            self.defs.append(d)
        for child in node.named_children:
            if child is name_node or child.type == "visibility_modifier":
                continue
            self._scan_refs_in_node(child, current_callable=None)
            self._scan_block(
                child,
                namespace=namespace,
                current_type=None,
                current_callable=None,
                pending_attrs=[],
            )

    def _scan_mod(self, node, *, namespace: str, attrs: list) -> None:
        name_node = self._child_by_type(node, "identifier")
        mod_name = self._node_name_text(name_node)
        if not mod_name:
            return
        qualified = self._qualified_symbol(mod_name, namespace)
        line = name_node.start_point[0] + 1
        d = Definition(qualified, "module", self.file_path, line)
        d.is_exported = self._is_public(node)
        self.defs.append(d)

        decl_list = self._child_by_type(node, "declaration_list")
        if decl_list is not None:
            self._scan_block(
                decl_list,
                namespace=qualified,
                current_type=None,
                current_callable=None,
                pending_attrs=[],
            )
        else:
            candidates = self._external_mod_sources(mod_name)
            self.raw_imports.append(
                {
                    "source": candidates[0],
                    "names": [mod_name],
                    "line": line,
                    "candidates": candidates,
                }
            )

    def _external_mod_sources(self, mod_name: str) -> list[str]:
        current = Path(self.file_path)
        stem = current.stem
        base_dir = (
            current.parent if stem in {"lib", "main", "mod"} else current.parent / stem
        )
        candidate_paths = [
            base_dir / f"{mod_name}.rs",
            base_dir / mod_name / "mod.rs",
        ]

        existing = [path for path in candidate_paths if path.is_file()]
        ordered = existing or candidate_paths

        sources: list[str] = []
        seen: set[str] = set()
        for candidate in ordered:
            try:
                rel = candidate.relative_to(current.parent)
                source = rel.as_posix()
            except ValueError:
                source = candidate.as_posix()
            if source in seen:
                continue
            seen.add(source)
            sources.append(source)
        return sources

    def _scan_type_item(self, node, *, namespace: str, attrs: list) -> None:
        self._add_attr_refs(attrs, current_callable=None)
        name_node = self._child_by_type(node, "type_identifier")
        name = self._node_name_text(name_node)
        if not name:
            return
        qualified = self._qualified_symbol(name, namespace)
        line = name_node.start_point[0] + 1
        d = Definition(qualified, "class", self.file_path, line)
        d.is_exported = self._is_public(node)
        d.decorators = self._attrs_text(attrs)
        self.defs.append(d)

        if node.type == "type_item":
            self._scan_type_alias_rhs(node, namespace=namespace)
        self._scan_header_bound_refs(node, namespace=namespace)

        decl_list = self._child_by_type(node, "declaration_list")
        if decl_list is None:
            decl_list = self._child_by_type(node, "field_declaration_list")
        if decl_list is None:
            decl_list = self._child_by_type(node, "enum_variant_list")
        if decl_list is None:
            # Tuple struct: `struct TempDir(PathBuf);` reads `PathBuf`.
            decl_list = self._child_by_type(node, "ordered_field_declaration_list")
        if decl_list is not None and node.type == "trait_item":
            self._scan_trait_members(decl_list, current_type=qualified)
        elif decl_list is not None:
            self._scan_block(
                decl_list,
                namespace=namespace,
                current_type=qualified,
                current_callable=None,
                pending_attrs=[],
            )

    def _scan_type_alias_rhs(self, node, *, namespace: str) -> None:
        seen_equals = False
        for child in node.children:
            if child.type == "=":
                seen_equals = True
                continue
            if not seen_equals:
                continue
            if child.type == ";":
                break
            # A bare `type Range = Match;` has no children to recurse into.
            self._scan_refs_in_node(child, current_callable=None)
            self._scan_block(
                child,
                namespace=namespace,
                current_type=None,
                current_callable=None,
                pending_attrs=[],
            )

    def _scan_trait_members(self, node, *, current_type: str) -> None:
        attrs: list = []
        for child in node.children:
            if child.type == "attribute_item":
                attrs.append(child)
                continue
            if attrs and child.type in {"line_comment", "block_comment"}:
                continue
            if child.type not in {"function_signature_item", "function_item"}:
                attrs = []
                continue
            name_node = self._child_by_type(child, "identifier")
            name = self._node_name_text(name_node)
            if not name:
                attrs = []
                continue
            qualified = f"{current_type}.{name}"
            d = Definition(
                qualified, "method", self.file_path, name_node.start_point[0] + 1
            )
            d.is_exported = True
            d.decorators = self._attrs_text(attrs)
            self.defs.append(d)
            self._scan_signature_refs(
                child,
                namespace="",
                current_type=current_type,
                current_callable=qualified,
            )
            body = self._child_by_type(child, "block")
            if body is not None:
                self._scan_block(
                    body,
                    namespace="",
                    current_type=current_type,
                    current_callable=qualified,
                    pending_attrs=[],
                )
            attrs = []

    def _scan_impl(self, node, *, namespace: str, attrs: list) -> None:
        self._add_attr_refs(attrs, current_callable=None)
        type_names = self._impl_header_type_names(node)
        if not type_names:
            return

        trait_impl = any(child.type == "for" for child in node.children)
        owner, _owner_start_byte = type_names[-1]
        if not owner:
            return

        for type_name, start_byte in type_names:
            self._add_ref(
                type_name,
                start_byte,
                current_callable=None,
            )

        self._scan_header_bound_refs(node, namespace=namespace)
        qualified_owner = self._impl_owner(node, namespace)
        if qualified_owner is None:
            qualified_owner = self._qualified_symbol(owner, namespace)
        decl_list = self._child_by_type(node, "declaration_list")
        if decl_list is None:
            return

        inner_attrs: list = []
        for child in decl_list.children:
            if child.type == "attribute_item":
                inner_attrs.append(child)
                continue
            if inner_attrs and child.type in {"line_comment", "block_comment"}:
                continue
            if child.type == "function_item":
                self._scan_function(
                    child,
                    namespace=namespace,
                    current_type=qualified_owner,
                    attrs=inner_attrs,
                    trait_impl=trait_impl,
                )
                inner_attrs = []
                continue
            self._scan_refs_in_node(child, current_callable=None)
            # Associated types and constants read their right-hand side:
            # `type InsertForm = CustomEmojiInsertForm;`, `const X: T = f();`.
            if child.type in {"type_item", "const_item"}:
                if inner_attrs:
                    self._add_attr_refs(inner_attrs, current_callable=None)
                for field in ("type", "value"):
                    part = child.child_by_field_name(field)
                    if part is None:
                        continue
                    self._scan_refs_in_node(part, current_callable=None)
                    self._scan_block(
                        part,
                        namespace=namespace,
                        current_type=None,
                        current_callable=None,
                        pending_attrs=[],
                    )
            elif child.type == "macro_invocation":
                self._scan_block(
                    child,
                    namespace=namespace,
                    current_type=None,
                    current_callable=None,
                    pending_attrs=[],
                )
            inner_attrs = []

    def _impl_header_type_names(self, node) -> list[tuple[str, int]]:
        names: list[tuple[str, int]] = []

        def collect(child) -> None:
            if child.type in {"type_parameters", "type_arguments", "where_clause"}:
                return
            if child.type in {"type_identifier", "identifier"}:
                name = self._node_name_text(child)
                if name and name not in {"Self"}:
                    names.append((name, child.start_byte))
                return
            for grandchild in child.children:
                collect(grandchild)

        for child in node.children:
            if child.type == "declaration_list":
                break
            collect(child)
        return names

    def _scan_function(
        self,
        node,
        *,
        namespace: str,
        current_type: str | None,
        attrs: list,
        trait_impl: bool,
    ) -> None:
        self._add_attr_refs(attrs, current_callable=None)
        name_node = self._child_by_type(node, "identifier")
        name = self._node_name_text(name_node)
        if not name:
            return
        line = name_node.start_point[0] + 1
        qualified = (
            f"{current_type}.{name}"
            if current_type
            else self._qualified_symbol(name, namespace)
        )

        d = Definition(
            qualified, "method" if current_type else "function", self.file_path, line
        )
        applied_test, fixtures = False, ()
        if current_type is None:
            self._module_scoped_callables.add(qualified)
            if attrs:
                from .rstest_bindings import local_fixture_effects

                applied_test, fixtures = local_fixture_effects(node, self._rstest_bindings)
        if applied_test:
            self.test_decorated_lines.add(line)
        d.is_exported = (
            self._is_public(node)
            or trait_impl
            or name in _IMPLICIT_ENTRYPOINTS
            or applied_test
            or self._is_test_function(name, attrs, line)
            or self._has_attr_prefix(attrs, ("#[tokio::main", "#[actix_web::main"))
        )
        d.decorators = self._attrs_text(attrs)
        self.defs.append(d)
        for fixture in fixtures:
            self._record_ref(
                self._qualified_symbol(fixture, namespace),
                node.start_byte,
                current_callable=qualified,
            )

        self._scan_signature_refs(
            node,
            namespace=namespace,
            current_type=current_type,
            current_callable=qualified,
        )

        body = self._child_by_type(node, "block")
        if body is not None:
            self._scan_block(
                body,
                namespace=namespace,
                current_type=current_type,
                current_callable=qualified,
                pending_attrs=[],
            )

    def _scan_signature_refs(
        self,
        node,
        *,
        namespace: str,
        current_type: str | None,
        current_callable: str,
    ) -> None:
        type_parameters = self._child_by_type(node, "type_parameters")
        if type_parameters is not None:
            self._scan_block(
                type_parameters,
                namespace=namespace,
                current_type=current_type,
                current_callable=current_callable,
                pending_attrs=[],
            )

        parameters = self._child_by_type(node, "parameters")
        if parameters is not None:
            self._scan_block(
                parameters,
                namespace=namespace,
                current_type=current_type,
                current_callable=current_callable,
                pending_attrs=[],
            )

        where_clause = self._child_by_type(node, "where_clause")
        if where_clause is not None:
            self._scan_block(
                where_clause,
                namespace=namespace,
                current_type=current_type,
                current_callable=current_callable,
                pending_attrs=[],
            )

        in_return_type = False
        for child in node.children:
            if child.type == "->":
                in_return_type = True
                continue
            if not in_return_type:
                continue
            if child.type == "block":
                break
            self._scan_refs_in_node(child, current_callable=current_callable)
            self._scan_block(
                child,
                namespace=namespace,
                current_type=current_type,
                current_callable=current_callable,
                pending_attrs=[],
            )

    def _scan_header_bound_refs(self, node, *, namespace: str) -> None:
        for child in node.children:
            if child.type not in {"type_parameters", "trait_bounds", "where_clause"}:
                continue
            self._scan_block(
                child,
                namespace=namespace,
                current_type=None,
                current_callable=None,
                pending_attrs=[],
            )

    def _scan_use_imports(self, node, *, namespace: str, attrs=()) -> None:
        line = node.start_point[0] + 1
        source = self._node_name_text(node.child_by_field_name("argument"))
        is_public_reexport = self._is_public(node)
        from .import_bindings import ImportBindings

        if not hasattr(self, "_import_bindings"):
            self._import_bindings = ImportBindings(self)
        for reference in self._import_bindings.source_references(node):
            self._record_ref(reference, node.start_byte, current_callable=None)
        if "*" in source:
            self.raw_imports.append({"source": source, "names": ["*"], "line": line})
            return

        names: list[str] = []
        for local_name, original_name in self._extract_use_bindings(node):
            if not local_name:
                continue
            d = Definition(local_name, "import", self.file_path, line)
            from .import_bindings import ImportBindings

            if not hasattr(self, "_import_bindings"):
                self._import_bindings = ImportBindings(self)
            d.rust_reference_facts = self._import_bindings.facts(node, local_name)
            # Member names the import's scope calls or names (`x.m()`,
            # `T::m`, `write!` -> write_fmt) and the macros it invokes
            # (`name!`): the project pass reports a trait import only when
            # none of the trait's members can be reached through it.
            if self.collect_scope_members:
                d.rust_reference_facts["scope_members"] = self._scope_member_names(
                    node.parent,
                    self._import_identity(source, local_name, original_name, namespace),
                )
            d.is_exported = is_public_reexport
            if local_name != "_":
                # `use Trait as _;` binds no name: it only brings the trait's
                # methods into scope, so there is nothing to report.
                self.defs.append(d)
                self.imports.append(
                    {"name": local_name, "file": str(self.file_path), "line": line}
                )
            names.append(local_name)
            qualified_import = self._qualify_use_import(
                source,
                local_name=local_name,
                original_name=original_name,
                namespace=namespace,
            )
            if qualified_import:
                self.import_aliases.setdefault(local_name, set()).add(qualified_import)
            if self._semantic_import_uses is None:
                from .import_uses import SemanticImportUses

                self._semantic_import_uses = SemanticImportUses(self)
            if self._semantic_import_uses.conditional_attribute_used(
                node, local_name, attrs
            ) or self._semantic_import_uses.writer_macro_used(
                node, source, original_name
            ):
                d.references = max(d.references, 1)
            if self._external_trait_import_is_used(
                source,
                local_name=local_name,
                original_name=original_name,
                scope_node=node.parent,
            ):
                facts = d.rust_reference_facts
                self._record_ref(
                    facts["key"] if facts["distinct_binding"] else local_name,
                    node.start_byte,
                    current_callable=None,
                )
            elif qualified_import:
                if self._local_trait_imports is None:
                    from .local_traits import LocalTraitImports

                    self._local_trait_imports = LocalTraitImports(self)
                if self._local_trait_imports.is_used(qualified_import, node.parent):
                    d.references = max(d.references, 1)
        self.raw_imports.append({"source": source, "names": names, "line": line})

    def _extract_use_bindings(self, node) -> list[tuple[str, str]]:
        if node.type == "use_as_clause":
            return self._extract_use_as_binding(node)
        if node.type == "scoped_use_list":
            use_list = self._child_by_type(node, "use_list")
            if use_list is not None:
                return self._extract_use_bindings(use_list)
        if node.type in {"identifier", "type_identifier"}:
            name = self._get_text(node).strip()
            return [(name, name)]
        if node.type == "scoped_identifier":
            return self._extract_scoped_leaf_binding(node)

        bindings: list[tuple[str, str]] = []
        for child in node.children:
            bindings.extend(self._extract_use_bindings(child))
        return self._dedupe_use_bindings(bindings)

    def _extract_use_as_binding(self, node) -> list[tuple[str, str]]:
        path = node.child_by_field_name("path")
        alias = node.child_by_field_name("alias")
        if path is not None and alias is not None:
            return [
                (
                    self._node_name_text(alias),
                    self._node_name_text(path).split("::")[-1],
                )
            ]
        identifiers = [child for child in node.children if child.type == "identifier"]
        if len(identifiers) >= 2:
            original = self._get_text(identifiers[0]).strip()
            alias = self._get_text(identifiers[-1]).strip()
            return [(alias, original)]
        if identifiers:
            name = self._get_text(identifiers[-1]).strip()
            return [(name, name)]
        return []

    def _extract_scoped_leaf_binding(self, node) -> list[tuple[str, str]]:
        identifiers = [
            child
            for child in node.children
            if child.type in {"identifier", "type_identifier"}
        ]
        if not identifiers:
            return []
        name = self._get_text(identifiers[-1]).strip()
        return [(name, name)]

    def _dedupe_use_bindings(
        self, bindings: list[tuple[str, str]]
    ) -> list[tuple[str, str]]:
        seen: set[str] = set()
        unique: list[tuple[str, str]] = []
        for local_name, original_name in bindings:
            if local_name in {"crate", "self", "super"} or local_name in seen:
                continue
            seen.add(local_name)
            unique.append((local_name, original_name))
        return unique

    def _qualify_use_import(
        self,
        source: str,
        *,
        local_name: str,
        original_name: str,
        namespace: str | None = None,
    ) -> str | None:
        # Each leaf keeps every segment above it, also inside nested groups:
        # `crate::{pathutil::{is_hidden_entry}}` -> crate::pathutil::is_hidden_entry.
        for local, original, path in use_tree_leaves(source):
            if local != local_name or original != original_name:
                continue
            if len(path) < 2:
                return None
            return self._resolve_rust_path(list(path), namespace=namespace)
        target = source.strip()
        if "{" in target:
            base = target.split("{", 1)[0].rstrip(":").strip()
            if not base:
                return None
            target = f"{base}::{original_name}"
        else:
            target = target.split(" as ", 1)[0].strip()
        if not target or "::" not in target:
            return None
        parts = [part for part in target.split("::") if part and part != local_name]
        if not parts:
            return None
        if parts[-1] != original_name:
            parts.append(original_name)
        return self._resolve_rust_path(parts, namespace=namespace)

    def _resolve_rust_path(
        self, parts: list[str], *, namespace: str | None = None
    ) -> str | None:
        if not parts:
            return None

        namespace_parts = [
            part
            for part in (self.root_namespace if namespace is None else namespace).split(
                "."
            )
            if part
        ]
        resolved: list[str]
        index = 0

        first = parts[0]
        if first == "crate":
            resolved = []
            index = 1
        elif first == "self":
            resolved = list(namespace_parts)
            index = 1
        elif first == "super":
            resolved = list(namespace_parts)
            while index < len(parts) and parts[index] == "super":
                if resolved:
                    resolved.pop()
                index += 1
        else:
            resolved = list(namespace_parts)

        resolved.extend(parts[index:])
        return ".".join(part for part in resolved if part)

    def _external_trait_import_is_used(
        self,
        source: str,
        *,
        local_name: str,
        original_name: str,
        scope_node=None,
    ) -> bool:
        trait_name = original_name if original_name != "_" else local_name
        spec = _RUST_EXTERNAL_TRAIT_IMPORTS.get(trait_name)
        if not spec:
            return False

        base = self._use_import_base(source)
        if not base:
            return False
        if base.split("::", 1)[0] in {"crate", "self", "super"}:
            return False
        if trait_name == "Error" and base not in spec["sources"]:
            return False
        if not self._source_matches_trait_spec(base, spec["sources"]):
            return False
        if spec.get("exact_source") and base not in spec["sources"]:
            return False
        if spec.get("exact_source") and self._provider_is_shadowed(
            base.split("::", 1)[0], scope_node
        ):
            return False

        method_names, associated_calls = self._collect_trait_call_usage(
            scope_node,
            trait_identity=(base, trait_name) if spec.get("exact_source") else None,
        )
        if set(spec["methods"]) & method_names:
            return True

        associated_names = set(spec["associated"])
        if associated_names:
            for owner, method in associated_calls:
                if method in associated_names and owner[:1].isupper():
                    return True

        return False

    def _provider_is_shadowed(self, provider: str, scope) -> bool:
        # An absolute-looking external path can also resolve to a visible local
        # module or imported alias. Those names do not establish an SDK API.
        while scope is not None:
            for child in scope.named_children:
                if (
                    child.type == "mod_item"
                    and self._node_name_text(child.child_by_field_name("name"))
                    == provider
                ):
                    return True
                if child.type == "use_declaration":
                    source = self._node_name_text(child.child_by_field_name("argument"))
                    base = self._use_import_base(source)
                    if any(
                        local == provider
                        and not (base == provider and original == provider)
                        for local, original in self._extract_use_bindings(child)
                    ):
                        return True
            scope = scope.parent
        return False

    def _use_import_base(self, source: str) -> str:
        target = source.strip()
        if "{" in target:
            return target.split("{", 1)[0].rstrip(":").strip()
        target = target.split(" as ", 1)[0].strip()
        parts = [part for part in target.split("::") if part]
        if len(parts) <= 1:
            return ""
        return "::".join(parts[:-1])

    def _source_matches_trait_spec(self, base: str, sources: tuple[str, ...]) -> bool:
        return any(
            base == source or base.startswith(f"{source}::") for source in sources
        )

    def _collect_trait_call_usage(
        self, scope_node=None, *, trait_identity=None
    ) -> tuple[set[str], set[tuple[str, str]]]:
        scope = scope_node or self.root_node
        cache_key = (scope.id, trait_identity) if scope is not None else None
        if cache_key in self._trait_call_usage:
            return self._trait_call_usage[cache_key]

        method_names: set[str] = set()
        associated_calls: set[tuple[str, str]] = set()

        if self.root_node is None:
            return method_names, associated_calls

        nodes = (
            self._trait_scope_nodes(scope, trait_identity)
            if trait_identity
            else self._iter_nodes(scope)
        )
        for node in nodes:
            if node.type == "token_tree":
                current = self._enclosing_callable(node)
                for receiver, member in self._token_tree_method_calls(node):
                    name = self._node_name_text(member)
                    owner = self._receiver_type(receiver, current)
                    if not self._is_inherent_target(self._member_target(owner, name)):
                        method_names.add(name)
            method_name = self._trait_method_name_from_node(node)
            if method_name:
                if self._known_inherent_method(node):
                    continue
                method_names.add(method_name)
                continue

            associated_call = self._trait_associated_call_from_node(node)
            if associated_call is not None and not self._known_inherent_method(node):
                associated_calls.add(associated_call)

        result = (method_names, associated_calls)
        self._trait_call_usage[cache_key] = result
        return result

    def _trait_scope_nodes(self, scope, trait_identity):
        """An inner reimport owns the uses in its lexical scope.

        Alias spelling does not change a trait's identity. Child modules have
        separate import scopes, so their calls cannot prove a parent import used.
        """
        provider, trait = trait_identity
        pending = [scope]
        while pending:
            node = pending.pop()
            if node != scope:
                if node.type == "mod_item":
                    continue
                if node.type in {"block", "declaration_list"} and any(
                    child.type == "use_declaration"
                    and self._use_import_base(
                        self._node_name_text(child.child_by_field_name("argument"))
                    )
                    == provider
                    and any(
                        original == trait
                        for _, original in self._extract_use_bindings(child)
                    )
                    for child in node.named_children
                ):
                    continue
            yield node
            pending.extend(reversed(node.children))

    def _known_inherent_method(self, node) -> bool:
        return self._is_inherent_target(
            self._qualified_callee(node, self._enclosing_callable(node))
        )

    def _enclosing_callable(self, node) -> str | None:
        enclosing = [
            (name, declaration)
            for name, declaration in self._callable_nodes.items()
            if declaration.start_byte <= node.start_byte < declaration.end_byte
        ]
        return min(
            enclosing,
            key=lambda pair: pair[1].end_byte - pair[1].start_byte,
            default=(None, None),
        )[0]

    def _is_inherent_target(self, target) -> bool:
        if target in self._inherent_associated_items:
            return True
        declaration = self._callable_nodes.get(target)
        if declaration is None:
            return False
        implementation = declaration.parent
        if implementation is not None and implementation.type == "declaration_list":
            implementation = implementation.parent
        return bool(
            implementation is not None
            and implementation.type == "impl_item"
            and not any(child.type == "for" for child in implementation.children)
        )

    def _token_tree_method_calls(self, node):
        """Read a method expression's tokens without matching string contents.

        Rust leaves macro arguments unparsed. The receiver remains its original
        AST node so local type bindings can still disprove a trait method use.
        """
        children = node.children
        for index in range(2, len(children) - 1):
            member = children[index]
            if (
                children[index - 1].type != "."
                or re.fullmatch(
                    r"(?:r#)?[A-Za-z_][A-Za-z_0-9]*", self._get_text(member)
                )
                is None
            ):
                continue
            after = index + 1
            if (
                children[after].type == "::"
                and after + 1 < len(children)
                and children[after + 1].type == "<"
            ):
                after += 2
                depth = 1
                while after < len(children) and depth:
                    depth += int(children[after].type == "<") - int(
                        children[after].type == ">"
                    )
                    after += 1
            if (
                after < len(children)
                and children[after].type == "token_tree"
                and children[after].children
                and children[after].children[0].type == "("
            ):
                yield children[index - 2], member

    def _call_parent(self, node):
        parent = node.parent
        if parent is not None and parent.type == "generic_function":
            parent = parent.parent
        return (
            parent if parent is not None and parent.type == "call_expression" else None
        )

    def _trait_method_name_from_node(self, node) -> str | None:
        if node.type != "field_expression" or self._call_parent(node) is None:
            return None
        name_node = self._child_by_type(node, "field_identifier")
        name = self._node_name_text(name_node)
        return name or None

    def _trait_associated_call_from_node(self, node) -> tuple[str, str] | None:
        if node.type != "scoped_identifier":
            return None
        path = node.child_by_field_name("path")
        member = node.child_by_field_name("name")
        if path is None or member is None:
            return None
        return self._node_name_text(path).rsplit("::", 1)[-1], self._node_name_text(
            member
        )

    def _iter_nodes(self, root_node):
        stack = [root_node]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))

    def _scan_refs_in_node(self, node, *, current_callable: str | None) -> None:
        if node.type == "token_tree":
            # Rust leaves macro arguments as tokens. Keep obvious method-call
            # receivers without interpreting or executing the macro itself.
            children = node.children
            for index, child in enumerate(children[:-1]):
                # A nested macro named like a primitive: `str![..]` (snapbox).
                if child.type == "primitive_type" and children[index + 1].type == "!":
                    self._add_ref(
                        self._node_name_text(child),
                        child.start_byte,
                        current_callable=current_callable,
                    )
            for index in range(2, len(children) - 1):
                member = children[index]
                if (
                    member.type != "identifier"
                    or children[index - 1].type != "."
                    or children[index + 1].type != "token_tree"
                    or not children[index + 1].children
                    or children[index + 1].children[0].type != "("
                ):
                    continue
                owner = self._receiver_type(children[index - 2], current_callable)
                name = self._node_name_text(member)
                self._add_ref(
                    self._member_target(owner, name) or f"~.{name}",
                    member.start_byte,
                    current_callable=current_callable,
                    preserve_qualified=True,
                )
                self._member_identifier_bytes.add(member.start_byte)
            return

        if node.type == "call_expression":
            callee = node.children[0] if node.children else None
            self._add_callee_refs(callee, current_callable=current_callable)
            return

        if node.type == "macro_invocation":
            name_node = self._child_by_type(node, "identifier")
            if name_node is None:
                # `str![...]` (snapbox): the macro name parses as a primitive.
                name_node = self._child_by_type(node, "primitive_type")
            macro_name = self._node_name_text(name_node)
            self._add_ref(
                macro_name,
                node.start_byte,
                current_callable=current_callable,
            )
            if macro_name in _REGISTRATION_MACROS:
                self._scan_registration_macro_refs(
                    node,
                    current_callable=current_callable,
                )
            self._add_format_argument_refs(node, current_callable=current_callable)
            # A local `macro_rules!` body resolves its item paths where it is
            # invoked: `create_app!()` inside `mod startup` reads that
            # module's `use super::Command`.
            for name in self._local_macro_names().get(macro_name, ()):
                self._add_ref(name, node.start_byte, current_callable=current_callable)
            return

        if node.type == "struct_expression":
            name_node = self._child_by_type(node, "type_identifier")
            self._add_ref(
                self._node_name_text(name_node),
                node.start_byte,
                current_callable=current_callable,
            )
            return

        if node.type == "field_expression":
            name_node = self._child_by_type(node, "field_identifier")
            target = self._qualified_callee(node, current_callable)
            name = self._node_name_text(name_node)
            self._add_ref(
                target or f"~.{name}",
                node.start_byte,
                current_callable=current_callable,
                preserve_qualified=True,
            )
            return

        if node.type == "scoped_identifier":
            # A qualified function value can be passed to map/map_err, stored
            # or returned without ever appearing in the callee position.
            if self._call_parent(node) is not None or (
                node.parent is not None and node.parent.type == "scoped_identifier"
            ):
                return
            target = self._qualified_callee(node, current_callable)
            if target is None:
                target = self._resolve_type_name(
                    self._node_name_text(node), current_callable
                )
            if target:
                self._add_ref(
                    target,
                    node.start_byte,
                    current_callable=current_callable,
                    preserve_qualified=True,
                )
            return

        if node.type == "identifier" and self._is_reference_identifier(node):
            if node.start_byte in self._member_identifier_bytes:
                return
            if self._is_local_value_reference(node):
                return
            parent = node.parent
            if (
                parent is not None
                and parent.type == "scoped_identifier"
                and parent.child_by_field_name("name") == node
                and self._qualified_callee(parent, current_callable)
            ):
                return
            self._add_ref(
                self._node_name_text(node),
                node.start_byte,
                current_callable=current_callable,
            )
            return

        if node.type == "type_identifier" and not self._is_definition_name(node):
            self._add_ref(
                self._node_name_text(node),
                node.start_byte,
                current_callable=current_callable,
            )

    def _scan_registration_macro_refs(
        self, node, *, current_callable: str | None
    ) -> None:
        text = self._get_text(node)
        for match in re.finditer(
            r"\b[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\b", text
        ):
            name = match.group(0)
            if name in _RUST_KEYWORDS or name == self._node_name_text(
                self._child_by_type(node, "identifier")
            ):
                continue
            self._add_ref(
                name,
                node.start_byte + match.start(),
                current_callable=current_callable,
                preserve_qualified=True,
            )

    def _add_callee_refs(self, callee, *, current_callable: str | None) -> None:
        if callee is None:
            return
        if callee.type == "generic_function":
            self._add_callee_refs(
                callee.child_by_field_name("function"),
                current_callable=current_callable,
            )
            return
        if callee.type == "identifier":
            if self._is_local_value_reference(callee):
                return
            name = self._node_name_text(callee)
            target = self._module_function_from_method(callee, name, current_callable)
            self._add_ref(
                target or name,
                callee.start_byte,
                current_callable=current_callable,
                preserve_qualified=target is not None,
            )
            return
        if callee.type == "scoped_identifier":
            target = self._qualified_callee(callee, current_callable)
            if target:
                self._add_ref(
                    target,
                    callee.start_byte,
                    current_callable=current_callable,
                    preserve_qualified=True,
                )
                return
            full_name = self._node_name_text(callee)
            self._add_ref(
                full_name,
                callee.start_byte,
                current_callable=current_callable,
                preserve_qualified=True,
            )
            names = [
                self._node_name_text(child)
                for child in callee.children
                if child.type in {"identifier", "type_identifier"}
            ]
            for name in names:
                self._add_ref(
                    name, callee.start_byte, current_callable=current_callable
                )
            return
        if callee.type == "field_expression":
            name_node = self._child_by_type(callee, "field_identifier")
            target = self._qualified_callee(callee, current_callable)
            name = self._node_name_text(name_node)
            self._add_ref(
                target or f"~.{name}",
                callee.start_byte,
                current_callable=current_callable,
                preserve_qualified=True,
            )

    def _block_items(self, block) -> set[str]:
        if block.id not in self._block_item_names:
            names = set()
            for item in block.named_children:
                if item.type == "use_declaration":
                    names.update(
                        local.removeprefix("r#")
                        for local, _ in self._extract_use_bindings(item)
                    )
                    if any(
                        node.type == "use_wildcard" for node in self._iter_nodes(item)
                    ):
                        names.add("*")
                elif item.type in {
                    "function_item",
                    "const_item",
                    "static_item",
                    "struct_item",
                }:
                    name = self._node_name_text(item.child_by_field_name("name"))
                    names.add(name.removeprefix("r#"))
            self._block_item_names[block.id] = names
        return self._block_item_names[block.id]

    def _module_function_from_method(self, callee, name, current_callable):
        """A bare call in an impl or trait can name a function in its module."""
        namespace, owner = self._callable_context.get(current_callable, ("", None))
        if not owner or not namespace:
            return None
        target = f"{namespace}.{name}"
        function = self._callable_nodes.get(target)
        if function is None:
            return None
        module = function.parent
        if module.type != "source_file" and (
            module.type != "declaration_list" or module.parent.type != "mod_item"
        ):
            return None
        scope = callee.parent
        while scope is not None and scope != module:
            if scope.type == "block":
                items = self._block_items(scope)
                if "*" in items or name.removeprefix("r#") in items:
                    return None
            elif scope.type in {"mod_item", "source_file"}:
                return None
            scope = scope.parent
        return target if scope is not None else None

    def _is_definition_name(self, node) -> bool:
        parent = node.parent
        if parent is None:
            return False
        if parent.type in {"const_item", "static_item"}:
            return parent.child_by_field_name("name") == node
        if parent.type == "enum_variant":
            return parent.child_by_field_name("name") == node
        if parent.type in _DEF_CONTAINER_TYPES:
            name_node = self._child_by_type(
                parent, "type_identifier"
            ) or self._child_by_type(parent, "identifier")
            return name_node is node
        return False

    def _is_reference_identifier(self, node) -> bool:
        name = self._node_name_text(node)
        if not name or name in _RUST_KEYWORDS:
            return False
        if self._is_definition_name(node):
            return False
        if self._is_value_binding_identifier(node):
            return False
        parent = node.parent
        if parent is None:
            return False
        if parent.type in {
            "use_declaration",
            "field_declaration",
            "field_identifier",
            "parameter",
            "self_parameter",
            "for",
            "visibility_modifier",
        }:
            return False
        if parent.type in _DEF_CONTAINER_TYPES:
            return False
        return True

    def _add_format_argument_refs(self, node, *, current_callable: str | None) -> None:
        """Inline format arguments: `format!("sendmail{EXE_SUFFIX}")` reads
        `EXE_SUFFIX`, and `{x:>width$}` reads `width`. Locals are skipped."""
        tree = self._child_by_type(node, "token_tree")
        if tree is None:
            return
        for literal in self._iter_nodes(tree):
            if literal.type not in {"string_literal", "raw_string_literal"}:
                continue
            for name in _format_argument_names(self._get_text(literal)):
                if name in _RUST_KEYWORDS or self._locally_bound(
                    name, literal, through_macros=True
                ):
                    continue
                self._add_ref(
                    name, literal.start_byte, current_callable=current_callable
                )

    def _local_macro_names(self) -> dict[str, frozenset[str]]:
        names = getattr(self, "_local_macro_name_map", None)
        if names is not None:
            return names
        collected: dict[str, set[str]] = {}
        for definition in self._iter_nodes(self.root_node):
            if definition.type != "macro_definition":
                continue
            macro = self._node_name_text(definition.child_by_field_name("name"))
            body_names = collected.setdefault(macro, set())
            for rule in definition.named_children:
                if rule.type != "macro_rule":
                    continue
                expansion = rule.child_by_field_name("right")
                if expansion is None:
                    continue
                for token in self._iter_nodes(expansion):
                    if token.type != "identifier":
                        continue
                    previous = token.prev_sibling
                    if previous is not None and previous.type in {".", "::", "$"}:
                        continue
                    name = self._node_name_text(token)
                    if name and name not in _RUST_KEYWORDS and name != macro:
                        body_names.add(name)
        names = {macro: frozenset(found) for macro, found in collected.items()}
        self._local_macro_name_map = names
        return names

    def _local_macro_members(self) -> dict[str, frozenset[str]]:
        members = getattr(self, "_local_macro_member_map", None)
        if members is not None:
            return members
        collected: dict[str, set[str]] = {}
        for definition in self._iter_nodes(self.root_node):
            if definition.type != "macro_definition":
                continue
            macro = self._node_name_text(definition.child_by_field_name("name"))
            found = collected.setdefault(macro, set())
            for node in self._iter_nodes(definition):
                if node.type != "token_tree":
                    continue
                children = node.children
                for index, child in enumerate(children[:-1]):
                    following = children[index + 1]
                    if child.type in {".", "::"} and following.type == "identifier":
                        found.add(self._node_name_text(following))
                    if (
                        child.type == "identifier"
                        and following.type == "!"
                        and self._node_name_text(child) in {"write", "writeln"}
                    ):
                        found.add("write_fmt")
        members = {macro: frozenset(found) for macro, found in collected.items()}
        self._local_macro_member_map = members
        return members

    def _imported_names(self) -> frozenset[str]:
        """Local names of imports whose item is capitalised (a type, variant
        or constant). `use std::mem::drop as Release` imports a function."""
        names = getattr(self, "_imported_name_set", None)
        if names is None:
            names = frozenset(
                local
                for node in self._iter_nodes(self.root_node)
                if node.type == "use_declaration"
                for local, original in self._extract_use_bindings(node)
                if local and local != "_" and original[:1].isupper()
            )
            self._imported_name_set = names
        return names

    def _scope_const_names(self, scope) -> frozenset[str]:
        cache = self.__dict__.setdefault("_scope_const_name_cache", {})
        if scope.id not in cache:
            cache[scope.id] = frozenset(
                self._node_name_text(child.child_by_field_name("name"))
                for child in scope.named_children
                if child.type == "const_item"
            )
        return cache[scope.id]

    def _names_local_const(self, node, name: str) -> bool:
        scope = node.parent
        while scope is not None:
            module = scope.type == "source_file" or (
                scope.type == "declaration_list" and scope.parent.type == "mod_item"
            )
            if (module or scope.type == "block") and name in self._scope_const_names(scope):
                return True
            if module:
                break
            scope = scope.parent
        return False

    def _names_imported_item(self, node) -> bool:
        name = self._node_name_text(node)
        if self._names_local_const(node, name):
            return True
        return bool(name[:1].isupper()) and name in self._imported_names()

    def _pattern_bindings(self, pattern):
        """Yield value bindings without treating pattern constructors as locals."""
        if pattern is None:
            return
        if pattern.type == "identifier" and self._names_imported_item(pattern):
            # rustc resolves a bare pattern name to a unit variant, unit
            # struct or constant in scope before binding: `Unit => ...`
            # after `use syn::Fields::Unit` reads the import.
            return
        if pattern.type in {"identifier", "shorthand_field_identifier"}:
            yield pattern
            return
        if pattern.type in {"scoped_identifier", "type_identifier", "range_pattern"}:
            return
        constructor = (
            pattern.child_by_field_name("type")
            if pattern.type in {"tuple_struct_pattern", "struct_pattern"}
            else None
        )
        guard = (
            pattern.child_by_field_name("condition")
            if pattern.type == "match_pattern"
            else None
        )
        for child in pattern.named_children:
            if child != constructor and child != guard:
                yield from self._pattern_bindings(child)

    def _is_value_binding_identifier(self, node) -> bool:
        current = node.parent
        while current is not None:
            if current.type in {
                "let_declaration",
                "parameter",
                "for_expression",
                "let_condition",
                "match_arm",
            }:
                pattern = current.child_by_field_name("pattern")
            elif current.type == "closure_parameters":
                pattern = current
            else:
                if current.type in {"block", "function_item", "closure_expression"}:
                    return False
                current = current.parent
                continue
            self._pattern_binding_names(pattern)
            return (
                pattern is not None
                and node.start_byte in self._value_binding_bytes[pattern.id]
            )
        return False

    def _pattern_binding_names(self, pattern) -> frozenset[str]:
        if pattern is None:
            return frozenset()
        if pattern.id not in self._value_pattern_names:
            bindings = list(self._pattern_bindings(pattern))
            self._value_pattern_names[pattern.id] = frozenset(
                self._node_name_text(binding) for binding in bindings
            )
            self._value_binding_bytes[pattern.id] = frozenset(
                binding.start_byte for binding in bindings
            )
        return self._value_pattern_names[pattern.id]

    def _parameter_bindings(self, parameters) -> frozenset[str]:
        if parameters is None:
            return frozenset()
        if parameters.id not in self._parameter_value_bindings:
            names: set[str] = set()
            for parameter in parameters.named_children:
                pattern = (
                    parameter.child_by_field_name("pattern")
                    if parameter.type == "parameter"
                    else parameter
                )
                names.update(self._pattern_binding_names(pattern))
            self._parameter_value_bindings[parameters.id] = frozenset(names)
        return self._parameter_value_bindings[parameters.id]

    def _earliest_block_bindings(self, block) -> dict[str, int]:
        if block.id not in self._block_value_bindings:
            bindings: dict[str, int] = {}
            for statement in block.named_children:
                if statement.type != "let_declaration":
                    continue
                for name in self._pattern_binding_names(
                    statement.child_by_field_name("pattern")
                ):
                    bindings.setdefault(name, statement.end_byte)
            self._block_value_bindings[block.id] = bindings
        return self._block_value_bindings[block.id]

    def _is_local_value_reference(self, node) -> bool:
        """A lexical local read does not reach a same-named module function.

        Initializers are scanned before their new binding applies. Function values
        on their RHS still provide normal reachability; this does not resolve the
        local's runtime value or expand macros.
        """
        return self._locally_bound(self._node_name_text(node), node)

    def _locally_bound(self, name: str, node, *, through_macros: bool = False) -> bool:
        def binds(pattern):
            return name in self._pattern_binding_names(pattern)

        def contains(container):
            return container is not None and (
                container.start_byte <= node.start_byte < container.end_byte
            )

        scope = node.parent
        while scope is not None:
            if scope.type == "token_tree" and not through_macros:
                return False
            if scope.type == "block":
                binding_end = self._earliest_block_bindings(scope).get(name)
                if binding_end is not None and binding_end <= node.start_byte:
                    return True
            elif scope.type in {"function_item", "closure_expression"}:
                parameters = scope.child_by_field_name("parameters")
                if name in self._parameter_bindings(parameters):
                    return True
                if scope.type == "function_item":
                    return False
            elif scope.type == "for_expression":
                if contains(scope.child_by_field_name("body")) and binds(
                    scope.child_by_field_name("pattern")
                ):
                    return True
            elif scope.type == "match_arm":
                pattern = scope.child_by_field_name("pattern")
                guard = (
                    pattern.child_by_field_name("condition")
                    if pattern is not None
                    else None
                )
                if (
                    contains(scope.child_by_field_name("value")) or contains(guard)
                ) and binds(pattern):
                    return True
            elif scope.type in {"if_expression", "while_expression"}:
                condition = scope.child_by_field_name("condition")
                body = scope.child_by_field_name(
                    "consequence" if scope.type == "if_expression" else "body"
                )
                if (
                    condition is not None
                    and condition.type == "let_condition"
                    and contains(body)
                    and binds(condition.child_by_field_name("pattern"))
                ):
                    return True
            scope = scope.parent
        return False

    def _build_call_graph(self) -> None:
        exact_defs: dict[str, list[Definition]] = {}
        name_to_defs: dict[str, list[Definition]] = {}
        for d in self.defs:
            exact_defs.setdefault(d.name, []).append(d)
            name_to_defs.setdefault(d.simple_name, []).append(d)

        for caller, callee in self.call_pairs:
            callers = exact_defs.get(caller, [])
            callees = exact_defs.get(callee, []) or name_to_defs.get(callee, [])
            caller_def = callers[0] if len(callers) == 1 else None
            callee_def = callees[0] if len(callees) == 1 else None
            if caller_def and callee_def and caller_def is not callee_def:
                caller_def.calls.add(callee_def.name)
                callee_def.called_by.add(caller_def.name)
