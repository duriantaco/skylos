from __future__ import annotations

import os
import posixpath
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser, Query, QueryCursor

from skylos.core.js_ast import call_arguments, first_call_argument, string_literal_value
from skylos.core.source_encoding import decode_ecmascript_source
from skylos.visitors.base import Definition
from skylos.visitors.languages.typescript.eager_effects import (
    assigned_value,
    has_eager_effect,
)
from skylos.visitors.languages.typescript.grammar_gaps import (
    is_typescript_path,
    repair_typescript_grammar_gaps,
)
from skylos.visitors.languages.typescript.jsdoc_tags import (
    declaration_has_public_api_tag,
)
from skylos.visitors.languages.typescript.safe_glob import safe_glob_paths

try:
    TS_LANG: Language | None = Language(tsts.language_typescript())
except Exception:
    TS_LANG = None

try:
    TSX_LANG: Language | None = Language(tsts.language_tsx())
except Exception:
    TSX_LANG = None

_LIFECYCLE_METHODS: set[str] = {
    "constructor",
    "render",
    "connectedCallback",
    "disconnectedCallback",
    "attributeChangedCallback",
    "componentDidMount",
    "componentWillUnmount",
    "componentDidUpdate",
    "shouldComponentUpdate",
    "getDerivedStateFromProps",
    "getDerivedStateFromError",
    "getSnapshotBeforeUpdate",
    "componentDidCatch",
    "ngOnInit",
    "ngOnDestroy",
    "ngOnChanges",
    "ngAfterViewInit",
}

_BUNDLER_PLUGIN_HOOK_METHODS: set[str] = {
    "buildEnd",
    "buildStart",
    "closeBundle",
    "closeWatcher",
    "configurePreviewServer",
    "configureServer",
    "generateBundle",
    "handleHotUpdate",
    "load",
    "moduleParsed",
    "options",
    "renderChunk",
    "renderError",
    "renderStart",
    "resolveDynamicImport",
    "resolveFileUrl",
    "resolveId",
    "transform",
    "watchChange",
    "writeBundle",
}

_ROUTE_ATTACHMENT_METHODS: set[str] = {
    "all",
    "delete",
    "get",
    "head",
    "options",
    "patch",
    "post",
    "put",
    "route",
    "use",
}

_QUERY_CACHE: dict[tuple[int, str], Query] = {}
_PARSER_CACHE: dict[int, Parser] = {}
_JSX_EXTENSIONS = {".tsx", ".jsx", ".js"}
_JSX_ELEMENT_TYPES = frozenset(
    {"jsx_element", "jsx_self_closing_element", "jsx_fragment", "jsx_opening_element"}
)
_CLASS_DECLARATION_TYPES = frozenset(
    {"class_declaration", "abstract_class_declaration", "class"}
)
_PRIVATE_MEMBER_DECLARATIONS = frozenset(
    {"field_definition", "method_definition", "public_field_definition"}
)
_PRIVATE_WRITE_CONTAINERS = frozenset(
    {"array_pattern", "object_pattern", "parenthesized_expression", "rest_pattern"}
)
_PRIVATE_WRITE_FIELDS = {"pair_pattern": "value", "assignment_pattern": "left"}


@dataclass(slots=True)
class _PrivateMember:
    name_node: Node
    kind: str
    has_setter: bool = False
    used: bool = False


def _private_member_name_node(member: Node) -> Node | None:
    if member.type in _PRIVATE_MEMBER_DECLARATIONS:
        field = "property" if member.type == "field_definition" else "name"
        return member.child_by_field_name(field)
    return None


def _private_member_write(node: Node) -> bool:
    target = node.parent
    if (
        target is None
        or target.type != "member_expression"
        or target.child_by_field_name("property") != node
    ):
        return False
    return _member_write_target(target)


def _member_write_target(target: Node) -> bool:
    """Recognize assignment targets without treating their inputs as writes."""
    while (parent := target.parent) is not None:
        if parent.type in {"assignment_expression", "for_in_statement"}:
            return parent.child_by_field_name("left") == target
        field = _PRIVATE_WRITE_FIELDS.get(parent.type)
        if field is not None:
            if parent.child_by_field_name(field) != target:
                return False
        elif parent.type not in _PRIVATE_WRITE_CONTAINERS:
            return False
        target = parent
    return False

_IMPORT_SOURCES_PATTERN = """
(import_statement source: (string) @import_src)
(export_statement source: (string) @export_src)
"""
_EXPORT_SPECIFIER_REFS_PATTERN = "(export_specifier name: (identifier) @ref)"

_DEFS_PATTERN = """
(function_declaration name: (identifier) @func_def)
(class_declaration name: (type_identifier) @class_def)
(interface_declaration name: (type_identifier) @iface_def)
(enum_declaration name: (identifier) @enum_def)
(type_alias_declaration name: (type_identifier) @type_def)
(decorator (identifier) @dec_ident)
(decorator (call_expression function: (identifier) @dec_call))
(method_definition name: (property_identifier) @method_prop_def)
(variable_declarator name: (identifier) @var_def)
""" + _IMPORT_SOURCES_PATTERN

_DEFS_TS_ONLY_PATTERN = "(method_definition name: (identifier) @method_ident_def)"

_REFS_PATTERN = """
(call_expression function: (identifier) @ref)
(new_expression constructor: (identifier) @ref)
(member_expression property: (property_identifier) @prop_ref)
(arguments (identifier) @ref)
(variable_declarator value: (identifier) @ref)
(array (identifier) @ref)
(return_statement (identifier) @ref)
(binary_expression right: (identifier) @ref)
(binary_expression left: (identifier) @ref)
(assignment_expression right: (identifier) @ref)
(assignment_pattern right: (identifier) @ref)
(object_assignment_pattern right: (identifier) @ref)
(update_expression (identifier) @ref)
(spread_element (identifier) @ref)
(member_expression object: (identifier) @ref)
(subscript_expression object: (identifier) @ref)
(subscript_expression index: (identifier) @ref)
(pair value: (identifier) @ref)
(instantiation_expression (identifier) @ref)
(unary_expression (identifier) @ref)
(await_expression (identifier) @ref)
(template_substitution (identifier) @ref)
(for_in_statement right: (identifier) @ref)
(computed_property_name (identifier) @ref)
(augmented_assignment_expression left: (identifier) @ref)
(augmented_assignment_expression right: (identifier) @ref)
(type_query (identifier) @ref)
(nested_type_identifier module: (identifier) @ref)
(nested_identifier object: (identifier) @ref)
(public_field_definition value: (identifier) @ref)
(shorthand_property_identifier) @ref
(decorator (identifier) @ref)
(decorator (call_expression function: (identifier) @ref))
""" + _EXPORT_SPECIFIER_REFS_PATTERN + """
(extends_clause (identifier) @ref)
(ternary_expression consequence: (identifier) @ref)
(ternary_expression alternative: (identifier) @ref)
(ternary_expression condition: (identifier) @ref)
(parenthesized_expression (identifier) @ref)
(arrow_function body: (identifier) @ref)
(non_null_expression (identifier) @ref)
(sequence_expression (identifier) @ref)
(throw_statement (identifier) @ref)
(yield_expression (identifier) @ref)
(switch_case value: (identifier) @ref)
(export_statement value: (identifier) @ref)
(as_expression (identifier) @ref)
(satisfies_expression (identifier) @ref)
(type_identifier) @type_ref
"""

# Angle-bracket casts (`<string>value`) exist only in the TypeScript grammar;
# the TSX grammar parses `<` there as JSX.
_REFS_TS_ONLY_PATTERN = "(type_assertion (identifier) @ref)"

_REFS_JSX_PATTERN = """
(jsx_expression (identifier) @ref)
(jsx_opening_element name: (identifier) @ref (#match? @ref "^[A-Z]"))
(jsx_self_closing_element name: (identifier) @ref (#match? @ref "^[A-Z]"))
"""

_IMPORTS_PATTERN = """
(import_clause (named_imports (import_specifier name: (identifier) @import_name)))
(import_clause (identifier) @import_name)
(import_clause (namespace_import (identifier) @import_name))
"""

_RAW_IMPORT_FILE_EXTENSIONS = frozenset(
    {".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"}
)
_DYNAMIC_GLOB_METHODS = frozenset({"glob", "globEager"})
_JSDOC_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs"})
_JSDOC_TYPE_TAG_RE = re.compile(
    r"@(?:arg|argument|enum|exception|param|prop|property|return|returns|"
    r"satisfies|template|this|throws|type|typedef)\b"
)
_JSDOC_TAG_RE = re.compile(r"(?:(?<=/\*\*)|(?<=\s))(?P<tag>@[A-Za-z][\w-]*)")
_JSDOC_LINK_TAG_RE = re.compile(r"\{@(?:link|linkcode|linkplain)\b")
_JSDOC_NAMESPACE_TYPE_RE = re.compile(
    r"(?:^|[<,|&(:?!{])\s*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)"
)
_JSDOC_IMPORT_TYPE_RE = re.compile(
    r"(?:[\s({\[<>|&,:?!]|(?<=\.\.\.)|^)"
    r"(?P<keyword>import)\s*\(\s*(?P<quote>['\"])"
    r"(?P<source>[^'\"\r\n]+)(?P=quote)\s*\)"
    r"(?:\s*\.\s*(?P<dot_name>[A-Za-z_$][\w$]*)|"
    r"\s*\[\s*(?P<member_quote>['\"])(?P<bracket_name>[A-Za-z_$][\w$]*)"
    r"(?P=member_quote)\s*\])?"
)
_JSDOC_IMPORT_TAG_BODY_RE = re.compile(
    r"\s+(?:(?P<compound>(?:[A-Za-z_$][\w$]*\s*,\s*)?"
    r"(?:\{[^{}]*\}|\*\s+as\s+[A-Za-z_$][\w$]*))"
    r"\s+from|(?P<default>[A-Za-z_$][\w$]*)[^\S\r\n]+from)"
    r"[^\S\r\n]*(?P<quote>['\"])"
    r"(?P<source>[^'\"\r\n]+)(?P=quote)"
)
_JSDOC_IDENTIFIER_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_JSDOC_NAME_BEFORE_TYPE_RE = re.compile(
    r"(?:\.\.\.)?(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|"
    r"\[[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\])"
)
_JSDOC_NAME_FIRST_TYPE_TAGS = frozenset(
    {"@arg", "@argument", "@param", "@prop", "@property"}
)


def _get_query(lang: Language, key: str, pattern: str) -> Query | None:
    cache_key = (id(lang), key)
    if cache_key not in _QUERY_CACHE:
        try:
            _QUERY_CACHE[cache_key] = Query(lang, pattern)
        except Exception:
            _QUERY_CACHE[cache_key] = None
    return _QUERY_CACHE[cache_key]


def _get_parser(lang: Language) -> Parser:
    lang_id = id(lang)
    if lang_id not in _PARSER_CACHE:
        _PARSER_CACHE[lang_id] = Parser(lang)
    return _PARSER_CACHE[lang_id]


_FUNCTION_SCOPE_NODES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)


def _statement_is_type_only(statement) -> bool:
    """Whether an import/export-from statement is erased from emitted code.

    ``import type``/``export type`` and clauses whose every named specifier is
    ``type`` qualified (with no default or namespace binding) load nothing at
    run time. ``import {} from`` and side-effect imports still load.
    """
    if any(child.type == "type" for child in statement.children):
        return True
    specifiers = []
    for child in statement.named_children:
        if child.type == "import_clause":
            for clause_child in child.named_children:
                if clause_child.type != "named_imports":
                    return False
                specifiers.extend(
                    node
                    for node in clause_child.named_children
                    if node.type == "import_specifier"
                )
        elif child.type == "export_clause":
            specifiers.extend(
                node for node in child.named_children if node.type == "export_specifier"
            )
        elif child.type == "namespace_export":
            return False
    return bool(specifiers) and all(
        any(part.type == "type" for part in specifier.children)
        for specifier in specifiers
    )


_TYPE_CONTEXT_NODES = frozenset(
    {
        "type_annotation",
        "opting_type_annotation",
        "omitting_type_annotation",
        "adding_type_annotation",
        "asserts_annotation",
        "type_predicate_annotation",
        "type_alias_declaration",
        "type_arguments",
        "type_parameters",
        "interface_declaration",
        "ambient_declaration",
        "type_query",
    }
)


def _inside_type_context(node) -> bool:
    """Whether ``import("x")`` is a type reference (``import("x").T``)."""
    current = node.parent
    while current is not None:
        if current.type in _TYPE_CONTEXT_NODES:
            return True
        current = current.parent
    return False


def _inside_function(node) -> bool:
    current = node.parent
    while current is not None:
        if current.type in _FUNCTION_SCOPE_NODES:
            return True
        current = current.parent
    return False


def _inside_try_block(node) -> bool:
    """Whether a module load handles its own failure.

    A ``require``/``import()`` in the body of a ``try`` (in the same function)
    or an ``import()`` whose promise chain ends in ``.catch`` is an optional
    load: a missing module is an expected outcome, not a broken import.
    """
    child, current = node, node.parent
    while current is not None and current.type not in _FUNCTION_SCOPE_NODES:
        if current.type == "try_statement":
            body = current.child_by_field_name("body")
            if body is not None and body.id == child.id:
                return True
        child, current = current, current.parent
    current = node
    while True:
        member = current.parent
        if (
            member is None
            or member.type != "member_expression"
            or member.child_by_field_name("object") is None
            or member.child_by_field_name("object").id != current.id
        ):
            return False
        call = member.parent
        if (
            call is None
            or call.type != "call_expression"
            or call.child_by_field_name("function") is None
            or call.child_by_field_name("function").id != member.id
        ):
            return False
        prop = member.child_by_field_name("property")
        name = (prop.text or b"").decode("utf-8", "replace") if prop is not None else ""
        if name == "catch":
            return True
        if name == "then":
            arguments = call.child_by_field_name("arguments")
            if arguments is not None and len(arguments.named_children) >= 2:
                return True
        elif name != "finally":
            return False
        current = call


def _jsx_text_ampersands(root_node, source: bytes) -> set[int]:
    """Find raw ampersands where TSX error recovery stopped parsing JSX text."""
    positions: set[int] = set()
    stack = [root_node]
    while stack:
        node = stack.pop()
        if (
            node.is_error
            and node.parent is not None
            and node.parent.type in {"jsx_element", "jsx_fragment"}
            and node.start_byte < len(source)
            and source[node.start_byte] == ord("&")
        ):
            positions.add(node.start_byte)
        elif (
            node.type == "jsx_text"
            and node.end_byte < len(source)
            and source[node.end_byte] == ord("&")
        ):
            # With several raw ampersands, recovery can wrap the opening tag
            # and preceding text in a broad ERROR node instead.
            ancestor = node.parent
            while ancestor is not None and not ancestor.is_error:
                ancestor = ancestor.parent
            if ancestor is not None:
                positions.add(node.end_byte)
        stack.extend(node.children)
    return positions


def _ampersands_are_jsx_text(root_node, positions: set[int]) -> bool:
    """Check that a repaired parse treats every masked byte as JSX text."""
    text_spans: list[tuple[int, int]] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "jsx_text":
            text_spans.append((node.start_byte, node.end_byte))
        stack.extend(node.children)

    text_spans.sort()
    span_index = 0
    for position in sorted(positions):
        while span_index < len(text_spans) and text_spans[span_index][1] <= position:
            span_index += 1
        if span_index == len(text_spans) or text_spans[span_index][0] > position:
            return False
    return True


def _parse_tsx_with_raw_ampersands(parser: Parser, source: bytes):
    return _parse_tsx_masking_raw_ampersands(parser, source)[0]


def _parse_tsx_masking_raw_ampersands(parser: Parser, source: bytes):
    """Parse TSX, returning the tree and the (possibly masked) parsed bytes."""
    tree = parser.parse(source)
    if not tree.root_node.has_error or b"&" not in source:
        return tree, source

    # The TSX grammar rejects raw '&' in JSX text. Mask only text segments
    # identified by error recovery, keeping every byte and line offset intact.
    # The original source remains available to all finding and reference code.
    masked = bytearray(source)
    masked_positions: set[int] = set()
    for _ in range(32):
        candidates = _jsx_text_ampersands(tree.root_node, source)
        new_positions: set[int] = set()
        for position in candidates:
            if masked[position] != ord("&"):
                continue
            end = len(source)
            for delimiter in (b"<", b"{"):
                found = source.find(delimiter, position)
                if found >= 0:
                    end = min(end, found)
            cursor = source.find(b"&", position, end)
            while cursor >= 0:
                if masked[cursor] == ord("&"):
                    masked[cursor] = ord("x")
                    new_positions.add(cursor)
                cursor = source.find(b"&", cursor + 1, end)

        if not new_positions:
            break
        repaired = parser.parse(bytes(masked))
        if not _ampersands_are_jsx_text(
            repaired.root_node, masked_positions | new_positions
        ):
            break
        tree = repaired
        masked_positions.update(new_positions)
        if not tree.root_node.has_error:
            break
    if not masked_positions:
        return tree, source
    # ``masked`` may also hold rejected positions; rebuild what ``tree`` parsed.
    parsed = bytearray(source)
    for position in masked_positions:
        parsed[position] = ord("x")
    return tree, bytes(parsed)


def ecmascript_parser_bytes(data: bytes) -> bytes:
    """Return the UTF-8 buffer used for both parsing and node text."""
    if data.isascii() and b"\0" not in data:
        return data
    return decode_ecmascript_source(data).encode("utf-8")


def parse_typescript_source(
    parser: Parser, source: bytes, *, file_path: str, jsx: bool
):
    """Parse UTF-8 JS/TS, repairing known grammar gaps without moving offsets."""
    if jsx:
        tree, parsed = _parse_tsx_masking_raw_ampersands(parser, source)
    else:
        tree, parsed = parser.parse(source), source
    if tree.root_node.has_error or (
        is_typescript_path(file_path) and b"typeof" in parsed and b"import" in parsed
    ):
        tree = repair_typescript_grammar_gaps(
            parser,
            parsed,
            tree,
            typescript=is_typescript_path(file_path),
            jsx=jsx,
        )
    return tree


class TypeScriptCore:
    def __init__(
        self, file_path: str, source_bytes: bytes, *, project_root=None
    ) -> None:
        self.file_path: str = file_path
        self.source: bytes = source_bytes
        self._project_root = project_root
        self.defs: list[Definition] = []
        self._callable_sites: dict[int, Definition] = {}
        self.refs: list[tuple[str, str]] = []
        self.imports: list[dict[str, str | int]] = []
        self._namespace_reads = None
        self._shadowed_namespace_properties: set[int] = set()
        self._local_value_reads: set[int] = set()
        self._self_ref_index: (
            dict[str, tuple[tuple[int, ...], tuple[int, ...]]] | None
        ) = None
        self._bundler_plugin_objects: dict[int, bool] = {}
        self._dependency_bindings: set[str] | None = None
        self._path_bindings: tuple[set[str], set[str]] | None = None
        self._module_patterns = None
        self._class_bases: dict[str, str] | None = None
        self._import_bindings: tuple[set[str], set[str], set[str]] | None = None

        self._suffix = Path(str(file_path)).suffix.lower()
        self._uses_jsx_parser = self._suffix in _JSX_EXTENSIONS
        self._is_declaration_file = str(file_path).endswith(".d.ts")

        if self._uses_jsx_parser and TSX_LANG:
            self.lang: Language | None = TSX_LANG
        else:
            self.lang = TS_LANG

        if self.lang:
            self.parser = _get_parser(self.lang)
            self.tree = parse_typescript_source(
                self.parser,
                source_bytes,
                file_path=str(file_path),
                jsx=self._uses_jsx_parser,
            )
            self.root_node = self.tree.root_node
        else:
            self.tree = None
            self.root_node = None

    def _get_text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8")

    def _run_batch(self, key: str, pattern: str) -> dict[str, list]:
        if not self.root_node or not self.lang:
            return {}
        query = _get_query(self.lang, key, pattern)
        if query is None:
            return {}
        try:
            cursor = QueryCursor(query)
            return cursor.captures(self.root_node)
        except Exception:
            return {}

    _SELF_REF_CONTAINERS: set[str] = {
        "function_declaration",
        "class_declaration",
        "type_alias_declaration",
        "interface_declaration",
        "enum_declaration",
        "variable_declarator",
    }

    def _is_self_ref(self, node, name: str) -> bool:
        if self._self_ref_index is None:
            spans_by_name: dict[str, list[tuple[int, int]]] = {}
            if self.root_node is not None:
                for candidate in self._iter_nodes(self.root_node):
                    if candidate.type not in self._SELF_REF_CONTAINERS:
                        continue
                    name_node = candidate.child_by_field_name("name")
                    if name_node is None:
                        continue
                    spans_by_name.setdefault(self._get_text(name_node), []).append(
                        (candidate.start_byte, candidate.end_byte)
                    )

            self._self_ref_index = {}
            for container_name, spans in spans_by_name.items():
                starts: list[int] = []
                prefix_max_ends: list[int] = []
                max_end = -1
                for start, end in sorted(spans):
                    starts.append(start)
                    max_end = max(max_end, end)
                    prefix_max_ends.append(max_end)
                self._self_ref_index[container_name] = (
                    tuple(starts),
                    tuple(prefix_max_ends),
                )

        indexed = self._self_ref_index.get(name)
        if indexed is None:
            return False
        starts, prefix_max_ends = indexed
        position = bisect_right(starts, node.start_byte) - 1
        return position >= 0 and prefix_max_ends[position] >= node.end_byte

    def _add_ref(self, node, *, value_reference: bool = True) -> None:
        if value_reference and node.id in self._local_value_reads:
            parent = node.parent
            if parent is None or parent.type != "nested_type_identifier":
                return
        name = self._get_text(node)
        if self._is_self_ref(node, name):
            return
        self.refs.append((name, self.file_path))

    def _add_ref_forced(self, node) -> None:
        self.refs.append((self._get_text(node), self.file_path))

    def scan(self, *, enable_dead_code: bool = True) -> None:
        if not self.root_node:
            self.raw_imports: list[dict] = []
            return
        if not enable_dead_code:
            sources = self._run_batch("import_sources", _IMPORT_SOURCES_PATTERN)
            for sites in sources.values():
                sites.sort(key=lambda node: node.start_byte)
            refs = self._run_batch("export_specifier_refs", _EXPORT_SPECIFIER_REFS_PATTERN)
            self._scan_raw_imports(sources, refs.get("ref", ()))
            return

        self._defs_captures = self._run_batch("defs", _DEFS_PATTERN)
        ts_only = self._run_batch("defs_ts_only", _DEFS_TS_ONLY_PATTERN)
        for k, v in ts_only.items():
            self._defs_captures.setdefault(k, []).extend(v)
        # Captures within a group have no ordering guarantee. The analyzer
        # assigns the unsuffixed report key to the first same-name declaration.
        for sites in self._defs_captures.values():
            sites.sort(key=lambda node: node.start_byte)
        self._refs_captures = self._run_batch("refs", _REFS_PATTERN)
        if self.lang is TS_LANG:
            ts_only_refs = self._run_batch("refs_ts_only", _REFS_TS_ONLY_PATTERN)
            for k, v in ts_only_refs.items():
                self._refs_captures.setdefault(k, []).extend(v)
        if self._uses_jsx_parser:
            jsx_refs = self._run_batch("refs_jsx", _REFS_JSX_PATTERN)
            for k, v in jsx_refs.items():
                self._refs_captures.setdefault(k, []).extend(v)
        self._imports_captures = self._run_batch("imports", _IMPORTS_PATTERN)

        self._scan_defs()
        self._scan_refs()
        self._scan_private_class_members()
        self._scan_jsx_factory_refs()
        self._scan_imports()
        self._scan_raw_imports(self._defs_captures, self._refs_captures.get("ref", ()))
        self._build_call_graph()
        self._mark_default_export_defs()

    _DEFAULT_EXPORT_DECLARATIONS = frozenset(
        {
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "abstract_class_declaration",
        }
    )

    def _scan_private_class_members(self) -> None:
        """Track ECMAScript `#private` fields and methods inside each class body."""
        if self.root_node is None or str(self.file_path).endswith(
            (".d.ts", ".d.mts", ".d.cts")
        ):
            return
        active: dict[str, list[_PrivateMember]] = {}
        declarations: list[tuple[str, dict[str, _PrivateMember]]] = []
        stack: list[tuple[Node, dict[str, _PrivateMember] | None]] = [
            (self.root_node, None)
        ]
        while stack:
            node, exited = stack.pop()
            if exited is not None:
                self._pop_private_scope(active, exited)
                continue
            if node.type == "ambient_declaration":
                continue
            if node.type == "class_body":
                declared = self._push_private_scope(node, active, declarations)
                stack.append((node, declared))
            elif node.type == "private_property_identifier":
                self._mark_private_member_use(node, active)
            stack.extend((child, None) for child in reversed(node.named_children))
        self._emit_unused_private_members(declarations)
        from .ts_private_members import (
            collect_unused_ts_private_fields,
            private_member_observations,
        )

        self.defs.extend(
            collect_unused_ts_private_fields(self.root_node, self.source, self.file_path)
        )
        self.refs.extend(
            (ref, self.file_path)
            for ref in private_member_observations(self.root_node, self.source)
        )

    def _push_private_scope(
        self, body: Node, active: dict[str, list[_PrivateMember]], declarations: list
    ) -> dict[str, _PrivateMember]:
        declared = self._declared_private_members(body)
        if declared:
            cls = body.parent
            name_node = cls.child_by_field_name("name") if cls is not None else None
            class_name = self._get_text(name_node) if name_node is not None else ""
            declarations.append((class_name, declared))
            for name, member in declared.items():
                active.setdefault(name, []).append(member)
        return declared

    @staticmethod
    def _pop_private_scope(
        active: dict[str, list[_PrivateMember]], declared: dict[str, _PrivateMember]
    ) -> None:
        for name in declared:
            bindings = active[name]
            bindings.pop()
            if not bindings:
                del active[name]

    def _declared_private_members(self, body: Node) -> dict[str, _PrivateMember]:
        declared: dict[str, _PrivateMember] = {}
        for child in body.named_children:
            name_node = _private_member_name_node(child)
            if name_node is None or name_node.type != "private_property_identifier":
                continue
            name = self._private_member_name(name_node)
            kind = "method" if child.type == "method_definition" else "variable"
            member = declared.setdefault(name, _PrivateMember(name_node, kind))
            if kind == "method" and any(part.type == "set" for part in child.children):
                member.has_setter = True
            elif kind == "variable" and has_eager_effect(child.child_by_field_name("value")):
                member.used = True
        return declared

    def _private_member_name(self, node: Node) -> str:
        name = self._get_text(node)
        if "\\" in name:
            from .build_configs import _js_unescape

            return _js_unescape(name)
        return name

    def _mark_private_member_use(
        self, node: Node, active: dict[str, list[_PrivateMember]]
    ) -> None:
        if node.parent is not None and _private_member_name_node(node.parent) == node:
            return
        bindings = active.get(self._private_member_name(node))
        if bindings:
            member = bindings[-1]
            if (
                member.has_setter
                or not _private_member_write(node)
                or has_eager_effect(assigned_value(node.parent))
            ):
                member.used = True

    def _emit_unused_private_members(
        self, declarations: list[tuple[str, dict[str, _PrivateMember]]]
    ) -> None:
        for class_name, declared in declarations:
            for name, member in declared.items():
                if member.used:
                    continue
                qualified = f"{class_name}.{name}" if class_name else name
                self.defs.append(
                    Definition(
                        qualified,
                        member.kind,
                        self.file_path,
                        member.name_node.start_point[0] + 1,
                    )
                )

    def _mark_default_export_defs(self) -> None:
        """Tag the module's default export: frameworks and tools load a module
        through it (routes, templates, configs, stories), so an unimported
        default export is weaker evidence of dead code."""
        names: set[str] = set()
        for statement in self.root_node.named_children:
            if statement.type != "export_statement":
                continue
            if not any(child.type == "default" for child in statement.children):
                continue
            for child in statement.named_children:
                if child.type in self._DEFAULT_EXPORT_DECLARATIONS:
                    name_node = child.child_by_field_name("name")
                    if name_node is not None:
                        names.add(self._get_text(name_node))
                elif child.type == "identifier":
                    names.add(self._get_text(child))
        if not names:
            return
        for definition in self.defs:
            if (
                definition.type in {"function", "class", "variable"}
                and definition.name in names
            ):
                definition.confidence_factors.append("default_export")

    def _is_automation_handler(self, name: Node) -> bool:
        """JavaScript for Automation calls the script's global run function."""
        if self._suffix != ".js" or self._get_text(name) != "run":
            return False
        declaration = name.parent
        if (
            declaration is None
            or declaration.type != "function_declaration"
            or declaration.parent != self.root_node
        ):
            return False
        statements = self.root_node.named_children
        if any(s.type in {"import_statement", "export_statement"} for s in statements):
            return False
        if re.match(
            rb"^#![ \t]*/usr/bin/osascript[ \t]+-l[ \t]+JavaScript[ \t]*\r?\n",
            self.source,
        ):
            return True
        return (
            str(self.file_path).endswith(".jxa.js") and self._uses_automation_bridge()
        )

    def _uses_automation_bridge(self) -> bool:
        bridge = False
        for node in self._iter_nodes(self.root_node):
            if node.type not in {"identifier", "shorthand_property_identifier_pattern"}:
                continue
            if self._get_text(node) != "ObjC":
                continue
            member = node.parent
            if member is None or member.type != "member_expression":
                # A binding or assignment could replace the global bridge.
                return False
            call = member.parent
            if (
                call is not None
                and call.type == "call_expression"
                and call.child_by_field_name("function") == member
                and call.parent.type == "expression_statement"
                and call.parent.parent == self.root_node
                and self._get_text(member) == "ObjC.import"
            ):
                bridge = True
        return bridge

    def _scan_defs(self) -> None:
        c = self._defs_captures

        for node in c.get("func_def", []):
            self._add_def(node, "function")
            if self._is_automation_handler(node):
                self._add_ref_forced(node)

        for node in c.get("class_def", []):
            self._add_def(node, "class")

        for node in c.get("iface_def", []):
            self._add_def(node, "class", extra_signal="type-only declaration")

        for node in c.get("enum_def", []):
            self._add_def(node, "class")

        for node in c.get("type_def", []):
            self._add_def(node, "class", extra_signal="type-only declaration")

        for node in c.get("dec_ident", []):
            class_node = node.parent
            if class_node:
                class_node = class_node.parent
            if class_node and class_node.type == "class_declaration":
                name_node = class_node.child_by_field_name("name")
                if name_node:
                    self._add_ref_forced(name_node)

        for node in c.get("dec_call", []):
            decorator_node = node.parent  # call_expression
            if decorator_node:
                decorator_node = decorator_node.parent  # decorator
            if decorator_node:
                class_node = decorator_node.parent  # class_declaration
            else:
                class_node = None
            if class_node and class_node.type == "class_declaration":
                name_node = class_node.child_by_field_name("name")
                if name_node:
                    self._add_ref_forced(name_node)

        for node in c.get("method_prop_def", []):
            self._add_def(node, "method")
        for node in c.get("method_ident_def", []):
            self._add_def(node, "method")

        for node in c.get("var_def", []):
            var_decl = node.parent  # variable_declarator
            if var_decl:
                value_node = var_decl.child_by_field_name("value")
            else:
                value_node = None
            is_arrow = value_node and value_node.type == "arrow_function"
            if is_arrow:
                self._add_def(node, "function")
            elif self._is_top_level(node):
                self._add_def(node, "variable")

    _TYPE_DEF_PARENTS: set[str] = {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "type_alias_declaration",
    }

    def _scan_refs(self) -> None:
        c = self._refs_captures

        if c.get("ref") or c.get("prop_ref"):
            self._namespace_import_reads()

        import_bindings = self._import_binding_names()
        for node in c.get("ref", []):
            if (
                import_bindings
                and self._is_source_reexport_name(node)
                and self._get_text(node) in import_bindings
            ):
                continue
            self._add_ref(node)

        # `x.foo` / `x[k].foo()` — emit the plain name (so functions/exports
        # attached as properties still resolve) AND a `~.` marker so the
        # analyzer also credits same-named methods on any class, since the
        # receiver type is unknown and dispatch may reach any of them.
        for node in c.get("prop_ref", []):
            name = self._get_text(node)
            if self._is_self_ref(node, name):
                self.refs.append((f"~method.{name}", self.file_path))
                continue
            if node.id in self._shadowed_namespace_properties:
                self.refs.append((f"~method.{name}", self.file_path))
            else:
                self.refs.append((name, self.file_path))
                self.refs.append((f"~.{name}", self.file_path))

        for node in c.get("type_ref", []):
            parent = node.parent
            if (
                parent
                and parent.type in self._TYPE_DEF_PARENTS
                and parent.child_by_field_name("name") == node
            ):
                # The declared name, not a use. ``type A = B`` still uses ``B``.
                continue
            self._add_ref(node, value_reference=False)

        self._scan_default_parameter_refs()

    def _import_binding_names(self) -> set[str]:
        names: set[str] = set()
        for statement in self.root_node.named_children:
            if statement.type != "import_statement":
                continue
            for name in self._extract_import_names_from_stmt(statement):
                names.add(name.rpartition(" as ")[2].strip())
        return names

    def _is_source_reexport_name(self, node) -> bool:
        specifier = node.parent
        if specifier is None or specifier.type != "export_specifier":
            return False
        clause = specifier.parent
        statement = None
        if clause is not None:
            statement = clause.parent
        return (
            statement is not None
            and statement.type == "export_statement"
            and statement.child_by_field_name("source") is not None
        )

    def _scan_jsx_factory_refs(self) -> None:
        if not self._uses_jsx_parser or not self.root_node:
            return
        from .jsx_runtime import classic_jsx_bindings

        if not classic_jsx_bindings(
            str(self.file_path), self.source, has_fragment=True
        ):
            return
        has_element = False
        has_fragment = False
        for node in self._iter_nodes(self.root_node):
            if node.type in _JSX_ELEMENT_TYPES:
                has_element = True
                if node.type == "jsx_fragment" or (
                    node.type == "jsx_opening_element"
                    and node.child_by_field_name("name") is None
                ):
                    has_fragment = True
                    break
        if not has_element:
            return
        for name in classic_jsx_bindings(
            str(self.file_path), self.source, has_fragment=has_fragment
        ):
            self.refs.append((name, self.file_path))

    def _dependency_import_bindings(self) -> set[str]:
        if self._dependency_bindings is not None:
            return self._dependency_bindings
        from .conventions import is_declared_dependency

        bindings: set[str] = set()
        for statement in self.root_node.named_children:
            if statement.type != "import_statement":
                continue
            source_node = statement.child_by_field_name("source")
            if source_node is None:
                continue
            specifier = self._get_text(source_node).strip("'\"")
            if not is_declared_dependency(specifier, str(self.file_path)):
                continue
            for name in self._extract_import_names_from_stmt(statement):
                bindings.add(name.rpartition(" as ")[2].strip())
        self._dependency_bindings = bindings
        return bindings

    def _class_base_name(self, class_node) -> str | None:
        for child in class_node.named_children:
            if child.type != "class_heritage":
                continue
            for clause in child.named_children:
                if clause.type != "extends_clause":
                    continue
                value = clause.child_by_field_name("value")
                while value is not None and value.type == "member_expression":
                    value = value.child_by_field_name("object")
                if value is not None and value.type == "identifier":
                    return self._get_text(value)
        return None

    def _extends_dependency_class(self, class_node) -> bool:
        if self._class_bases is None:
            self._class_bases = {}
            for node in self._iter_nodes(self.root_node):
                if node.type not in _CLASS_DECLARATION_TYPES:
                    continue
                name_node = node.child_by_field_name("name")
                base = self._class_base_name(node)
                if name_node is not None and base is not None:
                    self._class_bases[self._get_text(name_node)] = base
        base = self._class_base_name(class_node)
        dependency_bindings = self._dependency_import_bindings()
        seen: set[str] = set()
        while base is not None and base not in seen:
            if base in dependency_bindings:
                return True
            seen.add(base)
            base = self._class_bases.get(base)
        return False

    def _project_import_bindings(self) -> set[str]:
        """Local names of every import, with their specifiers' externality."""
        if self._import_bindings is None:
            external: set[str] = set()
            imported: set[str] = set()
            from .conventions import is_declared_dependency

            for statement in self.root_node.named_children:
                if statement.type != "import_statement":
                    continue
                source_node = statement.child_by_field_name("source")
                names = {
                    name.rpartition(" as ")[2].strip()
                    for name in self._extract_import_names_from_stmt(statement)
                }
                for clause in statement.named_children:
                    if clause.type == "import_require_clause":
                        # ``import api = require("pkg")``
                        source_node = clause.child_by_field_name("source")
                        names |= {
                            self._get_text(child)
                            for child in clause.named_children
                            if child.type == "identifier"
                        }
                if source_node is None:
                    imported |= names
                    continue
                specifier = self._get_text(source_node).strip("'\"")
                imported |= names
                if not specifier.startswith((".", "/")) and (
                    is_declared_dependency(specifier, str(self.file_path))
                ):
                    external |= names
            declared: set[str] = set()
            for node in self._iter_nodes(self.root_node):
                if node.type in {
                    "interface_declaration",
                    "type_alias_declaration",
                    *_CLASS_DECLARATION_TYPES,
                }:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        declared.add(self._get_text(name_node))
            self._import_bindings = (imported, external, declared)
        return self._import_bindings

    def _implements_external_type(self, class_node) -> bool:
        """The class implements a type defined outside the project.

        An imported dependency type (``implements ReactiveController`` from
        ``lit``) or an ambient library type that the project neither imports
        nor declares (``implements EventListenerObject``) is a contract a
        framework or the platform calls, not project code.
        """
        imported, external, declared = self._project_import_bindings()
        for child in class_node.named_children:
            if child.type != "class_heritage":
                continue
            for clause in child.named_children:
                if clause.type != "implements_clause":
                    continue
                for contract in clause.named_children:
                    text = self._get_text(contract).split("<", 1)[0].strip()
                    head = text.split(".", 1)[0]
                    if head in external:
                        return True
                    if head and head not in imported and head not in declared:
                        return True
        return False

    def _overrides_dependency_method(self, node) -> bool:
        method = node.parent
        if method is None or method.type != "method_definition":
            return False
        if node.type == "private_property_identifier":
            return False
        visibility = None
        is_static = False
        for child in method.children:
            if child.type == "accessibility_modifier":
                visibility = self._get_text(child)
            elif child.type == "static":
                is_static = True
        if visibility == "private":
            return False
        class_node = method.parent
        while (
            class_node is not None and class_node.type not in _CLASS_DECLARATION_TYPES
        ):
            if class_node.type == "object":
                return False
            class_node = class_node.parent
        if class_node is None:
            return False
        if self._extends_dependency_class(class_node):
            return True
        # An interface contract is public and per instance: protected and
        # static members stay judged.
        return (
            visibility in {None, "public"}
            and not is_static
            and self._implements_external_type(class_node)
        )

    def _scan_default_parameter_refs(self) -> None:
        if not self.root_node:
            return
        for node in self._iter_nodes(self.root_node):
            if node.type != "required_parameter":
                continue
            seen_default = False
            for child in node.children:
                if child.type == "=":
                    seen_default = True
                    continue
                if seen_default and child.type == "identifier":
                    self._add_ref(child)

    def _find_containing_class(self, node) -> str | None:
        current = node.parent
        while current:
            if current.type == "class_declaration":
                name_node = current.child_by_field_name("name")
                if name_node:
                    return self._get_text(name_node)
            current = current.parent
        return None

    def _has_deprecated_jsdoc(self, node) -> bool:
        current = node
        while current.parent and current.parent.type != "program":
            current = current.parent
        sibling = current.prev_named_sibling
        if sibling is not None and sibling.type == "comment":
            return "@deprecated" in self._get_text(sibling)
        return False

    def _should_skip_method_def(self, node, name: str) -> bool:
        object_node = self._containing_object_literal(node)
        if object_node is not None:
            return not (
                self._is_bundler_plugin_object(object_node)
                and name not in _BUNDLER_PLUGIN_HOOK_METHODS
            )
        return name in _LIFECYCLE_METHODS or name in _BUNDLER_PLUGIN_HOOK_METHODS

    def _qualified_method_name(self, node, name: str) -> str:
        class_name = self._find_containing_class(node)
        if class_name:
            return f"{class_name}.{name}"
        return name

    def _add_def(self, node, type_name: str, extra_signal: str | None = None) -> None:
        name = self._get_text(node)

        if type_name == "method":
            if self._should_skip_method_def(node, name):
                return
            if self._overrides_dependency_method(node):
                return
            name = self._qualified_method_name(node, name)

        line = node.start_point[0] + 1

        is_ambient = self._is_ambient_declaration(node)
        is_ts_private = False
        if type_name == "method" and node.parent is not None and node.parent.type == "method_definition":
            from .ts_private_members import has_ts_private_modifier

            is_ts_private = has_ts_private_modifier(node.parent, self.source)
        is_exported = (
            False
            if is_ts_private
            else (self._is_exported(node) or self._is_declaration_file or is_ambient)
        )

        d = Definition(name, type_name, self.file_path, line)
        d.is_exported = is_exported
        if is_ts_private:
            d.is_private_member = True
        if self._is_declaration_file or is_ambient:
            d.framework_signals.append("ambient declaration")
        if extra_signal:
            d.framework_signals.append(extra_signal)
        if is_exported and self._has_deprecated_jsdoc(node):
            d.framework_signals.append("deprecated export")
        if is_exported and declaration_has_public_api_tag(self.source, node):
            d.framework_signals.append("public api tag")
        if (
            type_name == "function"
            and d.is_exported
            and self._is_route_attachment_function(node)
        ):
            d.references = max(d.references, 1)
            d.framework_signals.append("route attachment export")
        self.defs.append(d)
        if type_name in {"function", "method"}:
            self._callable_sites[node.start_byte] = d

    def _is_route_attachment_function(self, name_node) -> bool:
        parameters, body = self._function_signature_and_body(name_node)
        if parameters is None or body is None:
            return False

        param_names = self._collect_parameter_names(parameters)
        if not param_names:
            return False

        for call_node in self._iter_nodes(body):
            if call_node.type != "call_expression":
                continue
            function_node = call_node.child_by_field_name("function")
            if function_node is None or function_node.type != "member_expression":
                continue
            object_node = function_node.child_by_field_name("object")
            property_node = function_node.child_by_field_name("property")
            if object_node is None or property_node is None:
                continue
            if self._get_text(object_node) not in param_names:
                continue
            if self._looks_like_route_registration_call(call_node, property_node):
                return True

        return False

    def _function_signature_and_body(self, name_node):
        declaration = name_node.parent
        while declaration:
            if declaration.type == "function_declaration":
                return (
                    declaration.child_by_field_name("parameters"),
                    declaration.child_by_field_name("body"),
                )
            if declaration.type == "variable_declarator":
                value_node = declaration.child_by_field_name("value")
                if value_node and value_node.type == "arrow_function":
                    parameters = value_node.child_by_field_name("parameters")
                    body = value_node.child_by_field_name("body")
                    if parameters is None:
                        for child in value_node.named_children:
                            if child is body:
                                break
                            if child.type in {
                                "identifier",
                                "required_parameter",
                                "formal_parameters",
                            }:
                                parameters = child
                                break
                    return parameters, body
                return None, None
            if declaration.type in {
                "program",
                "class_declaration",
                "method_definition",
            }:
                return None, None
            declaration = declaration.parent
        return None, None

    def _looks_like_route_registration_call(self, call_node, property_node) -> bool:
        method_name = self._get_text(property_node)
        if method_name not in _ROUTE_ATTACHMENT_METHODS:
            return False

        arguments = call_node.child_by_field_name("arguments")
        if arguments is None:
            return False
        args = list(arguments.named_children)
        if not args:
            return False

        first_arg = args[0]
        if first_arg.type == "string":
            route = self._string_literal_value(first_arg) or ""
            return route.startswith("/")

        first_name = self._get_text(first_arg).lower()
        if first_name in {"path", "route", "routepath", "url", "pattern"}:
            return len(args) >= 2

        return False

    def _collect_parameter_names(self, parameters_node) -> set[str]:
        names: set[str] = set()
        stack = [parameters_node]
        while stack:
            node = stack.pop()
            if node.type == "identifier":
                names.add(self._get_text(node))
                continue
            stack.extend(node.named_children)
        return names

    def _is_top_level(self, node) -> bool:
        current = node.parent
        while current:
            if current.type == "program":
                return True
            if current.type in (
                "export_statement",
                "lexical_declaration",
                "variable_declaration",
                "variable_declarator",
            ):
                current = current.parent
                continue
            return False
        return False

    def _containing_object_literal(self, node):
        current = node.parent
        while current:
            if current.type == "object":
                return current
            if current.type in {"class_body", "class_declaration", "program"}:
                return None
            current = current.parent
        return None

    def _is_bundler_plugin_object(self, object_node) -> bool:
        known = self._bundler_plugin_objects.get(object_node.id)
        if known is None:
            known = self._names_a_bundler_plugin(object_node)
            self._bundler_plugin_objects[object_node.id] = known
        return known

    def _names_a_bundler_plugin(self, object_node) -> bool:
        has_name = False
        has_hook = False

        for child in object_node.named_children:
            if child.type == "pair" and self._pair_has_string_name(child):
                has_name = True
            elif child.type == "method_definition":
                name_node = child.child_by_field_name("name")
                if (
                    name_node
                    and self._get_text(name_node) in _BUNDLER_PLUGIN_HOOK_METHODS
                ):
                    has_hook = True

            if has_name and has_hook:
                return True

        return False

    def _pair_has_string_name(self, pair_node) -> bool:
        if len(pair_node.named_children) < 2:
            return False

        key_node = pair_node.named_children[0]
        value_node = pair_node.named_children[1]
        if key_node.type not in {"property_identifier", "identifier", "string"}:
            return False

        raw_key = self._get_text(key_node)
        key = raw_key.strip("'\"")
        return key == "name" and value_node.type == "string"

    def _is_exported(self, node) -> bool:
        try:
            current = node.parent
            for _ in range(4):
                if current is None:
                    break
                if "export" in current.type:
                    return True
                # A function body is a scope boundary: a helper declared
                # inside an exported function is not exported itself.
                if current.type == "statement_block":
                    return False
                current = current.parent
        except Exception:
            pass
        return False

    def _is_ambient_declaration(self, node) -> bool:
        current = node.parent
        while current:
            if current.type == "ambient_declaration":
                return True
            if current.type == "program":
                return False
            current = current.parent
        return False

    def _unread_test_specifiers(self) -> set[int]:
        """Only mark unmentioned names when a called sibling keeps the import."""
        if (
            self.root_node.has_error
            or self._suffix not in {".ts", ".mts", ".cts", ".js", ".mjs", ".cjs"}
            or not Path(self.file_path).stem.endswith((".test", ".spec"))
            or b"\\u" in self.source
            or b"@jsx" in self.source
            or b"eval" in self.source
            or b"Function(" in self.source
            or (self._uses_jsx_parser and b"<" in self.source)
        ):
            return set()
        calls = {
            self._get_text(ref)
            for ref in self._refs_captures.get("ref", ())
            if ref.parent.type == "call_expression"
            and ref.parent.child_by_field_name("function") == ref
        }
        if not calls:
            return set()
        tokens = Counter(re.findall(rb"[a-zA-Z0-9_$]+", self.source))
        unread = set()
        for stmt in self.root_node.named_children:
            if stmt.type != "import_statement":
                continue
            names = self._local_value_specifiers(stmt)
            if any(self._get_text(node) in calls for node in names):
                unread.update(node.id for node in names if tokens[node.text] == 1)
        return unread

    def _local_value_specifiers(self, stmt: Node) -> list[Node]:
        source = stmt.child_by_field_name("source")
        if source is None or not self._get_text(source)[1:].startswith(("./", "../")):
            return []
        if any(child.type == "type" for child in stmt.children):
            return []
        names = []
        for node in self._iter_nodes(stmt):
            if node.type != "import_specifier":
                continue
            name = node.child_by_field_name("name")
            if name is None or name.type != "identifier" or len(node.children) != 1:
                continue
            names.append(name)
        return names

    def _scan_imports(self) -> None:
        c = self._imports_captures
        unread = self._unread_test_specifiers() if c.get("import_name") else set()

        for node in c.get("import_name", []):
            if self._is_aliased_import_original(node):
                continue
            name = self._get_text(node)
            line = node.start_point[0] + 1
            d = Definition(name, "import", self.file_path, line)
            if node.id in unread:
                d.confidence_factors.append("unread_named_test_import")
            self.defs.append(d)
            self.imports.append(
                {"name": name, "file": str(self.file_path), "line": line}
            )
        self._scan_aliased_imports()

    def _is_aliased_import_original(self, node) -> bool:
        parent = node.parent
        if parent is None or parent.type != "import_specifier":
            return False
        identifiers = [child for child in parent.children if child.type == "identifier"]
        return len(identifiers) >= 2 and identifiers[0] == node

    def _scan_aliased_imports(self) -> None:
        if not self.root_node:
            return
        for node in self._iter_nodes(self.root_node):
            if node.type != "import_specifier":
                continue
            identifiers = [
                child for child in node.children if child.type == "identifier"
            ]
            if len(identifiers) < 2:
                continue
            alias_node = identifiers[-1]
            name = self._get_text(alias_node)
            line = alias_node.start_point[0] + 1
            d = Definition(name, "import", self.file_path, line)
            self.defs.append(d)
            self.imports.append(
                {"name": name, "file": str(self.file_path), "line": line}
            )

    def _scan_raw_imports(self, sources, references) -> None:
        self.raw_imports: list[dict] = []
        self._raw_import_seen: set[tuple] = set()
        from .namespace_references import namespace_member_reads

        import_reads = (
            namespace_member_reads(
                self.root_node,
                self.source,
                include_named_imports=True,
                member_paths=True,
            )
            if sources.get("import_src")
            else {}
        )
        reexport_refs: dict[int, list[tuple[int, str]]] = {}
        import_bindings = self._import_binding_names()
        for node in references:
            parent = node.parent
            if parent is not None and parent.type == "export_specifier":
                clause = parent.parent
                statement = clause.parent if clause is not None else None
                if statement is not None and statement.type == "export_statement":
                    if (
                        self._get_text(node) in import_bindings
                        and statement.child_by_field_name("source") is not None
                    ):
                        continue
                    reexport_refs.setdefault(statement.id, []).append(
                        (node.start_byte, self._get_text(node))
                    )

        namespace_sources = {}
        for src_node in sources.get("import_src", []):
            source_path = self._get_text(src_node).strip("'\"")
            import_stmt = src_node.parent
            if import_stmt:
                names = self._extract_import_names_from_stmt(import_stmt)
                raw_import = {
                    "source": source_path,
                    "names": names,
                    "line": src_node.start_point[0] + 1,
                    "import_kind": "import",
                }
                if "?" in source_path:
                    # ``./page.js?raw`` is the text or address of the whole file.
                    raw_import["consume_all_exports"] = True
                if _statement_is_type_only(import_stmt):
                    raw_import["type_import"] = True
                clause = next(
                    (
                        child
                        for child in import_stmt.named_children
                        if child.type == "import_clause"
                    ),
                    None,
                )
                if clause is not None:
                    default = next(
                        (
                            child
                            for child in clause.named_children
                            if child.type == "identifier"
                        ),
                        None,
                    )
                    if default is not None:
                        raw_import["default_import"] = self._get_text(default)
                namespace_names = [name for name in names if name.startswith("* as ")]
                if namespace_names:
                    raw_import["namespace_members"] = True
                    namespace_reads = self._namespace_import_reads()
                    selected_names = [
                        name for name in names if name not in namespace_names
                    ]
                    # A mixed default + namespace import also consumes the
                    # default declaration, whose local name may differ.
                    if selected_names:
                        raw_import["consume_all_exports"] = True
                    for namespace_name in namespace_names:
                        local = namespace_name.split(" as ", 1)[1]
                        namespace_sources[local] = source_path
                        members = namespace_reads.get(local)
                        if members is None:
                            raw_import["consume_all_exports"] = True
                            if (
                                not selected_names
                                and len(namespace_names) == 1
                                and is_typescript_path(self.file_path)
                                and not any(
                                    child.type == "type"
                                    for child in import_stmt.children
                                )
                            ):
                                # An opaque runtime use sees only values; the
                                # names it reads (types included) stay requested.
                                raw_import["namespace_dotted_reads"] = sorted(
                                    self._dotted_reads(local)
                                )
                        else:
                            selected_names.extend(sorted(members))
                    raw_import["names"] = selected_names
                paths = []
                for name in names:
                    original, _, alias = name.partition(" as ")
                    local = alias or original
                    members = import_reads.get(local)
                    if original == "*":
                        if members is not None:
                            paths.extend(sorted(members))
                    else:
                        exported = (
                            "default"
                            if local == raw_import.get("default_import")
                            else original
                        )
                        if members:
                            paths.extend(
                                (exported, *member) for member in sorted(members)
                            )
                        else:
                            paths.append((exported,))
                if paths:
                    raw_import["export_paths"] = paths
                self.raw_imports.append(raw_import)

        for src_node in sources.get("export_src", []):
            source_path = self._get_text(src_node).strip("'\"")
            export_stmt = src_node.parent
            if export_stmt:
                names = self._extract_export_names_from_stmt(export_stmt)
                raw_import = {
                    "source": source_path,
                    "names": names,
                    "line": src_node.start_point[0] + 1,
                    "is_reexport": True,
                    "reexport_reference_names": [
                        name for _, name in sorted(reexport_refs.get(export_stmt.id, ()))
                    ],
                    "import_kind": "reexport",
                }
                if _statement_is_type_only(export_stmt):
                    raw_import["type_import"] = True
                self.raw_imports.append(raw_import)

        self._scan_dynamic_raw_imports()
        self._scan_jsdoc_raw_imports(namespace_sources)
        if any(
            statement.type == "export_statement"
            and statement.child_by_field_name("source") is None
            and any(child.type == "export_clause" for child in statement.named_children)
            for statement in self.root_node.named_children
        ):
            # Local export bindings may shadow same-named star exports. Their
            # identities are not represented by source re-export records.
            if not self.raw_imports:
                self.raw_imports.append({"source": "", "names": [], "line": 1})
            for raw_import in self.raw_imports:
                raw_import["opaque_local_exports"] = True

    def _dotted_reads(self, local: str) -> set[str]:
        """Every ``local.X`` in values, types and qualified names."""
        names: set[str] = set()
        for node in self._iter_nodes(self.root_node):
            if node.type in {"member_expression", "nested_identifier"}:
                head = node.child_by_field_name("object")
                tail = node.child_by_field_name("property")
            elif node.type == "nested_type_identifier":
                head = node.child_by_field_name("module")
                tail = node.child_by_field_name("name")
            elif node.type == "subscript_expression":
                head = node.child_by_field_name("object")
                tail = node.child_by_field_name("index")
                if tail is not None and tail.type == "string":
                    value = self._string_literal_value(tail)
                    if head is not None and self._get_text(head) == local and value:
                        names.add(value)
                continue
            else:
                continue
            if (
                head is not None
                and tail is not None
                and head.type == "identifier"
                and self._get_text(head) == local
            ):
                names.add(self._get_text(tail))
        return names

    def _namespace_import_reads(self):
        if self._namespace_reads is None:
            from .namespace_references import namespace_member_reads

            self._namespace_reads = namespace_member_reads(
                self.root_node,
                self.source,
                shadowed_properties=self._shadowed_namespace_properties,
                local_value_reads=self._local_value_reads,
            )
        return self._namespace_reads

    def _module_export_name(self, node) -> str:
        # ModuleExportName accepts quoted identifiers. Preserve arbitrary
        # strings that would collide with the graph's "*" or " as " syntax.
        if node.type == "string":
            name = string_literal_value(self.source, node)
            if name and name.replace("$", "_").isidentifier():
                return name
        return self._get_text(node)

    def _extract_import_names_from_stmt(self, import_stmt) -> list[str]:
        names = []
        for child in import_stmt.children:
            if child.type == "import_clause":
                for clause_child in child.children:
                    if clause_child.type == "named_imports":
                        for spec in clause_child.children:
                            if spec.type == "import_specifier":
                                name_node = spec.child_by_field_name("name")
                                alias_node = spec.child_by_field_name("alias")
                                if name_node:
                                    name_text = self._module_export_name(name_node)
                                    if alias_node:
                                        alias_text = self._module_export_name(alias_node)
                                        names.append(f"{name_text} as {alias_text}")
                                    else:
                                        names.append(name_text)
                    elif clause_child.type == "identifier":
                        names.append(self._get_text(clause_child))
                    elif clause_child.type == "namespace_import":
                        alias_node = next(
                            (
                                ns_child
                                for ns_child in clause_child.children
                                if ns_child.type == "identifier"
                            ),
                            None,
                        )
                        if alias_node is not None:
                            names.append(f"* as {self._get_text(alias_node)}")
                        else:
                            names.append("*")
        return names

    def _extract_export_names_from_stmt(self, export_stmt) -> list[str]:
        names = []
        for child in export_stmt.children:
            if child.type == "namespace_export":
                alias = next(
                    (
                        node
                        for node in child.named_children
                        if node.type == "identifier"
                    ),
                    None,
                )
                if alias is not None:
                    names.append(f"* as {self._get_text(alias)}")
            elif child.type == "export_clause":
                for spec in child.children:
                    if spec.type == "export_specifier":
                        name_node = spec.child_by_field_name("name")
                        alias_node = spec.child_by_field_name("alias")
                        if name_node:
                            name_text = self._module_export_name(name_node)
                            if alias_node:
                                alias_text = self._module_export_name(alias_node)
                                names.append(f"{name_text} as {alias_text}")
                            else:
                                names.append(name_text)
            elif child.type == "*":
                next_sib = child.next_named_sibling
                if next_sib and next_sib.type == "identifier":
                    names.append(f"* as {self._get_text(next_sib)}")
                else:
                    names.append("*")
        return names if names else ["*"]

    def _iter_nodes(self, root_node):
        stack = [root_node]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))

    def _string_literal_value(self, node) -> str | None:
        if node is None or node.type != "string":
            return None
        return self._get_text(node).strip("'\"")

    def _append_raw_import(
        self,
        source_path: str,
        line: int,
        consume_all_exports: bool = False,
        *,
        names: list[str] | None = None,
        type_only: bool = False,
        call_node=None,
        import_kind: str | None = None,
    ) -> None:
        import_names = ["*"] if names is None else list(names)
        key = (
            source_path,
            line,
            consume_all_exports,
            tuple(import_names),
            type_only,
        )
        if key in self._raw_import_seen:
            return
        self._raw_import_seen.add(key)
        raw_import = {
            "source": source_path,
            "names": import_names,
            "line": line,
        }
        if consume_all_exports:
            raw_import["consume_all_exports"] = True
        if type_only:
            raw_import["type_only"] = True
        if import_kind is not None and call_node is not None and not type_only:
            # Only a literal module request is a load that can fail or form a
            # load-time edge; globs, path joins and resolve calls are not.
            raw_import["import_kind"] = import_kind
            if _inside_try_block(call_node):
                raw_import["guarded_import"] = True
            if _inside_function(call_node):
                raw_import["deferred_import"] = True
        self.raw_imports.append(raw_import)

    @staticmethod
    def _jsdoc_balanced_ranges(
        comment: str, opening_brace: int, *, stop_at_tag: bool = False
    ) -> tuple[int, list[tuple[int, int]]] | None:
        """Return a balanced type/link end and its unquoted content ranges."""
        depth = 0
        quote: str | None = None
        escaped = False
        range_start: int | None = None
        ranges: list[tuple[int, int]] = []
        template_expression_depths: list[int] = []
        cursor = opening_brace

        while cursor < len(comment):
            char = comment[cursor]
            if escaped:
                escaped = False
                cursor += 1
                continue
            if quote is not None:
                if char == "\\":
                    escaped = True
                elif (
                    quote == "`"
                    and char == "$"
                    and cursor + 1 < len(comment)
                    and comment[cursor + 1] == "{"
                ):
                    depth += 1
                    template_expression_depths.append(depth)
                    quote = None
                    range_start = cursor + 2
                    cursor += 2
                    continue
                elif char == quote:
                    quote = None
                    if depth:
                        range_start = cursor + 1
                cursor += 1
                continue
            if (
                stop_at_tag
                and cursor > opening_brace
                and char == "@"
                and _JSDOC_TAG_RE.match(comment, cursor) is not None
            ):
                return None
            if depth and char in {"'", '"', "`"}:
                if range_start is not None and range_start < cursor:
                    ranges.append((range_start, cursor))
                range_start = None
                quote = char
                cursor += 1
                continue
            if char == "{":
                if depth == 0:
                    range_start = cursor + 1
                depth += 1
                cursor += 1
                continue
            if char != "}" or not depth:
                cursor += 1
                continue
            if template_expression_depths and depth == template_expression_depths[-1]:
                if range_start is not None and range_start < cursor:
                    ranges.append((range_start, cursor))
                template_expression_depths.pop()
                depth -= 1
                quote = "`"
                range_start = None
                cursor += 1
                continue
            depth -= 1
            if depth:
                cursor += 1
                continue
            if range_start is not None and range_start < cursor:
                ranges.append((range_start, cursor))
            return cursor + 1, ranges
        if quote == "`":
            return -1, []
        return None

    @classmethod
    def _jsdoc_tags_and_type_ranges(
        cls, comment: str, *, original_comment: str | None = None
    ):
        """Parse JSDoc tags once, skipping tokens inside types and links."""
        tags = []
        type_ranges: list[tuple[int, int]] = []
        search_position = 0
        seen_typedef = False
        original_comment = original_comment or comment
        newline_offsets = [match.start() for match in re.finditer("\n", comment)]
        all_tags = list(_JSDOC_TAG_RE.finditer(comment))
        links = list(_JSDOC_LINK_TAG_RE.finditer(comment))
        tag_index = 0
        link_index = 0

        while search_position < len(comment):
            while (
                tag_index < len(all_tags)
                and all_tags[tag_index].start("tag") < search_position
            ):
                tag_index += 1
            while (
                link_index < len(links) and links[link_index].start() < search_position
            ):
                link_index += 1
            tag = all_tags[tag_index] if tag_index < len(all_tags) else None
            link = links[link_index] if link_index < len(links) else None
            if link is not None and (tag is None or link.start() < tag.start("tag")):
                balanced_link = cls._jsdoc_balanced_ranges(comment, link.start())
                if balanced_link is None:
                    break
                if balanced_link[0] < 0:
                    break
                search_position = balanced_link[0]
                link_index += 1
                continue
            if tag is None:
                break

            tag_index += 1
            tags.append(tag)
            tag_name = tag.group("tag")
            tag_end = tag.end("tag")
            if tag_name == "@typedef":
                seen_typedef = True
            if _JSDOC_TYPE_TAG_RE.fullmatch(tag_name) is None:
                search_position = tag_end
                continue
            if tag_name in {"@prop", "@property"} and not seen_typedef:
                search_position = tag_end
                continue

            position = tag_end
            while position < len(comment) and comment[position].isspace():
                position += 1
            if (
                tag_name in _JSDOC_NAME_FIRST_TYPE_TAGS
                and position < len(comment)
                and comment[position] != "{"
            ):
                name_match = _JSDOC_NAME_BEFORE_TYPE_RE.match(comment, position)
                if name_match is None:
                    search_position = tag_end
                    continue
                position = name_match.end()
                while position < len(comment) and comment[position].isspace():
                    position += 1
            if position >= len(comment) or comment[position] != "{":
                search_position = tag_end
                continue
            newline_index = bisect_right(newline_offsets, position)
            line_end = (
                newline_offsets[newline_index]
                if newline_index < len(newline_offsets)
                else len(comment)
            )
            if not comment[position + 1 : line_end].strip():
                next_line_start = line_end + 1
                next_line_end = (
                    newline_offsets[newline_index + 1]
                    if newline_index + 1 < len(newline_offsets)
                    else len(comment)
                )
                next_line = original_comment[next_line_start:next_line_end]
                if re.match(r"[^\S\r\n]*\*", next_line):
                    search_position = tag_end
                    continue

            balanced_type = cls._jsdoc_balanced_ranges(
                comment, position, stop_at_tag=True
            )
            if balanced_type is None:
                search_position = tag_end
                continue
            if balanced_type[0] < 0:
                break
            type_end, unquoted_ranges = balanced_type
            type_ranges.extend(unquoted_ranges)
            search_position = type_end

        return tags, type_ranges

    @staticmethod
    def _parse_jsdoc_import_tag_clause(
        clause: str, *, original_clause: str | None = None
    ) -> tuple[list[str], bool] | None:
        """Return imported names and whether the clause consumes the namespace."""
        clause = clause.strip()
        names: list[str] = []
        if not clause.startswith(("{", "*")):
            if "," not in clause:
                if _JSDOC_IDENTIFIER_RE.fullmatch(clause) is None:
                    return None
                return ["default"], False
            default_name, remainder = clause.split(",", 1)
            if _JSDOC_IDENTIFIER_RE.fullmatch(default_name.strip()) is None:
                return None
            default_identifier = re.match(r"[A-Za-z_$][\w$]*", clause)
            if default_identifier is None:
                return None
            remainder_start = clause.index(",") + 1
            while remainder_start < len(clause) and clause[remainder_start].isspace():
                remainder_start += 1
            if (
                original_clause is not None
                and "*" in original_clause[default_identifier.end() : remainder_start]
            ):
                return None
            names.append("default")
            clause = remainder.strip()

        if clause.startswith("*"):
            namespace = re.fullmatch(r"\*\s+as\s+[A-Za-z_$][\w$]*", clause)
            return (names, True) if namespace is not None else None
        if not (clause.startswith("{") and clause.endswith("}")):
            return None

        contents = clause[1:-1].strip()
        if not contents:
            return names, False
        raw_names = contents.split(",")
        if raw_names[-1].strip() == "":
            raw_names.pop()
        for raw_name in raw_names:
            imported_name = raw_name.strip()
            specifier = re.fullmatch(
                r"(?:type\s+)?(?P<name>[A-Za-z_$][\w$]*)"
                r"(?:\s+as\s+[A-Za-z_$][\w$]*)?",
                imported_name,
            )
            if specifier is None:
                return None
            names.append(specifier.group("name"))
        return names, False

    def _jsdoc_namespace_owner(self, node, text, tags):
        # Only a module-level annotation has the same scope as the import.
        if node.parent != self.root_node or node.next_named_sibling is None:
            return False
        line_start = self.source.rfind(b"\n", 0, node.start_byte) + 1
        if self.source[line_start : node.start_byte].strip() or "```" in text:
            return False
        for tag in tags:
            if tag.group("tag") in {"@example", "@template", "@import"}:
                return False
            start = tag.start("tag")
            if text[max(3, text.rfind("\n", 0, start) + 1) : start].strip():
                return False
        declaration = node.next_named_sibling
        if declaration.type == "export_statement":
            declaration = declaration.child_by_field_name("declaration")
        return declaration is not None and declaration.type in {
            "lexical_declaration",
            "variable_declaration",
            "function_declaration",
        }

    def _jsdoc_namespace_types(self, node, text, ranges, offsets, sources):
        for start, end in ranges:
            for match in _JSDOC_NAMESPACE_TYPE_RE.finditer(text[start:end]):
                local, member = match.groups()
                source = sources.get(local)
                if source:
                    line = (
                        node.start_point[0]
                        + 1
                        + bisect_right(offsets, start + match.start(1))
                    )
                    self._append_raw_import(
                        source, line, names=[member], type_only=True
                    )
                    self.refs.append((local, self.file_path))

    def _scan_jsdoc_raw_imports(self, namespace_sources=None) -> None:
        if self._suffix not in _JSDOC_EXTENSIONS or not self.root_node:
            return

        for node in self._iter_nodes(self.root_node):
            if node.type != "comment":
                continue
            comment = self._get_text(node)
            if not comment.startswith("/**"):
                continue

            # Preserve offsets while removing the decorative `*` margin so an
            # official multiline `@import { ... } from ...` tag can be parsed.
            normalized_comment = re.sub(
                r"(?m)^(?P<indent>[^\S\r\n]*)\*(?P<space>[^\S\r\n]?)",
                lambda match: " " * len(match.group(0)),
                comment,
            )
            tags, type_ranges = self._jsdoc_tags_and_type_ranges(
                normalized_comment, original_comment=comment
            )
            range_index = 0
            newline_offsets = [match.start() for match in re.finditer("\n", comment)]
            if (
                namespace_sources
                and type_ranges
                and self._jsdoc_namespace_owner(node, normalized_comment, tags)
            ):
                self._jsdoc_namespace_types(
                    node,
                    normalized_comment,
                    type_ranges,
                    newline_offsets,
                    namespace_sources,
                )
            for match in _JSDOC_IMPORT_TYPE_RE.finditer(normalized_comment):
                while (
                    range_index < len(type_ranges)
                    and type_ranges[range_index][1] <= match.start()
                ):
                    range_index += 1
                if (
                    range_index >= len(type_ranges)
                    or not type_ranges[range_index][0]
                    <= match.start("keyword")
                    < type_ranges[range_index][1]
                ):
                    continue
                member_name = match.group("dot_name") or match.group("bracket_name")
                line = (
                    node.start_point[0]
                    + bisect_right(newline_offsets, match.start("keyword"))
                    + 1
                )
                self._append_raw_import(
                    match.group("source"),
                    line,
                    consume_all_exports=member_name is None,
                    names=[member_name] if member_name else [],
                    type_only=True,
                )

            for tag in tags:
                if tag.group("tag") != "@import":
                    continue
                match = _JSDOC_IMPORT_TAG_BODY_RE.match(
                    normalized_comment, tag.end("tag")
                )
                if match is None:
                    continue
                group_name = "compound" if match.group("compound") else "default"
                clause = match.group(group_name)
                clause_start, clause_end = match.span(group_name)
                parsed_clause = self._parse_jsdoc_import_tag_clause(
                    clause,
                    original_clause=comment[clause_start:clause_end],
                )
                if parsed_clause is None:
                    continue
                names, consume_all_exports = parsed_clause
                line = (
                    node.start_point[0]
                    + bisect_right(newline_offsets, tag.start("tag"))
                    + 1
                )
                self._append_raw_import(
                    match.group("source"),
                    line,
                    consume_all_exports=consume_all_exports,
                    names=names,
                    type_only=True,
                )

    def _relative_source_for_match(self, matched_path: str) -> str:
        relative = os.path.relpath(matched_path, os.path.dirname(self.file_path))
        normalized = relative.replace(os.sep, "/")
        if normalized.startswith("."):
            return normalized
        return f"./{normalized}"

    def _string_sources_from_node(self, node) -> list[str]:
        if node is None:
            return []
        if node.type == "string":
            value = self._string_literal_value(node)
            return [value] if value else []
        if node.type == "array":
            sources: list[str] = []
            for child in node.named_children:
                value = self._string_literal_value(child)
                if value:
                    sources.append(value)
            return sources
        if node.type == "call_expression":
            return self._module_directory_join_sources(node)
        return []

    def _module_directory_join_sources(self, node) -> list[str]:
        from .file_references import path_module_bindings, static_path_join

        if self._path_bindings is None:
            self._path_bindings = path_module_bindings(self.source, self.root_node)
        namespaces, functions = self._path_bindings
        if not namespaces and not functions:
            return []
        joined = static_path_join(self.source, node, namespaces, functions)
        if joined is None or not joined[0] or not joined[1]:
            return []
        relative = posixpath.normpath("/".join(joined[1]))
        if relative.startswith("."):
            return [relative]
        return ["./" + relative]

    def _has_bounded_vite_patterns(
        self, node, patterns: list[str], options, *, has_root_pattern: bool
    ) -> bool:
        literals = node.named_children if node.type == "array" else [node]
        literal_nodes = [child for child in literals if child.type != "comment"]
        if len(literal_nodes) != len(patterns) or any(
            child.type != "string" for child in literal_nodes
        ):
            return False
        for pattern in patterns:
            relative = pattern.removeprefix("!")
            prefix_length = 2 if relative.startswith("./") else 1
            if (
                not relative.startswith(("./", "/"))
                or any(
                    part in {"", ".", ".."}
                    for part in relative[prefix_length:].split("/")
                )
                or re.search(r"[\\{}\[\]()+!?]", relative)
            ):
                return False
        if options is None:
            return True
        if options.type != "object":
            return False
        option_names = {"eager"} if has_root_pattern else {"eager", "import", "query"}
        for child in options.named_children:
            if child.type == "comment":
                continue
            key = child.child_by_field_name("key") if child.type == "pair" else None
            if key is None or self._get_text(key).strip("'\"") not in option_names:
                return False
        return True

    def _glob_import_sources(self, node, options) -> list[str]:
        patterns = self._string_sources_from_node(node)
        positive_patterns = [
            pattern for pattern in patterns if not pattern.startswith("!")
        ]
        negative_patterns = [
            pattern[1:] for pattern in patterns if pattern.startswith("!")
        ]
        base_dir = os.path.dirname(self.file_path)
        has_root_pattern = any(
            pattern.removeprefix("!").startswith("/") for pattern in patterns
        )
        bounded = (bool(negative_patterns) or has_root_pattern) and (
            self._has_bounded_vite_patterns(
                node, patterns, options, has_root_pattern=has_root_pattern
            )
        )
        vite_root = None
        if bounded and has_root_pattern and self._project_root is not None:
            from .vite_globs import vite_root_for_script

            vite_root = vite_root_for_script(
                Path(self.file_path).resolve(), Path(self._project_root).resolve()
            )
        use_exclusions = (
            bounded
            and bool(negative_patterns)
            and (not has_root_pattern or vite_root is not None)
        )

        def matches(pattern, *, lexical):
            directory = base_dir
            if vite_root is not None and pattern.startswith("/"):
                directory = str(vite_root)
                pattern = "." + pattern
            return safe_glob_paths(
                directory,
                pattern,
                allowed_suffixes=_RAW_IMPORT_FILE_EXTENSIONS,
                preserve_lexical_paths=lexical,
            )

        excluded = set()
        if use_exclusions:
            excluded = {
                match
                for pattern in negative_patterns
                for match in matches(pattern, lexical=True)
            }
        real_matches = (
            os.path.realpath(match)
            for pattern in positive_patterns
            for match in matches(pattern, lexical=use_exclusions)
            if match not in excluded
        )
        # Vite does not import the module containing the glob itself.
        importer = os.path.realpath(self.file_path) if vite_root is not None else None
        return [
            self._relative_source_for_match(match)
            for match in real_matches
            if match != importer
        ]

    def _scan_dynamic_raw_imports(self) -> None:
        if not self.root_node:
            return

        for node in self._iter_nodes(self.root_node):
            if node.type == "lookup_type" and len(node.named_children) == 2:
                query, literal = node.named_children
                if (
                    query.type == "type_query"
                    and len(query.named_children) == 1
                    and query.named_children[0].type == "identifier"
                    and self._get_text(query.named_children[0]) == "import"
                    and literal.type == "literal_type"
                    and len(literal.named_children) == 1
                    and literal.named_children[0].type == "string"
                    and self.source[
                        query.named_children[0].end_byte : literal.start_byte
                    ].strip()
                    == b"("
                    and self.source[literal.end_byte : node.end_byte].strip() == b")"
                ):
                    path = self._string_literal_value(literal.named_children[0])
                    if path:
                        self._append_raw_import(
                            path,
                            node.start_point[0] + 1,
                            consume_all_exports=True,
                            type_only=True,
                        )
            if node.type != "call_expression":
                continue

            function_node = node.child_by_field_name("function")
            arguments_node = node.child_by_field_name("arguments")
            if function_node is None or arguments_node is None:
                continue
            # ``import(/* webpackChunkName: "x" */ "./x")``: a leading magic
            # comment is a named node, not the specifier.
            first_arg = first_call_argument(arguments_node)
            if first_arg is None:
                continue
            line = node.start_point[0] + 1

            if function_node.type == "import":
                parent = node.parent
                type_only = False
                while parent is not None and parent.type not in {
                    "program",
                    "statement_block",
                }:
                    if parent.type == "type_query":
                        type_only = True
                        break
                    parent = parent.parent
                literal = first_arg.type == "string" and not _inside_type_context(
                    node
                )
                found = self._string_sources_from_node(first_arg)
                for source_path in found:
                    self._append_raw_import(
                        source_path,
                        line,
                        consume_all_exports=True,
                        type_only=type_only,
                        call_node=node if literal else None,
                        import_kind="dynamic",
                    )
                if not found:
                    self._append_pattern_import(first_arg, line)
                continue

            if (
                function_node.type == "identifier"
                and self._get_text(function_node) == "require"
            ):
                literal = first_arg.type == "string"
                found = self._string_sources_from_node(first_arg)
                for source_path in found:
                    self._append_raw_import(
                        source_path,
                        line,
                        consume_all_exports=True,
                        call_node=node if literal else None,
                        import_kind="require",
                    )
                if not found:
                    self._append_pattern_import(first_arg, line)
                continue

            if function_node.type != "member_expression":
                continue

            object_node = function_node.child_by_field_name("object")
            property_node = function_node.child_by_field_name("property")
            if object_node is None or property_node is None:
                continue

            property_name = self._get_text(property_node)

            if (
                object_node.type == "identifier"
                and self._get_text(object_node) == "require"
                and property_name in {"context", "resolve"}
            ):
                if property_name == "context":
                    self._append_context_import(arguments_node, line)
                    continue
                for source_path in self._string_sources_from_node(first_arg):
                    self._append_raw_import(source_path, line, consume_all_exports=True)
                continue

            if object_node.type != "meta_property":
                continue
            if self._get_text(object_node) != "import.meta":
                continue

            if property_name == "resolve":
                for source_path in self._string_sources_from_node(first_arg):
                    self._append_raw_import(source_path, line, consume_all_exports=True)
                continue

            if property_name in _DYNAMIC_GLOB_METHODS:
                options = first_arg.next_named_sibling
                while options is not None and options.type == "comment":
                    options = options.next_named_sibling
                found = self._glob_import_sources(first_arg, options)
                for source_path in found:
                    self._append_raw_import(source_path, line, consume_all_exports=True)
                self._append_glob_patterns(first_arg, options, line, bool(found))

    def _append_glob_patterns(self, node, options, line: int, found: bool) -> None:
        from skylos.deadcode.component_imports import COMPONENT_SUFFIXES

        patterns = self._string_sources_from_node(node)
        excludes = [value[1:] for value in patterns if value.startswith("!")]
        for pattern in patterns:
            if pattern.startswith("!"):
                continue
            # The file glob above only enumerates JS and TS. Components are
            # discovered separately and carry their own script imports.
            if pattern.endswith(tuple(COMPONENT_SUFFIXES)):
                if options is not None and re.search(
                    r"""\bquery['"]?\s*:\s*['"]\?(?:raw|url)\b""", self._get_text(options)
                ):
                    continue
            elif found or pattern.startswith("./"):
                continue
            self._append_pattern(
                {"pattern": pattern, "is_glob": True, "glob_excludes": excludes}, line
            )

    def _append_pattern_import(self, node, line: int) -> None:
        """``import(`./pages/${name}.js`)``: the analyzer finds the files."""
        from .computed_names import ModulePatterns

        if self._module_patterns is None:
            self._module_patterns = ModulePatterns(self.source, self.root_node)
        pattern = self._module_patterns.pattern(node)
        if pattern is not None:
            self._append_pattern({"pattern": pattern}, line)

    def _append_context_import(self, arguments_node, line: int) -> None:
        from .computed_names import context_pattern

        found = context_pattern(self.source, call_arguments(arguments_node))
        if found is not None:
            self._append_pattern({**found, "is_glob": True}, line)

    def _append_pattern(self, found: dict, line: int) -> None:
        entry = {"source": found["pattern"], "names": ["*"], "line": line}
        self.raw_imports.append({**entry, "consume_all_exports": True, **found})

    def _build_call_graph(self) -> None:
        self.call_pairs: list[tuple[str, str]] = []
        name_to_def: dict[str, Definition] = {}
        for definition in self.defs:
            name_to_def[definition.name] = definition
            name_to_def.setdefault(definition.simple_name, definition)

        for tag in ("func_def", "var_def", "method_prop_def"):
            for site in self._defs_captures.get(tag, ()):
                owner = site.parent
                if owner is None:
                    continue
                if tag == "var_def":
                    owner = owner.child_by_field_name("value")
                    if owner is None or owner.type != "arrow_function":
                        continue
                body = owner.child_by_field_name("body")
                if body is None:
                    continue

                # The caller's declaration is known exactly, even when several
                # callbacks have the same spelling and line. A skipped method
                # still contributes its raw pair but owns no definition edge.
                caller = self._callable_sites.get(site.start_byte)
                name = self._get_text(site)
                if tag == "method_prop_def":
                    name = self._qualified_method_name(site, name)
                for target_name in self._calls_in_body(body):
                    self.call_pairs.append((name, target_name))
                    callee = name_to_def.get(target_name)
                    if (
                        caller is not None
                        and callee is not None
                        and caller is not callee
                    ):
                        caller.calls.add(callee.name)
                        callee.called_by.add(caller.name)

    def _calls_in_body(self, body_node):
        stack = [body_node]
        while stack:
            node = stack.pop()
            if node.type == "call_expression":
                func = node.child_by_field_name("function")
                if func:
                    if func.type == "identifier":
                        yield self._get_text(func)
                    elif func.type == "member_expression":
                        prop = func.child_by_field_name("property")
                        obj = func.child_by_field_name("object")
                        if prop:
                            if obj and self._get_text(obj) == "this":
                                class_name = self._find_containing_class(node)
                                if class_name:
                                    yield f"{class_name}.{self._get_text(prop)}"
                            yield self._get_text(prop)
            for child in node.children:
                stack.append(child)
