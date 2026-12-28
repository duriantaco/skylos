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
    has_public_api_tag,
    leading_comment_tags,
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
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_JSX_ELEMENT_TYPES = frozenset(
    {"jsx_element", "jsx_self_closing_element", "jsx_fragment", "jsx_opening_element"}
)
_CLASS_DECLARATION_TYPES = frozenset(
    {"class_declaration", "abstract_class_declaration", "class"}
)
_CALLABLE_VAR_VALUES = frozenset(
    {"arrow_function", "function_expression", "generator_function"}
)
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_URL_GLOBAL_OWNERS = frozenset({"globalThis", "window", "self"})
_WORKER_CONSTRUCTORS = frozenset({"Worker", "SharedWorker"})
_WORKLET_OWNERS = frozenset(
    {"audioWorklet", "paintWorklet", "layoutWorklet", "animationWorklet"}
)
_ZERO_NUMBER_RE = re.compile(r"^0+(?:\.0*)?$")
_MAX_QUALIFIED_DEPTH = 16
_CALL_CALLEE_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_CONST_SCOPE_NODES = frozenset(
    {
        "program",
        "statement_block",
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "switch_body",
    }
)
_SUBSCRIPT_REFS_PATTERN = "(subscript_expression) @subscript"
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
(import_require_clause source: (string) @import_require_src)
(export_statement source: (string) @export_src)
"""
_EXPORT_SPECIFIER_REFS_PATTERN = "(export_specifier name: (identifier) @ref)"

_DEFS_PATTERN = """
(function_declaration name: (identifier) @func_def)
(generator_function_declaration name: (identifier) @func_def)
(class_declaration name: (type_identifier) @class_def)
(abstract_class_declaration name: (type_identifier) @class_def)
(interface_declaration name: (type_identifier) @iface_def)
(enum_declaration name: (identifier) @enum_def)
(type_alias_declaration name: (type_identifier) @type_def)
(internal_module name: (identifier) @ns_def)
(decorator) @decorator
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
(for_statement condition: (identifier) @ref)
(expression_statement (identifier) @ref)
(for_in_statement left: (identifier) @ref)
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
_REFS_FIELD_DEF_PATTERN = "(field_definition value: (identifier) @ref)"

_REFS_JSX_PATTERN = """
(jsx_expression (identifier) @ref)
(jsx_opening_element name: (identifier) @ref (#match? @ref "^[_$A-Z]"))
(jsx_self_closing_element name: (identifier) @ref (#match? @ref "^[_$A-Z]"))
"""

_IMPORTS_PATTERN = """
(import_clause (named_imports (import_specifier name: (identifier) @import_name)))
(import_clause (identifier) @import_name)
(import_clause (namespace_import (identifier) @import_name))
(import_require_clause (identifier) @import_name)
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


def _unwrap_parens(node):
    current = node
    while current is not None and current.type == "parenthesized_expression":
        current = next(
            (child for child in current.named_children if child.type != "comment"),
            None,
        )
    return current


def _is_zero_literal(node, source: bytes) -> bool:
    raw = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    return raw in {"0", "0n", "0x0", "0X0", "0b0", "0B0", "0o0", "0O0"} or bool(
        _ZERO_NUMBER_RE.match(raw)
    )


def _static_bool_leaf(node, source: bytes) -> bool | None:
    if node.type == "true":
        return True
    if node.type == "false":
        return False
    if node.type == "number":
        return False if _is_zero_literal(node, source) else None
    return None


def static_bool_condition(node, source: bytes) -> bool | None:
    """Evaluate a literal boolean condition, returning None for dynamic expressions."""
    current = node
    negated = False
    while current is not None:
        if current.type == "parenthesized_expression":
            current = _unwrap_parens(current)
            continue
        if current.type == "unary_expression":
            op = current.child_by_field_name("operator")
            if op is None or source[op.start_byte : op.end_byte] != b"!":
                return None
            negated = not negated
            current = current.child_by_field_name("argument")
            continue
        leaf = _static_bool_leaf(current, source)
        return None if leaf is None else (not leaf if negated else leaf)
    return None


def dead_branch_node(node, source: bytes):
    """Return the statically unreachable branch of an if/while statement, if any."""
    if node.type == "if_statement":
        value = static_bool_condition(node.child_by_field_name("condition"), source)
        if value is False:
            return node.child_by_field_name("consequence")
        if value is True:
            return node.child_by_field_name("alternative")
    elif node.type == "while_statement":
        value = static_bool_condition(node.child_by_field_name("condition"), source)
        if value is False:
            return node.child_by_field_name("body")
    return None


def _decorator_target_class(decorator_node):
    parent = decorator_node.parent
    if parent is None:
        return None
    if parent.type in {"class_declaration", "abstract_class_declaration"}:
        return parent
    if parent.type == "export_statement":
        declaration = parent.child_by_field_name("declaration")
        if declaration is not None and declaration.type in {
            "class_declaration",
            "abstract_class_declaration",
        }:
            return declaration
    return None


def _method_decorators(method_node):
    sibling = method_node.prev_named_sibling
    while sibling is not None:
        if sibling.type == "comment":
            sibling = sibling.prev_named_sibling
            continue
        if sibling.type != "decorator":
            break
        yield sibling
        sibling = sibling.prev_named_sibling


def _method_has_decorator(method_node) -> bool:
    return any(_method_decorators(method_node))


def _is_static_number_literal(node) -> bool:
    current = _unwrap_parens(node)
    if current is None:
        return False
    if current.type == "number":
        return True
    if current.type == "unary_expression":
        op = current.child_by_field_name("operator")
        arg = current.child_by_field_name("argument")
        return (
            op is not None
            and op.type in {"+", "-"}
            and arg is not None
            and arg.type == "number"
        )
    return False


def _unwrap_expr_wrappers(node):
    current = node
    while current is not None and current.type in _CALL_CALLEE_WRAPPERS:
        current = next(
            (
                child
                for child in current.named_children
                if child.type
                not in {
                    "comment",
                    "type_identifier",
                    "predefined_type",
                    "type_arguments",
                }
            ),
            None,
        )
    return current


def _unescape_static_literal(raw: str) -> str:
    if "\\" not in raw:
        return raw
    from .build_configs import _js_unescape

    return _js_unescape(raw.replace("\r\n", "\n"))


def _pattern_bound_identifiers(pattern):
    if pattern is None:
        return
    stack = [pattern]
    while stack:
        current = stack.pop()
        if current.type in {"identifier", "shorthand_property_identifier_pattern"}:
            yield current
        elif current.type in {
            "pair_pattern",
            "assignment_pattern",
            "object_assignment_pattern",
        }:
            value = current.child_by_field_name("value") or current.child_by_field_name(
                "left"
            )
            if value is not None:
                stack.append(value)
        elif current.type in {"required_parameter", "optional_parameter"}:
            value = current.child_by_field_name("pattern")
            if value is not None:
                stack.append(value)
        elif current.type in {
            "formal_parameters",
            "array_pattern",
            "object_pattern",
            "rest_pattern",
        }:
            stack.extend(reversed(current.named_children))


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
        self._binding_reads = None
        self._shadowed_namespace_properties: set[int] = set()
        self._local_value_reads: set[int] = set()
        self._member_chain_cache: dict[int, tuple[int, str | None]] = {}
        self._type_chain_cache: dict[int, tuple[int, str | None]] = {}
        self._const_string_scopes: dict[int, dict[str, str | None]] | None = None
        self._local_namespace_names: set[str] = set()
        self._self_ref_index: (
            dict[str, tuple[tuple[int, ...], tuple[int, ...]]] | None
        ) = None
        self._bundler_plugin_objects: dict[int, bool] = {}
        self._dependency_bindings: set[str] | None = None
        self._path_bindings: tuple[set[str], set[str]] | None = None
        self._module_patterns = None
        self._class_bases: dict[str, str] | None = None
        self._import_bindings: tuple[set[str], set[str], set[str]] | None = None
        self._import_origins: dict[str, str] | None = None
        self._init_definition_indexes()

        self._suffix = Path(str(file_path)).suffix.lower()
        self._uses_jsx_parser = self._suffix in _JSX_EXTENSIONS
        self._is_declaration_file = str(file_path).lower().endswith(
            _DECLARATION_SUFFIXES
        )
        self._init_parse_tree(source_bytes)

    def _init_definition_indexes(self) -> None:
        self._top_level_defs: dict[str, list[Definition]] = {}
        self._class_methods: dict[str, list[Definition]] = {}
        self._class_names: set[str] = set()
        self._suppressed_export_ref_ids: set[int] = set()
        self._default_exported_names: set[str] = set()
        self._dead_branch_import_refs: set[str] = set()
        self._dead_branch_spans: tuple[tuple[int, ...], tuple[int, ...]] | None = None
        self._local_binding_scopes: dict[int, set[str]] | None = None
        self._non_object_scopes: dict[int, dict[str, bool]] | None = None
        self._require_shadow_scopes: dict[int, bool] | None = None
        self._require_provenance = None
        self._url_binding_context = None
        self._computed_callable_index = None

    def _init_parse_tree(self, source_bytes: bytes) -> None:
        if self._uses_jsx_parser and TSX_LANG:
            self.lang: Language | None = TSX_LANG
        else:
            self.lang = TS_LANG

        if self.lang:
            self.parser = _get_parser(self.lang)
            self.tree = parse_typescript_source(
                self.parser,
                source_bytes,
                file_path=str(self.file_path),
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
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "type_alias_declaration",
        "interface_declaration",
        "enum_declaration",
        "internal_module",
        "variable_declarator",
        "method_definition",
    }

    @staticmethod
    def _index_spans(
        spans: list[tuple[int, int]],
    ) -> tuple[tuple[int, ...], tuple[int, ...]]:
        starts: list[int] = []
        prefix_max_ends: list[int] = []
        max_end = -1
        for start, end in sorted(spans):
            starts.append(start)
            max_end = max(max_end, end)
            prefix_max_ends.append(max_end)
        return tuple(starts), tuple(prefix_max_ends)

    def _build_self_ref_index(
        self,
    ) -> dict[str, tuple[tuple[int, ...], tuple[int, ...]]]:
        if self.root_node is None:
            return {}
        spans_by_name: dict[str, list[tuple[int, int]]] = {}
        for candidate in self._iter_nodes(self.root_node):
            if (
                candidate.type not in self._SELF_REF_CONTAINERS
                or candidate.type == "method_definition"
            ):
                continue
            name_node = candidate.child_by_field_name("name")
            if name_node is None:
                continue
            spans_by_name.setdefault(self._get_text(name_node), []).append(
                (candidate.start_byte, candidate.end_byte)
            )
        return {
            container_name: self._index_spans(spans)
            for container_name, spans in spans_by_name.items()
        }

    def _is_self_ref(self, node, name: str) -> bool:
        if self._self_ref_index is None:
            self._self_ref_index = self._build_self_ref_index()
        indexed = self._self_ref_index.get(name)
        if indexed is None:
            return False
        starts, prefix_max_ends = indexed
        position = bisect_right(starts, node.start_byte) - 1
        return position >= 0 and prefix_max_ends[position] >= node.end_byte

    @staticmethod
    def _enclosing_method_definition(node):
        boundary = _CLASS_DECLARATION_TYPES | {
            "function_declaration",
            "generator_function_declaration",
            "function_expression",
            "generator_function",
        }
        current = node.parent
        while current is not None:
            if current.type == "method_definition":
                return current
            if current.type in boundary:
                return None
            current = current.parent
        return None

    def _is_static_self_receiver(self, receiver, enclosing_method) -> bool:
        if receiver.type != "identifier":
            return False
        if not any(child.type == "static" for child in enclosing_method.children):
            return False
        return self._get_text(receiver) == self._find_containing_class(enclosing_method)

    def _is_method_self_access(self, container, receiver, name: str) -> bool:
        if receiver is None or receiver.type not in {"this", "identifier"}:
            return False
        if (
            receiver.type == "identifier"
            and self._get_text(receiver) not in self._class_names
        ):
            return False
        enclosing_method = self._enclosing_method_definition(container)
        if enclosing_method is None:
            return False
        method_name = enclosing_method.child_by_field_name("name")
        if method_name is None or self._get_text(method_name) != name:
            return False
        return receiver.type == "this" or self._is_static_self_receiver(
            receiver, enclosing_method
        )

    def _is_method_self_prop_ref(self, node, name: str) -> bool:
        """True for `this.rec()` or `ClassName.rec()` inside method `rec`."""
        member = node.parent
        if member is None or member.type != "member_expression":
            return False
        return self._is_method_self_access(
            member, member.child_by_field_name("object"), name
        )

    def _collect_dead_branch_spans(
        self,
    ) -> tuple[tuple[int, ...], tuple[int, ...]]:
        if self._dead_branch_spans is not None:
            return self._dead_branch_spans
        if (
            self.root_node is None
            or (b"if" not in self.source and b"while" not in self.source)
        ):
            self._dead_branch_spans = ((), ())
            return self._dead_branch_spans
        spans: list[tuple[int, int]] = []
        stack = [self.root_node]
        while stack:
            candidate = stack.pop()
            if candidate.type in {"if_statement", "while_statement"}:
                dead = dead_branch_node(candidate, self.source)
                if dead is not None:
                    spans.append((dead.start_byte, dead.end_byte))
            stack.extend(candidate.named_children)
        starts: list[int] = []
        prefix_max_ends: list[int] = []
        max_end = -1
        for start, end in sorted(spans):
            starts.append(start)
            max_end = max(max_end, end)
            prefix_max_ends.append(max_end)
        self._dead_branch_spans = (tuple(starts), tuple(prefix_max_ends))
        return self._dead_branch_spans

    def _in_dead_branch(self, node) -> bool:
        starts, prefix_max_ends = self._collect_dead_branch_spans()
        if not starts:
            return False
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

    def _merge_batch(self, target: dict[str, list], key: str, pattern: str) -> None:
        for capture_name, nodes in self._run_batch(key, pattern).items():
            target.setdefault(capture_name, []).extend(nodes)

    def _collect_scan_captures(self) -> None:
        self._defs_captures = self._run_batch("defs", _DEFS_PATTERN)
        self._merge_batch(self._defs_captures, "defs_ts_only", _DEFS_TS_ONLY_PATTERN)
        # Captures within a group have no ordering guarantee. The analyzer
        # assigns the unsuffixed report key to the first same-name declaration.
        for sites in self._defs_captures.values():
            sites.sort(key=lambda node: node.start_byte)
        self._refs_captures = self._run_batch("refs", _REFS_PATTERN)
        if self.lang is TS_LANG:
            self._merge_batch(self._refs_captures, "refs_ts_only", _REFS_TS_ONLY_PATTERN)
        self._merge_batch(
            self._refs_captures, "refs_field_def", _REFS_FIELD_DEF_PATTERN
        )
        if self._uses_jsx_parser:
            self._merge_batch(self._refs_captures, "refs_jsx", _REFS_JSX_PATTERN)
        self._imports_captures = self._run_batch("imports", _IMPORTS_PATTERN)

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

        self._collect_scan_captures()

        self._scan_defs()
        self._apply_separated_local_exports()
        self._apply_commonjs_exports()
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
        if self.root_node is None or self._is_declaration_file:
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
        if self._in_dead_branch(node):
            return
        name = self._private_member_name(node)
        if self._is_method_self_prop_ref(node, name):
            return
        bindings = active.get(name)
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
                defn = Definition(
                    qualified,
                    member.kind,
                    self.file_path,
                    member.name_node.start_point[0] + 1,
                )
                defn.decl_span = (
                    member.name_node.start_byte,
                    member.name_node.end_byte,
                )
                self.defs.append(defn)

    def _mark_default_export_defs(self) -> None:
        """Tag the module's default export: frameworks and tools load a module
        through it (routes, templates, configs, stories), so an unimported
        default export is weaker evidence of dead code."""
        names = set(self._default_exported_names)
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
        for name in names:
            for definition in self._top_level_defs.get(name, ()):
                if definition.type in {"function", "class", "variable"}:
                    definition.exported_names.add("default")
                    if "default_export" not in definition.confidence_factors:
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
            self._class_names.add(self._get_text(node))
            self._add_def(node, "class")

        for node in c.get("iface_def", []):
            self._add_def(node, "class", extra_signal="type-only declaration")

        for node in c.get("enum_def", []):
            self._add_def(node, "class")

        for node in c.get("type_def", []):
            self._add_def(node, "class", extra_signal="type-only declaration")

        for node in c.get("ns_def", []):
            if self._is_top_level_def(node):
                self._local_namespace_names.add(self._get_text(node))
                self._add_def(node, "variable")

        for decorator_node in c.get("decorator", []):
            class_node = _decorator_target_class(decorator_node)
            if class_node is not None:
                name_node = class_node.child_by_field_name("name")
                if name_node is not None:
                    self._add_ref_forced(name_node)

        for node in c.get("method_prop_def", []):
            self._add_def(node, "method")
        for node in c.get("method_ident_def", []):
            self._add_def(node, "method")

        for node in c.get("var_def", []):
            var_decl = node.parent
            value_node = var_decl.child_by_field_name("value") if var_decl else None
            if value_node is not None and value_node.type == "arrow_function":
                self._add_def(node, "function")
            elif self._is_top_level(node):
                if (
                    value_node is not None
                    and value_node.type in _CALLABLE_VAR_VALUES
                ):
                    self._add_def(node, "function")
                else:
                    self._add_def(node, "variable")

    def _mark_class_methods_exported(self, class_name: str) -> None:
        for method in self._class_methods.get(class_name, ()):
            if not getattr(
                method, "is_private_member", False
            ) and not method.simple_name.startswith(("_", "#")):
                method.is_exported = True

    def _mark_local_exported(
        self, name: str, statement, *, exported_name: str | None = None
    ) -> None:
        tags = leading_comment_tags(self.source, statement)
        public_tag = has_public_api_tag(tags)
        deprecated_tag = "@deprecated" in tags
        for defn in self._top_level_defs.get(name, ()):
            defn.is_exported = True
            if exported_name:
                defn.exported_names.add(exported_name)
            if public_tag and "public api tag" not in defn.framework_signals:
                defn.framework_signals.append("public api tag")
            if deprecated_tag and "deprecated export" not in defn.framework_signals:
                defn.framework_signals.append("deprecated export")
            if defn.type == "class":
                self._mark_class_methods_exported(name)

    def _apply_separated_local_exports(self) -> None:
        """Mark locally declared symbols exported via separated export statements."""
        if not self.root_node:
            return
        import_bindings = self._import_binding_names()
        for statement in self.root_node.named_children:
            if statement.type != "export_statement":
                continue
            if (
                statement.child_by_field_name("source") is not None
                or statement.child_by_field_name("declaration") is not None
            ):
                continue
            if any(child.type == "=" for child in statement.children):
                self._apply_export_equals(statement)
                continue
            if any(child.type == "default" for child in statement.children):
                self._apply_separated_default_export(statement, import_bindings)
                continue
            self._apply_local_export_clause(statement, import_bindings)

    def _apply_export_equals(self, statement) -> None:
        expr = next(
            (child for child in statement.named_children if child.type != "comment"),
            None,
        )
        if expr is not None and expr.type == "identifier":
            self._mark_local_exported(
                self._get_text(expr), statement, exported_name="default"
            )
            self._add_ref_forced(expr)

    def _apply_separated_default_export(
        self, statement, import_bindings: set[str]
    ) -> None:
        value = statement.child_by_field_name("value")
        if value is None or value.type != "identifier":
            return
        local_name = self._get_text(value)
        if local_name in self._top_level_defs and local_name not in import_bindings:
            self._mark_local_exported(
                local_name, statement, exported_name="default"
            )
            self._default_exported_names.add(local_name)
            self._suppressed_export_ref_ids.add(value.id)

    @staticmethod
    def _should_mark_local_specifier_exported(
        exported_name: str, local_name: str, local_defs: list[Definition]
    ) -> bool:
        return exported_name in {local_name, "default"} or all(
            "type-only declaration" in defn.framework_signals for defn in local_defs
        )

    def _apply_local_export_specifier(
        self, spec, statement, import_bindings: set[str]
    ) -> None:
        name_node = spec.child_by_field_name("name")
        if name_node is None or name_node.type != "identifier":
            return
        local_name = self._get_text(name_node)
        local_defs = self._top_level_defs.get(local_name)
        if not local_defs or local_name in import_bindings:
            return
        alias_node = spec.child_by_field_name("alias")
        exported_name = (
            self._module_export_name(alias_node) if alias_node is not None else local_name
        )
        for defn in local_defs:
            defn.exported_names.add(exported_name)
        if self._should_mark_local_specifier_exported(
            exported_name, local_name, local_defs
        ):
            self._mark_local_exported(
                local_name, statement, exported_name=exported_name
            )
            self._suppressed_export_ref_ids.add(name_node.id)
            if exported_name == "default":
                self._default_exported_names.add(local_name)

    def _apply_local_export_clause(
        self, statement, import_bindings: set[str]
    ) -> None:
        for child in statement.named_children:
            if child.type != "export_clause":
                continue
            for spec in child.named_children:
                if spec.type == "export_specifier":
                    self._apply_local_export_specifier(spec, statement, import_bindings)

    _TYPE_DEF_PARENTS: set[str] = {
        "class_declaration",
        "abstract_class_declaration",
        "interface_declaration",
        "enum_declaration",
        "type_alias_declaration",
    }

    @staticmethod
    def _is_for_in_declaration_binding(node) -> bool:
        parent = node.parent
        if parent is None or parent.type != "for_in_statement":
            return False
        if parent.child_by_field_name("left") != node:
            return False
        return any(child.type in {"const", "let", "var"} for child in parent.children)

    @staticmethod
    def _is_type_context_value_ref(node) -> bool:
        current = node.parent
        while current is not None:
            if current.type in {"type_query", "nested_type_identifier"}:
                return True
            if (
                current.type in _FUNCTION_SCOPE_NODES
                or current.type == "statement_block"
            ):
                return False
            current = current.parent
        return False

    def _apply_commonjs_exports(self) -> None:
        from .cjs_exports import apply_commonjs_exports

        apply_commonjs_exports(self)

    def _get_local_binding_scopes(self) -> dict[int, set[str]]:
        if self._local_binding_scopes is None:
            from .core_scopes import build_local_binding_scopes

            self._local_binding_scopes = build_local_binding_scopes(self)
        return self._local_binding_scopes

    def _get_url_binding_context(self):
        if self._url_binding_context is None:
            from .url_bindings import UrlBindingContext

            self._url_binding_context = UrlBindingContext(self)
        return self._url_binding_context

    def _get_require_provenance(self):
        if self._require_provenance is None:
            from .core_scopes import build_require_provenance

            self._require_provenance = build_require_provenance(self)
            self._require_shadow_scopes = self._require_provenance.shadow_scopes
        return self._require_provenance

    def _is_shadowed_require(self, ident_node) -> bool:
        return self._get_require_provenance().is_shadowed_require(ident_node)

    def _is_live_require_callee(self, ident_node) -> bool:
        return self._live_require_call_bases(ident_node)[0]

    def _live_require_call_bases(self, fn_node) -> tuple[bool, tuple[str, ...]]:
        return self._get_require_provenance().live_require_call_bases(self, fn_node)

    def _live_require_call_info(self, fn_node) -> tuple[bool, str | None]:
        return self._get_require_provenance().live_require_call_info(self, fn_node)

    def _try_record_require_call(
        self, call_node, fn_node, first_arg, line: int
    ) -> bool:
        is_live, base_dirs = self._live_require_call_bases(fn_node)
        if not is_live:
            return False
        from .require_provenance_base import rebase_relative_specifier

        literal = first_arg.type == "string"
        found = self._string_sources_from_node(first_arg)
        targets = base_dirs or (None,)
        for source_path in found:
            for base_dir in targets:
                rebased = rebase_relative_specifier(source_path, base_dir)
                self._append_raw_import(
                    rebased,
                    line,
                    consume_all_exports=True,
                    call_node=call_node if literal else None,
                    import_kind="require",
                )
        if not found:
            self._append_pattern_import(first_arg, line)
        return True

    def _record_require_member_call(
        self, object_node, property_name: str, arguments_node, line: int
    ) -> None:
        if property_name == "context":
            self._append_context_import(arguments_node, line)
            return
        from .require_provenance_base import rebase_relative_specifier

        _, base_dirs = self._live_require_call_bases(object_node)
        targets = base_dirs or (None,)
        first_arg = first_call_argument(arguments_node)
        for source_path in self._resolve_call_sources(first_arg):
            for base_dir in targets:
                rebased = rebase_relative_specifier(source_path, base_dir)
                self._append_raw_import(rebased, line, consume_all_exports=True)

    def _record_dead_branch_import_ref(
        self, node, import_bindings: set[str]
    ) -> None:
        if (
            not import_bindings
            or self.root_node is None
            or node.type not in {"identifier", "shorthand_property_identifier"}
            or self._is_for_in_declaration_binding(node)
        ):
            return
        name = self._get_text(node)
        if name not in import_bindings:
            return
        from .core_scopes import is_import_shadowed_at

        if is_import_shadowed_at(
            self._get_local_binding_scopes(), self.root_node.id, node, name
        ):
            return
        self._dead_branch_import_refs.add(name)

    def _scan_value_refs(self, nodes) -> None:
        import_bindings = self._import_binding_names()
        for node in nodes:
            if self._in_dead_branch(node) and not self._is_type_context_value_ref(node):
                self._record_dead_branch_import_ref(node, import_bindings)
                continue
            if (
                node.id in self._suppressed_export_ref_ids
                or self._is_for_in_declaration_binding(node)
            ):
                continue
            if (
                import_bindings
                and self._is_source_reexport_name(node)
                and self._get_text(node) in import_bindings
            ):
                continue
            self._add_ref(node)

    def _scan_prop_refs(self, nodes) -> None:
        # `x.foo` / `x[k].foo()` — emit the plain name (so functions/exports
        # attached as properties still resolve) AND a `~.` marker so the
        # analyzer also credits same-named methods on any class, since the
        # receiver type is unknown and dispatch may reach any of them.
        for node in nodes:
            if self._in_dead_branch(node) and not self._is_type_context_value_ref(node):
                continue
            name = self._get_text(node)
            if self._is_method_self_prop_ref(node, name):
                continue
            if (
                self._is_self_ref(node, name)
                or node.id in self._shadowed_namespace_properties
            ):
                self.refs.append((f"~method.{name}", self.file_path))
                continue
            self.refs.append((name, self.file_path))
            self.refs.append((f"~.{name}", self.file_path))
            qualified = self._qualified_member_ref(node, name)
            if qualified is not None:
                self.refs.append((qualified, self.file_path))

    def _scan_type_refs(self, nodes) -> None:
        for node in nodes:
            parent = node.parent
            is_parent_name = (
                parent is not None and parent.child_by_field_name("name") == node
            )
            if is_parent_name and parent.type in self._TYPE_DEF_PARENTS:
                # The declared name, not a use. ``type A = B`` still uses ``B``.
                continue
            self._add_ref(node, value_reference=False)
            if not is_parent_name or parent.type != "nested_type_identifier":
                continue
            qualified = self._qualified_type_ref(parent)
            if qualified is not None:
                self.refs.append((qualified, self.file_path))

    def _scan_refs(self) -> None:
        c = self._refs_captures

        if c.get("ref") or c.get("prop_ref"):
            self._namespace_import_reads()

        self._scan_value_refs(c.get("ref", ()))
        self._scan_prop_refs(c.get("prop_ref", ()))
        self._scan_subscript_refs()
        self._scan_namespace_binding_refs()
        self._scan_type_refs(c.get("type_ref", ()))
        self._scan_default_parameter_refs()

    def _namespace_import_locals(self) -> set[str]:
        return {
            raw.split(" as ", 1)[1].strip()
            for statement in self.root_node.named_children
            if statement.type == "import_statement"
            for raw in self._extract_import_names_from_stmt(statement)
            if raw.startswith("* as ") and raw.split(" as ", 1)[1].strip()
        }

    def _live_ref_names_if_dead_branches(self) -> set[str] | None:
        if not self._collect_dead_branch_spans()[0]:
            return None
        return {
            self._get_text(node)
            for node in self._refs_captures.get("ref", ())
            if not self._in_dead_branch(node)
        }

    def _emit_member_path_refs(self, root_name: str, members: set) -> None:
        for path_tuple in sorted(members):
            if not isinstance(path_tuple, tuple) or not path_tuple:
                continue
            prefix = root_name
            for segment in path_tuple[:_MAX_QUALIFIED_DEPTH]:
                if segment == "*":
                    break
                prefix = f"{prefix}.{segment}"
                self.refs.append((prefix, self.file_path))

    def _index_local_namespace_members(self) -> dict[str, list[Definition]]:
        by_prefix: dict[str, list[Definition]] = {}
        for defn in self.defs:
            if (
                defn.is_exported
                or defn.type not in {"function", "class"}
                or "." not in defn.name
            ):
                continue
            parts = defn.name.split(".")
            prefix = parts[0]
            by_prefix.setdefault(prefix, []).append(defn)
            for segment in parts[1:-1][:_MAX_QUALIFIED_DEPTH]:
                prefix = f"{prefix}.{segment}"
                by_prefix.setdefault(prefix, []).append(defn)
        return by_prefix

    def _emit_local_namespace_escape(
        self,
        prefix: str,
        members_by_prefix: dict[str, list[Definition]],
        emitted: set[str],
    ) -> None:
        if prefix in emitted:
            return
        emitted.add(prefix)
        for defn in members_by_prefix.get(prefix, ()):
            self.refs.append((defn.name, self.file_path))

    def _emit_namespace_import_member_paths(self, members) -> None:
        for path_tuple in sorted(members):
            if isinstance(path_tuple, tuple) and len(path_tuple) >= 2:
                self._emit_member_path_refs(path_tuple[0], {path_tuple[1:]})

    def _scan_imported_namespace_refs(
        self, reads: dict, live_names: set[str] | None
    ) -> None:
        for local, origin in self._import_original_names().items():
            if live_names is not None and local not in live_names:
                continue
            members = reads.get(local)
            if members:
                self._emit_member_path_refs(origin, members)
        for ns_local in self._namespace_import_locals():
            if live_names is not None and ns_local not in live_names:
                continue
            members = reads.get(ns_local)
            if members:
                self._emit_namespace_import_member_paths(members)

    def _emit_wildcard_namespace_escapes(
        self,
        ns_name: str,
        members: set,
        members_by_prefix: dict,
        emitted: set[str],
    ) -> None:
        for path_tuple in sorted(members):
            if not (
                isinstance(path_tuple, tuple) and path_tuple and path_tuple[-1] == "*"
            ):
                continue
            prefix_parts = path_tuple[:-1][:_MAX_QUALIFIED_DEPTH]
            full = f"{ns_name}.{'.'.join(prefix_parts)}" if prefix_parts else ns_name
            self._emit_local_namespace_escape(full, members_by_prefix, emitted)

    def _scan_local_namespace_refs(
        self, reads: dict, live_names: set[str] | None
    ) -> None:
        if not self._local_namespace_names:
            return
        members_by_prefix = self._index_local_namespace_members()
        emitted: set[str] = set()
        for ns_name in self._local_namespace_names:
            if live_names is not None and ns_name not in live_names:
                continue
            members = reads.get(ns_name)
            if members is None:
                self._emit_local_namespace_escape(ns_name, members_by_prefix, emitted)
                continue
            if not members:
                continue
            self._emit_member_path_refs(ns_name, members)
            self._emit_wildcard_namespace_escapes(
                ns_name, members, members_by_prefix, emitted
            )

    def _scan_namespace_binding_refs(self) -> None:
        if (
            not self._import_original_names()
            and not self._namespace_import_locals()
            and not self._local_namespace_names
        ):
            return
        reads = self._binding_member_reads()
        live_names = self._live_ref_names_if_dead_branches()
        self._scan_imported_namespace_refs(reads, live_names)
        self._scan_local_namespace_refs(reads, live_names)

    def _record_scope_const_binding(
        self,
        scopes: dict[int, dict[str, str | None]],
        owner_id: int,
        name: str,
        value: str | None,
    ) -> None:
        bucket = scopes.setdefault(owner_id, {})
        bucket[name] = None if name in bucket else value

    def _record_declarator_const_binding(
        self,
        scopes: dict[int, dict[str, str | None]],
        node,
        block_id: int,
        func_id: int,
    ) -> None:
        parent = node.parent
        is_const = bool(
            parent is not None
            and parent.type == "lexical_declaration"
            and any(c.type == "const" for c in parent.children)
        )
        owner_id = (
            func_id
            if parent is not None and parent.type == "variable_declaration"
            else block_id
        )
        pattern = node.child_by_field_name("name")
        val_node = node.child_by_field_name("value")
        literal = (
            self._static_string_literal(val_node)
            if is_const and pattern is not None and pattern.type == "identifier"
            else None
        )
        for ident in _pattern_bound_identifiers(pattern):
            self._record_scope_const_binding(
                scopes, owner_id, self._get_text(ident), literal
            )

    def _record_non_const_scope_pattern(
        self, scopes: dict[int, dict[str, str | None]], scope_id: int, pattern
    ) -> None:
        for ident in _pattern_bound_identifiers(pattern):
            self._record_scope_const_binding(scopes, scope_id, self._get_text(ident), None)

    def _record_scope_node_bindings(
        self,
        scopes: dict[int, dict[str, str | None]],
        node,
        scope_ids: tuple[int, int, int],
    ) -> None:
        block_id, next_block, func_id = scope_ids
        if node.type == "variable_declarator":
            self._record_declarator_const_binding(scopes, node, block_id, func_id)
            return
        if node.type in _FUNCTION_SCOPE_NODES:
            params = node.child_by_field_name("parameters") or node.child_by_field_name(
                "parameter"
            )
            self._record_non_const_scope_pattern(scopes, next_block, params)
            return
        if node.type == "catch_clause":
            self._record_non_const_scope_pattern(
                scopes, next_block, node.child_by_field_name("parameter")
            )
            return
        if node.type == "for_in_statement":
            self._record_non_const_scope_pattern(
                scopes, next_block, node.child_by_field_name("left")
            )

    def _build_const_string_scopes(self) -> dict[int, dict[str, str | None]]:
        if self._const_string_scopes is not None:
            return self._const_string_scopes
        scopes: dict[int, dict[str, str | None]] = {}
        if self.root_node is None:
            self._const_string_scopes = scopes
            return scopes
        stack: list[tuple[Node, int, int]] = [
            (self.root_node, self.root_node.id, self.root_node.id)
        ]
        while stack:
            node, block_id, func_id = stack.pop()
            next_block = node.id if node.type in _CONST_SCOPE_NODES else block_id
            body = (
                node.child_by_field_name("body")
                if node.type in _FUNCTION_SCOPE_NODES
                else None
            )
            self._record_scope_node_bindings(
                scopes, node, (block_id, next_block, func_id)
            )
            stack.extend(
                (
                    child,
                    next_block,
                    body.id
                    if body is not None and child.id == body.id
                    else (node.id if node.type in _FUNCTION_SCOPE_NODES else func_id),
                )
                for child in reversed(node.named_children)
            )
        self._const_string_scopes = scopes
        return scopes

    def _resolve_static_string_const(self, ident_node) -> str | None:
        if ident_node is None or ident_node.type != "identifier":
            return None
        name = self._get_text(ident_node)
        scopes = self._build_const_string_scopes()
        current = ident_node.parent
        while current is not None:
            if current.type in _CONST_SCOPE_NODES:
                bucket = scopes.get(current.id)
                if bucket is not None and name in bucket:
                    return bucket[name]
            current = current.parent
        return None

    def _static_subscript_string(self, index_node) -> str | None:
        unwrapped = _unwrap_parens(index_node)
        if unwrapped is None:
            return None
        literal = self._static_string_literal(unwrapped)
        if literal is not None:
            return literal
        if unwrapped.type == "identifier":
            return self._resolve_static_string_const(unwrapped)
        return None

    def _static_subscript_ident(self, sub_node) -> str | None:
        from .core_scopes import is_js_identifier

        raw = self._static_subscript_string(sub_node.child_by_field_name("index"))
        if raw is not None and is_js_identifier(raw):
            return raw
        return None

    def _is_method_self_subscript_ref(self, sub_node, key: str) -> bool:
        return self._is_method_self_access(
            sub_node, sub_node.child_by_field_name("object"), key
        )

    def _emit_static_subscript_ref(self, sub_node, raw_key: str) -> None:
        from .core_scopes import is_js_identifier

        if not is_js_identifier(raw_key):
            return
        if self._is_method_self_subscript_ref(sub_node, raw_key):
            return
        if self._is_self_ref(sub_node, raw_key):
            self.refs.append((f"~method.{raw_key}", self.file_path))
            return
        self.refs.append((raw_key, self.file_path))
        self.refs.append((f"~.{raw_key}", self.file_path))
        _depth, qualified = self._resolve_member_chain(sub_node)
        if qualified is not None:
            self.refs.append((qualified, self.file_path))

    def _skip_subscript_ref(self, sub_node) -> bool:
        if _member_write_target(sub_node):
            return True
        return self._in_dead_branch(sub_node) and not self._is_type_context_value_ref(
            sub_node
        )

    def _get_non_object_scopes(self) -> dict[int, dict[str, bool]]:
        if self._non_object_scopes is None:
            from .core_scopes import build_non_object_binding_scopes

            self._non_object_scopes = build_non_object_binding_scopes(self)
        return self._non_object_scopes

    def _is_dynamic_callable_subscript(self, sub_node, index_node) -> bool:
        if _is_static_number_literal(index_node) or self._in_dead_branch(sub_node):
            return False
        from .core_scopes import is_computed_callable_subscript

        return is_computed_callable_subscript(
            self,
            sub_node,
            self._get_non_object_scopes(),
            self._get_local_binding_scopes(),
        )

    def _emit_dynamic_computed_call_markers(self, dynamic_candidates: list) -> None:
        if not dynamic_candidates:
            return
        from .ts_computed_calls import collect_computed_callable_markers

        markers = collect_computed_callable_markers(
            self, dynamic_candidates, self._get_non_object_scopes()
        )
        for marker in sorted(markers):
            self.refs.append((marker, self.file_path))

    def _scan_subscript_refs(self) -> None:
        if self.root_node is None or b"[" not in self.source:
            return
        subscripts = self._run_batch("refs_subscript", _SUBSCRIPT_REFS_PATTERN).get(
            "subscript", ()
        )
        dynamic_candidates = []
        for sub_node in subscripts:
            if self._skip_subscript_ref(sub_node):
                continue
            index_node = sub_node.child_by_field_name("index")
            if index_node is None:
                continue
            raw_key = self._static_subscript_string(index_node)
            if raw_key is not None:
                self._emit_static_subscript_ref(sub_node, raw_key)
            elif not _is_static_number_literal(index_node) and not self._in_dead_branch(
                sub_node
            ):
                dynamic_candidates.append(sub_node)
        self._emit_dynamic_computed_call_markers(dynamic_candidates)

    def _import_original_names(self) -> dict[str, str]:
        if self._import_origins is not None:
            return self._import_origins
        mapping: dict[str, str] = {}
        for statement in self.root_node.named_children:
            if statement.type != "import_statement":
                continue
            for raw in self._extract_import_names_from_stmt(statement):
                if raw.startswith("* as "):
                    continue
                original, sep, alias = raw.partition(" as ")
                local = alias.strip() if sep else original.strip()
                if local:
                    mapping[local] = original.strip()
        self._import_origins = mapping
        return mapping

    def _resolve_root_prefix(self, root_node) -> tuple[int, str | None]:
        if root_node is None or root_node.type != "identifier":
            return _MAX_QUALIFIED_DEPTH + 1, None
        root_name = self._get_text(root_node)
        origin = self._import_original_names().get(root_name)
        if origin is None and root_name not in self._top_level_defs:
            return _MAX_QUALIFIED_DEPTH + 1, None
        return 0, origin or root_name

    @staticmethod
    def _finalize_chain_cache(
        cache: dict[int, tuple[int, str | None]],
        pending: list[tuple[Node, str]],
        base_depth: int,
        base_prefix: str | None,
    ) -> tuple[int, str | None]:
        depth = base_depth
        prefix = base_prefix
        for node, segment in reversed(pending):
            depth += 1
            prefix = (
                f"{prefix}.{segment}"
                if prefix is not None and depth <= _MAX_QUALIFIED_DEPTH
                else None
            )
            cache[node.id] = (depth, prefix)
        return depth, prefix

    def _step_member_chain(self, current) -> tuple[str | None, Node | None]:
        if current.type == "member_expression":
            prop = current.child_by_field_name("property")
            if prop is None or prop.type != "property_identifier":
                return None, None
            return self._get_text(prop), current.child_by_field_name("object")
        if current.type == "subscript_expression":
            key = self._static_subscript_ident(current)
            return (key, current.child_by_field_name("object")) if key else (None, None)
        return None, None

    def _resolve_member_chain(self, expr_node) -> tuple[int, str | None]:
        current = expr_node
        pending: list[tuple[Node, str]] = []
        base_depth = _MAX_QUALIFIED_DEPTH + 1
        base_prefix: str | None = None
        while current is not None:
            cached = self._member_chain_cache.get(current.id)
            if cached is not None:
                base_depth, base_prefix = cached
                break
            if current.type in {"member_expression", "subscript_expression"}:
                segment, next_node = self._step_member_chain(current)
                if segment is None:
                    self._member_chain_cache[current.id] = (base_depth, None)
                    break
                pending.append((current, segment))
                current = next_node
                continue
            if current.id not in self._local_value_reads:
                base_depth, base_prefix = self._resolve_root_prefix(current)
            self._member_chain_cache[current.id] = (base_depth, base_prefix)
            break
        return self._finalize_chain_cache(
            self._member_chain_cache, pending, base_depth, base_prefix
        )

    def _qualified_member_ref(self, prop_node, prop_name: str) -> str | None:
        member = prop_node.parent
        if member is None or member.type != "member_expression":
            return None
        _depth, qualified = self._resolve_member_chain(member)
        return qualified

    def _step_type_chain(self, current) -> tuple[str | None, Node | None]:
        field = "name" if current.type == "nested_type_identifier" else "property"
        next_field = "module" if current.type == "nested_type_identifier" else "object"
        tail = current.child_by_field_name(field)
        if tail is None:
            return None, None
        return self._get_text(tail), current.child_by_field_name(next_field)

    def _qualified_type_ref(self, nested_type_node) -> str | None:
        current = nested_type_node
        pending: list[tuple[Node, str]] = []
        base_depth = _MAX_QUALIFIED_DEPTH + 1
        base_prefix: str | None = None
        while current is not None:
            cached = self._type_chain_cache.get(current.id)
            if cached is not None:
                base_depth, base_prefix = cached
                break
            if current.type in {"nested_type_identifier", "nested_identifier"}:
                segment, next_node = self._step_type_chain(current)
                if segment is None:
                    self._type_chain_cache[current.id] = (base_depth, None)
                    break
                pending.append((current, segment))
                current = next_node
                continue
            base_depth, base_prefix = self._resolve_root_prefix(current)
            self._type_chain_cache[current.id] = (base_depth, base_prefix)
            break
        _depth, qualified = self._finalize_chain_cache(
            self._type_chain_cache, pending, base_depth, base_prefix
        )
        return qualified

    def _import_require_locals(self, clause) -> list[str]:
        return [
            self._get_text(part)
            for part in clause.named_children
            if part.type == "identifier"
        ]

    def _import_statement_source_and_locals(self, statement) -> tuple[object, list[str]]:
        source_node = statement.child_by_field_name("source")
        stmt_names = [
            name.rpartition(" as ")[2].strip()
            for name in self._extract_import_names_from_stmt(statement)
        ]
        for child in statement.named_children:
            if child.type == "import_require_clause":
                source_node = child.child_by_field_name("source")
                stmt_names.extend(self._import_require_locals(child))
        return source_node, stmt_names

    def _import_binding_names(self) -> set[str]:
        names: set[str] = set()
        for statement in self.root_node.named_children:
            if statement.type != "import_statement":
                continue
            _source_node, stmt_names = self._import_statement_source_and_locals(
                statement
            )
            names.update(stmt_names)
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

    def _require_specifier(self, node) -> str | None:
        current = _unwrap_expr_wrappers(node)
        steps = 0
        while (
            current is not None
            and current.type in {"member_expression", "subscript_expression"}
            and steps < _MAX_QUALIFIED_DEPTH
        ):
            steps += 1
            current = _unwrap_expr_wrappers(current.child_by_field_name("object"))
        if current is None or current.type != "call_expression":
            return None
        fn = _unwrap_expr_wrappers(current.child_by_field_name("function"))
        if fn is None or fn.type != "identifier" or self._get_text(fn) != "require":
            return None
        arg = first_call_argument(current.child_by_field_name("arguments"))
        return self._static_string_literal(arg)

    def _declarator_require_binding(
        self, declarator
    ) -> tuple[str, list[str]] | None:
        if declarator.type != "variable_declarator":
            return None
        specifier = self._require_specifier(declarator.child_by_field_name("value"))
        if not specifier:
            return None
        names = [
            self._get_text(ident)
            for ident in _pattern_bound_identifiers(
                declarator.child_by_field_name("name")
            )
        ]
        return (specifier, names) if names else None

    def _iter_top_level_require_bindings(self):
        if b"require" not in self.source or "require" in self._top_level_defs:
            return
        for statement in self.root_node.named_children:
            if statement.type not in {"lexical_declaration", "variable_declaration"}:
                continue
            for child in statement.named_children:
                binding = self._declarator_require_binding(child)
                if binding is not None:
                    yield binding

    def _dependency_import_bindings(self) -> set[str]:
        if self._dependency_bindings is not None:
            return self._dependency_bindings
        from .conventions import is_declared_dependency

        bindings: set[str] = set()
        for statement in self.root_node.named_children:
            if statement.type != "import_statement":
                continue
            source_node, stmt_names = self._import_statement_source_and_locals(
                statement
            )
            if source_node is None:
                continue
            specifier = self._get_text(source_node).strip("'\"")
            if not is_declared_dependency(specifier, str(self.file_path)):
                continue
            bindings.update(stmt_names)
        for specifier, req_names in self._iter_top_level_require_bindings():
            if is_declared_dependency(specifier, str(self.file_path)):
                bindings.update(req_names)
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

    def _merge_require_import_bindings(
        self, imported: set[str], external: set[str]
    ) -> None:
        from .conventions import is_declared_dependency

        for specifier, req_names in self._iter_top_level_require_bindings():
            req_set = set(req_names)
            imported |= req_set
            if not specifier.startswith((".", "/")) and is_declared_dependency(
                specifier, str(self.file_path)
            ):
                external |= req_set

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
            self._merge_require_import_bindings(imported, external)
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

    def _scan_param_default_refs(self, node, import_bindings: set[str]) -> None:
        in_dead = self._in_dead_branch(node)
        seen_default = False
        for child in node.children:
            if child.type == "=":
                seen_default = True
                continue
            if not seen_default or child.type != "identifier":
                continue
            if in_dead:
                self._record_dead_branch_import_ref(child, import_bindings)
            else:
                self._add_ref(child)

    def _scan_default_parameter_refs(self) -> None:
        if not self.root_node:
            return
        import_bindings = self._import_binding_names()
        for node in self._iter_nodes(self.root_node):
            if node.type == "required_parameter":
                self._scan_param_default_refs(node, import_bindings)

    def _find_containing_class(self, node) -> str | None:
        current = node.parent
        while current:
            if current.type in _CLASS_DECLARATION_TYPES:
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

    @staticmethod
    def _has_override_modifier(name_node) -> bool:
        method = name_node.parent
        if method is None or method.type != "method_definition":
            return False
        return any(child.type == "override_modifier" for child in method.children)

    def _namespace_segment(self, module_node) -> tuple[str | None, bool]:
        ns_name = module_node.child_by_field_name("name")
        if ns_name is None or ns_name.type != "identifier":
            return None, False
        outer = module_node.parent
        tagged = (
            outer is not None
            and outer.type == "export_statement"
            and has_public_api_tag(leading_comment_tags(self.source, outer))
        )
        return self._get_text(ns_name), tagged

    @staticmethod
    def _namespace_export_statement(node):
        declaration = node.parent
        if (
            declaration is not None
            and declaration.type == "variable_declarator"
            and declaration.parent is not None
            and declaration.parent.type in {"lexical_declaration", "variable_declaration"}
        ):
            declaration = declaration.parent
        export_stmt = declaration.parent if declaration is not None else None
        if export_stmt is None or export_stmt.type != "export_statement":
            return None
        return export_stmt

    def _enclosing_exported_namespace_path(self, node) -> tuple[str | None, bool]:
        """Return ``('Ns.Inner', tagged)`` if ``node`` is exported inside a namespace."""
        export_stmt = self._namespace_export_statement(node)
        if export_stmt is None:
            return None, False
        parts: list[str] = []
        tagged = False
        current = export_stmt.parent
        while current is not None and current.type != "program":
            if current.type == "internal_module":
                seg, seg_tagged = self._namespace_segment(current)
                if seg is None:
                    return None, False
                parts.append(seg)
                tagged = tagged or seg_tagged
            current = current.parent
        return (".".join(reversed(parts)), tagged) if parts else (None, False)

    def _prepare_method_def(
        self, node, name: str
    ) -> tuple[str, str | None, bool, bool] | None:
        if (
            self._should_skip_method_def(node, name)
            or self._has_override_modifier(node)
            or self._overrides_dependency_method(node)
        ):
            return None
        decorated_method = False
        is_ts_private = False
        if node.parent is not None and node.parent.type == "method_definition":
            from .ts_private_members import has_ts_private_modifier

            decorated_method = _method_has_decorator(node.parent)
            is_ts_private = has_ts_private_modifier(node.parent, self.source)
        class_name = self._find_containing_class(node)
        qualified_name = f"{class_name}.{name}" if class_name else name
        return qualified_name, class_name, decorated_method, is_ts_private

    def _apply_def_signals(
        self,
        definition: Definition,
        node,
        *,
        is_ambient: bool,
        extra_signal: str | None,
    ) -> None:
        if self._is_declaration_file or is_ambient:
            definition.framework_signals.append("ambient declaration")
        if extra_signal:
            definition.framework_signals.append(extra_signal)
        if definition.is_exported:
            if self._has_deprecated_jsdoc(node):
                definition.framework_signals.append("deprecated export")
            if declaration_has_public_api_tag(self.source, node):
                definition.framework_signals.append("public api tag")

    def _apply_live_def_signals(
        self,
        definition: Definition,
        node,
        *,
        ns_public_tagged: bool,
        decorated_method: bool,
    ) -> None:
        if ns_public_tagged:
            definition.references = max(definition.references, 1)
            definition.framework_signals.append("public api tag")
        if decorated_method:
            definition.references = max(definition.references, 1)
            definition.framework_signals.append("decorated method")
        if (
            definition.type == "function"
            and definition.is_exported
            and self._is_route_attachment_function(node)
        ):
            definition.references = max(definition.references, 1)
            definition.framework_signals.append("route attachment export")

    def _register_def(
        self, definition: Definition, node, class_name: str | None
    ) -> None:
        self.defs.append(definition)
        if definition.type == "method":
            if class_name:
                self._class_methods.setdefault(class_name, []).append(definition)
        elif self._is_top_level_def(node):
            self._top_level_defs.setdefault(definition.name, []).append(definition)
        if definition.type in {"function", "method"}:
            self._callable_sites[node.start_byte] = definition

    def _add_def(self, node, type_name: str, extra_signal: str | None = None) -> None:
        name = self._get_text(node)
        class_name = None
        decorated_method = False
        is_ts_private = False
        ns_public_tagged = False

        if type_name == "method":
            method_info = self._prepare_method_def(node, name)
            if method_info is None:
                return
            name, class_name, decorated_method, is_ts_private = method_info
        elif type_name in {"function", "class"} and extra_signal != "type-only declaration":
            ns_path, ns_public_tagged = self._enclosing_exported_namespace_path(node)
            if ns_path:
                name = f"{ns_path}.{name}"

        is_ambient = self._is_ambient_declaration(node)
        d = Definition(name, type_name, self.file_path, node.start_point[0] + 1)
        d.decl_span = (node.start_byte, node.end_byte)
        if is_ts_private:
            d.is_private_member = True
        else:
            export_stmt = self._enclosing_export_statement(node)
            d.is_exported = (
                export_stmt is not None or self._is_declaration_file or is_ambient
            )
            if export_stmt is not None and type_name != "method":
                if any(child.type == "default" for child in export_stmt.children):
                    d.exported_names.add("default")
                else:
                    d.exported_names.add(d.simple_name)
        self._apply_def_signals(
            d, node, is_ambient=is_ambient, extra_signal=extra_signal
        )
        self._apply_live_def_signals(
            d,
            node,
            ns_public_tagged=ns_public_tagged,
            decorated_method=decorated_method,
        )
        self._register_def(d, node, class_name)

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
            if declaration.type in {
                "function_declaration",
                "generator_function_declaration",
            }:
                return (
                    declaration.child_by_field_name("parameters"),
                    declaration.child_by_field_name("body"),
                )
            if declaration.type == "variable_declarator":
                value_node = declaration.child_by_field_name("value")
                if value_node and value_node.type in _CALLABLE_VAR_VALUES:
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
                "abstract_class_declaration",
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

    _TOP_LEVEL_WRAPPERS = frozenset(
        {
            "export_statement",
            "ambient_declaration",
            "lexical_declaration",
            "variable_declaration",
            "variable_declarator",
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "abstract_class_declaration",
            "interface_declaration",
            "enum_declaration",
            "type_alias_declaration",
            "internal_module",
            "expression_statement",
        }
    )

    def _is_top_level_def(self, node) -> bool:
        current = node.parent
        while current is not None:
            if current.type == "program":
                return True
            if current.type not in self._TOP_LEVEL_WRAPPERS:
                return False
            current = current.parent
        return False

    def _containing_object_literal(self, node):
        current = node.parent
        while current:
            if current.type == "object":
                return current
            if current.type in {
                "class_body",
                "class_declaration",
                "abstract_class_declaration",
                "program",
            }:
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

    @staticmethod
    def _inside_namespace_body(node) -> bool:
        ancestor = node.parent
        while ancestor is not None and ancestor.type != "program":
            if ancestor.type in {"internal_module", "module"}:
                return True
            ancestor = ancestor.parent
        return False

    def _enclosing_export_statement(self, node):
        try:
            current = node.parent
            for _ in range(4):
                if current is None:
                    break
                if "export" in current.type:
                    return None if self._inside_namespace_body(current) else current
                # A function body is a scope boundary: a helper declared
                # inside an exported function is not exported itself.
                if current.type == "statement_block":
                    return None
                current = current.parent
        except Exception:
            pass
        return None

    def _is_exported(self, node) -> bool:
        return self._enclosing_export_statement(node) is not None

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
            d.decl_span = (node.start_byte, node.end_byte)
            if name in self._dead_branch_import_refs:
                d.references += 1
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
            d.decl_span = (alias_node.start_byte, alias_node.end_byte)
            if name in self._dead_branch_import_refs:
                d.references += 1
            self.defs.append(d)
            self.imports.append(
                {"name": name, "file": str(self.file_path), "line": line}
            )

    def _scan_raw_imports(self, sources, references) -> None:
        self.raw_imports: list[dict] = []
        self._raw_import_seen: set[tuple] = set()
        import_reads = (
            self._binding_member_reads() if sources.get("import_src") else {}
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
                    raw_import["type_only"] = True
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
                escaped_exports = []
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
                            if members is None and local in import_reads:
                                escaped_exports.append(exported)
                if paths:
                    raw_import["export_paths"] = paths
                if escaped_exports:
                    raw_import["escaped_exports"] = escaped_exports
                self.raw_imports.append(raw_import)

        for src_node in sources.get("import_require_src", []):
            source_path = self._get_text(src_node).strip("'\"")
            if source_path:
                self._append_raw_import(
                    source_path,
                    src_node.start_point[0] + 1,
                    consume_all_exports=True,
                    call_node=src_node.parent,
                    import_kind="require",
                )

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
                    raw_import["type_only"] = True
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
        from .ts_export_forwards import extract_module_export_forwards

        export_forwards = extract_module_export_forwards(
            self.root_node,
            self.source,
            is_shadowed_require=self._is_shadowed_require,
        )
        if export_forwards:
            if not self.raw_imports:
                self.raw_imports.append({"source": "", "names": [], "line": 1})
            self.raw_imports[0]["export_forwards"] = export_forwards

    def _dotted_reads(self, local: str) -> set[str]:
        """Every ``local.X`` in values, types and qualified names."""
        names: set[str] = set()
        for node in self._iter_nodes(self.root_node):
            if self._in_dead_branch(node) and not self._is_type_context_value_ref(node):
                continue
            if node.type in {"member_expression", "nested_identifier"}:
                head = node.child_by_field_name("object")
                tail = node.child_by_field_name("property")
            elif node.type == "nested_type_identifier":
                head = node.child_by_field_name("module")
                tail = node.child_by_field_name("name")
            elif node.type == "subscript_expression":
                head = node.child_by_field_name("object")
                tail = node.child_by_field_name("index")
                value = self._static_string_literal(tail)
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

    def _binding_member_reads(self):
        if self._binding_reads is None:
            from .namespace_references import namespace_member_reads

            self._binding_reads = namespace_member_reads(
                self.root_node,
                self.source,
                include_named_imports=True,
                include_local_namespaces=True,
                member_paths=True,
            )
        return self._binding_reads

    def _module_export_name(self, node) -> str:
        # ModuleExportName accepts quoted identifiers. Preserve arbitrary
        # strings that would collide with the graph's "*" or " as " syntax.
        from .core_scopes import is_js_identifier

        if node.type == "string":
            name = string_literal_value(self.source, node)
            if name and is_js_identifier(name):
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
            if node.child_count:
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

    def _static_string_literal(self, node) -> str | None:
        if node is None:
            return None
        if node.type == "string":
            raw = string_literal_value(self.source, node)
            return _unescape_static_literal(raw) if raw is not None else None
        if node.type == "template_string" and not any(
            child.type == "template_substitution" for child in node.named_children
        ):
            raw = "".join(
                self._get_text(child)
                for child in node.named_children
                if child.type in {"string_fragment", "escape_sequence"}
            )
            return _unescape_static_literal(raw)
        return None

    def _is_import_meta_url(self, node) -> bool:
        if node is None or node.type != "member_expression":
            return False
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        return (
            obj is not None
            and prop is not None
            and obj.type == "meta_property"
            and self._get_text(obj) == "import.meta"
            and self._get_text(prop) == "url"
        )

    def _is_url_constructor(self, constructor) -> bool:
        if constructor is None:
            return False
        if constructor.type == "identifier":
            return self._get_text(constructor) == "URL"
        if constructor.type == "member_expression":
            obj = constructor.child_by_field_name("object")
            prop = constructor.child_by_field_name("property")
            return (
                obj is not None
                and prop is not None
                and obj.type == "identifier"
                and self._get_text(obj) in _URL_GLOBAL_OWNERS
                and self._get_text(prop) == "URL"
            )
        return False

    def _new_url_import_source(self, new_node) -> str | None:
        if not self._is_url_constructor(new_node.child_by_field_name("constructor")):
            return None
        args = call_arguments(new_node.child_by_field_name("arguments"))
        if len(args) != 2 or not self._is_import_meta_url(args[1]):
            return None
        raw = self._static_string_literal(args[0])
        if not raw:
            return None
        cleaned = raw.split("?", 1)[0].split("#", 1)[0]
        if not cleaned or cleaned.startswith("/") or _URL_SCHEME_RE.match(cleaned):
            return None
        if cleaned.startswith(("./", "../")):
            return cleaned
        if Path(cleaned).suffix.lower() in _RAW_IMPORT_FILE_EXTENSIONS:
            return f"./{cleaned}"
        return None

    def _resolve_call_sources(self, arg_node) -> list[str]:
        found = self._string_sources_from_node(arg_node)
        if found:
            return found
        literal = self._static_string_literal(arg_node)
        return [literal] if literal else []

    def _is_string_converter(self, fn) -> bool:
        if fn is None:
            return False
        if fn.type == "identifier":
            return self._get_text(fn) == "String"
        if fn.type != "member_expression":
            return False
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        return (
            obj is not None
            and prop is not None
            and obj.type == "identifier"
            and self._get_text(obj) in _URL_GLOBAL_OWNERS
            and self._get_text(prop) == "String"
        )

    def _is_zero_arg_to_string(self, fn, args) -> bool:
        if fn is None or fn.type != "member_expression" or args:
            return False
        prop = fn.child_by_field_name("property")
        return prop is not None and self._get_text(prop) == "toString"

    def _is_worker_constructor(self, constructor) -> bool:
        if constructor is None:
            return False
        if constructor.type == "identifier":
            return self._get_text(constructor) in _WORKER_CONSTRUCTORS
        if constructor.type != "member_expression":
            return False
        obj = constructor.child_by_field_name("object")
        prop = constructor.child_by_field_name("property")
        return (
            obj is not None
            and prop is not None
            and obj.type == "identifier"
            and self._get_text(obj) in _URL_GLOBAL_OWNERS
            and self._get_text(prop) in _WORKER_CONSTRUCTORS
        )

    def _member_leaf_name(self, node) -> str:
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            return self._get_text(prop) if prop is not None else ""
        return self._get_text(node) if node.type == "identifier" else ""

    def _is_worker_loader_call(self, callee) -> bool:
        if callee is None:
            return False
        if callee.type == "identifier":
            return self._get_text(callee) == "importScripts"
        if callee.type != "member_expression":
            return False
        prop = callee.child_by_field_name("property")
        obj = callee.child_by_field_name("object")
        if prop is None or obj is None:
            return False
        prop_name = self._get_text(prop)
        owner_name = self._member_leaf_name(obj)
        if prop_name == "importScripts":
            return obj.type == "identifier" and owner_name in _URL_GLOBAL_OWNERS
        if prop_name == "register":
            return owner_name == "serviceWorker"
        return prop_name == "addModule" and owner_name in _WORKLET_OWNERS

    def _append_worker_url_import(self, source_path: str, line: int) -> None:
        if any(
            entry.get("source") == source_path and entry.get("consume_all_exports")
            for entry in self.raw_imports
        ):
            return
        self._append_raw_import(
            source_path,
            line,
            consume_all_exports=False,
            names=[],
        )

    def _record_dynamic_url_import(
        self, source_path: str, line: int, *, call_node, type_only: bool
    ) -> None:
        if not type_only:
            self.raw_imports = [
                entry
                for entry in self.raw_imports
                if not (
                    entry.get("source") == source_path
                    and not entry.get("is_reexport")
                    and not entry.get("consume_all_exports")
                    and not entry.get("type_only")
                    and entry.get("names") == []
                )
            ]
        self._append_raw_import(
            source_path,
            line,
            consume_all_exports=True,
            type_only=type_only,
            call_node=call_node,
            import_kind="dynamic",
        )

    def _scan_dynamic_raw_imports(self) -> None:
        if not self.root_node:
            return
        url_ctx = self._get_url_binding_context()

        for node in self._iter_nodes(self.root_node):
            if node.type not in {"new_expression", "lookup_type", "call_expression"}:
                continue
            if self._in_dead_branch(node) and not _inside_type_context(node):
                continue
            if node.type == "new_expression":
                if self._is_worker_constructor(node.child_by_field_name("constructor")):
                    worker_arg = first_call_argument(
                        node.child_by_field_name("arguments")
                    )
                    for _kind, spec in url_ctx.eval_expr_all(worker_arg, snapshot=True):
                        self._append_worker_url_import(spec, node.start_point[0] + 1)
                elif (
                    node.id not in url_ctx.invalidated_new_expr_ids
                    and node.id
                    not in self._get_require_provenance().create_require_base_url_ids
                ):
                    url_source = self._new_url_import_source(node)
                    if url_source:
                        self._append_worker_url_import(
                            url_source, node.start_point[0] + 1
                        )
                continue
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
                    url_resolved = url_ctx.eval_expr_all(first_arg, snapshot=True)
                    if url_resolved:
                        for _kind, spec in url_resolved:
                            self._record_dynamic_url_import(
                                spec,
                                line,
                                call_node=None if _inside_type_context(node) else node,
                                type_only=type_only,
                            )
                    else:
                        self._append_pattern_import(first_arg, line)
                continue

            if self._is_worker_loader_call(function_node):
                loader_args = (
                    call_arguments(arguments_node)
                    if self._member_leaf_name(function_node) == "importScripts"
                    else [first_arg]
                )
                for loader_arg in loader_args:
                    for _kind, spec in url_ctx.eval_expr_all(loader_arg, snapshot=True):
                        self._append_worker_url_import(spec, line)
                continue

            if self._try_record_require_call(node, function_node, first_arg, line):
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
                and property_name in {"context", "resolve"}
                and self._is_live_require_callee(object_node)
            ):
                self._record_require_member_call(
                    object_node, property_name, arguments_node, line
                )
                continue

            if object_node.type != "meta_property":
                continue
            if self._get_text(object_node) != "import.meta":
                continue

            if property_name == "resolve":
                for source_path in self._resolve_call_sources(first_arg):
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

        for tag in ("func_def", "var_def", "method_prop_def", "method_ident_def"):
            for site in self._defs_captures.get(tag, ()):
                owner = site.parent
                if owner is None:
                    continue
                if tag == "var_def":
                    owner = owner.child_by_field_name("value")
                    if owner is None or owner.type not in _CALLABLE_VAR_VALUES:
                        continue
                body = owner.child_by_field_name("body")
                if body is None:
                    continue

                # The caller's declaration is known exactly, even when several
                # callbacks have the same spelling and line. A skipped method
                # still contributes its raw pair but owns no definition edge.
                caller = self._callable_sites.get(site.start_byte)
                name = self._get_text(site)
                if tag in {"method_prop_def", "method_ident_def"}:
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

    def _member_call_targets(self, node, func) -> tuple[str, ...]:
        prop = func.child_by_field_name("property")
        if prop is None:
            return ()
        prop_text = self._get_text(prop)
        obj = func.child_by_field_name("object")
        if (
            obj is not None
            and obj.end_byte - obj.start_byte == len(b"this")
            and self._get_text(obj) == "this"
        ):
            class_name = self._find_containing_class(node)
            if class_name:
                return (f"{class_name}.{prop_text}", prop_text)
        return (prop_text,)

    def _call_expression_targets(self, node) -> tuple[str, ...]:
        func = node.child_by_field_name("function")
        if func is None:
            return ()
        if func.type == "identifier":
            return (self._get_text(func),)
        if func.type == "member_expression":
            return self._member_call_targets(node, func)
        return ()

    def _calls_in_body(self, body_node):
        dead_starts, _ = self._collect_dead_branch_spans()
        stack = [body_node]
        while stack:
            node = stack.pop()
            if dead_starts and self._in_dead_branch(node):
                continue
            if node.type == "call_expression":
                yield from self._call_expression_targets(node)
            if node.child_count:
                stack.extend(node.children)
