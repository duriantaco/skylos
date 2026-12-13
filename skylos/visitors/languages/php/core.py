from __future__ import annotations

import re
from pathlib import Path

from tree_sitter import Language, Parser

try:
    import tree_sitter_php as tsphp
except ImportError:
    tsphp = None

from skylos.visitors.base import Definition
from skylos.visitors.languages.php.blade import php_string_class_refs
from skylos.deadcode.php_inheritance import OVERRIDE_PREFIX
from skylos.visitors.languages.php.callables import CallableNames, SpelledMethods

try:
    PHP_LANG: Language | None = (
        Language(tsphp.language_php()) if tsphp is not None else None
    )
except Exception:
    PHP_LANG = None

_PARSER_CACHE: dict[int, Parser] = {}

_MAGIC_METHODS = {
    "__construct",
    "__destruct",
    "__invoke",
    "__toString",
    "__get",
    "__set",
    "__isset",
    "__unset",
    "__sleep",
    "__wakeup",
    "__serialize",
    "__unserialize",
    "__call",
    "__callStatic",
    "__clone",
    "__debugInfo",
}

_PHPUNIT_LIFECYCLE = {
    "setUp",
    "tearDown",
    "setUpBeforeClass",
    "tearDownAfterClass",
}

_IMPORT_EXPR_TYPES = {
    "include_expression",
    "include_once_expression",
    "require_expression",
    "require_once_expression",
}

_CLASS_NAME_NODE_TYPES = {"name", "qualified_name", "relative_name"}
_CLASS_LIKE_DECLARATIONS = {
    "class_declaration",
    "interface_declaration",
    "trait_declaration",
    "enum_declaration",
}

# Type names that never refer to a user class: the relative class types, plus
# the scalar and pseudo types PHPDoc spells in lower case. Skipping them keeps
# an imported class named, say, ``Resource`` from matching ``@param resource``.
_NON_CLASS_TYPE_NAMES = frozenset(
    {
        "self",
        "static",
        "parent",
        "array",
        "bool",
        "boolean",
        "callable",
        "double",
        "false",
        "float",
        "int",
        "integer",
        "iterable",
        "list",
        "mixed",
        "never",
        "noreturn",
        "null",
        "numeric",
        "object",
        "resource",
        "scalar",
        "string",
        "true",
        "void",
    }
)

# PHPDoc tags whose first token is a type expression (PHPDoc, PHPStan and
# Psalm spellings). PHP tooling treats an import named in a docblock type as
# used, so these count as references to the class. Cross-reference tags
# (``@see``, ``@uses``, PHPUnit ``@covers``, inline ``{@see}``/``{@link}``) are
# documentation: like prose they keep an import, never the class itself.
_DOCBLOCK_TYPE_TAGS = frozenset(
    {
        "assert",
        "assert-if-false",
        "assert-if-true",
        "extends",
        "implements",
        "mixin",
        "param",
        "param-out",
        "property",
        "property-read",
        "property-write",
        "return",
        "self-out",
        "this-out",
        "throws",
        "use",
        "var",
        "template-extends",
        "template-implements",
        "template-use",
    }
)
_DOCBLOCK_TEMPLATE_TAGS = frozenset(
    {"template", "template-covariant", "template-contravariant"}
)
_DOCBLOCK_LINE_PREFIX_RE = re.compile(r"^[ \t]*\*(?!/)", re.MULTILINE)
_DOCBLOCK_TAG_RE = re.compile(
    r"(?:^|(?<=\s))@(?:phpstan-|psalm-|phan-)?([A-Za-z][\w-]*)", re.MULTILINE
)
_DOCBLOCK_METHOD_NAME_RE = re.compile(r"[A-Za-z_]\w*\s*\(")
_DOCBLOCK_TEMPLATE_BOUND_RE = re.compile(r"[ \t]*\w+[ \t]+(?:of|as)[ \t]+")
# Bounds a type whose brackets never close, so a typo cannot swallow the
# rest of the docblock prose.
_DOCBLOCK_MAX_TYPE_LENGTH = 4000
_DOCBLOCK_NAME_RE = re.compile(
    r"(?<![\w$\\-])\\?[A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)*(?![\w\\-])"
)
_DOCBLOCK_OPENERS = "<({["
_DOCBLOCK_CLOSERS = ">)}]"


def _docblock_type_expression(text: str) -> str:
    """Return the PHPDoc type at the start of ``text``.

    A type ends at the first whitespace outside brackets, except around
    ``|``, ``&`` and the ``:`` of a callable return type, so multi-line array
    shapes, ``array<int, Foo>``, ``callable(Foo): Bar`` and ``Foo | null``
    stay whole. A tag with nothing after it on its line has no type.
    """
    text = text.lstrip(" \t")[:_DOCBLOCK_MAX_TYPE_LENGTH]
    depth = 0
    for index, char in enumerate(text):
        if char in _DOCBLOCK_OPENERS:
            depth += 1
        elif char in _DOCBLOCK_CLOSERS:
            depth = max(depth - 1, 0)
        elif char.isspace() and depth == 0:
            before = text[:index].rstrip()[-1:]
            after = text[index:].lstrip(" \t")[:1]
            if before and (before in {"|", "&", ":"} or after in {"|", "&"}):
                continue
            return text[:index]
    return text


def _docblock_body(comment: str) -> str:
    body = comment[3:] if comment.startswith("/**") else comment
    if body.endswith("*/"):
        body = body[:-2]
    return _DOCBLOCK_LINE_PREFIX_RE.sub("", body)


def _docblock_type_texts(comment: str):
    """Yield the type expressions one docblock names."""
    body = _docblock_body(comment)
    expressions: list[str] = []
    for match in _DOCBLOCK_TAG_RE.finditer(body):
        tag = match.group(1).casefold()
        rest = body[match.end() : match.end() + _DOCBLOCK_MAX_TYPE_LENGTH]
        if tag in _DOCBLOCK_TYPE_TAGS:
            expressions.append(_docblock_type_expression(rest))
        elif tag in _DOCBLOCK_TEMPLATE_TAGS:
            bound = _DOCBLOCK_TEMPLATE_BOUND_RE.match(rest)
            if bound is not None:
                expressions.append(_docblock_type_expression(rest[bound.end() :]))
        elif tag == "method":
            # ``@method [static] ReturnType name(ParamType $p)``: apart from
            # the method name, every name in the signature is a type.
            signature = rest.split("\n", 1)[0].split(")", 1)[0]
            expressions.append(_DOCBLOCK_METHOD_NAME_RE.sub("(", signature))
    for expression in expressions:
        if expression and "://" not in expression:
            yield expression


def _get_parser(lang: Language) -> Parser:
    lang_id = id(lang)
    if lang_id not in _PARSER_CACHE:
        _PARSER_CACHE[lang_id] = Parser(lang)
    return _PARSER_CACHE[lang_id]


_NON_CONSTANT_NAME_PARENTS = frozenset(
    {
        "qualified_name",
        "namespace_name",
        "namespace_use_clause",
        "relative_name",
        "const_element",
        "enum_case",
        "class_constant_access_expression",
        "variable_name",
        "named_type",
        "base_clause",
        "class_interface_clause",
        "use_declaration",
        "object_creation_expression",
        "attribute",
        "named_label_statement",
        "goto_statement",
    }
)


def _is_test_path(file_path: str | Path) -> bool:
    lower = str(file_path).lower().replace("\\", "/")
    return (
        "/tests/" in lower or lower.endswith("test.php") or lower.endswith("tests.php")
    )


class PhpClassDefinition(Definition):
    __slots__ = ("php_abstract",)


class PhpCore:
    def __init__(self, file_path: str, source_bytes: bytes) -> None:
        self.file_path: str = file_path
        self.source: bytes = source_bytes
        self.defs: list[Definition] = []
        self.refs: list[tuple[str, str]] = []
        self.imports: list[dict[str, str | int]] = []
        self.raw_imports: list[dict[str, object]] = []
        self.call_pairs: list[tuple[str, str]] = []
        self.test_decorated_lines: set[int] = set()
        self.lang: Language | None = PHP_LANG
        self.is_test_file = _is_test_path(file_path)
        self._seen_refs: set[tuple[str, int]] = set()
        self._unresolved_member_calls: list[tuple[str, str]] = []
        self._trait_names: set[str] = set()
        self._traits_by_owner: dict[str, list[str]] = {}
        self._trait_aliases: dict[str, dict[str, set[str]]] = {}
        self._trait_precedence: dict[str, dict[str, str]] = {}
        self._trait_dispatch_refs: set[int] = set()
        self._trait_dispatch_calls: set[tuple[str, str]] = set()
        self._private_local_methods: dict[str, set[str]] = {}
        self._private_callable_parameters: dict[tuple[str, str], tuple[int, ...]] = {}
        self._spelled_methods = SpelledMethods()
        # Methods whose first parameter declares a class type, e.g. a Laravel
        # listener's ``handle(OrderShipped $event)``.
        self.class_typed_first_parameter_methods: set[str] = set()

        if self.lang:
            self.parser = _get_parser(self.lang)
            self.tree = self.parser.parse(source_bytes)
            self.root_node = self.tree.root_node
        else:
            self.tree = None
            self.root_node = None

    def traits_of(self, class_name: str) -> list[str]:
        """Resolved names of the traits ``class_name`` uses directly."""
        return list(self._traits_by_owner.get(class_name, ()))

    def _get_text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "ignore")

    def _children_of_type(self, node, type_name: str) -> list:
        return [child for child in node.children if child.type == type_name]

    def _child_by_type(self, node, type_name: str):
        for child in node.children:
            if child.type == type_name:
                return child
        return None

    def _node_name_text(self, node) -> str:
        if node is None:
            return ""
        text = self._get_text(node).strip()
        if node.type == "variable_name":
            return text.lstrip("$")
        return text

    def _qualified_symbol(self, name: str, namespace: str) -> str:
        return f"{namespace}.{name}" if namespace else name

    def _visibility(self, node, *, default_public: bool = True) -> str:
        for child in node.children:
            if child.type == "visibility_modifier":
                return self._get_text(child).strip()
        return "public" if default_public else ""

    def _is_publicish(self, node, *, default_public: bool = True) -> bool:
        return self._visibility(node, default_public=default_public) in {
            "public",
            "protected",
        }

    def _is_magic_or_test_entrypoint(
        self, method_name: str, class_bases: list[str], line: int
    ) -> bool:
        if method_name in _MAGIC_METHODS or method_name in _PHPUNIT_LIFECYCLE:
            self.test_decorated_lines.add(line)
            return True
        if self.is_test_file and method_name.startswith("test"):
            self.test_decorated_lines.add(line)
            return True
        if any(base.endswith("TestCase") for base in class_bases):
            if method_name.startswith("test") or method_name in _PHPUNIT_LIFECYCLE:
                self.test_decorated_lines.add(line)
                return True
        return False

    def _add_ref(
        self,
        name: str,
        start_byte: int,
        *,
        current_callable: str | None,
        unresolved_member: bool = False,
        trait_dispatch: bool = False,
    ) -> None:
        if not name:
            return
        qualified = name.replace("\\", ".").lstrip(".$")
        if not qualified:
            return
        if current_callable and qualified == current_callable and not unresolved_member:
            return
        key = (qualified, start_byte)
        if key in self._seen_refs:
            return
        self._seen_refs.add(key)
        if trait_dispatch:
            self._trait_dispatch_refs.add(len(self.refs))
        self.refs.append((qualified, self.file_path))
        if current_callable:
            if unresolved_member:
                self._unresolved_member_calls.append((current_callable, qualified))
            else:
                self.call_pairs.append((current_callable, qualified))
                if trait_dispatch:
                    self._trait_dispatch_calls.add((current_callable, qualified))

    def _resolve_name(
        self,
        name: str,
        *,
        namespace: str,
        aliases: dict[tuple[str, str], str],
        kind: str = "class",
        start_byte: int,
    ) -> str:
        if not name:
            return ""
        if name.startswith("\\"):
            return name.lstrip("\\").replace("\\", ".")
        parts = name.split("\\")
        if parts[0] == "namespace":
            return self._qualified_symbol(".".join(parts[1:]), namespace)
        alias_kind = "class" if len(parts) > 1 else kind
        alias_name = next(
            (
                alias
                for imported_kind, alias in aliases
                if imported_kind == alias_kind
                and (
                    alias == parts[0]
                    if alias_kind == "const"
                    else alias.casefold() == parts[0].casefold()
                )
            ),
            parts[0],
        )
        target = aliases.get((alias_kind, alias_name))
        if target:
            self._add_ref(alias_name, start_byte, current_callable=None)
            return ".".join([target, *parts[1:]])
        return self._qualified_symbol(".".join(parts), namespace)

    def _member_owner(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> str | None:
        if node is None:
            return None
        text = self._get_text(node).strip()
        if node.type == "variable_name":
            return current_class if text == "$this" else None
        if node.type == "relative_scope":
            if text in {"self", "static"}:
                return current_class
            if text == "parent" and len(class_bases) == 1:
                return class_bases[0]
            return None
        if node.type == "parenthesized_expression":
            named = node.named_children
            if len(named) == 1:
                return self._member_owner(
                    named[0],
                    namespace=namespace,
                    current_class=current_class,
                    class_bases=class_bases,
                    aliases=aliases,
                )
            return None
        if node.type == "object_creation_expression":
            node = next(
                (
                    child
                    for child in node.children
                    if child.type in {"name", "qualified_name"}
                ),
                None,
            )
            if node is None:
                return None
            text = self._get_text(node)
        elif node.type not in {"name", "qualified_name"}:
            return None
        return self._resolve_name(
            text,
            namespace=namespace,
            aliases=aliases,
            start_byte=node.start_byte,
        )

    def _extract_literal_path(self, node) -> str | None:
        if node is None:
            return None
        if node.type == "string":
            return self._get_text(node).strip("\"'")
        if node.type == "parenthesized_expression":
            for child in node.children:
                if child.type not in {"(", ")"}:
                    return self._extract_literal_path(child)
            return None
        if node.type == "binary_expression":
            parts = []
            for child in node.children:
                if child.type == ".":
                    continue
                child_value = self._extract_literal_path(child)
                if child_value is None:
                    return None
                parts.append(child_value)
            return "".join(parts)
        if node.type == "magic_constant" and self._get_text(node).strip() == "__DIR__":
            return "__DIR__/"
        return None

    def scan(self) -> None:
        if not self.root_node:
            return
        self._scan_block(
            self.root_node,
            namespace="",
            current_class=None,
            current_callable=None,
            class_bases=[],
        )
        for definition in self.defs:
            if definition.type == "method" and self._spelled_methods.selects(
                definition.simple_name
            ):
                self._add_ref(definition.name, -1, current_callable=None)
        CallableNames(
            self._get_text, self._add_ref, lambda _node: None, self._spelled_methods
        ).finish(
            {
                f"{owner}.{method}"
                for owner, methods in self._private_local_methods.items()
                for method in methods
            },
            self.refs,
        )
        self._build_call_graph()

    def _scan_block(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        current_callable: str | None,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str] | None = None,
    ) -> None:
        if aliases is None:
            aliases = {}
        active_namespace = namespace
        for child in node.children:
            if child.type == "namespace_definition":
                ns_node = self._child_by_type(child, "namespace_name")
                child_namespace = self._node_name_text(ns_node).replace("\\", ".")
                body = child.child_by_field_name("body")
                if body is not None:
                    self._scan_block(
                        body,
                        namespace=child_namespace,
                        current_class=None,
                        current_callable=None,
                        class_bases=[],
                        aliases={},
                    )
                else:
                    active_namespace = child_namespace
                    aliases = {}
                continue

            if child.type in {
                "class_declaration",
                "interface_declaration",
                "trait_declaration",
            }:
                self._scan_class_like(
                    child, namespace=active_namespace, aliases=aliases
                )
                continue

            if child.type == "enum_declaration":
                self._scan_enum(child, namespace=active_namespace, aliases=aliases)
                continue

            if child.type == "const_declaration":
                self._scan_constant_declaration(
                    child,
                    current_class=None,
                    namespace=active_namespace,
                    is_exported=False,
                )
                self._scan_subtree_refs(
                    child,
                    namespace=active_namespace,
                    current_class=current_class,
                    current_callable=current_callable,
                    class_bases=class_bases,
                    aliases=aliases,
                )
                continue

            if child.type == "function_definition":
                self._scan_function(child, namespace=active_namespace, aliases=aliases)
                continue

            if child.type == "namespace_use_declaration":
                self._scan_use_imports(child, aliases=aliases)
                continue

            if child.type in _IMPORT_EXPR_TYPES:
                self._scan_include_import(child)

            self._scan_refs_in_node(
                child,
                namespace=active_namespace,
                current_class=self._docblock_owner(
                    child, namespace=active_namespace, default=current_class
                ),
                current_callable=current_callable,
                class_bases=class_bases,
                aliases=aliases,
            )
            self._scan_block(
                child,
                namespace=active_namespace,
                current_class=current_class,
                current_callable=current_callable,
                class_bases=class_bases,
                aliases=aliases,
            )

    def _docblock_owner(self, node, *, namespace: str, default: str | None):
        """The class a docblock documents, so it cannot reference itself.

        A class docblock is the sibling just before the declaration, so
        ``@method static Builder|Self query()`` or ``@mixin Self`` on the class
        itself do not make the class used.
        """
        if node.type != "comment":
            return default
        sibling = node.next_named_sibling
        if sibling is None or sibling.type not in _CLASS_LIKE_DECLARATIONS:
            return default
        name = self._node_name_text(self._child_by_type(sibling, "name"))
        return self._qualified_symbol(name, namespace) if name else default

    def _scan_class_like(
        self, node, *, namespace: str, aliases: dict[tuple[str, str], str]
    ) -> None:
        name_node = self._child_by_type(node, "name")
        class_name = self._node_name_text(name_node)
        if not class_name:
            return
        qualified = self._qualified_symbol(class_name, namespace)
        line = name_node.start_point[0] + 1 if name_node else node.start_point[0] + 1
        class_def = PhpClassDefinition(qualified, "class", self.file_path, line)
        class_def.php_abstract = self._is_abstract(node)
        if node.type == "trait_declaration":
            self._trait_names.add(qualified)

        bases = self._scan_class_heritage(node, namespace=namespace, aliases=aliases)
        class_def.base_classes = bases
        if self._is_phpunit_test_class(node, class_name, bases):
            self.test_decorated_lines.add(line)
        self.defs.append(class_def)
        self._scan_attribute_refs(
            node, namespace=namespace, current_class=qualified, aliases=aliases
        )

        declaration_list = self._child_by_type(node, "declaration_list")
        if declaration_list is None:
            return
        self._scan_class_members(
            declaration_list,
            namespace=namespace,
            current_class=qualified,
            class_bases=bases,
            aliases=aliases,
        )

    @staticmethod
    def _is_abstract(node) -> bool:
        return any(child.type == "abstract_modifier" for child in node.children)

    def _is_phpunit_test_class(self, node, class_name: str, bases: list[str]) -> bool:
        if not self.is_test_file or not class_name.endswith("Test"):
            return False
        if self._is_abstract(node):
            return False
        return any(
            base.rsplit(".", 1)[-1].endswith(("TestCase", "Test")) for base in bases
        )

    def _scan_constant_read(self, node, aliases: dict[tuple[str, str], str]) -> None:
        text = self._get_text(node)
        if ("const", text) not in aliases:
            return
        parent = node.parent
        if parent is None or parent.type in _NON_CONSTANT_NAME_PARENTS:
            return
        for index, child in enumerate(parent.children):
            if child.start_byte == node.start_byte and child.end_byte == node.end_byte:
                if parent.field_name_for_child(index) in {"name", "function", "scope"}:
                    return
        self._add_ref(text, node.start_byte, current_callable=None)

    def _scan_class_heritage(
        self, node, *, namespace: str, aliases: dict[tuple[str, str], str]
    ) -> list[str]:
        bases: list[str] = []
        for clause_type in ("base_clause", "class_interface_clause"):
            for clause in self._children_of_type(node, clause_type):
                for child in clause.children:
                    if child.type in {"name", "qualified_name"}:
                        base_name = self._resolve_name(
                            self._node_name_text(child),
                            namespace=namespace,
                            aliases=aliases,
                            start_byte=child.start_byte,
                        )
                        bases.append(base_name)
                        self._add_ref(
                            base_name, child.start_byte, current_callable=None
                        )
        return bases

    def _scan_attribute_refs(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        aliases: dict[tuple[str, str], str],
    ) -> None:
        for attr_list in self._children_of_type(node, "attribute_list"):
            self._scan_subtree_refs(
                attr_list,
                namespace=namespace,
                current_class=current_class,
                current_callable=None,
                class_bases=[],
                aliases=aliases,
            )

    def _scan_class_members(
        self,
        declaration_list,
        *,
        namespace: str,
        current_class: str,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        # Index before walking bodies: the private dispatcher may be declared
        # after its caller. Traits have overridable consumer dispatch and are
        # deliberately outside this exact same-class proof.
        if declaration_list.parent.type == "class_declaration":
            methods = {
                self._node_name_text(child.child_by_field_name("name")): child
                for child in declaration_list.named_children
                if child.type == "method_declaration"
            }
            self._private_local_methods[current_class] = {
                name
                for name, method in methods.items()
                if self._visibility(method) == "private"
            }
            for name, method in methods.items():
                positions = self._invoked_callable_parameters(method, aliases)
                if positions:
                    self._private_callable_parameters[(current_class, name)] = positions

        for child in declaration_list.children:
            if child.type == "use_declaration":
                self._scan_trait_use(
                    child,
                    current_class=current_class,
                    namespace=namespace,
                    aliases=aliases,
                )
                continue

            if child.type == "method_declaration":
                self._scan_method(
                    child,
                    namespace=namespace,
                    current_class=current_class,
                    class_bases=class_bases,
                    aliases=aliases,
                )
                continue

            if child.type == "property_declaration":
                self._scan_property_declaration(child, current_class=current_class)
            elif child.type == "const_declaration":
                self._scan_constant_declaration(
                    child,
                    current_class=current_class,
                    namespace=namespace,
                    is_exported=self._is_publicish(child, default_public=False),
                )
            elif child.type == "enum_case":
                self._scan_enum_case(child, current_class=current_class)

            # Types, attributes, docblocks and initializer expressions of the
            # member are references even though the member is not a callable.
            self._scan_subtree_refs(
                child,
                namespace=namespace,
                current_class=current_class,
                current_callable=None,
                class_bases=class_bases,
                aliases=aliases,
            )

    def _callable_literal_truth(self, node):
        while node is not None and node.type == "parenthesized_expression":
            values = [child for child in node.named_children if child.type != "comment"]
            node = values[0] if len(values) == 1 else None
        if node is not None and node.type == "boolean":
            return self._get_text(node).casefold() == "true"
        return None

    def _callable_branch_bodies(self, node):
        """Bodies that may execute, preserving unknown condition alternatives."""
        clauses = [node] + [
            child
            for child in node.named_children
            if child.type in {"else_if_clause", "else_clause"}
        ]
        for clause in clauses:
            condition = clause.child_by_field_name("condition")
            truth = self._callable_literal_truth(condition)
            body = clause.child_by_field_name("body")
            if truth is not False and body is not None:
                yield body
            if condition is None or truth is True:
                break

    def _callable_statement_stops(self, node):
        if node.type in {
            "return_statement",
            "throw_expression",
            "exit_statement",
            "break_statement",
            "continue_statement",
        }:
            return True
        if node.type in {"while_statement", "for_statement", "do_statement"}:
            condition = node.child_by_field_name("condition")
            infinite = self._callable_literal_truth(condition) is True or (
                node.type == "for_statement" and condition is None
            )
            body = node.child_by_field_name("body")
            if infinite and body is not None:
                stack = [body]
                while stack:
                    child = stack.pop()
                    if child.type == "break_statement":
                        return False
                    stack.extend(child.named_children)
                return True
        if node.type == "expression_statement":
            return any(
                child.type == "throw_expression" for child in node.named_children
            )
        if node.type == "compound_statement":
            return any(
                self._callable_statement_stops(child) for child in node.named_children
            )
        if node.type == "if_statement":
            bodies = list(self._callable_branch_bodies(node))
            clauses = [node] + [
                child
                for child in node.named_children
                if child.type in {"else_if_clause", "else_clause"}
            ]
            complete = any(
                child.type == "else_clause"
                or self._callable_literal_truth(child.child_by_field_name("condition"))
                is True
                for child in clauses
            )
            return (
                bool(bodies)
                and complete
                and all(self._callable_statement_stops(body) for body in bodies)
            )
        return False

    def _callable_reachable_nodes(self, node):
        yield node
        if node.type == "compound_statement":
            for child in node.named_children:
                yield from self._callable_reachable_nodes(child)
                if self._callable_statement_stops(child):
                    break
        elif node.type == "if_statement":
            # Conditions themselves may invoke the callback.
            for child in [node] + list(node.named_children):
                if child is node or child.type == "else_if_clause":
                    condition = child.child_by_field_name("condition")
                    if condition is not None:
                        yield from self._callable_reachable_nodes(condition)
                    if (
                        condition is None
                        or self._callable_literal_truth(condition) is True
                    ):
                        break
            for body in self._callable_branch_bodies(node):
                yield from self._callable_reachable_nodes(body)
        elif (
            node.type in {"while_statement", "for_statement"}
            and self._callable_literal_truth(node.child_by_field_name("condition"))
            is False
        ):
            initializer = node.child_by_field_name("initialize")
            if initializer is not None:
                yield from self._callable_reachable_nodes(initializer)
            condition = node.child_by_field_name("condition")
            if condition is not None:
                yield from self._callable_reachable_nodes(condition)
        elif node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            operator = node.child_by_field_name("operator")
            truth = self._callable_literal_truth(left)
            op = self._get_text(operator).casefold() if operator is not None else ""
            if left is not None:
                yield from self._callable_reachable_nodes(left)
            if right is not None and not (
                op in {"&&", "and"}
                and truth is False
                or op in {"||", "or"}
                and truth is True
            ):
                yield from self._callable_reachable_nodes(right)
        elif node.type == "conditional_expression":
            condition = node.child_by_field_name("condition")
            if condition is not None:
                yield from self._callable_reachable_nodes(condition)
            truth = self._callable_literal_truth(condition)
            for field, possible in (
                ("body", truth is not False),
                ("alternative", truth is not True),
            ):
                branch = node.child_by_field_name(field)
                if possible and branch is not None:
                    yield from self._callable_reachable_nodes(branch)
        else:
            for child in node.named_children:
                yield from self._callable_reachable_nodes(child)

    def _invoked_callable_parameters(self, method, aliases) -> tuple[int, ...]:
        """Plain callable parameters used only as direct calls in a private body."""
        if self._visibility(method) != "private" or any(
            child.type == "static_modifier" for child in method.children
        ):
            return ()
        parameters = method.child_by_field_name("parameters")
        body = method.child_by_field_name("body")
        if parameters is None or body is None or body.has_error:
            return ()
        candidates = {}
        for index, parameter in enumerate(
            child for child in parameters.named_children if child.type != "comment"
        ):
            type_node = parameter.child_by_field_name("type")
            name = parameter.child_by_field_name("name")
            if (
                parameter.type == "simple_parameter"
                and parameter.child_by_field_name("reference_modifier") is None
                and type_node is not None
                and type_node.type == "primitive_type"
                and self._get_text(type_node).casefold() == "callable"
                and name is not None
            ):
                candidates[self._get_text(name)] = index
        if not candidates:
            return ()
        function_aliases = {
            alias.casefold(): target.casefold()
            for (kind, alias), target in aliases.items()
            if kind == "function"
        }
        try:
            reachable_offsets = {
                node.start_byte for node in self._callable_reachable_nodes(body)
            }
        except RecursionError:
            return ()
        invoked = set()
        rejected = set()
        stack = [body]
        while stack:
            node = stack.pop()
            if (
                node.type
                in {
                    "anonymous_function",
                    "arrow_function",
                    "function_definition",
                    "class_declaration",
                    "anonymous_class",
                    "dynamic_variable_name",
                    "goto_statement",
                    "try_statement",
                    "switch_statement",
                    "match_expression",
                    "yield_expression",
                    "yield_from_expression",
                }
                or node.type in _IMPORT_EXPR_TYPES
            ):
                return ()
            if node.type == "function_call_expression":
                function = node.child_by_field_name("function")
                if function is None:
                    return ()
                name = self._get_text(function).lstrip("\\").casefold()
                resolved = function_aliases.get(name, name)
                if resolved in {"extract", "parse_str", "eval", "assert"}:
                    # These can mutate locals without an assignment to the
                    # parameter; aliases and variable-variable writes count too.
                    return ()
                if function.type not in _CLASS_NAME_NODE_TYPES and (
                    function.type != "variable_name"
                    or self._get_text(function) not in candidates
                ):
                    return ()
            if node.type == "variable_name":
                name = self._get_text(node)
                if name in candidates:
                    parent = node.parent
                    arguments = parent.child_by_field_name("arguments")
                    if (
                        parent.type == "function_call_expression"
                        and parent.child_by_field_name("function") == node
                        and arguments is not None
                        and not any(
                            child.type == "variadic_placeholder"
                            for child in arguments.named_children
                        )
                    ):
                        if node.start_byte in reachable_offsets:
                            invoked.add(name)
                    else:
                        # Rebinding, aliasing, passing by reference or merely
                        # storing the parameter does not prove this callback.
                        rejected.add(name)
            stack.extend(node.named_children)
        return tuple(sorted(candidates[name] for name in invoked - rejected))

    def _scan_private_callable_arguments(
        self, node, *, current_class: str | None, current_callable: str | None
    ) -> None:
        """Resolve literal [$this, 'method'] through one private local helper."""
        if current_class is None or current_callable is None:
            return
        receiver = node.child_by_field_name("object")
        member = node.child_by_field_name("name")
        if (
            receiver is None
            or self._get_text(receiver) != "$this"
            or member is None
            or member.type != "name"
        ):
            return
        positions = self._private_callable_parameters.get(
            (current_class, self._get_text(member)), ()
        )
        if not positions:
            return
        # Closures may be created without being called. Do not turn their
        # callback arrays into edges from the enclosing method.
        ancestor = node.parent
        while ancestor is not None and ancestor.type != "method_declaration":
            if ancestor.type in {
                "anonymous_function",
                "arrow_function",
                "function_definition",
                "anonymous_class",
            }:
                return
            ancestor = ancestor.parent
        if ancestor is None:
            return
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            return
        values = []
        for argument in arguments.named_children:
            if argument.type == "comment":
                continue
            children = [
                child for child in argument.named_children if child.type != "comment"
            ]
            if (
                argument.type != "argument"
                or argument.child_by_field_name("name") is not None
                or len(children) != 1
                or children[0].type == "variadic_unpacking"
            ):
                return
            values.append(children[0])
        for index in positions:
            if (
                index >= len(values)
                or values[index].type != "array_creation_expression"
            ):
                continue
            elements = [
                child
                for child in values[index].named_children
                if child.type != "comment"
            ]
            if len(elements) != 2 or any(
                element.type != "array_element_initializer"
                or len(element.named_children) != 1
                for element in elements
            ):
                continue
            owner, target = (element.named_children[0] for element in elements)
            if self._get_text(owner) != "$this" or target.type not in {
                "string",
                "encapsed_string",
            }:
                continue
            literal = re.fullmatch(r"(['\"])([A-Za-z_]\w*)\1", self._get_text(target))
            if literal is None or literal[2] not in self._private_local_methods.get(
                current_class, ()
            ):
                continue
            self._add_ref(
                f"{current_class}.{literal[2]}",
                target.start_byte,
                current_callable=current_callable,
            )

    def _scan_trait_use(
        self,
        node,
        *,
        current_class: str,
        namespace: str,
        aliases: dict[tuple[str, str], str],
    ) -> None:
        providers = self._traits_by_owner.setdefault(current_class, [])
        for child in node.children:
            if child.type in {"name", "qualified_name"}:
                provider = self._resolve_name(
                    self._node_name_text(child),
                    namespace=namespace,
                    aliases=aliases,
                    start_byte=child.start_byte,
                )
                providers.append(provider)
                self._add_ref(provider, child.start_byte, current_callable=None)

        adaptations = self._child_by_type(node, "use_list")
        if adaptations is None:
            return
        for clause in adaptations.named_children:
            named = clause.named_children
            if not named:
                continue
            source = named[0]
            if source.type == "class_constant_access_expression":
                owner_node, member_node = source.named_children[:2]
                provider = self._resolve_name(
                    self._node_name_text(owner_node),
                    namespace=namespace,
                    aliases=aliases,
                    start_byte=owner_node.start_byte,
                )
                member = self._node_name_text(member_node)
                targets = {f"{provider}.{member}"}
            elif source.type == "name":
                member = self._node_name_text(source)
                targets = {f"{provider}.{member}" for provider in providers}
            else:
                continue
            if clause.type == "use_instead_of_clause" and len(targets) == 1:
                self._trait_precedence.setdefault(current_class, {})[member] = next(
                    iter(targets)
                )
            elif clause.type == "use_as_clause":
                alias_nodes = [child for child in named[1:] if child.type == "name"]
                if alias_nodes:
                    alias = self._node_name_text(alias_nodes[-1])
                    self._trait_aliases.setdefault(current_class, {})[alias] = targets

    def _scan_enum(
        self, node, *, namespace: str, aliases: dict[tuple[str, str], str]
    ) -> None:
        name_node = self._child_by_type(node, "name")
        enum_name = self._node_name_text(name_node)
        if not enum_name:
            return
        qualified = self._qualified_symbol(enum_name, namespace)
        enum_def = Definition(
            qualified,
            "class",
            self.file_path,
            name_node.start_point[0] + 1,
        )
        enum_def.is_exported = True
        bases = self._scan_class_heritage(node, namespace=namespace, aliases=aliases)
        enum_def.base_classes = bases
        self.defs.append(enum_def)
        self._scan_attribute_refs(
            node, namespace=namespace, current_class=qualified, aliases=aliases
        )

        declaration_list = self._child_by_type(node, "enum_declaration_list")
        if declaration_list is None:
            return
        self._scan_class_members(
            declaration_list,
            namespace=namespace,
            current_class=qualified,
            class_bases=bases,
            aliases=aliases,
        )

    def _scan_enum_case(self, case, *, current_class: str) -> None:
        case_node = self._child_by_type(case, "name")
        case_name = self._node_name_text(case_node)
        if not case_name:
            return
        d = Definition(
            f"{current_class}.{case_name}",
            "variable",
            self.file_path,
            case_node.start_point[0] + 1,
        )
        d.is_exported = True
        self.defs.append(d)

    def _scan_constant_declaration(
        self,
        node,
        *,
        current_class: str | None,
        namespace: str,
        is_exported: bool,
    ) -> None:
        for const in self._children_of_type(node, "const_element"):
            name_node = self._child_by_type(const, "name")
            const_name = self._node_name_text(name_node)
            if not const_name:
                continue
            if current_class:
                qualified = f"{current_class}.{const_name}"
            else:
                qualified = self._qualified_symbol(const_name, namespace)
            d = Definition(
                qualified,
                "variable",
                self.file_path,
                name_node.start_point[0] + 1,
            )
            d.is_exported = is_exported
            self.defs.append(d)

    def _scan_property_declaration(self, node, *, current_class: str) -> None:
        is_exported = self._is_publicish(node, default_public=False)
        for prop in self._children_of_type(node, "property_element"):
            name_node = self._child_by_type(prop, "variable_name")
            if not name_node:
                continue
            prop_name = self._node_name_text(name_node)
            line = name_node.start_point[0] + 1
            d = Definition(
                f"{current_class}.{prop_name}",
                "variable",
                self.file_path,
                line,
            )
            d.is_exported = is_exported
            self.defs.append(d)

    def _scan_method(
        self,
        node,
        *,
        namespace: str,
        current_class: str,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        name_node = self._child_by_type(node, "name")
        method_name = self._node_name_text(name_node)
        if not method_name:
            return
        line = name_node.start_point[0] + 1
        qualified = f"{current_class}.{method_name}"
        implicit_entrypoint = self._is_magic_or_test_entrypoint(
            method_name, class_bases, line
        ) or self._has_test_attribute(node, line)

        d = Definition(qualified, "method", self.file_path, line)
        d.is_exported = self._is_publicish(node) or implicit_entrypoint
        self.defs.append(d)

        params = self._child_by_type(node, "formal_parameters")
        if params is not None and self._first_parameter_has_class_type(params):
            self.class_typed_first_parameter_methods.add(qualified)
        if params is not None:
            for child in params.children:
                if child.type != "property_promotion_parameter":
                    continue
                var_node = self._child_by_type(child, "variable_name")
                if not var_node:
                    continue
                prop_name = self._node_name_text(var_node)
                prop_def = Definition(
                    f"{current_class}.{prop_name}",
                    "variable",
                    self.file_path,
                    var_node.start_point[0] + 1,
                )
                prop_def.is_exported = self._is_publicish(child, default_public=False)
                self.defs.append(prop_def)

        self._scan_signature_refs(
            node,
            namespace=namespace,
            current_class=current_class,
            current_callable=qualified,
            class_bases=class_bases,
            aliases=aliases,
        )
        body = self._child_by_type(node, "compound_statement")
        if body is not None:
            self._scan_block(
                body,
                namespace=namespace,
                current_class=current_class,
                current_callable=qualified,
                class_bases=class_bases,
                aliases=aliases,
            )

    def _scan_signature_refs(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        current_callable: str,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        """Record parameter, return and attribute types of a callable."""
        for child in node.children:
            if child.type in {"name", "compound_statement"}:
                continue
            self._scan_subtree_refs(
                child,
                namespace=namespace,
                current_class=current_class,
                current_callable=current_callable,
                class_bases=class_bases,
                aliases=aliases,
            )

    def _scan_subtree_refs(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        current_callable: str | None,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        self._scan_refs_in_node(
            node,
            namespace=namespace,
            current_class=current_class,
            current_callable=current_callable,
            class_bases=class_bases,
            aliases=aliases,
        )
        self._scan_block(
            node,
            namespace=namespace,
            current_class=current_class,
            current_callable=current_callable,
            class_bases=class_bases,
            aliases=aliases,
        )

    def _add_type_ref(
        self,
        name: str,
        start_byte: int,
        *,
        namespace: str,
        current_class: str | None,
        aliases: dict[tuple[str, str], str],
    ) -> None:
        """Reference a class named in a type position.

        A class naming itself (``self``, ``static`` or its own name in its
        signatures) does not make the class used.
        """
        if not name or name.casefold() in _NON_CLASS_TYPE_NAMES:
            return
        target = self._resolve_name(
            name,
            namespace=namespace,
            aliases=aliases,
            start_byte=start_byte,
        )
        if target and target != current_class:
            self._add_ref(target, start_byte, current_callable=None)

    def _scan_type_node_ref(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        aliases: dict[tuple[str, str], str],
    ) -> None:
        name_node = next(
            (child for child in node.children if child.type in _CLASS_NAME_NODE_TYPES),
            None,
        )
        if name_node is not None:
            self._add_type_ref(
                self._node_name_text(name_node),
                name_node.start_byte,
                namespace=namespace,
                current_class=current_class,
                aliases=aliases,
            )

    def _scan_docblock_refs(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        aliases: dict[tuple[str, str], str],
    ) -> None:
        text = self._get_text(node)
        if not text.startswith("/**"):
            return
        for expression in _docblock_type_texts(text):
            for match in _DOCBLOCK_NAME_RE.finditer(expression):
                self._add_type_ref(
                    match.group(0),
                    node.start_byte + match.start(),
                    namespace=namespace,
                    current_class=current_class,
                    aliases=aliases,
                )
        # PHP tooling (PHP-CS-Fixer, PhpStorm) keeps an import that only
        # documentation mentions, so prose that spells an imported class
        # exactly keeps the import; it does not make the class itself used.
        class_aliases = {alias for kind, alias in aliases if kind == "class"}
        if not class_aliases:
            return
        for match in _DOCBLOCK_NAME_RE.finditer(text):
            name = match.group(0)
            first_segment = name.split("\\", 1)[0]
            if first_segment in class_aliases:
                self._add_ref(
                    first_segment,
                    node.start_byte + match.start(),
                    current_callable=None,
                )

    def _first_parameter_has_class_type(self, params) -> bool:
        first = next(
            (
                child
                for child in params.named_children
                if child.type.endswith("parameter")
            ),
            None,
        )
        type_node = first.child_by_field_name("type") if first is not None else None
        if type_node is None:
            return False
        return any(
            self._node_name_text(name_node).casefold() not in _NON_CLASS_TYPE_NAMES
            for named_type in self._descendants_of_type(type_node, "named_type")
            for name_node in named_type.named_children
            if name_node.type in _CLASS_NAME_NODE_TYPES
        )

    def _has_test_attribute(self, node, line: int) -> bool:
        for attr_list in self._children_of_type(node, "attribute_list"):
            for attr in self._descendants_of_type(attr_list, "attribute"):
                name_node = self._child_by_type(attr, "name")
                attr_name = self._node_name_text(name_node)
                if attr_name != "Test" and not attr_name.endswith("\\Test"):
                    continue
                self.test_decorated_lines.add(line)
                return True
        return False

    def _scan_function(
        self, node, *, namespace: str, aliases: dict[tuple[str, str], str]
    ) -> None:
        name_node = self._child_by_type(node, "name")
        func_name = self._node_name_text(name_node)
        if not func_name:
            return
        qualified = self._qualified_symbol(func_name, namespace)
        line = name_node.start_point[0] + 1
        d = Definition(qualified, "function", self.file_path, line)
        d.is_exported = self.is_test_file and func_name.startswith("test")
        self.defs.append(d)

        self._scan_signature_refs(
            node,
            namespace=namespace,
            current_class=None,
            current_callable=qualified,
            class_bases=[],
            aliases=aliases,
        )
        body = self._child_by_type(node, "compound_statement")
        if body is not None:
            self._scan_block(
                body,
                namespace=namespace,
                current_class=None,
                current_callable=qualified,
                class_bases=[],
                aliases=aliases,
            )

    def _use_aliases(self, node):
        group_prefix = self._node_name_text(self._child_by_type(node, "namespace_name"))
        declaration_kind = (
            self._get_text(node.child_by_field_name("type"))
            if node.child_by_field_name("type")
            else "class"
        )
        for clause in self._descendants_of_type(node, "namespace_use_clause"):
            target_node = (
                clause.child_by_field_name("name")
                or self._child_by_type(clause, "qualified_name")
                or self._child_by_type(clause, "name")
            )
            alias_node = clause.child_by_field_name("alias")
            target = self._node_name_text(target_node)
            if group_prefix:
                target = f"{group_prefix}\\{target}"
            alias = self._node_name_text(alias_node) or target.split("\\")[-1]
            if not alias:
                continue
            type_node = clause.child_by_field_name("type")
            kind = self._get_text(type_node) if type_node else declaration_kind
            yield kind, alias, target.lstrip("\\").replace("\\", ".")

    def _scan_use_imports(self, node, *, aliases: dict[tuple[str, str], str]) -> None:
        names: list[str] = []
        line = node.start_point[0] + 1
        for kind, alias, target in self._use_aliases(node):
            aliases[(kind, alias)] = target
            d = Definition(alias, "import", self.file_path, line)
            self.defs.append(d)
            self.imports.append(
                {"name": alias, "file": str(self.file_path), "line": line}
            )
            names.append(alias)
        if names:
            self.raw_imports.append({"source": "use", "names": names, "line": line})

    def _descendants_of_type(self, node, type_name: str):
        if node.type == type_name:
            yield node
        for child in node.children:
            yield from self._descendants_of_type(child, type_name)

    def _scan_include_import(self, node) -> None:
        expr = None
        for child in node.children:
            if child.type not in {"include", "include_once", "require", "require_once"}:
                expr = child
                break
        source_text = ""
        if expr is not None:
            source_text = (
                self._extract_literal_path(expr) or self._get_text(expr).strip()
            )
        self.raw_imports.append(
            {"source": source_text, "names": [], "line": node.start_point[0] + 1}
        )

    def _scan_callable_names(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        current_callable: str | None,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        CallableNames(
            self._get_text,
            self._add_ref,
            lambda owner: self._member_owner(
                owner,
                namespace=namespace,
                current_class=current_class,
                class_bases=class_bases,
                aliases=aliases,
            ),
            self._spelled_methods,
        ).visit(
            node,
            namespace=namespace,
            current_class=current_class,
            current_callable=current_callable,
        )

    def _scan_refs_in_node(
        self,
        node,
        *,
        namespace: str,
        current_class: str | None,
        current_callable: str | None,
        class_bases: list[str],
        aliases: dict[tuple[str, str], str],
    ) -> None:
        self._scan_callable_names(
            node,
            namespace=namespace,
            current_class=current_class,
            current_callable=current_callable,
            class_bases=class_bases,
            aliases=aliases,
        )
        if node.type in {"string", "encapsed_string", "heredoc", "nowdoc"}:
            # ``'App\Services\Foo'`` container keys, config arrays and
            # generated-PHP strings name classes without ``::class``. The whole
            # literal is read: escape sequences split its ``string_content``.
            for qualified in php_string_class_refs(self._get_text(node)):
                self._add_ref(qualified, node.start_byte, current_callable=None)
            return

        if node.type == "name":
            self._scan_constant_read(node, aliases)
            return

        if node.type == "function_call_expression":
            name_node = node.child_by_field_name("function")
            if name_node is None or name_node.type not in {
                "name",
                "qualified_name",
                "relative_name",
            }:
                return
            self._add_ref(
                self._resolve_name(
                    self._node_name_text(name_node),
                    namespace=namespace,
                    aliases=aliases,
                    kind="function",
                    start_byte=name_node.start_byte,
                ),
                node.start_byte,
                current_callable=current_callable,
            )
            return

        if node.type in {"member_call_expression", "scoped_call_expression"}:
            name_node = node.child_by_field_name("name")
            if name_node is None or name_node.type != "name":
                return
            owner_node = node.child_by_field_name(
                "scope" if node.type == "scoped_call_expression" else "object"
            )
            owner = self._member_owner(
                owner_node,
                namespace=namespace,
                current_class=current_class,
                class_bases=class_bases,
                aliases=aliases,
            )
            member = self._node_name_text(name_node)
            if owner and node.type == "scoped_call_expression":
                self._add_ref(owner, owner_node.start_byte, current_callable=None)
            self._add_ref(
                f"{owner}.{member}" if owner else member,
                node.start_byte,
                current_callable=current_callable,
                unresolved_member=owner is None,
                trait_dispatch=current_class in self._trait_names
                and owner == current_class,
            )
            if node.type == "member_call_expression" and owner == current_class:
                self._scan_private_callable_arguments(
                    node,
                    current_class=current_class,
                    current_callable=current_callable,
                )
            return

        if node.type == "object_creation_expression":
            for child in node.children:
                if child.type in {"name", "qualified_name"}:
                    self._add_ref(
                        self._resolve_name(
                            self._node_name_text(child),
                            namespace=namespace,
                            aliases=aliases,
                            start_byte=child.start_byte,
                        ),
                        node.start_byte,
                        current_callable=None,
                    )
                    break
            return

        if node.type in {
            "member_access_expression",
            "scoped_property_access_expression",
            "class_constant_access_expression",
        }:
            name_node = node.child_by_field_name("name")
            if node.type == "class_constant_access_expression":
                named = node.named_children
                owner_node = named[0] if named else None
                name_node = named[1] if len(named) > 1 else None
            else:
                owner_node = node.child_by_field_name(
                    "scope"
                    if node.type == "scoped_property_access_expression"
                    else "object"
                )
            owner = self._member_owner(
                owner_node,
                namespace=namespace,
                current_class=current_class,
                class_bases=class_bases,
                aliases=aliases,
            )
            member = self._node_name_text(name_node)
            # A member initializer or attribute reading ``self::X`` does not
            # make its own class used.
            initializer_self_reference = (
                current_callable is None and owner == current_class
            )
            if owner == current_class and self._get_text(owner_node) in {
                "static",
                "$this",
            }:
                # The object can be a child that redeclares this member.
                self._add_ref(
                    f"{OVERRIDE_PREFIX}{owner}.{member.lstrip('$')}",
                    node.start_byte,
                    current_callable=None,
                )
            if (
                owner
                and node.type != "member_access_expression"
                and not initializer_self_reference
            ):
                self._add_ref(owner, owner_node.start_byte, current_callable=None)
            self._add_ref(
                f"{owner}.{member}" if owner and member else member,
                node.start_byte,
                current_callable=current_callable,
                unresolved_member=owner is None,
                trait_dispatch=current_class in self._trait_names
                and owner == current_class,
            )
            return

        if node.type in {"named_type", "attribute"}:
            self._scan_type_node_ref(
                node,
                namespace=namespace,
                current_class=current_class,
                aliases=aliases,
            )
            return

        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            right = node.child_by_field_name("right")
            if (
                operator is not None
                and operator.type == "instanceof"
                and right is not None
                and right.type in _CLASS_NAME_NODE_TYPES
            ):
                self._add_type_ref(
                    self._node_name_text(right),
                    right.start_byte,
                    namespace=namespace,
                    current_class=current_class,
                    aliases=aliases,
                )
            return

        if node.type == "comment":
            self._scan_docblock_refs(
                node,
                namespace=namespace,
                current_class=current_class,
                aliases=aliases,
            )
            return

        if node.type in {"base_clause", "class_interface_clause", "use_declaration"}:
            for child in node.children:
                if child.type in {"name", "qualified_name"}:
                    self._add_ref(
                        self._resolve_name(
                            self._node_name_text(child),
                            namespace=namespace,
                            aliases=aliases,
                            start_byte=child.start_byte,
                        ),
                        child.start_byte,
                        current_callable=None,
                    )

    def _build_call_graph(self) -> None:
        name_to_def = {d.name: d for d in self.defs if d.type != "import"}
        classes = {d.name: d for d in self.defs if d.type == "class"}

        def member_targets(name: str, seen: frozenset[str] = frozenset()) -> set[str]:
            if name in name_to_def:
                return {name}
            if name in seen:
                return set()
            owner, separator, member = name.rpartition(".")
            owner_def = classes.get(owner)
            if not separator or owner_def is None:
                return {name}

            next_seen = seen | {name}
            aliases = self._trait_aliases.get(owner, {}).get(member)
            preferred = self._trait_precedence.get(owner, {}).get(member)
            providers = self._traits_by_owner.get(owner, [])
            trait_members = aliases or (
                {preferred}
                if preferred
                else {f"{trait}.{member}" for trait in providers}
            )
            trait_matches: set[str] = set()
            for target in trait_members:
                trait_matches.update(member_targets(target, next_seen))
            uncertain_traits = any(
                target.rpartition(".")[0] not in classes for target in trait_members
            )
            if trait_matches and not uncertain_traits:
                return trait_matches

            inherited_matches: set[str] = set()
            for base in owner_def.base_classes:
                inherited_matches.update(member_targets(f"{base}.{member}", next_seen))
            return trait_matches | inherited_matches

        def uses_trait(owner: str, trait: str, seen: frozenset[str]) -> bool:
            if owner in seen:
                return False
            providers = self._traits_by_owner.get(owner, [])
            return trait in providers or any(
                uses_trait(provider, trait, seen | {owner}) for provider in providers
            )

        def reference_targets(name: str, *, trait_dispatch: bool) -> set[str]:
            if trait_dispatch:
                owner, _, member = name.rpartition(".")
                consumers = [
                    candidate
                    for candidate in classes
                    if candidate not in self._trait_names
                    and uses_trait(candidate, owner, frozenset())
                ]
                if consumers:
                    targets: set[str] = set()
                    for consumer in consumers:
                        targets.update(member_targets(f"{consumer}.{member}"))
                    return targets or {name}
                # A trait body in another file has no known consuming class.
                # Its $this dispatch may resolve to a class override, so keep
                # the receiver uncertain rather than claiming trait ownership.
                return (member_targets(name) or {name}) | {member}
            return member_targets(name) or {name}

        # Class declarations override traits, and traits override inherited
        # members. An unavailable trait provider stays qualified and uncertain.
        self.refs = [
            (target, file)
            for index, (name, file) in enumerate(self.refs)
            for target in sorted(
                reference_targets(
                    name, trait_dispatch=index in self._trait_dispatch_refs
                )
            )
        ]
        resolved_calls = []
        for caller, callee in self.call_pairs:
            is_trait_dispatch = (caller, callee) in self._trait_dispatch_calls
            for target in sorted(
                reference_targets(callee, trait_dispatch=is_trait_dispatch)
            ):
                if is_trait_dispatch and "." not in target:
                    self._unresolved_member_calls.append((caller, target))
                else:
                    resolved_calls.append((caller, target))
        self.call_pairs = resolved_calls
        member_candidates: dict[str, list[Definition]] = {}
        for definition in self.defs:
            if definition.type in {"method", "variable"}:
                member_candidates.setdefault(definition.simple_name, []).append(
                    definition
                )

        def add_edge(caller_def: Definition, callee_def: Definition) -> None:
            if caller_def is not callee_def:
                caller_def.calls.add(callee_def.name)
                callee_def.called_by.add(caller_def.name)

        for caller, callee in self.call_pairs:
            caller_def = name_to_def.get(caller)
            callee_def = name_to_def.get(callee)
            if caller_def and callee_def:
                add_edge(caller_def, callee_def)
            elif (
                caller_def
                and "." in callee
                and callee.rpartition(".")[0] not in classes
            ):
                # Preserve qualified edges to explicit providers in other files.
                caller_def.calls.add(callee)

        # An unresolved receiver provides no basis to choose a declaration by
        # source order. Keep all local candidate members conservatively live.
        for caller, member in self._unresolved_member_calls:
            caller_def = name_to_def.get(caller)
            if caller_def is not None:
                for candidate in member_candidates.get(member, []):
                    add_edge(caller_def, candidate)
