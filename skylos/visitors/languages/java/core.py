from __future__ import annotations

from tree_sitter import Language, Parser, Query, QueryCursor
import tree_sitter_java as tsj
from skylos.deadcode.java_methods import field_named_in_text, named_in_text
from skylos.visitors.base import Definition
from skylos.visitors.languages.java.annotations import (
    INERT_ANNOTATIONS,
    INERT_CLASS_ANNOTATIONS,
    INERT_FOR_OWNER,
)
from skylos.visitors.languages.java.calls import (
    JavaCalls,
    anonymous_base,
    parameter_count,
)
from skylos.visitors.languages.java.public_methods import public_method_reach
from skylos.visitors.languages.java.tree_nodes import tree_nodes
from skylos.visitors.languages.java.unused_names import UnusedNames

try:
    JAVA_LANG: Language | None = Language(tsj.language())
except Exception:
    JAVA_LANG = None

_QUERY_CACHE: dict[tuple[int, str], Query] = {}
_PARSER_CACHE: dict[int, Parser] = {}

_LIFECYCLE_METHODS: set[str] = {
    "main",
    "toString",
    "equals",
    "hashCode",
    "compareTo",
    "clone",
    "finalize",
    "close",
    "run",
    "call",
    "iterator",
    "hasNext",
    "next",
    # Servlet
    "doGet",
    "doPost",
    "doPut",
    "doDelete",
    "init",
    "destroy",
    "service",
    # Spring
    "configure",
    "onApplicationEvent",
    "afterPropertiesSet",
    # JUnit
    "setUp",
    "tearDown",
    # Android
    "onCreate",
    "onStart",
    "onResume",
    "onPause",
    "onStop",
    "onDestroy",
    "onCreateView",
    "onViewCreated",
}

# ``getDeclaredField("x")``, ``findVarHandle(A.class, "x", int.class)`` and
# ``AtomicIntegerFieldUpdater.newUpdater(A.class, "x")``.
_FIELD_LOOKUPS = ("Field", "VarHandle", "Updater")

_SERIALIZATION_HOOKS_WITHOUT_ARGS: set[str] = {
    "readObjectNoData",
    "readResolve",
    "writeReplace",
}

_SERIALIZATION_HOOKS_WITH_STREAM: dict[str, str] = {
    "readObject": "ObjectInputStream",
    "writeObject": "ObjectOutputStream",
}



class JavaMethodDefinition(Definition):
    __slots__ = (
        "java_anonymous_base",
        "java_parameters",
        "java_private",
        "java_public_reach",
        "java_variadic",
    )


_DEFS_PATTERN = """
(class_declaration name: (identifier) @class_def)
(interface_declaration name: (identifier) @iface_def)
(enum_declaration name: (identifier) @enum_def)
(record_declaration name: (identifier) @record_def)
(annotation_type_declaration name: (identifier) @annotation_def)
(method_declaration name: (identifier) @method_def)
(constructor_declaration name: (identifier) @ctor_def)
(field_declaration declarator: (variable_declarator name: (identifier) @field_def))
(import_declaration (scoped_identifier name: (identifier) @import_name))
"""

_REFS_PATTERN = """
(object_creation_expression type: (type_identifier) @ref)
(type_identifier) @type_ref
(field_access field: (identifier) @ref)
(identifier) @ident_ref
(string_literal) @string
[(block_comment) (line_comment)] @comment
"""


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


class JavaCore:
    def __init__(self, file_path: str, source_bytes: bytes) -> None:
        self.file_path: str = file_path
        self.source: bytes = source_bytes
        self.defs: list[Definition] = []
        self.refs: list[tuple[str, str]] = []
        self.imports: list[dict[str, str | int]] = []
        self._class_has_main_cache: dict[int, bool] = {}
        self.lang: Language | None = JAVA_LANG

        if self.lang:
            self.root_node = _get_parser(self.lang).parse(source_bytes).root_node
        else:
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
            captures = QueryCursor(query).captures(self.root_node)
        except Exception:
            return {}
        # They come in no fixed order.
        return {
            name: sorted(nodes, key=lambda node: node.start_byte)
            for name, nodes in captures.items()
        }

    _SELF_REF_CONTAINERS: set[str] = {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "method_declaration",
        "constructor_declaration",
        "field_declaration",
        "annotation_type_declaration",
    }

    def _is_self_ref(self, node, name: str) -> bool:
        if name not in self._container_names:
            return False
        current = node.parent
        while current:
            if current.type in self._SELF_REF_CONTAINERS:
                name_node = current.child_by_field_name("name")
                if name_node and self._get_text(name_node) == name:
                    return True
            current = current.parent
        return False

    def _find_containing_class(self, node) -> str | None:
        current = node.parent
        while current:
            if current.type in (
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
            ):
                name_node = current.child_by_field_name("name")
                if name_node:
                    return self._get_text(name_node)
            current = current.parent
        return None

    def _find_containing_method(self, node) -> str | None:
        current = node.parent
        while current:
            if current.type == "method_declaration":
                name_node = current.child_by_field_name("name")
                if name_node:
                    return self._get_text(name_node)
                return None
            current = current.parent
        return None

    def _is_exported(self, node) -> bool:
        current = node.parent
        while current:
            if current.type in (
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
                "method_declaration",
                "constructor_declaration",
                "field_declaration",
                "annotation_type_declaration",
            ):
                if current.type == "method_declaration":
                    parent = current.parent
                    if parent and parent.type == "interface_body":
                        return True
                    modifiers = current.child_by_field_name(
                        "modifiers"
                    ) or self._find_child_by_type(current, "modifiers")
                    if modifiers:
                        mod_text = self._get_text(modifiers)
                        is_public_api = "public" in mod_text or "protected" in mod_text
                        is_entrypoint_static_helper = (
                            "static" in mod_text
                            and self._containing_class_has_main(current)
                        )
                        if is_public_api and not is_entrypoint_static_helper:
                            return True
                    return False
                modifiers = current.child_by_field_name(
                    "modifiers"
                ) or self._find_child_by_type(current, "modifiers")
                if modifiers:
                    mod_text = self._get_text(modifiers)
                    if "public" in mod_text or "protected" in mod_text:
                        return True
                return False
            current = current.parent
        return False

    def _containing_class_has_main(self, node) -> bool:
        current = node.parent
        while current:
            if current.type in (
                "class_declaration",
                "enum_declaration",
                "record_declaration",
            ):
                cache_key = current.id
                cached = self._class_has_main_cache.get(cache_key)
                if cached is not None:
                    return cached
                has_main = any(
                    self._is_java_main_entrypoint(child)
                    for child in self._walk_nodes(current)
                    if child.type == "method_declaration"
                )
                self._class_has_main_cache[cache_key] = has_main
                return has_main
            current = current.parent
        return False

    def _is_java_main_entrypoint(self, method_node) -> bool:
        name_node = method_node.child_by_field_name("name")
        if name_node is None or self._get_text(name_node) != "main":
            return False

        modifiers = method_node.child_by_field_name(
            "modifiers"
        ) or self._find_child_by_type(method_node, "modifiers")
        if modifiers is None:
            return False
        mod_text = self._get_text(modifiers)
        if "public" not in mod_text or "static" not in mod_text:
            return False

        signature = self._get_text(method_node).split("{", 1)[0]
        normalized = " ".join(signature.replace("\n", " ").split())
        if " void main" not in normalized:
            return False
        if "String" not in normalized:
            return False
        return "[]" in normalized or "..." in normalized

    def _walk_nodes(self, node) -> list:
        return self._nodes.below(node)

    def _find_child_by_type(self, node, type_name: str):
        for child in node.children:
            if child.type == type_name:
                return child
        return None

    _ANNOTATED_DECL_TYPES: set[str] = {
        "annotation_type_declaration",
        "class_declaration",
        "enum_declaration",
        "field_declaration",
        "interface_declaration",
        "method_declaration",
        "constructor_declaration",
        "record_declaration",
    }

    def _declaration_for_node(self, node):
        decl = node
        while decl:
            if decl.type in self._ANNOTATED_DECL_TYPES:
                return decl
            decl = decl.parent
        return None

    def _annotation_names(self, node) -> set[str]:
        decl = self._declaration_for_node(node)
        if not decl:
            return set()

        names: set[str] = set()
        for child in decl.children:
            if child.type == "modifiers":
                for mod_child in child.children:
                    if (
                        mod_child.type == "marker_annotation"
                        or "annotation" in mod_child.type
                    ):
                        name = mod_child.child_by_field_name("name")
                        if name:
                            annotation = self._get_text(name)
                            names.add(annotation)
                            names.add(annotation.rsplit(".", 1)[-1])
        return names

    def _has_annotation(self, node, annotation_name: str) -> bool:
        return annotation_name in self._annotation_names(node)

    def _is_run_by_annotation(self, node, inert: frozenset[str]) -> bool:
        return any(
            name.rpartition(".")[2] not in inert for name in self._annotation_names(node)
        )

    def _is_java_class_entrypoint(self, name_node) -> bool:
        class_node = self._declaration_for_node(name_node)
        if class_node is None:
            return False
        if self._is_run_by_annotation(class_node, INERT_CLASS_ANNOTATIONS):
            return True
        return any(
            child.type == "method_declaration"
            and self._is_run_by_annotation(child, INERT_FOR_OWNER)
            for child in self._walk_nodes(class_node)
        )

    def _method_parameters(self, method_node) -> list:
        parameters = method_node.child_by_field_name(
            "parameters"
        ) or self._find_child_by_type(method_node, "formal_parameters")
        if parameters is None:
            return []

        return [
            child
            for child in parameters.children
            if child.type in {"formal_parameter", "spread_parameter"}
        ]

    def _is_java_serialization_hook(self, name: str, name_node) -> bool:
        method_node = name_node.parent
        if method_node is None or method_node.type != "method_declaration":
            return False

        parameters = [
            self._get_text(child) for child in self._method_parameters(method_node)
        ]
        if name in _SERIALIZATION_HOOKS_WITHOUT_ARGS:
            return len(parameters) == 0

        stream_type = _SERIALIZATION_HOOKS_WITH_STREAM.get(name)
        if stream_type is None or len(parameters) != 1:
            return False
        return stream_type in parameters[0]

    def _is_abstract_method(self, name_node) -> bool:
        method_node = name_node.parent
        if method_node is None or method_node.type != "method_declaration":
            return False

        modifiers = method_node.child_by_field_name(
            "modifiers"
        ) or self._find_child_by_type(method_node, "modifiers")
        if modifiers is None:
            return False
        return "abstract" in self._get_text(modifiers)

    @staticmethod
    def _is_class_like_receiver(name: str) -> bool:
        return bool(name) and name[0].isupper()

    def scan(self) -> None:
        if not self.root_node:
            self.raw_imports: list[dict] = []
            return

        self._defs_captures = self._run_batch("defs", _DEFS_PATTERN)
        self._refs_captures = self._run_batch("refs", _REFS_PATTERN)

        self._nodes = tree_nodes(self.root_node)
        self._container_names = {
            self._get_text(name)
            for node in self._nodes.all
            if node.type in self._SELF_REF_CONTAINERS
            and (name := node.child_by_field_name("name"))
        }
        self._unused = UnusedNames(self.root_node, self.source, self._refs_captures)
        self._unused.find(
            self._defs_captures.get("import_name", []),
            self._defs_captures.get("field_def", []),
        )
        self._scan_defs()
        self._scan_refs()
        self._scan_reflection_refs()
        self._scan_imports()
        self.raw_imports = []
        self._build_call_graph()

    def _scan_defs(self) -> None:
        c = self._defs_captures

        for node in c.get("class_def", []):
            self._add_def(node, "class")

        for node in c.get("iface_def", []):
            self._add_def(node, "class")

        for node in c.get("enum_def", []):
            self._add_def(node, "class")

        for node in c.get("record_def", []):
            self._add_def(node, "class")

        for node in c.get("annotation_def", []):
            self._add_def(node, "class")

        for node in c.get("method_def", []):
            self._add_def(node, "method")

        for node in c.get("ctor_def", []):
            name = self._get_text(node)
            self.refs.append((name, self.file_path))

        for node in c.get("field_def", []):
            self._add_def(node, "variable")

    def _add_def(self, node, type_name: str) -> None:
        name = self._get_text(node)

        if type_name == "class" and self._is_java_class_entrypoint(node):
            return
        if type_name == "method":
            if self._is_run_without_a_call(name, node):
                return
            class_name = self._find_containing_class(node)
            if class_name:
                name = f"{class_name}.{name}"

        is_unused_field = type_name == "variable" and node.start_byte in self._unused.offsets
        if is_unused_field:
            name = f"{self._find_containing_class(node)}.{name}"

        line = node.start_point[0] + 1
        is_exported = self._is_exported(node)

        if type_name == "method":
            d = JavaMethodDefinition(name, type_name, self.file_path, line)
            d.java_parameters, d.java_variadic = parameter_count(node.parent)
            d.java_anonymous_base = anonymous_base(node.parent, self.source)
            modifiers = self._find_child_by_type(node.parent, "modifiers")
            d.java_private = modifiers is not None and any(
                child.type == "private" for child in modifiers.children
            )
            d.java_public_reach = public_method_reach(node.parent, self._get_text)
        else:
            d = Definition(name, type_name, self.file_path, line)
            d.is_private_member = is_unused_field
        d.is_exported = is_exported
        self.defs.append(d)

    def _is_run_without_a_call(self, name: str, node) -> bool:
        return (
            name in _LIFECYCLE_METHODS
            or self._is_java_serialization_hook(name, node)
            or self._is_abstract_method(node)
            or self._has_annotation(node, "Override")
            or self._is_run_by_annotation(node, INERT_ANNOTATIONS)
        )

    def _scan_refs(self) -> None:
        c = self._refs_captures
        seen = set()

        calls = JavaCalls(self.root_node, self.source)
        self.refs.extend((call, self.file_path) for call in calls.references)
        not_a_use = calls.method_names | self._unused.offsets

        for node in c.get("ref", []):
            name = self._get_text(node)
            key = (name, node.start_byte)
            if key not in seen and not self._is_self_ref(node, name):
                seen.add(key)
                self.refs.append((name, self.file_path))

        for node in c.get("type_ref", []):
            parent = node.parent
            if parent and parent.type in (
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
                "annotation_type_declaration",
            ):
                continue
            name = self._get_text(node)
            if not self._is_self_ref(node, name):
                key = (name, node.start_byte)
                if key not in seen:
                    seen.add(key)
                    self.refs.append((name, self.file_path))

        for node in c.get("ident_ref", []):
            name = self._get_text(node)
            if node.start_byte in not_a_use or self._is_self_ref(node, name):
                continue
            key = (name, node.start_byte)
            if key not in seen:
                seen.add(key)
                self.refs.append((name, self.file_path))

    def _scan_reflection_refs(self) -> None:
        if self.root_node is None:
            return

        for node in self._nodes.all:
            if node.type in {"annotation", "method_invocation"}:
                self._scan_names_in_text(node)
            if node.type != "method_invocation":
                continue

            name_node = node.child_by_field_name("name")
            object_node = node.child_by_field_name("object")
            if name_node is None or object_node is None:
                continue
            if self._get_text(name_node) != "forName":
                continue
            if self._get_text(object_node) != "Class":
                continue

            class_name = self._first_string_argument(node)
            if class_name:
                self.refs.append((class_name, self.file_path))

    def _scan_names_in_text(self, node) -> None:
        """``@MethodSource("cases")`` and ``type.getDeclaredMethod("load")``."""
        named = named_in_text
        if node.type == "method_invocation":
            called = self._get_text(node.child_by_field_name("name"))
            if any(part in called for part in _FIELD_LOOKUPS):
                named = field_named_in_text
            elif "Method" not in called:
                return
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            return
        for child in self._walk_nodes(arguments):
            if child.type != "string_literal":
                continue
            name = self._get_text(child).strip('"').rpartition("#")[2].partition("(")[0]
            if name.isidentifier():
                self.refs.append((named(name), self.file_path))

    def _first_string_argument(self, invocation_node) -> str | None:
        arguments = invocation_node.child_by_field_name(
            "arguments"
        ) or self._find_child_by_type(invocation_node, "argument_list")
        if arguments is None:
            return None

        for child in self._walk_nodes(arguments):
            if child.type != "string_literal":
                continue
            raw = self._get_text(child).strip()
            if len(raw) < 2:
                continue
            if raw[0] not in {'"', "'"} or raw[-1] != raw[0]:
                continue
            value = raw[1:-1].strip()
            if value:
                return value
            return None
        return None

    def _scan_imports(self) -> None:
        c = self._defs_captures
        for node in c.get("import_name", []):
            name = self._get_text(node)
            line = node.start_point[0] + 1
            d = Definition(name, "import", self.file_path, line)
            self.defs.append(d)
            self.imports.append(
                {"name": name, "file": str(self.file_path), "line": line}
            )

    def _build_call_graph(self) -> None:
        self.call_pairs: list[tuple[str, str]] = []
        c = self._defs_captures

        for name_node in c.get("method_def", []):
            caller_name = self._get_text(name_node)
            class_name = self._find_containing_class(name_node)
            if class_name:
                caller_name = f"{class_name}.{caller_name}"
            method_node = name_node.parent
            if method_node:
                body = method_node.child_by_field_name("body")
                if body:
                    self._collect_calls_in_body(caller_name, body)

        only = self._definitions_with_own_name()
        for caller, callee in self.call_pairs:
            caller_def = only.get(caller)
            callee_def = only.get(callee)
            if caller_def and callee_def and caller_def is not callee_def:
                caller_def.calls.add(callee_def.name)
                callee_def.called_by.add(caller_def.name)

    def _definitions_with_own_name(self) -> dict[str, Definition]:
        """Of several methods called ``run``, the name alone does not tell which
        one is meant. ``JavaCalls`` finds it by the type and the arguments."""
        named: dict[str, list[Definition]] = {}
        for d in self.defs:
            for name in {d.name, d.simple_name}:
                named.setdefault(name, []).append(d)
        return {name: found[0] for name, found in named.items() if len(found) == 1}

    def _collect_calls_in_body(self, caller: str, body_node) -> None:
        stack = [body_node]
        while stack:
            node = stack.pop()
            if node.type == "method_invocation":
                name_node = node.child_by_field_name("name")
                if name_node:
                    callee = self._method_invocation_callee_name(node, name_node)
                    if callee:
                        self.call_pairs.append((caller, callee))
            for child in node.children:
                stack.append(child)

    def _method_invocation_callee_name(self, invocation_node, name_node) -> str | None:
        name = self._get_text(name_node)
        object_node = invocation_node.child_by_field_name("object")
        if object_node is None:
            return name

        object_name = self._get_text(object_node)
        if object_name in {"this", "super"}:
            return name
        if self._is_class_like_receiver(object_name):
            return f"{object_name}.{name}"
        return name
