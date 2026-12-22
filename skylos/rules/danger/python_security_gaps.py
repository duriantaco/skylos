"""Bounded checks for concrete Python security configuration and input gaps.

Unknown values are not treated as attacker input. API checks require an import
binding; dynamic imports additionally require the existing source evidence.
"""

from __future__ import annotations

import ast
import ipaddress
import re
import string
from dataclasses import dataclass
from urllib.parse import urlsplit

from .fixed_tables import FixedTables
from .import_proof import provider_is_unshadowed
from .module_namespace import attribute_write_names, module_name_for, module_rebinding
from .untrusted_sources import (
    UntrustedSourceIndex,
    _scope_bindings,
    _unsafe_import_roots,
)

_HTTP_CALLS = {
    f"{module}.{method}"
    for module in ("requests", "httpx")
    for method in (
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
    )
} | {"urllib.request.urlopen", "urllib.request.Request"}
_PYCA_CIPHER_FACTORIES = frozenset(
    {
        "cryptography.hazmat.primitives.ciphers.Cipher",
        "cryptography.hazmat.primitives.ciphers.base.Cipher",
    }
)
_PYCRYPTODOME_AES_FACTORIES = frozenset(
    {"Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"}
)
_GRADIO_FACTORIES = {"gradio.Blocks", "gradio.Interface", "gradio.ChatInterface"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_GRAPH_QUERY_METHODS = frozenset(
    {"query", "ro_query", "run", "execute_query", "cypher", "evaluate"}
)
_CYPHER_KEYWORDS = "MATCH|MERGE|CREATE"
_CYPHER_PATTERN = re.compile(
    rf"\b(?:{_CYPHER_KEYWORDS})\s*\(\s*\w*\s*(?::|\)|\{{)", re.IGNORECASE
)
_CYPHER_START = re.compile(
    rf"\s*(?:OPTIONAL\s+MATCH|{_CYPHER_KEYWORDS}|UNWIND|WITH|CALL)\b", re.IGNORECASE
)
# danger.scan_file_with_tree sees source text instead of an AST, so it cannot
# use _CYPHER_START/_CYPHER_PATTERN.  Keep the keyword set above shared and
# look for the keyword-then-paren shape anywhere in the text: anchoring it to
# an opening quote misses a query that starts on the following line or after
# a leading clause such as WITH 1 AS one / OPTIONAL.  An escaped \n, \r or \t
# in the source text counts as a break before the keyword and as whitespace
# before the paren, since the string value holds a real one.  The lookbehinds
# keep attribute, method and function definitions such as re.match(,
# db.create( and def create( from starting the scan, and no part of the
# pattern can backtrack over a run of spaces.
_SOURCE_HINT = re.compile(
    rf"(?:(?<![\w.])|(?<=\\[nrt]))(?<!def )"
    rf"(?:{_CYPHER_KEYWORDS})(?:\s|\\[nrt])*\(",
    re.IGNORECASE,
)


def mentions_graph_query(source: str) -> bool:
    """True when source text may hold a Cypher query this module reports."""
    return _SOURCE_HINT.search(source) is not None


_NUMERIC_FORMATS = frozenset("dfeEgGxXobn%")
_NUMERIC_CONVERSIONS = frozenset({"int", "float", "bool", "len"})
_UNKNOWN = object()


@dataclass(frozen=True)
class _Alternatives:
    values: tuple


@dataclass(frozen=True)
class _EntityResolvingParser:
    line: int


@dataclass(frozen=True)
class _SafeXmlParser:
    line: int


@dataclass(frozen=True)
class _SaxParser:
    factory: ast.Call
    external_entities_line: int | None = None


@dataclass(frozen=True)
class _HmacObject:
    line: int


@dataclass(frozen=True)
class _HmacDigest:
    line: int


class _Checker(ast.NodeVisitor):
    def __init__(self, tree, file_path, findings, project_root=None):
        self.file_path = str(file_path)
        self.findings = findings
        self.bindings: dict[
            str,
            str
            | ast.AST
            | _EntityResolvingParser
            | _SafeXmlParser
            | _SaxParser
            | _HmacObject
            | _HmacDigest
            | None,
        ] = {}
        self.has_sax_parser = False
        self.container_values: dict[str, ast.AST] = {}
        self.path_arguments: dict[str, ast.AST] = {}
        self.attribute_values: dict[str, ast.AST] = {}
        self.augmented_names: set[str] = set()
        self.flask_apps: set[str] = set()
        self.flask_config_keys: set[str] = set()
        self.flask_instances: dict[str, int] = {}
        self.flask_config_instances: dict[str, int] = {}
        self.functions: list[ast.AST] = []
        self.symbols = ["<module>"]
        self.sources = None
        self.provider_sources = UntrustedSourceIndex(tree)
        self.provider_scopes = {id(tree): _scope_bindings(tree)}
        self.written_attributes, self.computed_attributes = attribute_write_names(tree)
        self.dynamic_namespace, self.rebound_globals = module_rebinding(
            tree, module_name_for(file_path)
        )
        self.unsafe_import_roots, self.unknown_global_write = _unsafe_import_roots(tree)
        self.fixed_tables = None
        self.imported_roots: dict[str, str] = {}
        self.cached_functions: set[int] = set()
        self.tree = tree
        self.project_root = project_root
        self.project_sources = None

    def _name(self, node, depth=0):
        if depth > 12:
            return None
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            if isinstance(value, str):
                if node.id in self.imported_roots:
                    bindings = dict(self.provider_scopes[id(self.tree)])
                    for function in self.functions:
                        if id(function) not in self.provider_scopes:
                            self.provider_scopes[id(function)] = _scope_bindings(
                                function
                            )
                        bindings.update(self.provider_scopes[id(function)])
                    loader = value in {
                        "importlib",
                        "importlib.import_module",
                        "builtins",
                        "builtins.__import__",
                    }
                    if (
                        (
                            self.dynamic_namespace
                            and not (loader and not self.unknown_global_write)
                        )
                        or node.id in self.rebound_globals
                        or (loader and node.id in self.unsafe_import_roots)
                        or bindings.get(node.id) != self.imported_roots[node.id]
                    ):
                        return None
                    if (
                        self.computed_attributes
                        or value.rsplit(".", 1)[-1] in self.written_attributes
                    ):
                        return None
                return value
            if isinstance(value, ast.AST):
                return self._name(value, depth + 1)
        if isinstance(node, ast.Attribute):
            base = self._name(node.value, depth + 1)
            if base:
                name = f"{base}.{node.attr}"
                if self.computed_attributes or node.attr in self.written_attributes:
                    return None
                if name in self.bindings:
                    return (
                        self.bindings[name]
                        if isinstance(self.bindings[name], str)
                        else None
                    )
                return name
        if isinstance(node, ast.Call):
            name = self._name(node.func, depth + 1)
            if name in _GRADIO_FACTORIES or name == "pathlib.Path":
                return name
        return None

    def _literal(self, node, depth=0):
        if depth > 12:
            return _UNKNOWN
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            if isinstance(value, ast.AST):
                return self._literal(value, depth + 1)
        if isinstance(node, ast.Subscript):
            value = self.container_values.get(ast.dump(node, include_attributes=False))
            if value is not None:
                return self._literal(value, depth + 1)
        if (
            isinstance(node, ast.Call)
            and self._name(node.func) in {"os.path.abspath", "os.path.normpath"}
            and node.args
        ):
            value = self._literal(node.args[0], depth + 1)
            if isinstance(value, str) and value.startswith("/"):
                # The absolute literal is already fixed; never interpret a
                # relative path using the scanner's working directory.
                return value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = (
                self._literal(node.left, depth + 1),
                self._literal(node.right, depth + 1),
            )
            if isinstance(left, str) and isinstance(right, str):
                return left + right
        return _UNKNOWN

    def _temp_root(self, node, depth=0):
        """The system-wide temporary directory itself, shared by every local user."""
        if depth > 12 or node is None:
            return False
        if isinstance(node, ast.Call):
            name = self._name(node.func)
            if name == "tempfile.gettempdir":
                return not node.args and not node.keywords
            if name == "pathlib.Path" and len(node.args) == 1 and not node.keywords:
                return self._temp_root(node.args[0], depth + 1)
            return False
        if isinstance(node, ast.Name):
            if node.id in self.augmented_names:
                return False
            if node.id in self.path_arguments:
                return self._temp_root(self.path_arguments[node.id], depth + 1)
            value = self.bindings.get(node.id)
            if isinstance(value, ast.AST):
                return self._temp_root(value, depth + 1)
            return False
        value = self._literal(node)
        return isinstance(value, str) and value.rstrip("/") in {"/tmp", "/var/tmp"}

    def _fixed_relative_part(self, node):
        value = self._literal(node)
        return (
            isinstance(value, str)
            and bool(value.strip("/"))
            and not value.startswith("/")
            and ".." not in value.split("/")
        )

    def _under_temp_root(self, head, parts, depth):
        if not parts or not all(self._fixed_relative_part(part) for part in parts):
            return False
        return self._temp_root(head, depth + 1) or self._shared_temp_path(
            head, depth + 1
        )

    def _shared_temp_call(self, node, depth):
        if any(isinstance(arg, ast.Starred) for arg in node.args) or node.keywords:
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
            return self._under_temp_root(node.func.value, node.args, depth)
        name = self._name(node.func)
        if name == "os.path.join" and node.args:
            return self._under_temp_root(node.args[0], node.args[1:], depth)
        if name == "pathlib.Path" and len(node.args) == 1:
            return self._shared_temp_path(node.args[0], depth + 1)
        if name == "pathlib.Path" and node.args:
            return self._under_temp_root(node.args[0], node.args[1:], depth)
        return False

    def _shared_temp_text(self, head, tail, depth):
        return (
            self._temp_root(head, depth + 1)
            and isinstance(tail, str)
            and tail.startswith("/")
            and self._fixed_relative_part(ast.Constant(tail.lstrip("/")))
        )

    def _shared_temp_path(self, node, depth=0):
        """A fixed, guessable location below the shared temporary directory.

        Every component after the temp root must be a known constant: a random,
        caller-supplied or otherwise unknown component is not predictable and
        is left alone.
        """
        if depth > 12 or node is None:
            return False
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return any(
                self._shared_temp_path(value, depth + 1) for value in node.values
            )
        if isinstance(node, ast.IfExp):
            return self._shared_temp_path(
                node.body, depth + 1
            ) or self._shared_temp_path(node.orelse, depth + 1)
        if isinstance(node, ast.Name):
            if node.id in self.augmented_names:
                return False
            if node.id in self.path_arguments:
                return self._shared_temp_path(self.path_arguments[node.id], depth + 1)
            value = self.bindings.get(node.id)
            if isinstance(value, ast.AST):
                return self._shared_temp_path(value, depth + 1)
            return False
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                value = self.attribute_values.get(f"{node.value.id}.{node.attr}")
                return self._shared_temp_path(value, depth + 1)
            return False
        if isinstance(node, ast.Call):
            return self._shared_temp_call(node, depth)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._under_temp_root(node.left, [node.right], depth)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if self._shared_temp_text(node.left, self._literal(node.right), depth):
                return True
        if isinstance(node, ast.JoinedStr):
            if len(node.values) != 2:
                return False
            head, tail = node.values
            return (
                isinstance(head, ast.FormattedValue)
                and head.conversion == -1
                and head.format_spec is None
                and isinstance(tail, ast.Constant)
                and self._shared_temp_text(head.value, tail.value, depth)
            )
        value = self._literal(node)
        return (
            isinstance(value, str)
            and value.startswith(("/tmp/", "/var/tmp/"))
            and value.rstrip("/") not in {"/tmp", "/var/tmp"}
        )

    def _created_directory(self, node, name):
        """``(path, exist_ok)`` of a directory-creating call, or None."""
        exist_ok = None
        if len(node.args) >= 3:
            exist_ok = node.args[2]
        path = None
        for keyword in node.keywords:
            if keyword.arg == "exist_ok":
                exist_ok = keyword.value
            elif keyword.arg == "name":
                path = keyword.value
        if name == "os.makedirs":
            if node.args:
                path = node.args[0]
            return path, exist_ok
        if isinstance(node.func, ast.Attribute) and node.func.attr == "mkdir":
            return node.func.value, exist_ok
        return None

    def _query_parts(self, node, depth=0):
        """``(text, hole)`` pieces of an interpolated string, or None."""
        if depth > 12:
            return None
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            if isinstance(value, ast.AST):
                return self._query_parts(value, depth + 1)
            return None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    parts.append((value.value, None))
                elif isinstance(value, ast.FormattedValue):
                    parts.append(("", value))
                else:
                    return None
            return parts
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and not node.keywords
            and not any(isinstance(arg, ast.Starred) for arg in node.args)
        ):
            template = self._literal(node.func.value)
            if not isinstance(template, str):
                return None
            parts = []
            position = 0
            try:
                fields = list(string.Formatter().parse(template))
            except ValueError:
                return None
            for text, field, _spec, _conversion in fields:
                parts.append((text, None))
                if field is None:
                    continue
                if field == "":
                    index = position
                    position += 1
                elif field.isdigit():
                    index = int(field)
                else:
                    return None
                if index >= len(node.args):
                    return None
                parts.append(("", node.args[index]))
            return parts
        return None

    def _fixed_query_value(self, hole):
        node = hole
        if isinstance(hole, ast.FormattedValue):
            spec = hole.format_spec
            if (
                isinstance(spec, ast.JoinedStr)
                and len(spec.values) == 1
                and isinstance(spec.values[0], ast.Constant)
                and str(spec.values[0].value)[-1:] in _NUMERIC_FORMATS
            ):
                return True
            node = hole.value
        if self._literal(node) is not _UNKNOWN:
            return True
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in _NUMERIC_CONVERSIONS
            and self.bindings.get(node.func.id) is None
        )

    def _quoted_graph_value(self, node):
        """An unknown value interpolated inside a quoted string of a Cypher query.

        The text must begin as a Cypher statement, so prose, prompts and shell
        commands that merely mention Cypher are not query text.
        """
        parts = self._query_parts(node)
        if not parts or parts[0][1] is not None:
            return False
        text = "\x00".join(text for text, hole in parts if hole is None)
        if not _CYPHER_START.match(parts[0][0]) or not _CYPHER_PATTERN.search(text):
            return False
        quote = None
        escaped = False
        comment = False
        for text, hole in parts:
            if hole is not None:
                if quote in {"'", '"'} and not self._fixed_query_value(hole):
                    return True
                continue
            for index, char in enumerate(text):
                if comment:
                    comment = char != "\n"
                elif escaped:
                    escaped = False
                elif char == "\\" and quote in {"'", '"'}:
                    escaped = True
                elif quote is None and text[index : index + 2] == "//":
                    comment = True
                elif quote is None and char in {"'", '"', "`"}:
                    quote = char
                elif char == quote:
                    quote = None
        return False

    def _root_name(self, node):
        for _ in range(32):
            if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
                node = node.value
            elif isinstance(node, ast.Call):
                node = node.func
            else:
                break
        if isinstance(node, ast.Name):
            return node.id
        return None

    def _forget_attributes(self, base):
        prefix = base + "."
        for key in [key for key in self.attribute_values if key.startswith(prefix)]:
            del self.attribute_values[key]

    def _choices(self, node, depth=0):
        if depth > 12:
            return [None]
        if isinstance(node, ast.Name):
            return self._choices(self.bindings.get(node.id), depth + 1)
        if isinstance(node, _Alternatives):
            values = []
            for value in node.values:
                values.extend(self._choices(value, depth + 1))
            return values[:16]
        return [node] if isinstance(node, ast.AST) else [None]

    def _url_prefix(self, node, depth=0):
        """A fixed URL prefix; stop before the first unknown formatted value."""
        if depth > 12:
            return ""
        if isinstance(node, ast.Name):
            return self._url_prefix(self.bindings.get(node.id), depth + 1)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            prefix = ""
            for part in node.values:
                if not isinstance(part, ast.Constant) or not isinstance(
                    part.value, str
                ):
                    break
                prefix += part.value
            return prefix
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._literal(node.left)
            prefix = self._url_prefix(node.left, depth + 1)
            if isinstance(left, str):
                prefix += self._url_prefix(node.right, depth + 1)
            return prefix
        return ""

    def _emit(self, node, rule, severity, message, evidence=None):
        finding = {
            "rule_id": rule,
            "severity": severity,
            "message": message,
            "file": self.file_path,
            "line": node.lineno,
            "col": node.col_offset,
            "symbol": self.symbols[-1],
        }
        if evidence:
            if evidence.get("resolution_incomplete"):
                sink = (
                    "dynamic Python import" if rule == "SKY-D357"
                    else "subprocess argument vector"
                )
                finding["message"] = (
                    f"Caller analysis could not complete for this {sink}; "
                    "review its input source."
                )
                finding["metadata"] = {
                    "source_status": "incomplete",
                    "source_provenance": {
                        "status": "incomplete",
                        "limits": [evidence["resolution_incomplete"]],
                    },
                }
            else:
                finding["security_evidence"] = evidence
        self.findings.append(finding)

    def visit_Import(self, node):
        for alias in node.names:
            self.bindings[alias.asname or alias.name.split(".")[0]] = (
                alias.name if alias.asname else alias.name.split(".")[0]
            )
            self.imported_roots[alias.asname or alias.name.split(".")[0]] = (
                alias.name if alias.asname else alias.name.split(".")[0]
            )

    def visit_ImportFrom(self, node):
        if node.level or not node.module:
            return
        for alias in node.names:
            if alias.name != "*":
                self.bindings[alias.asname or alias.name] = (
                    f"{node.module}.{alias.name}"
                )
                self.imported_roots[alias.asname or alias.name] = (
                    f"{node.module}.{alias.name}"
                )

    def _entity_resolving_parser(self, node):
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            return value if isinstance(value, _EntityResolvingParser) else None
        if isinstance(node, ast.Call) and self._name(node.func) == "lxml.etree.XMLParser":
            options, _ = self._keywords(node)
            if self._literal(options.get("resolve_entities")) is True:
                return _EntityResolvingParser(node.lineno)
        return None

    def _safe_xml_parser(self, node):
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            return value if isinstance(value, _SafeXmlParser) else None
        if isinstance(node, ast.Call) and self._name(node.func) == "lxml.etree.XMLParser":
            options, _ = self._keywords(node)
            if self._literal(options.get("resolve_entities")) is False:
                return _SafeXmlParser(node.lineno)
        return None

    def _explicit_lxml_entity_line(self, node, is_iterparse, parser, kwargs):
        config = self._entity_resolving_parser(parser)
        if config is not None:
            return config.line
        if is_iterparse and self._literal(kwargs.get("resolve_entities")) is True:
            return node.lineno
        return None

    def _has_safe_lxml_proof(self, is_iterparse, parser, kwargs) -> bool:
        return self._safe_xml_parser(parser) is not None or (
            is_iterparse and self._literal(kwargs.get("resolve_entities")) is False
        )

    @staticmethod
    def _lxml_parser_argument(node, is_iterparse: bool, kwargs):
        if is_iterparse:
            return kwargs.get("parser")
        return kwargs.get("parser", node.args[1] if len(node.args) > 1 else None)

    @staticmethod
    def _lxml_doc_argument(node, kwargs):
        if node.args:
            return node.args[0]
        return kwargs.get("source") or kwargs.get("text")

    def _check_lxml_parse(self, node, name, kwargs):
        if not provider_is_unshadowed("lxml", self.file_path, self.project_root):
            return
        is_iterparse = name == "lxml.etree.iterparse"
        parser = self._lxml_parser_argument(node, is_iterparse, kwargs)
        explicit_line = self._explicit_lxml_entity_line(node, is_iterparse, parser, kwargs)
        if explicit_line is not None:
            self._emit(
                node,
                "SKY-D236",
                "HIGH",
                f"XML parsed with external entity resolution enabled on line {explicit_line}. "
                "Disable entity resolution when parsing untrusted XML.",
            )
            return
        if self._has_safe_lxml_proof(is_iterparse, parser, kwargs):
            return
        doc_arg = self._lxml_doc_argument(node, kwargs)
        if doc_arg is None or self._literal(doc_arg) is not _UNKNOWN:
            return
        func = self.functions[-1] if self.functions else None
        if parser is None or self.provider_sources.for_function(func).sources_in(doc_arg):
            self._emit(
                node,
                "SKY-D236",
                "HIGH",
                "lxml.etree parses XML with entity resolution enabled by default. "
                "Pass XMLParser(resolve_entities=False) when parsing untrusted XML.",
            )

    def _sax_parser(self, node):
        if isinstance(node, ast.Name):
            value = self.bindings.get(node.id)
            return value if isinstance(value, _SaxParser) else None
        if (
            isinstance(node, ast.Call)
            and not node.args
            and not node.keywords
            and self._name(node.func) == "xml.sax.make_parser"
            and provider_is_unshadowed("xml", self.file_path, self.project_root)
        ):
            self.has_sax_parser = True
            return _SaxParser(node)
        return None

    def _update_sax_parser(self, parser, replacement):
        for name, bound in self.bindings.items():
            if isinstance(bound, _SaxParser) and bound.factory is parser.factory:
                self.bindings[name] = replacement

    def _check_sax_call(self, node, name, kwargs):
        receiver = (
            self._sax_parser(node.func.value)
            if isinstance(node.func, ast.Attribute)
            else None
        )
        method = node.func.attr if receiver is not None else None
        if method == "setFeature":
            replacement = None
            if len(node.args) == 2 and not node.keywords and not (
                self.computed_attributes or method in self.written_attributes
            ):
                feature = node.args[0]
                if (
                    self._name(feature) == "xml.sax.handler.feature_external_ges"
                    or self._literal(feature) == "http://xml.org/sax/features/external-general-entities"
                ):
                    enabled = self._literal(node.args[1]) is True
                    replacement = _SaxParser(
                        receiver.factory, node.lineno if enabled else None
                    )
            self._update_sax_parser(receiver, replacement)
            return

        parser = None
        if method == "parse":
            if not self.computed_attributes and method not in self.written_attributes:
                parser = receiver
        elif name in {"xml.dom.pulldom.parse", "xml.dom.pulldom.parseString"}:
            parser_argument = kwargs.get("parser", node.args[1] if len(node.args) > 1 else None)
            parser = self._sax_parser(parser_argument)
        if parser is not None:
            if parser.external_entities_line is not None:
                self._emit(
                    node,
                    "SKY-D236",
                    "HIGH",
                    f"XML parsed with external entity resolution enabled on line {parser.external_entities_line}. "
                    "Disable entity resolution when parsing untrusted XML.",
                )
            return
        if receiver is not None:
            self._update_sax_parser(receiver, None)
        for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
            if isinstance(argument, ast.Name):
                existing = self._sax_parser(argument)
                if existing is not None:
                    self._update_sax_parser(existing, None)

    def _hmac_object(self, node):
        if isinstance(node, ast.Name):
            bound = self.bindings.get(node.id)
            return bound if isinstance(bound, _HmacObject) else None
        if not isinstance(node, ast.Call):
            return None
        if self._name(node.func) in {"hmac.new", "hmac.HMAC"}:
            return _HmacObject(node.lineno)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "copy"
            and self._hmac_object(node.func.value) is not None
        ):
            return _HmacObject(node.lineno)
        return None

    def _joined_hmac_digest(self, node: ast.JoinedStr):
        digest = None
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                continue
            if not isinstance(part, ast.FormattedValue):
                return None
            found = self._hmac_digest(part.value)
            if found is not None:
                digest = found
            elif self._literal(part.value) is _UNKNOWN:
                return None
        return digest

    def _add_hmac_digest(self, node: ast.BinOp):
        if isinstance(self._literal(node.left), str):
            return self._hmac_digest(node.right)
        if isinstance(self._literal(node.right), str):
            return self._hmac_digest(node.left)
        return None

    def _format_hmac_digest(self, node: ast.Call):
        digest = None
        for val in (*node.args, *(kw.value for kw in node.keywords)):
            found = self._hmac_digest(val)
            if found is not None:
                digest = found
            elif self._literal(val) is _UNKNOWN:
                return None
        return digest

    def _prefixed_hmac_digest(self, node):
        if isinstance(node, ast.JoinedStr):
            return self._joined_hmac_digest(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._add_hmac_digest(node)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(self._literal(node.func.value), str)
        ):
            return self._format_hmac_digest(node)
        return None

    def _hmac_digest(self, node):
        if isinstance(node, ast.Name):
            bound = self.bindings.get(node.id)
            return bound if isinstance(bound, _HmacDigest) else None
        if isinstance(node, ast.Call):
            if self._name(node.func) == "hmac.digest":
                return _HmacDigest(node.lineno)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "digest",
                "hexdigest",
            }:
                if self._hmac_object(node.func.value) is not None:
                    return _HmacDigest(node.lineno)
        return self._prefixed_hmac_digest(node)

    def visit_Compare(self, node):
        operands = [node.left, *node.comparators]
        for left, operator, right in zip(operands, node.ops, node.comparators):
            if not isinstance(operator, (ast.Eq, ast.NotEq)):
                continue
            left_digest, right_digest = self._hmac_digest(left), self._hmac_digest(right)
            if bool(left_digest) == bool(right_digest):
                continue
            other = right if left_digest else left
            if self._literal(other) is not _UNKNOWN:
                continue
            if provider_is_unshadowed("hmac", self.file_path, self.project_root):
                self._emit(
                    node, "SKY-D253", "MEDIUM",
                    "A keyed HMAC digest is compared with ordinary equality. "
                    "Use hmac.compare_digest for signature verification.",
                )
                break
        self.generic_visit(node)

    def _bind(self, target, value):
        if isinstance(target, ast.Name):
            # Capture aliases at assignment time; later rebinding the original
            # name must not change the callable that was already captured.
            self.bindings[target.id] = (
                self._mapping(value)
                or self._name(value)
                or self._entity_resolving_parser(value)
                or self._safe_xml_parser(value)
                or self._sax_parser(value)
                or self._hmac_object(value)
                or self._hmac_digest(value)
                or value
            )
            self.path_arguments.pop(target.id, None)
            self.augmented_names.discard(target.id)
            self._forget_attributes(target.id)
            if isinstance(value, ast.Name):
                self._forget_attributes(value.id)
            self.flask_apps.discard(target.id)
            self.flask_instances.pop(target.id, None)
            if isinstance(value, ast.Call) and self._name(value.func) == "flask.Flask":
                self.flask_apps.add(target.id)
                self.flask_instances[target.id] = id(value)
            elif isinstance(value, ast.Name) and value.id in self.flask_instances:
                self.flask_apps.add(target.id)
                self.flask_instances[target.id] = self.flask_instances[value.id]
            if (
                isinstance(value, ast.Call)
                and self._name(value.func) == "pathlib.Path"
                and value.args
            ):
                self.path_arguments[target.id] = value.args[0]
        elif isinstance(target, ast.Attribute):
            name = self._name(target)
            if name:
                self.bindings[name] = None
            if isinstance(target.value, ast.Name):
                key = f"{target.value.id}.{target.attr}"
                self.attribute_values.pop(key, None)
                if value is not None:
                    self.attribute_values[key] = value
        elif isinstance(target, ast.Subscript) and value is not None:
            if isinstance(target.value, ast.Name):
                self._invalidate_mapping(target.value)
            key = ast.dump(target, include_attributes=False)
            # Store and load contexts differ but identify the same container.
            self.container_values[key.replace("ctx=Store()", "ctx=Load()")] = value
            if (
                isinstance(target.value, ast.Attribute)
                and target.value.attr == "config"
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id in self.flask_apps
            ):
                self.flask_config_keys.add(key.replace("ctx=Store()", "ctx=Load()"))
                self.flask_config_instances[
                    key.replace("ctx=Store()", "ctx=Load()")
                ] = self.flask_instances[target.value.value.id]
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, None)

    def visit_Assign(self, node):
        self.visit(node.value)
        for target in node.targets:
            self._bind(target, node.value)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            self.augmented_names.add(node.target.id)
            self.path_arguments.pop(node.target.id, None)
        elif isinstance(node.target, ast.Attribute) and isinstance(
            node.target.value, ast.Name
        ):
            self.attribute_values.pop(
                f"{node.target.value.id}.{node.target.attr}", None
            )

    def visit_AnnAssign(self, node):
        if node.value:
            self.visit(node.value)
        self._bind(node.target, node.value)

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._bind(item.optional_vars, item.context_expr)
        for child in node.body:
            self.visit(child)

    visit_AsyncWith = visit_With

    def visit_For(self, node):
        self.visit(node.iter)
        self._bind(node.target, None)
        sequences = self._choices(node.iter)
        if isinstance(node.target, ast.Name) and all(
            isinstance(value, (ast.List, ast.Tuple)) for value in sequences
        ):
            elements = [element for sequence in sequences for element in sequence.elts]
            if elements and len(elements) <= 16:
                self.bindings[node.target.id] = _Alternatives(tuple(elements))
        for child in [*node.body, *node.orelse]:
            self.visit(child)

    visit_AsyncFor = visit_For

    def visit_ExceptHandler(self, node):
        if node.name:
            self.bindings[node.name] = None
        for child in node.body:
            self.visit(child)

    def _mapping(self, expression):
        for _ in range(12):
            if not isinstance(expression, ast.Name):
                break
            expression = self.bindings.get(expression.id)
        return expression if isinstance(expression, ast.Dict) else None

    def _invalidate_mapping(self, expression):
        mappings = {
            id(value)
            for value in self._choices(expression)
            if isinstance(value, ast.Dict)
        }
        if mappings:
            aliases = [
                name
                for name in self.bindings
                if any(
                    id(value) in mappings for value in self._choices(ast.Name(id=name))
                )
            ]
            for name in aliases:
                self.bindings[name] = None

    def _append_sequence(self, expression, value):
        replacements = {
            id(sequence): ast.List(elts=[*sequence.elts, value])
            for sequence in self._choices(expression)
            if isinstance(sequence, ast.List) and len(sequence.elts) < 16
        }
        for name in list(self.bindings):
            values = self._choices(ast.Name(id=name))
            if any(id(item) in replacements for item in values):
                self.bindings[name] = _Alternatives(
                    tuple(replacements.get(id(item), item) for item in values)
                )

    def _invalidate_sequence(self, expression):
        ids = {
            id(value)
            for value in self._choices(expression)
            if isinstance(value, ast.List)
        }
        for name in list(self.bindings):
            if any(id(value) in ids for value in self._choices(ast.Name(id=name))):
                self.bindings[name] = None

    def visit_FunctionDef(self, node):
        if any(
            self._name(d.func if isinstance(d, ast.Call) else d)
            in {"functools.cached_property", "functools.lru_cache", "functools.cache"}
            for d in node.decorator_list
        ):
            self.cached_functions.add(id(node))
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.bindings[node.name] = None
        outer = self.bindings.copy()
        outer_containers = self.container_values.copy()
        outer_paths = self.path_arguments.copy()
        outer_attributes = self.attribute_values
        self.attribute_values = {}
        outer_augmented = self.augmented_names
        self.augmented_names = set()
        outer_flask_apps = self.flask_apps.copy()
        outer_flask_instances = self.flask_instances.copy()
        for arg in [
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
            node.args.vararg,
            node.args.kwarg,
        ]:
            if arg:
                self.bindings[arg.arg] = None
        # A local assignment shadows an outer import throughout the function.
        stack = list(node.body)
        while stack:
            child = stack.pop()
            if isinstance(child, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
                self.bindings[getattr(child, "name", "")] = None
                continue
            if isinstance(child, ast.Name) and isinstance(
                child.ctx, (ast.Store, ast.Del)
            ):
                self.bindings[child.id] = None
            stack.extend(ast.iter_child_nodes(child))
        self.functions.append(node)
        self.symbols.append(node.name)
        for child in node.body:
            self.visit(child)
        self.symbols.pop()
        self.functions.pop()
        self.bindings = outer
        self.container_values = outer_containers
        self.path_arguments = outer_paths
        self.attribute_values = outer_attributes
        self.augmented_names = outer_augmented
        if self.attribute_values:
            for child in ast.walk(node):
                if (
                    isinstance(child, ast.Attribute)
                    and isinstance(child.ctx, (ast.Store, ast.Del))
                    and isinstance(child.value, ast.Name)
                ):
                    self.attribute_values.pop(f"{child.value.id}.{child.attr}", None)
        self.flask_apps = outer_flask_apps
        self.flask_instances = outer_flask_instances

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.bindings[node.name] = None
        outer = self.bindings.copy()
        self._index_cached_helpers(node)
        self.symbols.append(node.name)
        for child in node.body:
            self.visit(child)
        self.symbols.pop()
        self.bindings = outer

    def _index_cached_helpers(self, cls):
        methods = {
            child.name: child for child in cls.body if isinstance(child, _FUNCTIONS)
        }
        pending = [
            method
            for method in methods.values()
            if any(
                self._name(d.func if isinstance(d, ast.Call) else d)
                in {
                    "functools.cached_property",
                    "functools.lru_cache",
                    "functools.cache",
                }
                for d in method.decorator_list
            )
        ]
        rounds = 0
        while pending and rounds < 64:
            method = pending.pop()
            if id(method) in self.cached_functions:
                continue
            rounds += 1
            self.cached_functions.add(id(method))
            for child in ast.walk(method):
                # A cached render can invoke callbacks returned by a helper.
                if isinstance(child, _FUNCTIONS):
                    self.cached_functions.add(id(child))
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and isinstance(child.func.value, ast.Name)
                    and child.func.value.id in {"self", "cls"}
                ):
                    target = methods.get(child.func.attr)
                    if target and id(target) not in self.cached_functions:
                        pending.append(target)

    def visit_If(self, node):
        self.visit(node.test)
        before = self.bindings.copy()
        before_containers = self.container_values.copy()
        before_paths = self.path_arguments.copy()
        before_attributes = self.attribute_values.copy()
        for child in node.body:
            self.visit(child)
        body = self.bindings
        body_containers = self.container_values
        body_paths = self.path_arguments
        body_attributes = self.attribute_values
        self.bindings = before.copy()
        self.container_values = before_containers.copy()
        self.path_arguments = before_paths.copy()
        self.attribute_values = before_attributes.copy()
        for child in node.orelse:
            self.visit(child)
        other = self.bindings
        changed = {
            name
            for name in body.keys() | other.keys()
            if body.get(name) != other.get(name)
        }
        self.container_values = {
            key: value
            for key, value in body_containers.items()
            if self.container_values.get(key) is value
        }
        self.path_arguments = {
            key: value
            for key, value in body_paths.items()
            if self.path_arguments.get(key) is value
        }
        self.attribute_values = {
            key: value
            for key, value in body_attributes.items()
            if self.attribute_values.get(key) is value
        }
        self.bindings = {
            name: (
                None
                if name in changed and len(changed) > 1
                else self._join_binding(body.get(name), other.get(name))
            )
            for name in body.keys() | other.keys()
        }

    @staticmethod
    def _join_binding(left, right):
        if left == right:
            return left
        values = []
        for value in (left, right):
            values.extend(value.values if isinstance(value, _Alternatives) else [value])
        if len(values) <= 16 and all(
            value is None
            or isinstance(value, (ast.Dict, ast.List, ast.Tuple, ast.Constant))
            for value in values
        ):
            return _Alternatives(tuple(values))
        return None

    def _keywords(self, call):
        values = {}
        unknown = False
        for keyword in call.keywords:
            if keyword.arg is not None:
                values[keyword.arg] = keyword.value
                continue
            mapping = keyword.value
            for _ in range(12):
                if not isinstance(mapping, ast.Name):
                    break
                mapping = self.bindings.get(mapping.id)
            if not isinstance(mapping, ast.Dict) or any(
                not isinstance(key, ast.Constant) or not isinstance(key.value, str)
                for key in mapping.keys
            ):
                unknown = True
                continue
            values.update(
                {key.value: value for key, value in zip(mapping.keys, mapping.values)}
            )
        return values, unknown

    def _keyword_variants(self, call):
        variants = [({}, False)]
        for keyword in call.keywords:
            if keyword.arg is not None:
                for values, _ in variants:
                    values[keyword.arg] = keyword.value
                continue
            merged = []
            for choice in self._choices(keyword.value):
                known = isinstance(choice, ast.Dict) and all(
                    isinstance(key, ast.Constant) and isinstance(key.value, str)
                    for key in choice.keys
                )
                for values, unknown in variants:
                    updated = values.copy()
                    if known:
                        updated.update(
                            {
                                key.value: value
                                for key, value in zip(choice.keys, choice.values)
                            }
                        )
                    merged.append((updated, unknown or not known))
            if len(merged) > 16:
                return [({}, True)]
            variants = merged
        return variants

    def _check_cipher_mode(self, node, name, kwargs):
        if not provider_is_unshadowed(name, self.file_path, self.project_root):
            return
        if any(isinstance(arg, ast.Starred) for arg in node.args):
            return
        if len(node.args) > 1 and "mode" in kwargs:
            return
        mode = kwargs.get("mode", node.args[1] if len(node.args) > 1 else None)
        if name in _PYCA_CIPHER_FACTORIES:
            if not (node.args or "algorithm" in kwargs):
                return
            modes = self._choices(mode)
            uses_ecb = modes and all(
                isinstance(choice, ast.Call)
                and not (choice.args or choice.keywords)
                and self._name(choice.func)
                == "cryptography.hazmat.primitives.ciphers.modes.ECB"
                for choice in modes
            )
        else:
            if not (node.args or "key" in kwargs):
                return
            uses_ecb = self._name(mode) == name.removesuffix(".new") + ".MODE_ECB"
        if uses_ecb:
            self._emit(
                node,
                "SKY-D384",
                "MEDIUM",
                "Cipher selects ECB, which can reveal repeated plaintext blocks. Use an authenticated mode.",
            )

    def visit_Call(self, node):
        name = self._name(node.func)
        kwargs, unpacked = self._keywords(node)
        if (
            name in _PYCA_CIPHER_FACTORIES | _PYCRYPTODOME_AES_FACTORIES
            and not unpacked
        ):
            self._check_cipher_mode(node, name, kwargs)
        if name in {
            "lxml.etree.parse",
            "lxml.etree.fromstring",
            "lxml.etree.XML",
            "lxml.etree.iterparse",
        }:
            self._check_lxml_parse(node, name, kwargs)
        if (
            name
            in {
                "subprocess.Popen",
                "subprocess.run",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
            }
            and self.project_root is not None
            and not unpacked
            and ("shell" not in kwargs or self._literal(kwargs["shell"]) is False)
        ):
            imports = _scope_bindings(self.tree)
            if "shlex.split" in imports.values() or "shlex" in imports.values():
                from .project_security_sources import ProjectSources

                if self.project_sources is None:
                    self.project_sources = ProjectSources(self.project_root)
                evidence = self.project_sources.command_evidence(self.file_path, node)
                if evidence:
                    self._emit(
                        node,
                        "SKY-D212",
                        "HIGH",
                        "Untrusted input expands into command arguments without a proven option boundary; use a fixed argument allowlist or an option terminator.",
                        evidence,
                    )
        if name in {
            "jinja2.Environment",
            "jinja2.SandboxedEnvironment",
            "jinja2.sandbox.SandboxedEnvironment",
        }:
            autoescape = kwargs.get(
                "autoescape", node.args[16] if len(node.args) > 16 else None
            )
            if (
                autoescape is None
                and not unpacked
                and not any(isinstance(arg, ast.Starred) for arg in node.args)
            ) or (
                autoescape is not None and self._literal(autoescape) in (False, None)
            ):
                self._emit(
                    node,
                    "SKY-D355",
                    "HIGH",
                    "Jinja environment disables HTML autoescaping; enable autoescape or select_autoescape for HTML templates.",
                )
        if name in _HTTP_CALLS:
            position = 1 if name in {"requests.request", "httpx.request"} else 0
            url = (
                node.args[position]
                if len(node.args) > position
                else kwargs.get("url", kwargs.get("fullurl"))
            )
            value = self._literal(url)
            prefix = value if isinstance(value, str) else self._url_prefix(url)
            if prefix.lower().startswith("http://"):
                try:
                    host = urlsplit(prefix).hostname
                except ValueError:
                    host = None
                    prefix = ""
                authority_complete = isinstance(value, str) or any(
                    char in prefix[7:] for char in "/?#"
                )
                loopback = authority_complete and host == "localhost"
                try:
                    loopback = loopback or (
                        authority_complete
                        and ipaddress.ip_address(host or "").is_loopback
                    )
                except ValueError:
                    pass
                if prefix and (host or not isinstance(value, str)) and not loopback:
                    self._emit(
                        node,
                        "SKY-D356",
                        "MEDIUM",
                        "Outbound request URL has an explicit cleartext HTTP scheme; use HTTPS to protect data in transit.",
                    )
        if name in {"importlib.import_module", "builtins.__import__"} or (
            isinstance(node.func, ast.Name)
            and node.func.id == "__import__"
            and "__import__" not in self.bindings
            and not self.unknown_global_write
            and "__import__" not in self.unsafe_import_roots
        ):
            if self.sources is None:
                self.sources = UntrustedSourceIndex(self.tree, follow_local_calls=True)
            arg = node.args[0] if node.args else kwargs.get("name")
            fixed = self._chooses_fixed_module(arg)
            evidence = None
            if not fixed:
                evidence = self.sources.evidence(
                    self.functions[-1] if self.functions else None,
                    arg,
                    sink="dynamic Python import",
                    missing_guard="select a module from a fixed allowlist",
                    evidence_kind="python_dynamic_import_taint",
                )
            if evidence is None and self.functions and not fixed:
                evidence = self._module_import_source(self.functions[-1], arg)
            if evidence is None and self.project_root is not None and not fixed:
                from .project_security_sources import ProjectSources

                if self.project_sources is None:
                    self.project_sources = ProjectSources(self.project_root)
                evidence = self.project_sources.import_evidence(self.file_path, node)
            if evidence:
                self._emit(
                    node,
                    "SKY-D357",
                    "HIGH",
                    "Untrusted input selects a Python module to import; use a fixed module allowlist.",
                    evidence,
                )
        if (
            name
            and name.removesuffix(".launch") in _GRADIO_FACTORIES
            and name.endswith(".launch")
        ):
            for options, unknown in self._keyword_variants(node):
                hosts = [
                    self._literal(choice)
                    for choice in self._choices(options.get("server_name"))
                ]
                public = [host for host in hosts if host in {"0.0.0.0", "::", "[::]"}]
                if (
                    public
                    and not unknown
                    and (
                        "auth" not in options or self._literal(options["auth"]) is None
                    )
                    and (
                        "auth_dependency" not in options
                        or self._literal(options["auth_dependency"]) is None
                    )
                ):
                    evidence = {
                        "evidence_kind": "python_public_launch_branch",
                        "source": "visible launch configuration",
                        "sink": "Gradio launch",
                        "path": [
                            f"server_name can be {public[0]!r}",
                            "a visible expanded option branch has no configured auth",
                            "reaches launch()",
                        ],
                        "analysis_complete": False,
                    }
                    self._emit(
                        node,
                        "SKY-D358",
                        "HIGH",
                        "A visible Gradio launch branch binds to all interfaces without configured authentication; configure auth or restrict the bind address.",
                        evidence,
                    )
                    break
        if (
            name in {"flask.url_for", "flask.helpers.url_for"}
            and self._literal(kwargs.get("_external")) is True
            and any(id(fn) in self.cached_functions for fn in self.functions)
            and not self._fixed_flask_host()
        ):
            self._emit(
                node,
                "SKY-D359",
                "MEDIUM",
                "External Flask URL is generated while building cached content; if Host comes from clients, validate it or configure SERVER_NAME before caching absolute links.",
            )
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in _GRAPH_QUERY_METHODS
            and (node.args or kwargs)
        ):
            query = kwargs.get("query") or kwargs.get("query_") or kwargs.get("cypher")
            if node.args:
                query = node.args[0]
            if not isinstance(name, str) and self._quoted_graph_value(query):
                self._emit(
                    node,
                    "SKY-D211",
                    "MEDIUM",
                    "Review this graph query: a value is interpolated inside a quoted string of the Cypher text, so a quote or backslash in it changes the query. Its origin is unresolved; pass it as a query parameter.",
                    {
                        "evidence_kind": "python_graph_query_quoted_interpolation",
                        "source": "interpolated value of unresolved origin",
                        "sink": f"Cypher text passed to .{node.func.attr}()",
                        "path": [
                            "value is formatted into the query text",
                            "inside a quoted string literal",
                            f"reaches .{node.func.attr}()",
                        ],
                        "analysis_complete": False,
                    },
                )
                self.findings[-1]["metadata"] = {
                    "source_status": "unresolved",
                    "audit_only": True,
                }
        created = self._created_directory(node, name)
        if (
            created is not None
            and self._literal(created[1]) is True
            and self._shared_temp_path(created[0])
        ):
            self._emit(
                node,
                "SKY-D348",
                "HIGH",
                "Predictable shared temporary directory accepts an existing path; use tempfile.mkdtemp or TemporaryDirectory to create a private directory.",
            )
        self.generic_visit(node)
        if self.has_sax_parser:
            self._check_sax_call(node, name, kwargs)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"
            and len(node.args) == 1
            and not node.keywords
        ):
            self._append_sequence(node.func.value, node.args[0])
        receiver = None
        if isinstance(node.func, ast.Attribute):
            receiver = self._root_name(node.func.value)
        if receiver:
            self._forget_attributes(receiver)
        for keyword in node.keywords:
            if isinstance(keyword.value, ast.Name):
                self._forget_attributes(keyword.value.id)
        for argument in node.args:
            self._invalidate_mapping(argument)
            self._invalidate_sequence(argument)
            if isinstance(argument, ast.Name):
                self._forget_attributes(argument.id)
        for keyword in node.keywords:
            if keyword.arg is not None:
                self._invalidate_mapping(keyword.value)
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.attr
            in {"update", "setdefault", "pop", "popitem", "clear", "__setitem__"}
        ):
            self._invalidate_mapping(node.func.value)
            if not (
                node.func.attr == "update"
                and isinstance(self.bindings.get(node.func.value.id), _HmacObject)
            ):
                self.bindings[node.func.value.id] = None

    def _chooses_fixed_module(self, expression):
        """Outside data can only pick one of the names written in the file."""
        if self.fixed_tables is None:
            if self.unknown_global_write or self.dynamic_namespace:
                return False
            self.fixed_tables = FixedTables(self.tree, frozenset(self.rebound_globals))
        function = self.functions[-1] if self.functions else None
        return expression is not None and self.fixed_tables.chooses_text(
            expression, function
        )

    def _module_import_source(self, function, expression):
        if not isinstance(expression, ast.Name):
            return None
        if any(
            isinstance(node, ast.Name)
            and node.id == expression.id
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in ast.walk(function)
        ):
            return None
        definitions = [
            node
            for node in self.tree.body
            if isinstance(node, _FUNCTIONS) and node.name == function.name
        ]
        if definitions != [function]:
            return None
        parameters = [*function.args.posonlyargs, *function.args.args]
        position = next(
            (
                index
                for index, param in enumerate(parameters)
                if param.arg == expression.id
            ),
            None,
        )
        if position is None:
            return None
        pending = list(self.tree.body)
        module_nodes = []
        while pending:
            node = pending.pop()
            if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
                continue
            module_nodes.append(node)
            pending.extend(ast.iter_child_nodes(node))
        for node in module_nodes:
            if (
                isinstance(node, ast.Name)
                and node.id == function.name
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                return None
        for node in module_nodes:
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == function.name
            ):
                argument = (
                    node.args[position]
                    if len(node.args) > position
                    else next(
                        (kw.value for kw in node.keywords if kw.arg == expression.id),
                        None,
                    )
                )
                evidence = self.sources.evidence(
                    None,
                    argument,
                    sink="dynamic Python import",
                    missing_guard="select a module from a fixed allowlist",
                    evidence_kind="python_dynamic_import_taint",
                )
                if evidence:
                    evidence["path"].insert(
                        -1, f"passed as `{expression.id}` to `{function.name}`"
                    )
                    return evidence
        return None

    def _fixed_flask_host(self):
        if len(set(self.flask_instances.values())) != 1:
            return False
        constructors = 0
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            target = node.func
            parts = []
            while isinstance(target, ast.Attribute):
                parts.append(target.attr)
                target = target.value
            if isinstance(target, ast.Name):
                parts.append(target.id)
                qualified = self.provider_sources.resolved_import(
                    None, ".".join(reversed(parts))
                )
                constructors += qualified == "flask.Flask"
        if constructors != 1:
            return False
        for key, value in self.container_values.items():
            if key not in self.flask_config_keys:
                continue
            if (
                self.flask_config_instances.get(key)
                not in self.flask_instances.values()
            ):
                continue
            if "value='SERVER_NAME'" in key:
                literal = self._literal(value)
                if isinstance(literal, str) and literal:
                    return True
            if (
                "value='TRUSTED_HOSTS'" in key
                and isinstance(value, (ast.List, ast.Tuple))
                and len(value.elts) == 1
            ):
                host = self._literal(value.elts[0])
                if (
                    isinstance(host, str)
                    and host
                    and not host.startswith(".")
                    and "*" not in host
                ):
                    return True
        return False


def scan(tree, file_path, findings, *, project_root=None):
    _Checker(tree, file_path, findings, project_root=project_root).visit(tree)
