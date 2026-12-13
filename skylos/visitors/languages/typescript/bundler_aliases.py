"""Import aliases declared outside the nearest ``tsconfig.json``.

Three places can map ``@/x`` to a project file when no ``paths`` entry of the
nearest ``tsconfig.json`` does:

* the ``resolve.alias`` option of a JS bundler config (Vite, webpack, Rspack,
  Rsbuild, Vue CLI, Nuxt, Babel's module resolver), read as source text. Only
  values that spell a path from the config's own directory are understood:
  string literals, ``path.resolve``/``path.join`` with ``__dirname``,
  ``fileURLToPath(new URL("./src", import.meta.url))`` and constants or
  one-line helpers of the same file that return one of those;
* a framework default that needs no configuration (``FRAMEWORK_ALIASES``).

No project code runs. An alias counts only when it leads to an existing file
inside the project, so a value that cannot be read leaves the import
unresolved, as it was.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from skylos.core.source_encoding import read_ecmascript_source_no_symlink

_MAX_CONFIG_BYTES = 1_000_000
_MAX_DEPTH = 12
_PATH_MODULES = frozenset({"path", "node:path", "pathe", "upath"})
_FUNCTIONS = frozenset(
    {"arrow_function", "function_declaration", "function_expression"}
)
_WRAPPERS = frozenset(
    {
        "as_expression",
        "non_null_expression",
        "parenthesized_expression",
        "satisfies_expression",
    }
)
# A test runner's config may replace a module with a stub, so the bundler that
# builds the application is asked first.
_TEST_CONFIG = re.compile(r"^(?:vitest|jest)\b")


@dataclass(frozen=True)
class Alias:
    """``find`` and the path that replaces it, absolute or a package name."""

    find: str
    replacement: str
    exact: bool = False

    def apply(self, source: str) -> str | None:
        if source == self.find:
            return self.replacement
        if self.exact or not source.startswith(self.find + "/"):
            return None
        rest = source[len(self.find) + 1 :]
        return os.path.normpath(os.path.join(self.replacement, rest))


# ``{enabling package: {alias: candidate directories}}``, checked against each
# package's published source: ``laravel-vite-plugin`` (``defaultAliases``),
# ``@vue/cli-service`` (``lib/config/base.js``), ``@nuxt/schema`` (``alias``;
# ``srcDir`` is ``app`` when that folder exists, else the root) and
# ``@umijs/preset-umi`` (``configPlugins``).
_NUXT = {"~": ("app", "."), "@": ("app", "."), "~~": (".",), "@@": (".",)}
FRAMEWORK_ALIASES: dict[str, dict[str, tuple[str, ...]]] = {
    "laravel-vite-plugin": {"@": ("resources/js",)},
    "@vue/cli-service": {"@": ("src",)},
    "nuxt": _NUXT,
    "nuxt-nightly": _NUXT,
    "umi": {"@": ("src",)},
    "@umijs/max": {"@": ("src",)},
}


class _ConfigReader:
    """Evaluates the few path expressions an alias value is written with."""

    def __init__(self, path: str, source: bytes, root) -> None:
        self.directory = os.path.dirname(path)
        self.path = path
        self.source = source
        self.path_objects: set[str] = set()
        self.path_functions: dict[str, str] = {}
        self.values: dict[str, object] = {}
        self.reassigned: set[str] = set()
        self._collect(root)

    def text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def _bind(self, name: str, value) -> None:
        if name in self.values:
            self.reassigned.add(name)
        self.values[name] = value

    def value_of(self, name: str):
        """What the only assignment of ``name`` stores, or ``None``."""
        return None if name in self.reassigned else self.values.get(name)

    def _collect(self, root) -> None:
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == "import_statement":
                self._collect_import(node)
                continue
            if node.type == "variable_declarator":
                self._collect_declarator(node)
            elif node.type == "function_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    self._bind(self.text(name), node)
            elif node.type in {
                "assignment_expression",
                "augmented_assignment_expression",
            }:
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.reassigned.add(self.text(left))
            pending.extend(node.named_children)

    def _collect_import(self, node) -> None:
        from skylos.core.js_ast import iter_import_clause_bindings

        module = _string(self.source, node.child_by_field_name("source"))
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"),
            None,
        )
        if clause is None or module not in _PATH_MODULES:
            return
        for binding in iter_import_clause_bindings(self.source, clause):
            if binding.kind in {"default", "namespace"}:
                self.path_objects.add(binding.local)
            else:
                self.path_functions[binding.local] = binding.imported

    def _collect_declarator(self, node) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        module = self._required_module(value)
        if name.type == "identifier":
            if module in _PATH_MODULES:
                self.path_objects.add(self.text(name))
            else:
                self._bind(self.text(name), value)
        elif name.type == "object_pattern" and module in _PATH_MODULES:
            for child in name.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    self.path_functions[self.text(child)] = self.text(child)

    def _required_module(self, node) -> str | None:
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        if function is None or self.text(function) != "require":
            return None
        arguments = _arguments(node)
        return _string(self.source, arguments[0]) if len(arguments) == 1 else None

    def _is_path_object(self, node) -> bool:
        if node.type == "identifier":
            return self.text(node) in self.path_objects
        return self._required_module(node) in _PATH_MODULES

    def evaluate(self, node, scope=None, depth: int = 0) -> str | None:
        """The string this expression builds, or ``None`` when it is not known."""
        if node is None or depth > _MAX_DEPTH:
            return None
        scope = scope or {}
        if node.type in _WRAPPERS:
            inner = next(iter(node.named_children), None)
            return self.evaluate(inner, scope, depth + 1)
        if node.type == "string":
            return _string(self.source, node)
        if node.type == "template_string":
            return self._template(node, scope, depth)
        if node.type == "identifier":
            return self._identifier(self.text(node), scope, depth)
        if node.type == "member_expression":
            return self._member(node, scope, depth)
        if node.type == "binary_expression":
            return self._concatenation(node, scope, depth)
        if node.type == "call_expression":
            return self._call(node, scope, depth)
        if node.type == "new_expression":
            return self._file_url(node)
        return None

    def _identifier(self, name: str, scope, depth: int) -> str | None:
        if name in scope:
            return scope[name]
        value = self.value_of(name)
        if value is not None:
            return self.evaluate(value, {}, depth + 1)
        if name == "__dirname" and name not in self.reassigned:
            return self.directory
        return None

    def _member(self, node, scope, depth: int) -> str | None:
        text = self.text(node)
        if text == "import.meta.dirname":
            return self.directory
        if text in {"import.meta.url", "import.meta.filename"}:
            return self.path
        prop = node.child_by_field_name("property")
        if prop is not None and self.text(prop) == "pathname":
            return self.evaluate(node.child_by_field_name("object"), scope, depth + 1)
        return None

    def _template(self, node, scope, depth: int) -> str | None:
        parts = []
        for child in node.named_children:
            if child.type == "string_fragment":
                parts.append(self.text(child))
            elif child.type == "template_substitution":
                inner = next(iter(child.named_children), None)
                value = self.evaluate(inner, scope, depth + 1)
                if value is None:
                    return None
                parts.append(value)
            else:
                return None
        return "".join(parts)

    def _concatenation(self, node, scope, depth: int) -> str | None:
        operator = node.child_by_field_name("operator")
        if operator is None or self.text(operator) != "+":
            return None
        left = self.evaluate(node.child_by_field_name("left"), scope, depth + 1)
        right = self.evaluate(node.child_by_field_name("right"), scope, depth + 1)
        return None if left is None or right is None else left + right

    def _file_url(self, node) -> str | None:
        constructor = node.child_by_field_name("constructor")
        arguments = _arguments(node)
        if (
            constructor is None
            or self.text(constructor) != "URL"
            or len(arguments) != 2
            or self.text(arguments[1]) != "import.meta.url"
        ):
            return None
        relative = _string(self.source, arguments[0])
        if relative is None or not relative.startswith("."):
            return None
        return os.path.normpath(os.path.join(self.directory, relative))

    def _call(self, node, scope, depth: int) -> str | None:
        function = node.child_by_field_name("function")
        if function is None:
            return None
        arguments = _arguments(node)
        if self.text(function) == "process.cwd" and not arguments:
            return self.directory
        operation = self._path_operation(function)
        if operation is not None:
            values = [self.evaluate(item, scope, depth + 1) for item in arguments]
            if not values or None in values:
                return None
            return self._path_result(operation, values)
        if function.type != "identifier":
            return None
        name = self.text(function)
        if name == "fileURLToPath" and len(arguments) == 1:
            return self.evaluate(arguments[0], scope, depth + 1)
        return self._helper(name, arguments, scope, depth)

    def _path_operation(self, function) -> str | None:
        if function.type == "identifier":
            return self.path_functions.get(self.text(function))
        if function.type != "member_expression":
            return None
        owner = function.child_by_field_name("object")
        prop = function.child_by_field_name("property")
        if owner is None or prop is None:
            return None
        if owner.type == "member_expression":
            # ``path.posix.join`` works on the same strings.
            owner = owner.child_by_field_name("object")
        return self.text(prop) if self._is_path_object(owner) else None

    def _path_result(self, operation: str, values: list[str]) -> str | None:
        if operation == "dirname" and len(values) == 1:
            return os.path.dirname(values[0])
        if operation == "resolve":
            return os.path.normpath(os.path.join(self.directory, *values))
        if operation == "join":
            # Unlike ``resolve``, ``join`` keeps a later ``/src`` relative.
            rest = [value.lstrip("/") for value in values[1:]]
            return os.path.normpath(os.path.join(values[0], *rest))
        return None

    def _helper(self, name: str, arguments, scope, depth: int) -> str | None:
        """``const r = (dir) => path.join(__dirname, dir)`` applied to a value."""
        function = self.value_of(name)
        if function is None or function.type not in _FUNCTIONS:
            return None
        parameters = _parameter_names(self.source, function)
        result = _single_result(function)
        if parameters is None or result is None or len(parameters) != len(arguments):
            return None
        values = [self.evaluate(item, scope, depth + 1) for item in arguments]
        if None in values:
            return None
        return self.evaluate(result, dict(zip(parameters, values)), depth + 1)

    def alias_entries(self, node, depth: int = 0):
        """``(find, value node)`` pairs of an alias object or array."""
        if node is None or depth > _MAX_DEPTH:
            return
        if node.type in _WRAPPERS:
            yield from self.alias_entries(next(iter(node.named_children), None), depth + 1)
        elif node.type == "identifier":
            yield from self.alias_entries(self.value_of(self.text(node)), depth + 1)
        elif node.type == "object":
            for child in node.named_children:
                if child.type == "pair":
                    find = _key(self.source, child.child_by_field_name("key"))
                    if find:
                        yield find, child.child_by_field_name("value")
                elif child.type == "spread_element":
                    yield from self.alias_entries(
                        next(iter(child.named_children), None), depth + 1
                    )
        elif node.type == "array":
            for child in node.named_children:
                if child.type == "object":
                    yield from self._array_entry(child)

    def _array_entry(self, node):
        fields = {
            _key(self.source, child.child_by_field_name("key")): child.child_by_field_name(
                "value"
            )
            for child in node.named_children
            if child.type == "pair"
        }
        find = _string(self.source, fields.get("find"))
        if find:
            yield find, fields.get("replacement")


def _string(source: bytes, node) -> str | None:
    if node is None or node.type != "string":
        return None
    text = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    if len(text) < 2 or "\\" in text:
        return None
    return text[1:-1]


def _key(source: bytes, node) -> str | None:
    if node is None:
        return None
    if node.type in {"property_identifier", "identifier"}:
        return source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    return _string(source, node)


def _arguments(node) -> list:
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [child for child in arguments.named_children if child.type != "comment"]


def _parameter_names(source: bytes, function) -> list[str] | None:
    single = function.child_by_field_name("parameter")
    parameters = function.child_by_field_name("parameters")
    nodes = [single] if single is not None else []
    if parameters is not None:
        nodes = list(parameters.named_children)
    names = []
    for node in nodes:
        pattern = node.child_by_field_name("pattern") or node
        if pattern.type != "identifier":
            return None
        names.append(source[pattern.start_byte : pattern.end_byte].decode("utf-8"))
    return names


def _single_result(function):
    body = function.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return body
    statements = [child for child in body.named_children if child.type != "comment"]
    if len(statements) != 1 or statements[0].type != "return_statement":
        return None
    return next(iter(statements[0].named_children), None)


def _chained_aliases(reader: _ConfigReader, node):
    """``config.resolve.alias.set("@", path)`` of webpack-chain, any length."""
    function = node.child_by_field_name("function")
    if function is None or function.type != "member_expression":
        return
    prop = function.child_by_field_name("property")
    arguments = _arguments(node)
    if prop is None or reader.text(prop) != "set" or len(arguments) != 2:
        return
    base = function.child_by_field_name("object")
    while base is not None and base.type == "call_expression":
        callee = base.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return
        base = callee.child_by_field_name("object")
    if base is None or base.type != "member_expression":
        return
    owner = base.child_by_field_name("property")
    find = _string(reader.source, arguments[0])
    if find and owner is not None and reader.text(owner) == "alias":
        yield find, arguments[1]


def _config_entries(reader: _ConfigReader, root):
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "pair":
            key = _key(reader.source, node.child_by_field_name("key"))
            if key == "alias":
                yield from reader.alias_entries(node.child_by_field_name("value"))
                continue
        elif node.type == "shorthand_property_identifier":
            if reader.text(node) == "alias":
                yield from reader.alias_entries(reader.value_of("alias"))
        elif node.type == "call_expression":
            yield from _chained_aliases(reader, node)
        pending.extend(reversed(node.named_children))


def _alias(find: str, value: str, directory: str) -> Alias | None:
    exact = find.endswith("$")
    find = find.rstrip("$")
    if find.endswith("/"):
        find = find.rstrip("/")
    if not find:
        return None
    rooted = os.path.join(directory, value.lstrip("/"))
    if value.startswith("."):
        value = os.path.join(directory, value)
    elif value.startswith("/") and not _inside(value, directory) and os.path.exists(rooted):
        # Vite serves ``/src`` from the folder that holds its config.
        value = rooted
    elif not os.path.isabs(value):
        return None
    return Alias(find, os.path.normpath(value), exact)


def _inside(path: str, directory: str) -> bool:
    try:
        return os.path.commonpath((path, directory)) == directory
    except ValueError:
        return False


@lru_cache(maxsize=512)
def _read_config(path: str, _stamp: tuple[int, int]) -> tuple[Alias, ...]:
    from .analysis import _entry_parser_for_path, _parse_entry_source

    parser = _entry_parser_for_path(path)
    text = read_ecmascript_source_no_symlink(
        path, max_bytes=_MAX_CONFIG_BYTES, project_root=os.path.dirname(path)
    )
    if parser is None or not text or "alias" not in text:
        return ()
    source = text.encode("utf-8")
    root = _parse_entry_source(parser, source, path).root_node
    reader = _ConfigReader(path, source, root)
    aliases = []
    for find, node in _config_entries(reader, root):
        value = reader.evaluate(node)
        alias = _alias(find, value, reader.directory) if value else None
        if alias is not None:
            aliases.append(alias)
    return tuple(dict.fromkeys(aliases))


def _configured_aliases(directory: str) -> list[Alias]:
    from .unresolved_imports import _BUNDLER_CONFIG_NAME

    try:
        names = [name for name in os.listdir(directory) if _BUNDLER_CONFIG_NAME.match(name)]
    except OSError:
        return []
    aliases: list[Alias] = []
    for name in sorted(names, key=lambda item: (bool(_TEST_CONFIG.match(item)), item)):
        path = os.path.join(directory, name)
        try:
            stat = os.lstat(path)
            aliases.extend(_read_config(path, (stat.st_mtime_ns, stat.st_size)))
        except (OSError, UnicodeError, ValueError):
            continue
    return aliases


def _framework_aliases(directory: str) -> list[Alias]:
    from .resolve import _read_json_file

    manifest = _read_json_file(os.path.join(directory, "package.json"))
    declared: set[str] = set()
    for field in ("dependencies", "devDependencies"):
        values = manifest.get(field)
        if isinstance(values, dict):
            declared.update(values)
    return [
        Alias(find, os.path.normpath(os.path.join(directory, target)))
        for package in sorted(declared & FRAMEWORK_ALIASES.keys())
        for find, targets in FRAMEWORK_ALIASES[package].items()
        for target in targets
        if os.path.isdir(os.path.join(directory, target))
    ]


def directory_aliases(directory: str) -> tuple[Alias, ...]:
    """Aliases the configs in ``directory`` declare, the explicit ones first."""
    return tuple([*_configured_aliases(directory), *_framework_aliases(directory)])


def enclosing_directories(importer: str, project_root: str) -> list[str]:
    """Folders from the importer up to the project root, nearest first."""
    root = os.path.realpath(project_root)
    current = os.path.dirname(os.path.realpath(importer))
    if not _inside(current, root):
        return []
    folders = [current]
    while current != root:
        current = os.path.dirname(current)
        folders.append(current)
    return folders


def project_file(target: str, project_root: str, suffixes) -> str | None:
    """``target`` as an existing source file of the project, or ``None``."""
    root = os.path.realpath(project_root)
    if not _inside(os.path.normpath(target), root):
        return None
    for suffix in ("", *suffixes):
        candidate = target + suffix
        if os.path.isfile(candidate) and "node_modules" not in Path(candidate).parts:
            return candidate
    return None
