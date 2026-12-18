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

from .config_names import ConfigNames, call_arguments, key_name, string_value

_MAX_CONFIG_BYTES = 1_000_000
_MAX_DEPTH = 12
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


class _ConfigReader(ConfigNames):
    """Evaluates the few path expressions an alias value is written with.

    ``working_directory`` is where the command that loads the config runs:
    ``process.cwd()`` and a relative ``path.resolve`` start there.
    """

    def __init__(self, path, source, root, working_directory: str = "") -> None:
        super().__init__(path, source, root)
        self.working_directory = working_directory or self.directory

    def evaluate(self, node, scope=None, depth: int = 0) -> str | None:
        """The string this expression builds, or ``None`` when it is not known."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if node.type in _WRAPPERS:
            inner = next(iter(node.named_children), None)
            return self.evaluate(inner, scope, depth + 1)
        handler = {
            "string": self._literal,
            "template_string": self._template,
            "identifier": self._identifier,
            "member_expression": self._member,
            "binary_expression": self._concatenation,
            "call_expression": self._call,
            "new_expression": self._file_url,
        }.get(node.type)
        return handler(node, scope or {}, depth) if handler else None

    def _literal(self, node, scope, depth: int) -> str | None:
        return string_value(self.source, node)

    def _identifier(self, node, scope, depth: int) -> str | None:
        name = self.text(node)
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

    def _file_url(self, node, scope, depth: int) -> str | None:
        constructor = node.child_by_field_name("constructor")
        arguments = call_arguments(node)
        if (
            constructor is None
            or self.text(constructor) != "URL"
            or len(arguments) != 2
            or self.text(arguments[1]) != "import.meta.url"
        ):
            return None
        relative = string_value(self.source, arguments[0])
        if (
            relative is None
            or not relative
            or relative.startswith("/")
            or "://" in relative
        ):
            return None
        return os.path.normpath(os.path.join(self.directory, relative))

    def _call(self, node, scope, depth: int) -> str | None:
        function = node.child_by_field_name("function")
        if function is None:
            return None
        arguments = call_arguments(node)
        if self.text(function) == "process.cwd" and not arguments:
            return self.working_directory
        operation = self._path_operation(function)
        if operation is not None:
            values = [self.evaluate(item, scope, depth + 1) for item in arguments]
            known = bool(values) and None not in values
            return self._path_result(operation, values) if known else None
        if self.text(function) == "fileURLToPath" and len(arguments) == 1:
            return self.evaluate(arguments[0], scope, depth + 1)
        return self._helper(function, arguments, scope, depth)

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
        return self.text(prop) if self.is_path_object(owner) else None

    def _path_result(self, operation: str, values: list[str]) -> str | None:
        if operation == "dirname" and len(values) == 1:
            return os.path.dirname(values[0])
        if operation == "resolve":
            return os.path.normpath(os.path.join(self.working_directory, *values))
        if operation == "join":
            # Unlike ``resolve``, ``join`` keeps a later ``/src`` relative.
            rest = [value.lstrip("/") for value in values[1:]]
            return os.path.normpath(os.path.join(values[0], *rest))
        return None

    def _helper(self, callee, arguments, scope, depth: int) -> str | None:
        """``const r = (dir) => path.join(__dirname, dir)`` applied to a value."""
        function = self.value_of(self.text(callee))
        if function is None or function.type not in _FUNCTIONS:
            return None
        parameters = _parameter_names(self.source, function)
        result = _single_result(function)
        if parameters is None or result is None or len(parameters) != len(arguments):
            return None
        values = [self.evaluate(item, scope, depth + 1) for item in arguments]
        if None in values:
            return None
        return self.evaluate(result, dict(zip(parameters, values, strict=True)), depth + 1)

    def alias_entries(self, node, depth: int = 0):
        """``(find, value node)`` pairs of an alias object or array."""
        if node is None or depth > _MAX_DEPTH:
            return
        node = self._unwrap(node)
        if node is None:
            return
        if node.type == "identifier":
            yield from self.alias_entries(self.value_of(self.text(node)), depth + 1)
        elif node.type == "object":
            yield from self._object_alias_entries(node, depth)
        elif node.type == "array":
            yield from self._array_alias_entries(node, depth)
        elif node.type == "ternary_expression":
            yield from self._ternary_alias_entries(node, depth)
        elif node.type in _FUNCTIONS:
            yield from self.alias_entries(_single_result(node), depth + 1)
        elif node.type == "call_expression":
            yield from self._call_alias_entries(node, depth)

    def _unwrap(self, node):
        while node is not None and node.type in _WRAPPERS:
            node = next(iter(node.named_children), None)
        return node

    def _object_alias_entries(self, node, depth: int):
        for child in node.named_children:
            yield from self._object_entry(child, depth)

    def _array_alias_entries(self, node, depth: int):
        for child in node.named_children:
            if child.type == "spread_element":
                yield from self.alias_entries(
                    next(iter(child.named_children), None), depth + 1
                )
                continue
            unwrapped = self._unwrap(child)
            if unwrapped is not None and unwrapped.type == "object":
                yield from self._array_entry(unwrapped)

    def _ternary_alias_entries(self, node, depth: int):
        yield from self.alias_entries(
            node.child_by_field_name("consequence"), depth + 1
        )
        yield from self.alias_entries(
            node.child_by_field_name("alternative"), depth + 1
        )

    def _call_alias_entries(self, node, depth: int):
        callee = node.child_by_field_name("function")
        if callee is None:
            return
        if self.text(callee).replace(" ", "") not in {"Object.assign", "mergeConfig"}:
            return
        for arg in call_arguments(node):
            yield from self.alias_entries(arg, depth + 1)

    def _object_entry(self, node, depth: int):
        if node.type == "spread_element":
            yield from self.alias_entries(
                next(iter(node.named_children), None), depth + 1
            )
        elif node.type == "pair":
            find = key_name(self.source, node.child_by_field_name("key"))
            if find:
                yield find, node.child_by_field_name("value")

    def _array_entry(self, node):
        fields = {
            key_name(self.source, child.child_by_field_name("key")): child.child_by_field_name(
                "value"
            )
            for child in node.named_children
            if child.type == "pair"
        }
        find = string_value(self.source, fields.get("find"))
        if find:
            yield find, fields.get("replacement")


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
    owner, method = _method_call(reader, node)
    arguments = call_arguments(node)
    if method != "set" or len(arguments) != 2:
        return
    while owner is not None and owner.type == "call_expression":
        owner, _ = _method_call(reader, owner)
    find = string_value(reader.source, arguments[0])
    if find and _member(reader, owner)[1] == "alias":
        yield find, arguments[1]


def _method_call(reader: _ConfigReader, node):
    return _member(reader, node.child_by_field_name("function"))


def _member(reader: _ConfigReader, node):
    """``(object, property name)`` of ``object.name``."""
    if node is None or node.type != "member_expression":
        return None, None
    name = reader.text(node.child_by_field_name("property"))
    return node.child_by_field_name("object"), name


def _config_entries(reader: _ConfigReader, root):
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "pair":
            key = key_name(reader.source, node.child_by_field_name("key"))
            if key == "define":
                continue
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
def _read_config(
    path: str, _stamp: tuple[int, ...], working_directory: str = ""
) -> tuple[tuple[str, str], ...]:
    """Cache config expressions only. The project files may change independently."""
    from .analysis import _entry_parser_for_path, _parse_entry_source

    parser = _entry_parser_for_path(path)
    text = read_ecmascript_source_no_symlink(
        path, max_bytes=_MAX_CONFIG_BYTES, project_root=os.path.dirname(path)
    )
    if parser is None or not text or "alias" not in text:
        return ()
    source = text.encode("utf-8")
    root = _parse_entry_source(parser, source, path).root_node
    reader = _ConfigReader(path, source, root, working_directory)
    aliases = []
    for find, node in _config_entries(reader, root):
        if value := reader.evaluate(node):
            aliases.append((find, value))
    return tuple(dict.fromkeys(aliases))


def _configured_aliases(directory: str) -> list[Alias]:
    from .unresolved_imports import _BUNDLER_CONFIG_NAME

    try:
        names = [name for name in os.listdir(directory) if _BUNDLER_CONFIG_NAME.match(name)]
    except OSError:
        return []
    aliases: list[Alias] = []
    for name in sorted(names, key=lambda item: (bool(_TEST_CONFIG.match(item)), item)):
        aliases.extend(_file_aliases(os.path.join(directory, name)))
    return aliases


def _file_aliases(path: str, working_directory: str = "") -> list[Alias]:
    directory = os.path.dirname(path)
    try:
        stat = os.lstat(path)
        stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)
        found = [
            _alias(find, value, directory)
            for find, value in _read_config(path, stamp, working_directory)
        ]
    except (OSError, UnicodeError, ValueError):
        return []
    return [alias for alias in found if alias is not None]


def _package_directory(path: str, project_root: str) -> str:
    folders = enclosing_directories(path, project_root)
    return next(
        (
            folder
            for folder in folders
            if os.path.isfile(os.path.join(folder, "package.json"))
        ),
        folders[-1] if folders else "",
    )


def swapped_modules(files, project_root: str) -> list[tuple[str, str, str]]:
    """``(package directory, specifier, file)`` for modules a config replaces.

    Only an alias whose value is one file counts. Its config may live in a
    folder of its own (``preview/vite.preview.config.ts``), so it applies to
    the importers of the whole package.
    """
    from .unresolved_imports import _BUNDLER_CONFIG_NAME

    modules = []
    for path in sorted(files):
        if not _BUNDLER_CONFIG_NAME.match(os.path.basename(path)):
            continue
        package = _package_directory(path, project_root)
        if package:
            modules.extend(
                (package, alias.find, alias.replacement)
                for alias in _file_aliases(os.path.realpath(path), package)
                if in_project(alias.replacement, project_root)
            )
    return modules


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
    return (*_configured_aliases(directory), *_framework_aliases(directory))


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


def in_project(target: str, project_root: str) -> bool:
    """Check both the alias spelling and its final location after following links."""
    root = os.path.realpath(project_root)
    return all(
        _inside(path, root) and "node_modules" not in Path(path).parts
        for path in (os.path.normpath(target), os.path.realpath(target))
    )
