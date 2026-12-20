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

from .bundler_alias_reader import (
    _FUNCTIONS,
    _MAX_ALIAS_ENTRIES,
    _MAX_ALIAS_EXPANSION_STEPS,
    _MAX_DEPTH,
    _MAX_EVAL_STEPS,
    _WRAPPERS,
    _ConfigReader,
    _parameter_names,
    _single_result,
)
from .config_names import call_arguments, key_name, string_value

_MAX_CONFIG_BYTES = 1_000_000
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


def _shorthand_alias_entries(reader: _ConfigReader, node):
    if reader.ident_text(node) != "alias":
        return
    if reader.is_locally_shadowed(node, "alias"):
        reader.truncated = True
        return
    yield from reader.alias_entries(reader.value_of("alias"))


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
            yield from _shorthand_alias_entries(reader, node)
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


def _collect_evaluated_aliases(
    reader: _ConfigReader, root
) -> tuple[tuple[tuple[str, str], ...], bool]:
    aliases: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, tuple[int, int] | None]] = set()
    for find, node in _config_entries(reader, root):
        if reader.truncated:
            return (), True
        node_key = (node.start_byte, node.end_byte) if node is not None else None
        pair_key = (find, node_key)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)
        if len(aliases) >= _MAX_ALIAS_ENTRIES:
            return (), True
        if value := reader.evaluate(node):
            aliases.append((find, value))
    if reader.truncated:
        return (), True
    return tuple(dict.fromkeys(aliases)), False


@lru_cache(maxsize=512)
def _read_config_with_status(
    path: str, _stamp: tuple[int, ...], working_directory: str = ""
) -> tuple[tuple[tuple[str, str], ...], bool]:
    """Cache config expressions and truncation status."""
    from .analysis import _entry_parser_for_path, _parse_entry_source

    parser = _entry_parser_for_path(path)
    text = read_ecmascript_source_no_symlink(
        path, max_bytes=_MAX_CONFIG_BYTES, project_root=os.path.dirname(path)
    )
    if parser is None or not text or "alias" not in text:
        return (), False
    source = text.encode("utf-8")
    root = _parse_entry_source(parser, source, path).root_node
    reader = _ConfigReader(path, source, root, working_directory)
    return _collect_evaluated_aliases(reader, root)


def _read_config(
    path: str, _stamp: tuple[int, ...], working_directory: str = ""
) -> tuple[tuple[str, str], ...]:
    """Cache config expressions only. The project files may change independently."""
    return _read_config_with_status(path, _stamp, working_directory)[0]


def _configured_aliases_with_status(directory: str) -> tuple[list[Alias], bool]:
    from .unresolved_imports import _BUNDLER_CONFIG_NAME

    try:
        names = [name for name in os.listdir(directory) if _BUNDLER_CONFIG_NAME.match(name)]
    except OSError:
        return [], False
    aliases: list[Alias] = []
    truncated = False
    for name in sorted(names, key=lambda item: (bool(_TEST_CONFIG.match(item)), item)):
        file_aliases, file_truncated = _file_aliases_with_status(
            os.path.join(directory, name)
        )
        aliases.extend(file_aliases)
        truncated = truncated or file_truncated
    return aliases, truncated


def _configured_aliases(directory: str) -> list[Alias]:
    return _configured_aliases_with_status(directory)[0]


def _file_aliases_with_status(
    path: str, working_directory: str = ""
) -> tuple[list[Alias], bool]:
    directory = os.path.dirname(path)
    try:
        stat = os.lstat(path)
        stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)
        raw_aliases, truncated = _read_config_with_status(
            path, stamp, working_directory
        )
        found = [_alias(find, value, directory) for find, value in raw_aliases]
    except (OSError, UnicodeError, ValueError):
        return [], False
    return [alias for alias in found if alias is not None], truncated


def _file_aliases(path: str, working_directory: str = "") -> list[Alias]:
    return _file_aliases_with_status(path, working_directory)[0]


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


def directory_aliases_with_status(directory: str) -> tuple[tuple[Alias, ...], bool]:
    """Return ``(aliases, truncated)`` for configs in ``directory``."""
    configured, truncated = _configured_aliases_with_status(directory)
    return (*configured, *_framework_aliases(directory)), truncated


def directory_aliases(directory: str) -> tuple[Alias, ...]:
    """Aliases the configs in ``directory`` declare, the explicit ones first."""
    return directory_aliases_with_status(directory)[0]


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
