"""JS/TS files that a deployment or a tool starts by the name in its settings.

A cloud function, a container command, a browser extension or a system service
runs a script that no other script imports: ``handler: src/orders.create`` in
``serverless.yml``, ``command: ["node", "server/main.js"]`` in Kubernetes,
``"service_worker": "background.js"`` in an extension manifest."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path

import tomllib
import yaml

from skylos.core.file_discovery import discover_source_files
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.deadcode.tool_manifests import manifest_scripts, texts

CONFIG_SUFFIXES = frozenset({".json", ".jsonc", ".service", ".tf", ".toml", ".yaml", ".yml"})
_EXTENSIONS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".mts", ".cjs", ".cts")
# ``folder/file.exported_function``
_HANDLER_RE = re.compile(r"(?:\.?/)?[\w@\-]+(?:[/.][\w@\-]+)*\.[A-Za-z_$][\w$]*")
_LOAD_IN_TEXT_RE = re.compile(
    r"(?:require|import)\(\s*[`\"'](?:\$\{[^}]*\}/|\./)(?P<path>[\w./@\-]+)[`\"']"
)
_PROSE_KEYS = frozenset({"comment", "comments", "description", "name", "notes", "summary", "title"})
_SERVICE_COMMAND_RE = re.compile(r"^Exec\w+\s*=\s*[-@:+!]*(?P<command>.+)$", re.MULTILINE)
_PLACEHOLDER_FOLDER_RE = re.compile(r"^\$\{[^}]*\}/")
# ``code: resolvers/getPost.js`` names a module whose exports the tool calls.
_MODULE_KEYS = frozenset({"code", "entry", "entrypoint", "server"})
_HANDLER_EXTENSIONS = (".py", ".rb")
_EXPORT_SUFFIXES = (".json", ".jsonc", ".tf", ".toml", ".yaml", ".yml")
_TERRAFORM_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|#[^\n]*|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)')
_TERRAFORM_HANDLER_RE = re.compile(r"\bhandler\s*=\s*\"(?P<handler>[^\"\n]+)\"")
_TERRAFORM_FOLDER_RE = re.compile(
    r"\b(?P<key>source_dir|source_file|source_path)\s*=\s*\"(?P<path>[^\"\n]+)\""
)
_LOADS_EXPORTS_RE = re.compile(
    r"\b(?:[Hh]andler|bindings|code|entry|entrypoint|functions|main|manifest_version|server)\b"
)
_HANDLER_KEY_RE = re.compile(r"\b[Hh]andler\b")
_MANIFEST_FILENAMES = frozenset(
    {
        "action.yaml",
        "action.yml",
        "bunfig.toml",
        "function.json",
        "netlify.toml",
    }
)
_FILE_ENDS = ("", *_EXTENSIONS, *_HANDLER_EXTENSIONS, *(f"/index{end}" for end in _EXTENSIONS))
ALL_EXPORTS = "*"
_MAX_DOCUMENTS = 200
_MAX_BYTES = 512_000

_YAML_BASE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class _PlainLoader(_YAML_BASE_LOADER):
    """Reads ``!Ref name`` and other tags of a tool as the plain value."""


def _plain_value(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_PlainLoader.add_multi_constructor("!", _plain_value)


def deployed_files(
    path: Path, source: str, root: str, files: set[str], commands: Callable
) -> set[str]:
    """The scanned files that the settings file ``path`` starts.

    ``commands(text)`` gives the script operands of a shell command."""
    folders = (os.path.dirname(os.path.realpath(path)), root)
    names = set(_deployed_names(path, source, commands))
    found: set[str] = set()
    for name in names:
        found |= _files_named(_PLACEHOLDER_FOLDER_RE.sub("", name), folders, files)
    return found


def _source_may_load_exports(path: Path, source: str, *, has_js_ts: bool) -> bool:
    if not source:
        return False
    if has_js_ts:
        return bool(_LOADS_EXPORTS_RE.search(source))
    if _HANDLER_KEY_RE.search(source) or "manifest_version" in source:
        return True
    name = path.name.lower()
    if name in _MANIFEST_FILENAMES or name.startswith("wrangler."):
        return bool(_LOADS_EXPORTS_RE.search(source))
    return False


def deployed_exports(project: Path, files, exclude_folders=None) -> set[tuple[str, str]]:
    """``(function, file)`` of everything that the settings load by name;
    ``(ALL_EXPORTS, file)`` when the tool reads what the file exports."""
    sources = {
        os.path.realpath(file): str(file)
        for file in files
        if str(file).endswith((*_EXTENSIONS, *_HANDLER_EXTENSIONS))
    }
    found: set[tuple[str, str]] = set()
    if not sources:
        return found
    has_js_ts = any(file.endswith(_EXTENSIONS) for file in sources)
    root = os.path.realpath(project)
    paths = set(sources)
    for path in discover_source_files(
        project, _EXPORT_SUFFIXES, exclude_folders=exclude_folders
    ):
        source = read_text_no_symlink(
            path, max_bytes=_MAX_BYTES, encoding="utf-8", errors="ignore"
        )
        if not _source_may_load_exports(path, source, has_js_ts=has_js_ts):
            continue
        folders = (os.path.dirname(os.path.realpath(path)), root)
        for name, export in _exports_in(path, source):
            plain = _PLACEHOLDER_FOLDER_RE.sub("", name)
            matches = _files_named(plain, folders, paths) or _files_named(
                plain.replace(".", "/"), folders, paths
            )
            found |= {(export, sources[match]) for match in matches}
    return found


def _exports_in(path: Path, source: str) -> Iterator[tuple[str, str]]:
    if path.suffix == ".tf":
        return _terraform_handlers(source)
    return _loaded_exports(_documents(path, source), path)


def _files_named(name: str, folders: tuple[str, ...], files: set[str]) -> set[str]:
    for folder in folders:
        base = os.path.normpath(os.path.join(folder, name.lstrip("/")))
        found = _function_files(base[:-2], files) if name.endswith("/*") else {
            base + end for end in _FILE_ENDS
        } & files
        if found:
            return found
    # ``/usr/src/app/server.js`` is the path inside a container.
    shorter = name.lstrip("/").partition("/")[2] if name.startswith("/") else ""
    return _files_named(f"/{shorter}", folders[-1:], files) if shorter else set()


def _function_files(folder: str, files: set[str]) -> set[str]:
    """``folder/hello.js`` and ``folder/hello/index.js``."""
    return {
        file
        for file in files
        if os.path.dirname(file) == folder
        or os.path.dirname(os.path.dirname(file)) == folder
        and os.path.basename(file).startswith("index.")
    }


def _deployed_names(path: Path, source: str, commands: Callable) -> Iterator[str]:
    if path.suffix == ".tf":
        yield from (name for name, _ in _terraform_handlers(source))
        return
    if path.suffix == ".service":
        for match in _SERVICE_COMMAND_RE.finditer(source):
            yield from commands(match.group("command"))
        return
    documents = _documents(path, source)
    yield from (name for name, _ in _loaded_exports(documents, path))
    for value in _nested_values(documents):
        if isinstance(value, str):
            yield from commands(value)
            yield from (match.group("path") for match in _LOAD_IN_TEXT_RE.finditer(value))
        elif isinstance(value, dict):
            yield from _arguments(value, commands)
        else:
            yield from _command_list(value, commands)


def _loaded_exports(documents: list, path: Path) -> Iterator[tuple[str, str]]:
    """``(file name, export)`` of each module whose exports a tool reads."""
    for document in documents:
        if isinstance(document, dict):
            yield from ((name, ALL_EXPORTS) for name in manifest_scripts(path, document))
    for value in _nested_values(documents):
        if isinstance(value, dict):
            yield from _exports_of(value)


def _exports_of(settings: dict) -> Iterator[tuple[str, str]]:
    if handler := _handler(settings):
        yield handler
    modules = [settings[key] for key in _MODULE_KEYS & settings.keys()]
    for name in (*_bundled_functions(settings), *texts(modules)):
        if name.endswith(_EXTENSIONS):
            yield name, ALL_EXPORTS


def _terraform_handlers(source: str) -> Iterator[tuple[str, str]]:
    """``handler = "orders.create"`` with the folder of an ``archive_file``."""
    source = _TERRAFORM_TOKEN_RE.sub(
        lambda match: match[0] if match[0].startswith('"') else " ", source
    )
    folders = {
        os.path.dirname(match.group("path")) if match.group("key").endswith("file") else match.group("path")
        for match in _TERRAFORM_FOLDER_RE.finditer(source)
    }
    for match in _TERRAFORM_HANDLER_RE.finditer(source):
        handler = match.group("handler")
        if _HANDLER_RE.fullmatch(handler):
            name, _, function = handler.rpartition(".")
            for folder in sorted(folders | {"."}):
                yield _below(_PLACEHOLDER_FOLDER_RE.sub("", folder), name), function


def _documents(path: Path, source: str) -> list:
    try:
        if path.suffix == ".toml":
            return [tomllib.loads(source)]
        if path.suffix in {".json", ".jsonc"}:
            try:
                return [json.loads(source)]
            except ValueError:
                from skylos.visitors.languages.typescript.workspace import (
                    _strip_json_comments,
                    _strip_trailing_commas,
                )

                return [json.loads(_strip_trailing_commas(_strip_json_comments(source)))]
        return _yaml_documents(source)
    except (ValueError, RecursionError, TypeError, yaml.YAMLError):
        return []


def _yaml_documents(source: str) -> list:
    loader = _PlainLoader(source)
    documents = []
    try:
        while loader.check_data() and len(documents) < _MAX_DOCUMENTS:
            documents.append(loader.get_data())
    finally:
        loader.dispose()
    return documents


def _nested_values(documents: list) -> Iterator:
    """Every text, mapping and list, except texts that only people read."""
    pending, seen = list(documents), set()
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            yield value
        if not isinstance(value, (dict, list)) or id(value) in seen:
            continue
        seen.add(id(value))
        yield value
        if isinstance(value, dict):
            pending.extend(
                child for key, child in value.items() if str(key).lower() not in _PROSE_KEYS
            )
        else:
            pending.extend(value)


def _handler(settings: dict) -> tuple[str, str] | None:
    """The file, without its extension, and the function of a cloud function:
    ``Handler: orders.create`` below the folder of ``CodeUri``."""
    handler = settings.get("handler", settings.get("Handler"))
    folder = settings.get("CodeUri", settings.get("Code"))
    if not isinstance(handler, str) or not _HANDLER_RE.fullmatch(handler):
        return None
    name, _, function = handler.rpartition(".")
    return _below(folder, name), function


def _bundled_functions(settings: dict) -> Iterator[str]:
    """The ``EntryPoints`` that AWS SAM builds for a function."""
    build = settings.get("Metadata")
    properties = settings.get("Properties")
    if isinstance(build, dict) and isinstance(properties, dict):
        options = build.get("BuildProperties")
        entries = options.get("EntryPoints") if isinstance(options, dict) else None
        for entry in texts(entries):
            yield _below(properties.get("CodeUri"), entry)


def _below(folder, name: str) -> str:
    return f"{folder.rstrip('/')}/{name}" if isinstance(folder, str) else name


def _arguments(settings: dict, commands: Callable) -> Iterator[str]:
    """Combine a Kubernetes command with args, or a Compose entrypoint with command."""
    entry = settings.get("entrypoint")
    command = settings.get("command")
    for start, rest in ((entry, command), (command or entry, settings.get("args"))):
        if isinstance(start, str):
            start = [start]
        if isinstance(rest, str):
            rest = [rest]
        if isinstance(start, list) and isinstance(rest, list):
            yield from _command_list([*start, *rest], commands)


def _command_list(words: list, commands: Callable) -> Iterator[str]:
    if words and all(isinstance(word, str) and not re.search(r"\s", word) for word in words):
        yield from commands(" ".join(words))
