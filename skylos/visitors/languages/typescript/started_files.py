"""Files that a script starts or loads by a path written in its own code.

``fork("./jobs/mail.js")`` runs a file, ``__dirname + "/seed.js"`` names one,
``migrations: ["src/migrations/*.ts"]`` tells an ORM which files to load, and
``gulp.src("js/lib/*.js")`` puts files into a bundle. None of them is an import.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from functools import cached_property

from .glob_patterns import GlobSet
from .js_module_names import JsModuleNames, call_arguments

_EXTENSIONS = (".js", ".ts", ".mjs", ".mts", ".cjs", ".cts", ".jsx", ".tsx")
_STRINGS = frozenset({"string", "template_string"})
_OWN_FOLDER = frozenset({"__dirname", "import.meta.dirname"})
_PROCESS_MODULE_RE = re.compile(r"[\"'](?:node:)?(?:child_process|cluster|execa|cross-spawn)[\"']")
_PROCESS_CALLS = {
    "child_process": {"execFile", "execFileSync", "fork", "spawn", "spawnSync"},
    "cluster": {"setupMaster", "setupPrimary"},
    "execa": {"*", "execa", "execaNode", "execaSync"},
    "cross-spawn": {"*", "spawn", "sync"},
}
_RUNTIMES = frozenset({"bun", "deno", "node", "process.execPath", "process.argv0", "ts-node", "tsx"})
# The folder settings of each library, whose files it loads itself.
_FOLDER_KEYS = {
    "@mikro-orm/": frozenset({"entities", "entitiesTs", "path", "pathTs"}),
    "knex": frozenset({"directory"}),
    "sequelize": frozenset({"config", "migrations-path", "models-path", "seeders-path"}),
    "typeorm": frozenset({"entities", "migrations", "subscribers"}),
    "umzug": frozenset({"glob"}),
}
_FOLDER_LOADERS = frozenset(
    {
        "@fastify/autoload",
        "bulk-require",
        "consign",
        "express-file-routing",
        "express-load",
        "fastify-autoload",
        "include-all",
        "require-all",
        "require-dir",
        "require-directory",
    }
)
_MODULE_RE = re.compile(r"(?:\bfrom\s*|\brequire\(\s*|\bimport\s*)[\"'](?P<name>[^\"'\n]+)[\"']")
_CHECKERS_RE = re.compile(r"\b(?:eslint|jscs|jshint|prettier|standard|tslint)\b", re.IGNORECASE)
_BUILD_FOLDER_RE = re.compile(r"(?:^|/)(?:build|dist|lib|out)/")
_CONFIG_NAMES = (".gulp", ".sequelizerc", "Gulpfile", "gulpfile", "knexfile.", "ormconfig.")
_STARTS_RE = re.compile(
    r"\b(?:child_process|cluster|execa|cross-spawn)\b"
    r"|(?:__dirname|import\.meta\.dirname)(?:\s*\+|\})"
    r"|[\"'](?:@mikro-orm/|@nestjs/typeorm|knex|typeorm|umzug|"
    + "|".join(map(re.escape, sorted(_FOLDER_LOADERS)))
    + r")"
)
# ``handler: "src/orders.create"`` in the code of a deployment
_HANDLER_KEY_RE = re.compile(r"\bhandler[\"']?\s*:\s*[\"'`]")
_HANDLER_RE = re.compile(r"(?:^|[}/])(?P<file>[\w@.\-]+(?:/[\w@.\-]+)*)\.(?P<name>[A-Za-z_$][\w$]*)$")
_GLOB_RE = re.compile(r"[*?{\[]")


def names_started_files(path: str, source: str) -> bool:
    """Whether the text holds anything that ``StartedFiles`` reads."""
    return bool(
        _STARTS_RE.search(source)
        or _HANDLER_KEY_RE.search(source)
        or os.path.basename(path).startswith(_CONFIG_NAMES)
    )


class StartedFiles:
    """Reads one parsed file; ``found`` holds the scanned files it names and
    ``exports`` each ``(export, file)`` that a library or a cloud reads, with
    the export ``*`` for all of them.

    ``is_discarded(node)`` is true for a path value that nothing uses."""

    def __init__(
        self,
        path: str,
        source: bytes,
        project_root: str,
        files: set[str],
        is_discarded: Callable,
    ):
        self.path = path
        self.source = source
        self.files = files
        self.is_discarded = is_discarded
        self.folders = _folders(os.path.dirname(path), project_root)
        text = source.decode("utf-8", "replace")
        modules = {match.group("name") for match in _MODULE_RE.finditer(text)}
        self.starts_processes = bool(_PROCESS_MODULE_RE.search(text))
        self.loads_folders = bool(modules & _FOLDER_LOADERS)
        self.keys = _folder_keys(modules, os.path.basename(path))
        self.bundles = os.path.basename(path).lower().startswith(("gulpfile", ".gulp"))
        self.found: set[str] = set()
        self.exports: set[tuple[str, str]] = set()

    @cached_property
    def names(self) -> JsModuleNames:
        from .danger import js_bindings

        return JsModuleNames(self.source, js_bindings(self._root, self.source))

    def read(self, root) -> set[str]:
        self._root = root
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == "comment":
                continue
            self._read_node(node)
            pending.extend(node.named_children)
        self.found.discard(self.path)
        return self.found

    def _read_node(self, node) -> None:
        if node.type == "call_expression":
            self._read_call(node)
        elif node.type == "pair":
            key = self._text(node.child_by_field_name("key")).strip("\"'`")
            if key in self.keys:
                self._add_all(node.child_by_field_name("value"), folders=True)
            elif key == "handler":
                self._read_handler(node)
        elif node.type in {"binary_expression", "template_string"}:
            place = self._own_place(node)
            if place and place.endswith(_EXTENSIONS) and not self.is_discarded(node):
                self.found |= self._files_at(place, folders=False)

    def _read_handler(self, node) -> None:
        """``{ code: Code.fromAsset("functions"), handler: "orders.create" }``"""
        value = node.child_by_field_name("value")
        if value is None or value.type not in _STRINGS:
            return
        match = _HANDLER_RE.search(self._text(value)[1:-1])
        if match is None:
            return
        code = self._option(node.parent, "code")
        literals = re.findall(r"[\"']([^\"'\n]+)[\"']", self._text(code))
        for folder in [*(os.path.join(root, *literals[-1:]) for root in self.folders), *self.folders]:
            place = os.path.normpath(os.path.join(folder, match.group("file")))
            found = {place + end for end in (*_EXTENSIONS, ".py")} & self.files
            if found:
                self.found |= found
                self.exports |= {(match.group("name"), file) for file in found}
                return

    def _read_call(self, node) -> None:
        values = call_arguments(node)
        if not values:
            return
        callee = node.child_by_field_name("function")
        name = self._text(callee).rpartition(".")[2]
        if self.bundles and name == "src" and not self._is_checked(node):
            self._add_all(values[0], folders=False)
        if not (self.starts_processes or self.loads_folders):
            return
        module, member = self._target(callee)
        if member in _PROCESS_CALLS.get(module.removeprefix("node:"), ()):
            self._add_all(self._started(member, values), folders=False)
        if module in _FOLDER_LOADERS or self._loader_chain(callee, name):
            for value in values:
                self._add_all(self._option(value, "dir") or value, folders=True)
        elif name == "register" and len(values) >= 2 and self._target(values[0])[0] in _FOLDER_LOADERS:
            self._add_all(self._option(values[1], "dir"), folders=True)

    def _target(self, node) -> tuple[str, str]:
        target = self.names.invoked_member(node) or self.names.required_member(node)
        if target is None and node is not None and node.type == "identifier":
            target = self.names.invoked_member(self._constant(node))
        return target or ("", "")

    def _loader_chain(self, callee, name: str) -> bool:
        """``consign().include('routes').then('models')``."""
        if not self.loads_folders or name not in {"include", "then", "also"}:
            return False
        while callee is not None and callee.type == "member_expression":
            receiver = callee.child_by_field_name("object")
            if receiver is None or receiver.type != "call_expression":
                return False
            callee = receiver.child_by_field_name("function")
            if self._target(callee)[0] in {"consign", "express-load"}:
                return True
        return False

    def _started(self, name: str, values: list):
        """The script operand: ``fork(script)`` or ``spawn("node", [script])``."""
        if name in {"execaNode", "fork"}:
            return values[0]
        if name in {"setupMaster", "setupPrimary"}:
            return self._option(values[0], "exec")
        if len(values) < 2 or values[1].type != "array":
            return None
        if self._text(values[0]).strip("\"'`") not in _RUNTIMES:
            return None
        words = (word for word in values[1].named_children if word.type != "comment")
        return next((word for word in words if not self._text(word).strip("\"'`").startswith("-")), None)

    def _option(self, node, name: str):
        if node.type != "object":
            return None
        for pair in node.named_children:
            if pair.type == "pair" and self._text(pair.child_by_field_name("key")).strip("\"'") == name:
                return pair.child_by_field_name("value")
        return None

    def _is_checked(self, node) -> bool:
        """``gulp.src(files).pipe(eslint())`` reads the files, nothing runs them."""
        while node.parent is not None and node.parent.type in {"call_expression", "member_expression"}:
            node = node.parent
        return bool(_CHECKERS_RE.search(self._text(node)))

    def _add_all(self, node, *, folders: bool) -> None:
        node = self._constant(node)
        if node is None:
            return
        values = node.named_children if node.type == "array" else [node]
        named = self._named_files(values, folders=folders)
        self.found |= named
        if folders:
            self.exports |= {("*", file) for file in named}

    def _named_files(self, values: list, *, folders: bool) -> set[str]:
        """The files of each path or pattern, without those of a ``!pattern``."""
        texts = [self._literal(value) or "" for value in values]
        excluded = GlobSet([text[1:] for text in texts if text.startswith("!")])
        named: set[str] = set()
        for value in values:
            choices = (self._files_at(place, folders=folders) for place in self._places(value))
            named |= next(filter(None, choices), set())
        return {file for file in named if not self._is_excluded(file, excluded)}

    def _is_excluded(self, file: str, excluded: GlobSet) -> bool:
        return any(
            excluded.matches(os.path.relpath(file, folder).replace(os.sep, "/"))
            for folder in self.folders
            if file.startswith(folder + os.sep)
        )

    def _constant(self, node):
        if node is None or node.type != "identifier":
            return node
        binding = self.names.binding(node)
        return binding[1] if binding and binding[0] == "const" else None

    def _places(self, node) -> Iterator[str]:
        if own := self._own_place(node):
            yield own
            return
        text = self._literal(node) or self._joined_text(node)
        if text and not text.startswith(("!", "http:", "https:")):
            for folder in self.folders:
                yield os.path.normpath(os.path.join(folder, text.lstrip("/") or "."))

    def _own_place(self, node) -> str | None:
        """The absolute path of ``__dirname + "/x"``, ``${__dirname}/x`` and
        ``path.join(__dirname, "x")``."""
        if node.type == "binary_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            parts = [left, right] if self._text(node.child_by_field_name("operator")) == "+" else []
        elif node.type == "template_string":
            parts = [part for part in node.named_children if part.type != "escape_sequence"]
        elif node.type == "call_expression":
            name = self._text(node.child_by_field_name("function")).rpartition(".")[2]
            arguments = node.child_by_field_name("arguments")
            parts = arguments.named_children if name in {"join", "resolve"} and arguments else []
        else:
            return None
        return self._joined(parts)

    def _joined_text(self, node) -> str | None:
        """``path.resolve("db", "migrations")`` starts at the working folder."""
        arguments = node.child_by_field_name("arguments") if node.type == "call_expression" else None
        name = self._text(node.child_by_field_name("function")).rpartition(".")[2]
        if arguments is None or name not in {"join", "resolve"}:
            return None
        texts = [self._literal(part) for part in arguments.named_children]
        return "/".join(texts) if texts and all(texts) else None

    def _joined(self, parts: list) -> str | None:
        if len(parts) < 2:
            return None
        first = self._text(parts[0]).removeprefix("${").removesuffix("}").strip()
        if first not in _OWN_FOLDER:
            return None
        texts = [
            self._text(part) if part.type == "string_fragment" else self._literal(part)
            for part in parts[1:]
        ]
        if not all(texts):
            return None
        return os.path.normpath("/".join([os.path.dirname(self.path), *texts]))

    def _files_at(self, place: str, *, folders: bool) -> set[str]:
        if _GLOB_RE.search(place):
            return self._matching(place)
        found = {place, *(place + end for end in _EXTENSIONS)} & self.files
        if found or not folders:
            return found
        return {
            file
            for file in self.files
            if file.startswith(place + os.sep) and file.endswith(_EXTENSIONS)
        }

    def _matching(self, pattern: str) -> set[str]:
        root = self.folders[-1]
        if not pattern.startswith(root + os.sep):
            return set()
        relative = pattern[len(root) + 1 :].replace(os.sep, "/")
        # ``dist/migrations/*.js`` is the built ``src/migrations/*.ts``.
        for folder in (None, "/src/", "/"):
            if folder is None:
                candidate = relative
            else:
                candidate = _BUILD_FOLDER_RE.sub(folder, relative, count=1).lstrip("/")
                if candidate == relative:
                    continue
                candidate = re.sub(r"\.js$", ".{js,ts}", candidate)
            matches = GlobSet([candidate])
            found = {
                file for file in self.files
                if file.startswith(root + os.sep)
                and matches.matches(os.path.relpath(file, root).replace(os.sep, "/"))
            }  # fmt: skip
            if found:
                return found
        return set()

    def _literal(self, node) -> str | None:
        if node.type not in _STRINGS or any(
            child.type in {"escape_sequence", "template_substitution"} for child in node.children
        ):
            return None
        return self._text(node)[1:-1]

    def _text(self, node) -> str:
        if node is None:
            return ""
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _folders(folder: str, project_root: str) -> list[str]:
    """Where a relative path may start: here, the package, the project."""
    found = [folder]
    while folder != project_root and folder.startswith(project_root + os.sep):
        folder = os.path.dirname(folder)
        if os.path.isfile(os.path.join(folder, "package.json")):
            found.append(folder)
            break
    return [*found, project_root]


def _folder_keys(modules: set[str], name: str) -> frozenset[str]:
    if name.startswith("knexfile."):
        return _FOLDER_KEYS["knex"]
    if name == ".sequelizerc":
        return _FOLDER_KEYS["sequelize"]
    if name.startswith("ormconfig."):
        return _FOLDER_KEYS["typeorm"]
    return frozenset().union(
        *(
            keys
            for library, keys in _FOLDER_KEYS.items()
            if any(module == library or module.startswith(library) and library.endswith("/") for module in modules)
        ),
        _FOLDER_KEYS["typeorm"] if "@nestjs/typeorm" in modules else (),
    )
