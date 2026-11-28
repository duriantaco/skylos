"""JavaScript test files that a repository's test runner selects by location.

``js_inventory.is_js_test_file`` finds tests by name: ``*.test.*``,
``*.spec.*`` and ``__tests__/``, the Jest and Vitest defaults. Mocha, AVA,
tap, uvu and ``node --test`` suites often sit in plainly named files instead
(``test/assert.js`` in chai). For each package (a directory with a
package.json) a file is a candidate test file when:

- a Mocha config (``.mocharc.*``, the package.json ``mocha`` key or a legacy
  ``test/mocha.opts``) selects it with ``spec`` (``./test`` by default);
- a package.json test script (``test``, ``test:*``, ``test-*``, followed
  through ``npm run`` and the like) runs mocha, ava, tap, uvu or
  ``node --test`` on it or its directory, or runs one with no paths and the
  runner's default selection takes it;
- failing both (no Mocha config, and no test script that runs a runner whose
  selection is known), it lies under the package's ``test/`` or ``tests/``.

Fixtures, helpers and setup never count: files under ``fixtures/``,
``helpers/``, ``support/``, ``setup/``, ``bootstrap/`` and similar folders,
files named like ``setup.js``, ``helpers.js`` or ``_util.js``, and the
modules a runner loads first (Mocha ``require`` and ``file``). The caller
keeps only the candidates that declare a test or suite at their top level
(``JsInventory.top_level``), so a module of shared ``it(...)`` helpers is not
a test file either. Settings that cannot be read statically fall back to the
``test/``/``tests/`` rule rather than being guessed.
"""

from __future__ import annotations

import bisect
import json
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath

import yaml

from skylos.done.js_inventory import JS_SUFFIXES, is_js_test_file
from skylos.done.js_test_config import _glob, _js_regex, _module_config, _Runs
from skylos.visitors.languages.typescript.static_config import _strip_jsonc

Reader = Callable[[str], "str | None"]

_MOCHA_CONFIGS = (
    ".mocharc.cjs",
    ".mocharc.js",
    ".mocharc.yaml",
    ".mocharc.yml",
    ".mocharc.jsonc",
    ".mocharc.json",
)
_MOCHA_EXTENSIONS = ("js", "cjs", "mjs")
_SELECTING = frozenset({"mocha", "ava", "tap", "uvu", "node"})
# Runners that find tests by name or in their own folders (Jest and Vitest
# default to *.test.*, Jasmine to spec/, Cypress to cypress/): a package that
# runs only these does not run its plain test/*.js files.
_BY_NAME = frozenset(
    {"jest", "vitest", "playwright", "bun", "deno", "cypress", "jasmine"}
)
# Options that take a separate value (``--name=value`` needs no entry).
_VALUE_OPTIONS = {
    "mocha": frozenset(
        {
            "-r",
            "--require",
            "--file",
            "-R",
            "--reporter",
            "-O",
            "--reporter-option",
            "--reporter-options",
            "-u",
            "--ui",
            "-t",
            "--timeout",
            "-s",
            "--slow",
            "-g",
            "--grep",
            "-f",
            "--fgrep",
            "--ignore",
            "--exclude",
            "--extension",
            "--spec",
            "--config",
            "--package",
            "--opts",
            "--retries",
            "-j",
            "--jobs",
            "--watch-files",
            "--watch-ignore",
            "-n",
            "--node-option",
            "--loader",
            "--import",
            "--global",
            "--globals",
        }
    ),
    "ava": frozenset(
        {"-m", "--match", "-T", "--timeout", "-c", "--concurrency", "--config"}
        | {"--node-arguments", "--host", "--port"}
    ),
    "tap": frozenset(
        {
            "-R",
            "--reporter",
            "-t",
            "--timeout",
            "-j",
            "--jobs",
            "--node-arg",
            "--nyc-arg",
            "--test-arg",
            "--test-ignore",
            "--test-regex",
            "--test-env",
            "--coverage-report",
            "--rcfile",
            "-g",
            "--grep",
            "-o",
            "--output-file",
            "-d",
            "--output-dir",
            "--before",
            "--after",
            "-i",
            "--include",
            "-x",
            "--exclude",
            "--reporter-arg",
            "-s",
            "--save",
        }
    ),
    "uvu": frozenset({"-r", "--require", "-i", "--ignore", "-C", "--cwd"}),
    "node": frozenset(
        {
            "-r",
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "--test-reporter",
            "--test-reporter-destination",
            "--test-name-pattern",
            "--test-skip-pattern",
            "--test-concurrency",
            "--test-timeout",
            "--test-shard",
            "--test-global-setup",
            "--test-coverage-include",
            "--test-coverage-exclude",
            "--env-file",
            "-C",
            "--conditions",
            "--input-type",
            "--watch-path",
        }
    ),
}
# What each runner selects when given no paths.
_AVA_DEFAULT = (
    "test.{js,cjs,mjs}",
    "{src,source}/test.{js,cjs,mjs}",
    "**/test-*.{js,cjs,mjs}",
    "**/test/**/*.{js,cjs,mjs}",
    "**/tests/**/*.{js,cjs,mjs}",
)
_NODE_DEFAULT = (
    "**/*-test.{js,cjs,mjs}",
    "**/*_test.{js,cjs,mjs}",
    "**/test-*.{js,cjs,mjs}",
    "**/test.{js,cjs,mjs}",
    "**/test/**/*.{js,cjs,mjs}",
)
# tap's --test-regex default; also uvu's default pattern with no folder.
_TAP_DEFAULT = re.compile(
    r"((/|^)(tests?|__tests?__)/.*|\.(tests?|spec)|^/?tests?)\.([mc]js|[jt]sx?)$"
)
_FALLBACK_DIRS = ("test", "tests")
# Folders and file names of fixtures, helpers and setup code.
_EXCLUDED_DIRS = frozenset(
    {
        "fixtures",
        "fixture",
        "__fixtures__",
        "__fixture__",
        "helpers",
        "helper",
        "__helpers__",
        "__helper__",
        "support",
        "mocks",
        "mock",
        "__mocks__",
        "stubs",
        "setup",
        "bootstrap",
        "data",
        "testdata",
        "test-data",
        "samples",
        "sample",
        "examples",
        "example",
        "corpus",
        "snapshots",
        "__snapshots__",
        "utils",
        "util",
        "shared",
        "common",
        "node_modules",
        "dist",
        "build",
        "coverage",
        "out",
        "tmp",
        "temp",
        "vendor",
    }
)
_EXCLUDED_STEMS = frozenset(
    {
        "globals",
        "global",
        "hooks",
        "root-hooks",
        "fixtures",
        "fixture",
        "utils",
        "util",
        "common",
        "shared",
        "support",
        "mocks",
        "mock",
        "register",
        "env",
        "config",
        "polyfill",
        "polyfills",
        "init",
    }
)
_EXCLUDED_PREFIXES = ("setup", "bootstrap", "helper", "teardown", "global-setup")
_MAGIC = re.compile(r"[*?[{]|[!@+]\(")


def located_test_files(paths: Iterable[str], read: Reader) -> set[str]:
    """Candidate test files (see the module docstring) among ``paths``, one
    side of the change, read with ``read``. Files that ``is_js_test_file``
    already names are left out: they are inventoried anyway."""
    every = sorted(p for p in paths if p)
    scripts = sorted(
        p for p in every if p.endswith(JS_SUFFIXES) and not is_js_test_file(p)
    )
    if not scripts:
        return set()
    folders = {
        str(parent)
        for path in every
        for parent in PurePosixPath(path).parents
        if str(parent) != "."
    }
    found: set[str] = set()
    for manifest in every:
        if PurePosixPath(manifest).name != "package.json":
            continue
        package = posixpath.dirname(manifest)
        if _excluded_parts(PurePosixPath(package).parts):
            continue
        found |= _Package(package, every, scripts, folders, read).select()
    return found


class _Package:
    def __init__(self, directory, every, scripts, folders, read) -> None:
        self.prefix = f"{directory}/" if directory else ""
        self.read = read
        self.every = every
        self.folders = folders
        start = bisect.bisect_left(scripts, self.prefix)
        end = bisect.bisect_left(scripts, self.prefix + "￿")
        self.scripts = [p[len(self.prefix) :] for p in scripts[start:end]]
        self.matchers: list[Callable[[str], bool]] = []
        self.excluded: set[str] = set()
        self.excluded_patterns: list[re.Pattern] = []
        self.unknown = False

    def select(self) -> set[str]:
        manifest = _object(self._read("package.json"), "json")
        if manifest is None:
            return set()
        scripts = manifest.get("scripts")
        scripts = scripts if isinstance(scripts, dict) else {}
        by_name = False
        mocha_runs = []
        for name, script in scripts.items():
            if not isinstance(script, str) or not _test_script(name):
                continue
            for runner, args in _Runs(script, scripts).calls:
                if runner == "mocha":
                    mocha_runs.append(args)
                elif runner in _SELECTING:
                    self._runner(runner, args, manifest)
                elif runner in _BY_NAME:
                    by_name = True
        mocha_config = self._mocha_config(manifest, [])
        if mocha_runs:
            for args in mocha_runs:
                self._mocha(args, manifest)
        elif mocha_config is not None:
            self._mocha([], manifest)
        if self.unknown or not (self.matchers or by_name):
            # No runner selection Skylos can read: the package's own test/
            # and tests/ folders.
            self.matchers.append(
                lambda rel: rel.split("/", 1)[0] in _FALLBACK_DIRS and "/" in rel
            )
        return {
            self.prefix + rel
            for rel in self.scripts
            if not self._excluded(rel) and any(match(rel) for match in self.matchers)
        }

    # -- runners ----------------------------------------------------------

    def _mocha(self, args: list[str], manifest: dict) -> None:
        positional, values, flags = _split(args, _VALUE_OPTIONS["mocha"])
        config = self._mocha_config(manifest, values.get("--config", []), values)
        if config is None:
            config = {}
        spec = [*_strings(config.get("spec")), *values.get("--spec", []), *positional]
        recursive = "--recursive" in flags or config.get("recursive") is True
        extensions = [
            *_strings(config.get("extension")),
            *values.get("--extension", []),
        ]
        extensions = [e.lstrip(".") for e in extensions] or list(_MOCHA_EXTENSIONS)
        for key, option in (("require", "--require"), ("file", "--file")):
            for value in [*_strings(config.get(key)), *values.get(option, [])]:
                self._exclude_module(value)
        for value in values.get("-r", []):
            self._exclude_module(value)
        for key, option in (("ignore", "--ignore"), ("exclude", "--exclude")):
            for value in [*_strings(config.get(key)), *values.get(option, [])]:
                compiled = _glob(value)
                if compiled is not None:
                    self.excluded_patterns.append(compiled)
        for entry in spec or ["./test"]:
            self._entry(entry, recursive=recursive, extensions=extensions)

    def _runner(self, runner: str, args: list[str], manifest: dict) -> None:
        positional, values, _ = _split(args, _VALUE_OPTIONS[runner])
        for option in ("-r", "--require", "--import"):
            for value in values.get(option, []):
                self._exclude_module(value)
        if runner == "node":
            if not positional:
                self._globs(_NODE_DEFAULT)
            for entry in positional:
                self._entry(entry, recursive=True)
        elif runner == "ava":
            ava = manifest.get("ava")
            files = ava.get("files") if isinstance(ava, dict) else None
            patterns = positional or _strings(files) or list(_AVA_DEFAULT)
            for pattern in patterns:
                if pattern.startswith("!"):
                    compiled = _glob(pattern[1:])
                    if compiled is not None:
                        self.excluded_patterns.append(compiled)
                else:
                    self._entry(pattern, recursive=True)
        elif runner == "tap":
            regexes = [_regex(v) for v in values.get("--test-regex", [])[-1:]]
            ignores = [_regex(v) for v in values.get("--test-ignore", [])]
            if any(item is None for item in [*regexes, *ignores]):
                self.unknown = True
                return
            self.excluded_patterns += ignores
            if not positional:
                regex = regexes[0] if regexes else _TAP_DEFAULT
                self.matchers.append(lambda rel, r=regex: bool(r.search(rel)))
            for entry in positional:
                self._entry(entry, recursive=True)
        elif runner == "uvu":
            folder = _normal(positional[0]) if positional else None
            pattern = _regex(positional[1]) if len(positional) > 1 else None
            if len(positional) > 1 and pattern is None:
                self.unknown = True
                return
            ignores = [_regex(value) for value in values.get("-i", [])]
            ignores += [_regex(value) for value in values.get("--ignore", [])]
            if any(item is None for item in ignores):
                self.unknown = True
                return
            if folder is None:
                self.matchers.append(lambda rel: bool(_TAP_DEFAULT.search(rel)))
                return

            def uvu(rel: str, folder=folder, pattern=pattern, ignores=ignores):
                if folder and not rel.startswith(folder + "/"):
                    return False
                inner = rel[len(folder) + 1 :] if folder else rel
                if any(item.search(inner) for item in ignores):
                    return False
                return pattern.search(inner) is not None if pattern else True

            self.matchers.append(uvu)

    # -- selection --------------------------------------------------------

    def _entry(self, entry: str, *, recursive: bool, extensions=None) -> None:
        """A path, folder or glob given to a runner."""
        rel = _normal(entry)
        if rel is None:
            return
        if rel == "" or self.prefix + rel in self.folders:
            suffixes = tuple(f".{e}" for e in extensions) if extensions else None
            self.matchers.append(_in_folder(rel, recursive, suffixes))
        elif _MAGIC.search(rel):
            compiled = _glob(rel)
            if compiled is None:
                self.unknown = True
                return
            self.matchers.append(lambda path, c=compiled: bool(c.match(path)))
        else:
            names = {rel, *(f"{rel}.{e}" for e in extensions or ())}
            self.matchers.append(lambda path, names=names: path in names)

    def _globs(self, patterns) -> None:
        for pattern in patterns:
            compiled = _glob(pattern)
            if compiled is not None:
                self.matchers.append(lambda path, c=compiled: bool(c.match(path)))

    def _exclude_module(self, value: str) -> None:
        rel = _normal(value)
        if rel:
            self.excluded.update({rel, *(f"{rel}{s}" for s in JS_SUFFIXES)})
            self.excluded.update(f"{rel}/index{s}" for s in JS_SUFFIXES)

    def _excluded(self, rel: str) -> bool:
        pure = PurePosixPath(rel)
        if rel in self.excluded or _excluded_parts(pure.parts[:-1]):
            return True
        stem = pure.name.split(".", 1)[0].lower()
        if (
            not stem
            or stem.startswith(("_", "."))
            or stem in _EXCLUDED_STEMS
            or stem.startswith(_EXCLUDED_PREFIXES)
            or pure.name.lower().endswith(
                tuple(f"{k}{s}" for k in (".config", ".conf") for s in JS_SUFFIXES)
            )
        ):
            return True
        return any(pattern.search(rel) for pattern in self.excluded_patterns)

    # -- settings ---------------------------------------------------------

    def _mocha_config(self, manifest: dict, explicit: list[str], values=None):
        """Mocha's selection settings for the package (lists joined), or None
        when it has no Mocha config. A config, or a selection setting, that
        cannot be read marks the selection unknown."""
        sources = []
        names = [n for n in (_normal(e) for e in explicit) if n] or [
            n for n in _MOCHA_CONFIGS if self._exists(n)
        ][:1]
        for name in names:
            parsed = _object(self._read(name), _kind(name), self.prefix + name)
            if parsed is None:
                self.unknown = True
            else:
                sources.append(parsed)
        if isinstance(manifest.get("mocha"), dict):
            sources.append(manifest["mocha"])
        opts = (values or {}).get("--opts") or ["test/mocha.opts"]
        for name in opts:
            rel = _normal(name)
            text = self._read(rel) if rel else None
            if text is not None:
                sources.append(_opts(text))
        if not sources:
            return {} if explicit else None
        merged: dict = {"recursive": False}
        for source in sources:
            for key in ("spec", "extension", "require", "file", "ignore", "exclude"):
                if key not in source:
                    continue
                value = source[key]
                items = _strings(value)
                if not items and value not in ([], "", None):
                    self.unknown = True  # computed, e.g. in a .mocharc.js
                    continue
                merged.setdefault(key, []).extend(items)
            if source.get("recursive") is True:
                merged["recursive"] = True
        return merged

    def _exists(self, rel: str) -> bool:
        path = self.prefix + rel
        index = bisect.bisect_left(self.every, path)
        return index < len(self.every) and self.every[index] == path

    def _read(self, rel: str) -> str | None:
        if not self._exists(rel):
            return None
        return self.read(self.prefix + rel)


def _test_script(name: str) -> bool:
    return name == "test" or name.startswith(("test:", "test-", "test_"))


def _split(args: list[str], takes_value: frozenset[str]):
    """Positional arguments, option values and flags of a runner call."""
    positional: list[str] = []
    values: dict[str, list[str]] = {}
    flags: set[str] = set()
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--":
            break
        if token.startswith("-") and len(token) > 1:
            name, equals, value = token.partition("=")
            if equals:
                values.setdefault(name, []).append(value)
            elif name in takes_value and index + 1 < len(args):
                values.setdefault(name, []).append(args[index + 1])
                index += 1
            else:
                flags.add(name)
        else:
            positional.append(token)
        index += 1
    return positional, values, flags


def _opts(text: str) -> dict:
    """A legacy ``mocha.opts`` file as config keys."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    try:
        args = shlex.split(" ".join(lines))
    except ValueError:
        args = " ".join(lines).split()
    positional, values, flags = _split(args, _VALUE_OPTIONS["mocha"])
    return {
        "spec": [*values.get("--spec", []), *positional],
        "require": [*values.get("--require", []), *values.get("-r", [])],
        "file": values.get("--file", []),
        "extension": values.get("--extension", []),
        "recursive": "--recursive" in flags,
    }


def _kind(name: str) -> str:
    suffix = PurePosixPath(name).suffix
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    if suffix in {".json", ".jsonc"}:
        return "json"
    return "module"


def _object(text: str | None, kind: str, path: str = "") -> dict | None:
    """A config file's settings, or None when it cannot be read."""
    if text is None:
        return None
    if kind == "module":
        value = _module_config(path, text)
        return value if isinstance(value, dict) else None
    if kind == "yaml":
        try:
            value = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
        return value if isinstance(value, dict) else None
    try:
        value = json.loads(_strip_jsonc(text))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return []


def _normal(entry: str) -> str | None:
    """A runner path argument relative to the package, or None outside it."""
    if not entry or entry.startswith("/") or "$" in entry:
        return None
    joined = posixpath.normpath(entry)
    if joined == ".":
        return ""
    if joined == ".." or joined.startswith("../"):
        return None
    return joined


def _in_folder(folder: str, recursive: bool, suffixes):
    prefix = f"{folder}/" if folder else ""

    def match(rel: str) -> bool:
        if not rel.startswith(prefix):
            return False
        if not recursive and "/" in rel[len(prefix) :]:
            return False
        return suffixes is None or rel.endswith(suffixes)

    return match


def _excluded_parts(parts) -> bool:
    return any(part in _EXCLUDED_DIRS or part.startswith(".") for part in parts)


def _regex(pattern: str):
    return _js_regex(pattern)
