"""The scanned files that a server page or a Rails asset list loads.

A page names the URL of a script. The server may serve it from a folder of
another name, and a build may have renamed it, so ``/lesson_js/vote.js`` can be
``lessons/jwt/js/vote.js``. When several files fit, the ones nearest to the page
count: a file that may be the loaded one is not proven unused."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path

from skylos.deadcode.server_pages import script_paths, without_comments

_EXTENSIONS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".mts", ".cjs", ".cts")
_ASSET_FOLDERS = frozenset({"entrypoints", "javascript", "javascripts", "js", "packs"})
_DIRECTIVE_RE = re.compile(
    r"^[ \t]*(?://|\*|\#)=[ \t]*(?P<kind>require|require_tree|require_directory"
    r"|include|link|link_tree|link_directory|depend_on)[ \t]+[\"']?(?P<name>[^\s\"']+)",
    re.MULTILINE,
)
_PIN_RE = re.compile(
    r"^[ \t]*pin[ \t(]+[\"'](?P<name>[^\"']+)[\"'](?P<rest>[^\n]*)", re.MULTILINE
)
_PIN_FILE_RE = re.compile(r"\bto:\s*[\"'](?P<file>[^\"']+)[\"']")
_PIN_FOLDER_RE = re.compile(
    r"^[ \t]*pin_all_from[ \t(]+[\"'](?P<folder>[^\"']+)[\"']", re.MULTILINE
)
_PRECOMPILE_RE = re.compile(r"assets\.precompile\s*(?:\+=|<<|=)\s*(?P<list>[^\n]*(?:\n[^\n\])]*)*)")
_ASSET_NAME_RE = re.compile(r"[\w./\-]+\.js\b")
_MANIFEST = "assets/config/manifest.js"
_RUBY_LISTS = ("config/importmap.rb", "config/application.rb", "config/initializers/assets.rb")


class ScriptIndex:
    """Scanned JS/TS files by name, for resolving references to them."""

    def __init__(self, project_root: str, js_files: Iterable[str]) -> None:
        self.root = project_root
        self.by_basename: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for real_path in js_files:
            try:
                relative = os.path.relpath(real_path, project_root)
            except ValueError:
                continue
            relative = relative.replace(os.sep, "/")
            if relative.startswith("../"):
                continue
            self.by_basename[os.path.basename(real_path)].append((relative, real_path))

    def suffix_matches(self, suffix: str) -> list[str]:
        basename = suffix.rsplit("/", 1)[-1]
        return [
            real_path
            for relative, real_path in self.by_basename.get(basename, ())
            if relative == suffix or relative.endswith("/" + suffix)
        ]

    def unique_suffix_match(self, suffix: str) -> str | None:
        matches = self.suffix_matches(suffix)
        return matches[0] if len(matches) == 1 else None


def script_index(root: Path, scripts: Iterable[Path]) -> ScriptIndex:
    return ScriptIndex(str(root), map(str, scripts))


def page_script_files(source: str, page: str, index: ScriptIndex) -> set[str]:
    found: set[str] = set()
    for name, may_lack_extension in script_paths(without_comments(source)):
        if name.endswith(_EXTENSIONS) or may_lack_extension:
            found |= _nearest(page, _matches(name, index))
    return found


def _matches(name: str, index: ScriptIndex) -> list[str]:
    """The files with the longest end of the path ``name``."""
    for suffix in _suffixes(name):
        found = index.suffix_matches(suffix)
        if not name.endswith(_EXTENSIONS):
            found = [path for path in found if _is_asset(path)]
        if found:
            return found
    return []


def _suffixes(name: str) -> Iterator[str]:
    """``static/app.js`` and ``app.js`` for ``/static/app.js``."""
    parts = [part for part in name.split("/") if part not in {"", ".", "..", "~"}]
    if not parts or name.startswith("//"):
        return
    files = list(_file_names(parts[-1]))
    for start in range(len(parts)):
        for file_name in files:
            yield "/".join([*parts[start:-1], file_name])


def _is_asset(path: str) -> bool:
    return not _ASSET_FOLDERS.isdisjoint(Path(path).parts)


def _file_names(name: str) -> Iterator[str]:
    """``app.js`` may be built from ``app.ts``, ``app.min.js`` from ``app.js``."""
    stem, extension = os.path.splitext(name)
    if extension not in _EXTENSIONS:
        yield from (name + extension for extension in _EXTENSIONS)
        return
    yield name
    plain = stem.removesuffix(".min").removesuffix(".bundle")
    yield from (plain + extension for extension in _EXTENSIONS)


def _nearest(page: str, files: list[str]) -> set[str]:
    folder = Path(page).parent.parts
    shared = {
        file: sum(1 for _ in _common_start(folder, Path(file).parts)) for file in files
    }
    most = max(shared.values(), default=0)
    return {file for file, count in shared.items() if count == most}


def _common_start(left: tuple, right: tuple) -> Iterator[str]:
    for one, other in zip(left, right):
        if one != other:
            return
        yield one


def directive_files(
    source: str, script: str, index: ScriptIndex, files: set[str]
) -> set[str]:
    """What the ``//= require`` comments of a Sprockets script load."""
    found: set[str] = set()
    folder = os.path.dirname(script)
    for directive in _DIRECTIVE_RE.finditer(source):
        kind, name = directive.group("kind"), directive.group("name")
        target = os.path.normpath(os.path.join(folder, name))
        if kind.endswith("_tree"):
            found |= {file for file in files if file.startswith(target + os.sep)}
        elif kind.endswith("_directory"):
            found |= {file for file in files if os.path.dirname(file) == target}
        elif name.startswith("."):
            found |= {target + end for end in ("", *_EXTENSIONS)} & files
        else:
            found |= _nearest(script, _matches(name, index))
    return found


def rails_script_files(root: Path, index: ScriptIndex, files: set[str]) -> set[str]:
    """The scripts that Rails serves: pins, the asset manifest, precompiled."""
    found = {file for file in files if file.replace(os.sep, "/").endswith("/" + _MANIFEST)}
    for name in _RUBY_LISTS:
        path = root / name
        if not path.is_file() or path.is_symlink():
            continue
        source = path.read_text(encoding="utf-8", errors="ignore")
        source = re.sub(r"^\s*#.*$", "", source, flags=re.MULTILINE)
        for script in _ruby_names(source):
            found |= set(_matches(script, index))
        for pin in _PIN_FOLDER_RE.finditer(source):
            folder = str(root / pin.group("folder")) + os.sep
            found |= {file for file in files if file.startswith(folder)}
    return found


def _ruby_names(source: str) -> Iterator[str]:
    for pin in _PIN_RE.finditer(source):
        file = _PIN_FILE_RE.search(pin.group("rest"))
        name = file.group("file") if file else pin.group("name")
        if "://" not in name:
            yield name
    for precompiled in _PRECOMPILE_RE.finditer(source):
        yield from _ASSET_NAME_RE.findall(precompiled.group("list"))
