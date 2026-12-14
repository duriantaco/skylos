"""Library functions that read, change or list the file at a given path.

Each entry lists the arguments that are such a path, as position and keyword.
``shutil.move(a, b)`` writes to ``b``, so a path chosen by a client matters
there as much as in ``a``."""

from __future__ import annotations

import ast

_FIRST = ((0, "path"),)
_SOURCE_AND_TARGET = ((0, "src"), (1, "dst"))

_PATH_ARGUMENTS = {
    "aiofiles.open": ((0, "file"),),
    "aiohttp.web.FileResponse": _FIRST,
    "bz2.open": ((0, "filename"),),
    "codecs.open": ((0, "filename"),),
    "gzip.open": ((0, "filename"),),
    "io.open": ((0, "file"),),
    "lzma.open": ((0, "filename"),),
    "os.chmod": _FIRST,
    "os.chown": _FIRST,
    "os.link": _SOURCE_AND_TARGET,
    "os.listdir": _FIRST,
    "os.makedirs": ((0, "name"),),
    "os.mkdir": _FIRST,
    "os.open": _FIRST,
    "os.remove": _FIRST,
    "os.removedirs": ((0, "name"),),
    "os.rename": _SOURCE_AND_TARGET,
    "os.renames": ((0, "old"), (1, "new")),
    "os.replace": _SOURCE_AND_TARGET,
    "os.rmdir": _FIRST,
    "os.scandir": _FIRST,
    "os.symlink": ((1, "dst"),),
    "os.truncate": _FIRST,
    "os.unlink": _FIRST,
    "os.walk": ((0, "top"),),
    "shutil.copy": _SOURCE_AND_TARGET,
    "shutil.copy2": _SOURCE_AND_TARGET,
    "shutil.copyfile": _SOURCE_AND_TARGET,
    "shutil.copytree": _SOURCE_AND_TARGET,
    "shutil.move": _SOURCE_AND_TARGET,
    "shutil.rmtree": _FIRST,
}


def path_arguments(call: ast.Call, function: str | None) -> list[ast.AST]:
    """The path arguments of ``call``, which runs the library ``function``."""
    named = {keyword.arg: keyword.value for keyword in call.keywords}
    found = []
    for position, name in _PATH_ARGUMENTS.get(function or "", ()):
        before = call.args[: position + 1]
        if any(isinstance(argument, ast.Starred) for argument in before):
            break
        value = before[position] if len(before) > position else named.get(name)
        if value is not None:
            found.append(value)
    return found
