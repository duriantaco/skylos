"""Folders a Dockerfile stage filled itself (SKY-D329).

``rm -rf /opt/build-deps`` after ``COPY deps/ /opt/build-deps/`` deletes the
image's own copies; the originals stay in the build context. That holds only
for a literal path at or below the copy's destination, in the same stage, and
outside the system folders a base image brings along."""

from __future__ import annotations

import re

_SYSTEM_FOLDERS = frozenset(
    "bin boot dev etc home lib lib32 lib64 media mnt proc root run sbin sys usr var".split()
)
_SHARED_FOLDERS = frozenset({"/opt", "/srv", "/tmp"})
_LITERAL_PATH_RE = re.compile(r"/[\w.@+-]+(?:/[\w.@+-]+)*/?")


class CopiedFolders:
    """The destinations copied so far in the current build stage."""

    def __init__(self) -> None:
        self._folders: set[str] = set()

    def start_stage(self) -> None:
        self._folders.clear()

    def add(self, destination: str) -> None:
        folder = destination.rstrip("/")
        if (
            _LITERAL_PATH_RE.fullmatch(destination)
            and not {".", ".."} & set(folder.split("/"))
            and folder.split("/")[1] not in _SYSTEM_FOLDERS
            and folder not in _SHARED_FOLDERS
        ):
            self._folders.add(folder)

    def without_copies(self, command: str) -> str:
        """``command`` with each literal path at or below a copied folder made
        relative, so that what is left names only other places."""
        for folder in sorted(self._folders, key=len, reverse=True):
            command = re.sub(
                rf"(?<![\w./$}}~-]){re.escape(folder)}"
                r"(?P<below>(?:/(?!\.\.?(?:/|$|[\s;&|)\"']))[\w.@+*-]+)*)/?(?=$|[\s;&|)\"'])",
                r"copied\g<below>",
                command,
            )
        return command
