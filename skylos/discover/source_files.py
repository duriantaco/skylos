from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path


def iter_discovery_files(root: Path, excluded: set[str]) -> Iterator[Path]:
    """Yield lexical paths after pruning excluded directory components."""
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(directory)
        dirnames[:] = [name for name in dirnames if not _excluded(name, excluded)]
        for name in filenames:
            if not _excluded(name, excluded):
                yield base / name


def _excluded(name: str, excluded: set[str]) -> bool:
    return name in excluded or name.endswith(".egg-info")
