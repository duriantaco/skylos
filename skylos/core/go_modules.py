"""Resolve local Go packages from their nearest module declaration."""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from skylos.core.safe_cache_io import read_project_text_no_symlink

_ROOT = PurePosixPath()


def read_go_module(project_root: Path, folder: PurePosixPath = _ROOT) -> str | None:
    text = read_project_text_no_symlink(
        project_root, folder / "go.mod", max_bytes=200_000, errors="replace"
    )
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "module":
            return parts[1].strip("\"'")
    return None


def go_package_path(root: Path, folder: PurePosixPath) -> str | None:
    for parent in (folder, *folder.parents):
        if not (root / parent / "go.mod").is_file():
            continue
        module = read_go_module(root, parent)
        if module:
            return str(PurePosixPath(module) / folder.relative_to(parent))
        break
    return None
