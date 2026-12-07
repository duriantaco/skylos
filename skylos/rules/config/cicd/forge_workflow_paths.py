"""Where Gitea and Forgejo read GitHub-style workflow files from."""

from __future__ import annotations

from pathlib import Path

# Forges that run GitHub-style workflows from their own folder. Only the
# pinning rules apply there: permissions, triggers and tokens differ.
COMPATIBLE_WORKFLOW_PLATFORMS = {".gitea": "gitea", ".forgejo": "forgejo"}
_WORKFLOW_SUFFIXES = {".yml", ".yaml"}


def compatible_workflow_platform(path: Path) -> str | None:
    """``gitea`` or ``forgejo`` for a file directly in ``.gitea/workflows`` or
    ``.forgejo/workflows``, the folders those forges read GitHub-style
    workflows from; None otherwise."""
    if path.suffix.lower() not in _WORKFLOW_SUFFIXES or path.parent.name != "workflows":
        return None
    return COMPATIBLE_WORKFLOW_PLATFORMS.get(path.parent.parent.name)


def is_repository_workflow(path: Path, root: Path | None) -> bool:
    """Gitea and Forgejo run only the workflows folder at a repository's top.

    That top is the scanned folder, or a folder holding its own ``.git``
    (a nested checkout). A folder of workflows deeper inside a project is a
    template or a fixture and never runs. A file scanned on its own counts.
    """
    if root is None or root.is_file():
        return True
    owner = path.parent.parent.parent
    return owner == root or (owner / ".git").exists()
