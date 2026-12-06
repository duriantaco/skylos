"""Literal local reusable-workflow references resolved at the caller's commit."""

from __future__ import annotations

import unicodedata


def local_workflow_reference(value: object) -> str | None:
    """Return a valid ``./`` or ``$/`` workflow path without its prefix.

    This describes a job-level reusable-workflow reference, not a local action.
    The new ``$/`` form cannot carry a ref or expressions, and workflow files
    must be directly inside ``.github/workflows``. No target file is read.
    """
    if not isinstance(value, str) or any(
        unicodedata.category(char) in {"Cc", "Zl", "Zp"} for char in value
    ):
        return None
    text = value.strip()
    if not text.startswith(("./.github/workflows/", "$/.github/workflows/")):
        return None
    path = text[2:]
    filename = path.removeprefix(".github/workflows/")
    if (
        not filename
        or not filename.endswith((".yml", ".yaml"))
        or any(char in filename for char in ("/", "\\", "@"))
        or "${{" in filename
    ):
        return None
    return path


def local_action_reference(value: object) -> str | None:
    """Return the path of a ``$/`` step action without its prefix.

    GitHub resolves ``$/path`` in a step's ``uses`` to the workflow's own
    repository at the commit that is running, so it needs no ref of its own.
    A ref, an expression, a backslash, an empty or dot segment, or a workflow
    file (which is not a step action) is refused. No target file is read.
    """
    if not isinstance(value, str) or any(
        unicodedata.category(char) in {"Cc", "Zl", "Zp"} for char in value
    ):
        return None
    text = value.strip()
    if not text.startswith("$/"):
        return None
    path = text[2:]
    if (
        any(char in path for char in ("@", "\\"))
        or "${{" in path
        or path.startswith(".github/workflows/")
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        return None
    return path
