"""Decide whether dist-check needs the cross-OS wheel install matrix.

Packaging changes (dependencies, build config, MANIFEST.in, release scripts,
workflows, or Go engine source) always run the macOS and Windows wheel smoke
tests. Pure Release Please version bumps (changing only ``project.version`` in
``pyproject.toml`` and/or version strings in
``tools/release/.release-please-manifest.json``) still run the full Linux
wheel build, Go binary verification, twine check, and SBOM generation, while
skipping the cross-OS install matrix.

All unexpected states fail closed and run the full cross-OS install matrix.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tomllib
from pathlib import Path
from typing import Callable

_PYPROJECT = "pyproject.toml"
_VERSION_KEY = "version"
WATCHED_EXACT = frozenset(
    {
        ".github/workflows/publish.yml",
        ".github/workflows/dist-check.yml",
        _PYPROJECT,
        "MANIFEST.in",
    }
)
WATCHED_PREFIXES = ("tools/release/", "skylos/engines/go/")
RELEASE_MANIFEST = "tools/release/.release-please-manifest.json"
VERSION_ONLY_FILES = frozenset({_PYPROJECT, RELEASE_MANIFEST})
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def is_watched_path(path: str) -> bool:
    """Return True when ``path`` falls inside dist-check's watched paths."""
    return path in WATCHED_EXACT or path.startswith(WATCHED_PREFIXES)


def is_pyproject_version_only_change(base_text: str, head_text: str) -> bool:
    """Return True if parsed TOML differs only in ``project.version``."""
    try:
        base_doc = tomllib.loads(base_text)
        head_doc = tomllib.loads(head_text)
    except tomllib.TOMLDecodeError:
        return False

    base_project = base_doc.get("project")
    head_project = head_doc.get("project")
    if not isinstance(base_project, dict) or not isinstance(head_project, dict):
        return False
    if not isinstance(base_project.get(_VERSION_KEY), str):
        return False
    if not isinstance(head_project.get(_VERSION_KEY), str):
        return False

    base_project.pop(_VERSION_KEY)
    head_project.pop(_VERSION_KEY)
    return base_doc == head_doc


def is_manifest_version_only_change(base_text: str, head_text: str) -> bool:
    """Return True if the release-please manifest keeps the same string keys."""
    try:
        base_doc = json.loads(base_text)
        head_doc = json.loads(head_text)
    except json.JSONDecodeError:
        return False

    if not isinstance(base_doc, dict) or not isinstance(head_doc, dict):
        return False
    if not base_doc or base_doc.keys() != head_doc.keys():
        return False
    for doc in (base_doc, head_doc):
        if any(
            not isinstance(key, str) or not isinstance(val, str)
            for key, val in doc.items()
        ):
            return False
    return True


def _is_valid_version_file(
    relpath: str,
    validator: Callable[[str, str], bool],
    read_file: Callable[[str, str], str | None],
    base_ref: str,
    head_ref: str,
) -> bool:
    base_text = read_file(base_ref, relpath)
    head_text = read_file(head_ref, relpath)
    if base_text is None or head_text is None:
        return False
    return validator(base_text, head_text)


def needs_cross_os_install(
    changed_files: list[str],
    read_file: Callable[[str, str], str | None],
    base_ref: str,
    head_ref: str = "HEAD",
) -> tuple[bool, str]:
    """Return ``(required, reason)`` for the cross-OS install matrix."""
    watched = [path for path in changed_files if is_watched_path(path)]
    if not watched:
        return True, "no watched packaging paths found in diff; failing closed"

    non_version = [path for path in watched if path not in VERSION_ONLY_FILES]
    if non_version:
        sample = ", ".join(non_version[:5])
        return True, f"packaging paths changed: {sample}"

    checks = (
        (
            _PYPROJECT,
            is_pyproject_version_only_change,
            "pyproject.toml changed outside project.version",
        ),
        (
            RELEASE_MANIFEST,
            is_manifest_version_only_change,
            "release-please manifest structure changed",
        ),
    )
    for relpath, validator, failure_reason in checks:
        if relpath in watched and not _is_valid_version_file(
            relpath, validator, read_file, base_ref, head_ref
        ):
            return True, failure_reason

    return False, "only release version metadata changed"


def _git_output(repo: Path, args: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def evaluate_repo(
    repo: Path,
    event_name: str,
    base_sha: str,
    head_ref: str = "HEAD",
) -> tuple[bool, str]:
    """Evaluate a repository checkout and fail closed on any error."""
    if event_name != "pull_request":
        return True, f"event {event_name!r} always runs cross-OS install"
    if not _SHA_RE.fullmatch(base_sha):
        return True, "missing or invalid pull request base SHA; failing closed"

    diff_raw = _git_output(
        repo, ["diff", "--name-only", "--no-renames", "-z", base_sha, head_ref, "--"]
    )
    if diff_raw is None:
        return True, "git diff failed; failing closed"

    changed_files = [entry for entry in diff_raw.split("\0") if entry]
    return needs_cross_os_install(
        changed_files,
        lambda ref, relpath: _git_output(repo, ["show", f"{ref}:{relpath}"]),
        base_sha,
        head_ref,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True, help="GitHub Actions event name")
    parser.add_argument("--base", default="", help="Pull request base commit SHA")
    parser.add_argument("--head", default="HEAD", help="Head git ref to compare")
    parser.add_argument("--repo", default=".", help="Repository path")
    parser.add_argument(
        "--github-output",
        default="",
        help="Optional GITHUB_OUTPUT file to write cross_os_install=<true|false>",
    )
    args = parser.parse_args(argv)

    required, reason = evaluate_repo(
        Path(args.repo), args.event, args.base, args.head
    )
    value = "true" if required else "false"
    print(f"cross_os_install={value} ({reason})")

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"cross_os_install={value}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
