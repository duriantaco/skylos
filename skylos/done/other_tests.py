"""Test files in languages Skylos has no full test inventory for (``skylos done``).

Python and JavaScript/TypeScript tests are inventoried and compared with the
base (``inventory.py``, ``js_inventory.py``). For Rust, Java and the other
languages below there is no inventory yet, so a change that edits or deletes
their test files cannot be checked for deleted or skipped tests statically.
``test_tampering`` says so instead of passing. Go tests are inventoried at
their top level (``go_inventory.py``): ``test_tampering`` leaves out the Go
files it read, and keeps the ones it could not read.

The tests check compares the base's and the working tree's JUnit results
for all of these languages, Go included, when the test command writes JUnit
(``base_evidence.py``): subtests, conditional skips and build constraints
only show up in a run.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

_SKIPPED_DIRS = frozenset({"vendor", "node_modules", "third_party", ".git"})
_JVM = {".java": "Java", ".kt": "Kotlin", ".scala": "Scala", ".groovy": "Groovy"}
_C_FAMILY = {".c", ".cc", ".cpp", ".cxx"}
# Lines that declare, skip or gate a Rust test inside an ordinary source file.
_RUST_TEST_LINE = re.compile(
    r"^[+-]\s*#\[(?:[\w:]+::)?(?:test|rstest|ignore|should_panic)\b"
    r"|^[+-]\s*#\[cfg\(test\)\]"
)


def test_language(path: str) -> str | None:
    """The language of a test file Skylos cannot inventory, else None."""
    pure = PurePosixPath(path)
    if _SKIPPED_DIRS.intersection(pure.parts[:-1]):
        return None
    name, suffix, stem = pure.name, pure.suffix, pure.stem
    folders = set(pure.parts[:-1])
    if name.endswith("_test.go"):
        return "Go"
    if suffix == ".rs":
        if "tests" in folders or name in {"tests.rs", "test.rs"}:
            return "Rust"
        return "Rust" if stem.endswith(("_test", "_tests")) else None
    if suffix in _JVM:
        if (
            "/src/test/" in f"/{path}"
            or stem.endswith(("Test", "Tests", "IT", "Spec"))
            or stem.startswith("Test")
        ):
            return _JVM[suffix]
        return None
    if suffix == ".cs":
        if stem.endswith(("Test", "Tests")) or any(
            part.endswith((".Tests", ".Test", "Tests")) for part in folders
        ):
            return "C#"
        return None
    if suffix == ".rb":
        if stem.endswith(("_spec", "_test")) or pure.parts[0] in {"spec", "test"}:
            return "Ruby"
        return None
    if suffix == ".php":
        return "PHP" if stem.endswith("Test") else None
    if name.endswith("_test.dart"):
        return "Dart"
    if suffix == ".swift":
        return "Swift" if stem.endswith("Tests") or "Tests" in folders else None
    if name.endswith("_test.exs"):
        return "Elixir"
    if suffix in _C_FAMILY and (
        stem.endswith(("_test", "_tests", "_unittest")) or stem.startswith("test_")
    ):
        return "C/C++"
    return None


def uninventoried_test_changes(
    comparison, inventoried: frozenset[str] = frozenset()
) -> dict[str, list[str]]:
    """Language -> test files the change edits or deletes (not new files:
    they cannot delete or skip a test that existed).

    ``inventoried``: test files a static inventory read on every side where
    they exist (``CheckContext.go_tests``). A change whose test paths are all
    among them is left out."""
    found: dict[str, list[str]] = {}
    for item in comparison.changed:
        if item.status == "added" or not item.base_path:
            continue
        test_paths = [
            path
            for path in (item.base_path, item.head_path)
            if path and test_language(path) is not None
        ]
        if test_paths and all(path in inventoried for path in test_paths):
            continue
        path = item.base_path
        language = test_language(path) or test_language(item.path)
        if language is None and path.endswith(".rs"):
            # Rust keeps unit tests in #[cfg(test)] modules of source files.
            try:
                diff = comparison.file_diff(item)
            except Exception:  # noqa: BLE001 - an unreadable diff proves nothing
                diff = ""
            if any(_RUST_TEST_LINE.match(line) for line in diff.splitlines()):
                language = "Rust"
        if language is not None:
            found.setdefault(language, []).append(item.path)
    return found


def not_checked_line(languages: list[str], go_reason: str) -> str:
    """Explain incomplete Go inventories separately from unsupported languages."""
    names = sorted(set(languages) - {"Go"})
    if not names:
        return go_reason
    listed = f"{', '.join(names[:-1])} and {names[-1]}" if len(names) > 1 else names[0]
    unsupported = (
        f"Skylos can't read {listed} tests yet, so deleted or skipped tests "
        "weren't checked"
    )
    return f"{go_reason}. {unsupported}" if "Go" in languages else unsupported
