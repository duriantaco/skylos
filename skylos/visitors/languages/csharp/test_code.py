"""Files that belong to a test project."""

from __future__ import annotations

import re
from pathlib import Path

from skylos.constants import get_non_library_dir_kind

# ``Shop.Tests``, ``Shop.UnitTests`` and ``ShopTest``, but not ``Latest``.
_TEST_PROJECT_RE = re.compile(r"(?:^|.*[.a-z0-9_])Tests?|(?:.*\.)?tests?")


def is_test_code(file_path: str, project_root: Path | None = None) -> bool:
    if get_non_library_dir_kind(file_path, project_root) == "test":
        return True
    path = Path(file_path)
    if project_root is not None and path.is_relative_to(project_root):
        path = path.relative_to(project_root)
    return any(_TEST_PROJECT_RE.fullmatch(part) for part in path.parent.parts)
