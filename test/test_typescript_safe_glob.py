import os
from pathlib import Path

import pytest

from skylos.visitors.languages.typescript.safe_glob import safe_glob_paths


def test_safe_glob_rejects_parent_traversal(tmp_path):
    root = tmp_path / "project"
    outside = tmp_path / "outside" / "leak.ts"

    root.mkdir()
    outside.parent.mkdir()
    outside.write_text("export const leak = true;\n", encoding="utf-8")

    matches = safe_glob_paths(
        str(root),
        "../outside/**/*.ts",
        allowed_suffixes={".ts"},
    )

    assert matches == []


def test_safe_glob_caps_matches(tmp_path):
    root = tmp_path / "project"
    root.mkdir()

    for index in range(8):
        path = root / f"entry_{index}.ts"
        path.write_text("export const value = true;\n", encoding="utf-8")

    matches = safe_glob_paths(
        str(root),
        "*.ts",
        allowed_suffixes={".ts"},
        max_matches=3,
    )

    assert len(matches) == 3
    assert all(Path(match).suffix == ".ts" for match in matches)


def test_recursive_glob_preserves_hidden_matching_rules(tmp_path):
    src = tmp_path / "src"
    private = src / ".private"
    private.mkdir(parents=True)
    (src / "app.ts").touch()
    (src / ".draft.ts").touch()
    (private / "entry.ts").touch()

    assert safe_glob_paths(str(tmp_path), "**/*.ts") == [str(src / "app.ts")]
    assert safe_glob_paths(str(tmp_path), "**/.*.ts") == [str(src / ".draft.ts")]
    assert safe_glob_paths(str(tmp_path), "**/.private/*.ts") == [
        str(private / "entry.ts")
    ]


def test_recursive_glob_keeps_contained_aliases_and_prunes_cycles(tmp_path):
    root = tmp_path / "app"
    src = root / "src"
    out = tmp_path / "outside"
    src.mkdir(parents=True)
    out.mkdir()
    (src / "entry.ts").touch()
    (out / "other.ts").touch()
    try:
        (root / "alias").symlink_to(src, target_is_directory=True)
        (root / "outside").symlink_to(out, target_is_directory=True)
        (src / "cycle").symlink_to(root, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks unavailable")

    matches = safe_glob_paths(str(root), "**/*.ts", preserve_lexical_paths=True)

    assert set(matches) == {str(src / "entry.ts"), str(root / "alias/entry.ts")}
    assert len(matches) == 2


def test_recursive_glob_prunes_paths_that_cannot_match_prefix(tmp_path, monkeypatch):
    app = tmp_path / "apps-main"
    source = app / "src"
    source.mkdir(parents=True)
    (source / "entry.ts").touch()
    (app / "node_modules/dep").mkdir(parents=True)
    (tmp_path / "vendor/deep").mkdir(parents=True)
    scandir = os.scandir
    visited = set()

    def record_scandir(path):
        visited.add(Path(path))
        return scandir(path)

    monkeypatch.setattr(os, "scandir", record_scandir)

    assert safe_glob_paths(str(tmp_path), "apps-*/**/*.ts") == [
        str(source / "entry.ts")
    ]
    assert visited == {tmp_path, app, source}
