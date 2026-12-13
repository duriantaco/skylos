from __future__ import annotations

import ast
import time

from skylos.rules.danger import danger as danger_mod
from skylos.rules.danger.constant_refutation import engine as cr_engine
from skylos.rules.danger.import_proof import _effects
from skylos.rules.secret_decoding import decode_provider_views
from skylos.rules.secret_shapes import (
    in_class_attribute,
    in_public_document_url,
    in_ssh_public_key,
)
from skylos.visitors.languages.dart.bindings import apply_dart_project_bindings
from skylos.visitors.languages.kotlin.core import _FUNCTION_RE, _TYPE_RE
from skylos.visitors.languages.php._patterns import match_clears
from skylos.visitors.languages.php import laravel as php_laravel
from skylos.visitors.languages.rust.project_model import build_project
from skylos.visitors.languages.typescript.danger import _archive_code
from skylos.visitors.languages.typescript.safe_glob import safe_glob_paths
from skylos.visitors.languages.typescript.workspace import _expand_workspace_patterns


def test_kotlin_annotation_prefix_does_not_backtrack_exponentially():
    stacked = "".join(f"@Anno{i}\n" for i in range(40))
    source = stacked + "val property = 1\n" + stacked + "@JvmStatic fun run() {}\n" + stacked + "class Service {}\n"

    started = time.perf_counter()
    types = [m.group("name") for m in _TYPE_RE.finditer(source)]
    funcs = [m.group("name") for m in _FUNCTION_RE.finditer(source)]
    elapsed = time.perf_counter() - started

    assert elapsed < 0.5
    assert types == ["Service"]
    assert funcs == ["run"]


def test_typescript_template_text_regex_is_linear_on_unclosed_backtick():
    unclosed = "`prefix " + "".join(f"${{x{i}}}" for i in range(50))
    closed = "`dir/${entry.name}`"

    started = time.perf_counter()
    _archive_code(unclosed)
    extracted = _archive_code(closed)
    elapsed = time.perf_counter() - started

    assert elapsed < 0.5
    assert "entry.name" in extracted


def test_php_safe_pattern_regex_is_linear_on_long_char_class():
    bad = "/^[" + "a-z" * 4_000 + "!]$/"
    good = "/^[A-Za-z0-9_-]+$/"

    started = time.perf_counter()
    assert not match_clears(bad)
    assert match_clears(good)
    elapsed = time.perf_counter() - started

    assert elapsed < 0.5


def test_python_dot_dot_literal_regex_is_linear():
    unclosed = "'" + "." * 20_000
    started = time.perf_counter()
    assert danger_mod._DOT_DOT_LITERAL.search(unclosed) is None
    assert danger_mod._DOT_DOT_LITERAL.search("x = '../'") is not None
    elapsed = time.perf_counter() - started

    assert elapsed < 0.5


def test_constant_refutation_nested_try_with_does_not_double_collectors(tmp_path):
    depth = 22
    lines = ["import subprocess", "", "def run():", "    cmd = 'echo ok'"]
    for level in range(depth):
        indent = "    " * (level + 1)
        lines.append(f"{indent}try:")
    inner_indent = "    " * (depth + 1)
    lines.append(f"{inner_indent}subprocess.run(cmd, shell=True)")
    for level in range(depth - 1, -1, -1):
        indent = "    " * (level + 1)
        lines.append(f"{indent}except Exception:")
        lines.append(f"{indent}    pass")
    target = tmp_path / "nested.py"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")

    started = time.perf_counter()
    finding = {
        "rule_id": "SKY-D212",
        "file": str(target),
        "line": 4 + depth + 1,
        "col": 4,
    }
    _kept, _log = cr_engine.refute([finding], tmp_path)
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0


def test_dart_diamond_barrel_exports_terminate_fast_without_duplication(tmp_path):
    depth = 18
    metadata = {}
    leaf = str((tmp_path / "leaf.dart").resolve())
    metadata[leaf] = {
        "file": leaf,
        "declared_names": ["Target"],
        "exports": [],
        "imports": [],
        "parts": [],
        "uses": [],
    }
    prev_a = prev_b = "leaf.dart"
    for level in range(depth):
        fa = str((tmp_path / f"a_{level}.dart").resolve())
        fb = str((tmp_path / f"b_{level}.dart").resolve())
        metadata[fa] = {
            "file": fa,
            "declared_names": [],
            "exports": [{"sources": [prev_a]}, {"sources": [prev_b]}],
            "imports": [],
            "parts": [],
            "uses": [],
        }
        metadata[fb] = {
            "file": fb,
            "declared_names": [],
            "exports": [{"sources": [prev_a]}, {"sources": [prev_b]}],
            "imports": [],
            "parts": [],
            "uses": [],
        }
        prev_a, prev_b = f"a_{level}.dart", f"b_{level}.dart"
    entry = str((tmp_path / "main.dart").resolve())
    metadata[entry] = {
        "file": entry,
        "declared_names": ["main"],
        "exports": [],
        "imports": [{"sources": [prev_a]}],
        "parts": [],
        "uses": [],
    }

    started = time.perf_counter()
    apply_dart_project_bindings({}, metadata, tmp_path)
    elapsed = time.perf_counter() - started

    assert elapsed < 1.0


def test_rust_diamond_glob_reexports_deduplicate_targets(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "diamond"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    lines = ["mod leaf { pub struct Item; }"]
    prev_a = prev_b = "leaf"
    for level in range(12):
        a = f"a{level}"
        b = f"b{level}"
        lines.append(f"mod {a} {{ pub use super::{prev_a}::*; pub use super::{prev_b}::*; }}")
        lines.append(f"mod {b} {{ pub use super::{prev_a}::*; pub use super::{prev_b}::*; }}")
        prev_a, prev_b = a, b
    lines.append(f"use {prev_a}::*;")
    lines.append(f"use {prev_b}::*;")
    lib_file = src / "lib.rs"
    lib_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    project = build_project(tmp_path, [lib_file])
    root = project.modules_of(lib_file)[0]

    started = time.perf_counter()
    targets = project.resolve(root, ("Item",))
    elapsed = time.perf_counter() - started

    assert elapsed < 1.0
    assert len(targets) == 1
    assert targets[0][0] == "item" and targets[0][1].name == "Item"


def test_php_laravel_cyclic_bases_terminate_fast(monkeypatch):
    monkeypatch.setattr(
        php_laravel,
        "_project_class",
        lambda _root, base: php_laravel._ClassSummary(
            ("B", "A") if base == "A" else ("A", "B"), traits=(), handles_event=False
        ),
    )

    started = time.perf_counter()
    assert php_laravel._extends_illuminate_command("/repo", ("A",)) is False
    assert php_laravel._extends_illuminate_seeder("/repo", ("A",)) is False
    assert php_laravel._uses_has_factory("/repo", ("A",), ()) is False
    elapsed = time.perf_counter() - started

    assert elapsed < 0.2


def test_import_proof_canonical_reference_diamond_is_bounded():
    lines = ["import shlex", "v0 = shlex.quote"]
    for i in range(1, 25):
        lines.append(f"v{i} = v{i - 1}")
        lines.append(f"v{i} = v{i - 1}")
    lines.append("out = v24")
    tree = ast.parse("\n".join(lines) + "\n")
    effects = _effects(tree)
    target = tree.body[-1].value

    started = time.perf_counter()
    assert effects.canonical_reference(target) is True
    elapsed = time.perf_counter() - started

    assert elapsed < 0.5


def test_secret_decoding_and_line_spans_stay_bounded_on_minified_line():
    tokens = " ".join(f"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB{i:04d}" for i in range(1500))

    started = time.perf_counter()
    result = decode_provider_views(
        tokens,
        provider_prefixes=("ghp_", "sk-"),
        max_candidates=16,
        max_decoded_bytes=65_536,
    )
    for offset in range(0, min(len(tokens), 4000), 40):
        in_public_document_url(tokens, offset, offset + 32)
        in_ssh_public_key(tokens, offset, offset + 32)
        in_class_attribute(tokens, offset, offset + 32)
    elapsed = time.perf_counter() - started

    assert elapsed < 1.0
    assert result.views == ()


def test_typescript_glob_helpers_prune_node_modules_and_git(tmp_path):
    pkg = tmp_path / "packages" / "app"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    (pkg / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

    nm = tmp_path / "node_modules" / "dep"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text('{"name": "dep"}\n', encoding="utf-8")
    (nm / "index.ts").write_text("export const y = 2;\n", encoding="utf-8")

    workspaces = _expand_workspace_patterns(tmp_path, ["**/*"], "test")
    assert pkg.resolve() in workspaces
    assert nm.resolve() not in workspaces

    ts_files = safe_glob_paths(str(tmp_path), "**/*.ts", allowed_suffixes={".ts"})
    assert str((pkg / "index.ts").resolve()) in ts_files
    assert str((nm / "index.ts").resolve()) not in ts_files
