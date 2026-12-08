import json
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.rules.quality.cargo_dependencies import scan_cargo_dependencies


def _package(directory: Path, name: str, source: str, dependencies: str = "") -> None:
    (directory / "src").mkdir(parents=True, exist_ok=True)
    (directory / "src/lib.rs").write_text(dedent(source), encoding="utf-8")
    (directory / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
        + dedent(dependencies),
        encoding="utf-8",
    )


def test_rust_methods_stay_live_through_public_api_bindings(tmp_path):
    _package(
        tmp_path,
        "public_shapes",
        """
        mod hidden {
            pub struct Token;
            impl Token { pub fn exposed_by_alias(&self) -> usize { 1 } }

            pub struct Café;
            impl Café { pub fn exposed_unicode(&self) -> usize { 2 } }

            pub struct Leaf;
            impl Leaf { pub fn exposed_by_field(&self) -> usize { 3 } }

            pub struct ViaMethod;
            impl ViaMethod { pub fn exposed_by_method(&self) -> usize { 4 } }

            pub struct Outer { pub inner: Leaf }
            impl Outer { pub fn leaf(&self) -> ViaMethod { ViaMethod } }

            pub struct Associated;
            impl Associated { pub fn exposed_by_associated_type(&self) -> usize { 5 } }
        }

        mod unrelated {
            pub struct Token;
            impl Token { pub fn unused_same_name_type(&self) -> usize { 6 } }
        }

        use hidden::Token as TokenAlias;
        pub fn alias() -> TokenAlias { hidden::Token }
        pub fn unicode() -> hidden::Café { hidden::Café }
        pub fn outer() -> hidden::Outer { hidden::Outer { inner: hidden::Leaf } }

        pub fn use_internally() {
            let _ = unrelated::Token;
        }

        pub trait ItemFactory {
            type Item;
            fn make() -> Self::Item;
        }
        pub struct Factory;
        impl ItemFactory for Factory {
            type Item = hidden::Associated;
            fn make() -> Self::Item { hidden::Associated }
        }
        """,
    )
    report = json.loads(
        analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=False)
    )
    unused = {item["simple_name"] for item in report["unused_functions"]}
    assert "unused_same_name_type" in unused
    assert not unused & {
        "exposed_by_alias",
        "exposed_unicode",
        "exposed_by_field",
        "exposed_by_method",
        "exposed_by_associated_type",
    }


def _unused_workspace_dependencies(path: Path, **options) -> set[str]:
    return {
        finding["name"]
        for finding in scan_cargo_dependencies(path, **options)
        if finding["metadata"]["dependency_section"] == "workspace.dependencies"
    }


def test_cargo_workspace_dependencies_follow_implicit_path_members(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent("""
            [workspace]
            members = ["app"]
            exclude = ["vendor"]
            resolver = "2"

            [workspace.dependencies]
            second_alias = { path = "second", package = "second" }
            leaf = { path = "vendor/leaf" }
            spare = "1"
            """),
        encoding="utf-8",
    )
    _package(
        tmp_path / "app",
        "app",
        "pub fn run() { first::run(); }",
        '[dependencies]\nfirst = { path = "../first" }\n',
    )
    _package(
        tmp_path / "first",
        "first",
        "pub fn run() { second_alias::run(); }",
        "[target.'cfg(unix)'.dependencies]\nsecond_alias.workspace = true\n",
    )
    _package(
        tmp_path / "second",
        "second",
        "pub fn run() { leaf::run(); }",
        "[dependencies]\nleaf.workspace = true\n",
    )
    _package(tmp_path / "vendor/leaf", "leaf", "pub fn run() {}")

    assert _unused_workspace_dependencies(tmp_path) == {"spare"}
    assert not _unused_workspace_dependencies(tmp_path, exclude_folders=["second"])


@pytest.mark.parametrize("unavailable", ["missing", "incomplete", "missing/*"])
def test_cargo_workspace_dependencies_abstain_with_unavailable_member(
    tmp_path, unavailable
):
    (tmp_path / "incomplete").mkdir()
    (tmp_path / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["app", "{unavailable}"]\nresolver = "2"\n'
        '[workspace.dependencies]\nunverified = "1"\n',
        encoding="utf-8",
    )
    _package(tmp_path / "app", "app", "pub fn run() {}")
    assert not _unused_workspace_dependencies(tmp_path)


def test_cargo_explicit_member_takes_precedence_over_exclusion(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["app"]\nexclude = ["app"]\nresolver = "2"\n'
        '[workspace.dependencies]\ninherited = "1"\nspare = "1"\n',
        encoding="utf-8",
    )
    _package(
        tmp_path / "app",
        "app",
        "pub fn run() { inherited::run(); }",
        "[dependencies]\ninherited.workspace = true\n",
    )
    assert _unused_workspace_dependencies(tmp_path) == {"spare"}
