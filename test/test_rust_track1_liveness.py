import json
import subprocess
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.rules.quality.cargo_dependencies import scan_cargo_dependencies


def _write(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(content), encoding="utf-8")
    return path


def _package(root, name, extra=""):
    _write(
        root, "Cargo.toml",
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n' + extra,
    )


def _report(root):
    result = json.loads(analyze(str(root), conf=40))
    assert not result.get("analysis_errors")
    return result


def _fields(root):
    return {
        item["name"] for item in _report(root).get("unused_variables", [])
        if item.get("rule_id") == "SKY-U003"
    }


def _functions(root):
    return {item["simple_name"] for item in _report(root).get("unused_functions", [])}


def _dependency_keys(root, **kwargs):
    return {
        (item["name"], item["metadata"]["dependency_section"])
        for item in scan_cargo_dependencies(root, **kwargs)
    }


@pytest.mark.parametrize("prefix", ["", "\n", "\n\n"])
def test_private_field_byte_offsets_include_leading_whitespace(tmp_path, prefix):
    _package(tmp_path, "sample")
    _write(
        tmp_path,
        "src/main.rs",
        prefix
        + "struct Config { used: u8, idle: u8 }\n"
        + "fn main() { let c = Config { used: 1, idle: 3 }; let _value = c.used; }\n",
    )
    assert _fields(tmp_path) == {"Config.idle"}


def test_field_rule_abstains_when_a_declared_module_is_out_of_scope(tmp_path):
    _package(tmp_path, "sample")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    _write(tmp_path, ".gitignore", "/src/generated.rs\n")
    _write(
        tmp_path,
        "src/lib.rs",
        "mod generated;\n"
        "struct Entry { value: u8 }\n"
        "pub fn display() -> u8 { generated::value(Entry { value: 5 }) }\n",
    )
    _write(tmp_path, "src/generated.rs", "pub fn value(entry: super::Entry) -> u8 { entry.value }\n")
    assert _fields(tmp_path) == set()


def test_field_reads_in_any_target_keep_a_shared_field_live(tmp_path):
    _package(tmp_path, "sample", '\n[lib]\npath = "src/common.rs"\n')
    _write(
        tmp_path,
        "src/common.rs",
        """\
        mod helper;
        pub struct Record { key: u32, unused: u32 }
        impl Record {
            pub fn new() -> Self { Self { key: 1, unused: 0 } }
        }
        pub fn access() -> u32 { helper::access(Record::new()) }
        """,
    )
    _write(tmp_path, "src/main.rs", "mod common;\nfn main() { let _value = common::access(); }\n")
    _write(tmp_path, "src/helper.rs", "pub fn access(record: super::Record) -> u32 { record.key }\n")
    _write(tmp_path, "src/common/helper.rs", "pub fn access(_record: super::Record) -> u32 { 0 }\n")
    assert _fields(tmp_path) == {"Record.unused"}


def test_fields_read_by_derived_equality_are_kept(tmp_path):
    _package(tmp_path, "sample")
    _write(
        tmp_path,
        "src/main.rs",
        """\
        #[derive(PartialEq, Eq)]
        struct Entry { key: u32, value: u32 }
        struct Uncompared { unused: u8 }
        fn main() {
            let left = Entry { key: 1, value: 2 };
            let right = Entry { key: 1, value: 3 };
            let _same = left == right;
            let _other = Uncompared { unused: 1 };
        }
        """,
    )
    assert _fields(tmp_path) == {"Uncompared.unused"}


def test_function_attribute_expansion_prevents_proving_module_exports_closed(tmp_path):
    _write(tmp_path, "Cargo.toml", '[workspace]\nmembers=["library","macros"]\nresolver="2"\n')
    _package(tmp_path / "library", "library", '\n[dependencies]\nmacros = {path="../macros"}\n')
    _package(tmp_path / "macros", "macros", "\n[lib]\nproc-macro = true\n")
    _write(
        tmp_path,
        "macros/src/lib.rs",
        """\
        extern crate proc_macro;
        use proc_macro::TokenStream;
        #[proc_macro_attribute]
        pub fn expose(_args: TokenStream, item: TokenStream) -> TokenStream {
            let mut output = item;
            output.extend("pub use hidden::public_api;".parse::<TokenStream>().unwrap());
            output
        }
        """,
    )
    _write(
        tmp_path,
        "library/src/lib.rs",
        "#[macros::expose]\nfn register() {}\n"
        "mod hidden { pub fn public_api() -> u8 { 1 } }\n",
    )
    assert "public_api" not in _functions(tmp_path)


def test_publish_false_library_keeps_api_for_path_consumers(tmp_path):
    workspace = tmp_path / "workspace"
    _write(workspace, "Cargo.toml", '[workspace]\nmembers=["library","app"]\nresolver="2"\n')
    _package(workspace / "library", "library", "publish = false\n")
    _write(workspace, "library/src/lib.rs", "pub fn public_api() -> u8 { 1 }\n")
    _package(workspace / "app", "app")
    _write(workspace, "app/src/main.rs", "pub fn dead_binary() {}\nfn main() {}\n")
    _package(tmp_path / "consumer", "consumer", '\n[dependencies]\nlibrary={path="../workspace/library"}\n')
    _write(tmp_path, "consumer/src/main.rs", "fn main() { let _code = library::public_api(); }\n")
    assert _functions(workspace) == {"dead_binary"}


def test_rstest_uses_injected_local_fixtures_only(tmp_path):
    _package(tmp_path, "sample", '\n[dev-dependencies]\nrstest = "0.24"\n')
    _write(
        tmp_path,
        "src/lib.rs",
        """\
        #[cfg(test)]
        mod tests {
            use rstest::{fixture as local_fixture, rstest as table_test};
            #[local_fixture]
            fn injected() -> u8 { 1 }
            #[local_fixture]
            fn case_value() -> u8 { 2 }
            #[local_fixture]
            fn unused_fixture() -> u8 { 3 }
            #[table_test]
            #[case(4)]
            fn sample(#[case] case_value: u8, #[from(injected)] input: u8) {
                let _sum = input;
            }
        }
        """,
    )
    assert _functions(tmp_path) == {"case_value", "unused_fixture"}


def test_cargo_build_modules_keep_build_but_not_dev_dependencies(tmp_path):
    _package(
        tmp_path, "sample",
        '\n[build-dependencies]\nhelper = {path="helper"}\nunused = {path="unused"}\n'
        '\n[dev-dependencies]\nhelper = {path="helper"}\n',
    )
    for dep in ("helper", "unused"):
        _package(tmp_path / dep, dep)
        _write(tmp_path, f"{dep}/src/lib.rs", "pub fn draw() {}\n")
    _write(tmp_path, "src/lib.rs", "pub fn api() {}\n")
    _write(
        tmp_path,
        "build.rs",
        "mod setup { mod deeper; pub fn run() { deeper::run(); } }\n"
        "fn main() { setup::run(); }\n",
    )
    _write(tmp_path, "setup/deeper.rs", "pub fn run() { helper::draw(); }\n")
    assert _dependency_keys(tmp_path) == {
        ("helper", "dev-dependencies"), ("unused", "build-dependencies"),
    }


@pytest.mark.parametrize(
    ("docs", "included", "expected"),
    [
        ("/**\n * ```rust\n * use helper::draw;\n * draw();\n * ```\n */", False, {"unused"}),
        ('#![doc = include_str!("../README.md")]', True, {"unused"}),
        ('#![doc = include_str!("../generated.md")]', False, set()),
    ],
)
def test_cargo_reads_supported_doctest_sources_and_abstains_on_missing_docs(
    tmp_path, docs, included, expected
):
    _package(
        tmp_path, "sample",
        '\n[dev-dependencies]\nhelper = {path="helper"}\nunused = {path="unused"}\n',
    )
    for dep in ("helper", "unused"):
        _package(tmp_path / dep, dep)
        _write(tmp_path, f"{dep}/src/lib.rs", "pub fn draw() {}\n")
    _write(tmp_path, "src/lib.rs", docs + "\npub fn api() {}\n")
    if included:
        _write(tmp_path, "README.md", "```rust\nuse helper::draw;\ndraw();\n```\n")
    assert _dependency_keys(tmp_path) == {(name, "dev-dependencies") for name in expected}
    if included:
        assert _dependency_keys(tmp_path, exclude_folders=["README.md"]) == set()


def test_fields_read_only_inside_a_macro_definition_are_kept(tmp_path):
    _package(tmp_path, "sample")
    _write(
        tmp_path,
        "src/main.rs",
        """\
        macro_rules! secret_of {
            ($s:expr) => {
                $s.secret
            };
        }
        struct Vault { secret: u32, label: u32 }
        fn show(v: &Vault) -> u32 { secret_of!(v) }
        fn main() {
            let v = Vault { secret: 7, label: 1 };
            std::process::exit(show(&v) as i32);
        }
        """,
    )
    assert _fields(tmp_path) == {"Vault.label"}


def test_fields_read_only_inside_an_attribute_are_kept(tmp_path):
    _package(tmp_path, "sample")
    _write(
        tmp_path,
        "src/main.rs",
        """\
        struct Job { id: u32, note: u32 }
        impl Job {
            #[tracing::instrument(skip(self), fields(job = %self.id))]
            fn run(&self) {}
        }
        fn main() {
            let job = Job { id: 1, note: 2 };
            job.run();
        }
        """,
    )
    assert _fields(tmp_path) == {"Job.note"}
