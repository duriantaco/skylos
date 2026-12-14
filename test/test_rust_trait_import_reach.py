"""A trait is used through its methods, so an import of it can be needed
although nothing names the trait."""

import json

import pytest

from skylos.analyzer import analyze

_CARGO = """[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
datetime = "0.5"
"""
_EXTRA = "pub trait Extra { fn extra_call(&self) {} }\nimpl Extra for u8 {}\n"
_IMPORTS = "use std::os::unix::fs::PermissionsExt;\nuse crate::ext::Extra;\nmod ext;\n"
_CALLS = 'fn run() { mode_of("x").mode(); 1u8.extra_call(); }\n'
_NO_CALLS = "fn run() { println!(); }\n"


def _unused_imports(tmp_path, files):
    for path, text in {"Cargo.toml": _CARGO, **files}.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=40))
    assert not result["analysis_errors"]
    return {row["name"] for row in result["unused_imports"]}


@pytest.mark.parametrize(
    "glob", ["use super::*;\n", "use crate::*;\n", "fn f() { use super::*; }\n"]
)
def test_child_file_can_call_trait_methods_through_a_glob(tmp_path, glob):
    files = {
        "src/main.rs": f"{_IMPORTS}mod child;\nfn main() {{}}\n",
        "src/ext.rs": _EXTRA,
        "src/child.rs": glob + _CALLS,
    }
    assert _unused_imports(tmp_path, files) == set()


def test_inline_test_module_can_call_trait_methods_through_a_glob(tmp_path):
    inline = f"#[cfg(test)]\nmod tests {{\nuse super::*;\n#[test]\n{_CALLS}}}\n"
    files = {
        "src/main.rs": f"{_IMPORTS}fn main() {{}}\n{inline}",
        "src/ext.rs": _EXTRA,
    }
    assert _unused_imports(tmp_path, files) == set()


@pytest.mark.parametrize(
    "child", ["use super::*;\n" + _NO_CALLS, "use super::other;\n" + _CALLS]
)
def test_trait_that_no_child_can_use_is_still_reported(tmp_path, child):
    files = {
        "src/main.rs": f"{_IMPORTS}mod child;\nfn other() {{}}\nfn main() {{ other() }}\n",
        "src/ext.rs": _EXTRA,
        "src/child.rs": child,
    }
    assert {"Extra", "PermissionsExt"} <= _unused_imports(tmp_path, files)


def test_acronym_from_another_crate_can_be_a_trait(tmp_path):
    body = "fn main() { println!(\"{}\", LocalDateTime::now().iso()); }\n"
    files = {"src/main.rs": "use datetime::{LocalDateTime, ISO};\n" + body}
    assert _unused_imports(tmp_path, files) == set()


@pytest.mark.parametrize(
    "path", ["std::f64::consts::PI", "datetime::MAX_YEAR", "crate::limits::CAP"]
)
def test_unused_constant_import_is_still_reported(tmp_path, path):
    files = {
        "src/main.rs": f"use {path};\nmod limits;\nfn main() {{}}\n",
        "src/limits.rs": "pub const CAP: u8 = 1;\n",
    }
    assert path.rpartition("::")[2] in _unused_imports(tmp_path, files)
