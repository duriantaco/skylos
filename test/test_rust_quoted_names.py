"""Rust names that only an attribute or a macro reads are used."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.deadcode.confidence import CONFIDENCE_CAPS

_OPT_IN = CONFIDENCE_CAPS["experimental_language"]


def _unused(tmp_path, source):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=_OPT_IN))
    assert not result["analysis_errors"]
    return {
        row["name"]
        for key in ("unused_functions", "unused_imports", "unused_variables")
        for row in result[key]
    }


_FIELD = "#[derive(serde::Serialize)]\nstruct Row {{ {attribute} at: bool }}\n"
_MAIN = "fn main() {{ let _ = Row {{ at: {value} }}.at; }}\n"


def _program(attribute, items):
    return items + _FIELD.format(attribute=attribute) + _MAIN.format(value="true")


@pytest.mark.parametrize(
    "attribute, item",
    [
        ('#[serde(skip_serializing_if = "target")]', "fn target(v: &bool) -> bool { *v }"),
        ('#[serde(default = "target")]', "fn target() -> bool { true }"),
        ('#[validate(custom(function = "target"))]', "fn target(v: &bool) {}"),
        ('#[serde(with = "target::required")]', "use jiff::fmt::target;"),
        ('#[serde_as(as = "Vec<target::Text>")]', "use formats::target;"),
    ],
)
def test_name_in_an_attribute_string_is_used(tmp_path, attribute, item):
    assert "target" not in _unused(tmp_path, _program(attribute, f"{item}\n"))


@pytest.mark.parametrize(
    "attribute",
    [
        '#[serde(rename = "target")]',
        '#[doc = "target"]',
        '#[arg(help = "target")]',
        '#[serde(with = "other::target2")]',
        '#[error(description = "the target")]',
    ],
)
def test_text_in_an_attribute_does_not_use_a_function(tmp_path, attribute):
    source = _program(attribute, "fn target() -> bool { true }\n")
    assert "target" in _unused(tmp_path, source)


def test_attribute_on_a_trait_method_uses_its_macro(tmp_path):
    source = (
        "use tracing::instrument;\nuse tracing::idle;\n"
        "trait Job { #[instrument(skip(self))] fn run(&self) {} }\n"
        "struct A;\nimpl Job for A {}\nfn main() { A.run(); }\n"
    )
    assert _unused(tmp_path, source) & {"instrument", "idle"} == {"idle"}


@pytest.mark.parametrize(
    "attribute",
    ["#[global_allocator]", '#[cfg_attr(target_arch = "x86_64", global_allocator)]'],
)
def test_the_allocator_is_used_by_the_compiler(tmp_path, attribute):
    source = (
        f"{attribute}\nstatic ALLOC: Alloc = Alloc;\nstatic IDLE: i32 = 1;\n"
        "struct Alloc;\nfn main() {}\n"
    )
    assert _unused(tmp_path, source) & {"ALLOC", "IDLE"} == {"IDLE"}


@pytest.mark.parametrize(
    "call, used",
    [
        ('query_as!(Row, r#"select at "at: stamp" from t"#);', True),
        ('sqlx::query_as!(Row, "select at \\"at: stamp\\"");', True),
        ("seek!(enum Seek { #[serde(with = \"stamp::required\")] At(i32) });", True),
        ('println!("stamp");', False),
        ('std::assert!(true, "stamp");', False),
        ('let _ = "stamp";', False),
        ('query_as!(Row, "select stamps");', False),
    ],
)
def test_macro_that_reads_its_text_uses_an_import(tmp_path, call, used):
    source = f"use times::stamp;\nfn main() {{ {call} }}\n"
    assert ("stamp" not in _unused(tmp_path, source)) is used
