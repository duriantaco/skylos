"""An alias changes the local spelling, not the methods a Rust trait supplies."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.deadcode.confidence import CONFIDENCE_CAPS


def _unused(tmp_path, source, grep_verify):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "receiver"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/main.rs").write_text(source)
    result = json.loads(
        analyze(
            str(tmp_path),
            conf=CONFIDENCE_CAPS["experimental_language"],
            grep_cache=False,
            grep_verify=grep_verify,
            enable_dependency_hallucinations=False,
        )
    )
    assert not result.get("analysis_errors")
    return {item["simple_name"] for item in result.get("unused_imports", [])}


@pytest.mark.parametrize(
    "alias", ["positioning", "_positioning", "IO_TRAIT", "Positioning"]
)
@pytest.mark.parametrize("grep_verify", [False, True])
@pytest.mark.parametrize("method", ["rewind", "stream_position"])
def test_aliased_trait_keeps_its_methods(tmp_path, alias, grep_verify, method):
    source = (
        f"use std::io::{{Seek as {alias}, Read as unused_reader}};\n"
        "fn main() {\n"
        "    let mut stream = std::io::Cursor::new(vec![0u8]);\n"
        f"    stream.{method}().unwrap();\n"
        "}\n"
    )
    assert _unused(tmp_path, source, grep_verify) == {"unused_reader"}


@pytest.mark.parametrize(
    "alias", ["positioning", "_positioning", "IO_TRAIT", "Positioning"]
)
def test_aliased_trait_without_method_use_stays_unused(tmp_path, alias):
    source = (
        f"use std::io::Seek as {alias};\n"
        "fn main() {\n"
        "    let stream = std::io::Cursor::new(vec![0u8]);\n"
        '    println!("{}", stream.position());\n'
        "}\n"
    )
    assert _unused(tmp_path, source, True) == {alias}


def test_inherent_method_does_not_require_an_aliased_trait(tmp_path):
    source = """
use std::io::Seek as positioning;
struct Player;
impl Player { fn rewind(&mut self) {} }
fn main() { let mut player = Player; player.rewind(); }
"""
    assert _unused(tmp_path, source, True) == {"positioning"}


def test_same_original_trait_name_from_two_modules(tmp_path):
    source = """
use std::fmt::Write as text_output;
use std::io::Write as byte_output;
fn main() {
    let mut buffer = String::new();
    buffer.write_str("done").unwrap();
}
"""
    assert _unused(tmp_path, source, True) == {"byte_output"}
