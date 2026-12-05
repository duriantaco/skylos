"""Source-owned import use, distilled from compiler-verified real projects."""

import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.rust import scan_rust_file


def scan(tmp_path, source, *, grep_verify=False):
    path = tmp_path / "src" / "main.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(source).lstrip())
    result = json.loads(
        analyze(
            str(tmp_path),
            conf=40,
            grep_verify=grep_verify,
            grep_cache=False,
            enable_dependency_hallucinations=False,
        )
    )
    assert not result.get("analysis_errors")
    return path, result


def unused_imports(result):
    return {finding["name"] for finding in result.get("unused_imports", [])}


def abstained_imports(result):
    return {
        item["name"]
        for item in result.get("dead_code_abstentions", [])
        if item.get("type") == "import"
    }


@pytest.mark.parametrize("alias", ["fs", "fs as files"])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_module_import_used_in_a_qualified_type_path(tmp_path, alias, grep_verify):
    local = alias.split(" as ")[-1]
    _, result = scan(
        tmp_path,
        f"""
        use std::{alias};
        use std::collections::HashMap;
        enum Input {{ File({local}::File) }}
        fn main() {{ let _: Option<Input> = None; }}
        """,
        grep_verify=grep_verify,
    )
    assert unused_imports(result) == {"HashMap"}


@pytest.mark.parametrize(
    "attributes",
    [
        '#[arg(action(Mode::SetTrue), default_value(format_value!("ready")))]',
        '#[arg(action = Mode::SetTrue, value = format_value!("ready"))]',
    ],
)
def test_attribute_expressions_and_macros_reference_actual_imports(
    tmp_path, attributes
):
    _, result = scan(
        tmp_path,
        f"""
        use external::{{Mode, UnusedMode, format_value, unused_format}};
        {attributes}
        struct Options {{ value: bool }}
        fn main() {{}}
        """,
    )
    # `Mode::SetTrue` names an associated item, which an unknown external
    # trait could supply: `UnusedMode` abstains; the function import is
    # never a trait and is still reported.
    assert unused_imports(result) == {"unused_format"}


@pytest.mark.parametrize(
    "attribute",
    [
        '#[arg(help = "Mode::SetTrue format_value!(true)")]',
        '#[arg(Mode = "unused", format_value = "unused")]',
        '#[doc = "Mode and format_value are only documentation"]',
    ],
)
def test_attribute_strings_and_metadata_keys_do_not_reference_imports(
    tmp_path, attribute
):
    _, result = scan(
        tmp_path,
        f"""
        use external::{{Mode, format_value}};
        {attribute}
        struct Options {{ value: bool }}
        fn main() {{}}
        """,
    )
    assert unused_imports(result) == {"Mode", "format_value"}


def test_bare_attribute_options_are_not_imported_values(tmp_path):
    _, result = scan(
        tmp_path,
        """
        use external::{short, long};
        #[arg(short, long)]
        struct Options { value: bool }
        fn main() {}
        """,
    )
    assert unused_imports(result) == {"short", "long"}


def test_enum_variant_names_do_not_rescue_an_unrelated_import(tmp_path):
    _, result = scan(
        tmp_path,
        """
        use external::{UnusedMode, DISCRIMINANT};
        enum Options { UnusedMode = DISCRIMINANT }
        fn main() {}
        """,
    )
    assert unused_imports(result) == {"UnusedMode"}


TRAIT_USES = [
    ("anyhow", "Context", 'value.context("details");'),
    ("clap", "CommandFactory", "Arguments::command();"),
    ("rand", "Rng", "value.gen::<u64>();"),
    ("owo_colors", "OwoColorize", "value.color(color);"),
    ("owo_colors", "Color", "let _ = colors::Default::ANSI_FG;"),
]


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
@pytest.mark.parametrize("renaming", ["", " as _", " as Extension"])
def test_external_trait_api_use_keeps_its_import(
    tmp_path, provider, trait, body, renaming
):
    _, result = scan(
        tmp_path,
        f"""
        use {provider}::{trait}{renaming};
        use std::collections::HashSet;
        pub fn inspect(value: External) {{ {body} }}
        fn main() {{}}
        """,
    )
    assert unused_imports(result) == {"HashSet"}


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
def test_same_trait_spelling_from_an_unproven_provider_is_not_a_use(
    tmp_path, provider, trait, body
):
    _, result = scan(
        tmp_path,
        f"""
        use crate::custom::{trait};
        pub fn inspect(value: External) {{ {body} }}
        fn main() {{}}
        """,
    )
    # The spelling gives no proof of use, but an unresolvable import whose
    # scope calls methods may be a trait: abstain, do not report.
    assert trait not in unused_imports(result)
    assert trait in abstained_imports(result)


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
def test_trait_api_use_in_another_function_does_not_rescue_local_import(
    tmp_path, provider, trait, body
):
    _, result = scan(
        tmp_path,
        f"""
        pub fn inspect(value: External) {{
            use {provider}::{trait} as Needed;
            {body}
        }}
        pub fn other() {{ use {provider}::{trait} as Unused; }}
        fn main() {{}}
        """,
    )
    assert "Needed" not in unused_imports(result)
    assert "Unused" in unused_imports(result)


@pytest.mark.parametrize(
    "import_path,implementation,call",
    [
        (
            "anyhow::Context",
            "fn context(&self, _: &str) {}",
            'value.context("details");',
        ),
        ("rand::Rng", "fn gen<T>(&self) {}", "value.gen::<u64>();"),
        ("owo_colors::OwoColorize", "fn color(&self, _: u8) {}", "value.color(1);"),
        ("clap::CommandFactory", "fn command() {}", "Local::command();"),
    ],
)
def test_known_inherent_method_does_not_rescue_external_trait(
    tmp_path, import_path, implementation, call
):
    local = import_path.rsplit("::", 1)[-1]
    path, result = scan(
        tmp_path,
        f"""
        use {import_path};
        struct Local;
        impl Local {{ {implementation} }}
        pub fn inspect(value: Local) {{ {call} }}
        fn main() {{}}
        """,
    )
    assert local in unused_imports(result)
    refs = {name for name, _ in scan_rust_file(str(path), {})[1]}
    assert local not in refs


def test_known_inherent_constant_does_not_rescue_color_trait(tmp_path):
    _, result = scan(
        tmp_path,
        """
        use owo_colors::Color;
        struct Local;
        impl Local { const ANSI_FG: u8 = 1; }
        pub fn inspect() { let _ = Local::ANSI_FG; }
        fn main() {}
        """,
    )
    assert unused_imports(result) == {"Color"}


def test_nested_lookalike_provider_does_not_get_trait_api_proof(tmp_path):
    _, result = scan(
        tmp_path,
        """
        use anyhow::custom::Context;
        pub fn inspect(value: External) { value.context("details"); }
        fn main() {}
        """,
    )
    # No proof credits the lookalike provider, and a method is called in
    # scope: the unknown item may be a trait, so Skylos abstains.
    assert unused_imports(result) == set()
    assert "Context" in abstained_imports(result)


@pytest.mark.parametrize(
    "provider,trait,body",
    [
        ("owo_colors", "OwoColorize", 'format!("{}", "|".color(color));'),
        ("rand", "Rng", "assert_eq!(value.gen::<u64>(), 0);"),
        ("anyhow", "Context", 'println!("{:?}", value.context("details"));'),
    ],
)
def test_trait_method_expression_inside_macro_arguments_is_a_use(
    tmp_path, provider, trait, body
):
    _, result = scan(
        tmp_path,
        f"""
        use {provider}::{trait};
        use std::collections::HashSet;
        pub fn inspect(value: External) {{ {body} }}
        fn main() {{}}
    """,
    )
    assert unused_imports(result) == {"HashSet"}


def test_macro_method_text_and_known_inherent_receiver_do_not_keep_trait(tmp_path):
    _, result = scan(
        tmp_path,
        """
        use owo_colors::OwoColorize;
        struct Local;
        impl Local { fn color(&self, _: u8) {} }
        pub fn inspect(value: Local) {
            println!("value.color(1)");
            println!("{:?}", value.color(1));
        }
        fn main() {}
    """,
    )
    assert unused_imports(result) == {"OwoColorize"}


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
def test_local_module_with_provider_name_is_not_external_api_proof(
    tmp_path, provider, trait, body
):
    _, result = scan(
        tmp_path,
        f"""
        mod {provider} {{ pub trait {trait} {{}} }}
        use {provider}::{trait};
        pub fn inspect(value: External) {{ {body} }}
        fn main() {{}}
    """,
    )
    assert trait in unused_imports(result)


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
@pytest.mark.parametrize("alias", ["InnerTrait", "_"])
def test_nearer_same_trait_import_does_not_rescue_redundant_outer_alias(
    tmp_path, provider, trait, body, alias
):
    _, result = scan(
        tmp_path,
        f"""
        use {provider}::{trait} as OuterTrait;
        pub fn inspect(value: External) {{
            use {provider}::{trait} as {alias};
            {body}
        }}
        fn main() {{}}
    """,
    )
    assert unused_imports(result) == {"OuterTrait"}


@pytest.mark.parametrize("provider,trait,body", TRAIT_USES)
def test_independent_outer_trait_use_survives_inner_reimport(
    tmp_path, provider, trait, body
):
    _, result = scan(
        tmp_path,
        f"""
        use {provider}::{trait} as OuterTrait;
        pub fn inspect(value: External) {{
            use {provider}::{trait} as InnerTrait;
            {body}
        }}
        pub fn separate(value: External) {{ {body} }}
        fn main() {{}}
    """,
    )
    assert not unused_imports(result)


def test_cyclic_glob_reexports_terminate_fast_and_preserve_liveness(tmp_path):
    import time
    from skylos.visitors.languages.rust.project_model import build_project

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "globcycle"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    mod_count = 12
    lib_lines = []
    files = []
    for index in range(mod_count):
        lib_lines.append(f"mod m{index};")
        lib_lines.append(f"pub use m{index}::*;")
        mod_file = src / f"m{index}.rs"
        if index == 0:
            body = (
                "use crate::*;\n"
                "pub struct Shared;\n"
                "impl Shared { pub fn build() {} }\n"
                "pub fn check() { UnknownExt::run(); Missing::go(); }\n"
            )
        else:
            body = (
                "use crate::*;\n"
                f"pub fn work_{index}() {{\n"
                "    Shared::build();\n"
                "    UnknownExt::run();\n"
                f"    Unresolved{index}::call();\n"
                "}\n"
            )
        mod_file.write_text(body, encoding="utf-8")
        files.append(mod_file)
    lib_file = src / "lib.rs"
    lib_file.write_text("\n".join(lib_lines) + "\n", encoding="utf-8")
    files.insert(0, lib_file)

    project = build_project(tmp_path, files)
    m1 = project.modules_of(src / "m1.rs")[0]

    started = time.perf_counter()
    used = set()
    targets = project.resolve(m1, ("Shared", "build"), used=used)
    missing = project.resolve(m1, ("NoSuchType", "go"), used=set())
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert any(target[0] == "item" and target[1].name == "Shared" for target in targets)
    assert any(item.kind == "glob" for item in used)
    assert missing == [("unknown",)]

    result = json.loads(analyze(str(tmp_path), conf=40, grep_verify=False))
    unused_fns = {item["simple_name"] for item in result.get("unused_functions", ())}
    assert "build" not in unused_fns


def test_diamond_glob_reexports_credit_both_paths(tmp_path):
    from skylos.visitors.languages.rust.project_model import build_project

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "globdiamond"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    lib_file = src / "lib.rs"
    lib_file.write_text(
        """
        mod d { pub struct Target; }
        mod b { pub use super::d::*; }
        mod c { pub use super::d::*; }
        use b::*;
        use c::*;
        pub fn run() { let _ = Target::new(); }
        """,
        encoding="utf-8",
    )
    project = build_project(tmp_path, [lib_file])
    root = project.modules_of(lib_file)[0]
    used = set()
    targets = project.resolve(root, ("Target",), used=used)
    assert any(target[0] == "item" and target[1].name == "Target" for target in targets)
    glob_paths = {item.path for item in used if item.kind == "glob"}
    assert ("b",) in glob_paths
    assert ("c",) in glob_paths

def test_glob_reexports_credit_cycle_edges_with_a_shared_target(tmp_path):
    from skylos.visitors.languages.rust.project_model import build_project

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "globcycle"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    lib_file = src / "lib.rs"
    lib_file.write_text(
        """
        mod leaf { pub struct Target; }
        mod a { pub use super::b::*; pub use super::leaf::*; }
        mod b { pub use super::a::*; }
        use a::*;
        use b::*;
        """,
        encoding="utf-8",
    )
    project = build_project(tmp_path, [lib_file])
    root = project.modules_of(lib_file)[0]
    used = set()
    targets = project.resolve(root, ("Target",), used=used)
    assert len(targets) == 1 and targets[0][1].name == "Target"
    assert {item.path for item in used if item.kind == "glob"} == {
        ("a",), ("b",), ("super", "a"), ("super", "b"), ("super", "leaf"),
    }
