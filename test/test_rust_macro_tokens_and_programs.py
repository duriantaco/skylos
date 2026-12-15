"""Macro siblings, field reads inside macros, and `pub` items of programs."""

import pytest

from test.test_rust_dead_code_precision import CARGO, _names, _report


def _main(tmp_path, source):
    return _report(tmp_path, {"src/main.rs": source})


@pytest.mark.parametrize(
    ("call", "unused"),
    [
        ("objc::msg_send![o, len]", set()),
        ("msg_send![o, len]", set()),
        ("run(msg_send![o, len])", set()),
        ("wrap!(msg_send![o, len])", set()),
        ("sel!(len)", {"msg_send"}),
        ("class!(NSData)", {"msg_send", "sel", "sel_impl"}),
        ('log("msg_send![o, len]")', {"msg_send", "sel", "sel_impl"}),
    ],
)
def test_objc_macros_need_their_bare_siblings(tmp_path, call, unused):
    report = _main(
        tmp_path,
        "use objc::{class, msg_send, sel, sel_impl};\n"
        f"fn main() {{ let _ = class!(NSObject); let _ = {call}; }}\n",
    )
    assert _names(report, "unused_imports") == unused


def test_objc_sibling_credit_is_scoped_and_crate_bound(tmp_path):
    report = _main(
        tmp_path,
        """
        mod a {
            use objc::{sel, sel_impl};
            pub fn f() {}
        }
        mod b {
            use crate::other::sel_impl;
            pub fn g(o: u8) { let _ = objc::msg_send![o, len]; }
        }
        mod other { pub fn sel_impl() {} }
        fn main() { a::f(); b::g(1); }
        """,
    )
    assert _names(report, "unused_imports") == {"sel", "sel_impl"}
    assert len(report["unused_imports"]) == 3


def test_renamed_sibling_macro_is_not_the_one_the_expansion_calls(tmp_path):
    report = _main(
        tmp_path,
        "use objc::{msg_send, sel, sel_impl as other};\n"
        "fn main() { let _ = msg_send![1, len]; }\n",
    )
    assert _names(report, "unused_imports") == {"other"}


METHOD = """
struct Rec {{ path: String }}
impl Rec {{
    fn new() -> Self {{ Self {{ path: String::new() }} }}
    fn show(&self) {{ {body} }}
    fn path(&self) -> &str {{ "" }}
}}
fn main() {{ Rec::new().show(); }}
"""


@pytest.mark.parametrize(
    "body",
    [
        'println!("{}", self.path);',
        'println!("{}", self.path.len());',
        'assert_eq!(self.path, "a");',
        'custom!("{}", self.path.len());',
        'let _ = format!("{} {}", self.path, 1);',
    ],
)
def test_field_read_inside_a_macro_is_not_a_method_use(tmp_path, body):
    report = _main(tmp_path, METHOD.format(body=body))
    assert _names(report, "unused_functions") == {"path"}


@pytest.mark.parametrize(
    "body",
    [
        'println!("{}", self.path());',
        'println!("{}", self.path().len());',
        'println!("{}", self.path::<u8>());',
        'println!("{}", Rec::path(self));',
        "call!(self.path);",
        "call!(self.path, 1);",
        'let path = Rec::path; println!("{}", path(self));',
    ],
)
def test_possible_method_use_inside_a_macro_is_kept(tmp_path, body):
    report = _main(tmp_path, METHOD.format(body=body))
    assert "path" not in _names(report, "unused_functions")


def test_local_macro_named_like_a_standard_one_keeps_the_method(tmp_path):
    report = _main(
        tmp_path,
        "macro_rules! println { ($o:ident . $m:ident) => { $o.$m() } }\n"
        + METHOD.format(body="println!(self.path);"),
    )
    assert "path" not in _names(report, "unused_functions")


PROGRAM = """
pub struct Used { pub size: u8 }
impl Used {
    pub fn kept(&self) -> u8 { self.size }
    pub fn idle(&self) -> u8 { 1 }
}
pub fn kept_free() -> Used { Used { size: 1 } }
pub fn idle_free() {}
pub struct Idle { pub size: u8 }
pub const IDLE: u8 = 1;
"""

MAIN = "mod a;\nfn main() { a::kept_free().kept(); }\n"


@pytest.mark.parametrize(
    "extra",
    [
        "macro_rules! twice { ($a:expr) => { $a + $a } }\npub fn main2() {}\n",
        "#[derive(serde::Deserialize)]\npub struct Config { pub port: u16 }\n",
        "#[derive(Debug, thiserror::Error)]\n#[error(\"no\")]\nstruct Failed;\n",
        "thread_local! { static SLOT: u8 = 1; }\n",
    ],
)
def test_macros_do_not_exempt_public_items_of_a_program(tmp_path, extra):
    files = {"src/main.rs": "mod b;\n" + MAIN, "src/a.rs": PROGRAM, "src/b.rs": extra}
    report = _report(tmp_path, files)
    assert {"idle", "idle_free"} <= _names(report, "unused_functions")
    assert not {"kept", "kept_free"} & _names(report, "unused_functions")
    assert "Idle" in _names(report, "unused_classes")
    assert "IDLE" in _names(report, "unused_variables")


@pytest.mark.parametrize(
    "files",
    [
        {"src/lib.rs": "pub mod a;\nthread_local! { static S: u8 = 1; }\n"},
        {"src/main.rs": MAIN + "mod missing;\nthread_local! { static S: u8 = 1; }\n"},
        {"src/main.rs": MAIN + 'mod b { include!("a.rs"); }\n'},
        {
            "src/main.rs": MAIN
            + '#[cfg_attr(unix, path = "other.rs")] mod b;\nthread_local! { static S: u8 = 1; }\n'
        },
        {
            "src/lib.rs": "pub mod a;\n",
            "src/main.rs": MAIN + "thread_local! { static S: u8 = 1; }\n",
        },
    ],
)
def test_unproven_program_keeps_public_items(tmp_path, files):
    report = _report(tmp_path, {"src/a.rs": PROGRAM, **files})
    assert not {"idle", "idle_free"} & _names(report, "unused_functions")


@pytest.mark.parametrize(
    ("attribute", "target"),
    [("#[derive(askama::Template)]\n", "struct"), ("#[pymethods]\n", "impl")],
)
def test_generated_callers_keep_public_methods_of_a_program(
    tmp_path, attribute, target
):
    source = "pub struct Page { pub size: u8 }\nimpl Page { pub fn title(&self) -> u8 { 1 } }\n"
    marker = "pub struct Page" if target == "struct" else "impl Page"
    source = source.replace(marker, attribute + marker)
    report = _report(
        tmp_path,
        {
            "src/main.rs": "mod a;\nfn main() { let _ = a::Page { size: 1 }; }\n",
            "src/a.rs": source,
        },
    )
    assert "title" not in _names(report, "unused_functions")


def test_function_named_in_a_serde_attribute_is_kept(tmp_path):
    report = _report(
        tmp_path,
        {
            "src/main.rs": "mod a;\nfn main() { let _: Option<a::Conf> = None; }\n",
            "src/a.rs": """
            #[derive(serde::Deserialize)]
            pub struct Conf { #[serde(default = "starting")] pub port: u16 }
            pub fn starting() -> u16 { 1 }
            pub fn idle() {}
            """,
        },
    )
    assert _names(report, "unused_functions") == {"idle"}


def test_range_before_a_name_is_not_a_field_read(tmp_path):
    report = _main(
        tmp_path,
        "fn path() -> usize { 1 }\nconst SPAN: [u8; 1] = [1];\n"
        'fn main() { let v = [1]; println!("{:?}", &v[..SPAN.len()]); println!("{:?}", v[..path()].len()); }\n',
    )
    assert not _names(report, "unused_functions") | _names(report, "unused_variables")


def test_library_macro_still_blocks_public_items(tmp_path):
    report = _report(
        tmp_path,
        {
            "Cargo.toml": CARGO.format(edition="2021"),
            "src/lib.rs": "mod a;\nexport_all!();\npub fn run() { a::kept_free(); }\n",
            "src/a.rs": PROGRAM,
        },
    )
    assert "idle_free" not in _names(report, "unused_functions")
