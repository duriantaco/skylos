import json
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.rust import project_security
from skylos.visitors.languages.rust._security_bindings import REQUEST_TEXT, State, Value
from skylos.visitors.languages.rust.core import RUST_LANG, _get_parser
from skylos.visitors.languages.rust.danger import _SecurityFlow


def _scan(path):
    result = json.loads(
        analyze(
            str(path),
            conf=40,
            enable_quality=False,
            enable_danger=True,
            enable_dependency_hallucinations=False,
        )
    )
    assert not result["analysis_errors"]
    return result.get("danger", [])


@pytest.fixture
def rust_crate(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "safe_lookup"\nversion = "0.1.0"\nedition = "2021"\n'
        '\n[dependencies]\naxum = "0.7"\nsqlx = "0.8"\n'
    )
    return tmp_path / "src"


@pytest.mark.parametrize(
    ("argument", "parameter", "conversion"),
    [
        ("label.len()", "limit: usize", ""),
        ("&label", "label: &str", "let limit = label.len();"),
    ],
)
def test_cross_file_sql_length_contains_no_request_text(
    rust_crate, argument, parameter, conversion
):
    (rust_crate / "main.rs").write_text(
        "mod db;\nuse axum::extract::Query;\n"
        "pub async fn lookup(Query(label): Query<String>, pool: sqlx::PgPool) {\n"
        f"    db::find_with_limit(&pool, {argument}).await;\n"
        "}\nfn main() {}\n"
    )
    (rust_crate / "db.rs").write_text(
        f"pub async fn find_with_limit(pool: &sqlx::PgPool, {parameter}) {{\n"
        f"    {conversion}\n"
        '    let statement = format!("SELECT 1 LIMIT {limit}");\n'
        "    let _ = sqlx::query(&statement).fetch_one(pool).await;\n"
        "}\n"
    )
    assert not [
        item for item in _scan(rust_crate.parent) if item["rule_id"] == "SKY-D211"
    ]


def test_cross_file_findings_honor_the_caller_config(rust_crate, monkeypatch):
    (rust_crate / "main.rs").write_text("fn main() {}\n")
    (rust_crate / "pyproject.toml").write_text('[tool.skylos]\nignore = ["SKY-D216"]\n')
    scanned = set()

    def sibling_findings(_project, selected):
        scanned.update(Path(file).name for file in selected)
        return [
            {
                "file": file,
                "line": 1,
                "rule_id": rule,
                "severity": "INFO",
                "message": "Synthetic cross-file finding",
            }
            for file in selected
            for rule in ("SKY-D211", "SKY-D216")
        ]

    monkeypatch.setattr(project_security, "sibling_security_findings", sibling_findings)
    assert {item["rule_id"] for item in _scan(rust_crate.parent)} == {"SKY-D211"}
    assert scanned == {"main.rs"}


def test_async_helper_effect_is_reported_only_when_polled(tmp_path):
    source = b"fn example() { let future = harmless(); future.await; }"
    root = _get_parser(RUST_LANG).parse(source).root_node
    body = root.named_children[0].child_by_field_name("body")
    call = body.named_children[0].child_by_field_name("value")
    awaited = body.named_children[1]
    flow = _SecurityFlow(root, tmp_path / "example.rs", source, siblings={})
    parameter = Value(kind=REQUEST_TEXT, sources=frozenset({"request:example"}))
    state = State()

    future = flow.apply_helper(
        call,
        "harmless",
        0,
        [parameter],
        state,
        {0: {("SKY-D211", "synthetic effect")}},
        None,
        True,
    )
    assert flow.findings == []

    flow.poll_helper(awaited, future, state)
    assert [item["rule_id"] for item in flow.findings] == ["SKY-D211"]


def test_normal_component_preserves_only_proven_path_iterator_containment(tmp_path):
    source = b"fn example() { let std::path::Component::Normal(segment) = component; }"
    root = _get_parser(RUST_LANG).parse(source).root_node
    body = root.named_children[0].child_by_field_name("body")
    pattern = body.named_children[0].child_by_field_name("pattern")
    flow = _SecurityFlow(root, tmp_path / "example.rs", source, siblings={})

    arbitrary = State()
    flow.bind_pattern(pattern, Value(), arbitrary)
    assert not arbitrary.get("segment").contained

    from_iterator = State()
    flow.bind_pattern(pattern, Value(kind="path_component"), from_iterator)
    assert from_iterator.get("segment").contained


def test_proven_copy_marker_and_shorter_initialized_buffer_are_quiet(tmp_path):
    file = tmp_path / "source.rs"
    file.write_text(
        dedent(
            """
            use std::io::Read;
            use std::marker::PhantomData;

            struct TypeTag<T>(PhantomData<fn() -> T>);
            unsafe impl<T> Send for TypeTag<T> {}
            unsafe impl<T> Sync for TypeTag<T> {}

            fn duplicate_number(source: &u32, fallback: Option<u32>) -> u32 {
                unsafe {
                    let number = std::ptr::read(source);
                    number.saturating_add(fallback.unwrap())
                }
            }

            fn fill_prefix(reader: &mut impl Read) -> std::io::Result<()> {
                let mut bytes = vec![0u8; 8];
                unsafe {
                    bytes.set_len(4);
                    reader.read_exact(&mut bytes)?;
                }
                Ok(())
            }
            """
        )
    )
    assert not [item for item in _scan(file) if item["rule_id"] == "SKY-D200"]
