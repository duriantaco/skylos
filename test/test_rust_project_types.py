"""Rust injection rules through methods, struct fields and types of other files."""

import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze

_CARGO = '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n'
_IMPORTS = """
use axum::{extract::{Json, Path, Query, State}, response::Redirect};
use serde::Deserialize;
use std::process::Command;
use std::sync::Arc;
"""
_TYPES = """
#[derive(Deserialize)]
pub struct Filter {
    pub name: String,
    pub id: i64,
    pub sort: Option<String>,
    pub size: Option<u32>,
    pub inner: Inner,
}
#[derive(Deserialize)]
pub struct Inner { pub name: String }
const ALLOWED: [&str; 2] = ["name", "created"];
"""
_PING = 'Command::new("sh").arg("-c").arg(format!("ping {}", v)).output().unwrap();'
_RUNNER = f"struct Runner;\nimpl Runner {{ fn run(&self, v: String) {{ {_PING} }} }}"


def _rules(folder, main, **others):
    (folder / "Cargo.toml").write_text(_CARGO, encoding="utf-8")
    source = folder / "src"
    source.mkdir()
    for name, text in {"main": main, **others}.items():
        (source / f"{name}.rs").write_text(dedent(text), encoding="utf-8")
    report = json.loads(analyze(str(folder), enable_danger=True, conf=0))
    return sorted(
        finding["rule_id"]
        for finding in report.get("danger", [])
        if "review_item" not in finding
    )


def _handler(body, parameters="Path(v): Path<String>"):
    return f"async fn view({parameters}) -> String {{ {body} String::new() }}\n"


@pytest.mark.parametrize(
    ("items", "call"),
    [
        (_RUNNER, "Runner.run(v);"),
        (_RUNNER, "let r = Runner; r.run(v);"),
        (_RUNNER, "Runner::run(&Runner, v);"),
        (_RUNNER + "\nfn runner() -> Runner { Runner }", "runner().run(v);"),
        (
            f"""struct Runner {{ n: i32 }}
            impl Runner {{
                fn new() -> Result<Self, String> {{ Ok(Runner {{ n: 1 }}) }}
                fn run(&self, v: String) {{ self.ping(v) }}
            }}
            impl Runner {{ fn ping(&self, v: String) {{ {_PING} }} }}""",
            "Runner::new().unwrap().run(v);",
        ),
        (
            f"""struct Runner;
            trait Run {{ fn run(&self, v: String); }}
            impl Run for Runner {{ fn run(&self, v: String) {{ {_PING} }} }}""",
            "Runner.run(v);",
        ),
    ],
)
def test_a_command_in_a_method_is_found(tmp_path, items, call):
    assert _rules(tmp_path, _IMPORTS + items + _handler(call)) == ["SKY-D212"]


@pytest.mark.parametrize(
    ("items", "call"),
    [
        (_RUNNER, 'Runner.run("localhost".to_string());'),
        (
            _RUNNER + "\nstruct Log;\nimpl Log { fn run(&self, v: String) {} }",
            "let r = Runner; let r = Log; r.run(v);",
        ),
        (
            f"""trait Run {{ fn run(&self, v: String); }}
            struct Runner; struct Log;
            impl Run for Runner {{ fn run(&self, v: String) {{ {_PING} }} }}
            impl Run for Log {{ fn run(&self, v: String) {{}} }}""",
            "Log.run(v);",
        ),
        (
            f"""struct Runner<T> {{ t: T }}
            impl Runner<i32> {{ fn run(&self, v: String) {{ {_PING} }} }}
            impl Runner<u8> {{ fn run(&self, v: String) {{}} }}""",
            "let r: Runner<u8> = Runner { t: 1 }; r.run(v);",
        ),
    ],
)
def test_another_method_of_that_name_is_not(tmp_path, items, call):
    assert _rules(tmp_path, _IMPORTS + items + _handler(call)) == []


@pytest.mark.parametrize("made", ["Runner::new()", "Runner {}", "runner::Runner::new()"])
def test_a_method_of_another_file(tmp_path, made):
    main = _IMPORTS + "mod runner;\nuse runner::Runner;\n" + _handler(f"let r = {made}; r.run(v);")
    runner = f"""use std::process::Command;
    pub struct Runner {{}}
    impl Runner {{
        pub fn new() -> Self {{ Runner {{}} }}
        pub fn run(&self, v: String) {{ {_PING} }}
    }}"""
    assert _rules(tmp_path, main, runner=runner) == ["SKY-D212"]


def _query(expression, before=""):
    call = f"sqlx::query(&format!(\"SELECT * FROM t ORDER BY {{}}\", {expression}))"
    return f"{before} {call}.execute(&db).await.unwrap();"


_DB = "State(db): State<sqlx::PgPool>, "
_GUARD = "if !ALLOWED.contains(&q.name.as_str()) { return String::new(); }"


@pytest.mark.parametrize(
    ("body", "parameters"),
    [
        (_query("q.name"), "Query(q): Query<Filter>"),
        (_query("q.name"), "Json(q): Json<Filter>"),
        (_query("q.name.trim()"), "Query(q): Query<Filter>"),
        (_query("q.inner.name"), "Query(q): Query<Filter>"),
        (_query("q.sort.unwrap_or_default()"), "Query(q): Query<Filter>"),
        (_query("q.0.name"), "q: Query<Filter>"),
        (_query("name"), "Query(Filter { name, .. }): Query<Filter>"),
        (_query("q.inner.name", _GUARD), "Query(q): Query<Filter>"),
        (_query("q.name", _GUARD + " let q = w;"), "Query(q): Query<Filter>, Json(w): Json<Filter>"),
        (_query("q.name", _GUARD + " q.name = w;"), "Query(mut q): Query<Filter>, Path(w): Path<String>"),
        (_query("q.name", "if q.id > 3 { " + _GUARD + " }"), "Query(q): Query<Filter>"),
    ],
)
def test_text_fields_of_a_request_struct_reach_sql(tmp_path, body, parameters):
    source = _IMPORTS + _TYPES + _handler(body, _DB + parameters)
    assert _rules(tmp_path, source) == ["SKY-D211"]


@pytest.mark.parametrize(
    "body",
    [
        _query("q.id"),
        _query("q.size.unwrap_or(10)"),
        _query("q.name", _GUARD),
        _query("q.name", 'if q.name != "a" { return String::new(); }'),
        _query("q.name", 'if !matches!(q.name.as_str(), "a" | "b") { return String::new(); }'),
        _query("q.name.parse::<i64>().unwrap()"),
    ],
)
def test_limited_fields_do_not(tmp_path, body):
    source = _IMPORTS + _TYPES + _handler(body, _DB + "Query(q): Query<Filter>")
    assert _rules(tmp_path, source) == []


@pytest.mark.parametrize(
    "attribute",
    [
        '#[serde(deserialize_with = "column")]',
        '#[serde(with="column")]',
        '#[validate(regex(path = "COLUMN"))]',
    ],
)
def test_a_field_with_its_own_conversion_is_not_plain_text(tmp_path, attribute):
    items = f"#[derive(Deserialize)]\nstruct Sort {{ {attribute} name: String }}\n"
    source = _IMPORTS + items + _handler(_query("q.name"), _DB + "Query(q): Query<Sort>")
    assert _rules(tmp_path, source) == []


@pytest.mark.parametrize(("field", "rules"), [("name", ["SKY-D211"]), ("id", [])])
def test_a_request_struct_of_another_file(tmp_path, field, rules):
    handler = _handler(_query(f"q.{field}"), _DB + "Json(q): Json<Filter>")
    main = _IMPORTS + "mod models;\nuse models::Filter;\n" + handler
    models = "use serde::Deserialize;\n" + _TYPES
    assert _rules(tmp_path, main, models=models) == rules


@pytest.mark.parametrize(("field", "rules"), [("name", ["SKY-D211"]), ("id", [])])
def test_a_repository_that_takes_a_request_struct(tmp_path, field, rules):
    handler = _handler("Repo::new(db).add(&q).await;", _DB + "Json(q): Json<Filter>")
    main = _IMPORTS + "mod models;\nmod repo;\nuse models::Filter;\nuse repo::Repo;\n"
    repo = f"""use crate::models::Filter;
    pub struct Repo {{ pool: sqlx::PgPool }}
    impl Repo {{
        pub fn new(pool: sqlx::PgPool) -> Self {{ Self {{ pool }} }}
        pub async fn add(&self, q: &Filter) {{
            let text = format!("INSERT INTO t VALUES ('{{}}')", q.{field});
            sqlx::query(&text).execute(&self.pool).await.unwrap();
        }}
    }}"""
    models = "use serde::Deserialize;\n" + _TYPES
    assert _rules(tmp_path, main + handler, models=models, repo=repo) == rules


_FILES = """
struct Files { root: std::path::PathBuf }
impl Files {
    fn read(&self, name: &str) -> Vec<u8> { std::fs::read(self.root.join(name)).unwrap() }
    fn checked(&self, name: &str) -> Vec<u8> {
        let root = self.root.canonicalize().unwrap();
        let path = root.join(name).canonicalize().unwrap();
        if !path.starts_with(&root) { return vec![]; }
        std::fs::read(path).unwrap()
    }
}
"""


@pytest.mark.parametrize(("method", "rules"), [("read", ["SKY-D215"]), ("checked", [])])
def test_a_service_folder(tmp_path, method, rules):
    parameters = "State(files): State<Arc<Files>>, Path(v): Path<String>"
    source = _IMPORTS + _FILES + _handler(f"files.{method}(&v);", parameters)
    assert _rules(tmp_path, source) == rules


@pytest.mark.parametrize(("part", "rules"), [("id", []), ("name", ["SKY-D215"])])
def test_typed_parts_of_a_path(tmp_path, part, rules):
    body = f'std::fs::read(format!("/srv/{{}}", {part})).unwrap();'
    source = _IMPORTS + _handler(body, "Path((id, name)): Path<(u32, String)>")
    assert _rules(tmp_path, source) == rules


@pytest.mark.parametrize(
    ("argument", "rules"),
    [
        ('format!("/srv/{}", p.into_inner())', ["SKY-D215"]),
        ('"/srv/index.html"', []),
    ],
)
@pytest.mark.parametrize("name", ["open", "open_async"])
def test_actix_named_file(tmp_path, name, argument, rules):
    source = f"""
    use actix_web::{{get, web, Responder}};
    #[get("/a/{{f}}")]
    async fn view(p: web::Path<String>) -> impl Responder {{
        actix_files::NamedFile::{name}({argument})
    }}
    """
    assert _rules(tmp_path, source) == rules


@pytest.mark.parametrize(("value", "rules"), [("secret", ["SKY-D207"]), ("body", [])])
def test_md5_of_a_secret_inside_format(tmp_path, value, rules):
    argument = "secret.expose_secret()" if value == "secret" else "body"
    source = f"""
    use secrecy::{{ExposeSecret, SecretString}};
    pub fn digest(secret: &SecretString, body: &[u8]) -> String {{
        format!("{{:x}}", md5::compute({argument}))
    }}
    """
    assert _rules(tmp_path, source) == rules
