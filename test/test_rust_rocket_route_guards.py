from __future__ import annotations

from textwrap import dedent

import pytest

from skylos.visitors.languages.rust import scan_rust_file


def _danger_lines(tmp_path, code: str, rule: str) -> list[int]:
    path = tmp_path / "src" / "main.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code).lstrip())
    return sorted(f["line"] for f in scan_rust_file(str(path), {})[7] if f["rule_id"] == rule)


_ROCKET = """
#[macro_use]
extern crate rocket;
use handlebars::Handlebars;
use rocket::State;
use serde_json::json;

pub struct Templates {
    pub page: String,
}

"""


def test_rocket_state_template_is_not_request_data(tmp_path):
    code = _ROCKET + """
#[get("/page/<name>")]
fn page(name: &str, hbs: &State<Handlebars<'static>>, tpl: &State<Templates>) -> String {
    hbs.render_template(&tpl.page, &json!({ "name": name })).unwrap()
}
"""
    assert _danger_lines(tmp_path, code, "SKY-D349") == []


@pytest.mark.parametrize(
    "route, param",
    [
        pytest.param('#[get("/raw/<src>")]', "src: &str", id="path-segment"),
        pytest.param('#[get("/raw?<src>")]', "src: String", id="query"),
        pytest.param('#[get("/raw/<src..>")]', "src: std::path::PathBuf", id="trailing-segments"),
        pytest.param('#[post("/raw", data = "<src>")]', "src: String", id="data"),
    ],
)
def test_rocket_route_parameters_named_in_the_route_are_request_data(tmp_path, route, param):
    code = _ROCKET + f"""
{route}
fn raw({param}, hbs: &State<Handlebars<'static>>) -> String {{
    hbs.render_template(&src, &json!({{}})).unwrap()
}}
"""
    assert len(_danger_lines(tmp_path, code, "SKY-D349")) == 1

