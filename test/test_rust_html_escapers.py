"""A function of the project that replaces every markup character with an
entity escapes request data for HTML (SKY-D228); a partial or reversed one
does not."""

from __future__ import annotations

import pytest

from skylos.visitors.languages.rust import scan_rust_file

_FULL = (
    "s.replace('&', \"&amp;\").replace('<', \"&lt;\").replace('>', \"&gt;\")"
    ".replace('\"', \"&quot;\").replace('\\'', \"&apos;\")"
)


def _xss_lines(
    tmp_path,
    escaper_body: str,
    *,
    params: str = "s: &str",
    argument: str = "key",
    prelude: str = "",
) -> list[int]:
    path = tmp_path / "lib.rs"
    path.write_text(
        f"""{prelude}fn esc({params}) -> String {{
    {escaper_body}
}}
#[get("/item?<key>")]
async fn item(key: &str) -> String {{
    format!("<Error><Code>{{}}</Code></Error>", esc({argument}))
}}
""",
        encoding="utf-8",
    )
    return [
        f["line"]
        for f in scan_rust_file(str(path), {})[7]
        if f["rule_id"] == "SKY-D228"
    ]


@pytest.mark.parametrize(
    "body",
    [
        _FULL,
        _FULL + ".to_string()",
        "return " + _FULL + ";",
        _FULL.replace("&amp;", "&#38;").replace("&apos;", "&#39;"),
        "s.to_string()" + _FULL[1:],
        _FULL.replace("'\\''", "'\\u{27}'"),
    ],
)
def test_escaper_that_replaces_every_markup_character_clears_xss(tmp_path, body):
    assert _xss_lines(tmp_path, body) == []


@pytest.mark.parametrize(
    "body",
    [
        "s.to_string()",
        _FULL.replace(".replace('<', \"&lt;\")", ""),
        _FULL.replace(".replace('\\'', \"&apos;\")", ""),
        _FULL.replace('"&gt;"', '">"'),
        _FULL.replace('"&quot;"', '"<q>"'),
        's.replace("&lt;", "<").replace("&gt;", ">")',
        "let t = " + _FULL + '; t.replace("&lt;b&gt;", "<b>")',
        "other(" + _FULL + ")",
        'format!("{}", ' + _FULL + ")",
    ],
)
def test_partial_or_reversed_escaper_keeps_xss(tmp_path, body):
    assert _xss_lines(tmp_path, body) == [6]


def test_escaper_of_another_value_than_its_parameter_keeps_xss(tmp_path):
    body = _FULL.replace("s.replace", "t.replace", 1)
    assert _xss_lines(tmp_path, body, params="s: &str, t: &str") == [6]


def test_escaped_value_bound_before_the_template_clears_xss(tmp_path):
    path = tmp_path / "lib.rs"
    path.write_text(
        f"""fn esc(s: &str) -> String {{
    {_FULL}
}}
#[get("/item?<key>")]
async fn item(key: &str) -> String {{
    let safe = esc(key);
    let raw = key.to_string();
    format!("<p>{{}}</p><b>{{}}</b>", safe, raw)
}}
""",
        encoding="utf-8",
    )
    lines = [
        f["line"]
        for f in scan_rust_file(str(path), {})[7]
        if f["rule_id"] == "SKY-D228"
    ]
    assert lines == [8]
    path.write_text(path.read_text().replace(", safe, raw)", ", safe, safe)"))
    assert [
        f for f in scan_rust_file(str(path), {})[7] if f["rule_id"] == "SKY-D228"
    ] == []


def test_custom_replace_method_is_not_proven_to_escape(tmp_path):
    prelude = """struct Text(String);
impl Text {
    fn replace(self, _from: char, _to: &str) -> Self { self }
    fn to_string(self) -> String { self.0 }
}
"""
    assert _xss_lines(
        tmp_path,
        _FULL + ".to_string()",
        params="s: Text",
        argument="Text(key.to_string())",
        prelude=prelude,
    ) == [11]


def test_standard_owned_string_can_escape(tmp_path):
    assert (
        _xss_lines(tmp_path, _FULL, params="s: String", argument="key.to_string()")
        == []
    )


def test_trait_replace_on_owned_string_takes_precedence_over_str(tmp_path):
    prelude = """trait Rewrite { fn replace(self, from: char, to: &str) -> Self; }
impl Rewrite for String {
    fn replace(self, _from: char, _to: &str) -> Self { self }
}
"""
    assert _xss_lines(
        tmp_path, _FULL, params="s: String", argument="key.to_string()", prelude=prelude
    ) == [10]


def test_unterminated_unicode_escape_does_not_loop():
    from skylos.visitors.languages.rust.html_escapers import _unescaped

    assert _unescaped(r"\u{3c") is None
    assert _unescaped(r"\u{3c}") == "<"


def test_post_escape_mutation_and_inline_mod_do_not_bypass_xss(tmp_path):
    path = tmp_path / "lib.rs"
    path.write_text(
        f"""fn esc(s: &str) -> String {{
    {_FULL}
}}
#[get("/a?<key>")]
async fn reversed_inline(key: &str) -> String {{
    format!("<p>{{}}</p>", esc(key).replace("&lt;", "<"))
}}
#[get("/b?<key>")]
async fn reversed_binding(key: &str) -> String {{
    let safe = esc(key);
    let broken = safe.replace("&lt;", "<");
    format!("<p>{{}}</p>", broken)
}}
mod handlers {{
    use crate::unsafe_helpers::*;
    #[get("/c?<key>")]
    async fn shadowed(key: &str) -> String {{
        format!("<p>{{}}</p>", esc(key))
    }}
}}
""",
        encoding="utf-8",
    )
    lines = [
        f["line"]
        for f in scan_rust_file(str(path), {})[7]
        if f["rule_id"] == "SKY-D228"
    ]
    assert lines == [6, 12, 18]
