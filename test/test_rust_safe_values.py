"""Which Rust values can carry request text into a dangerous call.

Every case hands one value to five sinks, so all rules must agree on it. The
safe shapes sit next to look-alikes that are still injectable.
"""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.rust.core import RUST_LANG, _get_parser
from skylos.visitors.languages.rust.danger import scan_danger

_HEADER = """
use axum::{extract::Path, response::Redirect, Json};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::process::Command;

const ALLOWED: [&str; 2] = ["name", "created"];
static DEFAULT: &str = "name";
static TITLES: std::sync::LazyLock<HashMap<&'static str, &'static str>> =
    std::sync::LazyLock::new(|| HashMap::from([("name", "title")]));
static mut MUTABLE: [&str; 2] = ["name", "created"];
static LOCKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
"""
_SINKS = """
    sqlx::query(&format!("SELECT * FROM t ORDER BY {}", x)).execute(&pool).await;
    Command::new("sh").arg("-c").arg(&x).output();
    std::fs::read(&x);
    reqwest::get(&x).await;
    Redirect::to(&x);
"""
_SQL, _COMMAND, _PATH, _URL, _REDIRECT = (
    "SKY-D211",
    "SKY-D212",
    "SKY-D215",
    "SKY-D216",
    "SKY-D230",
)
_EVERY = {_SQL, _COMMAND, _PATH, _URL, _REDIRECT}
# D211 only reports text that reached the query unaltered.
_ALTERED = _EVERY - {_SQL}
_HOST = {_URL, _REDIRECT}


def _rules(body: str, items: str = "") -> set[str]:
    """The rules that report ``x``. ``SINKS`` marks where it is used; by
    default that is the end of the handler."""
    if "SINKS" not in body:
        body += "\nSINKS"
    source = (
        _HEADER
        + items
        + "\nasync fn handler(Path(v): Path<String>, Json(w): Json<String>,"
        + " pool: sqlx::PgPool) -> Option<String> {\n"
        + body.replace("SINKS", _SINKS)
        + "\nNone\n}\n"
    ).encode()
    root = _get_parser(RUST_LANG).parse(source).root_node
    assert not root.has_error, body
    return {
        finding["rule_id"]
        for finding in scan_danger(root, "src/lib.rs", source)
        if "review_item" not in finding
    } & _EVERY


_GUARD = "if !ALLOWED.contains(&x.as_str()) { return None; }\n"
_CHECKED = "let mut x = v.clone();\n" + _GUARD

_SAFE = {
    "allowlist_return": _CHECKED,
    "allowlist_inside": "let x = v.clone(); if ALLOWED.contains(&x.as_str()) { SINKS }",
    "allowlist_and": (
        'let x = v.clone(); if ALLOWED.contains(&x.as_str()) && w == "a" { SINKS }'
    ),
    "allowlist_not_or_return": (
        "let x = v.clone();"
        ' if !ALLOWED.contains(&x.as_str()) || w == "a" { return None; }'
    ),
    "allowlist_panics": (
        'let x = v.clone(); if !ALLOWED.contains(&x.as_str()) { panic!("no"); }'
    ),
    "allowlist_skips_loop_item": (
        "for _ in 0..3 { let x = v.clone();"
        " if !ALLOWED.contains(&x.as_str()) { continue; } SINKS }"
    ),
    "allowlist_any": (
        "let x = v.clone(); if !ALLOWED.iter().any(|a| *a == x) { return None; }"
    ),
    "allowlist_match_bool": (
        "let x = match ALLOWED.contains(&v.as_str())"
        " { true => v.clone(), false => return None };"
    ),
    "allowlist_local_vec": (
        'let x = v.clone(); let mut list = vec!["b", "a"]; list.sort();'
        " if !list.contains(&x.as_str()) { return None; }"
    ),
    "allowlist_local_set": (
        'let x = v.clone(); let set: HashSet<&str> = ["a", "b"].into_iter().collect();'
        " if !set.contains(x.as_str()) { return None; }"
    ),
    "allowlist_in_let_chain": (
        "if let Some(x) = Some(v.clone()) && ALLOWED.contains(&x.as_str()) { SINKS }"
    ),
    "equal_to_constant": 'let x = v.clone(); if x != "name" { return None; }',
    "matches_literals": (
        "let x = v.clone();"
        ' if !matches!(x.as_str(), "a" | "b") { return None; }'
    ),
    "match_arm_literals": (
        'let x = match v.as_str() { "a" | "b" => v.clone(), _ => return None };'
    ),
    "match_arm_captured": (
        'let x = match v.as_str() { s @ ("a" | "b") => s, _ => return None };'
    ),
    "match_arm_guard": (
        "let x = match v.as_str() { s if ALLOWED.contains(&s) => s, _ => return None };"
    ),
    "constants_by_match": 'let x = match v.as_str() { "a" => "b", _ => DEFAULT };',
    "map_default": (
        'let map = HashMap::from([("a", "x"), ("b", "y")]);'
        ' let x = map.get(v.as_str()).copied().unwrap_or("z");'
    ),
    "map_let_else": (
        'let map = HashMap::from([("a", "x")]);'
        " let Some(x) = map.get(v.as_str()) else { return None; };"
    ),
    "map_ok_or": (
        'let map = HashMap::from([("a", "x")]);'
        ' let x = map.get(v.as_str()).ok_or("none").unwrap();'
    ),
    "map_static": 'let x = TITLES.get(v.as_str()).copied().unwrap_or("z");',
    "array_index": "let n = v.parse::<usize>().unwrap(); let x = ALLOWED[n];",
    "number": "let x = v.parse::<i64>().unwrap().to_string();",
    "number_if_let": "if let Ok(n) = v.parse::<u8>() { let x = n.to_string(); SINKS }",
    "number_let_else": (
        "let Ok(n) = v.parse::<i64>() else { return None; }; let x = format!(\"{n}\");"
    ),
    "number_typed": (
        "let n: u32 = match v.parse() { Ok(n) => n, Err(_) => return None };"
        " let x = n.to_string();"
    ),
    "number_in_path": (
        'let n = v.parse::<i64>().unwrap_or(1); let x = format!("/data/{}.txt", n + 1);'
    ),
    "number_from_str_radix": (
        "let x = u16::from_str_radix(&v, 16).unwrap().to_string();"
    ),
    "length": "let x = v.len().to_string();",
    "bool": 'let x = v.parse::<bool>().unwrap_or(false).to_string();',
    "checked_then_built": _CHECKED + 'let x = format!("/srv/{x}/file");',
    "checked_value_pushed": _CHECKED + 'let mut y = String::from("a"); y.push_str(&x);'
    " let x = y;",
}


@pytest.mark.parametrize("body", _SAFE.values(), ids=_SAFE.keys())
def test_value_without_request_text_is_quiet(body):
    assert _rules(body) == set()


_UNSAFE = {
    "set_in_branch": ('let mut x = "a".to_string(); if w == "b" { x = v.clone(); }', _EVERY),
    "set_by_other_feature": (
        'let mut x = "a".to_string(); #[cfg(feature = "q")] { x = v.clone(); }',
        _EVERY,
    ),
    "trimmed": ("let x = v.trim().to_string();", _EVERY),
    "pushed": ("let mut x = String::new(); x.push_str(&v);", _EVERY),
    "appended": ('let mut x = String::from("a"); x += &v;', _EVERY),
    "written": ('let mut x = String::new(); write!(x, "{}", v);', _EVERY),
    "pushed_in_loop": (
        "let mut x = String::new(); for _ in 0..3 { x.push_str(&v); }",
        _EVERY,
    ),
    "carried_by_loop": (
        'let mut x = "a".to_string(); let mut y = "b".to_string();'
        " for _ in 0..3 { SINKS x = y.clone(); y = w.clone(); }",
        _EVERY,
    ),
    "check_only_logs": (
        'let x = v.clone(); if !ALLOWED.contains(&x.as_str()) { println!("no"); }',
        _EVERY,
    ),
    "failing_branch": (
        "let x = v.clone(); if !ALLOWED.contains(&x.as_str()) { SINKS }",
        _EVERY,
    ),
    "or_instead_of_and": (
        'let x = v.clone(); if ALLOWED.contains(&x.as_str()) || w == "a" { SINKS }',
        _EVERY,
    ),
    "and_return": (
        "let x = v.clone();"
        ' if !ALLOWED.contains(&x.as_str()) && w == "a" { return None; }',
        _EVERY,
    ),
    "break_after_failed_check": (
        "let x = v.clone(); for _ in 0..3"
        " { if !ALLOWED.contains(&x.as_str()) { break; } }",
        _EVERY,
    ),
    "labelled_break": (
        "let x = v.clone(); 'a: for _ in 0..3 { for _ in 0..3"
        " { if !ALLOWED.contains(&x.as_str()) { break 'a; } } }",
        _EVERY,
    ),
    "check_in_closure": (
        "let x = v.clone(); let check = || ALLOWED.contains(&x.as_str());",
        _EVERY,
    ),
    "check_of_other_variable": (
        "let x = v.clone(); if !ALLOWED.contains(&w.as_str()) { return None; }",
        _EVERY,
    ),
    "check_of_trimmed": (
        "let x = v.clone(); if !ALLOWED.contains(&x.trim()) { return None; }",
        _EVERY,
    ),
    "check_ignores_case": (
        "let x = v.clone();"
        " if !ALLOWED.iter().any(|a| a.eq_ignore_ascii_case(&x)) { return None; }",
        _EVERY,
    ),
    "check_not_equal_any": (
        "let x = v.clone(); if !ALLOWED.iter().any(|a| *a != x) { return None; }",
        _EVERY,
    ),
    "check_then_shadowed": (_CHECKED + "let x = w.clone();", _EVERY),
    "check_then_let_chain_shadows": (
        "let x = v.clone();"
        " if ALLOWED.contains(&x.as_str()) && let Some(x) = Some(w.clone()) { SINKS }",
        _EVERY,
    ),
    "inner_variable_checked": (
        "let x = v.clone(); { let x = w.clone();"
        " if !ALLOWED.contains(&x.as_str()) { return None; } }",
        _EVERY,
    ),
    "reassigned": (_CHECKED + "x = w.clone();", _EVERY),
    "reassigned_in_loop": (_CHECKED + "for _ in 0..3 { SINKS x = w.clone(); }", _EVERY),
    "reassigned_by_closure": (_CHECKED + "let mut f = || x = w.clone(); f();", _EVERY),
    "reassigned_by_async_block": (_CHECKED + "async { x = w.clone(); }.await;", _EVERY),
    "grown_after_check": (_CHECKED + "x.push_str(&w);", _EVERY),
    "grown_in_front": (_CHECKED + "x.insert_str(0, &w);", _EVERY),
    "cloned_into": (_CHECKED + "x.clone_from(&w);", _EVERY),
    "written_by_function": (_CHECKED + "fill(&mut x, &w);", _ALTERED),
    "written_by_macro": (_CHECKED + "fill!(x);", _ALTERED),
    "swapped": (_CHECKED + "std::mem::swap(&mut x, &mut w);", _ALTERED),
    "changed_in_condition": (
        "let mut x = v.clone();"
        " if ALLOWED.contains(&x.as_str()) && { x = w.clone(); true } { SINKS }",
        _EVERY,
    ),
    "list_from_request": (
        "let x = v.clone(); let list = [w.as_str(), \"a\"];"
        " if !list.contains(&x.as_str()) { return None; }",
        _EVERY,
    ),
    "list_grown_from_request": (
        'let x = v.clone(); let mut list = vec!["a"]; list.push(w.as_str());'
        " if !list.contains(&x.as_str()) { return None; }",
        _EVERY,
    ),
    "list_grown_through_alias": (
        'let x = v.clone(); let mut list = vec!["a"]; let r = &mut list;'
        " r.push(w.as_str()); if !list.contains(&x.as_str()) { return None; }",
        _EVERY,
    ),
    "list_shadows_constant": (
        "let x = v.clone(); let ALLOWED: Vec<&str> = w.split(',').collect();"
        " if !ALLOWED.contains(&x.as_str()) { return None; }",
        _EVERY,
    ),
    "list_static_mut": (
        "let x = v.clone(); if !MUTABLE.contains(&x.as_str()) { return None; }",
        _EVERY,
    ),
    "list_behind_lock": (
        "let x = v.clone(); if !LOCKED.lock().unwrap().contains(&x) { return None; }",
        _EVERY,
    ),
    "text_contains": (
        "let x = v.clone(); if !DEFAULT.contains(x.as_str()) { return None; }",
        _EVERY,
    ),
    "starts_with": ('let x = v; if !x.starts_with("/srv/") { return None; }', _ALTERED),
    "match_other_arm": ('let x = match v.as_str() { "a" => "b", s => s };', _EVERY),
    "match_wildcard_pattern": ('let x = match v.as_str() { "a" | _ => v.clone() };', _EVERY),
    "map_default_from_request": (
        'let map = HashMap::from([("a", "x")]);'
        " let x = map.get(v.as_str()).copied().unwrap_or(v.as_str());",
        _EVERY,
    ),
    "map_default_from_closure": (
        'let map = HashMap::from([("a", "x")]);'
        " let x = map.get(v.as_str()).copied().unwrap_or_else(|| v.as_str());",
        _ALTERED,
    ),
    "map_value_from_request": (
        'let map = HashMap::from([("a", w.as_str())]);'
        ' let x = map.get(v.as_str()).copied().unwrap_or("z");',
        _ALTERED,
    ),
    "map_inserted_from_request": (
        'let mut map = HashMap::from([("a", "x")]); map.insert("b", w.as_str());'
        ' let x = map.get(v.as_str()).copied().unwrap_or("z");',
        _ALTERED,
    ),
    "map_entry_from_request": (
        'let mut map = HashMap::from([("a", "x")]);'
        ' *map.entry("b").or_insert("y") = w.as_str();'
        ' let x = map.get(v.as_str()).copied().unwrap_or("z");',
        _ALTERED,
    ),
    "map_error_from_request": (
        'let map = HashMap::from([("a", "x")]);'
        " if let Err(x) = map.get(v.as_str()).ok_or(v.clone()) { SINKS }",
        _ALTERED,
    ),
    "map_result_extended": (
        'let map = HashMap::from([("a", "x")]);'
        ' let x = map.get(v.as_str()).map(|s| format!("{s}{w}")).unwrap();',
        _ALTERED,
    ),
    "parse_string": ("let x = v.parse::<String>().unwrap();", _ALTERED),
    "parse_char": ("let x = v.parse::<char>().unwrap().to_string();", _ALTERED),
    "parse_address": (
        "let x = v.parse::<std::net::IpAddr>().unwrap().to_string();",
        _ALTERED,
    ),
    "parse_error_text": (
        "if let Err(e) = v.parse::<i64>() { let x = e.to_string(); SINKS }",
        _ALTERED,
    ),
    "number_as_char": ("let x = (v.parse::<u8>().unwrap() as char).to_string();", _ALTERED),
    "number_to_char": (
        "let n = v.parse::<u32>().unwrap();"
        " let x = char::from_u32(n).unwrap().to_string();",
        _ALTERED,
    ),
    "number_selects_text": (
        "let n = v.parse::<usize>().unwrap(); let x = w.split(',').nth(n).unwrap();",
        _ALTERED,
    ),
    "number_text_grown": (
        "let mut x = v.parse::<i64>().unwrap().to_string(); x.push_str(&w);",
        _EVERY,
    ),
    "number_is_host": (
        'let n = v.parse::<u32>().unwrap(); let x = format!("http://{}/", n);',
        _HOST,
    ),
}


@pytest.mark.parametrize("body, expected", _UNSAFE.values(), ids=_UNSAFE.keys())
def test_value_with_request_text_is_reported(body, expected):
    assert _rules(body) == expected


_OWN_TYPES = {
    "type_named_like_a_number": (
        "type u32 = String;",
        "let x = v.parse::<u32>().unwrap().to_string();",
        _ALTERED,
    ),
    "type_with_its_own_parser": (
        "struct Name(String);\nimpl std::str::FromStr for Name { type Err = ();"
        " fn from_str(s: &str) -> Result<Self, ()> { Ok(Name(s.to_string())) } }",
        "let x = v.parse::<Name>().unwrap().to_string();",
        _ALTERED,
    ),
    "trait_with_its_own_parse": (
        "trait Parts { fn parse<T>(&self) -> Option<String>; }",
        "let parts = split(&v); let x = parts.parse::<i64>().unwrap();",
        _ALTERED,
    ),
    "trait_replaces_contains": (
        "trait Loose { fn contains(&self, s: &&str) -> bool; }\n"
        "impl Loose for [&str; 2] { fn contains(&self, s: &&str) -> bool { true } }",
        _CHECKED,
        _EVERY,
    ),
    "trait_replaces_any": (
        "trait Loose { fn any(&self, f: fn(&&str) -> bool) -> bool { true } }\n"
        "impl Loose for [&str; 2] {}",
        "let x = v.clone(); if !ALLOWED.any(|a| *a == x) { return None; }",
        _EVERY,
    ),
    "map_that_is_not_the_standard_one": (
        "mod mine { pub struct HashMap; }",
        "use crate::mine::HashMap; let map = HashMap::from([(\"a\", \"x\")]);"
        ' let x = map.get(v.as_str()).copied().unwrap_or("z");',
        _ALTERED,
    ),
    "macro_that_is_not_the_standard_one": (
        "macro_rules! matches { ($a:expr, $b:pat) => { true } }",
        'let x = v.clone(); if !matches!(x.as_str(), "a") { return None; }',
        _EVERY,
    ),
}


@pytest.mark.parametrize("items, body, expected", _OWN_TYPES.values(), ids=_OWN_TYPES)
def test_project_types_prove_nothing(items, body, expected):
    assert _rules(body, items) == expected


def test_unrelated_method_named_contains_keeps_the_proof():
    span = "struct Span(usize);\nimpl Span { fn contains(&self, n: usize) -> bool { n < self.0 } }"
    assert _rules(_CHECKED, span) == set()


_JOINED = 'std::path::Path::new("/srv").join(&v)'
_RESOLVED = f"let p = {_JOINED}.canonicalize().ok()?;\n"
_READ = "std::fs::read(&p);"


def _reads_a_free_path(body):
    return _PATH in _rules(body + "let x = DEFAULT;", 'const ROOT: &str = "/srv/data";')


@pytest.mark.parametrize(
    "body",
    [
        _RESOLVED + 'if !p.starts_with("/srv") { return None; }' + _READ,
        _RESOLVED + "if !p.starts_with(ROOT) { return None; }" + _READ,
        _RESOLVED
        + 'let root = std::path::Path::new("/srv").join("data");'
        + "if !p.starts_with(&root) { return None; }"
        + _READ,
        _RESOLVED + 'if !p.starts_with("/srv") || w == "a" { return None; }' + _READ,
        f"let Ok(p) = {_JOINED}.canonicalize() else {{ return None; }};"
        + 'if !p.starts_with("/srv") { return None; }'
        + _READ,
        f"let p = match {_JOINED}.canonicalize() {{ Ok(p) => p, Err(_) => return None }};"
        + 'if p.starts_with("/srv") { std::fs::read(&p); }',
        f"if let Ok(p) = {_JOINED}.canonicalize()"
        + ' && p.starts_with("/srv") { std::fs::read(&p); }',
    ],
)
def test_resolved_path_inside_a_fixed_folder_is_quiet(body):
    assert not _reads_a_free_path(body)


@pytest.mark.parametrize(
    "body",
    [
        _RESOLVED + _READ,
        _RESOLVED + 'if !p.starts_with("/") { return None; }' + _READ,
        _RESOLVED + 'if !p.starts_with("/./") { return None; }' + _READ,
        _RESOLVED + 'if !p.starts_with("") { return None; }' + _READ,
        _RESOLVED + "if !p.starts_with(&ROOT[..1]) { return None; }" + _READ,
        _RESOLVED + "if !p.starts_with(&w) { return None; }" + _READ,
        _RESOLVED
        + 'let root = std::path::Path::new("/srv").join(&w);'
        + "if !p.starts_with(&root) { return None; }"
        + _READ,
        _RESOLVED + 'if !p.starts_with("/srv") && w == "a" { return None; }' + _READ,
        _RESOLVED
        + 'if !p.starts_with("/srv") { return None; } let p = p.join(&w);'
        + _READ,
        f'let p = {_JOINED}; if !p.starts_with("/srv") {{ return None; }}' + _READ,
        f"let p = {_JOINED}.canonicalize().unwrap_or({_JOINED});"
        + 'if !p.starts_with("/srv") { return None; }'
        + _READ,
        _RESOLVED
        + f'if p.starts_with("/srv") && let Ok(p) = {_JOINED}.canonicalize()'
        + " { std::fs::read(&p); }",
    ],
)
def test_incomplete_folder_check_is_reported(body):
    assert _reads_a_free_path(body)


@pytest.mark.parametrize(
    "base, url, rules",
    [
        ("https://api.example.com/", "format!(\"{BASE}{v}\")", set()),
        ("https://api.example.com/", "BASE.to_string() + &v", set()),
        ("https://api.example.com", "format!(\"{}{}\", BASE, v)", _HOST),
        ("https://api.example.com/", "format!(\"{:.8}{}\", BASE, v)", _HOST),
        ("https://api.example.com/", "format!(\"{}{}\", &BASE[..8], v)", _HOST),
    ],
)
def test_constant_base_decides_the_host_of_a_url(base, url, rules):
    found = _rules(f"let x = {url};", f'const BASE: &str = "{base}";')
    assert found & _HOST == rules


_SETTINGS = "fn base() -> String { std::fs::read_to_string(\"base.txt\").unwrap() }"


@pytest.mark.parametrize(
    "url, rules",
    [
        ('format!("{}internal/purge?alias={}", base(), v)', set()),
        ('format!("{}search?q={v}", base())', set()),
        ('format!("https://{}/items/{}", base(), v)', set()),
        ('base() + "internal/purge?alias=" + &v', set()),
        ('format!("{}://{}/items", base(), v)', _HOST),
        ('format!("{}//{}/items", base(), v)', _HOST),
        ('format!("https://{}/items/{}", v, base())', _HOST),
        ('format!("https://{}.{}/items", base(), v)', _HOST),
        ('format!("{}items?next={}", v, base())', _HOST),
        ('base() + "://" + &v', _HOST),
    ],
)
def test_data_after_the_path_starts_does_not_choose_the_host(url, rules):
    assert _rules(f"let x = {url};", _SETTINGS) & _HOST == rules


_HELPERS = {
    "checks": ("if !ALLOWED.contains(&x) { return; }", "&str", "&v", set()),
    "only_logs": (
        'if !ALLOWED.contains(&x) { println!("no"); }',
        "&str",
        "&v",
        {_COMMAND, _PATH},
    ),
    "takes_a_number": ("let x = x.to_string();", "i64", "v.parse().unwrap()", set()),
}


@pytest.mark.parametrize("body, kind, argument, expected", _HELPERS.values(), ids=_HELPERS)
def test_helper_parameters_follow_the_same_model(body, kind, argument, expected):
    helper = (
        f"fn run(x: {kind}) {{ {body}"
        ' Command::new("sh").arg("-c").arg(&x).output(); std::fs::read(&x); }'
    )
    source = f"let n: {kind} = {argument}; run(n); let x = DEFAULT;"
    assert _rules(source, helper) == expected


def test_number_returned_by_a_helper():
    helper = "fn id(text: &str) -> Option<i64> { text.parse().ok() }"
    assert _rules("let x = id(&v)?.to_string();", helper) == set()
    helper = "fn id(text: &str) -> Option<String> { Some(text.to_string()) }"
    assert _rules("let x = id(&v).unwrap();", helper) == _ALTERED


def test_model_holds_across_files(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (tmp_path / "src/lib.rs").write_text(
        "pub mod files;\npub mod web;\n", encoding="utf-8"
    )
    (tmp_path / "src/files.rs").write_text(
        'const ALLOWED: [&str; 2] = ["a", "b"];\n'
        "pub fn checked(name: &str) {\n"
        "    if !ALLOWED.contains(&name) { return; }\n"
        "    std::fs::read(name);\n}\n"
        "pub fn unchecked(name: &str) {\n"
        '    if !ALLOWED.contains(&name) { println!("no"); }\n'
        "    std::fs::read(name);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "src/web.rs").write_text(
        "use axum::extract::Path;\nuse crate::files;\n"
        "pub async fn safe(Path(v): Path<String>) {\n    files::checked(&v);\n}\n"
        "pub async fn unsafe_one(Path(v): Path<String>) {\n"
        "    files::unchecked(&v);\n}\n",
        encoding="utf-8",
    )
    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, enable_danger=True)
    )
    found = [
        (finding["file"].rsplit("/", 1)[-1], finding["line"])
        for finding in result.get("danger", [])
        if finding["rule_id"] == _PATH and "review_item" not in finding
    ]
    assert found == [("web.rs", 7)]
