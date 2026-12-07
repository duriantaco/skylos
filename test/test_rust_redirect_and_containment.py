"""Regression tests for Rust redirect and path-containment proofs."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _scan_crate(root: Path, *, enable_danger=False):
    return json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=False,
            enable_danger=enable_danger,
            enable_quality=False,
            enable_secrets=False,
            enable_dependency_hallucinations=False,
        )
    )


def _rust_dangers(tmp_path: Path, code: str) -> list[dict]:
    _write(tmp_path / "Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n')
    _write(tmp_path / "src/lib.rs", code)
    return _scan_crate(tmp_path, enable_danger=True).get("danger", [])


def test_rust_open_redirect_d230_detection_and_guards(tmp_path):
    actix_vuln = """use actix_web::{http::header, HttpRequest, HttpResponse};

pub async fn handler(req: HttpRequest) -> HttpResponse {
    let return_path = req
        .headers()
        .get(header::REFERER)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("/");
    HttpResponse::SeeOther()
        .append_header((header::LOCATION, return_path))
        .finish()
}
"""
    axum_vuln = """use axum::{extract::Query, response::Redirect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Params { next: String }

pub async fn go(Query(q): Query<Params>) -> Redirect {
    Redirect::to(&q.next)
}
"""
    proto_rel_bypass = """use axum::{extract::Query, response::Redirect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Params { next: String }

pub async fn go(Query(q): Query<Params>) -> Redirect {
    let target = format!("/{}", q.next);
    Redirect::to(&target)
}
"""
    incomplete_guard = """use axum::{extract::Query, response::Redirect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Params { next: String }

pub async fn go(Query(q): Query<Params>) -> Result<Redirect, ()> {
    let next = q.next;
    if !next.starts_with("/") {
        return Err(());
    }
    Ok(Redirect::to(&next))
}
"""
    prefix_guard = """use axum::{extract::Query, response::Redirect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Params { next: String }

pub async fn go(Query(q): Query<Params>) -> Result<Redirect, ()> {
    let next = q.next;
    if !next.starts_with("/") || next.starts_with("//") {
        return Err(());
    }
    Ok(Redirect::to(&next))
}
"""
    safe_relative = """use axum::{extract::Query, response::Redirect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Params { id: String }

pub async fn go(Query(q): Query<Params>) -> Redirect {
    let target = format!("/users/{}", q.id);
    Redirect::to(&target)
}
"""
    assert [f for f in _rust_dangers(tmp_path / "r1", actix_vuln) if f["rule_id"] == "SKY-D230"]
    assert [f for f in _rust_dangers(tmp_path / "r2", axum_vuln) if f["rule_id"] == "SKY-D230"]
    assert [f for f in _rust_dangers(tmp_path / "r3", proto_rel_bypass) if f["rule_id"] == "SKY-D230"]
    assert [f for f in _rust_dangers(tmp_path / "r4", incomplete_guard) if f["rule_id"] == "SKY-D230"]
    assert [f for f in _rust_dangers(tmp_path / "r5", prefix_guard) if f["rule_id"] == "SKY-D230"]
    assert [f for f in _rust_dangers(tmp_path / "r6", safe_relative) if f["rule_id"] == "SKY-D230"] == []


def test_rust_path_containment_proves_the_native_server_config_root(tmp_path):
    safe_if = """use actix_web::{web, HttpRequest, HttpResponse};
use std::path::PathBuf;

pub struct Config { pub path: PathBuf }
pub struct Params { pub path: String }

pub async fn read_file(req: HttpRequest, q: web::Query<Params>) -> Result<HttpResponse, ()> {
    let conf = req.app_data::<web::Data<Config>>().unwrap();
    let root = conf.path.canonicalize().map_err(|_| ())?;
    let target = root.join(&q.path).canonicalize().map_err(|_| ())?;
    if !target.starts_with(&root) {
        return Err(());
    }
    let _ = tokio::fs::read(&target).await;
    Ok(HttpResponse::Ok().finish())
}
"""

    assert [
        finding
        for finding in _rust_dangers(tmp_path, safe_if)
        if finding["rule_id"] == "SKY-D215"
    ] == []


def test_rust_actix_redirect_uses_its_only_destination_argument(tmp_path):
    source = """use actix_web::{web, web::Redirect};
pub struct Params { target: String }

pub async fn go(q: web::Query<Params>) -> Redirect {
    Redirect::to(q.target.clone())
}
"""
    assert [
        finding["line"]
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D230"
    ] == [5]


def test_rust_created_response_location_is_not_a_redirect(tmp_path):
    source = """use actix_web::{http::header, web, HttpResponse};
pub struct Params { location: String }

pub async fn create(q: web::Query<Params>) -> HttpResponse {
    HttpResponse::Created()
        .insert_header((header::LOCATION, q.location.clone()))
        .finish()
}
"""
    assert [
        finding
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D230"
    ] == []


def test_rust_boolean_predicate_does_not_prove_redirect_origin(tmp_path):
    source = """use axum::{extract::Query, response::Redirect};
pub struct Params { destination: String }

fn has_label(value: &str) -> bool { !value.is_empty() }

pub async fn go(Query(q): Query<Params>) -> Option<Redirect> {
    let target = q.destination;
    if !has_label(&target) { return None; }
    Some(Redirect::to(&target))
}
"""
    assert [
        finding["line"]
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D230"
    ] == [9]


def test_rust_canonicalization_proof_requires_native_path_receiver(tmp_path):
    source = """use actix_web::web;
use std::path::PathBuf;

struct Selected(String);
impl Selected {
    fn canonicalize(self) -> Result<PathBuf, ()> { Ok(PathBuf::from(self.0)) }
}

pub struct Params { path: String }

pub async fn load(q: web::Query<Params>) -> Result<(), ()> {
    let root = Selected(String::from("documents")).canonicalize()?;
    let file = Selected(q.path.clone()).canonicalize()?;
    if file.starts_with(&root) {
        let _ = std::fs::read(file);
    }
    Ok(())
}
"""
    assert [
        finding["line"]
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D215"
    ] == [15]


def test_rust_containment_preserves_callers_choice_of_root(tmp_path):
    source = """use actix_web::web;
use std::path::PathBuf;

pub struct Params { folder: String, file: String }

fn load(root: PathBuf, path: PathBuf) -> std::io::Result<()> {
    let root = root.canonicalize()?;
    let path = path.canonicalize()?;
    if path.starts_with(&root) { let _ = std::fs::read(path); }
    Ok(())
}

pub async fn go(q: web::Query<Params>) {
    let _ = load(PathBuf::from(&q.folder), PathBuf::from(&q.file));
}
"""
    assert [
        finding["line"]
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D215"
        and finding["metadata"]["security_evidence"]["sources"]
        and not finding.get("review_item")
    ] == [14]



def test_rust_fixed_relative_redirect_keeps_origin_through_a_helper(tmp_path):
    source = """use axum::{extract::Query, response::Redirect};
pub struct Params { item: String }

fn make_redirect(target: &str) -> Redirect {
    Redirect::to(target)
}

pub async fn go(Query(q): Query<Params>) -> Redirect {
    let target = format!("/items/{}", q.item);
    make_redirect(&target)
}
"""
    assert [
        finding
        for finding in _rust_dangers(tmp_path, source)
        if finding["rule_id"] == "SKY-D230"
    ] == []
