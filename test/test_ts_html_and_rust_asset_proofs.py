"""Regression coverage for TypeScript HTML and embedded asset proofs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.typescript.file_references import collect_ts_path_references


def _scan_project(root: Path):
    return json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=False,
            enable_danger=True,
            enable_quality=False,
            enable_dependency_hallucinations=False,
        )
    )


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path



def _ts_dangers(tmp_path: Path, code: str, filename: str = "app.js") -> list[dict]:
    _write(tmp_path / filename, code)
    return _scan_project(tmp_path).get("danger", [])



def test_dom_text_escaper_safe_in_text_unsafe_in_attributes(tmp_path):
    escaper = (
        "function escapeHtml(s) {\n"
        "  const d = document.createElement('div');\n"
        "  d.textContent = s;\n"
        "  return d.innerHTML;\n"
        "}\n"
    )
    safe = escaper + "document.title = 'Demo';\nexport function render(el, name) { el.innerHTML = '<span>' + escapeHtml(name) + '</span>'; }\n"
    unsafe_attr = escaper + "export function render(el, name) { el.innerHTML = '<a title=\"' + escapeHtml(name) + '\">x</a>'; }\n"
    unsafe_raw = escaper + "export function render(el, name) { el.innerHTML = '<span>' + name + '</span>'; }\n"

    assert [f for f in _ts_dangers(tmp_path / "s1", safe) if f["rule_id"] == "SKY-D226"] == []
    assert [f for f in _ts_dangers(tmp_path / "s2", unsafe_attr) if f["rule_id"] == "SKY-D226"]
    assert [f for f in _ts_dangers(tmp_path / "s3", unsafe_raw) if f["rule_id"] == "SKY-D226"]



def test_innerhtml_let_accumulator_and_map_join_respect_split_tag_safety(tmp_path):
    escaper = (
        "function esc(s) {\n"
        "  const d = document.createElement('div');\n"
        "  d.textContent = s ?? '';\n"
        "  return d.innerHTML;\n"
        "}\n"
    )
    safe_loop = (
        escaper
        + "export function renderRows(tbody, rows) {\n"
        "  let html = '';\n"
        "  for (const r of rows) { html += '<tr><td>' + esc(r.name) + '</td></tr>'; }\n"
        "  tbody.innerHTML = html;\n"
        "}\n"
    )
    safe_map = (
        escaper
        + "export function renderList(ul, item) {\n"
        "  ul.innerHTML = [item].map(x => `<li>${esc(x)}</li>`).join('');\n"
        "}\n"
    )
    unsafe_attr_split = (
        escaper
        + "export function badAttr(el, u) {\n"
        "  let html = '<a href=\"';\n"
        "  html += esc(u);\n"
        "  html += '\">x</a>';\n"
        "  el.innerHTML = html;\n"
        "}\n"
    )
    assert [f for f in _ts_dangers(tmp_path / "a", safe_loop) if f["rule_id"] == "SKY-D226"] == []
    assert [f for f in _ts_dangers(tmp_path / "b", safe_map) if f["rule_id"] == "SKY-D226"] == []
    assert [f for f in _ts_dangers(tmp_path / "d", unsafe_attr_split) if f["rule_id"] == "SKY-D226"]



def test_innerhtml_restore_own_markup_only(tmp_path):
    safe = (
        "export function pulse(btn) {\n"
        "  const orig = btn.innerHTML;\n"
        "  btn.innerHTML = '<span>Working...</span>';\n"
        "  btn.innerHTML = orig;\n"
        "}\n"
    )
    unsafe_other = (
        "export function copy(btn, other) {\n"
        "  const orig = other.innerHTML;\n"
        "  btn.innerHTML = orig;\n"
        "}\n"
    )
    assert [f for f in _ts_dangers(tmp_path / "s1", safe) if f["rule_id"] == "SKY-D226"] == []
    assert [f for f in _ts_dangers(tmp_path / "s2", unsafe_other) if f["rule_id"] == "SKY-D226"]



@pytest.mark.parametrize(
    "code",
    [
        "export function render(el, rows) { el.innerHTML = rows.map(() => '<b>Item</b>').join(''); }",
        "export function render(el) { { let html = '<b>Item</b>'; } el.innerHTML = html; }",
        "export function render(el) { let html = '<b>Item</b>'; eval('void 0'); el.innerHTML = html; }",
        "export function render(el, rows) { let html = ''; for (html of rows) {} el.innerHTML = html; }",
        "export function render(view, button) { const orig = view.button.innerHTML; view.button = button; view.button.innerHTML = orig; }",
        (
            "const collection = Array;\n"
            "export function render(el, replacement) { collection.prototype.join = replacement; el.innerHTML = [1].map(() => '<b>Item</b>').join(''); }"
        ),
        (
            "function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }\n"
            "export function render(el, text, method, replacement) { document[method] = replacement; el.innerHTML = esc(text); }"
        ),
        (
            "function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }\n"
            "export function render(el, text, replacement) { const doc = document; doc.createElement = replacement; el.innerHTML = esc(text); }"
        ),
        (
            "function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }\n"
            "export function render(el, text, replacement) { globalThis['docume\\u006et'].createElement = replacement; el.innerHTML = esc(text); }"
        ),
    ],
    ids=[
        "unknown-map", "block-binding", "dynamic-scope", "loop-binding", "receiver",
        "array-alias", "computed-dom-write", "dom-alias", "escaped-dom-alias",
    ],
)
def test_innerhtml_keeps_findings_without_a_complete_proof(tmp_path, code):
    assert any(f["rule_id"] == "SKY-D226" for f in _ts_dangers(tmp_path, code))



def test_rust_asset_roots_require_a_macro_or_a_folder_on_the_derive(tmp_path):
    _write(tmp_path / "Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
    _write(
        tmp_path / "src/lib.rs",
        '#[derive(RustEmbed)]\n#[folder = "public/"]\nstruct Public;\n'
        '#[folder = "other/"]\nstruct Other;\n'
        '// include_str!("../comment.js");\n'
        'const DIRECT: &str = include_str!("../direct.js");\n',
    )
    assets = {name: str(_write(tmp_path / name, "export {};")) for name in (
        "public/embedded.js", "other/unrelated.js", "comment.js", "direct.js",
    )}
    targets = set(assets.values())
    roots, _ = collect_ts_path_references(tmp_path, targets, targets)
    assert roots == {
        assets["public/embedded.js"], assets["direct.js"],
    }
