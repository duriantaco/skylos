"""HTML sinks (SKY-D226) judge where a value comes from, across files, and
not how it is spelled. Every quiet shape has a reported look-alike."""

import json

import pytest

from skylos.analyzer import analyze

IMPORTS = """import DP from 'dompurify';
import esc from 'escape-html';
import { API, ICON, OPEN, TABLE, makeIcon } from './icons';
import { ICON as BARREL } from './index';
import { clean, cleanArrow, notClean, purify } from './clean';
import * as icons from './icons';
"""
SHARED = {
    "icons.ts": """export const ICON = '<svg><path d="M0 0"/></svg>';
export let API = '<b>x</b>';
export function setApi(value: string) { API = value; }
export function makeIcon(n: number) { return '<svg width="' + Number(n) + '"></svg>'; }
export const TABLE = { a: '<svg></svg>', b: '<b>b</b>' } as const;
export const OPEN = { a: '<b>a</b>' };
""",
    "index.ts": "export { ICON } from './icons';\n",
    "clean.ts": """import DOMPurify from 'dompurify';
export function clean(html: string) { return DOMPurify.sanitize(html); }
export const cleanArrow = (html: string) => DOMPurify.sanitize(html);
export { clean as purify };
export function notClean(html: string) { return html.trim(); }
""",
}
QUIET = {
    "textarea_decode": '''export function d(t: string) { const a = document.createElement('textarea'); a.innerHTML = t; return a.value; }''',
    "title_decode": '''export function d(t: string) { const a = document.createElement('title'); a.innerHTML = t; return a.textContent; }''',
    "parse_int_px": '''export function d(el: HTMLElement, t: any) { el.innerHTML = parseInt(t.h + t.y, 10) + 'px'; }''',
    "number_call": '''export function d(el: HTMLElement, t: any) { el.innerHTML = String(Number(t.h)); }''',
    "to_fixed": '''export function d(el: HTMLElement, t: any) { el.innerHTML = Number(t.h).toFixed(2); }''',
    "math": '''export function d(el: HTMLElement, t: any) { el.innerHTML = `<b>${Math.round(t.h)}</b>`; }''',
    "length": '''export function d(el: HTMLElement, t: any) { el.innerHTML = `<b>${parseInt(t, 10)} of 5</b>`; }''',
    "imported_constant": '''export function d(el: HTMLElement) { el.innerHTML = ICON; }''',
    "namespace_constant": '''export function d(el: HTMLElement) { el.innerHTML = icons.ICON; }''',
    "imported_constant_in_template": '''export function d(el: HTMLElement) { el.innerHTML = `<b>${ICON}</b>`; }''',
    "imported_cleaner": '''export function d(el: HTMLElement, t: string) { el.innerHTML = clean(t); }''',
    "imported_arrow_cleaner": '''export function d(el: HTMLElement, t: string) { el.innerHTML = cleanArrow(t); }''',
    "imported_renamed_cleaner": '''export function d(el: HTMLElement, t: string) { el.innerHTML = purify(t); }''',
    "own_wrapper": '''const w = (h: string) => DP.sanitize(h); export function d(el: HTMLElement, t: string) { el.innerHTML = w(t); }''',
    "cleaned_or_empty": '''export function d(el: HTMLElement, t: string) { el.innerHTML = t ? DP.sanitize(t) : ''; }''',
    "clean_template": '''export function d(el: HTMLElement, t: string) { el.innerHTML = `<p>${DP.sanitize(t)}</p>`; }''',
    "ternary_constant": '''export function d(el: HTMLElement, t: boolean) { el.innerHTML = t ? '<b>on</b>' : '<b>off</b>'; }''',
    "switch_constant": '''export function d(el: HTMLElement, t: string) { let h = '<b>a</b>'; if (t) { h = '<b>b</b>'; } el.innerHTML = h; }''',
    "concat_constants": '''export function d(el: HTMLElement) { let h = '<ul>'; h += '<li>a</li>'; h += '</ul>'; el.innerHTML = h; }''',
    "table_constant": '''const T: Record<string,string> = { a: '<b>a</b>', b: '<i>b</i>' }; export function d(el: HTMLElement) { el.innerHTML = T['a']; }''',
    "table_constant_dynamic": '''const T = { a: '<b>a</b>', b: '<i>b</i>' } as const; export function d(el: HTMLElement, k: 'a'|'b') { el.innerHTML = T[k]; }''',
    "style_element": '''export function d(css: string) { const s = document.createElement('style'); s.innerHTML = css; document.head.append(s); }''',
    "static_svg": '''export function d(el: HTMLElement) { el.innerHTML = '<svg viewBox="0 0 24 24"><path d="M8 5v14"/></svg>'; }''',
    "static_use": '''export function d(el: HTMLElement) { el.innerHTML = '<svg class="x"><use href="#icon_one"></use></svg>'; }''',
    "static_video": '''export function d(el: HTMLElement) { el.innerHTML = '<iframe src="https://player.example.com/1" allowfullscreen></iframe>'; }''',
    "static_style_block": '''export function d(el: HTMLElement) { el.innerHTML = '<style>.a{color:red}</style><p class="a">x</p>'; }''',
    "svg_number_width": '''export function d(el: HTMLElement, n: string) { el.innerHTML = `<svg width="${parseInt(n, 10)}"><path d="M0 0"/></svg>`; }''',
    "svg_escaped_ref": '''export function d(el: HTMLElement, n: string) { el.innerHTML = `<svg><use href="#${esc(n)}"></use></svg>`; }''',
    "imported_function": '''export function d(el: HTMLElement, n: any) { el.innerHTML = makeIcon(n); }''',
    "namespace_function": '''export function d(el: HTMLElement, n: any) { el.innerHTML = icons.makeIcon(n); }''',
    "switch_function": '''function pick(k: string) { switch (k) { case 'a': return '<b>a</b>'; default: return '<i>b</i>'; } } export function d(el: HTMLElement, k: string) { el.innerHTML = pick(k); }''',
    "imported_table": '''export function d(el: HTMLElement, k: 'a') { el.innerHTML = TABLE[k]; }''',
    "imported_table_member": '''export function d(el: HTMLElement) { el.innerHTML = TABLE.a || ''; }''',
    "barrel_constant": '''export function d(el: HTMLElement) { el.innerHTML = BARREL; }''',
    "and_constant": '''export function d(el: HTMLElement, t: boolean) { el.innerHTML = (t && '<b>on</b>') as string; }''',
    "clean_options": '''export function d(el: HTMLElement, t: string) { el.innerHTML = DP.sanitize(t, { ALLOWED_TAGS: ['b', 'a'], ALLOWED_ATTR: ['href'], ADD_ATTR: ['target'] }); }''',
    "assigned_in_handler": '''export function d(el: HTMLElement, t: string) { let h; switch (t) { case 'a': h = ICON; break; default: h = '<b>b</b>'; } el.innerHTML = h; }''',
}
REPORTED = {
    "static_svg_handler": '''export function d(el: HTMLElement) { el.innerHTML = '<svg onload="alert(1)"></svg>'; }''',
    "static_svg_js_link": '''export function d(el: HTMLElement) { el.innerHTML = '<svg><a xlink:href="java&#115;cript:alert(1)"><text>x</text></a></svg>'; }''',
    "svg_raw": '''export function d(el: HTMLElement, n: string) { el.innerHTML = `<svg class="${n}"></svg>`; }''',
    "svg_set_escaped": '''export function d(el: HTMLElement, n: string) { el.innerHTML = `<svg><a><set attributeName="href" to="${esc(n)}"/></a></svg>`; }''',
    "style_escaped": '''export function d(el: HTMLElement, n: string) { el.innerHTML = `<style>.a{color:${esc(n)}}</style>`; }''',
    "svg_sanitized": '''export function d(el: HTMLElement, t: string) { el.innerHTML = `<svg>${DP.sanitize(t)}</svg>`; }''',
    "switch_function_raw": '''function pick(k: string) { switch (k) { case 'a': return '<b>a</b>'; default: return k; } } export function d(el: HTMLElement, k: string) { el.innerHTML = pick(k); }''',
    "nested_function_return": '''function pick(k: string) { const f = () => { return '<b>a</b>'; }; return f() + k; } export function d(el: HTMLElement, k: string) { el.innerHTML = pick(k); }''',
    "exported_mutable_table": '''export function d(el: HTMLElement) { el.innerHTML = OPEN.a; }''',
    "table_passed_on": '''const T = { a: '<b>a</b>' }; export function load(f: any) { f(T); } export function d(el: HTMLElement) { el.innerHTML = T.a; }''',
    "table_with_raw": '''export function d(el: HTMLElement, v: string, k: 'a'|'b') { const T = { a: '<b>a</b>', b: v }; el.innerHTML = T[k]; }''',
    "or_raw": '''export function d(el: HTMLElement, t: string) { el.innerHTML = t || '<b>x</b>'; }''',
    "and_raw": '''export function d(el: HTMLElement, t: string) { el.innerHTML = t && t; }''',
    "clean_options_script": '''export function d(el: HTMLElement, t: string) { el.innerHTML = DP.sanitize(t, { ADD_TAGS: ['script'] }); }''',
    "clean_options_handler": '''export function d(el: HTMLElement, t: string) { el.innerHTML = DP.sanitize(t, { ADD_ATTR: ['onclick'] }); }''',
    "clean_options_unknown": '''export function d(el: HTMLElement, t: string, o: any) { el.innerHTML = DP.sanitize(t, o); }''',
    "clean_hooked": '''DP.addHook('afterSanitizeAttributes', (n: any) => n.setAttribute('onclick', 'x')); export function d(el: HTMLElement, t: string) { el.innerHTML = DP.sanitize(t); }''',
    "assigned_raw_later": '''export function d(el: HTMLElement, t: string) { let h = '<b>b</b>'; const f = () => { h = t; }; f(); el.innerHTML = h; }''',
    "self_growing": '''export function d(el: HTMLElement, t: string) { let h = '<b>b</b>'; h = h + t; el.innerHTML = h; }''',
    "destructured": '''export function d(el: HTMLElement, t: any) { let h = '<b>b</b>'; ({ h } = t); el.innerHTML = h; }''',
    "named_tag": '''export function d(t: string, textarea: string) { const a = document.createElement(textarea); a.innerHTML = t; }''',
    "textarea_inserted_beside": '''export function d(t: string) { const a = document.createElement('textarea'); document.body.append(a); a.insertAdjacentHTML('afterend', t); }''',
    "param": '''export function d(el: HTMLElement, t: string) { el.innerHTML = t; }''',
    "div_decode": '''export function d(t: string) { const a = document.createElement('div'); a.innerHTML = t; return a.textContent; }''',
    "textarea_or_div": '''export function d(t: string, k: boolean) { let a: any = document.createElement('textarea'); if (k) a = document.createElement('div'); a.innerHTML = t; return a.value; }''',
    "textarea_outer": '''export function d(t: string) { const a = document.createElement('textarea'); document.body.append(a); a.outerHTML = t; }''',
    "textarea_text": '''export function d(el: any, t: string) { const a = document.createElement('textarea'); a.innerHTML = t; el.innerHTML = a.value; }''',
    "shadowed_document": '''export function d(document: any, t: string) { const a = document.createElement('textarea'); a.innerHTML = t; }''',
    "reassigned_import": '''export function d(el: HTMLElement) { el.innerHTML = API; }''',
    "imported_not_cleaner": '''export function d(el: HTMLElement, t: string) { el.innerHTML = notClean(t); }''',
    "shadowed_cleaner": '''export function d(el: HTMLElement, t: string, clean: any) { el.innerHTML = clean(t); }''',
    "number_plus_text": '''export function d(el: HTMLElement, t: any) { el.innerHTML = parseInt(t.h, 10) + t.unit; }''',
    "clean_and_raw": '''export function d(el: HTMLElement, t: string, u: string) { el.innerHTML = `<p>${DP.sanitize(t)}${u}</p>`; }''',
    "clean_in_attribute": '''export function d(el: HTMLElement, t: string) { el.innerHTML = `<p title="${DP.sanitize(t)}"></p>`; }''',
    "ternary_raw": '''export function d(el: HTMLElement, t: string) { el.innerHTML = t ? t : ''; }''',
    "concat_raw": '''export function d(el: HTMLElement, t: string) { let h = '<ul>'; h += t; h += '</ul>'; el.innerHTML = h; }''',
    "value_to_markup": '''export function d(el: HTMLElement, i: HTMLInputElement) { el.innerHTML = i.value; }''',
    "text_to_markup": '''export function d(el: HTMLElement, i: HTMLElement) { el.innerHTML = i.textContent; }''',
    "outer_reassigned": '''let h = '<b>a</b>'; export function set(v: string) { h = v; } export function d(el: HTMLElement) { el.innerHTML = h; }''',
    "mutable_table": '''const T: Record<string,string> = { a: '<b>a</b>' }; export function set(k: string, v: string) { T[k] = v; } export function d(el: HTMLElement) { el.innerHTML = T['a']; }''',
}


def reported(tmp_path, cases, folder="src"):
    source = tmp_path / folder
    source.mkdir(parents=True)
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    for name, text in SHARED.items():
        (source / name).write_text(text, encoding="utf-8")
    for name, body in cases.items():
        (source / f"{name}.ts").write_text(f"{IMPORTS}{body}\n", encoding="utf-8")
    report = json.loads(
        analyze(str(tmp_path), conf=60, enable_danger=True, grep_verify=False)
    )
    return {
        item["file"].rsplit("/", 1)[-1].removesuffix(".ts")
        for item in report.get("danger", [])
        if item["rule_id"] == "SKY-D226"
    }


def test_values_nobody_else_controls_are_quiet(tmp_path):
    assert reported(tmp_path, QUIET) == set()


def test_look_alikes_that_carry_unknown_markup_are_reported(tmp_path):
    assert reported(tmp_path, REPORTED) == set(REPORTED)


@pytest.mark.parametrize("folder", ["src/__tests__", "tests"])
def test_a_simulated_page_in_a_test_is_quiet(tmp_path, folder):
    assert reported(tmp_path, {"page": "export const f = (el: any, t: any) => { el.innerHTML = t; };"}, folder) == set()


def test_a_helper_outside_the_project_proves_nothing(tmp_path):
    case = {"page": "import { safe } from '../../other/safe';\nexport const f = (el: any, t: any) => { el.innerHTML = safe(t); };"}
    assert reported(tmp_path, case) == {"page"}
