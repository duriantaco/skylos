"""SKY-D226 for markup joined from built-in arrays and for serialized JSON.

``Object.entries(o).map(cb).join('')`` uses the built-in ``map`` and
``join``, so the result is the callback's markup repeated; a callback body
may declare ``const`` names before it returns. ``JSON.stringify(v)`` with
every ``<`` replaced cannot open or close an element. Each quiet shape sits
next to a variant that must stay reported.
"""

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.languages.typescript import scan_typescript_file

ESCAPE = (
    "function escapeHtml(s) {\n"
    "  return String(s).replace(/[&<>\"']/g, (c) => ({ '&': '&amp;', '<': '&lt;',"
    " '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c]));\n"
    "}\n"
)


def _lines(tmp_path, name: str, code: str) -> list[int]:
    write_text_no_symlink(tmp_path / "package.json", "{}\n", encoding="utf-8")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, code, encoding="utf-8")
    return sorted(
        finding["line"]
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] == "SKY-D226"
    )


@pytest.mark.parametrize(
    "body",
    [
        (
            "  el.innerHTML = Object.entries(o).map(([k, v]) =>"
            " `<li>${escapeHtml(k)}: ${escapeHtml(v)}</li>`).join('');\n"
        ),
        (
            "  el.innerHTML = Object.keys(o).filter(Boolean).map((k) =>"
            " `<li>${escapeHtml(k)}</li>`).join('');\n"
        ),
        (
            "  el.innerHTML = Object.entries(o).map(([k, v]) => {\n"
            "    const label = LABELS[k] ?? k;\n"
            "    const badge = v ? '<b>on</b>' : '<i>off</i>';\n"
            "    return `<li>${escapeHtml(label)} ${badge}</li>`;\n"
            "  }).join('');\n"
        ),
    ],
    ids=["entries", "keys_filtered", "consts_before_return"],
)
def test_markup_from_built_in_array_is_quiet(tmp_path, body):
    code = (
        ESCAPE
        + "const LABELS = { a: 'A' };\n"
        + "export function render(el, o) {\n"
        + body
        + "}\n"
    )
    assert _lines(tmp_path, "web/app.js", code) == []


@pytest.mark.parametrize(
    "prelude, body",
    [
        (
            "",
            "  el.innerHTML = Object.entries(o).map(([k, v]) => `<li>${v}</li>`).join('');\n",
        ),
        (
            "",
            (
                "  el.innerHTML = Object.keys(o).map((k) => {\n"
                "    const raw = o[k];\n    return `<li>${raw}</li>`;\n  }).join('');\n"
            ),
        ),
        (
            "",
            (
                "  el.innerHTML = Object.values(o).map((v) => {\n"
                "    let t = escapeHtml(v);\n    t = v;\n    return `<li>${t}</li>`;\n"
                "  }).join('');\n"
            ),
        ),
        (
            "",
            "  el.innerHTML = items.map((v) => `<li>${escapeHtml(v)}</li>`).join('');\n",
        ),
        (
            "Object.entries = (o) => ({ map: () => ({ join: () => o.html }) });\n",
            (
                "  el.innerHTML = Object.entries(o).map(([k]) => `<li>${escapeHtml(k)}</li>`)"
                ".join('');\n"
            ),
        ),
        (
            "Object.defineProperty(Object, 'keys', { value: (o) => o.list });\n",
            (
                "  el.innerHTML = Object.keys(o).map((k) => `<li>${escapeHtml(k)}</li>`)"
                ".join('');\n"
            ),
        ),
        (
            "",
            (
                "  el.innerHTML = Object.keys(o).map((k) => `<a title=${escapeHtml(k)}>x</a>`)"
                ".join('');\n"
            ),
        ),
    ],
    ids=[
        "raw_value",
        "raw_value_through_const",
        "let_rewritten",
        "unknown_receiver",
        "entries_replaced",
        "keys_redefined",
        "unquoted_attribute",
    ],
)
def test_unproven_markup_from_array_is_reported(tmp_path, prelude, body):
    code = ESCAPE + prelude + "export function render(el, o, items) {\n" + body + "}\n"
    assert len(_lines(tmp_path, "web/app.js", code)) == 1


@pytest.mark.parametrize(
    "value",
    [
        'JSON.stringify(data).replace(/</g, "\\\\u003c")',
        'JSON.stringify(data).replaceAll("<", "\\\\u003c")',
        '`window.__DATA__ = ${JSON.stringify(data).replace(/</g, "\\\\u003c")}`',
    ],
    ids=["regex", "replace_all", "script_assignment"],
)
def test_serialized_json_without_angle_brackets_is_quiet(tmp_path, value):
    code = (
        "export function Head({ data }: { data: object }) {\n"
        '  return <script type="application/ld+json"'
        " dangerouslySetInnerHTML={{ __html: " + value + " }} />;\n"
        "}\n"
    )
    assert _lines(tmp_path, "app/layout.tsx", code) == []


@pytest.mark.parametrize(
    "value",
    [
        "JSON.stringify(data)",
        'JSON.stringify(data).replace(/>/g, "\\\\u003e")',
        'JSON.stringify(data).replace(/</g, "<b>")',
        'JSON.stringify(data).replace("<", "\\\\u003c")',
        'text.replace(/</g, "\\\\u003c")',
        "`<p title='${JSON.stringify(data).replace(/</g, \"\\\\u003c\")}'>x</p>`",
    ],
    ids=[
        "not_replaced",
        "other_character",
        "markup_written_back",
        "only_first_replaced",
        "not_json",
        "inside_attribute",
    ],
)
def test_json_that_can_still_hold_markup_is_reported(tmp_path, value):
    code = (
        "export function Head({ data, text }: { data: object; text: string }) {\n"
        "  return <script dangerouslySetInnerHTML={{ __html: " + value + " }} />;\n"
        "}\n"
    )
    assert _lines(tmp_path, "app/layout.tsx", code) == [2]
