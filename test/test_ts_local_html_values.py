"""SKY-D226 follows function-local variables whose every write is in view:
number-only counters, lookups into local literal tables, and markup built up
with ``html += ...`` from complete, inert pieces. Any write, binding or piece
that is not proven keeps the finding."""

import pytest

from test.test_typescript_expanded import _scan_ts_file

ESC = 'function esc(s){var d=document.createElement("div");d.textContent=s;return d.innerHTML}\n'


def _xss_count(tmp_path, code, filename="app.js"):
    """SKY-D226 findings on the last line, where the built value is used."""
    _, _, _, danger = _scan_ts_file(tmp_path, filename, code)
    last = code.count("\n") + 1
    return sum(1 for f in danger if f["rule_id"] == "SKY-D226" and f["line"] == last)


ROUNDS = """function other(){ var html = 'x'; var i = 'y'; var labels = 'z'; return html + i + labels; }
function render(max, selected){
  var labels = {1: 'one (fast)', 2: 'two', 3: 'three'};
  var html = '';
  for (var i = 1; i <= max; i++) {
    html += '<option value="' + i + '" ' + (i === selected ? 'selected' : '') + '>' + (labels[i] || i + ' rounds') + '</option>';
  }
%s
  select.innerHTML = html; }"""

LOGS = (
    ESC
    + """function show(logs){
  var html = '<div class="log-list">';
  logs.forEach(function(item){
    html += '<div class="log-item"><span>' + esc(item.title) + '</span>';
    html += '<span class="pill">' + esc(item.done || 0) + '/' + esc(item.total || 0) + '</span></div>';
  });
  html = html + '</div>';
  box.innerHTML = '<section>' + html + '</section>'; }"""
)


@pytest.mark.parametrize(
    "code",
    [
        ROUNDS % "",
        LOGS,
        (
            "function a(){ var cell = 'x'; return cell; }\n"
            "function b(n){ var cell = '<td>' + (n * 1).toFixed(1) + '</td>'; row.innerHTML = cell; }"
        ),
        (
            "function a(){ var total = 'x'; return total; }\n"
            "function b(xs){ var total = 0; for (const x of xs) { total += parseInt(x.n); }"
            " out.innerHTML = '<b>' + total + '</b>'; }"
        ),
        (
            "function a(){ var names = 1; return names; }\n"
            "function b(k){ var names = ['<b>A</b>', 'B']; var n = Number(k); out.innerHTML = names[n] || '-'; }"
        ),
        (
            "function a(){ let rows = 1; return rows; }\n"
            "function b(items){ let rows = ''; for (let j = 0; j < items.length; j++) { rows += `<li>${j + 1}</li>`; }"
            " list.insertAdjacentHTML('beforeend', `<ul>${rows}</ul>`); }"
        ),
    ],
    ids=[
        "loop-counter-and-label-table",
        "escaped-text-accumulated-in-callback",
        "single-write-local",
        "numeric-running-total",
        "array-table-with-number-key",
        "let-accumulator-in-template",
    ],
)
def test_proven_local_values_are_quiet(tmp_path, code):
    assert _xss_count(tmp_path, code) == 0


@pytest.mark.parametrize(
    "code",
    [
        ROUNDS % "  html += '<li>' + location.hash + '</li>';",
        ROUNDS % "  labels[2] = location.hash;",
        ROUNDS % "  fill(labels);",
        ROUNDS % "  delete labels[1];",
        ROUNDS % "  i = location.hash;",
        ROUNDS % "  i += location.hash;",
        ROUNDS % "  [html] = [location.hash];",
        ROUNDS % "  html = location.hash;",
        ROUNDS
        % "  html += '<a title=\"'; html += esc(location.hash); html += '\">x</a>';",
        ROUNDS % "  html += '<style>'; html += esc(location.hash);",
        ROUNDS % "  html += '<!--';",
        ROUNDS % "  html += '<img src=x onerror=alert(1)>';",
        ROUNDS
        % "  html += '<b onclick=\"go(\\'' + esc(location.hash) + '\\')\">x</b>';",
        ROUNDS % "  [1].forEach(function(html){ html += location.hash; });",
        ROUNDS % "  eval(location.hash);",
        ESC + ROUNDS.replace("labels[i]", "labels[location.hash]") % "",
        ESC
        + ROUNDS.replace("var labels = {1:", "var labels = {__proto__: proto, 1:") % "",
        ESC + ROUNDS.replace("var labels = {1:", "var labels = {...extra, 1:") % "",
        (
            "function f(o){ var html = ''; for (var k in o) { html += '<li>' + k + '</li>'; }"
            " list.innerHTML = html; }"
        ),
        (
            "var html = '';\nfunction add(){ html += '<li>ok</li>'; }\nlist.innerHTML = html;"
        ),
        ("function f(name){ el.innerHTML = '<b>' + (name || '-') + '</b>'; }"),
        (
            "function f(xs){ var n = 0; xs.forEach(function(x){ n += x.label; }); out.innerHTML = '<b>' + n + '</b>'; }"
        ),
        (
            "function f(o){ var html = ''; ({html} = o); html += '<b>x</b>'; list.innerHTML = html; }"
        ),
        ROUNDS.replace(
            "select.innerHTML = html;",
            "select.innerHTML = '<p title=\"' + html + '\">x</p>';",
        )
        % "",
        (
            "function f(){ var html = '<b>ok</b>'; later = function(v){ html += v; }; list.innerHTML = html; }"
        ),
    ],
    ids=[
        "unescaped-piece",
        "table-written",
        "table-escapes",
        "table-key-deleted",
        "counter-gets-string",
        "counter-appends-string",
        "destructuring-write",
        "plain-reassignment",
        "escaped-text-split-into-quoted-attribute",
        "raw-text-element-left-open",
        "comment-left-open",
        "literal-handler-piece",
        "escaped-text-in-handler",
        "shadowed-in-callback",
        "eval-in-file",
        "non-number-table-key",
        "proto-key",
        "spread-table",
        "for-in-key",
        "global-accumulator",
        "unknown-or-operand",
        "counter-from-callback-string",
        "shorthand-destructuring-write",
        "fragment-in-attribute",
        "written-by-escaping-closure",
    ],
)
def test_unproven_local_values_are_reported(tmp_path, code):
    assert _xss_count(tmp_path, code) == 1


@pytest.mark.parametrize(
    "change",
    [
        "update({labels});",
        "(labels[2]) = incoming;",
    ],
)
def test_local_table_changes_stay_reported(tmp_path, change):
    code = (
        "function unused() { const labels = 0; }\n"
        "function render(incoming) {\n"
        "  const labels = {1: 'one', 2: 'two'};\n"
        f"  {change}\n"
        "  out.innerHTML = labels[Number(2)]; }"
    )
    assert _xss_count(tmp_path, code) == 1
