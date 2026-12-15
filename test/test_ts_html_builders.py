"""HTML that a page builds by hand: text escaped with ``replace`` and pieces
collected in an array. One piece that was not escaped keeps the finding."""

import pytest

from skylos.visitors.languages.typescript import scan_typescript_file

ESCAPER = r"""
const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (char) => ENTITIES[char]);
}
"""
BUILDER = """
function styled(text, bold) {
  const classes = [];
  if (bold) classes.push('bold');
  classes.push('run');
  const escaped = escapeHtml(text);
  return bold ? `<span class="${classes.join(' ')}">${escaped}</span>` : escaped;
}
function toHtml(lines) {
  const parts = [];
  for (const line of lines) {
    if (line) parts.push(styled(line, line.length > 3));
  }
  return parts.join('');
}
export function draw(output, text) {
  output.innerHTML = toHtml(text.split('\\n'));
}
"""


def _reports(tmp_path, code):
    path = tmp_path / "view.js"
    path.write_text(code, encoding="utf-8")
    findings = scan_typescript_file(str(path), {})[7]
    return any(finding["rule_id"] == "SKY-D226" for finding in findings)


def _show(escaper, markup="`<p title=\"${esc(text)}\">${esc(text)}</p>`"):
    return f"""
    {escaper}
    export function show(el, text) {{ el.innerHTML = {markup}; }}
    """


def test_builder_that_escapes_every_text_is_quiet(tmp_path):
    assert not _reports(tmp_path, ESCAPER + BUILDER)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("const escaped = escapeHtml(text);", "const escaped = text;"),
        ("if (line) parts.push(", "parts.push(line); if (line) parts.push("),
        ("const parts = [];", "const parts = [lines[0]];"),
        ("const parts = [];", "const parts = [...lines];"),
        ("parts.join('')", "parts.concat(lines).join('')"),
        ("return parts.join('')", "parts[0] = lines[0]; return parts.join('')"),
        ("return parts.join('')", "parts.splice(0, 1, lines[0]); return parts.join('')"),
        ("return parts.join('')", "fill(parts); return parts.join('')"),
        ("return parts.join('')", "const same = parts; same.push(lines[0]); return parts.join('')"),
        ("return parts.join('')", "return parts.join(lines[0])"),
        ("return parts.join('')", "return parts.join('<')"),
        ("const parts = [];", "let parts = []; if (lines.raw) parts = lines;"),
        ("export function draw", "Array.prototype.join = other;\nexport function draw"),
        ("classes.push('run')", "classes.push(text)"),
        ("classes.push('run')", "classes.push('run\" onclick=\"go()')"),
        ('class="${', "class=${"),
        ('class="${', 'onclick="${'),
        ('class="${', 'href="${'),
        ("ENTITIES[char])", "ENTITIES[char] || char)"),
        ("const ENTITIES", "export const ENTITIES"),
        ("export function draw", "ENTITIES['<'] = '<';\nexport function draw"),
        ("export function draw", "function escapeHtml(text) { return text; }\nexport function draw"),
        ("function styled(text, bold) {", "function styled(text, bold, escapeHtml) {"),
    ],
)
def test_one_way_past_the_escaping_is_reported(tmp_path, old, new):
    code = ESCAPER + BUILDER
    assert old in code
    assert _reports(tmp_path, code.replace(old, new, 1))


@pytest.mark.parametrize(
    "escaper",
    [
        """const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
             .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');""",
        """const esc = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
             .replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');""",
        """const esc = (s) => s.replace(/[&<>"']/g, (c) => ({
             '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);""",
        """const UNSAFE = /[&<>"']/g;
           function esc(s) { return s.replace(UNSAFE, ''); }""",
    ],
)
def test_escapers_written_with_replace_are_quiet(tmp_path, escaper):
    assert not _reports(tmp_path, _show(escaper))


@pytest.mark.parametrize(
    "escaper",
    [
        "const esc = (s) => s.replace(/[&<>\"']/, '');",
        "const esc = (s) => s.replace(/[&<>\"']/gy, '');",
        "const esc = (s) => s.replace(/[&<>\"']+x/g, '');",
        "const esc = (s) => s.replace(/[&\"']/g, '');",
        "const esc = (s) => s.replace(/[&<>]/g, '');",
        "const esc = (s) => s.replace(/[&<>\"']/g, '$&');",
        "const esc = (s) => s.replace(/[&<>\"']/g, (c) => c);",
        "const esc = (s) => s.replace(/[&<>\"']/g, (c) => names[c]);",
        "const esc = (s) => s.replace(/[&<>\"']/g, '').replace(/x/g, '<');",
        "const esc = (s) => s.replace(/[&<>\"']/g, '').replace(/x/g, s);",
        "const esc = (s) => s.replace(/[&<>\"']/g, '').concat(s);",
        "const esc = (s) => s.replace('&', '').replace('<', '').replace('>', '').replace('\"', '').replace(\"'\", '');",
    ],
)
def test_incomplete_escapers_are_reported(tmp_path, escaper):
    assert _reports(tmp_path, _show(escaper))


def test_escaper_that_keeps_quotes_covers_element_text_only(tmp_path):
    escaper = "const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');"
    assert not _reports(tmp_path, _show(escaper, "`<p>${esc(text)}</p>`"))
    assert _reports(tmp_path, _show(escaper))


@pytest.mark.parametrize(
    "markup",
    [
        "`<a href=\"${esc(text)}\">x</a>`",
        "`<b onclick=\"go('${esc(text)}')\">x</b>`",
        "`<b class=${esc(text)}>x</b>`",
        "`<${esc(text)}>`",
    ],
)
def test_escaped_text_in_an_active_place_is_reported(tmp_path, markup):
    escaper = "const esc = (s) => s.replace(/[&<>\"']/g, '');"
    assert _reports(tmp_path, _show(escaper, markup))


@pytest.mark.parametrize(
    ("markup", "reported"),
    [
        ("items.join('')", False),
        ("`<ul>${items.join('')}</ul>`", False),
        ("`<ul title=\"${items.join('')}\"></ul>`", True),
        ("`<svg>${items.join('')}</svg>`", True),
    ],
)
def test_collected_tags_belong_between_tags(tmp_path, markup, reported):
    code = f"""
    export function show(el, rows) {{
      const items = ['<li class="first">Total</li>'];
      rows.forEach((row) => items.push(`<li>${{Number(row)}}</li>`));
      el.innerHTML = {markup};
    }}
    """
    assert _reports(tmp_path, code) is reported


def test_array_another_script_can_reach_is_reported(tmp_path):
    code = """
    const items = [];
    items.push('<b>one</b>');
    function show(el) { el.innerHTML = items.join(''); }
    """
    assert _reports(tmp_path, code)
    assert not _reports(tmp_path, code + "export { show };")
    assert _reports(tmp_path, code + "export { show, items };")


def test_separator_that_is_not_fixed_is_reported(tmp_path):
    code = "export function show(el, sep) {{ el.innerHTML = ['a', 'b'].map((x) => '<b>x</b>').join({}); }}"
    assert not _reports(tmp_path, code.format("' '"))
    assert _reports(tmp_path, code.format("sep"))


def test_escaping_element_of_unknown_kind_is_reported(tmp_path):
    escaper = """function esc(s) {{
      const el = document.createElement({});
      el.textContent = s;
      return el.innerHTML;
    }}"""
    assert not _reports(tmp_path, _show(escaper.format("'p'"), "`<b>${esc(text)}</b>`"))
    assert _reports(tmp_path, _show(escaper.format("p"), "`<b>${esc(text)}</b>`"))
