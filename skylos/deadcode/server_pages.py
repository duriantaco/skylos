"""Scripts and JavaScript functions that a page built on a server uses.

PHP, ERB, JSP, Razor and other templates put a page together from a layout and
its parts, so the file that calls a function is seldom the file that loads the
script. A plain HTML file is one whole page: ``browser_refs`` judges it alone,
because it knows the order in which the scripts of one page run."""

from __future__ import annotations

import re
from collections.abc import Iterator

PAGE_SUFFIXES = frozenset(
    {".ascx", ".aspx", ".cshtml", ".eex", ".erb", ".ftl", ".ftlh", ".gohtml",
     ".haml", ".heex", ".jsp", ".jspf", ".jspx", ".latte", ".leex", ".master",
     ".mustache", ".php", ".phtml", ".pug", ".razor", ".slim", ".tag", ".tmpl",
     ".tpl", ".twig", ".vm"}
)  # fmt: skip

_COMMENT_RE = re.compile(
    r"<!--(?!\[if[^\]>]*\]>)[\s\S]*?-->|<%--[\s\S]*?--%>|<%#[\s\S]*?%>|\{\{!?--[\s\S]*?--\}\}"
    r"|\{#[\s\S]*?#\}|@\*[\s\S]*?\*@"
    r"|\{%-?\s*comment\b[^%]*%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}"
)
# The text that the server replaces before it sends the page.
_OUTPUT_RE = re.compile(
    r"<\?=[\s\S]*?\?>|<%[=-][\s\S]*?%>|\{\{[\s\S]*?\}\}|\{!![\s\S]*?!!\}"
    r"|\[\[[\s\S]*?\]\]|\[\([\s\S]*?\)\]|#\{[^}\n]*\}"
)
_STATEMENT_RE = re.compile(r"<\?[\s\S]*?\?>|<%[\s\S]*?%>|\{%[\s\S]*?%\}")
_COMPOSED_RE = re.compile(
    r"\{%-?\s*(?:extends|block|include|embed|import|from|load|if|for)\b|\{\{|\{!!"
    r"|\bth:[a-z]|\blayout:[a-z]|<\?(?:php|=)|<%"
)
_SCRIPT_RE = re.compile(r"<script(?=[\s>])", re.IGNORECASE)
_SCRIPT_END_RE = re.compile(r"</script", re.IGNORECASE)
_TAG_STOP_RE = re.compile(r">|<\?|<%|\{\{|<[a-z]+:")
_STOP_ENDS = {"<?": "?>", "<%": "%>", "{{": "}}"}
_SOURCE_ATTRIBUTE_RE = re.compile(r"(?:^|[\s:])src\s*=", re.IGNORECASE)
_TEMPLATE_VALUE_RE = re.compile(rf"{_OUTPUT_RE.pattern}|{_STATEMENT_RE.pattern}|<[a-z]+:[^>]*>")
_ATTRIBUTE_RE = re.compile(
    r"""(?:^|\s)(?P<name>[\w:.-]+)\s*=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s'"]+))"""
)
_TYPE_ATTRIBUTE_RE = re.compile(r"""(?:^|\s)type\s*=\s*["']?([^"'\s>]+)""", re.IGNORECASE)
_SCRIPT_PATH_RE = re.compile(r"[\w@~+.\-/]+\.(?:[cm]?[jt]s|[jt]sx)(?![\w./-])")
_QUOTED_RE = re.compile(r"""(["'])([^"'\n]*)\1""")
# ``onclick: "go()"`` and ``"onclick" => "go()"`` of HAML, Slim and Rails.
_EVENT_OPTION_RE = re.compile(
    r"""\bon[a-z]+["']?\s*(?:=>|:|=)\s*(?:"(?P<double>[^"\n]*)"|'(?P<single>[^'\n]*)')"""
)
# Alpine and htmx run the text of these attributes as JavaScript.
_CODE_ATTRIBUTE_RE = re.compile(
    r"""(?<![\w$])(?:x-(?:data|init|effect|show|if|for|text|html|bind|model|on)"""
    r"""[\w:.\-]*|@[a-z][\w:.\-]*|(?:data-)?hx-on[\w:.\-]*)\s*=\s*"""
    r"""(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)')"""
)
_SCRIPT_LINK_RE = re.compile(
    r"""(?P<quote>["'])\s*javascript:(?P<code>.*?)(?P=quote)""", re.IGNORECASE
)
# Template functions that write a script tag, by whether a name may leave out
# its extension.
_LOADER_RE = re.compile(
    r"(?<![\w$])(?:(?P<bare>javascript_include_tag|javascript_pack_tag"
    r"|append_javascript_pack_tag|vite_javascript_tag|vite_typescript_tag"
    r"|vite_react_tag|encore_entry_script_tags)"
    r"|vite|mix|wp_enqueue_script|wp_register_script|wp_register_script_module"
    r"|wp_enqueue_script_module|registerJsFile|addJs|addScript|add_js|ScriptBundle)"
    r"(?![\w$])"
)
_MAX_TAG = 2_000
_MAX_ARGUMENTS = 1_000
_INDENTED_SCRIPT_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?::javascript|javascript:|script(?:\([^)\n]*\))?\.)[ \t]*$",
    re.MULTILINE,
)
_INERT_TYPES = re.compile(r"json|template|html|x-handlebars|x-tmpl|text/x-", re.IGNORECASE)


def without_comments(source: str) -> str:
    return _COMMENT_RE.sub("", source)


def is_composed(source: str) -> bool:
    """The file holds template code, so it need not be a whole page."""
    return _COMPOSED_RE.search(source) is not None


def script_tags(source: str) -> Iterator[tuple[str, str]]:
    """The attributes and the body of every script tag."""
    for start in _SCRIPT_RE.finditer(source):
        end = _tag_end(source, start.end())
        if end is None:
            continue
        closing = _SCRIPT_END_RE.search(source, end)
        body = source[end + 1 : closing.start()] if closing else ""
        yield source[start.end() : end], body


def _tag_end(source: str, position: int) -> int | None:
    limit = position + _MAX_TAG
    while stop := _TAG_STOP_RE.search(source, position, limit):
        if stop.group() == ">":
            return stop.start()
        end = source.find(_STOP_ENDS.get(stop.group(), ">"), stop.end(), limit)
        if end < 0:
            return None
        position = end + len(_STOP_ENDS.get(stop.group(), ">"))
    return None


def script_paths(source: str) -> Iterator[tuple[str, bool]]:
    """The script files that the page names, and whether the name may leave
    out its extension."""
    for attributes, _ in script_tags(source):
        yield from ((path, False) for path in _source_paths(attributes))
    for loader in _LOADER_RE.finditer(source):
        for _, text in _QUOTED_RE.findall(_arguments(source, loader.end())):
            if _SCRIPT_PATH_RE.fullmatch(text) or loader.group("bare"):
                yield text, True


def _source_paths(attributes: str) -> Iterator[str]:
    """Hide quotes inside server expressions while locating src in the original tag."""
    masked = _TEMPLATE_VALUE_RE.sub(lambda m: "_" * len(m[0]), attributes)
    for attribute in _ATTRIBUTE_RE.finditer(masked):
        if attribute["name"].lower().split(":")[-1] != "src":
            continue
        start, end = attribute.span(attribute.lastgroup)
        value = re.split(r"[?#]", masked[start:end], maxsplit=1)[0]
        if len(value.split()) == 1:
            yield from _SCRIPT_PATH_RE.findall(attributes[start : start + len(value)])


def _arguments(source: str, start: int) -> str:
    """The arguments of a call, with parentheses or up to the line end."""
    text = source[start : start + _MAX_ARGUMENTS]
    if not text.lstrip(" \t").startswith("("):
        return re.split(r"\n|%>|\?>|\}\}", text, maxsplit=1)[0]
    depth = 0
    for position, character in enumerate(text):
        depth += (character == "(") - (character == ")")
        if character == ")" and depth == 0:
            return text[:position]
    return text


def attribute_code(source: str) -> Iterator[str]:
    """JavaScript in attributes that HTML itself does not define as events."""
    for pattern in (_EVENT_OPTION_RE, _CODE_ATTRIBUTE_RE):
        for match in pattern.finditer(source):
            yield match.group("double") or match.group("single") or ""
    for match in _SCRIPT_LINK_RE.finditer(source):
        yield match.group("code")


def inline_code(source: str) -> Iterator[str]:
    """The JavaScript between script tags, without the code of the server."""
    for attributes, body in script_tags(source):
        kind = _TYPE_ATTRIBUTE_RE.search(attributes)
        is_inert = kind is not None and _INERT_TYPES.search(kind.group(1))
        if body.strip() and not is_inert and not _SOURCE_ATTRIBUTE_RE.search(attributes):
            yield as_javascript(body)
    for start in _INDENTED_SCRIPT_RE.finditer(source):
        yield as_javascript(_indented_body(source, start))


def _indented_body(source: str, start: re.Match) -> str:
    indent = len(start.group("indent").expandtabs())
    lines = []
    for line in source[start.end() :].lstrip("\n").splitlines():
        if line.strip() and len(line.expandtabs()) - len(line.expandtabs().lstrip()) <= indent:
            break
        lines.append(line)
    return "\n".join(lines)


def as_javascript(text: str) -> str:
    return _STATEMENT_RE.sub(" ", _OUTPUT_RE.sub("0", text))
