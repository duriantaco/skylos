"""Dangerous calls of PHP, Laravel and Symfony that need more than a name.

Each one is reported only when the code shows which class is meant and that
request data decides the dangerous part.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from . import _vocabulary as vocabulary
from ._facts import State, Syntax

_SYMFONY = "symfony\\component\\httpfoundation\\"
_FACADES = "illuminate\\support\\facades\\"
_HTML_RESPONSES = {f"{_SYMFONY}response", "illuminate\\http\\response"}
_FILE_RESPONSE = f"{_SYMFONY}binaryfileresponse"
_REDIRECT_RESPONSES = {
    f"{_SYMFONY}redirectresponse",
    "illuminate\\http\\redirectresponse",
}
_SHELL_FACTORIES = {
    ("symfony\\component\\process\\process", "fromshellcommandline"),
    (f"{_FACADES}process", "run"),
    (f"{_FACADES}process", "start"),
}
_REDIRECT_FACTORIES = {(f"{_FACADES}redirect", "to"), (f"{_FACADES}redirect", "away")}
_DOWNLOADS = {"download", "file"}
_DESTINATIONS = {"copy", "rename", "move_uploaded_file"}
_XML_FUNCTIONS = {"simplexml_load_string": 2, "simplexml_load_file": 2}
_XML_METHODS = {"loadxml"}
_WHOLE_REQUEST = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE)|\$\w+->(?:all|post|query)\(\)"
)
_KEEPS_VARIABLES = re.compile(r"EXTR_(?:SKIP|PREFIX_ALL|PREFIX_INVALID)")
_LOCATION = re.compile(r"\s*(?:Location|Refresh)\s*:\s*(?:\d+\s*;\s*url\s*=\s*)?", re.I)
_OTHER_CONTENT = re.compile(r"content-?type|application/|text/(?!html)", re.I)
_LOOKS_AT_UPLOAD = re.compile(
    r"pathinfo|getimagesize|exif_imagetype|finfo|mime|explode|strrchr|preg_|in_array"
    r"|\[['\"]type['\"]\]|extension|allow|valid|check|filter",
    re.I,
)


@dataclass(frozen=True)
class Readers:
    """What the scan of the surrounding file can tell."""

    text: Callable
    static_call: Callable
    created_class: Callable
    scope: Callable
    parts: Callable
    is_tainted: Callable
    is_tainted_html: Callable
    is_open_address: Callable
    report: Callable


class FrameworkSinks:
    def __init__(self, syntax: Syntax, readers: Readers) -> None:
        self.syntax = syntax
        self.read = readers
        self.functions = {
            **dict.fromkeys(_DESTINATIONS, self._moved),
            **dict.fromkeys(_XML_FUNCTIONS, self._parsed),
            "header": self._header,
            "redirect": self._sent_away,
            "wp_redirect": self._sent_away,
            "extract": self._extract,
            "response": self._response_text,
        }
        self.kinds = {
            "function_call_expression": self._function,
            "member_call_expression": self._method,
            "scoped_call_expression": self._static,
            "object_creation_expression": self._created,
        }

    def check(self, node, arguments: list, state: State) -> None:
        check = self.kinds.get(node.type)
        if check is not None and arguments:
            check(node, arguments, state)

    def _static(self, node, arguments: list, state: State) -> None:
        called = self.read.static_call(node)
        if called in _SHELL_FACTORIES:
            self._command(node, arguments[0], state)
        elif called in _REDIRECT_FACTORIES:
            self._sent_away(node, arguments, state)
        elif called == (f"{_FACADES}response", "download"):
            self._path(node, arguments[0], state)

    def _function(self, node, arguments: list, state: State) -> None:
        check = self.functions.get(self.syntax.function(node))
        if check is not None:
            check(node, arguments, state)

    def _moved(self, node, arguments: list, state: State) -> None:
        if len(arguments) < 2:
            return
        if self.read.is_tainted(arguments[1], state, "upload"):
            self._upload(node, self.syntax.function(node))
        else:
            self._path(node, arguments[1], state)

    def _parsed(self, node, arguments: list, state: State) -> None:
        options = _XML_FUNCTIONS[self.syntax.function(node)]
        self._entities(node, arguments, options, state)

    def _sent_away(self, node, arguments: list, state: State) -> None:
        self._redirect(node, self.read.parts(arguments[0]), state)

    def _response_text(self, node, arguments: list, state: State) -> None:
        parts = self.read.parts(arguments[0])
        if any(part[0] == "text" and "<" in part[1] for part in parts):
            self._html(node, arguments, state)

    def _method(self, node, arguments: list, state: State) -> None:
        method = self.syntax.plain(node.child_by_field_name("name"))
        owner = self.syntax.unwrap(node.child_by_field_name("object"))
        factory = self.syntax.function(owner)
        if factory and not self.syntax.arguments(owner):
            if factory == "response" and method in _DOWNLOADS:
                self._path(node, arguments[0], state)
            elif factory == "redirect" and method in {"to", "away"}:
                self._sent_away(node, arguments, state)
        elif method in _XML_METHODS:
            self._entities(node, arguments, 1, state)

    def _created(self, node, arguments: list, state: State) -> None:
        name = self.read.created_class(node)
        if name in _HTML_RESPONSES:
            self._html(node, arguments, state)
        elif name == _FILE_RESPONSE:
            self._path(node, arguments[0], state)
        elif name in _REDIRECT_RESPONSES:
            self._sent_away(node, arguments, state)
        elif name == "simplexmlelement":
            self._entities(node, arguments, 1, state)

    def _path(self, node, path, state: State) -> None:
        if all(self.read.is_tainted(path, state, use) for use in ("path", "file")):
            self.read.report(
                "SKY-D215",
                "Request-controlled path reaches a filesystem sink without path "
                "validation.",
                node,
            )

    def _upload(self, node, function: str) -> None:
        """PHP removes folders from the client's name, but not its extension."""
        around = self.read.text(self.read.scope(node))
        if function == "move_uploaded_file" and not _LOOKS_AT_UPLOAD.search(around):
            self.read.report(
                "SKY-D215",
                "The uploaded file keeps the name the client chose, so a .php file can "
                "be stored and run. Generate the name and allow a fixed list of "
                "extensions.",
                node,
            )

    def _command(self, node, command, state: State) -> None:
        if self.syntax.unwrap(command).type == "array_creation_expression":
            return
        if self.read.is_tainted(command, state, "shell_command"):
            self.read.report(
                "SKY-D212",
                "Command injection: request data is part of a shell command line. Pass "
                "the program and its arguments as a list: new Process([...]).",
                node,
            )

    def _entities(self, node, arguments: list, position: int, state: State) -> None:
        if len(arguments) <= position:
            return
        options = self.read.text(arguments[position])
        if "LIBXML_NOENT" in options and self.read.is_tainted(
            arguments[0], state, "raw"
        ):
            if "libxml_disable_entity_loader" in self.read.text(self.read.scope(node)):
                return
            self.read.report(
                "SKY-D236",
                "XXE: LIBXML_NOENT makes the parser load external entities, and the XML "
                "is request data. Parse it without LIBXML_NOENT.",
                node,
            )

    def _html(self, node, arguments: list, state: State) -> None:
        if len(arguments) > 2 or not self.read.is_tainted_html(arguments[0], state):
            return
        if not _OTHER_CONTENT.search(self.read.text(self.read.scope(node))):
            self.read.report(
                "SKY-D228",
                "XSS: request data is sent as an HTML response without escaping. Render "
                "a template or use htmlspecialchars().",
                node,
            )

    def _header(self, node, arguments: list, state: State) -> None:
        parts = self.read.parts(arguments[0])
        if not parts or parts[0][0] != "text":
            return
        location = _LOCATION.match(parts[0][1])
        if location is not None:
            rest = parts[0][1][location.end() :]
            self._redirect(node, [("text", rest), *parts[1:]], state)

    def _redirect(self, node, parts: list, state: State) -> None:
        if self.read.is_open_address(parts, state, "redirect"):
            self.read.report(
                "SKY-D230",
                "Open redirect: request data decides which site the browser is sent to. "
                "Redirect to a fixed list of targets or to a path on this site.",
                node,
            )

    def _extract(self, node, arguments: list, state: State) -> None:
        source = self.syntax.key(arguments[0])
        flags = self.read.text(arguments[1]) if len(arguments) > 1 else ""
        if _WHOLE_REQUEST.fullmatch(source) and not _KEEPS_VARIABLES.search(flags):
            self.read.report(
                "SKY-D234",
                "extract() lets the request create and overwrite any variable here. Read "
                "the expected fields by name.",
                node,
            )


def is_source_for(context: str, key: str) -> bool:
    """Whether a request value can do harm in a use that only some values fit."""
    is_upload = key.startswith("$_FILES") or "->getClient" in key
    if context == "upload":
        return is_upload
    if context == "file":
        return not is_upload
    if context == "redirect":
        # Another site has to be able to choose the value for a visitor.
        is_own = key.startswith(("$_SERVER", "$_COOKIE"))
        return not (is_upload or is_own or vocabulary.OWN_ADDRESS.search(key))
    return True
