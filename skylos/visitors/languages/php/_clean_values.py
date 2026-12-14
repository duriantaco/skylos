"""PHP calls whose result does not carry the request data they were given."""

from __future__ import annotations

from collections.abc import Callable

from . import _vocabulary as vocabulary
from ._callbacks import Callbacks
from ._facts import URL_PARTS, State, Syntax
from ._patterns import strip_clears

_DATE_CLASSES = frozenset(
    {
        "datetime",
        "datetimeimmutable",
        "datetimezone",
        "dateinterval",
        "carbon",
        "carbonimmutable",
    }
)
_DATE_FACTORIES = frozenset(
    {"parse", "createfromformat", "createfromtimestamp", "createfrominterface"}
)
_NAME_PARTS = frozenset(
    {"pathinfo_filename", "pathinfo_basename", "pathinfo_extension"}
)
_URL_PARTS_WITHOUT_HOST = frozenset(
    {"php_url_path", "php_url_query", "php_url_fragment", "php_url_port"}
)
_NUMBER_TYPES = frozenset({"int", "integer", "float", "double", "bool", "boolean"})
_RENDERERS = frozenset({"render", "renderview", "renderblock", "view", "fetch"})
_HTML_CONTEXTS = frozenset({"html", "attribute", "url"})
# Reported only when the request text itself is seen to get there.
_NARROW_CONTEXTS = frozenset({"redirect", "upload", "file"})
_ARITHMETIC = frozenset({"-", "*", "/", "%", "**"})


class CleanValues:
    """Answers True or False for a value it knows, None for any other."""

    def __init__(
        self,
        syntax: Syntax,
        is_tainted: Callable,
        name_clears: Callable,
        parts_of: Callable,
        enums: frozenset[str],
    ) -> None:
        self.syntax = syntax
        self.is_tainted = is_tainted
        self.parts_of = parts_of
        self.enums = enums
        callbacks = Callbacks(syntax, is_tainted, name_clears)
        self.functions = {
            "array_search": self._found_key,
            "array_map": callbacks.mapped,
            "array_filter": callbacks.filtered,
            "preg_replace": self._stripped,
            "pathinfo": self._path_part,
            "parse_url": self._url_part,
            "sprintf": self._formatted,
            "vsprintf": self._formatted,
            "date_create": self._never,
            "date_create_immutable": self._never,
        }
        self.kinds = {
            "function_call_expression": self._called,
            "subscript_expression": self._url_item,
            "object_creation_expression": self._new_date,
            "scoped_call_expression": self._typed_factory,
            "binary_expression": self._sum,
        }

    def carries(self, node, state: State, context: str) -> bool | None:
        """Whether a value carries request data that is unsafe for ``context``."""
        if context in _NARROW_CONTEXTS and self._hides_text(node):
            return False
        if context in _HTML_CONTEXTS and self._is_rendered(node):
            return False
        read = self.kinds.get(node.type)
        return read(node, state, context) if read else None

    def _called(self, node, state: State, context: str) -> bool | None:
        read = self.functions.get(self.syntax.function(node))
        return read(node, state, context) if read else None

    def _never(self, node, state: State, context: str) -> bool:
        return False

    def _new_date(self, node, state: State, context: str) -> bool | None:
        created = node.named_children[0] if node.named_children else None
        return False if self._is_date(created) else None

    def _sum(self, node, state: State, context: str) -> bool | None:
        """``$x + 1`` is a number."""
        if self.syntax.operator(node) != "+":
            return None
        return False if any(map(self.is_number, self.syntax.sides(node))) else None

    def _hides_text(self, node) -> bool:
        """Whether a call is not known to return the text it was given."""
        if node.type == "function_call_expression":
            return self.syntax.function(node) not in vocabulary.TEXT_KEEPING_FUNCTIONS
        return node.type in vocabulary.OBJECT_EXPRESSIONS

    def _is_rendered(self, node) -> bool:
        """``$twig->render('page.html', ['name' => $name])`` escapes by itself."""
        if node.type == "function_call_expression":
            name = self.syntax.function(node)
        elif node.type == "member_call_expression":
            name = self.syntax.plain(node.child_by_field_name("name"))
        else:
            return False
        if name not in _RENDERERS:
            return False
        arguments = self.syntax.arguments(node)
        return len(arguments) > 1 and self.syntax.literal_text(arguments[0]) is not None

    def is_number(self, node) -> bool:
        node = self.syntax.unwrap(node)
        if node is None:
            return False
        if node.type in {"integer", "float"}:
            return True
        if node.type == "cast_expression":
            return self.syntax.plain(node.child_by_field_name("type")) in _NUMBER_TYPES
        if node.type == "binary_expression":
            return self.syntax.operator(node) in _ARITHMETIC
        return self.syntax.function(node) in {"intval", "floatval", "count", "strlen"}

    def set_type(self, node) -> str | None:
        """The variable that ``settype($x, 'int')`` turns into a number."""
        if self.syntax.function(node) != "settype":
            return None
        arguments = self.syntax.arguments(node)
        if len(arguments) != 2 or arguments[0].type != "variable_name":
            return None
        wanted = (self.syntax.literal_text(arguments[1]) or "").casefold()
        return self.syntax.key(arguments[0]) if wanted in _NUMBER_TYPES else None

    def _is_date(self, name) -> bool:
        if name is None:
            return False
        return self.syntax.plain(name).rpartition("\\")[2] in _DATE_CLASSES

    def _typed_factory(self, node, state: State, context: str) -> bool | None:
        return False if self._is_typed_factory(node) else None

    def _is_typed_factory(self, node) -> bool:
        """``Status::tryFrom($text)`` is one of the cases of an enum."""
        method = self.syntax.plain(node.child_by_field_name("name"))
        owner = node.child_by_field_name("scope")
        if method == "tryfrom":
            return len(self.syntax.arguments(node)) == 1
        if method in _DATE_FACTORIES:
            return self._is_date(owner)
        return method == "from" and (
            self.syntax.plain(owner).rpartition("\\")[2] in self.enums
        )

    def _found_key(self, node, state: State, context: str) -> bool | None:
        """``array_search()`` returns a key of the list it searches."""
        arguments = self.syntax.arguments(node)
        if len(arguments) < 2:
            return None
        return self.is_tainted(arguments[1], state, context)

    def _stripped(self, node, state: State, context: str) -> bool | None:
        arguments = self.syntax.arguments(node)
        if len(arguments) != 3:
            return None
        pattern, replacement = map(self.syntax.literal_text, arguments[:2])
        if pattern is None or replacement is None:
            return None
        return False if context in strip_clears(pattern, replacement) else None

    def _path_part(self, node, state: State, context: str) -> bool | None:
        arguments = self.syntax.arguments(node)
        is_name = len(arguments) == 2 and self.syntax.plain(arguments[1]) in _NAME_PARTS
        return False if is_name and context == "path" else None

    def _url_part(self, node, state: State, context: str) -> bool | None:
        """``parse_url($url, PHP_URL_PATH)`` leaves the host out."""
        arguments = self.syntax.arguments(node)
        names_site = len(arguments) != 2 or self.syntax.plain(arguments[1]) not in (
            _URL_PARTS_WITHOUT_HOST
        )
        return None if names_site or context not in {"ssrf", "redirect"} else False

    def _url_item(self, node, state: State, context: str) -> bool | None:
        """``$parts['path']`` of ``$parts = parse_url($url)`` has no host."""
        base, *index = node.named_children
        part = self.syntax.literal_text(index[0]) if index else None
        has_no_host = (
            context in {"ssrf", "redirect"}
            and part in {"path", "query", "fragment", "port"}
            and f"{self.syntax.key(base)}[{URL_PARTS}]" in state
        )
        return False if has_no_host else None

    def _formatted(self, node, state: State, context: str) -> bool | None:
        """``%d`` writes a number, whatever it is given."""
        parts = self.parts_of(node)
        return any(
            self.is_tainted(value, state, context)
            for part in parts
            if part[0] == "value" and not part[2]
            for value in part[1]
            if value != node
        )
