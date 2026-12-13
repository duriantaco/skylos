"""How request data passes through Dart expressions.

A value counts as request data only when every step from the request to it is
known. The result of any other call is not.
"""

from __future__ import annotations

from .fixed_values import text
from .rule_checks import NORMAL_FORMS, content, given
from .rule_levels import CHECKED, CLEAN, DIGITS, HOSTED, NORMAL, NUMBER, PATH, TEXT, URL
from .unread_checks import UnreadChecks
from .value_guards import ternary
from .value_levels import SAME_TEXT, TRANSPARENT, Levels, names_pattern

_TEXT_MEMBERS = frozenset(
    """absolute authority first fragment host key last path pathSegments query
    queryParameters queryParametersAll reversed single userInfo value values
    entries keys""".split()
)
_TEXT_METHODS = frozenset(
    """cast elementAt first firstWhere join last padLeft padRight removeAt removeLast
    resolve skip split sublist substring take toList toSet value""".split()
)
_REPLACEMENTS = frozenset({"replaceAll", "replaceFirst"})
_DECODERS = frozenset(
    """decodeComponent decodeFull decodeQueryComponent encodeFull
    splitQueryString""".split()
)
_JOINS = frozenset(
    """absolute dirname join joinAll relative setExtension split withoutExtension""".split()
)
_CONSTRUCTORS = frozenset({"Directory", "File", "Link"})
_BODY_READERS = frozenset({"bind", "decodeStream"})
_KNOWN = TRANSPARENT | frozenset(
    """additive_expression conditional_expression if_null_expression
    identifier identifier_dollar_escaped multiplicative_expression string_literal
    switch_expression template_substitution type_cast_expression""".split()
)


class RequestLevels(UnreadChecks, Levels):
    def mentioned(self, nodes, env):
        names = {name for name in env if not name.startswith(CHECKED)}
        names |= self.reads.names.keys()
        parent = nodes[0].parent
        start = nodes[0].start_byte - parent.start_byte
        end = nodes[-1].end_byte - parent.start_byte
        written = parent.text[start:end].decode("utf-8", "ignore")
        return bool(names) and names_pattern(frozenset(names)).search(written) is not None

    def carried(self, nodes, env):
        return self.mentioned(nodes, env)

    # --- reads of a request ---------------------------------------------------

    def start(self, base, operations, env):
        name = text(base)
        if name not in self.reads.names or base.type != "identifier":
            return self.primary(base, env), 0
        if not operations:
            return CLEAN, 0
        for count in range(len(operations), 0, -1):
            checked = env.get(read_key(base, operations[:count]))
            if checked is not None:
                return checked, count
        route = self.reads.route_value(name, operations, self.rule)
        if route is not None:
            return route, 2
        return self.reads.read(name, operations[0], self.rule), 1

    def is_read(self, base, operations):
        return (
            base.type == "identifier"
            and text(base) in self.reads.names
            and bool(operations)
        )

    def named(self, base, operations):
        if self.is_read(base, operations):
            return read_key(base, operations)
        return super().named(base, operations)

    def held(self, name, env):
        missing = TEXT if name is not None and name.startswith(CHECKED) else None
        return env.get(name, missing)

    def _checkable(self, name, proof):
        if name is not None and name.startswith(CHECKED):
            return True
        return super()._checkable(name, proof)

    # --- steps that keep request data -----------------------------------------

    def primary(self, node, env):
        if node.type not in _KNOWN and ternary(node) is None:
            return CLEAN
        return super().primary(node, env)

    def indexed(self, level, node, env):
        return TEXT if level > NUMBER else CLEAN

    def member(self, level, name, env):
        if level <= NUMBER:
            return level if name in {"first", "last", "single"} else CLEAN
        if name in {"length", "port"}:
            return NUMBER
        known = name in _TEXT_MEMBERS
        return super().member(level, name, {}) if known else CLEAN

    def called(self, receiver, name, node, env):
        target, _fixed, level = receiver
        if name in _BODY_READERS:
            return self._body(node)
        arguments = self.combined(node, env)
        made = self._made(target, name, node, arguments, env)
        if made is not None:
            return made
        if not level:
            return CLEAN
        if name in _REPLACEMENTS:
            return level if _harmless_replacement(node) else CLEAN
        if name in _TEXT_METHODS:
            return TEXT if level > NUMBER else level
        result = self.method(level, name, arguments, {})
        return result if result != TEXT or name in SAME_TEXT else CLEAN

    def _made(self, target, name, node, arguments, env):
        """The result of a function of a known library, or None."""
        if target is None or text(target) in self.reads.names:
            return None
        function = self.reads.path_function(target, [("call", name, node)])
        if function is not None:
            return self._path(function, arguments)
        if name is None:
            return self._constructed(text(target), arguments)
        return self._static(text(target), name, node, arguments, env)

    def _static(self, owner, name, node, arguments, env):
        """``Uri.parse(x)``, ``int.parse(x)`` and the like."""
        if owner == "Uri":
            return self._address(name, node, arguments, env)
        if name in {"parse", "tryParse"}:
            return NUMBER if arguments and owner in {"int", "num", "double"} else CLEAN
        if (owner, name) in {("json", "decode"), ("utf8", "decode")}:
            return TEXT if arguments else CLEAN
        return None

    def _body(self, node):
        """``utf8.decodeStream(request)``"""
        given_names = {"".join(map(text, argument)) for argument in given(node)}
        return TEXT if given_names & self.reads.names.keys() else CLEAN

    def _constructed(self, owner, arguments):
        if owner in self.names.classes:
            return CLEAN
        if owner == "jsonDecode":
            return TEXT if arguments else CLEAN
        return arguments if owner in _CONSTRUCTORS else CLEAN

    def _path(self, function, arguments):
        if not arguments:
            return CLEAN
        if function in NORMAL_FORMS:
            return NORMAL if self.rule == PATH and arguments > DIGITS else arguments
        if function in {"basename", "basenameWithoutExtension"} and self.rule != PATH:
            return arguments
        if function not in _JOINS:
            return CLEAN
        return TEXT if arguments > DIGITS else arguments

    def _address(self, name, node, arguments, env):
        if name in _DECODERS:
            return TEXT if arguments >= DIGITS else arguments
        if name in {"parse", "tryParse"}:
            return arguments
        if name in {"http", "https"} and self.rule == URL:
            host = self.chain(given(node)[0], env) if given(node) else CLEAN
            return TEXT if host else min(arguments, HOSTED)
        return CLEAN


def _harmless_replacement(node):
    """The replaced text is a constant that is no part of a path or address."""
    arguments = given(node)
    replaced = content(arguments[0]) if arguments else None
    return replaced is not None and not set("./\\:@;'\"") & set(replaced)


def read_key(base, operations):
    """``#request.headers['x']`` for a read that a condition can name."""
    written = [CHECKED, text(base)]
    for kind, name, node in operations:
        written.append(f".{name}" if name is not None else "")
        if kind != "member":
            written.append(text(node))
    return "".join("".join(written).split()).replace('"', "'")

