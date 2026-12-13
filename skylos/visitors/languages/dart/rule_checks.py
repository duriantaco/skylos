"""What a condition proves about a path or an address."""

from __future__ import annotations

from .fixed_values import constant_text, text
from .rule_levels import (
    CLEAN,
    FIXED,
    FIXED_HOST,
    HOST,
    INSIDE,
    NO_PARENTS,
    PATH,
    RELATIVE,
    URL,
)
from .value_syntax import flatten, operands

_HOST_MEMBERS = frozenset({"authority", "host", "origin"})
_PARSERS = frozenset({"parse", "tryParse"})
NORMAL_FORMS = frozenset({"canonicalize", "normalize"})
_PARENT_STEPS = frozenset({"..", "../", "/..", "/../"})


def content(nodes):
    """The text of a string literal without its quotes, or None."""
    if len(nodes) != 1 or not constant_text(nodes[0]):
        return None
    return text(nodes[0]).lstrip("r").strip("'\"")


def given(node):
    """The positional arguments of a call, each as a list of nodes."""
    arguments = node.named_children[-1] if node.type != "arguments" else node
    return [c.children for c in arguments.named_children if c.type == "argument"]


class RuleChecks:
    """Mixin of ``Guards``: checks that limit a value for one rule only."""

    def rule_proofs(self, nodes, truth, env):
        """(name, proof) pairs of a call whose result is ``truth``."""
        base, operations = flatten(nodes)
        if not operations or operations[-1][0] != "call":
            return set()
        _kind, name, node = operations[-1]
        arguments = given(node)
        if not arguments:
            return set()
        if self.rule == PATH:
            return self._path_proofs((base, operations), arguments, truth, env)
        if self.rule == URL and truth:
            return self._address_proofs((base, operations[:-1]), name, arguments)
        return set()

    def _path_proofs(self, call, arguments, truth, env):
        base, operations = call
        function = self.reads.path_function(base, operations)
        if function is not None:
            return self._path_test(function, arguments, truth, env)
        receiver, name = (base, operations[:-1]), operations[-1][1]
        if name == "contains" and not truth:
            return self._without_steps(receiver, content(arguments[0]))
        if name == "startsWith":
            return self._prefixed(receiver, arguments[0], truth, env)
        return set()

    def _without_steps(self, receiver, literal):
        """``x`` does not contain ``literal``."""
        subject = self._whole(*receiver)
        if literal in _PARENT_STEPS:
            return {(subject, NO_PARENTS)}
        return {(subject, NO_PARENTS), (subject, RELATIVE)} if literal == "/" else set()

    def _prefixed(self, receiver, prefix, truth, env):
        literal, subject = content(prefix), self._whole(*receiver)
        if literal == "/":
            return set() if truth else {(subject, RELATIVE)}
        if not truth or literal == "" or self.chain(prefix, env) != CLEAN:
            return set()
        return {(subject, INSIDE), (self._in_normal_form(*receiver), FIXED)}

    def _in_normal_form(self, base, operations):
        """``x`` in ``p.canonicalize(x)``, or None."""
        if self.reads.path_function(base, operations) not in NORMAL_FORMS:
            return None
        arguments = given(operations[0][2])
        return self.subject(arguments[0]) if len(arguments) == 1 else None

    def _path_test(self, function, arguments, truth, env):
        if function == "isAbsolute" and not truth:
            return {(self.subject(arguments[0]), RELATIVE)}
        if function not in {"equals", "isWithin"} or len(arguments) != 2 or not truth:
            return set()
        if self.chain(arguments[0], env) != CLEAN:
            return set()
        return {(self.subject(arguments[1]), FIXED)}

    def _address_proofs(self, receiver, name, arguments):
        base, operations = receiver
        literal = content(arguments[0]) or ""
        if name == "startsWith" and "://" in literal and FIXED_HOST.match(literal):
            return {(self._whole(base, operations), HOST)}
        if name == "endsWith" and literal.startswith("."):
            return self.host_proofs(base, operations)
        return set()

    def host_proofs(self, base, operations):
        """The address whose host ``uri.host`` or ``Uri.parse(x).host`` is."""
        if self.rule != URL or not operations:
            return set()
        kind, name, _node = operations[-1]
        if kind != "member" or name not in _HOST_MEMBERS:
            return set()
        subject = self._whole(base, operations[:-1])
        return {(subject, HOST), (self.reads.parsed_from.get(subject), HOST)}

    def _whole(self, base, operations):
        """``x`` for ``x`` itself, for ``Uri.parse(x)`` and for ``p.split(x)``."""
        if not operations:
            return self.named(base, [])
        _kind, name, node = operations[-1]
        parsed = text(base) == "Uri" and name in _PARSERS | {"decodeComponent"}
        if len(operations) == 1 and (
            parsed or self.reads.path_function(base, operations) == "split"
        ):
            arguments = given(node)
            return self.subject(arguments[0]) if len(arguments) == 1 else None
        if name in {"split", "toLowerCase"}:
            return self._whole(base, operations[:-1])
        return self.named(base, operations)

    def compared_hosts(self, sides):
        """``uri.host == 'example.com'``, in either order."""
        left, right = sides
        found = set()
        for one, other in ((left, right), (right, left)):
            if self.constant(other):
                found |= self.host_proofs(*flatten(one))
        return found

    def listed_host(self, argument):
        """``allowed.contains(uri.host)``"""
        groups = operands(argument.children)
        return self.host_proofs(*flatten(groups[0])) if len(groups) == 1 else set()
