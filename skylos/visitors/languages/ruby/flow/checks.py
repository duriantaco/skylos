"""What a Ruby condition proves about the value it tests."""

from __future__ import annotations

import re

from .values import (
    EVERY_RULE,
    HOST_OF,
    SQL,
    UNREAD_CHECK,
    URL_RULES,
    Proof,
    Value,
    fixes_host,
)

ANYTHING = frozenset({EVERY_RULE})
_UNREAD = frozenset({EVERY_RULE, UNREAD_CHECK})

_MEMBERSHIP = frozenset({"include?", "member?", "key?", "has_key?", "in?", "cover?"})
_MATCHES = frozenset({"=~", "match", "match?", "==="})
_EQUAL = frozenset({"==", "eql?", "equal?"})
_EMPTY = frozenset({"blank?", "empty?", "nil?"})
_SAYS_NOTHING = frozenset(
    """any? end_with? frozen? instance_variable_defined? instance_of? is_a? kind_of?
    many? one? respond_to? zero? positive? negative?""".split()
)
_NUMBERS = frozenset({"Float", "Integer", "Numeric", "Rational", "Complex"})
_QUOTES = frozenset("'\"`")
_UNSAFE_CHARACTERS = re.compile(r"""['"`;|&$<>]""")
_ESCAPED = re.compile(r"\\(.)", re.DOTALL)
_OPEN_CLASS = re.compile(r"\\[SWDHN]|\[\^|\\[pP]\{\^|\[:\^")
_HOST_PATTERN = re.compile(r"https?(?:\?)?:(?:\\/|/){2}(?P<host>[\w\\.-]+)(?:\\/|/)")


def proof_of(value: Value, rules: frozenset[str] = ANYTHING) -> Proof:
    return ((value.place, rules),) if value.place and rules else ()


def pattern_value(text: str, flags: str) -> Value:
    """A regular expression literal, kept to judge what it lets through."""
    return Value(known=True, literal=text, truthy=True, kind=f"regex:{flags}")


def is_pattern(value: Value) -> bool:
    return value.kind.startswith("regex:")


def limits_characters(pattern: str, *, extended: bool = False) -> bool:
    """Whether matched text cannot hold quotes or shell operators."""
    if _OPEN_CLASS.search(pattern):
        return False
    literal = _ESCAPED.sub(
        lambda match: match.group(1) if match.group(1) in _QUOTES else "", pattern
    )
    if extended:
        literal = re.sub(r"#.*", "", literal)
    outside = re.sub(r"\[(?:[^\]])*\]", "", literal)
    if "." in outside:
        return False
    syntax = re.sub(r"\(\?(?:<\w+>|[:=!]|<[=!])", "(", literal)
    return not _UNSAFE_CHARACTERS.search(syntax.replace("|", ""))


def pattern_rules(pattern: Value) -> frozenset[str]:
    """Rules that a full match of ``pattern`` makes a value safe for."""
    if pattern.literal is None:
        return ANYTHING
    text = pattern.literal.strip()
    if not text.startswith(r"\A"):
        return frozenset()
    if text.endswith((r"\z", r"\Z")) and limits_characters(text, extended="x" in pattern.kind):
        return ANYTHING
    return URL_RULES if _HOST_PATTERN.match(text[2:].lstrip("(?:")) else frozenset()


def _same_text(left: Value, right: Value) -> Proof:
    """``left == right``: request data equal to text that the program holds."""
    if left.taints and not right.taints:
        return proof_of(left)
    if right.taints and not left.taints:
        return proof_of(right)
    return ()


def _is_host(value: Value) -> bool:
    return value.place.endswith(HOST_OF)


def _known_start(receiver: Value, arguments: list[Value]) -> Proof:
    fixed = bool(arguments) and all(
        fixes_host(argument.literal) if argument.literal is not None else True
        for argument in arguments
    )
    if not fixed or any(argument.taints for argument in arguments):
        return ()
    return proof_of(receiver, URL_RULES)


def _denied_characters(receiver: Value, arguments: list[Value]) -> Proof:
    characters = set("".join(argument.literal or "" for argument in arguments))
    return proof_of(receiver, frozenset({SQL})) if "'" in characters else ()


def _tested(receiver: Value, arguments: list[Value]) -> Proof:
    """The request values that an unknown check looked at."""
    return tuple(
        entry
        for value in (receiver, *arguments)
        if value.taints
        for entry in proof_of(value, _UNREAD)
    )


def _membership(name: str, receiver: Value, arguments: list[Value]) -> tuple:
    if name == "in?":
        receiver, arguments = (arguments or [Value()])[0], [receiver]
    if receiver.taints:
        return (), _denied_characters(receiver, arguments)
    if not arguments:
        return (), ()
    return proof_of(arguments[0]), ()


def _match(receiver: Value, arguments: list[Value]) -> Proof:
    if not arguments:
        return ()
    pattern, subject = receiver, arguments[0]
    if not is_pattern(pattern):
        pattern, subject = subject, pattern
    if _is_host(subject) and (pattern.literal or "").endswith((r"\z", r"\Z")):
        return proof_of(subject)
    if subject.taints and not pattern.taints:
        return proof_of(subject, pattern_rules(pattern) if is_pattern(pattern) else ANYTHING)
    return ()


def checked(name: str, receiver: Value, arguments: list[Value]) -> tuple[Proof, Proof]:
    """What ``receiver.name(arguments)`` proves when true and when false."""
    if name in _MEMBERSHIP:
        return _membership(name, receiver, arguments)
    if name in {"exclude?", "not_in?"}:
        true, false = _membership("include?", receiver, arguments)
        return false, true
    if name == "present?":
        return (), proof_of(receiver)
    return _proven_when_true(name, receiver, arguments), ()


def _proven_when_true(name: str, receiver: Value, arguments: list[Value]) -> Proof:
    if name in _EMPTY:
        return proof_of(receiver)
    if name in _EQUAL:
        return _same_text(receiver, arguments[0]) if arguments else ()
    if name in {"start_with?", "starts_with?"}:
        return _known_start(receiver, arguments)
    if name in _MATCHES:
        return _case_equality(name, receiver, arguments)
    if name in {"end_with?", "ends_with?"} and _is_host(receiver):
        return proof_of(receiver)
    if name in _SAYS_NOTHING:
        return _class_test(name, receiver, arguments)
    return _tested(receiver, arguments) if name.endswith("?") else ()


def _case_equality(name: str, receiver: Value, arguments: list[Value]) -> Proof:
    if name == "===" and arguments and not is_pattern(receiver):
        return matches_case(receiver, arguments[0])
    return _match(receiver, arguments)


def _class_test(name: str, receiver: Value, arguments: list[Value]) -> Proof:
    if name in {"is_a?", "kind_of?", "instance_of?"} and arguments:
        return matches_case(arguments[0], receiver)
    return ()


def matches_case(pattern: Value, subject: Value) -> Proof:
    """What ``when pattern`` proves about the value of the ``case``."""
    if pattern.taints:
        return ()
    if is_pattern(pattern):
        return proof_of(subject, pattern_rules(pattern))
    owner, _, name = pattern.kind.partition(":")
    if owner in {"class", "library"}:
        return proof_of(subject) if name in _NUMBERS else ()
    return proof_of(subject)
