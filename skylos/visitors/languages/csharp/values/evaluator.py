"""What a C# expression can evaluate to, given what is known about its names."""

from __future__ import annotations

from collections.abc import Callable

from . import vocabulary
from .calls import CallFacts
from .checks import Checks
from .created import CreatedFacts
from .facts import (
    APP_ROOT,
    COLLECTION,
    CONSTANTS,
    CONTAINED,
    DISK,
    ENTRY,
    FILE_INFO,
    FIXED,
    FULL,
    ITEMS,
    KEYS,
    LISTING,
    MAP,
    NONE,
    Env,
    Facts,
    element_of,
    is_fixed,
)
from .joined import Piece, joined_text, text_facts, text_piece
from .members import MemberFacts
from .nodes import Node, access_path, called_member, is_literal, receiver
from .program import Program
from .safe_text import SafeText

_PATH_TYPE = "System.IO.Path"
_STRING = "System.String"
FILE_INFO_TYPES = frozenset({"System.IO.FileInfo", "System.IO.DirectoryInfo"})
_SEPARATOR_MEMBERS = frozenset({"AltDirectorySeparatorChar", "DirectorySeparatorChar"})
_SEPARATOR_TEXTS = frozenset({"/", "\\", "\\\\"})
_COLLECTION_TYPES = (
    vocabulary.SEQUENCE_TYPES
    | vocabulary.MAP_TYPES
    | vocabulary.READ_ONLY_COLLECTION_TYPES
)
_FIXED_OWNERS = (
    vocabulary.PLAIN_VALUE_TYPES
    | vocabulary.CONSTANT_OPTION_TYPES
    | frozenset({_STRING, _PATH_TYPE})
)
_MAP_PARTS = {"Keys": KEYS, "Values": ITEMS}
# Path types outside the framework overload ``/`` to join, ``-`` to relate.
_OVERLOADED_OPERATORS = frozenset({"/", "-"})


class Evaluator:
    """Evaluates expressions of one body, where locals hide members."""

    def __init__(
        self,
        program: Program,
        owner,
        is_local: Callable[[str], bool],
        is_tainted_path: Callable[[str], bool],
        source: str,
    ) -> None:
        self.program = program
        self.owner = owner
        self.is_local = is_local
        self.is_tainted_path = is_tainted_path
        self.source = source
        self.members = MemberFacts(self)
        self.calls = CallFacts(self)
        self.created = CreatedFacts(self)
        self.checks = Checks(self)
        self.safe = SafeText(self)
        # Nested paths ask for the same part again and again. The key's objects
        # stay in the value, so their ids are not reused.
        self._known: dict[tuple[int, int], tuple[Node, Env, Facts | None]] = {}
        self._rules = {
            "literal": self._literal,
            "constant": lambda node, env: FIXED,
            "interpolated": self._interpolated,
            "name": self._name,
            "member": self._member,
            "index": self._index,
            "call": self.calls.facts,
            "new": self.created.facts,
            "collection": self.created.facts,
            "initializer": self.created.facts,
            "unary": lambda node, env: FIXED,
            "is": lambda node, env: FIXED,
            "binary": self._binary,
            "ternary": self.checks.any_branch,
            "switch": self.checks.any_branch,
            "fallback": self.checks.any_branch,
            "cast": self._cast,
            "same": self._inner,
            "named": self._inner,
            "throw": lambda node, env: None,
        }

    def facts(self, node: Node, env: Env, declared: str = "") -> Facts | None:
        """Facts about the value; ``declared`` is the type it is stored as."""
        if declared:
            return self._stored(node, env, declared)
        key = (id(node), id(env))
        if key not in self._known:
            rule = self._rules.get(node.kind)
            found = NONE if rule is None else rule(node, env)
            self._known[key] = (node, env, found)
        return self._known[key][2]

    def known(self, node: Node, env: Env, declared: str = "") -> Facts:
        """``facts`` where an expression that only throws is unknown too."""
        return self.facts(node, env, declared) or NONE

    def fixed(self, node: Node, env: Env) -> bool:
        return is_fixed(self.facts(node, env))

    def _stored(self, node: Node, env: Env, declared: str) -> Facts | None:
        if self.program.is_plain(declared):
            return FIXED
        if node.kind in {"new", "initializer", "collection"}:
            found: Facts | None = self.created.facts(node, env, declared)
        else:
            found = self.facts(node, env)
        if found is None or self._is_collection_type(declared):
            return found
        return found - COLLECTION

    def _is_collection_type(self, type_text: str) -> bool:
        return (
            type_text.removesuffix("?").endswith("]")
            or self.program.framework(type_text) in _COLLECTION_TYPES
        )

    def declared(self, type_text: str) -> Facts:
        """What a parameter's or variable's type alone says."""
        if self.program.is_plain(type_text):
            return FIXED
        if self.program.framework(type_text) in FILE_INFO_TYPES:
            return frozenset({FILE_INFO})
        return NONE

    def hides_type(self, root: str) -> bool:
        """``root`` names a variable or member here, not a type."""
        return self.is_local(root) or (
            self.owner is not None and root in self.program.members(self.owner)
        )

    def type_of(self, node: Node) -> str:
        """Framework type a static member is read from, or ""."""
        text = access_path(node)
        if not text or "[" in text:
            return ""
        if self.hides_type(text.partition(".")[0].partition("::")[0]):
            return ""
        return self.program.framework(text)

    def is_path_call(self, node: Node, method: str) -> bool:
        return called_member(node) == method and (
            self.type_of(receiver(node)) == _PATH_TYPE
        )

    def piece(self, node: Node, env: Env) -> Piece:
        """One operand of joined text or one argument of ``Path.Combine``."""
        if is_literal(node) and node.text.endswith(('"', "'")):
            return text_piece(_unquoted(node.text))
        facts = self.known(node, env)
        if is_fixed(facts):
            climbs = self.program.writes_parent_steps and not is_literal(node)
            return Piece(facts, self.is_separator(node), climbs)
        return Piece(facts, trusted=self.is_clean(node, env))

    def is_clean(self, node: Node, env: Env) -> bool:
        """No request data reaches this path, apart from what is contained."""
        return not self.is_tainted_path(self.safe.path_text(node, env))

    def is_separator(self, node: Node) -> bool:
        if node.kind == "same":
            return self.is_separator(node.parts[0])
        if is_literal(node):
            return _unquoted(node.text) in _SEPARATOR_TEXTS
        if called_member(node) == "ToString":
            return self.is_separator(receiver(node))
        return (
            node.kind == "member"
            and node.text in _SEPARATOR_MEMBERS
            and self.type_of(node.parts[0]) == _PATH_TYPE
        )

    def _literal(self, node: Node, env: Env) -> Facts:
        if node.text.endswith(('"', "'")):
            return text_facts(_unquoted(node.text))
        return FIXED

    def _interpolated(self, node: Node, env: Env) -> Facts:
        ends = [*(hole.start for hole in node.parts), node.end]
        written = [self.source[node.start : ends[0]].lstrip("$@").lstrip('"')]
        for hole, end in zip(node.parts, ends[1:], strict=True):
            # What follows a hole is its alignment, its format and ``}``.
            written.append(self.source[hole.end : end].partition("}")[2])
        written[-1] = written[-1].rstrip('"')
        pieces = [text_piece(written[0].removesuffix("{"))]
        for hole, text in zip(node.parts, written[1:], strict=True):
            pieces += [self.piece(hole, env), text_piece(text.removesuffix("{"))]
        return joined_text([piece for piece in pieces if piece != text_piece("")])

    def _name(self, node: Node, env: Env) -> Facts:
        if node.text in env:
            return env[node.text]
        if self.is_local(node.text):
            return NONE
        return self.members.facts(self.owner, node.text)

    def _member(self, node: Node, env: Env) -> Facts:
        path = access_path(node)
        if path in env:
            return env[path]
        target = node.parts[0]
        if target.kind == "name" and target.text == "this":
            return self.members.facts(self.owner, node.text)
        owner = self.type_of(target)
        if owner:
            return _static_member(owner, node.text)
        known = self.members.of_project_type(target, node.text)
        if known is not None:
            return known
        return _read_member(node.text, self.known(target, env))

    def _index(self, node: Node, env: Env) -> Facts:
        path = access_path(node)
        if path in env:
            return env[path]
        target = self.known(node.parts[0], env)
        if is_fixed(target) or ITEMS in target:
            return FIXED
        return element_of(target) if LISTING in target else NONE

    def _binary(self, node: Node, env: Env) -> Facts:
        if node.text == "+":
            return joined_text([self.piece(part, env) for part in node.parts])
        if node.text not in _OVERLOADED_OPERATORS or any(
            is_literal(part) and part.text[0].isdigit() for part in node.parts
        ):
            return FIXED
        return FIXED if all(self.fixed(part, env) for part in node.parts) else NONE

    def _cast(self, node: Node, env: Env) -> Facts:
        if self.program.is_plain(node.text):
            return FIXED
        if self.program.framework(node.text) == _STRING:
            return self.known(node.parts[0], env)
        return NONE

    def _inner(self, node: Node, env: Env) -> Facts | None:
        return self.facts(node.parts[0], env)


def _unquoted(text: str) -> str:
    return text.lstrip("$@").strip("\"'")


def _static_member(owner: str, name: str) -> Facts:
    if name in vocabulary.APP_ROOT_MEMBERS:
        return frozenset({APP_ROOT})
    if owner in _FIXED_OWNERS:
        return FIXED
    return CONSTANTS if name == "Empty" else NONE


def _read_member(name: str, target: Facts) -> Facts:
    """A property of an object about which ``target`` is known."""
    if is_fixed(target):
        return FIXED
    if MAP in target:
        return CONSTANTS if _MAP_PARTS.get(name) in target else NONE
    if ENTRY in target or FILE_INFO in target:
        return _read_file_member(name, target)
    return frozenset({APP_ROOT}) if name in vocabulary.APP_ROOT_MEMBERS else NONE


def _read_file_member(name: str, target: Facts) -> Facts:
    if name == "FullName":
        inside = CONTAINED if ENTRY in target else target & {APP_ROOT}
        return inside | {FULL}
    if name == "Name" and {DISK, ENTRY} <= target:
        return CONTAINED
    return target & {APP_ROOT, FILE_INFO} if name == "Parent" else NONE
