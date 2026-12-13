"""Facts about fields and properties that hold in every method."""

from __future__ import annotations

from .. import models
from .._statements import _masked_code
from . import vocabulary
from .facts import APP_ROOT, FIXED, FOLDER, FULL, MUTABLE, NONE, Env, Facts
from .nodes import Node, access_path
from .program import Member

_OVERRIDABLE = frozenset({"abstract", "override", "virtual"})


class MemberFacts:
    def __init__(self, evaluator) -> None:
        self._evaluator = evaluator
        self._program = evaluator.program

    def facts(self, info, name: str) -> Facts:
        while info is not None:
            member = self._program.members(info).get(name)
            if member is not None:
                return self._remembered(info, member)
            if info.bases:
                return NONE
            info = self._program.owner_at(info.open)
        return NONE

    def _remembered(self, info, member: Member) -> Facts:
        known = self._program.member_facts
        key = (info.open, member.name)
        if key not in known:
            # A member that refers back to itself stays unknown.
            known[key] = NONE
            known[key] = self._declared_facts(info, member)
        return known[key]

    def of_project_type(self, target: Node, name: str) -> Facts | None:
        """``Columns.Name`` and ``Kind.First`` of a type in this file."""
        path = access_path(target)
        if not path or "[" in path:
            return None
        if self._evaluator.hides_type(path.partition(".")[0]):
            return None
        simple = path.rsplit(".", 1)[-1]
        if simple in self._program.enums:
            return FIXED
        info = self._program.unique_class(simple)
        if info is None or name not in self._program.members(info):
            return None
        return self.facts(info, name)

    def _declared_facts(self, info, member: Member) -> Facts:
        kind = self._evaluator.declared(member.type)
        if kind == FIXED or not self._keeps_value(info, member):
            return kind
        inside = type(self._evaluator)(
            self._program,
            info,
            lambda name: False,
            _mentions_request,
            self._program.source,
        )
        facts = _starting_facts(inside, info, member)
        if self._is_exposed(member):
            facts = facts - MUTABLE
        return facts | kind

    def _keeps_value(self, info, member: Member) -> bool:
        """Nothing in or outside this file gives the member another value."""
        if "const" in member.mods:
            return True
        if member.mods & _OVERRIDABLE or "partial" in info.mods:
            return False
        if self._program.is_interface(info) or not _is_closed(member):
            return False
        changes = self._program.changes
        allowed = 1 if member.first == member.last else 0
        return (
            changes.written[member.name] <= allowed
            and member.name not in changes.members
        )

    def _is_exposed(self, member: Member) -> bool:
        """Other code could change the collection behind the member."""
        if any(
            path.rsplit(".", 1)[-1] == member.name
            for path in self._program.changes.touched
        ):
            return True
        declared = self._program.framework(member.type)
        read_only = declared in vocabulary.READ_ONLY_COLLECTION_TYPES
        return not member.is_private and not read_only


def _is_closed(member: Member) -> bool:
    """Code outside the class cannot assign the member."""
    if member.is_private:
        return True
    if member.settable:
        return False
    return member.is_property or "readonly" in member.mods


def _starting_facts(evaluator, info, member: Member) -> Facts:
    if member.first == member.last:
        return _constructor_facts(evaluator, info, member)
    expressions = evaluator.program.expressions
    node, end = expressions.initial_value(member.first, member.last)
    if node is None or end != member.last:
        return NONE
    return evaluator.known(node, {}, member.type)


def _constructor_facts(evaluator, info, member: Member) -> Facts:
    """A readonly field's only assignment, if a constructor makes it. Its
    parameters are unknown here, so every plain name counts as unknown."""
    if "readonly" not in member.mods:
        return NONE
    value = _assigned_once(evaluator.program.expressions, info, member)
    if value is None:
        return NONE
    unknown: Env = {
        item.text: NONE
        for item in value.walk()
        if item.kind == "name" and not evaluator.program.framework(item.text)
    }
    return evaluator.known(value, unknown) & {FOLDER, FULL, APP_ROOT}


def _assigned_once(expressions, info, member: Member) -> Node | None:
    tokens = expressions.tokens
    start, stop = expressions.span(info.open + 1, info.close)
    for index in range(start, stop - 1):
        if tokens[index].text == member.name and tokens[index + 1].text == "=":
            value, end = expressions.initial_value(index + 2, stop)
            return value if end < stop and tokens[end].text == ";" else None
    return None


def _mentions_request(text: str) -> bool:
    return bool(models.SOURCE_HINT_RE.search(_masked_code(text)))
