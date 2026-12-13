"""What is known about each name while a Kotlin function is read top to bottom."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from skylos.visitors.languages.kotlin._conditions import (
    KNOWN_TARGET,
    NO_FACTS,
    UNDER_ROOT,
    WORD_SAFE_KINDS,
    WORDS,
    Facts,
    names_proven,
    with_local_targets,
)
from skylos.visitors.languages.kotlin._syntax import names_in

Kinds = frozenset[str]


@dataclass
class Xml:
    kind: str
    settings: dict
    root_kind: str


@dataclass(frozen=True)
class Write:
    """One assignment: the sinks its value is safe for, or None when clean."""

    name: str
    kinds: Kinds | None = None
    constant: bool = False
    fixed_host: bool = False
    normalized: bool = False


@dataclass
class State:
    """``tainted`` maps a request-controlled name to the sinks it is safe for.
    ``numeric`` names hold numbers by type, whatever is assigned to them later.
    ``derived`` maps a name to the file expression it was computed from.
    ``captured`` maps a name to the writes that code outside the normal order, such
    as a stored lambda, can make at any time; no check proves such a name.

    ``branch`` copies the knowledge about values, so each path through an ``if``,
    ``when``, loop, lambda or ``try`` has its own; ``merge`` keeps only what is
    true on every path that gets there. Types, parsers and pending findings are
    shared between branches.
    """

    tainted: dict[str, Kinds] = field(default_factory=dict)
    constants: set[str] = field(default_factory=set)
    numeric: set[str] = field(default_factory=set)
    fixed_host: set[str] = field(default_factory=set)
    normalized: set[str] = field(default_factory=set)
    facts: Facts = NO_FACTS
    unchecked: dict[str, Kinds | None] = field(default_factory=dict)
    declared: set[str] = field(default_factory=set)
    derived: dict[str, str] = field(default_factory=dict)
    captured: dict[str, tuple[Write, ...]] = field(default_factory=dict)
    dead: bool = False
    types: dict[str, str] = field(default_factory=dict)
    request_vars: set[str] = field(default_factory=set)
    server_request_vars: set[str] = field(default_factory=set)
    response_vars: set[str] = field(default_factory=set)
    filled: set[str] = field(default_factory=set)
    pending_paths: dict[str, int] = field(default_factory=dict)
    xml: dict[str, Xml] = field(default_factory=dict)
    xml_unknown: set[str] = field(default_factory=set)
    writes: list[Write] = field(default_factory=list)

    def branch(self) -> State:
        return replace(
            self,
            tainted=dict(self.tainted),
            constants=set(self.constants),
            numeric=set(self.numeric),
            fixed_host=set(self.fixed_host),
            normalized=set(self.normalized),
            unchecked=dict(self.unchecked),
            derived=dict(self.derived),
            captured=dict(self.captured),
            declared=set(),
        )

    def merge(self, paths: list[State]) -> None:
        arriving = [path for path in paths if not path.dead]
        self.dead = not arriving
        first, *others = arriving or paths
        merged = first.branch()
        for name in ("fixed_host", "normalized"):
            setattr(merged, name, _agreed(name, arriving or paths))
        for other in others:
            for name, kinds in other.tainted.items():
                merged.tainted[name] = kinds & merged.tainted.get(name, kinds)
            merged.constants &= other.constants
            merged.facts &= other.facts
            merged.unchecked = {**other.unchecked, **merged.unchecked}
            merged.derived = dict(merged.derived.items() & other.derived.items())
            for name, writes in other.captured.items():
                known = merged.captured.get(name, ())
                merged.captured[name] = tuple(dict.fromkeys(known + writes))
        self.tainted = merged.tainted
        self.constants = merged.constants
        self.fixed_host = merged.fixed_host
        self.normalized = merged.normalized
        self.facts = merged.facts
        self.unchecked = merged.unchecked
        self.derived = merged.derived
        self.captured = merged.captured

    def declare(self, write: Write, *, numeric: bool = False) -> None:
        name = write.name
        self.numeric.discard(name)
        self.captured.pop(name, None)
        self.declared.add(name)
        self.assign(write)
        if numeric:
            self.numeric.add(name)
            self.assign(Write(name, constant=True))

    def assign(self, write: Write) -> None:
        name = write.name
        self._clear(name)
        if name in self.numeric:
            self.constants.add(name)
            return
        if write.kinds is not None:
            self.tainted[name] = write.kinds
        if write.constant:
            self.constants.add(name)
        if write.fixed_host:
            self.fixed_host.add(name)
        if write.normalized:
            self.normalized.add(name)
        self.writes.append(write)
        self.weaken(self.captured.get(name, ()))

    def capture(self, writes: Iterable[Write]) -> None:
        """Remember writes that can happen at any time from here on."""
        for write in writes:
            if write.kinds is not None or not write.constant:
                known = self.captured.get(write.name, ())
                self.captured[write.name] = tuple(dict.fromkeys((*known, write)))

    def assume(self, facts: Facts) -> set[str]:
        """Apply checked facts and return what is now safe as a path."""
        facts = frozenset(
            fact
            for fact in facts
            if not any(_is_about(fact[0], name) for name in self.captured)
        )
        facts |= self._same_files(names_proven(facts, UNDER_ROOT))
        self.facts = with_local_targets(self.facts | facts)
        for name in names_proven(self.facts, None):
            self.unchecked.setdefault(name, self.tainted.get(name))
            self.tainted.pop(name, None)
            self.constants.add(name)
        for name, fact in self.facts:
            if fact in {KNOWN_TARGET, UNDER_ROOT}:
                self._accept(name, {fact})
            elif fact == WORDS:
                self._accept(name, WORD_SAFE_KINDS)
                self.constants.add(name)
        return names_proven(self.facts, UNDER_ROOT)

    def forget_checks(self, names: Iterable[str]) -> None:
        """Drop what a check or constant proved about names that change later."""
        for name in set(names) - self.numeric:
            kinds = self.unchecked.get(name, self.tainted.get(name))
            self._clear(name)
            if kinds is not None:
                self.tainted[name] = kinds

    def weaken(self, writes: Iterable[Write]) -> None:
        """Account for assignments that may or may not have happened."""
        for write in writes:
            if write.name in self.numeric:
                continue
            if write.kinds is not None:
                known = self.tainted.get(write.name, write.kinds)
                self.tainted[write.name] = write.kinds & known
                if not write.fixed_host:
                    self.fixed_host.discard(write.name)
                if not write.normalized:
                    self.normalized.discard(write.name)
            if not write.constant:
                self.constants.discard(write.name)
                self._forget_facts(write.name)

    def restore(self, names: Iterable[str], outer: State) -> None:
        """Give names declared in a finished block their outer meaning back."""
        for name in names:
            self._clear(name)
            self.numeric.discard(name)
            for field_name in ("constants", "numeric", "fixed_host", "normalized"):
                getattr(self, field_name).update({name} & getattr(outer, field_name))
            self.captured.pop(name, None)
            for field_name in ("tainted", "unchecked", "captured"):
                before = getattr(outer, field_name)
                if name in before:
                    getattr(self, field_name)[name] = before[name]
            self.facts |= {fact for fact in outer.facts if _is_about(fact[0], name)}
            self.derived.update(
                (mine, file)
                for mine, file in outer.derived.items()
                if mine == name or _is_about(file, name)
            )

    def _accept(self, name: str, safe_for: Iterable[str]) -> None:
        kinds = self.tainted.get(name)
        if kinds is not None and not kinds.issuperset(safe_for):
            self.unchecked.setdefault(name, kinds)
            self.tainted[name] = kinds.union(safe_for)

    def _clear(self, name: str) -> None:
        self.tainted.pop(name, None)
        self.unchecked.pop(name, None)
        self.constants.discard(name)
        self.fixed_host.discard(name)
        self.normalized.discard(name)
        self._forget_facts(name)

    def _forget_facts(self, name: str) -> None:
        if any(_is_about(about, name) for about, _ in self.facts):
            self.facts = frozenset(
                fact for fact in self.facts if not _is_about(fact[0], name)
            )
        for mine, file in list(self.derived.items()):
            if mine == name or _is_about(file, name):
                del self.derived[mine]

    def _same_files(self, files: set[str]) -> Facts:
        """Path facts for what the checked names were computed from."""
        found = set()
        for name in files:
            while (name := self.derived.get(name)) and name not in found:
                found.add(name)
        return frozenset((name, UNDER_ROOT) for name in found)


def _agreed(quality: str, paths: list[State]) -> set[str]:
    """Names with a quality wherever they carry request data."""
    return {
        name
        for path in paths
        for name in getattr(path, quality)
        if all(
            name in getattr(other, quality) or name not in other.tainted
            for other in paths
        )
    }


def _is_about(subject: str, name: str) -> bool:
    if subject == name:
        return True
    return "(" in subject and name in names_in(subject)
