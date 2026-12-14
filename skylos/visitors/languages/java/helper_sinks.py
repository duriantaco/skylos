"""Find the dangerous calls that request data reaches through a project method.

``repo.find(name)`` is as dangerous as what ``find`` does with its parameter, so
``find`` is walked as if that parameter came from a request. What is dangerous,
and what makes it safe, is decided by the flow analysis itself. In the file that
is scanned, the finding is on the dangerous call. For another file it is on the
call that passes the value, because only that shows the request data.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .check_methods import CheckMethods
from .source_helpers import HelperFiles, JavaSourceHelpers

_RULES = frozenset({"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216"})
_MAX_DEPTH = 4
_MAX_WALKS = 200
_TYPES = frozenset(
    {
        "class_declaration",
        "enum_declaration",
        "interface_declaration",
        "record_declaration",
    }
)


@dataclass(frozen=True)
class SinkHit:
    rule_id: str
    severity: str
    message: str
    cwe: str | None
    line: int
    # The method with the dangerous call, if that is in yet another file.
    place: str


def describe_places(findings: list[dict]) -> list[dict]:
    for finding in findings:
        place = finding.pop("place", "")
        if place:
            finding["message"] += f" The value gets there through {place}."
    return findings


class HelperSinks:
    def __init__(self, analyzer, sources: JavaSourceHelpers | None) -> None:
        self.analyzer = analyzer
        self.sources = sources
        self._files = sources.files if sources else HelperFiles()
        self.checks = CheckMethods(analyzer)
        self._walked: dict[tuple, tuple[SinkHit, ...]] = {}
        self._reported_anyway: set[tuple[str, int]] | None = None

    def report(self, call, state) -> None:
        """Report what the project method that ``call`` runs does with the
        request data it is given."""
        analyzer = self.analyzer
        args = analyzer._call_args(call)
        positions = [
            index
            for index, arg in enumerate(args)
            if analyzer._expr_facts(arg, state).tainted
            and not analyzer.limited.is_guessed(arg, state)
        ]
        if not positions:
            return
        owner, method = self.target(call, positions, state)
        for position in positions if method is not None else []:
            for hit in self._reached_hits(owner, method, args, position, state):
                if owner is self:
                    self._add(hit, hit.line, hit.place)
                elif not owner.is_reported_anyway(hit):
                    self._add(hit, analyzer._line(call), owner.place_of(method, hit))

    def _reached_hits(self, owner, method, args, position: int, state) -> list[SinkHit]:
        is_word = self.analyzer.limited.is_plain_word(args[position], state)
        return [
            hit
            for hit in owner.hits(method, position, is_word=is_word)
            if self._reaches(hit.rule_id, args, position, state)
        ]

    def hits(self, method, position: int, *, is_word: bool) -> list[SinkHit]:
        """The dangerous calls that the parameter at ``position`` gets to.
        ``is_word`` says that it can only be one plain word."""
        analyzer = self.analyzer
        name = analyzer._param_name(analyzer._formal_parameters(method)[position])
        found = self._walk(method, name, is_word=is_word)
        hits = [hit for hit in found if hit.rule_id in _RULES]
        if not hits:
            return []
        without = {(hit.rule_id, hit.line) for hit in self._walk(method, None)}
        return [hit for hit in hits if (hit.rule_id, hit.line) not in without]

    def method(self, class_name: str, name: str, arity: int, positions: list[int]):
        """The method of a type in this file that takes request data there."""
        methods = [
            method
            for method in self.analyzer.methods_of(class_name, name, arity)
            if method.child_by_field_name("body") is not None
            and method.parent.parent.type in _TYPES
            and self._takes_text(method, positions)
        ]
        return methods[0] if len(methods) == 1 else None

    def is_reported_anyway(self, hit: SinkHit) -> bool:
        """Whether a scan of this file reports the call without knowing where its
        arguments come from."""
        from .danger import untraced_sinks

        if self._reported_anyway is None:
            self._reported_anyway = untraced_sinks(self.analyzer.root_node)
        return not hit.place and (hit.rule_id, hit.line) in self._reported_anyway

    def place_of(self, method, hit: SinkHit) -> str:
        if hit.place:
            return hit.place
        analyzer = self.analyzer
        owner = analyzer._class_name_for_node(method)
        file_name = Path(analyzer.file_path).name
        return f"{owner}.{analyzer._method_name(method)} ({file_name}:{hit.line})"

    def _add(self, hit: SinkHit, line: int, place: str) -> None:
        self.analyzer._add_finding(
            hit.rule_id, hit.severity, hit.message, line, cwe=hit.cwe, place=place
        )

    def _takes_text(self, method, positions: list[int]) -> bool:
        """Request text cannot go to an overload for numbers."""
        analyzer = self.analyzer
        parameters = analyzer._formal_parameters(method)
        return not any(
            analyzer.values.types.is_scalar(analyzer._param_type(parameters[index]))
            for index in positions
        )

    def target(self, call, positions: list[int], state) -> tuple:
        """The ``HelperSinks`` of a file, and the method in it that ``call`` runs."""
        analyzer = self.analyzer
        wanted = (analyzer._call_name(call), len(analyzer._call_args(call)), positions)
        receiver = call.child_by_field_name("object")
        if receiver is None or receiver.type == "this":
            for name in analyzer._enclosing_class_names(call):
                method = self.method(name, *wanted)
                if method is not None:
                    return self, method
            return self, None
        raw_type = self.receiver_type(call, receiver, state).partition("<")[0]
        if not raw_type or self.sources is None:
            return self, None
        local_name = self.sources.local_type_name(raw_type)
        if local_name is not None:
            return self, self.method(local_name, *wanted)
        for owner, name in self.sources.sink_owners(raw_type):
            method = owner.method(name, *wanted)
            if method is not None:
                return owner, method
        return self, None

    def receiver_type(self, call, receiver, state) -> str:
        analyzer = self.analyzer
        values = analyzer.values
        if receiver.type == "object_creation_expression":
            return analyzer._text(receiver.child_by_field_name("type"))
        if receiver.type == "field_access":
            binding = values.bindings.member(receiver)
            return "" if binding is None else values.declared_type(binding)
        if receiver.type != "identifier":
            return ""
        name = analyzer._text(receiver)
        binding = values.bindings.binding(receiver)
        if binding is None:
            is_type = analyzer._is_static_type_receiver(call, name, state)
            return name if is_type else ""
        declared = values.declared_type(binding)
        return state.source_types.get(name, "") if declared == "var" else declared

    def _reaches(self, rule_id: str, args: list, position: int, state) -> bool:
        """Whether the value was not made safe for this kind of call before."""
        analyzer = self.analyzer
        if rule_id == "SKY-D211" and analyzer.limited.is_safe_query(
            args[position], state
        ):
            return False
        is_open = {
            "SKY-D215": analyzer._path_sink_tainted,
            "SKY-D216": analyzer._url_sink_args_tainted,
        }.get(rule_id, analyzer._sink_args_tainted)
        return is_open(args, (position,), state)

    def _walk(
        self, method, parameter: str | None, *, is_word: bool = False
    ) -> tuple[SinkHit, ...]:
        """The findings in ``method`` if ``parameter`` holds request data."""
        key = (method.id, parameter, is_word)
        if key not in self._walked:
            self._walked[key] = ()
            if self._files.depth < _MAX_DEPTH and self._files.walks < _MAX_WALKS:
                self._files.walks += 1
                self._files.depth += 1
                found = self.analyzer.findings_if_tainted(
                    method, parameter, is_word=is_word
                )
                self._files.depth -= 1
                self._walked[key] = tuple(map(_hit, found))
        return self._walked[key]


def _hit(finding: dict) -> SinkHit:
    return SinkHit(
        finding["rule_id"],
        finding["severity"],
        finding["message"],
        finding.get("cwe"),
        finding["line"],
        finding.get("place", ""),
    )
