"""Follow request data through Kotlin calls into the function that uses it.

A normal scan reads one function at a time, so it cannot see that the argument of
``reports.export(name)`` becomes part of a shell command in ``Reports.kt``. This
pass reads the functions that can receive request data, resolves each call that
passes it on, and checks the called function again with that argument marked.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from skylos.visitors.languages.java.flow import (
    REQUEST_PARAM_ANNOTATIONS,
    REQUEST_TYPES,
)
from skylos.visitors.languages.java.models import (
    JAXRS_HANDLER_ANNOTATIONS,
    SPRING_HANDLER_ANNOTATIONS,
    UPLOAD_PARAM_TYPES,
)
from skylos.visitors.languages.kotlin._flow_checks import (
    CautiousConditionReader,
    accept_checked,
)
from skylos.visitors.languages.kotlin._lex import lex
from skylos.visitors.languages.kotlin._names import parse_param
from skylos.visitors.languages.kotlin._project import (
    CallShape,
    KotlinFile,
    KotlinProject,
    Place,
    parameter_texts,
)
from skylos.visitors.languages.kotlin._state import State, Write
from skylos.visitors.languages.kotlin._syntax import (
    IDENT,
    Span,
    split_spans,
)
from skylos.visitors.languages.kotlin.security import (
    SEVERITY_RANK,
    KotlinSecurityScanner,
)

_MAX_CALLS = 4
_MAX_CHECKS = 4000
_ENTRY_WORDS = sorted(
    REQUEST_TYPES
    | REQUEST_PARAM_ANNOTATIONS
    | SPRING_HANDLER_ANNOTATIONS
    | JAXRS_HANDLER_ANNOTATIONS
    | UPLOAD_PARAM_TYPES
    | {"ServerRequest"}
)
_KTOR_READ = r"\bcall\s*\.\s*(?:\w*[pP]arameters|request|receive)"
_ENTRY_RE = re.compile(rf"\b(?:{'|'.join(_ENTRY_WORDS)})\b|{_KTOR_READ}")
_READS_REQUEST_RE = re.compile(rf"{_ENTRY_RE.pattern}|\breq(?:uest)?\b")
# A caller that builds one of these from request data is reported there already.
_REPORTED_BY_CALLER = {"File": frozenset({"path"}), "Path": frozenset({"path"})}
_SHELLS = {"sh", "bash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe"}
_OWN_PROPERTY_RE = re.compile(r"^this\s*\.\s*")
_LABEL_RE = re.compile(rf"\s*(?P<name>{IDENT})\s*=(?![=>])")


@dataclass(frozen=True)
class _Passed:
    """Request data handed to one argument of a call."""

    index: int
    label: str | None
    value: Write


@dataclass(frozen=True)
class _Handover:
    call: CallShape
    passed: tuple[_Passed, ...]


@dataclass(frozen=True)
class _Check:
    """Read ``place`` again with ``handed`` marked as request data."""

    place: Place
    handed: tuple[Write, ...]
    entry: str
    calls: int


class _FlowScanner(KotlinSecurityScanner):
    """Scans a file and records the calls that pass request data on."""

    def __init__(self, text: str, path: str, project: KotlinProject) -> None:
        self.project = project
        self.handovers: list[_Handover] = []
        self.home: KotlinFile | None = None
        super().__init__(lex(text), path)

    def _condition_reader(self) -> CautiousConditionReader:
        return CautiousConditionReader(self, self.project.index.functions)

    def _is_scalar_type(self, type_text: str) -> bool:
        if super()._is_scalar_type(type_text):
            return True
        name = type_text.strip().rstrip("?")
        return self.home is not None and self.project.is_enum(self.home, name)

    def _property_type(self, type_name: str, name: str) -> str | None:
        own = super()._property_type(type_name, name)
        if own is not None or self.home is None:
            return own
        return self.project.property_type(self.home, type_name, name)

    def _sanitized(
        self,
        start: int,
        end: int,
        kind: str,
        state: State,
        expression: Span | None = None,
    ) -> str:
        text = super()._sanitized(start, end, kind, state, expression)
        return self._without_lookups(text, start, end)

    def _process_command(self, call, receiver_type: str | None, state: State) -> None:
        argv = self._flatten_args(call.args)
        words = [self._literal_value(*item) for item in argv]
        if not words or words[0] is None or _SHELLS.intersection(words):
            super()._process_command(call, receiver_type, state)

    def _process_call(self, call, stmt_start: int, stmt_end: int, state: State) -> None:
        super()._process_call(call, stmt_start, stmt_end, state)
        accept_checked(self.code, (stmt_start, stmt_end), call, state)
        original = self.origins.imports.bindings.get(call.name, call.name).rpartition(
            "."
        )[2]
        if original not in self.project.index.functions:
            return
        receiver = self._called_on(call, state)
        if receiver is None:
            return
        spans = split_spans(self.code, call.open_paren + 1, call.close_paren)
        labels = [_LABEL_RE.match(self.code, *span) for span in spans]
        passed = tuple(self._passed(spans, labels, state))
        if passed:
            trailing = call.after.lstrip().startswith("{")
            names = frozenset(label.group("name") for label in labels if label)
            shape = CallShape(
                call.name, receiver, len(spans) + trailing, names, call.name_start
            )
            self.handovers.append(_Handover(shape, passed))

    def _passed(
        self, spans: list[Span], labels: list, state: State
    ) -> Iterable[_Passed]:
        for index, ((start, end), label) in enumerate(zip(spans, labels)):
            start = label.end() if label else start
            if self.code[start:end].lstrip().startswith("{"):
                continue
            kinds = self._taint_kinds(start, end, state)
            if kinds is not None:
                value = Write(
                    "",
                    kinds,
                    fixed_host=self._fixes_host(start, end, state),
                    normalized=self.reader.is_canonical(start, end, state.normalized),
                )
                yield _Passed(index, label.group("name") if label else None, value)

    def _called_on(self, call, state: State) -> str | None:
        """The receiver's type, "" without a receiver, None when unknown."""
        receiver = call.receiver.strip()
        if receiver in {"", "this"}:
            return ""
        receiver = _OWN_PROPERTY_RE.sub("", receiver).removesuffix("!!").rstrip()
        known = self._receiver_type(call, state) or state.types.get(receiver)
        if known:
            return known
        if not re.fullmatch(IDENT, receiver):
            return None
        binding = self.origins.bindings.visible(receiver, call.name_start)
        if binding is not None:
            return binding.type
        if receiver == "call":
            return "ApplicationCall"
        return receiver if receiver[:1].isupper() else None


class _RequestFlows:
    def __init__(self, texts: Callable[[str], str | None]) -> None:
        self.texts = texts
        self.files: dict[str, KotlinFile | None] = {}
        self.project = KotlinProject(self.open_file)
        self.found: dict[tuple[str, str, int], dict] = {}
        self.known: dict[Place, dict] = {}

    def open_file(self, path: str) -> KotlinFile | None:
        if path not in self.files:
            self.files[path] = None
            text = self.texts(path)
            if text is not None:
                scanner = _FlowScanner(text, path, self.project)
                self.files[path] = scanner.home = KotlinFile(path, scanner)
        return self.files[path]

    def run(self, paths: list[str]) -> list[dict]:
        entries = []
        for path in paths:
            text = self.texts(path)
            if text is None:
                continue
            self.project.index.add(path, text)
            if _ENTRY_RE.search(text):
                entries.append(path)
        waiting = deque(check for path in entries for check in self._from_entry(path))
        seen = set()
        while waiting and len(seen) < _MAX_CHECKS:
            check = waiting.popleft()
            key = (check.place, check.handed)
            if key in seen:
                continue
            seen.add(key)
            waiting.extend(self._run_check(check))
        return list(self.found.values())

    def _from_entry(self, path: str) -> Iterable[_Check]:
        file = self.open_file(path)
        if file is None:
            return
        for function in file.scanner.functions:
            if not _can_read_request(file, function):
                continue
            file.scanner.handovers = []
            file.scanner.findings = {}
            file.scanner._scan_function(function)
            yield from self._next_checks(file, Path(path).name, 0)

    def _next_checks(self, file: KotlinFile, entry: str, calls: int) -> list[_Check]:
        if calls == _MAX_CALLS:
            return []
        checks = []
        for handover in list(file.scanner.handovers):
            places = self.project.targets(file, handover.call)
            bound = [(place, _bind(place, handover.passed)) for place in places]
            fitting = [(place, handed) for place, handed in bound if handed]
            if len(fitting) == 1:
                checks.append(_Check(*fitting[0], entry, calls + 1))
        return checks

    def _run_check(self, check: _Check) -> list[_Check]:
        place = check.place
        scanner = place.file.scanner
        if place not in self.known:
            scanner.findings = {}
            scanner._scan_function(place.function)
            self.known[place] = scanner.findings
        scanner.findings, scanner.handovers = {}, []
        scanner._scan_function(place.function, check.handed)
        for key, finding in scanner.findings.items():
            before = self.known[place].get(key)
            if before is None or _is_worse(finding, before):
                self._report(finding, check)
        return self._next_checks(place.file, check.entry, check.calls)

    def _report(self, finding: dict, check: _Check) -> None:
        key = (finding["rule_id"], finding["file"], finding["line"])
        if key in self.found and not _is_worse(finding, self.found[key]):
            return
        message = (
            f"{finding['message']} Request data from {check.entry} reaches this line "
            f"through {check.place.function.name}()."
        )
        self.found[key] = {**finding, "message": message}


def _can_read_request(file: KotlinFile, function) -> bool:
    fields = function.owner.field_types.values() if function.owner else ()
    return (
        not function.annotations.isdisjoint(_ENTRY_WORDS)
        or not REQUEST_TYPES.isdisjoint(fields)
        or _READS_REQUEST_RE.search(file.scanner.code, function.keyword, function.end)
        is not None
    )


def _is_worse(finding: dict, other: dict) -> bool:
    return SEVERITY_RANK[finding["severity"]] > SEVERITY_RANK[other["severity"]]


def _bind(place: Place, passed: tuple[_Passed, ...]) -> tuple[Write, ...]:
    """Name each passed value after the parameter that receives it as text."""
    texts = parameter_texts(place.file, place.function)
    params = [param for param in map(parse_param, texts) if param]
    by_name = {param.name: param for param in params}
    handed = []
    for item in passed:
        param = (
            by_name.get(item.label)
            if item.label
            else params[min(item.index, len(params) - 1)]
        )
        if param and not place.file.scanner._is_scalar_type(param.type):
            kinds = item.value.kinds | _REPORTED_BY_CALLER.get(param.type, frozenset())
            handed.append(replace(item.value, name=param.name, kinds=kinds))
    return tuple(handed)


def kotlin_request_flows(
    paths: Iterable[str], texts: Callable[[str], str | None]
) -> list[dict]:
    """Findings in functions that receive request data from a caller."""
    return _RequestFlows(texts).run(sorted(paths))
