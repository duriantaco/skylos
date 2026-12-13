"""Request data that reaches a dangerous call in another PHP function or file."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from ._facts import State
from ._flow_checks import MIXED, CautiousGuards, CautiousValues
from ._project import PhpFile, PhpProject, Place, class_of_type
from .core import PhpCore
from .danger import FunctionReader, scan_danger

_MAX_CALLS = 4
_MAX_CHECKS = 4000
_READS_REQUEST = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\bfilter_input|php://input"
    r"|getallheaders|apache_request_headers|\$this->input->|getClient"
    r"|[Rr]equest\b|\$req\b|getUserInput"
)
# The uses of a value that each rule reports at the dangerous line.
_USES = {
    "SKY-D211": {"sql", "sql_quoted"},
    "SKY-D215": {"path"},
    "SKY-D216": {"ssrf"},
    "SKY-D255": {"path"},
}
_FOLLOWED = frozenset().union(*_USES.values())
_TEXT_TYPES = frozenset({"string", "mixed", "array", "iterable"})
_LISTS = frozenset({"array_creation_expression"})


@dataclass(frozen=True)
class _Passed:
    """One argument of a call and the uses for which it is unsafe."""

    label: str | None
    uses: frozenset[str]
    is_mixed: bool = False


@dataclass(frozen=True)
class _Check:
    """Read ``place`` again with ``handed`` marked as request data."""

    place: Place
    handed: tuple[tuple[str, frozenset[str]], ...]
    entry: str
    calls: int


class _RequestFlows:
    def __init__(self, texts: Callable[[str], str | None]) -> None:
        self.texts = texts
        self.files: dict[str, PhpFile | None] = {}
        self.project = PhpProject(self.open_file)
        self.handovers: list[tuple[Place, tuple]] = []
        self.is_entry = True
        self.project_calls: set[tuple] = set()
        self.found: dict[tuple, dict] = {}
        self.known: dict[tuple[str, int], set] = {}

    def open_file(self, path: str) -> PhpFile | None:
        if path not in self.files:
            self.files[path] = self._parse(path)
        return self.files[path]

    def _parse(self, path: str) -> PhpFile | None:
        text = self.texts(path)
        if text is None:
            return None
        source = text.encode("utf-8")
        root = PhpCore(path, source).root_node
        if root is None:
            return None
        reader = FunctionReader(
            guards_type=CautiousGuards,
            values_type=CautiousValues,
            on_call=lambda call, state, reported: self._hand_over(
                path, call, state, reported
            ),
            reads_request=lambda node: (
                _READS_REQUEST.search(
                    source[node.start_byte : node.end_byte].decode("utf-8", "ignore")
                )
                is not None
            ),
        )
        scan_danger(root, path, source, reader)
        return PhpFile(path, root, reader.syntax, reader)

    def run(self, paths: list[str]) -> list[dict]:
        entries = []
        for path in paths:
            text = self.texts(path)
            if text is None:
                continue
            self.project.index.add(path, text)
            if _READS_REQUEST.search(text):
                entries.append(path)
        waiting = deque(check for path in entries for check in self._from_entry(path))
        seen = set()
        while waiting and len(seen) < _MAX_CHECKS:
            check = waiting.popleft()
            key = (check.place.key, check.handed)
            if key not in seen:
                seen.add(key)
                waiting.extend(self._run_check(check))
        return list(self.found.values())

    def _from_entry(self, path: str) -> list[_Check]:
        file = self.open_file(path)
        if file is None:
            return []
        self.handovers, self.is_entry = [], True
        file.reader.scan_file()
        return self._checks(Path(path).name, 1)

    def _checks(self, entry: str, calls: int) -> list[_Check]:
        if calls > _MAX_CALLS:
            return []
        return [_Check(place, handed, entry, calls) for place, handed in self.handovers]

    def _hand_over(self, path: str, call, state: State, reported: list[dict]) -> None:
        file = self.files.get(path)
        if file is None or not self._may_follow(file, call):
            return
        # A finding at the call itself already tells about the request data.
        done = _reported_uses(reported) if self.is_entry else set()
        passed = [
            self._passed(file, label, value, state, done)
            for label, value in _labelled(file, call)
        ]
        if not any(argument.uses for argument in passed):
            return
        place = self.project.target(file, call)
        if place is None:
            return
        # ``$this->query($sql)`` runs a project method, so the flow goes on there.
        self.project_calls.update((path, *_spot(row)) for row in reported)
        handed = self._bind(place, passed)
        if handed:
            self.handovers.append((place, handed))

    def _passed(
        self, file: PhpFile, label: str | None, value, state: State, done: set[str]
    ) -> _Passed:
        uses = frozenset(file.reader.contexts(value, state) - done)
        if not uses & _FOLLOWED:
            return _Passed(label, frozenset())
        return _Passed(label, uses, _is_mixed(file, value, state))

    def _may_follow(self, file: PhpFile, call) -> bool:
        """Whether the project declares something with the called name."""
        if call.type == "object_creation_expression":
            name = "__construct"
        elif call.type == "function_call_expression":
            name = file.syntax.function(call).rpartition("\\")[2]
        else:
            name = file.text(call.child_by_field_name("name")).casefold()
        return name in self.project.index.called_names

    def _bind(self, place: Place, passed: list[_Passed]) -> tuple:
        """Name each passed value after the parameter that receives it."""
        listed = place.node.child_by_field_name("parameters")
        parameters = [
            item for item in listed.named_children if item.child_by_field_name("name")
        ]
        handed = []
        for index, argument in enumerate(passed):
            item = _receiver(place.file, parameters, index, argument.label)
            if item is None or not argument.uses:
                continue
            if not self._takes_text(place.file, item):
                continue
            name = place.file.text(item.child_by_field_name("name"))
            handed.append((name[1:], argument.uses))
            if argument.is_mixed:
                handed.append((f"{name}[{MIXED}]", frozenset()))
        return tuple(handed)

    def _takes_text(self, file: PhpFile, parameter) -> bool:
        kind = parameter.child_by_field_name("type")
        if kind is None:
            return True
        if class_of_type(kind) is not None:
            return False
        names = file.text(kind).casefold().lstrip("?").split("|")
        return not _TEXT_TYPES.isdisjoint(names)

    def _run_check(self, check: _Check) -> list[_Check]:
        place = check.place
        scan = place.file.reader.scan_callable
        if place.key not in self.known:
            self.known[place.key] = {_spot(row) for row in scan(place.node, {})}
        self.handovers, self.is_entry, self.project_calls = [], False, set()
        for row in scan(place.node, {name: set(kinds) for name, kinds in check.handed}):
            if (
                row["rule_id"] in _USES
                and _spot(row) not in self.known[place.key]
                and (place.file.path, *_spot(row)) not in self.project_calls
            ):
                self._report(row, check)
        return self._checks(check.entry, check.calls + 1)

    def _report(self, finding: dict, check: _Check) -> None:
        key = (finding["rule_id"], finding["file"], finding["line"])
        self.found.setdefault(
            key,
            {
                **finding,
                "message": f"{finding['message']} Request data from {check.entry} "
                f"reaches this line through {check.place.name}().",
            },
        )


def _spot(row: dict) -> tuple:
    return row["rule_id"], row["line"]


def _reported_uses(rows: list[dict]) -> set[str]:
    return set().union(*(_USES.get(row["rule_id"], set()) for row in rows))


def _receiver(file: PhpFile, parameters: list, index: int, label: str | None):
    """The parameter that gets the argument at ``index`` or with a name."""
    if label is not None:
        for item in parameters:
            if file.text(item.child_by_field_name("name"))[1:] == label:
                return item
        return None
    if index < len(parameters):
        return parameters[index]
    if parameters and parameters[-1].type == "variadic_parameter":
        return parameters[-1]
    return None


def _labelled(file: PhpFile, call) -> Iterable[tuple[str | None, object]]:
    """The arguments of a call with the name of each named one."""
    arguments = call.child_by_field_name("arguments") or next(
        (child for child in call.named_children if child.type == "arguments"), None
    )
    for item in arguments.named_children if arguments is not None else ():
        if item.type != "argument" or not item.named_children:
            continue
        label = item.child_by_field_name("name")
        yield file.text(label) if label is not None else None, item.named_children[-1]


def _is_mixed(file: PhpFile, value, state: State) -> bool:
    value = file.syntax.unwrap(value)
    return value.type in _LISTS or f"{file.syntax.key(value)}[{MIXED}]" in state


def php_request_flows(
    paths: Iterable[str], texts: Callable[[str], str | None]
) -> list[dict]:
    """Findings in functions that receive request data from a caller."""
    return _RequestFlows(texts).run(sorted(paths))
