"""Follow request data from the methods that receive it to where it is used."""

from __future__ import annotations

from .binding import Binding
from .classes import Callback, ClassInfo, Method
from .coverage import Coverage
from .evaluation import Evaluation, Summary, Unit
from .library import QUERY_METHODS
from .literals import REQUEST_OBJECTS
from .project import RubyProject
from .sinks import Hit
from .state import State
from .syntax import RubyFile, body_of, call_syntax, parameters_of
from .values import UNKNOWN, Value, join, received, request_data

_MAX_CALL_DEPTH = 8
_MAX_EVALUATIONS = 3
_KERNEL_OWNERS = ("Kernel", "Object", "BasicObject")
_ROUTES = frozenset(
    "after before delete get head link options patch post put unlink".split()
)
_STORED_KINDS = ("instance:", *QUERY_METHODS)
SOURCE_LABELS = {
    "rails": "Rails request parameters",
    "sinatra": "Sinatra request parameters",
}


class RubyFlows:
    def __init__(self, project: RubyProject, coverage: Coverage | None = None):
        self.project = project
        self.coverage = coverage or Coverage()
        self._summaries: dict[tuple, Summary] = {}
        self._evaluations: dict[tuple, int] = {}
        self._running: list[tuple] = []
        self._cut = 0
        self._constants: dict[tuple, Value] = {}
        self._stored: dict[tuple[str, str], str] = {}

    # Questions that the evaluation asks about the project

    def own_method(self, unit: Unit, name: str) -> Method | None:
        if unit.owner:
            method = self.project.method(unit.owner, name, singleton=unit.singleton)
            if method is not None:
                return method
        return self.project.function(unit.file.path, name)

    def constant(self, spelling: str, owner: str) -> Value:
        found = self.project.resolve(spelling, owner)
        if found:
            return Value(known=True, truthy=True, kind=f"class:{found}")
        assigned = self.project.constant(spelling, owner)
        if assigned is None:
            return _library_constant(spelling.removeprefix("::"))
        node, info = assigned
        key = (info.file.path, None if node is None else node.start_byte)
        if key not in self._constants:
            self._constants[key] = UNKNOWN
            self._constants[key] = self._constant_value(node, info)
        return self._constants[key]

    def _constant_value(self, node, info: ClassInfo) -> Value:
        if node is None:
            return UNKNOWN
        unit = Unit(info.file, info.name, singleton=True)
        evaluation = Evaluation(_Silent(self), unit)
        return evaluation.value(node, State()).plain()

    def stored_kind(self, owner: str, name: str) -> str:
        """The object that every assignment in the class puts in ``name``."""
        key = (owner, name)
        if owner and key not in self._stored:
            self._stored[key] = ""
            kinds = {
                self._constant_value(node, info).kind
                for node, info in self.project.stored_values(owner, name)
            } - {"nil"}
            if len(kinds) == 1 and (kind := kinds.pop()).startswith(_STORED_KINDS):
                self._stored[key] = kind
        return self._stored.get(key, "")

    def replaces_global(self, file: RubyFile, name: str) -> bool:
        return f"{name}=" in self.project.text(file.path).replace(" ", "")

    def replaces_command(self, unit: Unit, name: str, library: str = "") -> str:
        """Why ``name`` may not be the method that starts a process."""
        if self.project.loads_unseen_code(unit.file.path):
            return "loaded Ruby code may change Kernel provider"
        if library and library != "Kernel":
            return ""
        singleton = bool(library)
        for owner in _KERNEL_OWNERS:
            if self.project.defines(owner, name, singleton=singleton):
                return "visible Kernel provider override"
        return ""

    # Summaries of methods

    def summary(self, method: Method, *, callback: bool = False) -> Summary:
        """What ``method`` does, in terms of its arguments."""
        key = (*method.key, callback)
        if key in self._summaries:
            return self._summaries[key]
        if key in self._running:
            self._cut = min(self._cut, self._running.index(key))
            return Summary()
        if len(self._running) >= _MAX_CALL_DEPTH:
            self._cut = 0
            return Summary()
        depth = len(self._running)
        self._running.append(key)
        outer, self._cut = self._cut, depth
        summary = self._evaluate(method, callback)
        complete = self._cut >= depth
        self._cut = min(outer, self._cut)
        self._running.pop()
        self._evaluations[key] = self._evaluations.get(key, 0) + 1
        if complete or self._evaluations[key] >= _MAX_EVALUATIONS:
            self._summaries[key] = summary
        return summary

    def _evaluate(self, method: Method, callback: bool) -> Summary:
        unit = Unit(
            method.file,
            method.owner,
            method.singleton,
            self._handler(method),
            callback,
        )
        values = {
            parameter.name: received(parameter.name)
            for parameter in method.parameters
            if parameter.name
        }
        try:
            return Evaluation(self, unit).run(
                body_of(method.node), values, method.node
            )
        except RecursionError:
            return Summary()

    def _handler(self, method: Method) -> str:
        info = self.project.classes(method.file.path).get(method.owner)
        return self.project.handler(info) if info is not None else ""

    # Code that runs on its own

    def file_hits(self, path: str) -> list[Hit]:
        """Sinks that request data reaches from the code of one file."""
        return [
            hit
            for info in list(self.project.classes(path).values())
            for hit in self._class_hits(info, self.project.handler(info))
        ]

    def _class_hits(self, info: ClassInfo, handler: str) -> list[Hit]:
        hits = []
        for body in info.bodies:
            unit = Unit(info.file, info.name, True, handler)
            hits += self._entry(self._body_summary(unit, body), State(), "")
        for table in (info.singletons, info.methods):
            for found in table.values():
                for method in found:
                    hits += self._method_hits(info, method, handler)
        return hits + (self._route_hits(info) if handler == "sinatra" else [])

    def _method_hits(self, info: ClassInfo, method: Method, handler: str) -> list[Hit]:
        if not handler or not self._is_entry(info, method, handler):
            return self._entry(self.summary(method), State(), "")
        state, hits = State(), []
        if handler == "rails":
            hits = self._run_callbacks(info, method.name, state)
        return hits + self._entry(self.summary(method), state, handler)

    def _body_summary(self, unit: Unit, body) -> Summary:
        try:
            return Evaluation(self, unit).run(body, {})
        except RecursionError:
            return Summary()

    def _is_entry(self, info: ClassInfo, method: Method, handler: str) -> bool:
        if handler != "rails":
            return not method.singleton
        return not method.singleton and method.name not in info.hidden

    def _entry(self, summary: Summary, state: State, handler: str) -> list[Hit]:
        binding = _request_binding(state, handler)
        hits = []
        for hit in summary.hits:
            if handler:
                self.coverage.answered(hit.key)
            taints = frozenset(
                taint
                for taint in binding.taints(hit.rule, hit.taints)
                if isinstance(taint.source, str)
            )
            if taints:
                hits.append(Hit(hit.rule, hit.path, hit.line, hit.column, taints))
        return hits

    def _run_callbacks(self, info: ClassInfo, action: str, state: State) -> list[Hit]:
        """Run the ``before_action`` methods that come before ``action``."""
        hits = []
        for callback in self._callbacks(info.name, action):
            for name in callback.names:
                method = self.project.method(info.name, name, singleton=False)
                if method is None:
                    continue
                summary = self.summary(method, callback=True)
                hits += self._entry(summary, state, "rails")
                if summary.live:
                    self._apply_callback(summary, callback, state)
        return hits

    def _apply_callback(self, summary: Summary, callback: Callback, state) -> None:
        binding = _request_binding(state, "rails")
        for name, value in summary.values:
            if not name.startswith(("@", "params[")):
                continue
            changed = binding.value(value)
            if not callback.certain:
                before = state.values.get(name)
                if before is None and name.startswith("params["):
                    continue
                changed = join([changed, before or UNKNOWN])
            state.values[name] = changed

    def _callbacks(self, owner: str, action: str) -> list[Callback]:
        declared = [
            callback
            for name in reversed(self.project.lineage(owner).names)
            for info in self.project.pieces(name)
            for callback in info.callbacks
            if _applies(callback, action)
        ]
        chain: list[Callback] = []
        for callback in declared:
            if callback.skips:
                skipped = set(callback.names)
                chain = [entry for entry in chain if not skipped & set(entry.names)]
            else:
                chain.append(callback)
        return chain

    def _route_hits(self, info: ClassInfo) -> list[Hit]:
        hits = []
        for body in info.bodies:
            for node in body.named_children:
                if node.type != "call":
                    continue
                call = call_syntax(info.file, node)
                if call.name not in _ROUTES or call.receiver is not None:
                    continue
                if call.block is not None:
                    hits += self._route(info, call.block)
        return hits

    def _route(self, info: ClassInfo, block) -> list[Hit]:
        values = {
            parameter.name: request_data(SOURCE_LABELS["sinatra"], place=parameter.name)
            for parameter in parameters_of(info.file, block)
        }
        unit = Unit(info.file, info.name, False, "sinatra")
        try:
            summary = Evaluation(self, unit).run(body_of(block), values)
        except RecursionError:
            return []
        return self._entry(summary, State(), "sinatra")


class _Silent:
    """The same project questions without recording what constants contain."""

    def __init__(self, flows: RubyFlows):
        self._flows = flows
        self.coverage = Coverage()

    def __getattr__(self, name: str):
        return getattr(self._flows, name)


def _applies(callback: Callback, action: str) -> bool:
    if callback.only is not None and action not in callback.only:
        return False
    return action not in callback.skipped


def _library_constant(name: str) -> Value:
    if name == "ARGV":
        return request_data("ARGV/STDIN")
    if name == "STDIN":
        return Value(known=True, kind="stdin")
    return Value(known=True, truthy=True, kind=f"library:{name}")


def _request_binding(state: State, handler: str) -> Binding:
    """The request as the framework hands it to ``handler`` code."""
    given = {}
    if handler:
        label = SOURCE_LABELS[handler]
        for name in REQUEST_OBJECTS:
            kind = name if name == "params" else ""
            given[name] = request_data(label, kind, "params" if kind else "")
    binding = Binding({}, given)
    binding.shares(state)
    return binding
