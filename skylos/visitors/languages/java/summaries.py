"""Summarize what the methods of a Java file do with their arguments."""

from __future__ import annotations

from dataclasses import dataclass

from .constant_collections import modifier_words
from .value_facts import JavaTaint


CHECKED_PATH = "checked_path"
FIXED_HOST = "fixed_host"
XSS_SAFE = "xss_safe"


@dataclass(frozen=True)
class Result:
    """A value that a method returns. The marks say what a tainted value was
    checked or encoded for."""

    facts: JavaTaint
    marks: frozenset[str] = frozenset()


@dataclass(frozen=True)
class JavaHelperSummary:
    returns_request_source: bool = False
    returns_arg_taint: bool = False
    # Every result is fixed text, whatever the arguments are.
    returns_fixed: bool = False
    # What every tainted result was checked or encoded for.
    marks: frozenset[str] = frozenset()

    def joined_with(self, other: "JavaHelperSummary | None") -> "JavaHelperSummary":
        """The summary of a call that may reach either of two overloads."""
        if other is None:
            return self
        marks = self.marks & other.marks
        if not other.returns_arg_taint:
            marks = self.marks
        elif not self.returns_arg_taint:
            marks = other.marks
        return JavaHelperSummary(
            self.returns_request_source or other.returns_request_source,
            self.returns_arg_taint or other.returns_arg_taint,
            self.returns_fixed and other.returns_fixed,
            marks,
        )


class HelperSummaries:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer
        # The summary of each method, by the id of its node.
        self._known: dict[int, JavaHelperSummary] = {}

    def collect(self) -> dict[tuple[str | None, str, int], JavaHelperSummary]:
        """Summarize the methods of the file. A second call finds more: then the
        analyzer knows what the methods that a method calls return."""
        analyzer = self._analyzer
        called_names = {name for _, name, _ in analyzer.helper_summaries}
        summaries: dict[tuple[str | None, str, int], JavaHelperSummary] = {}
        request_fields = self._request_fields()
        for method in analyzer._method_nodes():
            name = analyzer._method_name(method)
            if (
                method.type != "method_declaration"
                or method.child_by_field_name("body") is None
                or not name
            ):
                continue
            owner = analyzer._class_name_for_node(method)
            params = self._parameter_names(method)
            summary = self._known.get(method.id)
            if summary is None or self._calls_one_of(method, called_names):
                fields = request_fields.get(owner, set())
                summary = self._summarize(method, params, fields)
            self._known[method.id] = summary
            key = (owner, name, len(params))
            summaries[key] = summary.joined_with(summaries.get(key))
        return summaries

    def _calls_one_of(self, method, names: set[str]) -> bool:
        analyzer = self._analyzer
        calls = analyzer._method_calls(method)
        return any(analyzer._call_name(call) in names for call in calls)

    def _summarize(
        self, method, params: list[str], request_fields: set[str]
    ) -> JavaHelperSummary:
        given = self._results(method, params, set())
        tainted = [result.marks for result in given if result.facts.tainted]
        own = given
        # With less request data, fewer results can hold some.
        if request_fields or (params and tainted):
            own = self._results(method, [], request_fields)
        facts = JavaTaint.combine_text([result.facts for result in given])
        return JavaHelperSummary(
            returns_request_source=any(result.facts.tainted for result in own),
            returns_arg_taint=bool(tainted),
            returns_fixed=facts == JavaTaint(fixed=True)
            and self._cannot_be_overridden(method),
            marks=frozenset.intersection(*tainted) if tainted else frozenset(),
        )

    def _results(
        self, method, tainted: list[str], request_fields: set[str]
    ) -> list[Result]:
        """Every value that ``method`` can return."""
        if method.child_by_field_name("type").type == "void_type":
            return []
        analyzer = self._analyzer
        state = analyzer._initial_state(method)
        state.request_vars.update(request_fields)
        state.tainted_vars.update(tainted)
        analyzer.results = results = []
        analyzer._process_statement(
            method.child_by_field_name("body"), state, collect_findings=False
        )
        analyzer.results = None
        return results

    def _parameter_names(self, method) -> list[str]:
        analyzer = self._analyzer
        names = map(analyzer._param_name, analyzer._formal_parameters(method))
        return [name for name in names if name]

    def _cannot_be_overridden(self, method) -> bool:
        analyzer = self._analyzer
        if {"private", "static", "final"} & set(modifier_words(analyzer, method)):
            return True
        owner = analyzer._enclosing_class(method)
        if owner is None or owner.type != "class_declaration":
            return False
        return "final" in modifier_words(analyzer, owner)

    def _request_fields(self) -> dict[str | None, set[str]]:
        from .flow import REQUEST_TYPES

        analyzer = self._analyzer
        fields: dict[str | None, set[str]] = {}
        for declaration in analyzer._declarations("field_declaration"):
            type_node = declaration.child_by_field_name("type")
            if analyzer._simple_name(analyzer._text(type_node)) not in REQUEST_TYPES:
                continue
            owner = analyzer._class_name_for_node(declaration)
            for declarator in analyzer._children_of_type(
                declaration, "variable_declarator"
            ):
                name_node = declarator.child_by_field_name("name")
                if name_node is not None:
                    fields.setdefault(owner, set()).add(analyzer._text(name_node))
        return fields
