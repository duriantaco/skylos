"""The request and the answers of a Rails controller or Sinatra route."""

from __future__ import annotations

from dataclasses import replace

from .values import UNKNOWN, Value

_REQUEST_PARAMETERS = frozenset(
    "GET POST parameters params query_parameters request_parameters".split()
)
_REQUEST_TEXT = frozenset({"body", "headers", "query_string", "raw_post", "user_agent"})
_ANSWERS = {
    "halt": "_halt",
    "head": "_answered",
    "redirect": "_sinatra_redirect",
    "redirect_back": "_answered",
    "redirect_back_or_to": "_answered",
    "redirect_to": "_redirect",
    "render": "_render",
}
_ENDS_ROUTE = frozenset({"halt", "redirect"})
_OTHER_FORMATS = frozenset({"body", "file", "json", "plain", "xml"})


class WebCalls:
    """Mixin of ``Evaluation`` for what a web framework provides."""

    def request_call(self, call, receiver, arguments, state) -> Value | None:
        data = Value(receiver.taints, known=True)
        if receiver.kind == "request":
            if call.name in _REQUEST_PARAMETERS:
                return replace(data, kind="params")
            return data if call.name in _REQUEST_TEXT else UNKNOWN
        if receiver.kind == "cookies":
            return data if call.name in {"[]", "fetch"} else UNKNOWN
        return None

    def framework_call(self, call, owner, arguments, state) -> Value | None:
        answer = _ANSWERS.get(call.name)
        if answer is None:
            return None
        getattr(self, answer)(call, arguments)
        # A callback that answers the request keeps the action from running.
        if call.name in _ENDS_ROUTE or self.unit.callback:
            state.live = False
        return Value(truthy=True)

    def _answered(self, call, arguments) -> None:
        return None

    def _halt(self, call, arguments) -> None:
        return None

    def _render(self, call, arguments) -> None:
        if "html" in arguments.named and not _OTHER_FORMATS & set(arguments.named):
            self.markup(call.node, arguments.named["html"])

    def _redirect(self, call, arguments) -> None:
        other_host = arguments.named.get("allow_other_host")
        if other_host is None:
            settings = self.flows.project.settings
            allowed = settings.allow_open_redirects(self.unit.file.path)
        else:
            allowed = other_host.truthy is True
        if allowed and arguments.positional:
            self.redirect(call.node, arguments.first())

    def _sinatra_redirect(self, call, arguments) -> None:
        if self.unit.handler == "sinatra" and arguments.positional:
            self.redirect(call.node, arguments.first())
