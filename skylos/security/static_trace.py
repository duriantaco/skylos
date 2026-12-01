"""Explain reported security candidates using bounded static source evidence.

This layer never evaluates target code and never suppresses findings, changes
severity, or rewrites the existing ``security_evidence`` packet.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
import re

from skylos.security.static_trace_graph import TraceGraph
from skylos.security.static_trace_index import TraceLimits, build_index
from skylos.security.static_trace_walk import PredecessorWalker, observed_guards


__all__ = ["attach_security_traces", "build_index", "TraceLimits"]

_PROVENANCE_KEYS = ("sql_provenance", "redirect_provenance", "path_provenance")
_PROVENANCE_STEP = re.compile(r"^(\S+):(\d+) (.+)$")
_STEP_MESSAGE_LIMIT = 300


def _provenance_chain(finding):
    metadata = finding.get("metadata")
    if not isinstance(metadata, Mapping):
        return []
    for key in _PROVENANCE_KEYS:
        record = metadata.get(key)
        if not isinstance(record, Mapping):
            continue
        chains = record.get("untrusted")
        if isinstance(chains, list) and chains and isinstance(chains[0], list):
            return chains[0]
    return []


def _provenance_entries(finding, index):
    entries = []
    for text in _provenance_chain(finding):
        if not isinstance(text, str):
            continue
        match = _PROVENANCE_STEP.match(text)
        if match is None:
            continue
        path = match.group(1)
        line = int(match.group(2))
        location = index.units.get(path)
        if location is None:
            location = index.documents.get(path)
        if location is None or line < 1:
            continue
        entries.append((location, line, match.group(3)[:_STEP_MESSAGE_LIMIT]))
    return entries


def _line_column(index, path, line):
    text = index.source_line(path, line)
    if text is None:
        return 0
    return len(text) - len(text.lstrip())


def _existing_assignment(graph, path, line):
    matches = []
    for step_id, step in graph.steps.items():
        if (
            step["kind"] == "assignment"
            and step["file"] == path
            and step["line"] == line
        ):
            matches.append(step_id)
    if len(matches) == 1:
        return matches[0]
    return None


def _add_provenance_steps(graph, index, finding):
    if graph.found_source or graph.sink_id is None:
        return
    entries = _provenance_entries(finding, index)
    if not entries:
        return
    if len(graph.steps) + len(entries) > index.limits.max_steps:
        return
    destination = graph.sink_id
    last_location, last_line, _last_message = entries[-1]
    reused = None
    if len(entries) > 1:
        reused = _existing_assignment(graph, last_location.path, last_line)
    if reused is not None:
        destination = reused
        entries = entries[:-1]
    previous = None
    for position, (location, line, message) in enumerate(entries):
        kind = "propagation"
        if position == 0:
            kind = "source"
        step = graph.add(
            kind,
            location,
            None,
            message,
            token="provenance",
            line=line,
            column=_line_column(index, location.path, line),
        )
        graph.connect(previous, step, "provenance")
        previous = step
    graph.connect(previous, destination, "provenance")


def _secret_lines(secrets, index):
    lines = set()
    for secret in secrets or ():
        if not isinstance(secret, Mapping):
            continue
        path = index.relative_path(secret.get("file") or secret.get("file_path") or "")
        start = secret.get("line")
        if not path or type(start) is not int:
            continue
        end = secret.get("end_line")
        if type(end) is not int or end < start:
            end = start
        for line in range(start, min(end, start + 64) + 1):
            lines.add((path, line))
    return lines


_CMD_SINK_RULES = frozenset({"SKY-D203", "SKY-D209", "SKY-D212"})
_SSRF_SINK_RULES = frozenset({"SKY-D216"})
_XSS_SINK_RULES = frozenset({"SKY-D226", "SKY-D227", "SKY-D228"})

_RULE_SINK_NAMES = {
    "sql": frozenset(
        {
            "execute",
            "executemany",
            "executescript",
            "text",
            "read_sql",
            "read_sql_query",
            "raw",
            "RawSQL",
        }
    ),
    "path": frozenset(
        {
            "open",
            "read_text",
            "write_text",
            "read_bytes",
            "write_bytes",
            "FileResponse",
            "send_file",
        }
    ),
    "cmd": frozenset(
        {
            "system",
            "popen",
            "run",
            "call",
            "Popen",
            "check_output",
            "check_call",
            "getoutput",
            "getstatusoutput",
            "create_subprocess_shell",
            "create_subprocess_exec",
        }
    ),
    "ssrf": frozenset(
        {
            "get",
            "post",
            "put",
            "delete",
            "head",
            "options",
            "patch",
            "request",
            "urlopen",
            "urlretrieve",
            "fetch",
        }
    ),
    "xss": frozenset(
        {
            "render_template_string",
            "Markup",
            "mark_safe",
            "make_response",
            "HttpResponse",
            "HTMLResponse",
        }
    ),
}


def _sink_names_for_rule(rule):
    if rule in {"SKY-D211", "SKY-D217"}:
        return _RULE_SINK_NAMES["sql"]
    if rule in {"SKY-D215", "SKY-D324", "SKY-D325"}:
        return _RULE_SINK_NAMES["path"]
    if rule in _CMD_SINK_RULES:
        return _RULE_SINK_NAMES["cmd"]
    if rule in _SSRF_SINK_RULES:
        return _RULE_SINK_NAMES["ssrf"]
    if rule in _XSS_SINK_RULES:
        return _RULE_SINK_NAMES["xss"]
    return None


def _sink_call(unit, finding):
    line = finding.get("line")
    if type(line) is not int or line < 1:
        return None
    rule = finding.get("rule_id")
    names = _sink_names_for_rule(rule)
    if names is None:
        return None
    source_calls = unit.calls_by_line.get(line, [])
    column = finding.get("col", finding.get("column"))
    if type(column) is int:
        exact = []
        for node in source_calls:
            if node.col_offset == column:
                exact.append(node)
        if len(exact) == 1:
            return exact[0]
        # Chained calls share their starting column. SQL findings identify a
        # SQL operation, so an outer fetch/result call must not obscure the
        # unique SQL call at that location. Arbitrary path calls still need an
        # unambiguous exact match; a method name alone cannot select them.
        if rule not in {"SKY-D211", "SKY-D217"}:
            return None
        source_calls = exact
    calls = []
    for node in source_calls:
        name = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        if name in names:
            calls.append(node)
    if not calls:
        return None
    if len(calls) == 1:
        return calls[0]
    return None


_KNOWN_IMPORTED_SINKS = {
    "cmd": frozenset(
        {
            "os.system",
            "os.popen",
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
            "asyncio.create_subprocess_shell",
            "asyncio.create_subprocess_exec",
        }
    ),
    "ssrf": frozenset(
        {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.head",
            "requests.options",
            "requests.patch",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.delete",
            "httpx.request",
            "urllib.request.urlopen",
            "urllib.request.urlretrieve",
        }
    ),
    "xss": frozenset(
        {
            "flask.render_template_string",
            "markupsafe.Markup",
            "django.utils.safestring.mark_safe",
            "django.http.HttpResponse",
            "fastapi.responses.HTMLResponse",
            "starlette.responses.HTMLResponse",
        }
    ),
}


def _known_imported_sink(index, unit, call, rule):
    scope = unit.scope_for(call)
    qualified = unit.imported_name(scope, call.func)
    if not qualified or index.project_provider(qualified, unit):
        return None
    if rule in _CMD_SINK_RULES and qualified in _KNOWN_IMPORTED_SINKS["cmd"]:
        return qualified
    if rule in _SSRF_SINK_RULES and qualified in _KNOWN_IMPORTED_SINKS["ssrf"]:
        return qualified
    if rule in _XSS_SINK_RULES and qualified in _KNOWN_IMPORTED_SINKS["xss"]:
        return qualified
    return None


def _receiver(index, unit, call, graph, rule=None):
    proof = index.receiver_proof(unit, call)
    output = {}
    for key in (
        "status",
        "qualified_name",
        "kind",
        "effects",
        "receiver_is_path",
        "receiver_is_non_path",
        "path_argument_index",
        "bound_method",
        "line",
    ):
        if key in proof:
            output[key] = proof[key]
    if "path_argument_name" in proof:
        output["path_argument_name"] = proof["path_argument_name"]
    output.setdefault("status", "unknown")
    output["limitations"] = list(proof.get("limitations") or [])
    output["steps"] = []
    if output["status"] != "resolved" and rule is not None:
        imported_sink = _known_imported_sink(index, unit, call, rule)
        if imported_sink is not None:
            output["status"] = "resolved"
            output["qualified_name"] = imported_sink
            output["limitations"] = []
            step = graph.add(
                "receiver",
                unit,
                call,
                "Callee resolves statically to unshadowed import " + imported_sink + ".",
            )
            graph.connect(step, graph.sink_id, "receiver")
    if proof.get("file"):
        output["file"] = index.relative_path(proof["file"])
        if output["file"] not in index.units:
            output["status"] = "unknown"
            output["limitations"].append(
                "Receiver source is outside the selected source snapshot."
            )
    for original in proof.get("steps") or []:
        path = index.relative_path(original.get("file") or unit.path)
        location = index.units.get(path)
        if location is None:
            continue
        message = original.get("description") or "Source receiver binding."
        line = original.get("line") or call.lineno
        step = graph.add("receiver", location, None, message, line=line)
        graph.connect(step, graph.sink_id, "receiver")
        output["steps"].append(
            {
                "kind": original.get("kind", "source_binding"),
                "file": path,
                "line": line,
                "description": message,
                "source_sha256": location.digest,
            }
        )
    if output["status"] != "resolved":
        graph.limit(
            "Sink receiver/provider is unresolved; its name does not prove sink identity."
        )
    for limitation in output["limitations"]:
        graph.limit(str(limitation))
    return output


def _arguments(call, finding, receiver, graph):
    rule = finding.get("rule_id")
    arguments = []
    if rule in {"SKY-D211", "SKY-D217"}:
        if call.args:
            return [call.args[0]]
        for keyword in call.keywords:
            if keyword.arg in {"sql", "query", "statement"}:
                return [keyword.value]
        return []
    if rule in {"SKY-D215", "SKY-D324", "SKY-D325"}:
        if (
            isinstance(call.func, ast.Attribute)
            and receiver.get("receiver_is_path") is True
        ):
            return [call.func.value]
        position = receiver.get("path_argument_index")
        if type(position) is int and 0 <= position < len(call.args):
            return [call.args[position]]
        name = receiver.get("path_argument_name")
        if isinstance(name, str):
            for keyword in call.keywords:
                if keyword.arg == name:
                    return [keyword.value]
        qualified = receiver.get("qualified_name")
        if isinstance(call.func, ast.Attribute):
            if qualified not in {"builtins.open", "io.open", "os.open"}:
                graph.limit(
                    "Method receiver is only an alleged path; content arguments are not substituted for its unknown path identity."
                )
                return [call.func.value]
        if call.args:
            return [call.args[0]]
        for keyword in call.keywords:
            if keyword.arg in {"file", "filename", "path"}:
                return [keyword.value]
        return []
    for argument in call.args:
        arguments.append(argument)
    for keyword in call.keywords:
        arguments.append(keyword.value)
    return arguments


def trace_finding(finding, index):
    graph = TraceGraph(index, finding)
    path = index.relative_path(finding.get("file") or finding.get("file_path") or ".")
    unit = index.units.get(path)
    if unit is not None:
        call = _sink_call(unit, finding)
    else:
        call = None
    document = index.documents.get(path)
    rule = str(finding.get("rule_id") or "")
    if re.fullmatch(r"SKY-[A-Z0-9]+", rule) is None:
        rule = "reported finding"
    if unit is not None:
        location = unit
    else:
        location = document
    graph.sink_id = graph.add(
        "sink", location, call, "Static finding location: " + rule
    )
    receiver = {
        "status": "unknown",
        "qualified_name": None,
        "limitations": ["No source-resolved Python sink call."],
    }
    if unit is None:
        graph.limit(
            "Finding source is outside the selected readable Python snapshot; config/other languages are not interpreted as Python."
        )
    elif call is None:
        graph.limit(
            "No unambiguous Python call at the reported location; the original finding is retained."
        )
    else:
        receiver = _receiver(index, unit, call, graph, rule=finding.get("rule_id"))
        observed_guards(unit, call, graph, graph.sink_id)
        walker = PredecessorWalker(index, graph)
        scope = unit.scope_for(call)
        arguments = _arguments(call, finding, receiver, graph)
        if not arguments:
            graph.limit(
                "No modeled sink data argument; receiver/property state is unknown."
            )
        for argument in arguments:
            walker.walk(unit, scope, argument, graph.sink_id)
    _add_provenance_steps(graph, index, finding)
    return graph.finish(receiver)


def attach_security_traces(
    findings, *, project_root, files=None, limits=None, secrets=None
):
    """Attach deterministic explanatory metadata; preserve every original field."""
    failure = None
    findings = list(findings)
    if not findings:
        return
    selected_files = None
    if files is not None:
        selected_files = list(files)
    priority_files = []
    for finding in findings:
        if isinstance(finding, Mapping):
            path = finding.get("file") or finding.get("file_path")
            if path:
                priority_files.append(path)
    try:
        index = build_index(
            project_root, selected_files, limits=limits, priority_files=priority_files
        )
    except Exception as error:
        from skylos.security.static_trace_index import ProjectTraceIndex

        index = ProjectTraceIndex(project_root, (), limits)
        failure = type(error).__name__
    try:
        index.withheld_lines = _secret_lines(secrets, index)
    except Exception:
        index.withheld_lines = None
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        metadata = finding.get("metadata")
        if metadata is not None and not isinstance(metadata, Mapping):
            continue
        updated = dict(metadata or {})
        if failure is None:
            try:
                trace = trace_finding(finding, index)
            except Exception as error:
                trace = _failed_trace(finding, index, type(error).__name__)
        else:
            trace = _failed_trace(finding, index, failure)
        updated["security_trace"] = trace
        finding["metadata"] = updated


def _failed_trace(finding, index, error_class):
    graph = TraceGraph(index, finding)
    path = index.relative_path(finding.get("file") or finding.get("file_path") or ".")
    unit = index.units.get(path)
    location = unit
    if location is None:
        location = index.documents.get(path)
    graph.sink_id = graph.add(
        "sink",
        location,
        None,
        "Original security candidate retained; optional static explanation is unavailable.",
    )
    graph.limit(
        "Static trace unavailable (" + error_class + "); original finding retained."
    )
    receiver = {"status": "unknown", "qualified_name": None, "limitations": []}
    trace = graph.finish(receiver)
    trace["error"] = error_class
    return trace

