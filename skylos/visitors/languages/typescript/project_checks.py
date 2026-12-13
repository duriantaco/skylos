"""What a project's own check proves about the value it is given.

``if (!isInside(ROOT, file)) return`` and ``assertInside(ROOT, file)`` count
like the same test written in place. The body of the function is read with the
engine that reads the handler, and what holds wherever it answers is handed to
the caller as facts about the argument. A check that is too weak in place is
therefore too weak here as well."""

from __future__ import annotations

from dataclasses import replace

from .js_module_names import unwrap
from .local_helpers import local_callable

TRUE, FALSE, FINISHED = "true", "false", "finished"
INSIDE_WHEN_RESOLVED = "resolves_inside"
INSIDE_AS_IT_IS = "inside_as_it_is"
_MAX_CHECK_DEPTH = 2
_FALSY = frozenset({"false", "null", "undefined"})
_TRANSFERRED = frozenset(
    {
        "contained",
        "host_suffix",
        "in_list",
        "in_set",
        INSIDE_AS_IT_IS,
        "no_dotdot",
        "not_in_list",
        "not_starts",
        "one_segment",
        "own_key",
        INSIDE_WHEN_RESOLVED,
        "starts",
        "strict",
        "typed",
    }
)
_SUSPENDED = frozenset({"async", "*"})


def shared_facts(ours: list, theirs: list) -> list:
    """What holds on both of two ways to reach a spot."""
    known = {}
    for fact in theirs:
        known.setdefault((fact.subject, fact.kind), []).append(fact.data)
    shared = []
    for fact in ours:
        other = known.get((fact.subject, fact.kind), ())
        if fact.kind == "in_list" and other:
            shared.append(replace(fact, data=set(fact.data).union(*other)))
        elif fact.data in other:
            shared.append(fact)
    return shared


def same_file_facts(taint, facts):
    """``const real = path.resolve(file)`` followed by a check of ``real``
    also says where ``file`` is, as long as nothing is put in front of it."""
    from .express_taint import _Fact

    for fact in list(facts):
        events = taint.events.get(fact.subject, [])
        if len(events) != 1 or events[0].mode != "decl" or not _keeps_inside(fact):
            continue
        file = taint.ctx.same_file(events[0].value)
        if file is None or file.type != "identifier":
            continue
        name = taint.ctx.module_names.text(file)
        checked_at = events[0].value.end_byte
        if not taint.reassigned_between(name, checked_at, fact.guard_end):
            yield _Fact(name, INSIDE_AS_IT_IS, fact.guard_end)


def condition_facts(taint, call, guard_end: int, *, truth: bool) -> list:
    """Facts that hold when ``call`` used as a condition came out ``truth``."""
    return _facts(taint, call, guard_end, TRUE if truth else FALSE)


def facts_before(taint, statements, sink):
    for statement in statements:
        yield from _statement_facts(taint, statement, sink)


def _statement_facts(taint, statement, sink) -> list:
    """Facts from ``assertInside(ROOT, file);`` on every path to ``sink``."""
    from .express_taint import _BLOCK_TYPES, _contains, _exit_scope, _unwrap

    block = statement.parent
    if (
        statement.end_byte > sink.start_byte
        or block is None
        or block.type not in _BLOCK_TYPES
        or not _contains(_exit_scope(block), sink)
    ):
        return []
    call = _unwrap(next(iter(statement.named_children), None))
    if call is None or call.type != "call_expression":
        return []
    return _facts(taint, call, statement.end_byte, FINISHED)


def _facts(taint, call, guard_end: int, outcome: str) -> list:
    from .express_taint import _call_args, _subject

    args = _call_args(call)
    passed = _passed(taint, args)
    if not passed or taint.depth >= _MAX_CHECK_DEPTH:
        return []
    ctx, function = _project_function(taint, call)
    if function is None:
        return []
    if any(child.type in _SUSPENDED for child in function.children):
        if not _is_awaited(call):
            return []
    facts = []
    for index, proven in _proven(ctx, function, passed, outcome, taint.depth + 1):
        subject = _subject(taint.source, args[index])
        facts.append(
            replace(
                proven, subject=proven.subject.format(subject), guard_end=guard_end
            )
        )
    return facts


def _passed(taint, args) -> dict:
    passed = {}
    for index, arg in enumerate(args):
        if arg.type == "spread_element":
            return {}
        found = taint.taint(arg, "raw")
        if found is not None:
            passed[index] = found
    return passed


def _project_function(taint, call):
    """``(file context, function node)`` behind a call of project code."""
    from .helper_sinks import _resolve_callee_target

    callee = unwrap(call.child_by_field_name("function"))
    if callee is None:
        return None, None
    local = local_callable(taint.ctx, callee)
    if local is not None:
        return taint.ctx, local[0]
    target = _resolve_callee_target(taint, callee)
    if target is None:
        return None, None
    return taint.ctx.helper_sinks.function(taint.ctx.file_path, target)


def _is_awaited(call) -> bool:
    parent = call.parent
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    return parent is not None and parent.type == "await_expression"


def _proven(ctx, function, passed, outcome: str, depth: int) -> list:
    """``(parameter index, fact)``; ``{}`` in a subject is the argument."""
    shapes = tuple((index, found.shape) for index, found in sorted(passed.items()))
    key = (function.id, shapes, outcome)
    if key not in ctx.check_memo:
        ctx.check_memo[key] = []
        ctx.check_memo[key] = _read_check(ctx, function, passed, outcome, depth)
    return ctx.check_memo[key]


def _read_check(ctx, function, passed, outcome: str, depth: int) -> list:
    from .express_taint import _HandlerSpec, _HandlerTaint, _param_nodes, _param_pattern

    names = {}
    for index, param in enumerate(_param_nodes(function)):
        pattern = _param_pattern(param)
        if index in passed and pattern is not None and pattern.type == "identifier":
            names[ctx.module_names.text(pattern)] = index
    seeded = {name: passed[index] for name, index in names.items()}
    spec = _HandlerSpec(func=function, framework="helper", seeded=seeded)
    check = _HandlerTaint(ctx, spec, depth)
    held = _facts_at_outcome(check, outcome)
    return [
        (index, fact)
        for name, index in names.items()
        if name not in check.events
        for fact in _about_parameter(check, name, held)
    ]


def _facts_at_outcome(check, outcome: str) -> list:
    """What holds at every spot where the function answers ``outcome``."""
    held = None
    for place, value in _answers(check):
        if outcome != FINISHED and _is_ruled_out(check, value, outcome):
            continue
        facts = list(check.facts_at(place))
        if outcome != FINISHED and value is not None:
            facts += check._condition_facts(value, outcome == TRUE, place.start_byte)
        held = facts if held is None else shared_facts(held, facts)
        if not held:
            return []
    return held or []


def _is_ruled_out(check, value, outcome: str) -> bool:
    text = "undefined" if value is None else check.ctx.module_names.text(value)
    return text in _FALSY if outcome == TRUE else text == "true"


def _answers(check):
    """``(place, value)`` of each ``return`` and of the end of the body."""
    from .express_taint import _always_exits

    body = check.body
    if body is None:
        return
    if body.type != "statement_block":
        yield body, unwrap(body)
        return
    for node in check.nodes:
        if node.type == "return_statement" and not check._inside_inner_function(node):
            values = [child for child in node.named_children if child.type != "comment"]
            yield node, unwrap(values[0]) if values else None
    if not _always_exits(body):
        yield body.children[-1], None


def _about_parameter(check, name: str, held: list):
    """The facts of ``held`` that speak about the parameter ``name``, also
    through the path or the URL the check built from it."""
    for fact in held:
        if fact.kind not in _TRANSFERRED:
            continue
        root, dot, rest = fact.subject.partition(".")
        if root == name:
            yield replace(fact, subject="{}" + dot + rest)
        elif fact.subject.startswith(f"newURL({name})."):
            yield replace(fact, subject="newURL({})" + fact.subject.partition(")")[2])
        else:
            yield from _through_local(check, name, fact, root, dot + rest)


def _through_local(check, name: str, fact, local: str, rest: str):
    value = _value_made_from(check, local, name)
    if value is None:
        return
    if value.type == "new_expression":
        if rest and _is_url(check.ctx.module_names, value):
            yield replace(fact, subject="newURL({})" + rest)
    elif not rest and _keeps_inside(fact):
        kind = joined_kind(check, value)
        if kind is not None:
            yield replace(fact, subject="{}", kind=kind, data=None)


def _value_made_from(check, local: str, name: str):
    """The call behind ``const local = path.resolve(base, name)``."""
    from .express_taint import _call_args

    events = check.events.get(local, [])
    if len(events) != 1 or events[0].mode != "decl":
        return None
    value = unwrap(events[0].value)
    if value is None or value.type not in {"call_expression", "new_expression"}:
        return None
    args = _call_args(value)
    last = unwrap(args[-1]) if args else None
    if last is None or last.type != "identifier":
        return None
    return value if check.ctx.module_names.text(last) == name else None


def _is_url(names, value) -> bool:
    from .express_taint import _call_args

    constructor = unwrap(value.child_by_field_name("constructor"))
    return (
        len(_call_args(value)) == 1
        and names.text(constructor) == "URL"
        and names.is_global("URL")
    )


def _keeps_inside(fact) -> bool:
    if fact.kind == "contained":
        return True
    return (
        fact.kind == "starts"
        and fact.data["separator"]
        and not fact.data["prefix_tainted"]
        and not (fact.data["prefix"] or "").startswith("..")
    )


def joined_kind(check, call) -> str | None:
    """The fact about ``name`` behind ``path.resolve(base, name)`` found to be
    inside a directory. ``path.join`` drops a leading ``/`` of ``name``, so it
    only shows that ``name`` does not climb."""
    from .express_taint import _call_args

    if check.ctx.same_file(call) is not None:
        return INSIDE_AS_IT_IS
    method = check.ctx.path_method(call)
    bases = _call_args(call)[:-1]
    if not bases or any(check.taint(base, "raw") is not None for base in bases):
        return None
    return {"resolve": INSIDE_WHEN_RESOLVED, "join": "no_dotdot"}.get(method)
