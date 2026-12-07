"""SKY-D389 for TS/JS: request text used as the pattern of ``new RegExp()``.

JavaScript's RegExp backtracks, so request text in a pattern can change what
the program matches, and a short crafted pattern can make matching take
exponential time (ReDoS). The whole pattern is reported as well as a part of
it. The request-taint engine follows the value with the ``regex`` kind, under
which any ``replace``/``replaceAll`` (the usual metacharacter escape), library
calls such as lodash ``escapeRegExp`` and helpers from other files end the
taint, as does a literal allowlist check. So does a guard that finds the value,
or a key built from it, in a collection that holds no request data
(``if (!handlers[name]) return``): the value is then part of a name the server
already has. Test files are not reported.
"""

from __future__ import annotations

REGEX_KIND = "regex"
RULE_ID = "SKY-D389"
LOOKUP_FACT = "lookup"
_REGEXP = b"RegExp"
_MAX_KEY_DEPTH = 3
_MAX_WRITE_SCAN_NODES = 200_000
_LITERAL_KEYS = frozenset({"string", "number", "true", "false", "null"})

_MESSAGE = (
    "Request text is used as a regular expression pattern ({sink}). It can "
    "change what the pattern matches, and a crafted pattern can make matching "
    "take exponential time (ReDoS). Escape it first, for example with lodash "
    "escapeRegExp, or match it as plain text."
)


def _regexp_pattern(checker, callee, args):
    """The pattern of ``new RegExp(p)`` or ``RegExp(p)`` when ``RegExp`` is
    the global constructor."""
    if callee is None or callee.type != "identifier" or not args:
        return None
    if checker.source[callee.start_byte : callee.end_byte] != _REGEXP:
        return None
    if not checker.ctx.is_global("RegExp"):
        return None
    return args[0]


def check_request_regex(checker, node, callee, args, *, constructed: bool) -> None:
    """Report request text that reaches the pattern of a RegExp."""
    pattern = _regexp_pattern(checker, callee, args)
    if pattern is None:
        return
    found = checker._unguarded(pattern, REGEX_KIND, node)
    if found is None:
        return
    sink = "new RegExp()" if constructed else "RegExp()"
    checker._report(
        node,
        RULE_ID,
        "MEDIUM",
        _MESSAGE.format(sink=sink),
        pattern,
        found.label,
        REGEX_KIND,
        f"{sink} pattern",
        "regex escaping (lodash escapeRegExp) or a fixed pattern",
    )


def _has_call(taint, call):
    """(collection, key) of ``collection.has(key)`` on a collection that is
    not a literal list (those give an allowlist fact instead)."""
    callee = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    if callee is None or callee.type != "member_expression" or args is None:
        return None, None
    prop = callee.child_by_field_name("property")
    keys = [child for child in args.named_children if child.type != "comment"]
    if prop is None or taint.source[prop.start_byte : prop.end_byte] != b"has":
        return None, None
    collection = callee.child_by_field_name("object")
    if len(keys) != 1 or taint.ctx.string_list(collection) is not None:
        return None, None
    return collection, keys[0]


def lookup_key(taint, node, truth: bool):
    """The key of ``collection[key]`` or ``collection.has(key)`` found to be
    present, when the collection holds no request data; None otherwise."""
    if not truth:
        return None
    if node.type == "subscript_expression":
        collection = node.child_by_field_name("object")
        key = node.child_by_field_name("index")
    elif node.type == "call_expression":
        collection, key = _has_call(taint, node)
    else:
        return None
    if collection is None or key is None or key.type in _LITERAL_KEYS:
        return None
    if taint.taint(collection, "raw") is not None:
        return None
    if _takes_request_keys(taint, collection):
        return None
    return key


_KEY_WRITERS = frozenset({b"set", b"add"})


def _takes_request_keys(taint, collection) -> bool:
    """Somewhere in the file a request value becomes a key of this
    collection (``seen[k] = 1``, ``seen.set(k, v)``, ``seen.add(k)``), so
    finding a key in it proves nothing about where the key came from."""
    name = taint.source[collection.start_byte : collection.end_byte]
    stack = [taint.ctx.root]
    visited = 0
    while stack:
        visited += 1
        if visited > _MAX_WRITE_SCAN_NODES:
            return True
        node = stack.pop()
        key = _written_key(taint, node, name)
        if key is not None and taint.taint(key, "raw") is not None:
            return True
        stack.extend(node.children)
    return False


def _written_key(taint, node, name: bytes):
    """The key ``node`` stores in the collection spelled ``name``, if any."""
    if node.type == "assignment_expression":
        owner, key = _subscript_store(node)
    elif node.type == "call_expression":
        owner, key = _key_writer_call(taint, node)
    else:
        return None
    if owner is None or taint.source[owner.start_byte : owner.end_byte] != name:
        return None
    return key


def _subscript_store(node):
    target = node.child_by_field_name("left")
    if target is None or target.type != "subscript_expression":
        return None, None
    return target.child_by_field_name("object"), target.child_by_field_name("index")


def _key_writer_call(taint, node):
    callee = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if callee is None or callee.type != "member_expression" or args is None:
        return None, None
    method = callee.child_by_field_name("property")
    if method is None or taint.source[method.start_byte : method.end_byte] not in _KEY_WRITERS:
        return None, None
    keys = [child for child in args.named_children if child.type != "comment"]
    return callee.child_by_field_name("object"), (keys[0] if keys else None)


def _key_subjects(taint, key, subject_of, depth: int = 0) -> set[str]:
    """The request values a lookup key is built from, through locals."""
    subjects = set()
    for part in taint.tainted_leaves(key, "raw"):
        subjects.add(subject_of(part))
        if part.type != "identifier" or depth >= _MAX_KEY_DEPTH:
            continue
        name = taint.source[part.start_byte : part.end_byte].decode("utf-8", "replace")
        selected, _ = taint._selected_events(name, part)
        for event in selected:
            if event.value is not None:
                subjects |= _key_subjects(taint, event.value, subject_of, depth + 1)
    return subjects


def looked_up(taint, subject: str, facts, subject_of) -> bool:
    """A guard before the sink found this value, or a key built from it, in a
    server-side collection."""
    return any(
        fact.kind == LOOKUP_FACT
        and (
            fact.subject == subject
            or subject in _key_subjects(taint, fact.data, subject_of)
        )
        for fact in facts
    )


def without_test_findings(findings: list[dict]) -> list[dict]:
    return [finding for finding in findings if finding.get("rule_id") != RULE_ID]
