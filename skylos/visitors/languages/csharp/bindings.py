"""Source-local C# binding context for value and attribute references.

These are references, not roots. The project resolver must prove the referenced
declaration before keeping its type or member alive.
"""

from __future__ import annotations

import bisect
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from itertools import accumulate, chain

from ._lex import TYPE_NAME, matching_brace

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_SPACE = re.compile(r"\s*")
_VALUE_DELIM = re.compile(r"\s*(?:[],);}]|\?\?)")
_VAR_NEW_INIT = re.compile(r"=\s*new\s+(?P<type>[^();={}]+)\s*\(")
_VALUE_BEFORE = re.compile(
    r"(?:[=(,)\[{&]|=>|\?\?|\s\?|\?[^;{}]*:|\breturn|[(,]\s*[A-Za-z_]\w*\s*:)\s*$"
)
_ENUMERATOR_BEFORE = re.compile(r"[{,\]]\s*\Z")
_ENUM_BODY = re.compile(r"\benum\s+[A-Za-z_]\w*[^;{}]*(?P<open>\{)")
EXPRESSION_MEMBER_PREFIX = "@expression:"
SELF_CALL_PREFIX = "@self:"
_INTERPOLATED_START = re.compile(r'(?:\$@|@\$|\$)"')
_LOCAL_DECLARATION = re.compile(
    r"(?m)(?:^|(?<=[;{}]))\s*(?:const\s+)?"
    r"(?P<type>" + TYPE_NAME + r")\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?=[=;,])"
)
_LOOP_VARIABLE = re.compile(
    r"\b(?:foreach|for)\s*(?P<open>\()\s*(?:ref\s+|readonly\s+)*"
    r"(?P<type>" + TYPE_NAME + r")\s+(?P<name>[A-Za-z_]\w*)\s*(?:\bin\b|=)"
)
_USING = re.compile(
    r"(?m)(?:^|(?<=[;{}]))\s*(?:global\s+)?using\s+"
    r"(?:(?P<alias>[A-Za-z_]\w*)\s*=\s*|(?P<static>static)\s+)?"
    r"(?P<name>(?:global::)?[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*)\s*;"
)


def follows_expression(masked: str, start: int) -> bool:
    """``Make().Name``, ``items[0].Name``, ``cell!.Name``: no receiver name."""
    before = masked[:start].rstrip() if start < 80 else masked[start - 80 : start].rstrip()
    if not before.endswith("."):
        return False
    return before[:-1].rstrip().endswith((")", "]", ">", "!", "?", "}", '"'))


def reference_expression_mask(source: str, masked: str, nesting: int = 0) -> str:
    """Recover interpolation expressions only, keeping literal code as data.

    This mask is used for dead-code references; declaration and security lexing
    retain their original whole-literal masking policy.
    """
    from ._lex import (
        _RAW_START_RE,
        _TOKEN_RE,
        _interpolation_end,
        mask_comments_and_strings,
    )

    if nesting >= 32:
        return masked
    chars = list(masked)
    consumed = 0
    for token in _TOKEN_RE.finditer(source):
        start = token.start()
        if start < consumed:
            continue
        raw = _RAW_START_RE.match(source, start)
        ordinary = _INTERPOLATED_START.match(source, start)
        if raw is not None:
            count = len(raw.group("dollars"))
            if not count:
                continue
            index = raw.end()
            end = token.end()
            content_end = end - len(raw.group("quotes"))
            verbatim = False
        elif ordinary is not None:
            count = 1
            index = ordinary.end()
            end = len(source)
            content_end = end
            verbatim = "@" in ordinary.group()
        else:
            continue
        holes = []
        while index < content_end:
            char = source[index]
            if raw is None:
                if char == '"':
                    if verbatim and source.startswith('""', index):
                        index += 2
                        continue
                    end = index + 1
                    break
                if not verbatim and char == "\\":
                    index += 2
                    continue
                if source.startswith("{{", index) or source.startswith("}}", index):
                    index += 2
                    continue
            if char == "{":
                run_end = index + 1
                while run_end < content_end and source[run_end] == "{":
                    run_end += 1
                if run_end - index >= count:
                    hole_end = _interpolation_end(source, run_end, count, nesting + 1)
                    if hole_end > content_end or not source.startswith(
                        "}" * count, hole_end - count
                    ):
                        break
                    holes.append((run_end, hole_end - count))
                    index = hole_end
                    continue
            index += 1
        chars[start:end] = ["\n" if c == "\n" else " " for c in source[start:end]]
        for lo, hi in holes:
            expression = source[lo:hi]
            recovered = reference_expression_mask(
                expression, mask_comments_and_strings(expression), nesting + 1
            )
            expression_end = _interpolation_expression_end(recovered)
            chars[lo : lo + expression_end] = recovered[:expression_end]
        consumed = end
    return "".join(chars)


def _interpolation_expression_end(expression: str) -> int:
    depth = 0
    conditional = 0
    for offset, char in enumerate(expression):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0:
            if (
                char == "?"
                and expression[offset : offset + 2]
                not in (
                    "?.",
                    "?[",
                    "??",
                )
                and (offset == 0 or expression[offset - 1] != "?")
            ):
                conditional += 1
            elif char == ":" and not (
                expression.startswith("::", offset)
                or (offset and expression[offset - 1] == ":")
            ):
                if conditional:
                    conditional -= 1
                else:
                    return offset
    return len(expression)


def _paired_ranges(text: str, opener: str, closer: str) -> list[tuple[int, int]]:
    stack = []
    ranges = []
    for offset, char in enumerate(text):
        if char == opener:
            stack.append(offset)
        elif char == closer and stack:
            ranges.append((stack.pop(), offset + 1))
    return ranges


def non_field_ranges(masked: str) -> list[tuple[int, int]]:
    # All signatures, argument lists and attributes with arguments are outside
    # the field grammar. Brace-depth alone cannot distinguish a parameter from
    # a field, because its method body has not opened yet.
    from .core import _TYPE_RE, _TYPE_BODY_START_RE

    ranges = _paired_ranges(masked, "(", ")")
    for match in _TYPE_RE.finditer(masked):
        if match.group("kind") != "enum":
            continue
        opening = _TYPE_BODY_START_RE.search(masked, match.end())
        if opening is not None and opening.group() == "{":
            closing = matching_brace(masked, opening.start())
            if closing >= 0:
                ranges.append((opening.start(), closing + 1))
    return ranges


def _build_span_index(
    ranges: list[tuple[int, int]],
) -> tuple[list[int], list[tuple[int, int]], list[int]]:
    if not ranges:
        return [], [], []
    ordered = sorted(ranges, key=lambda item: item[0])
    starts: list[int] = []
    max_ends: list[int] = []
    running_max = -1
    for lo, hi in ordered:
        starts.append(lo)
        if hi > running_max:
            running_max = hi
        max_ends.append(running_max)
    return starts, ordered, max_ends


def _span_index_contains(
    span_index: tuple[list[int], list[tuple[int, int]], list[int]], offset: int
) -> bool:
    starts, ordered, max_ends = span_index
    idx = bisect.bisect_right(starts, offset) - 1
    while idx >= 0 and max_ends[idx] > offset:
        if ordered[idx][1] > offset:
            return True
        idx -= 1
    return False


def _matching_spans(
    span_index: tuple[list[int], list[tuple[int, int]], list[int]], offset: int
) -> list[tuple[int, int]]:
    starts, ordered, max_ends = span_index
    matches: list[tuple[int, int]] = []
    idx = bisect.bisect_right(starts, offset) - 1
    while idx >= 0 and max_ends[idx] > offset:
        if ordered[idx][1] > offset:
            matches.append(ordered[idx])
        idx -= 1
    return matches


class ReferenceContext:
    def __init__(self, masked, type_ranges, namespace_ranges, destination=None):
        from .core import _namespace_at, _TypeRanges

        self.masked = masked
        self.type_ranges = (
            type_ranges
            if isinstance(type_ranges, _TypeRanges)
            else _TypeRanges(list(type_ranges))
        )
        self.namespace_ranges = namespace_ranges
        self.destination = destination if destination is not None else {}
        self.usings = list(_USING.finditer(masked))
        self._using_specs = [
            (
                _namespace_at(namespace_ranges, directive.start("name")),
                directive.group("name").replace("global::", ""),
                directive.group("alias"),
                bool(directive.group("static")),
            )
            for directive in self.usings
        ]
        self._namespace_usings_cache: dict[
            str, tuple[list[str], dict[str, str], list[str]]
        ] = {}
        self.receiver_types = []
        local_shadows = _shadows(masked, type_ranges, self.receiver_types)
        self.shadows = list(local_shadows)
        self._member_shadows_by_span: dict[tuple[int, int], list[str]] = defaultdict(
            list
        )
        for name, type_name, lo, hi in _member_shadows(masked, self.type_ranges):
            self.shadows.append((name, lo, hi))
            self._member_shadows_by_span[(lo, hi)].append(name)
            if type_name:
                self.receiver_types.append((name, type_name, lo, hi))

        local_ordered = sorted(local_shadows, key=lambda item: item[1])
        self._local_shadow_starts = [item[1] for item in local_ordered]
        self._local_shadow_items = local_ordered
        self._local_shadow_max_ends = list(
            accumulate((hi for _, _, hi in local_ordered), max)
        )

        self._shadows_by_name: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for name, lo, hi in self.shadows:
            self._shadows_by_name[name].append((lo, hi))
        self._receiver_types_by_key: dict[tuple[str, int, int], set[str]] = defaultdict(
            set
        )
        for name, type_name, lo, hi in self.receiver_types:
            self._receiver_types_by_key[(name, lo, hi)].add(type_name)

    def _usings_for_namespace(
        self, namespace: str
    ) -> tuple[list[str], dict[str, str], list[str]]:
        cached = self._namespace_usings_cache.get(namespace)
        if cached is not None:
            return cached
        aliases: dict[str, str] = {}
        usings: list[str] = []
        seen_usings: set[str] = set()
        static_usings: list[str] = []
        for scope, name, alias, is_static in self._using_specs:
            if scope and namespace != scope and not namespace.startswith(scope + "."):
                continue
            if alias:
                aliases[alias] = name
            elif is_static:
                static_usings.append(name)
            elif name not in seen_usings:
                seen_usings.add(name)
                usings.append(name)
        cached = (usings, aliases, static_usings)
        self._namespace_usings_cache[namespace] = cached
        return cached

    def _local_shadows_at(self, offset: int) -> Iterator[tuple[str, int, int]]:
        idx = bisect.bisect_right(self._local_shadow_starts, offset) - 1
        while idx >= 0 and self._local_shadow_max_ends[idx] > offset:
            name, lo, hi = self._local_shadow_items[idx]
            if offset < hi:
                yield name, lo, hi
            idx -= 1

    def names_a_value(self, name: str, offset: int, *, receiver: bool) -> bool:
        """Whether a local, or a member for ``Name.Other``, hides the type ``Name``.

        A switch arm ``Circle => 1`` reads as a lambda that declares ``Circle``,
        so a name never hides itself.
        """
        if receiver:
            return any(lo <= offset < hi for lo, hi in self._shadows_by_name.get(name, ()))
        return any(
            found == name and lo < offset
            for found, lo, _ in self._local_shadows_at(offset)
        )

    def _shadow_scopes_at(self, offset: int) -> dict[str, tuple[int, int]]:
        member_shadows = (
            (name, lo, hi)
            for lo, hi, _, _ in self.type_ranges.enclosing_at(offset)
            for name in self._member_shadows_by_span.get((lo, hi), ())
        )
        found: dict[str, tuple[int, int]] = {}
        for name, lo, hi in chain(self._local_shadows_at(offset), member_shadows):
            span = (lo, hi)
            found[name] = max(found.get(name, span), span)
        return found

    def record(self, reference: str, offset: int, *, spelling=None) -> None:
        from .core import _containing_type_range, _namespace_at

        owner = _containing_type_range(self.type_ranges, offset)
        namespace = _namespace_at(self.namespace_ranges, offset)
        usings, aliases, static_usings = self._usings_for_namespace(namespace)
        record = {
            "spelling": spelling
            if spelling is not None
            else reference.split(":", 1)[-1],
            "owner": owner[2] if owner else None,
            "namespace": namespace,
            "usings": list(usings),
            "aliases": dict(aliases),
            "static_usings": list(static_usings),
            "offset": offset,
        }
        shadowed = self._shadow_scopes_at(offset)
        record["shadowed_names"] = sorted(shadowed)
        receiver = record["spelling"].split(".", 1)[0]
        scope = shadowed.get(receiver)
        record["receiver_shadowed"] = scope is not None
        if scope is not None:
            # Use the innermost declaration even when its type is unknown: an
            # untyped lambda parameter must not inherit an outer local's type.
            types = self._receiver_types_by_key.get((receiver, scope[0], scope[1]))
            if types and len(types) == 1:
                record["receiver_type"] = next(iter(types))
        self.destination.setdefault(reference, []).append(record)


def _type_spelling(value: str) -> str | None:
    """Keep a qualified declared type, without generic argument identities."""
    value = value.strip().removeprefix("global::").removesuffix("?").strip()
    position = 0
    names = []
    while position < len(value):
        name = _IDENTIFIER.match(value, position)
        if name is None:
            return None
        names.append(name.group())
        position = _SPACE.match(value, name.end()).end()
        if position < len(value) and value[position] == "<":
            position = _generic_end(value, position)
            if position is None:
                return None
            position = _SPACE.match(value, position).end()
        if position == len(value):
            return ".".join(names)
        separator = "::" if value.startswith("::", position) else "."
        if not value.startswith(separator, position):
            return None
        position = _SPACE.match(value, position + len(separator)).end()
    return None


def _parameter_types(parameters: str) -> dict[str, str]:
    from .core import _split_top_level

    result = {}
    for part, _ in _split_top_level(parameters, angle_brackets=True):
        declaration = re.sub(r"^\s*(?:\[[^\]]*\]\s*)*", "", part)
        declaration = declaration.split("=", 1)[0].strip()
        declaration = re.sub(
            r"^(?:(?:this|ref|out|in|params|scoped|readonly)\s+)+", "", declaration
        )
        match = re.fullmatch(r"(?P<type>.+?)\s+(?P<name>[A-Za-z_]\w*)", declaration)
        if match and (type_name := _type_spelling(match.group("type"))):
            result[match.group("name")] = type_name
    return result


def _member_shadows(masked: str, type_ranges):
    from .core import (
        _FIELD_RE,
        _PROPERTY_RE,
        _containing_type_range,
        _field_declarators,
    )

    excluded_index = _build_span_index(non_field_ranges(masked))
    from .core import _brace_index

    depths, _pairs = _brace_index(masked)
    for pattern in (_FIELD_RE, _PROPERTY_RE):
        for match in pattern.finditer(masked):
            owner = _containing_type_range(type_ranges, match.start())
            if owner is None or depths[match.start()] != depths[owner[0] + 1]:
                continue
            if _span_index_contains(excluded_index, match.start("name")):
                continue
            type_name = _type_spelling(match.group("type"))
            if type_name in {
                "class",
                "struct",
                "record",
                "interface",
                "enum",
                "namespace",
            }:
                continue
            names = (
                _field_declarators(masked, match)
                if pattern is _FIELD_RE
                else [(match.group("name"), match.start("name"))]
            )
            for name, _ in names:
                yield name, type_name, owner[0], owner[1]


def _shadows(
    masked: str, type_ranges, receiver_types=None
) -> list[tuple[str, int, int]]:
    from .core import (
        _METHOD_RE,
        _parameter_names,
        _declaration_semicolon,
    )

    shadows = []
    parentheses_index = _build_span_index(_paired_ranges(masked, "(", ")"))
    from .core import _brace_index

    _depths, brace_pairs = _brace_index(masked)
    for method in _METHOD_RE.finditer(masked):
        opening = method.end() - 1
        end = (
            brace_pairs.get(opening, -1)
            if masked[opening] == "{"
            else _declaration_semicolon(masked, opening)
        )
        if end is None or end < 0:
            continue
        for name in _parameter_names(method.group("params")):
            shadows.append((name, method.start("params"), end))
        if receiver_types is not None:
            receiver_types.extend(
                (name, type_name, method.start("params"), end)
                for name, type_name in _parameter_types(method.group("params")).items()
            )
        block_stack = [opening] if masked[opening] == "{" else []
        cursor = opening + 1
        for local in _LOCAL_DECLARATION.finditer(masked, opening + 1, end):
            if _span_index_contains(parentheses_index, local.start("name")):
                continue
            # Restrict a local's shadow to its enclosing block, not the rest of
            # the type. Explicit qualified type names are resolved separately.
            if masked[opening] == "{":
                target = local.start()
                while cursor < target:
                    ch = masked[cursor]
                    if ch == "{":
                        block_stack.append(cursor)
                    elif ch == "}" and block_stack:
                        block_stack.pop()
                    cursor += 1
                scope_end = (
                    brace_pairs.get(block_stack[-1], -1) if block_stack else -1
                )
                if scope_end == -1:
                    scope_end = end
            else:
                scope_end = end
            shadows.append((local.group("name"), local.start("name"), scope_end))
            if receiver_types is not None:
                type_name = _type_spelling(local.group("type"))
                if type_name == "var":
                    initializer = _VAR_NEW_INIT.match(masked, local.end(), scope_end)
                    type_name = (
                        _type_spelling(initializer.group("type"))
                        if initializer is not None
                        else None
                    )
                if type_name:
                    receiver_types.append(
                        (local.group("name"), type_name, local.start("name"), scope_end)
                    )
    for loop in _LOOP_VARIABLE.finditer(masked):
        end = _loop_end(masked, loop.start("open"))
        if end is None:
            continue
        shadows.append((loop.group("name"), loop.start("name"), end))
        type_name = _type_spelling(loop.group("type"))
        if receiver_types is not None and type_name and type_name != "var":
            receiver_types.append(
                (loop.group("name"), type_name, loop.start("name"), end)
            )
    for function in re.finditer(
        r"(?P<params>\([^;{}()]*\)|\b[A-Za-z_]\w*)\s*=>", masked
    ):
        parameters = function.group("params")
        if parameters.startswith("("):
            parameters = parameters[1:-1]
        names = _parameter_names(parameters)
        opening = _SPACE.match(masked, function.end()).end()
        if opening >= len(masked):
            continue
        end = (
            matching_brace(masked, opening)
            if masked[opening] == "{"
            else _expression_end(masked, opening)
        )
        if end >= 0:
            shadows.extend((name, function.start("params"), end) for name in names)
    return shadows


def _loop_end(masked: str, opening: int) -> int | None:
    """The end of the statement that ``for (...)`` or ``foreach (...)`` repeats."""
    from .core import _matching_paren

    closing = _matching_paren(masked, opening)
    if closing is None:
        return None
    body = re.compile(r"[{;]").search(masked, closing)
    if body is None:
        return None
    if body.group() == ";":
        return body.start()
    end = matching_brace(masked, body.start())
    return end if end >= 0 else None


def _expression_end(masked: str, start: int) -> int:
    depth = 0
    for offset in range(start, len(masked)):
        char = masked[offset]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return offset
            depth -= 1
        elif char in ",;" and depth == 0:
            return offset
    return len(masked)


def _generic_end(masked: str, opening: int) -> int | None:
    depth = 0
    for offset in range(opening, len(masked)):
        char = masked[offset]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                return offset + 1
        elif char in ";{}()":
            return None
    return None


def collect_binding_references(masked, type_ranges, declarations, state, append_ref):
    from .core import (
        _containing_type_range,
        _matching_paren,
        _argument_arity,
        _split_top_level,
        _NAMESPACE_RE,
    )

    if state.context is not None:
        shadows_by_name = state.context._shadows_by_name
    else:
        shadows_by_name = defaultdict(list)
        for bound, lo, hi in _shadows(masked, type_ranges):
            shadows_by_name[bound].append((lo, hi))
    signatures_index = _build_span_index(_paired_ranges(masked, "(", ")"))
    # Attribute lists occur at a declaration boundary, including parameters.
    attributes = re.compile(r"(?m)(?:^|(?<=[;{}(,\]]))\s*\[(?P<body>[^\]\n]*)\]")
    attribute_ranges = []
    ignored_ranges = [item.span() for item in _NAMESPACE_RE.finditer(masked)]
    if state.context is not None:
        ignored_ranges.extend(item.span() for item in state.context.usings)
    ignored_index = _build_span_index(ignored_ranges)
    for attribute in attributes.finditer(masked):
        before = masked[max(0, attribute.start() - 80) : attribute.start()].rstrip()
        chained = (
            attribute_ranges
            and not masked[attribute_ranges[-1][1] : attribute.start()].strip()
        )
        if before and (
            before[-1].isalnum()
            or before[-1] in ".)"
            or (before[-1] == "]" and not chained)
        ):
            continue
        following = _SPACE.match(masked, attribute.end()).end()
        if following < len(masked) and masked[following] in ";),=.?:":
            continue
        attribute_ranges.append(attribute.span())
        body = attribute.group("body")
        for part, offset in _split_top_level(
            body, attribute.start("body"), angle_brackets=True
        ):
            match = re.match(
                r"\s*(?:(?:assembly|module|return|field|method|param|property|type):\s*)?(?P<name>(?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)",
                part,
            )
            if match:
                name = match.group("name").replace("global::", "")
                append_ref(
                    "@attribute:" + name,
                    offset + match.start("name"),
                    state,
                    spelling=name,
                )

    attribute_index = _build_span_index(attribute_ranges)
    is_enumerator = enumerator_test(masked)
    types_by_simple: dict[str, set[str]] = defaultdict(set)
    for item in type_ranges:
        types_by_simple[item[2].rsplit(".", 1)[-1]].add(item[2])

    consumed = -1
    for token in _IDENTIFIER.finditer(masked):
        start = token.start()
        if start < consumed or start in declarations:
            continue
        if _span_index_contains(ignored_index, start):
            continue
        before = masked[max(0, start - 80) : start].rstrip()
        name = token.group()
        if before.endswith((".", "::")):
            called = masked.startswith("(", _SPACE.match(masked, token.end()).end())
            if follows_expression(masked, start) and not called:
                append_ref(EXPRESSION_MEMBER_PREFIX + name, start, state, spelling=name)
            continue
        shadowed = any(lo <= start < hi for lo, hi in shadows_by_name.get(name, ()))
        if _span_index_contains(attribute_index, start):
            continue
        names = [name]
        position = token.end()
        generic_receiver = False
        while True:
            position = _SPACE.match(masked, position).end()
            if position < len(masked) and masked[position] == "<":
                end = _generic_end(masked, position)
                if end is None:
                    break
                generic_receiver = True
                position = end
                position = _SPACE.match(masked, position).end()
            if position >= len(masked) or masked[position] != ".":
                break
            next_name = _IDENTIFIER.match(
                masked, _SPACE.match(masked, position + 1).end()
            )
            if next_name is None:
                break
            names.append(next_name.group())
            position = next_name.end()
        if shadowed:
            # The value's own members still count, its name does not.
            if len(names) == 1 or masked.startswith("(", position):
                continue
        consumed = position
        if len(names) > 1:
            spelling = ".".join(names)
            append_ref("@member:" + spelling, start, state, spelling=spelling)
            if generic_receiver:
                receiver = ".".join(names[:-1])
                owner = _containing_type_range(type_ranges, start)
                local = types_by_simple.get(names[-2], ())
                exact = f"{owner[2]}.{receiver}" if owner else receiver
                if exact in local:
                    append_ref("@type:" + exact, start, state, spelling=receiver)
            if (
                state.context is not None
                and position < len(masked)
                and masked[position] == "("
            ):
                closing = _matching_paren(masked, position)
                if closing is not None:
                    state.context.destination["@member:" + spelling][-1]["arity"] = (
                        _argument_arity(masked[position + 1 : closing])
                    )
        elif not (position < len(masked) and masked[position] == "("):
            # Bare names in value positions may be method-group conversions.
            # The project binder still requires an exact enclosing type or a
            # proven using-static provider; locals and parameters were removed.
            if _is_bare_value(before, masked, position) and not is_enumerator(start):
                if not any(
                    _looks_like_signature(masked, lo, hi)
                    for lo, hi in _matching_spans(signatures_index, start)
                ):
                    append_ref("@member:" + name, start, state, spelling=name)


def enumerator_test(masked: str) -> Callable[[int], bool]:
    """A test for ``Circle`` in ``enum Kind { Circle, Square = 2 }``."""
    bodies = _build_span_index(
        [
            (body.start("open"), matching_brace(masked, body.start("open")) + 1)
            for body in _ENUM_BODY.finditer(masked)
        ]
    )

    def is_enumerator(offset: int) -> bool:
        return _span_index_contains(bodies, offset) and _ENUMERATOR_BEFORE.search(
            masked, max(0, offset - 200), offset
        ) is not None

    return is_enumerator


def _is_bare_value(before: str, masked: str, end: int) -> bool:
    if not _VALUE_BEFORE.search(before):
        return False
    if _VALUE_DELIM.match(masked, end):
        return True
    return before.endswith("?") and masked.startswith(":", _SPACE.match(masked, end).end())


def _looks_like_signature(masked: str, start: int, end: int) -> bool:
    pos = _SPACE.match(masked, end).end()
    return masked.startswith("{", pos) or masked.startswith("=>", pos)
