from __future__ import annotations

import bisect
import re
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from skylos.visitors.base import Definition
from skylos.visitors.languages.csharp._lex import (
    GENERIC_ARGUMENTS,
    TYPE_NAME,
    mask_comments_and_strings,
    matching_brace,
)
from skylos.visitors.languages.csharp.type_mentions import type_mentions
from skylos.visitors.languages.csharp.bindings import (
    enumerator_test,
    EXPRESSION_MEMBER_PREFIX,
    SELF_CALL_PREFIX,
    ReferenceContext,
    _build_span_index,
    _paired_ranges,
    _span_index_contains,
    collect_binding_references,
    follows_expression,
    non_field_ranges,
    reference_expression_mask,
)

_DECL_START = r"(?m)(?:^|(?<=[;{}]))\s*"
_ATTRIBUTES = r"(?:\[[^\]\n]*\]\s*)*"
_FLAT = r"[^;{}()]*"
_BALANCED = rf"{_FLAT}(?:\({_FLAT}(?:\({_FLAT}\){_FLAT})*\){_FLAT})*"
_TYPE_RE = re.compile(
    _DECL_START
    + r"(?P<attrs>"
    + _ATTRIBUTES
    + r")"
    + r"(?P<mods>(?:(?:public|private|protected|internal|file|static|"
    r"sealed|abstract|partial|readonly|unsafe)\s+)*)"
    r"(?P<kind>record(?:\s+(?:class|struct))?|(?:ref\s+)?struct|class|interface|enum)\s+"
    r"(?P<name>[A-Za-z_]\w*)"
)
_METHOD_RE = re.compile(
    _DECL_START
    + r"(?P<attrs>"
    + _ATTRIBUTES
    + r")"
    + r"(?P<mods>(?:(?:public|private|protected|internal|static|async|virtual|"
    r"override|sealed|abstract|extern|partial|readonly|unsafe|new)\s+)*)"
    r"(?P<rtype>" + TYPE_NAME + r"\s+)+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?P<generic><[^<>;{}()=]*>)?\s*"
    r"\((?P<params>" + _BALANCED + r")\)\s*"
    r"(?:where\s+[^{=>]+)?(?:\{|=>)"
)
# Declared in an interface, ``abstract``, ``extern``, ``partial`` or a delegate.
_BODYLESS_METHOD_RE = re.compile(
    _DECL_START
    + _ATTRIBUTES
    + r"(?:(?:public|private|protected|internal|static|async|virtual|delegate|"
    r"override|sealed|abstract|extern|partial|readonly|unsafe|new)\s+)*"
    r"(?:" + TYPE_NAME + r"\s+)+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^<>;{}()=]*>)?\s*"
    r"\(" + _BALANCED + r"\)\s*(?:where\s+[^{=>;]+)?;"
)
_FIELD_RE = re.compile(
    _DECL_START
    + r"(?P<attrs>"
    + _ATTRIBUTES
    + r")"
    + r"(?P<mods>(?:(?:public|private|protected|internal|static|readonly|"
    r"volatile|const|unsafe|new)\s+)*)"
    r"(?P<type>" + TYPE_NAME + r")\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?=[;,]|=(?!>))"
)
_PROPERTY_RE = re.compile(
    _DECL_START
    + _ATTRIBUTES
    + r"(?:(?:public|private|protected|internal|static|virtual|override|"
    r"abstract|sealed|new|required|readonly)\s+)*"
    r"(?P<type>" + TYPE_NAME + r")\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:\{|=>)"
)
_CONSTRUCTOR_RE = re.compile(
    _DECL_START
    + r"(?P<attrs>"
    + _ATTRIBUTES
    + r")"
    + r"(?P<mods>(?:(?:public|private|protected|internal|static|extern|unsafe)\s+)*)"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<params>(?:[^;{}()]|\([^;{}()]*\))*)\)\s*"
    r"(?:\:[^{;]+)?(?:\{|=>)"
)
_CONSTRUCTOR_CALL_RE = re.compile(
    r"\bnew\s+(?:[A-Za-z_][\w.]*\.)?(?P<name>[A-Za-z_]\w*)\s*(?:<[^;{}()]+>)?\s*\("
    r"|\bnew\s*\("
    r"|:\s*this\s*\("
)
_SERIALIZATION_CONSTRUCTOR_RE = re.compile(
    r"^\s*(?:[\w.]+\.)?SerializationInfo\s+\w+\s*,\s*(?:[\w.]+\.)?StreamingContext\s+\w+\s*$"
)
_CALL_RE = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(?:<[^;{}()]+>)?\s*\("
)
_NEW_TYPE_RE = re.compile(r"\bnew\s+(?P<name>[A-Za-z_][\w.]*)(?:<[^;{}()]+>)?\s*[({]")
_TYPE_BODY_START_RE = re.compile(r"[;{]")
_NAMESPACE_RE = re.compile(
    _DECL_START
    + r"namespace\s+(?P<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(?P<end>[;{])"
)
_TYPE_TOKEN_RE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
# C# reads ``Map<string, int>`` as a type when one of these follows it, and
# ``a < b, c > d`` as two comparisons.
_GENERIC_USE_RE = re.compile(
    rf"(?<=\w)\s*{GENERIC_ARGUMENTS}(?=\s*(?:[][(){{}}:;,.?]|[!=]=|$))"
)
_GLOBAL_ALIAS_RE = re.compile(r"\bglobal\s*::\s*")
_GENERIC_ARGS_RE = re.compile(
    r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*<(?P<args>[^<>;{}]+)>"
)
_ATTRIBUTE_NAME_RE = re.compile(
    r"(?:^|[\[,])\s*(?:[a-z]+\s*:\s*)?(?P<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
)
_INERT_ATTRIBUTES = frozenset(
    {
        "AllowNull",
        "AttributeUsage",
        "CLSCompliant",
        "CallerArgumentExpression",
        "CallerFilePath",
        "CallerLineNumber",
        "CallerMemberName",
        "ComVisible",
        "CompilerGenerated",
        "Conditional",
        "DebuggerBrowsable",
        "DebuggerDisplay",
        "DebuggerHidden",
        "DebuggerNonUserCode",
        "DebuggerStepThrough",
        "DisallowNull",
        "DllImport",
        "DoesNotReturn",
        "DoesNotReturnIf",
        "DynamicallyAccessedMembers",
        "EditorBrowsable",
        "ExcludeFromCodeCoverage",
        "Experimental",
        "FieldOffset",
        "Flags",
        "GeneratedCode",
        "Guid",
        "LibraryImport",
        "MaybeNull",
        "MaybeNullWhen",
        "MemberNotNull",
        "MemberNotNullWhen",
        "MethodImpl",
        "NonSerialized",
        "NotNull",
        "NotNullIfNotNull",
        "NotNullWhen",
        "Obsolete",
        "Pure",
        "RequiresAssemblyFiles",
        "RequiresDynamicCode",
        "RequiresUnreferencedCode",
        "Serializable",
        "SkipLocalsInit",
        "StackTraceHidden",
        "StructLayout",
        "SupportedOSPlatform",
        "SuppressMessage",
        "ThreadStatic",
        "UnconditionalSuppressMessage",
        "UnsupportedOSPlatform",
    }
)
_REFLECTED_MEMBERS_RE = re.compile(
    r"\btypeof\s*\(\s*(?:[A-Za-z_]\w*\s*\.\s*)*(?P<name>[A-Za-z_]\w*)\s*\)\s*"
    r"(?:\.\s*GetTypeInfo\s*\(\s*\)\s*)?\.\s*"
    r"(?:GetMethods|GetRuntimeMethods|GetMembers|GetDeclaredMethods|"
    r"DeclaredMethods|DeclaredMembers)\b"
)
_GLOBAL_USINGS_KEY = "@global-usings"
_TypeRange = tuple[int, int, str, bool]
_NamespaceRange = tuple[int, int, str]

_CLASS_KIND = "class"
_KIND_MAP = dict.fromkeys(
    ("class", "interface", "struct", "record", "enum"), _CLASS_KIND
)
_NON_CALL_KEYWORDS = {
    "catch",
    "for",
    "foreach",
    "if",
    "lock",
    "return",
    "switch",
    "using",
    "while",
}


class _TypeScopeIndex:
    def __init__(self, spans: Sequence[tuple[int, int]]) -> None:
        self.positions: list[int] = []
        self.owners: list[int | None] = []
        self.parents: list[int | None] = [None] * len(spans)
        active: list[int] = []
        for offset, opening, index in self._events(spans):
            if opening:
                self.parents[index] = active[-1] if active else None
                active.append(index)
            else:
                active.pop()
            self.positions.append(offset)
            self.owners.append(active[-1] if active else None)

    @staticmethod
    def _events(spans: Sequence[tuple[int, int]]) -> list[tuple[int, bool, int]]:
        # Paired braces are disjoint or nested. If two declarations share an
        # opening brace, the earlier declaration is the innermost owner.
        events = []
        seen_starts = set()
        for index, (start, end) in enumerate(spans):
            if start in seen_starts:
                continue
            seen_starts.add(start)
            events.append((start, True, index))
            events.append((end + 1, False, index))
        return sorted(events)

    def at(self, offset: int) -> int | None:
        index = bisect.bisect_right(self.positions, offset) - 1
        return self.owners[index] if index >= 0 else None


class _TypeRanges(Sequence[_TypeRange]):
    def __init__(
        self, ranges: list[_TypeRange], scopes: _TypeScopeIndex | None = None
    ) -> None:
        self._ranges = ranges
        self._scopes = scopes or _TypeScopeIndex([(lo, hi) for lo, hi, _, _ in ranges])

    def __len__(self) -> int:
        return len(self._ranges)

    def __getitem__(self, index):
        return self._ranges[index]

    def __iter__(self) -> Iterator[_TypeRange]:
        return iter(self._ranges)

    def owner_at(self, offset: int) -> _TypeRange | None:
        index = self._scopes.at(offset)
        return None if index is None else self._ranges[index]

    def enclosing_at(self, offset: int) -> Iterator[_TypeRange]:
        index = self._scopes.at(offset)
        while index is not None:
            span = self._ranges[index]
            if offset < span[1]:
                yield span
            index = self._scopes.parents[index]


class CSharpDefinition(Definition):
    __slots__ = (
        "csharp_signature",
        "csharp_arity",
        "csharp_min_arity",
        "csharp_max_arity",
        "csharp_modifiers",
        "csharp_has_attributes",
        "csharp_type_kind",
        "csharp_base_types",
        "csharp_interface_methods",
        "csharp_is_extension",
        "csharp_entrypoint_owner",
        "csharp_run_by_attribute",
    )

    def __init__(self, name: str, kind: str, file_path: str, line: int) -> None:
        super().__init__(name, kind, file_path, line)
        self.csharp_signature: str | None = None
        self.csharp_arity: int | None = None
        self.csharp_min_arity: int | None = None
        self.csharp_max_arity: int | None = None
        self.csharp_modifiers: frozenset[str] = frozenset()
        self.csharp_has_attributes = False
        self.csharp_type_kind: str | None = None
        self.csharp_base_types: tuple[str, ...] = ()
        self.csharp_interface_methods: frozenset[str] = frozenset()
        self.csharp_is_extension = False
        self.csharp_entrypoint_owner = False
        self.csharp_run_by_attribute = False


class _MethodBodies:
    """Which declared method an offset is inside of."""

    def __init__(self, masked: str, declared: dict[int, Definition]) -> None:
        self._spans = []
        for match in _METHOD_RE.finditer(masked):
            definition = declared.get(match.start("name"))
            if definition is None:
                continue
            opening = match.end() - 1
            end = (
                matching_brace(masked, opening)
                if masked[opening] == "{"
                else _declaration_semicolon(masked, opening)
            )
            if end is not None and end >= 0:
                self._spans.append((opening, end, definition))
        self._starts = [start for start, _, _ in self._spans]

    def at(self, offset: int) -> Definition | None:
        index = bisect.bisect_right(self._starts, offset) - 1
        if index < 0 or offset >= self._spans[index][1]:
            return None
        return self._spans[index][2]


def _is_named(definition: Definition | None, name: str) -> bool:
    return definition is not None and definition.simple_name == name


@dataclass
class _RefState:
    file_path: str
    bodies: _MethodBodies
    refs: list[tuple[str, str]] = field(default_factory=list)
    seen: set[tuple[str, int]] = field(default_factory=set)
    context: ReferenceContext | None = None
    known_types: frozenset[str] = frozenset()


def scan_symbols(
    file_path: str,
    source: str,
    *,
    reference_context: dict[str, list[dict]] | None = None,
) -> tuple[list[Definition], list[tuple[str, str]], list[dict]]:
    masked = mask_comments_and_strings(source)
    namespace_ranges = _namespace_ranges(masked)
    type_ranges = _type_ranges(masked, namespace_ranges)
    defs = _type_defs(file_path, source, masked, type_ranges, namespace_ranges)
    interfaces = {item.name for item in defs if item.csharp_type_kind == "interface"}
    methods, declared, method_decl_offsets = _method_defs(
        file_path, source, masked, type_ranges, interfaces
    )
    _mark_reflected_members(masked, methods)
    reference_mask = _GLOBAL_ALIAS_RE.sub(
        lambda prefix: " " * len(prefix.group()),
        reference_expression_mask(source, masked),
    )
    fields = _field_defs(file_path, source, masked, type_ranges, reference_mask)
    entrypoint_owners: set[str] = set()
    for method in methods:
        if method.simple_name == "Main" and "static" in method.csharp_modifiers:
            entrypoint_owners.add(method.name.rpartition(".")[0])
        elif (
            method.csharp_run_by_attribute and "partial" not in method.csharp_modifiers
        ):
            # A test runner or host that finds ``[Fact] void Adds()`` builds
            # the class around it. ``partial`` methods are only written for us.
            owner = method.name.rpartition(".")[0]
            while owner:
                entrypoint_owners.add(owner)
                owner = owner.rpartition(".")[0]
    for definition in defs:
        if definition.name in entrypoint_owners:
            definition.csharp_entrypoint_owner = True
            definition.references = max(1, definition.references)
    refs = _refs(
        file_path,
        reference_mask,
        type_ranges,
        namespace_ranges,
        declared,
        method_decl_offsets,
        reference_context,
    )
    if reference_context is not None:
        global_usings = _global_usings(masked)
        if global_usings:
            reference_context[_GLOBAL_USINGS_KEY] = [global_usings]
    return defs + methods + fields, refs, []


def _global_usings(masked: str) -> dict | None:
    usings: list[str] = []
    static_usings: list[str] = []
    aliases: dict[str, str] = {}
    for directive in re.finditer(
        r"(?m)^\s*global\s+using\s+"
        r"(?:(?P<alias>[A-Za-z_]\w*)\s*=\s*|(?P<static>static)\s+)?"
        r"(?P<name>(?:global::)?[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*)\s*;",
        masked,
    ):
        name = directive.group("name").replace("global::", "")
        if directive.group("alias"):
            aliases[directive.group("alias")] = name
        elif directive.group("static"):
            static_usings.append(name)
        else:
            usings.append(name)
    if not usings and not static_usings and not aliases:
        return None
    return {"usings": usings, "static_usings": static_usings, "aliases": aliases}


def _attribute_names(attrs: str) -> set[str]:
    names: set[str] = set()
    depth = 0
    segment_start = 0
    segments: list[str] = []
    for index, char in enumerate(attrs):
        if char in "([{":
            if char == "[" and depth == 0:
                segment_start = index
            depth += 1
        elif char in ")]}":
            depth -= 1
            if char == "]" and depth == 0:
                segments.append(attrs[segment_start : index + 1])
    for segment in segments:
        for part, _ in _split_top_level(segment[1:-1], angle_brackets=True):
            match = _ATTRIBUTE_NAME_RE.match(part)
            if match:
                name = match.group("name").rsplit(".", 1)[-1]
                names.add(name.removesuffix("Attribute") or name)
    return names


def _consumed_by_attribute(attrs: str) -> bool:
    return bool(_attribute_names(attrs) - _INERT_ATTRIBUTES)


def _mark_reflected_members(masked: str, methods: list[Definition]) -> None:
    reflected = {
        match.group("name") for match in _REFLECTED_MEMBERS_RE.finditer(masked)
    }
    if not reflected:
        return
    for method in methods:
        owner = method.name.rpartition(".")[0].rsplit(".", 1)[-1]
        if owner in reflected:
            method.references = max(1, method.references)


def _type_defs(
    file_path: str,
    source: str,
    masked: str,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
) -> list[Definition]:
    defs: list[Definition] = []
    for match in _TYPE_RE.finditer(masked):
        name = _qualified_type_name(match, type_ranges, namespace_ranges)
        line = _line_for_offset(source, match.start("name"))
        definition = CSharpDefinition(
            name, _KIND_MAP.get(match.group("kind"), _CLASS_KIND), file_path, line
        )
        definition.csharp_modifiers = frozenset(match.group("mods").split())
        definition.csharp_has_attributes = bool(match.group("attrs").strip())
        definition.csharp_type_kind = match.group("kind").split()[0]
        definition.csharp_base_types = _base_type_names(masked, match)
        if definition.csharp_type_kind == "interface":
            definition.csharp_interface_methods = _interface_method_names(masked, match)
        definition.is_exported = _is_exported(match.group("mods"))
        if definition.is_exported or _consumed_by_attribute(match.group("attrs")):
            definition.references = 1
        defs.append(definition)
    return defs


def _method_defs(
    file_path: str,
    source: str,
    masked: str,
    type_ranges: _TypeRanges,
    interfaces: set[str],
) -> tuple[list[Definition], dict[int, Definition], set[int]]:
    """Methods, the same by the offset of their name, and every declared name."""
    defs: list[Definition] = []
    declared: dict[int, Definition] = {}
    method_decl_offsets: set[int] = set()
    for match in _METHOD_RE.finditer(masked):
        name = match.group("name")
        if name in _NON_CALL_KEYWORDS:
            continue
        if match.group("rtype").split()[-1] in _KIND_MAP:
            continue
        owner_range = _containing_type_range(type_ranges, match.start())
        if owner_range and not _is_direct_member(masked, owner_range, match.start()):
            continue
        method_decl_offsets.add(match.start("name"))
        if owner_range and name == owner_range[2].rsplit(".", 1)[-1]:
            continue
        line = _line_for_offset(source, match.start("name"))
        owner = owner_range[2] if owner_range else None
        definition = CSharpDefinition(
            f"{owner}.{name}" if owner else name, "method", file_path, line
        )
        definition.csharp_modifiers = frozenset(match.group("mods").split())
        definition.csharp_has_attributes = bool(match.group("attrs").strip())
        definition.csharp_is_extension = bool(
            re.match(r"\s*(?:\[[^\]]*\]\s*)*this\s+", match.group("params"))
        )
        definition.csharp_signature = _parameter_signature(match.group("params"))
        definition.csharp_arity = _parameter_arity(match.group("params"))
        (
            definition.csharp_min_arity,
            definition.csharp_max_arity,
        ) = _parameter_arity_range(match.group("params"))
        definition.is_exported = (
            _is_exported(match.group("mods"))
            or (name == "Main" and "static" in definition.csharp_modifiers)
            or (
                owner in interfaces
                and not definition.csharp_modifiers & {"private", "internal"}
            )
        )
        definition.csharp_run_by_attribute = _consumed_by_attribute(
            match.group("attrs")
        )
        if definition.is_exported or definition.csharp_run_by_attribute:
            definition.references = 1
        defs.append(definition)
        declared[match.start("name")] = definition
    for match in _BODYLESS_METHOD_RE.finditer(masked):
        owner_range = _containing_type_range(type_ranges, match.start())
        if owner_range is None or _is_direct_member(
            masked, owner_range, match.start()
        ):
            method_decl_offsets.add(match.start("name"))
    defs.extend(_constructor_defs(file_path, source, masked, type_ranges))
    return defs, declared, method_decl_offsets


def _constructor_defs(
    file_path: str,
    source: str,
    masked: str,
    type_ranges: _TypeRanges,
) -> list[Definition]:
    """Private constructors with parameters, the only ones Roslyn IDE0051 reports.

    Other constructors are the instantiation surface for ``new``, dependency
    injection, model binding and serializers; the type is the dead-code unit.
    """
    defs: list[Definition] = []
    for match in _CONSTRUCTOR_RE.finditer(masked):
        owner_range = _containing_type_range(type_ranges, match.start())
        if owner_range is None:
            continue
        simple_owner = owner_range[2].rsplit(".", 1)[-1]
        params = match.group("params")
        mods = match.group("mods").split()
        if (
            match.group("name") != simple_owner
            or not _is_direct_member(masked, owner_range, match.start())
            or owner_range[3]
            or match.group("attrs").strip()
            or set(mods) & {"public", "protected", "internal", "static", "extern"}
            or not params.strip()
            or _SERIALIZATION_CONSTRUCTOR_RE.match(params)
            or re.fullmatch(rf"\s*{re.escape(simple_owner)}\s+\w+\s*", params)
        ):
            continue
        definition = CSharpDefinition(
            f"{owner_range[2]}.{simple_owner}",
            "method",
            file_path,
            _line_for_offset(source, match.start("name")),
        )
        definition.csharp_modifiers = frozenset(mods)
        definition.csharp_signature = _parameter_signature(params)
        definition.csharp_arity = _parameter_arity(params)
        (
            definition.csharp_min_arity,
            definition.csharp_max_arity,
        ) = _parameter_arity_range(params)
        if _private_constructor_called(
            masked,
            owner_range,
            simple_owner,
            definition.csharp_min_arity,
            definition.csharp_max_arity,
        ):
            definition.references = 1
        defs.append(definition)
    return defs


def _private_constructor_called(
    masked: str,
    owner_range: _TypeRange,
    name: str,
    minimum: int,
    maximum: int | None,
) -> bool:
    if re.search(rf"\btypeof\s*\(\s*(?:[\w.]+\.)?{re.escape(name)}\s*\)", masked):
        return True
    for call in _CONSTRUCTOR_CALL_RE.finditer(masked, owner_range[0], owner_range[1]):
        called = call.group("name")
        if called is not None and called != name:
            continue
        close_paren = _matching_paren(masked, call.end() - 1)
        if close_paren is None:
            continue
        for arity in _argument_arities(masked[call.end() : close_paren]):
            if minimum <= arity and (maximum is None or arity <= maximum):
                return True
    return False


_FIELD_IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")


def _brace_index(text: str) -> tuple[list[int], dict[int, int]]:
    depths = [0] * (len(text) + 1)
    stack: list[int] = []
    pairs: dict[int, int] = {}
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
            stack.append(idx)
        elif ch == "}":
            depth -= 1
            if stack:
                pairs[stack.pop()] = idx
        depths[idx + 1] = depth
    return depths, pairs


def _advance_block_stack(
    masked: str, cursor: int, target: int, block_stack: list[int]
) -> int:
    while cursor < target:
        ch = masked[cursor]
        if ch == "{":
            block_stack.append(cursor)
        elif ch == "}" and block_stack:
            block_stack.pop()
        cursor += 1
    return cursor


def _collect_method_local_shadows(
    masked: str,
    method_open: int,
    method_end: int,
    pairs: dict[int, int],
    local_shadows: dict[str, list[tuple[int, int]]],
) -> None:
    block_stack = [method_open]
    cursor = method_open + 1
    # A lambda in an initializer can declare locals before later declarators.
    declarations = sorted(
        (offset, name)
        for declaration in _FIELD_RE.finditer(masked, method_open + 1, method_end)
        for name, offset in _field_declarators(masked, declaration)
    )
    for offset, name in declarations:
        cursor = _advance_block_stack(masked, cursor, offset, block_stack)
        close = pairs.get(block_stack[-1], -1) if block_stack else -1
        if close != -1:
            local_shadows[name].append((offset, close))


def _record_method_shadows(
    masked: str,
    method: re.Match[str],
    pairs: dict[int, int],
    param_shadows: dict[str, list[tuple[int, int, int, int]]],
    local_shadows: dict[str, list[tuple[int, int]]],
) -> None:
    parameter_start, parameter_end = method.span("params")
    method_open = method.end() - 1
    is_block = masked[method_open] == "{"
    method_end = (
        pairs.get(method_open, -1)
        if is_block
        else _declaration_semicolon(masked, method_open)
    )
    if method_end is None or method_end == -1:
        return
    span = (parameter_start, parameter_end, method_open, method_end)
    for pname in _parameter_names(method.group("params")):
        param_shadows[pname].append(span)
    if is_block:
        _collect_method_local_shadows(
            masked, method_open, method_end, pairs, local_shadows
        )


def _build_class_field_index(
    masked: str,
    owner_range: _TypeRange,
    depths: list[int],
    pairs: dict[int, int],
) -> tuple[
    dict[str, list[int]],
    dict[str, list[tuple[int, int, int, int]]],
    dict[str, list[tuple[int, int]]],
]:
    body_start = owner_range[0] + 1
    body_end = owner_range[1]
    owner_depth = depths[body_start]

    ident_offsets: dict[str, list[int]] = defaultdict(list)
    for match in _FIELD_IDENT_RE.finditer(masked, body_start, body_end):
        ident_offsets[match.group()].append(match.start())

    param_shadows: dict[str, list[tuple[int, int, int, int]]] = defaultdict(list)
    local_shadows: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for method in _METHOD_RE.finditer(masked, body_start, body_end):
        if depths[method.start()] == owner_depth:
            _record_method_shadows(
                masked, method, pairs, param_shadows, local_shadows
            )

    return ident_offsets, param_shadows, local_shadows


def _get_class_field_index(
    cache: dict,
    ref_text: str,
    owner_range: _TypeRange,
    ref_depths: list[int],
    ref_pairs: dict[int, int],
):
    class_index = cache.get(owner_range)
    if class_index is None:
        class_index = _build_class_field_index(
            ref_text, owner_range, ref_depths, ref_pairs
        )
        cache[owner_range] = class_index
    return class_index


def _is_direct_field_match(
    match: re.Match[str],
    owner_range: _TypeRange | None,
    masked_depths: list[int],
    excluded_index,
) -> bool:
    if owner_range is None or owner_range[3] or match.group("attrs").strip():
        return False
    if masked_depths[match.start()] != masked_depths[owner_range[0] + 1]:
        return False
    return not _span_index_contains(excluded_index, match.start("name"))


def _layout_type_names(masked: str) -> set[str]:
    return {
        match.group("name")
        for match in _TYPE_RE.finditer(masked)
        if "StructLayout" in _attribute_names(match.group("attrs"))
    }


def _field_defs_for_match(
    file_path: str,
    masked: str,
    match: re.Match[str],
    owner_range: _TypeRange,
    *,
    ref_text: str,
    newline_offsets: list[int],
    layout_types: set[str],
    class_index_getter,
) -> list[Definition]:
    is_exported = bool(
        re.search(r"\b(public|protected|internal)\b", match.group("mods"))
    )
    always_live = is_exported or owner_range[2].rsplit(".", 1)[-1] in layout_types
    class_index = None if always_live else class_index_getter(owner_range)
    built: list[Definition] = []
    for name, offset in _field_declarators(masked, match):
        line = bisect.bisect_left(newline_offsets, max(offset, 0)) + 1
        definition = CSharpDefinition(
            f"{owner_range[2]}.{name}", "variable", file_path, line
        )
        definition.is_exported = is_exported
        if always_live or _has_field_use(
            ref_text, owner_range, name, offset, _class_index=class_index
        ):
            definition.references = 1
        built.append(definition)
    return built


def _field_defs(
    file_path: str,
    source: str,
    masked: str,
    type_ranges: _TypeRanges,
    reference_mask: str | None = None,
) -> list[Definition]:
    defs: list[Definition] = []
    excluded_index = _build_span_index(non_field_ranges(masked))
    masked_depths, masked_pairs = _brace_index(masked)
    ref_text = reference_mask if reference_mask is not None else masked
    ref_depths, ref_pairs = (
        (masked_depths, masked_pairs)
        if ref_text is masked
        else _brace_index(ref_text)
    )
    class_field_cache: dict = {}
    newline_offsets = [idx for idx, ch in enumerate(source) if ch == "\n"]
    layout_types = _layout_type_names(masked)

    def get_index(owner_range: _TypeRange):
        return _get_class_field_index(
            class_field_cache, ref_text, owner_range, ref_depths, ref_pairs
        )

    for match in _FIELD_RE.finditer(masked):
        owner_range = _containing_type_range(type_ranges, match.start())
        if not _is_direct_field_match(
            match, owner_range, masked_depths, excluded_index
        ):
            continue
        assert owner_range is not None
        defs.extend(
            _field_defs_for_match(
                file_path,
                masked,
                match,
                owner_range,
                ref_text=ref_text,
                newline_offsets=newline_offsets,
                layout_types=layout_types,
                class_index_getter=get_index,
            )
        )
    return defs


def _offset_is_shadowed(
    masked: str,
    offset: int,
    parameter_shadows,
    local_shadows,
) -> bool:
    for param_start, param_end, method_start, method_end in parameter_shadows:
        if param_start <= offset < param_end:
            return True
        if method_start <= offset < method_end and not _is_qualified_field_access(
            masked, offset
        ):
            return True
    if not local_shadows or _is_qualified_field_access(masked, offset):
        return False
    return any(start <= offset < end for start, end in local_shadows)


def _has_field_use(
    masked: str,
    owner_range: _TypeRange,
    name: str,
    declaration_offset: int,
    *,
    _class_index=None,
) -> bool:
    if _class_index is not None:
        ident_offsets, param_shadow_map, local_shadow_map = _class_index
        offsets = ident_offsets.get(name, ())
        parameter_shadows = param_shadow_map.get(name, ())
        local_shadows = local_shadow_map.get(name, ())
    else:
        body_start = owner_range[0] + 1
        body = masked[body_start : owner_range[1]]
        offsets = [
            body_start + match.start()
            for match in re.finditer(rf"\b{re.escape(name)}\b", body)
        ]
        parameter_shadows = _parameter_shadow_ranges(masked, owner_range, name)
        local_shadows = _local_shadow_ranges(masked, owner_range, name)
    for offset in offsets:
        if offset != declaration_offset and not _offset_is_shadowed(
            masked, offset, parameter_shadows, local_shadows
        ):
            return True
    return False


def _is_qualified_field_access(masked: str, offset: int) -> bool:
    before = offset - 1
    while before >= 0 and masked[before].isspace():
        before -= 1
    return before >= 0 and masked[before] == "."


def _parameter_shadow_ranges(
    masked: str, owner_range: _TypeRange, name: str
) -> list[tuple[int, int, int, int]]:
    ranges: list[tuple[int, int, int, int]] = []
    for match in _METHOD_RE.finditer(masked, owner_range[0] + 1, owner_range[1]):
        if not _is_direct_member(masked, owner_range, match.start()):
            continue
        if name not in _parameter_names(match.group("params")):
            continue
        parameter_start, parameter_end = match.span("params")
        body_start = match.end() - 1
        if masked[body_start] == "{":
            body_end = matching_brace(masked, body_start)
        else:
            body_end = _declaration_semicolon(masked, body_start)
        if body_end is not None and body_end != -1:
            ranges.append((parameter_start, parameter_end, body_start, body_end))
    return ranges


def _local_shadow_ranges(
    masked: str, owner_range: _TypeRange, name: str
) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for method in _METHOD_RE.finditer(masked, owner_range[0] + 1, owner_range[1]):
        if not _is_direct_member(masked, owner_range, method.start()):
            continue
        body_open = method.end() - 1
        if masked[body_open] != "{":
            continue
        body_end = matching_brace(masked, body_open)
        if body_end == -1:
            continue
        for declaration in _FIELD_RE.finditer(masked, body_open + 1, body_end):
            for local_name, offset in _field_declarators(masked, declaration):
                if local_name != name:
                    continue
                scope_end = _containing_block_end(masked, body_open, offset)
                if scope_end is not None:
                    ranges.append((offset, scope_end))
    return ranges


def _containing_block_end(masked: str, method_open: int, offset: int) -> int | None:
    stack = [method_open]
    for index in range(method_open + 1, offset):
        if masked[index] == "{":
            stack.append(index)
        elif masked[index] == "}" and stack:
            stack.pop()
    if not stack:
        return None
    close = matching_brace(masked, stack[-1])
    return close if close != -1 else None


def _parameter_names(params: str) -> set[str]:
    names: set[str] = set()
    for part, _ in _split_top_level(params, angle_brackets=True):
        declaration = part.split("=", 1)[0].strip()
        if declaration:
            match = re.search(r"(?P<name>[A-Za-z_]\w*)\s*$", declaration)
            if match:
                names.add(match.group("name"))
    return names


def _field_declarators(masked: str, match: re.Match[str]) -> list[tuple[str, int]]:
    start = match.start("name")
    end = _declaration_semicolon(masked, start)
    if end is None:
        return [(match.group("name"), start)]

    declarators: list[tuple[str, int]] = []
    for part, offset in _split_top_level(masked[start:end], start):
        identifier = re.match(r"\s*(?P<name>[A-Za-z_]\w*)\s*(?:=|$)", part)
        if identifier:
            declarators.append(
                (identifier.group("name"), offset + identifier.start("name"))
            )
    return declarators


def _declaration_semicolon(masked: str, start: int) -> int | None:
    depths = {"(": 0, "[": 0, "{": 0}
    closing = {")": "(", "]": "[", "}": "{"}
    for offset in range(start, len(masked)):
        char = masked[offset]
        if char in depths:
            depths[char] += 1
        elif char in closing:
            opener = closing[char]
            if depths[opener] == 0:
                return None
            depths[opener] -= 1
        elif char == ";" and all(depth == 0 for depth in depths.values()):
            return offset
    return None


def _split_top_level(
    value: str, start: int = 0, *, angle_brackets: bool = False
) -> list[tuple[str, int]]:
    parts: list[tuple[str, int]] = []
    depths = {"(": 0, "[": 0, "{": 0, "<": 0}
    closing = {")": "(", "]": "[", "}": "{", ">": "<"}
    part_start = 0
    for index, char in enumerate(value):
        if char == "<" and not angle_brackets:
            continue
        if char == ">" and not angle_brackets:
            continue
        if char in depths:
            depths[char] += 1
        elif char in closing:
            depths[closing[char]] = max(0, depths[closing[char]] - 1)
        elif char == "," and all(depth == 0 for depth in depths.values()):
            parts.append((value[part_start:index], start + part_start))
            part_start = index + 1
    parts.append((value[part_start:], start + part_start))
    return parts


def _parameter_signature(params: str) -> str:
    return ",".join(
        " ".join(part.split())
        for part, _ in _split_top_level(params, angle_brackets=True)
    )


def _parameter_arity(params: str) -> int:
    if not params.strip():
        return 0
    return len(_split_top_level(params, angle_brackets=True))


def _parameter_arity_range(params: str) -> tuple[int, int | None]:
    if not params.strip():
        return 0, 0
    parts = [part.strip() for part, _ in _split_top_level(params, angle_brackets=True)]
    required = 0
    variadic = False
    for part in parts:
        if re.match(r"(?:\[[^\]]*\]\s*)*params\s+", part):
            variadic = True
        elif "=" not in part:
            required += 1
    return required, None if variadic else len(parts)


def _argument_arity(args: str) -> int:
    if not args.strip():
        return 0
    return len(
        _split_top_level(_GENERIC_USE_RE.sub(lambda use: " " * len(use.group()), args))
    )


def _argument_arities(args: str) -> tuple[int, ...]:
    arity = _argument_arity(args)
    if arity == 0 and args:
        return (0, 1)
    return (arity,)


def _refs(
    file_path: str,
    masked: str,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    declared: dict[int, Definition],
    method_decl_offsets: set[int],
    reference_context: dict[str, list[dict]] | None = None,
) -> list[tuple[str, str]]:
    state = _RefState(
        file_path=file_path,
        bodies=_MethodBodies(masked, declared),
        context=ReferenceContext(
            masked, type_ranges, namespace_ranges, reference_context
        ),
        known_types=frozenset(item[2] for item in type_ranges),
    )
    type_names = {name.rsplit(".", 1)[-1] for name in state.known_types}
    _collect_call_refs(
        masked,
        type_ranges,
        namespace_ranges,
        method_decl_offsets,
        type_names,
        state,
    )
    _collect_new_refs(masked, namespace_ranges, state)
    _collect_type_refs(masked, type_ranges, namespace_ranges, state)
    _collect_type_mentions(
        masked, type_ranges, namespace_ranges, method_decl_offsets, state
    )
    collect_binding_references(
        masked, type_ranges, method_decl_offsets, state, _append_ref
    )
    return state.refs


def _collect_call_refs(
    masked: str,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    method_decl_offsets: set[int],
    type_names: set[str],
    state: _RefState,
) -> None:
    for match in _CALL_RE.finditer(masked):
        name = match.group("name")
        leaf = name.rsplit(".", 1)[-1]
        if _skip_call_ref(leaf, match.start("name"), method_decl_offsets, type_names):
            continue
        owner = _containing_type_range(type_ranges, match.start())
        caller = state.bodies.at(match.start("name"))
        if follows_expression(masked, match.start("name")):
            name = EXPRESSION_MEMBER_PREFIX + leaf
        elif owner and name in (leaf, f"this.{leaf}") and _is_named(caller, leaf):
            # Resolved against the whole project: an overload this file does
            # not show may be the method that runs.
            name = f"{SELF_CALL_PREFIX}{caller.line}:{owner[2]}.{leaf}"
        elif "." not in name and owner:
            name = f"{owner[2]}.{name}"
        elif name.startswith("this.") and owner:
            name = f"{owner[2]}.{name[5:]}"
        elif "." in name:
            qualifier = name.split(".", 1)[0]
            if name.count(".") == 1:
                if qualifier in type_names or qualifier[:1].isupper():
                    namespace = _namespace_at(namespace_ranges, match.start())
                    if namespace:
                        name = f"{namespace}.{name}"
                else:
                    name = leaf
        else:
            namespace = _namespace_at(namespace_ranges, match.start())
            if namespace:
                name = f"{namespace}.{name}"
        close_paren = _matching_paren(masked, match.end() - 1)
        if close_paren is None:
            _append_ref(name, match.start("name"), state, spelling=match.group("name"))
            continue
        for arity in _argument_arities(masked[match.end() : close_paren]):
            _append_ref(
                f"{name}#{arity}",
                match.start("name"),
                state,
                spelling=match.group("name"),
            )


def _collect_new_refs(
    masked: str,
    namespace_ranges: list[_NamespaceRange],
    state: _RefState,
) -> None:
    for match in _NEW_TYPE_RE.finditer(masked):
        name = match.group("name")
        namespace = _namespace_at(namespace_ranges, match.start())
        if namespace and "." not in name:
            name = f"{namespace}.{name}"
        _append_ref(name, match.start("name"), state, spelling=match.group("name"))


def _collect_type_refs(
    masked: str,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    state: _RefState,
) -> None:
    for match in _METHOD_RE.finditer(masked):
        _append_type_tokens(
            match.group("rtype"),
            match.start("rtype"),
            type_ranges,
            namespace_ranges,
            state,
        )
        _append_parameter_type_refs(
            match.group("params"),
            match.start("params"),
            type_ranges,
            namespace_ranges,
            state,
        )

    for match in _CONSTRUCTOR_RE.finditer(masked):
        owner = _containing_type_range(type_ranges, match.start())
        if owner is None or match.group("name") != owner[2].rsplit(".", 1)[-1]:
            continue
        _append_parameter_type_refs(
            match.group("params"),
            match.start("params"),
            type_ranges,
            namespace_ranges,
            state,
        )

    for match in _FIELD_RE.finditer(masked):
        _append_type_tokens(
            match.group("type"),
            match.start("type"),
            type_ranges,
            namespace_ranges,
            state,
        )
    for match in _PROPERTY_RE.finditer(masked):
        _append_type_tokens(
            match.group("type"),
            match.start("type"),
            type_ranges,
            namespace_ranges,
            state,
        )

    for match in _TYPE_RE.finditer(masked):
        terminator = _TYPE_BODY_START_RE.search(masked, match.end())
        if terminator is None:
            continue
        trailer = masked[match.end() : terminator.start()]
        if trailer.startswith("("):
            close = _matching_paren(trailer, 0)
            if close is not None:
                _append_parameter_type_refs(
                    trailer[1:close],
                    match.end() + 1,
                    type_ranges,
                    namespace_ranges,
                    state,
                )
        base_list = trailer.split("where", 1)[0]
        if ":" in base_list:
            start = base_list.index(":") + 1
            _append_type_tokens(
                base_list[start:],
                match.end() + start,
                type_ranges,
                namespace_ranges,
                state,
            )

    for match in _GENERIC_ARGS_RE.finditer(masked):
        _append_type_tokens(
            match.group("args"),
            match.start("args"),
            type_ranges,
            namespace_ranges,
            state,
        )


def _collect_type_mentions(
    masked: str,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    method_decl_offsets: set[int],
    state: _RefState,
) -> None:
    declared = method_decl_offsets | {
        match.start("name") for match in _TYPE_RE.finditer(masked)
    }
    mentioned: set[tuple[str | None, str]] = set()
    for name, offset in type_mentions(
        masked,
        is_declaration=declared.__contains__,
        is_enumerator=enumerator_test(masked),
        is_value=state.context.names_a_value,
    ):
        owner = _containing_type_range(type_ranges, offset)
        key = (owner[2] if owner else None, name)
        if key in mentioned or name in (key[0] or "").split("."):
            continue
        mentioned.add(key)
        _append_type_tokens(name, offset, type_ranges, namespace_ranges, state)


def _append_parameter_type_refs(
    params: str,
    start: int,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    state: _RefState,
) -> None:
    for part, offset in _split_top_level(params, start, angle_brackets=True):
        declaration = part.split("=", 1)[0]
        name = re.search(r"[A-Za-z_]\w*\s*$", declaration)
        if name is None:
            continue
        _append_type_tokens(
            declaration[: name.start()],
            offset,
            type_ranges,
            namespace_ranges,
            state,
        )


def _append_type_tokens(
    expression: str,
    start: int,
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
    state: _RefState,
) -> None:
    for match in _TYPE_TOKEN_RE.finditer(expression):
        name = match.group()
        offset = start + match.start()
        owner = _containing_type_range(type_ranges, offset)
        namespace = _namespace_at(namespace_ranges, offset)
        qualified = f"{namespace}.{name}" if namespace and "." not in name else name
        if owner is not None and "." not in name:
            scope = owner[2]
            while scope:
                nested = f"{scope}.{name}"
                if nested in state.known_types:
                    qualified = nested
                    break
                scope = scope.rpartition(".")[0]
        if owner is not None and (
            qualified == owner[2] or name == owner[2].rsplit(".", 1)[-1]
        ):
            continue
        _append_ref(f"@type:{qualified}", offset, state, spelling=name)


def _skip_call_ref(
    name: str,
    offset: int,
    method_decl_offsets: set[int],
    type_names: set[str],
) -> bool:
    return (
        offset in method_decl_offsets
        or name in _NON_CALL_KEYWORDS
        or name in type_names
    )


def _append_ref(
    name: str,
    offset: int,
    state: _RefState,
    *,
    spelling: str | None = None,
) -> None:
    key = (name, offset)
    if key not in state.seen:
        state.seen.add(key)
        state.refs.append((name, state.file_path))
        if state.context is not None:
            state.context.record(name, offset, spelling=spelling)


def _matching_paren(masked: str, open_paren: int) -> int | None:
    if open_paren >= len(masked) or masked[open_paren] != "(":
        return None
    depth = 0
    for offset in range(open_paren, len(masked)):
        if masked[offset] == "(":
            depth += 1
        elif masked[offset] == ")":
            depth -= 1
            if depth == 0:
                return offset
    return None


def _namespace_ranges(masked: str) -> list[_NamespaceRange]:
    ranges: list[_NamespaceRange] = []
    for match in _NAMESPACE_RE.finditer(masked):
        start = match.end()
        if match.group("end") == ";":
            ranges.append((start, len(masked), match.group("name")))
            continue
        close_brace = matching_brace(masked, match.end() - 1)
        if close_brace != -1:
            ranges.append((start, close_brace, match.group("name")))
    return ranges


def _namespace_at(ranges: list[_NamespaceRange], offset: int) -> str:
    active = [item for item in ranges if item[0] <= offset < item[1]]
    active.sort(key=lambda item: item[0])
    return ".".join(item[2] for item in active)


def _qualified_type_name(
    match: re.Match[str],
    type_ranges: _TypeRanges,
    namespace_ranges: list[_NamespaceRange],
) -> str:
    parent = _containing_type_range(type_ranges, match.start())
    prefix = parent[2] if parent else _namespace_at(namespace_ranges, match.start())
    return f"{prefix}.{match.group('name')}" if prefix else match.group("name")


def _base_type_names(masked: str, match: re.Match[str]) -> tuple[str, ...]:
    terminator = _TYPE_BODY_START_RE.search(masked, match.end())
    if terminator is None:
        return ()
    trailer = masked[match.end() : terminator.start()].split("where", 1)[0]
    if ":" not in trailer:
        return ()
    return tuple(
        token.group() for token in _TYPE_TOKEN_RE.finditer(trailer.split(":", 1)[1])
    )


def _interface_method_names(masked: str, match: re.Match[str]) -> frozenset[str]:
    terminator = _TYPE_BODY_START_RE.search(masked, match.end())
    if terminator is None or terminator.group() != "{":
        return frozenset()
    close_brace = matching_brace(masked, terminator.start())
    if close_brace == -1:
        return frozenset()
    names: set[str] = set()
    body = (terminator.start(), close_brace, "", False)
    for call in _CALL_RE.finditer(masked, terminator.end(), close_brace):
        if not _is_direct_member(masked, body, call.start()):
            continue
        close_paren = _matching_paren(masked, call.end() - 1)
        if close_paren is None:
            continue
        following = masked[close_paren + 1 : close_brace].lstrip()
        if following.startswith((";", "{", "=>")):
            names.add(call.group("name").rsplit(".", 1)[-1])
    return frozenset(names)


def _type_ranges(masked: str, namespace_ranges: list[_NamespaceRange]) -> _TypeRanges:
    declarations = list(_TYPE_RE.finditer(masked))
    if not declarations:
        return _TypeRanges([])
    brace_pairs = {lo: hi - 1 for lo, hi in _paired_ranges(masked, "{", "}")}
    candidates = []
    for match in declarations:
        terminator = _TYPE_BODY_START_RE.search(masked, match.end())
        if terminator is not None and terminator.start() in brace_pairs:
            start = terminator.start()
            candidates.append((match, start, brace_pairs[start]))

    ranges: list[_TypeRange] = []
    indexed = _TypeRanges(
        ranges, _TypeScopeIndex([(lo, hi) for _, lo, hi in candidates])
    )
    # A declaration's opening brace comes after its header. Looking up the
    # header's owner can only reach a range that already has a qualified name.
    for match, lo, hi in candidates:
        ranges.append(
            (
                lo,
                hi,
                _qualified_type_name(match, indexed, namespace_ranges),
                "partial" in match.group("mods").split(),
            )
        )
    return indexed


def _containing_type_range(ranges: _TypeRanges, offset: int) -> _TypeRange | None:
    return ranges.owner_at(offset) if ranges else None


def _is_direct_member(masked: str, owner_range: _TypeRange, offset: int) -> bool:
    body_start = owner_range[0] + 1
    return masked.count("{", body_start, offset) == masked.count(
        "}", body_start, offset
    )


def _is_exported(modifiers: str) -> bool:
    return bool(re.search(r"\b(public|protected)\b", modifiers or ""))


def _line_for_offset(source: str, offset: int) -> int:
    return source.count("\n", 0, max(offset, 0)) + 1
