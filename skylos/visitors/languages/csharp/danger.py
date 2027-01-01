from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache, partial
from pathlib import Path

from skylos.rules.quality.standards import security_cwe_entries
from skylos.visitors.languages.csharp import models
from skylos.visitors.languages.csharp._lex import (
    _METHOD_RE,
    _TOKEN_RE,
    _argument_spans,
    mask_comments_and_strings,
    matching_brace,
)
from skylos.visitors.languages.csharp._statements import (
    _GOTO_RE,
    _always_exits,
    _masked_code,
    _matching_open,
    _matching_paren,
    _parse_block,
    _parse_statement,
    _Statement,
)
from skylos.visitors.languages.csharp.models import Rule
from skylos.visitors.languages.csharp.private_calls import (
    PrivateCalls,
    given_arguments,
)
from skylos.visitors.languages.csharp.request_checks import (
    Checked,
    Layout,
    checked_names,
    without_checked,
)
from skylos.visitors.languages.csharp.request_text import (
    LOOSE_PATH,
    TEXT_CALLS,
    OutsideCall,
    carried_code,
    is_created,
    outside_call,
    request_text,
)
from skylos.visitors.languages.csharp.route_project import (
    RouteFileFacts,
    local_route_facts,
)
from skylos.visitors.languages.csharp.test_code import is_test_code
from skylos.visitors.languages.csharp.tls_checks import accepted_certificates
from skylos.visitors.languages.csharp.values.facts import OPENS_FILE, OPENS_INSIDE, PATH
from skylos.visitors.languages.csharp.values.program import Program
from skylos.visitors.languages.csharp.values.scope import ScopeValues
from skylos.visitors.languages.csharp.weak_hashes import weak_hash_rules
from skylos.visitors.languages.csharp.weak_random import WeakRandom
from skylos.visitors.languages.csharp.xml_documents import resolving_loads

_ASSIGN_RE = re.compile(
    r"\b(?:(?P<decl_type>[\w.:<>\[\],?]+)\s+)?"
    r"(?P<lhs>@?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*=(?!=)\s*(?P<rhs>.+?);?\s*$",
    re.DOTALL,
)
_COMPOUND_ASSIGN_RE = re.compile(
    r"^(?:this\s*\.\s*)?(?P<lhs>@?[A-Za-z_]\w*)\s*\+=\s*(?P<rhs>.+?);?\s*$",
    re.DOTALL,
)
_BUILDER_APPEND_RE = re.compile(
    r"^(?P<owner>@?[A-Za-z_]\w*)\s*\.\s*(?:Append|AppendLine|AppendFormat|Insert)\s*\("
)
_FOREACH_RE = re.compile(
    r"^foreach\s*\(\s*(?:var|[\w.<>\[\],?]+)\s+@?(?P<name>[A-Za-z_]\w*)\s+in\s+(?P<source>.+)\)",
    re.DOTALL,
)
_CONSTRUCTOR_RE = re.compile(
    r"(?m)(?:^|(?<=[;{}]))\s*(?P<attrs>(?:\[[^\]\n]+\]\s*)*)"
    r"(?P<mods>(?:(?:public|private|protected|internal|static|extern|unsafe)\s+)*)"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<params>(?:[^;{}()]|\([^;{}()]*\))*)\)\s*"
    r"(?::\s*(?:base|this)\s*\((?:[^;{}()]|\([^;{}()]*\))*\)\s*)?(?P<opener>\{|=>)"
)
_CLASS_RE = re.compile(
    r"(?m)(?:^|(?<=[;{}]))\s*(?P<attrs>(?:\[[^\]]*\]\s*)*)"
    r"(?P<mods>(?:(?:public|private|protected|internal|static|sealed|abstract|partial|file|unsafe|new|readonly)\s+)*)"
    r"\b(?P<kind>class|record(?:\s+class|\s+struct)?|struct|interface)\s+(?P<name>[A-Za-z_]\w*)"
)
_MEMBER_DECL_RE = re.compile(
    r"^(?P<attrs>(?:\[[^\]]*\]\s*)*)"
    r"(?P<mods>(?:(?:public|private|protected|internal|static|readonly|const|volatile|new|required|virtual|override|abstract|sealed|unsafe|extern)\s+)*)"
    r"(?P<type>[A-Za-z_][\w.:]*(?:\s*<[^;{}()=]*>)?(?:\s*\[\s*\])*\??)\s+"
    r"@?(?P<name>[A-Za-z_]\w*)\s*(?P<tail>(?:=(?!=)|=>|,)[\s\S]*)?$"
)
_CALL_NAME_RE = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^;{}()]*>)?\s*\(")
_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "internal",
        "static",
        "async",
        "virtual",
        "override",
        "sealed",
        "abstract",
        "extern",
        "partial",
        "unsafe",
        "new",
        "readonly",
    }
)
_STATEMENT_WORDS = frozenset(
    {
        "return",
        "new",
        "else",
        "await",
        "throw",
        "yield",
        "case",
        "goto",
        "var",
        "using",
        "lock",
        "in",
        "is",
        "as",
        "out",
        "when",
        "not",
        "and",
        "or",
        "operator",
        "implicit",
        "explicit",
        "delegate",
        "event",
    }
)
_NON_METHOD_NAMES = frozenset(
    {
        "if",
        "while",
        "for",
        "foreach",
        "switch",
        "using",
        "lock",
        "catch",
        "fixed",
        "return",
        "nameof",
        "typeof",
        "sizeof",
        "default",
        "when",
        "checked",
        "unchecked",
    }
)
_TYPE_KEYWORDS = frozenset(
    {"class", "struct", "interface", "record", "enum", "namespace", "delegate"}
)
_COMMAND_SINK_RE = re.compile(
    r"\b(?:Process\.Start|new\s+(?:[A-Za-z_][\w.:]*\.)?ProcessStartInfo)\s*\("
)
_COMMAND_PROPERTY_RE = re.compile(
    r"\b(?P<owner>@?[A-Za-z_]\w*)\.(?:FileName|Arguments)\s*=(?!=)"
)
_START_INFO_PROPERTY_RE = re.compile(
    r"\.\s*StartInfo\s*\.\s*(?:FileName|Arguments)\s*=(?!=)"
)
_PATH_SINK_RE = re.compile(
    r"\b(?:File|Directory)\.(?:Open|OpenRead|OpenWrite|OpenText|Create|CreateText|"
    r"AppendText|ReadAllText|ReadAllTextAsync|ReadAllBytes|ReadAllBytesAsync|"
    r"ReadAllLines|ReadAllLinesAsync|ReadLines|WriteAllText|WriteAllTextAsync|"
    r"WriteAllBytes|WriteAllBytesAsync|WriteAllLines|WriteAllLinesAsync|"
    r"AppendAllText|AppendAllTextAsync|AppendAllLines|AppendAllLinesAsync|Delete|"
    r"Copy|Move|Replace|Exists|GetFiles|GetDirectories|EnumerateFiles|"
    r"EnumerateDirectories|EnumerateFileSystemEntries|GetFileSystemEntries|"
    r"CreateDirectory)\s*\("
)
_PATH_CONSTRUCTOR_RE = re.compile(
    r"\bnew\s+(?:System\.IO\.)?(?P<type>FileStream|FileInfo|DirectoryInfo|"
    r"StreamReader|StreamWriter)\s*\("
)
_PHYSICAL_FILE_RE = re.compile(r"(?<![\w.])(?:this\s*\.\s*)?PhysicalFile\s*\(")
_STREAM_ARGUMENT_RE = re.compile(
    r"\b(?:Body|BodyReader|InputStream|OpenReadStream|Stream|BaseStream|GetStream|"
    r"Content)\b"
)
_PATH_COMBINE_RE = re.compile(r"\s*(?P<qualified>System\.IO\.)?Path\.Combine\s*\(")
_PATH_BASENAME_RE = re.compile(r"\s*(?P<qualified>System\.IO\.)?Path\.GetFileName\s*\(")
_FIXED_DIRECTORY_RE = re.compile(r'"(?P<path>[A-Za-z0-9_./-]+)"')
_PATH_SHADOW_RE = re.compile(
    r"\b(?:class|record|struct|interface)\s+Path\b"
    r"|\busing\s+Path\s*="
    r"|\b(?:var|[A-Za-z_]\w*)\s+Path\s*(?:=|[,;)])"
)
_RECEIVER_METHOD_RE = re.compile(
    r"\.\s*(?P<method>[A-Za-z_]\w*)\s*(?:<[^;{}()]*>)?\s*\("
)
_STATIC_SSRF_RE = re.compile(
    r"\b(?:Http)?WebRequest\s*\.\s*(?:Create|CreateHttp|CreateDefault)\s*\("
)
_SSRF_CONSTRUCTOR_RE = re.compile(
    r"\bnew\s+(?:[A-Za-z_][\w.:]*\.)?"
    r"(?P<type>HttpRequestMessage|RestClient|RestClientOptions|RestRequest)\s*\("
)
_BASE_ADDRESS_RE = re.compile(r"\.\s*(?:BaseAddress|RequestUri)\s*=(?!=)")
_SQL_CONSTRUCTOR_RE = re.compile(
    r"\bnew\s+(?:[A-Za-z_][\w.:]*\.)?(?P<type>"
    + "|".join(sorted(models.SQL_COMMAND_TYPES | models.SQL_ADAPTER_TYPES))
    + r")\s*\("
)
_SQL_COMMAND_TYPE_RE = re.compile(
    r"\b(?:" + "|".join(sorted(models.SQL_COMMAND_TYPES)) + r")\b"
)
_CREATED_COMMAND_RE = re.compile(
    _SQL_COMMAND_TYPE_RE.pattern + r"|\.\s*CreateCommand\s*\("
)
_EF_SQL_RE = re.compile(
    r"\b(?P<method>"
    + "|".join(sorted(models.EF_RAW_SQL_METHODS | models.EF_FORMATTABLE_SQL_METHODS))
    + r")\s*(?:<[^;{}()]*>)?\s*\("
)
_OBJECT_INIT_RE = re.compile(
    r"\bnew\s+(?:[A-Za-z_][\w.:]*\.)?(?P<type>ProcessStartInfo|"
    + "|".join(sorted(models.SQL_COMMAND_TYPES))
    + r")\s*(?:\([^{};]*\))?\s*\{$"
)
_TARGET_TYPED_INIT_RE = re.compile(r"\bnew\s*\([^{};]*\)\s*\{$")
_START_INFO_INIT_RE = re.compile(r"\bStartInfo\s*=\s*\{$")
_COMMAND_TEXT_RE = re.compile(
    r"\b(?P<owner>@?[A-Za-z_]\w*)\.CommandText\s*(?P<append>\+?)=(?!=)"
)
_REDIRECT_RE = re.compile(
    r"(?<![\w.])(?:this\s*\.\s*)?(?:Redirect|RedirectPermanent|RedirectPreserveMethod|"
    r"RedirectPermanentPreserveMethod)\s*\("
    r"|\bResponse\s*\.\s*Redirect\s*\("
    r"|\b(?:Results|TypedResults)\s*\.\s*Redirect\s*\("
    r"|\bnew\s+RedirectResult\s*\("
)
_LOCATION_PROPERTY_RE = re.compile(r"\bHeaders\s*\.\s*Location\s*=(?!=)")
_LOCATION_INDEX_RE = re.compile(r'\bHeaders\s*\[\s*"Location"\s*\]\s*=(?!=)', re.I)
_LOCATION_CALL_RE = re.compile(
    r"\b(?:Headers\s*\.\s*(?:Add|Append)|AddHeader|AppendHeader)\s*\("
)
_LOCAL_URL_GUARD_RE = re.compile(
    r"(?<![\w.])(?P<receiver>(?:(?:this|base)\s*\.\s*)?@?[A-Za-z_]\w*)\s*\.\s*"
    r"IsLocalUrl\s*\(\s*@?(?P<var>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\)"
)
_BOOL_SUFFIX_RE = re.compile(
    r"(?:(?P<op>==|!=)\s*|(?<![\w.])is\s+(?:(?P<not>not)\s+)?)(?P<value>true|false)\s*\Z"
)
_BOOL_PREFIX_RE = re.compile(r"\s*(?P<value>true|false)\s*(?P<op>==|!=)")
_EXPRESSION_KEYWORDS = frozenset(
    {"return", "throw", "yield", "else", "case", "when", "in", "do"}
)
_SECURITY_VALUE_RE = re.compile(
    r"\bHashData(?:Async)?\s*\(|\bComputeHash(?:Async)?\s*\(|\.\s*(?:Next\w*|GetItems)\s*[<(]"
)
_IF_RE = re.compile(r"\bif\s*\(")
_PROVIDER_TYPE_TEXT = r"(?:global\s*::\s*)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*"
_TYPE_NAME_HANDLING_RE = re.compile(
    r"\bTypeNameHandling\s*=(?!=)\s*(?:"
    rf"(?P<enum>{_PROVIDER_TYPE_TEXT})\s*\.\s*(?P<value>[A-Za-z]\w*)"
    rf"|\(\s*(?P<number_type>{_PROVIDER_TYPE_TEXT})\s*\)\s*(?P<number>\d+))"
)
_BINDER_RE = re.compile(r"\b(?:SerializationBinder|Binder)\s*=(?!=)")
_TYPE_RESOLVER_RE = re.compile(
    r"\bnew\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver\s*\("
)
_HTML_STRING_RE = re.compile(r"\bnew\s+(?:HtmlString|MarkupString)\s*\(")
_HTML_RAW_RE = re.compile(r"\b\w*[Hh]tml\w*\s*\.\s*Raw\s*\(")
_MARKUP_CAST_RE = re.compile(r"\(\s*MarkupString\s*\)")
_CONTENT_RE = re.compile(
    r"(?<![\w.])(?:this\s*\.\s*)?Content\s*\(|\b(?:Results|TypedResults)\s*\.\s*Content\s*\("
)
_RESPONSE_WRITE_RE = re.compile(
    r"(?<![\w.:])(?P<receiver>(?:@?[A-Za-z_][\w:]*\s*\.\s*)*Response)"
    r"\s*\.\s*Write\s*\("
)
_CONTENT_TYPE_RE = re.compile(
    r"(?<![\w.:])(?P<receiver>(?:@?[A-Za-z_][\w:]*(?:\s*\.\s*))+)?ContentType\s*=(?!=)"
)
_CONTENT_TYPE_VALUE_RE = re.compile(r'\s*@?"(?P<type>[^"]*)"\s*(?=[;,)}]|\Z)')
_CONTENT_TYPE_STATEMENT_RE = re.compile(
    r"(?:@?[A-Za-z_][\w:]*\s*\??\.\s*)*ContentType\s*=(?!=)[^;]*;"
)
_HTML_TYPE = "html"
_OTHER_TYPE = "other"
_ResponseRecord = tuple[
    int, int, frozenset[str], tuple[tuple[int, frozenset[str]], ...]
]
_SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_MAX_ROUNDS = 4
_PROGRAM_TEXT = "program text"


@dataclass(frozen=True)
class _Param:
    name: str
    type: str
    attrs: frozenset[str]
    optional: bool
    variadic: bool
    raw_type: str = ""


@dataclass
class _ClassInfo:
    name: str
    open: int
    close: int
    attrs: frozenset[str]
    mods: frozenset[str]
    bases: tuple[str, ...]
    raw_bases: tuple[str, ...] = ()
    member_types: dict[str, set[str]] = field(default_factory=dict)
    proof_types: dict[str, set[str]] = field(default_factory=dict)
    bound_properties: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)


@dataclass
class _Scope:
    body: str
    body_offset: int
    start_line: int
    name: str
    kind: str
    owner: _ClassInfo | None
    params: tuple[_Param, ...] = ()
    mods: frozenset[str] = frozenset()
    attrs: frozenset[str] = frozenset()
    entry: bool = False
    local_names: frozenset[str] | None = None
    name_offset: int = -1

    @cached_property
    def masked(self) -> str:
        return mask_comments_and_strings(self.body)


@dataclass
class _FileContext:
    source: str
    masked: str
    classes: list[_ClassInfo]
    scopes: list[_Scope]
    path_type_shadowed: bool
    ef6: bool
    methods_by_class: dict[str | None, dict[str, list[int]]]
    classes_by_name: dict[str, _ClassInfo]
    constructors_by_class: dict[str, list[int]]
    callable_names: frozenset[str]
    type_aliases: dict[str, str]
    project_types: frozenset[str]
    program: Program
    handed: tuple[tuple[int, str, str], ...] = ()
    # ``strict`` follows only text: what a call returns for a request value is
    # something else. ``own_sources`` is False to follow handed values alone.
    strict: bool = False
    own_sources: bool = True
    trust_checks: bool = True
    only: frozenset[int] | None = None
    in_tests: bool = False


@dataclass
class _ScopeState:
    tainted_vars: dict[str, set[str]]
    path_type_shadowed: bool = False
    basename_vars: set[str] = field(default_factory=set)
    assigned_vars: set[str] = field(default_factory=set)
    process_info_vars: set[str] = field(default_factory=set)
    sql_command_vars: set[str] = field(default_factory=set)
    param_vars: set[str] = field(default_factory=set)
    built_vars: set[str] = field(default_factory=set)
    ever_built: set[str] = field(default_factory=set)
    request_vars: set[str] = field(default_factory=set)
    types: dict[str, set[str]] = field(default_factory=dict)
    ef6: bool = False
    response_types: dict[str, list[_ResponseRecord]] = field(default_factory=dict)
    proof_types: dict[str, set[str]] = field(default_factory=dict)
    values: ScopeValues | None = None
    offset: int = 0
    strict: bool = False
    checked: tuple[Checked, ...] = ()

    def text(self, statement: str, start: int, end: int, accepted: str = "") -> str:
        """Part of the current statement as a rule should read it: parts that
        cannot carry request data are replaced by a number."""
        return self.text_at(self.offset + start, statement[start:end], accepted)

    def text_at(self, start: int, written: str, accepted: str = "") -> str:
        if self.values is not None:
            written = self.values.text(start, start + len(written), accepted)
        if not self.strict:
            return written
        return request_text(without_checked(written, start, self.checked))


@dataclass
class _Flow:
    body: str
    masked: str
    records: list[_ResponseRecord]
    response_receivers: frozenset[str]
    context: _FileContext


@dataclass
class _Collector:
    file_path: str
    by_key: dict[tuple[str, int], dict] = field(default_factory=dict)

    def add(self, rule: Rule, line: int) -> None:
        key = (rule.rule_id, line)
        current = self.by_key.get(key)
        if (
            current is not None
            and _SEVERITY_ORDER[current["severity"]] >= (_SEVERITY_ORDER[rule.severity])
        ):
            return
        self.by_key[key] = {
            "rule_id": rule.rule_id,
            "severity": rule.severity,
            "message": rule.message,
            "file": str(Path(self.file_path)),
            "line": line,
            "col": 0,
            "category": "danger",
            "cwe": security_cwe_entries(rule.rule_id),
        }

    def findings(self) -> list[dict]:
        return [
            self.by_key[key] for key in sorted(self.by_key, key=lambda k: (k[1], k[0]))
        ]


def scan_danger(
    file_path: str, source: str, *, route_facts: RouteFileFacts | None = None
) -> list[dict]:
    in_tests = is_test_code(file_path)
    context = replace(_file_context(source, route_facts), in_tests=in_tests)
    collector = _Collector(file_path)
    scans = _proven_scopes(context, {})
    if context.handed:
        handed_to = replace(context, strict=True, own_sources=False)
        scans += _proven_scopes(handed_to, _handed_params(context, context.handed))
    for scan in scans:
        for rule, offset in scan.findings:
            collector.add(rule, source.count("\n", 0, offset) + 1)
    _scan_file_patterns(context, collector)
    _scan_xml_policies(context, collector)
    if not in_tests:
        _scan_security_uses(context, collector)
    return collector.findings()


def _scan_scopes(
    context: _FileContext, extra: dict[int, dict[str, set[str]]]
) -> list[_ScopeScan]:
    """``extra`` names the parameters that receive request data, and grows
    with those that a method of this file passes it to."""
    scans: list[_ScopeScan] = []
    for _ in range(_MAX_ROUNDS):
        scans = [
            _scan_scope(context, index, scope, extra.get(index, {}))
            for index, scope in enumerate(context.scopes)
            if not context.strict
            or _may_hold_request_text(context, scope, extra.get(index))
        ]
        if not _learn_from_calls(context, scans, extra):
            break
    return scans


def _may_hold_request_text(
    context: _FileContext, scope: _Scope, extra: dict[str, set[str]] | None
) -> bool:
    if context.only is not None and scope.body_offset not in context.only:
        return False
    if extra:
        return True
    return context.own_sources and (
        bool(_request_names(scope, context))
        or models.SOURCE_HINT_RE.search(scope.body) is not None
    )


def _handed_params(
    context: _FileContext, handed: Iterable[tuple[int, str, str]]
) -> dict[int, dict[str, set[str]]]:
    index_of = {scope.body_offset: i for i, scope in enumerate(context.scopes)}
    extra: dict[int, dict[str, set[str]]] = {}
    for offset, key, name in handed:
        if offset in index_of:
            extra.setdefault(index_of[offset], {}).setdefault(key, set()).add(name)
    return extra


def _proven_scopes(
    context: _FileContext, extra: dict[int, dict[str, set[str]]]
) -> list[_ScopeScan]:
    """The checks in the code can only take findings away, so a file without
    any needs no closer look."""
    quick = replace(context, trust_checks=False)
    given = {index: {**params} for index, params in extra.items()}
    if any(scan.findings for scan in _scan_scopes(quick, given)):
        return _scan_scopes(context, extra)
    return []


@dataclass(frozen=True)
class MethodReach:
    """Where request text goes in the method at ``offset``: to methods of this
    file, to other files, and whether a dangerous call receives it."""

    offset: int
    callees: frozenset[int]
    outside: tuple[OutsideCall, ...]
    is_dangerous: bool


def request_reach(
    context: _FileContext,
    handed: Iterable[tuple[int, str, str]],
    *,
    only: frozenset[int] | None = None,
) -> list[MethodReach]:
    """What each method does with request text of its own and with what is
    ``handed`` to it. ``only`` names the methods that are worth the time to
    trust the checks in the code; without it every check is taken to fail,
    which finds at least as much."""
    reading = replace(context, strict=True, trust_checks=only is not None, only=only)
    scans = _scan_scopes(reading, _handed_params(context, handed))
    return [
        MethodReach(
            context.scopes[scan.index].body_offset,
            frozenset(
                context.scopes[callee].body_offset for callee, _, _ in scan.calls
            ),
            tuple(call for call in scan.outside.values() if call.carried),
            bool(scan.findings),
        )
        for scan in scans
    ]


def _learn_from_calls(
    context: _FileContext,
    scans: list[_ScopeScan],
    extra: dict[int, dict[str, set[str]]],
) -> bool:
    """Add what the calls tell about parameters to ``extra``; whether any of
    it is new."""
    learned = [call for scan in scans for call in scan.calls]
    if context.trust_checks:
        learned += _fixed_params(context, scans)
    changed = False
    for callee, key, name in learned:
        bucket = extra.setdefault(callee, {}).setdefault(key, set())
        changed |= name not in bucket
        bucket.add(name)
    return changed


def _fixed_params(
    context: _FileContext, scans: list[_ScopeScan]
) -> list[tuple[int, str, str]]:
    private = PrivateCalls(context.scopes, context.masked)
    for callee, site, given in (item for scan in scans for item in scan.given):
        private.record(callee, site, given, _masked_code)
    return [
        (callee, _PROGRAM_TEXT, name)
        for callee, names in private.fixed_params().items()
        for name in names
    ]


def _file_context(
    source: str, route_facts: RouteFileFacts | None = None
) -> _FileContext:
    masked = mask_comments_and_strings(source)
    classes = _classes(masked)
    classes_by_name: dict[str, _ClassInfo] = {}
    for info in classes:
        classes_by_name.setdefault(info.name, info)
    _mark_class_kinds(classes, classes_by_name)
    scopes, spans = _member_scopes(source, masked, classes)
    _record_constructor_params(scopes)
    if route_facts is None or not route_facts.matches(source):
        route_facts = local_route_facts(masked)
    for start, end in route_facts.lambdas:
        scope = _lambda_scope(source, masked, start, end, classes)
        if scope is not None:
            scopes.append(scope)
    for scope in scopes:
        if scope.kind in {"method", "local"}:
            scope.entry = (
                scope.body_offset in route_facts.method_offsets
                or _is_entry_method(scope)
            )
    scopes.append(
        _Scope(
            body=_blank_spans(source, spans),
            body_offset=0,
            start_line=1,
            name="",
            kind="file",
            owner=None,
        )
    )
    methods_by_class, constructors_by_class = _members_by_class(scopes)
    type_aliases = {
        match.group("name"): match.group("type")
        for match in re.finditer(
            r"\busing\s+(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<type>[\w.:]+)\s*;", masked
        )
    }
    project_types = _project_type_names(masked, classes)
    return _FileContext(
        source=source,
        masked=masked,
        classes=classes,
        scopes=scopes,
        path_type_shadowed=bool(_PATH_SHADOW_RE.search(masked)),
        ef6=bool(re.search(r"\busing\s+System\.Data\.Entity\s*;", masked)),
        methods_by_class=methods_by_class,
        classes_by_name=classes_by_name,
        constructors_by_class=constructors_by_class,
        callable_names=frozenset(
            {name for methods in methods_by_class.values() for name in methods}
            | set(constructors_by_class)
        ),
        type_aliases=type_aliases,
        project_types=project_types,
        program=Program(source, masked, classes, type_aliases, project_types),
        handed=route_facts.handed,
    )


def _record_constructor_params(scopes: list[_Scope]) -> None:
    """A field is usually set from the constructor parameter of its name."""
    for scope in scopes:
        if scope.kind != "constructor" or scope.owner is None:
            continue
        for param in scope.params:
            scope.owner.member_types.setdefault(param.name, set()).add(param.type)
            scope.owner.proof_types.setdefault(param.name, set()).add(param.raw_type)


def _members_by_class(
    scopes: list[_Scope],
) -> tuple[dict[str | None, dict[str, list[int]]], dict[str, list[int]]]:
    methods: dict[str | None, dict[str, list[int]]] = {}
    constructors: dict[str, list[int]] = {}
    for index, scope in enumerate(scopes):
        owner_name = _owner_name(scope)
        if scope.kind in {"method", "local"}:
            methods.setdefault(owner_name, {}).setdefault(scope.name, []).append(index)
        elif scope.kind == "constructor" and owner_name is not None:
            constructors.setdefault(owner_name, []).append(index)
    return methods, constructors


def _classes(masked: str) -> list[_ClassInfo]:
    classes: list[_ClassInfo] = []
    for match in _CLASS_RE.finditer(masked):
        body_start = re.compile(r"[;{]").search(masked, match.end())
        if body_start is None or body_start.group() != "{":
            continue
        close = matching_brace(masked, body_start.start())
        if close == -1:
            continue
        header = masked[match.end() : body_start.start()]
        info = _ClassInfo(
            name=match.group("name"),
            open=body_start.start(),
            close=close,
            attrs=_attribute_names(match.group("attrs")),
            mods=frozenset(match.group("mods").split()),
            bases=_base_names(header),
            raw_bases=_raw_base_names(header),
        )
        primary = re.match(r"\s*(?:<[^{}()]*>)?\s*\(", header)
        if primary:
            open_paren = header.index("(", primary.start())
            close_paren = _matching_paren(header, open_paren)
            if close_paren > open_paren:
                for param in _parse_params(header[open_paren + 1 : close_paren]):
                    info.member_types.setdefault(param.name, set()).add(param.type)
                    info.proof_types.setdefault(param.name, set()).add(param.raw_type)
        classes.append(info)
    for info in classes:
        _collect_members(masked, info)
    return classes


def _project_type_names(masked: str, classes: list[_ClassInfo]) -> frozenset[str]:
    namespaces = []
    for match in re.finditer(r"\bnamespace\s+([\w.]+)\s*([;{])", masked):
        end = len(masked)
        if match.group(2) == "{":
            end = matching_brace(masked, match.end() - 1)
        namespaces.append((match.end(), end, match.group(1)))
    names = set()
    for info in classes:
        parts = [name for start, end, name in namespaces if start <= info.open < end]
        parts.extend(
            parent.name for parent in classes if parent.open < info.open < parent.close
        )
        names.add(".".join([*parts, info.name]))
    return frozenset(names)


def _base_names(header: str) -> tuple[str, ...]:
    text = re.sub(r"^\s*<[^{}()]*>", "", header)
    if text.lstrip().startswith("("):
        open_paren = text.index("(")
        close_paren = _matching_paren(text, open_paren)
        if close_paren > 0:
            text = text[close_paren + 1 :]
        else:
            text = ""
    text = re.split(r"\bwhere\b", text, maxsplit=1)[0]
    if ":" not in text:
        return ()
    names = []
    for part in _split_top_level(text.split(":", 1)[1]):
        simple = _simple_type(re.sub(r"\([^)]*\)", "", part))
        if simple:
            names.append(simple)
    return tuple(names)


def _raw_base_names(header: str) -> tuple[str, ...]:
    # Keep provider qualifications for D233; the general type-name index keeps
    # its existing simple-name behavior for other rules.
    separator = re.search(r"(?<!:):(?!:)", header)
    if separator is None:
        return ()
    tail = re.split(r"\bwhere\b", header[separator.end() :], maxsplit=1)[0]
    return tuple(part.strip() for part in _split_top_level(tail) if part.strip())


def _collect_members(masked: str, info: _ClassInfo) -> None:
    bind_all = "BindProperties" in info.attrs
    depth = 0
    start = info.open + 1
    for index in range(info.open + 1, info.close):
        char = masked[index]
        if char == "{":
            if depth == 0:
                _record_member(masked[start:index], info, bind_all)
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                start = index + 1
        elif char == ";" and depth == 0:
            _record_member(masked[start:index], info, bind_all)
            start = index + 1


def _record_member(text: str, info: _ClassInfo, bind_all: bool) -> None:
    match = _MEMBER_DECL_RE.match(text.strip())
    if not match:
        return
    type_name = _simple_type(match.group("type"))
    if not type_name or type_name in _STATEMENT_WORDS or type_name in _TYPE_KEYWORDS:
        return
    name = match.group("name")
    types = info.member_types.setdefault(name, set())
    types.add(type_name)
    info.proof_types.setdefault(name, set()).add(match.group("type"))
    tail = match.group("tail") or ""
    created = re.match(r"=\s*new\s+(?P<type>[A-Za-z_][\w.:]*)", tail)
    if created:
        types.add(_simple_type(created.group("type")))
        info.proof_types[name].add(created.group("type"))
    attrs = _attribute_names(match.group("attrs"))
    mods = set(match.group("mods").split())
    if attrs & models.BOUND_PROPERTY_ATTRIBUTES or (
        bind_all and "public" in mods and "static" not in mods
    ):
        info.bound_properties.add(name)


def _mark_class_kinds(
    classes: list[_ClassInfo], classes_by_name: dict[str, _ClassInfo]
) -> None:
    for info in classes:
        if "NonController" in info.attrs:
            continue
        if (
            info.attrs & models.CONTROLLER_ATTRIBUTES
            or _is_poco_controller(info)
            or _derives(
                info,
                classes_by_name,
                lambda base: (
                    base in models.CONTROLLER_BASES
                    or base.endswith(("Controller", "ControllerBase"))
                ),
            )
        ):
            info.kinds.add("controller")
        if _derives(info, classes_by_name, lambda base: base.endswith("PageModel")):
            info.kinds.add("page")
        if _derives(info, classes_by_name, lambda base: base == "Hub"):
            info.kinds.add("hub")
    changed = True
    while changed:
        changed = False
        for info in classes:
            if "controller" in info.kinds or "NonController" in info.attrs:
                continue
            for base in info.bases:
                parent = classes_by_name.get(base)
                if parent is not None and "controller" in parent.kinds:
                    info.kinds.add("controller")
                    changed = True
                    break


def _is_poco_controller(info: _ClassInfo) -> bool:
    """ASP.NET Core's name convention, but not a ``PlayerController :
    MonoBehaviour``: every base must be an interface or controller-named."""
    if "public" not in info.mods or not info.name.endswith("Controller"):
        return False
    return all(
        re.fullmatch(r"I[A-Z]\w*", base)
        or base.endswith(("Controller", "ControllerBase"))
        for base in info.bases
    )


def _derives(info: _ClassInfo, classes_by_name, predicate) -> bool:
    seen = {info.name}
    pending = list(info.bases)
    while pending:
        base = pending.pop()
        if predicate(base):
            return True
        parent = classes_by_name.get(base)
        if parent is not None and parent.name not in seen:
            seen.add(parent.name)
            pending.extend(parent.bases)
    return False


def _member_scopes(
    source: str, masked: str, classes: list[_ClassInfo]
) -> tuple[list[_Scope], list[tuple[int, int]]]:
    scopes: list[_Scope] = []
    spans: list[tuple[int, int]] = []
    seen: set[int] = set()
    matches = [(match, False) for match in _METHOD_RE.finditer(masked)]
    matches.extend((match, True) for match in _CONSTRUCTOR_RE.finditer(masked))
    for match, constructor_form in sorted(
        matches, key=lambda item: item[0].start("name")
    ):
        name = match.group("name")
        if match.start("name") in seen or name in _NON_METHOD_NAMES:
            continue
        owner = _owner_at(classes, match.start("name"))
        direct = owner is not None and _is_direct_member(masked, owner, match.start())
        kind = "method" if direct else "local"
        if constructor_form:
            if not direct or owner is None or name != owner.name:
                continue
            kind = "constructor"
            mods = frozenset(match.group("mods").split())
        else:
            tokens = (match.group("mods") + match.group("rtype")).split()
            mods = frozenset(token for token in tokens if token in _MODIFIERS)
            return_tokens = [token for token in tokens if token not in _MODIFIERS]
            if any(token in _STATEMENT_WORDS for token in return_tokens):
                continue
            if owner is not None and name == owner.name and direct:
                kind = "constructor"
            elif not return_tokens:
                continue
        span = _scope_span(masked, match)
        if span is None:
            continue
        seen.add(match.start("name"))
        body_start, body_end = span
        scopes.append(
            _Scope(
                body=source[body_start:body_end],
                body_offset=body_start,
                start_line=source.count("\n", 0, body_start) + 1,
                name=name,
                kind=kind,
                owner=owner,
                params=tuple(_parse_params(match.group("params"))),
                mods=mods,
                attrs=_attribute_names(match.group("attrs")),
                name_offset=match.start("name"),
            )
        )
        spans.append(span)
    return scopes, spans


def _scope_span(masked: str, match: re.Match[str]) -> tuple[int, int] | None:
    if match.group("opener") == "{":
        open_brace = match.end() - 1
        close_brace = matching_brace(masked, open_brace)
        if close_brace == -1:
            return None
        return open_brace + 1, close_brace
    expression_start = match.end()
    expression_end = masked.find(";", expression_start)
    if expression_end == -1:
        return None
    return expression_start, expression_end + 1


def _lambda_scope(
    source: str, masked: str, start: int, end: int, classes: list[_ClassInfo]
) -> _Scope | None:
    # A delegate cast can wrap the entire lambda, e.g. (Func<string>)(() => value).
    cast = re.match(
        r"\s*\(\s*(?:(?:global::)?System\.)?(?:Func|Action)\s*(?:<[\w.,?<>\[\]:\s]+>)?\s*\)\s*(?=\()",
        masked[start:end],
    )
    if cast:
        opening = start + cast.end()
        close = _matching_paren(masked, opening)
        if close == -1 or close >= end or masked[close + 1 : end].strip():
            return None
        start, end = opening + 1, close
    text = masked[start:end]
    arrow = _top_level_arrow(text)
    if arrow < 0:
        return None
    head = re.sub(r"^\s*(?:\[[^\]]*\]\s*)*", "", text[:arrow])
    head = re.sub(r"\b(?:static|async)\b", " ", head).strip()
    if not (head.startswith("(") and head.endswith(")")):
        return None
    params = _parse_params(head[1:-1])
    body_start = start + arrow + 2
    while body_start < end and masked[body_start].isspace():
        body_start += 1
    if body_start < end and masked[body_start] == "{":
        close = matching_brace(masked, body_start)
        if close == -1:
            return None
        span = (body_start + 1, close)
    else:
        span = (body_start, end)
    return _Scope(
        body=source[span[0] : span[1]],
        body_offset=span[0],
        start_line=source.count("\n", 0, span[0]) + 1,
        name="<lambda>",
        kind="lambda",
        owner=_owner_at(classes, start),
        params=tuple(params),
        entry=True,
    )


def _top_level_arrow(text: str) -> int:
    depth = 0
    for index, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "=" and depth == 0 and text.startswith("=>", index):
            return index
    return -1


def _is_entry_method(scope: _Scope) -> bool:
    owner = scope.owner
    if owner is None or scope.kind != "method":
        return False
    if (
        "public" not in scope.mods
        or scope.mods & {"static", "override", "abstract"}
        or scope.attrs & models.NON_ACTION_ATTRIBUTES
    ):
        return False
    if "controller" in owner.kinds or "hub" in owner.kinds:
        return True
    return "page" in owner.kinds and bool(re.match(r"On[A-Z]", scope.name))


def _parse_params(params: str) -> list[_Param]:
    parsed: list[_Param] = []
    masked = mask_comments_and_strings(params)
    for piece in _split_top_level(masked, angle_brackets=True):
        text = piece.strip()
        attrs: set[str] = set()
        while text.startswith("["):
            close = _matching_paren(text, 0, "[]")
            if close < 0:
                break
            attrs |= _attribute_names(text[: close + 1])
            text = text[close + 1 :].strip()
        optional = "=" in text
        text = text.split("=", 1)[0].strip()
        tokens = text.split()
        variadic = "params" in tokens
        tokens = [
            token
            for token in tokens
            if token not in {"this", "params", "ref", "out", "in", "scoped", "readonly"}
        ]
        if len(tokens) < 2:
            continue
        name = tokens[-1].lstrip("@")
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        parsed.append(
            _Param(
                name=name,
                type=_simple_type(" ".join(tokens[:-1])),
                attrs=frozenset(attrs),
                optional=optional,
                variadic=variadic,
                raw_type=" ".join(tokens[:-1]),
            )
        )
    return parsed


def _attribute_names(text: str) -> frozenset[str]:
    names: set[str] = set()
    for group in re.finditer(r"\[(?P<body>[^\]]*)\]", text or ""):
        for part in _split_top_level(group.group("body")):
            match = re.match(r"\s*(?:\w+\s*:\s*)?(?P<name>[A-Za-z_][\w.]*)", part)
            if match:
                name = match.group("name").rsplit(".", 1)[-1]
                if name.endswith("Attribute") and len(name) > len("Attribute"):
                    name = name[: -len("Attribute")]
                names.add(name)
    return frozenset(names)


def _simple_type(text: str) -> str:
    cleaned = re.sub(r"<.*>", "", text or "", flags=re.DOTALL)
    cleaned = re.sub(r"[\[\]?\s]", "", cleaned)
    return cleaned.rsplit(".", 1)[-1]


def _param_is_service(param: _Param) -> bool:
    if param.attrs & models.SERVICE_ATTRIBUTES:
        return True
    type_name = param.type
    if type_name in models.NON_INPUT_TYPES or type_name in models.REQUEST_OBJECT_TYPES:
        return True
    if param.attrs & models.BINDING_ATTRIBUTES:
        return False
    if (
        re.fullmatch(r"I[A-Z]\w*", type_name)
        and type_name not in models.INPUT_INTERFACES
    ):
        return True
    return type_name.endswith(models.SERVICE_TYPE_SUFFIXES) or (
        type_name.endswith("Context") and type_name != "Context"
    )


def _is_scalar_param(param: _Param, context: _FileContext) -> bool:
    """Numbers, dates, GUIDs and enums cannot carry request text."""
    return param.type in models.SCALAR_TYPES or context.program.is_plain(param.raw_type)


def _source_params(scope: _Scope, context: _FileContext) -> set[str]:
    sources: set[str] = set()
    for param in scope.params:
        if _is_scalar_param(param, context) or _param_is_service(param):
            continue
        if scope.entry or param.attrs & models.BINDING_ATTRIBUTES:
            sources.add(param.name)
    return sources


def _severity(rule: Rule) -> int:
    return _SEVERITY_ORDER[rule.severity]


@dataclass
class _ScopeScan:
    """Findings as (rule, offset), calls that pass request data as (callee,
    rule key, parameter), all calls as (callee, place, arguments) and calls to
    other files by their place."""

    index: int
    findings: list[tuple[Rule, int]] = field(default_factory=list)
    calls: list[tuple[int, str, str]] = field(default_factory=list)
    given: list[tuple[int, int, dict[str, str]]] = field(default_factory=list)
    outside: dict[int, OutsideCall] = field(default_factory=dict)

    def confirmed_by(self, other: _ScopeScan) -> _ScopeScan:
        """What both scans report, at the lower of the two severities."""
        found = {(rule.rule_id, position): rule for rule, position in other.findings}
        both = [
            (min(rule, found[rule.rule_id, position], key=_severity), position)
            for rule, position in self.findings
            if (rule.rule_id, position) in found
        ]
        passed = set(other.calls)
        calls = [call for call in self.calls if call in passed]
        outside = {
            place: replace(call, carried=call.carried & other.outside[place].carried)
            for place, call in self.outside.items()
            if place in other.outside
        }
        return _ScopeScan(self.index, both, calls, other.given, outside)


def _scan_scope(
    context: _FileContext,
    index: int,
    scope: _Scope,
    extra: dict[str, set[str]],
) -> _ScopeScan:
    """Scan once treating every mention of request data as that data, and only
    if that reports something again with the values the code has checked."""
    state = _scope_state(context, scope, extra)
    scan = _scan_statements(context, index, scope, state)
    if context.trust_checks and (scan.findings or scan.calls or scan.outside):
        values = _scope_values(context, scope, state, extra)
        checked = _scope_state(context, scope, extra)
        checked.values = values
        _scan_statements(context, index, scope, checked)
        # The scan reads top to bottom, but a loop also runs bottom to top: a
        # name that holds request data anywhere may hold it at every sink.
        chosen = extra.get(_PROGRAM_TEXT, set())
        again = _scope_state(
            context, scope, {**checked.tainted_vars, _PROGRAM_TEXT: chosen}
        )
        again.param_vars |= checked.param_vars
        again.built_vars |= checked.ever_built
        again.values = values
        scan = scan.confirmed_by(_scan_statements(context, index, scope, again))
    return scan


def _request_names(scope: _Scope, context: _FileContext) -> set[str]:
    if not context.own_sources:
        return set()
    if scope.kind == "file":
        return set() if context.strict else {"args"}
    names = _source_params(scope, context)
    if (
        scope.owner is not None
        and scope.kind in {"method", "local", "lambda"}
        and "static" not in scope.mods
    ):
        names = names | scope.owner.bound_properties
    return names


def _scope_state(
    context: _FileContext, scope: _Scope, extra: dict[str, set[str]]
) -> _ScopeState:
    sources = _request_names(scope, context)
    return _ScopeState(
        tainted_vars={
            key: sources | extra.get(key, set()) for key in models.TAINT_KEYS
        },
        path_type_shadowed=context.path_type_shadowed,
        assigned_vars={param.name for param in scope.params},
        param_vars={
            param.name for param in scope.params if not _is_scalar_param(param, context)
        }
        - extra.get(_PROGRAM_TEXT, set()),
        request_vars={
            param.name
            for param in scope.params
            if context.own_sources and param.type in models.REQUEST_OBJECT_TYPES
        },
        strict=context.strict,
        checked=_checked_names(context, scope),
        types={param.name: {param.type} for param in scope.params},
        ef6=context.ef6,
        response_types=_response_types(scope.body, scope.masked, scope, context),
        proof_types={param.name: {param.raw_type} for param in scope.params},
    )


def _checked_names(context: _FileContext, scope: _Scope) -> tuple[Checked, ...]:
    if not context.strict or not context.trust_checks:
        return ()
    layout = Layout(_decided_spans, _enclosing_block, _previous_code_char)
    return checked_names(scope.body, scope.masked, context.source, layout)


def _scope_values(
    context: _FileContext,
    scope: _Scope,
    state: _ScopeState,
    extra: dict[str, set[str]],
) -> ScopeValues:
    """``state`` is the one the first scan left: it names everything that may
    hold request data, so a folder outside it is the program's own."""
    tainted = state.tainted_vars[models.PATH.rule_id]
    contained = extra.get(models.PATH.rule_id, set()) - extra.get(LOOSE_PATH, set())
    values = ScopeValues(
        context.program,
        scope.owner,
        scope.body,
        scope.masked,
        [(param.name, param.raw_type) for param in scope.params],
    )
    return values.follow(
        frozenset(contained - _source_params(scope, context)),
        lambda text: _is_tainted(text, tainted, state.request_vars),
        captures=scope.kind in {"local", "lambda"},
    )


def _scan_statements(
    context: _FileContext, index: int, scope: _Scope, state: _ScopeState
) -> _ScopeScan:
    scan = _ScopeScan(index)
    body = scope.body
    masked_body = scope.masked
    guard_candidates = _redirect_guards(masked_body)
    initializer_end = -1
    for offset, statement in _iter_statements(body):
        state.offset = offset
        guards = [
            (name, start, end)
            for name, start, end, receiver in guard_candidates
            if _is_url_helper(receiver, state, scope, context)
        ]
        scan.findings.extend(
            (rule, scope.body_offset + offset + position)
            for rule, position in _findings_for_sinks(
                statement, state, scope, context, guards, offset
            )
        )
        _record_calls(statement, state, scope, context, guards, offset, scan, index)
        braces = _object_initializer_braces(statement, offset, masked_body)
        if braces is not None:
            initializer_end = braces[1]
            scan.findings.extend(
                _object_initializer_findings(
                    body,
                    masked_body,
                    *braces,
                    _object_initializer_type(statement),
                    state,
                )
            )
        if braces is not None or offset >= initializer_end:
            _handle_assignment(statement, state, scope, context)
    return scan


def _object_initializer_braces(
    statement: str, offset: int, masked_body: str
) -> tuple[int, int] | None:
    if not statement.endswith("{"):
        return None
    open_brace = masked_body.find("{", offset)
    if open_brace < 0 or not _object_initializer_type(statement):
        return None
    close_brace = matching_brace(masked_body, open_brace)
    return (open_brace, close_brace) if close_brace >= 0 else None


def _object_initializer_type(statement: str) -> str | None:
    code = _masked_code(statement)
    explicit = _OBJECT_INIT_RE.search(code)
    if explicit:
        return explicit.group("type")
    if _START_INFO_INIT_RE.search(code):
        return "ProcessStartInfo"
    if _TARGET_TYPED_INIT_RE.search(code):
        assignment = _ASSIGN_RE.search(code)
        if assignment:
            declared = assignment.group("decl_type")
            if declared == "ProcessStartInfo" or (
                declared and _SQL_COMMAND_TYPE_RE.fullmatch(declared)
            ):
                return declared
    return None


def _object_initializer_findings(
    body: str,
    masked_body: str,
    open_brace: int,
    close_brace: int,
    initializer_type: str,
    state: _ScopeState,
) -> list[tuple[Rule, int]]:
    inner_start = open_brace + 1
    code = masked_body[inner_start:close_brace]
    spans: list[tuple[int, int]] = []
    start = 0
    depth = 0
    for index, char in enumerate(code):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            spans.append((start, index))
            start = index + 1
    spans.append((start, len(code)))

    is_process = initializer_type == "ProcessStartInfo"
    if is_process:
        property_pattern = r"\s*(?P<name>FileName|Arguments)\s*=(?!=)"
    else:
        property_pattern = r"\s*(?P<name>CommandText)\s*=(?!=)"
    matches: list[tuple[Rule, int]] = []
    for start, end in spans:
        match = re.match(property_pattern, code[start:end])
        if not match:
            continue
        value_start = inner_start + start + match.end()
        rhs = state.text_at(value_start, body[value_start : inner_start + end])
        position = inner_start + start + match.start("name")
        if is_process:
            if _is_tainted(
                rhs, state.tainted_vars[models.COMMAND.rule_id], state.request_vars
            ):
                matches.append((models.COMMAND, position))
        else:
            rule = _sql_rule(rhs, state)
            if rule is not None:
                matches.append((rule, position))
    return matches


def _handle_assignment(
    statement: str, state: _ScopeState, scope: _Scope, context: _FileContext
) -> None:
    code = _masked_code(statement)
    _invalidate_basename_writes(code, state.basename_vars)
    if _handle_compound_assignment(statement, code, state):
        return
    if _handle_builder_append(statement, code, state):
        return
    if _handle_foreach(statement, code, state):
        return
    match = _ASSIGN_RE.search(code)
    if not match:
        return
    lhs = match.group("lhs").lstrip("@")
    if lhs.endswith(
        (
            ".CommandText",
            ".FileName",
            ".Arguments",
            ".BaseAddress",
            ".RequestUri",
            ".Location",
        )
    ):
        return

    name = lhs.rsplit(".", 1)[-1]
    written = statement[match.end("lhs") :]
    rhs_code = _masked_code(_assigned_text(written))
    rhs = _assigned_text(state.text(statement, match.end("lhs"), len(statement)))
    if name not in state.assigned_vars and _is_basename_call(
        rhs,
        state.tainted_vars[models.PATH.rule_id],
        state.path_type_shadowed,
        state.request_vars,
    ):
        state.basename_vars.add(name)
    else:
        state.basename_vars.discard(name)
    state.assigned_vars.add(name)
    declared_type = match.group("decl_type")
    _track_typed_variable(
        name, rhs_code, "ProcessStartInfo", state.process_info_vars, declared_type
    )
    # Tests explain and replay SQL of their own through such commands.
    command = _SQL_COMMAND_TYPE_RE if context.in_tests else _CREATED_COMMAND_RE
    _track_typed_variable(
        name, rhs_code, command, state.sql_command_vars, declared_type
    )
    _track_types(name, rhs_code, declared_type, state)
    if "." not in lhs:
        _track_proof_types(name, rhs_code, declared_type, state, scope, context)
    if re.fullmatch(
        r"\s*(?:\(\s*)?(?:[\w.]+\s*\??\.\s*)?Request\s*\)?\s*;?\s*", rhs_code
    ):
        state.request_vars.add(name)
    scalar = bool(
        declared_type and _simple_type(declared_type) in models.SCALAR_TYPES
    ) or _is_scalar_conversion(rhs_code)
    if not scalar:
        _spread_taint(name, statement, (match.end("lhs"), len(statement)), state)
        if _mentions_as_text(rhs, state.param_vars):
            state.param_vars.add(name)
    if not scalar and (
        (_is_string_built(rhs) and _mentions_as_text(rhs, state.param_vars))
        or _mentions(rhs, state.built_vars)
    ):
        state.built_vars.add(name)
        state.ever_built.add(name)
    else:
        state.built_vars.discard(name)


def _assigned_text(written: str) -> str:
    value = written.strip().removesuffix(";").rstrip()
    return value.removeprefix("=").lstrip()


def _is_scalar_conversion(code: str) -> bool:
    """The whole value is ``int.Parse(...)``, not ``int.Parse(a) + b``."""
    match = models.SCALAR_CONVERSION_RE.match(code)
    if match is None:
        return False
    close = _matching_paren(code, match.end() - 1)
    return close >= 0 and bool(
        re.fullmatch(r"\s*(?:\.\s*ToString\s*\(\s*\)\s*)?;?\s*", code[close + 1 :])
    )


def _spread_taint(
    name: str, statement: str, span: tuple[int, int], state: _ScopeState
) -> None:
    """Mark ``name`` for every rule whose data the assigned text carries."""
    text = state.text(statement, *span)
    for key, tainted_vars in state.tainted_vars.items():
        if _carries_taint(text, tainted_vars, state.request_vars, key):
            tainted_vars.add(name)


def _handle_compound_assignment(statement: str, code: str, state: _ScopeState) -> bool:
    match = _COMPOUND_ASSIGN_RE.match(code)
    if not match:
        return False
    name = match.group("lhs").lstrip("@")
    _spread_taint(name, statement, match.span("rhs"), state)
    if _mentions_as_text(state.text(statement, *match.span("rhs")), state.param_vars):
        state.param_vars.add(name)
        state.built_vars.add(name)
        state.ever_built.add(name)
    return True


def _handle_builder_append(statement: str, code: str, state: _ScopeState) -> bool:
    match = _BUILDER_APPEND_RE.match(code)
    if not match:
        return False
    owner = match.group("owner").lstrip("@")
    span = (match.end() - 1, len(statement))
    _spread_taint(owner, statement, span, state)
    if _mentions_as_text(state.text(statement, *span), state.param_vars):
        state.param_vars.add(owner)
        state.built_vars.add(owner)
        state.ever_built.add(owner)
    return True


def _handle_foreach(statement: str, code: str, state: _ScopeState) -> bool:
    match = _FOREACH_RE.match(code)
    if not match:
        return False
    _spread_taint(match.group("name"), statement, match.span("source"), state)
    return True


def _carries_taint(
    rhs: str, tainted_vars: set[str], request_vars: set[str], key: str
) -> bool:
    if key == models.XSS_KEY:
        rhs = _without_encoder_calls(rhs)
    return _is_tainted(rhs, tainted_vars, request_vars)


def _track_types(
    name: str, rhs: str, declared_type: str | None, state: _ScopeState
) -> None:
    types: set[str] = set()
    if declared_type and declared_type not in {"var", "dynamic", "using", "await"}:
        types.add(_simple_type(declared_type))
    created = re.match(r"\s*(?:await\s+)?new\s+(?P<type>[A-Za-z_][\w.]*)", rhs)
    if created:
        types.add(_simple_type(created.group("type")))
    if re.search(r"\.\s*CreateClient\s*\(", rhs) or re.match(
        r"\s*HttpClientFactory\s*\.\s*Create\s*\(", rhs
    ):
        types.add("HttpClient")
    if models.CONNECTION_FACTORY_RE.search(rhs):
        types.add("IDbConnection")
    if types:
        state.types[name] = types


def _invalidate_basename_writes(code: str, basename_vars: set[str]) -> None:
    """A mutable local stops proving containment after any observed write."""
    for name in set(basename_vars):
        escaped = re.escape(name)
        if re.search(
            rf"\b@?{escaped}\s*(?:\+\+|--|\?\?=|[+*/%&|^-]=|=(?!=))"
            rf"|\b(?:ref|out)\s+@?{escaped}\b",
            code,
        ):
            basename_vars.discard(name)


def _track_typed_variable(
    name: str,
    rhs: str,
    type_hint: str | re.Pattern[str],
    tracked: set[str],
    declared_type: str | None,
) -> None:
    if isinstance(type_hint, str):
        matched = type_hint in rhs
    else:
        matched = bool(type_hint.search(rhs))
    if declared_type and re.match(r"\s*new\s*\(", rhs):
        if isinstance(type_hint, str):
            matched |= declared_type == type_hint
        else:
            matched |= bool(type_hint.fullmatch(declared_type))
    if matched:
        tracked.add(name)
    else:
        tracked.discard(name)


def _findings_for_sinks(
    statement: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
    guards: list[tuple[str, int, int]],
    offset: int,
) -> list[tuple[Rule, int]]:
    code = _masked_code(statement)
    findings: list[tuple[Rule, int]] = []
    findings.extend(_command_sinks(statement, code, state))
    findings.extend(_path_sinks(statement, state))
    findings.extend(_ssrf_sinks(statement, code, state, scope, context))
    findings.extend(_sql_sinks(statement, code, state, scope, context))
    findings.extend(_redirect_sinks(statement, code, state, guards, offset))
    findings.extend(_deserialization_sinks(statement, code, state, scope, context))
    findings.extend(_type_name_handling_sinks(statement, code, state, scope, context))
    findings.extend(_xss_sinks(statement, code, state, offset))
    return findings


def _command_sinks(
    statement: str, code: str, state: _ScopeState
) -> list[tuple[Rule, int]]:
    tainted = state.tainted_vars[models.COMMAND.rule_id]
    findings = []
    for match, args in _call_arguments(statement, _COMMAND_SINK_RE, state):
        if any(_is_tainted(arg, tainted, state.request_vars) for arg in args):
            findings.append((models.COMMAND, match.start()))
    for match in _COMMAND_PROPERTY_RE.finditer(code):
        if match.group("owner").lstrip("@") in state.process_info_vars and _is_tainted(
            state.text(statement, match.end(), len(statement)),
            tainted,
            state.request_vars,
        ):
            findings.append((models.COMMAND, match.start()))
    for match in _START_INFO_PROPERTY_RE.finditer(code):
        if _is_tainted(
            state.text(statement, match.end(), len(statement)),
            tainted,
            state.request_vars,
        ):
            findings.append((models.COMMAND, match.start()))
    return findings


def _opens(sink: str) -> str:
    """The fact that makes a path safe here. ``root/..`` is a folder, so only
    calls that work on folders can use it to leave ``root``."""
    return OPENS_INSIDE if "Directory" in sink else OPENS_FILE


def _path_sinks(statement: str, state: _ScopeState) -> list[tuple[Rule, int]]:
    tainted = state.tainted_vars[models.PATH.rule_id]
    findings = []
    for match, args in _call_arguments(statement, _PATH_SINK_RE, state, _opens):
        relevant = args[:1]
        if re.search(r"\b(?:Copy|Move|Replace)\s*\($", match.group()):
            relevant = args[:2]
        if any(
            _is_tainted(arg, tainted, state.request_vars)
            and not (
                match.group().startswith("File.")
                and _is_contained_basename_path(arg, state)
            )
            for arg in relevant
        ):
            findings.append((models.PATH, match.start()))
    for match, args in _call_arguments(statement, _PATH_CONSTRUCTOR_RE, state, _opens):
        if not args:
            continue
        arg = args[0]
        if match.group("type") in {"StreamReader", "StreamWriter"} and (
            _STREAM_ARGUMENT_RE.search(_masked_code(arg))
            or any(
                "Stream" in type_name
                for type_name in state.types.get(_masked_code(arg).strip(), ())
            )
        ):
            continue
        if _is_tainted(arg, tainted, state.request_vars) and not (
            _is_contained_basename_path(arg, state)
        ):
            findings.append((models.PATH, match.start()))
    for match, args in _call_arguments(statement, _PHYSICAL_FILE_RE, state, _opens):
        if (
            args
            and _is_tainted(args[0], tainted, state.request_vars)
            and not (_is_contained_basename_path(args[0], state))
        ):
            findings.append((models.PATH, match.start()))
    return findings


def _ssrf_sinks(
    statement: str,
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[tuple[Rule, int]]:
    findings = []
    for match in _RECEIVER_METHOD_RE.finditer(code):
        method = match.group("method")
        if method in models.HTTP_CLIENT_URL_METHODS:
            allowed = models.HTTP_CLIENT_TYPES
        elif method in models.WEB_CLIENT_URL_METHODS:
            allowed = models.WEB_CLIENT_TYPES
        else:
            continue
        receiver = _receiver_before(code, match.start())
        if not _receiver_types(receiver, state, scope, context) & allowed:
            continue
        args = _arguments_at(statement, code, match.end() - 1, state)
        if args and _url_tainted(args[0], state, models.SSRF.rule_id):
            findings.append((models.SSRF, match.start()))
    for match, args in _call_arguments(statement, _STATIC_SSRF_RE, state):
        if args and _url_tainted(args[0], state, models.SSRF.rule_id):
            findings.append((models.SSRF, match.start()))
    for match, args in _call_arguments(statement, _SSRF_CONSTRUCTOR_RE, state):
        position = 0
        if match.group("type") == "HttpRequestMessage":
            position = 1
        if len(args) > position and _url_tainted(
            args[position], state, models.SSRF.rule_id
        ):
            findings.append((models.SSRF, match.start()))
    for match in _BASE_ADDRESS_RE.finditer(code):
        receiver = _receiver_before(code, match.start())
        types = _receiver_types(receiver, state, scope, context)
        if types & (
            models.HTTP_CLIENT_TYPES | models.WEB_CLIENT_TYPES | {"HttpRequestMessage"}
        ) and _url_tainted(
            state.text(statement, match.end(), len(statement)),
            state,
            models.SSRF.rule_id,
        ):
            findings.append((models.SSRF, match.start()))
    return findings


def _sql_sinks(
    statement: str,
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[tuple[Rule, int]]:
    findings = []
    for match, args in _call_arguments(statement, _SQL_CONSTRUCTOR_RE, state):
        rule = _sql_rule(_first_argument(args), state)
        if rule is not None:
            findings.append((rule, match.start()))
    for match, args in _call_arguments(statement, _EF_SQL_RE, state):
        method = match.group("method")
        arg = _first_argument(args)
        if method in models.EF_FORMATTABLE_SQL_METHODS and _is_interpolated_literal(
            arg
        ):
            if not (state.ef6 and method in models.EF6_STRING_SQL_METHODS):
                continue
        rule = _sql_rule(arg, state)
        if rule is not None:
            findings.append((rule, match.start()))
    for match in _RECEIVER_METHOD_RE.finditer(code):
        if match.group("method") not in models.DAPPER_METHODS:
            continue
        receiver = _receiver_before(code, match.start())
        if not _receiver_types(receiver, state, scope, context) & (
            models.DB_CONNECTION_TYPES
        ):
            continue
        args = _arguments_at(statement, code, match.end() - 1, state)
        rule = _sql_rule(_first_argument(args), state)
        if rule is not None:
            findings.append((rule, match.start()))
    findings.extend(_command_text_sinks(statement, code, state, scope, context))
    return findings


def _command_text_sinks(
    statement: str,
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[tuple[Rule, int]]:
    findings = []
    for match in _COMMAND_TEXT_RE.finditer(code):
        owner = match.group("owner").lstrip("@")
        types = _receiver_types(owner, state, scope, context)
        if owner not in state.sql_command_vars and types.isdisjoint(
            models.SQL_COMMAND_TYPES
        ):
            continue
        text = state.text(statement, match.end(), len(statement))
        rule = _sql_rule(text, state)
        if (
            rule is None
            and match.group("append")
            and _mentions_as_text(text, state.param_vars)
        ):
            rule = models.SQL_BUILT
        if rule is not None:
            findings.append((rule, match.start()))
    return findings


def _sql_rule(arg: str, state: _ScopeState) -> Rule | None:
    if not arg.strip():
        return None
    if _is_tainted(arg, state.tainted_vars[models.SQL.rule_id], state.request_vars):
        return models.SQL
    if (
        _is_string_built(arg) and _mentions_as_text(arg, state.param_vars)
    ) or _mentions(arg, state.built_vars):
        return models.SQL_BUILT
    return None


def _redirect_sinks(
    statement: str,
    code: str,
    state: _ScopeState,
    guards: list[tuple[str, int, int]],
    offset: int,
) -> list[tuple[Rule, int]]:
    findings = []
    for match, args in _call_arguments(statement, _REDIRECT_RE, state):
        if args and _redirect_tainted(args[0], state, guards, offset + match.start()):
            findings.append((models.REDIRECT, match.start()))
    for regex, source_text in (
        (_LOCATION_PROPERTY_RE, code),
        (_LOCATION_INDEX_RE, statement),
    ):
        for match in regex.finditer(source_text):
            if _redirect_tainted(
                state.text(statement, match.end(), len(statement)),
                state,
                guards,
                offset + match.start(),
            ):
                findings.append((models.REDIRECT, match.start()))
    for match, args in _call_arguments(statement, _LOCATION_CALL_RE, state):
        if (
            len(args) >= 2
            and re.fullmatch(r'\s*"Location"\s*', args[0], re.I)
            and _redirect_tainted(args[1], state, guards, offset + match.start())
        ):
            findings.append((models.REDIRECT, match.start()))
    return findings


def _deserialization_sinks(
    statement: str,
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[tuple[Rule, int]]:
    findings = []
    for match in _RECEIVER_METHOD_RE.finditer(code):
        method = match.group("method")
        if method in models.UNSAFE_FORMATTER_METHODS:
            allowed = models.UNSAFE_FORMATTER_TYPES
        elif method == "ReadObject":
            allowed = frozenset({"NetDataContractSerializer"})
        else:
            continue
        receiver = _receiver_before(code, match.start())
        if not _formatter_receiver_types(receiver, state, scope, context) & allowed:
            continue
        args = _arguments_at(statement, code, match.end() - 1, state)
        if not args or not args[0].strip():
            continue
        if _is_tainted(
            args[0], state.tainted_vars[models.DESERIALIZE.rule_id], state.request_vars
        ):
            findings.append((models.DESERIALIZE_REQUEST, match.start()))
        else:
            findings.append((models.DESERIALIZE, match.start()))
    return findings


_FORMATTER_PROVIDERS = frozenset(
    {
        "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter",
        "System.Runtime.Serialization.Formatters.Soap.SoapFormatter",
        "System.Runtime.Serialization.NetDataContractSerializer",
        "System.Web.UI.LosFormatter",
        "System.Web.UI.ObjectStateFormatter",
    }
)
_JSON_SETTINGS_PROVIDERS = frozenset(
    {"Newtonsoft.Json.JsonSerializerSettings", "Newtonsoft.Json.JsonSerializer"}
)
_TYPE_NAME_HANDLING_PROVIDER = frozenset({"Newtonsoft.Json.TypeNameHandling"})


def _formatter_receiver_types(receiver, state, scope, context):
    created = re.fullmatch(
        rf"new\s+(?P<type>{_PROVIDER_TYPE_TEXT})\s*\([\s\S]*\)", receiver.strip()
    )
    types = (
        {created.group("type")}
        if created
        else _proof_receiver_types(receiver, state, scope)
    )
    if not types:
        types = _receiver_types(receiver, state, scope, context)
    return {
        _expanded_type(name, context).rsplit(".", 1)[-1]
        for name in types
        if _provider_type(name, context, _FORMATTER_PROVIDERS)
    }


def _json_settings_type(name, context):
    pending = [name]
    seen = set()
    while pending:
        current = pending.pop()
        expanded = _expanded_type(current, context)
        if expanded in seen:
            continue
        seen.add(expanded)
        if _provider_type(current, context, _JSON_SETTINGS_PROVIDERS):
            return True
        info = context.classes_by_name.get(expanded.rsplit(".", 1)[-1])
        if info is not None and "TypeNameHandling" not in info.member_types:
            pending.extend(info.raw_bases)
    return False


def _type_name_handling_rule(match, context, block):
    enum = match.group("enum") or match.group("number_type")
    if not _provider_type(enum, context, _TYPE_NAME_HANDLING_PROVIDER):
        return None
    if match.group("value") == "None" or (
        match.group("number") is not None and int(match.group("number")) == 0
    ):
        return None
    return (
        models.TYPE_NAME_HANDLING_BOUND
        if _BINDER_RE.search(block)
        else models.TYPE_NAME_HANDLING
    )


def _type_name_handling_sinks(statement, code, state, scope, context):
    findings = []
    for match in _TYPE_NAME_HANDLING_RE.finditer(code):
        prefix = code[: match.start()].rstrip()
        if not prefix.endswith("."):
            continue
        receiver = _receiver_before(code, len(prefix) - 1)
        if not any(
            _json_settings_type(name, context)
            for name in _proof_receiver_types(receiver, state, scope)
        ):
            continue
        rule = _type_name_handling_rule(match, context, code)
        if rule:
            findings.append((rule, match.start()))
    return findings


def _xss_sinks(
    statement: str, code: str, state: _ScopeState, offset: int
) -> list[tuple[Rule, int]]:
    tainted = state.tainted_vars[models.XSS_KEY]
    findings = []
    for regex in (_HTML_STRING_RE, _HTML_RAW_RE):
        for match, args in _call_arguments(statement, regex, state):
            if args and _xss_tainted(args[0], tainted, state):
                findings.append((models.XSS_TRUSTED, match.start()))
    for match in _MARKUP_CAST_RE.finditer(code):
        operand = _cast_operand(statement, code, match.end(), state)
        if _xss_tainted(operand, tainted, state):
            findings.append((models.XSS_TRUSTED, match.start()))
    for match, args in _call_arguments(statement, _CONTENT_RE, state):
        if (
            len(args) >= 2
            and re.search(r"text/html", args[1], re.I)
            and _xss_tainted(args[0], tainted, state)
        ):
            findings.append((models.XSS_RESPONSE, match.start()))
    for match, args in _call_arguments(statement, _RESPONSE_WRITE_RE, state):
        if (
            args
            and not _non_html_response_at(
                state.response_types.get(_compact_name(match.group("receiver")), []),
                offset + match.start(),
            )
            and _xss_tainted(args[0], tainted, state)
        ):
            findings.append((models.XSS_RESPONSE, match.start()))
    return findings


def _xss_tainted(expr: str, tainted: set[str], state: _ScopeState) -> bool:
    return _is_tainted(_without_encoder_calls(expr), tainted, state.request_vars)


def _cast_operand(statement: str, code: str, start: int, state: _ScopeState) -> str:
    depth = 0
    for index in range(start, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return state.text(statement, start, index)
            depth -= 1
        elif char in ",;?:" and depth == 0:
            return state.text(statement, start, index)
    return state.text(statement, start, len(statement))


def _without_encoder_calls(expr: str) -> str:
    code = _masked_code(expr)
    pieces = []
    cursor = 0
    for match in models.ENCODER_CALL_RE.finditer(code):
        if match.start() < cursor:
            continue
        close = _matching_paren(code, match.end() - 1)
        if close < 0:
            continue
        pieces.append(expr[cursor : match.start()])
        pieces.append(" " * (close + 1 - match.start()))
        cursor = close + 1
    pieces.append(expr[cursor:])
    return "".join(pieces)


def _record_calls(
    statement: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
    guards: list[tuple[str, int, int]],
    offset: int,
    scan: _ScopeScan,
    caller: int,
) -> None:
    code = _masked_code(statement)
    for match in _CALL_NAME_RE.finditer(code):
        site = scope.body_offset + offset + match.start()
        callees = [
            callee
            for callee in _callees(match, code, state, scope, context)
            if context.scopes[callee].name_offset != site
        ]
        types = _outside_types(match, code, state, scope, context)
        if not callees and not types:
            continue
        args = _call_texts(statement, code, match, state)
        carried = _carried_arguments(statement, match, state, guards, offset)
        if not callees:
            call = outside_call(match, types, args, carried)
            if call.carried:
                scan.outside[site] = call
        for callee in callees:
            params = context.scopes[callee].params
            if not _arity_matches(params, len(args)):
                continue
            given = given_arguments(params, args, _masked_code)
            scan.given.append((callee, site, given))
            if callee != caller:
                scan.calls.extend(
                    (callee, key, param.name)
                    for key, indexes in carried.items()
                    for param in _receiving(params, args, indexes, context)
                )


def _outside_types(
    match: re.Match[str],
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> tuple[str, ...]:
    """Types that may declare the called method, when this file does not."""
    if not state.strict:
        return ()
    if is_created(code, match.start()):
        return (match.group("name"),)
    before = code[: match.start()].rstrip()
    if before.endswith("."):
        receiver = _receiver_before(code, len(before) - 1)
        if receiver.strip() not in {"this", "base"}:
            return tuple(sorted(_receiver_types(receiver, state, scope, context)))
    if scope.owner is None:
        return ()
    return (scope.owner.name, *scope.owner.bases)


def _call_texts(
    statement: str,
    code: str,
    match: re.Match[str],
    state: _ScopeState,
    accepted: str = "",
) -> list[str]:
    args = _arguments_at(statement, code, match.end() - 1, state, accepted)
    return [] if args == [""] else args


def _carried_arguments(
    statement: str,
    match: re.Match[str],
    state: _ScopeState,
    guards: list[tuple[str, int, int]],
    offset: int,
) -> dict[str, list[int]]:
    """Indexes of the arguments that pass request data on, for every rule."""
    position = offset + match.start()
    args = _call_texts(statement, match.string, match, state)
    carried = {
        key: _carrying_arguments(key, args, state, guards, position)
        for key in state.tainted_vars
    }
    carried[LOOSE_PATH] = _carrying_arguments(
        models.PATH.rule_id,
        _call_texts(statement, match.string, match, state, PATH),
        state,
        guards,
        position,
    )
    return carried


def _receiving(
    params: tuple[_Param, ...],
    args: list[str],
    indexes: list[int],
    context: _FileContext,
) -> list[_Param]:
    passed = given_arguments(
        params,
        [arg if i in indexes else "" for i, arg in enumerate(args)],
        _masked_code,
    )
    return [
        param
        for param in params
        if passed.get(param.name, "").strip(", ")
        and not _is_scalar_param(param, context)
    ]


def _callees(
    match: re.Match[str],
    code: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[int]:
    name = match.group("name")
    if name not in context.callable_names:
        return []
    before = code[: match.start()].rstrip()
    if re.search(r"(?<![\w.])new$", before):
        return context.constructors_by_class.get(name, [])
    if before.endswith("."):
        receiver = _receiver_before(code, len(before) - 1)
        return _resolve_member_call(name, receiver, state, scope, context)
    return context.methods_by_class.get(_owner_name(scope), {}).get(name, [])


def _carrying_arguments(
    key: str,
    args: list[str],
    state: _ScopeState,
    guards: list[tuple[str, int, int]],
    position: int,
) -> list[int]:
    """Indexes of the arguments that pass request data on."""
    tainted = state.tainted_vars[key]
    if key == models.REDIRECT.rule_id:
        carries = [_redirect_tainted(arg, state, guards, position) for arg in args]
    elif key == models.XSS_KEY:
        carries = [_xss_tainted(arg, tainted, state) for arg in args]
    else:
        carries = [_is_tainted(arg, tainted, state.request_vars) for arg in args]
    return [index for index, carried in enumerate(carries) if carried]


def _resolve_member_call(
    name: str,
    receiver: str,
    state: _ScopeState,
    scope: _Scope,
    context: _FileContext,
) -> list[int]:
    stripped = receiver.strip()
    if stripped in {"this", "base"}:
        return context.methods_by_class.get(_owner_name(scope), {}).get(name, [])
    callees: list[int] = []
    for type_name in _receiver_types(receiver, state, scope, context):
        if type_name in context.classes_by_name:
            callees.extend(context.methods_by_class.get(type_name, {}).get(name, []))
    return callees


def _owner_name(scope: _Scope) -> str | None:
    if scope.owner is None:
        return None
    return scope.owner.name


def _first_argument(args: list[str]) -> str:
    if args:
        return args[0]
    return ""


def _arity_matches(params: tuple[_Param, ...], count: int) -> bool:
    required = sum(1 for param in params if not param.optional and not param.variadic)
    if count < required:
        return False
    if params and params[-1].variadic:
        return True
    return count <= len(params)


def _receiver_before(code: str, dot: int) -> str:
    index = dot - 1
    if index >= 0 and code[index] == "?":
        index -= 1
    while index >= 0 and code[index].isspace():
        index -= 1
    end = index + 1
    while index >= 0:
        char = code[index]
        if char == ")":
            depth = 0
            while index >= 0:
                if code[index] == ")":
                    depth += 1
                elif code[index] == "(":
                    depth -= 1
                    if depth == 0:
                        break
                index -= 1
            index -= 1
            while index >= 0 and code[index].isspace():
                index -= 1
            continue
        if char == ">":
            depth = 0
            while index >= 0:
                if code[index] == ">":
                    depth += 1
                elif code[index] == "<":
                    depth -= 1
                    if depth == 0:
                        break
                index -= 1
            index -= 1
            continue
        if char.isalnum() or char in "_@":
            index -= 1
            continue
        if char == ".":
            index -= 1
            while index >= 0 and code[index].isspace():
                index -= 1
            if index >= 0 and code[index] == "?":
                index -= 1
            continue
        break
    start = index + 1
    text = code[start:end].strip()
    prefix = code[:start].rstrip()
    if re.search(r"(?<![\w.])new$", prefix):
        text = "new " + text
    return text


def _receiver_types(
    receiver: str, state: _ScopeState, scope: _Scope, context: _FileContext
) -> set[str]:
    text = re.sub(r"\s+", " ", receiver.strip())
    if text.startswith("this."):
        text = text[5:].strip()
    created = re.fullmatch(r"new (?P<type>[A-Za-z_][\w.]*)\s*(?:<.*>)?\s*\(.*\)", text)
    if created:
        return {_simple_type(created.group("type"))}
    if re.search(r"\.\s*CreateClient\s*\(.*\)$", text) or re.fullmatch(
        r"HttpClientFactory\s*\.\s*Create\s*\(.*\)", text
    ):
        return {"HttpClient"}
    if re.search(r"\b(?:GetDbConnection|Create\w*Connection)\s*\(.*\)$", text):
        return {"IDbConnection"}
    if not re.fullmatch(r"@?[A-Za-z_]\w*", text):
        return set()
    name = text.lstrip("@")
    if name in state.types:
        return set(state.types[name])
    owner = scope.owner
    while owner is not None:
        if name in owner.member_types:
            return set(owner.member_types[name])
        owner = _owner_at(context.classes, owner.open - 1)
    if name[:1].isupper():
        return {name}
    return set()


def _redirect_tainted(
    arg: str, state: _ScopeState, guards: list[tuple[str, int, int]], position: int
) -> bool:
    tainted = state.tainted_vars[models.REDIRECT.rule_id]
    if not _url_tainted(arg, state, models.REDIRECT.rule_id):
        return False
    code = _masked_code(arg)
    if models.SOURCE_HINT_RE.search(code) or _uses_request_var(
        code, state.request_vars
    ):
        return True
    expression = re.sub(r"\s+", "", code).lstrip("@")
    if "." in expression and any(
        guard_name == expression and start <= position < end
        for guard_name, start, end in guards
    ):
        return False
    names = [name for name in tainted if _name_pattern((name,)).search(code)]
    return any(
        not any(
            guard_name == name and start <= position < end
            for guard_name, start, end in guards
        )
        for name in names
    )


def _url_tainted(arg: str, state: _ScopeState, key: str) -> bool:
    tainted = state.tainted_vars[key]
    if not _is_tainted(arg, tainted, state.request_vars):
        return False
    return not _has_fixed_prefix(
        arg, lambda part: _is_tainted(part, tainted, state.request_vars)
    )


def _has_fixed_prefix(expr: str, is_tainted) -> bool:
    """CodeQL's fixed-host barrier: text before the first tainted part already
    chooses the host or path (``https://api.example.com/``, ``/orders/``,
    ``users/``, anything after ``?`` or ``#``)."""
    text = expr.strip()
    code = _masked_code(text)
    wrapper = re.match(
        r"(?:new\s+(?:System\s*\.\s*)?Uri|(?:string|String)\s*\.\s*Format)\s*\(", code
    )
    if wrapper:
        close = _matching_paren(code, wrapper.end() - 1)
        if close < 0:
            return False
        args = _split_arguments(text, code, wrapper.end(), close)
        if not args:
            return False
        text = args[0].strip()
    prefix: list[str] = []
    for kind, value in _url_segments(text):
        if kind == "expr" and is_tainted(value):
            break
        if kind == "lit":
            prefix.append(value)
        else:
            prefix.append("x")
    else:
        return False
    literal = "".join(prefix)
    if literal.startswith("~"):
        literal = literal[1:]
    if "?" in literal or "#" in literal:
        return True
    return bool(re.search(r"[^?#:/\\][/\\]", literal))


def _url_segments(text: str) -> list[tuple[str, str]]:
    code = _masked_code(text)
    segments: list[tuple[str, str]] = []
    depth = 0
    start = 0
    parts: list[tuple[int, int]] = []
    for index, char in enumerate(code):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "+" and depth == 0:
            parts.append((start, index))
            start = index + 1
    parts.append((start, len(code)))
    for part_start, part_end in parts:
        raw = text[part_start:part_end].strip()
        literal = _literal_segments(raw)
        if literal is None:
            segments.append(("expr", raw))
        else:
            segments.extend(literal)
    return segments


def _literal_segments(raw: str) -> list[tuple[str, str]] | None:
    match = re.match(r'(?P<prefix>\$@|@\$|\$|@)?"', raw)
    if not match or raw.startswith('"""') or raw[match.end() :].startswith('""'):
        return None
    prefix = match.group("prefix") or ""
    verbatim = "@" in prefix
    interpolated = "$" in prefix
    segments: list[tuple[str, str]] = []
    buffer: list[str] = []
    index = match.end()
    while index < len(raw):
        char = raw[index]
        if verbatim and raw.startswith('""', index):
            buffer.append('"')
            index += 2
            continue
        if not verbatim and char == "\\":
            buffer.append(raw[index : index + 2])
            index += 2
            continue
        if char == '"':
            break
        if interpolated and raw.startswith("{{", index):
            buffer.append("{")
            index += 2
            continue
        if interpolated and raw.startswith("}}", index):
            buffer.append("}")
            index += 2
            continue
        if interpolated and char == "{":
            segments.append(("lit", "".join(buffer)))
            buffer = []
            depth = 1
            hole_start = index + 1
            index += 1
            while index < len(raw) and depth:
                if raw[index] == "{":
                    depth += 1
                elif raw[index] == "}":
                    depth -= 1
                index += 1
            segments.append(("expr", raw[hole_start : index - 1]))
            continue
        buffer.append(char)
        index += 1
    segments.append(("lit", "".join(buffer)))
    return segments


def _redirect_guards(masked_body: str) -> list[tuple[str, int, int, str]]:
    """Ranges where an ``IsLocalUrl(x)`` call has returned true for ``x``.

    The receiver is kept so the caller can accept only the framework helper.
    """
    guards: list[tuple[str, int, int, str]] = []
    for match in _LOCAL_URL_GUARD_RE.finditer(masked_body):
        call = (match.start(), match.end())
        guarded = re.sub(r"\s+", "", match.group("var"))
        for start, end in _decided_spans(masked_body, call):
            guards.append((guarded, start, end, match.group("receiver")))
    return guards


def _is_url_helper(
    receiver: str, state: _ScopeState, scope: _Scope, context: _FileContext
) -> bool:
    types = _proof_receiver_types(receiver, state, scope)
    if types:
        return all(_provider_type(item, context, _URL_PROVIDER_TYPES) for item in types)
    text = _compact_name(receiver)
    if text not in {"Url", "this.Url", "base.Url"}:
        return False
    if text == "Url" and "Url" in _local_names(scope):
        return False
    return "Url" not in context.classes_by_name


_URL_PROVIDER_TYPES = frozenset(
    {
        "System.Web.Mvc.UrlHelper",
        "Microsoft.AspNetCore.Mvc.IUrlHelper",
        "Microsoft.AspNetCore.Mvc.Routing.UrlHelper",
    }
)
_URL_FACTORY_TYPES = frozenset(
    {
        "Microsoft.AspNetCore.Mvc.Routing.IUrlHelperFactory",
        "Microsoft.AspNetCore.Mvc.Routing.UrlHelperFactory",
    }
)


def _compact_name(text: str) -> str:
    return re.sub(r"\s+", "", text).replace("@", "")


def _expanded_type(text: str, context: _FileContext) -> str:
    text = _compact_name(text).removesuffix("?")
    if text.startswith("global::"):
        return text.removeprefix("global::")
    seen = set()
    while text:
        first, dot, rest = text.partition(".")
        if first not in context.type_aliases or first in seen:
            break
        seen.add(first)
        text = context.type_aliases[first] + dot + rest
        if text.startswith("global::"):
            return text.removeprefix("global::")
    return text


def _provider_type(text: str, context: _FileContext, providers: frozenset[str]) -> bool:
    text = _expanded_type(text, context)
    if text in context.project_types:
        return False
    if "." in text:
        return text in providers
    return text not in context.classes_by_name and text in {
        item.rsplit(".", 1)[-1] for item in providers
    }


def _proof_receiver_types(receiver: str, state: _ScopeState, scope: _Scope) -> set[str]:
    text = _compact_name(receiver)
    if text.startswith("base."):
        return set()
    explicit = text.startswith("this.")
    name = text.removeprefix("this.")
    if not explicit and name in state.proof_types:
        return state.proof_types[name]
    if scope.owner is not None:
        return scope.owner.proof_types.get(name, set())
    return set()


def _track_proof_types(name, rhs, declared_type, state, scope, context) -> None:
    types = set()
    if not declared_type:
        types |= _proof_receiver_types(name, state, scope)
    if declared_type and declared_type not in {"var", "dynamic", "using", "await"}:
        types.add(declared_type)
    created = re.match(rf"\s*new\s+(?P<type>{_PROVIDER_TYPE_TEXT})", rhs)
    if created:
        types.add(created.group("type"))
    expression = rhs.strip().rstrip(";").strip()
    if re.fullmatch(r"(?:this\s*\.\s*|base\s*\.\s*)?@?[A-Za-z_]\w*", expression):
        types |= _proof_receiver_types(expression, state, scope)
        if _is_url_helper(expression, state, scope, context):
            types.add("Microsoft.AspNetCore.Mvc.IUrlHelper")
    factory = re.fullmatch(
        r"\s*(?P<receiver>(?:this\s*\.\s*)?@?[A-Za-z_]\w*)\s*\.\s*"
        r"GetUrlHelper\s*\([\s\S]*\)\s*;?\s*",
        rhs,
    )
    if factory:
        owners = _proof_receiver_types(factory.group("receiver"), state, scope)
        if owners and all(
            _provider_type(item, context, _URL_FACTORY_TYPES) for item in owners
        ):
            types.add("Microsoft.AspNetCore.Mvc.IUrlHelper")
    # Unknown or conflicting writes cannot establish a safety proof. Retaining
    # every possible provider is conservative across this scanner's flat joins.
    state.proof_types.setdefault(name, set()).update(types or {"<unknown>"})


def _local_names(scope: _Scope) -> frozenset[str]:
    if scope.local_names is not None:
        return scope.local_names
    names = {param.name for param in scope.params}
    for match in re.finditer(
        r"(?<![\w.])(?P<type>[A-Za-z_][\w.:<>\[\]?]*)\s+"
        r"@?(?P<name>[A-Za-z_]\w*)\s*(?=[=;,])",
        scope.masked,
    ):
        if match.group("type") not in _STATEMENT_WORDS or match.group("type") in {
            "var",
            "dynamic",
        }:
            names.add(match.group("name"))
    scope.local_names = frozenset(names)
    return scope.local_names


def _response_receivers(
    scope: _Scope, context: _FileContext, target: str = "Response"
) -> frozenset[str]:
    if scope.owner is None:
        return frozenset()
    local = _local_names(scope)
    members = scope.owner.member_types
    receivers = {"base.Response", "System.Web.HttpContext.Current.Response"}
    if "Response" not in members:
        receivers.add("this.Response")
        if "Response" not in local:
            receivers.add("Response")
    if "HttpContext" not in members:
        receivers.add("this.HttpContext.Response")
        if "HttpContext" not in local:
            receivers.add("HttpContext.Response")
    if not _response_reference(target, receivers, context):
        receivers = set()
        for param in scope.params:
            if target == f"{param.name}.Response" and _provider_type(
                param.raw_type,
                context,
                frozenset(
                    {
                        "System.Web.HttpContext",
                        "System.Web.HttpContextBase",
                        "Microsoft.AspNetCore.Http.HttpContext",
                    }
                ),
            ):
                receivers.add(target)
    writes: dict[str, list[str]] = {}
    for _, statement in _iter_statements(scope.body):
        match = _ASSIGN_RE.search(_masked_code(statement))
        if match and "." not in match.group("lhs"):
            name = match.group("lhs").lstrip("@")
            rhs = match.group("rhs").strip().rstrip(";").strip()
            writes.setdefault(name, []).append(_compact_name(rhs))
    params = {param.name for param in scope.params}
    for _ in range(len(writes)):
        added = {
            name
            for name, values in writes.items()
            if name not in params
            and values
            and all(_response_reference(value, receivers, context) for value in values)
        }
        if added <= receivers:
            break
        receivers |= added
    return frozenset(receivers)


def _response_reference(text, receivers, context) -> bool:
    text = _compact_name(text)
    if "." not in text or text.startswith(("this.", "base.")):
        return text in receivers
    expanded = _expanded_type(text, context)
    if expanded == "System.Web.HttpContext.Current.Response" and (
        "System.Web.HttpContext" in context.project_types
    ):
        return False
    return expanded in receivers


def _decided_spans(
    masked: str, call: tuple[int, int], returned: bool = True
) -> list[tuple[int, int]]:
    """Code that runs only when ``call`` returned ``returned``."""
    return _ternary_guard_spans(masked, call, returned) or _if_guard_spans(
        masked, call, returned
    )


def _ternary_guard_spans(
    masked: str, call: tuple[int, int], returned: bool
) -> list[tuple[int, int]]:
    question = _ternary_question(masked, call[1])
    start = _expression_start(masked, call[0])
    if question < 0 or start < 0:
        return []
    colon = _ternary_colon(masked, question + 1)
    polarity = _condition_polarity(masked, (start, question), call, returned)
    if colon < 0 or polarity is None:
        return []
    if polarity > 0:
        return [(question, colon)]
    return [(colon, _expression_end(masked, colon))]


def _if_guard_spans(
    masked: str, call: tuple[int, int], returned: bool
) -> list[tuple[int, int]]:
    condition = _enclosing_if(masked, call[0])
    if condition is None:
        return []
    if_start, open_paren, close_paren = condition
    polarity = _condition_polarity(
        masked, (open_paren + 1, close_paren), call, returned
    )
    statement = _parse_statement(masked, if_start, len(masked))
    if polarity is None or statement is None or statement.kind != "if":
        return []
    then = statement.parts[0]
    if polarity > 0:
        return [(then.start, then.end)]
    if not _always_exits(then) or _GOTO_RE.search(masked):
        return []
    block_start, block_end = _enclosing_block(masked, if_start)
    previous = _previous_code_char(masked, if_start)
    if masked[block_start : block_start + 1] == "{" and _opens_switch(
        masked, block_start
    ):
        if previous not in {"{", "}", ";", ":"}:
            return []
        for section in _parse_block(masked, block_start + 1, block_end):
            if section.kind == "label" and section.start >= then.end:
                return [(then.end, section.start)]
        return [(then.end, block_end)]
    if previous not in {"", "{", "}", ";"}:
        return []
    return [(then.end, block_end)]


def _condition_polarity(
    masked: str, condition: tuple[int, int], call: tuple[int, int], returned: bool
) -> int | None:
    """1 when the condition being true proves that the call gave ``returned``,
    -1 when its being false proves it, None when neither is proven."""
    terms = _condition_terms(masked, *condition)
    if terms is None:
        return None
    operator, spans = terms
    for term_start, term_end in spans:
        if term_start <= call[0] and call[1] <= term_end:
            polarity = _compared_polarity(
                _call_polarity(masked, term_start, term_end, call), "true", not returned
            )
            if polarity == 1 and operator != "||":
                return 1
            if polarity == -1 and operator != "&&":
                return -1
            return None
    return None


def _condition_terms(
    masked: str, start: int, end: int
) -> tuple[str, list[tuple[int, int]]] | None:
    depth = 0
    operators: set[str] = set()
    spans: list[tuple[int, int]] = []
    term_start = start
    index = start
    while index < end:
        char = masked[index]
        pair = masked[index : index + 2]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and pair in ("&&", "||"):
            operators.add(pair)
            spans.append((term_start, index))
            index += 2
            term_start = index
            continue
        elif depth == 0 and (
            pair == "=>" or (char == "?" and pair not in ("?.", "?["))
        ):
            return None
        index += 1
    spans.append((term_start, end))
    if len(operators) > 1:
        return None
    if operators:
        return operators.pop(), spans
    return "", spans


def _call_polarity(
    masked: str, start: int, end: int, call: tuple[int, int]
) -> int | None:
    while start < end and masked[start].isspace():
        start += 1
    while end > start and masked[end - 1].isspace():
        end -= 1
    if (start, end) == call:
        return 1
    if start >= end:
        return None
    suffix = _BOOL_SUFFIX_RE.search(masked, start, end)
    if suffix and suffix.start() >= call[1]:
        return _compared_polarity(
            _call_polarity(masked, start, suffix.start(), call),
            suffix.group("value"),
            suffix.group("op") == "!=" or bool(suffix.group("not")),
        )
    prefix = _BOOL_PREFIX_RE.match(masked, start, end)
    if prefix and prefix.end() <= call[0]:
        return _compared_polarity(
            _call_polarity(masked, prefix.end(), end, call),
            prefix.group("value"),
            prefix.group("op") == "!=",
        )
    if masked[start] == "!" and not masked.startswith("!=", start):
        inner = _call_polarity(masked, start + 1, end, call)
        if inner is None:
            return None
        return -inner
    if masked[start] == "(" and _matching_paren(masked, start) == end - 1:
        return _call_polarity(masked, start + 1, end - 1, call)
    return None


def _compared_polarity(polarity: int | None, value: str, negated: bool) -> int | None:
    if polarity is None:
        return None
    if (value == "false") != negated:
        return -polarity
    return polarity


def _ternary_question(masked: str, position: int) -> int:
    depth = 0
    for index in range(position, len(masked)):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return -1
            depth -= 1
        elif depth == 0 and (char in ";,:" or masked.startswith(("=>", "??"), index)):
            return -1
        elif depth == 0 and char == "?" and not masked.startswith(("?.", "?["), index):
            return index
    return -1


def _expression_start(masked: str, position: int) -> int:
    index = position - 1
    while index >= 0:
        char = masked[index]
        if char in ")]":
            index = _matching_open(masked, index) - 1
            if index < -1:
                return -1
            continue
        if char == "}":
            return -1
        if char in "([{;,:":
            return index + 1
        if char == "?":
            if "?" in (masked[index - 1 : index], masked[index + 1 : index + 2]):
                return -1
            if masked[index + 1 : index + 2] not in {".", "["}:
                return index + 1
        if char == "=":
            if masked.startswith("=>", index):
                return index + 2
            if not masked.startswith("==", index) and masked[index - 1 : index] not in {
                "=",
                "!",
                "<",
                ">",
            }:
                return index + 1
        if char.isalnum() or char == "_":
            word_end = index + 1
            while index >= 0 and (masked[index].isalnum() or masked[index] == "_"):
                index -= 1
            if masked[index + 1 : word_end] in _EXPRESSION_KEYWORDS:
                return word_end
            continue
        index -= 1
    return 0


def _enclosing_if(masked: str, position: int) -> tuple[int, int, int] | None:
    best = None
    for match in _IF_RE.finditer(masked, 0, position):
        open_paren = match.end() - 1
        close_paren = _matching_paren(masked, open_paren)
        if open_paren < position < close_paren:
            best = (match.start(), open_paren, close_paren)
    return best


def _previous_code_char(masked: str, position: int) -> str:
    index = position - 1
    while index >= 0:
        if masked[index].isspace():
            index -= 1
            continue
        line_start = masked.rfind("\n", 0, index) + 1
        if masked[line_start : index + 1].lstrip().startswith("#"):
            index = line_start - 1
            continue
        return masked[index]
    return ""


def _opens_switch(masked: str, brace: int) -> bool:
    head = masked[:brace].rstrip()
    if head.endswith(")"):
        opener = _matching_open(masked, len(head) - 1)
        if opener < 0:
            return False
        head = masked[:opener].rstrip()
    return bool(re.search(r"\bswitch$", head))


def _response_types(
    body: str, masked: str, scope: _Scope, context: _FileContext
) -> dict[str, list[_ResponseRecord]]:
    """Possible response content kinds before each statement, joined over
    if/else, loops, switch sections and try blocks."""
    if (
        not _CONTENT_TYPE_RE.search(masked)
        or not _RESPONSE_WRITE_RE.search(masked)
        or _GOTO_RE.search(masked)
    ):
        return {}
    root = _Statement("block", 0, len(masked), _parse_block(masked, 0, len(masked)))
    records = {}
    for match in _RESPONSE_WRITE_RE.finditer(masked):
        receiver = _compact_name(match.group("receiver"))
        if receiver in records:
            continue
        flow = _Flow(
            body, masked, [], _response_receivers(scope, context, receiver), context
        )
        _flow(root, frozenset({_HTML_TYPE}), flow)
        records[receiver] = flow.records
    return records


def _flow(statement: _Statement, states: frozenset[str], flow: _Flow) -> frozenset[str]:
    assigned = tuple(
        (match.start(), _assigned_kinds(flow.body, match.end(), statement.end))
        for match in _CONTENT_TYPE_RE.finditer(
            flow.masked, statement.start, statement.end
        )
        if _response_reference(
            (match.group("receiver") or "").rstrip("."),
            flow.response_receivers,
            flow.context,
        )
    )
    flow.records.append((statement.start, statement.end, states, assigned))
    if not states or statement.kind == "label":
        return states
    if statement.kind == "exit":
        return frozenset()
    compound = _COMPOUND_FLOWS.get(statement.kind)
    if compound is not None:
        return compound(statement, states, flow)
    kinds = frozenset().union(*(item for _, item in assigned))
    if assigned and _CONTENT_TYPE_STATEMENT_RE.fullmatch(
        flow.masked, statement.start, statement.end
    ):
        return kinds
    return states | kinds


def _flow_block(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    for child in statement.parts:
        states = _flow(child, states, flow)
    return states


def _flow_if(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    then, otherwise = statement.parts
    result = _flow(then, states, flow)
    if otherwise is None:
        return result | states
    return result | _flow(otherwise, states, flow)


def _flow_wrapper(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    return _flow(statement.parts[0], states, flow)


def _flow_loop(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    """The body may run zero or more times: run it once, widen the entry state
    with everything it produced, and keep only the second pass."""
    mark = len(flow.records)
    result = _flow(statement.parts[0], states, flow)
    widened = states | result | _recorded_states(flow.records, mark)
    del flow.records[mark:]
    result = _flow(statement.parts[0], widened, flow)
    return widened | result | _recorded_states(flow.records, mark)


def _flow_switch(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    mark = len(flow.records)
    current = states
    for child in statement.parts:
        if child.kind == "label":
            current = states
        current = _flow(child, current, flow)
    return states | current | _recorded_states(flow.records, mark)


def _flow_try(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    block, final, *handlers = statement.parts
    mark = len(flow.records)
    result = _flow(block, states, flow)
    seen = states | result | _recorded_states(flow.records, mark)
    for handler in handlers:
        result = result | _flow(handler, seen, flow)
    if final is None:
        return result
    return _flow(final, seen | result | _recorded_states(flow.records, mark), flow)


def _flow_declaration(
    statement: _Statement, states: frozenset[str], flow: _Flow
) -> frozenset[str]:
    brace = flow.masked.find("{", statement.start, statement.end)
    if brace >= 0:
        inner = _parse_block(flow.masked, brace + 1, statement.end - 1)
        _flow(
            _Statement("block", brace, statement.end, inner),
            frozenset({_HTML_TYPE}),
            flow,
        )
    return states


_COMPOUND_FLOWS = {
    "block": _flow_block,
    "if": _flow_if,
    "wrapper": _flow_wrapper,
    "loop": _flow_loop,
    "switch": _flow_switch,
    "try": _flow_try,
    "decl": _flow_declaration,
}


def _recorded_states(records: list[_ResponseRecord], mark: int) -> frozenset[str]:
    return frozenset().union(*(record[2] for record in records[mark:]))


def _assigned_kinds(body: str, start: int, end: int) -> frozenset[str]:
    value = _CONTENT_TYPE_VALUE_RE.match(body, start, end)
    if value is None:
        return frozenset({_HTML_TYPE, _OTHER_TYPE})
    if (
        value.group("type")
        .strip()
        .lower()
        .startswith(("text/html", "application/xhtml"))
    ):
        return frozenset({_HTML_TYPE})
    return frozenset({_OTHER_TYPE})


def _non_html_response_at(records: list[_ResponseRecord], position: int) -> bool:
    best = None
    for record in records:
        if record[0] <= position < record[1] and (
            best is None or (record[0], -record[1]) > (best[0], -best[1])
        ):
            best = record
    if best is None:
        return False
    states = set(best[2])
    for assigned_at, kinds in best[3]:
        if assigned_at < position:
            states |= kinds
    return states == {_OTHER_TYPE}


def _ternary_colon(masked: str, start: int) -> int:
    depth = 0
    nested = 0
    for index in range(start, len(masked)):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return -1
            depth -= 1
        elif depth == 0 and char == "?" and not masked.startswith(("?.", "??"), index):
            nested += 1
        elif depth == 0 and char == ":":
            if nested == 0:
                return index
            nested -= 1
        elif depth == 0 and char == ";":
            return -1
    return -1


def _expression_end(masked: str, start: int) -> int:
    depth = 0
    for index in range(start, len(masked)):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return index
            depth -= 1
        elif char in ";," and depth == 0:
            return index
    return len(masked)


_XML_READER_CREATE = re.compile(
    rf"(?<![\w.])(?P<owner>{_PROVIDER_TYPE_TEXT})\s*\.\s*Create\s*\("
)
_XML_CONSTRUCTION = re.compile(
    rf"new(?:(?:\s+(?P<type>{_PROVIDER_TYPE_TEXT}))|(?=\s*\())\s*"
    r"(?:\(\s*\)\s*)?(?:\{(?P<initializer>[\s\S]*)\})?"
)
_XML_ASSIGNMENT = re.compile(
    rf"(?:(?:using|await)\s+)*(?:(?P<type>{_PROVIDER_TYPE_TEXT})\s+)?"
    r"(?P<name>@?[A-Za-z_]\w*)(?:\s*\.\s*(?P<member>DtdProcessing|XmlResolver))?"
    r"\s*=\s*(?P<value>[\s\S]+)"
)
_XML_PARSE = re.compile(rf"(?P<type>{_PROVIDER_TYPE_TEXT})\s*\.\s*Parse")
_XML_IDENTIFIER = re.compile(r"@?[A-Za-z_]\w*")


@dataclass
class _XmlPolicyState:
    locals: dict[str, int] = field(default_factory=dict)
    settings: dict[int, tuple[bool, bool]] = field(default_factory=dict)
    conditions: dict[str, bool] = field(default_factory=dict)

    def copy(self):
        return _XmlPolicyState(
            self.locals.copy(), self.settings.copy(), self.conditions.copy()
        )


def _scan_xml_policies(context: _FileContext, collector: _Collector) -> None:
    if "XmlReader" not in context.masked or "XmlReaderSettings" not in context.masked:
        return
    from .bindings import ReferenceContext
    from .core import _namespace_ranges, _type_ranges

    namespaces = _namespace_ranges(context.masked)
    references = ReferenceContext(
        context.masked, _type_ranges(context.masked, namespaces), namespaces
    )

    def native(spelling, name, offset, *, value_position=False):
        spelling = _compact_name(spelling)
        references.record("xml", offset, spelling=spelling)
        facts = references.destination.pop("xml")[0]
        native_name = f"System.Xml.{name}"
        if native_name in context.project_types:
            return False
        if spelling.startswith("global::"):
            return spelling.removeprefix("global::") == native_name
        if value_position and facts["receiver_shadowed"]:
            return False
        root, dot, tail = spelling.partition(".")
        if root in facts["aliases"]:
            return facts["aliases"][root] + dot + tail == native_name
        if "." in spelling:
            return spelling == native_name
        return (
            spelling == name
            and name not in context.classes_by_name
            and ("System.Xml" in facts["usings"] or facts["namespace"] == "System.Xml")
        )

    def property_value(name, value, offset):
        value = value.strip()
        if name == "DtdProcessing":
            member = _XML_PARSE.fullmatch(value)
            return bool(
                member and native(member["type"], name, offset, value_position=True)
            )
        created = _XML_CONSTRUCTION.fullmatch(value)
        return bool(
            created
            and created["type"]
            and native(created["type"], "XmlUrlResolver", offset)
        )

    def policy_value(value, state, offset, declared_type=None):
        value = value.strip()
        if _XML_IDENTIFIER.fullmatch(value):
            return state.settings.get(state.locals.get(value.removeprefix("@")))
        created = _XML_CONSTRUCTION.fullmatch(value)
        if not created:
            return None
        settings_type = created["type"] or declared_type
        if not settings_type or not native(settings_type, "XmlReaderSettings", offset):
            return None
        fields = {}
        initializer = created["initializer"] or ""
        for left, right in _argument_spans(initializer, 0, len(initializer)):
            key, equals, item = initializer[left:right].partition("=")
            if equals and key.strip() in {"DtdProcessing", "XmlResolver"}:
                fields[key.strip()] = property_value(key.strip(), item, offset)
        return fields.get("DtdProcessing", False), fields.get("XmlResolver", False)

    def used_by_reader(code, state, offset, scope, body):
        native_call = False
        for call in _XML_READER_CREATE.finditer(code):
            prefix = code[: call.start()]
            if "=>" in prefix or not native(
                call["owner"], "XmlReader", offset + call.start(), value_position=True
            ):
                continue
            native_call = True
            start = call.end()
            close = _matching_paren(code, start - 1)
            if close < 0:
                continue
            settings = None
            for index, (left, right) in enumerate(_argument_spans(code, start, close)):
                argument = code[left:right].strip()
                named = re.match(r"(?P<name>[A-Za-z_]\w*)\s*:(?!:)", argument)
                if named and named["name"] == "settings":
                    settings = argument[named.end() :]
                    break
                if index == 1 and not named:
                    settings = argument
            if settings and policy_value(settings, state, offset + start) == (
                True,
                True,
            ):
                collector.add(
                    models.XML_READER_POLICY,
                    scope.start_line
                    + body.count("\n", 0, offset - scope.body_offset + call.start()),
                )
        return native_call

    def invalidate_used_settings(code, state):
        for name in _XML_IDENTIFIER.findall(code):
            state.settings.pop(state.locals.get(name.removeprefix("@")), None)
            if "(" in code:
                state.conditions.pop(name, None)

    def update(code, state, offset, native_call):
        assignment = _XML_ASSIGNMENT.fullmatch(code.strip().removesuffix(";").rstrip())
        if not assignment:
            # Arbitrary calls taking settings by reference may replace or
            # change the object. The native reader snapshots the input policy.
            if not native_call:
                invalidate_used_settings(code, state)
            return
        name = assignment["name"].removeprefix("@")
        value = assignment["value"].strip()
        member = assignment["member"]
        if member:
            identity = state.locals.get(name)
            if identity in state.settings:
                dtd, resolver = state.settings[identity]
                flag = property_value(member, value, offset)
                state.settings[identity] = (
                    (flag, resolver) if member == "DtdProcessing" else (dtd, flag)
                )
            return
        state.conditions.pop(name, None)
        identity = state.locals.get(value.removeprefix("@"))
        if identity is not None:
            state.locals[name] = identity
            return
        state.locals.pop(name, None)
        policy = policy_value(value, state, offset, assignment["type"])
        if policy is not None:
            state.locals[name] = offset
            state.settings[offset] = policy
        elif not native_call:
            invalidate_used_settings(value, state)

    def walk(statement, states, scope, body):
        if statement is None or not states:
            return states
        if statement.kind == "block":
            for child in statement.parts:
                states = walk(child, states, scope, body)
            return states
        if statement.kind == "if":
            left = body.find("(", statement.start, statement.end)
            right = _matching_paren(body, left)
            condition = body[left + 1 : right].strip()
            identifier = re.fullmatch(
                r"(?P<negated>!\s*)?(?P<name>[A-Za-z_]\w*)", condition
            )
            outcomes = []
            for outcome, part in zip((True, False), statement.parts):
                group = []
                for state in states:
                    if condition in {"true", "false"} and outcome != (
                        condition == "true"
                    ):
                        continue
                    branch = state.copy()
                    if "(" in condition:
                        invalidate_used_settings(condition, branch)
                    if identifier and condition not in {"true", "false"}:
                        name = identifier["name"]
                        required = outcome != bool(identifier["negated"])
                        if (
                            name in state.conditions
                            and state.conditions[name] != required
                        ):
                            continue
                        branch.conditions[name] = required
                    group.append(branch)
                outcomes.extend(walk(part, group, scope, body))
            return outcomes[:32]
        if statement.kind == "wrapper" and statement.parts:
            part = statement.parts[0]
            header = body[statement.start : part.start]
            if header.startswith("using"):
                offset = scope.body_offset + statement.start
                for state in states:
                    if not used_by_reader(header, state, offset, scope, body):
                        invalidate_used_settings(header, state)
                return walk(part, states, scope, body)
        if statement.kind in {"loop", "switch", "try", "wrapper"}:
            # A later use requires an effective policy on a modeled path.
            # Drop surrounding facts across constructs with unknown writes.
            return [_XmlPolicyState() for _ in states]
        if statement.kind in {"simple", "exit"}:
            code = body[statement.start : statement.end]
            offset = scope.body_offset + statement.start
            for state in states:
                native_call = used_by_reader(code, state, offset, scope, body)
                update(code, state, offset, native_call)
            if statement.kind == "exit":
                return []
        return states

    for scope in context.scopes:
        if "Create" not in scope.body or "DtdProcessing" not in scope.body:
            continue
        body = scope.masked
        states = [_XmlPolicyState()]
        for statement in _parse_block(body, 0, len(body)):
            states = walk(statement, states, scope, body)
            if not states:
                break


def _scan_file_patterns(context: _FileContext, collector: _Collector) -> None:
    masked = context.masked
    source = context.source
    for match in _TYPE_NAME_HANDLING_RE.finditer(masked):
        block_start, block_end = _enclosing_block(masked, match.start())
        header = masked[:block_start]
        created = re.search(
            rf"\bnew\s+(?P<type>{_PROVIDER_TYPE_TEXT})\s*(?:\([^{{}};]*\))?\s*$",
            header,
        )
        target_typed = None
        if created is None:
            target_typed = re.search(
                rf"\b(?P<type>{_PROVIDER_TYPE_TEXT})\s+@?[A-Za-z_]\w*"
                r"\s*=\s*new\s*\([^{};]*\)\s*$",
                header,
            )
        owner = created or target_typed
        if owner is None or not _json_settings_type(owner.group("type"), context):
            continue
        rule = _type_name_handling_rule(match, context, masked[block_start:block_end])
        if rule:
            collector.add(rule, source.count("\n", 0, match.start()) + 1)
    for match in _TYPE_RESOLVER_RE.finditer(masked):
        if _provider_type(
            "JavaScriptSerializer",
            context,
            frozenset({"System.Web.Script.Serialization.JavaScriptSerializer"}),
        ) and _provider_type(
            "SimpleTypeResolver",
            context,
            frozenset({"System.Web.Script.Serialization.SimpleTypeResolver"}),
        ):
            collector.add(
                models.TYPE_RESOLVER, source.count("\n", 0, match.start()) + 1
            )


def _scan_security_uses(context: _FileContext, collector: _Collector) -> None:
    """Rules about how a value is used, whoever it comes from."""
    masked = context.masked
    if "Certificate" in masked or "SslStream" in masked:
        for offset in accepted_certificates(masked, context.scopes):
            collector.add(models.TLS_OFF, masked.count("\n", 0, offset) + 1)
    if not re.search(r"\b(?:XmlResolver|Random|MD5\w*|SHA1\w*)\b", masked):
        return
    for scope in context.scopes:
        for rule, position in _security_uses(scope, context):
            line = scope.start_line + scope.body.count("\n", 0, position)
            collector.add(rule, line)


def _security_uses(scope: _Scope, context: _FileContext) -> Iterator[tuple[Rule, int]]:
    body = scope.masked
    params = {param.name: param.type for param in scope.params}
    fields = scope.owner.member_types if scope.owner is not None else {}

    def is_native(namespace: str, name: str) -> bool:
        return _provider_type(name, context, frozenset({f"{namespace}.{name}"}))

    if "XmlResolver" in body and is_native("System.Xml", "XmlDocument"):
        for position in resolving_loads(body, params):
            yield models.XML_DOCUMENT_RESOLVER, position
    if not _SECURITY_VALUE_RE.search(body):
        return
    statements = list(_iter_statements(scope.body))
    yield from weak_hash_rules(
        statements,
        scope.name,
        fields,
        partial(is_native, "System.Security.Cryptography"),
    )
    head = context.masked[: scope.body_offset].rstrip()
    weak = WeakRandom(fields, params)
    for position in weak.findings(
        statements,
        scope.name,
        partial(is_native, "System"),
        returns_value=head.endswith("=>"),
    ):
        yield models.WEAK_RANDOM, position


def _enclosing_block(masked: str, position: int) -> tuple[int, int]:
    depth = 0
    for index in range(position - 1, -1, -1):
        char = masked[index]
        if char == "}":
            depth += 1
        elif char == "{":
            if depth == 0:
                close = matching_brace(masked, index)
                if close == -1:
                    return index, len(masked)
                return index, close
            depth -= 1
    return 0, len(masked)


def _is_basename_call(
    expr: str,
    tainted_vars: set[str],
    path_type_shadowed: bool,
    request_vars: set[str] = frozenset(),
) -> bool:
    """Recognize only a complete System.IO.Path.GetFileName expression."""
    code = _masked_code(expr)
    match = _PATH_BASENAME_RE.match(code)
    if not match or (path_type_shadowed and not match.group("qualified")):
        return False
    close = _matching_paren(code, match.end() - 1)
    if close < 0 or code[close + 1 :].strip():
        return False
    arguments = _split_arguments(expr, code, match.end(), close)
    return len(arguments) == 1 and _is_tainted(arguments[0], tainted_vars, request_vars)


def _is_contained_basename_path(expr: str, state: _ScopeState) -> bool:
    """A basename is path-contained only when joined to a directory that is
    neither request data, a root or ``.`` literal, nor the bare working or
    application directory (which hold ``appsettings.json``).

    A bare basename can still select arbitrary local files. Directory APIs
    are deliberately excluded: GetFileName("..") remains ".." and may cause
    a directory operation to escape the base directory.
    """
    tainted = state.tainted_vars[models.PATH.rule_id]
    code = _masked_code(expr)
    match = _PATH_COMBINE_RE.match(code)
    if not match or (state.path_type_shadowed and not match.group("qualified")):
        return False
    close = _matching_paren(code, match.end() - 1)
    if close < 0 or code[close + 1 :].strip():
        return False
    arguments = _split_arguments(expr, code, match.end(), close)
    if len(arguments) < 2:
        return False
    directories = arguments[:-1]
    for directory in directories:
        if _is_tainted(directory, tainted, state.request_vars):
            return False
        if directory.strip().startswith(('"', '@"', '$"')) and not _is_fixed_directory(
            directory
        ):
            return False
    if len(directories) == 1 and models.APP_ROOT_RE.search(
        _masked_code(directories[0])
    ):
        return False
    basename = _masked_code(arguments[-1]).strip()
    if re.fullmatch(r"@?[A-Za-z_]\w*", basename):
        return basename.lstrip("@") in state.basename_vars
    return _is_basename_call(
        arguments[-1], tainted, state.path_type_shadowed, state.request_vars
    )


def _is_fixed_directory(expr: str) -> bool:
    """Accept a simple non-root literal directory, never input-derived paths."""
    match = _FIXED_DIRECTORY_RE.fullmatch(expr.strip())
    if not match:
        return False
    components = [part for part in match.group("path").split("/") if part]
    return bool(components) and all(part not in {".", ".."} for part in components)


def _is_interpolated_literal(arg: str) -> bool:
    text = arg.strip()
    if not re.match(r'(?:\$@|@\$|\$)"', text):
        return False
    token = next(iter(_TOKEN_RE.finditer(text)), None)
    return token is not None and token.start() == 0 and token.end() == len(text)


def _is_string_built(expr: str) -> bool:
    code = _masked_code(expr)
    if re.search(r'(?:\$@?|@\$)"', expr):
        return True
    if "+" in code and '"' in expr:
        return True
    return bool(
        re.search(r"\b(?:string|String)\s*\.\s*(?:Format|Concat|Join)\s*\(", code)
    )


def _call_arguments(
    statement: str,
    regex: re.Pattern[str],
    state: _ScopeState,
    accepted: Callable[[str], str] = lambda call: "",
):
    code = _masked_code(statement)
    for match in regex.finditer(code):
        if _matching_paren(code, match.end() - 1) >= 0:
            yield (
                match,
                _arguments_at(
                    statement, code, match.end() - 1, state, accepted(match.group())
                ),
            )


def _arguments_at(
    statement: str,
    code: str,
    open_paren: int,
    state: _ScopeState,
    accepted: str = "",
) -> list[str]:
    close_paren = _matching_paren(code, open_paren)
    if close_paren < 0:
        return []
    return [
        state.text(statement, begin, finish, accepted)
        for begin, finish in _argument_spans(code, open_paren + 1, close_paren)
    ]


def _split_arguments(statement: str, code: str, start: int, end: int) -> list[str]:
    return [
        statement[begin:finish] for begin, finish in _argument_spans(code, start, end)
    ]


def _split_top_level(text: str, *, angle_brackets: bool = False) -> list[str]:
    pieces: list[str] = []
    depth = 0
    begin = 0
    openers = "([{"
    closers = ")]}"
    if angle_brackets:
        openers = "([{<"
        closers = ")]}>"
    for index, char in enumerate(text):
        if char in openers:
            depth += 1
        elif char in closers and depth:
            depth -= 1
        elif char == "," and depth == 0:
            pieces.append(text[begin:index])
            begin = index + 1
    pieces.append(text[begin:])
    return pieces


@lru_cache(maxsize=4096)
def _name_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(name) for name in names)
    return re.compile(
        rf"(?<![\w.])@?(?:{alternatives})\b|\bthis\s*\.\s*(?:{alternatives})\b"
    )


def _mentions(expr: str, names: set[str]) -> bool:
    if not expr or not names:
        return False
    return bool(_name_pattern(tuple(sorted(names))).search(_masked_code(expr)))


def _mentions_as_text(expr: str, names: set[str]) -> bool:
    """Mentions that carry the value's text: an argument to an unknown call
    (``Encode(password)``, ``ClauseFor(option)``) returns something else."""
    if not expr or not names:
        return False
    carried = carried_code(_masked_code(expr), TEXT_CALLS)
    return bool(_name_pattern(tuple(sorted(names))).search(carried))


def _uses_request_var(code: str, request_vars: set[str]) -> bool:
    for name in request_vars:
        if re.search(
            rf"(?<![\w.])@?{re.escape(name)}\s*(?:\??\.\s*{models.REQUEST_MEMBERS}\b|\[)",
            code,
        ):
            return True
    return False


def _is_tainted(
    expr: str, tainted_vars: set[str], request_vars: set[str] = frozenset()
) -> bool:
    if not expr:
        return False
    code = _masked_code(expr)
    if models.SOURCE_HINT_RE.search(code):
        return True
    if request_vars and _uses_request_var(code, request_vars):
        return True
    if not tainted_vars:
        return False
    return bool(_name_pattern(tuple(sorted(tainted_vars))).search(code))


def _owner_at(classes: list[_ClassInfo], position: int) -> _ClassInfo | None:
    candidates = [info for info in classes if info.open < position < info.close]
    if not candidates:
        return None
    return max(candidates, key=lambda info: info.open)


def _is_direct_member(masked: str, owner: _ClassInfo, position: int) -> bool:
    body_start = owner.open + 1
    return masked.count("{", body_start, position) == masked.count(
        "}", body_start, position
    )


def _blank_spans(source: str, spans: list[tuple[int, int]]) -> str:
    pieces: list[str] = []
    cursor = 0
    for start, end in sorted(spans):
        if end <= cursor:
            continue
        start = max(start, cursor)
        pieces.append(source[cursor:start])
        pieces.append(_blank_non_newlines(source[start:end]))
        cursor = end
    pieces.append(source[cursor:])
    return "".join(pieces)


def _blank_non_newlines(text: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in text)


def _iter_statements(body: str):
    masked = mask_comments_and_strings(body)
    start = 0
    for match in re.finditer(r"[;{}]", masked):
        end = match.end()
        code_start = re.search(r"\S", masked[start:end])
        if code_start:
            offset = start + code_start.start()
            yield offset, body[offset:end].rstrip()
        start = end
    code_start = re.search(r"\S", masked[start:])
    if code_start:
        offset = start + code_start.start()
        yield offset, body[offset:].rstrip()
