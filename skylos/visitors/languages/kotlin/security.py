"""Lexical Kotlin security flows.

Kotlin has no parser in Skylos, so this module reads the comment/string-masked
code view from ``_lex``: functions and lambdas are brace ranges, statements are
depth-0 lines, and an expression is tainted when a request source or a tainted
name can end up in its value (``_values``). ``_state`` holds what checks and
assignments proved on the way to a statement. Source, sink and XML-hardening
tables are the Java ones (``java/models.py`` and ``java/flow.py``) because Kotlin
calls the same JVM APIs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

from skylos.rules.danger.danger_web.html_context import (
    ATTR_SAFE,
    TEXT_SAFE,
    hole_requirements,
)
from skylos.visitors.languages.java import models
from skylos.visitors.languages.java.flow import (
    FILES_PATH_METHODS,
    PATH_CONSTRUCTOR_TYPES,
    REQUEST_HELPER_METHODS,
    REQUEST_PARAM_ANNOTATIONS,
    REQUEST_SOURCE_METHODS,
    REQUEST_TYPES,
    RESPONSE_TYPES,
    REST_TEMPLATE_URL_METHODS,
    SCRIPT_RECEIVER_TYPES,
    URL_NETWORK_METHODS,
    XSS_WRITER_METHODS,
)
from skylos.visitors.languages.kotlin._chains import chain_start
from skylos.visitors.languages.kotlin._conditions import (
    UNDER_ROOT,
    ConditionReader,
    Facts,
    Scope,
    names_proven,
)
from skylos.visitors.languages.kotlin._fixed import FixedValues
from skylos.visitors.languages.kotlin._forms import (
    Form,
    IfForm,
    LoopForm,
    TryForm,
    WhenForm,
    form_at,
)
from skylos.visitors.languages.kotlin._lex import KotlinSource, matching_close
from skylos.visitors.languages.kotlin._names import (
    ANNOTATION_NAME_RE,
    CLASS_RE,
    FIELD_RE,
    FUN_RE,
    Assignments,
    Bindings,
    Imports,
    Origins,
    Param,
    parse_param,
)
from skylos.visitors.languages.kotlin._state import State, Write, Xml
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    IDENT_RE,
    Span,
    body_brace,
    expression_tail_end,
    function_body,
    matching_open,
    names_in,
    occurrences,
    skip_space,
    split_spans,
    split_top_level,
    statement_rest,
    statements,
    trim,
)
from skylos.visitors.languages.kotlin._values import ValueReader

_CALL_RE = re.compile(rf"(?P<name>{IDENT})\s*(?:{GENERIC})?\s*\(")
_DECL_RE = re.compile(
    rf"^\s*(?:(?:private|public|internal|protected|override|lateinit|const|open)\s+)*"
    rf"(?:val|var)\s+(?P<name>{IDENT})\s*(?::\s*(?P<type>[^=\n]+?))?\s*(?:=|\bby\b)"
)
_DESTRUCTURE_RE = re.compile(r"^\s*(?:val|var)\s*\((?P<names>[^()]*)\)\s*=")
_REASSIGN_RE = re.compile(
    rf"^\s*(?:this\s*\.\s*)?(?P<name>{IDENT})\s*(?P<op>\+=|=)(?![=>])"
)
_CONST_RE = re.compile(rf"\bconst\s+val\s+(?P<name>{IDENT})")
_LITERAL_VAL_RE = re.compile(rf"\bval\s+(?P<name>{IDENT})\s*(?::\s*String\s*)?=\s*\"")

_KTOR_SOURCE_RE = re.compile(
    r"\bcall\s*\.\s*(?:"
    r"(?:parameters|pathParameters|queryParameters)\b"
    r"|request\s*\.\s*(?:queryParameters|rawQueryParameters|headers|cookies|uri|"
    r"queryString|document|path|header|local)\b"
    r"|receive(?:Text|Parameters|Multipart|Stream|Channel|Nullable|OrNull)?\b"
    r")"
)
_SERVER_REQUEST_METHODS = (
    "queryParam|queryParams|pathVariable|pathVariables|bodyToMono|bodyToFlux|"
    "awaitBody|awaitBodyOrNull|formData|awaitFormData|multipartData|"
    "awaitMultipartData|headers|cookies"
)
_HTML_ENCODER_OWNERS = {
    "escapeHtml4": frozenset(
        {
            "org.apache.commons.text.StringEscapeUtils",
            "org.apache.commons.lang3.StringEscapeUtils",
        }
    ),
    "escapeHtml": frozenset({"org.apache.commons.lang.StringEscapeUtils"}),
    "escapeXml": frozenset(
        {
            "org.apache.commons.lang3.StringEscapeUtils",
            "org.apache.commons.lang.StringEscapeUtils",
        }
    ),
    "htmlEscape": frozenset({"org.springframework.web.util.HtmlUtils"}),
    "forHtml": frozenset({"org.owasp.encoder.Encode"}),
    "forHtmlAttribute": frozenset({"org.owasp.encoder.Encode"}),
    "forHtmlContent": frozenset({"org.owasp.encoder.Encode"}),
}
_ESAPI_CLASS = "org.owasp.esapi.ESAPI"
_ESAPI_ENCODER_METHODS = frozenset({"encodeForHTML"})
_ESAPI_RECEIVER_RE = re.compile(r"(?P<root>[\w.]+)\.encoder\(\)")
_TEXT_ONLY_ENCODERS = frozenset({"forHtmlContent"})
_HTML_RAW = "html_raw"
_HTML_JOINERS = " \t\r\n+()"
_KOTLIN_ESCAPE_RE = re.compile(r"\\(u[0-9A-Fa-f]{4}|.)")
_KOTLIN_ESCAPES = {"t": "\t", "b": "\b", "n": "\n", "r": "\r"}
_BASENAME_AFTER_RE = re.compile(
    r"^\s*(?:\?|!!)?\s*\.\s*(?:name|nameWithoutExtension|extension|fileName|getName\s*\(\s*\)|getFileName\s*\(\s*\))\b"
)
_PATH_STRING_ONLY_RE = re.compile(
    r"^(?:\s*(?:\?|!!)?\s*\.\s*(?:(?:parent|parentFile|path|absolutePath|invariantSeparatorsPath)\b|"
    r"toString\s*\(\s*\)|toURI\s*\(\s*\)|toUri\s*\(\s*\)))+(?!\s*(?:\?|!!)?\s*\.)"
)
_BASENAME_CALL_RE = re.compile(r"\b(?:FilenameUtils|FileNameUtils)\s*\.\s*getName\s*\(")
_FILE_OF_RE = re.compile(r"\b(?:File|Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(")
_PATH_READ_ACCESSORS = re.compile(
    r"^\s*(?:\.\s*(?:canonicalFile|canonicalPath|absoluteFile|absolutePath|normalize\s*\(\s*\)|"
    r"toPath\s*\(\s*\)|toAbsolutePath\s*\(\s*\)|getCanonicalFile\s*\(\s*\)|getCanonicalPath\s*\(\s*\)))*\s*$"
)
_SQL_KEYWORD_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b", re.IGNORECASE)
_HTML_CONTENT_TYPE_RE = re.compile(r"ContentType\s*\.\s*Text\s*\.\s*Html\b")
_BREAK_RE = re.compile(r"\bbreak\b")
_PROPERTY_RE = re.compile(rf"\s*(?:\?|!!)?\s*\.\s*(?P<name>{IDENT})(?!\w)(?!\s*[({{<])")
_PROPERTY_ROOT_RE = re.compile(rf"(?<![\w.`])(?P<name>{IDENT})(?=\s*(?:\?|!!)?\s*\.)")
_NOT_CALLS = {"if", "when", "while", "for", "catch", "fun", "return", "super", "this"}
_DECLARES_RE = re.compile(r"\bfun\s+(?:\S+\s*\.\s*)?$")
_LABEL_RE = re.compile(rf"\s*{IDENT}\s*=(?![=>])")
_SHELL_WORDS = {
    "sh",
    "bash",
    "/bin/sh",
    "/bin/bash",
    "cmd",
    "cmd.exe",
    "-c",
    "/c",
}
_COUNTS = {"length", "size", "lastIndex"}
_COUNTED_TYPES = {"String", "CharSequence", "Array", "List", "Map", "Set"}
_BODY_AS_RE = re.compile(
    r"\.\s*(?:receive|receiveNullable|awaitBody|awaitBodyOrNull)"
    r"\s*<\s*(?P<type>[A-Z]\w*)\s*\??\s*>\s*\(\s*\)$"
)
_TYPE_PARAMETERS_RE = re.compile(rf"[ \t]*(?:{GENERIC})?")
_CONSTRUCTOR_OPEN_RE = re.compile(
    r"\s*(?:(?:@\w+\s*)*(?:private|internal|protected|public)?\s*constructor\s*)?\("
)
_PROPERTY_PARAM_RE = re.compile(rf"\b(?:val|var)\s+{IDENT}\s*:")
_OPENS_FILE_RE = re.compile(
    r"\s*(?:\?|!!)?\s*\.\s*(?:appendBytes|appendText|bufferedReader|bufferedWriter|"
    r"copyRecursively|copyTo|createNewFile|delete|deleteRecursively|forEachLine|"
    r"inputStream|listFiles|outputStream|printWriter|readBytes|readLines|readText|"
    r"reader|renameTo|useLines|writeBytes|writeText|writer)\s*[({]"
)
_ANNOTATION_HEAD_RE = re.compile(
    r"\s*@(?:[a-z]+\s*:\s*)?(?:(?P<list>\[)|[A-Za-z_][\w.]*)"
)
_NUMBERED_RE = re.compile(r"\.\s*withIndex\s*\(\s*\)\s*$")
_SCOPE_CALL_RE = re.compile(
    r"(?:\?|!!)?\s*\.\s*(?P<name>let|also|run|apply|use|map|mapNotNull|flatMap|forEach|"
    r"forEachIndexed|filter|filterNot|onEach|takeIf|takeUnless|first|firstOrNull|"
    r"find|any|all|associate|associateWith|associateBy|ifEmpty|ifBlank)\s*$"
)
_IMMEDIATE_CALL_RE = re.compile(
    r"(?P<member>\.\s*)?\b(?P<name>let|also|run|apply|use|map|mapNotNull|flatMap|"
    r"forEach|forEachIndexed|filter|filterNot|onEach|takeIf|takeUnless|first|"
    r"firstOrNull|find|any|all|associate|associateWith|associateBy|ifEmpty|ifBlank|"
    r"fold|repeat|runCatching|synchronized|with)\s*$"
)
_JS_ENABLED_RE = re.compile(
    r"\bjavaScriptEnabled\s*=\s*true\b|\bsetJavaScriptEnabled\s*\(\s*true\s*\)"
)
_JS_BRIDGE_RE = re.compile(r"\baddJavascriptInterface\s*\(")
_FILE_URL_ACCESS_RE = re.compile(
    r"\b(?:allowUniversalAccessFromFileURLs|allowFileAccessFromFileURLs)\s*=\s*true\b"
    r"|\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)"
)
_KRYO_OPEN_RE = re.compile(
    r"\bisRegistrationRequired\s*=\s*false\b|\bsetRegistrationRequired\s*\(\s*false\s*\)"
)

_STRUCTURE_RE = re.compile(r"(?<![\w.@])(?:if|when|try|for|while|do)\b|\{")
_REQUIREMENT_RE = re.compile(r"\s*(?P<name>require|check)\s*\(")
_CONTAINER_RE = re.compile(
    r"(?:(?:Mutable)?(?:Collection|Iterable|List|Set)|Array)\s*<\s*(?:out\s+)?(?P<item>.+)>"
)
_PRIMITIVE_ARRAY_RE = re.compile(r"(?:Int|Long|Short|Byte|Double|Float|Boolean)Array")
_IMPORTED_SCALARS = frozenset(
    {
        "BigDecimal",
        "BigInteger",
        "Instant",
        "LocalDate",
        "LocalDateTime",
        "LocalTime",
        "OffsetDateTime",
        "UUID",
        "ZonedDateTime",
    }
)
_SCALAR_PACKAGES = ("java.", "kotlin.", "kotlinx.", "org.joda.")
_FILLING_METHODS = frozenset({"add", "addAll", "plusAssign", "put", "putAll", "set"})
_LITERAL_WORDS = frozenset({"true", "false", "null"})
_PURE_MEMBERS = frozenset(
    {
        "absoluteValue",
        "coerceAtLeast",
        "coerceAtMost",
        "coerceIn",
        "joinToString",
        "length",
        "lowercase",
        "name",
        "ordinal",
        "padStart",
        "plus",
        "replace",
        "size",
        "substring",
        "toDouble",
        "toFloat",
        "toInt",
        "toLong",
        "toString",
        "toUpperCase",
        "toLowerCase",
        "trim",
        "trimIndent",
        "trimMargin",
        "uppercase",
    }
)

_KINDS = ("sql", "cmd", "path", "url", "redirect", "xss", "xss_attr", "code")
_SCALAR_TYPES = models.SCALAR_PARAM_TYPES | {
    "Int",
    "Char",
    "UInt",
    "ULong",
    "UShort",
    "UByte",
    "Number",
}
_SERVLET_PROPERTIES = {
    method[3].lower() + method[4:]
    for method in REQUEST_SOURCE_METHODS
    if method.startswith("get") and len(method) > 3
}
_REQUEST_NAMES = {"request", "req"}
_SOURCE_WORDS = _REQUEST_NAMES | {"call"}
_RESPONSE_NAMES = {"response", "resp", "res", "httpResponse", "servletResponse"}
_SPRING_CONTROLLERS = {"Controller", "RestController"}
_HTTP_CLIENT_METHODS = {
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "request",
    "prepareGet",
    "preparePost",
    "preparePut",
    "prepareDelete",
    "prepareRequest",
    "submitForm",
}
_URL_READ_METHODS = URL_NETWORK_METHODS | {"readText", "readBytes"}
_URL_TYPES = {"URL", "URI", "URLConnection", "HttpURLConnection", "HttpsURLConnection"}
_PATH_FACTORY_RECEIVERS = {"Paths", "Path"}
_PATH_CONSTRUCTORS = {
    **PATH_CONSTRUCTOR_TYPES,
    "File": (0, 1),
    "FileWriter": (0,),
    "RandomAccessFile": (0,),
}
_EXPRESSION_TYPES_NEEDING_IMPORT = {"Context": "javax.naming"}
_SQL_CRITICAL = (
    "SQL query uses request-controlled data. Use parameterized queries with fixed SQL."
)
_SQL_BUILT = (
    "SQL query built from a string template or concatenation, risk of SQL injection. "
    "Use parameterized queries."
)
_PATH_MESSAGE = (
    "Request-controlled path reaches a filesystem sink without canonical path validation. "
    "Normalize the path and enforce it stays under the intended root."
)
_SSRF_MESSAGE = "Request-controlled URL reaches a network client. Validate scheme and host against an allowlist."
_REDIRECT_MESSAGE = (
    "Redirect target uses request-controlled data. Validate redirect targets against a "
    "relative-path or host allowlist."
)
_MODIFIER_WORDS = frozenset(
    {
        "private",
        "public",
        "internal",
        "protected",
        "override",
        "open",
        "suspend",
        "inline",
        "final",
        "abstract",
        "operator",
        "infix",
        "tailrec",
    }
)
SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_UNKNOWN = object()
_JCA_CIPHER = "javax.crypto.Cipher"
_JCA_BLOCK_CIPHERS = frozenset(
    {
        "AES",
        "AES_128",
        "AES_192",
        "AES_256",
        "ARIA",
        "BLOWFISH",
        "CAMELLIA",
        "DES",
        "DESEDE",
        "IDEA",
        "RC2",
        "RC5",
        "SEED",
        "SERPENT",
        "SM4",
        "TWOFISH",
    }
)
_SERVLET_COOKIES = {
    "javax.servlet.http.Cookie": "javax.servlet.http.HttpServletResponse",
    "jakarta.servlet.http.Cookie": "jakarta.servlet.http.HttpServletResponse",
}
_KTOR_CALL = "io.ktor.server.application.ApplicationCall"
_SENSITIVE_COOKIE_NAMES = {
    "session",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "sid",
    "auth",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "idtoken",
}
_COOKIE_FLAG_SETTERS = {"setSecure": "secure", "setHttpOnly": "httpOnly"}


@dataclass(eq=False)
class _Class:
    name: str
    start: int
    end: int
    annotations: set[str]
    field_types: dict[str, str]
    properties: dict[str, str]
    header: str


@dataclass(eq=False)
class _Function:
    keyword: int
    start: int
    end: int
    params: list[Param]
    annotations: set[str]
    owner: _Class | None
    name: str
    receiver: str


@dataclass
class _Call:
    name: str
    name_start: int
    open_paren: int
    close_paren: int
    receiver: str
    receiver_start: int
    args: list[tuple[int, int]]
    after: str


class KotlinSecurityScanner:
    def __init__(self, lexed: KotlinSource, file_path: str) -> None:
        self.lexed = lexed
        self.code = lexed.code
        self.file_path = str(file_path)
        self.findings: dict[tuple[str, int], dict] = {}
        self.classes = self._classes()
        self.file_constants = {
            match.group("name") for match in _CONST_RE.finditer(self.code)
        } | {match.group("name") for match in _LITERAL_VAL_RE.finditer(self.code)}
        self.assignments = Assignments(lexed)
        self.functions = self._functions()
        imports = Imports(self.code)
        self.imports = list(imports.bindings.values()) + sorted(imports.packages)
        self.import_bindings = imports.bindings
        self.star_imports = imports.packages
        self.bindings = Bindings(
            lexed,
            [(item.start, item.end) for item in self.classes],
            [
                (param, (function.start, function.end))
                for function in self.functions
                for param in function.params
            ],
        )
        self.origins = Origins(self.code, imports, self.bindings)
        self.values = FixedValues(lexed, self.origins, self.classes)
        self.conditions = self._condition_reader()
        self.reader = ValueReader(
            lexed, self.origins, self.values, self.conditions, self.assignments
        )
        self.function_end = len(self.code)
        self.encoder_call_re = self._encoder_call_pattern()
        self.encoder_methods: dict[int, str | None] = {}
        self.words: dict[Span, set[str]] = {}

    def _condition_reader(self) -> ConditionReader:
        return ConditionReader(self.lexed, self.values, self.assignments)

    def scan(self) -> list[dict]:
        for function in self.functions:
            self._scan_function(function)
        self._scan_android()
        self._scan_file_patterns()
        self._scan_jca_ciphers()
        return sorted(
            self.findings.values(), key=lambda item: (item["line"], item["rule_id"])
        )

    def _add(
        self,
        rule_id: str,
        severity: str,
        message: str,
        offset: int,
        *,
        cwe: str,
        category: str | None = None,
        low_risk_context: dict | None = None,
    ) -> None:
        line = self.lexed.line_for(offset)
        key = (rule_id, line)
        existing = self.findings.get(key)
        if existing and SEVERITY_RANK[existing["severity"]] >= SEVERITY_RANK[severity]:
            return
        finding = {
            "rule_id": rule_id,
            "severity": severity,
            "message": message,
            "file": self.file_path,
            "line": line,
            "col": 0,
            "cwe": cwe,
        }
        if category:
            finding["category"] = category
        if low_risk_context:
            finding["low_risk_context"] = low_risk_context
        self.findings[key] = finding

    def _classes(self) -> list[_Class]:
        return [self._class(match) for match in CLASS_RE.finditer(self.code)]

    def _class(self, match: re.Match) -> _Class:
        code = self.code
        constructor, index = self._primary_constructor(match.end())
        brace = body_brace(code, index)
        start = end = match.start()
        header_end = _line_end(code, index)
        if brace != -1:
            start = header_end = brace
            end = self.lexed.close_of(brace)
            end = end if end != -1 else len(code)
        field_types = {}
        properties = {}
        for param in split_top_level(constructor):
            parsed = parse_param(param)
            if parsed:
                field_types[parsed.name] = parsed.type
                if _PROPERTY_PARAM_RE.search(param):
                    properties[parsed.name] = parsed.type
        for field in FIELD_RE.finditer(code, start, end):
            field_type = field.group("type") or field.group("ctor")
            if field_type:
                field_types.setdefault(field.group("name"), _simple_type(field_type))
        return _Class(
            name=match.group("name"),
            start=start,
            end=end,
            annotations=_annotations_before(code, match.start()),
            field_types=field_types,
            properties=properties,
            header=code[index:header_end],
        )

    def _primary_constructor(self, index: int) -> tuple[str, int]:
        """The parameter text after a class name, and where the header goes on."""
        generic = _TYPE_PARAMETERS_RE.match(self.code, index)
        index = generic.end() if generic else index
        opening = _CONSTRUCTOR_OPEN_RE.match(self.code, index)
        closing = self.lexed.close_of(opening.end() - 1) if opening else -1
        if closing == -1:
            return "", index
        return self.code[opening.end() : closing], closing + 1

    def _owner(self, offset: int) -> _Class | None:
        best = None
        for item in self.classes:
            if item.start < offset < item.end and (
                best is None or item.start > best.start
            ):
                best = item
        return best

    def _functions(self) -> list[_Function]:
        functions = []
        code = self.code
        for match in FUN_RE.finditer(code):
            open_paren = match.end() - 1
            close_paren = self.lexed.close_of(open_paren)
            if close_paren == -1:
                continue
            params = [
                parsed
                for parsed in (
                    parse_param(text)
                    for text in split_top_level(code[open_paren + 1 : close_paren])
                )
                if parsed
            ]
            body = function_body(self.lexed, close_paren + 1)
            if body is None:
                continue
            functions.append(
                _Function(
                    keyword=match.start(),
                    start=body[0],
                    end=body[1],
                    params=params,
                    annotations=_annotations_before(code, match.start()),
                    owner=self._owner(match.start()),
                    name=match.group("name").strip("`"),
                    receiver=_simple_type(match.group("receiver")),
                )
            )
        return functions

    def _scan_function(
        self, function: _Function, handed: tuple[Write, ...] = ()
    ) -> None:
        """Check a function; ``handed`` are arguments that carry request data."""
        if "addCookie" in self.code or ".cookies" in self.code:
            self._scan_cookie_flags(function)
        state = State(constants=set(self.file_constants))
        self.function_end = function.end
        owner = function.owner
        if owner is not None:
            for name, type_name in owner.field_types.items():
                binding = self.bindings.visible(name, function.start)
                declared = (binding.type if binding else None) or ""
                state.types[name] = _simple_type(declared) or type_name
                if self._is_scalar_type(declared):
                    state.declare(Write(name), numeric=True)
        for param in function.params:
            self._bind_parameter(param, function, state)
        for write in handed:
            if write.name not in state.numeric:
                state.declare(write)
        state.capture(self._outside_writes(function))
        self._run_statements(function.start, function.end, state)
        for name, offset in sorted(
            state.pending_paths.items(), key=lambda item: item[1]
        ):
            self._add("SKY-D215", "HIGH", _PATH_MESSAGE, offset, cwe="CWE-22")

    def _bind_parameter(self, param: Param, function: _Function, state: State) -> None:
        type_name = _simple_type(param.type)
        state.declare(Write(param.name))
        state.types[param.name] = type_name
        if type_name in REQUEST_TYPES:
            state.request_vars.add(param.name)
        elif type_name == "ServerRequest":
            state.server_request_vars.add(param.name)
        elif type_name in RESPONSE_TYPES:
            state.response_vars.add(param.name)
        elif self._is_scalar_type(param.type):
            state.declare(Write(param.name), numeric=True)
        elif _is_request_parameter(param, type_name, function):
            state.declare(Write(param.name, frozenset()))

    def _outside_writes(self, function: _Function) -> list[Write]:
        """Writes that other functions can make to what this one sees."""
        outside = self.assignments.between(0, function.start)
        outside |= self.assignments.between(function.end, len(self.code))
        found = []
        for name in outside:
            binding = self.bindings.visible(name, function.start)
            if binding is not None and binding.member:
                found.append(Write(name))
        return found

    def _is_scalar_type(self, type_text: str) -> bool:
        """Whether values of a type are numbers, dates, ids or enum entries."""
        text = type_text.strip().rstrip("?")
        container = _CONTAINER_RE.fullmatch(text)
        if container:
            item = container.group("item")
            return item.strip() != "Char" and self._is_scalar_type(item)
        name = _simple_type(text)
        if self.origins.is_enum(name) or _PRIMITIVE_ARRAY_RE.fullmatch(text):
            return True
        if name not in _SCALAR_TYPES:
            return False
        if "." in text:
            return text.startswith(_SCALAR_PACKAGES)
        packages = _SCALAR_PACKAGES if name in _IMPORTED_SCALARS else ()
        return self.origins.is_library_type(name, packages)

    def _run_statements(self, start: int, end: int, state: State) -> None:
        for stmt_start, stmt_end in statements(self.lexed, start, end):
            self._process_statement(stmt_start, stmt_end, state)

    def _run_body(self, body: Span, state: State) -> None:
        """Run a branch or loop body, then end the scope of its own names."""
        start, end = body
        if self.code.startswith("{", start):
            start, end = start + 1, end - 1
        outer = state.branch()
        declared, state.declared = state.declared, set()
        first_write = len(state.writes)
        self._run_statements(start, end, state)
        self._end_scope(state, outer, first_write)
        state.declared = declared

    def _end_scope(self, state: State, outer: State, first_write: int) -> None:
        state.restore(state.declared, outer)
        state.writes[first_write:] = [
            write
            for write in state.writes[first_write:]
            if write.name not in state.declared
        ]

    def _process_statement(self, start: int, end: int, state: State) -> None:
        start, end = trim(self.code, start, end)
        if start >= end:
            return
        header = self._visit(start, end, state)
        self._process_assignment(header, start, end, state)
        self._process_requirement(start, end, state)
        if self.reader.leaves(start):
            state.dead = True

    def _visit(self, start: int, end: int, state: State) -> str:
        """Check an expression's calls, then run its branches and lambdas."""
        header, parts = self._outline(start, end)
        for call in self._calls(header, start):
            self._process_call(call, start, end, state)
        self._process_redirect_strings(start, end, header, state)
        for part in parts:
            pending = dict(state.pending_paths)
            if isinstance(part, tuple):
                self._run_lambda(*part, state)
                self._settle_paths(state, pending, part[1])
            else:
                self._run_form(part, state)
                self._settle_paths(state, pending, part.end)
        return header

    def _outline(self, start: int, end: int) -> tuple[str, list[Form | Span]]:
        """Split code into its own text and the branches and lambdas inside it."""
        header = list(self.code[start:end])
        parts: list[Form | Span] = []
        position = start
        while match := _STRUCTURE_RE.search(self.code, position, end):
            position = match.end()
            part, hidden = self._part_at(match.start(), end)
            if part is None:
                continue
            parts.append(part)
            for index in range(*hidden):
                if header[index - start] not in "\n\r":
                    header[index - start] = " "
            position = hidden[1]
        return "".join(header), parts

    def _part_at(self, position: int, end: int) -> tuple[Form | Span | None, Span]:
        """The structure or lambda at ``position`` and the text to leave to it."""
        if self.code[position] != "{":
            form = form_at(self.lexed, position, self.lexed.template_end(position, end))
            return form, (form.start, form.end) if form else (position, position)
        closing = self.lexed.close_of(position)
        if not position < closing < end:
            return None, (position, position)
        return (position, closing), (position + 1, closing)

    def _run_form(self, form: Form, state: State) -> None:
        if isinstance(form, IfForm):
            self._run_if(form, state)
        elif isinstance(form, WhenForm):
            self._run_when(form, state)
        elif isinstance(form, TryForm):
            self._run_try(form, state)
        else:
            self._run_loop(form, state)

    def _run_if(self, form: IfForm, state: State) -> None:
        """Run an ``if`` and its ``else if`` chain, in a loop so it can be long."""
        paths = []
        failed = state.branch()
        while True:
            self._visit(*form.condition, failed)
            outcome = self.conditions.read(*form.condition, self._scope(failed))
            passed = failed.branch()
            self._assume(outcome.holds, form.then, passed)
            self._run_body(form.then, passed)
            paths.append(passed)
            self._assume(outcome.fails, form.other or (form.end, form.end), failed)
            chained = form_at(self.lexed, *form.other) if form.other else None
            if not isinstance(chained, IfForm) or chained.end != form.end:
                break
            form = chained
        if form.other:
            self._run_body(form.other, failed)
        state.merge([*paths, failed])

    def _run_when(self, form: WhenForm, state: State) -> None:
        unmatched = state.branch()
        if form.subject:
            self._visit(*form.subject, state)
            unmatched = state.branch()
            if form.subject_name:
                kinds = self._taint_kinds(*form.subject, state)
                unmatched.declare(Write(form.subject_name, kinds))
        paths = []
        for entry in form.entries:
            branch = unmatched.branch()
            if not entry.is_else:
                self._visit(*entry.head, unmatched)
                outcome = self.conditions.read_entry(
                    form, entry, self._scope(unmatched)
                )
                self._assume(outcome.holds, entry.body, branch)
                self._assume(outcome.fails, (form.end, form.end), unmatched)
            self._run_body(entry.body, branch)
            paths.append(branch)
        if not any(entry.is_else for entry in form.entries):
            paths.append(unmatched)
        if form.subject_name:
            for path in paths:
                path.restore([form.subject_name], state)
        state.merge(paths)

    def _run_loop(self, form: LoopForm, state: State) -> None:
        turn = state.branch()
        turn.forget_checks(self.assignments.between(form.start, form.end))
        first_write = len(state.writes)
        self._visit(*form.condition, turn)
        if form.keyword == "while":
            outcome = self.conditions.read(*form.condition, self._scope(turn))
            self._assume(outcome.holds, form.body, turn)
        if form.names:
            self._declare_items(form.names, form.condition, turn)
            if not self._holds_request_data(form.condition, state):
                for name in form.names:
                    turn.tainted.pop(name, None)
        self._run_body(form.body, turn)
        self._end_scope(turn, state, first_write)
        self._join_optional(turn, first_write, state)
        if form.keyword != "for" and not _BREAK_RE.search(
            self.code, form.start, form.end
        ):
            outcome = self.conditions.read(*form.condition, self._scope(state))
            self._assume(outcome.fails, (form.end, form.end), state)

    def _run_lambda(self, start: int, end: int, state: State) -> None:
        inner = state.branch()
        inner.forget_checks(self.assignments.between(start, self.function_end))
        first_write = len(state.writes)
        self._bind_lambda(start, end, inner)
        self._run_statements(start + 1, end, inner)
        self._end_scope(inner, state, first_write)
        self._join_optional(inner, first_write, state)
        if not self._runs_at_once(start):
            state.capture(state.writes[first_write:])

    def _runs_at_once(self, start: int) -> bool:
        """Whether a block belongs to a library call that runs it before returning."""
        end = trim(self.code, 0, start)[1]
        if self.code[end - 1] == ")":
            end = max(0, matching_open(self.code, end - 1))
        call = _IMMEDIATE_CALL_RE.search(self.code, max(0, end - 80), end)
        if call is None:
            return False
        name = call.group("name")
        if call.group("member"):
            return self.origins.is_library_member(name)
        return self.origins.is_library_function(name, call.start("name"))

    def _join_optional(self, inner: State, first_write: int, state: State) -> None:
        """Continue after code that may run never, once or many times."""
        was_dead = state.dead
        skipped = state.branch()
        skipped.dead = False
        state.merge([skipped, inner])
        state.weaken(state.writes[first_write:])
        state.dead = was_dead

    def _run_try(self, form: TryForm, state: State) -> None:
        first_write = len(state.writes)
        body = state.branch()
        self._run_body(form.body, body)
        interrupted = state.branch()
        self._join_optional(body, first_write, interrupted)
        paths = [body]
        for parameter, block in form.catches:
            handler = interrupted.branch()
            name = IDENT_RE.search(self.code, *parameter)
            if name:
                handler.declare(Write(name.group(0)))
            self._run_body(block, handler)
            if name:
                handler.restore([name.group(0)], interrupted)
            paths.append(handler)
        state.merge(paths)
        if form.last:
            first_write = len(state.writes)
            last = interrupted.branch()
            self._run_body(form.last, last)
            state.weaken(state.writes[first_write:])
            state.dead = state.dead or last.dead

    def _bind_lambda(self, start: int, end: int, state: State) -> None:
        code = self.code
        window = code[max(0, start - 200) : start]
        before = window.rstrip()
        call = _SCOPE_CALL_RE.search(before)
        groups = self.bindings.parameters.get(start, [])
        self._declare_parameters(groups, state)
        if call is None:
            return
        receiver_end = start - (len(window) - len(before)) - len(call.group(0))
        receiver = (chain_start(code, receiver_end - 1, self.lexed), receiver_end)
        if call.group("name") == "forEachIndexed" and groups:
            state.declare(Write(groups[0][0].name), numeric=True)
            groups = groups[1:]
        elif call.group("name") != "forEach":
            groups = groups[:1]
        names = [param.name for group in groups for param in group]
        self._declare_items(tuple(names) or ("it",), receiver, state)

    def _declare_parameters(self, groups: list, state: State) -> None:
        for param in (param for group in groups for param in group):
            numeric = self._is_scalar_type(param.type)
            state.declare(Write(param.name), numeric=numeric)

    def _declare_items(
        self, names: tuple[str, ...], source: Span, state: State
    ) -> None:
        """Declare loop or lambda names that are taken from ``source``."""
        start, end = source
        numbered = _NUMBERED_RE.search(self.code, start, end)
        if numbered and len(names) > 1:
            state.declare(Write(names[0]), numeric=True)
            names, end = names[1:], numbered.start()
        numeric = self.reader.counts(start, end, state.numeric)
        item = Write(
            "",
            self._taint_kinds(start, end, state),
            constant=self.values.is_fixed(start, end),
            normalized=self.reader.is_canonical(start, end, state.normalized),
        )
        for name in names:
            state.declare(replace(item, name=name), numeric=numeric)

    def _holds_request_data(self, source: Span, state: State) -> bool:
        """Whether request data is in a value, not only used to look it up."""
        text = self._sanitized(*source, "code", state)
        text = self._without_lookups(text, *source)
        return self._has_source(text, state) or bool(
            self._tainted_names_in_text(text, None, state)
        )

    def _without_lookups(self, text: str, start: int, end: int) -> str:
        lookups = [
            (first - start, last - start)
            for first, last in self.reader.looked_up_by(start, end)
        ]
        return _blanked(text, 0, len(text), lookups)

    def _scope(self, state: State) -> Scope:
        def is_request_data(start: int, end: int, kind: str) -> bool:
            return self._is_tainted(start, end, kind, state) or self._mentions(
                state.filled, (start, end)
            )

        return Scope(state.normalized, is_request_data)

    def _assume(self, facts: Facts, region: Span, state: State) -> None:
        rooted = state.assume(facts) if facts else set()
        if self._mentions(rooted, region):
            for name in rooted:
                state.pending_paths.pop(name, None)

    def _settle_paths(self, state: State, before: dict[str, int], end: int) -> None:
        """Drop pending paths that every way out of a check has proven.

        A check that only some ways go through settles nothing for a file that is
        opened after ``end``.
        """
        for name, offset in {**state.pending_paths, **before}.items():
            kinds = state.tainted.get(name)
            if name in state.unchecked and (kinds is None or "path" in kinds):
                state.pending_paths.pop(name, None)
            elif self._is_opened(name, end):
                state.pending_paths[name] = offset

    def _is_opened(self, name: str, position: int) -> bool:
        return any(
            _OPENS_FILE_RE.match(self.code, end)
            for _, end in occurrences(self.lexed, {name}, (position, self.function_end))
        )

    def _mentions(self, names: set[str], span: Span) -> bool:
        return any(occurrences(self.lexed, names, span))

    def _process_requirement(self, start: int, end: int, state: State) -> None:
        match = _REQUIREMENT_RE.match(self.code, start, end)
        if not match or not self.origins.is_library_function(
            match.group("name"), match.start("name")
        ):
            return
        closing = self.lexed.close_of(match.end() - 1)
        arguments = split_spans(self.code, match.end(), closing)
        if arguments:
            outcome = self.conditions.read(*arguments[0], self._scope(state))
            self._assume(outcome.holds, (end, end), state)
            self._settle_paths(state, {}, end)

    def _process_assignment(
        self, header: str, start: int, end: int, state: State
    ) -> None:
        declaration = _DECL_RE.match(header)
        if declaration:
            value = (start + declaration.end(), end)
            name = declaration.group("name").strip("`")
            type_text = declaration.group("type")
            self._declare(name, type_text, value, state)
            return
        destructured = _DESTRUCTURE_RE.match(header)
        if destructured:
            value = (start + destructured.end(), end)
            for part in destructured.group("names").split(","):
                name, _, type_text = part.partition(":")
                if name.strip() not in {"", "_"}:
                    self._declare(name.strip(), type_text, value, state)
            return
        assignment = _REASSIGN_RE.match(header)
        if assignment:
            self._assign(
                assignment.group("name").strip("`"),
                (start + assignment.end(), end),
                state,
                appended=assignment.group("op") == "+=",
            )

    def _declare(
        self, name: str, type_text: str | None, value: Span, state: State
    ) -> None:
        if type_text and type_text.strip():
            numeric = self._is_scalar_type(type_text)
        else:
            numeric = self.reader.is_number(*value, state.numeric)
        write = self._write(name, value, state)
        file = self._file_of(value, state)
        state.declare(write, numeric=numeric)
        self._remember_value(name, type_text, value, state)
        self._remember_file(name, file, value, state)

    def _assign(self, name: str, value: Span, state: State, *, appended: bool) -> None:
        write = self._write(name, value, state)
        file = None if appended else self._file_of(value, state)
        if appended:
            write = self._append(write, state)
        state.assign(write)
        self._remember_file(name, file, value, state)

    def _write(self, name: str, value: Span, state: State) -> Write:
        kinds = self._taint_kinds(*value, state)
        return Write(
            name,
            kinds,
            constant=(kinds is None or "sql" in kinds)
            and self._is_program_value(*value, state),
            fixed_host=self._fixes_host(*value, state),
            normalized=self.reader.is_canonical(*value, state.normalized),
        )

    def _append(self, added: Write, state: State) -> Write:
        known = state.tainted.get(added.name)
        kinds = added.kinds
        if known is not None:
            kinds = known if kinds is None else known & kinds
        return Write(
            added.name,
            kinds,
            constant=added.constant and added.name in state.constants,
            fixed_host=added.name in state.fixed_host,
        )

    def _file_of(self, value: Span, state: State) -> str | None:
        results = self.reader.results(*value)
        return self.conditions.paths.file_of(*results[0]) if len(results) == 1 else None

    def _remember_file(
        self, name: str, file: str | None, value: Span, state: State
    ) -> None:
        if file is not None and not names_in(file) & {name}:
            state.derived[name] = file
        path_call = self._pending_path_call(*value, state)
        if path_call is not None:
            state.pending_paths[name] = path_call.name_start

    def _remember_value(
        self, name: str, declared_type: str | None, value: Span, state: State
    ) -> None:
        value_type = self._expression_type(*value, state) or _simple_type(declared_type)
        if value_type:
            state.types[name] = value_type
        else:
            state.types.pop(name, None)
        if value_type in REQUEST_TYPES:
            state.request_vars.add(name)
        self._remember_xml(name, *value, state)

    def _remember_xml(self, name: str, start: int, end: int, state: State) -> None:
        xml = self._xml_for_chain(start, end, state)
        if xml is None:
            state.xml.pop(name, None)
            return
        state.xml[name] = xml
        state.types[name] = xml.kind

    def _calls(self, header: str, base: int) -> Iterator[_Call]:
        for match in _CALL_RE.finditer(header):
            name = match.group("name").strip("`")
            if name in _NOT_CALLS:
                continue
            before = header[max(0, match.start() - 40) : match.start()]
            if "fun" in before and _DECLARES_RE.search(before):
                continue
            open_paren = base + match.end() - 1
            close_paren = self.lexed.close_of(open_paren)
            if close_paren != -1:
                name_start = base + match.start("name")
                yield self._call(name, name_start, open_paren, close_paren)

    def _call(
        self, name: str, name_start: int, open_paren: int, close_paren: int
    ) -> _Call:
        code = self.code
        receiver_start = name_start
        receiver = ""
        dot = name_start - 1
        while dot >= 0 and code[dot] in " \t\n":
            dot -= 1
        if dot >= 0 and code[dot] == ".":
            if dot > 0 and code[dot - 1] == "?":
                dot -= 1
            receiver_start = chain_start(code, dot - 1, self.lexed)
            receiver = code[receiver_start:dot].strip()
        args = []
        for start, end in split_spans(code, open_paren + 1, close_paren):
            label = _LABEL_RE.match(code, start, end)
            args.append((label.end() if label else start, end))
        return _Call(
            name=name,
            name_start=name_start,
            open_paren=open_paren,
            close_paren=close_paren,
            receiver=receiver,
            receiver_start=receiver_start,
            args=args,
            after=code[close_paren + 1 : close_paren + 160],
        )

    def _process_call(
        self, call: _Call, stmt_start: int, stmt_end: int, state: State
    ) -> None:
        receiver_type = self._receiver_type(call, state)
        self._remember_filling(call, state)
        self._process_command(call, receiver_type, state)
        self._process_sql(call, receiver_type, state)
        self._process_path(call, receiver_type, stmt_start, state)
        self._process_ssrf(call, receiver_type, state)
        self._process_redirect_call(call, receiver_type, state)
        self._process_xss(call, state)
        self._process_deserialization(call, state)
        self._process_xml(call, receiver_type, state)
        self._process_expression(call, receiver_type, state)

    def _remember_filling(self, call: _Call, state: State) -> None:
        root = _root_name(call.receiver)
        if (
            root
            and call.name in _FILLING_METHODS
            and self._any_arg_tainted(call.args, "redirect", state)
        ):
            state.filled.add(root)

    def _process_command(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        if call.name == "exec" and (
            receiver_type == "Runtime"
            or re.search(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)$", call.receiver)
        ):
            constant = all(self._is_constant_value(s, e) for s, e in call.args)
            if constant:
                self._add(
                    "SKY-D203",
                    "LOW",
                    "Runtime.exec() runs an OS command. Pass a fixed argv array and validate any input.",
                    call.name_start,
                    cwe="CWE-78",
                    low_risk_context={
                        "reason": "constant-shell-command",
                        "detail": "the command is a fixed string with no input",
                    },
                )
            else:
                self._add(
                    "SKY-D203",
                    "HIGH",
                    "Runtime.exec() runs an OS command. Pass a fixed argv array and validate any input.",
                    call.name_start,
                    cwe="CWE-78",
                )
            if self._any_arg_tainted(call.args, "cmd", state):
                self._add(
                    "SKY-D212",
                    "CRITICAL",
                    "Process execution uses request-controlled data. Use fixed argv elements and validate inputs.",
                    call.name_start,
                    cwe="CWE-78",
                )
            return
        builder = call.name == "ProcessBuilder" and _is_constructor(call)
        command = call.name == "command" and (
            receiver_type == "ProcessBuilder"
            or "ProcessBuilder(" in call.receiver.replace(" ", "")
        )
        if (builder or command) and self._any_arg_tainted(call.args, "cmd", state):
            argv = self._flatten_args(call.args)
            if (
                len(argv) >= 3
                and self._literal_value(*argv[0])
                in {"printf", "/usr/bin/printf", "/bin/printf"}
                and self._literal_value(*argv[1]) == "%s"
            ):
                # printf's fixed %s treats every following argv element as
                # data; no shell, dynamic program or dynamic format is used.
                return
            shell = any(self._literal_value(*item) in _SHELL_WORDS for item in argv)
            message = "Process execution uses request-controlled data. Use fixed argv elements and validate inputs."
            if shell:
                message = "ProcessBuilder starts a shell command built from request-controlled data. Use fixed argv elements and validate inputs."
            self._add("SKY-D212", "CRITICAL", message, call.name_start, cwe="CWE-78")

    def _process_sql(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        name = call.name
        if name in models.SQL_DISTINCT_SINKS:
            positions = models.SQL_DISTINCT_SINKS[name]
        elif name in models.SQL_TYPED_SINKS and self._is_sql_receiver(
            call, receiver_type
        ):
            positions = models.SQL_TYPED_SINKS[name]
        else:
            return
        for position in positions:
            if position >= len(call.args):
                continue
            start, end = call.args[position]
            if self._is_tainted(start, end, "sql", state):
                self._add(
                    "SKY-D211", "CRITICAL", _SQL_CRITICAL, call.name_start, cwe="CWE-89"
                )
                return
            if self._is_string_built_sql(start, end, state):
                self._add("SKY-D211", "HIGH", _SQL_BUILT, call.name_start, cwe="CWE-89")
                return

    def _is_sql_receiver(self, call: _Call, receiver_type: str | None) -> bool:
        if receiver_type in models.SQL_RECEIVER_TYPES:
            return True
        if receiver_type is not None:
            return False
        root = _root_name(call.receiver)
        simple = call.receiver.strip()
        return (
            bool(root) and simple == root and root.lower() in models.SQL_RECEIVER_NAMES
        )

    def _process_path(
        self, call: _Call, receiver_type: str | None, stmt_start: int, state: State
    ) -> None:
        positions: tuple[int, ...] = ()
        creation = False
        if _is_constructor(call) and call.name in _PATH_CONSTRUCTORS:
            positions = _PATH_CONSTRUCTORS[call.name]
            creation = True
        elif (
            call.name in {"get", "of"}
            and _last_segment(call.receiver) in _PATH_FACTORY_RECEIVERS
        ):
            positions = tuple(range(len(call.args)))
            creation = True
        elif (
            call.name in FILES_PATH_METHODS and _last_segment(call.receiver) == "Files"
        ):
            positions = FILES_PATH_METHODS[call.name]
        elif call.name == "resolve" and receiver_type in {"Path", "File"}:
            positions = (0,)
        elif call.name == "transferTo" and receiver_type in models.UPLOAD_PARAM_TYPES:
            positions = (0,)
        if not positions:
            return
        tainted_args = [
            call.args[position]
            for position in positions
            if position < len(call.args)
            and self._is_tainted(*call.args[position], "path", state)
        ]
        if not tainted_args:
            return
        if creation and (
            _BASENAME_AFTER_RE.match(call.after)
            or _PATH_STRING_ONLY_RE.match(call.after)
        ):
            return
        if creation and self._is_checked_later(call, tainted_args, stmt_start, state):
            return
        if not creation and self._are_pending(tainted_args, state):
            return
        self._add("SKY-D215", "HIGH", _PATH_MESSAGE, call.name_start, cwe="CWE-22")

    def _are_pending(self, args: list[Span], state: State) -> bool:
        names = set()
        for arg in args:
            names |= self._tainted_names(*arg, state, UNDER_ROOT)
        return bool(names) and names <= set(state.pending_paths)

    def _is_checked_later(
        self, call: _Call, args: list[Span], stmt_start: int, state: State
    ) -> bool:
        """Whether a new path is already proven, or held back until it is checked."""
        start = call.receiver_start if call.receiver else call.name_start
        file = self.conditions.paths.file_of(start, call.close_paren + 1)
        return (
            file in names_proven(state.facts, UNDER_ROOT)
            or self._are_pending(args, state)
            or self._assigned_root(call, stmt_start)
        )

    def _assigned_root(self, call: _Call, stmt_start: int) -> bool:
        call_start = call.name_start
        if call.receiver:
            call_start = call.receiver_start
        prefix = self.code[stmt_start:call_start]
        if not re.search(r"(?:\b(?:val|var)\s+[^=]+|^\s*[\w.]+\s*)=\s*$", prefix):
            return False
        return bool(_PATH_READ_ACCESSORS.match(statement_rest(call.after)))

    def _pending_path_call(self, start: int, end: int, state: State) -> _Call | None:
        text = self.code[start:end]
        stripped_offset = len(text) - len(text.lstrip())
        for call in self._calls(text, start):
            if (
                call.receiver_start != start + stripped_offset
                and call.name_start != start + stripped_offset
            ):
                continue
            is_creation = (
                _is_constructor(call) and call.name in _PATH_CONSTRUCTORS
            ) or (
                call.name in {"get", "of"}
                and _last_segment(call.receiver) in _PATH_FACTORY_RECEIVERS
            )
            if not is_creation:
                return None
            if not _PATH_READ_ACCESSORS.match(statement_rest(call.after)):
                return None
            positions = _PATH_CONSTRUCTORS.get(call.name, tuple(range(len(call.args))))
            if call.name in {"get", "of"}:
                positions = tuple(range(len(call.args)))
            tainted = any(
                self._is_tainted(*call.args[position], "path", state)
                for position in positions
                if position < len(call.args)
            )
            return call if tainted else None
        return None

    def _process_ssrf(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        positions: tuple[int, ...] = ()
        if call.name in _URL_READ_METHODS:
            self._process_url_read(call, receiver_type, state)
            return
        if receiver_type == "HttpClient" and call.name in _HTTP_CLIENT_METHODS:
            positions = (0,)
        elif call.name == "url" and (
            re.search(r"\bBuilder\s*\(\s*\)", call.receiver)
            or receiver_type in {"Builder", "Request.Builder"}
        ):
            positions = (0,)
        elif call.name in REST_TEMPLATE_URL_METHODS and (
            receiver_type == "RestTemplate"
            or call.receiver.strip().lower() == "resttemplate"
        ):
            positions = REST_TEMPLATE_URL_METHODS[call.name]
        elif _last_segment(call.receiver) in models.SSRF_STATIC_SINKS:
            positions = models.SSRF_STATIC_SINKS[_last_segment(call.receiver)].get(
                call.name, ()
            )
        elif call.name == "uri" and (
            self._chain_root_type(call.receiver, state) in models.WEB_CLIENT_TYPES
            or "HttpRequest.newBuilder" in call.receiver.replace(" ", "")
        ):
            positions = (0,)
        elif (
            call.name == "newBuilder" and _last_segment(call.receiver) == "HttpRequest"
        ):
            positions = (0,)
        elif _is_constructor(call) and call.name in models.SSRF_CONSTRUCTORS:
            positions = models.SSRF_CONSTRUCTORS[call.name]
        for position in positions:
            if position >= len(call.args):
                continue
            start, end = call.args[position]
            if self._is_tainted(start, end, "url", state) and not self._fixes_host(
                start, end, state
            ):
                self._add(
                    "SKY-D216",
                    "CRITICAL",
                    _SSRF_MESSAGE,
                    call.name_start,
                    cwe="CWE-918",
                )
                return

    def _process_url_read(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        receiver = call.receiver
        if not receiver:
            return
        ctor = re.match(
            r"^\s*(?:java\s*\.\s*net\s*\.\s*)?(?P<type>URL|URI)\s*\(", receiver
        )
        if ctor:
            open_paren = call.receiver_start + receiver.find("(", ctor.start("type"))
            close_paren = self.lexed.close_of(open_paren)
            spans = split_spans(self.code, open_paren + 1, close_paren)
            if (
                spans
                and self._is_tainted(spans[0][0], spans[0][1], "url", state)
                and not self._fixes_host(spans[0][0], spans[0][1], state)
            ):
                self._add(
                    "SKY-D216",
                    "CRITICAL",
                    _SSRF_MESSAGE,
                    call.name_start,
                    cwe="CWE-918",
                )
            return
        root = _root_name(receiver)
        if root and state.types.get(root) in _URL_TYPES and root in state.tainted:
            if "url" in state.tainted[root] or root in state.fixed_host:
                return
            self._add(
                "SKY-D216", "CRITICAL", _SSRF_MESSAGE, call.name_start, cwe="CWE-918"
            )

    def _process_redirect_call(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        target = None
        if _is_constructor(call) and call.name == "RedirectView" and call.args:
            target = call.args[0]
        elif (
            call.name == "sendRedirect"
            and call.args
            and (
                receiver_type in RESPONSE_TYPES
                or call.receiver.strip() in _RESPONSE_NAMES
            )
        ):
            target = call.args[0]
        elif call.name == "respondRedirect" and call.args:
            target = call.args[0]
        if target is not None and self._redirect_tainted(*target, state):
            self._add(
                "SKY-D230", "HIGH", _REDIRECT_MESSAGE, call.name_start, cwe="CWE-601"
            )

    def _redirect_tainted(self, start: int, end: int, state: State) -> bool:
        return self._is_tainted(start, end, "redirect", state) and not self._fixes_host(
            start, end, state
        )

    def _process_redirect_strings(
        self, start: int, end: int, header: str, state: State
    ) -> None:
        for literal in self.lexed.strings_in(start, end):
            if header[literal.start - start] != '"':
                continue
            lowered = literal.prefix.lower()
            prefix = next(
                (p for p in models.REDIRECT_PREFIXES if lowered.startswith(p)), None
            )
            if prefix is None:
                continue
            rest = literal.prefix[len(prefix) :]
            if models.url_prefix_fixes_host(rest):
                continue
            tainted = any(
                self._is_tainted(expr_start, expr_end, "redirect", state)
                for expr_start, expr_end in literal.exprs
            )
            if not tainted and not literal.exprs:
                plus = re.match(r"\s*\+", self.code[literal.end : end])
                if plus:
                    tail_end = expression_tail_end(
                        self.code, literal.end + plus.end(), end
                    )
                    tainted = self._is_tainted(
                        literal.end + plus.end(), tail_end, "redirect", state
                    )
            if tainted:
                self._add(
                    "SKY-D230", "HIGH", _REDIRECT_MESSAGE, literal.start, cwe="CWE-601"
                )

    def _process_xss(self, call: _Call, state: State) -> None:
        if call.name in XSS_WRITER_METHODS | {"append"} and re.search(
            r"(?:\bwriter|\bgetWriter\s*\(\s*\))\s*$", call.receiver
        ):
            root = _root_name(call.receiver)
            if root in state.response_vars or root in _RESPONSE_NAMES:
                if self._any_arg_tainted(call.args, "xss", state):
                    self._add(
                        "SKY-D226",
                        "HIGH",
                        "Servlet response writes request-controlled data without HTML encoding.",
                        call.name_start,
                        cwe="CWE-79",
                    )
            return
        if call.name == "respondText" and call.args:
            html = any(
                _HTML_CONTENT_TYPE_RE.search(self.code[s:e]) for s, e in call.args[1:]
            )
            start, end = call.args[0]
            if html and self._is_tainted(start, end, "xss", state):
                self._add(
                    "SKY-D226",
                    "HIGH",
                    "HTML response contains request-controlled data without HTML encoding.",
                    call.name_start,
                    cwe="CWE-79",
                )

    def _process_deserialization(self, call: _Call, state: State) -> None:
        if not _is_constructor(call) or not call.args:
            return
        if call.name == "ObjectInputStream":
            start, end = call.args[0]
            before = self.code[max(0, call.name_start - 40) : call.name_start]
            filtered = bool(re.search(r":\s*$", before)) or bool(
                re.search(
                    r"\bsetObjectInputFilter\s*\(|\bobjectInputFilter\s*=", self.code
                )
            )
            if filtered:
                self._add(
                    "SKY-D204",
                    "MEDIUM",
                    "ObjectInputStream deserializes with a class filter. Confirm the filter allows only expected classes.",
                    call.name_start,
                    cwe="CWE-502",
                )
            elif self._is_tainted(start, end, "code", state) or self._is_network_stream(
                start, end, state
            ):
                self._add(
                    "SKY-D204",
                    "CRITICAL",
                    "ObjectInputStream deserializes request or network data, which can run code. Use a data-only format or an ObjectInputFilter allowlist.",
                    call.name_start,
                    cwe="CWE-502",
                )
            else:
                self._add(
                    "SKY-D204",
                    "HIGH",
                    "ObjectInputStream deserializes data without a class filter. Use a data-only format or set an ObjectInputFilter allowlist.",
                    call.name_start,
                    cwe="CWE-502",
                )
            return
        if call.name == "XMLDecoder":
            start, end = call.args[0]
            if self.lexed.string_at(skip_space(self.code, start)) is not None:
                return
            severity = "HIGH"
            if self._is_tainted(start, end, "code", state) or self._is_network_stream(
                start, end, state
            ):
                severity = "CRITICAL"
            self._add(
                "SKY-D233",
                severity,
                "XMLDecoder can call arbitrary methods while reading XML. Do not decode untrusted input; use a data-only format.",
                call.name_start,
                cwe="CWE-502",
            )

    def _process_xml(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        root = _root_name(call.receiver)
        if call.name in models.XML_UNKNOWN_CONFIG_METHODS and root in state.xml:
            state.xml_unknown.add(root)
            return
        if (
            call.name in models.XML_SETTING_METHODS
            and root in state.xml
            and len(call.args) >= 2
        ):
            key = self._xml_setting_key(*call.args[0])
            if key is not None:
                state.xml[root].settings[key] = self._xml_setting_value(*call.args[1])
            return
        xml = None
        if root and call.receiver.strip() == root and root in state.xml:
            xml = state.xml[root]
            if root in state.xml_unknown:
                return
        elif call.receiver:
            xml = self._xml_for_chain(
                call.receiver_start, call.receiver_start + len(call.receiver), state
            )
        if xml is None or xml.kind in {
            "Transformer",
            "TransformerFactory",
            "SchemaFactory",
        }:
            return
        if call.name not in models.XML_PARSE_SINKS.get(xml.kind, ()):
            return
        if not call.args:
            return
        start, end = call.args[0]
        if self._is_bundled_input(start, end):
            return
        if models.xml_settings_safe(xml.root_kind, xml.settings):
            return
        severity = "HIGH"
        if any(self._is_tainted(s, e, "code", state) for s, e in call.args):
            severity = "CRITICAL"
        self._add(
            "SKY-D236",
            severity,
            f"{xml.kind} parses XML with DTDs and external entities enabled (XXE). Set disallow-doctype-decl to true, or turn off external entities, before creating the parser.",
            call.name_start,
            category="xxe",
            cwe="CWE-611",
        )

    def _process_expression(
        self, call: _Call, receiver_type: str | None, state: State
    ) -> None:
        if receiver_type is None:
            return
        needed = _EXPRESSION_TYPES_NEEDING_IMPORT.get(receiver_type)
        if needed and not any(item.startswith(needed) for item in self.imports):
            return
        positions = models.EXPRESSION_SINKS.get(receiver_type, {}).get(call.name, ())
        if not positions:
            return
        if not any(
            position < len(call.args)
            and self._is_tainted(
                call.args[position][0], call.args[position][1], "code", state
            )
            for position in positions
        ):
            return
        if (
            call.name in {"parseExpression", "parseRaw"}
            and "SimpleEvaluationContext" in self.code
        ):
            return
        if receiver_type in SCRIPT_RECEIVER_TYPES:
            message = "Script source is built from request-controlled data. Never evaluate input as code."
            cwe = "CWE-94"
        elif call.name in {
            "lookup",
            "lookupLink",
            "doLookup",
            "lookupContext",
            "findByDn",
        }:
            message = "JNDI lookup name uses request-controlled data, which can load remote classes. Look up only fixed names."
            cwe = "CWE-74"
        else:
            message = "Expression language input is request-controlled. Evaluate only fixed expressions; pass input as variables."
            cwe = "CWE-917"
        self._add(
            "SKY-D237",
            "CRITICAL",
            message,
            call.name_start,
            category="expression_injection",
            cwe=cwe,
        )

    def _qualified_native(self, spelling: str) -> str:
        normalized = re.sub(r"[\s`]", "", spelling)
        if "." in normalized:
            return normalized
        if normalized in self.origins.types:
            return ""
        return self.import_bindings.get(normalized, "")

    def _scan_jca_ciphers(self) -> None:
        if "getInstance" not in self.code or "javax.crypto" not in self.code:
            return
        for call in self._calls(self.code, 0):
            if not call.args:
                continue
            if call.receiver:
                receiver = re.sub(r"[\s`]", "", call.receiver)
                if (
                    call.name != "getInstance"
                    or self._qualified_native(receiver) != _JCA_CIPHER
                    or self._encoder_shadowed(
                        receiver.split(".")[0], call.receiver_start
                    )
                ):
                    continue
            elif (
                self.import_bindings.get(call.name) != _JCA_CIPHER + ".getInstance"
                or call.name in self.origins.functions
                or self._encoder_shadowed(call.name, call.name_start)
            ):
                continue
            transformation = self._literal_value(*call.args[0])
            if transformation is None:
                continue
            components = [item.strip().upper() for item in transformation.split("/")]
            if (
                len(components) == 3
                and components[0] in _JCA_BLOCK_CIPHERS
                and components[1] == "ECB"
            ):
                self._add(
                    "SKY-D384",
                    "MEDIUM",
                    "JCA Cipher selects ECB, which can reveal repeated plaintext blocks. Use an authenticated mode.",
                    call.name_start,
                    cwe="CWE-327",
                )

    def _report_cookie_flags(self, call: _Call, flags: dict) -> None:
        missing = [flag for flag in ("secure", "httpOnly") if flags.get(flag) is False]
        if missing:
            self._add(
                "SKY-D252",
                "MEDIUM",
                "Sensitive response cookie is missing "
                + " and ".join(missing)
                + ". Enable both Secure and HttpOnly for authentication cookies.",
                call.name_start,
                cwe="CWE-614" if "secure" in missing else "CWE-1004",
            )

    def _scan_cookie_flags(self, function: _Function) -> None:
        response_types = {
            param.name: self._qualified_native(param.type) for param in function.params
        }
        cookies: dict[str, tuple[str, dict]] = {}
        for start, end in statements(self.lexed, function.start, function.end):
            statement = self.code[start:end]
            declaration = _DECL_RE.match(statement)
            calls = list(self._calls(statement, start))
            statement_start = skip_space(self.code, start)
            outer = next(
                (
                    call
                    for call in calls
                    if call.receiver_start == statement_start
                    and not self.code[call.close_paren + 1 : end].strip()
                ),
                None,
            )
            if outer is not None:
                receiver = re.sub(r"\s+", "", outer.receiver)
                if outer.name == "append" and receiver.endswith(".response.cookies"):
                    if (
                        response_types.get(receiver.removesuffix(".response.cookies"))
                        == _KTOR_CALL
                    ):
                        self._check_ktor_cookie(outer)
                    continue
                if outer.name == "addCookie" and len(outer.args) == 1:
                    argument = self.code[slice(*outer.args[0])].strip()
                    cookie = cookies.get(argument) or self._constructed_cookie(
                        calls, *outer.args[0]
                    )
                    if cookie is not None and response_types.get(receiver) == cookie[0]:
                        self._report_cookie_flags(outer, cookie[1])
                        continue
                if (
                    receiver in cookies
                    and outer.name in _COOKIE_FLAG_SETTERS
                    and len(outer.args) == 1
                ):
                    option = self.code[slice(*outer.args[0])].strip()
                    cookies[receiver][1][_COOKIE_FLAG_SETTERS[outer.name]] = (
                        _literal_bool(option)
                    )
                    continue
            assignment = re.fullmatch(
                rf"\s*(?P<name>{IDENT})\s*\.\s*(?P<flag>secure|isHttpOnly)\s*=\s*(?P<value>.*?)\s*",
                statement,
                re.DOTALL,
            )
            if assignment and assignment.group("name") in cookies:
                flag = "secure" if assignment.group("flag") == "secure" else "httpOnly"
                cookies[assignment.group("name")][1][flag] = _literal_bool(
                    assignment.group("value")
                )
                continue
            # An unmodelled use can alias, mutate or expire the cookie before
            # the response is written. Discard its previous known options.
            for identifier in IDENT_RE.findall(statement):
                cookies.pop(identifier.strip("`"), None)
            if declaration is not None:
                name = declaration.group("name").strip("`")
                response_types.pop(name, None)
                cookie = self._constructed_cookie(calls, start + declaration.end(), end)
                if cookie is not None:
                    cookies[name] = cookie

    def _constructed_cookie(self, calls: list[_Call], start: int, end: int):
        start = skip_space(self.code, start)
        for call in calls:
            if (
                call.receiver_start != start
                or len(call.args) != 2
                or call.close_paren >= end
                or self.code[call.close_paren + 1 : end].strip()
            ):
                continue
            spelling = call.receiver + "." + call.name if call.receiver else call.name
            owner = self._qualified_native(spelling)
            if owner not in _SERVLET_COOKIES:
                continue
            root = re.sub(r"[\s`]", "", spelling).split(".")[0]
            if self._encoder_shadowed(root, call.receiver_start):
                continue
            if (
                _sensitive_cookie(self._literal_value(*call.args[0]))
                and self._literal_value(*call.args[1]) != ""
            ):
                return _SERVLET_COOKIES[owner], {"secure": False, "httpOnly": False}
        return None

    def _check_ktor_cookie(self, call: _Call) -> None:
        positions = (
            "name",
            "value",
            "encoding",
            "maxAge",
            "expires",
            "domain",
            "path",
            "secure",
            "httpOnly",
        )
        arguments = {}
        for index, (raw_start, end) in enumerate(
            split_spans(self.code, call.open_paren + 1, call.close_paren)
        ):
            label = re.match(rf"\s*({IDENT})\s*=(?![=>])", self.code[raw_start:end])
            if label:
                arguments[label.group(1)] = (raw_start + label.end(), end)
            elif index < len(positions):
                arguments[positions[index]] = (raw_start, end)
        if (
            "name" not in arguments
            or "value" not in arguments
            or not _sensitive_cookie(self._literal_value(*arguments["name"]))
            or self._literal_value(*arguments["value"]) == ""
            or (
                "maxAge" in arguments
                and self.code[slice(*arguments["maxAge"])].strip() in {"0", "0L"}
            )
        ):
            return
        flags = {
            flag: _literal_bool(self.code[slice(*arguments[flag])].strip())
            if flag in arguments
            else False
            for flag in ("secure", "httpOnly")
        }
        self._report_cookie_flags(call, flags)

    def _scan_file_patterns(self) -> None:
        code = self.code
        for match in re.finditer(
            r"\b(?:enableDefaultTyping|enableDefaultTypingAsProperty)\s*\(", code
        ):
            self._add(
                "SKY-D233",
                "HIGH",
                "Jackson default typing lets JSON choose the class to create. Use activateDefaultTyping with an allowlisting PolymorphicTypeValidator.",
                match.start(),
                cwe="CWE-502",
            )
        for match in re.finditer(r"\bactivateDefaultTyping\s*\(", code):
            close = self.lexed.close_of(match.end() - 1)
            if (
                close != -1
                and "LaissezFaireSubTypeValidator" in code[match.end() : close]
            ):
                self._add(
                    "SKY-D233",
                    "HIGH",
                    "Jackson default typing with LaissezFaireSubTypeValidator accepts any class. Use a validator that allowlists your own types.",
                    match.start(),
                    cwe="CWE-502",
                )
        for match in _KRYO_OPEN_RE.finditer(code):
            self._add(
                "SKY-D233",
                "HIGH",
                "Kryo with registration turned off deserializes any class named in the input. Keep registration required and register expected classes.",
                match.start(),
                cwe="CWE-502",
            )

    def _scan_android(self) -> None:
        code = self.code
        enabled_scopes = set()
        for match in _JS_ENABLED_RE.finditer(code):
            enabled_scopes.add(self._scope_key(match.start()))
        for match in _JS_BRIDGE_RE.finditer(code):
            if self._scope_key(match.start()) in enabled_scopes:
                self._add(
                    "SKY-D257",
                    "HIGH",
                    "WebView exposes a Java object to JavaScript (addJavascriptInterface) while JavaScript is enabled. Any page the WebView loads can call its @JavascriptInterface methods; load only trusted content or remove the bridge.",
                    match.start(),
                    category="android_webview",
                    cwe="CWE-749",
                )
        for match in _FILE_URL_ACCESS_RE.finditer(code):
            self._add(
                "SKY-D258",
                "MEDIUM",
                "WebView lets file:// pages read local files or any origin (allowFileAccessFromFileURLs / allowUniversalAccessFromFileURLs). Keep these settings false.",
                match.start(),
                category="android_webview",
                cwe="CWE-200",
            )

    def _scope_key(self, offset: int) -> int:
        owner = self._owner(offset)
        if owner is None:
            return -1
        return owner.start

    def _receiver_type(self, call: _Call, state: State) -> str | None:
        receiver = call.receiver.strip()
        if not receiver:
            return None
        if re.fullmatch(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)", receiver):
            return "Runtime"
        if re.fullmatch(IDENT, receiver):
            name = receiver.strip("`")
            if name in state.types:
                return state.types[name]
            return None
        return self._expression_type(
            call.receiver_start, call.receiver_start + len(call.receiver), state
        )

    def _chain_root_type(self, receiver: str, state: State) -> str | None:
        root = _root_name(receiver)
        if root and root in state.types:
            return state.types[root]
        ctor = re.match(
            r"\s*(?P<type>[A-Z]\w*)\s*\.\s*(?:create|builder)\s*\(", receiver
        )
        if ctor:
            return ctor.group("type")
        return None

    def _expression_type(self, start: int, end: int, state: State) -> str | None:
        text = self.code[start:end].strip()
        if not text:
            return None
        scope = re.search(r"\.\s*(?:apply|also)\s*\{", text)
        if scope and matching_close(text, scope.end() - 1, "{", "}") == len(text) - 1:
            text = text[: scope.start()].rstrip()
        cast = re.search(r"\sas\??\s+[\w.<>?]+$", text)
        if cast:
            text = text[: cast.start()].rstrip()
        if re.fullmatch(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)", text):
            return "Runtime"
        ctor = re.fullmatch(
            rf"(?:[a-z_][\w]*\s*\.\s*)*(?P<type>[A-Z]\w*)(?:\s*\.\s*(?P<inner>[A-Z]\w*))?\s*(?:{GENERIC})?\s*\((?P<rest>[\s\S]*)\)",
            text,
        )
        if ctor and self._balanced_tail(text, ctor.start("rest") - 1):
            if ctor.group("inner"):
                return f"{ctor.group('type')}.{ctor.group('inner')}"
            return ctor.group("type")
        if re.fullmatch(IDENT, text) and text in state.types:
            return state.types[text]
        return _call_result_type(text)

    def _balanced_tail(self, text: str, open_index: int) -> bool:
        return matching_close(text, open_index, "(", ")") == len(text) - 1

    def _xml_for_chain(self, start: int, end: int, state: State) -> Xml | None:
        text = self.code[start:end].strip()
        if not text:
            return None
        root_match = re.match(
            r"^(?:[a-z_]\w*\s*\.\s*)*(?P<factory>[A-Z]\w*)\s*\.\s*(?P<method>\w+)\s*\(\s*\)",
            text,
        )
        xml = None
        rest = text
        if (
            root_match
            and root_match.group("factory") in models.XML_FACTORY_TYPES
            and root_match.group("method") in models.XML_FACTORY_METHODS
        ):
            kind = models.XML_FACTORY_TYPES[root_match.group("factory")]
            xml = Xml(kind=kind, settings={}, root_kind=kind)
            rest = text[root_match.end() :]
        else:
            ctor = re.match(r"^(?P<type>[A-Z]\w*)\s*\(\s*\)", text)
            if ctor and ctor.group("type") in models.XML_PARSER_CONSTRUCTORS:
                kind = models.XML_PARSER_CONSTRUCTORS[ctor.group("type")]
                xml = Xml(kind=kind, settings={}, root_kind=kind)
                rest = text[ctor.end() :]
            else:
                var = re.match(rf"^(?P<name>{IDENT})", text)
                if var and var.group("name") in state.xml:
                    if var.group("name") in state.xml_unknown:
                        return None
                    xml = state.xml[var.group("name")]
                    rest = text[var.end() :]
        if xml is None:
            return None
        for step in re.finditer(r"\.\s*(?P<method>\w+)\s*(?:\(\s*\))?", rest):
            method = step.group("method")
            if method == "xmlReader":
                method = "getXMLReader"
            derived = models.XML_DERIVED_OBJECTS.get((xml.kind, method))
            if derived is None:
                if rest[step.end() :].strip():
                    return None
                break
            xml = Xml(kind=derived, settings=xml.settings, root_kind=xml.root_kind)
        if rest.strip() and not re.fullmatch(
            r"(?:\s*\.\s*\w+\s*(?:\(\s*\))?)*\s*", rest
        ):
            return None
        return xml

    def _xml_setting_key(self, start: int, end: int) -> str | None:
        literal = self._literal_value(start, end)
        if literal is not None:
            return models.XML_SETTING_URIS.get(literal)
        text = self.code[start:end].strip()
        constant = re.fullmatch(
            r"(?:(?P<owner>[\w.]+)\s*\.\s*)?(?P<name>[A-Z_]+)", text
        )
        if constant and constant.group("name") in models.XML_SETTING_CONSTANTS:
            owner = constant.group("owner")
            if owner is None or owner in models.XML_CONSTANT_OWNERS:
                return models.XML_SETTING_CONSTANTS[constant.group("name")]
        return None

    def _xml_setting_value(self, start: int, end: int):
        text = self.code[start:end].strip()
        if text == "true":
            return True
        if text == "false":
            return False
        literal = self._literal_value(start, end)
        if literal is not None:
            return literal
        return _UNKNOWN

    def _is_bundled_input(self, start: int, end: int) -> bool:
        text = self.code[start:end]
        if self._literal_value(start, end) is not None:
            return True
        resource = re.search(
            r"\b(?:getResourceAsStream|getResource|getSystemResourceAsStream|getSystemResource|ClassPathResource)\s*\(",
            text,
        )
        if resource is None:
            return False
        open_paren = start + resource.end() - 1
        close_paren = self.lexed.close_of(open_paren)
        return all(
            self._is_constant_value(s, e)
            for s, e in split_spans(self.code, open_paren + 1, close_paren)
        )

    def _is_network_stream(self, start: int, end: int, state: State) -> bool:
        text = self.code[start:end]
        for match in re.finditer(
            rf"(?P<name>{IDENT})\s*\.\s*(?:getInputStream\s*\(\s*\)|inputStream\b)",
            text,
        ):
            name = match.group("name")
            if (
                name in state.request_vars
                or state.types.get(name) in models.SOCKET_TYPES
            ):
                return True
        return bool(re.search(r"\bcall\s*\.\s*receive(?:Stream|Channel)\b", text))

    def _taint_kinds(self, start: int, end: int, state: State) -> frozenset[str] | None:
        if not self._can_hold_request_data(start, end, state):
            return None
        safe = frozenset(
            kind for kind in _KINDS if not self._is_tainted(start, end, kind, state)
        )
        return safe if len(safe) < len(_KINDS) else None

    def _can_hold_request_data(self, start: int, end: int, state: State) -> bool:
        """A quick test: whether a name that stands for request data is used at all."""
        words = self.words.get((start, end))
        if words is None:
            words = self.words[start, end] = names_in(self.code[start:end])
        return any(
            not words.isdisjoint(names)
            for names in (
                _SOURCE_WORDS,
                state.tainted,
                state.request_vars,
                state.server_request_vars,
            )
        )

    def _is_tainted(self, start: int, end: int, kind: str, state: State) -> bool:
        if not self._can_hold_request_data(start, end, state):
            return False
        if kind == "xss":
            return any(
                self._hole_tainted(*hole, hole_kind, state, (start, end))
                for *hole, hole_kind in self._html_holes(start, end)
            )
        return self._hole_tainted(start, end, kind, state, (start, end))

    def _hole_tainted(
        self, start: int, end: int, kind: str, state: State, expression: Span
    ) -> bool:
        text = self._sanitized(start, end, kind, state, expression)
        if self._has_source(text, state):
            return True
        name_kind = kind
        if kind == _HTML_RAW:
            name_kind = None
        return bool(self._tainted_names_in_text(text, name_kind, state))

    def _html_holes(self, start: int, end: int) -> list[tuple[int, int, str]]:
        literals = self.lexed.strings_in(start, end)
        whole = [(start, end, "xss")]
        if not any("<" in literal.literal_text for literal in literals):
            return whole
        code = self.code
        parts = []
        spans = []
        depth = 0
        cursor = start
        position = start
        found = False
        for literal in literals:
            if literal.start < cursor:
                continue
            for char in code[cursor : literal.start]:
                if char in "([{":
                    depth += 1
                elif char in ")]}":
                    depth -= 1
            cursor = literal.start
            if depth:
                continue
            found = True
            if code[position : literal.start].strip(_HTML_JOINERS):
                parts.append(("value", (), False))
                spans.append((position, literal.start))
            for index, piece in enumerate(literal.texts):
                parts.append(("text", _string_text(piece, literal.raw)))
                if index < len(literal.exprs):
                    parts.append(("value", (), False))
                    spans.append(literal.exprs[index])
            position = literal.end
            cursor = literal.end
        if not found:
            return whole
        if code[position:end].strip(_HTML_JOINERS):
            parts.append(("value", (), False))
            spans.append((position, end))
        holes = []
        for (hole_start, hole_end), (level, _) in zip(spans, hole_requirements(parts)):
            holes.append((hole_start, hole_end, _html_kind(level)))
        return holes

    def _encoder_call_pattern(self) -> re.Pattern:
        names = set(_HTML_ENCODER_OWNERS) | _ESAPI_ENCODER_METHODS
        for bound, path in self.import_bindings.items():
            if _imported_encoder(path) is not None:
                names.add(bound)
        alternatives = "|".join(sorted(re.escape(name) for name in names))
        return re.compile(rf"\b(?P<name>{alternatives})\s*\(")

    def _encoder_shadowed(self, name: str, position: int) -> bool:
        return self.bindings.visible(name, position) is not None

    def _html_encoder_method(self, match: re.Match) -> str | None:
        if match.start() not in self.encoder_methods:
            self.encoder_methods[match.start()] = self._resolve_html_encoder(match)
        return self.encoder_methods[match.start()]

    def _resolve_html_encoder(self, match: re.Match) -> str | None:
        name = match.group("name")
        code = self.code
        index = match.start() - 1
        while index >= 0 and code[index] in " \t\r\n":
            index -= 1
        if index < 0 or code[index] != "." or (index > 0 and code[index - 1] == "."):
            return self._unqualified_encoder(name, match.start())
        receiver_end = index
        if index > 0 and code[index - 1] == "?":
            receiver_end = index - 1
        receiver_start = chain_start(code, receiver_end - 1, self.lexed)
        receiver = re.sub(r"\s+", "", code[receiver_start:receiver_end])
        if name in _ESAPI_ENCODER_METHODS:
            return self._esapi_encoder(name, receiver, match.start())
        root = receiver.split(".", 1)[0]
        if self._encoder_shadowed(root, match.start()):
            return None
        owners = _HTML_ENCODER_OWNERS.get(name)
        if owners is None:
            return None
        if receiver in owners:
            return name
        if receiver in self.origins.types:
            return None
        if self.import_bindings.get(receiver) in owners:
            return name
        return None

    def _unqualified_encoder(self, name: str, position: int) -> str | None:
        if name in self.origins.functions or self._encoder_shadowed(name, position):
            return None
        path = self.import_bindings.get(name)
        if path is None:
            return None
        return _imported_encoder(path)

    def _esapi_encoder(self, name: str, receiver: str, position: int) -> str | None:
        match = _ESAPI_RECEIVER_RE.fullmatch(receiver)
        if match:
            root = match.group("root")
            if self._encoder_shadowed(root.split(".", 1)[0], position):
                return None
            if root == _ESAPI_CLASS:
                return name
            if (
                self.import_bindings.get(root) == _ESAPI_CLASS
                and root not in self.origins.types
            ):
                return name
            return None
        if IDENT_RE.fullmatch(receiver):
            binding = self.bindings.visible(receiver, position)
            if binding:
                start = binding.start
                type_name = (binding.type or "").rstrip("?")
                resolved = self.import_bindings.get(type_name, type_name)
                if resolved == "org.owasp.esapi.Encoder":
                    return name
                root, _, method = type_name.rpartition(".")
                if method == "encoder" and not self._encoder_shadowed(root, start):
                    if self.import_bindings.get(root, root) == _ESAPI_CLASS:
                        return name
        return None

    def _tainted_names(
        self, start: int, end: int, state: State, kind: str | None = None
    ) -> set[str]:
        if start >= end:
            return set()
        return self._tainted_names_in_text(
            self._sanitized(start, end, "path", state), kind, state
        )

    def _tainted_names_in_text(
        self, text: str, kind: str | None, state: State
    ) -> set[str]:
        names = set()
        for match in IDENT_RE.finditer(text):
            name = match.group(0).strip("`")
            safe_kinds = state.tainted.get(name)
            if safe_kinds is None or (kind is not None and kind in safe_kinds):
                continue
            before = text[: match.start()].rstrip()
            if before.endswith(".") and not before.endswith(".."):
                continue
            after = text[match.end() :]
            if re.match(r"\s*=(?![=>])", after) and before.endswith(("(", ",")):
                continue
            if re.match(r"\s*:(?!:)", after):
                continue
            names.add(name)
        return names

    def _scalar_properties(self, start: int, end: int, state: State) -> Iterator[Span]:
        """Yield reads such as ``order.owner.id`` that end in a number or id."""
        for match in _PROPERTY_ROOT_RE.finditer(self.code, start, end):
            type_name = state.types.get(match.group("name").strip("`"))
            position = match.end()
            while type_name and (step := _PROPERTY_RE.match(self.code, position, end)):
                member = step.group("name").strip("`")
                declared = self._property_type(type_name, member)
                position = step.end()
                counted = type_name in _COUNTED_TYPES and member in _COUNTS
                if counted or (declared and self._is_scalar_type(declared)):
                    yield match.start(), position
                    break
                type_name = _simple_type(declared)

    def _property_type(self, type_name: str, name: str) -> str | None:
        """The declared type of a property, when this file declares the class."""
        found = [item for item in self.classes if item.name == type_name]
        if len(found) != 1 or type_name in self.import_bindings:
            return None
        return self._declared_property(found[0], name)

    def _declared_property(self, owner: _Class, name: str) -> str | None:
        if name in owner.properties:
            return owner.properties[name]
        binding = self.bindings.member((owner.start, owner.end), name)
        return binding.type if binding else None

    def _has_source(self, text: str, state: State) -> bool:
        if _KTOR_SOURCE_RE.search(text):
            return True
        request_names = state.request_vars | _REQUEST_NAMES
        for match in re.finditer(
            rf"(?P<name>{IDENT})\s*(?:\?|!!)?\s*\.\s*(?P<member>\w+)", text
        ):
            name = match.group("name")
            member = match.group("member")
            before = text[: match.start()].rstrip()
            if before.endswith("."):
                continue
            if name in request_names:
                following = text[match.end() :].lstrip()
                if member in REQUEST_SOURCE_METHODS and following.startswith("("):
                    return True
                if (
                    name in state.request_vars
                    and member in _SERVLET_PROPERTIES
                    and not following.startswith("(")
                ):
                    return True
            if name in state.server_request_vars and re.fullmatch(
                _SERVER_REQUEST_METHODS, member
            ):
                return True
        for match in re.finditer(r"\b(?P<method>\w+)\s*\(\s*(?P<arg>\w+)\s*[,)]", text):
            if match.group("method") in REQUEST_HELPER_METHODS and (
                match.group("arg") in state.request_vars
                or match.group("arg") in _REQUEST_NAMES
            ):
                return True
        return False

    def _sanitized(
        self,
        start: int,
        end: int,
        kind: str,
        state: State,
        expression: Span | None = None,
    ) -> str:
        """Blank every part of ``code[start:end]`` that is harmless for ``kind``.

        ``expression`` is the whole expression the part belongs to.
        """
        whole = expression or (start, end)
        harmless = [
            *self.reader.ignored(*whole, kind, self._scope(state)),
            *self._scalar_properties(start, end, state),
        ]
        if kind in ("xss", "xss_attr"):
            harmless.extend(self._encoded(start, end, kind))
        if kind == UNDER_ROOT:
            harmless.extend(self._plain_names(start, end, state))
        return _blanked(self.code, start, end, harmless)

    def _encoded(self, start: int, end: int, kind: str) -> Iterator[Span]:
        for match in self.encoder_call_re.finditer(self.code, start, end):
            method = self._html_encoder_method(match)
            if method is None or (kind == "xss_attr" and method in _TEXT_ONLY_ENCODERS):
                continue
            close = self.lexed.close_of(match.end() - 1)
            if close != -1:
                yield match.start(), close + 1

    def _plain_names(self, start: int, end: int, state: State) -> Iterator[Span]:
        """Yield paths proven to stay under a root, and file names without a path."""
        code = self.code
        proven = names_proven(state.facts, UNDER_ROOT)
        yield from occurrences(self.lexed, proven, (start, end))
        for match in _BASENAME_CALL_RE.finditer(code, start, end):
            close = self.lexed.close_of(match.end() - 1)
            if close != -1:
                yield match.start(), close + 1
        for match in _FILE_OF_RE.finditer(code, start, end):
            close = self.lexed.close_of(match.end() - 1)
            if -1 < close < end and _BASENAME_AFTER_RE.match(code[close + 1 : end]):
                yield match.start(), close + 1

    def _is_string_built_sql(self, start: int, end: int, state: State) -> bool:
        literals = self.lexed.strings_in(start, end)
        if not literals:
            return False
        if not any(_SQL_KEYWORD_RE.search(item.literal_text) for item in literals):
            return False
        for literal in literals:
            for expr_start, expr_end in literal.exprs:
                if not self._is_constant_expression(expr_start, expr_end, state):
                    return True
        masked = list(self.code[start:end])
        for literal in literals:
            for index in range(literal.start, literal.end):
                masked[index - start] = " "
        rest = "".join(masked)
        if "+" not in rest:
            return False
        operands = rest.replace("+", " ").strip()
        if not operands:
            return False
        return not self._is_constant_expression(start, end, state, ignore_strings=True)

    def _is_constant_expression(
        self, start: int, end: int, state: State, *, ignore_strings: bool = False
    ) -> bool:
        text = self._sanitized(start, end, "sql", state)
        if ignore_strings:
            chars = list(text)
            for literal in self.lexed.strings_in(start, end):
                for index in range(literal.start, literal.end):
                    chars[index - start] = " "
            text = "".join(chars)
        for match in IDENT_RE.finditer(text):
            name = match.group(0)
            before = text[: match.start()].rstrip()
            if before.endswith("."):
                continue
            if name in state.constants or name in {
                "trimIndent",
                "trimMargin",
                "true",
                "false",
                "null",
            }:
                continue
            return False
        return True

    def _is_program_value(self, start: int, end: int, state: State) -> bool:
        """Whether an assigned value is built from fixed text and numbers only."""
        text = self._sanitized(start, end, "sql", state)
        for match in IDENT_RE.finditer(text):
            name = match.group(0).strip("`")
            before = text[: match.start()].rstrip()
            if before.endswith(".") and not before.endswith(".."):
                if name not in _PURE_MEMBERS or not self.origins.is_library_member(
                    name
                ):
                    return False
            elif name not in state.constants and name not in _LITERAL_WORDS:
                return False
        return True

    def _is_constant_value(self, start: int, end: int) -> bool:
        text = self.code[start:end]
        for literal in self.lexed.strings_in(start, end):
            if literal.exprs:
                return False
        stripped = re.sub(r"\"[^\"]*\"|\"\"\"[\s\S]*?\"\"\"", "", text)
        stripped = re.sub(
            r"\b(?:arrayOf|listOf|mutableListOf|emptyArray|emptyList)\b", "", stripped
        )
        return re.fullmatch(r"[\s,()<>\w]*", stripped) is not None and not re.search(
            r"[A-Za-z_]", re.sub(r"<[^>]*>", "", stripped)
        )

    def _literal_value(self, start: int, end: int) -> str | None:
        if end == -1 or start >= end:
            return None
        text = self.code[start:end]
        offset = start + len(text) - len(text.lstrip())
        literal = self.lexed.string_at(offset)
        if literal is None or literal.exprs:
            return None
        if self.code[literal.end : end].strip():
            return None
        return literal.literal_text

    def _fixes_host(self, start: int, end: int, state: State) -> bool:
        text = self.code[start:end].strip()
        if not text:
            return False
        if re.fullmatch(IDENT, text) and text in state.fixed_host:
            return True
        offset = skip_space(self.code, start)
        literal = self.lexed.string_at(offset)
        if literal is not None:
            prefix = literal.prefix
            if not literal.exprs:
                prefix = literal.literal_text
            return models.url_prefix_fixes_host(prefix)
        wrapper = re.match(
            r"\s*(?:URI\s*\.\s*create|URI|URL|Url|java\s*\.\s*net\s*\.\s*(?:URI|URL))\s*\(",
            self.code[start:end],
        )
        if wrapper:
            open_paren = start + wrapper.end() - 1
            close = self.lexed.close_of(open_paren)
            spans = split_spans(self.code, open_paren + 1, close)
            if spans:
                return self._fixes_host(spans[0][0], spans[0][1], state)
        return False

    def _any_arg_tainted(
        self, args: list[tuple[int, int]], kind: str, state: State
    ) -> bool:
        return any(self._is_tainted(start, end, kind, state) for start, end in args)

    def _flatten_args(self, args: list[tuple[int, int]]) -> list[tuple[int, int]]:
        flat = []
        for start, end in args:
            inner = re.match(
                r"\s*(?:arrayOf|listOf|mutableListOf)\s*\(", self.code[start:end]
            )
            if inner:
                open_paren = start + inner.end() - 1
                close = self.lexed.close_of(open_paren)
                flat.extend(split_spans(self.code, open_paren + 1, close))
            else:
                flat.append((start, end))
        return flat


def _call_result_type(text: str) -> str | None:
    body = _BODY_AS_RE.search(text)
    if body:
        return body.group("type")
    last = re.search(rf"\.\s*(?P<method>{IDENT})\s*\([^()]*\)\s*$", text)
    return models.CALL_RESULT_TYPES.get(last.group("method")) if last else None


def _blanked(code: str, start: int, end: int, spans: Iterable[Span]) -> str:
    """``code[start:end]`` with spaces in place of ``spans``, lines kept."""
    chars = list(code[start:end])
    for first, last in spans:
        for index in range(max(first, start) - start, min(last, end) - start):
            if chars[index] not in "\n\r":
                chars[index] = " "
    return "".join(chars)


def _line_end(code: str, index: int) -> int:
    end = code.find("\n", index)
    return end if end != -1 else len(code)


def _literal_bool(text: str) -> bool | None:
    return {"true": True, "false": False}.get(text)


def _sensitive_cookie(name: str | None) -> bool:
    return (
        name is not None
        and re.sub(r"[^a-z0-9]", "", name.lower()) in _SENSITIVE_COOKIE_NAMES
    )


def _is_request_parameter(param: Param, type_name: str, function: _Function) -> bool:
    if param.annotations & models.NON_INPUT_PARAM_ANNOTATIONS:
        return False
    if param.annotations & REQUEST_PARAM_ANNOTATIONS:
        return True
    owner = function.owner
    handles_requests = (
        owner is not None
        and function.annotations & models.SPRING_HANDLER_ANNOTATIONS
        and owner.annotations & _SPRING_CONTROLLERS
    ) or function.annotations & models.JAXRS_HANDLER_ANNOTATIONS
    return type_name in models.UPLOAD_PARAM_TYPES or bool(
        handles_requests and type_name not in models.NON_INPUT_PARAM_TYPES
    )


def scan_kotlin_security(lexed: KotlinSource, file_path: str) -> list[dict]:
    return KotlinSecurityScanner(lexed, file_path).scan()


def _imported_encoder(path: str) -> str | None:
    owner, _, method = path.rpartition(".")
    if owner in _HTML_ENCODER_OWNERS.get(method, ()):
        return method
    return None


def _html_kind(level: int) -> str:
    if level == TEXT_SAFE:
        return "xss"
    if level == ATTR_SAFE:
        return "xss_attr"
    return _HTML_RAW


def _string_text(piece: str, raw: bool) -> str:
    if raw:
        return piece
    return _KOTLIN_ESCAPE_RE.sub(_unescape, piece)


def _unescape(match: re.Match) -> str:
    token = match.group(1)
    if len(token) == 5:
        return chr(int(token[1:], 16))
    return _KOTLIN_ESCAPES.get(token, token)


def _is_constructor(call: _Call) -> bool:
    if not call.name[:1].isupper():
        return False
    receiver = call.receiver.strip()
    return (
        not receiver
        or re.fullmatch(r"[a-z_]\w*(?:\s*\.\s*[a-z_]\w*)*", receiver) is not None
    )


def _simple_type(type_text: str | None) -> str:
    if not type_text:
        return ""
    text = type_text.strip().rstrip("?").strip()
    text = re.sub(GENERIC, "", text)
    text = text.split("=")[0].strip().rstrip("?")
    if "." in text:
        parts = text.split(".")
        if len(parts) >= 2 and parts[-2][:1].isupper():
            return ".".join(parts[-2:])
        return parts[-1]
    return text


def _last_segment(receiver: str) -> str:
    text = receiver.strip()
    if not text or not re.fullmatch(r"[\w.\s]+", text):
        return ""
    return text.replace(" ", "").split(".")[-1]


def _root_name(chain: str) -> str | None:
    match = re.match(rf"\s*(?:this\s*\.\s*)?(?P<name>{IDENT})", chain)
    if not match:
        return None
    return match.group("name").strip("`")


def _annotations_before(code: str, offset: int) -> set[str]:
    line_start = code.rfind("\n", 0, offset) + 1
    start = line_start
    end = line_start - 1
    while end > 0:
        prev_start = code.rfind("\n", 0, end) + 1
        line = code[prev_start:end].strip()
        if line.endswith(")") and not line.startswith("@"):
            open_paren = matching_open(
                code, prev_start + code[prev_start:end].rfind(")")
            )
            if open_paren == -1:
                break
            prev_start = code.rfind("\n", 0, open_paren) + 1
            line = code[prev_start:end].strip()
        if not _is_annotation_line(line):
            break
        start = prev_start
        end = prev_start - 1
    text = code[start:offset]
    return {
        match.group("name").split(".")[-1]
        for match in ANNOTATION_NAME_RE.finditer(text)
    }


def _is_annotation_line(line: str) -> bool:
    """Whether a line holds only annotations and modifiers of the next declaration."""
    rest = line
    while match := _ANNOTATION_HEAD_RE.match(rest):
        end = match.end()
        opener = rest[end - 1] if match.group("list") else rest[end : end + 1]
        if opener in {"(", "["}:
            opening = end - 1 if match.group("list") else end
            closing = matching_close(
                rest, opening, opener, ")" if opener == "(" else "]"
            )
            if closing == -1:
                return False
            end = closing + 1
        rest = rest[end:]
    return bool(line) and all(word in _MODIFIER_WORDS for word in rest.split())
