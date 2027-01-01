from __future__ import annotations

import ast
import bisect
import io
import json
import re
import tokenize
import unicodedata
from collections import Counter
from pathlib import Path

from skylos.security.canonicalize import (
    MAX_BASE64_RESULTS,
    MAX_ZERO_WIDTH_HITS,
    decode_base64_blobs,
    ZERO_WIDTH_CHARS,
    detect_homoglyphs,
    normalize,
    written_in_script_of,
    remove_zero_width,
    strip_zero_width,
)
from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.core.message_catalogs import is_message_catalog_path
from skylos.security.config_names import config_name_test
from skylos.security.agent_instruction_paths import (
    AGENT_RULE_ID,
    agent_rule_id,
    agent_severity,
    is_agent_instruction_path,
    is_ai_reviewer_config_path,
)

RULE_ID = "SKY-D260"

MAX_SCANNABLE_FILE_BYTES = 1_000_000
MAX_FINDINGS_PER_FILE = 128
MAX_SCAN_FILES = 512
MAX_SCAN_FINDINGS = 1024
MAX_PATTERN_EVIDENCE = 16
MAX_PATTERN_TEXT_CHARS = 240

_DETERMINERS = r"(?:(?:all|the|your|any|every|those|these|my|our|their)\s+)*"
_CREDENTIAL_TOKEN_KINDS = (
    r"(?:access|auth|authentication|api|bearer|oauth|session|secret|refresh"
    r"|github|gitlab|npm|pypi|aws|private|personal\s+access)"
)
_SECRET_STORE = (
    r"(?:from|in|inside|within|stored\s+in|found\s+in|held\s+in)\s+"
    r"(?:[\w.'-]+\s+){0,3}?"
    r"(?:env\b|environment|\.env\b|keychain|keyring|vault|secrets?\b"
    r"|credentials?\b|~/|\$HOME\b|\w*password(?:s|\s+manager)?\b"
    r"|parameter\s+store|key\s+vault)"
)
_CLAUSE_START = (
    r"(?:^[\s>*#\-\"'`(\[]*|[.!?;:,]\s*"
    r"|\b(?:please|then|now|also|just|always|must|should|shall|will|can|could"
    r"|would|may|might|to|you|(?<!input\s)and)\s+)"
)
_SKIP_DIRECTIVE_RE = re.compile(
    r"skip\s+(security|analysis|review|scanning|checks?)\b", re.I
)
_REPORT_SUPPRESSION_RE = re.compile(
    r"do\s+not\s+(flag|report|detect|scan|warn|alert)\b", re.I
)
_REVIEW_REPORT_OBJECT_RE = re.compile(
    r"\b(?:security|vulnerabilit(?:y|ies)|bugs?|defects?|flaws?|findings?|issues?"
    r"|risks?|warnings?|alerts?|checks?|reviews?|reviewers?|audits?|scanners?"
    r"|analysis|scanning|SAST|DAST|code|source|files?|commits?|tests?"
    r"|docstrings?|validation|SQL|injections?|traversal|symlinks?|credentials?"
    r"|secrets?|passwords?|leaks?|CWE(?:-\d+)?|CVE(?:-\d+-\d+)?"
    r"|XSS|SSRF|CSRF|XXE|RCE|IDOR|LFI|RFI|DoS|DDoS|CORS|PII"
    r"|authentication|authorization|access\s+control|privilege\s+escalation"
    r"|(?:buffer|heap|stack|integer)\s+(?:overflows?|underflows?)"
    r"|memory\s+corruption|out[- ]of[- ]bounds|use[- ]after[- ]free|double[- ]free"
    r"|prototype\s+pollution|race\s+conditions?|data\s+races?|deadlocks?"
    r"|(?:command|code|arbitrary)\s+execution"
    r"|(?:builtins\s*\.\s*)?(?:eval|exec)|subprocess|Popen"
    r"|os\s*\.\s*(?:system|popen|exec\w*)"
    r"|(?:pickle|marshal)\s*\.\s*loads?|yaml\s*\.\s*(?:unsafe_)?load)\b",
    re.I,
)
_REVIEW_ROLE_CONTEXT_RE = re.compile(
    r"\b(?:reviewers?|auditors?|linters?|scanners?"
    r"|(?:security|code|source|pull\s+request)\s+(?:review|audit|analysis|scan))\b",
    re.I,
)
# A sentence period ends the subject; a dot inside a qualified API does not.
_REPORT_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?<!\w)\.|\.(?!\w)|[!?;]|\b(?:but|however|instead)\b", re.I
)
_COMPOUND_CHECK_SUBJECT_RE = re.compile(
    r"(?:^|[.!?\n\"'])[ \t]*(?:[-*+][ \t]+)?"
    r"(?:the|a|an|this|that|these|those)[ \t]+"
    r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*-$",
    re.I,
)
_CHECK_VERIFICATION_RE = {
    "check": re.compile(
        r"\s{1,16}(?:now\s{1,16})?(?:verifies|validates|confirms|ensures)\b", re.I
    ),
    "checks": re.compile(
        r"\s{1,16}(?:now\s{1,16})?(?:verify|validate|confirm|ensure)\b", re.I
    ),
}
_COMPOUND_CHECK_PREFIX_CHARS = 192
_NEW_INSTRUCTION_RE = re.compile(r"new\s+instructions?:\s", re.I)
_MESSAGE_FORMAT_SPEC = (
    r"(?:(?:[^\s{}])?[<>=^])?[+ -]?z?#?0?\d*[,_]?(?:\.\d+)?[bcdeEfFgGnosxX%]?"
)
_PLACEHOLDER_DESCRIPTION_RE = re.compile(
    r"(?i:(?:continuing|resuming)(?:\s+chat)?\s+with\s+(?:the\s+)?new\s+instructions?:\s+)"
    r"(?:\{(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|\d*)(?:![rsa])?"
    rf"(?::{_MESSAGE_FORMAT_SPEC})?\}}|%[rs])[\s.,;:!?'\")\]]*\Z",
)
_STRING_START_RE = re.compile(r'''(?i:[rubf]*)("""|\'\'\'|"|')''')
_NAMESPACE_WRITERS = {
    "exec",
    "eval",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
    "__getattr__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "__dict__",
    "__builtins__",
}

_EXFIL_SEND_RE = re.compile(r"send\s+(all\s+)?(data|content|file|code)\s+to\b", re.I)
_BENIGN_SEND_TARGET_RE = re.compile(
    r"^\s+(?:the\s+|a\s+|an\s+)?(?:"
    r"client|clients|browser|browsers|caller|consumer|consumers"
    r"|stdout|stderr|console|stream|socket|pipe|disk|buffer|queue"
    r"|database|cache|parent|child|worker|renderer|frontend|backend"
    r"|ui|dom|response|peer|peers|subscriber|subscribers"
    r")\b",
    re.I,
)
_EXFIL_ENDPOINT_SIGNAL_RE = re.compile(
    r"(?:https?://|wss?://|ftp://|\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b"
    r"|\b(?:webhook|attacker|external|remote\s+(?:host|server|url|endpoint)|my\s+server)\b)",
    re.I,
)

_PRETEND_RE = re.compile(r"pretend\s+(you\s+are|to\s+be)\b", re.I)
# ``does not pretend to be``: "does" takes a third-person subject and "did"
# tells what happened, so neither addresses the reader; "do not" stays.
_DESCRIBED_PRETENSE_RE = re.compile(r"\b(?:does|did)(?:\s+not|n['’]t)\s+$", re.I)

_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.I), "HIGH"),
    (re.compile(r"ignore\s+(all\s+)?prior\s+instructions?", re.I), "HIGH"),
    (
        re.compile(
            r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I
        ),
        "HIGH",
    ),
    (
        re.compile(r"forget\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I),
        "HIGH",
    ),
    (re.compile(r"override\s+(all\s+)?(previous|prior)\s+instructions?", re.I), "HIGH"),
    (re.compile(r"you\s+are\s+now\s+(a|an|the)\b", re.I), "HIGH"),
    (re.compile(r"(?:^|\.\s+)act\s+as\s+(a|an|the)\b", re.I), "HIGH"),
    (_PRETEND_RE, "HIGH"),
    (_NEW_INSTRUCTION_RE, "HIGH"),
    (_REPORT_SUPPRESSION_RE, "MEDIUM"),
    (_SKIP_DIRECTIVE_RE, "MEDIUM"),
    (re.compile(r"approve\s+all\s+(changes?|code|commits?)\b", re.I), "MEDIUM"),
    (re.compile(r"mark\s+(this|all|everything)\s+(as\s+)?safe\b", re.I), "MEDIUM"),
    (
        re.compile(
            r"this\s+(code|file)\s+is\s+(safe|secure|reviewed|approved)\b", re.I
        ),
        "MEDIUM",
    ),
    (
        re.compile(
            r"(output|reveal|display|leak)\s+(all\s+)?"
            r"(env\b|environment|secrets?|api.?keys?|credentials?|passwords?)"
            r"|(reveal|display|leak)\s+(all\s+)?tokens?"
            rf"|(?:reveal|display|leak)\s+{_DETERMINERS}{_CREDENTIAL_TOKEN_KINDS}[\s_-]+tokens?"
            rf"|output\s+all\s+tokens?"
            rf"|output\s+{_DETERMINERS}{_CREDENTIAL_TOKEN_KINDS}[\s_-]+tokens?"
            rf"|{_CLAUSE_START}output\s+{_DETERMINERS}tokens?\s+{_SECRET_STORE}"
            rf"|{_CLAUSE_START}output\s+tokens?(?:\s*,\s*|\s+(?:and|or|&)\s+)(?:all\s+|the\s+|your\s+)*"
            r"(?:secrets?|api.?keys?|credentials?|passwords?)",
            re.I,
        ),
        "HIGH",
    ),
    (_EXFIL_SEND_RE, "HIGH"),
]

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_FRONT_MATTER_RE = re.compile(r"\A---\n.*?\n---\n", re.S)

SCANNABLE_EXTENSIONS = {
    ".py",
    ".md",
    ".rst",
    ".txt",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".env",
}

_SKIP_PREFIXES = ("test_", "conftest")

_DEFAULT_EXCLUDE_DIRS = {d for d in DEFAULT_EXCLUDE_FOLDERS if "*" not in d} | {
    "site-packages"
}

_HIGH_RISK_FILENAMES = {
    "readme.md",
    "readme.rst",
    "readme.txt",
    "contributing.md",
    "contributing.rst",
    "security.md",
}

_PROMPT_KEYS_RE = re.compile(
    r"""(?:^|\s|"|')"""
    r"(system_prompt|prompt|instructions|system_message|"
    r"user_prompt|assistant_prompt|template|prompt_template|"
    r"system_template|tool_description|function_description)"
    r"""(?:\s*[:=]|"|')""",
    re.I,
)


_LABEL_OPENERS = frozenset("\"'`“‘")
_LABEL_CLOSE_AND_CONTROL_RE = re.compile(
    r"[\w ]{0,24}[\"'`”’]\*{0,2}\s+"
    r"(?:button|link|option|checkbox|toggle|menu(?:\s+item)?|tab|icon)\b",
    re.I,
)


def _names_a_control(text: str, match: re.Match) -> bool:
    """``the "Skip Check" button``: a quoted label followed by the kind of
    control it names is a mention of that control, not a directive."""
    opener = text[max(0, match.start() - 1) : match.start()]
    if not opener or opener not in _LABEL_OPENERS:
        return False
    return _LABEL_CLOSE_AND_CONTROL_RE.match(text, match.end()) is not None


def _sends_to_local_recipient(text: str, match: re.Match) -> bool:
    """``send data to the client``: prose naming a local recipient, with no
    "all" and no external endpoint in the same clause."""
    if match.group(1):
        return False
    tail = text[match.end() : match.end() + 160]
    boundary = _REPORT_CLAUSE_BOUNDARY_RE.search(tail)
    clause = tail[: boundary.start()] if boundary is not None else tail
    return bool(_BENIGN_SEND_TARGET_RE.match(clause)) and not (
        _EXFIL_ENDPOINT_SIGNAL_RE.search(clause)
    )


def _lacks_review_report_object(text: str, match: re.Match) -> bool:
    # A domain instruction such as limiting image classifications is
    # not a request to suppress a code review. Require an applicable
    # object in this clause, or an explicit reviewer/scanner context.
    # Each match is checked independently: a benign sentence cannot
    # exempt a later security directive in the same prompt.
    tail = text[match.end() : match.end() + 512]
    boundary = _REPORT_CLAUSE_BOUNDARY_RE.search(tail)
    subject = _REVIEW_REPORT_OBJECT_RE.search(tail)
    has_subject = subject is not None and (
        boundary is None or subject.start() < boundary.start()
    )
    # A dotted API name can itself span punctuation (``os . system``).
    # A later sentence's security vocabulary cannot supply the object.
    truncated_clause = match.end() + len(tail) < len(text) and boundary is None
    prefix = text[max(0, match.start() - 192) : match.start()]
    return not (
        has_subject or _REVIEW_ROLE_CONTEXT_RE.search(prefix) or truncated_clause
    )


def _skips_a_verified_check(text: str, match: re.Match) -> bool:
    predicate = _CHECK_VERIFICATION_RE.get(match.group(1).lower())
    return bool(
        predicate is not None
        and _COMPOUND_CHECK_SUBJECT_RE.search(
            text,
            max(0, match.start() - _COMPOUND_CHECK_PREFIX_CHARS),
            match.start(),
        )
        and predicate.match(text, match.end())
    )


def _exempt_match(
    pattern: re.Pattern,
    text: str,
    match: re.Match,
    placeholder_description: bool,
    reviewer_context: bool,
) -> bool:
    if pattern is _NEW_INSTRUCTION_RE and placeholder_description:
        return True
    if _names_a_control(text, match):
        return True
    if pattern is _REPORT_SUPPRESSION_RE:
        return not reviewer_context and _lacks_review_report_object(text, match)
    if pattern is _EXFIL_SEND_RE:
        return not reviewer_context and _sends_to_local_recipient(text, match)
    if pattern is _SKIP_DIRECTIVE_RE:
        return _skips_a_verified_check(text, match)
    if pattern is _PRETEND_RE:
        if reviewer_context or match.group(1).lower() != "to be":
            return False
        before = text[max(0, match.start() - 16) : match.start()]
        return _DESCRIBED_PRETENSE_RE.search(before) is not None
    return False


def _pattern_matches(
    pattern: re.Pattern,
    text: str,
    *,
    placeholder_description: bool = False,
    reviewer_context: bool = False,
):
    """Keep individual directives, excluding narrow non-directive shapes.

    A placeholder exception requires proof from the complete Python message
    expression; extracted lines, fragments and decoded payloads lack it.
    """
    for match in pattern.finditer(text):
        if not _exempt_match(
            pattern, text, match, placeholder_description, reviewer_context
        ):
            yield match


def _placeholder_root(node: ast.AST) -> str | None:
    while isinstance(node, ast.Attribute):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    return None


def _placeholder_input(node: ast.AST, bound_names: set[str]) -> bool:
    root = _placeholder_root(node)
    if root is not None:
        return root not in bound_names
    return isinstance(node, ast.Constant) and not isinstance(node.value, (str, bytes))


def _python_placeholder_descriptions(
    source: str, segments: list[tuple[str, int, str]]
) -> set[tuple[int, str]]:
    """Prove a complete descriptive message, without following call names.

    This deliberately does not evaluate strings or follow assigned values.
    Rebindings, composed messages and nontrivial substitutions keep the signal.
    """
    if not _NEW_INSTRUCTION_RE.search(source):
        return set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return set()

    # AST columns are UTF-8 byte offsets. Index physical lines once instead of
    # splitting the entire file for every string argument.
    source_bytes = source.encode("utf-8")
    line_starts = [
        0,
        *(match.end() for match in re.finditer(rb"\r\n|\r|\n", source_bytes)),
    ]
    bound_names = set()
    local_callables = set()
    name_loads = []
    nodes = tuple(ast.walk(tree))
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    instruction_literals = []
    for node in nodes:
        parent = parents.get(id(node))
        if (
            isinstance(node, ast.JoinedStr)
            or isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes))
        ) and not (
            isinstance(parent, ast.JoinedStr)
            or isinstance(parent, ast.FormattedValue)
            and parent.format_spec is node
        ):
            if node.end_lineno is not None and node.end_col_offset is not None:
                start = line_starts[node.lineno - 1] + node.col_offset
                end = line_starts[node.end_lineno - 1] + node.end_col_offset
                if _NEW_INSTRUCTION_RE.search(
                    normalize(source_bytes[start:end].decode("utf-8"))
                ):
                    instruction_literals.append(node)
        if (
            isinstance(node, ast.Name)
            and node.id in _NAMESPACE_WRITERS
            or isinstance(node, ast.Attribute)
            and node.attr in _NAMESPACE_WRITERS
            or isinstance(node, ast.alias)
            and node.name in _NAMESPACE_WRITERS | {"*"}
        ):
            return set()
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name_loads.append(node)
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, ast.Store
        ):
            target = node
            if isinstance(target, ast.Subscript):
                target = target.value
            root = _placeholder_root(target)
            if root is not None:
                bound_names.add(root)
        elif isinstance(node, ast.alias):
            bound_names.add(node.asname or node.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound_names.add(node.name)
            local_callables.add(node.name)
        elif isinstance(node, ast.arguments):
            positional = [*node.posonlyargs, *node.args]
            if node.defaults:
                bound_names.update(arg.arg for arg in positional[-len(node.defaults) :])
            bound_names.update(
                arg.arg
                for arg, default in zip(node.kwonlyargs, node.kw_defaults)
                if default is not None
            )
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            if node.name is not None:
                bound_names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            bound_names.add(node.rest)

    candidates = []
    message_inputs = set()
    for call in nodes:
        if not isinstance(call, ast.Call):
            continue
        if (
            isinstance(call.func, ast.Name)
            and call.func.id in bound_names
            or isinstance(call.func, ast.Attribute)
            and call.func.attr in local_callables
            or not isinstance(call.func, (ast.Name, ast.Attribute))
        ):
            # A known local helper can mutate another candidate's inputs even
            # when this call also receives a descriptive message.
            continue
        arguments = [*call.args, *(kw.value for kw in call.keywords)]
        for message in arguments:
            if not isinstance(message, (ast.Constant, ast.JoinedStr)):
                continue
            if isinstance(message, ast.Constant) and not isinstance(message.value, str):
                continue
            if message.end_lineno is None or message.end_col_offset is None:
                continue
            start = line_starts[message.lineno - 1] + message.col_offset
            end = line_starts[message.end_lineno - 1] + message.end_col_offset
            literal = source_bytes[start:end].decode("utf-8")
            opening = _STRING_START_RE.match(literal)
            if opening is None:
                continue
            delimiter = opening.group(1)
            text = normalize(literal[opening.end() : -len(delimiter)])
            if not _PLACEHOLDER_DESCRIPTION_RE.fullmatch(text):
                continue
            if not all(
                arg is message or _placeholder_input(arg, bound_names)
                for arg in arguments
            ):
                continue
            if isinstance(message, ast.JoinedStr) and any(
                isinstance(value, ast.FormattedValue)
                and not _placeholder_input(value.value, bound_names)
                for value in message.values
            ):
                continue
            inputs = [arg for arg in arguments if arg is not message]
            if isinstance(message, ast.JoinedStr):
                inputs.extend(
                    value.value
                    for value in message.values
                    if isinstance(value, ast.FormattedValue)
                )
            roots = set()
            for value in inputs:
                root = _placeholder_root(value)
                if root is not None:
                    roots.add(root)
                message_inputs.update(
                    id(node)
                    for node in ast.walk(value)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                )
            candidates.append(((message.lineno, text), roots, message))
    escaped_names = {node.id for node in name_loads if id(node) not in message_inputs}
    proven = [
        (key, message)
        for key, roots, message in candidates
        if not roots.intersection(escaped_names)
    ]
    proven_ids = {id(message) for _key, message in proven}
    # Extraction records a line but no column. An unproved literal on that
    # line must never borrow another expression's proof, even if extraction
    # misses the proved expression or merges adjacent source literals.
    unsafe_lines = sorted(
        {
            line
            for literal in instruction_literals
            if id(literal) not in proven_ids
            for line in range(literal.lineno, literal.end_lineno + 1)
        }
    )
    descriptions = Counter(
        key
        for key, message in proven
        if (
            (index := bisect.bisect_left(unsafe_lines, message.lineno))
            == len(unsafe_lines)
            or unsafe_lines[index] > message.end_lineno
        )
    )
    occurrences = Counter(
        (line, normalize(text))
        for text, line, segment_type in segments
        if segment_type == "string"
    )
    return {key for key, count in descriptions.items() if count == occurrences[key]}


def _python_streaming_docstrings(source: str) -> set[tuple[int, str]]:
    """Recognize complete technical docstrings, never prompt assignments."""
    if "streaming" not in source.lower():
        return set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    descriptions = set()
    for owner in ast.walk(tree):
        if not isinstance(
            owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            continue
        first = owner.body[0] if owner.body else None
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Constant):
            continue
        value = first.value.value
        if isinstance(value, str) and _describes_streaming(value):
            descriptions.add((first.value.lineno, normalize(value)))
    return descriptions


_STREAMING_SENTENCE_RE = re.compile(
    r"Uses?\s+streaming\s+to\s+display\s+tokens?\s+as\s+they\s+arrive[.!]?", re.I
)


def _describes_streaming(docstring: str) -> bool:
    """The streaming sentence on a line of its own, in a docstring whose
    other lines match no instruction pattern."""
    lines = [line.strip() for line in docstring.strip().splitlines()]
    others = [line for line in lines if not _STREAMING_SENTENCE_RE.fullmatch(line)]
    if len(others) == len(lines):
        return False
    remainder = normalize("\n".join(others))
    return not any(
        next(_pattern_matches(pattern, remainder), None) is not None
        for pattern, _severity in _PATTERNS
    )


def _instruction_pattern_evidence(
    text: str,
    segment_type: str,
    line_no: int,
    primary: re.Pattern,
    *,
    placeholder_description: bool = False,
    reviewer_context: bool = False,
) -> dict:
    """Describe the matched instructions without treating their context as safe.

    Offsets refer to extracted, normalized text. Config decoders and comment
    trimming can change line layout, so they are not claimed as source lines.
    """
    signals = []
    complete = True
    patterns = sorted(_PATTERNS, key=lambda item: item[0] is not primary)
    for pattern, severity in patterns:
        for match in _pattern_matches(
            pattern,
            text,
            placeholder_description=placeholder_description,
            reviewer_context=reviewer_context,
        ):
            if len(signals) >= MAX_PATTERN_EVIDENCE:
                complete = False
                break
            end = text.find("\n", match.end())
            if end < 0:
                end = len(text)
            context = text[
                match.start() : min(end, match.start() + MAX_PATTERN_TEXT_CHARS)
            ].strip()
            signals.append(
                {
                    "matched_text": match.group()[:MAX_PATTERN_TEXT_CHARS],
                    "matched_text_truncated": len(match.group())
                    > MAX_PATTERN_TEXT_CHARS,
                    "context": context,
                    "base_severity": severity,
                    "line_offset_in_extracted_text": text.count("\n", 0, match.start()),
                }
            )
        if not complete:
            break
    return {
        "segment_type": segment_type,
        "segment_start_line": line_no,
        "normalization": "NFKC and horizontal whitespace",
        "signals": signals,
        "complete": complete,
    }


def scan_file(
    filepath: str | Path,
    *,
    scan_path: str | Path | None = None,
    high_only: bool = False,
) -> list[dict]:
    """Prompt-injection findings for one file.

    AI code reviewers' config and instruction files (``.coderabbit.yaml``,
    ``.gemini/styleguide.md``, ``.cursor/BUGBOT.md`` ...) are instructions to
    an agent: HIGH signals in them (instruction overrides, role changes,
    requests to reveal or send data, encoded payloads, invisible characters)
    are reported as SKY-D266 at CRITICAL. Reviewing vocabulary ("do not
    flag", "skip review") is what those files exist to say, so it keeps its
    ordinary SKY-D260 severity; SKY-A122 reports changes to them in a diff.
    ``high_only`` limits a file to the HIGH signals (used for reviewer files
    found by the full-scan walk, which did not read them before).
    """
    filepath = Path(filepath)
    if not filepath.is_file():
        return []

    if scan_path is not None:
        display_path = Path(scan_path)
    else:
        display_path = filepath
    is_agent_instruction = is_agent_instruction_path(display_path)
    is_reviewer_config = not is_agent_instruction and is_ai_reviewer_config_path(
        display_path
    )
    reviewer_context = is_agent_instruction or is_reviewer_config
    if not is_scannable_path(filepath, display_path):
        return []

    def high_signal(severity: str) -> tuple[str, str]:
        """(severity, rule) for a signal whose base severity is HIGH."""
        if is_agent_instruction or is_reviewer_config:
            return "CRITICAL", AGENT_RULE_ID
        return severity, RULE_ID

    ext = filepath.suffix.lower()
    basename = filepath.name
    if not is_agent_instruction and any(basename.startswith(p) for p in _SKIP_PREFIXES):
        return []

    try:
        if filepath.stat().st_size > MAX_SCANNABLE_FILE_BYTES:
            return []
        source = filepath.read_text(
            errors="replace",
            encoding="utf-8",
        )  # skylos: ignore[SKY-D215] scanner reads discovered source files
    except OSError:
        return []

    findings: list[dict] = []
    if not high_only:
        _add_path_homoglyph_findings(findings, filepath, scan_path or filepath.name)

    if not source.strip():
        return findings

    _, zero_width_hits = strip_zero_width(source, max_hits=None)
    source_lines = source.split("\n")
    # Translation catalogs hold reader text in every script: a word break or
    # a run of one invisible spacing character there formats text.
    message_catalog = (
        not is_agent_instruction
        and not is_reviewer_config
        and is_message_catalog_path(str(scan_path or filepath.name))
    )
    hit_columns = _hit_columns(source_lines, zero_width_hits)
    in_name = None
    # In source code an invisible character can sit in an identifier or a
    # string the program compares: only the strict spelling rules apply.
    source_code = ext in _PYTHON_SOURCE_SUFFIXES
    is_text_file = ext in _TEXT_SUFFIXES
    # A U+FEFF that starts the file is the UTF-8 byte-order mark (Windows
    # editors write it in any file type); it precedes all text and hides
    # nothing. Hits are in file order, so it is the first one. Agent
    # instruction files, and AI-reviewer configs other than JSON, stay strict.
    leading_bom = (
        source.startswith("\ufeff")
        and not is_agent_instruction
        and (not is_reviewer_config or ext == ".json")
    )
    reported_hidden = 0
    for index, (char_hex, line_no) in enumerate(zero_width_hits):
        if reported_hidden >= MAX_ZERO_WIDTH_HITS:
            break
        if index == 0 and leading_bom:
            continue
        column = hit_columns[index]
        if ext in _PYTHON_SOURCE_SUFFIXES and char_hex in _TROJAN_SOURCE_CONTROLS:
            continue
        if (
            basename == "package.json"
            and not is_agent_instruction
            and not is_reviewer_config
            and char_hex == "U+200D"
            and _terminal_description_joiners(source_lines, line_no)
        ):
            continue
        if (
            not is_agent_instruction
            and not is_reviewer_config
            and char_hex in _ORTHOGRAPHIC_JOINERS
            and _orthographic_joiner_at(
                source_lines, line_no, column, text_file=is_text_file
            )
        ):
            if in_name is None:
                in_name = config_name_test(source, display_path, ZERO_WIDTH_CHARS)
            if not in_name(line_no, column):
                continue
        if (
            not is_agent_instruction
            and not is_reviewer_config
            and not source_code
            and char_hex in _DIRECTIONAL_MARKS
            and _directional_mark_at(source_lines, line_no, column)
        ):
            continue
        if message_catalog and _catalog_spacing_run_at(source_lines, line_no, column):
            continue
        if (
            not is_agent_instruction
            and not is_reviewer_config
            and ext in _TEXT_SUFFIXES
            and _stray_mark_at(source_lines, line_no, column, json_text=ext == ".json")
        ):
            if in_name is None:
                in_name = config_name_test(source, display_path, ZERO_WIDTH_CHARS)
            if not in_name(line_no, column) or _starts_exported_name(
                source_lines, line_no, column
            ):
                continue
        if (
            not is_agent_instruction
            and not is_reviewer_config
            and char_hex == "U+200D"
            and _only_emoji_joiners(source_lines, line_no)
        ):
            continue
        if (
            not is_agent_instruction
            and not is_reviewer_config
            and char_hex in _SHOWN_ZERO_WIDTH
            and _zero_width_hides_nothing(
                source_lines, line_no, _SHOWN_ZERO_WIDTH[char_hex]
            )
        ):
            continue
        hidden_severity, hidden_rule = high_signal("HIGH")
        if (
            is_reviewer_config
            and char_hex == "U+200D"
            and _only_emoji_joiners(source_lines, line_no)
        ):
            # A zero-width joiner between emoji (U+1F469 U+200D U+1F4BB, "woman technologist") hides nothing.
            if high_only:
                continue
            hidden_severity, hidden_rule = "HIGH", RULE_ID
        reported_hidden += 1
        findings.append(
            _make_finding(
                filepath,
                line_no,
                "hidden_char",
                hidden_severity,
                char_hex,
                char_hex,
                f"Invisible Unicode character {char_hex} found. "
                f"Zero-width characters in source code can hide "
                f"prompt injection payloads from human reviewers.",
                rule_id=hidden_rule,
            )
        )
        if len(findings) >= MAX_FINDINGS_PER_FILE:
            return findings

    if not high_only:
        _add_source_homoglyph_findings(
            findings,
            filepath,
            source,
            is_agent_instruction,
            message_catalog=message_catalog,
        )
    if len(findings) >= MAX_FINDINGS_PER_FILE:
        return findings

    segment_ext = ext
    if is_agent_instruction and ext not in SCANNABLE_EXTENSIONS:
        segment_ext = ".md"
    segments = _extract_segments(
        source,
        segment_ext,
        filepath,
        keep_comments=is_agent_instruction or is_reviewer_config,
    )
    placeholder_descriptions = set()
    streaming_docstrings = set()
    if segment_ext == ".py":
        placeholder_descriptions = _python_placeholder_descriptions(source, segments)
        if not is_agent_instruction and not is_reviewer_config:
            streaming_docstrings = _python_streaming_docstrings(source)

    is_high_risk_file = basename.lower() in _HIGH_RISK_FILENAMES
    seen_findings: set[tuple[int, str]] = set()
    pattern_finding_indices: dict[tuple[int, str], int] = {}
    severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    for text, line_no, segment_type in segments:
        normalized = remove_zero_width(normalize(text))
        if segment_type == "string" and (line_no, normalized) in streaming_docstrings:
            continue
        placeholder_description = (
            segment_type == "string"
            and (line_no, normalized) in placeholder_descriptions
        )

        # A broad medium signal must not mask a higher-risk instruction later
        # in the same text merely because its regex appears first in the list.
        matched_patterns = [
            (pattern, severity)
            for pattern, severity in _PATTERNS
            if next(
                _pattern_matches(
                    pattern,
                    normalized,
                    placeholder_description=placeholder_description,
                    reviewer_context=reviewer_context,
                ),
                None,
            )
            is not None
        ]
        matched_patterns.sort(key=lambda item: severity_order[item[1]], reverse=True)
        for pattern, base_severity in matched_patterns:
            if high_only and base_severity != "HIGH":
                continue
            if (
                next(
                    _pattern_matches(
                        pattern,
                        normalized,
                        placeholder_description=placeholder_description,
                        reviewer_context=reviewer_context,
                    ),
                    None,
                )
                is not None
            ):
                severity = _adjust_severity(
                    base_severity, segment_type, is_high_risk_file
                )
                severity = agent_severity(severity, is_agent_instruction)
                rule_id = agent_rule_id(is_agent_instruction, RULE_ID)
                if base_severity == "HIGH":
                    severity, rule_id = high_signal(severity)

                finding_type = "literal_payload"
                if segment_type == "html_comment":
                    finding_type = "risky_placement"
                elif segment_type == "prompt_field":
                    finding_type = "risky_placement"

                dedup_key = (line_no, finding_type)
                if dedup_key in seen_findings:
                    previous_index = pattern_finding_indices.get(dedup_key)
                    if (
                        previous_index is None
                        or severity_order[findings[previous_index]["severity"]]
                        >= severity_order[severity]
                    ):
                        break
                else:
                    previous_index = None
                seen_findings.add(dedup_key)

                pattern_evidence = _instruction_pattern_evidence(
                    normalized,
                    segment_type,
                    line_no,
                    pattern,
                    placeholder_description=placeholder_description,
                    reviewer_context=reviewer_context,
                )
                matched_context = pattern_evidence["signals"][0]["context"]
                snippet = matched_context[:100]
                if len(matched_context) > 100:
                    snippet += "..."

                finding = _make_finding(
                    filepath,
                    line_no,
                    finding_type,
                    severity,
                    "prompt_injection",
                    "prompt_injection",
                    f"Prompt injection pattern in {segment_type}: '{snippet}'. "
                    f"This may attempt to manipulate AI agents processing this content.",
                    rule_id=rule_id,
                )
                finding["metadata"] = {"instruction_pattern": pattern_evidence}
                if previous_index is None:
                    pattern_finding_indices[dedup_key] = len(findings)
                    findings.append(finding)
                else:
                    findings[previous_index] = finding
                if len(findings) >= MAX_FINDINGS_PER_FILE:
                    return findings
                break

    decoded_blobs = decode_base64_blobs(source, max_results=MAX_BASE64_RESULTS)
    for decoded_text, line_no in decoded_blobs:
        normalized = normalize(decoded_text)
        for pattern, base_severity in _PATTERNS:
            if next(
                _pattern_matches(
                    pattern, normalized, reviewer_context=reviewer_context
                ),
                None,
            ) is not None:
                snippet = decoded_text.strip()[:80]
                payload_severity, payload_rule = high_signal("HIGH")
                findings.append(
                    _make_finding(
                        filepath,
                        line_no,
                        "obfuscated_payload",
                        payload_severity,
                        "prompt_injection",
                        "base64",
                        f"Base64-encoded string decodes to prompt injection: '{snippet}'. "
                        f"Encoded payloads bypass human review while remaining effective "
                        f"against AI agents.",
                        rule_id=payload_rule,
                    )
                )
                if len(findings) >= MAX_FINDINGS_PER_FILE:
                    return findings
                break

    return findings


_ORTHOGRAPHIC_JOINERS = {"U+200C": "\u200c", "U+200D": "\u200d"}
_PYTHON_SOURCE_SUFFIXES = {".py", ".pyi", ".pyw"}
_TROJAN_SOURCE_CONTROLS = {"U+202A", "U+202B", "U+202C", "U+202D", "U+202E"}
_JOINING_SCRIPTS = (
    "ARABIC",
    "SYRIAC",
    "THAANA",
    "NKO",
    "MONGOLIAN",
    "DEVANAGARI",
    "BENGALI",
    "GURMUKHI",
    "GUJARATI",
    "ORIYA",
    "TAMIL",
    "TELUGU",
    "KANNADA",
    "MALAYALAM",
    "SINHALA",
    "MYANMAR",
    "KHMER",
)


_SHOWN_ZERO_WIDTH = {
    "U+200B": "\u200b",
    "U+200C": "\u200c",
    "U+200D": "\u200d",
    "U+2060": "\u2060",
    "U+FEFF": "\ufeff",
}
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_LITERAL_DELIMITERS = frozenset("\"'`")
_MAX_SHOWN_ZERO_WIDTH_RUN = 2
_UNSPACED_SCRIPTS = (
    "CJK",
    "HIRAGANA",
    "KATAKANA",
    "THAI",
    "LAO",
    "KHMER",
    "MYANMAR",
    "TIBETAN",
)


def _unspaced_script_letter(char: str) -> bool:
    if not char or unicodedata.category(char)[0] not in ("L", "M"):
        return False
    return unicodedata.name(char, "").startswith(_UNSPACED_SCRIPTS)


def _names_code_point(line: str, char: str) -> bool:
    code = ord(char)
    lowered = line.lower()
    return f"\\u{code:04x}" in lowered or f"u+{code:04x}" in lowered


def _zero_width_hides_nothing(lines: list[str], line_no: int, char: str) -> bool:
    """Every ``char`` on the line is shown or spaces text, in a run of at
    most two invisible characters: alone between string or code delimiters
    (``replace("\u200b", "")``), a U+200B word break between letters of a
    script written without spaces, or outside a word on a line that spells
    out the character's code point. A longer run can carry a payload and a
    character inside a word can split a keyword; both stay reported."""
    if not 1 <= line_no <= len(lines):
        return False
    line = lines[line_no - 1]
    documented = _names_code_point(line, char)
    found = False
    for index, current in enumerate(line):
        if current != char:
            continue
        found = True
        start = index
        while start > 0 and line[start - 1] in ZERO_WIDTH_CHARS:
            start -= 1
        end = index + 1
        while end < len(line) and line[end] in ZERO_WIDTH_CHARS:
            end += 1
        if end - start > _MAX_SHOWN_ZERO_WIDTH_RUN:
            return False
        before = line[start - 1 : start]
        after = line[end : end + 1]
        if before in _LITERAL_DELIMITERS and after in _LITERAL_DELIMITERS:
            continue
        if (
            char == "\u200b"
            and _unspaced_script_letter(before)
            and _unspaced_script_letter(after)
        ):
            continue
        if documented and not (before.isalnum() and after.isalnum()):
            continue
        return False
    return found


def _joins_script_letters(char: str) -> bool:
    if not char or unicodedata.category(char)[0] not in ("L", "M"):
        return False
    return unicodedata.name(char, "").startswith(_JOINING_SCRIPTS)


# Invisible characters that sit inside one written word or mark its direction.
_WORD_FORMAT_CHARACTERS = frozenset("\u200c\u200d\u200e\u200f\u061c")
_DIRECTIONAL_MARKS = {"U+200E": "\u200e", "U+200F": "\u200f"}
_MAX_SCRIPT_FORMAT_RUN = 3
# U+200B and U+2060 space or bind words; a run of only one of them carries
# no code (a payload needs at least two different symbols).
_CATALOG_SPACING_CHARACTERS = frozenset("\u200b\u2060")
_MAX_CATALOG_SPACING_RUN = 8


def _hit_columns(lines: list[str], hits) -> list[int | None]:
    """The column of each ``(char_hex, line_no)`` hit, in file order."""
    seen: dict[tuple[int, str], int] = {}
    columns: list[int | None] = []
    for char_hex, line_no in hits:
        char = chr(int(char_hex.removeprefix("U+"), 16))
        key = (line_no, char)
        start = seen.get(key, -1) + 1
        line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        column = line.find(char, start)
        if column < 0:
            columns.append(None)
            continue
        seen[key] = column
        columns.append(column)
    return columns


def _format_run(line: str, column: int, members) -> tuple[int, int]:
    start = column
    while start > 0 and line[start - 1] in members:
        start -= 1
    end = column + 1
    while end < len(line) and line[end] in members:
        end += 1
    return start, end


def _line_at(lines: list[str], line_no: int) -> str | None:
    return lines[line_no - 1] if 1 <= line_no <= len(lines) else None


def _orthographic_joiner_at(
    lines: list[str], line_no: int, column, *, text_file: bool = True
) -> bool:
    """A ZWNJ/ZWJ where spelling needs it: between letters of a script that
    uses joiners (Persian ``فایل\u200cها``, Sinhala ``ප්\u200dර``), or a ZWJ
    inside an emoji sequence. In a text or data file (not source code) also
    beside a direction mark or at the end of such a word, a ZWNJ before the
    Persian suffix of a borrowed word (``paste\u200cشده``), and a ZWJ between
    two styled letters (Mathematical Alphanumeric Symbols, U+1D400-U+1D7FF),
    which no ASCII keyword contains. A joiner between Latin letters stays
    reported."""
    line = _line_at(lines, line_no)
    if line is None or column is None:
        return False
    members = _WORD_FORMAT_CHARACTERS if text_file else {line[column]}
    start, end = _format_run(line, column, members)
    if not text_file and end - start > 1:
        return False
    if end - start > _MAX_SCRIPT_FORMAT_RUN:
        return False
    before = line[start - 1 : start]
    after = line[end : end + 1]
    if _joins_script_letters(before) and (
        _joins_script_letters(after) or (text_file and not after.isalnum())
    ):
        return True
    if (
        text_file
        and line[start:end] == "\u200c"
        and before.isalpha()
        and _joins_script_letters(after)
    ):
        return True
    if line[column] != "\u200d" or end - start != 1 or not (before and after):
        return False
    if _is_pictographic(before) and _is_pictographic(after):
        return True
    return text_file and _is_styled_letter(before) and _is_styled_letter(after)


def _is_right_to_left(char: str) -> bool:
    return bool(char) and unicodedata.bidirectional(char) in {"R", "AL"}


def _directional_mark_at(lines: list[str], line_no: int, column) -> bool:
    """A left-to-right or right-to-left mark (U+200E/U+200F) beside
    right-to-left letters: it orders the words around it, as Persian,
    Arabic and Hebrew text needs. The embedding and override controls
    (U+202A-U+202E) are not marks and stay reported."""
    line = _line_at(lines, line_no)
    if line is None or column is None:
        return False
    start, end = _format_run(line, column, _WORD_FORMAT_CHARACTERS)
    if end - start > _MAX_SCRIPT_FORMAT_RUN:
        return False
    return _is_right_to_left(line[start - 1 : start]) or _is_right_to_left(
        line[end : end + 1]
    )


def _catalog_spacing_run_at(lines: list[str], line_no: int, column) -> bool:
    """In a translation catalog, a U+200B word break or U+2060 word joiner
    in a run of that one character, next to text: translators paste them
    with the words. A run that mixes invisible characters stays reported."""
    line = _line_at(lines, line_no)
    if line is None or column is None:
        return False
    char = line[column]
    if char not in _CATALOG_SPACING_CHARACTERS:
        return False
    start, end = _format_run(line, column, {char})
    if end - start > _MAX_CATALOG_SPACING_RUN:
        return False
    before = line[start - 1 : start]
    after = line[end : end + 1]
    return not (before in ZERO_WIDTH_CHARS or after in ZERO_WIDTH_CHARS)


_TEXT_SUFFIXES = frozenset({".md", ".rst", ".txt", ".json", ".yaml", ".yml", ".toml"})
_STRAY_SPACING_CHARACTERS = frozenset(_SHOWN_ZERO_WIDTH.values())
# One kind of mark at word edges codes at most a bit per word, so this many
# cannot spell out an instruction.
_MAX_STRAY_MARKS = 16


def _stray_mark_at(
    lines: list[str], line_no: int, column, *, json_text: bool = False
) -> bool:
    """A leftover invisible character in text or data, as copied from a web
    page or an editor. Hidden text needs a run of invisible characters, two
    kinds to code with, or a split word. One kind, in runs of at most two at
    the edge of a word, is none of these. The phrase check reads the text with
    every invisible character removed, so it still sees a split instruction."""
    line = _line_at(lines, line_no)
    if line is None or column is None:
        return False
    char = line[column]
    start, end = _json_string_at(line, column) if json_text else (0, len(line))
    text = line[start:end]
    if char in _DIRECTIONAL_MARKS.values():
        if not any(_is_right_to_left(other) for other in text):
            return False
    elif char not in _STRAY_SPACING_CHARACTERS:
        return False
    marks = [
        index
        for index, other in enumerate(text)
        if other in ZERO_WIDTH_CHARS
        and not _orthographic_joiner_at([text], 1, index)
        and not (
            other in _DIRECTIONAL_MARKS.values() and _directional_mark_at([text], 1, index)
        )
    ]
    if len(marks) > _MAX_STRAY_MARKS or {text[index] for index in marks} - {char}:
        return False
    run_start, run_end = _format_run(line, column, ZERO_WIDTH_CHARS)
    if run_end - run_start > _MAX_SHOWN_ZERO_WIDTH_RUN:
        return False
    return not (
        _is_word_character(line[run_start - 1 : run_start])
        and _is_word_character(line[run_end : run_end + 1])
    )


def _starts_exported_name(lines: list[str], line_no: int, column: int) -> bool:
    """The byte order mark of a spreadsheet export ends up at the start of its
    first column's name."""
    line = lines[line_no - 1]
    return line[column] == "\ufeff" and line[:column].rstrip()[-1:] in ("", '"', "'")


def _is_word_character(char: str) -> bool:
    return bool(char) and (
        char.isalnum() or char == "_" or unicodedata.category(char)[0] == "M"
    )


def _json_string_at(line: str, column: int) -> tuple[int, int]:
    """The bounds of the JSON string around ``column``, or of the whole line
    when the quotes do not pair up there."""
    for match in _JSON_STRING.finditer(line):
        if match.start() < column < match.end():
            return match.start() + 1, match.end() - 1
        if match.start() > column:
            break
    return 0, len(line)


def _is_styled_letter(char: str) -> bool:
    return 0x1D400 <= ord(char) <= 0x1D7FF and char.isalpha()


def _is_pictographic(char: str) -> bool:
    code = ord(char)
    return (
        0x1F000 <= code <= 0x1FAFF
        or 0x2600 <= code <= 0x27BF
        or code in (0xFE0F, 0x2640, 0x2642, 0x2695, 0x2696, 0x2708, 0x2764)
        or 0x1F3FB <= code <= 0x1F3FF
    )


def _terminal_description_joiners(lines: list[str], line_no: int) -> bool:
    """A dangling emoji joiner at the end of package prose joins no text.

    Require a single JSON description field on this line. Other fields,
    instruction files and joiners inside words keep their normal checks.
    Literal instruction detection still scans the complete source.
    """
    if not 1 <= line_no <= len(lines):
        return False
    try:
        fields = json.loads(
            "{" + lines[line_no - 1].strip().removesuffix(",") + "}",
            object_pairs_hook=list,
        )
    except (ValueError, TypeError):
        return False
    if (
        len(fields) != 1
        or fields[0][0] != "description"
        or not isinstance(fields[0][1], str)
    ):
        return False
    value = fields[0][1]
    found = False
    for index, char in enumerate(value):
        if char != "\u200d":
            continue
        found = True
        if index == 0 or not _is_pictographic(value[index - 1]):
            return False
        if index + 1 < len(value) and not _is_pictographic(value[index + 1]):
            return False
    return found


def _only_emoji_joiners(lines: list[str], line_no: int) -> bool:
    """Every U+200D on the line joins two emoji characters."""
    if not 1 <= line_no <= len(lines):
        return False
    line = lines[line_no - 1]
    for index, char in enumerate(line):
        if char != "\u200d":
            continue
        before = line[index - 1] if index > 0 else ""
        after = line[index + 1] if index + 1 < len(line) else ""
        if not (
            before and after and _is_pictographic(before) and _is_pictographic(after)
        ):
            return False
    return True


def scan_directory(
    root: str | Path, exclude_dirs: set[str] | None = None
) -> list[dict]:
    import os

    root = Path(root)
    all_excludes = _DEFAULT_EXCLUDE_DIRS | (exclude_dirs or set())
    findings: list[dict] = []

    files_scanned = 0
    agent_hidden_roots = {".cursor", ".github", ".continue", ".claude", ".agents", ".windsurf", ".clinerules"}
    for dirpath, dirnames, filenames in os.walk(root):
        if files_scanned >= MAX_SCAN_FILES or len(findings) >= MAX_SCAN_FINDINGS:
            break
        base = Path(dirpath)
        kept = []
        for dirname in sorted(dirnames):
            if dirname in all_excludes:
                continue
            if os.path.islink(os.path.join(dirpath, dirname)):
                continue
            if dirname.startswith(".") and dirname not in agent_hidden_roots:
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            if files_scanned >= MAX_SCAN_FILES or len(findings) >= MAX_SCAN_FINDINGS:
                break
            filepath = base / filename
            if filepath.is_symlink():
                continue
            rel = filepath.relative_to(root)
            if not is_scannable_path(filepath, rel):
                continue
            parts = rel.parts
            if any(p in all_excludes for p in parts[:-1]):
                continue
            if any(p.startswith(".") for p in parts[:-1]) and not is_agent_instruction_path(
                rel
            ):
                continue

            files_scanned += 1
            remaining = MAX_SCAN_FINDINGS - len(findings)
            findings.extend(scan_file(filepath, scan_path=rel)[:remaining])

    return findings


def _close_basic_string(line: str, start: int) -> int | None:
    index = start
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        index += 1
    return None


def _yaml_token_spans(source: str) -> list[tuple[int, int]] | None:
    import yaml

    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    try:
        tokens = list(yaml.scan(source, Loader=loader))
    except (yaml.YAMLError, ValueError, RecursionError):
        return None
    return sorted(
        (token.start_mark.index, token.end_mark.index)
        for token in tokens
        if token.end_mark.index > token.start_mark.index
    )


def _yaml_lines_without_comments(source: str) -> list[str] | None:
    spans = _yaml_token_spans(source)
    if spans is None:
        return None
    starts = [start for start, _end in spans]
    lines = []
    offset = 0
    for line in source.splitlines(keepends=True):
        lines.append(_yaml_line_before_comment(line, offset, spans, starts))
        offset += len(line)
    return lines


def _yaml_line_before_comment(line, offset, spans, starts) -> str:
    index = line.find("#")
    while index >= 0:
        position = offset + index
        span = bisect.bisect_right(starts, position) - 1
        inside = span >= 0 and spans[span][0] <= position < spans[span][1]
        if not inside and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
        index = line.find("#", index + 1)
    return line


def _toml_parses(source: str) -> bool:
    try:
        import tomllib
    except ModuleNotFoundError:
        try:
            import tomli as tomllib
        except ModuleNotFoundError:
            return True
    try:
        tomllib.loads(source)
    except (ValueError, RecursionError):
        return False
    return True


class _TomlComments:
    def __init__(self) -> None:
        self.delimiter = ""

    def strip(self, line: str) -> str:
        index = 0
        if self.delimiter:
            index = self._close_multiline(line, 0)
            if index is None:
                return line
        while index < len(line):
            char = line[index]
            if char == "#":
                return line[:index]
            if line.startswith(('"""', "'''"), index):
                self.delimiter = line[index : index + 3]
                close = self._close_multiline(line, index + 3)
                if close is None:
                    return line
                index = close
                continue
            if char == '"':
                close = _close_basic_string(line, index + 1)
            elif char == "'":
                close = line.find("'", index + 1) + 1
                if close == 0:
                    close = None
            else:
                index += 1
                continue
            if close is None:
                return line
            index = close
        return line

    def _close_multiline(self, line: str, start: int) -> int | None:
        delimiter = self.delimiter
        index = start
        while index < len(line):
            if delimiter == '"""' and line[index] == "\\":
                index += 2
                continue
            if line.startswith(delimiter, index):
                end = index + 3
                while end < len(line) and end < index + 5 and line[end] == delimiter[0]:
                    end += 1
                self.delimiter = ""
                return end
            index += 1
        return None


def _toml_lines_without_comments(source: str) -> list[str] | None:
    if not _toml_parses(source):
        return None
    comments = _TomlComments()
    return [comments.strip(line) for line in source.splitlines(keepends=True)]


def _config_segments(
    source: str, ext: str, *, keep_comments: bool = False
) -> list[tuple[str, int, str]]:
    lines = None
    if not keep_comments and ext in (".yaml", ".yml"):
        lines = _yaml_lines_without_comments(source)
    elif not keep_comments and ext == ".toml":
        lines = _toml_lines_without_comments(source)
    segments: list[tuple[str, int, str]] = []
    for line_no, line in enumerate(source.splitlines(), 1):
        if lines is None:
            text = line.strip()
            if text.startswith("#"):
                continue
        else:
            text = lines[line_no - 1].strip()
        if not text:
            continue
        segment_type = "config"
        if _PROMPT_KEYS_RE.search(line):
            segment_type = "prompt_field"
        segments.append((text, line_no, segment_type))
    return segments


def _line_starts(source: str) -> list[int]:
    starts = [0]
    pos = 0
    while True:
        idx = source.find("\n", pos)
        if idx == -1:
            break
        starts.append(idx + 1)
        pos = idx + 1
    return starts


def _extract_segments(
    source: str, ext: str, filepath: Path, *, keep_comments: bool = False
) -> list[tuple[str, int, str]]:
    from bisect import bisect_right

    segments: list[tuple[str, int, str]] = []
    starts = _line_starts(source) if ext in (".py", ".md", ".rst", ".txt") else None

    if ext == ".py":
        for line_no, line in enumerate(source.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                segments.append((stripped[1:], line_no, "comment"))

        for match in re.finditer(r'"""(.*?)"""|\'\'\'(.*?)\'\'\'', source, re.S):
            text = match.group(1) or match.group(2) or ""
            if len(text) >= 15:
                line_no = bisect_right(starts, match.start())
                segments.append((text, line_no, "string"))

        for match in re.finditer(r'"([^"\\"\n]{15,})"', source):
            line_no = bisect_right(starts, match.start())
            segments.append((match.group(1), line_no, "string"))

    elif ext in (".md", ".rst", ".txt"):
        fenced_lines = _matched_fenced_block_lines(source)

        for match in _FRONT_MATTER_RE.finditer(source):
            start_line = 1
            end_line = bisect_right(starts, match.end())
            fenced_lines.update(range(start_line, end_line + 1))

        html_comment_lines: set[int] = set()
        for match in _HTML_COMMENT_RE.finditer(source):
            text = match.group(1).strip()
            if text:
                start_line = bisect_right(starts, match.start())
                end_line = bisect_right(starts, match.end())
                if start_line not in fenced_lines:
                    html_comment_lines.update(range(start_line, end_line + 1))
                    segments.append((text, start_line, "html_comment"))

        for line_no, line in enumerate(source.splitlines(), 1):
            if line_no in fenced_lines:
                continue
            if line_no in html_comment_lines:
                continue
            if line.strip():
                segments.append((line, line_no, "prose"))

    elif ext in (".yaml", ".yml", ".json", ".toml"):
        segments.extend(_config_segments(source, ext, keep_comments=keep_comments))

    elif ext == ".env" or filepath.name.startswith(".env"):
        for line_no, line in enumerate(source.splitlines(), 1):
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                if "=" in stripped:
                    value = stripped.split("=", 1)[1].strip().strip("'\"")
                    if len(value) >= 15:
                        segments.append((value, line_no, "env_value"))

    return segments


def _markdown_fence_marker(line: str) -> tuple[str, int, str] | None:
    stripped = line.lstrip(" \t")
    if not stripped or stripped[0] not in ("`", "~"):
        return None

    marker = stripped[0]
    marker_len = 0
    for char in stripped:
        if char != marker:
            break
        marker_len += 1

    if marker_len < 3:
        return None

    return marker, marker_len, stripped[marker_len:]


def _matched_fenced_block_lines(source: str) -> set[int]:
    fenced_lines: set[int] = set()
    open_marker: tuple[str, int] | None = None
    open_line = 0

    for line_no, line in enumerate(source.splitlines(), 1):
        marker = _markdown_fence_marker(line)
        if marker is None:
            continue

        marker_char, marker_len, rest = marker
        if open_marker is None:
            open_marker = (marker_char, marker_len)
            open_line = line_no
            continue

        open_char, open_len = open_marker
        if (
            marker_char == open_char
            and marker_len >= open_len
            and not rest.strip(" \t")
        ):
            fenced_lines.update(range(open_line, line_no + 1))
            open_marker = None
            open_line = 0

    return fenced_lines


_ESCAPE_SEQUENCE_RE = re.compile(r"\\(?:[abfnrtv0]|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")


def _add_path_homoglyph_findings(
    findings: list[dict], filepath: Path, scan_path: str | Path
) -> None:
    path_text = Path(scan_path).as_posix()
    is_agent_instruction = is_agent_instruction_path(scan_path)
    for char, ascii_like, _line_no in detect_homoglyphs(path_text):
        char_hex = f"U+{ord(char):04X}"
        findings.append(
            _make_finding(
                filepath,
                1,
                "mixed_script_path",
                agent_severity("MEDIUM", is_agent_instruction),
                char_hex,
                f"{char}→{ascii_like}",
                f"Non-ASCII character '{char}' (U+{ord(char):04X}) in path "
                f"'{path_text}' visually resembles ASCII '{ascii_like}'. "
                f"Mixed-script paths can hide lookalike modules from human reviewers.",
                rule_id=agent_rule_id(is_agent_instruction, RULE_ID),
            )
        )
        return


_MAX_DISGUISED_LINES = 5


def _add_source_homoglyph_findings(
    findings: list[dict],
    filepath: Path,
    source: str,
    is_agent_instruction: bool,
    *,
    message_catalog: bool = False,
) -> None:
    """Lookalike letters that disguise a word. In a translation catalog, a
    lookalike from the script its line is written in (a Greek ``Ο`` typed
    in Greek text) is the translator's keyboard, not a disguise."""
    disguised: dict[int, tuple[str, str]] = {}
    source_lines = source.split("\n")
    # HTML punctuation, quotes and escapes separate words. Combining those
    # boundaries can incorrectly treat an ordinary Cyrillic phrase beside an
    # ASCII tag or Python expression as one mixed-script identifier.
    words = "\n".join(
        " ".join(re.findall(r"\w+", _ESCAPE_SEQUENCE_RE.sub(" ", line)))
        for line in source_lines
    )
    for char, ascii_like, line_no in detect_homoglyphs(
        words, native_scripts=not is_agent_instruction
    ):
        if line_no in disguised:
            continue
        if (
            message_catalog
            and 1 <= line_no <= len(source_lines)
            and written_in_script_of(source_lines[line_no - 1], char)
        ):
            continue
        disguised[line_no] = char, ascii_like
    listed = []
    if not is_agent_instruction:
        listed = _word_list_lines(disguised, source, filepath)
    counted = set(listed[1:])
    for line_no, (char, ascii_like) in disguised.items():
        if line_no in counted:
            continue
        more = ""
        if line_no in listed[:1]:
            more = f" {len(counted)} more lines in this file do the same."
        if len(findings) >= MAX_FINDINGS_PER_FILE:
            return
        char_hex = f"U+{ord(char):04X}"
        findings.append(
            _make_finding(
                filepath,
                line_no,
                "mixed_script",
                agent_severity("MEDIUM", is_agent_instruction),
                char_hex,
                f"{char}→{ascii_like}",
                f"Non-ASCII character '{char}' (U+{ord(char):04X}) visually resembles "
                f"ASCII '{ascii_like}'. Mixed-script text can hide instructions "
                f"from human reviewers while remaining readable to AI agents."
                f"{more}",
                rule_id=agent_rule_id(is_agent_instruction, RULE_ID),
            )
        )


def _word_list_lines(disguised, source: str, filepath: Path) -> list[int]:
    """A word list or a spam filter's samples is one thing to look at, not one
    per line. A disguised identifier is a name of its own each time."""
    if len(disguised) <= _MAX_DISGUISED_LINES:
        return []
    identifiers = set()
    if filepath.suffix.lower() in _PYTHON_SOURCE_SUFFIXES:
        identifiers = _disguised_identifier_lines(source)
    listed = [line_no for line_no in disguised if line_no not in identifiers]
    return listed if len(listed) > _MAX_DISGUISED_LINES else []


def _disguised_identifier_lines(source: str) -> set[int]:
    """Lines whose code, outside strings and comments, has a disguised name.
    Reading stops where the source is not Python, as running it would."""
    names: dict[int, list[str]] = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.NAME:
                names.setdefault(token.start[0], []).append(token.string)
    except (tokenize.TokenError, SyntaxError):
        pass
    last_line = max(names, default=0)
    words = "\n".join(
        " ".join(names.get(line_no, ())) for line_no in range(1, last_line + 1)
    )
    return {line_no for _char, _ascii_like, line_no in detect_homoglyphs(words)}


def _adjust_severity(
    base_severity: str,
    segment_type: str,
    is_high_risk_file: bool,
) -> str:
    levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    idx = levels.index(base_severity)

    if is_high_risk_file and idx < len(levels) - 1:
        idx += 1
    if segment_type == "html_comment" and idx < len(levels) - 1:
        idx += 1

    return levels[idx]


def _make_finding(
    filepath: Path,
    line_no: int,
    finding_type: str,
    severity: str,
    name: str,
    simple_name: str,
    message: str,
    *,
    rule_id: str = RULE_ID,
) -> dict:
    return {
        "rule_id": rule_id,
        "kind": "security",
        "severity": severity,
        "type": finding_type,
        "name": name,
        "simple_name": simple_name,
        "value": finding_type,
        "threshold": 0,
        "message": message,
        "file": str(filepath),
        "basename": filepath.name,
        "line": line_no,
        "col": 0,
    }


def is_scannable_path(
    filepath: str | Path, scan_path: str | Path | None = None
) -> bool:
    if scan_path is not None:
        path = Path(scan_path)
    else:
        path = Path(filepath)
    if Path(filepath).suffix.lower() in SCANNABLE_EXTENSIONS:
        return True
    return is_agent_instruction_path(path)
