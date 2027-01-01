from __future__ import annotations

import ast
import base64
import binascii
import json
import os
import re
import stat
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from hashlib import blake2s
from html import unescape
from html.parser import HTMLParser
from itertools import chain, islice
from math import log2
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from skylos.core.message_catalogs import (
    is_message_catalog_path,
    is_message_module_path,
)
from skylos.rules import secret_shapes
from skylos.rules.secret_database import database_passwords
from skylos.rules.secret_decoding import decode_provider_views
from skylos.rules.secret_key_material import MAX_PEM_CHARS, inspect_pem_private_key
from skylos.rules.secret_providers import (
    DEPTH_PROVIDER_PATTERNS,
    DEPTH_PROVIDER_PREFIXES,
    GITLAB_LEGACY_PATTERN,
    is_provider_marker_placeholder,
    is_slack_word_name,
    lacks_slack_workspace_id,
)
from skylos.rules.secret_records import (
    component_locations,
    scan_secret_records,
    source_location,
    source_text_and_starts,
)

try:
    import yaml
except ModuleNotFoundError:  # Keep non-YAML scans available in partial installs.
    yaml = None

__all__ = [
    "is_client_exposure_context",
    "is_provider_only_secret_name",
    "is_public_client_env_name",
    "is_test_secret_path",
    "iter_sensitive_client_env_references",
    "matches_provider_pattern",
    "scan_ctx",
]

CLIENT_PATHS = (
    "/static/",
    "/public/",
    "/frontend/",
    "/client/",
    "/dist/",
    "/build/",
    "/assets/",
    "/.next/",
    "/out/",
)

_EXPLICIT_PUBLIC_CLIENT_PATHS = (
    "/public/",
    "/static/",
    "/assets/",
    "/.next/static/",
    "/build/client/",
    "/dist/client/",
    "/out/",
)
_EXPLICIT_SERVER_OUTPUT_PATHS = (
    "/.next/server/",
    "/build/server/",
    "/dist/server/",
    "/.output/server/",
)

PUBLIC_CLIENT_ENV_PREFIXES = (
    "NEXT_PUBLIC_",
    "REACT_APP_",
    "VITE_",
    "NUXT_PUBLIC_",
    "EXPO_PUBLIC_",
    "PUBLIC_",
)
_SENSITIVE_CLIENT_ENV_TERMS = frozenset(
    {
        "AUTH",
        "CREDENTIAL",
        "CREDENTIALS",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "SECRET",
        "TOKEN",
    }
)
_SENSITIVE_CLIENT_ENV_NAMES = frozenset(
    {
        "DATABASE_URL",
        "DB_URL",
        "MONGODB_URI",
        "MONGO_URI",
        "REDIS_URL",
    }
)
_SENSITIVE_PUBLIC_ENV_TERMS = frozenset(
    {
        "CREDENTIAL",
        "CREDENTIALS",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "SECRET",
        "TOKEN",
    }
)
_CLIENT_ENV_OBJECT_SOURCE_PATTERN = (
    r"(?:process\s*(?:\.\s*env|\[\s*['\"]env['\"]\s*\])|"
    r"import\s*\.\s*meta\s*(?:\.\s*env|\[\s*['\"]env['\"]\s*\]))"
)
CLIENT_ENV_RE = re.compile(
    rf"{_CLIENT_ENV_OBJECT_SOURCE_PATTERN}\s*"
    r"(?:\.\s*(?P<dot>[A-Za-z_$][A-Za-z0-9_$]*)|"
    r"\[\s*['\"](?P<bracket>[^'\"]+)['\"]\s*\])"
)
_CLIENT_ENV_OBJECT_SOURCE_RE = re.compile(rf"^{_CLIENT_ENV_OBJECT_SOURCE_PATTERN}$")
_CLIENT_ENV_ALIAS_ASSIGNMENT_RE = re.compile(
    rf"(?<![A-Za-z0-9_$\.\]])"
    rf"(?:(?:const|let|var)\s+)?"
    rf"(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*)"
    rf"(?:\s*:[^=;\r\n]{{0,256}})?\s*=\s*(?:\(\s*)?"
    rf"(?P<target>{_CLIENT_ENV_OBJECT_SOURCE_PATTERN}|"
    rf"[A-Za-z_$][A-Za-z0-9_$]*)"
    rf"(?:\s*!|\s+(?:as|satisfies)\s+[^;,\r\n)]{{1,256}})?\s*"
    rf"(?:\)\s*)?"
    rf"(?=[;,\r\n)]|$)"
)
_CLIENT_ENV_ALIAS_MEMBER_RE = re.compile(
    r"(?<![A-Za-z0-9_$\.\]])(?P<object>[A-Za-z_$][A-Za-z0-9_$]*)\s*"
    r"(?:\.\s*(?P<dot>[A-Za-z_$][A-Za-z0-9_$]*)|"
    r"\[\s*['\"](?P<bracket>[^'\"]+)['\"]\s*\])"
)
_CLIENT_ENV_ALIAS_DESTRUCTURE_RE = re.compile(
    r"\b(?:const|let|var)\s*\{(?P<body>[^{}\r\n]{1,1024})\}\s*=\s*"
    rf"(?P<target>{_CLIENT_ENV_OBJECT_SOURCE_PATTERN}|"
    r"[A-Za-z_$][A-Za-z0-9_$]*)"
)
_CLIENT_ENV_DESTRUCTURED_NAME_RE = re.compile(
    r"['\"](?P<quoted>[^'\"]+)['\"]|(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
)

JS_TS_SUFFIXES = (
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
)
_NEXT_ROUTE_BASENAMES = frozenset(f"route{suffix}" for suffix in JS_TS_SUFFIXES)

SECRET_CONFIG_SUFFIXES = (
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".lock",
    ".ini",
    ".cfg",
    ".conf",
)

SECRET_ONLY_FILE_SUFFIXES = (
    ".c",
    ".h",
    ".tf",
    ".tfvars",
    ".hcl",
    ".properties",
    ".xml",
    ".gradle",
    ".dockerfile",
)

SECRET_TEXT_FILE_SUFFIXES = (".md", ".txt")
PROVIDER_ONLY_FILE_SUFFIXES = (*SECRET_TEXT_FILE_SUFFIXES, ".key", ".pem", ".log", ".csv")
_PRIVATE_KEY_FILE_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "identity"}
)

ALLOWED_FILE_SUFFIXES = (
    ".py",
    ".pyi",
    ".pyw",
    ".env",
    *SECRET_CONFIG_SUFFIXES,
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mts",
    ".cts",
    ".mjs",
    ".cjs",
    ".html",
    ".htm",
    ".css",
    ".map",
    ".go",
    ".php",
    ".rs",
    ".rb",
    ".swift",
    ".dart",
    ".cs",
    ".kt",
    ".kts",
    ".java",
    ".sh",
    ".bash",
    ".zsh",
    ".ksh",
    ".bats",
    ".cpp",
    ".cc",
    ".cxx",
    ".hpp",
    ".hh",
    ".hxx",
    *SECRET_ONLY_FILE_SUFFIXES,
    *PROVIDER_ONLY_FILE_SUFFIXES,
)
SECRET_FILE_NAMES = frozenset({"dockerfile", "containerfile", ".npmrc", ".pypirc"})
_SHELL_SHEBANG_RE = re.compile(
    r"#!\s*(?:/\S*/)?(?:env\s+(?:-\S*\s+)*)?(?:bash|zsh|ksh|dash|ash|sh)(?![\w.-])"
)


def is_secret_scan_name(name: str) -> bool:
    """Whether a file name alone puts the file in the secrets scan."""
    lowered = name.lower()
    return (
        name.endswith(ALLOWED_FILE_SUFFIXES)
        or name.startswith(".env.")
        or lowered in SECRET_FILE_NAMES
        or lowered.startswith("dockerfile.")
        or is_aws_credential_path(name)
        or is_provider_only_secret_name(name)
    )


def is_test_secret_path(rel_path: str) -> bool:
    """Test code and fixtures (Python ``tests/``, ``*.test.ts``,
    ``__tests__/``, Cypress and end-to-end suites, ``*_test.go``,
    ``testdata/``), where only provider-shaped secrets are reported."""
    normalized_path = str(rel_path).replace("\\", "/")
    return bool(
        IS_TEST_PATH.search(normalized_path)
        or _JS_TEST_PATH.search(normalized_path)
        or _TEST_FIXTURE_DIR.search(normalized_path)
        or normalized_path.endswith("_test.go")
        or _RUST_TEST_FILE.search(normalized_path)
    )


def matches_provider_pattern(text: str) -> bool:
    """The text holds a provider-shaped credential (AWS, GitHub, Stripe, ...)."""
    return any(
        not _provider_value_is_placeholder(name, match.group(0))
        for name, pattern in PROVIDER_PATTERNS
        for match in pattern.finditer(text)
    )


def is_provider_only_secret_name(name: str) -> bool:
    """Text documents and key files need signatures, not generic entropy."""
    lowered = name.lower()
    return (
        lowered.endswith(PROVIDER_ONLY_FILE_SUFFIXES)
        or lowered in _PRIVATE_KEY_FILE_NAMES
        or is_aws_credential_path(name)
    )


def is_aws_credential_path(path: str) -> bool:
    """Recognize repository-local AWS profiles without widening generic scans."""
    normalized = PurePosixPath(str(path).replace("\\", "/"))
    return (
        normalized.name in {"credentials", "config"}
        and normalized.parent.name == ".aws"
    )


def may_be_shell_script(name: str) -> bool:
    """An extensionless file is scanned only when it starts with a shell shebang."""
    return "." not in name and not is_secret_scan_name(name)


def is_shell_script_start(first_line: str) -> bool:
    return bool(_SHELL_SHEBANG_RE.match(first_line))


def file_starts_like_shell_script(path) -> bool:
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    descriptor = None
    try:
        if Path(path).is_symlink():
            return False
        descriptor = os.open(  # skylos: ignore[SKY-D215,SKY-D325] caller-selected scan/hook path; no-follow, regular-file, bounded prefix read
            path, flags
        )
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return False
        head = os.read(descriptor, 256)
    except OSError:
        return False
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if b"\0" in head:
        return False
    first_line = head.split(b"\n", 1)[0].decode("utf-8", errors="ignore")
    return is_shell_script_start(first_line)


PROVIDER_PATTERNS = [
    (
        "github",
        re.compile(
            r"(ghp|gho|ghu|ghs|ghr|gpat)_[A-Za-z0-9]{36,}"
            r"|(?<!\w)github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}(?!\w)"
        ),
    ),
    ("gitlab", GITLAB_LEGACY_PATTERN),
    ("slack", re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,48}")),
    ("stripe", re.compile(r"sk_(live|test)_[A-Za-z0-9]{16,}")),
    (
        "aws_access_key_id",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("sendgrid", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("twilio", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----"),
    ),
    *DEPTH_PROVIDER_PATTERNS,
]

# These providers normally require word boundaries to avoid matching inside
# identifiers. A structurally approved checksum has no identifier semantics,
# so inspect its decoded payload without those boundaries before suppressing it.
CHECKSUM_PROVIDER_PATTERNS = [
    (
        "aws_access_key_id",
        re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("twilio", re.compile(r"SK[0-9a-fA-F]{32}")),
]


def _provider_pattern_lookup(patterns):
    combined = {}
    for name, pattern in patterns:
        previous = combined.get(name)
        if previous is None:
            combined[name] = pattern
            continue
        if previous.flags != pattern.flags:
            raise ValueError("Provider patterns require compatible expression flags")
        combined[name] = re.compile(
            f"(?:{previous.pattern})|(?:{pattern.pattern})", previous.flags
        )
    return combined


PROVIDER_PATTERN_BY_NAME = _provider_pattern_lookup(PROVIDER_PATTERNS)
_DECODE_PROVIDER_PREFIXES = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "gpat_",
    "github_pat_",
    "glpat-",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "sk_live_",
    "sk_test_",
    "AKIA",
    "ASIA",
    "AIza",
    "SG.",
    "SK",
    "-----BEGIN ",
    '"kty"',
    '"AccountKey"',
    "AccountKey=",
    '"secretAccessKey"',
    '"aws_secret_access_key"',
    '"private_key"',
    *DEPTH_PROVIDER_PREFIXES,
)
_MAX_SECRET_DECODE_CANDIDATES = 4_096
# Every provider signature and credential record is longer than this, so a
# shorter decoded layer cannot decode further into one.
_MIN_DECODED_SIGNATURE_CHARS = 12
_MAX_SECRET_DECODE_BYTES = 2 * 1024 * 1024
# Minified assets can put an entire document on one line. Allow a long
# line up to one eighth of the file budget without raising the file cap.
_MAX_SECRET_DECODE_LINE_BYTES = _MAX_SECRET_DECODE_BYTES // 8
_AWS_SECRET_LITERAL = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key_quote>['\"]?)"
    r"(?i:aws_secret_access_key)(?P=key_quote)\s*[:=]\s*"
    r"(?P<value_quote>['\"]?)(?P<value>[A-Za-z0-9/+=]{40})"
    r"(?P=value_quote)(?![A-Za-z0-9/+=])"
)

_SEGMENTED_SECRET_KEY_RE = (
    r"(?i:(?:[A-Za-z0-9]++[_-])*(?:(?:api|private)[_-]key|token|secret|"
    r"password|passwd|pwd|bearer|credentials?)"
    r"(?:[_-](?!(?:hash|digest|checksum|fingerprint)(?![A-Za-z0-9]))"
    r"[A-Za-z0-9]++)*+)"
)
_COMPACT_SECRET_KEY_RE = (
    r"(?i:[A-Za-z0-9]*(?:(?:api|private)key|token|secret|password|passwd|pwd|"
    r"bearer|credentials?))"
)
_SECRET_KEY_NAME_RE = rf"(?>{_SEGMENTED_SECRET_KEY_RE}|{_COMPACT_SECRET_KEY_RE})"
_KEYED_KEY_LOOKAHEAD_RE = (
    r"(?=[A-Za-z0-9_-]{3,256}(?![A-Za-z0-9_-])['\"]?(?:\s*[:=]|[ \t]+string[ \t]*=))"
)

# How a name is bound to a quoted value: ``name = "v"``, ``name: "v"``, Go's
# ``name := "v"``, a type annotation (``API_TOKEN: &str = "v"`` in Rust,
# ``apiToken: string = "v"`` in TypeScript, ``API_TOKEN: str = "v"`` in
# Python) and Go's ``var apiToken string = "v"``. The annotation is a type
# expression (``&'static str``, ``Option<&str>``, ``Final[str]``,
# ``string | undefined``); it never contains a quote-delimited value.
_TYPE_ANNOTATION_RE = (
    r"(?:&(?:'[A-Za-z_]\w*\s+)?(?:mut\s+)?)?[A-Za-z_][\w.]*"
    r"(?:<[\w&'.\s,|]*>|\[[\w.\s,|]*\])?"
    r"(?:\s*\|\s*[A-Za-z_][\w.]*)*"
)
_KEYED_VALUE_SEPARATOR_RE = (
    rf"(?:\s*:=\s*|\s*:\s*{_TYPE_ANNOTATION_RE}\s*=\s*"
    r"|[ \t]+string[ \t]*=\s*|\s*[:=]\s*)"
)

GENERIC_KEYED_VALUE = re.compile(
    rf"""(?x)
    (?<![A-Za-z0-9_-])
    (?P<key_quote>['"]?){_KEYED_KEY_LOOKAHEAD_RE}(?P<key>{_SECRET_KEY_NAME_RE})(?P=key_quote)
    (?![A-Za-z0-9_-])
    {_KEYED_VALUE_SEPARATOR_RE}(?P<q>['"])(?P<val>[^'"]{{16,}})(?P=q)
"""
)

BARE_GENERIC_VALUE = re.compile(
    r"(?P<bare>(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-]))"
)
_BARE_TOKEN_UPPER_RE = re.compile(r"[A-Z]")
_BARE_TOKEN_LOWER_RE = re.compile(r"[a-z]")
_BARE_TOKEN_DIGIT_RE = re.compile(r"[0-9]")
_TIMESTAMPED_DIRECTORY_ID = re.compile(
    r"^[A-Za-z][A-Za-z0-9_-]*[-_]\d{8}T\d{6}Z[-_][0-9a-f]{12,}$"
)
_JSON_DIRECTORY_ID_LINE = re.compile(
    r'^\s*"(?P<key>[A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"(?P<value>[^"\\]+)"\s*,?\s*$'
)
_IDENTIFIER_FIELD_NAME = re.compile(r"(?:id|ID|[A-Za-z0-9]*Id|[A-Za-z0-9_]+_id)")
_SENSITIVE_ID_FIELD_STEMS = (
    "secret",
    "token",
    "credential",
    "password",
    "passwd",
    "privatekey",
    "apikey",
    "session",
    "auth",
    "access",
    "refresh",
    "oauth",
    "bearer",
)

# Public compatibility pattern used by MCP diff validation. Keep this linear:
# charset requirements for bare tokens are checked in Python by scan_ctx.
GENERIC_VALUE = re.compile(
    rf"""(?x)
    (?:
      (?<![A-Za-z0-9_-])
      (?P<key_quote>['"]?){_KEYED_KEY_LOOKAHEAD_RE}{_SECRET_KEY_NAME_RE}(?P=key_quote)
      (?![A-Za-z0-9_-])
      {_KEYED_VALUE_SEPARATOR_RE}(?P<q>['"])(?P<val>[^'"]{{16,}})(?P=q)
    )
    |
    (?P<bare>(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{{32,}}(?![A-Za-z0-9_-]))
"""
)

SAFE_TEST_HINTS = {
    "example",
    "sample",
    "fake",
    "placeholder",
    "dummy",
    "test_test_",
    "changeme",
    "not_a_real",
    "do_not_use",
}
# A provider-shaped credential is not safe merely because its random payload
# contains a word such as "secret" or "password". Likewise, "sk_test_" is a
# real Stripe key mode. Only explicit placeholder markers at token boundaries
# suppress a match; embedded marker-like substrings remain visible.
_PLACEHOLDER_MARKER_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9])(?:"
    + "|".join(
        re.escape(hint) for hint in sorted(SAFE_TEST_HINTS, key=len, reverse=True)
    )
    + r")(?![A-Za-z])"
)


# Credentials published in vendor documentation. They have the real shape and
# no marker at a token boundary ("...7EXAMPLE"), so the regex cannot tell.
_DOCUMENTED_EXAMPLE_CREDENTIALS = frozenset(
    {
        "AKIA" + "IOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24,
        "https://hooks.slack-gov.com/services/T00000000/B00000000/" + "X" * 24,
        # RFC 6749 section 5.1's published refresh-token example.
        "tGzv3JOkF0XG5Qx2TlKWIA",
        # RFC 6749 section 5.1's published access-token example.
        "2YotnFZFEjr1zCsicMWpAA",
    }
)

_PUBLIC_PROTOCOL_IDENTIFIERS = frozenset(
    {"urn:ietf:params:oauth:grant-type:jwt-bearer"}  # RFC 7523 section 2.1
)
# IETF-registered URNs (RFC 3553) name protocol parameters such as OAuth token
# types (RFC 8693); they are published identifiers, never credentials.
_IETF_PARAMS_URN = re.compile(r"^urn:ietf:params:[a-z0-9.-]+(?::[A-Za-z0-9._-]+)+$")


# In test code only: a real credential's payload is random, so a
# provider-shaped token made mostly of long keyboard runs (a ``sk_test_``
# prefix followed by ``1234567890abcdefghijklmnop``) is a fixture. Outside
# tests such tokens stay findings (see
# test_ordered_runs_do_not_hide_bare_secret_lookalikes).
_PLACEHOLDER_RUN_MIN_CHARACTERS = 16
_PLACEHOLDER_RUN_MIN_SHARE = 0.6
_PAYLOAD_SEGMENT_RE = re.compile(r"[A-Za-z0-9]+")
_GLUED_PREFIX_MAX = 4


def _is_ordered_run_placeholder(token: str) -> bool:
    alphanumeric = "".join(character for character in token if character.isalnum())
    if not alphanumeric:
        return False
    _, removed = _without_long_ordered_ascii_runs(alphanumeric)
    return (
        removed >= _PLACEHOLDER_RUN_MIN_CHARACTERS
        and removed >= _PLACEHOLDER_RUN_MIN_SHARE * len(alphanumeric)
    )


def _is_uniform_run(text: str) -> bool:
    return len(text) >= _ORDERED_ASCII_RUN_MIN_LENGTH and len(set(text)) == 1


def _is_filler_payload(token: str) -> bool:
    """In test code: every long field of a provider token is one character
    repeated (``ghp_aaaa...``, ``xoxb-1111...-aaaa...``, ``AIzaaaaa...``,
    where the first field may start with the provider's glued prefix). A
    random payload has no field like that, and one other character in the
    field (``npm_xxxx...A``) keeps the token reported."""
    fields = _PAYLOAD_SEGMENT_RE.findall(token)
    long_fields = [
        field for field in fields if len(field) >= _ORDERED_ASCII_RUN_MIN_LENGTH
    ]
    if not long_fields:
        return False
    for index, field in enumerate(fields):
        if len(field) < _ORDERED_ASCII_RUN_MIN_LENGTH:
            continue
        head = 0
        if index == 0:
            head = len(field.rstrip(field[-1]))
            head = head if head <= _GLUED_PREFIX_MAX else len(field)
        if not _is_uniform_run(field[head:]):
            return False
    return True


def _is_filler_key_body(body: str) -> bool:
    """In test code: a private key body made mostly of runs of one character
    (``MIIEpAIBAAKCAQEA`` then ``aaaa...``). Real key data is random base64;
    its longest runs (``AAAAAAAA`` zero padding) are a small share."""
    characters = "".join(character for character in body if character.isalnum())
    filler = sum(
        len(run.group(0))
        for run in re.finditer(r"([A-Za-z0-9])\1*", characters)
        if _is_uniform_run(run.group(0))
    )
    return (
        filler >= _PLACEHOLDER_RUN_MIN_CHARACTERS
        and filler >= _PLACEHOLDER_RUN_MIN_SHARE * len(characters)
    )


def _is_test_fixture_token(token: str) -> bool:
    return _is_ordered_run_placeholder(token) or _is_filler_payload(token)


def _is_obvious_placeholder(token: str) -> bool:
    if token.strip("'\"") in _DOCUMENTED_EXAMPLE_CREDENTIALS:
        return True
    return bool(_PLACEHOLDER_MARKER_RE.search(token))


def _provider_value_is_placeholder(provider: str, token: str) -> bool:
    return (
        _is_obvious_placeholder(token)
        or is_provider_marker_placeholder(provider, token)
        or is_slack_word_name(provider, token)
        or lacks_slack_workspace_id(provider, token)
    )


_PARAMETER_EXPANSION_REFERENCE_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_]*"
    r"(?::?\?[^}]*|:?[-=+](?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Z_][A-Z0-9_]*)?)?\}"
    r"|\$\([^()]*\)"
)


def _is_parameter_expansion_reference(token: str) -> bool:
    """``${NAME}``, ``${NAME:?message}`` or ``$(command)``: no literal value.

    A default such as ``${NAME:-literal}`` is not a reference: the literal is
    the value used when the variable is unset, so it is still checked.
    """
    return bool(_PARAMETER_EXPANSION_REFERENCE_RE.fullmatch(token.strip("'\"")))


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NPM_PACKAGE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$")
_NUGET_PACKAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_BUN_REGISTRY_VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+"
    r"(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"
    r"(?:\+[0-9A-Za-z][0-9A-Za-z.-]*)?$"
)

INTEGRITY_FIELD_VALUE_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_-])
    (?P<field_quote>['"]?)(?:integrity|narhash|contenthash)(?P=field_quote)
    (?![A-Za-z0-9_-])
    (?:
        \s*(?::=|[:=])\s*(?P<q>['"])(?P<quoted>[^'"]{16,})(?P=q)
        |
        \s*(?::=|[:=])\s*`(?P<template>(?:\\[^\r\n]|[^`\\\r\n])*)`
        |
        \s+(?P<bare_q>['"])(?P<bare>[^'"]{16,})(?P=bare_q)
    )
"""
)
HASH_FIELD_VALUE_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_-])
    (?P<field_quote>['"]?)(?:hash|checksum)(?P=field_quote)
    (?![A-Za-z0-9_-])
    (?:
        \s*(?::=|[:=])\s*(?P<q>['"])(?P<quoted>[^'"]{16,})(?P=q)
        |
        \s*(?::=|[:=])\s*`(?P<template>(?:\\[^\r\n]|[^`\\\r\n])*)`
    )
"""
)
_DOTENV_ASSIGNMENT_RE = re.compile(
    r"(?i)^[ \t]*(?:export[ \t]+)?"
    r"(?:'(?P<quoted_field>[A-Za-z_][A-Za-z0-9_.-]*)'|"
    r"(?P<field>[A-Za-z_][A-Za-z0-9_.-]*))[ \t]*="
    r"[ \t]*(?P<value>[^\r\n]*)$"
)
_INI_CHECKSUM_VALUE_RE = re.compile(
    r"(?i)^[ \t]*(?P<field>integrity|narhash|contenthash|hash|checksum)"
    r"[ \t]*[:=][ \t]*(?P<value>[^'\"\r\n][^\r\n]*?)"
    r"(?:[ \t]+[;#][^\r\n]*)?$"
)
_INI_OPTION_RE = re.compile(r"^[ \t]*(?P<key>[^:=\s][^:=]*?)[ \t]*(?P<delimiter>[:=])")
_CHECKSUM_FIELD_NAMES = frozenset(
    {"integrity", "narhash", "contenthash", "hash", "checksum"}
)
YAML_DECORATED_VALUE_RE = re.compile(
    r"(?<!\S)(?:(?:&[A-Za-z0-9_-]+|!!?[A-Za-z0-9_:/.-]+)\s+)+"
    r"(?P<value>[^#\s,}\]]{16,})"
)
SRI_VALUE_RE = re.compile(
    r"(?i)^(?P<algorithm>sha(?:1|224|256|384|512))-(?P<digest>[A-Za-z0-9+/_-]+={0,2})$"
)
SRI_CANDIDATE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+/_-])"
    r"(?P<token>sha(?:1|224|256|384|512)-[A-Za-z0-9+/_-]+={0,2})"
    r"(?![A-Za-z0-9+/_-])"
)
NPM_SRI_VALUE_RE = re.compile(
    r"^(?P<algorithm>sha(?:256|384|512))-(?P<digest>[A-Za-z0-9+/]+={0,2})$"
)
YARN_SRI_VALUE_RE = re.compile(
    r"^(?P<algorithm>sha(?:1|256|384|512))-(?P<digest>[A-Za-z0-9+/]+={0,2})$"
)
RAW_BASE64_VALUE_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
LOWERCASE_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DENO_V3_JSR_INTEGRITY_RE = re.compile(r"^5 [0-9a-f]{64}$")
SRI_DIGEST_LENGTHS = {
    "sha1": 20,
    "sha224": 28,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
}

NPM_LOCKFILE_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json"})
JSON_LOCKFILE_NAMES = frozenset(
    {
        *NPM_LOCKFILE_NAMES,
        "bun.lock",
        "deno.lock",
        "flake.lock",
        "packages.lock.json",
    }
)
PNPM_LOCKFILE_VERSIONS = frozenset({"5.2", "5.3", "5.4", "6.0", "6.1", "9.0"})
NUGET_LOCKFILE_NAME_RE = re.compile(
    r"^packages\.[A-Za-z0-9][A-Za-z0-9_.-]*\.lock\.json$"
)
YARN_V1_GENERATED_HEADER = (
    "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY."
)
YARN_V1_HEADER = "# yarn lockfile v1"
YARN_SCALAR_RE = re.compile(
    r"^  (?P<field>version|resolved|uid|registry) "
    r'(?P<q>[\'"])(?P<value>[^\'"]+)(?P=q)$'
)
YARN_INTEGRITY_RE = re.compile(
    r"^  integrity[ ]+(?P<q>['\"]?)"
    r"(?P<value>[^\s'\"]+)(?P=q)[ ]*$"
)
YARN_DEPENDENCY_HEADER_RE = re.compile(
    r"^  (?P<field>dependencies|optionalDependencies):$"
)
YARN_DEPENDENCY_RE = re.compile(
    r'^    (?P<name_q>[\'"]?)(?P<name>[^\s\'"]+)(?P=name_q) '
    r'(?P<range_q>[\'"])(?P<range>[^\'"]+)(?P=range_q)$'
)

IGNORE_DIRECTIVE = "skylos: ignore[SKY-S101]"
# A secret-like name before a generic high-entropy value on its line.
_SECRET_NAME_NEARBY_RE = re.compile(
    r"(?i)key|token|secret|passw|pwd|auth|credential|private|api|signature"
    r"|session|cookie|(?<![a-z])sig(?![a-z])"
)
# Names that keep a digest-shaped (SRI) value reported.
_SRI_SECRET_NAME_RE = re.compile(
    r"(?i)key|token|secret|passw|pwd|auth|credential|private|session|cookie"
)
DEFAULT_MIN_ENTROPY = 3.9
_ORDERED_ASCII_RUN_MIN_LENGTH = 8
_ORDERED_CHARACTER_SET_PUNCTUATION = frozenset("-._~+/=")

IS_TEST_PATH = re.compile(r"(^|/)(tests?(/|$)|test_[^/]+\.py$)")
# Rust's conventional names for test-only module files
# (``#[cfg(test)] mod tests;``): ``tests.rs``, ``test.rs``, ``*_tests.rs``,
# ``*_test.rs``.
_RUST_TEST_FILE = re.compile(r"(^|/)(?:[^/]*_)?tests?\.rs$")
# JS/TS test files and fixtures (``*.test.ts``, ``__tests__/``, Cypress and
# end-to-end suites): like Python tests, they hold fixture tokens, so only
# provider-shaped secrets count.
_JS_TEST_PATH = re.compile(
    r"(^|/)(__tests__|__mocks__|__fixtures__|cypress|e2e)/"
    r"|\.(test|spec|cy)\.[cm]?[jt]sx?$"
)
# Go's test-fixture directory: the go tool ignores ``testdata`` ("go help
# packages"), and Rust and Python projects use the name the same way. Its
# files are test inputs (captured pages, bundles, sample configs), so, as in
# other test files, only provider-shaped secrets count there.
_TEST_FIXTURE_DIR = re.compile(r"(^|/)testdata/")


def _entropy(s):
    if len(s) == 0:
        return 0.0

    char_counts = {}
    for character in s:
        if character in char_counts:
            char_counts[character] += 1
        else:
            char_counts[character] = 1

    total_chars = len(s)
    entropy = 0.0

    for count in char_counts.values():
        probability = count / total_chars
        entropy -= probability * log2(probability)

    return entropy


def _ordered_ascii_domain(character: str) -> str | None:
    if "0" <= character <= "9":
        return "digit"
    if "A" <= character <= "Z":
        return "upper"
    if "a" <= character <= "z":
        return "lower"
    return None


def _without_long_ordered_ascii_runs(value: str) -> tuple[str, int]:
    """Remove maximal ascending digit/A-Z/a-z runs without reordering input."""
    kept = []
    removed = 0
    start = 0
    while start < len(value):
        domain = _ordered_ascii_domain(value[start])
        end = start + 1
        while (
            domain is not None
            and end < len(value)
            and _ordered_ascii_domain(value[end]) == domain
            and (
                ord(value[end]) == ord(value[end - 1]) + 1
                # ``1234567890``: digits in keyboard order end with 0.
                or (value[end - 1] == "9" and value[end] == "0")
            )
        ):
            end += 1

        if end - start >= _ORDERED_ASCII_RUN_MIN_LENGTH:
            removed += end - start
        else:
            kept.append(value[start:end])
        start = end

    return "".join(kept), removed


def _looks_like_ordered_character_set(value: str, *, min_entropy: float) -> bool:
    """Require every alphanumeric character to be part of an ordered run."""
    residual, removed = _without_long_ordered_ascii_runs(value)
    if removed < _ORDERED_ASCII_RUN_MIN_LENGTH or any(
        character not in _ORDERED_CHARACTER_SET_PUNCTUATION for character in residual
    ):
        return False
    return _entropy(residual) < min_entropy


def _bare_candidate_is_complete_ordered_character_set(
    line_content: str,
    *,
    start: int,
    end: int,
    min_entropy: float,
) -> bool:
    """Return whether a bare candidate spans one complete quoted character set."""
    left = start - 1
    while left >= 0 and line_content[left] in _ORDERED_CHARACTER_SET_PUNCTUATION:
        left -= 1
    if left < 0 or line_content[left] not in {"'", '"'}:
        return False

    quote = line_content[left]
    right = end
    while (
        right < len(line_content)
        and line_content[right] in _ORDERED_CHARACTER_SET_PUNCTUATION
    ):
        right += 1
    if right >= len(line_content) or line_content[right] != quote:
        return False

    return _looks_like_ordered_character_set(
        line_content[left + 1 : right],
        min_entropy=min_entropy,
    )


def _rust_test_lines(file_lines, abs_path=None) -> frozenset[int]:
    """Lines of ``#[cfg(test)]`` code and test functions in a Rust file; every
    line when the parent module declares the file ``#[cfg(test)] mod name;``."""
    try:
        from skylos.visitors.languages.rust.test_regions import (
            declared_test_module,
            test_line_numbers,
        )
    except ImportError:  # pragma: no cover - tree-sitter Rust unavailable
        return frozenset()
    try:
        if abs_path and declared_test_module(abs_path):
            return frozenset(range(1, len(file_lines) + 2))
        return test_line_numbers("".join(file_lines).encode("utf-8"), abs_path)
    except Exception:  # noqa: BLE001 - no test scope is the safe default
        return frozenset()


def _mask(tok):
    token_length = len(tok)

    if token_length <= 8:
        return "*" * token_length

    else:
        first_part = tok[:4]
        last_part = tok[-4:]
        return first_part + "…" + last_part


def _looks_like_identifier(s):
    return bool(_IDENTIFIER.fullmatch(s))


def _has_bare_token_charset_mix(s):
    if s.isascii():
        return bool(
            _BARE_TOKEN_UPPER_RE.search(s)
            and _BARE_TOKEN_LOWER_RE.search(s)
            and _BARE_TOKEN_DIGIT_RE.search(s)
        )
    has_upper = False
    has_lower = False
    has_digit = False
    for char in s:
        if char.isupper():
            has_upper = True
        elif char.islower():
            has_lower = True
        elif char.isdigit():
            has_digit = True
        if has_upper and has_lower and has_digit:
            return True
    return False


def _keyed_match_name(match) -> str:
    """The secret-sounding name of a ``name = "value"`` match (without any
    type annotation between the name and the value)."""
    if "key" in match.re.groupindex and match.group("key") is not None:
        return match.group("key")
    return match.group(0)[: match.start("val") - match.start()].strip(" \t'\":=")


def _keyed_value_is_not_secret(key: str, value: str) -> bool:
    """A reference to a secret kept elsewhere, a list of environment
    variable names, or the key's own name in another case."""
    return (
        secret_shapes.is_reference(value)
        or secret_shapes.is_env_name_list(value)
        or secret_shapes.names_its_key(key, value)
        or secret_shapes.restates_its_key(key, value)
    )


def _keyed_value_is_reader_text(
    key: str, value: str, *, message_catalog: bool = False
) -> bool:
    """A sentence written for a reader, prose under a key whose last word
    says it describes the credential, or, in a translation catalog, any
    natural-language text (labels and single words included). Its long
    tokens stay scanned on their own."""
    if message_catalog and secret_shapes.is_catalog_text(value):
        return not _has_random_component(value)
    return secret_shapes.is_message_sentence(value) or (
        secret_shapes.describes_its_key(key, value)
        and not _has_random_component(value)
    )


def _bare_token_encodes_public_text(line_content: str, start: int, end: int) -> bool:
    """Judge the whole base64 literal around a bare token, then the token
    alone (the continuation of a literal split across lines)."""
    run_start = start
    while run_start > 0 and line_content[run_start - 1] in _BASE64_RUN_CHARACTERS:
        run_start -= 1
    run_end = end
    while run_end < len(line_content) and line_content[run_end] in _BASE64_RUN_CHARACTERS:
        run_end += 1
    padding_end = run_end
    while padding_end < min(len(line_content), run_end + 2) and line_content[padding_end] == "=":
        padding_end += 1
    return encodes_public_text(
        line_content[run_start:padding_end]
    ) or encodes_public_text(line_content[start:end])


def encodes_public_text(token: str) -> bool:
    """A base64 token that decodes to printable text holding no credential:
    no credential word, ``user:password`` pair, URL password, provider
    token, random component or second layer of encoding."""
    text = secret_shapes.decoded_plain_text(token)
    if text is None:
        return False
    if (
        secret_shapes.names_a_credential(text)
        or secret_shapes.is_user_password_pair(text)
        or _has_random_component(text)
        or secret_shapes.decoded_plain_text(text.strip()) is not None
    ):
        return False
    if next(_url_credential_candidates(text), None) is not None:
        return False
    return not any(pattern.search(text) for _, pattern in PROVIDER_PATTERNS)


def _label_literal_ends_after_line(file_lines, line_number, comment_prefix):
    if file_lines is None:
        return False  # Without source context an end of line is ambiguous.
    # Fail conservatively if a long comment/blank region prevents a bounded
    # lookahead from proving that this mapping value is complete.
    stop = min(len(file_lines), line_number + 32)
    for index in range(line_number, stop):
        following = file_lines[index].lstrip()
        if not following or (comment_prefix and following.startswith(comment_prefix)):
            continue
        return following[0] in "}]"
    return stop == len(file_lines)


def _complete_token_label_literal(
    line_content: str, match, rel_name: str, file_lines, line_number
) -> bool:
    """A label exclusion needs a whole literal, not an expression prefix."""
    following = line_content[match.end() :].lstrip(" \t\r\n")
    if following and following[0] in "}];":
        return True
    # A comma terminates a mapping value; after '=' it can begin a tuple.
    if following.startswith(","):
        return line_content[: match.start("q")].rstrip().endswith(":")
    suffix = PurePosixPath(rel_name).suffix.lower()
    comment_prefix = ""
    if suffix in {".py", ".pyi", ".pyw", ".env", ".yml", ".yaml", ".toml"}:
        comment_prefix = "#"
    elif suffix in {
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".go",
        ".php",
        ".rs",
        ".dart",
        ".cs",
        ".kt",
        ".kts",
    }:
        comment_prefix = "//"
    if following and not (comment_prefix and following.startswith(comment_prefix)):
        return False
    return _label_literal_ends_after_line(file_lines, line_number, comment_prefix)


_DOCUMENTATION_SUFFIXES = (".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc")
_LINE_COMMENT_OPENERS = ("//", "#", "/*", "*", "<!--", "--", ";")


# ``"<source text>": "<translation>"``: a catalog entry keyed by its message.
_CATALOG_ENTRY_KEY_RE = re.compile(
    r"""\s*(?P<q>["'])(?P<key>(?:\\.|(?!(?P=q))[^\\])*)(?P=q)\s*:"""
)
_MESSAGE_ID_MIN_WORDS = 3


def _is_catalog_message_id_text(line_content: str, start: int, end: int) -> bool:
    """In a translation catalog keyed by source text (gettext style), a token
    inside that message id, or copied from it into the translation, is part
    of the message shown to every reader. A token only in the translation,
    or under an identifier key, stays scanned."""
    match = _CATALOG_ENTRY_KEY_RE.match(line_content)
    if match is None:
        return False
    key = match.group("key")
    if len(key.split()) < _MESSAGE_ID_MIN_WORDS:
        return False
    key_start, key_end = match.span("key")
    if key_start <= start and end <= key_end:
        return True
    return start >= match.end() and line_content[start:end] in key


def _is_comment_or_documentation_line(line_content: str, rel_name: str) -> bool:
    """The line is a whole-line comment, or the file is documentation."""
    if rel_name.lower().endswith(_DOCUMENTATION_SUFFIXES):
        return True
    return line_content.lstrip().startswith(_LINE_COMMENT_OPENERS)


def _keyed_value_has_public_shape(key: str, value: str) -> bool:
    # URLs are scanned for bare tokens separately. Keep URLs under a
    # credential key in this pass too when they contain a random component.
    return (
        value in _PUBLIC_PROTOCOL_IDENTIFIERS
        or bool(_IETF_PARAMS_URN.match(value))
        or secret_shapes.is_location_value(key, value)
        or secret_shapes.is_file_path_value(value)
        or (
            secret_shapes.is_public_url_value(value) and not _has_random_component(value)
        )
    )


def _keyed_value_is_noncredential_in_context(
    key: str,
    value: str,
    theme_context: secret_shapes.MonacoThemeContext,
    line_number: int,
    start: int,
) -> bool:
    return _keyed_value_is_not_secret(key, value) or theme_context.matches(
        key, value, line_number, start
    )


def _keyed_generic_candidates(
    line_content: str,
    *,
    theme_context: secret_shapes.MonacoThemeContext,
    rel_name: str = "",
    file_lines=None,
    line_number=0,
    message_catalog: bool = False,
):
    candidates = []
    keyed_spans = []
    for keyed_match in GENERIC_KEYED_VALUE.finditer(line_content):
        keyed_token = keyed_match.group("val")
        keyed_start = keyed_match.start("val")
        keyed_end = keyed_match.end("val")
        key = _keyed_match_name(keyed_match)
        if _keyed_value_has_public_shape(key, keyed_token) or _keyed_value_is_reader_text(
            key, keyed_token, message_catalog=message_catalog
        ):
            continue
        keyed_spans.append((keyed_start, keyed_end))
        if secret_shapes.is_interpolated_expression(keyed_token) or (
            secret_shapes.is_password_hash(keyed_token)
            and _is_comment_or_documentation_line(line_content, rel_name)
        ):
            continue
        if _keyed_value_is_noncredential_in_context(
            key, keyed_token, theme_context, line_number, keyed_start
        ) or (
            secret_shapes.describes_token_label(key, keyed_token)
            and _complete_token_label_literal(
                line_content, keyed_match, rel_name, file_lines, line_number
            )
        ):
            continue
        candidates.append((keyed_start, 0, keyed_token, False, keyed_end))
    return candidates, keyed_spans


_RANDOM_COMPONENT_RE = re.compile(r"[A-Za-z0-9_-]{20,}")
_BASE64_RUN_CHARACTERS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-"
)


_HEX_CREDENTIAL_RE = re.compile(r"[0-9a-f]{20,64}|[0-9A-F]{20,64}")
_HEX_ALPHABET_MIN_ENTROPY = 3.0


def _is_keyed_hex_credential(value: str, entropy: float) -> bool:
    """``access_token = "f6785418..."``: many API keys and tokens are hex,
    whose 16 symbols cap entropy at 4.0, under the general bar. A hex value
    assigned to a credential name is judged against a hex-sized bar, as
    detect-secrets does; unnamed hex (checksums, commit ids) is not."""
    if _HEX_CREDENTIAL_RE.fullmatch(value) is None:
        return False
    letters = sum(char.isalpha() for char in value)
    digits = sum(char.isdigit() for char in value)
    if letters < 4 or digits < 4:
        return False
    return entropy >= _HEX_ALPHABET_MIN_ENTROPY


def _has_random_component(value: str) -> bool:
    return any(
        _has_bare_token_charset_mix(part) and _entropy(part) >= DEFAULT_MIN_ENTROPY
        for part in _RANDOM_COMPONENT_RE.findall(value)
    )


def _is_covered_by_span(token: str, start: int, *span_groups) -> bool:
    return any(
        _is_known_integrity_candidate(token, start, spans) for spans in span_groups
    )


def _structural_generic_candidates(structural_contexts, keyed_spans, approved_spans):
    candidates = []
    for context_start, context_end, decoded_value, _ in structural_contexts:
        value = decoded_value.strip()
        # Generic findings require 20 characters. Keep short decoded contexts
        # for provider checks without generating or comparing generic candidates.
        if len(value) < 20 or _is_covered_by_span(
            value, context_start, keyed_spans, approved_spans
        ):
            continue
        candidates.append((context_start, 1, value, False, context_end))
    return candidates


# Files whose syntax has YAML anchors and tags (pnpm and Yarn Berry lockfiles
# are YAML; other lockfiles never contain ``&anchor``/``!!tag`` tokens).
_YAML_SYNTAX_SUFFIXES = (".yml", ".yaml", ".lock")


def _decorated_generic_candidates(
    line_content: str, keyed_spans, context_spans, approved_spans
):
    candidates = []
    value_spans = []
    for match in YAML_DECORATED_VALUE_RE.finditer(line_content):
        raw_value = match.group("value")
        value = raw_value.strip("'\"")
        start = match.start("value") + len(raw_value) - len(raw_value.lstrip("'\""))
        end = start + len(value)
        value_spans.append((start, end))
        if _is_covered_by_span(
            value, start, keyed_spans, context_spans, approved_spans
        ):
            continue
        candidates.append((start, 1, value, False, end))
    return candidates, value_spans


def _integrity_value_group(match):
    if match.group("quoted") is not None:
        return "quoted"
    if match.group("template") is not None:
        return "template"
    return "bare"


def _trimmed_match_value(match, group):
    raw_value = match.group(group)
    value = raw_value.strip()
    start = match.start(group) + len(raw_value) - len(raw_value.lstrip())
    return value, start, start + len(value)


def _first_unescaped_js_interpolation(value: str) -> int | None:
    search_start = 0
    while True:
        marker = value.find("${", search_start)
        if marker < 0:
            return None
        backslashes = 0
        index = marker - 1
        while index >= 0 and value[index] == "\\":
            backslashes += 1
            index -= 1
        if backslashes % 2 == 0:
            return marker
        search_start = marker + 2


def _looks_like_secret_template_prefix(value: str) -> bool:
    if len(value) < 16:
        return False
    if any(char in "$+/=" for char in value):
        return True

    character_classes = []
    for char in value:
        if char.islower():
            character_classes.append("lower")
        elif char.isupper():
            character_classes.append("upper")
        elif char.isdigit():
            character_classes.append("digit")
    transitions = sum(
        left != right for left, right in zip(character_classes, character_classes[1:])
    )
    return transitions >= 10


def _checksum_match_values(
    match, group: str, rel_name: str
) -> tuple[tuple[str, int, int], ...]:
    value, start, end = _trimmed_match_value(match, group)
    if group == "template":
        normalized = rel_name.lower()
        if normalized.endswith(".go"):
            return ((value, start, end),) if len(value) >= 16 else ()
        if not normalized.endswith((*JS_TS_SUFFIXES, ".html", ".htm")):
            return ()
        interpolation = _first_unescaped_js_interpolation(value)
        if interpolation is not None:
            prefix = value[:interpolation].rstrip()
            if not _looks_like_secret_template_prefix(prefix):
                return ()
            return ((prefix, start, start + len(prefix)),)
        return ((value, start, end),) if len(value) >= 16 else ()
    return ((value, start, end),)


def _integrity_field_candidates(
    line_content: str,
    keyed_spans,
    context_spans,
    approved_spans,
    *,
    rel_name: str,
):
    candidates = []
    value_spans = []
    for match in INTEGRITY_FIELD_VALUE_RE.finditer(line_content):
        group = _integrity_value_group(match)
        for value, start, end in _checksum_match_values(match, group, rel_name):
            value_spans.append((start, end))
            if secret_shapes.is_prefixed_hex_digest(value) or _is_covered_by_span(
                value, start, keyed_spans, context_spans, approved_spans
            ):
                continue
            candidates.append((start, 1, value, False, end))
    return candidates, value_spans


def _hash_field_candidates(
    line_content: str,
    keyed_spans,
    context_spans,
    approved_spans,
    *,
    rel_name: str,
):
    candidates = []
    value_spans = []
    for match in HASH_FIELD_VALUE_RE.finditer(line_content):
        if match.group("quoted") is not None:
            group = "quoted"
        else:
            group = "template"
        for value, start, end in _checksum_match_values(match, group, rel_name):
            value_spans.append((start, end))
            if _is_conventional_lowercase_hash(value) or _is_covered_by_span(
                value, start, keyed_spans, context_spans, approved_spans
            ):
                continue
            candidates.append((start, 1, value, False, end))
    return candidates, value_spans


def _sri_generic_candidates(
    line_content: str, keyed_spans, integrity_spans, approved_spans
):
    candidates = []
    sri_spans = []
    for match in SRI_CANDIDATE_RE.finditer(line_content):
        token = match.group("token")
        start = match.start("token")
        end = match.end("token")
        if _is_covered_by_span(
            token, start, keyed_spans, integrity_spans, approved_spans
        ):
            continue
        sri_spans.append((start, end))
        candidates.append((start, 2, token, True, end))
    return candidates, sri_spans


def _bare_generic_candidates(
    line_content: str, keyed_spans, sri_spans, integrity_spans, approved_spans
):
    candidates = []
    for match in BARE_GENERIC_VALUE.finditer(line_content):
        token = match.group("bare")
        start = match.start("bare")
        if not _has_bare_token_charset_mix(token) or _is_covered_by_span(
            token, start, keyed_spans, sri_spans, integrity_spans, approved_spans
        ):
            continue
        candidates.append((start, 3, token, True, match.end("bare")))
    return candidates


def _is_generated_directory_identifier(
    line_content: str, token: str, rel_path: str
) -> bool:
    """A generated, noncredential ID repeated in its directory is not a key."""
    if not _TIMESTAMPED_DIRECTORY_ID.fullmatch(token):
        return False
    if PurePosixPath(rel_path.replace("\\", "/")).parent.name != token:
        return False
    match = _JSON_DIRECTORY_ID_LINE.fullmatch(line_content.rstrip("\r\n"))
    if match is None or match.group("value") != token:
        return False
    key = match.group("key")
    return bool(
        _IDENTIFIER_FIELD_NAME.fullmatch(key)
        and not re.fullmatch(_SECRET_KEY_NAME_RE, key)
        and not any(stem in key.lower() for stem in _SENSITIVE_ID_FIELD_STEMS)
    )


def _find_generic_values(
    line_content: str,
    *,
    approved_structural_spans: tuple[tuple[int, int], ...],
    structural_contexts: tuple[tuple[int, int, str, str], ...],
    theme_context: secret_shapes.MonacoThemeContext,
    rel_name: str,
    file_lines=None,
    line_number=0,
    message_catalog: bool = False,
):
    if rel_name == "yarn.lock":
        yarn_match = YARN_INTEGRITY_RE.fullmatch(line_content)
        if yarn_match is not None:
            value = yarn_match.group("value")
            structural_contexts = (
                *structural_contexts,
                (
                    yarn_match.start("value"),
                    yarn_match.end("value"),
                    value,
                    value,
                ),
            )
    approved_spans = _merge_spans(approved_structural_spans)
    context_spans = _merge_spans(
        (start, end) for start, end, _, _ in structural_contexts
    )
    candidates, keyed_spans = _keyed_generic_candidates(
        line_content,
        theme_context=theme_context,
        rel_name=rel_name,
        file_lines=file_lines,
        line_number=line_number,
        message_catalog=message_catalog,
    )
    candidates.extend(
        _structural_generic_candidates(structural_contexts, keyed_spans, approved_spans)
    )

    integrity_spans = list(context_spans)
    if rel_name.lower().endswith(_YAML_SYNTAX_SUFFIXES):
        decorated, decorated_spans = _decorated_generic_candidates(
            line_content, keyed_spans, context_spans, approved_spans
        )
    else:
        # ``&anchor value`` / ``!!tag value`` is YAML syntax. In Rust, C++ or
        # Go source ``&mut DecompressionMatcherBuilder`` is a reference to a
        # type, not an anchored value (W3 R6: 8 "secrets" in ripgrep).
        decorated, decorated_spans = [], []
    integrity, field_spans = _integrity_field_candidates(
        line_content,
        keyed_spans,
        context_spans,
        approved_spans,
        rel_name=rel_name,
    )
    hashes, hash_spans = _hash_field_candidates(
        line_content,
        keyed_spans,
        context_spans,
        approved_spans,
        rel_name=rel_name,
    )
    candidates.extend((*decorated, *integrity, *hashes))
    integrity_spans.extend((*decorated_spans, *field_spans, *hash_spans))
    integrity_spans = _merge_spans(integrity_spans)
    sri, sri_spans = _sri_generic_candidates(
        line_content, keyed_spans, integrity_spans, approved_spans
    )
    candidates.extend(sri)
    candidates.extend(
        _bare_generic_candidates(
            line_content,
            keyed_spans,
            sri_spans,
            integrity_spans,
            approved_spans,
        )
    )

    in_lockfile = _is_lockfile_name(rel_name)
    sri_name_at = -1  # searched once, when a digest-shaped value needs it
    for start, priority, token, is_bare, source_end in sorted(candidates):
        keyed = priority == 0
        if not keyed and not in_lockfile and _is_valid_sri_token(token):
            if sri_name_at == -1:
                sri_name = _SRI_SECRET_NAME_RE.search(line_content)
                sri_name_at = sri_name.start() if sri_name is not None else None
            if sri_name_at is None or sri_name_at >= start:
                # A CSP source or subresource-integrity hash ('sha256-<digest>'):
                # a public digest of public content. Lockfiles keep their own
                # structural checks; a secret- or session-named value stays.
                continue
        yield token, is_bare, start, source_end, keyed


@lru_cache(maxsize=256)
def _is_lockfile_name(rel_name: str) -> bool:
    lowered = rel_name.lower()
    return (
        lowered.endswith(".lock")
        or lowered in JSON_LOCKFILE_NAMES
        or lowered == "pnpm-lock.yaml"
        or _is_nuget_lockfile_name(rel_name)
    )


def _merge_spans(spans) -> list[tuple[int, int]]:
    spans = sorted(spans)
    if not spans:
        return []

    merged = [spans[0]]
    for start, end in spans[1:]:
        previous_start, previous_end = merged[-1]
        if start <= previous_end:
            merged[-1] = (previous_start, max(previous_end, end))
        else:
            merged.append((start, end))
    return merged


def _is_known_integrity_candidate(
    token: str, start: int, known_integrity_spans: list[tuple[int, int]]
) -> bool:
    end = start + len(token)
    span_index = bisect_right(known_integrity_spans, (start, float("inf"))) - 1
    if span_index < 0:
        return False
    span_start, span_end = known_integrity_spans[span_index]
    return span_start <= start and end <= span_end


def _is_valid_sri_token(value: str) -> bool:
    match = SRI_VALUE_RE.fullmatch(value)
    if match is None:
        return False

    algorithm = match.group("algorithm").lower()
    expected_digest_length = SRI_DIGEST_LENGTHS[algorithm]
    expected_encoded_length = 4 * ((expected_digest_length + 2) // 3)
    expected_padding = (-expected_digest_length) % 3
    encoded_digest = match.group("digest")
    unpadded_digest = encoded_digest.rstrip("=")
    supplied_padding = len(encoded_digest) - len(unpadded_digest)
    if len(
        unpadded_digest
    ) != expected_encoded_length - expected_padding or supplied_padding not in {
        0,
        expected_padding,
    }:
        return False

    normalized_digest = unpadded_digest.translate(str.maketrans("-_", "+/"))
    normalized_digest += "=" * expected_padding
    try:
        digest = base64.b64decode(normalized_digest, validate=True)
    except (binascii.Error, ValueError):
        return False

    return len(digest) == expected_digest_length


def _is_valid_standard_sri_token(value: str, pattern) -> bool:
    match = pattern.fullmatch(value)
    if match is None:
        return False

    algorithm = match.group("algorithm")
    expected_digest_length = SRI_DIGEST_LENGTHS[algorithm]
    expected_encoded_length = 4 * ((expected_digest_length + 2) // 3)
    expected_padding = (-expected_digest_length) % 3
    encoded_digest = match.group("digest")
    unpadded_digest = encoded_digest.rstrip("=")
    supplied_padding = len(encoded_digest) - len(unpadded_digest)
    if len(
        unpadded_digest
    ) != expected_encoded_length - expected_padding or supplied_padding not in {
        0,
        expected_padding,
    }:
        return False

    normalized_digest = unpadded_digest + ("=" * expected_padding)
    try:
        digest = base64.b64decode(normalized_digest, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(digest) == expected_digest_length


def _is_valid_npm_sri_token(value: str) -> bool:
    return _is_valid_standard_sri_token(value, NPM_SRI_VALUE_RE)


def _is_valid_yarn_sri_token(value: str) -> bool:
    return _is_valid_standard_sri_token(value, YARN_SRI_VALUE_RE)


def _is_valid_sri_list(value: str, token_validator) -> bool:
    if value.strip() != value or any(character in value for character in "\t\r\n"):
        return False
    tokens = value.split(" ")
    return (
        1 <= len(tokens) <= 8
        and all(tokens)
        and all(token_validator(token) for token in tokens)
    )


def _is_valid_raw_sha512(value: str) -> bool:
    if RAW_BASE64_VALUE_RE.fullmatch(value) is None:
        return False
    unpadded_value = value.rstrip("=")
    if len(unpadded_value) != 86 or len(value) - len(unpadded_value) != 2:
        return False
    try:
        digest = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(digest) == 64


def _is_conventional_lowercase_hash(value: str) -> bool:
    prefixed = re.fullmatch(r"(sha(?:1|224|256|384|512))[:=-]([0-9a-f]+)", value)
    if prefixed is not None:
        return len(prefixed.group(2)) == 2 * SRI_DIGEST_LENGTHS[prefixed.group(1)]
    return (
        len(value)
        in {2 * digest_length for digest_length in SRI_DIGEST_LENGTHS.values()}
        and re.fullmatch(r"[0-9a-f]+", value) is not None
    )


_JSON_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_MAX_JSON_DEPTH = 256
_MAX_JSON_NODES = 500_000
_MAX_JSON_CAPTURED_STRINGS = 100_000
_MAX_PNPM_YAML_NODES = 500_000
_MAX_GENERIC_YAML_EVENTS = 500_000
_MAX_GENERIC_YAML_NODES = 500_000
_MAX_YARN_ENTRIES = 100_000
_MAX_YARN_HEADER_LENGTH = 65_536
_MAX_YARN_SELECTORS = 4_096
_MAX_YARN_ENTRY_DEPENDENCIES = 100_000


class _SecretContextLimit(ValueError):
    def __init__(self, message: str, line: int):
        super().__init__(message)
        self.line = max(1, line)


@dataclass(frozen=True)
class _ContextUnparsed:
    """A structured file that could not be parsed, as opposed to one whose
    analysis hit a size budget (reported as a bare line number)."""

    line: int
    problem: str = ""


SECRET_CONTEXT_UNPARSED = "secret_context_unparsed"
SECRET_CONTEXT_LIMIT = "secret_context_limit"


class _JsonSpanParser:
    def __init__(self, source: str, *, capture_path, root_keys, jsonc: bool = False):
        self.source = source
        self.capture_path = capture_path
        self.root_keys = root_keys
        self.jsonc = jsonc
        self.index = 0
        self.node_count = 0
        self.string_spans = []

    def parse(self):
        value = self._parse_value((), 0)
        self._skip_ignored()
        if self.index != len(self.source):
            raise ValueError("trailing JSON content")
        return value, self.string_spans

    def _parse_value(self, path, depth):
        self._enter_value(depth)
        self._skip_ignored()
        if self.index >= len(self.source):
            raise ValueError("missing JSON value")

        char = self.source[self.index]
        if char == "{":
            return self._parse_object(path, depth)
        if char == "[":
            return self._parse_array(path, depth)
        if char == '"':
            return self._parse_captured_string(path)
        return self._parse_scalar_value()

    def _enter_value(self, depth):
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("JSON nesting limit exceeded")
        self.node_count += 1
        if self.node_count > _MAX_JSON_NODES:
            raise ValueError("JSON node limit exceeded")

    def _parse_captured_string(self, path):
        value, start, end = self._parse_string()
        capture_kind = self.capture_path(path)
        if capture_kind is None:
            return value
        if len(self.string_spans) >= _MAX_JSON_CAPTURED_STRINGS:
            raise ValueError("JSON capture limit exceeded")
        self.string_spans.append((capture_kind, value, start, end))
        return value

    def _parse_scalar_value(self):
        if self.source.startswith("true", self.index):
            self.index += 4
            return True
        if self.source.startswith("false", self.index):
            self.index += 5
            return False
        if self.source.startswith("null", self.index):
            self.index += 4
            return None

        match = _JSON_NUMBER_RE.match(self.source, self.index)
        if match is None:
            raise ValueError("invalid JSON value")
        token = match.group(0)
        self.index = match.end()
        if any(marker in token for marker in ".eE"):
            return float(token)
        return int(token)

    def _parse_object(self, path, depth):
        self.index += 1
        root_result = {} if not path else None
        seen_keys = set()
        self._skip_ignored()
        if self._consume("}"):
            return root_result

        while True:
            key = self._parse_object_key(seen_keys)
            value = self._parse_value((*path, key), depth + 1)
            if root_result is not None and key in self.root_keys:
                root_result[key] = value
            if self._finish_object_member():
                return root_result

    def _parse_object_key(self, seen_keys):
        self._skip_ignored()
        if self.index >= len(self.source) or self.source[self.index] != '"':
            raise ValueError("JSON object key must be a string")
        key, _, _ = self._parse_string()
        if key in seen_keys:
            raise ValueError("duplicate JSON key")
        seen_keys.add(key)
        self._skip_ignored()
        if not self._consume(":"):
            raise ValueError("missing JSON object colon")
        return key

    def _finish_object_member(self):
        self._skip_ignored()
        if self._consume("}"):
            return True
        if not self._consume(","):
            raise ValueError("missing JSON object separator")
        self._skip_ignored()
        if self.index >= len(self.source) or self.source[self.index] != "}":
            return False
        if not self.jsonc:
            raise ValueError("trailing JSON object comma")
        self.index += 1
        return True

    def _parse_array(self, path, depth):
        self.index += 1
        item_index = 0
        self._skip_ignored()
        if self._consume("]"):
            return [] if not path else None

        while True:
            item_path = (*path, item_index)
            self._parse_value(item_path, depth + 1)
            item_index += 1
            self._skip_ignored()
            if self._consume("]"):
                return [] if not path else None
            if not self._consume(","):
                raise ValueError("missing JSON array separator")
            self._skip_ignored()
            if self.index < len(self.source) and self.source[self.index] == "]":
                if not self.jsonc:
                    raise ValueError("trailing JSON array comma")
                self.index += 1
                return [] if not path else None

    def _parse_string(self):
        content_start = self.index + 1
        try:
            value, end = json.decoder.scanstring(self.source, content_start, True)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("invalid JSON string") from exc
        self.index = end
        return value, content_start, end - 1

    def _skip_ignored(self):
        while True:
            while (
                self.index < len(self.source) and self.source[self.index] in " \t\r\n"
            ):
                self.index += 1
            if not self.jsonc or self.index + 1 >= len(self.source):
                return
            marker = self.source[self.index : self.index + 2]
            if marker == "//":
                line_end_candidates = [
                    position
                    for position in (
                        self.source.find("\r", self.index + 2),
                        self.source.find("\n", self.index + 2),
                    )
                    if position >= 0
                ]
                if not line_end_candidates:
                    self.index = len(self.source)
                else:
                    line_end = min(line_end_candidates)
                    self.index = line_end + (
                        2 if self.source.startswith("\r\n", line_end) else 1
                    )
                continue
            if marker == "/*":
                comment_end = self.source.find("*/", self.index + 2)
                if comment_end < 0:
                    raise ValueError("unterminated JSONC comment")
                self.index = comment_end + 2
                continue
            return

    def _consume(self, token: str) -> bool:
        if self.source.startswith(token, self.index):
            self.index += len(token)
            return True
        return False


def _is_safe_npm_package_name(package_name) -> bool:
    if not isinstance(package_name, str) or "\\" in package_name:
        return False
    parts = package_name.split("/")
    if package_name.startswith("@"):
        return (
            len(package_name) <= 214
            and len(parts) == 2
            and _NPM_PACKAGE_SEGMENT_RE.fullmatch(parts[0][1:]) is not None
            and _NPM_PACKAGE_SEGMENT_RE.fullmatch(parts[1]) is not None
        )
    return len(parts) == 1 and _NPM_PACKAGE_SEGMENT_RE.fullmatch(parts[0]) is not None


def _split_npm_descriptor(selector: str):
    if selector.startswith("@"):
        scope_end = selector.find("/")
        delimiter = selector.find("@", scope_end + 1) if scope_end > 1 else -1
    else:
        delimiter = selector.find("@")
    if delimiter <= 0:
        return None
    package_name = selector[:delimiter]
    requested = selector[delimiter + 1 :]
    if not requested or not _is_safe_npm_package_name(package_name):
        return None
    return package_name, requested


def _has_safe_pnpm_id_text(package_id) -> bool:
    return (
        isinstance(package_id, str)
        and len(package_id) <= 1024
        and "\\" not in package_id
        and ".." not in package_id
        and all(
            character.isprintable() and not character.isspace()
            for character in package_id
        )
    )


def _is_safe_pnpm_descriptor_id(package_id: str, *, leading_slash: bool) -> bool:
    if leading_slash:
        if not package_id.startswith("/"):
            return False
        package_id = package_id[1:]
    descriptor = _split_npm_descriptor(package_id)
    return descriptor is not None and descriptor[1][0].isalnum()


def _is_safe_pnpm_v5_id(package_id: str) -> bool:
    if not package_id.startswith("/"):
        return False
    parts = package_id[1:].split("/")
    if parts[0].startswith("@"):
        if len(parts) != 3:
            return False
        package_name = f"{parts[0]}/{parts[1]}"
        version = parts[2]
    else:
        if len(parts) != 2:
            return False
        package_name, version = parts
    return (
        _is_safe_npm_package_name(package_name)
        and bool(version)
        and version[0].isalnum()
    )


def _is_safe_pnpm_package_id(package_id, lockfile_version: str) -> bool:
    if not _has_safe_pnpm_id_text(package_id):
        return False
    if lockfile_version == "9.0":
        return _is_safe_pnpm_descriptor_id(package_id, leading_slash=False)
    if lockfile_version in {"6.0", "6.1"}:
        return _is_safe_pnpm_descriptor_id(package_id, leading_slash=True)
    return _is_safe_pnpm_v5_id(package_id)


def _is_safe_nuget_package_id(package_id) -> bool:
    return (
        isinstance(package_id, str)
        and _NUGET_PACKAGE_ID_RE.fullmatch(package_id) is not None
    )


def _is_safe_npm_package_path(package_path) -> bool:
    if not isinstance(package_path, str) or "\\" in package_path:
        return False

    parts = package_path.split("/")
    index = 0
    while index < len(parts):
        if parts[index] != "node_modules" or index + 1 >= len(parts):
            return False
        index += 1
        if parts[index].startswith("@"):
            if index + 1 >= len(parts):
                return False
            package_name = f"{parts[index]}/{parts[index + 1]}"
            index += 2
        else:
            package_name = parts[index]
            index += 1
        if not _is_safe_npm_package_name(package_name):
            return False
    return True


def _is_npm_integrity_path(path, lockfile_version: int) -> bool:
    if lockfile_version in {2, 3} and len(path) == 3 and path[0] == "packages":
        return _is_safe_npm_package_path(path[1]) and path[2] == "integrity"

    if lockfile_version not in {1, 2}:
        return False
    if len(path) < 3 or len(path) % 2 == 0 or path[-1] != "integrity":
        return False
    for index, segment in enumerate(path[:-1]):
        if index % 2 == 0:
            if segment != "dependencies":
                return False
        elif not _is_safe_npm_package_name(segment):
            return False
    return True


def _is_safe_bun_package_key(package_key) -> bool:
    if not isinstance(package_key, str) or "\\" in package_key:
        return False
    parts = package_key.split("/")
    index = 0
    while index < len(parts):
        if parts[index].startswith("@"):
            if index + 1 >= len(parts):
                return False
            package_name = f"{parts[index]}/{parts[index + 1]}"
            index += 2
        else:
            package_name = parts[index]
            index += 1
        if not _is_safe_npm_package_name(package_name):
            return False
    return bool(parts)


def _is_bun_package_tuple_path(path, item_index: int) -> bool:
    return (
        len(path) == 3
        and path[0] == "packages"
        and _is_safe_bun_package_key(path[1])
        and path[2] == item_index
    )


def _is_bun_registry_descriptor(value: str) -> bool:
    descriptor = _split_npm_descriptor(value)
    return (
        descriptor is not None
        and _BUN_REGISTRY_VERSION_RE.fullmatch(descriptor[1]) is not None
    )


def _is_deno_package_integrity_path(path, *, ecosystem: str) -> bool:
    if len(path) != 3 or path[0] != ecosystem or path[2] != "integrity":
        return False
    descriptor = _split_npm_descriptor(path[1])
    if descriptor is None:
        return False
    requested = descriptor[1]
    return (
        requested[0].isalnum()
        and "\\" not in requested
        and ".." not in requested
        and all(
            character.isprintable() and not character.isspace()
            for character in requested
        )
    )


def _deno_integrity_kind(path):
    if len(path) == 3:
        candidate_path = path
        version_family = "v4"
    elif len(path) == 4 and path[:2] == ("npm", "packages"):
        candidate_path = ("npm", *path[2:])
        version_family = "v2"
    elif len(path) == 4 and path[:2] in {
        ("packages", "npm"),
        ("packages", "jsr"),
    }:
        candidate_path = (path[1], *path[2:])
        version_family = "v3"
    else:
        return None

    ecosystem = candidate_path[0]
    if ecosystem not in {"npm", "jsr"} or not _is_deno_package_integrity_path(
        candidate_path, ecosystem=ecosystem
    ):
        return None
    if version_family == "v2" and ecosystem != "npm":
        return None
    return f"deno_{version_family}_{ecosystem}"


def _is_flake_narhash_path(path) -> bool:
    return (
        len(path) == 4
        and path[0] == "nodes"
        and isinstance(path[1], str)
        and path[1] not in {"", ".", ".."}
        and "\\" not in path[1]
        and path[2:] == ("locked", "narHash")
    )


def _is_nuget_contenthash_path(path) -> bool:
    return (
        len(path) == 4
        and path[0] == "dependencies"
        and isinstance(path[1], str)
        and bool(path[1])
        and _is_safe_nuget_package_id(path[2])
        and path[3] == "contentHash"
    )


def _is_nuget_lockfile_name(rel_name: str) -> bool:
    return rel_name == "packages.lock.json" or (
        NUGET_LOCKFILE_NAME_RE.fullmatch(rel_name) is not None
    )


def _line_spans(source: str, absolute_spans) -> dict[int, tuple[tuple[int, int], ...]]:
    line_starts = [0]
    line_starts.extend(match.end() for match in re.finditer(r"\r\n?|\n", source))
    spans_by_line = {}
    for start, end in absolute_spans:
        line_index = bisect_right(line_starts, start) - 1
        end_line_index = bisect_right(line_starts, max(start, end - 1)) - 1
        if line_index != end_line_index:
            continue
        line_start = line_starts[line_index]
        spans_by_line.setdefault(line_index + 1, []).append(
            (start - line_start, end - line_start)
        )
    return {line: tuple(sorted(spans)) for line, spans in spans_by_line.items()}


def _line_contexts(source: str, absolute_contexts):
    line_starts = [0]
    line_starts.extend(match.end() for match in re.finditer(r"\r\n?|\n", source))
    contexts_by_line = {}
    for start, end, value in absolute_contexts:
        raw_value = (
            value
            if end - start == len(value) and source.startswith(value, start, end)
            else source[start:end]
        )
        line_index = bisect_right(line_starts, start) - 1
        end_line_index = bisect_right(line_starts, max(start, end - 1)) - 1
        line_start = line_starts[line_index]
        if line_index != end_line_index:
            # Multiline scalars are never approved. Keep their line-local span
            # to the scalar indicator so an inline comment cannot be mistaken
            # for part of the decoded value and hidden from raw scanning.
            end = start + 1
        contexts_by_line.setdefault(line_index + 1, []).append(
            (start - line_start, end - line_start, value, raw_value)
        )
    return {
        line: tuple(sorted(contexts)) for line, contexts in contexts_by_line.items()
    }


def _parse_yarn_entry_header(line: str):
    if (
        not line
        or len(line) > _MAX_YARN_HEADER_LENGTH
        or line[0].isspace()
        or not line.endswith(":")
        or line.count(", ") >= _MAX_YARN_SELECTORS
    ):
        return None
    selectors = line[:-1].split(", ")
    if not selectors:
        return None
    normalized_selectors = []
    for selector in selectors:
        if len(selector) >= 2 and selector[0] in {'"', "'"}:
            if selector[-1] != selector[0]:
                return None
            selector = selector[1:-1]
        elif '"' in selector or "'" in selector:
            return None
        if _split_npm_descriptor(selector) is None:
            return None
        normalized_selectors.append(selector)
    return tuple(normalized_selectors)


def _new_yarn_entry():
    return {
        "scalar_fields": set(),
        "integrities": [],
        "dependency_fields": set(),
        "dependency_keys": {},
        "dependency_section": None,
    }


def _finish_yarn_entry(entry, approved_candidates) -> bool:
    if entry is None:
        return True
    if "version" not in entry["scalar_fields"]:
        return False
    if len(entry["integrities"]) == 1:
        line_number, start, end, value = entry["integrities"][0]
        if _is_valid_yarn_sri_token(value):
            approved_candidates.append((line_number, start, end))
    return True


def _start_yarn_entry(line: str, seen_selectors):
    selectors = _parse_yarn_entry_header(line)
    if selectors is None:
        return None
    fingerprints = {
        blake2s(selector.encode("utf-8", "surrogatepass"), digest_size=16).digest()
        for selector in selectors
    }
    if len(fingerprints) != len(selectors) or any(
        fingerprint in seen_selectors for fingerprint in fingerprints
    ):
        return None
    seen_selectors.update(fingerprints)
    return _new_yarn_entry()


def _record_yarn_scalar(entry, line: str):
    match = YARN_SCALAR_RE.fullmatch(line)
    if match is None:
        return None
    field = match.group("field")
    if field in entry["scalar_fields"]:
        return False
    entry["scalar_fields"].add(field)
    entry["dependency_section"] = None
    return True


def _record_yarn_integrity(entry, line: str, line_number: int):
    match = YARN_INTEGRITY_RE.fullmatch(line)
    if match is None:
        return None
    if entry["integrities"]:
        return False
    entry["integrities"].append(
        (
            line_number,
            match.start("value"),
            match.end("value"),
            match.group("value"),
        )
    )
    entry["dependency_section"] = None
    return True


def _record_yarn_dependency_header(entry, line: str):
    match = YARN_DEPENDENCY_HEADER_RE.fullmatch(line)
    if match is None:
        return None
    field = match.group("field")
    if field in entry["dependency_fields"]:
        return False
    entry["dependency_fields"].add(field)
    entry["dependency_keys"].setdefault(field, set())
    entry["dependency_section"] = field
    return True


def _record_yarn_dependency(entry, line: str) -> bool:
    match = YARN_DEPENDENCY_RE.fullmatch(line)
    section = entry["dependency_section"]
    if match is None or section is None:
        return False
    package_name = match.group("name")
    dependency_keys = entry["dependency_keys"][section]
    fingerprint = blake2s(
        package_name.encode("utf-8", "surrogatepass"), digest_size=16
    ).digest()
    if (
        not _is_safe_npm_package_name(package_name)
        or len(dependency_keys) >= _MAX_YARN_ENTRY_DEPENDENCIES
        or fingerprint in dependency_keys
    ):
        return False
    dependency_keys.add(fingerprint)
    return True


def _consume_yarn_entry_line(entry, line: str, line_number: int) -> bool:
    result = _record_yarn_scalar(entry, line)
    if result is not None:
        return result
    result = _record_yarn_integrity(entry, line, line_number)
    if result is not None:
        return result
    result = _record_yarn_dependency_header(entry, line)
    if result is not None:
        return result
    return _record_yarn_dependency(entry, line)


def _group_yarn_approved_spans(approved_candidates):
    approved_by_line = {}
    for line_number, start, end in approved_candidates:
        approved_by_line.setdefault(line_number, []).append((start, end))
    return {line: tuple(sorted(spans)) for line, spans in approved_by_line.items()}


def _yarn_integrity_spans(file_lines: list[str]):
    expected_header = [YARN_V1_GENERATED_HEADER, YARN_V1_HEADER]
    if (
        len(file_lines) < 2
        or [line.rstrip("\r\n") for line in file_lines[:2]] != expected_header
    ):
        return {}, {}

    current_entry = None
    seen_selectors = set()
    entry_count = 0
    approved_candidates = []
    for line_number, raw_line in enumerate(file_lines[2:], start=3):
        line = raw_line.rstrip("\r\n")
        if not line or line.lstrip().startswith("#"):
            continue
        if line[0].isspace():
            if current_entry is None or not _consume_yarn_entry_line(
                current_entry, line, line_number
            ):
                return {}, {}
            continue
        if not _finish_yarn_entry(current_entry, approved_candidates):
            return {}, {}
        entry_count += 1
        if entry_count > _MAX_YARN_ENTRIES:
            return {}, {}
        current_entry = _start_yarn_entry(line, seen_selectors)
        if current_entry is None:
            return {}, {}

    if not _finish_yarn_entry(current_entry, approved_candidates):
        return {}, {}
    return _group_yarn_approved_spans(approved_candidates), {}


def _capture_npm_integrity_path(path):
    if not path or path[-1] != "integrity":
        return None
    return path[0] if _is_npm_integrity_path(path, 2) else "context"


def _capture_bun_integrity_path(path):
    if _is_bun_package_tuple_path(path, 0):
        return ("bun_descriptor", path[1])
    if _is_bun_package_tuple_path(path, 2):
        return ("bun_git_id", path[1])
    if _is_bun_package_tuple_path(path, 3):
        return ("bun_integrity", path[1])
    if len(path) == 3 and path[0] == "packages" and path[2] == 3:
        return "context"
    if path and path[-1] == "integrity":
        return "context"
    return None


def _capture_deno_integrity_path(path):
    if not path or path[-1] != "integrity":
        return None
    return _deno_integrity_kind(path) or "context"


def _capture_flake_integrity_path(path):
    if not path or path[-1] != "narHash":
        return None
    return "flake" if _is_flake_narhash_path(path) else "context"


def _capture_nuget_integrity_path(path):
    if not path or path[-1] != "contentHash":
        return None
    return "nuget" if _is_nuget_contenthash_path(path) else "context"


def _json_capture_path_for(rel_name: str):
    if rel_name in NPM_LOCKFILE_NAMES:
        return _capture_npm_integrity_path
    if rel_name == "bun.lock":
        return _capture_bun_integrity_path
    if rel_name == "deno.lock":
        return _capture_deno_integrity_path
    if rel_name == "flake.lock":
        return _capture_flake_integrity_path
    return _capture_nuget_integrity_path


def _json_context_values(rel_name: str, string_spans):
    return [
        (start, end, value)
        for kind, value, start, end in string_spans
        if not (
            rel_name == "bun.lock"
            and isinstance(kind, tuple)
            and kind[0] in {"bun_descriptor", "bun_git_id"}
        )
    ]


def _npm_integrity_validator(kind, lockfile_version):
    packages_context = kind == "packages" and lockfile_version in {2, 3}
    dependencies_context = kind == "dependencies" and lockfile_version in {1, 2}
    if not packages_context and not dependencies_context:
        return None
    if dependencies_context or lockfile_version == 2:
        return _is_valid_yarn_sri_token
    return _is_valid_npm_sri_token


def _approved_npm_json_spans(document, string_spans):
    lockfile_version = document.get("lockfileVersion")
    if type(lockfile_version) is not int or lockfile_version not in {1, 2, 3}:
        return []
    approved_spans = []
    for kind, value, start, end in string_spans:
        validator = _npm_integrity_validator(kind, lockfile_version)
        if validator is not None and _is_valid_sri_list(value, validator):
            approved_spans.append((start, end))
    return approved_spans


_BUN_GITHUB_DESCRIPTOR_RE = re.compile(
    r"github:(?P<owner>[A-Za-z0-9][A-Za-z0-9-]{0,38})/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100})#(?P<commit>[0-9a-f]{7,40})"
)


def _bun_github_resolution(descriptor: str):
    split = _split_npm_descriptor(descriptor)
    if split is None:
        return None
    return _BUN_GITHUB_DESCRIPTOR_RE.fullmatch(split[1])


def _is_bun_github_resolution(descriptor: str, value: str) -> bool:
    """The id Bun derives from the ``github:owner/repo#commit`` resolution
    written in the same package tuple: ``owner-repo-commit`` or the commit."""
    match = _bun_github_resolution(descriptor)
    if match is None:
        return False
    expected = "-".join(match.group("owner", "repo", "commit"))
    return value.lower() in {expected.lower(), match.group("commit")}


def _is_approved_bun_span(kind, value, descriptors) -> bool:
    if not isinstance(kind, tuple):
        return False
    descriptor = descriptors.get(kind[1], "")
    if kind[0] == "bun_integrity":
        return _is_valid_sri_token(value) and (
            _is_bun_registry_descriptor(descriptor)
            or _bun_github_resolution(descriptor) is not None
        )
    if kind[0] == "bun_git_id":
        return _is_bun_github_resolution(descriptor, value)
    return False


def _approved_bun_json_spans(document, string_spans):
    from skylos.rules.sca.bun_lockfile import SUPPORTED_BUN_LOCK_VERSIONS

    lockfile_version = document.get("lockfileVersion")
    if (
        type(lockfile_version) is not int
        or lockfile_version not in SUPPORTED_BUN_LOCK_VERSIONS
    ):
        return []
    descriptors = {
        kind[1]: value
        for kind, value, _, _ in string_spans
        if isinstance(kind, tuple) and kind[0] == "bun_descriptor"
    }
    return [
        (start, end)
        for kind, value, start, end in string_spans
        if _is_approved_bun_span(kind, value, descriptors)
    ]


def _is_approved_deno_integrity(kind, value, expected_prefix, lockfile_version):
    if not isinstance(kind, str) or not kind.startswith(expected_prefix):
        return False
    if kind.endswith("_npm"):
        return _is_valid_sri_list(value, _is_valid_npm_sri_token)
    if not kind.endswith("_jsr"):
        return False
    if lockfile_version == "3":
        return DENO_V3_JSR_INTEGRITY_RE.fullmatch(value) is not None
    return LOWERCASE_SHA256_HEX_RE.fullmatch(value) is not None


def _approved_deno_json_spans(document, string_spans):
    lockfile_version = document.get("version")
    expected_prefix = {
        "2": "deno_v2_",
        "3": "deno_v3_",
        "4": "deno_v4_",
        "5": "deno_v4_",
    }.get(lockfile_version)
    if expected_prefix is None:
        return []
    return [
        (start, end)
        for kind, value, start, end in string_spans
        if _is_approved_deno_integrity(kind, value, expected_prefix, lockfile_version)
    ]


def _approved_flake_json_spans(document, string_spans):
    if type(document.get("version")) is not int or document.get("version") != 7:
        return []
    return [
        (start, end)
        for kind, value, start, end in string_spans
        if kind == "flake"
        and value.startswith("sha256-")
        and _is_valid_npm_sri_token(value)
    ]


def _approved_nuget_json_spans(document, string_spans):
    if type(document.get("version")) is not int or document.get("version") != 1:
        return []
    return [
        (start, end)
        for kind, value, start, end in string_spans
        if kind == "nuget" and _is_valid_raw_sha512(value)
    ]


def _approved_json_spans(rel_name: str, document, string_spans):
    if rel_name in NPM_LOCKFILE_NAMES:
        return _approved_npm_json_spans(document, string_spans)
    if rel_name == "bun.lock":
        return _approved_bun_json_spans(document, string_spans)
    if rel_name == "deno.lock":
        return _approved_deno_json_spans(document, string_spans)
    if rel_name == "flake.lock":
        return _approved_flake_json_spans(document, string_spans)
    return _approved_nuget_json_spans(document, string_spans)


def _json_integrity_spans(rel_name: str, file_lines: list[str]):
    if rel_name not in JSON_LOCKFILE_NAMES and not _is_nuget_lockfile_name(rel_name):
        return {}, {}

    source = "".join(file_lines)
    root_key = (
        "lockfileVersion"
        if rel_name in {*NPM_LOCKFILE_NAMES, "bun.lock"}
        else "version"
    )
    parser = _JsonSpanParser(
        source,
        capture_path=_json_capture_path_for(rel_name),
        root_keys={root_key},
        jsonc=rel_name == "bun.lock",
    )
    try:
        document, string_spans = parser.parse()
    except MemoryError:
        return {}, {}
    except (OverflowError, RecursionError, ValueError):
        partial_context = _json_context_values(rel_name, parser.string_spans)
        return {}, _line_contexts(source, partial_context)

    all_contexts = _json_context_values(rel_name, string_spans)
    context_by_line = _line_contexts(source, all_contexts)
    if not isinstance(document, dict):
        return {}, context_by_line
    approved_spans = _approved_json_spans(rel_name, document, string_spans)
    return _line_spans(source, approved_spans), context_by_line


def _yaml_scalar_content_span(source: str, event):
    start = event.start_mark.index
    end = event.end_mark.index
    if event.style in {'"', "'"}:
        quote_offset = source.find(event.style, start, end)
        if quote_offset < 0:
            return None
        start = quote_offset + 1
        end -= 1
    elif source.startswith(event.value, end - len(event.value), end):
        # Event start marks include an optional tag/anchor prefix. Anchor
        # aliases should report the scalar itself, not the `&name` marker.
        start = end - len(event.value)
    if start > end:
        return None
    return start, end


class _YamlSpanParser:
    def __init__(self, source: str, *, capture_path, loader):
        self.source = source
        self.capture_path = capture_path
        self.events = iter(yaml.parse(source, Loader=loader))
        self.event_count = 0
        self.node_count = 0
        self.string_spans = []

    def parse(self):
        """Return ``[(document, first_span, end_span), ...]`` and all spans.

        pnpm writes one lock document, or an environment document followed by
        the project document; any longer stream is rejected.
        """
        self._expect(yaml.events.StreamStartEvent)
        documents = []
        while True:
            event = self._next_event()
            if isinstance(event, yaml.events.StreamEndEvent):
                break
            if (
                not isinstance(event, yaml.events.DocumentStartEvent)
                or len(documents) == 2
            ):
                raise ValueError("unsupported YAML document stream")
            first_span = len(self.string_spans)
            document = self._parse_node((), 0)
            self._expect(yaml.events.DocumentEndEvent)
            documents.append((document, first_span, len(self.string_spans)))
        if not documents:
            raise ValueError("empty YAML document stream")
        try:
            next(self.events)
        except StopIteration:
            return documents, self.string_spans
        raise ValueError("trailing YAML events")

    def _next_event(self):
        self.event_count += 1
        if self.event_count > _MAX_PNPM_YAML_NODES:
            raise ValueError("YAML event limit exceeded")
        try:
            return next(self.events)
        except StopIteration as exc:
            raise ValueError("incomplete YAML event stream") from exc

    def _expect(self, event_type):
        event = self._next_event()
        if not isinstance(event, event_type):
            raise ValueError("unexpected YAML event")
        return event

    def _parse_node(self, path, depth, event=None):
        self._enter_node(depth)
        event = self._next_event() if event is None else event
        if isinstance(event, yaml.events.ScalarEvent):
            return self._parse_scalar_event(path, event)
        if isinstance(event, yaml.events.AliasEvent):
            raise ValueError("YAML aliases are not accepted")
        if isinstance(event, yaml.events.MappingStartEvent):
            return self._parse_mapping_event(path, depth, event)
        if isinstance(event, yaml.events.SequenceStartEvent):
            return self._parse_sequence_event(path, depth, event)
        raise ValueError("unsupported YAML node")

    def _enter_node(self, depth):
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("YAML nesting limit exceeded")
        self.node_count += 1
        if self.node_count > _MAX_PNPM_YAML_NODES:
            raise ValueError("YAML node limit exceeded")

    def _parse_scalar_event(self, path, event):
        capture_kind = self.capture_path(path)
        span = _yaml_scalar_content_span(self.source, event)
        if capture_kind is not None and span is not None:
            if len(self.string_spans) >= _MAX_JSON_CAPTURED_STRINGS:
                raise ValueError("YAML capture limit exceeded")
            self.string_spans.append((capture_kind, event.value, *span))
        if event.anchor is not None or event.tag is not None:
            raise ValueError("anchored or tagged YAML scalar")
        return event.value

    def _parse_mapping_key(self, event, seen_keys):
        if (
            not isinstance(event, yaml.events.ScalarEvent)
            or event.anchor is not None
            or event.tag is not None
            or event.value == "<<"
        ):
            raise ValueError("unsupported YAML mapping key")
        key = event.value
        if key in seen_keys:
            raise ValueError("duplicate YAML mapping key")
        seen_keys.add(key)
        return key

    def _parse_mapping_event(self, path, depth, event):
        if event.anchor is not None or event.tag is not None:
            raise ValueError("anchored or tagged YAML mapping")
        # Retain only the structure needed to distinguish pnpm's environment
        # and project documents. Other mappings keep their type without
        # constructing a second full tree or coercing YAML scalar spellings.
        retain_entries = path in {(), ("importers",), ("importers", ".")}
        result = {}
        seen_keys = set()
        while True:
            key_event = self._next_event()
            if isinstance(key_event, yaml.events.MappingEndEvent):
                return result
            key = self._parse_mapping_key(key_event, seen_keys)
            value = self._parse_node((*path, key), depth + 1)
            if retain_entries:
                result[key] = value

    def _parse_sequence_event(self, path, depth, event):
        if event.anchor is not None or event.tag is not None:
            raise ValueError("anchored or tagged YAML sequence")
        item_index = 0
        while True:
            child_event = self._next_event()
            if isinstance(child_event, yaml.events.SequenceEndEvent):
                return [] if not path else None
            self._parse_node((*path, item_index), depth + 1, child_event)
            item_index += 1


def _pnpm_capture_kind(path):
    if not path or path[-1] != "integrity":
        return None
    if len(path) != 4 or path[0] != "packages" or path[2] != "resolution":
        return "context"
    package_id = path[1]
    for kind, version in (("pnpm9", "9.0"), ("pnpm6", "6.0"), ("pnpm5", "5.4")):
        if _is_safe_pnpm_package_id(package_id, version):
            return kind
    return "context"


def _pnpm_context_values(scalar_spans):
    return [(start, end, value) for _, value, start, end in scalar_spans]


def _pnpm_expected_kind(lockfile_version):
    if not isinstance(lockfile_version, str):
        return None
    if lockfile_version == "9.0":
        return "pnpm9"
    if lockfile_version in {"6.0", "6.1"}:
        return "pnpm6"
    if lockfile_version in PNPM_LOCKFILE_VERSIONS:
        return "pnpm5"
    return None


def _is_pnpm_environment_pair(documents) -> bool:
    """Two documents are approved only in pnpm's environment-then-project order."""
    from skylos.rules.sca.pnpm_lockfile import _is_environment_document

    environment = documents[0][0]
    project = documents[1][0]
    return _is_environment_document(environment) and not _is_environment_document(
        project
    )


def _finish_pnpm_spans(source: str, documents, scalar_spans):
    contexts = _pnpm_context_values(scalar_spans)
    context_by_line = _line_contexts(source, contexts)
    approved_spans = []
    for document, first_span, end_span in documents:
        # Any unrecognized document keeps every digest in the file reported.
        if not isinstance(document, dict):
            return {}, context_by_line
        expected_kind = _pnpm_expected_kind(document.get("lockfileVersion"))
        if expected_kind is None:
            return {}, context_by_line
        approved_spans.extend(
            (start, end)
            for kind, value, start, end in scalar_spans[first_span:end_span]
            if kind == expected_kind
            and _is_valid_sri_list(value, _is_valid_yarn_sri_token)
        )
    return _line_spans(source, approved_spans), context_by_line


def _pnpm_integrity_spans(file_lines: list[str]):
    if yaml is None:
        return {}, {}
    source = "".join(file_lines)
    loader = getattr(yaml, "CSafeLoader", None) or yaml.SafeLoader
    parser = _YamlSpanParser(
        source,
        capture_path=_pnpm_capture_kind,
        loader=loader,
    )
    try:
        documents, scalar_spans = parser.parse()
        if len(documents) == 2 and not _is_pnpm_environment_pair(documents):
            raise ValueError("unsupported pnpm YAML document stream")
    except MemoryError:
        return {}, {}
    except (RecursionError, ValueError, yaml.YAMLError):
        partial_context = _pnpm_context_values(parser.string_spans)
        return {}, _line_contexts(source, partial_context)
    return _finish_pnpm_spans(source, documents, scalar_spans)


def _yaml_checksum_kind(key):
    if not isinstance(key, str):
        return None
    normalized = key.lower()
    if normalized in {"hash", "checksum"}:
        return "hash"
    if normalized in _CHECKSUM_FIELD_NAMES:
        return "integrity"
    return None


class _YamlChecksumCollector:
    def __init__(self, source: str, scalar_spans):
        self.source = source
        self.scalar_spans = scalar_spans
        self.stack = []
        self.scalar_anchors = {}
        self.event_count = 0
        self.node_count = 0

    def collect(self, loader):
        for event in yaml.parse(self.source, Loader=loader):
            self._handle_event(event)

    @staticmethod
    def _event_line(event) -> int:
        return getattr(getattr(event, "start_mark", None), "line", 0) + 1

    def _count_event(self, event) -> int:
        self.event_count += 1
        event_line = self._event_line(event)
        if self.event_count > _MAX_GENERIC_YAML_EVENTS:
            raise _SecretContextLimit("YAML event limit exceeded", event_line)
        return event_line

    def _count_node(self, event_line: int):
        self.node_count += 1
        if self.node_count > _MAX_GENERIC_YAML_NODES:
            raise _SecretContextLimit("YAML node limit exceeded", event_line)

    def _start_document(self):
        if self.stack:
            raise ValueError("nested YAML document")
        self.scalar_anchors.clear()

    def _end_document(self):
        if self.stack:
            raise ValueError("incomplete YAML document")

    def _consume_parent_collection(self):
        if not self.stack or not self.stack[-1][0]:
            return
        parent = self.stack[-1]
        parent[1] = not parent[1]
        parent[2] = None

    def _start_collection(self, event, event_line: int):
        self._count_node(event_line)
        self._consume_parent_collection()
        is_mapping = isinstance(event, yaml.events.MappingStartEvent)
        self.stack.append([is_mapping, True, None])

    def _end_collection(self, event):
        expected_mapping = isinstance(event, yaml.events.MappingEndEvent)
        if not self.stack or self.stack[-1][0] != expected_mapping:
            raise ValueError("unexpected YAML collection end")
        self.stack.pop()

    def _consume_mapping_scalar(self, value):
        if not self.stack or not self.stack[-1][0]:
            return None
        parent = self.stack[-1]
        if parent[1]:
            parent[1] = False
            parent[2] = value
            return None
        kind = _yaml_checksum_kind(parent[2])
        parent[1] = True
        parent[2] = None
        return kind

    def _capture(self, kind, value, span, event_line: int):
        if kind is None or span is None:
            return
        if len(self.scalar_spans) >= _MAX_JSON_CAPTURED_STRINGS:
            raise _SecretContextLimit("YAML capture limit exceeded", event_line)
        self.scalar_spans.append((kind, value, *span))

    def _handle_scalar(self, event, event_line: int):
        self._count_node(event_line)
        span = _yaml_scalar_content_span(self.source, event)
        if event.anchor is not None and span is not None:
            self.scalar_anchors[event.anchor] = (event.value, *span)
        kind = self._consume_mapping_scalar(event.value)
        self._capture(kind, event.value, span, event_line)

    def _handle_alias(self, event, event_line: int):
        self._count_node(event_line)
        anchored = self.scalar_anchors.get(event.anchor)
        value = anchored[0] if anchored is not None else None
        kind = self._consume_mapping_scalar(value)
        self._capture(kind, value, anchored[1:] if anchored else None, event_line)

    def _handle_event(self, event):
        event_line = self._count_event(event)
        if isinstance(event, yaml.events.DocumentStartEvent):
            self._start_document()
        elif isinstance(event, yaml.events.DocumentEndEvent):
            self._end_document()
        elif isinstance(
            event, (yaml.events.StreamStartEvent, yaml.events.StreamEndEvent)
        ):
            return
        elif isinstance(
            event, (yaml.events.MappingStartEvent, yaml.events.SequenceStartEvent)
        ):
            self._start_collection(event, event_line)
        elif isinstance(
            event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)
        ):
            self._end_collection(event)
        elif isinstance(event, yaml.events.ScalarEvent):
            self._handle_scalar(event, event_line)
        elif isinstance(event, yaml.events.AliasEvent):
            self._handle_alias(event, event_line)
        else:
            raise ValueError("unsupported YAML event")


def _collect_yaml_checksum_spans(source: str, loader, scalar_spans):
    _YamlChecksumCollector(source, scalar_spans).collect(loader)


def _yaml_checksum_context_spans(file_lines: list[str]):
    if yaml is None:
        return {}, {}, None

    source = "".join(file_lines)
    loader = getattr(yaml, "CSafeLoader", None) or yaml.SafeLoader
    scalar_spans = []
    incomplete_line = None
    try:
        _collect_yaml_checksum_spans(source, loader, scalar_spans)
    except MemoryError:
        return {}, {}, 1
    except _SecretContextLimit as exc:
        incomplete_line = exc.line
    except RecursionError:
        incomplete_line = 1
    except yaml.YAMLError as exc:
        incomplete_line = _ContextUnparsed(
            getattr(getattr(exc, "problem_mark", None), "line", 0) + 1,
            " ".join(str(getattr(exc, "problem", None) or "").split())[:80],
        )
    except ValueError:
        incomplete_line = _ContextUnparsed(1)

    all_contexts = []
    single_line_contexts = []
    for kind, value, start, end in scalar_spans:
        raw_value = source[start:end]
        context = (start, end, value)
        all_contexts.append(context)
        if "\n" in raw_value or "\r" in raw_value:
            # Mapping a decoded multiline scalar back to one physical line is
            # ambiguous for generic entropy. Keep it for decoded provider
            # signatures, whose location can safely point to the scalar start.
            continue
        if kind == "hash" and _is_conventional_lowercase_hash(value.strip()):
            continue
        if secret_shapes.is_prefixed_hex_digest(value):
            continue
        single_line_contexts.append(context)
    return (
        _line_contexts(source, single_line_contexts),
        _line_contexts(source, all_contexts),
        incomplete_line,
    )


def _line_value_context(line: str, raw_value: str, value_start: int):
    value = raw_value.strip()
    if not value or value[0] in {'"', "'"}:
        return None
    start = value_start + len(raw_value) - len(raw_value.lstrip())
    end = start + len(value)
    return start, end, value, line[start:end]


def _trimmed_line_context(match, line: str):
    return _line_value_context(line, match.group("value"), match.start("value"))


def _closing_quote_index(value: str, quote: str, start: int) -> int | None:
    for index in range(start, len(value)):
        if value[index] != quote:
            continue
        backslashes = 0
        preceding = index - 1
        while preceding >= 0 and value[preceding] == "\\":
            backslashes += 1
            preceding -= 1
        if backslashes % 2 == 0:
            return index
    return None


def _is_dotenv_name(rel_name: str) -> bool:
    normalized = rel_name.lower()
    return (
        normalized == ".env"
        or normalized.startswith(".env.")
        or normalized.endswith(".env")
    )


def _dotenv_line_details(line: str):
    assignment = _DOTENV_ASSIGNMENT_RE.fullmatch(line)
    if assignment is None:
        return None, None, None

    field = (assignment.group("quoted_field") or assignment.group("field")).lower()
    raw_value = assignment.group("value")
    leading = len(raw_value) - len(raw_value.lstrip())
    stripped_value = raw_value[leading:]
    if stripped_value.startswith(("'", '"')):
        quote = stripped_value[0]
        if _closing_quote_index(stripped_value, quote, 1) is not None:
            return None, None, None
        context = None
        if field in _CHECKSUM_FIELD_NAMES:
            quoted_content = stripped_value[1:]
            context = _line_value_context(
                line,
                quoted_content,
                assignment.start("value") + leading + 1,
            )
        return quote, field, context

    comment = re.search(r"[ \t]+#", raw_value)
    if comment is not None:
        raw_value = raw_value[: comment.start()]
    if field not in _CHECKSUM_FIELD_NAMES:
        return None, None, None
    return (
        None,
        field,
        _line_value_context(line, raw_value, assignment.start("value")),
    )


class _ChecksumContextAccumulator:
    def __init__(self):
        self.generic_by_line = {}
        self.incomplete_line = None

    def add(self, line_number, field, context):
        if context is None:
            return
        if field in {"hash", "checksum"} and _is_conventional_lowercase_hash(
            context[2]
        ):
            return
        if secret_shapes.is_prefixed_hex_digest(context[2]):
            return
        if len(self.generic_by_line) >= _MAX_JSON_CAPTURED_STRINGS:
            if self.incomplete_line is None:
                self.incomplete_line = line_number
            return
        self.generic_by_line[line_number] = (context,)

    def result(self):
        return self.generic_by_line, {}, self.incomplete_line


class _DotenvChecksumContexts(_ChecksumContextAccumulator):
    def __init__(self):
        super().__init__()
        self.quote = None
        self.pending = []
        self.pending_overflow_line = None

    def consume(self, line_number: int, line: str):
        if self.quote is None:
            self._consume_assignment(line_number, line)
        else:
            self._consume_quoted_line(line_number, line)

    def _consume_assignment(self, line_number: int, line: str):
        opened_quote, field, context = _dotenv_line_details(line)
        if opened_quote is None:
            self.add(line_number, field, context)
            return
        self.quote = opened_quote
        if context is not None:
            self.pending.append((line_number, field, context))

    def _consume_quoted_line(self, line_number: int, line: str):
        if _closing_quote_index(line, self.quote, 0) is not None:
            self.quote = None
            self.pending.clear()
            self.pending_overflow_line = None
            return
        _, field, context = _dotenv_line_details(line)
        if context is None:
            return
        if len(self.pending) < _MAX_JSON_CAPTURED_STRINGS:
            self.pending.append((line_number, field, context))
        elif self.pending_overflow_line is None:
            self.pending_overflow_line = line_number

    def finish(self):
        if self.quote is None:
            return self.result()
        for line_number, field, context in self.pending:
            self.add(line_number, field, context)
        if self.pending_overflow_line is not None and self.incomplete_line is None:
            self.incomplete_line = self.pending_overflow_line
        return self.result()


def _dotenv_checksum_contexts(file_lines: list[str]):
    contexts = _DotenvChecksumContexts()
    for index, raw_line in enumerate(file_lines):
        contexts.consume(index + 1, raw_line.rstrip("\r\n"))
    return contexts.finish()


def _ini_checksum_contexts(file_lines: list[str]):
    contexts = _ChecksumContextAccumulator()
    option_indent = None
    for index, raw_line in enumerate(file_lines):
        line = raw_line.rstrip("\r\n")
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith(("#", ";")):
            continue
        indent = len(line) - len(stripped)
        if option_indent is not None and indent > option_indent:
            continue
        if stripped.startswith("["):
            option_indent = None
            continue
        option = _INI_OPTION_RE.match(line)
        if option is None:
            continue
        option_indent = indent
        match = _INI_CHECKSUM_VALUE_RE.fullmatch(line)
        if match is None:
            continue
        context = _trimmed_line_context(match, line)
        contexts.add(index + 1, match.group("field").lower(), context)
    return contexts.result()


def _line_config_checksum_contexts(rel_name: str, file_lines: list[str]):
    normalized = rel_name.lower()
    if _is_dotenv_name(normalized):
        return _dotenv_checksum_contexts(file_lines)
    if normalized.endswith((".ini", ".cfg", ".conf")):
        return _ini_checksum_contexts(file_lines)
    return {}, {}, None


def _merge_context_maps(*context_maps):
    merged = {}
    for contexts_by_line in context_maps:
        for line_number, contexts in contexts_by_line.items():
            merged.setdefault(line_number, []).extend(contexts)
    return {
        line_number: tuple(sorted(set(contexts)))
        for line_number, contexts in merged.items()
    }


def _data_checksum_context_spans(rel_name: str, file_lines: list[str]):
    normalized = rel_name.lower()
    if normalized.endswith((".yaml", ".yml")) and normalized != "pnpm-lock.yaml":
        return _yaml_checksum_context_spans(file_lines)
    return _line_config_checksum_contexts(normalized, file_lines)


def _skip_html_whitespace(raw_tag: str, index: int) -> int:
    while index < len(raw_tag) and raw_tag[index].isspace():
        index += 1
    return index


def _html_token_end(raw_tag: str, index: int, forbidden: str) -> int:
    while (
        index < len(raw_tag)
        and not raw_tag[index].isspace()
        and raw_tag[index] not in forbidden
    ):
        index += 1
    return index


def _html_attribute_value_span(raw_tag: str, index: int):
    length = len(raw_tag)
    index = _skip_html_whitespace(raw_tag, index)
    if index >= length or raw_tag[index] != "=":
        return None

    index = _skip_html_whitespace(raw_tag, index + 1)
    if index >= length:
        return None
    if raw_tag[index] not in {'"', "'"}:
        value_end = _html_token_end(raw_tag, index, "<=>")
        return index, value_end, value_end

    value_start = index + 1
    value_end = raw_tag.find(raw_tag[index], value_start)
    if value_end < 0:
        return value_start, length, length
    return value_start, value_end, value_end + 1


def _iter_html_attributes(raw_tag: str):
    length = len(raw_tag)
    index = _html_token_end(raw_tag, 1, "/>")

    while index < length:
        index = _skip_html_whitespace(raw_tag, index)
        if index >= length or raw_tag[index] in "/>":
            return

        name_start = index
        index = _html_token_end(raw_tag, index, "/=>")
        if index == name_start:
            index += 1
            continue
        name = raw_tag[name_start:index]

        value_span = _html_attribute_value_span(raw_tag, index)
        if value_span is None:
            index = _skip_html_whitespace(raw_tag, index)
            continue
        value_start, value_end, index = value_span
        yield name, value_start, value_end


class _HtmlIntegrityParser(HTMLParser):
    def __init__(self, source: str):
        super().__init__(convert_charrefs=False)
        self.source = source
        self.line_starts = [0]
        # HTMLParser.getpos() advances lines on LF only; bare CR remains part
        # of the current column even though scan_ctx later treats it as EOL.
        self.line_starts.extend(match.end() for match in re.finditer("\n", source))
        self.tag_count = 0
        self.contexts = []

    def handle_starttag(self, tag, attrs):
        del tag, attrs
        self.tag_count += 1
        line_number, line_offset = self.getpos()
        if self.tag_count > _MAX_JSON_NODES:
            raise _SecretContextLimit("HTML tag limit exceeded", line_number)
        raw_tag = self.get_starttag_text()
        if not raw_tag:
            return
        tag_start = self.line_starts[line_number - 1] + line_offset
        for name, relative_start, relative_end in _iter_html_attributes(raw_tag):
            if name.lower() != "integrity":
                continue
            start = tag_start + relative_start
            end = tag_start + relative_end
            raw_value = self.source[start:end]
            if "\n" in raw_value or "\r" in raw_value:
                continue
            if len(self.contexts) >= _MAX_JSON_CAPTURED_STRINGS:
                raise _SecretContextLimit(
                    "HTML integrity capture limit exceeded", line_number
                )
            self.contexts.append((start, end, unescape(raw_value)))


def _html_integrity_spans(file_lines: list[str]):
    source = "".join(file_lines)
    parser = _HtmlIntegrityParser(source)
    incomplete_line = None
    try:
        parser.feed(source)
        parser.close()
    except MemoryError:
        return {}, {}, 1
    except _SecretContextLimit as exc:
        incomplete_line = exc.line
    except (RecursionError, ValueError):
        incomplete_line = 1

    approved = [
        (start, end)
        for start, end, value in parser.contexts
        if _is_valid_sri_list(value, _is_valid_sri_token)
    ]
    return (
        _line_spans(source, approved),
        _line_contexts(source, parser.contexts),
        incomplete_line,
    )


def _lockfile_integrity_spans(rel_name: str, file_lines: list[str]):
    if rel_name.lower().endswith((".html", ".htm")):
        return _html_integrity_spans(file_lines)
    if rel_name == "yarn.lock":
        approved, contexts = _yarn_integrity_spans(file_lines)
        return approved, contexts, None
    if rel_name == "pnpm-lock.yaml":
        approved, contexts = _pnpm_integrity_spans(file_lines)
        return approved, contexts, None
    approved, contexts = _json_integrity_spans(rel_name, file_lines)
    return approved, contexts, None


def _docstring_lines(tree):
    if tree is None:
        return set()

    docstring_line_numbers = set()

    def find_docstring_lines(node):
        if not hasattr(node, "body") or not node.body:
            return

        first_statement = node.body[0]

        is_expression = isinstance(first_statement, ast.Expr)
        if not is_expression:
            return

        value = getattr(first_statement, "value", None)
        if not isinstance(value, ast.Constant):
            return

        if not isinstance(value.value, str):
            return

        start_line = getattr(first_statement, "lineno", None)
        end_line = getattr(first_statement, "end_lineno", start_line)

        if start_line is not None:
            if end_line is None:
                end_line = start_line

            for line_num in range(start_line, end_line + 1):
                docstring_line_numbers.add(line_num)

    if isinstance(tree, ast.Module):
        find_docstring_lines(tree)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            find_docstring_lines(node)

    return docstring_line_numbers


_MAX_CLIENT_ENV_PARSE_BYTES = 8_000_000
_MAX_CLIENT_ENV_NODES = 300_000
_MAX_CLIENT_ENV_BINDINGS = 20_000
_MAX_CLIENT_ENV_REFERENCES = 512
_MAX_CLIENT_ENV_ALIAS_DEPTH = 8
_CLIENT_SCOPE_NODE_TYPES = frozenset(
    {
        "arrow_function",
        "catch_clause",
        "class_static_block",
        "for_in_statement",
        "for_statement",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "program",
        "statement_block",
        "switch_body",
    }
)
_CLIENT_FUNCTION_NODE_TYPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_CLIENT_EXPRESSION_WRAPPERS = frozenset(
    {
        "as_expression",
        "non_null_expression",
        "parenthesized_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_SHADOWED_CLIENT_BINDING = object()


@dataclass(frozen=True)
class _ClientEnvReference:
    source: str
    start_offset: int
    end_offset: int

    def start(self) -> int:
        return self.start_offset

    def end(self) -> int:
        return self.end_offset

    def group(self, group=0) -> str:
        if group != 0:
            raise IndexError("client env references expose only group 0")
        return self.source[self.start_offset : self.end_offset]


@dataclass(frozen=True)
class _RawClientEnvReference:
    start_byte: int
    end_byte: int
    env_name: str


@dataclass(frozen=True)
class _ClientEnvScan:
    references: tuple[_RawClientEnvReference, ...]
    complete: bool
    diagnostics: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ClientBinding:
    name: str
    declaration_start: int
    declaration_end: int
    value_node: object | None
    is_const: bool


def _public_client_env_prefix(name: str) -> str | None:
    return next(
        (prefix for prefix in PUBLIC_CLIENT_ENV_PREFIXES if name.startswith(prefix)),
        None,
    )


def is_public_client_env_name(name: str) -> bool:
    return _public_client_env_prefix(name) is not None


def _normalized_env_name(name: str) -> str:
    camel_split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return re.sub(r"[^A-Za-z0-9]+", "_", camel_split).strip("_").upper()


def _is_sensitive_client_env_name(name: str) -> bool:
    if not name:
        return False

    public_prefix = _public_client_env_prefix(name)
    semantic_name = name[len(public_prefix) :] if public_prefix else name
    normalized = _normalized_env_name(semantic_name)
    terms = frozenset(part for part in normalized.split("_") if part)
    if public_prefix:
        return bool(
            normalized in _SENSITIVE_CLIENT_ENV_NAMES
            or _SENSITIVE_PUBLIC_ENV_TERMS.intersection(terms)
        )
    return bool(
        normalized in _SENSITIVE_CLIENT_ENV_NAMES
        or _SENSITIVE_CLIENT_ENV_TERMS.intersection(terms)
    )


def _parse_client_typescript(source_bytes: bytes):
    if len(source_bytes) > _MAX_CLIENT_ENV_PARSE_BYTES:
        return None
    try:
        from skylos.visitors.languages.typescript.core import TypeScriptCore

        return TypeScriptCore("skylos-client-exposure.tsx", source_bytes).root_node
    except Exception:  # skylos: ignore[SKY-L007]
        # Callers convert parser failure into SKY-ANALYSIS-INCOMPLETE.
        return None


def _bounded_client_nodes(root_node) -> tuple[list, bool]:
    nodes = []
    stack = [root_node]
    while stack and len(nodes) < _MAX_CLIENT_ENV_NODES:
        node = stack.pop()
        nodes.append(node)
        stack.extend(reversed(node.named_children))
    return nodes, not stack


def _client_scope_key(node) -> tuple[str, int, int]:
    return node.type, node.start_byte, node.end_byte


def _nearest_client_scope(node):
    current = node
    while current is not None:
        if current.type in _CLIENT_SCOPE_NODE_TYPES:
            return current
        current = current.parent
    return None


def _nearest_client_function_scope(node):
    current = node
    while current is not None:
        if current.type in _CLIENT_FUNCTION_NODE_TYPES or current.type == "program":
            return current
        current = current.parent
    return None


def _node_text(source_bytes: bytes, node) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode(
        "utf-8", errors="replace"
    )


def _binding_pattern_names(pattern, source_bytes: bytes) -> list[str]:
    if pattern is None:
        return []
    if pattern.type in {
        "identifier",
        "shorthand_property_identifier_pattern",
    }:
        return [_node_text(source_bytes, pattern)]
    if pattern.type in {"required_parameter", "optional_parameter"}:
        return _binding_pattern_names(
            pattern.child_by_field_name("pattern"), source_bytes
        )
    if pattern.type == "pair_pattern":
        return _binding_pattern_names(
            pattern.child_by_field_name("value"), source_bytes
        )
    if pattern.type == "assignment_pattern":
        return _binding_pattern_names(pattern.child_by_field_name("left"), source_bytes)
    if pattern.type == "rest_pattern":
        return _binding_pattern_names(
            next(iter(pattern.named_children), None), source_bytes
        )

    names = []
    for child in pattern.named_children:
        names.extend(_binding_pattern_names(child, source_bytes))
    return names


def _declaration_is_const(declaration) -> bool:
    return bool(
        declaration is not None
        and declaration.type == "lexical_declaration"
        and declaration.children
        and declaration.children[0].type == "const"
    )


def _declaration_is_var(declaration) -> bool:
    return bool(
        declaration is not None
        and declaration.type == "variable_declaration"
        and declaration.children
        and declaration.children[0].type == "var"
    )


def _client_binding(
    name: str,
    node,
    *,
    value_node=None,
    is_const: bool = False,
    declaration_end: int | None = None,
) -> _ClientBinding:
    return _ClientBinding(
        name,
        node.start_byte,
        node.end_byte if declaration_end is None else declaration_end,
        value_node,
        is_const,
    )


def _collect_variable_client_bindings(node, source_bytes: bytes):
    scope = (
        _nearest_client_function_scope(node.parent)
        if _declaration_is_var(node.parent)
        else _nearest_client_scope(node.parent)
    )
    name_node = node.child_by_field_name("name")
    value_node = node.child_by_field_name("value")
    simple_name = name_node is not None and name_node.type == "identifier"
    for name in _binding_pattern_names(name_node, source_bytes):
        yield (
            scope,
            _client_binding(
                name,
                node,
                value_node=value_node if simple_name else None,
                is_const=_declaration_is_const(node.parent),
            ),
        )


def _collect_function_client_bindings(node, source_bytes: bytes):
    parameters = node.child_by_field_name("parameters")
    if parameters is None:
        parameters = node.child_by_field_name("parameter")
    for name in _binding_pattern_names(parameters, source_bytes):
        yield node, _client_binding(name, node, declaration_end=node.start_byte)

    if node.type not in {"function_declaration", "generator_function_declaration"}:
        return
    parent_scope = _nearest_client_scope(node.parent)
    for name in _binding_pattern_names(node.child_by_field_name("name"), source_bytes):
        yield parent_scope, _client_binding(name, node)


def _collect_import_client_bindings(node, source_bytes: bytes):
    scope = _nearest_client_scope(node.parent)
    stack = list(node.named_children)
    while stack:
        child = stack.pop()
        if child.type == "import_specifier":
            local = child.child_by_field_name("alias") or child.child_by_field_name(
                "name"
            )
            for name in _binding_pattern_names(local, source_bytes):
                yield scope, _client_binding(name, child)
            continue
        if child.type == "identifier" and child.parent.type == "import_clause":
            yield scope, _client_binding(_node_text(source_bytes, child), child)
            continue
        stack.extend(child.named_children)


def _client_bindings_for_node(node, source_bytes: bytes):
    if node.type == "variable_declarator":
        yield from _collect_variable_client_bindings(node, source_bytes)
    elif node.type in _CLIENT_FUNCTION_NODE_TYPES:
        yield from _collect_function_client_bindings(node, source_bytes)
    elif node.type == "catch_clause":
        for name in _binding_pattern_names(
            node.child_by_field_name("parameter"), source_bytes
        ):
            yield node, _client_binding(name, node, declaration_end=node.start_byte)
    elif node.type == "for_in_statement":
        for name in _binding_pattern_names(
            node.child_by_field_name("left"), source_bytes
        ):
            yield node, _client_binding(name, node, declaration_end=node.start_byte)
    elif node.type == "import_statement":
        yield from _collect_import_client_bindings(node, source_bytes)


def _collect_client_bindings(nodes, source_bytes: bytes):
    bindings: dict[tuple[str, int, int], dict[str, list[_ClientBinding]]] = {}
    binding_count = 0
    for node in nodes:
        for scope, binding in _client_bindings_for_node(node, source_bytes):
            if scope is None:
                continue
            if binding_count >= _MAX_CLIENT_ENV_BINDINGS:
                return bindings, False
            by_name = bindings.setdefault(_client_scope_key(scope), {})
            by_name.setdefault(binding.name, []).append(binding)
            binding_count += 1
    return bindings, binding_count < _MAX_CLIENT_ENV_BINDINGS


def _visible_client_binding(bindings, name: str, use_node):
    current = use_node
    while current is not None:
        if current.type in _CLIENT_SCOPE_NODE_TYPES:
            records = bindings.get(_client_scope_key(current), {}).get(name, ())
            if records:
                return records[0] if len(records) == 1 else _SHADOWED_CLIENT_BINDING
        current = current.parent
    return None


def _unwrap_client_expression(node):
    current = node
    while current is not None and current.type in _CLIENT_EXPRESSION_WRAPPERS:
        candidate = current.child_by_field_name("expression")
        if candidate is None:
            candidate = current.child_by_field_name("value")
        if candidate is None:
            candidate = next(
                (
                    child
                    for child in current.named_children
                    if not child.type.endswith("type")
                    and child.type not in {"type_annotation", "type_arguments"}
                ),
                None,
            )
        current = candidate
    return current


def _is_unshadowed_process_env(node, bindings, source_bytes: bytes) -> bool:
    node = _unwrap_client_expression(node)
    if node is None or node.type not in {"member_expression", "subscript_expression"}:
        return False
    object_node = _unwrap_client_expression(node.child_by_field_name("object"))
    property_node = node.child_by_field_name(
        "property" if node.type == "member_expression" else "index"
    )
    if object_node is None or property_node is None:
        return False
    if _static_env_property_name(property_node, source_bytes) != "env":
        return False
    if (
        object_node.type == "identifier"
        and _node_text(source_bytes, object_node) == "process"
    ):
        return _visible_client_binding(bindings, "process", object_node) is None
    return bool(
        object_node.type == "meta_property"
        and _node_text(source_bytes, object_node) == "import.meta"
    )


def _binding_is_env_alias(
    binding,
    bindings,
    source_bytes: bytes,
    *,
    use_offset: int,
    depth: int,
    seen: frozenset[tuple[str, int]],
) -> bool:
    if (
        not isinstance(binding, _ClientBinding)
        or not binding.is_const
        or binding.value_node is None
        or binding.declaration_end > use_offset
        or depth >= _MAX_CLIENT_ENV_ALIAS_DEPTH
    ):
        return False
    binding_key = (binding.name, binding.declaration_start)
    if binding_key in seen:
        return False

    value_node = _unwrap_client_expression(binding.value_node)
    if _is_unshadowed_process_env(value_node, bindings, source_bytes):
        return True
    if value_node is None or value_node.type != "identifier":
        return False
    target = _visible_client_binding(
        bindings, _node_text(source_bytes, value_node), value_node
    )
    return _binding_is_env_alias(
        target,
        bindings,
        source_bytes,
        use_offset=value_node.start_byte,
        depth=depth + 1,
        seen=seen | {binding_key},
    )


def _expression_is_env_object(node, bindings, source_bytes: bytes) -> bool:
    node = _unwrap_client_expression(node)
    if _is_unshadowed_process_env(node, bindings, source_bytes):
        return True
    if node is None or node.type != "identifier":
        return False
    binding = _visible_client_binding(bindings, _node_text(source_bytes, node), node)
    return _binding_is_env_alias(
        binding,
        bindings,
        source_bytes,
        use_offset=node.start_byte,
        depth=0,
        seen=frozenset(),
    )


def _decode_js_string_literal(  # skylos: ignore[SKY-Q301,SKY-Q306] bounded escape decoder state machine
    text: str,
) -> str | None:
    if len(text) < 2 or text[0] not in {'"', "'"} or text[-1] != text[0]:
        return None
    result = []
    index = 1
    end = len(text) - 1
    simple_escapes = {
        "b": "\b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "0": "\0",
    }
    while index < end and len(result) <= 256:
        character = text[index]
        if character != "\\":
            result.append(character)
            index += 1
            continue
        index += 1
        if index >= end:
            return None
        escape = text[index]
        if escape in simple_escapes:
            result.append(simple_escapes[escape])
            index += 1
            continue
        if escape in {"\\", "'", '"'}:
            result.append(escape)
            index += 1
            continue
        if escape == "x" and index + 2 < end:
            digits = text[index + 1 : index + 3]
            if re.fullmatch(r"[0-9A-Fa-f]{2}", digits):
                result.append(chr(int(digits, 16)))
                index += 3
                continue
        if escape == "u":
            if index + 1 < end and text[index + 1] == "{":
                close = text.find("}", index + 2, min(end, index + 10))
                digits = text[index + 2 : close] if close >= 0 else ""
                if digits and re.fullmatch(r"[0-9A-Fa-f]{1,6}", digits):
                    codepoint = int(digits, 16)
                    if codepoint <= 0x10FFFF:
                        result.append(chr(codepoint))
                        index = close + 1
                        continue
            elif index + 4 < end:
                digits = text[index + 1 : index + 5]
                if re.fullmatch(r"[0-9A-Fa-f]{4}", digits):
                    result.append(chr(int(digits, 16)))
                    index += 5
                    continue
        return None
    return "".join(result) if index == end and len(result) <= 256 else None


def _static_env_property_name(node, source_bytes: bytes) -> str | None:
    if node is None:
        return None
    if node.type in {
        "identifier",
        "property_identifier",
        "shorthand_property_identifier_pattern",
    }:
        return _node_text(source_bytes, node)
    if node.type == "string":
        return _decode_js_string_literal(_node_text(source_bytes, node))
    if node.type == "computed_property_name":
        return _static_env_property_name(
            next(iter(node.named_children), None), source_bytes
        )
    return None


def _destructured_env_properties(pattern, source_bytes: bytes):
    if pattern is None or pattern.type != "object_pattern":
        return
    for child in pattern.named_children:
        key_node = None
        if child.type == "shorthand_property_identifier_pattern":
            key_node = child
        elif child.type == "pair_pattern":
            key_node = child.child_by_field_name("key")
        elif child.type in {"assignment_pattern", "object_assignment_pattern"}:
            key_node = child.child_by_field_name("left")
        if key_node is None:
            continue
        env_name = _static_env_property_name(key_node, source_bytes)
        if env_name:
            yield key_node, env_name


def _prepare_client_env_scan(source_bytes: bytes):
    if len(source_bytes) > _MAX_CLIENT_ENV_PARSE_BYTES:
        return None, None, False, ["client env parse byte budget exceeded"]
    root_node = _parse_client_typescript(source_bytes)
    if root_node is None:
        return None, None, False, ["client env parser unavailable"]
    diagnostics = []
    complete = not bool(getattr(root_node, "has_error", False))
    if not complete:
        diagnostics.append("TypeScript parser recovered from invalid syntax")
    nodes, nodes_complete = _bounded_client_nodes(root_node)
    if not nodes_complete:
        complete = False
        diagnostics.append("client env node budget exceeded")
    bindings, bindings_complete = _collect_client_bindings(nodes, source_bytes)
    if not bindings_complete:
        complete = False
        diagnostics.append("client env binding budget exceeded")
    return nodes, bindings, complete, diagnostics


def _client_env_reference_candidates(node, bindings, source_bytes: bytes):
    if node.type in {"member_expression", "subscript_expression"}:
        object_node = node.child_by_field_name("object")
        if not _expression_is_env_object(object_node, bindings, source_bytes):
            return
        property_node = node.child_by_field_name(
            "property" if node.type == "member_expression" else "index"
        )
        env_name = _static_env_property_name(property_node, source_bytes)
        if env_name and _is_sensitive_client_env_name(env_name):
            yield _RawClientEnvReference(node.start_byte, node.end_byte, env_name)
        return

    if node.type != "variable_declarator":
        return
    value_node = node.child_by_field_name("value")
    if not _expression_is_env_object(value_node, bindings, source_bytes):
        return
    pattern = node.child_by_field_name("name")
    for key_node, env_name in _destructured_env_properties(pattern, source_bytes):
        if _is_sensitive_client_env_name(env_name):
            yield _RawClientEnvReference(
                key_node.start_byte,
                key_node.end_byte,
                env_name,
            )


def _raw_client_env_references(source_bytes: bytes) -> _ClientEnvScan:
    nodes, bindings, complete, diagnostics = _prepare_client_env_scan(source_bytes)
    if nodes is None or bindings is None:
        return _ClientEnvScan((), False, tuple(diagnostics))

    references = []
    seen = set()
    for node in nodes:
        if len(references) >= _MAX_CLIENT_ENV_REFERENCES:
            complete = False
            diagnostics.append("client env reference budget exceeded")
            break
        for reference in _client_env_reference_candidates(node, bindings, source_bytes):
            key = (reference.start_byte, reference.end_byte, reference.env_name)
            if key not in seen:
                seen.add(key)
                references.append(reference)
            if len(references) >= _MAX_CLIENT_ENV_REFERENCES:
                break

    references.sort(key=lambda reference: (reference.start_byte, reference.end_byte))
    return _ClientEnvScan(tuple(references), complete, tuple(diagnostics))


def _reference_char_offsets(source_text: str, byte_offsets: set[int]) -> dict[int, int]:
    if source_text.isascii():
        return {offset: offset for offset in byte_offsets}
    offsets = {}
    byte_offset = 0
    if 0 in byte_offsets:
        offsets[0] = 0
    for char_offset, character in enumerate(source_text, start=1):
        byte_offset += len(character.encode("utf-8"))
        if byte_offset in byte_offsets:
            offsets[byte_offset] = char_offset
    return offsets


def _client_env_references_with_status(source_text: str):
    source_bytes = source_text.encode("utf-8")
    scan = _raw_client_env_references(source_bytes)
    byte_offsets = {
        offset
        for reference in scan.references
        for offset in (reference.start_byte, reference.end_byte)
    }
    char_offsets = _reference_char_offsets(source_text, byte_offsets)
    references = []
    for reference in scan.references:
        start = char_offsets.get(reference.start_byte)
        end = char_offsets.get(reference.end_byte)
        if start is None or end is None:
            continue
        references.append(
            (_ClientEnvReference(source_text, start, end), reference.env_name)
        )
    return references, scan.complete, scan.diagnostics


def iter_sensitive_client_env_references(source_text: str):
    """Yield bounded, structural secret-like env references in JS/TS source."""
    references, _, _ = _client_env_references_with_status(source_text)
    yield from references


def _source_env_aliases(source_text: str) -> set[str]:
    """Recover a bounded alias superset for fail-closed incomplete scans."""
    assignments = list(_CLIENT_ENV_ALIAS_ASSIGNMENT_RE.finditer(source_text))[:512]
    aliases: set[str] = set()
    for _ in range(32):
        changed = False
        for match in assignments:
            alias = match.group("alias")
            target = match.group("target").strip()
            if alias in aliases:
                continue
            if _CLIENT_ENV_OBJECT_SOURCE_RE.fullmatch(target) or target in aliases:
                aliases.add(alias)
                changed = True
        if not changed:
            break
    return aliases


def _unresolved_sensitive_client_env_alias_candidate(source_text: str):
    aliases = _source_env_aliases(source_text)
    if aliases:
        for match in _CLIENT_ENV_ALIAS_MEMBER_RE.finditer(source_text):
            env_name = match.group("dot") or match.group("bracket") or ""
            if match.group("object") in aliases and _is_sensitive_client_env_name(
                env_name
            ):
                return match

    for match in _CLIENT_ENV_ALIAS_DESTRUCTURE_RE.finditer(source_text):
        target = match.group("target").strip()
        if not (_CLIENT_ENV_OBJECT_SOURCE_RE.fullmatch(target) or target in aliases):
            continue
        for name_match in _CLIENT_ENV_DESTRUCTURED_NAME_RE.finditer(
            match.group("body")
        ):
            env_name = name_match.group("quoted") or name_match.group("name") or ""
            if _is_sensitive_client_env_name(env_name):
                return match
    return None


def _unresolved_sensitive_client_env_candidate(source_text: str, references):
    proven_spans = {(match.start(), match.end()) for match, _ in references}
    for match in CLIENT_ENV_RE.finditer(source_text):
        env_name = match.group("dot") or match.group("bracket") or ""
        if (
            _is_sensitive_client_env_name(env_name)
            and (match.start(), match.end()) not in proven_spans
        ):
            return match
    alias_match = _unresolved_sensitive_client_env_alias_candidate(source_text)
    if alias_match is None:
        return None
    if (alias_match.start(), alias_match.end()) in proven_spans:
        return None
    return alias_match


def _use_client_directive_status(file_lines) -> tuple[bool, bool, tuple[str, ...]]:
    source_text = "".join(file_lines)
    source_bytes = source_text.encode("utf-8")
    truncated = len(source_bytes) > _MAX_CLIENT_ENV_PARSE_BYTES
    if truncated:
        source_bytes = source_bytes[:_MAX_CLIENT_ENV_PARSE_BYTES]
    root_node = _parse_client_typescript(source_bytes)
    if root_node is None:
        return False, False, ("use client directive parser unavailable",)
    for statement in root_node.named_children:
        if statement.type == "comment":
            continue
        if statement.type == "ERROR" or bool(getattr(statement, "is_missing", False)):
            return False, False, ("use client directive parse was incomplete",)
        if statement.type != "expression_statement":
            # Directive prologues cannot resume after a real statement, so a
            # later truncated suffix cannot change this ownership decision.
            return False, True, ()
        expression = next(iter(statement.named_children), None)
        if expression is None or expression.type != "string":
            return False, True, ()
        directive = _decode_js_string_literal(_node_text(source_bytes, expression))
        if directive == "use client":
            return True, True, ()
    if truncated:
        return False, False, ("use client directive parse byte budget exceeded",)
    if bool(getattr(root_node, "has_error", False)):
        return False, False, ("use client directive parse was incomplete",)
    return False, True, ()


def _has_use_client_directive(file_lines) -> bool:
    return _use_client_directive_status(file_lines)[0]


def _is_explicit_server_client_context(normalized: str, basename: str) -> bool:
    return bool(
        "/pages/api/" in normalized
        or any(segment in normalized for segment in _EXPLICIT_SERVER_OUTPUT_PATHS)
        or ("/app/" in normalized and basename in _NEXT_ROUTE_BASENAMES)
        or ".server." in basename
    )


_BROWSER_LOADED_SUFFIXES = (
    *JS_TS_SUFFIXES,
    ".vue",
    ".svelte",
    ".astro",
    ".html",
    ".htm",
)


# Source that runs on a server, in a terminal or in CI. No web page or app
# contains it, so a folder named ``client`` or ``build`` says nothing about it.
_SERVER_SOURCE_SUFFIXES = (
    ".go",
    ".py",
    ".pyi",
    ".pyw",
    ".php",
    ".rb",
    ".sh",
    ".bash",
    ".zsh",
    ".ksh",
    ".bats",
    ".tf",
    ".tfvars",
    ".hcl",
)
# A web server hands out any other file of a public folder as it is. Go source
# is compiled, and PHP source is run.
_NEVER_SERVED_SUFFIXES = (".go", ".php")


def _is_named_client_context(normalized: str, basename: str) -> bool:
    """``client.js`` or ``account.client.ts`` runs in the browser; a Python
    ``client.py`` is an HTTP client on the server, so the name only counts
    for files a browser loads. The same holds for a folder: Go's
    ``internal/client`` calls a service."""
    named = (
        ".client." in basename
        or ".browser." in basename
        or basename.startswith(("client.", "browser."))
    )
    if named and basename.endswith(_BROWSER_LOADED_SUFFIXES):
        return True
    if basename.endswith(_SERVER_SOURCE_SUFFIXES):
        return False
    return any(segment in normalized for segment in CLIENT_PATHS)


def _is_served_folder_context(normalized: str, basename: str) -> bool:
    if basename.endswith(_NEVER_SERVED_SUFFIXES):
        return False
    return any(segment in normalized for segment in _EXPLICIT_PUBLIC_CLIENT_PATHS)


def _client_exposure_context_with_status(
    rel_path: str, file_lines
) -> tuple[bool, bool, tuple[str, ...]]:
    """Return client ownership plus whether a negative decision is complete."""
    normalized = "/" + rel_path.replace("\\", "/").lower().lstrip("/")
    basename = normalized.rsplit("/", 1)[-1]

    if _is_served_folder_context(normalized, basename):
        return True, True, ()

    if _is_explicit_server_client_context(normalized, basename):
        return False, True, ()

    if _is_named_client_context(normalized, basename):
        return True, True, ()

    if basename.endswith(JS_TS_SUFFIXES):
        return _use_client_directive_status(file_lines)
    return False, True, ()


def is_client_exposure_context(rel_path: str, file_lines) -> bool:
    """Return whether source or output is intentionally client-accessible."""
    return _client_exposure_context_with_status(rel_path, file_lines)[0]


def _append_client_analysis_incomplete(
    findings,
    *,
    rel_path: str,
    line: int,
    diagnostics,
    ownership_unknown: bool = False,
) -> None:
    if any(
        finding.get("rule_id") == "SKY-ANALYSIS-INCOMPLETE"
        and finding.get("file") == rel_path
        for finding in findings
    ):
        return
    subject = "ownership" if ownership_unknown else "environment exposure"
    findings.append(
        {
            "rule_id": "SKY-ANALYSIS-INCOMPLETE",
            "severity": "HIGH",
            "kind": "processing_error",
            "message": (
                f"Client-side {subject} analysis was bounded before a "
                "sensitive candidate could be resolved."
            ),
            "file": rel_path,
            "line": max(1, line),
            "col": 0,
            "metadata": {
                "analysis_complete": False,
                "analysis_diagnostics": list(tuple(diagnostics)[:4]),
            },
        }
    )


def _context_incomplete_line(incomplete) -> int:
    if isinstance(incomplete, _ContextUnparsed):
        return incomplete.line
    return int(incomplete)


def _append_secret_context_incomplete(
    findings, *, rel_path: str, line: int, unparsed: _ContextUnparsed | None = None
) -> None:
    line = max(1, line)
    if unparsed is not None:
        problem = f": {unparsed.problem}" if unparsed.problem else ""
        message = (
            f"Could not parse this YAML file (line {line}{problem}); secrets in "
            "it were checked line by line only, without its keys and values."
        )
        diagnostic = SECRET_CONTEXT_UNPARSED
    else:
        message = (
            "Secret-field context analysis reached its safety limit; "
            "later contextual findings may be incomplete."
        )
        diagnostic = SECRET_CONTEXT_LIMIT
    findings.append(
        {
            "rule_id": "SKY-ANALYSIS-INCOMPLETE",
            "severity": "HIGH",
            "kind": "processing_error",
            "message": message,
            "file": rel_path,
            "line": line,
            "col": 0,
            "metadata": {
                "analysis_complete": False,
                "analysis_diagnostics": [diagnostic],
            },
        }
    )


# --- Credentials embedded in URLs and keyed config literals -----------------

# scheme://[user]:password@host  (password may itself contain '@'; the greedy
# class backtracks to the last '@' that is followed by a host character).
URL_CREDENTIAL_RE = re.compile(
    r"(?P<scheme>\b[A-Za-z][A-Za-z0-9+.-]{1,30})://"
    r"(?P<user>[^\s:/@'\"`<>(){}\[\]]{0,128})"
    r":(?P<pw>[^\s/'\"`<>]{1,256})"
    r"@(?P<host>[A-Za-z0-9\[_][^\s/:'\"`<>?#]{0,253})"
)

_DATABASE_URL_SCHEMES = frozenset(
    {
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
    }
)
_DATABASE_HOST_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?:,[a-z0-9][a-z0-9.-]*)*")
_DATABASE_USER_RE = re.compile(r"(?:[a-zA-Z0-9._~!+,-]|%[0-9a-fA-F]{2}){0,128}")
_DATABASE_QUERY_URL_RE = re.compile(
    r"(?<![\w+.-])(?P<scheme>jdbc:postgresql|jdbc:mysql|postgresql|postgres)://"
    r"(?P<host>\[[0-9a-f:.]+\]|[a-z0-9][a-z0-9.-]{0,252})"
    r"(?::[0-9]{1,5})?/[^\s?#'\"`<>(){}\[\]]{1,1024}"
    r"\?(?P<query>[^\s#'\"`<>()]{1,4096})(?![^\s#'\"`<>()])",
    re.IGNORECASE,
)
_DATABASE_QUERY_FIELD_RE = re.compile(r"(?:^|&)(?P<name>user|password)=(?P<value>[^&]*)")

_CREDENTIAL_PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "changeme",
        "change_me",
        "change-me",
        "changeit",
        "example",
        "placeholder",
        "redacted",
        "hidden",
        "masked",
        "dummy",
        "none",
        "null",
        "nil",
        "undefined",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "todo",
        "tbd",
        "fixme",
        "default",
        "user",
        "username",
        "pw",
        "xxx",
        "test",
        "testing",
        "foo",
        "bar",
        "baz",
        "qux",
        "foobar",
        "hunter2",
        "secret123",
        "password123",
        "password1",
    }
)

_CREDENTIAL_PLACEHOLDER_HINTS = (
    "example",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "your_",
    "your-",
    "yourpass",
    "yoursecret",
    "yourtoken",
    "replace",
    "dummy",
    "sample",
    "redacted",
    "fake",
    "insert",
    "not_a_real",
    "notreal",
    "do_not_use",
    "xxxx",
    "****",
    "....",
)

# Template / env-var / secret-manager indirections: the value is a reference,
# not the credential itself.
_CREDENTIAL_REFERENCE_MARKERS = (
    "${",
    "{{",
    "}}",
    "$(",
    "%(",
    "<%",
    "#{",
    "ENC[",
    "vault:",
    "secretref",
    "secretkeyref",
    "valuefrom",
    "arn:aws:secretsmanager",
    "projects/",
)

_URL_PASSWORD_PLACEHOLDER_PHRASES = frozenset({"a secret"})

_URL_PLACEHOLDER_HOST_RE = re.compile(
    r"(?:foo|bar|baz|qux)(?:\.(?:com|net|org|test|invalid))?\Z", re.IGNORECASE
)
_URL_PLACEHOLDER_PORT_RE = re.compile(r"[0-9]{1,5}\Z")

_PLACEHOLDER_HOSTS = frozenset(
    {"host", "hostname", "server", "your-host", "yourhost", "your_host", "domain"}
)

_CONFIG_CREDENTIAL_SUFFIXES = (
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".properties",
    ".tfvars",
    ".npmrc",
    ".pypirc",
)

_CONFIG_KEYED_LITERAL_RE = re.compile(
    r"""(?x)
    (?<![A-Za-z0-9_.-])
    (?P<kq>["']?)
    (?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})
    (?P=kq)
    [ \t]*(?P<sep>[:=])[ \t]*
    (?P<val>
        "(?:[^"\\\n]|\\.){0,512}"
      | '[^'\n]{0,512}'
      | [^\s"'{}\[\],;|>&*!][^\s,;]{0,511}
    )
    """
)

_CREDENTIAL_KEY_SUFFIXES = (
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "secretkey",
    "clientsecret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "authkey",
)

# Keys that end with a credential word but name, point to, or describe the
# credential rather than holding it.
_CREDENTIAL_KEY_EXCLUDED_PREFIXES = (
    "existing",
    "use",
    "enable",
    "require",
    "min",
    "max",
    "no",
    "skip",
    "generate",
    "auto",
    "random",
    "has",
    "is",
)


def _normalized_credential_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_credential_key(key: str) -> bool:
    # Only the last dotted segment names the field (a.b.password -> password).
    last = key.rsplit(".", 1)[-1]
    normalized = _normalized_credential_key(last)
    if not normalized.endswith(_CREDENTIAL_KEY_SUFFIXES):
        return False
    return not normalized.startswith(_CREDENTIAL_KEY_EXCLUDED_PREFIXES)


# Names ending in a bare "key" (ACME_BILLING_KEY, STRIPE_KEY) usually hold an
# API key, but the word also names non-secrets (PRIMARY_KEY, SORT_KEY,
# PUBLIC_KEY, NEXT_PUBLIC_*). Such names are only flagged when the value has
# the shape of a random token; see ``_looks_like_generic_key_value``.
_GENERIC_KEY_NONSECRET_SUFFIXES = (
    "publickey",
    "publishablekey",
    "pubkey",
    "primarykey",
    "foreignkey",
    "sortkey",
    "partitionkey",
    "rangekey",
    "hashkey",
    "cachekey",
    "lookupkey",
    "idempotencykey",
    "routingkey",
    "hotkey",
    "shortcutkey",
    "keyboardkey",
    "sitekey",
    "recaptchakey",
    "licensekey",
    "translationkey",
    "i18nkey",
    "storagekey",
    "querykey",
    "groupkey",
    "dedupkey",
    "dedupekey",
    "objectkey",
    "s3key",
    "bucketkey",
)


def _is_generic_key_name(key: str) -> bool:
    last = key.rsplit(".", 1)[-1]
    normalized = _normalized_credential_key(last)
    if not normalized.endswith("key") or _is_credential_key(key):
        return False
    if normalized.startswith(_CREDENTIAL_KEY_EXCLUDED_PREFIXES):
        return False
    if normalized.endswith(_GENERIC_KEY_NONSECRET_SUFFIXES):
        return False
    # Client-exposed env vars (NEXT_PUBLIC_*, PUBLIC_*) are publishable by
    # design; a bare *_KEY there is a publishable key, not a secret.
    segments = {seg for seg in re.split(r"[^a-z0-9]+", last.lower()) if seg}
    return not (segments & {"public", "publishable", "pub"})


def _looks_like_generic_key_value(value: str) -> bool:
    return (
        len(value) >= 20
        and not any(c.isspace() for c in value)
        and "://" not in value
        and re.fullmatch(r"[A-Za-z0-9._~+/=-]+", value) is not None
        and any(c.isalpha() for c in value)
        and any(c.isdigit() for c in value)
        and _entropy(value) >= 3.5
        and not _is_worded_slug(value)
    )


_KEY_SLUG_PART_RE = re.compile(r"[A-Za-z]{1,12}[0-9]{0,4}|[0-9]{1,8}")


def _is_worded_slug(value: str) -> bool:
    """``linux-x86_64-appimage``: three or more short parts, each a word, a
    number or a word with a version, at least one a lowercase word. A name,
    not a random key."""
    parts = [part for part in re.split(r"[-_.]+", value) if part]
    if len(parts) == 1 and secret_shapes.is_camel_case_name(value):
        return True  # ``web3SandboxChallenge``: a camel-case name
    return (
        len(parts) >= 3
        and all(_KEY_SLUG_PART_RE.fullmatch(part) for part in parts)
        and any(len(part) >= 4 and part.isalpha() and part.islower() for part in parts)
    )


# gcloud --set-secrets ENV=NAME:latest, Secret Manager NAME:3.
_SECRET_VERSION_REFERENCE_RE = re.compile(
    r"(?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9-]*):(?:latest|[0-9]{1,6})"
)


def _is_placeholder_credential(value: str, *, user: str | None = None) -> bool:
    stripped = value.strip()
    lowered = stripped.lower()
    if lowered in _CREDENTIAL_PLACEHOLDER_VALUES:
        return True
    if _SECRET_VERSION_REFERENCE_RE.fullmatch(stripped):
        return True
    if user is not None and lowered == user.strip().lower():
        return True
    if stripped[:1] in {"$", "%", "<", "{", "!", "@", "&"}:
        return True
    if stripped.startswith(("/", "./", "../", "~/", "file:")):
        return True
    if len(set(stripped)) <= 2:
        return True
    if any(marker.lower() in lowered for marker in _CREDENTIAL_REFERENCE_MARKERS):
        return True
    return any(hint in lowered for hint in _CREDENTIAL_PLACEHOLDER_HINTS)


def _char_class_count(value: str) -> int:
    return sum(
        (
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        )
    )


def _looks_like_config_credential(value: str, *, key: str = "") -> bool:
    if len(value) < 8 or any(c.isspace() for c in value):
        return False
    if _normalized_credential_key(key.rsplit(".", 1)[-1]).endswith("token"):
        # "token" is also a lexer/parser term; real API/auth tokens are long
        # and random, so require that shape instead of mere character mix.
        return (
            len(value) >= 16
            and _entropy(value) >= 3.5
            and re.fullmatch(r"[A-Za-z0-9._~+/=-]+", value) is not None
        )
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", value):
        return False
    if "://" in value:
        # URLs are handled by the URL-credential detector.
        return False
    has_letter = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    if _char_class_count(value) >= 3 and has_letter:
        return True
    return has_letter and has_digit and len(value) >= 12 and _entropy(value) >= 3.3


def _unquote_config_value(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        return raw[1:-1]
    return raw


def _is_config_credential_file(rel_name: str) -> bool:
    lowered = rel_name.lower()
    if lowered.endswith(".lock") or lowered in JSON_LOCKFILE_NAMES:
        return False
    return lowered.endswith(_CONFIG_CREDENTIAL_SUFFIXES) or _is_dotenv_name(lowered)


def _mask_credential(value: str) -> str:
    # Passwords are short; the 4+4 generic preview would reveal most of one.
    return "*" * 8


def _is_placeholder_url_password(password: str, user: str) -> bool:
    """Decode literal passwords once, recognizing only exact sample values."""
    decoded = unquote(password)
    if decoded != password:
        # Encoded characters are literal credential bytes, not template or
        # secret-manager references. Substring hints and same-user heuristics
        # cannot establish that the decoded password is a sample value.
        lowered = decoded.lower()
        return (
            lowered in _CREDENTIAL_PLACEHOLDER_VALUES
            or lowered in _URL_PASSWORD_PLACEHOLDER_PHRASES
        )
    return _is_placeholder_credential(password, user=user)


def _is_placeholder_multihost_url(user: str, password: str, host: str) -> bool:
    """Recognize a complete sample, without assigning host-list semantics.

    Ordinary URI passwords may contain commas and colons. Only a value made
    entirely from sample hosts, ports and userinfo is a placeholder here.
    """
    if not (
        _URL_PLACEHOLDER_HOST_RE.fullmatch(user)
        and _URL_PLACEHOLDER_HOST_RE.fullmatch(host)
    ):
        return False
    segments = password.split(",")
    if len(segments) < 2 or not _URL_PLACEHOLDER_PORT_RE.fullmatch(segments[0]):
        return False
    for segment in segments[1:-1]:
        middle_host, separator, port = segment.partition(":")
        if not (
            _URL_PLACEHOLDER_HOST_RE.fullmatch(middle_host)
            and (not separator or _URL_PLACEHOLDER_PORT_RE.fullmatch(port))
        ):
            return False
    later_user, separator, later_password = segments[-1].partition(":")
    return bool(
        separator
        and later_user.lower() in _CREDENTIAL_PLACEHOLDER_VALUES
        and later_password.lower() in _CREDENTIAL_PLACEHOLDER_VALUES
    )


def _is_placeholder_url_host(host: str) -> bool:
    return host in _PLACEHOLDER_HOSTS or "example" in host


def _url_credential_candidates(line_content: str, *, database_only: bool = False):
    for match in URL_CREDENTIAL_RE.finditer(line_content):
        scheme = match.group("scheme")
        user = match.group("user")
        password = match.group("pw")
        start = match.start("pw")
        host = match.group("host").lower()
        if database_only:
            if scheme.lower() not in _DATABASE_URL_SCHEMES:
                continue
            # A query or fragment can contain colons and @ characters without
            # being the authority's user information.
            if not _DATABASE_USER_RE.fullmatch(user) or any(
                symbol in password for symbol in "?#@"
            ):
                continue
            host = host.rstrip(".,;)]")
            if not _DATABASE_HOST_RE.fullmatch(host):
                continue
        if _is_placeholder_url_password(password, user):
            continue
        if _is_placeholder_multihost_url(user, password, host):
            continue
        if _is_placeholder_url_host(host):
            continue
        yield scheme, start, start + len(password), password


def _database_query_candidates(line_content: str):
    if "://" not in line_content:
        return
    for match in _DATABASE_QUERY_URL_RE.finditer(line_content):
        host = match.group("host").lower().rstrip(".")
        if _is_placeholder_url_host(host):
            continue
        fields = list(_DATABASE_QUERY_FIELD_RE.finditer(match.group("query")))
        if len(fields) != 2 or fields[0]["name"] == fields[1]["name"]:
            continue
        params = {field["name"]: field for field in fields}
        user = params["user"]["value"]
        password = params["password"]
        value = password["value"]
        if not user or not _DATABASE_USER_RE.fullmatch(user) or len(value) > 256:
            continue
        if _is_placeholder_url_password(value, user):
            continue
        start = match.start("query") + password.start("value")
        yield match.group("scheme"), start, start + len(value), value


def _database_property_candidates(line_content: str):
    for match in database_passwords(line_content):
        host = match.host.lower().removeprefix("tcp:").rstrip(".")
        hostname = re.split(r"[:,\\]", host, maxsplit=1)[0]
        if _is_placeholder_url_host(host) or _is_placeholder_url_host(hostname):
            continue
        if _is_placeholder_credential(match.password, user=match.user):
            continue
        yield match


def _config_value_is_reference_or_text(
    key: str, value: str, *, message_catalog: bool
) -> bool:
    return (
        _is_placeholder_credential(value)
        or secret_shapes.is_indirect_value(value)
        or (
            message_catalog and _keyed_value_is_reader_text(key, value, message_catalog=True)
        )
    )


def _config_credential_candidates(
    line_content: str,
    *,
    theme_context: secret_shapes.MonacoThemeContext,
    message_catalog: bool = False,
    line_number: int = 0,
):
    stripped = line_content.lstrip()
    if stripped.startswith(("#", ";", "//")):
        return
    for match in _CONFIG_KEYED_LITERAL_RE.finditer(line_content):
        key = match.group("key")
        generic_key = not _is_credential_key(key)
        if generic_key and not _is_generic_key_name(key):
            continue
        raw_value = match.group("val")
        value = _unquote_config_value(raw_value)
        if _config_value_is_reference_or_text(
            key, value, message_catalog=message_catalog
        ):
            continue
        start = match.start("val") + int(raw_value != value)
        if _keyed_value_is_noncredential_in_context(
            key, value, theme_context, line_number, start
        ):
            continue
        if generic_key:
            if not _looks_like_generic_key_value(value):
                continue
        elif not _looks_like_config_credential(value, key=key):
            continue
        yield match.group("key"), start, start + len(value), value


def _credential_span_overlaps(findings, start: int, end: int, context: str) -> bool:
    for existing in findings:
        existing_start = existing.get("col", 0)
        existing_end = existing.get("end_col", existing_start + 1)
        if start >= existing_end or existing_start >= end:
            continue
        if existing.get("provider") == "aws_access_key_id":
            if (start, end) == (existing_start, existing_end):
                existing["credential_context"] = context
                return True
            # An identifier within a larger credential does not report the
            # credential's full occurrence.
            continue
        return True
    return False


def _is_public_bare_token(file_lines, line_number, token, start, public_pem):
    """A bare high-entropy token that is public by its structure."""
    line = file_lines[line_number - 1]
    end = start + len(token)
    return (
        secret_shapes.is_word_slug(token)
        or secret_shapes.is_crypto_address(token)
        or secret_shapes.in_public_document_url(line, start, end)
        or secret_shapes.in_public_location(line, start, end)
        or secret_shapes.in_class_attribute(line, start, end)
        or secret_shapes.in_ssh_public_key(line, start, end)
        or secret_shapes.covered(public_pem.get(line_number, ()), start, end)
        or secret_shapes.is_jwk_public_member(file_lines, line_number - 1, token)
    )


def _private_key_material(file_lines, line_number, match, *, test_code=False) -> str:
    line = file_lines[line_number - 1].rstrip("\n")
    material = secret_shapes.private_key_header_material(
        line,
        match.end(),
        file_lines[line_number : line_number + 2],
    )
    following = file_lines[line_number : line_number + 80]
    if material == "key" and secret_shapes.private_key_body_is_elided(
        line, match.end(), following
    ):
        # One real-looking line, then ``...``: an excerpt of a key in a test
        # or a doc, which cannot be used (W3 R3: caddy admin_test.go).
        return "documentation"
    if secret_shapes.private_key_body_is_too_short(
        line, match.start(), match.end(), following
    ):
        return "documentation"
    if (
        material == "key"
        and test_code
        and _is_filler_key_body(
            secret_shapes.private_key_body(line, match.end(), following)
        )
    ):
        # A test's key body made of filler (``MIIE...aaaa``) is not a key.
        return "documentation"
    return material


def _extra_private_key_findings(file_lines, line_number, rel_path, *, test_code=False):
    """PKCS#8, encrypted PKCS#8 and OpenPGP private keys: headers the
    provider pattern does not match, reported when key data follows."""
    line = file_lines[line_number - 1].rstrip("\n")
    if "PRIVATE KEY" not in line:
        return []
    found = []
    for match in secret_shapes.EXTRA_PRIVATE_KEY_HEADER_RE.finditer(line):
        if (
            _private_key_material(file_lines, line_number, match, test_code=test_code)
            != "key"
        ):
            continue
        found.append(
            {
                "rule_id": "SKY-S101",
                "severity": "CRITICAL",
                "provider": "private_key_block",
                "message": "Potential private_key_block secret detected",
                "file": rel_path,
                "line": line_number,
                "col": match.start(),
                "end_col": match.end(),
                "preview": _mask(match.group(0)),
            }
        )
    return found


_PRIVATE_PEM_HEADER = re.compile(
    r"-----BEGIN (?P<label>(?:(?:RSA|EC|ENCRYPTED) )?PRIVATE KEY)-----"
)
_MAX_PRIVATE_PEM_GROUPING_ATTEMPTS = 64


def _proven_private_key_bodies(findings, text, line_starts):
    headers = (
        finding
        for finding in findings
        if finding.get("provider") == "private_key_block"
        and "decoding" not in finding
    )
    bodies = []
    for finding in islice(headers, _MAX_PRIVATE_PEM_GROUPING_ATTEMPTS):
        line_start = line_starts[finding["line"] - 1]
        start = line_start + finding["col"]
        body_start = line_start + finding["end_col"]
        header = _PRIVATE_PEM_HEADER.fullmatch(text, start, body_start)
        if header is None:
            continue
        footer = f"-----END {header['label']}-----"
        body_end = text.find(footer, body_start, start + MAX_PEM_CHARS)
        if body_end < 0:
            continue
        end = body_end + len(footer)
        pem = text[start:end]
        # A single-line serialized PEM may contain escaped line breaks. Match
        # its delimiters in source before decoding, and parse its entire body.
        if "\n" not in pem:
            pem = pem.replace(r"\r\n", "\r\n").replace(r"\n", "\n")
        proof = inspect_pem_private_key(pem)
        if proof is not None:
            bodies.append((body_start, body_end, end, finding, proof))
    return sorted(bodies, key=lambda body: body[0])


def _group_private_key_body_findings(file_lines, findings, bare_findings):
    if not bare_findings or not any(
        finding.get("provider") == "private_key_block" for finding in findings
    ):
        return findings
    text, line_starts = source_text_and_starts(file_lines)
    bodies = _proven_private_key_bodies(findings, text, line_starts)
    body_starts = [body[0] for body in bodies]
    grouped = set()
    for fragment in bare_findings:
        line_start = line_starts[fragment["line"] - 1]
        start = line_start + fragment["col"]
        end = line_start + fragment["end_col"]
        index = bisect_right(body_starts, start) - 1
        if index < 0 or end > bodies[index][1]:
            continue
        _, _, footer_end, header, proof = bodies[index]
        container = header.get("private_key_container")
        if container is None:
            end_line, end_col = source_location(line_starts, footer_end - 1)
            container = header["private_key_container"] = {
                "format": proof.format,
                "algorithm": proof.algorithm,
                "validation": proof.validation,
                "encrypted": proof.encrypted,
                "line": header["line"],
                "col": header["col"],
                "end_line": end_line,
                "end_col": end_col + 1,
                "fragments": [],
            }
        container["fragments"].append(
            {key: fragment[key] for key in ("line", "col", "end_col", "entropy")}
        )
        # Diff-scoped reports must retain a key when a body finding overlaps
        # the diff even if its header does not.
        header.setdefault("related_locations", []).append(
            {
                "file": fragment["file"],
                "start_line": fragment["line"],
                "end_line": fragment["line"],
                "message": "High-entropy fragment of this private key",
            }
        )
        grouped.add(id(fragment))
    return [finding for finding in findings if id(finding) not in grouped]


def _is_shell_script_file(rel_name: str, lines) -> bool:
    if not may_be_shell_script(rel_name) or not lines:
        return False
    return is_shell_script_start(lines[0])


def _decoded_provider_findings(
    views,
    *,
    line_content,
    line_number,
    rel_path,
    provider_values,
    raw_findings,
    test_code=False,
):
    """Keep one provider finding per source occurrence in each decoding frame.
    In test code a decoded filler token is a fixture, as a raw one is."""
    findings = []
    occurrences = {}
    for finding in raw_findings:
        start, end = finding["col"], finding["end_col"]
        occurrences[(finding["provider"], (), start)] = (
            end,
            line_content[start:end],
            finding,
            0,
        )
    patterns = (
        *PROVIDER_PATTERNS,
        ("private_key_block", secret_shapes.EXTRA_PRIVATE_KEY_HEADER_RE),
    )
    for view in views:
        decoded_lines = view.text.splitlines(True)
        matches = []
        offset = 0
        for number, line in enumerate(decoded_lines, 1):
            for provider_name, pattern in patterns:
                for match in pattern.finditer(line):
                    token = match.group(0)
                    if _provider_value_is_placeholder(provider_name, token):
                        continue
                    if test_code and _is_test_fixture_token(token):
                        continue
                    if provider_name == "private_key_block":
                        material = _private_key_material(
                            decoded_lines, number, match, test_code=test_code
                        )
                        if material == "documentation" or (
                            pattern is secret_shapes.EXTRA_PRIVATE_KEY_HEADER_RE
                            and material != "key"
                        ):
                            continue
                    matches.append(
                        (
                            provider_name,
                            token,
                            offset + match.start(),
                            offset + match.end(),
                        )
                    )
            offset += len(line)
        for provider_name, token, decoded_start, decoded_end in matches:
            source_start, source_end = view.source_range(decoded_start, decoded_end)
            identity = (provider_name, view.frame, source_start)
            previous = occurrences.get(identity)
            if previous is not None:
                previous_end, previous_token, previous_finding, previous_depth = (
                    previous
                )
                if source_end < previous_end or (
                    source_end == previous_end
                    and (
                        token == previous_token or len(view.encodings) <= previous_depth
                    )
                ):
                    continue
            finding = {
                "rule_id": "SKY-S101",
                "severity": "CRITICAL",
                "provider": provider_name,
                "message": f"Potential {provider_name} secret detected in encoded text",
                "file": rel_path,
                "line": line_number,
                "col": source_start if not view.frame else view.start,
                "end_col": source_end if not view.frame else view.end,
                "preview": _mask(token),
                "decoding": {
                    "encodings": list(view.encodings),
                    "decoded_start": decoded_start,
                    "decoded_end": decoded_end,
                    "source_path": [
                        *(list(segment) for segment in view.frame),
                        [source_start, source_end],
                    ],
                },
            }
            if previous is None:
                findings.append(finding)
            else:
                # An escape can extend a visible token prefix. Replace that
                # partial view in place instead of adding a second alert.
                previous_finding.clear()
                previous_finding.update(finding)
                finding = previous_finding
            occurrences[identity] = (
                source_end,
                token,
                finding,
                len(view.encodings),
            )
            provider_values.add((token, view.start, view.end))
            if view.complete_value and len(matches) == 1 and view.text.strip() == token:
                # The complete encoded value holds this one credential. A
                # larger decoded string may hold other data and stays generic.
                provider_values.add(
                    (line_content[view.start : view.end], view.start, view.end)
                )
    return findings


def _append_secret_decode_incomplete(findings, *, rel_path, line, diagnostics):
    findings.append(
        {
            "rule_id": "SKY-ANALYSIS-INCOMPLETE",
            "severity": "HIGH",
            "kind": "processing_error",
            "message": (
                "Encoded-secret analysis reached its safety limit; "
                "ordinary unencoded secret checks still ran."
            ),
            "file": rel_path,
            "line": line,
            "col": 0,
            "metadata": {
                "analysis_complete": False,
                "analysis_diagnostics": sorted(diagnostics),
            },
        }
    )


def _append_secret_record_incomplete(findings, *, rel_path, diagnostics):
    findings.append(
        {
            "rule_id": "SKY-ANALYSIS-INCOMPLETE",
            "severity": "HIGH",
            "kind": "processing_error",
            "message": (
                "Structured-secret analysis reached its safety limit; "
                "ordinary secret checks still ran."
            ),
            "file": rel_path,
            "line": 1,
            "col": 0,
            "metadata": {
                "analysis_complete": False,
                "analysis_diagnostics": sorted(diagnostics),
            },
        }
    )


def _secret_record_finding(match, *, line, col, end_col, rel_path, evidence):
    return {
        "rule_id": "SKY-S101",
        "severity": "CRITICAL",
        "provider": match.provider,
        "message": f"Potential {match.provider} secret detected in a structured record",
        "file": rel_path,
        "line": line,
        "col": col,
        "end_col": end_col,
        "preview": "[redacted]",
        "structured_credential": evidence,
    }


def _secret_finding_span(finding):
    path = finding.get("decoding", {}).get("source_path")
    if path:
        return tuple(tuple(part) for part in path[:-1]), tuple(path[-1])
    return (), (finding.get("col"), finding.get("end_col"))


def _merge_secret_record(finding, existing):
    """Enrich a proven existing component instead of emitting it twice."""
    current_frame, current_span = _secret_finding_span(finding)
    for previous in existing:
        if previous.get("line") != finding["line"]:
            continue
        previous_frame, previous_span = _secret_finding_span(previous)
        if (
            previous.get("provider") == finding["provider"]
            and previous_frame == current_frame
            and previous_span == current_span
        ):
            previous["structured_credential"] = finding["structured_credential"]
            return False
        if (
            finding["provider"] == "google_service_account"
            and previous.get("provider") == "private_key_block"
            and previous_frame == current_frame
            and current_span[0]
            <= previous_span[0]
            < previous_span[1]
            <= current_span[1]
        ):
            previous["structured_credential"] = finding["structured_credential"]
            return False
    return True


def _prepare_secret_records(
    file_lines, *, rel_name, rel_path, ctx, scan_comments, docstring_lines, allowlists
):
    text, starts = source_text_and_starts(file_lines)
    result = scan_secret_records(text, file_kind=rel_name)
    by_line = {}
    component_values = {}
    for match in result.matches:
        number, col = source_location(starts, match.start)
        content = file_lines[number - 1].rstrip("\n")
        if (
            (ctx.get("honor_inline_ignores", True) and IGNORE_DIRECTIVE in content)
            or (not scan_comments and content.lstrip().startswith("#"))
            or number in docstring_lines
            or any(pattern.search(content) for pattern in allowlists)
        ):
            continue
        evidence = {
            **match.evidence,
            "components": component_locations(match, starts),
        }
        end_line, end_col = source_location(starts, match.end - 1)
        finding = _secret_record_finding(
            match,
            line=number,
            col=col,
            end_col=end_col + 1 if end_line == number else len(content),
            rel_path=rel_path,
            evidence=evidence,
        )
        by_line.setdefault(number, []).append(finding)
        spans = [(match.start, match.end)]
        spans.extend((part.start, part.end) for part in match.related_spans)
        for start, end in spans:
            line, beginning = source_location(starts, start)
            last_line, last = source_location(starts, end - 1)
            if line != last_line:
                continue
            token = text[start:end]
            values = component_values.setdefault(line, set())
            values.add((token, beginning, last + 1))
            if "\\" in token:
                try:
                    decoded = json.loads('"' + token + '"')
                except ValueError:
                    continue
                values.add((decoded, beginning, last + 1))
    return by_line, component_values, result.issues


def _decoded_secret_record_findings(views, *, line_number, rel_path, existing):
    findings = []
    issues = set()
    seen = set()
    for view in views:
        result = scan_secret_records(view.text)
        issues.update(result.issues)
        for match in result.matches:
            start, end = view.source_range(match.start, match.end)
            identity = (match.provider, view.frame, start, end)
            if identity in seen:
                continue
            seen.add(identity)
            finding = _secret_record_finding(
                match,
                line=line_number,
                col=start if not view.frame else view.start,
                end_col=end if not view.frame else view.end,
                rel_path=rel_path,
                evidence=match.evidence,
            )
            finding["decoding"] = {
                "encodings": list(view.encodings),
                "decoded_start": match.start,
                "decoded_end": match.end,
                "source_path": [
                    *(list(segment) for segment in view.frame),
                    [start, end],
                ],
            }
            if _merge_secret_record(finding, (*existing, *findings)):
                findings.append(finding)
    return findings, issues


def scan_ctx(
    ctx,
    *,
    min_entropy=DEFAULT_MIN_ENTROPY,
    scan_comments=True,
    scan_docstrings=True,
    allowlist_patterns=None,
    ignore_path_substrings=None,
    ignore_tests=False,
):
    rel_path = ctx.get("relpath", "")
    rel_name = rel_path.replace("\\", "/").rsplit("/", 1)[-1]
    aws_profile = (
        is_aws_credential_path(rel_path) or ctx.get("aws_credential_file") is True
    )
    if (
        not aws_profile
        and not is_secret_scan_name(rel_name)
        and not _is_shell_script_file(rel_name, ctx.get("lines"))
    ):
        return []

    if ignore_tests and IS_TEST_PATH.search(rel_path.replace("\\", "/")):
        return []

    in_tests = is_test_secret_path(rel_path)
    legacy_shell_profile = aws_profile and _is_shell_script_file(
        rel_name, ctx.get("lines")
    )
    provider_only = (
        in_tests
        or is_provider_only_secret_name(rel_name)
        or (
            (ctx.get("provider_only") is True or aws_profile)
            and not legacy_shell_profile
        )
    )

    if ignore_path_substrings:
        for substring in ignore_path_substrings:
            if substring and substring in rel_path:
                return []

    file_lines = ctx.get("lines") or []
    (
        is_client_context,
        client_context_complete,
        client_context_diagnostics,
    ) = _client_exposure_context_with_status(rel_path, file_lines)
    syntax_tree = ctx.get("tree")
    if provider_only:
        # No generic entropy candidate needs checksum-suppression proof in
        # these scopes. Provider signatures still use the bounded decoder.
        approved_structural_spans = {}
        structural_context_spans = {}
        decoded_context_spans = {}
        context_incomplete = None
    else:
        (
            approved_structural_spans,
            structural_context_spans,
            lock_context_incomplete_line,
        ) = _lockfile_integrity_spans(rel_name, file_lines)
        (
            data_context_spans,
            data_decoded_context_spans,
            data_context_incomplete_line,
        ) = _data_checksum_context_spans(rel_name, file_lines)
        incompletes = [
            item
            for item in (lock_context_incomplete_line, data_context_incomplete_line)
            if item is not None
        ]
        context_incomplete = (
            min(incompletes, key=_context_incomplete_line) if incompletes else None
        )
        decoded_context_spans = _merge_context_maps(
            structural_context_spans,
            data_decoded_context_spans,
        )
        structural_context_spans = _merge_context_maps(
            structural_context_spans,
            data_context_spans,
        )

    allowlist_regexes = []
    if allowlist_patterns:
        for pattern in allowlist_patterns:
            compiled_regex = re.compile(pattern)
            allowlist_regexes.append(compiled_regex)

    if scan_docstrings:
        docstring_lines = set()
    else:
        docstring_lines = _docstring_lines(syntax_tree)

    config_credential_file = _is_config_credential_file(rel_name)
    theme_context = secret_shapes.MonacoThemeContext(rel_path, file_lines)
    database_credential_text = (
        rel_name.lower().endswith((*SECRET_TEXT_FILE_SUFFIXES, ".log", ".csv"))
        and not in_tests
    )
    message_catalog = is_message_catalog_path(rel_path) or is_message_module_path(
        rel_path
    )
    has_pem_marker = any("-----BEGIN " in line for line in file_lines)
    public_pem = secret_shapes.public_pem_spans(file_lines) if has_pem_marker else {}
    group_private_key_fragments = has_pem_marker and ctx.get(
        "group_private_key_fragments", True
    )

    rust_test_lines = (
        _rust_test_lines(file_lines, ctx.get("abs_path"))
        if not provider_only and rel_name.endswith(".rs")
        else frozenset()
    )

    structured_by_line, structured_values, record_issues = _prepare_secret_records(
        file_lines,
        rel_name=rel_name,
        rel_path=rel_path,
        ctx=ctx,
        scan_comments=scan_comments,
        docstring_lines=docstring_lines,
        allowlists=allowlist_regexes,
    )
    record_diagnostics = set(record_issues)

    findings = []
    bare_findings = []
    decode_candidates_left = _MAX_SECRET_DECODE_CANDIDATES
    decode_bytes_left = _MAX_SECRET_DECODE_BYTES
    decode_diagnostics = set()
    decode_incomplete_line = None
    png_scan_lines_left = 32
    if context_incomplete is not None:
        _append_secret_context_incomplete(
            findings,
            rel_path=rel_path,
            line=min(
                _context_incomplete_line(context_incomplete), max(1, len(file_lines))
            ),
            unparsed=(
                context_incomplete
                if isinstance(context_incomplete, _ContextUnparsed)
                else None
            ),
        )

    for line_number, raw_line in enumerate(file_lines, start=1):
        line_content = raw_line.rstrip("\n")
        inline_png_spans = None

        if ctx.get("honor_inline_ignores", True) and IGNORE_DIRECTIVE in line_content:
            continue

        stripped_line = line_content.lstrip()
        if not scan_comments and stripped_line.startswith("#"):
            continue

        if not scan_docstrings and line_number in docstring_lines:
            continue

        should_skip_line = False
        for regex_pattern in allowlist_regexes:
            if regex_pattern.search(line_content):
                should_skip_line = True
                break

        if should_skip_line:
            continue

        # Keep provider evidence once for a credential's exact value and span.
        # A larger generic value can contain other bytes, so overlap alone is
        # insufficient to establish that it is the same credential.
        provider_values = set()
        line_finding_start = len(findings)
        test_code = in_tests or line_number in rust_test_lines
        for provider_name, pattern_regex in PROVIDER_PATTERNS:
            pattern_matches = pattern_regex.finditer(line_content)

            for regex_match in pattern_matches:
                potential_secret = regex_match.group(0)

                if _provider_value_is_placeholder(provider_name, potential_secret):
                    continue
                if test_code and _is_test_fixture_token(potential_secret):
                    continue
                if (
                    provider_name == "private_key_block"
                    and _private_key_material(
                        file_lines, line_number, regex_match, test_code=test_code
                    )
                    == "documentation"
                ):
                    continue

                col_pos = regex_match.start()

                finding = {
                    "rule_id": "SKY-S101",
                    "severity": "CRITICAL",
                    "provider": provider_name,
                    "message": f"Potential {provider_name} secret detected",
                    "file": rel_path,
                    "line": line_number,
                    "col": max(0, col_pos),
                    "end_col": max(1, col_pos + len(potential_secret)),
                    "preview": _mask(potential_secret),
                }
                findings.append(finding)
                provider_values.add(
                    (potential_secret, col_pos, col_pos + len(potential_secret))
                )

        findings.extend(
            _extra_private_key_findings(
                file_lines, line_number, rel_path, test_code=test_code
            )
        )

        skip_decode = (
            decode_candidates_left <= 0
            and "secret_decode_candidate_count_limit" in decode_diagnostics
        ) or (
            decode_bytes_left <= 0 and "secret_decode_byte_limit" in decode_diagnostics
        )
        if not skip_decode:
            line_limit = min(_MAX_SECRET_DECODE_LINE_BYTES, max(65_536, len(line_content)))
            decoded = decode_provider_views(
                line_content,
                provider_prefixes=_DECODE_PROVIDER_PREFIXES,
                include_record_escapes=True,
                max_candidates=min(128, decode_candidates_left),
                max_candidate_chars=line_limit,
                max_decoded_bytes=min(line_limit, decode_bytes_left),
                min_decoded_chars=_MIN_DECODED_SIGNATURE_CHARS,
            )
            decode_candidates_left = max(
                0, decode_candidates_left - decoded.candidates_checked
            )
            decode_bytes_left = max(0, decode_bytes_left - decoded.decoded_bytes)
            if not decoded.complete:
                decode_diagnostics.update(decoded.diagnostics)
                if decode_incomplete_line is None:
                    decode_incomplete_line = line_number
            if decoded.views:
                findings.extend(
                    _decoded_provider_findings(
                        decoded.views,
                        line_content=line_content,
                        line_number=line_number,
                        rel_path=rel_path,
                        provider_values=provider_values,
                        raw_findings=findings[line_finding_start:],
                        test_code=test_code,
                    )
                )
                structured_decoded, issues = _decoded_secret_record_findings(
                    decoded.views,
                    line_number=line_number,
                    rel_path=rel_path,
                    existing=findings[line_finding_start:],
                )
                findings.extend(structured_decoded)
                record_diagnostics.update(issues)

        decoded_provider_matches = set()
        decoded_contexts = decoded_context_spans.get(line_number, ())
        line_approved_spans = approved_structural_spans.get(line_number, ())
        for (
            context_start,
            context_end,
            decoded_value,
            raw_context,
        ) in decoded_contexts:
            if raw_context != decoded_value:
                for provider_name, pattern_regex in PROVIDER_PATTERNS:
                    raw_provider_tokens = {
                        raw_match.group(0)
                        for raw_match in pattern_regex.finditer(raw_context)
                    }
                    for regex_match in pattern_regex.finditer(decoded_value):
                        potential_secret = regex_match.group(0)
                        if potential_secret in raw_provider_tokens:
                            continue
                        if (
                            potential_secret,
                            context_start,
                            context_end,
                        ) in provider_values:
                            continue
                        if _provider_value_is_placeholder(
                            provider_name, potential_secret
                        ):
                            continue
                        match_key = (
                            provider_name,
                            potential_secret,
                            context_start,
                            context_end,
                        )
                        if match_key in decoded_provider_matches:
                            continue
                        decoded_provider_matches.add(match_key)
                        findings.append(
                            {
                                "rule_id": "SKY-S101",
                                "severity": "CRITICAL",
                                "provider": provider_name,
                                "message": f"Potential {provider_name} secret detected",
                                "file": rel_path,
                                "line": line_number,
                                "col": max(0, context_start),
                                "end_col": max(context_start + 1, context_end),
                                "preview": _mask(potential_secret),
                            }
                        )
                        provider_values.add(
                            (potential_secret, context_start, context_end)
                        )

            if not _is_known_integrity_candidate(
                raw_context, context_start, line_approved_spans
            ):
                continue
            for provider_name, pattern_regex in CHECKSUM_PROVIDER_PATTERNS:
                standard_tokens = {
                    standard_match.group(0)
                    for standard_match in PROVIDER_PATTERN_BY_NAME[
                        provider_name
                    ].finditer(decoded_value)
                }
                for regex_match in pattern_regex.finditer(decoded_value):
                    potential_secret = regex_match.group(0)
                    if (
                        potential_secret in standard_tokens
                        or _provider_value_is_placeholder(
                            provider_name, potential_secret
                        )
                    ):
                        continue
                    findings.append(
                        {
                            "rule_id": "SKY-S101",
                            "severity": "CRITICAL",
                            "provider": provider_name,
                            "message": f"Potential {provider_name} secret detected",
                            "file": rel_path,
                            "line": line_number,
                            "col": max(0, context_start),
                            "end_col": max(context_start + 1, context_end),
                            "preview": _mask(potential_secret),
                        }
                    )
                    provider_values.add((potential_secret, context_start, context_end))

        for aws_match in _AWS_SECRET_LITERAL.finditer(line_content):
            if aws_match.group("value") not in _DOCUMENTED_EXAMPLE_CREDENTIALS:
                aws_token = aws_match.group("value")
                tok_entropy = _entropy(aws_token)
                if tok_entropy >= min_entropy:
                    col_pos = aws_match.start("value")

                    aws_finding = {
                        "rule_id": "SKY-S101",
                        "severity": "CRITICAL",
                        "provider": "aws_secret_access_key",
                        "message": "Potential AWS secret access key detected",
                        "file": rel_path,
                        "line": line_number,
                        "col": max(0, col_pos),
                        "end_col": max(1, col_pos + len(aws_token)),
                        "preview": _mask(aws_token),
                        "entropy": round(tok_entropy, 2),
                    }
                    findings.append(aws_finding)
                    provider_values.add((aws_token, col_pos, col_pos + len(aws_token)))

        for finding in structured_by_line.get(line_number, ()):
            if _merge_secret_record(finding, findings[line_finding_start:]):
                findings.append(finding)
        provider_values.update(structured_values.get(line_number, ()))

        # Rust test-only code (``#[cfg(test)]``, ``#[test]``) is treated like
        # a file under ``tests/``: only provider-shaped secrets count there.
        line_provider_only = provider_only or line_number in rust_test_lines
        if line_provider_only:
            generic_values = ()
        else:
            generic_values = _find_generic_values(
                line_content,
                approved_structural_spans=approved_structural_spans.get(
                    line_number, ()
                ),
                theme_context=theme_context,
                structural_contexts=structural_context_spans.get(line_number, ()),
                rel_name=rel_name,
                file_lines=file_lines,
                line_number=line_number,
                message_catalog=message_catalog,
            )
            if rel_name.lower().endswith(
                (".html", ".htm", ".css", ".map")
            ) or secret_shapes.is_minified_bundle_line(rel_path, line_content):
                # Client artifacts commonly contain SRI hashes, content hashes,
                # generated asset IDs, and minifier/source-map symbols. Keep
                # keyed/provider secrets, but do not interpret bare artifact
                # tokens as credentials merely because they have high entropy.
                generic_values = (
                    candidate for candidate in generic_values if not candidate[1]
                )

        first_secret_name_at = -1  # searched once, when a finding needs it
        for generic_value in generic_values:
            extracted_token, is_bare, col_pos, source_end, keyed = generic_value
            clean_token = extracted_token.strip()

            if not clean_token:
                continue
            provider_duplicate = (clean_token, col_pos, source_end) in provider_values
            if provider_duplicate and not keyed:
                continue
            if is_bare and _looks_like_identifier(clean_token):
                continue
            if (
                is_bare
                and message_catalog
                and _is_catalog_message_id_text(line_content, col_pos, source_end)
            ):
                continue

            if is_bare and _is_generated_directory_identifier(
                line_content, clean_token, rel_path
            ):
                continue
            if is_bare and _is_public_bare_token(
                file_lines, line_number, clean_token, col_pos, public_pem
            ):
                continue
            if not keyed and secret_shapes.is_prose(clean_token):
                continue
            if keyed and secret_shapes.is_parameterized_sql_statement(clean_token):
                continue

            if _is_obvious_placeholder(clean_token):
                continue
            if _is_parameter_expansion_reference(clean_token):
                continue
            if provider_duplicate:
                # This is a literal binding to a credential field, with a
                # provider signature supplying the independent value evidence.
                for existing in findings[line_finding_start:]:
                    if (
                        existing.get("provider") == "aws_access_key_id"
                        and existing.get("col") == col_pos
                        and existing.get("end_col") == source_end
                    ):
                        existing["credential_context"] = "keyed_secret"
                continue
            tok_entropy = _entropy(clean_token)

            if not (tok_entropy >= min_entropy and len(clean_token) >= 20):
                if not (keyed and _is_keyed_hex_credential(clean_token, tok_entropy)):
                    continue
            if is_bare and _bare_candidate_is_complete_ordered_character_set(
                line_content,
                start=col_pos,
                end=source_end,
                min_entropy=min_entropy,
            ):
                continue
            if not keyed and secret_shapes.is_declared_alphabet(
                line_content, col_pos, source_end, clean_token
            ):
                # ``Alphabet::new("AphruV…")``: a whole literal that is a
                # shuffled standard encoding alphabet, handed to an alphabet.
                continue
            if not keyed and first_secret_name_at == -1:
                first_secret_name = _SECRET_NAME_NEARBY_RE.search(line_content)
                first_secret_name_at = (
                    first_secret_name.start() if first_secret_name is not None else None
                )
            named = (
                first_secret_name_at not in (-1, None)
                and first_secret_name_at < col_pos
            )
            if is_bare and not keyed:
                if inline_png_spans is None:
                    inline_png_spans = []
                    if (
                        png_scan_lines_left
                        and "data:image/png;base64," in line_content.lower()
                    ):
                        png_scan_lines_left -= 1
                        inline_png_spans = secret_shapes.inline_png_payload_spans(
                            line_content
                        )
                # A credential word inside the Base64 data does not name the
                # value. A credential word before the image still counts.
                if any(
                    start <= col_pos and source_end <= end
                    and (not named or first_secret_name_at >= start)
                    for start, end in inline_png_spans
                ):
                    continue
            if (
                is_bare
                and not named
                and _bare_token_encodes_public_text(
                    line_content, col_pos, col_pos + len(clean_token)
                )
            ):
                continue

            generic_finding = {
                "rule_id": "SKY-S101",
                "severity": "CRITICAL",
                "provider": "generic",
                "message": f"High-entropy value detected (entropy={tok_entropy:.2f})",
                "file": rel_path,
                "line": line_number,
                "col": max(0, col_pos),
                "end_col": max(1, source_end),
                "preview": _mask(clean_token),
                "entropy": round(tok_entropy, 2),
            }
            if not keyed:
                evidence = secret_shapes.public_identifier_evidence(
                    file_lines, line_content, clean_token, col_pos
                ) or (
                    None
                    if named
                    else secret_shapes.site_verification_evidence(
                        [*file_lines[max(0, line_number - 9) : line_number - 1], line_content],
                        min(line_number - 1, 8),
                        col_pos,
                    )
                )
                if evidence:
                    generic_finding["public_identifier_evidence"] = evidence
            if (
                not keyed
                and not named
                and not secret_shapes.in_url_credential(
                    line_content, col_pos, col_pos + len(extracted_token)
                )
            ):
                # Randomness alone, with no secret-like name on the line, is
                # an unverified lead; CRITICAL stays for named secrets.
                generic_finding["severity"] = "HIGH"
                generic_finding["severity_reason"] = "no_secret_name"
            findings.append(generic_finding)
            if is_bare and not keyed and group_private_key_fragments:
                bare_findings.append(generic_finding)

        if not line_provider_only or database_credential_text:
            url_credentials = chain(
                _url_credential_candidates(line_content, database_only=line_provider_only),
                _database_query_candidates(line_content),
            )
            for scheme, start, end, password in url_credentials:
                if _credential_span_overlaps(
                    findings[line_finding_start:], start, end, "url_password"
                ):
                    continue
                findings.append(
                    {
                        "rule_id": "SKY-S101",
                        "severity": "HIGH",
                        "provider": "url_credentials",
                        "message": f"Hard-coded password in {scheme}:// connection URL",
                        "file": rel_path,
                        "line": line_number,
                        "col": start,
                        "end_col": end,
                        "preview": _mask_credential(password),
                    }
                )
            for password in _database_property_candidates(line_content):
                if _credential_span_overlaps(
                    findings[line_finding_start:], password.start, password.end, "database_password"
                ):
                    continue
                findings.append(
                    {
                        "rule_id": "SKY-S101",
                        "severity": "HIGH",
                        "provider": "database_credentials",
                        "message": f"Hard-coded password in {password.kind} connection string",
                        "file": rel_path,
                        "line": line_number,
                        "col": password.start,
                        "end_col": password.end,
                        "preview": _mask_credential(password.password),
                    }
                )
        if not line_provider_only and config_credential_file:
            for key, start, end, _value in _config_credential_candidates(
                line_content,
                theme_context=theme_context,
                message_catalog=message_catalog,
                line_number=line_number,
            ):
                if _credential_span_overlaps(
                    findings[line_finding_start:], start, end, "config_credential"
                ):
                    continue
                findings.append(
                    {
                        "rule_id": "SKY-S101",
                        "severity": "HIGH",
                        "provider": "config_credential",
                        "message": (
                            f"Hard-coded credential literal for '{key}' "
                            "in config file"
                        ),
                        "file": rel_path,
                        "line": line_number,
                        "col": start,
                        "end_col": max(start + 1, end),
                        "preview": _mask_credential(_value),
                    }
                )

    findings = _group_private_key_body_findings(file_lines, findings, bare_findings)

    if record_diagnostics:
        _append_secret_record_incomplete(
            findings, rel_path=rel_path, diagnostics=record_diagnostics
        )

    if decode_incomplete_line is not None:
        _append_secret_decode_incomplete(
            findings,
            rel_path=rel_path,
            line=decode_incomplete_line,
            diagnostics=decode_diagnostics,
        )

    # A neutral source file can still be a client boundary when its directive
    # prologue exceeded the parse budget. Preserve a blocking result whenever
    # that unresolved ownership decision intersects secret-like content.
    if not client_context_complete and rel_path.lower().endswith(JS_TS_SUFFIXES):
        source_text = "".join(file_lines)
        unresolved = _unresolved_sensitive_client_env_candidate(source_text, ())
        secret_finding = next(
            (finding for finding in findings if finding.get("rule_id") == "SKY-S101"),
            None,
        )
        if unresolved is not None or secret_finding is not None:
            if unresolved is not None:
                line = source_text.count("\n", 0, unresolved.start()) + 1
            else:
                line = int(secret_finding.get("line") or 1)
            _append_client_analysis_incomplete(
                findings,
                rel_path=rel_path,
                line=line,
                diagnostics=client_context_diagnostics,
                ownership_unknown=True,
            )

    # S102: Client-side secret exposure
    if is_client_context:
        for f in findings:
            if f["rule_id"] == "SKY-S101":
                f["rule_id"] = "SKY-S102"
                f["message"] = (
                    f"Client-side secret exposure: "
                    f"Secret exposed in client-accessible path: {rel_path}"
                )

    if is_client_context and rel_path.lower().endswith(JS_TS_SUFFIXES):
        source_text = "".join(file_lines)
        line_starts = [0]
        line_starts.extend(
            index + 1
            for index, character in enumerate(source_text)
            if character == "\n"
        )
        references, references_complete, diagnostics = (
            _client_env_references_with_status(source_text)
        )
        for match, env_name in references:
            line_number = bisect_right(line_starts, match.start())
            line_start = line_starts[line_number - 1]
            col_pos = match.start() - line_start
            reference = match.group(0)
            is_public_env = is_public_client_env_name(env_name)
            if is_public_env:
                message = (
                    "Client-side secret exposure: "
                    f"Sensitive-looking public env var '{reference}' is "
                    "intentionally bundled into client code"
                )
            else:
                message = (
                    "Client-side secret exposure: "
                    f"Server-only env var '{reference}' may be bundled into "
                    "client code"
                )
            findings.append(
                {
                    "rule_id": "SKY-S102",
                    "severity": "HIGH",
                    "message": message,
                    "file": rel_path,
                    "line": line_number,
                    "col": col_pos,
                    "end_col": col_pos + len(reference),
                    "env_name": env_name,
                    "public_env": is_public_env,
                }
            )
        if not references_complete:
            unresolved = _unresolved_sensitive_client_env_candidate(
                source_text,
                references,
            )
            if unresolved is not None:
                line_number = bisect_right(line_starts, unresolved.start())
                _append_client_analysis_incomplete(
                    findings,
                    rel_path=rel_path,
                    line=line_number,
                    diagnostics=diagnostics,
                )

    return findings
