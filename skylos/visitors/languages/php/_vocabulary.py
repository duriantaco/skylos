"""PHP names that the proofs about request values share."""

from __future__ import annotations

import re

from .models import PURE_STRING_FUNCTIONS

# The uses for which a value can be unsafe.
TAINT_CONTEXTS = frozenset(
    {
        "path",
        "sql",
        "sql_quoted",
        "template",
        "deserialize",
        "html",
        "attribute",
        "url",
        "raw",
        "shell",
        "shell_quoted",
        "shell_command",
        "code",
        "ssrf",
        "redirect",
        "upload",
        "file",
    }
)
OBJECT_EXPRESSIONS = frozenset(
    {
        "member_call_expression",
        "nullsafe_member_call_expression",
        "scoped_call_expression",
        "member_access_expression",
        "nullsafe_member_access_expression",
        "scoped_property_access_expression",
        "object_creation_expression",
    }
)
# The address of the page itself and values that only the browser sends.
OWN_ADDRESS = re.compile(
    r"->(?:header|cookie|getHeader\w*|getCookie\w*|fullUrl\w*|getUri|getRequestUri"
    r"|getPathInfo|getQueryString|user_agent|request_headers)\(|^getallheaders"
    r"|^apache_request_headers",
    re.I,
)
# Their result still holds the text they were given.
TEXT_KEEPING_FUNCTIONS = PURE_STRING_FUNCTIONS | frozenset(
    {
        "urldecode",
        "rawurldecode",
        "urlencode",
        "rawurlencode",
        "http_build_query",
        "base64_decode",
        "stripslashes",
        "stripcslashes",
        "addslashes",
        "nl2br",
        "html_entity_decode",
        "htmlspecialchars",
        "htmlentities",
        "strip_tags",
        "ucwords",
        "mb_strtolower",
        "mb_strtoupper",
        "mb_substr",
        "strtr",
        "strrev",
        "str_ireplace",
        "substr_replace",
        "preg_replace",
        "preg_quote",
        "explode",
        "array_map",
        "array_filter",
        "array_merge",
        "array_values",
        "array_unique",
        "array_pop",
        "array_shift",
        "end",
        "current",
        "reset",
        "realpath",
        "parse_url",
        "storage_path",
        "public_path",
        "base_path",
        "resource_path",
        "json_decode",
        "strval",
        "iconv",
        "utf8_decode",
        "utf8_encode",
        "mysqli_real_escape_string",
        "mysql_real_escape_string",
        "escapeshellarg",
    }
)
# Lists that count their items, whatever text the items hold.
NUMBERED_LIST_FUNCTIONS = frozenset(
    {
        "explode",
        "preg_split",
        "str_split",
        "array_values",
        "array_keys",
        "file",
        "glob",
        "scandir",
    }
)
PURE_LIST_FUNCTIONS = frozenset(
    {"array_keys", "array_values", "array_merge", "array_unique", "array_flip", "range"}
)
