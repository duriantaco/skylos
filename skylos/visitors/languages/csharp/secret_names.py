"""Names that hold a secret, and where an expression's value ends up."""

from __future__ import annotations

import re

from skylos.security.sensitive_data import name_words

_PASSWORD_WORDS = frozenset({"password", "passwd", "passcode", "passphrase", "pwd"})
_SECRET_WORDS = _PASSWORD_WORDS | {"apikey", "jwt", "otp", "secret", "token"}
_SECRET_PAIRS = frozenset(
    {
        ("access", "key"),
        ("activation", "code"),
        ("api", "key"),
        ("confirmation", "code"),
        ("encryption", "key"),
        ("private", "key"),
        ("reset", "code"),
        ("secret", "key"),
        ("security", "code"),
        ("session", "id"),
        ("signing", "key"),
        ("verification", "code"),
    }
)
# ``passwordBytes`` is the password; ``passwordLength`` is not.
_CARRIER_WORDS = frozenset(
    {"async", "buffer", "bytes", "chars", "data", "plain", "string", "text", "value"}
)
_HASHED_WORDS = frozenset({"digest", "hash", "hashed", "hex"})
_HASH_VERBS = frozenset(
    {"compute", "encode", "encrypt", "hash", "hashed", "md5", "sha1", "digest"}
)
# ``NextToken()`` reads one from a text and ``cancellationToken`` stops a task.
_OTHER_TOKEN_WORDS = frozenset(
    {
        "cancellation",
        "lex",
        "next",
        "parse",
        "peek",
        "read",
        "scan",
        "stopping",
        "syntax",
    }
)
_STORED_RE = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\[\]]*\]\s*)?(?:\+|\?\?)?\Z")
_NOT_ASSIGNED = frozenset({"=", "!", "<", ">"})


def _core_words(name: str) -> list[str]:
    words = name_words(name)
    while len(words) > 1 and words[-1] in _CARRIER_WORDS:
        words.pop()
    return words


def is_secret_name(name: str) -> bool:
    words = _core_words(name)
    if not words or _OTHER_TOKEN_WORDS.intersection(words):
        return False
    return words[-1] in _SECRET_WORDS or tuple(words[-2:]) in _SECRET_PAIRS


def is_hashed_secret_name(name: str) -> bool:
    """``token`` alone is as often a word of a parser as it is a secret."""
    return is_secret_name(name) and _core_words(name) != ["token"]


def is_password_store(name: str) -> bool:
    """``user.Password`` and ``passwordHash``, which a hash is stored under."""
    words = _core_words(name)
    return bool(_PASSWORD_WORDS.intersection(words)) and (
        words[-1] in _PASSWORD_WORDS | _HASHED_WORDS
    )


def hashes_passwords(method: str) -> bool:
    words = set(name_words(method))
    return bool(words & _PASSWORD_WORDS and words & _HASH_VERBS)


def stored_as(code: str, position: int) -> str | None:
    """The variable or member that the value at ``position`` is assigned to,
    ``return`` for a returned value. ``code`` has its text literals blanked."""
    depth = 0
    for index in range(position - 1, -1, -1):
        char = code[index]
        if not depth and char in "{;":
            return None
        if not depth and _is_assignment(code, index):
            target = _STORED_RE.search(code[:index].rstrip())
            return target.group("name") if target else None
        depth = max(depth + (char in ")]}") - (char in "([{"), 0)
    return "return" if re.match(r"\s*return\b", code) else None


def _is_assignment(code: str, index: int) -> bool:
    return (
        code[index] == "="
        and code[index + 1 : index + 2] not in {"=", ">"}
        and code[index - 1 : index] not in _NOT_ASSIGNED
    )
