"""Per-call Java policy checks that do not follow taint state changes."""

from .cipher_mode import check_cipher_mode
from .cookie_flags import check_session_cookie
from .cors_policy import HEADER_SETTERS, check_reflected_cors
from .embedded_keys import KEY_METHODS, check_key_call, check_key_creation
from .jwt_policy import JWT_DECODE_METHODS, check_unverified_jwt
from .transport_policy import check_hostname_verifier


def check_creation_policies(analyzer, node):
    check_hostname_verifier(analyzer, node)
    check_key_creation(analyzer, node)


def check_call_policies(analyzer, call, method, state):
    check_hostname_verifier(analyzer, call)
    if method == "getInstance":
        check_cipher_mode(analyzer, call, state)
    elif method == "addCookie":
        check_session_cookie(analyzer, call, state)
    elif method in KEY_METHODS:
        check_key_call(analyzer, call)
    elif method in JWT_DECODE_METHODS:
        check_unverified_jwt(analyzer, call, state)
    elif method in HEADER_SETTERS:
        check_reflected_cors(analyzer, call, state)
