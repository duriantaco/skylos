"""Per-call Java policy checks that do not follow taint state changes."""

from .cipher_mode import check_cipher_mode
from .cors_policy import HEADER_SETTERS, check_reflected_cors
from .jwt_policy import JWT_DECODE_METHODS, check_unverified_jwt
from .transport_policy import check_hostname_verifier


def check_call_policies(analyzer, call, method, state):
    check_hostname_verifier(analyzer, call)
    if method == "getInstance":
        check_cipher_mode(analyzer, call, state)
    elif method in JWT_DECODE_METHODS:
        check_unverified_jwt(analyzer, call, state)
    elif method in HEADER_SETTERS:
        check_reflected_cors(analyzer, call, state)
