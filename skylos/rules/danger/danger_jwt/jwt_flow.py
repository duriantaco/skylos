from __future__ import annotations
import ast
import sys

from ..calls import _is_test_module
from ..module_literals import literal_value, single_binding_literals
from .jwt_provenance import JWTImportVisitor

_KEY_MESSAGE = (
    "JWT HMAC key is fixed in source: anyone who can read the code can forge "
    "tokens. Load the key from the environment or a secret store."
)


def _jwt_operation(qualified):
    if qualified in {"jose.jwt.encode", "jose.jwt.decode"}:
        return qualified.rsplit(".", 1)[1]
    if qualified and qualified.startswith("jwt."):
        operation = qualified.rsplit(".", 1)[1]
        if operation in {"encode", "decode"}:
            return operation
    return None


def _argument(node, position, keyword):
    for item in node.keywords:
        if item.arg == keyword:
            return item.value
    if any(isinstance(arg, ast.Starred) for arg in node.args[: position + 1]):
        return None
    return node.args[position] if len(node.args) > position else None


def _algorithm_names(node, operation):
    value = _argument(node, 2, "algorithm" if operation == "encode" else "algorithms")
    if value is None:
        return None
    items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
    if not all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in items):
        return None
    return [item.value for item in items]


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _options_skip_signature(options):
    return isinstance(options, ast.Dict) and any(
        isinstance(key, ast.Constant)
        and key.value == "verify_signature"
        and _is_false(value)
        for key, value in zip(options.keys, options.values)
    )


def _signature_check_off(node):
    return any(
        (item.arg == "verify" and _is_false(item.value))
        or (item.arg == "options" and _options_skip_signature(item.value))
        for item in node.keywords
    )


def _shared_secret_literal(value):
    """A nonempty str/bytes literal that is not PEM or JWK key material: a
    fixed public key is fine and a private PEM key is a secrets finding."""
    if value is None or not isinstance(value.value, (str, bytes)):
        return False
    text = value.value.decode("latin-1") if isinstance(value.value, bytes) else value.value
    stripped = text.strip()
    return bool(stripped) and not stripped.startswith(("-----BEGIN", "{"))


class _JWTChecker(JWTImportVisitor):
    def __init__(self, file_path, findings, literals=None):
        super().__init__()
        self.file_path = file_path
        self.findings = findings
        self.literals = literals or {}

    def _check_fixed_key(self, node):
        operation = _jwt_operation(self.qualified(node.func))
        if operation is None or _is_test_module(self.file_path):
            return
        if operation == "decode" and _signature_check_off(node):
            return
        algorithms = _algorithm_names(node, operation)
        if algorithms is not None and not any(
            name.upper().startswith("HS") for name in algorithms
        ):
            return
        key = literal_value(_argument(node, 1, "key"), self.literals)
        if _shared_secret_literal(key):
            self.findings.append(
                {
                    "rule_id": "SKY-D388",
                    "severity": "HIGH",
                    "message": _KEY_MESSAGE,
                    "file": str(self.file_path),
                    "line": node.lineno,
                    "col": node.col_offset,
                }
            )

    def _report(self, node, message, severity="HIGH"):
        self.findings.append(
            {
                "rule_id": "SKY-D232",
                "severity": severity,
                "message": message,
                "file": str(self.file_path),
                "line": node.lineno,
                "col": node.col_offset,
            }
        )

    def visit_Call(self, node):
        self._check_fixed_key(node)
        if not self.is_jwt_decode(node):
            self.generic_visit(node)
            return

        for kw in node.keywords:
            if kw.arg == "algorithms" and isinstance(kw.value, ast.List):
                for elt in kw.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        if elt.value.lower() == "none":
                            self._report(
                                node,
                                'JWT vulnerability: algorithms=["none"] allows unsigned tokens.',
                                severity="CRITICAL",
                            )

            if kw.arg == "verify" and isinstance(kw.value, ast.Constant):
                if kw.value.value is False:
                    self._report(
                        node,
                        "JWT vulnerability: verify=False disables signature verification.",
                        severity="CRITICAL",
                    )

            if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                for key, val in zip(kw.value.keys, kw.value.values):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "verify_signature"
                        and isinstance(val, ast.Constant)
                        and val.value is False
                    ):
                        self._report(
                            node,
                            "JWT vulnerability: verify_signature=False disables signature verification.",
                            severity="CRITICAL",
                        )

        self.generic_visit(node)


def scan(tree, file_path, findings):
    try:
        checker = _JWTChecker(
            file_path, findings, single_binding_literals(tree, file_path)
        )
        checker.visit(tree)
    except Exception as e:
        print(f"JWT analysis failed for {file_path}: {e}", file=sys.stderr)
