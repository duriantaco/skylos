"""High-precision TS/JS security checks (weak crypto/ECB, JWT verify bypass, Electron)."""

from __future__ import annotations

from dataclasses import dataclass

from skylos.core.test_paths import is_test_source_file
from .security_dom_redirect import scan_dom_redirects
from .security_proto import scan_prototype_pollution

from .js_module_names import JsModuleNames, call_arguments, unwrap

_IDENT = "identifier"
_OBJECT = "object"
_CALL_EXPR = "call_expression"
_SHORTHAND = "shorthand_property_identifier"

_CRYPTO_MODULES = frozenset({"crypto", "node:crypto"})
_JWT_MODULES = frozenset({"jsonwebtoken"})
_ELECTRON_MODULES = frozenset({"electron"})
_TRACKED_MODULES = _CRYPTO_MODULES | _JWT_MODULES | _ELECTRON_MODULES
_MODULE_HINTS = tuple(module.encode() for module in _TRACKED_MODULES)

_ECB_CIPHER_SUFFIX = "-ecb"
_LEGACY_CIPHERS = frozenset(
    {
        "des",
        "des-cbc",
        "des-cfb",
        "des-ofb",
        "des-ede",
        "des-ede-cbc",
        "des-ede3",
        "des-ede3-cbc",
        "desx",
        "rc2",
        "rc2-cbc",
        "rc4",
        "rc4-40",
        "rc4-hmac-md5",
        "bf",
        "bf-cbc",
        "bf-cfb",
        "bf-ofb",
        "blowfish",
        "cast",
        "cast5-cbc",
        "idea",
        "idea-cbc",
    }
)
_ELECTRON_UNSAFE_PREFS = (
    ("nodeIntegration", "true", "Electron BrowserWindow enables 'nodeIntegration: true', giving renderer scripts full Node.js access."),
    ("contextIsolation", "false", "Electron BrowserWindow disables 'contextIsolation: false', exposing preload APIs to untrusted renderer scripts."),
    ("webSecurity", "false", "Electron BrowserWindow disables 'webSecurity: false', bypassing Same-Origin Policy protections."),
)


@dataclass(frozen=True)
class _PatternEnv:
    file_path: str
    names: JsModuleNames


def _finding(rule_id: str, severity: str, message: str, file_path: str, node) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "message": message,
        "file": str(file_path),
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
    }


def _constant_value(node, names: JsModuleNames):
    for _ in range(8):
        node = unwrap(node)
        if node is None or node.type not in {_IDENT, _SHORTHAND}:
            return node
        binding = names.binding(node)
        if binding is None or binding[0] != "const":
            return None
        declaration = binding[4].parent
        if declaration is None or declaration.end_byte > node.start_byte:
            return None
        node = binding[1]
    return None


def _property_name(child, names: JsModuleNames) -> str | None:
    if child.type == _SHORTHAND:
        return names.text(child)
    key = child.child_by_field_name("key") or child.child_by_field_name("name")
    if key is None or key.type == "computed_property_name":
        return None
    return names.string(key) if key.type == "string" else names.text(key)


def _object_prop(obj_node, key_name: str, names: JsModuleNames):
    obj = _constant_value(obj_node, names)
    if obj is None or obj.type != _OBJECT:
        return None
    for child in reversed(obj.named_children):
        if child.type == "comment":
            continue
        prop_name = _property_name(child, names)
        if prop_name is None:
            break
        if prop_name == key_name:
            value = child if child.type == _SHORTHAND else child.child_by_field_name("value")
            return _constant_value(value, names)
    return None


def _cipher_literal(expr, names: JsModuleNames) -> str | None:
    expr = unwrap(expr)
    if expr is not None and expr.type == "template_string":
        if all(child.type == "string_fragment" for child in expr.named_children):
            return names.text(expr)[1:-1]
        return None
    return names.string(expr)


def _check_cipher_algorithm(node, member: str, first_arg, env: _PatternEnv) -> list[dict]:
    literal = _cipher_literal(first_arg, env.names)
    if literal is None:
        return []
    alg = literal.strip().lower()
    if alg.endswith(_ECB_CIPHER_SUFFIX):
        return [_finding("SKY-D384", "HIGH", f"ECB cipher mode '{alg}' leaks plaintext block patterns; use an authenticated mode such as 'aes-256-gcm'.", env.file_path, node)]
    if alg in _LEGACY_CIPHERS:
        return [_finding("SKY-D386", "HIGH", f"Legacy/broken cipher '{alg}' passed to '{member}()'; use 'aes-256-gcm' or 'chacha20-poly1305'.", env.file_path, node)]
    return []


def _check_crypto_call(node, member: str, args: list, env: _PatternEnv) -> list[dict]:
    if member in {"createCipher", "createDecipher"}:
        return [
            _finding(
                "SKY-D386",
                "HIGH",
                f"Deprecated 'crypto.{member}()' derives keys with weak MD5 and no IV; use 'createCipheriv()'/'createDecipheriv()' with AES-GCM.",
                env.file_path,
                node,
            )
        ]
    if member in {"createCipheriv", "createDecipheriv"} and args:
        return _check_cipher_algorithm(node, member, args[0], env)
    return []


def _check_jwt_verify(node, args: list, env: _PatternEnv) -> list[dict]:
    if len(args) < 3:
        return []
    opts = args[2]
    out: list[dict] = []
    algs = _object_prop(opts, "algorithms", env.names)
    if algs is not None and algs.type == "array":
        if any(
            env.names.string(item) == "none"
            for item in algs.named_children
        ):
            out.append(_finding("SKY-D246", "CRITICAL", "JWT verification explicitly permits the unsigned 'none' algorithm.", env.file_path, node))
    ignore_exp = _object_prop(opts, "ignoreExpiration", env.names)
    if ignore_exp is not None and ignore_exp.type == "true":
        out.append(_finding("SKY-D246", "HIGH", "JWT verification disables expiration checks via 'ignoreExpiration: true'.", env.file_path, node))
    return out


def _check_electron_window(args: list, env: _PatternEnv) -> list[dict]:
    if not args:
        return []
    prefs = _object_prop(args[0], "webPreferences", env.names)
    if prefs is None:
        return []
    out: list[dict] = []
    for key, bad_val, message in _ELECTRON_UNSAFE_PREFS:
        val = _object_prop(prefs, key, env.names)
        if val is not None and val.type == bad_val:
            out.append(_finding("SKY-L011", "HIGH", message, env.file_path, val))
    return out


def _check_node(node, env: _PatternEnv) -> list[dict]:
    if node.type == _CALL_EXPR:
        resolved = env.names.invoked_member(node.child_by_field_name("function"))
        if resolved is None:
            return []
        mod, member = resolved
        if mod in _CRYPTO_MODULES:
            return _check_crypto_call(node, member, call_arguments(node), env)
        if mod in _JWT_MODULES and member == "verify":
            return _check_jwt_verify(node, call_arguments(node), env)
    elif node.type == "new_expression":
        resolved = env.names.invoked_member(node.child_by_field_name("constructor"))
        if resolved is not None and resolved[0] in _ELECTRON_MODULES and resolved[1] == "BrowserWindow":
            return _check_electron_window(call_arguments(node), env)
    return []


def scan_ts_security_patterns(root_node, source: bytes, file_path: str) -> list[dict]:
    if root_node is None or getattr(root_node, "has_error", False) or is_test_source_file(file_path):
        return []
    findings: list[dict] = (
        scan_prototype_pollution(root_node, source, file_path)
        if b"for" in source and b"[" in source
        else []
    )
    findings.extend(scan_dom_redirects(root_node, source, file_path))
    if not any(hint in source for hint in _MODULE_HINTS):
        return findings
    from .danger import _JsBindings

    names = JsModuleNames(source, _JsBindings(root_node, source))
    env = _PatternEnv(file_path, names)
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type in {_CALL_EXPR, "new_expression"}:
            findings.extend(_check_node(node, env))
        stack.extend(reversed(node.named_children))
    return findings
