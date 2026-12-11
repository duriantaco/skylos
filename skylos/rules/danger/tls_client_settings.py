"""TLS settings of default contexts and client libraries that switch verification off."""

from __future__ import annotations

import ast

DEFAULT_CONTEXT = "ssl.create_default_context"
_CUSTOM_TRUST_KEYWORDS = frozenset({"cafile", "capath", "cadata"})


def _assigned_context(node):
    parent = getattr(node, "parent", None)
    if isinstance(parent, ast.Assign) and all(
        isinstance(target, ast.Name) for target in parent.targets
    ):
        return parent, {target.id for target in parent.targets}
    if isinstance(parent, ast.AnnAssign) and isinstance(parent.target, ast.Name):
        return parent, {parent.target.id}
    return None, set()


def _later_siblings(statement):
    owner = getattr(statement, "parent", None)
    blocks = [getattr(owner, field, None) for field in ("body", "orelse", "finalbody")]
    for block in blocks:
        positions = [
            index
            for index, item in enumerate(block if isinstance(block, list) else ())
            if item is statement
        ]
        if positions:
            return block[positions[0] + 1 :]
    return []


def _rebinds(statement, names):
    return any(
        isinstance(part, ast.Name)
        and isinstance(part.ctx, (ast.Store, ast.Del))
        and part.id in names
        for part in ast.walk(statement)
    )


def _context_field_write(statement, names):
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return None, None
    target = statement.targets[0]
    if (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id in names
    ):
        return target.attr, statement.value
    return None, None


def _loads_custom_trust(statement, names):
    call = statement.value if isinstance(statement, ast.Expr) else None
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "load_verify_locations"
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in names
    )


def _literal(node, bindings, kind, value):
    resolved = bindings.value(node)
    return (
        isinstance(resolved, ast.Constant)
        and type(resolved.value) is kind
        and resolved.value == value
    )


def _client_purpose(node, bindings):
    purpose = node.args[0] if node.args else None
    for keyword in node.keywords:
        if keyword.arg == "purpose":
            purpose = keyword.value
    return purpose is None or bindings.name(purpose) == "ssl.Purpose.SERVER_AUTH"


def _may_turn_hostname_off(statement, names, bindings):
    for part in ast.walk(statement):
        field, value = _context_field_write(part, names)
        if field == "check_hostname" and _literal(value, bindings, bool, False):
            return True
    return False


def _verification_state(statements, names, bindings, safe_name):
    certificates_off = hostname_off = custom_trust = hostname_seen_off = False
    for statement in statements:
        if _rebinds(statement, names):
            break
        custom_trust = custom_trust or _loads_custom_trust(statement, names)
        field, value = _context_field_write(statement, names)
        if field == "verify_mode":
            # CPython raises ValueError for CERT_NONE while check_hostname is
            # still on, so the write only takes effect after a False write.
            certificates_off = hostname_seen_off and (
                safe_name(value) == "ssl.CERT_NONE" or _literal(value, bindings, int, 0)
            )
        elif field == "check_hostname":
            hostname_off = _literal(value, bindings, bool, False)
        hostname_seen_off = hostname_seen_off or _may_turn_hostname_off(
            statement, names, bindings
        )
    return certificates_off, hostname_off, custom_trust


def default_context_disabled(node, bindings, safe_name):
    """``ssl.create_default_context()`` verifies; only an unconditional later
    write in the same block can turn that off."""
    if not _client_purpose(node, bindings):
        return False
    statement, names = _assigned_context(node)
    if statement is None:
        return False
    certificates_off, hostname_off, loaded_trust = _verification_state(
        _later_siblings(statement), names, bindings, safe_name
    )
    custom_trust = loaded_trust or any(
        keyword.arg in _CUSTOM_TRUST_KEYWORDS for keyword in node.keywords
    )
    return certificates_off or (hostname_off and not custom_trust)


def _keyword_literal(node, names, value):
    return any(
        keyword.arg in names
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is value
        for keyword in node.keywords
    )


def _verify_keyword_off(node):
    return any(
        keyword.arg == "verify"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value == 0
        for keyword in node.keywords
    )


def _urllib3_cert_reqs_off(node, safe_name):
    for keyword in node.keywords:
        if keyword.arg != "cert_reqs":
            continue
        value = keyword.value
        if isinstance(value, ast.Constant) and value.value in {"CERT_NONE", "NONE"}:
            return True
        if safe_name(value) == "ssl.CERT_NONE":
            return True
    return False


def client_settings_message(node, name, safe_name):
    if not name:
        return None
    if name.startswith(("requests.", "httpx.")) and _verify_keyword_off(node):
        return f"{name.split('.')[0]} call with verify=False"
    if name.startswith("aiohttp.") and _keyword_literal(
        node, {"ssl", "verify_ssl"}, False
    ):
        return "aiohttp call with certificate verification turned off (ssl=False)"
    if name.startswith("urllib3.") and _urllib3_cert_reqs_off(node, safe_name):
        return "urllib3 pool with cert_reqs=CERT_NONE"
    return None
