"""Request JWTs whose claims are read without a signature check."""

_AUTH0_JWT = "com.auth0.jwt.JWT"
_AUTH0_CLAIM_READS = frozenset({"getClaim", "getClaims", "getSubject"})
_JJWT_PACKAGE = "io.jsonwebtoken"
_JJWT_UNSIGNED_PARSES = frozenset({"parseClaimsJwt", "parseUnsecuredClaims"})
_JJWT_CLAIM_READS = frozenset({"getBody", "getPayload"})
_VERIFYING_CALLS = frozenset({"verify", "parseClaimsJws", "parseSignedClaims"})
JWT_DECODE_METHODS = frozenset({"decode", *_JJWT_UNSIGNED_PARSES})


def _imports_jjwt(analyzer):
    exact, wildcard, _ = analyzer._file_imports()
    return any(
        name == _JJWT_PACKAGE or name.startswith(_JJWT_PACKAGE + ".")
        for name in exact | wildcard
    )


def _claim_reads(analyzer, call, state):
    """The claim getters of an unverified decode of request data, else None.

    Clients also decode tokens from their own identity provider, so only a
    token taken from the incoming request counts."""
    args = analyzer._call_args(call)
    if len(args) != 1 or not analyzer._expr_facts(args[0], state).tainted:
        return None
    method = analyzer._call_name(call)
    if method == "decode":
        if analyzer._resolves_to(analyzer._receiver_text(call), _AUTH0_JWT):
            return _AUTH0_CLAIM_READS
        return None
    if method in _JJWT_UNSIGNED_PARSES and _imports_jjwt(analyzer):
        return _JJWT_CLAIM_READS
    return None


def _result_read(analyzer, call, reads, method):
    parent = call.parent
    if parent is not None and parent.type == "method_invocation":
        return analyzer._same_node(
            parent.child_by_field_name("object"), call
        ) and (analyzer._call_name(parent) in reads)
    if parent is None or parent.type != "variable_declarator":
        return False
    name = analyzer._text(parent.child_by_field_name("name"))
    return any(
        node.type == "method_invocation"
        and analyzer._call_name(node) in reads
        and analyzer._receiver_name(node) == name
        for node in analyzer._iter_nodes(method)
    )


def _token_names(analyzer, token, state):
    names = set()
    for node in analyzer._iter_nodes(token):
        if node.type != "identifier":
            continue
        parent = node.parent
        if parent is not None and analyzer._same_node(
            parent.child_by_field_name("name"), node
        ):
            continue
        name = analyzer._text(node)
        if name not in state.request_vars and analyzer._is_local_name(node, name):
            names.add(name)
    return names


def _inside(node, outer):
    return outer.start_byte <= node.start_byte and node.end_byte <= outer.end_byte


def _passed_arguments(analyzer, node):
    if node.type == "method_invocation":
        return analyzer._call_args(node)
    if node.type == "object_creation_expression":
        return analyzer._object_creation_args(node)
    return []


def _mentions(analyzer, node, names):
    return any(
        child.type == "identifier" and analyzer._text(child) in names
        for child in analyzer._iter_nodes(node)
    )


def _token_shared(analyzer, call, method, state):
    """The raw token also goes to another call, which may verify it."""
    token = analyzer._call_args(call)[0]
    names = _token_names(analyzer, token, state)
    if not names:
        return False
    return any(
        not analyzer._same_node(node, call)
        and not _inside(node, token)
        and any(
            _mentions(analyzer, arg, names)
            for arg in _passed_arguments(analyzer, node)
        )
        for node in analyzer._iter_nodes(method)
    )


def check_unverified_jwt(analyzer, call, state):
    reads = _claim_reads(analyzer, call, state)
    method = analyzer._enclosing_method(call) if reads else None
    if method is None or any(
        node.type == "method_invocation"
        and analyzer._call_name(node) in _VERIFYING_CALLS
        for node in analyzer._iter_nodes(method)
    ):
        return
    if _result_read(analyzer, call, reads, method) and not _token_shared(
        analyzer, call, method, state
    ):
        analyzer._add_finding(
            "SKY-D246",
            "HIGH",
            "JWT claims from the request are read from a token whose signature "
            "is never checked. Verify the token (JWTVerifier.verify, "
            "parseSignedClaims) before trusting it.",
            analyzer._line(call),
            category="jwt_verification",
            cwe="CWE-347",
        )
