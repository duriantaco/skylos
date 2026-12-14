"""Recognize checks that make a request value safe for one kind of sink.

Each answer is a pair of a mark (see ``value_facts.MARKS``) and the name of the
variable that the check is about.
"""

from __future__ import annotations

_CHECKED_PATH = "guarded_path_vars"
_CHECKED_URL = "guarded_url_vars"
_CHECKED_REDIRECT = "guarded_redirect_vars"
# Half of a redirect check each: the target starts with "/", but not with "//".
_LOCAL = "local"
_NO_HOST = "no_host"

_PARENT_METHODS = frozenset({"getParent", "getParentFile"})
_TEXT_PATH_METHODS = frozenset({"getAbsolutePath", "getCanonicalPath", "toString"})


class ValueChecks:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def by_prefix(self, call, state, *, outcome: bool) -> set[tuple[str, str]]:
        """``path.startsWith(folder)`` and ``target.startsWith("/")``"""
        args = self._analyzer._call_args(call)
        if len(args) != 1:
            return set()
        prefix = self._analyzer._string_literal_value(args[0])
        name = self._analyzer._receiver_name(call)
        if name and name in state.tainted_vars:
            if outcome and prefix == "/":
                return {(_LOCAL, name)}
            if not outcome and prefix == "//":
                return {(_NO_HOST, name)}
        return self._by_folder(call, args[0], state) if outcome else set()

    def by_host(self, node, state) -> set[tuple[str, str]]:
        """``node`` was found to be fixed text. If it is ``url.getHost()``, the
        URL leads to a host that the program chose."""
        analyzer = self._analyzer
        node = analyzer._strip_parentheses(node)
        if (
            node is None
            or node.type != "method_invocation"
            or analyzer._call_name(node) != "getHost"
        ):
            return set()
        name = analyzer._receiver_name(node)
        names = {name}
        if name is None or name not in state.tainted_vars:
            owner = node.child_by_field_name("object")
            names = analyzer._tainted_identifiers(owner, state) if owner else set()
        return {
            (mark, name) for mark in (_CHECKED_URL, _CHECKED_REDIRECT) for name in names
        }

    def by_parent(self, left, right, state) -> set[tuple[str, str]]:
        """``folder.equals(path.getParent())`` for a normalized path"""
        analyzer = self._analyzer
        for node in (left, right):
            node = analyzer._strip_parentheses(node)
            if (
                node is not None
                and node.type == "method_invocation"
                and analyzer._call_name(node) in _PARENT_METHODS
            ):
                path = node.child_by_field_name("object")
                if path is not None and self._is_normalized(path, state):
                    return self._checked_path(path, state)
        return set()

    @staticmethod
    def complete(proofs: set) -> set:
        """Put the two halves of a redirect check together."""
        names = {proof[1] for proof in proofs if isinstance(proof, tuple)}
        whole = {
            (_CHECKED_REDIRECT, name)
            for name in names
            if {(_LOCAL, name), (_NO_HOST, name)} <= proofs
        }
        halves = {(half, name) for half in (_LOCAL, _NO_HOST) for name in names}
        return (proofs - halves) | whole

    def _by_folder(self, call, prefix, state) -> set[tuple[str, str]]:
        path = call.child_by_field_name("object")
        if (
            path is None
            or not self._is_normalized(path, state)
            or not self._names_a_folder(prefix, path, state)
        ):
            return set()
        return self._checked_path(path, state)

    def _checked_path(self, path, state) -> set[tuple[str, str]]:
        analyzer = self._analyzer
        path = analyzer._strip_parentheses(path)
        while path is not None and path.type == "method_invocation":
            if not analyzer._is_path_conversion(path):
                return set()
            path = analyzer._strip_parentheses(path.child_by_field_name("object"))
        if path is None or path.type != "identifier":
            return set()
        name = analyzer._text(path)
        names = {name, *state.canonical_path_sources.get(name, ())}
        return {(_CHECKED_PATH, name) for name in names}

    def _is_normalized(self, path, state) -> bool:
        analyzer = self._analyzer
        name = analyzer._text(analyzer._strip_parentheses(path))
        return name in state.normalized_path_vars or analyzer._expr_has_normalizer(path)

    def _names_a_folder(self, prefix, path, state) -> bool:
        """Whether the prefix keeps ``path`` in one folder. As text,
        ``/srv-old`` starts with ``/srv`` too, and everything is below ``/``."""
        analyzer = self._analyzer
        value = analyzer._eval_constant(prefix, state)
        if value is None:
            value = analyzer._class_string_constant(prefix, analyzer._text(prefix))
        is_text = self._is_text(path, state)
        if isinstance(value, str):
            folder = value.rstrip("/\\")
            return bool(folder) and (not is_text or folder != value)
        if not is_text:
            return True
        if prefix.type == "identifier":
            name = analyzer._text(prefix)
            return (
                name not in state.canonical_string_vars
                or name in state.slash_terminated_vars
            )
        return not self._is_text(
            prefix, state
        ) or analyzer._expr_is_slash_terminated_base(prefix)

    def _is_text(self, node, state) -> bool:
        """Whether the path is a ``String`` rather than a ``Path``."""
        analyzer = self._analyzer
        node = analyzer._strip_parentheses(node)
        if node.type == "method_invocation":
            return analyzer._call_name(node) in _TEXT_PATH_METHODS
        name = analyzer._text(node)
        return (
            name in state.canonical_string_vars
            or state.object_types.get(name, "String") == "String"
        )
