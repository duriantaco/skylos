"""Bounded import and shell-option proofs for ``execa`` and ``cross-spawn``.

Safe argv invocations (``execa('git', [arg])``, ``$`open ${url}` ``,
``crossSpawn('git', [arg])``) are not shell sinks. This module extracts only
the command parts that actually execute through a shell or choose the
executable binary:

* ``execa`` / ``execaSync`` / ``cross-spawn``:
  - truthy ``shell`` option (direct, bound, spread, or mutated): command + args
  - shell interpreter binary (``sh``, ``bash``, ``cmd``, ``powershell``, ...)
    with a script flag (``-c``, ``/c``, ``-command``): script argument
  - executable name (argument 0): always checked so tainted binary names report
* ``execaCommand`` / ``execaCommandSync``:
  - parses a single command string, so argument 0 is always a command part
* ``execa`` ``$`` tagged template (direct or option-configured ``$(opts)``):
  - truthy ``shell`` option: all template interpolations
  - leading static shell binary + script flag (``cmd /c ... ${x}``):
    interpolations after the script flag
  - interpolation in the leading executable token (``$`${bin} --flag` ``):
    that interpolation
"""

from __future__ import annotations

import re

from .child_process_shell import (
    ShellProcessCalls,
    _ABSENT,
    _QUERY_LIMIT,
    _SCRIPT_FLAGS,
    _POSIX_SCRIPT_FLAG,
    _is_shell,
    _unwrap,
)

_MOD_EXECA = "execa"
_MOD_CROSS_SPAWN = "cross-spawn"
_ALL_MODULES = frozenset({_MOD_EXECA, _MOD_CROSS_SPAWN})
_DEFAULT_EXPORT = "default"
_FIELD_FUNCTION = "function"
_FIELD_ARGUMENTS = "arguments"

_EXECA_ARGV_FUNCS = frozenset({_MOD_EXECA, "execaSync"})
_EXECA_CMD_FUNCS = frozenset({"execaCommand", "execaCommandSync"})
_WILDCARD_EXPORTS = frozenset({"*", _DEFAULT_EXPORT})

_WHITESPACE_RE = re.compile(r"\s+")


def _split_fragment(frag: str, prefix_tokens: list[str], partial: str) -> str:
    combined = partial + frag
    if combined[:1].isspace():
        if partial:
            prefix_tokens.append(partial)
        parts = _WHITESPACE_RE.split(frag.lstrip())
    else:
        parts = _WHITESPACE_RE.split(combined)
    non_empty = [p for p in parts if p]
    if frag[-1:].isspace():
        prefix_tokens.extend(non_empty)
        return ""
    if not parts:
        return partial
    prefix_tokens.extend(p for p in parts[:-1] if p)
    return parts[-1]


def _select_template_sink_exprs(
    substitutions: list[tuple[int, object]],
    tokens_before: list[list[str]],
    shell_enabled: bool,
) -> list:
    if not substitutions:
        return []
    if shell_enabled:
        return [expr for _, expr in substitutions]
    sink_exprs: list = []
    for idx, expr in substitutions:
        before = tokens_before[idx]
        if not before or (_is_shell(before[0]) and _has_script_flag(before[1:])):
            sink_exprs.append(expr)
    return sink_exprs


class ExecaShellCalls(ShellProcessCalls):
    """Extends ``ShellProcessCalls`` binding/option resolution to ``execa`` and
    ``cross-spawn``."""

    def _collect(self, node):
        if node.type == "import_statement":
            module = self._string(node.child_by_field_name("source"))
            if module in _ALL_MODULES:
                self._collect_extra_import(node, module)
                return
        super()._collect(node)

    def _bind_clause_identifiers(self, clause, module: str) -> None:
        from .child_process_shell import _Binding

        suffix = "*" if clause.type == "namespace_import" else _DEFAULT_EXPORT
        tag = f"{module}:{suffix}"
        for local in clause.named_children:
            if local.type == "identifier":
                self._bind(local, _Binding(local, kind="import", imported=tag))

    def _collect_extra_import(self, node, module: str) -> None:
        from .child_process_shell import _Binding, _nodes

        for child in _nodes(node):
            if child.type == "import_specifier":
                name = child.child_by_field_name("name")
                local = child.child_by_field_name("alias") or name
                tag = f"{module}:{self._text(name)}"
                self._bind(local, _Binding(local, kind="import", imported=tag))
            elif child.type in {"namespace_import", "import_clause"}:
                self._bind_clause_identifiers(child, module)

    def _require_module(self, call_node) -> str | None:
        callee = _unwrap(call_node.child_by_field_name(_FIELD_FUNCTION))
        args = call_node.child_by_field_name(_FIELD_ARGUMENTS)
        if (
            callee is None
            or self._text(callee) != "require"
            or self._lookup("require", callee) is not None
            or args is None
            or not args.named_children
        ):
            return None
        mod = self._string(args.named_children[0])
        return mod if mod in _ALL_MODULES else None

    def _member_provider(self, value, depth: int) -> set[tuple[str, str]]:
        prop = self._property(value)
        if not prop:
            return set()
        obj = value.child_by_field_name("object")
        return {
            (mod, prop)
            for mod, exp in self._extra_provider(obj, depth + 1)
            if mod in _ALL_MODULES and exp in _WILDCARD_EXPORTS
        }

    def _resolve_value_provider(
        self, value, imported: str | None, projection: str | None, depth: int
    ) -> set[tuple[str, str]]:
        if imported and ":" in imported:
            mod, exp = imported.split(":", 1)
            return {(mod, projection if exp in _WILDCARD_EXPORTS and projection else exp)}
        if value is None:
            return set()
        if value.type == "call_expression":
            mod = self._require_module(value)
            return {(mod, projection or _DEFAULT_EXPORT)} if mod else set()
        if value.type in {"member_expression", "subscript_expression"}:
            return self._member_provider(value, depth)
        return set()

    def _extra_provider(self, expression, depth: int = 0) -> set[tuple[str, str]]:
        if depth > 16:
            self.complete = False
            return set()
        found: set[tuple[str, str]] = set()
        for value, imported, projection in self._values(expression, depth):
            found.update(self._resolve_value_provider(value, imported, projection, depth))
        return found

    def _configured_tag_shell(self, callee, depth: int) -> tuple[bool, bool]:
        inner_fn = _unwrap(callee.child_by_field_name(_FIELD_FUNCTION))
        is_dollar, parent_shell = self._tag_shell_enabled(inner_fn, depth + 1)
        if not is_dollar:
            return False, False
        args = self._args(callee.child_by_field_name(_FIELD_ARGUMENTS))
        if not args:
            return True, parent_shell
        states = self._shell(args[0])
        if True in states:
            return True, True
        if _ABSENT not in states and states == {False}:
            return True, False
        return True, parent_shell

    def _bound_tag_shell(self, callee, depth: int) -> tuple[bool, bool]:
        is_any = False
        shell_on = False
        for value, _, _ in self._values(callee, depth):
            if value is None:
                continue
            is_d, s_on = self._tag_shell_enabled(value, depth + 1)
            if is_d:
                is_any = True
                shell_on = shell_on or s_on
        return is_any, shell_on

    def _tag_shell_enabled(self, callee, depth: int = 0) -> tuple[bool, bool]:
        """Return ``(is_execa_dollar, shell_enabled)`` for a template tag."""
        if depth > 16:
            self.complete = False
            return False, False
        callee = _unwrap(callee)
        if callee is None:
            return False, False
        if (_MOD_EXECA, "$") in self._extra_provider(callee, depth):
            return True, False
        if callee.type == "call_expression":
            return self._configured_tag_shell(callee, depth)
        if callee.type == "identifier":
            return self._bound_tag_shell(callee, depth)
        return False, False

    def _template_parts(self, template, shell_enabled: bool) -> list:
        """Extract command-injection-sensitive expressions from a ``template_string``."""
        substitutions: list[tuple[int, object]] = []
        tokens_before: list[list[str]] = []
        prefix_tokens: list[str] = []
        partial = ""

        for child in template.named_children:
            if child.type == "string_fragment":
                partial = _split_fragment(self._text(child), prefix_tokens, partial)
            elif child.type == "template_substitution":
                inner = next(
                    (c for c in child.named_children if c.type != "comment"), None
                )
                if inner is None:
                    continue
                substitutions.append((len(substitutions), inner))
                tokens_before.append(list(prefix_tokens))
                if not partial:
                    prefix_tokens.append("<expr>")
                else:
                    partial += "<expr>"

        return _select_template_sink_exprs(substitutions, tokens_before, shell_enabled)

    def _argv_parts(self, args: list) -> list:
        shell_text = self._text_of_enabled_shell(args)
        return shell_text or [args[0], *self._shell_script(args)]

    def _provider_command_parts(
        self, mod: str, exp: str, args: list
    ) -> tuple[str, str, list] | None:
        if mod == _MOD_EXECA:
            if exp in _EXECA_CMD_FUNCS:
                return (_MOD_EXECA, exp, [args[0]])
            if exp in _EXECA_ARGV_FUNCS or exp == _DEFAULT_EXPORT:
                method = _MOD_EXECA if exp == _DEFAULT_EXPORT else exp
                return (_MOD_EXECA, method, self._argv_parts(args))
        elif mod == _MOD_CROSS_SPAWN and exp in {_DEFAULT_EXPORT, "sync"}:
            method = "spawn" if exp == _DEFAULT_EXPORT else "spawn.sync"
            return (_MOD_CROSS_SPAWN, method, self._argv_parts(args))
        return None

    def _template_command_parts(self, call, template) -> tuple[str, str, list] | None:
        callee = _unwrap(call.child_by_field_name(_FIELD_FUNCTION))
        is_dollar, shell_on = self._tag_shell_enabled(callee)
        parts = self._template_parts(template, shell_on) if is_dollar else []
        return (_MOD_EXECA, "$", parts) if parts else None

    def extra_command_parts(self, call) -> tuple[str, str, list] | None:
        """Return ``(provider_label, method, parts)`` if ``call`` invokes
        ``execa`` or ``cross-spawn`` in a sink-relevant way."""
        if not self.collection_complete:
            return None
        self.budget = _QUERY_LIMIT

        template = next(
            (c for c in call.named_children if c.type == "template_string"), None
        )
        if template is not None:
            return self._template_command_parts(call, template)

        callee = _unwrap(call.child_by_field_name(_FIELD_FUNCTION))
        args = self._args(call.child_by_field_name(_FIELD_ARGUMENTS))
        if not args or callee is None:
            return None
        for mod, exp in sorted(self._extra_provider(callee)):
            matched = self._provider_command_parts(mod, exp, args)
            if matched is not None:
                return matched
        return None


def _has_script_flag(tokens: list[str]) -> bool:
    for tok in tokens:
        if tok == "<expr>":
            continue
        if not tok.startswith(("-", "/")):
            return False
        if tok.lower() in _SCRIPT_FLAGS or _POSIX_SCRIPT_FLAG.fullmatch(tok):
            return True
    return False
