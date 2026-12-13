"""Decide whether request data can change what an operating system command runs.

``new ProcessBuilder("ls", x)`` hands ``x`` to ``ls`` as one argument. It is
dangerous if the request picks the program, or if the program is one that runs
its arguments: a shell, an interpreter or something like ``xargs``.
"""

from __future__ import annotations

import re

from .constant_collections import is_never_reassigned
from .text_kinds import COMMAND, PLAIN_WORD

_SHELLS = frozenset({"ash", "bash", "csh", "dash", "fish", "ksh", "sh", "tcsh", "zsh"})
_INTERPRETERS = frozenset(
    "awk gawk groovy jshell lua mawk node osascript perl php python ruby sed".split()
)
# They read all of their arguments as one command, or as a command somewhere else.
_RUNNERS = frozenset(
    "cmd eval parallel powershell pwsh runuser ssh su watch wsl xargs".split()
)
# What follows them is a command itself.
_PROGRAM_OPTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_PREFIXES = frozenset(
    "busybox command doas env exec nice nohup setsid sudo time timeout".split()
)
_LAUNCHERS = _SHELLS | _INTERPRETERS | _RUNNERS | _PREFIXES
_LIST_FACTORIES = {("Arrays", "asList"), ("List", "of")}
_LIST_TYPES = frozenset({"ArrayList", "LinkedList"})
_READING_CALLS = frozenset({"debug", "exec", "command", "info", "join", "println"})

_CODE_FLAG = re.compile(r"-\w*[ceErpC]|--(command|eval|exec|print)")
_SEPARATOR = re.compile(r"[;&|\n`(){}<>$]")
# Stands for text of the program that is not known.
_UNKNOWN = "\0"


def program_name(text: str) -> str:
    """``python`` for ``/usr/bin/python3.11`` and ``cmd`` for ``CMD.EXE``"""
    name = re.split(r"[/\\]", text.strip())[-1].lower().removesuffix(".exe")
    # Windows hands such a file to cmd.exe.
    if name.endswith((".bat", ".cmd")):
        return "cmd"
    return re.sub(r"[\d.]+$", "", name)


class Commands:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def is_open_exec(self, args: list, state) -> bool:
        """``runtime.exec(command, environment, folder)``"""
        if not self._analyzer._args_tainted(args, state):
            return False
        command, *rest = args
        if self._analyzer._args_tainted(rest, state):
            return True
        elements = self._elements(command)
        if elements:
            return self._is_open(elements, state)
        return not self.is_safe_text(command, state)

    def is_open_builder(self, args: list, state) -> bool:
        """``new ProcessBuilder(...)`` and ``builder.command(...)``"""
        if not self._analyzer._args_tainted(args, state):
            return False
        elements = args if len(args) > 1 else self._elements(args[0])
        return not elements or self._is_open(elements, state)

    def is_safe_text(self, node, state) -> bool:
        """A command in which a request only picks plain words, each as an
        argument: ``"ls /data/" + x``."""
        analyzer = self._analyzer
        node = analyzer._strip_parentheses(node)
        if node.type == "identifier":
            return analyzer._text(node) in state.command_vars
        if node.type != "binary_expression":
            return COMMAND in analyzer._result_marks(node, state)
        before = ""
        for part in analyzer._concat_operands(node):
            if not analyzer._expr_facts(part, state).tainted:
                before += self._constant(part, state) or _UNKNOWN
            elif _takes_argument(before) and analyzer.limited.is_plain_word(
                part, state
            ):
                before += PLAIN_WORD
            else:
                return False
        return True

    def _is_open(self, elements: list, state) -> bool:
        program, *rest = elements
        text = self._constant(program, state)
        if text is None:
            is_open = self._analyzer._expr_facts(program, state).tainted
            return is_open or not self._analyzer.follows_parameter
        name = program_name(text)
        if name in _PREFIXES:
            return self._is_open_after_prefix(rest, state)
        if name in _SHELLS or name in _INTERPRETERS:
            return self._picks_code(rest, state, is_shell=name in _SHELLS)
        if name in _RUNNERS:
            return not all(self._is_harmless(element, state) for element in rest)
        return self._starts_shell(rest, state) or self._runs_argument(rest, state)

    def _runs_argument(self, elements: list, state) -> bool:
        """``find . -exec x``"""
        tainted = [self._analyzer._expr_facts(node, state).tainted for node in elements]
        return any(
            is_tainted and self._constant(option, state) in _PROGRAM_OPTIONS
            for option, is_tainted in zip(elements, tainted[1:])
        )

    def _is_open_after_prefix(self, elements: list, state) -> bool:
        """``sudo ls x``. An option or ``A=b`` hides where the program is."""
        first = self._constant(elements[0], state) if elements else None
        if first is None or re.match(r"-|\w+=", first):
            return True
        return self._is_open(elements, state)

    def _starts_shell(self, elements: list, state) -> bool:
        """``docker exec web sh -c x``"""
        for index, element in enumerate(elements):
            text = self._constant(element, state)
            if text is not None and program_name(text) in _SHELLS:
                return self._is_open(elements[index:], state)
        return False

    def _picks_code(self, elements: list, state, *, is_shell: bool) -> bool:
        """Whether one of the arguments that a request picks is code or the name
        of a script. What follows a script is data for it."""
        before = ""
        has_script = False
        for element in elements:
            text = self._constant(element, state)
            is_code = not has_script or _CODE_FLAG.fullmatch(before)
            if text is None and is_code:
                is_safe = is_shell and self._is_harmless(element, state)
                if not is_safe and self._analyzer._expr_facts(element, state).tainted:
                    return True
            before = text or ""
            has_script = has_script or not before.startswith("-")
        return False

    def _is_harmless(self, element, state) -> bool:
        is_tainted = self._analyzer._expr_facts(element, state).tainted
        return not is_tainted or self.is_safe_text(element, state)

    def _constant(self, node, state) -> str | None:
        """The text of ``node`` if it is the same one in every run."""
        analyzer = self._analyzer
        if node.type == "method_invocation" or not analyzer.values.is_constant(node):
            return None
        return analyzer._crypto_algorithm(node, state)

    def _elements(self, node) -> list:
        """The program and its arguments, if all of the code that puts them
        together is known."""
        analyzer = self._analyzer
        node = analyzer._strip_parentheses(node)
        if node.type == "identifier":
            return self._elements_of(analyzer.values.bindings.binding(node))
        if node.type == "array_creation_expression":
            node = node.child_by_field_name("value")
        if node is not None and node.type == "array_initializer":
            return node.named_children
        if node is not None and node.type == "method_invocation":
            owner = analyzer.values.types.static_owner(node)
            if (owner, analyzer._call_name(node)) in _LIST_FACTORIES:
                return analyzer._call_args(node)
        return []

    def _elements_of(self, binding) -> list:
        """The same for a local variable that always holds the same object."""
        analyzer = self._analyzer
        bindings = analyzer.values.bindings
        if binding is None or not self._keeps_its_object(binding):
            return []
        mentions = sorted(
            bindings.mentions(binding), key=lambda mention: mention.node.start_byte
        )
        added = [self._added(mention) for mention in mentions]
        if None in added:
            return []
        if analyzer._object_creation_type(binding.value) not in _LIST_TYPES:
            return [] if any(added) else self._elements(binding.value)
        is_empty = not analyzer._object_creation_args(binding.value)
        # The first call has to run in any case, or another one adds the program.
        return sum(added, []) if is_empty and self._runs_first(added, binding) else []

    def _keeps_its_object(self, binding) -> bool:
        if binding.is_field or binding.value is None:
            return False
        bindings = self._analyzer.values.bindings
        return is_never_reassigned(self._analyzer, bindings, binding)

    def _added(self, mention) -> list | None:
        """What this use of a list adds to it. ``None`` if that is not known."""
        analyzer = self._analyzer
        parent = mention.parent
        if parent.type == "argument_list":
            parent = parent.parent
            is_builder = analyzer._object_creation_type(parent) == "ProcessBuilder"
            reads = is_builder or analyzer._call_name(parent) in _READING_CALLS
            return [] if reads else None
        if parent.type != "method_invocation" or analyzer._call_name(parent) != "add":
            return None
        args = analyzer._call_args(parent)
        return args if len(args) == 1 else None

    def _runs_first(self, added: list, binding) -> bool:
        first = next((args[0] for args in added if args), None)
        if first is None:
            return False
        statement = first.parent.parent.parent
        return (
            statement.type == "expression_statement"
            and statement.parent.id == binding.declaration.parent.id
        )


def _takes_argument(before: str) -> bool:
    """Whether a word after the command ``before`` is, or is the end of, an
    argument. A word that starts with a dash would be an option."""
    command = _SEPARATOR.split(before.replace("'", "").replace('"', ""))[-1]
    words = command.split()
    if not words or _UNKNOWN in words[0] or "=" in words[0]:
        return False
    if any(program_name(word) in _LAUNCHERS for word in words):
        return False
    if command[-1].isspace():
        return True
    is_option = words[-1].startswith("-") and "=" not in words[-1]
    return len(words) > 1 and not is_option
