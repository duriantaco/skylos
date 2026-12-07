"""Predictable paths in the shared temporary directory (SKY-D348, TS/JS).

The JS/TS counterpart of the Python check. The path starts at ``os.tmpdir()``
(or ``tmpdir`` imported from ``os``/``node:os``) and every part after it is
fixed: a string or number literal, a name bound once to a fixed value (a
module constant), ``process.pid`` or ``path.sep``, combined with
``path.join``/``path.resolve``, ``+`` or a template literal. An ``a || b``,
``a ?? b`` or ``c ? a : b`` path counts when one of its choices is such a
path, as in Python. Reported when that path is

* written: ``writeFile``/``writeFileSync``/``appendFile``/``appendFileSync``/
  ``createWriteStream`` from ``fs``, ``fs/promises``, ``fs.promises``,
  ``graceful-fs`` or ``fs-extra`` without an exclusive ``x`` flag, or
  ``open``/``openSync`` with a literal write flag;
* created as a directory that may already exist: ``mkdir``/``mkdirSync`` with
  a literal ``recursive: true``.

On a shared ``/tmp`` another local user can create that path, or a symlink
there, before the program runs. A function parameter, an ``mkdtemp``,
``randomUUID`` or ``randomBytes`` part, or any value that is not proven fixed
keeps the path silent, as do reads, options that cannot be read, the temp
root itself and test files.
"""

from __future__ import annotations

from skylos.visitors.languages.typescript.js_module_names import (
    JsModuleNames,
    call_arguments,
    unwrap,
)

_OS_MODULES = frozenset({"os", "node:os"})
_PATH_MODULES = frozenset({"path", "node:path"})
_FS_MODULES = frozenset({"fs", "node:fs", "graceful-fs", "fs-extra"})
_FS_PROMISE_MODULES = frozenset({"fs/promises", "node:fs/promises"})
_WRITE_OPTIONS = {
    "writeFile": (2, "flag"),
    "writeFileSync": (2, "flag"),
    "appendFile": (2, "flag"),
    "appendFileSync": (2, "flag"),
    "createWriteStream": (1, "flags"),
}
_OPEN_FUNCS = frozenset({"open", "openSync"})
_FS_FUNCS = frozenset(_WRITE_OPTIONS) | _OPEN_FUNCS | {"mkdir", "mkdirSync"}
_PROMISE_FUNCS = frozenset({"writeFile", "appendFile", "open", "mkdir"})
_NAMESPACE_FUNCS = {"fs": _FS_FUNCS, "promises": _PROMISE_FUNCS}
_CALLBACKS = frozenset({"arrow_function", "function_expression", "function"})
_MAX_DEPTH = 12
_PID = "0"

_WRITE_MESSAGE = (
    "A file at a predictable path in the shared temp directory (os.tmpdir()) "
    "is written without an exclusive flag; another local user can create it, "
    "or a symlink there, first. Write inside a directory from fs.mkdtemp(), "
    "or open the file with flag 'wx'."
)
_MKDIR_MESSAGE = (
    "A predictable directory in the shared temp directory (os.tmpdir()) is "
    "created with recursive: true, which accepts a directory or symlink "
    "another local user made first. Create a private one with fs.mkdtemp()."
)


def _fixed_relative(value: str | None) -> bool:
    """A fixed name below a directory: not absolute, no ``..`` and not only
    ``.`` or empty segments."""
    if value is None or value.startswith(("/", "\\")):
        return False
    segments = value.replace("\\", "/").split("/")
    return ".." not in segments and any(s not in {"", "."} for s in segments)


def _writes(flags: str) -> bool:
    return "x" not in flags and any(mark in flags for mark in "wa+")


def _module_namespace(bound) -> str | None:
    """``fs`` or ``promises`` for a binding to the fs module or its promise API."""
    if bound is None:
        return None
    module, member = bound
    if module in _FS_MODULES and member == "*":
        return "fs"
    if (module in _FS_PROMISE_MODULES and member == "*") or (
        module in _FS_MODULES and member == "promises"
    ):
        return "promises"
    return None


def _imported_fs_function(bound) -> str | None:
    """``writeFileSync`` from ``import { writeFileSync } from 'fs'``."""
    if bound is None:
        return None
    module, name = bound
    if module in _FS_MODULES and name in _FS_FUNCS:
        return name
    if module in _FS_PROMISE_MODULES and name in _PROMISE_FUNCS:
        return name
    return None


class _TempPaths:
    """Paths below ``os.tmpdir()`` whose every part is fixed."""

    def __init__(self, names: JsModuleNames):
        self.names = names

    def fixed(self, node, depth: int = 0) -> str | None:
        """The text of a value proven fixed, or None."""
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return None
        kind = node.type
        if kind == "string":
            return self.names.string(node)
        if kind == "number":
            return self.names.text(node)
        if kind == "template_string":
            return self._template_text(node.named_children, depth)
        if kind == "binary_expression":
            return self._sum_text(node, depth)
        if kind == "identifier":
            return self.fixed(self.names.bound_value(node), depth + 1)
        if kind == "member_expression":
            return self._fixed_member(node)
        return None

    def _fixed_member(self, node) -> str | None:
        obj = unwrap(node.child_by_field_name("object"))
        prop = node.child_by_field_name("property")
        if obj is None or prop is None or obj.type != "identifier":
            return None
        name = self.names.text(prop)
        if (
            name == "pid"
            and self.names.text(obj) == "process"
            and self.names.is_global("process")
        ):
            return _PID
        if name == "sep" and self.names.module_object(obj, _PATH_MODULES):
            return "/"
        return None

    def _operator(self, node) -> str:
        operator = node.child_by_field_name("operator")
        return "" if operator is None else self.names.text(operator)

    def _sum_text(self, node, depth: int) -> str | None:
        if self._operator(node) != "+":
            return None
        left = self.fixed(node.child_by_field_name("left"), depth + 1)
        right = self.fixed(node.child_by_field_name("right"), depth + 1)
        if left is None or right is None:
            return None
        return left + right

    def _template_text(self, children, depth: int) -> str | None:
        parts = []
        for child in children:
            if child.type == "string_fragment":
                parts.append(self.names.text(child))
            elif child.type == "template_substitution":
                inner = next(iter(child.named_children), None)
                value = self.fixed(inner, depth + 1)
                if value is None:
                    return None
                parts.append(value)
            elif child.type != "comment":
                return None
        return "".join(parts)

    def temp_root(self, node, depth: int = 0) -> bool:
        """``os.tmpdir()`` itself, shared by every local user."""
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return False
        if node.type == "identifier":
            return self.temp_root(self.names.bound_value(node), depth + 1)
        return (
            node.type == "call_expression"
            and not call_arguments(node)
            and self.names.module_function(
                node.child_by_field_name("function"), _OS_MODULES, "tmpdir"
            )
        )

    def _below(self, head, depth: int) -> bool:
        return self.temp_root(head, depth + 1) or self.temp_path(head, depth + 1)

    def _choices(self, node) -> tuple:
        """The values an ``a || b``, ``a ?? b`` or ``c ? a : b`` can take."""
        if node.type == "ternary_expression":
            fields = ("consequence", "alternative")
        elif node.type == "binary_expression" and self._operator(node) in {"||", "??"}:
            fields = ("left", "right")
        else:
            return ()
        return tuple(node.child_by_field_name(field) for field in fields)

    def temp_path(self, node, depth: int = 0) -> bool:
        """A fixed, guessable location below ``os.tmpdir()``."""
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return False
        choices = self._choices(node)
        if choices:
            return any(self.temp_path(choice, depth + 1) for choice in choices)
        kind = node.type
        if kind == "identifier":
            return self.temp_path(self.names.bound_value(node), depth + 1)
        if kind == "call_expression":
            return self._joined(node, depth)
        if kind == "template_string":
            return self._template_path(node, depth)
        return kind == "binary_expression" and self._concatenated(node, depth)

    def _joined(self, call, depth: int) -> bool:
        callee = call.child_by_field_name("function")
        if not (
            self.names.module_function(callee, _PATH_MODULES, "join")
            or self.names.module_function(callee, _PATH_MODULES, "resolve")
        ):
            return False
        args = call_arguments(call)
        if len(args) < 2 or any(arg.type == "spread_element" for arg in args):
            return False
        return all(
            _fixed_relative(self.fixed(arg, depth + 1)) for arg in args[1:]
        ) and self._below(args[0], depth)

    def _template_path(self, node, depth: int) -> bool:
        children = [c for c in node.named_children if c.type != "comment"]
        if len(children) < 2 or children[0].type != "template_substitution":
            return False
        head = next(iter(children[0].named_children), None)
        return self._tail_below(head, self._template_text(children[1:], depth), depth)

    def _concatenated(self, node, depth: int) -> bool:
        operands = []
        current = node
        while current.type == "binary_expression" and self._operator(current) == "+":
            operands.append(current.child_by_field_name("right"))
            current = unwrap(current.child_by_field_name("left"))
            if current is None:
                return False
        tail = [self.fixed(part, depth + 1) for part in reversed(operands)]
        if not operands or any(part is None for part in tail):
            return False
        return self._tail_below(current, "".join(tail), depth)

    def _tail_below(self, head, tail: str | None, depth: int) -> bool:
        return (
            tail is not None
            and tail.startswith("/")
            and _fixed_relative(tail.lstrip("/"))
            and self._below(head, depth)
        )


class _FsCalls:
    """``fs`` calls that write a file or create a directory."""

    def __init__(self, names: JsModuleNames):
        self.names = names

    def function(self, callee) -> str | None:
        """The ``fs`` function a callee names, or None."""
        callee = unwrap(callee)
        if callee is None:
            return None
        if callee.type == "identifier":
            return _imported_fs_function(self.names.module_member(callee))
        if callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        name = self.names.text(prop) if prop is not None else ""
        namespace = self._namespace(callee.child_by_field_name("object"))
        return name if name in _NAMESPACE_FUNCS.get(namespace, ()) else None

    def _namespace(self, node) -> str | None:
        node = unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            return _module_namespace(self.names.module_member(node))
        if node.type != "member_expression":
            return None
        prop = node.child_by_field_name("property")
        if (
            prop is not None
            and self.names.text(prop) == "promises"
            and self._namespace(node.child_by_field_name("object")) == "fs"
        ):
            return "promises"
        return None

    def _option(self, options, key: str):
        """``(found, value)`` for a key of an object literal, or None when the
        object cannot be read (spread, computed or method members)."""
        found = None
        for member in options.named_children:
            if member.type == "comment":
                continue
            if member.type != "pair":
                return None
            name = member.child_by_field_name("key")
            if name is None or name.type not in {"property_identifier", "string"}:
                return None
            label = (
                self.names.string(name) if name.type == "string" else self.names.text(name)
            )
            if label == key:
                found = member.child_by_field_name("value")
        return (found is not None, found)

    def _write_follows_planted_path(self, options, key: str) -> bool | None:
        """True for a write that opens an existing path, False for an
        exclusive one, None when the options cannot be read."""
        options = unwrap(options)
        if options is None or options.type in {"string", "null"} | _CALLBACKS:
            return True
        if options.type != "object":
            return None
        read = self._option(options, key)
        if read is None:
            return None
        found, value = read
        if not found:
            return True
        flags = self.names.string(value)
        return None if flags is None else "x" not in flags

    def _recursive_mkdir(self, args) -> bool:
        options = unwrap(args[1]) if len(args) > 1 else None
        if options is None or options.type != "object":
            return False
        read = self._option(options, "recursive")
        if read is None or not read[0]:
            return False
        value = unwrap(read[1])
        return value is not None and value.type == "true"

    def _unsafe_write(self, args, name: str) -> bool:
        index, key = _WRITE_OPTIONS[name]
        options = args[index] if len(args) > index else None
        return bool(self._write_follows_planted_path(options, key))

    def unsafe_use(self, args, name: str) -> str | None:
        """The message when a call with these arguments writes or creates its
        first argument without excluding an existing path, else None."""
        if name in _WRITE_OPTIONS:
            return _WRITE_MESSAGE if self._unsafe_write(args, name) else None
        if name in _OPEN_FUNCS:
            flags = self.names.string(args[1]) if len(args) > 1 else None
            return _WRITE_MESSAGE if flags is not None and _writes(flags) else None
        return _MKDIR_MESSAGE if self._recursive_mkdir(args) else None


def _call_message(node, fs_calls: _FsCalls, paths: _TempPaths) -> str | None:
    name = fs_calls.function(node.child_by_field_name("function"))
    if name is None:
        return None
    args = call_arguments(node)
    if not args or not paths.temp_path(args[0]):
        return None
    return fs_calls.unsafe_use(args, name)


def check_temp_paths(root_node, source: bytes, file_path: str, bindings) -> list[dict]:
    """SKY-D348 findings for one non-test TS/JS file; ``bindings`` is the
    file's ``_JsBindings``."""
    names = JsModuleNames(source, bindings)
    fs_calls = _FsCalls(names)
    paths = _TempPaths(names)
    findings = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        if node.type != "call_expression":
            continue
        message = _call_message(node, fs_calls, paths)
        if message is None:
            continue
        findings.append(
            {
                "rule_id": "SKY-D348",
                "severity": "HIGH",
                "message": message,
                "file": str(file_path),
                "line": node.start_point[0] + 1,
                "col": node.start_point[1],
            }
        )
    findings.sort(key=lambda f: (f["line"], f["col"]))
    return findings
