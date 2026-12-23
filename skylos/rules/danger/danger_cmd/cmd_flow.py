from __future__ import annotations
import ast
import re
import shlex
import sys
from skylos.rules.danger.project_source import project_source_snapshot
from skylos.rules.danger.import_proof import _effects
from skylos.rules.danger.taint import TaintVisitor, CMD_SANITIZERS
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex
from skylos.rules.danger.callable_bindings import callable_names


# The bounded whole-command proof must remain valid under another neutral
# prefix. A literal program suffix that could become a code interpreter or a
# shell wrapper cannot provide that guarantee. This narrows a safety proof;
# it is not an independent interpreter detector.
_CODE_COMMANDS = frozenset(
    {
        "eval", "exec", "source", "sh", "bash", "dash", "ash", "ksh", "zsh",
        "csh", "tcsh", "fish", "python", "python2", "python3", "pypy", "pypy3",
        "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "awk",
        "gawk", "mawk", "nawk", "sed", "tclsh", "wish", "pwsh", "powershell",
        "osascript", "R", "Rscript", "env", "sudo", "doas", "command", "builtin",
        "busybox", "timeout", "nice", "nohup", "setsid", "chroot", "xargs", "find",
    }
)  # fmt: skip


def _qualified_name(node):
    func = node.func
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value

    if isinstance(func, ast.Name):
        parts.append(func.id)
        parts.reverse()
        return ".".join(parts)

    return None


SHELL_STRING_CALLS = {
    "os.system": "os.system",
    "os.popen": "os.popen",
    "subprocess.getoutput": "subprocess.getoutput",
    "subprocess.getstatusoutput": "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell": "asyncio.create_subprocess_shell",
    "asyncio.subprocess.create_subprocess_shell": "asyncio.create_subprocess_shell",
}

_EXEC_PROGRAM_POSITIONS = {
    **{
        f"os.{name}": 0
        for name in (
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
            "posix_spawn",
            "posix_spawnp",
        )
    },
    **{
        f"os.{name}": 1
        for name in (
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
        )
    },
}

_ARGV_LIST_CALLS = frozenset(
    {
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.posix_spawn",
        "os.posix_spawnp",
    }
)

_SHELL_PROGRAMS = frozenset({"sh", "bash", "dash", "ksh", "zsh", "ash", "csh", "tcsh"})
_WIN_CMD_PROGRAMS = frozenset({"cmd", "cmd.exe"})
_POWERSHELL_PROGRAMS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_PATH_SEP_RE = re.compile(r"[/\\]")
_OPERATOR_ENV_SOURCES = ("`os.environ", "`os.getenv")

_FALSY_SHELL_VALUES = (False, None, 0)


def _module_import_aliases(tree) -> dict[str, str]:
    """Local names bound by imports anywhere in the module. A name that is
    also bound another way, or imported from two places, is left out."""
    aliases: dict[str, str | None] = {}
    if tree is None:
        return {}

    def bind(name, target):
        if name in aliases and aliases[name] != target:
            aliases[name] = None
        else:
            aliases[name] = target

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    bind(alias.asname, alias.name)
                else:
                    top = alias.name.split(".", 1)[0]
                    bind(top, top)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    bind(alias.asname or alias.name, f"{node.module}.{alias.name}")
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in aliases:
                aliases[node.name] = None
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            if node.id in aliases:
                aliases[node.id] = None
        elif isinstance(node, ast.arg) and node.arg in aliases:
            aliases[node.arg] = None
    return {name: target for name, target in aliases.items() if target}


def _constant_text(node) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _shell_program_kind(node) -> str | None:
    text = _constant_text(node)
    if text is None:
        return None
    base = _PATH_SEP_RE.split(text)[-1].lower()
    if base in _SHELL_PROGRAMS:
        return "posix"
    if base in _WIN_CMD_PROGRAMS:
        return "cmd"
    if base in _POWERSHELL_PROGRAMS:
        return "powershell"
    return None


def _is_shell_script_flag(kind: str, node: ast.AST) -> bool:
    text = _constant_text(node)
    if text is None:
        return False
    if kind == "posix":
        return text == "-c"
    lower = text.lower()
    if kind == "cmd":
        return lower == "/c"
    if kind == "powershell":
        return lower in {"-c", "-command"}
    return False


def _flatten_add_terms(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add_terms(node.left) + _flatten_add_terms(node.right)
    return [node]


def _shell_may_be_enabled(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg != "shell":
            continue
        if isinstance(kw.value, ast.Constant):
            return kw.value.value not in _FALSY_SHELL_VALUES
        return True
    return False


def _shell_is_literal_true(node: ast.Call) -> bool:
    return any(
        kw.arg == "shell"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in node.keywords
    )


def _command_argument(node: ast.Call, keywords=("args", "cmd", "command")):
    if node.args:
        return node.args[0]
    for kw in node.keywords:
        if kw.arg in keywords:
            return kw.value
    return None


_NO_REF_RETURN_NODES = (
    ast.Constant,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.UnaryOp,
)
_PROJECT_FACTORIES_CACHE: dict[int, tuple[object, frozenset[str], tuple]] = {}
_ROOT_MODULES_CACHE: dict[str, tuple[frozenset[str], bool]] = {}


def _scan_root_entries(base):
    import os

    names = set()
    has_root_init = False
    with os.scandir(base) as entries:
        for entry in entries:
            name = entry.name
            if name == "__init__.py":
                has_root_init = True
            elif name.endswith(".py"):
                names.add(name[:-3])
            elif entry.is_dir(follow_symlinks=False):
                names.add(name)
    return frozenset(names), has_root_init


def _root_module_entries(root) -> tuple[frozenset[str], bool]:
    key = str(root)
    cached = _ROOT_MODULES_CACHE.get(key)
    if cached is not None:
        return cached
    from pathlib import Path

    try:
        result = _scan_root_entries(Path(root))
    except OSError:
        return frozenset(), True
    if len(_ROOT_MODULES_CACHE) >= 64:
        _ROOT_MODULES_CACHE.clear()
    _ROOT_MODULES_CACHE[key] = result
    return result


def _candidate_may_match_project(root, imported, resolved_objects) -> bool:
    top_names, has_root_init = _root_module_entries(root)
    candidates = []
    if imported:
        candidates.append(imported)
    for ref in resolved_objects:
        if not ref.startswith("@"):
            candidates.append(ref)
    for name in candidates:
        head, sep, _ = name.partition(".")
        if not sep:
            if has_root_init or head in top_names:
                return True
        elif head in top_names:
            return True
    return False


def _return_facts(imports, function):
    facts = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Return):
            continue
        called = None
        target = node.value
        if isinstance(node.value, ast.Call):
            called = _qualified_name(node.value)
            target = node.value.func
        resolved = None
        if called:
            resolved = imports.resolved_import(function, called)
        if target is None or isinstance(target, _NO_REF_RETURN_NODES):
            refs = frozenset()
        else:
            refs = frozenset(_effects(imports.module).refs(target))
        facts.append((called, resolved, refs))
    return tuple(facts)


def _helper_returns_factory(returns, factories) -> bool:
    return any(
        resolved in factories
        or refs & factories
        or called == "type"
        or resolved == "types.new_class"
        for called, resolved, refs in returns
    )


def _propagate_factories(factories, helpers):
    for _ in range(32):
        before = len(factories)
        for name, identity, returns in helpers:
            if _helper_returns_factory(returns, factories):
                factories.add(name)
                factories.add(f"@function:{identity}")
        if len(factories) == before:
            break
    return factories


def _cached_project_factories(root, trees):
    cache_key = id(trees)
    cached = _PROJECT_FACTORIES_CACHE.get(cache_key)
    if cached is not None and cached[0] is trees:
        return cached[1], cached[2]
    from pathlib import Path

    base = Path(root)
    factories = set()
    helpers = []
    for path, parsed in trees.items():
        name_parts = list(Path(path).relative_to(base).with_suffix("").parts)
        if name_parts and name_parts[-1] == "__init__":
            name_parts.pop()
        module = ".".join(name_parts)
        prefix = f"{module}." if module else ""
        classes, functions = _module_factory_facts(parsed)
        for name, identity in classes:
            factories.add(prefix + name)
            factories.add(f"@class:{identity}")
        for name, identity, returns in functions:
            helpers.append((prefix + name, identity, returns))
    _propagate_factories(factories, helpers)
    frozen = frozenset(factories)
    helper_tuple = tuple(helpers)
    if len(_PROJECT_FACTORIES_CACHE) >= 8:
        _PROJECT_FACTORIES_CACHE.clear()
    _PROJECT_FACTORIES_CACHE[cache_key] = (trees, frozen, helper_tuple)
    return frozen, helper_tuple


def _module_factory_facts(parsed):
    """Class and helper-return facts of one module, computed once per parsed tree.

    The facts depend only on that module's source, so every file scanned in
    the same process reuses them instead of re-deriving the whole project.
    """
    cached = getattr(parsed, "_skylos_cmd_factory_facts", None)
    if cached is not None:
        return cached
    imports = UntrustedSourceIndex(parsed)
    classes = []
    functions = []
    for node in ast.walk(parsed):
        if isinstance(node, ast.ClassDef):
            classes.append((node.name, id(node)))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append((node.name, id(node), _return_facts(imports, node)))
    facts = (tuple(classes), tuple(functions))
    parsed._skylos_cmd_factory_facts = facts
    return facts


class _CmdFlowChecker(TaintVisitor):
    cfg_sink_mask = 2  # TAINT_CMD
    resolve_sanitizer_imports = True
    OS_SYSTEM = "os.system"
    SUBPROC_PREFIX = "subprocess."

    def __init__(self, file_path, findings, sanitizers=None, tree=None):
        super().__init__(file_path, findings, sanitizers=sanitizers)
        self.import_aliases = _module_import_aliases(tree)
        self._shell_values = [{}]
        self._fixed_argv_vars: list[dict[str, bool]] = [{}]
        self._shell_prefix_vars: list[dict[str, bool]] = [{}]
        self._shlex_split_vars: list[dict[str, bool]] = [{}]

    def _resolved_name(self, node: ast.Call) -> str | None:
        qn = _qualified_name(node)
        if not qn:
            return None
        imported = self.untrusted_sources.resolved_import(self._current_function(), qn)
        if imported:
            return imported
        head, separator, rest = qn.partition(".")
        target = self.import_aliases.get(head)
        if target is None:
            return qn
        if separator:
            return f"{target}.{rest}"
        return target

    def _report(self, node, message, with_symbol=True):
        finding = {
            "rule_id": "SKY-D212",
            "severity": "CRITICAL",
            "message": message,
            "file": str(self.file_path),
            "line": node.lineno,
            "col": node.col_offset,
        }
        if with_symbol:
            finding["symbol"] = self._current_symbol()
        self.findings.append(finding)

    def _shell_script_is_tainted(self, argv) -> bool:
        """``["sh", "-c", script]``, ``["cmd", "/c", script]``,
        ``["powershell", "-Command", script]``: the element after the flag is a
        shell script."""
        if not argv:
            return False
        kind = _shell_program_kind(argv[0])
        if kind is None:
            return False
        for index, element in enumerate(argv[1:-1], start=1):
            if _is_shell_script_flag(kind, element):
                return self._shell_is_tainted(argv[index + 1])
        return False

    def _exec_argv(self, node: ast.Call, name: str, position: int):
        if name in _ARGV_LIST_CALLS:
            if len(node.args) > position + 1:
                argv = node.args[position + 1]
                if isinstance(argv, (ast.List, ast.Tuple)):
                    return [node.args[position], *argv.elts[1:]]
            return None
        return [node.args[position], *node.args[position + 2 :]]

    def _check_exec_family(self, node: ast.Call, name: str) -> None:
        position = _EXEC_PROGRAM_POSITIONS.get(name)
        if position is None or len(node.args) <= position:
            return
        program = node.args[position]
        if self.is_tainted(program):
            self._report(
                node,
                f"Possible command injection ({name}): tainted program path.",
            )
            return
        argv = self._exec_argv(node, name, position)
        if argv and self._shell_script_is_tainted(argv):
            self._report(
                node,
                f"Possible command injection ({name}): tainted script passed to a shell with -c.",
            )

    def _check_pty_spawn(self, node: ast.Call) -> None:
        argv = _command_argument(node, ("argv",))
        if argv is None:
            return
        if isinstance(argv, (ast.List, ast.Tuple)):
            if not argv.elts:
                return
            if self.is_tainted(argv.elts[0]):
                self._report(
                    node, "Possible command injection (pty.spawn): tainted program."
                )
            elif self._shell_script_is_tainted(argv.elts):
                self._report(
                    node,
                    "Possible command injection (pty.spawn): tainted script passed to a shell with -c.",
                )
            return
        if self.is_tainted(argv):
            self._report(
                node, "Possible command injection (pty.spawn): tainted command."
            )

    def _is_shlex_split_call(self, node: ast.AST) -> ast.Call | None:
        if isinstance(node, ast.Call) and self._resolved_name(node) == "shlex.split":
            return node
        return None

    def _shlex_split_arg(self, call: ast.Call) -> ast.AST | None:
        if call.args:
            return call.args[0]
        for kw in call.keywords:
            if kw.arg == "s":
                return kw.value
        return None

    def _shlex_split_is_tainted(self, call: ast.Call, *, allow_quoted: bool) -> bool:
        arg = self._shlex_split_arg(call)
        if arg is None or self._cfg_expr_proven_safe(arg, universal_only=True):
            return False
        if (
            allow_quoted
            and isinstance(arg, ast.Call)
            and self._resolved_name(arg) == "shlex.quote"
        ):
            return False
        return self.is_tainted(arg)

    def _expr_is_tainted_argv0(self, expr: ast.AST) -> bool:
        if self._cfg_expr_proven_safe(expr, universal_only=True):
            return False
        return self.is_tainted(expr) and self._has_untrusted_source(expr)

    def _has_untrusted_source(self, expr: ast.AST) -> bool:
        if self.untrusted_sources is None:
            return False
        sources = self.untrusted_sources.for_function(
            self._current_function()
        ).sources_in(expr)
        return any(not s.startswith(_OPERATOR_ENV_SOURCES) for s in sources)

    def _term_has_shlex_split(self, term: ast.AST) -> bool:
        if self._is_shlex_split_call(term) is not None:
            return True
        if not isinstance(term, (ast.List, ast.Tuple)):
            return False
        return any(
            isinstance(elt, ast.Starred) and self._is_shlex_split_call(elt.value) is not None
            for elt in term.elts
        )

    def _is_shell_prefix_expr(self, node: ast.AST) -> bool:
        terms = _flatten_add_terms(node)
        if not terms:
            return False
        head = terms[0]
        if isinstance(head, ast.Name):
            return self._get_var_flag(self._shell_prefix_vars, head.id)
        if not isinstance(head, (ast.List, ast.Tuple)) or not head.elts:
            return False
        if isinstance(head.elts[0], ast.Starred):
            return False
        kind = _shell_program_kind(head.elts[0])
        if kind is None:
            return False
        all_elts: list[ast.AST] = []
        for term in terms:
            if isinstance(term, (ast.List, ast.Tuple)):
                all_elts.extend(term.elts)
        return any(_is_shell_script_flag(kind, elt) for elt in all_elts[1:])

    def _list_head_is_fixed_argv(
        self, head: ast.List | ast.Tuple, node: ast.AST
    ) -> bool:
        if not head.elts or isinstance(head.elts[0], ast.Starred):
            return False
        if self._is_shell_prefix_expr(node):
            return False
        if self._expr_is_tainted_argv0(head.elts[0]):
            return False
        return not self._shell_script_is_tainted(list(head.elts))

    def _is_fixed_argv_expr(self, node: ast.AST) -> bool:
        terms = _flatten_add_terms(node)
        if not terms:
            return False
        head = terms[0]
        if isinstance(head, ast.Name):
            head_ok = self._get_var_flag(self._fixed_argv_vars, head.id)
        elif isinstance(head, (ast.List, ast.Tuple)):
            head_ok = self._list_head_is_fixed_argv(head, node)
        else:
            head_ok = False
        if not head_ok:
            return False
        return not any(self._term_has_shlex_split(term) for term in terms)

    def _get_var_flag(self, stack: list[dict[str, bool]], name: str) -> bool:
        for frame in reversed(stack):
            if name in frame:
                return frame[name]
        return False

    def _check_starred_argv0(
        self, node: ast.Call, name: str, inner: ast.AST
    ) -> bool:
        split_call = self._is_shlex_split_call(inner)
        if split_call is not None:
            if self._shlex_split_is_tainted(split_call, allow_quoted=False):
                self._report(
                    node,
                    f"Possible command injection ({name}): tainted input passed through shlex.split().",
                )
                return True
            return False
        if isinstance(inner, (ast.List, ast.Tuple)):
            return self._check_argv_elements(node, name, list(inner.elts))
        if isinstance(inner, ast.Name):
            return bool(self._check_named_argv(node, name, inner))
        return False

    def _check_argv0_expr(self, node: ast.Call, name: str, first: ast.AST) -> bool:
        if isinstance(first, ast.Starred):
            return self._check_starred_argv0(node, name, first.value)
        if self._expr_is_tainted_argv0(first):
            self._report(
                node,
                f"Possible command injection ({name}): tainted executable passed as argv[0].",
            )
            return True
        return False

    def _check_starred_shlex_elts(
        self, node: ast.Call, name: str, elts: list[ast.AST], *, allow_quoted: bool
    ) -> bool:
        for elt in elts:
            if not isinstance(elt, ast.Starred):
                continue
            split_call = self._is_shlex_split_call(elt.value)
            if split_call is not None and self._shlex_split_is_tainted(
                split_call, allow_quoted=allow_quoted
            ):
                self._report(
                    node,
                    f"Possible command injection ({name}): tainted input passed through shlex.split().",
                )
                return True
        return False

    def _check_argv_elements(self, node: ast.Call, name: str, argv: list[ast.AST]) -> bool:
        if not argv:
            return False
        if self._check_argv0_expr(node, name, argv[0]):
            return True
        if self._shell_script_is_tainted(argv):
            self._report(
                node,
                f"Possible command injection ({name}): tainted script passed to a shell.",
            )
            return True
        return self._check_starred_shlex_elts(node, name, argv[1:], allow_quoted=True)

    def _check_binop_shlex_terms(
        self, node: ast.Call, name: str, terms: list[ast.AST], *, allow_quoted: bool
    ) -> bool:
        for term in terms:
            split_call = self._is_shlex_split_call(term)
            if split_call is not None and self._shlex_split_is_tainted(
                split_call, allow_quoted=allow_quoted
            ):
                self._report(
                    node,
                    f"Possible command injection ({name}): tainted input passed through shlex.split().",
                )
                return True
            if isinstance(term, (ast.List, ast.Tuple)) and self._check_starred_shlex_elts(
                node, name, list(term.elts), allow_quoted=allow_quoted
            ):
                return True
        return False

    @staticmethod
    def _list_term_has_fixed_head(term: ast.List | ast.Tuple) -> bool:
        return (
            bool(term.elts)
            and not isinstance(term.elts[0], ast.Starred)
            and bool(_constant_text(term.elts[0]))
        )

    @staticmethod
    def _is_formatted_string(expr: ast.AST) -> bool:
        if isinstance(expr, ast.JoinedStr):
            return True
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
        )

    def _check_list_headed_binop(
        self, node: ast.Call, name: str, head: ast.List | ast.Tuple, terms: list[ast.AST]
    ) -> bool:
        if all(isinstance(t, (ast.List, ast.Tuple)) for t in terms):
            combined = [elt for t in terms for elt in t.elts]
            return self._check_argv_elements(node, name, combined)
        if self._check_argv_elements(node, name, list(head.elts)):
            return True
        first_fixed = self._list_term_has_fixed_head(head)
        return self._check_binop_shlex_terms(
            node, name, terms[1:], allow_quoted=first_fixed
        )

    def _check_shell_prefix_binop(
        self, node: ast.Call, name: str, tail_terms: list[ast.AST]
    ) -> bool:
        for term in tail_terms:
            if self.is_tainted(term) and not self._cfg_expr_proven_safe(
                term, universal_only=True
            ):
                self._report(
                    node,
                    f"Possible command injection ({name}): tainted script passed to a shell.",
                )
                return True
        return self._check_binop_shlex_terms(node, name, tail_terms, allow_quoted=False)

    def _check_argv_binop(self, node: ast.Call, name: str, command: ast.BinOp) -> bool:
        terms = _flatten_add_terms(command)
        head = terms[0]
        if isinstance(head, ast.Name):
            if self._get_var_flag(self._shell_prefix_vars, head.id):
                return self._check_shell_prefix_binop(node, name, terms[1:])
            if self._get_var_flag(self._fixed_argv_vars, head.id):
                return self._check_binop_shlex_terms(
                    node, name, terms[1:], allow_quoted=True
                )
        if isinstance(head, (ast.List, ast.Tuple)):
            return self._check_list_headed_binop(node, name, head, terms)
        if self._check_binop_shlex_terms(node, name, terms, allow_quoted=False):
            return True
        if any(isinstance(t, (ast.List, ast.Tuple)) for t in terms):
            return self._check_argv0_expr(node, name, head)
        if self._expr_is_tainted_argv0(command):
            self._report(
                node, f"Possible command injection ({name}): tainted command string."
            )
            return True
        return False

    def _check_named_argv(
        self, node: ast.Call, name: str, command: ast.Name
    ) -> bool | None:
        if self._get_var_flag(self._shlex_split_vars, command.id):
            self._report(
                node,
                f"Possible command injection ({name}): tainted input passed through shlex.split().",
            )
            return True
        if self._get_var_flag(self._fixed_argv_vars, command.id):
            return False
        if (
            self._get_var_flag(self._shell_prefix_vars, command.id)
            and not self._cfg_expr_proven_safe(command, universal_only=True)
            and self.is_tainted(command)
        ):
            self._report(
                node,
                f"Possible command injection ({name}): tainted script passed to a shell.",
            )
            return True
        return None

    def _check_nonliteral_argv(
        self, node: ast.Call, name: str, command: ast.AST
    ) -> bool:
        if isinstance(command, ast.Name):
            named_result = self._check_named_argv(node, name, command)
            if named_result is not None:
                return named_result
        if self._cfg_expr_proven_safe(command, universal_only=True):
            return False
        if not self.is_tainted(command):
            return False
        if self._is_formatted_string(command):
            self._report(
                node, f"Possible command injection ({name}): tainted command string."
            )
            return True
        if self._has_untrusted_source(command):
            self._report(
                node, f"Possible command injection ({name}): untrusted command variable."
            )
            return True
        return False

    def _check_argv_shell_script(self, node: ast.Call, name: str) -> bool:
        if name.startswith("asyncio.") and "create_subprocess_exec" in name:
            return self._check_argv_elements(node, name, list(node.args))
        command = _command_argument(node, ("args",))
        if command is None:
            return False
        if isinstance(command, (ast.List, ast.Tuple)):
            return self._check_argv_elements(node, name, list(command.elts))
        split_call = self._is_shlex_split_call(command)
        if split_call is not None:
            if self._shlex_split_is_tainted(split_call, allow_quoted=False):
                self._report(
                    node,
                    f"Possible command injection ({name}): tainted input passed through shlex.split().",
                )
                return True
            return False
        if isinstance(command, ast.BinOp) and isinstance(command.op, ast.Add):
            return self._check_argv_binop(node, name, command)
        return self._check_nonliteral_argv(node, name, command)

    def _push(self):
        super()._push()
        self._shell_values.append({})
        self._fixed_argv_vars.append({})
        self._shell_prefix_vars.append({})
        self._shlex_split_vars.append({})

    def _pop(self):
        self._shlex_split_vars.pop()
        self._shell_prefix_vars.pop()
        self._fixed_argv_vars.pop()
        self._shell_values.pop()
        super()._pop()

    def visit_Module(self, node):
        self.untrusted_sources = UntrustedSourceIndex(node, follow_local_calls=True)
        self._module_tree = node
        self._local_factories = None
        self._project_factories = None
        self.generic_visit(node)

    def is_tainted(self, node):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.is_tainted(item) for item in node.elts)
        return super().is_tainted(node)

    def _taint_params(self, fn):
        super()._taint_params(fn)
        for name, tainted in self.env_stack[-1].items():
            self._shell_values[-1][name] = [("tainted" if tainted else "unknown", None)]

    def _shell_parts(self, node):
        depth = getattr(self, "_parts_depth", 0)
        if depth >= 64:
            return [("tainted", None)]
        self._parts_depth = depth + 1
        try:
            return self._shell_parts_impl(node)
        except RecursionError:
            return [("tainted", None)]
        finally:
            self._parts_depth = depth

    def _has_protocol_object_arguments(self, call):
        return any(
            self._contains_kind(self._shell_parts(value), {"object"})
            for value in (*call.args, *(keyword.value for keyword in call.keywords))
        )

    def _shell_parts_impl(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [("text", node.value)]
        if isinstance(node, ast.Name):
            for values in reversed(self._shell_values):
                if node.id in values:
                    return values[node.id]
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
            if (
                isinstance(node.elts[0], ast.Constant)
                and isinstance(node.elts[0].value, str)
                and node.elts[0].value
            ):
                if any(
                    self._sensitive_parts(self._shell_parts(value))
                    for value in node.elts
                ):
                    return [("argv-fixed", None)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._shell_parts(node.left) + self._shell_parts(node.right)
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    if value.conversion != -1 or value.format_spec is not None:
                        parts.extend(self._unproved_parts(value.value))
                    else:
                        parts.extend(self._shell_parts(value.value))
                else:
                    parts.extend(self._shell_parts(value))
            return parts
        if isinstance(node, ast.Call) and self._is_sanitizer_call(node):
            name = self.untrusted_sources.resolved_import(
                self._current_function(), _qualified_name(node)
            )
            if self._has_protocol_object_arguments(node):
                return [("tainted", None)]
            if len(node.args) == 1 and not node.keywords:
                try:
                    value = ast.literal_eval(node.args[0])
                    if name == "shlex.quote" and isinstance(value, str):
                        return [("text", shlex.quote(value))]
                    if (
                        name == "shlex.join"
                        and isinstance(value, (list, tuple))
                        and all(isinstance(item, str) for item in value)
                    ):
                        return [("text", shlex.join(value))]
                except (ValueError, TypeError, RecursionError):
                    pass
            if any(
                self._sensitive_parts(self._shell_parts(arg)) for arg in node.args
            ) or any(
                self._sensitive_parts(self._shell_parts(kw.value))
                for kw in node.keywords
            ):
                if (
                    name == "shlex.join"
                    and node.args
                    and self._contains_kind(
                        self._shell_parts(node.args[0]), {"argv-fixed"}
                    )
                ):
                    return [("joined", None)]
                return [("quoted", None)]
            return [("unknown", None)]
        if isinstance(node, ast.Call):
            name = _qualified_name(node)
            imported = (
                self.untrusted_sources.resolved_import(self._current_function(), name)
                if name
                else None
            )
            arguments = [*node.args, *[kw.value for kw in node.keywords]]
            resolved_objects = _effects(self.untrusted_sources.module).refs(node.func)
            if (
                self._is_object_factory_call(imported, resolved_objects)
                or name == "type"
                or imported == "types.new_class"
                or self._contains_kind(self._shell_parts(node.func), {"object"})
                or any(
                    self._contains_kind(self._shell_parts(value), {"object"})
                    for value in arguments
                )
            ):
                return [("object", None)]
        return self._unproved_parts(node)

    def _unproved_parts(self, node):
        if self.is_tainted(node):
            return [("tainted", None)]
        # An unsupported formatting/call operation must not carry the quote
        # proof into a different context. Preserve the source, conservatively.
        children = []
        if isinstance(node, ast.Call):
            children = [*node.args, *[kw.value for kw in node.keywords]]
            if isinstance(node.func, ast.Attribute):
                children.append(node.func.value)
        elif isinstance(node, ast.BinOp):
            children = [node.left, node.right]
        elif isinstance(node, (ast.Subscript, ast.Attribute)):
            children = [node.value]
        if any(self._sensitive_parts(self._shell_parts(child)) for child in children):
            return [("tainted", None)]
        return [("unknown", None)]

    def _sensitive_parts(self, parts):
        return self._contains_kind(
            parts,
            {"quoted", "joined", "tainted", "object", "argv-fixed", "safe-command"},
        )

    def _contains_kind(self, parts, wanted):
        pending = [parts]
        seen = set()
        budget = 4096
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            for kind, value in current:
                budget -= 1
                if budget < 0:
                    return True
                if kind in wanted:
                    return True
                if kind == "choice":
                    pending.extend(value)
        return False

    def _bounded_parts(self, parts):
        pending = [(parts, 0)]
        seen = set()
        budget = 512
        while pending:
            current, depth = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            budget -= len(current)
            if depth > 24 or budget < 0:
                if self._neutral_command_proof(parts):
                    return [("safe-command", None)]
                return [
                    ("tainted" if self._sensitive_parts(parts) else "unknown", None)
                ]
            for kind, value in current:
                if kind == "choice":
                    pending.extend((alternative, depth + 1) for alternative in value)
        return parts

    @staticmethod
    def _neutral_text(value):
        return (
            bool(value)
            and value.isascii()
            and all(char.isalnum() or char == "_" for char in value)
        )

    def _simple_quoted_command(self, parts):
        prefix = []
        quoted = False
        for kind, value in parts:
            if kind == "quoted":
                quoted = True
            elif (
                kind == "text"
                and value.isascii()
                and all(char.isalnum() or char in "_./- \t" for char in value)
            ):
                if not quoted:
                    prefix.append(value)
            else:
                return False
        text = "".join(prefix)
        if not quoted or not text or text[0].isspace():
            return False
        words = text.split()
        if not words or (len(words) == 1 and not text[-1].isspace()):
            return False
        program = words[0].rsplit("/", 1)[-1].rstrip("0123456789.")
        if not program or any(word.endswith(program) for word in _CODE_COMMANDS):
            return False
        return not self._unsafe_shell_parts(parts)

    def _neutral_command_proof(self, parts):
        """A bounded proof for a complete command, never a reusable sanitizer.

        Shared branch tails are inspected once. Only neutral literal prefixes
        and suffixes preserve this whole-command proof. A new quote, separator,
        whitespace context, opaque operation or unquoted branch rejects it.
        """
        pending = [(parts, False)]
        results = {}
        visiting = set()
        budget = 512
        while pending:
            current, expanded = pending.pop()
            key = id(current)
            if key in results:
                continue
            if expanded:
                results[key] = all(results.get(id(value), False) for value in expanded)
                continue
            if key in visiting:
                return False
            visiting.add(key)
            budget -= len(current) + 1
            if budget < 0:
                return False
            structured = [
                (index, kind, value)
                for index, (kind, value) in enumerate(current)
                if kind in {"choice", "safe-command"}
            ]
            if not structured:
                results[key] = self._simple_quoted_command(current)
                continue
            if len(structured) != 1:
                results[key] = False
                continue
            index, kind, alternatives = structured[0]
            if any(
                other != "text" or not self._neutral_text(value)
                for offset, (other, value) in enumerate(current)
                if offset != index
            ):
                results[key] = False
                continue
            if kind == "safe-command":
                results[key] = True
                continue
            if not alternatives:
                results[key] = False
                continue
            pending.append((current, alternatives))
            pending.extend(
                (value, False) for value in alternatives if id(value) not in results
            )
        return results.get(id(parts), False)

    @staticmethod
    def _same_parts(left, right):
        if left is right:
            return True
        return len(left) == len(right) and all(
            a[0] == b[0] and a[0] != "choice" and a[1] == b[1]
            for a, b in zip(left, right)
        )

    def _ensure_local_factories(self):
        if self._local_factories is None:
            factories = set()
            classes, functions = _module_factory_facts(self._module_tree)
            for name, identity in classes:
                factories.add(name)
                factories.add(f"@class:{identity}")
            helpers = list(functions)
            _propagate_factories(factories, helpers)
            self._local_factories = factories
            root = getattr(self, "project_root", None)
            self._local_may_return_project_factory = bool(root) and any(
                _candidate_may_match_project(root, resolved, refs)
                for _, _, returns in functions
                for _, resolved, refs in returns
            )
        return self._local_factories

    def _needs_project_factories(self, root, imported, resolved_objects) -> bool:
        if _candidate_may_match_project(root, imported, resolved_objects):
            return True
        return self._local_may_return_project_factory and any(
            ref.startswith("@function:") for ref in resolved_objects
        )

    def _is_object_factory_call(self, imported, resolved_objects) -> bool:
        if not imported and not resolved_objects:
            return False
        local = self._ensure_local_factories()
        if imported in local or bool(resolved_objects & local):
            return True
        root = getattr(self, "project_root", None)
        if not root or not self._needs_project_factories(
            root, imported, resolved_objects
        ):
            return False
        if self._project_factories is None:
            self._project_factories = self._source_object_factories(self._module_tree)
        return imported in self._project_factories or bool(
            resolved_objects & self._project_factories
        )

    @staticmethod
    def _current_module_prefix(base, current) -> str:
        try:
            parts = list(current.relative_to(base).with_suffix("").parts)
        except ValueError:
            return ""
        if parts and parts[-1] == "__init__":
            parts.pop()
        return f"{'.'.join(parts)}." if parts else ""

    def _merge_current_module_factories(
        self, factories, tree, current_prefix, trees, current, project_helpers
    ):
        base_size = len(factories)
        classes, functions = _module_factory_facts(tree)
        local_helpers = []
        for name, identity in classes:
            factories.add(name)
            factories.add(f"@class:{identity}")
            if current_prefix:
                factories.add(current_prefix + name)
        for name, identity, returns in functions:
            local_helpers.append((name, identity, returns))
            if current_prefix:
                local_helpers.append((current_prefix + name, identity, returns))
        if not local_helpers:
            return
        _propagate_factories(factories, local_helpers)
        if trees.get(current) is not tree and len(factories) > base_size:
            _propagate_factories(factories, project_helpers)

    def _source_object_factories(self, tree):
        """Follow source-visible constructor/helper origins, not class names elsewhere."""
        from pathlib import Path

        root = getattr(self, "project_root", None)
        if not root:
            return set(self._ensure_local_factories())
        trees, complete = project_source_snapshot(root)
        if not complete:
            return set(self._ensure_local_factories())
        base_factories, project_helpers = _cached_project_factories(root, trees)
        factories = set(base_factories)
        base = Path(root)
        current = Path(self.file_path).resolve()
        current_prefix = self._current_module_prefix(base, current)
        self._merge_current_module_factories(
            factories, tree, current_prefix, trees, current, project_helpers
        )
        return factories

    def _record_argv_binding(self, name: str, value: ast.AST) -> None:
        split_call = self._is_shlex_split_call(value)
        is_split = split_call is not None and self._shlex_split_is_tainted(
            split_call, allow_quoted=False
        )
        if not is_split and isinstance(value, ast.Name):
            is_split = self._get_var_flag(self._shlex_split_vars, value.id)
        self._shlex_split_vars[-1][name] = is_split
        is_shell_prefix = self._is_shell_prefix_expr(value)
        if not is_shell_prefix and isinstance(value, ast.Name):
            is_shell_prefix = self._get_var_flag(self._shell_prefix_vars, value.id)
        self._shell_prefix_vars[-1][name] = is_shell_prefix
        is_fixed = self._is_fixed_argv_expr(value)
        if not is_fixed and isinstance(value, ast.Name):
            is_fixed = self._get_var_flag(self._fixed_argv_vars, value.id)
        self._fixed_argv_vars[-1][name] = is_fixed

    def visit_Assign(self, node):
        parts = self._bounded_parts(self._shell_parts(node.value))
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._shell_values[-1][target.id] = parts
                self._record_argv_binding(target.id, node.value)
        super().visit_Assign(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and isinstance(node.target, ast.Name):
            self._shell_values[-1][node.target.id] = self._bounded_parts(
                self._shell_parts(node.value)
            )
            self._record_argv_binding(node.target.id, node.value)
        super().visit_AnnAssign(node)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name):
            if isinstance(node.op, ast.Add):
                parts = self._shell_parts(node.target) + self._shell_parts(node.value)
            else:
                parts = self._unproved_parts(node.value)
            self._set(
                node.target.id,
                self.is_tainted(node.target) or self.is_tainted(node.value),
            )
            self._shell_values[-1][node.target.id] = self._bounded_parts(parts)
            split_call = self._is_shlex_split_call(node.value)
            if split_call is not None and self._shlex_split_is_tainted(
                split_call,
                allow_quoted=self._get_var_flag(self._fixed_argv_vars, node.target.id),
            ):
                self._shlex_split_vars[-1][node.target.id] = True
                self._fixed_argv_vars[-1][node.target.id] = False
        self.generic_visit(node)

    def _state(self):
        return (
            [dict(values) for values in self.env_stack],
            [dict(values) for values in self._shell_values],
            [dict(values) for values in self._fixed_argv_vars],
            [dict(values) for values in self._shlex_split_vars],
            [dict(values) for values in self._shell_prefix_vars],
        )

    def _restore(self, state):
        self.env_stack = [dict(values) for values in state[0]]
        self._shell_values = [dict(values) for values in state[1]]
        self._fixed_argv_vars = [dict(values) for values in state[2]]
        self._shlex_split_vars = [dict(values) for values in state[3]]
        self._shell_prefix_vars = [dict(values) for values in state[4]]

    @staticmethod
    def _merge_flag_frame(states, index: int, depth: int, reducer) -> dict[str, bool]:
        names = set().union(*(state[index][depth] for state in states))
        return {
            name: reducer(state[index][depth].get(name, False) for state in states)
            for name in names
        }

    def _merge_states(self, states):
        env = []
        shell = []
        fixed_argv = []
        shlex_split = []
        shell_prefix = []
        for depth in range(len(states[0][0])):
            env.append(self._merge_flag_frame(states, 0, depth, any))
            fixed_argv.append(self._merge_flag_frame(states, 2, depth, all))
            shlex_split.append(self._merge_flag_frame(states, 3, depth, any))
            shell_prefix.append(self._merge_flag_frame(states, 4, depth, any))
            names = set(env[-1]).union(*(state[1][depth] for state in states))
            values = {}
            for name in names:
                alternatives = []
                for state in states:
                    value = state[1][depth].get(name)
                    if value is None:
                        value = [
                            (
                                "tainted" if state[0][depth].get(name) else "unknown",
                                None,
                            )
                        ]
                    if not any(self._same_parts(value, old) for old in alternatives):
                        alternatives.append(value)
                values[name] = self._bounded_parts(
                    alternatives[0]
                    if len(alternatives) == 1
                    else [("choice", alternatives)]
                )
            shell.append(values)
        self.env_stack = env
        self._shell_values = shell
        self._fixed_argv_vars = fixed_argv
        self._shlex_split_vars = shlex_split
        self._shell_prefix_vars = shell_prefix

    def visit_If(self, node):
        self.visit(node.test)
        before = self._state()
        for statement in node.body:
            self.visit(statement)
        body = self._state()
        self._restore(before)
        for statement in node.orelse:
            self.visit(statement)
        self._merge_states([body, self._state()])

    def _visit_loop(self, node):
        self.visit(
            node.iter if isinstance(node, (ast.For, ast.AsyncFor)) else node.test
        )
        before = self._state()
        if isinstance(node, (ast.For, ast.AsyncFor)):
            for target in ast.walk(node.target):
                if isinstance(target, ast.Name):
                    self._set(target.id, self.is_tainted(node.iter))
                    self._shell_values[-1][target.id] = [
                        ("tainted" if self._get(target.id) else "unknown", None)
                    ]
        for statement in node.body:
            self.visit(statement)
        self._merge_states([before, self._state()])
        for statement in node.orelse:
            self.visit(statement)

    visit_For = _visit_loop
    visit_AsyncFor = _visit_loop
    visit_While = _visit_loop

    def _shell_is_tainted(self, node):
        if self._cfg_expr_proven_safe(node, universal_only=True):
            return False
        parts = self._bounded_parts(self._shell_parts(node))
        if self._sensitive_parts(parts):
            # Only the shell model knows whether quoting is valid at this position.
            return self._unsafe_shell_parts(parts)
        return self._cfg_expr_is_tainted(node) is True

    def _unsafe_shell_parts(self, parts):
        if self._contains_kind(parts, {"safe-command"}):
            return not self._neutral_command_proof(parts)
        # Explicit continuations keep model depth independent of Python's call
        # stack. Exhaustion is a failed safety proof, never a scanner abort.
        pending = [(parts, (None, False, False, False, True, True, False))]
        budget = 8192
        while pending:
            parts, state = pending.pop()
            (
                quote,
                escaped,
                unknown,
                comment,
                word_start,
                command_needed,
                unsupported,
            ) = state
            for index, (kind, text) in enumerate(parts):
                budget -= 1
                if budget < 0:
                    return True
                if kind == "choice":
                    state = (
                        quote,
                        escaped,
                        unknown,
                        comment,
                        word_start,
                        command_needed,
                        unsupported,
                    )
                    pending.extend(
                        (alternative + parts[index + 1 :], state)
                        for alternative in text
                    )
                    break
                if kind in {"tainted", "object", "argv-fixed"}:
                    return True
                if kind == "unknown":
                    unknown = True
                    continue
                if kind in {"quoted", "joined"}:
                    if (
                        quote is not None
                        or escaped
                        or unknown
                        or comment
                        or unsupported
                    ):
                        return True
                    if command_needed and kind != "joined":
                        return True
                    command_needed = False
                    word_start = False
                    continue
                for offset, char in enumerate(text):
                    budget -= 1
                    if budget < 0:
                        return True
                    if comment:
                        if char == "\n":
                            comment = False
                            word_start = True
                            command_needed = True
                    elif escaped:
                        escaped = False
                        word_start = False
                    elif char == "\\" and quote != "'":
                        escaped = True
                    elif quote is None and char in {"'", '"'}:
                        quote = char
                        word_start = False
                        command_needed = False
                    elif char == quote:
                        quote = None
                    elif quote is None:
                        if char == "#" and word_start:
                            comment = True
                        else:
                            if char == "`" or text[offset : offset + 2] in {"$(", "<<"}:
                                unsupported = True
                            if char in ";|&\n":
                                command_needed = True
                            elif not char.isspace():
                                command_needed = False
                            word_start = char.isspace() or char in ";|&()"
        return False

    def visit_Call(self, node):
        legacy = self._resolved_name(node)
        for qn in callable_names(
            node,
            legacy,
            self.untrusted_sources.module,
            self.file_path,
            getattr(self, "project_root", None),
        ):
            self._check_call(node, qn)
        self.generic_visit(node)

    def _check_call(self, node, qn):
        if not qn:
            return

        shell_call = SHELL_STRING_CALLS.get(qn)
        if shell_call is not None:
            command = _command_argument(node)
            if command is not None and self._shell_is_tainted(command):
                self._report(
                    node,
                    f"Possible command injection ({shell_call}): tainted input.",
                )

        if qn.endswith(".exec_command") and node.args:
            if self._shell_is_tainted(node.args[0]):
                self._report(
                    node,
                    "Possible command injection (ssh exec_command): tainted input.",
                )

        if qn in _EXEC_PROGRAM_POSITIONS:
            self._check_exec_family(node, qn)

        if qn == "pty.spawn":
            self._check_pty_spawn(node)

        if qn.startswith("asyncio.") and qn.endswith("create_subprocess_exec"):
            self._check_argv_shell_script(node, qn)

        if qn.startswith(self.SUBPROC_PREFIX) and shell_call is None:
            command = _command_argument(node, ("args",))
            executable_tainted = any(
                kw.arg == "executable" and self.is_tainted(kw.value)
                for kw in node.keywords
            )
            command_tainted = command is not None and self._shell_is_tainted(command)
            if _shell_is_literal_true(node):
                if command_tainted or executable_tainted:
                    self._report(
                        node,
                        "Possible command injection (subprocess shell=True): tainted input.",
                        with_symbol=False,
                    )
            elif _shell_may_be_enabled(node):
                if command_tainted or executable_tainted:
                    self._report(
                        node,
                        "Possible command injection (subprocess with a non-constant shell= value): tainted input.",
                    )
            else:
                if executable_tainted:
                    self._report(
                        node,
                        f"Possible command injection ({qn}): tainted executable argument.",
                    )
                else:
                    self._check_argv_shell_script(node, qn)


class _ShellArgumentChecker(_CmdFlowChecker):
    def __init__(self, tree, file_path, project_root):
        super().__init__(file_path, [], sanitizers=CMD_SANITIZERS, tree=tree)
        self.project_root = project_root
        self.call_sites = set()
        self.protocol_objects = set()

    def visit_Call(self, node):
        self.call_sites.add(node)
        if self._has_protocol_object_arguments(node):
            self.protocol_objects.add(node)
        self.generic_visit(node)


def shell_data_calls(tree, file_path, project_root=None):
    """Reuse the command flow model's source-created object checks."""
    checker = _ShellArgumentChecker(tree, file_path, project_root)
    try:
        checker.visit(tree)
    except RecursionError:
        return frozenset()
    return frozenset(checker.call_sites - checker.protocol_objects)


def scan(tree, file_path, findings, *, project_root=None):
    try:
        checker = _CmdFlowChecker(
            file_path, findings, sanitizers=CMD_SANITIZERS, tree=tree
        )
        checker.project_root = project_root
        checker.visit(tree)
    except Exception as e:
        print(f"CMD flow failed for {file_path}: {e}", file=sys.stderr)
