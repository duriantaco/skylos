from __future__ import annotations
import ast
import os
import re
import sys
from pathlib import Path
from string import Formatter
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.rules.danger.taint import TaintVisitor, PATH_SANITIZERS
from skylos.rules.danger.module_namespace import (
    _tree_facts as _module_tree_facts,
    attribute_write_names,
    has_mock_api_patching,
    module_name_for,
    module_rebinding,
)
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.import_proof import provider_binding_is_stable
from skylos.rules.danger.danger_fs.closed_world import HELPER_PARAMETER_SOURCE
from skylos.rules.danger.danger_fs.pytest_paths import literal_path_parameters
from skylos.rules.danger.danger_fs.prefix_separator import (
    AMBIGUOUS_BINDING,
    binding_value,
    bound_names,
    dotted as prefix_dotted,
    ends_with_separator,
    module_level_imports,
    scope_bindings,
)
from skylos.rules.danger.danger_fs.filename_match import (
    filename_match_subject,
    names_when,
    native_text_name,
    validated_return,
)
from skylos.security.receiver_resolution import ReceiverResolver
from skylos.rules.danger.danger_fs.path_open_modes import PathOpenModes
from skylos.rules.danger.danger_fs.open_read_evidence import UpdateHandleReads
from skylos.rules.danger.danger_fs.file_operations import path_arguments
from skylos.rules.danger.danger_fs.uploaded_files import saved_path
from skylos.rules.danger.value_flow import (
    bound_names as target_names,
    is_comprehension,
    kept_operands,
    list_addition,
    paired_targets,
    value_branches,
)
from skylos.rules.danger.untrusted_sources import (
    is_traversal_safe_value,
    UntrustedSourceIndex,
    entrypoint_decorator,
)


SYMLINK_WRITE_RULE = "SKY-D324"
SYMLINK_READ_RULE = "SKY-D325"
ARCHIVE_EXTRACTION_RULE = "SKY-D326"
HTTP_HANDLER_BASES = frozenset(
    {"http.server.BaseHTTPRequestHandler", "http.server.SimpleHTTPRequestHandler",
     "http.server.CGIHTTPRequestHandler", "socketserver.BaseRequestHandler",
     "socketserver.StreamRequestHandler", "socketserver.DatagramRequestHandler"}
)  # fmt: skip
HTTP_HANDLER_ATTRS = frozenset({"path", "headers", "rfile", "requestline", "raw_requestline", "request"})
ARCHIVE_CONSTRUCTORS = {
    "zipfile.ZipFile": "zip",
    "zipfile.PyZipFile": "zip",
    "tarfile.open": "tar",
    "tarfile.TarFile": "tar",
    "tarfile.TarFile.open": "tar",
}
OS_OPEN_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}
OS_OPEN_EXCLUSIVE_FLAGS = {"O_CREAT", "O_EXCL"}
PYTEST_TMP_FIXTURE_NAMES = {"tmp_path", "tmpdir"}
FIRST_PATH_PARAMETERS = {
    "open": "file",
    "os.open": "path",
    "os.unlink": "path",
    "os.remove": "path",
    "os.mkdir": "path",
    "os.rmdir": "path",
    "os.makedirs": "name",
    "shutil.copy": "src",
    "shutil.copy2": "src",
    "shutil.copytree": "src",
    "shutil.move": "src",
    "shutil.rmtree": "path",
}


# Framework helpers that serve a file from a caller-supplied filesystem path.
# Value: (keyword name, position) of the argument that must not be tainted.
# Flask/Werkzeug ``send_from_directory`` joins its ``path`` argument with
# ``safe_join``, so only a tainted ``directory`` is a traversal there.
FILE_RESPONSE_SINKS = {
    "starlette.responses.FileResponse": ("path", 0),
    "fastapi.responses.FileResponse": ("path", 0),
    "flask.send_file": ("path_or_file", 0),
    "flask.helpers.send_file": ("path_or_file", 0),
    "werkzeug.utils.send_file": ("path_or_file", 0),
    "flask.send_from_directory": ("directory", 0),
    "flask.helpers.send_from_directory": ("directory", 0),
    "werkzeug.utils.send_from_directory": ("directory", 0),
}
# Calls whose result is a path, not an open file / buffer.
_PATH_PRODUCING_CALLS = frozenset(
    {
        "os.path.join",
        "os.path.abspath",
        "os.path.realpath",
        "os.path.normpath",
        "os.path.expanduser",
        "os.fspath",
        "str",
        "Path",
        "PurePath",
        "PosixPath",
        "pathlib.Path",
        "pathlib.PurePath",
        "pathlib.PosixPath",
    }
)
_FORMAT_METHOD = "format"
_PATH_PRODUCING_METHODS = frozenset(
    {"joinpath", "resolve", "absolute", "expanduser", "with_name", "with_suffix",
     _FORMAT_METHOD}
)  # fmt: skip
# Calls that produce file objects / buffers rather than paths.
_FILE_OBJECT_CALLEES = frozenset(
    {"BytesIO", "StringIO", "open", "TemporaryFile", "NamedTemporaryFile",
     "SpooledTemporaryFile", "urlopen", "fdopen"}
)  # fmt: skip
# A containment check only means something on a normalized path: without it
# ``/base/../etc`` still "starts with" / "is relative to" ``/base``.
_NORMALIZER_CALLEES = frozenset({"resolve", "realpath", "abspath", "normpath"})
_TERMINATING_CALLEES = frozenset({"abort", "exit", "_exit"})
# Source labels (from ``untrusted_sources``) that name the program's operator
# rather than a remote party. Whoever runs a CLI or sets its environment
# already controls the filesystem it reads, so a path they pass is not a
# traversal or symlink attack surface.
_OPERATOR_SOURCE_MARKERS = (
    "os.environ",
    "os.getenv",
    "sys.argv",
    "CLI arguments",
    "CLI parameter",
)


# Expressions that can hold a whole path.
_PATH_VALUES = (ast.Name, ast.Call, ast.Attribute, ast.BinOp, ast.JoinedStr)


class _HelperParameterEvidence(dict):
    """No source evidence: the path comes from a helper parameter whose
    callers may be in another module. The analyzer can prove otherwise for a
    complete repository scan (``closed_world``)."""


_PROVEN_ONLY_METHODS = frozenset({"iterdir", "touch"})
_FROM_PARAMETER = "the path comes from a function parameter whose callers are not visible"


def _helper_parameter_message(rule_id, message):
    """The finding rests on a parameter, not on input Skylos saw: say so
    instead of "untrusted" or "attacker-controlled"."""
    if rule_id == "SKY-D215":
        served = re.match(r"Possible path traversal: untrusted path served by (\w+)\(\)", message)
        where = f"{served.group(1)}() serves a path" if served else "a filesystem call uses a path"
        return (
            f"Possible path traversal: {where} from a function parameter whose "
            "callers are not visible, with no containment check; if a caller can "
            "pass user input, resolve it and check it stays under the base directory."
        )
    if rule_id == "SKY-D324":
        return (
            f"Possible symlink-following write: {_FROM_PARAMETER}; if a caller can "
            "pass user input, reject symlinks or open with O_NOFOLLOW and check containment."
        )
    if rule_id == "SKY-D325":
        if "unbounded" in message:
            return (
                f"Possible symlink-following or unbounded read: {_FROM_PARAMETER}; if a "
                "caller can pass user input, require a regular in-root file and a size cap."
            )
        return (
            f"Possible symlink-following read: {_FROM_PARAMETER}; if a caller can pass "
            "user input, require a regular in-root file."
        )
    return message


def _path_operand_location(path_expr):
    """Where the path operand sits, so a repository pass can find the same
    expression again (``path_provenance``)."""
    line = getattr(path_expr, "lineno", None)
    col = getattr(path_expr, "col_offset", None)
    if type(line) is not int or type(col) is not int:
        return None
    return {
        "line": line,
        "col": col,
        "end_line": getattr(path_expr, "end_lineno", line),
        "end_col": getattr(path_expr, "end_col_offset", col),
    }


def _mark_helper_parameter(finding, evidence, path_expr=None):
    location = _path_operand_location(path_expr)
    if location is not None:
        finding.setdefault("metadata", {})["path_operand"] = location
    if isinstance(evidence, _HelperParameterEvidence):
        finding.setdefault("metadata", {})["path_source"] = HELPER_PARAMETER_SOURCE
        finding["message"] = _helper_parameter_message(finding["rule_id"], finding["message"])


# Fix 3 support: a file handle read only in bounded chunks.
_STREAMING_CONSUMERS = frozenset({"shutil.copyfileobj", "hashlib.file_digest"})
_HARMLESS_HANDLE_METHODS = frozenset({"seek", "tell", "close", "readinto", "fileno"})


def _constant_size(node, constants):
    """A positive int known without running the program: a literal, constant
    arithmetic (``1 << 20``, ``64 * 1024``) or a module constant of one."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value if node.value > 0 else None
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.LShift, ast.Mult, ast.Add)):
        left = _constant_size(node.left, constants)
        right = _constant_size(node.right, constants)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.LShift):
            return left << right if right < 64 else None
        return left * right if isinstance(node.op, ast.Mult) else left + right
    return None


def _module_constant_sizes(module):
    """Module names bound exactly once, at top level, to a constant size."""
    counts, values = {}, {}
    for node in ast.walk(module):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            counts[node.id] = counts.get(node.id, 0) + 1
    for statement in module.body:
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            size = _constant_size(statement.value, {})
            if size is not None:
                values[statement.targets[0].id] = size
    return {name: size for name, size in values.items() if counts.get(name) == 1}


def _handle_reads_bounded(target, body, constants):
    """Every use of the ``with`` handle ``target`` in ``body`` reads a bounded
    amount: ``read(<constant>)``, ``readinto``, a ``partial(fh.read,
    <constant>)``, or ``shutil.copyfileobj`` / ``hashlib.file_digest``. Any
    other use (``read()``, ``readline()``, line iteration, passing or
    returning the handle, rebinding it) may read the whole file."""
    if not isinstance(target, ast.Name):
        return False
    name = target.id
    parents = {}
    for statement in body:
        for parent in ast.walk(statement):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
    uses = [
        node
        for statement in body
        for node in ast.walk(statement)
        if isinstance(node, ast.Name) and node.id == name
    ]
    if not uses:
        return False
    for use in uses:
        if not isinstance(use.ctx, ast.Load):
            return False
        parent = parents.get(use)
        if isinstance(parent, ast.Attribute) and parent.value is use:
            call = parents.get(parent)
            if parent.attr in _HARMLESS_HANDLE_METHODS:
                continue
            if parent.attr != "read":
                return False
            if isinstance(call, ast.Call) and call.func is parent:
                if len(call.args) == 1 and not call.keywords and _constant_size(call.args[0], constants):
                    continue
                return False
            if (
                isinstance(call, ast.Call)
                and _qualified_name(call) in {"functools.partial", "partial"}
                and len(call.args) == 2
                and call.args[0] is parent
                and _constant_size(call.args[1], constants)
            ):
                continue
            return False
        if (
            isinstance(parent, ast.Call)
            and parent.args
            and parent.args[0] is use
            and _qualified_name(parent) in _STREAMING_CONSUMERS
        ):
            continue
        return False
    return True


def _callee_last(node):
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def _names_in(node):
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


def _is_constant_collection(node):
    if isinstance(node, ast.Name):
        return node.id.isupper()
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return all(isinstance(elt, ast.Constant) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(isinstance(key, ast.Constant) for key in node.keys)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "keys"
        and not node.args
    ):
        return _is_constant_collection(node.func.value)
    return False


_CONTAINMENT_METHODS = frozenset({"is_relative_to", "relative_to", "startswith"})


def _unwrap_str_call(node):
    if isinstance(node, ast.Call) and _callee_last(node) == "str" and node.args:
        return node.args[0]
    return node


def _commonpath_elements(call):
    if call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
        return list(call.args[0].elts)
    return []


def _allowlist_names(compare):
    """``name in ALLOWED`` / ``name not in {"a", "b"}`` vouches for ``name``."""
    if (
        len(compare.ops) == 1
        and isinstance(compare.ops[0], (ast.In, ast.NotIn))
        and isinstance(compare.left, ast.Name)
        and _is_constant_collection(compare.comparators[0])
    ):
        return {compare.left.id}
    return set()


def polarity_names(test, holds, call_names, compare_names=None):
    """Names checked by ``test`` when it evaluates to ``holds``: membership
    (``in``/``not in``) through ``compare_names``, true calls through
    ``call_names`` (also as a side of a holding ``==``, as in
    ``commonpath([p, base]) == base``), combined by the logic of ``not``,
    ``and`` and ``or``."""
    if compare_names is None:
        compare_names = _allowlist_names
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return polarity_names(test.operand, not holds, call_names, compare_names)
    if isinstance(test, ast.BoolOp):
        parts = [
            polarity_names(value, holds, call_names, compare_names)
            for value in test.values
        ]
        if not parts:
            return set()
        if isinstance(test.op, ast.And) == holds:
            return set().union(*parts)
        return set.intersection(*parts)
    if isinstance(test, ast.Compare):
        names = compare_names(test)
        if names:
            if isinstance(test.ops[0], ast.NotIn) == holds:
                return set()
            return set(names)
        if len(test.ops) != 1 or not isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
            return set()
        if isinstance(test.ops[0], ast.Eq) != holds:
            return set()
        found = set()
        for side in (test.left, test.comparators[0]):
            for part in ast.walk(side):
                if isinstance(part, ast.Call):
                    found |= set(call_names(part))
        return found
    if isinstance(test, ast.Call) and holds:
        return set(call_names(test))
    return set()


def _body_terminates(body):
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        return _callee_last(last.value) in _TERMINATING_CALLEES
    return False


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
    if isinstance(func, ast.Name):
        return func.id
    return None


def _is_interpolated_string(node):
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _expr_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        parts.reverse()
        return ".".join(parts)
    return None


_UNSET = object()
_SAFETY_TOKEN_MAP = {
    "O_NOFOLLOW": "nofollow",
    "is_symlink": "symlink_guard",
    "readlink": "symlink_guard",
    "lstat": "symlink_guard",
    "S_ISLNK": "symlink_guard",
    "S_ISREG": "regular_file",
    "is_file": "regular_file",
    "fstat": "regular_file",
    "st_size": "bounded_read",
    "MAX_BYTES": "bounded_read",
    "MAX_FILE": "bounded_read",
    "MAX_SIDE": "bounded_read",
    "resolve": "containment",
    "relative_to": "containment",
    "is_relative_to": "containment",
}


def _node_mentions(node, names):
    stack = [node]
    while stack:
        child = stack.pop()
        child_type = type(child)
        if child_type is ast.Name:
            if child.id in names:
                return True
            continue
        if child_type is ast.Constant:
            if child.value in names:
                return True
            continue
        if child_type is ast.Attribute and child.attr in names:
            return True
        stack.extend(ast.iter_child_nodes(child))
    return False


def _string_value(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_mode(node, default="r", *, bound_method=False):
    mode = None
    mode_position = 0 if bound_method else 1
    if len(node.args) > mode_position:
        mode = _string_value(node.args[mode_position])
    for kw in node.keywords or []:
        if kw.arg == "mode":
            mode = _string_value(kw.value)
            break
    return mode or default


def _bound_argument(node, position, keyword_name):
    if len(node.args) > position:
        return node.args[position]
    for keyword in node.keywords or []:
        if keyword.arg == keyword_name:
            return keyword.value
    return None


def _mode_writes(mode):
    return any(char in mode for char in ("w", "a", "x", "+"))


def _bit_or_leaves(node):
    """Operands of an ``A | B | C`` expression of plain names, or None."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _bit_or_leaves(node.left)
        right = _bit_or_leaves(node.right)
        if left is None or right is None:
            return None
        return left + right
    if isinstance(node, (ast.Name, ast.Attribute)):
        return [node]
    return None


def _exclusive_create_modes(modes):
    """Every possible mode is ``x``: like ``O_CREAT | O_EXCL`` it creates a
    new file and fails on an existing one, a symlink included."""
    return bool(modes) and all("x" in mode for mode in modes)


def _class_method_spans(module):
    spans = []
    for node in ast.walk(module):
        if not isinstance(node, ast.ClassDef):
            continue
        methods = {
            item.name
            for item in node.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        bases = tuple(_expr_name(base) or "" for base in node.bases)
        spans.append((node.lineno, getattr(node, "end_lineno", node.lineno), methods, bases))
    return tuple(spans)


def _http_handler_methods(module, canonical):
    """Undecorated methods of module-level classes that extend a standard
    library request handler, directly or through other classes defined once
    in this module, mapped to the name of their instance parameter."""
    classes = {}
    for statement in module.body:
        if isinstance(statement, ast.ClassDef):
            classes.setdefault(statement.name, []).append(statement)
    bindings = scope_bindings(module)

    def extends(cls, seen):
        for base in cls.bases:
            if canonical(base) in HTTP_HANDLER_BASES:
                return True
            if (
                isinstance(base, ast.Name)
                and base.id not in seen
                and len(classes.get(base.id, ())) == 1
                and len(bindings.get(base.id, ())) == 1
                and extends(classes[base.id][0], seen | {base.id})
            ):
                return True
        return False

    methods = {}
    for named in classes.values():
        for cls in named:
            if not extends(cls, frozenset({cls.name})):
                continue
            for item in cls.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                positional = [*item.args.posonlyargs, *item.args.args]
                if positional and not item.decorator_list:
                    methods[id(item)] = positional[0].arg
    return methods


def _archive_call_name(node):
    """``extract`` or ``extractall`` of an archive. ``ZipFile.extract`` and
    ``TarFile.extract`` require a member, so a call that cannot pass one
    (BeautifulSoup's ``tag.extract()``) is another API."""
    if not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr not in {"extract", "extractall"}:
        return None
    if node.func.attr == "extract":
        if not node.args and not any(
            keyword.arg in {"member", None} for keyword in node.keywords
        ):
            return None
        # ZIP/TAR extraction supports these keyword names. An incompatible
        # keyword proves this is another API (for example image features).
        if any(
            keyword.arg is not None
            and keyword.arg
            not in {"member", "path", "pwd", "set_attrs", "numeric_owner", "filter"}
            for keyword in node.keywords
        ):
            return None
    return node.func.attr


def _unpack_filter_is_safe(node):
    """``shutil.unpack_archive(..., filter="data")`` (or ``"tar"``) rejects
    members that leave the destination or link outside it."""
    for keyword in node.keywords:
        if keyword.arg == "filter":
            return isinstance(keyword.value, ast.Constant) and keyword.value.value in {"data", "tar"}
    return False


def _is_path_constructor_call(node):
    if not isinstance(node, ast.Call):
        return False
    name = _expr_name(node.func)
    return name in {
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "PurePosixPath",
        "PureWindowsPath",
        "Path.cwd",
        "Path.home",
        "pathlib.Path",
        "pathlib.PurePath",
        "pathlib.PosixPath",
        "pathlib.WindowsPath",
        "pathlib.PurePosixPath",
        "pathlib.PureWindowsPath",
        "pathlib.Path.cwd",
        "pathlib.Path.home",
    }


def _is_path_name_projection(node):
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "name"
        and _is_path_constructor_call(node.value)
    )


def _is_probable_test_file(file_path):
    normalized = str(file_path).replace("\\", "/")
    name = normalized.rsplit("/", 1)[-1]
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or "/test/" in f"/{normalized}/"
        or "/tests/" in f"/{normalized}/"
    )


def is_operator_source(label):
    return any(marker in label for marker in _OPERATOR_SOURCE_MARKERS)


def _is_pytest_fixture_function(fn: ast.AST):
    for decorator in getattr(fn, "decorator_list", []) or []:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _expr_name(target) in {"pytest.fixture", "fixture"}:
            return True
    return False


_NOT_CONST_DICT_GET = object()
_DICT_READ_METHODS = frozenset({"get", "keys", "values", "items", "copy"})
_ARCHIVE_REJECTION_FACTS = frozenset({"symlink", "hardlink", "absolute", "parent"})
_ARCHIVE_GUARD_METHODS = frozenset(
    {"getmembers", "extractall", "issym", "islnk", "isfile", "isreg", "name", "is_absolute", "parts"}
)


def _name_is(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _no_arg_method(node):
    if isinstance(node, ast.Call) and not node.args and not node.keywords:
        if isinstance(node.func, ast.Attribute):
            return node.func
    return None


def _binding_position(node):
    return node.lineno, node.col_offset


def _can_inspect_dictionary_bindings(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in {"locals", "vars", "eval", "exec"}
    return isinstance(node, ast.ImportFrom) and any(
        alias.name == "*" for alias in node.names
    )


def _rejecting_archive_terms(stmt):
    if not isinstance(stmt, ast.If) or stmt.orelse or len(stmt.body) != 1:
        return ()
    if not isinstance(stmt.body[0], (ast.Raise, ast.Return)):
        return ()
    if isinstance(stmt.test, ast.BoolOp) and isinstance(stmt.test.op, ast.Or):
        return stmt.test.values
    return (stmt.test,)

# Path-returning pathlib members, after CodeQL's Stdlib.qll pathlib model (MIT).
_PATH_RETURNING_METHODS = frozenset(
    {"absolute", "expanduser", "joinpath", "relative_to", "resolve",
     "with_name", "with_stem", "with_suffix"}
)  # fmt: skip


class _PathFlowChecker(TaintVisitor):
    cfg_sink_mask = 4  # TAINT_PATH
    resolve_sanitizer_imports = True
    PATHLIB_SINK_METHODS = {
        "open",
        "read_bytes",
        "read_text",
        "write_bytes",
        "write_text",
        "unlink",
        "mkdir",
        "rmdir",
        "rename",
        "replace",
        *_PROVEN_ONLY_METHODS,
    }
    PATHLIB_READ_METHODS = {"read_bytes", "read_text"}
    PATHLIB_WRITE_METHODS = {"write_bytes", "write_text"}
    # Reporting policy for D215/D324/D325: suppress only proven operator paths.
    # Unknown helper parameters may be supplied by a route in another module,
    # even when the file lives under tests/. Fixture and literal parameter
    # proofs live in the taint flow. Subclasses can exercise raw flow instead.
    REPORT_ONLY_UNTRUSTED_SOURCES = True

    def __init__(self, file_path, findings, sanitizers=None):
        super().__init__(file_path, findings, sanitizers=sanitizers)
        self.path_like_stack = [{}]
        self.archive_kind_stack = [{}]
        self.basename_sanitized_stack = [{}]
        self.symlink_sensitive_stack = [{}]
        self.handler_request_stack = [{}]
        self.os_open_write_flags_stack = [{}]
        self.os_open_exclusive_stack = [{}]
        self.safety_stack = [
            {
                "symlink_guard": False,
                "nofollow": False,
                "regular_file": False,
                "bounded_read": False,
                "containment": False,
            }
        ]
        self._emitted = set()
        self.cli_paths = None
        self._literal_pytest_paths = {}
        self.import_aliases = {}
        self.untrusted_sources = UntrustedSourceIndex(None)
        self.normalized_stack = [set()]
        self.validated_stack = [set()]
        self.file_object_stack = [set()]
        self.branch_validated = []
        # ids of open() calls whose ``with`` handle is only read in bounded chunks
        self._bounded_opens = set()
        self._constant_dicts_by_scope = {}
        self._module_node = None
        self._constant_sizes_cache = _UNSET
        self._receiver_resolver_cache = _UNSET
        self._receiver_proofs = {}
        self._path_open_modes_cache = _UNSET
        self._update_handle_reads_cache = _UNSET
        self._attribute_writes = (frozenset(), True)
        self._class_methods_cache = _UNSET
        self._non_archive_imports_uncertain = True
        self._import_parents = {}
        self._builtin_string_refs = frozenset()
        self._path_parents = {}
        self._module_rebound = frozenset()
        self._module_bindings = {}
        self._module_import_aliases = {}
        self._global_names = frozenset()
        self._function_bindings = {}
        self._function_import_aliases = {}
        self._module_functions = {}
        self._filename_validators = {}
        self._handler_methods = {}
        # Names that held untrusted data on some path through the scope. The
        # flow engine decides whether they still do at the point of use.
        self._possible_stack = [set()]

    @property
    def receiver_resolver(self):
        if self._receiver_resolver_cache is _UNSET:
            if self._module_node is None:
                self._receiver_resolver_cache = None
            else:
                try:
                    self._receiver_resolver_cache = ReceiverResolver(
                        self._module_node, self.file_path
                    )
                except Exception:
                    # Optional receiver evidence must never remove an existing warning.
                    self._receiver_resolver_cache = None
        return self._receiver_resolver_cache

    @property
    def path_open_modes(self):
        if self._path_open_modes_cache is _UNSET:
            if self._module_node is None:
                self._path_open_modes_cache = None
            else:
                try:
                    self._path_open_modes_cache = PathOpenModes(
                        self._module_node, self.receiver_resolver
                    )
                except Exception:
                    self._path_open_modes_cache = None
        return self._path_open_modes_cache

    @property
    def update_handle_reads(self):
        if self._update_handle_reads_cache is _UNSET:
            if self._module_node is None:
                self._update_handle_reads_cache = None
            else:
                try:
                    self._update_handle_reads_cache = UpdateHandleReads(
                        self._module_node, self.receiver_resolver
                    )
                except Exception:
                    self._update_handle_reads_cache = None
        return self._update_handle_reads_cache

    @property
    def _constant_sizes(self):
        if self._constant_sizes_cache is _UNSET:
            self._constant_sizes_cache = (
                _module_constant_sizes(self._module_node)
                if self._module_node is not None
                else {}
            )
        return self._constant_sizes_cache

    @property
    def _class_methods(self):
        if self._class_methods_cache is _UNSET:
            self._class_methods_cache = (
                _class_method_spans(self._module_node)
                if self._module_node is not None
                else ()
            )
        return self._class_methods_cache

    def visit_Module(self, node):
        self._module_node = node
        self._constant_sizes_cache = _UNSET
        self._receiver_resolver_cache = _UNSET
        self._path_open_modes_cache = _UNSET
        self._update_handle_reads_cache = _UNSET
        self._class_methods_cache = _UNSET
        self.untrusted_sources = UntrustedSourceIndex(node, follow_local_calls=True)
        self._builtin_string_refs = builtin_references(node, {"str"})
        self._module_rebound = frozenset(bound_names(node))
        self._module_bindings = scope_bindings(node)
        self._module_import_aliases = module_level_imports(node)
        self._module_functions = {
            statement.name: statement
            for statement in node.body
            if isinstance(statement, ast.FunctionDef)
        }
        self._filename_validators = {}
        tree_facts = _module_tree_facts(node)
        self._global_names = tree_facts.global_names
        self._import_parents = tree_facts.parents
        self._path_parents = tree_facts.parents
        self._non_archive_imports_uncertain = module_rebinding(
            node, module_name_for(self.file_path)
        )[0] or has_mock_api_patching(node)
        try:
            self._attribute_writes = attribute_write_names(node)
        except RecursionError:
            self._attribute_writes = (frozenset(), True)
        self._handler_methods = _http_handler_methods(
            node, self._prefix_module_canonical
        )
        if _is_probable_test_file(self.file_path):
            self._literal_pytest_paths = literal_path_parameters(node)
        self.generic_visit(node)

    def visit_Import(self, node):
        for alias in node.names:
            if alias.asname:
                self.import_aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".", 1)[0]
                self.import_aliases[top] = top
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and not node.level:
            for alias in node.names:
                if alias.name == "*":
                    continue
                self.import_aliases[alias.asname or alias.name] = (
                    f"{node.module}.{alias.name}"
                )
        self.generic_visit(node)

    def _canonical_call_name(self, node):
        qn = _qualified_name(node)
        if not qn:
            return None
        head, _, rest = qn.partition(".")
        base = self.import_aliases.get(head)
        if base is None:
            return None
        return f"{base}.{rest}" if rest else base

    def _push(self):
        super()._push()
        self._possible_stack.append(set())
        self.normalized_stack.append(set())
        self.validated_stack.append(set())
        self.file_object_stack.append(set())
        self.path_like_stack.append({})
        self.archive_kind_stack.append({})
        self.basename_sanitized_stack.append({})
        self.symlink_sensitive_stack.append({})
        self.handler_request_stack.append({})
        self.os_open_write_flags_stack.append({})
        self.os_open_exclusive_stack.append({})
        self.safety_stack.append(
            {
                "symlink_guard": False,
                "nofollow": False,
                "regular_file": False,
                "bounded_read": False,
                "containment": False,
            }
        )

    def _pop(self):
        super()._pop()
        for stack in (
            self._possible_stack,
            self.normalized_stack,
            self.validated_stack,
            self.file_object_stack,
        ):
            if len(stack) > 1:
                stack.pop()
        if self.path_like_stack:
            self.path_like_stack.pop()
        if self.archive_kind_stack:
            self.archive_kind_stack.pop()
        if self.basename_sanitized_stack:
            self.basename_sanitized_stack.pop()
        if self.symlink_sensitive_stack:
            self.symlink_sensitive_stack.pop()
        if self.handler_request_stack:
            self.handler_request_stack.pop()
        if self.os_open_write_flags_stack:
            self.os_open_write_flags_stack.pop()
        if self.os_open_exclusive_stack:
            self.os_open_exclusive_stack.pop()
        if self.safety_stack:
            self.safety_stack.pop()

    def _set_archive_kind(self, name, kind):
        if not self.archive_kind_stack:
            self.archive_kind_stack.append({})
        self.archive_kind_stack[-1][name] = kind

    def _archive_kind(self, expr):
        """``zip`` or ``tar`` when ``expr`` is built by the standard archive
        constructors, directly or through a local binding; otherwise None."""
        if isinstance(expr, ast.Name):
            for env in reversed(self.archive_kind_stack):
                if expr.id in env:
                    return env[expr.id]
            return None
        if not isinstance(expr, ast.Call):
            return None
        return ARCHIVE_CONSTRUCTORS.get(self._canonical_call_name(expr) or "")

    def _non_archive_import_scope_supported(self, node):
        child = node
        current = self._import_parents.get(id(child))
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return child in current.body
            if isinstance(
                current,
                (
                    ast.ClassDef,
                    ast.Lambda,
                    ast.ListComp,
                    ast.SetComp,
                    ast.DictComp,
                    ast.GeneratorExp,
                ),
            ):
                return False
            child, current = current, self._import_parents.get(id(current))
        return True

    def _archive_call_target(self, node):
        """Whose ``extract``/``extractall`` this is: ``zip``, ``tar``,
        ``project`` (a method the project defines) or ``unknown``."""
        # OpenTelemetry extracts a tracing context, not archive members. The
        # exemption needs the imported API and rejects rebinding/monkeypatching.
        writes, computed = self._attribute_writes
        if (
            node.func.attr == "extract"
            and self._non_archive_import_scope_supported(node)
            and not self._non_archive_imports_uncertain
            and not computed
            and "extract" not in writes
            and self.untrusted_sources.resolved_import(
                self._current_function(), _qualified_name(node) or ""
            )
            == "opentelemetry.propagate.extract"
        ):
            return "project"
        kind = self._archive_kind(node.func.value)
        if kind:
            return kind
        if self._calls_own_class_method(node):
            return "project"
        proof = self._receiver_proof(node)
        if proof.get("status") == "resolved" and proof.get("file"):
            return "project"
        return "unknown"

    def _calls_own_class_method(self, node):
        """``self.extract(...)`` inside a class that defines ``extract`` and
        does not inherit from an archive class."""
        receiver = node.func.value
        if not (isinstance(receiver, ast.Name) and receiver.id in ("self", "cls")):
            return False
        line = getattr(node, "lineno", 0)
        owner = None
        for start, end, methods, bases in self._class_methods:
            if start <= line <= end and (owner is None or start > owner[0]):
                owner = (start, end, methods, bases)
        if owner is None or node.func.attr not in owner[2]:
            return False
        return not any(base.endswith(("TarFile", "ZipFile")) for base in owner[3])

    def _archive_extraction_is_reportable(self, node):
        """``zipfile`` strips absolute paths and ``..`` from member names and
        never creates links, and a project's own ``extract`` method is not
        archive extraction. A tar archive or an unresolved receiver without
        a safe ``filter`` can write outside the destination."""
        target = self._archive_call_target(node)
        if target in ("zip", "project"):
            return False
        return not _unpack_filter_is_safe(node)

    def _set_path_like(self, name, path_like):
        if not self.path_like_stack:
            self.path_like_stack.append({})
        self.path_like_stack[-1][name] = bool(path_like)

    def _get_path_like(self, name):
        for env in reversed(self.path_like_stack):
            if name in env:
                return env[name]
        return False

    def _set_basename_sanitized(self, name, basename_sanitized):
        if not self.basename_sanitized_stack:
            self.basename_sanitized_stack.append({})
        self.basename_sanitized_stack[-1][name] = bool(basename_sanitized)

    def _get_basename_sanitized(self, name):
        for env in reversed(self.basename_sanitized_stack):
            if name in env:
                return env[name]
        return False

    def _set_symlink_sensitive(self, name, symlink_sensitive):
        if not self.symlink_sensitive_stack:
            self.symlink_sensitive_stack.append({})
        self.symlink_sensitive_stack[-1][name] = bool(symlink_sensitive)

    def _get_symlink_sensitive(self, name):
        for env in reversed(self.symlink_sensitive_stack):
            if name in env:
                return env[name]
        return False

    def _set_os_open_write_flags(self, name, write_flags):
        if not self.os_open_write_flags_stack:
            self.os_open_write_flags_stack.append({})
        self.os_open_write_flags_stack[-1][name] = bool(write_flags)

    def _get_os_open_write_flags(self, name):
        for env in reversed(self.os_open_write_flags_stack):
            if name in env:
                return env[name]
        return False

    def _set_os_open_exclusive(self, name, exclusive):
        if not self.os_open_exclusive_stack:
            self.os_open_exclusive_stack.append({})
        self.os_open_exclusive_stack[-1][name] = bool(exclusive)

    def _get_os_open_exclusive(self, name):
        for env in reversed(self.os_open_exclusive_stack):
            if name in env:
                return env[name]
        return False

    def _taint_params(self, fn: ast.AST):
        super()._taint_params(fn)
        args = []
        if hasattr(fn, "args") and fn.args:
            args.extend(getattr(fn.args, "posonlyargs", []) or [])
            args.extend(getattr(fn.args, "args", []) or [])
            args.extend(getattr(fn.args, "kwonlyargs", []) or [])

            if fn.args.vararg:
                args.append(fn.args.vararg)
            if fn.args.kwarg:
                args.append(fn.args.kwarg)

        for arg in args:
            name = getattr(arg, "arg", None)
            if not name or name in {"self", "cls"}:
                continue
            if self._is_pytest_tmp_fixture_param(name, fn):
                self._set_trusted_parameter(name)
                self._set_path_like(name, True)
                self._set_basename_sanitized(name, False)
                self._set_symlink_sensitive(name, False)
            else:
                self._possible_stack[-1].add(name)
                self._set_path_like(name, False)
                if name in self._literal_pytest_paths.get(fn, ()):
                    self._set_trusted_parameter(name)

    def _set_trusted_parameter(self, name):
        self._set(name, False)
        self._possible_stack[-1].discard(name)

    def _is_pytest_tmp_fixture_param(self, name: str, fn: ast.AST) -> bool:
        if name not in PYTEST_TMP_FIXTURE_NAMES:
            return False
        if not _is_probable_test_file(self.file_path):
            return False
        function_name = getattr(fn, "name", "")
        return function_name.startswith("test_") or _is_pytest_fixture_function(fn)

    def _is_path_like_expr(self, node):
        if _is_path_constructor_call(node):
            return True
        if isinstance(node, (ast.BoolOp, ast.IfExp, ast.NamedExpr)):
            return any(
                self._is_path_like_expr(value) for value, _ in value_branches(node)
            )
        if isinstance(node, ast.Name):
            return self._get_path_like(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_like_expr(node.left) or self._is_path_like_expr(
                node.right
            )
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return self._is_path_like_expr(node.value)
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "parents"
        ):
            return self._is_path_like_expr(node.value.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in _PATH_RETURNING_METHODS:
                return self._is_path_like_expr(node.func.value)
        return False

    def _is_symlink_sensitive_expr(self, node):
        if node is None:
            return False
        if _is_path_name_projection(node):
            path_call = node.value
            return any(
                self.is_tainted(arg) or self._is_symlink_sensitive_expr(arg)
                for arg in path_call.args
            )
        if isinstance(node, ast.Name):
            return self._get_symlink_sensitive(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_symlink_sensitive_expr(
                node.left
            ) or self._is_symlink_sensitive_expr(node.right)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._is_symlink_sensitive_expr(node.value)
        if isinstance(node, ast.Call):
            if _is_path_constructor_call(node):
                return any(self._is_symlink_sensitive_expr(arg) for arg in node.args)
            if isinstance(node.func, ast.Attribute):
                return self._is_symlink_sensitive_expr(node.func.value)
        return False

    def _is_basename_sanitized_expr(self, node):
        if _is_path_name_projection(node):
            return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "name"
            and isinstance(node.value, ast.Call)
        ):
            qn = _qualified_name(node.value)
            if qn in {"PurePath", "pathlib.PurePath"}:
                return True
        if isinstance(node, ast.Name):
            return self._get_basename_sanitized(node.id)
        return False

    def _is_builtin_sanitizer_call(self, node):
        if not super()._is_sanitizer_call(node):
            return False
        name = self.untrusted_sources.resolved_import(
            self._current_function(), _qualified_name(node)
        )
        if name and name.endswith(".safe_join"):
            # safe_join constrains the suffix to its directory. It cannot
            # make a request-selected base directory safe.
            if any(kw.arg is None for kw in node.keywords):
                return False
            base = _bound_argument(node, 0, "directory")
            return base is not None and not self.is_tainted(base)
        return True

    def _is_sanitizer_call(self, node):
        if self._is_builtin_sanitizer_call(node):
            return True
        return self._is_project_containment_call(node)

    @staticmethod
    def _has_unpacked_args(node):
        return any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            keyword.arg is None for keyword in node.keywords
        )

    def _tainted_call_args(self, node):
        tainted_pos = [
            index for index, arg in enumerate(node.args) if self.is_tainted(arg)
        ]
        tainted_kw = [
            keyword.arg
            for keyword in node.keywords
            if self.is_tainted(keyword.value)
        ]
        return tainted_pos, tainted_kw

    def _cached_project_function(self, node):
        cache = self.__dict__.setdefault("_project_function_cache", {})
        key = (id(node), id(self._current_function()))
        if key not in cache:
            cache[key] = self._project_function(node)
        return cache[key]

    def _target_positional_parameters(self, node, target):
        parameters = [
            argument.arg for argument in (*target.args.posonlyargs, *target.args.args)
        ]
        known = set(_function_arguments(target))
        if len(node.args) > len(parameters) or any(
            keyword.arg not in known for keyword in node.keywords
        ):
            return None
        return parameters

    def _is_project_containment_call_for_tainted(self, node, tainted_pos, tainted_kw):
        if (
            (not tainted_pos and not tainted_kw)
            or self.untrusted_sources is None
            or self._has_unpacked_args(node)
        ):
            return False
        located = self._cached_project_function(node)
        if located is None:
            return False
        file_path, target = located
        parameters = self._target_positional_parameters(node, target)
        if parameters is None:
            return False
        tainted = {parameters[index] for index in tainted_pos}
        tainted.update(tainted_kw)
        return _prove_containment(
            file_path, target.name, frozenset(tainted), getattr(self, "project_root", None)
        )

    def _is_project_containment_call(self, node):
        """A call to a project function whose body proves every path it
        returns is contained (or does not carry the tainted arguments)."""
        if (
            not isinstance(node, ast.Call)
            or self.untrusted_sources is None
            or (not node.args and not node.keywords)
            or self._has_unpacked_args(node)
        ):
            return False
        tainted_pos, tainted_kw = self._tainted_call_args(node)
        return self._is_project_containment_call_for_tainted(
            node, tainted_pos, tainted_kw
        )

    def _is_special_taint_call(self, node):
        if isinstance(node.func, ast.Attribute) and node.func.attr == _FORMAT_METHOD:
            return True
        return isinstance(node.func, ast.Name) and node.func.id in self.sources

    def _ast_is_tainted(self, node):
        if not isinstance(node, ast.Call) or self._is_special_taint_call(node):
            return super()._ast_is_tainted(node)
        if self.sanitizers and self._is_builtin_sanitizer_call(node):
            return False
        tainted_pos, tainted_kw = self._tainted_call_args(node)
        if tainted_pos or tainted_kw:
            return not (
                self.sanitizers
                and self._is_project_containment_call_for_tainted(
                    node, tainted_pos, tainted_kw
                )
            )
        return isinstance(node.func, ast.Attribute) and self.is_tainted(
            node.func.value
        )

    def _project_function(self, node):
        """(file, def) for a call to a unique module-level function of this
        module or of a project module it imports."""
        module = getattr(self.untrusted_sources, "module", None)
        dotted = _qualified_name(node)
        if not dotted or not _helper_namespace_is_stable(module, dotted, self.file_path):
            return None
        head = dotted.split(".", 1)[0]
        # A module definition does not identify a caller's local parameter,
        # assignment or enclosing closure binding with the same spelling.
        if any(head in scope_bindings(scope) for scope in self._function_stack):
            return None
        if isinstance(node.func, ast.Name) and module is not None:
            local = _unique_module_function(module, node.func.id, self.file_path)
            if local is not None:
                return self.file_path, local
        if not dotted or not self._import_names_are_stable(dotted):
            return None
        resolved = self.untrusted_sources.resolved_import(self._current_function(), dotted)
        if not resolved or "." not in resolved:
            return None
        if not _helper_namespace_is_stable(module, resolved, self.file_path):
            return None
        module_name, _, function_name = resolved.rpartition(".")
        file_path = _module_file(getattr(self, "project_root", None), module_name)
        if file_path is None:
            return None
        tree = _parsed_module(file_path, getattr(self, "project_root", None))
        target = _unique_module_function(tree, function_name, file_path) if tree is not None else None
        return (file_path, target) if target is not None else None

    def _is_handler_request_read(self, node):
        """``self.path``, ``self.headers``, ``self.rfile`` ... read in a
        method of a standard-library request handler: data the client sent.
        Repository provenance proves the class and classifies the path."""
        function = self._current_function()
        return (
            function is not None
            and isinstance(node, ast.Attribute)
            and node.attr in HTTP_HANDLER_ATTRS
            and isinstance(node.value, ast.Name)
            and node.value.id == self._handler_methods.get(id(function))
        )

    def _set_handler_request(self, name, derived):
        if not self.handler_request_stack:
            self.handler_request_stack.append({})
        self.handler_request_stack[-1][name] = bool(derived)

    def _name_holds_handler_request(self, name: str) -> bool:
        for env in reversed(self.handler_request_stack):
            if name in env:
                return bool(env[name])
        return False

    def _node_mentions_handler_request(self, node, in_handler, has_derived):
        if in_handler and self._is_handler_request_read(node):
            return True
        return (
            has_derived
            and isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and self._name_holds_handler_request(node.id)
        )

    def _mentions_handler_request(self, expr):
        function = self._current_function()
        in_handler = function is not None and id(function) in self._handler_methods
        has_derived = any(any(env.values()) for env in self.handler_request_stack)
        if not in_handler and not has_derived:
            return False
        return any(
            self._node_mentions_handler_request(node, in_handler, has_derived)
            for node in ast.walk(expr)
        )

    def is_tainted(self, node):
        return self._value_is_tainted(node) and not self._is_fixed_choice(node)

    def _is_fixed_choice(self, node):
        """An allowlist check leaves the client picking one of the program's
        own values, so neither traversal nor a planted link is possible."""
        if not isinstance(node, (ast.Name, ast.Subscript, ast.Call)):
            return False
        result = self._current_cfg_result()
        if result is None or result.aborted_budget:
            return False
        fact = result.expr_fact_at(node, node)
        return fact is not None and fact.is_fixed_choice()

    def _only_fixed_choices(self, node):
        return not self.is_tainted(node) and any(
            self._is_fixed_choice(part) and self._value_is_tainted(part)
            for part in ast.walk(node)
        )

    def _name_is_tainted(self, node):
        return (
            self._get(node.id) or self._may_hold_taint(node)
        ) and not self._is_fixed_choice(node)

    def _value_is_tainted(self, node):
        if _is_path_name_projection(node) or is_traversal_safe_value(node):
            return False
        if self._is_handler_request_read(node):
            return True
        if isinstance(node, ast.Call) and self._is_filename_validator_call(node):
            return False
        if isinstance(node, ast.Call):
            const_default = self._local_constant_dict_get_default(node)
            if const_default is not _NOT_CONST_DICT_GET:
                return (
                    self.is_tainted(const_default)
                    if const_default is not None
                    else False
                )
        # The common taint visitor does not seed stdin readers. Keep them as
        # candidates here so repository provenance can distinguish a local
        # program's operator input from a web/tool application's input stream.
        sources = self.untrusted_sources.for_function(
            self._current_function()
        ).sources_in(node)
        if any("sys.stdin" in source for source in sources):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if isinstance(node, ast.Subscript):
            # A remote key can select a path from a mutable mapping. Even a
            # literal module dictionary may be changed through another module
            # or an indirect method call before this lookup.
            return self._ast_is_tainted(node) or self.is_tainted(node.slice)
        if isinstance(node, ast.Call):
            qn = _qualified_name(node)
            if qn in {"os.getenv", "os.environ.get", "os.environ.__getitem__"}:
                return True
        if isinstance(node, ast.Name) and not self._get(node.id):
            return self._may_hold_taint(node)
        branches = value_branches(node)
        if branches is not None:
            return self._flow_agrees(node) and any(
                self._branch_is_tainted(value, tests) for value, tests in branches
            )
        if is_comprehension(node):
            return self._flow_agrees(node) and self._comprehension_is_tainted(node)
        return self._ast_is_tainted(node)

    def _flow_fact_is_tainted(self, node):
        result = self._current_cfg_result()
        if result is None or result.aborted_budget:
            return None
        fact = result.expr_fact_at(node, node)
        return None if fact is None else fact.is_tainted_for(self.cfg_sink_mask)

    def _flow_agrees(self, node):
        return (
            self._flow_fact_is_tainted(node) is not False
            or self._mentions_handler_request(node)
        )

    def _may_hold_taint(self, name):
        for env, possible in zip(
            reversed(self.env_stack), reversed(self._possible_stack)
        ):
            if name.id in possible:
                return self._flow_fact_is_tainted(name) is True
            if name.id in env:
                return False
        return False

    def _branch_is_tainted(self, value, tests):
        validated = set()
        for test, outcome in tests:
            validated |= set(self._validation_names(test, outcome))
        self.branch_validated.append(validated)
        try:
            return (
                self.is_tainted(value)
                and self._is_the_data(value)
                and not self._path_is_contained(value)
            )
        finally:
            self.branch_validated.pop()

    def _comprehension_is_tainted(self, node):
        scope, possible = {}, set()
        self.env_stack.append(scope)
        self._possible_stack.append(possible)
        try:
            tests = []
            for generator in node.generators:
                carried = self._is_the_data(generator.iter)
                for name in target_names(generator.target):
                    scope[name] = carried
                    if carried:
                        possible.add(name)
                tests.extend((condition, True) for condition in generator.ifs)
            return self._branch_is_tainted(node.elt, tests)
        finally:
            self.env_stack.pop()
            self._possible_stack.pop()

    def _is_the_data(self, node):
        """Untrusted text or items are still in ``node``'s value. A call that
        looks something up by them (``load_user(user_id)``) returns the
        program's own data."""
        if isinstance(node, ast.Name):
            return self._holds_the_data(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Await)):
            return self._is_handler_request_read(node) or self._is_the_data(node.value)
        if isinstance(node, ast.Call):
            return self._call_returns_the_data(node)
        if isinstance(node, ast.BinOp):
            return self._is_the_data(node.left) or self._is_the_data(node.right)
        if isinstance(node, ast.JoinedStr):
            return any(
                self._is_the_data(part.value)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if is_comprehension(node):
            return self._comprehension_is_tainted(node)
        branches = value_branches(node)
        return branches is not None and any(
            self._is_the_data(value) for value, _ in branches
        )

    def _call_returns_the_data(self, call):
        if self._is_sanitizer_call(call) or self._is_filename_validator_call(call):
            return False
        if is_traversal_safe_value(call):
            return False
        if self.untrusted_sources.for_function(
            self._current_function()
        ).direct_sources_in(call.func):
            return True
        return any(self._is_the_data(part) for part in kept_operands(call))

    def _holds_the_data(self, name):
        for env, possible in zip(
            reversed(self.env_stack), reversed(self._possible_stack)
        ):
            if name in possible:
                return True
            if name in env:
                return False
        return name == self.request_obj

    def _forget_possible(self, name):
        for possible in self._possible_stack:
            possible.discard(name)

    def _is_remote_data(self, value):
        """``value`` holds data read from a named remote source. A bare helper
        parameter has no such source: its callers decide what it is."""
        facts = self.untrusted_sources.for_function(self._current_function())
        return any(
            not is_operator_source(source)
            for source in facts.traversal_sources_in(value)
        ) and self._is_the_data(value)

    def _note_possible(self, target, value):
        for part, source in paired_targets(target, value):
            names = target_names(part)
            if names and self._is_remote_data(source):
                self._possible_stack[-1].update(names)
                for name in names:
                    self._forget_validation(name)

    def _forget_validation(self, name):
        self._current_validated().discard(name)
        for names in self.branch_validated:
            names.discard(name)

    def visit_For(self, node):
        self.visit(node.iter)
        self._note_possible(node.target, node.iter)
        self._visit_block(node.body)
        self._visit_block(node.orelse)

    visit_AsyncFor = visit_For

    def visit_NamedExpr(self, node):
        self.generic_visit(node)
        self._note_possible(node.target, node.value)

    def visit_Expr(self, node):
        self.generic_visit(node)
        added = list_addition(node.value)
        if added is not None:
            name, values = added
            if any(self._is_remote_data(value) for value in values):
                self._possible_stack[-1].add(name)

    def visit_Assign(self, node):
        self._record_safety_tokens(node)
        t = self.is_tainted(node.value)
        name_targets = [tgt.id for tgt in node.targets if isinstance(tgt, ast.Name)]
        for name in name_targets:
            self._track_possible(name, node.value, t)
        if name_targets:
            path_like = self._is_path_like_expr(node.value)
            archive_kind = self._archive_kind(node.value)
            basename_san = self._is_basename_sanitized_expr(node.value)
            symlink_sens = self._is_symlink_sensitive_expr(node.value)
            handler_req = self._mentions_handler_request(node.value)
            write_flags = _node_mentions(node.value, OS_OPEN_WRITE_FLAGS)
            excl_flags = self._exclusive_create_flags(node.value)
            for name in name_targets:
                self._set(name, t)
                self._set_path_like(name, path_like)
                self._set_archive_kind(name, archive_kind)
                self._set_basename_sanitized(name, basename_san)
                self._set_symlink_sensitive(name, symlink_sens)
                self._set_handler_request(name, handler_req)
                self._set_os_open_write_flags(name, write_flags)
                self._set_os_open_exclusive(name, excl_flags)
        for tgt in node.targets:
            if not isinstance(tgt, ast.Name):
                self._note_possible(tgt, node.value)
        self.generic_visit(node)
        for tgt in node.targets:
            self._track_serving_facts(tgt, node.value)

    def _track_possible(self, name, value, tainted):
        if tainted and self._is_the_data(value):
            self._possible_stack[-1].add(name)
        elif (
            any(name in possible for possible in self._possible_stack)
            and self._flow_fact_is_tainted(value)
        ):
            # A check only this rule knows made the value safe, or it is the
            # result of a lookup. Either way the name lost the data itself.
            self._forget_possible(name)

    def visit_AnnAssign(self, node):
        self._record_safety_tokens(node)
        if node.value:
            t = self.is_tainted(node.value)
            if isinstance(node.target, ast.Name):
                self._track_possible(node.target.id, node.value, t)
            path_like = self._is_path_like_expr(node.value)
            if isinstance(node.target, ast.Name):
                self._set(node.target.id, t)
                self._set_path_like(node.target.id, path_like)
                self._set_basename_sanitized(
                    node.target.id, self._is_basename_sanitized_expr(node.value)
                )
                self._set_symlink_sensitive(
                    node.target.id, self._is_symlink_sensitive_expr(node.value)
                )
                self._set_handler_request(
                    node.target.id, self._mentions_handler_request(node.value)
                )
                self._set_os_open_write_flags(
                    node.target.id, _node_mentions(node.value, OS_OPEN_WRITE_FLAGS)
                )
                self._set_os_open_exclusive(
                    node.target.id, self._exclusive_create_flags(node.value)
                )
        self.generic_visit(node)
        if node.value is not None:
            self._track_serving_facts(node.target, node.value)

    def visit_AugAssign(self, node):
        self._record_safety_tokens(node)
        self.generic_visit(node)
        self._note_possible(node.target, node.value)

    def visit_If(self, node):
        self._record_safety_tokens(node.test)
        when_true = self._validation_names(node.test, True)
        when_false = self._validation_names(node.test, False)
        if not when_true and not when_false:
            self.generic_visit(node)
            self._clear_filename_matched(node)
            return
        self.visit(node.test)
        self._visit_block(node.body, when_true)
        self._visit_block(node.orelse, when_false)
        if when_false and self._leaves_function(node.body):
            self._current_validated().update(when_false)
        self._clear_filename_matched(node)

    def _leaves_function(self, body):
        return _body_terminates(body) and not self._ends_in_replaced_call(body[-1])

    def _ends_in_replaced_call(self, statement):
        """``statement`` calls something this file itself named ``abort`` or
        ``exit``, and that something can return."""
        call = statement.value if isinstance(statement, ast.Expr) else None
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            return False
        name = call.func.id
        function = self._current_function()
        values = list(self._module_bindings.get(name, ()))
        if function is not None:
            values += scope_bindings(function).get(name, ())
        if any(
            value is not None
            and getattr(value, "attr", getattr(value, "id", None))
            not in _TERMINATING_CALLEES
            for value in values
        ):
            return True
        helper = self._module_functions.get(name)
        return helper is not None and not _body_terminates(helper.body)

    def _clear_filename_matched(self, node):
        """After a top-level ``if`` that rejects every value but one made of
        filename characters, that name cannot carry a separator or dot."""
        function = self._current_function()
        if (
            function is None
            or node.orelse
            or not any(statement is node for statement in function.body)
            or not self._leaves_function(node.body)
        ):
            return
        for name in self._filename_matched(node.test, function):
            self._set(name, False)
            self._forget_possible(name)

    def _scope_binding(self, function, name):
        if function is not None:
            key = id(function)
            bindings = self._function_bindings.get(key)
            if bindings is None:
                bindings = scope_bindings(function)
                self._function_bindings[key] = bindings
            if name in bindings:
                values = bindings[name]
                if len(values) == 1:
                    return values[0]
                return None
        if name in self._global_names:
            return None
        values = self._module_bindings.get(name)
        if values and len(values) == 1:
            return values[0]
        return None

    def _filename_matched(self, test, function):
        # A helper's regex import belongs to that helper, even while its
        # return value is being checked from another function's call site.
        imports = {}
        if function is not None:
            key = id(function)
            imports = self._function_import_aliases.get(key)
            if imports is None:
                imports = module_level_imports(function)
                self._function_import_aliases[key] = imports
        module_call_functions = set()

        def binding(name):
            value = self._scope_binding(function, name)
            module_values = self._module_bindings.get(name)
            if (
                isinstance(value, ast.Call)
                and module_values
                and len(module_values) == 1
                and value is module_values[0]
            ):
                # filename_match_subject also asks canonical() about the
                # factory of a bound compiled pattern. That call was written
                # at module level, so helper-local imports do not describe it.
                module_call_functions.add(id(value.func))
            return value

        def canonical(node):
            if id(node) in module_call_functions:
                return self._prefix_module_canonical(node)
            name = prefix_dotted(node)
            if name is not None:
                head, _, rest = name.partition(".")
                if head in imports and head not in self._module_rebound:
                    base = imports[head]
                    return f"{base}.{rest}" if rest else base
            return self._prefix_scope_canonical(node, function)

        def call_names(call):
            subject = filename_match_subject(call, binding, canonical)
            if isinstance(subject, ast.Name) and native_text_name(
                subject.id, function, binding
            ):
                return {subject.id}
            return set()

        return names_when(test, False, call_names)

    @staticmethod
    def _is_constant_dict_expr(expr) -> bool:
        if not isinstance(expr, ast.Dict) or not expr.values:
            return False
        return all(
            key is not None
            and isinstance(key, ast.Constant)
            and isinstance(val, ast.Constant)
            and isinstance(val.value, (str, bytes, int, float, bool, type(None)))
            for key, val in zip(expr.keys, expr.values)
        )

    def _read_only_dict_reference(self, node) -> bool:
        parent = self._path_parents.get(id(node))
        if isinstance(parent, ast.Subscript):
            return parent.value is node and isinstance(parent.ctx, ast.Load)
        if not isinstance(parent, ast.Attribute) or parent.attr not in _DICT_READ_METHODS:
            return False
        call = self._path_parents.get(id(parent))
        return isinstance(call, ast.Call) and call.func is parent

    def _literal_dict_bindings(self, fn):
        bindings = scope_bindings(fn)
        candidates = {}
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
            elif isinstance(stmt, ast.AnnAssign):
                target = stmt.target
            else:
                continue
            if isinstance(target, ast.Name) and self._is_constant_dict_expr(stmt.value):
                if bindings.get(target.id) == [stmt.value]:
                    candidates[target.id] = stmt
        return candidates

    def _unescaped_literal_dicts(self, fn):
        candidates = self._literal_dict_bindings(fn)
        if not candidates:
            return frozenset()
        for node in ast.walk(fn):
            if _can_inspect_dictionary_bindings(node):
                return frozenset()
            if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
                continue
            binding = candidates.get(node.id)
            if binding is None:
                continue
            if _binding_position(node) <= _binding_position(binding):
                candidates.pop(node.id)
            elif not self._read_only_dict_reference(node):
                candidates.pop(node.id)
        return frozenset(candidates)

    def _local_constant_dict_is_safe(self, fn, name: str) -> bool:
        if fn not in self._constant_dicts_by_scope:
            self._constant_dicts_by_scope[fn] = self._unescaped_literal_dicts(fn)
        return name in self._constant_dicts_by_scope[fn]

    def _is_constant_dict_receiver(self, receiver):
        if not isinstance(receiver, ast.Name):
            return self._is_constant_dict_expr(receiver)
        fn = self._current_function()
        return fn is not None and self._local_constant_dict_is_safe(fn, receiver.id)

    def _local_constant_dict_get_default(self, node: ast.Call):
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "get":
            return _NOT_CONST_DICT_GET
        if not 1 <= len(node.args) <= 2 or node.keywords:
            return _NOT_CONST_DICT_GET
        if any(isinstance(arg, ast.Starred) for arg in node.args):
            return _NOT_CONST_DICT_GET
        if not self._is_constant_dict_receiver(node.func.value):
            return _NOT_CONST_DICT_GET
        return node.args[1] if len(node.args) == 2 else None

    def _is_filename_validator_call(self, node):
        """A call to a same-module function that only returns a name it
        proved to be filename characters."""
        if not isinstance(node.func, ast.Name) or len(node.args) != 1 or node.keywords:
            return False
        name = node.func.id
        helper = self._module_functions.get(name)
        if helper is None or name in self._global_names:
            return False
        if "*" in self._module_bindings or len(self._module_bindings.get(name, ())) != 1:
            return False
        function = self._current_function()
        if function is not None:
            key = id(function)
            bindings = self._function_bindings.get(key)
            if bindings is None:
                bindings = scope_bindings(function)
                self._function_bindings[key] = bindings
            if name in bindings:
                return False
        known = self._filename_validators.get(name)
        if known is None:
            known = self._filename_validators[name] = validated_return(
                helper,
                lambda test: self._filename_matched(test, helper),
                self._leaves_function,
            )
        return known

    def visit_Assert(self, node):
        names = self._validation_names(node.test, True)
        self.generic_visit(node)
        if names:
            self._current_validated().update(names)

    def _visit_block(self, statements, validated=None):
        if validated:
            self.branch_validated.append(set(validated))
        try:
            for statement in statements:
                self.visit(statement)
        finally:
            if validated:
                self.branch_validated.pop()

    # -- containment / allowlist facts for file-serving sinks ---------------

    def _current_validated(self):
        return self.validated_stack[-1]

    def _is_validated_name(self, name):
        if name in self._current_validated():
            return True
        return any(name in names for names in self.branch_validated)

    def _is_normalized_expr(self, node):
        """The whole value is a normalized path, not just one part of it."""
        node = _unwrap_str_call(node)
        if isinstance(node, ast.Call):
            return _callee_last(node) in _NORMALIZER_CALLEES
        if isinstance(node, ast.Name):
            return node.id in self.normalized_stack[-1]
        return False

    def _track_serving_facts(self, target, value):
        if not isinstance(target, ast.Name):
            return
        name = target.id
        self._forget_validation(name)
        if self._is_normalized_expr(value):
            self.normalized_stack[-1].add(name)
        else:
            self.normalized_stack[-1].discard(name)
        if _callee_last(value) in _FILE_OBJECT_CALLEES:
            self.file_object_stack[-1].add(name)
        else:
            self.file_object_stack[-1].discard(name)

    def _validation_names(self, test, holds):
        """Names a containment or allowlist check vouches for when ``test``
        evaluates to ``holds``. ``a or b`` holding proves only what both
        prove; ``a and b`` failing likewise."""
        return polarity_names(
            self._inline_bound_checks(test), holds, self._containment_call_names
        )

    def _inline_bound_checks(self, test):
        """``common = os.path.commonpath([...])`` then ``if common != base``:
        read the comparison through a name bound once to a containment call,
        when every name that call reads is itself bound once (a later
        rebinding of the checked path must not inherit the check)."""
        function = self._current_function()
        if function is None:
            return test
        bindings = self._function_bindings.get(id(function))
        if bindings is None:
            bindings = scope_bindings(function)
            self._function_bindings[id(function)] = bindings

        def bound_check(node):
            if not isinstance(node, ast.Name):
                return None
            values = bindings.get(node.id)
            if not values or len(values) != 1 or not isinstance(values[0], ast.Call):
                return None
            call = values[0]
            if not self._containment_call_names(call):
                return None
            for name in _names_in(call):
                if len(bindings.get(name, ())) > 1:
                    return None
            return call

        def rewrite(node):
            # Only the shapes polarity_names reads; everything else is shared.
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                operand = rewrite(node.operand)
                return node if operand is node.operand else ast.UnaryOp(op=node.op, operand=operand)
            if isinstance(node, ast.BoolOp):
                values = [rewrite(value) for value in node.values]
                if all(new is old for new, old in zip(values, node.values)):
                    return node
                return ast.BoolOp(op=node.op, values=values)
            if isinstance(node, ast.Compare):
                sides = [node.left, *node.comparators]
                replaced = [bound_check(side) or side for side in sides]
                if all(new is old for new, old in zip(replaced, sides)):
                    return node
                return ast.Compare(left=replaced[0], ops=node.ops, comparators=replaced[1:])
            return node

        return rewrite(test)

    def _containment_call_names(self, call):
        if _callee_last(call) == "commonpath":
            elements = _commonpath_elements(call)
            return {
                name
                for element in elements
                if self._is_normalized_expr(element)
                for name in _names_in(element)
            }
        if not isinstance(call.func, ast.Attribute):
            return set()
        if call.func.attr not in _CONTAINMENT_METHODS:
            return set()
        if call.func.attr == "startswith" and not self._separator_prefix(call):
            return set()
        receiver = _unwrap_str_call(call.func.value)
        if not self._is_normalized_expr(receiver):
            return set()
        return _names_in(receiver)

    def _separator_prefix(self, call):
        """``startswith`` proves containment only for a prefix that ends at a
        separator: ``/srv/files2`` also starts with ``/srv/files``."""
        if len(call.args) != 1 or call.keywords:
            return False
        return ends_with_separator(
            call.args[0],
            self._prefix_binding,
            self._prefix_canonical,
            self._prefix_module_binding,
            self._prefix_module_canonical,
        )

    def _prefix_module_binding(self, name):
        """The module-level value of ``name``: a tuple's members belong to the
        scope that declared them, not to the scope doing the check."""
        if name in self._global_names:
            return AMBIGUOUS_BINDING
        return binding_value(self._module_bindings.get(name))

    def _prefix_binding(self, name):
        function = self._current_function()
        if function is not None:
            key = id(function)
            bindings = self._function_bindings.get(key)
            if bindings is None:
                bindings = scope_bindings(function)
                self._function_bindings[key] = bindings
            if name in bindings:
                return binding_value(bindings[name])
        if name in self._global_names:
            return AMBIGUOUS_BINDING
        return binding_value(self._module_bindings.get(name))

    def _prefix_canonical(self, node):
        return self._prefix_scope_canonical(node, self._current_function())

    def _prefix_scope_canonical(self, node, function):
        name = prefix_dotted(node)
        if name is None:
            return None
        if function is not None:
            key = id(function)
            bindings = self._function_bindings.get(key)
            if bindings is None:
                bindings = scope_bindings(function)
                self._function_bindings[key] = bindings
            if name.split(".", 1)[0] in bindings:
                return None
        return self._prefix_module_canonical(node)

    def _prefix_module_canonical(self, node):
        name = prefix_dotted(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        if head in self._module_rebound or "*" in self._module_rebound:
            return None
        base = self._module_import_aliases.get(head)
        if base is None:
            return None
        if rest:
            return f"{base}.{rest}"
        return base

    def _is_path_argument(self, node):
        if isinstance(node, ast.Name):
            return node.id not in self.file_object_stack[-1]
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.JoinedStr)):
            return True
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, (ast.Div, ast.Add, ast.Mod))
        if isinstance(node, ast.Call):
            if _qualified_name(node) in _PATH_PRODUCING_CALLS:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in _PATH_PRODUCING_METHODS
            ):
                return True
            qn = _qualified_name(node) or ""
            if qn in PATH_SANITIZERS:
                return True
            # request.args.get("p"), os.environ.get("P"), os.getenv("P"), input()
            head = qn.split(".", 1)[0]
            return head in {"request", "req"} or qn in {
                "os.getenv",
                "os.environ.get",
                "input",
            }
        return False

    def _path_is_contained(self, node):
        names = _names_in(node)
        tainted_names = {
            child.id
            for child in ast.walk(node)
            if isinstance(child, ast.Name)
            and child.id in names
            and not self._get_basename_sanitized(child.id)
            and self._name_is_tainted(child)
        }
        if not tainted_names:
            return False
        if not all(self._is_validated_name(name) for name in tainted_names):
            return False
        # A check on one path variable does not validate new request input
        # appended at the sink, even when the variable itself is contained.
        direct_sources = self.untrusted_sources.for_function(
            self._current_function()
        ).direct_sources_in(node)
        return not any(not is_operator_source(source) for source in direct_sources)

    def _flag_file_response(self, node, canonical):
        keyword, position = FILE_RESPONSE_SINKS[canonical]
        path_expr = _bound_argument(node, position, keyword)
        if path_expr is None or not self._is_path_argument(path_expr):
            return
        if not self.is_tainted(path_expr):
            return
        if self._path_is_contained(path_expr):
            return
        sink_name = canonical.rsplit(".", 1)[-1]
        sink = f"filesystem path served by {sink_name}()"
        evidence = self._untrusted_path_evidence(path_expr, sink, traversal=True)
        if evidence is None:
            return
        self._emit_path_traversal(
            node,
            path_expr,
            f"Possible path traversal: untrusted path served by {sink_name}(); "
            "resolve it and check it stays under the base directory.",
            sink,
            evidence,
        )

    def _current_safety(self):
        if not self.safety_stack:
            self._push()
        return self.safety_stack[-1]

    def _mark_safety(self, key):
        self._current_safety()[key] = True

    @staticmethod
    def _safety_token_for_node(child) -> tuple[str | None, bool]:
        child_type = type(child)
        if child_type is ast.Name:
            return _SAFETY_TOKEN_MAP.get(child.id), True
        if child_type is ast.Constant:
            token = child.value if isinstance(child.value, str) else None
            return (_SAFETY_TOKEN_MAP.get(token) if token is not None else None), True
        if child_type is ast.Attribute:
            return _SAFETY_TOKEN_MAP.get(child.attr), False
        return None, False

    def _record_safety_tokens(self, node):
        safety = self._current_safety()
        if all(safety.values()):
            return
        stack = [node]
        while stack:
            child = stack.pop()
            flag, is_leaf = self._safety_token_for_node(child)
            if flag is not None:
                safety[flag] = True
            if not is_leaf:
                stack.extend(ast.iter_child_nodes(child))

    def _has_symlink_write_guard(self):
        safety = self._current_safety()
        return (
            safety["symlink_guard"]
            or safety["nofollow"]
            or safety["regular_file"]
            or safety["containment"]
        )

    def _has_symlink_read_path_guard(self):
        safety = self._current_safety()
        return (
            safety["symlink_guard"]
            or safety["nofollow"]
            or safety["regular_file"]
            or safety["containment"]
        )

    def _has_symlink_read_guard(self):
        safety = self._current_safety()
        return self._has_symlink_read_path_guard() and (
            safety["bounded_read"] or safety["regular_file"]
        )

    def _archive_provider_is(self, node, expected):
        if not isinstance(node, ast.Call):
            return False
        name = _qualified_name(node)
        return (
            name is not None
            and self.untrusted_sources.resolved_import(self._current_function(), name)
            == expected
            and provider_binding_is_stable(
                expected, self.untrusted_sources.module, self.file_path,
                getattr(self, "project_root", None),
            )
        )

    def _path_of_archive_member(self, node, member):
        if not isinstance(node, ast.Call) or len(node.args) != 1 or node.keywords:
            return False
        arg = node.args[0]
        return (
            isinstance(arg, ast.Attribute)
            and arg.attr == "name"
            and _name_is(arg.value, member)
            and self._archive_provider_is(node, "pathlib.Path")
        )

    def _archive_path_operand(self, node, member, path_binding):
        return _name_is(node, path_binding) or self._path_of_archive_member(node, member)

    def _archive_path_rejection(self, term, member, path_binding):
        method = _no_arg_method(term)
        if method is not None and method.attr == "is_absolute":
            if self._archive_path_operand(method.value, member, path_binding):
                return "absolute"
        if not self._rejects_archive_parent_part(term):
            return None
        parts = term.comparators[0]
        if self._archive_path_operand(parts.value, member, path_binding):
            return "parent"
        return None

    @staticmethod
    def _rejects_archive_parent_part(term):
        if not isinstance(term, ast.Compare) or len(term.ops) != 1:
            return False
        if not isinstance(term.ops[0], ast.In):
            return False
        if not (isinstance(term.left, ast.Constant) and term.left.value == ".."):
            return False
        parts = term.comparators[0]
        return isinstance(parts, ast.Attribute) and parts.attr == "parts"

    def _archive_rejection_facts(self, term, member, path_binding):
        method = _no_arg_method(term)
        if method is not None and _name_is(method.value, member):
            return {"issym": {"symlink"}, "islnk": {"hardlink"}}.get(method.attr)
        if isinstance(term, ast.UnaryOp) and isinstance(term.op, ast.Not):
            method = _no_arg_method(term.operand)
            if method is not None and _name_is(method.value, member):
                if method.attr in {"isreg", "isfile"}:
                    return {"symlink", "hardlink"}
        path_fact = self._archive_path_rejection(term, member, path_binding)
        return {path_fact} if path_fact else None

    def _archive_member_body(self, loop, member, archive):
        first = loop.body[0]
        if not isinstance(first, ast.Assign):
            return None, loop.body
        if len(first.targets) != 1 or not isinstance(first.targets[0], ast.Name):
            return None, ()
        name = first.targets[0].id
        if name in {member, archive} or not self._path_of_archive_member(first.value, member):
            return None, ()
        return name, loop.body[1:]

    @staticmethod
    def _archive_loop_member(loop, archive):
        if not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Name) or loop.orelse:
            return None
        method = _no_arg_method(loop.iter)
        if method is None or method.attr != "getmembers" or not _name_is(method.value, archive):
            return None
        member = loop.target.id
        return member if member != archive else None

    def _archive_loop_validates_members(self, loop, archive):
        member = self._archive_loop_member(loop, archive)
        if member is None:
            return False
        path_binding, guard_stmts = self._archive_member_body(loop, member, archive)
        return self._archive_guard_facts(guard_stmts, member, path_binding) == _ARCHIVE_REJECTION_FACTS

    def _archive_guard_facts(self, guard_stmts, member, path_binding):
        facts = set()
        for stmt in guard_stmts:
            terms = _rejecting_archive_terms(stmt)
            if not terms:
                return frozenset()
            for term in terms:
                proven = self._archive_rejection_facts(term, member, path_binding)
                if proven is None:
                    return frozenset()
                facts.update(proven)
        return facts

    def _tar_extractall_statement(self, node):
        method = node.func
        if not (
            isinstance(method, ast.Attribute)
            and isinstance(method.value, ast.Name)
            and method.attr == "extractall"
        ):
            return None
        if len(node.args) > 1 or any(isinstance(arg, ast.Starred) for arg in node.args):
            return None
        if any(keyword.arg != "path" for keyword in node.keywords):
            return None
        stmt = self._path_parents.get(id(node))
        return stmt if isinstance(stmt, ast.Expr) and stmt.value is node else None

    def _has_archive_guard(self, node):
        """A rejecting loop over this native tar's members directly precedes extraction."""
        stmt = self._tar_extractall_statement(node)
        if stmt is None:
            return False
        context = self._path_parents.get(id(stmt))
        if not (
            isinstance(context, ast.With)
            and len(context.items) == 1
            and len(context.body) >= 2
            and context.body[1] is stmt
        ):
            return False
        archive = node.func.value.id
        item = context.items[0]
        if not _name_is(item.optional_vars, archive):
            return False
        writes, computed = self._attribute_writes
        if computed or writes & _ARCHIVE_GUARD_METHODS:
            return False
        return self._archive_provider_is(item.context_expr, "tarfile.open") and (
            self._archive_loop_validates_members(context.body[0], archive)
        )

    def _path_needs_symlink_protection(self, node):
        return not self._only_fixed_choices(node) and (
            _is_interpolated_string(node)
            or self.is_tainted(node)
            or self._is_symlink_sensitive_expr(node)
        )

    def _locally_bound(self, name):
        return any(name in env for env in self.env_stack)

    def _os_flag(self, leaf):
        """The ``os`` module flag a name or attribute is, or None: an
        unshadowed ``os`` import, not a parameter or local of the same name,
        and no attribute write that could replace it."""
        flag = None
        if isinstance(leaf, ast.Attribute) and isinstance(leaf.value, ast.Name):
            if self.import_aliases.get(leaf.value.id) == "os" and not self._locally_bound(leaf.value.id):
                flag = leaf.attr
        elif isinstance(leaf, ast.Name):
            qualified = self.import_aliases.get(leaf.id, "")
            parts = qualified.split(".")
            if len(parts) == 2 and parts[0] == "os" and not self._locally_bound(leaf.id):
                flag = parts[1]
        if flag is None:
            return None
        names, computed = self._attribute_writes
        if computed or flag in names:
            return None
        return flag

    def _exclusive_create_flags(self, node):
        """``os.O_CREAT | os.O_EXCL``: the open fails on any existing final
        component, a symlink included, so it never follows one."""
        leaves = _bit_or_leaves(node)
        if leaves is None:
            return False
        flags = set()
        for leaf in leaves:
            flag = self._os_flag(leaf)
            if flag is not None:
                flags.add(flag)
        return OS_OPEN_EXCLUSIVE_FLAGS <= flags

    def _os_open_is_exclusive(self, node):
        flags = _bound_argument(node, 1, "flags")
        if flags is None:
            return False
        if self._exclusive_create_flags(flags):
            return True
        if isinstance(flags, ast.Name):
            return self._get_os_open_exclusive(flags.id)
        return False

    def _os_open_uses_write_flags(self, node):
        flags = _bound_argument(node, 1, "flags")
        if flags is None:
            return False
        if _node_mentions(flags, OS_OPEN_WRITE_FLAGS):
            return True
        if isinstance(flags, ast.Name):
            return self._get_os_open_write_flags(flags.id)
        return False

    def _os_open_is_directory_read(self, node):
        """A proven O_DIRECTORY descriptor cannot consume file contents.

        This restricts the opened object type, not the path: traversal checks
        still apply. Unknown flags and getattr(..., 0) fallbacks establish no
        directory guarantee, and spelling a flag never proves its provider.
        """
        flags = _bound_argument(node, 1, "flags")
        leaves = _bit_or_leaves(flags)
        if not leaves:
            return False
        resolved = {self._os_flag(leaf) for leaf in leaves}
        if not {"O_DIRECTORY", "O_RDONLY"} <= resolved:
            return False
        if not resolved <= {"O_DIRECTORY", "O_RDONLY", "O_CLOEXEC"}:
            return False
        names = [(node.func, "os.open")]
        names.extend((leaf, f"os.{self._os_flag(leaf)}") for leaf in leaves)
        for expression, qualified in names:
            name = _expr_name(expression)
            if not name or not self._import_names_are_stable(name):
                return False
            if self.untrusted_sources.resolved_import(
                self._current_function(), name
            ) != qualified:
                return False
            if not provider_binding_is_stable(
                qualified,
                self.untrusted_sources.module,
                self.file_path,
                getattr(self, "project_root", None),
            ):
                return False
        return True

    def _add_finding(self, node, rule_id, severity, message, evidence=None, path_expr=None):
        key = (rule_id, getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
        if key in self._emitted:
            return
        self._emitted.add(key)
        finding = {
            "rule_id": rule_id,
            "severity": severity,
            "message": message,
            "file": str(self.file_path),
            "line": node.lineno,
            "col": node.col_offset,
            "symbol": self._current_symbol(),
        }
        if evidence:
            finding["metadata"] = {"security_evidence": evidence}
        _mark_helper_parameter(finding, evidence, path_expr)
        self._attach_receiver_proof(node, finding)
        self.findings.append(finding)

    def _attach_receiver_proof(self, node, finding):
        proof = self._receiver_proofs.get(id(node))
        if proof is not None:
            finding.setdefault("metadata", {})["receiver_resolution"] = proof

    def _receiver_proof(self, node):
        proof = self._receiver_proofs.get(id(node))
        if self.receiver_resolver is not None:
            try:
                proof = self.receiver_resolver.resolve_call(node)
            except Exception:
                proof = None
        if not isinstance(proof, dict):
            proof = {
                "status": "unknown",
                "effects": {"filesystem": "unknown", "database": "unknown"},
                "limitations": ["Receiver resolution unavailable."],
            }
        self._receiver_proofs[id(node)] = proof
        return proof

    def _method_path_operand(self, node):
        """A proven wrapper's file argument differs from a Path receiver.

        Unknown implementations retain the old conservative check. Only a
        resolved non-Path implementation with no filesystem effect is skipped.
        """
        proof = self._receiver_proof(node)
        if proof.get("status") != "resolved" or not proof.get("receiver_is_non_path"):
            return node.func.value, True
        effect = proof.get("effects", {}).get("filesystem")
        if effect == "none":
            return None, True
        if effect == "wrapped_path_argument":
            index = proof.get("path_argument_index")
            if type(index) is int and 0 <= index < len(node.args):
                return node.args[index], False
            name = proof.get("path_argument_name")
            if isinstance(name, str):
                for keyword in node.keywords:
                    if keyword.arg == name:
                        return keyword.value, False
        return node.func.value, True

    def _source_evidence(self, node, path_expr, sink):
        return self.untrusted_sources.evidence(
            self._current_function(),
            path_expr,
            sink=sink,
            missing_guard="resolved-path containment check against a fixed base",
            evidence_kind="python_path_taint",
        )

    def _has_open_world_parameter(self, path_expr, facts):
        """A helper's parameters may have callers outside this source file."""
        function = self._current_function()
        if function is None or entrypoint_decorator(function):
            return False
        args = getattr(function, "args", None)
        if args is None:
            return False
        params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        if args.vararg:
            params.append(args.vararg)
        if args.kwarg:
            params.append(args.kwarg)
        params = [param for param in params if param.arg not in {"self", "cls"}]
        if not params:
            return False
        # A direct operator source is independent of unused helper parameters.
        # A derived name cannot establish that independence with this index.
        direct = facts.direct_sources_in(path_expr)
        if direct and all(is_operator_source(source) for source in direct):
            used_params = {param.arg for param in params} & _names_in(path_expr)
            if not used_params:
                return False
        return True

    def _untrusted_path_evidence(self, path_expr, sink, *, traversal=False):
        """Evidence for an unsafe path; None only when its source is proven safe.

        Every function parameter is tainted for flow tracking, but a helper
        that opens the path it was handed may be called from a remote entry
        point in another module. Keep findings when the source is unknown;
        suppress only paths proven to come from the program operator."""
        evidence = self._source_evidence(None, path_expr, sink)
        if not self.REPORT_ONLY_UNTRUSTED_SOURCES:
            return evidence if evidence is not None else {}
        facts = self.untrusted_sources.for_function(self._current_function())
        all_sources = (
            facts.traversal_sources_in(path_expr)
            if traversal
            else facts.sources_in(path_expr)
        )
        remote_sources = [
            source for source in all_sources if not is_operator_source(source)
        ]
        if remote_sources:
            if evidence is None:
                return {}
            evidence["sources"] = (
                remote_sources
                + [source for source in all_sources if is_operator_source(source)]
            )[:4]
            if evidence["source"] != remote_sources[0]:
                evidence["source"] = remote_sources[0]
                evidence["path"] = [
                    f"untrusted input from {remote_sources[0]}",
                    f"reaches {sink}",
                ]
            return evidence
        if self._has_open_world_parameter(path_expr, facts):
            return _HelperParameterEvidence()
        if self._mentions_handler_request(path_expr):
            return _HelperParameterEvidence()
        if evidence is None:
            return {}
        return None

    def _emit_path_traversal(self, node, path_expr, message, sink, evidence=None):
        finding = {
            "rule_id": "SKY-D215",
            "severity": "HIGH",
            "message": message,
            "file": str(self.file_path),
            "line": node.lineno,
            "col": node.col_offset,
            "symbol": self._current_symbol(),
        }
        if evidence is None:
            evidence = self._source_evidence(node, path_expr, sink)
        if evidence:
            finding["metadata"] = {"security_evidence": evidence}
        _mark_helper_parameter(finding, evidence, path_expr)
        self._attach_receiver_proof(node, finding)
        self.findings.append(finding)

    def _record_cli_path(self, node, path_expr):
        """Send direct operator arguments to caller resolution, never to raw alerts."""
        if self.cli_paths is None:
            return
        if isinstance(path_expr, ast.Attribute) and isinstance(path_expr.value, ast.Name):
            facts = self.untrusted_sources.for_function(self._current_function())
            sources = facts.traversal_sources_in(path_expr)
            if not sources or not all(label.startswith("CLI arguments `") for label in sources):
                return
        elif isinstance(path_expr, ast.Subscript) and _expr_name(path_expr.value) == "sys.argv":
            facts = self.untrusted_sources.for_function(self._current_function())
            if facts.traversal_sources_in(path_expr) != ["`sys.argv`"]:
                return
        else:
            return
        if self._only_fixed_choices(path_expr) or self._path_is_contained(path_expr):
            return
        self.cli_paths.append({
            "rule_id": "SKY-D215",
            "severity": "HIGH",
            "message": "A command-line argument selects a filesystem path. Verify who controls the command line.",
            "file": str(self.file_path),
            "line": node.lineno,
            "col": node.col_offset,
            "symbol": self._current_symbol(),
            "metadata": {
                "path_operand": _path_operand_location(path_expr),
                "path_source": "cli_argument",
            },
        })

    def _flag_if_tainted_path(self, node, path_expr, *, proven_only=False):
        """``proven_only``: the source must be known, a bare parameter is not enough."""
        if self._cfg_expr_proven_safe(path_expr, node):
            return
        is_interp = _is_interpolated_string(path_expr)
        is_tainted = self.is_tainted(path_expr)

        if not (is_interp or is_tainted):
            self._record_cli_path(node, path_expr)
            return
        if self._only_fixed_choices(path_expr):
            return
        if self._path_is_contained(path_expr):
            return
        if self._portable_filename(path_expr):
            return
        sink = "filesystem path operation"
        evidence = self._untrusted_path_evidence(path_expr, sink, traversal=True)
        if evidence is None:
            self._record_cli_path(node, path_expr)
            return
        if proven_only and not evidence:
            return
        self._emit_path_traversal(
            node,
            path_expr,
            "Possible path traversal: tainted filesystem path",
            sink,
            evidence,
        )

    def _portable_filename(self, expr):
        """A final filename with actual string-method separator removal.

        This deliberately proves only the sink's operand. Treating a cleaned
        component as globally safe would hide a later URL decode. Dot segments
        require a fixed affix, and portable paths must remove drive colons and
        both separators. Symlink rules still examine the original source.
        """
        original = expr
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
            and isinstance(expr.func.value, ast.Constant)
            and isinstance(expr.func.value.value, str)
            and not any(isinstance(arg, ast.Starred) for arg in expr.args)
            and all(kw.arg is not None for kw in expr.keywords)
        ):
            named = {kw.arg: kw.value for kw in expr.keywords}
            parts = []
            position = 0
            try:
                for literal, field, spec, conversion in Formatter().parse(
                    expr.func.value.value
                ):
                    parts.append(ast.Constant(value=literal))
                    if field is None:
                        continue
                    if spec or conversion:
                        return False
                    if field == "":
                        value = expr.args[position]
                        position += 1
                    elif field.isdecimal():
                        value = expr.args[int(field)]
                    elif field.isidentifier():
                        value = named[field]
                    else:
                        return False
                    parts.append(ast.FormattedValue(value=value, conversion=-1))
            except (ValueError, IndexError, KeyError):
                return False
            expr = ast.JoinedStr(values=parts)
        if not isinstance(expr, ast.JoinedStr):
            return False
        separators = (
            {"/"} if self._posix_filename_branch(original) else {"/", "\\", ":"}
        )
        literals = [
            part.value for part in expr.values if isinstance(part, ast.Constant)
        ]
        if any(
            not isinstance(text, str) or any(char in text for char in separators)
            for text in literals
        ):
            return False
        if not any(char != "." for text in literals for char in text):
            return False

        def removed(value, depth=0):
            if depth > 8 or not isinstance(value, ast.Call) or value.keywords:
                return None
            method = value.func
            if not isinstance(method, ast.Attribute) or method.attr != "replace":
                return None
            if (
                isinstance(method.value, ast.Name)
                and method.value.id == "str"
                and id(method.value) in self._builtin_string_refs
            ):
                # Unbound str.replace uses the real descriptor even for a str
                # subclass that overrides its own .replace method.
                if len(value.args) != 3:
                    return None
                prior = removed(value.args[0], depth + 1) or set()
                old, new = value.args[1:]
            else:
                if len(value.args) != 2:
                    return None
                prior = removed(method.value, depth + 1)
                if prior is None:
                    return None
                old, new = value.args
            if not (
                isinstance(old, ast.Constant)
                and old.value in {"/", "\\", ":"}
                and isinstance(new, ast.Constant)
                and isinstance(new.value, str)
                and not any(char in new.value for char in "/\\:")
            ):
                return None
            return prior | {old.value}

        formatted = [
            part for part in expr.values if isinstance(part, ast.FormattedValue)
        ]
        return bool(formatted) and all(
            part.conversion == -1
            and part.format_spec is None
            and (removed(part.value) or set()) >= separators
            for part in formatted
        ) and provider_binding_is_stable(
            "builtins.str.replace",
            self.untrusted_sources.module,
            self.file_path,
            getattr(self, "project_root", None),
        )

    def _posix_filename_branch(self, expr):
        """Only an actual stdlib platform guard establishes POSIX semantics."""
        current = expr
        while id(current) in self._path_parents:
            parent = self._path_parents[id(current)]
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return False
            if isinstance(parent, ast.If) and current in parent.body:
                test = parent.test
                if (
                    isinstance(test, ast.Compare)
                    and len(test.ops) == 1
                    and isinstance(test.ops[0], ast.Eq)
                    and len(test.comparators) == 1
                    and isinstance(test.comparators[0], ast.Constant)
                    and test.comparators[0].value == "posix"
                ):
                    name = _expr_name(test.left)
                    resolved = self.untrusted_sources.resolved_import(
                        self._current_function(), name
                    )
                    if (
                        resolved == "os.name"
                        and self._import_names_are_stable(name)
                        and self._sanitizer_is_unpatched("os.name")
                        and provider_binding_is_stable(
                            "os.name",
                            self.untrusted_sources.module,
                            self.file_path,
                            getattr(self, "project_root", None),
                        )
                    ):
                        return True
            current = parent
        return False

    def _flag_symlink_write_if_unsafe(self, node, path_expr):
        if not self._path_needs_symlink_protection(path_expr):
            return
        if self._has_symlink_write_guard():
            return
        evidence = self._untrusted_path_evidence(path_expr, "filesystem write")
        if evidence is None:
            return
        self._add_finding(
            node,
            SYMLINK_WRITE_RULE,
            "HIGH",
            "Possible symlink-following write on attacker-controlled path; reject symlinks or open with O_NOFOLLOW and containment checks.",
            evidence,
            path_expr,
        )

    def visit_With(self, node):
        self._record_bounded_handles(node)
        self.generic_visit(node)

    def visit_AsyncWith(self, node):
        self._record_bounded_handles(node)
        self.generic_visit(node)

    def _record_bounded_handles(self, node):
        for item in node.items:
            if isinstance(item.optional_vars, ast.Name):
                self._set_archive_kind(
                    item.optional_vars.id, self._archive_kind(item.context_expr)
                )
            if isinstance(item.context_expr, ast.Call) and _handle_reads_bounded(
                item.optional_vars, node.body, self._constant_sizes
            ):
                self._bounded_opens.add(id(item.context_expr))

    def _flag_symlink_read_if_unsafe(self, node, path_expr):
        if not self._path_needs_symlink_protection(path_expr):
            return
        bounded = id(node) in self._bounded_opens
        if self._has_symlink_read_guard() or (
            bounded and self._has_symlink_read_path_guard()
        ):
            return
        evidence = self._untrusted_path_evidence(path_expr, "filesystem read")
        if evidence is None:
            return
        message = (
            "Possible symlink-following read on attacker-controlled path; require a regular in-root file."
            if bounded
            else "Possible symlink-following or unbounded read on attacker-controlled path; require a regular in-root file and a size cap."
        )
        self._add_finding(node, SYMLINK_READ_RULE, "MEDIUM", message, evidence, path_expr)

    def _flag_archive_extract_if_unsafe(self, node):
        if self._has_archive_guard(node):
            return
        self._add_finding(
            node,
            ARCHIVE_EXTRACTION_RULE,
            "HIGH",
            "Unsafe archive extraction can write through traversal paths or symlink members; validate members before extraction.",
        )

    def _flag_open_operations(self, node, path_expr, *, bound_method=False):
        modes = None
        if self.path_open_modes is not None:
            try:
                modes = self.path_open_modes.modes(node, bound_method=bound_method)
            except Exception:
                modes = None
        if _exclusive_create_modes(modes):
            return
        may_read = modes is None
        may_write = modes is None
        if modes is not None:
            literal_update_mode = "+" in _call_mode(node, bound_method=bound_method)
            for mode in modes:
                if "r" in mode and "+" not in mode:
                    may_read = True
                if "+" in mode:
                    # Unobserved reads do not prove a resolved name or
                    # expression is write-only. Keep its existing read check;
                    # literal update modes only add a demonstrated read.
                    if not literal_update_mode or self._update_handle_is_read(node):
                        may_read = True
                if _mode_writes(mode):
                    may_write = True
        if may_write:
            self._flag_symlink_write_if_unsafe(node, path_expr)
        if may_read:
            self._flag_symlink_read_if_unsafe(node, path_expr)

    def _update_handle_is_read(self, node):
        if self.update_handle_reads is None:
            return False
        try:
            return self.update_handle_reads.observed(node)
        except Exception:
            return False

    def _path_arguments(self, node, name):
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"rename", "replace"}:
            if self._is_path_like_expr(node.func.value):
                return node.args[:1]
        function = self.untrusted_sources.resolved_import(self._current_function(), name or "")
        return path_arguments(node, function)

    def visit_Call(self, node: ast.Call):
        qn = _qualified_name(node)
        method_sink = isinstance(node.func, ast.Attribute) and node.func.attr in {
            *self.PATHLIB_WRITE_METHODS, *self.PATHLIB_READ_METHODS, "open"
        }
        method_operand = None
        bound_path_method = True
        if method_sink:
            method_operand, bound_path_method = self._method_path_operand(node)
        archive_method = _archive_call_name(node)
        first_path = None
        if qn in FIRST_PATH_PARAMETERS:
            first_path = _bound_argument(node, 0, FIRST_PATH_PARAMETERS[qn])
        else:
            first_path = saved_path(node, self._current_function())
        other_paths = [
            path for path in self._path_arguments(node, qn) if path is not first_path
        ]

        if archive_method and self._archive_extraction_is_reportable(node):
            self._flag_archive_extract_if_unsafe(node)

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in self.PATHLIB_SINK_METHODS
            and self._is_path_like_expr(node.func.value)
            and (not method_sink or method_operand is not None)
        ):
            self._flag_if_tainted_path(
                node, node.func.value, proven_only=node.func.attr in _PROVEN_ONLY_METHODS
            )

        if first_path is not None:
            self._flag_if_tainted_path(node, first_path)
        for path in other_paths:
            self._flag_if_tainted_path(node, path, proven_only=True)

        canonical = self._canonical_call_name(node)
        if canonical == "shutil.unpack_archive" and not _unpack_filter_is_safe(node):
            self._flag_archive_extract_if_unsafe(node)
        if canonical in FILE_RESPONSE_SINKS:
            self._flag_file_response(node, canonical)

        if method_sink:
            operand = method_operand
            if operand is None:
                self._record_safety_tokens(node)
                self.generic_visit(node)
                return
            if node.func.attr in self.PATHLIB_WRITE_METHODS:
                self._flag_symlink_write_if_unsafe(node, operand)
            elif node.func.attr in self.PATHLIB_READ_METHODS:
                self._flag_symlink_read_if_unsafe(node, operand)
            elif node.func.attr == "open":
                self._flag_open_operations(
                    node, operand, bound_method=bound_path_method
                )

        if qn == "open" and first_path is not None:
            self._flag_open_operations(node, first_path)

        if qn == "os.open" and first_path is not None:
            if (
                not _node_mentions(node, {"O_NOFOLLOW"})
                and not self._current_safety()["nofollow"]
                and not self._os_open_is_exclusive(node)
            ):
                if self._os_open_uses_write_flags(node):
                    self._flag_symlink_write_if_unsafe(node, first_path)
                elif not self._os_open_is_directory_read(node):
                    self._flag_symlink_read_if_unsafe(node, first_path)

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "relative_to"
            and self._is_normalized_expr(node.func.value)
        ):
            # Path.relative_to raises ValueError outside the base.
            self._current_validated().update(_names_in(node.func.value))

        self._record_safety_tokens(node)
        self.generic_visit(node)


class _CheckedPathRecorder(_PathFlowChecker):
    """Notes which arguments are proven paths where each call runs."""

    def __init__(self, file_path):
        super().__init__(file_path, [], sanitizers=PATH_SANITIZERS)
        self.checked = set()

    def visit_Call(self, node):
        for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
            for part in ast.walk(argument):
                if isinstance(part, _PATH_VALUES) and self._is_checked_path(part, node):
                    self.checked.add(id(part))
        super().visit_Call(node)

    def _is_cleaned_call(self, call):
        return self._is_sanitizer_call(call) or self._is_filename_validator_call(call)

    def _is_checked_path(self, value, call):
        return (
            is_traversal_safe_value(value)
            or self._is_basename_sanitized_expr(value)
            or (isinstance(value, ast.Call) and self._is_cleaned_call(value))
            or self._path_is_contained(value)
            or self._cfg_expr_proven_safe(value, call)
        )


def checked_path_values(tree, file_path, project_root=None):
    """Ids of the call arguments, and parts of them, that stay inside a folder
    the program chose."""
    recorder = _CheckedPathRecorder(file_path)
    recorder.project_root = project_root
    recorder.visit(tree)
    return recorder.checked


class _ContainmentProbeChecker(_PathFlowChecker):
    """Visits module-level statements and the target function only."""

    def visit_FunctionDef(self, node):
        if node is self._probe_target:
            return super().visit_FunctionDef(node)
        return None

    def visit_AsyncFunctionDef(self, node):
        if node is self._probe_target:
            return super().visit_AsyncFunctionDef(node)
        return None

    def visit_ClassDef(self, node):
        return None

    def _taint_params(self, fn):
        super()._taint_params(fn)
        if fn is self._probe_target:
            for argument in _function_arguments(fn):
                if argument not in self._probe_tainted:
                    self._set_trusted_parameter(argument)

    def visit_Return(self, node):
        if self._current_function() is self._probe_target:
            value = node.value
            self._probe_returns.append(
                value is None
                or not self.is_tainted(value)
                or self._path_is_contained(value)
            )
        self.generic_visit(node)


def _function_arguments(fn):
    arguments = fn.args
    names = [
        argument.arg
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
    ]
    if arguments.vararg:
        names.append(arguments.vararg.arg)
    if arguments.kwarg:
        names.append(arguments.kwarg.arg)
    return names


# Project helpers proven to return only contained paths:
# (root, path, name, tainted params) -> bool. In-progress keys read as False.
_CONTAINMENT_PROOFS: dict = {}
_CONTAINMENT_ACTIVE: set = set()
_CONTAINMENT_MAX_ACTIVE = 4
_PARSED_HELPER_MODULES: dict = {}
# A long-lived process (editor, MCP server) scans again after edits: the
# analyzer clears these per run, and parsed files are keyed by their stat.
_MAX_CACHED_ENTRIES = 4096
_MAX_HELPER_BYTES = 2_000_000


def reset_containment_proofs() -> None:
    _CONTAINMENT_PROOFS.clear()
    _CONTAINMENT_ACTIVE.clear()
    _PARSED_HELPER_MODULES.clear()
    _UNIQUE_FUNCTIONS.clear()
    _HELPER_NAMESPACES.clear()


def _bounded(cache):
    if len(cache) >= _MAX_CACHED_ENTRIES:
        cache.clear()
    return cache


def _parsed_module(path, project_root):
    """Parse only bounded, regular project sources without following symlinks."""
    if not project_root:
        return None
    try:
        root = Path(project_root).resolve(strict=True)
        candidate = Path(os.path.abspath(path))
        candidate.relative_to(root)
        # Check before cache hits too: replacing a helper with a symlink must
        # not reuse a proof from the previous, regular project source.
        if candidate.resolve(strict=True) != candidate:
            return None
        stat = candidate.stat()
    except (OSError, RuntimeError, ValueError):
        return None
    key = (
        str(root),
        str(candidate),
        stat.st_mtime_ns,
        stat.st_ctime_ns,
        stat.st_size,
        stat.st_ino,
        stat.st_dev,
    )
    cached = _PARSED_HELPER_MODULES.get(key)
    if cached is None:
        try:
            source = read_project_text_no_symlink(
                root, candidate, max_bytes=_MAX_HELPER_BYTES
            )
            cached = (
                ast.parse(source, filename=str(candidate))
                if source is not None
                else False
            )
        except (OSError, SyntaxError, ValueError, UnicodeDecodeError):
            cached = False
        _bounded(_PARSED_HELPER_MODULES)[key] = cached
    return cached or None


_UNIQUE_FUNCTIONS: dict = {}
_HELPER_NAMESPACES: dict = {}
_CALLABLE_REPLACEMENT_ATTRIBUTES = frozenset(
    {"__code__", "__defaults__", "__kwdefaults__", "__call__"}
)


def _helper_namespace_is_stable(tree, dotted, file_path=None):
    """Source-visible namespace or callable mutation invalidates body proofs.

    Attribute writes are checked independent of receiver spelling, so an
    alias to a function or project module cannot hide its replacement.
    """
    if not isinstance(tree, ast.Module):
        return False
    cache_key = (id(tree), str(file_path))
    entry = _HELPER_NAMESPACES.get(cache_key)
    if entry is None or entry[0] is not tree:
        dynamic, rebound = module_rebinding(tree, module_name_for(file_path) if file_path else None)
        attributes, computed = attribute_write_names(tree)
        global_names = _module_tree_facts(tree).global_names
        entry = (
            tree,
            dynamic or computed or has_mock_api_patching(tree),
            rebound | attributes | global_names,
            attributes,
        )
        _bounded(_HELPER_NAMESPACES)[cache_key] = entry
    return (
        not entry[1]
        and not set(dotted.split(".")) & entry[2]
        and not _CALLABLE_REPLACEMENT_ATTRIBUTES & entry[3]
    )


def _unique_module_function(tree, name, file_path=None):
    """The one module-level ``def name`` that nothing else in the module
    rebinds; None for anything ambiguous."""
    index = _UNIQUE_FUNCTIONS.get(id(tree))
    if index is None or index[0] is not tree:
        defs = {}
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(statement.name, []).append(statement)
        index = (tree, defs, None, {})
        _bounded(_UNIQUE_FUNCTIONS)[id(tree)] = index
    tree_ref, defs, bindings, resolved = index
    if name in resolved:
        return resolved[name]
    nodes = defs.get(name)
    if not nodes or len(nodes) != 1 or nodes[0].decorator_list:
        resolved[name] = None
        return None
    if bindings is None:
        bindings = scope_bindings(tree_ref)
        _UNIQUE_FUNCTIONS[id(tree)] = (tree_ref, defs, bindings, resolved)
    result = (
        nodes[0]
        if len(bindings.get(name, ())) == 1
        and _helper_namespace_is_stable(tree_ref, name, file_path)
        else None
    )
    resolved[name] = result
    return result


def _module_file(project_root, dotted):
    if not project_root or not dotted:
        return None
    base = os.path.join(str(project_root), *dotted.split("."))
    for candidate in (base + ".py", os.path.join(base, "__init__.py")):
        if os.path.isfile(candidate):
            return candidate
    return None


# A proof that cannot finish is not a proof: the call stays unsanitized.
_PROOF_ERRORS = (
    RecursionError, MemoryError, ValueError, TypeError, AttributeError,
    KeyError, IndexError, OSError, SyntaxError,
)  # fmt: skip
_CONTAINMENT_CALLEES = frozenset({"commonpath", "relative_to", "is_relative_to", "startswith"})


def _checks_containment(function):
    """Cheap syntax filter before a full probe: the body calls a
    containment check itself."""
    callees = {
        _callee_last(node) for node in ast.walk(function) if isinstance(node, ast.Call)
    }
    return bool(callees & _CONTAINMENT_CALLEES) and bool(callees & _NORMALIZER_CALLEES)


def _own_returns(function):
    pending = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Return):
            yield node
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        pending.extend(ast.iter_child_nodes(node))


def _module_import_aliases(tree, file_path, project_root):
    """name -> dotted module or ``module.attr`` for module-level imports."""
    aliases = {}
    package = None
    if project_root:
        relative = os.path.relpath(os.path.dirname(str(file_path)), str(project_root))
        package = "" if relative == "." else relative.replace(os.sep, ".")
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
        elif isinstance(statement, ast.ImportFrom):
            module = statement.module or ""
            if statement.level:
                if package is None:
                    continue
                parts = package.split(".") if package else []
                if statement.level - 1 > len(parts):
                    continue
                base = parts[: len(parts) - (statement.level - 1)]
                module = ".".join([*base, module] if module else base)
            for alias in statement.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{module}.{alias.name}"
    return aliases


def _resolve_helper_call(call, tree, file_path, project_root, scope=None):
    """(file, def) for ``f(...)``, ``mod.f(...)`` or ``pkg.mod.f(...)`` that
    names a unique module-level project function."""
    func = call.func
    dotted = _qualified_name(call)
    if not dotted or not _helper_namespace_is_stable(tree, dotted, file_path):
        return None
    head = dotted.split(".", 1)[0]
    if scope is not None and head in scope_bindings(scope):
        return None
    if isinstance(func, ast.Name):
        local = _unique_module_function(tree, func.id, file_path)
        if local is not None:
            return str(file_path), local
    head, _, rest = dotted.partition(".")
    if len(scope_bindings(tree).get(head, ())) != 1:
        return None
    target = _module_import_aliases(tree, file_path, project_root).get(head)
    if target is None:
        return None
    resolved = f"{target}.{rest}" if rest else target
    if not _helper_namespace_is_stable(tree, resolved, file_path):
        return None
    module_name, _, function_name = resolved.rpartition(".")
    helper_file = _module_file(project_root, module_name)
    if helper_file is None:
        return None
    helper_tree = _parsed_module(helper_file, project_root)
    helper = _unique_module_function(helper_tree, function_name, helper_file) if helper_tree else None
    return (helper_file, helper) if helper is not None else None


def _prove_wrapper(file_path, tree, function, tainted, project_root):
    """Every return passes only parameters and literals straight into a
    project function that is itself proven for the tainted parameters."""
    returns = list(_own_returns(function))
    if not returns:
        return False
    parameters = set(_function_arguments(function))
    for node in returns:
        call = node.value
        if not isinstance(call, ast.Call):
            return False
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
            keyword.arg is None for keyword in call.keywords
        ):
            return False
        for value in [*call.args, *(keyword.value for keyword in call.keywords)]:
            if not (
                isinstance(value, ast.Constant)
                or (isinstance(value, ast.Name) and value.id in parameters)
            ):
                return False
            if isinstance(value, ast.Name) and len(scope_bindings(function).get(value.id, ())) != 1:
                return False
        located = _resolve_helper_call(call, tree, file_path, project_root, function)
        if located is None:
            return False
        helper_file, helper = located
        helper_parameters = [
            argument.arg for argument in (*helper.args.posonlyargs, *helper.args.args)
        ]
        known = set(_function_arguments(helper))
        passed = set()
        for index, value in enumerate(call.args):
            if index >= len(helper_parameters):
                return False
            if isinstance(value, ast.Name) and value.id in tainted:
                passed.add(helper_parameters[index])
        for keyword in call.keywords:
            if keyword.arg not in known:
                return False
            if isinstance(keyword.value, ast.Name) and keyword.value.id in tainted:
                passed.add(keyword.arg)
        if passed and not _prove_containment(
            helper_file, helper.name, frozenset(passed), project_root
        ):
            return False
    return True


def _prove_containment(file_path, name, tainted, project_root):
    """Whether ``name`` (module-level in ``file_path``) returns only paths
    that are untainted or contained when exactly ``tainted`` params are."""
    key = (str(project_root), str(file_path), name, tainted)
    cached = _CONTAINMENT_PROOFS.get(key)
    if cached is not None:
        return cached
    _bounded(_CONTAINMENT_PROOFS)
    # Fewer tainted parameters cannot taint a return more, so a proof with
    # every parameter tainted holds for each subset.
    tree = _parsed_module(file_path, project_root)
    target = _unique_module_function(tree, name, file_path) if tree is not None else None
    if target is None:
        _CONTAINMENT_PROOFS[key] = False
        return False
    everything = frozenset(_function_arguments(target))
    if tainted != everything and _prove_containment(
        file_path, name, everything, project_root
    ):
        _CONTAINMENT_PROOFS[key] = True
        return True
    if key in _CONTAINMENT_ACTIVE or len(_CONTAINMENT_ACTIVE) >= _CONTAINMENT_MAX_ACTIVE:
        return False
    if not _checks_containment(target):
        _CONTAINMENT_ACTIVE.add(key)
        try:
            verdict = _prove_wrapper(file_path, tree, target, tainted, project_root)
        except _PROOF_ERRORS:
            verdict = False
        finally:
            _CONTAINMENT_ACTIVE.discard(key)
        _CONTAINMENT_PROOFS[key] = verdict
        return verdict
    _CONTAINMENT_ACTIVE.add(key)
    try:
        probe = _ContainmentProbeChecker(str(file_path), [], sanitizers=PATH_SANITIZERS)
        probe.project_root = project_root
        probe._probe_target = target
        probe._probe_tainted = tainted
        probe._probe_returns = []
        probe.visit(tree)
        verdict = bool(probe._probe_returns) and all(probe._probe_returns)
    except _PROOF_ERRORS:
        verdict = False
    finally:
        _CONTAINMENT_ACTIVE.discard(key)
    _CONTAINMENT_PROOFS[key] = verdict
    return verdict


def scan(tree, file_path, findings, *, project_root=None, cli_paths=None):
    try:
        checker = _PathFlowChecker(file_path, findings, sanitizers=PATH_SANITIZERS)
        checker.project_root = project_root
        checker.cli_paths = cli_paths
        checker.visit(tree)
    except Exception as e:
        print(f"Path traversal analysis failed for {file_path}: {e}", file=sys.stderr)
