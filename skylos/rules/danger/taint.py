import ast
from pathlib import Path

from skylos.rules.danger.checked_annotations import CHOICE, SCALAR
from skylos.rules.danger.constant_refutation import refutation_enabled
from skylos.rules.danger.module_namespace import (
    attribute_write_names,
    module_name_for,
    module_rebinding,
)
from skylos.rules.danger.import_proof import provider_binding_is_stable
from skylos.rules.danger.route_parameter_types import route_parameter_types

# ``bleach.linkify`` only adds links and ``cgi.escape`` leaves quotes alone,
# so neither is listed.
XSS_SANITIZERS = {
    "Markup.escape",
    "bleach.clean",
    "django.utils.html.conditional_escape",
    "django.utils.html.escape",
    "flask.escape",
    "html.escape",
    "jinja2.escape",
    "markupsafe.Markup.escape",
    "markupsafe.escape",
    "nh3.clean",
    "tornado.escape.xhtml_escape",
    "werkzeug.utils.escape",
    "xml.sax.saxutils.escape",
}

CMD_SANITIZERS = {
    "shlex.quote",
    "shlex.join",
}

URL_SANITIZERS = {
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
    "_safe_sync_url",
    "_safe_whoami_url",
    "_validate_api_request_url",
    "_validate_artifact_upload_url",
    "_validate_github_oidc_request_url",
}

# A call that passes one of these arguments may not sanitize:
# ``quote(url, safe=":/")`` keeps the scheme and host separators.
_SANITIZER_DISABLING_ARGS = {
    "urllib.parse.quote": (1, "safe"),
    "urllib.parse.quote_plus": (1, "safe"),
}

PATH_SANITIZERS = {
    "os.path.basename",
    "pathlib.PurePath.name",
    "safe_join",
    "werkzeug.utils.safe_join",
    "werkzeug.security.safe_join",
    "werkzeug.utils.secure_filename",
    "werkzeug.secure_filename",
    "flask.helpers.safe_join",
    "_resolve_analysis_target",
    "_resolve_policy_path",
    "_resolve_repo_link_path",
    "_resolve_github_actions_scan_path",
    "_resolve_snippet_path",
    "_result_path",
}


# Web frameworks whose module exports a context-local request object.
REQUEST_PROXY_MODULES = frozenset({"flask", "quart", "bottle"})
_REQUEST_PROXY_QUALIFIED = frozenset(
    f"{module}.request" for module in REQUEST_PROXY_MODULES
)
# Request fields on Django CBV / DRF ``self.request.*``.
_CBV_REQUEST_FIELDS = frozenset(
    {
        "GET",
        "POST",
        "COOKIES",
        "META",
        "FILES",
        "headers",
        "body",
        "data",
        "query_params",
    }
)
# Tornado RequestHandler untrusted input accessors on ``self``.
_TORNADO_REQUEST_METHODS = frozenset(
    {
        "get_argument",
        "get_query_argument",
        "get_body_argument",
        "get_arguments",
        "get_query_arguments",
        "get_body_arguments",
        "get_cookie",
    }
)
# Request fields the server fills from its own routing table, not from text
# the client sends: the matched endpoint and blueprint names and URL rule.
_SERVER_DEFINED_REQUEST_FIELDS = frozenset(
    {"endpoint", "blueprint", "blueprints", "url_rule"}
)


def _is_cbv_request_member(node: ast.AST) -> bool:
    """``self.request.GET[...]`` / ``self.request.data`` in Django CBV / DRF."""
    parts: list[str | None] = []
    current = node
    while isinstance(current, (ast.Attribute, ast.Subscript)):
        parts.append(current.attr if isinstance(current, ast.Attribute) else None)
        current = current.value
    if not isinstance(current, ast.Name) or current.id != "self":
        return False
    parts.reverse()
    return (
        len(parts) >= 2
        and parts[0] == "request"
        and parts[1] in _CBV_REQUEST_FIELDS
    )


def _is_tornado_request_call(node: ast.AST) -> bool:
    """``self.get_argument(...)`` and related Tornado request getters."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "self"
        and node.func.attr in _TORNADO_REQUEST_METHODS
    )


def _reads_server_defined_request_field(node) -> bool:
    """``request.endpoint`` (or ``flask.request.endpoint``) and what is read
    from it: a route name chosen by the application, not attacker text."""
    fields = []
    current = node
    while isinstance(current, (ast.Attribute, ast.Subscript)):
        if isinstance(current, ast.Attribute):
            fields.append(current.attr)
        else:
            fields.append(None)
        current = current.value
    fields.reverse()
    # [request, field, ...] for a bare proxy; [request, field] after a module.
    if fields and fields[0] == "request":
        fields = fields[1:]
    return bool(fields) and fields[0] in _SERVER_DEFINED_REQUEST_FIELDS


def _resolve_call_name(node: ast.Call):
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


class TaintVisitor(ast.NodeVisitor):
    # Checkers that index imports set this.
    untrusted_sources = None
    # A checker that sets this also accepts a sanitizer imported by name
    # (``from os.path import basename``) as its qualified entry. Only path
    # traversal opts in: elsewhere a sanitizer is not proof without the
    # context checks a checker may lack (an escaped value in an ``href``).
    resolve_sanitizer_imports = False
    # Only checkers that opt in consult CFG facts for a particular sink.
    cfg_sink_mask = 0

    def __init__(self, file_path, findings, sanitizers=None):
        self.file_path = file_path
        self.findings = findings
        self.env_stack = [{}]
        self.sources = {"input", "request"}
        self.request_obj = "request"
        self._symbol_stack = ["<module>"]
        self._function_stack: list[ast.AST] = []
        self.sanitizers = sanitizers or set()
        self._root_tree: ast.Module | None = None
        self._cfg_engine = None
        self._defer_cfg_queries = False

    def visit(self, node):
        if isinstance(node, ast.Module):
            self._root_tree = node
        return super().visit(node)

    def _current_cfg_result(self):
        if not self.cfg_sink_mask:
            return None
        from skylos.rules.danger.cfg_taint import (
            cfg_taint_enabled,
            get_module_cfg_taint_engine,
        )

        if not cfg_taint_enabled():
            return None
        tree = self._scanned_module()
        if tree is None:
            return None
        if self._cfg_engine is None or self._cfg_engine.tree is not tree:
            project_root = getattr(self, "project_root", None) or getattr(
                self, "_project_root", None
            )
            if project_root is not None:
                try:
                    project_root = Path(project_root)
                except (TypeError, ValueError):
                    project_root = None
            self._cfg_engine = get_module_cfg_taint_engine(
                tree, self.file_path, project_root=project_root
            )
        return self._cfg_engine.analyze_function(self._current_function() or tree)

    def _is_cfg_unreachable(self, node: ast.AST, *, result=None) -> bool:
        if result is None:
            result = self._current_cfg_result()
        return (
            result is not None
            and result.is_node_unreachable(node)
            and refutation_enabled()
        )

    @staticmethod
    def _cfg_defer_constant_argument(fact, mask) -> bool:
        # The existing refuter owns constant SQL and command certificates,
        # including retaining findings when the refutation pass is disabled.
        from skylos.rules.danger.cfg_taint import TAINT_CMD, TAINT_SQL

        return mask in (TAINT_SQL, TAINT_CMD) and fact.is_constant_argument()

    def _cfg_expr_proven_safe(
        self,
        expr: ast.AST,
        context_node: ast.AST | None = None,
        sink_mask: int | None = None,
        *,
        universal_only: bool = False,
    ) -> bool:
        result = self._current_cfg_result()
        if result is None or result.aborted_budget:
            return False
        context = context_node if context_node is not None else expr
        if self._is_cfg_unreachable(context, result=result):
            return True
        mask = self.cfg_sink_mask if sink_mask is None else sink_mask
        fact = result.expr_fact_at(expr, context)
        if (
            fact is None
            or fact.is_tainted_for(mask)
            or self._cfg_defer_constant_argument(fact, mask)
        ):
            return False
        if universal_only:
            from skylos.rules.danger.cfg_taint import _UNIVERSAL_SAFE

            return bool(fact.safe_flags & _UNIVERSAL_SAFE)
        return fact.is_proven_safe_for(mask)

    def _cfg_expr_is_tainted(
        self,
        expr: ast.AST,
        context_node: ast.AST | None = None,
        sink_mask: int | None = None,
    ) -> bool | None:
        result = self._current_cfg_result()
        if result is None:
            return None
        context = context_node if context_node is not None else expr
        if self._is_cfg_unreachable(context, result=result):
            return False
        mask = self.cfg_sink_mask if sink_mask is None else sink_mask
        return result.expr_is_tainted_for(expr, context, mask)

    def _current_symbol(self):
        if self._symbol_stack:
            return self._symbol_stack[-1]
        else:
            return "<module>"

    def _current_function(self):
        stack = getattr(self, "_function_stack", None)
        return stack[-1] if stack else None

    def _push(self):
        self.env_stack.append({})

    def _pop(self):
        if self.env_stack:
            self.env_stack.pop()

    def _set(self, name, tainted):
        if not self.env_stack:
            self._push()
        self.env_stack[-1][name] = bool(tainted)

    def _get(self, name):
        for env in reversed(self.env_stack):
            if name in env:
                return env[name]
        return False

    def _taint_params(self, fn: ast.AST):
        args = []
        if hasattr(fn, "args") and fn.args:
            args.extend(getattr(fn.args, "posonlyargs", []) or [])
            args.extend(getattr(fn.args, "args", []) or [])
            args.extend(getattr(fn.args, "kwonlyargs", []) or [])

            if fn.args.vararg:
                args.append(fn.args.vararg)
            if fn.args.kwarg:
                args.append(fn.args.kwarg)

        enforced = self._enforced_parameters(fn)
        for a in args:
            name = getattr(a, "arg", None)
            if not name:
                continue
            if name in ("self", "cls"):
                continue
            self._set(name, name not in enforced)

    def _scanned_module(self):
        return (
            self._root_tree
            or getattr(self, "_tree", None)
            or getattr(self.untrusted_sources, "module", None)
        )

    def _enforced_parameters(self, fn):
        module = self._scanned_module()
        return route_parameter_types(module).scalars(fn) if module else frozenset()

    def _import_names_are_stable(self, call_name: str) -> bool:
        """The module cannot swap ``call_name`` out behind its import: no star
        import, ``exec``/``eval``, namespace write (``globals()[...] =``,
        ``vars()``, ``__globals__``, a module ``__dict__``) or ``setattr`` on
        the module object."""
        module = getattr(self.untrusted_sources, "module", None)
        if module is None:
            return False
        cached = getattr(self, "_module_rebinding_cache", None)
        if cached is None or cached[0] is not module:
            cached = (module, module_rebinding(module, module_name_for(self.file_path)))
            self._module_rebinding_cache = cached
        dynamic, rebound = cached[1]
        return not dynamic and not any(part in rebound for part in call_name.split("."))

    def _sanitizer_is_unpatched(self, qualified: str) -> bool:
        """No attribute write in the module could have replaced ``qualified``
        on its library module before the import (``os.path.basename = ...``
        followed by ``from os.path import basename``)."""
        module = getattr(self.untrusted_sources, "module", None)
        cached = getattr(self, "_attribute_writes_cache", None)
        if cached is None or cached[0] is not module:
            cached = (module, attribute_write_names(module))
            self._attribute_writes_cache = cached
        names, computed = cached[1]
        return not computed and qualified.rsplit(".", 1)[-1] not in names

    def _is_sanitizer_call(self, node: ast.Call) -> bool:
        call_name = _resolve_call_name(node)
        if not call_name:
            return False
        if self.resolve_sanitizer_imports:
            if self.untrusted_sources is None:
                return False
            if not self._import_names_are_stable(call_name):
                return False
            call_name = self.untrusted_sources.resolved_import(
                self._current_function(), call_name
            )
            if call_name not in self.sanitizers:
                return False
            if not self._sanitizer_is_unpatched(call_name):
                return False
            if not provider_binding_is_stable(
                call_name,
                self.untrusted_sources.module,
                self.file_path,
                getattr(self, "project_root", None),
            ):
                return False
        elif call_name not in self.sanitizers:
            return False
        disabling = _SANITIZER_DISABLING_ARGS.get(call_name)
        if disabling is None:
            return True
        position, keyword = disabling
        return len(node.args) <= position and not any(
            kw.arg == keyword or kw.arg is None for kw in node.keywords
        )

    def _is_request_proxy_link(
        self, current: ast.AST, inner: ast.Name, sources
    ) -> bool:
        module = sources.resolved_import(self._current_function(), inner.id)
        if isinstance(current, ast.Attribute) and current.attr == "request":
            return (
                module in REQUEST_PROXY_MODULES
                and self._import_names_are_stable(f"{inner.id}.request")
            )
        return (
            module in _REQUEST_PROXY_QUALIFIED
            and self._import_names_are_stable(inner.id)
        )

    def _is_module_request_proxy(self, node) -> bool:
        """``flask.request.form[...]`` or ``from flask import request as r; r.args[...]``:
        the request proxy read through its module or an alias is the same source
        as ``from flask import request``. Only a proven import of a module
        that exports a request-local proxy counts; ``urllib.request`` and a
        local object that happens to have a ``request`` attribute do not."""
        sources = self.untrusted_sources
        if sources is None:
            return False
        current = node
        while isinstance(current, (ast.Attribute, ast.Subscript)):
            inner = current.value
            if isinstance(inner, ast.Name):
                return self._is_request_proxy_link(current, inner, sources)
            current = inner
        return False

    def _is_enforced_field(self, node: ast.Attribute) -> bool:
        module = self._scanned_module()
        if module is None:
            return False
        kind = route_parameter_types(module).field(self._current_function(), node)
        return kind in {SCALAR, CHOICE}

    def _env_taint(self, node):
        """Use the checker's AST rules without starting a CFG solve."""
        if not self.cfg_sink_mask or self._defer_cfg_queries:
            return self.is_tainted(node)
        self._defer_cfg_queries = True
        try:
            return self.is_tainted(node)
        finally:
            self._defer_cfg_queries = False

    def is_tainted(self, node):
        if not self.cfg_sink_mask or self._defer_cfg_queries:
            return self._ast_is_tainted(node)
        if node is None:
            return False
        result = self._current_cfg_result()
        if result is not None and not result.aborted_budget:
            if self._is_cfg_unreachable(node, result=result):
                return False
            fact = result.expr_fact_at(node, node)
            if fact is not None:
                if fact.is_proven_safe_for(
                    self.cfg_sink_mask
                ) and not self._cfg_defer_constant_argument(fact, self.cfg_sink_mask):
                    return False
                if fact.is_tainted_for(self.cfg_sink_mask):
                    return True
        # Preserve sink overrides when the AST walk recurses on subexpressions.
        self._defer_cfg_queries = True
        try:
            return self._ast_is_tainted(node)
        finally:
            self._defer_cfg_queries = False

    def _member_is_tainted(self, node):
        if isinstance(node, ast.Attribute) and self._is_enforced_field(node):
            return False
        if _is_cbv_request_member(node):
            return True
        base = node.value
        while isinstance(base, (ast.Attribute, ast.Subscript)):
            base = base.value
        if (
            isinstance(base, ast.Name) and base.id == self.request_obj
        ) or self._is_module_request_proxy(node):
            return not _reads_server_defined_request_field(node)
        return self.is_tainted(node.value)

    def _ast_is_tainted(self, node):
        if node is None:
            return False

        if isinstance(node, ast.Await):
            return self.is_tainted(node.value)

        if isinstance(node, ast.JoinedStr):
            return any(
                isinstance(v, ast.FormattedValue) and self.is_tainted(v.value)
                for v in node.values
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        ):
            return (
                self.is_tainted(node.func.value)
                or any(self.is_tainted(arg) for arg in node.args)
                or any(self.is_tainted(k.value) for k in node.keywords)
            )

        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in self.sources
        ):
            return True

        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._member_is_tainted(node)

        if isinstance(node, ast.Name):
            return self._get(node.id)

        if isinstance(node, ast.Call):
            if _is_tornado_request_call(node):
                return True
            if self.sanitizers and self._is_sanitizer_call(node):
                return False

            if isinstance(node.func, ast.Attribute):
                if self.is_tainted(node.func.value):
                    return True

            if any(self.is_tainted(arg) for arg in node.args):
                return True

            if any(self.is_tainted(k.value) for k in node.keywords):
                return True

        return False

    def generic_visit(self, node):
        for field, value in ast.iter_fields(node):
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        self.visit(item)
            elif isinstance(value, ast.AST):
                self.visit(value)

    def visit_FunctionDef(self, node):
        self._push()
        self._symbol_stack.append(node.name)
        self._function_stack.append(node)
        self._taint_params(node)
        self.generic_visit(node)
        self._function_stack.pop()
        self._symbol_stack.pop()
        self._pop()

    def visit_AsyncFunctionDef(self, node):
        self._push()
        self._symbol_stack.append(node.name)
        self._function_stack.append(node)
        self._taint_params(node)
        self.generic_visit(node)
        self._function_stack.pop()
        self._symbol_stack.pop()
        self._pop()

    def visit_ClassDef(self, node):
        self._symbol_stack.append(node.name)
        self.generic_visit(node)
        self._symbol_stack.pop()

    def visit_Assign(self, node):
        t = self._env_taint(node.value)
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                self._set(tgt.id, t)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value:
            t = self._env_taint(node.value)
            if isinstance(node.target, ast.Name):
                self._set(node.target.id, t)
        self.generic_visit(node)
