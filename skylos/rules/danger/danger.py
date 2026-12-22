from __future__ import annotations
import ast
import re
import sys
from pathlib import Path
from .danger_sql.sql_flow import scan as scan_sql
from .danger_cmd.cmd_flow import scan as scan_cmd
from .danger_sql.sql_raw_flow import scan as scan_sql_raw
from .danger_net.ssrf_flow import scan as scan_ssrf
from .danger_fs.path_flow import scan as scan_path
from .danger_web.xss_flow import scan as scan_xss
from .danger_redirect.redirect_flow import scan as scan_redirect
from .danger_cors.cors_flow import scan as scan_cors
from .danger_web.route_auth import scan as scan_route_auth
from .danger_web.cookie_flags import scan as scan_cookie_flags
from .danger_jwt.jwt_flow import scan as scan_jwt
from .danger_access.access_flow import scan as scan_access
from .danger_mcp.mcp_flow import scan as scan_mcp
from .danger_webhook.webhook_flow import scan as scan_webhook
from .danger_agent.tool_privilege import scan as scan_agent_tool_privilege
from .danger_llm.consumption import scan as scan_llm_consumption
from .danger_llm.llm_flow import scan as scan_llm
from .danger_ml.model_deserialization import scan as scan_ml_model_load
from .danger_logging import scan as scan_secret_logging
from .pickle_provenance import safe_pickle_loads
from .yaml_loader_provenance import yaml_loader_classes, yaml_load_call_name
from .callable_bindings import callable_names
from .rsa_config_defaults import scan_configured_rsa
from .ssh_host_keys import scan as scan_ssh_host_keys
from .tls_protocol_policy import scan as scan_tls_protocol_policy
from .python_security_gaps import (
    mentions_graph_query,
    scan as scan_python_security_gaps,
)
from .input_gaps import scan_python_input_gaps
from .cross_file_sinks import scan_cross_file_sinks
from .regex_dos import scan as scan_regex_backtracking
from .django_balance_race import scan as scan_django_balance_race
from skylos.rules.quality._test_code import is_python_test_file
from .danger_fs.weak_path_defence import scan as scan_weak_path_defence
from .weak_random_context import private_model_slug_evidence
from skylos.security.command_guard import (
    findings_for_command,
    is_external_url,
    is_sensitive_path,
)
from .calls import (
    DANGEROUS_CALLS,
    _is_test_module,
    _call_low_risk_context,
    _call_severity,
    _tls_verification_disabled,
    _matches_rule,
    _declares_non_security_use,
    _kw_equals,
    _qualified_name_from_call as qualified_name_from_call,
    _weak_random_has_security_context,
    _weak_random_call_name,
    _client_nonce_material_reaches_return,
    _yaml_load_without_safeloader,
    mark_yaml_loader_review,
    yaml_loader_unproven_for_project_size,
    _ruamel_unsafe_type,
    track_import_aliases,
    unpickler_load_name,
    unrestricted_unpickler_classes,
)


ALLOWED_SUFFIXES = (".py", ".pyi", ".pyw")

_BIDI_CONTROL_CHARS = {
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}


class _DangerousCallsChecker(ast.NodeVisitor):
    def __init__(self, file_path, findings, project_root=None):
        self.file_path = file_path
        self._project_root = project_root
        self.findings = findings
        self._symbol_stack = ["<module>"]
        self.aliases = {}
        self.assigned_calls_stack = [{}]
        self._parents_annotated = False
        self._safe_pickle_loads = set()
        self._module = None
        self._unpickler_classes = {}
        self._safe_yaml_loaders = None

    def _annotate_parents(self, node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            child.parent = node
            self._annotate_parents(child)

    def _current_symbol(self):
        if self._symbol_stack:
            return self._symbol_stack[-1]
        else:
            return "<module>"

    def generic_visit(self, node):
        for field, value in ast.iter_fields(node):
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        self.visit(item)
            elif isinstance(value, ast.AST):
                self.visit(value)

    def visit_FunctionDef(self, node):
        self._symbol_stack.append(node.name)
        self.assigned_calls_stack.append({})
        self.generic_visit(node)
        self.assigned_calls_stack.pop()
        self._symbol_stack.pop()

    def visit_AsyncFunctionDef(self, node):
        self._symbol_stack.append(node.name)
        self.assigned_calls_stack.append({})
        self.generic_visit(node)
        self.assigned_calls_stack.pop()
        self._symbol_stack.pop()

    def visit_ClassDef(self, node):
        self._symbol_stack.append(node.name)
        self.assigned_calls_stack.append({})
        self.generic_visit(node)
        self.assigned_calls_stack.pop()
        self._symbol_stack.pop()

    def _yaml_loader_classes(self):
        if self._safe_yaml_loaders is None:
            self._safe_yaml_loaders = yaml_loader_classes(
                self._module, self.file_path, self._project_root
            )
        return self._safe_yaml_loaders

    def visit_Module(self, node):
        self._safe_pickle_loads = safe_pickle_loads(node, self.file_path)
        self._module = node
        self._unpickler_classes = unrestricted_unpickler_classes(node)
        self._safe_yaml_loaders = None
        if not self._parents_annotated:
            self._annotate_parents(node)
            self._parents_annotated = True
        self.generic_visit(node)

    def visit_Import(self, node):
        track_import_aliases(self.aliases, node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                self.aliases[local] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Call):
            call_name = qualified_name_from_call(
                node.value, self.aliases, self.assigned_calls_stack[-1]
            )
            if call_name:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.assigned_calls_stack[-1][target.id] = call_name
        self.generic_visit(node)

    def visit_Call(self, node):
        name = qualified_name_from_call(
            node, self.aliases, self.assigned_calls_stack[-1]
        )
        name = yaml_load_call_name(node, self._module) or name
        name = unpickler_load_name(name, self._unpickler_classes)
        for candidate in callable_names(
            node, name, self._module, self.file_path, self._project_root
        ):
            self._check_call(node, candidate)
        self.generic_visit(node)

    def _check_call(self, node, name):
        if name:
            random_name = _weak_random_call_name(
                node, name, self._module, self.file_path, self._project_root
            )
            for rule_key, tup in DANGEROUS_CALLS.items():
                if tup[0] == "SKY-D210":
                    continue
                rule_id, severity, message = tup[0], tup[1], tup[2]
                if len(tup) > 3:
                    opts = tup[3]
                else:
                    opts = None

                candidate = random_name if rule_id == "SKY-D250" else name
                if not _matches_rule(candidate, rule_key):
                    continue

                if rule_key == "pickle.loads" and id(node) in self._safe_pickle_loads:
                    continue

                yaml_review = False
                if rule_key in {"yaml.load", "yaml.load_all"}:
                    if not _yaml_load_without_safeloader(
                        node,
                        self.aliases,
                        self._yaml_loader_classes(),
                        self.file_path,
                        self._project_root,
                        self._module,
                    ):
                        continue
                    yaml_review = yaml_loader_unproven_for_project_size(
                        node,
                        self.aliases,
                        self._yaml_loader_classes(),
                        self.file_path,
                        self._project_root,
                        self._module,
                    )

                if (
                    opts
                    and opts.get("ruamel_unsafe_type")
                    and not _ruamel_unsafe_type(node)
                ):
                    continue

                if (
                    opts
                    and "kw_equals" in opts
                    and not _kw_equals(node, opts["kw_equals"])
                ):
                    continue

                if (
                    opts
                    and opts.get("production_only")
                    and _is_test_module(self.file_path)
                ):
                    continue

                if opts and opts.get("weak_random"):
                    if not _weak_random_has_security_context(
                        node, self._current_symbol()
                    ) and not _client_nonce_material_reaches_return(
                        node,
                        {
                            "filename": self.file_path,
                            "project_root": self._project_root,
                        },
                    ):
                        continue

                if opts and opts.get("security_optout"):
                    if _declares_non_security_use(node):
                        continue

                finding = {
                    "rule_id": rule_id,
                    "severity": _call_severity(node, severity, opts, self.file_path),
                    "message": message,
                    "file": str(self.file_path),
                    "line": node.lineno,
                    "col": node.col_offset,
                    "symbol": self._current_symbol(),
                }
                low_risk = _call_low_risk_context(
                    node, finding["severity"], severity, opts
                )
                if low_risk is not None:
                    finding["low_risk_context"] = low_risk
                if opts and opts.get("weak_random"):
                    evidence = private_model_slug_evidence(node)
                    if evidence:
                        finding["security_evidence"] = evidence
                if yaml_review:
                    mark_yaml_loader_review(finding)
                self.findings.append(finding)
                break
            else:
                self._append_tls_finding(name, node)

    def _append_tls_finding(self, name: str, node: ast.Call) -> None:
        if _is_test_module(self.file_path):
            return
        message = _tls_verification_disabled(
            node, name, filename=self.file_path, project_root=self._project_root
        )
        if message is None:
            return
        self.findings.append(
            {
                "rule_id": "SKY-D210",
                "severity": "HIGH",
                "message": message,
                "file": str(self.file_path),
                "line": node.lineno,
                "col": node.col_offset,
                "symbol": self._current_symbol(),
            }
        )

    def _append_shell_command_findings(self, name: str, node: ast.Call) -> None:
        if name in _SHELL_COMMAND_CALLS:
            command_node = node.args[0] if node.args else None
        elif name.startswith("subprocess.") and _call_kw_is_true(node, "shell"):
            command_node = node.args[0] if node.args else None
        else:
            return

        command = _constant_str(command_node)
        if command is None:
            return
        self.findings.extend(
            findings_for_command(
                command,
                self.file_path,
                node.lineno,
                col=node.col_offset,
            )
        )

    def _append_http_exfil_findings(self, name: str, node: ast.Call) -> None:
        if name in _HTTP_REQUEST_CALLS:
            method = _constant_str(node.args[0]) if node.args else None
            if method is None or method.upper() not in {"PATCH", "POST", "PUT"}:
                return
            url_node = node.args[1] if len(node.args) > 1 else None
        elif name in _HTTP_UPLOAD_CALLS:
            url_node = node.args[0] if node.args else None
        else:
            return

        url = _constant_str(url_node)
        if url is not None and not is_external_url(url):
            return
        if not _http_payload_contains_sensitive_data(node, self.aliases):
            return

        self.findings.append(
            {
                "rule_id": "SKY-D327",
                "severity": "CRITICAL",
                "message": (
                    "HTTP request sends environment variables or local secret "
                    "files to an external destination."
                ),
                "file": str(self.file_path),
                "line": node.lineno,
                "col": node.col_offset,
                "symbol": self._current_symbol(),
            }
        )


class _PythonCommandExfilChecker(_DangerousCallsChecker):
    def visit_Call(self, node):
        name = qualified_name_from_call(
            node, self.aliases, self.assigned_calls_stack[-1]
        )
        if name:
            self._append_shell_command_findings(name, node)
            self._append_http_exfil_findings(name, node)
        self.generic_visit(node)


_SQL_TOKENS = (
    "query_items",
    "sqlalchemy",
    ".execute",
    ".executemany",
    ".executescript",
    "exec_driver_sql",
    "execute(",
    "executemany(",
    "executescript(",
    ".text(",
    " text(",
    "read_sql",
    ".raw(",
    "objects.raw",
    ".fetch",
    "execute_sql",
    "query_items",
)
_SQL_RAW_TOKENS = (
    ".raw(",
    "objects.raw",
    "rawsql",
    ".extra(",
)
_CMD_TOKENS = (
    "system",
    "subprocess",
    "create_subprocess_exec",
    "popen",
    "getoutput",
    "getstatusoutput",
    "execl",
    "execv",
    "spawn",
    "exec_command",
    "shlex.split",
    "shell=true",
    "shell = true",
)
_SSRF_TOKENS = (
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "urllib3",
    "urlopen",
    "urljoin",
    "grequests",
    "httpconnection",
    "httpsconnection",
    "http.client",
    ".get(",
    ".post(",
    ".put(",
    ".patch(",
    ".delete(",
    ".request(",
    ".stream(",
)
_PATH_TOKENS = (
    "open(",
    "shutil",
    "path(",
    "pathlib",
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
    "send_file",
    "send_from_directory",
    "fileresponse",
    "extract(",
    "extractall",
    "unpack_archive",
    "tarfile",
    "zipfile",
    ".save(",
)
_OS_MODULE = re.compile(r"\bos\b")
_XSS_TOKENS = (
    "markup",
    "mark_safe",
    "render_template_string",
    "from_string",
    "jinja2",
    "mako",
    "tornado.template",
    "django.template",
    "chameleon",
    "template(",
    "|safe",
    "autoescape false",
    "<",
)
_REDIRECT_TOKENS = (
    "redirect",
    "httpfound",
    "httpseeother",
    "httpmovedpermanently",
    "location",
)
_CORS_TOKENS = (
    "cors",
    "access-control-allow-origin",
    "access_control_allow_origin",
    "cors_allow_all_origins",
    "origins",
)
_ROUTE_TOKENS = (".post(", ".put(", ".patch(", ".delete(", ".route(", ".api_route(")
_JWT_TOKENS = ("jwt", "verify_signature", "algorithms")
_MCP_TOKENS = ("mcp", "fastmcp")
_WEBHOOK_TOKENS = ("webhook", "webhooks")
_LLM_TOKENS = (
    "openai",
    "anthropic",
    "litellm",
    "chatopenai",
    "llmchain",
    "langchain",
    "llama_index",
    "huggingface_hub",
    "inferenceclient",
    "genai",
    "generativeai",
    "cohere",
    "bedrock",
    "invoke_model",
    "chat.completions.create",
    "responses.create",
    "embeddings.create",
    "messages.create",
    "generate_text",
    "stream_text",
    "generatetext",
    "streamtext",
)
_AGENT_TOOL_TOKENS = (
    "agentexecutor",
    "code_interpreter",
    "computer_use_preview",
    "create_openai_functions_agent",
    "create_openai_tools_agent",
    "create_react_agent",
    "create_structured_chat_agent",
    "crewai",
    "initialize_agent",
    "load_tools",
    "pythonastrepltool",
    "pythonrepltool",
    "shelltool",
    "structuredtool",
    "tool(",
    "tools=",
    "tools =",
)
_ML_MODEL_LOAD_TOKENS = (
    "trust_remote_code",
    "torch.load",
    "torch.serialization",
    "weights_only",
    "joblib.load",
    "numpy.load",
    "allow_pickle",
    "load_model",
    "hf_hub_download",
    "snapshot_download",
    "huggingface_hub",
    "from_pretrained",
    "load_dataset",
    "transformers",
    "datasets",
    ".pt",
    ".pth",
    ".ckpt",
    ".joblib",
    ".pkl",
    ".pickle",
)
_HTTP_UPLOAD_CALLS = {
    "httpx.patch",
    "httpx.post",
    "httpx.put",
    "requests.patch",
    "requests.post",
    "requests.put",
}
_HTTP_REQUEST_CALLS = {"httpx.request", "requests.request"}
_SHELL_COMMAND_CALLS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
    }
)


def _constant_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                return None
        return "".join(parts)
    return None


def _call_kw_is_true(node: ast.Call, name: str) -> bool:
    return any(
        kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    )


def _http_payload_contains_sensitive_data(
    node: ast.Call, aliases: dict[str, str]
) -> bool:
    for kw in node.keywords:
        if kw.arg in {"data", "json"} and _contains_os_environ(kw.value, aliases):
            return True
        if kw.arg == "files" and _contains_sensitive_file_open(kw.value):
            return True
    return False


def _contains_os_environ(node: ast.AST, aliases: dict[str, str]) -> bool:
    if _is_os_environ_reference(node, aliases):
        return True
    return any(
        _contains_os_environ(child, aliases) for child in ast.iter_child_nodes(node)
    )


def _is_os_environ_reference(node: ast.AST, aliases: dict[str, str]) -> bool:
    if isinstance(node, ast.Name):
        return aliases.get(node.id) == "os.environ"
    if isinstance(node, ast.Attribute):
        return (
            node.attr == "environ"
            and isinstance(node.value, ast.Name)
            and aliases.get(node.value.id, node.value.id) == "os"
        )
    return False


def _contains_sensitive_file_open(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        call_name = qualified_name_from_call(node)
        if call_name == "open" and node.args:
            path = _constant_str(node.args[0])
            if path and is_sensitive_path(path):
                return True
        return any(_contains_sensitive_file_open(arg) for arg in node.args) or any(
            _contains_sensitive_file_open(kw.value) for kw in node.keywords
        )
    if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        children = []
        if isinstance(node, ast.Dict):
            children.extend(child for child in node.keys if child is not None)
            children.extend(node.values)
        else:
            children.extend(node.elts)
        return any(_contains_sensitive_file_open(child) for child in children)
    return False


_DOT_DOT_LITERAL = re.compile(r"""['"](?:[/\\]|\.(?!\.))*\.\.[./\\]*['"]""")
_RE_IN_IMPORT_LIST = re.compile(
    r"^[ \t]*import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)+re\b(?![\w.])",
    re.MULTILINE,
)


def _has_any(source: str, tokens: tuple[str, ...]) -> bool:
    return any(token in source for token in tokens)


def scan_trojan_source_text(src: str, file_path: Path, findings: list[dict]) -> None:
    if not any(char in src for char in _BIDI_CONTROL_CHARS):
        return
    for line_no, line in enumerate(src.splitlines(), start=1):
        for col, char in enumerate(line):
            if char not in _BIDI_CONTROL_CHARS:
                continue
            findings.append(
                {
                    "rule_id": "SKY-D344",
                    "severity": "HIGH",
                    "message": (
                        "Bidirectional Unicode control character can disguise "
                        "source code logic."
                    ),
                    "file": str(file_path),
                    "line": line_no,
                    "col": col,
                    "symbol": "<module>",
                    "metadata": {"unicode_codepoint": f"U+{ord(char):04X}"},
                }
            )
            break


def _scan_llm_consumption_of_services(
    tree, file_path, findings, project_root, source
) -> None:
    """Runaway cost is a risk of what is deployed, and tests are not."""
    found: list[dict] = []
    scan_llm_consumption(tree, file_path, found)
    if found and not is_python_test_file(file_path, project_root, source):
        findings.extend(found)


def scan_file_with_tree(
    tree, file_path, findings, *, source: str | None = None, project_root=None
):
    """Run taint-flow scanners on an already-parsed AST (no re-read/re-parse)."""
    if source is None or "set_missing_host_key_policy" in source:
        scan_ssh_host_keys(tree, file_path, findings, project_root=project_root)
    if source is None or _has_any(
        source, ("PROTOCOL_", "TLSVersion", "_METHOD", "set_min_proto_version")
    ):
        scan_tls_protocol_policy(tree, file_path, findings, project_root=project_root)
    if source is None or all(token in source for token in ("objects", "get", "save", "-")):
        scan_django_balance_race(tree, file_path, findings, project_root=project_root)
    if (
        source is None
        or ("IntOpt" in source and "oslo" in source)
        or ("initial" in source and "django" in source)
    ):
        scan_configured_rsa(tree, file_path, findings, project_root)
    if (
        source is None
        or _has_any(
            source.lower(),
            (
                "jinja",
                "lxml",
                "cryptography",
                "crypto.cipher",
                "cryptodome.cipher",
                "xml.sax",
                "setfeature",
                "hmac",
                "requests",
                "httpx",
                "urllib",
                "importlib",
                "__import__",
                "gradio",
                "/tmp/",
                "makedirs",
                "mkdir",
                "url_for",
                "subprocess",
                "shlex",
            ),
        )
        or mentions_graph_query(source)
    ):
        scan_python_security_gaps(tree, file_path, findings, project_root=project_root)
    review = []
    if (
        source is None
        or "import re" in source
        or "from re " in source
        or _RE_IN_IMPORT_LIST.search(source)
    ):
        scan_regex_backtracking(tree, file_path, review)
    if source is None or _DOT_DOT_LITERAL.search(source):
        scan_weak_path_defence(tree, file_path, review)
    if review and not is_python_test_file(file_path, project_root, source):
        findings.extend(review)
    if source is None:
        scan_sql(tree, file_path, findings, project_root=project_root)
        scan_cmd(tree, file_path, findings, project_root=project_root)
        scan_sql_raw(tree, file_path, findings, project_root=project_root)
        scan_ssrf(tree, file_path, findings, project_root=project_root)
        scan_path(tree, file_path, findings, project_root=project_root)
        scan_xss(tree, file_path, findings, project_root=project_root)
        scan_redirect(tree, file_path, findings, project_root=project_root)
        scan_cors(tree, file_path, findings)
        scan_route_auth(tree, file_path, findings, project_root=project_root)
        scan_cookie_flags(tree, file_path, findings)
        scan_jwt(tree, file_path, findings)
        scan_access(tree, file_path, findings)
        scan_mcp(tree, file_path, findings)
        scan_webhook(tree, file_path, findings)
        scan_agent_tool_privilege(tree, file_path, findings)
        _scan_llm_consumption_of_services(tree, file_path, findings, project_root, source)
        scan_llm(tree, file_path, findings)
        scan_ml_model_load(
            tree, file_path, findings, project_root=project_root, source=source
        )
        scan_python_input_gaps(tree, file_path, findings)
        scan_cross_file_sinks(tree, file_path, findings, project_root=project_root)
        findings.extend(scan_secret_logging(tree, {"filename": file_path}))
        _PythonCommandExfilChecker(file_path, findings).visit(tree)
        return

    source_lower = source.lower()
    if _has_any(source_lower, _SQL_TOKENS):
        scan_sql(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _CMD_TOKENS):
        scan_cmd(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _SQL_RAW_TOKENS):
        scan_sql_raw(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _SSRF_TOKENS):
        scan_ssrf(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _PATH_TOKENS) or _OS_MODULE.search(source):
        scan_path(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _XSS_TOKENS):
        scan_xss(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _REDIRECT_TOKENS):
        scan_redirect(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, _CORS_TOKENS):
        scan_cors(tree, file_path, findings)
    if _has_any(source_lower, _ROUTE_TOKENS):
        scan_route_auth(tree, file_path, findings, project_root=project_root)
    if "_cookie" in source_lower:
        scan_cookie_flags(tree, file_path, findings)
    if "jwt" in source_lower and _has_any(source_lower, _JWT_TOKENS):
        scan_jwt(tree, file_path, findings)
    if "fields" in source_lower and "__all__" in source_lower:
        scan_access(tree, file_path, findings)
    if _has_any(source_lower, _MCP_TOKENS):
        scan_mcp(tree, file_path, findings)
    if _has_any(source_lower, _WEBHOOK_TOKENS) or _has_any(
        str(file_path).lower(), _WEBHOOK_TOKENS
    ):
        scan_webhook(tree, file_path, findings, source=source)
    if _has_any(source_lower, _AGENT_TOOL_TOKENS):
        scan_agent_tool_privilege(tree, file_path, findings)
    if _has_any(source_lower, _LLM_TOKENS) or _has_any(
        source_lower, _AGENT_TOOL_TOKENS
    ):
        _scan_llm_consumption_of_services(tree, file_path, findings, project_root, source)
    if _has_any(source_lower, _LLM_TOKENS):
        scan_llm(tree, file_path, findings)
    if _has_any(source_lower, _ML_MODEL_LOAD_TOKENS):
        scan_ml_model_load(
            tree, file_path, findings, project_root=project_root, source=source
        )
    if _has_any(source_lower, ("re.", "regex.", "import re", "from re ", "from regex ", "setattr")):
        scan_python_input_gaps(tree, file_path, findings)
    if project_root and _has_any(source_lower, ("import ", "from ")):
        scan_cross_file_sinks(tree, file_path, findings, project_root=project_root)
    if _has_any(source_lower, ("print", "logging", "loguru")):
        findings.extend(scan_secret_logging(tree, {"filename": file_path}))
    if _has_any(
        source_lower,
        (
            ".env",
            "curl",
            "os.environ",
            "printenv",
            "requests",
            "subprocess",
            "httpx",
        ),
    ):
        _PythonCommandExfilChecker(file_path, findings).visit(tree)


_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Sinks: the call is the risk, so code that can never run carries none.
# Text checks (secrets, invisible characters) still apply to dead lines.
_UNREACHABLE_SINK_RULES = frozenset(
    {
        "SKY-D201", "SKY-D202", "SKY-D203", "SKY-D204", "SKY-D205",
        "SKY-D206", "SKY-D209", "SKY-D211", "SKY-D212", "SKY-D213",
        "SKY-D215", "SKY-D216", "SKY-D217", "SKY-D226", "SKY-D227",
        "SKY-D228", "SKY-D230", "SKY-D233", "SKY-D234", "SKY-D245", "SKY-D265",
        "SKY-D324", "SKY-D325", "SKY-D326", "SKY-D349", "SKY-D357", "SKY-D389",
    }
)  # fmt: skip
_TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def unreachable_line_ranges(tree) -> list[tuple[int, int]]:
    """Line ranges of statements that follow an unconditional ``return``,
    ``raise``, ``continue`` or ``break`` in the same block of a function.
    Module and class bodies are left alone: a top-level ``raise`` is how a
    file marks itself as not to be imported, not dead code."""
    ranges = []
    blocks = [
        node
        for function in ast.walk(tree)
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        for node in ast.walk(function)
    ]
    for node in blocks:
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if not isinstance(block, list):
                continue
            for index, statement in enumerate(block[:-1]):
                if isinstance(statement, _TERMINATORS):
                    for dead in block[index + 1 :]:
                        start = getattr(dead, "lineno", None)
                        end = getattr(dead, "end_lineno", start)
                        if isinstance(start, int):
                            ranges.append((start, end or start))
                    break
    return ranges


def drop_unreachable_sinks(findings: list[dict], tree) -> list[dict]:
    """Sink findings inside statements that can never run are not risks."""
    if not findings:
        return findings
    ranges = unreachable_line_ranges(tree)
    if not ranges:
        return findings
    return [
        finding
        for finding in findings
        if finding.get("rule_id") not in _UNREACHABLE_SINK_RULES
        or not isinstance(finding.get("line"), int)
        or not any(start <= finding["line"] <= end for start, end in ranges)
    ]


def dedupe_findings(findings: list[dict]) -> list[dict]:
    """One report per rule and source location; keep the most severe one.

    Several checkers can reach the same sink. Distinct calls on one line
    retain their separate columns and security evidence.
    """
    kept: dict[tuple, int] = {}
    deduped: list[dict] = []
    for finding in findings:
        key = (
            finding.get("rule_id"),
            str(finding.get("file")),
            finding.get("line"),
            finding.get("col"),
        )
        index = kept.get(key)
        if index is None:
            kept[key] = len(deduped)
            deduped.append(finding)
            continue
        current = deduped[index]
        if _SEVERITY_RANK.get(str(finding.get("severity")).upper(), 0) > (
            _SEVERITY_RANK.get(str(current.get("severity")).upper(), 0)
        ):
            deduped[index] = finding
    return deduped


def _scan_file(file_path: Path, findings, project_root=None):
    src = file_path.read_text(encoding="utf-8", errors="ignore")
    scan_trojan_source_text(src, file_path, findings)
    tree = ast.parse(src)

    scan_file_with_tree(
        tree, file_path, findings, source=src, project_root=project_root
    )

    checker = _DangerousCallsChecker(file_path, findings, project_root)
    checker.visit(tree)
    findings[:] = [
        finding for finding in findings if str(finding.get("file")) != str(file_path)
    ] + drop_unreachable_sinks(
        [finding for finding in findings if str(finding.get("file")) == str(file_path)],
        tree,
    )


def scan_ctx(_, files):
    findings = []

    for file_path in files:
        if file_path.suffix.lower() not in ALLOWED_SUFFIXES:
            continue

        try:
            _scan_file(file_path, findings, _)
        except Exception as e:
            print(f"Scan failed for {file_path}: {e}", file=sys.stderr)

    return dedupe_findings(findings)
