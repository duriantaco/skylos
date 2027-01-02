from __future__ import annotations

import ast
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from skylos.deadcode.build_hooks import find_build_hooks
from skylos.deadcode.plugin_methods import find_method_plugin_targets
from skylos.deadcode.plugin_registry import (
    find_literal_plugin_registry_targets,
    find_nested_dict_getattr_targets,
)
from skylos.deadcode.registration_liveness import (
    find_method_registered_targets,
    find_patched_instance_methods,
    find_registered_decorator_targets,
)
from skylos.deadcode._registration_external import find_external_decorator_targets
from skylos.deadcode.decorated_classes import (
    find_config_named_targets,
    find_kept_classes,
)
from skylos.deadcode.class_protocol_liveness import find_class_protocol_members
from skylos.deadcode.mixin_dispatch import mixin_callbacks
from skylos.deadcode.model_liveness import find_model_members
from skylos.deadcode.exec_namespace_liveness import find_exec_namespace_targets
from skylos.deadcode.string_references import (
    find_dynamic_module_attribute_targets,
)
from skylos.deadcode.framework_liveness import find_framework_entrypoint_targets
from skylos.deadcode.external_protocols import find_external_protocol_callbacks
from skylos.deadcode.ipython_protocol import (
    ipython_callbacks,
    mark_hook_bindings,
    mark_protocol_parameters,
)
from skylos.deadcode.robot_framework_liveness import find_robot_framework_targets
from skylos.deadcode.unittest_liveness import find_unittest_entrypoint_targets
from skylos.deadcode.django_signal_liveness import find_django_signal_targets
from skylos.deadcode.django_autoreload_liveness import find_django_autoreload_targets
from skylos.deadcode.django_converter_liveness import (
    find_django_converter_classes,
    find_django_converter_method_targets,
)
from skylos.analysis.ast_cache import releases_python_ast_cache
from skylos.analysis.progress import counted_items, start_phase
from skylos.constants import AUTO_CALLED
from skylos.deadcode.python_ast import ParsedPythonFile, parse_python_files
from skylos.deadcode.provider_method_liveness import find_provider_method_targets
from skylos.deadcode.logging_config_liveness import find_logging_config_targets
from skylos.deadcode.property_descriptor_liveness import classify_property_descriptors
from skylos.deadcode.public_api import find_declared_public_api_targets
from skylos.deadcode.finite_dispatch import record_finite_dispatch_references
from skylos.deadcode.future_callbacks import find_future_callback_targets


SENTINEL_CALLER = "<skylos.deadcode.liveness>"
DOC_EXTS = {".md", ".rst", ".txt"}
DOC_NAMES = {"README", "FAQ"}
REGISTRATION_WORDS = (
    "callback",
    "command",
    "decorator",
    "handler",
    "hook",
    "listener",
    "processor",
    "receiver",
    "register",
    "route",
    "signal",
    "subscriber",
)
REGISTRATION_MUTATORS = {"add", "append", "extend", "insert", "register", "setdefault"}
PROTOCOL_METHODS_BY_BASE = {
    "Handler": {"emit"},
    "logging.Handler": {"emit"},
    "Formatter": {"format", "formatException", "formatMessage", "formatTime"},
    "logging.Formatter": {"format", "formatException", "formatMessage", "formatTime"},
}
COMMON_UNTYPED_ATTR_CALLS = {
    "add",
    "append",
    "clear",
    "close",
    "copy",
    "extend",
    "format",
    "get",
    "items",
    "keys",
    "pop",
    "read",
    "remove",
    "render",
    "setdefault",
    "update",
    "values",
    "write",
}
FRAMEWORK_PROXY_NAMES = {"current_app"}
_DISABLE_VALUES = {"0", "false", "no", "off"}


@dataclass(frozen=True)
class LivenessRescue:
    name: str
    reason: str
    file: str
    line: int


@dataclass
class LivenessReport:
    rescued: list[LivenessRescue] = field(default_factory=list)
    entrypoint_hints: dict[tuple[str, int, str], str] = field(default_factory=dict)
    ipython_hooks: list = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, Any]:
        rescued_items: list[dict[str, Any]] = []
        for rescue in self.rescued:
            rescued_items.append(
                {
                    "name": rescue.name,
                    "reason": rescue.reason,
                    "file": rescue.file,
                    "line": rescue.line,
                }
            )
        return {
            "rescued_count": len(self.rescued),
            "rescued": rescued_items,
        }


@releases_python_ast_cache
def apply_dead_code_liveness(
    definitions: dict[str, Any],
    refs: Iterable[tuple[str, Any]],
    project_root: str | Path,
    files: Iterable[str | Path] | None = None,
    *,
    exclude_folders: Iterable[str] | None = None,
    module_names: dict[str, str] | None = None,
    module_root: Path | None = None,
    django_converter_classes: frozenset[tuple[str, str]] | None = None,
    progress_callback=None,
) -> LivenessReport:

    report = LivenessReport()
    if os.getenv("SKYLOS_DEAD_CODE_LIVENESS", "1").lower() in _DISABLE_VALUES:
        return report

    root = Path(project_root).resolve()
    py_files = _python_files(root, files)
    parsed_files = parse_python_files(
        counted_items(
            py_files, progress_callback, "Reading Python modules", len(py_files), path_of=Path
        )
    )
    start_phase(progress_callback, "property and protocol liveness")
    classify_property_descriptors(definitions, parsed_files, module_names)
    report.ipython_hooks, exported_hooks = ipython_callbacks(
        definitions, parsed_files, root
    )
    for hook in exported_hooks:
        if hook.method.references <= 0:
            _mark(hook.method, "ipython_export", report)
    mark_protocol_parameters(definitions, exported_hooks, reason="ipython_export")
    docs_text = _read_public_docs(root)

    classes: dict[str, Any] = {}
    class_methods: dict[str, list[Any]] = defaultdict(list)
    for defn in definitions.values():
        if getattr(defn, "type", None) == "class":
            classes[getattr(defn, "name", "")] = defn
        elif getattr(defn, "type", None) == "method" and "." in getattr(
            defn, "name", ""
        ):
            class_methods[defn.name.rsplit(".", 1)[0]].append(defn)

    for target, caller in find_logging_config_targets(definitions, parsed_files, root):
        _mark(target, "logging_config_factory", report)
        target.heuristic_refs["reachable_from_root"] = 1.0
        if caller is not None:
            caller.calls.add(target.name)
            target.called_by.add(caller.name)

    _rescue_optional_import_fallbacks(definitions, refs, report)
    _rescue_protocol_overrides(classes, class_methods, report)
    for target in find_class_protocol_members(definitions, parsed_files):
        _mark(target, "protocol_override", report)
    for target, reason in find_model_members(
        definitions, parsed_files, module_root or root
    ):
        _mark(target, reason, report)
    _rescue_registration_methods(classes, class_methods, report)
    start_phase(progress_callback, "framework entry points")
    for target, reason in find_build_hooks(definitions, parsed_files, root):
        _mark(target, reason, report)
        target.heuristic_refs["framework_root"] = 1.0
    for target, reason in find_framework_entrypoint_targets(
        definitions, parsed_files, root, exclude_folders=exclude_folders,
        entrypoint_hints=report.entrypoint_hints,
        progress_callback=progress_callback,
    ):
        _mark(target, reason, report)
    start_phase(progress_callback, "framework hooks and signals")
    for target, reason in find_robot_framework_targets(
        definitions, parsed_files, root, exclude_folders=exclude_folders
    ):
        _mark(target, reason, report)
    for target, reason in find_django_signal_targets(definitions, parsed_files, root):
        _mark(target, reason, report)
    for target, reason in find_django_autoreload_targets(
        definitions, parsed_files, root
    ):
        _mark(target, reason, report)
    for target, reason in find_unittest_entrypoint_targets(
        definitions, parsed_files, root
    ):
        _mark(target, reason, report)
    if django_converter_classes is None:
        django_converter_classes = find_django_converter_classes(
            definitions, py_files, root, progress_callback=progress_callback
        )
    for target, reason in find_django_converter_method_targets(
        definitions, django_converter_classes
    ):
        _mark(target, reason, report)
    start_phase(progress_callback, "dynamic registrations")
    for target in find_literal_plugin_registry_targets(definitions, parsed_files):
        _mark(target, "literal_plugin_registry", report)
    for target in find_method_plugin_targets(definitions, parsed_files):
        _mark(target, "literal_plugin_registry", report)
    for target in find_nested_dict_getattr_targets(definitions, parsed_files):
        _mark(target, "nested_dict_getattr_registry", report)
    for target in find_dynamic_module_attribute_targets(definitions, parsed_files):
        _mark(target, "dynamic_module_attribute", report)
    for target in find_registered_decorator_targets(
        definitions, parsed_files, module_names
    ):
        _mark(target, "registered_by_decorator", report)
    for target in find_external_decorator_targets(
        definitions, parsed_files, module_names, root
    ):
        _mark(target, "registered_by_decorator", report)
    for target in find_kept_classes(definitions, parsed_files, module_names, root):
        _mark(target, "registered_by_decorator", report)
    for target in find_config_named_targets(
        definitions, module_names, root, exclude_folders=exclude_folders
    ):
        _mark(target, "named_in_config", report)
    for target in find_method_registered_targets(definitions, parsed_files):
        _mark(target, "registered_by_decorator", report)
    for target in find_future_callback_targets(definitions, parsed_files):
        _mark(target, "registered_by_decorator", report)
    for target in find_patched_instance_methods(definitions, parsed_files):
        _mark(target, "patched_into_external_module", report)
    start_phase(progress_callback, "public API and dispatch")
    for target, reason in find_declared_public_api_targets(
        definitions, parsed_files, root, module_names
    ):
        _mark(target, reason, report)
    _rescue_documented_public_methods(classes, class_methods, docs_text, report)
    _rescue_unique_external_attr_calls(
        definitions, classes, class_methods, parsed_files, report, root=root
    )
    record_finite_dispatch_references(definitions, parsed_files)
    for target in find_exec_namespace_targets(
        definitions, parsed_files, module_names, root
    ):
        _mark(target, "dynamic_module_attribute", report)
    return report


@releases_python_ast_cache
def apply_external_protocol_liveness(definitions, project_root, files, report) -> set[int]:
    """Activate external callbacks and return the identities reached from them."""
    if os.getenv("SKYLOS_DEAD_CODE_LIVENESS", "1").lower() in _DISABLE_VALUES:
        return set()
    root = Path(project_root).resolve()
    parsed = parse_python_files(_python_files(root, files))
    callbacks = find_external_protocol_callbacks(definitions, parsed, root)
    hooks = report.ipython_hooks
    callbacks.extend((hook.method, caller) for hook, caller in hooks)
    dynamic_calls = set()
    for target, caller, dynamic in mixin_callbacks(definitions, root):
        callbacks.append((target, caller))
        if dynamic:
            dynamic_calls.add((id(target), id(caller)))
    if not callbacks:
        return set()
    seen_callbacks: set[tuple[int, int]] = set()
    unique_callbacks = []
    for target, caller in callbacks:
        pair = (id(target), id(caller))
        if pair not in seen_callbacks:
            seen_callbacks.add(pair)
            unique_callbacks.append((target, caller))
    callbacks = unique_callbacks
    nodes = {
        id(defn): defn
        for defn in definitions.values()
        if getattr(defn, "type", None) in {"function", "method", "class", "type"}
    }
    dead_classes = {
        (defn.name, str(defn.filename))
        for defn in nodes.values()
        if defn.type in {"class", "type"}
        and defn.references <= 0
        and not defn.is_exported
    }
    survivors = {
        key
        for key, defn in nodes.items()
        if (defn.references > 0 or defn.is_exported)
        and not (
            defn.type == "method"
            and (defn.name.rpartition(".")[0], str(defn.filename)) in dead_classes
        )
    }
    strong_markers = {
        "framework_root",
        "package_entrypoint",
        "test_entrypoint",
        "top_level_execution",
        "coverage_hit",
        "trace_hit",
        "reachable_from_root",
    }
    strong = {
        key
        for key, defn in nodes.items()
        if strong_markers.intersection(getattr(defn, "heuristic_refs", {}))
    }
    seeds = {
        id(target)
        for target, caller in callbacks
        if caller is None or id(caller) in survivors
    }
    if not seeds:
        return set()
    proven = {
        id(target)
        for target, caller in callbacks
        if caller is None or (id(caller) in survivors and id(caller) in strong)
    }
    by_name = defaultdict(list)
    for key, defn in nodes.items():
        by_name[defn.name].append(key)

    def resolve(name, context):
        candidates = by_name.get(name, ())
        if len(candidates) == 1:
            return candidates[0]
        local = [key for key in candidates if nodes[key].filename == context.filename]
        return local[0] if len(local) == 1 else None

    graph = defaultdict(set)
    for key, defn in nodes.items():
        for name in getattr(defn, "calls", ()):
            if (target := resolve(name, defn)) is not None:
                graph[key].add(target)
        # Local parameter-method inference currently records reverse links only.
        for name in getattr(defn, "called_by", ()):
            if (caller := resolve(name, defn)) is not None:
                graph[caller].add(key)
        # The ordinary analyzer already retains implicit protocol methods for
        # referenced classes. Their bodies must become reachable too when a
        # callback revives the owning class; do not promote arbitrary methods.
        if (
            defn.type == "method"
            and defn.simple_name in AUTO_CALLED
            and defn.references > 0
        ):
            owner = resolve(defn.name.rpartition(".")[0], defn)
            if owner is not None and nodes[owner].type in {"class", "type"}:
                graph[owner].add(key)
    for target, caller in callbacks:
        if caller is not None:
            graph[id(caller)].add(id(target))

    known_plugins = {
        id(target)
        for target in find_literal_plugin_registry_targets(definitions, parsed)
    }
    reached = set()
    marked_strong = set()
    while seeds:
        stack = [(key, key in proven) for key in seeds]
        while stack:
            key, is_strong = stack.pop()
            if key in reached and (not is_strong or key in marked_strong):
                continue
            reached.add(key)
            target = nodes[key]
            target.references = max(target.references, 1)
            if is_strong:
                marked_strong.add(key)
                target.heuristic_refs["reachable_from_root"] = 1.0
            for child in graph[key]:
                target.calls.add(nodes[child].name)
                nodes[child].called_by.add(target.name)
                stack.append((child, is_strong))
        for target, caller in callbacks:
            if caller is None:
                target.heuristic_refs["top_level_execution"] = 1.0
            elif id(caller) in survivors or id(caller) in reached:
                caller.calls.add(target.name)
                target.called_by.add(caller.name)
        # Preserve the plugin finder's own root policy. Only newly proven
        # registry targets seed another pass; unrelated ordinary roots do not.
        new_plugins = [
            target
            for target in find_literal_plugin_registry_targets(definitions, parsed)
            if id(target) not in known_plugins and id(target) in nodes
        ]
        seeds = {id(target) for target in new_plugins}
        known_plugins.update(seeds)
        proven.update(seeds)
        for target in new_plugins:
            _mark(target, "literal_plugin_registry", report)
    mark_hook_bindings(definitions, hooks, reached, survivors)
    rescued_external = {
        item.name for item in report.rescued if item.reason == "external_protocol"
    }
    for target, caller in callbacks:
        if id(target) in reached and (
            caller is None or id(caller) in survivors or id(caller) in reached
        ):
            if (id(target), id(caller)) in dynamic_calls:
                target.heuristic_refs["dynamic_pattern"] = 1.0
            target.heuristic_refs["dead_code_liveness:external_protocol"] = 1.0
            if target.name not in rescued_external:
                rescued_external.add(target.name)
                report.rescued.append(
                    LivenessRescue(
                        target.name,
                        "external_protocol",
                        str(target.filename),
                        target.line,
                    )
                )
    return reached


def _mark(defn: Any, reason: str, report: LivenessReport) -> None:
    if getattr(defn, "references", 0) <= 0:
        defn.references += 1
    refs = getattr(defn, "heuristic_refs", None)
    if refs is not None:
        refs[f"dead_code_liveness:{reason}"] = 1.0
        if reason.startswith(
            (
                "flask_web_",
                "django_web_",
                "ros_launch_",
                "celery_",
                "gunicorn_",
                "robot_",
            )
        ):
            refs["framework_root"] = 1.0
        if reason in {"unittest_discovery", "pytest_hook"}:
            refs["test_entrypoint"] = 1.0
        elif reason == "pytest_hook_parameter":
            refs["signature_contract"] = 1.0
    signals = getattr(defn, "framework_signals", None)
    if signals is not None and reason not in signals:
        signals.append(reason)
    called_by = getattr(defn, "called_by", None)
    if called_by is not None:
        called_by.add(SENTINEL_CALLER)
    report.rescued.append(
        LivenessRescue(
            name=str(getattr(defn, "name", "")),
            reason=reason,
            file=str(getattr(defn, "filename", "")),
            line=int(getattr(defn, "line", 0) or 0),
        )
    )


def _is_live_class(defn: Any) -> bool:
    if getattr(defn, "references", 0) > 0:
        return True
    if getattr(defn, "is_exported", False):
        return True
    if _is_public_name(getattr(defn, "simple_name", "")):
        return True
    return False


def _is_public_name(name: str) -> bool:
    return bool(name and not name.startswith("_"))


def _owner_live(classes: dict[str, Any], owner: str) -> bool:
    class_def = classes.get(owner)
    if not class_def:
        return False
    return _is_live_class(class_def)


def _is_support_file(defn: Any) -> bool:
    try:
        path_parts = Path(getattr(defn, "filename", "")).parts
    except TypeError:
        return False
    for part in path_parts:
        if part.lower() in {"test", "tests", "docs", "examples"}:
            return True
    return False


_LIVENESS_SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__"})
_MAX_DOC_WALK_ENTRIES = 50_000


def _python_files(root: Path, files: Iterable[str | Path] | None) -> list[Path]:
    if files is not None:
        explicit_files: list[Path] = []
        for file in files:
            path = Path(file)
            if path.suffix == ".py":
                explicit_files.append(path)
        return explicit_files
    if not root.exists():
        return []
    return [path for path in _walk_liveness_files(root) if path.match("*.py")]


def _walk_liveness_files(root: Path):
    ignored = _LIVENESS_SKIP_DIRS
    if ignored.intersection(root.parts):
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = [
            name for name in dirnames if name not in ignored and not (base / name).is_symlink()
        ]
        for filename in filenames:
            yield base / filename


def _read_public_docs(root: Path) -> str:
    if not root.exists() or not root.is_dir():
        return ""
    parts: list[str] = []
    seen_bytes = 0
    for walked, path in enumerate(_walk_liveness_files(root)):
        if walked >= _MAX_DOC_WALK_ENTRIES:
            break
        if path.suffix.lower() not in DOC_EXTS and path.stem.upper() not in DOC_NAMES:
            continue
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
        except OSError:
            continue
        if size > 300_000:
            continue
        if seen_bytes + size > 2_000_000:
            break
        try:
            parts.append(path.read_text(encoding="utf-8", errors="ignore"))
            seen_bytes += size
        except OSError:
            continue
    return "\n".join(parts)


def _rescue_optional_import_fallbacks(
    definitions: dict[str, Any],
    refs: Iterable[tuple[str, Any]],
    report: LivenessReport,
) -> None:
    conditional_imports = []
    for defn in definitions.values():
        if getattr(defn, "type", None) != "import":
            continue
        if not getattr(defn, "conditional_import", False):
            continue
        conditional_imports.append(defn)
    if not conditional_imports:
        return

    referenced_simples: set[str] = set()
    for ref, _ref_file in refs:
        referenced_simples.add(str(ref).rsplit(".", 1)[-1])

    resolved_paths: dict[str, str] = {}

    def _resolved_file(raw) -> str:
        text = str(raw)
        cached = resolved_paths.get(text)
        if cached is None:
            cached = str(Path(text).resolve())
            resolved_paths[text] = cached
        return cached

    conditional_by_file: dict[tuple[str, str], bool] = {}
    for imp in conditional_imports:
        simple = getattr(imp, "simple_name", "")
        if simple:
            conditional_by_file[(_resolved_file(imp.filename), simple)] = True

    for defn in definitions.values():
        if getattr(defn, "type", None) not in {"class", "function"}:
            continue
        simple = getattr(defn, "simple_name", "")
        if simple not in referenced_simples:
            continue
        key = (_resolved_file(defn.filename), simple)
        if key in conditional_by_file:
            _mark(defn, "optional_import_fallback", report)


def _rescue_protocol_overrides(
    classes: dict[str, Any],
    class_methods: dict[str, list[Any]],
    report: LivenessReport,
) -> None:
    for owner, methods in class_methods.items():
        class_def = classes.get(owner)
        if not class_def:
            continue
        base_names = _base_names_for_class(class_def)
        live_methods: set[str] = set()
        for base in base_names:
            live_methods.update(PROTOCOL_METHODS_BY_BASE.get(base, set()))
        for method in methods:
            if getattr(method, "simple_name", "") in live_methods:
                _mark(method, "protocol_override", report)


def _rescue_registration_methods(
    classes: dict[str, Any],
    class_methods: dict[str, list[Any]],
    report: LivenessReport,
) -> None:
    for owner, methods in class_methods.items():
        if not _owner_live(classes, owner):
            continue
        for method in methods:
            if _is_support_file(method):
                continue
            name = getattr(method, "simple_name", "")
            if not _is_public_name(name):
                continue
            decorators = _decorator_leaf_names(method)
            if not _looks_registered_method(name, decorators):
                continue
            if not _stores_and_returns_callable(method):
                continue
            _mark(method, "registration_api", report)


def _base_names_for_class(class_def: Any) -> set[str]:
    base_names: set[str] = set()
    for base in getattr(class_def, "base_classes", []):
        if not isinstance(base, str):
            continue
        base_names.add(base)
        base_names.add(base.rsplit(".", 1)[-1])
    return base_names


def _decorator_leaf_names(method: Any) -> set[str]:
    decorators: set[str] = set()
    for decorator in getattr(method, "decorators", []):
        decorators.add(str(decorator).rsplit(".", 1)[-1].lower())
    return decorators


def _looks_registered_method(name: str, decorators: set[str]) -> bool:
    lowered_name = name.lower()
    for word in REGISTRATION_WORDS:
        if word in lowered_name:
            return True
    for decorator in decorators:
        if decorator in {"setupmethod", "route", "command", "receiver"}:
            return True
    return False


def _stores_and_returns_callable(method: Any) -> bool:
    node = getattr(method, "node", None)
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    params: list[str] = []
    for arg in node.args.args:
        params.append(arg.arg)
    if params and params[0] in {"self", "cls"}:
        params = params[1:]
    if not params:
        return False
    first_param = params[0]
    stores_param = False
    returns_param = False
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            if _call_stores_param_on_self_or_cls(child, first_param):
                stores_param = True
        elif isinstance(child, ast.Return):
            if isinstance(child.value, ast.Name) and child.value.id == first_param:
                returns_param = True
    return stores_param and returns_param


def _call_stores_param_on_self_or_cls(call: ast.Call, param_name: str) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr not in REGISTRATION_MUTATORS:
        return False
    if not isinstance(func.value, ast.Attribute):
        return False
    receiver = func.value.value
    if not isinstance(receiver, ast.Name):
        return False
    if receiver.id not in {"self", "cls"}:
        return False
    return _call_has_arg_name(call, param_name)


def _call_has_arg_name(call: ast.Call, name: str) -> bool:
    for arg in call.args:
        if isinstance(arg, ast.Name) and arg.id == name:
            return True
    return False


def _rescue_documented_public_methods(
    classes: dict[str, Any],
    class_methods: dict[str, list[Any]],
    docs_text: str,
    report: LivenessReport,
) -> None:
    if not docs_text:
        return
    candidates: list[tuple[Any, tuple[str, str]]] = []
    for owner, methods in class_methods.items():
        if not _owner_live(classes, owner):
            continue
        class_name = owner.rsplit(".", 1)[-1]
        for method in methods:
            if _is_support_file(method):
                continue
            name = getattr(method, "simple_name", "")
            if _is_public_name(name):
                candidates.append((method, (class_name, name)))

    referenced = _documented_method_keys(
        docs_text,
        {key for _method, key in candidates},
    )
    for method, key in candidates:
        if key in referenced:
            _mark(method, "documented_public_api", report)


def _documented_method_keys(
    text: str,
    candidates: set[tuple[str, str]],
) -> set[tuple[str, str]]:
    if not text or not candidates:
        return set()

    qualified, by_method = _documented_method_candidates(candidates)
    referenced = _qualified_documented_method_keys(text, candidates, qualified)
    referenced.update(_sphinx_documented_method_keys(text, by_method))
    referenced.update(_long_call_documented_method_keys(text, by_method))
    return referenced


def _documented_method_candidates(
    candidates: set[tuple[str, str]],
) -> tuple[dict[str, set[tuple[str, str]]], dict[str, set[tuple[str, str]]]]:
    qualified: dict[str, set[tuple[str, str]]] = defaultdict(set)
    by_method: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for key in candidates:
        class_name, method_name = key
        qualified[f"{class_name}.{method_name}"].add(key)
        by_method[method_name].add(key)
    return qualified, by_method


def _qualified_documented_method_keys(
    text: str,
    candidates: set[tuple[str, str]],
    qualified: dict[str, set[tuple[str, str]]],
) -> set[tuple[str, str]]:
    referenced: set[tuple[str, str]] = set()
    word_candidates = {
        key
        for key in candidates
        if _is_regex_word_identifier(key[0]) and _is_regex_word_identifier(key[1])
    }
    for match in re.finditer(r"(?=\b([^\W\d]\w*)\.([^\W\d]\w*)\b)", text):
        key = match.group(1), match.group(2)
        if key in word_candidates:
            referenced.add(key)

    unusual_qualified = {
        name: keys - word_candidates
        for name, keys in qualified.items()
        if keys - word_candidates
    }
    for qualified_name, keys in unusual_qualified.items():
        if re.search(rf"\b{re.escape(qualified_name)}\b", text):
            referenced.update(keys)
    return referenced


def _sphinx_role_method_name(raw_target: str) -> str | None:
    target = raw_target.strip()
    if not target:
        return None
    if target.endswith(">") and "<" in target:
        target = target.rsplit("<", 1)[-1][:-1].strip()
    target = target.lstrip("~!")
    if target.endswith("()"):
        target = target[:-2]
    target = target.lstrip(".")
    if not target or any(char.isspace() for char in target):
        return None
    segments = target.split(".")
    if any(not segment for segment in segments):
        return None
    return segments[-1]


def _sphinx_documented_method_keys(
    text: str,
    by_method: dict[str, set[tuple[str, str]]],
) -> set[tuple[str, str]]:
    referenced: set[tuple[str, str]] = set()
    if ":meth:`" not in text:
        return referenced
    for match in re.finditer(r"(?=:meth:`([^`]*)`)", text):
        method_name = _sphinx_role_method_name(match.group(1))
        if method_name is not None:
            referenced.update(by_method.get(method_name, ()))
    return referenced


def _long_call_documented_method_keys(
    text: str,
    by_method: dict[str, set[tuple[str, str]]],
) -> set[tuple[str, str]]:
    referenced: set[tuple[str, str]] = set()
    long_methods = {
        method_name: keys
        for method_name, keys in by_method.items()
        if "_" in method_name and len(method_name) >= 10
    }
    for match in re.finditer(r"\.[ \t]*([^\W\d]\w*)\(", text):
        referenced.update(long_methods.get(match.group(1), ()))

    unusual_methods = {
        method_name: keys
        for method_name, keys in long_methods.items()
        if not _is_regex_word_identifier(method_name)
    }
    for method_name, keys in unusual_methods.items():
        if re.search(rf"\.[ \t]*{re.escape(method_name)}\(", text):
            referenced.update(keys)
    return referenced


def _is_regex_word_identifier(value: str) -> bool:
    return re.fullmatch(r"[^\W\d]\w*", value) is not None


def _is_provider_method_candidate(method: Any) -> bool:
    if _is_support_file(method):
        return False
    name = getattr(method, "simple_name", "")
    # Python mangles ``__name`` per class, so a subclass call cannot reach it.
    return bool(name) and not name.startswith("__")


def _rescue_unique_external_attr_calls(
    definitions,
    classes: dict[str, Any],
    class_methods: dict[str, list[Any]],
    parsed_files: list[ParsedPythonFile],
    report: LivenessReport,
    *,
    root: Path,
) -> None:
    if not class_methods:
        return
    candidates = []
    for owner, methods in class_methods.items():
        if not _owner_live(classes, owner):
            continue
        candidates.extend(
            method for method in methods if _is_provider_method_candidate(method)
        )
    for method, caller, execution_evidence in find_provider_method_targets(
        definitions,
        parsed_files,
        candidates,
        root=root,
        proxy_names=FRAMEWORK_PROXY_NAMES,
        common_proxy_methods=COMMON_UNTYPED_ATTR_CALLS,
    ):
        if caller is not None:
            caller.calls.add(method.name)
            method.called_by.add(caller.name)
        _mark(method, "source_provider_method", report)
        if execution_evidence is not None:
            method.heuristic_refs[execution_evidence] = 1.0
