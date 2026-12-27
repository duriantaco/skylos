"""Compositional bottom-up TITO (Taint-In-Taint-Out) summary engine for Python.

Inspired by Meta Pysa/Zoncolan: computes per-parameter independent taint masks
(`ret_from_param`, `ret_from_source`, `param_sinks`) iteratively to fixed point
across project modules, supporting arbitrary call depth without cross-parameter
or cross-caller taint leaks.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from skylos.analysis.ast_cache import MODE_SAFE_REPLACE_2MB, load_python_module
from skylos.core.test_paths import is_test_code_path
from skylos.rules.danger._cross_file_target import _defined_symbol
from skylos.rules.danger._path_refute_py_sinks import all_mutated_in_subtree
from skylos.rules.danger.checked_arguments import CheckedArguments
from skylos.rules.danger.module_namespace import (
    _tree_facts as _module_tree_facts,
    attribute_write_names,
)
from skylos.rules.danger._tito_bindings import python_guard_bindings
from skylos.rules.danger._tito_eval import SinkSummary, run_body_probe
from skylos.rules.danger.cross_file_sinks import _SQL_DESTINATIONS
from skylos.rules.danger._tito_structured import (
    body_has_explicit_sanitizer as _body_has_explicit_sanitizer,
    collect_structured_returns as _collect_structured_returns,
)
from skylos.rules.danger._tito_guards import (
    TAINT_ALL,
    TAINT_CMD,
    TAINT_CODE,
    TAINT_PATH,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_SSTI,
    TAINT_XSS,
    _extract_compiled_regex,
    _extract_const_set,
    _guarded_var_and_bits,
    _is_exiting_body,
    _is_fixed_host_string,
    _regex_call_guard,
    is_safe_allowlist_regex,
    negated_strip_regex_cleared_bits,
    regex_cleared_bits,
)

_MAX_ROUNDS = 8
_MAX_FILES = 1500
_INIT_FILENAME = "__init__.py"
_CLI_ORIGINS = ("os.environ", "os.getenv", "sys.argv", "argparse", "click")
_MODULE_GUARD_PROVIDERS = frozenset({"frozenset", "re.compile", "regex.compile"})

__all__ = [
    "FuncSummary",
    "ProjectTITOIndex",
    "SinkSummary",
    "TAINT_ALL",
    "TAINT_CMD",
    "TAINT_CODE",
    "TAINT_PATH",
    "TAINT_SQL",
    "TAINT_SSRF",
    "TAINT_SSTI",
    "TAINT_XSS",
    "_extract_compiled_regex",
    "_extract_const_set",
    "_guarded_var_and_bits",
    "_is_exiting_body",
    "_is_fixed_host_string",
    "_regex_call_guard",
    "is_safe_allowlist_regex",
    "negated_strip_regex_cleared_bits",
    "regex_cleared_bits",
    "scan_python_tito_sinks",
]


@dataclass
class FuncSummary:
    key: str
    display: str
    path: Path
    tree: ast.Module
    func: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: str | None
    params: tuple[str, ...]
    imports: dict[str, tuple[int, str | None, str | None]]
    module_consts: dict[str, set[object]]
    compiled_regexes: dict[str, str] = field(default_factory=dict)
    ret_from_param: dict[int, int] = field(default_factory=dict)
    ret_from_source: int = 0
    ret_proven_cleared: int = 0
    has_unmodeled_return: bool = True
    ret_tuple_params: dict[int, set[int]] = field(default_factory=dict)
    ret_dict_params: dict[str, set[int]] = field(default_factory=dict)
    ret_attr_params: dict[str, set[int]] = field(default_factory=dict)
    param_sanitizes: dict[int, int] = field(default_factory=dict)
    param_sinks: list[SinkSummary] = field(default_factory=list)
    bindings: object = None
    local_modules: frozenset[str] = frozenset()
    is_generator: bool = False

    def provider(self, node, *, candidates=None):
        return (
            self.bindings.resolve(
                self.func, node, self.local_modules, candidates=candidates
            )
            if self.bindings
            else ""
        )


def _extract_param_names(
    func: ast.FunctionDef | ast.AsyncFunctionDef, class_name: str | None
) -> tuple[str, ...]:
    args = [a.arg for a in func.args.posonlyargs + func.args.args]
    if class_name and args and args[0] in {"self", "cls"}:
        args = args[1:]
    args.extend(a.arg for a in func.args.kwonlyargs)
    if func.args.vararg is not None:
        args.append(func.args.vararg.arg)
    if func.args.kwarg is not None:
        args.append(func.args.kwarg.arg)
    return tuple(args)


def _parameter_validator(summary):
    if not isinstance(summary.func, ast.FunctionDef):
        return {}
    body = summary.func.body
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
    ):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.If):
        return {}
    branch = body[0]
    if not _is_rejection_guard(branch):
        return {}
    guard = _guarded_var_and_bits(
        branch.test,
        summary.module_consts,
        negated=True,
        compiled_regexes=summary.compiled_regexes,
        resolve=summary.provider,
    )
    if guard is None or guard[0] not in summary.params:
        return {}
    return {summary.params.index(guard[0]): guard[1]}


def _is_rejection_guard(stmt):
    return (
        isinstance(stmt, ast.If)
        and not stmt.orelse
        and len(stmt.body) == 1
        and isinstance(stmt.body[0], ast.Raise)
    )


def _mutation_names(stmt: ast.stmt) -> frozenset[str]:
    return frozenset(all_mutated_in_subtree(stmt))


class ProjectTITOIndex:
    """Holds all project Python function summaries and module resolution maps."""

    def __init__(self, files: list[Path], project_root: Path, *, complete_scope=False):
        self.root = Path(project_root).resolve()
        self.complete_scope = complete_scope
        self.binding_index = {}
        self.changed_attributes: set[str] = set()
        self.stable_classes: set[tuple[str, str]] = set()
        self.unknown_attribute_writes = False
        self.local_modules: frozenset[str] = frozenset()
        self.summaries: dict[str, FuncSummary] = {}
        self.by_module_symbol: dict[tuple[str, str], str] = {}
        self.by_module_class_method: dict[tuple[str, str, str], str] = {}
        self.module_classes: set[tuple[str, str]] = set()
        self.reexports: dict[tuple[str, str], tuple[str, str]] = {}
        self.file_to_mod: dict[Path, str] = {}
        self.mod_to_file: dict[str, Path] = {}
        self.module_consts_by_mod: dict[str, dict[str, set[object]]] = {}
        self.module_regexes_by_mod: dict[str, dict[str, str]] = {}
        self.parsed_trees: dict[Path, ast.Module] = {}
        self._checked_arguments: dict[Path, CheckedArguments] = {}
        self._resolved_calls: dict[tuple[str, int], FuncSummary | None] = {}
        self._callers_of: dict[str, set[str]] = {}
        self._unmodeled_syntax: dict[str, bool] = {}
        self.mutated_names = lru_cache(maxsize=16_384)(_mutation_names)
        self._load(files)

    def _module_name(self, path: Path) -> str:
        try:
            rel = path.resolve().relative_to(self.root)
        except (OSError, ValueError):
            return path.stem
        parts = list(rel.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts and parts[0] == "src" and len(parts) > 1:
            parts = parts[1:]
        return ".".join(parts)

    def _resolve_imported_constants(
        self,
        mod: str,
        is_pkg: bool,
        imports: dict[str, tuple[int, str | None, str | None]],
    ) -> tuple[dict[str, set[object]], dict[str, str]]:
        consts = dict(self.module_consts_by_mod.get(mod, {}))
        cregs = dict(self.module_regexes_by_mod.get(mod, {}))
        for local, (level, imp_mod, imp_sym) in imports.items():
            if not imp_sym:
                continue
            tmod = self._resolve_mod_name(mod, level, imp_mod, is_pkg=is_pkg)
            if is_pkg and tmod:
                self.reexports[(mod, local)] = (tmod, imp_sym)
            if (
                tmod in self.module_consts_by_mod
                and imp_sym in self.module_consts_by_mod[tmod]
            ):
                consts[local] = self.module_consts_by_mod[tmod][imp_sym]
            if (
                tmod in self.module_regexes_by_mod
                and imp_sym in self.module_regexes_by_mod[tmod]
            ):
                cregs[local] = self.module_regexes_by_mod[tmod][imp_sym]
        return consts, cregs

    def _load(self, files: list[Path]) -> None:
        py_files = [
            p
            for p in files
            if p.suffix in {".py", ".pyw"}
            and not is_test_code_path(str(p), project_root=self.root)
        ]
        module_paths = {}
        for path in files:
            if path.suffix in {".py", ".pyw", ".pyi"}:
                module_paths.setdefault(self._module_name(path), set()).add(
                    path.resolve()
                )
        self.local_modules = frozenset(name.split(".", 1)[0] for name in module_paths)
        self.complete_scope &= len(py_files) <= _MAX_FILES
        parsed = []
        for path in sorted(py_files)[:_MAX_FILES]:
            _, tree = load_python_module(path, MODE_SAFE_REPLACE_2MB)
            if not isinstance(tree, ast.Module):
                self.complete_scope = False
                continue
            resolved, mod = path.resolve(), self._module_name(path)
            if len(module_paths[mod]) != 1:
                self.complete_scope = False
                continue
            bindings = python_guard_bindings(tree, resolved, project_root=self.root)
            self.binding_index[resolved] = bindings
            self.file_to_mod[resolved] = mod
            self.mod_to_file[mod] = resolved
            self.parsed_trees[resolved] = tree
            written, computed = attribute_write_names(tree)
            self.changed_attributes.update(written)
            self.unknown_attribute_writes |= computed
            parsed.append((resolved, mod, tree, bindings))

        external_names = self._potential_mutable_exports()
        for path, mod, tree, bindings in parsed:
            consts, regexes = self._module_guards(bindings, external_names)
            self.module_consts_by_mod[mod] = consts
            self.module_regexes_by_mod[mod] = regexes
        for path, mod, tree, bindings in parsed:
            consts, regexes = self._resolve_imported_constants(
                mod, path.name == _INIT_FILENAME, bindings.module_imports
            )
            self._register_module_defs(path, mod, tree, bindings, consts, regexes)

    def _potential_mutable_exports(self):
        names = set()
        for tree in self.parsed_trees.values():
            facts = _module_tree_facts(tree)
            for node in facts.run_nodes:
                if isinstance(node, ast.Attribute):
                    names.add(node.attr)
                elif isinstance(node, ast.ImportFrom):
                    names.update(alias.name for alias in node.names)
        return names

    def _module_guards(self, bindings, external_names):
        consts = {}
        regexes = {}

        def resolve(node):
            return bindings.resolve(
                None, node, self.local_modules, candidates=_MODULE_GUARD_PROVIDERS
            )

        for name, value in bindings.stable_module_bindings().items():
            if (pattern := _extract_compiled_regex(value, resolve)) is not None:
                regexes[name] = pattern
            immutable = isinstance(value, ast.Tuple) or (
                isinstance(value, ast.Call) and resolve(value.func) == "frozenset"
            )
            unexposed = (
                self.complete_scope
                and "*" not in external_names
                and name not in external_names
            )
            if not immutable and not (
                unexposed and bindings.can_use_read_only_value(bindings.tree, name)
            ):
                continue
            if (items := _extract_const_set(value, resolve)) is not None:
                consts[name] = items
        return consts, regexes

    def _register_module_defs(
        self,
        path: Path,
        mod: str,
        tree: ast.Module,
        bindings,
        consts: dict[str, set[object]],
        cregs: dict[str, str],
    ) -> None:
        for stmt in tree.body:
            if (
                isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
                and _defined_symbol(tree, path, stmt.name) is stmt
            ):
                self._register_func(
                    path, mod, tree, stmt, None, bindings, consts, cregs
                )
            elif (
                isinstance(stmt, ast.ClassDef)
                and not stmt.decorator_list
                and _defined_symbol(tree, path, stmt.name) is stmt
            ):
                if (
                    not stmt.bases
                    and not stmt.keywords
                    and "__new__" not in bindings.locals_for(stmt)
                ):
                    self.stable_classes.add((mod, stmt.name))
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                        len(bindings.locals_for(stmt).get(item.name, ())) == 1
                    ):
                        self._register_func(
                            path, mod, tree, item, stmt.name, bindings, consts, cregs
                        )

    def _register_func(
        self,
        path: Path,
        mod: str,
        tree: ast.Module,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        class_name: str | None,
        bindings,
        consts: dict[str, set[object]],
        cregs: dict[str, str],
    ) -> None:
        display = f"{class_name}.{func.name}" if class_name else func.name
        key = f"{mod}::{display}"
        locals_by_name = bindings.locals_for(func)
        self.summaries[key] = FuncSummary(
            key=key,
            display=f"{path.name}:{display}",
            path=path,
            tree=tree,
            func=func,
            class_name=class_name,
            params=_extract_param_names(func, class_name),
            imports=bindings.imports_for(func),
            module_consts={
                name: value
                for name, value in consts.items()
                if name not in locals_by_name
            },
            compiled_regexes={
                name: value
                for name, value in cregs.items()
                if name not in locals_by_name
            },
            bindings=bindings,
            local_modules=self.local_modules,
            is_generator=any(
                isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(func)
            ),
        )
        if class_name:
            self.by_module_class_method[(mod, class_name, func.name)] = key
            self.module_classes.add((mod, class_name))
        else:
            self.by_module_symbol[(mod, func.name)] = key

    def _resolve_mod_name(
        self, cur_mod: str, level: int, imp_mod: str | None, *, is_pkg: bool
    ) -> str:
        if level == 0:
            return imp_mod or ""
        parts = cur_mod.split(".") if cur_mod else []
        drop = level - 1 if is_pkg else level
        base = parts[: len(parts) - drop] if drop <= len(parts) else []
        if imp_mod:
            base.extend(imp_mod.split("."))
        return ".".join(p for p in base if p)

    def _follow_reexport(self, mod: str, sym: str) -> tuple[str, str]:
        seen: set[tuple[str, str]] = set()
        cur = (mod, sym)
        while cur in self.reexports and cur not in seen:
            seen.add(cur)
            cur = self.reexports[cur]
        return cur

    def resolve_call(
        self,
        caller: FuncSummary,
        call: ast.Call,
        local_classes: dict[str, tuple[str, str]],
    ) -> FuncSummary | None:
        if not local_classes:
            cache_key = (caller.key, id(call))
            if cache_key in self._resolved_calls:
                target = self._resolved_calls[cache_key]
                if target is not None:
                    self._callers_of.setdefault(target.key, set()).add(caller.key)
                return target
        else:
            cache_key = None
        if isinstance(
            call.func, ast.Name
        ) and call.func.id in caller.bindings.locals_for(caller.func):
            target = None
        elif isinstance(call.func, ast.Attribute):
            target = self._resolve_method(caller, call)
        else:
            raw = self.resolve_call_in_module(
                caller.path, caller.imports, None, call, {}
            )
            target = raw if self._can_dispatch(raw, call, caller.bindings) else None
        if cache_key is not None:
            self._resolved_calls[cache_key] = target
        if target is not None:
            self._callers_of.setdefault(target.key, set()).add(caller.key)
        return target

    def _resolve_method(self, caller, call):
        call_owner = call.func.value
        target = None
        if isinstance(call_owner, ast.Name) and call_owner.id in caller.imports:
            target = self.resolve_call_in_module(
                caller.path, caller.imports, None, call, {}
            )
            if target is not None and target.class_name is not None:
                return None
        else:
            target = self._resolve_constructed_receiver(
                caller, call_owner, call.func.attr
            )
        return target if self._can_dispatch(target, call, caller.bindings) else None

    def _resolve_constructed_receiver(self, caller, receiver, method):
        if self.unknown_attribute_writes or method in self.changed_attributes:
            return None
        if isinstance(receiver, ast.Name):
            binding = caller.bindings.tables.bound_value(
                receiver, caller.func, module=False
            )
            receiver = binding[1] if binding else None
        if not isinstance(receiver, ast.Call):
            return None
        if isinstance(
            receiver.func, ast.Name
        ) and receiver.func.id in caller.bindings.locals_for(caller.func):
            return None
        owner = self._resolve_class_ref_in_mod(
            caller.path, caller.imports, receiver.func
        )
        key = (
            self.by_module_class_method.get((*owner, method))
            if owner in self.stable_classes
            else None
        )
        return self.summaries.get(key)

    @staticmethod
    def _can_dispatch(target, call, bindings):
        if target is None or target.func.decorator_list:
            return False
        if target.func.args.vararg or target.func.args.kwarg:
            return False
        if target.is_generator:
            return False
        return not isinstance(target.func, ast.AsyncFunctionDef) or isinstance(
            bindings.tables.parents.get(call), ast.Await
        )

    def _resolve_name_call(
        self, cur_mod: str, is_pkg: bool, imports: dict, name: str
    ) -> FuncSummary | None:
        if (cur_mod, name) in self.by_module_symbol:
            return self.summaries[self.by_module_symbol[(cur_mod, name)]]
        if name not in imports:
            return None
        level, imp_mod, imp_sym = imports[name]
        if not imp_sym:
            return None
        tmod, tsym = self._follow_reexport(
            self._resolve_mod_name(cur_mod, level, imp_mod, is_pkg=is_pkg), imp_sym
        )
        k = self.by_module_symbol.get((tmod, tsym))
        return self.summaries[k] if k else None

    def _resolve_import_attr_call(
        self,
        cur_mod: str,
        is_pkg: bool,
        imp_entry: tuple[int, str | None, str | None],
        attr: str,
    ) -> FuncSummary | None:
        level, imp_mod, imp_sym = imp_entry
        tmod = self._resolve_mod_name(cur_mod, level, imp_mod, is_pkg=is_pkg)
        if imp_sym:
            tmod, tsym = self._follow_reexport(tmod, imp_sym)
            k = self.by_module_class_method.get((tmod, tsym, attr))
            if k:
                return self.summaries[k]
            sub = f"{tmod}.{tsym}" if tmod else tsym
            k = self.by_module_symbol.get((sub, attr))
            return self.summaries[k] if k else None
        tmod, tsym = self._follow_reexport(tmod, attr)
        k = self.by_module_symbol.get((tmod, tsym))
        return self.summaries[k] if k else None

    def resolve_call_in_module(
        self,
        path: Path,
        imports: dict[str, tuple[int, str | None, str | None]],
        class_name: str | None,
        call: ast.Call,
        local_classes: dict[str, tuple[str, str]],
    ) -> FuncSummary | None:
        cur_mod = self.file_to_mod.get(path, "")
        is_pkg = path.name == _INIT_FILENAME
        if isinstance(call.func, ast.Name):
            return self._resolve_name_call(cur_mod, is_pkg, imports, call.func.id)
        if not isinstance(call.func, ast.Attribute):
            return None
        attr, val = call.func.attr, call.func.value
        if isinstance(val, ast.Name):
            if val.id in {"self", "cls"} and class_name:
                k = self.by_module_class_method.get((cur_mod, class_name, attr))
                return self.summaries[k] if k else None
            if val.id in local_classes:
                cmod, cname = local_classes[val.id]
                k = self.by_module_class_method.get((cmod, cname, attr))
                return self.summaries[k] if k else None
            if val.id in imports:
                return self._resolve_import_attr_call(
                    cur_mod, is_pkg, imports[val.id], attr
                )
        if isinstance(val, ast.Call):
            cls_ref = self._resolve_class_ref_in_mod(path, imports, val.func)
            if cls_ref and (
                k := self.by_module_class_method.get((cls_ref[0], cls_ref[1], attr))
            ):
                return self.summaries[k]
        return None

    def _resolve_class_ref_in_mod(
        self, path: Path, imports: dict, expr: ast.AST
    ) -> tuple[str, str] | None:
        cur_mod = self.file_to_mod.get(path, "")
        is_pkg = path.name == _INIT_FILENAME
        if isinstance(expr, ast.Name):
            if (cur_mod, expr.id) in self.module_classes:
                return (cur_mod, expr.id)
            if expr.id in imports and imports[expr.id][2]:
                level, imp_mod, imp_sym = imports[expr.id]
                return self._follow_reexport(
                    self._resolve_mod_name(cur_mod, level, imp_mod, is_pkg=is_pkg),
                    imp_sym,
                )
        elif (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in imports
        ):
            level, imp_mod, imp_sym = imports[expr.value.id]
            tmod = self._resolve_mod_name(cur_mod, level, imp_mod, is_pkg=is_pkg)
            if imp_sym:
                tmod = f"{tmod}.{imp_sym}" if tmod else imp_sym
            return self._follow_reexport(tmod, expr.attr)
        return None

    def collect_local_classes(self, caller: FuncSummary) -> dict[str, tuple[str, str]]:
        # Receiver identity is resolved at the call's own lexical position.
        return {}

    def checked_arguments(self, summary: FuncSummary) -> CheckedArguments:
        checks = self._checked_arguments.get(summary.path)
        if checks is None:
            checks = CheckedArguments(summary.tree, summary.path, self.root)
            self._checked_arguments[summary.path] = checks
        return checks

    @staticmethod
    def _arg_for_param(call: ast.Call, callee: FuncSummary, idx: int) -> ast.AST | None:
        if not 0 <= idx < len(callee.params):
            return None
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
            kw.arg is None for kw in call.keywords
        ):
            return None
        positional = len(callee.func.args.posonlyargs) + len(callee.func.args.args)
        if (
            callee.class_name
            and positional
            and callee.params
            and (callee.func.args.posonlyargs + callee.func.args.args)[0].arg
            in {"self", "cls"}
        ):
            positional -= 1
        if idx < positional and idx < len(call.args):
            return call.args[idx]
        pname = callee.params[idx]
        if pname in {arg.arg for arg in callee.func.args.posonlyargs}:
            return None
        return next((kw.value for kw in call.keywords if kw.arg == pname), None)

    @staticmethod
    def _source_env_for_summary(summary: FuncSummary) -> dict[str, int]:
        fn_src = summary.bindings.sources.for_function(summary.func)
        s_env = {
            name: TAINT_ALL
            for name, origins in fn_src.origins.items()
            if not any(any(m in o for m in _CLI_ORIGINS) for o in origins)
        }
        if not fn_src.request_names:
            return s_env
        used_names = {
            n.id for n in ast.walk(summary.func) if isinstance(n, ast.Name)
        }
        for rname in fn_src.request_names:
            if rname in used_names:
                s_env[rname] = TAINT_ALL
        return s_env

    def _seed_source_envs(self) -> dict[str, dict[str, int]]:
        return {
            key: self._source_env_for_summary(summary)
            for key, summary in self.summaries.items()
        }

    def _probe_summary_params(
        self,
        summary: FuncSummary,
        lc: dict[str, tuple[str, str]],
    ) -> bool:
        changed = False
        existing_sinks = {
            (sk.param_idx, sk.rule_id, sk.sink_file, sk.sink_line, sk.sink_col)
            for sk in summary.param_sinks
        }
        for idx, pname in enumerate(summary.params):
            r_mask, sinks = run_body_probe(
                self, summary, {pname: TAINT_ALL}, lc, probe_param=idx
            )
            prev = summary.ret_from_param.get(idx, 0)
            if (prev | r_mask) != prev:
                summary.ret_from_param[idx] = prev | r_mask
                changed = True
            for sk in sinks:
                skey = (
                    sk.param_idx,
                    sk.rule_id,
                    sk.sink_file,
                    sk.sink_line,
                    sk.sink_col,
                )
                if skey not in existing_sinks:
                    existing_sinks.add(skey)
                    summary.param_sinks.append(sk)
                    changed = True
        return changed

    def _update_summary_round(
        self,
        summary: FuncSummary,
        s_env: dict[str, int],
        lc: dict[str, tuple[str, str]],
        *,
        first_round: bool = True,
    ) -> bool:
        changed = False
        if s_env:
            r_src, _ = run_body_probe(self, summary, s_env, lc)
            if (r_src | summary.ret_from_source) != summary.ret_from_source:
                summary.ret_from_source |= r_src
                changed = True
        if self._probe_summary_params(summary, lc):
            changed = True
        guards_changed = False
        if first_round:
            old_guards = summary.param_sanitizes
            summary.param_sanitizes = _parameter_validator(summary)
            guards_changed = old_guards != summary.param_sanitizes
        old_unmodeled = summary.has_unmodeled_return
        proven_changed = self._update_proven_cleared(summary, s_env, lc)
        return (
            proven_changed
            or changed
            or guards_changed
            or summary.has_unmodeled_return != old_unmodeled
        )

    def _has_unmodeled_syntax(self, summary: FuncSummary) -> bool:
        cached = self._unmodeled_syntax.get(summary.key)
        if cached is None:
            cached = any(
                isinstance(
                    n,
                    (
                        ast.Global,
                        ast.Nonlocal,
                        ast.NamedExpr,
                        ast.Lambda,
                        ast.Yield,
                        ast.YieldFrom,
                    ),
                )
                for n in ast.walk(summary.func)
            )
            self._unmodeled_syntax[summary.key] = cached
        return cached

    def _update_proven_cleared(
        self,
        summary: FuncSummary,
        s_env: dict[str, int],
        lc: dict[str, tuple[str, str]],
    ) -> bool:
        body = summary.func.body
        if not isinstance(body[-1], ast.Return) or summary.ret_from_source:
            return False
        if any(
            not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr))
            and not _is_rejection_guard(stmt)
            for stmt in body[:-1]
        ):
            return False
        if self._has_unmodeled_syntax(summary):
            return False
        all_env = {**{p: TAINT_ALL for p in summary.params}, **s_env}
        all_ret, _ = run_body_probe(
            self, summary, all_env, lc, conservative_unknown_calls=True
        )
        cleared_now = TAINT_ALL & ~all_ret
        is_san = _body_has_explicit_sanitizer(self, summary, lc)
        summary.has_unmodeled_return = not (is_san or bool(summary.ret_from_param))
        if cleared_now and is_san and summary.ret_proven_cleared != cleared_now:
            summary.ret_proven_cleared = cleared_now
            return True
        return False

    def _next_active_callers(self, changed_keys: set[str]) -> set[str]:
        return {
            caller_key
            for callee_key in changed_keys
            for caller_key in self._callers_of.get(callee_key, ())
        }

    def _run_fixed_point(
        self,
        all_keys: list[str],
        source_envs: dict[str, dict[str, int]],
        local_cls_cache: dict[str, dict[str, tuple[str, str]]],
    ) -> None:
        active: set[str] | None = None
        for round_idx in range(_MAX_ROUNDS):
            round_keys = (
                all_keys if active is None else [k for k in all_keys if k in active]
            )
            changed_keys = {
                key
                for key in round_keys
                if self._update_summary_round(
                    self.summaries[key],
                    source_envs[key],
                    local_cls_cache[key],
                    first_round=(round_idx == 0),
                )
            }
            active = self._next_active_callers(changed_keys)
            if not active:
                break

    @staticmethod
    def _merge_emitted_hit(emitted: dict, hit: dict) -> None:
        hit_key = (hit["rule_id"], hit["file"], hit["line"], hit["col"])
        previous = emitted.setdefault(hit_key, hit)
        endpoints = previous["metadata"].get(_SQL_DESTINATIONS)
        if previous is not hit and endpoints is not None:
            for target in hit["metadata"].get(_SQL_DESTINATIONS, []):
                if target not in endpoints:
                    endpoints.append(target)

    def solve(self) -> list[dict]:
        """Run bottom-up fixed-point TITO summary computation and emit multi-hop findings."""
        if not self.summaries:
            return []
        proof_root = self.root if self.complete_scope else None
        for summary in self.summaries.values():
            _collect_structured_returns(summary, project_root=proof_root)
        local_cls_cache = {
            k: self.collect_local_classes(s) for k, s in self.summaries.items()
        }
        source_envs = self._seed_source_envs()
        self._run_fixed_point(list(self.summaries), source_envs, local_cls_cache)

        emitted: dict = {}
        for key, summary in self.summaries.items():
            local_hits: list[dict] = []
            run_body_probe(
                self,
                summary,
                source_envs[key],
                local_cls_cache[key],
                emitted=local_hits,
            )
            for hit in local_hits:
                self._merge_emitted_hit(emitted, hit)
        return list(emitted.values())


def scan_python_tito_sinks(
    files: list[Path], project_root: Path, *, complete_scope=False
) -> tuple[list[dict], ProjectTITOIndex]:
    index = ProjectTITOIndex(files, project_root, complete_scope=complete_scope)
    return index.solve(), index
