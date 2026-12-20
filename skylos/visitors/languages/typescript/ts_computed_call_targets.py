"""Analyzer-side narrowing for TypeScript dynamic computed-callable markers."""

from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass, field

from .ts_private_context import build_ts_file_class_context
from .ts_private_exports import TsPrivateExportResolver, decode_imp_obs
from .ts_private_graph import ClassRef, TsFileClassContext

COMPUTED_CALL_MARKER = "~.<computed_call>"
COMPUTED_CALL_PREFIX = "~.<computed_call>:"
LOCAL_CLS_PREFIX = "~.<computed_call>:local:"
IMP_CLS_PREFIX = "~.<computed_call>:cls:"
IMP_CALL_PREFIX = "~.<computed_call>:call:"
_TS_JS_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")


def partition_ts_dynamic_call_refs(
    refs: list[tuple[str, str]],
) -> tuple[list[tuple[str, str]], set[str], list[tuple[str, str]]]:
    """Strip TS dynamic computed-call markers from ``refs`` and return parsed sets."""
    dynamic_files: set[str] = set()
    dynamic_targets: list[tuple[str, str]] = []
    if not any(
        ref == COMPUTED_CALL_MARKER or ref.startswith(COMPUTED_CALL_PREFIX)
        for ref, _ in refs
    ):
        return refs, dynamic_files, dynamic_targets
    filtered: list[tuple[str, str]] = []
    for ref, ref_file in refs:
        if ref == COMPUTED_CALL_MARKER:
            if ref_file:
                dynamic_files.add(os.path.realpath(str(ref_file)))
        elif ref.startswith(COMPUTED_CALL_PREFIX):
            if ref_file:
                dynamic_targets.append((os.path.realpath(str(ref_file)), ref))
        else:
            filtered.append((ref, ref_file))
    return filtered, dynamic_files, dynamic_targets


def _is_creditable_ts_method(def_obj) -> bool:
    if def_obj.type != "method" or def_obj.references > 0 or "." not in def_obj.name:
        return False
    if def_obj.simple_name.startswith("#") or getattr(def_obj, "is_private_member", False):
        return False
    return str(def_obj.filename).lower().endswith(_TS_JS_EXTS)


def credit_ts_targeted_dynamic_call_methods(
    definitions,
    targeted_classes: set[tuple[str, str]],
    realpath_cache: dict[str, str],
) -> None:
    """Credit public methods on classes directly targeted by computed callables."""
    if not targeted_classes:
        return
    for def_obj in definitions:
        if not _is_creditable_ts_method(def_obj):
            continue
        raw_file = str(def_obj.filename)
        owner_real = realpath_cache.get(raw_file)
        if owner_real is None:
            owner_real = realpath_cache[raw_file] = os.path.realpath(raw_file)
        owner_name = def_obj.name.rsplit(".", 1)[0].rsplit(".", 1)[-1]
        if (owner_real, owner_name) in targeted_classes:
            def_obj.references = 1


@dataclass
class _TargetResolver:
    export_resolver: TsPrivateExportResolver
    parsed_cache: dict[str, tuple[object, bytes]]
    parse_fn: object
    ctx_cache: dict[str, TsFileClassContext] = field(default_factory=dict)
    classes_by_name_cache: dict[str, dict[str, list[ClassRef]]] = field(default_factory=dict)
    expanded_ok: set[tuple[str, str]] = field(default_factory=set)
    broad_files: set[str] = field(default_factory=set)
    targeted: set[tuple[str, str]] = field(default_factory=set)

    def _file_ctx(self, file_real: str) -> TsFileClassContext:
        cached = self.ctx_cache.get(file_real)
        if cached is not None:
            return cached
        parsed = self.parsed_cache.get(file_real)
        if parsed is None:
            parsed = self.parse_fn(file_real)
            self.parsed_cache[file_real] = parsed
        ctx = build_ts_file_class_context(parsed[0], parsed[1])
        self.ctx_cache[file_real] = ctx
        return ctx

    def _local_classes_by_name(self, file_real: str) -> dict[str, list[ClassRef]]:
        cached = self.classes_by_name_cache.get(file_real)
        if cached is not None:
            return cached
        ctx = self._file_ctx(file_real)
        by_name: dict[str, list[ClassRef]] = defaultdict(list)
        for cls_ref in ctx.local_classes:
            if cls_ref[0] == "local" and cls_ref[3]:
                by_name[cls_ref[3]].append(cls_ref)
        self.classes_by_name_cache[file_real] = by_name
        return by_name

    def _enqueue_class_name(
        self,
        file_real: str,
        cls_name: str,
        visited_names: set[tuple[str, str]],
        visited_refs: set[tuple[str, ClassRef]],
        ref_stack: list[tuple[str, ClassRef]],
    ) -> None:
        key = (file_real, cls_name)
        if key in visited_names:
            return
        visited_names.add(key)
        self.targeted.add(key)
        if key in self.expanded_ok:
            return
        for cls_ref in self._local_classes_by_name(file_real).get(cls_name, ()):
            ref_key = (file_real, cls_ref)
            if ref_key not in visited_refs:
                visited_refs.add(ref_key)
                ref_stack.append(ref_key)

    def _step_base_ref(
        self,
        curr_file: str,
        base: ClassRef,
        visited_names: set[tuple[str, str]],
        visited_refs: set[tuple[str, ClassRef]],
        ref_stack: list[tuple[str, ClassRef]],
    ) -> bool:
        if base[0] == "ext":
            return False
        if base[0] == "local":
            if base[3]:
                self.targeted.add((curr_file, base[3]))
                visited_names.add((curr_file, base[3]))
            base_key = (curr_file, base)
            if base_key not in visited_refs:
                visited_refs.add(base_key)
                ref_stack.append(base_key)
            return True
        if base[0] == "imp":
            cls_set, target_mod, opaque = self.export_resolver.resolve_class_export(
                curr_file, base[1], base[2]
            )
            if target_mod is None or opaque or not cls_set:
                return False
            for decl_real, cname in cls_set:
                self._enqueue_class_name(
                    decl_real, cname, visited_names, visited_refs, ref_stack
                )
            return True
        return False

    def _expand_class_ancestors(self, file_real: str, cls_name: str) -> bool:
        if (file_real, cls_name) in self.expanded_ok:
            return True
        visited_names: set[tuple[str, str]] = set()
        visited_refs: set[tuple[str, ClassRef]] = set()
        ref_stack: list[tuple[str, ClassRef]] = []
        self._enqueue_class_name(
            file_real, cls_name, visited_names, visited_refs, ref_stack
        )
        while ref_stack:
            curr_file, cls_ref = ref_stack.pop()
            ctx = self._file_ctx(curr_file)
            if cls_ref in ctx.unknown_base_classes:
                return False
            for base in ctx.class_bases.get(cls_ref, ()):
                if not self._step_base_ref(
                    curr_file, base, visited_names, visited_refs, ref_stack
                ):
                    return False
        self.expanded_ok.update(visited_names)
        return True

    def _apply_single_return_ref(self, fn_real: str, ref: ClassRef) -> bool:
        if ref[0] == "local" and ref[3]:
            return self._expand_class_ancestors(fn_real, ref[3])
        if ref[0] != "imp":
            return False
        cls_set, target_mod, opaque = self.export_resolver.resolve_class_export(
            fn_real, ref[1], ref[2]
        )
        if target_mod is None or opaque or not cls_set:
            return False
        return all(
            self._expand_class_ancestors(decl_real, cname)
            for decl_real, cname in cls_set
        )

    def _apply_return_refs(self, fn_real: str, refs: frozenset[ClassRef]) -> bool:
        return all(self._apply_single_return_ref(fn_real, ref) for ref in refs)

    def _handle_imp_class(self, obs_real: str, payload: str) -> None:
        decoded = decode_imp_obs(payload, has_prop=False)
        if decoded is None:
            self.broad_files.add(obs_real)
            return
        cls_set, target_mod, opaque = self.export_resolver.resolve_class_export(
            obs_real, decoded[0], decoded[1]
        )
        if target_mod is None:
            self.broad_files.add(obs_real)
            return
        if opaque or not cls_set:
            self.broad_files.add(target_mod)
            self.broad_files.update(opaque)
            return
        for decl_real, cname in cls_set:
            if not self._expand_class_ancestors(decl_real, cname):
                self.broad_files.add(decl_real)

    def _apply_factory_target(self, fn_real: str, fn_name: str) -> None:
        fn_ctx = self._file_ctx(fn_real)
        fn_key = fn_ctx.top_level_bindings.get(fn_name)
        rets = fn_ctx.binding_returns.get(fn_key) if fn_key is not None else None
        if fn_key is None or fn_key in fn_ctx.unknown_returns or not rets:
            self.broad_files.add(fn_real)
        elif not self._apply_return_refs(fn_real, rets):
            self.broad_files.add(fn_real)

    def _handle_imp_call(self, obs_real: str, payload: str) -> None:
        decoded = decode_imp_obs(payload, has_prop=False)
        if decoded is None:
            self.broad_files.add(obs_real)
            return
        vals, target_mod = self.export_resolver.resolve_value_export(
            obs_real, decoded[0], decoded[1]
        )
        if target_mod is None:
            self.broad_files.add(obs_real)
            return
        if not vals:
            self.broad_files.add(target_mod)
            return
        for fn_real, fn_name in vals:
            self._apply_factory_target(fn_real, fn_name)

    def apply_marker(self, obs_real: str, marker: str) -> None:
        if marker.startswith(LOCAL_CLS_PREFIX):
            cname = marker[len(LOCAL_CLS_PREFIX) :]
            if not self._expand_class_ancestors(obs_real, cname):
                self.broad_files.add(obs_real)
        elif marker.startswith(IMP_CLS_PREFIX):
            self._handle_imp_class(obs_real, marker[len(IMP_CLS_PREFIX) :])
        elif marker.startswith(IMP_CALL_PREFIX):
            self._handle_imp_call(obs_real, marker[len(IMP_CALL_PREFIX) :])
        else:
            self.broad_files.add(obs_real)


def resolve_ts_dynamic_call_protection(
    dynamic_call_files: set[str],
    dynamic_call_targets: list[tuple[str, str]],
    *,
    defs,
    ts_raw_imports,
    ts_resolver,
    parsed_cache: dict[str, tuple[object, bytes]],
    parse_fn,
) -> tuple[set[str], set[tuple[str, str]]]:
    """Narrow targeted computed-call markers to exact ``(file, class)`` or module roots."""
    if not dynamic_call_targets:
        return set(dynamic_call_files), set()
    realpath_cache: dict[str, str] = {}

    def canon(path) -> str:
        raw = str(path or "")
        if not raw:
            return ""
        if (res := realpath_cache.get(raw)) is None:
            res = realpath_cache[raw] = os.path.realpath(raw)
        return res

    resolver = _TargetResolver(
        export_resolver=TsPrivateExportResolver(defs, canon, ts_raw_imports, ts_resolver),
        parsed_cache=parsed_cache,
        parse_fn=parse_fn,
        broad_files=set(dynamic_call_files),
    )
    for obs_real, marker in dynamic_call_targets:
        resolver.apply_marker(obs_real, marker)
    return resolver.broad_files, resolver.targeted
