"""Follow DRF's registered ViewSets into the URL list captured by Django."""

from __future__ import annotations

import ast

from skylos.deadcode.provider_source_dispatch import (
    _AbruptDispatch,
    _DispatchValue,
    _SourceDispatch,
)
from skylos.deadcode.web_framework_ast import _assigned, _literal, _member_names

_ROUTER_MODULES = {"rest_framework", "rest_framework.routers"}
_ROUTERS = {
    "rest_framework.routers.DefaultRouter",
    "rest_framework.routers.SimpleRouter",
}
_VIEWSETS = {
    "rest_framework.viewsets.ViewSet",
    "rest_framework.viewsets.GenericViewSet",
    "rest_framework.viewsets.ModelViewSet",
    "rest_framework.viewsets.ReadOnlyModelViewSet",
}
_MODEL_MIXINS = {
    "rest_framework.mixins.CreateModelMixin",
    "rest_framework.mixins.ListModelMixin",
    "rest_framework.mixins.RetrieveModelMixin",
    "rest_framework.mixins.UpdateModelMixin",
    "rest_framework.mixins.DestroyModelMixin",
}
_STANDARD_ACTIONS = {
    "create",
    "list",
    "retrieve",
    "update",
    "partial_update",
    "destroy",
}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


class _DjangoURLDispatch(_SourceDispatch):
    """Only the URL resolver interprets a DRF router as a registration source."""

    def external_import(self, dotted):
        if dotted in _ROUTER_MODULES or dotted in _ROUTERS:
            return [_DispatchValue("drf_import", dotted)]
        return []

    def extend_registration(self, node, context, env, caller):
        """Django also allows an existing pattern list to extend with router.urls."""
        if (
            self.branch_depth
            or not isinstance(node.op, ast.Add)
            or not isinstance(node.target, ast.Name)
        ):
            return False
        target = env.get(node.target.id, ())
        if (
            len(target) != 1
            or not isinstance(target[0], _DispatchValue)
            or target[0].kind != "sequence"
            or not isinstance(target[0].node, ast.List)
        ):
            return False
        values = self.value(node.value, context, env, caller)
        if (
            len(values) != 1
            or not isinstance(values[0], _DispatchValue)
            or values[0].kind != "drf_urls"
        ):
            self.invalidate(values)
            self.invalidate([value for items in env.values() for value in items])
            raise _AbruptDispatch
        fields = target[0].fields
        fields[len(fields)] = [
            _DispatchValue("drf_mount", receiver=values[0], guards=(values[0],))
        ]
        return True

    def framework_attribute(self, receiver, name):
        if receiver.kind == "drf_import":
            return self.external_import(f"{receiver.node}.{name}")
        if receiver.kind == "drf_router":
            if name == "register":
                return [
                    _DispatchValue(
                        "drf_register", receiver=receiver, guards=(receiver,)
                    )
                ]
            if name == "urls":
                # BaseRouter caches this list. A later register() invalidates
                # the cache without adding routes to an already captured list.
                if "urls" not in receiver.fields:
                    receiver.fields["urls"] = [
                        _DispatchValue(
                            "drf_urls",
                            receiver.node,
                            fields={"entries": list(receiver.fields["entries"])},
                        )
                    ]
                return receiver.fields["urls"]
        if receiver.kind in {"drf_router", "drf_urls"}:
            return [
                _DispatchValue("opaque_bound", receiver=receiver, guards=(receiver,))
            ]
        return []

    def invoke(self, function, args, kwargs, caller):
        if isinstance(function, _DispatchValue) and self.usable(function):
            if function.kind == "drf_import" and function.node in _ROUTERS:
                return [
                    _DispatchValue("drf_router", function.node, fields={"entries": []})
                ]
            if function.kind == "drf_register":
                self._register(function.receiver, args, kwargs)
                return []
            if (
                function.kind == "django_registration"
                and function.node == "django.urls.include"
            ):
                supplied = self.native_arguments(args, kwargs, ("arg", "namespace"), 1)
                arg = supplied["arg"]
                if (
                    len(arg) == 1
                    and isinstance(arg[0], _DispatchValue)
                    and arg[0].kind == "drf_urls"
                    and supplied.get("namespace", [None]) == [None]
                ):
                    return [
                        _DispatchValue(
                            "drf_include", receiver=arg[0], guards=(function, arg[0])
                        )
                    ]
        return super().invoke(function, args, kwargs, caller)

    def _register(self, router, args, kwargs):
        supplied = self.native_arguments(
            args, kwargs, ("prefix", "viewset", "basename"), 2
        )
        router.fields.pop("urls", None)
        viewset = supplied["viewset"]
        basename = supplied.get("basename", [None])
        if (
            self.audit_only
            or self.branch_depth
            or len(supplied["prefix"]) != 1
            or not isinstance(supplied["prefix"][0], str)
            or len(viewset) != 1
            or not isinstance(viewset[0], _DispatchValue)
            or viewset[0].kind != "class"
            or len(basename) != 1
            or not isinstance(basename[0], (str, type(None)))
        ):
            return
        entries = router.fields["entries"]
        if basename != [None] and any(entry.node == basename[0] for entry in entries):
            self.invalidate([router])
            return
        entries.append(
            _DispatchValue(
                "drf_entry", basename[0], receiver=viewset[0], guards=(viewset[0],)
            )
        )


def _action_arguments(call):
    """DRF's action(methods=None, detail=None, ...) requires explicit detail."""
    if len(call.args) > 4 or any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    args = dict(zip(("methods", "detail", "url_path", "url_name"), call.args))
    for kw in call.keywords:
        if kw.arg is None or kw.arg in args:
            return None
        args[kw.arg] = kw.value
    if not isinstance(_literal(args.get("detail")), bool):
        return None
    return args


def _setting(members, name):
    if name not in members:
        return None
    return _assigned(members[name][1])[1]


def _allows_request(args, members):
    methods = args.get("methods")
    if methods is None or isinstance(methods, ast.Constant) and methods.value is None:
        mapped = {"get"}
    else:
        mapped = {method.lower() for method in _member_names(methods)}
    if "get" in mapped:
        mapped.add("head")
    # ViewSet.as_view passes action options to the view instance before dispatch.
    if "http_method_names" in args:
        allowed = _member_names(args["http_method_names"])
    elif "http_method_names" in members:
        allowed = _member_names(_setting(members, "http_method_names"))
    else:
        allowed = _HTTP_METHODS
    return bool(mapped & allowed)


def _accepts_request(signature, args, members):
    positional = [*signature.posonlyargs, *signature.args]
    if len(positional) < 2 and signature.vararg is None:
        return False
    keywords = set()
    if _literal(args["detail"]):
        lookup = (
            _literal(_setting(members, "lookup_url_kwarg"))
            or _literal(_setting(members, "lookup_field"))
            or "pk"
        )
        if not isinstance(lookup, str):
            return False
        keywords.add(lookup)
    # Arbitrary URL captures can add other arguments. Decline signatures that
    # need those extra values instead of inventing arguments for the handler.
    if keywords & {arg.arg for arg in positional[:2]}:
        return False
    if len(signature.posonlyargs) > 2:
        return False
    declared = {arg.arg for arg in [*positional[2:], *signature.kwonlyargs]}
    required = {
        arg.arg for arg in positional[2 : len(positional) - len(signature.defaults)]
    }
    required.update(
        arg.arg
        for arg, default in zip(signature.kwonlyargs, signature.kw_defaults)
        if default is None
    )
    return required <= keywords and (
        signature.kwarg is not None or keywords <= declared
    )


def _viewset_members(mro, classes, intact):
    """Like get_extra_actions(), inspect effective members, including overrides."""
    members = {}
    for owner in mro or ():
        if not intact(owner):
            return {}
        if owner in _VIEWSETS:
            return members
        if owner in _MODEL_MIXINS:
            continue
        if owner not in classes:
            break
        for name, node in classes[owner][2].items():
            members.setdefault(name, (owner, node))
    return {}


def _actions(members, scanners, basename, source):
    if not members or {"as_view", "dispatch", "get_extra_actions"} & members.keys():
        return
    if basename is None and not isinstance(
        _setting(members, "queryset"), (ast.Name, ast.Attribute, ast.Call)
    ):
        return
    for name, (owner, node) in members.items():
        scanner = scanners[owner.rpartition(".")[0]]
        call = scanner.drf_actions.get(node)
        if call is None or name in _STANDARD_ACTIONS or source.deferred_body(node):
            continue
        args = _action_arguments(call)
        if (
            args
            and _allows_request(args, members)
            and _accepts_request(node.args, args, members)
        ):
            target = scanner.definition(
                owner + "." + name, line=node.lineno, kind="method"
            )
            if target is not None:
                yield target


def registered_actions(urls, source, scanners, classes, intact):
    from skylos.deadcode.django_framework_liveness import _auth_class_mro

    if not (
        source.usable(urls)
        and intact(urls.node)
        and intact("rest_framework.decorators.action")
    ):
        return
    for entry in urls.fields["entries"]:
        if not source.usable(entry):
            continue
        node = entry.receiver.node
        definition = source.definition_at(node)
        if (
            definition is None
            or definition.type != "class"
            or definition.name not in classes
        ):
            continue
        if classes[definition.name][0] is not definition:
            continue
        mro = _auth_class_mro(definition.name, scanners, classes)
        yield from _actions(
            _viewset_members(mro, classes, intact), scanners, entry.node, source
        )
