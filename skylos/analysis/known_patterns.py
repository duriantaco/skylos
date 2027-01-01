import ast
import fnmatch

HARD_ENTRYPOINTS = {
    "__new__",
    "__init__",
    "__del__",
    "__repr__",
    "__str__",
    "__bytes__",
    "__format__",
    "__lt__",
    "__le__",
    "__eq__",
    "__ne__",
    "__gt__",
    "__ge__",
    "__hash__",
    "__bool__",
    "__getattr__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "__dir__",
    "__get__",
    "__set__",
    "__delete__",
    "__set_name__",
    "__init_subclass__",
    "__class_getitem__",
    "__len__",
    "__length_hint__",
    "__getitem__",
    "__setitem__",
    "__delitem__",
    "__missing__",
    "__iter__",
    "__next__",
    "__reversed__",
    "__contains__",
    "__enter__",
    "__exit__",
    "__aenter__",
    "__aexit__",
    "__call__",
    "__await__",
    "__aiter__",
    "__anext__",
    "__add__",
    "__sub__",
    "__mul__",
    "__truediv__",
    "__floordiv__",
    "__mod__",
    "__pow__",
    "__matmul__",
    "__radd__",
    "__rsub__",
    "__rmul__",
    "__iadd__",
    "__neg__",
    "__pos__",
    "__abs__",
    "__invert__",
    "__int__",
    "__float__",
    "__index__",
    "__round__",
    "__reduce__",
    "__reduce_ex__",
    "__getstate__",
    "__setstate__",
    "__copy__",
    "__deepcopy__",
    "__post_init__",
    "__attrs_post_init__",
    "__attrs_pre_init__",
    "__fspath__",
}

PYTEST_HOOKS = {
    "pytest_addhooks",
    "pytest_configure",
    "pytest_unconfigure",
    "pytest_addoption",
    "pytest_cmdline_main",
    "pytest_cmdline_parse",
    "pytest_collect_file",
    "pytest_ignore_collect",
    "pytest_collection_modifyitems",
    "pytest_collection_finish",
    "pytest_report_collectionfinish",
    "pytest_runtest_setup",
    "pytest_runtest_teardown",
    "pytest_runtest_logstart",
    "pytest_runtest_logfinish",
    "pytest_runtest_logreport",
    "pytest_runtest_makereport",
    "pytest_generate_tests",
    "pytest_fixture_setup",
    "pytest_fixture_post_finalizer",
    "pytest_load_initial_conftests",
    "pytest_sessionstart",
    "pytest_sessionfinish",
    "pytest_exception_interact",
    "pytest_internalerror",
    "pytest_keyboard_interrupt",
    "pytest_assertrepr_compare",
    "pytest_report_header",
    "pytest_terminal_summary",
    "pytest_runtest_protocol",
    "pytest_runtest_call",
    "pytest_pyfunc_call",
}

UNITTEST_METHODS = {
    "setUp",
    "tearDown",
    "setUpClass",
    "tearDownClass",
    "setUpModule",
    "tearDownModule",
}

DJANGO_MODEL_METHODS = {
    "save",
    "delete",
    "clean",
    "clean_fields",
    "validate_unique",
    "full_clean",
    "get_absolute_url",
    "get_queryset",
    "natural_key",
}
DJANGO_MODEL_BASES = {"Model", "Manager", "QuerySet"}

DJANGO_VIEW_METHODS = {
    "dispatch",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "get_queryset",
    "get_object",
    "get_context_data",
    "get_template_names",
    "get_form",
    "get_form_class",
    "get_form_kwargs",
    "get_success_url",
    "form_valid",
    "form_invalid",
}
DJANGO_VIEW_BASES = {
    "View",
    "TemplateView",
    "ListView",
    "DetailView",
    "CreateView",
    "UpdateView",
    "DeleteView",
    "FormView",
    "RedirectView",
    "ArchiveIndexView",
    "YearArchiveView",
    "MonthArchiveView",
    "DayArchiveView",
    "DateDetailView",
}

DJANGO_ADMIN_METHODS = {
    "get_list_display",
    "get_list_filter",
    "get_search_fields",
    "get_readonly_fields",
    "get_fieldsets",
    "get_fields",
    "get_exclude",
    "get_ordering",
    "get_prepopulated_fields",
    "get_queryset",
    "get_inline_instances",
    "get_urls",
    "get_form",
    "get_changelist",
    "get_changelist_form",
    "get_formsets_with_inlines",
    "has_add_permission",
    "has_change_permission",
    "has_delete_permission",
    "has_view_permission",
    "has_module_permission",
    "save_model",
    "delete_model",
    "save_formset",
    "save_related",
    "formfield_for_dbfield",
    "formfield_for_foreignkey",
    "formfield_for_manytomany",
    "formfield_for_choice_field",
    "response_add",
    "response_change",
    "response_delete",
    "changelist_view",
    "add_view",
    "change_view",
    "delete_view",
    "history_view",
    "lookup_allowed",
    "delete_queryset",
    "get_actions",
    "get_search_results",
    "get_inlines",
    "get_list_display_links",
    "get_list_select_related",
    "get_autocomplete_fields",
    "get_sortable_by",
    "get_changeform_initial_data",
    "get_deleted_objects",
    "render_change_form",
}
DJANGO_ADMIN_BASES = {
    "UserAdmin",
    "GroupAdmin",
    "ModelAdmin",
    "TabularInline",
    "StackedInline",
    "InlineModelAdmin",
}

DJANGO_FORM_METHODS = {"clean", "is_valid", "save"}
DJANGO_FORM_BASES = {"Form", "ModelForm", "BaseForm", "BaseModelForm"}

DJANGO_COMMAND_METHODS = {"add_arguments", "handle"}
DJANGO_COMMAND_BASES = {"BaseCommand", "Command"}

DJANGO_APPCONFIG_METHODS = {"ready"}
DJANGO_APPCONFIG_BASES = {"AppConfig"}

DJANGO_MIDDLEWARE_METHODS = {
    "process_request",
    "process_response",
    "process_view",
    "process_exception",
    "process_template_response",
}
DJANGO_MIDDLEWARE_BASES = {
    "MiddlewareMixin",
    "SecurityMiddleware",
    "SessionMiddleware",
    "CommonMiddleware",
    "CsrfViewMiddleware",
    "AuthenticationMiddleware",
    "MessageMiddleware",
}

DJANGO_SIGNAL_METHODS = {
    "pre_save",
    "post_save",
    "pre_delete",
    "post_delete",
    "m2m_changed",
    "pre_init",
    "post_init",
    "pre_migrate",
    "post_migrate",
    "request_started",
    "request_finished",
    "got_request_exception",
}

DRF_VIEWSET_METHODS = {
    "list",
    "create",
    "retrieve",
    "update",
    "partial_update",
    "destroy",
    "get_queryset",
    "get_object",
    "get_serializer",
    "get_serializer_class",
    "get_serializer_context",
    "perform_create",
    "perform_update",
    "perform_destroy",
    "get_permissions",
    "get_throttles",
    "get_authenticators",
    "get_renderers",
    "get_parsers",
    "get_paginated_response",
    "paginate_queryset",
    "filter_queryset",
    "get_exception_handler",
    "initial",
    "finalize_response",
    "permission_denied",
    "throttled",
}
DRF_VIEWSET_BASES = {
    "APIView",
    "ViewSet",
    "ModelViewSet",
    "GenericViewSet",
    "GenericAPIView",
    "CreateAPIView",
    "ListAPIView",
    "RetrieveAPIView",
    "DestroyAPIView",
    "UpdateAPIView",
    "ListCreateAPIView",
    "RetrieveUpdateAPIView",
    "RetrieveDestroyAPIView",
    "RetrieveUpdateDestroyAPIView",
}

DRF_SERIALIZER_METHODS = {
    "to_representation",
    "to_internal_value",
    "validate",
    "create",
    "update",
    "save",
    "is_valid",
    "run_validators",
    "get_fields",
    "get_validators",
    "get_initial",
    "get_value",
}
DRF_SERIALIZER_BASES = {
    "Serializer",
    "ModelSerializer",
    "ListSerializer",
    "BaseSerializer",
    "HyperlinkedModelSerializer",
}

# SerializerMetaclass collects Field instances. BaseSerializer and ListSerializer
# are fields themselves, but do not install that metaclass on their subclasses.
# https://github.com/encode/django-rest-framework/blob/3.16.1/rest_framework/serializers.py
DRF_DECLARATIVE_SERIALIZERS = frozenset(
    f"rest_framework.serializers.{name}"
    for name in ("Serializer", "ModelSerializer", "HyperlinkedModelSerializer")
)

# Public field classes and their re-exports from rest_framework.serializers.
# https://www.django-rest-framework.org/api-guide/fields/
# https://www.django-rest-framework.org/api-guide/relations/
_DRF_FIELDS = {
    "Field",
    "BooleanField",
    "CharField",
    "ChoiceField",
    "DateField",
    "DateTimeField",
    "DecimalField",
    "DictField",
    "DurationField",
    "EmailField",
    "FileField",
    "FilePathField",
    "FloatField",
    "HiddenField",
    "HStoreField",
    "IPAddressField",
    "ImageField",
    "IntegerField",
    "JSONField",
    "ListField",
    "ModelField",
    "MultipleChoiceField",
    "ReadOnlyField",
    "RegexField",
    "SerializerMethodField",
    "SlugField",
    "TimeField",
    "URLField",
    "UUIDField",
}
_DRF_RELATIONS = {
    "HyperlinkedIdentityField",
    "HyperlinkedRelatedField",
    "ManyRelatedField",
    "PrimaryKeyRelatedField",
    "RelatedField",
    "SlugRelatedField",
    "StringRelatedField",
}
DRF_FIELD_CLASSES = frozenset(
    f"rest_framework.{module}.{name}"
    for module, names in (
        ("fields", _DRF_FIELDS),
        ("relations", _DRF_RELATIONS | {"Field"}),
        ("serializers", _DRF_FIELDS | _DRF_RELATIONS | DRF_SERIALIZER_BASES),
    )
    for name in names
)

DRF_PERMISSION_METHODS = {"has_permission", "has_object_permission"}
DRF_PERMISSION_BASES = {"BasePermission"}

# docutils/Sphinx Directive subclasses declare these as class attributes;
# the framework reads them, never the user's code.
DOCUTILS_DIRECTIVE_ATTRS = {
    "has_content",
    "required_arguments",
    "optional_arguments",
    "final_argument_whitespace",
    "option_spec",
}

STARLETTE_MIDDLEWARE_METHODS = {"dispatch"}
STARLETTE_MIDDLEWARE_BASES = {
    "BaseHTTPMiddleware",
    "HTTPMiddleware",
}

FASTAPI_CBVROUTER_BASES = {"APIRouter", "CBVRouter"}

CELERY_TASK_METHODS = {"run"}
CELERY_TASK_BASES = {"Task", "BaseTask"}

CLICK_COMMAND_METHODS = {"invoke"}
CLICK_COMMAND_BASES = {"BaseCommand", "Command", "Group", "MultiCommand"}

PYDANTIC_MODEL_METHODS = {
    "model_post_init",
    "model_validate",
    "model_dump",
}
PYDANTIC_VALIDATOR_DECORATORS = {
    "validator",
    "field_validator",
    "model_validator",
    "root_validator",
    "field_serializer",
    "model_serializer",
    "computed_field",
}

SQLALCHEMY_MODEL_METHODS = {
    "__tablename__",
}
SQLALCHEMY_MODEL_BASES = {"Base", "DeclarativeBase"}

FLASK_RESTFUL_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
}
FLASK_RESTFUL_BASES = {"Resource", "MethodView"}

MARSHMALLOW_METHODS = {
    "load",
    "dump",
    "dumps",
    "loads",
}
MARSHMALLOW_HOOK_DECORATORS = {
    "pre_load",
    "post_load",
    "pre_dump",
    "post_dump",
    "validates",
    "validates_schema",
}

TORNADO_HANDLER_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "prepare",
    "on_finish",
    "on_connection_close",
    "write_error",
}
TORNADO_HANDLER_BASES = {"RequestHandler", "WebSocketHandler"}

STARLETTE_ENDPOINT_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
}
STARLETTE_ENDPOINT_BASES = {"HTTPEndpoint", "WebSocketEndpoint"}


PROTOCOL_METHODS = {
    # collections.abc
    "Set": {"_from_iterable", "_hash", "isdisjoint"},
    "MutableSet": {"_from_iterable", "add", "discard"},
    "Mapping": {"keys", "values", "items", "get", "__contains__", "__eq__", "__ne__"},
    "MutableMapping": {"pop", "popitem", "clear", "update", "setdefault"},
    "Sequence": {"index", "count", "__reversed__"},
    "MutableSequence": {"append", "clear", "reverse", "extend", "pop", "insert"},
    # io
    "RawIOBase": {
        "read",
        "readall",
        "readinto",
        "write",
        "seekable",
        "readable",
        "writable",
        "isatty",
        "fileno",
        "flush",
        "close",
        "truncate",
    },
    "BufferedIOBase": {
        "read",
        "read1",
        "readinto",
        "readinto1",
        "write",
        "detach",
        "seekable",
        "readable",
        "writable",
        "flush",
        "close",
    },
    "TextIOBase": {
        "read",
        "readline",
        "write",
        "detach",
        "seekable",
        "readable",
        "writable",
        "flush",
        "close",
    },
    "IOBase": {
        "seekable",
        "readable",
        "writable",
        "isatty",
        "fileno",
        "flush",
        "close",
        "truncate",
        "seek",
        "tell",
        "readlines",
        "writelines",
    },
    # threading
    "Thread": {"run", "start"},
    # multiprocessing
    "Process": {"run"},
    # unittest
    "TestCase": {"setUp", "tearDown", "setUpClass", "tearDownClass"},
    # logging
    "Handler": {
        "emit",
        "handle",
        "flush",
        "close",
        "createLock",
        "acquire",
        "release",
        "format",
        "filter",
    },
    "Filter": {"filter"},
    "Formatter": {"format", "formatTime", "formatException", "formatStack"},
    # argparse
    "Action": {"__call__", "format_usage"},
    # ast
    "NodeVisitor": {"visit", "generic_visit"},
    "NodeTransformer": {"visit", "generic_visit"},
    # cmd
    "Cmd": {
        "precmd",
        "postcmd",
        "preloop",
        "postloop",
        "emptyline",
        "default",
        "completedefault",
        "completenames",
        "parseline",
        "onecmd",
    },
    # http.server
    "BaseHTTPRequestHandler": {
        "do_GET",
        "do_POST",
        "do_PUT",
        "do_DELETE",
        "do_HEAD",
        "do_OPTIONS",
        "do_PATCH",
        "log_message",
        "log_request",
        "log_error",
    },
    # json
    "JSONEncoder": {"default", "encode", "iterencode"},
    "JSONDecoder": {"decode", "raw_decode"},
    # pickle
    "Pickler": {"reducer_override", "persistent_id"},
    "Unpickler": {"persistent_load", "find_class"},
    # xml.sax
    "ContentHandler": {
        "startDocument",
        "endDocument",
        "startElement",
        "endElement",
        "characters",
        "startPrefixMapping",
        "endPrefixMapping",
    },
    # contextlib
    "AbstractContextManager": {"__enter__", "__exit__"},
    "AbstractAsyncContextManager": {"__aenter__", "__aexit__"},
    # typing protocols (common names)
    "Protocol": {"__call__"},
    # setuptools / hatch
    "Command": {"run", "initialize_options", "finalize_options"},
    "BuildHookInterface": {"initialize", "clean", "finalize"},
    # SQLAlchemy custom column types: the engine calls these hooks.
    "TypeDecorator": {
        "process_bind_param",
        "process_result_value",
        "process_literal_param",
        "load_dialect_impl",
        "coerce_compared_value",
        "bind_expression",
        "column_expression",
        "compare_values",
        "copy",
    },
    "UserDefinedType": {
        "get_col_spec",
        "bind_processor",
        "result_processor",
        "literal_processor",
        "bind_expression",
        "column_expression",
        "coerce_compared_value",
    },
}

# Class attributes SQLAlchemy reads from custom column types.
SQLALCHEMY_TYPE_BASES = {"TypeDecorator", "UserDefinedType"}
SQLALCHEMY_TYPE_ATTRS = {
    "impl",
    "cache_ok",
    "coerce_to_is_types",
    "comparator_factory",
    "should_evaluate_none",
}

PROTOCOL_METHOD_TO_BASES: dict[str, set[str]] = {}
for _base, _methods in PROTOCOL_METHODS.items():
    for _method in _methods:
        PROTOCOL_METHOD_TO_BASES.setdefault(_method, set()).add(_base)

SOFT_PATTERNS = [
    ("test_*", 40, "test_file"),
    ("*_test", 40, "test_file"),
    ("clean_*", 25, "django"),
    ("validate_*", 20, "django"),
    ("handle_*", 15, None),
    ("*_handler", 15, None),
    ("*_callback", 15, None),
    ("on_*", 10, None),
    ("setup_*", 15, None),
    ("teardown_*", 15, None),
    ("*Plugin", 20, None),
    ("pytest_*", 30, None),
    ("visit_*", 20, None),
    ("leave_*", 20, None),
]


def matches_pattern(name, pattern):
    if "?" not in pattern and "[" not in pattern:
        star = pattern.find("*")
        if star == -1:
            return name == pattern
        if star == len(pattern) - 1:
            return name.startswith(pattern[:-1])
        if star == 0 and "*" not in pattern[1:]:
            return name.endswith(pattern[1:])
    return fnmatch.fnmatchcase(name, pattern)


def base_class_name(base):
    """Simple name of a class base: ``Thread``, ``threading.Thread`` and a
    subscripted generic such as ``TypeDecorator[datetime]`` all count."""
    while isinstance(base, ast.Subscript):
        base = base.value
    return getattr(base, "id", None) or getattr(base, "attr", None)


def has_base_class(def_obj, required_bases, framework):
    if def_obj.type != "method":
        return False

    parts = def_obj.name.split(".")
    if len(parts) < 2:
        return False

    class_defs = getattr(framework, "class_defs", {})

    # Walk all parts between module and method name to find the owning class.
    # For nested classes (e.g. module.ClassName.factory.do_GET) the class may
    # not be the immediate parent in the dotted name.
    for part in parts[:-1]:
        if part not in class_defs:
            continue
        cls_node = class_defs[part]
        for base in getattr(cls_node, "bases", []):
            if base_class_name(base) in required_bases:
                return True

    return False
