# Native route builders keep user values in path/query parameters.
NATIVE_URL_BUILDERS = frozenset(
    {
        "flask.url_for",
        "flask.helpers.url_for",
        "quart.url_for",
        "django.urls.reverse",
        "django.urls.reverse_lazy",
        "django.core.urlresolvers.reverse",
        "django.core.urlresolvers.reverse_lazy",
    }
)
