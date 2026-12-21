from __future__ import annotations

import os
import re

from .nextjs_project import (
    has_enclosing_manifest as _has_enclosing_manifest,
    has_local_nextjs_evidence as _has_local_nextjs_evidence,
    has_nextjs_router_dir as _has_nextjs_router_dir,
    is_app_router_fallback_path as _is_app_router_fallback_path,
    nextjs_page_extensions as _nextjs_page_extensions,
    nextjs_project_locations as _nextjs_project_locations,
    nextjs_project_paths,
    relative_to_project_root as _relative_to_project_root,
    router_relative_path as _router_relative_path,
)

__all__ = ("nextjs_project_paths",)

_SCRIPT_EXTS = ("js", "jsx", "ts", "tsx")
_TS_EXTS = ("ts", "tsx")
_ROOT_CONVENTION_DIRS = ("", "src/")

_NEXTJS_DEFAULT_EXPORT_BASENAMES = frozenset(
    {
        "page",
        "layout",
        "loading",
        "error",
        "not-found",
        "template",
        "global-error",
        "global-not-found",
        "default",
        "forbidden",
        "unauthorized",
    }
)

_NEXTJS_TS_INFRA_BASENAMES = frozenset(
    {
        "middleware",
        "instrumentation",
        "instrumentation-client",
        "layout.config",
    }
)

_NEXTJS_ROUTE_HANDLER_EXPORTS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
)
_NEXTJS_MIDDLEWARE_EXPORTS = frozenset({"middleware", "config"})
_NEXTJS_PROXY_EXPORTS = frozenset({"proxy", "config"})
_NEXTJS_INSTRUMENTATION_EXPORTS = frozenset({"register", "onRequestError"})
# Root files Next.js loads by name, with the named exports it calls.
_NEXTJS_ROOT_FILE_EXPORTS = {
    "instrumentation-client": frozenset({"onRouterTransitionStart"}),
    "mdx-components": frozenset({"useMDXComponents"}),
}
_NEXTJS_PAGES_ROUTER_EXPORTS = frozenset(
    {"getServerSideProps", "getStaticProps", "getStaticPaths", "getInitialProps"}
)
_NEXTJS_METADATA_EXPORTS = frozenset(
    {"metadata", "generateMetadata", "viewport", "generateViewport"}
)
_NEXTJS_ROUTE_SEGMENT_CONFIG_EXPORTS = frozenset(
    {
        "dynamic",
        "dynamicParams",
        "revalidate",
        "fetchCache",
        "runtime",
        "preferredRegion",
        "maxDuration",
        "experimental_ppr",
    }
)
_NEXTJS_DYNAMIC_ROUTE_EXPORTS = frozenset({"generateStaticParams"})

# Metadata route files (app/robots.ts, app/sitemap.ts, app/icon.tsx, ...):
# Next.js serves their default export and reads these named exports.
_NEXTJS_METADATA_ROUTE_FILE_RE = re.compile(
    r"^(?:robots|sitemap|manifest|(?:icon|apple-icon|opengraph-image|twitter-image)\d*)"
    r"\.(?:js|jsx|ts|tsx)$"
)
_NEXTJS_METADATA_IMAGE_FILE_RE = re.compile(
    r"^(?:icon|apple-icon|opengraph-image|twitter-image)\d*\.(?:js|jsx|ts|tsx)$"
)
_NEXTJS_METADATA_IMAGE_EXPORTS = frozenset(
    {"alt", "size", "contentType", "generateImageMetadata"}
)
_NEXTJS_SITEMAP_EXPORTS = frozenset({"generateSitemaps"})
# Pages Router files may export a page or API route ``config`` object;
# ``reportWebVitals`` is the custom ``pages/_app`` hook.
_NEXTJS_PAGES_CONFIG_EXPORTS = frozenset({"config"})
_NEXTJS_APP_HOOK_EXPORTS = frozenset({"reportWebVitals"})
_NEXTJS_APP_ROUTER_BASENAMES = _NEXTJS_DEFAULT_EXPORT_BASENAMES | {"route"}
_NEXTJS_ROOT_CONVENTION_BASENAMES = frozenset(
    {
        "middleware",
        "proxy",
        "instrumentation",
        "instrumentation-client",
        "mdx-components",
    }
)

NEXTJS_IMPORTED_CONVENTION_EXPORTS = frozenset(
    _NEXTJS_PAGES_ROUTER_EXPORTS
    | _NEXTJS_METADATA_EXPORTS
    | _NEXTJS_ROUTE_SEGMENT_CONFIG_EXPORTS
    | _NEXTJS_DYNAMIC_ROUTE_EXPORTS
)

NEXTJS_CONVENTION_EXPORTS = frozenset(
    {
        "default",
        "loading",
        "error",
        "layout",
        "page",
    }
    | _NEXTJS_ROUTE_HANDLER_EXPORTS
    | _NEXTJS_MIDDLEWARE_EXPORTS
    | _NEXTJS_PROXY_EXPORTS
    | _NEXTJS_INSTRUMENTATION_EXPORTS
    | _NEXTJS_PAGES_ROUTER_EXPORTS
    | _NEXTJS_METADATA_EXPORTS
    | _NEXTJS_ROUTE_SEGMENT_CONFIG_EXPORTS
    | _NEXTJS_DYNAMIC_ROUTE_EXPORTS
    | _NEXTJS_METADATA_IMAGE_EXPORTS
    | _NEXTJS_SITEMAP_EXPORTS
    | _NEXTJS_PAGES_CONFIG_EXPORTS
    | _NEXTJS_APP_HOOK_EXPORTS
    | frozenset().union(*_NEXTJS_ROOT_FILE_EXPORTS.values())
)

NEXTJS_DEFAULT_EXPORT_FILES = frozenset(
    f"{name}.{ext}" for name in _NEXTJS_DEFAULT_EXPORT_BASENAMES for ext in _SCRIPT_EXTS
).union(
    {
        "middleware.js",
        "middleware.jsx",
        "middleware.ts",
        "middleware.tsx",
    }
)

NEXTJS_CONVENTION_FILES = frozenset(
    f"{name}.{ext}"
    for name in (_NEXTJS_DEFAULT_EXPORT_BASENAMES | _NEXTJS_TS_INFRA_BASENAMES)
    for ext in _TS_EXTS
)

NEXTJS_CONVENTION_DIRS = ("app/", "pages/", "api/")


def _app_router_basename(root: str, relative_path: str) -> str | None:
    """Basename of a routed App Router file, or None.

    A ``_folder`` is a private folder that Next.js leaves out of routing, so
    files below one are ordinary modules.
    """
    inside = _router_relative_path(root, relative_path, "app")
    if inside is None:
        return None
    *folders, basename = inside.split("/")
    if any(folder.startswith("_") for folder in folders):
        return None
    return basename


def _is_app_router_convention_path(root: str, relative_path: str) -> bool:
    basename = _app_router_basename(root, relative_path)
    if basename is None:
        return False
    page_extensions = _nextjs_page_extensions(root) or _SCRIPT_EXTS
    return any(
        basename == f"{convention}.{extension}"
        for extension in page_extensions
        for convention in _NEXTJS_APP_ROUTER_BASENAMES
    )


def _is_root_convention_path(
    relative_path: str, page_extensions: tuple[str, ...] | None = None
) -> bool:
    extensions = page_extensions if page_extensions is not None else _SCRIPT_EXTS
    for prefix in _ROOT_CONVENTION_DIRS:
        if not relative_path.startswith(prefix):
            continue
        remainder = relative_path[len(prefix) :]
        if "/" in remainder:
            continue
        if any(
            remainder == f"{stem}.{ext}"
            for stem in _NEXTJS_ROOT_CONVENTION_BASENAMES
            for ext in extensions
        ):
            return True
    return False


def is_nextjs_metadata_route_file(fname: str | os.PathLike[str]) -> bool:
    """``app/robots.ts``, ``app/sitemap.ts``, ``app/**/opengraph-image.tsx``..."""
    return any(
        (basename := _app_router_basename(root, relative)) is not None
        and bool(_NEXTJS_METADATA_ROUTE_FILE_RE.match(basename))
        for root, relative in _nextjs_project_locations(fname)
    )


def is_nextjs_project_pages_file(fname: str | os.PathLike[str]) -> bool:
    """Whether Next.js serves ``fname`` from its Pages Router.

    The file must be under ``pages/`` (or ``src/pages/`` when the project has
    no ``pages/``) and, when ``next.config.*`` sets a literal
    ``pageExtensions``, end with one of those extensions.
    """
    for root, relative in _nextjs_project_locations(fname):
        if _router_relative_path(root, relative, "pages") is None:
            continue
        page_extensions = _nextjs_page_extensions(root)
        basename = os.path.basename(relative)
        if page_extensions is None or any(
            basename.endswith(f".{extension}") for extension in page_extensions
        ):
            return True
    return False


def is_nextjs_project_entry_file(fname: str | os.PathLike[str]) -> bool:
    """Whether Next.js loads ``fname`` by file convention in its project.

    Covers App Router route files (honouring ``pageExtensions``), metadata
    route files, and root ``middleware``/``proxy``/``instrumentation``/
    ``mdx-components`` files, only inside a detected Next.js project.
    """
    basename = os.path.basename(fname)
    first_segment = basename.split(".", 1)[0]
    is_metadata = bool(_NEXTJS_METADATA_ROUTE_FILE_RE.match(basename))
    if not (
        first_segment in _NEXTJS_APP_ROUTER_BASENAMES
        or first_segment in _NEXTJS_ROOT_CONVENTION_BASENAMES
        or is_metadata
    ):
        return False
    if is_metadata and is_nextjs_metadata_route_file(fname):
        return True
    return any(
        _is_app_router_convention_path(root, relative)
        or _is_root_convention_path(relative, _nextjs_page_extensions(root))
        for root, relative in _nextjs_project_locations(fname)
    )


def _is_nextjs_pages_config_export(name: str, fname: str | os.PathLike[str]) -> bool:
    if name in _NEXTJS_PAGES_CONFIG_EXPORTS:
        return (
            is_nextjs_pages_router_file(fname) or is_nextjs_pages_api_file(fname)
        ) and bool(nextjs_project_paths(fname))
    if name in _NEXTJS_APP_HOOK_EXPORTS:
        stem = os.path.basename(fname).rpartition(".")[0]
        return (
            stem == "_app"
            and is_nextjs_pages_router_file(fname)
            and bool(nextjs_project_paths(fname))
        )
    return False


def _is_nextjs_root_file_export(name: str, fname: str | os.PathLike[str]) -> bool:
    basename = os.path.basename(fname)
    stem, sep, _ext = basename.partition(".")
    if not sep or name not in _NEXTJS_ROOT_FILE_EXPORTS.get(stem, ()):
        return False
    return any(
        _is_root_convention_path(relative, _nextjs_page_extensions(root))
        for root, relative in _nextjs_project_locations(fname)
    )


def _is_nextjs_metadata_route_export(name: str, fname: str | os.PathLike[str]) -> bool:
    basename = os.path.basename(fname)
    if not _NEXTJS_METADATA_ROUTE_FILE_RE.match(basename):
        return False
    if name in _NEXTJS_METADATA_IMAGE_EXPORTS:
        allowed = bool(_NEXTJS_METADATA_IMAGE_FILE_RE.match(basename))
    elif name in _NEXTJS_SITEMAP_EXPORTS:
        allowed = basename.startswith("sitemap.")
    else:
        allowed = name == "default" or name in _NEXTJS_ROUTE_SEGMENT_CONFIG_EXPORTS
    return allowed and is_nextjs_metadata_route_file(fname)


def is_nextjs_convention_file(fname: str | os.PathLike[str]) -> bool:
    normalized = str(fname).replace(os.sep, "/")
    for directory in NEXTJS_CONVENTION_DIRS:
        if f"/{directory}" in normalized or normalized.startswith(directory):
            return True
    return False


def is_nextjs_pages_router_file(fname: str | os.PathLike[str]) -> bool:
    normalized = str(fname).replace(os.sep, "/")
    return (
        ("/pages/" in normalized or normalized.startswith("pages/"))
        and "/pages/api/" not in normalized
        and not normalized.startswith("pages/api/")
    )


def is_nextjs_pages_api_file(fname: str | os.PathLike[str]) -> bool:
    normalized = str(fname).replace(os.sep, "/")
    return "/pages/api/" in normalized or normalized.startswith("pages/api/")


def _matches_project_default_export(
    fname: str | os.PathLike[str],
    basename: str,
    locations: list[tuple[str, str]],
) -> bool:
    stem = basename.split(".", 1)[0]
    if stem in _NEXTJS_DEFAULT_EXPORT_BASENAMES and any(
        _is_app_router_convention_path(root, relative) for root, relative in locations
    ):
        return True
    if is_nextjs_project_pages_file(fname):
        return True
    return bool(_NEXTJS_METADATA_ROUTE_FILE_RE.match(basename)) and is_nextjs_metadata_route_file(fname)


def is_nextjs_default_export_file(
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    if _matches_root_convention(
        fname, "proxy", require_project=True, project_root=project_root
    ):
        return True
    if _matches_root_convention(fname, "middleware", project_root=project_root):
        return True
    basename = os.path.basename(fname)
    locations = _nextjs_project_locations(fname)
    if locations:
        return _matches_project_default_export(fname, basename, locations)
    return (
        basename in NEXTJS_DEFAULT_EXPORT_FILES
        or is_nextjs_pages_router_file(fname)
        or is_nextjs_pages_api_file(fname)
    )


_NEXTJS_ROUTE_SEGMENT_BASENAMES = frozenset({"page", "layout", "route"})
_NEXTJS_METADATA_BASENAMES = frozenset({"page", "layout", "global-not-found"})
_NEXTJS_ROUTE_HANDLER_BASENAMES = frozenset({"route"})


def _matches_app_convention(
    fname: str | os.PathLike[str],
    stems: frozenset[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    stem, sep, ext = os.path.basename(fname).partition(".")
    if not sep or stem not in stems:
        return False

    locations = _nextjs_project_locations(fname)
    if not locations:
        return ext in _SCRIPT_EXTS and (
            stem != "route"
            or _is_app_router_fallback_path(fname, project_root=project_root)
        )

    return any(
        _app_router_basename(root, relative) is not None
        and ext in (_nextjs_page_extensions(root) or _SCRIPT_EXTS)
        for root, relative in locations
    )


def _matches_root_location(
    relative: str, stem: str, extensions: tuple[str, ...]
) -> bool:
    for prefix in _ROOT_CONVENTION_DIRS:
        if not relative.startswith(prefix):
            continue
        remainder = relative[len(prefix) :]
        if "/" not in remainder and any(
            remainder == f"{stem}.{ext}" for ext in extensions
        ):
            return True
    return False


def is_nextjs_proxy_file(
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    """``proxy.ts`` at a Next.js project root (or with no manifest at all)."""
    return _matches_root_convention(
        fname, "proxy", require_project=True, project_root=project_root
    )


def _matches_project_root_fallback(
    fname: str | os.PathLike[str],
    stem: str,
    project_root: str | os.PathLike[str],
    *,
    require_project: bool,
) -> bool:
    relative = _relative_to_project_root(fname, project_root)
    if relative is None or not _matches_root_location(relative, stem, _SCRIPT_EXTS):
        return False
    if require_project and not _has_nextjs_router_dir(
        os.path.realpath(os.fspath(project_root))
    ):
        return False
    return True


def _matches_root_convention(
    fname: str | os.PathLike[str],
    stem: str,
    *,
    require_project: bool = False,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    """Match a root-level Next.js convention file such as ``proxy.ts``.

    With ``require_project`` a file inside a package that is not a Next.js
    project never matches. Only when no manifest exists at all, so the
    project kind is unknown, does the project root or adjacent Next.js router
    directory decide.
    """
    locations = _nextjs_project_locations(fname)
    if not locations:
        if require_project and _has_enclosing_manifest(fname):
            return False
        if project_root is not None:
            return _matches_project_root_fallback(
                fname, stem, project_root, require_project=require_project
            )
        basename = os.path.basename(fname)
        if not any(basename == f"{stem}.{ext}" for ext in _SCRIPT_EXTS):
            return False
        return not require_project or _has_local_nextjs_evidence(fname)

    return any(
        _matches_root_location(relative, stem, _nextjs_page_extensions(root) or _SCRIPT_EXTS)
        for root, relative in locations
    )


def is_nextjs_route_segment_file(
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    return _matches_app_convention(
        fname, _NEXTJS_ROUTE_SEGMENT_BASENAMES, project_root=project_root
    )


def is_nextjs_metadata_file(fname: str | os.PathLike[str]) -> bool:
    return _matches_app_convention(fname, _NEXTJS_METADATA_BASENAMES)


def _is_nextjs_root_named_export(
    name: str,
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    if name in _NEXTJS_MIDDLEWARE_EXPORTS and _matches_root_convention(
        fname, "middleware", project_root=project_root
    ):
        return True
    if name in _NEXTJS_PROXY_EXPORTS and _matches_root_convention(
        fname, "proxy", require_project=True, project_root=project_root
    ):
        return True
    if name in _NEXTJS_INSTRUMENTATION_EXPORTS and _matches_root_convention(
        fname, "instrumentation", project_root=project_root
    ):
        return True
    return _is_nextjs_root_file_export(name, fname)


def _is_nextjs_app_named_export(
    name: str,
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    if name in _NEXTJS_ROUTE_HANDLER_EXPORTS and _matches_app_convention(
        fname, _NEXTJS_ROUTE_HANDLER_BASENAMES, project_root=project_root
    ):
        return True
    if name in _NEXTJS_METADATA_EXPORTS and is_nextjs_metadata_file(fname):
        return True
    segment_exports = _NEXTJS_ROUTE_SEGMENT_CONFIG_EXPORTS | _NEXTJS_DYNAMIC_ROUTE_EXPORTS
    return name in segment_exports and is_nextjs_route_segment_file(
        fname, project_root=project_root
    )


def _is_nextjs_pages_named_export(name: str, fname: str | os.PathLike[str]) -> bool:
    if name in _NEXTJS_PAGES_ROUTER_EXPORTS:
        return (
            is_nextjs_project_pages_file(fname)
            if _nextjs_project_locations(fname)
            else is_nextjs_pages_router_file(fname)
        )
    return _is_nextjs_pages_config_export(name, fname)


def is_nextjs_convention_export(
    name: str,
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    if name == "default":
        return is_nextjs_default_export_file(fname, project_root=project_root)
    return (
        _is_nextjs_app_named_export(name, fname, project_root=project_root)
        or _is_nextjs_root_named_export(name, fname, project_root=project_root)
        or _is_nextjs_pages_named_export(name, fname)
        or _is_nextjs_metadata_route_export(name, fname)
    )
