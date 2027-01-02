from __future__ import annotations

import ast
import bisect
import builtins
import csv
import http.client
import io
import json
import logging
import os
import re
import site
import stat
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS, get_non_library_dir_kind
from skylos.core.dependency_registry_coverage import (
    open_registry_url,
    response_http_status,
)
from skylos.core.file_discovery import discover_source_files
from skylos.core.python_distributions import (
    CURATED_IMPORT_PATHS,
    NAMESPACE_ROOTS,
    distribution_import_paths,
    path_is_provided,
    shared_namespace_roots,
)
from skylos.core.python_requirements import (
    parse_setup_cfg_text,
    parse_setup_py_text,
    read_requirements_tree,
)
from skylos.core.safe_cache_io import (
    load_project_json_cache,
    read_project_text_no_symlink,
    read_text_no_symlink,
    save_project_json_cache,
)
from skylos.rules.ai_defect import pypi_wheel_modules
from skylos.rules.ai_defect.compose_environment import compose_entrypoint_distributions
from skylos.rules.ai_defect.environment_dependencies import (
    DirectoryEnvironment,
    directory_environment,
    environment_import_paths,
    image_distributions,
)
from skylos.rules.ai_defect.installed_modules_cache import (
    installed_module_mapping,
    virtual_env_site_packages,
)
from skylos.rules.ai_defect.package_selection import pyproject_package_selection
from skylos.rules.ai_defect.transitive_dependencies import (
    LOCKFILE_NAMES,
    MAX_LOCKFILE_BYTES,
    installed_closure,
    lockfile_closure,
    parse_lockfile,
)

# ---------------------------------------------------------------------------
# The mapping file uses the pipreqs format: "import_name:dist_name" per line.
# Source: https://github.com/bndr/pipreqs/blob/master/pipreqs/mapping
# License: Apache-2.0
#
# We look for it in the same directory as this source file.
# ---------------------------------------------------------------------------

_IMPORT_TO_DIST_MAPPING: dict[str, str] | None = None
_MAPPING_FILENAME = "pipreqs_import_mapping.txt"
MAX_DEPENDENCY_MANIFEST_BYTES = 5_000_000
MAX_DEPENDENCY_SCOPE_COMPONENTS = 256
MAX_DEPENDENCY_SCOPE_PATH_CHARS = 4096
# Directory entries read while looking for ``requirements*.txt`` variants.
MAX_SERVICE_ROOT_ENTRIES = 4096
# A nested Python project root (monorepo service) is marked by one of these.
SERVICE_ROOT_MANIFESTS = ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")
MAX_PYTHON_SOURCE_ROOTS = 256
MAX_PYTHON_LAYOUT_CANDIDATES = 1024
MAX_ROS_MANIFEST_BYTES = 256_000
MAX_ROS_MANIFEST_CANDIDATES = 128
MAX_ROS_PACKAGE_DIRECTORIES = 256
CONVENTIONAL_PYTHON_SOURCE_ROOT = Path("src")
MAX_DIST_MODULE_LOOKUPS = 32
DIST_MODULE_LOOKUP_WORKERS = 16
MIN_NAME_AFFINITY_TOKEN = 3
MAX_NAMESPACE_PROBES = 3
PYTHON_SOURCE_SUFFIXES = frozenset({".py", ".pyi", ".pyw"})
# These are ROS 2 Python import roots, including generated message packages.
# ROS packages are normally installed by apt/colcon, not published to PyPI.
ROS_PYTHON_IMPORT_ROOTS = frozenset(
    {
        "ament_index_python",
        "geometry_msgs",
        "launch_ros",
        "nav_msgs",
        "rclpy",
        "rosidl_runtime_py",
        "sensor_msgs",
        "sensor_msgs_py",
        "std_msgs",
        "std_srvs",
        "tf2_ros",
    }
)
logger = logging.getLogger(__name__)


def _load_import_to_dist_mapping() -> dict[str, str]:
    global _IMPORT_TO_DIST_MAPPING
    if _IMPORT_TO_DIST_MAPPING is not None:
        return _IMPORT_TO_DIST_MAPPING

    mapping: dict[str, str] = {}
    mapping_path = Path(__file__).with_name(_MAPPING_FILENAME)

    if mapping_path.exists():
        try:
            for line in mapping_path.read_text(
                encoding="utf-8", errors="ignore"
            ).splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if ":" not in line:
                    continue
                import_name, dist_name = line.split(":", 1)
                import_name = import_name.strip()
                dist_name = dist_name.strip()
                if import_name and dist_name:
                    mapping[import_name] = dist_name
        except OSError as exc:
            logger.debug("Failed to load import mapping from %s: %s", mapping_path, exc)
    else:
        logger.warning(
            "Import-name mapping %s is missing (incomplete install?); "
            "dependency checks fall back to registry lookups.",
            mapping_path,
        )

    _SUPPLEMENT = {
        "cv2": "opencv-python",
        "cv": "opencv-python",
        "docx": "python-docx",
        "pptx": "python-pptx",
        "skimage": "scikit-image",
        "attr": "attrs",
        "attrs": "attrs",
        "jose": "python-jose",
        "wx": "wxPython",
        "pkg_resources": "setuptools",
        "lxml": "lxml",
        "webdriver": "selenium",
        "gi": "PyGObject",
        "nacl": "PyNaCl",
        "ldap": "python-ldap",
        "bson": "pymongo",
        "gridfs": "pymongo",
    }
    for imp, dist in _SUPPLEMENT.items():
        if imp not in mapping:
            mapping[imp] = dist

    # Curated provider inventories name modules no PyPI project is called
    # (``pythoncom`` ships in pywin32). Such an import is undeclared, not
    # hallucinated. Modules more than one distribution provides stay unmapped.
    curated_providers: dict[str, set[str]] = {}
    for dist, paths in CURATED_IMPORT_PATHS.items():
        for path in paths:
            if "." not in path:
                curated_providers.setdefault(path, set()).add(dist)
    for imp, dists in curated_providers.items():
        if imp not in mapping and len(dists) == 1:
            mapping[imp] = next(iter(dists))

    _IMPORT_TO_DIST_MAPPING = mapping
    return _IMPORT_TO_DIST_MAPPING


RULE_ID_HALLUCINATION = "SKY-D222"
RULE_ID_UNDECLARED = "SKY-D223"

SEV_CRITICAL = "CRITICAL"
SEV_MEDIUM = "MEDIUM"

IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][\w\.]*)", re.MULTILINE)
FROM_RE = re.compile(r"^\s*from\s+([A-Za-z_][\w\.]*)\s+import\b", re.MULTILINE)
_IMPORT_LINE_RE = re.compile(r"^\s*(?:import|from)\s+([A-Za-z_]\w*)(?=\.|\s|$)")
_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
REMOVED_STDLIB_MODULES = {
    "formatter": (3, 10),
    "parser": (3, 10),
    "symbol": (3, 10),
    "binhex": (3, 11),
    "asynchat": (3, 12),
    "asyncore": (3, 12),
    "distutils": (3, 12),
    "imp": (3, 12),
    "smtpd": (3, 12),
    "aifc": (3, 13),
    "audioop": (3, 13),
    "cgi": (3, 13),
    "cgitb": (3, 13),
    "chunk": (3, 13),
    "crypt": (3, 13),
    "imghdr": (3, 13),
    "lib2to3": (3, 13),
    "mailcap": (3, 13),
    "msilib": (3, 13),
    "nis": (3, 13),
    "nntplib": (3, 13),
    "ossaudiodev": (3, 13),
    "pipes": (3, 13),
    "sndhdr": (3, 13),
    "spwd": (3, 13),
    "sunau": (3, 13),
    "telnetlib": (3, 13),
    "uu": (3, 13),
    "xdrlib": (3, 13),
}
TYPE_CHECKING_MODULES = frozenset({"typing", "typing_extensions"})
_NAMED_BINDING_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.ExceptHandler,
    ast.MatchAs,
    ast.MatchStar,
)

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)")

DEPENDENCY_MANIFEST_FILENAMES = ("requirements.txt", "pyproject.toml", "setup.py")
# Where an undeclared import can be declared (all are read statically).
DECLARATION_FILES_TEXT = "requirements.txt, pyproject.toml, setup.cfg or setup.py"


def _normalize_name(name):
    if name is None:
        return ""

    cleaned = str(name).strip()
    cleaned = cleaned.lower()
    cleaned = re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def _requires_python_specifiers(repo_root):
    text = read_project_text_no_symlink(
        repo_root,
        "pyproject.toml",
        max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
        encoding="utf-8",
    )
    if text is None:
        return None
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return None
    project = data.get("project")
    if not isinstance(project, dict):
        return None
    requires_python = project.get("requires-python")
    if not isinstance(requires_python, str):
        return None
    try:
        return SpecifierSet(requires_python)
    except (InvalidSpecifier, ValueError):
        return None


def _supports_python_before(specifiers, removed_in):
    """Test the whole conjunction at release boundaries and their successors.

    Python's release numbers are discrete. Exact pins, wildcard exclusions and
    strict bounds can change membership at a specified release or its successor;
    the minor releases cover intervals without an explicit patch boundary.
    """
    candidates = {Version(str(major)) for major in range(removed_in[0] + 1)}
    candidates.update(
        Version(f"{removed_in[0]}.{minor}") for minor in range(removed_in[1])
    )
    for specifier in specifiers:
        try:
            boundary = Version(specifier.version.removesuffix(".*"))
        except (InvalidVersion, ValueError):
            return True
        candidates.add(boundary)
        release = boundary.release
        stable = (*release, *(0 for _ in range(max(0, 3 - len(release)))))
        candidates.add(Version(".".join(map(str, stable))))
        for width in range(1, len(stable) + 1):
            successor = (*stable[: width - 1], stable[width - 1] + 1)
            candidates.add(Version(".".join(map(str, successor))))
        base = boundary.base_version
        phase_base = base
        if boundary.pre:
            label, number = boundary.pre
            candidates.add(Version(f"{base}{label}{number + 1}"))
            phase_base = f"{base}{label}{number}"
        if boundary.post is not None:
            candidates.add(Version(f"{phase_base}.post{boundary.post + 1}"))
            phase_base = f"{phase_base}.post{boundary.post}"
        if boundary.dev is not None:
            candidates.add(Version(f"{phase_base}.dev{boundary.dev + 1}"))
    for candidate in tuple(candidates):
        base = candidate.base_version
        for phase in (".dev0", "a0", "b0", "rc0", ".post0"):
            candidates.add(Version(base + phase))
    return any(
        (candidate.release + (0, 0))[:2] < removed_in
        and specifiers.contains(candidate, prereleases=True)
        for candidate in candidates
    )


def _project_stdlib_modules(repo_root):
    """Classify removed modules using the project's supported Python versions."""
    modules = _get_stdlib_modules()
    specifiers = _requires_python_specifiers(repo_root)
    available = {}
    for name, removed_in in REMOVED_STDLIB_MODULES.items():
        if removed_in not in available:
            available[removed_in] = specifiers is None or _supports_python_before(
                specifiers, removed_in
            )
        if available[removed_in]:
            modules.add(name)
        else:
            modules.discard(name)
    return modules


def _get_stdlib_modules():
    std = getattr(sys, "stdlib_module_names", None)
    if std:
        return set(std)

    return {
        "os",
        "sys",
        "re",
        "json",
        "math",
        "time",
        "datetime",
        "typing",
        "pathlib",
        "subprocess",
        "asyncio",
        "itertools",
        "functools",
        "collections",
        "logging",
        "hashlib",
        "hmac",
        "base64",
        "random",
        "threading",
        "multiprocessing",
        "http",
        "urllib",
        "email",
        "socket",
        "unittest",
        "doctest",
        "dataclasses",
        "statistics",
    }


def _build_installed_module_mapping():
    mapping = {}

    try:
        from importlib.metadata import packages_distributions

        pkg_dist = packages_distributions()
        for module, dists in pkg_dist.items():
            if module not in mapping:
                mapping[module] = set()
            for d in dists:
                mapping[module].add(_normalize_name(d))
    except ImportError as exc:
        logger.debug("importlib.metadata unavailable: %s", exc)
    except (RuntimeError, ValueError) as exc:
        logger.debug("Failed to inspect installed package metadata: %s", exc)

    site_packages_dirs = []

    try:
        site_packages_dirs.extend(site.getsitepackages())
    except (AttributeError, OSError) as exc:
        logger.debug("Failed to inspect site-packages directories: %s", exc)

    try:
        user_site = site.getusersitepackages()
        if user_site:
            site_packages_dirs.append(user_site)
    except (AttributeError, OSError) as exc:
        logger.debug("Failed to inspect user site-packages directory: %s", exc)

    try:
        import sys

        if hasattr(sys, "prefix") and sys.prefix != sys.base_prefix:
            venv_site = Path(sys.prefix) / "lib"
            for pydir in venv_site.glob("python*/site-packages"):
                site_packages_dirs.append(str(pydir))
    except OSError as exc:
        logger.debug("Failed to inspect virtualenv site-packages directory: %s", exc)

    site_packages_dirs.extend(virtual_env_site_packages())

    for sp_dir in dict.fromkeys(site_packages_dirs):
        sp_path = Path(sp_dir)
        if not sp_path.exists():
            continue

        for index, dist_info in enumerate(sp_path.glob("*.dist-info")):
            if index >= MAX_PYTHON_LAYOUT_CANDIDATES:
                break
            metadata_file = dist_info / "METADATA"
            dist_name = None
            if metadata_file.exists():
                try:
                    metadata_text = read_project_text_no_symlink(
                        sp_path,
                        metadata_file,
                        max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                        encoding="utf-8",
                        errors="ignore",
                    )
                    for line in (metadata_text or "").splitlines():
                        if line.startswith("Name:"):
                            dist_name = line.split(":", 1)[1].strip()
                            break
                except OSError as exc:
                    logger.debug(
                        "Failed to read package metadata %s: %s", metadata_file, exc
                    )

            if not dist_name:
                base_name = dist_info.name.replace(".dist-info", "")
                parts = base_name.split("-")
                name_parts = []
                for p in parts:
                    if p and p[0].isdigit():
                        break
                    name_parts.append(p)

                if name_parts:
                    dist_name = "-".join(name_parts)
                else:
                    dist_name = base_name

            normalized_dist = _normalize_name(dist_name)

            top_level_file = dist_info / "top_level.txt"
            if top_level_file.exists():
                try:
                    content = (
                        read_project_text_no_symlink(
                            sp_path,
                            top_level_file,
                            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                            encoding="utf-8",
                            errors="ignore",
                        )
                        or ""
                    )
                    for line in content.strip().splitlines():
                        module = line.strip()
                        if module:
                            if module not in mapping:
                                mapping[module] = set()
                            mapping[module].add(normalized_dist)
                except OSError as exc:
                    logger.debug(
                        "Failed to read top-level metadata %s: %s", top_level_file, exc
                    )
                continue

            record_file = dist_info / "RECORD"
            if record_file.exists():
                try:
                    content = (
                        read_project_text_no_symlink(
                            sp_path,
                            record_file,
                            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                            encoding="utf-8",
                            errors="ignore",
                        )
                        or ""
                    )
                    top_levels = set()
                    for line in content.splitlines():
                        if not line.strip():
                            continue
                        file_path = line.split(",")[0]
                        parts = file_path.split("/")
                        if len(parts) >= 1:
                            first = parts[0]
                            if first.endswith(".dist-info"):
                                continue
                            if first.startswith("__"):
                                continue
                            if first.endswith(".py"):
                                mod_name = first[:-3]
                                if mod_name and not mod_name.startswith("_"):
                                    top_levels.add(mod_name)
                            elif "/" in file_path or len(parts) > 1:
                                if not first.startswith("_") and first not in (
                                    "bin",
                                    "scripts",
                                ):
                                    top_levels.add(first)

                    for module in top_levels:
                        if module not in mapping:
                            mapping[module] = set()
                        mapping[module].add(normalized_dist)
                except OSError as exc:
                    logger.debug(
                        "Failed to read package record %s: %s", record_file, exc
                    )

    return mapping


def _get_possible_packages(import_name, installed_mapping):
    result = {import_name, _normalize_name(import_name)}

    if import_name in installed_mapping:
        result.update(installed_mapping[import_name])

    return result


def _extract_imports(src):
    modules = set()

    if not src:
        return modules

    for match in IMPORT_RE.finditer(src):
        raw = match.group(1)
        if raw:
            top = raw.split(".")[0]
            if top:
                modules.add(top)

    for match in FROM_RE.finditer(src):
        raw = match.group(1)
        if raw:
            top = raw.split(".")[0]
            if top:
                modules.add(top)

    return modules


def _collect_local_modules(repo_root):
    local = set()

    try:
        for p in repo_root.iterdir():
            if p.name.startswith("."):
                continue

            mode = p.lstat().st_mode
            if stat.S_ISREG(mode):
                if p.suffix == ".py":
                    local.add(p.stem)
                continue

            if stat.S_ISDIR(mode):
                if _is_local_python_file(repo_root, Path(p.name) / "__init__.py"):
                    local.add(p.name)

    except OSError as exc:
        logger.debug("Failed to collect local modules from %s: %s", repo_root, exc)

    return local


def _contained_importer_path(repo_root, file_path, *, diff_path=False):
    try:
        raw_path = os.fspath(file_path)
    except TypeError:
        return None
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or len(raw_path) > MAX_DEPENDENCY_SCOPE_PATH_CHARS
        or "\x00" in raw_path
    ):
        return None

    if diff_path:
        if (
            raw_path != raw_path.strip()
            or "\\" in raw_path
            or re.match(r"^[A-Za-z]:", raw_path)
        ):
            return None
        relative = PurePosixPath(raw_path)
        if (
            not relative.parts
            or relative.as_posix() != raw_path
            or relative.is_absolute()
            or ".." in relative.parts
        ):
            return None
        path = repo_root.joinpath(*relative.parts)
    else:
        path = Path(raw_path)
        if not path.is_absolute():
            path = repo_root / path

    path = Path(os.path.abspath(path))
    try:
        relative_path = path.relative_to(repo_root)
    except ValueError:
        return None
    if (
        not relative_path.parts
        or len(relative_path.parts) > MAX_DEPENDENCY_SCOPE_COMPONENTS
        or any(part in {"", ".", ".."} for part in relative_path.parts)
    ):
        return None
    return relative_path


def _known_python_files(repo_root, py_files):
    known = set()
    for file_path in py_files or ():
        relative = _contained_importer_path(repo_root, file_path)
        if relative is not None and relative.suffix in PYTHON_SOURCE_SUFFIXES:
            known.add(relative)
    return frozenset(known)


def _dependency_context_python_files(repo_root, py_files):
    if (
        _supports_directory_fd_access(require_scandir=True)
        and _supports_directory_fd_access()
    ):
        return ()

    files = list(py_files or ())
    try:
        # On platforms without held directory handles, only the analyzer's
        # normal Git-visible inventory is trusted as local-module evidence.
        # Walking ignored trees or probing ad hoc paths would let untrusted
        # repositories impose unbounded work or race symlink/junction checks.
        files.extend(
            discover_source_files(
                repo_root,
                PYTHON_SOURCE_SUFFIXES,
                exclude_folders=DEFAULT_EXCLUDE_FOLDERS,
            )
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    return files


def _collect_known_root_modules(known_files):
    modules = set()
    for relative in known_files:
        if len(relative.parts) == 1 and relative.suffix == ".py":
            modules.add(relative.stem)
        elif (
            len(relative.parts) == 2
            and relative.name == "__init__.py"
            and relative.parts[0].isidentifier()
        ):
            modules.add(relative.parts[0])
    return modules


def _collect_known_source_root_modules(
    known_files, source_roots, *, require_package_marker=False
):
    modules = set()
    roots_by_parts = {source_root.parts: source_root for source_root in source_roots}
    for relative in known_files:
        parts = relative.parts
        for prefix_size in range(len(parts)):
            source_root = roots_by_parts.get(parts[:prefix_size])
            if source_root is None:
                continue
            source_parts = parts[prefix_size:]
            if len(source_parts) == 1:
                source_file = Path(source_parts[0])
                if source_file.suffix == ".py":
                    modules.add(source_file.stem)
                continue
            module = source_parts[0]
            if not module.isidentifier():
                continue
            if (
                require_package_marker
                and (source_root / module / "__init__.py") not in known_files
            ):
                continue
            modules.add(module)
    return modules


def _contained_directory(repo_root, relative_directory, *, allow_missing=False):
    if relative_directory.is_absolute() or ".." in relative_directory.parts:
        return None
    current = repo_root
    try:
        resolved_root = repo_root.resolve(strict=True)
        for part in relative_directory.parts:
            current /= part
            try:
                mode = os.lstat(current).st_mode
            except FileNotFoundError:
                return current if allow_missing else None
            if not stat.S_ISDIR(mode):
                return None
            current.resolve(strict=True).relative_to(resolved_root)
        return current
    except (OSError, RuntimeError, ValueError):
        return None


def _supports_directory_fd_access(*, require_scandir=False):
    supported = (
        os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    )
    if require_scandir:
        supported = supported and os.scandir in os.supports_fd
    return supported


def _directory_open_flags(*, follow_symlinks=False):
    flags = os.O_RDONLY | os.O_DIRECTORY
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _close_directory_fd(directory_fd):
    if directory_fd is None:
        return True
    try:
        os.close(directory_fd)
        return True
    except OSError:
        return False


def _open_contained_directory_fd(repo_root, relative_directory):
    if (
        not _supports_directory_fd_access()
        or relative_directory.is_absolute()
        or ".." in relative_directory.parts
    ):
        return None
    directory_fd = None
    try:
        resolved_root = repo_root.resolve(strict=True)
        directory_fd = os.open(  # skylos: ignore[SKY-D215,SKY-D325] bounded no-follow directory traversal
            resolved_root,
            _directory_open_flags(),
        )
        for part in relative_directory.parts:
            next_fd = os.open(
                part,
                _directory_open_flags(),
                dir_fd=directory_fd,
            )
            previous_fd = directory_fd
            directory_fd = next_fd
            if not _close_directory_fd(previous_fd):
                _close_directory_fd(directory_fd)
                directory_fd = None
                return None
        return directory_fd
    except (OSError, RuntimeError, ValueError):
        _close_directory_fd(directory_fd)
        return None


def _is_local_python_file(repo_root, relative_path):
    if not _supports_directory_fd_access():
        return False
    directory_fd = _open_contained_directory_fd(repo_root, relative_path.parent)
    if directory_fd is None:
        return False
    try:
        file_stat = os.stat(
            relative_path.name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )
        return stat.S_ISREG(file_stat.st_mode)
    except OSError:
        return False
    finally:
        _close_directory_fd(directory_fd)


def _context_has_local_python_file(ctx, relative_path):
    if _supports_directory_fd_access():
        return _is_local_python_file(ctx["repo_root"], relative_path)
    return relative_path in ctx["known_python_files"]


def _local_dotted_module(ctx, dotted):
    if len(dotted) > MAX_DEPENDENCY_SCOPE_PATH_CHARS:
        return False
    parts = dotted.split(".")
    if not 2 <= len(parts) <= MAX_DEPENDENCY_SCOPE_COMPONENTS:
        return False
    if not all(part.isidentifier() for part in parts):
        return False
    module = Path(*parts)
    if not (
        _context_has_local_python_file(ctx, module.with_suffix(".py"))
        or _context_has_local_python_file(ctx, module / "__init__.py")
    ):
        return False
    # A plain module takes precedence over a namespace directory, so a
    # matching leaf underneath it cannot satisfy a dotted import.
    for parent in module.parents:
        if (
            parent.parts
            and _context_has_local_python_file(ctx, parent.with_suffix(".py"))
            and not _context_has_local_python_file(ctx, parent / "__init__.py")
        ):
            return False
    return True


def _local_namespace_import(ctx, mod, required_paths, from_imports):
    """Prove each imported module when a namespace is outside the file list."""
    if not required_paths or mod in ctx["installed_mapping"]:
        return False
    paths = set(required_paths)
    for base, names in from_imports:
        paths.update(f"{base}.{name}" for name in names)
    return all(
        path.startswith(mod + ".") and _local_dotted_module(ctx, path)
        for path in paths
    )


def _configured_python_path(candidate):
    if not isinstance(candidate, str) or candidate != candidate.strip():
        return None
    if (
        not candidate
        or len(candidate) > MAX_DEPENDENCY_SCOPE_PATH_CHARS
        or "\\" in candidate
        or re.match(r"^[A-Za-z]:", candidate)
    ):
        return None
    relative = PurePosixPath(candidate)
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or len(relative.parts) > MAX_DEPENDENCY_SCOPE_COMPONENTS
    ):
        return None
    return Path(*relative.parts)


def _configured_python_layout(repo_root):
    text = read_project_text_no_symlink(
        repo_root,
        "pyproject.toml",
        max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
        encoding="utf-8",
    )
    if text is None:
        return set(), set(), set(), set()
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return set(), set(), set(), set()

    tool = data.get("tool")
    if not isinstance(tool, dict):
        return set(), set(), set(), set()
    setuptools = tool.get("setuptools", {})
    if not isinstance(setuptools, dict):
        return set(), set(), set(), set()
    packages = setuptools.get("packages")
    raw_package_find = packages.get("find", {}) if isinstance(packages, dict) else {}
    package_find = raw_package_find if isinstance(raw_package_find, dict) else {}
    raw_candidates = package_find.get("where", [])
    if isinstance(raw_candidates, str):
        candidates = [raw_candidates]
    elif isinstance(raw_candidates, list):
        candidates = raw_candidates
    else:
        candidates = []
    roots = set()
    package_dir = setuptools.get("package-dir", {})
    if isinstance(package_dir, dict):
        default_root = _configured_python_path(package_dir.get(""))
        if default_root is not None:
            roots.add(default_root)
    for index, candidate in enumerate(candidates):
        if index >= MAX_PYTHON_LAYOUT_CANDIDATES:
            break
        if len(roots) >= MAX_PYTHON_SOURCE_ROOTS:
            break
        relative = _configured_python_path(candidate)
        if relative is not None:
            roots.add(relative)

    mapped_modules = set()
    mapped_package_directories = set()
    if isinstance(package_dir, dict):
        for index, (package, directory) in enumerate(package_dir.items()):
            if index >= MAX_PYTHON_LAYOUT_CANDIDATES:
                break
            if len(mapped_package_directories) >= MAX_PYTHON_SOURCE_ROOTS:
                break
            if (
                not isinstance(package, str)
                or not package
                or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", package)
            ):
                continue
            relative = _configured_python_path(directory)
            if (
                relative is not None
                and _contained_directory(repo_root, relative) is not None
            ):
                mapped_modules.add(package.split(".", 1)[0])
                mapped_package_directories.add(relative)
    marker_required_roots = (
        set(roots) if package_find.get("namespaces") is False else set()
    )
    return roots, marker_required_roots, mapped_modules, mapped_package_directories


def _configured_python_source_roots(repo_root):
    roots, _marker_roots, _mapped_modules, _mapped_directories = (
        _configured_python_layout(repo_root)
    )
    return roots


def _source_root_modules_from_fd(directory_fd, *, require_package_marker):
    modules = set()
    try:
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                entry_stat = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(entry_stat.st_mode):
                    path = Path(entry.name)
                    if path.suffix == ".py":
                        modules.add(path.stem)
                    continue
                if not stat.S_ISDIR(entry_stat.st_mode):
                    continue
                if not require_package_marker:
                    modules.add(entry.name)
                    continue

                child_fd = None
                try:
                    child_fd = os.open(
                        entry.name,
                        _directory_open_flags(),
                        dir_fd=directory_fd,
                    )
                    init_stat = os.stat(
                        "__init__.py",
                        dir_fd=child_fd,
                        follow_symlinks=False,
                    )
                    if stat.S_ISREG(init_stat.st_mode):
                        modules.add(entry.name)
                except OSError:
                    continue
                finally:
                    _close_directory_fd(child_fd)
    except OSError:
        return set()
    return modules


def _collect_source_root_modules(
    repo_root, source_roots, *, require_package_marker=False
):
    modules = set()
    for source_root in source_roots:
        if not _supports_directory_fd_access(require_scandir=True):
            continue
        directory_fd = _open_contained_directory_fd(repo_root, source_root)
        if directory_fd is None:
            continue
        try:
            modules.update(
                _source_root_modules_from_fd(
                    directory_fd,
                    require_package_marker=require_package_marker,
                )
            )
        finally:
            _close_directory_fd(directory_fd)
    return modules


def _is_file_local_import(mod, ctx, importer, *, direct_script=False):
    if importer is None or not str(mod).isidentifier():
        return False

    directory = importer.parent
    cache_key = (directory.as_posix(), mod, direct_script)
    if cache_key in ctx["file_local_cache"]:
        return ctx["file_local_cache"][cache_key]

    if directory in ctx["package_context_cache"]:
        source_context, strong_package_context = ctx["package_context_cache"][directory]
    else:
        source_context = any(
            source_root in directory.parents for source_root in ctx["source_roots"]
        )
        strong_package_context = any(
            package_dir == directory or package_dir in directory.parents
            for package_dir in ctx["package_directories"]
        )
        current = directory
        while not strong_package_context:
            if _context_has_local_python_file(ctx, current / "__init__.py"):
                strong_package_context = True
                break
            if not current.parts:
                break
            current = current.parent
        ctx["package_context_cache"][directory] = (
            source_context,
            strong_package_context,
        )

    package_context = strong_package_context or (source_context and not direct_script)

    is_local = not package_context and (
        _context_has_local_python_file(ctx, directory / f"{mod}.py")
        or _context_has_local_python_file(ctx, directory / mod / "__init__.py")
    )
    ctx["file_local_cache"][cache_key] = is_local
    return is_local


def _executable_script_sibling(mod, ctx, file_path, required_paths, *, diff_path=False):
    """A ``#!`` script's absolute import of a module file beside it.

    Run as a file, the script's directory is ``sys.path[0]`` and the sibling
    loads, even inside a package directory. Only accepted when the import
    needs no submodule, no ``mod/`` directory can shadow the file, and
    nothing loads the script as a module instead (``_script_loaded_as_module``).
    A ``__main__`` guard alone is not enough: ``python -m pkg.script`` keeps
    package mode, where the absolute import fails."""
    if file_path is None or not str(mod).isidentifier():
        return False
    if any(path != mod for path in required_paths or ()):
        return False
    importer = _contained_importer_path(ctx["repo_root"], file_path, diff_path=diff_path)
    if importer is None:
        return False
    # Every check must hold, so run the cheap per-module file checks before
    # the per-script source checks. Most imports (the standard library
    # included) have no sibling file and stop here.
    if not _context_has_local_python_file(ctx, importer.parent / f"{mod}.py"):
        return False
    if os.path.lexists(ctx["repo_root"] / importer.parent / mod):
        return False
    if not _script_runs_only_as_file(ctx, importer):
        return False
    return not _script_loaded_as_module(ctx, importer)


def _script_runs_only_as_file(ctx, importer):
    """Whether the source of ``importer`` marks it as a script run only as a
    file: it starts with ``#!``, never names ``__package__`` and has no
    relative import. Cached per importer, because a script reaches this once
    for every module it imports and parsing a large script each time is slow."""
    cache = ctx.setdefault("script_file_only_cache", {})
    if importer in cache:
        return cache[importer]
    file_only = False
    text = _project_source_text(ctx, importer)
    if text is not None and text.startswith("#!") and "__package__" not in text:
        try:
            tree = ast.parse(text)
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            tree = None
        # A relative import means the file also runs in package mode, where
        # an absolute import of its sibling fails.
        file_only = tree is not None and not any(
            isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(tree)
        )
    cache[importer] = file_only
    return file_only


_LAUNCHER_SUFFIXES = frozenset(
    {".sh", ".bash", ".zsh", ".service", ".yml", ".yaml", ".toml", ".cfg",
     ".ini", ".json", ".conf", ".txt", ".md"}
)  # fmt: skip
_LAUNCHER_NAMES = frozenset(
    {"makefile", "dockerfile", "procfile", "justfile", "jenkinsfile"}
)
_LAUNCHER_DOT_FOLDERS = frozenset(
    {".github", ".gitlab", ".gitea", ".forgejo", ".circleci", ".buildkite",
     ".woodpecker", ".semaphore", ".devcontainer"}
)  # fmt: skip
_LAUNCHER_FILE_BUDGET = 2000


def _script_loaded_as_module(ctx, importer):
    """Whether anything may load the script ``importer`` as a module instead
    of running it as a file: another project Python file naming it (an
    import, ``importlib`` string or test), or a launcher or config file
    running it with ``-m`` or naming it in an entry point. Unreadable files
    count as naming it."""
    cache = ctx.setdefault("script_module_cache", {})
    if importer in cache:
        return cache[importer]
    stem = importer.stem
    named = re.compile(rf"(?<!\w){re.escape(stem)}(?!\w)")
    loaded = False
    project_files = _project_python_files(ctx)
    if project_files is None:
        loaded = True
    for other in project_files or ():
        if other == importer:
            continue
        text = _project_source_text(ctx, other)
        if text is None or named.search(text):
            loaded = True
            break
    if not loaded:
        dotted = rf"(?:\w+\.)*{re.escape(stem)}"
        loaded = _launchers_name_module(
            ctx,
            re.compile(rf"-m\s+{dotted}(?![\w.])"),
            re.compile(rf"{dotted}\s*:\s*\w"),
        )
    cache[importer] = loaded
    return loaded


def _launchers_name_module(ctx, module_run, entry_point):
    root = ctx["repo_root"]
    budget = _LAUNCHER_FILE_BUDGET
    for directory, folders, files in os.walk(root):
        folders[:] = [
            folder
            for folder in folders
            if folder not in DEFAULT_EXCLUDE_FOLDERS
            and (not folder.startswith(".") or folder in _LAUNCHER_DOT_FOLDERS)
        ]
        for name in files:
            path = Path(directory) / name
            if (
                path.suffix not in _LAUNCHER_SUFFIXES
                and name.lower() not in _LAUNCHER_NAMES
            ):
                continue
            budget -= 1
            if budget < 0:
                return True
            text = read_project_text_no_symlink(
                root,
                path,
                max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                encoding="utf-8",
                errors="ignore",
            )
            if text is None:
                continue
            if module_run.search(text):
                return True
            if name in {"pyproject.toml", "setup.cfg"} and entry_point.search(text):
                return True
    return False


def _project_python_files(ctx):
    """Relative paths of the repository's Python files (the analyzer's
    normal inventory), or None when it cannot be listed."""
    if "project_python_files" not in ctx:
        root = ctx["repo_root"]
        try:
            files = {
                relative
                for path in discover_source_files(
                    root, PYTHON_SOURCE_SUFFIXES, exclude_folders=DEFAULT_EXCLUDE_FOLDERS
                )
                if (relative := _contained_importer_path(root, path)) is not None
            }
            ctx["project_python_files"] = frozenset(files | set(ctx["known_python_files"]))
        except (OSError, RuntimeError, TypeError, ValueError):
            ctx["project_python_files"] = None
    return ctx["project_python_files"]


def _project_source_text(ctx, relative):
    cache = ctx.setdefault("source_text_cache", {})
    if relative not in cache:
        cache[relative] = read_project_text_no_symlink(
            ctx["repo_root"],
            ctx["repo_root"] / relative,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
    return cache[relative]


def _sibling_imports_cleanly(ctx, relative):
    """Whether importing the sibling module ``relative`` cannot raise
    ImportError: at import time it only imports the standard library or
    ``__future__``, raises nothing and loads nothing dynamically. Function
    bodies and the ``__main__`` block do not run on import."""
    cache = ctx.setdefault("clean_sibling_cache", {})
    if relative in cache:
        return cache[relative]
    clean = False
    text = _project_source_text(ctx, relative)
    if text is not None:
        try:
            tree = ast.parse(text)
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            tree = None
        if tree is not None:
            clean = all(
                _import_time_node_is_clean(ctx, node)
                for statement in tree.body
                if not _is_main_guard(statement)
                for node in _import_time_nodes(statement)
            )
    cache[relative] = clean
    return clean


def _is_main_guard(statement):
    if not isinstance(statement, ast.If) or not isinstance(statement.test, ast.Compare):
        return False
    test = statement.test
    sides = [test.left, *test.comparators]
    return (
        len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and any(isinstance(side, ast.Name) and side.id == "__name__" for side in sides)
        and any(isinstance(side, ast.Constant) and side.value == "__main__" for side in sides)
    )


def _import_time_nodes(statement):
    stack = [statement]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(node.decorator_list)
            stack.extend(node.args.defaults)
            stack.extend(item for item in node.args.kw_defaults if item is not None)
            continue
        if isinstance(node, ast.Lambda):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _import_time_node_is_clean(ctx, node):
    if isinstance(node, ast.Raise):
        return False
    if isinstance(node, ast.Import):
        return all(
            alias.name.split(".", 1)[0] in ctx["stdlib"] for alias in node.names
        )
    if isinstance(node, ast.ImportFrom):
        return (
            node.level == 0
            and bool(node.module)
            and (
                node.module == "__future__"
                or node.module.split(".", 1)[0] in ctx["stdlib"]
            )
        )
    if isinstance(node, ast.Call):
        callee = node.func
        name = callee.id if isinstance(callee, ast.Name) else getattr(callee, "attr", "")
        return name not in {"__import__", "import_module", "exec", "eval", "run_path", "run_module"}
    return True


def _context_has_regular_file(ctx, relative_path):
    """A regular file (not a symlink) inside the repository."""
    if relative_path.suffix in PYTHON_SOURCE_SUFFIXES:
        return _context_has_local_python_file(ctx, relative_path)
    if _supports_directory_fd_access():
        return _is_local_python_file(ctx["repo_root"], relative_path)
    directory = _contained_directory(ctx["repo_root"], relative_path.parent)
    if directory is None:
        return False
    try:
        return stat.S_ISREG(os.lstat(directory / relative_path.name).st_mode)
    except OSError:
        return False


def _has_requirements_variant(repo_root, relative_directory):
    """``requirements-dev.txt`` and similar, read through a held, no-follow
    directory handle with a bounded number of entries."""
    if not _supports_directory_fd_access(require_scandir=True):
        return False
    directory_fd = _open_contained_directory_fd(repo_root, relative_directory)
    if directory_fd is None:
        return False
    try:
        with os.scandir(directory_fd) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_SERVICE_ROOT_ENTRIES:
                    return False
                name = entry.name
                if not (
                    name.startswith("requirements")
                    and name.endswith(".txt")
                    and len(name) > len("requirements.txt")
                    and name[len("requirements")] in "-_."
                ):
                    continue
                if stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
                    return True
    except OSError:
        return False
    finally:
        _close_directory_fd(directory_fd)
    return False


def _is_service_root(ctx, relative_directory):
    cache = ctx.setdefault("service_root_cache", {})
    if relative_directory in cache:
        return cache[relative_directory]
    result = any(
        _context_has_regular_file(ctx, relative_directory / name)
        for name in SERVICE_ROOT_MANIFESTS
    ) or _has_requirements_variant(ctx["repo_root"], relative_directory)
    cache[relative_directory] = result
    return result


def _importer_module_roots(ctx, directory):
    """Directories that act as ``sys.path`` entries for files in
    ``directory``, below the repository root (which is handled separately):
    the nearest enclosing nested project root (a directory with its own
    pyproject.toml, setup.py, setup.cfg or requirements*.txt) and the parent
    of the importer's top-level package."""
    cache = ctx.setdefault("importer_module_roots_cache", {})
    if directory in cache:
        return cache[directory]
    roots = []
    package_root = None
    current = directory
    while current.parts and _context_has_local_python_file(
        ctx, current / "__init__.py"
    ):
        package_root = current.parent
        current = current.parent
    if package_root is not None and package_root.parts:
        roots.append(package_root)
    current = directory
    while current.parts:
        if _is_service_root(ctx, current):
            if current not in roots:
                roots.append(current)
            break
        current = current.parent
    cache[directory] = tuple(roots)
    return cache[directory]


def _is_nested_project_import(mod, ctx, importer):
    """``mod`` is a top-level module of the nested project that holds the
    importer: ``services/api/app/main.py`` importing ``app.db`` where
    ``services/api`` has its own manifest, or a package next to the
    importer's top-level package."""
    if importer is None or not str(mod).isidentifier():
        return False
    directory = importer.parent
    cache = ctx.setdefault("nested_project_cache", {})
    key = (directory, mod)
    if key in cache:
        return cache[key]
    result = False
    for root in _importer_module_roots(ctx, directory):
        depth = len(root.parts)
        if len(importer.parts) > depth + 1 and importer.parts[depth] == mod:
            result = True
            break
        if _context_has_local_python_file(
            ctx, root / f"{mod}.py"
        ) or _context_has_local_python_file(ctx, root / mod / "__init__.py"):
            result = True
            break
    cache[key] = result
    return result


def _has_direct_script_evidence(source):
    if source.startswith("#!"):
        return True
    if "__name__" not in source or "__main__" not in source:
        return False
    try:
        tree = ast.parse(source)
    except (MemoryError, RecursionError, SyntaxError, ValueError):
        return False

    for statement in tree.body:
        if not isinstance(statement, ast.If):
            continue
        comparison = statement.test
        if (
            not isinstance(comparison, ast.Compare)
            or len(comparison.ops) != 1
            or not isinstance(comparison.ops[0], ast.Eq)
            or len(comparison.comparators) != 1
        ):
            continue
        left, right = comparison.left, comparison.comparators[0]
        if (
            isinstance(left, ast.Name)
            and left.id == "__name__"
            and isinstance(right, ast.Constant)
            and right.value == "__main__"
        ) or (
            isinstance(right, ast.Name)
            and right.id == "__name__"
            and isinstance(left, ast.Constant)
            and left.value == "__main__"
        ):
            return True
    return False


_IMPORT_ERROR_CATCHERS = frozenset(
    {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}
)
_BUILTIN_EXCEPTION_NAMES = frozenset(
    name
    for name, value in vars(builtins).items()
    if isinstance(value, type) and issubclass(value, BaseException)
)


def _catches_import_error(handler):
    caught = handler.type
    if caught is None:
        return True
    names = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    return any(
        isinstance(name, ast.Name) and name.id in _IMPORT_ERROR_CATCHERS
        for name in names
    )


def _import_nodes(statements, *, transparent_try=None):
    """Import statements that run with ``statements`` (not in nested defs)."""
    pending = list(statements)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif (
            isinstance(node, ast.Try)
            and transparent_try is not None
            and not transparent_try(node)
        ):
            continue
        elif not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))


def _import_roots(node):
    if isinstance(node, ast.ImportFrom):
        if node.level or not node.module:
            return []
        return [node.module.split(".", 1)[0]]
    return [alias.name.split(".", 1)[0] for alias in node.names]


def _import_node_paths(node):
    if isinstance(node, ast.ImportFrom):
        return [node.module] if not node.level and node.module else []
    return [alias.name for alias in node.names]


def _optional_import_paths(src, *, allow_uncertain=False):
    """Paths whose imports can fail without raising or later unguarded use."""
    if not src or "except" not in src:
        return frozenset()
    tree = _parse_import_source(src)
    if tree is None:
        return frozenset()
    return _optional_import_paths_from_nodes(
        tuple(ast.walk(tree)), allow_uncertain=allow_uncertain
    )


def _parse_import_source(src):
    try:
        return ast.parse(src or "")
    except (MemoryError, RecursionError, SyntaxError, ValueError):
        return None


def _optional_import_paths_from_nodes(nodes, *, allow_uncertain=False):
    """Apply the optional-import proof to an already parsed source file."""

    # A catcher that is shadowed by project code cannot prove that a failed
    # import is handled. Be conservative across scopes rather than executing
    # or guessing which binding reaches a handler.
    shadowed = {
        node.id
        for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    shadowed.update(node.arg for node in nodes if isinstance(node, ast.arg))
    shadowed.update(
        node.name
        for node in nodes
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    shadowed.update(
        node.name for node in nodes if isinstance(node, ast.ExceptHandler) and node.name
    )
    shadowed.update(
        node.name
        for node in nodes
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name
    )
    shadowed.update(
        node.rest for node in nodes if isinstance(node, ast.MatchMapping) and node.rest
    )
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            shadowed.update(
                alias.asname or alias.name.split(".")[0] for alias in node.names
            )

    def survives(statements):
        for node in statements:
            if isinstance(node, ast.Pass):
                continue
            if isinstance(node, ast.Assign) and all(
                isinstance(t, ast.Name) for t in node.targets
            ):
                if isinstance(node.value, ast.Constant):
                    continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if set(_import_roots(node)) <= _get_stdlib_modules():
                    continue
            return False
        return True

    def explicitly_fails(statements):
        for statement in statements:
            for node in ast.walk(statement):
                if isinstance(node, (ast.Raise, ast.Return)):
                    return True
                if isinstance(node, ast.Call):
                    function = node.func
                    if isinstance(function, ast.Name) and function.id in {
                        "exit",
                        "quit",
                    }:
                        return True
                    if isinstance(function, ast.Attribute) and isinstance(
                        function.value, ast.Name
                    ):
                        if (function.value.id, function.attr) in {
                            ("sys", "exit"),
                            ("os", "_exit"),
                        }:
                            return True
        return False

    def valid_catcher(handler):
        if handler.type is None:
            return True
        types = (
            handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        )
        # Python validates the complete tuple when handling an exception. One
        # real ImportError catcher cannot make an invalid or unresolved member
        # safe, and repository bindings cannot prove a built-in exception type.
        return all(
            isinstance(value, ast.Name)
            and value.id in _BUILTIN_EXCEPTION_NAMES
            and value.id not in shadowed
            for value in types
        )

    def invalid_catcher(handler):
        if handler.type is None:
            return False
        types = (
            handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        )
        return any(
            isinstance(
                value,
                (ast.Constant, ast.Tuple, ast.List, ast.Dict, ast.Set, ast.Lambda),
            )
            or (
                isinstance(value, ast.Name)
                and value.id in vars(builtins)
                and value.id not in _BUILTIN_EXCEPTION_NAMES
                and value.id not in shadowed
            )
            for value in types
        )

    def body_bindings(statements, import_node):
        pending = [(node, False) for node in statements]
        while pending:
            node, class_local = pending.pop()
            if getattr(node, "end_lineno", None) is not None and (
                node.end_lineno,
                node.end_col_offset,
            ) < (import_node.lineno, import_node.col_offset):
                # A binding completed before this import survives its failure.
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not class_local:
                    yield node.name
                # Function bodies run later and class-local names do not become
                # bindings in the surrounding scope, but class bodies execute
                # now and can mutate containers outside their local namespace.
                if isinstance(node, ast.ClassDef):
                    pending.extend(
                        (child, True) for child in ast.iter_child_nodes(node)
                    )
                continue
            if isinstance(node, ast.Lambda):
                continue
            if (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and not class_local
            ):
                yield node.id
            if (
                isinstance(node, (ast.MatchAs, ast.MatchStar))
                and node.name
                and not class_local
            ):
                yield node.name
            if isinstance(node, ast.MatchMapping) and node.rest and not class_local:
                yield node.rest
            receiver = None
            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
                node.ctx, ast.Store
            ):
                receiver = node.value
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr
                in {
                    "append",
                    "extend",
                    "insert",
                    "update",
                    "setdefault",
                    "add",
                    "__setitem__",
                    "__setattr__",
                }
            ):
                receiver = node.func.value
            while isinstance(receiver, (ast.Attribute, ast.Subscript)):
                receiver = receiver.value
            if isinstance(receiver, ast.Name):
                yield receiver.id
            if isinstance(node, (ast.Import, ast.ImportFrom)) and not class_local:
                for alias in node.names:
                    yield alias.asname or alias.name.split(".")[0]
            pending.extend((child, class_local) for child in ast.iter_child_nodes(node))

    statement_blocks = {
        id(child): value
        for parent in nodes
        for _field, value in ast.iter_fields(parent)
        if isinstance(value, list)
        for child in value
        if isinstance(child, ast.stmt)
    }

    def fallback_binding_values(statement, handler, import_node):
        """Literal values guaranteed when this import fails."""
        siblings = statement_blocks[id(statement)]
        index = siblings.index(statement)
        if (
            not survives(handler.body)
            or not survives(statement.finalbody)
            or import_node not in statement.body
        ):
            return {}
        prefix = statement.body[: statement.body.index(import_node)]
        if not survives(prefix):
            return {}

        # Only uninterrupted literal assignments in the same statement block
        # prove initialization. A write inside an earlier conditional does not.
        before = []
        for earlier in reversed(siblings[:index]):
            if not (
                isinstance(earlier, ast.Assign)
                and isinstance(earlier.value, ast.Constant)
                and all(isinstance(target, ast.Name) for target in earlier.targets)
            ):
                break
            before.append(earlier)
        fallback = {}

        def update_fallback(statements):
            for node in statements:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        fallback[target.id] = node.value.value
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        fallback.pop(alias.asname or alias.name.split(".")[0], None)

        # Earlier imports in a multi-name statement may already have replaced
        # a sentinel before a later imported name fails.
        update_fallback(list(reversed(before)) + prefix + [import_node] + handler.body)
        # Python deletes the exception target when its handler finishes, even
        # if the handler assigned a new value to that name.
        if handler.name:
            fallback.pop(handler.name, None)
        update_fallback(statement.finalbody)
        return fallback

    def guarded_binding_uses(statement, bindings, fallback):
        """Accept immediate safe reads or a None guard with proven fallbacks."""
        siblings = statement_blocks[id(statement)]
        index = siblings.index(statement)
        if index + 1 == len(siblings):
            return set()
        guard = siblings[index + 1]
        value = getattr(guard, "value", None)
        if isinstance(guard, (ast.Expr, ast.Return)):
            if isinstance(value, ast.Name) and value.id in fallback:
                return {id(value)}
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "print"
                and "print" not in shadowed
            ):
                return {
                    id(arg)
                    for arg in value.args
                    if isinstance(arg, ast.Name) and arg.id in fallback
                }
        if not isinstance(guard, ast.If):
            return set()
        test = guard.test
        if isinstance(test, ast.Name):
            name, branch = test.id, guard.body
        elif (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and len(test.ops) == len(test.comparators) == 1
            and isinstance(test.ops[0], (ast.Is, ast.IsNot))
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
        ):
            name = test.left.id
            branch = guard.body if isinstance(test.ops[0], ast.IsNot) else guard.orelse
        else:
            return set()
        if name not in bindings:
            return set()
        if name not in fallback or fallback[name] is not None:
            return set()
        protected = {
            id(node)
            for node in ast.walk(test)
            if isinstance(node, ast.Name) and node.id == name
        }
        pending = list(branch)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Name) and node.id == name:
                protected.add(id(node))
            pending.extend(ast.iter_child_nodes(node))
        return protected

    def transparent_nested_try(statement):
        # A nested catcher can swallow ImportError and let execution continue
        # with missing bindings. An outer ImportError handler does not protect
        # that path, nor can it protect an exception raised by a fatal finally.
        return survives(statement.finalbody) and all(
            valid_catcher(handler) and not _catches_import_error(handler)
            for handler in statement.handlers
        )

    guarded = set()
    protected_uses = {}
    guarded_bindings = {}
    for statement in nodes:
        if not isinstance(statement, ast.Try):
            continue
        handler = next(
            (h for h in statement.handlers if _catches_import_error(h)), None
        )
        if handler is None or not valid_catcher(handler):
            continue
        preceding = statement.handlers[: statement.handlers.index(handler)]
        uncertain_preceding = []
        for earlier in preceding:
            if not valid_catcher(earlier):
                uncertain_preceding.append(earlier)
        if any(invalid_catcher(h) for h in uncertain_preceding):
            continue
        if uncertain_preceding and (
            not allow_uncertain
            or any(explicitly_fails(h.body) for h in uncertain_preceding)
        ):
            continue
        if not survives(handler.body) and not (
            allow_uncertain and not explicitly_fails(handler.body)
        ):
            continue
        if not survives(statement.finalbody) and not (
            allow_uncertain and not explicitly_fails(statement.finalbody)
        ):
            continue
        imports = list(
            _import_nodes(statement.body, transparent_try=transparent_nested_try)
        )
        guarded.update(id(node) for node in imports)
        running = list(statement.body)
        protected = set()
        while running:
            node = running.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            protected.add(id(node))
            running.extend(ast.iter_child_nodes(node))
        for node in imports:
            bindings = set(body_bindings(statement.body, node))
            fallback = fallback_binding_values(statement, handler, node)
            uses = protected | guarded_binding_uses(statement, bindings, fallback)
            protected_uses.setdefault(id(node), set()).update(uses)
            guarded_bindings.setdefault(id(node), set()).update(bindings)

    if not guarded:
        return frozenset()
    statements_by_root = {}
    imports_by_id = {}
    loads_by_name = {}
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads_by_name.setdefault(node.id, set()).add(id(node))
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        imports_by_id[id(node)] = node
        for root in _import_node_paths(node):
            statements_by_root.setdefault(root, set()).add(id(node))
    optional = set()
    for root, import_ids in statements_by_root.items():
        if not import_ids <= guarded:
            continue
        aliases = set()
        protected = set()
        for node_id in import_ids:
            node = imports_by_id[node_id]
            # Import failure also skips assignments, functions and classes in
            # the try body. A later use of those bindings needs a proof just as
            # a later use of the imported module does.
            aliases.update(guarded_bindings[id(node)])
            aliases.update(
                alias.asname
                or (
                    alias.name.split(".")[0]
                    if isinstance(node, ast.Import)
                    else alias.name
                )
                for alias in node.names
            )
            protected.update(protected_uses[id(node)])
        if any(not loads_by_name.get(alias, set()) <= protected for alias in aliases):
            continue
        optional.add(root)
    return frozenset(optional)


def _optional_import_roots(src, *, allow_uncertain=False):
    if not src or "except" not in src:
        return frozenset()
    tree = _parse_import_source(src)
    if tree is None:
        return frozenset()
    nodes = tuple(ast.walk(tree))
    paths = _optional_import_paths_from_nodes(nodes, allow_uncertain=allow_uncertain)
    return _optional_roots_from_nodes(nodes, paths)


def _optional_roots_from_nodes(nodes, paths):
    if not paths:
        return frozenset()
    required_roots = {
        path.split(".")[0]
        for node in nodes
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for path in _import_node_paths(node)
        if path not in paths
    }
    return frozenset(path.split(".")[0] for path in paths) - required_roots


def _package_guarded_local_imports(nodes, ctx, directory):
    """Match the script mode of ``if __package__: from .pkg import name``."""
    if {"__package__", "__name__"} & _source_bound_names(nodes):
        return
    for statement in nodes:
        if not (
            isinstance(statement, ast.If)
            and isinstance(statement.test, ast.Name)
            and statement.test.id == "__package__"
            and len(statement.body) == len(statement.orelse) == 1
        ):
            continue
        relative, absolute = statement.body[0], statement.orelse[0]
        if not (
            isinstance(relative, ast.ImportFrom)
            and relative.level == 1
            and isinstance(absolute, ast.ImportFrom)
            and absolute.level == 0
            and absolute.module
            and relative.module == absolute.module
            and [(alias.name, alias.asname) for alias in relative.names]
            == [(alias.name, alias.asname) for alias in absolute.names]
        ):
            continue
        parts = absolute.module.split(".")
        for index in range(1, len(parts)):
            package = directory.joinpath(*parts[:index])
            if _context_has_local_python_file(
                ctx, package.with_suffix(".py")
            ) and not _context_has_local_python_file(ctx, package / "__init__.py"):
                break
        else:
            module = directory.joinpath(*parts)
            if _context_has_local_python_file(
                ctx, module.with_suffix(".py")
            ) or _context_has_local_python_file(ctx, module / "__init__.py"):
                yield absolute


def _local_import_fallbacks(src, ctx, importer):
    """Find local imports spelled differently in script and package modes.

    Only accept the local provider when every absolute import of the root
    is paired with a relative form and a matching sibling exists.
    """
    if importer is None or (
        "except ImportError" not in src and "__package__" not in src
    ):
        return frozenset()
    script = _has_direct_script_evidence(src)
    if not script and "except ImportError" not in src:
        return frozenset()
    try:
        tree = ast.parse(src)
    except (MemoryError, RecursionError, SyntaxError, ValueError):
        return frozenset()

    nodes = tuple(ast.walk(tree))
    absolute_imports = {}
    for node in nodes:
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            root = node.module.split(".", 1)[0]
            absolute_imports.setdefault(root, set()).add(id(node))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                absolute_imports.setdefault(root, set()).add(id(node))

    paired = {}
    if script and "__package__" in src:
        for node in _package_guarded_local_imports(nodes, ctx, importer.parent):
            paired.setdefault(node.module.split(".", 1)[0], set()).add(id(node))

    for statement in nodes:
        if not isinstance(statement, ast.Try):
            continue
        relative_modules = {
            node.module
            for node in statement.body
            if isinstance(node, ast.ImportFrom)
            and node.level == 1
            and node.module
            and node.module.isidentifier()
        }
        for handler in statement.handlers:
            if not (
                isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
            ):
                continue
            for node in handler.body:
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.level == 0
                    and node.module in relative_modules
                    and _context_has_local_python_file(
                        ctx, importer.parent / f"{node.module}.py"
                    )
                    and (
                        # In package mode the relative form loads the
                        # sibling; it can only fall through to the absolute
                        # form if the sibling itself raises ImportError.
                        script
                        or _sibling_imports_cleanly(
                            ctx, importer.parent / f"{node.module}.py"
                        )
                    )
                ):
                    paired.setdefault(node.module, set()).add(id(node))

    return frozenset(
        mod for mod, nodes in paired.items() if absolute_imports.get(mod) == nodes
    )


def _diff_file_has_direct_script_evidence(repo_root, file_label):
    if _contained_importer_path(repo_root, file_label, diff_path=True) is None:
        return False
    source = read_project_text_no_symlink(
        repo_root,
        file_label,
        max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
        encoding="utf-8",
        errors="ignore",
    )
    return source is not None and _has_direct_script_evidence(source)


def _parse_requirements_txt(path, root=None):
    """Declared names in a requirements file and every ``-r``/``-c`` file it
    includes inside ``root`` (default: the file's own directory)."""
    path = Path(path)
    tree = read_requirements_tree(path, root=root if root is not None else path.parent)
    return {requirement.normalized for requirement in tree.requirements()}


def _dependency_names(specs):
    deps = set()
    if not isinstance(specs, list):
        return deps

    for spec in specs:
        if not isinstance(spec, str):
            continue
        match = REQ_LINE_RE.match(spec.strip())
        if match:
            deps.add(_normalize_name(match.group(1)))
    return deps


def _project_dependency_metadata(data):
    project = data.get("project")
    if not isinstance(project, dict):
        return set(), None

    deps = _dependency_names(project.get("dependencies"))
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for specs in optional.values():
            deps.update(_dependency_names(specs))

    raw_name = project.get("name")
    project_name = raw_name if isinstance(raw_name, str) else None
    return deps, project_name


def _dependency_group_names(data):
    groups = data.get("dependency-groups")
    if not isinstance(groups, dict):
        return set()

    deps = set()
    for specs in groups.values():
        # PEP 735 also permits {include-group = "..."} entries. Every group
        # is considered declared here, so collecting the string entries from
        # all groups already includes the referenced group's dependencies.
        deps.update(_dependency_names(specs))
    return deps


def _poetry_dependency_names(poetry):
    deps = set()
    poetry_dependencies = poetry.get("dependencies")
    if isinstance(poetry_dependencies, dict):
        for raw_name in poetry_dependencies:
            name = _normalize_name(raw_name)
            if name and name != "python":
                deps.add(name)

    poetry_extras = poetry.get("extras")
    if isinstance(poetry_extras, dict):
        for specs in poetry_extras.values():
            deps.update(_dependency_names(specs))
    return deps


def _poetry_dependency_metadata(data):
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return set(), None

    poetry = tool.get("poetry")
    if not isinstance(poetry, dict):
        return set(), None

    raw_name = poetry.get("name")
    project_name = raw_name if isinstance(raw_name, str) else None
    return _poetry_dependency_names(poetry), project_name


def _pyproject_dependency_metadata(data):
    deps, project_name = _project_dependency_metadata(data)
    deps.update(_dependency_group_names(data))
    poetry_deps, poetry_name = _poetry_dependency_metadata(data)
    deps.update(poetry_deps)
    if project_name is None:
        project_name = poetry_name
    return deps, project_name


def _parse_pyproject_toml(path, *, project_root=None):
    if project_root is None:
        txt = read_text_no_symlink(
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
        )
    else:
        txt = read_project_text_no_symlink(
            project_root,
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
        )
    if txt is None:
        return set(), None

    try:
        data = tomllib.loads(txt)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:
        logger.debug("Failed to parse dependency metadata from %s: %s", path, exc)
        return set(), None

    return _pyproject_dependency_metadata(data)


def _parse_setup_py(path, *, project_root=None):
    """Declared names in a static ``setup(...)`` call (never executed).

    Literal ``install_requires``/``extras_require``/``setup_requires``/
    ``tests_require`` values are read with ``ast``; a file that is not
    Python 3 falls back to a literal ``install_requires = [...]`` scan.
    """
    if project_root is None:
        txt = read_text_no_symlink(
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
    else:
        txt = read_project_text_no_symlink(
            project_root,
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
    if txt is None:
        return set(), None
    parsed = parse_setup_py_text(txt, path)
    if parsed is not None:
        return parsed.names(), parsed.name
    return _parse_setup_py_text_fallback(txt)


def _parse_setup_py_text_fallback(txt):
    deps = set()
    project_name = None

    name_match = re.search(r"""name\s*=\s*['"]([^'"]+)['"]""", txt)
    if name_match:
        project_name = name_match.group(1)

    for key in ("install_requires", "setup_requires"):
        pattern = re.compile(re.escape(key) + r"\s*=\s*\[")
        m = pattern.search(txt)
        if not m:
            continue

        start = m.end()
        depth = 1
        pos = start
        while pos < len(txt) and depth > 0:
            ch = txt[pos]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            elif ch in ('"', "'"):
                quote = ch
                pos += 1
                while pos < len(txt) and txt[pos] != quote:
                    if txt[pos] == "\\":
                        pos += 1
                    pos += 1
            pos += 1

        if depth != 0:
            continue

        block = txt[start : pos - 1]
        raw_items = re.findall(r"['\"]([^'\"]+)['\"]", block)
        for item in raw_items:
            rm = REQ_LINE_RE.match(item.strip())
            if rm:
                deps.add(_normalize_name(rm.group(1)))

    return deps, project_name


def _parse_setup_cfg(path, *, project_root=None):
    """Declared names in ``setup.cfg`` ``[options]`` and extras (static)."""
    if project_root is None:
        txt = read_text_no_symlink(
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
    else:
        txt = read_project_text_no_symlink(
            project_root,
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
    if txt is None:
        return set(), None
    parsed = parse_setup_cfg_text(
        txt, Path(path), root=project_root if project_root else Path(path).parent
    )
    return parsed.names(), parsed.name


def _has_dependency_manifest_context(repo_root):
    current = repo_root

    for _ in range(5):
        try:
            for filename in DEPENDENCY_MANIFEST_FILENAMES:
                if (current / filename).exists():
                    return True

            req_dir = current / "requirements"
            if req_dir.exists() and req_dir.is_dir():
                for req_file in req_dir.glob("*.txt"):
                    if req_file.exists():
                        return True
        except OSError:
            return False

        parent = current.parent
        if parent == current:
            break
        current = parent

    return False


MAX_REQUIREMENTS_FILES_PER_DIRECTORY = 32


def _requirements_files(directory):
    """``requirements.txt`` plus variants such as ``requirements-dev.txt`` or
    ``requirements-mlx.txt`` in one directory (bounded, sorted)."""
    try:
        found = sorted(
            path
            for path in directory.glob("requirements*.txt")
            if path.name == "requirements.txt"
            or path.name[len("requirements")] in "-_."
        )
    except OSError:
        return []
    return found[:MAX_REQUIREMENTS_FILES_PER_DIRECTORY]


def _collect_declared_metadata(repo_root):
    """Declared dependency names, and the project's own normalized name."""
    deps = set()
    project_name = None

    current = repo_root
    for _ in range(5):
        for req_path in _requirements_files(current):
            deps |= _parse_requirements_txt(req_path, current)

        pyproj_path = current / "pyproject.toml"
        if pyproj_path.exists():
            pyproj_deps, pyproj_name = _parse_pyproject_toml(pyproj_path)
            deps |= pyproj_deps
            if pyproj_name and not project_name:
                project_name = pyproj_name

        for setup_path, parse in (
            (current / "setup.py", _parse_setup_py),
            (current / "setup.cfg", _parse_setup_cfg),
        ):
            if setup_path.exists():
                setup_deps, setup_name = parse(setup_path)
                deps |= setup_deps
                if setup_name and not project_name:
                    project_name = setup_name

        req_dir = current / "requirements"
        if req_dir.exists() and req_dir.is_dir():
            for req_file in req_dir.glob("*.txt"):
                deps |= _parse_requirements_txt(req_file, current)

        if deps:
            break

        parent = current.parent
        if parent == current:
            break
        current = parent

    return deps, (_normalize_name(project_name) if project_name else None)


def _collect_declared_deps(repo_root):
    deps, project_name = _collect_declared_metadata(repo_root)
    if project_name:
        deps.add(project_name)
    return deps


def _collect_project_names(repo_root):
    _, project_name = _collect_declared_metadata(repo_root)
    return {project_name} if project_name else set()


def _merge_provider_specs(target, additions):
    for name, specifier in additions.items():
        if name not in target:
            target[name] = specifier
        elif target[name] is None or specifier is None:
            target[name] = None
        else:
            target[name] = ",".join(filter(None, (target[name], specifier)))


def _add_provider_requirement(specs, raw):
    """Record a public static requirement; None means inventory is unknown."""
    if not isinstance(raw, str):
        return False
    raw = raw.split(" #", 1)[0].strip()
    raw = re.split(r"\s+--hash(?:=|\s)", raw, maxsplit=1)[0]
    try:
        requirement = Requirement(raw)
    except InvalidRequirement:
        match = REQ_LINE_RE.match(raw)
        if match:
            _merge_provider_specs(specs, {_normalize_name(match.group(1)): None})
        return False
    specifier = (
        None if requirement.url or requirement.marker else str(requirement.specifier)
    )
    _merge_provider_specs(specs, {_normalize_name(requirement.name): specifier})
    return True


def _poetry_provider_specifier(value):
    if isinstance(value, dict):
        if any(
            key in value
            for key in ("git", "path", "url", "source", "markers", "python", "platform")
        ):
            return None
        value = value.get("version", "*")
    if not isinstance(value, str) or "||" in value:
        return None
    value = value.strip()
    if value in ("", "*"):
        return ""
    if value.startswith(("^", "~")) and not value.startswith("~="):
        prefix, raw = value[0], value[1:]
        try:
            version = Version(raw)
        except InvalidVersion:
            return None
        release = list(version.release)
        if not release or version.pre or version.post or version.dev:
            return None
        if prefix == "^":
            index = next(
                (i for i, part in enumerate(release) if part), len(release) - 1
            )
        else:
            index = min(1, len(release) - 1)
        upper = release[: index + 1]
        upper[index] += 1
        value = f">={version},<{'.'.join(map(str, upper))}"
    elif value[0].isdigit():
        value = f"=={value}"
    try:
        return str(SpecifierSet(value))
    except InvalidSpecifier:
        return None


def _is_project_editable(target):
    """``-e .`` installs the scanned project itself, whose modules are local."""
    return target.strip().rstrip("/") in (".", "file:.", "file:./")


def _provider_directory_metadata(directory, *, project_root=None):
    """Bounded static requirements and identity for one manifest directory."""
    specs = {}
    project_names = set()
    unknown = False

    def read(path):
        if project_root is None:
            return read_project_text_no_symlink(
                directory,
                path,
                max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                encoding="utf-8",
            )
        return read_project_text_no_symlink(
            project_root,
            path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
        )

    requirement_files = _requirements_files(directory)
    if len(requirement_files) >= MAX_REQUIREMENTS_FILES_PER_DIRECTORY:
        unknown = True
    req_dir = directory / "requirements"
    try:
        variants = sorted(req_dir.glob("*.txt"))[:MAX_REQUIREMENTS_FILES_PER_DIRECTORY]
        if len(variants) >= MAX_REQUIREMENTS_FILES_PER_DIRECTORY:
            unknown = True
        requirement_files += variants
    except OSError:
        unknown = True
    # Continuation lines, ``--hash`` options and ``-r``/``-c`` includes are
    # ordinary pip syntax (pip-compile/uv lock files use all three); only
    # private indexes, non-local editables and unreadable lines leave the
    # provider inventory open-ended.
    include_root = project_root if project_root is not None else directory
    visited = set()
    for path in requirement_files:
        try:
            if Path(os.path.realpath(path)) in visited:
                continue
        except OSError:
            unknown = True
            continue
        tree = read_requirements_tree(path, root=include_root, visited=visited)
        if not tree.files:
            unknown = True
            continue
        if tree.unresolved_includes or tree.limit_reached:
            unknown = True
        for parsed in tree.files:
            if parsed.private_index or parsed.unsupported_lines:
                unknown = True
            if any(not _is_project_editable(target) for target in parsed.editables):
                unknown = True
            file_specs = {}
            for requirement in parsed.requirements:
                if requirement.url:
                    _merge_provider_specs(file_specs, {requirement.normalized: None})
                    continue
                if not _add_provider_requirement(file_specs, requirement.spec):
                    unknown = True
            if parsed.private_index:
                file_specs = {name: None for name in file_specs}
            _merge_provider_specs(specs, file_specs)

    pyproject_text = read(directory / "pyproject.toml")
    if pyproject_text is not None:
        try:
            data = tomllib.loads(pyproject_text)
        except (tomllib.TOMLDecodeError, RecursionError, ValueError):
            data = {}
            unknown = True
        project = data.get("project", {})
        if isinstance(project, dict):
            name = project.get("name")
            if isinstance(name, str):
                project_names.add(_normalize_name(name))
            dynamic = project.get("dynamic", [])
            if not isinstance(dynamic, list) or not all(
                isinstance(value, str) for value in dynamic
            ):
                unknown = True
            elif set(dynamic) & {"dependencies", "optional-dependencies"}:
                unknown = True
            groups = [project.get("dependencies", [])]
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                groups.extend(optional.values())
            dependency_groups = data.get("dependency-groups", {})
            if isinstance(dependency_groups, dict):
                groups.extend(dependency_groups.values())
            for group in groups:
                if not isinstance(group, list):
                    unknown = True
                    continue
                for raw in group:
                    if isinstance(raw, dict) and set(raw) == {"include-group"}:
                        continue
                    if not _add_provider_requirement(specs, raw):
                        unknown = True
        tool = data.get("tool", {})
        poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
        if isinstance(poetry, dict):
            name = poetry.get("name")
            if isinstance(name, str):
                project_names.add(_normalize_name(name))
            groups = [poetry.get("dependencies", {})]
            poetry_groups = poetry.get("group", {})
            if isinstance(poetry_groups, dict):
                groups.extend(
                    g.get("dependencies", {})
                    for g in poetry_groups.values()
                    if isinstance(g, dict)
                )
            private_sources = bool(poetry.get("source"))
            for group in groups:
                if not isinstance(group, dict):
                    unknown = True
                    continue
                for name, value in group.items():
                    normalized = _normalize_name(name)
                    if normalized == "python":
                        continue
                    specifier = (
                        None if private_sources else _poetry_provider_specifier(value)
                    )
                    _merge_provider_specs(specs, {normalized: specifier})

    setup_text = read(directory / "setup.py")
    setup_cfg_text = read(directory / "setup.cfg")
    for declaration in (
        parse_setup_py_text(setup_text, directory / "setup.py")
        if setup_text is not None
        else False,
        parse_setup_cfg_text(setup_cfg_text, directory / "setup.cfg", root=include_root)
        if setup_cfg_text is not None
        else False,
    ):
        if declaration is False:
            continue
        if declaration is None or declaration.dynamic:
            # Not Python 3, ``setup(**kwargs)``, computed lists, ``attr:``.
            unknown = True
        if declaration is None:
            continue
        if declaration.name:
            project_names.add(_normalize_name(declaration.name))
        for raw, _line in declaration.all_requirements():
            if not _add_provider_requirement(specs, raw):
                unknown = True
    return specs, project_names, unknown


def _collect_provider_metadata(repo_root):
    specs, names, unknown = {}, set(), False
    current = repo_root
    for _ in range(5):
        additions, own_names, incomplete = _provider_directory_metadata(current)
        _merge_provider_specs(specs, additions)
        if not names:
            names = own_names
        unknown = unknown or incomplete
        if additions:
            break
        if current.parent == current:
            break
        current = current.parent
    return specs, names, unknown


def _provider_scope_for_file(repo_root, file_path, cache):
    root = Path(os.path.abspath(repo_root))
    importer = _contained_importer_path(root, file_path)
    if importer is None:
        return cache[root]
    directory = root / importer.parent
    pending = []
    current = directory
    while current not in cache:
        pending.append(current)
        if current.parent == current or len(pending) > MAX_DEPENDENCY_SCOPE_COMPONENTS:
            return cache[root]
        current = current.parent
    specs, names, unknown = cache[current]
    for nested in reversed(pending):
        specs = dict(specs)
        additions, own_names, incomplete = _provider_directory_metadata(
            nested, project_root=root
        )
        _merge_provider_specs(specs, additions)
        names = names | own_names
        unknown = unknown or incomplete
        cache[nested] = specs, names, unknown
    return cache[directory]


def _environment_directory(root, relative, cache):
    """Environment definitions of one contained directory."""
    key = ("directory", relative)
    if key not in cache:
        environment = DirectoryEnvironment()
        if not relative.parts or _contained_directory(root, relative) is not None:
            environment = directory_environment(root, root / relative)
        cache[key] = environment
    return cache[key]


def _environment_scope_for_file(repo_root, file_path, cache, *, diff_path=False):
    """Distributions the importing file's environment definitions provide.

    From the file's directory and every parent up to the root
    (environment_dependencies says which shapes count):

    * Pipfile ``[packages]``;
    * ``environment.yml`` and setup scripts, but only where no other manifest
      sits in their directory or between it and the file: that manifest
      declares the code's environment, and a script or conda file beside or
      above it (CI, lint, docs, a monorepo's dev env) installs tools;
    * the one Dockerfile stage that copies the file's directory.
    """
    root = Path(os.path.abspath(repo_root))
    importer = _contained_importer_path(root, file_path, diff_path=diff_path)
    relative = Path() if importer is None else importer.parent
    if len(relative.parts) > MAX_DEPENDENCY_SCOPE_COMPONENTS:
        relative = Path()
    key = ("scope", relative)
    compose_names = (
        compose_entrypoint_distributions(root, root / importer, cache)
        if importer is not None
        else frozenset()
    )
    if key in cache:
        return cache[key] | compose_names
    names = set()
    manifest_nearer = False
    dockerfiles = []
    root_dockerignore = False
    for depth in range(len(relative.parts), -1, -1):
        environment = _environment_directory(root, Path(*relative.parts[:depth]), cache)
        names |= environment.declared
        if not manifest_nearer:
            if not environment.manifests - environment.conda_files:
                names |= environment.conda
            if not environment.manifests:
                names |= environment.script_installs
        manifest_nearer = manifest_nearer or bool(environment.manifests)
        below = Path(*relative.parts[depth:])
        dockerfiles.extend((dockerfile, below) for dockerfile in environment.dockerfiles)
        if depth == 0:
            root_dockerignore = environment.dockerignore
    names |= image_distributions(dockerfiles, root_dockerignore=root_dockerignore)
    cache[key] = frozenset(names)
    return cache[key] | compose_names


def _nested_pyproject_metadata(repo_root, directory, project_names=None):
    deps = set()
    has_manifest = False
    for req_path in _requirements_files(directory):
        deps |= _parse_requirements_txt(req_path, repo_root)
        has_manifest = True

    for setup_path, parse in (
        (directory / "setup.py", _parse_setup_py),
        (directory / "setup.cfg", _parse_setup_cfg),
    ):
        try:
            if not setup_path.is_file():
                continue
        except OSError:
            continue
        setup_deps, setup_name = parse(setup_path, project_root=repo_root)
        if setup_deps or setup_name:
            deps |= setup_deps
            if setup_name:
                deps.add(_normalize_name(setup_name))
            has_manifest = True

    pyproject = directory / "pyproject.toml"
    try:
        if not pyproject.exists():
            return frozenset(deps), has_manifest
    except OSError:
        return frozenset(deps), has_manifest

    pyproject_deps, project_name = _parse_pyproject_toml(
        pyproject,
        project_root=repo_root,
    )
    deps |= pyproject_deps
    if project_name:
        deps.add(_normalize_name(project_name))
    return frozenset(deps), True


def _dependency_scope_for_file(
    repo_root,
    file_path,
    scope_cache,
    extra_deps_by_directory=None,
    project_names=None,
):
    root = Path(os.path.abspath(repo_root))
    try:
        raw_path = os.fspath(file_path)
    except TypeError:
        return scope_cache[root]
    if not isinstance(raw_path, str) or len(raw_path) > MAX_DEPENDENCY_SCOPE_PATH_CHARS:
        return scope_cache[root]

    path = Path(raw_path)
    if not path.is_absolute():
        path = root / path
    directory = Path(os.path.abspath(path)).parent

    try:
        relative_directory = directory.relative_to(root)
    except ValueError:
        return scope_cache[root]
    if len(relative_directory.parts) > MAX_DEPENDENCY_SCOPE_COMPONENTS:
        return scope_cache[root]

    pending = []
    current = directory
    while current not in scope_cache:
        pending.append(current)
        parent = current.parent
        if parent == current:
            return scope_cache[root]
        current = parent

    declared_deps, manifest_context = scope_cache[current]
    for nested_directory in reversed(pending):
        nested_deps, has_pyproject = _nested_pyproject_metadata(
            root, nested_directory, project_names
        )
        extra_deps = (
            extra_deps_by_directory.get(nested_directory, frozenset())
            if extra_deps_by_directory
            else frozenset()
        )
        if nested_deps or extra_deps:
            declared_deps = declared_deps.union(nested_deps, extra_deps)
        manifest_context = manifest_context or has_pyproject or bool(extra_deps)
        scope_cache[nested_directory] = declared_deps, manifest_context

    return scope_cache[directory]


_NO_MANIFEST = object()
_OTHER_MANIFEST_NAMES = frozenset({"setup.py", "setup.cfg", "Pipfile", "requirements"})


def _directory_package_selection(ctx, directory):
    """``_NO_MANIFEST``; the explicit package selection of the directory's
    pyproject; or None when another manifest sits there (a requirements file,
    ``setup.py``/``setup.cfg``, a Pipfile) or the selection is unknown."""
    path = _contained_directory(ctx["repo_root"], directory)
    if path is None:
        return None
    has_pyproject = False
    try:
        with os.scandir(path) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_SERVICE_ROOT_ENTRIES:
                    return None
                name = entry.name
                if name in _OTHER_MANIFEST_NAMES:
                    return None
                if name.startswith("requirements") and name.endswith(".txt"):
                    return None
                if name == "pyproject.toml":
                    has_pyproject = True
    except OSError:
        return None
    if not has_pyproject:
        return _NO_MANIFEST
    return pyproject_package_selection(
        read_project_text_no_symlink(
            ctx["repo_root"],
            directory / "pyproject.toml",
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
        )
    )


def _outside_packaged_sources(ctx, importer):
    """Every Python manifest from the importer's directory up to the root is
    a pyproject naming the packages it ships, and none ships the importer.

    Those manifests declare their distributions' dependencies; a file no
    distribution ships (a benchmark, a maintenance script) has no declared
    dependency scope, so a missing declaration is not a finding there.
    A hallucinated import still is.
    """
    if importer is None:
        return False
    cache = ctx.setdefault("package_selection_cache", {})
    parts = importer.parent.parts
    found = False
    for depth in range(len(parts), -1, -1):
        directory = Path(*parts[:depth])
        if directory not in cache:
            cache[directory] = _directory_package_selection(ctx, directory)
        selection = cache[directory]
        if selection is _NO_MANIFEST:
            continue
        if selection is None:
            return False
        if selection.packages(PurePosixPath(*importer.parts[depth:])):
            return False
        found = True
    return found


def _file_manifest_context(manifest_context, ctx, importer):
    """The manifest context of one file.

    None for test, example and benchmark code (``get_non_library_dir_kind``)
    that no distribution ships, unless an environment definition in scope
    (Pipfile, environment.yml, a setup script, a Dockerfile copying the
    code) installs its dependencies. Other unshipped files, such as a
    root-level ``app.py`` run in the project's environment, keep it.
    """
    if not manifest_context or ctx["environment_deps"] or importer is None:
        return manifest_context
    if get_non_library_dir_kind(importer.as_posix()) is None:
        return manifest_context
    return not _outside_packaged_sources(ctx, importer)


def _normalized_dependency_names(dependencies):
    if isinstance(dependencies, str):
        dependencies = (dependencies,)

    normalized = set()
    for dependency in dependencies or ():
        name = _normalize_name(dependency)
        if name:
            normalized.add(name)
    return frozenset(normalized)


def _split_extra_dependency_scopes(repo_root, extra_declared_deps):
    """Separate root-wide diff declarations from nested manifest scopes."""
    if not extra_declared_deps:
        return frozenset(), {}

    by_directory = getattr(extra_declared_deps, "by_directory", None)
    if not isinstance(by_directory, dict):
        return _normalized_dependency_names(extra_declared_deps), {}

    root = Path(os.path.abspath(repo_root))
    scopes = {}
    for directory_label, dependencies in by_directory.items():
        relative = Path(str(directory_label))
        if relative.is_absolute() or ".." in relative.parts:
            continue
        directory = Path(os.path.abspath(root / relative))
        try:
            directory.relative_to(root)
        except ValueError:
            continue

        names = _normalized_dependency_names(dependencies)
        if names:
            scopes[directory] = scopes.get(directory, frozenset()).union(names)

    return scopes.pop(root, frozenset()), scopes


def _ros_manifest_candidates(repo_root, py_files):
    """Inspect conventional ROS workspace locations and analyzed file parents.

    Keep discovery bounded; a repository cannot make the dependency pass walk
    its entire tree just by adding many package directories.
    """
    candidates = [Path("package.xml")]
    seen = set(candidates)

    def add(relative):
        if relative not in seen and len(candidates) < MAX_ROS_MANIFEST_CANDIDATES:
            seen.add(relative)
            candidates.append(relative)

    for workspace in (Path("ros2"), Path("src"), Path("ros2_ws/src")):
        directory = _contained_directory(repo_root, workspace)
        if directory is None:
            continue
        try:
            children = []
            for index, child in enumerate(directory.iterdir()):
                if index >= MAX_ROS_PACKAGE_DIRECTORIES:
                    break
                children.append(child)
            for child in sorted(children, key=lambda path: path.name):
                if child.name.startswith(".") or not stat.S_ISDIR(
                    child.lstat().st_mode
                ):
                    continue
                manifest = child / "package.xml"
                try:
                    if stat.S_ISREG(manifest.lstat().st_mode):
                        add(workspace / child.name / "package.xml")
                except FileNotFoundError:
                    continue
        except OSError:
            continue

    for file_path in py_files or ():
        if len(candidates) >= MAX_ROS_MANIFEST_CANDIDATES:
            break
        relative = _contained_importer_path(repo_root, file_path)
        if relative is None:
            continue
        for parent in relative.parents:
            if not parent.parts or parent == Path("."):
                break
            add(parent / "package.xml")

    return candidates


def _parse_ros_package_manifest(repo_root, relative):
    text = read_project_text_no_symlink(
        repo_root,
        relative,
        max_bytes=MAX_ROS_MANIFEST_BYTES,
        encoding="utf-8",
    )
    if text is None or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    try:
        package = ET.fromstring(text)
    except (ET.ParseError, RecursionError, ValueError):
        return None
    if package.tag != "package" or package.get("format") not in {"2", "3"}:
        return None
    name = package.findtext("name")
    if not name or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name.strip()):
        return None
    # A package.xml alone could describe ROS 1 or unrelated XML. An ament
    # build dependency/export identifies a ROS 2 package.
    has_ament = any(
        child.tag == "buildtool_depend"
        and (child.text or "").strip().startswith("ament_")
        for child in package
    ) or any(
        child.tag == "export"
        and any(
            item.tag == "build_type" and (item.text or "").strip().startswith("ament_")
            for item in child
        )
        for child in package
    )
    if not has_ament:
        return None
    return frozenset(
        (child.text or "").strip()
        for child in package
        if child.tag in {"depend", "exec_depend"}
        and (child.text or "").strip().isidentifier()
    )


def _collect_ros_package_dependencies(repo_root, py_files):
    manifests = {}
    for relative in _ros_manifest_candidates(repo_root, py_files):
        dependencies = _parse_ros_package_manifest(repo_root, relative)
        if dependencies is not None:
            manifests[relative.parent] = dependencies
    return manifests


def _is_ros_import(mod, ctx, importer):
    manifests = ctx["ros_package_deps"]
    if not manifests or importer is None:
        return False
    package_deps = [
        manifests[parent] for parent in importer.parents if parent in manifests
    ]
    if not package_deps:
        return False
    return any(mod in dependencies for dependencies in package_deps)


def _find_import_line(src, mod):
    if not src:
        return 1

    try:
        lines = src.splitlines()
    except AttributeError:
        return 1

    pattern = r"^\s*(import|from)\s+{}(\.|\s|$)".format(re.escape(mod))

    for idx, ln in enumerate(lines, start=1):
        if re.search(pattern, ln):
            return idx

    return 1


def _load_private_allowlist():
    raw = os.getenv("SKYLOS_PRIVATE_DEPS_ALLOW", "")
    raw = raw.strip()

    allow = set()
    if not raw:
        return allow

    parts = raw.split(",")
    for p in parts:
        p = p.strip()
        if not p:
            continue
        allow.add(_normalize_name(p))

    return allow


def _load_pypi_cache(repo_root, cache_path):
    return load_project_json_cache(repo_root, cache_path)


def _save_pypi_cache(repo_root, cache_path, cache):
    if not save_project_json_cache(repo_root, cache_path, cache):
        logger.debug("Failed to save PyPI cache %s", cache_path)


_PYPI_ALLOWED_HOSTS = frozenset({"pypi.org"})


def _check_pypi_status(package_name, cache):
    normalized = _normalize_name(package_name)

    if normalized in cache:
        return cache[normalized]

    names_to_try = [normalized]
    if package_name:
        names_to_try.append(package_name)
        if "_" in package_name:
            names_to_try.append(package_name.replace("_", "-"))

    for name in names_to_try:
        name = str(name or "").strip()
        if not name:
            continue

        url = f"https://pypi.org/simple/{name}/"
        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "skylos-dep-scanner/1.0")
            with open_registry_url(
                req, allowed_hosts=_PYPI_ALLOWED_HOSTS, timeout=5
            ) as resp:
                status = response_http_status(resp)
                if status == 200:
                    cache[normalized] = "exists"
                    return "exists"
                cache[normalized] = "unknown"
                return "unknown"

        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            cache[normalized] = "unknown"
            return "unknown"

        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            ValueError,
        ):
            cache[normalized] = "unknown"
            return "unknown"

    cache[normalized] = "missing"
    return "missing"


def _is_confident_hallucination_candidate(name):
    if not name:
        return False

    if name.isupper():
        return False

    if len(name) <= 2:
        return False

    return True


def _build_dependency_context(repo_root, py_files=None):
    declared_deps = _collect_declared_deps(repo_root)
    declared_specs, project_names, provider_unknown = _collect_provider_metadata(
        repo_root
    )
    declared_deps.update(declared_specs)
    known_python_files = _known_python_files(
        repo_root, _dependency_context_python_files(repo_root, py_files)
    )
    (
        source_roots,
        marker_required_roots,
        mapped_modules,
        package_directories,
    ) = _configured_python_layout(repo_root)
    conventional_roots = {CONVENTIONAL_PYTHON_SOURCE_ROOT} - source_roots
    secure_file_access = _supports_directory_fd_access()
    secure_source_scan = _supports_directory_fd_access(require_scandir=True)
    local_modules = _collect_local_modules(repo_root) | mapped_modules
    if not secure_file_access:
        local_modules.update(_collect_known_root_modules(known_python_files))
    if secure_source_scan:
        local_modules.update(
            _collect_source_root_modules(
                repo_root,
                source_roots - marker_required_roots,
            )
        )
        local_modules.update(
            _collect_source_root_modules(
                repo_root,
                marker_required_roots,
                require_package_marker=True,
            )
        )
        local_modules.update(
            _collect_source_root_modules(
                repo_root,
                conventional_roots,
                require_package_marker=True,
            )
        )
    else:
        local_modules.update(
            _collect_known_source_root_modules(
                known_python_files,
                source_roots - marker_required_roots,
            )
        )
        local_modules.update(
            _collect_known_source_root_modules(
                known_python_files,
                marker_required_roots,
                require_package_marker=True,
            )
        )
        local_modules.update(
            _collect_known_source_root_modules(
                known_python_files,
                conventional_roots,
                require_package_marker=True,
            )
        )
    return {
        "repo_root": repo_root,
        "known_python_files": known_python_files,
        "source_roots": source_roots - marker_required_roots,
        "package_directories": package_directories,
        "stdlib": _project_stdlib_modules(repo_root),
        "local_modules": local_modules,
        "file_local_cache": {},
        "package_context_cache": {},
        "declared_deps": declared_deps,
        "project_names": project_names,
        "declared_specs": declared_specs,
        "provider_unknown": provider_unknown,
        # Environment files/install commands in scope (per file).
        "environment_deps": frozenset(),
        "ros_package_deps": _collect_ros_package_dependencies(repo_root, py_files),
        "manifest_context": bool(declared_deps)
        or _has_dependency_manifest_context(repo_root),
        "private_allow": _load_private_allowlist(),
        "installed_mapping": installed_module_mapping(
            lambda: _build_installed_module_mapping()
        ),
        "import_to_dist": _load_import_to_dist_mapping(),
        # Repository caches are untrusted input, never absence/provider proof.
        "pypi_cache": {},
        "registry_unreachable": False,
        "registry_failures": 0,
        "registry_deadline": None,
        "registry_lookup_seconds": 0.0,
        "registry_unverified": set(),
        "environment_providers": None,
        "environment_inventories": {},
        "dist_modules": {},
        "dist_lookups": 0,
        "dist_lookups_failed": False,
    }


def _budgeted_pypi_status(name, ctx):
    import time

    normalized = _normalize_name(name)
    cache = ctx["pypi_cache"]
    if normalized in cache:
        return cache[normalized]
    # File analysis can run for minutes between lookups. Charge only the
    # registry calls to their budget and still honor an explicit deadline.
    started = time.monotonic()
    elapsed = ctx.get("registry_lookup_seconds", 0.0)
    deadline = ctx.get("registry_deadline")
    if (
        ctx.get("registry_failures", 0) >= 3
        or elapsed >= 30.0
        or (deadline is not None and started >= deadline)
    ):
        return "unknown"
    status = _check_pypi_status(name, cache)
    ctx["registry_lookup_seconds"] = elapsed + (time.monotonic() - started)
    if status == "unknown":
        ctx["registry_failures"] = ctx.get("registry_failures", 0) + 1
    else:
        ctx["registry_failures"] = 0
    return status


def _tracked_pypi_status(name, ctx, *, subject=None):
    status = _budgeted_pypi_status(name, ctx)
    if status == "unknown":
        ctx["registry_unreachable"] = True
        label = subject or name
        if label:
            ctx.setdefault("registry_unverified", set()).add(str(label))
    return status


# ---------------------------------------------------------------------------
# Which modules the declared distributions provide.
#
# An import name is not a distribution name (django-money ships ``djmoney``),
# so a PyPI 404 for an import name proves nothing by itself. Before an import
# is reported, check what the declared distributions actually ship: installed
# metadata first, then the file list of each distribution's wheel on PyPI.
# A hallucination is only CRITICAL once every declared distribution has a
# complete compatible inventory. Unknown/private providers leave uncertainty.
# ---------------------------------------------------------------------------


def _environment_providers(ctx):
    providers = ctx["environment_providers"]
    if providers is None:
        providers = {}
        for module, dists in ctx["installed_mapping"].items():
            for dist in dists:
                providers.setdefault(dist, set()).add(module)
        ctx["environment_providers"] = providers
    return providers


def _dist_key(dist, ctx):
    return dist, ctx["declared_specs"].get(dist)


def _requirement_is_exact(specifier):
    try:
        constraints = SpecifierSet(specifier)
        pinned = [
            constraint
            for constraint in constraints
            if constraint.operator in ("==", "===") and "*" not in constraint.version
        ]
        return bool(pinned) and constraints.contains(
            Version(pinned[0].version), prereleases=True
        )
    except (TypeError, InvalidSpecifier, InvalidVersion):
        return False


def _installed_record_is_incomplete(directory, dist_info, file_names):
    # Editable RECORDs list loader machinery rather than all source modules.
    # Inspect metadata only; never execute the loader or follow its source URL.
    if any(
        PurePosixPath(name).name.startswith("__editable__")
        or (len(PurePosixPath(name).parts) == 1 and name.endswith(".pth"))
        for name in file_names
    ):
        return True
    direct_url = read_project_text_no_symlink(
        directory,
        dist_info / "direct_url.json",
        max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
        encoding="utf-8",
    )
    if direct_url is None:
        return f"{dist_info.name}/direct_url.json" in file_names
    try:
        metadata = json.loads(direct_url)
    except (ValueError, RecursionError):
        return True
    if not isinstance(metadata, dict):
        return True
    dir_info = metadata.get("dir_info")
    if dir_info is None:
        return False
    if not isinstance(dir_info, dict):
        return True
    editable = dir_info.get("editable", False)
    return editable is not False


def _installed_provider_inventory(dist, ctx):
    key = _dist_key(dist, ctx)
    if key in ctx["environment_inventories"]:
        return ctx["environment_inventories"][key]
    ctx["environment_inventories"][key] = None
    specifier = key[1]
    if specifier is None:
        return None
    project = _project_site_packages(ctx)
    directories = virtual_env_site_packages()
    try:
        directories.extend(site.getsitepackages())
        user_site = site.getusersitepackages()
        if isinstance(user_site, str):
            directories.append(user_site)
    except (AttributeError, OSError):
        pass
    for directory in dict.fromkeys(directories):
        try:
            candidates = Path(directory).glob("*.dist-info")
            for index, dist_info in enumerate(candidates):
                if index >= MAX_PYTHON_LAYOUT_CANDIDATES:
                    break
                distribution_name = dist_info.name.removesuffix(".dist-info").rsplit(
                    "-", 1
                )[0]
                if _normalize_name(distribution_name) != dist:
                    continue
                metadata = read_project_text_no_symlink(
                    directory,
                    dist_info / "METADATA",
                    max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                    encoding="utf-8",
                )
                if metadata is None:
                    continue
                fields = {}
                for line in metadata.splitlines():
                    if not line:
                        break
                    name, separator, value = line.partition(":")
                    if separator and name in ("Name", "Version"):
                        fields[name] = value.strip()
                if _normalize_name(fields.get("Name")) != dist:
                    continue
                try:
                    version = Version(fields.get("Version", ""))
                    if not SpecifierSet(specifier).contains(version, prereleases=True):
                        continue
                except (InvalidVersion, InvalidSpecifier):
                    continue
                record = read_project_text_no_symlink(
                    directory,
                    dist_info / "RECORD",
                    max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                    encoding="utf-8",
                )
                if record is None:
                    continue
                try:
                    file_names = [
                        row[0] for row in csv.reader(io.StringIO(record)) if row
                    ]
                except csv.Error:
                    continue
                inventory = pypi_wheel_modules.module_inventory(file_names)
                inventory["version"] = str(version)
                inventory["record_complete"] = not _installed_record_is_incomplete(
                    directory, dist_info, file_names
                )
                inventory["project_environment"] = directory in project
                inventory["complete_for_requirement"] = (
                    _requirement_is_exact(specifier) and inventory["record_complete"]
                )
                ctx["environment_inventories"][key] = inventory
                return inventory
        except OSError:
            continue
    return None


def _project_site_packages(ctx):
    """Site-packages of the project's own environment: the activated
    virtualenv, or the running interpreter's when it lives in the repository."""
    directories = set(virtual_env_site_packages())
    try:
        prefix = Path(sys.prefix).resolve()
        if prefix != Path(sys.base_prefix).resolve() and prefix.is_relative_to(
            Path(ctx["repo_root"]).resolve()
        ):
            directories.update(site.getsitepackages())
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    return directories


def _environment_lacks_module(mod, unchecked, ctx):
    """The project's environment cannot import ``mod``: no installed
    distribution provides it, and every declared distribution not yet ruled
    out is installed there, at a version its declaration allows, with a
    complete file list that does not ship it."""
    if ctx["installed_mapping"].get(mod):
        return False
    for dist in unchecked:
        inventory = _installed_provider_inventory(dist, ctx)
        if (
            inventory is None
            or inventory.get("record_complete") is not True
            or inventory.get("project_environment") is not True
        ):
            return False
    return True


def _verified_provider_inventory(dist, ctx):
    installed = _installed_provider_inventory(dist, ctx)
    if installed is not None and installed.get("complete_for_requirement") is True:
        return installed
    wheel = ctx["dist_modules"].get(_dist_key(dist, ctx))
    if not isinstance(wheel, dict) or "module_paths" not in wheel:
        return installed
    if installed is None:
        return wheel

    # Positive wheel evidence can supplement a partial installed inventory.
    # It cannot establish absence in an editable checkout, which may differ
    # from the published wheel even when both report the same version.
    inventory = dict(wheel)
    inventory["complete_for_requirement"] = False
    installed_version, wheel_version = installed.get("version"), wheel.get("version")
    installed_paths = set(installed["module_paths"])
    if installed_version and wheel_version:
        try:
            same_version = Version(installed_version) == Version(wheel_version)
        except (TypeError, InvalidVersion):
            same_version = False
        if not same_version:
            # A different release must independently cover the installed
            # paths and their shapes, including concrete from-import bases.
            # Never combine disjoint releases or invalidate earlier checks.
            for field in (
                "module_paths",
                "concrete_module_paths",
                "plain_module_paths",
                "package_paths",
            ):
                provider_paths = {
                    path
                    for path in installed.get(field, ())
                    if not path.split(".", 1)[0].startswith("__editable__")
                }
                if not provider_paths <= set(wheel.get(field, ())):
                    return installed

    installed_plain = set(installed.get("plain_module_paths", ()))
    installed_packages = set(installed.get("package_paths", ()))
    installed_parents = {
        ".".join(path.split(".")[:index])
        for path in installed_paths
        for index in range(1, len(path.split(".")))
    }
    blocked = {
        path
        for path in wheel["module_paths"]
        if any(
            ".".join(path.split(".")[:index]) in installed_plain
            for index in range(1, len(path.split(".")))
        )
    }
    # A published wheel may differ from an editable checkout. Supplement its
    # paths without replacing the module/package layout actually installed.
    conflicting_plain = set(wheel.get("plain_module_paths", ())) & (
        installed_packages | installed_parents
    )
    for field, excluded in (
        ("module_paths", blocked),
        ("concrete_module_paths", blocked | conflicting_plain | installed_plain),
        ("plain_module_paths", blocked | conflicting_plain),
        ("package_paths", blocked | installed_plain),
    ):
        inventory[field] = sorted(
            set(installed.get(field, ())) | (set(wheel.get(field, ())) - excluded)
        )
    inventory["modules"] = sorted(
        {path.split(".", 1)[0] for path in inventory["module_paths"]}
    )
    namespace_paths = set(inventory["module_paths"]) - set(
        inventory["concrete_module_paths"]
    )
    inventory["namespace_paths"] = sorted(namespace_paths)
    inventory["namespace_roots"] = sorted(
        path for path in namespace_paths if "." not in path
    )
    return inventory


def _provider_absence_proved(dist, ctx):
    inventory = _verified_provider_inventory(dist, ctx)
    return inventory is not None and inventory.get("complete_for_requirement") is True


def _known_provider_paths(ctx):
    paths, concrete, plain, packages = set(), set(), set(), set()
    for dist in set(ctx["declared_deps"]) - ctx["project_names"]:
        specifier = ctx["declared_specs"].get(dist)
        # Root metadata is positive evidence for a bare root import only.
        # It neither proves a pinned version nor completeness/namespace paths.
        if specifier == "":
            paths.update(_environment_providers(ctx).get(dist, ()))
        inventory = _verified_provider_inventory(dist, ctx)
        if inventory is not None:
            paths.update(inventory["module_paths"])
            concrete.update(inventory.get("concrete_module_paths", ()))
            plain.update(inventory.get("plain_module_paths", ()))
            packages.update(inventory.get("package_paths", ()))
    return paths, concrete, plain, packages


def _paths_covered(mod, required_paths, from_imports, ctx):
    paths, concrete, plain, _packages = _known_provider_paths(ctx)
    for path in set(required_paths or (mod,)) | {base for base, _names in from_imports}:
        if any(
            ".".join(path.split(".")[:index]) in plain
            for index in range(1, len(path.split(".")))
        ):
            return False
    if not set(required_paths or (mod,)) <= paths:
        return False
    for base, names in from_imports:
        if base not in paths:
            return False
        if base not in concrete and any(
            name != "*" and f"{base}.{name}" not in paths for name in names
        ):
            return False
    return True


def _fetch_dist_modules(dist, *, specifier=""):
    try:
        return pypi_wheel_modules.fetch_distribution_modules(dist, specifier=specifier)
    except pypi_wheel_modules.LookupUnavailable as exc:
        logger.debug("Could not read the modules of %s from PyPI: %s", dist, exc)
        return None


def _lookup_dist_modules(dists, ctx):
    """Read bounded per-analysis inventories; never trust repository caches."""
    if ctx["dist_lookups_failed"]:
        return
    pending = [
        _dist_key(dist, ctx)
        for dist in dists
        if _dist_key(dist, ctx) not in ctx["dist_modules"]
        and ctx["declared_specs"].get(dist) is not None
    ]
    pending = pending[: max(0, MAX_DIST_MODULE_LOOKUPS - ctx["dist_lookups"])]
    if not pending:
        return
    workers = min(len(pending), DIST_MODULE_LOOKUP_WORKERS)

    def fetch(key):
        dist, specifier = key
        return _fetch_dist_modules(dist, specifier=specifier)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, len(pending), workers):
            batch = pending[offset : offset + workers]
            ctx["dist_lookups"] += len(batch)
            results = list(pool.map(fetch, batch))
            for key, result in zip(batch, results):
                if result is None:
                    ctx["dist_lookups_failed"] = True
                ctx["dist_modules"][key] = result
            if ctx["dist_lookups_failed"]:
                break


def _name_tokens(name):
    return [token for token in re.split(r"[^a-z0-9]+", name.lower()) if token]


def _name_affinity(module, dist):
    """How strongly the names suggest ``dist`` ships ``module``.

    Only orders and narrows the lookups; whether a distribution provides the
    module is always decided by its real file list.
    """
    module_tokens = _name_tokens(module)
    dist_tokens = _name_tokens(dist)
    if module_tokens and set(module_tokens) <= set(dist_tokens):
        return 2
    module_compact = "".join(module_tokens)
    dist_compact = "".join(dist_tokens)
    for token in dist_tokens:
        if len(token) >= MIN_NAME_AFFINITY_TOKEN and token in module_compact:
            return 1
    for token in module_tokens:
        if len(token) >= MIN_NAME_AFFINITY_TOKEN and token in dist_compact:
            return 1
    return 0


def _declared_provider(mod, ctx, *, exhaustive, required_paths=(), from_imports=()):
    """Return coverage plus every distribution whose inventory is unknown."""
    if _paths_covered(mod, required_paths, from_imports, ctx):
        return True, []
    candidates = sorted(set(ctx["declared_deps"]) - ctx["project_names"])
    unknown = [dist for dist in candidates if not _provider_absence_proved(dist, ctx)]
    likely = sorted(
        (dist for dist in unknown if _name_affinity(mod, dist)),
        key=lambda dist: (-_name_affinity(mod, dist), dist),
    )
    rounds = [likely]
    if exhaustive:
        rounds.append([dist for dist in unknown if dist not in likely])
    for batch in rounds:
        _lookup_dist_modules(batch, ctx)
        if _paths_covered(mod, required_paths, from_imports, ctx):
            return True, []
    unchecked = [dist for dist in unknown if not _provider_absence_proved(dist, ctx)]
    return False, unchecked


def _check_declared_providers(
    mod, template, ctx, *, required_paths=(), from_imports=()
):
    hallucination = template["rule_id"] == RULE_ID_HALLUCINATION
    covered, unchecked = _declared_provider(
        mod,
        ctx,
        exhaustive=hallucination,
        required_paths=required_paths,
        from_imports=from_imports,
    )
    if covered:
        return None
    _paths, _concrete, plain, packages = _known_provider_paths(ctx)
    ambiguous = plain & packages
    if any(
        path == prefix or path.startswith(prefix + ".")
        for prefix in ambiguous
        for path in set(required_paths or (mod,))
        | {base for base, _names in from_imports}
    ):
        _record_unverified(ctx, mod, "overlapping_provider_paths")
        return None
    if unchecked and ctx["dist_lookups_failed"]:
        ctx["registry_unreachable"] = True
        ctx.setdefault("registry_unverified", set()).add(mod)
    # Distribution naming, partial installed metadata and source-only/private
    # declarations cannot disprove an arbitrary module alias. Uncertainty is
    # not a finding: report only when no declared distribution is even
    # plausibly related to the import (by name or by known mapping).
    if ctx["provider_unknown"] or _declared_site_path_loader(unchecked, ctx):
        _record_unverified(ctx, mod, "open_ended_declarations")
        return None
    if unchecked:
        if hallucination and _environment_lacks_module(mod, unchecked, ctx):
            return template
        # Installed metadata naming a different, undeclared distribution is
        # positive evidence; a similar declared name is only a guess.
        required = set(required_paths or (mod,)) | {
            base for base, _names in from_imports
        }
        if _declared_inventory_overlaps(required, ctx):
            # A declared distribution ships this path or a concrete parent of
            # it; only the exact module is unproven.
            _record_unverified(ctx, mod, "related_provider_paths")
            return None
        if not _installed_from_undeclared(mod, ctx) and any(
            _name_affinity(mod, dist) for dist in unchecked
        ):
            _record_unverified(ctx, mod, "unchecked_related_distributions")
            return None
        if hallucination:
            return _possible_hallucination_template(mod, unchecked)
    return template


def _declared_inventory_overlaps(required, ctx):
    """Known declared paths equal, contain, or concretely enclose an import.

    A shared namespace root (``sphinxcontrib``) alone is not overlap.
    """
    paths, concrete, _plain, _packages = _known_provider_paths(ctx)
    for wanted in required:
        for path in paths:
            if path == wanted or path.startswith(wanted + "."):
                return True
            if wanted.startswith(path + ".") and path in concrete:
                return True
    return False


def _declared_site_path_loader(dists, ctx):
    """A declared wheel ships a ``.pth`` loader that may expose any module."""
    for dist in dists:
        inventory = ctx["dist_modules"].get(_dist_key(dist, ctx))
        if isinstance(inventory, dict) and inventory.get("site_path_loader"):
            return True
    return False


def _installed_from_undeclared(mod, ctx):
    providers = ctx["installed_mapping"].get(mod)
    return bool(providers) and not (set(providers) & set(ctx["declared_deps"]))


def _record_unverified(ctx, mod, reason):
    """Remember an import that could not be verified; never a finding."""
    ctx.setdefault("unverified_imports", {}).setdefault(mod, reason)


def _namespace_distribution(mod, submodules, ctx):
    """A PyPI project that ships ``mod.<sub>`` as a namespace package.

    PEP 420 namespace packages are published per portion, e.g.
    ``sphinxcontrib.serializinghtml`` as sphinxcontrib-serializinghtml, so
    the namespace root itself is usually not a PyPI project.
    """
    for sub in sorted(submodules)[:MAX_NAMESPACE_PROBES]:
        dist = f"{mod}-{sub}"
        if _tracked_pypi_status(dist, ctx) == "exists":
            return dist
    return None


def _imported_submodules(src, mod):
    return _index_imported_submodules(src).get(mod, frozenset())


def _index_imported_submodules(src, statement_lines=None):
    """Keep regex candidate semantics, including source that cannot be parsed.

    For parsed source, ``statement_lines`` keeps only matches on real import
    statements, so import text inside strings and docstrings is not an import.
    """
    submodules = {}
    line_starts = None
    if statement_lines is not None:
        line_starts = [
            0,
            *(match.end() for match in _LINE_BREAK_RE.finditer(src or "")),
        ]
    for pattern in (IMPORT_RE, FROM_RE):
        for match in pattern.finditer(src or ""):
            if (
                line_starts is not None
                and bisect.bisect_right(line_starts, match.start(1))
                not in statement_lines
            ):
                continue
            root, _, rest = match.group(1).partition(".")
            portions = submodules.setdefault(root, set())
            if rest:
                portions.add(rest.split(".")[0])
    return {root: frozenset(portions) for root, portions in submodules.items()}


def _import_module_requirements(src, mod):
    """Paths imports require, without guessing whether imported names are classes."""
    tree = _parse_import_source(src)
    if tree is None:
        return frozenset({mod}), ()
    nodes = tuple(ast.walk(tree))
    optional_paths = frozenset()
    if src and "except" in src:
        optional_paths = _optional_import_paths_from_nodes(nodes)
    return _requirements_by_root(nodes, optional_paths).get(mod, (frozenset({mod}), ()))


def _requirements_by_root(nodes, optional_paths):
    paths = {}
    from_imports = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in optional_paths:
                    root = alias.name.split(".")[0]
                    paths.setdefault(root, set()).add(alias.name)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            if node.module not in optional_paths:
                root = node.module.split(".")[0]
                paths.setdefault(root, set()).add(node.module)
                from_imports.setdefault(root, []).append(
                    (node.module, tuple(alias.name for alias in node.names))
                )
    return {
        root: (frozenset(required), tuple(from_imports.get(root, ())))
        for root, required in paths.items()
    }


class _SourceImportAnalysis:
    """Import facts for one source snapshot; no source or AST is retained."""

    def __init__(self, src, *, submodules=None, native_ast=False):
        nodes = ()
        tree = _parse_import_source(src)
        statement_lines = None
        source_lines = (src or "").splitlines()
        self.type_checking_only = frozenset()
        self.type_checking_sources = frozenset()
        embedded_lines = {}
        if tree is not None:
            nodes = tuple(ast.walk(tree))
            statement_lines = _import_statement_lines(nodes)
            submodules = _index_imported_submodules(src, statement_lines)
            source_lines = _LINE_BREAK_RE.split(src or "")
            self.type_checking_only = _type_checking_only_roots(nodes)
            self.type_checking_sources = frozenset(
                node.module
                for node in nodes
                if isinstance(node, ast.ImportFrom)
                and not node.level
                and node.module in TYPE_CHECKING_MODULES
            ) | frozenset(
                alias.name
                for node in nodes
                if isinstance(node, ast.Import)
                for alias in node.names
                if alias.name in TYPE_CHECKING_MODULES
            )
            embedded, embedded_lines, embedded_nodes = _literal_exec_imports(
                tree, nodes, native_ast=native_ast
            )
            for mod, portions in embedded.items():
                submodules[mod] = submodules.get(mod, frozenset()) | portions
            self.type_checking_only -= embedded.keys()
            nodes += embedded_nodes
        elif submodules is None:
            submodules = _index_imported_submodules(src)
        self.submodules = submodules
        self.modules = frozenset(self.submodules)
        self.lines = {}
        for line_no, line in enumerate(source_lines, start=1):
            if statement_lines is not None and line_no not in statement_lines:
                continue
            match = _IMPORT_LINE_RE.match(line)
            if match:
                self.lines.setdefault(match.group(1), line_no)
        for mod, line_no in embedded_lines.items():
            self.lines[mod] = min(self.lines.get(mod, line_no), line_no)
        optional_paths = frozenset()
        uncertain_paths = frozenset()
        if src and "except" in src:
            optional_paths = _optional_import_paths_from_nodes(nodes)
            uncertain_paths = _optional_import_paths_from_nodes(
                nodes, allow_uncertain=True
            )
        self.optional_imports = _optional_roots_from_nodes(nodes, optional_paths)
        self.uncertain_imports = (
            _optional_roots_from_nodes(nodes, uncertain_paths) - self.optional_imports
        )
        self._requirements = _requirements_by_root(nodes, optional_paths)
        self.ros_node_lifecycle = (
            "rclpy" in self._requirements and _has_ros_node_lifecycle(nodes)
        )
        self.ros_launch_description = (
            tree is not None
            and "launch" in self._requirements
            and _has_ros_launch_description(tree, nodes)
        )

    def requirements(self, mod):
        return self._requirements.get(mod, (frozenset({mod}), ()))


def _unshadowed_ros_binding(nodes, module, member=None):
    binding = member or module
    found = False
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) != binding:
                    continue
                expected = (
                    isinstance(node, ast.Import) and alias.name == module
                    if member is None
                    else isinstance(node, ast.ImportFrom)
                    and not node.level
                    and node.module == module
                    and alias.name == member
                )
                if not expected:
                    return False
                found = True
    return found and binding not in _source_bound_names(
        node for node in nodes if not isinstance(node, (ast.Import, ast.ImportFrom))
    )


def _has_ros_node_lifecycle(nodes):
    if not _unshadowed_ros_binding(nodes, "rclpy"):
        return False
    methods = {
        node.func.attr
        for node in nodes
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "rclpy"
    }
    return {"init", "shutdown"} <= methods


def _has_ros_launch_description(tree, nodes):
    factories = [
        statement
        for statement in tree.body
        if isinstance(statement, ast.FunctionDef)
        and statement.name == "generate_launch_description"
    ]
    if len(factories) != 1 or not _unshadowed_ros_binding(
        nodes, "launch", "LaunchDescription"
    ):
        return False
    factory = factories[0]
    last_statement = factory.body[-1]
    return (
        not factory.decorator_list
        and not any(
            (
                factory.args.posonlyargs,
                factory.args.args,
                factory.args.kwonlyargs,
                factory.args.vararg,
                factory.args.kwarg,
            )
        )
        and isinstance(last_statement, ast.Return)
        and isinstance(last_statement.value, ast.Call)
        and isinstance(last_statement.value.func, ast.Name)
        and last_statement.value.func.id == "LaunchDescription"
    )


def _external_ros_import_paths(analysis, ctx, importer):
    """Recognize ROS entrypoints without claiming the host provides their imports."""
    if importer is None or ctx["ros_package_deps"]:
        return frozenset()

    required_ros = (
        analysis._requirements.keys() & ROS_PYTHON_IMPORT_ROOTS
    ) - analysis.type_checking_only
    node_source = (
        analysis.ros_node_lifecycle and "rclpy" in required_ros and len(required_ros) > 1
    )
    launch_source = (
        analysis.ros_launch_description
        and importer.name.endswith(".launch.py")
        and "launch" not in analysis.type_checking_only
        and bool(required_ros & {"ament_index_python", "launch_ros"})
    )
    if not (node_source or launch_source) or any(
        _context_has_regular_file(ctx, parent / "package.xml")
        for parent in importer.parents
    ):
        return frozenset()

    roots = required_ros | {"launch"} if launch_source else required_ros
    return frozenset(path for root in roots for path in analysis.requirements(root)[0])


def _source_bound_names(nodes):
    names = set()
    for node in nodes:
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            names.add(node.id)
        elif isinstance(node, _NAMED_BINDING_NODES) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _has_namespace_effects(nodes, *, allow_exec=False):
    names = {
        "eval",
        "globals",
        "locals",
        "vars",
        "__builtins__",
        "setattr",
        "delattr",
        "getattr",
        "__import__",
    }
    protocols = {"__getattribute__", "__getattr__", "__setattr__", "__delattr__"}
    sys_aliases = {
        alias.asname or alias.name
        for node in nodes
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name == "sys"
    }
    if not allow_exec:
        names.add("exec")
    return any(
        (isinstance(node, ast.Name) and node.id in names)
        or (
            isinstance(node, ast.Attribute)
            and (
                node.attr
                in {"__dict__", "__globals__", "__builtins__", *names, *protocols}
                or (
                    node.attr == "modules"
                    and isinstance(node.value, ast.Name)
                    and node.value.id in sys_aliases
                )
                or (node.attr == "TYPE_CHECKING" and not isinstance(node.ctx, ast.Load))
            )
        )
        or (
            isinstance(node, ast.ImportFrom)
            and any(alias.name == "*" for alias in node.names)
        )
        or (
            isinstance(node, ast.Import)
            and any(alias.name == "builtins" for alias in node.names)
        )
        or (isinstance(node, ast.ImportFrom) and node.module == "builtins")
        or (
            isinstance(node, ast.ImportFrom)
            and node.module == "sys"
            and any(alias.name == "modules" for alias in node.names)
        )
        for node in nodes
    )


def _literal_exec_imports(tree, nodes, *, depth=0, native_ast=False, budget=None):
    """Import facts from bounded, source-owned literal code passed to builtin exec.

    Bare unshadowed exec/compile, literal concatenation and single source-level
    string bindings are supported. No fixture code or compiler is executed.
    """
    submodules = {}
    lines = {}
    imported_nodes = []
    if depth >= 4:
        return submodules, lines, ()
    if not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "exec"
        and node.args
        for node in nodes
    ):
        return submodules, lines, ()
    if budget is None:
        budget = {"steps": 0, "parses": 0, "bytes": 0, "nodes": 0}
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)

    def owner(node):
        child = node
        parent = parents.get(id(child))
        while parent is not None:
            if isinstance(parent, scopes):
                body = parent.body
                if child is body or (isinstance(body, list) and child in body):
                    return parent
            child = parent
            parent = parents.get(id(child))
        return tree

    bound = {}
    globals_by_scope = {}
    nonlocals_by_scope = {}
    for node in nodes:
        if isinstance(node, ast.Global):
            globals_by_scope.setdefault(owner(node), set()).update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals_by_scope.setdefault(owner(node), set()).update(node.names)
    for node in nodes:
        scope = owner(node)
        names = _source_bound_names((node,))
        if isinstance(node, ast.arg):
            current = parents.get(id(node))
            while current is not None and not isinstance(current, scopes):
                current = parents.get(id(current))
            if current is not None:
                scope = current
        for name in names:
            target = scope
            if name in globals_by_scope.get(scope, ()):
                target = tree
            bucket = bound.setdefault(target, {})
            bucket[name] = bucket.get(name, 0) + 1
    uncertain_names = set()
    for scope, names in nonlocals_by_scope.items():
        for name in names:
            target = owner(scope)
            while target is not tree:
                if (
                    not isinstance(target, ast.ClassDef)
                    and name in bound.get(target, {})
                    and name not in nonlocals_by_scope.get(target, ())
                ):
                    break
                target = owner(target)
            count = bound.get(scope, {}).pop(name, 0)
            if target is tree:
                uncertain_names.add(name)
            else:
                bound[target][name] += count

    def binding_scope(name, scope):
        first = True
        while scope is not None:
            if name in globals_by_scope.get(scope, ()):
                scope = tree
            if (first or not isinstance(scope, ast.ClassDef)) and name in bound.get(
                scope, {}
            ):
                return scope
            first = False
            scope = None if scope is tree else owner(scope)
        return None

    assignments = {}
    for node in nodes:
        scope = owner(node)
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if (
                isinstance(target, ast.Name)
                and target.id not in uncertain_names
                and bound.get(scope, {}).get(target.id) == 1
                and parents.get(id(node)) is scope
            ):
                assignments[scope, target.id] = node.value
    ast_modules = set()
    ast_flags = set()
    if native_ast:
        for node in nodes:
            scope = owner(node)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.asname or alias.name
                    if alias.name == "ast" and bound.get(scope, {}).get(name) == 1:
                        ast_modules.add((scope, name))
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module == "ast"
                and not node.level
            ):
                for alias in node.names:
                    name = alias.asname or alias.name
                    if (
                        alias.name == "PyCF_ONLY_AST"
                        and bound.get(scope, {}).get(name) == 1
                    ):
                        ast_flags.add((scope, name))
    unsafe_ast = (
        _has_namespace_effects(nodes, allow_exec=True)
        or sum(isinstance(node, ast.Name) and node.id == "exec" for node in nodes) > 1
    )
    for node in nodes:
        if not isinstance(node, ast.Name):
            continue
        key = (binding_scope(node.id, owner(node)), node.id)
        if key in ast_modules:
            parent = parents.get(id(node))
            if not (
                isinstance(parent, ast.Attribute)
                and parent.value is node
                and isinstance(parent.ctx, ast.Load)
                and not parent.attr.startswith("__")
            ):
                unsafe_ast = True

    def integer_flags(node, scope):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left = integer_flags(node.left, scope)
            right = integer_flags(node.right, scope)
            if left is not None and right is not None:
                return left | right
            return None
        if unsafe_ast:
            return None
        if isinstance(node, ast.Name):
            if (binding_scope(node.id, scope), node.id) in ast_flags:
                return 1024
            return None
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "PyCF_ONLY_AST"
            and isinstance(node.value, ast.Name)
            and (binding_scope(node.value.id, scope), node.value.id) in ast_modules
        ):
            return 1024
        return None

    cache = {}

    def literal(node, call_line, scope, resolving=frozenset(), level=0):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if len(node.value) <= 256_000:
                return node.value, node
            return None
        if isinstance(node, ast.Name):
            target = binding_scope(node.id, scope)
            value = assignments.get((target, node.id))
            if (
                value is not None
                and value.lineno < call_line
                and (target, node.id) in cache
            ):
                return cache[target, node.id]
        budget["steps"] += 1
        if budget["steps"] > 512 or level > 32:
            return None
        if isinstance(node, ast.Name) and node.id not in resolving:
            target = binding_scope(node.id, scope)
            value = assignments.get((target, node.id))
            if value is not None and value.lineno < call_line:
                key = (target, node.id)
                if key not in cache:
                    cache[key] = literal(
                        value, value.lineno, target, resolving | {node.id}, level + 1
                    )
                return cache[key]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = literal(node.left, call_line, scope, resolving, level + 1)
            right = literal(node.right, call_line, scope, resolving, level + 1)
            if left is not None and right is not None:
                if len(left[0]) + len(right[0]) <= 256_000:
                    return left[0] + right[0], node
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "compile"
            and binding_scope("compile", scope) is None
        ):
            fields = ("source", "filename", "mode", "flags", "dont_inherit", "optimize")
            if len(node.args) > len(fields) or any(
                isinstance(arg, ast.Starred) for arg in node.args
            ):
                return None
            arguments = dict(zip(fields, node.args))
            for keyword in node.keywords:
                if keyword.arg is None or keyword.arg in arguments:
                    return None
                arguments[keyword.arg] = keyword.value
            mode = arguments.get("mode")
            if not (
                "source" in arguments
                and "filename" in arguments
                and isinstance(mode, ast.Constant)
                and mode.value in {"exec", "single"}
            ):
                return None
            flags = integer_flags(arguments.get("flags"), scope)
            if flags is not None and flags & 1024:
                return None
            return literal(arguments["source"], call_line, scope, resolving, level + 1)
        return None

    seen = set()
    for node in nodes:
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "exec"
            and node.args
            and binding_scope("exec", owner(node)) is None
        ):
            continue
        value = literal(node.args[0], node.lineno, owner(node))
        if value is None:
            continue
        source, origin = value
        if len(source) > MAX_DEPENDENCY_MANIFEST_BYTES:
            continue
        identity = source, origin.lineno, origin.end_lineno
        if identity in seen:
            continue
        seen.add(identity)
        embedded_tree = None
        if (
            budget["parses"] < 32
            and budget["bytes"] + len(source) <= 1_000_000
            and budget["nodes"] < 100_000
        ):
            budget["parses"] += 1
            budget["bytes"] += len(source)
            embedded_tree = _parse_import_source(source)
        embedded_nodes = ()
        statement_lines = None
        if embedded_tree is not None:
            embedded_nodes = tuple(ast.walk(embedded_tree))
            if budget["nodes"] + len(embedded_nodes) > 100_000:
                embedded_tree = None
                embedded_nodes = ()
            else:
                budget["nodes"] += len(embedded_nodes)
                statement_lines = _import_statement_lines(embedded_nodes)
        embedded = _index_imported_submodules(source, statement_lines)
        source_lines = _LINE_BREAK_RE.split(source)
        for mod, portions in embedded.items():
            submodules[mod] = submodules.get(mod, frozenset()) | portions
        for line_no, text in enumerate(source_lines, 1):
            if statement_lines is not None and line_no not in statement_lines:
                continue
            match = _IMPORT_LINE_RE.match(text)
            if match:
                physical = min(origin.lineno + line_no - 1, origin.end_lineno)
                lines.setdefault(match.group(1), physical)
        if embedded_tree is not None:
            nested, nested_lines, nested_nodes = _literal_exec_imports(
                embedded_tree, embedded_nodes, depth=depth + 1, budget=budget
            )
            for mod, portions in nested.items():
                submodules[mod] = submodules.get(mod, frozenset()) | portions
            for mod, line_no in nested_lines.items():
                physical = min(origin.lineno + line_no - 1, origin.end_lineno)
                lines.setdefault(mod, physical)
            embedded_nodes += nested_nodes
            for child in embedded_nodes:
                if hasattr(child, "lineno"):
                    child.lineno = min(
                        origin.lineno + child.lineno - 1, origin.end_lineno
                    )
                if hasattr(child, "end_lineno") and child.end_lineno is not None:
                    child.end_lineno = min(
                        origin.lineno + child.end_lineno - 1, origin.end_lineno
                    )
            imported_nodes.extend(embedded_nodes)
    return submodules, lines, tuple(imported_nodes)


def _import_statement_lines(nodes):
    lines = set()
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return frozenset(lines)


def _import_node_roots(node):
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom) and not node.level and node.module:
        return [node.module.split(".")[0]]
    return []


def _type_checking_guards(nodes):
    """Names proven to be ``typing.TYPE_CHECKING`` and modules proven to be ``typing``.

    Every binding of the name in the file must be that import; any other
    binding (assignment, parameter, definition, other import) disproves it.
    """
    if _has_namespace_effects(nodes):
        return set(), set()
    flag_imports = {}
    module_imports = {}
    other = set()
    for node in nodes:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound = alias.asname or alias.name
                if (
                    not node.level
                    and node.module in TYPE_CHECKING_MODULES
                    and alias.name == "TYPE_CHECKING"
                ):
                    flag_imports[bound] = node.module
                else:
                    other.add(bound)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    bound = alias.asname
                    if alias.name in TYPE_CHECKING_MODULES:
                        module_imports[bound] = alias.name
                    else:
                        other.add(bound)
                else:
                    bound = alias.name.split(".")[0]
                    if alias.name in TYPE_CHECKING_MODULES:
                        module_imports[bound] = alias.name
                    else:
                        other.add(bound)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            other.add(node.id)
        elif isinstance(node, _NAMED_BINDING_NODES) and node.name:
            other.add(node.name)
        elif isinstance(node, ast.arg):
            other.add(node.arg)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            other.add(node.rest)
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    unsafe_modules = set()
    for node in nodes:
        if not isinstance(node, ast.Name) or node.id not in module_imports:
            continue
        parent = parents.get(id(node))
        if not (
            isinstance(parent, ast.Attribute)
            and parent.value is node
            and isinstance(parent.ctx, ast.Load)
            and not parent.attr.startswith("__")
        ):
            unsafe_modules.add(module_imports[node.id])
    return (
        {
            name
            for name, provider in flag_imports.items()
            if provider not in unsafe_modules
        }
        - other,
        {
            name
            for name, provider in module_imports.items()
            if provider not in unsafe_modules
        }
        - other,
    )


def _type_checking_only_roots(nodes):
    """Import roots that appear only inside ``if TYPE_CHECKING:`` bodies."""
    flags, modules = _type_checking_guards(nodes)
    if not flags and not modules:
        return frozenset()
    guarded = set()
    for node in nodes:
        if not isinstance(node, ast.If):
            continue
        test = node.test
        proven = (isinstance(test, ast.Name) and test.id in flags) or (
            isinstance(test, ast.Attribute)
            and test.attr == "TYPE_CHECKING"
            and isinstance(test.value, ast.Name)
            and test.value.id in modules
        )
        if not proven:
            continue
        for statement in node.body:
            for child in ast.walk(statement):
                if isinstance(child, (ast.Import, ast.ImportFrom)):
                    guarded.add(id(child))
    guarded_roots = set()
    runtime_roots = set()
    for node in nodes:
        roots = _import_node_roots(node)
        if id(node) in guarded:
            guarded_roots.update(roots)
        else:
            runtime_roots.update(roots)
    return frozenset(guarded_roots - runtime_roots)


def _type_checking_only_undeclared(
    template, mod, analysis, ctx, importer, *, direct_script=False
):
    """A real package imported only for type checking needs no runtime declaration.

    A package that does not exist (SKY-D222) is still reported: installing the
    name to satisfy a type checker would run whoever registers it.
    """
    if (
        template["rule_id"] != RULE_ID_UNDECLARED
        or mod not in analysis.type_checking_only
    ):
        return False
    return all(
        _native_module_origin(provider, ctx, importer, direct_script=direct_script)
        for provider in analysis.type_checking_sources
    )


def _native_module_origin(provider, ctx, importer, *, direct_script=False):
    return provider not in ctx["local_modules"] and not _is_file_local_import(
        provider, ctx, importer, direct_script=direct_script
    )


def _undeclared_template(mod, message):
    return {
        "rule_id": RULE_ID_UNDECLARED,
        "severity": SEV_MEDIUM,
        "message": message,
        "col": 0,
        "symbol": mod,
    }


def _possible_hallucination_template(mod, unchecked):
    noun = "distribution" if len(unchecked) == 1 else "distributions"
    return _undeclared_template(
        mod,
        (
            f"Possible hallucinated import '{mod}'. No PyPI project has this "
            f"name, and no declared dependency is known to provide it "
            f"({len(unchecked)} declared {noun} could not be inspected)."
        ),
    )


def _hallucinated_template(mod):
    return {
        "rule_id": RULE_ID_HALLUCINATION,
        "severity": SEV_CRITICAL,
        "message": (
            f"Hallucinated dependency '{mod}'. Package does not exist on PyPI."
        ),
        "col": 0,
        "symbol": mod,
        "category": "ai_defect",
        "defect_type": "dependency_hallucination",
        "vibe_category": "dependency_hallucination",
        "ai_likelihood": "high",
    }


def _classify_import(
    mod,
    ctx,
    file_path=None,
    *,
    diff_path=False,
    direct_script=False,
    local_fallbacks=frozenset(),
    submodules=frozenset(),
    optional_imports=frozenset(),
    uncertain_imports=frozenset(),
    required_paths=(),
    from_imports=(),
    ros_runtime_paths=frozenset(),
):
    """Return a finding template (without file/line) for an import root, or None."""
    if (
        mod
        and mod not in ctx["stdlib"]
        and _paths_covered(mod, required_paths, from_imports, ctx)
    ):
        return None
    if mod and _declared_by_name_mapping(mod, required_paths, from_imports, ctx):
        return None
    if direct_script and _executable_script_sibling(
        mod, ctx, file_path, required_paths, diff_path=diff_path
    ):
        return None
    root_only = set(required_paths or (mod,)) <= {mod} and not from_imports
    template = _classify_import_names(
        mod,
        ctx,
        file_path,
        diff_path=diff_path,
        direct_script=direct_script,
        local_fallbacks=local_fallbacks,
        submodules=submodules,
        required_paths=required_paths,
        from_imports=from_imports,
        root_only=root_only,
        external_ros_import=ros_runtime_paths.issuperset(required_paths or (mod,)),
        optional_imports=optional_imports,
        uncertain_imports=uncertain_imports,
    )
    if template is None:
        return None
    if template["rule_id"] == RULE_ID_HALLUCINATION and mod in optional_imports:
        return None
    if mod in uncertain_imports:
        # ImportError is handled, but the fallback cannot be proven safe.
        _record_unverified(ctx, mod, "guarded_import_fallback_unproven")
        return None
    if template["rule_id"] == RULE_ID_UNDECLARED:
        if _package_known_to_exist(mod, ctx):
            if _environment_provides(mod, required_paths, from_imports, ctx):
                return None
            importer = None
            if file_path is not None:
                importer = _contained_importer_path(
                    ctx["repo_root"], file_path, diff_path=diff_path
                )
            if _transitively_provided(mod, required_paths, from_imports, ctx, importer):
                return None
        else:
            # An exact in-scope install declares the distribution even if
            # the registry cannot verify it. Keep that uncertainty in the
            # scan result. A known missing package remains a finding.
            dist = _normalize_name(mod)
            if (
                dist in ctx["environment_deps"]
                and _tracked_pypi_status(mod, ctx) == "unknown"
                and _distributions_provide(
                    frozenset({dist}), mod, required_paths, from_imports, ctx
                )
            ):
                _record_unverified(ctx, mod, "declared_environment_registry_unavailable")
                ctx.setdefault("registry_unverified", set()).add(mod)
                return None
    checked = _check_declared_providers(
        mod, template, ctx, required_paths=required_paths, from_imports=from_imports
    )
    if checked is None or checked["rule_id"] != RULE_ID_UNDECLARED:
        return checked
    sibling = _unproven_sibling_provider(mod, ctx, file_path, diff_path=diff_path)
    if sibling is None:
        return checked
    # A sibling is evidence about intent, not proof of absolute resolution.
    # Package execution can still require a third-party module, and a
    # relative import can fail inside that sibling before taking a fallback.
    # Keep the finding and provider uncertainty; avoid calling real local
    # source a hallucinated package simply because its name is absent on PyPI.
    checked = dict(checked)
    checked["metadata"] = {
        **checked.get("metadata", {}),
        "dependency_provider_diagnostic": checked["message"],
        "local_provider_candidate": {
            "path": sibling.as_posix(),
            "absolute_runtime_provider_proven": False,
            "invocation_mode_unproven": True,
            "relative_import_success_unproven": True,
        },
    }
    checked["message"] = (
        f"Unresolved absolute import '{mod}'. Local sibling '{sibling.as_posix()}' "
        "exists, but it is not proven to provide this import at runtime. "
        "Check script/package invocation and any ImportError fallback before "
        "declaring an external dependency."
    )
    return checked


def _unproven_sibling_provider(mod, ctx, file_path, *, diff_path=False):
    """A contained candidate, never an exemption or a runtime import proof."""
    if file_path is None or not str(mod).isidentifier():
        return None
    importer = _contained_importer_path(ctx["repo_root"], file_path, diff_path=diff_path)
    if importer is None or not _context_has_local_python_file(ctx, importer):
        return None
    for candidate in (
        importer.parent / f"{mod}.py",
        importer.parent / mod / "__init__.py",
    ):
        if _context_has_local_python_file(ctx, candidate):
            return candidate
    return None


def _classify_import_names(
    mod,
    ctx,
    file_path,
    *,
    diff_path,
    direct_script,
    local_fallbacks,
    submodules,
    required_paths,
    from_imports,
    root_only,
    external_ros_import,
    optional_imports=frozenset(),
    uncertain_imports=frozenset(),
):
    if not mod or mod.startswith("_"):
        return None

    if mod in ctx["stdlib"]:
        return None

    importer = None
    local_scope_valid = file_path is None
    if file_path is not None:
        importer = _contained_importer_path(
            ctx["repo_root"], file_path, diff_path=diff_path
        )
        local_scope_valid = (
            importer is not None
            and _contained_directory(
                ctx["repo_root"], importer.parent, allow_missing=diff_path
            )
            is not None
        )
        if local_scope_valid and not diff_path:
            local_scope_valid = _context_has_local_python_file(ctx, importer)
    if local_scope_valid and (
        mod in ctx["local_modules"]
        or _is_file_local_import(mod, ctx, importer, direct_script=direct_script)
        or _is_nested_project_import(mod, ctx, importer)
        or mod in local_fallbacks
        or _local_namespace_import(ctx, mod, required_paths, from_imports)
    ):
        return None

    if local_scope_valid and _is_ros_import(mod, ctx, importer):
        return None

    if local_scope_valid and external_ros_import:
        _record_unverified(ctx, mod, "ros_external_environment_unverified")
        return None

    declared_deps = ctx["declared_deps"]
    manifest_context = ctx["manifest_context"]

    installed_result = _classify_installed_import(mod, ctx, root_only=root_only)
    if installed_result is not _NO_FINDING:
        return installed_result

    normalized_mod = _normalize_name(mod)

    if root_only and normalized_mod in declared_deps:
        return None

    if normalized_mod in ctx["private_allow"]:
        return None

    mapped_result = _classify_mapped_import(mod, ctx, root_only=root_only)
    if mapped_result is not _NO_FINDING:
        return mapped_result

    ros_launch = (
        mod == "launch"
        and importer is not None
        and importer.name.endswith(".launch.py")
        and any(parent in ctx["ros_package_deps"] for parent in importer.parents)
    )
    if mod in ROS_PYTHON_IMPORT_ROOTS or ros_launch:
        # These are known ROS modules, so a missing PyPI project is not proof
        # of hallucination. A manifest must actually declare the imported
        # package; an unrelated ROS package elsewhere in a monorepo cannot.
        if manifest_context or ctx["ros_package_deps"]:
            return _undeclared_template(
                mod,
                f"Undeclared ROS import '{mod}' in package.xml or Python manifest.",
            )
        return None

    if not manifest_context and (
        mod in optional_imports or mod in ctx.get("repo_modules", ())
    ):
        return None

    if mod in uncertain_imports:
        _record_unverified(ctx, mod, "guarded_import_fallback_unproven")
        return None

    return _classify_registry_import(mod, ctx, manifest_context, submodules)


_NO_FINDING = object()


def _declared_import_paths(ctx):
    """Import paths the declared distributions provide, by name mapping.

    Installed metadata, the curated table, pipreqs and conservative name
    heuristics (see ``skylos.core.python_distributions``). Namespace roots
    such as ``google`` only count with a dotted path.
    """
    declared = frozenset(set(ctx["declared_deps"]) - set(ctx["project_names"]))
    cache = ctx.setdefault("declared_import_paths_cache", {})
    if declared in cache:
        return cache[declared]
    installed = ctx["installed_mapping"]
    shared = _shared_namespace_roots(ctx)
    paths = set()
    for dist in declared:
        paths |= distribution_import_paths(
            dist,
            installed_modules=installed,
            import_to_dist=ctx["import_to_dist"],
            namespace_roots=shared,
        )
    cache[declared] = frozenset(paths)
    return cache[declared]


def _shared_namespace_roots(ctx):
    shared = ctx.get("shared_namespace_roots")
    if shared is None:
        shared = shared_namespace_roots(ctx["installed_mapping"])
        ctx["shared_namespace_roots"] = shared
    return shared


def _package_known_to_exist(mod, ctx):
    """The import is installed, or PyPI has its (mapped) project."""
    if mod in ctx["installed_mapping"]:
        return True
    mapped = ctx["import_to_dist"].get(mod)
    if mapped and _tracked_pypi_status(mapped, ctx) == "exists":
        return True
    return _tracked_pypi_status(mod, ctx) == "exists"


def _environment_provides(mod, required_paths, from_imports, ctx):
    """An environment file or install command in scope installs a
    distribution that provides every path the import needs (SKY-D223 only).

    The same name mapping as for manifests decides; a distribution that
    merely shares a name token (``docker-pycreds`` vs ``docker``) does not.
    """
    return _distributions_provide(
        ctx.get("environment_deps"), mod, required_paths, from_imports, ctx
    )


def _installed_site_directories():
    directories = virtual_env_site_packages()
    try:
        directories.extend(site.getsitepackages())
        user_site = site.getusersitepackages()
        if isinstance(user_site, str):
            directories.append(user_site)
    except (AttributeError, OSError):
        pass
    return list(dict.fromkeys(directories))


def _metadata_requirements(metadata):
    fields = {"Requires-Dist": []}
    for line in metadata.splitlines():
        if not line:
            break
        name, separator, value = line.partition(":")
        if not separator:
            continue
        if name == "Requires-Dist":
            fields["Requires-Dist"].append(value.strip())
        elif name in ("Name", "Version") and name not in fields:
            fields[name] = value.strip()
    return fields


def _build_installed_requirements():
    """``Requires-Dist`` of every installed distribution, by normalized name:
    ``{name: (version, requirement strings)}``. Metadata is read as text."""
    requirements = {}
    for directory in _installed_site_directories():
        try:
            candidates = Path(directory).glob("*.dist-info")
            for index, dist_info in enumerate(candidates):
                if index >= MAX_PYTHON_LAYOUT_CANDIDATES:
                    break
                metadata = read_project_text_no_symlink(
                    directory,
                    dist_info / "METADATA",
                    max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                    encoding="utf-8",
                    errors="ignore",
                )
                if metadata is None:
                    continue
                fields = _metadata_requirements(metadata)
                name = _normalize_name(fields.get("Name"))
                if not name or name in requirements or not fields.get("Version"):
                    continue
                requirements[name] = (
                    fields["Version"],
                    tuple(fields["Requires-Dist"]),
                )
        except OSError:
            continue
    return requirements


def _installed_requirements(ctx):
    """Installed requirement records, limited to the distributions the
    analysis' installed-module snapshot knows, so both describe one
    environment."""
    records = ctx.get("installed_requirements")
    if records is None:
        known = {
            _normalize_name(dist)
            for dists in ctx["installed_mapping"].values()
            for dist in dists
        }
        records = {
            name: record
            for name, record in _build_installed_requirements().items()
            if name in known
        }
        ctx["installed_requirements"] = records
    return records


def _lockfile_graphs(ctx, directory):
    """Parsed lockfiles in one contained directory, and whether any exists."""
    cache = ctx.setdefault("lockfile_graph_cache", {})
    if directory not in cache:
        graphs = []
        found = False
        for name in LOCKFILE_NAMES:
            text = read_project_text_no_symlink(
                ctx["repo_root"],
                directory / name,
                max_bytes=MAX_LOCKFILE_BYTES,
                encoding="utf-8",
            )
            if text is None:
                continue
            found = True
            graph = parse_lockfile(name, text)
            if graph is not None:
                graphs.append(graph)
        cache[directory] = (found, tuple(graphs))
    return cache[directory]


def _transitive_dependencies(ctx, importer):
    """Distributions the declared ones in scope bring along: by the nearest
    lockfile at or above the importer, and by installed metadata.

    The project's own entries are not roots: their locked or installed
    requirements may be stale; only what its manifests declare counts, and
    only declarations without a marker or URL whose version constraint the
    locked or installed version satisfies.
    """
    declared = frozenset(ctx["declared_deps"])
    project_names = frozenset(ctx["project_names"])
    specs = frozenset(
        (name, specifier)
        for name, specifier in ctx["declared_specs"].items()
        if name not in project_names
    )
    parts = ()
    if importer is not None:
        parts = importer.parent.parts
    graphs = ()
    for depth in range(len(parts), -1, -1):
        found, graphs = _lockfile_graphs(ctx, Path(*parts[:depth]))
        if found:
            break
    cache = ctx.setdefault("transitive_cache", {})
    key = (declared, specs, graphs)
    if key not in cache:
        dists = set()
        for graph in graphs:
            dists |= lockfile_closure(graph, dict(specs))
        dists |= installed_closure(dict(specs), _installed_requirements(ctx))
        cache[key] = frozenset(dists - declared)
    return cache[key]


def _transitively_provided(mod, required_paths, from_imports, ctx, importer):
    """A declared distribution requires, unconditionally, one that provides
    every path the import needs (SKY-D223 only)."""
    return _distributions_provide(
        _transitive_dependencies(ctx, importer), mod, required_paths, from_imports, ctx
    )


def _distributions_provide(dists, mod, required_paths, from_imports, ctx):
    if not dists:
        return False
    cache = ctx.setdefault("environment_import_paths_cache", {})
    if dists not in cache:
        cache[dists] = environment_import_paths(
            dists,
            installed_modules=ctx["installed_mapping"],
            import_to_dist=ctx["import_to_dist"],
            namespace_roots=_shared_namespace_roots(ctx),
        )
    provided = cache[dists]
    paths = set(required_paths or (mod,)) | {base for base, _names in from_imports}
    # A namespace parent is "provided" by any portion below it; the names
    # taken from it must be provided themselves (google-cloud-storage does
    # not provide ``from google.cloud import bigquery``).
    for base, names in from_imports:
        if base.split(".", 1)[0] in NAMESPACE_ROOTS | _shared_namespace_roots(ctx):
            paths |= {f"{base}.{name}" for name in names if name != "*"}
    return bool(provided) and all(path_is_provided(path, provided) for path in paths)


def _declared_by_name_mapping(mod, required_paths, from_imports, ctx):
    provided = _declared_import_paths(ctx)
    if not provided:
        return False
    paths = set(required_paths or (mod,)) | {base for base, _names in from_imports}
    return all(path_is_provided(path, provided) for path in paths)


def _existing_undeclared_template(mod, dists, message, ctx):
    """An undeclared import whose package exists on PyPI.

    Existing is not the same as trustworthy: a name an AI model invented can be
    registered by anyone. When the package is new or barely used
    (``skylos.rules.sca.package_history``), the finding asks for a check
    instead of recommending the package be declared.
    """
    for dist in dists:
        history = _unproven_history(dist, ctx)
        if history is None:
            continue
        from skylos.rules.sca.package_history import (
            describe_history,
            history_metadata,
        )

        facts = history_metadata(history)
        where = f" ({facts['registry_url']})" if facts.get("registry_url") else ""
        dist = _normalize_name(dist)
        template = _undeclared_template(
            mod,
            (
                f"Undeclared import '{mod}'. PyPI package '{dist}' has little "
                f"history: {describe_history(history)}. Check it is the package "
                f"you meant{where} before declaring it."
            ),
        )
        template["metadata"] = {
            "package_name": dist,
            "supply_chain_signal": "unproven_package",
            "approve_with": f"pypi:{_normalize_name(dist)}",
            **facts,
        }
        return template
    return _undeclared_template(mod, message)


def _unproven_history(dist, ctx):
    """ca9's history for ``dist`` when it is new or barely used, else None.

    Nothing is looked up for an approved or internal package, when the policy
    turns the check off, or when private registries are configured without
    ``internal_packages`` (the name may be private).
    """
    cache = ctx.setdefault("package_history", {})
    key = _normalize_name(dist)
    if key in cache:
        return cache[key]
    cache[key] = None
    try:
        from skylos.commands.hook_locked_packages import is_internal
        from skylos.rules.sca import package_history
        from skylos.rules.sca.supply_chain import load_ca9_api
        from skylos.supply_chain.policy import load_supply_chain_policy

        policy = ctx.get("supply_chain_policy")
        if policy is None:
            policy = load_supply_chain_policy(ctx.get("repo_root"))
            ctx["supply_chain_policy"] = policy
        if (
            policy.unproven_packages == "off"
            or policy.is_approved("pypi", key)
            or is_internal("pypi", key, tuple(policy.internal_packages))
            or (policy.private_registries and not policy.internal_packages)
        ):
            return None
        lookup = package_history.history_function(load_ca9_api())
        if lookup is None:
            return None
        history = lookup("pypi", key)
    except Exception as exc:  # noqa: BLE001 - history is advisory, never fatal
        logger.debug("package history unavailable: %s", type(exc).__name__)
        return None
    if isinstance(history, dict) and history.get("status") in package_history.UNPROVEN_STATUSES:
        cache[key] = history
    return cache[key]


def _classify_installed_import(mod, ctx, *, root_only=True):
    if mod not in ctx["installed_mapping"]:
        return _NO_FINDING

    known_dists = ctx["installed_mapping"][mod]
    if known_dists & ctx["declared_deps"]:
        bare_provider = any(
            ctx["declared_specs"].get(dist) == ""
            for dist in known_dists & ctx["declared_deps"]
        )
        return None if root_only and bare_provider else _NO_FINDING

    if not ctx["manifest_context"]:
        return None

    dist_hint = ", ".join(sorted(known_dists))
    return _existing_undeclared_template(
        mod,
        sorted(known_dists),
        f"Undeclared import '{mod}' (provided by: {dist_hint}). "
        f"Add to {DECLARATION_FILES_TEXT}.",
        ctx,
    )


def _classify_mapped_import(mod, ctx, *, root_only=True):
    if mod in ctx["import_to_dist"]:
        mapped_dist = ctx["import_to_dist"][mod]

        if _normalize_name(mapped_dist) in ctx["declared_deps"]:
            return (
                None
                if root_only
                and ctx["declared_specs"].get(_normalize_name(mapped_dist)) == ""
                else _NO_FINDING
            )

        if not ctx["manifest_context"]:
            return None

        if _tracked_pypi_status(mapped_dist, ctx) == "exists":
            return _existing_undeclared_template(
                mod,
                [mapped_dist],
                (
                    f"Undeclared import '{mod}' (provided by: "
                    f"{mapped_dist}). Add to {DECLARATION_FILES_TEXT}."
                ),
                ctx,
            )
    return _NO_FINDING


def _classify_registry_import(mod, ctx, manifest_context, submodules=frozenset()):
    pypi_status = _tracked_pypi_status(mod, ctx)

    if pypi_status == "unknown":
        ctx.setdefault("registry_unverified", set()).add(mod)
        if not manifest_context:
            _record_unverified(ctx, mod, "registry_unreachable")
            return None

    if pypi_status == "missing":
        namespace_dist = _namespace_distribution(mod, submodules, ctx)
        if namespace_dist is not None:
            if not manifest_context:
                return None
            # Only a hint: the name exists, but nothing proves it is the
            # package the code meant, so it is not recommended outright.
            return _undeclared_template(
                mod,
                (
                    f"Undeclared import '{mod}'. No PyPI project has this "
                    f"name; namespace package '{namespace_dist}' does. Verify "
                    f"it is the intended package before declaring it."
                ),
            )

    if pypi_status == "missing" and _is_confident_hallucination_candidate(mod):
        return _hallucinated_template(mod)
    if pypi_status == "exists" and manifest_context:
        return _existing_undeclared_template(
            mod,
            [mod],
            (f"Undeclared import '{mod}'. Not found in {DECLARATION_FILES_TEXT}."),
            ctx,
        )
    if manifest_context:
        return _undeclared_template(
            mod,
            (
                f"Undeclared import '{mod}'. Not found in "
                f"{DECLARATION_FILES_TEXT} "
                f"(possible import/dist name mismatch)."
            ),
        )
    return None


_SYS_PATH_EDIT_RE = re.compile(
    r"\bsys\.path\.(?:insert|append|extend)\s*\(|\bsys\.path\s*(?:\+=|=)|\bsite\.addsitedir\s*\("
)


def _repository_module_inventory(root, py_files):
    """Module names defined anywhere in the analyzed files, and root-level
    directories that hold Python files (implicit namespace packages such as
    ``examples/``). Built from the analyzer's own file list; nothing is walked."""
    modules = set()
    namespace_roots = set()
    for file_path in py_files:
        relative = _contained_importer_path(root, file_path)
        if relative is None:
            continue
        parts = relative.parts
        if relative.name != "__init__.py" and relative.stem.isidentifier():
            modules.add(relative.stem)
        for directory in parts[:-1]:
            if directory.isidentifier():
                modules.add(directory)
        if len(parts) > 1 and parts[0].isidentifier():
            namespace_roots.add(parts[0])
    return modules, namespace_roots


def _is_repository_module_import(template, mod, ctx, src):
    """A local module reached through ``sys.path`` edits, a test runner's
    rootdir or a namespace package is not a dependency."""
    if mod not in ctx.get("repo_modules", ()):
        return False
    if template.get("rule_id") == RULE_ID_HALLUCINATION:
        # "Does not exist on PyPI" but a module of that name exists here.
        return True
    return bool(_SYS_PATH_EDIT_RE.search(src))


# setup.py runs under the build backend (PEP 517/518 default: setuptools),
# which is a build requirement, not a runtime dependency.
_SETUP_BUILD_MODULES = frozenset({"setuptools", "pkg_resources", "distutils", "wheel"})


def _is_build_backend_import(file_path, mod):
    return mod in _SETUP_BUILD_MODULES and Path(str(file_path)).name == "setup.py"


def _build_script_context(root, directory, cache):
    """What the ``setup.py`` in ``directory`` imports, and the distributions
    its ``pyproject.toml`` lists in ``[build-system].requires`` (PEP 518)."""
    if directory not in cache:
        helpers = frozenset()
        requires = frozenset()
        setup_source = read_project_text_no_symlink(
            root,
            directory / "setup.py",
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
        if setup_source is not None:
            helpers = frozenset(_extract_imports(setup_source))
            pyproject = read_project_text_no_symlink(
                root,
                directory / "pyproject.toml",
                max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                encoding="utf-8",
                errors="ignore",
            )
            requires = _build_system_requires(pyproject)
        cache[directory] = (helpers, requires)
    return cache[directory]


def _build_system_requires(pyproject_text):
    if pyproject_text is None:
        return frozenset()
    try:
        data = tomllib.loads(pyproject_text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return frozenset()
    build_system = data.get("build-system")
    if not isinstance(build_system, dict):
        return frozenset()
    requires = build_system.get("requires")
    if not isinstance(requires, list):
        return frozenset()
    return frozenset(_dependency_names(requires))


def _is_build_time_import(root, importer, mod, ctx, cache):
    """An import in ``setup.py``, or in a module beside it that it imports,
    of the build backend or of a ``[build-system].requires`` distribution:
    available when the project is built, not a runtime dependency."""
    if importer is None:
        return False
    helpers, requires = _build_script_context(root, importer.parent, cache)
    if importer.name != "setup.py" and importer.stem not in helpers:
        return False
    if mod in _SETUP_BUILD_MODULES and (importer.name == "setup.py" or helpers):
        return True
    names = {_normalize_name(mod)}
    mapped = ctx["import_to_dist"].get(mod)
    if mapped:
        names.add(_normalize_name(mapped))
    names.update(ctx["installed_mapping"].get(mod, ()))
    return bool(names & requires)


_INLINE_SCRIPT_BLOCK_RE = re.compile(
    r"(?m)^# /// script[ \t]*\r?\n(?P<content>(?:^#(?: .*)?\r?\n)+?)^# ///[ \t]*$"
)


_INLINE_COMMENT_PREFIX_RE = re.compile(r"^# ?")


def _inline_script_dependencies(src):
    """Distributions a script declares for itself in a PEP 723 block
    (``# /// script`` ... ``# ///``), or None without a valid block."""
    match = _INLINE_SCRIPT_BLOCK_RE.search(src)
    if match is None:
        return None
    content = "".join(
        _INLINE_COMMENT_PREFIX_RE.sub("", line, count=1)
        for line in match.group("content").splitlines(keepends=True)
    )
    try:
        data = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return None
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, list):
        return None
    return frozenset(_dependency_names(dependencies))


def _declared_inline(mod, inline_dependencies, ctx):
    if not inline_dependencies:
        return False
    names = {_normalize_name(mod)}
    mapped = ctx["import_to_dist"].get(mod)
    if mapped:
        names.add(_normalize_name(mapped))
    names.update(ctx["installed_mapping"].get(mod, ()))
    return bool(names & inline_dependencies)


class DependencyImportFindings(list):
    """Findings plus the imports that could not be verified (not findings).

    ``unverified_imports`` maps an import root to why it could not be
    verified; callers may show the count as a summary note.
    ``registry_unreachable`` and ``registry_unverified`` record failed public
    registry lookups so callers can fail closed instead of passing silently.
    """

    def __init__(
        self,
        findings=(),
        *,
        unverified_imports=None,
        registry_unreachable=False,
        registry_unverified=(),
    ):
        super().__init__(findings)
        self.unverified_imports = dict(unverified_imports or {})
        self.registry_unreachable = bool(registry_unreachable)
        self.registry_unverified = tuple(sorted(set(registry_unverified)))


def scan_python_dependency_hallucinations(repo_root, py_files):
    findings = []

    if repo_root is None:
        return DependencyImportFindings()

    root = Path(os.path.abspath(repo_root))
    py_files = list(py_files)
    ctx = _build_dependency_context(root, py_files)
    repo_modules, namespace_roots = _repository_module_inventory(root, py_files)
    ctx["repo_modules"] = repo_modules
    ctx["local_modules"] = set(ctx["local_modules"]) | namespace_roots
    scope_cache = {root: (frozenset(ctx["declared_deps"]), ctx["manifest_context"])}
    provider_scope_cache = {
        root: (ctx["declared_specs"], ctx["project_names"], ctx["provider_unknown"])
    }
    environment_scope_cache = {}
    build_script_cache = {}

    for file_path in py_files:
        declared_deps, manifest_context = _dependency_scope_for_file(
            root, file_path, scope_cache
        )
        ctx["environment_deps"] = _environment_scope_for_file(
            root, file_path, environment_scope_cache
        )
        specs, own_names, unknown = _provider_scope_for_file(
            root, file_path, provider_scope_cache
        )
        ctx["declared_specs"] = specs
        ctx["project_names"] = own_names
        ctx["provider_unknown"] = unknown
        ctx["declared_deps"] = declared_deps | specs.keys()
        importer = _contained_importer_path(root, file_path)
        ctx["manifest_context"] = _file_manifest_context(
            manifest_context, ctx, importer
        )
        scope_token = _dependency_scope_token(ctx, importer, environment_scope_cache)
        src = read_project_text_no_symlink(
            root,
            file_path,
            max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
            encoding="utf-8",
            errors="ignore",
        )
        if src is None:
            continue

        submodules = _index_imported_submodules(src)
        if not submodules and "exec" not in src:
            continue
        direct_script = _has_direct_script_evidence(src)
        local_fallbacks = _local_import_fallbacks(src, ctx, importer)
        inline_dependencies = _inline_script_dependencies(src)
        analysis = _SourceImportAnalysis(
            src,
            submodules=submodules,
            native_ast=_native_module_origin(
                "ast", ctx, importer, direct_script=direct_script
            ),
        )
        ros_runtime_paths = _external_ros_import_paths(analysis, ctx, importer)
        for mod in sorted(analysis.modules):
            if _is_build_backend_import(file_path, mod):
                continue
            if _is_build_time_import(root, importer, mod, ctx, build_script_cache):
                continue
            required_paths, from_imports = analysis.requirements(mod)
            template = _classify_import(
                mod,
                ctx,
                file_path,
                direct_script=direct_script,
                local_fallbacks=local_fallbacks,
                submodules=analysis.submodules.get(mod, frozenset()),
                optional_imports=analysis.optional_imports,
                uncertain_imports=analysis.uncertain_imports,
                required_paths=required_paths,
                from_imports=from_imports,
                ros_runtime_paths=ros_runtime_paths,
            )
            if template is None or _type_checking_only_undeclared(
                template, mod, analysis, ctx, importer, direct_script=direct_script
            ):
                continue
            if _is_repository_module_import(template, mod, ctx, src):
                continue
            if template.get("rule_id") == RULE_ID_UNDECLARED and _declared_inline(
                mod, inline_dependencies, ctx
            ):
                continue

            finding = dict(template)
            finding["file"] = str(file_path)
            finding["line"] = analysis.lines.get(mod, 1)
            finding[_SCOPE_KEY] = scope_token
            findings.append(finding)

    unverified = ctx.get("unverified_imports", {})
    return DependencyImportFindings(
        findings,
        unverified_imports=dict(sorted(unverified.items())),
        registry_unreachable=bool(ctx.get("registry_unreachable")),
        registry_unverified=ctx.get("registry_unverified", ()),
    )


_SCOPE_KEY = "_dependency_scope"
_MAX_LISTED_IMPORT_SITES = 50


def _dependency_scope_token(ctx, importer, environment_cache):
    """Group missing packages by manifest location and effective declarations."""
    manifest_directory = "."
    if importer is not None:
        for directory in importer.parents:
            environment = _environment_directory(
                ctx["repo_root"], directory, environment_cache
            )
            if environment.manifests:
                manifest_directory = directory.as_posix()
                break
    return (
        manifest_directory,
        tuple(sorted(ctx["declared_deps"])),
        tuple(sorted(ctx["environment_deps"])),
        bool(ctx["manifest_context"]),
    )


def merge_repeated_dependency_findings(findings, project_root=None):
    """One finding per missing or unknown package per declaration scope.

    ``import cv2`` in thirteen files is one missing ``opencv-python`` entry,
    so the first site stays a finding and the others are listed in
    ``metadata.other_import_sites``. Every distinct package and scope is
    still reported. Sibling-provider findings stay per file, because each
    importer's invocation decides them. Call this after inline and config
    suppression, so a suppressed site never hides an unsuppressed one."""
    merged = []
    groups = {}
    for finding in findings:
        scope = finding.pop(_SCOPE_KEY, None) if isinstance(finding, dict) else None
        metadata = (finding.get("metadata") or {}) if isinstance(finding, dict) else {}
        if (
            scope is None
            or finding.get("rule_id") not in {RULE_ID_UNDECLARED, RULE_ID_HALLUCINATION}
            or metadata.get("local_provider_candidate")
        ):
            merged.append(finding)
            continue
        key = (finding.get("rule_id"), finding.get("symbol"), scope)
        if key in groups:
            groups[key].append(finding)
            continue
        groups[key] = [finding]
        merged.append(finding)
    for members in groups.values():
        if len(members) < 2:
            continue
        first, others = members[0], members[1:]
        first["metadata"] = {
            **(first.get("metadata") or {}),
            "import_site_count": len(members),
            "other_import_sites": [
                {"file": _display_path(row.get("file"), project_root), "line": row.get("line")}
                for row in others[:_MAX_LISTED_IMPORT_SITES]
            ],
        }
        noun = "file" if len(others) == 1 else "files"
        first["message"] = (
            f"{first.get('message', '').rstrip()} Also imported in "
            f"{len(others)} other {noun} (see metadata.other_import_sites)."
        )
    return merged


def strip_dependency_scope(findings):
    for finding in findings:
        if isinstance(finding, dict):
            finding.pop(_SCOPE_KEY, None)
    return findings


def _display_path(file_value, project_root):
    if file_value is None or project_root is None:
        return file_value
    try:
        return Path(file_value).resolve().relative_to(Path(project_root).resolve()).as_posix()
    except (OSError, RuntimeError, ValueError):
        return file_value


def scan_diff_added_imports(
    repo_root,
    added_imports,
    extra_local_modules=None,
    extra_declared_deps=None,
):
    """Classify import roots added by a diff against the current checkout.

    added_imports: iterable of (file_label, line_no, module_name) tuples.
    extra_local_modules: module roots created by the same diff, treated as
    local so brand-new project modules are not reported as hallucinated.
    Returns (findings, registry_unreachable).
    """
    findings = []

    if repo_root is None:
        return findings, False

    root = Path(os.path.abspath(repo_root))
    ctx = _build_dependency_context(root)
    if extra_local_modules:
        ctx["local_modules"] = set(ctx["local_modules"]) | set(extra_local_modules)
    root_extra_deps, scoped_extra_deps = _split_extra_dependency_scopes(
        root, extra_declared_deps
    )
    if root_extra_deps:
        ctx["declared_deps"] = set(ctx["declared_deps"]) | set(root_extra_deps)
        ctx["manifest_context"] = True

    scope_cache = {
        root: (
            frozenset(ctx["declared_deps"]),
            ctx["manifest_context"],
        )
    }
    provider_scope_cache = {
        root: (ctx["declared_specs"], ctx["project_names"], ctx["provider_unknown"])
    }

    environment_scope_cache = {}
    seen = set()
    direct_script_cache = {}
    local_fallback_cache = {}
    analysis_cache = {}
    ros_runtime_cache = {}
    for file_label, line_no, module_name in added_imports:
        mod = str(module_name).split(".")[0].strip()
        if (file_label, mod) in seen or _is_build_backend_import(file_label, mod):
            continue
        seen.add((file_label, mod))

        declared_deps, manifest_context = _dependency_scope_for_file(
            root,
            file_label,
            scope_cache,
            scoped_extra_deps,
        )
        specs, own_names, unknown = _provider_scope_for_file(
            root, file_label, provider_scope_cache
        )
        ctx["environment_deps"] = _environment_scope_for_file(
            root, file_label, environment_scope_cache, diff_path=True
        )
        ctx["declared_specs"] = specs
        ctx["project_names"] = own_names
        ctx["provider_unknown"] = unknown
        ctx["declared_deps"] = declared_deps | specs.keys()
        ctx["manifest_context"] = _file_manifest_context(
            manifest_context,
            ctx,
            _contained_importer_path(root, file_label, diff_path=True),
        )

        script_key = str(file_label)
        if script_key not in analysis_cache:
            importer = _contained_importer_path(root, file_label, diff_path=True)
            source = read_project_text_no_symlink(
                root,
                file_label,
                max_bytes=MAX_DEPENDENCY_MANIFEST_BYTES,
                encoding="utf-8",
                errors="ignore",
            )
            analysis_cache[script_key] = _SourceImportAnalysis(
                source, native_ast=_native_module_origin("ast", ctx, importer)
            )
            ros_runtime_cache[script_key] = _external_ros_import_paths(
                analysis_cache[script_key], ctx, importer
            )
            direct_script_cache[script_key] = False
            local_fallback_cache[script_key] = frozenset()
            if source is not None:
                direct_script_cache[script_key] = (
                    importer is not None and _has_direct_script_evidence(source)
                )
                local_fallback_cache[script_key] = _local_import_fallbacks(
                    source, ctx, importer
                )
        analysis = analysis_cache[script_key]
        required_paths, from_imports = analysis.requirements(mod)
        if "." in str(module_name):
            required_paths |= frozenset({str(module_name)})
        template = _classify_import(
            mod,
            ctx,
            file_label,
            diff_path=True,
            direct_script=direct_script_cache[script_key],
            local_fallbacks=local_fallback_cache[script_key],
            submodules=analysis.submodules.get(mod, frozenset())
            | _imported_submodules(f"import {module_name}", mod),
            optional_imports=analysis.optional_imports,
            uncertain_imports=analysis.uncertain_imports,
            required_paths=required_paths,
            from_imports=from_imports,
            ros_runtime_paths=ros_runtime_cache[script_key],
        )
        if template is None or _type_checking_only_undeclared(
            template,
            mod,
            analysis,
            ctx,
            _contained_importer_path(root, file_label, diff_path=True),
            direct_script=direct_script_cache[script_key],
        ):
            continue

        finding = dict(template)
        finding["file"] = str(file_label)
        finding["line"] = int(line_no)
        findings.append(finding)

    return findings, ctx["registry_unreachable"]
