"""Bind explicit Celery CLI targets to statically proven Celery instances."""

from __future__ import annotations

from pathlib import Path

from skylos.deadcode.launch_commands import (
    compose_commands,
    docker_argv,
    procfile_commands,
    workflow_docker_commands,
)

_CELERY = "celery"
_APP_SUBMODULE = ".celery"
_COMMANDS = frozenset(
    {
        "amqp",
        "beat",
        "call",
        "control",
        "events",
        "inspect",
        "list",
        "migrate",
        "purge",
        "report",
        "result",
        "shell",
        "status",
        "worker",
    }
)
_OPTIONS = {
    "-A",
    "--app",
    "-b",
    "--broker",
    "--config",
    "--loader",
    "--result-backend",
    "--workdir",
}
_SWITCHES = {"-q", "--quiet", "-C", "--no-color", "--skip-checks"}


def _celery_args(argv):
    if argv[:2] in (["poetry", "run"], ["uv", "run"]):
        argv = argv[2:]
    if argv and argv[0] in {"python", "python3"} and argv[1:3] == ["-m", _CELERY]:
        return argv[3:]
    if argv and Path(argv[0]).name == _CELERY:
        return argv[1:]
    return []


def _option(arg, args):
    if arg.startswith("-A") and len(arg) > 2:
        return "-A", arg[2:]
    flag, sep, value = arg.partition("=")
    if flag not in _OPTIONS:
        return None, None
    return flag, value if sep else next(args, None)


def _launch(directory, argv):
    """Celery parses -A as a global option, before the subcommand."""
    args = iter(_celery_args(argv))
    app = None
    for arg in args:
        if arg in _COMMANDS:
            return (directory, app) if app else None
        if arg in _SWITCHES:
            continue
        flag, value = _option(arg, args)
        if not value or value.startswith("-"):
            return None
        if flag in {"-A", "--app"}:
            app = value
        elif flag == "--workdir":
            directory = directory / value
    return None


def _launches(index, root):
    directories = {root}
    for path, _ in index.celery_app_sites:
        directory = path.parent
        while directory not in directories:
            directories.add(directory)
            directory = directory.parent
    for argv in workflow_docker_commands(root):
        yield _launch(root, argv)
    for directory in sorted(directories):
        yield _launch(directory, docker_argv(directory))
        for argv in procfile_commands(directory):
            yield _launch(directory, argv)
        for context, argv in compose_commands(directory, directories):
            yield _launch(context, argv)


def _module(scanners, directory, name):
    stem = directory.joinpath(*name.split("."))
    package = scanners.get(stem / "__init__.py")
    return package or scanners.get(stem.with_suffix(".py"))


def _site(scanner, name):
    """A later rebind, including an uncertain branch, revokes the proof."""
    if "*" in scanner.bindings:
        return None
    site = scanner.index.celery_app_sites.get((scanner.path, name))
    if not site or scanner.bindings.get(name) != site[0]:
        return None
    for definition in scanner.index.all_by_location.get((scanner.path, site[1]), ()):
        if (
            definition.type in {"variable", "constant"}
            and definition.simple_name == name
        ):
            return definition
    return None


def _is_module(scanner, directory, value):
    if not value or value.startswith("@"):
        return False
    if value == _CELERY:
        return True
    # Relative imports carry the scan's full prefix. Absolute imports in
    # the same package can instead start at the worker's launch directory.
    imported = scanner.index.celery_scanners.get(value)
    if imported and imported.path.is_relative_to(directory):
        return True
    return _module(scanner.index.celery_by_path, directory, value) is not None


def _preferred_name(scanner, directory):
    for name in ("app", _CELERY):
        if name in scanner.bindings:
            value = scanner.bindings[name]
            if not _is_module(scanner, directory, value):
                return name
    return None


def _first_instance(scanner):
    # Module dictionaries iterate in insertion order. An imported instance
    # already selected by Celery must not make a later local app live.
    for name, value in scanner.bindings.items():
        site = _site(scanner, name)
        if site is not None:
            return site
        imported = scanner.index._celery_binding(value)
        if imported and imported[1].startswith("@celery:") and "." not in imported[1]:
            break
    return None


def _select(scanners, directory, module, member):
    scanner = _module(scanners, directory, module)
    if scanner is None and not member:
        module += _APP_SUBMODULE
        scanner = _module(scanners, directory, module)
    while scanner is not None and "*" not in scanner.bindings:
        name = member or _preferred_name(scanner, directory)
        if name:
            return _site(scanner, name)
        # celery.app.utils.find_app tries a package's celery submodule
        # before iterating the package namespace for a Celery instance.
        child = None
        if scanner.path.name == "__init__.py":
            module += _APP_SUBMODULE
            child = _module(scanners, directory, module)
        if child is None:
            return _first_instance(scanner)
        scanner = child
    return None


def _source_root(scanners, directory, module):
    top = module.split(".", 1)[0]
    parent = module.rpartition(".")[0]
    for name in (top, module, parent, module + _APP_SUBMODULE):
        if name and _module(scanners, directory, name):
            return directory
    return directory / "src"


def _dotted_attribute(scanners, directory, module):
    parent, _, name = module.rpartition(".")
    owner = _module(scanners, directory, parent)
    if owner is None or name not in owner.bindings:
        return None
    canonical = owner.index.modules[owner.path] + "." + name
    if owner.bindings[name] in {module, canonical}:
        return None
    return owner, name


def _resolve(scanners, directory, target):
    module, colon, member = target.partition(":")
    if not all(part.isidentifier() for part in module.split(".")):
        return None
    if colon and not member.isidentifier():
        return None
    directory = _source_root(scanners, directory, module)
    if _module(scanners, directory, _CELERY):
        return None
    if not colon and "." in module:
        # symbol_by_name tries an attribute before importing the dotted module.
        attribute = _dotted_attribute(scanners, directory, module)
        if attribute:
            return _site(*attribute)
    return _select(scanners, directory, module, member)


def _record_possible_apps(index, launched, hints):
    """Only suggest final, unambiguous bindings outside a known worker launch."""
    for path, name in index.celery_app_sites:
        if any(parent in launched for parent in path.parents):
            continue
        scanner = index.celery_by_path.get(path)
        definition = _site(scanner, name) if scanner is not None else None
        if definition is None:
            continue
        key = (str(definition.filename), definition.line, definition.name)
        hints[key] = _CELERY


def find_celery_launch_targets(index, root, entrypoint_hints=None):
    """Resolve imports relative to the launcher, never by a repository-wide suffix."""
    scanners = index.celery_by_path
    launched = set()
    for launch in dict.fromkeys(_launches(index, root)):
        if not launch:
            continue
        directory, target = launch
        if not directory.is_relative_to(root) or ".." in directory.parts:
            continue
        definition = _resolve(scanners, directory, target)
        if definition is not None:
            launched.add(directory)
            yield definition
    if entrypoint_hints is not None:
        _record_possible_apps(index, launched, entrypoint_hints)
