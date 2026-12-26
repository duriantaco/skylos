"""Bind explicit Celery CLI targets to statically proven Celery instances."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, NamedTuple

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
    overridden_defaults = set()
    for directory in sorted(directories):
        for argv in procfile_commands(directory):
            yield _launch(directory, argv)
        for context, argv in compose_commands(
            directory, directories, overridden_defaults=overridden_defaults
        ):
            yield _launch(context, argv)
    for directory in sorted(directories - overridden_defaults):
        yield _launch(directory, docker_argv(directory))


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


class _Binding(NamedTuple):
    site: Any = None
    module: Any = None
    imports: tuple = ()

    def targets(self):
        return (self.site, *self.imports) if self.site is not None else ()


def _imported_module(scanner, directory, value, statement):
    if not all(part.isidentifier() for part in value.split(".")):
        return None
    # Relative imports already carry the scan's full prefix. Absolute imports
    # start at the worker's directory, which can be deeper than the scan root.
    if isinstance(statement, ast.ImportFrom) and statement.level:
        imported = scanner.index.celery_scanners.get(value)
        if imported and imported.path.is_relative_to(directory):
            return imported
        return None
    return _module(scanner.index.celery_by_path, directory, value)


def _imports(scanner, name, line):
    value = scanner.bindings.get(name)
    return tuple(
        definition
        for definition in scanner.index.imports.get((scanner.path, value), ())
        if definition.binding_name == name and definition.line == line
    )


def _export_owner(scanner, directory, value, statement):
    # "import pkg.app" loads a module. "from pkg import app" first reads
    # pkg.app as an attribute, even if pkg/app.py exists.
    module, _, member = value.rpartition(".")
    if not module or isinstance(statement, ast.Import):
        return None
    owner = _imported_module(scanner, directory, module, statement)
    if owner is not None and member in owner.bindings:
        return owner, member
    return None


def _binding(scanner, directory, name):
    """Follow re-exports to an app or module without executing project code."""
    imports = []
    seen = set()
    while scanner is not None and (scanner.path, name) not in seen:
        seen.add((scanner.path, name))
        site = _site(scanner, name)
        if site is not None:
            return _Binding(site=site, imports=tuple(imports))
        value = scanner.bindings.get(name)
        if not value or value.startswith("@") or "*" in scanner.bindings:
            break
        statement, line = scanner.celery_imports.get(name, (None, None))
        imports.extend(_imports(scanner, name, line))
        owner = _export_owner(scanner, directory, value, statement)
        if owner is None or owner == (scanner, name):
            module = _imported_module(scanner, directory, value, statement)
            return _Binding(module=module, imports=tuple(imports))
        scanner, name = owner
    return _Binding()


def _first_instance(scanner, directory):
    # Module dictionaries iterate in insertion order, including imports.
    for name in scanner.bindings:
        binding = _binding(scanner, directory, name)
        if binding.site is not None:
            return binding
    return _Binding()


def _module_target(scanner, directory):
    """An unresolved non-module attribute stops find_app's fallback too."""
    is_package = scanner.path.name == "__init__.py"
    for name in ("app", _CELERY):
        if name not in scanner.bindings or scanner.bindings[name] == _CELERY:
            continue
        binding = _binding(scanner, directory, name)
        if binding.module is None:
            return binding
        if name == _CELERY and is_package:
            return binding
    if is_package and _CELERY not in scanner.bindings:
        child = _module(scanner.index.celery_by_path, scanner.path.parent, _CELERY)
        if child is not None:
            return _Binding(module=child)
    return _first_instance(scanner, directory)


def _select(binding, directory):
    """Credit the import chain only when find_app reaches a known instance."""
    imports = []
    seen = set()
    while binding.module is not None:
        scanner = binding.module
        if scanner.path in seen or "*" in scanner.bindings:
            return ()
        seen.add(scanner.path)
        imports.extend(binding.imports)
        binding = _module_target(scanner, directory)
    return (*binding.targets(), *imports) if binding.site is not None else ()


def _source_root(scanners, directory, module):
    top = module.split(".", 1)[0]
    parent = module.rpartition(".")[0]
    for name in (top, module, parent, module + _APP_SUBMODULE):
        if name and _module(scanners, directory, name):
            return directory
    return directory / "src"


def _symbol(scanners, directory, module):
    # Kombu's symbol_by_name tries an attribute before importing a dotted path.
    parent, _, name = module.rpartition(".")
    if parent:
        owner = _module(scanners, directory, parent)
        if owner is not None and name in owner.bindings:
            return _binding(owner, directory, name)
    scanner = _module(scanners, directory, module)
    if scanner is None:
        scanner = _module(scanners, directory, module + _APP_SUBMODULE)
    return _Binding(module=scanner)


def _resolve(scanners, directory, target):
    module, colon, member = target.partition(":")
    if not all(part.isidentifier() for part in module.split(".")):
        return ()
    if colon and not member.isidentifier():
        return ()
    directory = _source_root(scanners, directory, module)
    if _module(scanners, directory, _CELERY):
        return ()
    if colon:
        scanner = _module(scanners, directory, module)
        return _binding(scanner, directory, member).targets()
    return _select(_symbol(scanners, directory, module), directory)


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
        selected = _resolve(scanners, directory, target)
        if selected:
            launched.add(directory)
            yield from selected
    if entrypoint_hints is not None:
        _record_possible_apps(index, launched, entrypoint_hints)
