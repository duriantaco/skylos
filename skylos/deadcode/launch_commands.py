"""Literal commands that start Python services. No command is executed."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from skylos.core.safe_cache_io import read_project_text_no_symlink, read_text_no_symlink
from skylos.rules.ai_defect.environment_dependencies import (
    MAX_ENVIRONMENT_FILES_PER_DIRECTORY,
    _dockerfile_instructions,
    _entries,
    _exec_form,
    _file_kind,
    _yaml,
)

_MAX_CONFIG_BYTES = 1_000_000
_DOCKERFILE = "Dockerfile"
_COMPOSE_FILES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
)
_OVERRIDE_FILES = (
    "compose.override.yml",
    "compose.override.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
)
_ASSIGNMENT = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*=[a-zA-Z0-9_.:/+-]*\s+")


def _shell_argv(body):
    if any(char in body for char in "`;&|<>"):
        return []
    try:
        words = shlex.split(body, comments=True)
    except ValueError:
        return []
    return words


def _process_argv(body):
    """Strip literal shell assignments, never tokens from an exec-form array."""
    body = body.lstrip()
    while match := _ASSIGNMENT.match(body):
        if match[0].partition("=")[0] in {"PATH", "PYTHONHOME", "PYTHONPATH"}:
            return []
        body = body[match.end() :]
    words = _shell_argv(body)
    return words[1:] if words[:1] == ["exec"] else words


def _docker_command(body, default_shell):
    parts = _exec_form(body)
    if parts is not None:
        return parts
    if not default_shell or "$" in body:
        return []
    return _shell_argv(body)


def _docker_defaults(raw):
    cmd = entrypoint = ""
    cmd_shell = entrypoint_shell = True
    default_shell = True
    for instruction, body in _dockerfile_instructions(raw):
        if instruction == "FROM":
            cmd = entrypoint = ""
            default_shell = True
        elif instruction == "CMD":
            cmd = body
            cmd_shell = default_shell
        elif instruction == "ENTRYPOINT":
            entrypoint = body
            entrypoint_shell = default_shell
        elif instruction == "SHELL":
            default_shell = _exec_form(body) == ["/bin/sh", "-c"]
    return cmd, cmd_shell, entrypoint, entrypoint_shell


def docker_argv(directory, *, command=None, dockerfile=_DOCKERFILE):
    """Resolve the final stage, including a Compose command override."""
    raw = read_project_text_no_symlink(
        directory, directory / dockerfile, max_bytes=_MAX_CONFIG_BYTES
    )
    if not raw:
        return (command or []) if dockerfile == _DOCKERFILE else []
    return _image_argv(raw, command)


def _image_argv(raw, command):
    cmd, cmd_shell, entrypoint, entrypoint_shell = _docker_defaults(raw)
    if not entrypoint or entrypoint == "[]":
        if command is not None:
            return command
        return _docker_command(cmd, cmd_shell)
    argv = _docker_command(entrypoint, entrypoint_shell)
    # A shell-form ENTRYPOINT ignores CMD. Exec-form takes literal arguments.
    if not argv or not entrypoint.startswith("["):
        return argv
    args = command if command is not None else _exec_form(cmd)
    return [*argv, *(args or ())]


def _build_file(line):
    """Only final-stage builds using the repository as the context."""
    line = re.sub(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}", r"${{matrix.\1}}", line)
    words = _shell_argv(line)
    if words[:2] != ["docker", "build"] or words[-1] not in {".", "./"}:
        return None
    selected = None
    args = iter(words[2:-1])
    for word in args:
        key, sep, value = word.partition("=")
        if key == "--target":
            return None
        if key in {"--file", "-f"}:
            if selected is not None:
                return None
            selected = value if sep else next(args, None)
    return selected


def _matrix_files(job, name):
    from skylos.rules.config.cicd.runner_labels import matrix_values

    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    if not isinstance(matrix, dict) or "exclude" in matrix:
        return ()
    return matrix_values(job, name) or ()


def _build_names(job, run):
    for line in run.replace("\\\n", " ").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.lstrip().startswith("docker build "):
            return
        selected = _build_file(line)
        if not selected:
            continue
        name = selected.removeprefix("./")
        match = re.fullmatch(r"\$\{\{matrix\.([\w-]+)\}\}", name)
        if match:
            yield from _matrix_files(job, match[1])
        else:
            yield name


def _run_steps(job):
    steps = job.get("steps") if isinstance(job, dict) else None
    if not isinstance(steps, list) or "if" in job:
        return
    for step in steps:
        if (
            isinstance(step, dict)
            and "if" not in step
            and isinstance(step.get("run"), str)
        ):
            yield step


def _workflow_builds(document):
    from skylos.analysis.typing_policy import _workflow_runs_at_root

    jobs = document.get("jobs") if isinstance(document, dict) else None
    if not isinstance(jobs, dict):
        return
    for job in jobs.values():
        for step in _run_steps(job):
            if _workflow_runs_at_root(document, job, step):
                yield from _build_names(job, step["run"])


def _selected_dockerfiles(root, folder):
    if (root / ".github").is_symlink() or folder.is_symlink():
        return
    workflows = [n for n in _entries(folder)[0] if n.endswith((".yml", ".yaml"))]
    for filename in workflows[:MAX_ENVIRONMENT_FILES_PER_DIRECTORY]:
        text = read_project_text_no_symlink(
            root, folder / filename, max_bytes=_MAX_CONFIG_BYTES
        )
        if not text or "docker build" not in text:
            continue
        yield from _workflow_builds(_yaml(text))


def workflow_docker_commands(root):
    """Named Dockerfiles need an actual build, even if they contain a CMD."""
    folder = root / ".github" / "workflows"
    if not folder.is_dir():
        return
    candidates = {
        name
        for name in _entries(root)[0]
        if name != _DOCKERFILE and _file_kind(name) == _DOCKERFILE
    }
    if not candidates:
        return
    for name in _selected_dockerfiles(root, folder):
        if isinstance(name, str) and name in candidates:
            candidates.remove(name)
            yield docker_argv(root, dockerfile=name)


def procfile_commands(directory):
    text = read_text_no_symlink(directory / "Procfile", max_bytes=_MAX_CONFIG_BYTES)
    for line in (text or "").splitlines():
        process, sep, body = line.partition(":")
        if sep and re.fullmatch(r"[a-zA-Z0-9_-]+", process):
            yield _process_argv(body)


def _words(value):
    if isinstance(value, list) and all(isinstance(word, str) for word in value):
        return value
    if isinstance(value, str):
        try:
            return shlex.split(value)
        except ValueError:
            return None
    return None


def _services(directory, names, *, optional=False):
    """Return None for an unreadable layer so its predecessor cannot prove a launch."""
    for name in names:
        path = directory / name
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None
        text = read_text_no_symlink(path, max_bytes=_MAX_CONFIG_BYTES)
        if text is None:
            return None
        document = _yaml(text)
        services = document.get("services", {}) if isinstance(document, dict) else None
        return services if isinstance(services, dict) else None
    return {} if optional else None


def _build_fields(build):
    if isinstance(build, str):
        return {"context": build}
    return build if isinstance(build, dict) else {}


def _merge_service(base, override):
    """Compose replaces command and entrypoint, but merges build fields by key."""
    if not isinstance(base, dict) or not isinstance(override, dict):
        return None
    merged = base | override
    if "build" in base and "build" in override:
        merged["build"] = _build_fields(base["build"]) | _build_fields(
            override["build"]
        )
    return merged


def _service_builds(directory):
    base = _services(directory, _COMPOSE_FILES)
    if base is None:
        return
    overrides = _services(directory, _OVERRIDE_FILES, optional=True)
    for name in base | (overrides or {}):
        original = base.get(name, {})
        service = None
        if overrides is not None:
            service = _merge_service(original, overrides.get(name, {}))
        build = _build_context(original if service is None else service)
        if build is not None:
            context, dockerfile = build
            yield context, dockerfile, service


def _local_path(value):
    if not isinstance(value, str) or not value or "$" in value or "\x00" in value:
        return None
    path = Path(value)
    return None if path.is_absolute() or ".." in path.parts else path


def _build_context(service):
    if not isinstance(service, dict) or "extends" in service:
        return None
    build = service.get("build")
    dockerfile = _DOCKERFILE
    if isinstance(build, dict):
        if build.keys() & {"dockerfile_inline", "target"}:
            return None
        dockerfile = build.get("dockerfile", dockerfile)
        build = build.get("context", ".")
    path = _local_path(build)
    file = _local_path(dockerfile)
    if path is None or file is None:
        return None
    return path, str(file)


def _entrypoint_words(value):
    words = _words(value)
    if words and "$" in words[0]:
        return None
    return words


def _service_argv(service, root, dockerfile):
    command = service.get("command")
    if command is not None and (command := _words(command)) is None:
        return []
    if service.get("entrypoint") is None:
        return docker_argv(root, command=command, dockerfile=dockerfile)
    # An explicit Compose entrypoint also discards the image's default CMD.
    entrypoint = _entrypoint_words(service["entrypoint"])
    return [] if entrypoint is None else entrypoint + (command or [])


def _replaces_default(service, root):
    # A separate executable is an independent launch. An override on the
    # image's own entrypoint replaces CMD unless another service inherits it.
    if service is None:
        return True
    entrypoint = service.get("entrypoint")
    if entrypoint is not None:
        words = _entrypoint_words(entrypoint)
        return not words or words == docker_argv(root, command=[])
    return service.get("command") is not None


def compose_commands(directory, project_dirs, *, overridden_defaults=None):
    """Only read Dockerfiles in known source directories of this scan."""
    for context, dockerfile, service in _service_builds(directory):
        root = directory / context
        if root not in project_dirs:
            continue
        if (
            overridden_defaults is not None
            and dockerfile == _DOCKERFILE
            and _replaces_default(service, root)
        ):
            overridden_defaults.add(root)
        if service is not None:
            yield root, _service_argv(service, root, dockerfile)
