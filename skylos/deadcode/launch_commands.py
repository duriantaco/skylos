"""Literal commands that start Python services. No command is executed."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.rules.ai_defect.environment_dependencies import (
    _dockerfile_instructions,
    _exec_form,
    _yaml,
)

_MAX_CONFIG_BYTES = 1_000_000


def _shell_argv(body):
    if any(char in body for char in "`;&|<>"):
        return []
    try:
        words = shlex.split(body, comments=True)
    except ValueError:
        return []
    return words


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


def docker_argv(directory, *, command=None):
    """Resolve the final stage, including a Compose command override."""
    raw = read_text_no_symlink(directory / "Dockerfile", max_bytes=_MAX_CONFIG_BYTES)
    if not raw:
        return command or []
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


def procfile_commands(directory):
    text = read_text_no_symlink(directory / "Procfile", max_bytes=_MAX_CONFIG_BYTES)
    for line in (text or "").splitlines():
        process, sep, body = line.partition(":")
        if sep and re.fullmatch(r"[a-zA-Z0-9_-]+", process):
            words = _shell_argv(body)
            yield words[1:] if words[:1] == ["exec"] else words


def _words(value):
    if isinstance(value, list) and all(isinstance(word, str) for word in value):
        return value
    if isinstance(value, str):
        try:
            return shlex.split(value)
        except ValueError:
            return None
    return None


def _services(directory):
    for name in (
        "compose.yaml",
        "compose.yml",
        "docker-compose.yaml",
        "docker-compose.yml",
    ):
        text = read_text_no_symlink(directory / name, max_bytes=_MAX_CONFIG_BYTES)
        if not text:
            continue
        document = _yaml(text)
        services = document.get("services") if isinstance(document, dict) else None
        if isinstance(services, dict):
            return services.values()
        break
    return ()


def _build_context(service):
    if not isinstance(service, dict) or "extends" in service:
        return None
    build = service.get("build")
    if isinstance(build, dict):
        if build.keys() & {"dockerfile", "dockerfile_inline", "target"}:
            return None
        build = build.get("context", ".")
    if not isinstance(build, str) or not build or "$" in build:
        return None
    path = Path(build)
    return None if path.is_absolute() or ".." in path.parts else path


def compose_commands(directory, project_dirs):
    """Only read Dockerfiles in known source directories of this scan."""
    for service in _services(directory):
        context = _build_context(service)
        if context is None or (root := directory / context) not in project_dirs:
            continue
        command = _words(service.get("command", []))
        if command is None:
            continue
        if service.get("entrypoint") is None:
            if command:
                yield root, docker_argv(root, command=command)
        elif (entrypoint := _words(service["entrypoint"])) is not None:
            yield root, entrypoint + command
