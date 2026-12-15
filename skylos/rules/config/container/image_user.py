"""SKY-D423: the image a Dockerfile builds starts its program as root.

The last stage is the image. Its user is the last ``USER`` of that stage,
else of the earlier stage it is built ``FROM``, else the base image's own.
Only base images known to set no user (official language and distribution
images, CUDA, root distroless and .NET images) count as root; any other base
may set its own user, so it is not judged. The Dockerfile must also start a
program itself (``CMD`` or ``ENTRYPOINT`` in the image's stages): base
images, build-only images and images whose command is given elsewhere are
not judged.

Some images start as root on purpose and give the program another user:
through ``gosu``, ``su-exec``, ``setpriv``, ``runuser``, ``chpst`` or ``su``,
under a supervisor (s6, supervisord, runit), or as a server whose master gives
its workers an unprivileged user (nginx, Apache, PHP-FPM). Those are left
alone, also when the hand-off sits in a
start script copied from the build context; a copied start script this scan
cannot read is treated the same way. GitHub container actions, which must
run as root, development containers, test and example folders, and
Dockerfiles named for development or tests are not judged.
"""

from __future__ import annotations

import json
import posixpath
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.rules.config.cicd.shell_text import logical_lines, statements
from skylos.rules.config.cicd.yaml_source import load_yaml_with_locations

RULE = "SKY-D423"

# Official images that declare no USER, so their containers start as root.
_ROOT_BASE_IMAGES = frozenset(
    {
        "almalinux",
        "alpine",
        "amazoncorretto",
        "amazonlinux",
        "archlinux",
        "buildpack-deps",
        "busybox",
        "centos",
        "clojure",
        "dart",
        "debian",
        "eclipse-temurin",
        "elixir",
        "erlang",
        "fedora",
        "gcc",
        "golang",
        "gradle",
        "haskell",
        "ibmjava",
        "julia",
        "maven",
        "node",
        "nvidia/cuda",
        "openjdk",
        "oraclelinux",
        "perl",
        "php",
        "python",
        "r-base",
        "rockylinux",
        "ruby",
        "rust",
        "sapmachine",
        "swift",
        "ubuntu",
    }
)
# Image families whose tag says which user they run as.
_TAGGED_FAMILIES = (
    ("gcr.io/distroless/", re.compile(r"nonroot")),
    ("mcr.microsoft.com/dotnet/", re.compile(r"chiseled|distroless")),
)
_DOCKER_HUB_PREFIXES = (
    "docker.io/library/",
    "index.docker.io/library/",
    "public.ecr.aws/docker/library/",
    "docker.io/",
    "library/",
)
_ROOT_USER_RE = re.compile(r"^(?:root|0+)(?::\S*)?$")
_LITERAL_USER_RE = re.compile(r"[a-zA-Z0-9_][\w.-]*(?::[a-zA-Z0-9_][\w.-]*)?", re.ASCII)
_POSITIONAL_USER_TOOLS = {"gosu", "su-exec", "setuidgid", "s6-setuidgid", "su"}
_USER_OPTIONS = {
    "chpst": {"-u"},
    "runuser": {"-u", "--user"},
    "setpriv": {"--reuid"},
    "sudo": {"-u", "--user"},
}
_SERVICE_LAUNCHER_RE = re.compile(
    r"s6-svscan|supervisord|runit|runsvdir|nginx|httpd|apache2|apache2-foreground|"
    r"apache2ctl|php-fpm[\d.]*"
)
_SCRIPT_SUFFIXES = (".sh", ".bash")
_SHELL_SHEBANG_RE = re.compile(r"#!\s*\S*/(?:env\s+)?(?:ba|da|a|k|z)?sh\b")
_SHELL_PROGRAMS = {"sh", "bash", "dash", "ash", "ksh", "zsh"}
_SHELL_COMMAND_RE = re.compile(r"-[a-z]*c[a-z]*$")
_FORWARDING_INIT = {"tini", "dumb-init"}
MAX_SCRIPT_BYTES = 256_000
_NON_IMAGE_DIRS = frozenset(
    {
        ".devcontainer",
        "__fixtures__",
        "__tests__",
        "cypress",
        "demo",
        "demos",
        "doc",
        "docs",
        "e2e",
        "example",
        "examples",
        "fixtures",
        "hack",
        "playwright",
        "sample",
        "samples",
        "test",
        "test-data",
        "testdata",
        "testing",
        "tests",
    }
)
_NON_IMAGE_NAME_PARTS = frozenset(
    {"ci", "debug", "dev", "devcontainer", "development", "e2e", "local", "test", "testing", "tests"}
)


# The instructions that start the program, in the order they take effect.
_START_FIELDS = {"ENTRYPOINT": "entrypoint", "CMD": "command"}


@dataclass
class _Stage:
    base: str
    alias: str | None
    user: tuple[int, str] | None = None
    entrypoint: tuple[int, str] | None = None
    command: tuple[int, str] | None = None
    workdir: str = "/"
    copies: list[tuple[list[str], str]] = field(default_factory=list)

    def add(self, line: int, instruction: str, body: str) -> None:
        if instruction == "USER":
            self.user = (line, body)
        elif instruction in _START_FIELDS:
            setattr(self, _START_FIELDS[instruction], (line, body))
        elif instruction == "WORKDIR" and body:
            self.workdir = posixpath.join(self.workdir, body)
        elif instruction in {"COPY", "ADD"}:
            self._copy(self._copy_words(body))

    def _copy(self, words: list[str]) -> None:
        if len(words) < 2:
            return
        destination = words[-1]
        folder = destination.endswith("/") or destination in {".", "./"}
        placed = posixpath.normpath(posixpath.join(self.workdir, destination))
        self.copies.append((words[:-1], placed + ("/" if folder else "")))

    @staticmethod
    def _copy_words(body: str) -> list[str]:
        """Source and destination words of a COPY or ADD from the build context."""
        body = body.strip()
        if body.startswith("["):
            try:
                words = json.loads(body)
            except ValueError:
                return []
            return [word for word in words if isinstance(word, str)]
        words = body.split()
        if any(word.startswith("--from") for word in words):
            return []
        return [word for word in words if not word.startswith("--")]

    @staticmethod
    def _match_copy(sources: list[str], destination: str, target: str) -> tuple[str, bool] | None:
        folder = destination.endswith("/") or len(sources) > 1
        base = destination.rstrip("/")
        for source in sources:
            name = source.rstrip("/").rsplit("/", 1)[-1]
            if (base + "/" + name if folder else destination) == target:
                return source, True
            copies_folder = source.endswith("/") or source in {".", "./"}
            if copies_folder and target.startswith(base + "/"):
                return posixpath.join(source, target[len(base) + 1 :]), False
        return None

    def placed_source(self, target: str) -> tuple[str, bool] | None:
        for sources, destination in reversed(self.copies):
            placed = self._match_copy(sources, destination, target)
            if placed is not None:
                return placed
        return None


def _stages(instructions) -> list[_Stage]:
    stages: list[_Stage] = []
    named_stages: dict[str, _Stage] = {}
    for line, instruction, body in instructions:
        if instruction == "FROM":
            words = [word for word in body.split() if not word.startswith("--")]
            if not words:
                return []
            alias = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else None
            parent = named_stages.get(words[0].lower())
            stage = _Stage(base=words[0], alias=alias, workdir=parent.workdir if parent else "/")
            stages.append(stage)
            if alias is not None:
                named_stages[alias] = stage
        elif stages:
            stages[-1].add(line, instruction, body.strip())
    return stages


def _chain(stages: list[_Stage]) -> list[_Stage]:
    """The last stage and the stages it is built from, nearest first."""
    chain = [stages[-1]]
    while True:
        base = chain[-1].base.lower()
        earlier = [
            stage
            for stage in stages[: stages.index(chain[-1])]
            if stage.alias is not None and stage.alias == base
        ]
        if not earlier:
            return chain
        chain.append(earlier[-1])


def _base_runs_as_root(image: str) -> bool:
    """True only for a base image known to set no user."""
    if image.lower() == "scratch":
        return True
    name, _, tag = image.partition("@")[0].partition(":")
    name = name.lower()
    if "$" in name:
        return False
    for prefix in _DOCKER_HUB_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    for family, non_root_tag in _TAGGED_FAMILIES:
        if name.startswith(family):
            return "$" not in tag and non_root_tag.search(tag.lower()) is None
    return name in _ROOT_BASE_IMAGES


def _is_image_definition(path: Path, root: Path | None) -> bool:
    try:
        relative = path.relative_to(root) if root is not None else Path(path.name)
    except ValueError:
        relative = Path(path.name)
    if any(part.lower() in _NON_IMAGE_DIRS for part in relative.parts[:-1]):
        return False
    words = re.split(r"[._-]", path.name.lower())
    return not (_NON_IMAGE_NAME_PARTS & set(words))


def _is_action_image(path: Path, root: Path | None) -> bool:
    """Whether action metadata in scope names this Dockerfile as its image."""
    for directory in path.parents:
        for name in ("action.yml", "action.yaml"):
            text = read_text_no_symlink(directory / name, max_bytes=MAX_SCRIPT_BYTES)
            if text is not None and _action_image_path(text, path.relative_to(directory)):
                return True
        if directory == root or root not in directory.parents:
            break
    return False


def _action_image_path(text: str, path: Path) -> bool:
    parsed = load_yaml_with_locations(text)
    if parsed is None:
        return False
    data, _ = parsed
    runs = data.get("runs")
    if not isinstance(runs, dict) or runs.get("using") != "docker":
        return False
    image = runs.get("image")
    return isinstance(image, str) and posixpath.normpath(image) == path.as_posix()


def _copied_source(chain: list[_Stage], target: str) -> tuple[str, bool] | None:
    """``(source, explicit)`` for the build-context path a COPY put at ``target``."""
    for stage in chain:
        placed = stage.placed_source(target)
        if placed is not None:
            return placed
    return None


def _script_text(source: str, path: Path, root: Path | None) -> str | None:
    """The copied file's text, looked up from the Dockerfile's folder up to
    the scanned folder, because the build context is not known."""
    relative = posixpath.normpath(source)
    if relative.startswith(("/", "..")):
        return None
    folder = path.parent
    top = root if root is not None else folder
    candidate = folder / relative
    while not candidate.is_file():
        if folder == top or top not in folder.parents:
            return None
        folder = folder.parent
        candidate = folder / relative
    if top not in candidate.resolve().parents:
        return None
    return read_text_no_symlink(candidate, max_bytes=MAX_SCRIPT_BYTES, encoding="utf-8")


def _may_be_script(token: str) -> bool:
    """A path, or a name ending in a shell suffix, that is not another kind of file."""
    suffix = posixpath.splitext(token)[1]
    return suffix in {"", *_SCRIPT_SUFFIXES} and ("/" in token or bool(suffix))


def _shell_commands(text: str) -> Iterator[list[str]]:
    for line in logical_lines(text):
        for connector, part in statements(line):
            try:
                words = shlex.split(part)
            except ValueError:
                continue
            if words:
                yield [] if connector in {"||", "|", "&"} else words


def _start_commands(text: str) -> Iterator[list[str]]:
    if text.startswith("["):
        try:
            words = json.loads(text)
        except ValueError:
            return
        if isinstance(words, list) and words and all(isinstance(word, str) for word in words):
            yield words
        return
    yield from _shell_commands(text)


def _non_root_user(user: str) -> bool:
    return _LITERAL_USER_RE.fullmatch(user) is not None and _ROOT_USER_RE.fullmatch(user) is None


def _option_user(args: list[str], options: set[str]) -> str:
    for index, arg in enumerate(args):
        option, equals, value = arg.partition("=")
        if option in options:
            if equals:
                return value
            return args[index + 1] if index + 1 < len(args) else ""
        if arg == "--":
            break
    return ""


def _su_target_user(args: list[str]) -> str:
    """Target username in ``su [-l|-] [-s shell] <user> ...``, or empty."""
    value_flags = {"-c", "--command", "-s", "--shell", "-g", "--group", "-G", "--supp-group"}
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            return args[index + 1] if index + 1 < len(args) else ""
        if arg in value_flags:
            index += 2
            continue
        if arg == "-" or arg.startswith("-"):
            index += 1
            continue
        return arg
    return ""


def _command_hands_off(words: list[str]) -> bool:
    program, *args = words
    name = posixpath.basename(program)
    if name == "su":
        return _non_root_user(_su_target_user(args))
    if name in _POSITIONAL_USER_TOOLS:
        return bool(args and _non_root_user(args[0]))
    if name in _USER_OPTIONS:
        return _non_root_user(_option_user(args, _USER_OPTIONS[name]))
    return program == "/init" or _SERVICE_LAUNCHER_RE.fullmatch(name) is not None


def _launch_command(commands: Iterator[list[str]]) -> list[str]:
    """Use the initial process replacement or the last simple command."""
    first = next(commands, [])
    if first[:1] == ["exec"]:
        return [] if next(commands, None) == [] else first[1:]
    last = first
    for command in commands:
        last = command
    return last[1:] if last[:1] == ["exec"] else last


def _script_hands_off(token: str, script: str | None, *, via_shell: bool = False) -> bool:
    if script is None:
        return via_shell or token.endswith(_SCRIPT_SUFFIXES)
    if not (token.endswith(_SCRIPT_SUFFIXES) or _SHELL_SHEBANG_RE.match(script)):
        return False
    command = _launch_command(_shell_commands(script))
    return bool(command and _command_hands_off(command))


def _start_script(words: list[str]) -> tuple[str, bool]:
    program, *args = words
    if posixpath.basename(program) in _SHELL_PROGRAMS:
        return (args[0] if args else ""), True
    return program, False


def _startup_command(text: str) -> list[str]:
    command = _launch_command(_start_commands(text))
    if not command:
        return []
    program, *args = command
    if (
        posixpath.basename(program) in _SHELL_PROGRAMS
        and len(args) >= 2
        and _SHELL_COMMAND_RE.fullmatch(args[0])
    ):
        return _launch_command(_shell_commands(args[1]))
    return command


def _hands_off(chain: list[_Stage], start: str, path: Path, root: Path | None) -> bool:
    command = _startup_command(start)
    if not command:
        return False
    if _command_hands_off(command):
        return True
    token, via_shell = _start_script(command)
    if not _may_be_script(token):
        return False
    placed = _copied_source(chain, posixpath.normpath(posixpath.join(chain[0].workdir, token)))
    if placed is None:
        return False
    source, _explicit = placed
    return not {"*", "$"} & set(source) and _script_hands_off(
        token, _script_text(source, path, root), via_shell=via_shell
    )


def _forwarded_command(entrypoint: str, default_command: str) -> str:
    if not entrypoint.startswith("["):
        return entrypoint
    words = next(_start_commands(entrypoint), [])
    if not words or posixpath.basename(words[0]) not in _FORWARDING_INIT or "--" not in words:
        return entrypoint
    command = words[words.index("--") + 1 :]
    return json.dumps(command) if command else default_command


def _effective_start(chain: list[_Stage]) -> tuple[int, str, str] | None:
    entrypoint = command = None
    for stage in reversed(chain):
        if stage.entrypoint is not None:
            entrypoint = stage.entrypoint
            command = None
        if stage.command is not None:
            command = stage.command
    if entrypoint is not None and any(_start_commands(entrypoint[1])):
        line, body = entrypoint
        return line, "ENTRYPOINT", _forwarded_command(body, command[1] if command else "")
    if command is not None and any(_start_commands(command[1])):
        return command[0], "CMD", command[1]
    return None


def _root_user(chain: list[_Stage], start: tuple[int, str]) -> tuple[int, str] | None:
    user = next((stage.user for stage in chain if stage.user is not None), None)
    if user is not None:
        line, name = user
        message = (
            f"The image switches back to USER {name} and starts its program "
            "as root. A flaw in the program then gives root inside the "
            "container. Add a non-root user and make it the last USER."
        )
        return (line, message) if _ROOT_USER_RE.match(name) else None
    base = chain[-1].base
    line, kind = start
    message = (
        f"The image sets no USER, so its {kind} runs as root, the user of "
        f"its base image {base}. A flaw in the program then gives root inside "
        "the container. Add a non-root user and switch to it with USER before "
        "the program starts."
    )
    return (line, message) if _base_runs_as_root(base) else None


def root_image_start(
    instructions, path: Path, root: Path | None
) -> tuple[int, str] | None:
    """``(line, message)`` when the image starts its program as root."""
    if not _is_image_definition(path, root) or _is_action_image(path, root):
        return None
    stages = _stages(instructions)
    chain = _chain(stages) if stages else []
    start = _effective_start(chain)
    if start is None:
        return None
    line, kind, body = start
    if _hands_off(chain, body, path, root):
        return None
    return _root_user(chain, (line, kind))
