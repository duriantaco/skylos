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
under a supervisor (s6, supervisord, runit), as a server whose master gives
its workers an unprivileged user (nginx, Apache, PHP-FPM), or with a
``--user`` option. Those are left alone, also when the hand-off sits in a
start script copied from the build context; a copied start script this scan
cannot read is treated the same way. GitHub container actions, which must
run as root, development containers, test and example folders, and
Dockerfiles named for development or tests are not judged.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink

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
_ROOT_USER_RE = re.compile(r"^(?:root|0)(?::\S*)?$")
# Programs that start as root to run the real program as another user, and
# process supervisors whose services choose their own user: an image that
# installs or starts one is not judged.
_HAND_OFF_TOOLS_RE = re.compile(
    r"(?<![\w-])(?:gosu|su-exec|setpriv|runuser|setuidgid|chpst|s6(?:-[\w-]+)?"
    r"|supervisor|supervisord|runit|runsvdir)(?![\w-])"
)
# The same hand-off written into the start command or the script it runs, and
# servers whose master process gives its workers an unprivileged user.
_HAND_OFF_COMMAND_RE = re.compile(
    r"(?<![\w.-])(?:su|sudo|nginx|httpd|apache2|apache2-foreground|apache2ctl|php-fpm[\d.]*)(?![\w.-])"
    r"|--(?:user|uid|userspec)\b"
    r"|(?:^|[\s\"'\[,])/init(?:[\s\"'\],]|$)"
)
_SCRIPT_TOKEN_RE = re.compile(r"[\w./-]+")
_DOCKER_ACTION_RE = re.compile(r"^\s*using:\s*[\"']?docker[\"']?\s*(?:#.*)?$", re.M)
_SCRIPT_SUFFIXES = (".sh", ".bash")
_SHELL_SHEBANG_RE = re.compile(r"#!\s*\S*/(?:env\s+)?(?:ba|da|a|k|z)?sh\b")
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
    entrypoint: int | None = None
    command: int | None = None
    run_texts: list[str] = field(default_factory=list)
    start_texts: list[str] = field(default_factory=list)
    workdir: str = "/"
    copies: list[tuple[list[str], str]] = field(default_factory=list)

    def add(self, line: int, instruction: str, body: str) -> None:
        if instruction == "USER":
            self.user = (line, body)
        elif instruction in _START_FIELDS:
            setattr(self, _START_FIELDS[instruction], line)
            self.start_texts.append(body)
        elif instruction == "RUN":
            self.run_texts.append(body)
        elif instruction == "WORKDIR" and body:
            self.workdir = posixpath.join(self.workdir, body)
        elif instruction in {"COPY", "ADD"}:
            self._copy(_copy_words(body))

    def _copy(self, words: list[str]) -> None:
        if len(words) < 2:
            return
        destination = words[-1]
        folder = destination.endswith("/") or destination in {".", "./"}
        placed = posixpath.normpath(posixpath.join(self.workdir, destination))
        self.copies.append((words[:-1], placed + ("/" if folder else "")))


def _stages(instructions) -> list[_Stage]:
    stages: list[_Stage] = []
    for line, instruction, body in instructions:
        if instruction == "FROM":
            words = [word for word in body.split() if not word.startswith("--")]
            if not words:
                return []
            alias = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else None
            stages.append(_Stage(base=words[0], alias=alias))
        elif stages:
            stages[-1].add(line, instruction, body.strip())
    return stages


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
    """A GitHub Docker container action, which must run as root: the image
    of an ``action.yml`` beside it that runs ``using: docker``, or any
    Dockerfile under ``.github``."""
    if root is not None and ".github" in path.relative_to(root).parts[:-1]:
        return True
    for name in ("action.yml", "action.yaml"):
        text = read_text_no_symlink(path.parent / name, max_bytes=MAX_SCRIPT_BYTES)
        if text is not None and _DOCKER_ACTION_RE.search(text):
            return True
    return False


def _placed_source(sources: list[str], destination: str, target: str) -> str | None:
    folder = destination.endswith("/") or len(sources) > 1
    base = destination.rstrip("/")
    for source in sources:
        name = source.rstrip("/").rsplit("/", 1)[-1]
        if (base + "/" + name if folder else destination) == target:
            return source
        copies_folder = source.endswith("/") or source in {".", "./"}
        if copies_folder and target.startswith(base + "/"):
            return posixpath.join(source, target[len(base) + 1 :])
    return None


def _copied_source(chain: list[_Stage], target: str) -> str | None:
    """The build-context path a COPY put at ``target``, if one did."""
    for stage in chain:
        for sources, destination in reversed(stage.copies):
            source = _placed_source(sources, destination, target)
            if source is not None:
                return source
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


def _start_scripts(chain: list[_Stage]):
    """``(token, source)`` for each start-command word that names a file
    copied from the build context and could be a shell script."""
    workdir = next((stage.workdir for stage in chain if stage.workdir != "/"), "/")
    texts = " ".join(text for stage in chain for text in stage.start_texts)
    for token in filter(_may_be_script, _SCRIPT_TOKEN_RE.findall(texts)):
        source = _copied_source(chain, posixpath.normpath(posixpath.join(workdir, token)))
        if source is not None and not {"*", "$"} & set(source):
            yield token, source


def _script_hands_off(token: str, script: str | None) -> bool:
    if script is None:
        return True
    if not (token.endswith(_SCRIPT_SUFFIXES) or _SHELL_SHEBANG_RE.match(script)):
        return False
    body = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    return bool(_HAND_OFF_TOOLS_RE.search(body) or _HAND_OFF_COMMAND_RE.search(body))


def _start_script_hands_off(chain: list[_Stage], path: Path, root: Path | None) -> bool:
    """True when the program starts through a copied shell script that hands
    off to another user, or through one this scan cannot read."""
    return any(
        _script_hands_off(token, _script_text(source, path, root))
        for token, source in _start_scripts(chain)
    )


def _hands_off(chain: list[_Stage], path: Path, root: Path | None) -> bool:
    return (
        any(
            _HAND_OFF_TOOLS_RE.search(text)
            for stage in chain
            for text in (*stage.run_texts, *stage.start_texts)
        )
        or any(
            _HAND_OFF_COMMAND_RE.search(text) for stage in chain for text in stage.start_texts
        )
        or _start_script_hands_off(chain, path, root)
    )


def _starts(chain: list[_Stage]) -> list[tuple[int, str]]:
    return [
        (getattr(stage, name), kind)
        for stage in chain
        for kind, name in _START_FIELDS.items()
        if getattr(stage, name) is not None
    ]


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
    starts = _starts(chain)
    if not starts or _hands_off(chain, path, root):
        return None
    return _root_user(chain, starts[0])
