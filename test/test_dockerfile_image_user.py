"""SKY-D423: the image a Dockerfile builds starts its program as root.

Reported only when the image's user is known to be root: an explicit
``USER root`` last, or no ``USER`` over a base image known to set none.
Images that hand the program to another user, unknown bases, images that
start nothing, and development, test and action Dockerfiles stay quiet."""

import pytest

from skylos.rules.config.container.dockerfile import scan_dockerfiles

RULE = "SKY-D423"


def _findings(tmp_path, text, name="Dockerfile", files=None):
    dockerfile = tmp_path / name
    dockerfile.parent.mkdir(parents=True, exist_ok=True)
    dockerfile.write_text(text, encoding="utf-8")
    for relative, content in (files or {}).items():
        extra = tmp_path / relative
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text(content, encoding="utf-8")
    return [item for item in scan_dockerfiles(tmp_path) if item["rule_id"] == RULE]


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"app.py\"]\n", 4),
        (
            "FROM golang:1.22 AS build\nRUN go build -o /out/app .\n"
            "FROM alpine:3.20\nCOPY --from=build /out/app /app\nENTRYPOINT [\"/app\"]\n",
            5,
        ),
        (
            "FROM python:3.12 AS base\nRUN pip install flask\n"
            "FROM base\nCOPY . /srv\nCMD flask run\n",
            5,
        ),
        ("FROM docker.io/library/debian:12\nCMD [\"/usr/local/bin/serve\"]\n", 2),
        ("ARG V=3.12\nFROM python:${V}-slim\nENTRYPOINT [\"serve\"]\nCMD [\"--port\", \"80\"]\n", 3),
        ("FROM mcr.microsoft.com/dotnet/aspnet:8.0\nENTRYPOINT [\"dotnet\", \"Web.dll\"]\n", 2),
        ("FROM nvidia/cuda:12.1.1-runtime-ubuntu22.04\nCMD [\"python3\", \"worker.py\"]\n", 2),
        ("FROM gcr.io/distroless/static-debian12\nENTRYPOINT [\"/server\"]\n", 2),
        (
            "FROM node:20\nRUN useradd app\nUSER app\nRUN npm ci\nUSER root\n"
            "CMD [\"node\", \"server.js\"]\n",
            5,
        ),
        ("FROM ubuntu:24.04\nUSER 0:0\nCMD [\"/srv/run\"]\n", 2),
        (
            (
                "FROM golang:1.22 AS build\nRUN go build -o /out/app .\n"
                "FROM scratch\nCOPY --from=build /out/app /app\nENTRYPOINT [\"/app\"]\n"
            ),
            5,
        ),
        ("FROM ubuntu:24.04\nUSER 00:0\nCMD [\"/srv/run\"]\n", 2),
        ("FROM alpine\nRUN apk add --no-cache su-exec\nCMD [\"/app\"]\n", 3),
        ("FROM alpine\nCMD [\"su-exec\", \"0:0\", \"/app\"]\n", 2),
        ("FROM alpine\nCMD gosu app /setup && exec /app\n", 2),
        ("FROM alpine\nCMD /app || exec gosu app /fallback\n", 2),
        ('FROM alpine\nENV APP_USER=root\nCMD exec gosu "$APP_USER" /app\n', 3),
        ("FROM alpine\nCMD [\"serve\", \"--user\", \"app\"]\n", 2),
        ("FROM alpine\nCMD [\"serve\", \"nginx\"]\n", 2),
        ("FROM alpine\nCMD [\"nginx\"]\nCMD [\"/app\"]\n", 3),
        (
            "FROM alpine AS base\nCMD [\"nginx\"]\nFROM base\nENTRYPOINT [\"/app\"]\n",
            4,
        ),
        ("FROM alpine\nENTRYPOINT [\"/app\"]\nCMD [\"nginx\"]\n", 2),
        ('FROM alpine\nENTRYPOINT ["tini", "--"]\nCMD ["/app"]\n', 2),
    ],
)
def test_an_image_known_to_run_as_root_is_reported(tmp_path, text, line):
    findings = _findings(tmp_path, text)
    assert [item["line"] for item in findings] == [line]
    assert findings[0]["severity"] == "LOW"
    assert "root" in findings[0]["message"]


@pytest.mark.parametrize(
    "text",
    [
        "FROM python:3.12\nRUN useradd -r app\nUSER app\nCMD [\"python\", \"app.py\"]\n",
        "FROM python:3.12\nUSER 10001:10001\nCMD [\"python\", \"app.py\"]\n",
        "FROM python:3.12\nARG APP_UID=1000\nUSER ${APP_UID}\nCMD [\"python\", \"app.py\"]\n",
        "FROM python:3.12 AS base\nUSER app\nFROM base\nCMD [\"python\", \"app.py\"]\n",
        "FROM example.org/team/python-base:3\nCMD [\"python\", \"app.py\"]\n",
        "ARG BASE=python:3.12\nFROM ${BASE}\nCMD [\"python\", \"app.py\"]\n",
        "FROM scratch\nCOPY app /app\nUSER 10001\nENTRYPOINT [\"/app\"]\n",
        "FROM gcr.io/distroless/static-debian12:nonroot\nENTRYPOINT [\"/server\"]\n",
        "FROM mcr.microsoft.com/dotnet/aspnet:8.0-jammy-chiseled\nENTRYPOINT [\"dotnet\", \"a.dll\"]\n",
        "FROM python:3.12\nRUN pip install flask\n",
        "FROM python:3.12 AS build\nCMD [\"python\"]\nFROM alpine:3.20\nCOPY --from=build /x /x\n",
        "FROM alpine:3.20\nCMD [\"su-exec\", \"app\", \"/srv/run\"]\n",
        "FROM debian:12\nRUN apt-get install -y supervisor\nCMD [\"supervisord\", \"-n\"]\n",
        "FROM debian:12\nRUN apt-get install -y nginx\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n",
        "FROM php:8.3-fpm\nCMD [\"php-fpm\"]\n",
        'FROM alpine\nENTRYPOINT ["su-exec", "app", "/srv/run"]\nCMD ["--listen"]\n',
        'FROM alpine\nCMD ["runuser", "-u", "app", "--", "/srv/run"]\n',
        'FROM alpine\nCMD ["sh", "-ec", "exec gosu app /srv/run"]\n',
        "FROM alpine\nCMD /setup && exec gosu app /srv/run\n",
        'FROM alpine\nENTRYPOINT ["tini", "--"]\nCMD ["gosu", "app", "/srv/run"]\n',
        'FROM alpine\nENTRYPOINT ["dumb-init", "--", "gosu", "app", "/srv/run"]\n',
        'FROM alpine\nENTRYPOINT []\nCMD []\n',
        "FROM python:3.12\n# skylos: ignore[SKY-D423] drops to uid 1000 in main()\nCMD [\"python\", \"app.py\"]\n",
    ],
)
def test_an_image_not_known_to_run_as_root_is_quiet(tmp_path, text):
    assert _findings(tmp_path, text) == []


START = "FROM python:3.12\nCOPY docker/entrypoint.sh /entrypoint.sh\nENTRYPOINT [\"/entrypoint.sh\"]\n"


def test_a_copied_start_script_that_hands_off_is_quiet(tmp_path):
    script = '#!/bin/sh\nchown -R app /data\nexec gosu app "$@"\n'
    assert _findings(tmp_path, START, files={"docker/entrypoint.sh": script}) == []


def test_a_copied_start_script_found_from_a_parent_folder_is_read(tmp_path):
    text = "FROM python:3.12\nWORKDIR /app\nCOPY . .\nCMD [\"sh\", \"bin/start.sh\"]\n"
    script = '#!/bin/sh\nexec setpriv --reuid=1000 --regid=1000 --clear-groups "$@"\n'
    files = {"service/bin/start.sh": script}
    assert _findings(tmp_path, text, name="service/Dockerfile", files=files) == []


def test_a_copied_start_script_this_scan_cannot_read_is_quiet(tmp_path):
    assert _findings(tmp_path, START) == []


def test_a_copied_start_script_that_keeps_root_is_reported(tmp_path):
    script = '#!/bin/sh\n# exec gosu app "$@" was removed\nmkdir -p /data\nexec "$@"\n'
    findings = _findings(tmp_path, START, files={"docker/entrypoint.sh": script})
    assert [item["line"] for item in findings] == [3]


def test_a_quoted_handoff_in_a_copied_script_is_just_text(tmp_path):
    script = '#!/bin/sh\nprintf "Starting gosu mode\\n"\nexec "$@"\n'
    findings = _findings(tmp_path, START, files={"docker/entrypoint.sh": script})
    assert [item["line"] for item in findings] == [3]


@pytest.mark.parametrize(
    "name",
    [
        ".devcontainer/Dockerfile",
        "tests/integration/Dockerfile",
        "examples/basic/Dockerfile",
        "Dockerfile.dev",
        "dev.Dockerfile",
        "docker/test.Dockerfile",
    ],
)
def test_development_test_and_ci_dockerfiles_are_quiet(tmp_path, name):
    text = "FROM python:3.12\nCMD [\"python\", \"app.py\"]\n"
    assert _findings(tmp_path, text, name=name) == []


ACTION_IMAGE = "FROM alpine:3.20\nCOPY entrypoint.sh /entrypoint.sh\nENTRYPOINT [\"/entrypoint.sh\"]\n"


def test_a_container_action_image_is_quiet(tmp_path):
    files = {"action.yml": "runs:\n  using: 'docker'\n  image: Dockerfile\n", "entrypoint.sh": "#!/bin/sh\n"}
    assert _findings(tmp_path, ACTION_IMAGE, files=files) == []


def test_a_container_action_can_refer_to_its_dockerfile_in_a_subfolder(tmp_path):
    files = {"action.yml": "runs: {using: docker, image: docker/Dockerfile}\n"}
    assert _findings(tmp_path, "FROM alpine\nCMD serve\n", "docker/Dockerfile", files) == []


def test_a_dockerfile_under_github_can_be_unrelated_to_an_action(tmp_path):
    name = ".github/service/Dockerfile"
    files = {".github/service/action.yml": "runs: {using: docker, image: docker://alpine}\n"}
    assert [
        item["line"] for item in _findings(tmp_path, "FROM alpine\nCMD serve\n", name, files)
    ] == [2]


def test_an_image_beside_a_composite_action_is_still_reported(tmp_path):
    files = {"action.yml": "runs:\n  using: composite\n  steps: []\n", "entrypoint.sh": "#!/bin/sh\n"}
    assert [item["line"] for item in _findings(tmp_path, ACTION_IMAGE, files=files)] == [3]


def test_a_production_dockerfile_beside_a_dev_one_is_still_reported(tmp_path):
    text = "FROM python:3.12\nCMD [\"python\", \"app.py\"]\n"
    (tmp_path / "Dockerfile.dev").write_text(text, encoding="utf-8")
    findings = _findings(tmp_path, text, name="deploy/Dockerfile.prod")
    assert [(item["file"].endswith("Dockerfile.prod"), item["line"]) for item in findings] == [
        (True, 2)
    ]


def test_a_start_script_reached_through_a_link_outside_the_scan_is_not_read(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "entrypoint.sh").write_text("#!/bin/sh\nexec \"$@\"\n", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "docker").symlink_to(outside, target_is_directory=True)
    (project / "Dockerfile").write_text(START, encoding="utf-8")
    assert [item for item in scan_dockerfiles(project) if item["rule_id"] == RULE] == []


def test_compiled_binary_under_copy_dot_is_still_reported(tmp_path):
    text = (
        "FROM golang:1.22\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        "RUN go build -o bin/server ./cmd/server\n"
        'CMD ["./bin/server"]\n'
    )
    assert [item["line"] for item in _findings(tmp_path, text)] == [5]


def test_heredoc_python_from_line_does_not_spoof_stage(tmp_path):
    text = (
        "FROM python:3.12-slim\n"
        "RUN <<EOF\n"
        "python3 -c '\n"
        "from pathlib import Path\n"
        "print(Path(\".\"))\n"
        "'\n"
        "EOF\n"
        'CMD ["python", "app.py"]\n'
    )
    assert [item["line"] for item in _findings(tmp_path, text)] == [8]


def test_su_with_flags_and_uppercase_scratch(tmp_path):
    su_handoff = 'FROM alpine:3.20\nCMD ["su", "-", "app", "-c", "serve"]\n'
    su_root = 'FROM alpine:3.20\nCMD ["su", "-", "root", "-c", "serve"]\n'
    scratch_upper = 'FROM SCRATCH\nCOPY server /server\nENTRYPOINT ["/server"]\n'
    assert _findings(tmp_path, su_handoff) == []
    assert [item["line"] for item in _findings(tmp_path, su_root)] == [2]
    assert [item["line"] for item in _findings(tmp_path, scratch_upper)] == [3]
