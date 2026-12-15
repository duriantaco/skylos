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
        "FROM scratch\nCOPY app /app\nENTRYPOINT [\"/app\"]\n",
        "FROM gcr.io/distroless/static-debian12:nonroot\nENTRYPOINT [\"/server\"]\n",
        "FROM mcr.microsoft.com/dotnet/aspnet:8.0-jammy-chiseled\nENTRYPOINT [\"dotnet\", \"a.dll\"]\n",
        "FROM python:3.12\nRUN pip install flask\n",
        "FROM python:3.12 AS build\nCMD [\"python\"]\nFROM alpine:3.20\nCOPY --from=build /x /x\n",
        "FROM debian:12\nRUN apt-get install -y gosu\nENTRYPOINT [\"/entrypoint.sh\"]\n",
        "FROM alpine:3.20\nCMD [\"su-exec\", \"app\", \"/srv/run\"]\n",
        "FROM debian:12\nRUN apt-get install -y supervisor\nCMD [\"supervisord\", \"-n\"]\n",
        "FROM debian:12\nRUN apt-get install -y nginx\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n",
        "FROM php:8.3-fpm\nCMD [\"php-fpm\"]\n",
        "FROM node:20\nCMD [\"node\", \"server.js\", \"--user\", \"app\"]\n",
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


@pytest.mark.parametrize(
    "name",
    [
        ".devcontainer/Dockerfile",
        "tests/integration/Dockerfile",
        "examples/basic/Dockerfile",
        "Dockerfile.dev",
        "dev.Dockerfile",
        "docker/test.Dockerfile",
        ".github/actions/lint/Dockerfile",
    ],
)
def test_development_test_and_ci_dockerfiles_are_quiet(tmp_path, name):
    text = "FROM python:3.12\nCMD [\"python\", \"app.py\"]\n"
    assert _findings(tmp_path, text, name=name) == []


ACTION_IMAGE = "FROM alpine:3.20\nCOPY entrypoint.sh /entrypoint.sh\nENTRYPOINT [\"/entrypoint.sh\"]\n"


def test_a_container_action_image_is_quiet(tmp_path):
    files = {"action.yml": "runs:\n  using: 'docker'\n  image: Dockerfile\n", "entrypoint.sh": "#!/bin/sh\n"}
    assert _findings(tmp_path, ACTION_IMAGE, files=files) == []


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
