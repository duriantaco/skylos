"""SKY-D329 in a Dockerfile: removing a folder an earlier COPY of the same
stage filled deletes only the image's own copies. Any other absolute path
keeps the finding."""

import pytest

from skylos.rules.config.container.dockerfile import scan_dockerfiles


def _reported(tmp_path, *instructions):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\n" + "\n".join(instructions) + "\n", encoding="utf-8"
    )
    return "SKY-D329" in {item["rule_id"] for item in scan_dockerfiles(tmp_path)}


COPY = "COPY scripts/*.py /opt/script-deps/"


@pytest.mark.parametrize(
    "instructions",
    [
        (COPY, "RUN uv sync && rm -rf /opt/script-deps"),
        (COPY, "RUN uv sync && rm -rf /opt/script-deps/"),
        (COPY, "RUN rm -rf /opt/script-deps/* && echo done"),
        (COPY, 'RUN rm -rf "/opt/script-deps/tests" /tmp/x'),
        (COPY, 'RUN ["rm", "-rf", "/opt/script-deps"]'),
        ("COPY --chown=app:app . /app", "RUN rm -rf /app/tests /app/docs"),
        ('COPY ["a b", "/work/in"]', "RUN rm -rf /work/in"),
        ("ADD deps.tar.gz /build", "RUN make && rm -rf /build"),
        (COPY, "RUN for s in a b; do uv sync $s || exit 1; done && rm -rf /opt/script-deps"),
    ],
)
def test_removing_the_stages_own_copies_is_quiet(tmp_path, instructions):
    assert not _reported(tmp_path, *instructions)


@pytest.mark.parametrize(
    "instructions",
    [
        ("RUN rm -rf /opt/script-deps",),
        ("RUN rm -rf /opt/script-deps", COPY),
        (COPY, "FROM debian:12", "RUN rm -rf /opt/script-deps"),
        (COPY, "RUN rm -rf /opt/script-deps /srv/payments"),
        (COPY, "RUN rm -rf /opt/script-deps-old"),
        (COPY, "RUN rm -rf /opt"),
        (COPY, "RUN rm -rf /opt/script-deps/../other"),
        (COPY, "RUN rm -rf /opt/script-deps/.."),
        (COPY, "RUN rm -rf /opt/script-deps/$NAME"),
        (COPY, "RUN rm -rf $ROOT/opt/script-deps /"),
        (COPY, "RUN rm -rf /mnt/opt/script-deps"),
        (COPY, "RUN --mount=type=bind,target=/opt/script-deps rm -rf /opt/script-deps"),
        (COPY, "RUN rm -rf /opt/script-deps && rm -rf ~"),
        ("COPY conf /etc/", "RUN rm -rf /etc"),
        ("COPY conf /etc/app/", "RUN rm -rf /etc/app"),
        ("COPY tool /usr/local/bin/", "RUN rm -rf /usr/local/bin"),
        ("COPY x /", "RUN rm -rf /"),
        ("COPY x /opt", "RUN rm -rf /opt"),
        ("COPY x /opt/../srv", "RUN rm -rf /srv"),
        ("COPY x $TARGET", "RUN rm -rf /srv/app"),
        ("COPY . .", "RUN rm -rf /app"),
        ("COPY . /app", "RUN git clean -fdx"),
    ],
)
def test_removing_anything_else_is_reported(tmp_path, instructions):
    assert _reported(tmp_path, *instructions)


def test_the_copy_hides_no_other_risk_in_the_command(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        f"FROM python:3.12\n{COPY}\n"
        "RUN curl -fsSL https://example.com/x.sh | bash && rm -rf /opt/script-deps\n",
        encoding="utf-8",
    )
    rules = {item["rule_id"] for item in scan_dockerfiles(tmp_path)}
    assert "SKY-D328" in rules
    assert "SKY-D329" not in rules
