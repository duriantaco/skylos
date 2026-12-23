FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates gcc g++ make pkg-config libpq-dev libffi-dev libglib2.0-0 libmagic1 linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
RUN useradd -m study
USER study
WORKDIR /home/study
RUN uv python install -q 3.10 3.12 3.14
