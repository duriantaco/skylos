"""Report explicit Git attributes independently of change-map analysis."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator

from skylos.core.git_context import GitContext

_GENERATED = "linguist-generated"
_BATCH_PATHS = 128
_BATCH_BYTES = 16 * 1024


def _batches(paths: list[str]) -> Iterator[list[str]]:
    batch: list[str] = []
    size = 0
    for path in paths:
        width = len(os.fsencode(path)) + 1
        if batch and (len(batch) >= _BATCH_PATHS or size + width > _BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(path)
        size += width
    if batch:
        yield batch


def _declared(output: bytes, paths: list[str]) -> Iterator[str]:
    fields = output.split(b"\0")
    if fields[-1] or len(fields) != 3 * len(paths) + 1:
        raise ValueError("Incomplete Git attribute records")
    for index, path in enumerate(paths):
        name, key, value = fields[3 * index : 3 * index + 3]
        if name != os.fsencode(path) or key != _GENERATED.encode("ascii"):
            raise ValueError("Unexpected Git attribute record")
        if value in (b"unset", b"unspecified"):
            continue
        if value.lower() not in (b"false", b"0"):
            yield path


def generated_paths(
    context: GitContext, paths: list[str]
) -> tuple[list[str], str | None]:
    """Use Git's current attribute rules, even for paths removed in this diff."""
    generated: list[str] = []
    warning = None
    try:
        for batch in _batches(sorted(set(paths))):
            result = context.run_bytes(
                "-c",
                f"core.attributesFile={os.devnull}",
                "check-attr",
                "-z",
                _GENERATED,
                "--",
                *batch,
            )
            if result.returncode:
                return [], "Git could not read generated-file attributes."
            if result.stderr:
                warning = (
                    "Git reported warnings while reading generated-file attributes."
                )
            generated.extend(_declared(result.stdout, batch))
    except (OSError, ValueError, subprocess.SubprocessError):
        return [], "Git could not verify generated-file attributes."
    return generated, warning
