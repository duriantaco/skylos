"""The scripts that a tool's own settings file names: a browser extension,
a GitHub action, a Cloudflare worker, an Azure or Netlify function, Bun."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path


def manifest_scripts(path: Path, document: dict) -> Iterator[str]:
    if "manifest_version" in document:
        yield from _extension_scripts(document)
    name = path.name.lower()
    read = _MANIFEST_READERS.get("wrangler" if name.startswith("wrangler.") else name)
    if read is not None:
        yield from read(document)


def _action_scripts(document: dict) -> list[str]:
    runs = _mapping(document.get("runs"))
    return texts([runs.get(key) for key in ("main", "pre", "post")])


def _worker_scripts(document: dict) -> list[str]:
    environments = _mapping(document.get("env")).values()
    return texts([_mapping(item).get("main") for item in (document, *environments)])


def _azure_scripts(document: dict) -> list[str]:
    return texts(document.get("scriptFile") or "./index") if "bindings" in document else []


def _preloaded_scripts(document: dict) -> list[str]:
    tests = _mapping(document.get("test"))
    return texts(document.get("preload")) + texts(tests.get("preload"))


def _netlify_folders(document: dict) -> list[str]:
    settings = [_mapping(document.get(key)) for key in ("functions", "edge_functions")]
    return [f"{folder.rstrip('/')}/*" for folder in texts([item.get("directory") for item in settings])]


_MANIFEST_READERS = {
    "action.yaml": _action_scripts,
    "action.yml": _action_scripts,
    "bunfig.toml": _preloaded_scripts,
    "function.json": _azure_scripts,
    "netlify.toml": _netlify_folders,
    "wrangler": _worker_scripts,
}


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _extension_scripts(manifest: dict) -> Iterator[str]:
    background = manifest.get("background")
    if isinstance(background, dict):
        yield from texts(background.get("service_worker"))
        yield from texts(background.get("scripts"))
    for key, field in (("content_scripts", "js"), ("web_accessible_resources", "resources")):
        entries = manifest.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            yield from texts(entry.get(field) if isinstance(entry, dict) else entry)


def texts(value) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [item for item in values if isinstance(item, str) and item]
