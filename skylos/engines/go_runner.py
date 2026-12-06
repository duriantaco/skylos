import json
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import skylos
from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from .go_contract import build_go_engine_args, validate_go_engine_output


DEFAULT_SKIP_DIRS = {d for d in DEFAULT_EXCLUDE_FOLDERS if "*" not in d}


class GoEngineError(RuntimeError):
    pass


GO_ENGINE_SOURCE_REPO = "https://github.com/duriantaco/skylos.git"
GO_ENGINE_IMAGE = "ghcr.io/duriantaco/skylos"
GO_ENGINE_MIN_GO = "1.22"


def go_engine_install_steps(version: str | None = None) -> list[str]:
    """Shell commands that build the engine matching this Skylos onto PATH."""
    tag = f"v{version or skylos.__version__}"
    return [
        f"git clone --depth 1 --branch {tag} {GO_ENGINE_SOURCE_REPO} skylos-src",
        "cd skylos-src/skylos/engines/go && go build -trimpath "
        '-o "$HOME/.local/bin/skylos-go" ./cmd/skylos-go',
    ]


def go_engine_install_hint(version: str | None = None) -> str:
    """One line: every supported way to get Go dead-code and security checks."""
    version = version or skylos.__version__
    clone, build = go_engine_install_steps(version)
    return (
        f"Build the skylos-go engine for this Skylos (needs Go {GO_ENGINE_MIN_GO}+): "
        f"{clone} && {build} ; then keep $HOME/.local/bin on PATH or set "
        "SKYLOS_GO_BIN to the binary (skylos-go.exe on Windows). Or scan with "
        f"the container image {GO_ENGINE_IMAGE}:{version}, or with the Skylos "
        "GitHub Action, which builds the engine itself. `skylos doctor` shows "
        "whether the engine is found."
    )


def get_go_engine_status() -> dict[str, str]:
    try:
        engine_bin = resolve_go_engine_bin()
    except GoEngineError as exc:
        reason = str(exc).splitlines()[0] if str(exc) else "Go engine unavailable"
        return {
            "status": "unavailable",
            "reason": reason,
            "configured_by": "SKYLOS_GO_BIN"
            if os.getenv("SKYLOS_GO_BIN")
            else "discovery",
            "install": go_engine_install_hint(),
        }

    path = Path(engine_bin)
    bundled_dir = Path(__file__).resolve().parent / "go"
    if os.getenv("SKYLOS_GO_BIN"):
        configured_by = "SKYLOS_GO_BIN"
    elif path.parent == bundled_dir:
        configured_by = "bundled"
    else:
        configured_by = "PATH"
    return {
        "status": "available",
        "binary": str(path),
        "configured_by": configured_by,
    }


def _is_runnable_go_engine(candidate: Path) -> bool:
    try:
        proc = subprocess.run(
            [str(candidate), "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        return False
    return proc.returncode == 0


def discover_go_modules(scan_root):
    scan_root = Path(scan_root).resolve()
    modules = []

    if (scan_root / "go.mod").is_file():
        return [scan_root]

    stack = [scan_root]
    while stack:
        cur = stack.pop()

        name = cur.name
        if name in DEFAULT_SKIP_DIRS:
            continue
        if name.startswith(".") and name not in {".", ".."} and name != ".github":
            continue

        go_mod = cur / "go.mod"
        if go_mod.is_file():
            modules.append(cur)
            continue

        try:
            for child in cur.iterdir():
                if child.is_dir():
                    stack.append(child)
        except Exception:
            continue

    modules = sorted(modules, key=lambda p: str(p))
    return modules


def resolve_go_engine_bin():
    override = os.getenv("SKYLOS_GO_BIN")
    if override:
        p = Path(override).expanduser()
        if p.is_file() and _is_runnable_go_engine(p):
            return str(p)
        raise GoEngineError(
            "SKYLOS_GO_BIN is set but the binary is missing or not runnable on this platform: %s"
            % p
        )

    exe = "skylos-go.exe" if os.name == "nt" else "skylos-go"
    pkg_dir = Path(__file__).resolve().parent / "go" / exe
    if pkg_dir.is_file() and _is_runnable_go_engine(pkg_dir):
        return str(pkg_dir)

    found = shutil.which(exe) or shutil.which("skylos-go")
    if found and _is_runnable_go_engine(Path(found)):
        return found

    raise GoEngineError(
        "Go engine binary not found (skylos-go).\n"
        "Build the engine for this Skylos version and put it on PATH:\n"
        + "".join(f"  {step}\n" for step in go_engine_install_steps())
        + "Or set:\n"
        "  export SKYLOS_GO_BIN=/absolute/path/to/skylos-go"
    )


_MAX_INVENTORY_BYTES = 4 << 20
_MAX_INVENTORY_PATHS = 32768


def go_inventory_fits(source_files) -> bool:
    """Whether the engine accepts ``source_files`` as an explicit inventory."""
    paths = list(source_files)
    return (
        len(paths) <= _MAX_INVENTORY_PATHS
        and len(json.dumps(paths).encode("utf-8")) <= _MAX_INVENTORY_BYTES
    )


class GoInventoryBatches(tuple):
    """One module's admitted sources, split into inventories the engine accepts."""


def _inventory_bytes(path) -> int:
    # The JSON string plus two bytes: a ", " separator or the list brackets.
    return len(json.dumps(path).encode("utf-8")) + 2


def _batch_has_room(batch, size, paths, cost) -> bool:
    return not batch or (
        len(batch) + paths <= _MAX_INVENTORY_PATHS
        and size + cost <= _MAX_INVENTORY_BYTES
    )


def _package_groups(source_files):
    directories = {}
    for path in sorted(source_files):
        directories.setdefault(os.path.dirname(path), []).append(path)
    return directories.values()


def split_go_inventory(source_files) -> GoInventoryBatches:
    """Split sources into inventories the engine accepts.

    A directory is one Go package, so its files share an inventory unless the
    directory alone exceeds the engine's limits.
    """
    batches, batch, size = [], [], 0
    for paths in _package_groups(source_files):
        if not _batch_has_room(batch, size, len(paths), sum(map(_inventory_bytes, paths))):
            batches.append(tuple(batch))
            batch, size = [], 0
        for path in paths:
            cost = _inventory_bytes(path)
            if not _batch_has_room(batch, size, 1, cost):
                batches.append(tuple(batch))
                batch, size = [], 0
            batch.append(path)
            size += cost
    if batch:
        batches.append(tuple(batch))
    return GoInventoryBatches(batches)


def _merged_engine_results(results) -> dict:
    findings, defs, refs, has_symbols = [], [], [], False
    for result in results:
        findings.extend(result["findings"])
        symbols = result["symbols"]
        if symbols:
            has_symbols = True
            defs.extend(symbols.get("defs", []))
            refs.extend(symbols.get("refs", []))
    return {
        "findings": findings,
        "symbols": {"defs": defs, "refs": refs} if has_symbols else None,
    }


@contextmanager
def _inventory_args(source_files):
    if source_files is None:
        yield []
        return
    encoded = json.dumps(list(source_files))
    if len(encoded.encode("utf-8")) > _MAX_INVENTORY_BYTES:
        raise GoEngineError("Go source inventory exceeds the supported limit")
    with tempfile.TemporaryDirectory(prefix="skylos-go-scope-") as directory:
        inventory = Path(directory) / "sources.json"
        inventory.write_text(encoded, encoding="utf-8")
        yield ["--source-files", str(inventory)]


def run_go_engine_for_module(module_root, timeout_s=60, *, source_files=None):
    if isinstance(source_files, GoInventoryBatches):
        return _merged_engine_results(
            run_go_engine_for_module(module_root, timeout_s, source_files=batch)
            for batch in source_files
        )
    engine_bin = resolve_go_engine_bin()
    module_root = Path(module_root).resolve()

    argv = build_go_engine_args(
        engine_bin=engine_bin,
        root=str(module_root),
        skylos_version=str(skylos.__version__),
    )

    try:
        with _inventory_args(source_files) as inventory_args:
            argv.extend(inventory_args)
            proc = subprocess.run(
                argv,
                cwd=str(module_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_s,
                check=False,
            )
    except subprocess.TimeoutExpired:
        raise GoEngineError(
            "Go engine timed out after %ss for module: %s" % (timeout_s, module_root)
        )
    except Exception as e:
        raise GoEngineError("Failed to run Go engine: %s" % e)

    if proc.returncode != 0:
        raise GoEngineError(
            "Go engine failed.\n"
            "Command: %s\n"
            "Exit code: %s\n"
            "STDERR:\n%s"
            % (" ".join(argv), proc.returncode, (proc.stderr or "").strip())
        )

    try:
        obj = json.loads(proc.stdout or "")
    except Exception as e:
        raise GoEngineError(
            "Go engine returned invalid JSON.\n"
            "STDOUT:\n%s\n"
            "STDERR:\n%s\n"
            "Error: %s" % ((proc.stdout or "").strip(), (proc.stderr or "").strip(), e)
        )

    out = validate_go_engine_output(obj)
    return {
        "findings": list(out.get("findings", [])),
        "symbols": out.get("symbols"),
    }
