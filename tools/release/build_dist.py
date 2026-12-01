"""Build, verify and smoke-test the release artefacts in one place.

Both ``.github/workflows/publish.yml`` (on a release tag) and
``.github/workflows/dist-check.yml`` (on pull requests that touch packaging)
run this script, so the PR check builds exactly what a release publishes.

    python tools/release/build_dist.py build --out dist   # sdist, pure wheel, platform wheels, then verify
    python tools/release/build_dist.py verify --dist dist  # check what is in dist/
    python tools/release/build_dist.py smoke --dist dist   # install the best wheel for this machine and scan

``build`` needs a Go toolchain on PATH and the ``build`` package. ``smoke``
needs network access for the runtime dependencies; it never uploads anything.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_go_wheels  # noqa: E402

PURE_SUFFIX = "-py3-none-any.whl"
ENGINE_NAMES = (build_go_wheels.ENGINE_ARCNAME, build_go_wheels.ENGINE_ARCNAME + ".exe")
EXPECTED_TARGETS = {
    "linux/amd64",
    "linux/arm64",
    "darwin/amd64",
    "darwin/arm64",
    "windows/amd64",
    "windows/arm64",
}
# (format, CPU) of a binary built for each GOOS/GOARCH.
EXPECTED_BINARY = {
    "linux/amd64": ("ELF", "x86_64"),
    "linux/arm64": ("ELF", "aarch64"),
    "darwin/amd64": ("Mach-O", "x86_64"),
    "darwin/arm64": ("Mach-O", "arm64"),
    "windows/amd64": ("PE", "amd64"),
    "windows/arm64": ("PE", "arm64"),
}
_ELF_MACHINES = {0x3E: "x86_64", 0xB7: "aarch64"}
_MACHO_CPUS = {0x01000007: "x86_64", 0x0100000C: "arm64"}
_PE_MACHINES = {0x8664: "amd64", 0xAA64: "arm64"}


class DistError(Exception):
    """A problem with the built artefacts, phrased for the build log."""


# --- binary identification --------------------------------------------------


def binary_kind(data: bytes) -> tuple[str, str] | None:
    """(format, CPU) of an executable, or None when it is not one we build."""
    if data[:4] == b"\x7fELF" and len(data) >= 20:
        if data[4] != 2 or data[5] != 1:  # 64-bit, little-endian
            return ("ELF", "unsupported")
        machine = struct.unpack_from("<H", data, 18)[0]
        return ("ELF", _ELF_MACHINES.get(machine, f"0x{machine:x}"))
    if data[:4] == b"\xcf\xfa\xed\xfe" and len(data) >= 8:  # MH_MAGIC_64, LE
        cpu = struct.unpack_from("<I", data, 4)[0]
        return ("Mach-O", _MACHO_CPUS.get(cpu, f"0x{cpu:x}"))
    if data[:2] == b"MZ" and len(data) >= 0x40:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[offset : offset + 4] == b"PE\0\0" and len(data) >= offset + 6:
            machine = struct.unpack_from("<H", data, offset + 4)[0]
            return ("PE", _PE_MACHINES.get(machine, f"0x{machine:x}"))
    return None


def target_for_tags(platform_tags: list[str]) -> str:
    """The GOOS/GOARCH a wheel's platform tags stand for."""
    labels = set()
    for tag in platform_tags:
        if tag.startswith(("manylinux", "musllinux")):
            if tag.endswith("_x86_64"):
                labels.add("linux/amd64")
            elif tag.endswith("_aarch64"):
                labels.add("linux/arm64")
            else:
                labels.add(f"linux/{tag}")
        elif tag.startswith("macosx_"):
            if tag.endswith("_x86_64"):
                labels.add("darwin/amd64")
            elif tag.endswith("_arm64"):
                labels.add("darwin/arm64")
            else:
                labels.add(f"darwin/{tag}")
        elif tag == "win_amd64":
            labels.add("windows/amd64")
        elif tag == "win_arm64":
            labels.add("windows/arm64")
        else:
            labels.add(f"unknown/{tag}")
    if len(labels) != 1:
        raise DistError(f"platform tags {platform_tags} do not name one target")
    return labels.pop()


# --- wheel checks -----------------------------------------------------------


def _wheel_tags(name: str) -> tuple[str, list[str]]:
    stem = name[: -len(".whl")]
    parts = stem.split("-")
    if len(parts) < 5:
        raise DistError(f"{name}: not a wheel filename")
    python_tag, abi_tag, platform = parts[-3], parts[-2], parts[-1]
    if (python_tag, abi_tag) != ("py3", "none"):
        raise DistError(f"{name}: expected py3-none tags")
    return platform, platform.split(".")


def _check_record(wheel: zipfile.ZipFile, name: str) -> None:
    record_name = next((n for n in wheel.namelist() if n.endswith(".dist-info/RECORD")), None)
    if record_name is None:
        raise DistError(f"{name}: no RECORD")
    rows = {row[0]: row for row in csv.reader(io.StringIO(wheel.read(record_name).decode("utf-8"))) if row}
    for member in wheel.namelist():
        if member.endswith("/") or member == record_name:
            continue
        row = rows.get(member)
        data = wheel.read(member)
        if row is None or row[1] != build_go_wheels._record_hash(data) or row[2] != str(len(data)):
            raise DistError(f"{name}: RECORD does not match {member}")


def _wheel_metadata_tags(wheel: zipfile.ZipFile, name: str) -> list[str]:
    wheel_name = next((n for n in wheel.namelist() if n.endswith(".dist-info/WHEEL")), None)
    if wheel_name is None:
        raise DistError(f"{name}: no WHEEL metadata")
    text = wheel.read(wheel_name).decode("utf-8")
    return [line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("Tag:")]


def verify_wheel(path: Path) -> str | None:
    """Check one wheel; return its GOOS/GOARCH target (None for the pure wheel)."""
    name = path.name
    platform, platform_tags = _wheel_tags(name)
    with zipfile.ZipFile(path) as wheel:
        engines = [member for member in wheel.namelist() if member in ENGINE_NAMES]
        tags = _wheel_metadata_tags(wheel, name)
        if sorted(tags) != sorted(f"py3-none-{tag}" for tag in platform_tags):
            raise DistError(f"{name}: WHEEL tags {tags} do not match the filename")
        _check_record(wheel, name)
        if platform == "any":
            if engines:
                raise DistError(f"{name}: the pure wheel must not contain a Go engine")
            return None
        target = target_for_tags(platform_tags)
        if target not in EXPECTED_BINARY:
            raise DistError(f"{name}: unexpected platform {target}")
        expected_member = build_go_wheels.ENGINE_ARCNAME + (".exe" if target.startswith("windows/") else "")
        if engines != [expected_member]:
            raise DistError(f"{name}: expected exactly {expected_member}, found {engines or 'no engine'}")
        info = wheel.getinfo(expected_member)
        if (info.external_attr >> 16) & 0o111 == 0 and not target.startswith("windows/"):
            raise DistError(f"{name}: {expected_member} is not executable")
        kind = binary_kind(wheel.read(expected_member))
        if kind != EXPECTED_BINARY[target]:
            raise DistError(
                f"{name}: {expected_member} is {kind or 'not an executable'}, "
                f"expected {EXPECTED_BINARY[target]} for {target}"
            )
        return target


def verify_sdist(path: Path) -> None:
    import tarfile

    with tarfile.open(path) as sdist:
        for member in sdist.getmembers():
            base = member.name.rsplit("/", 1)[-1]
            if base in ("skylos-go", "skylos-go.exe"):
                raise DistError(f"{path.name}: the sdist must not contain {member.name}")


def verify(dist: Path) -> list[str]:
    """Check every artefact in ``dist``; return one line per artefact."""
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    pure = [wheel for wheel in wheels if wheel.name.endswith(PURE_SUFFIX)]
    if len(pure) != 1:
        raise DistError(f"expected one pure wheel in {dist}, found {len(pure)}")
    if len(sdists) != 1:
        raise DistError(f"expected one sdist in {dist}, found {len(sdists)}")
    lines = []
    seen: dict[str, str] = {}
    for wheel in wheels:
        target = verify_wheel(wheel)
        if target is not None:
            if target in seen:
                raise DistError(f"two wheels for {target}: {seen[target]}, {wheel.name}")
            seen[target] = wheel.name
        lines.append(f"ok  {wheel.name}" + (f"  ({target} engine)" if target else "  (pure)"))
    missing = EXPECTED_TARGETS - set(seen)
    if missing:
        raise DistError(f"no platform wheel for {', '.join(sorted(missing))}")
    verify_sdist(sdists[0])
    lines.append(f"ok  {sdists[0].name}  (no engine binary)")
    return lines


# --- build and smoke --------------------------------------------------------


def build(out: Path, go: str = "go") -> list[str]:
    """sdist + pure wheel with ``python -m build``, then the platform wheels."""
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, "-m", "build", "--sdist", "--wheel", "--outdir", str(out)],
        cwd=REPO_ROOT,
        check=True,
    )
    pure = [wheel for wheel in out.glob("*" + PURE_SUFFIX)]
    if len(pure) != 1:
        raise DistError(f"python -m build left {len(pure)} pure wheels in {out}")
    build_go_wheels.main(
        [
            "--wheel",
            str(pure[0]),
            "--go-source",
            str(REPO_ROOT / "skylos" / "engines" / "go"),
            "--out",
            str(out),
            "--go",
            go,
        ]
    )
    return verify(out)


def _venv_bin(venv: Path, name: str) -> Path:
    if os.name == "nt":
        return venv / "Scripts" / f"{name}.exe"
    return venv / "bin" / name


def _version(pure_wheel: Path) -> str:
    return pure_wheel.name.split("-")[1]


# Reuse the SKY-D211 handbook example so the scan sees a proven input source.
_SMOKE_PY_SOURCE = """\
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.get("/users")
def find_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, email FROM users WHERE name = '{name}'")
    return {"rows": cur.fetchall()}


def unused_release_smoke_helper():
    return 42
"""

_SMOKE_GO_MOD = "module smoke.example/app\n\ngo 1.22\n"

_SMOKE_GO_SOURCE = """\
package main

func unusedGoSmokeHelper() int {
\treturn 7
}

func main() {}
"""

_SMOKE_TS_SOURCE = """\
function unusedTsSmokeHelper(): number {
  return 9;
}

export function usedTsEntry(): number {
  return 1;
}
"""

_SMOKE_JAVA_SOURCE = """\
public class SmokeApp {
    public static void main(String[] args) {
        System.out.println("ok");
    }
}
"""

_SMOKE_PHP_SOURCE = """\
<?php
function smokePhpEntry() {
    return 1;
}
echo smokePhpEntry();
"""

_SMOKE_RUST_SOURCE = """\
pub fn smoke_rust_entry() -> i32 {
    1
}
"""

_SMOKE_VISITOR_SYMBOLS = {
    ("SmokeApp.java", "SmokeApp"),
    ("smoke.php", "smokePhpEntry"),
    ("lib.rs", "smoke_rust_entry"),
}
_SMOKE_UNUSED_FUNCTIONS = (
    ("Python", "app.py", "unused_release_smoke_helper"),
    ("Go", "main.go", "unusedGoSmokeHelper"),
    ("TypeScript", "app.ts", "unusedTsSmokeHelper"),
)


_SMOKE_TIMEOUT_SECONDS = 120


def _smoke_env(scratch: str) -> dict[str, str]:
    stripped = {
        "PYTHONPATH",
        "PYTHONHOME",
        "XDG_CONFIG_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    }
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in stripped and not k.startswith("SKYLOS_")
    }
    env.update(
        {
            "SKYLOS_NO_UPDATE_CHECK": "1",
            "PYTHONUTF8": "1",
            "HOME": scratch,
            "USERPROFILE": scratch,
        }
    )
    return env


def _write_smoke_fixture(scratch: Path) -> Path:
    fixture = scratch / "smoke-fixture"
    fixture.mkdir(parents=True, exist_ok=True)
    (fixture / "app.py").write_text(_SMOKE_PY_SOURCE, encoding="utf-8")
    (fixture / "go.mod").write_text(_SMOKE_GO_MOD, encoding="utf-8")
    (fixture / "main.go").write_text(_SMOKE_GO_SOURCE, encoding="utf-8")
    (fixture / "app.ts").write_text(_SMOKE_TS_SOURCE, encoding="utf-8")
    (fixture / "SmokeApp.java").write_text(_SMOKE_JAVA_SOURCE, encoding="utf-8")
    (fixture / "smoke.php").write_text(_SMOKE_PHP_SOURCE, encoding="utf-8")
    (fixture / "lib.rs").write_text(_SMOKE_RUST_SOURCE, encoding="utf-8")
    return fixture


def smoke_cli_scan(skylos_bin: Path, scratch: Path, *, env: dict[str, str]) -> dict:
    """Run the installed ``skylos`` CLI outside the checkout on a multi-language fixture.

    Verifies that Python dead-code + security rules, the bundled Go engine,
    TypeScript dead-code analysis, and the bundled tree-sitter parsers
    (Java, PHP, Rust) all load and run cleanly from the installed wheel, and
    that ``--gate`` returns exit code 1 on blocking findings.
    """
    fixture = _write_smoke_fixture(scratch)
    scan_cmd = [
        str(skylos_bin),
        str(fixture),
        "--danger",
        "--no-grep-verify",
        "--format",
        "json",
    ]
    scan = subprocess.run(
        scan_cmd,
        cwd=str(scratch),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_SMOKE_TIMEOUT_SECONDS,
        env=env,
        check=False,
    )
    if scan.returncode != 0:
        raise DistError(
            f"installed skylos CLI scan failed (exit {scan.returncode}): "
            f"{(scan.stderr or scan.stdout).strip()[:400]}"
        )
    try:
        payload = json.loads(scan.stdout)
    except json.JSONDecodeError as exc:
        raise DistError(f"installed skylos CLI emitted invalid JSON: {exc}") from exc

    errors = payload.get("analysis_errors") or []
    if errors:
        raise DistError(f"installed skylos CLI reported analysis errors: {errors[:3]}")
    summary = payload.get("analysis_summary")
    if isinstance(summary, dict):
        coverage = summary.get("analysis_coverage")
        if isinstance(coverage, dict):
            incomplete_langs = coverage.get("incomplete_languages") or []
            if incomplete_langs or coverage.get("status") == "incomplete":
                raise DistError(
                    f"installed skylos CLI reported incomplete coverage: {coverage}"
                )

    unused_functions = {
        (Path(item["file"]).name, item["name"])
        for item in (payload.get("unused_functions") or [])
        if isinstance(item, dict) and item.get("file") and item.get("name")
    }
    symbols = {(file, name.rsplit(".", 1)[-1]) for file, name in unused_functions}
    for language, file, name in _SMOKE_UNUSED_FUNCTIONS:
        if (file, name) not in symbols:
            raise DistError(
                f"installed wheel missed expected {language} dead-code finding "
                f"{file}: {name} (got: {sorted(unused_functions)})"
            )

    # A file skipped by discovery or a parser can leave analysis_errors empty.
    parsed_symbols = {
        (Path(item["file"]).name, item["name"].rsplit(".", 1)[-1])
        for item in (payload.get("definitions") or {}).values()
        if item.get("file") and item.get("name")
    }
    missing_symbols = _SMOKE_VISITOR_SYMBOLS - parsed_symbols
    if missing_symbols:
        missing = ", ".join(
            f"{file}: {name}" for file, name in sorted(missing_symbols)
        )
        raise DistError(
            f"installed wheel missed expected parser definitions: {missing}"
        )

    danger_rules = {
        str(item.get("rule_id", ""))
        for item in (payload.get("danger") or [])
        if isinstance(item, dict) and Path(item.get("file") or "").name == "app.py"
    }
    if "SKY-D211" not in danger_rules:
        raise DistError(
            "installed wheel missed expected Python security finding SKY-D211 "
            f"(got: {sorted(danger_rules)})"
        )

    gate = subprocess.run(
        [*scan_cmd, "--gate"],
        cwd=str(scratch),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_SMOKE_TIMEOUT_SECONDS,
        env=env,
        check=False,
    )
    if gate.returncode != 1:
        raise DistError(
            f"installed skylos --gate expected exit code 1 on blocking findings, "
            f"got {gate.returncode}"
        )
    try:
        verdict = json.loads(gate.stdout).get("gate") or {}
    except json.JSONDecodeError as exc:
        raise DistError(f"installed skylos --gate emitted invalid JSON: {exc}") from exc
    if verdict.get("verdict") != "failed" or verdict.get("exit_code") != 1:
        raise DistError(
            f"installed skylos --gate did not report a blocking verdict: {verdict}"
        )

    return {
        "unused_functions": sorted({name for _, name in unused_functions}),
        "danger_rules": sorted(danger_rules),
        "gate_exit_code": gate.returncode,
    }


def smoke(dist: Path) -> dict:
    """Install the wheel pip picks for this machine and smoke-test CLI + Go engine."""
    pure = sorted(dist.glob("*" + PURE_SUFFIX))
    if len(pure) != 1:
        raise DistError(f"expected one pure wheel in {dist}")
    # Windows can hold a just-exited venv's files briefly; cleanup errors there
    # must not fail a smoke test that already passed.
    with tempfile.TemporaryDirectory(
        prefix="skylos-dist-smoke-", ignore_cleanup_errors=True
    ) as scratch:
        scratch_path = Path(scratch)
        venv = scratch_path / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        python = _venv_bin(venv, "python")
        # Runtime dependencies come from the index with the pure wheel; then
        # pip picks the most specific local wheel for this platform.
        subprocess.run([str(python), "-m", "pip", "install", "--quiet", str(pure[0])], check=True)
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--force-reinstall",
                "--no-deps",
                "--no-index",
                "--find-links",
                str(dist),
                f"skylos=={_version(pure[0])}",
            ],
            check=True,
        )
        env = _smoke_env(scratch)
        skylos_bin = _venv_bin(venv, "skylos")
        report = subprocess.run(
            [str(skylos_bin), "doctor", "--format", "json"],
            cwd=str(scratch_path),
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SMOKE_TIMEOUT_SECONDS,
            env=env,
        )
        engine = json.loads(report.stdout)["checks"]["go_engine"]
        if engine.get("status") != "available" or engine.get("configured_by") != "bundled":
            raise DistError(f"installed wheel has no working bundled Go engine: {engine}")
        scan_summary = smoke_cli_scan(skylos_bin, scratch_path, env=env)
        return {**engine, "smoke_scan": scan_summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    build_parser = sub.add_parser("build", help="build the sdist and every wheel, then verify")
    build_parser.add_argument("--out", type=Path, default=Path("dist"))
    build_parser.add_argument("--go", default="go")
    for name in ("verify", "smoke"):
        sub.add_parser(name).add_argument("--dist", type=Path, default=Path("dist"))
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            lines = build(args.out, args.go)
        elif args.command == "verify":
            lines = verify(args.dist)
        else:
            engine = smoke(args.dist)
            lines = [f"ok  bundled Go engine runs: {engine.get('binary')}"]
    except DistError as exc:
        print(f"build_dist: {exc}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
