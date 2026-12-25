import re
from codecs import BOM_UTF8
from pathlib import Path

from rich.console import Console
from rich.markup import escape

try:
    import tomllib
except ImportError:
    import tomli as tomllib

_TEMPLATE = """
[tool.skylos]
complexity = 10
nesting = 3
max_args = 5
max_lines = 50
god_file_max_lines = 500
god_file_max_definitions = 40
god_file_max_top_level_definitions = 25
duplicate_strings = 3
exclude = []
ignore = []

[tool.skylos.masking]
names = []
decorators = []
bases = []

[tool.skylos.dead_code]
# Entrypoints are reachability roots: helpers they call stay live too.
entrypoints = []
# Mark whole plugin/demo/script paths or modules as entrypoints (unused imports are still caught):
entrypoint_paths = []
entrypoint_modules = []

# [[tool.skylos.dead_code.entrypoints]]
# type = "class"
# name = "Main"
# path = "**/main.py"
# base_classes = ["Application"]
# reason = "framework entrypoint"
#
# [[tool.skylos.dead_code.entrypoints]]
# type = "method"
# name = ["create", "pre_hook", "post_hook"]
# parent = { name = "Main", base_classes = ["Application"] }
# reason = "framework lifecycle method"
#
# [[tool.skylos.dead_code.entrypoints]]
# decorators = ["my_app.task"]
# reason = "custom decorator registry"

# Map custom non-library directories (e.g., examples, scripts, demos):
# [tool.skylos.non_library_dirs]
# demos = "example"

# Scope rule ignores or symbol whitelists to one directory instead of inline ignores:
# [tool.skylos.overrides."tools/cli/**"]
# ignore = ["SKY-D212"]
# whitelist = ["helper_*"]
# reason = "local developer CLI tools"

[tool.skylos.vibe]
extra_phantom_names = []
extra_phantom_decorators = []
extra_credential_names = []
extra_sensitive_file_keywords = []
extra_network_timeout_calls = []

[tool.skylos.architecture]
strict = false
# Q802/Q803 are file-level I/A/D architecture signals by default. Set this to
# true only if those signals should block strict gates in this project.
enforce_iad = false

# [[tool.skylos.architecture.layers]]
# name = "api"
# patterns = ["app.api", "app.routes"]
#
# [[tool.skylos.architecture.layers]]
# name = "domain"
# patterns = ["app.domain", "app.models"]
#
# [[tool.skylos.architecture.rules]]
# from = "domain"
# deny = ["api"]

[tool.skylos.whitelist]
names = []

[tool.skylos.whitelist.documented]

[tool.skylos.whitelist.temporary]
# "legacy_*" = { reason = "migration", expires = "2026-12-31" }

[tool.skylos.gate]
# Any critical security issue and any secret always fail the gate.
max_high = 5
max_security = 0
max_reliability = 0
max_quality = 10
# AI-code issues at these severities fail the gate whatever the counts allow.
# Add "HIGH" to block more; [] turns this off.
block_ai_defect_severities = ["CRITICAL"]
strict = false
""".strip()


def _following_comments(section: str) -> str:
    """Keep a comment block introducing the next, unrelated table."""
    lines = section.splitlines(keepends=True)
    start = len(lines)
    while start:
        line = lines[start - 1].strip()
        if line and not line.startswith("#"):
            break
        start -= 1
    tail = "".join(lines[start:])
    return tail if "#" in tail else ""


def _reset_prefix(content: str, newline: str) -> str:
    """Keep the original text of every section outside tool.skylos."""
    kept = []
    start = 0
    in_skylos = False
    for match in re.finditer(r"(?m)^[ \t]*\[[^\r\n]*", content):
        section = content[start : match.start()]
        try:
            header = tomllib.loads(match[0])
            # A header inside a multiline string or array leaves an incomplete
            # value in the preceding section, even if the header parses alone.
            tomllib.loads(section)
        except tomllib.TOMLDecodeError:
            continue
        next_skylos = "skylos" in header.get("tool", {})
        if not in_skylos:
            kept.append(section)
        elif not next_skylos:
            kept.append(_following_comments(section))
        in_skylos = next_skylos
        start = match.start()

    if not in_skylos:
        kept.append(content[start:])
        kept.append(newline)
    return "".join(kept)


def _reset_config(path: Path, original: bytes, updated: str) -> None:
    encoding = "utf-8-sig" if original.startswith(BOM_UTF8) else "utf-8"
    with path.open("r+b") as handle:
        if handle.read(len(original) + 1) != original:
            raise ValueError("pyproject.toml changed during init. Please retry.")
        handle.seek(0)
        handle.write(updated.encode(encoding))
        handle.truncate()


def _update_existing(path: Path, original: bytes) -> bool:
    """Return whether an existing Skylos configuration was reset."""
    content = original.decode("utf-8-sig")
    match = re.search(r"\r?\n", content)
    newline = match[0] if match else "\n"
    block = _TEMPLATE.replace("\n", newline) + newline

    # Keep float spellings comparable even for TOML nan values.
    expected = tomllib.loads(content, parse_float=str)
    tools = expected.setdefault("tool", {})
    if not isinstance(tools, dict):
        raise TypeError("The TOML tool key must be a table.")
    reset = "skylos" in tools
    prefix = _reset_prefix(content, newline) if reset else content + newline
    tools["skylos"] = tomllib.loads(_TEMPLATE)["tool"]["skylos"]
    if tomllib.loads(prefix + block, parse_float=str) != expected:
        raise ValueError("Cannot isolate the Skylos settings in pyproject.toml.")

    if reset:
        _reset_config(path, original, prefix + block)
    else:
        with path.open("ab") as handle:
            handle.write((newline + block).encode("utf-8"))
    return reset


def run_init_command() -> int:
    console = Console()
    path = Path("pyproject.toml")

    try:
        if not path.exists():
            with path.open("x", encoding="utf-8") as handle:
                handle.write(_TEMPLATE)
        elif _update_existing(path, path.read_bytes()):
            console.print("[brand]Resetting Skylos configuration...[/brand]")
    except (TypeError, ValueError, OSError) as exc:
        console.print(f"[bad]Cannot initialize {path}. {escape(str(exc))}[/bad]")
        return 1

    console.print("[good]✓ Configuration initialized![/good]")
    console.print(
        "[muted]Tip: if a scan flags custom hooks or folders, run "
        "[bold]skylos whitelist --suggest[/bold] to generate 1 config rule instead of inline ignores.[/muted]",
        soft_wrap=True,
    )
    console.print(
        "Next: run [bold]skylos cicd init[/bold] to gate pull requests. "
        + escape(
            "Commit this file in its own pull request: Skylos Done fails a "
            "pull request that changes [tool.skylos]."
        ),
        soft_wrap=True,
    )
    return 0
