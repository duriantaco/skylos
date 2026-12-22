from pathlib import Path

from rich.console import Console
from rich.markup import escape


def _detect_newline(content: str) -> str:
    """The first line ending in *content*, defaulting to ``\\n``."""
    for index, char in enumerate(content):
        if char == "\r":
            return "\r\n" if content[index : index + 2] == "\r\n" else "\r"
        if char == "\n":
            return "\n"
    return "\n"


def run_init_command() -> int:
    console = Console()
    path = Path("pyproject.toml")

    template = """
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
entrypoints = []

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
"""

    if path.exists():
        # Read and write without newline translation so the file keeps its
        # own line endings; inserted lines follow the first ending found.
        # (Path.read_text takes no newline argument; open() does.)
        with open(path, encoding="utf-8", newline="") as handle:
            content = handle.read()
        newline = _detect_newline(content)
        if "[tool.skylos" in content:
            import re

            content = re.sub(
                r"\[tool\.skylos[^\]]*\](?:\r?\n(?!\[)[^\r\n]*)*(?:\r?\n)*",
                "",
                content,
            )
            content = content.rstrip() + newline
            console.print("[brand]Resetting Skylos configuration...[/brand]")

        content += newline + template.strip().replace("\n", newline) + newline
        path.write_text(content, encoding="utf-8", newline="")
    else:
        path.write_text(template.strip(), encoding="utf-8")

    console.print("[good]✓ Configuration initialized![/good]")
    console.print(
        "Next: run [bold]skylos cicd init[/bold] to gate pull requests. "
        + escape(
            "Commit this file in its own pull request: Skylos Done fails a "
            "pull request that changes [tool.skylos]."
        ),
        soft_wrap=True,
    )
    return 0
