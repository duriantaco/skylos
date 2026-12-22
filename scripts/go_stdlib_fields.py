"""Regenerate Go struct facts from the Go distribution's public API files.

python scripts/go_stdlib_fields.py "$(go env GOROOT)" > skylos/done/go_stdlib_fields.py
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

_STRUCT = re.compile(r"pkg ([^, ]+)(?: \([^)]+\))?, type (\w+) struct(.*)")


def fieldless_structs(root: Path) -> dict[str, list[str]]:
    # Each release adds to the earlier API files. An exported or embedded
    # field on any platform rules out an assumption that a struct is opaque.
    structs = set()
    fields = set()
    for api in (root / "api").glob("go1*.txt"):
        for line in api.read_text(encoding="utf-8").splitlines():
            match = _STRUCT.fullmatch(line.partition(" #")[0])
            if match:
                package, name, detail = match.groups()
                target = fields if detail else structs
                target.add((package, name))
    if not structs or not fields:
        raise ValueError("Expected the Go distribution's api/go1*.txt files")
    result = defaultdict(list)
    for package, name in sorted(structs - fields):
        result[package].append(name)
    return result


def main(root: Path) -> None:
    version = (root / "VERSION").read_text(encoding="utf-8").splitlines()[0]
    packages = fieldless_structs(root)
    print(f'"""Structs without exported fields in {version}.')
    print()
    print("Generated from the public Go API by scripts/go_stdlib_fields.py.")
    print('"""\n')
    print("FIELDLESS_STRUCTS = {")
    for package, names in packages.items():
        values = ", ".join(f'"{name}"' for name in names)
        line = f'    "{package}": {{{values}}},'
        if len(line) <= 88:
            print(line)
        else:
            print(f'    "{package}": {{')
            for name in names:
                print(f'        "{name}",')
            print("    },")
    print("}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
