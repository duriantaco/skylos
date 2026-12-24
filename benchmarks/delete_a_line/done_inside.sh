#!/bin/sh
# Runs inside the sandbox. Arguments: clone URL, merge base, head.
# Skylos reads its settings from the base commit, so both sides get the same extra
# table. It turns off checks this study does not count (the whole-repo dead-code
# comparison takes minutes per repository). The test checks keep their defaults.
set -e
git init -q repo && cd repo
git config user.name study
git config user.email study@example.invalid
git remote add origin "$1"
git fetch -q --depth 1 origin "$2" "$3"
settings() {
    printf '\n[tool.skylos.done.checks]\nbranch_orphans = "off"\nunknown_imports = "off"\nsecurity_controls = "off"\nsecrets = "off"\ntests_pass = "off"\nchanged_lines_checked = "off"\n' >> pyproject.toml
    git add pyproject.toml
}
git checkout -q "$2"
settings
git commit -q --no-verify -m base
base=$(git rev-parse HEAD)
git rm -q -r -f . >/dev/null
git checkout -q "$3" -- .
settings
git commit -q --no-verify -m change
SKYLOS_JOBS=1 skylos done --base "$base" --no-tests --format json
