#!/bin/sh
# Known answers first: run this before trusting any number from replay_run.py.
cd "$(dirname "$0")" && docker run --rm --init --label agent-prs --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$PWD/replay_inside.py:/study/replay_inside.py:ro" -v "$PWD/common.py:/study/common.py:ro" \
    -v "$PWD/lines_inside.py:/study/lines_inside.py:ro" -v "$PWD/delete_a_line.py:/study/delete_a_line.py:ro" \
    -v "$PWD/selftest_inside.py:/study/selftest_inside.py:ro" agent-prs:latest python /study/selftest_inside.py "$@"
