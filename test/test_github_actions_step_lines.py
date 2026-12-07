"""Findings about a step's ``uses`` point at that step, not the first text match.

The same action can appear in several jobs, and a header comment can quote an
example ``uses:`` line. Each step is its own place to fix, so each gets its own
finding at its own line.
"""

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config.cicd.github_actions import scan_github_actions

SHA = "0123456789abcdef0123456789abcdef01234567"


def _write(tmp_path, relative, text):
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text.lstrip("\n"), encoding="utf-8")
    return path


def _lines(tmp_path, rule_id):
    return sorted(
        (finding["line"], finding["value"])
        for finding in scan_github_actions(tmp_path)
        if finding["rule_id"] == rule_id
    )


_REPEATED_STEPS = """
name: ci
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{ref}
      - uses: vendor/build-tool@{ref}
  package:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{ref}
      - uses: vendor/build-tool@{ref}
"""


def test_each_repeated_unpinned_step_is_reported_at_its_own_line(tmp_path):
    _write(tmp_path, ".github/workflows/ci.yml", _REPEATED_STEPS.format(ref="v4"))

    assert _lines(tmp_path, "SKY-D292") == [
        (9, "actions/checkout@v4"),
        (10, "vendor/build-tool@v4"),
        (14, "actions/checkout@v4"),
        (15, "vendor/build-tool@v4"),
    ]


def test_repeated_steps_pinned_to_a_commit_are_not_reported(tmp_path):
    _write(tmp_path, ".github/workflows/ci.yml", _REPEATED_STEPS.format(ref=SHA))

    assert _lines(tmp_path, "SKY-D292") == []


_COMPOSITE_WITH_EXAMPLE = """
# Example caller:
#   steps:
#     - uses: actions/checkout@v4
#     - uses: example/this-action@{ref}
name: example
description: composite example
runs:
  using: composite
  steps:
    - uses: actions/checkout@{ref}
    - run: echo ok
      shell: bash
"""


def test_an_example_in_a_comment_does_not_take_the_step_finding(tmp_path):
    _write(tmp_path, "action.yml", _COMPOSITE_WITH_EXAMPLE.format(ref="v4"))

    assert _lines(tmp_path, "SKY-D292") == [(10, "actions/checkout@v4")]


def test_a_commented_example_beside_a_pinned_step_is_not_reported(tmp_path):
    _write(tmp_path, "action.yml", _COMPOSITE_WITH_EXAMPLE.format(ref=SHA))

    assert _lines(tmp_path, "SKY-D292") == []


_REUSABLE_CALLS = """
name: release
on: push
permissions:
  contents: read
jobs:
  first:
    uses: vendor/workflows/.github/workflows/build.yml@{ref}
  second:
    uses: vendor/workflows/.github/workflows/build.yml@{ref}
"""


def test_each_repeated_reusable_workflow_call_is_reported_at_its_job(tmp_path):
    _write(tmp_path, ".github/workflows/release.yml", _REUSABLE_CALLS.format(ref="v2"))

    assert _lines(tmp_path, "SKY-D292") == [
        (7, "vendor/workflows/.github/workflows/build.yml@v2"),
        (9, "vendor/workflows/.github/workflows/build.yml@v2"),
    ]


def test_repeated_reusable_workflow_calls_pinned_to_a_commit_are_not_reported(
    tmp_path,
):
    _write(tmp_path, ".github/workflows/release.yml", _REUSABLE_CALLS.format(ref=SHA))

    assert _lines(tmp_path, "SKY-D292") == []


_TWO_UPLOADS = """
name: build
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@{sha}
        with:
          name: first
          path: dist/
          if-no-files-found: error
      - uses: actions/upload-artifact@{sha}
        with:
          name: second
          path: reports/
{second_policy}"""


def test_lax_upload_is_reported_at_the_step_that_lacks_the_setting(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/build.yml",
        _TWO_UPLOADS.format(sha=SHA, second_policy=""),
    )

    assert [line for line, _ in _lines(tmp_path, "SKY-D311")] == [14]


def test_uploads_that_all_fail_on_missing_files_are_not_reported(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/build.yml",
        _TWO_UPLOADS.format(
            sha=SHA, second_policy="          if-no-files-found: error\n"
        ),
    )

    assert _lines(tmp_path, "SKY-D311") == []


_TWO_APP_TOKENS = """
name: bot
on: push
permissions:
  contents: read
jobs:
  bot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/create-github-app-token@{sha}
        with:
          app-id: ${{{{ vars.APP_ID }}}}
          private-key: ${{{{ secrets.APP_KEY }}}}
          permission-contents: read
      - uses: actions/create-github-app-token@{sha}
        with:
          app-id: ${{{{ vars.APP_ID }}}}
          private-key: ${{{{ secrets.APP_KEY }}}}
{second_permissions}"""


def test_app_token_without_permission_inputs_is_reported_at_its_own_step(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/bot.yml",
        _TWO_APP_TOKENS.format(sha=SHA, second_permissions=""),
    )

    assert _lines(tmp_path, "SKY-D302") == [(14, "missing_permission_inputs")]


def test_app_tokens_that_all_name_permissions_are_not_reported(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/bot.yml",
        _TWO_APP_TOKENS.format(
            sha=SHA, second_permissions="          permission-issues: write\n"
        ),
    )

    assert _lines(tmp_path, "SKY-D302") == []


_TWO_BUILDS = """
name: build
on: push
permissions:
  contents: read
jobs:
  web:
    runs-on: ubuntu-latest
    container: {image}
    steps:
      - run: |
          echo web
          docker run --rm {image} true
  api:
    runs-on: ubuntu-latest
    container: {image}
    steps:
      - run: |
          echo api
          docker run --rm {image} true
"""

_DIGEST = "node@sha256:" + "a" * 64


def test_repeated_container_images_are_reported_where_each_is_named(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/build.yml",
        _TWO_BUILDS.format(image="node:20"),
    )

    assert [line for line, _ in _lines(tmp_path, "SKY-D296")] == [8, 12, 15, 19]


def test_container_images_pinned_by_digest_are_not_reported(tmp_path):
    _write(
        tmp_path,
        ".github/workflows/build.yml",
        _TWO_BUILDS.format(image=_DIGEST),
    )

    assert _lines(tmp_path, "SKY-D296") == []
