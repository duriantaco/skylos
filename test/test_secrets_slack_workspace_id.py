"""SKY-S101: a Slack bot, user or session token starts with the workspace ID,
so a first number too short for that ID names no token."""

import pytest

from skylos.rules.secrets import scan_ctx


def _findings(source, path="src/config.py"):
    return [
        finding
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] == "SKY-S101"
    ]


def _slack_reported(token):
    return "slack" in {item["provider"] for item in _findings(f'TOKEN = "{token}"\n')}


@pytest.mark.parametrize(
    "token",
    ["xoxb-" + "1234-5678-abcdEFGH", "xoxp-" + "12-34-56-abcdefab", "xoxs-" + "1234567-aBcDeF12"],
)
def test_a_first_number_too_short_for_a_workspace_names_no_token(token):
    assert not _slack_reported(token)


@pytest.mark.parametrize(
    "token",
    [
        "xoxb-" + "48219374-Hq7Rk2Vx9Lm4Tz8Wc1",
        "xoxb-" + "4821937465-7730291846-Hq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3",
        "xoxb-" + "1a2b3c4d5e",
        "xoxb-" + "1234Hq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3",
        "xoxa-" + "2-Hq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3",
        "xoxr-" + "1234-Hq7Rk2Vx9Lm4Tz8Wc1",
    ],
)
def test_slack_values_that_can_be_tokens_stay_reported(token):
    assert _slack_reported(token)
