"""SKY-S101: provider-shaped values that hold no secret, each next to a
variant that must stay reported.

* In test code, a provider token whose long fields are one character
  repeated (``ghp_`` then 36 ``a``) or a private key whose body is mostly
  such runs is a fixture. One other character in the field, or the same
  token outside test code, stays reported.
* A Slack-prefixed value with no digit, made of words, names a token.
* A Slack bot, user or session value that does not start with the numeric
  workspace ID names a token.
* A JavaScript or TypeScript module of translations holds labels.
"""

import pytest

from skylos.rules.secrets import scan_ctx

FILLER_GITHUB = "ghp_" + "a" * 36
FILLER_SLACK = "xoxb-" + "1" * 13 + "-" + "a" * 24
FILLER_GOOGLE = "AIza" + "z" * 35
RANDOM_SLACK = "xoxb-" + "4821937465-7730291846-" + "Hq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3"


def _providers(source: str, path: str) -> list[str]:
    return [
        finding["provider"]
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] == "SKY-S101"
    ]


@pytest.mark.parametrize(
    "path,line",
    [
        ("internal/auth/tokens_test.go", 'want := "{token}"\n'),
        ("tests/test_tokens.py", 'TOKEN = "{token}"\n'),
        ("src/auth/tokens.test.ts", 'const token = "{token}";\n'),
    ],
)
@pytest.mark.parametrize("token", [FILLER_GITHUB, FILLER_SLACK, FILLER_GOOGLE])
def test_filler_provider_tokens_in_test_code_are_fixtures(path, line, token):
    assert _providers(line.format(token=token), path) == []


@pytest.mark.parametrize("token", [FILLER_GITHUB, FILLER_SLACK, FILLER_GOOGLE])
def test_filler_provider_tokens_outside_tests_stay_reported(token):
    assert _providers(f'TOKEN = "{token}"\n', "src/settings.py")


@pytest.mark.parametrize(
    "token",
    [
        "ghp_" + "a" * 35 + "Q",
        "ghp_Q" + "a" * 35,
        RANDOM_SLACK,
    ],
)
def test_a_payload_with_other_material_stays_reported_in_tests(token):
    assert _providers(f'TOKEN = "{token}"\n', "tests/test_tokens.py")


def test_a_filler_token_inside_an_encoded_test_value_is_a_fixture():
    source = 'want := "SLACK_TOKEN=\\"' + FILLER_SLACK + '\\""\n'
    assert _providers(source, "pkg/redact/redact_test.go") == []


def _pem(body: str) -> str:
    return (
        'key := "-----BEGIN RSA PRIVATE KEY-----\\n'
        + body
        + '\\n-----END RSA PRIVATE KEY-----"\n'
    )


def test_a_filler_private_key_body_in_test_code_is_a_fixture():
    source = _pem("MIIEpAIBAAKCAQEA" + "q" * 48)
    assert _providers(source, "pkg/redact/redact_test.go") == []


def test_random_private_key_data_in_test_code_stays_reported():
    body = (
        "MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
        "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK"
    )
    assert _providers(_pem(body), "pkg/redact/redact_test.go") == ["private_key_block"]


def test_a_filler_private_key_body_outside_tests_stays_reported():
    source = _pem("MIIEpAIBAAKCAQEA" + "q" * 48)
    assert _providers(source, "pkg/redact/redact.go") == ["private_key_block"]


@pytest.mark.parametrize(
    "token",
    ["xoxb-sample-bot-token", "xoxp-ReviewerCredential", "xoxb-looks-like-a-user"],
)
@pytest.mark.parametrize("path", ["src/slack/client.py", "tests/test_slack.py"])
def test_a_slack_prefixed_word_name_is_not_a_token(token, path):
    assert _providers(f'TOKEN = "{token}"\n', path) == []


@pytest.mark.parametrize(
    "token",
    [RANDOM_SLACK, "xoxa-" + "QkVwLmRpZnBvcnRhbGxv", "xoxb-1a2b3c4d5e"],
)
def test_slack_tokens_with_digits_or_random_text_stay_reported(token):
    assert _providers(f'TOKEN = "{token}"\n', "src/slack/client.py") == ["slack"]


@pytest.mark.parametrize(
    "token",
    ["xoxb-test-token-123", "xoxp-user1-secret-2024", "xoxs-session-value-01"],
)
@pytest.mark.parametrize("path", ["src/slack/client.py", "tests/test_slack.py"])
def test_a_slack_value_without_the_workspace_id_is_not_a_token(token, path):
    assert _providers(f'TOKEN = "{token}"\n', path) == []


def test_random_text_after_a_slack_prefix_is_left_to_the_entropy_check():
    providers = _providers('TOKEN = "xoxs-Q7rK2vX9Lm4Tz8Wc1Nb6"\n', "src/slack/client.py")

    assert providers == ["generic"]


@pytest.mark.parametrize(
    "token",
    [
        "xoxp-" + "4821937465-7730291846-7730291847-" + "3f9a1c7e5b2d4a6f8e0c1b3d5f7a9c2e",
        "xoxs-" + "4821937465-7730291846-" + "9c2e3f9a1c7e5b2d",
        "xoxr-" + "Hq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3",
    ],
)
def test_slack_values_led_by_the_workspace_id_or_legacy_stay_reported(token):
    assert "slack" in _providers(f'TOKEN = "{token}"\n', "src/slack/client.py")


def _secrets(source: str, path: str) -> list[dict]:
    return [
        finding
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] in {"SKY-S101", "SKY-S102"}
    ]


@pytest.mark.parametrize(
    "path",
    ["web/src/i18n/locales/uk.ts", "app/locales/pt-BR.js", "src/i18n/de/auth.mjs"],
)
@pytest.mark.parametrize(
    "entry",
    [
        'resetPassword: "Скинути пароль (щонайменше 10 символів)",',
        '"newPassword": "Nouveau mot de passe (au moins 8 caractères)",',
        "changePassword: 'Cambiar contraseña del perfil',",
    ],
)
def test_labels_in_a_locale_module_are_not_secrets(path, entry):
    source = "export default {\n  " + entry + "\n};\n"
    assert _secrets(source, path) == []


def test_a_random_value_in_a_locale_module_stays_reported():
    source = (
        'export default {\n  apiToken: "q7Rk2Vx9Lm4Tz8Wc1Nb6-Yh3Jd5Fg0Sa2Qe7Pu",\n};\n'
    )
    assert _secrets(source, "web/src/i18n/locales/en.ts")


def test_a_label_in_a_module_outside_a_locale_folder_stays_reported():
    source = 'export default {\n  newPassword: "Nowe hasło (minimum 8 znaków)",\n};\n'
    assert _secrets(source, "web/src/config/en.ts")
