"""SKY-S101: a base58 public key in a field named as an address stays a finding
and a gate failure, with evidence that keeps it off the default list."""

import pytest

from skylos.reporting.listing import is_demoted_secret
from skylos.rules.secrets import scan_ctx

# Base58 of 32 and of 64 bytes.
PUBLIC_KEY = "2QGxB8mYXUKunA338wZBfK4c1ZFiW7BMwkELMUScu8PB"
KEY_PAIR = "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr" * 2


def _findings(source, path="src/config.py"):
    return [
        finding
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] == "SKY-S101"
    ]


@pytest.mark.parametrize("name", ["address", "walletAddress", "payout_address"])
def test_a_public_key_named_as_an_address_is_kept_off_the_list(name):
    (finding,) = _findings(f'  "{name}": "{PUBLIC_KEY}"\n', "data/wallets.json")
    assert finding["severity"] == "HIGH"
    assert is_demoted_secret(finding)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("seed", PUBLIC_KEY),
        ("wallet", PUBLIC_KEY),
        ("address_key", PUBLIC_KEY),
        ("secretAddress", PUBLIC_KEY),
        ("address", KEY_PAIR[:88]),
        ("address", PUBLIC_KEY[:36]),
        ("address", "4q7Rk2Vx9Lm4Tz8Wc1Nb6Yd3Pf5Js0Ga2Ke7Uh4Bo1M"),
    ],
)
def test_other_names_and_values_stay_listed(name, value):
    findings = _findings(f'  "{name}": "{value}"\n', "data/wallets.json")
    assert findings
    assert not any(is_demoted_secret(finding) for finding in findings)
