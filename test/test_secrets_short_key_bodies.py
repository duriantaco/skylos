"""SKY-S101: a private key body that is written out in full and is shorter than
any key cannot be one. A body that can go on elsewhere stays reported."""

import pytest

from skylos.rules.secrets import scan_ctx

BEGIN = "-----BEGIN {} PRIVATE KEY-----"
END = "-----END {} PRIVATE KEY-----"
# A PKCS#8 Ed25519 key is 48 bytes; this body has its length, not a key.
ED25519_LENGTH = "MC4CAQAwBQYDK2VwBCIEIHq7Rk2Vx9Lm4Tz8Wc1Nb6Yd3Pf5Js0Ga2Ke7Uh4Bo1M"


def _findings(source, path="src/config.py"):
    return [
        finding
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] == "SKY-S101"
    ]


def _key_reported(source):
    return "private_key_block" in {item["provider"] for item in _findings(source)}


def _pem(body, label="RSA", sep="\\n"):
    return BEGIN.format(label) + sep + body + sep + END.format(label)


@pytest.mark.parametrize(
    "source",
    [
        'redact("' + _pem("MIIEowIBAAKCAQEAsecret") + '")\n',
        "redact('" + _pem("MIIEowIBAAKCAQEA", "EC") + "');\n",
        "KEY = '''" + _pem("MIIEow\nIBAAKC", sep="\n") + "'''\n",
        _pem("MIIEowIBAAKCAQEA", sep="\n") + "\n",
        "redact('" + BEGIN.format("OPENSSH") + "\\nb3BlbnNzaC1rZXk cut off here')\n",
        "expect(redact('"
        + BEGIN.format("OPENSSH")
        + "\\nb3BlbnNzaC1rZXk cut off here')).toBe('x')\n",
    ],
)
def test_a_complete_body_too_short_for_a_key_is_quiet(source):
    assert not _key_reported(source)


@pytest.mark.parametrize(
    "source",
    [
        'KEY = "' + _pem(ED25519_LENGTH) + '"\n',
        'KEY = "' + _pem(ED25519_LENGTH[:43]) + '"\n',
        _pem(ED25519_LENGTH, sep="\n") + "\n",
        # Flattened to one line, with spaces where the line breaks were.
        'KEY = "' + _pem(ED25519_LENGTH[:32] + " " + ED25519_LENGTH[32:], sep=" ") + '"\n',
        # The body goes on in another literal, a variable or a later call.
        'KEY = "' + BEGIN.format("RSA") + '\\nMIIEow" + body\n',
        'KEY = "' + BEGIN.format("RSA") + '\\nMIIEow" + body + "' + END.format("RSA") + '"\n',
        'KEY = f"' + _pem("MIIEow{body}") + '"\n',
        "KEY = `" + _pem("MIIEow${body}") + "`\n",
        'KEY = join("' + BEGIN.format("RSA") + '\\nMIIEow", body)\n',
        'KEY = wrap("' + BEGIN.format("RSA") + '\\nMIIEow") + body\n',
        'KEY = ["' + BEGIN.format("RSA") + '",\n  "MIIEow", body].join("\\n")\n',
        'KEY = wrap("' + BEGIN.format("RSA") + '\\nMII one two three") + body\n',
        'KEY = ("' + BEGIN.format("RSA") + '\\nMII one two three").concat(body)\n',
        'HEADER = "' + BEGIN.format("RSA") + '"\n',
    ],
)
def test_a_body_that_can_hold_a_key_stays_reported(source):
    assert _key_reported(source)


def test_a_short_body_does_not_hide_the_next_key():
    source = _pem("MIIEow", sep="\n") + "\n" + _pem(ED25519_LENGTH, sep="\n") + "\n"
    assert [item["line"] for item in _findings(source)] == [4]
