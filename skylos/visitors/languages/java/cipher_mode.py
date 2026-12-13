"""Report JCA block ciphers that encrypt in ECB mode."""

_CIPHER = "javax.crypto.Cipher"
_BLOCK_CIPHERS = frozenset(
    {
        "AES",
        "AES_128",
        "AES_192",
        "AES_256",
        "ARIA",
        "BLOWFISH",
        "CAMELLIA",
        "DES",
        "DESEDE",
        "IDEA",
        "RC2",
        "RC5",
        "SEED",
        "SERPENT",
        "SM4",
        "TWOFISH",
    }
)
# A bare "DES" is already reported as a weak cipher (SKY-D207).
_REPORTED_ELSEWHERE = frozenset({"DES"})


def ecb_selection(transformation: str) -> str | None:
    """How a JCA transformation selects ECB: "explicit", "default" or None.

    An algorithm without a mode uses the provider default, which is ECB for
    the JDK, Android and Bouncy Castle block-cipher providers.
    """
    parts = [part.strip().upper() for part in transformation.split("/")]
    if parts[0] not in _BLOCK_CIPHERS:
        return None
    if len(parts) == 3 and parts[1] == "ECB":
        return "explicit"
    if len(parts) == 1 and parts[0] not in _REPORTED_ELSEWHERE:
        return "default"
    return None


def check_cipher_mode(analyzer, call, state):
    args = analyzer._call_args(call)
    if (
        not args
        or not analyzer._resolves_to(analyzer._receiver_text(call), _CIPHER)
        or analyzer._crypto_receiver_shadowed(call)
    ):
        return
    transformation = analyzer._crypto_algorithm(args[0], state)
    selection = ecb_selection(transformation) if transformation else None
    if selection is None:
        return
    if selection == "explicit":
        message = "JCA Cipher selects ECB, which can reveal repeated plaintext blocks."
    else:
        message = (
            f'JCA Cipher "{transformation}" names no mode, so the provider uses ECB, '
            "which can reveal repeated plaintext blocks."
        )
    analyzer._add_finding(
        "SKY-D384",
        "MEDIUM",
        message + " Use an authenticated mode such as AES/GCM/NoPadding.",
        analyzer._line(call),
        category="cipher_mode",
        cwe="CWE-327",
    )
