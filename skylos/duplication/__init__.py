"""Multi-language copy-paste duplication (CPD) detection and New-Code gating."""

from skylos.duplication.evaluate import (
    DEFAULT_MIN_LINES,
    DEFAULT_MIN_NEW_LINES,
    DEFAULT_MIN_TOKENS,
    DuplicationOptions,
    evaluate_duplication,
)
from skylos.duplication.matcher import find_duplicates
from skylos.duplication.models import (
    DuplicateBlock,
    DuplicationMatchResult,
    TokenizedFile,
)
from skylos.duplication.tokenizer import (
    SUFFIX_TO_FAMILY,
    language_family_for_path,
    tokenize_source,
)

__all__ = [
    "DEFAULT_MIN_LINES",
    "DEFAULT_MIN_NEW_LINES",
    "DEFAULT_MIN_TOKENS",
    "SUFFIX_TO_FAMILY",
    "DuplicateBlock",
    "DuplicationMatchResult",
    "DuplicationOptions",
    "TokenizedFile",
    "evaluate_duplication",
    "find_duplicates",
    "language_family_for_path",
    "tokenize_source",
]
