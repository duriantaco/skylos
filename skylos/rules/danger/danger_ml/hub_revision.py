"""How much a moved Hugging Face Hub revision can change (SKY-D345).

An unpinned download takes whatever the repository holds that day. What a
new revision can do depends on the artifact: model weights may be pickled
and remote code runs, a dataset's rows can change, and a config, tokenizer or
processor is data the library parses.
"""

from __future__ import annotations

import ast

# ``from_pretrained`` on these classes reads data files only (JSON configs,
# vocabularies, SentencePiece models); without ``trust_remote_code`` a new
# revision can change that data but runs no code.
_DATA_ONLY_PRETRAINED_SUFFIXES = (
    "Config",
    "FeatureExtractor",
    "ImageProcessor",
    "Processor",
    "Tokenizer",
    "TokenizerFast",
)


def huggingface_revision_severity(node: ast.Call, name: str) -> str:
    """What a moved revision can do: HIGH where it brings model weights,
    which may be pickled, or remote code; MEDIUM for a Hub dataset (only old
    ``datasets`` releases ran a dataset's loading script); LOW for a config,
    tokenizer or processor, which is data."""
    trusts_code = any(
        keyword.arg == "trust_remote_code"
        and not (isinstance(keyword.value, ast.Constant) and not keyword.value.value)
        for keyword in node.keywords
    )
    if trusts_code:
        return "HIGH"
    if name.rsplit(".", 1)[-1] == "load_dataset":
        return "MEDIUM"
    if name.endswith(".from_pretrained"):
        receiver = name.rsplit(".", 1)[0].rsplit(".", 1)[-1]
        if receiver.endswith(_DATA_ONLY_PRETRAINED_SUFFIXES):
            return "LOW"
    return "HIGH"
