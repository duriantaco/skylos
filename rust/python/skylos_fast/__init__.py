# skylos-fast: Rust accelerator for Skylos
# This module is the PyO3 extension — the actual implementation
# lives in rust/src/ and gets compiled by maturin.
#
# Usage from skylos:
#   try:
#       from skylos_fast import discover_files
#   except ImportError:
#       # pure Python fallback
#       ...

from skylos_fast.skylos_fast import (
    analyze_coupling,
    compute_similarity,
    detect_clone_pairs,
    discover_files,
    find_cycles,
)

__all__ = [
    "analyze_coupling",
    "compute_similarity",
    "detect_clone_pairs",
    "discover_files",
    "find_cycles",
]

try:
    from skylos_fast.skylos_fast import DuplicationLimitExceeded, find_duplicated_blocks
except ImportError:
    pass
else:
    __all__ += ["DuplicationLimitExceeded", "find_duplicated_blocks"]
