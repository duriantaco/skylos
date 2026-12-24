"""Non-code file types shared by change maps and executable line coverage."""

from pathlib import PurePosixPath

MARKDOWN = frozenset({".md", ".markdown", ".mdown", ".mkd", ".mkdn", ".mkdown"})
_DOCUMENTS = MARKDOWN | {".rst", ".adoc", ".asciidoc"}
_ASSETS = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".avif",
        ".bmp",
        ".ico",
        ".tif",
        ".tiff",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
    }
)


def document_kind(path: str) -> str | None:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in _DOCUMENTS:
        return "documentation"
    if suffix in _ASSETS:
        return "asset"
    return None
