"""The kinds of limited request text that the Java flow analysis knows."""

from __future__ import annotations

# Each kind is the name of the set of variables that hold such text, and the mark
# of a helper that returns it.
WORDS = "word_vars"
EXTENSION = "extension_vars"
FILE_NAME = "file_name_vars"
NO_QUOTES = "no_quote_vars"
QUOTED = "quoted_vars"
# Puts parameters of the method together, each of them once, and nothing else that
# a request picks. The result of such a helper is as limited as its arguments.
COMPOSED = "composed_vars"
# The whole text is one word of letters, digits and "_".
PLAIN_WORD = "plain_word_vars"
# See ``commands``.
COMMAND = "command_vars"
# See ``guesses``.
GUESSED = "guessed_vars"
KINDS = (
    WORDS,
    EXTENSION,
    FILE_NAME,
    NO_QUOTES,
    QUOTED,
    COMPOSED,
    PLAIN_WORD,
    COMMAND,
    GUESSED,
)
