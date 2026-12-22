"""Exception hierarchy of the String Decoder core.

Every error the core raises on purpose derives from :class:`DecoderError`, so
callers can catch one class and never see ``IndexError``, ``struct.error``,
``RecursionError`` or ``MemoryError`` escaping from malformed input.
"""

from __future__ import annotations

__all__ = ("DecoderError", "ParseError", "CipherError", "DSLError", "DSLRuntimeError", "DecodeCancelled")


class DecoderError(Exception):
    """Base class of every error raised deliberately by ``string_decoder.core``."""


class ParseError(DecoderError, ValueError):
    """Malformed or over-limit input: encoded text, recipes, profiles, DSL source, string layouts."""


class CipherError(DecoderError, ValueError):
    """Invalid cipher parameters, or data a cipher cannot process (for example a partial block)."""


class DecodeCancelled(DecoderError):
    """A ``should_cancel`` callback asked a long-running transform to stop."""


class DSLError(ParseError):
    """A DSL program that cannot be compiled.

    ``position`` is the 0-based offset into the program source, or -1 when the
    problem is not tied to one place.
    """

    def __init__(self, message: str, position: int = -1) -> None:
        self.position = position
        self.reason = message
        if position >= 0:
            message = f"{message} (at offset {position})"
        super().__init__(message)


class DSLRuntimeError(DSLError):
    """A DSL program that failed while running (division by zero, bad data index, step limit)."""
