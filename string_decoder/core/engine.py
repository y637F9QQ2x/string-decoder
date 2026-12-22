"""Decode one encoded string: run the pipeline, cut at the terminator, score the result.

:func:`patch_payload` decides which bytes may replace the encoded string when
results are written back into a binary: only the bytes that belong to the
decoded string are overwritten, never the encoded data that follows it.
:func:`encoded_length` is the size of that string in the binary (for the
data variable and the inline string that annotate it).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from .ciphers import as_bytes
from .errors import DecoderError, ParseError
from .extract import TERMINATORS, find_terminator
from .pipeline import TransformPipeline
from .scoring import DEFAULT_THRESHOLD, decode_text, score_details

__all__ = ("DecodeOutcome", "check_threshold", "decode_bytes", "encoded_length", "make_outcome", "patch_payload")


@dataclass(frozen=True)
class DecodeOutcome:
    """Result of decoding one string; ``error`` is set (and ``output`` empty) when decoding failed.

    ``full_output`` is what the pipeline produced before the terminator cut
    it to ``output``; ``terminator_width`` is the size of the terminator found
    (0 when the output was not cut).  ``alignment`` describes how decoded
    bytes line up with encoded bytes (see
    :attr:`~.pipeline.TransformPipeline.alignment`).  ``warnings`` holds
    non-fatal problems such as a string that had to be truncated.
    """

    address: Optional[int]
    source: bytes
    output: bytes
    score: float
    plausible: bool
    text: str
    encoding: str
    error: Optional[str] = None
    full_output: bytes = b""
    terminator_width: int = 0
    alignment: int = 0
    warnings: Tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.error is None


def check_threshold(threshold: object) -> float:
    """Validate a scoring threshold (a finite number in 0..1)."""
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ParseError("threshold must be a number")
    value = float(threshold)
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ParseError(f"threshold must be between 0 and 1, got {threshold!r}")
    return value


def _check_warnings(warnings: object) -> Tuple[str, ...]:
    if isinstance(warnings, str) or not isinstance(warnings, (list, tuple)):
        raise ParseError("warnings must be a sequence of strings")
    if not all(isinstance(item, str) for item in warnings):
        raise ParseError("warnings must be strings")
    return tuple(warnings)


def decode_bytes(pipeline: TransformPipeline, data: bytes, *, threshold: float = DEFAULT_THRESHOLD,
                 terminator: str = "none", address: Optional[int] = None,
                 warnings: Tuple[str, ...] = (), should_cancel: Optional[Callable[[], bool]] = None) -> DecodeOutcome:
    """Decode ``data`` with ``pipeline``.

    Decoding problems (:class:`DecoderError`) are reported in the outcome
    instead of being raised; invalid arguments still raise :class:`ParseError`.
    ``warnings`` are copied into the outcome (for problems found while the
    encoded string was located).  ``should_cancel`` is passed to
    :meth:`~.pipeline.TransformPipeline.apply`: a cancelled decode is an
    outcome whose error ends with ``cancelled``.
    """
    if not isinstance(pipeline, TransformPipeline):
        raise ParseError("decode_bytes needs a TransformPipeline")
    source = as_bytes(data)
    threshold = check_threshold(threshold)
    if not isinstance(terminator, str) or terminator not in TERMINATORS:
        raise ParseError(f"unknown terminator {terminator!r}")
    notes = _check_warnings(warnings)
    alignment = pipeline.alignment
    try:
        full = pipeline.apply(source, should_cancel)
    except DecoderError as exc:
        return DecodeOutcome(address, source, b"", 0.0, False, "", "binary", str(exc), alignment=alignment,
                             warnings=notes)
    end, width = find_terminator(full, terminator)
    return make_outcome(source, full[:end], threshold=threshold, address=address, full_output=full,
                        terminator_width=width, alignment=alignment, warnings=notes)


def make_outcome(source: bytes, output: bytes, *, threshold: float = DEFAULT_THRESHOLD, address: Optional[int] = None,
                 full_output: Optional[bytes] = None, terminator_width: int = 0, alignment: int = 0,
                 warnings: Tuple[str, ...] = ()) -> DecodeOutcome:
    """A successful outcome for ``output`` already decoded from ``source`` (scored against ``threshold``)."""
    source = as_bytes(source)
    output = as_bytes(output)
    threshold = check_threshold(threshold)
    details = score_details(output)
    text, encoding = decode_text(output)
    full = output if full_output is None else as_bytes(full_output)
    return DecodeOutcome(address, source, output, details.score, details.score > threshold, text, encoding,
                         None, full, terminator_width, alignment, _check_warnings(warnings))


def encoded_length(outcome: DecodeOutcome) -> int:
    """How many bytes of ``outcome.source`` (from its first byte) the decoded string occupies.

    For aligned pipelines (decoded byte *i* comes from encoded byte *i*)
    whose output the terminator cut: the decoded string and its terminator,
    rounded up to whole blocks for block ciphers, at most the source.  The
    source often runs on past the string (to the first encrypted NUL byte, or
    to the maximum length), so the bytes after the terminator belong to the
    next strings.  Otherwise - nothing was cut, or the recipe changes the data
    length so that encoded and decoded positions do not correspond - the
    whole source.  0 for a failed outcome.
    """
    if not outcome.ok:
        return 0
    source = len(outcome.source)
    width = outcome.terminator_width
    alignment = outcome.alignment
    if alignment < 1 or not width:
        return source
    end = len(outcome.output) + width
    if alignment > 1:
        end = -(-end // alignment) * alignment
    return min(end, source)


def patch_payload(outcome: DecodeOutcome) -> Tuple[Optional[bytes], str]:
    """The bytes to write over ``outcome.source`` (from its first byte), or ``(None, reason)``.

    * Aligned pipelines (decoded byte *i* comes from encoded byte *i*): when
      the terminator cut the output, only the decoded string and its
      terminator are written (rounded up to whole blocks for block ciphers)
      and the bytes after it stay encoded; otherwise the whole source is
      replaced (padded with NUL bytes when the output is shorter).
    * Other pipelines (encodings, slices, compression): the whole source is
      replaced by the output padded with NUL bytes, unless the output is longer
      than the source, or the terminator cut the output while more (non-NUL)
      decoded bytes followed it (then the end of the encoded string is unknown
      and the source probably covers the next strings too).
    """
    if not outcome.ok:
        return None, "decoding failed"
    source = len(outcome.source)
    if not source:
        return None, "no encoded bytes"
    output = outcome.output
    full = outcome.full_output or output
    width = outcome.terminator_width
    alignment = outcome.alignment
    if alignment >= 1:
        end = encoded_length(outcome)
        payload = full[:end]
        return payload + b"\x00" * (end - len(payload)), f"{end} of {source} encoded byte(s)"
    if width and full[len(output) + width:].strip(b"\x00"):
        return None, ("the decoded string ends before the decoded data does and the recipe changes the data "
                      "length, so the end of the encoded string is unknown")
    if len(output) > source:
        return None, f"the decoded string ({len(output)} bytes) is longer than the encoded one ({source} bytes)"
    return output + b"\x00" * (source - len(output)), f"all {source} encoded byte(s)"
