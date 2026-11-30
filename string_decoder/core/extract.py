"""Locate an encoded string in raw bytes, and cut decoded output at a terminator.

Layouts describe how the *encoded* string is stored:

``fixed``
    exactly ``length`` bytes;
``cstring`` / ``wstring``
    bytes up to a NUL byte / an aligned NUL UTF-16 code unit (at most
    ``max_length`` bytes);
``prefix8``, ``prefix16le``, ``prefix16be``, ``prefix32le``, ``prefix32be``
    a length prefix of that size and byte order, followed by the bytes;
``prefix32le_before``
    the string address points at the bytes and a 32-bit little-endian length
    is stored in the four bytes *before* it (Delphi/Pascal ``AnsiString``);
``delphi``
    like ``prefix32le_before`` but the length counts UTF-16 characters
    (Delphi ``UnicodeString``): the string is ``2 * length`` bytes.

A length prefix is multiplied by ``unit`` (bytes per counted element) and
``delta`` is added (for counts that include or exclude a terminator).  For
the ``before`` layouts the buffer handed to :func:`extract` must start
:func:`window_offset` bytes before the string address (4 bytes earlier).

Terminators describe the *decoded* string: ``none`` keeps everything, ``nul``
cuts at the first NUL byte, ``wnul`` at the first aligned NUL code unit and
``auto`` at the first aligned NUL code unit when the text before it is UTF-16
(:func:`~.scoring.detect_utf16`), else at the first NUL byte.  This covers
strings whose terminator is encrypted together with the text.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Optional, Tuple

from .bytereader import ByteReader
from .ciphers import as_bytes
from .errors import ParseError
from .scoring import detect_utf16

__all__ = (
    "LAYOUTS",
    "TERMINATORS",
    "LENGTH_UNITS",
    "WIDE_LAYOUTS",
    "MAX_STRING_BYTES",
    "MAX_LENGTH_DELTA",
    "DEFAULT_MAX_LENGTH",
    "Extracted",
    "window_size",
    "window_offset",
    "extract",
    "terminate",
    "find_terminator",
    "effective_terminator",
)

LAYOUTS = ("fixed", "cstring", "wstring", "prefix8", "prefix16le", "prefix16be", "prefix32le", "prefix32be",
           "prefix32le_before", "delphi")
TERMINATORS = ("auto", "none", "nul", "wnul")
LENGTH_UNITS = (1, 2, 4)
#: Layouts whose strings are UTF-16: the ``auto`` terminator becomes ``wnul`` for them.
WIDE_LAYOUTS = frozenset({"wstring", "delphi"})
MAX_STRING_BYTES = 1 << 20
MAX_LENGTH_DELTA = 1 << 16
DEFAULT_MAX_LENGTH = 4096

# prefix size, byte order, bytes per counted element, prefix stored before the string address
_PREFIXES = MappingProxyType({
    "prefix8": (1, "little", 1, False),
    "prefix16le": (2, "little", 1, False),
    "prefix16be": (2, "big", 1, False),
    "prefix32le": (4, "little", 1, False),
    "prefix32be": (4, "big", 1, False),
    "prefix32le_before": (4, "little", 1, True),
    "delphi": (4, "little", 2, True),
})


@dataclass(frozen=True)
class Extracted:
    """An encoded string found in a buffer.

    ``offset`` is where ``data`` starts in the buffer (the size of a length
    prefix, else 0); ``consumed`` counts every byte that belongs to the string
    (prefix and terminator included).  ``complete`` is False when a
    ``cstring``/``wstring`` ran into ``max_length`` or the end of the buffer
    without a terminator.
    """

    data: bytes
    offset: int
    consumed: int
    complete: bool
    layout: str


def _layout(layout: object) -> str:
    if not isinstance(layout, str) or layout not in LAYOUTS:
        raise ParseError(f"unknown layout {layout!r}; expected one of {', '.join(LAYOUTS)}")
    return layout


def _limit(value: object, name: str, low: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{name} must be an integer")
    if not low <= value <= MAX_STRING_BYTES:
        raise ParseError(f"{name} must be in the range {low}..{MAX_STRING_BYTES}, got {value}")
    return value


def _unit(unit: object) -> int:
    if isinstance(unit, bool) or unit not in LENGTH_UNITS:
        raise ParseError(f"length unit must be one of {', '.join(str(item) for item in LENGTH_UNITS)}, got {unit!r}")
    return unit  # type: ignore[return-value]


def _delta(delta: object) -> int:
    if isinstance(delta, bool) or not isinstance(delta, int) or not -MAX_LENGTH_DELTA <= delta <= MAX_LENGTH_DELTA:
        raise ParseError(f"length adjustment must be an integer in the range "
                         f"{-MAX_LENGTH_DELTA}..{MAX_LENGTH_DELTA}, got {delta!r}")
    return delta


def window_offset(layout: str) -> int:
    """Where the read window starts relative to the string address (-4 for the ``before`` layouts, else 0)."""
    layout = _layout(layout)
    if layout in _PREFIXES and _PREFIXES[layout][3]:
        return -_PREFIXES[layout][0]
    return 0


def window_size(layout: str, length: Optional[int] = None, max_length: int = DEFAULT_MAX_LENGTH) -> int:
    """How many bytes must be read (from :func:`window_offset`) so that :func:`extract` sees the whole string."""
    layout = _layout(layout)
    if layout == "fixed":
        return _limit(length, "length")
    max_length = _limit(max_length, "max_length")
    if layout == "cstring":
        return max_length + 1
    if layout == "wstring":
        return max_length + 2
    return _PREFIXES[layout][0] + max_length


def extract(buffer: bytes, layout: str, *, length: Optional[int] = None,
            max_length: int = DEFAULT_MAX_LENGTH, unit: int = 1, delta: int = 0) -> Extracted:
    """Find the encoded string at the start of ``buffer`` (raises :class:`ParseError`).

    ``unit`` and ``delta`` apply to length prefixes: the string is
    ``prefix * unit + delta`` bytes long (``delphi`` already counts 2 bytes
    per element, so its effective unit is ``2 * unit``).
    """
    buffer = as_bytes(buffer, "buffer")
    layout = _layout(layout)
    unit = _unit(unit)
    delta = _delta(delta)
    reader = ByteReader(buffer)
    if layout == "fixed":
        length = _limit(length, "length")
        if len(buffer) < length:
            raise ParseError(f"fixed-length string needs {length} bytes, only {len(buffer)} available")
        return Extracted(reader.read(length), 0, length, True, layout)
    max_length = _limit(max_length, "max_length")
    if layout in ("cstring", "wstring"):
        terminator = b"\x00" if layout == "cstring" else b"\x00\x00"
        content, found = reader.read_until(terminator, max_length)
        return Extracted(content, 0, reader.position, found, layout)
    size, endian, intrinsic, _ = _PREFIXES[layout]
    count = reader.uint(size, endian)
    total = count * unit * intrinsic + delta
    shown = f"length prefix {count}" if total == count else f"length prefix {count} ({total} bytes)"
    if total < 0:
        raise ParseError(f"{shown} is negative after the length adjustment")
    if total > max_length:
        raise ParseError(f"{shown} is larger than the maximum of {max_length}")
    if total > reader.remaining:
        raise ParseError(f"{shown} runs past the end of the data ({reader.remaining} bytes left)")
    return Extracted(reader.read(total), size, size + total, True, layout)


def find_terminator(data: bytes, terminator: str) -> Tuple[int, int]:
    """``(end, width)``: where ``terminator`` cuts ``data`` and the size of the terminator found there.

    ``width`` is 0 (and ``end == len(data)``) when nothing is cut.
    """
    data = as_bytes(data)
    if not isinstance(terminator, str) or terminator not in TERMINATORS:
        raise ParseError(f"unknown terminator {terminator!r}; expected one of {', '.join(TERMINATORS)}")
    if terminator == "none":
        return len(data), 0
    if terminator == "auto":
        wide_end, wide_width = find_terminator(data, "wnul")
        if detect_utf16(data[:wide_end]) is not None:
            return wide_end, wide_width
        return find_terminator(data, "nul")
    if terminator == "nul":
        end = data.find(b"\x00")
        return (len(data), 0) if end < 0 else (end, 1)
    position = 0
    while True:
        position = data.find(b"\x00\x00", position)
        if position < 0:
            return len(data), 0
        if position % 2 == 0:
            return position, 2
        position += 1


def terminate(data: bytes, terminator: str) -> bytes:
    """Cut decoded ``data`` at its first terminator (``auto``, ``none``, ``nul`` or ``wnul``)."""
    data = as_bytes(data)
    end, _ = find_terminator(data, terminator)
    return data[:end]


def effective_terminator(terminator: str, layout: Optional[str] = None) -> str:
    """The terminator to use for a string of ``layout``: ``auto`` means ``wnul`` for UTF-16 layouts."""
    if not isinstance(terminator, str) or terminator not in TERMINATORS:
        raise ParseError(f"unknown terminator {terminator!r}; expected one of {', '.join(TERMINATORS)}")
    if terminator == "auto" and layout in WIDE_LAYOUTS:
        return "wnul"
    return terminator
