"""Bounds-checked sequential reader over an immutable byte string.

Every read checks the remaining length first and raises
:class:`~.errors.ParseError`; the reader never raises ``IndexError`` or
``struct.error``.
"""

from __future__ import annotations

from typing import Tuple, Union

from .errors import ParseError

__all__ = ("ByteReader",)

_ENDIANS = ("little", "big")


def _count(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{name} must be an integer")
    if value < 0:
        raise ParseError(f"{name} must not be negative, got {value}")
    return value


class ByteReader:
    """Read integers and byte runs from ``data`` starting at ``offset``."""

    __slots__ = ("_data", "_pos")

    def __init__(self, data: Union[bytes, bytearray, memoryview], offset: int = 0) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ParseError(f"ByteReader needs bytes, not {type(data).__name__}")
        self._data = bytes(data)
        offset = _count(offset, "offset")
        if offset > len(self._data):
            raise ParseError(f"offset {offset} is beyond the end of {len(self._data)} bytes")
        self._pos = offset

    def __len__(self) -> int:
        return len(self._data)

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def position(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def _need(self, count: int, what: str) -> None:
        if count > self.remaining:
            raise ParseError(
                f"truncated data: {what} needs {count} byte(s) at offset {self._pos}, only {self.remaining} left"
            )

    def seek(self, position: int) -> None:
        position = _count(position, "position")
        if position > len(self._data):
            raise ParseError(f"cannot seek to {position}: data is {len(self._data)} bytes long")
        self._pos = position

    def skip(self, count: int) -> None:
        count = _count(count, "count")
        self._need(count, "skip")
        self._pos += count

    def peek(self, count: int) -> bytes:
        count = _count(count, "count")
        self._need(count, "peek")
        return self._data[self._pos:self._pos + count]

    def read(self, count: int) -> bytes:
        chunk = self.peek(count)
        self._pos += len(chunk)
        return chunk

    def uint(self, size: int, endian: str = "little") -> int:
        if size not in (1, 2, 4, 8):
            raise ParseError(f"unsupported integer size {size!r}")
        if endian not in _ENDIANS:
            raise ParseError(f"endian must be 'little' or 'big', got {endian!r}")
        self._need(size, f"a {size * 8}-bit integer")
        value = int.from_bytes(self._data[self._pos:self._pos + size], endian)  # type: ignore[arg-type]
        self._pos += size
        return value

    def u8(self) -> int:
        return self.uint(1)

    def u16(self, endian: str = "little") -> int:
        return self.uint(2, endian)

    def u32(self, endian: str = "little") -> int:
        return self.uint(4, endian)

    def u64(self, endian: str = "little") -> int:
        return self.uint(8, endian)

    def read_until(self, terminator: bytes, limit: int) -> Tuple[bytes, bool]:
        """Read up to ``limit`` bytes before ``terminator``.

        The terminator is searched only at offsets that are multiples of its
        length from the current position (so a UTF-16 NUL never straddles two
        code units).  Returns ``(content, found)``; the terminator itself is
        consumed but not returned.  Without a terminator inside ``limit`` bytes
        (or before the end) the content is cut to a whole number of units.
        """
        if not isinstance(terminator, bytes) or not 1 <= len(terminator) <= 8:
            raise ParseError("terminator must be 1 to 8 bytes")
        limit = _count(limit, "limit")
        width = len(terminator)
        end = min(len(self._data), self._pos + limit + width)
        search = self._pos
        while True:
            found = self._data.find(terminator, search, end)
            if found < 0:
                break
            if (found - self._pos) % width == 0:
                content = self._data[self._pos:found]
                self._pos = found + width
                return content, True
            search = found + 1
        available = min(limit, self.remaining)
        available -= available % width
        content = self._data[self._pos:self._pos + available]
        self._pos += available
        return content, False
