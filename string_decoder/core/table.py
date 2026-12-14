"""String tables: split a blob into strings, read pointer and ``{pointer, length}`` arrays.

Table kinds:

``nul`` / ``wnul``
    strings separated by a (plain) NUL byte / an aligned NUL UTF-16 unit;
``nul_decoded`` / ``wnul_decoded``
    the same, but the separators are encrypted too: the whole blob is
    decoded first and the decoded text is split (needs a byte-wise recipe);
``stride``
    fixed-size records of ``stride`` bytes;
``pointers``
    an array of pointers to (encoded) strings;
``ptr_len`` / ``len_ptr``
    an array of ``{pointer, length}`` / ``{length, pointer}`` records;
``offset_len``
    an array of ``{offset, length}`` records; offsets count from a blob base.

Every function bounds-checks its reads and raises :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .bytereader import ByteReader
from .ciphers import as_bytes
from .errors import ParseError

__all__ = (
    "TABLE_KINDS",
    "SPLIT_KINDS",
    "DECODED_SPLIT_KINDS",
    "RECORD_KINDS",
    "MAX_ENTRIES",
    "split_terminated",
    "TerminatedSplitter",
    "split_stride",
    "split_blob",
    "parse_pointers",
    "parse_pairs",
    "entry_size",
    "parse_entry",
)

TABLE_KINDS = ("nul", "wnul", "nul_decoded", "wnul_decoded", "stride", "pointers", "ptr_len", "len_ptr",
               "offset_len")
#: Kinds that cut a blob of encoded string bytes into pieces.
SPLIT_KINDS = ("nul", "wnul", "stride")
#: Kinds that cut the decoded blob into pieces.
DECODED_SPLIT_KINDS = ("nul_decoded", "wnul_decoded")
#: Kinds whose entries are records pointing at the strings.
RECORD_KINDS = ("pointers", "ptr_len", "len_ptr", "offset_len")
MAX_ENTRIES = 100_000
_SIZES = (1, 2, 4, 8)
_ENDIANS = ("little", "big")


def _int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ParseError(f"{name} must be an integer in the range {low}..{high}, got {value!r}")
    return value


def _size(value: object, name: str) -> int:
    if isinstance(value, bool) or value not in _SIZES:
        raise ParseError(f"{name} must be 1, 2, 4 or 8 bytes, got {value!r}")
    return value  # type: ignore[return-value]


def _endian(value: object) -> str:
    if value not in _ENDIANS:
        raise ParseError(f"endian must be 'little' or 'big', got {value!r}")
    return value  # type: ignore[return-value]


def _limit(entries: list) -> None:
    if len(entries) > MAX_ENTRIES:
        raise ParseError(f"a table may have at most {MAX_ENTRIES} entries")


def _count(count: int) -> int:
    """``count`` whole entries, checked against :data:`MAX_ENTRIES` before any of them is read."""
    if count > MAX_ENTRIES:
        raise ParseError(f"a table may have at most {MAX_ENTRIES} entries, got {count}")
    return count


def split_terminated(buffer: bytes, width: int = 1, *, keep_empty: bool = False) -> List[Tuple[int, bytes]]:
    """``(offset, bytes)`` of every string in a blob of NUL-terminated (``width`` 1) or UTF-16 (``width`` 2) strings.

    A last string without a terminator is included.  Empty strings (two
    terminators in a row) are dropped unless ``keep_empty`` is set, which
    keeps the numbering of index-based lookups.
    """
    buffer = as_bytes(buffer, "buffer")
    if width not in (1, 2) or isinstance(width, bool):
        raise ParseError(f"terminator width must be 1 or 2, got {width!r}")
    entries: List[Tuple[int, bytes]] = []
    reader = ByteReader(buffer)
    while not reader.at_end():
        offset = reader.position
        content, found = reader.read_until(b"\x00" * width, reader.remaining)
        if not found and not content:
            break  # a trailing odd byte of a UTF-16 blob
        if content or keep_empty:
            entries.append((offset, content))
            _limit(entries)
    return entries


class TerminatedSplitter:
    """:func:`split_terminated` done lazily, for index-based lookups into a blob.

    :meth:`entry` splits only as far as the entry asked for, so a table
    followed by a long run of NULs (padding, zero-filled data) neither hits
    :data:`MAX_ENTRIES` nor is split in full for a small index.  The entries
    found so far are kept for later lookups.
    """

    def __init__(self, buffer: bytes, width: int = 1, *, keep_empty: bool = False) -> None:
        buffer = as_bytes(buffer, "buffer")
        if width not in (1, 2) or isinstance(width, bool):
            raise ParseError(f"terminator width must be 1 or 2, got {width!r}")
        self._reader = ByteReader(buffer)
        self._width = width
        self._keep_empty = keep_empty
        self._entries: List[Tuple[int, bytes]] = []
        self._done = False

    @property
    def found(self) -> int:
        """The number of entries split off so far (all of them once :meth:`entry` returned None)."""
        return len(self._entries)

    def entry(self, index: int) -> Optional[Tuple[int, bytes]]:
        """``(offset, bytes)`` of entry ``index``, or None when the blob holds fewer entries."""
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise ParseError(f"a table index must be a non-negative integer, got {index!r}")
        if index >= MAX_ENTRIES:
            raise ParseError(f"index {index} is past the {MAX_ENTRIES} entries a table may have")
        reader = self._reader
        separator = b"\x00" * self._width
        while len(self._entries) <= index and not self._done:
            if reader.at_end():
                self._done = True
                break
            offset = reader.position
            content, found = reader.read_until(separator, reader.remaining)
            if not found and not content:
                self._done = True  # a trailing odd byte of a UTF-16 blob
                break
            if content or self._keep_empty:
                self._entries.append((offset, content))
        return self._entries[index] if index < len(self._entries) else None


def split_stride(buffer: bytes, stride: int) -> List[Tuple[int, bytes]]:
    """``(offset, bytes)`` of every whole ``stride``-byte record (a partial last record is dropped)."""
    buffer = as_bytes(buffer, "buffer")
    stride = _int(stride, "stride", 1, 1 << 20)
    count = _count(len(buffer) // stride)
    return [(index * stride, buffer[index * stride:(index + 1) * stride]) for index in range(count)]


def split_blob(buffer: bytes, kind: str, stride: int = 0) -> List[Tuple[int, bytes]]:
    """Split a blob with one of the :data:`SPLIT_KINDS`."""
    if kind == "nul":
        return split_terminated(buffer, 1)
    if kind == "wnul":
        return split_terminated(buffer, 2)
    if kind == "stride":
        return split_stride(buffer, stride)
    raise ParseError(f"unknown blob kind {kind!r}; expected one of {', '.join(SPLIT_KINDS)}")


def parse_pointers(buffer: bytes, size: int, endian: str = "little") -> List[int]:
    """Every whole ``size``-byte pointer in ``buffer`` (a partial last pointer is dropped)."""
    buffer = as_bytes(buffer, "buffer")
    size = _size(size, "pointer size")
    endian = _endian(endian)
    count = _count(len(buffer) // size)
    reader = ByteReader(buffer)
    return [reader.uint(size, endian) for _ in range(count)]


def parse_pairs(buffer: bytes, first: int, second: int, endian: str = "little") -> List[Tuple[int, int]]:
    """Every whole ``(first-size, second-size)`` integer pair in ``buffer``."""
    buffer = as_bytes(buffer, "buffer")
    first = _size(first, "first field size")
    second = _size(second, "second field size")
    endian = _endian(endian)
    count = _count(len(buffer) // (first + second))
    reader = ByteReader(buffer)
    return [(reader.uint(first, endian), reader.uint(second, endian)) for _ in range(count)]


def entry_size(kind: str, pointer_size: int = 8, length_size: int = 4, stride: int = 0) -> int:
    """Bytes per entry of a record table (or of a ``stride`` blob)."""
    if kind == "stride":
        return _int(stride, "stride", 1, 1 << 20)
    if kind == "pointers":
        return _size(pointer_size, "pointer size")
    if kind in ("ptr_len", "len_ptr", "offset_len"):
        return _size(pointer_size, "pointer size") + _size(length_size, "length size")
    raise ParseError(f"table kind {kind!r} has no fixed entry size")


def parse_entry(entry: bytes, kind: str, pointer_size: int = 8, length_size: int = 4,
                endian: str = "little") -> Tuple[int, int]:
    """``(pointer or offset, length)`` from one record; ``pointers`` entries have length -1 (use the layout)."""
    entry = as_bytes(entry, "entry")
    if len(entry) != entry_size(kind, pointer_size, length_size):
        raise ParseError(f"a {kind} entry is {entry_size(kind, pointer_size, length_size)} bytes, got {len(entry)}")
    reader = ByteReader(entry)
    endian = _endian(endian)
    if kind == "pointers":
        return reader.uint(pointer_size, endian), -1
    if kind == "len_ptr":
        length = reader.uint(length_size, endian)
        return reader.uint(pointer_size, endian), length
    pointer = reader.uint(pointer_size, endian)
    return pointer, reader.uint(length_size, endian)
