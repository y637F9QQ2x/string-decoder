from __future__ import annotations

import random

import pytest

from string_decoder.core import table as T
from string_decoder.core.errors import ParseError


def test_split_terminated():
    assert T.split_terminated(b"ab\x00cd\x00\x00ef") == [(0, b"ab"), (3, b"cd"), (7, b"ef")]
    assert T.split_terminated(b"ab\x00\x00cd", keep_empty=True) == [(0, b"ab"), (3, b""), (4, b"cd")]
    wide = "ab".encode("utf-16-le") + b"\x00\x00" + "c".encode("utf-16-le") + b"\x00\x00x"
    assert T.split_terminated(wide, 2) == [(0, "ab".encode("utf-16-le")), (6, "c".encode("utf-16-le"))]
    assert T.split_terminated(b"") == []
    with pytest.raises(ParseError):
        T.split_terminated(b"ab", 3)


def test_split_stride_and_blob():
    assert T.split_stride(b"abcdefg", 3) == [(0, b"abc"), (3, b"def")]
    assert T.split_blob(b"abcd", "stride", 2) == [(0, b"ab"), (2, b"cd")]
    assert T.split_blob(b"a\x00b", "nul") == [(0, b"a"), (2, b"b")]
    assert T.split_blob("a".encode("utf-16-le") + b"\x00\x00", "wnul") == [(0, b"a\x00")]
    with pytest.raises(ParseError):
        T.split_blob(b"", "pointers")
    with pytest.raises(ParseError):
        T.split_stride(b"abc", 0)


def test_pointers_and_pairs():
    assert T.parse_pointers((0x401000).to_bytes(4, "little") + b"\x01\x02", 4) == [0x401000]
    assert T.parse_pointers((0x401000).to_bytes(8, "big"), 8, "big") == [0x401000]
    assert T.parse_pairs(b"\x10\x00\x00\x00\x05\x00", 4, 2) == [(0x10, 5)]
    for call in (lambda: T.parse_pointers(b"", 3), lambda: T.parse_pointers(b"", 4, "middle"),
                 lambda: T.parse_pairs(b"", 4, 5), lambda: T.parse_pointers(b"", True)):
        with pytest.raises(ParseError):
            call()


def test_entries():
    assert T.entry_size("pointers", 8) == 8
    assert T.entry_size("ptr_len", 4, 4) == 8 and T.entry_size("offset_len", 8, 2) == 10
    assert T.entry_size("stride", stride=12) == 12
    with pytest.raises(ParseError):
        T.entry_size("nul")
    ptr = (0x1000).to_bytes(4, "little")
    length = (7).to_bytes(4, "little")
    assert T.parse_entry(ptr, "pointers", 4) == (0x1000, -1)
    assert T.parse_entry(ptr + length, "ptr_len", 4, 4) == (0x1000, 7)
    assert T.parse_entry(length + ptr, "len_ptr", 4, 4) == (0x1000, 7)
    assert T.parse_entry(ptr + length, "offset_len", 4, 4) == (0x1000, 7)
    with pytest.raises(ParseError):
        T.parse_entry(ptr, "ptr_len", 4, 4)
    with pytest.raises(ParseError):
        T.parse_entry(ptr, "pointers", 4, 4, "middle")


def test_entry_limit(monkeypatch):
    monkeypatch.setattr(T, "MAX_ENTRIES", 2)
    with pytest.raises(ParseError):
        T.split_terminated(b"a\x00b\x00c")
    with pytest.raises(ParseError):
        T.split_stride(b"abc", 1)
    with pytest.raises(ParseError):
        T.parse_pointers(bytes(12), 4)
    with pytest.raises(ParseError):
        T.parse_pairs(bytes(24), 4, 4)


def test_entry_limit_is_checked_before_any_entry_is_read(monkeypatch):
    monkeypatch.setattr(T, "MAX_ENTRIES", 2)
    reads = []

    class CountingReader(T.ByteReader):
        def uint(self, *args, **kwargs):
            reads.append(1)
            return super().uint(*args, **kwargs)

    class CountingBytes(bytes):
        def __getitem__(self, item):
            reads.append(1)
            return bytes.__getitem__(self, item)

    monkeypatch.setattr(T, "ByteReader", CountingReader)
    monkeypatch.setattr(T, "as_bytes", lambda value, name="data": value)
    for call in (lambda: T.parse_pointers(CountingBytes(12), 4), lambda: T.parse_pairs(CountingBytes(24), 4, 4),
                 lambda: T.split_stride(CountingBytes(b"abc"), 1)):
        with pytest.raises(ParseError) as info:
            call()
        assert "at most 2 entries, got 3" in str(info.value)
    assert reads == []
    assert T.parse_pointers(CountingBytes(8), 4) == [0, 0] and len(reads) == 2  # within the limit: read as before
    assert T.split_stride(CountingBytes(b"abcd"), 2) == [(0, b"ab"), (2, b"cd")]


def test_fuzz_only_raises_parse_errors():
    rng = random.Random(42)
    for _ in range(2000):
        data = bytes(rng.choice([0, 0, 1, rng.randrange(256)]) for _ in range(rng.randint(0, 20)))
        kind = rng.choice(T.TABLE_KINDS + ("bogus",))
        try:
            if kind in T.SPLIT_KINDS or kind == "bogus":
                for offset, piece in T.split_blob(data, kind, rng.choice([0, 1, 3])):
                    assert data[offset:offset + len(piece)] == piece
            else:
                size = T.entry_size(kind, rng.choice([1, 2, 4, 8]), rng.choice([1, 2, 4, 8, 3]))
                T.parse_entry(data[:size], kind, 4, 4)
        except ParseError:
            pass
