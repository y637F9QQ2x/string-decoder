from __future__ import annotations

import random

import pytest

from string_decoder.core.errors import CipherError, ParseError
from string_decoder.core.extract import (
    LAYOUTS, MAX_STRING_BYTES, TERMINATORS, Extracted, extract, terminate, window_size,
)

FUZZ = 2000

_PREFIX = {"prefix8": (1, "little"), "prefix16le": (2, "little"), "prefix16be": (2, "big"),
           "prefix32le": (4, "little"), "prefix32be": (4, "big"), "prefix32le_before": (4, "little"),
           "delphi": (4, "little")}


def encode(data: bytes, layout: str) -> bytes:
    """Writer for every layout (the inverse of :func:`extract`)."""
    if layout == "fixed":
        return data
    if layout == "cstring":
        return data + b"\x00"
    if layout == "wstring":
        return data + b"\x00\x00"
    size, endian = _PREFIX[layout]
    count = len(data) // 2 if layout == "delphi" else len(data)
    return count.to_bytes(size, endian) + data


def test_window_size():
    assert window_size("fixed", 10) == 10
    assert window_size("cstring", max_length=100) == 101
    assert window_size("wstring", max_length=100) == 102
    assert window_size("prefix8", max_length=100) == 101
    assert window_size("prefix16be", max_length=100) == 102
    assert window_size("prefix32le", max_length=100) == 104
    for args in (("fixed", None), ("fixed", 0), ("fixed", MAX_STRING_BYTES + 1), ("cstring", None, 0),
                 ("cstring", None, True), ("bogus", 1), (None, 1)):
        with pytest.raises(ParseError):
            window_size(*args)  # type: ignore[arg-type]


def test_fixed_layout():
    assert extract(b"abcdef", "fixed", length=4) == Extracted(b"abcd", 0, 4, True, "fixed")
    with pytest.raises(ParseError) as info:
        extract(b"abc", "fixed", length=4)
    assert "needs 4 bytes, only 3 available" in str(info.value)
    with pytest.raises(ParseError):
        extract(b"abc", "fixed")


def test_cstring_layout():
    assert extract(b"abc\x00def", "cstring") == Extracted(b"abc", 0, 4, True, "cstring")
    assert extract(b"\x00abc", "cstring") == Extracted(b"", 0, 1, True, "cstring")
    assert extract(b"abcdef", "cstring", max_length=4) == Extracted(b"abcd", 0, 4, False, "cstring")
    assert extract(b"abcd\x00", "cstring", max_length=4) == Extracted(b"abcd", 0, 5, True, "cstring")
    assert extract(b"abc", "cstring") == Extracted(b"abc", 0, 3, False, "cstring")
    assert extract(b"", "cstring") == Extracted(b"", 0, 0, False, "cstring")


def test_wstring_layout_only_matches_aligned_units():
    wide = "hi".encode("utf-16-le")
    assert extract(wide + b"\x00\x00zz", "wstring") == Extracted(wide, 0, 6, True, "wstring")
    # "\x01\x00\x00\x02" holds 00 00 at an odd offset: not a terminator
    assert extract(b"\x01\x00\x00\x02\x00\x00", "wstring").data == b"\x01\x00\x00\x02"
    assert extract(b"abcde", "wstring", max_length=3) == Extracted(b"ab", 0, 2, False, "wstring")
    assert extract(b"abc", "wstring").data == b"ab"


def test_prefixed_layouts():
    assert extract(b"\x03abcd", "prefix8") == Extracted(b"abc", 1, 4, True, "prefix8")
    assert extract(b"\x03\x00abc", "prefix16le").data == b"abc"
    assert extract(b"\x00\x03abc", "prefix16be").data == b"abc"
    assert extract(b"\x02\x00\x00\x00ab", "prefix32le") == Extracted(b"ab", 4, 6, True, "prefix32le")
    assert extract(b"\x00\x00\x00\x02ab", "prefix32be").data == b"ab"
    assert extract(b"\x00", "prefix8").data == b""
    with pytest.raises(ParseError) as info:
        extract(b"\x05abc", "prefix8")
    assert "runs past the end" in str(info.value)
    with pytest.raises(ParseError) as info:
        extract(b"\xff\xff\xff\x7f", "prefix32le")
    assert "larger than the maximum" in str(info.value)
    with pytest.raises(ParseError) as info:
        extract(b"\x01", "prefix16le")
    assert "truncated" in str(info.value)
    with pytest.raises(ParseError):
        extract(b"", "prefix8")


def test_extract_argument_validation():
    with pytest.raises(ParseError):
        extract(b"abc", "utf7")
    with pytest.raises(ParseError):
        extract(b"abc", "cstring", max_length=0)
    with pytest.raises(CipherError):
        extract("abc", "cstring")  # type: ignore[arg-type]


def test_terminate():
    assert terminate(b"abc\x00def", "none") == b"abc\x00def"
    assert terminate(b"abc\x00def", "nul") == b"abc"
    assert terminate(b"abc", "nul") == b"abc"
    wide = "ab".encode("utf-16-le")
    assert terminate(wide + b"\x00\x00junk", "wnul") == wide
    assert terminate(b"\x01\x00\x00\x02", "wnul") == b"\x01\x00\x00\x02"
    assert terminate(b"\x01\x00\x00\x02\x00\x00", "wnul") == b"\x01\x00\x00\x02"
    assert terminate(b"", "wnul") == b""
    for bad in ("NUL", None, 0):
        with pytest.raises(ParseError):
            terminate(b"abc", bad)  # type: ignore[arg-type]
    assert set(TERMINATORS) == {"auto", "none", "nul", "wnul"}


def test_round_trip_every_layout():
    rng = random.Random(42)
    for _ in range(FUZZ):
        layout = rng.choice(LAYOUTS)
        data = bytes(rng.randrange(1, 256) for _ in range(rng.randint(0, 40)))
        if layout == "wstring":
            data = b"".join(bytes([rng.randrange(1, 256), rng.randrange(256)]) for _ in range(len(data) // 2))
        if layout == "delphi":
            data = data[:len(data) // 2 * 2]
        if layout == "fixed" and not data:
            data = b"x"
        buffer = encode(data, layout) + bytes(rng.randrange(256) for _ in range(rng.randint(0, 8)))
        found = extract(buffer, layout, length=len(data) if layout == "fixed" else None, max_length=64)
        assert found.data == data
        assert found.complete
        assert found.consumed == len(encode(data, layout))
        assert buffer[found.offset:found.offset + len(data)] == data


def test_fuzz_extract_only_raises_parse_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        buffer = bytes(rng.choice([0, 0, 1, 2, 255, rng.randrange(256)]) for _ in range(rng.randint(0, 24)))
        layout = rng.choice(LAYOUTS)
        max_length = rng.choice([1, 2, 3, 8, 64, MAX_STRING_BYTES])
        length = rng.choice([None, 0, 1, 5, 30, -1])
        try:
            found = extract(buffer, layout, length=length, max_length=max_length)
        except ParseError:
            continue
        assert found.consumed <= len(buffer)
        assert len(found.data) <= max(max_length, length or 0)
        assert buffer[found.offset:found.offset + len(found.data)] == found.data
