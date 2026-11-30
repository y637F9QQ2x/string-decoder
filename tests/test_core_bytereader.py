from __future__ import annotations

import random

import pytest

from string_decoder.core.bytereader import ByteReader
from string_decoder.core.errors import ParseError

FUZZ = 2000


def test_integer_reads():
    reader = ByteReader(b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f")
    assert reader.u8() == 1
    assert reader.u16() == 0x0302
    assert reader.u16("big") == 0x0405
    assert reader.u32() == 0x09080706
    assert reader.position == 9 and reader.remaining == 6 and len(reader) == 15
    reader.seek(0)
    assert reader.u64("big") == 0x0102030405060708
    assert reader.uint(1) == 9
    assert reader.u32("big") == 0x0A0B0C0D
    assert not reader.at_end()
    assert reader.read(2) == b"\x0e\x0f"
    assert reader.at_end()
    assert reader.data[0] == 1


def test_bounds_and_argument_checks():
    reader = ByteReader(b"abc", 1)
    assert reader.peek(2) == b"bc" and reader.position == 1
    reader.skip(2)
    with pytest.raises(ParseError) as info:
        reader.u8()
    assert "truncated" in str(info.value)
    for call in (lambda: reader.read(1), lambda: reader.skip(1), lambda: reader.peek(1), lambda: reader.u32()):
        with pytest.raises(ParseError):
            call()
    for call in (lambda: reader.read(-1), lambda: reader.read(True), lambda: reader.read(1.0),
                 lambda: reader.seek(4), lambda: reader.seek(-1), lambda: reader.uint(3),
                 lambda: reader.uint(4, "middle")):
        with pytest.raises(ParseError):
            call()
    with pytest.raises(ParseError):
        ByteReader("abc")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        ByteReader(b"abc", 4)
    assert ByteReader(bytearray(b"x")).u8() == ord("x")
    assert ByteReader(memoryview(b"yz"), 1).u8() == ord("z")
    assert ByteReader(b"").read(0) == b""


def test_read_until():
    reader = ByteReader(b"abc\x00def\x00")
    assert reader.read_until(b"\x00", 10) == (b"abc", True)
    assert reader.position == 4
    assert reader.read_until(b"\x00", 2) == (b"de", False)
    assert reader.position == 6
    assert reader.read_until(b"\x00", 10) == (b"f", True)
    assert reader.at_end()
    assert reader.read_until(b"\x00", 10) == (b"", False)

    wide = ByteReader(b"\x41\x00\x00\x42\x00\x00")
    assert wide.read_until(b"\x00\x00", 10) == (b"\x41\x00\x00\x42", True)
    odd = ByteReader(b"abc")
    assert odd.read_until(b"\x00\x00", 10) == (b"ab", False)
    for terminator in (b"", "x", b"123456789"):
        with pytest.raises(ParseError):
            ByteReader(b"x").read_until(terminator, 1)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        ByteReader(b"x").read_until(b"\x00", -1)
    exact = ByteReader(b"ab\x00")
    assert exact.read_until(b"\x00", 2) == (b"ab", True)


def test_fuzz_reader_operations_only_raise_parse_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        data = bytes(rng.choice([0, 0, 1, 255, rng.randrange(256)]) for _ in range(rng.randint(0, 20)))
        try:
            reader = ByteReader(data, rng.randint(-1, 22))
        except ParseError:
            continue
        for _ in range(rng.randint(1, 8)):
            operation = rng.randrange(8)
            before = reader.position
            try:
                if operation == 0:
                    assert len(reader.read(rng.randint(-1, 10))) >= 0
                elif operation == 1:
                    reader.uint(rng.choice([1, 2, 4, 8, 3]), rng.choice(["little", "big", "x"]))
                elif operation == 2:
                    reader.seek(rng.randint(-1, 24))
                elif operation == 3:
                    reader.skip(rng.randint(-1, 10))
                elif operation == 4:
                    content, found = reader.read_until(rng.choice([b"\x00", b"\x00\x00", b"\xff"]), rng.randint(0, 12))
                    assert isinstance(found, bool) and len(content) <= 12
                elif operation == 5:
                    reader.peek(rng.randint(0, 10))
                elif operation == 6:
                    reader.u16(rng.choice(["little", "big"]))
                else:
                    reader.u64()
            except ParseError:
                assert reader.position == before
            assert 0 <= reader.position <= len(data)
