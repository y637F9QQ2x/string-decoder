from __future__ import annotations

import pytest

from string_decoder.core.errors import ParseError
from string_decoder.core.refs import ArgRef, DataSlice, MemRef, format_ref, is_placeholder, parse_ref


@pytest.mark.parametrize("text,ref", [
    ("$arg0", ArgRef(0)),
    ("$arg31", ArgRef(31)),
    ("@0x401000:16", MemRef(0x401000, 16)),
    ("@4198400:0x10", MemRef(0x401000, 16)),
    ("@$arg2:$arg3", MemRef(ArgRef(2), ArgRef(3))),
    ("@$arg1:12", MemRef(ArgRef(1), 12)),
    ("@0o17:0b11", MemRef(15, 3)),
    ("data[0:16]", DataSlice(0, 16)),
    ("data[-16:]", DataSlice(-16, None)),
    ("data[:4]", DataSlice(None, 4)),
    ("data[:]", DataSlice()),
])
def test_parse_and_format(text, ref):
    assert parse_ref(text) == ref
    assert parse_ref(format_ref(ref)) == ref


def test_text_forms():
    assert format_ref(MemRef(0x401000, 16)) == "@0x401000:16"
    assert format_ref(MemRef(ArgRef(2), ArgRef(3))) == "@$arg2:$arg3"
    assert format_ref(DataSlice(-16, None)) == "data[-16:]"
    assert str(ArgRef(4)) == "$arg4"
    assert is_placeholder(ArgRef(1)) and is_placeholder(MemRef(1, 1)) and not is_placeholder(DataSlice())
    assert not is_placeholder("$arg1")


@pytest.mark.parametrize("text", ["", "$arg", "$argx", "$arg01", "@0x10", "@:4", "@0x10:", "data[0]", "data[a:b]",
                                  "hex:00", "x" * 100, "$ARG1", "@0x10:4:5"])
def test_other_text_is_not_a_reference(text):
    assert parse_ref(text) is None


def test_non_strings_are_not_references():
    assert parse_ref(5) is None


@pytest.mark.parametrize("factory", [
    lambda: ArgRef(32), lambda: ArgRef(-1), lambda: ArgRef(True), lambda: MemRef(-1, 4), lambda: MemRef(0, 0),
    lambda: MemRef(0, 1 << 17), lambda: MemRef("0", 1), lambda: DataSlice(1 << 30, None), lambda: DataSlice("1"),
    lambda: parse_ref("$arg40"),
])
def test_validation(factory):
    with pytest.raises(ParseError):
        factory()


def test_slice_bounds():
    assert DataSlice(0, 16).bounds(32) == range(0, 16)
    assert DataSlice(-4, None).bounds(10) == range(6, 10)
    assert DataSlice(8, 4).bounds(10) == range(8, 8)
    assert DataSlice(0, 16).bounds(5) == range(0, 5)
