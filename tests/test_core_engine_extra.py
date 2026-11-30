"""The auto terminator, the new layouts and length units, decode outcomes and safe patch payloads."""

from __future__ import annotations

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.engine import DecodeOutcome, decode_bytes, encoded_length, patch_payload
from string_decoder.core.errors import ParseError
from string_decoder.core.extract import effective_terminator, extract, find_terminator, terminate, window_offset
from string_decoder.core.recipe import parse_recipe

WIDE = "user32.dll".encode("utf-16-le")


# ---------------------------------------------------------------------------
# terminators
# ---------------------------------------------------------------------------

def test_auto_terminator():
    assert terminate(WIDE + b"\x00\x00junk", "auto") == WIDE
    assert terminate(b"user32.dll\x00junk", "auto") == b"user32.dll"
    assert terminate("ab".encode("utf-16-be") + b"\x00\x00x", "auto") == "ab".encode("utf-16-be")
    assert terminate(b"A\x00\x00\x00", "auto") == b"A"
    assert terminate(b"no terminator", "auto") == b"no terminator"
    assert find_terminator(WIDE + b"\x00\x00", "auto") == (len(WIDE), 2)
    assert find_terminator(b"ab\x00", "auto") == (2, 1)
    assert find_terminator(b"ab", "nul") == (2, 0)
    assert find_terminator(b"ab\x00c", "none") == (4, 0)
    with pytest.raises(ParseError):
        find_terminator(b"", "eol")


def test_effective_terminator():
    assert effective_terminator("auto", "wstring") == "wnul"
    assert effective_terminator("auto", "delphi") == "wnul"
    assert effective_terminator("auto", "cstring") == "auto"
    assert effective_terminator("nul", "wstring") == "nul"
    assert effective_terminator("auto") == "auto"
    with pytest.raises(ParseError):
        effective_terminator("x")


# ---------------------------------------------------------------------------
# layouts and length units
# ---------------------------------------------------------------------------

def test_before_layouts():
    assert window_offset("prefix32le_before") == -4 and window_offset("delphi") == -4
    assert window_offset("cstring") == 0
    found = extract(b"\x03\x00\x00\x00abcd", "prefix32le_before")
    assert found.data == b"abc" and found.offset == 4
    delphi = extract((5).to_bytes(4, "little") + "hello".encode("utf-16-le") + b"\x00\x00", "delphi")
    assert delphi.data == "hello".encode("utf-16-le") and delphi.consumed == 14


def test_length_units_and_adjustment():
    assert extract(b"\x02abcd", "prefix8", unit=2).data == b"abcd"
    assert extract(b"\x01abcdefgh", "prefix8", unit=4).data == b"abcd"
    assert extract(b"\x04abcd", "prefix8", delta=-1).data == b"abc"  # the count included the terminator
    assert extract(b"\x02abcd", "prefix8", delta=1).data == b"abc"
    with pytest.raises(ParseError) as info:
        extract(b"\x00abc", "prefix8", delta=-1)
    assert "negative" in str(info.value)
    with pytest.raises(ParseError) as info:
        extract(b"\x03abcdef", "prefix8", unit=2, max_length=4)
    assert "length prefix 3 (6 bytes) is larger than the maximum of 4" in str(info.value)
    for bad in ({"unit": 3}, {"unit": True}, {"delta": 1 << 20}, {"delta": 1.5}):
        with pytest.raises(ParseError):
            extract(b"\x01a", "prefix8", **bad)


# ---------------------------------------------------------------------------
# outcomes
# ---------------------------------------------------------------------------

def test_outcome_records_the_cut_alignment_and_warnings():
    outcome = decode_bytes(parse_recipe("xor_single(0x10)"), C.xor_single(b"user32.dll\x00junk", 0x10),
                           terminator="nul", warnings=("may be truncated",))
    assert outcome.output == b"user32.dll" and outcome.full_output == b"user32.dll\x00junk"
    assert outcome.terminator_width == 1 and outcome.alignment == 1
    assert outcome.warnings == ("may be truncated",)
    failed = decode_bytes(parse_recipe("base64_decode"), b"!!", warnings=("w",))
    assert not failed.ok and failed.warnings == ("w",) and failed.alignment == 0
    for bad in ("text", [1]):
        with pytest.raises(ParseError):
            decode_bytes(parse_recipe("not"), b"a", warnings=bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# patch payloads
# ---------------------------------------------------------------------------

def outcome_of(recipe: str, source: bytes, terminator: str = "auto") -> DecodeOutcome:
    return decode_bytes(parse_recipe(recipe), source, terminator=terminator)


def test_byte_wise_pipelines_patch_only_the_string_and_its_terminator():
    # an encrypted terminator: the extracted source runs on into the next encrypted string
    source = C.xor_single(b"user32.dll\x00next string\x00", 0x41)
    payload, reason = patch_payload(outcome_of("xor_single(0x41)", source))
    assert payload == b"user32.dll\x00" and "11 of" in reason
    wide = C.xor_single(WIDE + b"\x00\x00more", 0x41)
    payload, _ = patch_payload(outcome_of("xor_single(0x41)", wide))
    assert payload == WIDE + b"\x00\x00"
    whole, _ = patch_payload(outcome_of("xor_single(0x41)", C.xor_single(b"abc", 0x41)))
    assert whole == b"abc"


def test_block_ciphers_patch_whole_blocks():
    key = bytes(16)
    plain = b"kernel32.dll\x00" + b"x" * 19  # 32 bytes, the string ends in the first block
    source = C.aes_ecb_encrypt(plain, key)
    payload, _ = patch_payload(outcome_of(f"aes_ecb_decrypt(key=hex:{key.hex()})", source))
    assert payload == plain[:16]
    tea = C.tea_encrypt(b"short\x00\x00\x00" + b"y" * 8, bytes(16))
    payload, _ = patch_payload(outcome_of(f"tea_decrypt(key=hex:{bytes(16).hex()})", tea))
    assert payload == b"short\x00\x00\x00"


def test_length_changing_pipelines():
    encoded = C.base64_encode(b"kernel32.dll")
    payload, reason = patch_payload(outcome_of("base64_decode", encoded))
    assert payload == b"kernel32.dll" + bytes(len(encoded) - 12) and "all" in reason
    cut = C.base64_encode(b"first\x00second")
    payload, reason = patch_payload(outcome_of("base64_decode", cut))
    assert payload is None and "end of the encoded string is unknown" in reason
    trailing = C.base64_encode(b"first\x00\x00\x00")
    assert patch_payload(outcome_of("base64_decode", trailing))[0] == b"first" + bytes(len(trailing) - 5)
    longer = outcome_of("hex_encode", b"ab")
    payload, reason = patch_payload(longer)
    assert payload is None and "longer" in reason
    padded = outcome_of("pkcs7_unpad(4)", b"ab\x02\x02")
    assert patch_payload(padded)[0] == b"ab\x00\x00"


def test_encoded_length_is_the_string_not_the_source():
    # aligned pipeline, terminator cut: the string and its terminator only
    assert encoded_length(outcome_of("xor_single(0x41)", C.xor_single(b"user32.dll\x00next string\x00", 0x41))) == 11
    assert encoded_length(outcome_of("xor_single(0x41)", C.xor_single(WIDE + b"\x00\x00more", 0x41))) == len(WIDE) + 2
    # no cut: the whole source
    assert encoded_length(outcome_of("xor_single(0x41)", C.xor_single(b"abc", 0x41))) == 3
    # block ciphers: whole blocks, at most the source
    key = bytes(16)
    blocks = C.aes_ecb_encrypt(b"kernel32.dll\x00" + b"x" * 19, key)
    assert encoded_length(outcome_of(f"aes_ecb_decrypt(key=hex:{key.hex()})", blocks)) == 16
    # length-changing recipes: positions do not correspond, the whole source
    encoded = C.base64_encode(b"first\x00second")
    assert encoded_length(outcome_of("base64_decode", encoded)) == len(encoded)
    # failed outcomes occupy nothing
    assert encoded_length(outcome_of("base64_decode", b"!!")) == 0
    # the patch writes exactly the encoded length for aligned pipelines
    cut = outcome_of("xor_single(0x41)", C.xor_single(b"user32.dll\x00next", 0x41))
    assert len(patch_payload(cut)[0]) == encoded_length(cut)


def test_unpatchable_outcomes():
    assert patch_payload(outcome_of("base64_decode", b"!!"))[0] is None
    empty = DecodeOutcome(None, b"", b"", 0.0, False, "", "ascii")
    assert patch_payload(empty) == (None, "no encoded bytes")
