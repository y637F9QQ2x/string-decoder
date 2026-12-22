from __future__ import annotations

import base64
import bz2
import gzip
import lzma
import random
import zlib

import pytest

from string_decoder.core import textcodecs as T
from string_decoder.core.errors import CipherError, ParseError
from string_decoder.core.pipeline import REMOVED_STEPS, step_names, step_spec
from string_decoder.core.recipe import parse_recipe

import _vectors as V

FUZZ = 2000


def h(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


# ---------------------------------------------------------------------------
# known answers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vector", V.GENERATED["codecs"]["base58"], ids=lambda vector: vector["data"][:12] or "empty")
def test_base58_matches_an_independent_implementation(vector):
    """Known answers of the ``base58`` package, Bitcoin and Ripple alphabets."""
    data = bytes.fromhex(vector["data"])
    for alphabet in ("bitcoin", "ripple"):
        assert T.base58_encode(data, alphabet) == vector[alphabet].encode("ascii")
        assert T.base58_decode(vector[alphabet], alphabet) == data
    # the Flickr alphabet has the same digits in another order: lower-case letters before upper-case ones
    bitcoin, flickr = T.BASE58_ALPHABETS["bitcoin"], T.BASE58_ALPHABETS["flickr"]
    assert T.base58_encode(data, "flickr") == vector["bitcoin"].translate(str.maketrans(bitcoin, flickr)).encode()


def test_base58_details():
    assert T.base58_encode(b"") == b"" and T.base58_decode(b"") == b""
    assert T.base58_encode(b"\x00") == b"1" and T.base58_decode("1") == b"\x00"
    encoded = T.base58_encode(b"\x00\x00secret")
    assert encoded.startswith(b"11") and T.base58_decode(encoded + b"\x00\x00") == b"\x00\x00secret"
    assert T.base58_decode(T.base58_encode(b"\x01\x02", "ripple"), "ripple") == b"\x01\x02"
    bitcoin = T.BASE58_ALPHABETS["bitcoin"]
    assert T.BASE58_ALPHABETS["flickr"] == bitcoin[:9] + bitcoin[33:] + bitcoin[9:33]
    with pytest.raises(ParseError) as info:
        T.base58_decode("0OIl")  # characters Base58 leaves out
    assert "invalid base58 character '0' at offset 0" in str(info.value)


def test_base62():
    assert T.base62_encode(b"\x00\x01") == b"01"
    assert T.base62_decode("01") == b"\x00\x01"
    assert T.base62_encode((61).to_bytes(1, "big")) == b"z"
    assert T.base62_encode((61).to_bytes(1, "big"), "inverted") == b"Z"
    custom = "".join(reversed(T.BASE62_ALPHABETS["std"]))
    assert T.base62_decode(T.base62_encode(b"secret", custom), custom) == b"secret"
    with pytest.raises(CipherError):
        T.base62_encode(b"x", "abc")
    with pytest.raises(CipherError):
        T.base62_encode(b"x", "a" * 62)  # repeated characters


def test_bignum_limits(monkeypatch):
    monkeypatch.setattr(T, "MAX_BIGNUM_BYTES", 4)
    with pytest.raises(ParseError):
        T.base58_encode(b"12345")
    with pytest.raises(ParseError):
        T.base58_decode("2" * 9)


def test_base85_family():
    data = bytes(range(40))
    assert T.base85_encode(data) == base64.b85encode(data)
    assert T.base85_decode(base64.b85encode(data) + b"\n") == data
    assert T.ascii85_encode(data) == base64.a85encode(data)
    assert T.ascii85_encode(data, True) == base64.a85encode(data, adobe=True)
    assert T.ascii85_decode(base64.a85encode(data, adobe=True)) == data
    assert T.ascii85_decode(base64.a85encode(data)) == data
    with pytest.raises(CipherError):
        T.ascii85_encode(data, "yes")  # type: ignore[arg-type]
    for bad in (b"~~~~~", b"\x01\x02"):
        with pytest.raises(ParseError):
            T.base85_decode(bad)
    with pytest.raises(ParseError):
        T.ascii85_decode(b"<~\x7f~>")


@pytest.mark.parametrize("vector", V.GENERATED["codecs"]["z85"], ids=lambda vector: vector["data"][:12])
def test_z85_matches_an_independent_implementation(vector):
    """Known answers of pyzmq's Z85 module."""
    data = bytes.fromhex(vector["data"])
    assert T.z85_encode(data) == vector["text"].encode("ascii")
    assert T.z85_decode(vector["text"]) == data


def test_z85_details():
    assert T.z85_decode(T.z85_encode(bytes(range(32)))) == bytes(range(32))
    with pytest.raises(ParseError):
        T.z85_encode(b"abc")
    with pytest.raises(ParseError):
        T.z85_decode("abcd")
    with pytest.raises(ParseError) as info:
        T.z85_decode("abcd,fghij")
    assert "invalid z85 character ','" in str(info.value)


def test_base91_was_removed_with_an_explanation():
    """basE91 is defined only by its reference implementation, so String Decoder no longer offers it."""
    assert not hasattr(T, "base91_encode") and not hasattr(T, "base91_decode")
    assert not [name for name in step_names() if "base91" in name]
    for name in ("base91_decode", "base91_encode"):
        assert name in REMOVED_STEPS
        with pytest.raises(ParseError) as info:
            step_spec(name)
        assert "no longer available" in str(info.value) and "Limitations" in str(info.value)
    with pytest.raises(ParseError) as info:
        parse_recipe("xor_single(0x55) | base91_decode")
    assert "basE91 support was removed" in str(info.value)


def test_text_input_validation():
    with pytest.raises(ParseError):
        T.base58_decode("3Kxé")
    with pytest.raises(CipherError):
        T.base58_decode(5)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# hex, UTF-16, escapes
# ---------------------------------------------------------------------------

def test_lenient_hex():
    assert T.hex_decode_lenient("0x41, 0x42 \\x43:44-45.46|47_48") == b"ABCDEFGH"
    assert T.hex_decode_lenient(b"de ad be ef\x00") == h("deadbeef")
    with pytest.raises(ParseError) as info:
        T.hex_decode_lenient("41 4g")
    assert "invalid hex character 'g' at offset 4" in str(info.value)
    with pytest.raises(ParseError):
        T.hex_decode_lenient("414")


def test_utf16_narrow_and_widen():
    wide = "aGVsbG8=".encode("utf-16-le")
    assert T.utf16_narrow(wide) == b"aGVsbG8="
    assert T.utf16_narrow(wide[:-1]) == b"aGVsbG8="  # the lost high byte of the last unit was zero
    assert T.utf16_narrow("ab".encode("utf-16-be"), "big") == b"ab"
    assert T.utf16_narrow("ab".encode("utf-16-be") + b"\x00", "big") == b"ab"
    assert T.utf16_widen(b"ab") == "ab".encode("utf-16-le")
    assert T.utf16_widen(b"ab", "big") == "ab".encode("utf-16-be")
    with pytest.raises(ParseError) as info:
        T.utf16_narrow("aā".encode("utf-16-le"))
    assert "unit 1 has a non-zero high byte 0x01" in str(info.value)
    assert T.utf16_narrow("aā".encode("utf-16-le"), strict=False) == b"a\x01"
    with pytest.raises(CipherError):
        T.utf16_narrow(b"", "middle")
    with pytest.raises(CipherError):
        T.utf16_narrow(b"", strict="no")  # type: ignore[arg-type]


@pytest.mark.parametrize("text,style,expected", [
    (b"%41%62c%zz%4", "auto", b"Abc%zz%4"),
    (b"%41\\x42", "percent", b"A\\x42"),
    (b"\\x41\\n\\t\\r\\0\\a\\b\\f\\v\\\\\\'\\\"\\?\\/", "c", b"A\n\t\r\x00\x07\x08\x0c\x0b\\'\"?/"),
    (b"\\101\\60\\0", "c", b"A0\x00"),
    (b"\\u0041\\u00e9\\u{1F600}", "js", "Aé\U0001f600".encode("utf-8")),
    (b"\\ud83d\\ude00", "js", "\U0001f600".encode("utf-8")),
    (b"\\ud83d!", "js", "�!".encode("utf-8")),
    (b"\\u12\\u{110000}\\u{}\\q\\", "auto", b"\\u12\\u{110000}\\u{}\\q\\"),
    (b"\\101", "js", b"\\101"),
    (b"\\u0041", "c", b"\\u0041"),
    (b"\\x4", "auto", b"\\x4"),
])
def test_unescape(text, style, expected):
    assert T.unescape(text, style) == expected


def test_unescape_validation():
    with pytest.raises(CipherError):
        T.unescape(b"", "html")


# ---------------------------------------------------------------------------
# decompression
# ---------------------------------------------------------------------------

def test_zlib_formats():
    data = b"kernel32.dll VirtualAlloc " * 20
    assert T.zlib_decompress(zlib.compress(data)) == data
    assert T.zlib_decompress(gzip.compress(data)) == data
    assert T.zlib_decompress(zlib.compress(data), "zlib") == data
    assert T.zlib_decompress(gzip.compress(data), "gzip") == data
    raw = T.zlib_compress(data, "raw")
    assert T.zlib_decompress(raw, "raw") == data
    assert T.zlib_decompress(T.zlib_compress(data, "gzip", 1), "auto") == data
    assert T.zlib_decompress(b"") == b""
    with pytest.raises(ParseError):
        T.zlib_decompress(b"not compressed")
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(zlib.compress(data)[:-6])
    assert "truncated" in str(info.value)
    with pytest.raises(CipherError):
        T.zlib_decompress(b"", "zip")
    with pytest.raises(CipherError):
        T.zlib_compress(b"", "zlib", 10)


def test_zlib_auto_falls_back_to_raw_deflate():
    data = "Software\\Microsoft\\Windows\\CurrentVersion\\Run".encode("utf-16-le") * 4
    raw = T.zlib_compress(data, "raw")  # what .NET DeflateStream and PHP gzdeflate write: no header
    assert T.zlib_decompress(raw) == data
    assert T.zlib_decompress(raw, "auto") == T.zlib_decompress(raw, "raw") == data
    assert T.zlib_decompress(T.zlib_compress(b"x", "raw", 0)) == b"x"  # a stored block
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(raw, "zlib")  # an explicit format does not fall back
    assert "invalid zlib data" in str(info.value)
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(b"not compressed")
    assert "neither zlib or gzip data" in str(info.value) and "nor raw deflate data" in str(info.value)
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(raw[:-4])
    assert "nor raw deflate data (truncated)" in str(info.value)
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(raw[:-4], "raw")
    assert str(info.value) == "raw data is truncated"
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(gzip.compress(data)[:-9])
    assert str(info.value) == "zlib or gzip data is truncated"


def test_decompression_bombs_are_bounded(monkeypatch):
    monkeypatch.setattr(T, "MAX_OUTPUT_BYTES", 1000)
    bomb = bytes(5000)
    for decompress, packed in ((T.zlib_decompress, zlib.compress(bomb)), (T.lzma_decompress, lzma.compress(bomb)),
                               (T.bz2_decompress, bz2.compress(bomb))):
        with pytest.raises(ParseError) as info:
            decompress(packed)
        assert "larger than the limit" in str(info.value)


def test_lzma_and_bz2():
    data = b"GetProcAddress" * 10
    assert T.lzma_decompress(lzma.compress(data)) == data
    assert T.lzma_decompress(lzma.compress(data, format=lzma.FORMAT_ALONE)) == data
    assert T.lzma_decompress(lzma.compress(data), "xz") == data
    assert T.lzma_decompress(lzma.compress(data, format=lzma.FORMAT_ALONE), "alone") == data
    assert T.bz2_decompress(bz2.compress(data)) == data
    assert T.lzma_decompress(b"") == b"" and T.bz2_decompress(b"") == b""
    for function, packed in ((T.lzma_decompress, lzma.compress(data)), (T.bz2_decompress, bz2.compress(data))):
        with pytest.raises(ParseError):
            function(packed[:-8])
        with pytest.raises(ParseError):
            function(b"garbage data that is not compressed")
    with pytest.raises(CipherError):
        T.lzma_decompress(b"", "zip")


def test_concatenated_streams_are_all_decompressed():
    # RFC 1952 allows several gzip members; xz and pbzip2 write several streams: none may be dropped
    first, second = b"first-" * 50, b"second" * 70
    assert T.zlib_decompress(gzip.compress(first) + gzip.compress(second)) == first + second
    assert T.zlib_decompress(gzip.compress(first) + gzip.compress(second), "gzip") == first + second
    assert T.zlib_decompress(zlib.compress(first) + gzip.compress(second)) == first + second
    assert T.bz2_decompress(bz2.compress(first) + bz2.compress(second)) == first + second
    assert T.lzma_decompress(lzma.compress(first) + lzma.compress(second)) == first + second
    assert T.lzma_decompress(lzma.compress(first) + bytes(4) + lzma.compress(second), "xz") == first + second
    three = b"".join(gzip.compress(bytes([65 + index]) * 9) for index in range(3))
    assert T.zlib_decompress(three) == b"A" * 9 + b"B" * 9 + b"C" * 9
    # NUL padding between and after streams (and C string terminators) is not data
    assert T.zlib_decompress(gzip.compress(first) + bytes(8) + gzip.compress(second) + bytes(3)) == first + second
    assert T.zlib_decompress(zlib.compress(first) + b"\x00") == first
    assert T.bz2_decompress(bz2.compress(first) + bytes(70000)) == first  # longer than one padding window


def test_trailing_data_after_compressed_streams_is_reported():
    data = b"GetProcAddress" * 10
    for function, packed in ((T.zlib_decompress, zlib.compress(data)), (T.zlib_decompress, gzip.compress(data)),
                             (lambda d: T.zlib_decompress(d, "raw"), T.zlib_compress(data, "raw")),
                             (T.zlib_decompress, T.zlib_compress(data, "raw")),
                             (T.lzma_decompress, lzma.compress(data)),
                             (lambda d: T.lzma_decompress(d, "alone"), lzma.compress(data, format=lzma.FORMAT_ALONE)),
                             (T.bz2_decompress, bz2.compress(data))):
        with pytest.raises(ParseError) as info:
            function(packed + b"\x00junk")
        assert str(info.value).startswith("5 bytes of trailing data after the end of the ")
    # a zlib stream is not followed by more zlib streams, and an explicit zlib format reads no gzip member
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(zlib.compress(data) + zlib.compress(data))
    assert "trailing data after the end of the zlib data" in str(info.value)
    with pytest.raises(ParseError):
        T.zlib_decompress(zlib.compress(data) + gzip.compress(data), "zlib")


def test_bad_later_streams_raise_instead_of_being_dropped():
    data = b"VirtualAlloc" * 20
    member = gzip.compress(data)
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(member + member[:-6])
    assert str(info.value) == "gzip member 2 is truncated"
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(member + b"\x1f\x8b\x08\x00garbage-after-a-gzip-magic")
    assert str(info.value).startswith("invalid gzip member 2: ")
    with pytest.raises(ParseError) as info:
        T.bz2_decompress(bz2.compress(data) + bz2.compress(data)[:-8])
    assert str(info.value) == "bzip2 data is truncated"
    with pytest.raises(ParseError) as info:
        T.lzma_decompress(lzma.compress(data) + b"\xfd7zXZ\x00" + bytes(20))
    assert str(info.value).startswith("invalid lzma data: ")


def test_concatenated_streams_are_bounded(monkeypatch):
    monkeypatch.setattr(T, "_MAX_STREAMS", 3)
    member = gzip.compress(b"x")
    assert T.zlib_decompress(member * 3) == b"xxx"
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(member * 4)
    assert str(info.value) == "zlib data has more than 3 streams"
    monkeypatch.setattr(T, "MAX_OUTPUT_BYTES", 1000)
    # the limit holds for the total of all streams, not for each one
    for function, packed in ((T.zlib_decompress, gzip.compress(bytes(600)) * 2),
                             (T.lzma_decompress, lzma.compress(bytes(600)) * 2),
                             (T.bz2_decompress, bz2.compress(bytes(600)) * 2)):
        with pytest.raises(ParseError) as info:
            function(packed)
        assert "larger than the limit of 1000 bytes" in str(info.value)


def test_streams_longer_than_one_input_window():
    data = random.Random(7).randbytes(20000)  # incompressible: the packed stream spans several input windows
    for function, packed in ((T.zlib_decompress, gzip.compress(data) * 2), (T.lzma_decompress, lzma.compress(data) * 2),
                             (T.bz2_decompress, bz2.compress(data) * 2)):
        assert len(packed) > 2 * T._FIRST_WINDOW
        assert function(packed) == data * 2
    with pytest.raises(ParseError) as info:
        T.zlib_decompress(gzip.compress(data)[:-9])
    assert str(info.value) == "zlib or gzip data is truncated"


def test_lzma_dictionary_bomb_is_rejected():
    # a 13-byte .lzma header asking for a 4 GiB dictionary, then some stream bytes
    header = bytes([0x5D]) + (0xFFFFFFFF).to_bytes(4, "little") + b"\xff" * 8 + bytes(13)
    assert T.MAX_LZMA_MEMORY == 256 * 1024 * 1024 and "MAX_LZMA_MEMORY" in T.__all__
    for args in ((header, "alone"), (header,)):
        with pytest.raises(ParseError) as info:
            T.lzma_decompress(*args)
        assert "invalid lzma data" in str(info.value)


def test_lzma_memory_limit_still_accepts_the_strongest_presets():
    # xz -9 needs about 65 MiB of decoder memory; a limit set too low would reject it
    data = b"kernel32.dll GetProcAddress " * 40
    for preset in (9, 9 | lzma.PRESET_EXTREME):
        assert T.lzma_decompress(lzma.compress(data, preset=preset)) == data
        assert T.lzma_decompress(lzma.compress(data, format=lzma.FORMAT_ALONE, preset=preset), "alone") == data


def test_missing_compression_modules_raise_cipher_errors(monkeypatch):
    monkeypatch.setattr(T, "bz2", None)
    with pytest.raises(CipherError) as info:
        T.bz2_decompress(bz2.compress(b"data"))
    assert "no bz2 module" in str(info.value)
    monkeypatch.setattr(T, "lzma", None)
    with pytest.raises(CipherError) as info:
        T.lzma_decompress(lzma.compress(b"data"))
    assert "no lzma module" in str(info.value)


# Generated on Windows with RtlCompressBuffer(COMPRESSION_FORMAT_LZNT1) and checked with RtlDecompressBuffer
# (tools/make_test_vectors.py; inputs chosen for this repository).
LZNT1_VECTORS = [(bytes.fromhex(vector["plain"]), bytes.fromhex(vector["packed"]))
                 for vector in V.GENERATED["windows"]["lznt1"]]


@pytest.mark.parametrize("plain,packed", LZNT1_VECTORS, ids=lambda value: repr(value[:8]))
def test_lznt1_windows_vectors(plain, packed):
    assert T.lznt1_decompress(packed) == plain
    assert T.lznt1_decompress(packed + b"\x00\x00trailing") == plain


def test_lznt1_uncompressed_chunks_and_errors(monkeypatch):
    assert T.lznt1_decompress(b"\x02\x30abc") == b"abc"  # header without the compressed flag
    assert T.lznt1_decompress(b"") == b""
    with pytest.raises(ParseError):
        T.lznt1_decompress(b"\x10\xb0\x00")  # chunk runs past the end
    with pytest.raises(ParseError) as info:
        T.lznt1_decompress(b"\x02\xb0\x01\x00\x00")  # back-reference before the chunk start
    assert "points before the start" in str(info.value)
    with pytest.raises(ParseError):
        T.lznt1_decompress(b"\x01\xb0\x01\x00")  # truncated back-reference
    monkeypatch.setattr(T, "MAX_OUTPUT_BYTES", 100)
    with pytest.raises(ParseError):
        T.lznt1_decompress(next(packed for plain, packed in LZNT1_VECTORS if plain == b"a" * 5000))


# ---------------------------------------------------------------------------
# round trips and fuzzing
# ---------------------------------------------------------------------------

def test_round_trips():
    rng = random.Random(42)
    for _ in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        assert T.base58_decode(T.base58_encode(data)) == data
        assert T.base62_decode(T.base62_encode(data)) == data
        assert T.base85_decode(T.base85_encode(data)) == data
        assert T.ascii85_decode(T.ascii85_encode(data, rng.random() < 0.5)) == data
        padded = data[:len(data) // 4 * 4]
        assert T.z85_decode(T.z85_encode(padded)) == padded
        assert T.utf16_narrow(T.utf16_widen(data)) == data


def test_fuzz_decoders_only_raise_parse_errors():
    rng = random.Random(42)
    decoders = [T.base58_decode, T.base62_decode, T.base85_decode, T.ascii85_decode, T.z85_decode,
                T.hex_decode_lenient, T.utf16_narrow, T.unescape, T.zlib_decompress, T.lzma_decompress,
                T.bz2_decompress, T.lznt1_decompress]
    for _ in range(FUZZ):
        data = bytes(rng.choice([0, 0x5C, 0x25, 0x78, 0x75, rng.randrange(256)]) for _ in range(rng.randint(0, 24)))
        decoder = rng.choice(decoders)
        try:
            decoder(data)
        except ParseError:
            pass
