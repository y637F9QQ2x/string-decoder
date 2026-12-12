"""Seeded mutation fuzzing of the decompressors, the table parsers and the recipe parser.

Valid inputs are mutated (bit flips, truncation, inserted and overwritten bytes, inflated length and
dictionary-size fields); every decoder may only raise the plugin's own ``ParseError`` or
``CipherError`` - never ``MemoryError`` or anything else - for each of 2,000 mutations.
"""

from __future__ import annotations

import bz2
import lzma
import random

from string_decoder.core import table as TB
from string_decoder.core import textcodecs as T
from string_decoder.core.errors import CipherError, ParseError
from string_decoder.core.recipe import parse_recipe

FUZZ = 2000
PLAIN = b"kernel32.dll\x00VirtualAlloc\x00Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00" * 3
LARGE_VALUES = (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF, 0x80000000, 0x40000000, 0x20000000, 0x10000001, 0xFFFF)


def mutate(rng: random.Random, data: bytes, fields=()) -> bytes:
    """One seeded mutation of ``data``; ``fields`` are ``(offset, size)`` of length or size fields to inflate."""
    out = bytearray(data)
    action = rng.randrange(5 if fields else 4)
    if action == 0 and out:  # bit flips
        for _ in range(rng.randint(1, 8)):
            out[rng.randrange(len(out))] ^= 1 << rng.randrange(8)
    elif action == 1:  # truncation
        del out[rng.randrange(len(out) + 1):]
    elif action == 2:  # inserted bytes
        position = rng.randrange(len(out) + 1)
        out[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
    elif action == 3 and out:  # overwritten bytes
        position = rng.randrange(len(out))
        out[position:position + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", b"\x7f\xff\xff\xff"])
    elif fields:  # an inflated length or size field
        offset, size = rng.choice(fields)
        if offset + size <= len(out):
            value = rng.choice(LARGE_VALUES) & ((1 << (8 * size)) - 1)
            out[offset:offset + size] = value.to_bytes(size, "little")
    return bytes(out)


def only_own_errors(call, *args) -> bool:
    """True when ``call`` succeeded, False when it raised ParseError/CipherError; anything else fails the test."""
    try:
        call(*args)
    except (ParseError, CipherError):
        return False
    return True


def test_fuzz_zlib_gzip_and_raw_deflate():
    rng = random.Random(1)
    seeds = []
    for kind in ("zlib", "gzip", "raw"):
        packed = T.zlib_compress(PLAIN, kind)
        fields = ((0, 2),) if kind == "zlib" else ((len(packed) - 4, 4),) if kind == "gzip" else ()
        seeds.append((kind, packed, fields))
        assert T.zlib_decompress(packed, kind) == PLAIN
    for _ in range(FUZZ):
        kind, packed, fields = rng.choice(seeds)
        data = mutate(rng, packed, fields)
        only_own_errors(T.zlib_decompress, data)
        only_own_errors(T.zlib_decompress, data, kind)


def test_fuzz_xz_and_lzma_alone():
    rng = random.Random(2)
    xz = lzma.compress(PLAIN, preset=1)
    alone = lzma.compress(PLAIN, format=lzma.FORMAT_ALONE, preset=1)
    # .lzma header: properties byte, 4-byte dictionary size, 8-byte uncompressed size
    seeds = [("xz", xz, ()), ("alone", alone, ((1, 4), (1, 4), (5, 8)))]
    assert T.lzma_decompress(xz, "xz") == T.lzma_decompress(alone, "alone") == PLAIN
    rejected_dictionaries = 0
    for _ in range(FUZZ):
        kind, packed, fields = rng.choice(seeds)
        data = mutate(rng, packed, fields)
        only_own_errors(T.lzma_decompress, data)
        only_own_errors(T.lzma_decompress, data, kind)
        if kind == "alone" and len(data) >= 5 and int.from_bytes(data[1:5], "little") > T.MAX_LZMA_MEMORY:
            rejected_dictionaries += not only_own_errors(T.lzma_decompress, data, "alone")
    assert rejected_dictionaries > 0  # the inflated dictionary sizes were exercised


def test_fuzz_bzip2():
    rng = random.Random(3)
    packed = bz2.compress(PLAIN, 1)
    assert T.bz2_decompress(packed) == PLAIN
    for _ in range(FUZZ):
        only_own_errors(T.bz2_decompress, mutate(rng, packed, ((3, 1),)))


def test_fuzz_lznt1():
    rng = random.Random(4)
    # streams written by Windows' RtlCompressBuffer(COMPRESSION_FORMAT_LZNT1) (see test_core_textcodecs.py)
    seeds = [bytes.fromhex("10b0006b65726e656c3332202e646c6c0017c0"), bytes.fromhex("03b00261fc0f03b002618403"),
             b"\x02\x30abc"]
    assert [T.lznt1_decompress(seed) for seed in seeds] == [b"kernel32.dll\x00" * 3, b"a" * 5000, b"abc"]
    for _ in range(FUZZ):
        only_own_errors(T.lznt1_decompress, mutate(rng, rng.choice(seeds), ((0, 2),)))


def test_fuzz_table_parsers():
    rng = random.Random(5)
    pointers = b"".join((0x401000 + 16 * index).to_bytes(4, "little") for index in range(8))
    pairs = b"".join((0x401000 + 16 * index).to_bytes(4, "little") + (12).to_bytes(4, "little") for index in range(4))
    blob = b"one\x00two\x00three\x00" + "wide".encode("utf-16-le") + b"\x00\x00"
    for _ in range(FUZZ):
        size = rng.choice([1, 2, 4, 8, 3, 0])
        endian = rng.choice(["little", "big", "middle"])
        only_own_errors(TB.parse_pointers, mutate(rng, pointers), size, endian)
        only_own_errors(TB.parse_pairs, mutate(rng, pairs), rng.choice([1, 2, 4, 8, 5]), size, endian)
        only_own_errors(TB.split_blob, mutate(rng, blob), rng.choice(TB.SPLIT_KINDS + ("pointers",)),
                        rng.choice([0, 1, 3, 16]))
        kind = rng.choice(TB.RECORD_KINDS)
        only_own_errors(TB.parse_entry, mutate(rng, pairs)[:rng.randint(0, 12)], kind, rng.choice([4, 8]), 4,
                        endian)


def test_fuzz_recipes():
    rng = random.Random(6)
    seeds = [
        'xor_single(0x55) | base64_decode(alphabet=urlsafe) | rc4(key="secret", drop=256)',
        'rc4(key=md5("secret")) | zlib_decompress',
        'aes_cbc_decrypt(key=cryptderivekey(sha1, "secret", 16, aes), iv=hex:00000000000000000000000000000000)',
        'aes_ecb_decrypt(key=pbkdf2(sha256, "p", "s", 1, 16)) | pkcs7_unpad',
        "xor_single(key=$arg2) | rc4(key=@0x401000:16) | xor_multi(key=data[0:4])",
        'dsl("for each byte b: b = b ^ 0x55") | utf16_narrow',
    ]
    assert all(only_own_errors(parse_recipe, seed) for seed in seeds)  # the seeds themselves are valid
    for _ in range(FUZZ):
        text = mutate(rng, rng.choice(seeds).encode("latin-1")).decode("latin-1")
        only_own_errors(parse_recipe, text)
