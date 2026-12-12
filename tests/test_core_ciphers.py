from __future__ import annotations

import base64
import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.errors import CipherError, DecoderError, ParseError

import _reference as R
import _vectors as V

FUZZ = 2000


def _rand(rng: random.Random, low: int, high: int) -> bytes:
    return bytes(rng.randrange(256) for _ in range(rng.randint(low, high)))


# ---------------------------------------------------------------------------
# RC4 (known answers generated with PyCryptodome's ARC4, see tests/data/PROVENANCE.md)
# ---------------------------------------------------------------------------

RC4 = V.GENERATED["rc4"]


@pytest.mark.parametrize("vector", RC4, ids=lambda vector: f"{len(vector['key']) // 2}-byte key")
def test_rc4_keystream_matches_an_independent_implementation(vector):
    key = bytes.fromhex(vector["key"])
    offsets = {int(offset): bytes.fromhex(block) for offset, block in vector["stream"].items()}
    stream = C.rc4(bytes(max(offsets) + 16), key)
    for offset, expected in offsets.items():
        assert stream[offset:offset + 16] == expected, offset


def test_rc4_is_symmetric_and_drop_skips_keystream():
    plain = b"attack at dawn" * 5
    secret = C.rc4(plain, b"Key")
    assert secret != plain
    assert C.rc4(secret, b"Key") == plain
    key = bytes.fromhex(RC4[0]["key"])
    full = C.rc4(bytes(1040), key)
    assert C.rc4(bytes(48), key, drop=16) == full[16:64]
    assert C.rc4(bytes(16), key, drop=1024) == bytes.fromhex(RC4[0]["stream"]["1024"])


def test_rc4_parameter_validation():
    assert C.rc4(b"", b"k") == b""
    with pytest.raises(CipherError):
        C.rc4(b"x", b"")
    with pytest.raises(CipherError):
        C.rc4(b"x", bytes(257))
    with pytest.raises(CipherError):
        C.rc4(b"x", "key")  # type: ignore[arg-type]
    with pytest.raises(CipherError):
        C.rc4(b"x", b"k", drop=-1)
    with pytest.raises(CipherError):
        C.rc4(b"x", b"k", drop=C.MAX_RC4_DROP + 1)
    assert C.rc4(b"x", bytes(256)) != b"x"


# ---------------------------------------------------------------------------
# AES (FIPS-197, SP 800-38A)
# ---------------------------------------------------------------------------

def test_aes_sbox_spot_values():
    assert C._SBOX[0x00] == 0x63
    assert C._SBOX[0x01] == 0x7C
    assert C._SBOX[0x53] == 0xED
    assert C._SBOX[0xFF] == 0x16
    assert sorted(C._SBOX) == list(range(256))
    assert all(C._INV_SBOX[C._SBOX[value]] == value for value in range(256))


@pytest.mark.parametrize("key,rounds,first,last", V.AES_KEY_EXPANSION, ids=["128", "192", "256"])
def test_aes_key_expansion_fips197_appendix_a(key, rounds, first, last):
    round_keys = C.aes_expand_key(key)
    assert len(round_keys) == rounds + 1
    assert round_keys[0] == key[:16]
    assert round_keys[-1] == last
    if first is not None:
        assert round_keys[1] == first


def test_aes_fips197_appendix_b():
    key, plain, cipher = V.AES_APPENDIX_B
    assert C.aes_ecb_encrypt(plain, key) == cipher
    assert C.aes_ecb_decrypt(cipher, key) == plain


@pytest.mark.parametrize("key,cipher", V.AES_APPENDIX_C, ids=["AES-128", "AES-192", "AES-256"])
def test_aes_fips197_appendix_c(key, cipher):
    assert C.aes_ecb_encrypt(V.AES_APPENDIX_C_PLAINTEXT, key) == cipher
    assert C.aes_ecb_decrypt(cipher, key) == V.AES_APPENDIX_C_PLAINTEXT


@pytest.mark.parametrize("key,cipher", V.SP800_38A_CBC, ids=["CBC-AES128", "CBC-AES192", "CBC-AES256"])
def test_aes_cbc_sp800_38a(key, cipher):
    assert C.aes_cbc_encrypt(V.SP800_38A_PLAINTEXT, key, V.SP800_38A_IV) == cipher
    assert C.aes_cbc_decrypt(cipher, key, V.SP800_38A_IV) == V.SP800_38A_PLAINTEXT


@pytest.mark.parametrize("key,cipher", V.SP800_38A_CTR, ids=["CTR-AES128", "CTR-AES256"])
def test_aes_ctr_sp800_38a_in_all_nonce_forms(key, cipher):
    block = V.SP800_38A_CTR_BLOCK
    plain = V.SP800_38A_PLAINTEXT
    assert C.aes_ctr(plain, key, block) == cipher  # 16-byte nonce = initial counter block
    assert C.aes_ctr(plain, key, block[:12], int.from_bytes(block[12:], "big")) == cipher
    assert C.aes_ctr(plain, key, b"", int.from_bytes(block, "big")) == cipher
    assert C.aes_ctr(cipher, key, block) == plain
    # a partial last block uses a prefix of the keystream
    assert C.aes_ctr(plain[:37], key, block) == cipher[:37]


def test_aes_ctr_counter_wraps_inside_its_field():
    key = bytes(16)
    nonce = bytes(15)
    # the 1-byte counter goes ff -> 00 without touching the nonce
    wrapped = C.aes_ctr(bytes(32), key, nonce, 0xFF)
    assert wrapped[16:] == C.aes_ctr(bytes(16), key, nonce, 0)
    full = C.aes_ctr(bytes(32), key, b"\xff" * 16)
    assert full[16:] == C.aes_ctr(bytes(16), key, bytes(16))
    assert C.aes_ctr(b"", key) == b""
    with pytest.raises(CipherError):
        C.aes_ctr(b"x", key, nonce, 0x100)
    with pytest.raises(CipherError):
        C.aes_ctr(b"x", key, bytes(17))
    with pytest.raises(CipherError):
        C.aes_ctr(b"x", key, bytes(16), 1 << 128)


def test_aes_parameter_and_length_validation():
    key = bytes(16)
    for bad_key in (b"", bytes(15), bytes(17), bytes(33)):
        with pytest.raises(CipherError):
            C.aes_ecb_decrypt(bytes(16), bad_key)
    with pytest.raises(CipherError):
        C.aes_ecb_decrypt(bytes(15), key)
    with pytest.raises(CipherError):
        C.aes_ecb_encrypt(bytes(17), key)
    with pytest.raises(CipherError):
        C.aes_cbc_decrypt(bytes(16), key, bytes(15))
    with pytest.raises(CipherError):
        C.aes_cbc_encrypt(bytes(20), key, bytes(16))
    with pytest.raises(CipherError):
        C.aes_cbc_decrypt(bytes(16), key, "iv")  # type: ignore[arg-type]
    assert C.aes_ecb_decrypt(b"", key) == b""
    assert C.aes_cbc_decrypt(b"", key, bytes(16)) == b""


def test_aes_modes_round_trip_random():
    rng = random.Random(42)
    for _ in range(40):
        key = bytes(rng.randrange(256) for _ in range(rng.choice((16, 24, 32))))
        iv = bytes(rng.randrange(256) for _ in range(16))
        plain = bytes(rng.randrange(256) for _ in range(16 * rng.randint(0, 4)))
        assert C.aes_ecb_decrypt(C.aes_ecb_encrypt(plain, key), key) == plain
        assert C.aes_cbc_decrypt(C.aes_cbc_encrypt(plain, key, iv), key, iv) == plain
        assert C.aes_ctr(C.aes_ctr(plain, key, iv[:8], 7), key, iv[:8], 7) == plain


# ---------------------------------------------------------------------------
# ChaCha20 (known answers generated with PyCryptodome, see tests/data/PROVENANCE.md)
# ---------------------------------------------------------------------------

CHACHA = V.GENERATED["chacha"]["stream"]


@pytest.mark.parametrize("vector", CHACHA, ids=lambda vector: f"nonce{len(vector['nonce']) // 2}-ctr{vector['counter']}")
def test_chacha20_matches_an_independent_implementation(vector):
    key, nonce = bytes.fromhex(vector["key"]), bytes.fromhex(vector["nonce"])
    plain, cipher = bytes.fromhex(vector["plain"]), bytes.fromhex(vector["cipher"])
    assert C.chacha20(plain, key, nonce, vector["counter"]) == cipher
    assert C.chacha20(cipher, key, nonce, vector["counter"]) == plain
    if len(nonce) != 24:  # the block function gives the keystream of one block
        stream = bytes(a ^ b for a, b in zip(plain, cipher))
        assert C.chacha20_block(key, vector["counter"], nonce) == stream[:64]


def test_chacha20_original_64bit_nonce_layout():
    # with a zero nonce and counter both layouts produce the same first block
    zero_12 = next(v for v in CHACHA if v["nonce"] == "00" * 12 and v["counter"] == 0 and v["key"] == "00" * 32)
    first_block = bytes(a ^ b for a, b in zip(bytes.fromhex(zero_12["plain"]), bytes.fromhex(zero_12["cipher"])))[:64]
    assert C.chacha20(bytes(64), bytes(32), bytes(8)) == first_block == C.chacha20(bytes(64), bytes(32), bytes(12))
    # the 64-bit counter carries into the high word
    low = C.chacha20_block(bytes(32), 0xFFFFFFFF, bytes(8))
    high = C.chacha20_block(bytes(32), 0x100000000, bytes(8))
    assert C.chacha20(bytes(128), bytes(32), bytes(8), 0xFFFFFFFF) == low + high
    assert high == R.chacha_block(bytes(32), bytes(8), 0x100000000)


def test_chacha20_validation_and_counter_overflow():
    key = bytes(32)
    assert C.chacha20(b"", key, bytes(12), 0xFFFFFFFF) == b""
    assert len(C.chacha20(bytes(64), key, bytes(12), 0xFFFFFFFF)) == 64
    with pytest.raises(CipherError):
        C.chacha20(bytes(65), key, bytes(12), 0xFFFFFFFF)
    with pytest.raises(CipherError):
        C.chacha20(b"x", key, bytes(12), 1 << 32)
    with pytest.raises(CipherError):
        C.chacha20(b"x", bytes(31), bytes(12))
    with pytest.raises(CipherError):
        C.chacha20(b"x", key, bytes(16))
    with pytest.raises(CipherError):
        C.chacha20_block(key, -1, bytes(12))


# ---------------------------------------------------------------------------
# TEA / XTEA
# ---------------------------------------------------------------------------

XTEA = V.GENERATED["xtea"]


@pytest.mark.parametrize("vector", XTEA, ids=lambda vector: f"{vector['mode']}-{vector['endian']}")
def test_xtea_matches_an_independent_implementation(vector):
    """Known answers of the public-domain ``xtea`` package (ECB and CBC, both word orders)."""
    key, iv = bytes.fromhex(vector["key"]), bytes.fromhex(vector["iv"])
    plain, cipher = bytes.fromhex(vector["plain"]), bytes.fromhex(vector["cipher"])
    options = {"endian": vector["endian"], "mode": vector["mode"], "iv": iv}
    assert C.xtea_encrypt(plain, key, **options) == cipher
    assert C.xtea_decrypt(cipher, key, **options) == plain


@pytest.mark.parametrize("endian", ["big", "little"])
@pytest.mark.parametrize("mode", ["ecb", "cbc"])
def test_tea_matches_the_reference_algorithm(endian, mode):
    """No reference package implements the original TEA: ``tests/_reference.py`` transcribes the published algorithm."""
    rng = random.Random(f"tea-{endian}-{mode}")
    for _ in range(20):
        key = bytes(rng.randrange(256) for _ in range(16))
        iv = bytes(rng.randrange(256) for _ in range(8))
        plain = bytes(rng.randrange(256) for _ in range(8 * rng.randint(1, 5)))
        cycles = rng.choice((32, 32, 16, 64, 1))
        delta = rng.choice((C.TEA_DELTA, C.TEA_DELTA, rng.randrange(1 << 32)))
        cbc_iv = iv if mode == "cbc" else b""
        expected = R.tea(plain, key, endian=endian, cbc_iv=cbc_iv, cycles=cycles, delta=delta)
        options = {"endian": endian, "mode": mode, "iv": iv, "delta": delta}
        assert C.tea_encrypt(plain, key, cycles, **options) == expected
        assert C.tea_decrypt(expected, key, cycles, **options) == plain
        assert R.tea(expected, key, decrypt=True, endian=endian, cbc_iv=cbc_iv, cycles=cycles, delta=delta) == plain


def test_tea_family_variants_round_trip():
    rng = random.Random(42)
    for _ in range(60):
        key = bytes(rng.randrange(256) for _ in range(16))
        plain = bytes(rng.randrange(256) for _ in range(8 * rng.randint(0, 4)))
        rounds = rng.randint(1, 64)
        delta = rng.randrange(1 << 32)
        endian = rng.choice(("big", "little"))
        for encrypt, decrypt in ((C.tea_encrypt, C.tea_decrypt), (C.xtea_encrypt, C.xtea_decrypt)):
            secret = encrypt(plain, key, rounds, delta=delta, endian=endian)
            assert decrypt(secret, key, rounds, delta=delta, endian=endian) == plain
    # round count and delta matter
    vector = XTEA[0]
    key, plain, cipher = (bytes.fromhex(vector[name]) for name in ("key", "plain", "cipher"))
    assert C.xtea_encrypt(plain, key, 16, endian=vector["endian"]) != cipher
    assert C.tea_encrypt(plain, key, delta=0x12345678) != C.tea_encrypt(plain, key)


def test_tea_validation():
    key = bytes(16)
    with pytest.raises(CipherError):
        C.tea_decrypt(bytes(7), key)
    with pytest.raises(CipherError):
        C.xtea_decrypt(bytes(9), key)
    with pytest.raises(CipherError):
        C.tea_decrypt(bytes(8), bytes(15))
    with pytest.raises(CipherError):
        C.xtea_encrypt(bytes(8), key, 0)
    with pytest.raises(CipherError):
        C.xtea_encrypt(bytes(8), key, C.MAX_ROUNDS + 1)
    with pytest.raises(CipherError):
        C.tea_encrypt(bytes(8), key, endian="middle")
    with pytest.raises(CipherError):
        C.tea_encrypt(bytes(8), key, delta=1 << 32)
    with pytest.raises(CipherError):
        C.tea_encrypt(bytes(8), key, rounds=True)  # type: ignore[arg-type]
    assert C.tea_decrypt(b"", key) == b""


# ---------------------------------------------------------------------------
# byte-wise transforms
# ---------------------------------------------------------------------------

def test_xor_family_known_answers():
    assert C.xor_single(b"\x00\x01\xff", 0x55) == b"\x55\x54\xaa"
    assert C.xor_multi(b"abcdef", b"\x01\x02") == b"\x60\x60\x62\x66\x64\x64"
    assert C.xor_multi(b"", b"k") == b""
    assert C.xor_rolling(bytes(4), 0x10, 0x01) == b"\x10\x11\x12\x13"
    assert C.xor_rolling(bytes(4), 0x10, 0x80) == b"\x10\x90\x10\x90"
    assert C.xor_rolling(bytes(300), 0, 1)[256:260] == b"\x00\x01\x02\x03"
    assert C.xor_rolling(b"", 1, 1) == b""
    assert C.xor_index(bytes(3)) == b"\x00\x01\x02"
    assert C.xor_index(bytes(3), 255) == b"\xff\x00\x01"
    assert C.xor_chain_decrypt(b"\x01\x03\x07") == b"\x01\x02\x04"
    assert C.xor_chain_decrypt(b"\x01", 0xFF) == b"\xfe"
    assert C.xor_chain_decrypt(b"") == b""
    assert C.xor_chain_encrypt(b"\x01\x02\x04") == b"\x01\x03\x07"
    assert C.xor_chain_encrypt(b"\xfe", 0xFF) == b"\x01"


def test_arithmetic_and_rotation_known_answers():
    assert C.add_sub(b"\xff\x00", 1, "add") == b"\x00\x01"
    assert C.add_sub(b"\xff\x00", 1, "sub") == b"\xfe\xff"
    assert C.rol_byte(b"\x81", 1) == b"\x03"
    assert C.rol_byte(b"\x81", 8) == b"\x81"
    assert C.rol_byte(b"\x81", 9) == b"\x03"
    assert C.rol_byte(b"\x81", -1) == b"\xc0"
    assert C.ror_byte(b"\x81", 1) == b"\xc0"
    assert C.ror_byte(b"\x12", 4) == b"\x21"
    assert C.not_bytes(b"\x00\xff\x0f") == b"\xff\x00\xf0"
    assert C.reverse_bytes(b"abc") == b"cba"


def test_bytewise_transforms_invert_exhaustively():
    data = bytes(range(256))
    for key in range(256):
        assert C.xor_single(C.xor_single(data, key), key) == data
        assert C.add_sub(C.add_sub(data, key, "add"), key, "sub") == data
    for bits in range(8):
        assert C.ror_byte(C.rol_byte(data, bits), bits) == data
        assert sorted(C.rol_byte(data, bits)) == list(data)
    assert C.xor_chain_decrypt(C.xor_chain_encrypt(data, 7), 7) == data
    assert C.not_bytes(C.not_bytes(data)) == data


def test_bytewise_parameter_validation():
    for bad in (-1, 256, True, 1.5, "1", None):
        with pytest.raises(CipherError):
            C.xor_single(b"a", bad)  # type: ignore[arg-type]
        with pytest.raises(CipherError):
            C.add_sub(b"a", bad, "add")  # type: ignore[arg-type]
    with pytest.raises(CipherError):
        C.add_sub(b"a", 1, "mul")
    with pytest.raises(CipherError):
        C.xor_multi(b"a", b"")
    with pytest.raises(CipherError):
        C.xor_rolling(b"a", 0, 256)
    with pytest.raises(CipherError):
        C.rol_byte(b"a", 1 << 40)
    with pytest.raises(CipherError):
        C.xor_single("text", 1)  # type: ignore[arg-type]
    assert C.xor_single(bytearray(b"a"), 1) == b"`"
    assert C.xor_single(memoryview(b"a"), 1) == b"`"


def test_slice_bytes_uses_python_semantics():
    data = b"0123456789"
    assert C.slice_bytes(data) == data
    assert C.slice_bytes(data, 2) == b"23456789"
    assert C.slice_bytes(data, 2, 5) == b"234"
    assert C.slice_bytes(data, -3) == b"789"
    assert C.slice_bytes(data, 0, -4) == b"012345"
    assert C.slice_bytes(data, 20) == b""
    with pytest.raises(CipherError):
        C.slice_bytes(data, 1 << 40)
    with pytest.raises(CipherError):
        C.slice_bytes(data, 0, "end")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Base64 / Base32 / hex (checked against Python's own base64 module)
# ---------------------------------------------------------------------------

PREFIXES = [b"string-decoder"[:size] for size in range(0, 15)]


@pytest.mark.parametrize("plain", PREFIXES, ids=lambda plain: f"{len(plain)}-bytes")
def test_base_codecs_match_the_standard_library_for_every_padding_length(plain):
    encoded = base64.b64encode(plain)
    assert C.base64_encode(plain) == encoded
    assert C.base64_decode(encoded) == plain and C.base64_decode(encoded.rstrip(b"=")) == plain
    encoded = base64.b32encode(plain)
    assert C.base32_encode(plain) == encoded
    assert C.base32_decode(encoded) == plain and C.base32_decode(encoded.rstrip(b"=")) == plain
    encoded = base64.b32hexencode(plain)
    assert C.base32_encode(plain, C.HEX_BASE32) == encoded
    assert C.base32_decode(encoded, C.HEX_BASE32) == plain
    encoded = base64.b16encode(plain)
    assert C.hex_encode(plain) == encoded.lower()
    assert C.hex_decode(encoded) == plain and C.hex_decode(encoded.lower()) == plain


def test_base64_custom_alphabet_padding_and_text_input():
    alphabet = C.STD_BASE64[::-1]
    encoded = C.base64_encode(b"hello world", alphabet)
    assert encoded != C.base64_encode(b"hello world")
    assert C.base64_decode(encoded, alphabet) == b"hello world"
    assert C.base64_decode(encoded.decode(), alphabet) == b"hello world"
    assert C.base64_encode(b"s", pad="") == b"cw"
    assert C.base64_encode(b"s", pad=".") == b"cw.."
    assert C.base64_decode(b"cw..", pad=".") == b"s"
    assert C.base64_decode(b"cw", pad="") == b"s"
    assert C.base64_encode(b"\xfb\xff", C.URLSAFE_BASE64) == b"-_8="
    assert C.base64_decode("-_8=", C.URLSAFE_BASE64) == b"\xfb\xff"
    # '=' may be an ordinary character when another padding character is used
    eq_alphabet = C.STD_BASE64[:-1] + "="
    assert C.base64_decode(C.base64_encode(b"\xff\xff\xff", eq_alphabet, pad="."), eq_alphabet, pad=".") == b"\xff\xff\xff"


def test_base_decoders_ignore_whitespace_and_trailing_nuls():
    assert C.base64_decode(b" c3Ry\r\naW5n \t\x00\x00") == b"string"
    assert C.base32_decode(b"ON2H E2LO\nM4======\x00") == b"string"
    assert C.hex_decode(b"73 74\n72\x00") == b"str"
    # non-zero trailing bits are ignored, as by most decoders
    assert C.base64_decode(b"cx==") == b"s"


@pytest.mark.parametrize("text,message", [
    (b"c3Ry!", "invalid base64 character '!' at offset 4"),
    (b"c", "truncated"),
    (b"c3RyY", "truncated"),
    (b"cw=", "padding is wrong"),
    (b"c3Ry=", "padding is wrong"),
    (b"cw===", "padding is wrong"),
    (b"cw==cw==", "invalid base64 character '=' at offset 2"),
    (b"==", "padding is wrong"),
    (b"c3\x00Ry", "invalid base64 character 0x00 at offset 2"),
    ("c3Ryé", "non-ASCII"),
])
def test_base64_rejects_malformed_text(text, message):
    with pytest.raises(ParseError) as info:
        C.base64_decode(text)
    assert message in str(info.value)


@pytest.mark.parametrize("text", [b"O", b"ON2", b"ON2HE2", b"OM=", b"ON2HE2LO========", b"OM======OM======",
                                  b"OM1=====", b"om======"])
def test_base32_rejects_malformed_text(text):
    with pytest.raises(ParseError):
        C.base32_decode(text)


def test_hex_decode_rejects_malformed_text():
    for text in (b"abc", b"zz", b"0x41", "ée"):
        with pytest.raises(ParseError):
            C.hex_decode(text)


@pytest.mark.parametrize("alphabet,pad", [
    ("abc", "="),
    (C.STD_BASE64[:-1] + "A", "="),
    (C.STD_BASE64[:-1] + " ", "="),
    (C.STD_BASE64[:-1] + "é", "="),
    (C.STD_BASE64, "+"),
    (C.STD_BASE64, "=="),
    (C.STD_BASE64, " "),
    (None, "="),
    (C.STD_BASE64, None),
])
def test_base64_alphabet_and_padding_validation(alphabet, pad):
    with pytest.raises(CipherError):
        C.base64_decode(b"cw==", alphabet, pad=pad)  # type: ignore[arg-type]
    with pytest.raises(CipherError):
        C.base64_encode(b"s", alphabet, pad=pad)  # type: ignore[arg-type]


def test_base32_alphabet_validation_and_zbase32_round_trip():
    with pytest.raises(CipherError):
        C.base32_decode(b"OM", C.STD_BASE32[:-1])
    data = b"\x00\x01\xfe\xffzbase"
    assert C.base32_decode(C.base32_encode(data, C.ZBASE32, pad=""), C.ZBASE32, pad="") == data


def test_base_codecs_match_the_standard_library():
    rng = random.Random(42)
    for _ in range(FUZZ):
        data = _rand(rng, 0, 40)
        assert C.base64_encode(data) == base64.b64encode(data)
        assert C.base64_decode(base64.b64encode(data)) == data
        assert C.base64_encode(data, C.URLSAFE_BASE64) == base64.urlsafe_b64encode(data)
        assert C.base32_encode(data) == base64.b32encode(data)
        assert C.base32_decode(base64.b32encode(data)) == data
        assert C.hex_decode(base64.b16encode(data)) == data


def test_base_codecs_round_trip_with_random_alphabets():
    rng = random.Random(42)
    printable = [chr(code) for code in range(0x21, 0x7F)]
    for _ in range(FUZZ):
        letters = rng.sample(printable, 65)
        alphabet64 = "".join(letters[:64])
        pad = rng.choice(["", letters[64]])
        data = _rand(rng, 0, 33)
        assert C.base64_decode(C.base64_encode(data, alphabet64, pad=pad), alphabet64, pad=pad) == data
        alphabet32 = "".join(letters[:32])
        assert C.base32_decode(C.base32_encode(data, alphabet32, pad=pad), alphabet32, pad=pad) == data


def _mutate(rng: random.Random, data: bytes) -> bytes:
    buffer = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(4)
        if choice == 0 and buffer:
            del buffer[rng.randrange(len(buffer))]
        elif choice == 1:
            buffer.insert(rng.randrange(len(buffer) + 1), rng.randrange(256))
        elif choice == 2 and buffer:
            buffer[rng.randrange(len(buffer))] = rng.randrange(256)
        else:
            buffer += bytes(rng.choice((b"=", b"\x00", b" ", b"==")))
    return bytes(buffer)


def test_fuzz_text_decoders_only_raise_parse_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        plain = _rand(rng, 0, 24)
        for decode, encoded in (
            (C.base64_decode, C.base64_encode(plain)),
            (C.base32_decode, C.base32_encode(plain)),
            (C.hex_decode, C.hex_encode(plain)),
        ):
            for candidate in (_mutate(rng, encoded), _rand(rng, 0, 40)):
                try:
                    result = decode(candidate)
                except ParseError:
                    continue
                assert isinstance(result, bytes)


def test_fuzz_text_decoders_with_random_strings():
    rng = random.Random(42)
    alphabet = C.STD_BASE64 + "= \n\x00é☃"
    for _ in range(FUZZ):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30)))
        for decode in (C.base64_decode, C.base32_decode, C.hex_decode):
            try:
                assert isinstance(decode(text), bytes)
            except ParseError:
                pass


# ---------------------------------------------------------------------------
# PKCS#7
# ---------------------------------------------------------------------------

def test_pkcs7_known_answers_and_round_trip():
    assert C.pkcs7_pad(b"") == b"\x10" * 16
    assert C.pkcs7_pad(b"abc", 8) == b"abc\x05\x05\x05\x05\x05"
    assert C.pkcs7_pad(b"12345678", 8) == b"12345678" + b"\x08" * 8
    assert C.pkcs7_unpad(b"abc\x05\x05\x05\x05\x05", 8) == b"abc"
    rng = random.Random(42)
    for _ in range(200):
        size = rng.randint(1, 255)
        data = _rand(rng, 0, 300)
        assert C.pkcs7_unpad(C.pkcs7_pad(data, size), size) == data


@pytest.mark.parametrize("data", [b"", b"abc", b"abc\x00" * 4, b"abcdefg\x09" + bytes(8), b"abcdefghijklmn\x02\x03",
                                  b"\x11" * 16])
def test_pkcs7_unpad_rejects_bad_padding(data):
    with pytest.raises(CipherError):
        C.pkcs7_unpad(data)


def test_fuzz_pkcs7_unpad_only_raises_cipher_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        data = _rand(rng, 0, 48)
        size = rng.choice((1, 8, 16, 255))
        try:
            result = C.pkcs7_unpad(data, size)
        except CipherError:
            continue
        assert C.pkcs7_pad(result, size) == data


def test_cipher_errors_are_decoder_errors():
    assert issubclass(CipherError, DecoderError) and issubclass(CipherError, ValueError)
    with pytest.raises(CipherError):
        C.pkcs7_pad(b"x", 0)
    with pytest.raises(CipherError):
        C.as_bytes(123)
