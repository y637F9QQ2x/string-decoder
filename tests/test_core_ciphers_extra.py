"""Known answers and properties of the cipher variants added after the first release.

Known answers come from NIST (public domain) or from ``tests/data/vectors.json``
(generated with independent implementations, see ``tests/data/PROVENANCE.md``);
variants no reference package offers are compared with the plain
implementations in ``tests/_reference.py``.
"""

from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.errors import CipherError

import _reference as R
import _vectors as V


def h(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


TEXT = V.TEXT  # "The quick brown fox jumps over the lazy dog, 64+ bytes of text....!"
KEY32 = bytes(range(32))
NONCE24 = bytes(range(0x40, 0x58))
NONCE8 = bytes(range(8))

# XXTEA (Corrected Block TEA) known answers of the ``xxtea`` package (little-endian words, no padding).
XXTEA = [(vector["key"], vector["plain"], vector["cipher"]) for vector in V.GENERATED["xxtea"]]


@pytest.mark.parametrize("key,plain,cipher", XXTEA, ids=lambda value: str(len(value)))
def test_xxtea_vectors(key, plain, cipher):
    assert C.xxtea_encrypt(h(plain), h(key)) == h(cipher)
    assert C.xxtea_decrypt(h(cipher), h(key)) == h(plain)


def test_xxtea_parameters():
    key = bytes(range(16))
    data = bytes(range(24))
    big = C.xxtea_encrypt(data, key, endian="big")
    assert big != C.xxtea_encrypt(data, key) and C.xxtea_decrypt(big, key, endian="big") == data
    assert C.xxtea_decrypt(C.xxtea_encrypt(data, key, 3, delta=0x12345678), key, 3, delta=0x12345678) == data
    assert C.xxtea_encrypt(data, key, 0) == C.xxtea_encrypt(data, key, 6 + 52 // 6)
    assert C.xxtea_encrypt(b"", key) == b"" and C.xxtea_decrypt(b"", key) == b""
    for bad in (bytes(4), bytes(10)):
        with pytest.raises(CipherError):
            C.xxtea_decrypt(bad, key)
    with pytest.raises(CipherError):
        C.xxtea_encrypt(bytes(8), bytes(15))


def _stream_of(vector):
    return bytes(a ^ b for a, b in zip(h(vector["plain"]), h(vector["cipher"])))


def test_the_reference_chacha_matches_an_independent_implementation():
    """``tests/_reference.py`` must agree with PyCryptodome before it may judge the variants below."""
    checked = 0
    for vector in V.GENERATED["chacha"]["stream"]:
        nonce = h(vector["nonce"])
        if len(nonce) == 24:
            continue
        stream = _stream_of(vector)
        assert R.keystream(R.chacha_block, h(vector["key"]), nonce, vector["counter"], len(stream)) == stream
        checked += 1
    assert checked >= 4


@pytest.mark.parametrize("rounds", [8, 12, 20, 7, 1])
@pytest.mark.parametrize("key_size,nonce_size", [(32, 12), (32, 8), (16, 8)])
def test_reduced_round_and_16_byte_key_chacha(rounds, key_size, nonce_size):
    rng = random.Random(f"chacha-{rounds}-{key_size}-{nonce_size}")
    key = bytes(rng.randrange(256) for _ in range(key_size))
    nonce = bytes(rng.randrange(256) for _ in range(nonce_size))
    for counter in (0, 1, 0xFFFFFFFE):
        expected = R.chacha_block(key, nonce, counter, rounds)
        assert C.chacha20_block(key, counter, nonce, rounds) == expected
    stream = R.keystream(R.chacha_block, key, nonce, 5, 150, rounds)
    assert C.chacha20(bytes(150), key, nonce, 5, rounds) == stream
    assert C.chacha20(V.TEXT, key, nonce, 5, rounds) == bytes(a ^ b for a, b in zip(V.TEXT, stream))


def test_hchacha20_and_xchacha20():
    for vector in V.GENERATED["chacha"]["hchacha20"]:  # PyCryptodome's HChaCha20
        assert C.hchacha20(h(vector["key"]), h(vector["nonce"])) == h(vector["subkey"])
    xchacha = [vector for vector in V.GENERATED["chacha"]["stream"] if len(vector["nonce"]) == 48]
    assert len(xchacha) == 2
    for vector in xchacha:  # XChaCha20 = ChaCha20 under the HChaCha20 subkey, 8-byte nonce layout
        key, nonce = h(vector["key"]), h(vector["nonce"])
        subkey = C.hchacha20(key, nonce[:16])
        expected = R.keystream(R.chacha_block, subkey, nonce[16:], vector["counter"], len(TEXT))
        assert _stream_of(vector) == expected
        assert C.chacha20(TEXT, key, nonce, vector["counter"]) == h(vector["cipher"])
    with pytest.raises(CipherError):
        C.chacha20(b"x", bytes(16), bytes(12))  # 16-byte keys need the 8-byte nonce layout
    with pytest.raises(CipherError):
        C.chacha20(b"x", KEY32, bytes(12), rounds=0)
    with pytest.raises(CipherError):
        C.hchacha20(KEY32, bytes(12))


def test_salsa20_and_xsalsa20():
    # PyCryptodome (Salsa20, 16- and 32-byte keys) and libsodium's crypto_secretbox (XSalsa20)
    for vector in V.GENERATED["salsa"]["salsa20"]:
        key, nonce = h(vector["key"]), h(vector["nonce"])
        assert C.salsa20(h(vector["plain"]), key, nonce) == h(vector["cipher"])
        assert R.keystream(R.salsa_block, key, nonce, 0, len(TEXT)) == _stream_of(vector)
    (box,) = V.GENERATED["salsa"]["xsalsa20"]
    skip = box["stream_offset"]
    assert C.salsa20(bytes(skip) + h(box["plain"]), h(box["key"]), h(box["nonce"]))[skip:] == h(box["cipher"])
    assert C.salsa20_block(KEY32, 0, NONCE8) == C.salsa20(bytes(64), KEY32, NONCE8)
    assert C.salsa20(C.salsa20(TEXT, KEY32, NONCE8, 5, 8), KEY32, NONCE8, 5, 8) == TEXT
    assert len(C.hsalsa20(KEY32, bytes(16))) == 32
    with pytest.raises(CipherError):
        C.salsa20(b"x", KEY32[:16], NONCE24)
    with pytest.raises(CipherError):
        C.salsa20(bytes(128), KEY32, NONCE8, (1 << 64) - 1)


@pytest.mark.parametrize("rounds", [8, 12, 20, 7])
@pytest.mark.parametrize("key_size", [32, 16])
def test_reduced_round_salsa20(rounds, key_size):
    rng = random.Random(f"salsa-{rounds}-{key_size}")
    key = bytes(rng.randrange(256) for _ in range(key_size))
    nonce = bytes(rng.randrange(256) for _ in range(8))
    for counter in (0, 3, 0xFFFFFFFF):
        assert C.salsa20_block(key, counter, nonce, rounds) == R.salsa_block(key, nonce, counter, rounds)
    assert C.salsa20(bytes(150), key, nonce, 2, rounds) == R.keystream(R.salsa_block, key, nonce, 2, 150, rounds)


# NIST SP 800-38A F.3.7 (CFB8-AES128), F.3.13 (CFB128-AES128), F.4.1 (OFB-AES128)
NIST_KEY = h("2b7e151628aed2a6abf7158809cf4f3c")
NIST_IV = h("000102030405060708090a0b0c0d0e0f")
NIST_PLAIN = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")


def test_aes_cfb_and_ofb_nist_vectors():
    cfb8 = h("3b79424c9c0dd436bace9e0ed4586a4f32b9")
    assert C.aes_cfb_encrypt(NIST_PLAIN[:18], NIST_KEY, NIST_IV, 8) == cfb8
    assert C.aes_cfb_decrypt(cfb8, NIST_KEY, NIST_IV, 8) == NIST_PLAIN[:18]
    cfb128 = h("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
    assert C.aes_cfb_encrypt(NIST_PLAIN, NIST_KEY, NIST_IV) == cfb128
    assert C.aes_cfb_decrypt(cfb128, NIST_KEY, NIST_IV) == NIST_PLAIN
    assert C.aes_cfb_decrypt(cfb128[:20], NIST_KEY, NIST_IV) == NIST_PLAIN[:20]  # a partial last segment is fine
    ofb = h("3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825")
    assert C.aes_ofb(NIST_PLAIN, NIST_KEY, NIST_IV) == ofb
    assert C.aes_ofb(ofb[:7], NIST_KEY, NIST_IV) == NIST_PLAIN[:7]
    with pytest.raises(CipherError):
        C.aes_cfb_encrypt(b"", NIST_KEY, NIST_IV, 64)
    with pytest.raises(CipherError):
        C.aes_ofb(b"", NIST_KEY, bytes(8))


@pytest.mark.parametrize("mode", ["cfb8", "cfb128", "ofb"])
def test_aes_cfb_and_ofb_match_an_independent_implementation(mode):
    for vector in V.GENERATED["aes"][mode]:  # PyCryptodome, 128-, 192- and 256-bit keys
        key, iv, plain, cipher = (h(vector[name]) for name in ("key", "iv", "plain", "cipher"))
        if mode == "ofb":
            assert C.aes_ofb(plain, key, iv) == cipher and C.aes_ofb(cipher, key, iv) == plain
        else:
            segment = 8 if mode == "cfb8" else 128
            assert C.aes_cfb_encrypt(plain, key, iv, segment) == cipher
            assert C.aes_cfb_decrypt(cipher, key, iv, segment) == plain


def test_aes_ctr_little_endian_counter():
    # PyCryptodome: 8-byte nonce, little-endian 64-bit counter starting two blocks before it wraps
    for vector in V.GENERATED["aes"]["ctr_little"]:
        key, nonce = h(vector["key"]), h(vector["nonce"])
        assert C.aes_ctr(h(vector["plain"]), key, nonce, vector["counter"], "little") == h(vector["cipher"])
        assert C.aes_ctr(h(vector["cipher"]), key, nonce, vector["counter"], "little") == h(vector["plain"])
    key = bytes(range(16))
    full = C.aes_ctr(TEXT, key, bytes(16), 1, "little")
    assert C.aes_ctr(full, key, bytes(16), 1, "little") == TEXT and full != C.aes_ctr(TEXT, key, bytes(16), 1)
    with pytest.raises(CipherError):
        C.aes_ctr(b"", key, b"", 0, "middle")


def test_tea_cbc_and_tail():
    key = bytes(range(16))
    iv = bytes(range(8, 16))
    data = TEXT[:32]
    for encrypt, decrypt in ((C.tea_encrypt, C.tea_decrypt), (C.xtea_encrypt, C.xtea_decrypt)):
        cbc = encrypt(data, key, mode="cbc", iv=iv)
        assert decrypt(cbc, key, mode="cbc", iv=iv) == data
        # CBC is ECB of each block XORed with the previous ciphertext block
        ecb_first = encrypt(bytes(a ^ b for a, b in zip(data[:8], iv)), key)
        assert cbc[:8] == ecb_first
        assert cbc[8:16] == encrypt(bytes(a ^ b for a, b in zip(data[8:16], cbc[:8])), key)
        tail = encrypt(data + b"tail", key, tail="plain")
        assert tail.endswith(b"tail") and decrypt(tail, key, tail="plain") == data + b"tail"
        with pytest.raises(CipherError):
            decrypt(data + b"tail", key)
        with pytest.raises(CipherError):
            decrypt(data, key, mode="ofb")
        with pytest.raises(CipherError):
            decrypt(data, key, mode="cbc", iv=bytes(7))
        with pytest.raises(CipherError):
            decrypt(data, key, tail="drop")


def test_byte_wise_variants():
    assert C.xor_multi(b"\x00" * 5, b"abc", 1) == b"bcabc"
    assert C.xor_multi(b"\x00" * 3, b"abc", 4) == b"bca"
    assert C.add_multi(b"\x00\x00\x00", b"\x01\x02", "add") == b"\x01\x02\x01"
    assert C.add_multi(b"\x00\x00\x00", b"\x01\x02", "sub", 1) == b"\xfe\xff\xfe"
    assert C.add_multi(C.add_multi(TEXT, b"key", "add"), b"key", "sub") == TEXT
    assert C.add_multi(b"", b"k") == b""
    assert C.xor_word(bytes(8), 0x11223344) == bytes.fromhex("4433221144332211")
    assert C.xor_word(bytes(6), 0x01020304, 4, 0, "big") == bytes.fromhex("010203040102")
    assert C.xor_word(bytes(6), 1, 2, 1) == bytes.fromhex("010002000300")
    assert C.xor_word(bytes(4), 0xFFFF + 2, 2) == bytes.fromhex("01000100")  # the key is taken modulo the width
    assert C.xor_word(C.xor_word(TEXT, 0xDEADBEEF, 4, 0x1337), 0xDEADBEEF, 4, 0x1337) == TEXT
    assert C.stride(b"a\x00b\x00c\x00") == b"abc" and C.stride(b"abcdef", 1, 3) == b"be"
    with pytest.raises(CipherError):
        C.xor_word(b"", 1, 3)
    with pytest.raises(CipherError):
        C.stride(b"", 0, 0)
    with pytest.raises(CipherError):
        C.add_multi(b"", b"", "add")


def test_new_stream_ciphers_round_trip():
    rng = random.Random(42)
    for _ in range(50):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 150)))
        key = bytes(rng.randrange(256) for _ in range(32))
        rounds = rng.randint(1, 20)
        assert C.chacha20(C.chacha20(data, key, NONCE24, 3, rounds), key, NONCE24, 3, rounds) == data
        assert C.salsa20(C.salsa20(data, key, NONCE24, rounds=rounds), key, NONCE24, rounds=rounds) == data
        iv = bytes(rng.randrange(256) for _ in range(16))
        for segment in (8, 128):
            assert C.aes_cfb_decrypt(C.aes_cfb_encrypt(data, key, iv, segment), key, iv, segment) == data
