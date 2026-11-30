"""Known answers and properties of the cipher variants added after the first release."""

from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.errors import CipherError


def h(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


TEXT = b"The quick brown fox jumps over the lazy dog, 64+ bytes of text....!"
KEY32 = bytes(range(32))
NONCE24 = bytes(range(0x40, 0x58))
NONCE8 = bytes(range(8))

# XXTEA (Corrected Block TEA) vectors of the xxtea-nostd crate (little-endian words).
XXTEA = [
    ("00000000000000000000000000000000", "0000000000000000", "ab043705808c5d57"),
    ("0102040810204080fffefcf8f0e0c080", "0000000000000000", "d1e78be2c746728a"),
    ("9e3779b99b9773e9b979379e6b695156", "ffffffffffffffff", "67ed0ea8e8973fc5"),
    ("ffffffffffffffffffffffffffffffff", "157c13a850ba5e57306d7791", "b2601cefb078b772abccba6a"),
    ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0102040810204080fffefcf8f0e0c080", "c0a19f06ebb0d63925aa27f74cc6b2d0"),
    ("0102040810204080fffefcf8f0e0c080", "157c13a850ba5e57306d77916fa2c37be1949616",
     "51f0ffeb46012a245e0c6c4fa097db27caec698d"),
    ("9e3779b99b9773e9b979379e6b695156", "3555da434c9d868a1431e73e73372fc0688e09ce11d00b6fd936a764",
     "8e63ae7d8a119566990eb756f16abf94ff87359803ca12fbaa03fdfb"),
    ("0102040810204080fffefcf8f0e0c080", "db9af3c96e36a30c643c6e97f4d75b7a4b51a40e9d8759e581e3c40b341b4436",
     "5ef1b6e010a2227ba337374b59beffc5263503054745fb513000641e2c7dd107"),
    ("6a6f686e636b656e64616c6c6a6f686e", "4142434445464700", "93951ad360650022"),
    ("6a6f686e636b656e64616c6c6a6f686e", "4142434445464748", "cdeb72b9c903ce52"),
]


@pytest.mark.parametrize("key,plain,cipher", XXTEA)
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


# draft-strombergson-chacha-test-vectors-01, TC1 (all-zero key and IV): keystream block 1 (counter 1)
CHACHA_TC1 = [
    (32, 8, "d2aefa0deaa5c151bf0adb6c01f2a5adc0fd581259f9a2aadcf20f8fd566a26b5032ec38bbc5da98ee0c6f568b872a65"
            "a08abf251deb21bb4b56e5d8821e68aa"),
    (32, 12, "0bd58841203e74fe86fc71338ce0173dc628ebb719bdcbcc151585214cc089b442258dcda14cf111c602b8971b8cc843"
             "e91e46ca905151c02744a6b017e69316"),
    (32, 20, "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b074d839d5"
             "31ed1f28510afb45ace10a1f4b794d6f"),
    (16, 8, "8a26af448a1ba906368fd8c83831c18cec8ced811a028e675b8d2be8fce081165ceae9f1d1b7a975497749480569ceb8"
            "3de6a0a587d4984f19925f5d338e430d"),
]


@pytest.mark.parametrize("key_size,rounds,block", CHACHA_TC1)
def test_reduced_round_chacha_vectors(key_size, rounds, block):
    assert C.chacha20_block(bytes(key_size), 1, bytes(8), rounds) == h(block)
    stream = C.chacha20(bytes(128), bytes(key_size), bytes(8), rounds=rounds)
    assert stream[64:] == h(block)


def test_chacha_first_blocks():
    assert C.chacha20_block(bytes(32), 0, bytes(8), 8)[:16] == h("3e00ef2f895f40d67f5bb8e81f09a5a1")
    assert C.chacha20_block(bytes(32), 0, bytes(8), 12)[:16] == h("9bf49a6a0755f953811fce125f2683d5")
    assert C.chacha20_block(bytes(16), 0, bytes(8), 8)[:16] == h("e28a5fa4a67f8c5defed3e6fb7303486")


def test_hchacha20_and_xchacha20():
    # draft-irtf-cfrg-xchacha-03 section 2.2.1
    subkey = C.hchacha20(bytes(range(32)), h("000000090000004a0000000031415927"))
    assert subkey == h("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    # cross-checked with PyCryptodome's XChaCha20
    expected = h("d186543642084aa54935562e3d51235f5a01f2b3334522acf7737772e6de361257d224e2291be1c52ad776b91bc6e85d"
                 "8705d0a6f447fa87cb49517cd7a398f6fa1724")
    assert C.chacha20(TEXT, KEY32, NONCE24) == expected
    assert C.chacha20(expected, KEY32, NONCE24) == TEXT
    with pytest.raises(CipherError):
        C.chacha20(b"x", bytes(16), bytes(12))  # 16-byte keys need the 8-byte nonce layout
    with pytest.raises(CipherError):
        C.chacha20(b"x", KEY32, bytes(12), rounds=0)
    with pytest.raises(CipherError):
        C.hchacha20(KEY32, bytes(12))


def test_salsa20_and_xsalsa20():
    # cross-checked with PyCryptodome (Salsa20) and libsodium's crypto_secretbox (XSalsa20)
    assert C.salsa20(TEXT, KEY32, NONCE8) == h(
        "7ac56a7f692240adbd52d1db47933ad749b43c8811e9b5a26ac48362cb8be6c81fda25133723ae555c279fffde40a88e"
        "ddba7c09234149ff83d1428784c395528f140a")
    assert C.salsa20(TEXT, KEY32[:16], NONCE8) == h(
        "62854767c95ecfc8e711dd56928297b3c166c0cdd7eaefc5f3dc6f0bf6c8baee1b9709a0507f32ede42bae4819cc7d08"
        "a02a40aea10767932dfc5b36c25da49c37a95a")
    box = h("5620c6ac6095d76ed1b5a4b3f851b93b1e7f30594b24d249ad79131307fe34d1a8583e74073632b897f54dbc9caba320"
            "bc51497d8fcdbf243d237b5511c46e04a0d65a19c2fd9029eef2cfd77f03b09bb1e299")
    assert C.salsa20(bytes(32) + TEXT, KEY32, NONCE24)[32:] == box[16:]
    assert C.salsa20_block(KEY32, 0, NONCE8) == C.salsa20(bytes(64), KEY32, NONCE8)
    assert C.salsa20(C.salsa20(TEXT, KEY32, NONCE8, 5, 8), KEY32, NONCE8, 5, 8) == TEXT
    assert len(C.hsalsa20(KEY32, bytes(16))) == 32
    with pytest.raises(CipherError):
        C.salsa20(b"x", KEY32[:16], NONCE24)
    with pytest.raises(CipherError):
        C.salsa20(bytes(128), KEY32, NONCE8, (1 << 64) - 1)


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


def test_aes_ctr_little_endian_counter():
    # cross-checked with PyCryptodome: 8-byte nonce, little-endian 64-bit counter starting near its maximum
    expected = h("1c347c8ee09686a29d126c36477451fa66eca1ee22933ee1659e99733d401f16f5a7a35bb7a9cd9e")
    key = bytes(range(16))
    assert C.aes_ctr(TEXT[:40], key, NONCE8, 0xFFFFFFFFFFFFFFFE, "little") == expected
    assert C.aes_ctr(expected, key, NONCE8, 0xFFFFFFFFFFFFFFFE, "little") == TEXT[:40]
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
