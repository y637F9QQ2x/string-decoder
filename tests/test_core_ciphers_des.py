"""DES and Triple DES: NIST known answers, round trips, parameter checks and seeded fuzzing.

The known answers are the examples of NIST publications, works of the U.S.
Government in the public domain: FIPS 81 (DES ECB and CBC with the key
0123456789abcdef), SP 800-20 (variable plaintext and variable key tests) and
SP 800-67 (three-key Triple DES).
"""

from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.errors import CipherError, ParseError
from string_decoder.core.pipeline import step_spec
from string_decoder.core.recipe import format_recipe, parse_recipe


def h(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


FIPS81_KEY = h("0123456789abcdef")
FIPS81_IV = h("1234567890abcdef")
FIPS81_PLAIN = b"Now is the time for all "

# (key, plaintext, ciphertext)
ECB_VECTORS = [
    # FIPS 81, Appendix B (ECB)
    (FIPS81_KEY, FIPS81_PLAIN, h("3fa40e8a984d4815 6a271787ab8883f9 893d51ec4b563b53")),
    # SP 800-20, variable plaintext known answer test (key 0101010101010101)
    (h("0101010101010101"), h("8000000000000000"), h("95f8a5e5dd31d900")),
    (h("0101010101010101"), h("4000000000000000"), h("dd7f121ca5015619")),
    # SP 800-20, variable key known answer test (plaintext 0)
    (h("8001010101010101"), bytes(8), h("95a8d72813daa94d")),
    # SP 800-67, three-key Triple DES example
    (h("0123456789abcdef 23456789abcdef01 456789abcdef0123"), b"The qufck brown fox jump",
     h("a826fd8ce53b855f cce21c8112256fe6 68d5c05dd9b6b900")),
]


@pytest.mark.parametrize("key,plain,cipher", ECB_VECTORS, ids=lambda value: value.hex()[:8])
def test_known_answers_ecb(key, plain, cipher):
    assert C.des_ecb_encrypt(plain, key) == cipher
    assert C.des_ecb_decrypt(cipher, key) == plain


def test_known_answer_cbc():
    # FIPS 81, Appendix C (CBC)
    cipher = h("e5c7cdde872bf27c 43e934008c389c0f 683788499a7c05f6")
    assert C.des_cbc_encrypt(FIPS81_PLAIN, FIPS81_KEY, FIPS81_IV) == cipher
    assert C.des_cbc_decrypt(cipher, FIPS81_KEY, FIPS81_IV) == FIPS81_PLAIN
    # the first CBC block with a zero IV is the ECB block
    assert C.des_cbc_encrypt(FIPS81_PLAIN[:8], FIPS81_KEY, bytes(8)) == h("3fa40e8a984d4815")


def test_sboxes_are_permutations_and_tables_are_consistent():
    for sbox in C._DES_SBOXES:
        for row in range(4):
            assert sorted(sbox[16 * row:16 * row + 16]) == list(range(16))
    assert sorted(C._DES_IP) == list(range(1, 65)) and sorted(C._DES_P) == list(range(1, 33))
    assert [C._DES_IP[position - 1] for position in C._DES_FP] == list(range(1, 65))


def test_triple_des_with_equal_keys_is_single_des():
    key = h("133457799bbcdff1")
    plain = bytes(range(32))
    single = C.des_ecb_encrypt(plain, key)
    assert C.des_ecb_encrypt(plain, key * 2) == single  # two-key Triple DES with K1 = K2
    assert C.des_ecb_encrypt(plain, key * 3) == single  # three-key Triple DES with K1 = K2 = K3
    assert C.des_cbc_decrypt(C.des_cbc_encrypt(plain, key * 3, bytes(8)), key, bytes(8)) == plain


def test_two_key_triple_des_is_k1_k2_k1():
    k1, k2 = h("0123456789abcdef"), h("23456789abcdef01")
    plain = b"8 bytes!" * 3
    assert C.des_ecb_encrypt(plain, k1 + k2) == C.des_ecb_encrypt(plain, k1 + k2 + k1)
    assert C.des_ecb_decrypt(C.des_ecb_encrypt(plain, k1 + k2), k1 + k2) == plain


def test_round_trips_random():
    rng = random.Random(7)
    for _ in range(200):
        key = bytes(rng.randrange(256) for _ in range(rng.choice((8, 16, 24))))
        iv = bytes(rng.randrange(256) for _ in range(8))
        data = bytes(rng.randrange(256) for _ in range(8 * rng.randrange(0, 5)))
        assert C.des_ecb_decrypt(C.des_ecb_encrypt(data, key), key) == data
        assert C.des_cbc_decrypt(C.des_cbc_encrypt(data, key, iv), key, iv) == data
        assert C.des_ecb_encrypt(bytearray(data), memoryview(key)) == C.des_ecb_encrypt(data, key)


def test_parameters_are_validated():
    with pytest.raises(CipherError, match="DES key"):
        C.des_ecb_decrypt(bytes(8), bytes(7))
    with pytest.raises(CipherError, match="DES key"):
        C.des_ecb_decrypt(bytes(8), bytes(32))
    with pytest.raises(CipherError, match="multiple of 8"):
        C.des_ecb_decrypt(bytes(9), bytes(8))
    with pytest.raises(CipherError, match="multiple of 8"):
        C.des_cbc_decrypt(bytes(12), bytes(8), bytes(8))
    with pytest.raises(CipherError, match="IV"):
        C.des_cbc_encrypt(bytes(8), bytes(8), bytes(16))
    with pytest.raises(CipherError):
        C.des_ecb_encrypt("text", bytes(8))  # type: ignore[arg-type]
    assert C.des_ecb_decrypt(b"", bytes(24)) == b"" and C.des_cbc_decrypt(b"", bytes(8), bytes(8)) == b""


def test_recipe_steps_and_cryptoapi_style_key():
    assert step_spec("des_cbc_decrypt").param("key").sizes == (8, 16, 24)
    assert step_spec("des_ecb_decrypt").alignment == 8
    # CryptDeriveKey(CALG_3DES) from a SHA-1 hash, CBC with a zero IV and PKCS#5 padding (CryptEncrypt's default)
    key = 'cryptderivekey(sha1, "secret", 24, "3des")'  # the quoted form (the bare word 3des works too)
    encrypt = parse_recipe(f"pkcs7_pad(block_size=8) | des_cbc_encrypt(key={key}, iv=hex:0000000000000000)")
    decrypt = parse_recipe(f"des_cbc_decrypt(key={key}, iv=hex:0000000000000000) | pkcs7_unpad(block_size=8)")
    secret = "kernel32.dll".encode()
    assert decrypt.apply(encrypt.apply(secret)) == secret
    assert parse_recipe(format_recipe(decrypt)).config == decrypt.config
    assert parse_recipe("des_ecb_decrypt(key=hex:0123456789abcdef)").apply(ECB_VECTORS[0][2]) == FIPS81_PLAIN
    with pytest.raises(ParseError):
        parse_recipe("des_ecb_decrypt(key=hex:0123456789abcd)")
    with pytest.raises(ParseError):
        parse_recipe("des_cbc_decrypt(key=hex:0123456789abcdef, iv=hex:00)")


def test_fuzz_inputs_raise_only_cipher_errors():
    rng = random.Random(8)
    key = h("0123456789abcdef 23456789abcdef01 456789abcdef0123")
    valid = C.des_cbc_encrypt(FIPS81_PLAIN, key, FIPS81_IV)
    functions = (
        lambda data, k, iv: C.des_ecb_decrypt(data, k),
        lambda data, k, iv: C.des_ecb_encrypt(data, k),
        C.des_cbc_decrypt,
        C.des_cbc_encrypt,
    )
    accepted = rejected = 0
    for _ in range(2000):
        data = bytearray(valid)
        action = rng.randrange(4)
        if action == 0:
            del data[rng.randrange(len(data) + 1):]
        elif action == 1:
            position = rng.randrange(len(data) + 1)
            data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 9)))
        elif action == 2:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        k = key[:rng.choice((0, 7, 8, 9, 16, 23, 24, 25))]
        iv = FIPS81_IV[:rng.choice((0, 8, 8, 7))]
        try:
            out = rng.choice(functions)(bytes(data), k, iv)
        except CipherError:
            rejected += 1
            continue
        accepted += 1
        assert len(out) == len(data)
    assert accepted and rejected
