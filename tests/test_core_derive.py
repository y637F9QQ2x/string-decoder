from __future__ import annotations

import hashlib

import pytest

from string_decoder.core import derive as D
from string_decoder.core.errors import ParseError

# CryptDeriveKey(hash("secret")) as exported by Windows CryptoAPI (PROV_RSA_AES, PLAINTEXTKEYBLOB).
WINDOWS = [
    ("md5", "rc4", 16, "5ebe2294ecd0e0f08eab7690d2a6ee69"),
    ("sha1", "rc4", 16, "e5e9fa1ba31ecd1ae84f75caaa474f3a"),
    ("sha1", "rc4", 5, "e5e9fa1ba3"),
    ("sha1", "aes", 16, "bc91199e2e839eb169c688984e9efdf9"),
    ("sha1", "aes", 32, "bc91199e2e839eb169c688984e9efdf913b4fb92e6b5885327c942e77f7ac818"),
    ("md5", "aes", 32, "f3c351bb0d145286c627d573dda55606d23b433ea61f9ad24715e63ba3e8e86d"),
    ("sha256", "aes", 32, "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"),
    ("sha256", "aes", 16, "2bb80d537b1da3e38bd30361aa855686"),
]


@pytest.mark.parametrize("hash_name,cipher,length,expected", WINDOWS)
def test_crypt_derive_key_matches_windows(hash_name, cipher, length, expected):
    assert D.crypt_derive_key(hash_name, b"secret", length, cipher).hex() == expected
    assert D.derive("cryptderivekey", [hash_name, "secret", length, cipher]).hex() == expected


def test_hashes_and_pbkdf2():
    assert D.derive("md5", ["secret"]) == hashlib.md5(b"secret").digest()
    assert D.derive("sha1", [b"\x00\x01"]) == hashlib.sha1(b"\x00\x01").digest()
    assert D.derive("sha256", ["x"]) == hashlib.sha256(b"x").digest()
    assert D.derive("sha512", ["x"]) == hashlib.sha512(b"x").digest()
    # RFC 6070 test vector 2
    assert D.derive("pbkdf2", ["sha1", "password", "salt", 2, 20]).hex() == "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
    assert D.derive("cryptderivekey", ["SHA1", "secret", 16]).hex() == "e5e9fa1ba31ecd1ae84f75caaa474f3a"


@pytest.mark.parametrize("name,args,fragment", [
    ("md4", ["x"], "unknown key derivation"),
    ("md5", [], "takes one argument"),
    ("md5", [5], "must be a string or bytes"),
    ("cryptderivekey", ["sha1", "x"], "takes (hash, secret"),
    ("cryptderivekey", ["crc32", "x", 16], "hash must be one of"),
    ("cryptderivekey", ["sha1", "x", 0], "length must be"),
    ("cryptderivekey", ["sha1", "x", 16, "des"], "cipher must be one of"),
    ("cryptderivekey", ["md5", "x", 64], "gives at most 32 bytes"),
    ("pbkdf2", ["sha1", "p", "s", 1], "takes (hash, password"),
    ("pbkdf2", ["sha1", "p", "s", 0, 16], "iterations"),
    ("pbkdf2", ["sha1", "p", "s", D.MAX_PBKDF2_ITERATIONS + 1, 16], "iterations"),
    ("pbkdf2", ["sha1", "p", "s", True, 16], "iterations"),
    ("pbkdf2", ["sha1", "p", "s", 1, D.MAX_DERIVED_BYTES + 1], "length must be"),
])
def test_derive_validation(name, args, fragment):
    with pytest.raises(ParseError) as info:
        D.derive(name, args)
    assert fragment in str(info.value)
