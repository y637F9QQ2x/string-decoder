from __future__ import annotations

import hashlib

import pytest

from string_decoder.core import derive as D
from string_decoder.core.errors import ParseError
from string_decoder.core.recipe import parse_recipe

import _vectors as V

# CryptDeriveKey(hash("secret")) exported by Windows CryptoAPI (PROV_RSA_AES, PLAINTEXTKEYBLOB), generated with
# tools/make_test_vectors.py.
WINDOWS = [(vector["hash"], vector["cipher"], vector["length"], vector["key"])
           for vector in V.GENERATED["windows"]["cryptderivekey"]]
assert {vector["secret"] for vector in V.GENERATED["windows"]["cryptderivekey"]} == {"secret"}


@pytest.mark.parametrize("hash_name,cipher,length,expected", WINDOWS)
def test_crypt_derive_key_matches_windows(hash_name, cipher, length, expected):
    assert D.crypt_derive_key(hash_name, b"secret", length, cipher).hex() == expected
    assert D.derive("cryptderivekey", [hash_name, "secret", length, cipher]).hex() == expected


def test_hashes_and_pbkdf2():
    assert D.derive("md5", ["secret"]) == hashlib.md5(b"secret").digest()
    assert D.derive("sha1", [b"\x00\x01"]) == hashlib.sha1(b"\x00\x01").digest()
    assert D.derive("sha256", ["x"]) == hashlib.sha256(b"x").digest()
    assert D.derive("sha512", ["x"]) == hashlib.sha512(b"x").digest()
    for hash_name, iterations, length in (("sha1", 2, 20), ("sha256", 3, 40), ("md5", 1, 16), ("sha512", 5, 100)):
        expected = hashlib.pbkdf2_hmac(hash_name, b"decoder", b"salt bytes", iterations, length)
        assert D.derive("pbkdf2", [hash_name, "decoder", "salt bytes", iterations, length]) == expected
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


def test_hashes_refused_by_the_host_raise_parse_errors(monkeypatch):
    """On a host in FIPS mode hashlib refuses MD5 and SHA-1 with ValueError."""
    def refuse(*args, **kwargs):
        raise ValueError("[digital envelope routines] unsupported")

    monkeypatch.setattr(D.hashlib, "new", refuse)
    monkeypatch.setattr(D.hashlib, "pbkdf2_hmac", refuse)
    for name, args in (("md5", ["x"]), ("pbkdf2", ["md5", "p", "s", 1, 16]), ("cryptderivekey", ["sha1", "x", 16])):
        with pytest.raises(ParseError) as info:
            D.derive(name, args)
        assert "not available on this system" in str(info.value)
    with pytest.raises(ParseError):
        parse_recipe('rc4(key=md5("x"))')
