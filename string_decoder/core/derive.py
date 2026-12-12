"""Key derivation for recipe parameters: hashes, Windows ``CryptDeriveKey`` and PBKDF2 (``hashlib`` only).

In a recipe a byte parameter may be written as a derivation, which is
evaluated once when the recipe is parsed (so configs stay deterministic)::

    rc4(key=md5("secret"))
    aes_cbc_decrypt(key=cryptderivekey(sha1, "secret", 32, aes), iv=hex:00000000000000000000000000000000)
    aes_ecb_decrypt(key=pbkdf2(sha256, "pass", "salt", 1000, 16))

``cryptderivekey(hash, secret, length[, cipher])`` follows the CryptoAPI
rules: the key is the first ``length`` bytes of the hash, except that for
``aes`` and ``3des`` with MD5 or SHA-1 - and whenever the hash is too short -
the hash is expanded with the 0x36/0x5C construction (two hashes of the
hash XORed into 64-byte buffers, concatenated).

:func:`cost` gives the work of a derivation before it runs (PBKDF2
iterations times output blocks), so a recipe parser can bound the total;
:data:`MAX_ARGUMENTS` lets it reject surplus arguments before evaluating them.
"""

from __future__ import annotations

import hashlib
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from .errors import ParseError

__all__ = ("HASHES", "DERIVATIONS", "MAX_ARGUMENTS", "USAGE", "MAX_PBKDF2_ITERATIONS", "MAX_DERIVED_BYTES",
           "MAX_DERIVATION_WORK", "derive", "cost", "crypt_derive_key")

HASHES = ("md5", "sha1", "sha256", "sha384", "sha512")
MAX_PBKDF2_ITERATIONS = 1_000_000
MAX_DERIVED_BYTES = 1024
#: The work of the costliest single derivation accepted (PBKDF2 with MD5, 1,000,000 iterations, 1,024 bytes =
#: 64 blocks); the derivations of one recipe together may not need more.
MAX_DERIVATION_WORK = 64_000_000
#: The most arguments each derivation takes.
MAX_ARGUMENTS = MappingProxyType({**{name: 1 for name in HASHES}, "cryptderivekey": 4, "pbkdf2": 5})
USAGE = MappingProxyType({
    **{name: f"{name}() takes one argument (the data)" for name in HASHES},
    "cryptderivekey": "cryptderivekey() takes (hash, secret, length[, cipher])",
    "pbkdf2": "pbkdf2() takes (hash, password, salt, iterations, length)",
})
_DIGEST_SIZES = MappingProxyType({"md5": 16, "sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64})
_CIPHERS = ("rc4", "aes", "3des")
_SHA2 = frozenset({"sha256", "sha384", "sha512"})


def _hash_name(value: Any) -> str:
    if not isinstance(value, str) or value.lower() not in HASHES:
        raise ParseError(f"hash must be one of {', '.join(HASHES)}, got {value!r}")
    return value.lower()


def _data(value: Any, what: str) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ParseError(f"{what} must be a string or bytes")


def _length(value: Any, what: str = "length") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_DERIVED_BYTES:
        raise ParseError(f"{what} must be an integer in the range 1..{MAX_DERIVED_BYTES}")
    return value


def _digest(name: str, data: bytes) -> bytes:
    try:
        # not for security: keys of malware recipes (hosts in FIPS mode refuse MD5 and SHA-1 otherwise)
        return hashlib.new(name, data, usedforsecurity=False).digest()
    except ValueError:
        raise ParseError(f"{name} is not available on this system") from None


def _iterations(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_PBKDF2_ITERATIONS:
        raise ParseError(f"pbkdf2() iterations must be in the range 1..{MAX_PBKDF2_ITERATIONS}")
    return value


def crypt_derive_key(hash_name: str, secret: bytes, length: int, cipher: str = "rc4") -> bytes:
    """Windows ``CryptDeriveKey`` from a hash of ``secret`` (see the module documentation)."""
    name = _hash_name(hash_name)
    secret = _data(secret, "secret")
    length = _length(length)
    if not isinstance(cipher, str) or cipher.lower() not in _CIPHERS:
        raise ParseError(f"cipher must be one of {', '.join(_CIPHERS)}, got {cipher!r}")
    base = _digest(name, secret)
    expand = len(base) < length or (cipher.lower() != "rc4" and name not in _SHA2)
    if not expand:
        return base[:length]
    if length > 2 * len(base):
        raise ParseError(f"cryptderivekey with {name} gives at most {2 * len(base)} bytes")
    inner = bytes(byte ^ 0x36 for byte in base.ljust(64, b"\x00"))
    outer = bytes(byte ^ 0x5C for byte in base.ljust(64, b"\x00"))
    return (_digest(name, inner) + _digest(name, outer))[:length]


def _hash_function(name: str) -> Callable[[Sequence[Any]], bytes]:
    def run(args: Sequence[Any]) -> bytes:
        if len(args) != 1:
            raise ParseError(USAGE[name])
        return _digest(name, _data(args[0], f"{name}() data"))
    return run


def _cryptderivekey(args: Sequence[Any]) -> bytes:
    if not 3 <= len(args) <= 4:
        raise ParseError(USAGE["cryptderivekey"])
    return crypt_derive_key(args[0], _data(args[1], "cryptderivekey() secret"), args[2],
                            args[3] if len(args) == 4 else "rc4")


def _pbkdf2(args: Sequence[Any]) -> bytes:
    if len(args) != 5:
        raise ParseError(USAGE["pbkdf2"])
    name = _hash_name(args[0])
    iterations = _iterations(args[3])
    password = _data(args[1], "pbkdf2() password")
    salt = _data(args[2], "pbkdf2() salt")
    length = _length(args[4])
    try:
        return hashlib.pbkdf2_hmac(name, password, salt, iterations, length)
    except ValueError:  # a host in FIPS mode refuses MD5 and SHA-1 here
        raise ParseError(f"pbkdf2() with {name} is not available on this system") from None


DERIVATIONS: Mapping[str, Callable[[Sequence[Any]], bytes]] = MappingProxyType({
    **{name: _hash_function(name) for name in HASHES},
    "cryptderivekey": _cryptderivekey,
    "pbkdf2": _pbkdf2,
})


def derive(name: str, args: Sequence[Any]) -> bytes:
    """Evaluate the derivation ``name`` with recipe ``args`` (strings, byte strings, integers, words)."""
    if not isinstance(name, str) or name not in DERIVATIONS:
        raise ParseError(f"unknown key derivation {name!r}; expected one of {', '.join(DERIVATIONS)}")
    return DERIVATIONS[name](list(args))


def cost(name: str, args: Sequence[Any]) -> int:
    """The work of a derivation, known before it runs: PBKDF2 iterations times output blocks, 1 for the others.

    PBKDF2 arguments are validated as :func:`derive` validates them
    (:class:`ParseError`); anything else :func:`derive` reports itself.
    """
    if name != "pbkdf2" or len(args) != 5:
        return 1
    digest = _DIGEST_SIZES[_hash_name(args[0])]
    return _iterations(args[3]) * -(-_length(args[4]) // digest)
