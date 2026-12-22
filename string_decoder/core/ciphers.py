"""Ciphers and encodings used to decode strings (pure Python, standard library only).

Every function maps ``bytes`` to ``bytes`` and is deterministic.  Parameters
are validated before any work is done: invalid ones raise
:class:`~.errors.CipherError`, encoded text that cannot be decoded raises
:class:`~.errors.ParseError`.  No function allocates more than a small
constant factor of its input.

Every algorithm is implemented here from its public description, with no
code taken from other implementations: RC4 (the published ARCFOUR key
schedule and generator); AES as specified in NIST FIPS-197 (key sizes
128/192/256; ECB/CBC/CFB/OFB/CTR as in NIST SP 800-38A, with a big- or
little-endian CTR counter); DES as specified in FIPS 46-3 and Triple DES
(EDE, two or three keys) as in NIST SP 800-67, in ECB and CBC mode; ChaCha20
as in RFC 8439 (plus the original 64-bit
nonce layout, reduced-round variants and XChaCha20/HChaCha20 as described in
draft-irtf-cfrg-xchacha); Salsa20, HSalsa20 and XSalsa20 as in D. J.
Bernstein's specifications; TEA, XTEA and XXTEA (Corrected Block TEA) as
D. Wheeler and R. Needham published them, TEA/XTEA also in CBC mode;
Base64/Base32 as in RFC 4648 with replaceable alphabets (the standard
alphabets through Python's ``binascii``/``base64``).
"""

from __future__ import annotations

import base64
import binascii
from types import MappingProxyType
from typing import Any, Callable, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .errors import CipherError, DecodeCancelled, ParseError

__all__ = (
    "BytesLike",
    "MASK32",
    "TEA_DELTA",
    "DEFAULT_ROUNDS",
    "MAX_ROUNDS",
    "MAX_RC4_DROP",
    "MAX_KEY_BYTES",
    "MAX_STREAM_ROUNDS",
    "STD_BASE64",
    "URLSAFE_BASE64",
    "STD_BASE32",
    "HEX_BASE32",
    "ZBASE32",
    "as_bytes",
    "xor_single",
    "xor_multi",
    "xor_rolling",
    "xor_index",
    "xor_chain_decrypt",
    "xor_chain_encrypt",
    "add_sub",
    "rol_byte",
    "ror_byte",
    "not_bytes",
    "reverse_bytes",
    "slice_bytes",
    "rc4",
    "aes_expand_key",
    "aes_ecb_encrypt",
    "aes_ecb_decrypt",
    "aes_cbc_encrypt",
    "aes_cbc_decrypt",
    "aes_ctr",
    "aes_cfb_encrypt",
    "aes_cfb_decrypt",
    "aes_ofb",
    "des_ecb_encrypt",
    "des_ecb_decrypt",
    "des_cbc_encrypt",
    "des_cbc_decrypt",
    "chacha20_block",
    "chacha20",
    "hchacha20",
    "salsa20_block",
    "salsa20",
    "hsalsa20",
    "tea_encrypt",
    "tea_decrypt",
    "xtea_encrypt",
    "xtea_decrypt",
    "xxtea_encrypt",
    "xxtea_decrypt",
    "add_multi",
    "xor_word",
    "stride",
    "base64_encode",
    "base64_decode",
    "base32_encode",
    "base32_decode",
    "hex_encode",
    "hex_decode",
    "pkcs7_pad",
    "pkcs7_unpad",
)

BytesLike = Union[bytes, bytearray, memoryview]

MASK32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1
TEA_DELTA = 0x9E3779B9
DEFAULT_ROUNDS = 32
MAX_ROUNDS = 256
MAX_RC4_DROP = 1 << 20
MAX_KEY_BYTES = 1 << 16
MAX_STREAM_ROUNDS = 40
_MAX_INDEX = 1 << 31

STD_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URLSAFE_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
STD_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
HEX_BASE32 = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

_STD64_BYTES = STD_BASE64.encode("ascii")
_STD32_BYTES = STD_BASE32.encode("ascii")
_WHITESPACE = b" \t\r\n\x0b\x0c"
_HEX_DIGITS = b"0123456789abcdefABCDEF"
_ENDIANS = ("big", "little")


# ---------------------------------------------------------------------------
# parameter validation
# ---------------------------------------------------------------------------

def as_bytes(value: object, name: str = "data") -> bytes:
    """Return ``value`` as ``bytes`` or raise :class:`CipherError` for other types."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise CipherError(f"{name} must be bytes, not {type(value).__name__}")


def _int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CipherError(f"{name} must be an integer, not {type(value).__name__}")
    if value < low or value > high:
        raise CipherError(f"{name} must be in the range {low}..{high}, got {value}")
    return int(value)


def _key(value: object, name: str, sizes: Optional[Sequence[int]] = None,
         min_len: int = 1, max_len: int = MAX_KEY_BYTES) -> bytes:
    key = as_bytes(value, name)
    if sizes is not None:
        if len(key) not in sizes:
            allowed = ", ".join(str(size) for size in sizes)
            raise CipherError(f"{name} must be {allowed} bytes long, got {len(key)}")
    elif not min_len <= len(key) <= max_len:
        raise CipherError(f"{name} must be {min_len}..{max_len} bytes long, got {len(key)}")
    return key


def _choice(value: object, name: str, choices: Sequence[str]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise CipherError(f"{name} must be one of {', '.join(choices)}; got {value!r}")
    return value


def _xor(data: bytes, stream: bytes) -> bytes:
    """XOR ``data`` with the first ``len(data)`` bytes of ``stream`` (C speed via big integers)."""
    size = len(data)
    if size == 0:
        return b""
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream[:size], "little")).to_bytes(size, "little")


def _repeat(pattern: bytes, size: int) -> bytes:
    return (pattern * (size // len(pattern) + 1))[:size]


def _whole_blocks(data: bytes, size: int, what: str) -> None:
    if len(data) % size:
        raise CipherError(f"{what} needs a multiple of {size} bytes, got {len(data)}")


ShouldCancel = Optional[Callable[[], bool]]
# loop iterations between two cancellation polls: a few milliseconds of work for the slow ciphers
_POLL_EVERY = 1024
_POLL_EVERY_CHEAP = 65536  # for loops of cheap iterations (RC4 and XXTEA steps)


def _polled(items: Iterable[Any], should_cancel: ShouldCancel, every: int = _POLL_EVERY) -> Iterable[Any]:
    """``items``; with ``should_cancel``, it is polled before item 0, ``every``, ``2 * every`` and so on.

    A True answer raises :class:`~.errors.DecodeCancelled`, so that a slow
    cipher on a big input stops soon after cancellation is requested.
    """
    if should_cancel is None:
        return items
    if not callable(should_cancel):
        raise CipherError("should_cancel must be a callable or None")
    return _polling(items, should_cancel, every)


def _polling(items: Iterable[Any], should_cancel: Callable[[], bool], every: int) -> Iterator[Any]:
    for index, item in enumerate(items):
        if not index % every and should_cancel():
            raise DecodeCancelled("cancelled")
        yield item


# ---------------------------------------------------------------------------
# byte-wise transforms
# ---------------------------------------------------------------------------

def xor_single(data: BytesLike, key: int) -> bytes:
    """XOR every byte with ``key`` (0..255)."""
    data = as_bytes(data)
    key = _int(key, "key", 0, 255)
    return data.translate(bytes(value ^ key for value in range(256)))


def xor_multi(data: BytesLike, key: BytesLike, offset: int = 0) -> bytes:
    """XOR with a repeating multi-byte ``key``; byte ``i`` uses ``key[(i + offset) % len(key)]``."""
    data = as_bytes(data)
    key = _key(key, "key")
    shift = _int(offset, "offset", 0, MAX_KEY_BYTES) % len(key)
    key = key[shift:] + key[:shift]
    return _xor(data, _repeat(key, len(data))) if data else b""


def add_multi(data: BytesLike, key: BytesLike, op: str = "add", offset: int = 0) -> bytes:
    """Add (``op="add"``) or subtract (``op="sub"``) a repeating multi-byte ``key``, modulo 256."""
    data = as_bytes(data)
    key = _key(key, "key")
    op = _choice(op, "op", ("add", "sub"))
    shift = _int(offset, "offset", 0, MAX_KEY_BYTES) % len(key)
    key = key[shift:] + key[:shift]
    out = bytearray(len(data))
    for column, value in enumerate(key[:len(data)]):
        delta = value if op == "add" else -value
        out[column::len(key)] = data[column::len(key)].translate(bytes((byte + delta) & 0xFF for byte in range(256)))
    return bytes(out)


def xor_word(data: BytesLike, key: int, width: int = 4, step: int = 0, endian: str = "little") -> bytes:
    """XOR with a ``width``-byte word key that grows by ``step`` per word.

    Word ``j`` (bytes ``j * width`` onwards) is XORed with ``(key + j * step)
    mod 2**(8 * width)`` written in ``endian`` byte order; a partial last word
    uses the first bytes of its key word.  ``key`` and ``step`` are 64-bit
    values taken modulo ``2**(8 * width)``.
    """
    data = as_bytes(data)
    width = _int(width, "width", 1, 8)
    if width not in (1, 2, 4, 8):
        raise CipherError(f"width must be 1, 2, 4 or 8 bytes, got {width}")
    modulus = 1 << (8 * width)
    key = _int(key, "key", 0, MASK64) % modulus
    step = _int(step, "step", 0, MASK64) % modulus
    endian = _choice(endian, "endian", _ENDIANS)
    words = -(-len(data) // width)
    if step == 0:
        stream = _repeat(key.to_bytes(width, endian), len(data)) if data else b""  # type: ignore[arg-type]
    else:
        stream = b"".join(((key + index * step) % modulus).to_bytes(width, endian)  # type: ignore[arg-type]
                          for index in range(words))
    return _xor(data, stream)


def stride(data: BytesLike, start: int = 0, step: int = 2) -> bytes:
    """Every ``step``-th byte from ``start`` on (``data[start::step]``), for example to drop interleaved bytes."""
    data = as_bytes(data)
    start = _int(start, "start", 0, _MAX_INDEX)
    step = _int(step, "step", 1, MAX_KEY_BYTES)
    return data[start::step]


def xor_rolling(data: BytesLike, init: int, step: int) -> bytes:
    """XOR byte ``i`` with ``(init + i * step) mod 256``."""
    data = as_bytes(data)
    init = _int(init, "init", 0, 255)
    step = _int(step, "step", 0, 255)
    period = bytes((init + index * step) & 0xFF for index in range(256))
    return _xor(data, _repeat(period, len(data))) if data else b""


def xor_index(data: BytesLike, offset: int = 0) -> bytes:
    """XOR byte ``i`` with ``(i + offset) mod 256``."""
    return xor_rolling(data, _int(offset, "offset", 0, 255), 1)


def xor_chain_decrypt(data: BytesLike, init: int = 0) -> bytes:
    """Undo chained XOR: ``plain[i] = data[i] ^ data[i - 1]`` with ``data[-1] = init``."""
    data = as_bytes(data)
    init = _int(init, "init", 0, 255)
    return _xor(data, bytes((init,)) + data[:-1]) if data else b""


def xor_chain_encrypt(data: BytesLike, init: int = 0) -> bytes:
    """Chained XOR: ``out[i] = data[i] ^ out[i - 1]`` with ``out[-1] = init``."""
    data = as_bytes(data)
    previous = _int(init, "init", 0, 255)
    out = bytearray(len(data))
    for index, value in enumerate(data):
        previous ^= value
        out[index] = previous
    return bytes(out)


def add_sub(data: BytesLike, key: int, op: str) -> bytes:
    """Add (``op="add"``) or subtract (``op="sub"``) ``key`` from every byte, modulo 256."""
    data = as_bytes(data)
    key = _int(key, "key", 0, 255)
    op = _choice(op, "op", ("add", "sub"))
    delta = key if op == "add" else -key
    return data.translate(bytes((value + delta) & 0xFF for value in range(256)))


def rol_byte(data: BytesLike, n: int) -> bytes:
    """Rotate every byte left by ``n`` bits (``n`` is taken modulo 8; negative rotates right)."""
    data = as_bytes(data)
    shift = _int(n, "n", -_MAX_INDEX, _MAX_INDEX) % 8
    return data.translate(bytes(((value << shift) | (value >> (8 - shift))) & 0xFF for value in range(256)))


def ror_byte(data: BytesLike, n: int) -> bytes:
    """Rotate every byte right by ``n`` bits (``n`` is taken modulo 8)."""
    return rol_byte(data, -_int(n, "n", -_MAX_INDEX, _MAX_INDEX))


def not_bytes(data: BytesLike) -> bytes:
    """Bitwise NOT of every byte."""
    return as_bytes(data).translate(bytes(255 - value for value in range(256)))


def reverse_bytes(data: BytesLike) -> bytes:
    """The bytes in reverse order."""
    return as_bytes(data)[::-1]


def slice_bytes(data: BytesLike, start: int = 0, end: Optional[int] = None) -> bytes:
    """``data[start:end]`` with Python slice semantics (negative values count from the end)."""
    data = as_bytes(data)
    start = _int(start, "start", -_MAX_INDEX, _MAX_INDEX)
    if end is not None:
        end = _int(end, "end", -_MAX_INDEX, _MAX_INDEX)
    return data[start:end]


# ---------------------------------------------------------------------------
# RC4
# ---------------------------------------------------------------------------

def rc4(data: BytesLike, key: BytesLike, drop: int = 0, *, should_cancel: ShouldCancel = None) -> bytes:
    """RC4 (the published ARCFOUR key schedule and generator); ``drop`` discards that many keystream bytes first."""
    data = as_bytes(data)
    key = _key(key, "key", max_len=256)
    drop = _int(drop, "drop", 0, MAX_RC4_DROP)
    if not data:
        return b""
    state = list(range(256))
    j = 0
    key_len = len(key)
    for i in range(256):
        j = (j + state[i] + key[i % key_len]) & 0xFF
        state[i], state[j] = state[j], state[i]
    i = j = 0
    for _ in range(drop):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
    stream = bytearray(len(data))
    for index in _polled(range(len(data)), should_cancel, _POLL_EVERY_CHEAP):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        si = state[j]
        sj = state[i]
        state[i] = si
        state[j] = sj
        stream[index] = state[(si + sj) & 0xFF]
    return _xor(data, bytes(stream))


# ---------------------------------------------------------------------------
# AES (FIPS-197)
# ---------------------------------------------------------------------------

def _xtime(value: int) -> int:
    value <<= 1
    return (value ^ 0x11B) if value & 0x100 else value


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_sboxes() -> Tuple[bytes, bytes]:
    exp = [0] * 255
    log = [0] * 256
    value = 1
    for power in range(255):
        exp[power] = value
        log[value] = power
        value ^= _xtime(value)  # multiply by the generator 0x03
    sbox = bytearray(256)
    inverse = bytearray(256)
    for byte in range(256):
        inv = 0 if byte == 0 else exp[(255 - log[byte]) % 255]
        result = inv ^ 0x63
        for shift in range(1, 5):
            result ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox[byte] = result
        inverse[result] = byte
    return bytes(sbox), bytes(inverse)


def _mul_table(factor: int) -> bytes:
    return bytes(_gf_mul(value, factor) for value in range(256))


_SBOX, _INV_SBOX = _build_sboxes()
_MUL2 = _mul_table(2)
_MUL3 = _mul_table(3)
_MUL9 = _mul_table(9)
_MUL11 = _mul_table(11)
_MUL13 = _mul_table(13)
_MUL14 = _mul_table(14)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
# state byte r + 4c (row r, column c) moves to column (c - r) mod 4
_SHIFT_ROWS = tuple(row + 4 * ((column + row) % 4) for column in range(4) for row in range(4))
_INV_SHIFT_ROWS = tuple(_SHIFT_ROWS.index(position) for position in range(16))
_AES_KEY_SIZES = (16, 24, 32)


def aes_expand_key(key: BytesLike) -> Tuple[bytes, ...]:
    """FIPS-197 key expansion: the ``Nr + 1`` round keys (16 bytes each) for a 16/24/32-byte key."""
    key = _key(key, "AES key", _AES_KEY_SIZES)
    nk = len(key) // 4
    rounds = nk + 6
    words: List[List[int]] = [list(key[4 * index:4 * index + 4]) for index in range(nk)]
    for index in range(nk, 4 * (rounds + 1)):
        temp = list(words[index - 1])
        if index % nk == 0:
            temp = [_SBOX[value] for value in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[index // nk - 1]
        elif nk > 6 and index % nk == 4:
            temp = [_SBOX[value] for value in temp]
        words.append([a ^ b for a, b in zip(words[index - nk], temp)])
    return tuple(
        bytes(words[4 * rnd] + words[4 * rnd + 1] + words[4 * rnd + 2] + words[4 * rnd + 3])
        for rnd in range(rounds + 1)
    )


def _sub_bytes(state: List[int]) -> List[int]:
    return [_SBOX[value] for value in state]


def _inv_sub_bytes(state: List[int]) -> List[int]:
    return [_INV_SBOX[value] for value in state]


def _shift_rows(state: List[int]) -> List[int]:
    return [state[position] for position in _SHIFT_ROWS]


def _inv_shift_rows(state: List[int]) -> List[int]:
    return [state[position] for position in _INV_SHIFT_ROWS]


def _mix_columns(state: List[int]) -> List[int]:
    out: List[int] = []
    for column in range(0, 16, 4):
        a0, a1, a2, a3 = state[column:column + 4]
        out += (
            _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3,
            a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3,
            a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3],
            _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3],
        )
    return out


def _inv_mix_columns(state: List[int]) -> List[int]:
    out: List[int] = []
    for column in range(0, 16, 4):
        a0, a1, a2, a3 = state[column:column + 4]
        out += (
            _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3],
            _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3],
            _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3],
            _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3],
        )
    return out


def _add_round_key(state: List[int], round_key: bytes) -> List[int]:
    return [a ^ b for a, b in zip(state, round_key)]


def _encrypt_block(block: bytes, round_keys: Tuple[bytes, ...]) -> bytes:
    last = len(round_keys) - 1
    state = _add_round_key(list(block), round_keys[0])
    for rnd in range(1, last):
        state = _add_round_key(_mix_columns(_shift_rows(_sub_bytes(state))), round_keys[rnd])
    return bytes(_add_round_key(_shift_rows(_sub_bytes(state)), round_keys[last]))


def _decrypt_block(block: bytes, round_keys: Tuple[bytes, ...]) -> bytes:
    last = len(round_keys) - 1
    state = _add_round_key(list(block), round_keys[last])
    for rnd in range(last - 1, 0, -1):
        state = _inv_mix_columns(_add_round_key(_inv_sub_bytes(_inv_shift_rows(state)), round_keys[rnd]))
    return bytes(_add_round_key(_inv_sub_bytes(_inv_shift_rows(state)), round_keys[0]))


def _blocks(data: bytes) -> List[bytes]:
    return [data[offset:offset + 16] for offset in range(0, len(data), 16)]


def aes_ecb_encrypt(data: BytesLike, key: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-ECB encryption (no padding; the length must be a multiple of 16)."""
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    _whole_blocks(data, 16, "AES-ECB")
    return b"".join(_encrypt_block(block, round_keys) for block in _polled(_blocks(data), should_cancel))


def aes_ecb_decrypt(data: BytesLike, key: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-ECB decryption (no unpadding; the length must be a multiple of 16)."""
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    _whole_blocks(data, 16, "AES-ECB")
    return b"".join(_decrypt_block(block, round_keys) for block in _polled(_blocks(data), should_cancel))


def aes_cbc_encrypt(data: BytesLike, key: BytesLike, iv: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-CBC encryption (no padding; the length must be a multiple of 16)."""
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    previous = _key(iv, "IV", (16,))
    _whole_blocks(data, 16, "AES-CBC")
    out = []
    for block in _polled(_blocks(data), should_cancel):
        previous = _encrypt_block(_xor(block, previous), round_keys)
        out.append(previous)
    return b"".join(out)


def aes_cbc_decrypt(data: BytesLike, key: BytesLike, iv: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-CBC decryption (no unpadding; the length must be a multiple of 16)."""
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    previous = _key(iv, "IV", (16,))
    _whole_blocks(data, 16, "AES-CBC")
    out = []
    for block in _polled(_blocks(data), should_cancel):
        out.append(_xor(_decrypt_block(block, round_keys), previous))
        previous = block
    return b"".join(out)


def aes_ctr(data: BytesLike, key: BytesLike, nonce: BytesLike = b"", counter: int = 0,
            counter_endian: str = "big", *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-CTR (encryption and decryption are the same operation).

    Counter block ``j`` is ``nonce || (counter + j)`` with the counter encoded
    in ``counter_endian`` byte order in the remaining ``16 - len(nonce)`` bytes
    and wrapping within them.  A 16-byte ``nonce`` is a complete initial
    counter block (read in ``counter_endian`` order): ``counter`` is added to
    it and all 128 bits are incremented.
    """
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    nonce = _key(nonce, "nonce", min_len=0, max_len=16)
    endian = _choice(counter_endian, "counter_endian", _ENDIANS)
    if len(nonce) == 16:
        prefix = b""
        width = 16
        start = (int.from_bytes(nonce, endian) + _int(counter, "counter", 0, (1 << 128) - 1)) % (1 << 128)  # type: ignore[arg-type]
    else:
        prefix = nonce
        width = 16 - len(nonce)
        start = _int(counter, "counter", 0, (1 << (8 * width)) - 1)
    modulus = 1 << (8 * width)
    stream = b"".join(
        _encrypt_block(prefix + ((start + index) % modulus).to_bytes(width, endian), round_keys)  # type: ignore[arg-type]
        for index in _polled(range((len(data) + 15) // 16), should_cancel)
    )
    return _xor(data, stream)


def _cfb(data: BytesLike, key: BytesLike, iv: BytesLike, segment: int, decrypt: bool,
         should_cancel: ShouldCancel) -> bytes:
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    register = _key(iv, "IV", (16,))
    segment = _int(segment, "segment", 8, 128)
    if segment not in (8, 128):
        raise CipherError(f"segment must be 8 or 128 bits, got {segment}")
    if segment == 128:
        out = []
        for offset in _polled(range(0, len(data), 16), should_cancel):
            chunk = data[offset:offset + 16]
            result = _xor(chunk, _encrypt_block(register, round_keys))
            out.append(result)
            register = chunk if decrypt else result
        return b"".join(out)
    result = bytearray(len(data))
    for index, value in _polled(enumerate(data), should_cancel):
        produced = value ^ _encrypt_block(register, round_keys)[0]
        result[index] = produced
        register = register[1:] + bytes((value if decrypt else produced,))
    return bytes(result)


def aes_cfb_encrypt(data: BytesLike, key: BytesLike, iv: BytesLike, segment: int = 128, *,
                    should_cancel: ShouldCancel = None) -> bytes:
    """AES-CFB encryption with 8-bit (CFB8) or 128-bit (CFB128) segments; any length."""
    return _cfb(data, key, iv, segment, False, should_cancel)


def aes_cfb_decrypt(data: BytesLike, key: BytesLike, iv: BytesLike, segment: int = 128, *,
                    should_cancel: ShouldCancel = None) -> bytes:
    """AES-CFB decryption with 8-bit (CFB8) or 128-bit (CFB128) segments; any length."""
    return _cfb(data, key, iv, segment, True, should_cancel)


def aes_ofb(data: BytesLike, key: BytesLike, iv: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """AES-OFB (encryption and decryption are the same operation); any length."""
    data = as_bytes(data)
    round_keys = aes_expand_key(key)
    block = _key(iv, "IV", (16,))
    stream = []
    for _ in _polled(range((len(data) + 15) // 16), should_cancel):
        block = _encrypt_block(block, round_keys)
        stream.append(block)
    return _xor(data, b"".join(stream))


# ---------------------------------------------------------------------------
# DES and Triple DES (FIPS 46-3, NIST SP 800-67)
# ---------------------------------------------------------------------------

# the tables of FIPS 46-3; bit positions count from 1 at the most significant bit
_DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_DES_FP = tuple(_DES_IP.index(position) + 1 for position in range(1, 65))  # IP^-1
_DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_DES_SBOXES = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)
_DES_KEY_SIZES = (8, 16, 24)


def _permute(value: int, table: Sequence[int], width: int) -> int:
    """The bits of the ``width``-bit ``value`` at the (1-based, MSB first) positions of ``table``."""
    out = 0
    for position in table:
        out = (out << 1) | ((value >> (width - position)) & 1)
    return out


def _byte_tables(table: Sequence[int]) -> Tuple[Tuple[int, ...], ...]:
    """Per input byte (most significant first) and value: its bits placed by the 64-bit permutation ``table``."""
    placed = [0] * 65
    for index, position in enumerate(table):
        placed[position] |= 1 << (63 - index)
    tables = []
    for byte in range(8):
        values = [0] * 256
        for value in range(1, 256):
            low = value & -value  # the lowest set bit: position 8 * byte + 8 - bit index
            values[value] = values[value ^ low] | placed[8 * byte + 8 - low.bit_length() + 1]
        tables.append(tuple(values))
    return tuple(tables)


def _sp_tables() -> Tuple[Tuple[int, ...], ...]:
    """S-box ``j`` followed by the permutation P, for every 6-bit input (row = outer bits, column = inner bits)."""
    tables = []
    for box, sbox in enumerate(_DES_SBOXES):
        values = []
        for six in range(64):
            row = ((six >> 4) & 2) | (six & 1)
            column = (six >> 1) & 0xF
            values.append(_permute(sbox[16 * row + column] << (28 - 4 * box), _DES_P, 32))
        tables.append(tuple(values))
    return tuple(tables)


_DES_IP_TABLES = _byte_tables(_DES_IP)
_DES_FP_TABLES = _byte_tables(_DES_FP)
_DES_SP = _sp_tables()


def _des_subkeys(key: bytes) -> Tuple[Tuple[int, ...], ...]:
    """The 16 round keys of an 8-byte DES key, each as eight 6-bit S-box inputs (parity bits are ignored)."""
    permuted = _permute(int.from_bytes(key, "big"), _DES_PC1, 64)
    c, d = permuted >> 28, permuted & 0xFFFFFFF
    subkeys = []
    for shift in _DES_SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0xFFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0xFFFFFFF
        subkey = _permute((c << 28) | d, _DES_PC2, 56)
        subkeys.append(tuple((subkey >> (42 - 6 * box)) & 0x3F for box in range(8)))
    return tuple(subkeys)


def _des_permute64(block: int, tables: Tuple[Tuple[int, ...], ...]) -> int:
    out = 0
    for byte in range(8):
        out |= tables[byte][(block >> (56 - 8 * byte)) & 0xFF]
    return out


def _des_block(block: int, subkeys: Sequence[Tuple[int, ...]]) -> int:
    """One DES encryption (or, with the round keys reversed, decryption) of a 64-bit block."""
    block = _des_permute64(block, _DES_IP_TABLES)
    left, right = block >> 32, block & MASK32
    sp = _DES_SP
    for k in subkeys:
        # E: chunk j is bits 4j .. 4j+5 of R with R0 = R32 and R33 = R1 (34 bits: R32, R1..R32, R1)
        x = ((right & 1) << 33) | (right << 1) | (right >> 31)
        f = (sp[0][((x >> 28) & 0x3F) ^ k[0]] | sp[1][((x >> 24) & 0x3F) ^ k[1]]
             | sp[2][((x >> 20) & 0x3F) ^ k[2]] | sp[3][((x >> 16) & 0x3F) ^ k[3]]
             | sp[4][((x >> 12) & 0x3F) ^ k[4]] | sp[5][((x >> 8) & 0x3F) ^ k[5]]
             | sp[6][((x >> 4) & 0x3F) ^ k[6]] | sp[7][(x & 0x3F) ^ k[7]])
        left, right = right, left ^ f
    return _des_permute64((right << 32) | left, _DES_FP_TABLES)


def _des_schedule(key: BytesLike) -> Tuple[Tuple[Tuple[Tuple[int, ...], ...], ...],
                                            Tuple[Tuple[Tuple[int, ...], ...], ...]]:
    """``(encrypt, decrypt)`` round-key lists: one DES for an 8-byte key, EDE Triple DES for 16 or 24 bytes.

    A 16-byte key is two-key Triple DES (K1, K2, K1); a 24-byte key is
    three-key Triple DES (K1, K2, K3) as in NIST SP 800-67.
    """
    key = _key(key, "DES key", _DES_KEY_SIZES)
    if len(key) == 8:
        forward = _des_subkeys(key)
        return (forward,), (tuple(reversed(forward)),)
    k1, k2 = _des_subkeys(key[:8]), _des_subkeys(key[8:16])
    k3 = _des_subkeys(key[16:24]) if len(key) == 24 else k1
    # encrypt with K1, decrypt with K2, encrypt with K3; decryption runs the inverse in reverse order
    encrypt = (k1, tuple(reversed(k2)), k3)
    decrypt = (tuple(reversed(k3)), k2, tuple(reversed(k1)))
    return encrypt, decrypt


def _des_run(block: int, stages: Sequence[Sequence[Tuple[int, ...]]]) -> int:
    for subkeys in stages:
        block = _des_block(block, subkeys)
    return block


def _des_ecb(data: BytesLike, key: BytesLike, decrypt: bool, should_cancel: ShouldCancel) -> bytes:
    data = as_bytes(data)
    stages = _des_schedule(key)[1 if decrypt else 0]
    _whole_blocks(data, 8, "DES-ECB")
    return b"".join(_des_run(int.from_bytes(data[offset:offset + 8], "big"), stages).to_bytes(8, "big")
                    for offset in _polled(range(0, len(data), 8), should_cancel))


def des_ecb_encrypt(data: BytesLike, key: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """DES / Triple DES ECB encryption (8, 16 or 24-byte key; no padding, whole 8-byte blocks)."""
    return _des_ecb(data, key, False, should_cancel)


def des_ecb_decrypt(data: BytesLike, key: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """DES / Triple DES ECB decryption (8, 16 or 24-byte key; no unpadding, whole 8-byte blocks)."""
    return _des_ecb(data, key, True, should_cancel)


def des_cbc_encrypt(data: BytesLike, key: BytesLike, iv: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """DES / Triple DES CBC encryption (8, 16 or 24-byte key, 8-byte IV; no padding)."""
    data = as_bytes(data)
    stages = _des_schedule(key)[0]
    previous = int.from_bytes(_key(iv, "IV", (8,)), "big")
    _whole_blocks(data, 8, "DES-CBC")
    out = []
    for offset in _polled(range(0, len(data), 8), should_cancel):
        previous = _des_run(int.from_bytes(data[offset:offset + 8], "big") ^ previous, stages)
        out.append(previous.to_bytes(8, "big"))
    return b"".join(out)


def des_cbc_decrypt(data: BytesLike, key: BytesLike, iv: BytesLike, *, should_cancel: ShouldCancel = None) -> bytes:
    """DES / Triple DES CBC decryption (8, 16 or 24-byte key, 8-byte IV; no unpadding)."""
    data = as_bytes(data)
    stages = _des_schedule(key)[1]
    previous = int.from_bytes(_key(iv, "IV", (8,)), "big")
    _whole_blocks(data, 8, "DES-CBC")
    out = []
    for offset in _polled(range(0, len(data), 8), should_cancel):
        block = int.from_bytes(data[offset:offset + 8], "big")
        out.append((_des_run(block, stages) ^ previous).to_bytes(8, "big"))
        previous = block
    return b"".join(out)


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439)
# ---------------------------------------------------------------------------

_CHACHA_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"
_TAU_CONSTANTS = (0x61707865, 0x3120646E, 0x79622D36, 0x6B206574)  # "expand 16-byte k"


def _rotl32(value: int, count: int) -> int:
    return ((value << count) & MASK32) | (value >> (32 - count))


def _quarter_round(state: List[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _chacha_rounds(state: List[int], rounds: int) -> None:
    """``rounds`` single rounds: column rounds at even, diagonal rounds at odd positions."""
    for index in range(rounds):
        if index % 2 == 0:
            _quarter_round(state, 0, 4, 8, 12)
            _quarter_round(state, 1, 5, 9, 13)
            _quarter_round(state, 2, 6, 10, 14)
            _quarter_round(state, 3, 7, 11, 15)
        else:
            _quarter_round(state, 0, 5, 10, 15)
            _quarter_round(state, 1, 6, 11, 12)
            _quarter_round(state, 2, 7, 8, 13)
            _quarter_round(state, 3, 4, 9, 14)


def _words(data: bytes) -> Tuple[int, ...]:
    return tuple(int.from_bytes(data[4 * i:4 * i + 4], "little") for i in range(len(data) // 4))


def _key_bytes(words: Tuple[int, ...]) -> bytes:
    return b"".join(word.to_bytes(4, "little") for word in words)


def _stream_key(key: BytesLike, what: str, sizes: Sequence[int]) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    key = _key(key, f"{what} key", sizes)
    if len(key) == 16:
        return _TAU_CONSTANTS, _words(key + key)
    return _CHACHA_CONSTANTS, _words(key)


def _chacha_params(key: BytesLike, nonce: BytesLike, counter: int,
                   rounds: int) -> Tuple[Tuple[int, ...], Tuple[int, ...], bytes, int, int, int]:
    nonce = _key(nonce, "ChaCha20 nonce", (12, 8, 24))
    constants, key_words = _stream_key(key, "ChaCha20", (32, 16) if len(nonce) == 8 else (32,))
    rounds = _int(rounds, "rounds", 1, MAX_STREAM_ROUNDS)
    counter_bits = 32 if len(nonce) == 12 else 64
    counter = _int(counter, "counter", 0, (1 << counter_bits) - 1)
    if len(nonce) == 24:
        key_words = _words(hchacha20(_key_bytes(key_words), nonce[:16], rounds))
        nonce = nonce[16:]
    return constants, key_words, nonce, counter, counter_bits, rounds


def _chacha_block(constants: Tuple[int, ...], key_words: Tuple[int, ...], nonce: bytes, counter: int,
                  rounds: int = 20) -> bytes:
    if len(nonce) == 12:
        tail = (counter,) + _words(nonce)
    else:
        tail = (counter & MASK32, counter >> 32) + _words(nonce)
    initial = constants + key_words + tail
    state = list(initial)
    _chacha_rounds(state, rounds)
    return b"".join(((word + init) & MASK32).to_bytes(4, "little") for word, init in zip(state, initial))


def chacha20_block(key: BytesLike, counter: int, nonce: BytesLike, rounds: int = 20) -> bytes:
    """One 64-byte ChaCha keystream block (RFC 8439 section 2.3; ``rounds`` 8 and 12 give ChaCha8/ChaCha12)."""
    constants, key_words, nonce, counter, _, rounds = _chacha_params(key, nonce, counter, rounds)
    return _chacha_block(constants, key_words, nonce, counter, rounds)


def hchacha20(key: BytesLike, nonce: BytesLike, rounds: int = 20) -> bytes:
    """HChaCha20 (draft-irtf-cfrg-xchacha section 2.2): a 32-byte subkey from a 32-byte key and 16-byte nonce."""
    key = _key(key, "HChaCha20 key", (32,))
    nonce = _key(nonce, "HChaCha20 nonce", (16,))
    rounds = _int(rounds, "rounds", 1, MAX_STREAM_ROUNDS)
    state = list(_CHACHA_CONSTANTS + _words(key) + _words(nonce))
    _chacha_rounds(state, rounds)
    return _key_bytes(tuple(state[:4] + state[12:]))


def chacha20(data: BytesLike, key: BytesLike, nonce: BytesLike, counter: int = 0, rounds: int = 20, *,
             should_cancel: ShouldCancel = None) -> bytes:
    """ChaCha20 encryption/decryption (and the reduced-round variants).

    A 12-byte nonce uses the RFC 8439 layout with a 32-bit block counter; an
    8-byte nonce the original layout with a 64-bit counter (and also allows a
    16-byte key); a 24-byte nonce is XChaCha20 (HChaCha20 subkey from the
    first 16 nonce bytes, then the original layout with the last 8).
    ``rounds`` counts single rounds (20 for ChaCha20; 8 and 12 for
    ChaCha8/ChaCha12).  Data that would run the block counter past its maximum
    raises :class:`CipherError`.
    """
    data = as_bytes(data)
    constants, key_words, nonce, counter, counter_bits, rounds = _chacha_params(key, nonce, counter, rounds)
    blocks = (len(data) + 63) // 64
    if blocks and counter + blocks - 1 >= 1 << counter_bits:
        raise CipherError(f"ChaCha20 block counter would overflow {counter_bits} bits")
    stream = b"".join(_chacha_block(constants, key_words, nonce, counter + index, rounds)
                      for index in _polled(range(blocks), should_cancel))
    return _xor(data, stream)


# ---------------------------------------------------------------------------
# Salsa20 / XSalsa20
# ---------------------------------------------------------------------------

def _salsa_quarter(x: List[int], a: int, b: int, c: int, d: int) -> None:
    x[b] ^= _rotl32((x[a] + x[d]) & MASK32, 7)
    x[c] ^= _rotl32((x[b] + x[a]) & MASK32, 9)
    x[d] ^= _rotl32((x[c] + x[b]) & MASK32, 13)
    x[a] ^= _rotl32((x[d] + x[c]) & MASK32, 18)


def _salsa_rounds(x: List[int], rounds: int) -> None:
    """``rounds`` single rounds: column rounds at even, row rounds at odd positions."""
    for index in range(rounds):
        if index % 2 == 0:
            _salsa_quarter(x, 0, 4, 8, 12)
            _salsa_quarter(x, 5, 9, 13, 1)
            _salsa_quarter(x, 10, 14, 2, 6)
            _salsa_quarter(x, 15, 3, 7, 11)
        else:
            _salsa_quarter(x, 0, 1, 2, 3)
            _salsa_quarter(x, 5, 6, 7, 4)
            _salsa_quarter(x, 10, 11, 8, 9)
            _salsa_quarter(x, 15, 12, 13, 14)


def _salsa_state(constants: Tuple[int, ...], key_words: Tuple[int, ...], middle: Tuple[int, ...]) -> List[int]:
    return [constants[0], *key_words[:4], constants[1], *middle, constants[2], *key_words[4:], constants[3]]


def _salsa_params(key: BytesLike, nonce: BytesLike, counter: int,
                  rounds: int) -> Tuple[Tuple[int, ...], Tuple[int, ...], bytes, int, int]:
    nonce = _key(nonce, "Salsa20 nonce", (8, 24))
    constants, key_words = _stream_key(key, "Salsa20", (32,) if len(nonce) == 24 else (32, 16))
    rounds = _int(rounds, "rounds", 1, MAX_STREAM_ROUNDS)
    counter = _int(counter, "counter", 0, (1 << 64) - 1)
    if len(nonce) == 24:
        key_words = _words(hsalsa20(_key_bytes(key_words), nonce[:16], rounds))
        nonce = nonce[16:]
    return constants, key_words, nonce, counter, rounds


def _salsa_block(constants: Tuple[int, ...], key_words: Tuple[int, ...], nonce: bytes, counter: int,
                 rounds: int) -> bytes:
    initial = _salsa_state(constants, key_words, _words(nonce) + (counter & MASK32, counter >> 32))
    state = list(initial)
    _salsa_rounds(state, rounds)
    return b"".join(((word + init) & MASK32).to_bytes(4, "little") for word, init in zip(state, initial))


def salsa20_block(key: BytesLike, counter: int, nonce: BytesLike, rounds: int = 20) -> bytes:
    """One 64-byte Salsa20 keystream block (16- or 32-byte key, 8-byte nonce, 64-bit block counter)."""
    constants, key_words, nonce, counter, rounds = _salsa_params(key, nonce, counter, rounds)
    return _salsa_block(constants, key_words, nonce, counter, rounds)


def hsalsa20(key: BytesLike, nonce: BytesLike, rounds: int = 20) -> bytes:
    """HSalsa20: a 32-byte subkey from a 32-byte key and a 16-byte nonce (as used by XSalsa20)."""
    key = _key(key, "HSalsa20 key", (32,))
    nonce = _key(nonce, "HSalsa20 nonce", (16,))
    rounds = _int(rounds, "rounds", 1, MAX_STREAM_ROUNDS)
    state = _salsa_state(_CHACHA_CONSTANTS, _words(key), _words(nonce))
    _salsa_rounds(state, rounds)
    return _key_bytes(tuple(state[index] for index in (0, 5, 10, 15, 6, 7, 8, 9)))


def salsa20(data: BytesLike, key: BytesLike, nonce: BytesLike, counter: int = 0, rounds: int = 20, *,
            should_cancel: ShouldCancel = None) -> bytes:
    """Salsa20 (8-byte nonce, 16- or 32-byte key) or XSalsa20 (24-byte nonce, 32-byte key) encryption/decryption.

    ``rounds`` counts single rounds (20 for Salsa20/20; 8 and 12 for the
    reduced variants).  The block counter is 64 bits.
    """
    data = as_bytes(data)
    constants, key_words, nonce, counter, rounds = _salsa_params(key, nonce, counter, rounds)
    blocks = (len(data) + 63) // 64
    if blocks and counter + blocks - 1 >= 1 << 64:
        raise CipherError("Salsa20 block counter would overflow 64 bits")
    stream = b"".join(_salsa_block(constants, key_words, nonce, counter + index, rounds)
                      for index in _polled(range(blocks), should_cancel))
    return _xor(data, stream)


# ---------------------------------------------------------------------------
# TEA / XTEA / XXTEA
# ---------------------------------------------------------------------------

_TEA_MODES = ("ecb", "cbc")
_TAILS = ("error", "plain")
_ZERO_IV = bytes(8)

Block = Tuple[int, int]
BlockFunction = Callable[[int, int, Tuple[int, int, int, int], int, int], Block]


def _tea_encrypt_block(v0: int, v1: int, keys: Tuple[int, int, int, int], rounds: int, delta: int) -> Block:
    k0, k1, k2, k3 = keys
    total = 0
    for _ in range(rounds):
        total = (total + delta) & MASK32
        v0 = (v0 + ((((v1 << 4) + k0) ^ (v1 + total) ^ ((v1 >> 5) + k1)) & MASK32)) & MASK32
        v1 = (v1 + ((((v0 << 4) + k2) ^ (v0 + total) ^ ((v0 >> 5) + k3)) & MASK32)) & MASK32
    return v0, v1


def _tea_decrypt_block(v0: int, v1: int, keys: Tuple[int, int, int, int], rounds: int, delta: int) -> Block:
    k0, k1, k2, k3 = keys
    total = (delta * rounds) & MASK32
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + total) ^ ((v0 >> 5) + k3)) & MASK32)) & MASK32
        v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + total) ^ ((v1 >> 5) + k1)) & MASK32)) & MASK32
        total = (total - delta) & MASK32
    return v0, v1


def _xtea_encrypt_block(v0: int, v1: int, keys: Tuple[int, int, int, int], rounds: int, delta: int) -> Block:
    total = 0
    for _ in range(rounds):
        v0 = (v0 + (((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + keys[total & 3])) & MASK32)) & MASK32
        total = (total + delta) & MASK32
        v1 = (v1 + (((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + keys[(total >> 11) & 3])) & MASK32)) & MASK32
    return v0, v1


def _xtea_decrypt_block(v0: int, v1: int, keys: Tuple[int, int, int, int], rounds: int, delta: int) -> Block:
    total = (delta * rounds) & MASK32
    for _ in range(rounds):
        v1 = (v1 - (((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + keys[(total >> 11) & 3])) & MASK32)) & MASK32
        total = (total - delta) & MASK32
        v0 = (v0 - (((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + keys[total & 3])) & MASK32)) & MASK32
    return v0, v1


def _tea_run(data: BytesLike, key: BytesLike, rounds: int, delta: int, endian: str, mode: str, iv: BytesLike,
             tail: str, what: str, block: BlockFunction, decrypt: bool, should_cancel: ShouldCancel = None) -> bytes:
    data = as_bytes(data)
    key = _key(key, f"{what} key", (16,))
    rounds = _int(rounds, "rounds", 1, MAX_ROUNDS)
    delta = _int(delta, "delta", 0, MASK32)
    endian = _choice(endian, "endian", _ENDIANS)
    mode = _choice(mode, "mode", _TEA_MODES)
    previous = _key(iv, "IV", (8,))
    tail = _choice(tail, "tail", _TAILS)
    whole = len(data) - len(data) % 8
    if tail == "error":
        _whole_blocks(data, 8, what)
    keys = tuple(int.from_bytes(key[4 * i:4 * i + 4], endian) for i in range(4))  # type: ignore[arg-type]
    out = []
    for offset in _polled(range(0, whole, 8), should_cancel):
        chunk = data[offset:offset + 8]
        source = _xor(chunk, previous) if mode == "cbc" and not decrypt else chunk
        v0, v1 = block(int.from_bytes(source[:4], endian), int.from_bytes(source[4:], endian),  # type: ignore[arg-type]
                       keys, rounds, delta)  # type: ignore[arg-type]
        result = v0.to_bytes(4, endian) + v1.to_bytes(4, endian)  # type: ignore[arg-type]
        if mode == "cbc":
            if decrypt:
                result = _xor(result, previous)
                previous = chunk
            else:
                previous = result
        out.append(result)
    return b"".join(out) + data[whole:]


def tea_encrypt(data: BytesLike, key: BytesLike, rounds: int = DEFAULT_ROUNDS, *, delta: int = TEA_DELTA,
                endian: str = "big", mode: str = "ecb", iv: BytesLike = _ZERO_IV, tail: str = "error",
                should_cancel: ShouldCancel = None) -> bytes:
    """TEA encryption; ``rounds`` counts cycles (32 in the reference).

    ``mode`` is ``ecb`` or ``cbc`` (with the 8-byte ``iv``).  Data must be
    whole 8-byte blocks unless ``tail="plain"``, which leaves the last
    ``len % 8`` bytes unchanged.
    """
    return _tea_run(data, key, rounds, delta, endian, mode, iv, tail, "TEA", _tea_encrypt_block, False,
                    should_cancel)


def tea_decrypt(data: BytesLike, key: BytesLike, rounds: int = DEFAULT_ROUNDS, *, delta: int = TEA_DELTA,
                endian: str = "big", mode: str = "ecb", iv: BytesLike = _ZERO_IV, tail: str = "error",
                should_cancel: ShouldCancel = None) -> bytes:
    """TEA decryption (parameters as :func:`tea_encrypt`)."""
    return _tea_run(data, key, rounds, delta, endian, mode, iv, tail, "TEA", _tea_decrypt_block, True,
                    should_cancel)


def xtea_encrypt(data: BytesLike, key: BytesLike, rounds: int = DEFAULT_ROUNDS, *, delta: int = TEA_DELTA,
                 endian: str = "big", mode: str = "ecb", iv: BytesLike = _ZERO_IV, tail: str = "error",
                 should_cancel: ShouldCancel = None) -> bytes:
    """XTEA encryption; ``rounds`` counts cycles (32 recommended); other parameters as :func:`tea_encrypt`."""
    return _tea_run(data, key, rounds, delta, endian, mode, iv, tail, "XTEA", _xtea_encrypt_block, False,
                    should_cancel)


def xtea_decrypt(data: BytesLike, key: BytesLike, rounds: int = DEFAULT_ROUNDS, *, delta: int = TEA_DELTA,
                 endian: str = "big", mode: str = "ecb", iv: BytesLike = _ZERO_IV, tail: str = "error",
                 should_cancel: ShouldCancel = None) -> bytes:
    """XTEA decryption (parameters as :func:`tea_encrypt`)."""
    return _tea_run(data, key, rounds, delta, endian, mode, iv, tail, "XTEA", _xtea_decrypt_block, True,
                    should_cancel)


def _xxtea_params(data: BytesLike, key: BytesLike, rounds: int, delta: int,
                  endian: str) -> Tuple[bytes, List[int], Tuple[int, ...], int, int, str]:
    data = as_bytes(data)
    key = _key(key, "XXTEA key", (16,))
    rounds = _int(rounds, "rounds", 0, MAX_ROUNDS)
    delta = _int(delta, "delta", 0, MASK32)
    endian = _choice(endian, "endian", _ENDIANS)
    if data and (len(data) % 4 or len(data) < 8):
        raise CipherError(f"XXTEA needs a multiple of 4 bytes and at least 8, got {len(data)}")
    words = [int.from_bytes(data[i:i + 4], endian) for i in range(0, len(data), 4)]  # type: ignore[arg-type]
    keys = tuple(int.from_bytes(key[4 * i:4 * i + 4], endian) for i in range(4))  # type: ignore[arg-type]
    if not rounds and words:
        rounds = 6 + 52 // len(words)
    return data, words, keys, rounds, delta, endian


def _xxtea_mx(total: int, y: int, z: int, p: int, e: int, keys: Tuple[int, ...]) -> int:
    return (((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & MASK32)
            ^ (((total ^ y) + (keys[(p & 3) ^ e] ^ z)) & MASK32))


def xxtea_encrypt(data: BytesLike, key: BytesLike, rounds: int = 0, *, delta: int = TEA_DELTA,
                  endian: str = "little", should_cancel: ShouldCancel = None) -> bytes:
    """XXTEA (Corrected Block TEA) encryption of the whole data as one block of 32-bit words.

    The data must be a multiple of 4 bytes, at least 8; ``rounds=0`` means the
    reference count ``6 + 52 // words``.  Words are little-endian by default,
    as in the common C implementations.
    """
    data, v, keys, rounds, delta, endian = _xxtea_params(data, key, rounds, delta, endian)
    if not v:
        return b""
    n = len(v)
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + delta) & MASK32
        e = (total >> 2) & 3
        for p in _polled(range(n), should_cancel, _POLL_EVERY_CHEAP):
            y = v[(p + 1) % n]
            v[p] = (v[p] + _xxtea_mx(total, y, z, p, e, keys)) & MASK32
            z = v[p]
    return b"".join(word.to_bytes(4, endian) for word in v)  # type: ignore[arg-type]


def xxtea_decrypt(data: BytesLike, key: BytesLike, rounds: int = 0, *, delta: int = TEA_DELTA,
                  endian: str = "little", should_cancel: ShouldCancel = None) -> bytes:
    """XXTEA (Corrected Block TEA) decryption (parameters as :func:`xxtea_encrypt`)."""
    data, v, keys, rounds, delta, endian = _xxtea_params(data, key, rounds, delta, endian)
    if not v:
        return b""
    n = len(v)
    total = (rounds * delta) & MASK32
    y = v[0]
    for _ in range(rounds):
        e = (total >> 2) & 3
        for p in _polled(range(n - 1, -1, -1), should_cancel, _POLL_EVERY_CHEAP):
            z = v[p - 1] if p else v[n - 1]
            v[p] = (v[p] - _xxtea_mx(total, y, z, p, e, keys)) & MASK32
            y = v[p]
        total = (total - delta) & MASK32
    return b"".join(word.to_bytes(4, endian) for word in v)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Base64 / Base32 / hex
# ---------------------------------------------------------------------------

def _alphabet(alphabet: object, size: int, kind: str) -> bytes:
    if not isinstance(alphabet, str):
        raise CipherError(f"{kind} alphabet must be a string")
    if len(alphabet) != size:
        raise CipherError(f"{kind} alphabet must have {size} characters, got {len(alphabet)}")
    if any(not "!" <= char <= "~" for char in alphabet):
        raise CipherError(f"{kind} alphabet may only use printable ASCII characters other than space")
    if len(set(alphabet)) != size:
        raise CipherError(f"{kind} alphabet repeats a character")
    return alphabet.encode("ascii")


def _pad(pad: object, alphabet: bytes, kind: str) -> bytes:
    if not isinstance(pad, str) or len(pad) > 1:
        raise CipherError(f"{kind} padding must be one character or empty")
    if pad and (not "!" <= pad <= "~" or pad.encode("ascii") in alphabet):
        raise CipherError(f"{kind} padding must be printable ASCII and not part of the alphabet")
    return pad.encode("ascii")


def _text(data: object, kind: str) -> bytes:
    if isinstance(data, str):
        try:
            return data.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ParseError(f"{kind} text has a non-ASCII character at offset {exc.start}") from None
    return as_bytes(data)


def _clean(data: object, alphabet: bytes, pad: bytes, kind: str) -> Tuple[bytes, int]:
    """Drop trailing NULs and ASCII whitespace, split off trailing padding, validate characters."""
    raw = _text(data, kind)
    text = raw.rstrip(b"\x00").translate(None, _WHITESPACE)
    pad_count = 0
    if pad:
        body = text.rstrip(pad)
        pad_count = len(text) - len(body)
        text = body
    leftover = text.translate(None, alphabet)
    if leftover:
        bad = leftover[:1]
        raise ParseError(f"invalid {kind} character {_show(bad[0])} at offset {raw.index(bad)}")
    return text, pad_count


def _show(value: int) -> str:
    return repr(chr(value)) if 0x20 <= value < 0x7F else f"0x{value:02x}"


def base64_encode(data: BytesLike, alphabet: str = STD_BASE64, *, pad: str = "=") -> bytes:
    """Base64 encoding with a replaceable alphabet; ``pad=""`` omits padding."""
    raw = as_bytes(data)
    letters = _alphabet(alphabet, 64, "base64")
    pad_bytes = _pad(pad, letters, "base64")
    std = binascii.b2a_base64(raw, newline=False)
    if not pad_bytes:
        std = std.rstrip(b"=")
    return std.translate(bytes.maketrans(_STD64_BYTES + b"=", letters + (pad_bytes or b"=")))


def base64_decode(data: Union[BytesLike, str], alphabet: str = STD_BASE64, *, pad: str = "=") -> bytes:
    """Base64 decoding with a replaceable alphabet.

    ASCII whitespace and trailing NUL bytes are ignored and padding is
    optional, but when present it must be complete.  Any other character
    outside the alphabet raises :class:`ParseError`.
    """
    letters = _alphabet(alphabet, 64, "base64")
    pad_bytes = _pad(pad, letters, "base64")
    text, pad_count = _clean(data, letters, pad_bytes, "base64")
    remainder = len(text) % 4
    if remainder == 1:
        raise ParseError("base64 text is truncated: its length leaves a single dangling character")
    if pad_count and ((len(text) + pad_count) % 4 or pad_count > 2):
        raise ParseError(f"base64 padding is wrong: {pad_count} padding character(s) after {len(text)} characters")
    if not text:
        return b""
    std = text.translate(bytes.maketrans(letters, _STD64_BYTES))
    try:
        return binascii.a2b_base64(std + b"=" * (-len(std) % 4))
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - input is fully validated above
        raise ParseError(f"invalid base64 text: {exc}") from None


_B32_PADDING = MappingProxyType({0: 0, 2: 6, 4: 4, 5: 3, 7: 1})


def base32_encode(data: BytesLike, alphabet: str = STD_BASE32, *, pad: str = "=") -> bytes:
    """Base32 encoding with a replaceable alphabet; ``pad=""`` omits padding."""
    raw = as_bytes(data)
    letters = _alphabet(alphabet, 32, "base32")
    pad_bytes = _pad(pad, letters, "base32")
    std = base64.b32encode(raw)
    if not pad_bytes:
        std = std.rstrip(b"=")
    return std.translate(bytes.maketrans(_STD32_BYTES + b"=", letters + (pad_bytes or b"=")))


def base32_decode(data: Union[BytesLike, str], alphabet: str = STD_BASE32, *, pad: str = "=") -> bytes:
    """Base32 decoding with a replaceable alphabet (same input rules as :func:`base64_decode`)."""
    letters = _alphabet(alphabet, 32, "base32")
    pad_bytes = _pad(pad, letters, "base32")
    text, pad_count = _clean(data, letters, pad_bytes, "base32")
    remainder = len(text) % 8
    if remainder not in _B32_PADDING:
        raise ParseError(f"base32 text is truncated: {len(text)} characters cannot encode whole bytes")
    if pad_count and pad_count != _B32_PADDING[remainder]:
        raise ParseError(f"base32 padding is wrong: {pad_count} padding character(s) after {len(text)} characters")
    if not text:
        return b""
    std = text.translate(bytes.maketrans(letters, _STD32_BYTES)) + b"=" * _B32_PADDING[remainder]
    try:
        return base64.b32decode(std)
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - input is fully validated above
        raise ParseError(f"invalid base32 text: {exc}") from None


def hex_encode(data: BytesLike) -> bytes:
    """Lower-case hexadecimal text of ``data``."""
    return as_bytes(data).hex().encode("ascii")


def hex_decode(data: Union[BytesLike, str]) -> bytes:
    """Decode hexadecimal text; whitespace and trailing NUL bytes are ignored."""
    raw = _text(data, "hex")
    text = raw.rstrip(b"\x00").translate(None, _WHITESPACE)
    leftover = text.translate(None, _HEX_DIGITS)
    if leftover:
        bad = leftover[:1]
        raise ParseError(f"invalid hex character {_show(bad[0])} at offset {raw.index(bad)}")
    if len(text) % 2:
        raise ParseError(f"hex text has an odd number of digits ({len(text)})")
    return bytes.fromhex(text.decode("ascii"))


# ---------------------------------------------------------------------------
# padding
# ---------------------------------------------------------------------------

def pkcs7_pad(data: BytesLike, block_size: int = 16) -> bytes:
    """Append PKCS#7 padding for ``block_size`` (1..255)."""
    data = as_bytes(data)
    block_size = _int(block_size, "block_size", 1, 255)
    count = block_size - len(data) % block_size
    return data + bytes((count,)) * count


def pkcs7_unpad(data: BytesLike, block_size: int = 16) -> bytes:
    """Remove and verify PKCS#7 padding; malformed padding raises :class:`CipherError`."""
    data = as_bytes(data)
    block_size = _int(block_size, "block_size", 1, 255)
    if not data or len(data) % block_size:
        raise CipherError(f"PKCS#7 data must be a non-empty multiple of {block_size} bytes, got {len(data)}")
    count = data[-1]
    if not 1 <= count <= block_size or data[-count:] != bytes((count,)) * count:
        raise CipherError("invalid PKCS#7 padding")
    return data[:-count]
