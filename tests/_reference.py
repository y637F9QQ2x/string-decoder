"""Plain, independent implementations of a few primitives, written for the tests only.

They follow the public algorithm descriptions as literally as possible (ChaCha
and Salsa20 as described by D. J. Bernstein, TEA as published by D. Wheeler
and R. Needham), share no code with ``string_decoder.core`` and are slow on
purpose.  Where a reference package covers a primitive, the tests check these
functions against ``tests/data/vectors.json`` first; they are then used for the
variants no package offers: reduced-round ChaCha and Salsa20, ChaCha with a
16-byte key, and TEA.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

MASK = 0xFFFFFFFF


def _rotl(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & MASK


def _le_words(data: bytes) -> List[int]:
    return [int.from_bytes(data[offset:offset + 4], "little") for offset in range(0, len(data), 4)]


def _serialise(words: Sequence[int]) -> bytes:
    return b"".join((word & MASK).to_bytes(4, "little") for word in words)


def chacha_block(key: bytes, nonce: bytes, counter: int, rounds: int = 20) -> bytes:
    """One ChaCha block: 32- or 16-byte key, 12-byte nonce (32-bit counter) or 8-byte nonce (64-bit counter)."""
    sigma = b"expand 32-byte k" if len(key) == 32 else b"expand 16-byte k"
    key_part = key if len(key) == 32 else key + key
    counter_words = [counter] if len(nonce) == 12 else [counter & MASK, counter >> 32]
    initial = _le_words(sigma) + _le_words(key_part) + counter_words + _le_words(nonce)
    x = list(initial)

    def quarter(a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & MASK
        x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & MASK
        x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & MASK
        x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & MASK
        x[b] = _rotl(x[b] ^ x[c], 7)

    def column_round() -> None:
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            quarter(a, b, c, d)

    def diagonal_round() -> None:
        for a, b, c, d in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(a, b, c, d)

    for _ in range(rounds // 2):
        column_round()
        diagonal_round()
    if rounds % 2:
        column_round()
    return _serialise([a + b for a, b in zip(x, initial)])


def salsa_block(key: bytes, nonce: bytes, counter: int, rounds: int = 20) -> bytes:
    """One Salsa20 block: 32- or 16-byte key, 8-byte nonce, 64-bit block counter."""
    sigma = _le_words(b"expand 32-byte k" if len(key) == 32 else b"expand 16-byte k")
    k = _le_words(key if len(key) == 32 else key + key)
    n = _le_words(nonce)
    initial = [sigma[0], k[0], k[1], k[2], k[3], sigma[1], n[0], n[1], counter & MASK, counter >> 32,
               sigma[2], k[4], k[5], k[6], k[7], sigma[3]]
    x = list(initial)

    def quarter(a: int, b: int, c: int, d: int) -> None:
        x[b] ^= _rotl((x[a] + x[d]) & MASK, 7)
        x[c] ^= _rotl((x[b] + x[a]) & MASK, 9)
        x[d] ^= _rotl((x[c] + x[b]) & MASK, 13)
        x[a] ^= _rotl((x[d] + x[c]) & MASK, 18)

    def column_round() -> None:
        for a, b, c, d in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11)):
            quarter(a, b, c, d)

    def row_round() -> None:
        for a, b, c, d in ((0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
            quarter(a, b, c, d)

    for _ in range(rounds // 2):
        column_round()
        row_round()
    if rounds % 2:
        column_round()
    return _serialise([a + b for a, b in zip(x, initial)])


def keystream(block, key: bytes, nonce: bytes, counter: int, size: int, rounds: int = 20) -> bytes:
    """``size`` keystream bytes of ``block`` (``chacha_block`` or ``salsa_block``) from block ``counter`` on."""
    out = b""
    while len(out) < size:
        out += block(key, nonce, counter, rounds)
        counter += 1
    return out[:size]


def tea_block(v0: int, v1: int, key: Tuple[int, int, int, int], decrypt: bool, cycles: int = 32,
              delta: int = 0x9E3779B9) -> Tuple[int, int]:
    """One TEA block as Wheeler and Needham published it (``cycles`` Feistel cycles of two rounds each)."""
    k0, k1, k2, k3 = key
    if not decrypt:
        total = 0
        for _ in range(cycles):
            total = (total + delta) & MASK
            v0 = (v0 + ((((v1 << 4) + k0) & MASK) ^ ((v1 + total) & MASK) ^ (((v1 >> 5) + k1) & MASK))) & MASK
            v1 = (v1 + ((((v0 << 4) + k2) & MASK) ^ ((v0 + total) & MASK) ^ (((v0 >> 5) + k3) & MASK))) & MASK
        return v0, v1
    total = (delta * cycles) & MASK
    for _ in range(cycles):
        v1 = (v1 - ((((v0 << 4) + k2) & MASK) ^ ((v0 + total) & MASK) ^ (((v0 >> 5) + k3) & MASK))) & MASK
        v0 = (v0 - ((((v1 << 4) + k0) & MASK) ^ ((v1 + total) & MASK) ^ (((v1 >> 5) + k1) & MASK))) & MASK
        total = (total - delta) & MASK
    return v0, v1


def tea(data: bytes, key: bytes, *, decrypt: bool = False, endian: str = "big", cbc_iv: bytes = b"",
        cycles: int = 32, delta: int = 0x9E3779B9) -> bytes:
    """TEA over whole 8-byte blocks, in ECB mode or (with ``cbc_iv``) CBC mode."""
    words = tuple(int.from_bytes(key[offset:offset + 4], endian) for offset in range(0, 16, 4))
    previous = cbc_iv
    out = b""
    for offset in range(0, len(data), 8):
        block = data[offset:offset + 8]
        source = block
        if cbc_iv and not decrypt:
            source = bytes(a ^ b for a, b in zip(block, previous))
        v0, v1 = tea_block(int.from_bytes(source[:4], endian), int.from_bytes(source[4:], endian), words, decrypt,
                           cycles, delta)
        result = v0.to_bytes(4, endian) + v1.to_bytes(4, endian)
        if cbc_iv and decrypt:
            result = bytes(a ^ b for a, b in zip(result, previous))
            previous = block
        elif cbc_iv:
            previous = result
        out += result
    return out
