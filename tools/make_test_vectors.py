"""Generate ``tests/data/vectors.json``: known answers from independent implementations.

The tests compare String Decoder's own cipher and encoding code with answers
computed here by other, widely used implementations, from inputs chosen for
this repository (counting byte patterns, keys derived from short labels with
SHA-256, and a pangram).  No test vector is copied from a standard, a paper or
another project's test suite; the output is machine-generated data.

Run it from the repository root, with the reference packages installed only
for this run (they are never needed by the plugin or by its tests)::

    uv run --no-project --with pycryptodome --with pynacl --with xtea --with xxtea \\
        --with pyzmq --with base58 -- python tools/make_test_vectors.py

Reference implementations used (all permissively licensed; none of their code
is copied into this repository):

* PyCryptodome (BSD-2-Clause / Unlicense): ARC4, AES (CTR, CFB, OFB),
  ChaCha20, XChaCha20, HChaCha20, Salsa20;
* PyNaCl / libsodium (Apache-2.0 / ISC): ``crypto_secretbox`` for XSalsa20;
* xtea (public domain): XTEA in ECB and CBC mode;
* xxtea (BSD-2-Clause): XXTEA without padding;
* pyzmq (BSD-3-Clause): Z85;
* base58 (MIT): Base58 with the Bitcoin and Ripple alphabets;
* on Windows only: ``CryptDeriveKey`` (CryptoAPI) and ``RtlCompressBuffer``
  (LZNT1), called through ``ctypes``.  On other systems the Windows section of
  an existing ``vectors.json`` is kept as it is.

The script is a development tool: the plugin never imports it.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import sys
from typing import Any, Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "tests", "data", "vectors.json")

#: The plaintext most vectors encrypt: a pangram, padded past one 64-byte block.
TEXT = b"The quick brown fox jumps over the lazy dog, 64+ bytes of text....!"
RC4_OFFSETS = (0, 16, 1000, 1024, 4000, 4096)


def key_from(label: str, size: int) -> bytes:
    """A key of ``size`` bytes derived from ``label`` (SHA-256 output, repeated as needed)."""
    digest = b""
    counter = 0
    while len(digest) < size:
        digest += hashlib.sha256(f"{label}/{counter}".encode("ascii")).digest()
        counter += 1
    return digest[:size]


def counting(start: int, size: int) -> bytes:
    return bytes((start + index) & 0xFF for index in range(size))


def _versions(*names: str) -> Dict[str, str]:
    return {name: importlib.metadata.version(name) for name in names}


def rc4_vectors() -> List[Dict[str, Any]]:
    from Crypto.Cipher import ARC4

    vectors = []
    for size in (5, 7, 8, 10, 16, 24, 32, 64, 256):
        key = key_from(f"rc4-{size}", size)
        stream = ARC4.new(key).encrypt(bytes(max(RC4_OFFSETS) + 16))
        vectors.append({"key": key.hex(),
                        "stream": {str(offset): stream[offset:offset + 16].hex() for offset in RC4_OFFSETS}})
    return vectors


def aes_vectors() -> Dict[str, Any]:
    from Crypto.Cipher import AES
    from Crypto.Util import Counter

    out: Dict[str, Any] = {"ctr_little": [], "cfb8": [], "cfb128": [], "ofb": []}
    for size in (16, 24, 32):
        key = key_from(f"aes-{size}", size)
        iv = key_from(f"aes-iv-{size}", 16)
        nonce = iv[:8]
        start = 0xFFFFFFFFFFFFFFFE  # the 64-bit counter wraps after two blocks
        counter = Counter.new(64, prefix=nonce, initial_value=start, little_endian=True, allow_wraparound=True)
        out["ctr_little"].append({"key": key.hex(), "nonce": nonce.hex(), "counter": start, "plain": TEXT.hex(),
                                  "cipher": AES.new(key, AES.MODE_CTR, counter=counter).encrypt(TEXT).hex()})
        for mode_name, segment in (("cfb8", 8), ("cfb128", 128)):
            cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=segment).encrypt(TEXT)
            out[mode_name].append({"key": key.hex(), "iv": iv.hex(), "plain": TEXT.hex(), "cipher": cipher.hex()})
        out["ofb"].append({"key": key.hex(), "iv": iv.hex(), "plain": TEXT.hex(),
                           "cipher": AES.new(key, AES.MODE_OFB, iv=iv).encrypt(TEXT).hex()})
    return out


def chacha_vectors() -> Dict[str, Any]:
    from Crypto.Cipher import ChaCha20

    out: Dict[str, Any] = {"stream": [], "hchacha20": []}
    key = key_from("chacha-key", 32)
    cases = [
        (bytes(32), bytes(12), 0), (bytes(32), bytes(12), 1), (key, key_from("chacha-nonce-12", 12), 7),
        (bytes(32), bytes(8), 0), (key, key_from("chacha-nonce-8", 8), 0xFFFFFFFF),  # the 64-bit counter carries
        (key, key_from("chacha-nonce-24", 24), 0), (key, key_from("chacha-nonce-24b", 24), 3),
    ]
    for case_key, nonce, counter in cases:
        cipher = ChaCha20.new(key=case_key, nonce=nonce)
        cipher.seek(64 * counter)
        out["stream"].append({"key": case_key.hex(), "nonce": nonce.hex(), "counter": counter, "plain": TEXT.hex(),
                              "cipher": cipher.encrypt(TEXT).hex()})
    for label in ("hchacha-a", "hchacha-b"):
        subkey_key = key_from(label + "-key", 32)
        nonce = key_from(label + "-nonce", 16)
        out["hchacha20"].append({"key": subkey_key.hex(), "nonce": nonce.hex(),
                                 "subkey": bytes(ChaCha20._HChaCha20(subkey_key, nonce)).hex()})
    return out


def salsa_vectors() -> Dict[str, Any]:
    from Crypto.Cipher import Salsa20
    from nacl.bindings import crypto_secretbox

    out: Dict[str, Any] = {"salsa20": [], "xsalsa20": []}
    for size in (32, 16):
        key = key_from(f"salsa-{size}", size)
        nonce = key_from(f"salsa-nonce-{size}", 8)
        out["salsa20"].append({"key": key.hex(), "nonce": nonce.hex(), "plain": TEXT.hex(),
                               "cipher": Salsa20.new(key=key, nonce=nonce).encrypt(TEXT).hex()})
    key = key_from("xsalsa-key", 32)
    nonce = key_from("xsalsa-nonce", 24)
    box = crypto_secretbox(TEXT, nonce, key)  # a 16-byte tag, then TEXT XOR keystream bytes 32 onwards
    out["xsalsa20"].append({"key": key.hex(), "nonce": nonce.hex(), "plain": TEXT.hex(),
                            "stream_offset": 32, "cipher": box[16:].hex()})
    return out


def _swap_words(data: bytes) -> bytes:
    return b"".join(data[index:index + 4][::-1] for index in range(0, len(data), 4))


def xtea_vectors() -> List[Dict[str, Any]]:
    import xtea

    vectors = []
    plain = TEXT[:64]
    for label, mode, iv in (("ecb", xtea.MODE_ECB, None), ("cbc", xtea.MODE_CBC, key_from("xtea-iv", 8))):
        for endian, marker in (("big", "!"), ("little", "<")):
            key = key_from(f"xtea-{label}-{endian}", 16)
            arguments: Dict[str, Any] = {"mode": mode, "endian": marker, "rounds": 64}  # 64 Feistel rounds = 32 cycles
            if iv is not None:
                arguments["IV"] = iv
            cipher = xtea.new(key, **arguments).encrypt(plain)
            vectors.append({"mode": label, "endian": endian, "key": key.hex(), "iv": (iv or bytes(8)).hex(),
                            "plain": plain.hex(), "cipher": cipher.hex()})
    return vectors


def xxtea_vectors() -> List[Dict[str, Any]]:
    import xxtea

    vectors = []
    for size in (8, 12, 20, 64):
        key = key_from(f"xxtea-{size}", 16)
        plain = (TEXT * 2)[:size]
        vectors.append({"key": key.hex(), "plain": plain.hex(),
                        "cipher": xxtea.encrypt(plain, key, padding=False).hex()})
    return vectors


def text_codec_vectors() -> Dict[str, Any]:
    import base58
    from zmq.utils import z85

    z85_vectors = [{"data": data.hex(), "text": z85.encode(data).decode("ascii")}
                   for data in (counting(0, 8), key_from("z85-a", 16), bytes(4), b"\xff" * 8, TEXT[:64])]
    base58_vectors = []
    for data in (b"", b"\x00", b"\x00\x00\x01", TEXT[:20], key_from("base58", 25), b"\x00" + key_from("base58b", 20)):
        base58_vectors.append({"data": data.hex(),
                               "bitcoin": base58.b58encode(data).decode("ascii"),
                               "ripple": base58.b58encode(data, alphabet=base58.RIPPLE_ALPHABET).decode("ascii")})
    return {"z85": z85_vectors, "base58": base58_vectors}


def windows_vectors() -> Dict[str, Any]:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    handle = ctypes.c_size_t
    for name in ("CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptDeriveKey", "CryptExportKey",
                 "CryptDestroyKey", "CryptDestroyHash", "CryptReleaseContext"):
        getattr(advapi, name).restype = wintypes.BOOL

    def check(ok: bool, what: str) -> None:
        if not ok:
            raise OSError(f"{what} failed: {ctypes.get_last_error()}")

    hashes = {"md5": 0x8003, "sha1": 0x8004, "sha256": 0x800C}
    ciphers = {("rc4", 16): 0x6801, ("rc4", 5): 0x6801, ("aes", 16): 0x660E, ("aes", 32): 0x6610}
    provider = handle()
    check(advapi.CryptAcquireContextW(ctypes.byref(provider), None, None, 24, 0xF0000000), "CryptAcquireContextW")
    derived = []
    secret = b"secret"
    for hash_name, cipher_name, length in (("md5", "rc4", 16), ("sha1", "rc4", 16), ("sha1", "rc4", 5),
                                           ("sha1", "aes", 16), ("sha1", "aes", 32), ("md5", "aes", 32),
                                           ("sha256", "aes", 32), ("sha256", "aes", 16)):
        digest = handle()
        check(advapi.CryptCreateHash(provider, hashes[hash_name], 0, 0, ctypes.byref(digest)), "CryptCreateHash")
        check(advapi.CryptHashData(digest, secret, len(secret), 0), "CryptHashData")
        key = handle()
        flags = (length * 8) << 16 | 1  # key size in bits, CRYPT_EXPORTABLE
        check(advapi.CryptDeriveKey(provider, ciphers[(cipher_name, length)], digest, flags, ctypes.byref(key)),
              "CryptDeriveKey")
        size = wintypes.DWORD(0)
        check(advapi.CryptExportKey(key, 0, 8, 0, None, ctypes.byref(size)), "CryptExportKey")  # PLAINTEXTKEYBLOB
        blob = ctypes.create_string_buffer(size.value)
        check(advapi.CryptExportKey(key, 0, 8, 0, blob, ctypes.byref(size)), "CryptExportKey")
        raw = blob.raw[:size.value]
        key_length = int.from_bytes(raw[8:12], "little")
        derived.append({"hash": hash_name, "cipher": cipher_name, "length": length, "secret": secret.decode("ascii"),
                        "key": raw[12:12 + key_length].hex()})
        advapi.CryptDestroyKey(key)
        advapi.CryptDestroyHash(digest)
    advapi.CryptReleaseContext(provider, 0)

    lznt1 = 2  # COMPRESSION_FORMAT_LZNT1, standard engine
    workspace_size = wintypes.ULONG()
    fragment_size = wintypes.ULONG()
    status = ntdll.RtlGetCompressionWorkSpaceSize(lznt1, ctypes.byref(workspace_size), ctypes.byref(fragment_size))
    if status:
        raise OSError(f"RtlGetCompressionWorkSpaceSize failed: {status:#x}")
    workspace = ctypes.create_string_buffer(workspace_size.value)
    packed_vectors = []
    for plain in (b"kernel32.dll\x00" * 3, b"The quick brown fox jumps over the lazy dog. " * 4, counting(0, 64),
                  b"a" * 5000, (b"GetProcAddress\x00LoadLibraryW\x00" * 300)[:9000]):
        out = ctypes.create_string_buffer(len(plain) + 4096)
        final = wintypes.ULONG()
        status = ntdll.RtlCompressBuffer(lznt1, plain, len(plain), out, len(out), 4096, ctypes.byref(final), workspace)
        if status:
            raise OSError(f"RtlCompressBuffer failed: {status:#x}")
        packed = out.raw[:final.value]
        check_buffer = ctypes.create_string_buffer(len(plain))
        status = ntdll.RtlDecompressBuffer(lznt1, check_buffer, len(check_buffer), packed, len(packed),
                                           ctypes.byref(final))
        if status or check_buffer.raw[:final.value] != plain:
            raise OSError("RtlDecompressBuffer does not give the input back")
        packed_vectors.append({"plain": plain.hex(), "packed": packed.hex()})
    return {"cryptderivekey": derived, "lznt1": packed_vectors,
            "system": f"Windows {sys.getwindowsversion().major}.{sys.getwindowsversion().build}"}


def main() -> int:
    previous: Dict[str, Any] = {}
    if os.path.exists(TARGET):
        with open(TARGET, encoding="utf-8") as handle:
            previous = json.load(handle)
    document: Dict[str, Any] = {
        "format": "string-decoder-test-vectors",
        "version": 1,
        "generator": "tools/make_test_vectors.py",
        "references": _versions("pycryptodome", "pynacl", "xtea", "xxtea", "pyzmq", "base58"),
        "text": TEXT.hex(),
        "rc4": rc4_vectors(),
        "aes": aes_vectors(),
        "chacha": chacha_vectors(),
        "salsa": salsa_vectors(),
        "xtea": xtea_vectors(),
        "xxtea": xxtea_vectors(),
        "codecs": text_codec_vectors(),
    }
    if sys.platform == "win32":
        document["windows"] = windows_vectors()
    elif "windows" in previous:
        document["windows"] = previous["windows"]
    else:
        print("note: no Windows section (run the script on Windows once)", file=sys.stderr)
    text = json.dumps(document, indent=1, sort_keys=False) + "\n"
    os.makedirs(os.path.dirname(TARGET), exist_ok=True)
    with open(TARGET, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {TARGET} ({len(text.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
