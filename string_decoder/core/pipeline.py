"""Transform steps and the pipeline that chains them.

A *transform* is anything with a ``name``, a JSON-ready ``config`` dict and an
``apply(data) -> bytes`` method (:class:`Transform`).  The built-in transforms
are :class:`CipherStep` objects created from the step registry (one entry per
cipher or encoding in :mod:`.ciphers` and :mod:`.textcodecs`, plus the
``dsl`` step).  Parameters are validated when a step is created, so a
pipeline that was built successfully only fails on data it cannot process.

Configs are plain dicts: ``{"name": "rc4", "key": "0102030405", "drop": 0}``.
Byte parameters are lower-case hex strings in configs; every parameter is
present (defaults filled in), so configs compare and serialise
deterministically.  A parameter may also hold a reference (see
:mod:`.refs`): ``$argN`` and ``@ADDRESS:LENGTH`` placeholders, which
:meth:`TransformPipeline.bind` replaces with concrete values, and
``data[START:END]``, which takes bytes from the step input itself.  In
configs references are written in their text form (``"$arg2"``).
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from types import MappingProxyType
from typing import (
    Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Protocol, Sequence, Tuple, Union,
    runtime_checkable,
)

from . import ciphers, textcodecs
from .dsl import MAX_SOURCE_CHARS, Program, compile_program
from .errors import CipherError, DecodeCancelled, DecoderError, DSLError, ParseError
from .refs import ArgRef, DataSlice, MemRef, Ref, format_ref, is_placeholder, parse_ref

__all__ = (
    "MAX_STEPS",
    "MAX_DATA_BYTES",
    "REQUIRED",
    "REMOVED_STEPS",
    "Transform",
    "ParamSpec",
    "StepSpec",
    "CipherStep",
    "TransformPipeline",
    "Resolver",
    "step_names",
    "step_spec",
    "make_step",
    "step",
    "step_from_config",
    "pipeline_from_config",
)

MAX_STEPS = 32
MAX_DATA_BYTES = 16 * 1024 * 1024
_MAX_INDEX = 1 << 31
_TRUE_WORDS = frozenset({"true", "yes", "on"})
_FALSE_WORDS = frozenset({"false", "no", "off"})


class _Required:
    __slots__ = ()

    def __repr__(self) -> str:
        return "REQUIRED"


REQUIRED: Any = _Required()

NAMED_BASE64 = MappingProxyType({"std": ciphers.STD_BASE64, "standard": ciphers.STD_BASE64,
                                 "urlsafe": ciphers.URLSAFE_BASE64})
NAMED_BASE32 = MappingProxyType({"std": ciphers.STD_BASE32, "standard": ciphers.STD_BASE32,
                                 "hex": ciphers.HEX_BASE32, "zbase32": ciphers.ZBASE32})

#: Called with a placeholder (``ArgRef``/``MemRef``) and the parameter it stands for; returns the value.
Resolver = Callable[[Ref, "ParamSpec"], Any]


@runtime_checkable
class Transform(Protocol):
    """What a pipeline needs from a step."""

    @property
    def name(self) -> str: ...  # pragma: no cover - protocol

    @property
    def config(self) -> Dict[str, Any]: ...  # pragma: no cover - protocol

    def apply(self, data: bytes) -> bytes: ...  # pragma: no cover - protocol


@dataclass(frozen=True)
class ParamSpec:
    """One parameter of a registered step.

    ``kind`` is one of ``int``, ``optint`` (an integer or None), ``intchoice``
    (one of the integers in ``int_choices``), ``bool``, ``bytes``, ``choice``,
    ``alphabet`` (a name from ``choices`` or a custom alphabet string),
    ``alphabet64``, ``alphabet32``, ``pad`` or ``program``.
    """

    name: str
    kind: str
    default: Any = REQUIRED
    low: int = 0
    high: int = 0
    sizes: Optional[Tuple[int, ...]] = None
    min_len: int = 0
    max_len: int = ciphers.MAX_KEY_BYTES
    choices: Tuple[str, ...] = ()
    hex: bool = False
    doc: str = ""
    int_choices: Tuple[int, ...] = ()

    @property
    def required(self) -> bool:
        return self.default is REQUIRED


Alignment = Union[int, Callable[[Mapping[str, Any]], int]]


@dataclass(frozen=True)
class StepSpec:
    """A registered transform: the function, its parameters and its inverse.

    ``alignment`` says how output bytes line up with input bytes: ``1`` when
    output byte *i* comes from input byte *i* (byte-wise and stream ciphers),
    a block size when that holds block by block (block ciphers), ``0`` when
    the step changes the length or moves bytes around.
    """

    name: str
    func: Callable[..., bytes]
    params: Tuple[ParamSpec, ...]
    summary: str
    inverse: Optional[Callable[[Mapping[str, Any]], Tuple[str, Dict[str, Any]]]] = None
    empty_ok: bool = True  # whether a dry run on b"" is a valid parameter check
    alignment: Alignment = 0

    @property
    def cancellable(self) -> bool:
        """Whether ``func`` takes a ``should_cancel`` callback (the slow ciphers and the DSL poll it)."""
        return "should_cancel" in inspect.signature(self.func).parameters

    def param(self, name: str) -> ParamSpec:
        for param in self.params:
            if param.name == name:
                return param
        raise KeyError(name)


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------

def _byte(name: str, default: Any = REQUIRED, doc: str = "") -> ParamSpec:
    return ParamSpec(name, "int", default, 0, 255, hex=True, doc=doc)


def _inverse_to(name: str, drop: Tuple[str, ...] = ()) -> Callable[[Mapping[str, Any]], Tuple[str, Dict[str, Any]]]:
    """The inverse is step ``name`` with the same parameters (except ``drop``)."""
    return lambda params: (name, {key: value for key, value in params.items() if key not in drop})


def _flip_op(name: str) -> Callable[[Mapping[str, Any]], Tuple[str, Dict[str, Any]]]:
    def inverse(params: Mapping[str, Any]) -> Tuple[str, Dict[str, Any]]:
        flipped = dict(params)
        flipped["op"] = "sub" if params["op"] == "add" else "add"
        return name, flipped
    return inverse


def _zlib_inverse(params: Mapping[str, Any]) -> Tuple[str, Dict[str, Any]]:
    return "zlib_compress", {"format": "zlib" if params["format"] == "auto" else params["format"]}


def _run_dsl(data: bytes, program: Program, key: bytes = b"", *,
             should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
    return program.run(data, key, should_cancel=should_cancel)


_AES_KEY = ParamSpec("key", "bytes", sizes=(16, 24, 32), doc="AES key (16, 24 or 32 bytes)")
_IV = ParamSpec("iv", "bytes", sizes=(16,), doc="16-byte IV")
_DES_KEY = ParamSpec("key", "bytes", sizes=(8, 16, 24),
                     doc="8-byte DES key, or 16 / 24 bytes for two- / three-key Triple DES")
_DES_IV = ParamSpec("iv", "bytes", sizes=(8,), doc="8-byte IV")
_TEA_KEY = ParamSpec("key", "bytes", sizes=(16,), doc="16-byte key")
_ROUNDS = ParamSpec("rounds", "int", ciphers.DEFAULT_ROUNDS, 1, ciphers.MAX_ROUNDS, doc="cycles")
_DELTA = ParamSpec("delta", "int", ciphers.TEA_DELTA, 0, ciphers.MASK32, hex=True, doc="key schedule constant")
_ENDIAN = ParamSpec("endian", "choice", "big", choices=("big", "little"), doc="word byte order")
_LITTLE = ParamSpec("endian", "choice", "little", choices=("little", "big"), doc="byte order")
_TEA_MODE = ParamSpec("mode", "choice", "ecb", choices=("ecb", "cbc"), doc="ecb or cbc")
_TEA_IV = ParamSpec("iv", "bytes", bytes(8), sizes=(8,), doc="8-byte IV for cbc")
_TAIL = ParamSpec("tail", "choice", "error", choices=("error", "plain"),
                  doc="a partial last block: error, or leave it unchanged")
_TEA_PARAMS = (_TEA_KEY, _ROUNDS, _DELTA, _ENDIAN, _TEA_MODE, _TEA_IV, _TAIL)
_XXTEA_PARAMS = (_TEA_KEY, ParamSpec("rounds", "int", 0, 0, ciphers.MAX_ROUNDS, doc="cycles, 0 = 6 + 52 / words"),
                 _DELTA, _LITTLE)
_STREAM_ROUNDS = ParamSpec("rounds", "int", 20, 1, ciphers.MAX_STREAM_ROUNDS, doc="rounds (20, 12 or 8)")
_SEGMENT = ParamSpec("segment", "intchoice", 128, int_choices=(8, 128), doc="CFB segment size in bits")
_B64 = ParamSpec("alphabet", "alphabet64", ciphers.STD_BASE64, doc="64 characters, or std / urlsafe")
_B32 = ParamSpec("alphabet", "alphabet32", ciphers.STD_BASE32, doc="32 characters, or std / hex / zbase32")
_B58 = ParamSpec("alphabet", "alphabet", "bitcoin", choices=tuple(textcodecs.BASE58_ALPHABETS),
                 doc="bitcoin / flickr / ripple, or 58 characters")
_B62 = ParamSpec("alphabet", "alphabet", "std", choices=tuple(textcodecs.BASE62_ALPHABETS),
                 doc="std (0-9A-Za-z) / inverted (0-9a-zA-Z), or 62 characters")
_PAD = ParamSpec("pad", "pad", "=", doc="padding character, empty for none")
_BLOCK = ParamSpec("block_size", "int", 16, 1, 255, doc="block size")
_OFFSET = ParamSpec("offset", "int", 0, 0, ciphers.MAX_KEY_BYTES, doc="key position of the first byte")
_ZLIB = ParamSpec("format", "choice", "auto", choices=("auto", "zlib", "gzip", "raw"),
                  doc="auto (zlib or gzip by header, else raw deflate), zlib, gzip or raw deflate")

_SPECS: Tuple[StepSpec, ...] = (
    StepSpec("xor_single", ciphers.xor_single, (_byte("key", doc="key byte"),),
             "XOR every byte with one key byte", _inverse_to("xor_single"), alignment=1),
    StepSpec("xor_multi", ciphers.xor_multi, (ParamSpec("key", "bytes", min_len=1, doc="repeating key"), _OFFSET),
             "XOR with a repeating multi-byte key", _inverse_to("xor_multi"), alignment=1),
    StepSpec("xor_rolling", ciphers.xor_rolling, (_byte("init", doc="first key byte"), _byte("step", doc="key increment")),
             "XOR byte i with (init + i * step) mod 256", _inverse_to("xor_rolling"), alignment=1),
    StepSpec("xor_index", ciphers.xor_index, (_byte("offset", 0, doc="added to the index"),),
             "XOR byte i with (i + offset) mod 256", _inverse_to("xor_index"), alignment=1),
    StepSpec("xor_chain_decrypt", ciphers.xor_chain_decrypt, (_byte("init", 0, doc="byte before the first"),),
             "plain[i] = data[i] ^ data[i-1]", _inverse_to("xor_chain_encrypt"), alignment=1),
    StepSpec("xor_chain_encrypt", ciphers.xor_chain_encrypt, (_byte("init", 0, doc="byte before the first"),),
             "out[i] = data[i] ^ out[i-1]", _inverse_to("xor_chain_decrypt"), alignment=1),
    StepSpec("add_sub", ciphers.add_sub,
             (_byte("key", doc="value added or subtracted"),
              ParamSpec("op", "choice", choices=("add", "sub"), doc="add or sub")),
             "add or subtract a constant from every byte (mod 256)", _flip_op("add_sub"), alignment=1),
    StepSpec("rol_byte", ciphers.rol_byte, (ParamSpec("n", "int", REQUIRED, 0, 7, doc="bits"),),
             "rotate every byte left", _inverse_to("ror_byte"), alignment=1),
    StepSpec("ror_byte", ciphers.ror_byte, (ParamSpec("n", "int", REQUIRED, 0, 7, doc="bits"),),
             "rotate every byte right", _inverse_to("rol_byte"), alignment=1),
    StepSpec("not", ciphers.not_bytes, (), "bitwise NOT of every byte", _inverse_to("not"), alignment=1),
    StepSpec("reverse", ciphers.reverse_bytes, (), "reverse the byte order", _inverse_to("reverse")),
    StepSpec("slice", ciphers.slice_bytes,
             (ParamSpec("start", "int", 0, -_MAX_INDEX, _MAX_INDEX, doc="first byte (negative counts from the end)"),
              ParamSpec("end", "optint", None, -_MAX_INDEX, _MAX_INDEX, doc="end (exclusive), none for the rest")),
             "keep data[start:end]"),
    StepSpec("rc4", ciphers.rc4,
             (ParamSpec("key", "bytes", min_len=1, max_len=256, doc="1..256-byte key"),
              ParamSpec("drop", "int", 0, 0, ciphers.MAX_RC4_DROP, doc="keystream bytes to discard")),
             "RC4 stream cipher", _inverse_to("rc4"), alignment=1),
    StepSpec("aes_ecb_decrypt", ciphers.aes_ecb_decrypt, (_AES_KEY,), "AES-ECB decryption",
             _inverse_to("aes_ecb_encrypt"), alignment=16),
    StepSpec("aes_ecb_encrypt", ciphers.aes_ecb_encrypt, (_AES_KEY,), "AES-ECB encryption",
             _inverse_to("aes_ecb_decrypt"), alignment=16),
    StepSpec("aes_cbc_decrypt", ciphers.aes_cbc_decrypt, (_AES_KEY, _IV), "AES-CBC decryption",
             _inverse_to("aes_cbc_encrypt"), alignment=16),
    StepSpec("aes_cbc_encrypt", ciphers.aes_cbc_encrypt, (_AES_KEY, _IV), "AES-CBC encryption",
             _inverse_to("aes_cbc_decrypt"), alignment=16),
    StepSpec("aes_ctr", ciphers.aes_ctr,
             (_AES_KEY,
              ParamSpec("nonce", "bytes", b"", min_len=0, max_len=16, doc="0..16-byte nonce / initial block"),
              ParamSpec("counter", "int", 0, 0, (1 << 128) - 1, doc="initial counter"),
              ParamSpec("counter_endian", "choice", "big", choices=("big", "little"), doc="counter byte order")),
             "AES-CTR (big- or little-endian counter)", _inverse_to("aes_ctr"), alignment=1),
    StepSpec("chacha20", ciphers.chacha20,
             (ParamSpec("key", "bytes", sizes=(32, 16), doc="32-byte (or 16-byte with an 8-byte nonce) key"),
              ParamSpec("nonce", "bytes", sizes=(12, 8, 24), doc="12-byte (RFC 8439), 8-byte or 24-byte (XChaCha20)"),
              ParamSpec("counter", "int", 0, 0, (1 << 64) - 1, doc="initial block counter"),
              _STREAM_ROUNDS),
             "ChaCha20 / XChaCha20 / ChaCha8 / ChaCha12 stream cipher", _inverse_to("chacha20"), alignment=1),
    StepSpec("tea_decrypt", ciphers.tea_decrypt, _TEA_PARAMS, "TEA decryption (ECB or CBC)",
             _inverse_to("tea_encrypt"), alignment=8),
    StepSpec("tea_encrypt", ciphers.tea_encrypt, _TEA_PARAMS, "TEA encryption (ECB or CBC)",
             _inverse_to("tea_decrypt"), alignment=8),
    StepSpec("xtea_decrypt", ciphers.xtea_decrypt, _TEA_PARAMS, "XTEA decryption (ECB or CBC)",
             _inverse_to("xtea_encrypt"), alignment=8),
    StepSpec("xtea_encrypt", ciphers.xtea_encrypt, _TEA_PARAMS, "XTEA encryption (ECB or CBC)",
             _inverse_to("xtea_decrypt"), alignment=8),
    StepSpec("base64_decode", ciphers.base64_decode, (_B64, _PAD), "Base64 decoding (custom alphabet)",
             _inverse_to("base64_encode")),
    StepSpec("base64_encode", ciphers.base64_encode, (_B64, _PAD), "Base64 encoding (custom alphabet)",
             _inverse_to("base64_decode")),
    StepSpec("base32_decode", ciphers.base32_decode, (_B32, _PAD), "Base32 decoding (custom alphabet)",
             _inverse_to("base32_encode")),
    StepSpec("base32_encode", ciphers.base32_encode, (_B32, _PAD), "Base32 encoding (custom alphabet)",
             _inverse_to("base32_decode")),
    StepSpec("hex_decode", lambda data, lenient=False: (
        textcodecs.hex_decode_lenient(data) if lenient else ciphers.hex_decode(data)),
        (ParamSpec("lenient", "bool", False, doc="ignore 0x / \\x prefixes and , : ; - . | _ separators"),),
        "hexadecimal text to bytes", _inverse_to("hex_encode", ("lenient",))),
    StepSpec("hex_encode", ciphers.hex_encode, (), "bytes to hexadecimal text", _inverse_to("hex_decode")),
    StepSpec("pkcs7_unpad", ciphers.pkcs7_unpad, (_BLOCK,), "remove PKCS#7 padding", _inverse_to("pkcs7_pad"),
             empty_ok=False, alignment=1),
    StepSpec("pkcs7_pad", ciphers.pkcs7_pad, (_BLOCK,), "add PKCS#7 padding", _inverse_to("pkcs7_unpad")),
    StepSpec("dsl", _run_dsl,
             (ParamSpec("program", "program", doc="per-byte program"),
              ParamSpec("key", "bytes", b"", min_len=0, doc="bytes for key[]")),
             "custom per-byte program", empty_ok=False),
    # --- additions: byte-wise variants -----------------------------------------------------------
    StepSpec("add_multi", ciphers.add_multi,
             (ParamSpec("key", "bytes", min_len=1, doc="repeating key"),
              ParamSpec("op", "choice", "add", choices=("add", "sub"), doc="add or sub"), _OFFSET),
             "add or subtract a repeating multi-byte key (mod 256)", _flip_op("add_multi"), alignment=1),
    StepSpec("xor_word", ciphers.xor_word,
             (ParamSpec("key", "int", REQUIRED, 0, (1 << 64) - 1, hex=True, doc="first key word (mod 2**(8*width))"),
              ParamSpec("width", "intchoice", 4, int_choices=(1, 2, 4, 8), doc="word size in bytes"),
              ParamSpec("step", "int", 0, 0, (1 << 64) - 1, hex=True, doc="added to the key word per word"),
              _LITTLE),
             "XOR with a 1/2/4/8-byte word key that grows by step per word", _inverse_to("xor_word"), alignment=1),
    StepSpec("stride", ciphers.stride,
             (ParamSpec("start", "int", 0, 0, _MAX_INDEX, doc="first byte"),
              ParamSpec("step", "int", 2, 1, ciphers.MAX_KEY_BYTES, doc="keep every step-th byte")),
             "keep data[start::step] (drop interleaved bytes)"),
    # --- additions: ciphers ----------------------------------------------------------------------
    StepSpec("aes_cfb_decrypt", ciphers.aes_cfb_decrypt, (_AES_KEY, _IV, _SEGMENT),
             "AES-CFB decryption (CFB8 or CFB128)", _inverse_to("aes_cfb_encrypt"), alignment=1),
    StepSpec("aes_cfb_encrypt", ciphers.aes_cfb_encrypt, (_AES_KEY, _IV, _SEGMENT),
             "AES-CFB encryption (CFB8 or CFB128)", _inverse_to("aes_cfb_decrypt"), alignment=1),
    StepSpec("aes_ofb", ciphers.aes_ofb, (_AES_KEY, _IV), "AES-OFB", _inverse_to("aes_ofb"), alignment=1),
    StepSpec("des_ecb_decrypt", ciphers.des_ecb_decrypt, (_DES_KEY,), "DES / Triple DES ECB decryption",
             _inverse_to("des_ecb_encrypt"), alignment=8),
    StepSpec("des_ecb_encrypt", ciphers.des_ecb_encrypt, (_DES_KEY,), "DES / Triple DES ECB encryption",
             _inverse_to("des_ecb_decrypt"), alignment=8),
    StepSpec("des_cbc_decrypt", ciphers.des_cbc_decrypt, (_DES_KEY, _DES_IV), "DES / Triple DES CBC decryption",
             _inverse_to("des_cbc_encrypt"), alignment=8),
    StepSpec("des_cbc_encrypt", ciphers.des_cbc_encrypt, (_DES_KEY, _DES_IV), "DES / Triple DES CBC encryption",
             _inverse_to("des_cbc_decrypt"), alignment=8),
    StepSpec("salsa20", ciphers.salsa20,
             (ParamSpec("key", "bytes", sizes=(32, 16), doc="32-byte (or 16-byte with an 8-byte nonce) key"),
              ParamSpec("nonce", "bytes", sizes=(8, 24), doc="8-byte (Salsa20) or 24-byte (XSalsa20) nonce"),
              ParamSpec("counter", "int", 0, 0, (1 << 64) - 1, doc="initial block counter"),
              _STREAM_ROUNDS),
             "Salsa20 / XSalsa20 stream cipher", _inverse_to("salsa20"), alignment=1),
    StepSpec("xxtea_decrypt", ciphers.xxtea_decrypt, _XXTEA_PARAMS, "XXTEA (Corrected Block TEA) decryption",
             _inverse_to("xxtea_encrypt")),
    StepSpec("xxtea_encrypt", ciphers.xxtea_encrypt, _XXTEA_PARAMS, "XXTEA (Corrected Block TEA) encryption",
             _inverse_to("xxtea_decrypt")),
    # --- additions: encodings --------------------------------------------------------------------
    StepSpec("base58_decode", textcodecs.base58_decode, (_B58,), "Base58 decoding", _inverse_to("base58_encode")),
    StepSpec("base58_encode", textcodecs.base58_encode, (_B58,), "Base58 encoding", _inverse_to("base58_decode")),
    StepSpec("base62_decode", textcodecs.base62_decode, (_B62,), "Base62 decoding", _inverse_to("base62_encode")),
    StepSpec("base62_encode", textcodecs.base62_encode, (_B62,), "Base62 encoding", _inverse_to("base62_decode")),
    StepSpec("base85_decode", textcodecs.base85_decode, (), "Base85 decoding (RFC 1924 alphabet)",
             _inverse_to("base85_encode")),
    StepSpec("base85_encode", textcodecs.base85_encode, (), "Base85 encoding (RFC 1924 alphabet)",
             _inverse_to("base85_decode")),
    StepSpec("ascii85_decode", textcodecs.ascii85_decode, (), "Ascii85 decoding (with or without <~ ~>)",
             _inverse_to("ascii85_encode")),
    StepSpec("ascii85_encode", textcodecs.ascii85_encode,
             (ParamSpec("adobe", "bool", False, doc="add the <~ ~> frame"),), "Ascii85 encoding",
             _inverse_to("ascii85_decode", ("adobe",))),
    StepSpec("z85_decode", textcodecs.z85_decode, (), "Z85 decoding (ZeroMQ)", _inverse_to("z85_encode")),
    StepSpec("z85_encode", textcodecs.z85_encode, (), "Z85 encoding (ZeroMQ)", _inverse_to("z85_decode")),
    StepSpec("utf16_narrow", textcodecs.utf16_narrow,
             (_LITTLE, ParamSpec("strict", "bool", True, doc="reject non-zero high bytes")),
             "UTF-16 code units to bytes (keep the low bytes)", _inverse_to("utf16_widen", ("strict",))),
    StepSpec("utf16_widen", textcodecs.utf16_widen, (_LITTLE,), "bytes to UTF-16 code units",
             _inverse_to("utf16_narrow")),
    StepSpec("unescape", textcodecs.unescape,
             (ParamSpec("style", "choice", "auto", choices=("auto", "percent", "c", "js"),
                        doc="auto, percent (%XX), c (\\n \\xHH \\ooo) or js (\\xHH \\uXXXX)"),),
             "resolve percent, C or JavaScript escapes"),
    # --- additions: compression ------------------------------------------------------------------
    StepSpec("zlib_decompress", textcodecs.zlib_decompress, (_ZLIB,), "inflate zlib, gzip or raw deflate data",
             _zlib_inverse),
    StepSpec("zlib_compress", textcodecs.zlib_compress,
             (ParamSpec("format", "choice", "zlib", choices=("zlib", "gzip", "raw"), doc="zlib, gzip or raw"),
              ParamSpec("level", "int", 9, 0, 9, doc="compression level")),
             "deflate data as zlib, gzip or raw", _inverse_to("zlib_decompress", ("level",))),
    StepSpec("lzma_decompress", textcodecs.lzma_decompress,
             (ParamSpec("format", "choice", "auto", choices=("auto", "xz", "alone"), doc="auto, xz or alone (.lzma)"),),
             "decompress xz or .lzma data"),
    StepSpec("bz2_decompress", textcodecs.bz2_decompress, (), "decompress bzip2 data"),
    StepSpec("lznt1_decompress", textcodecs.lznt1_decompress, (), "decompress LZNT1 data (RtlDecompressBuffer)"),
)

_REGISTRY: Mapping[str, StepSpec] = MappingProxyType({spec.name: spec for spec in _SPECS})

#: Steps of earlier releases that were removed, and why (a recipe or profile naming one gets this explanation).
REMOVED_STEPS: Mapping[str, str] = MappingProxyType({
    name: "basE91 support was removed: its only definition is a reference implementation, which String Decoder "
          "does not reproduce (see Limitations in the README)"
    for name in ("base91_decode", "base91_encode")
})


def step_names() -> Tuple[str, ...]:
    """Names of all registered steps, in registry order."""
    return tuple(_REGISTRY)


def step_spec(name: str) -> StepSpec:
    """The registry entry for ``name`` (raises :class:`ParseError` for unknown names)."""
    if isinstance(name, str) and name in REMOVED_STEPS:
        raise ParseError(f"step {name!r} is no longer available: {REMOVED_STEPS[name]}")
    if not isinstance(name, str) or name not in _REGISTRY:
        raise ParseError(f"unknown step {name!r}; known steps: {', '.join(_REGISTRY)}")
    return _REGISTRY[name]


# ---------------------------------------------------------------------------
# parameter coercion
# ---------------------------------------------------------------------------

def _hex_bytes(text: str, where: str) -> bytes:
    if len(text) % 2 or any(char not in "0123456789abcdefABCDEF" for char in text):
        raise ParseError(f"{where} must be a hex string with an even number of digits")
    return bytes.fromhex(text)


def _coerce_ref(where: str, param: ParamSpec, value: Ref) -> Ref:
    if isinstance(value, ArgRef):
        if param.kind in ("int", "optint"):
            return value
        if param.kind == "bytes":
            raise ParseError(f"{where} is a byte string: write @{value}:LENGTH to read LENGTH bytes at the "
                             f"address passed in {value}")
    elif param.kind == "bytes":
        return value
    raise ParseError(f"{where} cannot take {format_ref(value)}: references work for integer and byte parameters "
                     "($argN for integers, @ADDRESS:LENGTH and data[START:END] for bytes)")


def _coerce(spec: StepSpec, param: ParamSpec, value: Any, strings_as: Optional[str]) -> Any:
    where = f"{spec.name}.{param.name}"
    kind = param.kind
    if strings_as == "hex" and isinstance(value, str) and kind in ("int", "optint", "bytes"):
        ref = parse_ref(value)
        if ref is not None:
            value = ref
    if isinstance(value, (ArgRef, MemRef, DataSlice)):
        return _coerce_ref(where, param, value)
    if kind in ("int", "optint", "intchoice"):
        if value is None and kind == "optint":
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ParseError(f"{where} must be an integer, got {_kind(value)}")
        if kind == "intchoice":
            if value not in param.int_choices:
                raise ParseError(f"{where} must be one of {', '.join(str(item) for item in param.int_choices)}; "
                                 f"got {value}")
        elif not param.low <= value <= param.high:
            raise ParseError(f"{where} must be in the range {param.low}..{param.high}, got {value}")
        return int(value)
    if kind == "bool":
        if isinstance(value, str) and strings_as == "text":
            if value.lower() in _TRUE_WORDS:
                return True
            if value.lower() in _FALSE_WORDS:
                return False
        if not isinstance(value, bool):
            raise ParseError(f"{where} must be true or false, got {_kind(value)}")
        return value
    if kind == "bytes":
        if isinstance(value, str):
            if strings_as == "text":
                value = value.encode("utf-8")
            elif strings_as == "hex":
                value = _hex_bytes(value, where)
            else:
                raise ParseError(f"{where} must be bytes, got a string")
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise ParseError(f"{where} must be bytes, got {_kind(value)}")
        value = bytes(value)
        if param.sizes is not None:
            if len(value) not in param.sizes:
                allowed = " or ".join(str(size) for size in param.sizes)
                raise ParseError(f"{where} must be {allowed} bytes long, got {len(value)}")
        elif not param.min_len <= len(value) <= param.max_len:
            raise ParseError(f"{where} must be {param.min_len}..{param.max_len} bytes long, got {len(value)}")
        return value
    if not isinstance(value, str):
        raise ParseError(f"{where} must be a string, got {_kind(value)}")
    if kind == "choice":
        if value not in param.choices:
            raise ParseError(f"{where} must be one of {', '.join(param.choices)}; got {value!r}")
        return value
    if kind == "alphabet64":
        return NAMED_BASE64.get(value, value)
    if kind == "alphabet32":
        return NAMED_BASE32.get(value, value)
    if kind in ("pad", "alphabet"):
        return value
    # kind == "program"
    if len(value) > MAX_SOURCE_CHARS:
        raise ParseError(f"{where} is longer than {MAX_SOURCE_CHARS} characters")
    return value


def _kind(value: Any) -> str:
    return "a boolean" if isinstance(value, bool) else type(value).__name__


def _config_value(param: ParamSpec, value: Any) -> Any:
    if isinstance(value, (ArgRef, MemRef, DataSlice)):
        return format_ref(value)
    if param.kind == "bytes":
        return value.hex()
    return value


# ---------------------------------------------------------------------------
# steps
# ---------------------------------------------------------------------------

class CipherStep:
    """An immutable, validated step from the registry (implements :class:`Transform`)."""

    __slots__ = ("_spec", "_values", "_program")

    def __init__(self, spec: StepSpec, values: Mapping[str, Any], program: Optional[Program] = None) -> None:
        self._spec = spec
        self._values = MappingProxyType(dict(values))
        self._program = program

    @property
    def name(self) -> str:
        return self._spec.name

    @property
    def spec(self) -> StepSpec:
        return self._spec

    @property
    def params(self) -> Mapping[str, Any]:
        """Validated parameter values (bytes parameters as ``bytes``, references as :mod:`.refs` objects)."""
        return self._values

    @property
    def config(self) -> Dict[str, Any]:
        """A fresh JSON-ready dict describing this step."""
        config: Dict[str, Any] = {"name": self._spec.name}
        for param in self._spec.params:
            config[param.name] = _config_value(param, self._values[param.name])
        return config

    @property
    def invertible(self) -> bool:
        return self._spec.inverse is not None

    @property
    def placeholders(self) -> Tuple[Tuple[str, Ref], ...]:
        """``(parameter, placeholder)`` pairs that must be bound before the step can run."""
        return tuple((name, value) for name, value in self._values.items() if is_placeholder(value))

    @property
    def alignment(self) -> int:
        """How output bytes line up with input bytes (see :class:`StepSpec`)."""
        if any(isinstance(value, DataSlice) for value in self._values.values()):
            return 0
        if self._program is not None:
            return 1 if self._program.one_to_one else 0
        alignment = self._spec.alignment
        return alignment(self._values) if callable(alignment) else alignment

    def bind(self, resolve: Resolver) -> "CipherStep":
        """This step with every placeholder replaced by ``resolve(placeholder, parameter)``."""
        found = self.placeholders
        if not found:
            return self
        params = dict(self._values)
        for name, ref in found:
            params[name] = resolve(ref, self._spec.param(name))
        return make_step(self._spec.name, params)

    def apply(self, data: bytes, should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
        """Run the step; ``should_cancel`` is polled by the slow steps (see :attr:`StepSpec.cancellable`)."""
        data = ciphers.as_bytes(data)
        if self.placeholders:
            name, ref = self.placeholders[0]
            raise CipherError(f"{self._spec.name}.{name} is the placeholder {format_ref(ref)}, which only gets a "
                              "value when strings are decoded at call sites")
        kwargs: Dict[str, Any] = dict(self._values)
        slices = [(name, value) for name, value in kwargs.items() if isinstance(value, DataSlice)]
        if slices:
            data = self._take_slices(data, kwargs, slices)
        if self._program is not None:
            kwargs["program"] = self._program
        if should_cancel is not None and self._spec.cancellable:
            kwargs["should_cancel"] = should_cancel
        return self._spec.func(data, **kwargs)

    def _take_slices(self, data: bytes, kwargs: Dict[str, Any], slices: List[Tuple[str, DataSlice]]) -> bytes:
        used = bytearray(len(data))
        for name, piece in slices:
            positions = piece.bounds(len(data))
            value = data[positions.start:positions.stop]
            try:
                kwargs[name] = _coerce(self._spec, self._spec.param(name), value, None)
            except ParseError as exc:
                raise ParseError(f"{piece} of {len(data)} byte(s): {exc}") from None
            used[positions.start:positions.stop] = b"\x01" * len(positions)
        return bytes(byte for byte, taken in zip(data, used) if not taken)

    def inverse(self) -> "CipherStep":
        """The step that undoes this one (raises :class:`CipherError` when there is none)."""
        if self._spec.inverse is None:
            raise CipherError(f"step {self._spec.name!r} cannot be inverted")
        if any(isinstance(value, (ArgRef, MemRef, DataSlice)) for value in self._values.values()):
            raise CipherError(f"step {self._spec.name!r} uses references and cannot be inverted")
        name, params = self._spec.inverse(self._values)
        return make_step(name, params)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CipherStep):
            return NotImplemented
        return self.config == other.config

    def __hash__(self) -> int:
        return hash(tuple(sorted((key, repr(value)) for key, value in self.config.items())))

    def __repr__(self) -> str:
        return f"CipherStep({self.config!r})"


def make_step(name: str, params: Optional[Mapping[str, Any]] = None, *, strings_as: Optional[str] = None) -> CipherStep:
    """Create a validated step.

    ``params`` maps parameter names to values; missing optional parameters get
    their defaults.  ``strings_as`` says how a ``str`` given for a bytes
    parameter is read: ``"text"`` (UTF-8), ``"hex"`` (also references in
    their text form, as in configs), or ``None`` (rejected).  Invalid input
    raises :class:`ParseError`.
    """
    spec = step_spec(name)
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise ParseError(f"parameters of {name} must be a mapping")
    if strings_as not in (None, "text", "hex"):
        raise ParseError(f"strings_as must be None, 'text' or 'hex', not {strings_as!r}")
    known = {param.name for param in spec.params}
    for key in params:
        if key not in known:
            expected = ", ".join(sorted(known)) or "no parameters"
            raise ParseError(f"{name} has no parameter {key!r} (expected {expected})")
    values: Dict[str, Any] = {}
    for param in spec.params:
        if param.name in params:
            values[param.name] = _coerce(spec, param, params[param.name], strings_as)
        elif param.required:
            raise ParseError(f"{name} needs the parameter {param.name!r}")
        else:
            values[param.name] = param.default
    program: Optional[Program] = None
    if spec.name == "dsl":
        try:
            program = compile_program(values["program"])
        except DSLError as exc:
            raise DSLError(f"dsl.program: {exc.reason}", exc.position) from None
    if not any(isinstance(value, (ArgRef, MemRef, DataSlice)) for value in values.values()):
        _dry_run(spec, values)
    return CipherStep(spec, values, program)


def _dry_run(spec: StepSpec, values: Mapping[str, Any]) -> None:
    """Let the cipher check parameter combinations (alphabet vs padding, counter vs nonce, ...)."""
    if not spec.empty_ok:
        return
    try:
        spec.func(b"", **values)
    except CipherError as exc:
        raise ParseError(f"{spec.name}: {exc}") from None


def step(name: str, **params: Any) -> CipherStep:
    """Shorthand for :func:`make_step` with keyword parameters (bytes must be ``bytes``)."""
    return make_step(name, params)


def step_from_config(config: Mapping[str, Any]) -> CipherStep:
    """Create a step from a config dict (bytes parameters as hex strings)."""
    if not isinstance(config, Mapping):
        raise ParseError(f"a step config must be an object, got {_kind(config)}")
    name = config.get("name")
    if not isinstance(name, str):
        raise ParseError("a step config needs a string 'name'")
    params = {key: value for key, value in config.items() if key != "name"}
    return make_step(name, params, strings_as="hex")


# ---------------------------------------------------------------------------
# pipelines
# ---------------------------------------------------------------------------

def _check_size(data: bytes, what: str) -> None:
    if len(data) > MAX_DATA_BYTES:
        raise ParseError(f"{what} is {len(data)} bytes, more than the limit of {MAX_DATA_BYTES}")


def _with_context(exc: DecoderError, message: str) -> DecoderError:
    if isinstance(exc, DSLError):
        return type(exc)(message + exc.reason, exc.position)
    if isinstance(exc, CipherError):
        return CipherError(message + str(exc))
    if isinstance(exc, ParseError):
        return ParseError(message + str(exc))
    if isinstance(exc, DecodeCancelled):
        return DecodeCancelled(message + str(exc))
    return DecoderError(message + str(exc))


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


class TransformPipeline:
    """An ordered, immutable sequence of transforms applied one after another."""

    __slots__ = ("_steps",)

    def __init__(self, steps: Iterable[Transform] = ()) -> None:
        if isinstance(steps, (str, bytes, bytearray, Mapping)) or not isinstance(steps, Iterable):
            raise ParseError("a pipeline needs a sequence of transforms")
        items: List[Transform] = []
        for index, item in enumerate(steps):
            if index >= MAX_STEPS:
                raise ParseError(f"a pipeline may have at most {MAX_STEPS} steps")
            if not isinstance(item, Transform):
                raise ParseError(f"pipeline step {index + 1} is not a transform")
            items.append(item)
        self._steps: Tuple[Transform, ...] = tuple(items)

    @property
    def steps(self) -> Tuple[Transform, ...]:
        return self._steps

    def __len__(self) -> int:
        return len(self._steps)

    def __iter__(self) -> Iterator[Transform]:
        return iter(self._steps)

    def __bool__(self) -> bool:
        return bool(self._steps)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TransformPipeline):
            return NotImplemented
        return self.config == other.config

    def __hash__(self) -> int:
        return hash(repr(self.config))

    def __repr__(self) -> str:
        return f"TransformPipeline({[step.name for step in self._steps]!r})"

    def __add__(self, other: "TransformPipeline") -> "TransformPipeline":
        if not isinstance(other, TransformPipeline):
            return NotImplemented
        return TransformPipeline(self._steps + other._steps)

    @property
    def config(self) -> List[Dict[str, Any]]:
        """Fresh JSON-ready configs of all steps."""
        return [dict(item.config) for item in self._steps]

    @property
    def placeholders(self) -> Tuple[Ref, ...]:
        """Every distinct placeholder (``$argN``, ``@ADDRESS:LENGTH``) the steps use, in order."""
        found: List[Ref] = []
        for item in self._steps:
            for _, ref in getattr(item, "placeholders", ()):
                if ref not in found:
                    found.append(ref)
        return tuple(found)

    @property
    def alignment(self) -> int:
        """How output bytes line up with input bytes for the whole pipeline.

        ``0`` when any step changes the length or moves bytes, otherwise the
        least common multiple of the steps' block sizes (``1`` for byte-wise
        pipelines, and for the empty pipeline).
        """
        result = 1
        for item in self._steps:
            alignment = getattr(item, "alignment", 0)
            if isinstance(alignment, bool) or not isinstance(alignment, int) or alignment < 1:
                return 0
            result = result * alignment // _gcd(result, alignment)
        return result

    def bind(self, resolve: Resolver) -> "TransformPipeline":
        """The pipeline with every placeholder replaced (see :meth:`CipherStep.bind`)."""
        return TransformPipeline(item.bind(resolve) if isinstance(item, CipherStep) else item for item in self._steps)

    def apply(self, data: bytes, should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
        """Run every step in order.

        Errors keep their class (:class:`CipherError`, :class:`ParseError`,
        :class:`DSLError`) and gain a ``step N (name):`` prefix.  With
        ``should_cancel``, it is polled before every step and inside the slow
        ones; a True answer raises :class:`~.errors.DecodeCancelled`.
        """
        data = ciphers.as_bytes(data)
        _check_size(data, "pipeline input")
        for index, item in enumerate(self._steps):
            prefix = f"step {index + 1} ({item.name}): "
            try:
                if should_cancel is not None and should_cancel():
                    raise DecodeCancelled("cancelled")
                if should_cancel is None or not isinstance(item, CipherStep):
                    result = item.apply(data)
                else:
                    result = item.apply(data, should_cancel)
            except DecoderError as exc:
                raise _with_context(exc, prefix) from exc
            if not isinstance(result, (bytes, bytearray)):
                raise CipherError(prefix + f"returned {type(result).__name__}, not bytes")
            data = bytes(result)
            _check_size(data, f"output of step {index + 1}")
        return data

    def inverse(self) -> "TransformPipeline":
        """The pipeline that undoes this one: every step inverted, in reverse order."""
        inverted: List[Transform] = []
        for item in reversed(self._steps):
            invert = getattr(item, "inverse", None)
            if not callable(invert):
                raise CipherError(f"step {item.name!r} cannot be inverted")
            inverted.append(invert())
        return TransformPipeline(inverted)

    @property
    def invertible(self) -> bool:
        return all(getattr(item, "invertible", False) for item in self._steps)

    @classmethod
    def from_config(cls, configs: Sequence[Mapping[str, Any]]) -> "TransformPipeline":
        """Build a pipeline from step configs (see :func:`step_from_config`)."""
        if isinstance(configs, Mapping):
            configs = [configs]
        if not isinstance(configs, (list, tuple)):
            raise ParseError(f"a pipeline config must be a list of steps, got {_kind(configs)}")
        if len(configs) > MAX_STEPS:
            raise ParseError(f"a pipeline may have at most {MAX_STEPS} steps, got {len(configs)}")
        steps = []
        for index, config in enumerate(configs):
            try:
                steps.append(step_from_config(config))
            except DSLError as exc:
                raise type(exc)(f"step {index + 1}: {exc.reason}", exc.position) from None
            except ParseError as exc:
                raise ParseError(f"step {index + 1}: {exc}") from None
        return cls(steps)


def pipeline_from_config(configs: Sequence[Mapping[str, Any]]) -> TransformPipeline:
    """Alias of :meth:`TransformPipeline.from_config`."""
    return TransformPipeline.from_config(configs)
