"""More text encodings, escapes, UTF-16 conversion and decompression (standard library only).

Every decoder ignores ASCII whitespace and trailing NUL bytes where the
encoding allows it, and raises :class:`~.errors.ParseError` for input it
cannot decode; invalid parameters raise :class:`~.errors.CipherError`.
Output sizes are bounded: big-number encodings (Base58, Base62) accept at
most :data:`MAX_BIGNUM_BYTES`, decompressors stop at :data:`MAX_OUTPUT_BYTES`.

References: Base58 as used by Bitcoin (also the Flickr and Ripple
alphabets); Base85 as in RFC 1924 / Python's ``base64.b85*``; Ascii85 as in
Adobe's PostScript reference (with or without ``<~ ~>``); Z85 as in ZeroMQ
RFC 32; basE91 as in Joachim Henke's reference implementation; LZNT1 as in
[MS-XCA] section 2.5.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import zlib
from types import MappingProxyType
from typing import Optional, Tuple, Union

from .ciphers import as_bytes
from .errors import CipherError, ParseError

try:  # some embedded Python builds ship without _lzma
    import lzma
except ImportError:  # pragma: no cover - depends on the Python build
    lzma = None  # type: ignore[assignment]

__all__ = (
    "MAX_BIGNUM_BYTES",
    "MAX_OUTPUT_BYTES",
    "BASE58_ALPHABETS",
    "BASE62_ALPHABETS",
    "BASE91_ALPHABET",
    "Z85_ALPHABET",
    "base58_encode",
    "base58_decode",
    "base62_encode",
    "base62_decode",
    "base85_encode",
    "base85_decode",
    "ascii85_encode",
    "ascii85_decode",
    "z85_encode",
    "z85_decode",
    "base91_encode",
    "base91_decode",
    "hex_decode_lenient",
    "utf16_narrow",
    "utf16_widen",
    "unescape",
    "zlib_decompress",
    "zlib_compress",
    "lzma_decompress",
    "bz2_decompress",
    "lznt1_decompress",
)

MAX_BIGNUM_BYTES = 1 << 16
MAX_OUTPUT_BYTES = 16 * 1024 * 1024

BASE58_ALPHABETS = MappingProxyType({
    "bitcoin": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "flickr": "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
    "ripple": "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
})
BASE62_ALPHABETS = MappingProxyType({
    "std": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "inverted": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
})
BASE91_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'
Z85_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
_B85_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
_Z85_TO_B85 = bytes.maketrans(Z85_ALPHABET.encode("ascii"), _B85_ALPHABET.encode("ascii"))
_B85_TO_Z85 = bytes.maketrans(_B85_ALPHABET.encode("ascii"), Z85_ALPHABET.encode("ascii"))
_WHITESPACE = b" \t\r\n\x0b\x0c"
_HEX_DIGITS = b"0123456789abcdefABCDEF"
_HEX_SEPARATORS = b" \t\r\n\x0b\x0c,:;-.|_"
_ENDIANS = ("little", "big")
_C_ESCAPES = MappingProxyType({
    ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("0"): 0, ord("a"): 7, ord("b"): 8, ord("f"): 12, ord("v"): 11,
    ord("\\"): 92, ord("'"): 39, ord('"'): 34, ord("?"): 63, ord("/"): 47,
})
_UNESCAPE_STYLES = ("auto", "percent", "c", "js")
_ZLIB_FORMATS = MappingProxyType({"auto": 47, "zlib": 15, "gzip": 31, "raw": -15})
_LZMA_FORMATS = ("auto", "xz", "alone")


def _choice(value: object, name: str, choices: Tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise CipherError(f"{name} must be one of {', '.join(choices)}; got {value!r}")
    return value


def _text(data: object, kind: str) -> bytes:
    if isinstance(data, str):
        try:
            return data.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ParseError(f"{kind} text has a non-ASCII character at offset {exc.start}") from None
    return as_bytes(data)


def _clean(data: object, kind: str) -> bytes:
    return _text(data, kind).rstrip(b"\x00").translate(None, _WHITESPACE)


def _alphabet(alphabet: object, size: int, kind: str, named: MappingProxyType) -> bytes:
    if isinstance(alphabet, str) and alphabet in named:
        alphabet = named[alphabet]
    if not isinstance(alphabet, str) or len(alphabet) != size:
        raise CipherError(f"{kind} alphabet must have {size} characters (or be one of {', '.join(named)})")
    if any(not "!" <= char <= "~" for char in alphabet) or len(set(alphabet)) != size:
        raise CipherError(f"{kind} alphabet must be {size} distinct printable ASCII characters")
    return alphabet.encode("ascii")


def _show(value: int) -> str:
    return repr(chr(value)) if 0x20 <= value < 0x7F else f"0x{value:02x}"


# ---------------------------------------------------------------------------
# big-number encodings: Base58, Base62
# ---------------------------------------------------------------------------

def _bignum_encode(data: bytes, letters: bytes, kind: str) -> bytes:
    if len(data) > MAX_BIGNUM_BYTES:
        raise ParseError(f"{kind} input is limited to {MAX_BIGNUM_BYTES} bytes, got {len(data)}")
    base = len(letters)
    zeros = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    digits = bytearray()
    while number:
        number, remainder = divmod(number, base)
        digits.append(letters[remainder])
    return bytes(letters[:1]) * zeros + bytes(reversed(digits))


def _bignum_decode(data: object, letters: bytes, kind: str) -> bytes:
    text = _clean(data, kind)
    if len(text) > 2 * MAX_BIGNUM_BYTES:
        raise ParseError(f"{kind} text is limited to {2 * MAX_BIGNUM_BYTES} characters, got {len(text)}")
    values = {letter: index for index, letter in enumerate(letters)}
    number = 0
    base = len(letters)
    for position, char in enumerate(text):
        value = values.get(char)
        if value is None:
            raise ParseError(f"invalid {kind} character {_show(char)} at offset {position}")
        number = number * base + value
    zeros = len(text) - len(text.lstrip(letters[:1]))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * zeros + body


def base58_encode(data: bytes, alphabet: str = "bitcoin") -> bytes:
    """Base58 (leading zero bytes become leading first-alphabet characters)."""
    return _bignum_encode(as_bytes(data), _alphabet(alphabet, 58, "base58", BASE58_ALPHABETS), "base58")


def base58_decode(data: Union[bytes, str], alphabet: str = "bitcoin") -> bytes:
    """Decode Base58 text (``bitcoin``, ``flickr``, ``ripple`` or any 58-character alphabet)."""
    return _bignum_decode(data, _alphabet(alphabet, 58, "base58", BASE58_ALPHABETS), "base58")


def base62_encode(data: bytes, alphabet: str = "std") -> bytes:
    """Base62 as a big number, leading zero bytes kept as leading ``0`` characters (like Base58)."""
    return _bignum_encode(as_bytes(data), _alphabet(alphabet, 62, "base62", BASE62_ALPHABETS), "base62")


def base62_decode(data: Union[bytes, str], alphabet: str = "std") -> bytes:
    """Decode Base62 text (``std`` = 0-9A-Za-z, ``inverted`` = 0-9a-zA-Z, or any 62-character alphabet)."""
    return _bignum_decode(data, _alphabet(alphabet, 62, "base62", BASE62_ALPHABETS), "base62")


# ---------------------------------------------------------------------------
# Base85 family
# ---------------------------------------------------------------------------

def base85_encode(data: bytes) -> bytes:
    """Base85 with the RFC 1924 alphabet (Python's ``base64.b85encode``, also used by git)."""
    return base64.b85encode(as_bytes(data))


def base85_decode(data: Union[bytes, str]) -> bytes:
    """Decode RFC 1924 Base85 text."""
    text = _clean(data, "base85")
    try:
        return base64.b85decode(text)
    except (ValueError, binascii.Error) as exc:
        raise ParseError(f"invalid base85 text: {exc}") from None


def ascii85_encode(data: bytes, adobe: bool = False) -> bytes:
    """Ascii85 (``adobe=True`` adds the ``<~ ~>`` frame)."""
    if not isinstance(adobe, bool):
        raise CipherError("adobe must be true or false")
    return base64.a85encode(as_bytes(data), adobe=adobe)


def ascii85_decode(data: Union[bytes, str]) -> bytes:
    """Decode Ascii85 text; a ``<~ ... ~>`` frame is detected and removed."""
    text = _clean(data, "ascii85")
    adobe = text.startswith(b"<~") and text.endswith(b"~>")
    try:
        return base64.a85decode(text, adobe=adobe)
    except (ValueError, binascii.Error) as exc:
        raise ParseError(f"invalid ascii85 text: {exc}") from None


def z85_encode(data: bytes) -> bytes:
    """Z85 (ZeroMQ RFC 32); the input length must be a multiple of 4."""
    data = as_bytes(data)
    if len(data) % 4:
        raise ParseError(f"Z85 encodes multiples of 4 bytes, got {len(data)}")
    return base64.b85encode(data).translate(_B85_TO_Z85)


def z85_decode(data: Union[bytes, str]) -> bytes:
    """Decode Z85 text; its length must be a multiple of 5."""
    text = _clean(data, "z85")
    if len(text) % 5:
        raise ParseError(f"Z85 text must be a multiple of 5 characters, got {len(text)}")
    leftover = text.translate(None, Z85_ALPHABET.encode("ascii"))
    if leftover:
        raise ParseError(f"invalid z85 character {_show(leftover[0])} at offset {text.index(leftover[:1])}")
    try:
        return base64.b85decode(text.translate(_Z85_TO_B85))
    except (ValueError, binascii.Error) as exc:
        raise ParseError(f"invalid z85 text: {exc}") from None


# ---------------------------------------------------------------------------
# basE91
# ---------------------------------------------------------------------------

_B91_BYTES = BASE91_ALPHABET.encode("ascii")
_B91_VALUES = MappingProxyType({letter: index for index, letter in enumerate(_B91_BYTES)})


def base91_encode(data: bytes) -> bytes:
    """basE91 encoding (Joachim Henke's reference algorithm)."""
    data = as_bytes(data)
    out = bytearray()
    queue = bits = 0
    for byte in data:
        queue |= byte << bits
        bits += 8
        if bits > 13:
            value = queue & 8191
            if value > 88:
                queue >>= 13
                bits -= 13
            else:
                value = queue & 16383
                queue >>= 14
                bits -= 14
            out += bytes((_B91_BYTES[value % 91], _B91_BYTES[value // 91]))
    if bits:
        out.append(_B91_BYTES[queue % 91])
        if bits > 7 or queue > 90:
            out.append(_B91_BYTES[queue // 91])
    return bytes(out)


def base91_decode(data: Union[bytes, str]) -> bytes:
    """Decode basE91 text; any character outside the alphabet raises :class:`ParseError`."""
    text = _clean(data, "base91")
    out = bytearray()
    value = -1
    queue = bits = 0
    for position, char in enumerate(text):
        digit = _B91_VALUES.get(char)
        if digit is None:
            raise ParseError(f"invalid base91 character {_show(char)} at offset {position}")
        if value < 0:
            value = digit
            continue
        value += digit * 91
        queue |= value << bits
        bits += 13 if (value & 8191) > 88 else 14
        while True:
            out.append(queue & 0xFF)
            queue >>= 8
            bits -= 8
            if bits <= 7:
                break
        value = -1
    if value >= 0:
        out.append((queue | value << bits) & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------------------
# hex, UTF-16, escapes
# ---------------------------------------------------------------------------

def hex_decode_lenient(data: Union[bytes, str]) -> bytes:
    """Hex text with ``0x`` / ``\\x`` prefixes and separators (whitespace ``, : ; - . | _``) removed first."""
    raw = _text(data, "hex").rstrip(b"\x00")
    text = raw.replace(b"0x", b" ").replace(b"0X", b" ").replace(b"\\x", b" ").replace(b"\\X", b" ")
    text = text.translate(None, _HEX_SEPARATORS)
    leftover = text.translate(None, _HEX_DIGITS)
    if leftover:
        raise ParseError(f"invalid hex character {_show(leftover[0])} at offset {raw.index(leftover[:1])}")
    if len(text) % 2:
        raise ParseError(f"hex text has an odd number of digits ({len(text)})")
    return bytes.fromhex(text.decode("ascii"))


def utf16_narrow(data: bytes, endian: str = "little", strict: bool = True) -> bytes:
    """Keep the low byte of every UTF-16 code unit (UTF-16 text such as Base64 stored as ``wchar_t``).

    With ``strict`` a non-zero high byte raises :class:`ParseError`.  An odd
    trailing byte of little-endian data is kept (the lost high byte was zero).
    """
    data = as_bytes(data)
    endian = _choice(endian, "endian", _ENDIANS)
    if not isinstance(strict, bool):
        raise CipherError("strict must be true or false")
    low, high = (data[0::2], data[1::2]) if endian == "little" else (data[1::2], data[0::2])
    if endian == "big" and len(data) % 2:
        high = high[:-1]
    if strict:
        bad = high.translate(None, b"\x00")
        if bad:
            index = high.index(bad[:1])
            raise ParseError(f"UTF-16 unit {index} has a non-zero high byte 0x{bad[0]:02x}")
    return low


def utf16_widen(data: bytes, endian: str = "little") -> bytes:
    """Every byte as a UTF-16 code unit with a zero high byte (the inverse of :func:`utf16_narrow`)."""
    data = as_bytes(data)
    endian = _choice(endian, "endian", _ENDIANS)
    out = bytearray(2 * len(data))
    out[0 if endian == "little" else 1::2] = data
    return bytes(out)


def _hex_value(text: bytes, start: int, count: int) -> Optional[int]:
    digits = text[start:start + count]
    if len(digits) != count or digits.translate(None, _HEX_DIGITS):
        return None
    return int(digits, 16)


def _unicode_escape(text: bytes, position: int) -> Tuple[Optional[int], int]:
    """A ``\\uXXXX`` (with a following low surrogate) or ``\\u{X...}`` escape at ``position``."""
    if text[position + 2:position + 3] == b"{":
        end = text.find(b"}", position + 3, position + 10)
        value = _hex_value(text, position + 3, end - position - 3) if end > position + 3 else None
        return (value, end + 1) if value is not None and value <= 0x10FFFF else (None, position)
    value = _hex_value(text, position + 2, 4)
    if value is None:
        return None, position
    if 0xD800 <= value <= 0xDBFF and text[position + 6:position + 8] == b"\\u":
        low = _hex_value(text, position + 8, 4)
        if low is not None and 0xDC00 <= low <= 0xDFFF:
            return 0x10000 + ((value - 0xD800) << 10) + (low - 0xDC00), position + 12
    return value, position + 6


def unescape(data: bytes, style: str = "auto") -> bytes:
    """Resolve escapes: ``percent`` (``%XX``), ``c`` (``\\n \\xHH \\ooo`` ...), ``js`` (``\\xHH \\uXXXX \\u{...}``).

    ``auto`` accepts all of them.  ``\\u`` escapes become UTF-8; lone
    surrogates become U+FFFD.  Sequences that are not valid escapes are kept
    unchanged.
    """
    text = as_bytes(data)
    style = _choice(style, "style", _UNESCAPE_STYLES)
    percent = style in ("auto", "percent")
    backslash = style in ("auto", "c", "js")
    octal = style in ("auto", "c")
    unicode = style in ("auto", "js")
    out = bytearray()
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if percent and char == 0x25:
            value = _hex_value(text, position + 1, 2)
            if value is not None:
                out.append(value)
                position += 3
                continue
        elif backslash and char == 0x5C and position + 1 < length:
            following = text[position + 1]
            if following == 0x78:  # \x
                value = _hex_value(text, position + 2, 2)
                if value is not None:
                    out.append(value)
                    position += 4
                    continue
            elif unicode and following == 0x75:  # \u
                value, end = _unicode_escape(text, position)
                if value is not None:
                    if 0xD800 <= value <= 0xDFFF:
                        value = 0xFFFD
                    out += chr(value).encode("utf-8")
                    position = end
                    continue
            elif octal and 0x30 <= following <= 0x37:
                end = position + 1
                while end < min(length, position + 4) and 0x30 <= text[end] <= 0x37:
                    end += 1
                out.append(int(text[position + 1:end], 8) & 0xFF)
                position = end
                continue
            elif following in _C_ESCAPES:
                out.append(_C_ESCAPES[following])
                position += 2
                continue
        out.append(char)
        position += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# decompression
# ---------------------------------------------------------------------------

def _limited(output: bytes, what: str) -> bytes:
    if len(output) > MAX_OUTPUT_BYTES:
        raise ParseError(f"{what} output is larger than the limit of {MAX_OUTPUT_BYTES} bytes")
    return output


def _inflate(data: bytes, wbits: int) -> Tuple[Optional[bytes], str]:
    """``(output, "")`` or ``(None, problem)``; output over the size limit raises :class:`ParseError`."""
    decompressor = zlib.decompressobj(wbits)
    try:
        output = decompressor.decompress(data, MAX_OUTPUT_BYTES + 1)
    except zlib.error as exc:
        return None, str(exc).replace("Error -3 while decompressing data: ", "")
    _limited(output, "zlib")
    if not decompressor.eof:
        return None, "truncated"
    return output, ""


def zlib_decompress(data: bytes, format: str = "auto") -> bytes:
    """Inflate ``zlib``, ``gzip`` or ``raw`` deflate data.

    ``auto`` reads zlib and gzip data by their headers and falls back to raw
    deflate (as written by .NET ``DeflateStream`` or PHP ``gzdeflate``) when
    the data is not valid zlib or gzip data.
    """
    data = as_bytes(data)
    format = _choice(format, "format", tuple(_ZLIB_FORMATS))
    if not data:
        return b""
    output, problem = _inflate(data, _ZLIB_FORMATS[format])
    if output is not None:
        return output
    if format != "auto":
        raise ParseError(f"{format} data is truncated" if problem == "truncated" else f"invalid {format} data: {problem}")
    raw, raw_problem = _inflate(data, _ZLIB_FORMATS["raw"])
    if raw is not None:
        return raw
    if problem == "truncated":
        raise ParseError("zlib or gzip data is truncated")
    raise ParseError(f"neither zlib or gzip data ({problem}) nor raw deflate data ({raw_problem})")


def zlib_compress(data: bytes, format: str = "zlib", level: int = 9) -> bytes:
    """Deflate ``data`` as ``zlib``, ``gzip`` or ``raw`` (the inverse of :func:`zlib_decompress`)."""
    data = as_bytes(data)
    format = _choice(format, "format", ("zlib", "gzip", "raw"))
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 9:
        raise CipherError(f"level must be in the range 0..9, got {level!r}")
    compressor = zlib.compressobj(level, zlib.DEFLATED, _ZLIB_FORMATS[format])
    return compressor.compress(data) + compressor.flush()


def lzma_decompress(data: bytes, format: str = "auto") -> bytes:
    """Decompress ``xz`` or legacy ``alone`` (``.lzma``) data (``auto`` detects either)."""
    data = as_bytes(data)
    format = _choice(format, "format", _LZMA_FORMATS)
    if lzma is None:  # pragma: no cover - depends on the Python build
        raise CipherError("this Python has no lzma module")
    if not data:
        return b""
    kind = {"auto": lzma.FORMAT_AUTO, "xz": lzma.FORMAT_XZ, "alone": lzma.FORMAT_ALONE}[format]
    decompressor = lzma.LZMADecompressor(kind)
    try:
        output = decompressor.decompress(data, MAX_OUTPUT_BYTES + 1)
    except lzma.LZMAError as exc:
        raise ParseError(f"invalid lzma data: {exc}") from None
    _limited(output, "lzma")
    if not decompressor.eof:
        raise ParseError("lzma data is truncated")
    return output


def bz2_decompress(data: bytes) -> bytes:
    """Decompress bzip2 data."""
    data = as_bytes(data)
    if not data:
        return b""
    decompressor = bz2.BZ2Decompressor()
    try:
        output = decompressor.decompress(data, MAX_OUTPUT_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise ParseError(f"invalid bzip2 data: {exc}") from None
    _limited(output, "bzip2")
    if not decompressor.eof:
        raise ParseError("bzip2 data is truncated")
    return output


def lznt1_decompress(data: bytes) -> bytes:
    """Decompress LZNT1 data ([MS-XCA] 2.5, ``RtlDecompressBuffer`` with ``COMPRESSION_FORMAT_LZNT1``).

    Decoding stops at a zero chunk header or at the end of the data.
    """
    data = as_bytes(data)
    out = bytearray()
    position = 0
    while position + 2 <= len(data):
        header = int.from_bytes(data[position:position + 2], "little")
        position += 2
        if header == 0:
            break
        size = (header & 0x0FFF) + 1
        if position + size > len(data):
            raise ParseError(f"LZNT1 chunk at offset {position - 2} needs {size} bytes, "
                             f"only {len(data) - position} left")
        chunk = data[position:position + size]
        position += size
        if not header & 0x8000:
            out += chunk
        else:
            _lznt1_chunk(chunk, out)
        if len(out) > MAX_OUTPUT_BYTES:
            raise ParseError(f"LZNT1 output is larger than the limit of {MAX_OUTPUT_BYTES} bytes")
    return bytes(out)


def _lznt1_chunk(chunk: bytes, out: bytearray) -> None:
    start = len(out)
    index = 0
    while index < len(chunk):
        flags = chunk[index]
        index += 1
        for bit in range(8):
            if index >= len(chunk):
                return
            if not flags >> bit & 1:
                out.append(chunk[index])
                index += 1
                continue
            if index + 2 > len(chunk):
                raise ParseError("LZNT1 back-reference is truncated")
            token = int.from_bytes(chunk[index:index + 2], "little")
            index += 2
            produced = len(out) - start
            length_mask, offset_shift = 0x0FFF, 12
            scan = produced - 1
            while scan >= 0x10:
                length_mask >>= 1
                offset_shift -= 1
                scan >>= 1
            length = (token & length_mask) + 3
            offset = (token >> offset_shift) + 1
            if offset > produced:
                raise ParseError(f"LZNT1 back-reference {offset} points before the start of the chunk")
            source = len(out) - offset
            for step in range(length):
                out.append(out[source + step])

