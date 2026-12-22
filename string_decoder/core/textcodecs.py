"""More text encodings, escapes, UTF-16 conversion and decompression (standard library only).

Every decoder ignores ASCII whitespace and trailing NUL bytes where the
encoding allows it, and raises :class:`~.errors.ParseError` for input it
cannot decode; invalid parameters raise :class:`~.errors.CipherError`.
Output sizes are bounded: big-number encodings (Base58, Base62) accept at
most :data:`MAX_BIGNUM_BYTES`, decompressors stop at :data:`MAX_OUTPUT_BYTES`
and LZMA decoders may use at most :data:`MAX_LZMA_MEMORY` bytes of memory.

Each encoding follows its public description: Base58 with the alphabets
Bitcoin, Flickr and Ripple publish; Base85 (the RFC 1924 alphabet) and Ascii85
(with or without ``<~ ~>``) through Python's own ``base64`` module; Z85 as
specified in ZeroMQ RFC 32 (computed with ``base64.b85*`` and the Z85
alphabet); LZNT1 as documented in Microsoft's [MS-XCA] section 2.5.  No code
of other implementations is used.
"""

from __future__ import annotations

import base64
import binascii
import zlib
from types import MappingProxyType
from typing import Optional, Tuple, Union

from .ciphers import as_bytes
from .errors import CipherError, ParseError

try:  # some Python builds ship without _bz2
    import bz2
except ImportError:  # pragma: no cover - depends on the Python build
    bz2 = None  # type: ignore[assignment]

try:  # some embedded Python builds ship without _lzma
    import lzma
except ImportError:  # pragma: no cover - depends on the Python build
    lzma = None  # type: ignore[assignment]

__all__ = (
    "MAX_BIGNUM_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_LZMA_MEMORY",
    "BASE58_ALPHABETS",
    "BASE62_ALPHABETS",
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
# The decoder memory an xz or .lzma header may ask for (the dictionary size is read from the
# untrusted header).  ``xz -9`` streams need about 65 MiB, so this stays well above that.
MAX_LZMA_MEMORY = 256 * 1024 * 1024

BASE58_ALPHABETS = MappingProxyType({
    "bitcoin": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "flickr": "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
    "ripple": "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
})
BASE62_ALPHABETS = MappingProxyType({
    "std": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "inverted": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
})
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
# Concatenated streams: at most this many per input (a bad input fails instead of looping), fed in
# input windows that start small (cheap for many small streams) and grow (few calls for big ones).
_MAX_STREAMS = 4096
_FIRST_WINDOW = 4096
_LAST_WINDOW = 1 << 20
_PADDING_WINDOW = 1 << 16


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

def _limited(total: int, what: str) -> int:
    """``total`` (the output size so far); over the size limit raises :class:`ParseError`."""
    if total > MAX_OUTPUT_BYTES:
        raise ParseError(f"{what} output is larger than the limit of {MAX_OUTPUT_BYTES} bytes")
    return total


def _skip_padding(view: memoryview, position: int) -> int:
    """The offset of the first non-NUL byte at or after ``position`` (``len(view)`` if none)."""
    while position < len(view):
        piece = bytes(view[position:position + _PADDING_WINDOW])
        rest = piece.lstrip(b"\x00")
        position += len(piece) - len(rest)
        if rest:
            break
    return position


def _streams(data: bytes, new, errors, what: str, memory: str,
             magic: Optional[bytes]) -> Tuple[Optional[bytes], str, int]:
    """Decompress ``data`` and every further stream (gzip member, xz or bzip2 stream) after it.

    Returns ``(output, "", streams)``, or ``(None, problem, index)`` when stream ``index``
    (counted from 0) is invalid (``problem`` is the decoder's message) or ``"truncated"``.  NUL
    padding between and after streams is skipped (gzip and xz writers pad with zeros; C strings
    end with one).  Any other trailing data raises :class:`ParseError`: no stream and no byte is
    dropped silently.  Input is fed in growing windows of a memoryview, so a run of many small
    streams costs work in proportion to the data, not to the data times the stream count.
    """
    view = memoryview(data)
    parts = []
    total = 0
    position = 0
    count = 0
    while position < len(view):
        if count == _MAX_STREAMS:
            raise ParseError(f"{what} data has more than {_MAX_STREAMS} streams")
        decompressor = new()
        window = _FIRST_WINDOW
        while True:
            piece = view[position:position + window]
            try:
                output = decompressor.decompress(piece, MAX_OUTPUT_BYTES + 1 - total)
            except errors as exc:
                return None, str(exc), count
            except MemoryError:  # pragma: no cover - depends on the free memory of the host
                raise ParseError(memory) from None
            # below the length limit a decoder takes the whole piece; at it the size check raises
            total = _limited(total + len(output), what)
            parts.append(output)
            if decompressor.eof:
                position += len(piece) - len(decompressor.unused_data)
                break
            position += len(piece)
            if position >= len(view):
                return None, "truncated", count
            window = min(window * 2, _LAST_WINDOW)
        count += 1
        end = position
        position = _skip_padding(view, position)
        if position < len(view) and (magic is None or bytes(view[position:position + len(magic)]) != magic):
            raise ParseError(f"{len(view) - end} bytes of trailing data after the end of the {what} data")
    return b"".join(parts), "", count


def _inflate(data: bytes, wbits: int) -> Tuple[Optional[bytes], str]:
    """``(output, "")`` or ``(None, problem)``; output over the size limit raises :class:`ParseError`.

    Further gzip members (RFC 1952 section 2.2) are decompressed and appended; other trailing data
    and a bad later member raise :class:`ParseError`.
    """
    what = "raw deflate" if wbits < 0 else "zlib"
    output, problem, index = _streams(data, lambda: zlib.decompressobj(wbits), zlib.error, what,
                                      f"{what} data needs more memory than is available",
                                      None if wbits in (-15, 15) else b"\x1f\x8b")
    if output is not None:
        return output, ""
    problem = problem.replace("Error -3 while decompressing data: ", "")
    if index:
        raise ParseError(f"gzip member {index + 1} is truncated" if problem == "truncated"
                         else f"invalid gzip member {index + 1}: {problem}")
    return None, problem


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
    if lzma is None:
        raise CipherError("this Python has no lzma module")
    if not data:
        return b""
    kind = {"auto": lzma.FORMAT_AUTO, "xz": lzma.FORMAT_XZ, "alone": lzma.FORMAT_ALONE}[format]
    # memlimit bounds the dictionary the (untrusted) stream header may make liblzma allocate
    output, problem, _ = _streams(data, lambda: lzma.LZMADecompressor(kind, memlimit=MAX_LZMA_MEMORY),
                                  lzma.LZMAError, "lzma",
                                  f"lzma data needs more than {MAX_LZMA_MEMORY} bytes of decoder memory",
                                  None if format == "alone" else b"\xfd7zXZ\x00")
    if output is None:
        raise ParseError("lzma data is truncated" if problem == "truncated" else f"invalid lzma data: {problem}")
    return output


def bz2_decompress(data: bytes) -> bytes:
    """Decompress bzip2 data."""
    data = as_bytes(data)
    if bz2 is None:
        raise CipherError("this Python has no bz2 module")
    if not data:
        return b""
    output, problem, _ = _streams(data, bz2.BZ2Decompressor, (OSError, ValueError), "bzip2",
                                  "bzip2 data needs more memory than is available", b"BZh")
    if output is None:
        raise ParseError("bzip2 data is truncated" if problem == "truncated" else f"invalid bzip2 data: {problem}")
    return output


def lznt1_decompress(data: bytes) -> bytes:
    """Decompress LZNT1 data (``RtlDecompressBuffer`` with ``COMPRESSION_FORMAT_LZNT1``).

    The format is the one Microsoft documents in [MS-XCA] section 2.5: a
    sequence of chunks, each a 16-bit little-endian header (the low 12 bits
    hold the size of the chunk data minus one, bit 15 says whether the chunk
    is compressed) followed by its data.  Decoding stops at a zero header or
    at the end of the data.
    """
    data = as_bytes(data)
    out = bytearray()
    position = 0
    while len(data) - position >= 2:
        header = data[position] | (data[position + 1] << 8)
        if header == 0:
            break
        first = position + 2
        end = first + (header & 0x0FFF) + 1
        if end > len(data):
            raise ParseError(f"LZNT1 chunk at offset {position} needs {end - first} bytes, "
                             f"only {len(data) - first} left")
        if header & 0x8000:
            _lznt1_expand(data, first, end, out)
        else:
            out += data[first:end]
        if len(out) > MAX_OUTPUT_BYTES:
            raise ParseError(f"LZNT1 output is larger than the limit of {MAX_OUTPUT_BYTES} bytes")
        position = end
    return bytes(out)


def _lznt1_expand(data: bytes, position: int, end: int, out: bytearray) -> None:
    """Append the output of the compressed chunk ``data[position:end]`` to ``out``.

    The chunk is a series of groups: a tag byte, then up to eight items, a
    literal byte for each clear tag bit (least significant bit first) and a
    16-bit little-endian copy token for each set bit.  A copy token holds the
    distance back (minus one) in its high bits and the length (minus three) in
    its low bits; the distance takes as many bits as the chunk output so far
    needs, at least four.
    """
    chunk_start = len(out)
    while position < end:
        tags = data[position]
        position += 1
        for item in range(8):
            if position >= end:
                return
            if not (tags >> item) & 1:
                out.append(data[position])
                position += 1
                continue
            if end - position < 2:
                raise ParseError("LZNT1 back-reference is truncated")
            token = data[position] | (data[position + 1] << 8)
            position += 2
            produced = len(out) - chunk_start
            distance_bits = min(16, max(4, (produced - 1).bit_length()))
            length_bits = 16 - distance_bits
            distance = (token >> length_bits) + 1
            length = (token & ((1 << length_bits) - 1)) + 3
            if distance > produced:
                raise ParseError(f"LZNT1 back-reference {distance} points before the start of the chunk")
            source = len(out) - distance
            if distance >= length:
                out += out[source:source + length]
            else:  # the copy overlaps its own output: the last `distance` bytes repeat
                pattern = bytes(out[source:])
                out += (pattern * (length // distance + 1))[:length]
