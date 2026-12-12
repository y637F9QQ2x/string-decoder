"""Plausibility scoring for decoded bytes.

:func:`score_plaintext` combines several measurements into a score between 0
and 1 (higher means "looks like a real string"):

* :func:`printable_ratio` - share of printable characters (dominant factor);
  control characters inside the text cost extra;
* :func:`detect_utf16` - UTF-16LE and UTF-16BE text is decoded before it is
  measured: mostly ASCII-range text, and text whose other characters all come
  from one writing system (Cyrillic, Greek, Chinese, Japanese, Korean, ...);
* :func:`~.textmodel.language_score` - how typical the character transitions
  are (a bigram model of decoded strings), together with the English
  letter-pair and letter-frequency fit of :func:`english_bigram_score` and
  :func:`english_letter_score` (statistics computed from the module's own
  English sample text, :data:`~.textmodel.PROSE`);
* Chinese, Japanese and Korean text: the share of common characters (the
  first-level Hanzi of GB 2312, the first-level Kanji of JIS X 0208, the
  frequent characters of Big5, the Hangul syllables of KS X 1001 and all
  Kana, enumerated at import time with Python's own codecs - no character
  list is stored); letters of another non-Latin script get a fixed share of
  the language credit;
* :func:`entropy` - Shannon entropy in bits per byte; long strings with
  random-looking byte distributions are penalised.

Smaller factors penalise what wrong keys tend to produce: punctuation-heavy
text and many different punctuation characters, unbalanced brackets, the
characters ``~ ^ ` |``, many upper-case letters, upper-case letters wedged
between a lower-case letter and a digit or symbol, digits scattered through
words (hex strings are exempt), words that mix scripts, runs of one to three
distinct characters, characters that repeat at a fixed distance (a constant
column, the trace of a wrong repeating key), very short strings and non-ASCII
UTF-8.  Finally,
typical decoded-string tokens (URL schemes, Windows paths, registry roots,
file extensions, module and API names, printf format specifiers, IPv4
addresses) and known words (:func:`~.textmodel.known_word_share`) raise the
score, unknown words lower it a little.

Trailing NUL bytes (C string terminators) are ignored.  The score is rounded
to six decimals so results are identical across platforms.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import Optional, Tuple, Union

from .ciphers import as_bytes
from .textmodel import PROSE, language_score, word_letters

__all__ = (
    "DEFAULT_THRESHOLD",
    "MAX_SCORED_BYTES",
    "ENGLISH_BIGRAMS",
    "ENGLISH_BIGRAM_SHARE",
    "ENGLISH_LETTER_FREQUENCIES",
    "ScoreDetails",
    "printable_ratio",
    "is_utf16le",
    "is_utf16be",
    "detect_utf16",
    "script_of",
    "common_cjk_share",
    "english_bigram_score",
    "english_letter_score",
    "token_matches",
    "entropy",
    "decode_text",
    "score_details",
    "score_plaintext",
    "is_plausible",
)

DEFAULT_THRESHOLD = 0.5
#: Only this many leading bytes are analysed (scores and UTF-16 detection of longer data use the prefix).
MAX_SCORED_BYTES = 1 << 16

_ALPHABET = "abcdefghijklmnopqrstuvwxyz"
_COMMON_PAIRS = 50


def _letter_statistics() -> Tuple["MappingProxyType[str, float]", frozenset, float]:
    """Letter frequencies (percent), the most frequent letter pairs and their share, all from ``PROSE``.

    Only ASCII letters count (case-folded); a pair is two adjacent letters.
    Every letter gets half a count more, so a letter the sample lacks is rare
    rather than impossible.  Pairs with the same count are taken in
    alphabetical order.
    """
    letters: Counter = Counter()
    pairs: Counter = Counter()
    for line in PROSE.split("\n"):
        previous = ""
        for char in line.lower():
            if "a" <= char <= "z":
                letters[char] += 1
                if previous:
                    pairs[previous + char] += 1
                previous = char
            else:
                previous = ""
    total = sum(letters.values()) + 0.5 * len(_ALPHABET)
    frequencies = MappingProxyType({
        letter: round(100.0 * (letters[letter] + 0.5) / total, 3) for letter in _ALPHABET
    })
    ranked = sorted(pairs.items(), key=lambda item: (-item[1], item[0]))[:_COMMON_PAIRS]
    share = round(sum(count for _, count in ranked) / sum(pairs.values()), 3)
    return frequencies, frozenset(pair for pair, _ in ranked), share


_FREQUENCIES, _PAIRS, _PAIR_SHARE = _letter_statistics()
#: The 50 most frequent letter pairs (bigrams) of the English sample text :data:`~.textmodel.PROSE`.
ENGLISH_BIGRAMS = _PAIRS
#: Share of all letter pairs of that sample that are in :data:`ENGLISH_BIGRAMS`.
ENGLISH_BIGRAM_SHARE = _PAIR_SHARE
#: Relative frequency (percent) of the letters in the English sample text :data:`~.textmodel.PROSE`.
ENGLISH_LETTER_FREQUENCIES = _FREQUENCIES
_LETTER_TOTAL = sum(ENGLISH_LETTER_FREQUENCIES.values())
_LETTER_LOG = MappingProxyType({
    letter: math.log(value / _LETTER_TOTAL) for letter, value in ENGLISH_LETTER_FREQUENCIES.items()
})
# mean log-probability per letter: of English text (expected value) and of uniformly random letters
_ENGLISH_MEAN_LOG = sum((value / _LETTER_TOTAL) * _LETTER_LOG[letter] for letter, value in ENGLISH_LETTER_FREQUENCIES.items())
_RANDOM_MEAN_LOG = sum(_LETTER_LOG.values()) / len(_LETTER_LOG)

_PRINTABLE_BYTES = bytes(range(0x20, 0x7F)) + b"\t\n\r"
_TEXT_CONTROLS = frozenset("\t\n\r")
_MIN_UTF16_UNITS = 2
_UTF16_ASCII_SHARE = 0.75
# Chinese, Japanese and Korean text: at most this share of its characters may be uncommon ones (rounded down, so
# that up to four characters must all be common)
_MAX_UNCOMMON_SHARE = 0.2
# a wrong single-byte key turns ASCII UTF-16 into units sharing one high byte: rejected when the ASCII text behind
# them reads this well (any printable ASCII for up to _IMAGE_SHORT units, too short for a language model)
_IMAGE_LANGUAGE = 0.5
_IMAGE_MIN_UNITS = 2
_IMAGE_SHORT = 3
# 8-bit text read as UTF-16 lands in the CJK block; real non-ASCII UTF-16 has few printable ASCII bytes
_MAX_ASCII_BYTES_IN_WIDE = 0.9
_ASCII_TEXT_BYTES = bytes(range(0x20, 0x7F))
_FULL_WEIGHT_PAIRS = 4
_FULL_WEIGHT_LETTERS = 6
# random bytes decode as valid multi-byte UTF-8 now and then; real non-ASCII text needs a bit more support
_UTF8_FACTOR = 0.9
_RARE_PUNCTUATION = frozenset("~^`|")
_UPPER_PENALTY = 0.1
_MIXING_PENALTY = 0.6
_DIVERSITY_MIN_LENGTH = 6
_MIXING_ALLOWANCE = 0.1
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
# punctuation weights: path, URL and identifier characters are cheap, rarely used ones expensive
_PUNCT_WEIGHTS = MappingProxyType({
    **{char: 0.1 for char in "./\\:_-%"},
    **{char: 0.4 for char in ",;()=?&@'\"[]{}#!+*"},
    **{char: 0.8 for char in "<>$~^`|"},
})
_PUNCT_ALLOWANCE = 0.12
_PUNCT_SLOPE = 1.6
_PUNCT_FLOOR = 0.35
_DISTINCT_PUNCT_ALLOWANCE = 5
_DISTINCT_PUNCT_STEP = 0.06
_BRACKETS = MappingProxyType({")": "(", "]": "[", "}": "{"})
_BRACKET_PENALTY = 0.1
_CASE_ANOMALY_PENALTY = 0.1
_MAX_PENALISED = 3
_CONTROL_EXPONENT = 3
_MIXED_SCRIPT_PENALTY = 0.5
_FOREIGN_LANGUAGE_CREDIT = 0.5
_FOREIGN_MIN_LETTERS = 3
_TOKEN_BONUS = 0.12
_TOKEN_BONUS_MAX = 0.3
# known words close this share of the gap to 1.0, unknown ones cost up to _UNKNOWN_WORD_PENALTY of the score (full
# weight from eight letters in words of three letters or more)
_WORD_BONUS = 0.5
_UNKNOWN_WORD_PENALTY = 0.2
_FULL_WEIGHT_WORD_LETTERS = 8
# UTF-16 Chinese, Japanese and Korean text ranks a little below equally good Latin-script text (a wrong single-byte
# key on two ASCII characters can give two common ideographs)
_LARGE_SCRIPT_FACTOR = 0.9
_CJK_LENGTH_BASE = 0.45
_CJK_LENGTH_STEP = 0.1
# 7-bit data (every byte below 0x80) is what ASCII text XOR an ASCII key gives, and about one such unit in eight is
# a common ideograph.  Only one common ideograph in three has two 7-bit bytes, so UTF-16 Chinese and Japanese text
# that is all 7-bit loses confidence with every ideograph from the third on: about 4% of real three-character and
# 0.1% of real six-character texts are all 7-bit (Kana is exempt: Hiragana units are mostly 7-bit)
_SEVEN_BIT_FREE = 2
_SEVEN_BIT_STEP = 0.15
_SEVEN_BIT_FLOOR = 0.4
# language credit: weights of letter frequencies, English letter pairs and the transition model
_UNIGRAM_WEIGHT = 0.15
_BIGRAM_WEIGHT = 0.15
_MODEL_WEIGHT = 0.7
_FULL_WEIGHT_TRANSITIONS = 8
# text whose transitions read worse than this costs up to _MODEL_PENALTY of the score
_MODEL_TARGET = 0.75
_MODEL_PENALTY = 0.35
# characters equal to the one d positions earlier: English text has about 7%; more costs score
_REPEAT_ALLOWANCE = 0.2
_REPEAT_SLOPE = 1.0
_REPEAT_FLOOR = 0.5
_REPEAT_MIN_COMPARISONS = 10
_REPEAT_MIN_MATCHES = 4
_REPEAT_DISTANCES = range(2, 9)

# Unicode blocks used for script detection: (first, last, script name, large block)
_BLOCKS: Tuple[Tuple[int, int, str, bool], ...] = (
    (0x0041, 0x024F, "latin", False),
    (0x0370, 0x03FF, "greek", False),
    (0x0400, 0x045F, "cyrillic", False),
    (0x0490, 0x052F, "cyrillic", False),
    (0x0530, 0x058F, "armenian", False),
    (0x0590, 0x05FF, "hebrew", False),
    (0x0600, 0x06FF, "arabic", False),
    (0x0900, 0x097F, "devanagari", False),
    (0x0E00, 0x0E7F, "thai", False),
    (0x10A0, 0x10FF, "georgian", False),
    (0x1E00, 0x1EFF, "latin", False),
    (0x3040, 0x30FF, "kana", True),
    (0x3400, 0x4DBF, "cjk", True),
    (0x4E00, 0x9FFF, "cjk", True),
    (0xAC00, 0xD7AF, "hangul", True),
    (0xFF66, 0xFF9F, "kana", True),
)
_LARGE_SCRIPTS = frozenset(name for _, _, name, large in _BLOCKS if large)
# Japanese text mixes Kana and ideographs, even in one word; Korean text is written in Hangul
_EAST_ASIAN_FAMILIES = frozenset({"cjk", "hangul"})
# punctuation and spaces that any script's text may contain (Latin-1 symbols, general and CJK punctuation,
# full-width forms)
_NEUTRAL: Tuple[Tuple[int, int], ...] = ((0x00A0, 0x00BF), (0x00D7, 0x00D7), (0x00F7, 0x00F7), (0x2010, 0x2027),
                                         (0x2030, 0x205E), (0x3000, 0x303F), (0xFF00, 0xFF65))

_TOKEN_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("url", re.compile(r"(?i)\b(?:https?|ftp|wss?|file)://")),
    ("path", re.compile(r"(?i)(?:\b[a-z]:\\|\\\\[\w.$-]+\\|%(?:appdata|temp|tmp|systemroot|windir|programdata|"
                        r"userprofile|localappdata)%)")),
    ("registry", re.compile(r"(?i)\b(?:hkey_(?:local_machine|current_user|classes_root|users|current_config)|hklm|"
                            r"hkcu|software\\(?:microsoft|classes|wow6432node|policies)|system\\currentcontrolset)\b")),
    ("file", re.compile(r"(?i)\w\.(?:dll|exe|sys|bat|cmd|ps1|vbs|js|php|aspx?|jsp|html?|txt|log|dat|tmp|ini|cfg|"
                        r"json|xml|zip|rar|7z|docx?|xlsx?|pdf|lnk|scr|drv|ocx|cpl|bin|db|onion)\b")),
    ("format", re.compile(r"%[-+ 0#]{0,3}(?:\d{1,3}|\*)?(?:\.\d{1,3})?(?:ll|l|h|hh|I64|I32|z|j)?[sSdiuxXcpfgeolw]")),
    ("module", re.compile(r"(?i)\b(?:kernel32|kernelbase|ntdll|user32|advapi32|ws2_32|wininet|winhttp|shell32|"
                          r"ole32|oleaut32|crypt32|msvcrt|urlmon|iphlpapi|psapi|shlwapi|gdi32|comctl32|rpcrt4|"
                          r"secur32|netapi32|dnsapi|bcrypt|ncrypt|wtsapi32|userenv|version|mpr|dbghelp)\b")),
    ("api", re.compile(r"\b(?:Nt|Zw|Rtl|Ldr|Get|Set|Create|Open|Close|Read|Write|Reg|Virtual|Load|Free|Find|Delete|"
                       r"Query|Crypt|Internet|Http|WinHttp|WSA|Shell|Is|Enum|Process|Thread|Heap|Map|Unmap|Adjust|"
                       r"Lookup|Wait|Terminate|Exit|Connect|Send|Recv|Copy|Move|Duplicate|Resume|Suspend|"
                       r"Allocate|Protect|Write|Inject)[A-Z][A-Za-z0-9]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("word", re.compile(r"(?i)\b(?:mozilla|user-agent|content-type|content-length|cmd\.exe|powershell|"
                        r"currentversion|system32|syswow64|appdata|svchost|rundll32|regsvr32|schtasks|explorer|"
                        r"windows|microsoft|software|password|username|cookie|accept-language|application/)")),
)


@dataclass(frozen=True)
class ScoreDetails:
    """The measurements behind a score."""

    score: float
    printable: float
    utf16le: bool
    bigram: float
    entropy: float
    length: int
    encoding: str


def printable_ratio(data: bytes) -> float:
    """Share of bytes that are printable ASCII, tab, CR or LF (0.0 for empty input)."""
    data = as_bytes(data)
    if not data:
        return 0.0
    unprintable = len(data.translate(None, _PRINTABLE_BYTES))
    return (len(data) - unprintable) / len(data)


def entropy(data: bytes) -> float:
    """Shannon entropy of the byte distribution in bits per byte (0.0 .. 8.0)."""
    data = as_bytes(data)
    if not data:
        return 0.0
    total = len(data)
    value = -sum((count / total) * math.log2(count / total) for count in Counter(data).values())
    return max(0.0, value)


def _utf16_units(data: bytes, big: bool = False) -> bytes:
    """``data`` cut to whole UTF-16 code units, trailing NUL units removed.

    For little-endian data an odd trailing byte is kept as the low byte of a
    final unit (the high NUL byte of the last character is often lost when a
    selection ends early); for big-endian data it is dropped.
    """
    if len(data) % 2:
        data = data[:-1] if big else data + b"\x00"
    end = len(data)
    while end >= 2 and data[end - 2:end] == b"\x00\x00":
        end -= 2
    return data[:end]


def _codec_characters(codec: str, leads: range, trails: Tuple[int, ...]) -> frozenset:
    """Characters of the rows ``leads`` of a double-byte national character set."""
    characters = set()
    for lead in leads:
        for trail in trails:
            try:
                characters.add(bytes((lead, trail)).decode(codec))
            except UnicodeDecodeError:
                pass
    return frozenset(characters)


def _common_east_asian() -> frozenset:
    """Common Hanzi, Kanji and Hangul syllables, and every Kana character.

    The first-level Hanzi of GB 2312 (3,755 characters, simplified Chinese),
    the first-level Kanji of JIS X 0208 (2,965), the frequently used
    characters of Big5 (5,401, traditional Chinese; A440..C67E) and the
    2,350 Hangul syllables of KS X 1001: the national standards chose them
    by frequency of use, and together they cover nearly all everyday text.
    """
    rows = tuple(range(0xA1, 0xFF))
    big5 = _codec_characters("big5", range(0xA4, 0xC7), tuple(range(0x40, 0x7F)) + rows)
    big5 = frozenset(char for char in big5 if char.encode("big5") <= b"\xc6\x7e")
    kana = frozenset(chr(code) for code in (*range(0x3041, 0x3097), *range(0x309B, 0x309F), *range(0x30A1, 0x30FB),
                                            *range(0x30FC, 0x30FF), *range(0xFF66, 0xFFA0)))
    return (_codec_characters("gb2312", range(0xB0, 0xD8), rows) | _codec_characters("euc_jp", range(0xB0, 0xD0), rows)
            | big5 | _codec_characters("euc_kr", range(0xB0, 0xC9), rows) | kana)


_COMMON_EAST_ASIAN = _common_east_asian()


def _family(script: str) -> str:
    """Writing system of a script: Kana and ideographs are one (``cjk``: Chinese and Japanese)."""
    return "cjk" if script == "kana" else script


def _east_asian(char: str) -> bool:
    block = _block_of(ord(char))
    return block is not None and block[1]


def common_cjk_share(text: str) -> Optional[float]:
    """Share of the Chinese, Japanese and Korean characters in ``text`` that are common ones (None without any)."""
    east_asian = [char for char in text if _east_asian(char)]
    if not east_asian:
        return None
    return sum(1 for char in east_asian if char in _COMMON_EAST_ASIAN) / len(east_asian)


def _ascii_image(units: bytes, short: bool) -> bool:
    """True when one byte of every unit is the same non-zero value V and the other bytes XOR V read as ASCII text.

    That is what a wrong single-byte key makes of ASCII UTF-16 text (read in
    either byte order).  The text must read as text
    (:func:`~.textmodel.language_score`); with ``short``, any printable ASCII
    text of up to three units counts too (too short for a language model).
    """
    count = len(units) // 2
    if count < _IMAGE_MIN_UNITS:
        return False
    for shared, other in ((0, 1), (1, 0)):
        values = set(units[shared::2])
        if len(values) != 1:
            continue
        (value,) = values
        preimage = bytes(byte ^ value for byte in units[other::2])
        if value == 0 or not all(0x20 <= byte < 0x7F for byte in preimage):
            continue
        if (short and count <= _IMAGE_SHORT) or language_score(preimage.decode("ascii")) >= _IMAGE_LANGUAGE:
            return True
    return False


_NEUTRAL_CODES = frozenset(code for first, last in _NEUTRAL for code in range(first, last + 1))


def _neutral(code: int) -> bool:
    return code in _NEUTRAL_CODES


def _block_of(code: int) -> Optional[Tuple[str, bool]]:
    for first, last, name, large in _BLOCKS:
        if first <= code <= last:
            return name, large
    return None


def script_of(char: str) -> str:
    """Script name of a letter (``latin``, ``cyrillic``, ``cjk``, ...), ``other`` for letters outside the table."""
    block = _block_of(ord(char))
    return block[0] if block else "other"


def _ascii_utf16(units: bytes, big: bool) -> bool:
    count = len(units) // 2
    high, low = (0, 1) if big else (1, 0)
    if units[high::2].count(0) < _UTF16_ASCII_SHARE * count:
        return False  # quick reject: too few zero high bytes
    ascii_units = sum(
        1 for index in range(0, len(units), 2) if units[index + high] == 0 and 0x20 <= units[index + low] < 0x7F
    )
    return ascii_units / count >= _UTF16_ASCII_SHARE


def _utf16_text(data: bytes, big: bool, ascii_only: bool) -> bool:
    units = _utf16_units(as_bytes(data)[:MAX_SCORED_BYTES], big)
    count = len(units) // 2
    if count < _MIN_UTF16_UNITS:
        return False
    if ascii_only and not _ascii_utf16(units, big):
        return False
    try:
        text = units.decode("utf-16-be" if big else "utf-16-le")
    except UnicodeDecodeError:
        return False
    if not all(char.isprintable() or char in _TEXT_CONTROLS for char in text):
        return False
    if ascii_only:
        return True
    foreign = [char for char in text if ord(char) >= 0x80 and not _neutral(ord(char))]
    if not foreign:
        return False
    # 8-bit text is not UTF-16: all printable ASCII ("one" plus its terminator), or nearly so.  Hiragana is the
    # exception: its units are nearly all printable bytes too (0x30 and a letter), so text whose non-ASCII
    # characters are all Kana only must not read as 8-bit text
    narrow = units.rstrip(b"\x00")
    if not narrow.translate(None, _ASCII_TEXT_BYTES):
        return False
    if printable_ratio(units) >= _MAX_ASCII_BYTES_IN_WIDE:
        kana = all((_block_of(ord(char)) or ("", False))[0] == "kana" for char in foreign)
        if not kana or language_score(units.decode("latin-1")) >= _IMAGE_LANGUAGE:
            return False
    blocks = {_block_of(ord(char)) for char in foreign}
    if None in blocks:
        return False
    scripts = {block[0] for block in blocks if block is not None}
    if len({_family(name) for name in scripts}) != 1:
        return False  # Cyrillic and Greek together (and the like) are not one writing system
    if _family(next(iter(scripts))) in _EAST_ASIAN_FAMILIES:
        # thousands of code points look alike in random data: (nearly) all characters must be common ones
        east_asian = [char for char in text if _east_asian(char)]
        uncommon = sum(1 for char in east_asian if char not in _COMMON_EAST_ASIAN)
        if uncommon > int(_MAX_UNCOMMON_SHARE * len(east_asian)) or _ascii_image(units, True):
            return False
    elif _ascii_image(units, False):
        # Cyrillic, Armenian, Latin extensions...: real words rarely turn into English under one XOR value, but
        # short words often turn into some printable ASCII, so only text that reads as text is rejected
        return False
    return sum(1 for char in foreign if char.isalpha()) * 2 >= len(foreign)


def is_utf16le(data: bytes) -> bool:
    """True for UTF-16LE text that is mostly ASCII-range characters.

    At least two code units (after removing trailing NUL units), at least 75%
    of them printable ASCII with a zero high byte, valid UTF-16, and every
    character printable or whitespace.  Only the first
    :data:`MAX_SCORED_BYTES` bytes are examined.  :func:`detect_utf16` also
    recognises big-endian and non-ASCII text.
    """
    return _utf16_text(data, False, True)


def is_utf16be(data: bytes) -> bool:
    """True for UTF-16BE text that is mostly ASCII-range characters (as :func:`is_utf16le`)."""
    return _utf16_text(data, True, True)


def detect_utf16(data: bytes) -> Optional[str]:
    """``"utf-16le"``, ``"utf-16be"`` or None.

    Mostly-ASCII text (as :func:`is_utf16le`) is tried first, little-endian
    before big-endian.  Otherwise the text qualifies when every non-ASCII
    character comes from one writing system - one Unicode block of a known
    script (Latin extensions, Greek, Cyrillic, Armenian, Hebrew, Arabic,
    Devanagari, Thai, Georgian, Hangul), or Chinese and Japanese (CJK
    ideographs and Kana, which may be mixed) - at least half of them are
    letters and fewer than 90% of the bytes are printable ASCII (8-bit text is
    not UTF-16).  Chinese, Japanese and Korean text must also consist of
    common characters (see :func:`common_cjk_share`; one in five may be
    uncommon, none in text of up to four characters), and is rejected when all
    units share one high byte H and the low bytes XOR H read as ASCII text
    (what a wrong single-byte key makes of ASCII UTF-16).
    """
    data = as_bytes(data)
    if is_utf16le(data):
        return "utf-16le"
    if is_utf16be(data):
        return "utf-16be"
    if _utf16_text(data, False, False):
        return "utf-16le"
    if _utf16_text(data, True, False):
        return "utf-16be"
    return None


def _bigram_counts(text: str) -> Tuple[int, int]:
    """``(hits, pairs)``: adjacent ASCII-letter pairs and how many are common English bigrams."""
    pairs = 0
    hits = 0
    previous = ""
    for char in text.lower():
        if "a" <= char <= "z":
            if previous:
                pairs += 1
                if previous + char in ENGLISH_BIGRAMS:
                    hits += 1
            previous = char
        else:
            previous = ""
    return hits, pairs


def english_bigram_score(data: Union[bytes, str]) -> float:
    """Common-English-bigram coverage of the letter pairs in ``data``, scaled to 0..1.

    Only pairs of adjacent ASCII letters count (case-insensitive).  English
    prose scores about 1.0, random letters about 0.13, text without letter
    pairs 0.0.
    """
    text = data if isinstance(data, str) else as_bytes(data).decode("latin-1")
    hits, pairs = _bigram_counts(text)
    if not pairs:
        return 0.0
    return min(1.0, (hits / pairs) / ENGLISH_BIGRAM_SHARE)


def english_letter_score(data: Union[bytes, str]) -> float:
    """How English-like the letter frequencies of ``data`` are, from 0 (random letters or worse) to 1.

    The mean log-probability of the ASCII letters under the English letter
    distribution, scaled so that uniformly random letters score 0 and the
    English average scores 1 (clamped).  Text without letters scores 0.
    """
    text = data if isinstance(data, str) else as_bytes(data).decode("latin-1")
    logs = [_LETTER_LOG[char] for char in text.lower() if "a" <= char <= "z"]
    if not logs:
        return 0.0
    mean = sum(logs) / len(logs)
    return min(1.0, max(0.0, (mean - _RANDOM_MEAN_LOG) / (_ENGLISH_MEAN_LOG - _RANDOM_MEAN_LOG)))


def token_matches(text: str) -> Tuple[str, ...]:
    """Kinds of typical decoded-string tokens found in ``text`` (``url``, ``path``, ``format``, ...)."""
    if not isinstance(text, str):
        return ()
    return tuple(name for name, pattern in _TOKEN_PATTERNS if pattern.search(text))


def decode_text(data: bytes) -> Tuple[str, str]:
    """Best-effort text for ``data`` and its encoding.

    The encoding is ``ascii``, ``utf-8``, ``utf-16le``, ``utf-16be`` or
    ``binary``.  Trailing NUL bytes are dropped.  ``binary`` text maps every
    byte to the code point of the same value (Latin-1).  UTF-16 is detected on
    the first :data:`MAX_SCORED_BYTES` bytes; invalid units after them become
    U+FFFD.
    """
    data = as_bytes(data)
    wide = detect_utf16(data)
    if wide is not None:
        big = wide == "utf-16be"
        return _utf16_units(data, big).decode(wide, "replace"), wide
    body = data.rstrip(b"\x00")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("latin-1"), "binary"
    return text, ("ascii" if text.isascii() else "utf-8")


def _mixing(text: str) -> float:
    """Share of adjacent character pairs that switch between an ASCII letter and a digit."""
    if len(text) < 2:
        return 0.0
    switches = sum(
        1 for first, second in zip(text, text[1:])
        if (first in _ASCII_DIGITS and second in _ASCII_LETTERS) or (first in _ASCII_LETTERS and second in _ASCII_DIGITS)
    )
    return switches / (len(text) - 1)


def _hex_like(text: str) -> bool:
    return all(char in _HEX_CHARS or not char.isalnum() for char in text)


def _unbalanced(text: str) -> int:
    """Number of brackets without a partner, plus one for an odd number of double quotes."""
    stack = []
    unmatched = 0
    for char in text:
        if char in "([{":
            stack.append(char)
        elif char in _BRACKETS:
            if stack and stack[-1] == _BRACKETS[char]:
                stack.pop()
            else:
                unmatched += 1
    return unmatched + len(stack) + (text.count('"') % 2)


def _case_anomalies(text: str) -> int:
    """Upper-case letters wedged between a lower-case letter and a digit, symbol or the end.

    ``fuR&`` or ``ouT1`` are typical of wrong keys; API suffixes such as the
    ``A`` of ``RegOpenKeyExA`` are not counted.
    """
    count = 0
    for index in range(1, len(text)):
        char = text[index]
        if not char.isupper() or not text[index - 1].islower():
            continue
        following = text[index + 1] if index + 1 < len(text) else ""
        if following.isalpha() or following.isspace():
            continue
        if char in "AW" and not following.isalnum():
            continue
        count += 1
    return count


def _words(text: str):
    word = []
    for char in text:
        if char.isalpha():
            word.append(char)
        elif word:
            yield word
            word = []
    if word:
        yield word


def _script_stats(text: str) -> Tuple[int, int, Optional[str]]:
    """``(mixed words, words, dominant non-Latin writing system)`` for the letters of ``text``.

    Kana and ideographs are one writing system (``cjk``); it and Hangul need
    only one letter to dominate (one ideograph is a word).
    """
    mixed = 0
    words = 0
    foreign: Counter = Counter()
    for word in _words(text):
        words += 1
        families = [_family(script_of(char)) for char in word]
        if len(set(families)) > 1:
            mixed += 1
        foreign.update(family for family in families if family != "latin")
    dominant = None
    if foreign:
        family, letters = foreign.most_common(1)[0]
        if letters >= (1 if family in _EAST_ASIAN_FAMILIES else _FOREIGN_MIN_LETTERS):
            dominant = family
    return mixed, words, dominant


def _repetition(text: str) -> float:
    """Largest share of characters equal to the character d positions later, d in 2..8.

    A wrong key byte on the zero high bytes of UTF-16 text (or on any constant
    column) makes every d-th character the same.  Spaces do not count, and a
    distance needs at least :data:`_REPEAT_MIN_COMPARISONS` character pairs and
    :data:`_REPEAT_MIN_MATCHES` equal ones (short text repeats by chance).
    """
    best = 0.0
    for distance in _REPEAT_DISTANCES:
        comparisons = len(text) - distance
        if comparisons < _REPEAT_MIN_COMPARISONS:
            break
        same = sum(1 for first, second in zip(text, text[distance:]) if first == second and not first.isspace())
        if same >= _REPEAT_MIN_MATCHES:
            best = max(best, same / comparisons)
    return best


def _seven_bit_factor(data: bytes, text: str, encoding: str) -> float:
    """Confidence left to UTF-16 ideograph text whose bytes are all 7-bit (see :data:`_SEVEN_BIT_STEP`)."""
    if not encoding.startswith("utf-16") or any(byte >= 0x80 for byte in _utf16_units(data, encoding == "utf-16be")):
        return 1.0
    ideographs = sum(1 for char in text if script_of(char) == "cjk")
    return max(_SEVEN_BIT_FLOOR, 1.0 - _SEVEN_BIT_STEP * max(0, ideographs - _SEVEN_BIT_FREE))


def score_details(data: bytes) -> ScoreDetails:
    """Score ``data`` (its first :data:`MAX_SCORED_BYTES` bytes) and return the measurements."""
    data = as_bytes(data)[:MAX_SCORED_BYTES]
    text, encoding = decode_text(data)
    length = len(text)
    if length == 0:
        return ScoreDetails(0.0, 0.0, False, 0.0, 0.0, 0, encoding)
    if encoding == "binary":
        raw = data.rstrip(b"\x00")
        printable = printable_ratio(raw)
        measured = raw
    else:
        printable = sum(1 for char in text if char.isprintable() or char in _TEXT_CONTROLS) / length
        measured = text.encode("utf-8")
    alnum = sum(1 for char in text if char.isalnum()) / length
    rare = sum(1 for char in text if char in _RARE_PUNCTUATION) / length
    letters = sum(1 for char in text if char.isalpha())
    upper = sum(1 for char in text if char.isupper()) / letters if letters else 0.0
    hits, pairs = _bigram_counts(text)
    bigram = min(1.0, (hits / pairs) / ENGLISH_BIGRAM_SHARE) if pairs else 0.0
    unigram = english_letter_score(text)
    ascii_letters = sum(1 for char in text if "a" <= char.lower() <= "z")
    bits = entropy(measured)
    mixed_words, words, foreign = _script_stats(text)
    model = language_score(text)
    ascii_chars = sum(1 for char in text if char.isascii() and char.isprintable())
    # a few characters say little about the language: full weight from six letters / four letter pairs / eight
    # characters on
    model_weight = min(1.0, ascii_chars / _FULL_WEIGHT_TRANSITIONS)
    language = 0.3 * (
        _UNIGRAM_WEIGHT * unigram * min(1.0, ascii_letters / _FULL_WEIGHT_LETTERS)
        + _BIGRAM_WEIGHT * bigram * min(1.0, pairs / _FULL_WEIGHT_PAIRS)
        + _MODEL_WEIGHT * model * model_weight
    )
    # transitions that read worse than typical strings cost score (hex strings are exempt)
    model_factor = 1.0
    if not _hex_like(text):
        model_factor = 1.0 - _MODEL_PENALTY * model_weight * max(0.0, _MODEL_TARGET - model) / _MODEL_TARGET
    large_script = 1.0
    length_factor = min(1.0, 0.4 + 0.15 * length)
    if foreign is not None and ascii_letters * 2 < letters:
        model_factor = 1.0
        if foreign in _EAST_ASIAN_FAMILIES:
            # common characters are the language model of Chinese, Japanese and Korean.  About one random 16-bit
            # unit in nine is a common character, so confidence grows with every character, from 0.65 for two
            share = common_cjk_share(text) or 0.0
            language = max(language, 0.3 * share * share)
            east_asian = sum(1 for char in text if _east_asian(char))
            length_factor = min(1.0, _CJK_LENGTH_BASE + _CJK_LENGTH_STEP * east_asian + 0.15 * (length - east_asian))
            if encoding.startswith("utf-16"):
                large_script = _LARGE_SCRIPT_FACTOR * _seven_bit_factor(data, text, encoding)
        else:
            # letters of one non-Latin script: no English model applies, give a fixed share of the credit
            language = max(language, 0.3 * _FOREIGN_LANGUAGE_CREDIT)
    entropy_factor = 1.0 if bits <= 5.0 else max(0.5, 1.0 - (bits - 5.0) / 3.0)
    repeat_factor = max(_REPEAT_FLOOR, 1.0 - _REPEAT_SLOPE * max(0.0, _repetition(text) - _REPEAT_ALLOWANCE))
    content_factor = 1.0 if alnum > 0 else 0.5
    encoding_factor = _UTF8_FACTOR if encoding == "utf-8" else 1.0
    # wrong single-byte keys tend to turn letters into ~ ^ ` | and to invert letter case
    rare_factor = (1.0 - rare) ** 2
    case_factor = 1.0 - _UPPER_PENALTY * upper
    # decoding constant fill (zero padding, 0xFF runs) gives runs of one or two characters
    distinct = len(set(text))
    diversity_factor = 1.0 if length < _DIVERSITY_MIN_LENGTH else min(1.0, 0.25 * distinct)
    # ...and to scatter digits through words (hex strings such as hashes and GUIDs are exempt)
    mixing_factor = 1.0 if _hex_like(text) else 1.0 - _MIXING_PENALTY * max(0.0, _mixing(text) - _MIXING_ALLOWANCE)
    # control characters inside the text are rare in real strings
    controls = sum(1 for char in text if not (char.isprintable() or char in _TEXT_CONTROLS)) / length
    control_factor = (1.0 - controls) ** _CONTROL_EXPONENT
    # punctuation: density (weighted by how unusual the characters are) and variety
    punctuation = [char for char in text if char in _PUNCT_WEIGHTS]
    density = sum(_PUNCT_WEIGHTS[char] for char in punctuation) / length
    density_factor = max(_PUNCT_FLOOR, 1.0 - _PUNCT_SLOPE * max(0.0, density - _PUNCT_ALLOWANCE))
    variety = len(set(punctuation))
    variety_factor = max(0.5, 1.0 - _DISTINCT_PUNCT_STEP * max(0, variety - _DISTINCT_PUNCT_ALLOWANCE))
    bracket_factor = 1.0 - _BRACKET_PENALTY * min(_MAX_PENALISED, _unbalanced(text))
    anomaly_factor = 1.0 - _CASE_ANOMALY_PENALTY * min(_MAX_PENALISED, _case_anomalies(text))
    script_factor = 1.0 - _MIXED_SCRIPT_PENALTY * (mixed_words / words) if words else 1.0
    # words: wrong keys give good-looking letters and letter pairs, but rarely real words.  Unknown words cost a
    # little (names, other languages), known ones raise the score (below); hex strings are exempt
    known_letters, all_word_letters = word_letters(text)
    known_share: Optional[float] = None
    word_weight = 0.0
    word_factor = 1.0
    if all_word_letters and not _hex_like(text):
        known_share = known_letters / all_word_letters
        word_weight = min(1.0, all_word_letters / _FULL_WEIGHT_WORD_LETTERS)
        word_factor = 1.0 - _UNKNOWN_WORD_PENALTY * word_weight * (1.0 - known_share)
    score = (
        printable ** 3
        * (0.5 + 0.2 * alnum + language)
        * entropy_factor
        * length_factor
        * content_factor
        * encoding_factor
        * rare_factor
        * case_factor
        * mixing_factor
        * diversity_factor
        * control_factor
        * density_factor
        * variety_factor
        * bracket_factor
        * anomaly_factor
        * script_factor
        * large_script
        * model_factor
        * repeat_factor
        * word_factor
    )
    if printable >= 0.9:
        found = token_matches(text)
        if found:
            score += (1.0 - score) * min(_TOKEN_BONUS_MAX, _TOKEN_BONUS * len(found))
        if known_share is not None:
            score += (1.0 - score) * _WORD_BONUS * known_share * word_weight
    return ScoreDetails(
        score=round(min(1.0, max(0.0, score)), 6),
        printable=round(printable, 6),
        utf16le=encoding == "utf-16le",
        bigram=round(bigram, 6),
        entropy=round(bits, 6),
        length=length,
        encoding=encoding,
    )


def score_plaintext(data: bytes) -> float:
    """Plausibility of ``data`` as a decoded string, from 0.0 (noise) to 1.0."""
    return score_details(data).score


def is_plausible(data: bytes, threshold: float = DEFAULT_THRESHOLD) -> bool:
    """True when :func:`score_plaintext` is above ``threshold``."""
    return score_plaintext(data) > threshold
