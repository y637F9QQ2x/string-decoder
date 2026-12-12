from __future__ import annotations

import math
import random
import string

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.errors import CipherError
from string_decoder.core.scoring import (
    DEFAULT_THRESHOLD, ENGLISH_BIGRAMS, ENGLISH_LETTER_FREQUENCIES, decode_text, english_bigram_score,
    english_letter_score, entropy, is_plausible, is_utf16le, printable_ratio, score_details, score_plaintext,
)

FUZZ = 2000

KNOWN_PLAINTEXT = [
    b"kernel32.dll", b"ntdll.dll", b"user32", b"VirtualAlloc", b"GetProcAddress", b"LoadLibraryA", b"RegOpenKeyExA",
    b"http://185.12.34.56/gate.php", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", b"cmd.exe /c del %s", b"%s\\%s",
    b"The quick brown fox jumps over the lazy dog", b"Hello World\x00", b"{\"id\":\"%s\",\"os\":\"%s\"}",
    b"Global\\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}", "C:\\Windows\\System32".encode("utf-16-le") + b"\x00\x00",
    "\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440".encode("utf-8"), b".text",
]


# ---------------------------------------------------------------------------
# components
# ---------------------------------------------------------------------------

def test_printable_ratio():
    assert printable_ratio(b"") == 0.0
    assert printable_ratio(b"abc") == 1.0
    assert printable_ratio(b"ab\x00\x01") == 0.5
    assert printable_ratio(b"\t\r\n ~") == 1.0
    assert printable_ratio(b"\x7f\x80\xff") == 0.0
    assert printable_ratio(bytes(range(256))) == pytest.approx(98 / 256)
    with pytest.raises(CipherError):
        printable_ratio("text")  # type: ignore[arg-type]


@pytest.mark.parametrize("data,bits", [
    (b"", 0.0), (b"aaaa", 0.0), (b"ab", 1.0), (b"aabb", 1.0), (b"abcd", 2.0), (bytes(range(256)), 8.0),
    (bytes(range(256)) * 3, 8.0), (b"aab", -(2 / 3 * math.log2(2 / 3) + 1 / 3 * math.log2(1 / 3))),
])
def test_entropy_known_answers(data, bits):
    assert entropy(data) == pytest.approx(bits)


def test_is_utf16le():
    wide = "C:\\Windows\\System32".encode("utf-16-le")
    assert is_utf16le(wide)
    assert is_utf16le(wide + b"\x00\x00\x00\x00")
    assert is_utf16le(wide[:-1])  # the high byte of the last character was cut off
    assert is_utf16le("ab".encode("utf-16-le"))
    assert not is_utf16le("a".encode("utf-16-le"))
    assert not is_utf16le(b"")
    assert not is_utf16le(b"C:\\Windows\\System32")
    assert not is_utf16le("\u4e2d\u6587\u5b57\u7b26".encode("utf-16-le"))  # mostly non-ASCII units: not detected
    assert not is_utf16le("a\x01b\x02".encode("utf-16-le"))
    assert not is_utf16le(b"a\x00b\x00c\x00\x00\xd8")  # lone surrogate
    assert is_utf16le("Hello \u00e9t\u00e9!".encode("utf-16-le"))  # 80% ASCII-range units
    assert not is_utf16le("Hi \u00e9t\u00e9!".encode("utf-16-le"))  # 71% is below the 75% bar
    rng = random.Random(42)
    assert not any(is_utf16le(bytes(rng.randrange(256) for _ in range(16))) for _ in range(500))


def test_english_bigram_score():
    assert len(ENGLISH_BIGRAMS) == 50
    assert english_bigram_score("") == 0.0
    assert english_bigram_score("1234 !!") == 0.0
    assert english_bigram_score("a b c") == 0.0
    assert english_bigram_score("th") == 1.0
    assert english_bigram_score("TH") == 1.0
    assert english_bigram_score("qx") == 0.0
    prose = "it was the best of times it was the worst of times it was the age of wisdom"
    assert english_bigram_score(prose) > 0.9
    assert english_bigram_score(prose.encode()) == english_bigram_score(prose)
    rng = random.Random(42)
    letters = "".join(rng.choice(string.ascii_lowercase) for _ in range(5000))
    assert english_bigram_score(letters) < 0.3


def test_english_letter_score():
    assert english_letter_score("") == 0.0
    assert english_letter_score("1234") == 0.0
    assert english_letter_score("etaoin") == 1.0
    assert english_letter_score("qzxjvk") == 0.0
    assert english_letter_score("RegOpenKeyExA") > english_letter_score("XomEzodAosOrK")
    assert english_letter_score(b"etaoin") == english_letter_score("ETAOIN")
    assert len(ENGLISH_LETTER_FREQUENCIES) == 26
    assert sum(ENGLISH_LETTER_FREQUENCIES.values()) == pytest.approx(100.0, abs=0.1)
    rng = random.Random(42)
    assert english_letter_score("".join(rng.choice(string.ascii_lowercase) for _ in range(5000))) < 0.1


def test_decode_text():
    assert decode_text(b"hello\x00\x00") == ("hello", "ascii")
    assert decode_text("caf\u00e9".encode()) == ("caf\u00e9", "utf-8")
    assert decode_text("wide".encode("utf-16-le") + b"\x00\x00") == ("wide", "utf-16le")
    assert decode_text(b"\xff\xfe\x00\x01") == ("\xff\xfe\x00\x01", "binary")
    assert decode_text(b"") == ("", "ascii")


# ---------------------------------------------------------------------------
# score
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data", KNOWN_PLAINTEXT, ids=lambda value: repr(value[:20]))
def test_known_plaintext_scores_high(data):
    score = score_plaintext(data)
    assert score > DEFAULT_THRESHOLD
    assert is_plausible(data)


def test_most_known_plaintext_scores_very_high():
    scores = [score_plaintext(data) for data in KNOWN_PLAINTEXT]
    assert sum(score > 0.7 for score in scores) >= len(scores) * 0.7


@pytest.mark.parametrize("length", [16, 32, 64, 256, 4096])
def test_random_bytes_score_low(length):
    rng = random.Random(42 + length)
    count = 200 if length == 4096 else FUZZ
    scores = [score_plaintext(bytes(rng.randrange(256) for _ in range(length))) for _ in range(count)]
    assert max(scores) < DEFAULT_THRESHOLD
    assert sum(scores) / len(scores) < 0.1


@pytest.mark.parametrize("length,allowed", [(8, 0.01), (12, 0.001)])
def test_short_random_bytes_rarely_look_plausible(length, allowed):
    rng = random.Random(42)
    scores = [score_plaintext(bytes(rng.randrange(256) for _ in range(length))) for _ in range(FUZZ)]
    assert sum(score > DEFAULT_THRESHOLD for score in scores) <= FUZZ * allowed


def test_score_details_and_edge_cases():
    details = score_details(b"kernel32.dll\x00")
    assert details.encoding == "ascii" and details.length == 12 and details.printable == 1.0
    assert 0.0 < details.bigram <= 1.0 and details.entropy > 0 and not details.utf16le
    assert details.score == score_plaintext(b"kernel32.dll")
    empty = score_details(b"\x00\x00")
    assert empty.score == 0.0 and empty.length == 0
    assert score_plaintext(b"") == 0.0
    assert score_plaintext(b"    ") < DEFAULT_THRESHOLD  # no letters or digits
    assert score_plaintext(b"....") < DEFAULT_THRESHOLD
    assert score_details("wide".encode("utf-16-le")).utf16le
    binary = score_details(b"\x01\x02\x03\x04")
    assert binary.encoding == "binary" or binary.printable == 0.0
    assert 0.0 <= score_plaintext(bytes(range(256))) < DEFAULT_THRESHOLD
    long_text = (b"lorem ipsum dolor sit amet " * 400)
    assert score_plaintext(long_text) > DEFAULT_THRESHOLD
    assert not is_plausible(b"kernel32.dll", threshold=1.0)
    assert is_plausible(b"kernel32.dll", threshold=0.0)


def test_scores_are_deterministic_and_bounded():
    rng = random.Random(42)
    for _ in range(FUZZ):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        first = score_plaintext(data)
        assert first == score_plaintext(data)
        assert 0.0 <= first <= 1.0
        assert round(first, 6) == first


def test_correct_key_outranks_wrong_keys():
    for plain, key in ((b"VirtualProtectEx", 0x42), (b"https://example.com/update", 0x7F),
                       (b"Software\\Classes\\Folder", 0x13), (b"kernel32.dll", 0x5A), (b"GetProcAddress", 0x11),
                       (b"Hello World", 0x01), (b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0x37)):
        secret = C.xor_single(plain, key)
        scores = {candidate: score_plaintext(C.xor_single(secret, candidate)) for candidate in range(256)}
        assert max(scores, key=lambda candidate: (scores[candidate], -candidate)) == key


def test_english_statistics_are_derived_from_the_built_in_sample_text():
    """No external frequency table: the letter and letter-pair statistics come from ``textmodel.PROSE``."""
    from collections import Counter

    from string_decoder.core import scoring as S
    from string_decoder.core.textmodel import CORPUS, PROSE

    assert CORPUS.startswith(PROSE)
    letters = Counter(char for char in PROSE.lower() if "a" <= char <= "z")
    total = sum(letters.values()) + 13
    for letter in "abcdefghijklmnopqrstuvwxyz":
        assert ENGLISH_LETTER_FREQUENCIES[letter] == round(100.0 * (letters[letter] + 0.5) / total, 3), letter
    assert max(ENGLISH_LETTER_FREQUENCIES, key=ENGLISH_LETTER_FREQUENCIES.get) == "e"
    assert {"th", "he", "in", "er", "on"} <= ENGLISH_BIGRAMS
    assert 0.4 < S.ENGLISH_BIGRAM_SHARE < 0.8
    with open(S.__file__, encoding="utf-8") as handle:
        source = handle.read()
    assert "Lewand" not in source and "Norvig" not in source
