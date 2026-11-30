"""Scoring of near-miss outputs, UTF-16BE and non-ASCII UTF-16 text, scripts and typical string tokens."""

from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.scoring import (
    DEFAULT_THRESHOLD, decode_text, detect_utf16, is_utf16be, is_utf16le, score_details, score_plaintext, script_of,
    token_matches,
)

BACKSLASH = "\\"


def test_reported_near_misses_are_not_plausible():
    # outputs of wrong multi-byte XOR keys from the audit (they used to score 0.67 and 0.62)
    assert score_plaintext(b";_%i\x894n\\Ur-'Fc0dSw4'@t,&Dj%\\}[)ic") < DEFAULT_THRESHOLD
    assert score_plaintext(b"Y=w+\x0bf,>G ouT1b6A%fuR&ntV(w>\x1f9k+1") < DEFAULT_THRESHOLD


def test_random_wrong_multi_byte_keys_rarely_look_plausible():
    rng = random.Random(42)
    texts = [b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
             b"http://185.12.34.56/gate.php", b"The quick brown fox jumps over the lazy dog", b"GetProcAddress",
             b"kernel32.dll"]
    plausible = total = 0
    for text in texts:
        key = bytes(rng.randrange(256) for _ in range(rng.randint(2, 8)))
        secret = C.xor_multi(text, key)
        for _ in range(100):
            wrong = bytes(rng.randrange(256) for _ in range(len(key)))
            if wrong == key:
                continue
            total += 1
            plausible += score_plaintext(C.xor_multi(secret, wrong)) > DEFAULT_THRESHOLD
    assert plausible <= total * 0.01


@pytest.mark.parametrize("text", [
    "\u041f\u0440\u043e\u0433\u0440\u0430\u043c\u043c\u0430 \u0437\u0430\u043f\u0443\u0449\u0435\u043d\u0430",
    "\u0391\u03b8\u03ae\u03bd\u03b1 \u03b5\u03af\u03bd\u03b1\u03b9",
    "C:" + BACKSLASH + "Windows" + BACKSLASH + "System32",
])
@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be"])
def test_utf16_text_in_both_byte_orders(text, codec):
    data = text.encode(codec) + b"\x00\x00"
    assert detect_utf16(data) == codec.replace("-le", "le").replace("-be", "be")
    assert decode_text(data) == (text, codec.replace("-le", "le").replace("-be", "be"))
    assert score_plaintext(data) > DEFAULT_THRESHOLD


def test_utf16_detection_rules():
    assert is_utf16be("C:\\Windows".encode("utf-16-be")) and not is_utf16le("C:\\Windows".encode("utf-16-be"))
    assert detect_utf16(b"kernel32.dll") is None  # 8-bit text never becomes CJK
    assert detect_utf16(b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") is None
    long_cjk = "\u4e2d\u6587\u5b57\u7b26\u4e32\u6d4b\u8bd5\u4e00\u4e0b\u5427\u8fd9\u662f".encode("utf-16-le")
    assert detect_utf16(long_cjk) == "utf-16le"
    short_cjk = "\u4e2d\u6587\u5b57\u7b26".encode("utf-16-le")
    assert detect_utf16(short_cjk) == "utf-16le"  # four common characters: short Chinese text is detected
    rare_cjk = "\u4e2d\u9f98\u5b57\u7b26".encode("utf-16-le")
    assert detect_utf16(rare_cjk) is None  # up to four characters must all be common (random units rarely are)
    mixed = "\u041f\u0440\u0438\u0432\u03b5\u03b9".encode("utf-16-le")
    assert detect_utf16(mixed) is None  # Cyrillic and Greek together are not one block
    assert detect_utf16("\u0410".encode("utf-16-le")) is None  # a single unit
    assert detect_utf16("\u0410\u0001".encode("utf-16-le")) is None  # control character
    # a wrong single-byte key on ASCII UTF-16 gives units sharing one high byte: not CJK
    wrong = C.xor_single(("C:" + BACKSLASH + "Windows" + BACKSLASH + "Temp" + BACKSLASH + "x.exe").encode("utf-16-le"),
                         0x77 ^ 0x01)
    assert detect_utf16(wrong) is None


def test_large_script_utf16_ranks_below_latin_text():
    cjk = "\u4e2d\u6587\u5b57\u7b26\u4e32\u6d4b\u8bd5\u4e00\u4e0b\u5427\u8fd9\u662f".encode("utf-16-le")
    assert DEFAULT_THRESHOLD < score_plaintext(cjk) < score_plaintext("kernel32.dll".encode("utf-16-le"))


def test_scripts():
    assert script_of("a") == "latin" and script_of("\u0416") == "cyrillic" and script_of("\u4e2d") == "cjk"
    assert script_of("\u05d0") == "hebrew" and script_of("\u0e01") == "thai" and script_of("\u16a0") == "other"
    mixed = "\u0432\u0438rus \u0430\u0434min".encode("utf-8")  # Latin and Cyrillic letters in the same words
    clean = "\u0432\u0438\u0440\u0443\u0441 \u0430\u0434\u043c\u0438\u043d".encode("utf-8")
    assert score_plaintext(mixed) < score_plaintext(clean)


@pytest.mark.parametrize("text,kinds", [
    ("https://example.com/x", {"url"}),
    ("C:" + BACKSLASH + "Users", {"path"}),
    ("%APPDATA%" + BACKSLASH + "x", {"path", "word"}),
    ("HKEY_LOCAL_MACHINE", {"registry"}),
    ("update.exe", {"file"}),
    ("id=%s&os=%d", {"format"}),
    ("%08x %ls %I64d", {"format"}),
    ("kernel32", {"module"}),
    ("VirtualAllocEx", {"api"}),
    ("10.0.0.1", {"ipv4"}),
    ("User-Agent", {"word"}),
    ("plain words only", set()),
])
def test_token_matches(text, kinds):
    assert set(token_matches(text)) == kinds


def test_tokens_raise_scores_and_punctuation_lowers_them():
    assert token_matches(5) == ()  # type: ignore[arg-type]
    assert score_plaintext(b'{"id":"%s","os":"%s"}') > DEFAULT_THRESHOLD
    assert score_plaintext(b"%s\\%s") > DEFAULT_THRESHOLD
    assert score_plaintext(b"a;b,c(d)e=f?g&h@i'j[k]l{m}n#o!p") < score_plaintext(b"a b c d e f g h i j k l m n o p")
    assert score_plaintext(b"((((value") < score_plaintext(b"(value)")
    assert score_plaintext(b"fuR&ntV(w>") < score_plaintext(b"RegOpenKeyExA")
    assert score_plaintext(b"CreateFile\x01Handle") < score_plaintext(b"CreateFile Handle")


def test_details_report_the_utf16_flag_for_both_orders():
    assert score_details("wide text".encode("utf-16-le")).utf16le
    assert score_details("wide text".encode("utf-16-be")).encoding == "utf-16be"
