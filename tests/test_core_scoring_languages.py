"""Scoring of Chinese, Japanese and Korean text, and of the near misses wrong keys produce."""

from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.scoring import (
    DEFAULT_THRESHOLD, common_cjk_share, decode_text, detect_utf16, score_details, score_plaintext,
)

JAPANESE = [
    "\u30d5\u30a1\u30a4\u30eb\u304c\u898b\u3064\u304b\u308a\u307e\u305b\u3093",  # Katakana, Hiragana and Kanji
    "\u8a2d\u5b9a\u30d5\u30a1\u30a4\u30eb",  # Kanji and Katakana
    "\u63a5\u7d9a\u306b\u5931\u6557\u3057\u307e\u3057\u305f",
    "\u30d1\u30b9\u30ef\u30fc\u30c9\u304c\u9055\u3044\u307e\u3059",
    "\u30e6\u30fc\u30b6\u30fc\u540d",
    "\u30a8\u30e9\u30fc",  # Katakana only: every unit has the high byte 0x30
    "\u3053\u3093\u306b\u3061\u306f",  # Hiragana only: nearly every byte is printable ASCII
]
CHINESE = ["\u6587\u4ef6\u4e0d\u5b58\u5728", "\u9519\u8bef", "\u5bc6\u7801", "\u65e0\u6cd5\u8fde\u63a5\u670d\u52a1\u5668",
           "\u7121\u6cd5\u9023\u63a5\u4f3a\u670d\u5668"]  # simplified and traditional
KOREAN = ["\ud30c\uc77c\uc744 \ucc3e\uc744 \uc218 \uc5c6\uc2b5\ub2c8\ub2e4", "\uc624\ub958",
          "\uc5f0\uacb0 \uc2e4\ud328"]


@pytest.mark.parametrize("text", JAPANESE + CHINESE + KOREAN, ids=lambda text: text.encode("unicode_escape")[:24])
@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-8"])
def test_east_asian_text_is_detected_and_plausible(text, codec):
    """Regression: Japanese scored 0.08-0.38, short Chinese 0.24 and Korean 0.49 (below the 0.5 threshold)."""
    data = text.encode(codec) + (b"\x00\x00" if codec.startswith("utf-16") else b"\x00")
    expected = {"utf-16-le": "utf-16le", "utf-16-be": "utf-16be", "utf-8": "utf-8"}[codec]
    assert decode_text(data) == (text, expected)
    assert score_plaintext(data) > DEFAULT_THRESHOLD


def test_confidence_grows_with_the_number_of_characters():
    two, five, twelve = (text.encode("utf-16-le") for text in (CHINESE[1], CHINESE[0], JAPANESE[0]))
    assert DEFAULT_THRESHOLD < score_plaintext(two) < score_plaintext(five) < score_plaintext(twelve)
    # and ranks a little below equally good Latin-script text
    assert score_plaintext(twelve) < score_plaintext("kernel32.dll".encode("utf-16-le"))


def test_common_character_share():
    assert common_cjk_share(JAPANESE[0]) == 1.0 and common_cjk_share(KOREAN[0]) == 1.0
    assert common_cjk_share("kernel32") is None
    assert common_cjk_share("\u4e2d\u9f98") == 0.5  # U+9F98 is in none of the national standards' common sets
    # up to four characters must all be common, longer text may have one uncommon character in five
    assert detect_utf16("\u4e2d\u9f98\u5b57\u7b26".encode("utf-16-le")) is None
    assert detect_utf16("\u6587\u4ef6\u4e0d\u5b58\u9f98".encode("utf-16-le")) == "utf-16le"
    assert detect_utf16("\u6587\u4ef6\u9f98\u5b58\u9f98".encode("utf-16-le")) is None


def test_writing_systems_do_not_mix():
    # Hangul with ideographs or Kana is not one writing system; Kana with ideographs is (Japanese)
    assert detect_utf16("\uc624\ub958\u6587\u4ef6".encode("utf-16-le")) is None
    assert detect_utf16("\uc624\ub958\u30a8\u30e9".encode("utf-16-le")) is None
    assert detect_utf16("\u6587\u4ef6\u30a8\u30e9".encode("utf-16-le")) == "utf-16le"
    # Japanese words are not "mixed-script words": no penalty for Kanji followed by Kana
    assert score_details(JAPANESE[0].encode("utf-8")).score >= score_details(CHINESE[0].encode("utf-8")).score


def test_8bit_text_is_never_read_as_east_asian():
    assert detect_utf16(b"one\x00") is None  # "on" would be U+6E6F, a common character
    assert detect_utf16(b"Hello World") is None
    assert decode_text(b"one\x00two") == ("one\x00two", "ascii")
    # nearly all printable ASCII and reading as text: 8-bit text with a stray byte
    assert detect_utf16(b"Hello World\x01 again") is None


def test_wrong_single_byte_keys_on_ascii_utf16_are_not_east_asian():
    for text in ("C:\\Windows\\Temp\\x.exe", "kernel32.dll", "OK", "Hello", "VirtualAlloc", "abc", "One two"):
        data = text.encode("utf-16-le")
        truth = score_plaintext(data)
        for key in range(1, 256):
            wrong = C.xor_single(data, key)
            if detect_utf16(wrong) is not None:  # read as UTF-16 text of another script: never above the truth
                assert score_plaintext(wrong) < truth, (text, key)
    # the XOR value 0x30 turns lower-case ASCII into Hiragana, 0x4e into common ideographs: both rejected
    assert detect_utf16(C.xor_single("hello world".encode("utf-16-le"), 0x30)) is None
    assert detect_utf16(C.xor_single("kernel".encode("utf-16-le"), 0x4E)) is None


def test_random_units_rarely_look_east_asian():
    rng = random.Random(7)
    for length, allowed in ((4, 0.05), (8, 0.002), (16, 0.0)):
        hits = sum(score_plaintext(bytes(rng.randrange(256) for _ in range(length))) > DEFAULT_THRESHOLD
                   for _ in range(2000))
        assert hits <= 2000 * allowed, length


# ---------------------------------------------------------------------------
# near misses: the outputs a key search optimises for
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("wrong,truth", [
    # the reported outputs of wrong repeating XOR keys and the texts they were scored against
    (b"CexneeknteonReonmeenteonTebnreonaenn", b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
    (b"Ho{tlaoeGMtciono}tAWrnyolsACnroeutKeisto", b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    (b"sen #30y-fa9n?inal47hiqyplyoiora", b"http://evil.example.com/gate.php"),
    (b"MaatllanpiWeaWindaln NTatwIur Win8/& x6ulg", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
    # letters next to zero UTF-16 high bytes turned into "e" by a wrong key byte
    (b"Teheee eqeueieceke ebereoewene efeoexe e", b"The quick brown fox jumps over the lazy dog"),
    (b"sedededeBeteGeQeReheVeheLedeGede e", b"SeDebugPrivilege"),
    # near misses with one or two wrong key bytes
    (b"SePebusPribilese", b"SeDebugPrivilege"),
    (b"VetArorAdurebs", b"GetProcAddress"),
    (b"aerdel92.nll", b"kernel32.dll"),
    (b"C:\\WandowsTSystee32\\cml.exe", b"C:\\Windows\\System32\\cmd.exe"),
    (b"ittp:7.evil6dxamptd.com7fate.hip", b"http://evil.example.com/gate.php"),
    (b"cmdrexe sc wh3ami sall", b"cmd.exe /c whoami /all"),
    (b"hatplls0n864 %emelex 3876;n sthe", b"http://evil.example.com/gate.php"),
    (b"HerireretharseMplhreticeCeyh", b"VirtualAllocEx"),
])
def test_near_misses_score_below_the_truth(wrong, truth):
    assert score_plaintext(wrong) < score_plaintext(truth)
    assert score_plaintext(wrong) < 0.85
    assert score_plaintext(truth) > 0.9


def test_reported_mozilla_user_agent_scores_high():
    # it scored 0.753, below the letter salad of a wrong key (0.893)
    assert score_plaintext(b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)") > 0.9


def test_constant_columns_and_unknown_words_cost_score():
    assert score_plaintext(b"aXbXcXdXeXfXgXhX") < score_plaintext(b"abcdefghijklmnop")  # every second char equal
    assert score_plaintext(b"Global\\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}") > DEFAULT_THRESHOLD
    assert score_plaintext(b"d41d8cd98f00b204e9800998ecf8427e") > DEFAULT_THRESHOLD  # hex strings are exempt
    # words a search cannot fake raise the score
    assert score_plaintext(b"CreateRemoteThread") > score_plaintext(b"CrazeRemoveThrean")


def test_seven_bit_ideograph_garbage_loses_confidence():
    """Regression: ASCII text XOR an ASCII key read as six common ideographs (UTF-16BE) and scored 0.90."""
    garbage = b"O\x0fO\rT\rS\x00}\tS!"  # the top xor_multi candidate for LoadLibraryW under the wrong key K3y!
    assert decode_text(garbage)[1] == "utf-16be"
    assert score_plaintext(garbage) < DEFAULT_THRESHOLD < score_plaintext(b"LoadLibraryW")
    # with one 8-bit byte the units are not the image of an ASCII key: no 7-bit penalty
    eight_bit = garbage[:-1] + b"\xa1"
    assert decode_text(eight_bit)[1] == "utf-16be" and score_plaintext(eight_bit) > 0.8


def test_seven_bit_penalty_grows_with_the_ideographs_and_spares_kana():
    # U+6211 U+4E0D U+5F00 U+5C0F U+7A0B U+5417: common ideographs whose bytes are all 7-bit (some control bytes)
    ideographs = "我不开小程吗"
    scores = []
    for count in range(2, 7):
        data = ideographs[:count].encode("utf-16-le")
        assert all(byte < 0x80 for byte in data) and decode_text(data)[1] == "utf-16le"
        scores.append(score_plaintext(data))
    assert all(score > DEFAULT_THRESHOLD for score in scores[:3])  # short real text stays plausible
    assert scores == sorted(scores, reverse=True) and scores[-1] < DEFAULT_THRESHOLD  # 1 in 900 real texts
    # the first two ideographs are free: the same score as with one 8-bit unit
    assert scores[0] == score_plaintext("我不".encode("utf-16-le")) == score_plaintext(
        "错误".encode("utf-16-le"))
    # Kana does not count: a 7-bit Kana unit next to 7-bit ideographs adds no penalty
    with_kana = (ideographs[:3] + "し").encode("utf-16-le")
    assert decode_text(with_kana)[1] == "utf-16le"
    assert score_plaintext(with_kana) >= scores[1]
    # text of the large CJK blocks with any 8-bit byte is unaffected (the test strings above have one)
    for text in CHINESE + JAPANESE[:5]:
        assert score_plaintext(text.encode("utf-16-le")) > DEFAULT_THRESHOLD


def test_ascii_xor_ascii_key_rarely_reads_as_plausible_ideographs():
    rng = random.Random(11)
    names = [b"LoadLibraryW", b"GetProcAddress", b"VirtualAlloc", b"kernel32.dll", b"CreateFileW", b"RegOpenKeyExA"]
    hits = 0
    for _ in range(4000):
        key = bytes(rng.randrange(0x20, 0x7F) for _ in range(rng.choice((2, 3, 4))))
        output = C.xor_multi(rng.choice(names), key)
        details = score_details(output)
        if details.encoding.startswith("utf-16") and details.score > 0.85:
            hits += 1
    assert hits == 0
