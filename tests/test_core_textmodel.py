"""The character language model and word vocabulary of decoded strings."""

from __future__ import annotations

import math
import random
import string

from string_decoder.core import textmodel as T


def test_symbols():
    assert T.symbol_of("a") == T.symbol_of("A") == 0 and T.symbol_of("z") == 25
    assert T.symbol_of(" ") == T.symbol_of("\t") == T.symbol_of("\n") == 26
    assert T.symbol_of("0") == T.symbol_of("9") == 27
    assert T.symbol_of(".") != T.symbol_of("/") and T.symbol_of("~") == T.symbol_of("`")  # rare ones share one
    assert T.symbol_of("\x01") is None and T.symbol_of("é") is None and T.symbol_of("\x7f") is None
    assert all(T.symbol_of(chr(code)) is not None for code in range(0x20, 0x7F))


def test_transitions_are_probabilities():
    for first in range(T.SYMBOL_COUNT):
        total = sum(math.exp(T.transition_logprob(first, second)) for second in range(T.SYMBOL_COUNT))
        assert abs(total - 1.0) < 1e-9
    # common English transitions are likelier than rare ones
    t, h, q, x = (T.symbol_of(char) for char in "thqx")
    assert T.transition_logprob(t, h) > T.transition_logprob(q, x)


def test_language_score_ranks_text_above_noise_and_letter_salad():
    for text in ("kernel32.dll", "GetProcAddress", "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                 "http://evil.example.com/gate.php", "The quick brown fox jumps over the lazy dog"):
        assert T.language_score(text) > 0.85, text
    rng = random.Random(42)
    noise = ["".join(rng.choice(string.printable[:94]) for _ in range(24)) for _ in range(200)]
    assert max(T.language_score(text) for text in noise) < 0.5
    assert T.language_score("Ho{tlaoeGMtciono}tAWrnyolsACnroeut") < 0.6  # output of a wrong repeating key
    assert T.language_score("") == 0.0 and T.language_score("中文") == 0.0
    assert T.language_score(b"bytes") == 0.0  # type: ignore[arg-type]
    assert 0.0 <= T.language_score("xJ#k2!pQ9z") <= 1.0
    assert T.mean_logprob("") is None and T.mean_logprob("Ж") is None
    # a run of other characters starts a new run of transitions
    assert T.mean_logprob("abЖcd") is not None


def test_byte_tables():
    assert len(T.BYTE_LOGPROB) == 256 and len(T.PAIR_LOGPROB) == 256 * 256
    assert T.BYTE_LOGPROB[ord("e")] > T.BYTE_LOGPROB[ord("E")] > T.BYTE_LOGPROB[0x01]
    assert T.BYTE_LOGPROB[ord(" ")] > T.BYTE_LOGPROB[0x80] and T.BYTE_LOGPROB[0] > T.BYTE_LOGPROB[0xFF]
    assert T.BYTE_LOGPROB[ord("\n")] > T.BYTE_LOGPROB[0x02]
    pair = T.PAIR_LOGPROB
    assert pair[(ord("t") << 8) | ord("h")] > pair[(ord("t") << 8) | ord("q")]
    assert pair[(ord("e") << 8) | ord("r")] > pair[(ord("e") << 8) | ord("R")]  # case changes cost
    assert pair[(0x01 << 8) | ord("a")] == T.BYTE_LOGPROB[ord("a")]  # after a byte that is not text: afresh
    assert pair[(ord("a") << 8) | 0x01] == T.BYTE_LOGPROB[0x01]
    assert T.pair_total(b"the", b"her") == pair[(116 << 8) | 104] + pair[(104 << 8) | 101] + pair[(101 << 8) | 114]
    assert T.pair_total(b"", b"") == 0


def test_words_and_vocabulary():
    assert T.words_of("GetProcAddress") == ["get", "proc", "address"]
    assert T.words_of("HTTPServer kernel32.dll") == ["http", "server", "kernel", "dll"]
    assert T.words_of("SeDebugPrivilege") == ["se", "debug", "privilege"]
    assert T.words_of("1234 !!") == [] and T.words_of(None) == []  # type: ignore[arg-type]
    assert set(T.COMMON_WORDS.split()) <= T.VOCABULARY
    assert {"kernel", "process", "virtual", "windows"} <= T.VOCABULARY
    assert all(len(word) >= 3 for word in T.VOCABULARY - set(T.COMMON_WORDS.split()))


def test_known_word_share():
    assert T.known_word_share("SeDebugPrivilege") == 1.0  # "se" is too short to count
    assert T.known_word_share("SePebusPribilese") == 0.0  # a near miss of a wrong key
    assert T.known_word_share("createremotethread") == 1.0  # lower-case concatenations are split into words
    assert T.word_letters("http://evil.example.com") == (len("httpexamplecom"), len("httpevilexamplecom"))
    assert T.known_word_share("") == 0.0 and T.known_word_share("ab cd") == 0.0
    assert T.known_word_share("x" * 50) == 0.0  # too long to be split into words
    assert 0.0 < T.known_word_share("Mozilla zqxv") < 1.0
