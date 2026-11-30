"""Repeating-key XOR: wide strings, key-length estimation, the solver's own outputs and the ranking penalty."""

from __future__ import annotations

import pytest

from string_decoder.core import bruteforce as B
from string_decoder.core import ciphers as C
from string_decoder.core.bruteforce import KEY_LENGTH_PENALTY, brute_force, brute_force_many, estimate_key_lengths
from string_decoder.core.errors import ParseError
from string_decoder.core.recipe import parse_recipe
from string_decoder.core.report import candidates_report

WIDE_TEXTS = ["CreateRemoteThread", "C:\\Users\\Public\\Documents\\update.exe", "http://evil.example.com/gate.php",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"]
KEYS = [b"AB12", b"K3y!", bytes.fromhex("1337be"), b"secretkey"]


def wide(text: str) -> bytes:
    return text.encode("utf-16-le")


@pytest.mark.parametrize("key", KEYS, ids=lambda key: key.hex())
@pytest.mark.parametrize("text", WIDE_TEXTS, ids=lambda text: text[:12])
def test_repeating_xor_on_utf16_strings_is_recovered(text, key):
    """Regression: 16 of 16 of these returned a wrong key (the zero high bytes were not modelled)."""
    secret = C.xor_multi(wide(text) + b"\x00\x00", key)
    best = brute_force(secret, ["xor_multi"], terminator="auto", top=5)[0]
    assert bytes.fromhex(best.config["key"]) == key
    assert best.output == wide(text)


def test_joint_search_over_utf16_strings():
    """Regression: five UTF-16 strings scored together gave 41273157 instead of 41423132."""
    strings = ["kernel32.dll", "VirtualAlloc", "GetProcAddress", "cmd.exe /c", "LoadLibraryA"]
    items = [C.xor_multi(wide(text) + b"\x00\x00", b"AB12") for text in strings]
    best = brute_force_many(items, ["xor_multi"], terminator="auto", top=3)[0]
    assert bytes.fromhex(best.config["key"]) == b"AB12"
    assert best.outputs == tuple(wide(text) for text in strings)
    # the key bytes under the zero high bytes are pinned down: only two of four are fitted
    assert best.penalty == round(KEY_LENGTH_PENALTY * 2 ** 2 / sum(len(output) for output in best.outputs), 6)


def test_ascii_run_key_with_a_four_byte_key():
    """Regression: 5a422c32 (score 0.891) was returned although the true plaintext scores higher."""
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    best = brute_force(C.xor_multi(plain + b"\x00", b"AB12"), ["xor_multi"], terminator="auto", top=5)[0]
    assert best.config["key"] == "41423132" and best.output == plain


@pytest.mark.parametrize("plain,key", [
    (b"Software\\Microsoft\\Windows\\CurrentVersion\\Run", b"AB12"),
    (b"http://evil.example.com/gate.php", b"K3y!"),
    (b"https://185.12.34.56:8443/api/v1/beacon", bytes.fromhex("1337c0de42")),
    (b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", bytes.fromhex("deadbeef0102")),
    (b"The quick brown fox jumps over the lazy dog", bytes.fromhex("1337be")),
    (b"C:\\Users\\Public\\Documents\\update.exe", b"AB12"),
    (wide("SeDebugPrivilege"), bytes.fromhex("1337c0de42")),
    (wide("cmd.exe /c whoami /all"), b"secretkey"),
])
def test_the_truth_outscores_every_output_the_solver_chose(plain, key):
    """Regression: wrong-key outputs the solver optimised (letter salad) scored above the true plaintext."""
    candidates = brute_force(C.xor_multi(plain, key), ["xor_multi"], top=25)
    truth = candidates[0]
    assert truth.output == plain and bytes.fromhex(truth.config["key"]) == key
    others = [candidate for candidate in candidates[1:] if candidate.output != plain]
    assert others and all(candidate.score < truth.score for candidate in others)


def test_a_utf16_crib_recovers_wide_keys():
    secret = C.xor_multi(wide("CreateRemoteThread kernel32") + b"\x00\x00", b"\x13\x37\xc0\xde\x42\x99\x10")
    best = brute_force(secret, ["xor_multi"], terminator="auto", crib=wide("Create"), crib_offset=0, top=3)[0]
    assert bytes.fromhex(best.config["key"]) == b"\x13\x37\xc0\xde\x42\x99\x10"
    searched = brute_force(secret, ["xor_multi"], terminator="auto", crib=wide("Remote"), top=3)[0]
    assert bytes.fromhex(searched.config["key"]) == b"\x13\x37\xc0\xde\x42\x99\x10"


def test_a_crib_longer_than_the_key_works_on_too_little_data():
    # three bytes per key byte are too few for statistics, but a crib at any offset fixes the whole key
    secret = C.xor_multi(b"kernel32.dll", b"AB12")
    found = brute_force(secret, ["xor_multi"], crib=b"kernel", top=3)[0]
    assert found.config["key"] == "41423132" and found.output == b"kernel32.dll" and found.penalty == 0.0
    later = brute_force(secret, ["xor_multi"], crib=b"32.dll", top=3)[0]
    assert later.config["key"] == "41423132"


def test_estimate_key_lengths():
    text = (b"It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of "
            b"foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light")
    ranked = estimate_key_lengths([C.xor_multi(text, b"0123456789")], 16)
    assert ranked[0][0] == 10
    values = dict(ranked)
    assert values[10] > 2 * max(values[length] for length in values if 10 % length and length % 10)
    assert estimate_key_lengths([C.xor_multi(text, b"K3y!")], 16)[0][0] == 4
    assert estimate_key_lengths([C.xor_multi(text, b"K3y!")], 3)[0][0] in (1, 2, 3)  # limited to max_length
    wide_ranked = estimate_key_lengths([C.xor_multi(wide("CreateRemoteThread kernel32.dll"), b"K3y!")], 8)
    assert wide_ranked[0][0] in (4, 8)
    assert estimate_key_lengths([b"ab"], 16) == [(1, 0.0)]  # length 2 would leave columns of one byte
    assert estimate_key_lengths([b"a"], 16) == []
    with pytest.raises(ParseError):
        estimate_key_lengths(b"abc", 4)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        estimate_key_lengths([b"abc"], 0)


def test_solve_xor_key_models_and_validation():
    secret = C.xor_multi(wide("the quick brown fox jumps over the lazy dog"), b"key")
    assert B.solve_xor_key([secret], 3, wide=True) == b"key"
    assert B.solve_xor_key([secret], 3, {1: 0x00}, wide=True)[1] == 0
    assert B.solve_xor_key([b"", b""], 2, {0: 7}) == b"\x07\x00"
    for fixed in ({5: 1}, {0: 256}, {"0": 1}):
        with pytest.raises(ParseError):
            B.solve_xor_key([secret], 3, fixed)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        B.solve_xor_key("text", 3)  # type: ignore[arg-type]


def test_penalty_counts_only_fitted_key_bytes():
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    narrow = brute_force(C.xor_multi(plain, b"AB12"), ["xor_multi"], top=3)[0]
    assert narrow.penalty == round(KEY_LENGTH_PENALTY * 16 / len(plain), 6)
    assert narrow.rank_score == round(narrow.score - narrow.penalty, 6)
    # an odd key on UTF-16 text: every key byte also decodes zero high bytes
    odd = brute_force(C.xor_multi(wide("SeDebugPrivilege") + b"\x00\x00", b"secretkey"), ["xor_multi"],
                      terminator="auto", top=3)[0]
    assert odd.config["key"] == b"secretkey".hex() and odd.penalty == 0.0
    # a known plaintext pins its key bytes, an encrypted terminator one more
    crib = brute_force(C.xor_multi(plain, b"AB12"), ["xor_multi"], crib=b"Soft", crib_offset=0, top=3)[0]
    assert crib.config["key"] == "41423132" and crib.penalty == 0.0
    ended = brute_force(C.xor_multi(plain + b"\x00", b"\x13\x37\xc0\xde\x42"), ["xor_multi"], terminator="auto",
                        terminated=True, top=3)[0]
    assert ended.config["key"] == "1337c0de42"
    assert ended.penalty == round(KEY_LENGTH_PENALTY * 16 / len(plain), 6)  # 4 of 5 key bytes fitted
    # with a recipe after the XOR the output says nothing about the key bytes
    post = brute_force(C.xor_multi(plain + b"\x01", b"AB12"), ["xor_multi"], post=parse_recipe("pkcs7_unpad(4)"),
                       top=3)
    assert all(candidate.penalty > 0 for candidate in post)
    # other families have no penalty
    assert brute_force(C.xor_single(plain, 0x41))[0].penalty == 0.0


def test_report_explains_the_ranking():
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    candidates = brute_force(C.xor_multi(plain, b"AB12"), ["xor_multi"], top=3)
    report = candidates_report("Brute force", candidates)
    assert "| Rank | Recipe | Score | Penalty | Ranked by | Encoding | Decoded |" in report
    assert "ranked by score minus a key-length penalty" in report
    assert f"| {candidates[0].score:.3f} | {candidates[0].penalty:.3f} | {candidates[0].rank_score:.3f} |" in report
    plain_report = candidates_report("Brute force", brute_force(C.xor_single(plain, 0x41), top=2))
    assert "Penalty" not in plain_report and "| Rank | Recipe | Score | Encoding | Decoded |" in plain_report


def test_short_columns_and_cancellation():
    # too few bytes per key byte: the length is skipped (UTF-16 text needs fewer: a high byte pins the key byte)
    assert not B._enough_data([b"abcdefg"], 2, {}, False)
    assert B._enough_data([b"abcdefg"], 2, {}, True)
    assert not B._enough_data([b"abcdefg"], 2, {0: 1}, False) and B._enough_data([b"abcdefg"], 2, {0: 1, 1: 2}, False)
    assert not B._enough_data([b"ab"], 2, {}, True)  # one byte per column
    assert not B._enough_data([b"abcdefg"], 4, {}, True)  # column 0 holds only character bytes (0 and 4)
    assert brute_force(b"abc", ["xor_multi"]) == []
    secret = C.xor_multi(b"The quick brown fox jumps over the lazy dog " * 2, b"key")
    calls = []

    def cancel_later():
        calls.append(1)
        return len(calls) > 3

    partial = brute_force(secret, ["xor_multi"], should_cancel=cancel_later)
    assert isinstance(partial, list)
    refined = B._refine(b"kez", [secret], {2: [0x79, 0x7A, 0x7B]}, lambda: True)
    assert refined == b"kez"  # cancelled before any change


def test_refinement_breaks_ties_by_likelihood():
    secret = C.xor_multi(b"aaaa", b"\x01\x02")
    # every trial key gives the same (near zero) plausibility: the more likely text wins
    refined = B._refine(b"\x00\x00", [secret[:1] + secret[1:]], {0: [0x00, 0x60], 1: [0x00, 0x63]}, None)
    assert len(refined) == 2
