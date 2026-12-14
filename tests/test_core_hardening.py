"""Regression tests for core defects: recipe escapes, chacha20 keys, report cells, lazy tables, cancellation."""

from __future__ import annotations

import dataclasses
import hashlib
import threading

import pytest

from string_decoder.core import bruteforce as B
from string_decoder.core import ciphers as C
from string_decoder.core.engine import DecodeOutcome
from string_decoder.core.errors import ParseError
from string_decoder.core.recipe import format_recipe, parse_recipe, recipe_steps
from string_decoder.core.report import ReportRow, outcomes_report
from string_decoder.core import table as T
from string_decoder.core.table import MAX_ENTRIES, split_terminated

ENGLISH = (b"The quick brown fox jumps over the lazy dog and keeps running far away from home. "
           b"Every good boy deserves fruit, said the teacher to the class on a sunny morning. ")


# ---------------------------------------------------------------------------
# recipes
# ---------------------------------------------------------------------------

def test_hex_escapes_in_recipe_strings_are_raw_bytes():
    assert parse_recipe(r'xor_multi(key="\x9a\x1f")').steps[0].params["key"] == b"\x9a\x1f"
    assert parse_recipe(r'rc4(key="\xff")').steps[0].params["key"] == b"\xff"
    # mixed with text and other escapes: text stays UTF-8, every \xHH is one byte
    assert parse_recipe('xor_multi(key="ab\\x80\\né")').steps[0].params["key"] == b"ab\x80\n\xc3\xa9"
    # derivations hash the raw bytes too
    assert parse_recipe(r'rc4(key=md5("\xff\x00"))').steps[0].params["key"] == hashlib.md5(b"\xff\x00").digest()
    # ASCII escapes and literal non-ASCII text are unchanged
    assert parse_recipe(r'xor_multi(key="\x41b")').steps[0].params["key"] == b"Ab"
    assert parse_recipe('xor_multi(key="é")').steps[0].params["key"] == b"\xc3\xa9"
    pipeline = parse_recipe(r'xor_multi(key="\x9a\x1f")')
    assert parse_recipe(format_recipe(pipeline)) == pipeline


def test_hex_escapes_in_text_parameters_stay_text():
    # a \x80..\xff escape is the code point U+0080..U+00FF where a parameter takes text
    pipeline = parse_recipe(r'dsl(program="b ^= 0x55 # caf\xe9")')
    assert pipeline.steps[0].params["program"] == "b ^= 0x55 # café"
    assert pipeline.apply(b"abc").hex() == "343736"
    assert recipe_steps(r'base64_decode(pad="\xe9") | xor_multi("\xe9")') == [
        ("base64_decode", {"pad": "é"}), ("xor_multi", {"key": b"\xe9"})]
    # a parameter that takes neither bytes nor text still names the text it was given
    with pytest.raises(ParseError, match="xor_single.key must be an integer, got str"):
        parse_recipe(r'xor_single("\xe9")')
    with pytest.raises(ParseError, match="found 'é'"):
        parse_recipe(r'"\xe9"')


def test_chacha20_accepts_a_16_byte_key_with_an_8_byte_nonce():
    key, nonce = bytes(range(16)), bytes(range(8))
    pipeline = parse_recipe(f"chacha20(key=hex:{key.hex()}, nonce=hex:{nonce.hex()})")
    assert pipeline.apply(b"attack at dawn") == C.chacha20(b"attack at dawn", key, nonce)
    with pytest.raises(ParseError):  # the 16-byte key needs the original 8-byte nonce layout
        parse_recipe(f"chacha20(key=hex:{key.hex()}, nonce=hex:{bytes(12).hex()})")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def test_report_status_notes_and_function_cells_stay_on_one_line():
    item = dataclasses.replace(
        DecodeOutcome(0x1000, b"src", b"text", 0.9, True, "text", "ascii", None),
        warnings=("called through thunk a\nb; wrapper c\rd",))
    rows = [ReportRow(call_site=0x2000, function="evil\nname", status="failed: line one\nline two")]
    report = outcomes_report("t", [item], rows=rows)
    [row] = [line for line in report.splitlines() if line.startswith("| [0x1000]")]
    # escape_text turns the control characters into \n / \r, which md_escape then keeps literal (\\n)
    assert "called through thunk a\\\\nb; wrapper c\\\\rd" in row
    assert "failed: line one\\\\nline two" in row and "evil\\\\nname" in row
    assert row.endswith("|") and row.count(" | ") == 8


# ---------------------------------------------------------------------------
# lazy table splitting
# ---------------------------------------------------------------------------

def test_terminated_splitter_stops_at_the_entry_asked_for():
    blob = b"one\x00two\x00three\x00" + bytes(4 * MAX_ENTRIES)  # far more empty entries than a table may have
    with pytest.raises(ParseError):
        split_terminated(blob, keep_empty=True)
    splitter = T.TerminatedSplitter(blob, keep_empty=True)
    assert splitter.entry(2) == (8, b"three") and splitter.found == 3
    assert splitter.entry(0) == (0, b"one") and splitter.entry(3) == (14, b"")
    with pytest.raises(ParseError):
        splitter.entry(MAX_ENTRIES)
    for bad in (-1, True, "1"):
        with pytest.raises(ParseError):
            splitter.entry(bad)
    short = T.TerminatedSplitter(b"a\x00\x00b")
    assert short.entry(1) == (3, b"b") and short.entry(2) is None and short.found == 2
    wide = T.TerminatedSplitter("ab".encode("utf-16-le") + b"\x00\x00x", 2)  # trailing odd byte
    assert wide.entry(0) == (0, "ab".encode("utf-16-le")) and wide.entry(1) is None
    assert T.TerminatedSplitter(b"").entry(0) is None
    with pytest.raises(ParseError):
        T.TerminatedSplitter(b"x", 3)
    # agrees with split_terminated where that one works
    blob = b"\x00a\x00\x00bc\x00d"
    for keep in (False, True):
        eager = split_terminated(blob, keep_empty=keep)
        lazy = T.TerminatedSplitter(blob, keep_empty=keep)
        assert [lazy.entry(index) for index in range(len(eager))] == eager and lazy.entry(len(eager)) is None


# ---------------------------------------------------------------------------
# brute-force cancellation
# ---------------------------------------------------------------------------

def _count_scores(monkeypatch, after=None):
    calls = []
    real = B.score_plaintext

    def counting(text):
        if after is None or after.is_set():
            calls.append(1)
        return real(text)

    monkeypatch.setattr(B, "score_plaintext", counting)
    return calls


def test_cancellation_is_polled_while_many_strings_are_scored(monkeypatch):
    samples = [C.xor_single(ENGLISH[index % 64:index % 64 + 64], 0x41) for index in range(300)]
    calls = _count_scores(monkeypatch)
    polls = []

    def cancel():
        polls.append(1)
        return True

    assert B.brute_force_many(samples, ["xor_single"], terminator="none", should_cancel=cancel) == []
    # cancelled while the first candidate passing the prefilter was scored, not after 256 candidates
    assert polls == [1] and len(calls) < len(samples)


def test_xor_multi_stops_scoring_once_cancelled_and_keeps_the_keys_ranked(monkeypatch):
    samples = [C.xor_multi(ENGLISH[index:index + 48], b"K3y!") for index in range(0, 80, 2)]
    requested = threading.Event()
    real_keys = B._xor_multi_keys

    def keys_then_cancel(*args, **kwargs):
        yield from real_keys(*args, **kwargs)
        requested.set()  # the user cancels right after the key search

    monkeypatch.setattr(B, "_xor_multi_keys", keys_then_cancel)
    calls = _count_scores(monkeypatch, after=requested)
    found = B.brute_force_many(samples, ["xor_multi"], terminator="none", should_cancel=requested.is_set)
    # only the best candidate is decoded in full; the ranked keys are not scored again
    assert len(found) == 1 and len(calls) <= len(samples)
    full = B.brute_force_many(samples, ["xor_multi"], terminator="none")
    assert full == B.brute_force_many(samples, ["xor_multi"], terminator="none", should_cancel=lambda: False)
