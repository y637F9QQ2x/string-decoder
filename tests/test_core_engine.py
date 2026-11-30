from __future__ import annotations

import math

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core.engine import DecodeOutcome, check_threshold, decode_bytes
from string_decoder.core.errors import ParseError
from string_decoder.core.pipeline import TransformPipeline, step
from string_decoder.core.recipe import parse_recipe


def test_successful_decode():
    pipeline = parse_recipe("base64_decode | xor_single(0x21)")
    outcome = decode_bytes(pipeline, C.base64_encode(C.xor_single(b"kernel32.dll", 0x21)), address=0x401000)
    assert outcome.ok and outcome.error is None
    assert outcome.output == b"kernel32.dll" and outcome.text == "kernel32.dll" and outcome.encoding == "ascii"
    assert outcome.plausible and outcome.score > 0.5 and outcome.address == 0x401000
    assert outcome.source == C.base64_encode(C.xor_single(b"kernel32.dll", 0x21))


def test_failures_are_reported_not_raised():
    outcome = decode_bytes(parse_recipe("base64_decode"), b"!!!!")
    assert not outcome.ok and "invalid base64 character" in outcome.error
    assert outcome.output == b"" and outcome.score == 0.0 and not outcome.plausible
    outcome = decode_bytes(parse_recipe("aes_ecb_decrypt(key=hex:00000000000000000000000000000000)"), b"abc")
    assert "multiple of 16" in outcome.error
    outcome = decode_bytes(TransformPipeline([step("not")]), bytes(10))
    assert outcome.ok and not outcome.plausible


def test_terminator_and_threshold():
    pipeline = parse_recipe("xor_single(0x10)")
    data = C.xor_single(b"user32.dll\x00junk", 0x10)
    assert decode_bytes(pipeline, data, terminator="nul").output == b"user32.dll"
    assert decode_bytes(pipeline, data).output == b"user32.dll\x00junk"
    score = decode_bytes(pipeline, data, terminator="nul").score
    assert decode_bytes(pipeline, data, terminator="nul", threshold=score).plausible is False
    assert decode_bytes(pipeline, data, terminator="nul", threshold=0).plausible is True


def test_argument_validation():
    pipeline = parse_recipe("not")
    with pytest.raises(ParseError):
        decode_bytes([step("not")], b"a")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        decode_bytes(pipeline, b"a", terminator="eol")
    for bad in (-0.1, 1.5, math.nan, math.inf, "0.5", True, None):
        with pytest.raises(ParseError):
            check_threshold(bad)
        with pytest.raises(ParseError):
            decode_bytes(pipeline, b"a", threshold=bad)  # type: ignore[arg-type]
    assert check_threshold(0) == 0.0 and check_threshold(1) == 1.0 and check_threshold(0.25) == 0.25


def test_outcome_is_immutable():
    outcome = DecodeOutcome(None, b"", b"", 0.0, False, "", "ascii")
    assert outcome.ok
    with pytest.raises(Exception):
        outcome.score = 1.0  # type: ignore[misc]
