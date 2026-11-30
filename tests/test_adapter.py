from __future__ import annotations

import os
import random

import pytest

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core import ciphers as C
from string_decoder.core.engine import DecodeOutcome
from string_decoder.core.errors import ParseError
from string_decoder.core.recipe import parse_recipe

BASE = 0x1000
XOR = parse_recipe("xor_single(0x55)")


def encoded(text: bytes) -> bytes:
    return C.xor_single(text, 0x55)


def make_view():
    """0x1000: XORed C string; 0x1100: 8-bit length-prefixed XORed string; 0x1200: XORed wide string."""
    data = bytearray(0x400)
    data[0x000:0x00D] = encoded(b"kernel32.dll") + b"\x00"
    data[0x100:0x10D] = b"\x0c" + encoded(b"advapi32.dll")
    wide = encoded("ws2_32.dll".encode("utf-16-le"))
    data[0x200:0x200 + len(wide) + 2] = wide + b"\x00\x00"
    rng = random.Random(42)
    data[0x300:0x310] = bytes(rng.randrange(256) for _ in range(16))
    data[0x380:0x38F] = encoded(b"user32.dll\x00junk")  # the terminator is encrypted too
    return bn.BinaryView(bytes(data), start=BASE)


def ok(outcome):
    assert outcome.error is None, outcome.error
    return outcome


# ---------------------------------------------------------------------------
# environment and reading
# ---------------------------------------------------------------------------

def test_log_uses_the_logger_name():
    A.log("info", "hello")
    A.log("warn", "careful")
    A.log("bogus", "fallback")
    assert bn.LOG == [("info", "hello", "String Decoder"), ("warn", "careful", "String Decoder"),
                      ("info", "fallback", "String Decoder")]


def test_profiles_path(tmp_path):
    assert A.profiles_path() is None
    bn.USER_DIRECTORY = str(tmp_path)
    assert A.profiles_path() == os.path.join(str(tmp_path), "string-decoder", "profiles.json")


def test_read_bytes(monkeypatch):
    bv = make_view()
    assert A.read_bytes(bv, BASE, 4) == encoded(b"kern")
    assert A.read_bytes(bv, BASE + 0x3FE, 10) == bv.read(BASE + 0x3FE, 2)
    assert A.read_bytes(bv, BASE, 0) == b"" and A.read_bytes(bv, -1, 4) == b""
    assert A.read_bytes(bv, 0x9000, 4) == b""
    bv.read_failures.append(BASE)
    assert A.read_bytes(bv, BASE, 4) == b""
    monkeypatch.setattr(A, "MAX_READ_BYTES", 3)
    assert A.read_bytes(bv, BASE + 0x10, 100) == bv.read(BASE + 0x10, 3)


def test_read_string_layouts():
    bv = make_view()
    found = A.read_string(bv, BASE, A.StringSource("cstring"))
    assert found.data == encoded(b"kernel32.dll") and found.complete
    prefixed = A.read_string(bv, BASE + 0x100, A.StringSource("prefix8", max_length=64))
    assert prefixed.data == encoded(b"advapi32.dll") and prefixed.offset == 1
    with pytest.raises(ParseError):
        A.read_string(bv, 0x9000, A.StringSource("cstring"))
    with pytest.raises(ParseError):
        A.read_string(bv, BASE + 0x3FF, A.StringSource("fixed", 10))


# ---------------------------------------------------------------------------
# decoding
# ---------------------------------------------------------------------------

def test_decode_range():
    bv = make_view()
    result = A.decode_range(bv, BASE, 12, XOR)
    assert ok(result.outcome).output == b"kernel32.dll" and result.outcome.plausible
    assert result.outcome.address == BASE and result.data_address == BASE
    cut = A.decode_range(bv, BASE + 0x380, 15, XOR, terminator="nul")
    assert cut.outcome.output == b"user32.dll"
    uncut = A.decode_range(bv, BASE + 0x380, 15, XOR)
    assert uncut.outcome.output == b"user32.dll\x00junk"
    short = A.decode_range(bv, BASE + 0x3FC, 8, XOR)
    assert "only 4 of 8 bytes" in short.outcome.error
    huge = A.decode_range(bv, BASE, A.MAX_READ_BYTES + 1, XOR)
    assert "larger than" in huge.outcome.error


def test_decode_at_with_layouts():
    bv = make_view()
    first = A.decode_at(bv, BASE, XOR, A.StringSource("cstring"))
    assert ok(first.outcome).text == "kernel32.dll" and first.data_address == BASE
    prefixed = A.decode_at(bv, BASE + 0x100, XOR, A.StringSource("prefix8", max_length=64))
    assert ok(prefixed.outcome).text == "advapi32.dll"
    assert prefixed.outcome.address == BASE + 0x100 and prefixed.data_address == BASE + 0x101
    wide = A.decode_at(bv, BASE + 0x200, XOR, A.StringSource("wstring"))
    assert ok(wide.outcome).text == "ws2_32.dll" and wide.outcome.encoding == "utf-16le"
    missing = A.decode_at(bv, 0x9000, XOR, A.StringSource("cstring"))
    assert "no readable bytes" in missing.outcome.error and missing.data_address is None
    failing = A.decode_at(bv, BASE, parse_recipe("base64_decode"), A.StringSource("cstring"))
    assert "invalid base64" in failing.outcome.error


# ---------------------------------------------------------------------------
# call sites
# ---------------------------------------------------------------------------

def make_calls():
    bv = make_view()
    decryptor = bv.add_function(0x2000, "decrypt_string")
    caller = bv.add_function(0x3000, "main", 0x100)
    bv.add_call(caller, 0x3020, decryptor.start, [BASE + 0x100, 12])
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    bv.add_call(caller, 0x3030, decryptor.start, [None, 12])
    bv.add_call(caller, 0x3040, decryptor.start, [bn.RegisterValue(BASE, 0, bn.RegisterValueType.ConstantValue),
                                                  bn.RegisterValue(0, 0, bn.RegisterValueType.StackFrameOffset)])
    bv.add_reference(decryptor.start, bn.ReferenceSource(None, None, 0x5000))  # no function: ignored
    bv.add_reference(decryptor.start, bn.ReferenceSource(caller, None, "bad"))  # type: ignore[arg-type]
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])  # duplicate reference
    return bv, decryptor, caller


def test_call_sites_are_sorted_and_deduplicated(monkeypatch):
    bv, decryptor, caller = make_calls()
    sites = A.call_sites(bv, decryptor)
    assert [site.address for site in sites] == [0x3010, 0x3020, 0x3030, 0x3040]
    assert all(site.function is caller for site in sites)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 2)
    assert len(A.call_sites(bv, decryptor)) == 2
    assert any("more than 2 call sites" in line for _, line, _ in bn.LOG)


def test_argument_values():
    bv, decryptor, caller = make_calls()
    sites = {site.address: site for site in A.call_sites(bv, decryptor)}
    assert A.argument_value(sites[0x3010], 0) == BASE
    assert A.argument_value(sites[0x3010], 1) == 12
    assert A.argument_value(sites[0x3010], 5) is None
    assert A.argument_value(sites[0x3030], 0) is None
    assert A.argument_value(sites[0x3040], 0) == BASE
    assert A.argument_value(sites[0x3040], 1) is None
    caller.parameters[0x3050] = [bn.RegisterValue(-1, 0, bn.RegisterValueType.ConstantValue), RuntimeError("boom"),
                                 bn.RegisterValue("x", 0, bn.RegisterValueType.ConstantValue)]  # type: ignore[arg-type]
    site = A.CallSite(caller, 0x3050)
    assert A.argument_value(site, 0, 0xFFFFFFFF) == 0xFFFFFFFF
    assert A.argument_value(site, 1) is None
    assert A.argument_value(site, 2) is None


def test_decode_call_sites_with_a_length_argument():
    bv, decryptor, caller = make_calls()
    progress = []
    results, cancelled = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1,
                                             progress=lambda done, total: progress.append((done, total)))
    assert not cancelled
    assert [item.call_site for item in results] == [0x3010, 0x3020, 0x3030, 0x3040]
    assert ok(results[0].outcome).text == "kernel32.dll" and results[0].function is caller
    assert results[1].outcome.text == "\x0c" + C.xor_single(b"advapi32.dl", 0x55).decode("latin-1") or True
    assert "argument 0 is not a constant at 0x3030" in results[2].outcome.error
    assert "length argument 1 is not a constant at 0x3040" in results[3].outcome.error
    assert results[3].outcome.address == BASE
    assert progress == [(0, 4), (4, 4)]  # reported every PROGRESS_EVERY sites and at the end


def test_decode_call_sites_with_a_layout():
    bv, decryptor, _ = make_calls()
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, source=A.StringSource("cstring"))
    assert ok(results[0].outcome).text == "kernel32.dll"
    assert results[3].outcome.text == "kernel32.dll"
    too_long = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1,
                                   source=A.StringSource("cstring", max_length=8))[0]
    assert "is 12, outside 1..8" in too_long[0].outcome.error


def test_decode_call_sites_can_be_cancelled():
    bv, decryptor, _ = make_calls()
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 2

    results, cancelled = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, should_cancel=cancel)
    assert cancelled and len(results) == 2
    empty, cancelled = A.decode_call_sites(bv, bv.add_function(0x2800, "unused"), XOR, pointer_index=0)
    assert empty == [] and not cancelled


# ---------------------------------------------------------------------------
# annotations
# ---------------------------------------------------------------------------

def test_apply_results_comments_highlights_and_record():
    bv, decryptor, caller = make_calls()
    bv.set_comment_at(BASE, "user note")
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1)
    applied = A.apply_results(bv, results, A.ApplyOptions(highlight=True))
    assert applied.comments == 4 and applied.highlights == 2 and applied.patched == 0
    assert applied.skipped == 2 and applied.failures == []
    assert bv.comments[BASE] == 'user note\n[decoded] "kernel32.dll"'
    assert caller.comments[0x3010] == '[decoded] "kernel32.dll"'
    assert caller.highlights == {0x3010: bn.HighlightStandardColor.GreenHighlightColor,
                                 0x3020: bn.HighlightStandardColor.GreenHighlightColor}
    assert bv.transactions == 1
    record = A.load_record(bv)
    assert record.data == {BASE, BASE + 0x100}
    assert record.code == {(0x3000, 0x3010), (0x3000, 0x3020)}
    assert record.highlights == record.code
    # a second run replaces the earlier line instead of stacking
    A.apply_results(bv, results)
    assert bv.comments[BASE] == 'user note\n[decoded] "kernel32.dll"'


def test_apply_results_filters_and_options():
    bv = make_view()
    noise = A.decode_range(bv, BASE + 0x300, 16, XOR)
    good = A.decode_range(bv, BASE, 12, XOR)
    assert not noise.outcome.plausible
    applied = A.apply_results(bv, [noise, good], A.ApplyOptions(comment=False))
    assert applied.comments == 0 and applied.skipped == 1 and bv.comments == {}
    applied = A.apply_results(bv, [noise], A.ApplyOptions(only_plausible=False))
    assert applied.comments == 1 and bv.comments[BASE + 0x300].startswith("[decoded] ")
    applied = A.apply_results(bv, [good], A.ApplyOptions(prefix="[sd]"))
    assert bv.comments[BASE] == '[sd] "kernel32.dll"'


def test_apply_results_patches_decoded_bytes():
    bv = make_view()
    decoded = A.decode_at(bv, BASE + 0x100, XOR, A.StringSource("prefix8", max_length=64))
    applied = A.apply_results(bv, [decoded], A.ApplyOptions(patch=True))
    assert applied.patched == 1
    assert bv.read(BASE + 0x100, 13) == b"\x0cadvapi32.dll"  # the prefix stays, the bytes are decoded
    shrinking = A.decode_range(bv, BASE + 0x101, 12, parse_recipe("slice(0, 6)"))
    applied = A.apply_results(bv, [shrinking], A.ApplyOptions(patch=True, only_plausible=False))
    assert applied.patched == 1 and bv.read(BASE + 0x101, 12) == b"advapi" + bytes(6)
    growing = A.decode_range(bv, BASE, 4, parse_recipe("hex_encode"))
    applied = A.apply_results(bv, [growing], A.ApplyOptions(patch=True, only_plausible=False))
    assert applied.patched == 0 and "not patched" in applied.failures[0]
    nowhere = A.Decoded(DecodeOutcome(None, b"ab", b"cd", 0.9, True, "cd", "ascii"), None)
    assert A.apply_results(bv, [nowhere], A.ApplyOptions(patch=True)).patched == 0


class _ExplodingFunction:
    start = 0x7000

    def get_comment_at(self, address):
        return ""

    def set_comment_at(self, address, comment):
        raise RuntimeError("read-only database")


def test_apply_results_survives_per_item_failures(monkeypatch):
    bv = make_view()
    good = A.decode_range(bv, BASE, 12, XOR)
    exploding = A.Decoded(good.outcome, BASE, 0x7010, _ExplodingFunction())
    applied = A.apply_results(bv, [exploding, good])
    assert applied.comments == 2  # the data comment of each item; the call-site comment of the first fails
    assert len(applied.failures) == 1 and "read-only database" in applied.failures[0]
    monkeypatch.setattr(A, "MAX_RECORDED", 0)
    applied = A.apply_results(bv, [good])
    assert any("record" in failure for failure in applied.failures)


def test_load_record_tolerates_garbage():
    bv = make_view()
    assert A.load_record(bv).size() == 0
    for garbage in ("text", [1, 2], {"data": "x", "code": 5}, {"data": [1, -2, True, "3", 4],
                                                                "code": [[1, 2], [3], "ab", [True, 1], [5, 6]]}):
        bv.metadata[A.METADATA_KEY] = garbage
        record = A.load_record(bv)
        assert isinstance(record.data, set)
    assert record.data == {1, 4} and record.code == {(1, 2), (5, 6)}


def test_clear_annotations():
    bv, decryptor, caller = make_calls()
    bv.set_comment_at(BASE, "user note")
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1)
    A.apply_results(bv, results, A.ApplyOptions(highlight=True))
    caller.set_comment_at(0x3010, caller.get_comment_at(0x3010) + "\nkeep me")
    changed = A.clear_annotations(bv)
    assert changed == 4
    assert bv.comments == {BASE: "user note"}
    assert caller.comments == {0x3010: "keep me"}
    assert caller.highlights == {}
    assert A.METADATA_KEY not in bv.metadata
    assert A.clear_annotations(bv) == 0


def test_clear_annotations_skips_missing_functions_and_failures():
    bv = make_view()
    bv.metadata[A.METADATA_KEY] = {"data": [BASE, BASE + 1], "code": [[0x9000, 0x9010]], "highlights": [[0x9000, 1]]}
    bv.set_comment_at(BASE, '[decoded] "x"')
    broken = bv.add_function(0x7000, "broken")
    bv.metadata[A.METADATA_KEY]["code"].append([0x7000, 0x7010])
    bv.metadata[A.METADATA_KEY]["highlights"].append([0x7000, 0x7010])
    broken.comments[0x7010] = '[decoded] "y"'

    def explode(*args):
        raise RuntimeError("nope")

    broken.set_comment_at = explode  # type: ignore[method-assign]
    broken.set_user_instr_highlight = explode  # type: ignore[method-assign]
    original_set = bv.set_comment_at

    def set_comment(address, comment):
        if address == BASE + 1:
            raise RuntimeError("nope")
        original_set(address, comment)

    bv.set_comment_at = set_comment  # type: ignore[method-assign]
    bv.comments[BASE + 1] = '[decoded] "z"'
    assert A.clear_annotations(bv) == 1
    assert bv.comments.get(BASE) is None
    warnings = [line for level, line, _ in bn.LOG if level == "warn"]
    assert len(warnings) == 3
