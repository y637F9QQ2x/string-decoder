"""Regression tests for adapter defects: padded tables, bounded sample reads, the annotation record, stored size."""

from __future__ import annotations

import threading

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core import ciphers as C
from string_decoder.core.engine import DecodeOutcome
from string_decoder.core.recipe import parse_recipe

BASE = 0x1000
XOR = parse_recipe("xor_single(0x55)")


def enc(text: bytes) -> bytes:
    return C.xor_single(text, 0x55)


def calls_to(bv, arguments):
    decryptor = bv.add_function(0x2000, "decrypt")
    caller = bv.add_function(0x3000, "main", 0x400)
    for number, args in enumerate(arguments):
        bv.add_call(caller, 0x3010 + 0x10 * number, decryptor.start, args)
    return decryptor, caller


def outcome(address: int, text: str = "text") -> DecodeOutcome:
    return DecodeOutcome(address, b"src", text.encode("utf-8"), 0.9, True, text, "ascii", None)


def test_index_lookups_into_a_table_followed_by_zero_padding():
    # one table, then 128 KiB of zero bytes: more than MAX_ENTRIES empty entries inside the read window
    data = bytearray(0x30000)
    data[0x100:0x10E] = enc(b"one") + b"\x00" + enc(b"two") + b"\x00" + enc(b"three") + b"\x00"
    rotated = parse_recipe("ror_byte(3)")
    data[0x200:0x20E] = rotated.inverse().apply(b"one\x00two\x00three\x00")  # NUL stays NUL
    bv = bn.BinaryView(bytes(data), start=BASE)
    decryptor, _ = calls_to(bv, [[0], [2], [5]])
    plain, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x100, "nul"), terminator="nul")
    assert [item.outcome.text for item in plain[:2]] == ["one", "three"]
    assert plain[1].data_address == BASE + 0x108 and "at most" not in (plain[2].outcome.error or "")
    decoded, _ = A.decode_table_calls(bv, decryptor, rotated, A.TableSpec(BASE + 0x200, "nul_decoded"))
    assert [item.outcome.text for item in decoded[:2]] == ["one", "three"]
    assert decoded[1].data_address == BASE + 0x208
    short = bn.BinaryView(bytes(data[:0x10E]), start=BASE)
    decryptor_far, _ = calls_to(short, [[7], [200_000]])
    far, _ = A.decode_table_calls(short, decryptor_far, XOR, A.TableSpec(BASE + 0x100, "nul"))
    assert "index 7 is past the 3 strings of the table" in far[0].outcome.error
    assert "past the 100000 entries" in far[1].outcome.error
    bad, _ = A.decode_table_calls(short, decryptor_far, parse_recipe("base64_decode"),
                                  A.TableSpec(BASE + 0x100, "nul_decoded"))
    assert "byte-wise recipe" in bad[0].outcome.error


def test_joint_brute_force_samples_stop_at_the_limits(monkeypatch):
    data = bytearray(0x400)
    for number in range(6):
        data[0x40 * number:0x40 * number + 13] = enc(b"string%06d" % number) + b"\x00\x00\x00"
    bv = bn.BinaryView(bytes(data), start=BASE)
    decryptor, _ = calls_to(bv, [[BASE + 0x40 * number] for number in range(6)])
    reads = []
    real = A.read_string

    def counting(*args, **kwargs):
        reads.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(A, "read_string", counting)
    everything, total = A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource())
    assert len(everything) == 6 and total == 6 and len(reads) == 6
    reads.clear()
    strings, total = A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource(), max_strings=2)
    assert strings == everything[:3] and total == 6 and len(reads) == 3  # one more shows the limit was reached
    reads.clear()
    strings, _ = A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource(), max_bytes=20)
    assert strings == everything[:2] and len(reads) == 2
    # stats tell the caller how many calls were read before reading stopped
    stats = {}
    A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource(), max_strings=2, stats=stats)
    assert stats == {"read": 3}
    A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource(), stats=stats)
    assert stats == {"read": 6}


def test_concurrent_decode_runs_keep_each_others_annotation_record():
    bv = bn.BinaryView(bytes(0x400), start=BASE)
    first = [A.Decoded(outcome(BASE + number)) for number in range(20)]
    second = [A.Decoded(outcome(BASE + 0x100 + number)) for number in range(20)]
    barrier = threading.Barrier(2, timeout=10)
    entered = threading.local()
    real = bv.set_comment_at

    def set_comment_at(address, text):
        if not getattr(entered, "done", False):
            entered.done = True
            barrier.wait()  # both runs are under way before either writes
        real(address, text)

    bv.set_comment_at = set_comment_at
    threads = [threading.Thread(target=A.apply_results, args=(bv, results, A.ApplyOptions(only_plausible=False)))
               for results in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len(bv.comments) == 40
    assert A.load_record(bv).data == {item.outcome.address for item in first + second}


def test_clear_keeps_what_a_run_finishing_meanwhile_recorded():
    bv = bn.BinaryView(bytes(0x400), start=BASE)
    old = [A.Decoded(outcome(BASE + number)) for number in range(3)]
    new = [A.Decoded(outcome(BASE + 0x100 + number)) for number in range(3)]
    A.apply_results(bv, old, A.ApplyOptions(only_plausible=False))
    real = bv.set_comment_at
    state = {"done": False}

    def set_comment_at(address, text):
        real(address, text)
        if not state["done"]:
            state["done"] = True
            A.apply_results(bv, new, A.ApplyOptions(only_plausible=False))  # another task finishes now

    bv.set_comment_at = set_comment_at
    cleared = A.clear_annotations_report(bv)
    assert cleared.comments == 3
    assert A.load_record(bv).data == {item.outcome.address for item in new}
    bv.set_comment_at = real
    assert A.clear_annotations_report(bv).comments == 3 and A.load_record(bv).data == set()


def test_stored_results_are_charged_their_escaped_json_size(monkeypatch):
    text = "é" * 100  # 100 characters, 600 once JSON-escaped; 200 output bytes = 400 hex digits
    item = A.Decoded(DecodeOutcome(BASE, b"src", text.encode("utf-8"), 0.9, True, text, "utf-8", None))
    monkeypatch.setattr(A, "MAX_STORED_BYTES", 700)
    [record] = A.result_records([item])
    assert A.STORED_TRUNCATED_WARNING in record["warnings"] and record["output_hex"] == ""
    ascii_item = A.Decoded(DecodeOutcome(BASE, b"src", b"a" * 100, 0.9, True, "a" * 100, "ascii", None))
    [record] = A.result_records([ascii_item])
    assert A.STORED_TRUNCATED_WARNING not in record["warnings"] and record["text"] == "a" * 100


def test_record_length_out_of_range_names_the_record():
    data = bytearray(0x200)
    data[0x40:0x4A] = enc(b"user32.dll")
    data[0x110:0x114] = (BASE + 0x40).to_bytes(4, "little")
    data[0x114:0x118] = (100_000).to_bytes(4, "little")
    bv = bn.BinaryView(bytes(data), start=BASE)
    decryptor, _ = calls_to(bv, [[BASE + 0x110]])
    results, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, indirect="ptr_len"))
    error = results[0].outcome.error
    assert "the {pointer, length} record at 0x1110 holds length 100000, outside 1..4096" in error
    assert "None" not in error
