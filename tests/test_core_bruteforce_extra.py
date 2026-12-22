"""Brute force: UTF-16 strings, repeating XOR keys, joint scoring, pre/post recipes and the combined families."""

from __future__ import annotations

import random
import tracemalloc

import pytest

from string_decoder.core import bruteforce as B
from string_decoder.core import ciphers as C
from string_decoder.core import textcodecs as T
from string_decoder.core.bruteforce import DEFAULT_FAMILIES, Candidate, brute_force, brute_force_many, solve_xor_key
from string_decoder.core.errors import ParseError
from string_decoder.core.recipe import format_recipe, parse_recipe

EVERYDAY = DEFAULT_FAMILIES + ("xor_chain", "xor_multi", "xor_rol", "rol_xor")


def test_regression_xor_encrypted_utf16_string_with_auto_terminator():
    """A NUL terminator must not cut UTF-16 text after its first character (the critical finding)."""
    wide = "CreateRemoteThread kernel32.dll".encode("utf-16-le") + b"\x00\x00" + b"\x11\x22garbage"
    secret = C.xor_single(wide, 0x5A)
    best = brute_force(secret, terminator="auto", top=3)[0]
    assert dict(best.config) == {"name": "xor_single", "key": 0x5A}
    assert best.output == "CreateRemoteThread kernel32.dll".encode("utf-16-le")
    assert best.score > 0.9
    # with a plain NUL cut only the first character survives and the right key loses
    assert dict(brute_force(secret, terminator="nul", top=1)[0].config) != {"name": "xor_single", "key": 0x5A}


def test_multi_byte_xor_is_recovered():
    plain = b"http://evil.example.com/gate.php\x00"
    secret = C.xor_multi(plain, b"K3y!")
    best = brute_force(secret, EVERYDAY, terminator="auto", top=5)[0]
    assert dict(best.config) == {"name": "xor_multi", "key": "4b337921", "offset": 0}
    assert best.output == plain[:-1] and best.family == "xor_multi"
    assert format_recipe(best.recipe_config()) == 'xor_multi(key="K3y!")'


def test_multi_byte_xor_with_constraints():
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
    secret = C.xor_multi(plain, b"\x13\x37\xc0\xde\x42")
    for kwargs in ({"terminated": True}, {"crib": b"Software"}, {"crib": b"Micro", "crib_offset": 9}):
        best = brute_force(secret, ["xor_multi"], terminator="auto", top=3, **kwargs)[0]
        assert bytes.fromhex(best.config["key"]) == b"\x13\x37\xc0\xde\x42", kwargs
    # contradicting constraints leave no candidates of that length but never fail
    assert all(len(bytes.fromhex(item.config["key"])) != 5 for item in
               brute_force(secret, ["xor_multi"], top=3, crib=b"zzzzzzzz", crib_offset=0))
    assert brute_force(secret, ["xor_multi"], crib=b"x" * 60, crib_offset=0) == []


def test_solve_xor_key():
    secret = C.xor_multi(b"the quick brown fox jumps over the lazy dog " * 3, b"ab")
    assert solve_xor_key([secret], 2) == b"ab"
    assert solve_xor_key([secret], 2, {0: 0x11}) == b"\x11b"
    with pytest.raises(ParseError):
        solve_xor_key([secret], 0)


def test_joint_brute_force_over_many_strings():
    strings = [b"kernel32.dll", b"VirtualAlloc", b"GetProcAddress", b"cmd.exe /c", b"LoadLibraryA", b"ws2_32.dll"]
    key = b"\x13\x37\xc0\xde\xbe\xef"
    best = brute_force_many([C.xor_multi(item, key) for item in strings], ["xor_multi"], terminator="auto", top=3)[0]
    assert bytes.fromhex(best.config["key"]) == key
    assert best.outputs[:3] == (b"kernel32.dll", b"VirtualAlloc", b"GetProcAddress")
    assert len(best.per_string) == len(strings)
    single = brute_force_many([C.xor_single(item, 0x41) for item in strings], EVERYDAY, terminator="auto",
                              aggregate="min", top=3)[0]
    assert dict(single.config) == {"name": "xor_single", "key": 0x41}
    assert single.score == min(single.per_string)


def test_pre_and_post_recipes():
    encoded = C.base64_encode(C.xor_single(b"GetProcAddress", 0x21))
    best = brute_force(encoded, ["xor_single"], pre=parse_recipe("base64_decode"))[0]
    assert dict(best.config) == {"name": "xor_single", "key": 0x21} and best.output == b"GetProcAddress"
    assert format_recipe(best.recipe_config(parse_recipe("base64_decode"))) == "base64_decode | xor_single(key=0x21)"
    padded = C.xor_single(C.pkcs7_pad(b"user32.dll", 16), 0x33)
    post = parse_recipe("pkcs7_unpad")
    best = brute_force(padded, ["xor_single"], post=post)[0]
    assert best.output == b"user32.dll" and dict(best.config)["key"] == 0x33
    assert format_recipe(best.recipe_config(None, post)) == "xor_single(key=0x33) | pkcs7_unpad"
    with pytest.raises(ParseError) as info:
        brute_force(b"!!!", ["xor_single"], pre=parse_recipe("base64_decode"))
    assert "the pre-recipe failed" in str(info.value)
    # strings the pre-recipe cannot handle are left out of a joint search
    mixed = [C.base64_encode(C.xor_single(b"kernel32.dll", 7)), b"!!!"]
    assert brute_force_many(mixed, ["xor_single"], pre=parse_recipe("base64_decode"))[0].outputs == (b"kernel32.dll",)


def test_left_out_strings_are_reported_and_outputs_map_back_to_the_samples():
    # 4 samples, 3 of them rejected by the pre-recipe or empty: none may vanish without a trace
    samples = [b"!!!", C.base64_encode(C.xor_single(b"kernel32.dll", 7)), b"", C.base64_encode(b"")]
    skipped = []
    best = brute_force_many(samples, ["xor_single"], pre=parse_recipe("base64_decode"), skipped=skipped)[0]
    assert best.outputs == (b"kernel32.dll",) and len(best.per_string) == 1
    assert best.indices == (1,)  # the output is the one of samples[1], not of samples[0]
    assert [index for index, _ in skipped] == [0, 2, 3]
    assert skipped[0][1].startswith("the pre-recipe failed: ")
    assert skipped[1][1] == skipped[2][1] == "the pre-recipe output is empty"
    # without a pre-recipe only empty strings are left out
    skipped = []
    plain = [b"", C.xor_single(b"user32.dll", 9), C.xor_single(b"advapi32.dll", 9)]
    best = brute_force_many(plain, ["xor_single"], skipped=skipped)[0]
    assert skipped == [(0, "the string is empty")] and best.indices == (1, 2)
    assert best.outputs == (b"user32.dll", b"advapi32.dll")
    # nothing left out: every index, in order; an empty result still reports what was left out
    skipped = []
    assert brute_force_many(plain[1:], ["xor_single"], skipped=skipped)[0].indices == (0, 1) and skipped == []
    assert brute_force_many([b"", b""], skipped=skipped) == [] and skipped == [(0, "the string is empty"),
                                                                             (1, "the string is empty")]
    assert brute_force(C.xor_single(b"user32.dll", 9), ["xor_single"])[0].indices == (0,)
    with pytest.raises(ParseError):
        brute_force_many(plain, ["xor_single"], skipped=())  # type: ignore[arg-type]


@pytest.mark.parametrize("family,steps,make", [
    ("xor_rol", [{"name": "xor_single", "key": 0x10}, {"name": "rol_byte", "n": 3}],
     lambda data: C.xor_single(C.ror_byte(data, 3), 0x10)),
    ("rol_xor", [{"name": "rol_byte", "n": 2}, {"name": "xor_single", "key": 0x55}],
     lambda data: C.ror_byte(C.xor_single(data, 0x55), 2)),
])
def test_combined_and_chained_families(family, steps, make):
    plain = b"privilege check: IsDebuggerPresent"
    best = brute_force(make(plain), [family])[0]
    assert best.output == plain
    assert [dict(step) for step in best.steps] == steps
    assert best.family == family


def test_xor_chain_family():
    plain = b"privilege check: IsDebuggerPresent"
    candidates = brute_force(C.xor_chain_encrypt(plain, 0x42), ["xor_chain"], top=100)
    # init only changes the first byte, so several inits look alike; the right one is among them
    assert candidates[0].output[1:] == plain[1:]
    assert {"name": "xor_chain_decrypt", "init": 0x42} in [dict(item.config) for item in candidates]


def test_slow_combined_families():
    plain = b"Mozilla/5.0 (Windows NT 10.0)"
    # encrypted as add-then-XOR: undone by XOR-then-subtract (xor_add), and the other way round (add_xor)
    for family, secret in (("xor_add", C.xor_single(C.add_sub(plain, 7, "add"), 0x33)),
                           ("add_xor", C.add_sub(C.xor_single(plain, 0x33), 7, "add"))):
        best = brute_force(secret, [family], top=1)[0]
        assert best.output == plain, family
        assert len(best.steps) == 2 and best.family == family


def test_candidate_helpers():
    candidate = Candidate(({"name": "not"},), b"x", 0.5)
    assert candidate.config == {"name": "not"} and candidate.family == "not" and candidate.outputs == ()
    assert candidate.recipe_config() == [{"name": "not"}]


def test_xor_multi_cannot_be_enumerated_and_short_strings_have_no_keys():
    with pytest.raises(ParseError):
        list(B.family_configs("xor_multi"))
    assert brute_force(b"abc", ["xor_multi"]) == []


def test_cancellation_inside_xor_multi():
    secret = C.xor_multi(b"The quick brown fox jumps over the lazy dog " * 2, b"key")
    assert brute_force(secret, ["xor_multi"], should_cancel=lambda: True) == []


def test_validation_of_new_arguments():
    for kwargs in ({"max_key_length": 1}, {"max_key_length": B.MAX_KEY_LENGTH + 1}, {"pre": "base64_decode"},
                   {"crib_offset": -1}, {"terminated": "yes"}, {"crib": "text"}):
        with pytest.raises((ParseError, Exception)):
            brute_force(b"abcdef", ["xor_single"], **kwargs)
    for samples in (b"abc", "abc", [b"a"] * (B.MAX_SAMPLES + 1)):
        with pytest.raises(ParseError):
            brute_force_many(samples)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        brute_force_many([b"a"], aggregate="max")
    assert brute_force_many([b"", b""]) == []


def test_joint_input_limit(monkeypatch):
    monkeypatch.setattr(B, "MAX_INPUT_BYTES", 4)
    with pytest.raises(ParseError):
        brute_force_many([b"abc", b"abc"])


# ---------------------------------------------------------------------------
# duplicate outputs, memory, cancellation and the pre-recipe limit
# ---------------------------------------------------------------------------

def _texts(count: int, length: int, seed: int) -> list:
    rng = random.Random(seed)
    words = [b"kernel32", b"dll", b"Virtual", b"Alloc", b"Software", b"Microsoft", b"cmd", b"exe", b"http", b"gate"]
    strings = []
    for _ in range(count):
        parts, size = [], 0
        while size < length:
            parts.append(rng.choice(words) + b" ")
            size += len(parts[-1])
        strings.append(b"".join(parts)[:length])
    return strings


def test_duplicate_outputs_are_detected_by_digest_as_by_the_outputs_themselves():
    rng = random.Random(5)
    heads = [bytes(rng.choice(b"\x00\xff\x01\x80" + bytes(range(0x41, 0x5B))) for _ in range(64)) for _ in range(200)]
    for family in [name for name in EVERYDAY if name != "xor_multi"]:
        by_tuple, by_digest = set(), set()
        kept_tuple, kept_digest = [], []
        for index, (_, outputs) in enumerate(B._enumerate(family, heads)):
            if outputs not in by_tuple:
                by_tuple.add(outputs)
                kept_tuple.append(index)
            digest = B._outputs_digest(outputs)
            if digest not in by_digest:
                by_digest.add(digest)
                kept_digest.append(index)
        assert kept_digest == kept_tuple, family
    # the digest is length-prefixed: the same bytes split differently are different outputs
    assert B._outputs_digest((b"ab", b"c")) != B._outputs_digest((b"a", b"bc"))
    assert len(B._outputs_digest((b"x" * 1000,) * 100)) == 16


def test_joint_brute_force_results_are_unchanged_by_the_digest(monkeypatch):
    strings = [C.xor_single(text, 0x5A) for text in _texts(12, 64, 1)]
    multi = [C.xor_multi(text, b"\x13\x37\xc0\xde") for text in _texts(8, 40, 2)]
    new = [brute_force_many(strings, list(EVERYDAY), terminator="auto", top=10),
           brute_force_many(multi, list(EVERYDAY), terminator="auto", top=10)]
    monkeypatch.setattr(B, "_outputs_digest", lambda outputs: tuple(outputs))  # the outputs themselves, as before
    old = [brute_force_many(strings, list(EVERYDAY), terminator="auto", top=10),
           brute_force_many(multi, list(EVERYDAY), terminator="auto", top=10)]
    assert new == old
    assert [(dict(item.config), item.score) for item in new[0]] == [(dict(item.config), item.score) for item in old[0]]
    assert dict(new[0][0].config) == {"name": "xor_single", "key": 0x5A}
    assert dict(new[1][0].config) == {"name": "xor_multi", "key": "1337c0de", "offset": 0}


def test_seen_outputs_do_not_accumulate_in_memory():
    rng = random.Random(9)
    data = [bytes(rng.randrange(256) for _ in range(128)) for _ in range(1000)]
    tracemalloc.start()
    try:
        brute_force_many(data, ["xor_rol", "rol_xor"])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # 3,570 keys x 128 KiB of outputs would be about 450 MiB if every candidate's outputs were kept
    assert peak < 16 * 1024 * 1024


def test_only_the_first_of_identical_outputs_is_kept():
    secret = C.not_bytes(b"GetProcAddress")  # "not" and xor_single(0xff) give the same output
    first = [dict(item.config) for item in brute_force(secret, ["xor_single", "not"], top=300)
             if item.output == b"GetProcAddress"]
    assert first == [{"name": "xor_single", "key": 0xFF}]
    first = [dict(item.config) for item in brute_force(secret, ["not", "xor_single"], top=300)
             if item.output == b"GetProcAddress"]
    assert first == [{"name": "not"}]


def test_finishing_stops_when_cancelled():
    secret = C.xor_single(b"GetProcAddress kernel32.dll", 0x21)
    full = brute_force(secret, ["xor_single"], top=10)
    assert len(full) > 1
    cancelled = brute_force(secret, ["xor_single"], top=10, should_cancel=lambda: True)
    assert len(cancelled) <= 1 and cancelled[0] == full[0]  # the best candidate is still decoded in full
    calls = []

    def cancel_after_two():
        calls.append(1)
        return len(calls) > 2

    partial = brute_force(secret, ["xor_single"], top=10, should_cancel=cancel_after_two)
    assert partial == full[:len(partial)] and len(partial) == 3


def test_pre_recipe_output_is_limited_in_total():
    bomb = T.zlib_compress(bytes(9 * 1024 * 1024))  # a few KiB that inflate to 9 MiB
    assert len(bomb) < 64 * 1024
    with pytest.raises(ParseError) as info:
        brute_force_many([bomb, bomb], ["xor_single"], pre=parse_recipe("zlib_decompress"))
    assert "pre-recipe output is limited to" in str(info.value)
    assert B.MAX_PRE_OUTPUT_BYTES == 16 * 1024 * 1024 and "MAX_PRE_OUTPUT_BYTES" in B.__all__
    # 1 MiB of Base64 (the whole input budget) still decodes and is searched
    plain = b"".join(_texts(1, 786432, 3))
    encoded = C.base64_encode(C.xor_single(plain, 0x21))
    assert len(encoded) == B.MAX_INPUT_BYTES
    best = brute_force(encoded, ["xor_single"], pre=parse_recipe("base64_decode"), top=1)[0]
    assert dict(best.config) == {"name": "xor_single", "key": 0x21} and best.output == plain
