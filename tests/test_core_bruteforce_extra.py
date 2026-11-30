"""Brute force: UTF-16 strings, repeating XOR keys, joint scoring, pre/post recipes and the combined families."""

from __future__ import annotations

import pytest

from string_decoder.core import bruteforce as B
from string_decoder.core import ciphers as C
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
