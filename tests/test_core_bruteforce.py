from __future__ import annotations

import pytest

from string_decoder.core import bruteforce as B
from string_decoder.core import ciphers as C
from string_decoder.core.bruteforce import DEFAULT_FAMILIES, FAMILIES, Candidate, brute_force, family_configs
from string_decoder.core.errors import ParseError
from string_decoder.core.pipeline import step_from_config


def test_family_sizes_and_validity():
    expected = {"xor_single": 255, "add_sub": 255, "rol_byte": 7, "not": 1, "xor_index": 256, "xor_rolling": 65024,
                "xor_chain": 256, "xor_rol": 1785, "rol_xor": 1785, "xor_add": 65025, "add_xor": 65025}
    for family in FAMILIES:
        if family == "xor_multi":
            with pytest.raises(ParseError):
                list(family_configs(family))  # solved column by column, not enumerated
            continue
        configs = list(family_configs(family))
        assert len(configs) == expected[family]
        assert len({tuple(tuple(sorted(step.items())) for step in steps) for steps in configs}) == len(configs)
        for steps in configs[:3] + configs[-3:]:
            for config in steps:
                step_from_config(config)  # every config is a valid step
    with pytest.raises(ParseError):
        list(family_configs("rc4"))


@pytest.mark.parametrize("plain,make,expected,families", [
    (b"GetProcAddress", lambda data: C.xor_single(data, 0x5A), {"name": "xor_single", "key": 0x5A}, DEFAULT_FAMILIES),
    (b"kernel32.dll", lambda data: C.add_sub(data, 0x13, "add"), {"name": "add_sub", "key": 0x13, "op": "sub"},
     DEFAULT_FAMILIES),
    (b"VirtualAlloc", lambda data: C.rol_byte(data, 3), {"name": "rol_byte", "n": 5}, DEFAULT_FAMILIES),
    # NOT equals XOR 0xFF, which is tried first; on its own the family reports itself
    (b"LoadLibraryA", C.not_bytes, {"name": "xor_single", "key": 0xFF}, DEFAULT_FAMILIES),
    (b"LoadLibraryA", C.not_bytes, {"name": "not"}, ["not", "rol_byte"]),
    (b"http://example.com/index.html", lambda data: C.xor_index(data, 7), {"name": "xor_index", "offset": 7},
     DEFAULT_FAMILIES),
])
def test_finds_the_key(plain, make, expected, families):
    candidates = brute_force(make(plain), families)
    assert candidates
    best = candidates[0]
    assert dict(best.config) == expected
    assert best.output == plain
    assert best.family == expected["name"]
    assert best.score == max(candidate.score for candidate in candidates)


def test_xor_rolling_is_opt_in():
    plain = b"SOFTWARE\\Microsoft\\Windows"
    secret = C.xor_rolling(plain, 0x21, 0x07)
    default = brute_force(secret)
    assert all(candidate.output != plain for candidate in default)
    found = brute_force(secret, ["xor_rolling"], top=3)
    assert dict(found[0].config) == {"name": "xor_rolling", "init": 0x21, "step": 0x07}
    assert found[0].output == plain


def test_utf16_and_terminators():
    wide = "C:\\Windows\\Temp\\x.exe".encode("utf-16-le") + b"\x00\x00"
    best = brute_force(C.xor_single(wide, 0x77))[0]
    assert dict(best.config) == {"name": "xor_single", "key": 0x77}
    assert best.output == wide
    padded = C.xor_single(b"kernel32.dll\x00garbage\x01\x02", 0x33)
    cut = brute_force(padded, terminator="nul")[0]
    assert cut.output == b"kernel32.dll"


def test_results_are_ranked_distinct_limited_and_deterministic():
    secret = C.xor_single(b"The quick brown fox jumps over the lazy dog", 0x42)
    first = brute_force(secret, top=25)
    assert first == brute_force(secret, top=25)
    assert len(first) == 25
    assert len({candidate.output for candidate in first}) == 25
    assert [candidate.score for candidate in first] == sorted((candidate.score for candidate in first), reverse=True)
    assert len(brute_force(secret, top=1)) == 1
    assert all(isinstance(candidate, Candidate) for candidate in first)
    with pytest.raises(TypeError):
        first[0].config["key"] = 1  # type: ignore[index]


def test_sample_prefix_then_full_rescoring():
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run" * 10
    secret = C.xor_single(plain, 0x09)
    best = brute_force(secret, sample=16)[0]
    assert best.output == plain and len(best.output) == len(plain)


def test_cancellation_returns_best_so_far():
    secret = C.xor_single(b"cmd.exe /c whoami", 0x01)
    calls = []

    def cancel():
        calls.append(1)
        return True

    partial = brute_force(secret, should_cancel=cancel)
    assert calls == [1]
    assert all(dict(candidate.config)["name"] == "xor_single" for candidate in partial)
    assert brute_force(secret, should_cancel=lambda: False) == brute_force(secret)


def test_validation_and_edge_cases(monkeypatch):
    assert brute_force(b"") == []
    assert brute_force(b"\xff" * 4, ["not"]) == [] or brute_force(b"\xff" * 4, ["not"])[0].output == b"\x00" * 4
    for families in ("xor_single", ["rc4"], [1], {"xor_single": 1}):
        with pytest.raises(ParseError):
            brute_force(b"abc", families)  # type: ignore[arg-type]
    for kwargs in ({"top": 0}, {"top": B.MAX_TOP + 1}, {"top": True}, {"sample": 0}, {"terminator": "zero"}):
        with pytest.raises(ParseError):
            brute_force(b"abc", **kwargs)
    assert brute_force(b"abc", ["not", "not"]) == brute_force(b"abc", ["not"])
    monkeypatch.setattr(B, "MAX_INPUT_BYTES", 4)
    with pytest.raises(ParseError):
        brute_force(b"abcde")
    assert DEFAULT_FAMILIES == ("xor_single", "add_sub", "rol_byte", "not", "xor_index")
