from __future__ import annotations

import json
import math
import os
import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import profiles as PR
from string_decoder.core.errors import ParseError
from string_decoder.core.profiles import (
    DecoderProfile, dumps_profiles, find_profile, load_profiles, loads_profiles, merge_profiles, remove_profile,
    save_profiles,
)
from string_decoder.core.scoring import DEFAULT_THRESHOLD

FUZZ = 2000


def sample_profiles():
    return [
        DecoderProfile.from_recipe("xor 55", "xor_single(0x55)", 0.6, "single-byte XOR"),
        DecoderProfile("rc4 then b64", ({"name": "base64_decode"}, {"name": "rc4", "key": "6b6579"})),
        DecoderProfile.from_recipe("dsl é", 'dsl("for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF")', 0.0),
    ]


def document(*profiles, **overrides):
    doc = {"format": PR.FORMAT, "version": PR.FORMAT_VERSION, "profiles": list(profiles)}
    doc.update(overrides)
    return json.dumps(doc)


def test_profile_canonicalises_its_config():
    profile = DecoderProfile("p", {"name": "rc4", "key": "6B"})
    assert profile.cipher_config == ({"name": "rc4", "key": "6b", "drop": 0},)
    assert profile.scoring_threshold == DEFAULT_THRESHOLD and isinstance(profile.scoring_threshold, float)
    assert profile.recipe == 'rc4(key="k")'
    assert profile.pipeline().apply(C.rc4(b"secret", b"k")) == b"secret"
    with pytest.raises(TypeError):
        profile.cipher_config[0]["key"] = "00"  # type: ignore[index]
    assert profile == DecoderProfile.from_recipe("p", 'rc4("k")')
    assert hash(profile) == hash(DecoderProfile.from_recipe("p", 'rc4("k")'))
    assert DecoderProfile("p", [{"name": "not"}], 1).scoring_threshold == 1.0


@pytest.mark.parametrize("kwargs,fragment", [
    ({"name": ""}, "must not be empty"),
    ({"name": " padded"}, "whitespace"),
    ({"name": "tab\tname"}, "control"),
    ({"name": "x" * 65}, "longer than 64"),
    ({"name": 5}, "must be a string"),
    ({"description": "line\nbreak"}, "control"),
    ({"description": "x" * 1025}, "longer than 1024"),
    ({"description": None}, "must be a string"),
    ({"cipher_config": ()}, "at least one step"),
    ({"cipher_config": "not"}, "list of step configs"),
    ({"cipher_config": ({"name": "rot13"},)}, "profile 'p': step 1: unknown step"),
    ({"cipher_config": ({"name": "dsl", "program": "b = ("},)}, "profile 'p': step 1: dsl.program"),
    ({"scoring_threshold": 1.5}, "between 0 and 1"),
    ({"scoring_threshold": -0.1}, "between 0 and 1"),
    ({"scoring_threshold": math.nan}, "between 0 and 1"),
    ({"scoring_threshold": True}, "must be a number"),
    ({"scoring_threshold": "0.5"}, "must be a number"),
])
def test_profile_validation(kwargs, fragment):
    arguments = {"name": "p", "cipher_config": ({"name": "not"},), "scoring_threshold": 0.5, "description": ""}
    arguments.update(kwargs)
    with pytest.raises(ParseError) as info:
        DecoderProfile(**arguments)
    assert fragment in str(info.value), str(info.value)


def test_from_dict_is_strict():
    good = {"name": "p", "cipher_config": [{"name": "not"}]}
    assert DecoderProfile.from_dict(good).name == "p"
    for bad, fragment in [
        ([], "JSON object"),
        ({"cipher_config": []}, "needs 'name'"),
        ({"name": "p"}, "needs 'cipher_config'"),
        ({"name": "p", "cipher_config": {"name": "not"}}, "list of step configs"),
        ({"name": "p", "cipher_config": [], "extra": 1}, "unknown profile key"),
    ]:
        with pytest.raises(ParseError) as info:
            DecoderProfile.from_dict(bad)
        assert fragment in str(info.value)


def test_dumps_and_loads_round_trip():
    profiles = sample_profiles()
    text = dumps_profiles(profiles)
    assert text == dumps_profiles(profiles)  # deterministic
    assert text.endswith("\n") and "\r" not in text
    parsed = json.loads(text)
    assert list(parsed) == ["format", "version", "profiles"]
    assert list(parsed["profiles"][0]) == ["name", "description", "scoring_threshold", "cipher_config"]
    assert loads_profiles(text) == profiles
    assert loads_profiles(text.encode("utf-8")) == profiles
    assert loads_profiles("﻿" + text) == profiles
    assert loads_profiles(b"\xef\xbb\xbf" + text.encode("utf-8")) == profiles
    assert dumps_profiles(loads_profiles(text)) == text
    assert loads_profiles(document()) == []


@pytest.mark.parametrize("text,fragment", [
    (b"\xff\xfe{}", "not valid UTF-8"),
    ("", "invalid profiles file"),
    ("[]", "must hold a JSON object"),
    ("{", "invalid profiles file"),
    ("[" * 40 + "]" * 40, "nested deeper"),
    ('{"a": "' + "[" * 100 + '"}', "unknown top-level key"),
    ('{"format": "string-decoder-profiles", "format": "x"}', "duplicate key 'format'"),
    ('{"format": NaN}', "NaN is not allowed"),
    ('{"format": -Infinity}', "-Infinity is not allowed"),
    ('{"format": 1' + "0" * 100 + "}", "number literal is too long"),
    ('{"format": 1.' + "0" * 100 + "}", "number literal is too long"),
    (document(format="other"), "not a String Decoder profiles file"),
    (document(version=3), "unsupported profiles version 3"),
    (document(version=0), "unsupported profiles version 0"),
    (document(version=True), "unsupported profiles version True"),
    (document(version="1"), "unsupported profiles version '1'"),
    (document(profiles={}), "'profiles' must be a list"),
    (document(extra=1), "unknown top-level key"),
    (document({"name": "a", "cipher_config": [{"name": "not"}]}, {"name": "A", "cipher_config": [{"name": "not"}]}),
     "duplicate profile name 'A'"),
    (document({"name": "a", "cipher_config": [{"name": "rc4"}]}), "profile 1: profile 'a': step 1: rc4 needs"),
    (document({"name": "a", "cipher_config": [{"name": "not"}], "scoring_threshold": 2.5}), "between 0 and 1"),
    ('{"format": "string-decoder-profiles", "version": 1, "profiles": [{"name": "a", "cipher_config": '
     '[{"name": "not"}], "scoring_threshold": 1e999}]}', "between 0 and 1"),
    (document({"name": "a", "cipher_config": [{"name": "not"}], "scoring_threshold": 1e999}), "Infinity is not allowed"),
    (document(5), "profile 1: a profile must be a JSON object"),
])
def test_loads_rejects_malformed_documents(text, fragment):
    with pytest.raises(ParseError) as info:
        loads_profiles(text)
    assert fragment in str(info.value), str(info.value)


def test_loads_and_dumps_limits(monkeypatch):
    with pytest.raises(ParseError):
        loads_profiles(5)  # type: ignore[arg-type]
    monkeypatch.setattr(PR, "MAX_PROFILES", 2)
    many = [DecoderProfile(f"p{index}", ({"name": "not"},)) for index in range(3)]
    with pytest.raises(ParseError):
        dumps_profiles(many)
    with pytest.raises(ParseError):
        loads_profiles(document(*[profile.to_dict() for profile in many]))
    with pytest.raises(ParseError):
        merge_profiles(many[:2], many[2:])
    monkeypatch.setattr(PR, "MAX_FILE_BYTES", 50)
    with pytest.raises(ParseError):
        loads_profiles(b" " * 51)
    with pytest.raises(ParseError):
        loads_profiles(" " * 51)
    with pytest.raises(ParseError):
        dumps_profiles([many[0]])
    with pytest.raises(ParseError):
        dumps_profiles(["not a profile"])  # type: ignore[list-item]
    with pytest.raises(ParseError):
        dumps_profiles([many[0], DecoderProfile("P0", ({"name": "not"},))])


def test_json_depth_scanner_ignores_strings():
    assert PR._json_depth('{"a": "[[[[", "b": [1, {"c": "\\"]]]"}]}') == 3
    assert PR._json_depth('"\\\\"[[') == 2
    assert PR._json_depth("") == 0


def test_save_and_load_files(tmp_path):
    path = tmp_path / "nested" / "dir" / "profiles.json"
    profiles = sample_profiles()
    save_profiles(str(path), profiles)
    assert load_profiles(str(path)) == profiles
    assert sorted(os.listdir(path.parent)) == ["profiles.json"]  # no temporary files left behind
    with open(path, "rb") as handle:
        assert handle.read() == dumps_profiles(profiles).encode("utf-8")
    save_profiles(str(path), profiles[:1])
    assert load_profiles(str(path)) == profiles[:1]
    assert load_profiles(str(tmp_path / "missing.json")) == []
    with pytest.raises(FileNotFoundError):
        load_profiles(str(tmp_path / "missing.json"), missing_ok=False)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ParseError):
        load_profiles(str(broken))


def test_failed_save_keeps_the_old_file(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    save_profiles(str(path), sample_profiles()[:1])
    original = path.read_bytes()

    def failing_replace(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(PR.os, "replace", failing_replace)
    with pytest.raises(OSError):
        save_profiles(str(path), sample_profiles())
    assert path.read_bytes() == original
    assert sorted(os.listdir(tmp_path)) == ["profiles.json"]

    real_unlink = os.unlink
    leftovers = []

    def failing_unlink(target):
        leftovers.append(target)
        raise OSError("locked")

    monkeypatch.setattr(PR.os, "unlink", failing_unlink)
    with pytest.raises(OSError) as info:
        save_profiles(str(path), sample_profiles())
    assert "disk full" in str(info.value)  # the original error is raised, not the cleanup error
    assert path.read_bytes() == original
    for leftover in leftovers:
        real_unlink(leftover)


def test_oversized_file_is_rejected(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 100)
    monkeypatch.setattr(PR, "MAX_FILE_BYTES", 50)
    with pytest.raises(ParseError):
        load_profiles(str(path))


def test_merge_remove_find():
    a, b, c = sample_profiles()
    renamed = DecoderProfile.from_recipe("XOR 55", "xor_single(0x56)")
    merged = merge_profiles([a, b], [renamed, c])
    assert [profile.name for profile in merged] == ["XOR 55", "rc4 then b64", "dsl é"]
    assert merged[0].recipe == "xor_single(key=0x56)"
    assert find_profile(merged, "xor 55") is merged[0]
    assert find_profile(merged, "missing") is None
    assert find_profile(merged, 5) is None  # type: ignore[arg-type]
    assert [profile.name for profile in remove_profile(merged, "RC4 THEN B64")] == ["XOR 55", "dsl é"]
    assert remove_profile(merged, "missing") == merged


def _mutate_text(rng: random.Random, text: str) -> str:
    chars = list(text)
    pieces = ['"', "{", "}", "[", "]", ",", ":", "\\", "0", "-1", "1e9", "true", "null", "NaN", "☃", " "]
    for _ in range(rng.randint(1, 6)):
        position = rng.randrange(len(chars) + 1)
        action = rng.randrange(3)
        if action == 0 and chars:
            del chars[min(position, len(chars) - 1)]
        elif action == 1:
            chars.insert(position, rng.choice(pieces))
        elif chars:
            chars[min(position, len(chars) - 1)] = rng.choice(pieces)
    return "".join(chars)


def test_fuzz_mutated_documents_only_raise_parse_errors():
    rng = random.Random(42)
    base = dumps_profiles(sample_profiles())
    accepted = 0
    for _ in range(FUZZ):
        text = _mutate_text(rng, base)
        try:
            profiles = loads_profiles(text if rng.random() < 0.5 else text.encode("utf-8"))
        except ParseError:
            continue
        accepted += 1
        assert loads_profiles(dumps_profiles(profiles)) == profiles
    assert accepted > 0


def _random_json(rng: random.Random, depth: int):
    if depth <= 0 or rng.random() < 0.3:
        return rng.choice([None, True, False, 0, -1, 0.5, 1e308, "", "x", "string-decoder-profiles", 1, "not",
                           "xor_single", "6b"])
    if rng.random() < 0.5:
        return [_random_json(rng, depth - 1) for _ in range(rng.randint(0, 3))]
    keys = ["format", "version", "profiles", "name", "cipher_config", "scoring_threshold", "description", "key", "x"]
    return {rng.choice(keys): _random_json(rng, depth - 1) for _ in range(rng.randint(0, 4))}


def test_fuzz_random_json_only_raises_parse_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        value = _random_json(rng, 5)
        if isinstance(value, dict) and rng.random() < 0.5:
            value.update({"format": PR.FORMAT, "version": 1})
        try:
            loads_profiles(json.dumps(value))
        except ParseError:
            pass
