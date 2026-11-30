from __future__ import annotations

import json
import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import pipeline as P
from string_decoder.core.errors import CipherError, DecoderError, DSLError, DSLRuntimeError, ParseError
from string_decoder.core.pipeline import CipherStep, TransformPipeline, make_step, step, step_from_config

FUZZ = 2000

SPEC_FUNCTIONS = {
    "xor_single", "xor_multi", "xor_rolling", "xor_index", "add_sub", "rol_byte", "not", "rc4", "aes_ecb_decrypt",
    "aes_cbc_decrypt", "aes_ctr", "chacha20", "tea_decrypt", "xtea_decrypt", "base64_decode", "base32_decode", "dsl",
}


# ---------------------------------------------------------------------------
# registry and step creation
# ---------------------------------------------------------------------------

def test_registry_covers_every_cipher():
    names = P.step_names()
    assert SPEC_FUNCTIONS <= set(names)
    assert len(names) == len(set(names))
    for name in names:
        spec = P.step_spec(name)
        assert spec.name == name and spec.summary
        for param in spec.params:
            assert spec.param(param.name) is param
        with pytest.raises(KeyError):
            spec.param("no-such-parameter")
    with pytest.raises(ParseError):
        P.step_spec("rot13")
    with pytest.raises(ParseError):
        P.step_spec(None)  # type: ignore[arg-type]


def test_make_step_fills_defaults_and_builds_configs():
    rc4 = make_step("rc4", {"key": b"\x01\x02\x03\x04\x05"})
    assert rc4.name == "rc4"
    assert rc4.config == {"name": "rc4", "key": "0102030405", "drop": 0}
    assert rc4.params["key"] == b"\x01\x02\x03\x04\x05"
    with pytest.raises(TypeError):
        rc4.params["drop"] = 5  # type: ignore[index]
    config = rc4.config
    config["drop"] = 99
    assert rc4.config["drop"] == 0  # configs are fresh copies
    assert make_step("base64_decode").config["alphabet"] == C.STD_BASE64
    assert step("xor_single", key=0x55).apply(b"\x00") == b"\x55"
    assert repr(step("not")) == "CipherStep({'name': 'not'})"
    assert rc4.spec is P.step_spec("rc4")
    assert repr(P.REQUIRED) == "REQUIRED" and P.step_spec("rc4").param("key").required


def test_make_step_validates_parameters():
    cases = [
        ("xor_single", {}, "needs the parameter 'key'"),
        ("xor_single", {"key": 256}, "range 0..255"),
        ("xor_single", {"key": True}, "got a boolean"),
        ("xor_single", {"key": "1"}, "must be an integer"),
        ("xor_single", {"key": 1, "extra": 2}, "has no parameter 'extra'"),
        ("not", {"x": 1}, "no parameters"),
        ("rc4", {"key": "secret"}, "must be bytes, got a string"),
        ("rc4", {"key": 12}, "must be bytes"),
        ("rc4", {"key": b""}, "1..256 bytes"),
        ("aes_cbc_decrypt", {"key": bytes(16), "iv": bytes(8)}, "must be 16 bytes long"),
        ("aes_ecb_decrypt", {"key": bytes(20)}, "16 or 24 or 32 bytes"),
        ("add_sub", {"key": 1, "op": "mul"}, "must be one of add, sub"),
        ("add_sub", {"key": 1, "op": 5}, "must be a string"),
        ("base64_decode", {"alphabet": "abc"}, "64 characters"),
        ("base64_decode", {"pad": "A"}, "not part of the alphabet"),
        ("base32_decode", {"alphabet": "x" * 32}, "repeats a character"),
        ("chacha20", {"key": bytes(32), "nonce": bytes(12), "counter": 1 << 32}, "0..4294967295"),
        ("aes_ctr", {"key": bytes(16), "nonce": bytes(15), "counter": 256}, "0..255"),
        ("slice", {"end": "x"}, "must be an integer"),
        ("tea_decrypt", {"key": bytes(16), "endian": "native"}, "big, little"),
        ("dsl", {"program": 5}, "must be a string"),
        ("dsl", {"program": "x" * 20000}, "longer than"),
    ]
    for name, params, fragment in cases:
        with pytest.raises(ParseError) as info:
            make_step(name, params)
        assert fragment in str(info.value), (name, params, str(info.value))
    with pytest.raises(ParseError):
        make_step("rc4", ["key"])  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        make_step("rc4", {"key": b"k"}, strings_as="base64")


def test_strings_for_byte_parameters():
    assert make_step("rc4", {"key": "Key"}, strings_as="text").params["key"] == b"Key"
    assert make_step("rc4", {"key": "4b6579"}, strings_as="hex").params["key"] == b"Key"
    assert make_step("rc4", {"key": "é"}, strings_as="text").params["key"] == "é".encode("utf-8")
    for bad in ("4b6", "zz", "0x4b"):
        with pytest.raises(ParseError):
            make_step("rc4", {"key": bad}, strings_as="hex")
    assert make_step("xor_multi", {"key": bytearray(b"ab")}).params["key"] == b"ab"


def test_named_alphabets():
    assert make_step("base64_decode", {"alphabet": "urlsafe"}).params["alphabet"] == C.URLSAFE_BASE64
    assert make_step("base64_decode", {"alphabet": "std"}).params["alphabet"] == C.STD_BASE64
    assert make_step("base32_decode", {"alphabet": "hex"}).params["alphabet"] == C.HEX_BASE32
    assert make_step("base32_encode", {"alphabet": "zbase32"}).params["alphabet"] == C.ZBASE32
    custom = C.STD_BASE64[::-1]
    assert make_step("base64_encode", {"alphabet": custom}).params["alphabet"] == custom


def test_dsl_step():
    program = "for each byte b: b = b ^ key[i]; b = (b - i) & 0xFF"
    dsl_step = make_step("dsl", {"program": program, "key": b"\x10\x20"})
    data = bytes(range(10))
    expected = bytes(((value ^ (0x10, 0x20)[index % 2]) - index) & 0xFF for index, value in enumerate(data))
    assert dsl_step.apply(data) == expected
    assert dsl_step.config == {"name": "dsl", "program": program, "key": "1020"}
    assert not dsl_step.invertible
    with pytest.raises(CipherError):
        dsl_step.inverse()
    with pytest.raises(DSLError) as info:
        make_step("dsl", {"program": "b = (1"})
    assert str(info.value).startswith("dsl.program: expected ')'")
    assert info.value.position == 6
    # initialisation that depends on the data is only checked when it runs
    first_byte_key = make_step("dsl", {"program": "k = data[0]; for each byte b: b = b ^ k"})
    assert first_byte_key.apply(b"\x05AB") == b"\x00DG"
    with pytest.raises(DSLRuntimeError):
        first_byte_key.apply(b"")


def test_inverse_of_every_invertible_step():
    rng = random.Random(42)
    samples = {
        "xor_single": {"key": 0x5A}, "xor_multi": {"key": b"ab"}, "xor_rolling": {"init": 1, "step": 3},
        "xor_index": {"offset": 9}, "xor_chain_decrypt": {"init": 4}, "xor_chain_encrypt": {"init": 4},
        "add_sub": {"key": 7, "op": "add"}, "rol_byte": {"n": 3}, "ror_byte": {"n": 3}, "not": {}, "reverse": {},
        "rc4": {"key": b"k", "drop": 3}, "aes_ctr": {"key": bytes(16), "nonce": b"n"},
        "chacha20": {"key": bytes(32), "nonce": bytes(12)}, "base64_encode": {}, "base32_encode": {},
        "hex_encode": {}, "pkcs7_pad": {"block_size": 8},
    }
    for name, params in samples.items():
        forward = make_step(name, params)
        assert forward.invertible
        backward = forward.inverse()
        assert backward.inverse() == forward
        data = bytes(rng.randrange(256) for _ in range(24))
        assert backward.apply(forward.apply(data)) == data, name
    for name in ("aes_ecb_encrypt", "aes_cbc_encrypt", "tea_encrypt", "xtea_encrypt"):
        params = {"key": bytes(16)}
        if name == "aes_cbc_encrypt":
            params["iv"] = bytes(16)
        forward = make_step(name, params)
        assert forward.inverse().apply(forward.apply(bytes(32))) == bytes(32)
    assert make_step("add_sub", {"key": 7, "op": "sub"}).inverse().params["op"] == "add"
    assert not make_step("slice").invertible
    with pytest.raises(CipherError):
        make_step("slice").inverse()


def test_step_equality_and_hash():
    a = make_step("rc4", {"key": b"k"})
    b = step_from_config({"name": "rc4", "key": "6b"})
    assert a == b and hash(a) == hash(b)
    assert a != make_step("rc4", {"key": b"j"})
    assert (a == "rc4") is False
    assert len({a, b}) == 1


def test_step_from_config_validation():
    assert step_from_config({"name": "xor_single", "key": 1}).apply(b"\x00") == b"\x01"
    for bad in (None, [], "rc4", {"key": 1}, {"name": 5}, {"name": "rc4", "key": "zz"},
                {"name": "rc4", "key": "6b", "drop": -1}):
        with pytest.raises(ParseError):
            step_from_config(bad)  # type: ignore[arg-type]
    # configs built in Python may hold real bytes
    assert step_from_config({"name": "rc4", "key": b"k"}) == step_from_config({"name": "rc4", "key": "6b"})


# ---------------------------------------------------------------------------
# pipelines
# ---------------------------------------------------------------------------

def test_pipeline_chains_steps_in_order():
    secret = C.base64_encode(C.xor_single(b"kernel32.dll", 0x21))
    pipeline = TransformPipeline([step("base64_decode"), step("xor_single", key=0x21)])
    assert pipeline.apply(secret) == b"kernel32.dll"
    assert len(pipeline) == 2 and bool(pipeline) and [s.name for s in pipeline] == ["base64_decode", "xor_single"]
    assert pipeline.steps[0].name == "base64_decode"
    assert repr(pipeline) == "TransformPipeline(['base64_decode', 'xor_single'])"
    empty = TransformPipeline()
    assert empty.apply(b"abc") == b"abc" and not empty and empty.config == []
    assert pipeline.invertible and not TransformPipeline([step("slice")]).invertible


def test_pipeline_construction_validation():
    for bad in ("xor", b"xor", {"name": "not"}, 5, [object()], [step("not"), "not"]):
        with pytest.raises(ParseError):
            TransformPipeline(bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        TransformPipeline([step("not")] * (P.MAX_STEPS + 1))
    assert len(TransformPipeline(iter([step("not")] * P.MAX_STEPS))) == P.MAX_STEPS


def test_pipeline_errors_keep_their_class_and_gain_context():
    with pytest.raises(CipherError) as info:
        TransformPipeline([step("not"), step("aes_ecb_decrypt", key=bytes(16))]).apply(b"abc")
    assert str(info.value).startswith("step 2 (aes_ecb_decrypt): AES-ECB needs a multiple of 16 bytes")
    with pytest.raises(ParseError) as info:
        TransformPipeline([step("base64_decode")]).apply(b"!!!")
    assert str(info.value).startswith("step 1 (base64_decode): invalid base64 character")
    with pytest.raises(DSLRuntimeError) as info:
        TransformPipeline([make_step("dsl", {"program": "b = b / 0"})]).apply(b"a")
    assert "step 1 (dsl): division by zero" in str(info.value) and info.value.position == 6
    with pytest.raises(CipherError):
        TransformPipeline([step("not")]).apply("text")  # type: ignore[arg-type]


class _Upper:
    """A user-supplied transform (duck-typed)."""

    name = "upper"
    config = {"name": "upper"}

    def apply(self, data: bytes) -> bytes:
        return data.upper()


class _Broken:
    name = "broken"
    config = {"name": "broken"}

    def __init__(self, result):
        self._result = result

    def apply(self, data: bytes):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class _Lower:
    name = "lower"
    config = {"name": "lower"}

    def apply(self, data: bytes) -> bytes:
        return data.lower()

    def inverse(self):
        return _Upper()


def test_pipeline_accepts_custom_transforms():
    assert isinstance(_Upper(), P.Transform)
    pipeline = TransformPipeline([_Upper(), step("reverse")])
    assert pipeline.apply(b"abc") == b"CBA"
    assert pipeline.config == [{"name": "upper"}, {"name": "reverse"}]
    with pytest.raises(CipherError):
        pipeline.inverse()
    assert TransformPipeline([_Lower()]).inverse().apply(b"ab") == b"AB"
    with pytest.raises(CipherError) as info:
        TransformPipeline([_Broken("text")]).apply(b"a")
    assert "returned str" in str(info.value)
    with pytest.raises(DecoderError) as info:
        TransformPipeline([_Broken(DecoderError("custom"))]).apply(b"a")
    assert str(info.value) == "step 1 (broken): custom"
    assert TransformPipeline([_Broken(bytearray(b"ok"))]).apply(b"a") == b"ok"


def test_pipeline_size_limits(monkeypatch):
    monkeypatch.setattr(P, "MAX_DATA_BYTES", 10)
    with pytest.raises(ParseError) as info:
        TransformPipeline([step("not")]).apply(bytes(11))
    assert "pipeline input" in str(info.value)
    with pytest.raises(ParseError) as info:
        TransformPipeline([step("hex_encode")]).apply(bytes(6))
    assert "output of step 1" in str(info.value)


def test_pipeline_config_round_trip_and_equality():
    pipeline = TransformPipeline([
        step("xor_rolling", init=1, step=2),
        step("aes_cbc_decrypt", key=bytes(range(16)), iv=bytes(16)),
        step("pkcs7_unpad"),
        make_step("dsl", {"program": "b ^= 1"}),
    ])
    config = json.loads(json.dumps(pipeline.config))
    rebuilt = TransformPipeline.from_config(config)
    assert rebuilt == pipeline and hash(rebuilt) == hash(pipeline)
    assert P.pipeline_from_config(config) == pipeline
    assert (pipeline == config) is False
    assert TransformPipeline.from_config({"name": "not"}) == TransformPipeline([step("not")])


def test_pipeline_from_config_validation():
    for bad, fragment in [
        ("not", "must be a list"),
        ([{"name": "not"}] * (P.MAX_STEPS + 1), "at most"),
        ([{"name": "not"}, {"name": "rot13"}], "step 2: unknown step"),
        ([{"name": "dsl", "program": "b = ("}], "step 1: dsl.program"),
    ]:
        with pytest.raises(ParseError) as info:
            TransformPipeline.from_config(bad)  # type: ignore[arg-type]
        assert fragment in str(info.value)
    with pytest.raises(DSLError) as info:
        TransformPipeline.from_config([{"name": "dsl", "program": "b = ("}])
    assert info.value.position == 5


# ---------------------------------------------------------------------------
# round trips (encrypt with the inverse pipeline, then decrypt)
# ---------------------------------------------------------------------------

def _random_bytes(rng: random.Random, low: int, high: int) -> bytes:
    return bytes(rng.randrange(256) for _ in range(rng.randint(low, high)))


def _random_encrypt_steps(rng: random.Random, budget: dict) -> list:
    choice = rng.choice([
        "xor_single", "xor_multi", "xor_rolling", "xor_index", "xor_chain_encrypt", "add_sub", "rol_byte",
        "ror_byte", "not", "reverse", "rc4", "aes_ecb_encrypt", "aes_cbc_encrypt", "aes_ctr", "chacha20",
        "tea_encrypt", "xtea_encrypt", "base64_encode", "base32_encode", "hex_encode", "pkcs7_pad",
    ])
    if choice in ("base64_encode", "base32_encode", "hex_encode"):
        if budget["encodings"] >= 2:
            choice = "xor_single"
        else:
            budget["encodings"] += 1
    if choice == "xor_single":
        return [step("xor_single", key=rng.randrange(256))]
    if choice == "xor_multi":
        return [step("xor_multi", key=_random_bytes(rng, 1, 8))]
    if choice == "xor_rolling":
        return [step("xor_rolling", init=rng.randrange(256), step=rng.randrange(256))]
    if choice == "xor_index":
        return [step("xor_index", offset=rng.randrange(256))]
    if choice == "xor_chain_encrypt":
        return [step("xor_chain_encrypt", init=rng.randrange(256))]
    if choice == "add_sub":
        return [step("add_sub", key=rng.randrange(256), op=rng.choice(["add", "sub"]))]
    if choice in ("rol_byte", "ror_byte"):
        return [step(choice, n=rng.randrange(8))]
    if choice in ("not", "reverse"):
        return [step(choice)]
    if choice == "rc4":
        return [step("rc4", key=_random_bytes(rng, 1, 16), drop=rng.choice([0, 1, 256]))]
    if choice in ("aes_ecb_encrypt", "aes_cbc_encrypt"):
        params = {"key": _random_bytes(rng, 0, 0) + bytes(rng.randrange(256) for _ in range(rng.choice([16, 24, 32])))}
        if choice == "aes_cbc_encrypt":
            params["iv"] = bytes(rng.randrange(256) for _ in range(16))
        return [step("pkcs7_pad", block_size=16), make_step(choice, params)]
    if choice == "aes_ctr":
        nonce = _random_bytes(rng, 0, 16)
        width = 16 - len(nonce) if len(nonce) < 16 else 16
        counter = rng.randrange(min(1 << (8 * width), 1 << 20))
        return [step("aes_ctr", key=bytes(rng.randrange(256) for _ in range(16)), nonce=nonce, counter=counter)]
    if choice == "chacha20":
        nonce = bytes(rng.randrange(256) for _ in range(rng.choice([8, 12])))
        return [step("chacha20", key=bytes(rng.randrange(256) for _ in range(32)), nonce=nonce,
                     counter=rng.randrange(1000))]
    if choice in ("tea_encrypt", "xtea_encrypt"):
        return [step("pkcs7_pad", block_size=8),
                step(choice, key=bytes(rng.randrange(256) for _ in range(16)), rounds=rng.randint(1, 40),
                     delta=rng.randrange(1 << 32), endian=rng.choice(["big", "little"]))]
    if choice in ("base64_encode", "base32_encode"):
        size = 64 if choice == "base64_encode" else 32
        letters = rng.sample([chr(code) for code in range(0x21, 0x7F)], size + 1)
        alphabet = rng.choice(["std", "".join(letters[:size])])
        pad = rng.choice(["", letters[size]]) if alphabet != "std" else rng.choice(["=", ""])
        return [make_step(choice, {"alphabet": alphabet, "pad": pad})]
    if choice == "hex_encode":
        return [step("hex_encode")]
    return [step("pkcs7_pad", block_size=rng.randint(1, 32))]


def test_fuzz_pipeline_round_trip_encrypt_then_decrypt():
    rng = random.Random(42)
    for _ in range(FUZZ):
        budget = {"encodings": 0}
        steps: list = []
        for _ in range(rng.randint(1, 4)):
            steps.extend(_random_encrypt_steps(rng, budget))
        encrypt = TransformPipeline(steps)
        decrypt = encrypt.inverse()
        plain = _random_bytes(rng, 0, 40)
        secret = encrypt.apply(plain)
        assert decrypt.apply(secret) == plain, encrypt.config
        assert decrypt.inverse() == encrypt
        assert TransformPipeline.from_config(json.loads(json.dumps(decrypt.config))) == decrypt


def test_fuzz_step_configs_only_raise_parse_errors():
    rng = random.Random(42)
    names = list(P.step_names()) + ["", "rot13", None, 5]
    values = [None, True, False, 0, -1, 1, 255, 256, 1 << 70, 1.5, "", "00", "zz", "0102030405060708090a0b0c0d0e0f10",
              "std", "urlsafe", "add", "little", "b ^= 1", "b = (", [], {}, "=" * 2, "A"]
    param_names = ["key", "iv", "nonce", "counter", "drop", "op", "n", "init", "step", "offset", "rounds", "delta",
                   "endian", "alphabet", "pad", "block_size", "start", "end", "program", "junk"]
    built_count = 0
    for _ in range(FUZZ):
        name = rng.choice(names)
        config = {"name": name}
        own = [param.name for param in P.step_spec(name).params] if name in P.step_names() else []
        for _ in range(rng.randint(0, 4)):
            key = rng.choice(own) if own and rng.random() < 0.8 else rng.choice(param_names)
            config[key] = rng.choice(values)
        try:
            built = step_from_config(config)
        except ParseError:
            continue
        built_count += 1
        assert isinstance(built, CipherStep)
        assert step_from_config(built.config) == built
        try:
            built.apply(_random_bytes(rng, 0, 32))
        except DecoderError:
            pass
    assert built_count > 50
