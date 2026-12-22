"""Pipeline references ($argN, @ADDRESS:LENGTH, data[...]), binding, alignment and the steps added later."""

from __future__ import annotations

import json
import zlib

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import pipeline as P
from string_decoder.core.errors import CipherError, DecoderError, ParseError
from string_decoder.core.pipeline import TransformPipeline, make_step, step, step_from_config
from string_decoder.core.recipe import format_recipe, parse_recipe
from string_decoder.core.refs import ArgRef, DataSlice, MemRef

import _vectors as V


def test_placeholders_in_steps_and_configs():
    xor = make_step("xor_single", {"key": ArgRef(2)})
    assert xor.placeholders == (("key", ArgRef(2)),)
    assert xor.config == {"name": "xor_single", "key": "$arg2"}
    assert step_from_config(xor.config) == xor
    rc4 = step_from_config({"name": "rc4", "key": "@$arg2:$arg3"})
    assert rc4.params["key"] == MemRef(ArgRef(2), ArgRef(3))
    with pytest.raises(CipherError) as info:
        xor.apply(b"abc")
    assert "placeholder $arg2" in str(info.value)
    with pytest.raises(CipherError):
        xor.inverse()


def test_reference_kinds_are_checked():
    with pytest.raises(ParseError) as info:
        make_step("rc4", {"key": ArgRef(1)})
    assert "@$arg1:LENGTH" in str(info.value)
    with pytest.raises(ParseError):
        make_step("xor_single", {"key": MemRef(1, 1)})
    with pytest.raises(ParseError):
        make_step("add_sub", {"key": 1, "op": ArgRef(1)})
    with pytest.raises(ParseError):
        step_from_config({"name": "rc4", "key": "$arg99"})


def test_bind_resolves_placeholders():
    pipeline = TransformPipeline([make_step("xor_single", {"key": ArgRef(1)}),
                                  make_step("rc4", {"key": MemRef(0x1000, 3)})])
    assert pipeline.placeholders == (ArgRef(1), MemRef(0x1000, 3))
    seen = []

    def resolve(ref, param):
        seen.append((ref, param.name))
        return 0x41 if isinstance(ref, ArgRef) else b"key"

    bound = pipeline.bind(resolve)
    assert seen == [(ArgRef(1), "key"), (MemRef(0x1000, 3), "key")]
    assert not bound.placeholders
    assert bound.apply(C.rc4(C.xor_single(b"plain", 0x41), b"key")) == b"plain"
    plain = TransformPipeline([step("not")])
    assert plain.bind(resolve) == plain
    with pytest.raises(ParseError):
        pipeline.bind(lambda ref, param: 999)  # a resolved value is validated like any other


def test_data_slices_take_bytes_from_the_input():
    key = bytes(range(16))
    iv = bytes(range(16, 32))
    secret = iv + C.aes_cbc_encrypt(C.pkcs7_pad(b"kernel32.dll"), key, iv)
    pipeline = parse_recipe(f"aes_cbc_decrypt(key=hex:{key.hex()}, iv=data[0:16]) | pkcs7_unpad")
    assert pipeline.apply(secret) == b"kernel32.dll"
    assert pipeline.alignment == 0
    rc4 = parse_recipe("rc4(key=data[-4:])")
    assert rc4.apply(C.rc4(b"payload", b"k3y!") + b"k3y!") == b"payload"
    with pytest.raises(ParseError) as info:
        pipeline.apply(b"short")
    assert "data[0:16] of 5 byte(s)" in str(info.value)
    assert step_from_config({"name": "rc4", "key": "data[0:4]"}).params["key"] == DataSlice(0, 4)


def test_alignment():
    assert parse_recipe("xor_single(1) | rc4(key=\"k\") | not").alignment == 1
    assert parse_recipe("aes_ecb_decrypt(key=hex:00000000000000000000000000000000)").alignment == 16
    assert parse_recipe("tea_decrypt(key=hex:00000000000000000000000000000000) | xor_single(1)").alignment == 8
    assert parse_recipe("base64_decode | xor_single(1)").alignment == 0
    assert parse_recipe("reverse").alignment == 0
    assert TransformPipeline().alignment == 1
    assert parse_recipe('dsl("b ^= 1")').alignment == 1
    assert parse_recipe('dsl("for each byte b: emit(b)")').alignment == 0

    class Custom:
        name = "custom"
        config = {"name": "custom"}

        def apply(self, data):
            return data

    assert TransformPipeline([Custom()]).alignment == 0
    assert TransformPipeline([Custom()]).bind(lambda ref, param: 0).steps[0].name == "custom"


def test_pipelines_concatenate():
    combined = parse_recipe("not") + parse_recipe("reverse")
    assert [item.name for item in combined] == ["not", "reverse"]
    assert (parse_recipe("not").__add__(5)) is NotImplemented


@pytest.mark.parametrize("recipe,data,expected", [
    ("hex_decode(lenient=true)", b"0x41, 0x42", b"AB"),
    ("utf16_narrow | base64_decode", C.base64_encode(b"hi").decode().encode("utf-16-le"), b"hi"),
    ("utf16_widen(big)", b"a", b"\x00a"),
    ("stride(1, 2)", b"xaxb", b"ab"),
    ("unescape(percent)", b"%41%42", b"AB"),
    ("base58_decode", V.GENERATED["codecs"]["base58"][3]["bitcoin"].encode(),
     bytes.fromhex(V.GENERATED["codecs"]["base58"][3]["data"])),
    ("base62_decode(inverted)", b"Z", b"\x3d"),
    ("base85_decode", C.as_bytes(__import__("base64").b85encode(b"x")), b"x"),
    ("ascii85_encode(true)", b"a", b"<~@/~>"),
    ("z85_decode", V.GENERATED["codecs"]["z85"][0]["text"].encode(), bytes.fromhex(V.GENERATED["codecs"]["z85"][0]["data"])),
    ("zlib_decompress", zlib.compress(b"zzz"), b"zzz"),
    ("lznt1_decompress", b"\x02\x30abc", b"abc"),
    ("add_multi(key=\"\\x01\\x02\", op=sub)", b"\x02\x03", b"\x01\x01"),
    ("xor_word(0x01010101, width=2)", b"\x00\x00\x00\x00", b"\x01\x01\x01\x01"),
    ("xor_multi(key=\"ab\", offset=1)", b"\x00\x00", b"ba"),
])
def test_new_steps_in_recipes(recipe, data, expected):
    pipeline = parse_recipe(recipe)
    assert pipeline.apply(data) == expected
    assert parse_recipe(format_recipe(pipeline)) == pipeline


def test_new_inverses():
    for recipe in ("zlib_decompress(gzip)", "zlib_decompress", "hex_decode(lenient=true)", "utf16_narrow(strict=false)",
                   "ascii85_encode(adobe=true)", "zlib_compress(raw, level=1)", "add_multi(key=\"kk\")",
                   "base58_encode(flickr)", "z85_decode"):
        pipeline = parse_recipe(recipe)
        assert pipeline.invertible, recipe
        pipeline.inverse()
    data = b"some data to compress!!!"
    assert parse_recipe("zlib_decompress").inverse().inverse().apply(zlib.compress(data)) == data
    assert parse_recipe("hex_decode(lenient=true)").inverse().apply(b"AB") == b"4142"
    assert not parse_recipe("lznt1_decompress").invertible and not parse_recipe("unescape").invertible


def test_bool_and_intchoice_parameters():
    assert make_step("hex_decode", {"lenient": "yes"}, strings_as="text").params["lenient"] is True
    assert make_step("hex_decode", {"lenient": "off"}, strings_as="text").params["lenient"] is False
    for bad in ("maybe", 1, None):
        with pytest.raises(ParseError):
            make_step("hex_decode", {"lenient": bad}, strings_as="text")
    with pytest.raises(ParseError) as info:
        make_step("aes_cfb_decrypt", {"key": bytes(16), "iv": bytes(16), "segment": 64})
    assert "must be one of 8, 128" in str(info.value)
    with pytest.raises(ParseError):
        make_step("aes_cfb_decrypt", {"key": bytes(16), "iv": bytes(16), "segment": "8"})
    assert format_recipe(parse_recipe("aes_cfb_decrypt(key=hex:00000000000000000000000000000000, "
                                      "iv=hex:00000000000000000000000000000000, segment=8)")).endswith("segment=8)")


def test_config_round_trip_of_new_steps():
    pipeline = parse_recipe('xxtea_decrypt(key="0123456789abcdef") | salsa20(key=hex:' + "00" * 32 +
                            ', nonce=hex:' + "00" * 24 + ', rounds=12) | chacha20(key=hex:' + "11" * 32 +
                            ', nonce=hex:' + "22" * 24 + ') | tea_decrypt(key="0123456789abcdef", mode=cbc, '
                            'tail=plain) | rc4(key=@0x401000:16)')
    rebuilt = TransformPipeline.from_config(json.loads(json.dumps(pipeline.config)))
    assert rebuilt == pipeline and format_recipe(rebuilt) == format_recipe(pipeline)


def test_dry_run_is_skipped_with_references_but_runtime_errors_stay_decoder_errors():
    pipeline = parse_recipe("base64_decode(alphabet=std) | xor_single($arg0)")
    with pytest.raises(DecoderError):
        pipeline.apply(b"QUJD")
    assert P.step_spec("xor_word").param("width").int_choices == (1, 2, 4, 8)


# ---------------------------------------------------------------------------
# cancellation of slow steps
# ---------------------------------------------------------------------------

_KEY16 = "hex:" + "00" * 16
_KEY32 = "hex:" + "11" * 32
SLOW_RECIPES = {
    "rc4": "rc4(key=abc)",
    "aes_ecb_decrypt": f"aes_ecb_decrypt(key={_KEY16})",
    "aes_ecb_encrypt": f"aes_ecb_encrypt(key={_KEY16})",
    "aes_cbc_decrypt": f"aes_cbc_decrypt(key={_KEY16}, iv={_KEY16})",
    "aes_cbc_encrypt": f"aes_cbc_encrypt(key={_KEY16}, iv={_KEY16})",
    "aes_ctr": f"aes_ctr(key={_KEY16})",
    "aes_cfb_decrypt": f"aes_cfb_decrypt(key={_KEY16}, iv={_KEY16})",
    "aes_cfb_encrypt": f"aes_cfb_encrypt(key={_KEY16}, iv={_KEY16}, segment=8)",
    "aes_ofb": f"aes_ofb(key={_KEY16}, iv={_KEY16})",
    "des_ecb_decrypt": "des_ecb_decrypt(key=hex:0123456789abcdef)",
    "des_ecb_encrypt": f"des_ecb_encrypt(key={_KEY16})",
    "des_cbc_decrypt": f"des_cbc_decrypt(key=hex:{'01' * 24}, iv=hex:{'00' * 8})",
    "des_cbc_encrypt": f"des_cbc_encrypt(key=hex:0123456789abcdef, iv=hex:{'00' * 8})",
    "chacha20": f"chacha20(key={_KEY32}, nonce=hex:{'00' * 12})",
    "salsa20": f"salsa20(key={_KEY32}, nonce=hex:{'00' * 8})",
    "tea_decrypt": f"tea_decrypt(key={_KEY16})",
    "tea_encrypt": f"tea_encrypt(key={_KEY16})",
    "xtea_decrypt": f"xtea_decrypt(key={_KEY16})",
    "xtea_encrypt": f"xtea_encrypt(key={_KEY16})",
    "xxtea_decrypt": f"xxtea_decrypt(key={_KEY16})",
    "xxtea_encrypt": f"xxtea_encrypt(key={_KEY16})",
    "dsl": 'dsl("b = b ^ 1")',
}


class _Canceller:
    """``should_cancel`` that answers True from its ``after``-th call on (counting every call)."""

    def __init__(self, after: int) -> None:
        self.after = after
        self.calls = 0

    def __call__(self) -> bool:
        self.calls += 1
        return self.calls > self.after


def test_every_slow_step_polls_cancellation():
    from string_decoder.core.errors import DecodeCancelled

    # the pure-Python ciphers and the DSL take seconds to minutes on a 16 MiB selection: all of them poll
    assert {name for name in P.step_names() if P.step_spec(name).cancellable} == set(SLOW_RECIPES)
    data = bytes(range(256)) * 2048  # 512 KiB: several polls in every slow loop
    for name, recipe in SLOW_RECIPES.items():
        pipeline = parse_recipe(recipe)
        small = bytes(range(64))
        assert pipeline.apply(small, lambda: False) == pipeline.apply(small), name  # polling changes nothing
        with pytest.raises(DecodeCancelled) as info:
            pipeline.apply(data, _Canceller(1))  # passes the poll before the step, stops inside it
        assert str(info.value) == "step 1 (" + name + "): cancelled", name
    # cancelling before a step stops a pipeline of fast steps too
    with pytest.raises(DecodeCancelled) as info:
        parse_recipe("xor_single(1) | not").apply(b"abc", _Canceller(1))
    assert str(info.value) == "step 2 (not): cancelled"
    assert parse_recipe("xor_single(1) | not").apply(b"abc", lambda: False) == C.not_bytes(C.xor_single(b"abc", 1))


def test_cancellation_polls_are_spaced_and_validated():
    from string_decoder.core.errors import DecodeCancelled

    poll = _Canceller(10 ** 9)
    C.aes_ecb_decrypt(bytes(16 * 4096), bytes(16), should_cancel=poll)
    assert poll.calls == 4  # once every 1024 blocks
    poll = _Canceller(10 ** 9)
    C.rc4(bytes(3 * 65536), b"k", should_cancel=poll)
    assert poll.calls == 3
    with pytest.raises(CipherError):
        C.aes_ofb(bytes(16), bytes(16), bytes(16), should_cancel="yes")  # type: ignore[arg-type]
    program = P.compile_program("for each byte b: emit(b); skip")
    assert program.run(b"abc", should_cancel=lambda: False) == b"abc"
    with pytest.raises(DecodeCancelled):
        program.run(b"abc", should_cancel=lambda: True)
    with pytest.raises(DecoderError):
        program.run(b"abc", should_cancel=1)  # type: ignore[arg-type]


def test_a_cancelled_decode_is_a_failed_outcome():
    from string_decoder.core.engine import decode_bytes

    pipeline = parse_recipe(SLOW_RECIPES["aes_cbc_decrypt"])
    outcome = decode_bytes(pipeline, bytes(16 * 4096), should_cancel=_Canceller(2))
    assert not outcome.ok and outcome.error == "step 1 (aes_cbc_decrypt): cancelled"
    assert decode_bytes(pipeline, bytes(32), should_cancel=lambda: False).ok
