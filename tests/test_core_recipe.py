from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import pipeline as P
from string_decoder.core import recipe as R
from string_decoder.core.errors import DSLError, ParseError
from string_decoder.core.pipeline import TransformPipeline, make_step, step
from string_decoder.core.recipe import format_recipe, parse_recipe, quote, recipe_steps

FUZZ = 2000


def test_parse_basic_recipe():
    pipeline = parse_recipe("xor_single(0x55) | base64_decode(alphabet=urlsafe) | rc4(key=\"secret\", drop=256)")
    assert pipeline.config == [
        {"name": "xor_single", "key": 0x55},
        {"name": "base64_decode", "alphabet": C.URLSAFE_BASE64, "pad": "="},
        {"name": "rc4", "key": b"secret".hex(), "drop": 256},
    ]


def test_values_and_syntax_variants():
    assert recipe_steps("") == [] and parse_recipe("   \n ") == TransformPipeline()
    assert recipe_steps("not") == [("not", {})]
    assert recipe_steps("not()") == [("not", {})]
    assert recipe_steps("xor_rolling(1, step=2,)") == [("xor_rolling", {"init": 1, "step": 2})]
    assert recipe_steps("xor_rolling(\n  init = 0b11 ,\n  step = 0o17\n)") == [("xor_rolling", {"init": 3, "step": 15})]
    assert recipe_steps("slice(-4, none)") == [("slice", {"start": -4, "end": None})]
    assert recipe_steps("slice(end=null)") == [("slice", {"end": None})]
    assert recipe_steps("rc4(hex:00FFab)") == [("rc4", {"key": b"\x00\xff\xab"})]
    assert recipe_steps("aes_ctr(key=hex:000102030405060708090a0b0c0d0e0f, nonce=hex:)")[0][1]["nonce"] == b""
    assert recipe_steps("add_sub(1, sub)") == [("add_sub", {"key": 1, "op": "sub"})]
    with pytest.raises(ParseError):
        recipe_steps("rc4('it''s')")  # adjacent strings are not concatenated
    assert recipe_steps(r'rc4("a\\b\"c\'d\n\r\t\0\x41")') == [("rc4", {"key": "a\\b\"c'd\n\r\t\0A"})]
    assert recipe_steps(r"rc4('\"')") == [("rc4", {"key": '"'})]
    assert recipe_steps("base32_decode(alphabet=hex)") == [("base32_decode", {"alphabet": "hex"})]
    assert parse_recipe('xor_multi("\u00e9")').steps[0].params["key"] == "\u00e9".encode("utf-8")


def test_strings_are_utf8_bytes_for_byte_parameters_and_text_otherwise():
    pipeline = parse_recipe('rc4(key="Key") | dsl(program="b ^= key[i]", key="ab")')
    assert pipeline.steps[0].params["key"] == b"Key"
    assert pipeline.steps[1].params == {"program": "b ^= key[i]", "key": b"ab"}
    assert parse_recipe('rc4("Key")').apply(C.rc4(b"Plaintext", b"Key")) == b"Plaintext"


@pytest.mark.parametrize("text,fragment", [
    ("rot13", "unknown step 'rot13'"),
    ("not | rot13(1)", "(at offset 6)"),
    ("xor_single(", "expected a value at offset 11"),
    ("xor_single(key=)", "expected a value at offset 15"),
    ("xor_single(key=1", "expected ')'"),
    ("xor_single(key 1)", "expected ')'"),
    ("xor_single(1) xor_single(2)", "expected '|' between steps"),
    ("not ||", "expected a step name"),
    ("not |", "expected a step name"),
    ("| not", "expected a step name"),
    ("hex:00", "expected a step name"),
    ("5", "expected a step name"),
    ("not $", "unexpected character '$'"),
    ("not \u2603", "unexpected character"),
    ("not \x01", "U+0001"),
    ('rc4("abc', "unterminated string"),
    ('rc4("a\\qb")', "unknown escape"),
    ('rc4("\\x4")', "two hex digits"),
    ("rc4(hex:abc)", "odd number of digits"),
    ("rc4(hex:0g)", "invalid hex digit 'g'"),
    ("xor_single(012)", "leading zero"),
    ("xor_single(0x)", "invalid number"),
    ("xor_single(-)", "invalid number"),
    ("xor_single(12ab)", "invalid number"),
    ("xor_single(" + "9" * 200 + ")", "too long"),
    ("xor_single(1, 2)", "at most 1 argument"),
    ("xor_rolling(init=1, 2)", "positional argument after a keyword"),
    ("xor_single(key=1, key=2)", "got 'key' twice"),
    ("xor_rolling(1, init=2)", "got 'init' twice"),
    ("rc4(" + ", ".join(["1"] * 17) + ")", "at most 2 argument"),
    ("not(" + ", ".join(f"x{i}=1" for i in range(17)) + ")", "more than 16 arguments"),
    ("xor_single(key=,)", "expected a value"),
    ("x" * 65, "longer than 64"),
    ("xor_single(key=hex:01)", "step 1: xor_single.key must be an integer"),
    ("rc4(key=1)", "step 1: rc4.key must be bytes"),
    ("not | rc4(key=hex:)", "step 2: rc4.key must be 1..256 bytes"),
    ("add_sub(1, op=mul)", "must be one of add, sub"),
])
def test_recipe_errors(text, fragment):
    with pytest.raises(ParseError) as info:
        parse_recipe(text)
    assert fragment in str(info.value), str(info.value)


def test_recipe_limits_and_types():
    with pytest.raises(ParseError):
        parse_recipe(b"not")  # type: ignore[arg-type]
    with pytest.raises(ParseError) as info:
        parse_recipe(" " * (R.MAX_RECIPE_CHARS + 1))
    assert "longer than" in str(info.value)
    with pytest.raises(ParseError) as info:
        parse_recipe(" | ".join(["not"] * (P.MAX_STEPS + 1)))
    assert "at most" in str(info.value)
    assert len(parse_recipe(" | ".join(["not"] * P.MAX_STEPS))) == P.MAX_STEPS
    with pytest.raises(DSLError) as info:
        parse_recipe('dsl("b = (")')
    assert "step 1: dsl.program" in str(info.value)


def test_format_recipe_canonical_form():
    pipeline = TransformPipeline([
        step("xor_single", key=0x55),
        step("rc4", key=b"secret"),
        step("rc4", key=b"\x00\x01", drop=256),
        step("base64_decode"),
        make_step("base64_decode", {"alphabet": "urlsafe", "pad": ""}),
        make_step("base32_decode", {"alphabet": "hex"}),
        make_step("base32_decode", {"alphabet": "zbase32"}),
        step("tea_decrypt", key=b"0123456789abcdef", endian="little"),
        step("slice", start=1, end=-2),
        step("slice"),
        step("aes_ctr", key=bytes(16), nonce=b"", counter=1),
        make_step("dsl", {"program": 'for each byte b:\n\tb = b ^ \'"\' # "q"', "key": b"\\"}),
        step("not"),
    ])
    text = format_recipe(pipeline)
    assert text == (
        'xor_single(key=0x55) | rc4(key="secret") | rc4(key=hex:0001, drop=256) | base64_decode | '
        'base64_decode(alphabet=urlsafe, pad="") | base32_decode(alphabet=hex) | base32_decode(alphabet=zbase32) | '
        'tea_decrypt(key="0123456789abcdef", endian=little) | slice(start=1, end=-2) | slice | '
        'aes_ctr(key=hex:00000000000000000000000000000000, counter=1) | '
        'dsl(program="for each byte b:\\n\\tb = b ^ \'\\"\' # \\"q\\"", key="\\\\") | not'
    )
    assert "\n" not in text
    assert parse_recipe(text) == pipeline
    assert format_recipe(pipeline.config) == text
    custom = C.STD_BASE64[::-1]
    assert format_recipe([make_step("base64_encode", {"alphabet": custom}).config]) == f'base64_encode(alphabet="{custom}")'


def test_format_value_of_a_missing_optional_integer():
    assert R._format_value(P.ParamSpec("end", "optint", 5, -10, 10), None) == "none"
    assert R._format_value(P.ParamSpec("key", "int", 1, 0, 255, hex=True), 255) == "0xff"
    assert R._format_value(P.ParamSpec("start", "int", 0, -10, 10, hex=True), -3) == "-3"


def test_format_recipe_validation():
    with pytest.raises(ParseError):
        format_recipe(["not"])  # type: ignore[list-item]
    with pytest.raises(ParseError):
        format_recipe([{"name": "rot13"}])
    with pytest.raises(ParseError):
        format_recipe([{"name": "xor_single"}])
    assert format_recipe([{"name": "rc4", "key": "6b"}]) == 'rc4(key="k")'
    assert format_recipe([]) == ""


def test_quote_round_trips_any_text():
    rng = random.Random(42)
    specials = ['"', "'", "\\", "\n", "\r", "\t", "\0", "\x7f", "\x01", "\u00e9", "\u2603", "\U0001f600", " ", "x"]
    for _ in range(500):
        text = "".join(rng.choice(specials) for _ in range(rng.randint(0, 12)))
        quoted = quote(text)
        assert "\n" not in quoted and "\r" not in quoted
        assert recipe_steps(f"dsl(program={quoted})") == [("dsl", {"program": text})]


def _random_program(rng: random.Random) -> str:
    return rng.choice([
        "b ^= 0x55", "for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF", "s = 1\nfor each byte c:\n c ^= s; s += 3",
        "b = select(b == 0, b, b ^ key[i])", "# comment with \"quotes\" and \\ backslash\nb = ~b",
    ])


def _random_step(rng: random.Random):
    name = rng.choice(P.step_names())
    spec = P.step_spec(name)
    params = {}
    for param in spec.params:
        if not param.required and rng.random() < 0.4:
            continue
        kind = param.kind
        if kind in ("int", "optint"):
            if kind == "optint" and rng.random() < 0.3:
                params[param.name] = None
                continue
            high = min(param.high, 1 << 20) if name in ("aes_ctr", "chacha20") else param.high
            params[param.name] = rng.randint(max(param.low, -(1 << 20)), min(high, 1 << 40))
        elif kind == "bytes":
            sizes = param.sizes or [rng.randint(max(param.min_len, 0), min(param.max_len, 12))]
            raw = bytes(rng.randrange(256) for _ in range(rng.choice(list(sizes))))
            if rng.random() < 0.3 and raw:
                raw = bytes(rng.randrange(0x20, 0x7F) for _ in range(len(raw)))
            params[param.name] = raw
        elif kind == "choice":
            params[param.name] = rng.choice(param.choices)
        elif kind == "alphabet64":
            params[param.name] = rng.choice(["std", "urlsafe", C.STD_BASE64[::-1]])
        elif kind == "alphabet32":
            params[param.name] = rng.choice(["std", "hex", "zbase32"])
        elif kind == "pad":
            params[param.name] = rng.choice(["=", "", "."])
        elif kind == "bool":
            params[param.name] = rng.choice([True, False])
        elif kind == "intchoice":
            params[param.name] = rng.choice(param.int_choices)
        elif kind == "alphabet":
            params[param.name] = rng.choice(param.choices)
        else:
            params[param.name] = _random_program(rng)
    if name == "salsa20" and len(params["nonce"]) == 24:
        params["key"] = bytes(rng.randrange(256) for _ in range(32))
    if name == "aes_ctr" and "nonce" in params and len(params["nonce"]) < 16:
        params["counter"] = min(params.get("counter", 0), (1 << (8 * (16 - len(params["nonce"])))) - 1)
    if name == "chacha20" and len(params["nonce"]) == 12:
        params["counter"] = min(params.get("counter", 0), 0xFFFFFFFF)
    if name.startswith("base") and params.get("pad") == "." and params.get("alphabet") not in (None, "std", "urlsafe",
                                                                                               "hex", "zbase32"):
        params["pad"] = "="
    return make_step(name, params)


def test_fuzz_format_then_parse_round_trip():
    rng = random.Random(42)
    for _ in range(FUZZ):
        pipeline = TransformPipeline([_random_step(rng) for _ in range(rng.randint(0, 5))])
        text = format_recipe(pipeline)
        assert parse_recipe(text) == pipeline, text
        assert format_recipe(parse_recipe(text)) == text


def test_fuzz_mutated_recipes_only_raise_parse_errors():
    rng = random.Random(42)
    pieces = list("()|,=\"'\\:-0x19abfnone \n\t") + ["hex:", "hex:0", "\\x", "none", "rc4", "not", "|", "\u2603"]
    for _ in range(FUZZ):
        base = list(format_recipe(TransformPipeline([_random_step(rng) for _ in range(rng.randint(1, 3))])))
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(len(base) + 1)
            action = rng.randrange(3)
            if action == 0 and base:
                del base[min(position, len(base) - 1)]
            elif action == 1:
                base.insert(position, rng.choice(pieces))
            elif base:
                base[min(position, len(base) - 1)] = rng.choice(pieces)
        try:
            pipeline = parse_recipe("".join(base))
        except ParseError:
            continue
        assert isinstance(pipeline, TransformPipeline)


def test_fuzz_random_text_only_raises_parse_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        text = "".join(chr(rng.choice([rng.randrange(0x20, 0x7F), rng.randrange(0x110000)]))
                       for _ in range(rng.randint(0, 40)))
        try:
            parse_recipe(text)
        except ParseError:
            pass
