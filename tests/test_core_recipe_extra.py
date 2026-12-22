"""Recipe syntax for references, key derivations and words added later; profiles version 2; new report parts."""

from __future__ import annotations

import csv
import hashlib
import io
import json

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import profiles as PR
from string_decoder.core.engine import DecodeOutcome, decode_bytes
from string_decoder.core.errors import ParseError
from string_decoder.core.profiles import DecoderProfile, dumps_profiles, loads_profiles
from string_decoder.core.recipe import format_recipe, parse_recipe, recipe_steps
from string_decoder.core.refs import ArgRef, DataSlice, MemRef
from string_decoder.core.report import (
    EXPORT_FIELDS, MAX_FULL_TEXT, ReportRow, address_link, comment_line, export_csv, export_json, hexdump, outcomes_report,
    profiles_report,
)


# ---------------------------------------------------------------------------
# recipes
# ---------------------------------------------------------------------------

def test_reference_syntax():
    assert recipe_steps("xor_single(key=$arg2) | rc4(@$arg2:$arg3) | rc4(key=@0x401000:16) | rc4(data[0:16])") == [
        ("xor_single", {"key": ArgRef(2)}), ("rc4", {"key": MemRef(ArgRef(2), ArgRef(3))}),
        ("rc4", {"key": MemRef(0x401000, 16)}), ("rc4", {"key": DataSlice(0, 16)}),
    ]
    text = "xor_single(key=$arg2) | chacha20(key=@$arg3:32, nonce=@$arg3:12) | aes_cbc_decrypt(" \
           "key=hex:00000000000000000000000000000000, iv=data[:16])"
    assert format_recipe(parse_recipe(text)) == text
    for bad in ("rc4(key=@0x10)", "rc4(key=@$arg2)", "rc4(key=data[a:b])", "xor_single($arg)", "rc4(@:4)"):
        with pytest.raises(ParseError):
            parse_recipe(bad)
    with pytest.raises(ParseError) as info:
        parse_recipe("b $ c")
    assert "unexpected character '$'" in str(info.value)


def test_key_derivations():
    pipeline = parse_recipe('rc4(key=md5("secret"))')
    assert pipeline.steps[0].params["key"] == hashlib.md5(b"secret").digest()
    assert format_recipe(pipeline) == "rc4(key=hex:" + hashlib.md5(b"secret").hexdigest() + ")"
    derived = parse_recipe('aes_ecb_decrypt(key=cryptderivekey(sha1, "secret", 16, aes))').steps[0].params["key"]
    assert derived.hex() == "bc91199e2e839eb169c688984e9efdf9"
    assert parse_recipe('rc4(sha256(md5("x")))').steps[0].params["key"] == hashlib.sha256(
        hashlib.md5(b"x").digest()).digest()
    assert len(parse_recipe('aes_ecb_decrypt(pbkdf2(sha256, "p", "s", 10, 32))').steps[0].params["key"]) == 32
    for bad, fragment in [
        ('rc4(md5("a", "b"))', "takes one argument"),
        ("rc4(md5($arg1))", "needs constant arguments"),
        ('rc4(md5(md5(md5(md5(md5("x"))))))', "nested more than"),
        ('rc4(md5(' + ", ".join('"x"' for _ in range(20)) + '))', "more than"),
        ('rc4(cryptderivekey(sha1, "x", 999))', "gives at most 40 bytes"),
    ]:
        with pytest.raises(ParseError) as info:
            parse_recipe(bad)
        assert fragment in str(info.value), bad


def test_words_for_new_parameter_kinds():
    assert parse_recipe("hex_decode(lenient=true)").steps[0].params["lenient"] is True
    assert format_recipe(parse_recipe("hex_decode(lenient=yes)")) == "hex_decode(lenient=true)"
    assert format_recipe(parse_recipe("base58_decode(flickr)")) == "base58_decode(alphabet=flickr)"
    custom = "".join(reversed("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"))
    assert format_recipe(parse_recipe(f'base58_decode("{custom}")')) == f'base58_decode(alphabet="{custom}")'
    assert format_recipe([{"name": "xor_single", "key": "$arg1"}]) == "xor_single(key=$arg1)"


# ---------------------------------------------------------------------------
# profiles version 2
# ---------------------------------------------------------------------------

def test_profiles_with_string_settings():
    profile = DecoderProfile.from_recipe("emotet", "rc4(key=@$arg2:$arg3)", 0.6, "per-call key", layout="cstring",
                                         terminator="auto", max_length=512, pointer_index=0, length_index=1,
                                         length_unit=2, length_delta=-1, indirect="pointer")
    assert profile.source == {"layout": "cstring", "terminator": "auto", "max_length": 512, "pointer_index": 0,
                              "length_index": 1, "length_unit": 2, "length_delta": -1, "indirect": "pointer"}
    text = dumps_profiles([profile])
    assert json.loads(text)["version"] == 2
    assert loads_profiles(text) == [profile]
    assert "layout=cstring" in profiles_report([profile])
    plain = DecoderProfile.from_recipe("plain", "not")
    assert json.loads(dumps_profiles([plain]))["version"] == 1  # older plugin versions can still read it
    assert list(plain.to_dict()) == ["name", "description", "scoring_threshold", "cipher_config"]


@pytest.mark.parametrize("fields,fragment", [
    ({"layout": "bogus"}, "layout must be one of"),
    ({"terminator": 1}, "terminator must be one of"),
    ({"indirect": "double"}, "indirect must be one of"),
    ({"max_length": 0}, "max_length must be"),
    ({"pointer_index": 32}, "pointer_index must be"),
    ({"length_index": -1}, "length_index must be"),
    ({"length_delta": 1 << 20}, "length_delta must be"),
    ({"length_unit": 3}, "length_unit must be 1, 2 or 4"),
    ({"length_unit": True}, "length_unit must be 1, 2 or 4"),
    ({"pointer_index": 1, "length_index": 1}, "must differ"),
])
def test_string_settings_validation(fields, fragment):
    with pytest.raises(ParseError) as info:
        DecoderProfile.from_recipe("p", "not", **fields)
    assert fragment in str(info.value)


def test_version_rules_of_the_loader():
    v2_key = {"name": "a", "cipher_config": [{"name": "not"}], "layout": "cstring"}
    version1 = json.dumps({"format": PR.FORMAT, "version": 1, "profiles": [v2_key]})
    with pytest.raises(ParseError) as info:
        loads_profiles(version1)
    assert "unknown profile key" in str(info.value)
    version2 = json.dumps({"format": PR.FORMAT, "version": 2, "profiles": [v2_key]})
    assert loads_profiles(version2)[0].layout == "cstring"
    with pytest.raises(ParseError):
        DecoderProfile.from_recipe("p", "not", colour="red")


# ---------------------------------------------------------------------------
# reports and exports
# ---------------------------------------------------------------------------

def make(text="kernel32.dll", address=0x1000, **extra):
    data = text.encode("latin-1")
    return DecodeOutcome(address, b"src", data, 0.9, True, text, "ascii", **extra)


def test_report_rows_notes_summary_and_full_output():
    outcomes = [make(), make("other", None, warnings=("called through thunk x",)), make("", 0x2000, error="bad")]
    rows = [ReportRow(0x3010, "main", 0x3000, "comment, call comment"), ReportRow(0x3020, "", None, "-"),
            ReportRow(None, "", None, "skipped: decode error")]
    report = outcomes_report("T", outcomes, "not", 0.5, rows=rows, notes=["Cancelled after 3 of 9 call sites"],
                             summary=["2 string comment(s)"])
    assert "> Cancelled after 3 of 9 call sites" in report and "2 string comment(s)" in report
    assert "| Address | Call site | Function | Score | Plausible | Encoding | Annotated | Decoded | Notes |" in report
    assert "[main](binaryninja://?expr=0x3000)" in report and "[0x3010](binaryninja://?expr=0x3010)" in report
    assert "called through thunk x" in report and "skipped: decode error" in report
    with pytest.raises(ValueError):
        outcomes_report("T", outcomes, rows=rows[:1])
    single = outcomes_report("T", [make("A" * 300)], full_output=True)
    assert "## Full output" in single and "A" * 300 in single and "00000000  41 41" in single
    assert "## Full output" not in outcomes_report("T", outcomes, full_output=True)


def test_small_helpers():
    assert address_link(0x401000) == "[0x401000](binaryninja://?expr=0x401000)" and address_link(None) == "-"
    dump = hexdump(b"AB\x00" * 7, 16)
    assert dump.splitlines()[0].startswith("00000000  41 42 00") and dump.endswith("... 5 more byte(s)")
    wide = decode_bytes(parse_recipe("not"), C.not_bytes("hi".encode("utf-16-be")))
    assert comment_line(wide) == '[decoded] Lbe"hi"'


def test_exports():
    records = [{"address": "0x1000", "text": "=cmd|' /c calc'!A0", "score": 0.9, "plausible": True,
                "warnings": ["a", "b"], "status": "comment"}, {"address": None, "text": "line\nbreak", "extra": 1}]
    document = json.loads(export_json(records, "title"))
    assert document["title"] == "title" and list(document["strings"][0]) == list(EXPORT_FIELDS)
    assert document["strings"][1]["text"] == "line\nbreak"
    rows = list(csv.reader(io.StringIO(export_csv(records))))
    assert rows[0] == list(EXPORT_FIELDS)
    text_column = EXPORT_FIELDS.index("text")
    assert rows[1][text_column].startswith("'=cmd")  # a spreadsheet must not run it as a formula
    assert rows[2][text_column] == "line\\nbreak"
    assert rows[1][EXPORT_FIELDS.index("plausible")] == "yes" and rows[1][EXPORT_FIELDS.index("warnings")] == "a; b"
    assert rows[2][EXPORT_FIELDS.index("address")] == ""



def test_csv_export_is_not_cut():
    # the CSV holds the same full text as the JSON export, however long, and no "..." marker
    long_text = "A" * (MAX_FULL_TEXT + 10) + "\n" + "\U0001f600\x07" * 5000 + "end"
    long_hex = "41" * (MAX_FULL_TEXT // 2 + 7)  # longer than MAX_FULL_TEXT, below the csv reader field limit
    rows = list(csv.reader(io.StringIO(export_csv([{"text": long_text, "output_hex": long_hex}]))))
    cell = rows[1][EXPORT_FIELDS.index("text")]
    assert cell == "A" * (MAX_FULL_TEXT + 10) + "\\n" + "\U0001f600\\x07" * 5000 + "end"
    assert rows[1][EXPORT_FIELDS.index("output_hex")] == long_hex
    assert json.loads(export_json([{"text": long_text}]))["strings"][0]["text"] == long_text
