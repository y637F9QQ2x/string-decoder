"""The DSL statements added after the first release: mem[], repeat, if/else, emit/skip and the signed functions."""

from __future__ import annotations

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import dsl
from string_decoder.core.dsl import compile_program, parse, run_program, unparse
from string_decoder.core.errors import DSLError, DSLRuntimeError

RC4_PROGRAM = """
repeat 256 as k { mem[k] = k }
j = 0
repeat 256 as k { j = (j + mem[k] + key[k]) & 0xFF; t = mem[k]; mem[k] = mem[j]; mem[j] = t }
x = 0; y = 0
for each byte b:
  x = (x + 1) & 0xFF
  y = (y + mem[x]) & 0xFF
  t = mem[x]; mem[x] = mem[y]; mem[y] = t
  b = b ^ mem[(mem[x] + mem[y]) & 0xFF]
"""

# two characters of a custom 16-letter alphabet ("abcdefghijklmnop") make one byte
PAIR_PROGRAM = """
for each byte c:
  v = c - 'a'
  if i % 2 == 0 { hi = v; skip } else { c = (hi << 4) | v }
"""


def test_rc4_in_the_dsl_matches_rc4():
    key = b"Secret"
    data = b"attack at dawn, then retreat at dusk"
    program = compile_program(RC4_PROGRAM)
    assert program.uses_mem and program.one_to_one
    assert program.run(data, key) == C.rc4(data, key)
    assert program.init_cost > 256 * 10  # the key schedule is counted before running


def test_pair_decoding_with_skip():
    encoded = b"".join(bytes((0x61 + (value >> 4), 0x61 + (value & 15))) for value in b"kernel32")
    program = compile_program(PAIR_PROGRAM)
    assert not program.one_to_one
    assert program.run(encoded) == b"kernel32"


def test_emit_adds_bytes_and_prev_out_tracks_the_last_output():
    assert run_program("for each byte b: emit(b); emit(b + 1); skip", b"\x01\x05") == b"\x01\x02\x05\x06"
    assert run_program("for each byte b: emit(0x41)", b"xy") == b"AxAy"
    assert run_program("for each byte b: b = prev_out + 1; emit(9)", b"\x00\x00") == b"\x09\x01\x09\x02"
    assert run_program("for each byte b: skip", b"abc") == b""


def test_if_else_chains():
    program = "for each byte b: if b < 0x10 { b = 1 } else if b < 0x20 { b = 2 } else { b = 3 }"
    assert run_program(program, b"\x05\x15\x25") == b"\x01\x02\x03"
    assert run_program("if b == 0 { b = 9 }", b"\x00\x01") == b"\x09\x01"
    assert run_program("if 1 { }\nb = b + 1", b"\x01") == b"\x02"
    nested = "for each byte b: if b > 1 { if b > 2 { b = 30 } else { b = 20 } } else { b = 10 }"
    assert run_program(nested, b"\x01\x02\x03") == b"\x0a\x14\x1e"


def test_repeat_without_counter_and_nested():
    assert run_program("s = 0; repeat 10 { s += 1 }; for each byte b: b = s", b"\x00") == b"\x0a"
    assert run_program("s = 0; repeat 3 as x { repeat 4 as y { s += x * y } }; for each byte b: b = s", b"\x00") == \
        bytes((sum(x * y for x in range(3) for y in range(4)),))
    assert run_program("s = 5; repeat 0 { s = 1 }; for each byte b: b = s", b"\x00") == b"\x05"
    assert run_program("for each byte b: repeat 3 { b = rol8(b, 1) }", b"\x01") == b"\x08"


def test_mem_compound_and_persistence():
    program = "for each byte b: mem[0] += b; b = mem[0]"
    assert run_program(program, b"\x01\x02\x03") == b"\x01\x03\x06"
    assert run_program("mem[65535] = 7; for each byte b: b = mem[65535]", b"\x00") == b"\x07"
    with pytest.raises(DSLRuntimeError) as info:
        run_program("for each byte b: b = mem[70000]", b"\x00")
    assert "mem[70000] is out of range" in str(info.value)
    with pytest.raises(DSLRuntimeError):
        run_program("mem[i + 65536] = 1", b"\x00")


@pytest.mark.parametrize("expr,value", [
    ("sar8(0x80, 1)", 0xC0), ("sar8(0x40, 1)", 0x20), ("sar16(0x8000, 15)", 0xFFFF), ("sar32(0x80000000, 31)",
                                                                                         0xFFFFFFFF),
    ("sar64(0x8000000000000000, 200)", (1 << 64) - 1), ("sext8(0x80) == 0xFFFFFFFFFFFFFF80", 1),
    ("sext16(0x7FFF)", 0x7FFF), ("sext32(0xFFFFFFFF) == 0xFFFFFFFFFFFFFFFF", 1),
    ("slt(0xFFFFFFFFFFFFFFFF, 0)", 1), ("slt(0, 0xFFFFFFFFFFFFFFFF)", 0), ("sle(5, 5)", 1), ("sgt(1, -1)", 1),
    ("sge(-1, 1)", 0),
])
def test_signed_functions(expr, value):
    out = run_program(f"x = {expr}; s = 0; for each byte b: b = x >> s; s = s + 8", bytes(8))
    assert int.from_bytes(out, "little") == value


def test_costs_are_static():
    program = compile_program("repeat 100 { x = 1 }; for each byte b: if b { b = 1; b = 2 } else { b = 3 }")
    assert program.init_cost == 100 * (2 + 1) + 1  # per iteration: the statement and the loop step
    assert program.body_cost == 1 + 1 + 4 + 1  # condition, branch, the dearer branch, output
    with pytest.raises(DSLRuntimeError):
        compile_program("repeat 65536 { repeat 65536 { x = 1 } }; for each byte b: b = x").run(b"")


@pytest.mark.parametrize("source,fragment", [
    ("emit(1); for each byte b: b = 1", "only allowed after the 'for each byte' header"),
    ("skip; for each byte b: b = 1", "only allowed after"),
    ("repeat x { b = 1 }", "constant count"),
    ("repeat 65537 { b = 1 }", "constant count"),
    ("repeat 2 as 5 { b = 1 }", "counter name after 'as'"),
    ("repeat 2 as b { b = 1 }", "cannot count a repeat loop"),
    ("repeat 2 as i { b = 1 }", "read-only"),
    ("if b { b = 1", "is not closed"),
    ("if b b = 1 }", "expected '{'"),
    ("mem[0] == 1", "assignment operator after 'mem[...]'"),
    ("mem = 1", "must be indexed"),
    ("b = mem", "must be indexed"),
    ("if = 1", "expected a value"),
    ("b = emit", "keyword"),
    ("b = sext8(1, 2)", "takes 1 arguments"),
    ("b = 1 }", "expected ';' or a new line"),
    ("if b { b = 1 } x = y", "read before"),
])
def test_static_errors(source, fragment):
    with pytest.raises(DSLError) as info:
        compile_program(source)
    assert fragment in str(info.value), str(info.value)


def test_output_limit(monkeypatch):
    monkeypatch.setattr(dsl, "MAX_OUTPUT_BYTES", 3)
    with pytest.raises(DSLRuntimeError):
        run_program("for each byte b: emit(1)", b"\x00\x00")
    with pytest.raises(DSLRuntimeError):
        run_program("for each byte b: if 0 { skip }", b"\x00\x00\x00\x00")


def test_statement_limit_counts_nested_statements():
    body = "; ".join("x = 1" for _ in range(dsl.MAX_STATEMENTS))
    with pytest.raises(DSLError):
        compile_program(f"if 1 {{ {body} }}")


@pytest.mark.parametrize("source", [
    RC4_PROGRAM, PAIR_PROGRAM,
    "for each byte b: if b { emit(b) } else { skip }",
    "repeat 3 { x = 1 }; for each byte b: b = x",
    "for each byte b: if b == 1 { b = 2 } else if b == 2 { b = 3 }",
    "mem[1] = 2; for each byte b: mem[b] ^= 1; b = mem[1] + sext8(b) + sar8(b, 1) + slt(b, 1)",
    "for each byte b: if b { }",
])
def test_unparse_round_trip(source):
    ast = parse(source)
    canonical = unparse(ast)
    assert parse(canonical) == ast
    data = bytes(range(1, 30))
    assert run_program(canonical, data, b"k") == run_program(source, data, b"k")
