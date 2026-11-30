from __future__ import annotations

import random

import pytest

from string_decoder.core import ciphers as C
from string_decoder.core import dsl
from string_decoder.core.dsl import (
    Assign, Call, Chain, Index, Num, ProgramAST, Unary, Var, compile_program, parse, run_program, tokenize, unparse,
)
from string_decoder.core.errors import DSLError, DSLRuntimeError, ParseError

FUZZ = 2000
M64 = (1 << 64) - 1


def run(source, data, key=b""):
    return run_program(source, data, key)


# ---------------------------------------------------------------------------
# the specification example and basic behaviour
# ---------------------------------------------------------------------------

def test_spec_example():
    data = bytes(range(0, 250, 7))
    expected = bytes((((value ^ 0x55) - index) & 0xFF) for index, value in enumerate(data))
    assert run("for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF", data) == expected


def test_header_is_optional_and_can_name_the_byte_variable():
    data = b"hello"
    assert run("b = b ^ 1", data) == C.xor_single(data, 1)
    assert run("for each byte c: c ^= 1", data) == C.xor_single(data, 1)
    assert run("for each byte value:\n  value = value + 1\n", data) == C.add_sub(data, 1, "add")
    assert run("b = b", b"") == b""


def test_init_section_and_persistent_variables():
    # a linear congruential keystream, seeded once
    program = "s = 0x41; for each byte b: b = b ^ s; s = (s * 13 + 7) & 0xFF"
    data = bytes(range(20))
    state = 0x41
    expected = bytearray()
    for value in data:
        expected.append(value ^ state)
        state = (state * 13 + 7) & 0xFF
    assert run(program, data) == bytes(expected)
    assert compile_program(program).variables == ("s",)


def test_builtin_names():
    data = b"\x10\x20\x30"
    assert run("b = i", data) == b"\x00\x01\x02"
    assert run("b = n", data) == b"\x03\x03\x03"
    assert run("b = prev_in", data) == b"\x00\x10\x20"
    assert run("b = b + 1; x = prev_out", data) == b"\x11\x21\x31"
    assert run("b = prev_out + 1", data) == b"\x01\x02\x03"
    assert run("b = klen", data, b"abcd") == b"\x04\x04\x04"
    assert run("b = key[i]", data, b"\x01\x02") == b"\x01\x02\x01"
    assert run("b = data[n - 1 - i]", data) == b"\x30\x20\x10"
    assert run("k = data[0]; for each byte b: b = b ^ k", b"\x05AB") == b"\x00DG"
    assert run("k = n * 2; for each byte b: b = k", b"ab") == b"\x04\x04"


def test_equivalence_with_ciphers_on_random_data():
    rng = random.Random(42)
    for _ in range(50):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        key = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        k = rng.randrange(256)
        bits = rng.randrange(8)
        init, step = rng.randrange(256), rng.randrange(256)
        assert run(f"b = b ^ {k}", data) == C.xor_single(data, k)
        assert run(f"b = b + {k}", data) == C.add_sub(data, k, "add")
        assert run(f"b -= {k}", data) == C.add_sub(data, k, "sub")
        assert run(f"b = rol8(b, {bits})", data) == C.rol_byte(data, bits)
        assert run(f"b = ror8(b, {bits})", data) == C.ror_byte(data, bits)
        assert run("b = ~b", data) == C.not_bytes(data)
        assert run("b = b ^ key[i]", data, key) == C.xor_multi(data, key)
        assert run(f"b = b ^ (i + {k})", data) == C.xor_index(data, k)
        assert run(f"b = b ^ ({init} + i * {step})", data) == C.xor_rolling(data, init, step)
        assert run("b = b ^ prev_in", data) == C.xor_chain_decrypt(data)
        assert run(f"p = {k}; for each byte b: b = b ^ p; p = b", data) == C.xor_chain_encrypt(data, k)


# ---------------------------------------------------------------------------
# literals and tokens
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("literal,value", [
    ("0", 0), ("7", 7), ("255", 255), ("0x41", 0x41), ("0XfF", 255), ("0o17", 15), ("0b101", 5),
    ("'A'", 65), ("' '", 32), ("'\\n'", 10), ("'\\t'", 9), ("'\\r'", 13), ("'\\0'", 0), ("'\\\\'", 92),
    ("'\\''", 39), ("'\"'", 34), ("'\\x7f'", 127), ("18446744073709551615", M64),
])
def test_literals(literal, value):
    assert parse(f"b = {literal}").body[0].expr == Num(value)


@pytest.mark.parametrize("source,fragment", [
    ("b = 012", "leading zero"),
    ("b = 0x", "invalid number"),
    ("b = 0x1g", "invalid number"),
    ("b = 0b102", "invalid number"),
    ("b = 12ab", "invalid number"),
    ("b = 18446744073709551616", "does not fit in 64 bits"),
    ("b = 0x" + "0" * 70, "too long"),
    ("b = 'ab'", "unterminated character literal"),
    ("b = '", "unterminated character literal"),
    ("b = '\\q'", "unknown escape"),
    ("b = '\\x4'", "two hex digits"),
    ("b = 'é'", "printable ASCII"),
    ("b = ''", "printable ASCII"),
    ("b = b $ 1", "unexpected character '$'"),
    ("b = b ☃ 1", "unexpected character"),
    ("b = b \x01 1", "unexpected character U+0001"),
    ("b" * 65 + " = 1", "longer than 64"),
])
def test_token_errors(source, fragment):
    with pytest.raises(DSLError) as info:
        compile_program(source)
    assert fragment in str(info.value)
    assert info.value.position >= 0
    assert f"(at offset {info.value.position})" in str(info.value)


def test_tokenizer_comments_and_separators():
    tokens = tokenize("b = 1 # comment ; not a separator\nb = 2; ;")
    kinds = [token.kind for token in tokens]
    assert kinds == ["name", "op", "num", "sep", "name", "op", "num", "sep", "sep", "eof"]
    assert run("# leading comment\n\n b = b ^ 1 # trailing\n", b"\x00") == b"\x01"
    assert run("b = 1 # comment with unicode ☃ and $", b"\x00") == b"\x01"


def test_tokenizer_limits_and_types():
    with pytest.raises(DSLError):
        tokenize(123)  # type: ignore[arg-type]
    with pytest.raises(DSLError) as info:
        tokenize("b = 1;" * 3000)
    assert "longer than" in str(info.value)
    with pytest.raises(DSLError):
        tokenize(";" * (dsl.MAX_TOKENS + 1))
    with pytest.raises(DSLError):
        tokenize(" " * (dsl.MAX_SOURCE_CHARS + 1))


# ---------------------------------------------------------------------------
# operators
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr,value", [
    ("7 + 9", 16), ("7 - 9", (7 - 9) & M64), ("6 * 7", 42), ("43 / 5", 8), ("43 % 5", 3),
    ("1 << 63", 1 << 63), ("1 << 64", 0), ("1 << 100", 0), ("0x80 >> 7", 1), ("5 >> 64", 0),
    ("12 & 10", 8), ("12 | 10", 14), ("12 ^ 10", 6),
    ("3 == 3", 1), ("3 != 3", 0), ("2 < 3", 1), ("3 <= 3", 1), ("4 > 3", 1), ("3 >= 4", 0),
    ("-1", M64), ("~0", M64), ("!0", 1), ("!5", 0), ("+5", 5), ("--5", 5), ("-~0", 1),
    ("1 + 2 * 3", 7), ("(1 + 2) * 3", 9), ("10 - 3 - 2", 5), ("100 / 10 / 5", 2),
    ("1 + 2 << 3", 24), ("1 << 2 + 3", 32), ("6 & 3 == 3", 0), ("(6 & 3) == 2", 1),
    ("1 | 2 ^ 3 & 4", 3), ("2 < 3 == 1", 1), ("0 - 1 > 0", 1), ("0xFFFFFFFFFFFFFFFF + 1", 0),
    ("0xFFFFFFFFFFFFFFFF * 0xFFFFFFFFFFFFFFFF", 1),
])
def test_operator_semantics_and_c_precedence(expr, value):
    # x is computed once; the loop emits its 8 bytes, least significant first
    out = run(f"x = {expr}; s = 0; for each byte b: b = x >> s; s = s + 8", bytes(8))
    assert int.from_bytes(out, "little") == value


def test_builtin_functions():
    assert run("b = rol8(0x81, 1)", b"\x00") == b"\x03"
    assert run("b = ror8(0x81, 9)", b"\x00") == b"\xc0"
    assert run("x = rol16(0x8001, 4); s = 0; for each byte b: b = x >> s; s += 8", bytes(2)) == b"\x18\x00"
    assert run("x = ror16(0x0001, 1); s = 0; for each byte b: b = x >> s; s += 8", bytes(2)) == b"\x00\x80"
    assert run("x = rol32(0x80000001, 1); s = 0; for each byte b: b = x >> s; s += 8", bytes(4)) == b"\x03\x00\x00\x00"
    assert run("x = ror32(1, 0); s = 0; for each byte b: b = x >> s; s += 8", bytes(4)) == b"\x01\x00\x00\x00"
    assert run("x = rol64(1, 63); s = 0; for each byte b: b = x >> s; s += 8", bytes(8))[-1] == 0x80
    assert run("x = ror64(1, 1); s = 0; for each byte b: b = x >> s; s += 8", bytes(8))[-1] == 0x80
    assert run("b = rol8(0x1ff, 0)", b"\x00") == b"\xff"
    assert run("b = min(b, 0x40)", b"\x10\x80") == b"\x10\x40"
    assert run("b = max(b, 0x40)", b"\x10\x80") == b"\x40\x80"
    assert run("b = select(b == 0, b, b ^ 0x20)", b"\x00a") == b"\x00A"
    # select only evaluates the chosen operand
    assert run("b = select(1, 7, 1 / 0)", b"\x00") == b"\x07"
    assert run("b = select(0, 1 % 0, 9)", b"\x00") == b"\x09"


def test_compound_assignments():
    assert run("b += 1; b -= 2; b *= 3; b /= 2; b %= 7; b <<= 2; b >>= 1; b &= 0xFE; b |= 1; b ^= 3", b"\x09") \
        == bytes([((((((((9 + 1 - 2) * 3) // 2) % 7) << 2) >> 1) & 0xFE | 1) ^ 3) & 0xFF])


def test_runtime_errors_report_positions():
    with pytest.raises(DSLRuntimeError) as info:
        run("b = b / (i - 1)", b"ab")
    assert "division by zero" in str(info.value) and info.value.position == 6
    with pytest.raises(DSLRuntimeError) as info:
        run("b %= 0", b"a")
    assert "modulo by zero" in str(info.value)
    with pytest.raises(DSLRuntimeError) as info:
        run("b = data[i + 1]", b"ab")
    assert "data[2] is out of range for 2 byte(s)" in str(info.value)
    with pytest.raises(DSLRuntimeError) as info:
        run("b = key[i]", b"a")
    assert "key is empty" in str(info.value)
    with pytest.raises(DSLRuntimeError):
        run("x = 1 / 0; for each byte b: b = x", b"")


# ---------------------------------------------------------------------------
# static checks
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("source,fragment", [
    ("", "no statements"),
    ("# only a comment", "no statements"),
    ("for each byte b:", "no statements follow"),
    ("for each byte b: b = 1; for each byte c: c = 1", "only one"),
    ("for each word b: b = 1", "expected 'byte'"),
    ("for byte b: b = 1", "expected 'each'"),
    ("for each byte 5: b = 1", "byte variable name"),
    ("for each byte i: i = 1", "reserved"),
    ("for each byte b b = 1", "expected ':'"),
    ("b = x", "read before it is assigned"),
    ("x += 1; for each byte b: b = x", "read before it is assigned"),
    ("b = y; y = 1", "read before it is assigned"),
    ("i = 1", "read-only"),
    ("n = 1", "read-only"),
    ("prev_in = 1", "read-only"),
    ("key = 1", "must be indexed"),
    ("b = data", "must be indexed"),
    ("min = 1", "is a function"),
    ("b = max", "is a function"),
    ("each = 1", "keyword"),
    ("b = foo(1)", "unknown function"),
    ("b = i(1)", "is not a function"),
    ("b = rol8(1)", "takes 2 arguments"),
    ("b = select(1, 2)", "takes 3 arguments"),
    ("b = min(1, 2, 3, 4)", "at most 3 arguments"),
    ("b = b[0]", "cannot be indexed"),
    ("b = 1; for each byte b: b = 2", "can only be assigned after"),
    ("x = b; for each byte b: b = x", "only available after"),
    ("x = i; for each byte b: b = x", "only available after"),
    ("b = 1 2", "expected ';' or a new line"),
    ("b == 1", "assignment operator"),
    ("5 = b", "expected an assignment"),
    ("b = ", "expected a value"),
    ("b = (1", "expected ')'"),
    ("b = key[1", "expected ']'"),
    ("b = min(1 2)", "expected ')'"),
    ("b = )", "expected a value"),
])
def test_static_errors(source, fragment):
    with pytest.raises(DSLError) as info:
        compile_program(source)
    assert fragment in str(info.value)


def test_structural_limits():
    deep = "b = " + "(" * (dsl.MAX_DEPTH + 1) + "1" + ")" * (dsl.MAX_DEPTH + 1)
    with pytest.raises(DSLError) as info:
        compile_program(deep)
    assert "nested" in str(info.value)
    assert run("b = " + "(" * (dsl.MAX_DEPTH - 2) + "1" + ")" * (dsl.MAX_DEPTH - 2), b"\x00") == b"\x01"
    with pytest.raises(DSLError):
        compile_program("b = " + "-" * (dsl.MAX_DEPTH + 1) + "1")
    long_chain = "b = " + " + ".join(["1"] * 1000)
    assert run(long_chain, b"\x00") == bytes([1000 & 0xFF])
    with pytest.raises(DSLError) as info:
        compile_program("; ".join(f"v{i} = {i}" for i in range(dsl.MAX_STATEMENTS + 1)))
    assert "statements" in str(info.value)
    with pytest.raises(DSLError) as info:
        compile_program("; ".join(f"v{i} = {i}" for i in range(dsl.MAX_VARIABLES + 1)))
    assert "variables" in str(info.value)


def test_step_limit_is_enforced_before_running():
    program = compile_program("for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF")
    assert program.body_cost == 11 and program.init_cost == 0
    assert program.cost(10) == 110
    assert program.run(bytes(10), step_limit=110) == run("b = (b ^ 0x55) - i", bytes(10))
    with pytest.raises(DSLRuntimeError) as info:
        program.run(bytes(10), step_limit=109)
    assert "more than the limit of 109" in str(info.value)
    assert compile_program("x = 1; for each byte b: b = x").cost(0) == 2
    with pytest.raises(DSLRuntimeError):
        compile_program("x = 1; for each byte b: b = x").run(b"", step_limit=1)


def test_run_argument_validation(monkeypatch):
    program = compile_program("b = b")
    for bad in ("text", 5, None):
        with pytest.raises(DSLRuntimeError):
            program.run(bad)  # type: ignore[arg-type]
        with pytest.raises(DSLRuntimeError):
            program.run(b"a", bad)  # type: ignore[arg-type]
    for bad_limit in (-1, True, 1.5):
        with pytest.raises(DSLRuntimeError):
            program.run(b"a", step_limit=bad_limit)  # type: ignore[arg-type]
    with pytest.raises(DSLRuntimeError):
        program.run(b"a", bytes(dsl.MAX_KEY_BYTES + 1))
    assert program.run(bytearray(b"ab"), memoryview(b"k")) == b"ab"
    monkeypatch.setattr(dsl, "MAX_DATA_BYTES", 4)
    with pytest.raises(DSLRuntimeError) as info:
        program.run(bytes(5))
    assert "larger than 4 bytes" in str(info.value)


def test_errors_are_parse_errors_and_deterministic():
    assert issubclass(DSLError, ParseError) and issubclass(DSLRuntimeError, DSLError)
    program = compile_program("s = 3; for each byte b: b = b * s + i; s = rol8(s, 1)")
    data = bytes(range(100))
    assert program.run(data) == program.run(data)


# ---------------------------------------------------------------------------
# syntax tree and canonical source
# ---------------------------------------------------------------------------

def test_parse_tree_shape():
    ast = parse("x = 1; for each byte v: v = -(v + 2) * key[i] | select(1, 2, 3)")
    assert ast == ProgramAST("v", (Assign("x", "=", Num(1)),), (
        Assign("v", "=", Chain(
            Chain(Unary("-", Chain(Var("v"), (("+", Num(2), 0),))), (("*", Index("key", Var("i")), 0),)),
            (("|", Call("select", (Num(1), Num(2), Num(3))), 0),),
        )),
    ))
    assert hash(ast.body[0].expr) == hash(parse(unparse(ast)).body[0].expr)
    assert Chain(Num(1), ()) != Num(1)


@pytest.mark.parametrize("source", [
    "for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF",
    "s = 7; for each byte x: x ^= s; s = (s * 13 + 7) & 0xFF",
    "b = -(1 + 2) * ~b",
    "b = 1 - (2 - 3)",
    "b = (1 | 2) & 3",
    "b = !(b == 0) + --b",
    "b = select(b < 0x20, b, rol8(b, 3)) ^ key[i % klen] ^ data[n - 1 - i]",
])
def test_unparse_round_trip(source):
    ast = parse(source)
    canonical = unparse(ast)
    assert parse(canonical) == ast
    assert unparse(parse(canonical)) == canonical
    data = bytes(range(1, 40))
    key = b"\x01\x02\x03"
    assert run(canonical, data, key) == run(source, data, key)
    assert compile_program(source).canonical_source == canonical


# ---------------------------------------------------------------------------
# fuzzing
# ---------------------------------------------------------------------------

_BIN_OPS = ["+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "==", "!=", "<", "<=", ">", ">="]
_FUNCS = {"rol8": 2, "ror8": 2, "rol16": 2, "ror16": 2, "rol32": 2, "ror32": 2, "rol64": 2, "ror64": 2,
          "min": 2, "max": 2, "select": 3}


def _literal(rng: random.Random) -> str:
    value = rng.choice([0, 1, 2, 7, 8, 63, 64, 255, 256, 0xFFFF, M64, rng.randrange(1 << 64)])
    style = rng.randrange(4)
    if style == 0:
        return str(value)
    if style == 1:
        return hex(value)
    if style == 2:
        return "0b" + bin(value)[2:]
    return "0o" + oct(value)[2:]


def _gen_expr(rng: random.Random, depth: int, names) -> str:
    if depth <= 0 or rng.random() < 0.25:
        pick = rng.randrange(5)
        if pick == 0:
            return _literal(rng)
        if pick == 1:
            return "'" + rng.choice("AZaz09 ~!") + "'"
        if pick == 2:
            return f"key[{_gen_expr(rng, depth - 1, names)}]"
        if pick == 3:
            options = ["i", "0", "n - 1", "n - 1 - i"] if "i" in names else ["0", "n - 1"]
            return f"data[{rng.choice(options)}]"
        return rng.choice(names)
    kind = rng.randrange(4)
    if kind == 0:
        parts = [_gen_expr(rng, depth - 1, names)]
        for _ in range(rng.randint(1, 3)):
            parts.append(rng.choice(_BIN_OPS))
            parts.append(_gen_expr(rng, depth - 1, names))
        return " ".join(parts)
    if kind == 1:
        return rng.choice(["-", "~", "!", "+"]) + "(" + _gen_expr(rng, depth - 1, names) + ")"
    if kind == 2:
        name = rng.choice(sorted(_FUNCS))
        return f"{name}(" + ", ".join(_gen_expr(rng, depth - 1, names) for _ in range(_FUNCS[name])) + ")"
    return "(" + _gen_expr(rng, depth - 1, names) + ")"


def _gen_program(rng: random.Random) -> str:
    init_names = ["n", "klen"]
    init = []
    for index in range(rng.randint(0, 2)):
        init.append(f"v{index} = {_gen_expr(rng, 2, init_names)}")
        init_names.append(f"v{index}")
    names = init_names + ["b", "i", "prev_in", "prev_out"]
    body = []
    for _ in range(rng.randint(1, 3)):
        target = rng.choice(["b"] + [name for name in names if name.startswith("v")])
        op = rng.choice(["=", "+=", "^=", "-=", "*=", "|=", "&=", "<<=", ">>=", "/=", "%="])
        body.append(f"{target} {op} {_gen_expr(rng, 3, names)}")
    head = "; ".join(init) + "; " if init else ""
    return head + "for each byte b: " + "; ".join(body)


def _reference(ast: ProgramAST, data: bytes, key: bytes) -> bytes:
    """Independent tree-walking evaluator used as the oracle for the compiled closures."""
    env = {"n": len(data), "klen": len(key)}

    def binary(op, a, b):
        if op == "+":
            return (a + b) & M64
        if op == "-":
            return (a - b) & M64
        if op == "*":
            return (a * b) & M64
        if op in ("/", "%"):
            if b == 0:
                raise DSLRuntimeError("zero")
            return a // b if op == "/" else a % b
        if op == "<<":
            return (a << b) & M64 if b < 64 else 0
        if op == ">>":
            return a >> b if b < 64 else 0
        return {"&": a & b, "|": a | b, "^": a ^ b, "==": int(a == b), "!=": int(a != b), "<": int(a < b),
                "<=": int(a <= b), ">": int(a > b), ">=": int(a >= b)}[op]

    def rotate(name, value, count):
        bits = int(name[3:])
        mask = (1 << bits) - 1
        value &= mask
        count %= bits
        if name.startswith("ror"):
            count = (bits - count) % bits
        return ((value << count) | (value >> (bits - count))) & mask

    def ev(node):
        if isinstance(node, Num):
            return node.value
        if isinstance(node, Var):
            return env[node.name]
        if isinstance(node, Index):
            position = ev(node.index)
            if node.name == "key":
                if not key:
                    raise DSLRuntimeError("empty")
                return key[position % len(key)]
            if position >= len(data):
                raise DSLRuntimeError("range")
            return data[position]
        if isinstance(node, Unary):
            value = ev(node.operand)
            return {"-": (-value) & M64, "~": value ^ M64, "!": int(value == 0), "+": value}[node.op]
        if isinstance(node, Call):
            if node.name == "select":
                return ev(node.args[1]) if ev(node.args[0]) else ev(node.args[2])
            a, b = ev(node.args[0]), ev(node.args[1])
            if node.name in ("min", "max"):
                return min(a, b) if node.name == "min" else max(a, b)
            return rotate(node.name, a, b)
        value = ev(node.first)
        for op, operand, _ in node.items:
            value = binary(op, value, ev(operand))
        return value

    def execute(statement):
        value = ev(statement.expr)
        if statement.op != "=":
            value = binary(statement.op[:-1], env[statement.target], value)
        env[statement.target] = value

    for statement in ast.init:
        execute(statement)
    out = bytearray()
    env["prev_in"] = env["prev_out"] = 0
    for index, value in enumerate(data):
        env["i"] = index
        env[ast.byte_var] = value
        for statement in ast.body:
            execute(statement)
        result = env[ast.byte_var] & 0xFF
        out.append(result)
        env["prev_in"] = value
        env["prev_out"] = result
    return bytes(out)


def test_fuzz_random_valid_programs_match_the_reference_evaluator():
    rng = random.Random(42)
    compiled_ok = 0
    for _ in range(FUZZ):
        source = _gen_program(rng)
        program = compile_program(source)
        compiled_ok += 1
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 12)))
        key = bytes(rng.randrange(256) for _ in range(rng.randint(0, 3)))
        try:
            expected = _reference(program.ast, data, key)
        except DSLRuntimeError:
            with pytest.raises(DSLRuntimeError):
                program.run(data, key)
            continue
        assert program.run(data, key) == expected, source
        assert parse(unparse(program.ast)) == program.ast
    assert compiled_ok == FUZZ


def test_fuzz_mutated_programs_only_raise_dsl_errors():
    rng = random.Random(42)
    pieces = list("bix0123456789abcdefxo;:\n()[],=+-*/%<>&|^~!' \t#\\\"$") + [
        "for", "each", "byte", "key", "data", "select", "rol8", "prev_in", "n", "0x", "'\\x", "<<=", "☃",
    ]
    for _ in range(FUZZ):
        source = list(_gen_program(rng))
        for _ in range(rng.randint(1, 5)):
            position = rng.randrange(len(source) + 1)
            action = rng.randrange(3)
            if action == 0 and source:
                del source[min(position, len(source) - 1)]
            elif action == 1:
                source.insert(position, rng.choice(pieces))
            elif source:
                source[min(position, len(source) - 1)] = rng.choice(pieces)
        text = "".join(source)
        try:
            program = compile_program(text)
        except DSLError:
            continue
        try:
            out = program.run(bytes(rng.randrange(256) for _ in range(8)), b"\x01")
        except DSLRuntimeError:
            continue
        assert len(out) == 8


def test_fuzz_random_token_soup_only_raises_dsl_errors():
    rng = random.Random(42)
    vocabulary = ["b", "x", "i", "n", "1", "0x10", "'a'", "=", "+=", "+", "-", "(", ")", "[", "]", ",", ";", "\n",
                  ":", "for", "each", "byte", "key", "data", "min", "select", "rol8", "^", "<<", "!", "~", "#"]
    for _ in range(FUZZ):
        text = " ".join(rng.choice(vocabulary) for _ in range(rng.randint(0, 25)))
        try:
            compile_program(text).run(b"\x00\x01", b"\x02")
        except DSLError:
            pass


def test_fuzz_random_characters_only_raise_dsl_errors():
    rng = random.Random(42)
    for _ in range(FUZZ):
        text = "".join(chr(rng.choice([rng.randrange(0x20, 0x7F), rng.randrange(0x110000)]))
                       for _ in range(rng.randint(0, 30)))
        try:
            compile_program(text)
        except DSLError:
            pass
