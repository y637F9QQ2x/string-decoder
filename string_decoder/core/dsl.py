"""A small, safe per-byte transform language.

Example::

    for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF

Statements before the ``for each byte NAME:`` header run once (initialisation);
statements after it run for every input byte, and the final value of the byte
variable (``b`` unless the header names another) masked to 8 bits becomes the
output byte.  Without a header the whole program is the per-byte body.
Statements are separated by ``;`` or new lines; ``#`` starts a comment.

Statements are:

* assignments ``x = expr`` and compound forms (``+= -= *= /= %= &= |= ^=
  <<= >>=``), also to ``mem[expr]``, a writable array of 65536 64-bit
  values (all 0 at the start, kept from byte to byte);
* ``if expr { ... } else { ... }`` (``else`` is optional, ``else if`` works);
* ``repeat COUNT { ... }`` and ``repeat COUNT as k { ... }`` with a constant
  ``COUNT`` (0..65536); ``k`` counts 0, 1, ... (enough for an RC4-style key
  schedule in the initialisation);
* ``emit(expr)``, which appends one more output byte, and ``skip``, which
  suppresses the automatic output of the current byte (both only after the
  header).  With them one input byte can give no, one or several output
  bytes, so pair or nibble encodings can be decoded.

Expressions use C operator precedence::

    unary - ~ ! +   >   * / %   >   + -   >   << >>   >   < <= > >=   >   == !=   >   &   >   ^   >   |

Operands are integer literals (decimal, ``0x``, ``0o``, ``0b``), character
literals (``'A'``, ``'\\n'``, ``'\\x41'``), names, ``key[expr]`` (the key bytes,
indexed modulo the key length), ``data[expr]`` (the input bytes), ``mem[expr]``
and calls of ``rol8 ror8 rol16 ror16 rol32 ror32 rol64 ror64 min max select``,
the arithmetic shifts ``sar8 sar16 sar32 sar64`` (``sarN(x, n)`` shifts the
``N``-bit signed value right and keeps ``N`` bits), the sign extensions
``sext8 sext16 sext32`` (to 64 bits) and the signed comparisons ``slt sle sgt
sge`` (on 64-bit values).  ``select(c, a, b)`` evaluates only the chosen
operand.

Built-in read-only names: ``i`` (byte index), ``n`` (input length),
``prev_in`` / ``prev_out`` (previous input byte / last output byte, 0 at the start) and
``klen`` (key length).  Any other name is a user variable; it must be assigned
before it is read and keeps its value from one byte to the next.

All arithmetic is on unsigned 64-bit integers (results wrap modulo 2**64,
shifts by 64 or more give 0, comparisons give 0 or 1).  Division or modulo by
zero and out-of-range ``data[]`` or ``mem[]`` indexes raise
:class:`DSLRuntimeError`.

Safety: the source is tokenised, parsed and compiled into closures; nothing
is passed to ``eval``/``exec``.  Source size, token count, nesting depth,
statement and variable counts are capped, and because ``repeat`` counts are
constants (and ``if`` costs its more expensive branch) the cost of a run is
known before it starts: a program whose ``init_cost + len(data) * body_cost``
exceeds the step limit is rejected without running.  The output is limited
to :data:`MAX_OUTPUT_BYTES`.
"""

from __future__ import annotations

import operator
import string
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .errors import DecodeCancelled, DSLError, DSLRuntimeError

__all__ = (
    "MAX_SOURCE_CHARS",
    "MAX_TOKENS",
    "MAX_DEPTH",
    "MAX_STATEMENTS",
    "MAX_VARIABLES",
    "MAX_KEY_BYTES",
    "MAX_DATA_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_REPEAT",
    "MEM_SIZE",
    "DEFAULT_STEP_LIMIT",
    "FUNCTIONS",
    "READ_ONLY_NAMES",
    "Token",
    "Num",
    "Var",
    "Index",
    "Call",
    "Unary",
    "Chain",
    "Assign",
    "MemAssign",
    "Emit",
    "Skip",
    "Repeat",
    "If",
    "ProgramAST",
    "Program",
    "tokenize",
    "parse",
    "unparse",
    "compile_program",
    "run_program",
)

MAX_SOURCE_CHARS = 16384
MAX_TOKENS = 4096
MAX_DEPTH = 48
MAX_STATEMENTS = 256
MAX_VARIABLES = 64
MAX_NAME_CHARS = 64
MAX_ARGS = 3
MAX_KEY_BYTES = 1 << 16
MAX_DATA_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_REPEAT = 65536
MEM_SIZE = 65536
DEFAULT_STEP_LIMIT = 20_000_000
_POLL_EVERY = 16384  # input bytes between two cancellation polls
MASK64 = (1 << 64) - 1

KEYWORDS = frozenset({"for", "each", "byte", "if", "else", "repeat", "as", "emit", "skip"})
READ_ONLY_NAMES = ("i", "n", "prev_in", "prev_out", "klen")
ARRAYS = frozenset({"key", "data", "mem"})
FUNCTIONS = MappingProxyType({
    "rol8": 2, "ror8": 2, "rol16": 2, "ror16": 2, "rol32": 2, "ror32": 2, "rol64": 2, "ror64": 2,
    "min": 2, "max": 2, "select": 3, "sar8": 2, "sar16": 2, "sar32": 2, "sar64": 2,
    "sext8": 1, "sext16": 1, "sext32": 1, "slt": 2, "sle": 2, "sgt": 2, "sge": 2,
})
FUNCTION_NAMES = frozenset(FUNCTIONS)
RESERVED = KEYWORDS | frozenset(READ_ONLY_NAMES) | ARRAYS | FUNCTION_NAMES

_NAME_START = frozenset(string.ascii_letters + "_")
_NAME_CHARS = frozenset(string.ascii_letters + string.digits + "_")
_SPACE = frozenset(" \t\r\f\v")
_OPERATORS = (
    "<<=", ">>=", "<<", ">>", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "<", ">", "=", "(", ")", "[", "]", ",", ":", "{", "}",
)
_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="})
_BINARY_PRECEDENCE = MappingProxyType({
    "|": 1, "^": 2, "&": 3, "==": 4, "!=": 4, "<": 5, "<=": 5, ">": 5, ">=": 5,
    "<<": 6, ">>": 6, "+": 7, "-": 7, "*": 8, "/": 8, "%": 8,
})
_UNARY_OPS = frozenset({"-", "~", "!", "+"})
_CHAR_ESCAPES = MappingProxyType({"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39, '"': 34})
_DIGITS = MappingProxyType({
    16: frozenset("0123456789abcdefABCDEF"),
    10: frozenset("0123456789"),
    8: frozenset("01234567"),
    2: frozenset("01"),
})

# environment slots
_B, _I, _N, _PREV_IN, _PREV_OUT, _KLEN, _DATA, _KEY, _OUT, _SKIPPED, _MEM = range(11)
_FIRST_USER_SLOT = 11
_NAME_SLOTS = MappingProxyType({"i": _I, "n": _N, "prev_in": _PREV_IN, "prev_out": _PREV_OUT, "klen": _KLEN})
_LOOP_ONLY = frozenset({"i", "prev_in", "prev_out"})


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Token:
    kind: str  # "num", "name", "op", "sep", "eof"
    text: str
    pos: int
    value: int = 0


def _describe(token: Token) -> str:
    if token.kind == "eof":
        return "the end of the program"
    if token.kind == "sep":
        return "a new line" if token.text == "\n" else "';'"
    return repr(token.text)


def _number(source: str, pos: int) -> Tuple[Token, int]:
    start = pos
    base = 10
    prefix = source[pos:pos + 2].lower()
    if prefix in ("0x", "0o", "0b"):
        base = {"0x": 16, "0o": 8, "0b": 2}[prefix]
        pos += 2
    end = pos
    while end < len(source) and source[end] in _NAME_CHARS:
        end += 1
    digits = source[pos:end]
    text = source[start:end]
    if not digits or any(char not in _DIGITS[base] for char in digits):
        raise DSLError(f"invalid number literal {text!r}", start)
    if base == 10 and len(digits) > 1 and digits[0] == "0":
        raise DSLError(f"decimal literal {text!r} has a leading zero (write octal as 0o...)", start)
    if len(digits) > 64:
        raise DSLError("number literal is too long", start)
    value = int(digits, base)
    if value > MASK64:
        raise DSLError(f"number literal {text!r} does not fit in 64 bits", start)
    return Token("num", text, start, value), end


def _char(source: str, pos: int) -> Tuple[Token, int]:
    start = pos
    pos += 1
    if pos >= len(source):
        raise DSLError("unterminated character literal", start)
    char = source[pos]
    if char == "\\":
        pos += 1
        escape = source[pos:pos + 1]
        if escape in _CHAR_ESCAPES:
            value = _CHAR_ESCAPES[escape]
            pos += 1
        elif escape == "x":
            digits = source[pos + 1:pos + 3]
            if len(digits) != 2 or any(d not in _DIGITS[16] for d in digits):
                raise DSLError("\\x escape needs two hex digits", start)
            value = int(digits, 16)
            pos += 3
        else:
            raise DSLError(f"unknown escape {source[pos - 1:pos + 1]!r} in character literal", start)
    elif " " <= char <= "~" and char != "'":
        value = ord(char)
        pos += 1
    else:
        raise DSLError("character literal must hold one printable ASCII character", start)
    if source[pos:pos + 1] != "'":
        raise DSLError("unterminated character literal", start)
    return Token("num", source[start:pos + 1], start, value), pos + 1


def tokenize(source: str) -> List[Token]:
    """Split ``source`` into tokens (raises :class:`DSLError` on bad input)."""
    if not isinstance(source, str):
        raise DSLError(f"program must be a string, not {type(source).__name__}")
    if len(source) > MAX_SOURCE_CHARS:
        raise DSLError(f"program is longer than {MAX_SOURCE_CHARS} characters")
    tokens: List[Token] = []
    pos = 0
    length = len(source)
    while pos < length:
        char = source[pos]
        if char in _SPACE:
            pos += 1
            continue
        if char == "#":
            end = source.find("\n", pos)
            pos = length if end < 0 else end
            continue
        if char in ";\n":
            tokens.append(Token("sep", char, pos))
            pos += 1
        elif "0" <= char <= "9":
            token, pos = _number(source, pos)
            tokens.append(token)
        elif char == "'":
            token, pos = _char(source, pos)
            tokens.append(token)
        elif char in _NAME_START:
            end = pos
            while end < length and source[end] in _NAME_CHARS:
                end += 1
            if end - pos > MAX_NAME_CHARS:
                raise DSLError(f"name is longer than {MAX_NAME_CHARS} characters", pos)
            tokens.append(Token("name", source[pos:end], pos))
            pos = end
        else:
            for op in _OPERATORS:
                if source.startswith(op, pos):
                    tokens.append(Token("op", op, pos))
                    pos += len(op)
                    break
            else:
                shown = repr(char) if char.isprintable() else f"U+{ord(char):04X}"
                raise DSLError(f"unexpected character {shown}", pos)
        if len(tokens) > MAX_TOKENS:
            raise DSLError(f"program has more than {MAX_TOKENS} tokens", pos)
    tokens.append(Token("eof", "", length))
    return tokens


# ---------------------------------------------------------------------------
# syntax tree (positions are not part of node equality)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Num:
    value: int
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Var:
    name: str
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Index:
    name: str
    index: "Node"
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Call:
    name: str
    args: Tuple["Node", ...]
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Unary:
    op: str
    operand: "Node"
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Chain:
    """``first op1 x1 op2 x2 ...`` where every operator has the same precedence (left associative)."""

    first: "Node"
    items: Tuple[Tuple[str, "Node", int], ...]
    pos: int = field(default=-1, compare=False)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Chain):
            return NotImplemented
        return self.first == other.first and [(op, node) for op, node, _ in self.items] == [
            (op, node) for op, node, _ in other.items
        ]

    def __hash__(self) -> int:
        return hash((self.first, tuple((op, node) for op, node, _ in self.items)))


Node = Union[Num, Var, Index, Call, Unary, Chain]


@dataclass(frozen=True)
class Assign:
    target: str
    op: str
    expr: Node
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class MemAssign:
    """``mem[index] op expr``."""

    index: Node
    op: str
    expr: Node
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Emit:
    expr: Node
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Skip:
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class Repeat:
    count: int
    var: Optional[str]
    body: Tuple["Statement", ...]
    pos: int = field(default=-1, compare=False)


@dataclass(frozen=True)
class If:
    cond: Node
    then: Tuple["Statement", ...]
    orelse: Tuple["Statement", ...]
    pos: int = field(default=-1, compare=False)


Statement = Union[Assign, MemAssign, Emit, Skip, Repeat, If]


@dataclass(frozen=True)
class ProgramAST:
    byte_var: str
    init: Tuple[Statement, ...]
    body: Tuple[Statement, ...]


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

class _Parser:
    def __init__(self, tokens: List[Token]) -> None:
        self._tokens = tokens
        self._index = 0
        self._depth = 0
        self._statements = 0

    def _peek(self) -> Token:
        return self._tokens[self._index]

    def _next(self) -> Token:
        token = self._tokens[self._index]
        if token.kind != "eof":
            self._index += 1
        return token

    def _is_op(self, text: str) -> bool:
        token = self._peek()
        return token.kind == "op" and token.text == text

    def _expect_op(self, text: str) -> Token:
        token = self._next()
        if token.kind != "op" or token.text != text:
            raise DSLError(f"expected {text!r}, found {_describe(token)}", token.pos)
        return token

    def _expect_word(self, word: str) -> None:
        token = self._next()
        if token.kind != "name" or token.text != word:
            raise DSLError(f"expected '{word}' (the header is 'for each byte NAME:'), found {_describe(token)}", token.pos)

    def _skip_separators(self) -> None:
        while self._peek().kind == "sep":
            self._next()

    def _enter(self, pos: int) -> None:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise DSLError(f"expression is nested more than {MAX_DEPTH} levels deep", pos)

    def _leave(self) -> None:
        self._depth -= 1

    def parse_program(self) -> ProgramAST:
        before: List[Statement] = []
        after: List[Statement] = []
        current = before
        byte_var = "b"
        header: Optional[Token] = None
        self._skip_separators()
        while self._peek().kind != "eof":
            token = self._peek()
            if token.kind == "name" and token.text == "for":
                if header is not None:
                    raise DSLError("only one 'for each byte' header is allowed", token.pos)
                header = token
                byte_var = self._parse_header()
                current = after
                self._skip_separators()
                continue
            current.append(self._parse_statement())
            self._after_statement(current[-1], "eof")
        if header is None:
            before, after = [], before
        if not after:
            if header is None:
                raise DSLError("program has no statements")
            raise DSLError("no statements follow the 'for each byte' header", header.pos)
        return ProgramAST(byte_var, tuple(before), tuple(after))

    def _after_statement(self, statement: "Statement", closing: str) -> None:
        following = self._peek()
        if following.kind == "sep":
            self._skip_separators()
        elif following.kind == "eof":
            return  # the end of the program (an unclosed block is reported by the block parser)
        elif following.kind == "op" and following.text == "}" and closing == "}":
            return
        elif not isinstance(statement, (Repeat, If)):
            raise DSLError(f"expected ';' or a new line, found {_describe(following)}", following.pos)

    def _count(self, pos: int) -> None:
        self._statements += 1
        if self._statements > MAX_STATEMENTS:
            raise DSLError(f"program has more than {MAX_STATEMENTS} statements", pos)

    def _parse_header(self) -> str:
        self._expect_word("for")
        self._expect_word("each")
        self._expect_word("byte")
        token = self._next()
        if token.kind != "name":
            raise DSLError(f"expected the byte variable name, found {_describe(token)}", token.pos)
        if token.text in RESERVED:
            raise DSLError(f"'{token.text}' is reserved and cannot name the byte variable", token.pos)
        self._expect_op(":")
        return token.text

    def _parse_block(self, opener: Token) -> Tuple["Statement", ...]:
        self._expect_op("{")
        self._enter(opener.pos)
        items: List[Statement] = []
        self._skip_separators()
        while not self._is_op("}"):
            if self._peek().kind == "eof":
                raise DSLError(f"'{{' at offset {opener.pos} is not closed", self._peek().pos)
            items.append(self._parse_statement())
            self._after_statement(items[-1], "}")
        self._next()
        self._leave()
        return tuple(items)

    def _parse_statement(self) -> "Statement":
        token = self._next()
        if token.kind != "name":
            raise DSLError(f"expected an assignment such as 'b = b ^ 0x55', found {_describe(token)}", token.pos)
        self._count(token.pos)
        if token.text == "if":
            cond = self.parse_expression()
            then = self._parse_block(token)
            orelse: Tuple[Statement, ...] = ()
            if self._peek().kind == "name" and self._peek().text == "else":
                other = self._next()
                if self._peek().kind == "name" and self._peek().text == "if":
                    self._enter(other.pos)
                    orelse = (self._parse_statement(),)
                    self._leave()
                else:
                    orelse = self._parse_block(other)
            return If(cond, then, orelse, token.pos)
        if token.text == "repeat":
            count = self._next()
            if count.kind != "num" or count.value > MAX_REPEAT:
                raise DSLError(f"repeat needs a constant count from 0 to {MAX_REPEAT}, found {_describe(count)}",
                               count.pos)
            var: Optional[str] = None
            if self._peek().kind == "name" and self._peek().text == "as":
                self._next()
                name = self._next()
                if name.kind != "name":
                    raise DSLError(f"expected a counter name after 'as', found {_describe(name)}", name.pos)
                var = name.text
            return Repeat(count.value, var, self._parse_block(token), token.pos)
        if token.text == "emit":
            self._expect_op("(")
            expr = self.parse_expression()
            self._expect_op(")")
            return Emit(expr, token.pos)
        if token.text == "skip":
            return Skip(token.pos)
        if token.text == "mem" and self._is_op("["):
            self._next()
            index = self.parse_expression()
            self._expect_op("]")
            op = self._next()
            if op.kind != "op" or op.text not in _ASSIGN_OPS:
                raise DSLError(f"expected an assignment operator after 'mem[...]', found {_describe(op)}", op.pos)
            return MemAssign(index, op.text, self.parse_expression(), token.pos)
        op = self._next()
        if op.kind != "op" or op.text not in _ASSIGN_OPS:
            raise DSLError(f"expected an assignment operator after '{token.text}', found {_describe(op)}", op.pos)
        expr = self.parse_expression()
        return Assign(token.text, op.text, expr, token.pos)

    def parse_expression(self, min_prec: int = 1) -> Node:
        self._enter(self._peek().pos)
        left = self._parse_unary()
        while True:
            token = self._peek()
            prec = _BINARY_PRECEDENCE.get(token.text) if token.kind == "op" else None
            if prec is None or prec < min_prec:
                break
            items: List[Tuple[str, Node, int]] = []
            while True:
                token = self._peek()
                if token.kind != "op" or _BINARY_PRECEDENCE.get(token.text) != prec:
                    break
                self._next()
                items.append((token.text, self.parse_expression(prec + 1), token.pos))
            left = Chain(left, tuple(items), _pos(left))
        self._leave()
        return left

    def _parse_unary(self) -> Node:
        token = self._peek()
        if token.kind == "op" and token.text in _UNARY_OPS:
            self._next()
            self._enter(token.pos)
            operand = self._parse_unary()
            self._leave()
            return Unary(token.text, operand, token.pos)
        return self._parse_primary()

    def _parse_primary(self) -> Node:
        token = self._next()
        if token.kind == "num":
            return Num(token.value, token.pos)
        if token.kind == "op" and token.text == "(":
            expr = self.parse_expression()
            self._expect_op(")")
            return expr
        if token.kind == "name":
            if self._is_op("("):
                self._next()
                args: List[Node] = []
                if not self._is_op(")"):
                    while True:
                        args.append(self.parse_expression())
                        if len(args) > MAX_ARGS:
                            raise DSLError(f"a call takes at most {MAX_ARGS} arguments", token.pos)
                        if not self._is_op(","):
                            break
                        self._next()
                self._expect_op(")")
                return Call(token.text, tuple(args), token.pos)
            if self._is_op("["):
                self._next()
                index = self.parse_expression()
                self._expect_op("]")
                return Index(token.text, index, token.pos)
            return Var(token.text, token.pos)
        raise DSLError(f"expected a value, found {_describe(token)}", token.pos)


def _pos(node: Node) -> int:
    return node.pos


def parse(source: str) -> ProgramAST:
    """Parse ``source`` into a syntax tree (no semantic checks)."""
    return _Parser(tokenize(source)).parse_program()


# ---------------------------------------------------------------------------
# canonical source
# ---------------------------------------------------------------------------

def _expr_text(node: Node) -> str:
    if isinstance(node, Num):
        return str(node.value)
    if isinstance(node, Var):
        return node.name
    if isinstance(node, Index):
        return f"{node.name}[{_expr_text(node.index)}]"
    if isinstance(node, Call):
        return f"{node.name}({', '.join(_expr_text(arg) for arg in node.args)})"
    if isinstance(node, Unary):
        operand = node.operand
        inner = f"({_expr_text(operand)})" if isinstance(operand, Chain) else _expr_text(operand)
        return f"{node.op}{inner}"
    parts = [_operand_text(node.first)]
    for op, operand, _ in node.items:
        parts.append(op)
        parts.append(_operand_text(operand))
    return " ".join(parts)


def _operand_text(node: Node) -> str:
    return f"({_expr_text(node)})" if isinstance(node, Chain) else _expr_text(node)


def _statement_text(item: "Statement") -> str:
    if isinstance(item, Assign):
        return f"{item.target} {item.op} {_expr_text(item.expr)}"
    if isinstance(item, MemAssign):
        return f"mem[{_expr_text(item.index)}] {item.op} {_expr_text(item.expr)}"
    if isinstance(item, Emit):
        return f"emit({_expr_text(item.expr)})"
    if isinstance(item, Skip):
        return "skip"
    if isinstance(item, Repeat):
        counter = f" as {item.var}" if item.var else ""
        return f"repeat {item.count}{counter} {_block_text(item.body)}"
    text = f"if {_expr_text(item.cond)} {_block_text(item.then)}"
    return text + (f" else {_block_text(item.orelse)}" if item.orelse else "")


def _block_text(items: Tuple["Statement", ...]) -> str:
    return "{ " + "; ".join(_statement_text(item) for item in items) + " }" if items else "{ }"


def unparse(ast: ProgramAST) -> str:
    """Canonical source for ``ast``; ``parse(unparse(ast)) == ast``."""
    prefix = "".join(_statement_text(item) + "; " for item in ast.init)
    return f"{prefix}for each byte {ast.byte_var}: " + "; ".join(_statement_text(item) for item in ast.body)


# ---------------------------------------------------------------------------
# compiler
# ---------------------------------------------------------------------------

Env = List[object]
Evaluator = Callable[[Env], int]
Executor = Callable[[Env], None]


def _checked_div(pos: int) -> Callable[[int, int], int]:
    def divide(a: int, b: int) -> int:
        if b == 0:
            raise DSLRuntimeError("division by zero", pos)
        return a // b
    return divide


def _checked_mod(pos: int) -> Callable[[int, int], int]:
    def modulo(a: int, b: int) -> int:
        if b == 0:
            raise DSLRuntimeError("modulo by zero", pos)
        return a % b
    return modulo


def _shl(a: int, b: int) -> int:
    return (a << b) & MASK64 if b < 64 else 0


def _shr(a: int, b: int) -> int:
    return a >> b if b < 64 else 0


_SIMPLE_BINARY: Mapping[str, Callable[[int, int], int]] = MappingProxyType({
    "+": lambda a, b: (a + b) & MASK64,
    "-": lambda a, b: (a - b) & MASK64,
    "*": lambda a, b: (a * b) & MASK64,
    "<<": _shl,
    ">>": _shr,
    "&": operator.and_,
    "|": operator.or_,
    "^": operator.xor,
    "==": lambda a, b: 1 if a == b else 0,
    "!=": lambda a, b: 1 if a != b else 0,
    "<": lambda a, b: 1 if a < b else 0,
    "<=": lambda a, b: 1 if a <= b else 0,
    ">": lambda a, b: 1 if a > b else 0,
    ">=": lambda a, b: 1 if a >= b else 0,
})


def _binary(op: str, pos: int) -> Callable[[int, int], int]:
    if op == "/":
        return _checked_div(pos)
    if op == "%":
        return _checked_mod(pos)
    return _SIMPLE_BINARY[op]


def _rotate(bits: int, left: bool) -> Callable[[int, int], int]:
    mask = (1 << bits) - 1

    def rotate(value: int, count: int) -> int:
        value &= mask
        count %= bits
        if not left:
            count = (bits - count) % bits
        return ((value << count) | (value >> (bits - count))) & mask
    return rotate


_ROTATIONS = MappingProxyType(
    {f"{name}{bits}": _rotate(bits, name == "rol") for name in ("rol", "ror") for bits in (8, 16, 32, 64)}
)


def _signed(value: int, bits: int = 64) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _sar(bits: int) -> Callable[[int, int], int]:
    mask = (1 << bits) - 1

    def shift(value: int, count: int) -> int:
        return (_signed(value, bits) >> min(count, bits)) & mask
    return shift


def _sext(bits: int) -> Callable[[int], int]:
    def extend(value: int) -> int:
        return _signed(value, bits) & MASK64
    return extend


_BINARY_FUNCTIONS: Mapping[str, Callable[[int, int], int]] = MappingProxyType({
    **_ROTATIONS,
    **{f"sar{bits}": _sar(bits) for bits in (8, 16, 32, 64)},
    "min": min,
    "max": max,
    "slt": lambda a, b: 1 if _signed(a) < _signed(b) else 0,
    "sle": lambda a, b: 1 if _signed(a) <= _signed(b) else 0,
    "sgt": lambda a, b: 1 if _signed(a) > _signed(b) else 0,
    "sge": lambda a, b: 1 if _signed(a) >= _signed(b) else 0,
})
_UNARY_FUNCTIONS: Mapping[str, Callable[[int], int]] = MappingProxyType(
    {f"sext{bits}": _sext(bits) for bits in (8, 16, 32)}
)


class _Compiler:
    def __init__(self, ast: ProgramAST) -> None:
        self._ast = ast
        self._slots: Dict[str, int] = {}
        self._defined: Set[str] = set()
        self._in_loop = False
        self.uses_mem = False
        self.explicit_output = False

    def compile(self) -> Tuple[Tuple[Executor, ...], int, Tuple[Executor, ...], int, int, Tuple[str, ...]]:
        init, init_cost = self._statements(self._ast.init)
        self._in_loop = True
        body, body_cost = self._statements(self._ast.body)
        names = tuple(sorted(self._slots, key=self._slots.__getitem__))
        return init, init_cost, body, body_cost + 1, _FIRST_USER_SLOT + len(self._slots), names

    def _statements(self, items: Sequence["Statement"]) -> Tuple[Tuple[Executor, ...], int]:
        compiled: List[Executor] = []
        total = 0
        for item in items:
            executor, cost = self._statement(item)
            compiled.append(executor)
            total += cost
        return tuple(compiled), total

    # -- names ------------------------------------------------------------

    def _check_name(self, name: str, pos: int) -> None:
        if name in KEYWORDS:
            raise DSLError(f"'{name}' is a keyword", pos)
        if name in FUNCTION_NAMES:
            raise DSLError(f"'{name}' is a function; call it as {name}(...)", pos)
        if name in ARRAYS:
            raise DSLError(f"'{name}' must be indexed, for example {name}[i]", pos)

    def _read_slot(self, name: str, pos: int) -> int:
        byte_var = self._ast.byte_var
        if name == byte_var or name in _LOOP_ONLY:
            if not self._in_loop:
                raise DSLError(f"'{name}' is only available after the 'for each byte' header", pos)
            return _B if name == byte_var else _NAME_SLOTS[name]
        if name in _NAME_SLOTS:
            return _NAME_SLOTS[name]
        self._check_name(name, pos)
        if name not in self._defined:
            raise DSLError(f"variable '{name}' is read before it is assigned", pos)
        return self._slots[name]

    def _write_slot(self, name: str, pos: int) -> int:
        if name == self._ast.byte_var:
            if not self._in_loop:
                raise DSLError(f"'{name}' can only be assigned after the 'for each byte' header", pos)
            return _B
        if name in _NAME_SLOTS:
            raise DSLError(f"'{name}' is read-only", pos)
        self._check_name(name, pos)
        if name not in self._slots:
            if len(self._slots) >= MAX_VARIABLES:
                raise DSLError(f"program uses more than {MAX_VARIABLES} variables", pos)
            self._slots[name] = _FIRST_USER_SLOT + len(self._slots)
        self._defined.add(name)
        return self._slots[name]

    # -- statements and expressions ---------------------------------------

    def _statement(self, item: "Statement") -> Tuple[Executor, int]:
        if isinstance(item, Assign):
            return self._assign(item)
        if isinstance(item, MemAssign):
            return self._mem_assign(item)
        if isinstance(item, (Emit, Skip)):
            return self._output(item)
        if isinstance(item, Repeat):
            return self._repeat(item)
        return self._if(item)

    def _output(self, item: Union[Emit, Skip]) -> Tuple[Executor, int]:
        what = "emit" if isinstance(item, Emit) else "skip"
        if not self._in_loop:
            raise DSLError(f"'{what}' is only allowed after the 'for each byte' header", item.pos)
        self.explicit_output = True
        if isinstance(item, Skip):
            def skip(env: Env) -> None:
                env[_SKIPPED] = 1
            return skip, 1
        evaluate, cost = self._expr(item.expr)
        pos = item.pos

        def emit(env: Env) -> None:
            out = env[_OUT]
            if len(out) >= MAX_OUTPUT_BYTES:  # type: ignore[arg-type]
                raise DSLRuntimeError(f"output is larger than {MAX_OUTPUT_BYTES} bytes", pos)
            out.append(evaluate(env) & 0xFF)  # type: ignore[union-attr]
        return emit, cost + 1

    def _repeat(self, item: Repeat) -> Tuple[Executor, int]:
        slot = -1
        if item.var is not None:
            if item.var == self._ast.byte_var:
                raise DSLError(f"'{item.var}' is the byte variable and cannot count a repeat loop", item.pos)
            slot = self._write_slot(item.var, item.pos)
        body, cost = self._statements(item.body)
        count = item.count

        def repeat(env: Env) -> None:
            for index in range(count):
                if slot >= 0:
                    env[slot] = index
                for execute in body:
                    execute(env)
        return repeat, count * (cost + 1) + 1

    def _if(self, item: If) -> Tuple[Executor, int]:
        condition, cost = self._expr(item.cond)
        then, then_cost = self._statements(item.then)
        orelse, else_cost = self._statements(item.orelse)

        def branch(env: Env) -> None:
            for execute in (then if condition(env) else orelse):
                execute(env)
        return branch, cost + 1 + max(then_cost, else_cost)

    def _mem_index(self, index: Evaluator, pos: int) -> Callable[[Env], int]:
        self.uses_mem = True

        def position(env: Env) -> int:
            value = index(env)
            if value >= MEM_SIZE:
                raise DSLRuntimeError(f"mem[{value}] is out of range (0..{MEM_SIZE - 1})", pos)
            return value
        return position

    def _mem_assign(self, item: MemAssign) -> Tuple[Executor, int]:
        index, index_cost = self._expr(item.index)
        evaluate, cost = self._expr(item.expr)
        where = self._mem_index(index, item.pos)
        if item.op == "=":
            def store(env: Env) -> None:
                env[_MEM][where(env)] = evaluate(env)  # type: ignore[index]
            return store, index_cost + cost + 1
        combine = _binary(item.op[:-1], item.pos)

        def update(env: Env) -> None:
            memory = env[_MEM]
            position = where(env)
            memory[position] = combine(memory[position], evaluate(env))  # type: ignore[index]
        return update, index_cost + cost + 2

    def _assign(self, item: Assign) -> Tuple[Executor, int]:
        evaluate, cost = self._expr(item.expr)
        if item.op == "=":
            slot = self._write_slot(item.target, item.pos)

            def assign(env: Env) -> None:
                env[slot] = evaluate(env)
            return assign, cost + 1
        self._read_slot(item.target, item.pos)
        slot = self._write_slot(item.target, item.pos)
        combine = _binary(item.op[:-1], item.pos)

        def update(env: Env) -> None:
            env[slot] = combine(env[slot], evaluate(env))  # type: ignore[arg-type]
        return update, cost + 2

    def _expr(self, node: Node) -> Tuple[Evaluator, int]:
        if isinstance(node, Num):
            value = node.value
            return (lambda env: value), 1
        if isinstance(node, Var):
            return operator.itemgetter(self._read_slot(node.name, node.pos)), 1  # type: ignore[return-value]
        if isinstance(node, Index):
            return self._index(node)
        if isinstance(node, Call):
            return self._call(node)
        if isinstance(node, Unary):
            return self._unary(node)
        return self._chain(node)

    def _index(self, node: Index) -> Tuple[Evaluator, int]:
        if node.name not in ARRAYS:
            raise DSLError(f"'{node.name}' cannot be indexed; only key[], data[] and mem[] can", node.pos)
        index, cost = self._expr(node.index)
        pos = node.pos
        if node.name == "mem":
            where = self._mem_index(index, pos)

            def mem_at(env: Env) -> int:
                return env[_MEM][where(env)]  # type: ignore[index]
            return mem_at, cost + 1
        if node.name == "key":
            def key_at(env: Env) -> int:
                key = env[_KEY]
                if not key:
                    raise DSLRuntimeError("key[] is used but the key is empty", pos)
                return key[index(env) % len(key)]  # type: ignore[index, arg-type]
            return key_at, cost + 1

        def data_at(env: Env) -> int:
            data = env[_DATA]
            position = index(env)
            if position >= len(data):  # type: ignore[arg-type]
                raise DSLRuntimeError(f"data[{position}] is out of range for {len(data)} byte(s)", pos)  # type: ignore[arg-type]
            return data[position]  # type: ignore[index]
        return data_at, cost + 1

    def _call(self, node: Call) -> Tuple[Evaluator, int]:
        if node.name not in FUNCTIONS:
            if node.name in RESERVED:
                raise DSLError(f"'{node.name}' is not a function", node.pos)
            raise DSLError(f"unknown function '{node.name}'", node.pos)
        arity = FUNCTIONS[node.name]
        if len(node.args) != arity:
            raise DSLError(f"{node.name}() takes {arity} arguments, got {len(node.args)}", node.pos)
        compiled = [self._expr(arg) for arg in node.args]
        cost = 1 + sum(item[1] for item in compiled)
        functions = [item[0] for item in compiled]
        if node.name == "select":
            condition, when_true, when_false = functions

            def select(env: Env) -> int:
                return when_true(env) if condition(env) else when_false(env)
            return select, cost
        if arity == 1:
            unary = _UNARY_FUNCTIONS[node.name]
            (operand,) = functions

            def call1(env: Env) -> int:
                return unary(operand(env))
            return call1, cost
        first, second = functions
        function = _BINARY_FUNCTIONS[node.name]

        def call2(env: Env) -> int:
            return function(first(env), second(env))
        return call2, cost

    def _unary(self, node: Unary) -> Tuple[Evaluator, int]:
        operand, cost = self._expr(node.operand)
        if node.op == "+":
            return operand, cost + 1
        if node.op == "-":
            def negate(env: Env) -> int:
                return (-operand(env)) & MASK64
            return negate, cost + 1
        if node.op == "~":
            def invert(env: Env) -> int:
                return operand(env) ^ MASK64
            return invert, cost + 1

        def logical_not(env: Env) -> int:
            return 0 if operand(env) else 1
        return logical_not, cost + 1

    def _chain(self, node: Chain) -> Tuple[Evaluator, int]:
        first, cost = self._expr(node.first)
        steps: List[Tuple[Callable[[int, int], int], Evaluator]] = []
        for op, operand, pos in node.items:
            evaluate, operand_cost = self._expr(operand)
            steps.append((_binary(op, pos), evaluate))
            cost += operand_cost + 1
        if len(steps) == 1:
            combine, second = steps[0]

            def pair(env: Env) -> int:
                return combine(first(env), second(env))
            return pair, cost
        sequence = tuple(steps)

        def chain(env: Env) -> int:
            value = first(env)
            for combine_step, evaluate_step in sequence:
                value = combine_step(value, evaluate_step(env))
            return value
        return chain, cost


# ---------------------------------------------------------------------------
# programs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Program:
    """A compiled DSL program; :meth:`run` applies it to a byte string."""

    source: str
    ast: ProgramAST = field(repr=False)
    byte_var: str
    variables: Tuple[str, ...]
    init_cost: int
    body_cost: int
    _init: Tuple[Executor, ...] = field(repr=False, compare=False)
    _body: Tuple[Executor, ...] = field(repr=False, compare=False)
    _slots: int = field(repr=False, compare=False)
    uses_mem: bool = field(default=False, compare=False)
    explicit_output: bool = field(default=False, compare=False)

    @property
    def one_to_one(self) -> bool:
        """True when every input byte gives exactly one output byte (no ``emit``/``skip``)."""
        return not self.explicit_output

    def cost(self, length: int) -> int:
        """Steps needed to run on ``length`` bytes."""
        return self.init_cost + length * self.body_cost

    @property
    def canonical_source(self) -> str:
        return unparse(self.ast)

    def run(self, data: bytes, key: bytes = b"", step_limit: int = DEFAULT_STEP_LIMIT,
            should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
        """Transform ``data`` byte by byte; ``key`` backs ``key[]`` and ``klen``.

        ``should_cancel`` (when given) is polled every :data:`_POLL_EVERY`
        bytes; a True answer raises :class:`~.errors.DecodeCancelled`.
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise DSLRuntimeError(f"data must be bytes, not {type(data).__name__}")
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise DSLRuntimeError(f"key must be bytes, not {type(key).__name__}")
        if isinstance(step_limit, bool) or not isinstance(step_limit, int) or step_limit < 0:
            raise DSLRuntimeError("step limit must be a non-negative integer")
        if should_cancel is not None and not callable(should_cancel):
            raise DSLRuntimeError("should_cancel must be a callable or None")
        data = bytes(data)
        key = bytes(key)
        if len(data) > MAX_DATA_BYTES:
            raise DSLRuntimeError(f"data is larger than {MAX_DATA_BYTES} bytes")
        if len(key) > MAX_KEY_BYTES:
            raise DSLRuntimeError(f"key is larger than {MAX_KEY_BYTES} bytes")
        needed = self.cost(len(data))
        if needed > step_limit:
            raise DSLRuntimeError(
                f"program needs {needed} steps for {len(data)} byte(s), more than the limit of {step_limit}"
            )
        env: Env = [0] * self._slots
        env[_N] = len(data)
        env[_KLEN] = len(key)
        env[_DATA] = data
        env[_KEY] = key
        env[_MEM] = [0] * MEM_SIZE if self.uses_mem else None
        body = self._body
        if self.explicit_output:
            env[_OUT] = bytearray()
            for execute in self._init:
                execute(env)
            return self._run_explicit(env, data, body, should_cancel)
        for execute in self._init:
            execute(env)
        out = bytearray(len(data))
        steps = self.init_cost
        per_byte = self.body_cost
        for position, value in enumerate(data):
            if should_cancel is not None and not position % _POLL_EVERY and should_cancel():
                raise DecodeCancelled("cancelled")
            steps += per_byte
            if steps > step_limit:  # pragma: no cover - the cost check above already guarantees this
                raise DSLRuntimeError(f"step limit of {step_limit} exceeded")
            env[_I] = position
            env[_B] = value
            for execute in body:
                execute(env)
            result = env[_B] & 0xFF  # type: ignore[operator]
            out[position] = result
            env[_PREV_IN] = value
            env[_PREV_OUT] = result
        return bytes(out)

    @staticmethod
    def _run_explicit(env: Env, data: bytes, body: Tuple[Executor, ...],
                      should_cancel: Optional[Callable[[], bool]] = None) -> bytes:
        out: bytearray = env[_OUT]  # type: ignore[assignment]
        for position, value in enumerate(data):
            if should_cancel is not None and not position % _POLL_EVERY and should_cancel():
                raise DecodeCancelled("cancelled")
            env[_I] = position
            env[_B] = value
            env[_SKIPPED] = 0
            for execute in body:
                execute(env)
            if not env[_SKIPPED]:
                if len(out) >= MAX_OUTPUT_BYTES:
                    raise DSLRuntimeError(f"output is larger than {MAX_OUTPUT_BYTES} bytes")
                out.append(env[_B] & 0xFF)  # type: ignore[operator]
            env[_PREV_IN] = value
            env[_PREV_OUT] = out[-1] if out else 0
        return bytes(out)


def compile_program(source: str) -> Program:
    """Tokenise, parse, check and compile ``source`` (raises :class:`DSLError`)."""
    ast = parse(source)
    compiler = _Compiler(ast)
    init, init_cost, body, body_cost, slots, names = compiler.compile()
    return Program(source, ast, ast.byte_var, names, init_cost, body_cost, init, body, slots, compiler.uses_mem,
                   compiler.explicit_output)


def run_program(source: str, data: bytes, key: bytes = b"", step_limit: int = DEFAULT_STEP_LIMIT) -> bytes:
    """Compile ``source`` and run it on ``data``."""
    return compile_program(source).run(data, key, step_limit)
