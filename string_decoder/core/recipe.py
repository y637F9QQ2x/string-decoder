"""Recipes: a compact, single-line text form of a pipeline.

Example::

    xor_single(0x55) | base64_decode(alphabet=urlsafe) | rc4(key="secret", drop=256)

Grammar::

    recipe := [ step { "|" step } ]
    step   := NAME [ "(" [ arg { "," arg } [","] ] ")" ]
    arg    := [ NAME "=" ] value       positional arguments first, in parameter order
    value  := INT | STRING | "hex:" HEXDIGITS | WORD | REF | DERIVATION
    REF    := "$arg" N | "@" (INT | "$arg" N) ":" (INT | "$arg" N) | "data[" [INT] ":" [INT] "]"
    DERIVATION := NAME "(" value { "," value } ")"      md5 sha1 sha256 sha384 sha512 cryptderivekey pbkdf2

``INT`` is an optionally negative decimal, ``0x``, ``0o`` or ``0b`` literal.
``STRING`` is double- or single-quoted with the escapes ``\\\\ \\" \\' \\n \\r \\t
\\0 \\xHH``; given for a byte parameter it means its UTF-8 bytes.
``hex:0102ff`` is a byte string.  ``WORD`` is a bare word such as ``add``,
``little``, ``urlsafe``, ``true`` / ``false`` or ``none`` (no value).  ``REF``
is a reference (see :mod:`.refs`): ``$arg2`` (a call argument),
``@0x401000:16`` (bytes in the binary) or ``data[0:16]`` (bytes taken from
the step input).  A ``DERIVATION`` computes key bytes when the recipe is
parsed (see :mod:`.derive`), for example ``rc4(key=md5("secret"))``.

:func:`format_recipe` writes the canonical form (parameters that hold their
default are left out), and ``parse_recipe(format_recipe(p))`` rebuilds ``p``.
"""

from __future__ import annotations

import string
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Sequence, Tuple, Union

from . import ciphers
from .derive import DERIVATIONS, MAX_ARGUMENTS, MAX_DERIVATION_WORK, USAGE, cost, derive
from .errors import ParseError
from .pipeline import MAX_STEPS, NAMED_BASE32, NAMED_BASE64, ParamSpec, TransformPipeline, make_step, step_spec
from .refs import ArgRef, DataSlice, MemRef, format_ref, parse_ref

__all__ = ("MAX_RECIPE_CHARS", "parse_recipe", "recipe_steps", "format_recipe", "quote")

MAX_RECIPE_CHARS = 65536
MAX_ARGS = 16
MAX_NAME_CHARS = 64
MAX_INT_DIGITS = 160

_NAME_START = frozenset(string.ascii_letters + "_")
_NAME_CHARS = frozenset(string.ascii_letters + string.digits + "_")
_HEX = frozenset(string.hexdigits)
_DIGITS = MappingProxyType(
    {16: frozenset(string.hexdigits), 10: frozenset(string.digits), 8: frozenset("01234567"), 2: frozenset("01")}
)
_ESCAPES = MappingProxyType({"\\": "\\", '"': '"', "'": "'", "n": "\n", "r": "\r", "t": "\t", "0": "\0"})
_PUNCT = frozenset("()|,=")
_WORD_NONE = frozenset({"none", "null"})
#: Bare words that start with a digit (the ``cryptderivekey`` cipher ``3des``), read as words, not numbers.
_DIGIT_WORDS = frozenset({"3des"})
_BASE64_NAMES = MappingProxyType({ciphers.URLSAFE_BASE64: "urlsafe", ciphers.STD_BASE64: "std"})
_BASE32_NAMES = MappingProxyType({ciphers.HEX_BASE32: "hex", ciphers.ZBASE32: "zbase32", ciphers.STD_BASE32: "std"})
_RADIX = MappingProxyType({"0x": 16, "0o": 8, "0b": 2})

Token = Tuple[str, Any, int]  # (kind, value, offset); kinds: name int str quoted bytes ref punct eof
# "quoted" is a quoted string holding a \x80..\xff escape; its value is (text, raw bytes)
MAX_DERIVATION_DEPTH = 4
#: Key derivations in one recipe (nested ones included).
MAX_DERIVATIONS = 16
_REF_CHARS = frozenset(string.ascii_letters + string.digits + "_$@:[]-")


def _int_token(text: str, pos: int) -> Tuple[Token, int]:
    start = pos
    negative = text.startswith("-", pos)
    if negative:
        pos += 1
    base = _RADIX.get(text[pos:pos + 2].lower(), 10)
    if base != 10:
        pos += 2
    end = pos
    while end < len(text) and text[end] in _NAME_CHARS:
        end += 1
    digits = text[pos:end]
    shown = text[start:end]
    if not digits or any(char not in _DIGITS[base] for char in digits):
        raise ParseError(f"invalid number {shown!r} at offset {start}")
    if base == 10 and len(digits) > 1 and digits[0] == "0":
        raise ParseError(f"number {shown!r} at offset {start} has a leading zero (write octal as 0o...)")
    if len(digits) > MAX_INT_DIGITS:
        raise ParseError(f"number at offset {start} is too long")
    value = int(digits, base)
    return ("int", -value if negative else value, start), end


def _string_token(text: str, pos: int) -> Tuple[Token, int]:
    start = pos
    quote_char = text[pos]
    pos += 1
    chars: List[str] = []
    # the same string as bytes: text as UTF-8, but every \xHH escape as the single raw byte HH
    raw: List[bytes] = []
    raw_escape = False
    while True:
        if pos >= len(text):
            raise ParseError(f"unterminated string starting at offset {start}")
        char = text[pos]
        if char == quote_char:
            if raw_escape:
                # a \x80..\xff escape means a raw byte (as in C) where bytes are expected, and the code
                # point U+0080..U+00FF where text is expected: the parser picks one by the parameter
                return ("quoted", ("".join(chars), b"".join(raw)), start), pos + 1
            return ("str", "".join(chars), start), pos + 1
        if char == "\\":
            escape = text[pos + 1:pos + 2]
            if escape in _ESCAPES:
                chars.append(_ESCAPES[escape])
                raw.append(_ESCAPES[escape].encode("utf-8"))
                pos += 2
            elif escape == "x":
                digits = text[pos + 2:pos + 4]
                if len(digits) != 2 or any(d not in _HEX for d in digits):
                    raise ParseError(f"\\x escape at offset {pos} needs two hex digits")
                value = int(digits, 16)
                chars.append(chr(value))
                raw.append(bytes((value,)))
                raw_escape = raw_escape or value >= 0x80
                pos += 4
            else:
                raise ParseError(f"unknown escape {text[pos:pos + 2]!r} at offset {pos}")
            continue
        chars.append(char)
        raw.append(char.encode("utf-8", "surrogatepass"))
        pos += 1


def _ref_token(text: str, pos: int) -> Tuple[Token, int]:
    end = pos
    closing = text.find("]", pos) if text.startswith("data[", pos) else -1
    if closing >= 0:
        end = closing + 1
    else:
        while end < len(text) and text[end] in _REF_CHARS and end - pos <= 64:
            end += 1
    shown = text[pos:end]
    ref = parse_ref(shown)
    if ref is None:
        raise ParseError(f"invalid reference {shown!r} at offset {pos} (expected $argN, @ADDRESS:LENGTH or "
                         "data[START:END])")
    return ("ref", ref, pos), end


def _tokenize(text: str) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    length = len(text)
    while pos < length:
        char = text[pos]
        if char in " \t\r\n":
            pos += 1
        elif char in _PUNCT:
            tokens.append(("punct", char, pos))
            pos += 1
        elif char in "\"'":
            token, pos = _string_token(text, pos)
            tokens.append(token)
        elif char == "-" or "0" <= char <= "9":
            end = pos
            while end < length and text[end] in _NAME_CHARS:
                end += 1
            if text[pos:end].lower() in _DIGIT_WORDS:
                tokens.append(("name", text[pos:end], pos))
                pos = end
                continue
            token, pos = _int_token(text, pos)
            tokens.append(token)
        elif char == "@" or text.startswith("$arg", pos) or text.startswith("data[", pos):
            token, pos = _ref_token(text, pos)
            tokens.append(token)
        elif char in _NAME_START:
            end = pos
            while end < length and text[end] in _NAME_CHARS:
                end += 1
            if end - pos > MAX_NAME_CHARS:
                raise ParseError(f"name at offset {pos} is longer than {MAX_NAME_CHARS} characters")
            word = text[pos:end]
            if word == "hex" and text.startswith(":", end):
                digits_end = end + 1
                while digits_end < length and text[digits_end] in _HEX:
                    digits_end += 1
                digits = text[end + 1:digits_end]
                if digits_end < length and text[digits_end] in _NAME_CHARS:
                    raise ParseError(f"invalid hex digit {text[digits_end]!r} at offset {digits_end}")
                if len(digits) % 2:
                    raise ParseError(f"hex value at offset {pos} has an odd number of digits")
                tokens.append(("bytes", bytes.fromhex(digits), pos))
                pos = digits_end
            else:
                tokens.append(("name", word, pos))
                pos = end
        else:
            shown = repr(char) if char.isprintable() else f"U+{ord(char):04X}"
            raise ParseError(f"unexpected character {shown} at offset {pos}")
    tokens.append(("eof", None, length))
    return tokens


def _describe(token: Token) -> str:
    kind, value, _ = token
    if kind == "eof":
        return "the end of the recipe"
    if kind == "bytes":
        return "hex:" + value.hex()
    if kind == "quoted":
        return repr(value[0])
    if kind == "ref":
        return format_ref(value)
    return repr(value)


class _Parser:
    def __init__(self, tokens: List[Token]) -> None:
        self._tokens = tokens
        self._index = 0
        # key derivations run while the recipe is parsed: their number and total work are bounded
        self._derivations = 0
        self._work = 0

    def _peek(self) -> Token:
        return self._tokens[self._index]

    def _next(self) -> Token:
        token = self._tokens[self._index]
        if token[0] != "eof":
            self._index += 1
        return token

    def _is_punct(self, char: str) -> bool:
        token = self._peek()
        return token[0] == "punct" and token[1] == char

    def _expect_punct(self, char: str) -> None:
        token = self._next()
        if token[0] != "punct" or token[1] != char:
            raise ParseError(f"expected {char!r} at offset {token[2]}, found {_describe(token)}")

    def parse(self) -> List[Tuple[str, Dict[str, Any]]]:
        steps: List[Tuple[str, Dict[str, Any]]] = []
        if self._peek()[0] == "eof":
            return steps
        while True:
            steps.append(self._step())
            token = self._next()
            if token[0] == "eof":
                return steps
            if token[0] != "punct" or token[1] != "|":
                raise ParseError(f"expected '|' between steps at offset {token[2]}, found {_describe(token)}")

    def _step(self) -> Tuple[str, Dict[str, Any]]:
        token = self._next()
        if token[0] != "name":
            raise ParseError(f"expected a step name at offset {token[2]}, found {_describe(token)}")
        try:
            spec = step_spec(token[1])
        except ParseError as exc:
            raise ParseError(f"{exc} (at offset {token[2]})") from None
        params: Dict[str, Any] = {}
        if not self._is_punct("("):
            return spec.name, params
        self._next()
        positional = True
        count = 0
        while not self._is_punct(")"):
            count += 1
            if count > MAX_ARGS:
                raise ParseError(f"{spec.name} has more than {MAX_ARGS} arguments")
            token = self._peek()
            following = self._tokens[min(self._index + 1, len(self._tokens) - 1)]
            if token[0] == "name" and following[0] == "punct" and following[1] == "=":
                self._next()
                self._next()
                key = token[1]
                positional = False
            else:
                if not positional:
                    raise ParseError(f"positional argument after a keyword argument at offset {token[2]}")
                if len(params) >= len(spec.params):
                    raise ParseError(f"{spec.name} takes at most {len(spec.params)} argument(s) (offset {token[2]})")
                key = spec.params[len(params)].name
            if key in params:
                raise ParseError(f"{spec.name} got {key!r} twice (offset {token[2]})")
            # only a bytes parameter reads a \x80..\xff escape as the raw byte; text parameters keep the text
            as_bytes = any(param.name == key and param.kind == "bytes" for param in spec.params)
            params[key] = self._value(as_bytes=as_bytes)
            if not self._is_punct(","):
                break
            self._next()
        self._expect_punct(")")
        return spec.name, params

    def _value(self, depth: int = 0, as_bytes: bool = True) -> Any:
        token = self._next()
        kind, value, offset = token
        if kind in ("int", "str", "bytes", "ref"):
            return value
        if kind == "quoted":
            return value[1] if as_bytes else value[0]
        if kind == "name":
            if self._is_punct("(") and value in DERIVATIONS:
                return self._derivation(value, offset, depth)
            return None if value in _WORD_NONE else value
        raise ParseError(f"expected a value at offset {offset}, found {_describe(token)}")

    def _derivation(self, name: str, offset: int, depth: int) -> bytes:
        """Parse the arguments of a key derivation and evaluate it.

        Surplus arguments are rejected before they are evaluated (they may be
        derivations themselves), and the work of every derivation is added up
        before it runs: the recipe is parsed on the UI thread.
        """
        if depth >= MAX_DERIVATION_DEPTH:
            raise ParseError(f"key derivations are nested more than {MAX_DERIVATION_DEPTH} levels (offset {offset})")
        self._derivations += 1
        if self._derivations > MAX_DERIVATIONS:
            raise ParseError(f"a recipe may hold at most {MAX_DERIVATIONS} key derivations (offset {offset})")
        self._next()
        args: List[Any] = []
        limit = min(MAX_ARGUMENTS[name], MAX_ARGS)
        while not self._is_punct(")"):
            if len(args) >= limit:
                raise ParseError(f"{USAGE[name]}; more than {limit} argument(s) given (offset {offset})")
            argument = self._value(depth + 1)
            if isinstance(argument, (ArgRef, MemRef, DataSlice)):
                raise ParseError(f"{name}() needs constant arguments, not {format_ref(argument)} (offset {offset})")
            args.append(argument)
            if not self._is_punct(","):
                break
            self._next()
        self._expect_punct(")")
        try:
            self._work += cost(name, args)
            if self._work > MAX_DERIVATION_WORK:
                raise ParseError("key derivations in one recipe exceed the work limit (together at most one "
                                 f"pbkdf2() with {MAX_DERIVATION_WORK // 64:,} iterations and 1024 bytes of md5)")
            return derive(name, args)
        except ParseError as exc:
            raise ParseError(f"{exc} (offset {offset})") from None


def recipe_steps(text: str) -> List[Tuple[str, Dict[str, Any]]]:
    """Parse ``text`` into ``(step name, raw parameters)`` pairs without building steps."""
    if not isinstance(text, str):
        raise ParseError(f"a recipe must be a string, not {type(text).__name__}")
    if len(text) > MAX_RECIPE_CHARS:
        raise ParseError(f"recipe is longer than {MAX_RECIPE_CHARS} characters")
    return _Parser(_tokenize(text)).parse()


def parse_recipe(text: str) -> TransformPipeline:
    """Parse and validate a recipe into a pipeline (raises :class:`ParseError`)."""
    pairs = recipe_steps(text)
    if len(pairs) > MAX_STEPS:
        raise ParseError(f"a recipe may have at most {MAX_STEPS} steps, got {len(pairs)}")
    steps = []
    for index, (name, params) in enumerate(pairs):
        try:
            steps.append(make_step(name, params, strings_as="text"))
        except ParseError as exc:
            raise type(exc)(f"step {index + 1}: {exc}") from None
    return TransformPipeline(steps)


# ---------------------------------------------------------------------------
# formatting
# ---------------------------------------------------------------------------

def quote(text: str) -> str:
    """Double-quoted form of ``text`` that the recipe parser reads back unchanged."""
    out = ['"']
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _as_ref(param: ParamSpec, value: Any) -> Any:
    if isinstance(value, str) and param.kind in ("int", "optint", "bytes"):
        ref = parse_ref(value)
        if ref is not None:
            return ref
    return value


def _format_value(param: ParamSpec, value: Any) -> str:
    kind = param.kind
    value = _as_ref(param, value)
    if isinstance(value, (ArgRef, MemRef, DataSlice)):
        return format_ref(value)
    if kind == "bool":
        return "true" if value else "false"
    if kind == "intchoice":
        return str(value)
    if kind == "alphabet":
        return value if value in param.choices else quote(value)
    if kind in ("int", "optint"):
        if value is None:
            return "none"
        return f"0x{value:x}" if param.hex and value >= 0 else str(value)
    if kind == "bytes":
        raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
        if raw and all(0x20 <= byte <= 0x7E for byte in raw):
            return quote(raw.decode("ascii"))
        return "hex:" + raw.hex()
    if kind == "choice":
        return value
    if kind == "alphabet64" and value in _BASE64_NAMES:
        return _BASE64_NAMES[value]
    if kind == "alphabet32" and value in _BASE32_NAMES:
        return _BASE32_NAMES[value]
    return quote(value)


def _normalized(param: ParamSpec, value: Any) -> Any:
    value = _as_ref(param, value)
    if isinstance(value, (ArgRef, MemRef, DataSlice)):
        return value
    if param.kind == "bytes":
        return bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    if param.kind == "alphabet64":
        return NAMED_BASE64.get(value, value)
    if param.kind == "alphabet32":
        return NAMED_BASE32.get(value, value)
    return value


def format_recipe(steps: Union[TransformPipeline, Sequence[Mapping[str, Any]]]) -> str:
    """Canonical recipe text for a pipeline or a list of step configs."""
    configs = steps.config if isinstance(steps, TransformPipeline) else list(steps)
    parts: List[str] = []
    for config in configs:
        if not isinstance(config, Mapping):
            raise ParseError("format_recipe needs step configs (mappings)")
        spec = step_spec(config.get("name"))
        args: List[str] = []
        for param in spec.params:
            if param.name not in config:
                if param.required:
                    raise ParseError(f"{spec.name} config lacks the parameter {param.name!r}")
                continue
            value = config[param.name]
            if not param.required and _normalized(param, value) == param.default:
                continue
            args.append(f"{param.name}={_format_value(param, value)}")
        parts.append(f"{spec.name}({', '.join(args)})" if args else spec.name)
    return " | ".join(parts)

