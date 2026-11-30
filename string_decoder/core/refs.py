"""Parameter values that are filled in later: call arguments, bytes in the binary, bytes of the data itself.

``$argN``
    the constant value of call argument ``N`` (0 = first) at a call site of
    a string decryptor; for integer parameters such as ``xor_single(key=$arg2)``.
``@ADDRESS:LENGTH``
    ``LENGTH`` bytes read from the binary at ``ADDRESS``; either part may be an
    integer or ``$argN`` (``rc4(key=@$arg2:$arg3)``, ``rc4(key=@0x401000:16)``).
``data[START:END]``
    bytes of the step's own input (Python slice semantics, either bound may
    be left out); they are removed from the input before the step runs, so
    ``aes_cbc_decrypt(key=..., iv=data[0:16])`` decrypts a ciphertext that
    carries its IV in front.

``$argN`` and ``@...`` are *placeholders*: a pipeline that holds them must be
bound to concrete values (by the Binary Ninja adapter) before it can run.
``data[...]`` is resolved by the step itself every time it runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Union

from .errors import ParseError

__all__ = (
    "MAX_ARGUMENT",
    "MAX_REF_BYTES",
    "MAX_SLICE_INDEX",
    "ArgRef",
    "MemRef",
    "DataSlice",
    "Ref",
    "is_placeholder",
    "parse_ref",
    "format_ref",
)

MAX_ARGUMENT = 31
MAX_REF_BYTES = 1 << 16
MAX_SLICE_INDEX = 1 << 24
MAX_ADDRESS = (1 << 64) - 1

_INT = r"(?:0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|0|[1-9][0-9]*)"
_ARG_RE = re.compile(r"\$arg(0|[1-9][0-9]?)\Z")
_MEM_RE = re.compile(rf"@(\$arg(?:0|[1-9][0-9]?)|{_INT}):(\$arg(?:0|[1-9][0-9]?)|{_INT})\Z")
_SLICE_RE = re.compile(r"data\[(-?(?:0|[1-9][0-9]*))?:(-?(?:0|[1-9][0-9]*))?\]\Z")


@dataclass(frozen=True)
class ArgRef:
    """The constant value of call argument ``index`` (``$argN``)."""

    index: int

    def __post_init__(self) -> None:
        if isinstance(self.index, bool) or not isinstance(self.index, int) or not 0 <= self.index <= MAX_ARGUMENT:
            raise ParseError(f"call argument index must be in the range 0..{MAX_ARGUMENT}, got {self.index!r}")

    def __str__(self) -> str:
        return f"$arg{self.index}"


Number = Union[int, ArgRef]


def _check_number(value: object, what: str, low: int, high: int) -> None:
    if isinstance(value, ArgRef):
        return
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ParseError(f"{what} must be $argN or an integer in the range {low}..{high}, got {value!r}")


@dataclass(frozen=True)
class MemRef:
    """``length`` bytes at ``address`` in the binary (``@ADDRESS:LENGTH``)."""

    address: Number
    length: Number

    def __post_init__(self) -> None:
        _check_number(self.address, "the address of @ADDRESS:LENGTH", 0, MAX_ADDRESS)
        _check_number(self.length, "the length of @ADDRESS:LENGTH", 1, MAX_REF_BYTES)

    def __str__(self) -> str:
        address = self.address if isinstance(self.address, ArgRef) else f"0x{self.address:x}"
        return f"@{address}:{self.length}"


@dataclass(frozen=True)
class DataSlice:
    """Bytes ``data[start:end]`` of the step input, removed from it before the step runs."""

    start: Optional[int] = None
    end: Optional[int] = None

    def __post_init__(self) -> None:
        for name in ("start", "end"):
            value = getattr(self, name)
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or not -MAX_SLICE_INDEX <= value <= MAX_SLICE_INDEX:
                raise ParseError(f"data[] {name} must be an integer in the range "
                                 f"{-MAX_SLICE_INDEX}..{MAX_SLICE_INDEX}, got {value!r}")

    def bounds(self, size: int) -> range:
        """The byte positions this slice covers in data of ``size`` bytes."""
        start, end, _ = slice(self.start, self.end).indices(size)
        return range(start, max(start, end))

    def __str__(self) -> str:
        start = "" if self.start is None else str(self.start)
        end = "" if self.end is None else str(self.end)
        return f"data[{start}:{end}]"


Ref = Union[ArgRef, MemRef, DataSlice]


def is_placeholder(value: object) -> bool:
    """True for values that must be bound before a step can run (``$argN``, ``@ADDRESS:LENGTH``)."""
    return isinstance(value, (ArgRef, MemRef))


def _number(text: str) -> Number:
    if text.startswith("$"):
        return ArgRef(int(text[4:]))
    return int(text, 0)


def parse_ref(text: object) -> Optional[Ref]:
    """The reference written as ``text`` (``$arg2``, ``@0x401000:16``, ``data[0:16]``), or None for other text."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    match = _ARG_RE.match(text)
    if match:
        return ArgRef(int(match.group(1)))
    match = _MEM_RE.match(text)
    if match:
        return MemRef(_number(match.group(1)), _number(match.group(2)))
    match = _SLICE_RE.match(text)
    if match:
        start, end = match.groups()
        return DataSlice(None if start is None else int(start), None if end is None else int(end))
    return None


def format_ref(ref: Ref) -> str:
    """The text form that :func:`parse_ref` reads back."""
    return str(ref)
