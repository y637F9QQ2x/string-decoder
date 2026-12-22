"""Search for the key of simple string ciphers and rank the outputs by plausibility.

Families and the keys tried:

==============  ==========================================================
``xor_single``  keys 1..255
``add_sub``     subtract 1..255 (covers every add)
``rol_byte``    1..7 bits
``not``         one candidate
``xor_index``   offsets 0..255
``xor_chain``   ``xor_chain_decrypt`` with init 0..255
``xor_multi``   repeating XOR keys of 2..``max_key_length`` bytes, solved
                column by column (see below)
``xor_rol``     XOR 1..255 then rotate left 1..7 (1,785 keys)
``rol_xor``     rotate left 1..7 then XOR 1..255 (1,785 keys)
``xor_add``     XOR 1..255 then subtract 1..255 (65,025 keys, opt-in)
``add_xor``     subtract 1..255 then XOR 1..255 (65,025 keys, opt-in)
``xor_rolling`` init 0..255 x step 2..255 (65,024 keys, opt-in)
==============  ==========================================================

``xor_multi`` does not enumerate keys.  For every key length it splits the
data into columns (bytes that share a key byte) and solves the key under two
plaintext models: 8-bit text, and UTF-16LE text whose every second byte is
zero (the zero bytes reveal their key bytes directly).  Each column keeps the
key bytes that make it look most like text; a dynamic program over the cycle
of columns then picks the combination with the most likely character
transitions (the language model of :mod:`.textmodel`), so neighbouring key
bytes are solved together instead of one at a time.  The best keys are
scored, and the most promising ones - the best ranked and those of the key
lengths favoured by the index of coincidence (:func:`estimate_key_lengths`)
- are refined one key byte at a time by their plausibility score.  A
known-plaintext ``crib`` (at ``crib_offset``, or searched for when the offset
is unknown and the crib is longer than the key) fixes key bytes directly,
and ``terminated`` says that the last encrypted byte of each string is an
encrypted NUL.  A longer key fits noise better: keys are ranked by score
minus ``0.05 * fitted key bytes**2 / decoded bytes`` (:attr:`Candidate.penalty`;
key bytes that the output pins down by itself - under zero UTF-16 high bytes,
a decoded crib or an encrypted terminator - are not fitted).

Candidates are scored on the first ``sample`` bytes, the best ``top`` (with
distinct outputs) are then decoded and scored in full.  The order is
deterministic: score minus penalty, then family order, then key order.

:func:`brute_force_many` scores every key on several strings at once (for
example all strings passed to one decryptor) and ranks keys by the mean or
the minimum of their scores, which is far more reliable than one string.
``pre`` and ``post`` pipelines run before and after the searched step
(``base64_decode`` before an XOR, ``pkcs7_unpad`` after it, ...).
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from . import ciphers
from .ciphers import as_bytes
from .errors import DecoderError, ParseError
from .extract import TERMINATORS, terminate
from .pipeline import TransformPipeline
from .scoring import score_plaintext
from .textmodel import BYTE_LOGPROB, PAIR_LOGPROB

__all__ = (
    "FAMILIES",
    "DEFAULT_FAMILIES",
    "SLOW_FAMILIES",
    "DEFAULT_SAMPLE",
    "DEFAULT_MAX_KEY_LENGTH",
    "MAX_KEY_LENGTH",
    "MAX_TOP",
    "MAX_INPUT_BYTES",
    "MAX_PRE_OUTPUT_BYTES",
    "MAX_SAMPLES",
    "AGGREGATES",
    "KEY_LENGTH_PENALTY",
    "XOR_MODELS",
    "Candidate",
    "family_configs",
    "estimate_key_lengths",
    "solve_xor_key",
    "brute_force",
    "brute_force_many",
)

FAMILIES = ("xor_single", "add_sub", "rol_byte", "not", "xor_index", "xor_chain", "xor_multi", "xor_rol", "rol_xor",
            "xor_add", "add_xor", "xor_rolling")
DEFAULT_FAMILIES = ("xor_single", "add_sub", "rol_byte", "not", "xor_index")
#: Families with about 65,000 keys each.
SLOW_FAMILIES = frozenset({"xor_add", "add_xor", "xor_rolling"})
DEFAULT_SAMPLE = 256
DEFAULT_MAX_KEY_LENGTH = 16
MAX_KEY_LENGTH = 64
MAX_TOP = 1000
MAX_INPUT_BYTES = 1 << 20
#: Total output of the ``pre`` recipe (a decompressing recipe can expand the 1 MiB of input a thousandfold).
MAX_PRE_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_SAMPLES = 10_000
MAX_CRIB_POSITIONS = 4096
AGGREGATES = ("mean", "min")
_PREFILTER_SHARE = 0.6
_TEXTISH = bytes(range(0x20, 0x7F)) + b"\t\n\r\x00"
_CANCEL_EVERY = 256
#: While candidates are scored, cancellation is polled after about this many scored bytes.
_SCORE_POLL_BYTES = 16 * 1024
# a key byte needs this many encrypted bytes to be determined by text statistics (else the key overfits)
_MIN_COLUMN = 4
# key bytes kept per column for the column chain solver: _CHOICE_BUDGET / column bytes, between _CHOICES and
# _MAX_CHOICES, at most _CHOICE_MARGIN nats per byte worse than the column's best key byte
_CHOICES = 12
_MAX_CHOICES = 32
_CHOICE_BUDGET = 128
_CHOICE_MARGIN = 2.5
# the refinement tries up to _REFINE_BUDGET / column bytes key bytes per column (between _CHOICES and
# _REFINE_MAX_CHOICES), within a wider margin
_REFINE_BUDGET = 256
_REFINE_MAX_CHOICES = 64
_REFINE_MARGIN = 4.0
# solved keys per key length and plaintext model that are scored
_KEYS_PER_SOLVE = 3
_REFINE_LENGTHS = 4
_REFINE_FAVOURED = 2
# at most this many key-byte changes per refined key, judged on the first strings up to this many bytes
_REFINE_STEPS = 8
_REFINE_SAMPLE_BYTES = 512
# a refined key at _REFINE_GOOD or more makes keys more than _REFINE_REACH below it not worth refining
_REFINE_GOOD = 0.85
_REFINE_REACH = 0.35
#: A longer key fits noise better, the more so the fewer bytes each key byte decodes: xor_multi keys are ranked by
#: score - KEY_LENGTH_PENALTY * fitted key bytes**2 / decoded bytes (see :class:`_KeyPenalty`; the reported score
#: is not changed).
KEY_LENGTH_PENALTY = 0.05
#: Plaintext models of the repeating-key XOR solver: 8-bit text, UTF-16LE text with zero high bytes.
XOR_MODELS = ("narrow", "wide")
# UTF-16LE text: the high byte of a character is zero, now and then something else (non-ASCII characters)
_LOG_HIGH_ZERO = math.log(0.97)
_LOG_HIGH_OTHER = math.log(0.03 / 255)
_LOG_HIGH = tuple(_LOG_HIGH_ZERO if value == 0 else _LOG_HIGH_OTHER for value in range(256))
# integer versions (1/16 nat, offset to stay positive) for fast column sums with bytes.translate
_LOG_FLOOR = 14.0


def _scaled(values: Sequence[float]) -> bytes:
    return bytes(max(0, min(255, round((value + _LOG_FLOOR) * 16))) for value in values)


_TEXT_SCALED = _scaled(BYTE_LOGPROB)
_HIGH_SCALED = _scaled(_LOG_HIGH)
_PAIR_ROWS = tuple(PAIR_LOGPROB[first << 8:(first + 1) << 8] for first in range(256))

Steps = Tuple[Mapping[str, Any], ...]


@dataclass(frozen=True)
class Candidate:
    """One brute-force result.

    ``steps`` are the configs of the searched step(s) (two for the combined
    families), ``output`` the decoded first string and ``outputs`` every
    decoded string; ``score`` is the (aggregated) plausibility and
    ``penalty`` the key-length penalty of a repeating XOR key (results are
    ranked by :attr:`rank_score`).  ``indices`` holds the position in the
    input samples of each of ``outputs`` (and ``per_string``): samples the
    ``pre`` recipe rejects and empty ones are not scored.
    """

    steps: Steps
    output: bytes
    score: float
    outputs: Tuple[bytes, ...] = ()
    kind: str = ""
    per_string: Tuple[float, ...] = field(default=(), compare=False)
    penalty: float = field(default=0.0, compare=False)
    indices: Tuple[int, ...] = field(default=(), compare=False)

    @property
    def rank_score(self) -> float:
        """The value results are ranked by: ``score`` minus the key-length ``penalty`` (``xor_multi`` only)."""
        return round(self.score - self.penalty, 6)

    @property
    def config(self) -> Mapping[str, Any]:
        """The first searched step (the only one for single-step families)."""
        return self.steps[0]

    @property
    def family(self) -> str:
        return self.kind or str(self.steps[0]["name"])

    def recipe_config(self, pre: Optional[TransformPipeline] = None,
                      post: Optional[TransformPipeline] = None) -> List[Dict[str, Any]]:
        """Step configs of the complete decoder: ``pre``, the searched steps, ``post``."""
        configs = list(pre.config) if pre is not None else []
        configs += [dict(item) for item in self.steps]
        configs += list(post.config) if post is not None else []
        return configs


# ---------------------------------------------------------------------------
# key enumeration
# ---------------------------------------------------------------------------

def _xor_table(key: int) -> bytes:
    return bytes(value ^ key for value in range(256))


def _sub_table(key: int) -> bytes:
    return bytes((value - key) & 0xFF for value in range(256))


def _rol_table(bits: int) -> bytes:
    return bytes(((value << bits) | (value >> (8 - bits))) & 0xFF for value in range(256))


_NOT_TABLE = bytes(255 - value for value in range(256))
_XOR_TABLES = tuple(_xor_table(key) for key in range(256))
_SUB_TABLES = tuple(_sub_table(key) for key in range(256))
_ROL_TABLES = tuple(_rol_table(bits) for bits in range(8))


def _xor(key: int) -> Dict[str, Any]:
    return {"name": "xor_single", "key": key}


def _sub(key: int) -> Dict[str, Any]:
    return {"name": "add_sub", "key": key, "op": "sub"}


def _rol(bits: int) -> Dict[str, Any]:
    return {"name": "rol_byte", "n": bits}


def family_configs(family: str) -> Iterator[Steps]:
    """Step configs tried for an enumerated family, in a fixed order (``xor_multi`` is solved, not enumerated)."""
    if family == "xor_single":
        for key in range(1, 256):
            yield (_xor(key),)
    elif family == "add_sub":
        for key in range(1, 256):
            yield (_sub(key),)
    elif family == "rol_byte":
        for bits in range(1, 8):
            yield (_rol(bits),)
    elif family == "not":
        yield ({"name": "not"},)
    elif family == "xor_index":
        for offset in range(256):
            yield ({"name": "xor_index", "offset": offset},)
    elif family == "xor_chain":
        for init in range(256):
            yield ({"name": "xor_chain_decrypt", "init": init},)
    elif family == "xor_rol":
        for key in range(1, 256):
            for bits in range(1, 8):
                yield (_xor(key), _rol(bits))
    elif family == "rol_xor":
        for bits in range(1, 8):
            for key in range(1, 256):
                yield (_rol(bits), _xor(key))
    elif family == "xor_add":
        for first in range(1, 256):
            for second in range(1, 256):
                yield (_xor(first), _sub(second))
    elif family == "add_xor":
        for first in range(1, 256):
            for second in range(1, 256):
                yield (_sub(first), _xor(second))
    elif family == "xor_rolling":
        for init in range(256):
            for step in range(2, 256):
                yield ({"name": "xor_rolling", "init": init, "step": step},)
    elif family == "xor_multi":
        raise ParseError("xor_multi keys are solved, not enumerated")
    else:
        raise ParseError(f"unknown brute-force family {family!r}; expected one of {', '.join(FAMILIES)}")


def _table_of(config: Mapping[str, Any]) -> Optional[bytes]:
    name = config["name"]
    if name == "xor_single":
        return _XOR_TABLES[config["key"]]
    if name == "add_sub":
        return _SUB_TABLES[config["key"]]
    if name == "rol_byte":
        return _ROL_TABLES[config["n"]]
    if name == "not":
        return _NOT_TABLE
    return None


def _apply_one(data: bytes, config: Mapping[str, Any]) -> bytes:
    table = _table_of(config)
    if table is not None:
        return data.translate(table)
    name = config["name"]
    if name == "xor_index":
        return ciphers.xor_index(data, config["offset"])
    if name == "xor_chain_decrypt":
        return ciphers.xor_chain_decrypt(data, config["init"])
    if name == "xor_rolling":
        return ciphers.xor_rolling(data, config["init"], config["step"])
    return ciphers.xor_multi(data, bytes.fromhex(config["key"]), config.get("offset", 0))


def _apply_steps(data: bytes, steps: Steps) -> bytes:
    for config in steps:
        data = _apply_one(data, config)
    return data


def _enumerate(family: str, heads: Sequence[bytes]) -> Iterator[Tuple[Steps, Tuple[bytes, ...]]]:
    """``(steps, outputs)`` for every key of an enumerated family, sharing intermediate results."""
    if family in ("xor_add", "add_xor", "xor_rol", "rol_xor"):
        previous: Optional[Mapping[str, Any]] = None
        middle: Tuple[bytes, ...] = ()
        for steps in family_configs(family):
            first, second = steps
            if first is not previous and first != previous:
                middle = tuple(head.translate(_table_of(first) or b"") for head in heads)
                previous = first
            table = _table_of(second)
            yield steps, tuple(item.translate(table) for item in middle)  # type: ignore[arg-type]
        return
    for steps in family_configs(family):
        yield steps, tuple(_apply_steps(head, steps) for head in heads)


# ---------------------------------------------------------------------------
# repeating-key XOR
# ---------------------------------------------------------------------------

def _period(key: bytes) -> bytes:
    length = len(key)
    for size in range(1, length):
        if length % size == 0 and key[:size] * (length // size) == key:
            return key[:size]
    return key


def _constraints(samples: Sequence[bytes], length: int, crib: bytes, crib_offset: Optional[int],
                 terminated: bool) -> Optional[Dict[int, int]]:
    """Known key bytes for ``length`` (None when the constraints contradict each other)."""
    fixed: Dict[int, int] = {}

    def add(position: int, value: int) -> bool:
        column = position % length
        if fixed.get(column, value) != value:
            return False
        fixed[column] = value
        return True

    if terminated:
        for sample in samples:
            if sample and not add(len(sample) - 1, sample[-1]):
                return None
    if crib and crib_offset is not None:
        first = samples[0]
        if crib_offset + len(crib) > len(first):
            return None
        for index, value in enumerate(crib):
            if not add(crib_offset + index, first[crib_offset + index] ^ value):
                return None
    return fixed


def estimate_key_lengths(samples: Sequence[bytes], max_length: int = DEFAULT_MAX_KEY_LENGTH
                         ) -> List[Tuple[int, float]]:
    """Repeating-XOR key lengths ranked by the index of coincidence of their columns (Friedman's test).

    For every length 1..``max_length`` the bytes that would share a key byte
    are pooled per column (the key restarts at every sample).  The value is
    the chance that two bytes of one column are equal, times 256: about 1 for
    random bytes and for wrong lengths, 10-20 for English text, more for
    UTF-16 text.  XOR with one byte keeps equal bytes equal, so the right
    length (and its multiples) stands out.  Lengths whose columns would hold
    fewer than two bytes are left out.  Best first; ties keep the shorter
    length first.
    """
    items = _samples(samples)
    max_length = _int(max_length, "max_length", 1, MAX_KEY_LENGTH)
    results: List[Tuple[int, float]] = []
    for length in range(1, max_length + 1):
        same = pairs = 0
        smallest = None
        for column in range(length):
            counts = Counter(b"".join(item[column::length] for item in items))
            total = sum(counts.values())
            smallest = total if smallest is None else min(smallest, total)
            same += sum(count * (count - 1) for count in counts.values())
            pairs += total * (total - 1)
        if smallest is None or smallest < 2:
            break
        results.append((length, round(256 * same / pairs, 6)))
    results.sort(key=lambda item: (-item[1], item[0]))
    return results


def _samples(samples: Sequence[bytes]) -> List[bytes]:
    if isinstance(samples, (bytes, bytearray, str)) or not isinstance(samples, (list, tuple)):
        raise ParseError("samples must be a list of byte strings")
    return [as_bytes(item) for item in samples]


class _Columns:
    """The samples' bytes grouped for one key length and plaintext model.

    ``text[j]`` holds the character bytes of column ``j``, ``high[j]`` its
    UTF-16 high bytes (wide model), ``first`` the first byte of every sample
    and ``pairs[j]`` the character pairs ``(p, p + step)`` whose first byte is
    in column ``j`` (``step`` is 1 for 8-bit text, 2 for UTF-16).
    """

    def __init__(self, samples: Sequence[bytes], length: int, wide: bool) -> None:
        self.length = length
        self.step = 2 if wide else 1
        self.text = [bytearray() for _ in range(length)]
        self.high = [bytearray() for _ in range(length)]
        self.first = bytearray()
        self.pairs: List[Tuple[bytearray, bytearray]] = [(bytearray(), bytearray()) for _ in range(length)]
        for sample in samples:
            if sample:
                self.first.append(sample[0])
            for position, value in enumerate(sample):
                column = position % length
                if wide and position % 2:
                    self.high[column].append(value)
                    continue
                self.text[column].append(value)
                if position + self.step < len(sample):
                    self.pairs[column][0].append(value)
                    self.pairs[column][1].append(sample[position + self.step])

    def choices(self, column: int, count: int, margin: float) -> List[int]:
        """The ``count`` key bytes that make the column look most like text, best first.

        Key bytes whose column looks more than ``margin`` nats per byte worse
        than the best one are left out.
        """
        text = bytes(self.text[column])
        high = bytes(self.high[column])
        ranked = sorted(
            ((sum(text.translate(_xor_scaled(key, False))) + sum(high.translate(_xor_scaled(key, True))), -key)
             for key in range(256)), reverse=True)
        size = max(1, len(text) + len(high))
        lowest = ranked[0][0] - margin * 16 * size
        return [-negative for value, negative in ranked[:count] if value >= lowest]

    def solver_choices(self, column: int) -> List[int]:
        """Key bytes the column chain solver tries: more of them for short columns, whose statistics say less."""
        size = max(1, len(self.text[column]) + len(self.high[column]))
        return self.choices(column, min(_MAX_CHOICES, max(_CHOICES, _CHOICE_BUDGET // size)), _CHOICE_MARGIN)

    def refine_choices(self, column: int) -> List[int]:
        """Key bytes the refinement tries (as :meth:`solver_choices`, more of them and within a wider margin)."""
        size = max(1, len(self.text[column]) + len(self.high[column]))
        return self.choices(column, min(_REFINE_MAX_CHOICES, max(_CHOICES, _REFINE_BUDGET // size)),
                            _REFINE_MARGIN)

    def unary(self, column: int, key: int) -> float:
        """Log-likelihood of the terms that depend on one key byte: sample starts and UTF-16 high bytes."""
        value = sum(_LOG_HIGH[byte ^ key] for byte in self.high[column])
        if column == 0:
            value += sum(BYTE_LOGPROB[byte ^ key] for byte in self.first)
        return value

    def pair(self, column: int, first: int, second: int) -> float:
        """Log-likelihood of the character transitions from column ``column`` (key byte ``first``) onwards."""
        left, right = self.pairs[column]
        return sum(_PAIR_ROWS[a ^ first][b ^ second] for a, b in zip(left, right))


def _xor_scaled_table(key: int, wide: bool) -> bytes:
    source = _HIGH_SCALED if wide else _TEXT_SCALED
    return bytes(source[value ^ key] for value in range(256))


_XOR_SCALED = (tuple(_xor_scaled_table(key, False) for key in range(256)),
               tuple(_xor_scaled_table(key, True) for key in range(256)))


def _xor_scaled(key: int, wide: bool) -> bytes:
    return _XOR_SCALED[wide][key]


def _cycles(length: int, step: int) -> List[List[int]]:
    """The columns linked by character transitions (column j -> j + step), as cycles."""
    seen: Set[int] = set()
    cycles = []
    for start in range(length):
        if start in seen:
            continue
        cycle = []
        column = start
        while column not in seen:
            seen.add(column)
            cycle.append(column)
            column = (column + step) % length
        cycles.append(cycle)
    return cycles


def _solve_cycle(columns: _Columns, cycle: Sequence[int], choices: Mapping[int, Sequence[int]]
                 ) -> List[Tuple[float, Tuple[int, ...]]]:
    """Best key bytes for a cycle of columns: one dynamic program per choice of its first key byte, best first."""
    pair_cache: Dict[Tuple[int, int, int], float] = {}

    def pair(column: int, first: int, second: int) -> float:
        cache_key = (column, first, second)
        if cache_key not in pair_cache:
            pair_cache[cache_key] = columns.pair(column, first, second)
        return pair_cache[cache_key]

    head = cycle[0]
    results: List[Tuple[float, Tuple[int, ...]]] = []
    if len(cycle) == 1:
        for key in choices[head]:
            results.append((columns.unary(head, key) + pair(head, key, key), (key,)))
    else:
        unary = {column: {key: columns.unary(column, key) for key in choices[column]} for column in cycle}
        for start in choices[head]:
            paths: Dict[int, Tuple[float, Tuple[int, ...]]] = {start: (unary[head][start], (start,))}
            for previous, column in zip(cycle, cycle[1:]):
                following: Dict[int, Tuple[float, Tuple[int, ...]]] = {}
                for key in choices[column]:
                    value, path = max(((total + pair(previous, last, key), route)
                                       for last, (total, route) in paths.items()), key=lambda item: item[0])
                    following[key] = (value + unary[column][key], path + (key,))
                paths = following
            tail = cycle[-1]
            value, path = max(((total + pair(tail, last, start), route) for last, (total, route) in paths.items()),
                              key=lambda item: item[0])
            results.append((value, path))
    results.sort(key=lambda item: (-item[0], item[1]))
    return results


def _solve(samples: Sequence[bytes], length: int, fixed: Mapping[int, int], wide: bool
           ) -> Tuple[List[bytes], Dict[int, List[int]]]:
    """The best few keys of ``length`` bytes under one plaintext model, and the key bytes to refine them with."""
    columns = _Columns(samples, length, wide)
    choices = {column: [fixed[column]] if column in fixed else columns.solver_choices(column)
               for column in range(length)}
    refine = {column: [fixed[column]] if column in fixed else columns.refine_choices(column)
              for column in range(length)}
    solved = [_solve_cycle(columns, cycle, choices) for cycle in _cycles(length, columns.step)]
    cycles = _cycles(length, columns.step)

    def key_of(picks: Sequence[int]) -> bytes:
        key = bytearray(length)
        for cycle, results, pick in zip(cycles, solved, picks):
            for column, value in zip(cycle, results[pick][1]):
                key[column] = value
        return bytes(key)

    keys = [key_of([0] * len(cycles))]
    for index, results in enumerate(solved):
        for pick in range(1, min(_KEYS_PER_SOLVE, len(results))):
            picks = [0] * len(cycles)
            picks[index] = pick
            keys.append(key_of(picks))
    unique = list(dict.fromkeys(keys))[:_KEYS_PER_SOLVE * len(cycles)]
    return unique, refine


def solve_xor_key(samples: Sequence[bytes], length: int, fixed: Optional[Mapping[int, int]] = None, *,
                  wide: bool = False) -> bytes:
    """The most text-like repeating XOR key of ``length`` bytes for ``samples`` (key restarts at every sample).

    ``fixed`` maps key positions to known key bytes; ``wide`` solves for
    UTF-16LE plaintext (zero high bytes) instead of 8-bit text.
    """
    items = _samples(samples)
    if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_KEY_LENGTH:
        raise ParseError(f"key length must be in the range 1..{MAX_KEY_LENGTH}")
    known = dict(fixed or {})
    if any(not isinstance(position, int) or not 0 <= position < length or not isinstance(value, int)
           or not 0 <= value <= 255 for position, value in known.items()):
        raise ParseError("fixed key bytes must map positions 0..length-1 to byte values")
    if not any(items):
        return bytes(known.get(column, 0) for column in range(length))
    return _solve(items, length, known, bool(wide))[0][0]


def _enough_data(heads: Sequence[bytes], length: int, fixed: Mapping[int, int], wide: bool) -> bool:
    """True when every unknown key byte decodes enough bytes to be solved.

    That is :data:`_MIN_COLUMN` bytes; for UTF-16 text a column with a high
    byte (which must decode to zero) and one more byte is enough.
    """
    for column in range(length):
        if column in fixed:
            continue
        size = sum(len(head[column::length]) for head in heads)
        if size >= _MIN_COLUMN:
            continue
        if not wide or size < 2:
            return False
        if not any((column + length * step) % 2 for head in heads for step in range(len(head[column::length]))):
            return False
    return True


def _xor_multi_keys(heads: Sequence[bytes], samples: Sequence[bytes], max_length: int, crib: bytes,
                    crib_offset: Optional[int], terminated: bool, should_cancel: Optional[Callable[[], bool]]
                    ) -> Iterator[Tuple[bytes, Dict[int, List[int]]]]:
    """``(key, candidate key bytes per column)`` for every key length and plaintext model."""
    seen: Set[bytes] = set()
    for length in range(2, max_length + 1):
        if should_cancel is not None and should_cancel():
            return
        base = _constraints(samples, length, crib, crib_offset, terminated)
        if base is None:
            continue
        models = [model for model in XOR_MODELS if _enough_data(heads, length, base, model == "wide")]
        searched = bool(crib) and crib_offset is None and len(crib) > length
        if not models and not searched:
            continue
        # a crib longer than the key fixes every key byte at each offset it may be at, however little data there is
        variants: List[Dict[int, int]] = [base] if models else []
        if searched:
            first = samples[0]
            for offset in range(min(len(first) - len(crib) + 1, MAX_CRIB_POSITIONS)):
                fixed = dict(base)
                for index, value in enumerate(crib):
                    column = (offset + index) % length
                    if fixed.setdefault(column, first[offset + index] ^ value) != first[offset + index] ^ value:
                        break
                else:
                    variants.append(fixed)
        for fixed in variants:
            if should_cancel is not None and should_cancel():
                return
            if len(fixed) == length:
                solutions = [(bytes(fixed[column] for column in range(length)),
                              {column: [value] for column, value in fixed.items()})]
            else:
                solutions = []
                for model in models:
                    keys, choices = _solve(heads, length, fixed, model == "wide")
                    solutions.extend((key, choices) for key in keys)
            for key, choices in solutions:
                if key not in seen:
                    seen.add(key)
                    yield key, choices


def _refine(key: bytes, heads: Sequence[bytes], choices: Mapping[int, Sequence[int]],
            should_cancel: Optional[Callable[[], bool]]) -> bytes:
    """Steepest ascent: make the best single key-byte change (among each column's candidates) while one helps.

    The output is judged by its plausibility score (without cutting it at a
    terminator, which a wrong key could exploit); equal scores are decided by
    the text log-likelihood.  Taking the best change of all columns, not the
    first one that helps, keeps one lucky column from leading the search
    away from a key that is a single byte off.
    """
    def score_of(candidate: bytes) -> float:
        outputs = [ciphers.xor_multi(head, candidate) for head in heads]
        return sum(score_plaintext(output.rstrip(b"\x00")) for output in outputs) / len(outputs)

    def likelihood_of(candidate: bytes) -> float:
        total = 0.0
        for head in heads:
            output = ciphers.xor_multi(head, candidate)
            if output:
                total += BYTE_LOGPROB[output[0]] + sum(_PAIR_ROWS[a][b] for a, b in zip(output, output[1:]))
        return total

    best = bytes(key)
    best_score = score_of(best)
    for _ in range(_REFINE_STEPS):
        move: Optional[bytes] = None
        move_score = best_score
        move_likelihood: Optional[float] = None
        for column, values in sorted(choices.items()):
            if len(values) < 2:
                continue
            if should_cancel is not None and should_cancel():
                return best
            for value in values:
                if value == best[column]:
                    continue
                trial = best[:column] + bytes((value,)) + best[column + 1:]
                score = score_of(trial)
                if score < move_score:
                    continue
                if score == move_score:
                    # a tie: the more likely text wins (against the current key only when it is more likely too)
                    if move_likelihood is None:
                        move_likelihood = likelihood_of(move if move is not None else best)
                    likelihood = likelihood_of(trial)
                    if likelihood <= move_likelihood:
                        continue
                    move_likelihood = likelihood
                else:
                    move_likelihood = None
                move, move_score = trial, score
        if move is None:
            break
        best, best_score = move, move_score
    return best


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------

def _check_families(families: Sequence[str]) -> Tuple[str, ...]:
    if isinstance(families, str) or not isinstance(families, (list, tuple)):
        raise ParseError("families must be a list of family names")
    seen: List[str] = []
    for family in families:
        if not isinstance(family, str) or family not in FAMILIES:
            raise ParseError(f"unknown brute-force family {family!r}; expected one of {', '.join(FAMILIES)}")
        if family not in seen:
            seen.append(family)
    return tuple(seen)


def _int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ParseError(f"{name} must be an integer in the range {low}..{high}")
    return value


def _pipeline(value: object, name: str) -> Optional[TransformPipeline]:
    if value is None or isinstance(value, TransformPipeline):
        return value or None
    raise ParseError(f"{name} must be a TransformPipeline or None")


class _Scorer:
    """Turns raw outputs into (aggregated score, cut outputs, per-string scores)."""

    def __init__(self, terminator: str, post: Optional[TransformPipeline], aggregate: str) -> None:
        self.terminator = terminator
        self.post = post
        self.aggregate = aggregate
        # bytes scored since cancellation was last polled; set once a poll inside a scoring found it requested
        self._unpolled = 0
        self.cancelled = False

    def _stop(self, size: int, should_cancel: Optional[Callable[[], bool]]) -> bool:
        """Poll ``should_cancel`` about every :data:`_SCORE_POLL_BYTES` scored bytes (scoring many strings is slow)."""
        if should_cancel is None:
            return False
        if self.cancelled:
            return True
        self._unpolled += size + 1
        if self._unpolled < _SCORE_POLL_BYTES:
            return False
        self._unpolled = 0
        self.cancelled = self.cancelled or bool(should_cancel())
        return self.cancelled

    def _cut(self, output: bytes) -> Tuple[float, bytes]:
        if self.terminator != "auto":
            cut = terminate(output, self.terminator)
            return score_plaintext(cut), cut
        narrow = terminate(output, "nul")
        wide = terminate(output, "wnul")
        best = (score_plaintext(narrow), narrow)
        if wide != narrow:
            best = max(best, (score_plaintext(wide), wide), key=lambda item: item[0])
        return best

    def __call__(self, outputs: Sequence[bytes], prefilter: bool,
                 should_cancel: Optional[Callable[[], bool]] = None) -> Optional[Tuple[float, Tuple[bytes, ...],
                                                                                       Tuple[float, ...]]]:
        """Score ``outputs``; with ``should_cancel``, None also when cancellation is requested meanwhile."""
        if self.post is not None:
            try:
                outputs = [self.post.apply(output) for output in outputs]
            except DecoderError:
                return None
        if prefilter:
            total = sum(len(output) for output in outputs)
            junk = sum(len(output.translate(None, _TEXTISH)) for output in outputs)
            if not total or junk > (1.0 - _PREFILTER_SHARE) * total:
                return None
        cuts = []
        for output in outputs:
            if self._stop(len(output), should_cancel):
                return None
            cuts.append(self._cut(output))
        scores = tuple(score for score, _ in cuts)
        if not any(cut for _, cut in cuts):
            return None
        value = min(scores) if self.aggregate == "min" else sum(scores) / len(scores)
        return round(value, 6), tuple(cut for _, cut in cuts), scores


def brute_force(data: bytes, families: Sequence[str] = DEFAULT_FAMILIES, *, top: int = 10,
                terminator: str = "none", sample: int = DEFAULT_SAMPLE,
                should_cancel: Optional[Callable[[], bool]] = None, pre: Optional[TransformPipeline] = None,
                post: Optional[TransformPipeline] = None, max_key_length: int = DEFAULT_MAX_KEY_LENGTH,
                crib: bytes = b"", crib_offset: Optional[int] = None, terminated: bool = False) -> List[Candidate]:
    """The ``top`` most plausible decodings of ``data`` over the given cipher families.

    ``pre`` runs once on ``data`` (a failure raises its :class:`DecoderError`),
    ``post`` after every candidate (candidates it rejects are skipped).
    ``should_cancel`` is polled regularly; when it returns True the search
    stops and the best candidates found so far are returned.
    """
    data = as_bytes(data)
    if len(data) > MAX_INPUT_BYTES:
        raise ParseError(f"brute force input is limited to {MAX_INPUT_BYTES} bytes, got {len(data)}")
    return brute_force_many([data], families, top=top, terminator=terminator, sample=sample,
                            should_cancel=should_cancel, pre=pre, post=post, max_key_length=max_key_length,
                            crib=crib, crib_offset=crib_offset, terminated=terminated)


def brute_force_many(samples: Sequence[bytes], families: Sequence[str] = DEFAULT_FAMILIES, *, top: int = 10,
                     terminator: str = "none", sample: int = DEFAULT_SAMPLE, aggregate: str = "mean",
                     should_cancel: Optional[Callable[[], bool]] = None, pre: Optional[TransformPipeline] = None,
                     post: Optional[TransformPipeline] = None, max_key_length: int = DEFAULT_MAX_KEY_LENGTH,
                     crib: bytes = b"", crib_offset: Optional[int] = None,
                     terminated: bool = False, skipped: Optional[List[Tuple[int, str]]] = None) -> List[Candidate]:
    """Rank keys by their mean (or minimum) score over several encrypted strings.

    Every key is applied to every string; a key that decodes all of them to
    text wins over one that decodes a single string by chance.  Arguments as
    :func:`brute_force`; with ``pre`` the strings it cannot process are left
    out (all failing raises :class:`ParseError`), and so are empty strings.
    Each left-out string is appended to the list ``skipped`` (when given) as
    ``(index in samples, reason)``; :attr:`Candidate.indices` maps the
    outputs back to the samples.
    """
    if isinstance(samples, (bytes, bytearray, str)) or not isinstance(samples, (list, tuple)):
        raise ParseError("samples must be a list of byte strings")
    if len(samples) > MAX_SAMPLES:
        raise ParseError(f"at most {MAX_SAMPLES} strings can be brute-forced together")
    items = [as_bytes(item) for item in samples]
    if sum(len(item) for item in items) > MAX_INPUT_BYTES:
        raise ParseError(f"brute force input is limited to {MAX_INPUT_BYTES} bytes in total")
    chosen = _check_families(families)
    top = _int(top, "top", 1, MAX_TOP)
    sample = _int(sample, "sample", 1, MAX_INPUT_BYTES)
    max_key_length = _int(max_key_length, "max_key_length", 2, MAX_KEY_LENGTH)
    if not isinstance(terminator, str) or terminator not in TERMINATORS:
        raise ParseError(f"unknown terminator {terminator!r}")
    if aggregate not in AGGREGATES:
        raise ParseError(f"aggregate must be one of {', '.join(AGGREGATES)}")
    pre = _pipeline(pre, "pre")
    post = _pipeline(post, "post")
    crib = as_bytes(crib, "crib")
    if crib_offset is not None:
        crib_offset = _int(crib_offset, "crib_offset", 0, MAX_INPUT_BYTES)
    if not isinstance(terminated, bool):
        raise ParseError("terminated must be true or false")
    if skipped is not None and not isinstance(skipped, list):
        raise ParseError("skipped must be a list or None")
    left_out: List[Tuple[int, str]] = []
    kept = list(range(len(items)))
    if pre is not None:
        processed = []
        kept = []
        total = 0
        for index, item in enumerate(items):
            try:
                output = pre.apply(item)
            except DecoderError as exc:
                left_out.append((index, f"the pre-recipe failed: {exc}"))
                continue
            total += len(output)
            if total > MAX_PRE_OUTPUT_BYTES:  # checked as it grows: a decompressing recipe can expand the input
                raise ParseError(f"the pre-recipe output is limited to {MAX_PRE_OUTPUT_BYTES} bytes in total")
            processed.append(output)
            kept.append(index)
        if left_out and not processed:
            raise ParseError(left_out[0][1])
        items = processed
    empty = "the pre-recipe output is empty" if pre is not None else "the string is empty"
    left_out.extend((index, empty) for index, item in zip(kept, items) if not item)
    kept = [index for index, item in zip(kept, items) if item]
    items = [item for item in items if item]
    if skipped is not None:
        skipped.extend(sorted(left_out))
    if not items:
        return []
    indices = tuple(kept)
    heads = [item[:sample] for item in items]
    scorer = _Scorer(terminator, post, aggregate)
    penalty = _KeyPenalty(items, crib, terminated, post is None)
    ranked: List[_Ranked] = []
    # a fixed-size digest per candidate's outputs, not the outputs themselves (candidates x sampled bytes)
    seen: Set[bytes] = set()
    order = 0

    def offer(steps: Steps, outputs: Tuple[bytes, ...], family: str, prefilter: bool = True) -> None:
        digest = _outputs_digest(outputs)
        if digest in seen:
            return
        seen.add(digest)
        result = scorer(outputs, prefilter, should_cancel)
        if result is not None:
            ranked.append((result[0], penalty(steps, outputs, result[1]), order, steps, family))

    def offer_xor_key(key: bytes, known: Dict[bytes, Optional[_Scored]]) -> None:
        """Offer a repeating XOR key, with the score the key search already computed when there is one."""
        steps = _xor_multi_steps(key)
        if key not in known:
            offer(steps, tuple(ciphers.xor_multi(head, key) for head in heads), "xor_multi", False)
            return
        scored = known[key]
        if scored is None or scored[0] in seen:
            return
        digest, score, cost = scored
        seen.add(digest)
        ranked.append((score, cost, order, steps, "xor_multi"))

    for family in chosen:
        if family == "xor_multi":
            order = _search_xor_multi(heads, items, max_key_length, crib, crib_offset, terminated, should_cancel,
                                      scorer, penalty, offer_key=offer_xor_key, order=order)
            if scorer.cancelled:
                return _finish(items, ranked, top, scorer, penalty, _cancelled, indices)
            continue
        for steps, outputs in _enumerate(family, heads):
            order += 1
            if should_cancel is not None and order % _CANCEL_EVERY == 0 and should_cancel():
                # already cancelled: only the best candidate is decoded in full
                return _finish(items, ranked, top, scorer, penalty, _cancelled, indices)
            offer(steps, outputs, family)
            if scorer.cancelled:  # requested while the candidate was scored
                return _finish(items, ranked, top, scorer, penalty, _cancelled, indices)
    return _finish(items, ranked, top, scorer, penalty, should_cancel, indices)


def _cancelled() -> bool:
    return True


def _outputs_digest(outputs: Sequence[bytes]) -> bytes:
    """A 128-bit digest of a candidate's outputs (length-prefixed, so different splits never collide)."""
    digest = hashlib.blake2b(digest_size=16, usedforsecurity=False)
    for item in outputs:
        digest.update(len(item).to_bytes(8, "little"))
        digest.update(item)
    return digest.digest()


# (score, penalty, order, steps, family) of a candidate scored on the sample prefixes
_Ranked = Tuple[float, float, int, Steps, str]
# (digest of the outputs, score, penalty) of a repeating XOR key scored on the sample prefixes
_Scored = Tuple[bytes, float, float]


def _xor_multi_steps(key: bytes) -> Steps:
    return ({"name": "xor_multi", "key": key.hex(), "offset": 0},)


class _KeyPenalty:
    """Ranking penalty of repeating XOR keys (0 for every other family).

    ``KEY_LENGTH_PENALTY * fitted ** 2 / kept``: ``kept`` is the number of
    decoded bytes left after the terminator cut (a key that decodes only a
    short prefix before a NUL has fitted few bytes), ``fitted`` the number of
    key bytes the output does not pin down by itself.  Pinned are the key
    bytes of columns whose UTF-16 high bytes all decode to zero, the key bytes
    under a decoded ``crib`` and, with ``terminated``, the key bytes that
    decode the last byte of a string to NUL.  With a ``post`` recipe the
    output is not the XOR output and every key byte counts as fitted.
    """

    def __init__(self, items: Sequence[bytes], crib: bytes, terminated: bool, exact: bool) -> None:
        self.ends = [(len(item) - 1, item[-1]) for item in items if item] if terminated else []
        self.crib = crib
        self.exact = exact

    def pinned(self, key: bytes, raws: Sequence[bytes], cuts: Sequence[bytes]) -> Set[int]:
        """Key positions the decoded output pins down by itself."""
        length = len(key)
        zeros = [0] * length
        others = [0] * length
        for raw, kept in zip(raws, cuts):
            for position in range(1, min(len(kept), len(raw)), 2):
                if raw[position]:
                    others[position % length] += 1
                else:
                    zeros[position % length] += 1
        pinned = {column for column in range(length) if zeros[column] and not others[column]}
        pinned.update(position % length for position, last in self.ends if last ^ key[position % length] == 0)
        if self.crib and raws:
            found = raws[0].find(self.crib)
            if found >= 0:
                pinned.update((found + index) % length for index in range(min(len(self.crib), length)))
        return pinned

    def __call__(self, steps: Steps, raws: Sequence[bytes], cuts: Sequence[bytes]) -> float:
        config = steps[0]
        if config["name"] != "xor_multi":
            return 0.0
        key = bytes.fromhex(config["key"])
        fitted = len(key) - len(self.pinned(key, raws, cuts)) if self.exact else len(key)
        return round(KEY_LENGTH_PENALTY * fitted ** 2 / max(1, sum(len(kept) for kept in cuts)), 6)


def _search_xor_multi(heads: Sequence[bytes], items: Sequence[bytes], max_length: int, crib: bytes,
                      crib_offset: Optional[int], terminated: bool, should_cancel: Optional[Callable[[], bool]],
                      scorer: "_Scorer", penalty: _KeyPenalty,
                      offer_key: Callable[[bytes, Dict[bytes, Optional[_Scored]]], None], order: int) -> int:
    # the score of every key ranked here, so that offering it does not score all the strings again
    known: Dict[bytes, Optional[_Scored]] = {}

    def rank(key: bytes) -> float:
        outputs = tuple(ciphers.xor_multi(head, key) for head in heads)
        result = scorer(outputs, False, should_cancel)
        if result is None:
            if not scorer.cancelled:
                known[key] = None
            return -1.0
        cost = penalty(_xor_multi_steps(key), outputs, result[1])
        known[key] = (_outputs_digest(outputs), result[0], cost)
        return result[0] - cost

    def stop() -> bool:
        """Cancellation, polled between steps: once requested, only the keys already scored are offered."""
        if not scorer.cancelled and should_cancel is not None and should_cancel():
            scorer.cancelled = True
        return scorer.cancelled

    solved: List[Tuple[float, bytes, Dict[int, List[int]]]] = []
    for key, choices in _xor_multi_keys(heads, items, max_length, crib, crib_offset, terminated, should_cancel):
        value = rank(key)
        if scorer.cancelled:
            break
        solved.append((value, key, choices))
    solved.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    # refine the best ranked keys and the best key of each length the index of coincidence favours
    # (not once cancelled, which the key search may have seen without saying so)
    cancelled = stop()
    favoured = [] if cancelled else \
        [length for length, _ in estimate_key_lengths(heads, max_length) if length > 1][:_REFINE_FAVOURED]
    refine = set() if cancelled else set(range(min(_REFINE_LENGTHS, len(solved))))
    for length in favoured:
        first = next((index for index, item in enumerate(solved) if len(item[1]) == length), None)
        if first is not None:
            refine.add(first)
    # the refinement scores every trial key: on many strings, a sample of them is enough
    sample: List[bytes] = []
    for head in heads:
        if sum(len(item) for item in sample) >= _REFINE_SAMPLE_BYTES:
            break
        sample.append(head)
    keys: List[bytes] = []
    refined: Set[bytes] = set()
    best_refined = -1.0
    for index, (value, key, choices) in enumerate(solved):
        # once a refined key reads well, keys far below it are not worth refining
        hopeless = best_refined >= _REFINE_GOOD and value < best_refined - _REFINE_REACH
        if (index in refine and not hopeless and _period(key) not in refined
                and (should_cancel is None or not should_cancel())):
            refined.add(_period(key))
            better = _refine(key, sample, choices, should_cancel)
            best_refined = max(best_refined, rank(better))
            keys.append(_period(better))
        keys.append(_period(key))
    for key in dict.fromkeys(keys):
        if len(key) > 1:
            if key not in known and stop():
                continue  # cancelled: scoring it would read every string again
            order += 1
            offer_key(key, known)
    return order


def _finish(items: Sequence[bytes], ranked: List[_Ranked], top: int, scorer: _Scorer,
            penalty: _KeyPenalty, should_cancel: Optional[Callable[[], bool]] = None,
            indices: Tuple[int, ...] = ()) -> List[Candidate]:
    """Decode the best ``top`` candidates in full, score them again and rank them by score minus penalty.

    Once one candidate is decoded, ``should_cancel`` is polled before each
    further one; when it returns True the candidates decoded so far are kept.
    """
    ranked.sort(key=lambda item: (-(item[0] - item[1]), item[2]))
    results: List[Tuple[float, int, Candidate]] = []
    for _, _, order, steps, family in ranked[:top]:
        if results and should_cancel is not None and should_cancel():
            break
        raws = [_apply_steps(item, steps) for item in items]
        rescored = scorer(raws, False)
        if rescored is None:
            continue
        score, outputs, per_string = rescored
        frozen = tuple(MappingProxyType(dict(config)) for config in steps)
        kind = family if len(steps) > 1 else ""
        cost = penalty(steps, raws, outputs)
        results.append((score - cost, order, Candidate(frozen, outputs[0], score, outputs, kind, per_string, cost,
                                                         indices)))
    results.sort(key=lambda item: (-item[0], item[1]))
    return [candidate for _, _, candidate in results]
