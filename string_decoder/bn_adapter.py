"""Binary Ninja glue for String Decoder.

This is the only module besides ``plugin.py`` that imports ``binaryninja``.
It reads encoded bytes and call arguments from a ``BinaryView``, hands them to
the core, and writes results back: comments, optional call-site highlights,
tags, symbols and in-place patches, plus metadata records of everything it
annotated (so the annotations can be removed again), of the last results (for
export) and of the decoded strings (for the inline string recognizer).
"""

from __future__ import annotations

import collections
import contextlib
import json
import os
import re
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja
from binaryninja import HighlightStandardColor, RegisterValueType

from .core import table as _table
from .core.engine import DecodeOutcome, decode_bytes, encoded_length, make_outcome, patch_payload
from .core.errors import DecoderError, ParseError
from .core.extract import (
    DEFAULT_MAX_LENGTH, MAX_STRING_BYTES, Extracted, effective_terminator, extract, window_offset, window_size,
)
from .core.pipeline import TransformPipeline
from .core.refs import ArgRef, MemRef, Ref, format_ref
from .core.report import DEFAULT_PREFIX, MAX_PREVIEW, comment_line, escape_text, merge_comment, strip_comment
from .core.scoring import DEFAULT_THRESHOLD
from .core.table import (
    DECODED_SPLIT_KINDS, SPLIT_KINDS, TerminatedSplitter, entry_size, parse_entry, split_blob, split_terminated,
)

__all__ = [
    "LOGGER_NAME",
    "METADATA_KEY",
    "RESULTS_KEY",
    "DECODED_KEY",
    "BINDINGS_KEY",
    "INPUTS_KEY",
    "TAG_TYPE",
    "STATE_FORMAT",
    "STATE_VERSION",
    "MAX_READ_BYTES",
    "MAX_CALL_SITES",
    "MAX_COUNTED_CALL_SITES",
    "MAX_RUN_OUTPUT_BYTES",
    "StringSource",
    "CallOptions",
    "TableSpec",
    "Decoded",
    "CallSite",
    "ArgValue",
    "ApplyOptions",
    "ApplyResult",
    "ClearResult",
    "log",
    "profiles_path",
    "read_bytes",
    "read_pointer",
    "read_string",
    "resolver",
    "decode_range",
    "decode_at",
    "decode_selection_table",
    "call_sites",
    "count_call_sites",
    "argument_info",
    "argument_value",
    "stack_bytes",
    "called_function",
    "referenced_address",
    "decode_call_sites",
    "decode_table_calls",
    "call_site_strings",
    "apply_results",
    "load_record",
    "count_annotations",
    "clear_annotations",
    "clear_annotations_report",
    "result_records",
    "load_results",
    "results_truncated",
    "load_bindings",
    "store_binding",
    "load_inputs",
    "store_inputs",
    "decoded_string_at",
]

LOGGER_NAME = "String Decoder"
METADATA_KEY = "string_decoder.annotations"
RESULTS_KEY = "string_decoder.results"
DECODED_KEY = "string_decoder.decoded"
BINDINGS_KEY = "string_decoder.bindings"
INPUTS_KEY = "string_decoder.inputs"
TAG_TYPE = "Decoded string"
TAG_ICON = "\U0001f513"
#: Per-view state is stored as versioned JSON text: ``{"format": STATE_FORMAT, "version": STATE_VERSION, "data": ...}``.
STATE_FORMAT = "string-decoder-state"
STATE_VERSION = 1
PROFILES_DIRECTORY = "string-decoder"
PROFILES_FILE = "profiles.json"
MAX_READ_BYTES = 16 * 1024 * 1024
MAX_CALL_SITES = 100_000
#: Most callers read to count the calls shown in a dialog title (on the UI thread); beyond it "at least N".
MAX_COUNTED_CALL_SITES = 1000
#: The dialog count reads at most this many times the call limit in caller references (thunk and duplicate
#: references included) before it gives up with "at least N".
_COUNT_REFS_FACTOR = 4
MAX_RECORDED = 500_000
MAX_STORED_RESULTS = 20_000
MAX_STORED_OUTPUT = 64 * 1024
#: Text and output hex kept in full in the stored results; later records keep only a preview.
MAX_STORED_BYTES = 64 * 1024 * 1024
STORED_TRUNCATED_WARNING = "stored output truncated (results size limit)"
MAX_DECODED_TEXT = 4096
MAX_CACHED_VIEWS = 8
MAX_REANALYZE = 2000
MAX_TABLE_BLOB = 1 << 20
#: Encoded bytes, decoded bytes and text that one run (call sites, table lookups, a table selection, the
#: re-run of bound decoders) keeps over all its results; later strings are reported as not decoded.
MAX_RUN_OUTPUT_BYTES = 256 * 1024 * 1024
#: Decoded table blobs a run of table lookups keeps (one per resolved placeholder key; older ones are decoded again).
MAX_CACHED_BLOBS = 8
MAX_WRAPPER_DEPTH = 2
MAX_THUNK_DEPTH = 4
MAX_STACK_BYTES = 4096
MAX_KEY_READ = 1 << 16
PROGRESS_EVERY = 16
_EXPAND_POLL_EVERY = 1024
# how a wrapper expansion ended
_EXPANDED, _TRUNCATED, _CANCELLED = 0, 1, 2
_CONSTANT_TYPES = frozenset({
    RegisterValueType.ConstantValue, RegisterValueType.ConstantPointerValue, RegisterValueType.ConstantDataValue,
    RegisterValueType.ConstantDataZeroExtendValue, RegisterValueType.ConstantDataSignExtendValue,
    RegisterValueType.ImportedAddressValue,
})
_CALL_OPERATIONS = frozenset({"MLIL_CALL", "MLIL_CALL_SSA", "MLIL_TAILCALL", "MLIL_TAILCALL_SSA", "MLIL_CALL_UNTYPED",
                              "MLIL_TAILCALL_UNTYPED"})
_CONST_OPERATIONS = frozenset({"MLIL_CONST", "MLIL_CONST_PTR"})
_SYMBOL_CHARS = re.compile(r"[^A-Za-z0-9]+")
# characters of decoded text that one regex call converts into symbol words (never the whole text at once)
_SYMBOL_WINDOW = 4096

Progress = Callable[[int, int], None]
ShouldCancel = Callable[[], bool]


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the String Decoder logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def profiles_path() -> Optional[str]:
    """``<BN user directory>/string-decoder/profiles.json`` (None when BN reports no user directory)."""
    try:
        directory = binaryninja.user_directory()
    except Exception:  # pragma: no cover - defensive: core not initialised
        directory = None
    if not directory:
        return None
    return os.path.join(directory, PROFILES_DIRECTORY, PROFILES_FILE)


def _enum_name(value: Any) -> str:
    return str(getattr(value, "name", value))


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StringSource:
    """How an encoded string is stored (see :mod:`.core.extract`)."""

    layout: str = "cstring"
    length: Optional[int] = None
    max_length: int = DEFAULT_MAX_LENGTH
    unit: int = 1
    delta: int = 0


@dataclass(frozen=True)
class Decoded:
    """A decode outcome plus where it came from.

    ``outcome.address`` is the string location, ``data_address`` where its
    encoded bytes start (after a length prefix), ``call_site``/``function``
    the call that passed it, when there is one.
    """

    outcome: DecodeOutcome
    data_address: Optional[int] = None
    call_site: Optional[int] = None
    function: Any = None
    recipe: str = ""


def _failed(address: Optional[int], message: str, source: bytes = b"") -> DecodeOutcome:
    return DecodeOutcome(address, source, b"", 0.0, False, "", "binary", message)


def _size_text(size: int) -> str:
    return f"{size >> 20} MiB" if size and size % (1 << 20) == 0 else f"{size} bytes"


def _retained_size(outcome: DecodeOutcome) -> int:
    """The encoded bytes, decoded bytes and text that ``outcome`` holds (``output`` once when it is ``full_output``)."""
    output = 0 if outcome.output is outcome.full_output else len(outcome.output)
    return len(outcome.source) + len(outcome.full_output) + output + len(outcome.text)


class _OutputBudget:
    """What one run keeps over all its results: at most :data:`MAX_RUN_OUTPUT_BYTES` (read when it is created).

    Every outcome a run keeps passes through :meth:`keep`, which charges it
    once (an outcome shared by several sites, such as an entry of a decoded
    table blob, is charged the first time only).  The outcome that would go
    over the limit is replaced by a failed one that holds no data, and the
    budget is then ``exhausted``: the run stops decoding and gives every
    remaining site or entry :meth:`skipped`.  One budget may span several
    runs, as when bound decoders are re-run.
    """

    def __init__(self) -> None:
        self.limit = MAX_RUN_OUTPUT_BYTES
        self.used = 0
        self.exhausted = False
        #: report notes of other limits the run reached (more call sites than are decoded)
        self.limit_notes: List[str] = []
        # by id(); holding the outcome keeps its id from being reused by a later one
        self._kept: Dict[int, DecodeOutcome] = {}

    def keep(self, outcome: DecodeOutcome) -> DecodeOutcome:
        """``outcome`` when it fits in the budget (charged once), otherwise a failed outcome without data."""
        if id(outcome) in self._kept:
            return outcome
        size = _retained_size(outcome)
        if self.used + size > self.limit:
            if not self.exhausted:
                self.exhausted = True
                log("warn", f"the decoded output of this run reached the limit of {_size_text(self.limit)}; "
                            "the remaining strings were not decoded")
            return _failed(outcome.address,
                           f"not kept: the decoded output of one run is limited to {_size_text(self.limit)}")
        self.used += size
        self._kept[id(outcome)] = outcome
        return outcome

    def skipped(self, address: Optional[int] = None) -> DecodeOutcome:
        """The failed outcome of a string left undecoded because the budget is exhausted."""
        return _failed(address, f"not decoded: this run reached the decoded-output limit of {_size_text(self.limit)}")

    def note(self) -> Optional[str]:
        """A report note when the budget ran out, otherwise None."""
        if not self.exhausted:
            return None
        return (f"The decoded output of this run reached the limit of {_size_text(self.limit)}; the string that "
                "went over it and all later ones were not decoded.")


def read_bytes(bv: Any, address: int, length: int) -> bytes:
    """Up to ``length`` bytes at ``address`` (capped at :data:`MAX_READ_BYTES`; short or empty when unmapped)."""
    if length <= 0 or address < 0:
        return b""
    try:
        data = bv.read(address, min(length, MAX_READ_BYTES))
    except Exception:
        return b""
    return bytes(data) if data else b""


def _pointer_size(bv: Any) -> int:
    size = getattr(bv, "address_size", 8)
    return size if size in (1, 2, 4, 8) and not isinstance(size, bool) else 8


def _endian(bv: Any) -> str:
    return "big" if _enum_name(getattr(bv, "endianness", "")).lower().startswith("big") else "little"


def read_pointer(bv: Any, address: int) -> Optional[int]:
    """The pointer-sized integer at ``address`` in the view's byte order, or None when unreadable."""
    size = _pointer_size(bv)
    data = read_bytes(bv, address, size)
    if len(data) < size:
        return None
    return int.from_bytes(data, _endian(bv))  # type: ignore[arg-type]


def _extract(buffer: bytes, source: StringSource) -> Extracted:
    return extract(buffer, source.layout, length=source.length, max_length=source.max_length, unit=source.unit,
                   delta=source.delta)


def read_string(bv: Any, address: int, source: StringSource) -> Extracted:
    """Locate the encoded string at ``address`` (raises :class:`ParseError`).

    The returned ``offset`` counts from the start of the read window, which
    is ``address + window_offset(layout)``.
    """
    size = window_size(source.layout, source.length, source.max_length)
    start = address + window_offset(source.layout)
    buffer = read_bytes(bv, start, size)
    if not buffer:
        raise ParseError(f"no readable bytes at 0x{max(start, 0):x}")
    return _extract(buffer, source)


def _truncation_warning(found: Extracted, source: StringSource) -> Tuple[str, ...]:
    if found.complete:
        return ()
    return (f"no terminator within {source.max_length} bytes: the string may be truncated",)


class _ArgsUnavailable:
    def constant(self, index: int) -> Optional[int]:
        raise ParseError(f"$arg{index} only has a value when strings are decoded at call sites")


def resolver(bv: Any, args: Any = None) -> Callable[[Ref, Any], Any]:
    """A placeholder resolver: ``$argN`` from ``args.constant(N)``, ``@ADDRESS:LENGTH`` read from ``bv``."""
    source = args if args is not None else _ArgsUnavailable()

    def number(value: Any, what: str) -> int:
        if isinstance(value, ArgRef):
            resolved = source.constant(value.index)
            if resolved is None:
                raise ParseError(f"{what} {value} is not a constant at this call")
            return resolved
        return value

    def resolve(ref: Ref, param: Any) -> Any:
        if isinstance(ref, ArgRef):
            return number(ref, "argument")
        if isinstance(ref, MemRef):
            address = number(ref.address, "the address argument")
            length = number(ref.length, "the length argument")
            if not 1 <= length <= MAX_KEY_READ:
                raise ParseError(f"{format_ref(ref)}: length {length} is outside 1..{MAX_KEY_READ}")
            data = read_bytes(bv, address, length)
            if len(data) < length:
                raise ParseError(f"{format_ref(ref)}: only {len(data)} of {length} bytes at 0x{address:x} are readable")
            return data
        raise ParseError(f"cannot resolve {format_ref(ref)}")  # pragma: no cover - data[] is resolved by the step

    return resolve


def _bind(bv: Any, pipeline: TransformPipeline, args: Any = None) -> TransformPipeline:
    if not pipeline.placeholders:
        return pipeline
    return pipeline.bind(resolver(bv, args))


def decode_range(bv: Any, start: int, length: int, pipeline: TransformPipeline, *,
                 threshold: float = DEFAULT_THRESHOLD, terminator: str = "none",
                 should_cancel: Optional[ShouldCancel] = None) -> Decoded:
    """Decode the bytes ``[start, start + length)``.

    ``should_cancel`` is polled by the slow steps of the pipeline; a cancelled
    decode is a failed result whose error ends with ``cancelled``.
    """
    if length > MAX_READ_BYTES:
        return Decoded(_failed(start, f"selection is larger than {MAX_READ_BYTES} bytes"), start)
    data = read_bytes(bv, start, length)
    if len(data) < length:
        return Decoded(_failed(start, f"only {len(data)} of {length} bytes at 0x{start:x} are readable", data), start)
    try:
        bound = _bind(bv, pipeline)
    except DecoderError as exc:
        return Decoded(_failed(start, str(exc), data), start)
    return Decoded(decode_bytes(bound, data, threshold=threshold, terminator=terminator, address=start,
                                should_cancel=should_cancel), start)


def decode_at(bv: Any, address: int, pipeline: TransformPipeline, source: StringSource, *,
              threshold: float = DEFAULT_THRESHOLD, terminator: str = "none", args: Any = None,
              should_cancel: Optional[ShouldCancel] = None) -> Decoded:
    """Locate the string at ``address`` according to ``source`` and decode it.

    The ``auto`` terminator becomes ``wnul`` for UTF-16 layouts; a string
    that ran into ``max_length`` without a terminator gets a warning.
    ``should_cancel`` as for :func:`decode_range`.
    """
    try:
        found = read_string(bv, address, source)
        bound = _bind(bv, pipeline, args)
    except DecoderError as exc:
        return Decoded(_failed(address, str(exc)))
    outcome = decode_bytes(bound, found.data, threshold=threshold,
                           terminator=effective_terminator(terminator, source.layout), address=address,
                           warnings=_truncation_warning(found, source), should_cancel=should_cancel)
    return Decoded(outcome, address + window_offset(source.layout) + found.offset)


# ---------------------------------------------------------------------------
# tables
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TableSpec:
    """A string table: ``kind`` from :data:`~.core.table.TABLE_KINDS` at ``base``.

    ``blob`` is the base address that ``offset_len`` offsets count from
    (``base`` when None); ``stride`` the record size of ``stride`` tables;
    ``length_size`` the size of the length field of record tables.
    """

    base: int
    kind: str = "pointers"
    stride: int = 0
    length_size: int = 4
    blob: Optional[int] = None


def _stopped(number: int, total: int, progress: Optional[Progress], should_cancel: Optional[ShouldCancel]) -> bool:
    """Poll ``should_cancel`` (True means stop) and report progress every :data:`PROGRESS_EVERY` entries."""
    if should_cancel is not None and should_cancel():
        return True
    if progress is not None and number % PROGRESS_EVERY == 0:
        progress(number, total)
    return False


def _entry_strings(bv: Any, spec: TableSpec, buffer: bytes, origin: int, source: StringSource, pipeline: Any,
                   threshold: float, terminator: str, *, progress: Optional[Progress] = None,
                   should_cancel: Optional[ShouldCancel] = None,
                   budget: Optional[_OutputBudget] = None) -> List[Decoded]:
    """Decode every entry of a table whose bytes are ``buffer`` (read from ``origin``).

    ``should_cancel`` is polled before every entry; when it returns True the
    entries decoded so far are returned.  The entries share ``budget`` (a new
    one when None): once it is exhausted the remaining entries are not decoded.
    A blob decoded as a whole needs no budget, as its output is at most the
    blob (the recipe must be byte-wise).
    """
    results: List[Decoded] = []
    if budget is None:
        budget = _OutputBudget()
    if spec.kind in DECODED_SPLIT_KINDS:
        entries = _decoded_entries(buffer, spec.kind, pipeline, threshold, origin, keep_empty=False,
                                   progress=progress, should_cancel=should_cancel)
        return [Decoded(item, origin + offset) for offset, item in entries]
    if spec.kind in SPLIT_KINDS:
        cut = "wnul" if spec.kind == "wnul" and terminator == "auto" else terminator
        pieces = split_blob(buffer, spec.kind, spec.stride)
        for number, (offset, data) in enumerate(pieces):
            if _stopped(number, len(pieces), progress, should_cancel):
                return results
            if budget.exhausted:
                results.append(Decoded(budget.skipped(origin + offset), origin + offset))
                continue
            outcome = decode_bytes(pipeline, data, threshold=threshold, terminator=cut, address=origin + offset)
            results.append(Decoded(budget.keep(outcome), origin + offset))
        return results
    pointer_size = _pointer_size(bv)
    size = entry_size(spec.kind, pointer_size, spec.length_size)
    count = len(buffer) // size
    if count > _table.MAX_ENTRIES:
        raise ParseError(f"a table may have at most {_table.MAX_ENTRIES} entries, got {count}")
    for number in range(count):
        if _stopped(number, count, progress, should_cancel):
            return results
        if budget.exhausted:
            results.append(Decoded(budget.skipped()))
            continue
        offset = number * size
        decoded = _record_string(bv, spec, buffer[offset:offset + size], source, pipeline, threshold, terminator)
        kept = budget.keep(decoded.outcome)
        results.append(decoded if kept is decoded.outcome else replace(decoded, outcome=kept))
    return results


def _decoded_entries(buffer: bytes, kind: str, pipeline: Any, threshold: float, origin: int,
                     keep_empty: bool, *, progress: Optional[Progress] = None,
                     should_cancel: Optional[ShouldCancel] = None,
                     lazy: bool = False) -> Any:
    """Decode a whole blob with a byte-wise pipeline, then split the decoded text at its (decoded) NULs.

    With ``should_cancel`` the entries are cut short when it returns True.
    Returns the ``(offset, outcome)`` list, or with ``lazy`` a
    :class:`_DecodedTable` that splits and scores only the entries looked up.
    """
    if lazy:
        return _DecodedTable(buffer, kind, pipeline, threshold, origin, keep_empty)
    if pipeline.alignment != 1:
        raise ParseError("splitting at encrypted separators needs a byte-wise recipe (one where decoded byte i "
                         "comes from encoded byte i)")
    full = pipeline.apply(buffer)
    width = 2 if kind == "wnul_decoded" else 1
    entries = []
    pieces = split_terminated(full, width, keep_empty=keep_empty)
    for number, (offset, plain) in enumerate(pieces):
        if _stopped(number, len(pieces), progress, should_cancel):
            break
        entries.append((offset, _decoded_piece(buffer, full, offset, plain, width, threshold, origin)))
    return entries


def _decoded_piece(buffer: bytes, full: bytes, offset: int, plain: bytes, width: int, threshold: float,
                   origin: int) -> DecodeOutcome:
    """The outcome of one piece ``plain`` at ``offset`` of the decoded blob ``full`` (``buffer`` encoded)."""
    end = offset + len(plain)
    found = width if full[end:end + width] == b"\x00" * width else 0
    return make_outcome(buffer[offset:end + found], plain, threshold=threshold, address=origin + offset,
                        full_output=full[offset:end + found], terminator_width=found, alignment=1)


class _DecodedTable:
    """A ``nul_decoded``/``wnul_decoded`` blob decoded once, split and scored lazily per looked-up index."""

    def __init__(self, buffer: bytes, kind: str, pipeline: Any, threshold: float, origin: int,
                 keep_empty: bool = True) -> None:
        if pipeline.alignment != 1:
            raise ParseError("splitting at encrypted separators needs a byte-wise recipe (one where decoded byte i "
                             "comes from encoded byte i)")
        self._buffer = buffer
        self._full = pipeline.apply(buffer)
        self._width = 2 if kind == "wnul_decoded" else 1
        self._threshold = threshold
        self._origin = origin
        self._pieces = TerminatedSplitter(self._full, self._width, keep_empty=keep_empty)
        self._outcomes: Dict[int, DecodeOutcome] = {}

    def entry(self, index: int) -> Tuple[int, DecodeOutcome]:
        piece = self._pieces.entry(index)
        if piece is None:
            raise ParseError(f"index {index} is past the {self._pieces.found} strings of the table")
        offset, plain = piece
        if index not in self._outcomes:
            self._outcomes[index] = _decoded_piece(self._buffer, self._full, offset, plain, self._width,
                                                   self._threshold, self._origin)
        return offset, self._outcomes[index]


def _record_string(bv: Any, spec: TableSpec, entry: bytes, source: StringSource, pipeline: Any, threshold: float,
                   terminator: str) -> Decoded:
    pointer, length = parse_entry(entry, spec.kind, _pointer_size(bv), spec.length_size, _endian(bv))
    if spec.kind == "offset_len":
        pointer = (spec.base if spec.blob is None else spec.blob) + pointer
    if length < 0:
        return decode_at(bv, pointer, pipeline, source, threshold=threshold, terminator=terminator)
    if not 1 <= length <= MAX_STRING_BYTES:
        return Decoded(_failed(pointer, f"table entry length {length} is outside 1..{MAX_STRING_BYTES}"))
    return decode_at(bv, pointer, pipeline, StringSource("fixed", length, max(length, source.max_length)),
                     threshold=threshold, terminator=terminator)


def decode_selection_table(bv: Any, start: int, length: int, pipeline: TransformPipeline, spec_kind: str, *,
                           stride: int = 0, length_size: int = 4, source: StringSource = StringSource(),
                           threshold: float = DEFAULT_THRESHOLD, terminator: str = "auto",
                           progress: Optional[Progress] = None,
                           should_cancel: Optional[ShouldCancel] = None,
                           budget: Optional[_OutputBudget] = None) -> List[Decoded]:
    """Decode every string in a selected table: a NUL/UTF-16-separated blob, records or a pointer array.

    At most :data:`MAX_TABLE_BLOB` bytes are read.  ``should_cancel`` is polled
    before every entry; when it returns True the entries decoded so far are
    returned.  The entries keep at most :data:`MAX_RUN_OUTPUT_BYTES` in all
    (``budget``, a new one when None).
    """
    data = read_bytes(bv, start, min(length, MAX_TABLE_BLOB))
    if len(data) < min(length, MAX_TABLE_BLOB):
        return [Decoded(_failed(start, f"only {len(data)} of {length} bytes at 0x{start:x} are readable"), start)]
    try:
        bound = _bind(bv, pipeline)
        spec = TableSpec(start, spec_kind, stride, length_size)
        return _entry_strings(bv, spec, data, start, source, bound, threshold, terminator, progress=progress,
                              should_cancel=should_cancel, budget=budget)
    except DecoderError as exc:
        return [Decoded(_failed(start, str(exc)), start)]


# ---------------------------------------------------------------------------
# call sites and arguments
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CallSite:
    """A call of the decryptor.

    For a call that reaches it through a wrapper function, ``function`` and
    ``address`` are the outer call (of the wrapper) and ``inner`` is the call
    inside the wrapper; ``via`` names the thunks and wrappers in between.
    """

    function: Any
    address: int
    inner: Optional["CallSite"] = None
    via: str = ""


@dataclass(frozen=True)
class ArgValue:
    """What is known about a call argument: a constant, a stack address or a parameter of the caller."""

    kind: str  # "const", "stack", "param" or "unknown"
    value: int = 0


_UNKNOWN = ArgValue("unknown")


def _name(func: Any) -> str:
    name = getattr(func, "name", None)
    if isinstance(name, str) and name:
        return name
    start = getattr(func, "start", None)
    return f"sub_{start:x}" if isinstance(start, int) else "?"


def _is_thunk(func: Any) -> bool:
    try:
        return bool(getattr(func, "is_thunk", False))
    except Exception:
        return False


def _add_note(notes: Optional[List[str]], note: str) -> None:
    """Append ``note`` to the report notes ``notes`` (when given) unless it is already there."""
    if notes is not None and note not in notes:
        notes.append(note)


def _read_refs(bv: Any, target: int) -> Iterator[Any]:
    """The caller references of ``target``, read one at a time; a backend failure ends the list."""
    try:
        yield from bv.get_callers(target)
    except Exception:  # pragma: no cover - defensive: analysis backend failure
        return


def _walk_call_sites(bv: Any, func: Any, follow_thunks: bool, limit: int,
                     max_refs: Optional[int] = None) -> Tuple[Dict[int, CallSite], bool]:
    """``(calls of func by address, truncated)``: at most ``limit`` calls and, with ``max_refs``, that many references.

    ``truncated`` is True only when more calls exist than were kept (a new
    call address arrives once ``limit`` are kept), or when the raw reference
    cap ``max_refs`` is exceeded.  Exactly ``limit`` calls are not a
    truncation, and thunk references or several references to one call do
    not count against ``limit``; ``max_refs`` is a separate hard cap on the
    references read (callers pass a value well above ``limit``).
    """
    sites: Dict[int, CallSite] = {}
    pending: List[Tuple[int, str, int]] = [(func.start, "", 0)]
    visited: Set[int] = set()
    seen = 0
    while pending:
        target, via, depth = pending.pop(0)
        if target in visited:
            continue
        visited.add(target)
        if max_refs is None:
            try:
                refs: Any = list(bv.get_callers(target))
            except Exception:  # pragma: no cover - defensive: analysis backend failure
                refs = []
        else:
            # read lazily: the walk stops at the first call over the limit, or one reference over the hard cap
            refs = _read_refs(bv, target)
        for ref in refs:
            seen += 1
            if max_refs is not None and seen > max_refs:
                return sites, True
            caller = getattr(ref, "function", None)
            address = getattr(ref, "address", None)
            if caller is None or isinstance(address, bool) or not isinstance(address, int):
                continue
            if follow_thunks and depth < MAX_THUNK_DEPTH and _is_thunk(caller) and caller.start != func.start:
                pending.append((caller.start, f"{via}thunk {_name(caller)}; ", depth + 1))
                continue
            if address not in sites and len(sites) >= limit:
                return sites, True
            sites.setdefault(address, CallSite(caller, address, None, via.rstrip("; ")))
    return sites, False


def call_sites(bv: Any, func: Any, follow_thunks: bool = True, *,
               notes: Optional[List[str]] = None) -> List[CallSite]:
    """Calls of ``func``, sorted by address (at most :data:`MAX_CALL_SITES`).

    With ``follow_thunks`` a caller that is a thunk (a function that only jumps
    to ``func``) is replaced by the callers of the thunk, recursively.  When
    there are more calls than the limit, the calls found first (in the order
    Binary Ninja lists the callers) are kept, a warning is logged and, when
    ``notes`` is given, a report note is added to it.
    """
    sites, truncated = _walk_call_sites(bv, func, follow_thunks, MAX_CALL_SITES)
    if truncated:
        log("warn", f"more than {MAX_CALL_SITES} call sites of {_name(func)}; only {MAX_CALL_SITES} of them "
                    "(the first Binary Ninja lists) are decoded")
        _add_note(notes, f"{_name(func)} has more than {MAX_CALL_SITES} call sites (at least {MAX_CALL_SITES + 1}); "
                         f"only {MAX_CALL_SITES} of them were decoded (the call-site limit).")
    return [sites[address] for address in sorted(sites)]


def count_call_sites(bv: Any, func: Any, limit: int = MAX_COUNTED_CALL_SITES) -> Tuple[int, bool]:
    """``(number of direct and thunk calls of func, more)`` for a dialog title, reading at most about ``limit`` callers.

    ``more`` is True when there are more than ``limit`` calls, or when more
    than :data:`_COUNT_REFS_FACTOR` x ``limit`` caller references (thunk and
    duplicate references included) had to be read: the number is then a
    lower bound.  Unlike :func:`call_sites` this does not read every caller,
    so it is cheap enough to run on the UI thread.
    """
    sites, more = _walk_call_sites(bv, func, True, limit, _COUNT_REFS_FACTOR * max(1, limit))
    return len(sites), more


def _address_mask(bv: Any) -> int:
    return (1 << (8 * _pointer_size(bv))) - 1


def _register_value(value: Any, mask: int) -> ArgValue:
    kind = getattr(value, "type", None)
    number = getattr(value, "value", None)
    if isinstance(number, bool) or not isinstance(number, int):
        return _UNKNOWN
    if kind in _CONSTANT_TYPES:
        return ArgValue("const", number & mask)
    if kind == RegisterValueType.StackFrameOffset:
        return ArgValue("stack", number)
    return _UNKNOWN


def _possible_value(values: Any, mask: int) -> ArgValue:
    kind = getattr(values, "type", None)
    if kind == RegisterValueType.InSetOfValues:
        members = getattr(values, "values", None)
        if isinstance(members, (set, frozenset, list, tuple)) and len(members) == 1:
            (member,) = tuple(members)
            if isinstance(member, int) and not isinstance(member, bool):
                return ArgValue("const", member & mask)
        return _UNKNOWN
    return _register_value(values, mask)


def _mlil_call(site: CallSite) -> Any:
    try:
        llil = site.function.get_low_level_il_at(site.address)
        instruction = getattr(llil, "mlil", None) if llil is not None else None
    except Exception:
        return None
    if instruction is None or _enum_name(getattr(instruction, "operation", "")) not in _CALL_OPERATIONS:
        return None
    return instruction


def _mlil_argument(site: CallSite, index: int, mask: int) -> ArgValue:
    call = _mlil_call(site)
    if call is None:
        return _UNKNOWN
    try:
        params = list(call.params)
        if not 0 <= index < len(params):
            return _UNKNOWN
        param = params[index]
        operation = _enum_name(getattr(param, "operation", ""))
        if operation in _CONST_OPERATIONS:
            constant = getattr(param, "constant", None)
            if isinstance(constant, int) and not isinstance(constant, bool):
                return ArgValue("const", constant & mask)
        if operation == "MLIL_ADDRESS_OF":
            variable = getattr(param, "src", None)
            if _enum_name(getattr(variable, "source_type", "")) == "StackVariableSourceType":
                return ArgValue("stack", variable.storage)
        if operation == "MLIL_VAR":
            variable = getattr(param, "src", None)
            parameters = list(getattr(site.function, "parameter_vars", None) or [])
            if variable is not None and variable in parameters:
                return ArgValue("param", parameters.index(variable))
        for source in (getattr(param, "value", None), getattr(param, "possible_values", None)):
            found = _possible_value(source, mask)
            if found.kind != "unknown":
                return found
    except Exception:
        return _UNKNOWN
    return _UNKNOWN


def _direct_argument(site: CallSite, index: int, mask: int) -> ArgValue:
    try:
        found = _register_value(site.function.get_parameter_at(site.address, None, index), mask)
    except Exception:
        found = _UNKNOWN
    if found.kind != "unknown":
        return found
    return _mlil_argument(site, index, mask)


def argument_info(site: CallSite, index: int, mask: int = (1 << 64) - 1) -> ArgValue:
    """What is known about argument ``index`` (0 = first) of the decryptor at ``site``.

    ``get_parameter_at`` is asked first (constants, constant data, imported
    addresses, stack frame offsets); then the MLIL call instruction (constant
    and address-of operands, a single possible value, a parameter of the
    caller).  Through a wrapper, a parameter of the wrapper is looked up at
    the outer call.
    """
    if site.inner is None:
        return _direct_argument(site, index, mask)
    inner = argument_info(site.inner, index, mask)
    if inner.kind == "param":
        return _direct_argument(CallSite(site.function, site.address), inner.value, mask)
    return inner


def argument_value(site: CallSite, index: int, mask: int = (1 << 64) - 1) -> Optional[int]:
    """The constant value of argument ``index`` at a call site, or None when it is not a constant."""
    found = argument_info(site, index, mask)
    return found.value if found.kind == "const" else None


class _Poll:
    """A ``should_cancel`` callback that remembers whether it returned True."""

    def __init__(self, should_cancel: ShouldCancel) -> None:
        self._should_cancel = should_cancel
        self.cancelled = False

    def __call__(self) -> bool:
        if not self.cancelled and self._should_cancel():
            self.cancelled = True
        return self.cancelled


def _expand_wrappers(bv: Any, sites: List[CallSite], pointer_index: int, mask: int, depth: int = 0, *,
                     memo: Optional[Dict[int, List[CallSite]]] = None,
                     should_cancel: Optional[ShouldCancel] = None,
                     notes: Optional[List[str]] = None, name: str = "") -> List[CallSite]:
    """Replace calls inside wrapper functions (that pass their own parameter on) by the calls of the wrappers.

    The calls of each wrapper are looked up once (``memo``, keyed by the
    wrapper's start).  At most :data:`MAX_CALL_SITES` calls are returned (a
    warning is logged and, when ``notes`` is given, a report note added when
    there are more; both name the decryptor ``name`` when given, so that the
    notes of several decryptors stay apart); when ``should_cancel`` returns
    True the calls expanded so far are returned.
    """
    expanded, status = _expand(bv, sites, pointer_index, mask, depth, MAX_CALL_SITES,
                               {} if memo is None else memo, should_cancel, notes)
    if status == _TRUNCATED:
        prefix = f"{name}: " if name else ""
        log("warn", f"{prefix}more than {MAX_CALL_SITES} call sites through wrappers; only {MAX_CALL_SITES} of "
                    "them (the first expanded) are decoded")
        _add_note(notes, f"{prefix}{'there' if name else 'There'} are more than {MAX_CALL_SITES} call sites through "
                         f"wrappers (at least {MAX_CALL_SITES + 1}); only {MAX_CALL_SITES} of them were decoded "
                         "(the call-site limit).")
    expanded.sort(key=lambda item: item.address)
    return expanded


def _expand(bv: Any, sites: Sequence[CallSite], pointer_index: int, mask: int, depth: int, limit: int,
            memo: Dict[int, List[CallSite]], should_cancel: Optional[ShouldCancel],
            notes: Optional[List[str]] = None) -> Tuple[List[CallSite], int]:
    """``(at most limit expanded calls, _EXPANDED / _TRUNCATED / _CANCELLED)`` (unsorted).

    ``should_cancel`` is polled before the calls of a wrapper are expanded
    (the work that multiplies) and every :data:`_EXPAND_POLL_EVERY` calls.
    """
    expanded: List[CallSite] = []
    for index, site in enumerate(sites):
        if len(expanded) >= limit:
            return expanded, _TRUNCATED
        info = argument_info(site, pointer_index, mask)
        wrapper = info.kind == "param" and depth < MAX_WRAPPER_DEPTH
        if (should_cancel is not None and (wrapper or (index and index % _EXPAND_POLL_EVERY == 0))
                and should_cancel()):
            return expanded, _CANCELLED
        if not wrapper:
            expanded.append(site)
            continue
        key = getattr(site.function, "start", id(site.function))
        if key not in memo:
            memo[key] = call_sites(bv, site.function, notes=notes)
        outer = memo[key]
        if not outer:
            expanded.append(site)
            continue
        room = limit - len(expanded)
        # one call more than fits: every call expands to at least one, so the recursion notices the excess
        wrapped = [CallSite(item.function, item.address, site,
                            "; ".join(part for part in (item.via, f"wrapper {_name(site.function)}") if part))
                   for item in outer[:room + 1]]
        inner, status = _expand(bv, wrapped, pointer_index, mask, depth + 1, room, memo, should_cancel, notes)
        expanded.extend(inner)
        if status != _EXPANDED:
            return expanded, status
    return expanded, _EXPANDED


def called_function(bv: Any, address: int) -> Any:
    """The function called by the call instruction at ``address`` (None when there is no direct call)."""
    try:
        targets = list(bv.get_callees(address))
    except Exception:
        targets = []
    for target in targets:
        func = bv.get_function_at(target)
        if func is not None:
            return func
    return None


def referenced_address(bv: Any, address: int) -> Optional[int]:
    """The data address that the instruction or pointer variable at ``address`` refers to, if exactly one."""
    try:
        if bv.get_functions_containing(address):
            refs = sorted(set(bv.get_data_refs_from(address)))
            readable = [ref for ref in refs if read_bytes(bv, ref, 1)]
            return readable[0] if len(readable) == 1 else None
        variable = bv.get_data_var_at(address)
    except Exception:
        return None
    var_type = getattr(variable, "type", None)
    if variable is None or _enum_name(getattr(var_type, "type_class", "")) != "PointerTypeClass":
        return None
    if getattr(variable, "address", address) != address:
        return None
    target = read_pointer(bv, address)
    return target if target is not None and read_bytes(bv, target, 1) else None


def _instructions_before(function: Any, call: Any) -> Iterator[Any]:
    """MLIL instructions that run before ``call``: its basic block up to the call, then dominating blocks."""
    block = getattr(call, "il_basic_block", None)
    if block is None:
        return
    own = getattr(block, "start", None)
    # dominators may include the block itself (as a new wrapper object): compare by start index
    blocks = [item for item in (getattr(block, "dominators", None) or []) if getattr(item, "start", None) != own]
    # along a dominator chain every block has more dominators than the one before it; the MLIL start index
    # need not follow that order
    blocks.sort(key=lambda item: (len(getattr(item, "dominators", None) or []), getattr(item, "start", 0)))
    for item in blocks:
        yield from item
    for instruction in block:
        if getattr(instruction, "instr_index", 0) >= getattr(call, "instr_index", 0):
            break
        yield instruction


def _constant_of(expression: Any) -> Optional[int]:
    if _enum_name(getattr(expression, "operation", "")) in _CONST_OPERATIONS:
        value = getattr(expression, "constant", None)
        return value if isinstance(value, int) and not isinstance(value, bool) else None
    return None


def stack_bytes(site: CallSite, offset: int, limit: int = MAX_STACK_BYTES, endian: str = "little") -> bytes:
    """Bytes stored by constant MLIL stores into the stack buffer at ``offset`` before the call (stack strings).

    Stores to stack variables (whole or a field) and to stack addresses that
    run before the call are replayed in order; the result is the contiguous
    run of known bytes from ``offset`` (at most ``limit``).  A later store of
    a non-constant value (or of an unsupported size) makes the bytes it
    overwrites unknown again.
    """
    call = _mlil_call(site)
    if call is None:
        return b""
    known: Dict[int, int] = {}
    try:
        for instruction in _instructions_before(site.function, call):
            operation = _enum_name(getattr(instruction, "operation", ""))
            size = getattr(instruction, "size", 0)
            if isinstance(size, bool) or not isinstance(size, int):
                continue
            if operation in ("MLIL_SET_VAR", "MLIL_SET_VAR_FIELD"):
                target = getattr(instruction, "dest", None)
                if _enum_name(getattr(target, "source_type", "")) != "StackVariableSourceType":
                    continue
                position = target.storage + (getattr(instruction, "offset", 0) if operation == "MLIL_SET_VAR_FIELD" else 0)
            elif operation == "MLIL_STORE":
                where = _register_value(getattr(getattr(instruction, "dest", None), "value", None), (1 << 64) - 1)
                if where.kind != "stack":
                    continue
                position = where.value
            else:
                continue
            value = _constant_of(getattr(instruction, "src", None)) if 1 <= size <= 16 else None
            if value is None:
                # the bytes are overwritten with something that is not a known constant
                for index in range(min(size, MAX_STACK_BYTES)):
                    known.pop(position + index, None)
                continue
            for index, byte in enumerate((value & ((1 << (8 * size)) - 1)).to_bytes(size, endian)):  # type: ignore[arg-type]
                known[position + index] = byte
    except Exception:
        return b""
    out = bytearray()
    while offset + len(out) in known and len(out) < limit:
        out.append(known[offset + len(out)])
    return bytes(out)


# ---------------------------------------------------------------------------
# call-site decoding
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CallOptions:
    """How the decryptor's arguments lead to the encoded string.

    ``length_unit`` multiplies a length argument (2 for ``wchar_t`` counts) and
    ``length_delta`` is added to it.  ``indirect`` is ``none`` (the argument is
    the string address), ``pointer`` (the address of a pointer to the string)
    or ``ptr_len`` (the address of a ``{pointer, pointer-sized length}``
    record).
    """

    pointer_index: int = 0
    length_index: Optional[int] = None
    length_unit: int = 1
    length_delta: int = 0
    indirect: str = "none"
    follow_thunks: bool = True
    follow_wrappers: bool = True


class _SiteArgs:
    """Constant arguments at one call site, for ``$argN`` placeholders (cached)."""

    def __init__(self, site: CallSite, mask: int) -> None:
        self._site = site
        self._mask = mask
        self._cache: Dict[int, Optional[int]] = {}

    def constant(self, index: int) -> Optional[int]:
        if index not in self._cache:
            self._cache[index] = argument_value(self._site, index, self._mask)
        return self._cache[index]


def _resolve_string(bv: Any, site: CallSite, options: CallOptions, source: StringSource,
                    mask: int) -> Tuple[Optional[int], Optional[bytes], StringSource, Optional[str]]:
    """``(address, stack bytes, source, error)`` of the string passed at ``site``."""
    pointer = argument_info(site, options.pointer_index, mask)
    stack: Optional[bytes] = None
    address: Optional[int] = None
    if pointer.kind == "const":
        address = pointer.value
    elif pointer.kind == "stack" and options.indirect == "none":
        stack = stack_bytes(site, pointer.value, endian=_endian(bv))
        if not stack:
            return None, None, source, (f"argument {options.pointer_index} points to the stack at 0x{site.address:x}, "
                                        "but no constant stores to it were found")
    else:
        detail = "a parameter of the caller" if pointer.kind == "param" else "not a constant"
        return None, None, source, f"argument {options.pointer_index} is {detail} at 0x{site.address:x}"
    record_length: Optional[int] = None
    if address is not None and options.indirect != "none":
        table = address
        address = read_pointer(bv, table)
        if address is None:
            return None, None, source, f"no readable pointer at 0x{table:x} (argument {options.pointer_index})"
        if options.indirect == "ptr_len":
            record_length = read_pointer(bv, table + _pointer_size(bv))
            if record_length is None:
                return address, None, source, f"no readable length after the pointer at 0x{table:x}"
    if options.length_index is not None:
        length = argument_value(site, options.length_index, mask)
        if length is None:
            return address, None, source, f"length argument {options.length_index} is not a constant at 0x{site.address:x}"
        record_length = length
    if record_length is not None:
        total = record_length * options.length_unit + options.length_delta
        if not 1 <= total <= source.max_length:
            shown = str(record_length) if total == record_length else f"{record_length} ({total} bytes)"
            what = (f"length argument {options.length_index} is" if options.length_index is not None
                    else f"the {{pointer, length}} record at 0x{table:x} holds length")
            return address, None, source, (f"{what} {shown}, outside 1..{source.max_length} at 0x{site.address:x}")
        source = StringSource("fixed", total, source.max_length)
    return address, stack, source, None


def _site_result(outcome: DecodeOutcome, data_address: Optional[int], site: CallSite, recipe: str) -> Decoded:
    if site.via:
        outcome = replace(outcome, warnings=outcome.warnings + (f"called through {site.via}",))
    return Decoded(outcome, data_address, site.address, site.function, recipe)


def _site_binding(bv: Any, pipeline: TransformPipeline, site: CallSite, mask: int,
                  cache: Dict[Tuple[Any, ...], TransformPipeline]) -> Tuple[Tuple[Any, ...], TransformPipeline]:
    """``(resolved placeholder values, pipeline bound with them)`` at ``site``.

    The values identify the bound pipeline: sites that resolve to the same
    values share one pipeline from ``cache`` (and whatever was decoded with
    it); a pipeline without placeholders has the key ``()``.
    """
    if not pipeline.placeholders:
        return (), pipeline
    args = _SiteArgs(site, mask)
    resolve = resolver(bv, args)
    values = []
    for ref in pipeline.placeholders:
        values.append(resolve(ref, None))
    key = tuple(value if isinstance(value, int) else bytes(value) for value in values)
    if key not in cache:
        cache[key] = pipeline.bind(resolve)
    return key, cache[key]


def _bound_pipeline(bv: Any, pipeline: TransformPipeline, site: CallSite, mask: int,
                    cache: Dict[Tuple[Any, ...], TransformPipeline]) -> TransformPipeline:
    """``pipeline`` with its placeholders resolved at ``site`` (cached by the resolved values)."""
    return _site_binding(bv, pipeline, site, mask, cache)[1]


def decode_call_sites(bv: Any, func: Any, pipeline: TransformPipeline, *, pointer_index: int = 0,
                      length_index: Optional[int] = None, source: StringSource = StringSource(),
                      threshold: float = DEFAULT_THRESHOLD, terminator: str = "none",
                      progress: Optional[Progress] = None, should_cancel: Optional[ShouldCancel] = None,
                      options: Optional[CallOptions] = None, recipe: str = "",
                      budget: Optional[_OutputBudget] = None) -> Tuple[List[Decoded], bool]:
    """Decode the string passed to every call of ``func``.

    The pointer comes from argument ``pointer_index``; the length from
    argument ``length_index`` when given (as a ``fixed`` string), otherwise the
    string is located with ``source``.  ``options`` (which overrides the two
    index arguments) adds length units, indirection and the following of
    thunks and wrappers.  ``$argN`` and ``@...`` placeholders in the pipeline
    are resolved per call.  The results keep at most
    :data:`MAX_RUN_OUTPUT_BYTES` in all (``budget``, a new one when None);
    once it is exhausted the remaining sites get a failed result without
    being decoded.  Returns ``(results, cancelled)``.
    """
    if options is None:
        options = CallOptions(pointer_index, length_index)
    if budget is None:
        budget = _OutputBudget()
    mask = _address_mask(bv)
    sites = call_sites(bv, func, options.follow_thunks, notes=budget.limit_notes)
    if options.follow_wrappers:
        poll = _Poll(should_cancel) if should_cancel is not None else None
        sites = _expand_wrappers(bv, sites, options.pointer_index, mask, should_cancel=poll,
                                 notes=budget.limit_notes, name=_name(func))
        if poll is not None and poll.cancelled:
            return [], True
    results: List[Decoded] = []
    cache: Dict[Tuple[Any, ...], TransformPipeline] = {}
    for number, site in enumerate(sites):
        if should_cancel is not None and should_cancel():
            return results, True
        if progress is not None and number % PROGRESS_EVERY == 0:
            progress(number, len(sites))
        if budget.exhausted:
            results.append(_site_result(budget.skipped(), None, site, recipe))
            continue
        address, stack, site_source, error = _resolve_string(bv, site, options, source, mask)
        if error is not None:
            results.append(_site_result(_failed(address, error), address, site, recipe))
            continue
        try:
            bound = _bound_pipeline(bv, pipeline, site, mask, cache)
        except DecoderError as exc:
            results.append(_site_result(_failed(address, str(exc)), address, site, recipe))
            continue
        if stack is not None:
            try:
                found = _extract(stack, site_source)
            except ParseError as exc:
                results.append(_site_result(budget.keep(_failed(None, f"stack string: {exc}", stack)), None, site,
                                            recipe))
                continue
            outcome = decode_bytes(bound, found.data, threshold=threshold,
                                   terminator=effective_terminator(terminator, site_source.layout),
                                   warnings=("encoded bytes were rebuilt from stores to the stack",))
            results.append(_site_result(budget.keep(outcome), None, site, recipe))
            continue
        decoded = decode_at(bv, address, bound, site_source, threshold=threshold, terminator=terminator)
        results.append(_site_result(budget.keep(decoded.outcome), decoded.data_address, site, recipe))
    if progress is not None:
        progress(len(sites), len(sites))
    return results, False


def decode_table_calls(bv: Any, func: Any, pipeline: TransformPipeline, table: TableSpec, *, index_index: int = 0,
                       source: StringSource = StringSource(), threshold: float = DEFAULT_THRESHOLD,
                       terminator: str = "none", progress: Optional[Progress] = None,
                       should_cancel: Optional[ShouldCancel] = None, recipe: str = "",
                       follow_thunks: bool = True,
                       budget: Optional[_OutputBudget] = None) -> Tuple[List[Decoded], bool]:
    """Decode index-based decryptor calls such as ``get_string(17)``: argument ``index_index`` selects the entry.

    The results keep at most :data:`MAX_RUN_OUTPUT_BYTES` in all (``budget``,
    a new one when None); once it is exhausted the remaining sites get a
    failed result without being decoded.
    """
    if budget is None:
        budget = _OutputBudget()
    mask = _address_mask(bv)
    sites = call_sites(bv, func, follow_thunks, notes=budget.limit_notes)
    results: List[Decoded] = []
    # split lazily (only as far as the largest index looked up) and kept for every site
    blob: Optional[TerminatedSplitter] = None
    # a table decoded as one blob, per resolved key: sites with the same $arg/@ values share the decoded strings
    # (the MAX_CACHED_BLOBS most recently used keys)
    pipelines: Dict[Tuple[Any, ...], TransformPipeline] = {}
    decoded_blobs: collections.OrderedDict[Tuple[Any, ...], _DecodedTable] = collections.OrderedDict()
    pointer_size = _pointer_size(bv)
    for number, site in enumerate(sites):
        if should_cancel is not None and should_cancel():
            return results, True
        if progress is not None and number % PROGRESS_EVERY == 0:
            progress(number, len(sites))
        if budget.exhausted:
            results.append(_site_result(budget.skipped(), None, site, recipe))
            continue
        index = argument_value(site, index_index, mask)
        if index is None:
            results.append(_site_result(_failed(None, f"index argument {index_index} is not a constant at "
                                                      f"0x{site.address:x}"), None, site, recipe))
            continue
        try:
            key, bound = _site_binding(bv, pipeline, site, mask, pipelines)
            if table.kind in DECODED_SPLIT_KINDS:
                if key in decoded_blobs:
                    decoded_blobs.move_to_end(key)
                else:
                    decoded_blobs[key] = _decoded_entries(read_bytes(bv, table.base, MAX_TABLE_BLOB), table.kind,
                                                          bound, threshold, table.base, keep_empty=True, lazy=True)
                    if len(decoded_blobs) > MAX_CACHED_BLOBS:
                        decoded_blobs.popitem(last=False)
                offset, outcome = decoded_blobs[key].entry(index)
                results.append(_site_result(budget.keep(outcome), table.base + offset, site, recipe))
                continue
            if table.kind in ("nul", "wnul"):
                if blob is None:
                    blob = TerminatedSplitter(read_bytes(bv, table.base, MAX_TABLE_BLOB),
                                              2 if table.kind == "wnul" else 1, keep_empty=True)
                piece = blob.entry(index)
                if piece is None:
                    raise ParseError(f"index {index} is past the {blob.found} strings of the table")
                offset, data = piece
                cut = "wnul" if table.kind == "wnul" and terminator == "auto" else terminator
                outcome = decode_bytes(bound, data, threshold=threshold, terminator=cut, address=table.base + offset)
                results.append(_site_result(budget.keep(outcome), table.base + offset, site, recipe))
                continue
            size = entry_size(table.kind, pointer_size, table.length_size, table.stride)
            where = table.base + index * size
            if table.kind == "stride":
                decoded = decode_at(bv, where, bound, StringSource("fixed", size, max(size, source.max_length)),
                                    threshold=threshold, terminator=terminator)
            else:
                entry = read_bytes(bv, where, size)
                if len(entry) < size:
                    raise ParseError(f"table entry {index} at 0x{where:x} is not readable")
                decoded = _record_string(bv, table, entry, source, bound, threshold, terminator)
        except DecoderError as exc:
            results.append(_site_result(_failed(None, f"table entry {index}: {exc}"), None, site, recipe))
            continue
        results.append(_site_result(budget.keep(decoded.outcome), decoded.data_address, site, recipe))
    if progress is not None:
        progress(len(sites), len(sites))
    return results, False


def call_site_strings(bv: Any, func: Any, options: CallOptions, source: StringSource, *,
                      should_cancel: Optional[ShouldCancel] = None, max_strings: Optional[int] = None,
                      max_bytes: Optional[int] = None,
                      stats: Optional[Dict[str, int]] = None,
                      notes: Optional[List[str]] = None) -> Tuple[List[bytes], int]:
    """The encoded strings passed to every call of ``func`` (for joint brute force) and the number of calls.

    ``should_cancel`` is polled before every call; when it returns True the
    strings read so far are returned.  Reading stops once more than
    ``max_strings`` strings or more than ``max_bytes`` bytes were collected
    (the last string read shows the caller that the limit was reached), so
    memory stays bounded however many calls there are.  ``stats``, when
    given, receives ``read``: the number of calls examined before reading
    stopped (the number of calls when it ran to the end).  ``notes``, when
    given, receives a report note when there were more calls than
    :data:`MAX_CALL_SITES`.
    """
    mask = _address_mask(bv)
    sites = call_sites(bv, func, options.follow_thunks, notes=notes)
    if options.follow_wrappers:
        sites = _expand_wrappers(bv, sites, options.pointer_index, mask, should_cancel=should_cancel, notes=notes,
                                 name=_name(func))
    strings: List[bytes] = []
    seen: Set[bytes] = set()
    collected = 0
    read = 0
    for site in sites:
        if should_cancel is not None and should_cancel():
            break
        if (max_strings is not None and len(strings) > max_strings) or (max_bytes is not None
                                                                         and collected > max_bytes):
            break
        read += 1
        address, stack, site_source, error = _resolve_string(bv, site, options, source, mask)
        if error is not None:
            continue
        try:
            found = _extract(stack, site_source) if stack is not None else read_string(bv, address, site_source)
        except ParseError:
            continue
        if found.data and found.data not in seen:
            seen.add(found.data)
            strings.append(found.data)
            collected += len(found.data)
    if stats is not None:
        stats["read"] = read
    return strings, len(sites)


# ---------------------------------------------------------------------------
# writing results back
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ApplyOptions:
    """What to write.  ``preview`` writes nothing at all; ``only_plausible`` skips results at or below the threshold."""

    comment: bool = True
    only_plausible: bool = True
    highlight: bool = False
    patch: bool = False
    prefix: str = DEFAULT_PREFIX
    comment_length: int = MAX_PREVIEW
    tags: bool = False
    name_strings: bool = False
    skip_truncated: bool = False
    preview: bool = False
    inline_strings: bool = True


@dataclass
class ApplyResult:
    """What :func:`apply_results` did; ``statuses`` has one entry per result."""

    comments: int = 0
    string_comments: int = 0
    call_comments: int = 0
    highlights: int = 0
    patched: int = 0
    tags: int = 0
    symbols: int = 0
    skipped: int = 0
    below_threshold: int = 0
    errors: int = 0
    truncated: int = 0
    cancelled: int = 0
    failures: List[str] = field(default_factory=list)
    statuses: List[str] = field(default_factory=list)
    patched_ranges: List[Tuple[int, int]] = field(default_factory=list)
    #: Problems of the whole run (not of one address), also in ``failures``: a report lists every one of them.
    notes: List[str] = field(default_factory=list)


@dataclass
class _Record:
    data: Set[int] = field(default_factory=set)
    code: Set[Tuple[int, int]] = field(default_factory=set)
    highlights: Set[Tuple[int, int]] = field(default_factory=set)
    data_tags: Set[int] = field(default_factory=set)
    code_tags: Set[Tuple[int, int]] = field(default_factory=set)
    symbols: Set[int] = field(default_factory=set)
    types: Set[int] = field(default_factory=set)

    def to_metadata(self) -> Dict[str, Any]:
        return {
            "data": sorted(self.data),
            "code": [list(pair) for pair in sorted(self.code)],
            "highlights": [list(pair) for pair in sorted(self.highlights)],
            "data_tags": sorted(self.data_tags),
            "code_tags": [list(pair) for pair in sorted(self.code_tags)],
            "symbols": sorted(self.symbols),
            "types": sorted(self.types),
        }

    def size(self) -> int:
        return (len(self.data) + len(self.code) + len(self.highlights) + len(self.data_tags) + len(self.code_tags)
                + len(self.symbols) + len(self.types))

    def _sets(self) -> Tuple[Set[Any], ...]:
        return self.data, self.code, self.highlights, self.data_tags, self.code_tags, self.symbols, self.types

    def update(self, other: "_Record") -> None:
        """Add everything ``other`` records."""
        for mine, theirs in zip(self._sets(), other._sets()):
            mine |= theirs

    def discard(self, other: "_Record") -> None:
        """Drop everything ``other`` records."""
        for mine, theirs in zip(self._sets(), other._sets()):
            mine -= theirs


def _ints(value: Any) -> List[int]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value[:MAX_RECORDED] if isinstance(item, int) and not isinstance(item, bool) and item >= 0]


def _pairs(value: Any) -> List[Tuple[int, int]]:
    if not isinstance(value, (list, tuple)):
        return []
    pairs = []
    for item in value[:MAX_RECORDED]:
        numbers = _ints(item)
        if isinstance(item, (list, tuple)) and len(item) == 2 and len(numbers) == 2:
            pairs.append((numbers[0], numbers[1]))
    return pairs


def _query(bv: Any, key: str) -> Any:
    try:
        return bv.query_metadata(key)
    except Exception:
        return None


def _store_state(bv: Any, key: str, payload: Any) -> None:
    """Store ``payload`` under ``key`` as versioned JSON text.

    Binary Ninja metadata holds no ``None`` and keeps integers as unsigned
    64-bit values, so state is stored as one JSON string instead of nested
    metadata.  Raises what ``json.dumps`` or ``store_metadata`` raise.
    """
    document = {"format": STATE_FORMAT, "version": STATE_VERSION, "data": payload}
    bv.store_metadata(key, json.dumps(document, ensure_ascii=True, allow_nan=False, separators=(",", ":")))


def _load_state(bv: Any, key: str) -> Any:
    """The payload stored under ``key`` (None when it is missing, damaged or from an unknown version).

    A dict is the unversioned state of earlier releases (version 0) and
    is returned as it is; the callers validate every field either way.
    """
    stored = _query(bv, key)
    if isinstance(stored, dict):
        return stored
    if not isinstance(stored, str):
        return None
    try:
        document = json.loads(stored)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or document.get("format") != STATE_FORMAT:
        return None
    version = document.get("version")
    if isinstance(version, bool) or version != STATE_VERSION:
        return None
    return document.get("data")


def load_record(bv: Any) -> _Record:
    """What String Decoder annotated in ``bv`` (an empty record when nothing or garbage is stored)."""
    stored = _load_state(bv, METADATA_KEY)
    if not isinstance(stored, dict):
        return _Record()
    return _Record(set(_ints(stored.get("data"))), set(_pairs(stored.get("code"))),
                   set(_pairs(stored.get("highlights"))), set(_ints(stored.get("data_tags"))),
                   set(_pairs(stored.get("code_tags"))), set(_ints(stored.get("symbols"))),
                   set(_ints(stored.get("types"))))


@contextlib.contextmanager
def _transaction(bv: Any) -> Iterator[None]:
    begin = getattr(bv, "undoable_transaction", None)
    if callable(begin):
        with begin():
            yield
    else:  # pragma: no cover - very old Binary Ninja versions
        yield


def _merge_comment(getter: Callable[[int], str], setter: Callable[[int, str], None], address: int,
                   line: str, prefix: str) -> None:
    setter(address, merge_comment(getter(address) or "", line, prefix))


def _strip_comment(getter: Callable[[int], str], setter: Callable[[int, str], None], address: int,
                   prefix: str) -> bool:
    existing = getter(address) or ""
    stripped = strip_comment(existing, prefix)
    if stripped == existing:
        return False
    setter(address, stripped)
    return True


def _patch(bv: Any, item: Decoded) -> Tuple[Optional[Tuple[int, int]], str]:
    """Write the decoded bytes over the encoded ones; returns the patched range or why nothing was written."""
    if item.data_address is None:
        return None, "the encoded bytes are not in the binary"
    payload, reason = patch_payload(item.outcome)
    if payload is None:
        return None, reason
    written = bv.write(item.data_address, payload)
    if written != len(payload):
        return None, f"only {written} of {len(payload)} bytes could be written"
    return (item.data_address, item.data_address + len(payload)), reason


def _ensure_tag_type(bv: Any) -> None:
    try:
        if bv.get_tag_type(TAG_TYPE) is None:
            bv.create_tag_type(TAG_TYPE, TAG_ICON)
    except Exception as exc:  # pragma: no cover - defensive: tag backend failure
        log("warn", f"could not create the {TAG_TYPE!r} tag type: {exc}")


def _symbol_words(text: str, limit: int = 40) -> str:
    """``_SYMBOL_CHARS.sub("_", text).strip("_")[:limit].rstrip("_")``, scanned in windows.

    One regex call never covers the whole decoded text (up to 16 MiB), which
    would hold the GIL for seconds.  The pattern replaces each run of other
    characters (``_`` included) with one ``_``, so its output never holds
    ``__``: the only doubled ``_`` comes from a run crossing a window boundary
    and is collapsed.  Only the first ``limit`` characters after the leading
    ``_`` survive, so the scan stops as soon as there are more.
    """
    words = ""
    for start in range(0, len(text), _SYMBOL_WINDOW):
        words = (words + _SYMBOL_CHARS.sub("_", text[start:start + _SYMBOL_WINDOW])).replace("__", "_")
        if len(words.lstrip("_")) > limit:
            break
    return words.strip("_")[:limit].rstrip("_")


def _symbol_name(bv: Any, text: str, address: int) -> str:
    words = _symbol_words(text)
    name = f"str_{words}" if words else f"str_{address:x}"
    try:
        taken = bool(bv.get_symbols_by_name(name))
    except Exception:
        taken = False
    return f"{name}_{address:x}" if taken else name


def _name_string(bv: Any, item: Decoded, patched: bool, record: _Record) -> bool:
    """Define a ``str_...`` symbol and a sized data variable at the string (never over a user's names or types)."""
    outcome = item.outcome
    address = outcome.address
    if address is None:
        return False
    existing = bv.get_symbol_at(address)
    named = False
    if existing is None or getattr(existing, "auto", True):
        symbol = binaryninja.Symbol(binaryninja.SymbolType.DataSymbol, address,
                                    _symbol_name(bv, outcome.text, address))
        bv.define_user_symbol(symbol)
        record.symbols.add(address)
        named = True
    variable = bv.get_data_var_at(address)
    if item.data_address == address and (variable is None or getattr(variable, "auto_discovered", True)):
        # only the bytes of this string: the encoded source often runs on into the strings that follow it
        size = max(1, encoded_length(outcome))
        if patched and outcome.encoding.startswith("utf-16"):
            var_type = binaryninja.Type.array(binaryninja.Type.wide_char(2), max(1, size // 2))
        elif patched:
            var_type = binaryninja.Type.array(binaryninja.Type.char(), size)
        else:
            var_type = binaryninja.Type.array(binaryninja.Type.int(1, False), size)
        bv.define_user_data_var(address, var_type)
        record.types.add(address)
    return named


def _skip_reason(outcome: DecodeOutcome, options: ApplyOptions) -> Optional[str]:
    if not outcome.ok:
        return "skipped: decode error"
    if options.only_plausible and not outcome.plausible:
        return "skipped: below threshold"
    if options.skip_truncated and any("truncated" in warning for warning in outcome.warnings):
        return "skipped: truncated"
    return None


def _run_problem(applied: ApplyResult, problem: str) -> None:
    """Record a problem of the whole run: in ``failures`` (as before) and in ``notes`` (reported in full)."""
    applied.failures.append(problem)
    applied.notes.append(problem)


def apply_results(bv: Any, results: Sequence[Decoded], options: ApplyOptions = ApplyOptions(),
                  should_cancel: Optional[ShouldCancel] = None) -> ApplyResult:
    """Annotate the successful (and, with ``only_plausible``, plausible) results in one undoable step.

    The full results are always stored as the view's last results (also in
    preview mode, which writes nothing else).  ``should_cancel`` is polled
    before every result; once it returns True the remaining results are not
    annotated (``cancelled`` counts them, their status says so) and what was
    written so far stays one undoable step.
    """
    applied = ApplyResult()
    if options.preview:
        for item in results:
            reason = _skip_reason(item.outcome, ApplyOptions(only_plausible=False))
            applied.statuses.append(reason or "preview: nothing written")
        _store_results(bv, results, applied.statuses)
        return applied
    # what this run annotates; merged into the stored record at the end, under _STATE_LOCK, so that runs
    # finishing at the same time on one view do not overwrite each other's record
    record = _Record()
    decoded: Dict[int, Tuple[str, int]] = {}
    reanalyze: Dict[int, Any] = {}
    if options.tags:
        _ensure_tag_type(bv)
    with _transaction(bv):
        for index, item in enumerate(results):
            if should_cancel is not None and should_cancel():
                applied.cancelled = len(results) - index
                applied.statuses.extend(["not annotated: cancelled"] * applied.cancelled)
                break
            outcome = item.outcome
            reason = _skip_reason(outcome, options)
            if reason is not None:
                applied.skipped += 1
                applied.errors += reason.endswith("error")
                applied.below_threshold += reason.endswith("threshold")
                applied.truncated += reason.endswith("truncated")
                applied.statuses.append(reason)
                continue
            done: List[str] = []
            try:
                line = comment_line(outcome, options.prefix, options.comment_length)
                if options.comment and outcome.address is not None:
                    _merge_comment(bv.get_comment_at, bv.set_comment_at, outcome.address, line, options.prefix)
                    record.data.add(outcome.address)
                    applied.string_comments += 1
                    done.append("comment")
                if options.comment and item.call_site is not None and item.function is not None:
                    function = item.function
                    _merge_comment(function.get_comment_at, function.set_comment_at, item.call_site, line,
                                   options.prefix)
                    record.code.add((function.start, item.call_site))
                    applied.call_comments += 1
                    done.append("call comment")
                if options.highlight and item.call_site is not None and item.function is not None:
                    item.function.set_user_instr_highlight(item.call_site, HighlightStandardColor.GreenHighlightColor)
                    record.highlights.add((item.function.start, item.call_site))
                    applied.highlights += 1
                    done.append("highlight")
                if options.tags:
                    text = escape_text(outcome.text, MAX_PREVIEW)
                    if outcome.address is not None:
                        bv.add_tag(outcome.address, TAG_TYPE, text, True)
                        record.data_tags.add(outcome.address)
                        applied.tags += 1
                    if item.call_site is not None and item.function is not None:
                        item.function.add_tag(TAG_TYPE, text, item.call_site)
                        record.code_tags.add((item.function.start, item.call_site))
                        applied.tags += 1
                    done.append("tag")
                patched = False
                if options.patch:
                    span, why = _patch(bv, item)
                    if span is None:
                        applied.failures.append(f"0x{outcome.address or 0:x}: not patched ({why})")
                        done.append(f"not patched: {why}")
                    else:
                        patched = True
                        applied.patched += 1
                        applied.patched_ranges.append(span)
                        done.append(f"patched 0x{span[0]:x}-0x{span[1]:x}")
                if options.name_strings and _name_string(bv, item, patched, record):
                    applied.symbols += 1
                    done.append("named")
                if outcome.address is not None:
                    decoded[outcome.address] = (escape_text(outcome.text, MAX_DECODED_TEXT),
                                                max(1, encoded_length(outcome)))
                if item.function is not None:
                    reanalyze[getattr(item.function, "start", id(item.function))] = item.function
            except Exception as exc:
                applied.failures.append(f"0x{outcome.address or 0:x}: {exc}")
                done.append(f"failed: {exc}")
            applied.statuses.append(", ".join(done) or "nothing to write")
        applied.comments = applied.string_comments + applied.call_comments
        with _STATE_LOCK:
            merged = load_record(bv)
            merged.update(record)
            if merged.size() > MAX_RECORDED:
                _run_problem(applied, f"more than {MAX_RECORDED} annotations: the record used by 'Clear decoder "
                                      "annotations' was not updated")
            else:
                try:
                    _store_state(bv, METADATA_KEY, merged.to_metadata())
                except Exception as exc:  # pragma: no cover - defensive: metadata backend failure
                    _run_problem(applied, f"could not store the annotation record: {exc}")
        if options.inline_strings and decoded:
            problem = _store_decoded(bv, decoded)
            if problem is not None:
                _run_problem(applied, problem)
    _store_results(bv, results, applied.statuses)
    if options.inline_strings and decoded:
        _reanalyze(bv, reanalyze, decoded)
    return applied


def _reanalyze(bv: Any, functions: Dict[int, Any], decoded: Mapping[int, Any]) -> None:
    """Re-run analysis of the functions that use decoded strings, so that decompiled code shows them."""
    for address in list(decoded)[:MAX_REANALYZE]:
        try:
            for ref in bv.get_code_refs(address):
                function = getattr(ref, "function", None)
                if function is not None:
                    functions.setdefault(getattr(function, "start", id(function)), function)
        except Exception:
            continue
        if len(functions) >= MAX_REANALYZE:
            break
    for function in list(functions.values())[:MAX_REANALYZE]:
        try:
            function.reanalyze()
        except Exception:
            continue


# ---------------------------------------------------------------------------
# stored results, decoded strings, bindings, dialog inputs
# ---------------------------------------------------------------------------

def result_records(results: Sequence[Decoded], statuses: Sequence[str] = ()) -> List[Dict[str, Any]]:
    """JSON-ready records of results (the fields of :data:`~.core.report.EXPORT_FIELDS`).

    Text and output hex are kept in full until together they would exceed
    :data:`MAX_STORED_BYTES`; the remaining records keep a text preview, no
    output hex and the warning :data:`STORED_TRUNCATED_WARNING`.
    """
    records = []
    stored = 0
    truncating = False
    for index, item in enumerate(results):
        outcome = item.outcome
        text = outcome.text[:MAX_STORED_OUTPUT] if outcome.ok else None
        output_hex = outcome.output[:MAX_STORED_OUTPUT].hex()
        warnings = list(outcome.warnings)
        # charged as stored: the state is JSON with ensure_ascii, where a non-ASCII character takes up to 12 bytes
        size = (len(json.dumps(text, ensure_ascii=True)) - 2 if text else 0) + len(output_hex)
        if not truncating and stored + size > MAX_STORED_BYTES:
            truncating = True
        if truncating:
            text = None if text is None else text[:MAX_PREVIEW]
            output_hex = ""
            warnings.append(STORED_TRUNCATED_WARNING)
        else:
            stored += size
        records.append({
            "address": None if outcome.address is None else f"0x{outcome.address:x}",
            "data_address": None if item.data_address is None else f"0x{item.data_address:x}",
            "call_site": None if item.call_site is None else f"0x{item.call_site:x}",
            "function": None if item.function is None else _name(item.function),
            "recipe": item.recipe,
            "score": outcome.score,
            "plausible": outcome.plausible,
            "encoding": outcome.encoding if outcome.ok else None,
            "text": text,
            "output_hex": output_hex,
            "error": outcome.error,
            "warnings": warnings,
            "status": statuses[index] if index < len(statuses) else "",
        })
    return records


def _store_results(bv: Any, results: Sequence[Decoded], statuses: Sequence[str]) -> None:
    records = result_records(results[:MAX_STORED_RESULTS], statuses)
    truncated = sum(1 for record in records if STORED_TRUNCATED_WARNING in record["warnings"])
    try:
        _store_state(bv, RESULTS_KEY, {"records": records, "total": len(results), "truncated": truncated})
    except Exception as exc:  # pragma: no cover - defensive: metadata backend failure
        log("warn", f"could not store the results: {exc}")


def load_results(bv: Any) -> List[Dict[str, Any]]:
    """The records of the last decode run in ``bv`` (empty when none are stored)."""
    stored = _load_state(bv, RESULTS_KEY)
    records = stored.get("records") if isinstance(stored, dict) else None
    if not isinstance(records, list):
        return []
    return [record for record in records[:MAX_STORED_RESULTS] if isinstance(record, dict)]


def results_truncated(bv: Any) -> int:
    """How many of the stored results were kept without their full output (the results size limit)."""
    stored = _load_state(bv, RESULTS_KEY)
    count = stored.get("truncated") if isinstance(stored, dict) else None
    if isinstance(count, bool) or not isinstance(count, int):
        return 0
    return max(0, min(count, MAX_STORED_RESULTS))


# _STATE_LOCK serialises the load-update-store of per-view metadata (concurrent tasks on one view would
# otherwise lose each other's entries); _DECODED_LOCK guards the cache of decoded strings, which holds the
# most recently used views only (a view that drops out is read from its metadata again).
_STATE_LOCK = threading.RLock()
_DECODED_LOCK = threading.Lock()
_DECODED_CACHE: "collections.OrderedDict[Any, Dict[int, Tuple[str, int]]]" = collections.OrderedDict()


def _view_key(bv: Any) -> Any:
    file = getattr(bv, "file", None)
    return (getattr(file, "session_id", id(bv)), getattr(bv, "view_type", ""), getattr(bv, "start", 0))


def _cache_decoded(key: Any, decoded: Dict[int, Tuple[str, int]],
                   replace_entry: bool = True) -> Dict[int, Tuple[str, int]]:
    """Put ``decoded`` in the cache (or, without ``replace_entry``, keep an entry already there); returns the entry."""
    with _DECODED_LOCK:
        if replace_entry or key not in _DECODED_CACHE:
            _DECODED_CACHE[key] = decoded
        _DECODED_CACHE.move_to_end(key)
        while len(_DECODED_CACHE) > MAX_CACHED_VIEWS:
            _DECODED_CACHE.popitem(last=False)
        return _DECODED_CACHE[key]


def _parse_decoded(stored: Any) -> Dict[int, Tuple[str, int]]:
    """Address -> (escaped text, encoded length), validated: the metadata may come from a crafted database."""
    decoded: Dict[int, Tuple[str, int]] = {}
    if not isinstance(stored, dict):
        return decoded
    for key, value in list(stored.items())[:MAX_RECORDED]:
        try:
            address = int(key, 16)
        except (TypeError, ValueError):
            continue
        if not (isinstance(value, list) and len(value) == 2 and isinstance(value[0], str)
                and isinstance(value[1], int) and not isinstance(value[1], bool)):
            continue
        text = value[0]
        # stored text is already escaped (printable); anything else is escaped before it reaches decompiled code
        text = text[:MAX_DECODED_TEXT] if text.isprintable() else escape_text(text, MAX_DECODED_TEXT)
        decoded[address] = (text, max(1, min(value[1], MAX_STRING_BYTES)))
    return decoded


def _store_decoded(bv: Any, entries: Mapping[int, Tuple[str, int]]) -> Optional[str]:
    """Record ``entries`` for the inline string recognizer; returns a problem to report when they were not stored."""
    with _STATE_LOCK:
        current = dict(_parse_decoded(_load_state(bv, DECODED_KEY)))
        current.update(entries)
        if len(current) > MAX_RECORDED:
            problem = (f"more than {MAX_RECORDED} decoded strings in this binary: the {len(entries)} string(s) "
                       "decoded by this run are not shown in decompiled code")
            log("warn", problem)
            return problem
        try:
            _store_state(bv, DECODED_KEY,
                         {f"{address:x}": [text, length] for address, (text, length) in current.items()})
        except Exception as exc:  # pragma: no cover - defensive: metadata backend failure
            log("warn", f"could not store the decoded strings: {exc}")
            return f"could not store the decoded strings: {exc}"
        _cache_decoded(_view_key(bv), current)
    return None


def _forget_decoded(bv: Any) -> None:
    with _STATE_LOCK:
        try:
            bv.remove_metadata(DECODED_KEY)
        except Exception:
            pass
        _cache_decoded(_view_key(bv), {})


def decoded_strings(bv: Any) -> Dict[int, Tuple[str, int]]:
    """Address -> (escaped text, encoded length) of the strings decoded in ``bv`` (cached per view)."""
    key = _view_key(bv)
    with _DECODED_LOCK:
        cached = _DECODED_CACHE.get(key)
        if cached is not None:
            _DECODED_CACHE.move_to_end(key)
            return cached
    return _cache_decoded(key, _parse_decoded(_load_state(bv, DECODED_KEY)), replace_entry=False)


def decoded_string_at(bv: Any, address: int) -> Optional[Tuple[str, int]]:
    """The decoded text and encoded length of the string at ``address``, if String Decoder decoded one there."""
    return decoded_strings(bv).get(address)


def _valid_binding(value: Any) -> bool:
    return (isinstance(value, dict) and isinstance(value.get("pipeline"), list)
            and isinstance(value.get("options"), dict))


def load_bindings(bv: Any) -> Dict[int, Dict[str, Any]]:
    """Decryptor start -> stored call-site decoding settings (see :func:`store_binding`)."""
    stored = _load_state(bv, BINDINGS_KEY)
    bindings: Dict[int, Dict[str, Any]] = {}
    if not isinstance(stored, dict):
        return bindings
    for key, value in stored.items():
        try:
            start = int(key, 16)
        except (TypeError, ValueError):
            continue
        if _valid_binding(value):
            bindings[start] = value
    return bindings


def store_binding(bv: Any, start: int, binding: Mapping[str, Any]) -> None:
    """Remember how the decryptor at ``start`` was decoded, for "Re-run bound decoders"."""
    if not _valid_binding(binding):
        raise ParseError("a binding needs a pipeline config list and an options dict")
    with _STATE_LOCK:
        bindings = {f"{key:x}": value for key, value in load_bindings(bv).items()}
        bindings[f"{start:x}"] = dict(binding)
        try:
            _store_state(bv, BINDINGS_KEY, bindings)
        except Exception as exc:  # pragma: no cover - defensive: metadata backend failure
            log("warn", f"could not store the decoder binding: {exc}")


def load_inputs(bv: Any) -> Dict[str, Any]:
    """The dialog inputs last used in ``bv`` (recipe, layout, terminator, ...)."""
    stored = _load_state(bv, INPUTS_KEY)
    return dict(stored) if isinstance(stored, dict) else {}


def store_inputs(bv: Any, inputs: Mapping[str, Any]) -> None:
    with _STATE_LOCK:
        merged = load_inputs(bv)
        merged.update({key: value for key, value in inputs.items() if isinstance(value, (str, int, bool))})
        try:
            _store_state(bv, INPUTS_KEY, merged)
        except Exception:  # pragma: no cover - defensive: metadata backend failure
            pass


# ---------------------------------------------------------------------------
# clearing
# ---------------------------------------------------------------------------

@dataclass
class ClearResult:
    """What :func:`clear_annotations_report` removed (or, for :func:`count_annotations`, would remove)."""

    comments: int = 0
    highlights: int = 0
    tags: int = 0
    symbols: int = 0
    types: int = 0


def count_annotations(bv: Any) -> ClearResult:
    """How many annotations String Decoder recorded in ``bv``."""
    record = load_record(bv)
    return ClearResult(len(record.data) + len(record.code), len(record.highlights),
                       len(record.data_tags) + len(record.code_tags), len(record.symbols), len(record.types))


def _remove_symbol(bv: Any, address: int) -> bool:
    symbol = bv.get_symbol_at(address)
    if symbol is None or getattr(symbol, "auto", False) or not str(getattr(symbol, "name", "")).startswith("str_"):
        return False
    bv.undefine_user_symbol(symbol)
    return True


def clear_annotations_report(bv: Any, prefix: str = DEFAULT_PREFIX) -> ClearResult:
    """Remove the comment lines, highlights, tags, symbols and types String Decoder recorded in ``bv``."""
    record = load_record(bv)
    cleared = ClearResult()
    functions: Dict[int, Any] = {}

    def attempt(what: str, address: int, action: Callable[[], Any]) -> Any:
        try:
            return action()
        except Exception as exc:
            log("warn", f"could not clear the {what} at 0x{address:x}: {exc}")
            return False

    with _transaction(bv):
        for address in sorted(record.data):
            cleared.comments += bool(attempt("comment", address, lambda: _strip_comment(
                bv.get_comment_at, bv.set_comment_at, address, prefix)))
        for start, address in sorted(record.code):
            function = bv.get_function_at(start)
            if function is None:
                continue
            functions[start] = function
            cleared.comments += bool(attempt("comment", address, lambda: _strip_comment(
                function.get_comment_at, function.set_comment_at, address, prefix)))
        for start, address in sorted(record.highlights):
            function = bv.get_function_at(start)
            if function is None:
                continue
            if attempt("highlight", address, lambda: function.set_user_instr_highlight(
                    address, HighlightStandardColor.NoHighlightColor) or True):
                cleared.highlights += 1
        for address in sorted(record.data_tags):
            if attempt("tag", address, lambda: bv.remove_user_data_tags_of_type(address, TAG_TYPE) or True):
                cleared.tags += 1
        for start, address in sorted(record.code_tags):
            function = bv.get_function_at(start)
            if function is not None and attempt("tag", address, lambda: function.remove_user_address_tags_of_type(
                    address, TAG_TYPE) or True):
                cleared.tags += 1
        for address in sorted(record.symbols):
            cleared.symbols += bool(attempt("symbol", address, lambda: _remove_symbol(bv, address)))
        for address in sorted(record.types):
            if attempt("data variable", address, lambda: bv.undefine_user_data_var(address) or True):
                cleared.types += 1
        with _STATE_LOCK:
            # a decode run that finished meanwhile keeps what it recorded
            remaining = load_record(bv)
            remaining.discard(record)
            try:
                if remaining.size():
                    _store_state(bv, METADATA_KEY, remaining.to_metadata())
                else:
                    bv.remove_metadata(METADATA_KEY)
            except Exception:
                pass
    decoded = decoded_strings(bv)
    _forget_decoded(bv)
    if decoded:
        _reanalyze(bv, functions, decoded)
    return cleared


def clear_annotations(bv: Any, prefix: str = DEFAULT_PREFIX) -> int:
    """Remove String Decoder annotations from ``bv``; returns the number of comments changed."""
    return clear_annotations_report(bv, prefix).comments

