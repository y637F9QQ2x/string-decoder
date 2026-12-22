"""Rendering of decoded strings: escaped previews, comment lines, Markdown reports and exports.

Decoded strings come from untrusted binaries, so everything shown is
escaped: control and format characters (including bidirectional overrides)
become backslash escapes, Markdown/HTML metacharacters are neutralised in
reports, and CSV cells that a spreadsheet would run as a formula are
prefixed with an apostrophe.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Mapping, Optional, Sequence

from .bruteforce import KEY_LENGTH_PENALTY, Candidate
from .engine import DecodeOutcome
from .pipeline import TransformPipeline
from .recipe import format_recipe
from .scoring import decode_text

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .profiles import DecoderProfile

__all__ = (
    "DEFAULT_PREFIX",
    "MAX_PREVIEW",
    "MAX_REPORT_ROWS",
    "MAX_FULL_TEXT",
    "MAX_HEXDUMP",
    "EXPORT_FIELDS",
    "ReportRow",
    "escape_text",
    "preview",
    "format_address",
    "address_link",
    "comment_line",
    "merge_comment",
    "strip_comment",
    "md_escape",
    "hexdump",
    "outcomes_report",
    "outcomes_text",
    "candidates_report",
    "profiles_report",
    "export_json",
    "export_csv",
)

DEFAULT_PREFIX = "[decoded]"
MAX_PREVIEW = 200
MAX_REPORT_ROWS = 2000
MAX_FULL_TEXT = 65536
MAX_HEXDUMP = 4096
EXPORT_FIELDS = ("address", "data_address", "call_site", "function", "recipe", "score", "plausible", "encoding",
                 "text", "output_hex", "error", "warnings", "status")
_SIMPLE_ESCAPES = MappingProxyType({"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\0": "\\0"})
_MARKDOWN = MappingProxyType({
    "\\": "\\\\", "|": "\\|", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]",
    "<": "&lt;", ">": "&gt;", "&": "&amp;", "#": "\\#",
})
_MARKERS = MappingProxyType({"utf-16le": "L", "utf-16be": "Lbe", "binary": "b"})
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class ReportRow:
    """Where an outcome came from and what was done with it (for :func:`outcomes_report`)."""

    call_site: Optional[int] = None
    function: str = ""
    function_start: Optional[int] = None
    status: str = ""


class _Raw(str):
    """A table cell that is already Markdown (links) and must not be escaped."""


def escape_text(text: str, limit: int = MAX_PREVIEW, *, binary: bool = False, quote: bool = False) -> str:
    """A single-line, printable rendering of ``text``.

    Backslash escapes replace control, format and unprintable characters
    (``binary=True`` also escapes everything from 0x7F up, for byte strings).
    With ``quote=True`` double quotes are escaped too.  Output longer than
    ``limit`` characters is cut and ends with ``...``.
    """
    pieces: List[str] = []
    size = 0
    for char in text:
        code = ord(char)
        if char in _SIMPLE_ESCAPES:
            piece = _SIMPLE_ESCAPES[char]
        elif quote and char == '"':
            piece = '\\"'
        elif binary and code >= 0x7F:
            piece = f"\\x{code:02x}"
        elif char.isprintable():
            piece = char
        elif code < 0x100:
            piece = f"\\x{code:02x}"
        elif code < 0x10000:
            piece = f"\\u{code:04x}"
        else:
            piece = f"\\U{code:08x}"
        if size + len(piece) > limit:
            pieces.append("...")
            break
        pieces.append(piece)
        size += len(piece)
    return "".join(pieces)


def preview(outcome: DecodeOutcome, limit: int = MAX_PREVIEW) -> str:
    """Escaped text of a decode outcome (or its error)."""
    if outcome.error is not None:
        return "error: " + escape_text(outcome.error, limit)
    return escape_text(outcome.text, limit, binary=outcome.encoding == "binary")


def format_address(address: Optional[int]) -> str:
    return "-" if address is None else f"0x{address:x}"


def address_link(address: Optional[int]) -> str:
    """A Markdown link that navigates Binary Ninja to ``address`` (``-`` for no address)."""
    if address is None:
        return "-"
    return f"[0x{address:x}](binaryninja://?expr=0x{address:x})"


def comment_line(outcome: DecodeOutcome, prefix: str = DEFAULT_PREFIX, limit: int = MAX_PREVIEW) -> str:
    """``[decoded] "text"`` (``L"..."`` for UTF-16LE, ``Lbe"..."`` for UTF-16BE, ``b"..."`` for undecodable bytes)."""
    if outcome.error is not None:
        return f"{prefix} error: {escape_text(outcome.error, limit)}"
    marker = _MARKERS.get(outcome.encoding, "")
    text = escape_text(outcome.text, limit, binary=outcome.encoding == "binary", quote=True)
    return f'{prefix} {marker}"{text}"'


def _lines(comment: str) -> List[str]:
    return comment.splitlines() if comment else []


def merge_comment(existing: str, line: str, prefix: str = DEFAULT_PREFIX) -> str:
    """Replace the ``prefix`` lines of ``existing`` with ``line``; other lines are kept."""
    kept = [item for item in _lines(existing) if not item.startswith(prefix)]
    kept.append(line)
    return "\n".join(kept)


def strip_comment(existing: str, prefix: str = DEFAULT_PREFIX) -> str:
    """``existing`` without its ``prefix`` lines."""
    return "\n".join(item for item in _lines(existing) if not item.startswith(prefix))


def md_escape(text: str) -> str:
    """Neutralise Markdown and HTML metacharacters in already single-line text."""
    return "".join(_MARKDOWN.get(char, char) for char in text)


def hexdump(data: bytes, limit: int = MAX_HEXDUMP) -> str:
    """Classic 16-bytes-per-line hex dump of the first ``limit`` bytes (plain text, ASCII column escaped)."""
    lines = []
    shown = bytes(data[:limit])
    for offset in range(0, len(shown), 16):
        chunk = shown[offset:offset + 16]
        hexes = " ".join(f"{byte:02x}" for byte in chunk)
        text = "".join(chr(byte) if 0x20 <= byte < 0x7F else "." for byte in chunk)
        lines.append(f"{offset:08x}  {hexes:<47}  {text}")
    if len(data) > limit:
        lines.append(f"... {len(data) - limit} more byte(s)")
    return "\n".join(lines)


def _cell(value: str) -> str:
    return value if isinstance(value, _Raw) else md_escape(value)


def _table(header: Sequence[str], rows: Iterable[Sequence[str]], total: int) -> List[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    shown = 0
    for row in rows:
        if shown >= MAX_REPORT_ROWS:
            break
        lines.append("| " + " | ".join(_cell(cell) for cell in row) + " |")
        shown += 1
    if total > shown:
        lines.append("")
        lines.append(f"{total - shown} more row(s) not shown.")
    return lines


def _notes(lines: List[str], notes: Sequence[str]) -> None:
    for note in notes:
        lines.append(f"> {md_escape(escape_text(note, 2000))}")
        lines.append("")


def outcomes_report(title: str, outcomes: Sequence[DecodeOutcome], recipe: Optional[str] = None,
                    threshold: Optional[float] = None, *, rows: Optional[Sequence[ReportRow]] = None,
                    notes: Sequence[str] = (), summary: Sequence[str] = (), full_output: bool = False) -> str:
    """Markdown table of decode outcomes.

    ``rows`` (one per outcome) add call-site, function and "Annotated"
    columns; ``notes`` are shown as quotes above the table (cancellation,
    warnings), ``summary`` lines below the counts.  With ``full_output`` and a
    single successful outcome, the whole decoded text and a hex dump follow.
    """
    plausible = sum(1 for outcome in outcomes if outcome.plausible)
    errors = sum(1 for outcome in outcomes if outcome.error is not None)
    lines = [f"# {md_escape(escape_text(title))}", ""]
    _notes(lines, notes)
    if recipe is not None:
        lines.append(f"Recipe: {md_escape(escape_text(recipe, 2000))}")
        lines.append("")
    counts = f"{len(outcomes)} string(s), {plausible} plausible, {errors} failed"
    if threshold is not None:
        counts += f" (threshold {threshold:.2f})"
    lines.append(counts)
    lines.append("")
    for line in summary:
        lines.append(md_escape(escape_text(line, 2000)))
        lines.append("")
    details = list(rows) if rows is not None else [ReportRow() for _ in outcomes]
    if len(details) != len(outcomes):
        raise ValueError("rows must match outcomes one to one")
    sites = any(row.call_site is not None for row in details)
    statuses = any(row.status for row in details)
    warned = any(outcome.warnings for outcome in outcomes)
    header = ["Address"] + (["Call site", "Function"] if sites else []) + ["Score", "Plausible", "Encoding"]
    header += (["Annotated"] if statuses else []) + ["Decoded"] + (["Notes"] if warned else [])

    def table_rows():
        for outcome, row in zip(outcomes, details):
            cells: List[str] = [_Raw(address_link(outcome.address))]
            if sites:
                function = row.function
                if row.function_start is not None:
                    name = md_escape(escape_text(function or f"sub_{row.function_start:x}", 200))
                    function = _Raw(f"[{name}](binaryninja://?expr=0x{row.function_start:x})")
                elif function:
                    function = escape_text(function, 200)
                cells += [_Raw(address_link(row.call_site)), function or "-"]
            cells += [f"{outcome.score:.3f}", "yes" if outcome.plausible else "no",
                      outcome.encoding if outcome.error is None else "-"]
            if statuses:
                # statuses quote exception text and warnings quote symbol names: keep each cell on one line
                cells.append(escape_text(row.status or "", 2000) or "-")
            cells.append(preview(outcome))
            if warned:
                cells.append(escape_text("; ".join(outcome.warnings), 2000) or "-")
            yield cells

    lines.extend(_table(header, table_rows(), len(outcomes)))
    if full_output and len(outcomes) == 1 and outcomes[0].ok:
        outcome = outcomes[0]
        lines += ["", "## Full output", "",
                  f"{len(outcome.output)} byte(s), {outcome.encoding}:", "",
                  md_escape(escape_text(outcome.text, MAX_FULL_TEXT, binary=outcome.encoding == "binary")),
                  "", "```", hexdump(outcome.output).replace("`", "'"), "```"]
    return "\n".join(lines) + "\n"


def outcomes_text(outcomes: Sequence[DecodeOutcome]) -> str:
    """Plain-text listing (one line per outcome) for logs and plain-text reports."""
    return "\n".join(
        f"{format_address(item.address)}  {item.score:.3f}  {preview(item)}" for item in outcomes
    ) + ("\n" if outcomes else "")


def candidates_report(title: str, candidates: Sequence[Candidate], address: Optional[int] = None, *,
                      pre: Optional[TransformPipeline] = None, post: Optional[TransformPipeline] = None,
                      strings: int = 1, notes: Sequence[str] = ()) -> str:
    """Markdown table of brute-force candidates, best first.

    The recipe column is the complete decoder (``pre``, the found key,
    ``post``); with several ``strings`` the score is their mean or minimum and
    the decoded column shows the first one.  When a repeating XOR key has a
    key-length penalty the table also shows the penalty and the value the
    candidates are ranked by, and a note explains why a lower score can rank
    higher.
    """
    lines = [f"# {md_escape(escape_text(title))}", ""]
    _notes(lines, notes)
    if address is not None:
        lines.append(f"Data at {address_link(address)}" + (f" ({strings} strings scored together)"
                                                            if strings > 1 else ""))
        lines.append("")
    elif strings > 1:
        lines.append(f"{strings} strings scored together")
        lines.append("")
    if not candidates:
        lines.append("No candidate produced mostly printable output.")
        return "\n".join(lines) + "\n"
    penalised = any(candidate.penalty > 0 for candidate in candidates)
    if penalised:
        lines.append(
            "Candidates are ranked by score minus a key-length penalty, so a lower score can rank higher: a longer "
            "repeating XOR key fits noise better, the more so the fewer bytes each key byte decodes (penalty = "
            f"{KEY_LENGTH_PENALTY:g} x key bytes not pinned down by the output, squared, / decoded bytes; key bytes "
            "under zero UTF-16 high bytes, a known plaintext or an encrypted terminator are pinned down).")
        lines.append("")
    rows = []
    for rank, candidate in enumerate(candidates, 1):
        text, encoding = decode_text(candidate.output)
        scores = [f"{candidate.score:.3f}"]
        if penalised:
            scores += [f"{candidate.penalty:.3f}" if candidate.penalty else "-", f"{candidate.rank_score:.3f}"]
        rows.append((str(rank), format_recipe(candidate.recipe_config(pre, post)), *scores,
                     encoding, escape_text(text, binary=encoding == "binary")))
    header = ("Rank", "Recipe", "Score") + (("Penalty", "Ranked by") if penalised else ()) + ("Encoding", "Decoded")
    lines.extend(_table(header, rows, len(rows)))
    return "\n".join(lines) + "\n"


def profiles_report(profiles: Sequence["DecoderProfile"]) -> str:
    """Markdown table of decoder profiles."""
    lines = ["# String Decoder profiles", ""]
    if not profiles:
        lines.append("No profiles saved yet.")
        return "\n".join(lines) + "\n"

    def source(profile: "DecoderProfile") -> str:
        return ", ".join(f"{key}={value}" for key, value in profile.source.items()) or "-"

    rows = (
        (profile.name, f"{profile.scoring_threshold:.2f}", profile.recipe, source(profile), profile.description)
        for profile in profiles
    )
    lines.extend(_table(("Name", "Threshold", "Recipe", "String settings", "Description"), (
        tuple(escape_text(cell, 500) for cell in row) for row in rows
    ), len(profiles)))
    return "\n".join(lines) + "\n"


def _record(record: Mapping[str, Any]) -> Dict[str, Any]:
    return {field: record.get(field) for field in EXPORT_FIELDS}


def export_json(records: Sequence[Mapping[str, Any]], title: str = "") -> str:
    """Decoded strings as a JSON document (``{"title": ..., "strings": [...]}``, fields as :data:`EXPORT_FIELDS`)."""
    return json.dumps({"title": title, "strings": [_record(record) for record in records]}, indent=2,
                      ensure_ascii=True) + "\n"


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(item) for item in value)
    value = str(value)
    # no cap: the export holds the full text, as the JSON export does (an escape is at most 10 characters)
    text = escape_text(value, 10 * len(value))
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


def export_csv(records: Sequence[Mapping[str, Any]]) -> str:
    """Decoded strings as CSV (header :data:`EXPORT_FIELDS`); text is escaped and formula-like cells defused."""
    stream = io.StringIO()
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(EXPORT_FIELDS)
    for record in records:
        row = _record(record)
        writer.writerow([_csv_cell(row[field]) for field in EXPORT_FIELDS])
    return stream.getvalue()
