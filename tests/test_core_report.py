from __future__ import annotations

from string_decoder.core import report as R
from string_decoder.core.bruteforce import brute_force
from string_decoder.core.ciphers import xor_single
from string_decoder.core.engine import DecodeOutcome
from string_decoder.core.profiles import DecoderProfile
from string_decoder.core.report import (
    DEFAULT_PREFIX, candidates_report, comment_line, escape_text, format_address, md_escape, merge_comment,
    outcomes_report, outcomes_text, preview, profiles_report, strip_comment,
)


def outcome(text="kernel32.dll", encoding="ascii", address=0x1000, error=None, plausible=True, score=0.9):
    return DecodeOutcome(address, b"src", text.encode("latin-1", "replace"), score, plausible, text, encoding, error)


def test_escape_text():
    assert escape_text("plain text") == "plain text"
    assert escape_text("a\\b\n\r\t\0") == "a\\\\b\\n\\r\\t\\0"
    assert escape_text("\x01\x7f") == "\\x01\\x7f"
    assert escape_text("café ☃") == "café ☃"
    assert escape_text("café", binary=True) == "caf\\xe9"
    assert escape_text("evil‮txt.exe") == "evil\\u202etxt.exe"  # bidi override is never shown raw
    assert escape_text("\U000e0001") == "\\U000e0001"
    assert escape_text('say "hi"') == 'say "hi"'
    assert escape_text('say "hi"', quote=True) == 'say \\"hi\\"'
    assert escape_text("x" * 300) == "x" * 200 + "..."
    assert escape_text("ab\ncd", limit=3) == "ab..."
    assert escape_text("", limit=0) == ""


def test_preview_and_comment_lines():
    assert preview(outcome()) == "kernel32.dll"
    assert preview(outcome(error="bad\ninput")) == "error: bad\\ninput"
    assert comment_line(outcome()) == '[decoded] "kernel32.dll"'
    assert comment_line(outcome("wide", "utf-16le")) == '[decoded] L"wide"'
    assert comment_line(outcome("\x01\xff", "binary")) == '[decoded] b"\\x01\\xff"'
    assert comment_line(outcome('a"b')) == '[decoded] "a\\"b"'
    assert comment_line(outcome(error="oops"), prefix="[x]") == "[x] error: oops"
    assert format_address(None) == "-" and format_address(0x401000) == "0x401000"


def test_merge_and_strip_comments():
    assert merge_comment("", "[decoded] \"a\"") == "[decoded] \"a\""
    existing = "user note\n[decoded] \"old\"\nanother"
    merged = merge_comment(existing, "[decoded] \"new\"")
    assert merged == "user note\nanother\n[decoded] \"new\""
    assert strip_comment(merged) == "user note\nanother"
    assert strip_comment("[decoded] \"only\"") == ""
    assert strip_comment("") == ""
    assert merge_comment("[other] x", "[mine] y", prefix="[mine]") == "[other] x\n[mine] y"


def test_markdown_escaping_neutralises_injection():
    hostile = "<script>alert(1)</script> | `code` *b* _i_ [l](x) # & \\"
    escaped = md_escape(hostile)
    assert "<" not in escaped and ">" not in escaped
    assert "&lt;script&gt;" in escaped and "&amp;" in escaped
    assert "\\|" in escaped and "\\`" in escaped and "\\*" in escaped and "\\_" in escaped and "\\[" in escaped
    assert "\\#" in escaped and "\\\\" in escaped


def test_outcomes_report():
    items = [outcome(), outcome("<b>|x", address=None, plausible=False, score=0.1), outcome(error="failed")]
    report = outcomes_report("Decoded <strings>", items, "xor_single(key=0x55)", 0.5)
    assert report.startswith("# Decoded &lt;strings&gt;\n")
    assert "Recipe: xor\\_single(key=0x55)" in report
    assert "3 string(s), 2 plausible, 1 failed (threshold 0.50)" in report
    assert "| [0x1000](binaryninja://?expr=0x1000) | 0.900 | yes | ascii | kernel32.dll |" in report
    assert "| - | 0.100 | no | ascii | &lt;b&gt;\\|x |" in report
    assert "error: failed" in report
    assert outcomes_report("t", [])  # no rows is fine
    text = outcomes_text(items)
    assert text.splitlines()[0] == "0x1000  0.900  kernel32.dll"
    assert outcomes_text([]) == ""


def test_report_row_limit(monkeypatch):
    monkeypatch.setattr(R, "MAX_REPORT_ROWS", 2)
    report = outcomes_report("t", [outcome()] * 5)
    assert report.count("| [0x1000](binaryninja://?expr=0x1000) |") == 2
    assert "3 more row(s) not shown." in report


def test_candidates_and_profiles_reports():
    candidates = brute_force(xor_single(b"GetProcAddress", 0x5A), top=3)
    report = candidates_report("Brute force", candidates, 0x2000)
    assert "Data at [0x2000](binaryninja://?expr=0x2000)" in report
    assert "| 1 | xor\\_single(key=0x5a) |" in report and "GetProcAddress" in report
    assert "No candidate" in candidates_report("Brute force", [])
    assert "No profiles saved yet." in profiles_report([])
    profile = DecoderProfile.from_recipe("demo|profile", "xor_single(0x55)", 0.6, "my <desc>")
    listing = profiles_report([profile])
    assert "| demo\\|profile | 0.60 | xor\\_single(key=0x55) | - | my &lt;desc&gt; |" in listing
    assert DEFAULT_PREFIX == "[decoded]"
