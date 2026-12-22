"""Plugin commands and dialogs added after the first release."""

from __future__ import annotations

import json
import os
import re

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core import ciphers as C
from string_decoder.core.extract import LAYOUTS, TERMINATORS
from string_decoder.core.profiles import DecoderProfile
from string_decoder.core.table import TABLE_KINDS
from string_decoder.plugin import load_profiles, save_profiles

BASE = 0x1000
RECIPE_PROMPT = "Recipe (ignored when a profile is chosen)"
RECIPE = "xor_single(0x55)"


def enc(text: bytes) -> bytes:
    return C.xor_single(text, 0x55)


def make_view():
    data = bytearray(0x400)
    data[0x00:0x0D] = enc(b"kernel32.dll") + b"\x00"
    data[0x40:0x4D] = enc(b"advapi32.dll") + b"\x00"
    data[0x80:0x8E] = C.xor_single(b"GetProcAddress", 0x5A)
    data[0x100:0x104] = BASE.to_bytes(4, "little")
    data[0x104:0x108] = (BASE + 0x40).to_bytes(4, "little")
    data[0x200:0x20F] = enc(b"one") + b"\x00" + enc(b"two") + b"\x00" + enc(b"three") + b"\x00"
    return bn.BinaryView(bytes(data), start=BASE)


def make_calls(bv=None):
    bv = bv or make_view()
    decryptor = bv.add_function(0x2000, "decrypt")
    caller = bv.add_function(0x3000, "main", 0x100)
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    bv.add_call(caller, 0x3020, decryptor.start, [BASE + 0x40, 12])
    return bv, decryptor, caller


def logged(level):
    return [line for lvl, line, _ in bn.LOG if lvl == level]


def edit_state(bv, key, change):
    """Change the payload of stored versioned state in place (as a damaged database would hold it)."""
    document = json.loads(bv.metadata[key])
    change(document["data"])
    bv.metadata[key] = json.dumps(document)


def families_prompt(plugin):
    return "Families (comma-separated; " + ", ".join(plugin.FAMILIES) + ")"


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def test_new_settings_and_run_options(plugin_env):
    config = plugin_env.read_config()
    assert config.terminator == "auto" and config.tags and config.inline_strings and not config.name_strings
    assert config.families == plugin_env.PLUGIN_DEFAULT_FAMILIES and config.max_key_length == 16
    assert config.apply_options().only_plausible and not config.apply_options().preview
    assert not config.apply_options(1).only_plausible and config.apply_options(2).preview
    bn.Settings.values.update({"string_decoder.commentLength": 10 ** 6, "string_decoder.bruteForceMaxKeyLength": 1,
                               "string_decoder.maxLength": float("nan")})
    config = plugin_env.read_config()
    assert config.comment_length == 4096 and config.max_key_length == 2 and config.max_length == 4096
    assert len(plugin_env.TABLE_CHOICES) == len(TABLE_KINDS)
    assert len(plugin_env.INDIRECT_CHOICES) == 3 and len(plugin_env.UNIT_CHOICES) == 3


# ---------------------------------------------------------------------------
# decode commands
# ---------------------------------------------------------------------------

def test_preview_writes_nothing_and_shows_the_full_output(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Annotate": 2})
    task = plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert task.outcome[0].outcome.text == "kernel32.dll" and bv.comments == {}
    markdown = bv.reports[-1][1]
    assert "Preview only: nothing was written" in markdown and "## Full output" in markdown
    assert "preview: nothing written" in markdown
    assert A.load_results(bv)[0]["text"] == "kernel32.dll"


def test_annotate_all_and_summary_of_skipped_results(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: "xor_single(0x99)"})
    plugin_env.cmd_decode_selection(bv, BASE, 12)
    markdown = bv.reports[-1][1]
    assert "were not annotated (Annotate: plausible results only)" in markdown and bv.comments == {}
    assert "skipped: below threshold" in markdown
    bn.queue_response("form", {RECIPE_PROMPT: "xor_single(0x99)", "Annotate": 1})
    plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert BASE in bv.comments


def test_last_inputs_are_remembered_per_binary(plugin_env):
    bv = make_view()
    bn.queue_response("form", {RECIPE_PROMPT: "xor_single(0x55) | not | not",
                               "Decoded terminator": TERMINATORS.index("nul")})
    plugin_env.cmd_decode_selection(bv, BASE, 12)
    plugin_env.cmd_decode_selection(bv, BASE, 12)  # cancelled: just look at the defaults
    fields = {field.prompt: field for field in bn.FORMS[-1][1] if hasattr(field, "prompt")}
    assert fields[RECIPE_PROMPT].default == "xor_single(0x55) | not | not"  # as typed
    assert fields["Decoded terminator"].default == TERMINATORS.index("nul")
    assert A.load_inputs(bv)["terminator"] == "nul"


def test_profile_read_problems_are_shown_in_the_dialog(plugin_env):
    path = A.profiles_path()
    os.makedirs(os.path.dirname(path))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("{broken")
    plugin_env.cmd_decode_selection(make_view(), BASE, 12)
    labels = [field.text for field in bn.FORMS[-1][1] if isinstance(field, bn.LabelField)]
    assert labels and labels[0].startswith("Saved profiles could not be read:")


def test_decode_at_offers_the_referenced_string(plugin_env):
    bv, decryptor, caller = make_calls()
    bv.data_refs[0x3010] = [BASE + 0x40]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE})
    task = plugin_env.cmd_decode_at(bv, 0x3010)
    title, fields = bn.FORMS[-1]
    assert "0x1040" in title and any(getattr(field, "prompt", "") == "Decode the string at" for field in fields)
    assert task.outcome[0].outcome.text == "advapi32.dll"
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Decode the string at": 1})
    plugin_env.cmd_decode_at(bv, 0x3010)
    assert "the bytes decoded are instruction bytes" in bv.reports[-1][1]


def test_decode_at_with_a_profile_that_stores_the_layout(plugin_env):
    bv = make_view()
    bv.write(BASE + 0x300, b"\x0c" + enc(b"advapi32.dll"))
    save_profiles(A.profiles_path(), [DecoderProfile.from_recipe("p8", RECIPE, layout="prefix8", max_length=64)])
    bn.queue_response("form", {"Decoder": 1})
    task = plugin_env.cmd_decode_at(bv, BASE + 0x300)
    assert task.outcome[0].outcome.text == "advapi32.dll"


def test_decode_calls_title_columns_binding_and_rerun(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    assert bn.FORMS[-1][0] == "String Decoder: decode 2 call(s) of decrypt"
    markdown = bv.reports[-1][1]
    assert "| Call site | Function |" in markdown and "[main](binaryninja://?expr=0x3000)" in markdown
    assert "2 string comment(s), 2 call-site comment(s)" in markdown
    assert A.load_bindings(bv)[decryptor.start]["options"]["length_index"] == 1
    bv.add_call(caller, 0x3030, decryptor.start, [BASE, 12])  # a call found by later analysis
    task = plugin_env.cmd_rerun_bindings(bv)
    assert [item.call_site for item in task.outcome] == [0x3010, 0x3020, 0x3030]
    assert caller.comments[0x3030] == '[decoded] "kernel32.dll"'
    edit_state(bv, A.BINDINGS_KEY, lambda data: data.update({f"{0x9000:x}": {"pipeline": [], "options": {}}}))
    task = plugin_env.cmd_rerun_bindings(bv)
    assert "decryptor at 0x9000 skipped: there is no function at 0x9000 any more" in bv.reports[-1][1]


def test_rerun_without_bindings(plugin_env):
    assert plugin_env.cmd_rerun_bindings(make_view()) is None
    assert "No decryptor has been decoded" in logged("info")[-1]


def test_decode_calls_with_profile_settings_and_partial_results(plugin_env):
    bv, decryptor, caller = make_calls()
    save_profiles(A.profiles_path(), [DecoderProfile.from_recipe("lengths", RECIPE, pointer_index=0, length_index=1)])
    bn.queue_response("form", {"Decoder": 1})
    task = plugin_env.cmd_decode_calls(bv, decryptor)
    assert [item.outcome.text for item in task.outcome] == ["kernel32.dll", "advapi32.dll"]
    bn.BackgroundTaskThread.auto_cancel_after = 1
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE})
    plugin_env.cmd_decode_calls(bv, decryptor)
    assert "Cancelled after 1 of 2 call sites; results are partial." in bv.reports[-1][1]


def test_decode_calls_without_callers_explains_where_to_run_it(plugin_env):
    bv = make_view()
    lonely = bv.add_function(0x2800, "lonely")
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE})
    plugin_env.cmd_decode_calls(bv, lonely)
    assert "Run this command from inside the decryptor" in bv.reports[-1][1]


def test_decode_all_calls_of_the_called_function(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    task = plugin_env.cmd_decode_called(bv, 0x3010)
    assert [item.outcome.text for item in task.outcome] == ["kernel32.dll", "advapi32.dll"]
    assert plugin_env.cmd_decode_called(bv, 0x3011) is None
    assert "There is no direct call of a function at 0x3011" in logged("error")[-1]


def test_call_dialog_validation(plugin_env):
    bv, decryptor, _ = make_calls()
    for answer in ({"Pointer argument (0 = first)": 40}, {"Length adjustment (added to the length)": 1 << 20}):
        bn.queue_response("form", dict(answer, **{RECIPE_PROMPT: RECIPE}))
        assert plugin_env.cmd_decode_calls(bv, decryptor) is None
    assert all(line.startswith("Invalid input") for line in logged("error"))


def test_decode_table_lookups(plugin_env):
    bv = make_view()
    getter = bv.add_function(0x2000, "get_string")
    caller = bv.add_function(0x3000, "main", 0x100)
    bv.add_call(caller, 0x3010, getter.start, [1])
    bv.add_call(caller, 0x3020, getter.start, [0])
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table address": f"0x{BASE + 0x100:x}",
                               "Decoded terminator": TERMINATORS.index("nul")})
    task = plugin_env.cmd_decode_table_calls(bv, getter)
    assert [item.outcome.text for item in task.outcome] == ["advapi32.dll", "kernel32.dll"]
    assert "table" in A.load_bindings(bv)[getter.start]
    task = plugin_env.cmd_rerun_bindings(bv)
    assert [item.outcome.text for item in task.outcome] == ["advapi32.dll", "kernel32.dll"]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table address": "somewhere"})
    assert plugin_env.cmd_decode_table_calls(bv, getter) is None
    assert "is not a number" in logged("error")[-1]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table address": "0x100", "Table layout": TABLE_KINDS.index("nul"),
                               "Blob address for {offset, length} records (empty = table address)": "-1"})
    assert plugin_env.cmd_decode_table_calls(bv, getter) is None
    assert "64-bit address" in logged("error")[-1]


def test_decode_selection_as_table(plugin_env):
    bv = make_view()
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table layout": TABLE_KINDS.index("nul")})
    task = plugin_env.cmd_decode_selection_table(bv, BASE + 0x200, 14)
    assert [item.outcome.text for item in task.outcome] == ["one", "two", "three"]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table layout": TABLE_KINDS.index("pointers"),
                               "String layout": LAYOUTS.index("cstring")})
    task = plugin_env.cmd_decode_selection_table(bv, BASE + 0x100, 8)
    assert [item.outcome.text for item in task.outcome] == ["kernel32.dll", "advapi32.dll"]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Record size (fixed-size records)": 0})
    assert plugin_env.cmd_decode_selection_table(bv, BASE, 8) is None


def test_patching_asks_first(plugin_env):
    bv = make_view()
    bn.Settings.values["string_decoder.patchBytes"] = True
    bn.UI_ENABLED = True
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE})
    plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert any("patching declined" in line for line in logged("info"))
    assert any("Overwrite the encoded bytes of 1 decoded string(s)" in text for _, text, _ in bn.MESSAGES)
    assert bv.read(BASE, 4) == enc(b"kern")
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE})
    plugin_env.cmd_decode_selection(bv, BASE, 12)  # answered Yes (the default)
    assert bv.read(BASE, 12) == b"kernel32.dll"
    assert "Patched: 0x1000-0x100c (Undo reverts it)." in bv.reports[-1][1]


# ---------------------------------------------------------------------------
# brute force
# ---------------------------------------------------------------------------

def test_brute_force_follow_up_applies_a_candidate(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {})
    bn.queue_response("choice", 1)  # decode and annotate with #1
    plugin_env.cmd_brute_force(bv, BASE + 0x80, 14)
    assert bv.comments[BASE + 0x80] == '[decoded] "GetProcAddress"'
    choices = [prompt for kind, prompt in bn.PROMPTS if kind == "choice"]
    assert choices == ["Use a candidate?"]


def test_brute_force_follow_up_saves_a_profile(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Recipe before the searched step (optional)": "not | not"})
    bn.queue_response("choice", 2)  # save #1 as a profile
    bn.queue_response("form", {"Profile name": "found"})
    plugin_env.cmd_brute_force(bv, BASE + 0x80, 14)
    [profile] = load_profiles(A.profiles_path())
    assert profile.name == "found" and profile.recipe == "not | not | xor_single(key=0x5a)"
    assert profile.terminator == "auto"
    bn.queue_response("form", {})
    bn.queue_response("choice", 0)  # done
    plugin_env.cmd_brute_force(bv, BASE + 0x80, 14)


def test_brute_force_dialog_validation(plugin_env):
    bv = make_view()
    prompt = families_prompt(plugin_env)
    for answer, fragment in (({prompt: "xor_single, rot13"}, "unknown family 'rot13'"), ({prompt: " , "}, "at least one"),
                             ({"Recipe before the searched step (optional)": "rot13"}, "recipe before"),
                             ({"Known plaintext for xor_multi (optional; hex:... for bytes)": "hex:zz"}, "hex digits"),
                             ({"Number of candidates": 0}, "number of candidates")):
        bn.queue_response("form", answer)
        assert plugin_env.cmd_brute_force(bv, BASE, 12) is None
        assert fragment in logged("error")[-1]


def test_brute_force_with_a_crib_and_slow_family_note(plugin_env):
    bv = make_view()
    secret = C.xor_multi(b"Software\\Microsoft\\Windows\\CurrentVersion\\Run", b"\x10\x20\x30")
    bv.write(BASE + 0x300, secret)
    prompt = families_prompt(plugin_env)
    bn.queue_response("form", {prompt: "xor_multi, xor_add",
                               "Known plaintext for xor_multi (optional; hex:... for bytes)": "hex:536f667477617265",
                               "Known plaintext offset in bytes (-1 = search)": 0})
    task = plugin_env.cmd_brute_force(bv, BASE + 0x300, len(secret))
    assert bytes.fromhex(task.outcome[0].config["key"]) == b"\x10\x20\x30"
    assert any("xor_add try about 65,000 keys" in line for line in logged("info"))


def test_brute_force_at_address(plugin_env):
    bv = make_view()
    bn.queue_response("form", {})
    task = plugin_env.cmd_brute_force_at(bv, BASE)
    assert dict(task.outcome[0].config) == {"name": "xor_single", "key": 0x55}
    bn.queue_response("form", {})
    assert plugin_env.cmd_brute_force_at(bv, 0x9000).outcome == []
    bn.queue_response("form", {"Fixed length / max length": 0})
    assert plugin_env.cmd_brute_force_at(bv, BASE) is None


def test_brute_force_strings_passed_to_a_function(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Rank keys by": 1})
    bn.queue_response("choice", 1)  # decode all calls with the best key
    bn.queue_response("form", {})  # ... and annotate the plausible results (the default)
    task = plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert dict(task.outcome[0].config) == {"name": "xor_single", "key": 0x55}
    assert "2 strings scored together" in bv.reports[-2][1]
    assert caller.comments[0x3010] == '[decoded] "kernel32.dll"'
    title, fields = bn.FORMS[-1]
    assert title == "String Decoder: decode all calls with #1"
    assert [field.prompt for field in fields] == ["Annotate"]
    lonely = bv.add_function(0x2800, "lonely")
    bn.queue_response("form", {})
    assert plugin_env.cmd_brute_force_calls(bv, lonely).outcome == []
    assert "No string could be read" in bv.reports[-1][1]
    bn.queue_response("form", {"Pointer argument (0 = first)": 99})
    assert plugin_env.cmd_brute_force_calls(bv, decryptor) is None


def test_brute_force_reports_strings_the_pre_recipe_left_out(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("choice", 0)  # no follow-up action
    samples = [b"!!!", C.base64_encode(enc(b"kernel32.dll")), C.base64_encode(enc(b"advapi32.dll")), b""]
    options = plugin_env.BruteOptions(("xor_single",), plugin_env.TransformPipeline.from_config(
        [{"name": "base64_decode"}]), None, "none", 3, b"", None, False, 8)
    task = plugin_env._run_brute(bv, "test", lambda _: (samples, BASE, []), options, lambda *_: None, {})
    assert dict(task.outcome[0].config) == {"name": "xor_single", "key": 0x55}
    assert task.outcome[0].indices == (1, 2)
    note = "2 of 4 string(s) scored, 2 left out (string 1: the pre-recipe failed: "
    assert any(line.startswith(note) and line.endswith(", and others)") for line in logged("warn"))
    report = bv.reports[-1][1]
    assert note in report and "2 strings scored together" in report and "4 strings scored together" not in report


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------

def test_results_show_export_and_save(plugin_env, tmp_path):
    bv, decryptor, caller = make_calls()
    assert plugin_env.cmd_show_results(bv) is None and plugin_env.cmd_export_results(bv) is None
    assert plugin_env.cmd_save_output(bv) is None
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    bn.UI_ENABLED = True
    assert plugin_env.cmd_show_results(bv) == 2
    assert "[0x3010](binaryninja://?expr=0x3010)" in bv.reports[-1][1]
    target = tmp_path / "out.json"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_results(bv).outcome == 2  # written in a background task
    assert json.loads(target.read_text(encoding="utf-8"))["strings"][1]["text"] == "advapi32.dll"
    csv_target = tmp_path / "out.csv"
    bn.queue_response("save_filename", str(csv_target))
    plugin_env.cmd_export_results(bv)
    assert csv_target.read_text(encoding="utf-8").splitlines()[0].startswith("address,data_address")
    assert plugin_env.cmd_export_results(bv) is None  # dialog cancelled
    bn.queue_response("save_filename", str(tmp_path))  # a directory: cannot be written
    assert plugin_env.cmd_export_results(bv).outcome is None and "not exported" in logged("error")[-1]
    raw = tmp_path / "raw.bin"
    bn.queue_response("choice", 1)
    bn.queue_response("save_filename", str(raw))
    assert plugin_env.cmd_save_output(bv) == 12 and raw.read_bytes() == b"advapi32.dll"
    assert plugin_env.cmd_save_output(bv) is None  # choice cancelled
    bn.queue_response("choice", 0)
    assert plugin_env.cmd_save_output(bv) is None  # file dialog cancelled
    bn.queue_response("choice", 0)
    bn.queue_response("save_filename", str(tmp_path))
    assert plugin_env.cmd_save_output(bv) is None
    edit_state(bv, A.RESULTS_KEY, lambda data: data["records"][0].update({"output_hex": "zz"}))
    bn.queue_response("choice", 0)
    assert plugin_env.cmd_save_output(bv) is None and "damaged" in logged("error")[-1]


# ---------------------------------------------------------------------------
# profiles, clearing, errors, the string recognizer
# ---------------------------------------------------------------------------

def test_replacing_a_profile_asks_first(plugin_env):
    bv = make_view()
    bn.queue_response("form", {"Profile name": "x", "Recipe": RECIPE})
    plugin_env.cmd_save_profile(bv)
    bn.UI_ENABLED = True
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    bn.queue_response("form", {"Profile name": "X", "Recipe": "not"})
    assert plugin_env.cmd_save_profile(bv) is None
    assert any("Replace the saved profile 'x' (xor_single(key=0x55))?" in text for _, text, _ in bn.MESSAGES)
    assert load_profiles(A.profiles_path())[0].recipe == "xor_single(key=0x55)"
    bn.queue_response("form", {"Profile name": "X", "Recipe": "not"})
    plugin_env.cmd_save_profile(bv)
    assert load_profiles(A.profiles_path())[0].recipe == "not"
    assert bn.MESSAGES[-1][1] == "Saved profile 'X' (1 profile(s) stored)."


def test_clear_asks_and_reports(plugin_env):
    bv, decryptor, caller = make_calls()
    assert plugin_env.cmd_clear(bv) is None
    assert "has not annotated this binary" in logged("info")[-1]
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    bn.UI_ENABLED = True
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin_env.cmd_clear(bv) is None and bv.comments  # declined
    assert plugin_env.cmd_clear(bv).outcome == 4
    assert bn.MESSAGES[-1][1].startswith("Removed 4 comment line(s), 0 highlight(s), 4 tag(s)")
    assert "Patched bytes were not reverted (use Undo for that)." in bn.MESSAGES[-1][1]


def test_background_failures_are_shown(plugin_env):
    bn.UI_ENABLED = True

    def work(task):
        raise RuntimeError("disk on fire")

    plugin_env._start("export", work)
    assert bn.MESSAGES[-1][1] == "Export failed: disk on fire. Details are in the log."
    wrapped = plugin_env._safe(lambda bv: 1 / 0, "Decode selection")
    assert wrapped(make_view()) is None
    assert bn.MESSAGES[-1][1] == "Decode selection failed: division by zero. Details are in the log."
    assert "Traceback" in logged("error")[-1]


def test_string_recognizer(plugin_env, monkeypatch):
    plugin_env._register_recognizer()
    [recognizer] = bn.StringRecognizer.registered
    assert recognizer.recognizer_name == "string_decoder.decoded"
    assert bn.CustomStringType.registered[0].string_prefix == "decoded:"
    bv = make_view()
    hlil = type("HLIL", (), {"view": bv})()
    instr = type("Instr", (), {"function": hlil})()
    pointer = bn.Type.pointer_of_width(4, bn.Type.char())
    assert not recognizer.is_valid_for_type(hlil, pointer)  # nothing decoded in this view yet
    A.apply_results(bv, [A.decode_at(bv, BASE, plugin_env.parse_recipe(RECIPE), A.StringSource())])
    assert recognizer.is_valid_for_type(hlil, pointer) and recognizer.is_valid_for_type(hlil, bn.Type.int(4))
    assert not recognizer.is_valid_for_type(hlil, bn.Type.array(bn.Type.char(), 4))
    assert not recognizer.is_valid_for_type(None, pointer)
    found = recognizer.recognize_constant_pointer(instr, pointer, BASE)
    assert found.value == "kernel32.dll" and found.location.address == BASE and found.location.length == 12
    assert recognizer.recognize_constant(instr, pointer, BASE + 1) is None
    monkeypatch.setattr(bn.CustomStringType, "register", staticmethod(lambda *args: (_ for _ in ()).throw(
        RuntimeError("License is not valid"))))
    plugin_env._register_recognizer()
    assert "cannot be shown in decompiled code: License is not valid" in logged("warn")[-1]
    monkeypatch.delattr(bn, "StringRecognizer")
    plugin_env._register_recognizer()
    assert "no string recognizers" in logged("info")[-1]
    bn.Settings.values["string_decoder.inlineStrings"] = False
    plugin_env._register_recognizer()
    assert "are not shown in decompiled code" in logged("info")[-1]


def test_steps_report_explains_the_new_syntax(plugin_env):
    markdown, plaintext = plugin_env.steps_report()
    assert "`@0x401000:16`" in markdown and "`$arg2`" in markdown and "md5" in markdown
    assert "hex_decode(lenient=false)" in plaintext and "base58_decode(alphabet=bitcoin)" in plaintext
    assert "xxtea_decrypt(key, rounds=0, delta=0x9e3779b9, endian=little)" in plaintext


# ---------------------------------------------------------------------------
# brute-force follow-up, known plaintext and notes
# ---------------------------------------------------------------------------

def test_an_explicitly_picked_candidate_is_annotated_below_the_threshold(plugin_env):
    """Regression: the follow-up used the default 'plausible only' and silently annotated nothing."""
    from string_decoder.core.scoring import DEFAULT_THRESHOLD, score_plaintext

    assert score_plaintext(b"OK") <= DEFAULT_THRESHOLD  # a real string that scores below the threshold
    data = bytearray(0x100)
    data[0x10:0x13] = C.not_bytes(b"OK\x00")
    bv = bn.BinaryView(bytes(data), start=BASE)
    bn.UI_ENABLED = True
    bn.queue_response("form", {families_prompt(plugin_env): "not"})
    bn.queue_response("choice", 1)  # "Decode and annotate with #1"
    task = plugin_env.cmd_brute_force(bv, BASE + 0x10, 3)
    assert task.outcome[0].output == b"OK" and task.outcome[0].score <= DEFAULT_THRESHOLD
    assert bv.comments[BASE + 0x10] == '[decoded] "OK"'
    assert "skipped: below threshold" not in bv.reports[-1][1]
    asked = [getattr(field, "prompt", "") for _, fields in bn.FORMS for field in fields]
    assert "Annotate" not in asked  # the pick is the answer: nothing else was asked


def test_a_picked_key_for_all_calls_asks_what_to_annotate(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    bn.queue_response("form", {})
    bn.queue_response("choice", 1)
    bn.queue_response("form", {"Annotate": 2})  # preview only
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert caller.comments == {} and bv.comments == {}
    assert "preview: nothing written" in bv.reports[-1][1]
    bn.queue_response("form", {})
    bn.queue_response("choice", 1)
    bn.queue_response("form", None)  # the question was cancelled: nothing is decoded
    reports = len(bv.reports)
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert len(bv.reports) == reports + 1 and caller.comments == {}


def test_known_plaintext_in_utf16(plugin_env):
    assert plugin_env.crib_bytes("Create") == b"Create"
    assert plugin_env.crib_bytes("Create", 1) == "Create".encode("utf-16-le")
    assert plugin_env.crib_bytes("hex:4300", 1) == b"C\x00"  # hex: is always raw bytes
    assert plugin_env.crib_bytes("", 1) == b""
    try:
        plugin_env.crib_bytes("\ud800")
    except plugin_env.ParseError as exc:
        assert "cannot be encoded" in str(exc)
    else:  # pragma: no cover - would be a failure
        raise AssertionError("a lone surrogate was encoded")
    wide = "CreateRemoteThread".encode("utf-16-le") + b"\x00\x00"
    key = b"\x13\x37\xc0\xde\x42\x99\x10"
    bv = bn.BinaryView(bytes(16) + C.xor_multi(wide, key) + bytes(16), start=BASE)
    bn.queue_response("form", {families_prompt(plugin_env): "xor_multi",
                               "Known plaintext for xor_multi (optional; hex:... for bytes)": "Create",
                               "Known plaintext encoding": 1, "Known plaintext offset in bytes (-1 = search)": 0})
    task = plugin_env.cmd_brute_force(bv, BASE + 16, len(wide))
    assert bytes.fromhex(task.outcome[0].config["key"]) == key
    assert task.outcome[0].output == wide[:-2]
    title, fields = bn.FORMS[-1]
    encoding = [field for field in fields if getattr(field, "prompt", "") == "Known plaintext encoding"]
    assert encoding and list(encoding[0].choices) == list(plugin_env.CRIB_ENCODINGS)


def test_brute_force_reports_explain_the_key_length_penalty(plugin_env):
    plain = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    bv = bn.BinaryView(C.xor_multi(plain, b"AB12") + bytes(16), start=BASE)
    bn.UI_ENABLED = True
    bn.queue_response("form", {families_prompt(plugin_env): "xor_multi", "Number of candidates": 5})
    task = plugin_env.cmd_brute_force(bv, BASE, len(plain))
    best = task.outcome[0]
    assert bytes.fromhex(best.config["key"]) == b"AB12" and best.penalty > 0
    _, markdown, plaintext = bv.reports[-1]
    assert "| Rank | Recipe | Score | Penalty | Ranked by | Encoding | Decoded |" in markdown
    assert "ranked by score minus a key-length penalty" in markdown
    assert f"{best.score:.3f} (ranked by {best.rank_score:.3f})" in plaintext.splitlines()[0]
    assert any(f"ranked by {best.rank_score:.3f}" in line for line in logged("info"))


def test_brute_force_at_an_instruction_says_so(plugin_env):
    """Regression: without a data reference the instruction bytes were brute-forced silently."""
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    bn.queue_response("form", {})
    plugin_env.cmd_brute_force_at(bv, 0x3010)  # inside main, no single data reference
    assert "no single data reference was found there: the bytes searched are instruction bytes" in bv.reports[-1][1]
    bv.data_refs[0x3020] = [BASE + 0x40]
    bn.queue_response("form", {})
    task = plugin_env.cmd_brute_force_at(bv, 0x3020)  # the referenced string is searched, no note
    assert task.outcome[0].output == b"advapi32.dll"
    assert "instruction bytes" not in bv.reports[-1][1]
    bn.queue_response("form", {"Fixed length / max length": 4})
    bv.add_function(0x9000, "unmapped", 0x10)
    plugin_env.cmd_brute_force_at(bv, 0x9000)  # nothing readable: the note is still given
    assert "instruction bytes" in bv.reports[-1][1] and "No string at 0x9000" in bv.reports[-1][1]


# ---------------------------------------------------------------------------
# stored state, table limits and cancellation, background tasks, thresholds
# ---------------------------------------------------------------------------

def test_bindings_without_optional_values_are_stored_and_rerun(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Decoded terminator": TERMINATORS.index("nul")})
    plugin_env.cmd_decode_calls(bv, decryptor)  # no length argument: length_index and the fixed length are None
    binding = A.load_bindings(bv)[decryptor.start]
    assert binding["options"]["length_index"] is None and binding["source"]["length"] is None
    assert A.load_inputs(bv)["length_arg"] == -1
    task = plugin_env.cmd_rerun_bindings(bv)
    assert [item.outcome.text for item in task.outcome] == ["kernel32.dll", "advapi32.dll"]


def test_decode_selection_as_table_can_be_cancelled(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.BackgroundTaskThread.auto_cancel_after = 2  # the first report and the first progress report
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table layout": TABLE_KINDS.index("pointers"),
                               "String layout": LAYOUTS.index("cstring")})
    task = plugin_env.cmd_decode_selection_table(bv, BASE + 0x100, 8)
    assert len(task.outcome) == 1 and task.outcome[0].outcome.text.startswith("kernel32.dll")
    assert "Cancelled after 1 entries; results are partial." in bv.reports[-1][1]


def test_a_table_selection_larger_than_the_blob_limit_says_so(plugin_env, monkeypatch):
    monkeypatch.setattr(A, "MAX_TABLE_BLOB", 8)
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Table layout": TABLE_KINDS.index("pointers"),
                               "String layout": LAYOUTS.index("cstring")})
    task = plugin_env.cmd_decode_selection_table(bv, BASE + 0x100, 16)
    assert len(task.outcome) == 2
    assert "Only the first 8 of 16 selected bytes were decoded." in bv.reports[-1][1]


def test_stored_records_are_rendered_safely(plugin_env):
    markdown, plaintext = plugin_env.records_report([
        {"address": "0x1](https://evil/x)", "call_site": "0x401000", "encoding": "a\n|b", "text": "ok",
         "score": 0.5, "function": "main"},
        {"address": None, "call_site": "0X1", "text": None, "error": "bad"},
    ])
    assert not re.search(r"\[[^\]]*\]\(https://evil", markdown)  # no link to the planted target
    assert "binaryninja://?expr=0x1]" not in markdown and "binaryninja://?expr=0X1" not in markdown
    assert "[0x401000](binaryninja://?expr=0x401000)" in markdown
    rows = [line for line in markdown.splitlines() if line.startswith("| ")]
    assert len(rows) == 3  # the header and one line per record: the encoding's newline stayed escaped
    assert r"a\\n\|b" in rows[1]
    assert len(plaintext.splitlines()) == 2
    truncated, _ = plugin_env.records_report([{"address": "0x1000", "text": "x"}], 3)
    assert "3 result(s) were stored without their full output" in truncated


def test_clear_and_export_run_in_background_tasks(plugin_env, monkeypatch, tmp_path):
    titles = []
    original = plugin_env._start

    def recording(title, work):
        titles.append(title)
        return original(title, work)

    monkeypatch.setattr(plugin_env, "_start", recording)
    bv, decryptor, caller = make_calls()
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    target = tmp_path / "out.json"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_results(bv).outcome == 2
    assert json.loads(target.read_text(encoding="utf-8"))["strings"][0]["text"] == "kernel32.dll"
    assert plugin_env.cmd_clear(bv).outcome == 4
    assert bv.comments == {} and caller.comments == {}
    assert titles[-2:] == ["export results", "clear annotations"]


def test_joint_brute_force_uses_at_most_max_samples_strings(plugin_env, monkeypatch):
    bv, decryptor, caller = make_calls()
    limit = plugin_env.MAX_SAMPLES
    strings = [index.to_bytes(4, "little") for index in range(limit + 5)]
    monkeypatch.setattr(A, "call_site_strings", lambda *args, **kwargs: (strings, len(strings)))
    received = []

    def fake_brute_force_many(samples, *args, **kwargs):
        received.append(list(samples))
        return []

    monkeypatch.setattr(plugin_env, "brute_force_many", fake_brute_force_many)
    bn.UI_ENABLED = True
    bn.queue_response("form", {})
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert received == [strings[:limit]]
    assert f"Only the first {limit} strings were used (at most {limit} strings)." in bv.reports[-1][1]


def test_rerun_report_names_a_threshold_only_when_all_bindings_share_it(plugin_env):
    bv, decryptor, caller = make_calls()
    other = bv.add_function(0x2800, "decrypt2")
    bv.add_call(caller, 0x3030, other.start, [BASE, 12])

    def binding(threshold):
        return {"label": RECIPE, "pipeline": plugin_env.parse_recipe(RECIPE).config, "threshold": threshold,
                "terminator": "nul", "options": {"pointer_index": 0, "length_index": 1},
                "source": {"layout": "cstring", "length": None, "max_length": 4096}}

    A.store_binding(bv, decryptor.start, binding(0.2))
    A.store_binding(bv, other.start, binding(1.0))  # nothing scores above 1: its result is not annotated
    bn.UI_ENABLED = True
    plugin_env.cmd_rerun_bindings(bv)
    markdown = bv.reports[-1][1]
    assert "threshold 0.50" not in markdown and "(threshold" not in markdown
    assert "1 result(s) at or below their decryptor's threshold were not annotated" in markdown
    single, decryptor, _ = make_calls()
    A.store_binding(single, decryptor.start, binding(0.8))
    plugin_env.cmd_rerun_bindings(single)
    assert "(threshold 0.80)" in single.reports[-1][1]
