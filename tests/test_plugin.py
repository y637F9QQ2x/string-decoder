from __future__ import annotations

import base64
import bz2
import os
import pathlib

import pytest

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder import plugin as P
from string_decoder.core import ciphers as C
from string_decoder.core import profiles as PR
from string_decoder.core.errors import ParseError
from string_decoder.core.extract import LAYOUTS, TERMINATORS
from string_decoder.core.pipeline import step_names
from string_decoder.core.profiles import DecoderProfile, dumps_profiles
from string_decoder.core.table import TABLE_KINDS
from string_decoder.plugin import load_profiles, save_profiles

BASE = 0x1000
RECIPE = "xor_single(0x55)"


def make_view():
    data = bytearray(0x200)
    data[0x00:0x0D] = C.xor_single(b"kernel32.dll", 0x55) + b"\x00"
    data[0x40:0x4D] = b"\x0c" + C.xor_single(b"advapi32.dll", 0x55)
    data[0x80:0x8E] = C.xor_single(b"GetProcAddress", 0x5A)
    return bn.BinaryView(bytes(data), start=BASE)


def make_calls():
    bv = make_view()
    decryptor = bv.add_function(0x2000, "decrypt")
    caller = bv.add_function(0x3000, "main", 0x100)
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    bv.add_call(caller, 0x3020, decryptor.start, [BASE + 0x41, 12])
    bv.add_call(caller, 0x3030, decryptor.start, [None, 0])
    return bv, decryptor, caller


def profiles_file():
    return A.profiles_path()


def logged(level):
    return [line for lvl, line, _ in bn.LOG if lvl == level]


# ---------------------------------------------------------------------------
# configuration and selection
# ---------------------------------------------------------------------------

def test_read_config_defaults(plugin_env):
    config = plugin_env.read_config()
    assert config == plugin_env.Config()
    assert config.warnings == ()
    assert bn.Settings.rejected == []


def test_read_config_validates_values(plugin_env):
    bn.Settings.values.update({
        "string_decoder.scoreThreshold": 2.0,
        "string_decoder.stringLayout": "bogus",
        "string_decoder.terminator": "eol",
        "string_decoder.bruteForceFamilies": ["xor_single", "rc4", "xor_single"],
        "string_decoder.maxLength": 0,
        "string_decoder.bruteForceTop": 1000,
        "string_decoder.defaultRecipe": "not",
    })
    config = plugin_env.read_config()
    assert config.threshold == 0.5 and config.layout == "cstring" and config.terminator == "auto"
    assert config.families == ("xor_single",) and config.max_length == 1 and config.top == 100
    assert config.default_recipe == "not"
    assert len(config.warnings) == 5
    bn.Settings.values["string_decoder.bruteForceFamilies"] = ["rc4"]
    assert plugin_env.read_config().families == plugin_env.PLUGIN_DEFAULT_FAMILIES


def test_read_config_without_registered_settings(plugin_env):
    bn.Settings._reset()
    assert plugin_env.read_config() == plugin_env.Config()


def test_resolve_selection(plugin_env):
    config = plugin_env.read_config()
    profile = DecoderProfile.from_recipe("mine", "xor_single(0x5a)", 0.7)
    selection = plugin_env.resolve_selection(1, "", [profile], config)
    assert selection.threshold == 0.7 and selection.label.startswith("profile mine: ")
    selection = plugin_env.resolve_selection(0, b" xor_single(0x55) ", [profile], config)
    assert selection.label == "xor_single(key=0x55)" and selection.threshold == config.threshold
    assert plugin_env.resolve_selection(7, RECIPE, [profile], config).label == "xor_single(key=0x55)"
    for recipe in ("", "   ", None):
        with pytest.raises(ParseError):
            plugin_env.resolve_selection(0, recipe, [], config)
    with pytest.raises(ParseError):
        plugin_env.resolve_selection(0, "rot13", [], config)


# ---------------------------------------------------------------------------
# decode commands
# ---------------------------------------------------------------------------

def test_decode_selection(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "Decoded terminator": TERMINATORS.index("nul")})
    task = plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert task.error is None
    [result] = task.outcome
    assert result.outcome.text == "kernel32.dll" and result.outcome.plausible
    assert bv.comments[BASE] == '[decoded] "kernel32.dll"'
    title, markdown, plaintext = bv.reports[-1]
    assert title == "String Decoder: decoded selection" and "kernel32.dll" in markdown
    assert plaintext.startswith("0x1000")
    assert task.progress_history[0].startswith("String Decoder: decoding 12 byte(s)")


def test_decode_selection_cancelled_or_invalid(plugin_env):
    bv = make_view()
    assert plugin_env.cmd_decode_selection(bv, BASE, 13) is None  # form cancelled
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": "xor_single(0x100)"})
    assert plugin_env.cmd_decode_selection(bv, BASE, 13) is None
    assert "Invalid decoder" in bn.MESSAGES[-1][1] and bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    assert bv.comments == {}


def test_decode_selection_without_ui_logs_the_report(plugin_env):
    bv = make_view()
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE})
    plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert bv.reports == []
    assert any("kernel32.dll" in line for line in logged("info"))


def test_decode_at_with_layout(plugin_env):
    bv = make_view()
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "String layout": LAYOUTS.index("prefix8"),
                               "Fixed length / max length": 64})
    task = plugin_env.cmd_decode_at(bv, BASE + 0x40)
    assert task.outcome[0].outcome.text == "advapi32.dll"
    assert bv.comments[BASE + 0x40] == '[decoded] "advapi32.dll"'
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "String layout": LAYOUTS.index("fixed"),
                               "Fixed length / max length": 12})
    assert plugin_env.cmd_decode_at(bv, BASE).outcome[0].outcome.text == "kernel32.dll"
    # the layout of the last run is remembered for this binary, so choose cstring again
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE,
                               "String layout": LAYOUTS.index("cstring")})
    assert plugin_env.cmd_decode_at(bv, BASE).outcome[0].outcome.text == "kernel32.dll"


def test_decode_at_rejects_bad_lengths(plugin_env):
    bv = make_view()
    for length in (0, -5, None, True, 10 ** 9):
        bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "Fixed length / max length": length})
        assert plugin_env.cmd_decode_at(bv, BASE) is None
    assert len(logged("error")) == 5


def test_decode_calls_end_to_end(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.Settings.values["string_decoder.highlightCallSites"] = True
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "Length argument (-1 = none, use the layout)": 1})
    task = plugin_env.cmd_decode_calls(bv, decryptor)
    assert task.error is None
    texts = [item.outcome.text for item in task.outcome]
    assert texts == ["kernel32.dll", "advapi32.dll", ""]
    assert "argument 0 is not a constant" in task.outcome[2].outcome.error
    assert caller.comments == {0x3010: '[decoded] "kernel32.dll"', 0x3020: '[decoded] "advapi32.dll"'}
    assert bv.comments[BASE] == '[decoded] "kernel32.dll"'
    assert set(caller.highlights) == {0x3010, 0x3020}
    markdown = bv.reports[-1][1]
    assert "3 string(s), 2 plausible, 1 failed" in markdown
    assert any(item.startswith("String Decoder: decoding call sites (") for item in task.progress_history)


def test_decode_calls_with_a_saved_profile_and_layout(plugin_env):
    bv, decryptor, caller = make_calls()
    save_profiles(profiles_file(), [DecoderProfile.from_recipe("x55", RECIPE, 0.5)])
    bn.queue_response("form", {"Decoder": 1, "Recipe (ignored when a profile is chosen)": ""})
    task = plugin_env.cmd_decode_calls(bv, decryptor)
    assert [item.outcome.text for item in task.outcome][:1] == ["kernel32.dll"]
    assert bv.reports == []
    bn.UI_ENABLED = True
    bn.queue_response("form", {"Decoder": 1, "Recipe (ignored when a profile is chosen)": ""})
    plugin_env.cmd_decode_calls(bv, decryptor)
    assert "Recipe: profile x55: xor\\_single(key=0x55)" in bv.reports[-1][1]


def test_decode_calls_input_validation(plugin_env):
    bv, decryptor, _ = make_calls()
    for answer in ({"Pointer argument (0 = first)": 32}, {"Pointer argument (0 = first)": -1},
                   {"Length argument (-1 = none, use the layout)": -2},
                   {"Pointer argument (0 = first)": 1, "Length argument (-1 = none, use the layout)": 1},
                   {"Pointer argument (0 = first)": None}):
        bn.queue_response("form", dict(answer, **{"Recipe (ignored when a profile is chosen)": RECIPE}))
        assert plugin_env.cmd_decode_calls(bv, decryptor) is None
    assert len(logged("error")) == 5


def test_single_string_decodes_can_be_cancelled(plugin_env):
    # the Cancel button of a slow single decode (pure-Python AES here) stops the decode itself
    bv = make_view()
    aes = "aes_ecb_decrypt(key=hex:" + "00" * 16 + ")"
    bn.BackgroundTaskThread.auto_cancel_after = 1  # cancelled once the task reports that it is decoding
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": aes})
    task = plugin_env.cmd_decode_selection(bv, BASE, 16 * 32)
    assert task.cancelled and task.outcome[0].outcome.error == "step 1 (aes_ecb_decrypt): cancelled"
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": aes, "Fixed length / max length": 64})
    task = plugin_env.cmd_decode_at(bv, BASE)
    assert task.cancelled and task.outcome[0].outcome.error == "step 1 (aes_ecb_decrypt): cancelled"
    assert bv.comments == {}
    bn.BackgroundTaskThread.auto_cancel_after = None
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": aes})
    assert plugin_env.cmd_decode_selection(bv, BASE, 16 * 32).outcome[0].outcome.error is None
    # results left out of the annotation by a cancel are counted in the report summary
    applied = A.ApplyResult(cancelled=3)
    assert "Cancelled: 3 result(s) were not annotated." in P._summary(applied, A.ApplyOptions(), 0.5)


def test_decode_calls_cancellation_and_no_callers(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.BackgroundTaskThread.auto_cancel_after = 1
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE})
    task = plugin_env.cmd_decode_calls(bv, decryptor)
    assert task.cancelled
    assert any("cancelled" in line for line in logged("info"))
    bn.BackgroundTaskThread.auto_cancel_after = None
    lonely = bv.add_function(0x2800, "lonely")
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE})
    assert plugin_env.cmd_decode_calls(bv, lonely).outcome == []
    assert any("no calls of lonely" in line for line in logged("warn"))


def test_corrupt_profile_file_does_not_block_decoding(plugin_env):
    bv = make_view()
    os.makedirs(os.path.dirname(profiles_file()))
    with open(profiles_file(), "w", encoding="utf-8") as handle:
        handle.write("{broken")
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE})
    task = plugin_env.cmd_decode_selection(bv, BASE, 12)
    assert task.outcome[0].outcome.text == "kernel32.dll"
    assert any("saved profiles unavailable" in line for line in logged("warn"))


def brute_answer(**answers):
    from string_decoder import plugin

    prompt = "Families (comma-separated; " + ", ".join(plugin.FAMILIES) + ")"
    answer = {}
    if "families" in answers:
        answer[prompt] = answers.pop("families")
    answer.update(answers)
    bn.queue_response("form", answer)


def test_brute_force_command(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    brute_answer()
    task = plugin_env.cmd_brute_force(bv, BASE + 0x80, 14)
    best = task.outcome[0]
    assert dict(best.config) == {"name": "xor_single", "key": 0x5A} and best.output == b"GetProcAddress"
    title, markdown, plaintext = bv.reports[-1]
    assert title == "String Decoder: brute force at 0x1080"
    assert "xor\\_single(key=0x5a)" in markdown and plaintext.splitlines()[0].endswith("xor_single(key=0x5a)")
    assert any("best candidate: xor_single(key=0x5a)" in line for line in logged("info"))
    brute_answer()
    assert plugin_env.cmd_brute_force(bv, 0x9000, 8).outcome == []
    assert any("no readable bytes" in line for line in logged("warn"))
    brute_answer(families="not")
    assert plugin_env.cmd_brute_force(bv, BASE + 0x100, 8).outcome == []  # NOT of zero bytes is no text
    assert any("no brute-force candidate" in line for line in logged("info"))
    assert plugin_env.cmd_brute_force(bv, BASE, 4) is None  # dialog cancelled


def test_brute_force_uses_a_bounded_prefix_of_large_selections(plugin_env, monkeypatch):
    bv = make_view()
    monkeypatch.setattr(plugin_env, "BRUTE_FORCE_MAX_INPUT", 8)
    brute_answer(families="xor_single, add_sub")
    task = plugin_env.cmd_brute_force(bv, BASE + 0x80, 14)
    assert all(len(candidate.output) == 8 for candidate in task.outcome)
    assert b"GetProcA" in [candidate.output for candidate in task.outcome]
    assert any("uses the first 8 of 14 selected bytes" in line for line in logged("warn"))


def test_many_annotation_problems_are_summarised(plugin_env):
    bv = make_view()
    bn.Settings.values["string_decoder.patchBytes"] = True
    bn.Settings.values["string_decoder.onlyPlausible"] = False
    results = [A.decode_range(bv, BASE + index, 2, plugin_env.parse_recipe("hex_encode")) for index in range(25)]
    selection = plugin_env.Selection(plugin_env.parse_recipe("hex_encode"), 0.5, "hex_encode")
    task = plugin_env.DecoderTask("t", lambda task: None)
    plugin_env._finish(bv, task, "test", results, selection, plugin_env.read_config())
    warnings = logged("warn")
    assert len([line for line in warnings if "not patched" in line]) == plugin_env.MAX_LOGGED
    assert "5 more annotation problem(s) not shown" in warnings
    assert len([line for line in bn.LOG if line[0] == "debug"]) == plugin_env.MAX_LOGGED


# ---------------------------------------------------------------------------
# profile commands
# ---------------------------------------------------------------------------

def save_answer(name="xor", recipe=RECIPE, threshold="0.6", description="demo"):
    bn.queue_response("form", {"Profile name": name, "Recipe": recipe, "Score threshold (0 to 1)": threshold,
                               "Description": description})


def test_save_show_and_delete_profiles(plugin_env):
    bv = make_view()
    save_answer()
    saved = plugin_env.cmd_save_profile(bv)
    assert saved.name == "xor" and saved.scoring_threshold == 0.6
    assert load_profiles(profiles_file()) == [saved]
    save_answer(recipe="xor_single(0x56)")  # same name: replaced
    plugin_env.cmd_save_profile(bv)
    save_answer(name="second", threshold=" 1 ")
    plugin_env.cmd_save_profile(bv)
    stored = load_profiles(profiles_file())
    assert [profile.name for profile in stored] == ["xor", "second"] and stored[0].recipe == "xor_single(key=0x56)"
    bn.UI_ENABLED = True
    assert plugin_env.cmd_show_profiles(bv) == stored
    assert "| second | 1.00 |" in bv.reports[-1][1]
    bn.queue_response("choice", 0)
    assert plugin_env.cmd_delete_profile(bv) == "xor"
    assert [profile.name for profile in load_profiles(profiles_file())] == ["second"]
    assert plugin_env.cmd_delete_profile(bv) is None  # choice cancelled
    bn.queue_response("choice", 5)
    assert plugin_env.cmd_delete_profile(bv) is None  # out of range
    bn.queue_response("choice", 0)
    plugin_env.cmd_delete_profile(bv)
    assert plugin_env.cmd_delete_profile(bv) is None
    assert bn.MESSAGES[-1][1] == "No profiles are saved."


@pytest.mark.parametrize("answer,fragment", [
    ({"threshold": "high"}, "is not a number"),
    ({"threshold": "1.5"}, "between 0 and 1"),
    ({"threshold": "nan"}, "between 0 and 1"),
    ({"recipe": "rot13"}, "unknown step"),
    ({"name": ""}, "must not be empty"),
])
def test_save_profile_validation(plugin_env, answer, fragment):
    save_answer(**answer)
    assert plugin_env.cmd_save_profile(make_view()) is None
    assert fragment in logged("error")[-1]
    assert not os.path.exists(profiles_file())


def test_save_profile_cancelled_and_without_user_directory(plugin_env):
    assert plugin_env.cmd_save_profile(make_view()) is None
    bn.USER_DIRECTORY = None
    save_answer()
    assert plugin_env.cmd_save_profile(make_view()) is None
    assert "no user directory" in logged("error")[-1]
    assert plugin_env.cmd_show_profiles(make_view()) is None


def test_corrupt_profile_file_is_never_overwritten(plugin_env):
    os.makedirs(os.path.dirname(profiles_file()))
    with open(profiles_file(), "w", encoding="utf-8") as handle:
        handle.write("{broken")
    bv = make_view()
    save_answer()
    assert plugin_env.cmd_save_profile(bv) is None
    assert plugin_env.cmd_show_profiles(bv) is None
    assert plugin_env.cmd_delete_profile(bv) is None
    assert plugin_env.cmd_export_profiles(bv) is None
    with open(profiles_file(), encoding="utf-8") as handle:
        assert handle.read() == "{broken"
    assert len(logged("error")) == 4


def sample_profiles():
    return [
        DecoderProfile.from_recipe("xor 55", "xor_single(0x55)", 0.6, "single-byte XOR"),
        DecoderProfile("rc4 then b64", ({"name": "base64_decode"}, {"name": "rc4", "key": "6b6579"})),
        DecoderProfile.from_recipe("dsl é", 'dsl("for each byte b: b = b ^ 0x55; b = (b - i) & 0xFF")', 0.0),
    ]


def test_save_and_load_files(tmp_path):
    path = tmp_path / "nested" / "dir" / "profiles.json"
    profiles = sample_profiles()
    save_profiles(str(path), profiles)
    assert load_profiles(str(path)) == profiles
    assert sorted(os.listdir(path.parent)) == ["profiles.json"]  # no temporary files left behind
    with open(path, "rb") as handle:
        assert handle.read() == dumps_profiles(profiles).encode("utf-8")
    save_profiles(str(path), profiles[:1])
    assert load_profiles(str(path)) == profiles[:1]
    assert load_profiles(str(tmp_path / "missing.json")) == []
    with pytest.raises(FileNotFoundError):
        load_profiles(str(tmp_path / "missing.json"), missing_ok=False)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ParseError):
        load_profiles(str(broken))


def test_failed_save_keeps_the_old_file(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    save_profiles(str(path), sample_profiles()[:1])
    original = path.read_bytes()

    def failing_replace(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(P.os, "replace", failing_replace)
    with pytest.raises(OSError):
        save_profiles(str(path), sample_profiles())
    assert path.read_bytes() == original
    assert sorted(os.listdir(tmp_path)) == ["profiles.json"]

    real_unlink = os.unlink
    leftovers = []

    def failing_unlink(target, missing_ok=False):
        leftovers.append(str(target))
        raise OSError("locked")

    monkeypatch.setattr(pathlib.Path, "unlink", failing_unlink)  # the temporary file is removed through pathlib
    with pytest.raises(OSError) as info:
        save_profiles(str(path), sample_profiles())
    assert "disk full" in str(info.value)  # the original error is raised, not the cleanup error
    assert path.read_bytes() == original
    assert leftovers  # the cleanup was attempted
    for leftover in leftovers:
        real_unlink(leftover)


def test_only_the_own_temporary_file_is_ever_deleted(tmp_path):
    """The single deletion helper removes the temporary file of a failed save and refuses every other path."""
    from string_decoder import plugin as PL

    directory = tmp_path / "profiles"
    directory.mkdir()
    own = directory / ".profiles-abc123.tmp"
    own.write_text("partial", encoding="utf-8")
    PL._remove_own_temporary_file(str(own), str(directory))
    assert not own.exists()
    PL._remove_own_temporary_file(str(own), str(directory))  # already gone: nothing happens
    others = [directory / "profiles.json", directory / ".profiles-abc.json", directory / "notes.tmp",
              tmp_path / ".profiles-elsewhere.tmp"]
    for other in others:
        other.write_text("keep", encoding="utf-8")
        PL._remove_own_temporary_file(str(other), str(directory))
        assert other.read_text(encoding="utf-8") == "keep", other
    refused = [line for level, line, _ in bn.LOG if level == "warn" and line.startswith("not deleting")]
    assert len(refused) == len(others)


def test_the_package_deletes_files_only_through_the_allowlist_helper():
    import ast

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    calls = []
    for directory, _, files in os.walk(os.path.join(root, "string_decoder")):
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            for function in [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]:
                for node in ast.walk(function):
                    if isinstance(node, ast.Attribute) and node.attr in ("unlink", "remove", "rmdir", "rmtree"):
                        if node.attr == "unlink" or (isinstance(node.value, ast.Name)
                                                     and node.value.id in ("os", "shutil", "pathlib")):
                            calls.append((name, function.name, node.attr))
    assert calls == [("plugin.py", "_remove_own_temporary_file", "unlink")]


def test_oversized_file_is_rejected(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 100)
    monkeypatch.setattr(PR, "MAX_FILE_BYTES", 50)
    with pytest.raises(ParseError):
        load_profiles(str(path))


def test_import_and_export_profiles(plugin_env, tmp_path):
    bv = make_view()
    source = tmp_path / "incoming.json"
    incoming = [DecoderProfile.from_recipe("a", "not"), DecoderProfile.from_recipe("b", "reverse")]
    save_profiles(str(source), incoming)
    save_profiles(profiles_file(), [DecoderProfile.from_recipe("A", RECIPE), DecoderProfile.from_recipe("c", "not")])
    bn.queue_response("open_filename", str(source))
    assert plugin_env.cmd_import_profiles(bv) == 2
    assert [profile.name for profile in load_profiles(profiles_file())] == ["a", "c", "b"]
    assert plugin_env.cmd_import_profiles(bv) is None  # dialog cancelled
    bn.queue_response("open_filename", str(tmp_path / "missing.json"))
    assert plugin_env.cmd_import_profiles(bv) is None
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    bn.queue_response("open_filename", str(bad))
    assert plugin_env.cmd_import_profiles(bv) is None
    target = tmp_path / "out" / "exported.json"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_profiles(bv) == 3
    assert [profile.name for profile in load_profiles(str(target))] == ["a", "c", "b"]
    assert plugin_env.cmd_export_profiles(bv) is None  # dialog cancelled
    bn.queue_response("save_filename", str(tmp_path))  # a directory cannot be replaced by a file
    assert plugin_env.cmd_export_profiles(bv) is None


def test_list_steps_and_clear(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    markdown = plugin_env.cmd_list_steps(bv)
    for name in step_names():
        assert f"| {name.replace('_', chr(92) + '_')} |" in markdown
    assert "key=hex:" in markdown and "alphabet=std" in markdown and 'pad="="' in markdown
    assert "delta=0x9e3779b9" in markdown and "rounds=32" in markdown and "end=none" in markdown
    bn.queue_response("form", {"Recipe (ignored when a profile is chosen)": RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    task = plugin_env.cmd_clear(bv)  # the removal runs in a background task
    assert task.outcome == 4 and task.title == "clear annotations"  # two data comments and two call-site comments
    assert bv.comments == {} and caller.comments == {}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def test_tasks_log_failures(plugin_env):
    def work(task):
        raise RuntimeError("kaboom")

    task = plugin_env._start("failing", work)
    assert "kaboom" in task.error and task.finished and task.outcome is None
    assert any("failing failed" in line for line in logged("error"))
    assert task.can_cancel and task.progress == "String Decoder: failing"
    assert plugin_env._start("fine", lambda task: 42).outcome == 42


def test_safe_wrapper_reports_exceptions(plugin_env):
    def broken(bv):
        raise ValueError("unexpected")

    wrapped = plugin_env._safe(broken)
    bn.UI_ENABLED = True
    assert wrapped(make_view()) is None
    assert "broken failed" in bn.MESSAGES[-1][1] and "unexpected" in bn.MESSAGES[-1][1]
    assert wrapped.__name__ == "broken"


def test_validity_callbacks(plugin_env):
    bv = make_view()
    assert plugin_env._valid_view(bv) and not plugin_env._valid_view(None)
    assert plugin_env._valid_address(bv, 1) and not plugin_env._valid_address(bv, None)
    assert plugin_env._valid_range(bv, 1, 2) and not plugin_env._valid_range(bv, 1, 0)
    assert not plugin_env._valid_range(None, 1, 2)
    assert plugin_env._valid_function(bv, object()) and not plugin_env._valid_function(bv, None)
    assert plugin_env._text(None) == "" and plugin_env._text(b"\xff") == "�" and plugin_env._text(5) == "5"


# ---------------------------------------------------------------------------
# the decoded output one run keeps
# ---------------------------------------------------------------------------

MIB = 1 << 20
BOMB_RECIPE = "base64_decode | bz2_decompress"


def bomb_calls(decryptors: int, sites: int):
    """A string that BOMB_RECIPE decodes to 1 MiB, passed by ``sites`` calls of each of ``decryptors`` functions."""
    data = bytearray(0x200)
    string = base64.b64encode(bz2.compress(b"A" * MIB)) + b"\x00"
    data[:len(string)] = string
    bv = bn.BinaryView(bytes(data), start=BASE)
    caller = bv.add_function(0x3000, "main", 0x400)
    functions = []
    for number in range(decryptors):
        functions.append(bv.add_function(0x2000 + 0x100 * number, f"decrypt{number}"))
        for site in range(sites):
            bv.add_call(caller, 0x3010 + 0x100 * number + 0x10 * site, functions[-1].start, [BASE])
    return bv, functions


def test_rerun_bindings_share_one_output_limit(plugin_env, monkeypatch):
    monkeypatch.setattr(A, "MAX_RUN_OUTPUT_BYTES", 7 * MIB)  # three results of 2 MiB each fit
    bv, functions = bomb_calls(2, 3)
    binding = {"label": BOMB_RECIPE, "pipeline": plugin_env.parse_recipe(BOMB_RECIPE).config, "threshold": 0.5,
               "terminator": "none", "options": {"pointer_index": 0, "length_index": None},
               "source": {"layout": "cstring", "length": None, "max_length": 4096}}
    for function in functions:
        A.store_binding(bv, function.start, binding)
    bn.UI_ENABLED = True
    task = plugin_env.cmd_rerun_bindings(bv)
    errors = [item.outcome.error for item in task.outcome]
    # one limit for both decryptors: separate ones would have kept all six results
    assert errors[:3] == [None] * 3 and all(item.outcome.output == b"A" * MIB for item in task.outcome[:3])
    assert errors[3] == "not kept: the decoded output of one run is limited to 7 MiB"
    assert errors[4:] == ["not decoded: this run reached the decoded-output limit of 7 MiB"] * 2
    assert sum(A._retained_size(item.outcome) for item in task.outcome) <= 7 * MIB
    assert len([line for line in logged("warn") if "reached the limit of 7 MiB" in line]) == 1
    assert "The decoded output of this run reached the limit of 7 MiB" in bv.reports[-1][1]


def test_decode_commands_report_the_output_limit(plugin_env, monkeypatch):
    monkeypatch.setattr(A, "MAX_RUN_OUTPUT_BYTES", 3 * MIB)  # one result of 2 MiB fits
    bv, (decryptor,) = bomb_calls(1, 3)
    bv.write(BASE + 0x100, BASE.to_bytes(4, "little") * 3)  # a table of three pointers to the string
    getter = bv.add_function(0x2800, "get_string")
    for index in range(3):
        bv.add_call(bv.get_function_at(0x3000), 0x3800 + 0x10 * index, getter.start, [index])
    note = "The decoded output of this run reached the limit of 3 MiB"
    prompt = "Recipe (ignored when a profile is chosen)"
    bn.UI_ENABLED = True
    bn.queue_response("form", {prompt: BOMB_RECIPE})
    calls = plugin_env.cmd_decode_calls(bv, decryptor)
    assert [item.outcome.ok for item in calls.outcome] == [True, False, False] and note in bv.reports[-1][1]
    assert decryptor.start in A.load_bindings(bv)  # the run finished: its decryptor is bound
    bn.queue_response("form", {prompt: BOMB_RECIPE, "Table address": f"0x{BASE + 0x100:x}"})
    lookups = plugin_env.cmd_decode_table_calls(bv, getter)
    assert [item.outcome.ok for item in lookups.outcome] == [True, False, False] and note in bv.reports[-1][1]
    bn.queue_response("form", {prompt: BOMB_RECIPE, "Table layout": TABLE_KINDS.index("pointers")})
    table = plugin_env.cmd_decode_selection_table(bv, BASE + 0x100, 12)
    assert [item.outcome.ok for item in table.outcome] == [True, False, False] and note in bv.reports[-1][1]
    bn.queue_response("form", {prompt: "xor_single(0x55)", "Table layout": TABLE_KINDS.index("pointers")})
    plugin_env.cmd_decode_selection_table(bv, BASE + 0x100, 12)
    assert note not in bv.reports[-1][1]  # small results: no note
