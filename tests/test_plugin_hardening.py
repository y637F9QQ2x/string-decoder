"""Regression tests for plugin defects: saved brute-force lengths, cached profiles, corrupt bindings, sample limits."""

from __future__ import annotations

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core.extract import LAYOUTS
from string_decoder.core.profiles import DecoderProfile
from string_decoder.plugin import load_profiles, save_profiles
from test_plugin_extra import BASE, RECIPE, RECIPE_PROMPT, edit_state, make_calls, make_view


def test_profile_saved_after_a_fixed_length_brute_force_keeps_that_length(plugin_env):
    bv = make_view()
    bn.UI_ENABLED = True
    bn.queue_response("form", {"String layout": LAYOUTS.index("fixed"), "Fixed length / max length": 14})
    bn.queue_response("choice", 2)  # save #1 as a profile
    bn.queue_response("form", {"Profile name": "fixed14"})
    plugin_env.cmd_brute_force_at(bv, BASE + 0x80)
    [profile] = load_profiles(A.profiles_path())
    assert profile.layout == "fixed" and profile.max_length == 14  # not the maxLength setting (4096)
    assert profile.length_unit is None and profile.length_delta is None
    # decoding with the profile reads the 14 bytes again
    source = plugin_env._source_from(Answers({"layout": 0, "length": 4096}), plugin_env.read_config(), profile)
    assert source == A.StringSource("fixed", 14, 4096)


class Answers:
    """Dialog answers as :func:`_source_from` reads them."""

    def __init__(self, values):
        self.values = values

    def get(self, key):
        return self.values[key]

    def has(self, key):
        return key in self.values


def test_saved_profiles_are_parsed_again_only_when_the_file_changes(plugin_env, monkeypatch):
    path = A.profiles_path()
    save_profiles(path, [DecoderProfile.from_recipe("one", RECIPE)])
    parsed = []
    real = plugin_env.loads_profiles

    def counting(raw):
        parsed.append(1)
        return real(raw)

    monkeypatch.setattr(plugin_env, "loads_profiles", counting)
    first = plugin_env.load_user_profiles()
    assert plugin_env.load_user_profiles() == first and [p.name for p in first] == ["one"]
    assert len(parsed) == 1
    first.clear()  # callers get their own list
    assert [p.name for p in plugin_env.load_user_profiles()] == ["one"] and len(parsed) == 1
    save_profiles(path, [DecoderProfile.from_recipe("two", RECIPE)])
    assert [p.name for p in plugin_env.load_user_profiles()] == ["two"] and len(parsed) == 2
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("{broken")
    assert plugin_env._profiles_for_selection()[0] == []


def test_rerun_tolerates_a_corrupt_binding_source(plugin_env):
    bv, decryptor, caller = make_calls()
    bn.UI_ENABLED = True
    bn.queue_response("form", {RECIPE_PROMPT: RECIPE, "Length argument (-1 = none, use the layout)": 1})
    plugin_env.cmd_decode_calls(bv, decryptor)
    edit_state(bv, A.BINDINGS_KEY, lambda data: data[f"{decryptor.start:x}"].update({"source": "x"}))
    task = plugin_env.cmd_rerun_bindings(bv)
    assert task.error is None
    assert [item.outcome.text for item in task.outcome] == ["kernel32.dll", "advapi32.dll"]
    edit_state(bv, A.BINDINGS_KEY, lambda data: data[f"{decryptor.start:x}"].update({"source": [1], "table": "x"}))
    task = plugin_env.cmd_rerun_bindings(bv)
    assert task.error is None and f"decryptor at 0x{decryptor.start:x} skipped" in bv.reports[-1][1]


def test_joint_brute_force_reads_strings_only_up_to_its_limits(plugin_env, monkeypatch):
    bv, decryptor, caller = make_calls()
    seen = {}

    def fake_call_site_strings(*args, **kwargs):
        seen.update(kwargs)
        return [], 0

    monkeypatch.setattr(A, "call_site_strings", fake_call_site_strings)
    bn.queue_response("form", {})
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert seen["max_strings"] == plugin_env.MAX_SAMPLES
    assert seen["max_bytes"] == plugin_env.BRUTE_FORCE_MAX_INPUT


def test_joint_brute_force_note_counts_only_the_calls_read(plugin_env, monkeypatch):
    bv, decryptor, caller = make_calls()
    strings = [b"alpha", b"bravo", b"charlie"]

    def stopped_early(*args, stats=None, **kwargs):
        stats["read"] = 4
        return list(strings), 50

    monkeypatch.setattr(A, "call_site_strings", stopped_early)
    monkeypatch.setattr(plugin_env, "brute_force_many", lambda *args, **kwargs: [])
    bn.UI_ENABLED = True
    bn.queue_response("form", {})
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    report = bv.reports[-1][1]
    assert "3 distinct string(s) from the first 4 of 50 call(s) (reading stopped at the sample limits)." in report
    assert "3 distinct string(s) from 50 call(s)." not in report

    def read_all(*args, stats=None, **kwargs):
        stats["read"] = 50
        return list(strings), 50

    monkeypatch.setattr(A, "call_site_strings", read_all)
    bn.queue_response("form", {})
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    report = bv.reports[-1][1]
    assert "3 distinct string(s) from 50 call(s)." in report and "reading stopped" not in report
