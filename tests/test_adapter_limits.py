"""Limits that leave calls or decoded strings out are reported, not only logged; the dialog count stays cheap."""

from __future__ import annotations

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core import ciphers as C
from string_decoder.core.recipe import parse_recipe

BASE = 0x1000
XOR = parse_recipe("xor_single(0x55)")
RECIPE_PROMPT = "Recipe (ignored when a profile is chosen)"


def enc(text: bytes) -> bytes:
    return C.xor_single(text, 0x55)


def calls_view(count: int = 3):
    data = bytearray(0x200)
    data[0:13] = enc(b"kernel32.dll") + b"\x00"
    bv = bn.BinaryView(bytes(data), start=BASE)
    decryptor = bv.add_function(0x2000, "decrypt")
    caller = bv.add_function(0x3000, "main", 0x1000)
    # listed by Binary Ninja in this (unsorted) order
    for address in [0x3000 + 0x10 * (count - index) for index in range(count)]:
        bv.add_call(caller, address, decryptor.start, [BASE, 12])
    return bv, decryptor, caller


def warnings():
    return [line for level, line, _ in bn.LOG if level == "warn"]


def test_exactly_the_limit_is_not_a_truncation(monkeypatch):
    bv, decryptor, _ = calls_view(3)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 3)
    notes = []
    assert len(A.call_sites(bv, decryptor, notes=notes)) == 3
    assert notes == [] and not any("call sites" in line for line in warnings())


def test_more_calls_than_the_limit_are_noted(monkeypatch):
    bv, decryptor, _ = calls_view(3)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 2)
    notes = []
    sites = A.call_sites(bv, decryptor, notes=notes)
    # the first two Binary Ninja lists, sorted by address
    assert [site.address for site in sites] == [0x3020, 0x3030]
    assert notes == ["decrypt has more than 2 call sites (at least 3); only 2 of them were decoded "
                     "(the call-site limit)."]
    A.call_sites(bv, decryptor, notes=notes)
    assert len(notes) == 1  # the same note is not repeated
    assert any("more than 2 call sites of decrypt" in line for line in warnings())


def test_decode_runs_carry_the_note_in_their_budget(monkeypatch):
    bv, decryptor, _ = calls_view(3)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 2)
    budget = A._OutputBudget()
    results, cancelled = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1, budget=budget)
    assert not cancelled and len(results) == 2 and results[0].outcome.text == "kernel32.dll"
    assert len(budget.limit_notes) == 1 and "more than 2 call sites" in budget.limit_notes[0]
    table = A.TableSpec(BASE, "nul")
    budget = A._OutputBudget()
    A.decode_table_calls(bv, decryptor, XOR, table, index_index=1, budget=budget)
    assert len(budget.limit_notes) == 1
    notes = []
    strings, total = A.call_site_strings(bv, decryptor, A.CallOptions(0, 1), A.StringSource(), notes=notes)
    assert total == 2 and strings and len(notes) == 1


def test_wrapper_expansion_over_the_limit_is_noted(monkeypatch):
    bv, decryptor, caller = calls_view(1)
    wrapper = bv.add_function(0x2400, "decrypt_wrapper")
    parameter = bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, 1, "arg1")
    wrapper.parameter_vars = [parameter]
    bv.add_call(wrapper, 0x2410, decryptor.start, [None])
    wrapper.mlil_calls[0x2410] = bn.MediumLevelILInstruction(
        bn.MediumLevelILOperation.MLIL_CALL, instr_index=10,
        params=[bn.MediumLevelILInstruction(bn.MediumLevelILOperation.MLIL_VAR, src=parameter)])
    for address in (0x3100, 0x3110, 0x3120):
        bv.add_call(caller, address, wrapper.start, [BASE])
    sites = A.call_sites(bv, decryptor)
    assert [site.address for site in sites] == [0x2410, 0x3010]
    assert A.argument_info(sites[0], 0, A._address_mask(bv)).kind == "param"
    monkeypatch.setattr(A, "MAX_CALL_SITES", 3)
    notes = []
    expanded = A._expand_wrappers(bv, sites, 0, A._address_mask(bv), notes=notes)
    assert len(expanded) == 3
    assert any("through wrappers (at least 4)" in note for note in notes)
    budget = A._OutputBudget()
    A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, budget=budget)
    assert any("through wrappers" in note for note in budget.limit_notes)


def test_count_call_sites_reads_a_bounded_number_of_callers():
    bv, decryptor, _ = calls_view(5)
    assert A.count_call_sites(bv, decryptor, 10) == (5, False)
    assert A.count_call_sites(bv, decryptor, 5) == (5, False)
    assert A.count_call_sites(bv, decryptor, 3) == (3, True)
    read = []
    original = bv.get_callers

    def get_callers(address):
        for ref in original(address):
            read.append(ref)
            yield ref

    bv.get_callers = get_callers  # type: ignore[method-assign]
    assert A.count_call_sites(bv, decryptor, 2) == (2, True)
    assert len(read) <= 3  # one caller more than the limit at most
    # duplicate references to one call: the exact count while the references stay under the hard cap
    bv2, decryptor2, caller2 = calls_view(1)
    for _ in range(4):
        bv2.add_call(caller2, 0x3010, decryptor2.start, [BASE, 12])
    assert A.count_call_sites(bv2, decryptor2, 3) == (1, False)
    # ... and the reference cap (A._COUNT_REFS_FACTOR x the limit) runs out before the call limit
    for _ in range(A._COUNT_REFS_FACTOR * 3 - 5 + 1):
        bv2.add_call(caller2, 0x3010, decryptor2.start, [BASE, 12])
    assert A.count_call_sites(bv2, decryptor2, 3) == (1, True)


def test_count_call_sites_follows_thunks():
    bv, decryptor, caller = calls_view(2)
    thunk = bv.add_function(0x2800, "j_decrypt")
    thunk.is_thunk = True
    bv.add_call(thunk, 0x2800, decryptor.start, [])
    bv.add_call(caller, 0x3500, thunk.start, [BASE, 12])
    assert A.count_call_sites(bv, decryptor, 10) == (3, False)
    assert len(A.call_sites(bv, decryptor)) == 3


def test_count_call_sites_does_not_spend_the_limit_on_thunk_or_duplicate_references():
    # exactly the limit of calls, one of them through a thunk: an exact count, not "at least"
    bv, decryptor, caller = calls_view(2)
    thunk = bv.add_function(0x2800, "j_decrypt")
    thunk.is_thunk = True
    bv.add_call(thunk, 0x2800, decryptor.start, [])
    bv.add_call(caller, 0x3500, thunk.start, [BASE, 12])
    assert A.count_call_sites(bv, decryptor, 3) == (3, False)
    assert A.count_call_sites(bv, decryptor, 2) == (2, True)
    # a thunk with exactly the limit of callers
    bv2, decryptor2, caller2 = calls_view(0)
    thunk2 = bv2.add_function(0x2800, "j_decrypt")
    thunk2.is_thunk = True
    bv2.add_call(thunk2, 0x2800, decryptor2.start, [])
    for address in (0x3100, 0x3110, 0x3120):
        bv2.add_call(caller2, address, thunk2.start, [BASE, 12])
    assert A.count_call_sites(bv2, decryptor2, 3) == (3, False)
    # the limit of calls plus a duplicate reference to one of them
    bv3, decryptor3, caller3 = calls_view(3)
    bv3.add_call(caller3, 0x3010, decryptor3.start, [BASE, 12])
    assert A.count_call_sites(bv3, decryptor3, 3) == (3, False)


def test_wrapper_truncation_notes_name_each_decryptor(monkeypatch):
    bv, decryptor, caller = calls_view(1)
    parameter = bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, 1, "arg1")
    for start, name, target in ((0x2400, "wrap_a", decryptor.start), (0x2600, "wrap_b", 0x2900)):
        wrapper = bv.add_function(start, name)
        wrapper.parameter_vars = [parameter]
        bv.add_call(wrapper, start + 0x10, target, [None])
        wrapper.mlil_calls[start + 0x10] = bn.MediumLevelILInstruction(
            bn.MediumLevelILOperation.MLIL_CALL, instr_index=10,
            params=[bn.MediumLevelILInstruction(bn.MediumLevelILOperation.MLIL_VAR, src=parameter)])
        for offset in (0x100, 0x110, 0x120):
            bv.add_call(caller, start + 0x1000 + offset, start, [BASE])
    other = bv.add_function(0x2900, "decrypt_other")
    bv.add_call(caller, 0x3010 + 0x2000, other.start, [BASE, 12])
    monkeypatch.setattr(A, "MAX_CALL_SITES", 3)
    budget = A._OutputBudget()
    A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, budget=budget)
    A.decode_call_sites(bv, other, XOR, pointer_index=0, budget=budget)
    wrapper_notes = [note for note in budget.limit_notes if "through wrappers" in note]
    assert len(wrapper_notes) == 2
    assert wrapper_notes[0].startswith("decrypt: there are more than 3 call sites through wrappers (at least 4)")
    assert wrapper_notes[1].startswith("decrypt_other: there are more than 3 call sites through wrappers")
    assert any(line.startswith("decrypt_other: more than 3 call sites through wrappers") for line in warnings())
    notes = []
    A.call_site_strings(bv, other, A.CallOptions(0), A.StringSource(), notes=notes)
    assert any(note.startswith("decrypt_other: there are more than 3") for note in notes)


def test_decoded_strings_over_the_record_limit_are_reported(monkeypatch):
    bv, decryptor, _ = calls_view(1)
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1)
    monkeypatch.setattr(A, "MAX_RECORDED", 0)
    applied = A.apply_results(bv, results)
    assert any("decoded strings in this binary" in failure and "not shown in decompiled code" in failure
               for failure in applied.failures)
    monkeypatch.setattr(A, "MAX_RECORDED", 500_000)
    assert A._store_decoded(bv, {BASE: ("kernel32.dll", 13)}) is None


def test_run_problems_are_reported_in_full_after_many_failures(plugin_env, monkeypatch):
    # 25 per-address failures (not patched) and the decoded-string limit problem of the whole run
    data = bytearray(0x200)
    bv = bn.BinaryView(bytes(data), start=BASE)
    bn.UI_ENABLED = True
    bn.Settings.values["string_decoder.patchBytes"] = True
    bn.Settings.values["string_decoder.onlyPlausible"] = False
    monkeypatch.setattr(A, "MAX_RECORDED", 0)
    recipe = plugin_env.parse_recipe("hex_encode")
    results = [A.decode_range(bv, BASE + index, 2, recipe) for index in range(25)]
    selection = plugin_env.Selection(recipe, 0.5, "hex_encode")
    task = plugin_env.DecoderTask("t", lambda task: None)
    plugin_env._finish(bv, task, "test", results, selection, plugin_env.read_config())
    applied_report = bv.reports[-1][1]
    assert "more than 0 decoded strings in this binary" in applied_report
    assert "Problem at more than 0" not in applied_report
    assert applied_report.count("Problem at 0x") == plugin_env.MAX_LOGGED
    assert "5 more problem(s) are in the log." in applied_report
    applied = A.apply_results(bv, results, A.ApplyOptions(patch=True, only_plausible=False))
    assert applied.notes and all(note in applied.failures for note in applied.notes)
    assert all(not note.startswith("0x") for note in applied.notes)


def test_plugin_reports_the_call_site_limit_and_counts_cheaply(plugin_env, monkeypatch):
    bv, decryptor, _ = calls_view(3)
    bn.UI_ENABLED = True
    monkeypatch.setattr(A, "MAX_COUNTED_CALL_SITES", 2)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 2)
    bn.queue_response("form", {RECIPE_PROMPT: "xor_single(0x55)", "Length argument (-1 = none, use the layout)": 1})
    task = plugin_env.cmd_decode_calls(bv, decryptor)
    assert bn.FORMS[-1][0] == "String Decoder: decode at least 2 call(s) of decrypt"
    assert len(task.outcome) == 2
    assert "decrypt has more than 2 call sites (at least 3)" in bv.reports[-1][1]
    monkeypatch.setattr(A, "MAX_COUNTED_CALL_SITES", 10)
    bn.queue_response("form", {"Index argument (0 = first)": 1, "Table address": hex(BASE), "Table layout": 0})
    plugin_env.cmd_decode_table_calls(bv, decryptor)
    assert any(title == "String Decoder: decode 3 table lookup(s) of decrypt" for title, _ in bn.FORMS)
    assert "decrypt has more than 2 call sites" in bv.reports[-1][1]
    bn.queue_response("form", {"Rank keys by": 1})
    plugin_env.cmd_brute_force_calls(bv, decryptor)
    assert any(title == "String Decoder: brute-force the strings of 3 call(s) of decrypt" for title, _ in bn.FORMS)
    assert any("decrypt has more than 2 call sites" in report for _, report in
               [(item[0], item[1]) for item in bv.reports])
