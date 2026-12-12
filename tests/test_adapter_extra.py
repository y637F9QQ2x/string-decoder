"""Adapter features added later: argument fallbacks, thunks, wrappers, stack strings, indirection, tables,
placeholders, safe patching, tags, names, stored results, bindings and the decoded-string cache."""

from __future__ import annotations

import json
import random
import threading
import time

import pytest

import binaryninja as bn
from string_decoder import bn_adapter as A
from string_decoder.core import ciphers as C
from string_decoder.core import table as core_table
from string_decoder.core.errors import ParseError
from string_decoder.core.extract import MAX_STRING_BYTES
from string_decoder.core.recipe import parse_recipe
from string_decoder.core.refs import ArgRef, MemRef

BASE = 0x1000
XOR = parse_recipe("xor_single(0x55)")
OP = bn.MediumLevelILOperation
VT = bn.RegisterValueType


def enc(text: bytes) -> bytes:
    return C.xor_single(text, 0x55)


def view(size: int = 0x800) -> bn.BinaryView:
    data = bytearray(size)
    data[0x000:0x00D] = enc(b"kernel32.dll") + b"\x00"
    data[0x040:0x04D] = enc(b"user32.dll\x00ws2")  # an encrypted terminator, then the next string
    data[0x100:0x104] = (BASE + 0x000).to_bytes(4, "little")  # pointer to the first string
    data[0x104:0x108] = (BASE + 0x040).to_bytes(4, "little")
    data[0x110:0x114] = (BASE + 0x040).to_bytes(4, "little")  # {pointer, length} record
    data[0x114:0x118] = (10).to_bytes(4, "little")
    data[0x200:0x21A] = enc(b"one\x00two\x00three\x00") + b"\x00" * 11  # separators encrypted too
    data[0x220:0x22E] = enc(b"one") + b"\x00" + enc(b"two") + b"\x00" + enc(b"three") + b"\x00"  # plain ones
    wide = enc("wide.dll".encode("utf-16-le")) + b"\x00\x00"
    data[0x300:0x300 + len(wide)] = wide
    data[0x380:0x384] = (4).to_bytes(4, "little")  # Delphi UnicodeString: 4 characters
    data[0x384:0x38C] = enc("Ab12".encode("utf-16-le"))
    data[0x400:0x410] = b"KEYBYTES12345678"
    data[0x500:0x500 + 600] = enc(b"A" * 600)  # no terminator within a short max length
    return bn.BinaryView(bytes(data), start=BASE)


def ok(decoded):
    assert decoded.outcome.error is None, decoded.outcome.error
    return decoded.outcome


def edit_state(bv, key, change):
    """Change the payload of stored versioned state in place (as a damaged database would hold it)."""
    document = json.loads(bv.metadata[key])
    change(document["data"])
    bv.metadata[key] = json.dumps(document)


# ---------------------------------------------------------------------------
# reading strings
# ---------------------------------------------------------------------------

def test_layouts_terminators_and_truncation():
    bv = view()
    wide = A.decode_at(bv, BASE + 0x300, XOR, A.StringSource("wstring"), terminator="auto")
    assert ok(wide).text == "wide.dll" and wide.outcome.encoding == "utf-16le"
    delphi = A.decode_at(bv, BASE + 0x384, XOR, A.StringSource("delphi", max_length=64), terminator="auto")
    assert ok(delphi).text == "Ab12" and delphi.data_address == BASE + 0x384
    found = A.read_string(bv, BASE + 0x384, A.StringSource("prefix32le_before", max_length=64))
    assert found.data == enc("Ab12".encode("utf-16-le"))[:4] and found.offset == 4
    unit = A.decode_at(bv, BASE + 0x384, XOR, A.StringSource("prefix32le_before", max_length=64, unit=2))
    assert ok(unit).text == "Ab12"
    truncated = A.decode_at(bv, BASE + 0x500, XOR, A.StringSource("cstring", max_length=16))
    assert "may be truncated" in truncated.outcome.warnings[0]
    assert A.read_pointer(bv, BASE + 0x100) == BASE and A.read_pointer(bv, 0x90000) is None
    bv.endianness = bn.Endianness.BigEndian
    assert A.read_pointer(bv, BASE + 0x100) == int.from_bytes(BASE.to_bytes(4, "little"), "big")
    with pytest.raises(ParseError):
        A.read_string(bv, 0x2, A.StringSource())  # nothing is mapped there


def test_memory_references_in_recipes():
    bv = view()
    secret = C.rc4(b"kernel32.dll", b"KEYBYTES")
    bv.write(BASE + 0x600, secret)
    decoded = A.decode_range(bv, BASE + 0x600, len(secret), parse_recipe(f"rc4(key=@0x{BASE + 0x400:x}:8)"))
    assert ok(decoded).text == "kernel32.dll"
    missing = A.decode_range(bv, BASE + 0x600, len(secret), parse_recipe("rc4(key=@0x90000:8)"))
    assert "only 0 of 8 bytes" in missing.outcome.error
    unbound = A.decode_at(bv, BASE, parse_recipe("xor_single($arg1)"), A.StringSource())
    assert "only has a value when strings are decoded at call sites" in unbound.outcome.error
    with pytest.raises(ParseError):
        A.resolver(bv)(MemRef(0, 1), None)  # address 0 is not mapped
    with pytest.raises(ParseError) as info:
        A.resolver(bv, A._SiteArgs(A.CallSite(None, 0), 0xFF))(MemRef(ArgRef(1), 4), None)
    assert "not a constant at this call" in str(info.value)


def test_selection_tables():
    bv = view()
    blob = A.decode_selection_table(bv, BASE + 0x220, 14, XOR, "nul")
    assert [item.outcome.text for item in blob] == ["one", "two", "three"]
    assert blob[1].outcome.address == BASE + 0x224 and blob[1].data_address == BASE + 0x224
    encrypted = A.decode_selection_table(bv, BASE + 0x200, 14, XOR, "nul_decoded")
    assert [item.outcome.text for item in encrypted] == ["one", "two", "three"]
    assert encrypted[1].outcome.address == BASE + 0x204 and encrypted[1].outcome.terminator_width == 1
    applied = A.apply_results(bv, encrypted, A.ApplyOptions(patch=True, only_plausible=False))
    assert applied.patched == 3 and bv.read(BASE + 0x200, 14) == b"one\x00two\x00three\x00"
    wrong = A.decode_selection_table(bv, BASE + 0x200, 15, parse_recipe("base64_decode"), "nul_decoded")
    assert "needs a byte-wise recipe" in wrong[0].outcome.error
    pointers = A.decode_selection_table(bv, BASE + 0x100, 8, XOR, "pointers", source=A.StringSource("cstring"),
                                        terminator="nul")
    assert [item.outcome.text for item in pointers] == ["kernel32.dll", "user32.dll"]
    record = A.decode_selection_table(bv, BASE + 0x110, 8, XOR, "ptr_len")
    assert [ok(item).text for item in record] == ["user32.dll"]
    stride = A.decode_selection_table(bv, BASE + 0x220, 8, XOR, "stride", stride=4, terminator="nul")
    assert [item.outcome.text for item in stride] == ["oneU", "twoU"]  # each record is decoded whole
    unreadable = A.decode_selection_table(bv, 0x90000, 8, XOR, "nul")
    assert "readable" in unreadable[0].outcome.error
    bad = A.decode_selection_table(bv, BASE, 8, XOR, "stride", stride=0)
    assert "stride" in bad[0].outcome.error
    bv.write(BASE + 0x118, (BASE + 0x40).to_bytes(4, "little") + (1 << 30).to_bytes(4, "little"))
    huge = A.decode_selection_table(bv, BASE + 0x118, 8, XOR, "ptr_len")
    assert "outside" in huge[0].outcome.error


# ---------------------------------------------------------------------------
# call sites
# ---------------------------------------------------------------------------

def calls_view():
    bv = view()
    decryptor = bv.add_function(0x2000, "decrypt")
    caller = bv.add_function(0x3000, "main", 0x200)
    return bv, decryptor, caller


def mlil_call(caller, address, params):
    call = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=params, instr_index=10)
    caller.mlil_calls[address] = call
    return call


def test_argument_fallbacks():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [bn.RegisterValue(0x77, 0, VT.ConstantDataZeroExtendValue)])
    bv.add_call(caller, 0x3020, decryptor.start, [None, None, None, None])
    mlil_call(caller, 0x3020, [
        bn.MediumLevelILInstruction(OP.MLIL_CONST_PTR, constant=BASE),
        bn.MediumLevelILInstruction(OP.MLIL_VAR, value=None, possible_values=bn.PossibleValueSet(VT.InSetOfValues,
                                                                                                 {12})),
        bn.MediumLevelILInstruction(OP.MLIL_VAR, value=bn.RegisterValue(9, 0, VT.ConstantValue)),
        bn.MediumLevelILInstruction(OP.MLIL_VAR, possible_values=bn.PossibleValueSet(VT.InSetOfValues, {1, 2})),
    ])
    sites = {site.address: site for site in A.call_sites(bv, decryptor)}
    assert A.argument_value(sites[0x3010], 0) == 0x77
    assert A.argument_info(sites[0x3020], 0) == A.ArgValue("const", BASE)
    assert A.argument_value(sites[0x3020], 1) == 12
    assert A.argument_value(sites[0x3020], 2) == 9
    assert A.argument_info(sites[0x3020], 3).kind == "unknown"
    assert A.argument_info(sites[0x3020], 9).kind == "unknown"
    caller.mlil_calls[0x3030] = RuntimeError("no IL")
    assert A.argument_info(A.CallSite(caller, 0x3030), 0).kind == "unknown"
    caller.mlil_calls[0x3040] = bn.MediumLevelILInstruction(OP.MLIL_SET_VAR)
    assert A.argument_info(A.CallSite(caller, 0x3040), 0).kind == "unknown"  # not a call


def test_thunks_are_followed():
    bv, decryptor, caller = calls_view()
    thunk = bv.add_function(0x2800, "j_decrypt")
    thunk.is_thunk = True
    bv.add_call(thunk, 0x2800, decryptor.start, [])
    bv.add_call(caller, 0x3010, thunk.start, [BASE])
    bv.add_call(caller, 0x3020, decryptor.start, [BASE])
    sites = A.call_sites(bv, decryptor)
    assert [(site.address, site.via) for site in sites] == [(0x3010, "thunk j_decrypt"), (0x3020, "")]
    assert [site.address for site in A.call_sites(bv, decryptor, follow_thunks=False)] == [0x2800, 0x3020]
    results, _ = A.decode_call_sites(bv, decryptor, XOR, source=A.StringSource(), terminator="nul")
    assert [item.outcome.text for item in results] == ["kernel32.dll", "kernel32.dll"]
    assert "called through thunk j_decrypt" in results[0].outcome.warnings


def test_wrappers_are_followed():
    bv, decryptor, caller = calls_view()
    wrapper = bv.add_function(0x2400, "decrypt_wrapper")
    parameter = bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, 1, "arg1")
    wrapper.parameter_vars = [parameter]
    bv.add_call(wrapper, 0x2410, decryptor.start, [None, 12])
    mlil_call(wrapper, 0x2410, [bn.MediumLevelILInstruction(OP.MLIL_VAR, src=parameter)])
    bv.add_call(caller, 0x3010, wrapper.start, [BASE])
    bv.add_call(caller, 0x3020, wrapper.start, [BASE + 0x40])
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1)
    assert [(item.call_site, item.outcome.text) for item in results] == [(0x3010, "kernel32.dll"),
                                                                       (0x3020, "user32.dll\x00w")]
    assert "called through wrapper decrypt_wrapper" in results[0].outcome.warnings
    plain, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, 1, follow_wrappers=False))
    assert "a parameter of the caller" in plain[0].outcome.error
    lonely = bv.add_function(0x2600, "lonely_wrapper")
    lonely.parameter_vars = [parameter]
    bv.add_call(lonely, 0x2610, decryptor.start, [None])
    mlil_call(lonely, 0x2610, [bn.MediumLevelILInstruction(OP.MLIL_VAR, src=parameter)])
    results, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0))
    assert any(item.call_site == 0x2610 and "parameter" in item.outcome.error for item in results)


def test_stack_strings():
    bv, decryptor, caller = calls_view()
    word = int.from_bytes(enc(b"cmd."), "little")
    stack = bn.VariableSourceType.StackVariableSourceType
    stores = [
        bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, dest=bn.Variable(stack, -0x20), size=4, instr_index=1,
                                    src=bn.MediumLevelILInstruction(OP.MLIL_CONST, constant=word)),
        bn.MediumLevelILInstruction(OP.MLIL_SET_VAR_FIELD, dest=bn.Variable(stack, -0x20), offset=4, size=3,
                                    instr_index=2, src=bn.MediumLevelILInstruction(
                                        OP.MLIL_CONST, constant=int.from_bytes(enc(b"exe"), "little"))),
        bn.MediumLevelILInstruction(OP.MLIL_STORE, size=1, instr_index=3,
                                    dest=bn.MediumLevelILInstruction(OP.MLIL_VAR, value=bn.RegisterValue(
                                        -0x19, 0, VT.StackFrameOffset)),
                                    src=bn.MediumLevelILInstruction(OP.MLIL_CONST, constant=0x55)),
        bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, dest=bn.Variable(bn.VariableSourceType.RegisterVariableSourceType,
                                                                     0), size=4, instr_index=4,
                                    src=bn.MediumLevelILInstruction(OP.MLIL_CONST, constant=1)),
        bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, dest=bn.Variable(stack, -0x10), size=4, instr_index=5,
                                    src=bn.MediumLevelILInstruction(OP.MLIL_VAR)),
    ]
    call = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=[], instr_index=6)
    later = bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, dest=bn.Variable(stack, -0x20), size=1, instr_index=7,
                                        src=bn.MediumLevelILInstruction(OP.MLIL_CONST, constant=0x41))
    entry = bn.MediumLevelILBasicBlock(0, [stores[0]])
    block = bn.MediumLevelILBasicBlock(1, stores[1:] + [call, later])
    block.dominators = [entry, block]
    caller.mlil_calls[0x3010] = call
    bv.add_call(caller, 0x3010, decryptor.start, [bn.RegisterValue(-0x20, 0, VT.StackFrameOffset)])
    site = A.CallSite(caller, 0x3010)
    assert A.stack_bytes(site, -0x20) == enc(b"cmd.exe") + b"\x55"
    results, _ = A.decode_call_sites(bv, decryptor, XOR, terminator="nul")
    assert ok(results[0]).text == "cmd.exe" and results[0].outcome.address is None
    assert "rebuilt from stores to the stack" in results[0].outcome.warnings[0]
    assert A.stack_bytes(A.CallSite(caller, 0x9999), 0) == b""
    bv.add_call(caller, 0x3020, decryptor.start, [bn.RegisterValue(-0x80, 0, VT.StackFrameOffset)])
    caller.mlil_calls[0x3020] = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=[], instr_index=6,
                                                             il_basic_block=block)
    results, _ = A.decode_call_sites(bv, decryptor, XOR)
    assert "no constant stores to it were found" in results[1].outcome.error
    caller.parameters[0x3010] = [None]
    mlil_call(caller, 0x3010, [bn.MediumLevelILInstruction(OP.MLIL_ADDRESS_OF, src=bn.Variable(stack, -0x20))])
    caller.mlil_calls[0x3010].il_basic_block = block
    caller.mlil_calls[0x3010].instr_index = 6
    assert A.argument_info(A.CallSite(caller, 0x3010), 0) == A.ArgValue("stack", -0x20)
    fixed, _ = A.decode_call_sites(bv, decryptor, XOR, source=A.StringSource("fixed", 99))
    assert "needs 99 bytes" in fixed[0].outcome.error


def test_indirection_length_units_and_placeholders():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE + 0x100, 6, 0x55])
    bv.add_call(caller, 0x3020, decryptor.start, [BASE + 0x110])
    bv.add_call(caller, 0x3030, decryptor.start, [0x90000, 6])
    pointer, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, indirect="pointer"),
                                     terminator="nul")
    assert pointer[0].outcome.text == "kernel32.dll"
    assert "no readable pointer at 0x90000" in pointer[2].outcome.error
    record, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, indirect="ptr_len"))
    assert record[1].outcome.text == "user32.dll"
    units, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, 1, 2, 0, "pointer"))
    assert units[0].outcome.text == "kernel32.dll"
    delta, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, 1, 1, -2, "pointer"))
    assert delta[0].outcome.text == "kern"
    keyed, _ = A.decode_call_sites(bv, decryptor, parse_recipe("xor_single($arg2)"),
                                   options=A.CallOptions(0, indirect="pointer"), terminator="nul")
    assert keyed[0].outcome.text == "kernel32.dll"
    assert "argument $arg2 is not a constant" in keyed[1].outcome.error
    bv.write(BASE + 0x118, (BASE + 0x40).to_bytes(4, "little"))
    bv.add_call(caller, 0x3040, decryptor.start, [BASE + 0x7FC])
    short, _ = A.decode_call_sites(bv, decryptor, XOR, options=A.CallOptions(0, indirect="ptr_len"))
    assert "no readable length" in short[-1].outcome.error


def test_table_lookup_calls(monkeypatch):
    monkeypatch.setattr(A, "MAX_TABLE_BLOB", 14)  # blobs end where the test data ends
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [0])
    bv.add_call(caller, 0x3020, decryptor.start, [2])
    bv.add_call(caller, 0x3030, decryptor.start, [None])
    bv.add_call(caller, 0x3040, decryptor.start, [9])
    blob, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x220, "nul"), terminator="nul")
    assert [item.outcome.text for item in blob[:2]] == ["one", "three"]
    assert "not a constant" in blob[2].outcome.error and "past the" in blob[3].outcome.error
    decoded, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x200, "nul_decoded"))
    assert [item.outcome.text for item in decoded[:2]] == ["one", "three"] and decoded[1].data_address == BASE + 0x208
    assert "past the" in decoded[3].outcome.error
    pointers, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x100, "pointers"), terminator="nul")
    assert pointers[0].outcome.text == "kernel32.dll" and pointers[0].call_site == 0x3010
    stride, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x200, "stride", 4), terminator="nul")
    assert stride[1].outcome.text == "thre"
    offsets = A.TableSpec(BASE + 0x110, "offset_len", blob=BASE + 0x30)
    bv.write(BASE + 0x110, (0x10).to_bytes(4, "little"))
    records, _ = A.decode_table_calls(bv, decryptor, XOR, offsets, index_index=0)
    assert records[0].outcome.text == "user32.dll"
    far = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(0x90000, "pointers"))[0]
    assert "is not readable" in far[0].outcome.error
    cancelled, flag = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE, "pointers"),
                                           should_cancel=lambda: True)
    assert flag and cancelled == []
    progress = []
    A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x100, "pointers"),
                         progress=lambda done, total: progress.append((done, total)))
    assert progress == [(0, 4), (4, 4)]


def test_table_blobs_are_decoded_once_per_resolved_key(monkeypatch):
    """Regression: blobs were cached under id() of a fresh bound pipeline per site (reusable after collection)."""
    monkeypatch.setattr(A, "MAX_TABLE_BLOB", 26)
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [0, 0x55])
    bv.add_call(caller, 0x3020, decryptor.start, [2, 0x55])
    bv.add_call(caller, 0x3030, decryptor.start, [1, 0x77])
    bv.add_call(caller, 0x3040, decryptor.start, [1, 0x55])
    calls = []
    original = A._decoded_entries

    def counting(buffer, kind, pipeline, *args, **kwargs):
        calls.append(pipeline)
        return original(buffer, kind, pipeline, *args, **kwargs)

    monkeypatch.setattr(A, "_decoded_entries", counting)
    keyed = parse_recipe("xor_single($arg1)")  # the key is the second argument
    results, _ = A.decode_table_calls(bv, decryptor, keyed, A.TableSpec(BASE + 0x200, "nul_decoded"))
    assert [item.outcome.text for item in results[:2]] == ["one", "three"]
    assert results[3].outcome.text == "two"  # back to key 0x55: the strings decoded with 0x55, not with 0x77
    assert results[2].outcome.text != "two"  # key 0x77 decodes the table to something else
    assert len(calls) == 2  # one decode per resolved key, shared by the sites that resolve to it
    assert calls[0].config != calls[1].config
    # a recipe without placeholders decodes the table once for all sites
    calls.clear()
    plain, _ = A.decode_table_calls(bv, decryptor, XOR, A.TableSpec(BASE + 0x200, "nul_decoded"))
    assert [item.outcome.text for item in plain] == ["one", "three", "two", "two"] and len(calls) == 1


def test_call_site_strings_for_joint_brute_force():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE])
    bv.add_call(caller, 0x3020, decryptor.start, [BASE])  # the same string twice counts once
    bv.add_call(caller, 0x3030, decryptor.start, [BASE + 0x200])
    bv.add_call(caller, 0x3040, decryptor.start, [None])
    bv.add_call(caller, 0x3050, decryptor.start, [0x90000])
    strings, total = A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource())
    assert strings == [enc(b"kernel32.dll"), enc(b"one\x00two\x00three\x00")] and total == 5


def test_called_function_and_referenced_address():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE])
    assert A.called_function(bv, 0x3010) is decryptor
    assert A.called_function(bv, 0x3011) is None
    bv.callees[0x3018] = [0x9999]
    assert A.called_function(bv, 0x3018) is None
    bv.data_refs[0x3010] = [BASE + 0x40]
    assert A.referenced_address(bv, 0x3010) == BASE + 0x40
    bv.data_refs[0x3020] = [BASE, BASE + 0x40]
    assert A.referenced_address(bv, 0x3020) is None  # ambiguous
    pointer_type = bn.Type.pointer_of_width(4, bn.Type.char())
    bv.data_vars[BASE + 0x100] = bn.DataVariable(BASE + 0x100, pointer_type)
    assert A.referenced_address(bv, BASE + 0x100) == BASE
    bv.data_vars[BASE + 0x104] = bn.DataVariable(BASE + 0x104, bn.Type.int(4))
    assert A.referenced_address(bv, BASE + 0x104) is None
    assert A.referenced_address(bv, BASE + 0x108) is None


# ---------------------------------------------------------------------------
# writing back
# ---------------------------------------------------------------------------

def test_patch_never_overwrites_the_next_encrypted_string():
    bv = view()
    decoded = A.decode_at(bv, BASE + 0x40, XOR, A.StringSource("cstring"), terminator="auto")
    assert decoded.outcome.text == "user32.dll"
    applied = A.apply_results(bv, [decoded], A.ApplyOptions(patch=True))
    assert applied.patched_ranges == [(BASE + 0x40, BASE + 0x4B)]
    assert bv.read(BASE + 0x40, 13) == b"user32.dll\x00" + enc(b"ws2")[:2]
    assert applied.statuses == ["comment, patched 0x1040-0x104b"]
    nowhere = A.Decoded(decoded.outcome, None)
    assert "not patched: the encoded bytes are not in the binary" in A.apply_results(
        bv, [nowhere], A.ApplyOptions(patch=True)).statuses[0]


def test_types_and_inline_strings_cover_only_the_decoded_string():
    """Regression: the source runs on past the encrypted terminator; the type must not cover the next string."""
    bv = view()
    decoded = A.decode_at(bv, BASE + 0x40, XOR, A.StringSource("cstring"), terminator="auto")
    assert len(decoded.outcome.source) == 14 and decoded.outcome.output == b"user32.dll"  # to the next encrypted NUL
    applied = A.apply_results(bv, [decoded], A.ApplyOptions(patch=True, name_strings=True))
    assert applied.patched_ranges == [(BASE + 0x40, BASE + 0x4B)]
    assert bv.data_vars[BASE + 0x40].type == bn.Type.array(bn.Type.char(), 11)  # the string and its NUL, not 14
    assert A.decoded_string_at(bv, BASE + 0x40) == ("user32.dll", 11)
    # not patched: raw bytes, but still only the string's own bytes
    other = view()
    unpatched = A.decode_at(other, BASE + 0x40, XOR, A.StringSource("cstring"), terminator="auto")
    A.apply_results(other, [unpatched], A.ApplyOptions(name_strings=True))
    assert other.data_vars[BASE + 0x40].type == bn.Type.array(bn.Type.int(1, False), 11)
    assert A.decoded_string_at(other, BASE + 0x40) == ("user32.dll", 11)
    # without a terminator cut the whole source is the string
    whole = A.decode_range(other, BASE, 12, XOR)
    A.apply_results(other, [whole], A.ApplyOptions(name_strings=True))
    assert A.decoded_string_at(other, BASE) == ("kernel32.dll", 12)


def test_preview_statuses_and_skips():
    bv = view()
    good = A.decode_range(bv, BASE, 12, XOR)
    failed = A.decode_range(bv, BASE, 3, parse_recipe("base64_decode"))
    noise = A.decode_range(bv, BASE + 0x400, 8, XOR)
    truncated = A.decode_at(bv, BASE + 0x500, XOR, A.StringSource("cstring", max_length=16))
    preview = A.apply_results(bv, [good, failed], A.ApplyOptions(preview=True))
    assert preview.statuses == ["preview: nothing written", "skipped: decode error"] and bv.comments == {}
    assert len(A.load_results(bv)) == 2
    applied = A.apply_results(bv, [good, failed, noise], A.ApplyOptions(only_plausible=True))
    assert applied.statuses[1:] == ["skipped: decode error", "skipped: below threshold"]
    assert (applied.errors, applied.below_threshold, applied.skipped) == (1, 1, 2)
    applied = A.apply_results(bv, [truncated], A.ApplyOptions(skip_truncated=True, only_plausible=False))
    assert applied.statuses == ["skipped: truncated"] and applied.truncated == 1
    long_text = A.decode_range(bv, BASE + 0x500, 300, XOR)
    A.apply_results(bv, [long_text], A.ApplyOptions(comment_length=20, only_plausible=False))
    assert bv.comments[BASE + 0x500] == '[decoded] "' + "A" * 20 + '..."'


def test_tags_names_and_types_are_recorded_and_cleared():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    bv.add_code_ref(BASE, bn.ReferenceSource(caller, None, 0x3050))
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1)
    applied = A.apply_results(bv, results, A.ApplyOptions(tags=True, name_strings=True, highlight=True, patch=True))
    assert applied.tags == 2 and applied.symbols == 1 and applied.patched == 1
    assert bv.tags[BASE] == [(A.TAG_TYPE, "kernel32.dll")] and caller.tags[0x3010] == [(A.TAG_TYPE, "kernel32.dll")]
    assert bv.get_symbol_at(BASE).name == "str_kernel32_dll"
    assert bv.data_vars[BASE].type == bn.Type.array(bn.Type.char(), 12)
    assert caller.reanalyzed >= 1
    assert A.decoded_string_at(bv, BASE) == ("kernel32.dll", 12)
    counts = A.count_annotations(bv)
    assert (counts.comments, counts.highlights, counts.tags, counts.symbols, counts.types) == (2, 1, 2, 1, 1)
    cleared = A.clear_annotations_report(bv)
    assert (cleared.comments, cleared.highlights, cleared.tags, cleared.symbols, cleared.types) == (2, 1, 2, 1, 1)
    assert bv.tags == {} and caller.tags == {} and bv.get_symbol_at(BASE) is None and BASE not in bv.data_vars
    assert A.decoded_string_at(bv, BASE) is None and A.DECODED_KEY not in bv.metadata


def test_user_names_and_types_are_kept():
    bv = view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE, "my_name"))
    bv.data_vars[BASE] = bn.DataVariable(BASE, bn.Type.int(4), auto_discovered=False)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE + 0x700, "str_kernel32_dll"))
    good = A.decode_at(bv, BASE, XOR, A.StringSource())
    applied = A.apply_results(bv, [good], A.ApplyOptions(name_strings=True))
    assert applied.symbols == 0 and bv.get_symbol_at(BASE).name == "my_name"
    assert bv.data_vars[BASE].type == bn.Type.int(4)
    other = bn.BinaryView(bytes(view().read(BASE, 0x800)), start=BASE)
    other.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE + 0x700, "str_kernel32_dll"))
    A.apply_results(other, [A.decode_at(other, BASE, XOR, A.StringSource())], A.ApplyOptions(name_strings=True))
    assert other.get_symbol_at(BASE).name == "str_kernel32_dll_1000"  # the name is taken elsewhere
    assert other.data_vars[BASE].type == bn.Type.array(bn.Type.int(1, False), 12)  # not patched: raw bytes
    wide = A.decode_at(other, BASE + 0x300, XOR, A.StringSource("wstring"), terminator="auto")
    A.apply_results(other, [wide], A.ApplyOptions(name_strings=True, patch=True))
    assert other.data_vars[BASE + 0x300].type == bn.Type.array(bn.Type.wide_char(2), 8)
    assert A.clear_annotations_report(other).symbols == 2


def test_stored_results_bindings_and_inputs():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1, recipe="xor")
    A.apply_results(bv, results)
    [record] = A.load_results(bv)
    assert record["address"] == "0x1000" and record["call_site"] == "0x3010" and record["function"] == "main"
    assert record["recipe"] == "xor" and record["output_hex"] == b"kernel32.dll".hex() and record["status"]
    bv.metadata[A.RESULTS_KEY] = {"records": "x"}
    assert A.load_results(bv) == []
    A.store_binding(bv, decryptor.start, {"pipeline": XOR.config, "options": {"pointer_index": 0}})
    assert A.load_bindings(bv)[decryptor.start]["pipeline"] == XOR.config
    with pytest.raises(ParseError):
        A.store_binding(bv, decryptor.start, {"pipeline": "x"})
    edit_state(bv, A.BINDINGS_KEY, lambda data: data.update({"zz": {}, "10": {"pipeline": []}}))
    assert list(A.load_bindings(bv)) == [decryptor.start]
    A.store_inputs(bv, {"recipe": "not", "skip": [1], "pointer": 2})
    assert A.load_inputs(bv) == {"recipe": "not", "pointer": 2}


def test_decoded_cache_reads_metadata_once_per_view():
    bv = view()
    bv.metadata[A.DECODED_KEY] = {"1000": ["text", 4], "zz": ["x", 1], "2000": ["bad"], "3000": "x"}
    bv.view_type = "Cached"
    assert A.decoded_strings(bv) == {0x1000: ("text", 4)}
    bv.metadata[A.DECODED_KEY] = {}
    assert A.decoded_string_at(bv, 0x1000) == ("text", 4)  # served from the cache
    bv.view_type = "Other"
    assert A.decoded_strings(bv) == {}


def test_inline_strings_can_be_turned_off():
    bv = view()
    bv.view_type = "NoInline"
    A.apply_results(bv, [A.decode_at(bv, BASE, XOR, A.StringSource())], A.ApplyOptions(inline_strings=False))
    assert A.decoded_string_at(bv, BASE) is None


# ---------------------------------------------------------------------------
# versioned per-view state (real Binary Ninja metadata holds no None and keeps integers unsigned)
# ---------------------------------------------------------------------------

def test_the_fake_metadata_behaves_like_binary_ninja():
    bv = view()
    for value in (None, {"a": None}, [1, None], {"a": [object()]}):
        with pytest.raises(ValueError):
            bv.store_metadata("key", value)
    bv.store_metadata("key", {"length": -1, "flag": True, "items": (1, 2)})
    assert bv.query_metadata("key") == {"length": (1 << 64) - 1, "flag": True, "items": [1, 2]}


def test_results_bindings_and_inputs_survive_real_metadata():
    bv, decryptor, caller = calls_view()
    bv.add_call(caller, 0x3010, decryptor.start, [BASE, 12])
    bv.add_call(caller, 0x3020, decryptor.start, [None, 12])  # fails: its record has no text, encoding or address
    results, _ = A.decode_call_sites(bv, decryptor, XOR, pointer_index=0, length_index=1, recipe="xor")
    A.apply_results(bv, results)
    assert isinstance(bv.metadata[A.RESULTS_KEY], str)
    good, failed = A.load_results(bv)
    assert good["error"] is None and good["text"] == "kernel32.dll"
    assert isinstance(failed["error"], str) and failed["text"] is None and failed["address"] is None
    binding = {"pipeline": XOR.config, "threshold": 0.5, "terminator": "auto",
               "options": {"pointer_index": 0, "length_index": None, "length_delta": -2},
               "source": {"layout": "cstring", "length": None, "max_length": 64},
               "table": {"base": BASE, "kind": "pointers", "blob": None}}
    A.store_binding(bv, decryptor.start, binding)
    assert A.load_bindings(bv) == {decryptor.start: binding}
    A.store_inputs(bv, {"length_arg": -1, "pointer": 0, "recipe": "not"})
    assert A.load_inputs(bv) == {"length_arg": -1, "pointer": 0, "recipe": "not"}
    assert A.decoded_string_at(bv, BASE) == ("kernel32.dll", 12)
    assert A.count_annotations(bv).comments == 2
    document = json.loads(bv.metadata[A.INPUTS_KEY])
    assert document == {"format": A.STATE_FORMAT, "version": A.STATE_VERSION, "data": A.load_inputs(bv)}


@pytest.mark.parametrize("stored", [
    "{not json", "[" * 100_000, json.dumps({"format": "other", "version": 1, "data": {"a": 1}}),
    json.dumps({"format": A.STATE_FORMAT, "version": 2, "data": {"a": 1}}),
    json.dumps({"format": A.STATE_FORMAT, "version": True, "data": {"a": 1}}),
    json.dumps([A.STATE_FORMAT, 1]), json.dumps({"format": A.STATE_FORMAT, "version": 1, "data": "x"}), 5, [1, 2],
], ids=["corrupt", "too-deep", "other-format", "version-2", "version-true", "not-a-dict", "data-not-a-dict",
        "number", "list"])
def test_stored_state_loaders_tolerate_damage_and_unknown_versions(stored):
    bv = view()
    bv.view_type = "Damaged"
    for key in (A.RESULTS_KEY, A.BINDINGS_KEY, A.INPUTS_KEY, A.DECODED_KEY, A.METADATA_KEY):
        bv.metadata[key] = stored
    assert A.load_results(bv) == [] and A.results_truncated(bv) == 0
    assert A.load_bindings(bv) == {} and A.load_inputs(bv) == {}
    assert A._parse_decoded(A._load_state(bv, A.DECODED_KEY)) == {}
    assert A.load_record(bv).size() == 0


def test_unversioned_state_of_the_first_release_is_still_read():
    bv = view()
    bv.metadata[A.RESULTS_KEY] = {"records": [{"address": "0x1000", "text": "x"}], "total": 1}
    bv.metadata[A.BINDINGS_KEY] = {"2000": {"pipeline": [], "options": {"pointer_index": 0}}}
    bv.metadata[A.INPUTS_KEY] = {"recipe": "not"}
    bv.metadata[A.METADATA_KEY] = {"data": [BASE]}
    assert A.load_results(bv) == [{"address": "0x1000", "text": "x"}]
    assert list(A.load_bindings(bv)) == [0x2000] and A.load_inputs(bv) == {"recipe": "not"}
    assert A.load_record(bv).data == {BASE}
    A.store_inputs(bv, {"layout": "cstring"})  # an update rewrites it as versioned state
    assert json.loads(bv.metadata[A.INPUTS_KEY])["data"] == {"recipe": "not", "layout": "cstring"}


def test_decoded_strings_from_a_crafted_database_are_escaped_and_clamped():
    parsed = A._parse_decoded({"1000": ["\u202etext", 2 ** 63], "2000": ["x", True], "3000": ["C:\\\\Windows\\n", 5]})
    assert parsed == {0x1000: ("\\u202etext", MAX_STRING_BYTES), 0x3000: ("C:\\\\Windows\\n", 5)}


def test_stored_results_have_a_size_budget(monkeypatch):
    monkeypatch.setattr(A, "MAX_STORED_BYTES", 1024)
    data = b"".join(enc(bytes([0x41 + number]) * 299) + b"\x00" for number in range(10))
    bv = bn.BinaryView(data, start=BASE)
    results = [A.decode_range(bv, BASE + 300 * number, 299, XOR) for number in range(10)]
    A.apply_results(bv, results, A.ApplyOptions(preview=True))
    records = A.load_results(bv)
    assert len(records) == 10
    assert records[0]["text"] == "A" * 299 and records[0]["output_hex"] == (b"A" * 299).hex()
    assert A.STORED_TRUNCATED_WARNING not in records[0]["warnings"]
    for number, record in enumerate(records[1:], 1):
        assert A.STORED_TRUNCATED_WARNING in record["warnings"] and record["output_hex"] == ""
        assert record["text"] == chr(0x41 + number) * 200
    assert A.results_truncated(bv) == 9


def test_decoded_string_cache_is_bounded_and_reloads_evicted_views():
    views = []
    for number in range(10):
        bv = view()
        bv.view_type = f"Bounded{number}"
        A.apply_results(bv, [A.decode_range(bv, BASE, 12, XOR)])
        views.append(bv)
    assert len(A._DECODED_CACHE) <= A.MAX_CACHED_VIEWS
    assert A._view_key(views[0]) not in A._DECODED_CACHE
    assert A.decoded_string_at(views[0], BASE) == ("kernel32.dll", 12)  # read from its metadata again
    assert A._view_key(views[0]) in A._DECODED_CACHE and len(A._DECODED_CACHE) <= A.MAX_CACHED_VIEWS


def test_concurrent_updates_of_decoded_strings_keep_both():
    class SlowView(bn.BinaryView):
        def query_metadata(self, key):
            try:
                return super().query_metadata(key)
            finally:
                time.sleep(0.05)  # widen the window between reading and writing the state

    bv = SlowView(bytes(16), start=BASE)
    bv.view_type = "Concurrent"
    threads = [threading.Thread(target=A._store_decoded, args=(bv, {address: ("x", 1)}))
               for address in (BASE, BASE + 4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert set(A._parse_decoded(A._load_state(bv, A.DECODED_KEY))) == {BASE, BASE + 4}


# ---------------------------------------------------------------------------
# symbol names, wrappers, table limits and cancellation, stack strings
# ---------------------------------------------------------------------------

def test_symbol_words_are_scanned_in_windows(monkeypatch):
    def whole(text):
        return A._SYMBOL_CHARS.sub("_", text).strip("_")[:40].rstrip("_")

    monkeypatch.setattr(A, "_SYMBOL_WINDOW", 7)
    rng = random.Random(2024)
    alphabet = "abcXYZ019 __-./\\\x00\x01\u00e9\u4e2d\U0001f600"
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        assert A._symbol_words(text) == whole(text), repr(text)
    assert A._symbol_words("\x01" * 10000 + "hello world") == "hello_world"
    assert A._symbol_words("") == "" and A._symbol_words("___") == ""
    assert A._symbol_name(view(), "kernel32.dll", BASE) == "str_kernel32_dll"


def wrapper_view():
    bv, decryptor, caller = calls_view()
    wrapper = bv.add_function(0x2400, "decrypt_wrapper")
    parameter = bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, 1, "arg1")
    wrapper.parameter_vars = [parameter]
    for address in (0x2410, 0x2420, 0x2430):  # three decryptor calls that pass the wrapper's parameter on
        bv.add_call(wrapper, address, decryptor.start, [None])
        mlil_call(wrapper, address, [bn.MediumLevelILInstruction(OP.MLIL_VAR, src=parameter)])
    for address in (0x3010, 0x3020, 0x3030, 0x3040):
        bv.add_call(caller, address, wrapper.start, [BASE])
    queried = []
    original = bv.get_callers

    def get_callers(address):
        queried.append(address)
        return original(address)

    bv.get_callers = get_callers  # type: ignore[method-assign]
    return bv, decryptor, wrapper, queried


def test_wrapper_expansion_is_memoised_capped_and_cancellable(monkeypatch):
    bv, decryptor, wrapper, queried = wrapper_view()
    mask = A._address_mask(bv)
    sites = A.call_sites(bv, decryptor)
    expanded = A._expand_wrappers(bv, sites, 0, mask)
    assert len(expanded) == 12 and queried.count(wrapper.start) == 1
    assert [site.address for site in expanded] == sorted(site.address for site in expanded)
    results, cancelled = A.decode_call_sites(bv, decryptor, XOR, terminator="nul")
    assert not cancelled and len(results) == 12 and all(item.outcome.text == "kernel32.dll" for item in results)
    del queried[:]
    assert A._expand_wrappers(bv, sites, 0, mask, should_cancel=lambda: True) == []
    assert wrapper.start not in queried
    assert A.decode_call_sites(bv, decryptor, XOR, should_cancel=lambda: True) == ([], True)
    assert A.call_site_strings(bv, decryptor, A.CallOptions(0), A.StringSource(), should_cancel=lambda: True) == ([], 0)
    monkeypatch.setattr(A, "MAX_CALL_SITES", 5)
    capped = A._expand_wrappers(bv, A.call_sites(bv, decryptor), 0, mask)
    assert len(capped) <= 5
    assert any("more than 5 call sites through wrappers" in line for level, line, _ in bn.LOG if level == "warn")


def test_table_records_respect_the_entry_limit(monkeypatch):
    monkeypatch.setattr(core_table, "MAX_ENTRIES", 4)
    bv = view()
    six = A.decode_selection_table(bv, BASE + 0x100, 24, XOR, "pointers")
    assert len(six) == 1 and "at most 4 entries, got 6" in six[0].outcome.error
    four = A.decode_selection_table(bv, BASE + 0x100, 16, XOR, "pointers", terminator="nul")
    assert len(four) == 4 and four[0].outcome.text == "kernel32.dll"
    assert not any("at most" in (item.outcome.error or "") for item in four)


def test_table_decoding_can_be_cancelled():
    data = bytearray(0x2000)
    data[0x1800:0x180D] = enc(b"kernel32.dll") + b"\x00"
    for offset in range(0, 0x1000, 4):
        data[offset:offset + 4] = (BASE + 0x1800).to_bytes(4, "little")
    bv = bn.BinaryView(bytes(data), start=BASE)
    polls = []
    progress = []

    def cancel_after_ten():
        polls.append(1)
        return len(polls) > 10

    results = A.decode_selection_table(bv, BASE, 0x1000, XOR, "pointers", terminator="nul",
                                       should_cancel=cancel_after_ten,
                                       progress=lambda done, total: progress.append((done, total)))
    assert len(results) in (10, 11) and results[0].outcome.text == "kernel32.dll"
    assert progress[0] == (0, 1024)
    data[0x1000:0x100E] = enc(b"one\x00two\x00three\x00")
    bv = bn.BinaryView(bytes(data), start=BASE)
    for kind in ("nul_decoded", "nul"):
        assert A.decode_selection_table(bv, BASE + 0x1000, 14, XOR, kind, should_cancel=lambda: True) == []


def test_stack_bytes_forget_bytes_overwritten_by_non_constants():
    bv, decryptor, caller = calls_view()
    stack = bn.VariableSourceType.StackVariableSourceType

    def store(index, offset, size, source, field=None):
        operation = OP.MLIL_SET_VAR if field is None else OP.MLIL_SET_VAR_FIELD
        return bn.MediumLevelILInstruction(operation, dest=bn.Variable(stack, offset), size=size, instr_index=index,
                                           offset=field or 0, src=source)

    def constant(value):
        return bn.MediumLevelILInstruction(OP.MLIL_CONST, constant=value)

    call = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=[], instr_index=9)
    bn.MediumLevelILBasicBlock(0, [
        store(1, -0x20, 4, constant(int.from_bytes(enc(b"cmd."), "little"))),
        store(2, -0x20, 3, constant(int.from_bytes(enc(b"exe"), "little")), field=4),
        store(3, -0x20, 4, bn.MediumLevelILInstruction(OP.MLIL_VAR)),  # overwritten by a register value
        call,
    ])
    caller.mlil_calls[0x3010] = call
    bv.add_call(caller, 0x3010, decryptor.start, [bn.RegisterValue(-0x20, 0, VT.StackFrameOffset)])
    site = A.CallSite(caller, 0x3010)
    assert A.stack_bytes(site, -0x20) == b""
    assert A.stack_bytes(site, -0x1C) == enc(b"exe")  # the bytes after the overwritten range are still known
    results, _ = A.decode_call_sites(bv, decryptor, XOR)
    assert "no constant stores to it were found" in results[0].outcome.error
    # a store wider than a constant can be clears what it covers too
    wide = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=[], instr_index=9)
    bn.MediumLevelILBasicBlock(0, [store(1, -0x20, 4, constant(0x41414141)), store(2, -0x24, 32, constant(0)), wide])
    caller.mlil_calls[0x3020] = wide
    assert A.stack_bytes(A.CallSite(caller, 0x3020), -0x20) == b""


def test_dominating_blocks_are_replayed_in_dominator_order():
    bv, decryptor, caller = calls_view()
    stack = bn.VariableSourceType.StackVariableSourceType

    def store(index, text):
        return bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, dest=bn.Variable(stack, -0x20), size=4, instr_index=index,
                                           src=bn.MediumLevelILInstruction(
                                               OP.MLIL_CONST, constant=int.from_bytes(text, "little")))

    entry = bn.MediumLevelILBasicBlock(5, [store(1, b"AAAA")])  # runs first although its start index is higher
    middle = bn.MediumLevelILBasicBlock(2, [store(2, b"BBBB")])
    call = bn.MediumLevelILInstruction(OP.MLIL_CALL, params=[], instr_index=9)
    block = bn.MediumLevelILBasicBlock(7, [call])
    middle.dominators = [entry, middle]
    block.dominators = [middle, entry, block]
    caller.mlil_calls[0x3010] = call
    assert A.stack_bytes(A.CallSite(caller, 0x3010), -0x20) == b"BBBB"
