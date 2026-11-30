"""Load the plugin the way Binary Ninja does: the repository folder imported as a package.

The install folder name is chosen by the plugin manager, so the entry point is
imported under a random package name here.  Any absolute import of the inner
package would fail or load a second copy under the plain name, which these
tests detect.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        assert f"{name}.{PACKAGE_DIR}.bn_adapter" in sys.modules
        assert f"{name}.{PACKAGE_DIR}.core.pipeline" in sys.modules
        assert f"{name}.{PACKAGE_DIR}.core.dsl" in sys.modules
        assert _plain_package_modules() == before  # nothing was imported by its plain name

        registered = bn.PluginCommand.registered
        assert [command.name for command in registered] == [entry[1] for entry in plugin.COMMANDS]
        assert [command.kind for command in registered] == [entry[0] for entry in plugin.COMMANDS]
        assert all(command.name.startswith("String Decoder\\") for command in registered)
        assert len(registered) == 20
        assert {"view", "address", "range", "function"} == {command.kind for command in registered}
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
        assert bn.Settings.groups == {"stringDecoder": "String Decoder"}
        assert bn.Settings.rejected == []

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(registered)
        assert len(bn.Settings.schema) == len(plugin.SETTINGS)
    finally:
        _unload(name)


def test_two_installs_register_independently():
    first, second = ("bnplugin_" + uuid.uuid4().hex[:12] for _ in range(2))
    try:
        _load_entry(first)
        count = len(bn.PluginCommand.registered)
        _load_entry(second)
        assert len(bn.PluginCommand.registered) == 2 * count
    finally:
        _unload(first)
        _unload(second)


def test_every_registered_command_has_a_working_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        bv = bn.BinaryView(b"\x00" * 16)
        func = bv.add_function(0, "f")
        arguments = {"view": (bv,), "address": (bv, 0), "range": (bv, 0, 4), "function": (bv, func)}
        invalid = {"view": (None,), "address": (None, 0), "range": (bv, 0, 0), "function": (bv, None)}
        for command in bn.PluginCommand.registered:
            assert command.is_valid(*arguments[command.kind]) is True, command.name
            assert command.is_valid(*invalid[command.kind]) is False, command.name
            assert command.description
    finally:
        _unload(name)


def test_registered_actions_never_raise():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        bv = bn.BinaryView(b"\x00" * 16)
        func = bv.add_function(0, "f")
        arguments = {"view": (bv,), "address": (bv, 0), "range": (bv, 0, 4), "function": (bv, func)}
        for command in bn.PluginCommand.registered:
            command.action(*arguments[command.kind])  # every prompt is cancelled; nothing may escape
        broken = bn.BinaryView(b"\x00" * 16)
        broken.store_metadata("string_decoder.annotations", {"data": [0]})  # something to clear
        broken.undoable_transaction = lambda: None  # type: ignore[assignment]  # makes "clear" fail inside
        clear = [command for command in bn.PluginCommand.registered
                 if command.name.endswith("Clear decoder annotations...")]
        assert clear[0].action(broken) is None
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_import_errors_inside_the_plugin_are_not_hidden(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE_DIR}.core.report", None)  # a broken inner module
    try:
        with pytest.raises(ImportError, match="core.report"):
            _load_entry(name)
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_imported_as_a_plain_module_is_silent():
    spec = importlib.util.spec_from_file_location("__init__", os.path.join(ROOT, "__init__.py"))
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)  # the relative import fails; outside a package there is nothing to report
    assert bn.PluginCommand.registered == []
