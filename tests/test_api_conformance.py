"""Check the Binary Ninja API surface String Decoder uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core,
so its Python sources are parsed with ``ast`` instead.  The module is skipped
when no installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import inspect
import os

import binaryninja as fake
import pytest


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "interaction.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for attributes)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_address", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_range", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTask", "progress", []),
    ("plugin.py", "BackgroundTask", "cancelled", []),
    ("plugin.py", "BackgroundTask", "finished", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_double", ["key", "resource"]),
    ("settings.py", "Settings", "get_integer", ["key", "resource"]),
    ("settings.py", "Settings", "get_string", ["key", "resource"]),
    ("settings.py", "Settings", "get_string_list", ["key", "resource"]),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "write", ["addr", "data", "except_on_relocation"]),
    ("binaryview.py", "BinaryView", "get_comment_at", ["addr"]),
    ("binaryview.py", "BinaryView", "set_comment_at", ["addr", "comment"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "get_function_at", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "get_callers", ["addr"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "address_size", []),
    ("binaryview.py", "BinaryView", "get_callees", ["addr", "func", "arch"]),
    ("binaryview.py", "BinaryView", "get_code_refs", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "get_data_refs_from", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "get_functions_containing", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "get_data_var_at", ["addr"]),
    ("binaryview.py", "BinaryView", "define_user_data_var", ["addr", "var_type", "name"]),
    ("binaryview.py", "BinaryView", "undefine_user_data_var", ["addr"]),
    ("binaryview.py", "BinaryView", "get_symbol_at", ["addr", "namespace"]),
    ("binaryview.py", "BinaryView", "get_symbols_by_name", ["name", "namespace"]),
    ("binaryview.py", "BinaryView", "define_user_symbol", ["sym"]),
    ("binaryview.py", "BinaryView", "undefine_user_symbol", ["sym"]),
    ("binaryview.py", "BinaryView", "get_tag_type", ["name"]),
    ("binaryview.py", "BinaryView", "create_tag_type", ["name", "icon"]),
    ("binaryview.py", "BinaryView", "add_tag", ["addr", "tag_type_name", "data", "user"]),
    ("binaryview.py", "BinaryView", "remove_user_data_tags_of_type", ["addr", "tag_type"]),
    ("binaryview.py", "BinaryView", "endianness", []),
    ("binaryview.py", "BinaryView", "view_type", []),
    ("binaryview.py", "DerivedString", "__init__", ["value", "location", "custom_type"]),
    ("binaryview.py", "DerivedStringLocation", "location_type", None),
    ("binaryview.py", "ReferenceSource", "function", None),
    ("binaryview.py", "ReferenceSource", "address", None),
    ("function.py", "Function", "start", []),
    ("function.py", "Function", "name", []),
    ("function.py", "Function", "get_comment_at", ["addr"]),
    ("function.py", "Function", "set_comment_at", ["addr", "comment"]),
    ("function.py", "Function", "get_parameter_at", ["addr", "func_type", "i", "arch"]),
    ("function.py", "Function", "set_user_instr_highlight", ["addr", "color", "arch"]),
    ("function.py", "Function", "get_low_level_il_at", ["addr", "arch"]),
    ("function.py", "Function", "add_tag", ["tag_type", "data", "addr"]),
    ("function.py", "Function", "remove_user_address_tags_of_type", ["addr", "tag_type", "arch"]),
    ("function.py", "Function", "reanalyze", []),
    ("function.py", "Function", "is_thunk", []),
    ("function.py", "Function", "parameter_vars", []),
    ("lowlevelil.py", "LowLevelILInstruction", "mlil", []),
    ("mediumlevelil.py", "MediumLevelILInstruction", "il_basic_block", []),
    ("mediumlevelil.py", "MediumLevelILInstruction", "possible_values", []),
    ("mediumlevelil.py", "MediumLevelILInstruction", "value", []),
    ("basicblock.py", "BasicBlock", "dominators", []),
    ("stringrecognizer.py", "StringRecognizer", "register", []),
    ("stringrecognizer.py", "StringRecognizer", "is_valid_for_type", ["func", "type"]),
    ("stringrecognizer.py", "StringRecognizer", "recognize_constant", ["instr", "type", "val"]),
    ("stringrecognizer.py", "StringRecognizer", "recognize_constant_pointer", ["instr", "type", "val"]),
    ("stringrecognizer.py", "CustomStringType", "register", ["name", "string_prefix", "string_postfix"]),
    ("types.py", "Type", "array", ["type", "count"]),
    ("types.py", "Type", "char", ["alternate_name"]),
    ("types.py", "Type", "wide_char", ["width"]),
    ("types.py", "Type", "int", ["width", "sign"]),
    ("variable.py", "RegisterValue", "value", None),
    ("variable.py", "RegisterValue", "type", None),
    ("interaction.py", "TextLineField", "__init__", ["prompt", "default"]),
    ("interaction.py", "IntegerField", "__init__", ["prompt", "default"]),
    ("interaction.py", "ChoiceField", "__init__", ["prompt", "choices", "default"]),
    ("interaction.py", "CheckboxField", "__init__", ["prompt", "default"]),
    ("interaction.py", "LabelField", "__init__", ["text"]),
    ("interaction.py", "TextLineField", "result", []),
    ("interaction.py", None, "get_form_input", ["fields", "title"]),
    ("interaction.py", None, "get_choice_input", ["prompt", "title", "choices"]),
    ("interaction.py", None, "get_open_filename_input", ["prompt", "ext"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("__init__.py", None, "user_directory", []),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text", "logger"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda v: str(v))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


_FAKE_NAMES = {"BinaryView": "BinaryView", "Function": "Function"}
_NOT_FAKED = {"LowLevelILInstruction", "MediumLevelILInstruction", "BasicBlock", "DerivedStringLocation"}


@pytest.mark.parametrize("module, class_name, name, expected",
                         [s for s in SIGNATURES if s[3] and s[1] not in _NOT_FAKED], ids=lambda v: str(v))
def test_fake_matches_real_signature(module, class_name, name, expected):
    owner = getattr(fake, class_name) if class_name else fake
    target = getattr(owner, name)
    target = getattr(target, "fget", target)
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize("name", [
    "SymbolType", "SymbolBinding", "HighlightStandardColor", "RegisterValueType", "SectionSemantics", "SegmentFlag",
    "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope", "TypeClass",
    "VariableSourceType", "Endianness", "DerivedStringLocationType", "MediumLevelILOperation",
])
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for item in getattr(fake, name):
        assert real.get(item.name) == item.value, (name, item.name)


def _star_exports():
    """Names importable as ``binaryninja.<name>`` (star imports and explicit imports in __init__)."""
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_plugin_uses_only_exported_names():
    """Every ``binaryninja.X`` attribute and ``from binaryninja import X`` in the glue modules exists."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    package = next(e.path for e in os.scandir(root) if e.is_dir() and os.path.isfile(os.path.join(e.path, "plugin.py")))
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(package, name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
    exported = _star_exports()
    assert referenced <= exported, sorted(referenced - exported)
    for name in referenced:
        assert hasattr(fake, name), name


def test_settings_properties_follow_the_core_schema():
    from string_decoder import plugin

    allowed = {
        "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
        "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
        "requiresRestart", "uiSelectionAction",
    }
    for key, properties in plugin.SETTINGS:
        assert set(properties) <= allowed, key
        assert {"title", "type", "description"} <= set(properties), key
        assert properties["type"] in {"array", "boolean", "number", "string", "object"}
        assert key.startswith(plugin.GROUP + ".")



def test_fractional_number_settings_get_a_double_spin_box():
    # BN renders a number setting without "precision" as an integer QSpinBox: a 0..1 threshold could
    # then only be 0 or 1, and editing it in the UI would snap the default 0.5 to one of them
    from string_decoder import plugin

    fractional = 0
    for key, properties in plugin.SETTINGS:
        if properties["type"] != "number":
            continue
        values = [properties.get(name) for name in ("default", "minValue", "maxValue")]
        if any(isinstance(value, float) and not value.is_integer() for value in values) or (
                properties.get("maxValue") is not None and properties["maxValue"] <= 1):
            fractional += 1
            assert isinstance(properties.get("precision"), int) and properties["precision"] >= 2, key
    assert fractional >= 1  # string_decoder.scoreThreshold
