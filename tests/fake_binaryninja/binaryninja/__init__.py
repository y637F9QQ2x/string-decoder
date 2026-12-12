"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names String Decoder touches (plus the ones the engineering rules
list) exist here.  Signatures and enum values follow the Binary Ninja 5.x/6.x
Python API (``tests/test_api_conformance.py`` checks them against a local
installation when one is available).  State that tests inspect (registered
commands, log lines, reports, prompts) is recorded on module-level lists and
classes; :func:`_reset` clears it between tests.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

__version__ = "6.0.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (names and values as in the public Binary Ninja Python API, binaryninja/enums.py)
# ---------------------------------------------------------------------------


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7
    ResultPointerValue = 8
    ParameterPointerValue = 9
    SignedRangeValue = 10
    UnsignedRangeValue = 11
    LookupTableValue = 12
    InSetOfValues = 13
    NotInSetOfValues = 14
    ConstantDataValue = 32768
    ConstantDataZeroExtendValue = 32769
    ConstantDataSignExtendValue = 32770
    ConstantDataAggregateValue = 32771


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class DerivedStringLocationType(enum.IntEnum):
    DataBackedStringLocation = 0
    CodeStringLocation = 1


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_SET_VAR_FIELD = 2
    MLIL_STORE = 8
    MLIL_VAR = 10
    MLIL_ADDRESS_OF = 13
    MLIL_CONST = 17
    MLIL_CONST_PTR = 19
    MLIL_CALL = 56
    MLIL_TAILCALL = 83


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False
USER_DIRECTORY: Optional[str] = None


def core_ui_enabled() -> bool:
    return UI_ENABLED


def user_directory() -> Optional[str]:
    return USER_DIRECTORY


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup", "elementType",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema does.

    ``values`` stands for the stored user settings, keyed as they were saved.
    Deprecated keys listed under a setting's ``aliases`` behave as in Binary
    Ninja 6.0 (checked against 6.0.10905 with a settings file that used the old
    keys): a value saved under an alias becomes the value of the new key when
    the setting is registered, and ``contains``/``get_*``/``set_*`` accept the
    alias as another name of the new key.
    """

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    aliases: Dict[str, str] = {}
    rejected: List[Tuple[str, str]] = []

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False  # like Binary Ninja 6.0: a duplicate registration is refused without an exception
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        for alias in props.get("aliases", []):
            Settings.aliases[alias] = key
            if alias in Settings.values:
                stored = Settings.values.pop(alias)
                Settings.values.setdefault(key, stored)
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
            if props["type"] == "array" and not all(isinstance(item, str) for item in default):
                return "array defaults must be strings"
            if "enum" in props and props["type"] == "string" and default not in props["enum"]:
                return "default is not one of the enum values"
            if props["type"] == "number":
                if "minValue" in props and default < props["minValue"]:
                    return "default below minValue"
                if "maxValue" in props and default > props["maxValue"]:
                    return "default above maxValue"
        if "enumDescriptions" in props and len(props["enumDescriptions"]) != len(props.get("enum", [])):
            return "enumDescriptions must match enum"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and "." in alias for alias in aliases):
            return "aliases must be a list of setting keys"
        if any(alias == key or alias in Settings.schema for alias in aliases):
            return "an alias must not be a registered key"
        if props.get("hidden") and "ignore" not in props:
            return "hidden requires ignore"
        return None

    @staticmethod
    def _resolve(key: str) -> str:
        return Settings.aliases.get(key, key)

    def contains(self, key: str) -> bool:
        return self._resolve(key) in Settings.schema

    def _get(self, key: str) -> Any:
        key = self._resolve(key)
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key) or False)

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key) or 0.0)

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key) or 0)

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        value = self._get(key)
        return list(value) if isinstance(value, list) else []

    def get_json(self, key: str, resource: Any = None) -> str:
        return json.dumps(self._get(key))

    def _set(self, key: str, value: Any) -> bool:
        key = self._resolve(key)
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value))

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None,
                        scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.aliases = {}
        cls.rejected = []


# ---------------------------------------------------------------------------
# plugin commands and background tasks
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any],
                           is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = []

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.auto_cancel_after
        if limit is not None and len(self.progress_history) >= limit:
            self._cancelled = True

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs ``run()`` synchronously inside ``start()``."""

    started: List["BackgroundTaskThread"] = []
    auto_cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str]] = []
FORMS: List[Tuple[str, List[Any]]] = []
MESSAGES: List[Tuple[str, str, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    """Queue the answer for the next prompt of ``kind`` (text_line, choice, int, open_filename, save_filename,
    directory, form).  A form answer is a dict mapping field prompts to results, or None to cancel."""
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, prompt: str) -> Any:
    PROMPTS.append((kind, prompt))
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else None


class LabelField:
    def __init__(self, text: str) -> None:
        self.text = text


class SeparatorField:
    pass


class _InputField:
    def __init__(self, prompt: str, default: Any = None) -> None:
        self._prompt = prompt
        self._default = default
        self._result: Any = None

    @property
    def prompt(self) -> str:
        return self._prompt

    @property
    def default(self) -> Any:
        return self._default

    @property
    def result(self) -> Any:
        return self._result

    @result.setter
    def result(self, value: Any) -> None:
        self._result = value


class TextLineField(_InputField):
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        super().__init__(prompt, default)


class MultilineTextField(_InputField):
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        super().__init__(prompt, default)


class IntegerField(_InputField):
    def __init__(self, prompt: str, default: Optional[int] = None) -> None:
        super().__init__(prompt, default)


class ChoiceField(_InputField):
    def __init__(self, prompt: str, choices: List[str], default: Optional[int] = None) -> None:
        super().__init__(prompt, default)
        self.choices = list(choices)


class CheckboxField(_InputField):
    def __init__(self, prompt: str, default: Optional[bool]) -> None:
        super().__init__(prompt, default)


class OpenFileNameField(_InputField):
    def __init__(self, prompt: str, ext: str = "", default: Optional[str] = None) -> None:
        super().__init__(prompt, default)
        self.ext = ext


class SaveFileNameField(_InputField):
    def __init__(self, prompt: str, ext: str = "", default_name: str = "", default: Optional[str] = None) -> None:
        super().__init__(prompt, default)
        self.ext = ext
        self.default_name = default_name


def get_form_input(fields: List[Any], title: str) -> bool:
    """Fill ``fields`` from the next queued "form" answer (a dict keyed by prompt); unanswered fields keep
    their default (choices: index 0).  A missing or None answer cancels the form."""
    FORMS.append((title, list(fields)))
    answer = _answer("form", title)
    if answer is None:
        return False
    for item in fields:
        if not isinstance(item, _InputField):
            continue
        if item.prompt in answer:
            item.result = answer[item.prompt]
        elif isinstance(item, ChoiceField):
            item.result = item.default if item.default is not None else 0
        elif isinstance(item, TextLineField):
            item.result = item.default if item.default is not None else ""
        else:
            item.result = item.default
    unknown = set(answer) - {item.prompt for item in fields if isinstance(item, _InputField)}
    if unknown:
        raise AssertionError(f"form answer names unknown fields: {sorted(unknown)}")
    return True


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    # The real API returns the raw ``c_char_p`` value, i.e. bytes.
    value = _answer("text_line", prompt)
    return value.encode("utf-8") if isinstance(value, str) else value


def get_int_input(prompt: str, title: str) -> Optional[int]:
    return _answer("int", prompt)


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("choice", prompt)


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("open_filename", prompt)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("save_filename", prompt)


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("directory", prompt)


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    """Record the message; a YesNo question takes the next queued "message_box" answer (default Yes)."""
    MESSAGES.append((title, text, icon))
    if buttons == MessageBoxButtonSet.OKButtonSet:
        return MessageBoxButtonResult.OKButton
    queue = RESPONSES.get("message_box")
    return queue.pop(0) if queue else MessageBoxButtonResult.YesButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, contents))


# ---------------------------------------------------------------------------
# symbols, segments, sections
# ---------------------------------------------------------------------------


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, address: int, name: str, raw_name: Optional[str] = None,
                 binding: SymbolBinding = SymbolBinding.GlobalBinding, auto: bool = False) -> None:
        self._type = sym_type
        self._address = address
        self._name = name
        self._raw_name = raw_name if raw_name is not None else name
        self._binding = binding
        self._auto = auto

    @property
    def auto(self) -> bool:
        return self._auto

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._name

    @property
    def short_name(self) -> str:
        return self._name

    @property
    def full_name(self) -> str:
        return self._name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address


Symbol = CoreSymbol


class Segment:
    def __init__(self, start: int, length: int, readable: bool = True, writable: bool = False,
                 executable: bool = False) -> None:
        self._start = start
        self._length = length
        self._readable = readable
        self._writable = writable
        self._executable = executable

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def readable(self) -> bool:
        return self._readable

    @property
    def writable(self) -> bool:
        return self._writable

    @property
    def executable(self) -> bool:
        return self._executable

    def __contains__(self, address: int) -> bool:
        return self._start <= address < self.end


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._semantics = semantics

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def semantics(self) -> SectionSemantics:
        return self._semantics


# ---------------------------------------------------------------------------
# values, references, functions
# ---------------------------------------------------------------------------


@dataclass
class RegisterValue:
    value: int = 0
    offset: int = 0
    type: RegisterValueType = RegisterValueType.UndeterminedValue
    confidence: int = 255
    size: int = 0


@dataclass
class PossibleValueSet:
    type: RegisterValueType = RegisterValueType.UndeterminedValue
    values: Any = None
    value: int = 0


@dataclass(frozen=True)
class Variable:
    source_type: VariableSourceType
    storage: int
    name: str = ""


class _Type:
    def __init__(self, text: str, type_class: TypeClass, width: int = 0) -> None:
        self.text = text
        self.type_class = type_class
        self.width = width

    def __repr__(self) -> str:
        return f"<type: {self.text}>"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Type) and other.text == self.text

    def __hash__(self) -> int:
        return hash(self.text)


class Type:
    @staticmethod
    def char(alternate_name: str = "") -> _Type:
        return _Type("char", TypeClass.IntegerTypeClass, 1)

    @staticmethod
    def wide_char(width: int, alternate_name: str = "") -> _Type:
        return _Type(f"wchar{width * 8}", TypeClass.WideCharTypeClass, width)

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> _Type:
        return _Type(f"{'' if sign else 'u'}int{width * 8}_t", TypeClass.IntegerTypeClass, width)

    @staticmethod
    def pointer_of_width(width: int, type: Any) -> _Type:
        return _Type(f"{type.text}*", TypeClass.PointerTypeClass, width)

    @staticmethod
    def array(type: Any, count: int) -> _Type:
        return _Type(f"{type.text}[{count}]", TypeClass.ArrayTypeClass, type.width * count)


@dataclass
class DataVariable:
    address: int
    type: Any
    auto_discovered: bool = True


class MediumLevelILInstruction:
    """Minimal MLIL instruction: any attribute given as a keyword (operation, params, src, dest, constant, ...)."""

    def __init__(self, operation: MediumLevelILOperation, **attributes: Any) -> None:
        self.operation = operation
        self.instr_index = attributes.pop("instr_index", 0)
        self.size = attributes.pop("size", 0)
        self.il_basic_block = attributes.pop("il_basic_block", None)
        for key, value in attributes.items():
            setattr(self, key, value)


class MediumLevelILBasicBlock:
    def __init__(self, start: int, instructions: Sequence[MediumLevelILInstruction] = ()) -> None:
        self.start = start
        self.instructions = list(instructions)
        self.dominators: List["MediumLevelILBasicBlock"] = [self]
        for instruction in self.instructions:
            instruction.il_basic_block = self

    def __iter__(self) -> Iterator[MediumLevelILInstruction]:
        return iter(self.instructions)


class LowLevelILInstruction:
    def __init__(self, mlil: Any) -> None:
        self.mlil = mlil


@dataclass(frozen=True)
class DerivedStringLocation:
    location_type: DerivedStringLocationType
    address: int
    length: int


@dataclass(frozen=True)
class DerivedString:
    value: Any
    location: Optional[DerivedStringLocation]
    custom_type: Any


class CustomStringType:
    registered: List["CustomStringType"] = []

    def __init__(self, name: str, string_prefix: str = "", string_postfix: str = "") -> None:
        self.name = name
        self.string_prefix = string_prefix
        self.string_postfix = string_postfix

    @staticmethod
    def register(name: str, string_prefix: str = "", string_postfix: str = "") -> "CustomStringType":
        custom = CustomStringType(name, string_prefix, string_postfix)
        CustomStringType.registered.append(custom)
        return custom


class StringRecognizer:
    registered: List["StringRecognizer"] = []
    recognizer_name: Optional[str] = None

    def register(self) -> None:
        if self.__class__.recognizer_name is None:
            raise ValueError("Recognizer name is missing")
        StringRecognizer.registered.append(self)

    def is_valid_for_type(self, func: Any, type: Any) -> bool:
        return True

    def recognize_constant(self, instr: Any, type: Any, val: int) -> Any:
        return None

    def recognize_constant_pointer(self, instr: Any, type: Any, val: int) -> Any:
        return None


@dataclass
class ReferenceSource:
    function: Optional["Function"]
    arch: Any
    address: int


class FileMetadata:
    def __init__(self, filename: str = "sample.bin", session_id: int = 1) -> None:
        self.filename = filename
        self.original_filename = filename
        self._session_id = session_id

    @property
    def session_id(self) -> int:
        return self._session_id


ParameterSpec = Union[None, int, RegisterValue, Exception]


class Function:
    def __init__(self, view: "BinaryView", start: int, name: str, length: int = 16) -> None:
        self._view = view
        self._start = start
        self._name = name
        self._length = length
        self.comments: Dict[int, str] = {}
        self.highlights: Dict[int, HighlightStandardColor] = {}
        self.parameters: Dict[int, List[ParameterSpec]] = {}
        self.mlil_calls: Dict[int, Any] = {}
        self.parameter_vars: List[Variable] = []
        self.tags: Dict[int, List[Tuple[str, str]]] = {}
        self.is_thunk = False
        self.reanalyzed = 0

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def arch(self) -> Any:
        return self._view.arch

    @property
    def lowest_address(self) -> int:
        return self._start

    @property
    def highest_address(self) -> int:
        return self._start + self._length - 1

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def get_parameter_at(self, addr: int, func_type: Any, i: int, arch: Any = None) -> RegisterValue:
        specs = self.parameters.get(addr, [])
        spec = specs[i] if 0 <= i < len(specs) else None
        if isinstance(spec, Exception):
            raise spec
        if isinstance(spec, RegisterValue):
            return spec
        if isinstance(spec, int):
            return RegisterValue(spec, 0, RegisterValueType.ConstantPointerValue)
        return RegisterValue(0, 0, RegisterValueType.UndeterminedValue)

    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        if not isinstance(color, HighlightStandardColor):
            raise ValueError("Specified color is not one of HighlightStandardColor, highlight.HighlightColor")
        if color == HighlightStandardColor.NoHighlightColor:
            self.highlights.pop(addr, None)
        else:
            self.highlights[addr] = color

    def get_instr_highlight(self, addr: int, arch: Any = None) -> HighlightStandardColor:
        return self.highlights.get(addr, HighlightStandardColor.NoHighlightColor)

    def get_low_level_il_at(self, addr: int, arch: Any = None) -> Optional[LowLevelILInstruction]:
        if addr not in self.mlil_calls:
            return None
        call = self.mlil_calls[addr]
        if isinstance(call, Exception):
            raise call
        return LowLevelILInstruction(call)

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Any = None) -> None:
        self.tags.setdefault(addr if addr is not None else self._start, []).append((tag_type, data))

    def remove_user_address_tags_of_type(self, addr: int, tag_type: str, arch: Any = None) -> None:
        kept = [tag for tag in self.tags.get(addr, []) if tag[0] != tag_type]
        if kept:
            self.tags[addr] = kept
        else:
            self.tags.pop(addr, None)

    def reanalyze(self, update_type: Any = None) -> None:
        self.reanalyzed += 1


# ---------------------------------------------------------------------------
# binary view
# ---------------------------------------------------------------------------


def _metadata_value(value: Any) -> Any:
    """What BN's ``Metadata(value)`` keeps of ``value`` (``store_metadata`` always wraps the value in one).

    Like ``binaryninja.metadata.Metadata.__init__``, anything but int, bool,
    str, bytes, float, list, tuple and dict (``None`` included) raises
    ``ValueError``; integers are stored as unsigned 64-bit values, so negative
    numbers come back as large positive ones.
    """
    if isinstance(value, (bool, str, bytes, float)):
        return value
    if isinstance(value, int):
        return value & ((1 << 64) - 1)
    if isinstance(value, (list, tuple)):
        return [_metadata_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _metadata_value(item) for key, item in value.items()}
    raise ValueError(f"{type(value)} is not one of the types Metadata can hold: int, bool, str, bytes, float, "
                     "list, tuple, dict")


class BinaryView:
    """``bytearray``-backed view (the spec's FakeBinaryView).

    The bytes are mapped at ``start``; ``segments`` (default: one readable
    segment over all bytes) decide what ``read``/``write`` can reach.
    """

    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.bin",
                 address_size: int = 4, segments: Optional[List[Segment]] = None,
                 sections: Optional[List[Section]] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = FileMetadata(filename)
        self._address_size = address_size
        self._segments = list(segments) if segments is not None else ([Segment(start, len(data))] if data else [])
        self._sections = list(sections or [])
        self._functions: List[Function] = []
        self._symbols: List[CoreSymbol] = []
        self._callers: Dict[int, List[ReferenceSource]] = {}
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.transactions = 0
        self.reverted = 0
        self.writes: List[Tuple[int, bytes]] = []
        self.reports: List[Tuple[str, str, str]] = []
        self.read_failures: List[int] = []
        self.arch = None
        self.endianness = Endianness.LittleEndian
        self.view_type = "Fake"
        self.callees: Dict[int, List[int]] = {}
        self.data_refs: Dict[int, List[int]] = {}
        self.code_refs: Dict[int, List[ReferenceSource]] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.tag_types: Dict[str, str] = {}
        self.tags: Dict[int, List[Tuple[str, str]]] = {}

    # -- basic properties ---------------------------------------------------

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self._address_size

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Section]:
        return {section.name: section for section in self._sections}

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        for segment in self._segments:
            if addr in segment:
                return segment
        return None

    def is_valid_offset(self, addr: int) -> bool:
        return self.get_segment_at(addr) is not None and self._start <= addr < self.end

    # -- data ---------------------------------------------------------------

    def read(self, addr: int, length: int) -> bytes:
        if addr in self.read_failures:
            raise RuntimeError("simulated read failure")
        out = bytearray()
        position = addr
        while len(out) < length:
            segment = self.get_segment_at(position)
            if segment is None or not segment.readable or not self._start <= position < self.end:
                break
            out.append(self._data[position - self._start])
            position += 1
        return bytes(out)

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        written = 0
        for index, value in enumerate(bytes(data)):
            position = addr + index
            if self.get_segment_at(position) is None or not self._start <= position < self.end:
                break
            self._data[position - self._start] = value
            written += 1
        self.writes.append((addr, bytes(data[:written])))
        return written

    # -- functions, symbols, references --------------------------------------

    def add_function(self, start: int, name: str, length: int = 16) -> Function:
        func = Function(self, start, name, length)
        self._functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for func in self._functions:
            if func.start == addr:
                return func
        return None

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [func for func in self._functions if func.lowest_address <= addr <= func.highest_address]

    def add_call(self, caller: Function, address: int, callee: int, parameters: Sequence[ParameterSpec]) -> None:
        """Record a call at ``address`` in ``caller`` to ``callee`` with the given argument values."""
        self._callers.setdefault(callee, []).append(ReferenceSource(caller, None, address))
        caller.parameters[address] = list(parameters)
        self.callees.setdefault(address, []).append(callee)

    def get_callees(self, addr: int, func: Any = None, arch: Any = None) -> List[int]:
        return list(self.callees.get(addr, []))

    def get_data_refs_from(self, addr: int, length: Optional[int] = None) -> Iterator[int]:
        yield from list(self.data_refs.get(addr, []))

    def add_code_ref(self, target: int, ref: ReferenceSource) -> None:
        self.code_refs.setdefault(target, []).append(ref)

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> DataVariable:
        variable = DataVariable(addr, var_type, False)
        self.data_vars[addr] = variable
        return variable

    def undefine_user_data_var(self, addr: int) -> None:
        self.data_vars.pop(addr, None)

    def get_tag_type(self, name: str) -> Optional[str]:
        return name if name in self.tag_types else None

    def create_tag_type(self, name: str, icon: str) -> str:
        self.tag_types[name] = icon
        return name

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        if tag_type_name not in self.tag_types:
            raise ValueError(f"no tag type {tag_type_name!r}")
        self.tags.setdefault(addr, []).append((tag_type_name, data))

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        kept = [tag for tag in self.tags.get(addr, []) if tag[0] != tag_type]
        if kept:
            self.tags[addr] = kept
        else:
            self.tags.pop(addr, None)

    def add_reference(self, callee: int, ref: ReferenceSource) -> None:
        self._callers.setdefault(callee, []).append(ref)

    def get_callers(self, addr: int) -> Iterator[ReferenceSource]:
        yield from list(self._callers.get(addr, []))

    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        yield from list(self._callers.get(addr, [])) + list(self.code_refs.get(addr, []))

    def add_symbol(self, symbol: CoreSymbol) -> None:
        self._symbols.append(symbol)

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        self._symbols = [item for item in self._symbols if item.address != sym.address]
        self._symbols.append(sym)

    def undefine_user_symbol(self, sym: CoreSymbol) -> None:
        self._symbols = [item for item in self._symbols if item is not sym]

    def get_symbols_by_name(self, name: str, namespace: Any = None, ordered_filter: Any = None) -> List[CoreSymbol]:
        return [symbol for symbol in self._symbols if symbol.name == name]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        for symbol in self._symbols:
            if symbol.address == addr:
                return symbol
        return None

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[CoreSymbol]:
        return [symbol for symbol in self._symbols if symbol.type == sym_type]

    # -- comments, metadata, undo --------------------------------------------

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def store_metadata(self, key: str, md: Any, isAuto: bool = False) -> None:
        self.metadata[key] = _metadata_value(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Like BN: commit on success, revert everything the block changed when it raises."""
        self.transactions += 1
        snapshot = (
            bytes(self._data), dict(self.comments), copy.deepcopy(self.metadata),
            [(func, dict(func.comments), dict(func.highlights)) for func in self._functions],
        )
        try:
            yield
        except BaseException:
            data, comments, metadata, functions = snapshot
            self._data[:] = data
            self.comments = comments
            self.metadata = metadata
            for func, func_comments, highlights in functions:
                func.comments = func_comments
                func.highlights = highlights
            self.reverted += 1
            raise

    # -- reports --------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))


FakeBinaryView = BinaryView


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, logs, prompts)."""
    global UI_ENABLED, USER_DIRECTORY
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    FORMS.clear()
    MESSAGES.clear()
    REPORTS.clear()
    Settings._reset()
    PluginCommand._reset()
    StringRecognizer.registered = []
    CustomStringType.registered = []
    BackgroundTaskThread.started = []
    BackgroundTaskThread.auto_cancel_after = None
    UI_ENABLED = False
    USER_DIRECTORY = None
