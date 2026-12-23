"""String Decoder plugin registration: settings, commands and background tasks.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.  Prompts run on the calling thread; decoding
runs in a cancellable :class:`DecoderTask` (a ``BackgroundTaskThread``).
"""

from __future__ import annotations

import functools
import hashlib
import json
import math
import os
import pathlib
import re
import tempfile
import threading
import traceback
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import (
    BackgroundTaskThread,
    CheckboxField,
    ChoiceField,
    IntegerField,
    LabelField,
    MessageBoxButtonResult,
    MessageBoxButtonSet,
    MessageBoxIcon,
    PluginCommand,
    Settings,
    TextLineField,
)

from . import bn_adapter as adapter
from .core import profiles as _profiles
from .core.bruteforce import (
    DEFAULT_FAMILIES, FAMILIES, MAX_KEY_LENGTH, MAX_SAMPLES, SLOW_FAMILIES, Candidate, brute_force_many,
)
from .core.bruteforce import MAX_INPUT_BYTES as BRUTE_FORCE_MAX_INPUT
from .core.errors import DecoderError, ParseError
from .core.extract import DEFAULT_MAX_LENGTH, LAYOUTS, LENGTH_UNITS, MAX_LENGTH_DELTA, MAX_STRING_BYTES, TERMINATORS
from .core.pipeline import TransformPipeline, step_names, step_spec
from .core.profiles import (
    INDIRECTIONS, DecoderProfile, dumps_profiles, find_profile, loads_profiles, merge_profiles, remove_profile,
)
from .core.recipe import format_recipe, parse_recipe
from .core.report import (
    MAX_PREVIEW, ReportRow, candidates_report, escape_text, export_csv, export_json, md_escape, outcomes_report,
    outcomes_text, preview, profiles_report,
)
from .core.scoring import DEFAULT_THRESHOLD
from .core.table import TABLE_KINDS

__all__ = [
    "register",
    "Config",
    "read_config",
    "DecoderTask",
    "Selection",
    "COMMANDS",
    "SETTINGS",
    "GROUP",
    "LEGACY_GROUP",
    "cmd_decode_selection",
    "cmd_decode_selection_table",
    "cmd_decode_at",
    "cmd_decode_calls",
    "cmd_decode_called",
    "cmd_decode_table_calls",
    "cmd_brute_force",
    "cmd_brute_force_at",
    "cmd_brute_force_calls",
    "cmd_rerun_bindings",
    "cmd_show_results",
    "cmd_export_results",
    "cmd_save_output",
    "cmd_save_profile",
    "cmd_show_profiles",
    "cmd_delete_profile",
    "cmd_import_profiles",
    "cmd_export_profiles",
    "cmd_list_steps",
    "cmd_clear",
    "save_profiles",
    "load_profiles",
]

_REGISTERED = False
_PROFILE_LOCK = threading.Lock()
#: path -> (SHA-256 of the profiles file, the profiles parsed from it); guarded by _PROFILE_LOCK.
_PROFILE_CACHE: Dict[str, Tuple[bytes, Tuple[DecoderProfile, ...]]] = {}
_SESSION_INPUTS: Dict[str, Any] = {}
_RECOGNIZER: List[Any] = []

#: Settings group; every key is ``string_decoder.<name>``.
GROUP = "string_decoder"
#: The group of earlier releases (keys ``stringDecoder.<name>``); see :func:`_setting`.
LEGACY_GROUP = "stringDecoder"
TITLE = "String Decoder"
MENU = "String Decoder\\"
RECIPE_CHOICE = "Recipe below"
MAX_TOP = 100
MAX_LOGGED = 20
MAX_FOLLOW_UP = 3
PLUGIN_DEFAULT_FAMILIES = DEFAULT_FAMILIES + ("xor_chain", "xor_multi", "xor_rol", "rol_xor")
ANNOTATE_CHOICES = ("Plausible results only", "All successful results", "Preview only (write nothing)")
#: How the known plaintext text is turned into bytes (``hex:...`` is always raw bytes).
CRIB_ENCODINGS = ("UTF-8 / ASCII", "UTF-16LE (wide strings)")
UNIT_CHOICES = ("1 byte", "2 bytes (UTF-16 characters)", "4 bytes")
INDIRECT_CHOICES = ("the address of the string", "the address of a pointer to the string",
                    "the address of a {pointer, length} record")
TABLE_CHOICES = ("NUL-separated strings (plain separators)", "UTF-16 strings separated by plain NUL units",
                 "NUL-separated strings, separators encrypted too (byte-wise recipes)",
                 "UTF-16 strings, separators encrypted too (byte-wise recipes)", "Fixed-size records",
                 "Array of pointers", "Array of {pointer, length} records", "Array of {length, pointer} records",
                 "Array of {offset, length} records")
AGGREGATE_CHOICES = ("Mean score of all strings", "Lowest score of any string")

_NOT_PERSISTED = ["SettingsProjectScope", "SettingsResourceScope"]


def _key(name: str) -> str:
    """The settings key of ``name``: ``string_decoder.<name>``."""
    return f"{GROUP}.{name}"


def _setting(name: str, title: str, kind: str, default: Any, description: str, **extra: Any) -> Tuple[str, dict]:
    """``(key, schema properties)`` of one setting.

    The key of earlier releases (``stringDecoder.<name>``) is listed under
    ``aliases``, Binary Ninja's schema property for deprecated keys: a value
    saved under the old key is read as the value of the new one, so nobody
    loses a setting on upgrade.
    """
    props = {"title": title, "type": kind, "default": default, "description": description, "ignore": _NOT_PERSISTED,
             "aliases": [f"{LEGACY_GROUP}.{name}"]}
    props.update(extra)
    return _key(name), props


SETTINGS: Tuple[Tuple[str, dict], ...] = (
    _setting(
        "defaultRecipe", "Default recipe", "string", "",
        "Recipe pre-filled in the decode dialogs when this binary has no last-used recipe, for example "
        "'xor_single(0x55) | base64_decode'. Use 'List recipe steps' for the available steps.",
    ),
    _setting(
        "scoreThreshold", "Score threshold", "number", DEFAULT_THRESHOLD,
        "Decoded strings scoring above this value (0 to 1) count as plausible. Profiles carry their own threshold.",
        minValue=0, maxValue=1, precision=2,
    ),
    _setting(
        "stringLayout", "String layout", "string", "cstring",
        "How encoded strings are stored when only their address is known.",
        enum=list(LAYOUTS),
        enumDescriptions=[
            "Fixed number of bytes", "Bytes up to a NUL byte", "UTF-16 code units up to a NUL unit",
            "8-bit length prefix", "16-bit little-endian length prefix", "16-bit big-endian length prefix",
            "32-bit little-endian length prefix", "32-bit big-endian length prefix",
            "32-bit length stored before the string (Delphi AnsiString)",
            "32-bit UTF-16 character count stored before the string (Delphi UnicodeString)",
        ],
    ),
    _setting(
        "terminator", "Decoded terminator", "string", "auto",
        "Where decoded output is cut. 'auto' cuts UTF-16 text at the first NUL UTF-16 unit and other text at the "
        "first NUL byte.",
        enum=list(TERMINATORS),
        enumDescriptions=["UTF-16 text at a NUL unit, other text at a NUL byte", "Keep all decoded bytes",
                          "Cut at the first NUL byte", "Cut at the first NUL UTF-16 unit"],
    ),
    _setting(
        "maxLength", "Maximum string length", "number", DEFAULT_MAX_LENGTH,
        "Most bytes read for one encoded string (also the default length for the fixed layout and the cap for "
        "length arguments).",
        minValue=1, maxValue=MAX_STRING_BYTES,
    ),
    _setting(
        "addComments", "Add comments", "boolean", True,
        "Write the decoded text as a comment at the string and at the call site.",
    ),
    _setting(
        "commentLength", "Comment length", "number", MAX_PREVIEW,
        "Longest decoded text written into a comment (longer text ends with '...'; the full text is kept in the "
        "results, see Results > Export decoded strings).",
        minValue=16, maxValue=4096,
    ),
    _setting(
        "onlyPlausible", "Only annotate plausible results", "boolean", True,
        "Default of the 'Annotate' choice in the decode dialogs: skip results at or below the score threshold.",
    ),
    _setting(
        "skipTruncated", "Skip truncated strings", "boolean", False,
        "Do not annotate strings that had no terminator within the maximum length.",
    ),
    _setting(
        "highlightCallSites", "Highlight call sites", "boolean", False,
        "Highlight decoded call sites in green.",
    ),
    _setting(
        "addTags", "Add tags", "boolean", True,
        "Tag decoded strings and call sites with a 'Decoded string' tag (browse them in the Tags view).",
    ),
    _setting(
        "nameStrings", "Name decoded strings", "boolean", False,
        "Define a str_<text> symbol and a sized data variable at each decoded string (user names are kept).",
    ),
    _setting(
        "inlineStrings", "Show decoded strings in decompiled code", "boolean", True,
        "Show decoded text where decompiled code uses the encoded string's address (affected functions are "
        "reanalyzed after decoding). Turning it off also removes the string recognizer after a restart, which "
        "saves a little analysis time.",
    ),
    _setting(
        "patchBytes", "Patch decoded bytes", "boolean", False,
        "Overwrite encoded bytes with the decoded bytes: only the decoded string and its terminator (whole blocks "
        "for block ciphers). You are asked before anything is patched; Undo reverts it.",
    ),
    _setting(
        "followWrappers", "Follow wrapper functions", "boolean", True,
        "When a call passes its own caller's parameter to the decryptor, decode the calls of that wrapper instead.",
    ),
    _setting(
        "bruteForceFamilies", "Brute-force families", "array", list(PLUGIN_DEFAULT_FAMILIES),
        "Cipher families tried by the brute-force commands: " + ", ".join(FAMILIES) + ". "
        "xor_add, add_xor and xor_rolling try about 65,000 keys each and are slow.",
        sorted=False,
    ),
    _setting(
        "bruteForceTop", "Brute-force results", "number", 10,
        "Number of brute-force candidates shown.",
        minValue=1, maxValue=MAX_TOP,
    ),
    _setting(
        "bruteForceMaxKeyLength", "Brute-force maximum XOR key length", "number", 16,
        "Longest repeating key the xor_multi family tries.",
        minValue=2, maxValue=MAX_KEY_LENGTH,
    ),
)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Config:
    """A validated snapshot of the String Decoder settings."""

    default_recipe: str = ""
    threshold: float = DEFAULT_THRESHOLD
    layout: str = "cstring"
    terminator: str = "auto"
    max_length: int = DEFAULT_MAX_LENGTH
    add_comments: bool = True
    comment_length: int = MAX_PREVIEW
    only_plausible: bool = True
    skip_truncated: bool = False
    highlight: bool = False
    tags: bool = True
    name_strings: bool = False
    inline_strings: bool = True
    patch: bool = False
    follow_wrappers: bool = True
    families: Tuple[str, ...] = PLUGIN_DEFAULT_FAMILIES
    top: int = 10
    max_key_length: int = 16
    warnings: Tuple[str, ...] = ()

    def apply_options(self, annotate: Optional[int] = None) -> adapter.ApplyOptions:
        """Write options for one run; ``annotate`` is an index into :data:`ANNOTATE_CHOICES`."""
        if annotate is None:
            annotate = 0 if self.only_plausible else 1
        return adapter.ApplyOptions(comment=self.add_comments, only_plausible=annotate == 0,
                                    highlight=self.highlight, patch=self.patch, comment_length=self.comment_length,
                                    tags=self.tags, name_strings=self.name_strings,
                                    skip_truncated=self.skip_truncated, preview=annotate == 2,
                                    inline_strings=self.inline_strings)


def _bounded(value: Any, low: int, high: int, default: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return default
    return max(low, min(high, int(value)))


def read_config() -> Config:
    """Read and validate the settings; problems become warnings, never exceptions."""
    settings = Settings()
    warnings: List[str] = []

    def get(key: str, getter: str, default: Any) -> Any:
        try:
            if not settings.contains(key):
                return default
            return getattr(settings, getter)(key)
        except Exception as exc:  # pragma: no cover - defensive: settings backend failure
            warnings.append(f"could not read {key}: {exc}")
            return default

    threshold = get(_key("scoreThreshold"), "get_double", DEFAULT_THRESHOLD)
    if not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
        warnings.append(f"score threshold {threshold!r} ignored")
        threshold = DEFAULT_THRESHOLD
    layout = get(_key("stringLayout"), "get_string", "cstring")
    if layout not in LAYOUTS:
        warnings.append(f"unknown string layout {layout!r} ignored")
        layout = "cstring"
    terminator = get(_key("terminator"), "get_string", "auto")
    if terminator not in TERMINATORS:
        warnings.append(f"unknown terminator {terminator!r} ignored")
        terminator = "auto"
    families: List[str] = []
    for family in get(_key("bruteForceFamilies"), "get_string_list", list(PLUGIN_DEFAULT_FAMILIES)):
        if family in FAMILIES and family not in families:
            families.append(family)
        else:
            warnings.append(f"brute-force family {family!r} ignored")
    return Config(
        default_recipe=str(get(_key("defaultRecipe"), "get_string", "") or ""),
        threshold=float(threshold),
        layout=layout,
        terminator=terminator,
        max_length=_bounded(get(_key("maxLength"), "get_integer", DEFAULT_MAX_LENGTH), 1, MAX_STRING_BYTES,
                            DEFAULT_MAX_LENGTH),
        add_comments=bool(get(_key("addComments"), "get_bool", True)),
        comment_length=_bounded(get(_key("commentLength"), "get_integer", MAX_PREVIEW), 16, 4096, MAX_PREVIEW),
        only_plausible=bool(get(_key("onlyPlausible"), "get_bool", True)),
        skip_truncated=bool(get(_key("skipTruncated"), "get_bool", False)),
        highlight=bool(get(_key("highlightCallSites"), "get_bool", False)),
        tags=bool(get(_key("addTags"), "get_bool", True)),
        name_strings=bool(get(_key("nameStrings"), "get_bool", False)),
        inline_strings=bool(get(_key("inlineStrings"), "get_bool", True)),
        patch=bool(get(_key("patchBytes"), "get_bool", False)),
        follow_wrappers=bool(get(_key("followWrappers"), "get_bool", True)),
        families=tuple(families) or PLUGIN_DEFAULT_FAMILIES,
        top=_bounded(get(_key("bruteForceTop"), "get_integer", 10), 1, MAX_TOP, 10),
        max_key_length=_bounded(get(_key("bruteForceMaxKeyLength"), "get_integer", 16), 2, MAX_KEY_LENGTH, 16),
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# profiles on disk
# ---------------------------------------------------------------------------

#: Name prefix and suffix of the temporary file :func:`save_profiles` writes next to the profiles file.
_TEMPORARY_PREFIX = ".profiles-"
_TEMPORARY_SUFFIX = ".tmp"


def _remove_own_temporary_file(path: str, directory: str) -> None:
    """Delete the temporary file a failed :func:`save_profiles` call created: the plugin's only file deletion.

    Allowlist: :func:`save_profiles` passes the name ``tempfile.mkstemp``
    returned to it in the same call, and only a file directly in
    ``directory`` whose name has :data:`_TEMPORARY_PREFIX` and
    :data:`_TEMPORARY_SUFFIX` is removed.  Any other path is left alone (and
    logged).  A file that cannot be removed is left behind: the caller's own
    error matters more.
    """
    candidate = pathlib.Path(path)
    same_directory = (os.path.normcase(os.path.dirname(os.path.abspath(path)))
                      == os.path.normcase(os.path.abspath(directory)))
    if not (same_directory and candidate.name.startswith(_TEMPORARY_PREFIX)
            and candidate.name.endswith(_TEMPORARY_SUFFIX)):
        adapter.log("warn", f"not deleting {path}: it is not a temporary profiles file of this plugin")
        return
    try:
        candidate.unlink(missing_ok=True)
    except OSError:
        pass


def save_profiles(path: str, profiles: Iterable[DecoderProfile]) -> None:
    """Atomically write profiles to ``path`` (parent directories are created)."""
    text = dumps_profiles(profiles)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=_TEMPORARY_PREFIX, suffix=_TEMPORARY_SUFFIX, dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        _remove_own_temporary_file(temporary, directory)  # the file mkstemp created just above, nothing else
        raise


def load_profiles(path: str, *, missing_ok: bool = True) -> List[DecoderProfile]:
    """Read profiles from ``path``; a missing file gives ``[]`` unless ``missing_ok`` is False.

    At most :data:`~.core.profiles.MAX_FILE_BYTES` (plus one, to detect a
    larger file) are read; :func:`~.core.profiles.loads_profiles` parses them.
    """
    raw = _read_profiles_file(path, missing_ok=missing_ok)
    return [] if raw is None else loads_profiles(raw)


def _read_profiles_file(path: str, *, missing_ok: bool) -> Optional[bytes]:
    limit = _profiles.MAX_FILE_BYTES
    try:
        with open(path, "rb") as stream:
            raw = stream.read(limit + 1)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    if len(raw) > limit:
        raise ParseError(f"profiles file is larger than {limit} bytes")
    return raw


def _profiles_file() -> str:
    path = adapter.profiles_path()
    if path is None:
        raise ParseError("Binary Ninja reported no user directory, so profiles cannot be stored")
    return path


def load_user_profiles() -> List[DecoderProfile]:
    """The saved profiles (raises :class:`ParseError`/``OSError`` when the file is unusable)."""
    with _PROFILE_LOCK:
        path = _profiles_file()
        raw = _read_profiles_file(path, missing_ok=True)
        if raw is None:
            return []
        # every decode dialog reads the profiles on the UI thread: re-parse (and re-validate) only changed content
        digest = hashlib.sha256(raw).digest()
        cached = _PROFILE_CACHE.get(path)
        if cached is not None and cached[0] == digest:
            return list(cached[1])
        profiles = loads_profiles(raw)
        _PROFILE_CACHE.clear()
        _PROFILE_CACHE[path] = (digest, tuple(profiles))
        return profiles


def _update_profiles(change: Callable[[List[DecoderProfile]], List[DecoderProfile]]) -> List[DecoderProfile]:
    """Load, change and save the profiles atomically with respect to other commands."""
    with _PROFILE_LOCK:
        path = _profiles_file()
        updated = change(load_profiles(path))
        save_profiles(path, updated)
        return updated


def _profiles_for_selection() -> Tuple[List[DecoderProfile], Optional[str]]:
    """The saved profiles and, when they cannot be read, why (shown in the dialog)."""
    try:
        return load_user_profiles(), None
    except (DecoderError, OSError) as exc:
        adapter.log("warn", f"saved profiles unavailable: {exc}")
        return [], str(exc)


# ---------------------------------------------------------------------------
# background tasks and UI helpers
# ---------------------------------------------------------------------------

class DecoderTask(BackgroundTaskThread):
    """Cancellable background task that reports failures instead of raising them.

    Work functions poll ``task.cancelled`` (through the ``should_cancel``
    callbacks of the adapter and the brute force) and return early.
    """

    def __init__(self, title: str, work: Callable[["DecoderTask"], Any]) -> None:
        super().__init__(f"{TITLE}: {title}", True)
        self.title = title
        self._work = work
        self.error: Optional[str] = None
        self.outcome: Any = None

    def report(self, message: str) -> None:
        self.progress = f"{TITLE}: {message}"

    def run(self) -> None:
        try:
            self.outcome = self._work(self)
        except Exception as exc:
            self.error = traceback.format_exc()
            adapter.log("error", f"{self.title} failed:\n{self.error}")
            _message(f"{self.title.capitalize()} failed: {exc}. Details are in the log.", MessageBoxIcon.ErrorIcon,
                     log=False)


def _start(title: str, work: Callable[[DecoderTask], Any]) -> DecoderTask:
    task = DecoderTask(title, work)
    task.start()
    return task


def _ui() -> bool:
    try:
        return bool(binaryninja.core_ui_enabled())
    except Exception:  # pragma: no cover - defensive
        return False


def _show(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    if _ui():
        bv.show_markdown_report(title, markdown, plaintext)
    else:
        adapter.log("info", f"{title}\n{plaintext}")


def _message(text: str, icon: Any = MessageBoxIcon.InformationIcon, *, log: bool = True) -> None:
    if log:
        adapter.log("error" if icon == MessageBoxIcon.ErrorIcon else "info", text)
    if _ui():
        binaryninja.show_message_box(TITLE, text, MessageBoxButtonSet.OKButtonSet, icon)


def _error(text: str) -> None:
    _message(text, MessageBoxIcon.ErrorIcon)


def _confirm(text: str) -> bool:
    """Ask a yes/no question; without the UI there is nobody to ask and the answer is yes."""
    if not _ui():
        adapter.log("info", f"{text} (no UI: proceeding)")
        return True
    answer = binaryninja.show_message_box(TITLE, text, MessageBoxButtonSet.YesNoButtonSet,
                                          MessageBoxIcon.QuestionIcon)
    return answer == MessageBoxButtonResult.YesButton


def _safe(action: Callable[..., Any], label: Optional[str] = None) -> Callable[..., Any]:
    shown = label or action.__name__

    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{shown} failed:\n{traceback.format_exc()}")
            _message(f"{shown} failed: {exc}. Details are in the log.", MessageBoxIcon.ErrorIcon, log=False)
            return None

    return wrapper


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _index(value: Any, size: int, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < size else default


def _warn_config(config: Config) -> None:
    for warning in config.warnings:
        adapter.log("warn", warning)


def _inputs(bv: Any) -> Dict[str, Any]:
    """Last-used dialog inputs: this binary's first, then this session's."""
    merged = dict(_SESSION_INPUTS)
    merged.update(adapter.load_inputs(bv))
    return merged


def _remember(bv: Any, **values: Any) -> None:
    _SESSION_INPUTS.update(values)
    adapter.store_inputs(bv, values)


class _Form:
    """Fields addressed by key; ``ask`` shows them as one Binary Ninja form."""

    def __init__(self) -> None:
        self.fields: List[Any] = []
        self._keys: Dict[str, Any] = {}

    def add(self, key: str, item: Any) -> Any:
        self.fields.append(item)
        self._keys[key] = item
        return item

    def label(self, text: str) -> None:
        self.fields.append(LabelField(text))

    def has(self, key: str) -> bool:
        return key in self._keys

    def get(self, key: str) -> Any:
        return self._keys[key].result

    def ask(self, title: str) -> bool:
        return bool(binaryninja.get_form_input(self.fields, f"{TITLE}: {title}"))


# ---------------------------------------------------------------------------
# decoder selection dialogs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Selection:
    """The decoder the user picked: a pipeline, its threshold and a label for reports.

    ``threshold`` is None only for reports of results decoded with different
    thresholds ("Re-run bound decoders").
    """

    pipeline: TransformPipeline
    threshold: Optional[float]
    label: str
    profile: Optional[DecoderProfile] = None


def _decoder_fields(form: _Form, bv: Any, config: Config, profiles: Sequence[DecoderProfile],
                    problem: Optional[str]) -> None:
    if problem:
        form.label(f"Saved profiles could not be read: {problem}")
    remembered = _inputs(bv)
    choices = [RECIPE_CHOICE] + [profile.name for profile in profiles]
    default = 0
    found = find_profile(profiles, remembered.get("profile", ""))
    if found is not None:
        default = profiles.index(found) + 1
    form.add("decoder", ChoiceField("Decoder", choices, default))
    recipe = remembered.get("recipe") if isinstance(remembered.get("recipe"), str) else config.default_recipe
    form.add("recipe", TextLineField("Recipe (ignored when a profile is chosen)", recipe or config.default_recipe))


def resolve_selection(choice: Any, recipe_text: Any, profiles: Sequence[DecoderProfile], config: Config) -> Selection:
    """Turn the dialog answers into a :class:`Selection` (raises :class:`ParseError`)."""
    index = _index(choice, len(profiles) + 1)
    if index > 0:
        profile = profiles[index - 1]
        return Selection(profile.pipeline(), profile.scoring_threshold, f"profile {profile.name}: {profile.recipe}",
                         profile)
    text = _text(recipe_text).strip()
    if not text:
        raise ParseError("enter a recipe or choose a saved profile")
    pipeline = parse_recipe(text)
    if not pipeline:
        raise ParseError("the recipe has no steps")
    return Selection(pipeline, config.threshold, format_recipe(pipeline))


def _selection(form: _Form, profiles: Sequence[DecoderProfile], config: Config) -> Selection:
    return resolve_selection(form.get("decoder"), form.get("recipe"), profiles, config)


def _layout_fields(form: _Form, bv: Any, config: Config, length_label: str = "Fixed length / max length") -> None:
    remembered = _inputs(bv)
    layout = remembered.get("layout") if remembered.get("layout") in LAYOUTS else config.layout
    form.add("layout", ChoiceField("String layout", list(LAYOUTS), LAYOUTS.index(layout)))
    form.add("length", IntegerField(length_label, config.max_length))
    unit = remembered.get("unit") if remembered.get("unit") in LENGTH_UNITS else 1
    form.add("unit", ChoiceField("Length unit (length prefixes and arguments)", list(UNIT_CHOICES),
                                 LENGTH_UNITS.index(unit)))
    form.add("delta", IntegerField("Length adjustment (added to the length)", 0))


def _terminator_field(form: _Form, bv: Any, config: Config) -> None:
    remembered = _inputs(bv).get("terminator")
    terminator = remembered if remembered in TERMINATORS else config.terminator
    form.add("terminator", ChoiceField("Decoded terminator", list(TERMINATORS), TERMINATORS.index(terminator)))


def _annotate_field(form: _Form, config: Config) -> None:
    form.add("annotate", ChoiceField("Annotate", list(ANNOTATE_CHOICES), 0 if config.only_plausible else 1))


def _int_answer(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ParseError(f"{name} must be between {low} and {high}")
    return value


def _source_from(form: _Form, config: Config, profile: Optional[DecoderProfile] = None) -> adapter.StringSource:
    layout = LAYOUTS[_index(form.get("layout"), len(LAYOUTS), LAYOUTS.index(config.layout))]
    length = _int_answer(form.get("length"), "the length", 1, MAX_STRING_BYTES)
    unit = LENGTH_UNITS[_index(form.get("unit"), len(LENGTH_UNITS))] if form.has("unit") else 1
    delta = _int_answer(form.get("delta"), "the length adjustment", -MAX_LENGTH_DELTA, MAX_LENGTH_DELTA) \
        if form.has("delta") else 0
    if profile is not None:
        layout = profile.layout or layout
        length = profile.max_length or length
        unit = profile.length_unit or unit
        delta = profile.length_delta if profile.length_delta is not None else delta
    if layout == "fixed":
        return adapter.StringSource("fixed", length, max(length, config.max_length), unit, delta)
    return adapter.StringSource(layout, None, length, unit, delta)


def _profile_length(source: adapter.StringSource) -> int:
    """The profile ``max_length`` that gives ``source`` back through :func:`_source_from`.

    For the fixed layout that is the fixed length the user entered, not the
    read limit (which is at least the maxLength setting).
    """
    return source.length if source.layout == "fixed" and source.length else source.max_length


def _terminator_from(form: _Form, profile: Optional[DecoderProfile] = None) -> str:
    if profile is not None and profile.terminator:
        return profile.terminator
    return TERMINATORS[_index(form.get("terminator"), len(TERMINATORS))]


def _annotate_from(form: _Form) -> int:
    return _index(form.get("annotate"), len(ANNOTATE_CHOICES))


# ---------------------------------------------------------------------------
# finishing a decode run
# ---------------------------------------------------------------------------

def _confirm_patch(results: Sequence[adapter.Decoded], options: adapter.ApplyOptions) -> adapter.ApplyOptions:
    if not options.patch or options.preview:
        return options
    count = sum(1 for item in results if item.outcome.ok and item.data_address is not None
                and (item.outcome.plausible or not options.only_plausible))
    if count and not _confirm(f"Overwrite the encoded bytes of {count} decoded string(s) in the binary with the "
                              "decoded bytes? Undo reverts it."):
        adapter.log("info", "patching declined; writing comments only")
        return replace(options, patch=False)
    return options


def _summary(applied: adapter.ApplyResult, options: adapter.ApplyOptions, threshold: Optional[float]) -> List[str]:
    """Summary lines of a run; ``threshold`` is None when the results were decoded with different thresholds."""
    if options.preview:
        return ["Preview only: nothing was written to the binary."]
    lines = [f"{applied.string_comments} string comment(s), {applied.call_comments} call-site comment(s), "
             f"{applied.tags} tag(s), {applied.highlights} highlight(s), {applied.symbols} name(s), "
             f"{applied.patched} patch(es) written."]
    if applied.below_threshold:
        scoring = (f"scoring {threshold:.2f} or less" if threshold is not None
                   else "at or below their decryptor's threshold")
        lines.append(f"{applied.below_threshold} result(s) {scoring} were not annotated "
                     "(Annotate: plausible results only). Choose 'All successful results' to write them.")
    if applied.errors:
        lines.append(f"{applied.errors} result(s) failed to decode and were not annotated.")
    if applied.truncated:
        lines.append(f"{applied.truncated} truncated string(s) were not annotated (setting: Skip truncated strings).")
    if applied.cancelled:
        lines.append(f"Cancelled: {applied.cancelled} result(s) were not annotated.")
    if applied.patched_ranges:
        lines.append("Patched: " + ", ".join(f"0x{start:x}-0x{end:x}" for start, end in applied.patched_ranges[:10])
                     + (" ..." if len(applied.patched_ranges) > 10 else "") + " (Undo reverts it).")
    return lines


def _rows(results: Sequence[adapter.Decoded], statuses: Sequence[str]) -> List[ReportRow]:
    rows = []
    for index, item in enumerate(results):
        function = item.function
        rows.append(ReportRow(item.call_site, adapter._name(function) if function is not None else "",
                              getattr(function, "start", None) if function is not None else None,
                              statuses[index] if index < len(statuses) else ""))
    return rows


def _finish(bv: Any, task: DecoderTask, title: str, results: List[adapter.Decoded], selection: Selection,
            config: Config, annotate: Optional[int] = None, notes: Sequence[str] = (),
            full_output: bool = False) -> List[adapter.Decoded]:
    task.report("annotating results")
    options = _confirm_patch(results, config.apply_options(annotate))
    # a run cancelled while decoding still annotates what it decoded; a cancel from here on stops annotating
    applied = adapter.apply_results(bv, results, options, None if task.cancelled else (lambda: task.cancelled))
    if applied.cancelled:
        adapter.log("warn", f"{title}: cancelled, {applied.cancelled} of {len(results)} result(s) not annotated")
    # problems of the whole run are reported in full; only the per-address problems are capped
    run_problems = list(applied.notes)
    failures = [failure for failure in applied.failures if failure not in run_problems]
    for failure in run_problems + failures[:MAX_LOGGED]:
        adapter.log("warn", failure)
    if len(failures) > MAX_LOGGED:
        adapter.log("warn", f"{len(failures) - MAX_LOGGED} more annotation problem(s) not shown")
    outcomes = [item.outcome for item in results]
    decoded = sum(1 for outcome in outcomes if outcome.ok)
    plausible = sum(1 for outcome in outcomes if outcome.plausible)
    adapter.log("info", f"{title}: {len(outcomes)} result(s): {decoded} decoded, {len(outcomes) - decoded} failed, "
                        f"{plausible} plausible; {applied.string_comments} string comment(s), "
                        f"{applied.call_comments} call-site comment(s), {applied.tags} tag(s), "
                        f"{applied.highlights} highlight(s), {applied.patched} patch(es)")
    for outcome in [outcome for outcome in outcomes if outcome.ok][:MAX_LOGGED]:
        adapter.log("debug", f"0x{outcome.address or 0:x}: {preview(outcome)}")
    report_notes = list(notes) + run_problems + [f"Problem at {failure}" for failure in failures[:MAX_LOGGED]]
    if len(failures) > MAX_LOGGED:
        report_notes.append(f"{len(failures) - MAX_LOGGED} more problem(s) are in the log.")
    if not outcomes:
        report_notes.append("Nothing was found to decode.")
    markdown = outcomes_report(f"{TITLE}: {title}", outcomes, selection.label, selection.threshold,
                               rows=_rows(results, applied.statuses), notes=report_notes,
                               summary=_summary(applied, options, selection.threshold), full_output=full_output)
    _show(bv, f"{TITLE}: {title}", markdown, outcomes_text(outcomes))
    return results


# ---------------------------------------------------------------------------
# decode commands
# ---------------------------------------------------------------------------

def _decoder_dialog(bv: Any, config: Config, title: str, extra: Callable[[_Form], None]) -> Optional[Tuple[
        _Form, List[DecoderProfile]]]:
    profiles, problem = _profiles_for_selection()
    form = _Form()
    _decoder_fields(form, bv, config, profiles, problem)
    extra(form)
    if not form.ask(title):
        return None
    return form, profiles


def _remember_decoder(bv: Any, form: _Form, selection: Selection) -> None:
    values: Dict[str, Any] = {"recipe": _text(form.get("recipe")).strip(),
                              "profile": selection.profile.name if selection.profile is not None else ""}
    if form.has("terminator"):
        values["terminator"] = TERMINATORS[_index(form.get("terminator"), len(TERMINATORS))]
    if form.has("layout"):
        values["layout"] = LAYOUTS[_index(form.get("layout"), len(LAYOUTS))]
    if form.has("unit"):
        values["unit"] = LENGTH_UNITS[_index(form.get("unit"), len(LENGTH_UNITS))]
    _remember(bv, **values)


def cmd_decode_selection(bv: Any, start: int, length: int) -> Optional[DecoderTask]:
    """Decode the selected bytes with a recipe or a saved profile."""
    config = read_config()
    _warn_config(config)

    def extra(form: _Form) -> None:
        _terminator_field(form, bv, config)
        _annotate_field(form, config)

    asked = _decoder_dialog(bv, config, f"decode {length} selected byte(s) at 0x{start:x}", extra)
    if asked is None:
        return None
    form, profiles = asked
    try:
        selection = _selection(form, profiles, config)
    except DecoderError as exc:
        _error(f"Invalid decoder: {exc}")
        return None
    terminator = _terminator_from(form, selection.profile)
    annotate = _annotate_from(form)
    _remember_decoder(bv, form, selection)

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        task.report(f"decoding {length} byte(s) at 0x{start:x}")
        result = adapter.decode_range(bv, start, length, selection.pipeline, threshold=selection.threshold,
                                      terminator=terminator, should_cancel=lambda: task.cancelled)
        result = replace(result, recipe=selection.label)
        return _finish(bv, task, "decoded selection", [result], selection, config, annotate, full_output=True)

    return _start("decode selection", work)


def cmd_decode_selection_table(bv: Any, start: int, length: int) -> Optional[DecoderTask]:
    """Decode every string of a selected table: separated strings, fixed records or a pointer array."""
    config = read_config()
    _warn_config(config)

    def extra(form: _Form) -> None:
        form.add("kind", ChoiceField("Table layout", list(TABLE_CHOICES), 0))
        form.add("stride", IntegerField("Record size (fixed-size records)", 16))
        form.add("length_size", ChoiceField("Length field size ({pointer, length} records)", ["4", "8", "2", "1"], 0))
        _layout_fields(form, bv, config, "Max length (strings a pointer array points to)")
        _terminator_field(form, bv, config)
        _annotate_field(form, config)

    asked = _decoder_dialog(bv, config, f"decode the table of {length} byte(s) at 0x{start:x}", extra)
    if asked is None:
        return None
    form, profiles = asked
    try:
        selection = _selection(form, profiles, config)
        kind = TABLE_KINDS[_index(form.get("kind"), len(TABLE_KINDS))]
        stride = _int_answer(form.get("stride"), "the record size", 1, 1 << 20)
        length_size = (4, 8, 2, 1)[_index(form.get("length_size"), 4)]
        source = _source_from(form, config, selection.profile)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None
    terminator = _terminator_from(form, selection.profile)
    annotate = _annotate_from(form)
    _remember_decoder(bv, form, selection)

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        task.report(f"decoding the table at 0x{start:x}")

        def report(done: int, total: int) -> None:
            task.report(f"decoding the table at 0x{start:x} ({done}/{total})")

        budget = adapter._OutputBudget()
        results = adapter.decode_selection_table(bv, start, length, selection.pipeline, kind, stride=stride,
                                                 length_size=length_size, source=source,
                                                 threshold=selection.threshold, terminator=terminator,
                                                 progress=report, should_cancel=lambda: task.cancelled, budget=budget)
        results = [replace(item, recipe=selection.label) for item in results]
        notes = _budget_notes(budget)
        if length > adapter.MAX_TABLE_BLOB:
            notes.append(f"Only the first {adapter.MAX_TABLE_BLOB} of {length} selected bytes were decoded.")
        if task.cancelled:
            notes.append(f"Cancelled after {len(results)} entries; results are partial.")
            adapter.log("info", "decoding the table cancelled; annotating the results so far")
        return _finish(bv, task, f"table at 0x{start:x}", results, selection, config, annotate, notes)

    return _start("decode table", work)


def cmd_decode_at(bv: Any, address: int) -> Optional[DecoderTask]:
    """Decode the encoded string stored at an address (or referenced by the instruction there)."""
    config = read_config()
    _warn_config(config)
    target = adapter.referenced_address(bv, address)
    places = [address] if target is None or target == address else [target, address]

    def extra(form: _Form) -> None:
        if len(places) > 1:
            form.add("place", ChoiceField("Decode the string at", [
                f"0x{target:x} (referenced here)", f"0x{address:x} (this address: code or a pointer)"], 0))
        _layout_fields(form, bv, config)
        _terminator_field(form, bv, config)
        _annotate_field(form, config)

    asked = _decoder_dialog(bv, config, f"decode the string at 0x{places[0]:x}", extra)
    if asked is None:
        return None
    form, profiles = asked
    try:
        selection = _selection(form, profiles, config)
        source = _source_from(form, config, selection.profile)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None
    where = places[_index(form.get("place"), len(places))] if form.has("place") else address
    terminator = _terminator_from(form, selection.profile)
    annotate = _annotate_from(form)
    _remember_decoder(bv, form, selection)
    notes = []
    if bv.get_functions_containing(where):
        notes.append(instruction_note(where, "decoded"))

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        task.report(f"decoding the string at 0x{where:x}")
        result = adapter.decode_at(bv, where, selection.pipeline, source, threshold=selection.threshold,
                                   terminator=terminator, should_cancel=lambda: task.cancelled)
        result = replace(result, recipe=selection.label)
        return _finish(bv, task, f"decoded string at 0x{where:x}", [result], selection, config, annotate, notes,
                       full_output=True)

    return _start("decode string", work)


def _call_options(form: _Form, config: Config, profile: Optional[DecoderProfile]) -> adapter.CallOptions:
    pointer_index = _int_answer(form.get("pointer"), "the pointer argument", 0, 31)
    length_index = _int_answer(form.get("length_arg"), "the length argument", -1, 31)
    if profile is not None:
        pointer_index = profile.pointer_index if profile.pointer_index is not None else pointer_index
        length_index = profile.length_index if profile.length_index is not None else length_index
    if length_index == pointer_index:
        raise ParseError("the pointer and length arguments must differ")
    unit = LENGTH_UNITS[_index(form.get("unit"), len(LENGTH_UNITS))]
    delta = _int_answer(form.get("delta"), "the length adjustment", -MAX_LENGTH_DELTA, MAX_LENGTH_DELTA)
    indirect = INDIRECTIONS[_index(form.get("indirect"), len(INDIRECTIONS))]
    if profile is not None:
        unit = profile.length_unit or unit
        delta = profile.length_delta if profile.length_delta is not None else delta
        indirect = profile.indirect or indirect
    follow = bool(form.get("wrappers")) if form.has("wrappers") else config.follow_wrappers
    return adapter.CallOptions(pointer_index, None if length_index < 0 else length_index, unit, delta, indirect,
                               True, follow)


def _call_fields(form: _Form, bv: Any, config: Config) -> None:
    remembered = _inputs(bv)
    pointer = remembered.get("pointer") if isinstance(remembered.get("pointer"), int) else 0
    length_arg = remembered.get("length_arg") if isinstance(remembered.get("length_arg"), int) else -1
    form.add("pointer", IntegerField("Pointer argument (0 = first)", pointer))
    form.add("length_arg", IntegerField("Length argument (-1 = none, use the layout)", length_arg))
    form.add("indirect", ChoiceField("The pointer argument is", list(INDIRECT_CHOICES), 0))
    _layout_fields(form, bv, config, "Fixed length / max length (also caps the length argument)")
    form.add("wrappers", CheckboxField("Follow wrapper functions that pass their parameter on", config.follow_wrappers))


def _call_count(bv: Any, func: Any) -> str:
    """The number of calls of ``func`` for a dialog title ("at least N" past a small limit).

    The dialog opens on the UI thread, so only a bounded number of callers is
    read (:data:`adapter.MAX_COUNTED_CALL_SITES`); the full walk of every
    caller, thunk and wrapper runs in the background task.
    """
    try:
        count, more = adapter.count_call_sites(bv, func, adapter.MAX_COUNTED_CALL_SITES)
    except Exception:  # pragma: no cover - defensive: analysis backend failure
        return "0"
    return f"at least {count}" if more else str(count)


def _binding(selection: Selection, options: adapter.CallOptions, source: adapter.StringSource, terminator: str,
             table: Optional[adapter.TableSpec] = None) -> Dict[str, Any]:
    stored: Dict[str, Any] = {
        "label": selection.label, "pipeline": selection.pipeline.config, "threshold": selection.threshold,
        "terminator": terminator,
        "options": {"pointer_index": options.pointer_index, "length_index": options.length_index,
                    "length_unit": options.length_unit, "length_delta": options.length_delta,
                    "indirect": options.indirect, "follow_wrappers": options.follow_wrappers},
        "source": {"layout": source.layout, "length": source.length, "max_length": source.max_length,
                   "unit": source.unit, "delta": source.delta},
    }
    if table is not None:
        stored["table"] = {"base": table.base, "kind": table.kind, "stride": table.stride,
                           "length_size": table.length_size, "blob": table.blob}
    return stored


def cmd_decode_calls(bv: Any, func: Any) -> Optional[DecoderTask]:
    """Decode the string argument of every call to ``func`` (a string decryptor)."""
    config = read_config()
    _warn_config(config)
    count = _call_count(bv, func)

    def extra(form: _Form) -> None:
        _call_fields(form, bv, config)
        _terminator_field(form, bv, config)
        _annotate_field(form, config)

    asked = _decoder_dialog(bv, config, f"decode {count} call(s) of {adapter._name(func)}", extra)
    if asked is None:
        return None
    form, profiles = asked
    try:
        selection = _selection(form, profiles, config)
        options = _call_options(form, config, selection.profile)
        source = _source_from(form, config, selection.profile)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None
    terminator = _terminator_from(form, selection.profile)
    annotate = _annotate_from(form)
    _remember_decoder(bv, form, selection)
    _remember(bv, pointer=options.pointer_index,
              length_arg=-1 if options.length_index is None else options.length_index)
    return _run_calls(bv, func, selection, options, source, terminator, config, annotate)


def _run_calls(bv: Any, func: Any, selection: Selection, options: adapter.CallOptions, source: adapter.StringSource,
               terminator: str, config: Config, annotate: Optional[int]) -> DecoderTask:
    name = adapter._name(func)

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        progress: List[Tuple[int, int]] = []

        def report(done: int, total: int) -> None:
            progress.append((done, total))
            task.report(f"decoding call sites ({done}/{total})")

        budget = adapter._OutputBudget()
        results, cancelled = adapter.decode_call_sites(
            bv, func, selection.pipeline, options=options, source=source, threshold=selection.threshold,
            terminator=terminator, progress=report, should_cancel=lambda: task.cancelled, recipe=selection.label,
            budget=budget)
        notes = _budget_notes(budget)
        if cancelled:
            total = progress[-1][1] if progress else len(results)
            notes.append(f"Cancelled after {len(results)} of {total} call sites; results are partial.")
            adapter.log("info", "decoding call sites cancelled; annotating the results so far")
        elif not results:
            notes.append(f"No calls of {name} were found. Run this command from inside the decryptor, or use "
                         "'Decode all calls to the called function' on a call instruction.")
            adapter.log("warn", f"no calls of {name} found")
        if results and not cancelled:
            adapter.store_binding(bv, func.start, _binding(selection, options, source, terminator))
        return _finish(bv, task, f"calls of {name}", results, selection, config, annotate, notes)

    return _start(f"decode calls of {name}", work)


def cmd_decode_called(bv: Any, address: int) -> Optional[DecoderTask]:
    """With the cursor on a call of a decryptor, decode the strings passed to every call of that decryptor."""
    func = adapter.called_function(bv, address)
    if func is None:
        _error(f"There is no direct call of a function at 0x{address:x}. Put the cursor on a call of the "
               "decryptor, or use 'Decode all calls to this function' inside the decryptor.")
        return None
    return cmd_decode_calls(bv, func)


def _parse_address(text: Any, what: str) -> int:
    value = _text(text).strip()
    try:
        number = int(value, 0)
    except ValueError:
        raise ParseError(f"{what} {value!r} is not a number (write 0x401000 or 4198400)") from None
    if not 0 <= number < 1 << 64:
        raise ParseError(f"{what} must be a 64-bit address")
    return number


def cmd_decode_table_calls(bv: Any, func: Any) -> Optional[DecoderTask]:
    """Decode index-based decryptor calls such as ``get_string(17)`` with a string table."""
    config = read_config()
    _warn_config(config)
    count = _call_count(bv, func)

    def extra(form: _Form) -> None:
        form.add("index", IntegerField("Index argument (0 = first)", 0))
        form.add("base", TextLineField("Table address", ""))
        form.add("kind", ChoiceField("Table layout", list(TABLE_CHOICES), TABLE_KINDS.index("pointers")))
        form.add("stride", IntegerField("Record size (fixed-size records)", 16))
        form.add("length_size", ChoiceField("Length field size ({pointer, length} records)", ["4", "8", "2", "1"], 0))
        form.add("blob", TextLineField("Blob address for {offset, length} records (empty = table address)", ""))
        _layout_fields(form, bv, config, "Max length (strings a pointer array points to)")
        _terminator_field(form, bv, config)
        _annotate_field(form, config)

    asked = _decoder_dialog(bv, config, f"decode {count} table lookup(s) of {adapter._name(func)}", extra)
    if asked is None:
        return None
    form, profiles = asked
    try:
        selection = _selection(form, profiles, config)
        index = _int_answer(form.get("index"), "the index argument", 0, 31)
        table = adapter.TableSpec(
            _parse_address(form.get("base"), "the table address"), TABLE_KINDS[_index(form.get("kind"), len(TABLE_KINDS))],
            _int_answer(form.get("stride"), "the record size", 1, 1 << 20), (4, 8, 2, 1)[_index(form.get("length_size"), 4)],
            _parse_address(form.get("blob"), "the blob address") if _text(form.get("blob")).strip() else None)
        source = _source_from(form, config, selection.profile)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None
    terminator = _terminator_from(form, selection.profile)
    annotate = _annotate_from(form)
    _remember_decoder(bv, form, selection)
    name = adapter._name(func)

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        progress: List[Tuple[int, int]] = []

        def report(done: int, total: int) -> None:
            progress.append((done, total))
            task.report(f"decoding table lookups ({done}/{total})")

        budget = adapter._OutputBudget()
        results, cancelled = adapter.decode_table_calls(
            bv, func, selection.pipeline, table, index_index=index, source=source, threshold=selection.threshold,
            terminator=terminator, progress=report, should_cancel=lambda: task.cancelled, recipe=selection.label,
            budget=budget)
        total = progress[-1][1] if progress else len(results)
        notes = _budget_notes(budget)
        if cancelled:
            notes.append(f"Cancelled after {len(results)} of {total} call sites; results are partial.")
        if not results and not cancelled:
            notes.append(f"No calls of {name} were found.")
        if results and not cancelled:
            adapter.store_binding(bv, func.start, _binding(selection, adapter.CallOptions(index), source, terminator,
                                                           table))
        return _finish(bv, task, f"table lookups of {name}", results, selection, config, annotate, notes)

    return _start(f"decode table lookups of {name}", work)


def _budget_notes(budget: adapter._OutputBudget) -> List[str]:
    """The report notes of the limits a run reached: call sites left out, decoded output (none otherwise)."""
    note = budget.note()
    return list(budget.limit_notes) + ([note] if note else [])


def _binding_run(bv: Any, task: DecoderTask, start: int, binding: Dict[str, Any],
                 budget: Optional[adapter._OutputBudget] = None) -> List[adapter.Decoded]:
    """Decode the calls of one bound decryptor; ``budget`` is shared by all the bindings of one re-run."""
    func = bv.get_function_at(start)
    if func is None:
        raise ParseError(f"there is no function at 0x{start:x} any more")
    pipeline = TransformPipeline.from_config(binding["pipeline"])
    options = binding["options"]
    stored = binding.get("source")
    if not isinstance(stored, dict):  # missing, or corrupt metadata: the defaults, as for an old binding
        stored = {}
    source = adapter.StringSource(stored.get("layout", "cstring"), stored.get("length"),
                                  stored.get("max_length", DEFAULT_MAX_LENGTH), stored.get("unit", 1),
                                  stored.get("delta", 0))
    threshold = float(binding.get("threshold", DEFAULT_THRESHOLD))
    terminator = binding.get("terminator", "auto")
    label = str(binding.get("label", format_recipe(pipeline)))
    if "table" in binding:
        table = binding["table"]
        spec = adapter.TableSpec(table["base"], table["kind"], table.get("stride", 0), table.get("length_size", 4),
                                 table.get("blob"))
        results, _ = adapter.decode_table_calls(bv, func, pipeline, spec, index_index=options["pointer_index"],
                                                source=source, threshold=threshold, terminator=terminator,
                                                should_cancel=lambda: task.cancelled, recipe=label, budget=budget)
        return results
    call_options = adapter.CallOptions(options["pointer_index"], options.get("length_index"),
                                       options.get("length_unit", 1), options.get("length_delta", 0),
                                       options.get("indirect", "none"), True, options.get("follow_wrappers", True))
    results, _ = adapter.decode_call_sites(bv, func, pipeline, options=call_options, source=source,
                                           threshold=threshold, terminator=terminator,
                                           should_cancel=lambda: task.cancelled, recipe=label, budget=budget)
    return results


def cmd_rerun_bindings(bv: Any) -> Optional[DecoderTask]:
    """Decode the calls of every decryptor decoded before, with the same settings (for new call sites)."""
    bindings = adapter.load_bindings(bv)
    if not bindings:
        _message("No decryptor has been decoded in this binary yet. Use 'Decode all calls to this function' first.")
        return None
    config = read_config()
    # each decryptor is decoded with its own threshold: the report names one only when they all share it
    thresholds = {value for value in (_binding_threshold(binding) for binding in bindings.values())
                  if value is not None}
    shown = next(iter(thresholds)) if len(thresholds) == 1 else None

    def work(task: DecoderTask) -> List[adapter.Decoded]:
        results: List[adapter.Decoded] = []
        notes = []
        # one limit for the decoded output of all the bindings together
        budget = adapter._OutputBudget()
        for number, (start, binding) in enumerate(sorted(bindings.items())):
            if task.cancelled:
                notes.append(f"Cancelled after {number} of {len(bindings)} decryptors; results are partial.")
                break
            task.report(f"re-running decryptor {number + 1}/{len(bindings)} at 0x{start:x}")
            try:
                results += _binding_run(bv, task, start, binding, budget)
            except (DecoderError, AttributeError, KeyError, TypeError, ValueError) as exc:
                notes.append(f"decryptor at 0x{start:x} skipped: {exc}")
        notes += _budget_notes(budget)
        selection = Selection(TransformPipeline(), shown, f"{len(bindings)} bound decryptor(s)")
        return _finish(bv, task, "bound decoders", results, selection, config, None, notes)

    return _start("re-run bound decoders", work)


def _binding_threshold(binding: Dict[str, Any]) -> Optional[float]:
    """The threshold a binding decodes with (None when it is unusable; the run then skips the binding)."""
    try:
        return float(binding.get("threshold", DEFAULT_THRESHOLD))
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# brute force
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BruteOptions:
    families: Tuple[str, ...]
    pre: Optional[TransformPipeline]
    post: Optional[TransformPipeline]
    terminator: str
    top: int
    crib: bytes
    crib_offset: Optional[int]
    terminated: bool
    max_key_length: int
    aggregate: str = "mean"


def _brute_fields(form: _Form, bv: Any, config: Config, joint: bool = False) -> None:
    remembered = _inputs(bv)
    families = remembered.get("families") if isinstance(remembered.get("families"), str) else ", ".join(config.families)
    form.add("families", TextLineField("Families (comma-separated; " + ", ".join(FAMILIES) + ")", families))
    form.add("pre", TextLineField("Recipe before the searched step (optional)", remembered.get("pre", "")
                                  if isinstance(remembered.get("pre"), str) else ""))
    form.add("post", TextLineField("Recipe after the searched step (optional)", remembered.get("post", "")
                                   if isinstance(remembered.get("post"), str) else ""))
    _terminator_field(form, bv, config)
    form.add("top", IntegerField("Number of candidates", config.top))
    form.add("crib", TextLineField("Known plaintext for xor_multi (optional; hex:... for bytes)", ""))
    form.add("crib_encoding", ChoiceField("Known plaintext encoding", list(CRIB_ENCODINGS), 0))
    form.add("crib_offset", IntegerField("Known plaintext offset in bytes (-1 = search)", -1))
    form.add("terminated", CheckboxField("Each string ends with an encrypted NUL byte", False))
    form.add("max_key", IntegerField("Longest xor_multi key", config.max_key_length))
    if joint:
        form.add("aggregate", ChoiceField("Rank keys by", list(AGGREGATE_CHOICES), 0))


def _optional_recipe(text: Any, what: str) -> Optional[TransformPipeline]:
    value = _text(text).strip()
    if not value:
        return None
    try:
        return parse_recipe(value)
    except ParseError as exc:
        raise ParseError(f"{what}: {exc}") from None


def crib_bytes(text: str, encoding: int = 0) -> bytes:
    """The known plaintext as bytes: ``hex:...`` as written, other text as UTF-8 or (``encoding`` 1) UTF-16LE.

    UTF-16LE is what wide strings hold; with it, repeating-XOR keys of wide
    strings are found from a few known characters.
    """
    if text.startswith("hex:"):
        try:
            return bytes.fromhex(text[4:])
        except ValueError:
            raise ParseError("the known plaintext after hex: must be hex digits") from None
    try:
        return text.encode("utf-16-le" if encoding == 1 else "utf-8")
    except UnicodeEncodeError:
        raise ParseError("the known plaintext cannot be encoded") from None


def _brute_options(form: _Form) -> BruteOptions:
    families: List[str] = []
    for word in _text(form.get("families")).replace(";", ",").split(","):
        word = word.strip()
        if not word:
            continue
        if word not in FAMILIES:
            raise ParseError(f"unknown family {word!r}; known families: {', '.join(FAMILIES)}")
        if word not in families:
            families.append(word)
    if not families:
        raise ParseError("choose at least one family")
    crib = crib_bytes(_text(form.get("crib")), _index(form.get("crib_encoding"), len(CRIB_ENCODINGS)))
    offset = _int_answer(form.get("crib_offset"), "the known plaintext offset", -1, BRUTE_FORCE_MAX_INPUT)
    aggregate = "min" if form.has("aggregate") and _index(form.get("aggregate"), 2) == 1 else "mean"
    return BruteOptions(
        tuple(families), _optional_recipe(form.get("pre"), "recipe before"),
        _optional_recipe(form.get("post"), "recipe after"),
        TERMINATORS[_index(form.get("terminator"), len(TERMINATORS))],
        _int_answer(form.get("top"), "the number of candidates", 1, MAX_TOP), crib, None if offset < 0 else offset,
        bool(form.get("terminated")), _int_answer(form.get("max_key"), "the longest key", 2, MAX_KEY_LENGTH),
        aggregate)


def _brute_dialog(bv: Any, config: Config, title: str, extra: Callable[[_Form], None],
                  joint: bool = False) -> Optional[Tuple[_Form, BruteOptions]]:
    form = _Form()
    extra(form)
    _brute_fields(form, bv, config, joint)
    if not form.ask(title):
        return None
    try:
        options = _brute_options(form)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None
    _remember(bv, families=", ".join(options.families), pre=_text(form.get("pre")).strip(),
              post=_text(form.get("post")).strip(), terminator=options.terminator)
    slow = [family for family in options.families if family in SLOW_FAMILIES]
    if slow:
        adapter.log("info", f"{', '.join(slow)} try about 65,000 keys each; the search can be cancelled")
    return form, options


Apply = Callable[[TransformPipeline, Selection, int], Optional[DecoderTask]]
#: Write option of a candidate the user picked for one string: annotate it even when it scores at or below the
#: threshold (index into :data:`ANNOTATE_CHOICES`).
PICKED_ANNOTATE = 1


def _follow_up(bv: Any, candidates: Sequence[Candidate], options: BruteOptions, apply: Apply,
               source: Dict[str, Any], joint: bool = False) -> None:
    """Offer to decode with a candidate or to save it as a profile.

    A candidate picked for one string is annotated even when it scores at or
    below the threshold - the user chose it.  A key picked for all calls of a
    decryptor decodes strings that were not scored with it, so the user is
    asked which of them to annotate.
    """
    if not candidates or not _ui():
        return
    choices = ["Done"]
    actions: List[Tuple[str, Candidate]] = []
    for rank, candidate in enumerate(candidates[:MAX_FOLLOW_UP], 1):
        recipe = format_recipe(candidate.recipe_config(options.pre, options.post))
        choices.append(f"Decode and annotate with #{rank}: {escape_text(recipe, 80)}")
        actions.append(("apply", candidate))
        choices.append(f"Save #{rank} as a profile: {escape_text(recipe, 80)}")
        actions.append(("save", candidate))
    picked = binaryninja.get_choice_input("Use a candidate?", f"{TITLE}: brute force", choices)
    index = _index(picked, len(choices))
    if index == 0:
        return
    kind, candidate = actions[index - 1]
    pipeline = TransformPipeline.from_config(candidate.recipe_config(options.pre, options.post))
    if kind == "apply":
        config = read_config()
        annotate = PICKED_ANNOTATE
        if joint:
            form = _Form()
            form.add("annotate", ChoiceField("Annotate", list(ANNOTATE_CHOICES), 0 if config.only_plausible else 1))
            if not form.ask(f"decode all calls with #{actions.index((kind, candidate)) // 2 + 1}"):
                return
            annotate = _annotate_from(form)
        apply(pipeline, Selection(pipeline, config.threshold, format_recipe(pipeline)), annotate)
    else:
        cmd_save_profile(bv, format_recipe(pipeline), dict(source, terminator=options.terminator))


def _ranking(candidate: Candidate) -> str:
    """``score 0.753`` or, for a penalised repeating XOR key, ``score 0.848, ranked by 0.740``."""
    if candidate.penalty:
        return f"score {candidate.score:.3f}, ranked by {candidate.rank_score:.3f}"
    return f"score {candidate.score:.3f}"


def _run_brute(bv: Any, title: str, samples_of: Callable[[DecoderTask], Tuple[List[bytes], Optional[int], List[str]]],
               options: BruteOptions, apply: Apply, source: Dict[str, Any], joint: bool = False) -> DecoderTask:
    def work(task: DecoderTask) -> List[Candidate]:
        samples, address, notes = samples_of(task)
        if not samples:
            _show(bv, f"{TITLE}: {title}", f"# {md_escape(f'{TITLE}: {title}')}\n\n" + "\n\n".join(
                md_escape(note) for note in notes or ["Nothing to brute-force."]) + "\n", "\n".join(notes))
            return []
        task.report(f"brute-forcing {len(samples)} string(s) ({', '.join(options.families)})")
        skipped: List[Tuple[int, str]] = []
        candidates = brute_force_many(samples, list(options.families), top=options.top,
                                      terminator=options.terminator, aggregate=options.aggregate,
                                      should_cancel=lambda: task.cancelled, pre=options.pre, post=options.post,
                                      max_key_length=options.max_key_length, crib=options.crib,
                                      crib_offset=options.crib_offset, terminated=options.terminated,
                                      skipped=skipped)
        if skipped:
            index, reason = skipped[0]
            left_out = (f"{len(samples) - len(skipped)} of {len(samples)} string(s) scored, {len(skipped)} left out "
                        f"(string {index + 1}: {reason}" + (", and others)" if len(skipped) > 1 else ")"))
            adapter.log("warn", left_out)
            notes.append(left_out)
        if task.cancelled:
            notes.append("Cancelled: the candidates are the best found so far.")
        if candidates:
            best = candidates[0]
            adapter.log("info", f"best candidate: {format_recipe(best.recipe_config(options.pre, options.post))} "
                                f"({_ranking(best)})")
        else:
            adapter.log("info", "no brute-force candidate produced mostly printable output")
        heading = f"{TITLE}: {title}"
        markdown = candidates_report(heading, candidates, address, pre=options.pre, post=options.post,
                                     strings=len(samples) - len(skipped), notes=notes)
        plaintext = "\n".join(
            f"{candidate.score:.3f}" + (f" (ranked by {candidate.rank_score:.3f})" if candidate.penalty else "")
            + f"  {format_recipe(candidate.recipe_config(options.pre, options.post))}"
            for candidate in candidates
        )
        _show(bv, heading, markdown, plaintext)
        _follow_up(bv, candidates, options, apply, source, joint)
        return candidates

    return _start("brute force", work)


def cmd_brute_force(bv: Any, start: int, length: int) -> Optional[DecoderTask]:
    """Search the key of simple ciphers for the selected bytes and report the best outputs."""
    config = read_config()
    _warn_config(config)
    asked = _brute_dialog(bv, config, f"brute-force {length} selected byte(s) at 0x{start:x}", lambda form: None)
    if asked is None:
        return None
    _, options = asked

    def samples(task: DecoderTask) -> Tuple[List[bytes], Optional[int], List[str]]:
        data = adapter.read_bytes(bv, start, min(length, BRUTE_FORCE_MAX_INPUT))
        notes = []
        if not data:
            adapter.log("warn", f"no readable bytes at 0x{start:x}")
            return [], start, [f"No readable bytes at 0x{start:x}."]
        if length > BRUTE_FORCE_MAX_INPUT:
            adapter.log("warn", f"brute force uses the first {BRUTE_FORCE_MAX_INPUT} of {length} selected bytes")
            notes.append(f"Only the first {BRUTE_FORCE_MAX_INPUT} of {length} selected bytes were used.")
        return [data], start, notes

    def apply(pipeline: TransformPipeline, selection: Selection, annotate: int) -> Optional[DecoderTask]:
        config = read_config()

        def work(task: DecoderTask) -> List[adapter.Decoded]:
            result = adapter.decode_range(bv, start, length, pipeline, threshold=selection.threshold,
                                          terminator=options.terminator, should_cancel=lambda: task.cancelled)
            return _finish(bv, task, "decoded selection", [replace(result, recipe=selection.label)], selection,
                           config, annotate, full_output=True)
        return _start("decode selection", work)

    return _run_brute(bv, f"brute force at 0x{start:x}", samples, options, apply, {})


def instruction_note(address: int, what: str = "searched") -> str:
    """The report note for a string address inside a function (no single data reference was found there)."""
    return (f"0x{address:x} is inside a function and no single data reference was found there: the bytes {what} are "
            "instruction bytes.")


def cmd_brute_force_at(bv: Any, address: int) -> Optional[DecoderTask]:
    """Locate the encoded string at an address (with a string layout) and search its key."""
    config = read_config()
    _warn_config(config)
    target = adapter.referenced_address(bv, address)
    where = target if target is not None else address
    holder: Dict[str, Any] = {}

    def extra(form: _Form) -> None:
        _layout_fields(form, bv, config)
        holder["form"] = form

    asked = _brute_dialog(bv, config, f"brute-force the string at 0x{where:x}", extra)
    if asked is None:
        return None
    form, options = asked
    try:
        source = _source_from(form, config)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None

    # no single data reference here: the bytes searched are the instruction's own (as in "Decode string at")
    notes = [instruction_note(where)] if bv.get_functions_containing(where) else []

    def samples(task: DecoderTask) -> Tuple[List[bytes], Optional[int], List[str]]:
        try:
            found = adapter.read_string(bv, where, source)
        except ParseError as exc:
            return [], where, notes + [f"No string at 0x{where:x}: {exc}"]
        truncated = [] if found.complete else [f"No terminator within {source.max_length} bytes: the string may be "
                                               "truncated."]
        return [found.data], where, notes + truncated

    def apply(pipeline: TransformPipeline, selection: Selection, annotate: int) -> Optional[DecoderTask]:
        config = read_config()

        def work(task: DecoderTask) -> List[adapter.Decoded]:
            result = adapter.decode_at(bv, where, pipeline, source, threshold=selection.threshold,
                                       terminator=options.terminator, should_cancel=lambda: task.cancelled)
            return _finish(bv, task, f"decoded string at 0x{where:x}", [replace(result, recipe=selection.label)],
                           selection, config, annotate, notes, full_output=True)
        return _start("decode string", work)

    return _run_brute(bv, f"brute force of the string at 0x{where:x}", samples, options, apply,
                      {"layout": source.layout, "max_length": _profile_length(source),
                       "length_unit": source.unit if source.unit != 1 else None,
                       "length_delta": source.delta or None})


def cmd_brute_force_calls(bv: Any, func: Any) -> Optional[DecoderTask]:
    """Search one key that decodes all strings passed to a decryptor (scored together)."""
    config = read_config()
    _warn_config(config)
    count = _call_count(bv, func)
    holder: Dict[str, Any] = {}

    def extra(form: _Form) -> None:
        _call_fields(form, bv, config)
        holder["form"] = form

    asked = _brute_dialog(bv, config, f"brute-force the strings of {count} call(s) of {adapter._name(func)}", extra,
                          joint=True)
    if asked is None:
        return None
    form, options = asked
    try:
        call_options = _call_options(form, config, None)
        source = _source_from(form, config)
    except DecoderError as exc:
        _error(f"Invalid input: {exc}")
        return None

    def samples(task: DecoderTask) -> Tuple[List[bytes], Optional[int], List[str]]:
        stats: Dict[str, int] = {}
        limits: List[str] = []
        strings, total = adapter.call_site_strings(bv, func, call_options, source,
                                                   should_cancel=lambda: task.cancelled, max_strings=MAX_SAMPLES,
                                                   max_bytes=BRUTE_FORCE_MAX_INPUT, stats=stats, notes=limits)
        read = stats.get("read", total)
        if read < total and not task.cancelled:
            # reading stopped at the sample limits: the count covers only the calls read
            notes = [f"{len(strings)} distinct string(s) from the first {read} of {total} call(s) "
                     "(reading stopped at the sample limits)."]
        else:
            notes = [f"{len(strings)} distinct string(s) from {total} call(s)."]
        notes += limits
        budget = 0
        kept: List[bytes] = []
        for item in strings:
            if len(kept) >= MAX_SAMPLES:
                notes.append(f"Only the first {len(kept)} strings were used (at most {MAX_SAMPLES} strings).")
                break
            if budget + len(item) > BRUTE_FORCE_MAX_INPUT:
                notes.append(f"Only the first {len(kept)} strings were used (input limit).")
                break
            kept.append(item)
            budget += len(item)
        if not kept:
            notes.append(f"No string could be read at the calls of {adapter._name(func)}.")
        return kept, None, notes

    def apply(pipeline: TransformPipeline, selection: Selection, annotate: int) -> Optional[DecoderTask]:
        return _run_calls(bv, func, selection, call_options, source, options.terminator, read_config(), annotate)

    return _run_brute(bv, f"brute force of the calls of {adapter._name(func)}", samples, options, apply, {
        "layout": source.layout, "max_length": _profile_length(source), "pointer_index": call_options.pointer_index,
        "length_index": call_options.length_index, "length_unit": call_options.length_unit,
        "length_delta": call_options.length_delta, "indirect": call_options.indirect}, joint=True)


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------

def _records_or_message(bv: Any) -> List[Dict[str, Any]]:
    records = adapter.load_results(bv)
    if not records:
        _message("No decoded strings are stored for this binary yet. Decode something first.")
    return records


_HEX_ADDRESS = re.compile(r"0x[0-9a-f]{1,16}")


def _truncation_note(truncated: int) -> str:
    return (f"{truncated} result(s) were stored without their full output (results size limit); decode them again "
            "for the full text and bytes.")


def records_report(records: Sequence[Dict[str, Any]], truncated: int = 0) -> Tuple[str, str]:
    """Markdown and plain text of stored result records.

    The records come from the database, which may be crafted: only real hex
    addresses become links, and every other value is escaped.
    """
    lines = [f"# {TITLE}: last results", "", f"{len(records)} string(s)", ""]
    if truncated:
        lines += [md_escape(_truncation_note(truncated)), ""]
    lines += ["| Address | Call site | Function | Score | Plausible | Encoding | Annotated | Decoded |",
              "|---|---|---|---|---|---|---|---|"]
    plain = []

    def link(value: Any) -> str:
        if isinstance(value, str) and _HEX_ADDRESS.fullmatch(value):
            return f"[{value}](binaryninja://?expr={value})"
        return md_escape(escape_text(str(value))) if value else "-"

    for record in records:
        text = record.get("text")
        shown = escape_text(text) if isinstance(text, str) else "error: " + escape_text(str(record.get("error")))
        score = record.get("score") if isinstance(record.get("score"), (int, float)) else 0.0
        cells = [link(record.get("address")), link(record.get("call_site")),
                 md_escape(escape_text(str(record.get("function") or "-"))), f"{score:.3f}",
                 "yes" if record.get("plausible") else "no",
                 md_escape(escape_text(str(record.get("encoding") or "-"), 32)),
                 md_escape(escape_text(str(record.get("status") or "-"))), md_escape(shown)]
        lines.append("| " + " | ".join(cells) + " |")
        plain.append(f"{escape_text(str(record.get('address') or '-'))}  {score:.3f}  {shown}")
    return "\n".join(lines) + "\n", "\n".join(plain) + "\n"


def cmd_show_results(bv: Any) -> Optional[int]:
    """Show the results of the last decode run (stored in the database)."""
    records = _records_or_message(bv)
    if not records:
        return None
    markdown, plaintext = records_report(records, adapter.results_truncated(bv))
    _show(bv, f"{TITLE}: last results", markdown, plaintext)
    return len(records)


def cmd_export_results(bv: Any) -> Optional[DecoderTask]:
    """Write the last results to a JSON or CSV file (CSV when the name ends in .csv) in a background task.

    The task's ``outcome`` is the number of exported strings (None when nothing was written).
    """
    records = _records_or_message(bv)
    if not records:
        return None
    path = _text(binaryninja.get_save_filename_input("Export decoded strings (.json or .csv)", "*.json;;*.csv",
                                                     "decoded-strings.json"))
    if not path:
        return None
    truncated = adapter.results_truncated(bv)

    def work(task: DecoderTask) -> Optional[int]:
        task.report(f"exporting {len(records)} decoded string(s)")
        text = export_csv(records) if path.lower().endswith(".csv") else export_json(records, TITLE)
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(text)
        except OSError as exc:
            _error(f"Decoded strings not exported: {exc}")
            return None
        note = f" {_truncation_note(truncated)}" if truncated else ""
        _message(f"Exported {len(records)} decoded string(s) to {path}.{note}")
        return len(records)

    return _start("export results", work)


def cmd_save_output(bv: Any) -> Optional[int]:
    """Save the full decoded bytes of one of the last results to a file."""
    records = [record for record in _records_or_message(bv) if record.get("output_hex")]
    if not records:
        return None
    index = 0
    if len(records) > 1:
        choices = [f"{record.get('address') or record.get('call_site') or '-'}: "
                   f"{escape_text(str(record.get('text') or ''), 60)}" for record in records[:200]]
        picked = binaryninja.get_choice_input("Decoded string to save", f"{TITLE}: save decoded bytes", choices)
        index = _index(picked, len(choices), -1)
        if index < 0:
            return None
    try:
        data = bytes.fromhex(str(records[index]["output_hex"]))
    except ValueError:
        _error("The stored result is damaged; decode the string again.")
        return None
    path = _text(binaryninja.get_save_filename_input("Save decoded bytes", "*.bin", "decoded.bin"))
    if not path:
        return None
    try:
        with open(path, "wb") as stream:
            stream.write(data)
    except OSError as exc:
        _error(f"Decoded bytes not saved: {exc}")
        return None
    _message(f"Saved {len(data)} decoded byte(s) to {path}.")
    return len(data)


# ---------------------------------------------------------------------------
# profile commands
# ---------------------------------------------------------------------------

def _parse_threshold(text: str) -> float:
    try:
        value = float(text.strip())
    except ValueError:
        raise ParseError(f"threshold {text!r} is not a number") from None
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ParseError("threshold must be between 0 and 1")
    return value


def cmd_save_profile(bv: Any, recipe: Optional[str] = None,
                     source: Optional[Dict[str, Any]] = None) -> Optional[DecoderProfile]:
    """Save a recipe as a named profile (asks before replacing one with the same name).

    ``source`` holds string settings (layout, arguments, ...) to store with it,
    for example from a brute-force candidate.
    """
    config = read_config()
    remembered = _inputs(bv).get("recipe")
    if recipe is None:
        recipe = remembered if isinstance(remembered, str) and remembered else config.default_recipe
    stored = {key: value for key, value in (source or {}).items() if value is not None}
    form = _Form()
    form.add("name", TextLineField("Profile name"))
    form.add("recipe", TextLineField("Recipe", recipe))
    form.add("threshold", TextLineField("Score threshold (0 to 1)", f"{config.threshold:g}"))
    form.add("description", TextLineField("Description", ""))
    if stored:
        form.label("Also stored: " + ", ".join(f"{key}={value}" for key, value in stored.items()))
    if not form.ask("save profile"):
        return None
    try:
        profile = DecoderProfile.from_recipe(
            _text(form.get("name")).strip(), _text(form.get("recipe")), _parse_threshold(_text(form.get("threshold"))),
            _text(form.get("description")).strip(), **stored,
        )
        existing = find_profile(load_user_profiles(), profile.name)
        if existing is not None and not _confirm(f"Replace the saved profile {existing.name!r} ({existing.recipe})?"):
            return None
        profiles = _update_profiles(lambda current: merge_profiles(current, [profile]))
    except (DecoderError, OSError) as exc:
        _error(f"Profile not saved: {exc}")
        return None
    _message(f"Saved profile {profile.name!r} ({len(profiles)} profile(s) stored).")
    return profile


def cmd_show_profiles(bv: Any) -> Optional[List[DecoderProfile]]:
    """Show the saved profiles."""
    try:
        profiles = load_user_profiles()
    except (DecoderError, OSError) as exc:
        _error(f"Cannot read the saved profiles: {exc}")
        return None
    markdown = profiles_report(profiles)
    plaintext = "\n".join(f"{profile.name}: {profile.recipe}" for profile in profiles)
    _show(bv, f"{TITLE}: profiles", markdown, plaintext)
    return profiles


def cmd_delete_profile(bv: Any) -> Optional[str]:
    """Delete a saved profile."""
    try:
        profiles = load_user_profiles()
    except (DecoderError, OSError) as exc:
        _error(f"Cannot read the saved profiles: {exc}")
        return None
    if not profiles:
        _message("No profiles are saved.")
        return None
    choice = binaryninja.get_choice_input("Profile to delete", f"{TITLE}: delete profile",
                                          [profile.name for profile in profiles])
    index = _index(choice, len(profiles), -1)
    if index < 0:
        return None
    name = profiles[index].name
    try:
        remaining = _update_profiles(lambda existing: remove_profile(existing, name))
    except (DecoderError, OSError) as exc:
        _error(f"Profile not deleted: {exc}")
        return None
    _message(f"Deleted profile {name!r} ({len(remaining)} profile(s) left).")
    return name


def cmd_import_profiles(bv: Any) -> Optional[int]:
    """Import profiles from a JSON file; profiles with the same name are replaced."""
    path = _text(binaryninja.get_open_filename_input("Import String Decoder profiles", "*.json"))
    if not path:
        return None
    try:
        incoming = load_profiles(path, missing_ok=False)
        stored = _update_profiles(lambda existing: merge_profiles(existing, incoming))
    except (DecoderError, OSError) as exc:
        _error(f"Profiles not imported: {exc}")
        return None
    _message(f"Imported {len(incoming)} profile(s) from {path} ({len(stored)} profile(s) stored).")
    return len(incoming)


def cmd_export_profiles(bv: Any) -> Optional[int]:
    """Export the saved profiles to a JSON file."""
    try:
        profiles = load_user_profiles()
    except (DecoderError, OSError) as exc:
        _error(f"Cannot read the saved profiles: {exc}")
        return None
    path = _text(binaryninja.get_save_filename_input("Export String Decoder profiles", "*.json",
                                                     "string-decoder-profiles.json"))
    if not path:
        return None
    try:
        save_profiles(path, profiles)
    except (DecoderError, OSError) as exc:
        _error(f"Profiles not exported: {exc}")
        return None
    _message(f"Exported {len(profiles)} profile(s) to {path}.")
    return len(profiles)


def steps_report() -> Tuple[str, str]:
    """Markdown and plain-text descriptions of every recipe step."""
    lines = [f"# {TITLE}: recipe steps", "", "Recipe syntax: `step(param=value, ...) | step | ...`. "
             "Bytes are written `hex:0102ff`, as a quoted string (its UTF-8 bytes), as a key derivation such as "
             "`md5(\"secret\")`, or as a reference: `@0x401000:16` (bytes in the binary), `data[0:16]` (bytes taken "
             "from the step input) or, for call sites, `$arg2` / `@$arg2:$arg3` (call arguments).", "",
             "| Step | Parameters | Description |", "|---|---|---|"]
    plain = []
    for name in step_names():
        spec = step_spec(name)
        params = ", ".join(
            param.name + ("" if param.required else "=" + _default_text(param)) for param in spec.params
        )
        lines.append(f"| {md_escape(name)} | {md_escape(params) or '-'} | {md_escape(spec.summary)} |")
        plain.append(f"{name}({params}): {spec.summary}")
    return "\n".join(lines) + "\n", "\n".join(plain) + "\n"


def _default_text(param: Any) -> str:
    value = param.default
    if param.kind in ("alphabet64", "alphabet32"):
        return "std"
    if param.kind == "bool":
        return "true" if value else "false"
    if isinstance(value, bytes):
        return "hex:" + value.hex()
    if isinstance(value, str):
        return value if param.kind in ("choice", "alphabet") else json.dumps(value)
    if value is None:
        return "none"
    return f"0x{value:x}" if param.hex else str(value)


def cmd_list_steps(bv: Any) -> str:
    """Show the recipe steps and their parameters."""
    markdown, plaintext = steps_report()
    _show(bv, f"{TITLE}: recipe steps", markdown, plaintext)
    return markdown


def cmd_clear(bv: Any) -> Optional[DecoderTask]:
    """Remove String Decoder comments, highlights, tags and names from this binary (asks first).

    The removal runs in a background task whose ``outcome`` is the number of
    comment lines removed; None when there was nothing to remove or the
    question was declined.
    """
    counts = adapter.count_annotations(bv)
    total = counts.comments + counts.highlights + counts.tags + counts.symbols + counts.types
    if not total:
        _message("String Decoder has not annotated this binary (or its annotations were already cleared).")
        return None
    if not _confirm(f"Remove {counts.comments} String Decoder comment line(s), {counts.highlights} highlight(s), "
                    f"{counts.tags} tag(s) and {counts.symbols} name(s)? Patched bytes stay patched (use Undo)."):
        return None

    def work(task: DecoderTask) -> int:
        task.report(f"removing {total} annotation(s)")
        cleared = adapter.clear_annotations_report(bv)
        _message(f"Removed {cleared.comments} comment line(s), {cleared.highlights} highlight(s), {cleared.tags} "
                 f"tag(s), {cleared.symbols} name(s) and {cleared.types} data type(s). Patched bytes were not "
                 "reverted (use Undo for that).")
        return cleared.comments

    return _start("clear annotations", work)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_address(bv: Any, address: Any) -> bool:
    return bv is not None and isinstance(address, int)


def _valid_range(bv: Any, start: Any, length: Any) -> bool:
    return bv is not None and isinstance(start, int) and isinstance(length, int) and length > 0


def _valid_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("range", MENU + "Decode selection...",
     "Decode the selected bytes with a recipe or a saved profile", cmd_decode_selection, _valid_range),
    ("range", MENU + "Decode selection as table...",
     "Decode every string of a selected blob, record table or pointer array", cmd_decode_selection_table,
     _valid_range),
    ("address", MENU + "Decode string at address...",
     "Decode the encoded string at this address, or the one the instruction here refers to", cmd_decode_at,
     _valid_address),
    ("address", MENU + "Decode all calls to the called function...",
     "With the cursor on a call of a string decryptor: decode the string passed to every call of it",
     cmd_decode_called, _valid_address),
    ("function", MENU + "Decode all calls to this function...",
     "Run inside a string decryptor: decode the string passed to every call of it", cmd_decode_calls,
     _valid_function),
    ("function", MENU + "Decode table lookups of this function...",
     "Run inside an index-based decryptor such as get_string(17): decode the table entry of every call",
     cmd_decode_table_calls, _valid_function),
    ("view", MENU + "Re-run bound decoders",
     "Decode the calls of every decryptor decoded before again, with the same settings", cmd_rerun_bindings,
     _valid_view),
    ("range", MENU + "Brute force\\Brute-force selection...",
     "Search the key of simple ciphers for the selected bytes", cmd_brute_force, _valid_range),
    ("address", MENU + "Brute force\\Brute-force string at address...",
     "Search the key of simple ciphers for the string at this address", cmd_brute_force_at, _valid_address),
    ("function", MENU + "Brute force\\Brute-force strings passed to this function...",
     "Search one key that decodes all strings passed to this decryptor", cmd_brute_force_calls, _valid_function),
    ("view", MENU + "Results\\Show last results",
     "Show the results of the last decode run of this binary", cmd_show_results, _valid_view),
    ("view", MENU + "Results\\Export decoded strings...",
     "Write the last results (full text, addresses, recipe, score) to JSON or CSV", cmd_export_results,
     _valid_view),
    ("view", MENU + "Results\\Save decoded bytes to file...",
     "Save the full decoded bytes of one of the last results", cmd_save_output, _valid_view),
    ("view", MENU + "Profiles\\Save recipe as profile...",
     "Store a recipe and its score threshold under a name", cmd_save_profile, _valid_view),
    ("view", MENU + "Profiles\\Show profiles",
     "List the saved decoder profiles", cmd_show_profiles, _valid_view),
    ("view", MENU + "Profiles\\Delete profile...",
     "Delete a saved decoder profile", cmd_delete_profile, _valid_view),
    ("view", MENU + "Profiles\\Import profiles...",
     "Add decoder profiles from a JSON file", cmd_import_profiles, _valid_view),
    ("view", MENU + "Profiles\\Export profiles...",
     "Write the saved decoder profiles to a JSON file", cmd_export_profiles, _valid_view),
    ("view", MENU + "List recipe steps",
     "Show every recipe step and its parameters", cmd_list_steps, _valid_view),
    ("view", MENU + "Clear decoder annotations...",
     "Remove String Decoder comments, highlights, tags and names from this binary", cmd_clear, _valid_view),
)


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(GROUP, TITLE)
    for key, properties in SETTINGS:
        # Binary Ninja returns False for a key that is already registered (a second load in one process)
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


def _register_commands() -> None:
    registrars = {
        "view": PluginCommand.register,
        "address": PluginCommand.register_for_address,
        "range": PluginCommand.register_for_range,
        "function": PluginCommand.register_for_function,
    }
    for kind, name, description, action, is_valid in COMMANDS:
        label = name.split("\\")[-1].rstrip(".")
        registrars[kind](name, description, _safe(action, label), is_valid)


def _make_recognizer(custom_type: Any) -> Any:
    """A StringRecognizer that shows decoded strings where decompiled code uses the encoded string's address."""
    location_type = binaryninja.DerivedStringLocationType.DataBackedStringLocation

    def derived(instr: Any, value: int) -> Any:
        found = adapter.decoded_string_at(instr.function.view, value)
        if found is None:
            return None
        text, length = found
        location = binaryninja.DerivedStringLocation(location_type, value, length)
        return binaryninja.DerivedString(text, location, custom_type)

    class DecodedStringRecognizer(binaryninja.StringRecognizer):
        recognizer_name = "string_decoder.decoded"

        def is_valid_for_type(self, func: Any, type: Any) -> bool:
            try:
                if not adapter.decoded_strings(func.view):
                    return False
                return adapter._enum_name(type.type_class) in ("PointerTypeClass", "IntegerTypeClass")
            except Exception:
                return False

        def recognize_constant_pointer(self, instr: Any, type: Any, val: int) -> Any:
            return derived(instr, val)

        def recognize_constant(self, instr: Any, type: Any, val: int) -> Any:
            return derived(instr, val)

    return DecodedStringRecognizer()


def _inline_strings_enabled() -> bool:
    try:
        settings = Settings()
        if settings.contains(_key("inlineStrings")):
            return bool(settings.get_bool(_key("inlineStrings")))
    except Exception:  # pragma: no cover - defensive: settings backend failure
        pass
    return True


def _register_recognizer() -> None:
    if not _inline_strings_enabled():
        adapter.log("info", "decoded strings are not shown in decompiled code (setting: Show decoded strings in "
                            "decompiled code)")
        return
    if not hasattr(binaryninja, "StringRecognizer") or not hasattr(binaryninja, "CustomStringType"):
        adapter.log("info", "this Binary Ninja has no string recognizers; decoded strings are shown in comments only")
        return
    try:
        custom_type = binaryninja.CustomStringType.register("String Decoder", "decoded:", "")
        recognizer = _make_recognizer(custom_type)
        recognizer.register()
        _RECOGNIZER.append(recognizer)
    except Exception as exc:
        adapter.log("warn", f"decoded strings cannot be shown in decompiled code: {exc}")


def register() -> bool:
    """Register settings, commands and the string recognizer (once); returns False when already registered."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    _register_commands()
    _register_recognizer()
    return True

