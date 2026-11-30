"""Decoder profiles: a named pipeline plus the score threshold for its results, stored as JSON.

File format (UTF-8, deterministic key order)::

    {
      "format": "string-decoder-profiles",
      "version": 2,
      "profiles": [
        {
          "name": "sample xor",
          "description": "",
          "scoring_threshold": 0.5,
          "cipher_config": [{"name": "xor_single", "key": 85}],
          "layout": "cstring",
          "pointer_index": 0
        }
      ]
    }

Version 2 adds optional keys that describe how the strings are stored and
passed to the decryptor, so a call-site run needs no further input:
``layout``, ``terminator``, ``max_length``, ``pointer_index``,
``length_index``, ``length_unit``, ``length_delta`` and ``indirect``.
Version 1 files (without them) are still read, and files are written as
version 1 when no profile uses the new keys.

Loading is strict and bounded: size, JSON nesting depth, number literals,
duplicate keys, unknown keys, profile count and duplicate names are all
checked, and every step is validated by :mod:`.pipeline`.  Problems raise
:class:`~.errors.ParseError`.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .engine import check_threshold
from .errors import DecoderError, DSLError, ParseError
from .extract import LAYOUTS, LENGTH_UNITS, MAX_LENGTH_DELTA, MAX_STRING_BYTES, TERMINATORS
from .pipeline import TransformPipeline
from .recipe import format_recipe, parse_recipe
from .scoring import DEFAULT_THRESHOLD

__all__ = (
    "FORMAT",
    "FORMAT_VERSION",
    "SUPPORTED_VERSIONS",
    "SOURCE_KEYS",
    "INDIRECTIONS",
    "MAX_PROFILES",
    "MAX_FILE_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_NAME_CHARS",
    "MAX_DESCRIPTION_CHARS",
    "DecoderProfile",
    "dumps_profiles",
    "loads_profiles",
    "save_profiles",
    "load_profiles",
    "merge_profiles",
    "remove_profile",
    "find_profile",
)

FORMAT = "string-decoder-profiles"
FORMAT_VERSION = 2
SUPPORTED_VERSIONS = (1, 2)
MAX_PROFILES = 1024
#: How a call argument leads to the string: the argument is its address, the address of a pointer to it, or the
#: address of a ``{pointer, pointer-sized length}`` record.
INDIRECTIONS = ("none", "pointer", "ptr_len")
MAX_ARGUMENT_INDEX = 31
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_NAME_CHARS = 64
MAX_DESCRIPTION_CHARS = 1024
MAX_NUMBER_CHARS = 64

_PROFILE_KEYS = ("name", "description", "scoring_threshold", "cipher_config")
#: Optional version-2 keys, in file order.
SOURCE_KEYS = ("layout", "terminator", "max_length", "pointer_index", "length_index", "length_unit", "length_delta",
               "indirect")
_DOCUMENT_KEYS = ("format", "version", "profiles")
_SPECIAL = re.compile(r'[\\"\[\]{}]')


def _check_text(value: object, what: str, max_chars: int, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise ParseError(f"{what} must be a string")
    if len(value) > max_chars:
        raise ParseError(f"{what} is longer than {max_chars} characters")
    if not allow_empty and not value:
        raise ParseError(f"{what} must not be empty")
    if any(not char.isprintable() for char in value):
        raise ParseError(f"{what} contains control or unprintable characters")
    return value


def _check_name(name: object) -> str:
    name = _check_text(name, "profile name", MAX_NAME_CHARS, allow_empty=False)
    if name != name.strip():
        raise ParseError("profile name must not start or end with whitespace")
    return name


def _check_int(value: object, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ParseError(f"{what} must be an integer in the range {low}..{high}, got {value!r}")
    return value


def _check_source(profile: "DecoderProfile") -> None:
    choices = {"layout": LAYOUTS, "terminator": TERMINATORS, "indirect": INDIRECTIONS}
    for key, allowed in choices.items():
        value = getattr(profile, key)
        if value is not None and (not isinstance(value, str) or value not in allowed):
            raise ParseError(f"profile {profile.name!r}: {key} must be one of {', '.join(allowed)}, got {value!r}")
    ranges = {"max_length": (1, MAX_STRING_BYTES), "pointer_index": (0, MAX_ARGUMENT_INDEX),
              "length_index": (0, MAX_ARGUMENT_INDEX), "length_delta": (-MAX_LENGTH_DELTA, MAX_LENGTH_DELTA)}
    for key, (low, high) in ranges.items():
        value = getattr(profile, key)
        if value is not None:
            _check_int(value, f"profile {profile.name!r}: {key}", low, high)
    if profile.length_unit is not None and (isinstance(profile.length_unit, bool)
                                            or profile.length_unit not in LENGTH_UNITS):
        raise ParseError(f"profile {profile.name!r}: length_unit must be 1, 2 or 4, got {profile.length_unit!r}")
    if profile.pointer_index is not None and profile.pointer_index == profile.length_index:
        raise ParseError(f"profile {profile.name!r}: pointer_index and length_index must differ")


@dataclass(frozen=True)
class DecoderProfile:
    """A named decoder: pipeline step configs plus the plausibility threshold for its output.

    The optional fields (None when not stored) say how the encoded strings are
    stored and passed to the decryptor; see the module documentation.
    """

    name: str
    cipher_config: Tuple[Mapping[str, Any], ...]
    scoring_threshold: float = DEFAULT_THRESHOLD
    description: str = ""
    layout: Optional[str] = None
    terminator: Optional[str] = None
    max_length: Optional[int] = None
    pointer_index: Optional[int] = None
    length_index: Optional[int] = None
    length_unit: Optional[int] = None
    length_delta: Optional[int] = None
    indirect: Optional[str] = None

    def __post_init__(self) -> None:
        _check_name(self.name)
        _check_text(self.description, "profile description", MAX_DESCRIPTION_CHARS, allow_empty=True)
        config = self.cipher_config
        if isinstance(config, Mapping):
            config = [config]
        if not isinstance(config, (list, tuple)):
            raise ParseError("cipher_config must be a list of step configs")
        if not config:
            raise ParseError("cipher_config must have at least one step")
        try:
            pipeline = TransformPipeline.from_config(list(config))
        except DSLError as exc:
            raise ParseError(f"profile {self.name!r}: {exc}") from None
        except ParseError as exc:
            raise ParseError(f"profile {self.name!r}: {exc}") from None
        canonical = tuple(MappingProxyType(item) for item in pipeline.config)
        object.__setattr__(self, "cipher_config", canonical)
        object.__setattr__(self, "scoring_threshold", check_threshold(self.scoring_threshold))
        _check_source(self)

    def __hash__(self) -> int:
        return hash(json.dumps(self.to_dict(), sort_keys=True))

    @classmethod
    def from_recipe(cls, name: str, recipe: str, scoring_threshold: float = DEFAULT_THRESHOLD,
                    description: str = "", **source: Any) -> "DecoderProfile":
        """A profile from recipe text (see :mod:`.recipe`); ``source`` holds the optional version-2 fields."""
        unknown = [key for key in source if key not in SOURCE_KEYS]
        if unknown:
            raise ParseError(f"unknown profile field(s): {', '.join(unknown)}")
        return cls(name, tuple(parse_recipe(recipe).config), scoring_threshold, description, **source)

    @property
    def source(self) -> Dict[str, Any]:
        """The version-2 fields that are set."""
        return {key: getattr(self, key) for key in SOURCE_KEYS if getattr(self, key) is not None}

    def pipeline(self) -> TransformPipeline:
        """A freshly built pipeline for this profile."""
        return TransformPipeline.from_config(list(self.cipher_config))

    @property
    def recipe(self) -> str:
        return format_recipe(list(self.cipher_config))

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "name": self.name,
            "description": self.description,
            "scoring_threshold": self.scoring_threshold,
            "cipher_config": [dict(item) for item in self.cipher_config],
        }
        data.update(self.source)
        return data

    @classmethod
    def from_dict(cls, data: object, version: int = FORMAT_VERSION) -> "DecoderProfile":
        """Strictly validate a profile object as found in a profiles file of ``version``."""
        if not isinstance(data, Mapping):
            raise ParseError("a profile must be a JSON object")
        allowed = _PROFILE_KEYS + (SOURCE_KEYS if version >= 2 else ())
        unknown = [key for key in data if key not in allowed]
        if unknown:
            raise ParseError(f"unknown profile key(s): {', '.join(repr(key) for key in unknown)}")
        for key in ("name", "cipher_config"):
            if key not in data:
                raise ParseError(f"a profile needs {key!r}")
        config = data["cipher_config"]
        if not isinstance(config, list):
            raise ParseError("cipher_config must be a list of step configs")
        return cls(
            name=data["name"],
            cipher_config=tuple(config),
            scoring_threshold=data.get("scoring_threshold", DEFAULT_THRESHOLD),
            description=data.get("description", ""),
            **{key: data[key] for key in SOURCE_KEYS if key in data},
        )


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def _json_depth(text: str) -> int:
    """Maximum nesting depth of arrays/objects in ``text``, ignoring brackets inside strings.

    Linear in the number of quote, backslash and bracket characters.
    """
    depth = deepest = 0
    in_string = False
    skip = -1
    for match in _SPECIAL.finditer(text):
        position = match.start()
        if position == skip:
            continue
        char = text[position]
        if in_string:
            if char == "\\":
                skip = position + 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if deepest > MAX_JSON_DEPTH:
                    break
        elif char in "]}":
            depth -= 1
    return deepest


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _parse_int(text: str) -> int:
    if len(text) > MAX_NUMBER_CHARS:
        raise ParseError("number literal is too long")
    return int(text)


def _parse_float(text: str) -> float:
    if len(text) > MAX_NUMBER_CHARS:
        raise ParseError("number literal is too long")
    return float(text)


def _parse_constant(text: str) -> Any:
    raise ParseError(f"{text} is not allowed")


def _unique(profiles: Sequence[DecoderProfile]) -> None:
    seen: Dict[str, str] = {}
    for profile in profiles:
        key = profile.name.casefold()
        if key in seen:
            raise ParseError(f"duplicate profile name {profile.name!r}")
        seen[key] = profile.name


def loads_profiles(text: Union[str, bytes]) -> List[DecoderProfile]:
    """Parse a profiles document."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_FILE_BYTES:
            raise ParseError(f"profiles file is larger than {MAX_FILE_BYTES} bytes")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError(f"profiles file is not valid UTF-8 (byte offset {exc.start})") from None
    if not isinstance(text, str):
        raise ParseError("profiles must be read from text or bytes")
    if len(text) > MAX_FILE_BYTES:
        raise ParseError(f"profiles file is larger than {MAX_FILE_BYTES} characters")
    text = text[1:] if text.startswith("﻿") else text
    if _json_depth(text) > MAX_JSON_DEPTH:
        raise ParseError(f"profiles file is nested deeper than {MAX_JSON_DEPTH} levels")
    try:
        document = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_parse_constant,
        )
    except ParseError as exc:
        raise ParseError(f"invalid profiles file: {exc}") from None
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"invalid profiles file: {exc}") from None
    if not isinstance(document, dict):
        raise ParseError("a profiles file must hold a JSON object")
    unknown = [key for key in document if key not in _DOCUMENT_KEYS]
    if unknown:
        raise ParseError(f"unknown top-level key(s): {', '.join(repr(key) for key in unknown)}")
    if document.get("format") != FORMAT:
        raise ParseError(f"not a String Decoder profiles file (format must be {FORMAT!r})")
    version = document.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version not in SUPPORTED_VERSIONS:
        raise ParseError(f"unsupported profiles version {version!r} (expected 1 or {FORMAT_VERSION})")
    items = document.get("profiles")
    if not isinstance(items, list):
        raise ParseError("'profiles' must be a list")
    if len(items) > MAX_PROFILES:
        raise ParseError(f"more than {MAX_PROFILES} profiles")
    profiles = []
    for index, item in enumerate(items):
        try:
            profiles.append(DecoderProfile.from_dict(item, version))
        except DecoderError as exc:
            raise ParseError(f"profile {index + 1}: {exc}") from None
    _unique(profiles)
    return profiles


def dumps_profiles(profiles: Iterable[DecoderProfile]) -> str:
    """Serialise profiles (deterministic output that :func:`loads_profiles` reads back)."""
    items = list(profiles)
    if len(items) > MAX_PROFILES:
        raise ParseError(f"more than {MAX_PROFILES} profiles")
    for item in items:
        if not isinstance(item, DecoderProfile):
            raise ParseError("dumps_profiles needs DecoderProfile objects")
    _unique(items)
    version = FORMAT_VERSION if any(item.source for item in items) else 1
    document = {"format": FORMAT, "version": version, "profiles": [item.to_dict() for item in items]}
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ParseError(f"profiles would exceed {MAX_FILE_BYTES} bytes")
    return text


def save_profiles(path: str, profiles: Iterable[DecoderProfile]) -> None:
    """Atomically write profiles to ``path`` (parent directories are created)."""
    text = dumps_profiles(profiles)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".profiles-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_profiles(path: str, *, missing_ok: bool = True) -> List[DecoderProfile]:
    """Read profiles from ``path``; a missing file gives ``[]`` unless ``missing_ok`` is False."""
    try:
        with open(path, "rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        if missing_ok:
            return []
        raise
    if len(raw) > MAX_FILE_BYTES:
        raise ParseError(f"profiles file is larger than {MAX_FILE_BYTES} bytes")
    return loads_profiles(raw)


def find_profile(profiles: Sequence[DecoderProfile], name: str) -> Optional[DecoderProfile]:
    """The profile called ``name`` (case-insensitive), or None."""
    key = name.casefold() if isinstance(name, str) else None
    for profile in profiles:
        if profile.name.casefold() == key:
            return profile
    return None


def merge_profiles(existing: Sequence[DecoderProfile], incoming: Sequence[DecoderProfile]) -> List[DecoderProfile]:
    """``existing`` with ``incoming`` merged in: same-name profiles are replaced in place, new ones appended."""
    merged = list(existing)
    index = {profile.name.casefold(): position for position, profile in enumerate(merged)}
    for profile in incoming:
        key = profile.name.casefold()
        if key in index:
            merged[index[key]] = profile
        else:
            index[key] = len(merged)
            merged.append(profile)
    if len(merged) > MAX_PROFILES:
        raise ParseError(f"more than {MAX_PROFILES} profiles")
    return merged


def remove_profile(profiles: Sequence[DecoderProfile], name: str) -> List[DecoderProfile]:
    """``profiles`` without the one called ``name`` (case-insensitive)."""
    key = name.casefold()
    return [profile for profile in profiles if profile.name.casefold() != key]
