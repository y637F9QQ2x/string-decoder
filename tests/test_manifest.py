from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
ALLOWED_PLATFORMS = {"Darwin", "Linux", "Windows"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED)


def test_metadata_version_and_api(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]


def test_type(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert len(manifest["type"]) == len(set(manifest["type"]))


def test_name(manifest):
    name = manifest["name"]
    assert name == "String Decoder"
    assert 0 < len(name) <= 64 and name == name.strip()
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_descriptions(manifest):
    description = manifest["description"]
    assert description == "Decrypt strings with built-in and custom ciphers"
    assert 0 < len(description) <= 50
    assert "\n" not in description
    long = manifest["longdescription"]
    assert 200 <= len(long) <= 2000 and "Plugins > String Decoder" in long
    assert "Decode all calls to this function" in long


def test_version(manifest):
    from string_decoder import __version__

    assert manifest["version"] == "1.0.0" == __version__
    assert VERSION_RE.match(manifest["version"])


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["platforms"]) <= ALLOWED_PLATFORMS
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601


def test_license_matches_the_license_file(manifest):
    text = _read("LICENSE")
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted, free of charge")
    assert 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND' in text
    assert text.endswith("OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n")


def test_manifest_is_canonical_json():
    raw = _read("plugin.json")
    assert raw.endswith("\n") and "\r" not in raw
    json.loads(raw)


def test_repository_files():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries
    pyproject = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject
    assert 'addopts = "--import-mode=importlib -q"' in pyproject
