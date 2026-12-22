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

    assert manifest["version"] == "1.0.4" == __version__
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
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= entries
    pyproject = _read("pyproject.toml")
    assert pyproject.splitlines()[0] == (
        "# String Decoder is a Binary Ninja plugin, not an installable Python distribution.")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject
    assert 'addopts = "--import-mode=importlib -q"' in pyproject
    assert "[tool.coverage.run]" in pyproject and 'source = ["string_decoder"]' in pyproject
    assert "branch = true" in pyproject
    assert "[tool.coverage.report]" in pyproject and 'include = ["string_decoder/core/*"]' in pyproject
    assert "fail_under = 90" in pyproject and "show_missing = true" in pyproject


def test_long_description_is_markdown_with_features_and_usage(manifest):
    long = manifest["longdescription"]
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "Decode all calls to the called function" in long
    assert "base91" not in long.lower() and "/91" not in long


def test_readme_sections():
    readme = _read("README.md")
    headings = re.findall(r"^## (.+)$", readme, re.M)
    for heading in ("Installation", "Quick start", "Commands", "Settings", "Recipes", "Limitations", "Prior art",
                    "Development", "License"):
        assert heading in headings, heading
    assert headings[-3:] == ["Development", "Prior art", "License"]
    development = readme.split("\n## Development\n", 1)[1].split("\n## ", 1)[0]
    assert "coverage run -m pytest" in development and "coverage report" in development
    assert "`BN_INSTALL_DIR`" in development and "`STRING_DECODER_PERF`" in development
    limitations = " ".join(readme.split("\n## Limitations\n", 1)[1].split("\n## ", 1)[0].split())
    assert "basE91 is not supported" in limitations


def test_readme_credits_prior_art():
    readme = _read("README.md")
    assert "## Prior art" in readme
    section = readme.split("## Prior art", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(section.split())
    for name in ("CyberChef", "GCHQ", "FLOSS", "Mandiant", "Apache-2.0", "xortool", "hellman", "(MIT)",
                 "StringRecognizer", "Vector 35", "FIPS-197", "RFC 8439", "Bernstein", "Wheeler", "Needham",
                 "ZeroMQ RFC 32", "MS-XCA", "CryptDeriveKey", "Transform", "BOSS", "xusheng6", "DeGObfuscate",
                 "Jamie Hankins", "Emotet", "Francesco Muroni", "XProtect Remediator Analyzer", "FFRI", "ripr",
                 "Patrick Biernat", "Obfuscation Detection", "Tim Blazytko", "flare-emu", "Sharingan", "Do Minh Huy",
                 "Binary Refinery", "Jesko Hüttenhain", "BSD-3-Clause", "XORSearch", "Didier Stevens", "bbcrack",
                 "Philippe Lagadec", "StringSifter", "BinjaString", "Joey DeFrancesco", "String Recognizers"):
        assert name in flat, name
    assert "No code from these projects is used; this implementation follows the public" in flat
    assert "not affiliated with or endorsed by" in flat
    assert "Thanks to the authors" in flat
    # credit, not comparison: no claim of being first, best or better than the projects credited
    words = set(re.findall(r"[a-z]+", section.lower()))
    assert not words & {"first", "only", "best", "better", "faster", "superior", "unlike", "outperforms"}


def test_readme_license_section_and_third_party_notices():
    readme = _read("README.md")
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # no byline; the copyright holder is in LICENSE
    license_section = " ".join(readme.split("\n## License\n", 1)[1].split())
    assert "sample_plugin" in license_section and "(MIT License)" in license_section
    assert "THIRD_PARTY_NOTICES.md" in license_section and "tests/data/PROVENANCE.md" in license_section
    notices = _read("THIRD_PARTY_NOTICES.md")
    assert "Vector35/sample_plugin" in notices and "Permission is hereby granted, free of charge" in notices
    release = _read(os.path.join(".github", "workflows", "release.yml"))
    assert "Vector35/plugin_actions@v1" in release and release.startswith("# Cut a new release of this Binary Ninja plugin.")


def test_ci_matrix_is_linux_and_windows_on_python_3_10_to_3_13():
    ci = _read(os.path.join(".github", "workflows", "ci.yml"))
    assert "macos" not in ci.lower()  # macOS runners are scarce: a cancelled job fails the whole run
    oses = re.findall(r"^\s*os:\s*\[(.*)\]\s*$", ci, re.MULTILINE)
    assert len(oses) == 1 and [item.strip() for item in oses[0].split(",")] == ["ubuntu-latest", "windows-latest"]
    versions = re.findall(r"^\s*python-version:\s*\[(.*)\]\s*$", ci, re.MULTILINE)
    assert len(versions) == 1
    assert [item.strip() for item in versions[0].split(",")] == ['"3.10"', '"3.11"', '"3.12"', '"3.13"']
    assert "fail-fast: false" in ci and "runs-on: ${{ matrix.os }}" in ci
    assert "python-version: ${{ matrix.python-version }}" in ci
    assert 'run: python -m pip install pytest "coverage[toml]"' in ci
    assert "run: python -m coverage run -m pytest tests/ -v" in ci
    assert "run: python -m coverage report" in ci
    # the README describes the same matrix
    readme = " ".join(_read("README.md").split())
    assert "(CPython 3.10 to 3.13 on Linux and Windows)" in readme and "macos" not in readme.lower()


def test_test_data_provenance():
    provenance = _read(os.path.join("tests", "data", "PROVENANCE.md"))
    for name in ("tools/make_test_vectors.py", "PyCryptodome", "PyNaCl", "xtea", "xxtea", "pyzmq", "base58",
                 "CryptDeriveKey", "RtlCompressBuffer", "FIPS-197", "SP 800-38A", "_reference.py"):
        assert name in provenance, name
    vectors = os.path.join(ROOT, "tests", "data", "vectors.json")
    assert os.path.getsize(vectors) <= 64 * 1024
    with open(vectors, encoding="utf-8") as handle:
        document = json.load(handle)
    assert document["generator"] == "tools/make_test_vectors.py" and "windows" in document
    # no binaries and no third-party test suites in the repository
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in (".git", "__pycache__", ".pytest_cache")]
        for name in files:
            assert not name.lower().endswith((".exe", ".dll", ".sys", ".bin", ".dmp", ".bndb", ".so", ".dylib")), name


def test_no_personal_or_machine_paths_in_shipped_files():
    # a drive letter followed by Users, Tools or Documents and Settings, or a Unix home directory
    drive = re.compile(r"(?i)\b[a-z]:[\\/]+(?:user[s]|tool[s]|documents and setting[s])[\\/]")
    home = re.compile(r"(?:^|[\s\"'(])/(?:hom[e]|User[s])/[a-z]")
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in (".git", "__pycache__", ".pytest_cache")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore"):
                path = os.path.join(directory, name)
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
                for pattern in (drive, home):
                    found = pattern.search(text)
                    assert found is None, (path, found and found.group(0))


INSTALL_TEXT = "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_gitattributes_normalises_line_endings():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_install_instructions_are_the_suite_text(manifest):
    assert manifest["installinstructions"] == {platform: INSTALL_TEXT for platform in ("Darwin", "Linux", "Windows")}


def test_manifest_file_format():
    with open(os.path.join(ROOT, "plugin.json"), "rb") as handle:
        raw = handle.read()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw
    assert raw.startswith(b"{\n  \"") and raw.endswith(b"}\n") and not raw.endswith(b"\n\n")
    # UTF-8, 2-space indent, non-ASCII characters kept as they are, one trailing newline
    text = raw.decode("utf-8")
    assert text == json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n"


def test_readme_settings_show_titles_and_commands_show_menu_paths():
    from string_decoder import plugin

    readme = _read("README.md")
    settings = readme.split("\n## Settings\n", 1)[1].split("\n## ", 1)[0]
    assert "| Key | Title | Default | Meaning |" in settings
    for key, props in plugin.SETTINGS:
        assert f"| `{key}` | {props['title']} |" in settings, key
    commands = readme.split("\n## Commands\n", 1)[1].split("\n### ", 1)[0]
    assert "Plugins > String Decoder" in commands
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.startswith(plugin.MENU), name
        assert f"| {name[len(plugin.MENU):].replace(chr(92), ' > ')} |" in commands, name
    assert "\\" not in commands.split("| Command |", 1)[1].split("\n\n", 1)[0]
