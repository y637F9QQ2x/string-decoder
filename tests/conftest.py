"""Test bootstrap.

The fake ``binaryninja`` package must win over any real installation, so a
real one is dropped from ``sys.modules`` and the fake's directory is put at
the front of ``sys.path`` at conftest import time, before any test module
imports the plugin.  The repository root (which contains the plugin package)
and this directory (for helper modules) follow.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAKE_BN = os.path.join(HERE, "fake_binaryninja")

for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (HERE, ROOT, FAKE_BN):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (must resolve to the fake package)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_BN, (
    "tests must run against the fake binaryninja package"
)


@pytest.fixture(autouse=True)
def _fresh_fake_binaryninja():
    """Reset recorded fake-BN state around every test."""
    binaryninja._reset()
    yield
    binaryninja._reset()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def plugin_env(tmp_path, monkeypatch):
    """Fresh plugin registration state, a temporary BN user directory and registered settings."""
    from string_decoder import plugin

    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_SESSION_INPUTS", {})  # dialog inputs remembered by earlier tests
    binaryninja.USER_DIRECTORY = str(tmp_path / "bn-user")
    plugin._register_settings()
    return plugin
