"""Static checks of the repository layout and of the engineering rules (AST based)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)
PACKAGE = os.path.join(ROOT, PACKAGE_DIR)
CORE = os.path.join(PACKAGE, "core")
TESTS = os.path.join(ROOT, "tests")
BN_MODULES = {"bn_adapter.py", "plugin.py"}
FORBIDDEN_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc", "requests",
    "ctypes", "pickle", "marshal", "shelve", "multiprocessing", "webbrowser", "asyncio",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_OS_CALLS = {"system", "popen", "execv", "execve", "execl", "execle", "execlp", "execvp", "spawnl", "spawnv",
                      "spawnve", "spawnvp", "startfile", "fork", "remove", "unlink", "rmdir"}
CORE_MODULES = ("ciphers", "pipeline", "scoring", "dsl", "profiles", "recipe", "extract", "bytereader", "bruteforce",
                "engine", "report", "errors", "textmodel", "derive", "refs", "table", "textcodecs")
CORE_FILE_IO_OS_CALLS = {"makedirs", "replace", "fdopen", "rename", "open", "mkdir", "listdir", "scandir", "walk"}
CORE_FILE_IO_METHODS = {"write_text", "read_text", "write_bytes", "read_bytes", "mkdir"}


def _python_files(base):
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in ("__pycache__", ".pytest_cache"))
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(directory, name)


def _parse(path):
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


PACKAGE_FILES = list(_python_files(PACKAGE))
CORE_FILES = list(_python_files(CORE))
TEST_FILES = list(_python_files(TESTS))


def test_layout():
    for relative in (
        "__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore",
        f"{PACKAGE_DIR}/__init__.py", f"{PACKAGE_DIR}/core/__init__.py", f"{PACKAGE_DIR}/bn_adapter.py",
        f"{PACKAGE_DIR}/plugin.py", "tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py",
        "tests/test_adapter.py", "tests/test_manifest.py", "tests/test_registration.py",
    ):
        assert os.path.isfile(os.path.join(ROOT, relative)), relative
    for module in CORE_MODULES:
        assert os.path.isfile(os.path.join(CORE, f"{module}.py")), module
        assert os.path.isfile(os.path.join(TESTS, f"test_core_{module}.py")) or module == "errors", module


def test_entry_point_contract():
    with open(os.path.join(ROOT, "__init__.py"), encoding="utf-8") as handle:
        text = handle.read()
    assert text.startswith(
        "try:\n"
        f"    from .{PACKAGE_DIR}.plugin import register as _r\n"
        "    _r()\n"
        "except ImportError as _exc:\n"
    )
    # only an ImportError from binaryninja itself (or a non-package import) is silenced; the rest re-raises
    assert "    pass\n" not in text
    assert text.endswith(
        '    if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":\n'
        "        raise\n"
    )


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_imports_only_the_standard_library(path):
    for _, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", path
        assert top == "__future__" or top in sys.stdlib_module_names, (path, module)


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_does_no_file_io(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        if not level:
            assert module.split(".")[0] not in ("tempfile", "shutil", "pathlib"), (path, module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{path}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in CORE_FILE_IO_METHODS, f"{path}:{node.lineno} uses {node.attr}"
            if isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr not in CORE_FILE_IO_OS_CALLS, f"{path}:{node.lineno} uses os.{node.attr}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_only_glue_modules_import_binaryninja(path):
    uses_bn = any(module.split(".")[0] == "binaryninja" and not level for _, module, level in _imports(_parse(path)))
    if uses_bn:
        assert os.path.basename(path) in BN_MODULES and os.path.dirname(path) == PACKAGE


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_package_imports_are_relative(path):
    for node, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != PACKAGE_DIR, f"{path}:{node.lineno} imports the package by name"
        assert top in sys.stdlib_module_names or top in ("__future__", "binaryninja"), (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES + [os.path.join(ROOT, "__init__.py")], ids=os.path.basename)
def test_no_dynamic_code_execution_network_or_processes(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        if not level:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (path, module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, (path, node.lineno)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "os":
                    assert node.func.attr not in FORBIDDEN_OS_CALLS, (path, node.lineno)
                if node.func.value.id == "importlib":
                    assert node.func.attr != "import_module", (path, node.lineno)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_future_annotations(path):
    tree = _parse(path)
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    if os.path.basename(path) == "__init__.py":
        return
    assert body and isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__", path
    assert any(alias.name == "annotations" for alias in body[0].names), path


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_has_no_mutable_module_state(path):
    mutable_nodes = (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)
    for node in _parse(path).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = node.value
            assert not isinstance(value, mutable_nodes), (path, node.lineno)
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                assert value.func.id not in ("dict", "list", "set", "bytearray"), (path, node.lineno)
        if isinstance(node, ast.Global):  # pragma: no cover - would be a failure
            raise AssertionError(f"{path}:{node.lineno} uses global")
    for node in ast.walk(_parse(path)):
        assert not isinstance(node, (ast.Global, ast.Nonlocal)), (path, node.lineno)


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=os.path.basename)
def test_python_310_compatible_constructs(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        assert module not in ("tomllib",), path
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAlias", "LiteralString",
                                                               "Never", "TypeVarTuple", "Unpack"}, path
        if isinstance(node, ast.Name):
            assert node.id not in ("ExceptionGroup", "BaseExceptionGroup"), path
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("datetime", "UTC"), ("itertools", "batched")}, path
        for newer in ("TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"):
            node_type = getattr(ast, newer, None)
            assert node_type is None or not isinstance(node, node_type), (path, newer)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), path


def test_text_files_are_utf8_lf_without_bom():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml")) or name in ("LICENSE", ".gitignore"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r" not in raw, name
                assert b"\x00" not in raw, name
                raw.decode("utf-8")


def test_readme_documents_every_command_setting_and_step():
    from string_decoder import plugin
    from string_decoder.core.pipeline import step_names

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in readme, name
    for key, _ in plugin.SETTINGS:
        assert f"`{key}`" in readme, key
    for name in step_names():
        assert f"`{name}`" in readme, name
